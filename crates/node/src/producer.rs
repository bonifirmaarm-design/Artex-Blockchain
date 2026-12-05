//! [`SoloProducer`]: block production without a consensus round.
//!
//! When one validator holds a quorum on its own (a single-validator chain:
//! `artex-node dev`, or a one-validator testnet), its own precommit *is* a
//! valid [`CommitCertificate`], so it can produce final blocks alone:
//! propose → seal → self-signed certificate → commit.

use crate::{NodeApp, NodeError, unix_time_ms};
use artex_crypto::Keypair;
use artex_interfaces::{AppError, Application, ProposalContext};
use artex_primitives::{Block, CommitCertificate, CommitSignature, ValidatorSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// A certificate for `block` signed by `key` alone.
///
/// It passes [`CommitCertificate::verify`] only if `key`'s voting power
/// reaches the quorum of `set`.
pub fn self_certificate(
    block: &Block,
    key: &Keypair,
    set: &ValidatorSet,
    chain_id: u64,
) -> Result<CommitCertificate, NodeError> {
    let index = set
        .index_of(&key.address())
        .ok_or_else(|| NodeError::Config(format!("{} is not a validator", key.address())))?;
    let mut certificate = CommitCertificate {
        height: block.header.number,
        round: 0,
        block_hash: block.hash(),
        signatures: Vec::new(),
    };
    let signature = certificate.vote(chain_id).sign(key)?;
    certificate.signatures.push(CommitSignature { validator_index: index, signature });
    Ok(certificate)
}

/// Produces and commits blocks as the only (quorum-holding) validator.
pub struct SoloProducer {
    app: Arc<NodeApp>,
    key: Keypair,
}

impl core::fmt::Debug for SoloProducer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SoloProducer").field("validator", &self.key.address()).finish()
    }
}

impl SoloProducer {
    /// A producer for `app` signing with `key`. Fails unless `key` is a
    /// validator whose power alone reaches the quorum.
    pub fn new(app: Arc<NodeApp>, key: Keypair) -> Result<Self, NodeError> {
        let set = app.validators();
        let power = set
            .index_of(&key.address())
            .and_then(|i| set.get(i))
            .map(|v| v.voting_power)
            .ok_or_else(|| {
            NodeError::Config(format!("{} is not a validator", key.address()))
        })?;
        if power < set.quorum() {
            return Err(NodeError::Config(format!(
                "validator {} has power {power}, below the quorum {}: it needs BFT consensus",
                key.address(),
                set.quorum()
            )));
        }
        Ok(Self { app, key })
    }

    /// Whether `key` alone can certify blocks of `set`.
    pub fn can_produce(set: &ValidatorSet, key: &Keypair) -> bool {
        set.index_of(&key.address())
            .and_then(|i| set.get(i))
            .is_some_and(|v| v.voting_power >= set.quorum())
    }

    /// Build, seal, certify and commit the next block.
    pub fn produce(&self) -> Result<Block, NodeError> {
        let head = self.app.head()?;
        let height =
            head.number.checked_add(1).ok_or(AppError::InvalidBlock("height overflow".into()))?;
        let ctx = ProposalContext {
            height,
            timestamp_ms: unix_time_ms().max(head.timestamp_ms.saturating_add(1)),
            proposer: self.key.address(),
        };
        let block = self.app.propose(ctx)?.seal(&self.key)?;
        let set = self.app.validator_set(height)?;
        let certificate = self_certificate(&block, &self.key, &set, self.app.chain_id())?;
        self.app.commit(&block, &certificate)?;
        Ok(block)
    }

    /// Produce a block every `interval` until `stop` turns true.
    pub fn spawn(
        self: Arc<Self>,
        interval: Duration,
        mut stop: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await; // the first tick is immediate
            loop {
                tokio::select! {
                    _ = ticker.tick() => {}
                    _ = stop.wait_for(|s| *s) => break,
                }
                let producer = Arc::clone(&self);
                match tokio::task::spawn_blocking(move || producer.produce()).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => tracing::error!(error = %e, "block production failed"),
                    Err(e) => tracing::error!(error = %e, "block production task failed"),
                }
            }
        })
    }
}
