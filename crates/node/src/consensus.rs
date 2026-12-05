//! Wiring of the BFT consensus engine (`artex-consensus`).
//!
//! A node whose validator key is in the validator set runs
//! [`artex_consensus::ConsensusEngine`] with:
//!
//! * [`crate::NodeApp`] as the `Application` (`propose` / `verify` /
//!   `commit`, called on the blocking pool);
//! * the [`artex_network::NetworkService`] as the `Network`: the engine
//!   broadcasts and sends on `Topic::Consensus` by itself;
//! * the store as the `BlockStore`, so it can serve committed blocks with
//!   their certificates to validators that lag any number of heights;
//! * the `[consensus]` timeouts of `config.toml` and a write-ahead log in
//!   `<data_dir>/consensus-wal` ([`WAL_DIR_NAME`]), which must never be
//!   shared between validators.
//!
//! Inbound `Topic::Consensus` payloads reach the engine through
//! [`ConsensusSink`]; malformed messages and a full queue are logged at
//! debug level and dropped.
//!
//! Full nodes (no key, or a key outside the set) do not run consensus and
//! follow the chain through [`crate::sync`] only. Validators keep block sync
//! as well, but only for large lags ([`VALIDATOR_SYNC_LAG`]): smaller gaps
//! are closed by the engine's own decision catch-up. Both paths commit
//! through `NodeApp::commit`, which is serialized and idempotent, so a
//! race between them never applies a block twice.

use crate::ConsensusConfig;
use artex_consensus::{ConsensusConfig as EngineConfig, ConsensusEngine, ConsensusHandle};
use artex_crypto::Keypair;
use artex_interfaces::{Application, BlockStore, Network, PeerId};
use artex_primitives::Bytes;
use std::path::PathBuf;
use std::sync::Arc;

/// Directory of the consensus write-ahead log, under the data directory.
pub const WAL_DIR_NAME: &str = "consensus-wal";

/// A validator running consensus pulls blocks through block sync only when
/// a peer is at least this many heights ahead.
pub const VALIDATOR_SYNC_LAG: u64 = 4;

/// Where inbound `Topic::Consensus` payloads go.
///
/// Called from network tasks: implementations must return quickly.
pub trait ConsensusSink: Send + Sync {
    /// A `Topic::Consensus` payload from `from` (untrusted).
    fn on_message(&self, from: PeerId, payload: Bytes);
}

/// Placeholder sink of nodes that do not run consensus: drops everything.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoConsensus;

impl ConsensusSink for NoConsensus {
    fn on_message(&self, from: PeerId, payload: Bytes) {
        tracing::trace!(%from, len = payload.len(), "consensus message dropped: not a validator");
    }
}

impl ConsensusSink for ConsensusHandle {
    fn on_message(&self, from: PeerId, payload: Bytes) {
        if let Err(e) = ConsensusHandle::on_message(self, from, &payload) {
            tracing::debug!(%from, error = %e, "consensus message dropped");
        }
    }
}

/// The engine configuration for `chain_id` from the `[consensus]` section.
pub fn engine_config(
    chain_id: u64,
    config: &ConsensusConfig,
    wal_dir: impl Into<PathBuf>,
) -> EngineConfig {
    let mut engine = EngineConfig::new(chain_id, wal_dir);
    engine.timeouts = config.timeouts();
    engine
}

/// Start the engine on the current tokio runtime.
///
/// Failures (an unreadable WAL, a storage error later on) do not panic: the
/// engine halts and reports why in `status().halted`.
pub fn start_engine(
    config: EngineConfig,
    key: Keypair,
    app: Arc<dyn Application>,
    network: Arc<dyn Network>,
    blocks: Arc<dyn BlockStore>,
) -> ConsensusHandle {
    tracing::info!(
        validator = %key.address(),
        wal = %config.wal_dir.display(),
        "starting BFT consensus"
    );
    ConsensusEngine::spawn_with_block_store(config, key, app, network, blocks)
}
