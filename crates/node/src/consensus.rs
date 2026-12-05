//! The seam where the BFT consensus engine (`artex-consensus`) plugs in.
//!
//! The node already provides everything consensus needs:
//!
//! * an [`Application`] ([`crate::NodeApp`]) for `propose` / `verify` /
//!   `commit`;
//! * the [`Network`] to broadcast proposals and votes on
//!   [`artex_interfaces::Topic::Consensus`];
//! * the validator key and the `[consensus]` timeouts from `config.toml`.
//!
//! Wiring the engine in is two steps:
//!
//! 1. implement [`ConsensusEngine`] for the engine (the node forwards every
//!    `Topic::Consensus` payload and peer event to it);
//! 2. replace the body of [`start_consensus`] with the engine's start-up.
//!
//! [`crate::node::start`] calls [`start_consensus`] once the network is up
//! and registers the returned engine with the network handler. Until then
//! [`NoConsensus`] drops consensus messages.

use crate::ConsensusConfig;
use artex_crypto::Keypair;
use artex_interfaces::{Application, Network, PeerId};
use artex_primitives::Bytes;
use std::sync::Arc;

/// Everything the node hands to a consensus engine at start.
pub struct ConsensusContext {
    /// Chain id (bound into every vote).
    pub chain_id: u64,
    /// Block building, verification and commits.
    pub app: Arc<dyn Application>,
    /// Outgoing messages; consensus uses `Topic::Consensus`.
    pub network: Arc<dyn Network>,
    /// This node's validator key; `None` on a full node, which only follows
    /// the chain (it may still track votes, but never signs).
    pub validator_key: Option<Keypair>,
    /// Timeouts from the `[consensus]` section of `config.toml`.
    pub config: ConsensusConfig,
}

impl core::fmt::Debug for ConsensusContext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ConsensusContext")
            .field("chain_id", &self.chain_id)
            .field("validator", &self.validator_key.as_ref().map(Keypair::address))
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// A running consensus engine, as the node sees it.
///
/// The methods are called from network tasks and must return quickly:
/// queue the work and process it on the engine's own task.
pub trait ConsensusEngine: Send + Sync {
    /// A `Topic::Consensus` payload from `from` (at most
    /// `artex_network::MAX_CONSENSUS_PAYLOAD` bytes, otherwise untrusted).
    fn on_message(&self, from: PeerId, payload: Bytes);
    /// A peer connected.
    fn on_peer_connected(&self, _peer: PeerId) {}
    /// A peer disconnected.
    fn on_peer_disconnected(&self, _peer: PeerId) {}
    /// Stop the engine (node shutdown).
    fn shutdown(&self) {}
}

/// Placeholder engine: drops every consensus message.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoConsensus;

impl ConsensusEngine for NoConsensus {
    fn on_message(&self, from: PeerId, payload: Bytes) {
        tracing::trace!(%from, len = payload.len(), "consensus message dropped: no engine");
    }
}

/// Start the BFT consensus engine.
///
/// Called inside the tokio runtime once the network is up. Returns `None`
/// while `artex-consensus` is not wired in: the node then follows the chain
/// through block sync (and produces blocks itself only if it is the sole
/// quorum-holding validator, see [`crate::SoloProducer`]).
pub fn start_consensus(ctx: ConsensusContext) -> Option<Arc<dyn ConsensusEngine>> {
    tracing::debug!(?ctx, "BFT consensus engine not wired in yet");
    None
}
