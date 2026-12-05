//! Peer-to-peer networking.

use artex_primitives::{B256, Bytes};
use core::fmt;

/// Identity of a peer: Keccak-256 of its ML-DSA node key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerId(pub B256);

impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeerId({})", self.0)
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// Message channel. Each topic has its own size limits and priorities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Topic {
    /// Gossip of pending transactions.
    Transactions,
    /// Consensus proposals and votes (highest priority).
    Consensus,
    /// Block sync requests and responses.
    Sync,
}

/// Network failures.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum NetworkError {
    /// Peer is not connected.
    #[error("peer {0} not connected")]
    NotConnected(PeerId),
    /// Message larger than the topic allows.
    #[error("message too large: {0} bytes")]
    TooLarge(usize),
    /// The network service has stopped.
    #[error("network service stopped")]
    Stopped,
}

/// Outgoing side of the network.
///
/// All connections are encrypted with keys from the hybrid ML-KEM-768 +
/// X25519 exchange and authenticated with ML-DSA node keys
/// (`artex_crypto::Domain::PeerHandshake`). Payload formats are owned by the
/// sending module; the network only moves bytes.
pub trait Network: Send + Sync {
    /// Send to all peers subscribed to `topic`.
    fn broadcast(&self, topic: Topic, payload: Bytes) -> Result<(), NetworkError>;
    /// Send to one peer.
    fn send(&self, peer: PeerId, topic: Topic, payload: Bytes) -> Result<(), NetworkError>;
    /// Currently connected peers.
    fn peers(&self) -> Vec<PeerId>;
    /// Our own identity.
    fn local_peer_id(&self) -> PeerId;
}

/// Incoming side: implemented by the node and registered with the network.
///
/// Handlers must return quickly; heavy work goes to a separate task.
pub trait NetworkHandler: Send + Sync {
    /// A message arrived.
    fn on_message(&self, from: PeerId, topic: Topic, payload: Bytes);
    /// A peer connected (after a successful post-quantum handshake).
    fn on_peer_connected(&self, peer: PeerId);
    /// A peer disconnected.
    fn on_peer_disconnected(&self, peer: PeerId);
}
