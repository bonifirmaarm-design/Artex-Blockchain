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

/// Misbehaviour of a peer, reported with [`Network::report_peer`] by the
/// modules that understand message contents (the network only moves bytes).
///
/// The network turns reports into a penalty score that recovers over time;
/// a peer whose penalty grows too high is disconnected and banned for a
/// while. Report only what the peer itself did wrong: an honest peer may
/// relay a transaction that became stale in the meantime, which is
/// [`Misbehaviour::Useless`], not [`Misbehaviour::Invalid`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Misbehaviour {
    /// Wasteful but harmless: a duplicate, stale or unsolicited message, or
    /// a request left unanswered. Many of these in a short time lead to a
    /// ban.
    Useless,
    /// A message that does not decode or fails validation (bad signature,
    /// malformed transaction, block or vote). A handful lead to a ban.
    Invalid,
    /// Provable malice, e.g. a forged signature on data that honest peers
    /// always verify before relaying. The peer is banned at once.
    Malicious,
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
    /// Report misbehaviour of `peer`. Implementations may lower its
    /// reputation and disconnect or ban it. Never fails and never blocks;
    /// the default does nothing (mocks, single-node setups).
    fn report_peer(&self, peer: &PeerId, reason: Misbehaviour) {
        let _ = (peer, reason);
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use artex_primitives::B256;

    /// An implementation written before `report_peer` existed.
    struct Minimal;

    impl Network for Minimal {
        fn broadcast(&self, _: Topic, _: Bytes) -> Result<(), NetworkError> {
            Ok(())
        }
        fn send(&self, _: PeerId, _: Topic, _: Bytes) -> Result<(), NetworkError> {
            Ok(())
        }
        fn peers(&self) -> Vec<PeerId> {
            Vec::new()
        }
        fn local_peer_id(&self) -> PeerId {
            PeerId(B256::ZERO)
        }
    }

    #[test]
    fn report_peer_defaults_to_a_no_op() {
        let net: &dyn Network = &Minimal;
        for reason in [Misbehaviour::Useless, Misbehaviour::Invalid, Misbehaviour::Malicious] {
            net.report_peer(&PeerId(B256::repeat_byte(1)), reason);
        }
        assert!(net.peers().is_empty());
    }
}
