//! Network service configuration.

use crate::PeerId;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

/// Longest accepted duration for any timeout or interval in the config.
///
/// Keeps all deadline arithmetic far away from overflow.
const MAX_DURATION: Duration = Duration::from_secs(24 * 60 * 60);

/// Longest ban: [`NetworkConfig::ban_duration`] may not exceed it and
/// longer [`crate::NetworkService::ban`] requests are shortened to it.
pub const MAX_BAN_DURATION: Duration = Duration::from_secs(30 * 24 * 60 * 60);

/// Per-peer inbound rate limit (token buckets).
///
/// When a peer exceeds its budget the connection is **throttled**: we stop
/// reading from its socket until tokens refill, so TCP flow control pushes
/// back on the sender. Our memory use does not grow and the handler is never
/// called faster than `messages_per_sec` (after the initial burst).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimit {
    /// Sustained number of frames per second (keepalives included).
    pub messages_per_sec: u64,
    /// Number of frames that may arrive back to back before throttling.
    pub message_burst: u64,
    /// Sustained number of ciphertext bytes per second.
    pub bytes_per_sec: u64,
    /// Bytes that may arrive back to back before throttling. Raised
    /// internally to at least one maximum-size frame so that a single large
    /// block can always get through.
    pub byte_burst: u64,
}

impl Default for RateLimit {
    fn default() -> Self {
        Self {
            messages_per_sec: 2_000,
            message_burst: 4_000,
            bytes_per_sec: 32 * 1024 * 1024,
            byte_burst: 64 * 1024 * 1024,
        }
    }
}

/// Configuration of a [`crate::NetworkService`].
///
/// "Host" below means a remote IPv4 address or IPv6 /64 prefix (one machine
/// usually controls a whole /64); IPv4-mapped IPv6 addresses count as the
/// IPv4 address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkConfig {
    /// Address to accept inbound connections on. Port `0` picks a free port;
    /// see [`crate::NetworkService::local_addr`].
    pub listen_addr: SocketAddr,
    /// Peers to dial at start and to keep reconnecting to with exponential
    /// backoff.
    pub bootstrap_peers: Vec<SocketAddr>,
    /// Expected identity of bootstrap peers, by address. Every address here
    /// is dialed like those in `bootstrap_peers` (listing it in both is
    /// fine). A peer at the address that authenticates as anybody else is
    /// dropped before it is admitted and the address is redialed with
    /// backoff; without an entry, the connection is authenticated to
    /// whoever answers.
    pub bootstrap_peer_ids: BTreeMap<SocketAddr, PeerId>,
    /// Priority peers, typically the validators' node identities.
    ///
    /// Each one has a reserved slot: it is admitted regardless of
    /// `max_peers`, the inbound share and `max_inbound_per_host`, and does
    /// not count against them, so peers with many addresses cannot crowd it
    /// out. Its known addresses (`bootstrap_peer_ids` entries, or bootstrap
    /// addresses where it authenticated) are redialed until shutdown. It is
    /// never banned automatically (only by [`crate::NetworkService::ban`]).
    /// Can be replaced at run time with
    /// [`crate::NetworkService::set_priority_peers`].
    pub priority_peers: BTreeSet<PeerId>,
    /// Chain id; peers on a different chain are rejected in the handshake.
    pub chain_id: u64,
    /// Maximum number of connected peers (inbound and outbound together),
    /// not counting priority peers.
    ///
    /// Inbound peers may use at most
    /// `max_peers - min(bootstrap addresses, max_peers / 2)` of these slots
    /// (addresses expected to be priority peers are not counted), so that
    /// they can never leave the node unable to dial its bootstrap peers.
    pub max_peers: usize,
    /// Maximum number of inbound handshakes in progress at the same time.
    /// Further connection attempts are dropped without any work.
    pub max_pending_handshakes: usize,
    /// Most established inbound connections from one host (priority peers
    /// excepted). Default 4.
    pub max_inbound_per_host: usize,
    /// Most inbound handshakes one host may have in progress at once.
    /// Default 2.
    pub max_pending_handshakes_per_host: usize,
    /// New inbound connections one host may open per minute, sustained
    /// (token bucket). Connections above the rate are closed before any
    /// handshake work. Default 60.
    pub handshakes_per_host_per_minute: u64,
    /// New inbound connections one host may open back to back before
    /// `handshakes_per_host_per_minute` applies. Default 10.
    pub handshake_burst_per_host: u64,
    /// Remote addresses exempt from every per-host limit (connections,
    /// handshakes in progress, handshake rate) and from host bans. Bans by
    /// `PeerId` still apply. Default: `127.0.0.1` and `::1`, so that local
    /// multi-node networks work (only local processes can connect from
    /// them).
    pub host_limit_exempt: BTreeSet<IpAddr>,
    /// Timeout for establishing a TCP connection to a peer.
    pub connect_timeout: Duration,
    /// Timeout for the complete handshake (all four flights).
    pub handshake_timeout: Duration,
    /// A keepalive frame is sent after this long without other traffic.
    pub keepalive_interval: Duration,
    /// A peer that sends nothing (not even keepalives) for this long, or
    /// whose socket does not accept our writes for this long, is
    /// disconnected.
    pub idle_timeout: Duration,
    /// First delay before redialing a bootstrap peer.
    pub reconnect_backoff_min: Duration,
    /// Upper bound of the exponential redial delay.
    pub reconnect_backoff_max: Duration,
    /// Byte budget of one peer's outbound queue. When it is exceeded,
    /// `Transactions` messages are dropped and the peer is disconnected for
    /// any other topic (see the crate documentation). Default 32 MiB.
    pub max_queue_bytes_per_peer: usize,
    /// Maximum number of queued outbound messages per peer.
    pub max_queue_messages_per_peer: usize,
    /// Byte budget of all outbound queues together; a broadcast payload is
    /// counted once. When it is exhausted, `Transactions` messages are
    /// dropped, and for any other topic the peer with the largest backlog
    /// is disconnected until the message fits. Must be at least
    /// `max_queue_bytes_per_peer`. Default 256 MiB.
    pub max_queue_bytes_total: usize,
    /// How long a peer (and its host) is banned once its misbehaviour
    /// penalty reaches the threshold. Default 1 hour.
    pub ban_duration: Duration,
    /// Inbound rate limit applied to every peer.
    pub rate_limit: RateLimit,
}

impl NetworkConfig {
    /// A configuration with default limits for the given listen address and
    /// chain, and no bootstrap or priority peers.
    pub fn new(listen_addr: SocketAddr, chain_id: u64) -> Self {
        Self {
            listen_addr,
            bootstrap_peers: Vec::new(),
            bootstrap_peer_ids: BTreeMap::new(),
            priority_peers: BTreeSet::new(),
            chain_id,
            max_peers: 50,
            max_pending_handshakes: 32,
            max_inbound_per_host: 4,
            max_pending_handshakes_per_host: 2,
            handshakes_per_host_per_minute: 60,
            handshake_burst_per_host: 10,
            host_limit_exempt: BTreeSet::from([
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ]),
            connect_timeout: Duration::from_secs(5),
            handshake_timeout: Duration::from_secs(10),
            keepalive_interval: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(45),
            reconnect_backoff_min: Duration::from_millis(500),
            reconnect_backoff_max: Duration::from_secs(30),
            max_queue_bytes_per_peer: 32 * 1024 * 1024,
            max_queue_messages_per_peer: 4_096,
            max_queue_bytes_total: 256 * 1024 * 1024,
            ban_duration: Duration::from_secs(60 * 60),
            rate_limit: RateLimit::default(),
        }
    }

    /// Check that the configuration is usable.
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if self.max_peers == 0 {
            return Err("max_peers must be at least 1");
        }
        if self.max_pending_handshakes == 0 {
            return Err("max_pending_handshakes must be at least 1");
        }
        if self.max_inbound_per_host == 0 || self.max_pending_handshakes_per_host == 0 {
            return Err("per-host limits must be at least 1");
        }
        if self.handshakes_per_host_per_minute == 0 || self.handshake_burst_per_host == 0 {
            return Err("the per-host handshake rate must be positive");
        }
        let durations = [
            self.connect_timeout,
            self.handshake_timeout,
            self.keepalive_interval,
            self.idle_timeout,
            self.reconnect_backoff_min,
            self.reconnect_backoff_max,
        ];
        if durations.iter().any(|d| d.is_zero() || *d > MAX_DURATION) {
            return Err("timeouts and intervals must be between 1 ns and 24 h");
        }
        if self.ban_duration.is_zero() || self.ban_duration > MAX_BAN_DURATION {
            return Err("ban_duration must be between 1 ns and 30 days");
        }
        if self.keepalive_interval >= self.idle_timeout {
            return Err("keepalive_interval must be shorter than idle_timeout");
        }
        if self.reconnect_backoff_min > self.reconnect_backoff_max {
            return Err("reconnect_backoff_min must not exceed reconnect_backoff_max");
        }
        if self.max_queue_bytes_per_peer == 0 || self.max_queue_messages_per_peer == 0 {
            return Err("outbound queue limits must be positive");
        }
        if self.max_queue_bytes_total < self.max_queue_bytes_per_peer {
            return Err("max_queue_bytes_total must be at least max_queue_bytes_per_peer");
        }
        let rl = &self.rate_limit;
        if rl.messages_per_sec == 0
            || rl.message_burst == 0
            || rl.bytes_per_sec == 0
            || rl.byte_burst == 0
        {
            return Err("rate limits must be positive");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MAX_CONSENSUS_PAYLOAD;

    fn cfg() -> NetworkConfig {
        NetworkConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)), 1)
    }

    #[test]
    fn defaults_are_valid() {
        assert_eq!(cfg().validate(), Ok(()));
    }

    /// The defaults keep the limits of the last audit and bound the memory
    /// of outbound queues well below `max_peers` full per-peer queues.
    #[test]
    fn defaults_match_the_audited_limits() {
        let c = cfg();
        assert_eq!((c.max_inbound_per_host, c.max_pending_handshakes_per_host), (4, 2));
        let loopback: BTreeSet<IpAddr> =
            ["127.0.0.1", "::1"].iter().map(|s| s.parse().unwrap()).collect();
        assert_eq!(c.host_limit_exempt, loopback);
        assert!(c.bootstrap_peer_ids.is_empty() && c.priority_peers.is_empty());
        // A per-peer queue holds a few full-size consensus messages...
        assert!(c.max_queue_bytes_per_peer >= 3 * MAX_CONSENSUS_PAYLOAD);
        // ...and all queues together far less than `max_peers` such queues.
        assert!(c.max_queue_bytes_total <= c.max_peers * c.max_queue_bytes_per_peer / 4);
    }

    #[test]
    fn rejects_unusable_values() {
        let mut c = cfg();
        c.max_peers = 0;
        assert!(c.validate().is_err());

        let mut c = cfg();
        c.handshake_timeout = Duration::ZERO;
        assert!(c.validate().is_err());

        let mut c = cfg();
        c.keepalive_interval = c.idle_timeout;
        assert!(c.validate().is_err());

        let mut c = cfg();
        c.reconnect_backoff_min = Duration::from_secs(60);
        assert!(c.validate().is_err());

        let mut c = cfg();
        c.rate_limit.bytes_per_sec = 0;
        assert!(c.validate().is_err());

        let mut c = cfg();
        c.idle_timeout = Duration::from_secs(48 * 60 * 60);
        assert!(c.validate().is_err());

        let mut c = cfg();
        c.max_inbound_per_host = 0;
        assert!(c.validate().is_err());

        let mut c = cfg();
        c.max_pending_handshakes_per_host = 0;
        assert!(c.validate().is_err());

        let mut c = cfg();
        c.handshake_burst_per_host = 0;
        assert!(c.validate().is_err());

        let mut c = cfg();
        c.max_queue_bytes_total = c.max_queue_bytes_per_peer - 1;
        assert!(c.validate().is_err());

        let mut c = cfg();
        c.ban_duration = MAX_BAN_DURATION + Duration::from_secs(1);
        assert!(c.validate().is_err());
    }
}
