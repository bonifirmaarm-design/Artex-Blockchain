//! Network service configuration.

use std::net::SocketAddr;
use std::time::Duration;

/// Longest accepted duration for any timeout or interval in the config.
///
/// Keeps all deadline arithmetic far away from overflow.
const MAX_DURATION: Duration = Duration::from_secs(24 * 60 * 60);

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkConfig {
    /// Address to accept inbound connections on. Port `0` picks a free port;
    /// see [`crate::NetworkService::local_addr`].
    pub listen_addr: SocketAddr,
    /// Peers to dial at start and to keep reconnecting to with exponential
    /// backoff.
    pub bootstrap_peers: Vec<SocketAddr>,
    /// Chain id; peers on a different chain are rejected in the handshake.
    pub chain_id: u64,
    /// Maximum number of connected peers (inbound and outbound together).
    ///
    /// Inbound peers may use at most
    /// `max_peers - min(bootstrap addresses, max_peers / 2)` of these slots,
    /// so that they can never leave the node unable to dial its bootstrap
    /// peers. One remote host (an IPv4 address or an IPv6 /64) may hold at
    /// most 4 inbound connections; `127.0.0.1` and `::1` are exempt.
    pub max_peers: usize,
    /// Maximum number of inbound handshakes in progress at the same time.
    /// Further connection attempts are dropped without any work. One remote
    /// host may have at most 2 of them (`127.0.0.1` and `::1` are exempt).
    pub max_pending_handshakes: usize,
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
    /// any other topic (see the crate documentation).
    pub max_queue_bytes_per_peer: usize,
    /// Maximum number of queued outbound messages per peer.
    pub max_queue_messages_per_peer: usize,
    /// Inbound rate limit applied to every peer.
    pub rate_limit: RateLimit,
}

impl NetworkConfig {
    /// A configuration with default limits for the given listen address and
    /// chain, and no bootstrap peers.
    pub fn new(listen_addr: SocketAddr, chain_id: u64) -> Self {
        Self {
            listen_addr,
            bootstrap_peers: Vec::new(),
            chain_id,
            max_peers: 50,
            max_pending_handshakes: 32,
            connect_timeout: Duration::from_secs(5),
            handshake_timeout: Duration::from_secs(10),
            keepalive_interval: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(45),
            reconnect_backoff_min: Duration::from_millis(500),
            reconnect_backoff_max: Duration::from_secs(30),
            max_queue_bytes_per_peer: 64 * 1024 * 1024,
            max_queue_messages_per_peer: 4_096,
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
        if self.keepalive_interval >= self.idle_timeout {
            return Err("keepalive_interval must be shorter than idle_timeout");
        }
        if self.reconnect_backoff_min > self.reconnect_backoff_max {
            return Err("reconnect_backoff_min must not exceed reconnect_backoff_max");
        }
        if self.max_queue_bytes_per_peer == 0 || self.max_queue_messages_per_peer == 0 {
            return Err("outbound queue limits must be positive");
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

    fn cfg() -> NetworkConfig {
        NetworkConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)), 1)
    }

    #[test]
    fn defaults_are_valid() {
        assert_eq!(cfg().validate(), Ok(()));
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
    }
}
