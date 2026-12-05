//! Server configuration.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

/// Default listen address: loopback only, the usual Ethereum port.
pub const DEFAULT_LISTEN_ADDR: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8545));
/// Default largest accepted request body (2 MiB: a maximum-size raw
/// transaction is 128 KiB, i.e. 256 KiB of hex).
pub const DEFAULT_MAX_REQUEST_SIZE: u32 = 2 * 1024 * 1024;
/// Default largest response body (32 MiB: a full 8 MiB block with
/// transaction objects, in hex).
pub const DEFAULT_MAX_RESPONSE_SIZE: u32 = 32 * 1024 * 1024;
/// Default limit of simultaneous HTTP and WebSocket connections.
pub const DEFAULT_MAX_CONNECTIONS: u32 = 100;
/// Default limit of subscriptions per WebSocket connection.
pub const DEFAULT_MAX_SUBSCRIPTIONS_PER_CONNECTION: u32 = 32;
/// Default limit of calls in one batch request.
pub const DEFAULT_MAX_BATCH_LEN: u32 = 100;
/// Default largest block range of one `eth_getLogs` query.
pub const DEFAULT_MAX_LOGS_BLOCK_RANGE: u64 = 10_000;
/// Default largest number of logs one `eth_getLogs` query may return.
pub const DEFAULT_MAX_LOGS: usize = 10_000;
/// Default gas cap of `eth_call` and `eth_estimateGas`.
pub const DEFAULT_GAS_CAP: u64 = 50_000_000;
/// Default suggested priority fee (tip): 1 gwei.
pub const DEFAULT_SUGGESTED_PRIORITY_FEE: u128 = 1_000_000_000;
/// Default interval at which subscriptions look for a new head block.
pub const DEFAULT_HEAD_POLL_INTERVAL: Duration = Duration::from_millis(200);

/// Configuration of the JSON-RPC server.
///
/// Build it with [`RpcConfig::new`] and adjust the public fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcConfig {
    /// Address to listen on; HTTP and WebSocket share it. Port 0 picks a
    /// free port (see [`crate::RpcHandle::local_addr`]).
    pub listen_addr: SocketAddr,
    /// Chain id reported by `eth_chainId` and required of raw transactions.
    pub chain_id: u64,
    /// Largest accepted request body, in bytes.
    pub max_request_size: u32,
    /// Largest response body, in bytes.
    pub max_response_size: u32,
    /// Maximum number of simultaneous connections.
    pub max_connections: u32,
    /// Maximum number of subscriptions per WebSocket connection.
    pub max_subscriptions_per_connection: u32,
    /// Maximum number of calls in one batch request.
    pub max_batch_len: u32,
    /// Origins allowed to call the server from a browser (CORS). Empty: no
    /// CORS headers are sent; `"*"`: any origin.
    pub cors_allowed_origins: Vec<String>,
    /// Largest number of blocks one `eth_getLogs` query may scan.
    pub max_logs_block_range: u64,
    /// Largest number of logs one `eth_getLogs` query may return.
    pub max_logs: usize,
    /// Upper bound on the gas of `eth_call` and of the `eth_estimateGas`
    /// search.
    pub gas_cap: u64,
    /// Tip returned by `eth_maxPriorityFeePerGas` and added to the next
    /// base fee by `eth_gasPrice`, in wei.
    pub suggested_priority_fee: u128,
    /// How often subscriptions check for a new head block.
    pub head_poll_interval: Duration,
}

impl RpcConfig {
    /// Defaults for the network `chain_id`.
    pub fn new(chain_id: u64) -> Self {
        Self {
            listen_addr: DEFAULT_LISTEN_ADDR,
            chain_id,
            max_request_size: DEFAULT_MAX_REQUEST_SIZE,
            max_response_size: DEFAULT_MAX_RESPONSE_SIZE,
            max_connections: DEFAULT_MAX_CONNECTIONS,
            max_subscriptions_per_connection: DEFAULT_MAX_SUBSCRIPTIONS_PER_CONNECTION,
            max_batch_len: DEFAULT_MAX_BATCH_LEN,
            cors_allowed_origins: Vec::new(),
            max_logs_block_range: DEFAULT_MAX_LOGS_BLOCK_RANGE,
            max_logs: DEFAULT_MAX_LOGS,
            gas_cap: DEFAULT_GAS_CAP,
            suggested_priority_fee: DEFAULT_SUGGESTED_PRIORITY_FEE,
            head_poll_interval: DEFAULT_HEAD_POLL_INTERVAL,
        }
    }

    /// Reject configurations the server cannot run with.
    pub(crate) fn validate(&self) -> Result<(), String> {
        let positive = [
            ("chain_id", self.chain_id),
            ("max_request_size", u64::from(self.max_request_size)),
            ("max_response_size", u64::from(self.max_response_size)),
            ("max_connections", u64::from(self.max_connections)),
            ("max_batch_len", u64::from(self.max_batch_len)),
            ("max_logs_block_range", self.max_logs_block_range),
            ("gas_cap", self.gas_cap),
        ];
        if let Some((name, _)) = positive.iter().find(|(_, v)| *v == 0) {
            return Err(format!("{name} must be positive"));
        }
        if self.max_logs == 0 {
            return Err("max_logs must be positive".into());
        }
        if self.head_poll_interval.is_zero() {
            return Err("head_poll_interval must be positive".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        let c = RpcConfig::new(7777);
        assert_eq!(c.validate(), Ok(()));
        assert_eq!(c.max_logs_block_range, 10_000);
        assert!(c.listen_addr.ip().is_loopback());
    }

    #[test]
    fn rejects_zero_limits() {
        let mut c = RpcConfig::new(7777);
        c.max_logs_block_range = 0;
        assert!(c.validate().is_err());
        let mut c = RpcConfig::new(0);
        assert!(c.validate().is_err());
        c.chain_id = 1;
        c.head_poll_interval = Duration::ZERO;
        assert!(c.validate().is_err());
    }
}
