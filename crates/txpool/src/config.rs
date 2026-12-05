//! Pool limits and policy.

/// Default [`PoolConfig::max_bytes`]: 64 MiB.
const DEFAULT_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Limits and policy of a [`crate::Pool`].
///
/// Sizes are canonical encoded sizes
/// ([`artex_primitives::SignedTransaction::encoded_len`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PoolConfig {
    /// Most transactions held at once, pending and queued together.
    pub max_txs: usize,
    /// Most bytes held at once, pending and queued together.
    pub max_bytes: usize,
    /// Most transactions per sender, pending and queued together.
    ///
    /// Enforced by refusing nonces at or beyond
    /// `account nonce + max_txs_per_sender`: such a transaction could never
    /// become pending without the sender exceeding the limit.
    pub max_txs_per_sender: usize,
    /// Most queued transactions (nonces after a gap) per sender.
    pub max_queued_per_sender: usize,
    /// Minimum rise, in percent, of **both** `max_fee_per_gas` and
    /// `max_priority_fee_per_gas` for a transaction to replace a pooled one
    /// with the same sender and nonce.
    pub price_bump_percent: u64,
}

impl Default for PoolConfig {
    /// 10 000 transactions and 64 MiB in total; 64 transactions per sender,
    /// at most 16 of them queued; replacements must pay 10% more.
    fn default() -> Self {
        Self {
            max_txs: 10_000,
            max_bytes: DEFAULT_MAX_BYTES,
            max_txs_per_sender: 64,
            max_queued_per_sender: 16,
            price_bump_percent: 10,
        }
    }
}
