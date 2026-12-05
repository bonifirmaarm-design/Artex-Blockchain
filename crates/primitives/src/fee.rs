//! Fee market (EIP-1559) and protocol size limits.

use crate::Header;

/// Gas target is `gas_limit / ELASTICITY_MULTIPLIER` (as in Ethereum).
pub const ELASTICITY_MULTIPLIER: u64 = 2;
/// The base fee moves by at most 1/8 per block (as in Ethereum).
pub const BASE_FEE_MAX_CHANGE_DENOMINATOR: u64 = 8;
/// Floor for the base fee: 1 gwei. Keeps spam from ever being free.
pub const MIN_BASE_FEE_PER_GAS: u64 = 1_000_000_000;
/// Largest accepted encoded transaction. A PQ transaction with an attached
/// key is ~5.4 KB plus calldata; this leaves room for contract deployments.
pub const MAX_TX_SIZE_BYTES: usize = 128 * 1024;
/// Largest accepted encoded block.
pub const MAX_BLOCK_SIZE_BYTES: usize = 8 * 1024 * 1024;

/// Base fee of the child of `parent` (EIP-1559, with a floor).
///
/// `gas_used` is clamped to `gas_limit`: a valid header never exceeds it,
/// and an invalid one must not be able to push the fee up by more than 1/8.
pub fn next_base_fee(parent: &Header) -> u64 {
    let base = u128::from(parent.base_fee_per_gas);
    let used = u128::from(parent.gas_used.min(parent.gas_limit));
    let target = u128::from(parent.gas_limit / ELASTICITY_MULTIPLIER);
    let denom = u128::from(BASE_FEE_MAX_CHANGE_DENOMINATOR);
    let next = if target == 0 || used == target {
        base
    } else if used > target {
        let delta = base
            .saturating_mul(used.saturating_sub(target))
            .checked_div(target.saturating_mul(denom))
            .unwrap_or(0);
        base.saturating_add(delta.max(1))
    } else {
        let delta = base
            .saturating_mul(target.saturating_sub(used))
            .checked_div(target.saturating_mul(denom))
            .unwrap_or(0);
        base.saturating_sub(delta)
    };
    u64::try_from(next).unwrap_or(u64::MAX).max(MIN_BASE_FEE_PER_GAS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Address, B256, Bloom, Bytes};

    fn parent(base: u64, used: u64) -> Header {
        Header {
            chain_id: 1,
            parent_hash: B256::ZERO,
            number: 1,
            timestamp_ms: 0,
            proposer: Address::ZERO,
            validators_hash: B256::ZERO,
            state_root: B256::ZERO,
            tx_root: B256::ZERO,
            receipts_root: B256::ZERO,
            logs_bloom: Bloom::ZERO,
            gas_used: used,
            gas_limit: 30_000_000,
            base_fee_per_gas: base,
            extra_data: Bytes::new(),
        }
    }

    const G: u64 = 10_000_000_000; // 10 gwei

    #[test]
    fn at_target_unchanged() {
        assert_eq!(next_base_fee(&parent(G, 15_000_000)), G);
    }

    #[test]
    fn full_block_raises_by_one_eighth() {
        assert_eq!(next_base_fee(&parent(G, 30_000_000)), G + G / 8);
    }

    #[test]
    fn empty_block_lowers_by_one_eighth() {
        assert_eq!(next_base_fee(&parent(G, 0)), G - G / 8);
    }

    #[test]
    fn never_below_floor_and_always_rises_when_over_target() {
        assert_eq!(next_base_fee(&parent(MIN_BASE_FEE_PER_GAS, 0)), MIN_BASE_FEE_PER_GAS);
        let p = parent(MIN_BASE_FEE_PER_GAS, 15_000_001);
        assert!(next_base_fee(&p) > MIN_BASE_FEE_PER_GAS);
    }

    #[test]
    fn no_overflow_at_extremes() {
        let mut p = parent(u64::MAX, 30_000_000);
        assert_eq!(next_base_fee(&p), u64::MAX);
        p.gas_limit = 0;
        assert_eq!(next_base_fee(&p), u64::MAX);
    }

    /// PoC: a header claiming more gas than its limit (never valid) made the
    /// next base fee jump from 1 gwei straight to `u64::MAX`, pricing every
    /// transaction out for ~180 blocks. The increase stays capped at 1/8.
    #[test]
    fn gas_used_above_limit_cannot_explode_base_fee() {
        let full = next_base_fee(&parent(G, 30_000_000));
        for used in [30_000_001, 60_000_000, u64::MAX] {
            assert_eq!(next_base_fee(&parent(G, used)), full, "used {used}");
        }
    }
}
