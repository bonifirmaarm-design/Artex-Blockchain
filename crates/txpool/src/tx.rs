//! A pooled transaction and the fee arithmetic the pool needs.

use alloy_rlp::Encodable;
use artex_primitives::{SignedTransaction, Transaction, TxHash, U256};

/// A transaction held by the pool, with values cached at admission.
#[derive(Debug, Clone)]
pub(crate) struct PooledTx {
    /// The transaction exactly as submitted.
    pub(crate) tx: SignedTransaction,
    /// Its hash.
    pub(crate) hash: TxHash,
    /// Canonical encoded size: what the pool's byte limit counts.
    pub(crate) size: usize,
    /// Size inside a block body (an RLP string around the envelope): what
    /// the byte budget of [`crate::Pool`]'s `select` counts.
    pub(crate) block_size: usize,
    /// The most the transaction can debit: `gas_limit * max_fee + value`.
    pub(crate) max_cost: U256,
    /// Arrival order; breaks fee ties deterministically.
    pub(crate) seq: u64,
}

impl PooledTx {
    /// Wrap a validated transaction. `seq` is assigned on insertion.
    pub(crate) fn new(tx: SignedTransaction, hash: TxHash, max_cost: U256) -> Self {
        let size = tx.encoded_len();
        let block_size = tx.length();
        Self { tx, hash, size, block_size, max_cost, seq: 0 }
    }

    pub(crate) fn nonce(&self) -> u64 {
        self.tx.tx.nonce
    }

    pub(crate) fn gas_limit(&self) -> u64 {
        self.tx.tx.gas_limit
    }

    /// Tip per gas the proposer earns at `base_fee`, or `None` if the
    /// transaction cannot pay the base fee.
    pub(crate) fn tip(&self, base_fee: u64) -> Option<u128> {
        effective_tip(&self.tx.tx, base_fee)
    }

    pub(crate) fn rank(&self, base_fee: u64) -> FeeRank {
        FeeRank::of(&self.tx.tx, base_fee)
    }
}

/// `gas_limit * max_fee_per_gas + value`, or `None` on overflow.
pub(crate) fn max_cost(tx: &Transaction) -> Option<U256> {
    U256::from(tx.gas_limit).checked_mul(U256::from(tx.max_fee_per_gas))?.checked_add(tx.value)
}

/// Effective tip per gas at `base_fee`, or `None` if the base fee is unpaid.
pub(crate) fn effective_tip(tx: &Transaction, base_fee: u64) -> Option<u128> {
    tx.effective_gas_price(base_fee).map(|price| price.saturating_sub(u128::from(base_fee)))
}

/// How much a transaction pays, for eviction: the effective tip first
/// (a transaction that cannot pay the base fee ranks below any that can),
/// then the fee cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct FeeRank {
    tip: Option<u128>,
    max_fee: u128,
}

impl FeeRank {
    pub(crate) fn of(tx: &Transaction, base_fee: u64) -> Self {
        Self { tip: effective_tip(tx, base_fee), max_fee: tx.max_fee_per_gas }
    }
}

/// Whether `new` may replace `old`: both fee fields strictly higher and
/// raised by at least `bump_percent`.
pub(crate) fn is_sufficient_bump(old: &Transaction, new: &Transaction, bump_percent: u64) -> bool {
    raised(old.max_fee_per_gas, new.max_fee_per_gas, bump_percent)
        && raised(old.max_priority_fee_per_gas, new.max_priority_fee_per_gas, bump_percent)
}

/// `new > old` and `new >= old * (100 + bump) / 100`, computed exactly in
/// 256 bits (no rounding, no overflow for any `u128` inputs).
fn raised(old: u128, new: u128, bump_percent: u64) -> bool {
    let hundred = U256::from(100u64);
    let lhs = U256::from(new).saturating_mul(hundred);
    let rhs = U256::from(old).saturating_mul(hundred.saturating_add(U256::from(bump_percent)));
    new > old && lhs >= rhs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bump_is_exact() {
        assert!(raised(100, 110, 10));
        assert!(!raised(100, 109, 10));
        // 10% of 15 is 1.5: 16 is not enough, 17 is.
        assert!(!raised(15, 16, 10));
        assert!(raised(15, 17, 10));
        // Zero must still strictly rise.
        assert!(!raised(0, 0, 10));
        assert!(raised(0, 1, 10));
        // No overflow at the top of the range.
        assert!(!raised(u128::MAX, u128::MAX, 10));
        assert!(raised(u128::MAX / 2, u128::MAX, 10));
        assert!(!raised(u128::MAX - 1, u128::MAX, 10));
        // A zero bump still requires a strict rise.
        assert!(raised(5, 6, 0));
        assert!(!raised(5, 5, 0));
    }

    #[test]
    fn rank_orders_unpayable_below_payable() {
        let mut t = Transaction {
            chain_id: 1,
            nonce: 0,
            max_priority_fee_per_gas: 0,
            max_fee_per_gas: 10,
            gas_limit: 21_000,
            to: artex_primitives::TxKind::Create,
            value: U256::ZERO,
            input: Default::default(),
        };
        let payable_zero_tip = FeeRank::of(&t, 10);
        t.max_fee_per_gas = 1_000;
        let unpayable_rich = FeeRank::of(&t, 2_000);
        assert!(unpayable_rich < payable_zero_tip);
    }

    #[test]
    fn max_cost_detects_overflow() {
        let t = Transaction {
            chain_id: 1,
            nonce: 0,
            max_priority_fee_per_gas: 0,
            max_fee_per_gas: u128::MAX,
            gas_limit: u64::MAX,
            to: artex_primitives::TxKind::Create,
            value: U256::MAX,
            input: Default::default(),
        };
        assert_eq!(max_cost(&t), None);
    }
}
