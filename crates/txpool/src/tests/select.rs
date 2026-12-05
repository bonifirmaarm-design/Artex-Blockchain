//! Block selection: fee order, nonce order, base fee and budgets.

use super::*;
use crate::PoolConfig;
use alloy_rlp::Encodable;
use artex_interfaces::TxPool;
use artex_primitives::Bytes;

fn pool() -> Env {
    Env::unchecked(PoolConfig::default())
}

fn all(env: &Env) -> Vec<(artex_primitives::Address, u64)> {
    Env::ids(&env.pool.select(BASE_FEE, u64::MAX, usize::MAX))
}

#[test]
fn highest_effective_tip_first() {
    let env = pool();
    let (a, b, c) = (addr(1), addr(2), addr(3));
    admit(&env, unsigned(a, body(0, 3)));
    admit(&env, unsigned(b, body(0, 5)));
    admit(&env, unsigned(c, body(0, 1)));
    assert_eq!(all(&env), vec![(b, 0), (a, 0), (c, 0)]);
}

#[test]
fn effective_tip_is_capped_by_the_fee_cap() {
    let env = pool();
    let (a, b) = (addr(1), addr(2));
    // A offers 50 gwei of tip but caps its price at base fee + 2 gwei.
    admit(&env, unsigned(a, fees(0, 50 * GWEI, u128::from(BASE_FEE) + 2 * GWEI)));
    admit(&env, unsigned(b, body(0, 10)));
    assert_eq!(all(&env), vec![(b, 0), (a, 0)]);
}

#[test]
fn equal_tips_go_in_arrival_order() {
    let env = pool();
    let (a, b, c) = (addr(3), addr(1), addr(2));
    for s in [a, b, c] {
        admit(&env, unsigned(s, body(0, 7)));
    }
    assert_eq!(all(&env), vec![(a, 0), (b, 0), (c, 0)]);
}

#[test]
fn nonce_order_beats_fee_order_within_a_sender() {
    let env = pool();
    let (a, b) = (addr(1), addr(2));
    admit(&env, unsigned(a, body(0, 1)));
    admit(&env, unsigned(a, body(1, 90)));
    admit(&env, unsigned(b, body(0, 50)));
    assert_eq!(all(&env), vec![(b, 0), (a, 0), (a, 1)]);
}

#[test]
fn out_of_order_arrival_is_selected_in_nonce_order() {
    let env = pool();
    let a = addr(1);
    for n in [2, 0, 1] {
        admit(&env, unsigned(a, body(n, 1 + n as u128)));
    }
    assert_eq!(all(&env), vec![(a, 0), (a, 1), (a, 2)]);
}

#[test]
fn queued_transactions_are_never_selected() {
    let env = pool();
    let (a, b) = (addr(1), addr(2));
    admit(&env, unsigned(a, body(0, 1)));
    admit(&env, unsigned(a, body(2, 99)));
    admit(&env, unsigned(b, body(1, 99)));
    assert_eq!(all(&env), vec![(a, 0)]);
    assert_eq!(env.pool.pending_count(), 1);
    assert_eq!(env.pool.queued_count(), 2);
}

#[test]
fn senders_drop_out_once_they_cannot_pay_the_base_fee() {
    let env = pool();
    let (a, b) = (addr(1), addr(2));
    let base_fee = 10 * GWEI as u64;
    admit(&env, unsigned(a, fees(0, GWEI, 5 * GWEI)));
    admit(&env, unsigned(a, fees(1, GWEI, 50 * GWEI))); // would pay, but follows A0
    admit(&env, unsigned(b, fees(0, GWEI, 50 * GWEI)));
    admit(&env, unsigned(b, fees(1, GWEI, 9 * GWEI)));
    admit(&env, unsigned(b, fees(2, GWEI, 50 * GWEI)));
    let picked = Env::ids(&env.pool.select(base_fee, u64::MAX, usize::MAX));
    assert_eq!(picked, vec![(b, 0)]);
    // At the head's own base fee everything pays.
    assert_eq!(all(&env).len(), 5);
}

#[test]
fn gas_budget_counts_gas_limits() {
    let env = pool();
    let a = addr(1);
    for n in 0..3 {
        admit(&env, unsigned(a, body(n, 1)));
    }
    let picked = env.pool.select(BASE_FEE, 2 * GAS + GAS / 2, usize::MAX);
    assert_eq!(Env::ids(&picked), vec![(a, 0), (a, 1)]);
    assert!(env.pool.select(BASE_FEE, GAS - 1, usize::MAX).is_empty());
    assert_eq!(env.pool.select(BASE_FEE, 3 * GAS, usize::MAX).len(), 3);
}

#[test]
fn a_transaction_that_does_not_fit_stops_only_its_sender() {
    let env = pool();
    let (a, b) = (addr(1), addr(2));
    let mut big = body(0, 9);
    big.gas_limit = 5 * GAS;
    admit(&env, unsigned(a, big));
    admit(&env, unsigned(a, body(1, 9)));
    admit(&env, unsigned(b, body(0, 1)));
    admit(&env, unsigned(b, body(1, 1)));
    let picked = Env::ids(&env.pool.select(BASE_FEE, 3 * GAS, usize::MAX));
    assert_eq!(picked, vec![(b, 0), (b, 1)]);
}

#[test]
fn byte_budget_counts_in_block_sizes() {
    let env = pool();
    let (a, b) = (addr(1), addr(2));
    let mut fat = body(0, 9);
    fat.input = Bytes::from(vec![7; 10_000]);
    let fat = unsigned(a, fat);
    let thin = unsigned(b, body(0, 1));
    admit(&env, fat.clone());
    admit(&env, thin.clone());

    let budget = fat.length() + thin.length();
    assert_eq!(env.pool.select(BASE_FEE, u64::MAX, budget).len(), 2);
    // One byte short: the fat one (higher tip) goes first, the thin one
    // no longer fits.
    let picked = env.pool.select(BASE_FEE, u64::MAX, budget - 1);
    assert_eq!(Env::ids(&picked), vec![(a, 0)]);
    // Too small for the fat one: it is skipped, the thin one still fits.
    let picked = env.pool.select(BASE_FEE, u64::MAX, fat.length() - 1);
    assert_eq!(Env::ids(&picked), vec![(b, 0)]);
    // The canonical size alone is not enough room: the RLP header counts.
    assert!(env.pool.select(BASE_FEE, u64::MAX, thin.encoded_len()).is_empty());
    assert_eq!(env.pool.select(BASE_FEE, u64::MAX, thin.length()).len(), 1);
}

#[test]
fn zero_budgets_select_nothing() {
    let env = pool();
    admit(&env, unsigned(addr(1), body(0, 1)));
    assert!(env.pool.select(BASE_FEE, 0, usize::MAX).is_empty());
    assert!(env.pool.select(BASE_FEE, u64::MAX, 0).is_empty());
    assert!(pool().pool.select(BASE_FEE, u64::MAX, usize::MAX).is_empty());
}

#[test]
fn select_does_not_remove_anything() {
    let env = pool();
    admit(&env, unsigned(addr(1), body(0, 1)));
    assert_eq!(env.pool.select(BASE_FEE, u64::MAX, usize::MAX).len(), 1);
    assert_eq!(env.pool.select(BASE_FEE, u64::MAX, usize::MAX).len(), 1);
    assert_eq!(env.pool.len(), 1);
}
