//! Admission: every `PoolError`, and the cumulative-balance rule.

use super::*;
use crate::PoolConfig;
use artex_interfaces::{PoolError, TxPool};
use artex_primitives::{Bytes, MAX_TX_SIZE_BYTES, U256};

fn invalid(result: Result<artex_primitives::TxHash, PoolError>) -> String {
    match result {
        Err(PoolError::Invalid(reason)) => reason,
        other => panic!("expected Invalid, got {other:?}"),
    }
}

#[test]
fn accepts_a_valid_transaction() {
    let env = Env::new(PoolConfig::default());
    let tx = signed(&key(1), body(0, 2), true);
    let hash = admit(&env, tx.clone());
    assert_eq!(hash, tx.hash());
    assert_eq!(env.pool.get(&hash), Some(tx));
    assert_eq!(env.pool.len(), 1);
    assert_eq!(env.pool.total_bytes(), env.pool.get(&hash).unwrap().encoded_len());
}

#[test]
fn rejects_oversized_transactions() {
    let env = Env::unchecked(PoolConfig::default());
    let mut t = body(0, 1);
    t.input = Bytes::from(vec![0xab; MAX_TX_SIZE_BYTES]);
    let tx = unsigned(addr(1), t);
    let size = tx.encoded_len();
    assert!(size > MAX_TX_SIZE_BYTES);
    assert_eq!(env.pool.insert(tx), Err(PoolError::TooLarge(size)));
    assert!(env.executor.seen.lock().unwrap().is_empty(), "size is checked before validation");
}

#[test]
fn accepts_a_transaction_exactly_at_the_size_limit() {
    let env = Env::unchecked(PoolConfig::default());
    let mut input_len = MAX_TX_SIZE_BYTES - 4_000;
    let tx = loop {
        let mut t = body(0, 1);
        t.input = Bytes::from(vec![0xab; input_len]);
        let tx = unsigned(addr(1), t);
        match tx.encoded_len() {
            MAX_TX_SIZE_BYTES => break tx,
            len => input_len = input_len + MAX_TX_SIZE_BYTES - len,
        }
    };
    admit(&env, tx);
}

#[test]
fn rejects_duplicates() {
    let env = Env::new(PoolConfig::default());
    let tx = signed(&key(1), body(0, 2), true);
    admit(&env, tx.clone());
    assert_eq!(env.pool.insert(tx), Err(PoolError::AlreadyKnown));
    assert_eq!(env.executor.seen.lock().unwrap().len(), 1, "duplicates skip validation");
}

#[test]
fn rejects_what_the_executor_rejects() {
    let env = Env::new(PoolConfig::default());
    let alice = key(1);

    let mut wrong_chain = body(0, 1);
    wrong_chain.chain_id = 1;
    assert_eq!(invalid(env.pool.insert(signed(&alice, wrong_chain, true))), "wrong chain id");

    // Mallory signs, but claims to be Alice and attaches her own key.
    let mut forged = signed(&key(66), body(0, 1), true);
    forged.from = alice.address();
    assert_eq!(invalid(env.pool.insert(forged)), "bad signature");

    let no_key = signed(&alice, body(0, 1), false);
    assert_eq!(invalid(env.pool.insert(no_key)), "no public key");

    let mut low_gas = body(0, 1);
    low_gas.gas_limit = INTRINSIC + KEY_GAS - 1;
    assert_eq!(invalid(env.pool.insert(signed(&alice, low_gas, true))), "intrinsic gas too low");

    env.storage.set_account(alice.address(), 5, U256::from(10u64).pow(U256::from(20u64)));
    assert_eq!(invalid(env.pool.insert(signed(&alice, body(3, 1), true))), "nonce too low");

    env.storage.set_account(alice.address(), 0, U256::from(1u64));
    assert_eq!(invalid(env.pool.insert(signed(&alice, body(0, 1), true))), "insufficient funds");

    assert!(env.pool.is_empty());
}

#[test]
fn rejects_a_gas_limit_above_the_block_gas_limit() {
    let env = Env::unchecked(PoolConfig::default());
    let mut t = body(0, 1);
    t.gas_limit = BLOCK_GAS_LIMIT + 1;
    let reason = invalid(env.pool.insert(unsigned(addr(1), t)));
    assert!(reason.contains("block gas limit"), "{reason}");
}

#[test]
fn rejects_an_overflowing_maximum_cost() {
    let env = Env::unchecked(PoolConfig::default());
    let mut t = body(0, 1);
    t.value = U256::MAX;
    assert_eq!(invalid(env.pool.insert(unsigned(addr(1), t))), "maximum cost overflows");
}

#[test]
fn storage_failure_is_reported_as_invalid() {
    let env = Env::unchecked(PoolConfig::default());
    env.storage.set_failing(true);
    let reason = invalid(env.pool.insert(unsigned(addr(1), body(0, 1))));
    assert!(reason.contains("state unavailable"), "{reason}");
    env.storage.set_failing(false);
    admit(&env, unsigned(addr(1), body(0, 1)));
}

#[test]
fn sender_balance_must_cover_all_its_pooled_transactions() {
    let env = Env::unchecked(PoolConfig::default());
    let sender = addr(1);
    let one = cost(&unsigned(sender, body(0, 1)));
    // Enough for three transactions, not four. Each alone is affordable, so
    // only the pool's own cumulative check can catch the fourth.
    env.storage.set_account(sender, 0, one * U256::from(3u64) + U256::from(1u64));
    for n in 0..3 {
        admit(&env, unsigned(sender, body(n, 1)));
    }
    let reason = invalid(env.pool.insert(unsigned(sender, body(3, 1))));
    assert!(reason.contains("insufficient funds"), "{reason}");
    assert_eq!(env.pool.len(), 3);

    // Other senders are unaffected.
    admit(&env, unsigned(addr(2), body(0, 1)));
}

#[test]
fn cumulative_check_counts_a_replacement_only_once() {
    let env = Env::unchecked(PoolConfig::default());
    let sender = addr(1);
    let old = unsigned(sender, fees(0, 10 * GWEI, 50 * GWEI));
    let newer = unsigned(sender, fees(0, 11 * GWEI, 55 * GWEI));
    // Room for the old and the replacement separately, not together.
    env.storage.set_account(sender, 0, cost(&newer) + U256::from(1u64));
    admit(&env, old.clone());
    admit(&env, newer);
    assert_eq!(env.pool.len(), 1);
    assert_eq!(env.pool.get(&old.hash()), None);
}

#[test]
fn rejects_nonces_beyond_the_sender_limit() {
    let config = PoolConfig { max_txs_per_sender: 4, ..PoolConfig::default() };
    let env = Env::unchecked(config);
    let sender = addr(1);
    for n in 0..4 {
        admit(&env, unsigned(sender, body(n, 1)));
    }
    let reason = invalid(env.pool.insert(unsigned(sender, body(4, 1))));
    assert!(reason.contains("too far ahead"), "{reason}");
    // A far-future nonce is refused even with free slots.
    let reason = invalid(env.pool.insert(unsigned(addr(2), body(4, 1))));
    assert!(reason.contains("too far ahead"), "{reason}");

    // Once the chain moves on, the window moves with it.
    env.commit(&env.pool.select(BASE_FEE, GAS, usize::MAX));
    admit(&env, unsigned(sender, body(4, 1)));
}
