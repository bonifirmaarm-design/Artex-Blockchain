//! Gaps and promotion, and cleanup after committed blocks.

use super::*;
use crate::PoolConfig;
use artex_interfaces::{PoolError, TxPool};
use artex_primitives::U256;

fn pool() -> Env {
    Env::unchecked(PoolConfig::default())
}

fn nonces(txs: &[artex_primitives::SignedTransaction]) -> Vec<u64> {
    txs.iter().map(|t| t.tx.nonce).collect()
}

#[test]
fn filling_a_gap_promotes_queued_transactions() {
    let env = pool();
    let a = addr(1);
    admit(&env, unsigned(a, body(0, 1)));
    admit(&env, unsigned(a, body(2, 1)));
    admit(&env, unsigned(a, body(3, 1)));
    assert_eq!((env.pool.pending_count(), env.pool.queued_count()), (1, 2));
    let content = env.pool.content_of(&a);
    assert_eq!((nonces(&content.pending), nonces(&content.queued)), (vec![0], vec![2, 3]));

    admit(&env, unsigned(a, body(1, 1)));
    assert_eq!((env.pool.pending_count(), env.pool.queued_count()), (4, 0));
    assert_eq!(nonces(&env.pool.select(BASE_FEE, u64::MAX, usize::MAX)), vec![0, 1, 2, 3]);
}

#[test]
fn pending_nonce_counts_only_consecutive_transactions() {
    let env = pool();
    let a = addr(1);
    assert_eq!(env.pool.pending_nonce(&a), None);
    admit(&env, unsigned(a, body(1, 1)));
    assert_eq!(env.pool.pending_nonce(&a), None, "a gapped transaction is not executable");
    admit(&env, unsigned(a, body(0, 1)));
    admit(&env, unsigned(a, body(3, 1)));
    assert_eq!(env.pool.pending_nonce(&a), Some(2));
    let picked = env.pool.select(BASE_FEE, u64::MAX, usize::MAX);
    env.commit(&picked[..2]);
    assert_eq!(env.pool.pending_nonce(&a), None, "nonce 3 still waits for 2");
}

#[test]
fn block_removes_included_transactions() {
    let env = pool();
    let (a, b) = (addr(1), addr(2));
    for n in 0..3 {
        admit(&env, unsigned(a, body(n, 1)));
    }
    admit(&env, unsigned(b, body(0, 1)));
    let picked = env.pool.select(BASE_FEE, 3 * GAS, usize::MAX);
    assert_eq!(picked.len(), 3);
    env.commit(&picked);

    assert_eq!(env.pool.len(), 1);
    for tx in &picked {
        assert_eq!(env.pool.get(&tx.hash()), None);
    }
    let left = env.pool.select(BASE_FEE, u64::MAX, usize::MAX);
    assert_eq!(left.len(), 1);
    assert_eq!(env.pool.pending_count(), 1);
}

#[test]
fn block_promotes_queued_transactions_when_the_gap_closes_on_chain() {
    let env = pool();
    let a = addr(1);
    admit(&env, unsigned(a, body(1, 1)));
    admit(&env, unsigned(a, body(2, 1)));
    assert_eq!(env.pool.queued_count(), 2);
    assert!(env.pool.select(BASE_FEE, u64::MAX, usize::MAX).is_empty());

    // Nonce 0 reached the chain through another node's pool.
    env.commit(&[unsigned(a, body(0, 7))]);
    assert_eq!((env.pool.pending_count(), env.pool.queued_count()), (2, 0));
    assert_eq!(nonces(&env.pool.select(BASE_FEE, u64::MAX, usize::MAX)), vec![1, 2]);
}

#[test]
fn block_drops_stale_nonces_even_with_other_hashes() {
    let env = pool();
    let (a, b) = (addr(1), addr(2));
    admit(&env, unsigned(a, body(0, 1)));
    admit(&env, unsigned(a, body(1, 1)));
    admit(&env, unsigned(b, body(0, 1)));
    // A different version of A0 and A1 got included elsewhere.
    env.commit(&[unsigned(a, body(0, 5)), unsigned(a, body(1, 5))]);
    assert!(env.pool.content_of(&a).pending.is_empty());
    assert_eq!(env.pool.len(), 1, "B is untouched");
}

#[test]
fn block_drops_what_the_balance_no_longer_covers() {
    let env = pool();
    let a = addr(1);
    let one = cost(&unsigned(a, body(0, 1)));
    env.storage.set_account(a, 0, one * U256::from(3u64));
    for n in 0..3 {
        admit(&env, unsigned(a, body(n, 1)));
    }
    // Another version of A0 moved more value than the pooled one would
    // have: A1 still fits the remaining balance, A2 no longer does.
    let mut costly = body(0, 1);
    costly.value += one / U256::from(2u64);
    env.commit(&[unsigned(a, costly)]);
    assert_eq!(nonces(&env.pool.content_of(&a).pending), vec![1]);
    assert_eq!(env.pool.len(), 1);
}

#[test]
fn block_drops_keyless_transactions_left_without_a_key() {
    // Defensive path: state shows the sender moved on without its key
    // registered (an inconsistent chain); keyless transactions with no
    // key-carrying predecessor are dropped.
    let env = pool();
    env.storage.set_keys_by_default(false);
    let (a, b) = (addr(1), addr(2));
    admit(&env, unsigned(a, body(1, 1)));
    admit(&env, unsigned(a, body(2, 1)));
    admit(&env, unsigned(b, body(1, 1)));
    env.commit(&[unsigned(a, body(0, 1))]);
    assert_eq!(env.pool.len(), 1);

    // A key attached in the block itself counts even if state lags behind
    // (the node notified the pool before committing storage).
    let mut carrier = unsigned(b, body(0, 1));
    carrier.public_key = Some(key(2).public_key());
    let block = artex_primitives::Block {
        header: env.storage.apply(&[]).header,
        signature: artex_crypto::Signature::from_bytes(&[0; artex_crypto::SIGNATURE_LEN]).unwrap(),
        transactions: vec![carrier],
    };
    env.pool.on_block_committed(&block);
    assert_eq!(nonces(&env.pool.content_of(&b).pending), vec![1]);
}

#[test]
fn block_survives_unreadable_state() {
    let env = pool();
    let a = addr(1);
    for n in 0..3 {
        admit(&env, unsigned(a, body(n, 1)));
    }
    let included = env.pool.select(BASE_FEE, GAS, usize::MAX);
    let block = env.storage.apply(&included);
    env.storage.set_failing(true);
    env.pool.on_block_committed(&block);
    env.storage.set_failing(false);
    // The block alone proves nonce 0 is used.
    assert_eq!(nonces(&env.pool.content_of(&a).pending), vec![1, 2]);
}

#[test]
fn block_with_unknown_transactions_is_harmless() {
    let env = pool();
    admit(&env, unsigned(addr(1), body(0, 1)));
    env.commit(&[unsigned(addr(2), body(0, 1))]);
    env.commit(&[]);
    assert_eq!(env.pool.len(), 1);
}

#[test]
fn committing_the_same_block_twice_is_harmless() {
    let env = pool();
    let a = addr(1);
    admit(&env, unsigned(a, body(0, 1)));
    admit(&env, unsigned(a, body(1, 1)));
    let picked = env.pool.select(BASE_FEE, GAS, usize::MAX);
    let block = env.storage.apply(&picked);
    env.pool.on_block_committed(&block);
    env.pool.on_block_committed(&block);
    assert_eq!(nonces(&env.pool.content_of(&a).pending), vec![1]);
}

#[test]
fn insert_notices_a_chain_that_moved_without_notification() {
    let env = pool();
    let a = addr(1);
    admit(&env, unsigned(a, body(0, 1)));
    admit(&env, unsigned(a, body(1, 1)));
    // The chain moved on but the pool was not told yet.
    env.storage.apply(&[unsigned(a, body(0, 9)), unsigned(a, body(1, 9))]);
    match env.pool.insert(unsigned(a, fees(1, 50 * GWEI, 2 * MAX_FEE))) {
        Err(PoolError::Invalid(_)) => {}
        other => panic!("stale nonce admitted: {other:?}"),
    }
    admit(&env, unsigned(a, body(2, 1)));
    // Inserting for the sender pruned what the chain already used.
    let content = env.pool.content_of(&a);
    assert_eq!((nonces(&content.pending), content.queued.len()), (vec![2], 0));
    assert_eq!(env.pool.len(), 1);
}
