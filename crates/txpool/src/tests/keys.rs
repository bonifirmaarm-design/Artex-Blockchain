//! An account's first transaction registers its key; later ones omit it.
//! Keyless follow-ups may arrive while the registration is still pooled.

use super::*;
use crate::PoolConfig;
use artex_interfaces::{PoolError, TxPool};

fn invalid(result: Result<artex_primitives::TxHash, PoolError>) -> String {
    match result {
        Err(PoolError::Invalid(reason)) => reason,
        other => panic!("expected Invalid, got {other:?}"),
    }
}

fn pool() -> Env {
    Env::new(PoolConfig::default())
}

#[test]
fn keyless_follow_up_is_validated_with_the_pending_key() {
    let env = pool();
    let alice = key(1);
    admit(&env, signed(&alice, body(0, 1), true));
    let follow_up = signed(&alice, body(1, 1), false);
    let hash = admit(&env, follow_up.clone());

    // The executor saw a copy with the key attached...
    let seen = env.executor.seen.lock().unwrap().clone();
    assert_eq!(seen.last(), Some(&(alice.address(), 1, true)));
    // ...but the pool keeps the transaction exactly as submitted.
    assert_eq!(env.pool.get(&hash), Some(follow_up));
    assert_eq!(env.pool.pending_count(), 2);
    assert_eq!(env.pool.select(BASE_FEE, u64::MAX, usize::MAX).len(), 2);
}

#[test]
fn keyless_transaction_without_any_key_is_rejected() {
    let env = pool();
    let alice = key(1);
    assert_eq!(invalid(env.pool.insert(signed(&alice, body(0, 1), false))), "no public key");
    // A pending key of *another* sender does not help.
    admit(&env, signed(&key(2), body(0, 1), true));
    assert_eq!(invalid(env.pool.insert(signed(&alice, body(0, 1), false))), "no public key");
}

#[test]
fn pending_key_must_come_from_a_lower_nonce() {
    let env = pool();
    let alice = key(1);
    // The key travels with nonce 1, so nonce 0 cannot rely on it.
    admit(&env, signed(&alice, body(1, 1), true));
    assert_eq!(invalid(env.pool.insert(signed(&alice, body(0, 1), false))), "no public key");
}

#[test]
fn forged_follow_up_is_rejected() {
    let env = pool();
    let alice = key(1);
    admit(&env, signed(&alice, body(0, 1), true));
    // Mallory signs a body and claims to be Alice, relying on her pending key.
    let mut forged = signed(&key(66), body(1, 1), false);
    forged.from = alice.address();
    let reason = invalid(env.pool.insert(forged));
    assert!(reason.contains("pending key"), "{reason}");
    assert_eq!(env.pool.len(), 1);
}

#[test]
fn key_registration_cannot_be_replaced_by_a_keyless_transaction() {
    let env = pool();
    let alice = key(1);
    admit(&env, signed(&alice, body(0, 1), true));
    admit(&env, signed(&alice, body(1, 1), false));
    // Replacing nonce 0 without the key would strand nonce 1 forever.
    let keyless = signed(&alice, fees(0, 5 * GWEI, 2 * MAX_FEE), false);
    assert_eq!(invalid(env.pool.insert(keyless)), "no public key");
    // Replacing it with another key-carrying version is fine.
    admit(&env, signed(&alice, fees(0, 5 * GWEI, 2 * MAX_FEE), true));
    assert_eq!(env.pool.pending_count(), 2);
}

#[test]
fn keyless_transaction_is_accepted_once_the_key_is_registered() {
    let env = pool();
    let alice = key(1);
    env.storage.register_key(alice.address(), alice.public_key());
    admit(&env, signed(&alice, body(0, 1), false));
    let seen = env.executor.seen.lock().unwrap().clone();
    assert_eq!(seen.last(), Some(&(alice.address(), 0, false)), "no key attached");
}

#[test]
fn follow_up_survives_the_registration_reaching_the_chain() {
    let env = pool();
    let alice = key(1);
    let first = signed(&alice, body(0, 1), true);
    admit(&env, first.clone());
    admit(&env, signed(&alice, body(1, 1), false));
    env.commit(&[first]);
    let content = env.pool.content_of(&alice.address());
    assert_eq!(content.pending.len(), 1);
    assert_eq!(content.pending[0].tx.nonce, 1);
    // And more keyless transactions now validate against the stored key.
    admit(&env, signed(&alice, body(2, 1), false));
}

#[test]
fn pending_key_validation_over_estimates_intrinsic_gas() {
    // Validated as if it registered the key itself, a follow-up with a gas
    // limit sized for a keyless transaction is refused for now: safe, but
    // the wallet must retry once the registration is on-chain.
    let env = pool();
    let alice = key(1);
    let first = signed(&alice, body(0, 1), true);
    admit(&env, first.clone());
    let mut tight = body(1, 1);
    tight.gas_limit = INTRINSIC;
    let tight = signed(&alice, tight, false);
    assert_eq!(invalid(env.pool.insert(tight.clone())), "intrinsic gas too low");

    env.commit(&[first]);
    admit(&env, tight);
}

#[test]
fn follow_up_is_refused_if_the_registration_left_the_pool() {
    // The chain used the registration's nonce without registering the key
    // and the pool has not been told yet (a race with a block, or an
    // inconsistent chain). Validation still finds the stale registration,
    // but the re-check under the lock sees it pruned and refuses.
    let env = pool();
    let alice = key(1);
    admit(&env, signed(&alice, body(0, 1), true));
    env.storage.set_account(alice.address(), 1, artex_primitives::ONE_COIN);
    let reason = invalid(env.pool.insert(signed(&alice, body(1, 1), false)));
    assert!(reason.contains("left the pool"), "{reason}");
    assert_eq!(env.pool.len(), 0, "the stale registration was pruned too");
}
