//! Replacement, per-sender limits, eviction and spam resistance.

use super::*;
use crate::PoolConfig;
use artex_interfaces::{PoolError, TxPool};
use artex_primitives::{Address, Bytes};

fn small_pool(max_txs: usize) -> Env {
    Env::unchecked(PoolConfig { max_txs, ..PoolConfig::default() })
}

// ------------------------------------------------------------- replacement

#[test]
fn replacement_needs_ten_percent_more_on_both_fees() {
    let env = Env::unchecked(PoolConfig::default());
    let s = addr(1);
    let old = unsigned(s, fees(0, 10 * GWEI, 100 * GWEI));
    admit(&env, old.clone());

    let cases = [
        (10_900_000_000, 110 * GWEI), // tip +9%
        (11 * GWEI, 109_900_000_000), // fee cap +9.9%
        (100 * GWEI, 100 * GWEI),     // fee cap unchanged
        (10 * GWEI, 200 * GWEI),      // tip unchanged
        (9 * GWEI, 200 * GWEI),       // tip lowered
    ];
    for (tip, max_fee) in cases {
        let attempt = unsigned(s, fees(0, tip, max_fee));
        assert_eq!(env.pool.insert(attempt), Err(PoolError::ReplacementUnderpriced));
    }
    assert_eq!(env.pool.get(&old.hash()), Some(old.clone()));

    let better = unsigned(s, fees(0, 11 * GWEI, 110 * GWEI));
    let hash = admit(&env, better.clone());
    assert_eq!(env.pool.len(), 1);
    assert_eq!(env.pool.get(&old.hash()), None);
    assert_eq!(env.pool.get(&hash), Some(better));
    assert_eq!(env.pool.total_bytes(), old.encoded_len());
}

#[test]
fn replacing_a_zero_tip_still_needs_a_higher_tip() {
    let env = Env::unchecked(PoolConfig::default());
    let s = addr(1);
    admit(&env, unsigned(s, fees(0, 0, 10 * GWEI)));
    let same_tip = unsigned(s, fees(0, 0, 20 * GWEI));
    assert_eq!(env.pool.insert(same_tip), Err(PoolError::ReplacementUnderpriced));
    admit(&env, unsigned(s, fees(0, 1, 20 * GWEI)));
}

#[test]
fn replacement_bump_is_configurable() {
    let env = Env::unchecked(PoolConfig { price_bump_percent: 50, ..PoolConfig::default() });
    let s = addr(1);
    admit(&env, unsigned(s, fees(0, 10 * GWEI, 10 * GWEI)));
    let plus_ten = unsigned(s, fees(0, 11 * GWEI, 11 * GWEI));
    assert_eq!(env.pool.insert(plus_ten), Err(PoolError::ReplacementUnderpriced));
    admit(&env, unsigned(s, fees(0, 15 * GWEI, 15 * GWEI)));
}

#[test]
fn replacing_a_queued_transaction_keeps_it_queued() {
    let env = Env::unchecked(PoolConfig::default());
    let s = addr(1);
    admit(&env, unsigned(s, body(0, 1)));
    admit(&env, unsigned(s, body(2, 1)));
    admit(&env, unsigned(s, fees(2, 5 * GWEI, 2 * MAX_FEE)));
    let content = env.pool.content_of(&s);
    assert_eq!(Env::ids(&content.pending), vec![(s, 0)]);
    assert_eq!(Env::ids(&content.queued), vec![(s, 2)]);
    assert_eq!(content.queued[0].tx.max_priority_fee_per_gas, 5 * GWEI);
}

// ------------------------------------------------------ per-sender limits

#[test]
fn queued_limit_per_sender() {
    let env = Env::unchecked(PoolConfig { max_queued_per_sender: 2, ..PoolConfig::default() });
    let s = addr(1);
    admit(&env, unsigned(s, body(5, 1)));
    admit(&env, unsigned(s, body(6, 1)));
    assert_eq!(env.pool.insert(unsigned(s, body(7, 1))), Err(PoolError::Full));
    assert_eq!(env.pool.queued_count(), 2);

    // A lower nonce is closer to executable: it displaces the highest one.
    admit(&env, unsigned(s, body(3, 1)));
    let queued: Vec<u64> = env.pool.content_of(&s).queued.iter().map(|t| t.tx.nonce).collect();
    assert_eq!(queued, vec![3, 5]);

    // Pending transactions do not count against the queued limit.
    for n in 0..3 {
        admit(&env, unsigned(s, body(n, 1)));
    }
    admit(&env, unsigned(s, body(4, 1)));
    assert_eq!(env.pool.pending_count(), 6);
    assert_eq!(env.pool.queued_count(), 0);
    admit(&env, unsigned(s, body(8, 1)));
    admit(&env, unsigned(s, body(9, 1)));
    assert_eq!(env.pool.queued_count(), 2);
}

#[test]
fn displaced_own_transactions_free_their_funds() {
    let env = Env::unchecked(PoolConfig { max_queued_per_sender: 2, ..PoolConfig::default() });
    let s = addr(1);
    let one = cost(&unsigned(s, body(0, 1)));
    env.storage.set_account(s, 0, one * artex_primitives::U256::from(2u64));
    admit(&env, unsigned(s, body(5, 1)));
    admit(&env, unsigned(s, body(6, 1)));
    // The balance covers two transactions; nonce 3 displaces nonce 6, so
    // the sender still owes at most two.
    admit(&env, unsigned(s, body(3, 1)));
    let queued: Vec<u64> = env.pool.content_of(&s).queued.iter().map(|t| t.tx.nonce).collect();
    assert_eq!(queued, vec![3, 5]);
}

// ---------------------------------------------------------------- eviction

#[test]
fn full_pool_refuses_newcomers_that_do_not_pay_more() {
    let env = small_pool(3);
    for i in 1..=3 {
        admit(&env, unsigned(addr(i), body(0, 5)));
    }
    assert_eq!(env.pool.insert(unsigned(addr(9), body(0, 5))), Err(PoolError::Full));
    assert_eq!(env.pool.insert(unsigned(addr(9), body(0, 4))), Err(PoolError::Full));
    assert_eq!(env.pool.len(), 3);
}

#[test]
fn full_pool_evicts_the_cheapest_highest_nonce_of_another_sender() {
    let env = small_pool(3);
    let (a, b, c, d) = (addr(1), addr(2), addr(3), addr(4));
    admit(&env, unsigned(a, body(0, 1)));
    admit(&env, unsigned(a, body(1, 9)));
    admit(&env, unsigned(b, body(0, 3)));

    // A0 pays least but is not a tail: evicting it would leave a gap.
    admit(&env, unsigned(c, body(0, 4)));
    let mut left = Env::ids(&env.pool.select(BASE_FEE, u64::MAX, usize::MAX));
    left.sort();
    assert_eq!(left, vec![(a, 0), (a, 1), (c, 0)]);

    // Tails are now A1 (9 gwei) and C0 (4 gwei): 2 gwei evicts nothing.
    assert_eq!(env.pool.insert(unsigned(d, body(0, 2))), Err(PoolError::Full));
    // 5 gwei evicts C0.
    admit(&env, unsigned(d, body(0, 5)));
    assert!(env.pool.content_of(&c).pending.is_empty());
    assert_eq!(env.pool.len(), 3);
}

#[test]
fn eviction_never_takes_the_newcomers_own_transactions() {
    let env = small_pool(2);
    let s = addr(1);
    admit(&env, unsigned(s, body(0, 1)));
    admit(&env, unsigned(s, body(1, 1)));
    assert_eq!(env.pool.insert(unsigned(s, body(2, 50))), Err(PoolError::Full));
    // A replacement needs no extra slot.
    admit(&env, unsigned(s, fees(1, 50 * GWEI, 2 * MAX_FEE)));
}

#[test]
fn unpayable_transactions_are_evicted_first() {
    let env = small_pool(2);
    // Cannot pay the base fee at all, despite a huge tip.
    admit(&env, unsigned(addr(1), fees(0, 50 * GWEI, u128::from(BASE_FEE) - 1)));
    admit(&env, unsigned(addr(2), fees(0, 0, MAX_FEE)));
    admit(&env, unsigned(addr(3), fees(0, 1, MAX_FEE)));
    assert!(env.pool.content_of(&addr(1)).pending.is_empty());
    assert_eq!(env.pool.len(), 2);
}

#[test]
fn byte_limit_evicts_until_the_newcomer_fits() {
    let small = unsigned(addr(1), body(0, 1)).encoded_len();
    let env = Env::unchecked(PoolConfig { max_bytes: 3 * small, ..PoolConfig::default() });
    for (i, tip) in [(1, 1), (2, 2), (3, 3)] {
        admit(&env, unsigned(addr(i), body(0, tip)));
    }
    let mut big = body(0, 10);
    big.input = Bytes::from(vec![1; small / 2]);
    let big = unsigned(addr(9), big);
    assert!(big.encoded_len() > small && big.encoded_len() < 2 * small);
    admit(&env, big);
    // Exactly the two cheapest had to go.
    assert_eq!(env.pool.len(), 2);
    assert!(env.pool.content_of(&addr(3)).pending.len() == 1);
    assert!(env.pool.total_bytes() <= 3 * small);

    // Too big to ever fit: refused, nothing evicted.
    let mut huge = body(0, 99);
    huge.input = Bytes::from(vec![1; 3 * small]);
    assert_eq!(env.pool.insert(unsigned(addr(8), huge)), Err(PoolError::Full));
    assert_eq!(env.pool.len(), 2);
}

#[test]
fn failed_eviction_changes_nothing() {
    // The newcomer needs two victims but outbids only one of them: the
    // insert fails and the one it could outbid survives.
    let small = unsigned(addr(1), body(0, 1)).encoded_len();
    let env = Env::unchecked(PoolConfig { max_bytes: 3 * small, ..PoolConfig::default() });
    for (i, tip) in [(1, 1), (2, 3), (3, 4)] {
        admit(&env, unsigned(addr(i), body(0, tip)));
    }
    let mut big = body(0, 2);
    big.input = Bytes::from(vec![1; small / 2]);
    assert_eq!(env.pool.insert(unsigned(addr(9), big)), Err(PoolError::Full));
    assert_eq!(env.pool.len(), 3);
    assert_eq!(env.pool.content_of(&addr(1)).pending.len(), 1);
}

#[test]
fn spam_from_one_sender_does_not_crowd_out_others() {
    let config = PoolConfig {
        max_txs: 12,
        max_txs_per_sender: 4,
        max_queued_per_sender: 2,
        ..PoolConfig::default()
    };
    let env = Env::unchecked(config);
    let honest: Vec<Address> = (1..=10).map(addr).collect();
    for a in &honest {
        admit(&env, unsigned(*a, body(0, 1)));
    }

    // The spammer outbids everyone and floods nonces, gaps and replacements.
    let spammer = addr(0xaa);
    for n in 0..200u64 {
        let _ = env.pool.insert(unsigned(spammer, body(n % 50, 10 + n as u128)));
    }
    let spam = env.pool.content_of(&spammer);
    assert!(spam.pending.len() + spam.queued.len() <= config.max_txs_per_sender);
    let honest_left = honest.iter().filter(|a| !env.pool.content_of(a).pending.is_empty()).count();
    assert!(honest_left >= config.max_txs - config.max_txs_per_sender, "{honest_left}");
    assert!(env.pool.len() <= config.max_txs);

    // A cheap spammer cannot evict anyone at all.
    let env = Env::unchecked(PoolConfig { max_txs: 10, ..config });
    for a in &honest {
        admit(&env, unsigned(*a, body(0, 5)));
    }
    for n in 0..50 {
        assert_eq!(env.pool.insert(unsigned(spammer, body(n % 4, 1))), Err(PoolError::Full));
    }
    assert_eq!(env.pool.len(), 10);

    // Honest transactions still make it into blocks.
    let picked = env.pool.select(BASE_FEE, u64::MAX, usize::MAX);
    assert_eq!(picked.len(), 10);
}

// ------------------------------------------------- queued (gapped) spam

/// Fill `env`'s pool with gapped transactions: nonces `1..=16` of each
/// attacker, whose nonce 0 never arrives. They can never execute, so the
/// attacker never pays for them, however high their declared fees.
fn flood_with_queued(env: &Env, attackers: std::ops::RangeInclusive<u8>, tip_gwei: u128) {
    for a in attackers {
        for n in 1..=16 {
            admit(env, unsigned(addr(a), body(n, tip_gwei)));
        }
    }
}

#[test]
fn queued_spam_cannot_lock_pending_transactions_out_of_a_full_pool() {
    // PoC: two attackers fill the whole pool with never-executable
    // transactions declaring a huge tip. Before the fix, every honest
    // transaction paying less was refused with `Full`, for free.
    let env = small_pool(32);
    flood_with_queued(&env, 0xa1..=0xa2, 500);
    assert_eq!((env.pool.len(), env.pool.queued_count()), (32, 32));

    let honest = admit(&env, unsigned(addr(1), body(0, 2)));
    assert_eq!(env.pool.len(), 32);
    assert_eq!(env.pool.queued_count(), 31, "a queued transaction made room");
    let picked = env.pool.select(BASE_FEE, u64::MAX, usize::MAX);
    assert_eq!(picked.iter().map(|t| t.hash()).collect::<Vec<_>>(), vec![honest]);
    // The victim was an attacker's highest nonce: no gap was created.
    let victim = env.pool.content_of(&addr(0xa2));
    assert_eq!(victim.queued.len(), 15);
    assert!(victim.queued.iter().all(|t| t.tx.nonce <= 15));
}

#[test]
fn queued_transactions_never_evict_pending_ones() {
    // PoC: honest pending transactions fill the pool; gapped transactions
    // declaring a far higher tip used to evict them.
    let env = small_pool(4);
    for i in 1..=4 {
        admit(&env, unsigned(addr(i), body(0, 1)));
    }
    assert_eq!(env.pool.insert(unsigned(addr(0xa1), body(1, 500))), Err(PoolError::Full));
    assert_eq!(env.pool.pending_count(), 4);

    // Among queued transactions the usual fee rule still applies.
    let env = small_pool(2);
    admit(&env, unsigned(addr(0xa1), body(1, 5)));
    admit(&env, unsigned(addr(0xa2), body(1, 5)));
    assert_eq!(env.pool.insert(unsigned(addr(0xa3), body(1, 5))), Err(PoolError::Full));
    admit(&env, unsigned(addr(0xa3), body(1, 6)));
    assert_eq!(env.pool.queued_count(), 2);
}

#[test]
fn pending_newcomer_evicts_queued_before_cheaper_pending() {
    let env = small_pool(3);
    admit(&env, unsigned(addr(1), body(0, 1))); // pending, cheapest
    admit(&env, unsigned(addr(2), body(0, 3))); // pending
    admit(&env, unsigned(addr(0xa1), body(1, 50))); // queued, priciest
    admit(&env, unsigned(addr(3), body(0, 2)));
    assert_eq!(env.pool.queued_count(), 0);
    assert_eq!(env.pool.pending_count(), 3);
    assert!(env.pool.content_of(&addr(0xa1)).queued.is_empty());
}

#[test]
fn filling_a_gap_counts_as_pending_for_eviction() {
    // The newcomer closes its sender's gap, so it is executable and may
    // evict another sender's queued transaction.
    let env = small_pool(3);
    let s = addr(1);
    admit(&env, unsigned(s, body(1, 1)));
    admit(&env, unsigned(addr(0xa1), body(1, 50)));
    admit(&env, unsigned(addr(0xa2), body(1, 50)));
    admit(&env, unsigned(s, body(0, 1)));
    assert_eq!(Env::ids(&env.pool.content_of(&s).pending), vec![(s, 0), (s, 1)]);
    assert_eq!(env.pool.queued_count(), 1);
}
