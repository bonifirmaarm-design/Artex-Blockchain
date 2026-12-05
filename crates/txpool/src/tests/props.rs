//! Property tests: `select` keeps nonce order, budgets and the base fee;
//! the pool keeps its limits under random traffic.

use super::*;
use crate::PoolConfig;
use alloy_rlp::Encodable;
use artex_interfaces::TxPool;
use artex_primitives::{Address, Bytes, SignedTransaction, Transaction, TxKind, U256};
use proptest::collection::vec;
use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

const SENDERS: u8 = 4;

/// A random transaction from one of a few senders.
#[derive(Debug, Clone)]
struct Spec {
    sender: u8,
    nonce: u64,
    tip_gwei: u128,
    max_fee_gwei: u128,
    gas: u64,
    input: usize,
}

fn spec() -> impl Strategy<Value = Spec> {
    (0..SENDERS, 0u64..8, 0u128..20, 1u128..40, 21_000u64..300_000, 0usize..3_000).prop_map(
        |(sender, nonce, tip_gwei, max_fee_gwei, gas, input)| Spec {
            sender,
            nonce,
            tip_gwei,
            max_fee_gwei,
            gas,
            input,
        },
    )
}

fn sender(i: u8) -> Address {
    addr(i + 1)
}

fn build(s: &Spec) -> SignedTransaction {
    unsigned(
        sender(s.sender),
        Transaction {
            chain_id: CHAIN,
            nonce: s.nonce,
            max_priority_fee_per_gas: s.tip_gwei * GWEI,
            max_fee_per_gas: s.max_fee_gwei * GWEI,
            gas_limit: s.gas,
            to: TxKind::Call(Address::repeat_byte(0xee)),
            value: U256::from(1u64),
            input: Bytes::from(vec![0xab; s.input]),
        },
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn select_keeps_nonce_order_budgets_and_base_fee(
        account_nonces in vec(0u64..3, SENDERS as usize),
        specs in vec(spec(), 0..40),
        base_fee_gwei in 1u64..40,
        gas_limit in 0u64..1_500_000,
        max_bytes in 0usize..60_000,
    ) {
        let env = Env::unchecked(PoolConfig::default());
        for (i, n) in account_nonces.iter().enumerate() {
            env.storage.set_account(sender(i as u8), *n, artex_primitives::ONE_COIN);
        }
        for s in &specs {
            let _ = env.pool.insert(build(s));
        }
        let base_fee = base_fee_gwei * GWEI as u64;
        let selected = env.pool.select(base_fee, gas_limit, max_bytes);

        // Budgets.
        let gas: u64 = selected.iter().map(|t| t.tx.gas_limit).sum();
        let bytes: usize = selected.iter().map(|t| t.length()).sum();
        prop_assert!(gas <= gas_limit, "gas {} > {}", gas, gas_limit);
        prop_assert!(bytes <= max_bytes, "bytes {} > {}", bytes, max_bytes);

        // Base fee.
        for t in &selected {
            prop_assert!(t.tx.max_fee_per_gas >= u128::from(base_fee));
        }

        // Nonce order: each sender's selection is exactly account nonce,
        // +1, +2, … in output order (so nothing queued, nothing skipped).
        let mut next: BTreeMap<Address, u64> = (0..SENDERS)
            .map(|i| (sender(i), account_nonces[i as usize]))
            .collect();
        let mut hashes = BTreeSet::new();
        for t in &selected {
            let expected = next.get_mut(&t.from).unwrap();
            prop_assert_eq!(t.tx.nonce, *expected);
            *expected += 1;
            prop_assert!(hashes.insert(t.hash()), "duplicate");
            let pooled = env.pool.get(&t.hash());
            prop_assert_eq!(pooled.as_ref(), Some(t));
        }

        // Greedy maximality: whatever comes next for a sender either cannot
        // pay the base fee or does not fit the budget that is left.
        let (gas_left, bytes_left) = (gas_limit - gas, max_bytes - bytes);
        for (s, n) in &next {
            let content = env.pool.content_of(s);
            if let Some(t) = content.pending.iter().find(|t| t.tx.nonce == *n) {
                let pays = t.tx.max_fee_per_gas >= u128::from(base_fee);
                prop_assert!(
                    !pays || t.tx.gas_limit > gas_left || t.length() > bytes_left,
                    "left out a transaction that pays and fits"
                );
            }
        }
    }

    #[test]
    fn limits_hold_under_random_traffic(ops in vec(op(), 0..60)) {
        let config = PoolConfig {
            max_txs: 8,
            max_bytes: 40_000,
            max_txs_per_sender: 4,
            max_queued_per_sender: 2,
            price_bump_percent: 10,
        };
        let env = Env::unchecked(config);
        // Each sender can afford only a few of its transactions.
        env.storage.set_default_balance(U256::from(30_000_000_000_000_000u64));
        for op in ops {
            match op {
                Op::Insert(s) => {
                    let tx = build(&s);
                    let others_pending: Vec<_> = (0..SENDERS)
                        .map(sender)
                        .filter(|a| *a != tx.from)
                        .flat_map(|a| env.pool.content_of(&a).pending)
                        .map(|t| t.hash())
                        .collect();
                    if env.pool.insert(tx.clone()).is_ok()
                        && env.pool.content_of(&tx.from).queued.contains(&tx)
                    {
                        for h in &others_pending {
                            prop_assert!(
                                env.pool.get(h).is_some(),
                                "a queued newcomer evicted a pending transaction"
                            );
                        }
                    }
                }
                Op::Commit { count, base_fee_gwei } => {
                    let base_fee = base_fee_gwei * GWEI as u64;
                    let picked = env.pool.select(base_fee, u64::MAX, usize::MAX);
                    env.commit(&picked[..count.min(picked.len())]);
                }
            }
            check_invariants(&env, &config)?;
        }
    }
}

#[derive(Debug, Clone)]
enum Op {
    Insert(Spec),
    Commit { count: usize, base_fee_gwei: u64 },
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        5 => spec().prop_map(Op::Insert),
        1 => (0usize..6, 1u64..10).prop_map(|(count, base_fee_gwei)| Op::Commit { count, base_fee_gwei }),
    ]
}

fn check_invariants(env: &Env, config: &PoolConfig) -> Result<(), TestCaseError> {
    let pool = &env.pool;
    prop_assert!(pool.len() <= config.max_txs);
    prop_assert!(pool.total_bytes() <= config.max_bytes);
    prop_assert_eq!(pool.len(), pool.pending_count() + pool.queued_count());

    let (mut count, mut bytes) = (0, 0);
    for i in 0..SENDERS {
        let s = sender(i);
        let content = pool.content_of(&s);
        let account = env.storage.account(&s);
        prop_assert!(content.pending.len() + content.queued.len() <= config.max_txs_per_sender);
        prop_assert!(content.queued.len() <= config.max_queued_per_sender);
        for (k, t) in content.pending.iter().enumerate() {
            prop_assert_eq!(t.tx.nonce, account.nonce + k as u64);
        }
        let first_gap = account.nonce + content.pending.len() as u64;
        prop_assert!(content.queued.iter().all(|t| t.tx.nonce > first_gap));
        prop_assert!(content.queued.windows(2).all(|w| w[0].tx.nonce < w[1].tx.nonce));
        let total_cost = content.pending.iter().chain(&content.queued).map(cost).sum::<U256>();
        prop_assert!(total_cost <= account.balance, "pooled cost exceeds the balance");
        for t in content.pending.iter().chain(&content.queued) {
            count += 1;
            bytes += t.encoded_len();
            prop_assert!(pool.get(&t.hash()).is_some());
        }
    }
    prop_assert_eq!(count, pool.len());
    prop_assert_eq!(bytes, pool.total_bytes());
    Ok(())
}
