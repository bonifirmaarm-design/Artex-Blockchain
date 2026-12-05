//! Smoke test: inserts, selections and commits from several threads.

use super::*;
use crate::PoolConfig;
use artex_interfaces::TxPool;
use std::sync::atomic::{AtomicBool, Ordering};

#[test]
fn concurrent_inserts_selects_and_commits_stay_consistent() {
    const WRITERS: u8 = 4;
    const PER_WRITER: u64 = 40;
    let env = Env::unchecked(PoolConfig { max_txs: 100, ..PoolConfig::default() });
    let done = AtomicBool::new(false);

    std::thread::scope(|s| {
        let writers: Vec<_> = (0..WRITERS)
            .map(|w| {
                let env = &env;
                s.spawn(move || {
                    // Each writer owns two senders and interleaves them,
                    // with some nonces out of order and some duplicates.
                    for n in 0..PER_WRITER {
                        for from in [addr(2 * w + 1), addr(2 * w + 2)] {
                            let nonce = if n % 5 == 4 { n - 2 } else { n };
                            let _ =
                                env.pool.insert(unsigned(from, body(nonce, 1 + (n % 7) as u128)));
                        }
                    }
                })
            })
            .collect();
        // Readers.
        s.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                let picked = env.pool.select(BASE_FEE, 2_000_000, usize::MAX);
                assert!(picked.iter().map(|t| t.tx.gas_limit).sum::<u64>() <= 2_000_000);
                let _ = (env.pool.len(), env.pool.pending_count(), env.pool.queued_count());
                for t in picked.iter().take(3) {
                    let _ = env.pool.get(&t.hash());
                }
            }
        });
        // A proposer committing blocks of what it selects.
        s.spawn(|| {
            for _ in 0..30 {
                let picked = env.pool.select(BASE_FEE, 5 * GAS, usize::MAX);
                env.commit(&picked);
            }
        });
        for w in writers {
            w.join().unwrap();
        }
        done.store(true, Ordering::Relaxed);
    });

    // Bookkeeping is consistent and nothing stale survived.
    let mut total = 0;
    for i in 1..=2 * WRITERS {
        let from = addr(i);
        let account = env.storage.account(&from);
        let content = env.pool.content_of(&from);
        for (k, t) in content.pending.iter().enumerate() {
            assert_eq!(t.tx.nonce, account.nonce + k as u64);
        }
        assert!(content.queued.iter().all(|t| t.tx.nonce > account.nonce));
        total += content.pending.len() + content.queued.len();
    }
    assert_eq!(total, env.pool.len());
    assert_eq!(env.pool.len(), env.pool.pending_count() + env.pool.queued_count());
    assert!(env.pool.len() <= 100);

    // The pool still works afterwards.
    let left = env.pool.select(BASE_FEE, u64::MAX, usize::MAX);
    env.commit(&left);
    assert_eq!(env.pool.pending_count(), 0);
}
