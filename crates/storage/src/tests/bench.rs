//! Benchmark-style test: the cost of a block must follow the block, not
//! the size of the state.
//!
//! Builds a state of 100k accounts and 100k key-registry slots, then
//! commits 100 blocks of 10 changes each (5 new accounts registering a key,
//! 5 balance changes of existing accounts) and reports the time per block
//! of `state_root_with` (the proposer's dry run) and of `commit`.

use super::*;
use std::time::{Duration, Instant};

const ACCOUNTS: u64 = 100_000;
const REGISTRY_SLOTS: u64 = 100_000;
const CHUNK: u64 = 10_000;
const BLOCKS: u64 = 100;
const NEW_PER_BLOCK: u64 = 5;
const UPDATES_PER_BLOCK: u64 = 5;

fn filler_address(i: u64) -> Address {
    let mut a = [0u8; 20];
    a[0] = 0xaa;
    a[12..].copy_from_slice(&i.to_be_bytes());
    Address::from(a)
}

/// Commit already-expanded changes, bypassing the registry write guard:
/// only used to build a large registry quickly.
fn commit_raw(store: &Store, changes: &StateChanges) {
    let root = store.root_effective(changes).unwrap();
    let (block, cert, receipts) = super::audit::make_block_with_root(store, root);
    store.commit_effective(&block, &cert, &receipts, changes).unwrap();
}

fn stats(name: &str, mut samples: Vec<Duration>) {
    samples.sort();
    let total: Duration = samples.iter().sum();
    let n = u32::try_from(samples.len()).unwrap();
    println!(
        "{name}: mean {:?}, median {:?}, p95 {:?}, max {:?}",
        total / n,
        samples[samples.len() / 2],
        samples[samples.len() * 95 / 100],
        samples[samples.len() - 1],
    );
}

#[test]
#[ignore = "slow benchmark: cargo test -p artex-storage --lib bench -- --ignored --nocapture"]
fn block_cost_with_a_large_state() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path().join("bench.redb")).unwrap();
    store.init_genesis(&genesis()).unwrap();
    let registry = store.snapshot().unwrap().account(&KEY_REGISTRY_ADDRESS).unwrap().unwrap();

    let start = Instant::now();
    let mut i = 0;
    while i < ACCOUNTS.max(REGISTRY_SLOTS) {
        let mut c = StateChanges::default();
        let mut slots = BTreeMap::new();
        for j in i..(i + CHUNK) {
            if j < ACCOUNTS {
                c.accounts.insert(filler_address(j), update(info(1, U256::from(j + 1))));
            }
            if j < REGISTRY_SLOTS {
                let fake = filler_address(j);
                slots.insert(key_registry_slot(&fake), U256::from(j + 1));
            }
        }
        c.accounts.insert(
            KEY_REGISTRY_ADDRESS,
            AccountChange::Updated {
                info: registry.clone(),
                wipe_storage: false,
                storage: slots,
                code: None,
                public_key: None,
            },
        );
        commit_raw(&store, &c);
        i += CHUNK;
    }
    println!(
        "built {ACCOUNTS} accounts and {REGISTRY_SLOTS} registry slots in {:?}",
        start.elapsed()
    );

    let keys: Vec<Keypair> = (0..BLOCKS * NEW_PER_BLOCK)
        .map(|k| {
            let mut seed = [7u8; 32];
            seed[..8].copy_from_slice(&k.to_be_bytes());
            Keypair::from_seed(&seed)
        })
        .collect();

    let mut dry_run = Vec::new();
    let mut commit = Vec::new();
    for b in 0..BLOCKS {
        let mut c = StateChanges::default();
        for k in 0..NEW_PER_BLOCK {
            let key = &keys[usize::try_from(b * NEW_PER_BLOCK + k).unwrap()];
            c.accounts.insert(
                key.address(),
                AccountChange::Updated {
                    info: info(1, U256::from(5u64)),
                    wipe_storage: false,
                    storage: BTreeMap::new(),
                    code: None,
                    public_key: Some(key.public_key()),
                },
            );
        }
        for u in 0..UPDATES_PER_BLOCK {
            let target = filler_address((b * 7919 + u * 104_729) % ACCOUNTS);
            c.accounts.insert(target, update(info(2, U256::from(b * 100 + u))));
        }

        let t = Instant::now();
        let root = store.state_root_with(&c).unwrap();
        dry_run.push(t.elapsed());
        let (block, cert, receipts) = super::audit::make_block_with_root(&store, root);
        let t = Instant::now();
        store.commit(&block, &cert, &receipts, &c).unwrap();
        commit.push(t.elapsed());
    }
    stats("state_root_with per block", dry_run);
    stats("commit per block", commit);
}
