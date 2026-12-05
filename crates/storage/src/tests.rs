#![allow(clippy::arithmetic_side_effects)] // test arithmetic on small known values

use crate::Store;
use alloy_primitives::{Address, B256, Bloom, Bytes, KECCAK256_EMPTY, TxKind, U256, keccak256};
use alloy_trie::EMPTY_ROOT_HASH;
use alloy_trie::TrieAccount;
use alloy_trie::root::{state_root_unhashed, storage_root_unhashed};
use artex_crypto::Keypair;
use artex_interfaces::{
    AccountChange, AccountInfo, BlockStore, StateChanges, StateStore, StateView, StorageError,
};
use artex_primitives::{
    Block, CommitCertificate, Genesis, GenesisAccount, Header, KEY_REGISTRY_ADDRESS, ONE_COIN,
    ProposedBlock, Receipt, SignedTransaction, Transaction, Validator, key_commitment,
    key_registry_slot, receipts_root, tx_root,
};
use std::collections::BTreeMap;

mod audit;
mod bench;
mod model;

const CHAIN: u64 = 7777;

fn alice() -> Keypair {
    Keypair::from_seed(&[1; 32])
}
fn validator() -> Keypair {
    Keypair::from_seed(&[100; 32])
}
fn bob() -> Address {
    Address::repeat_byte(0xb0)
}

fn genesis() -> Genesis {
    Genesis {
        chain_id: CHAIN,
        timestamp_ms: 1_767_225_600_000,
        gas_limit: 30_000_000,
        base_fee_per_gas: 1_000_000_000,
        accounts: vec![GenesisAccount {
            address: alice().address(),
            balance: ONE_COIN * U256::from(100u64),
        }],
        validators: vec![Validator { public_key: validator().public_key(), voting_power: 1 }],
    }
}

fn store() -> Store {
    let s = Store::in_memory().unwrap();
    s.init_genesis(&genesis()).unwrap();
    s
}

fn info(nonce: u64, balance: U256) -> AccountInfo {
    AccountInfo { nonce, balance, code_hash: KECCAK256_EMPTY }
}

fn update(info: AccountInfo) -> AccountChange {
    AccountChange::Updated {
        info,
        wipe_storage: false,
        storage: BTreeMap::new(),
        code: None,
        public_key: None,
    }
}

fn transfer_tx(nonce: u64) -> SignedTransaction {
    Transaction {
        chain_id: CHAIN,
        nonce,
        max_priority_fee_per_gas: 1,
        max_fee_per_gas: 2_000_000_000,
        gas_limit: 100_000,
        to: TxKind::Call(bob()),
        value: ONE_COIN,
        input: Bytes::new(),
    }
    .sign(&alice(), nonce == 0)
    .unwrap()
}

/// Alice pays Bob 1 coin; her first transaction registers her key.
fn transfer_changes(store: &Store) -> StateChanges {
    let snap = store.snapshot().unwrap();
    let a = snap.account(&alice().address()).unwrap().unwrap();
    let mut c = StateChanges::default();
    let AccountChange::Updated { public_key, .. } = c
        .accounts
        .entry(alice().address())
        .or_insert(update(info(a.nonce + 1, a.balance - ONE_COIN)))
    else {
        unreachable!()
    };
    if a.nonce == 0 {
        *public_key = Some(alice().public_key());
    }
    let b = snap.account(&bob()).unwrap().map_or(U256::ZERO, |b| b.balance);
    c.accounts.insert(bob(), update(info(0, b + ONE_COIN)));
    c
}

/// Build, seal and certify a block applying `changes` on top of the head.
fn make_block(
    store: &Store,
    txs: Vec<SignedTransaction>,
    changes: &StateChanges,
) -> (Block, CommitCertificate, Vec<Receipt>) {
    let parent = store.head().unwrap();
    let receipts: Vec<Receipt> = txs
        .iter()
        .enumerate()
        .map(|(i, _)| Receipt {
            success: true,
            cumulative_gas_used: 21_000 * (i as u64 + 1),
            logs: vec![],
        })
        .collect();
    let header = Header {
        chain_id: CHAIN,
        parent_hash: parent.hash(),
        number: parent.number + 1,
        timestamp_ms: parent.timestamp_ms + 1000,
        proposer: validator().address(),
        validators_hash: parent.validators_hash,
        state_root: store.state_root_with(changes).unwrap(),
        tx_root: tx_root(&txs),
        receipts_root: receipts_root(&receipts),
        logs_bloom: Bloom::ZERO,
        gas_used: 21_000 * txs.len() as u64,
        gas_limit: parent.gas_limit,
        base_fee_per_gas: parent.base_fee_per_gas,
        extra_data: Bytes::new(),
    };
    let block = ProposedBlock { header, transactions: txs }.seal(&validator()).unwrap();
    let cert = CommitCertificate {
        height: block.header.number,
        round: 0,
        block_hash: block.hash(),
        signatures: vec![],
    };
    (block, cert, receipts)
}

fn commit_transfer(store: &Store, nonce: u64) -> Block {
    let changes = transfer_changes(store);
    let (block, cert, receipts) = make_block(store, vec![transfer_tx(nonce)], &changes);
    store.commit(&block, &cert, &receipts, &changes).unwrap();
    block
}

/// Recompute the state root from scratch by reading every account through
/// the public API — an independent check of the incremental bookkeeping.
fn root_from_scratch(store: &Store, accounts: &[Address]) -> B256 {
    let snap = store.snapshot().unwrap();
    let mut state = Vec::new();
    for a in accounts {
        if let Some(i) = snap.account(a).unwrap() {
            let slots = crate::root::load_slots(&store_read(store), a).unwrap();
            let sroot =
                storage_root_unhashed(slots.iter().map(|(k, v)| (B256::from(k.to_be_bytes()), *v)));
            state.push((*a, TrieAccount::new(i.nonce, i.balance, sroot, i.code_hash)));
        }
    }
    state_root_unhashed(state)
}

/// The record the store keeps for `address` (fields, storage root and id).
fn stored_account(store: &Store, address: &Address) -> Option<crate::codec::StoredAccount> {
    let txn = store_read(store);
    let table = txn.open_table(crate::tables::ACCOUNTS).unwrap();
    crate::root::read_account(&table, address).unwrap()
}

fn store_read(store: &Store) -> redb::ReadTransaction {
    store.db.begin_read().unwrap()
}

#[test]
fn genesis_initialises_state() {
    let s = store();
    let head = s.head().unwrap();
    assert_eq!(head.number, 0);
    assert_eq!(head.parent_hash, B256::ZERO);
    let snap = s.snapshot().unwrap();
    assert_eq!(snap.state_root(), head.state_root);
    assert_eq!(
        snap.account(&alice().address()).unwrap().unwrap().balance,
        ONE_COIN * U256::from(100u64)
    );
    assert_eq!(snap.account(&KEY_REGISTRY_ADDRESS).unwrap().unwrap().nonce, 1);
    assert_eq!(snap.account(&bob()).unwrap(), None);
    assert_eq!(head.state_root, root_from_scratch(&s, &[alice().address(), KEY_REGISTRY_ADDRESS]));
    let g = s.block_by_number(0).unwrap().unwrap();
    assert_eq!(g.hash(), head.hash());
    assert!(s.certificate(0).unwrap().is_none());
}

#[test]
fn genesis_is_idempotent_and_guarded() {
    let s = store();
    let h1 = s.head().unwrap();
    assert_eq!(s.init_genesis(&genesis()).unwrap(), h1);
    let mut other = genesis();
    other.chain_id = 1;
    assert!(matches!(s.init_genesis(&other), Err(StorageError::InvalidData(_))));
}

#[test]
fn uninitialised_store_reports_it() {
    let s = Store::in_memory().unwrap();
    assert!(matches!(s.head(), Err(StorageError::Uninitialised)));
    assert!(matches!(s.latest_state(), Err(StorageError::Uninitialised)));
}

#[test]
fn commit_transfer_block() {
    let s = store();
    let block = commit_transfer(&s, 0);

    assert_eq!(s.head().unwrap().hash(), block.hash());
    let snap = s.snapshot().unwrap();
    assert_eq!(snap.account(&bob()).unwrap().unwrap().balance, ONE_COIN);
    let a = snap.account(&alice().address()).unwrap().unwrap();
    assert_eq!((a.nonce, a.balance), (1, ONE_COIN * U256::from(99u64)));
    assert_eq!(snap.state_root(), block.header.state_root);

    // Lookups.
    assert_eq!(s.block_by_hash(&block.hash()).unwrap().unwrap(), block);
    assert_eq!(s.header_by_number(1).unwrap().unwrap(), block.header);
    assert_eq!(s.certificate(1).unwrap().unwrap().block_hash, block.hash());
    let txh = block.transactions[0].hash();
    let (tx, loc) = s.transaction(&txh).unwrap().unwrap();
    assert_eq!(tx, block.transactions[0]);
    assert_eq!((loc.block_number, loc.index, loc.block_hash), (1, 0, block.hash()));
    assert!(s.receipt(&txh).unwrap().unwrap().success);
    assert!(s.transaction(&B256::repeat_byte(9)).unwrap().is_none());
    assert!(s.receipt(&B256::repeat_byte(9)).unwrap().is_none());

    // Whole-block receipts in one read; genesis has an empty list.
    let all = s.block_receipts(1).unwrap().unwrap();
    assert_eq!(all, vec![s.receipt(&txh).unwrap().unwrap()]);
    assert_eq!(s.block_receipts(0).unwrap(), Some(vec![]));
    assert_eq!(s.block_receipts(2).unwrap(), None);
}

#[test]
fn chain_of_blocks_matches_independent_root() {
    let s = store();
    for nonce in 0..5 {
        commit_transfer(&s, nonce);
    }
    assert_eq!(s.head().unwrap().number, 5);
    assert_eq!(
        s.snapshot().unwrap().account(&bob()).unwrap().unwrap().balance,
        ONE_COIN * U256::from(5u64)
    );
    assert_eq!(
        s.head().unwrap().state_root,
        root_from_scratch(&s, &[alice().address(), bob(), KEY_REGISTRY_ADDRESS])
    );
}

#[test]
fn public_key_is_registered_and_committed() {
    let s = store();
    commit_transfer(&s, 0);
    let snap = s.snapshot().unwrap();
    assert_eq!(snap.public_key(&alice().address()).unwrap(), Some(alice().public_key()));
    assert_eq!(snap.public_key(&bob()).unwrap(), None);
    assert_eq!(
        snap.storage(&KEY_REGISTRY_ADDRESS, &key_registry_slot(&alice().address())).unwrap(),
        key_commitment(&alice().public_key())
    );
}

#[test]
fn key_must_belong_to_account_and_cannot_change() {
    let s = store();
    // A key that hashes to a different address is rejected.
    let mut c = StateChanges::default();
    c.accounts.insert(
        alice().address(),
        AccountChange::Updated {
            info: info(1, U256::ZERO),
            wipe_storage: false,
            storage: BTreeMap::new(),
            code: None,
            public_key: Some(validator().public_key()),
        },
    );
    assert!(matches!(s.state_root_with(&c), Err(StorageError::InvalidData(_))));

    // Re-registering the same key is harmless.
    commit_transfer(&s, 0);
    let mut c = transfer_changes(&s);
    if let Some(AccountChange::Updated { public_key, .. }) = c.accounts.get_mut(&alice().address())
    {
        *public_key = Some(alice().public_key());
    }
    let (block, cert, receipts) = make_block(&s, vec![transfer_tx(1)], &c);
    s.commit(&block, &cert, &receipts, &c).unwrap();
}

#[test]
fn contract_storage_and_code() {
    let s = store();
    let contract = Address::repeat_byte(0xcc);
    let code = Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xf3]);
    let mut slots = BTreeMap::new();
    slots.insert(U256::from(0u64), U256::from(42u64));
    slots.insert(U256::from(7u64), U256::from(1u64));
    let mut c = StateChanges::default();
    c.accounts.insert(
        contract,
        AccountChange::Updated {
            info: AccountInfo { nonce: 1, balance: U256::ZERO, code_hash: keccak256(&code) },
            wipe_storage: false,
            storage: slots.clone(),
            code: Some(code.clone()),
            public_key: None,
        },
    );
    let (block, cert, receipts) = make_block(&s, vec![], &c);
    s.commit(&block, &cert, &receipts, &c).unwrap();

    let snap = s.snapshot().unwrap();
    assert_eq!(snap.storage(&contract, &U256::from(0u64)).unwrap(), U256::from(42u64));
    assert_eq!(snap.storage(&contract, &U256::from(1u64)).unwrap(), U256::ZERO);
    assert_eq!(snap.code(&keccak256(&code)).unwrap(), Some(code));
    let expected =
        storage_root_unhashed(slots.iter().map(|(k, v)| (B256::from(k.to_be_bytes()), *v)));
    assert_eq!(stored_account(&s, &contract).unwrap().storage_root, expected);

    // Overwrite one slot, delete the other with a zero.
    let mut c2 = StateChanges::default();
    let mut upd = BTreeMap::new();
    upd.insert(U256::from(0u64), U256::from(43u64));
    upd.insert(U256::from(7u64), U256::ZERO);
    c2.accounts.insert(
        contract,
        AccountChange::Updated {
            info: AccountInfo {
                nonce: 1,
                balance: U256::ZERO,
                code_hash: snap.account(&contract).unwrap().unwrap().code_hash,
            },
            wipe_storage: false,
            storage: upd,
            code: None,
            public_key: None,
        },
    );
    drop(snap);
    let (block, cert, receipts) = make_block(&s, vec![], &c2);
    s.commit(&block, &cert, &receipts, &c2).unwrap();
    let snap = s.snapshot().unwrap();
    assert_eq!(snap.storage(&contract, &U256::from(0u64)).unwrap(), U256::from(43u64));
    assert_eq!(snap.storage(&contract, &U256::from(7u64)).unwrap(), U256::ZERO);
    assert_eq!(crate::root::load_slots(&store_read(&s), &contract).unwrap().len(), 1);
    assert_eq!(
        s.head().unwrap().state_root,
        root_from_scratch(&s, &[alice().address(), contract, KEY_REGISTRY_ADDRESS])
    );
}

#[test]
fn wipe_storage_and_delete_account() {
    let s = store();
    let contract = Address::repeat_byte(0xcc);
    let mut slots = BTreeMap::new();
    slots.insert(U256::from(1u64), U256::from(5u64));
    slots.insert(U256::from(2u64), U256::from(6u64));
    let with = |wipe: bool, slots: BTreeMap<U256, U256>| AccountChange::Updated {
        info: info(1, U256::ZERO),
        wipe_storage: wipe,
        storage: slots,
        code: None,
        public_key: None,
    };
    let mut c = StateChanges::default();
    c.accounts.insert(contract, with(false, slots));
    let (b, cert, r) = make_block(&s, vec![], &c);
    s.commit(&b, &cert, &r, &c).unwrap();

    // Wipe and write a single new slot.
    let mut c = StateChanges::default();
    let mut fresh = BTreeMap::new();
    fresh.insert(U256::from(3u64), U256::from(7u64));
    c.accounts.insert(contract, with(true, fresh));
    let (b, cert, r) = make_block(&s, vec![], &c);
    s.commit(&b, &cert, &r, &c).unwrap();
    let slots = crate::root::load_slots(&store_read(&s), &contract).unwrap();
    assert_eq!(slots.into_iter().collect::<Vec<_>>(), vec![(U256::from(3u64), U256::from(7u64))]);

    // Delete the account entirely.
    let mut c = StateChanges::default();
    c.accounts.insert(contract, AccountChange::Deleted);
    let (b, cert, r) = make_block(&s, vec![], &c);
    s.commit(&b, &cert, &r, &c).unwrap();
    let snap = s.snapshot().unwrap();
    assert_eq!(snap.account(&contract).unwrap(), None);
    assert_eq!(snap.storage(&contract, &U256::from(3u64)).unwrap(), U256::ZERO);
    assert_eq!(
        s.head().unwrap().state_root,
        root_from_scratch(&s, &[alice().address(), KEY_REGISTRY_ADDRESS])
    );
}

#[test]
fn code_hash_must_match_code() {
    let s = store();
    let mut c = StateChanges::default();
    c.accounts.insert(
        Address::repeat_byte(0xcc),
        AccountChange::Updated {
            info: AccountInfo { nonce: 1, balance: U256::ZERO, code_hash: B256::repeat_byte(1) },
            wipe_storage: false,
            storage: BTreeMap::new(),
            code: Some(Bytes::from_static(b"\x00")),
            public_key: None,
        },
    );
    assert!(matches!(s.state_root_with(&c), Err(StorageError::InvalidData(_))));
}

#[test]
fn rejected_commits_write_nothing() {
    let s = store();
    let changes = transfer_changes(&s);
    let (block, cert, receipts) = make_block(&s, vec![transfer_tx(0)], &changes);
    let root_before = s.head().unwrap().state_root;

    // Wrong state root.
    let mut bad = block.clone();
    bad.header.state_root = B256::repeat_byte(0xee);
    let bad_cert = CommitCertificate { block_hash: bad.hash(), ..cert.clone() };
    assert!(matches!(
        s.commit(&bad, &bad_cert, &receipts, &changes),
        Err(StorageError::StateRootMismatch { .. })
    ));
    // Wrong parent.
    let mut bad = block.clone();
    bad.header.parent_hash = B256::repeat_byte(1);
    let bad_cert = CommitCertificate { block_hash: bad.hash(), ..cert.clone() };
    assert!(matches!(
        s.commit(&bad, &bad_cert, &receipts, &changes),
        Err(StorageError::WrongParent)
    ));
    // Skipped height.
    let mut bad = block.clone();
    bad.header.number = 2;
    let bad_cert = CommitCertificate { block_hash: bad.hash(), height: 2, ..cert.clone() };
    assert!(matches!(
        s.commit(&bad, &bad_cert, &receipts, &changes),
        Err(StorageError::NonSequential { expected: 1, got: 2 })
    ));
    // Certificate for another block.
    let other = CommitCertificate { block_hash: B256::repeat_byte(3), ..cert.clone() };
    assert!(matches!(
        s.commit(&block, &other, &receipts, &changes),
        Err(StorageError::InvalidData(_))
    ));
    // Receipt count mismatch.
    assert!(matches!(s.commit(&block, &cert, &[], &changes), Err(StorageError::InvalidData(_))));

    assert_eq!(s.head().unwrap().number, 0);
    assert_eq!(s.head().unwrap().state_root, root_before);
    assert_eq!(s.snapshot().unwrap().account(&bob()).unwrap(), None);
    assert!(s.transaction(&block.transactions[0].hash()).unwrap().is_none());

    // The good block still commits, and re-committing it is a no-op.
    s.commit(&block, &cert, &receipts, &changes).unwrap();
    s.commit(&block, &cert, &receipts, &changes).unwrap();
    assert_eq!(s.head().unwrap().number, 1);
}

#[test]
fn snapshots_are_isolated_from_later_commits() {
    let s = store();
    let before = s.latest_state().unwrap();
    commit_transfer(&s, 0);
    assert_eq!(before.account(&bob()).unwrap(), None, "old snapshot must not see new block");
    assert_eq!(s.latest_state().unwrap().account(&bob()).unwrap().unwrap().balance, ONE_COIN);
    assert_ne!(before.state_root(), s.latest_state().unwrap().state_root());
}

#[test]
fn state_root_is_independent_of_change_order() {
    let a = store();
    let b = store();
    let ca = transfer_changes(&a);
    // Same changes inserted in reverse order produce an identical map; the
    // root must also not depend on database insertion history.
    let mut cb = StateChanges::default();
    for (k, v) in transfer_changes(&b).accounts.into_iter().rev() {
        cb.accounts.insert(k, v);
    }
    assert_eq!(a.state_root_with(&ca).unwrap(), b.state_root_with(&cb).unwrap());
}

#[test]
fn empty_changes_keep_root() {
    let s = store();
    let root = s.head().unwrap().state_root;
    assert_eq!(s.state_root_with(&StateChanges::default()).unwrap(), root);
    assert_ne!(root, EMPTY_ROOT_HASH);
}

#[test]
fn data_survives_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("artex.redb");
    let (hash, root) = {
        let s = Store::open(&path).unwrap();
        s.init_genesis(&genesis()).unwrap();
        let b = commit_transfer(&s, 0);
        (b.hash(), b.header.state_root)
    };
    let s = Store::open(&path).unwrap();
    s.init_genesis(&genesis()).unwrap(); // idempotent on an existing database
    let head = s.head().unwrap();
    assert_eq!((head.number, head.hash(), head.state_root), (1, hash, root));
    let snap = s.snapshot().unwrap();
    assert_eq!(snap.account(&bob()).unwrap().unwrap().balance, ONE_COIN);
    assert_eq!(snap.public_key(&alice().address()).unwrap(), Some(alice().public_key()));
    // And the chain continues after the restart.
    commit_transfer(&s, 1);
    assert_eq!(s.head().unwrap().number, 2);
}

#[test]
fn store_is_shareable_across_threads() {
    let s = std::sync::Arc::new(store());
    let readers: Vec<_> = (0..4)
        .map(|_| {
            let s = s.clone();
            std::thread::spawn(move || {
                for _ in 0..20 {
                    let snap = s.latest_state().unwrap();
                    assert!(snap.account(&alice().address()).unwrap().is_some());
                }
            })
        })
        .collect();
    for nonce in 0..3 {
        commit_transfer(&s, nonce);
    }
    for r in readers {
        r.join().unwrap();
    }
    assert_eq!(s.head().unwrap().number, 3);
}

/// Number of rows of storage trie `id` in the slot and trie node tables.
fn rows_of(store: &Store, id: u64) -> (usize, usize) {
    let txn = store_read(store);
    let (start, end) = crate::codec::storage_range(id);
    let slots = txn.open_table(crate::tables::STORAGE).unwrap();
    let slots = slots.range(start.as_slice()..=end.as_slice()).unwrap().count();
    let (start, end) = crate::codec::node_range(id);
    let nodes = txn.open_table(crate::tables::TRIE_NODES).unwrap();
    let nodes = nodes.range(start.as_slice()..=end.as_slice()).unwrap().count();
    (slots, nodes)
}

fn garbage_queue(store: &Store) -> Vec<u64> {
    use redb::ReadableTable;
    let txn = store_read(store);
    let t = txn.open_table(crate::tables::GARBAGE).unwrap();
    t.iter().unwrap().map(|e| e.unwrap().0.value()).collect()
}

fn commit_changes(store: &Store, c: &StateChanges) {
    let (b, cert, r) = make_block(store, vec![], c);
    store.commit(&b, &cert, &r, c).unwrap();
}

fn contract_change(wipe: bool, slots: BTreeMap<U256, U256>) -> AccountChange {
    AccountChange::Updated {
        info: info(1, U256::ZERO),
        wipe_storage: wipe,
        storage: slots,
        code: None,
        public_key: None,
    }
}

#[test]
fn wiping_a_huge_storage_is_constant_time_and_collected_in_steps() {
    let s = store();
    let contract = Address::repeat_byte(0xcc);
    let big: BTreeMap<U256, U256> =
        (1..=3000u64).map(|i| (U256::from(i), U256::from(i * 7))).collect();
    let mut c = StateChanges::default();
    c.accounts.insert(contract, contract_change(false, big.clone()));
    commit_changes(&s, &c);
    let old = stored_account(&s, &contract).unwrap();
    let (slots, nodes) = rows_of(&s, old.storage_id);
    assert_eq!(slots, 3000);
    assert!(nodes > 3000, "every leaf and branch is stored: {nodes}");
    let before_wipe = s.snapshot().unwrap();

    // Damage the old storage: a wipe that read it would fail.
    let w = s.db.begin_write().unwrap();
    {
        let key = crate::codec::storage_key(old.storage_id, &U256::from(5u64));
        w.open_table(crate::tables::STORAGE).unwrap().insert(key.as_slice(), &b"x"[..]).unwrap();
        let root = crate::codec::node_key(old.storage_id, &alloy_trie::Nibbles::new());
        w.open_table(crate::tables::TRIE_NODES)
            .unwrap()
            .insert(root.as_slice(), &b"x"[..])
            .unwrap();
    }
    w.commit().unwrap();

    // Re-create the contract with one slot: a fresh trie under a new id.
    let mut fresh = BTreeMap::new();
    fresh.insert(U256::from(5u64), U256::from(1u64));
    let mut c = StateChanges::default();
    c.accounts.insert(contract, contract_change(true, fresh.clone()));
    commit_changes(&s, &c);
    let new = stored_account(&s, &contract).unwrap();
    assert_ne!(new.storage_id, old.storage_id);
    assert_eq!(
        new.storage_root,
        storage_root_unhashed([(B256::from(U256::from(5u64).to_be_bytes()), U256::from(1u64))])
    );
    let snap = s.snapshot().unwrap();
    assert_eq!(snap.storage(&contract, &U256::from(5u64)).unwrap(), U256::from(1u64));
    assert_eq!(snap.storage(&contract, &U256::from(6u64)).unwrap(), U256::ZERO);
    // The snapshot from before the wipe still sees the old storage (MVCC).
    assert_eq!(before_wipe.storage(&contract, &U256::from(6u64)).unwrap(), U256::from(42u64));
    drop(before_wipe);

    // The commit that queued the old trie already collected one budget of
    // it; later commits each collect at most one more.
    assert_eq!(garbage_queue(&s), vec![old.storage_id]);
    let budget = crate::store::GC_ROWS_PER_COMMIT;
    let (slots_left, nodes_left) = rows_of(&s, old.storage_id);
    assert_eq!(slots_left + nodes_left, 3000 + nodes - budget);
    let mut blocks = 0;
    while !garbage_queue(&s).is_empty() {
        let (a, b) = rows_of(&s, old.storage_id);
        commit_changes(&s, &StateChanges::default());
        let (c, d) = rows_of(&s, old.storage_id);
        assert!(a + b - (c + d) <= budget);
        blocks += 1;
        assert!(blocks < 20);
    }
    assert_eq!(rows_of(&s, old.storage_id), (0, 0));
    assert!(blocks >= 4, "{blocks}");
    // The live storage was never touched.
    assert_eq!(rows_of(&s, new.storage_id).0, 1);
    assert_eq!(
        s.head().unwrap().state_root,
        root_from_scratch(&s, &[alice().address(), contract, KEY_REGISTRY_ADDRESS])
    );
}

#[test]
fn deleted_and_recreated_accounts_start_with_empty_storage() {
    let s = store();
    let contract = Address::repeat_byte(0xcc);
    let slots: BTreeMap<U256, U256> = (1..=50u64).map(|i| (U256::from(i), U256::from(i))).collect();
    let mut c = StateChanges::default();
    c.accounts.insert(contract, contract_change(false, slots));
    commit_changes(&s, &c);
    let first = stored_account(&s, &contract).unwrap().storage_id;

    let mut c = StateChanges::default();
    c.accounts.insert(contract, AccountChange::Deleted);
    commit_changes(&s, &c);
    assert!(stored_account(&s, &contract).is_none());
    assert_eq!(rows_of(&s, first), (0, 0), "a small dead trie is collected at once");

    // Re-created later without a wipe flag: no old slot resurfaces.
    let mut one = BTreeMap::new();
    one.insert(U256::from(60u64), U256::from(9u64));
    let mut c = StateChanges::default();
    c.accounts.insert(contract, contract_change(false, one));
    commit_changes(&s, &c);
    let snap = s.snapshot().unwrap();
    assert_eq!(snap.storage(&contract, &U256::from(1u64)).unwrap(), U256::ZERO);
    assert_eq!(snap.storage(&contract, &U256::from(60u64)).unwrap(), U256::from(9u64));
    let second = stored_account(&s, &contract).unwrap().storage_id;
    assert!(second > first, "storage ids are never reused");

    // Emptying a storage slot by slot releases its id.
    let mut zero = BTreeMap::new();
    zero.insert(U256::from(60u64), U256::ZERO);
    let mut c = StateChanges::default();
    c.accounts.insert(contract, contract_change(false, zero));
    commit_changes(&s, &c);
    let record = stored_account(&s, &contract).unwrap();
    assert_eq!(
        (record.storage_id, record.storage_root),
        (crate::tables::NO_STORAGE, EMPTY_ROOT_HASH)
    );
    assert_eq!(rows_of(&s, second), (0, 0));
    assert_eq!(
        s.head().unwrap().state_root,
        root_from_scratch(&s, &[alice().address(), contract, KEY_REGISTRY_ADDRESS])
    );
}

#[test]
fn code_change_updates_the_account_leaf() {
    let s = store();
    let contract = Address::repeat_byte(0xcc);
    for code in [&b"\x60\x00"[..], &b"\x60\x01\x00"[..]] {
        let code = Bytes::copy_from_slice(code);
        let mut c = StateChanges::default();
        c.accounts.insert(
            contract,
            AccountChange::Updated {
                info: AccountInfo { nonce: 1, balance: U256::ZERO, code_hash: keccak256(&code) },
                wipe_storage: false,
                storage: BTreeMap::new(),
                code: Some(code.clone()),
                public_key: None,
            },
        );
        commit_changes(&s, &c);
        assert_eq!(s.snapshot().unwrap().code(&keccak256(&code)).unwrap(), Some(code));
        assert_eq!(
            s.head().unwrap().state_root,
            root_from_scratch(&s, &[alice().address(), contract, KEY_REGISTRY_ADDRESS])
        );
    }
}

#[test]
fn state_root_with_writes_nothing() {
    let s = store();
    let changes = transfer_changes(&s);
    let tables = |s: &Store| {
        use redb::ReadableTable;
        let txn = store_read(s);
        [crate::tables::TRIE_NODES, crate::tables::ACCOUNTS, crate::tables::STORAGE].map(|t| {
            let t = txn.open_table(t).unwrap();
            let rows = t.iter().unwrap().map(|e| e.unwrap());
            rows.map(|(k, v)| (k.value().to_vec(), v.value().to_vec())).collect::<Vec<_>>()
        })
    };
    let before = tables(&s);
    let root = s.state_root_with(&changes).unwrap();
    assert_eq!(tables(&s), before);
    let (b, cert, r) = make_block(&s, vec![transfer_tx(0)], &changes);
    assert_eq!(b.header.state_root, root);
    s.commit(&b, &cert, &r, &changes).unwrap();
    assert_ne!(tables(&s), before);
    assert_eq!(s.head().unwrap().state_root, root);
}

#[test]
fn databases_of_another_schema_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("artex.redb");
    {
        let s = Store::open(&path).unwrap();
        s.init_genesis(&genesis()).unwrap();
        let w = s.db.begin_write().unwrap();
        w.open_table(crate::tables::META).unwrap().insert(crate::tables::META_SCHEMA, 1).unwrap();
        w.commit().unwrap();
    }
    let err = Store::open(&path).unwrap_err();
    assert!(
        matches!(&err, StorageError::InvalidData(m) if m.contains("schema 1") && m.contains("resync")),
        "{err}"
    );
    // A database with blocks but no schema version is refused too.
    {
        let db = redb::Database::create(&path).unwrap();
        let w = db.begin_write().unwrap();
        w.open_table(crate::tables::META).unwrap().remove(crate::tables::META_SCHEMA).unwrap();
        w.commit().unwrap();
    }
    assert!(matches!(Store::open(&path), Err(StorageError::InvalidData(_))));
}
