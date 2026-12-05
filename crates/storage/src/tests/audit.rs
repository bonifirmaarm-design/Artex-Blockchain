//! Security regressions: what `commit` and `state_root_with` must refuse,
//! and corrupted records that must surface as errors rather than panics.

use super::*;
use crate::tables::{
    ACCOUNTS, BLOCKS, CERTIFICATES, HEADERS, META, META_HEAD, PUBLIC_KEYS, RECEIPTS, STORAGE,
    STORAGE_ROOTS, TX_INDEX,
};
use redb::WriteTransaction;

/// Write raw bytes behind the store's back, as disk corruption would.
fn corrupt(store: &Store, f: impl FnOnce(&WriteTransaction)) {
    let w = store.db.begin_write().unwrap();
    f(&w);
    w.commit().unwrap();
}

fn invalid<T: core::fmt::Debug>(result: Result<T, StorageError>) -> bool {
    matches!(result, Err(StorageError::InvalidData(_)))
}

fn corrupted<T: core::fmt::Debug>(result: Result<T, StorageError>) -> bool {
    matches!(result, Err(StorageError::Corrupted(_)))
}

// ------------------------------------------------------- commit validation

#[test]
fn commit_rejects_a_transaction_already_in_the_chain() {
    // PoC: a replayed transaction hash used to overwrite the index, so the
    // earlier inclusion became unreachable by hash.
    let s = store();
    let first = commit_transfer(&s, 0);
    let tx = first.transactions[0].clone();
    let changes = transfer_changes(&s);
    let (block, cert, receipts) = make_block(&s, vec![tx.clone()], &changes);
    assert!(invalid(s.commit(&block, &cert, &receipts, &changes)));

    // Atomic: the header, block and certificate written before the index
    // check were rolled back, and the index still points at block 1.
    assert_eq!(s.head().unwrap().number, 1);
    assert!(s.block_by_number(2).unwrap().is_none());
    assert!(s.block_by_hash(&block.hash()).unwrap().is_none());
    assert!(s.header_by_number(2).unwrap().is_none());
    assert!(s.certificate(2).unwrap().is_none());
    let (_, loc) = s.transaction(&tx.hash()).unwrap().unwrap();
    assert_eq!((loc.block_number, loc.block_hash, loc.index), (1, first.hash(), 0));
}

#[test]
fn commit_rejects_a_transaction_twice_in_one_block() {
    let s = store();
    let tx = transfer_tx(0);
    let changes = transfer_changes(&s);
    let (block, cert, receipts) = make_block(&s, vec![tx.clone(), tx], &changes);
    assert!(invalid(s.commit(&block, &cert, &receipts, &changes)));
    assert_eq!(s.head().unwrap().number, 0);
}

#[test]
fn commit_rejects_contents_the_header_does_not_commit_to() {
    // PoC: only the receipt *count* was checked, and the transactions were
    // never compared with `tx_root`. The block hash covers only the header,
    // so a valid header and certificate could be stored next to other
    // transactions or receipts than the ones the validators signed.
    let s = store();
    let changes = transfer_changes(&s);
    let (block, cert, receipts) = make_block(&s, vec![transfer_tx(0)], &changes);

    let forged = vec![Receipt { success: false, ..receipts[0].clone() }];
    assert!(invalid(s.commit(&block, &cert, &forged, &changes)));

    let mut swapped = block.clone();
    swapped.transactions = vec![transfer_tx(5)];
    assert_eq!(swapped.hash(), cert.block_hash, "the certificate still matches");
    assert!(invalid(s.commit(&swapped, &cert, &receipts, &changes)));

    assert_eq!(s.head().unwrap().number, 0);
    s.commit(&block, &cert, &receipts, &changes).unwrap();
}

// ------------------------------------------------------------ key registry

#[test]
fn only_the_protocol_writes_the_key_registry() {
    // PoC: the registry's slots are the on-chain commitments to every
    // account's ML-DSA key. A change writing, wiping or deleting them was
    // accepted (deletion only failed if a key was registered in the same
    // block), forging the commitments behind the stored keys' backs.
    let s = store();
    let registry = s.snapshot().unwrap().account(&KEY_REGISTRY_ADDRESS).unwrap().unwrap();
    let code = Bytes::from_static(&[0x00]);
    let with = |info: AccountInfo, wipe: bool, slot: Option<U256>, code: Option<Bytes>| {
        AccountChange::Updated {
            info,
            wipe_storage: wipe,
            storage: slot.map(|k| (k, U256::from(1u64))).into_iter().collect(),
            code,
            public_key: None,
        }
    };
    let forged_slot = Some(key_registry_slot(&alice().address()));
    let with_code = AccountInfo { code_hash: keccak256(&code), ..registry.clone() };
    for change in [
        with(registry.clone(), false, forged_slot, None),
        with(registry.clone(), true, None, None),
        with(with_code.clone(), false, None, Some(code)),
        with(with_code, false, None, None),
        AccountChange::Deleted,
    ] {
        let mut c = StateChanges::default();
        c.accounts.insert(KEY_REGISTRY_ADDRESS, change.clone());
        assert!(invalid(s.state_root_with(&c)), "{change:?}");
        // Also together with a legitimate registration in the same block.
        let mut c = transfer_changes(&s);
        c.accounts.insert(KEY_REGISTRY_ADDRESS, change.clone());
        assert!(invalid(s.state_root_with(&c)), "{change:?}");
    }

    // Coins sent to the registry are an ordinary balance change, and a key
    // registered in the same block still lands in its storage.
    let mut c = transfer_changes(&s);
    let rich = AccountInfo { balance: ONE_COIN, ..registry };
    c.accounts.insert(KEY_REGISTRY_ADDRESS, update(rich.clone()));
    let (b, cert, r) = make_block(&s, vec![transfer_tx(0)], &c);
    s.commit(&b, &cert, &r, &c).unwrap();
    let snap = s.snapshot().unwrap();
    assert_eq!(snap.account(&KEY_REGISTRY_ADDRESS).unwrap(), Some(rich));
    assert_eq!(
        snap.storage(&KEY_REGISTRY_ADDRESS, &key_registry_slot(&alice().address())).unwrap(),
        key_commitment(&alice().public_key())
    );
}

// --------------------------------------------------------- corrupted data

#[test]
fn corrupted_records_are_errors_not_panics() {
    let garbage: [&[u8]; 5] = [b"", b"\x00", b"\xc0", b"\xf9\xff\xff", &[0xab; 70]];
    for g in garbage {
        let s = store();
        let block = commit_transfer(&s, 0);
        let txh = block.transactions[0].hash();
        let alice = alice().address();

        corrupt(&s, |w| {
            w.open_table(BLOCKS).unwrap().insert(1, g).unwrap();
            w.open_table(CERTIFICATES).unwrap().insert(1, g).unwrap();
            w.open_table(RECEIPTS).unwrap().insert(1, g).unwrap();
            w.open_table(PUBLIC_KEYS).unwrap().insert(alice.as_slice(), g).unwrap();
            w.open_table(ACCOUNTS).unwrap().insert(alice.as_slice(), g).unwrap();
            let slot = crate::codec::storage_key(&alice, &U256::ZERO);
            w.open_table(STORAGE).unwrap().insert(slot.as_slice(), g).unwrap();
        });
        assert!(corrupted(s.block_by_number(1)));
        assert!(corrupted(s.block_by_hash(&block.hash())));
        assert!(corrupted(s.certificate(1)));
        assert!(corrupted(s.transaction(&txh)));
        assert!(corrupted(s.receipt(&txh)));
        let snap = s.snapshot().unwrap();
        assert!(corrupted(snap.account(&alice)));
        assert!(corrupted(snap.public_key(&alice)));
        assert!(corrupted(snap.storage(&alice, &U256::ZERO)));
        drop(snap);
        assert!(corrupted(s.state_root_with(&StateChanges::default())));
        let changes = StateChanges::default();
        let (b, cert, r) = make_block_with_root(&s, B256::ZERO);
        assert!(s.commit(&b, &cert, &r, &changes).is_err());

        // Headers, the head pointer and the transaction index.
        corrupt(&s, |w| w.open_table(HEADERS).unwrap().insert(1, g).map(drop).unwrap());
        assert!(corrupted(s.head()));
        assert!(corrupted(s.header_by_number(1)));
        assert!(corrupted(s.latest_state().map(drop)));
        corrupt(&s, |w| w.open_table(META).unwrap().insert(META_HEAD, 99).map(drop).unwrap());
        assert!(corrupted(s.head()));
        corrupt(&s, |w| {
            w.open_table(TX_INDEX).unwrap().insert(txh.as_slice(), g).map(drop).unwrap()
        });
        assert!(corrupted(s.transaction(&txh)));
        assert!(corrupted(s.receipt(&txh)));
    }

    // Structurally valid records that point nowhere.
    let s = store();
    let block = commit_transfer(&s, 0);
    let txh = block.transactions[0].hash();
    for (number, index) in [(1u64, 5u32), (7, 0)] {
        let loc = crate::codec::encode_location(number, index);
        corrupt(&s, |w| {
            w.open_table(TX_INDEX)
                .unwrap()
                .insert(txh.as_slice(), loc.as_slice())
                .map(drop)
                .unwrap()
        });
        assert!(corrupted(s.transaction(&txh)));
        assert!(corrupted(s.receipt(&txh)));
    }
    corrupt(&s, |w| {
        let mut t = w.open_table(ACCOUNTS).unwrap();
        t.insert(&[1u8, 2, 3][..], encode_info(&info(0, U256::ZERO)).as_slice()).unwrap();
        let mut roots = w.open_table(STORAGE_ROOTS).unwrap();
        roots.insert(alice().address().as_slice(), &[1u8; 3][..]).unwrap();
    });
    assert!(corrupted(s.state_root_with(&StateChanges::default())));
}

fn encode_info(info: &AccountInfo) -> Vec<u8> {
    crate::codec::encode_account(info)
}

/// A block with no transactions and an arbitrary state root.
fn make_block_with_root(store: &Store, root: B256) -> (Block, CommitCertificate, Vec<Receipt>) {
    let parent = store.head().unwrap();
    let header = Header {
        parent_hash: parent.hash(),
        number: parent.number + 1,
        timestamp_ms: parent.timestamp_ms + 1000,
        proposer: validator().address(),
        state_root: root,
        tx_root: tx_root(&[]),
        receipts_root: receipts_root(&[]),
        gas_used: 0,
        ..parent
    };
    let block = ProposedBlock { header, transactions: vec![] }.seal(&validator()).unwrap();
    let cert = CommitCertificate {
        height: block.header.number,
        round: 0,
        block_hash: block.hash(),
        signatures: vec![],
    };
    (block, cert, vec![])
}

// ------------------------------------------- known limitation (not fixed)

/// Every root computation reads and hashes *all* accounts, and reloads all
/// slots of every account whose storage changed (including the key
/// registry, which holds one slot per registered account). Cost and memory
/// grow with the whole state, not with the block. An unrelated corrupted
/// record proves the full scan: a computation proportional to the changes
/// would never read it.
#[test]
#[ignore = "known O(state) root computation (docs/ARCHITECTURE.md section 9): needs the incremental trie"]
fn root_cost_is_proportional_to_the_changes() {
    let s = store();
    let contract = Address::repeat_byte(0xcc);
    let mut slots = BTreeMap::new();
    slots.insert(U256::from(1u64), U256::from(1u64));
    let mut c = StateChanges::default();
    c.accounts.insert(
        contract,
        AccountChange::Updated {
            info: info(1, U256::ZERO),
            wipe_storage: false,
            storage: slots,
            code: None,
            public_key: None,
        },
    );
    let (b, cert, r) = make_block(&s, vec![], &c);
    s.commit(&b, &cert, &r, &c).unwrap();

    corrupt(&s, |w| {
        let unrelated = Address::repeat_byte(0x77);
        w.open_table(ACCOUNTS).unwrap().insert(unrelated.as_slice(), &b"junk"[..]).unwrap();
        let other_slot = crate::codec::storage_key(&contract, &U256::from(9u64));
        w.open_table(STORAGE).unwrap().insert(other_slot.as_slice(), &b"junk"[..]).unwrap();
    });
    let mut c = StateChanges::default();
    c.accounts.insert(bob(), update(info(0, ONE_COIN)));
    assert!(s.state_root_with(&c).is_ok(), "an unrelated account was read");
    let mut c = StateChanges::default();
    let mut slots = BTreeMap::new();
    slots.insert(U256::from(1u64), U256::from(2u64));
    c.accounts.insert(
        contract,
        AccountChange::Updated {
            info: info(1, U256::ZERO),
            wipe_storage: false,
            storage: slots,
            code: None,
            public_key: None,
        },
    );
    assert!(s.state_root_with(&c).is_ok(), "an unrelated slot was read");
}
