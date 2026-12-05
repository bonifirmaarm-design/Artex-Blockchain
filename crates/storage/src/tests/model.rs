//! Model-based test of the state root and of what the store keeps.
//!
//! Random blocks of changes (storage writes and zero deletions, wipes,
//! deletion and re-creation, code, key registrations, coins sent to the
//! key registry, restarts of the file-backed store, garbage collection at
//! random budgets, dry runs of unrelated changes in between) are applied
//! both to the store and to a plain in-memory model. The model's root is
//! computed from scratch with a bare `HashBuilder` over every account,
//! independently of the store's persisted tries.
//!
//! After every block the store's tables are checked against the model:
//! account records, slots (no zero, no orphan outside the garbage queue),
//! and the trie node table, which must hold exactly the nodes reachable
//! from the live roots, plus nodes of dead storage tries queued for
//! collection.

use super::*;
use crate::codec::{decode_node_key, node_key};
use crate::store::GC_ROWS_PER_COMMIT;
use crate::tables::{
    ACCOUNT_TRIE, ACCOUNTS, GARBAGE, META, META_NEXT_STORAGE_ID, NO_STORAGE, STORAGE, TRIE_NODES,
};
use crate::trie::{NodeSource, walk};
use alloy_trie::{HashBuilder, Nibbles};
use artex_crypto::PublicKey;
use proptest::collection::vec;
use proptest::prelude::*;
use redb::{ReadOnlyTable, ReadableTable, ReadableTableMetadata};
use std::collections::BTreeSet;
use std::sync::OnceLock;

const SLOTS: u64 = 24;
const CODES: [&[u8]; 2] = [&[0x60, 0x00], &[0x60, 0x01, 0x60, 0x02, 0x01]];

/// Keys of the accounts that may register one (alice is the first).
fn keys() -> &'static [PublicKey] {
    static KEYS: OnceLock<Vec<PublicKey>> = OnceLock::new();
    KEYS.get_or_init(|| {
        [1u8, 2, 3].iter().map(|seed| Keypair::from_seed(&[*seed; 32]).public_key()).collect()
    })
}

/// Every address the test touches; the key registry last.
fn universe() -> Vec<Address> {
    let mut all: Vec<Address> = keys().iter().map(PublicKey::address).collect();
    all.extend([0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6].map(Address::repeat_byte));
    all.push(KEY_REGISTRY_ADDRESS);
    all
}

// ------------------------------------------------------------------ model

#[derive(Debug, Clone, Default)]
struct Model {
    accounts: BTreeMap<Address, (AccountInfo, BTreeMap<U256, U256>)>,
    keys: BTreeMap<Address, PublicKey>,
    code: BTreeMap<B256, Bytes>,
}

impl Model {
    fn from_genesis(genesis: &Genesis) -> Self {
        let mut m = Self::default();
        let registry = AccountInfo { nonce: 1, ..AccountInfo::default() };
        m.accounts.insert(KEY_REGISTRY_ADDRESS, (registry, BTreeMap::new()));
        for a in &genesis.accounts {
            let info = AccountInfo { balance: a.balance, ..AccountInfo::default() };
            m.accounts.insert(a.address, (info, BTreeMap::new()));
        }
        m
    }

    /// Ethereum semantics, written as plainly as possible.
    fn apply(&mut self, changes: &StateChanges) {
        let mut registry_writes = Vec::new();
        for (address, change) in &changes.accounts {
            let AccountChange::Updated { info, wipe_storage, storage, code, public_key } = change
            else {
                self.accounts.remove(address);
                continue;
            };
            let (stored_info, slots) =
                self.accounts.entry(*address).or_insert_with(|| (info.clone(), BTreeMap::new()));
            *stored_info = info.clone();
            if *wipe_storage {
                slots.clear();
            }
            for (slot, value) in storage {
                if value.is_zero() {
                    slots.remove(slot);
                } else {
                    slots.insert(*slot, *value);
                }
            }
            if let Some(code) = code {
                self.code.insert(keccak256(code), code.clone());
            }
            if let Some(pk) = public_key {
                self.keys.entry(*address).or_insert_with(|| pk.clone());
                registry_writes.push((key_registry_slot(address), key_commitment(pk)));
            }
        }
        if let Some((_, slots)) = self.accounts.get_mut(&KEY_REGISTRY_ADDRESS) {
            slots.extend(registry_writes);
        }
    }

    fn storage_root(slots: &BTreeMap<U256, U256>) -> B256 {
        trie_root(
            slots
                .iter()
                .filter(|(_, v)| !v.is_zero())
                .map(|(k, v)| (keccak256(B256::from(k.to_be_bytes::<32>())), alloy_rlp::encode(v))),
        )
    }

    fn state_root(&self) -> B256 {
        trie_root(self.accounts.iter().map(|(address, (info, slots))| {
            let account = TrieAccount {
                nonce: info.nonce,
                balance: info.balance,
                storage_root: Self::storage_root(slots),
                code_hash: info.code_hash,
            };
            (keccak256(address), alloy_rlp::encode(account))
        }))
    }
}

/// Root of a Merkle-Patricia trie over `(hashed key, value)` leaves.
fn trie_root(leaves: impl IntoIterator<Item = (B256, Vec<u8>)>) -> B256 {
    let mut leaves: Vec<(B256, Vec<u8>)> = leaves.into_iter().collect();
    leaves.sort_by_key(|(k, _)| *k);
    let mut hb = HashBuilder::default();
    for (key, value) in &leaves {
        hb.add_leaf(Nibbles::unpack(key), value);
    }
    hb.root()
}

// ------------------------------------------------------------- strategies

#[derive(Debug, Clone)]
enum Spec {
    Delete,
    Update {
        nonce: u64,
        balance: u64,
        code: Option<usize>,
        ship_code: bool,
        wipe: bool,
        slots: Vec<(u64, u64)>,
        register: bool,
    },
}

fn spec() -> impl Strategy<Value = Spec> {
    let update =
        (
            0u64..3,
            0u64..4,
            proptest::option::of(0..CODES.len()),
            any::<bool>(),
            proptest::bool::weighted(0.2),
            vec((0..SLOTS, 0u64..3), 0..10),
            any::<bool>(),
        )
            .prop_map(|(nonce, balance, code, ship_code, wipe, slots, register)| {
                Spec::Update { nonce, balance, code, ship_code, wipe, slots, register }
            });
    prop_oneof![1 => Just(Spec::Delete), 5 => update]
}

#[derive(Debug, Clone)]
struct BlockSpec {
    changes: Vec<(usize, Spec)>,
    /// Changes only dry-run with `state_root_with`, never committed.
    decoy: Vec<(usize, Spec)>,
    restart: bool,
}

fn block_spec() -> impl Strategy<Value = BlockSpec> {
    let changes = || vec((0..universe().len(), spec()), 0..7);
    (changes(), changes(), proptest::bool::weighted(0.2))
        .prop_map(|(changes, decoy, restart)| BlockSpec { changes, decoy, restart })
}

fn to_changes(spec: &[(usize, Spec)]) -> StateChanges {
    let all = universe();
    let mut c = StateChanges::default();
    for (i, s) in spec {
        let address = all[*i];
        let change = match s {
            // The registry only ever receives coins.
            _ if address == KEY_REGISTRY_ADDRESS => {
                let balance = match s {
                    Spec::Update { balance, .. } => *balance,
                    Spec::Delete => 0,
                };
                update(AccountInfo { nonce: 1, ..info(1, U256::from(balance)) })
            }
            Spec::Delete => AccountChange::Deleted,
            Spec::Update { nonce, balance, code, ship_code, wipe, slots, register } => {
                AccountChange::Updated {
                    info: AccountInfo {
                        nonce: *nonce,
                        balance: U256::from(*balance),
                        code_hash: code.map_or(KECCAK256_EMPTY, |j| keccak256(CODES[j])),
                    },
                    wipe_storage: *wipe,
                    storage: slots.iter().map(|(k, v)| (U256::from(*k), U256::from(*v))).collect(),
                    code: code.filter(|_| *ship_code).map(|j| Bytes::from_static(CODES[j])),
                    public_key: keys()
                        .iter()
                        .find(|k| *register && k.address() == address)
                        .cloned(),
                }
            }
        };
        c.accounts.insert(address, change);
    }
    c
}

// ------------------------------------------------------------------ checks

/// One trie of the node table, for walking it from its root.
struct DbTrie<'a> {
    table: &'a ReadOnlyTable<&'static [u8], &'static [u8]>,
    trie: u64,
}

impl NodeSource for DbTrie<'_> {
    fn node(&self, path: &Nibbles) -> Result<Option<Vec<u8>>, StorageError> {
        let key = node_key(self.trie, path);
        Ok(self.table.get(key.as_slice()).unwrap().map(|v| v.value().to_vec()))
    }
}

/// Everything the store keeps matches the model: accounts, slots (and no
/// zero or orphaned slot), storage roots, trie nodes, keys, code.
fn check_store(store: &Store, model: &Model) -> Result<(), TestCaseError> {
    let snap = store.snapshot().unwrap();
    for address in universe() {
        let expected = model.accounts.get(&address);
        prop_assert_eq!(snap.account(&address).unwrap(), expected.map(|(i, _)| i.clone()));
        for slot in 0..SLOTS {
            let slot = U256::from(slot);
            let value = expected.and_then(|(_, s)| s.get(&slot)).copied().unwrap_or_default();
            prop_assert_eq!(snap.storage(&address, &slot).unwrap(), value);
        }
        prop_assert_eq!(snap.public_key(&address).unwrap(), model.keys.get(&address).cloned());
        let registry_slot = key_registry_slot(&address);
        let commitment = model.keys.get(&address).map(key_commitment).unwrap_or_default();
        prop_assert_eq!(snap.storage(&KEY_REGISTRY_ADDRESS, &registry_slot).unwrap(), commitment);
    }
    for code in CODES {
        let hash = keccak256(code);
        prop_assert_eq!(snap.code(&hash).unwrap(), model.code.get(&hash).cloned());
    }

    let txn = store_read(store);
    let next_id = txn.open_table(META).unwrap().get(META_NEXT_STORAGE_ID).unwrap().unwrap().value();
    let garbage: BTreeSet<u64> =
        txn.open_table(GARBAGE).unwrap().iter().unwrap().map(|e| e.unwrap().0.value()).collect();

    // Account records: storage roots match the model, and every live
    // storage trie has its own id that is not queued for collection.
    let mut live: BTreeMap<u64, (Address, B256)> = BTreeMap::new();
    let accounts = txn.open_table(ACCOUNTS).unwrap();
    prop_assert_eq!(accounts.len().unwrap(), model.accounts.len() as u64);
    for (address, (_, slots)) in &model.accounts {
        let record = crate::root::read_account(&accounts, address).unwrap().unwrap();
        let root = Model::storage_root(slots);
        prop_assert_eq!(record.storage_root, root, "storage root of {}", address);
        prop_assert_eq!(record.storage_id == NO_STORAGE, slots.is_empty());
        if record.storage_id != NO_STORAGE {
            prop_assert!(record.storage_id < next_id);
            prop_assert!(!garbage.contains(&record.storage_id), "live trie queued as garbage");
            let previous = live.insert(record.storage_id, (*address, root));
            prop_assert!(previous.is_none(), "storage id shared by two accounts");
        }
    }

    // Slots: exactly the model's under live ids; anything else is garbage.
    let mut stored: BTreeMap<u64, BTreeMap<U256, U256>> = BTreeMap::new();
    for entry in txn.open_table(STORAGE).unwrap().iter().unwrap() {
        let (k, v) = entry.unwrap();
        let id = u64::from_be_bytes(k.value()[..8].try_into().unwrap());
        let value = U256::from_be_slice(v.value());
        prop_assert!(!value.is_zero(), "zero slot stored");
        stored.entry(id).or_default().insert(U256::from_be_slice(&k.value()[8..]), value);
    }
    for (id, slots) in &stored {
        match live.get(id) {
            Some((address, _)) => {
                prop_assert_eq!(slots, &model.accounts[address].1, "slots of {}", address)
            }
            None => prop_assert!(garbage.contains(id), "orphaned slots under id {}", id),
        }
    }
    for (id, (address, _)) in &live {
        prop_assert!(stored.contains_key(id), "slots of {} missing", address);
    }

    // Trie nodes: exactly the reachable ones for live tries.
    let nodes = txn.open_table(TRIE_NODES).unwrap();
    let mut by_trie: BTreeMap<u64, BTreeSet<Nibbles>> = BTreeMap::new();
    for entry in nodes.iter().unwrap() {
        let (id, path) = decode_node_key(entry.unwrap().0.value()).unwrap();
        by_trie.entry(id).or_default().insert(path);
    }
    let head_root = store.head().unwrap().state_root;
    let mut expected_tries = vec![(ACCOUNT_TRIE, head_root)];
    expected_tries.extend(live.iter().map(|(id, (_, root))| (*id, *root)));
    for (id, root) in &expected_tries {
        let reachable = walk(&DbTrie { table: &nodes, trie: *id }, *root).unwrap();
        let stored = by_trie.remove(id).unwrap_or_default();
        prop_assert_eq!(reachable, stored, "nodes of trie {}", id);
    }
    for id in by_trie.keys() {
        prop_assert!(garbage.contains(id), "orphaned nodes under id {}", id);
    }
    Ok(())
}

fn reopen(path: &std::path::Path, gc_budget: usize) -> Store {
    let mut store = Store::open(path).unwrap();
    store.init_genesis(&genesis()).unwrap();
    store.set_gc_budget(gc_budget);
    store
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn state_root_and_contents_match_an_independent_model(
        blocks in vec(block_spec(), 1..10),
        gc_budget in prop_oneof![Just(GC_ROWS_PER_COMMIT), 0usize..4],
    ) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("artex.redb");
        let mut store = reopen(&path, gc_budget);
        let mut model = Model::from_genesis(&genesis());
        prop_assert_eq!(store.head().unwrap().state_root, model.state_root());

        for spec in &blocks {
            let changes = to_changes(&spec.changes);
            let head = store.head().unwrap();

            // Dry runs of unrelated changes leave no trace.
            let decoy = to_changes(&spec.decoy);
            let mut with_decoy = model.clone();
            with_decoy.apply(&decoy);
            prop_assert_eq!(store.state_root_with(&decoy).unwrap(), with_decoy.state_root());

            let root = store.state_root_with(&changes).unwrap();
            // Pure: the same answer twice, and nothing written.
            prop_assert_eq!(store.state_root_with(&changes).unwrap(), root);
            prop_assert_eq!(store.head().unwrap(), head.clone());
            prop_assert_eq!(store.state_root_with(&StateChanges::default()).unwrap(), head.state_root);
            check_store(&store, &model)?;

            model.apply(&changes);
            prop_assert_eq!(root, model.state_root(), "changes: {:?}", changes);

            // `make_block` takes the header root from `state_root_with`, and
            // `commit` recomputes it and refuses a mismatch.
            let (block, cert, receipts) = make_block(&store, vec![], &changes);
            store.commit(&block, &cert, &receipts, &changes).unwrap();
            if spec.restart {
                drop(store);
                store = reopen(&path, gc_budget);
            }
            prop_assert_eq!(store.head().unwrap().state_root, model.state_root());
            check_store(&store, &model)?;
        }

        // Collecting all garbage changes nothing visible and leaves no
        // orphan behind.
        while store.collect_garbage(3).unwrap() > 0 {}
        check_store(&store, &model)?;
        let txn = store_read(&store);
        prop_assert!(txn.open_table(GARBAGE).unwrap().is_empty().unwrap());
    }
}

#[test]
fn reference_matches_known_ethereum_roots() {
    // The model's builder agrees with alloy-trie's own helpers and with the
    // empty-trie constant, so a disagreement with the store is the store's.
    assert_eq!(trie_root([]), EMPTY_ROOT_HASH);
    let mut slots = BTreeMap::new();
    slots.insert(U256::from(1u64), U256::from(0x1234u64));
    slots.insert(U256::from(2u64), U256::ZERO);
    let expected = storage_root_unhashed([(
        B256::from(U256::from(1u64).to_be_bytes()),
        U256::from(0x1234u64),
    )]);
    assert_eq!(Model::storage_root(&slots), expected);
}
