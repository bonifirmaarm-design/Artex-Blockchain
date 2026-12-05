//! Model-based test of the state root and of what the store keeps.
//!
//! Random blocks of changes (storage writes and zero deletions, wipes,
//! deletion and re-creation, code, key registrations, coins sent to the
//! key registry, restarts) are applied both to the store and to a plain
//! in-memory model. The model's root is computed from scratch with a bare
//! `HashBuilder` over every account, independently of the store's cached
//! storage roots and incremental bookkeeping.

use super::*;
use crate::codec::slot_from_key;
use crate::tables::{STORAGE, STORAGE_ROOTS};
use alloy_trie::{HashBuilder, Nibbles};
use artex_crypto::PublicKey;
use proptest::collection::vec;
use proptest::prelude::*;
use redb::ReadableTable;
use std::sync::OnceLock;

const SLOTS: u64 = 6;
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
    all.extend([0xc1, 0xc2, 0xc3].map(Address::repeat_byte));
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
            proptest::bool::weighted(0.25),
            vec((0..SLOTS, 0u64..3), 0..5),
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
    restart: bool,
}

fn block_spec() -> impl Strategy<Value = BlockSpec> {
    (vec((0..universe().len(), spec()), 0..5), proptest::bool::weighted(0.25))
        .prop_map(|(changes, restart)| BlockSpec { changes, restart })
}

fn to_changes(spec: &BlockSpec) -> StateChanges {
    let all = universe();
    let mut c = StateChanges::default();
    for (i, s) in &spec.changes {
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

/// Everything the store keeps matches the model: accounts, slots (and no
/// zero or orphaned slot), cached storage roots, keys, code.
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
    let mut stored: BTreeMap<Address, BTreeMap<U256, U256>> = BTreeMap::new();
    for entry in txn.open_table(STORAGE).unwrap().iter().unwrap() {
        let (k, v) = entry.unwrap();
        let address = Address::from_slice(&k.value()[..20]);
        let value = U256::from_be_slice(v.value());
        prop_assert!(!value.is_zero(), "zero slot stored");
        stored.entry(address).or_default().insert(slot_from_key(k.value()).unwrap(), value);
    }
    let expected: BTreeMap<Address, BTreeMap<U256, U256>> = model
        .accounts
        .iter()
        .filter(|(_, (_, s))| !s.is_empty())
        .map(|(a, (_, s))| (*a, s.clone()))
        .collect();
    prop_assert_eq!(stored, expected, "stored slots differ from the model");

    let roots = txn.open_table(STORAGE_ROOTS).unwrap();
    for address in universe() {
        let cached = roots.get(address.as_slice()).unwrap().map(|r| B256::from_slice(r.value()));
        let expected = model
            .accounts
            .get(&address)
            .map(|(_, s)| Model::storage_root(s))
            .filter(|r| *r != EMPTY_ROOT_HASH);
        prop_assert_eq!(cached, expected, "stale cached storage root for {}", address);
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn state_root_and_contents_match_an_independent_model(blocks in vec(block_spec(), 1..8)) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("artex.redb");
        let mut store = Store::open(&path).unwrap();
        store.init_genesis(&genesis()).unwrap();
        let mut model = Model::from_genesis(&genesis());
        prop_assert_eq!(store.head().unwrap().state_root, model.state_root());

        for spec in &blocks {
            let changes = to_changes(spec);
            let head = store.head().unwrap();
            let root = store.state_root_with(&changes).unwrap();
            // Pure: the same answer twice, and nothing written.
            prop_assert_eq!(store.state_root_with(&changes).unwrap(), root);
            prop_assert_eq!(store.head().unwrap(), head.clone());
            prop_assert_eq!(store.state_root_with(&StateChanges::default()).unwrap(), head.state_root);

            model.apply(&changes);
            prop_assert_eq!(root, model.state_root(), "changes: {:?}", changes);

            let (block, cert, receipts) = make_block(&store, vec![], &changes);
            store.commit(&block, &cert, &receipts, &changes).unwrap();
            if spec.restart {
                drop(store);
                store = Store::open(&path).unwrap();
                store.init_genesis(&genesis()).unwrap();
            }
            prop_assert_eq!(store.head().unwrap().state_root, model.state_root());
            check_store(&store, &model)?;
        }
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
