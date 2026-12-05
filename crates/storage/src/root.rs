//! State-root computation over the persisted tries, and the write plan that
//! stores the result.
//!
//! The account trie is keyed by `keccak(address)`, every storage trie by
//! `keccak(slot)`, as in Ethereum. Only the accounts in the block's changes
//! are read, and only the trie paths to them: the cost of a root follows
//! the size of the block, not of the state.

use crate::codec::{StoredAccount, db, decode_account, node_key};
use crate::tables::{ACCOUNT_TRIE, ACCOUNTS, NO_STORAGE, TRIE_NODES};
use crate::trie::{NodeSource, NodeUpdates, Trie};
use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256, keccak256};
use alloy_trie::{EMPTY_ROOT_HASH, Nibbles, TrieAccount};
use artex_interfaces::{AccountChange, StateChanges, StorageError};
use artex_primitives::{KEY_REGISTRY_ADDRESS, key_commitment, key_registry_slot};
use redb::{ReadOnlyTable, ReadTransaction, ReadableTable};
use std::collections::BTreeMap;

/// Read access to the committed state that root computation needs.
pub(crate) trait StateSource {
    /// The stored record of `address`.
    fn account(&self, address: &Address) -> Result<Option<StoredAccount>, StorageError>;
    /// RLP of the node at `path` in trie `trie`.
    fn trie_node(&self, trie: u64, path: &Nibbles) -> Result<Option<Vec<u8>>, StorageError>;
}

/// The committed state as seen by one redb read transaction.
pub(crate) struct TxnState {
    accounts: ReadOnlyTable<&'static [u8], &'static [u8]>,
    nodes: ReadOnlyTable<&'static [u8], &'static [u8]>,
}

impl TxnState {
    pub(crate) fn open(txn: &ReadTransaction) -> Result<Self, StorageError> {
        Ok(Self {
            accounts: txn.open_table(ACCOUNTS).map_err(db)?,
            nodes: txn.open_table(TRIE_NODES).map_err(db)?,
        })
    }
}

impl StateSource for TxnState {
    fn account(&self, address: &Address) -> Result<Option<StoredAccount>, StorageError> {
        read_account(&self.accounts, address)
    }

    fn trie_node(&self, trie: u64, path: &Nibbles) -> Result<Option<Vec<u8>>, StorageError> {
        let key = node_key(trie, path);
        Ok(self.nodes.get(key.as_slice()).map_err(db)?.map(|v| v.value().to_vec()))
    }
}

/// The stored record of `address` in an `ACCOUNTS` table.
pub(crate) fn read_account(
    table: &impl ReadableTable<&'static [u8], &'static [u8]>,
    address: &Address,
) -> Result<Option<StoredAccount>, StorageError> {
    table.get(address.as_slice()).map_err(db)?.map(|v| decode_account(v.value())).transpose()
}

/// One trie of a [`StateSource`], as a [`NodeSource`].
struct TrieNodes<'a, S: ?Sized> {
    source: &'a S,
    trie: u64,
}

impl<S: StateSource + ?Sized> NodeSource for TrieNodes<'_, S> {
    fn node(&self, path: &Nibbles) -> Result<Option<Vec<u8>>, StorageError> {
        self.source.trie_node(self.trie, path)
    }
}

/// Everything a commit writes for the state part of a block.
#[derive(Debug, Default)]
pub(crate) struct StatePlan {
    /// The new state root.
    pub root: B256,
    /// New record of every changed account; `None` deletes it.
    pub accounts: BTreeMap<Address, Option<StoredAccount>>,
    /// Slot writes `(storage id, slot, value)`; a zero value deletes.
    pub slots: Vec<(u64, U256, U256)>,
    /// Node changes per trie id.
    pub nodes: BTreeMap<u64, NodeUpdates>,
    /// Storage tries no account refers to any more.
    pub garbage: Vec<u64>,
    /// The next unused storage trie id after this block.
    pub next_storage_id: u64,
}

/// Validate `changes` and add the key-registry slots implied by newly
/// registered public keys. Everything downstream works on the result.
pub(crate) fn effective_changes(
    source: &impl StateSource,
    changes: &StateChanges,
) -> Result<StateChanges, StorageError> {
    let mut out = changes.clone();
    let mut registry_writes = BTreeMap::new();

    // The registry's slots commit to every registered key, and only this
    // module writes them. Execution may change nothing but its balance
    // (coins can be sent to any address); anything else would forge or
    // erase key commitments.
    match changes.accounts.get(&KEY_REGISTRY_ADDRESS) {
        None => {}
        Some(AccountChange::Updated { info, wipe_storage, storage, code, public_key })
            if !wipe_storage
                && storage.is_empty()
                && code.is_none()
                && public_key.is_none()
                && info.code_hash == KECCAK256_EMPTY => {}
        Some(_) => {
            return Err(StorageError::InvalidData(
                "only the protocol may write the key registry".into(),
            ));
        }
    }

    for (address, change) in &changes.accounts {
        let AccountChange::Updated { info, code, public_key, .. } = change else {
            continue;
        };
        if let Some(code) = code
            && keccak256(code) != info.code_hash
        {
            return Err(StorageError::InvalidData(format!("code hash mismatch for {address}")));
        }
        if let Some(pk) = public_key {
            if pk.address() != *address {
                return Err(StorageError::InvalidData(format!(
                    "public key does not belong to {address}"
                )));
            }
            registry_writes.insert(key_registry_slot(address), key_commitment(pk));
        }
    }

    if registry_writes.is_empty() {
        return Ok(out);
    }
    if let std::collections::btree_map::Entry::Vacant(slot) =
        out.accounts.entry(KEY_REGISTRY_ADDRESS)
    {
        let info = source
            .account(&KEY_REGISTRY_ADDRESS)?
            .ok_or_else(|| StorageError::InvalidData("key registry account missing".into()))?
            .info;
        slot.insert(AccountChange::Updated {
            info,
            wipe_storage: false,
            storage: BTreeMap::new(),
            code: None,
            public_key: None,
        });
    }
    match out.accounts.get_mut(&KEY_REGISTRY_ADDRESS) {
        Some(AccountChange::Updated { storage, .. }) => storage.extend(registry_writes),
        // Unreachable: a `Deleted` registry was refused above.
        _ => return Err(StorageError::InvalidData("key registry cannot be deleted".into())),
    }
    Ok(out)
}

/// Compute the state root of (committed state + `changes`) and the writes
/// that store it, without writing. `state_root` is the committed root and
/// `next_storage_id` the next unused storage trie id; `changes` must
/// already be expanded by [`effective_changes`].
///
/// A wipe (or deletion) never reads the old storage: the account gets a
/// fresh, empty storage trie under a new id and the old id is handed back
/// as garbage, to be collected in bounded steps by later commits.
pub(crate) fn compute(
    source: &impl StateSource,
    state_root: B256,
    next_storage_id: u64,
    changes: &StateChanges,
) -> Result<StatePlan, StorageError> {
    let account_nodes = TrieNodes { source, trie: ACCOUNT_TRIE };
    let mut account_trie = Trie::new(&account_nodes, state_root);
    let mut plan = StatePlan { next_storage_id, ..StatePlan::default() };

    for (address, change) in &changes.accounts {
        let old = source.account(address)?;
        let hashed_address = keccak256(address);
        let (info, wipe, storage) = match change {
            AccountChange::Deleted => {
                account_trie.remove(&hashed_address)?;
                if let Some(old) = old.filter(|o| o.storage_id != NO_STORAGE) {
                    plan.garbage.push(old.storage_id);
                }
                plan.accounts.insert(*address, None);
                continue;
            }
            AccountChange::Updated { info, wipe_storage, storage, .. } => {
                (info, *wipe_storage, storage)
            }
        };

        // The storage trie the block's slot writes apply to.
        let (base_root, base_id) = match &old {
            Some(o) if !wipe => (o.storage_root, o.storage_id),
            Some(o) => {
                if o.storage_id != NO_STORAGE {
                    plan.garbage.push(o.storage_id);
                }
                (EMPTY_ROOT_HASH, NO_STORAGE)
            }
            None => (EMPTY_ROOT_HASH, NO_STORAGE),
        };
        let (storage_root, storage_id) = if storage.is_empty() {
            (base_root, base_id)
        } else {
            let nodes = TrieNodes { source, trie: base_id };
            let mut trie = Trie::new(&nodes, base_root);
            for (slot, value) in storage {
                let key = keccak256(slot.to_be_bytes::<32>());
                if value.is_zero() {
                    trie.remove(&key)?;
                } else {
                    trie.insert(&key, alloy_rlp::encode(value))?;
                }
            }
            let (root, updates) = trie.commit()?;
            // A fresh trie (no id yet) only needs an id if it has content.
            let write_id = if base_id == NO_STORAGE && root != EMPTY_ROOT_HASH {
                let id = plan.next_storage_id;
                plan.next_storage_id = id
                    .checked_add(1)
                    .ok_or_else(|| StorageError::InvalidData("storage ids exhausted".into()))?;
                id
            } else {
                base_id
            };
            if write_id != NO_STORAGE {
                for (slot, value) in storage {
                    // Zeros in a fresh trie have nothing to delete.
                    if !(value.is_zero() && base_id == NO_STORAGE) {
                        plan.slots.push((write_id, *slot, *value));
                    }
                }
                if !updates.is_empty() {
                    plan.nodes.insert(write_id, updates);
                }
            }
            // An emptied trie has had every slot and node deleted above.
            (root, if root == EMPTY_ROOT_HASH { NO_STORAGE } else { write_id })
        };

        let leaf = TrieAccount {
            nonce: info.nonce,
            balance: info.balance,
            storage_root,
            code_hash: info.code_hash,
        };
        account_trie.insert(&hashed_address, alloy_rlp::encode(leaf))?;
        plan.accounts
            .insert(*address, Some(StoredAccount { info: info.clone(), storage_root, storage_id }));
    }

    let (root, updates) = account_trie.commit()?;
    plan.root = root;
    if !updates.is_empty() {
        plan.nodes.insert(ACCOUNT_TRIE, updates);
    }
    Ok(plan)
}

/// All non-zero storage slots of `address`, read through its record.
#[cfg(test)]
pub(crate) fn load_slots(
    txn: &ReadTransaction,
    address: &Address,
) -> Result<BTreeMap<U256, U256>, StorageError> {
    use crate::codec::{decode_u256, storage_range};
    use crate::tables::STORAGE;
    let accounts = txn.open_table(ACCOUNTS).map_err(db)?;
    let Some(account) = read_account(&accounts, address)? else {
        return Ok(BTreeMap::new());
    };
    let mut slots = BTreeMap::new();
    if account.storage_id == NO_STORAGE {
        return Ok(slots);
    }
    let table = txn.open_table(STORAGE).map_err(db)?;
    let (start, end) = storage_range(account.storage_id);
    for entry in table.range(start.as_slice()..=end.as_slice()).map_err(db)? {
        let (k, v) = entry.map_err(db)?;
        let slot = k.value().get(8..).map(U256::from_be_slice).unwrap_or_default();
        slots.insert(slot, decode_u256(v.value())?);
    }
    Ok(slots)
}
