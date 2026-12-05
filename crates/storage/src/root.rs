//! State-root computation (Ethereum Merkle-Patricia trie).

use crate::codec::{db, decode_account, decode_b256, decode_u256, slot_from_key, storage_range};
use crate::tables::{ACCOUNTS, STORAGE, STORAGE_ROOTS};
use alloy_primitives::{Address, B256, KECCAK256_EMPTY, U256, keccak256};
use alloy_trie::root::{state_root_unhashed, storage_root_unhashed};
use alloy_trie::{EMPTY_ROOT_HASH, TrieAccount};
use artex_interfaces::{AccountChange, StateChanges, StorageError};
use artex_primitives::{KEY_REGISTRY_ADDRESS, key_commitment, key_registry_slot};
use redb::{ReadTransaction, ReadableTable};
use std::collections::BTreeMap;

/// Root of the state after applying a set of changes.
pub(crate) struct RootOutcome {
    /// The new state root.
    pub root: B256,
    /// New storage root of every changed account (`EMPTY_ROOT_HASH` for
    /// deleted or storage-less accounts).
    pub storage_roots: BTreeMap<Address, B256>,
}

/// Validate `changes` and add the key-registry slots implied by newly
/// registered public keys. Everything downstream works on the result.
pub(crate) fn effective_changes(
    txn: &ReadTransaction,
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
        let table = txn.open_table(ACCOUNTS).map_err(db)?;
        let info = table
            .get(KEY_REGISTRY_ADDRESS.as_slice())
            .map_err(db)?
            .map(|v| decode_account(v.value()))
            .transpose()?
            .ok_or_else(|| StorageError::InvalidData("key registry account missing".into()))?;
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

/// All non-zero storage slots of `address`.
pub(crate) fn load_slots(
    txn: &ReadTransaction,
    address: &Address,
) -> Result<BTreeMap<U256, U256>, StorageError> {
    let table = txn.open_table(STORAGE).map_err(db)?;
    let (start, end) = storage_range(address);
    let mut slots = BTreeMap::new();
    for entry in table.range(start.as_slice()..=end.as_slice()).map_err(db)? {
        let (k, v) = entry.map_err(db)?;
        slots.insert(slot_from_key(k.value())?, decode_u256(v.value())?);
    }
    Ok(slots)
}

/// Storage-trie root over non-zero slots.
pub(crate) fn storage_root(slots: &BTreeMap<U256, U256>) -> B256 {
    storage_root_unhashed(
        slots.iter().filter(|(_, v)| !v.is_zero()).map(|(k, v)| (B256::from(k.to_be_bytes()), *v)),
    )
}

/// Compute the state root of (committed state + `changes`) without writing.
/// `changes` must already be expanded by [`effective_changes`].
pub(crate) fn compute(
    txn: &ReadTransaction,
    changes: &StateChanges,
) -> Result<RootOutcome, StorageError> {
    let accounts = txn.open_table(ACCOUNTS).map_err(db)?;
    let roots = txn.open_table(STORAGE_ROOTS).map_err(db)?;

    let mut state: BTreeMap<Address, TrieAccount> = BTreeMap::new();
    for entry in accounts.iter().map_err(db)? {
        let (k, v) = entry.map_err(db)?;
        let address = Address::try_from(k.value())
            .map_err(|_| StorageError::Corrupted("account key length".into()))?;
        let info = decode_account(v.value())?;
        let storage_root = match roots.get(k.value()).map_err(db)? {
            Some(r) => decode_b256("storage root", r.value())?,
            None => EMPTY_ROOT_HASH,
        };
        state.insert(
            address,
            TrieAccount::new(info.nonce, info.balance, storage_root, info.code_hash),
        );
    }

    let mut storage_roots = BTreeMap::new();
    for (address, change) in &changes.accounts {
        match change {
            AccountChange::Deleted => {
                state.remove(address);
                storage_roots.insert(*address, EMPTY_ROOT_HASH);
            }
            AccountChange::Updated { info, wipe_storage, storage, .. } => {
                let root = if !wipe_storage && storage.is_empty() {
                    state.get(address).map_or(EMPTY_ROOT_HASH, |a| a.storage_root)
                } else {
                    let mut slots =
                        if *wipe_storage { BTreeMap::new() } else { load_slots(txn, address)? };
                    for (slot, value) in storage {
                        if value.is_zero() {
                            slots.remove(slot);
                        } else {
                            slots.insert(*slot, *value);
                        }
                    }
                    storage_root(&slots)
                };
                storage_roots.insert(*address, root);
                state.insert(
                    *address,
                    TrieAccount::new(info.nonce, info.balance, root, info.code_hash),
                );
            }
        }
    }

    Ok(RootOutcome { root: state_root_unhashed(state), storage_roots })
}
