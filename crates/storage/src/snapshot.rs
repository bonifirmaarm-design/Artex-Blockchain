//! Read-only snapshots of the committed state.

use crate::codec::{db, decode_u256, storage_key};
use crate::root::read_account;
use crate::tables::{ACCOUNTS, CODE, NO_STORAGE, PUBLIC_KEYS, STORAGE};
use alloy_primitives::{Address, B256, Bytes, U256};
use artex_crypto::PublicKey;
use artex_interfaces::{AccountInfo, StateView, StorageError};
use redb::ReadTransaction;

/// A consistent view of the state after one committed block.
///
/// Backed by a redb read transaction (MVCC): blocks committed later are not
/// visible, and holding a snapshot never blocks writers.
pub struct Snapshot {
    txn: ReadTransaction,
    state_root: B256,
}

impl Snapshot {
    pub(crate) fn new(txn: ReadTransaction, state_root: B256) -> Self {
        Self { txn, state_root }
    }
}

impl core::fmt::Debug for Snapshot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Snapshot").field("state_root", &self.state_root).finish_non_exhaustive()
    }
}

impl StateView for Snapshot {
    fn account(&self, address: &Address) -> Result<Option<AccountInfo>, StorageError> {
        let table = self.txn.open_table(ACCOUNTS).map_err(db)?;
        Ok(read_account(&table, address)?.map(|a| a.info))
    }

    fn storage(&self, address: &Address, slot: &U256) -> Result<U256, StorageError> {
        // Slots live under the account's current storage trie id: slots of
        // a wiped or deleted storage are unreachable even before they are
        // garbage-collected.
        let accounts = self.txn.open_table(ACCOUNTS).map_err(db)?;
        let id = match read_account(&accounts, address)? {
            Some(a) if a.storage_id != NO_STORAGE => a.storage_id,
            _ => return Ok(U256::ZERO),
        };
        let table = self.txn.open_table(STORAGE).map_err(db)?;
        match table.get(storage_key(id, slot).as_slice()).map_err(db)? {
            Some(v) => decode_u256(v.value()),
            None => Ok(U256::ZERO),
        }
    }

    fn code(&self, code_hash: &B256) -> Result<Option<Bytes>, StorageError> {
        let table = self.txn.open_table(CODE).map_err(db)?;
        Ok(table.get(code_hash.as_slice()).map_err(db)?.map(|v| Bytes::copy_from_slice(v.value())))
    }

    fn public_key(&self, address: &Address) -> Result<Option<PublicKey>, StorageError> {
        let table = self.txn.open_table(PUBLIC_KEYS).map_err(db)?;
        table
            .get(address.as_slice())
            .map_err(db)?
            .map(|v| {
                PublicKey::from_bytes(v.value())
                    .map_err(|e| StorageError::Corrupted(format!("public key: {e}")))
            })
            .transpose()
    }

    fn state_root(&self) -> B256 {
        self.state_root
    }
}
