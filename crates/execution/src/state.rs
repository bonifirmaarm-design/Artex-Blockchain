//! The block-level state overlay: committed state ([`StateView`]) plus the
//! changes of the transactions executed so far in the block.
//!
//! It is revm's [`Database`] for every transaction of the block, absorbs
//! each transaction's resulting state, and finally turns the accumulated
//! changes into [`StateChanges`] for storage.

use artex_crypto::PublicKey;
use artex_interfaces::{
    AccountChange, AccountInfo, ExecutionError, StateChanges, StateView, StorageError,
};
use artex_primitives::{Address, B256, KECCAK256_EMPTY, U256};
use revm::bytecode::Bytecode;
use revm::database_interface::{DBErrorMarker, Database};
use revm::state::{AccountInfo as EvmAccountInfo, EvmState};
use std::collections::BTreeMap;

/// A [`StorageError`] passed through revm.
#[derive(Debug)]
pub(crate) struct DbError(pub(crate) StorageError);

impl core::fmt::Display for DbError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

impl core::error::Error for DbError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.0)
    }
}

impl DBErrorMarker for DbError {}

/// One account as changed by the block so far.
#[derive(Debug, Clone, Default)]
struct Entry {
    /// Current fields; `None` once the account no longer exists.
    info: Option<AccountInfo>,
    /// Slots written in this block (final values; zero means empty).
    storage: BTreeMap<U256, U256>,
    /// The committed storage of the account no longer applies (it was
    /// destroyed or re-created in this block).
    storage_cleared: bool,
}

/// Committed state plus the block's changes so far.
pub(crate) struct BlockState<'a> {
    base: &'a dyn StateView,
    accounts: BTreeMap<Address, Entry>,
    /// Code deployed in this block, by hash.
    code: BTreeMap<B256, Bytecode>,
}

impl<'a> BlockState<'a> {
    pub(crate) fn new(base: &'a dyn StateView) -> Self {
        Self { base, accounts: BTreeMap::new(), code: BTreeMap::new() }
    }

    /// The account as seen by the next transaction.
    pub(crate) fn account(&self, address: &Address) -> Result<Option<AccountInfo>, StorageError> {
        match self.accounts.get(address) {
            Some(entry) => Ok(entry.info.clone()),
            None => self.base.account(address),
        }
    }

    /// The key registered for `address` before this block.
    pub(crate) fn committed_public_key(
        &self,
        address: &Address,
    ) -> Result<Option<PublicKey>, StorageError> {
        self.base.public_key(address)
    }

    /// Absorb the state produced by one executed transaction.
    pub(crate) fn commit(&mut self, state: EvmState) {
        // `EvmState` is a hash map, but every account is applied
        // independently into an ordered map, so the order does not matter.
        for (address, account) in state {
            if !account.is_touched() {
                continue;
            }
            let entry = self.accounts.entry(address).or_default();
            // EIP-6780: revm only flags accounts destroyed in the transaction
            // that created them. EIP-161: touched empty accounts disappear.
            if account.is_selfdestructed() || account.is_empty() {
                *entry = Entry { info: None, storage: BTreeMap::new(), storage_cleared: true };
                continue;
            }
            if account.is_created() {
                entry.storage.clear();
                entry.storage_cleared = true;
                if let Some(code) = &account.info.code
                    && account.info.code_hash != KECCAK256_EMPTY
                {
                    self.code.insert(account.info.code_hash, code.clone());
                }
            }
            for (slot, value) in account.changed_storage_slots() {
                entry.storage.insert(*slot, value.present_value());
            }
            entry.info = Some(AccountInfo {
                nonce: account.info.nonce,
                balance: account.info.balance,
                code_hash: account.info.code_hash,
            });
        }
    }

    /// The block's net effect on committed state.
    ///
    /// `new_keys` are the public keys registered by included transactions.
    pub(crate) fn into_changes(
        self,
        new_keys: &BTreeMap<Address, PublicKey>,
    ) -> Result<StateChanges, ExecutionError> {
        let mut changes = StateChanges::default();
        for (address, entry) in self.accounts {
            let base = self.base.account(&address)?;
            let Some(info) = entry.info else {
                if base.is_some() {
                    changes.accounts.insert(address, AccountChange::Deleted);
                }
                continue;
            };
            let wipe_storage = entry.storage_cleared && base.is_some();
            let mut storage = BTreeMap::new();
            for (slot, value) in entry.storage {
                let committed = if entry.storage_cleared {
                    U256::ZERO
                } else {
                    self.base.storage(&address, &slot)?
                };
                if value != committed {
                    storage.insert(slot, value);
                }
            }
            let code = if info.code_hash != KECCAK256_EMPTY
                && base.as_ref().map(|b| b.code_hash) != Some(info.code_hash)
            {
                let code = self.code.get(&info.code_hash).ok_or_else(|| {
                    ExecutionError::Internal(format!("deployed code of {address} is missing"))
                })?;
                Some(code.original_bytes())
            } else {
                None
            };
            let public_key = new_keys.get(&address).cloned();
            if base.as_ref() == Some(&info)
                && storage.is_empty()
                && !wipe_storage
                && code.is_none()
                && public_key.is_none()
            {
                continue;
            }
            changes.accounts.insert(
                address,
                AccountChange::Updated { info, wipe_storage, storage, code, public_key },
            );
        }
        for address in new_keys.keys() {
            if !matches!(changes.accounts.get(address), Some(AccountChange::Updated { .. })) {
                return Err(ExecutionError::Internal(format!(
                    "key registered for {address}, whose account was not updated"
                )));
            }
        }
        Ok(changes)
    }
}

fn to_evm(info: AccountInfo) -> EvmAccountInfo {
    let evm = EvmAccountInfo::new(info.balance, info.nonce, info.code_hash, Bytecode::default());
    if info.code_hash == KECCAK256_EMPTY {
        evm
    } else {
        // Loaded lazily through `code_by_hash` when the EVM needs it.
        evm.without_code()
    }
}

impl Database for BlockState<'_> {
    type Error = DbError;

    fn basic(&mut self, address: Address) -> Result<Option<EvmAccountInfo>, DbError> {
        Ok(self.account(&address).map_err(DbError)?.map(to_evm))
    }

    fn code_by_hash(&mut self, code_hash: B256) -> Result<Bytecode, DbError> {
        if code_hash == KECCAK256_EMPTY {
            return Ok(Bytecode::default());
        }
        if let Some(code) = self.code.get(&code_hash) {
            return Ok(code.clone());
        }
        let bytes =
            self.base.code(&code_hash).map_err(DbError)?.ok_or_else(|| {
                DbError(StorageError::Corrupted(format!("missing code {code_hash}")))
            })?;
        Bytecode::new_raw_checked(bytes)
            .map_err(|e| DbError(StorageError::Corrupted(format!("code {code_hash}: {e}"))))
    }

    fn storage(&mut self, address: Address, index: U256) -> Result<U256, DbError> {
        if let Some(entry) = self.accounts.get(&address) {
            if let Some(value) = entry.storage.get(&index) {
                return Ok(*value);
            }
            if entry.storage_cleared || entry.info.is_none() {
                return Ok(U256::ZERO);
            }
        }
        self.base.storage(&address, &index).map_err(DbError)
    }

    /// `StateView` has no access to past block hashes, so `BLOCKHASH`
    /// returns zero (see the crate documentation).
    fn block_hash(&mut self, _number: u64) -> Result<B256, DbError> {
        Ok(B256::ZERO)
    }
}
