//! Persistent storage of blocks and world state.

use artex_crypto::PublicKey;
use artex_primitives::{
    Address, B256, Block, BlockHash, BlockNumber, Bytes, CommitCertificate, Header,
    KECCAK256_EMPTY, Receipt, SignedTransaction, TxHash, U256,
};
use std::collections::BTreeMap;
use std::sync::Arc;

/// Storage failures.
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    /// The database reported an error.
    #[error("database error: {0}")]
    Database(String),
    /// Stored data failed to decode: the database is corrupted.
    #[error("corrupted data: {0}")]
    Corrupted(String),
    /// A block was committed out of order.
    #[error("expected block {expected}, got {got}")]
    NonSequential {
        /// Next expected height.
        expected: BlockNumber,
        /// Height offered.
        got: BlockNumber,
    },
    /// A committed block's parent hash does not match the head.
    #[error("block does not extend the current head")]
    WrongParent,
    /// The store has no genesis yet.
    #[error("storage not initialised with a genesis block")]
    Uninitialised,
    /// The header's state root differs from the root of the resulting state.
    #[error("state root mismatch: header {expected}, computed {computed}")]
    StateRootMismatch {
        /// Root claimed by the header.
        expected: B256,
        /// Root of the state after applying the changes.
        computed: B256,
    },
    /// The data handed to storage is inconsistent (a bug in the caller).
    #[error("invalid data: {0}")]
    InvalidData(String),
}

/// Account fields visible to the EVM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountInfo {
    /// Number of transactions sent (or contracts created, for contracts).
    pub nonce: u64,
    /// Balance in wei.
    pub balance: U256,
    /// Keccak-256 of the contract code; `keccak256([])` for plain accounts.
    pub code_hash: B256,
}

impl Default for AccountInfo {
    /// An empty account: no nonce, no balance, no code.
    fn default() -> Self {
        Self { nonce: 0, balance: U256::ZERO, code_hash: KECCAK256_EMPTY }
    }
}

/// Read-only view of the world state at one block.
///
/// Implementations must be cheap to clone behind an `Arc` and must not
/// change while a reader holds them (snapshot semantics).
pub trait StateView: Send + Sync {
    /// Account fields, or `None` if the account does not exist.
    fn account(&self, address: &Address) -> Result<Option<AccountInfo>, StorageError>;
    /// Value of a contract storage slot (zero if unset).
    fn storage(&self, address: &Address, slot: &U256) -> Result<U256, StorageError>;
    /// Contract bytecode by its hash.
    fn code(&self, code_hash: &B256) -> Result<Option<Bytes>, StorageError>;
    /// The ML-DSA key registered for an account by its first transaction.
    ///
    /// Kept separate from [`AccountInfo`] because it is ~2 KB and the EVM
    /// reads accounts constantly but only transaction validation needs keys.
    fn public_key(&self, address: &Address) -> Result<Option<PublicKey>, StorageError>;
    /// Root hash of this state.
    fn state_root(&self) -> B256;
}

/// The change to one account produced by executing a block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountChange {
    /// The account was created or modified.
    Updated {
        /// New account fields.
        info: AccountInfo,
        /// Discard all previously stored slots before applying `storage`
        /// (a contract re-created at the same address).
        wipe_storage: bool,
        /// Changed storage slots (a zero value deletes the slot).
        storage: BTreeMap<U256, U256>,
        /// Newly deployed code, if any.
        code: Option<Bytes>,
        /// Public key registered in this block, if any. Storage records it
        /// and commits to it through the key registry
        /// ([`artex_primitives::KEY_REGISTRY_ADDRESS`]); execution must not
        /// write registry slots itself.
        public_key: Option<PublicKey>,
    },
    /// The account was deleted (e.g. emptied, EIP-161).
    Deleted,
}

/// All state changes of a block, keyed by address for deterministic order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StateChanges {
    /// Per-account changes.
    pub accounts: BTreeMap<Address, AccountChange>,
}

/// Where a transaction was included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxLocation {
    /// Block hash.
    pub block_hash: BlockHash,
    /// Block height.
    pub block_number: BlockNumber,
    /// Position in the block.
    pub index: u32,
}

/// Read access to committed blocks.
pub trait BlockStore: Send + Sync {
    /// Header of the latest committed block.
    fn head(&self) -> Result<Header, StorageError>;
    /// Header at `number`.
    fn header_by_number(&self, number: BlockNumber) -> Result<Option<Header>, StorageError>;
    /// Block by hash.
    fn block_by_hash(&self, hash: &BlockHash) -> Result<Option<Block>, StorageError>;
    /// Block by height.
    fn block_by_number(&self, number: BlockNumber) -> Result<Option<Block>, StorageError>;
    /// Commit certificate that finalised the block at `number`.
    fn certificate(&self, number: BlockNumber) -> Result<Option<CommitCertificate>, StorageError>;
    /// A committed transaction and its location.
    fn transaction(
        &self,
        hash: &TxHash,
    ) -> Result<Option<(SignedTransaction, TxLocation)>, StorageError>;
    /// Receipt of a committed transaction.
    fn receipt(&self, hash: &TxHash) -> Result<Option<Receipt>, StorageError>;
    /// All receipts of the block at `number`, in transaction order.
    ///
    /// The default looks them up one by one; stores should override it
    /// with a single read (block explorers and log queries call it often).
    fn block_receipts(&self, number: BlockNumber) -> Result<Option<Vec<Receipt>>, StorageError> {
        let Some(block) = self.block_by_number(number)? else {
            return Ok(None);
        };
        block
            .transactions
            .iter()
            .map(|tx| {
                self.receipt(&tx.hash())?.ok_or_else(|| {
                    StorageError::Corrupted(format!("missing receipt in block {number}"))
                })
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some)
    }
}

/// World-state access and atomic block commits.
pub trait StateStore: Send + Sync {
    /// Snapshot of the state after the head block.
    fn latest_state(&self) -> Result<Arc<dyn StateView>, StorageError>;

    /// State root that would result from applying `changes` to the head
    /// state, without writing anything. Used to fill in and to check
    /// `header.state_root` before a block is committed.
    fn state_root_with(&self, changes: &StateChanges) -> Result<B256, StorageError>;

    /// Atomically persist a finalised block: the block, its certificate,
    /// receipts, transaction index and state changes. Either everything is
    /// written or nothing is. The block must extend the current head.
    fn commit(
        &self,
        block: &Block,
        certificate: &CommitCertificate,
        receipts: &[Receipt],
        changes: &StateChanges,
    ) -> Result<(), StorageError>;
}

/// Full storage: blocks plus state.
pub trait Storage: BlockStore + StateStore {}

impl<T: BlockStore + StateStore + ?Sized> Storage for T {}
