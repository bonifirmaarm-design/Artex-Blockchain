//! Pool of pending transactions.

use artex_primitives::{Address, Block, SignedTransaction, TxHash};

/// Reasons a transaction is refused by the pool.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum PoolError {
    /// Already in the pool.
    #[error("transaction already known")]
    AlreadyKnown,
    /// Failed validation.
    #[error("invalid transaction: {0}")]
    Invalid(String),
    /// Fee too low to replace a pending transaction with the same nonce.
    #[error("replacement transaction underpriced")]
    ReplacementUnderpriced,
    /// The pool is full and the fee is too low to evict anything.
    #[error("transaction pool is full")]
    Full,
    /// Encoded transaction too large.
    #[error("transaction too large: {0} bytes")]
    TooLarge(usize),
}

/// Pending transactions waiting for inclusion.
pub trait TxPool: Send + Sync {
    /// Validate and add a transaction (from RPC or gossip).
    fn insert(&self, tx: SignedTransaction) -> Result<TxHash, PoolError>;

    /// Best transactions for the next block: highest effective tip first,
    /// respecting per-sender nonce order, within the gas and byte budgets.
    fn select(
        &self,
        base_fee_per_gas: u64,
        gas_limit: u64,
        max_bytes: usize,
    ) -> Vec<SignedTransaction>;

    /// Drop transactions included in `block` and any made invalid by it.
    fn on_block_committed(&self, block: &Block);

    /// A pending transaction by hash.
    fn get(&self, hash: &TxHash) -> Option<SignedTransaction>;

    /// Number of pending transactions.
    fn len(&self) -> usize;

    /// Whether the pool is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The nonce `sender`'s next transaction should use, counting its
    /// executable pooled transactions (`eth_getTransactionCount(.., "pending")`),
    /// or `None` if the pool holds nothing executable for the sender.
    fn pending_nonce(&self, sender: &Address) -> Option<u64> {
        let _ = sender;
        None
    }
}
