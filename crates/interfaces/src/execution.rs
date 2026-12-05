//! Transaction execution (the EVM).

use crate::{StateChanges, StateView, StorageError};
use artex_primitives::{Address, Receipt, SignedTransaction, TxHash};

/// Execution failures that make a whole block invalid.
#[derive(Debug, thiserror::Error)]
pub enum ExecutionError {
    /// State could not be read.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// A transaction cannot be included (bad signature, nonce, funds, …).
    #[error("invalid transaction {hash}: {reason}")]
    InvalidTransaction {
        /// Offending transaction.
        hash: TxHash,
        /// Human-readable reason.
        reason: String,
    },
    /// Transactions exceed the block gas limit.
    #[error("block gas limit exceeded")]
    GasLimitExceeded,
    /// Internal EVM failure (a bug, never a user error).
    #[error("internal EVM error: {0}")]
    Internal(String),
}

/// Block-level context for execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockEnv {
    /// Chain id.
    pub chain_id: u64,
    /// Height of the block being executed.
    pub number: u64,
    /// Block time, Unix milliseconds (the EVM sees seconds).
    pub timestamp_ms: u64,
    /// Proposer: receives priority fees (`block.coinbase` in the EVM).
    pub proposer: Address,
    /// Block gas limit.
    pub gas_limit: u64,
    /// EIP-1559 base fee, in wei.
    pub base_fee_per_gas: u64,
}

/// A transaction left out of a block during proposal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedTx {
    /// Transaction hash.
    pub hash: TxHash,
    /// Why it was rejected.
    pub reason: String,
}

/// Result of executing a block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecutionOutcome {
    /// Transactions that were executed, in order.
    pub included: Vec<SignedTransaction>,
    /// One receipt per included transaction.
    pub receipts: Vec<Receipt>,
    /// Transactions skipped while building a proposal (always empty in
    /// strict mode).
    pub rejected: Vec<RejectedTx>,
    /// Total gas used.
    pub gas_used: u64,
    /// State changes to hand to [`crate::StateStore`].
    pub changes: StateChanges,
}

/// Deterministic transaction executor.
///
/// Every honest node must produce byte-identical outcomes for the same
/// input: no clocks, randomness, floating point or iteration over unordered
/// maps inside execution.
pub trait Executor: Send + Sync {
    /// Execute `txs` in order on top of `state`.
    ///
    /// * `strict = true` (verifying a received block): any invalid
    ///   transaction fails the whole block.
    /// * `strict = false` (building a proposal): invalid transactions and
    ///   ones that no longer fit are skipped and listed in
    ///   [`ExecutionOutcome::rejected`].
    fn execute(
        &self,
        state: &dyn StateView,
        env: &BlockEnv,
        txs: &[SignedTransaction],
        strict: bool,
    ) -> Result<ExecutionOutcome, ExecutionError>;

    /// Stateless checks plus a check against current state, used to admit
    /// transactions into the pool: chain id, signature (with the attached or
    /// registered key), nonce not in the past, balance covers the maximum
    /// cost, gas limit covers intrinsic gas.
    fn validate_transaction(
        &self,
        state: &dyn StateView,
        tx: &SignedTransaction,
        base_fee_per_gas: u64,
    ) -> Result<(), ExecutionError>;
}
