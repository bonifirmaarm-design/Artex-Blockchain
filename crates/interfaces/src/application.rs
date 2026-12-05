//! The boundary between consensus and the rest of the node.
//!
//! Consensus only decides *which* block comes next. It knows nothing about
//! transactions, the EVM or the database: it talks to an [`Application`],
//! like CometBFT's ABCI. This keeps the consensus engine small and testable
//! in isolation with a mock application.

use crate::{ExecutionError, StorageError};
use artex_primitives::{Address, Block, CommitCertificate, Header, ProposedBlock, ValidatorSet};

/// Application failures.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    /// The proposed block is invalid; vote nil.
    #[error("invalid block: {0}")]
    InvalidBlock(String),
    /// Execution failed.
    #[error(transparent)]
    Execution(#[from] ExecutionError),
    /// Storage failed. The node should halt rather than continue.
    #[error(transparent)]
    Storage(#[from] StorageError),
}

/// Parameters for building a proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProposalContext {
    /// Height of the new block (head + 1).
    pub height: u64,
    /// Proposed block time, Unix milliseconds; must exceed the parent's.
    pub timestamp_ms: u64,
    /// Our validator address.
    pub proposer: Address,
}

/// What consensus needs from the node.
///
/// Heights are committed strictly one after another: height `h + 1` starts
/// only after `h` is committed, so the application always builds on and
/// verifies against the committed head state.
pub trait Application: Send + Sync {
    /// Header of the last committed block.
    fn head(&self) -> Result<Header, AppError>;

    /// Validator set responsible for `height`.
    fn validator_set(&self, height: u64) -> Result<ValidatorSet, AppError>;

    /// Build a block on top of the head: pick transactions from the pool,
    /// execute them and fill in every root. Consensus then signs it.
    fn propose(&self, ctx: ProposalContext) -> Result<ProposedBlock, AppError>;

    /// Fully check a block proposed by someone else: header fields,
    /// proposer signature, and re-execution reproducing every root.
    /// `Ok` means "prevote for it".
    fn verify(&self, block: &Block) -> Result<(), AppError>;

    /// Persist a block that reached a commit certificate. Must be
    /// idempotent: committing the head block again is a no-op.
    fn commit(&self, block: &Block, certificate: &CommitCertificate) -> Result<(), AppError>;
}
