//! [`NodeApp`]: the node's side of the consensus boundary.
//!
//! Consensus decides *which* block comes next; [`NodeApp`] builds blocks
//! from the pool ([`Application::propose`]), fully checks blocks from other
//! validators ([`Application::verify`]) and persists finalised blocks
//! ([`Application::commit`]). Storage, executor and pool are injected as
//! trait objects, so tests can substitute any of them.

use alloy_rlp::Encodable;
use artex_crypto::Signature;
use artex_interfaces::{
    AppError, Application, BlockEnv, ExecutionError, ExecutionOutcome, Executor, ProposalContext,
    StateChanges, Storage, StorageError, TxPool,
};
use artex_primitives::{
    B256, Block, Bloom, Bytes, CommitCertificate, Header, MAX_BLOCK_SIZE_BYTES, ProposedBlock,
    Receipt, SignedTransaction, ValidatorSet, next_base_fee, receipts_root, tx_root,
};
use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

/// A block may be timestamped at most this far ahead of the local clock.
pub const MAX_FUTURE_DRIFT_MS: u64 = 10_000;

/// Bytes reserved for the header, the proposer signature and RLP list
/// headers when the pool fills a block, so that the encoded block always
/// stays within [`MAX_BLOCK_SIZE_BYTES`].
pub const BLOCK_OVERHEAD_BYTES: usize = 16 * 1024;

/// The pool budgets by the sum of gas *limits*, while a block is bounded by
/// gas *used*: proposals ask the pool for this many block gas limits and let
/// execution drop what no longer fits, so one transaction with a huge gas
/// limit cannot crowd out the rest of the block.
pub const SELECT_GAS_FACTOR: u64 = 4;

/// Number of executed-but-uncommitted blocks remembered (proposals and
/// verified blocks of several rounds at the same height).
const CACHE_CAPACITY: usize = 4;

/// Re-executions of a trimmed proposal before falling back to an empty one.
const MAX_TRIMS: u32 = 2;

/// RLP size of the proposer signature (string header + bytes).
const SIGNATURE_RLP_LEN: usize = artex_crypto::SIGNATURE_LEN.saturating_add(3);
/// Upper bound of an RLP list header.
const LIST_HEADER_MAX: usize = 9;

/// Upper bound of the encoded size of `header` + `txs` once sealed.
fn sealed_size(header: &Header, txs: &[SignedTransaction]) -> usize {
    txs.iter()
        .map(Encodable::length)
        .fold(header.length(), usize::saturating_add)
        .saturating_add(SIGNATURE_RLP_LEN)
        .saturating_add(LIST_HEADER_MAX.saturating_mul(2))
}

/// The longest prefix of `outcome.included` that fits `gas_limit` and the
/// transaction byte budget.
fn fitting_prefix(outcome: &ExecutionOutcome, gas_limit: u64) -> Vec<SignedTransaction> {
    let budget = MAX_BLOCK_SIZE_BYTES.saturating_sub(BLOCK_OVERHEAD_BYTES);
    let mut bytes = 0usize;
    let mut out = Vec::new();
    for (tx, receipt) in outcome.included.iter().zip(&outcome.receipts) {
        bytes = bytes.saturating_add(tx.length());
        if bytes > budget || receipt.cumulative_gas_used > gas_limit {
            break;
        }
        out.push(tx.clone());
    }
    out
}

/// Default `extra_data` of proposed blocks.
const DEFAULT_EXTRA_DATA: &[u8] = concat!("artex/", env!("CARGO_PKG_VERSION")).as_bytes();

/// Wall-clock source, injectable for tests.
///
/// Only [`Application::verify`] reads it (the "not too far in the future"
/// rule); execution never does.
pub trait Clock: Send + Sync {
    /// Current Unix time in milliseconds.
    fn now_ms(&self) -> u64;
}

/// The operating system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        unix_time_ms()
    }
}

/// Current Unix time in milliseconds (0 if the clock is before 1970).
pub fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// The outcome of executing a block, kept until it is committed.
struct Executed {
    block_hash: B256,
    parent_hash: B256,
    /// A proposer signature verified for this block (`verify`); `None` for
    /// our own proposals, which are signed after `propose`.
    signature: Option<Signature>,
    receipts: Vec<Receipt>,
    changes: StateChanges,
}

/// Which header rules apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rules {
    /// A proposal (`verify`): every rule, including the local clock and the
    /// proposer signature.
    Proposal,
    /// A block with a commit certificate (`commit`, sync): final whatever
    /// our clock says, and whatever its proposer signature says. The block
    /// hash, which the certificate signs, covers the header and (through
    /// `tx_root`) the transactions but not the proposer signature, so
    /// anyone relaying a decided block can replace that signature; refusing
    /// the block for it would let them stop a node (the consensus engine
    /// halts when a commit fails).
    Certified,
}

/// The [`Application`] of an Artex node.
///
/// All three block operations are serialised by one lock, so every block
/// is built and checked against a stable head. The outcome of the last few
/// proposed or verified blocks is cached by block hash, so a `commit` that
/// follows `propose` or `verify` writes the cached result instead of
/// executing again.
pub struct NodeApp {
    chain_id: u64,
    storage: Arc<dyn Storage>,
    executor: Arc<dyn Executor>,
    pool: Arc<dyn TxPool>,
    validators: ValidatorSet,
    clock: Arc<dyn Clock>,
    extra_data: Bytes,
    cache: Mutex<VecDeque<Executed>>,
    lock: Mutex<()>,
}

impl core::fmt::Debug for NodeApp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NodeApp")
            .field("chain_id", &self.chain_id)
            .field("validators", &self.validators.len())
            .finish_non_exhaustive()
    }
}

fn invalid(reason: impl Into<String>) -> AppError {
    AppError::InvalidBlock(reason.into())
}

/// Execution errors caused by the block's content make it invalid; the rest
/// are failures of this node.
fn execution_error(e: ExecutionError) -> AppError {
    match e {
        ExecutionError::InvalidTransaction { hash, reason } => {
            invalid(format!("invalid transaction {hash}: {reason}"))
        }
        ExecutionError::GasLimitExceeded => invalid("transactions exceed the block gas limit"),
        other => AppError::Execution(other),
    }
}

/// Union of the receipts' blooms.
fn logs_bloom(receipts: &[Receipt]) -> Bloom {
    let mut bloom = Bloom::ZERO;
    for r in receipts {
        bloom.accrue_bloom(&r.bloom());
    }
    bloom
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // Guarded state is replaced wholesale, never left half-updated.
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl NodeApp {
    /// An application over `storage` (which must hold the genesis block),
    /// validating with `executor` and building blocks from `pool`.
    ///
    /// `validators` is the static validator set from genesis.
    pub fn new(
        chain_id: u64,
        storage: Arc<dyn Storage>,
        executor: Arc<dyn Executor>,
        pool: Arc<dyn TxPool>,
        validators: ValidatorSet,
    ) -> Self {
        Self {
            chain_id,
            storage,
            executor,
            pool,
            validators,
            clock: Arc::new(SystemClock),
            extra_data: Bytes::from_static(DEFAULT_EXTRA_DATA),
            cache: Mutex::new(VecDeque::new()),
            lock: Mutex::new(()),
        }
    }

    /// Use `clock` for the future-timestamp rule of `verify`.
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// `extra_data` of proposed blocks (truncated to 32 bytes).
    pub fn with_extra_data(mut self, data: &[u8]) -> Self {
        let n = data.len().min(Header::MAX_EXTRA_DATA);
        self.extra_data = Bytes::copy_from_slice(data.get(..n).unwrap_or_default());
        self
    }

    /// The chain id.
    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// The (static) validator set.
    pub fn validators(&self) -> &ValidatorSet {
        &self.validators
    }

    /// The storage the application commits to.
    pub fn storage(&self) -> &Arc<dyn Storage> {
        &self.storage
    }

    /// Import a finalised block received from a peer (block sync): the
    /// certificate is checked against the validator set first, then the
    /// block is committed with every header rule (except the clock and the
    /// proposer signature, see `commit`) and a strict re-execution. All of it happens under the block lock, so a
    /// consensus commit of the same block in between is a no-op, not an
    /// error. Blocks at or below the head that are already stored are
    /// accepted as no-ops.
    pub fn import_certified(
        &self,
        block: &Block,
        certificate: &CommitCertificate,
    ) -> Result<(), AppError> {
        self.check_certificate(block, certificate)?;
        self.commit(block, certificate)
    }

    fn check_certificate(&self, block: &Block, cert: &CommitCertificate) -> Result<(), AppError> {
        if cert.height != block.header.number || cert.block_hash != block.hash() {
            return Err(invalid("commit certificate is for another block"));
        }
        let set = self.validator_set(block.header.number)?;
        cert.verify(self.chain_id, &set)
            .map_err(|e| invalid(format!("invalid commit certificate: {e}")))
    }

    fn check_already_committed(&self, block: &Block) -> Result<(), AppError> {
        match self.storage.header_by_number(block.header.number)? {
            Some(h) if h.hash() == block.hash() => Ok(()),
            _ => Err(invalid(format!(
                "block {} conflicts with the committed block at that height",
                block.header.number
            ))),
        }
    }

    /// Every header rule that needs no execution. [`Rules::Certified`]
    /// skips the "not too far in the future" rule and the proposer
    /// signature: a commit certificate is authoritative over both.
    fn check_header(&self, block: &Block, parent: &Header, rules: Rules) -> Result<(), AppError> {
        let h = &block.header;
        if h.chain_id != self.chain_id {
            return Err(invalid(format!(
                "chain id {} (this chain is {})",
                h.chain_id, self.chain_id
            )));
        }
        let next = parent.number.checked_add(1).ok_or_else(|| invalid("height overflow"))?;
        if h.number != next {
            return Err(invalid(format!("block number {}, expected {next}", h.number)));
        }
        if h.parent_hash != parent.hash() {
            return Err(invalid(format!(
                "parent hash {} is not the head {}",
                h.parent_hash,
                parent.hash()
            )));
        }
        if h.timestamp_ms <= parent.timestamp_ms {
            return Err(invalid(format!(
                "timestamp {} is not after the parent's {}",
                h.timestamp_ms, parent.timestamp_ms
            )));
        }
        if rules == Rules::Proposal {
            let limit = self.clock.now_ms().saturating_add(MAX_FUTURE_DRIFT_MS);
            if h.timestamp_ms > limit {
                return Err(invalid(format!(
                    "timestamp {} is more than {MAX_FUTURE_DRIFT_MS} ms in the future",
                    h.timestamp_ms
                )));
            }
        }
        if h.gas_limit != parent.gas_limit {
            return Err(invalid(format!(
                "gas limit {} differs from the parent's {}",
                h.gas_limit, parent.gas_limit
            )));
        }
        let base_fee = next_base_fee(parent);
        if h.base_fee_per_gas != base_fee {
            return Err(invalid(format!("base fee {}, expected {base_fee}", h.base_fee_per_gas)));
        }
        if h.extra_data.len() > Header::MAX_EXTRA_DATA {
            return Err(invalid(format!(
                "extra data is {} bytes, the limit is {}",
                h.extra_data.len(),
                Header::MAX_EXTRA_DATA
            )));
        }
        if h.gas_used > h.gas_limit {
            return Err(invalid(format!("gas used {} exceeds the gas limit", h.gas_used)));
        }
        let set = self.validator_set(h.number)?;
        if h.validators_hash != set.hash() {
            return Err(invalid(format!(
                "validators hash {} is not {}",
                h.validators_hash,
                set.hash()
            )));
        }
        let proposer = set
            .index_of(&h.proposer)
            .and_then(|i| set.get(i))
            .ok_or_else(|| invalid(format!("proposer {} is not a validator", h.proposer)))?;
        let size = block.length();
        if size > MAX_BLOCK_SIZE_BYTES {
            return Err(invalid(format!(
                "block is {size} bytes, the limit is {MAX_BLOCK_SIZE_BYTES}"
            )));
        }
        if !block.tx_root_matches() {
            return Err(invalid("transaction root does not match the transactions"));
        }
        if rules == Rules::Proposal {
            block
                .verify_signature(&proposer.public_key)
                .map_err(|_| invalid("invalid proposer signature"))?;
        }
        Ok(())
    }

    /// `block` as it should be stored: with its own proposer signature if
    /// that is valid, otherwise with `verified` (the signature of the same
    /// block checked by `verify`), otherwise as received.
    fn with_valid_signature<'a>(
        &self,
        block: &'a Block,
        verified: Option<Signature>,
    ) -> Cow<'a, Block> {
        if verified.as_ref() == Some(&block.signature) {
            return Cow::Borrowed(block);
        }
        let valid = self
            .validators
            .index_of(&block.header.proposer)
            .and_then(|i| self.validators.get(i))
            .is_some_and(|v| block.verify_signature(&v.public_key).is_ok());
        match verified {
            _ if valid => Cow::Borrowed(block),
            Some(signature) => Cow::Owned(Block {
                header: block.header.clone(),
                signature,
                transactions: block.transactions.clone(),
            }),
            None => {
                tracing::warn!(
                    number = block.header.number,
                    hash = %block.hash(),
                    "certified block carries an invalid proposer signature; stored as received"
                );
                Cow::Borrowed(block)
            }
        }
    }

    /// Strict re-execution on top of the head, reproducing every root.
    fn execute_block(&self, block: &Block, parent: &Header) -> Result<Executed, AppError> {
        let h = &block.header;
        let state = self.storage.latest_state()?;
        if state.state_root() != parent.state_root {
            return Err(invalid("the head moved while the block was being checked"));
        }
        let env = BlockEnv {
            chain_id: h.chain_id,
            number: h.number,
            timestamp_ms: h.timestamp_ms,
            proposer: h.proposer,
            gas_limit: h.gas_limit,
            base_fee_per_gas: h.base_fee_per_gas,
        };
        let outcome = self
            .executor
            .execute(state.as_ref(), &env, &block.transactions, true)
            .map_err(execution_error)?;
        drop(state);
        if outcome.included.len() != block.transactions.len() || !outcome.rejected.is_empty() {
            return Err(invalid("strict execution skipped transactions"));
        }
        if outcome.gas_used != h.gas_used {
            return Err(invalid(format!(
                "gas used {}, execution used {}",
                h.gas_used, outcome.gas_used
            )));
        }
        let receipts = receipts_root(&outcome.receipts);
        if receipts != h.receipts_root {
            return Err(invalid(format!(
                "receipts root {}, execution gives {receipts}",
                h.receipts_root
            )));
        }
        if logs_bloom(&outcome.receipts) != h.logs_bloom {
            return Err(invalid("logs bloom does not match the receipts"));
        }
        let state_root = self.storage.state_root_with(&outcome.changes)?;
        if state_root != h.state_root {
            return Err(invalid(format!(
                "state root {}, execution gives {state_root}",
                h.state_root
            )));
        }
        Ok(Executed {
            block_hash: block.hash(),
            parent_hash: parent.hash(),
            signature: None,
            receipts: outcome.receipts,
            changes: outcome.changes,
        })
    }

    fn remember(&self, executed: Executed) {
        let mut cache = lock(&self.cache);
        cache.retain(|e| e.block_hash != executed.block_hash);
        cache.push_back(executed);
        while cache.len() > CACHE_CAPACITY {
            cache.pop_front();
        }
    }

    fn take_cached(&self, block_hash: &B256, parent_hash: &B256) -> Option<Executed> {
        let mut cache = lock(&self.cache);
        let i = cache
            .iter()
            .position(|e| e.block_hash == *block_hash && e.parent_hash == *parent_hash)?;
        cache.remove(i)
    }
}

impl Application for NodeApp {
    fn head(&self) -> Result<Header, AppError> {
        Ok(self.storage.head()?)
    }

    fn validator_set(&self, _height: u64) -> Result<ValidatorSet, AppError> {
        Ok(self.validators.clone())
    }

    fn propose(&self, ctx: ProposalContext) -> Result<ProposedBlock, AppError> {
        let _guard = lock(&self.lock);
        let parent = self.storage.head()?;
        let number = parent.number.checked_add(1).ok_or_else(|| invalid("height overflow"))?;
        if ctx.height != number {
            return Err(invalid(format!(
                "cannot propose height {} on top of head {}",
                ctx.height, parent.number
            )));
        }
        let set = self.validator_set(number)?;
        if set.index_of(&ctx.proposer).is_none() {
            return Err(invalid(format!("proposer {} is not a validator", ctx.proposer)));
        }
        let timestamp_ms = ctx.timestamp_ms.max(parent.timestamp_ms.saturating_add(1));
        let base_fee = next_base_fee(&parent);
        let gas_limit = parent.gas_limit;
        let env = BlockEnv {
            chain_id: self.chain_id,
            number,
            timestamp_ms,
            proposer: ctx.proposer,
            gas_limit,
            base_fee_per_gas: base_fee,
        };
        // Over-select by gas limit; non-strict execution skips transactions
        // whose gas limit exceeds the gas left in the block.
        let mut candidates = self.pool.select(
            base_fee,
            gas_limit.saturating_mul(SELECT_GAS_FACTOR),
            MAX_BLOCK_SIZE_BYTES.saturating_sub(BLOCK_OVERHEAD_BYTES),
        );
        let mut trims = 0u32;
        loop {
            let state = self.storage.latest_state()?;
            if state.state_root() != parent.state_root {
                return Err(AppError::Storage(StorageError::InvalidData(
                    "head moved while building a proposal".into(),
                )));
            }
            let outcome = self.executor.execute(state.as_ref(), &env, &candidates, false)?;
            drop(state);
            let header = Header {
                chain_id: self.chain_id,
                parent_hash: parent.hash(),
                number,
                timestamp_ms,
                proposer: ctx.proposer,
                validators_hash: set.hash(),
                state_root: self.storage.state_root_with(&outcome.changes)?,
                tx_root: tx_root(&outcome.included),
                receipts_root: receipts_root(&outcome.receipts),
                logs_bloom: logs_bloom(&outcome.receipts),
                gas_used: outcome.gas_used,
                gas_limit,
                base_fee_per_gas: base_fee,
                extra_data: self.extra_data.clone(),
            };
            let size = sealed_size(&header, &outcome.included);
            if outcome.gas_used <= gas_limit && size <= MAX_BLOCK_SIZE_BYTES {
                for r in &outcome.rejected {
                    tracing::debug!(tx = %r.hash, reason = %r.reason, "transaction left out of the proposal");
                }
                self.remember(Executed {
                    block_hash: header.hash(),
                    parent_hash: header.parent_hash,
                    signature: None,
                    receipts: outcome.receipts,
                    changes: outcome.changes,
                });
                return Ok(ProposedBlock { header, transactions: outcome.included });
            }
            // Only reachable with an executor that overshoots: trim and
            // execute again, falling back to an empty block.
            if candidates.is_empty() {
                return Err(invalid("even an empty block exceeds the block limits"));
            }
            tracing::warn!(
                gas_used = outcome.gas_used,
                size,
                "proposal exceeds the block limits; trimming"
            );
            trims = trims.saturating_add(1);
            candidates =
                if trims >= MAX_TRIMS { Vec::new() } else { fitting_prefix(&outcome, gas_limit) };
        }
    }

    fn verify(&self, block: &Block) -> Result<(), AppError> {
        let _guard = lock(&self.lock);
        let parent = self.storage.head()?;
        self.check_header(block, &parent, Rules::Proposal)?;
        let mut executed = self.execute_block(block, &parent)?;
        executed.signature = Some(block.signature.clone());
        self.remember(executed);
        Ok(())
    }

    fn commit(&self, block: &Block, certificate: &CommitCertificate) -> Result<(), AppError> {
        let _guard = lock(&self.lock);
        let head = self.storage.head()?;
        if block.header.number <= head.number {
            // Idempotent: the block (normally the head) is already stored.
            return self.check_already_committed(block);
        }
        self.check_certificate(block, certificate)?;
        let hash = block.hash();
        // Cheap next to execution, and never skipped: the cache is keyed by
        // the header hash, and the header commits to the transactions
        // through `tx_root`, which this checks.
        self.check_header(block, &head, Rules::Certified)?;
        let executed = match self.take_cached(&hash, &head.hash()) {
            Some(e) => e,
            None => self.execute_block(block, &head)?,
        };
        let block = self.with_valid_signature(block, executed.signature);
        let block = block.as_ref();
        self.storage.commit(block, certificate, &executed.receipts, &executed.changes)?;
        lock(&self.cache).clear();
        self.pool.on_block_committed(block);
        tracing::info!(
            number = block.header.number,
            hash = %hash,
            txs = block.transactions.len(),
            gas_used = block.header.gas_used,
            "committed block"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests;
