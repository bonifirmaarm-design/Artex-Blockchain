//! The public pool type and its [`TxPool`] implementation.

use crate::config::PoolConfig;
use crate::inner::{AccountState, Admission, Inner};
use crate::tx::{PooledTx, is_sufficient_bump, max_cost};
use artex_crypto::PublicKey;
use artex_interfaces::{
    AccountInfo, ExecutionError, Executor, PoolError, StateView, Storage, StorageError, TxPool,
};
use artex_primitives::{
    Address, B256, Block, Bytes, MAX_TX_SIZE_BYTES, SignedTransaction, TxHash, U256, next_base_fee,
};
use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

/// What the pool holds for one sender, in nonce order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SenderContent {
    /// Executable transactions: consecutive nonces from the account nonce.
    pub pending: Vec<SignedTransaction>,
    /// Transactions after a nonce gap, waiting for it to be filled.
    pub queued: Vec<SignedTransaction>,
}

/// The transaction pool: per-sender nonce queues, fee-ordered selection,
/// replacement, limits and eviction.
///
/// Thread-safe: all methods take `&self` and may be called from any thread.
/// Expensive checks (the executor's signature verification) run without
/// the pool lock held.
///
/// * [`TxPool::insert`] admits a transaction after the size and duplicate
///   checks, [`Executor::validate_transaction`] against the latest state
///   with the next block's base fee, and the pool's own rules: the sender's
///   pooled transactions must together fit its balance, replacements must
///   raise both fees by [`PoolConfig::price_bump_percent`], and per-sender
///   and global limits hold (a full pool evicts other senders' queued
///   transactions first, then cheaper pending ones, never the newcomer's
///   own; a queued newcomer never evicts a pending transaction).
/// * [`TxPool::select`] returns pending transactions greedily by effective
///   tip, strictly in nonce order per sender, within the gas budget (sum of
///   gas limits) and the byte budget (sum of in-block RLP sizes).
/// * [`TxPool::on_block_committed`] drops included and stale transactions
///   and promotes queued ones whose gap has closed.
/// * [`TxPool::len`] and [`TxPool::get`] cover pending and queued
///   transactions alike; see [`Pool::pending_count`] and
///   [`Pool::queued_count`] for the split.
pub struct Pool {
    config: PoolConfig,
    executor: Arc<dyn Executor>,
    storage: Arc<dyn Storage>,
    inner: RwLock<Inner>,
}

impl core::fmt::Debug for Pool {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let inner = self.read();
        f.debug_struct("Pool")
            .field("config", &self.config)
            .field("txs", &inner.by_hash.len())
            .field("bytes", &inner.bytes)
            .finish_non_exhaustive()
    }
}

impl Pool {
    /// An empty pool validating against `executor` and the latest state of
    /// `storage`.
    pub fn new(config: PoolConfig, executor: Arc<dyn Executor>, storage: Arc<dyn Storage>) -> Self {
        Self { config, executor, storage, inner: RwLock::new(Inner::default()) }
    }

    /// The pool's limits.
    pub fn config(&self) -> &PoolConfig {
        &self.config
    }

    /// Number of pending (executable) transactions.
    pub fn pending_count(&self) -> usize {
        self.read().pending_count()
    }

    /// Number of queued transactions (after a nonce gap).
    pub fn queued_count(&self) -> usize {
        self.read().queued_count()
    }

    /// Total encoded size of all pooled transactions, in bytes.
    pub fn total_bytes(&self) -> usize {
        self.read().bytes
    }

    /// Everything the pool holds for `sender` (empty if nothing).
    pub fn content_of(&self, sender: &Address) -> SenderContent {
        self.read().content_of(sender)
    }

    fn read(&self) -> RwLockReadGuard<'_, Inner> {
        // No code path panics while holding the lock, and every mutation
        // keeps the structure consistent, so a poisoned lock is still usable.
        self.inner.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Inner> {
        self.inner.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// Cheap refusals before the expensive validation.
    fn precheck(&self, tx: &SignedTransaction, hash: &TxHash) -> Result<(), PoolError> {
        let inner = self.read();
        if inner.by_hash.contains_key(hash) {
            return Err(PoolError::AlreadyKnown);
        }
        if let Some(old) = inner.senders.get(&tx.from).and_then(|q| q.txs.get(&tx.tx.nonce))
            && !is_sufficient_bump(&old.tx.tx, &tx.tx, self.config.price_bump_percent)
        {
            return Err(PoolError::ReplacementUnderpriced);
        }
        Ok(())
    }

    /// The key to validate a keyless transaction with when the sender's key
    /// is not in state yet but an earlier pooled transaction attaches it.
    fn pending_key(
        &self,
        tx: &SignedTransaction,
        state: &dyn StateView,
    ) -> Result<Option<PublicKey>, PoolError> {
        if tx.public_key.is_some() || state.public_key(&tx.from).map_err(storage)?.is_some() {
            return Ok(None);
        }
        let inner = self.read();
        Ok(inner.senders.get(&tx.from).and_then(|q| q.key_before(tx.tx.nonce)).cloned())
    }

    /// Run the executor's checks. With a pending key, the executor sees a
    /// state in which that key is already registered for the sender: that is
    /// exactly the state the transaction executes in, since the registering
    /// transaction (a lower nonce) runs first. The transaction itself is
    /// never altered, because its signature covers the key attachment.
    fn validate(
        &self,
        state: &dyn StateView,
        tx: &SignedTransaction,
        pending_key: Option<&PublicKey>,
        base_fee: u64,
    ) -> Result<(), PoolError> {
        let result = match pending_key {
            None => self.executor.validate_transaction(state, tx, base_fee),
            Some(key) => {
                tx.verify_with(key).map_err(|e| {
                    PoolError::Invalid(format!("signature check with the pending key: {e}"))
                })?;
                let overlay = WithPendingKey { inner: state, sender: tx.from, key };
                self.executor.validate_transaction(&overlay, tx, base_fee)
            }
        };
        result.map_err(execution)
    }
}

/// `inner` with `key` registered for `sender`.
struct WithPendingKey<'a> {
    inner: &'a dyn StateView,
    sender: Address,
    key: &'a PublicKey,
}

impl StateView for WithPendingKey<'_> {
    fn account(&self, address: &Address) -> Result<Option<AccountInfo>, StorageError> {
        self.inner.account(address)
    }
    fn storage(&self, address: &Address, slot: &U256) -> Result<U256, StorageError> {
        self.inner.storage(address, slot)
    }
    fn code(&self, code_hash: &B256) -> Result<Option<Bytes>, StorageError> {
        self.inner.code(code_hash)
    }
    fn public_key(&self, address: &Address) -> Result<Option<PublicKey>, StorageError> {
        if *address == self.sender {
            return Ok(Some(self.key.clone()));
        }
        self.inner.public_key(address)
    }
    fn state_root(&self) -> B256 {
        self.inner.state_root()
    }
}

fn storage(e: StorageError) -> PoolError {
    PoolError::Invalid(format!("state unavailable: {e}"))
}

fn execution(e: ExecutionError) -> PoolError {
    match e {
        ExecutionError::InvalidTransaction { reason, .. } => PoolError::Invalid(reason),
        other => PoolError::Invalid(other.to_string()),
    }
}

impl TxPool for Pool {
    fn insert(&self, tx: SignedTransaction) -> Result<TxHash, PoolError> {
        let size = tx.encoded_len();
        if size > MAX_TX_SIZE_BYTES {
            return Err(PoolError::TooLarge(size));
        }
        let hash = tx.hash();
        self.precheck(&tx, &hash)?;

        let head = self.storage.head().map_err(storage)?;
        if tx.tx.gas_limit > head.gas_limit {
            return Err(PoolError::Invalid(format!(
                "gas limit {} above the block gas limit {}",
                tx.tx.gas_limit, head.gas_limit
            )));
        }
        let cost =
            max_cost(&tx.tx).ok_or_else(|| PoolError::Invalid("maximum cost overflows".into()))?;
        let base_fee = next_base_fee(&head);
        let state = self.storage.latest_state().map_err(storage)?;
        let pending_key = self.pending_key(&tx, state.as_ref())?;
        self.validate(state.as_ref(), &tx, pending_key.as_ref(), base_fee)?;
        drop(state);

        let from = tx.from;
        let pooled = PooledTx::new(tx, hash, cost);
        let mut inner = self.write();
        // Re-read the sender with the lock held: a block committed during
        // validation must not let a stale nonce in. `on_block_committed`
        // also takes this lock, so it either already ran (and this read
        // sees its state) or runs after the insert (and cleans up).
        let state = self.storage.latest_state().map_err(storage)?;
        let info = state.account(&from).map_err(storage)?.unwrap_or_default();
        let key_registered = match pending_key {
            Some(_) => state.public_key(&from).map_err(storage)?.is_some(),
            None => false,
        };
        inner.admit(
            &self.config,
            Admission {
                tx: pooled,
                pending_key,
                key_registered,
                account: AccountState { nonce: info.nonce, balance: info.balance },
                base_fee,
            },
        )
    }

    fn select(
        &self,
        base_fee_per_gas: u64,
        gas_limit: u64,
        max_bytes: usize,
    ) -> Vec<SignedTransaction> {
        self.read().select(base_fee_per_gas, gas_limit, max_bytes)
    }

    fn on_block_committed(&self, block: &Block) {
        // Per sender: the nonce it must have reached after this block, and
        // whether the block registers its key. Both hold even if the node
        // notifies the pool before its storage catches up.
        let mut senders: BTreeMap<Address, (u64, bool)> = BTreeMap::new();
        let hashes: Vec<TxHash> = block
            .transactions
            .iter()
            .map(|tx| {
                let next = tx.tx.nonce.saturating_add(1);
                let entry = senders.entry(tx.from).or_insert((next, false));
                entry.0 = entry.0.max(next);
                entry.1 |= tx.public_key.is_some();
                tx.hash()
            })
            .collect();

        let mut inner = self.write();
        for hash in &hashes {
            inner.remove_by_hash(hash);
        }
        // If state cannot be read, fall back on what the block itself
        // proves (the nonces it used) and the cached balances.
        let state = self.storage.latest_state().ok();
        for (sender, (next, registers_key)) in senders {
            let Some(cached) = inner.senders.get(&sender).map(|q| q.balance) else {
                continue;
            };
            let account = match state.as_ref().map(|s| s.account(&sender)) {
                Some(Ok(info)) => {
                    let info = info.unwrap_or_default();
                    AccountState { nonce: info.nonce.max(next), balance: info.balance }
                }
                _ => AccountState { nonce: next, balance: cached },
            };
            // Unreadable keys count as registered: never drop on doubt.
            let key_registered = || {
                registers_key
                    || state
                        .as_ref()
                        .is_none_or(|s| s.public_key(&sender).map_or(true, |k| k.is_some()))
            };
            inner.resync(&sender, account, Some(&key_registered));
        }
    }

    fn get(&self, hash: &TxHash) -> Option<SignedTransaction> {
        self.read().get(hash)
    }

    fn len(&self) -> usize {
        self.read().by_hash.len()
    }

    fn pending_nonce(&self, sender: &Address) -> Option<u64> {
        self.read().pending_nonce(sender)
    }
}
