//! A mock executor and storage, and helpers to build transactions.

use crate::{Pool, PoolConfig};
use artex_crypto::{Keypair, PUBLIC_KEY_LEN, PublicKey, SIGNATURE_LEN, Signature};
use artex_interfaces::{
    AccountInfo, BlockEnv, BlockStore, CallRequest, CallResult, ExecutionError, ExecutionOutcome,
    Executor, StateChanges, StateStore, StateView, StorageError, TxLocation, TxPool,
};
use artex_primitives::{
    Address, B256, Block, BlockHash, BlockNumber, Bloom, Bytes, CommitCertificate, Header,
    ONE_COIN, Receipt, SignedTransaction, Transaction, TxHash, TxKind, U256,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

pub(crate) const CHAIN: u64 = 7777;
pub(crate) const GWEI: u128 = 1_000_000_000;
/// The head sits exactly at its gas target, so the next base fee equals it.
pub(crate) const BASE_FEE: u64 = 1_000_000_000;
pub(crate) const BLOCK_GAS_LIMIT: u64 = 30_000_000;
/// Default gas limit of test transactions: covers a key registration.
pub(crate) const GAS: u64 = 100_000;
/// Default fee cap of test transactions.
pub(crate) const MAX_FEE: u128 = 100 * GWEI;
/// Intrinsic gas the mock executor charges: base cost plus signature check.
pub(crate) const INTRINSIC: u64 = 26_000;
/// Extra intrinsic gas for a transaction that registers its key.
pub(crate) const KEY_GAS: u64 = 16 * PUBLIC_KEY_LEN as u64;

// ---------------------------------------------------------------- executor

/// Validates like the real executor should: chain id, signature with the
/// attached or registered key, intrinsic gas, nonce not in the past, and
/// balance covering this one transaction's maximum cost.
pub(crate) struct MockExecutor {
    check_signatures: bool,
    /// `(sender, nonce, key attached)` of every validated transaction.
    pub(crate) seen: Mutex<Vec<(Address, u64, bool)>>,
}

impl MockExecutor {
    pub(crate) fn new(check_signatures: bool) -> Self {
        Self { check_signatures, seen: Mutex::new(Vec::new()) }
    }
}

impl Executor for MockExecutor {
    fn execute(
        &self,
        _: &dyn StateView,
        _: &BlockEnv,
        _: &[SignedTransaction],
        _: bool,
    ) -> Result<ExecutionOutcome, ExecutionError> {
        Err(ExecutionError::Internal("not used by the pool".into()))
    }

    fn validate_transaction(
        &self,
        state: &dyn StateView,
        tx: &SignedTransaction,
        _base_fee_per_gas: u64,
    ) -> Result<(), ExecutionError> {
        self.seen.lock().unwrap().push((tx.from, tx.tx.nonce, tx.public_key.is_some()));
        let fail = |reason: &str| {
            Err(ExecutionError::InvalidTransaction { hash: tx.hash(), reason: reason.into() })
        };
        if tx.tx.chain_id != CHAIN {
            return fail("wrong chain id");
        }
        let registered = state.public_key(&tx.from)?;
        if self.check_signatures {
            let Some(key) = tx.public_key.as_ref().or(registered.as_ref()) else {
                return fail("no public key");
            };
            if tx.verify_with(key).is_err() {
                return fail("bad signature");
            }
        }
        let registers_key = tx.public_key.is_some() && registered.is_none();
        let intrinsic = INTRINSIC + if registers_key { KEY_GAS } else { 0 };
        if tx.tx.gas_limit < intrinsic {
            return fail("intrinsic gas too low");
        }
        let account = state.account(&tx.from)?.unwrap_or_default();
        if tx.tx.nonce < account.nonce {
            return fail("nonce too low");
        }
        let cost = U256::from(tx.tx.gas_limit) * U256::from(tx.tx.max_fee_per_gas) + tx.tx.value;
        if cost > account.balance {
            return fail("insufficient funds");
        }
        Ok(())
    }

    fn call(
        &self,
        _: &dyn StateView,
        _: &BlockEnv,
        _: &CallRequest,
    ) -> Result<CallResult, ExecutionError> {
        Err(ExecutionError::Internal("not used by the pool".into()))
    }
}

// ----------------------------------------------------------------- storage

#[derive(Clone)]
struct MockState {
    head: Header,
    accounts: BTreeMap<Address, AccountInfo>,
    keys: BTreeMap<Address, PublicKey>,
    /// Balance of accounts never written explicitly.
    default_balance: U256,
    /// Key reported for accounts without one: lets unsigned transactions
    /// look like they come from accounts with a registered key.
    default_key: Option<PublicKey>,
}

/// In-memory storage: a head header plus accounts and keys.
pub(crate) struct MockStorage {
    state: RwLock<MockState>,
    fail: AtomicBool,
}

pub(crate) struct MockView(MockState);

impl MockStorage {
    pub(crate) fn new() -> Self {
        let head = Header {
            chain_id: CHAIN,
            parent_hash: B256::ZERO,
            number: 1,
            timestamp_ms: 1_767_225_600_000,
            proposer: Address::ZERO,
            validators_hash: B256::ZERO,
            state_root: B256::ZERO,
            tx_root: B256::ZERO,
            receipts_root: B256::ZERO,
            logs_bloom: Bloom::ZERO,
            gas_used: BLOCK_GAS_LIMIT / 2,
            gas_limit: BLOCK_GAS_LIMIT,
            base_fee_per_gas: BASE_FEE,
            extra_data: Bytes::new(),
        };
        let state = MockState {
            head,
            accounts: BTreeMap::new(),
            keys: BTreeMap::new(),
            default_balance: ONE_COIN * U256::from(100u64),
            default_key: None,
        };
        Self { state: RwLock::new(state), fail: AtomicBool::new(false) }
    }

    pub(crate) fn account(&self, address: &Address) -> AccountInfo {
        let s = self.state.read().unwrap();
        s.accounts
            .get(address)
            .cloned()
            .unwrap_or(AccountInfo { balance: s.default_balance, ..AccountInfo::default() })
    }

    pub(crate) fn set_account(&self, address: Address, nonce: u64, balance: U256) {
        let mut s = self.state.write().unwrap();
        let info = s.accounts.entry(address).or_default();
        info.nonce = nonce;
        info.balance = balance;
    }

    pub(crate) fn set_default_balance(&self, balance: U256) {
        self.state.write().unwrap().default_balance = balance;
    }

    pub(crate) fn register_key(&self, address: Address, key: PublicKey) {
        self.state.write().unwrap().keys.insert(address, key);
    }

    /// Whether every account reports a (dummy) registered key.
    pub(crate) fn set_keys_by_default(&self, on: bool) {
        let dummy = PublicKey::from_bytes(&[0; PUBLIC_KEY_LEN]).unwrap();
        self.state.write().unwrap().default_key = on.then_some(dummy);
    }

    /// Make every storage call fail.
    pub(crate) fn set_failing(&self, fail: bool) {
        self.fail.store(fail, Ordering::SeqCst);
    }

    fn check(&self) -> Result<(), StorageError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(StorageError::Database("mock failure".into()));
        }
        Ok(())
    }

    /// Apply a block the way execution would (charging each transaction
    /// its maximum cost) and return it.
    pub(crate) fn apply(&self, txs: &[SignedTransaction]) -> Block {
        let mut s = self.state.write().unwrap();
        for tx in txs {
            let default_balance = s.default_balance;
            let info = s
                .accounts
                .entry(tx.from)
                .or_insert(AccountInfo { balance: default_balance, ..AccountInfo::default() });
            info.nonce = info.nonce.max(tx.tx.nonce + 1);
            let cost =
                U256::from(tx.tx.gas_limit) * U256::from(tx.tx.max_fee_per_gas) + tx.tx.value;
            info.balance = info.balance.saturating_sub(cost);
            if let Some(key) = &tx.public_key {
                s.keys.entry(tx.from).or_insert_with(|| key.clone());
            }
        }
        s.head.number += 1;
        Block {
            header: s.head.clone(),
            signature: Signature::from_bytes(&[0; SIGNATURE_LEN]).unwrap(),
            transactions: txs.to_vec(),
        }
    }
}

impl StateView for MockView {
    fn account(&self, address: &Address) -> Result<Option<AccountInfo>, StorageError> {
        Ok(Some(
            self.0.accounts.get(address).cloned().unwrap_or(AccountInfo {
                balance: self.0.default_balance,
                ..AccountInfo::default()
            }),
        ))
    }
    fn storage(&self, _: &Address, _: &U256) -> Result<U256, StorageError> {
        Ok(U256::ZERO)
    }
    fn code(&self, _: &B256) -> Result<Option<Bytes>, StorageError> {
        Ok(None)
    }
    fn public_key(&self, address: &Address) -> Result<Option<PublicKey>, StorageError> {
        Ok(self.0.keys.get(address).or(self.0.default_key.as_ref()).cloned())
    }
    fn state_root(&self) -> B256 {
        B256::ZERO
    }
}

impl BlockStore for MockStorage {
    fn head(&self) -> Result<Header, StorageError> {
        self.check()?;
        Ok(self.state.read().unwrap().head.clone())
    }
    fn header_by_number(&self, _: BlockNumber) -> Result<Option<Header>, StorageError> {
        Ok(None)
    }
    fn block_by_hash(&self, _: &BlockHash) -> Result<Option<Block>, StorageError> {
        Ok(None)
    }
    fn block_by_number(&self, _: BlockNumber) -> Result<Option<Block>, StorageError> {
        Ok(None)
    }
    fn certificate(&self, _: BlockNumber) -> Result<Option<CommitCertificate>, StorageError> {
        Ok(None)
    }
    fn transaction(
        &self,
        _: &TxHash,
    ) -> Result<Option<(SignedTransaction, TxLocation)>, StorageError> {
        Ok(None)
    }
    fn receipt(&self, _: &TxHash) -> Result<Option<Receipt>, StorageError> {
        Ok(None)
    }
}

impl StateStore for MockStorage {
    fn latest_state(&self) -> Result<Arc<dyn StateView>, StorageError> {
        self.check()?;
        Ok(Arc::new(MockView(self.state.read().unwrap().clone())))
    }
    fn state_root_with(&self, _: &StateChanges) -> Result<B256, StorageError> {
        Ok(B256::ZERO)
    }
    fn commit(
        &self,
        _: &Block,
        _: &CommitCertificate,
        _: &[Receipt],
        _: &StateChanges,
    ) -> Result<(), StorageError> {
        Ok(())
    }
}

// --------------------------------------------------------------------- env

/// A pool wired to mocks.
pub(crate) struct Env {
    pub(crate) pool: Pool,
    pub(crate) storage: Arc<MockStorage>,
    pub(crate) executor: Arc<MockExecutor>,
}

impl Env {
    /// Signatures are checked: use [`signed`] transactions.
    pub(crate) fn new(config: PoolConfig) -> Self {
        Self::build(config, true)
    }

    /// Signatures are not checked: [`unsigned`] transactions are fine.
    pub(crate) fn unchecked(config: PoolConfig) -> Self {
        Self::build(config, false)
    }

    fn build(config: PoolConfig, check_signatures: bool) -> Self {
        let storage = Arc::new(MockStorage::new());
        // Unsigned transactions carry no key: pretend every account has one.
        storage.set_keys_by_default(!check_signatures);
        let executor = Arc::new(MockExecutor::new(check_signatures));
        let pool = Pool::new(config, executor.clone(), storage.clone());
        Self { pool, storage, executor }
    }

    /// Execute `txs` into the mock state, then notify the pool.
    pub(crate) fn commit(&self, txs: &[SignedTransaction]) {
        let block = self.storage.apply(txs);
        self.pool.on_block_committed(&block);
    }

    /// Sender and nonce of every transaction, in order.
    pub(crate) fn ids(txs: &[SignedTransaction]) -> Vec<(Address, u64)> {
        txs.iter().map(|t| (t.from, t.tx.nonce)).collect()
    }
}

// ------------------------------------------------------------ transactions

pub(crate) fn key(n: u8) -> Keypair {
    Keypair::from_seed(&[n; 32])
}

pub(crate) fn addr(n: u8) -> Address {
    Address::repeat_byte(n)
}

/// A transfer with `tip` gwei of priority fee and the default fee cap.
pub(crate) fn body(nonce: u64, tip_gwei: u128) -> Transaction {
    fees(nonce, tip_gwei * GWEI, MAX_FEE)
}

/// A transfer with explicit fees in wei.
pub(crate) fn fees(nonce: u64, tip: u128, max_fee: u128) -> Transaction {
    Transaction {
        chain_id: CHAIN,
        nonce,
        max_priority_fee_per_gas: tip,
        max_fee_per_gas: max_fee,
        gas_limit: GAS,
        to: TxKind::Call(Address::repeat_byte(0xee)),
        value: U256::from(1u64),
        input: Bytes::new(),
    }
}

/// Really signed; `attach` the key for an account's first transaction.
pub(crate) fn signed(key: &Keypair, tx: Transaction, attach: bool) -> SignedTransaction {
    tx.sign(key, attach).unwrap()
}

/// A dummy signature: only for pools whose executor skips signature checks.
pub(crate) fn unsigned(from: Address, tx: Transaction) -> SignedTransaction {
    SignedTransaction {
        tx,
        from,
        public_key: None,
        signature: Signature::from_bytes(&[0; SIGNATURE_LEN]).unwrap(),
    }
}

/// Maximum cost of a transaction, as the pool computes it.
pub(crate) fn cost(tx: &SignedTransaction) -> U256 {
    U256::from(tx.tx.gas_limit) * U256::from(tx.tx.max_fee_per_gas) + tx.tx.value
}

/// Insert and expect success.
pub(crate) fn admit(env: &Env, tx: SignedTransaction) -> TxHash {
    let hash = tx.hash();
    assert_eq!(env.pool.insert(tx), Ok(hash));
    hash
}

#[test]
fn pool_is_a_thread_safe_tx_pool() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Pool>();
    let env = Env::unchecked(PoolConfig::default());
    let pool: Arc<dyn TxPool> = Arc::new(env.pool);
    assert!(pool.is_empty());
}
