//! Test fixture: a small committed chain in a real in-memory store, a mock
//! pool, a mock executor and a raw HTTP JSON-RPC client.

// Test-only helpers: clippy does not treat them as tests, but failing loudly
// is exactly what a fixture should do.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![allow(clippy::arithmetic_side_effects)] // test arithmetic on small known values

use alloy_primitives::{Address, B256, Bloom, Bytes, KECCAK256_EMPTY, Log, LogData, TxKind, U256};
use artex_crypto::Keypair;
use artex_interfaces::{
    AccountChange, AccountInfo, BlockEnv, BlockStore, CallRequest, CallResult, ExecutionError,
    ExecutionOutcome, Executor, PoolError, StateChanges, StateStore, StateView, StorageError,
    TxLocation, TxPool,
};
use artex_primitives::{
    Block, BlockHash, BlockNumber, CommitCertificate, CommitSignature, Genesis, GenesisAccount,
    Header, ONE_COIN, ProposedBlock, Receipt, SignedTransaction, Transaction, TxHash, Validator,
    next_base_fee, receipts_root, tx_root,
};
use artex_rpc::{RpcConfig, RpcDeps, RpcHandle, RpcServer};
use artex_storage::Store;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const CHAIN: u64 = 7777;
pub const GWEI: u128 = 1_000_000_000;

pub fn alice() -> Keypair {
    Keypair::from_seed(&[1; 32])
}
pub fn validator() -> Keypair {
    Keypair::from_seed(&[100; 32])
}
pub fn bob() -> Address {
    Address::repeat_byte(0xb0)
}
/// Log emitters (no code needed: logs are hand-made).
pub fn c1() -> Address {
    Address::repeat_byte(0xc1)
}
pub fn c2() -> Address {
    Address::repeat_byte(0xc2)
}
/// The mock executor reverts every call to this address.
pub fn reverter() -> Address {
    Address::repeat_byte(0xee)
}
/// The mock executor needs a 60 000 gas limit here but reports 45 000 used.
pub fn hungry() -> Address {
    Address::repeat_byte(0x99)
}
/// The mock executor spends [`SLOW_CALL`] on every call to this address, like
/// a contract that burns the whole gas cap.
pub fn slow() -> Address {
    Address::repeat_byte(0x5e)
}
pub const SLOW_CALL: Duration = Duration::from_millis(50);
pub fn topic(n: u8) -> B256 {
    B256::repeat_byte(n)
}
pub const TA: u8 = 0xa1;
pub const TB: u8 = 0xb1;
pub const TC: u8 = 0xc1;

pub fn hex(bytes: &[u8]) -> String {
    format!("0x{}", ::hex::encode(bytes))
}

pub fn log(address: Address, topics: &[B256], data: &[u8]) -> Log {
    Log { address, data: LogData::new_unchecked(topics.to_vec(), Bytes::copy_from_slice(data)) }
}

/// An Alice transaction (tip 0.5 gwei, max fee 2 gwei).
pub fn alice_tx(nonce: u64, to: TxKind, input: &[u8], attach_key: bool) -> SignedTransaction {
    Transaction {
        chain_id: CHAIN,
        nonce,
        max_priority_fee_per_gas: GWEI / 2,
        max_fee_per_gas: 2 * GWEI,
        gas_limit: 200_000,
        to,
        value: if nonce == 0 { ONE_COIN } else { U256::ZERO },
        input: Bytes::copy_from_slice(input),
    }
    .sign(&alice(), attach_key)
    .unwrap()
}

pub fn account(nonce: u64, balance: U256) -> AccountChange {
    AccountChange::Updated {
        info: AccountInfo { nonce, balance, code_hash: KECCAK256_EMPTY },
        wipe_storage: false,
        storage: BTreeMap::new(),
        code: None,
        public_key: None,
    }
}

/// Seal, certify and commit a block on top of the head.
pub fn commit_block(
    store: &Store,
    txs: Vec<SignedTransaction>,
    receipts: Vec<Receipt>,
    changes: StateChanges,
) -> Block {
    let parent = store.head().unwrap();
    let mut bloom = Bloom::ZERO;
    for r in &receipts {
        bloom.accrue_bloom(&r.bloom());
    }
    let header = Header {
        chain_id: CHAIN,
        parent_hash: parent.hash(),
        number: parent.number + 1,
        timestamp_ms: parent.timestamp_ms + 1_500,
        proposer: validator().address(),
        validators_hash: parent.validators_hash,
        state_root: store.state_root_with(&changes).unwrap(),
        tx_root: tx_root(&txs),
        receipts_root: receipts_root(&receipts),
        logs_bloom: bloom,
        gas_used: receipts.last().map_or(0, |r| r.cumulative_gas_used),
        gas_limit: parent.gas_limit,
        base_fee_per_gas: next_base_fee(&parent),
        extra_data: Bytes::new(),
    };
    let block = ProposedBlock { header, transactions: txs }.seal(&validator()).unwrap();
    let mut cert = CommitCertificate {
        height: block.header.number,
        round: 0,
        block_hash: block.hash(),
        signatures: vec![],
    };
    let signature = cert.vote(CHAIN).sign(&validator()).unwrap();
    cert.signatures.push(CommitSignature { validator_index: 0, signature });
    store.commit(&block, &cert, &receipts, &changes).unwrap();
    block
}

/// The committed test chain.
///
/// * block 1: tx0 Alice → Bob (registers her key); one log of C1 `[TA, TB]`.
/// * block 2: tx1 creates a contract (log of C2 `[TA]`), tx2 calls it (logs
///   of C1 `[TC, TB]` and C2 `[]`), tx3 fails. Cumulative gas 60k/90k/111k.
/// * block 3: empty, so its state root equals block 2's.
pub struct Chain {
    pub store: Arc<Store>,
    /// Index = height (0 is genesis).
    pub blocks: Vec<Block>,
    /// tx0 … tx3.
    pub txs: Vec<SignedTransaction>,
    pub contract: Address,
    pub code: Bytes,
}

pub fn genesis() -> Genesis {
    Genesis {
        chain_id: CHAIN,
        timestamp_ms: 1_767_225_600_000,
        gas_limit: 30_000_000,
        base_fee_per_gas: 1_000_000_000,
        accounts: vec![GenesisAccount {
            address: alice().address(),
            balance: ONE_COIN * U256::from(100u64),
        }],
        validators: vec![Validator { public_key: validator().public_key(), voting_power: 1 }],
    }
}

pub fn chain() -> Chain {
    let store = Arc::new(Store::in_memory().unwrap());
    store.init_genesis(&genesis()).unwrap();
    let genesis_block = store.block_by_number(0).unwrap().unwrap();
    let a = alice();

    let tx0 = alice_tx(0, TxKind::Call(bob()), b"", true);
    let mut changes = StateChanges::default();
    let mut alice_change = account(1, ONE_COIN * U256::from(98u64));
    if let AccountChange::Updated { public_key, .. } = &mut alice_change {
        *public_key = Some(a.public_key());
    }
    changes.accounts.insert(a.address(), alice_change);
    changes.accounts.insert(bob(), account(0, ONE_COIN));
    let r0 = Receipt {
        success: true,
        cumulative_gas_used: 21_000,
        logs: vec![log(c1(), &[topic(TA), topic(TB)], &[1])],
    };
    let b1 = commit_block(&store, vec![tx0.clone()], vec![r0], changes);

    let code = Bytes::from_static(&[0x60, 0x2a, 0x60, 0x01, 0x55, 0x00]);
    let contract = a.address().create(1);
    let tx1 = alice_tx(1, TxKind::Create, &code, false);
    let tx2 = alice_tx(2, TxKind::Call(contract), &[0xde, 0xad, 0xbe, 0xef], false);
    let tx3 = alice_tx(3, TxKind::Call(contract), &[0x00], false);
    let mut changes = StateChanges::default();
    changes.accounts.insert(a.address(), account(4, ONE_COIN * U256::from(97u64)));
    changes.accounts.insert(
        contract,
        AccountChange::Updated {
            info: AccountInfo {
                nonce: 1,
                balance: U256::ZERO,
                code_hash: alloy_primitives::keccak256(&code),
            },
            wipe_storage: false,
            storage: BTreeMap::from([(U256::from(1u64), U256::from(42u64))]),
            code: Some(code.clone()),
            public_key: None,
        },
    );
    let receipts = vec![
        Receipt {
            success: true,
            cumulative_gas_used: 60_000,
            logs: vec![log(c2(), &[topic(TA)], &[])],
        },
        Receipt {
            success: true,
            cumulative_gas_used: 90_000,
            logs: vec![log(c1(), &[topic(TC), topic(TB)], &[2, 3]), log(c2(), &[], &[])],
        },
        Receipt { success: false, cumulative_gas_used: 111_000, logs: vec![] },
    ];
    let b2 = commit_block(&store, vec![tx1.clone(), tx2.clone(), tx3.clone()], receipts, changes);
    let b3 = commit_block(&store, vec![], vec![], StateChanges::default());

    Chain {
        store,
        blocks: vec![genesis_block, b1, b2, b3],
        txs: vec![tx0, tx1, tx2, tx3],
        contract,
        code,
    }
}

// ---------------------------------------------------------------------------
// Storage wrapper that counts expensive reads (to observe the bloom filter)
// ---------------------------------------------------------------------------

pub struct Counting {
    pub inner: Arc<Store>,
    pub block_reads: AtomicUsize,
    pub receipt_reads: AtomicUsize,
    /// Extra time every block read takes (a slow disk, a huge block).
    pub block_delay_ms: AtomicU64,
}

impl Counting {
    pub fn reset(&self) {
        self.block_reads.store(0, Ordering::SeqCst);
        self.receipt_reads.store(0, Ordering::SeqCst);
    }
    pub fn blocks(&self) -> usize {
        self.block_reads.load(Ordering::SeqCst)
    }
    pub fn receipts(&self) -> usize {
        self.receipt_reads.load(Ordering::SeqCst)
    }
}

impl BlockStore for Counting {
    fn head(&self) -> Result<Header, StorageError> {
        self.inner.head()
    }
    fn header_by_number(&self, number: BlockNumber) -> Result<Option<Header>, StorageError> {
        self.inner.header_by_number(number)
    }
    fn block_by_hash(&self, hash: &BlockHash) -> Result<Option<Block>, StorageError> {
        self.block_reads.fetch_add(1, Ordering::SeqCst);
        self.inner.block_by_hash(hash)
    }
    fn block_by_number(&self, number: BlockNumber) -> Result<Option<Block>, StorageError> {
        self.block_reads.fetch_add(1, Ordering::SeqCst);
        let delay = self.block_delay_ms.load(Ordering::SeqCst);
        if delay > 0 {
            std::thread::sleep(Duration::from_millis(delay));
        }
        self.inner.block_by_number(number)
    }
    fn certificate(&self, number: BlockNumber) -> Result<Option<CommitCertificate>, StorageError> {
        self.inner.certificate(number)
    }
    fn transaction(
        &self,
        hash: &TxHash,
    ) -> Result<Option<(SignedTransaction, TxLocation)>, StorageError> {
        self.inner.transaction(hash)
    }
    fn receipt(&self, hash: &TxHash) -> Result<Option<Receipt>, StorageError> {
        self.receipt_reads.fetch_add(1, Ordering::SeqCst);
        self.inner.receipt(hash)
    }
    /// Counted as one receipt read: it is one storage read.
    fn block_receipts(&self, number: BlockNumber) -> Result<Option<Vec<Receipt>>, StorageError> {
        self.receipt_reads.fetch_add(1, Ordering::SeqCst);
        self.inner.block_receipts(number)
    }
}

impl StateStore for Counting {
    fn latest_state(&self) -> Result<Arc<dyn StateView>, StorageError> {
        self.inner.latest_state()
    }
    fn state_root_with(&self, changes: &StateChanges) -> Result<B256, StorageError> {
        self.inner.state_root_with(changes)
    }
    fn commit(
        &self,
        block: &Block,
        certificate: &CommitCertificate,
        receipts: &[Receipt],
        changes: &StateChanges,
    ) -> Result<(), StorageError> {
        self.inner.commit(block, certificate, receipts, changes)
    }
}

// ---------------------------------------------------------------------------
// Mock pool and executor
// ---------------------------------------------------------------------------

#[derive(Default)]
pub struct MockPool {
    pub txs: Mutex<BTreeMap<TxHash, SignedTransaction>>,
    /// When set, every insert fails with this error.
    pub reject: Mutex<Option<PoolError>>,
}

impl TxPool for MockPool {
    fn insert(&self, tx: SignedTransaction) -> Result<TxHash, PoolError> {
        if let Some(e) = self.reject.lock().unwrap().clone() {
            return Err(e);
        }
        let hash = tx.hash();
        let mut txs = self.txs.lock().unwrap();
        if txs.contains_key(&hash) {
            return Err(PoolError::AlreadyKnown);
        }
        txs.insert(hash, tx);
        Ok(hash)
    }
    fn select(&self, _: u64, _: u64, _: usize) -> Vec<SignedTransaction> {
        vec![]
    }
    fn on_block_committed(&self, _: &Block) {}
    fn get(&self, hash: &TxHash) -> Option<SignedTransaction> {
        self.txs.lock().unwrap().get(hash).cloned()
    }
    fn len(&self) -> usize {
        self.txs.lock().unwrap().len()
    }
    fn pending_nonce(&self, sender: &Address) -> Option<u64> {
        let txs = self.txs.lock().unwrap();
        txs.values().filter(|t| t.from == *sender).map(|t| t.tx.nonce + 1).max()
    }
}

/// ABI encoding of `Error(string)`.
pub fn error_string(reason: &str) -> Vec<u8> {
    let mut out = vec![0x08, 0xc3, 0x79, 0xa0];
    out.extend_from_slice(&U256::from(32u64).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(reason.len()).to_be_bytes::<32>());
    out.extend_from_slice(reason.as_bytes());
    out.resize(4 + (out.len() - 4).div_ceil(32) * 32, 0);
    out
}

/// Deterministic fake EVM.
///
/// * [`reverter`]: reverts with `Error("nope")`.
/// * [`hungry`]: succeeds only with a gas limit of at least 60 000, then
///   reports 45 000 used (as if refunds applied); below 21 000 it is an
///   invalid transaction.
/// * [`slow`]: blocks the calling thread for [`SLOW_CALL`], then succeeds.
/// * anything else: needs `21 000 + 16 * input bytes` and returns
///   `block number (8 bytes) || balance of from (32 bytes) || input`.
#[derive(Default)]
pub struct MockExecutor {
    pub calls: AtomicUsize,
    /// Calls running right now.
    pub running: AtomicUsize,
    /// Most calls ever seen running at the same time.
    pub max_running: AtomicUsize,
}

impl Executor for MockExecutor {
    fn execute(
        &self,
        _: &dyn StateView,
        _: &BlockEnv,
        _: &[SignedTransaction],
        _: bool,
    ) -> Result<ExecutionOutcome, ExecutionError> {
        Err(ExecutionError::Internal("not used by the RPC".into()))
    }

    fn validate_transaction(
        &self,
        _: &dyn StateView,
        _: &SignedTransaction,
        _: u64,
    ) -> Result<(), ExecutionError> {
        Err(ExecutionError::Internal("not used by the RPC".into()))
    }

    fn call(
        &self,
        state: &dyn StateView,
        env: &BlockEnv,
        request: &CallRequest,
    ) -> Result<CallResult, ExecutionError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let gas = request.gas_limit.unwrap_or(env.gas_limit);
        let fail =
            |gas_used| CallResult { success: false, output: Bytes::new(), gas_used, logs: vec![] };
        match request.to {
            TxKind::Call(a) if a == slow() => {
                let now = self.running.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_running.fetch_max(now, Ordering::SeqCst);
                std::thread::sleep(SLOW_CALL);
                self.running.fetch_sub(1, Ordering::SeqCst);
                Ok(CallResult {
                    success: true,
                    output: Bytes::new(),
                    gas_used: 21_000,
                    logs: vec![],
                })
            }
            TxKind::Call(a) if a == reverter() => Ok(CallResult {
                success: false,
                output: error_string("nope").into(),
                gas_used: 30_000,
                logs: vec![],
            }),
            TxKind::Call(a) if a == hungry() => {
                if gas < 21_000 {
                    return Err(ExecutionError::InvalidTransaction {
                        hash: B256::ZERO,
                        reason: "intrinsic gas too low".into(),
                    });
                }
                if gas < 60_000 {
                    return Ok(fail(gas));
                }
                Ok(CallResult {
                    success: true,
                    output: Bytes::new(),
                    gas_used: 45_000,
                    logs: vec![],
                })
            }
            _ => {
                let need = 21_000 + 16 * request.input.len() as u64;
                if gas < need {
                    return Ok(fail(gas));
                }
                let from = request.from.unwrap_or_default();
                let balance = state.account(&from)?.map_or(U256::ZERO, |a| a.balance);
                let mut out = env.number.to_be_bytes().to_vec();
                out.extend_from_slice(&balance.to_be_bytes::<32>());
                out.extend_from_slice(&request.input);
                Ok(CallResult { success: true, output: out.into(), gas_used: need, logs: vec![] })
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Server harness and raw HTTP client
// ---------------------------------------------------------------------------

pub struct Harness {
    pub chain: Chain,
    pub storage: Arc<Counting>,
    pub pool: Arc<MockPool>,
    pub executor: Arc<MockExecutor>,
    pub handle: RpcHandle,
    pub addr: SocketAddr,
}

pub async fn start() -> Harness {
    start_with(|_| {}).await
}

pub async fn start_with(configure: impl FnOnce(&mut RpcConfig)) -> Harness {
    let chain = chain();
    let storage = Arc::new(Counting {
        inner: Arc::clone(&chain.store),
        block_reads: AtomicUsize::new(0),
        receipt_reads: AtomicUsize::new(0),
        block_delay_ms: AtomicU64::new(0),
    });
    let pool = Arc::new(MockPool::default());
    let executor = Arc::new(MockExecutor::default());
    let mut config = RpcConfig::new(CHAIN);
    config.listen_addr = "127.0.0.1:0".parse().unwrap();
    config.head_poll_interval = Duration::from_millis(50);
    configure(&mut config);
    let deps = RpcDeps { storage: storage.clone(), pool: pool.clone(), executor: executor.clone() };
    let handle = RpcServer::start(config, deps).await.unwrap();
    let addr = handle.local_addr();
    Harness { chain, storage, pool, executor, handle, addr }
}

pub struct HttpResponse {
    pub status: u16,
    /// Lower-cased header block.
    pub headers: String,
    pub body: String,
}

fn dechunk(mut s: &str) -> String {
    let mut out = String::new();
    while let Some((size, rest)) = s.split_once("\r\n") {
        let n = usize::from_str_radix(size.trim(), 16).unwrap();
        if n == 0 {
            break;
        }
        out.push_str(&rest[..n]);
        s = &rest[n + 2..];
    }
    out
}

/// POST `body` over a fresh connection and read the whole response.
pub async fn http_post(addr: SocketAddr, body: &str, headers: &[(&str, &str)]) -> HttpResponse {
    let exchange = async {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let mut req = format!(
            "POST / HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(body);
        // The server may answer (and close) before reading an oversized body.
        let _ = stream.write_all(req.as_bytes()).await;
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw).await;
        raw
    };
    let raw = tokio::time::timeout(Duration::from_secs(20), exchange).await.expect("HTTP timeout");
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("malformed HTTP response");
    let headers = head.to_ascii_lowercase();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    let body = if headers.contains("transfer-encoding: chunked") {
        dechunk(body)
    } else {
        body.to_string()
    };
    HttpResponse { status, headers, body }
}

impl Harness {
    /// The full JSON-RPC response object.
    pub async fn call(&self, method: &str, params: Value) -> Value {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let resp = http_post(self.addr, &body.to_string(), &[]).await;
        serde_json::from_str(&resp.body)
            .unwrap_or_else(|e| panic!("{method}: bad response {:?}: {e}", resp.body))
    }

    /// The `result` of a call that must succeed.
    pub async fn ok(&self, method: &str, params: Value) -> Value {
        let resp = self.call(method, params.clone()).await;
        assert!(resp.get("error").is_none(), "{method}({params}) failed: {resp}");
        resp["result"].clone()
    }

    /// `(code, message, data)` of a call that must fail.
    pub async fn err(&self, method: &str, params: Value) -> (i32, String, Value) {
        let resp = self.call(method, params.clone()).await;
        let e = &resp["error"];
        assert!(e.is_object(), "{method}({params}) unexpectedly succeeded: {resp}");
        (
            i32::try_from(e["code"].as_i64().unwrap()).unwrap(),
            e["message"].as_str().unwrap().to_string(),
            e["data"].clone(),
        )
    }
}
