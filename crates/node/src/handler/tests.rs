//! Network handler tests over a recording mock network.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use super::*;
use crate::dev::{DevOptions, dev_account_key, dev_genesis, dev_validator_key};
use crate::sync::SyncManager;
use crate::{NoConsensus, Node};
use artex_crypto::Keypair;
use artex_interfaces::{Application, NetworkError};
use artex_primitives::{Address, B256, Transaction, TxKind, U256};
use std::sync::Mutex;
use std::time::Duration;

/// Records everything sent; knows a fixed set of peers.
struct MockNetwork {
    peers: Vec<PeerId>,
    sent: Mutex<Vec<(PeerId, Topic, Bytes)>>,
    broadcasts: Mutex<Vec<(Topic, Bytes)>>,
}

impl MockNetwork {
    fn new(peers: usize) -> Arc<Self> {
        Arc::new(Self {
            peers: (0..peers)
                .map(|i| PeerId(B256::repeat_byte(u8::try_from(i).unwrap() + 1)))
                .collect(),
            sent: Mutex::new(Vec::new()),
            broadcasts: Mutex::new(Vec::new()),
        })
    }

    fn sent_to(&self, topic: Topic) -> Vec<PeerId> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, t, _)| *t == topic)
            .map(|(p, _, _)| *p)
            .collect()
    }
}

impl Network for MockNetwork {
    fn broadcast(&self, topic: Topic, payload: Bytes) -> Result<(), NetworkError> {
        self.broadcasts.lock().unwrap().push((topic, payload));
        Ok(())
    }

    fn send(&self, peer: PeerId, topic: Topic, payload: Bytes) -> Result<(), NetworkError> {
        if !self.peers.contains(&peer) {
            return Err(NetworkError::NotConnected(peer));
        }
        self.sent.lock().unwrap().push((peer, topic, payload));
        Ok(())
    }

    fn peers(&self) -> Vec<PeerId> {
        self.peers.clone()
    }

    fn local_peer_id(&self) -> PeerId {
        PeerId(B256::ZERO)
    }
}

/// Records consensus payloads.
#[derive(Default)]
struct RecordingSink(Mutex<Vec<(PeerId, Bytes)>>);

impl ConsensusSink for RecordingSink {
    fn on_message(&self, from: PeerId, payload: Bytes) {
        self.0.lock().unwrap().push((from, payload));
    }
}

struct Setup {
    node: Node,
    network: Arc<MockNetwork>,
    handler: Arc<NodeHandler>,
    _stop: watch::Sender<bool>,
}

fn setup(peers: usize) -> Setup {
    let genesis = dev_genesis(&DevOptions::default()).unwrap();
    let node = Node::in_memory(genesis).unwrap();
    let runtime = tokio::runtime::Handle::current();
    let sync = SyncManager::new(
        Arc::clone(&node.app),
        node.genesis_hash,
        Arc::clone(&node.network),
        runtime.clone(),
    );
    let (stop, stop_rx) = watch::channel(false);
    let handler = NodeHandler::new(
        Arc::clone(&node.pool),
        Arc::clone(&node.network),
        sync,
        &runtime,
        stop_rx,
    );
    let network = MockNetwork::new(peers);
    node.network.set(&network);
    Setup { node, network, handler, _stop: stop }
}

fn transfer(key: &Keypair, nonce: u64) -> SignedTransaction {
    Transaction {
        chain_id: crate::dev::DEV_CHAIN_ID,
        nonce,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 10_000_000_000,
        gas_limit: 200_000,
        to: TxKind::Call(Address::repeat_byte(0x42)),
        value: U256::from(1u64),
        input: Bytes::new(),
    }
    .sign(key, nonce == 0)
    .unwrap()
}

async fn eventually(what: &str, mut check: impl FnMut() -> bool) {
    for _ in 0..200 {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gossiped_transaction_is_relayed_to_everyone_but_the_sender() {
    let s = setup(3);
    let sender = s.network.peers[0];
    let payload = Bytes::from(transfer(&dev_account_key(0), 0).encode_bytes());
    s.handler.on_message(sender, Topic::Transactions, payload.clone());
    eventually("pool insert", || s.node.pool.len() == 1).await;
    eventually("relay", || s.network.sent_to(Topic::Transactions).len() == 2).await;
    let relayed = s.network.sent_to(Topic::Transactions);
    assert!(!relayed.contains(&sender));
    assert!(relayed.contains(&s.network.peers[1]) && relayed.contains(&s.network.peers[2]));

    // The same transaction from another peer is known: not relayed again.
    s.handler.on_message(s.network.peers[1], Topic::Transactions, payload);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(s.network.sent_to(Topic::Transactions).len(), 2);
    assert_eq!(s.node.pool.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn junk_transactions_are_dropped() {
    let s = setup(2);
    let peer = s.network.peers[0];
    let oversized = Bytes::from(vec![0x50; MAX_TX_SIZE_BYTES + 1]);
    s.handler.on_message(peer, Topic::Transactions, oversized);
    s.handler.on_message(peer, Topic::Transactions, Bytes::from_static(&[0x50, 0xff, 0x00]));
    s.handler.on_message(peer, Topic::Transactions, Bytes::new());
    // Well-formed but invalid: wrong chain id, and an unfunded sender.
    let mut wrong_chain = transfer(&dev_account_key(0), 0);
    wrong_chain.tx.chain_id = 1;
    s.handler.on_message(peer, Topic::Transactions, Bytes::from(wrong_chain.encode_bytes()));
    let poor = Keypair::from_seed(&[0x99; 32]);
    s.handler.on_message(peer, Topic::Transactions, Bytes::from(transfer(&poor, 0).encode_bytes()));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(s.node.pool.len(), 0);
    assert!(s.network.sent_to(Topic::Transactions).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn consensus_messages_reach_the_sink() {
    let s = setup(1);
    let peer = s.network.peers[0];
    // Before an engine is registered, messages are dropped.
    s.handler.on_message(peer, Topic::Consensus, Bytes::from_static(b"early"));
    let sink = Arc::new(RecordingSink::default());
    s.handler.set_consensus(Arc::clone(&sink) as Arc<dyn ConsensusSink>);
    s.handler.on_message(peer, Topic::Consensus, Bytes::from_static(b"vote"));
    let got = sink.0.lock().unwrap().clone();
    assert_eq!(got, vec![(peer, Bytes::from_static(b"vote"))]);
    s.handler.set_consensus(Arc::new(NoConsensus));
    s.handler.on_message(peer, Topic::Consensus, Bytes::from_static(b"late"));
    assert_eq!(sink.0.lock().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gossip_pool_broadcasts_accepted_transactions_only() {
    let s = setup(2);
    let tx = transfer(&dev_account_key(1), 0);
    let hash = s.node.gossip_pool.insert(tx.clone()).unwrap();
    assert_eq!(hash, tx.hash());
    assert_eq!(s.network.sent_to(Topic::Transactions).len(), 2);
    // Duplicates and invalid transactions are not gossiped.
    assert!(s.node.gossip_pool.insert(tx).is_err());
    assert!(s.node.gossip_pool.insert(transfer(&Keypair::from_seed(&[0x98; 32]), 0)).is_err());
    assert_eq!(s.network.sent_to(Topic::Transactions).len(), 2);
    assert_eq!(s.node.gossip_pool.len(), 1);
    assert!(!s.node.gossip_pool.is_empty());
    // RPC's pending nonce goes through the gossip pool to the real pool.
    let sender = dev_account_key(1).address();
    assert_eq!(s.node.gossip_pool.pending_nonce(&sender), s.node.pool.pending_nonce(&sender));
    assert_eq!(s.node.gossip_pool.pending_nonce(&sender), Some(1));
}

#[test]
fn halted_engine_sink_drops_messages() {
    // Spawned outside a runtime, the engine is halted from the start; its
    // handle must still accept (and drop) anything.
    let genesis = dev_genesis(&DevOptions::default()).unwrap();
    let node = Node::in_memory(genesis).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let handle = artex_consensus::ConsensusEngine::spawn(
        artex_consensus::ConsensusConfig::new(node.genesis.chain_id, dir.path()),
        dev_validator_key(),
        Arc::clone(&node.app) as Arc<dyn Application>,
        MockNetwork::new(1) as Arc<dyn Network>,
    );
    assert!(handle.status().halted.is_some());
    let sink: &dyn ConsensusSink = &handle;
    sink.on_message(PeerId(B256::ZERO), Bytes::from_static(&[0xff; 64]));
    sink.on_message(PeerId(B256::ZERO), Bytes::new());
}

/// A pool whose validation is stuck until released.
#[derive(Default)]
struct StuckPool {
    released: Mutex<bool>,
    wake: std::sync::Condvar,
}

impl StuckPool {
    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.wake.notify_all();
    }
}

impl TxPool for StuckPool {
    fn insert(&self, _: SignedTransaction) -> Result<TxHash, PoolError> {
        let mut released = self.released.lock().unwrap();
        while !*released {
            released = self.wake.wait(released).unwrap();
        }
        Err(PoolError::AlreadyKnown)
    }
    fn select(&self, _: u64, _: u64, _: usize) -> Vec<SignedTransaction> {
        Vec::new()
    }
    fn on_block_committed(&self, _: &Block) {}
    fn get(&self, _: &TxHash) -> Option<SignedTransaction> {
        None
    }
    fn len(&self) -> usize {
        0
    }
}

/// PoC: the queue of gossiped transactions waiting for validation was
/// bounded only by count (4096), not by size. Peers flooding large
/// transactions while validation lags filled it with up to 4096 × 128 KiB
/// of payload plus a decoded copy of each (about 1 GiB). It is now also
/// bounded in bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn queued_gossip_is_bounded_in_bytes() {
    let s = setup(1);
    let pool = Arc::new(StuckPool::default());
    let (_stop, stop_rx) = watch::channel(false);
    let handler = NodeHandler::new(
        Arc::clone(&pool) as Arc<dyn TxPool>,
        Arc::clone(&s.node.network),
        Arc::clone(s.handler.sync()),
        &tokio::runtime::Handle::current(),
        stop_rx,
    );
    let big = Transaction {
        chain_id: crate::dev::DEV_CHAIN_ID,
        nonce: 0,
        max_priority_fee_per_gas: 1,
        max_fee_per_gas: 10_000_000_000,
        gas_limit: 10_000_000,
        to: TxKind::Call(Address::repeat_byte(1)),
        value: U256::ZERO,
        input: Bytes::from(vec![0xab; 100 * 1024]),
    }
    .sign(&dev_account_key(0), true)
    .unwrap();
    let payload = Bytes::from(big.encode_bytes());
    let peer = s.network.peers[0];
    for _ in 0..500 {
        handler.on_message(peer, Topic::Transactions, payload.clone());
    }
    let queued = handler.txs.max_capacity() - handler.txs.capacity();
    // Unblock validation before asserting, or the runtime never shuts down.
    pool.release();
    for worker in handler.take_workers() {
        worker.abort();
    }
    let bytes = queued * payload.len();
    assert!(bytes <= 32 * 1024 * 1024, "{queued} transactions ({bytes} bytes) queued");
    assert!(queued > 0);
}
