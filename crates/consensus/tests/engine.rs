//! The Tokio driver end to end: several engines over an in-memory network.

#![allow(clippy::arithmetic_side_effects)]
// Test code: clippy.toml allows unwrap/expect/panic in tests, but only
// recognises `#[test]` functions, not the harness helpers around them.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use artex_consensus::{
    ConsensusConfig, ConsensusEngine, ConsensusHandle, ConsensusMessage, InboundError, LockState,
    SignedVote, Timeouts, Wal, WalRecord,
};
use artex_crypto::Keypair;
use artex_interfaces::{Network, NetworkError, PeerId, Topic};
use artex_primitives::{B256, Bytes, Vote, VoteKind};
use common::{CHAIN, MockApp, validator_keys, validator_set};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn fast_timeouts() -> Timeouts {
    Timeouts {
        propose: Duration::from_millis(400),
        propose_delta: Duration::from_millis(200),
        prevote: Duration::from_millis(200),
        prevote_delta: Duration::from_millis(100),
        precommit: Duration::from_millis(200),
        precommit_delta: Duration::from_millis(100),
        commit: Duration::from_millis(10),
        rebroadcast: Duration::from_millis(200),
    }
}

/// Engines registered by index; a down engine receives nothing.
#[derive(Default)]
struct Hub {
    handles: Mutex<Vec<Option<ConsensusHandle>>>,
}

struct MemNet {
    index: usize,
    hub: Arc<Hub>,
}

fn peer_id(i: usize) -> PeerId {
    PeerId(B256::with_last_byte(i as u8 + 1))
}

impl Network for MemNet {
    fn broadcast(&self, _topic: Topic, payload: Bytes) -> Result<(), NetworkError> {
        let handles = self.hub.handles.lock().unwrap().clone();
        for (j, h) in handles.iter().enumerate() {
            if j != self.index
                && let Some(h) = h
            {
                let _ = h.on_message(peer_id(self.index), &payload);
            }
        }
        Ok(())
    }

    fn send(&self, peer: PeerId, _topic: Topic, payload: Bytes) -> Result<(), NetworkError> {
        let handles = self.hub.handles.lock().unwrap().clone();
        let j = (0..handles.len()).find(|&j| peer_id(j) == peer);
        match j.and_then(|j| handles[j].clone()) {
            Some(h) => {
                let _ = h.on_message(peer_id(self.index), &payload);
                Ok(())
            }
            None => Err(NetworkError::NotConnected(peer)),
        }
    }

    fn peers(&self) -> Vec<PeerId> {
        let n = self.hub.handles.lock().unwrap().len();
        (0..n).filter(|&j| j != self.index).map(peer_id).collect()
    }

    fn local_peer_id(&self) -> PeerId {
        peer_id(self.index)
    }
}

struct Cluster {
    keys: Vec<Keypair>,
    apps: Vec<Arc<MockApp>>,
    dirs: Vec<tempfile::TempDir>,
    hub: Arc<Hub>,
    /// Give the engines their application as block store.
    serve_blocks: bool,
}

impl Cluster {
    fn new(n: usize) -> Self {
        let keys = validator_keys(n);
        let set = validator_set(&keys, &vec![1; n]);
        let hub = Arc::new(Hub::default());
        *hub.handles.lock().unwrap() = vec![None; n];
        Self {
            apps: (0..n).map(|_| Arc::new(MockApp::new(set.clone()))).collect(),
            dirs: (0..n).map(|_| tempfile::tempdir().unwrap()).collect(),
            keys,
            hub,
            serve_blocks: false,
        }
    }

    fn spawn(&self, i: usize) -> ConsensusHandle {
        let mut config = ConsensusConfig::new(CHAIN, self.dirs[i].path());
        config.timeouts = fast_timeouts();
        let network = Arc::new(MemNet { index: i, hub: self.hub.clone() });
        let (key, app) = (self.keys[i].clone(), self.apps[i].clone());
        let handle = if self.serve_blocks {
            ConsensusEngine::spawn_with_block_store(config, key, app.clone(), network, app)
        } else {
            ConsensusEngine::spawn(config, key, app, network)
        };
        self.hub.handles.lock().unwrap()[i] = Some(handle.clone());
        handle
    }

    async fn stop(&self, i: usize) {
        let handle = self.hub.handles.lock().unwrap()[i].take();
        if let Some(h) = handle {
            h.shutdown().await;
        }
    }

    async fn stop_all(&self) {
        for i in 0..self.apps.len() {
            self.stop(i).await;
        }
    }

    /// Wait until each of `nodes` has committed `height`.
    async fn wait_for(&self, nodes: &[usize], height: u64, secs: u64) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
        while tokio::time::Instant::now() < deadline {
            if nodes.iter().all(|&i| self.apps[i].height() >= height) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    fn heights(&self) -> Vec<u64> {
        self.apps.iter().map(|a| a.height()).collect()
    }

    fn assert_same_chain(&self) {
        let chains: Vec<Vec<B256>> = self.apps.iter().map(|a| a.hashes()).collect();
        for a in &chains {
            for b in &chains {
                let n = a.len().min(b.len());
                assert_eq!(a[..n], b[..n], "chains diverge");
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_engines_commit_identical_blocks() {
    let cluster = Cluster::new(4);
    let handles: Vec<ConsensusHandle> = (0..4).map(|i| cluster.spawn(i)).collect();
    assert!(cluster.wait_for(&[0, 1, 2, 3], 6, 60).await, "heights {:?}", cluster.heights());
    cluster.assert_same_chain();
    for (i, h) in handles.iter().enumerate() {
        let status = h.status();
        assert_eq!(status.halted, None, "node {i}");
        assert!(status.height >= 6);
        let (height, hash) = status.last_committed.unwrap();
        assert_eq!(cluster.apps[i].hashes()[height as usize - 1], hash);
        assert!(h.evidence().is_empty());
    }
    // Every engine kept a WAL in its own directory.
    for dir in &cluster.dirs {
        assert!(dir.path().join(artex_consensus::WAL_FILE_NAME).exists());
    }
    cluster.stop_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_validator_makes_blocks_alone() {
    let cluster = Cluster::new(1);
    let handle = cluster.spawn(0);
    assert!(cluster.wait_for(&[0], 5, 30).await);
    let mut watch = handle.watch_status();
    let status = tokio::time::timeout(Duration::from_secs(10), watch.wait_for(|s| s.height >= 6))
        .await
        .expect("status follows commits")
        .unwrap()
        .clone();
    assert_eq!(status.halted, None);
    cluster.stop_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn engine_restart_resumes_from_wal_and_catches_up() {
    let cluster = Cluster::new(4);
    for i in 0..4 {
        cluster.spawn(i);
    }
    assert!(cluster.wait_for(&[0, 1, 2, 3], 3, 60).await, "heights {:?}", cluster.heights());
    cluster.stop(0).await;
    let stopped_at = cluster.apps[0].height();
    // The other three keep going.
    assert!(cluster.wait_for(&[1, 2, 3], stopped_at + 3, 60).await);
    let restarted = cluster.spawn(0);
    let target = cluster.heights().into_iter().max().unwrap() + 2;
    assert!(cluster.wait_for(&[0, 1, 2, 3], target, 60).await, "heights {:?}", cluster.heights());
    assert_eq!(restarted.status().halted, None);
    cluster.assert_same_chain();
    cluster.stop_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_far_behind_catches_up_from_block_store() {
    let mut cluster = Cluster::new(4);
    cluster.serve_blocks = true;
    for i in 1..4 {
        cluster.spawn(i);
    }
    // Node 0 joins only after the others are far beyond the decision cache.
    let far = artex_consensus::DECISION_CACHE as u64 + 4;
    assert!(cluster.wait_for(&[1, 2, 3], far, 60).await, "heights {:?}", cluster.heights());
    let late = cluster.spawn(0);
    let target = cluster.heights().into_iter().max().unwrap() + 2;
    assert!(cluster.wait_for(&[0, 1, 2, 3], target, 60).await, "heights {:?}", cluster.heights());
    assert_eq!(late.status().halted, None);
    cluster.assert_same_chain();
    cluster.stop_all().await;
}

/// A signed prevote of validator 0 at `height`, as a WAL record.
fn logged_vote(key: &Keypair, height: u64) -> WalRecord {
    let vote =
        Vote { kind: VoteKind::Prevote, chain_id: CHAIN, height, round: 0, block_hash: B256::ZERO };
    WalRecord::Signed {
        lock: LockState { height, locked: None, valid: None },
        message: SignedVote::sign(vote, 0, key).unwrap().into(),
    }
}

fn write_wal(dir: &Path, records: &[WalRecord]) {
    let (mut wal, _) = Wal::open(dir).unwrap();
    for r in records {
        wal.append(r).unwrap();
    }
}

async fn wait_halted(handle: &ConsensusHandle) -> String {
    for _ in 0..200 {
        if let Some(reason) = handle.status().halted {
            return reason;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("engine did not halt");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wal_ahead_of_application_halts() {
    let cluster = Cluster::new(4);
    write_wal(cluster.dirs[0].path(), &[logged_vote(&cluster.keys[0], 5)]);
    let handle = cluster.spawn(0);
    let reason = wait_halted(&handle).await;
    assert!(reason.contains("height 5"), "{reason}");
    assert_eq!(
        handle.on_message(peer_id(1), &ConsensusMessage::from(dummy_vote(&cluster)).encode()),
        Err(InboundError::Stopped)
    );
    cluster.stop_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreign_wal_halts() {
    let cluster = Cluster::new(4);
    // Validator 1's directory holds validator 0's log.
    write_wal(cluster.dirs[1].path(), &[logged_vote(&cluster.keys[0], 1)]);
    let handle = cluster.spawn(1);
    let reason = wait_halted(&handle).await;
    assert!(reason.contains("not signed by this validator"), "{reason}");
    cluster.stop_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn corrupted_wal_halts() {
    let cluster = Cluster::new(4);
    let dir = cluster.dirs[0].path();
    write_wal(dir, &[logged_vote(&cluster.keys[0], 1), logged_vote(&cluster.keys[0], 1)]);
    let path = dir.join(artex_consensus::WAL_FILE_NAME);
    let mut data = std::fs::read(&path).unwrap();
    data[12] ^= 0xff;
    std::fs::write(&path, data).unwrap();
    let handle = cluster.spawn(0);
    let reason = wait_halted(&handle).await;
    assert!(reason.contains("corrupted"), "{reason}");
    cluster.stop_all().await;
}

fn dummy_vote(cluster: &Cluster) -> SignedVote {
    let vote = Vote {
        kind: VoteKind::Prevote,
        chain_id: CHAIN,
        height: 1,
        round: 0,
        block_hash: B256::ZERO,
    };
    SignedVote::sign(vote, 1, &cluster.keys[1]).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn garbage_payloads_are_rejected_without_crashing() {
    let cluster = Cluster::new(4);
    let handle = cluster.spawn(0);
    let from = peer_id(9);
    assert!(matches!(handle.on_message(from, &[]), Err(InboundError::Malformed(_))));
    assert!(matches!(handle.on_message(from, &[0x77, 1, 2]), Err(InboundError::Malformed(_))));
    let good = ConsensusMessage::from(dummy_vote(&cluster)).encode();
    let mut seed = 5u64;
    for _ in 0..2000 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let mut bytes = good.clone();
        let i = (seed >> 33) as usize % bytes.len();
        bytes[i] ^= 1 << ((seed >> 13) % 8);
        bytes.truncate(bytes.len() - (seed as usize % 3));
        let _ = handle.on_message(from, &bytes);
    }
    // A well-formed vote with a forged signature is queued, then dropped.
    let mut forged = dummy_vote(&cluster);
    forged.validator_index = 2;
    assert_eq!(handle.on_message(from, &ConsensusMessage::from(forged).encode()), Ok(()));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let status = handle.status();
    assert_eq!(status.halted, None);
    assert_eq!(status.height, 1, "alone, it cannot commit anything");
    cluster.stop_all().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_inbound_queue_drops_messages() {
    let cluster = Cluster::new(4);
    let mut config = ConsensusConfig::new(CHAIN, cluster.dirs[0].path());
    config.inbound_capacity = 1;
    config.timeouts = fast_timeouts();
    let network = Arc::new(MemNet { index: 0, hub: cluster.hub.clone() });
    let handle =
        ConsensusEngine::spawn(config, cluster.keys[0].clone(), cluster.apps[0].clone(), network);
    let payload = ConsensusMessage::from(dummy_vote(&cluster)).encode();
    let results: BTreeSet<_> =
        (0..200).map(|_| handle.on_message(peer_id(1), &payload).is_ok()).collect();
    assert!(results.contains(&false), "some messages were dropped, none blocked");
    handle.shutdown().await;
    assert_eq!(handle.on_message(peer_id(1), &payload), Err(InboundError::Stopped));
}

#[test]
fn spawn_without_runtime_is_halted_not_panicking() {
    let cluster = Cluster::new(4);
    let network = Arc::new(MemNet { index: 0, hub: cluster.hub.clone() });
    let handle = ConsensusEngine::spawn(
        ConsensusConfig::new(CHAIN, cluster.dirs[0].path()),
        cluster.keys[0].clone(),
        cluster.apps[0].clone(),
        network,
    );
    assert!(handle.status().halted.is_some());
    let vote = ConsensusMessage::from(dummy_vote(&cluster)).encode();
    assert_eq!(handle.on_message(peer_id(1), &vote), Err(InboundError::Stopped));
}
