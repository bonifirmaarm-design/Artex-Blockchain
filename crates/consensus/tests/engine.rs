//! The Tokio driver end to end: several engines over an in-memory network.

#![allow(clippy::arithmetic_side_effects)]
// Test code: clippy.toml allows unwrap/expect/panic in tests, but only
// recognises `#[test]` functions, not the harness helpers around them.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use artex_consensus::{
    ConsensusConfig, ConsensusEngine, ConsensusHandle, ConsensusMessage, InboundError, LockState,
    Proposal, SignedVote, Timeouts, Wal, WalRecord,
};
use artex_crypto::Keypair;
use artex_interfaces::{
    AppError, Application, Network, NetworkError, PeerId, ProposalContext, Topic,
};
use artex_primitives::{
    B256, Block, Bytes, CommitCertificate, Header, ProposedBlock, ValidatorSet, Vote, VoteKind,
};
use common::{CHAIN, MockApp, validator_keys, validator_set};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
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

// ----------------------------------------------------------------------
// Audit regressions
// ----------------------------------------------------------------------

/// Records everything an engine sends.
#[derive(Default)]
struct Capture {
    sent: Mutex<Vec<Bytes>>,
}

impl Capture {
    /// Votes signed by validator `index` at `(height, round, kind)`.
    fn votes_of(&self, index: u32, height: u64, round: u32, kind: VoteKind) -> BTreeSet<B256> {
        self.sent
            .lock()
            .unwrap()
            .iter()
            .filter_map(|p| match ConsensusMessage::decode(p) {
                Ok(ConsensusMessage::Vote(v))
                    if v.validator_index == index
                        && (v.vote.height, v.vote.round, v.vote.kind) == (height, round, kind) =>
                {
                    Some(v.vote.block_hash)
                }
                _ => None,
            })
            .collect()
    }
}

impl Network for Capture {
    fn broadcast(&self, _topic: Topic, payload: Bytes) -> Result<(), NetworkError> {
        self.sent.lock().unwrap().push(payload);
        Ok(())
    }
    fn send(&self, _peer: PeerId, _topic: Topic, payload: Bytes) -> Result<(), NetworkError> {
        self.sent.lock().unwrap().push(payload);
        Ok(())
    }
    fn peers(&self) -> Vec<PeerId> {
        Vec::new()
    }
    fn local_peer_id(&self) -> PeerId {
        peer_id(0)
    }
}

fn spawn_with(
    cluster: &Cluster,
    i: usize,
    app: Arc<dyn Application>,
    network: Arc<dyn Network>,
    capacity: usize,
) -> ConsensusHandle {
    let mut config = ConsensusConfig::new(CHAIN, cluster.dirs[i].path());
    config.timeouts = fast_timeouts();
    config.inbound_capacity = capacity;
    ConsensusEngine::spawn(config, cluster.keys[i].clone(), app, network)
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64
}

/// A proposal for height 1, round 0 by its proposer, with the given time.
fn timed_proposal(cluster: &Cluster, timestamp_ms: u64) -> Proposal {
    let set = validator_set(&cluster.keys, &vec![1; cluster.keys.len()]);
    let proposer = set.index_of(&set.proposer(1, 0).address()).unwrap() as usize;
    let key = &cluster.keys[proposer];
    let ctx = ProposalContext { height: 1, timestamp_ms, proposer: key.address() };
    let block = cluster.apps[proposer].propose(ctx).unwrap().seal(key).unwrap();
    Proposal::sign(CHAIN, 1, 0, None, block, key).unwrap()
}

/// A Byzantine proposer's block dated far in the future must get a nil
/// prevote: once committed, every later block has to be even later (with
/// `u64::MAX` no child can exist at all and the chain halts for good), and
/// contracts see a wrong `block.timestamp`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn far_future_block_time_gets_a_nil_prevote() {
    for (future, expect_accept) in [(u64::MAX, false), (unix_ms() + 3_600_000, false), (0, true)] {
        let cluster = Cluster::new(4);
        let timestamp_ms = if future == 0 { unix_ms() + 1_000 } else { future };
        let proposal = timed_proposal(&cluster, timestamp_ms);
        let hash = proposal.block.hash();
        let capture = Arc::new(Capture::default());
        let handle = spawn_with(&cluster, 0, cluster.apps[0].clone(), capture.clone(), 64);
        handle.on_message(peer_id(1), &ConsensusMessage::from(proposal).encode()).unwrap();
        let mut prevotes = BTreeSet::new();
        for _ in 0..100 {
            prevotes = capture.votes_of(0, 1, 0, VoteKind::Prevote);
            if !prevotes.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let expected = if expect_accept { hash } else { B256::ZERO };
        assert_eq!(prevotes, BTreeSet::from([expected]), "block time {timestamp_ms}");
        handle.shutdown().await;
    }
}

/// An application that reports success without persisting anything.
struct ForgetfulApp(Arc<MockApp>);

impl Application for ForgetfulApp {
    fn head(&self) -> Result<Header, AppError> {
        Application::head(self.0.as_ref())
    }
    fn validator_set(&self, height: u64) -> Result<ValidatorSet, AppError> {
        self.0.validator_set(height)
    }
    fn propose(&self, ctx: ProposalContext) -> Result<ProposedBlock, AppError> {
        self.0.propose(ctx)
    }
    fn verify(&self, block: &Block) -> Result<(), AppError> {
        self.0.verify(block)
    }
    fn commit(&self, _block: &Block, _certificate: &CommitCertificate) -> Result<(), AppError> {
        Ok(())
    }
}

/// `app.commit` returning `Ok` while the head stays put must halt the
/// engine before it clears its WAL; otherwise it restarts the height with
/// a clean slate and signs a second, different proposal and votes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_without_progress_halts_instead_of_double_signing() {
    let cluster = Cluster::new(1);
    let capture = Arc::new(Capture::default());
    let app = Arc::new(ForgetfulApp(cluster.apps[0].clone()));
    let handle = spawn_with(&cluster, 0, app, capture.clone(), 64);
    let mut halted = None;
    for _ in 0..200 {
        halted = handle.status().halted;
        if halted.is_some() || capture.votes_of(0, 1, 0, VoteKind::Prevote).len() > 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let prevotes = capture.votes_of(0, 1, 0, VoteKind::Prevote);
    assert!(prevotes.len() <= 1, "double-signed prevotes at height 1 round 0: {prevotes:?}");
    let reason = halted.expect("engine halts");
    assert!(reason.contains("did not commit"), "{reason}");
    handle.shutdown().await;
}

/// A vote of validator 0 at `height` with a signature that does not verify:
/// each one costs the engine a full ML-DSA verification.
fn forged_vote(height: u64) -> Vec<u8> {
    let vote = Vote {
        kind: VoteKind::Prevote,
        chain_id: CHAIN,
        height,
        round: 0,
        block_hash: B256::repeat_byte(0x77),
    };
    let v = SignedVote::sign(vote, 0, &Keypair::from_seed(&[0xee; 32])).unwrap();
    ConsensusMessage::from(v).encode()
}

/// A peer that keeps the inbound queue full (here with forged votes, each
/// costing a signature check) must not starve the timers: without them a
/// node never starts the next height after the commit pause and never
/// leaves a round.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inbound_flood_does_not_starve_timers() {
    let cluster = Cluster::new(1);
    let handle = cluster.spawn(0);
    assert!(cluster.wait_for(&[0], 2, 30).await);
    let stop = Arc::new(AtomicBool::new(false));
    let payloads: Vec<Vec<u8>> = (0..1000).map(forged_vote).collect();
    let flooder = {
        let (handle, stop) = (handle.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(Ordering::Relaxed) {
                let h = usize::try_from(handle.height()).unwrap().min(payloads.len() - 1);
                let _ = handle.on_message(peer_id(9), &payloads[h]);
            }
        })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    let before = cluster.apps[0].height();
    tokio::time::sleep(Duration::from_secs(3)).await;
    let during = cluster.apps[0].height() - before;
    stop.store(true, Ordering::Relaxed);
    flooder.join().unwrap();
    assert!(during >= 5, "only {during} blocks in 3 s under flood");
    assert_eq!(handle.status().halted, None);
    cluster.stop_all().await;
}

/// An application whose `head` blocks until released: the engine is stuck
/// in startup, so nothing drains its inbound queue.
struct GatedApp {
    inner: Arc<MockApp>,
    open: Mutex<bool>,
    cv: Condvar,
}

impl GatedApp {
    fn release(&self) {
        *self.open.lock().unwrap() = true;
        self.cv.notify_all();
    }
}

impl Application for GatedApp {
    fn head(&self) -> Result<Header, AppError> {
        let mut open = self.open.lock().unwrap();
        while !*open {
            open = self.cv.wait(open).unwrap();
        }
        drop(open);
        Application::head(self.inner.as_ref())
    }
    fn validator_set(&self, height: u64) -> Result<ValidatorSet, AppError> {
        self.inner.validator_set(height)
    }
    fn propose(&self, ctx: ProposalContext) -> Result<ProposedBlock, AppError> {
        self.inner.propose(ctx)
    }
    fn verify(&self, block: &Block) -> Result<(), AppError> {
        self.inner.verify(block)
    }
    fn commit(&self, block: &Block, certificate: &CommitCertificate) -> Result<(), AppError> {
        self.inner.commit(block, certificate)
    }
}

/// The inbound queue is bounded in bytes, not only in messages: 4096 queued
/// block-sized messages would hold ~45 GiB.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inbound_queue_is_bounded_in_bytes() {
    let cluster = Cluster::new(4);
    let app = Arc::new(GatedApp {
        inner: cluster.apps[0].clone(),
        open: Mutex::new(false),
        cv: Condvar::new(),
    });
    let capture = Arc::new(Capture::default());
    let handle = spawn_with(&cluster, 0, app.clone(), capture, 64);
    // Proposals of ~4 MiB each: 32 transactions of 128 KiB (the queue only
    // decodes; it does not check the block).
    let mut proposal = timed_proposal(&cluster, unix_ms());
    let tx = artex_primitives::Transaction {
        chain_id: CHAIN,
        nonce: 0,
        max_priority_fee_per_gas: 1,
        max_fee_per_gas: 1_000_000_000,
        gas_limit: 21_000,
        to: artex_primitives::TxKind::Create,
        value: artex_primitives::U256::ZERO,
        input: Bytes::from(vec![1u8; 128 << 10]),
    }
    .sign(&cluster.keys[0], false)
    .unwrap();
    proposal.block.transactions = vec![tx; 32];
    let big = ConsensusMessage::from(proposal).encode();
    assert!(big.len() >= 4 << 20);
    let accepted = (0..32).filter(|_| handle.on_message(peer_id(1), &big).is_ok()).count();
    // Small messages still fit after the large ones were refused.
    let vote = ConsensusMessage::from(dummy_vote(&cluster)).encode();
    let small = handle.on_message(peer_id(2), &vote);
    // Unblock the engine before asserting: the runtime waits for it.
    app.release();
    handle.shutdown().await;
    let queued = accepted * big.len();
    assert!(queued <= 32 << 20, "{accepted} messages ({} MiB) queued", queued >> 20);
    assert!(accepted >= 1, "one block-sized message always fits");
    assert_eq!(small, Ok(()));
}
