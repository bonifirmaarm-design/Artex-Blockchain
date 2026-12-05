//! Deterministic network simulation of many state machines.
//!
//! N nodes run the pure [`StateMachine`] against a mock application, on
//! virtual time, over a simulated network whose delays, losses and
//! reordering come from a seeded RNG. The same seed always gives the same
//! run. Every scenario checks safety (no two honest nodes commit different
//! blocks at a height, no honest node signs two different messages for the
//! same height/round/step) and, where expected, liveness.

#![allow(clippy::arithmetic_side_effects)]
// Test code: clippy.toml allows unwrap/expect/panic in tests, but only
// recognises `#[test]` functions, not the harness helpers around them.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use artex_consensus::{
    ConsensusMessage, Decision, Input, Output, Proposal, SignedVote, StateMachine, Timeout,
    Timeouts, WalRecord,
};
use artex_crypto::Keypair;
use artex_interfaces::{Application, PeerId, ProposalContext};
use artex_primitives::{B256, Bytes, ProposedBlock, Vote};
use common::{CHAIN, GENESIS_MS, MockApp, test_timeouts, validator_keys, validator_set};
use std::collections::{BTreeMap, BTreeSet};

/// SplitMix64: tiny, seedable, good enough for scheduling decisions.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
    fn per_mille(&mut self, p: u64) -> bool {
        self.below(1000) < p
    }
}

#[derive(Debug, Clone, Copy)]
struct Net {
    min_delay: u64,
    max_delay: u64,
    drop_per_mille: u64,
    /// Corrupted copies injected next to real deliveries.
    garbage_per_mille: u64,
    build_delay: u64,
    verify_delay: u64,
}

impl Net {
    fn good() -> Self {
        Self {
            min_delay: 5,
            max_delay: 60,
            drop_per_mille: 0,
            garbage_per_mille: 0,
            build_delay: 10,
            verify_delay: 10,
        }
    }
    fn lossy() -> Self {
        Self { min_delay: 1, max_delay: 300, drop_per_mille: 100, ..Self::good() }
    }
}

/// A moment at which a node can crash, counted per node over its lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CrashPoint {
    /// Right after the n-th WAL record is durable, before anything else.
    AfterWal(usize),
    /// During the n-th WAL write: the record never reaches the disk (a torn
    /// or unsynced write), and nothing after it happens.
    TornWal(usize),
    /// At the n-th commit, before the application persists the block.
    BeforeCommit(usize),
    /// At the n-th commit, after the application persisted the block but
    /// before the WAL is cleared.
    AfterCommit(usize),
}

/// How a Byzantine node misbehaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ByzMode {
    /// Sends every message and a conflicting twin to everyone.
    Twin,
    /// Sends every message to a random half of the network and the
    /// conflicting twin to the other half (split-brain equivocation).
    Split,
}

enum Event {
    Deliver { to: usize, from: usize, message: ConsensusMessage },
    Timer { node: usize, epoch: u64, timeout: Timeout },
    Input { node: usize, epoch: u64, input: Input },
}

struct Node {
    key: Keypair,
    peer: PeerId,
    app: MockApp,
    sm: Option<StateMachine>,
    /// Durable: survives crashes, like the WAL file.
    wal: Vec<WalRecord>,
    /// Bumped on crash/restart so timers and app results of a dead
    /// incarnation are discarded.
    epoch: u64,
    byzantine: bool,
    byz_mode: ByzMode,
    /// The node's application builds blocks everyone else rejects.
    bad_builder: bool,
    crash_after_next_wal: bool,
    crash_point: Option<CrashPoint>,
    wal_writes: usize,
    commits_done: usize,
    evidence: usize,
}

struct Sim {
    now: u64,
    seq: u64,
    queue: BTreeMap<(u64, u64), Event>,
    rng: Rng,
    nodes: Vec<Node>,
    net: Net,
    timeouts: Timeouts,
    /// Directed links that drop everything.
    blocked: BTreeSet<(usize, usize)>,
    /// (signer, height, round, kind) → block hash of every honest signature seen on the wire.
    signed: BTreeMap<(usize, u64, u32, u8), B256>,
    double_signs: Vec<String>,
    /// Height → hash committed by honest nodes.
    commits: BTreeMap<u64, B256>,
    forks: Vec<String>,
    /// Byzantine bookkeeping: a twin block per height and twin pairs.
    twin_at: BTreeMap<u64, B256>,
    twin_of: BTreeMap<B256, B256>,
}

impl Sim {
    fn new(powers: &[u64], seed: u64, net: Net) -> Self {
        let keys = validator_keys(powers.len());
        let set = validator_set(&keys, powers);
        let nodes = keys
            .into_iter()
            .enumerate()
            .map(|(i, key)| Node {
                key,
                peer: PeerId(B256::with_last_byte(i as u8 + 1)),
                app: MockApp::new(set.clone()),
                sm: None,
                wal: Vec::new(),
                epoch: 0,
                byzantine: false,
                byz_mode: ByzMode::Twin,
                bad_builder: false,
                crash_after_next_wal: false,
                crash_point: None,
                wal_writes: 0,
                commits_done: 0,
                evidence: 0,
            })
            .collect();
        Self {
            now: 0,
            seq: 0,
            queue: BTreeMap::new(),
            rng: Rng(seed),
            nodes,
            net,
            timeouts: test_timeouts(),
            blocked: BTreeSet::new(),
            signed: BTreeMap::new(),
            double_signs: Vec::new(),
            commits: BTreeMap::new(),
            forks: Vec::new(),
            twin_at: BTreeMap::new(),
            twin_of: BTreeMap::new(),
        }
    }

    fn n(&self) -> usize {
        self.nodes.len()
    }

    fn start_all(&mut self) {
        for i in 0..self.n() {
            self.restart(i);
        }
    }

    /// (Re)start node `i` from its application head and its WAL.
    fn restart(&mut self, i: usize) {
        let node = &mut self.nodes[i];
        let head = node.app.head().unwrap();
        let validators = node.app.validator_set(head.number + 1).unwrap();
        let mut sm = StateMachine::new(CHAIN, self.timeouts, node.key.clone(), head, validators);
        sm.restore(&node.wal).expect("WAL replay");
        node.epoch += 1;
        let out = sm.handle(Input::Start);
        node.sm = Some(sm);
        self.apply(i, out);
    }

    fn crash(&mut self, i: usize) {
        self.nodes[i].sm = None;
        self.nodes[i].epoch += 1;
    }

    fn isolate(&mut self, i: usize) {
        for j in 0..self.n() {
            if j != i {
                self.blocked.insert((i, j));
                self.blocked.insert((j, i));
            }
        }
    }

    fn partition(&mut self, a: &[usize], b: &[usize]) {
        for &i in a {
            for &j in b {
                self.blocked.insert((i, j));
                self.blocked.insert((j, i));
            }
        }
    }

    fn heal(&mut self) {
        self.blocked.clear();
    }

    fn schedule(&mut self, delay: u64, event: Event) {
        self.seq += 1;
        self.queue.insert((self.now + delay, self.seq), event);
    }

    fn run_until(&mut self, t: u64) {
        while let Some(entry) = self.queue.first_entry() {
            if entry.key().0 > t {
                break;
            }
            let ((time, _), event) = entry.remove_entry();
            self.now = time;
            self.dispatch(event);
        }
        self.now = self.now.max(t);
    }

    fn run_for(&mut self, ms: u64) {
        self.run_until(self.now + ms);
    }

    /// Run until every live honest node has committed `height`.
    fn run_until_height(&mut self, height: u64, max_ms: u64) -> bool {
        let nodes = self.live_honest();
        self.run_until_nodes_reach(&nodes, height, max_ms)
    }

    /// Run until each of `nodes` has committed `height`.
    fn run_until_nodes_reach(&mut self, nodes: &[usize], height: u64, max_ms: u64) -> bool {
        let deadline = self.now + max_ms;
        loop {
            if nodes.iter().all(|&i| self.nodes[i].app.height() >= height) {
                return true;
            }
            if self.now >= deadline {
                return false;
            }
            self.run_until((self.now + 200).min(deadline));
        }
    }

    fn live_honest(&self) -> Vec<usize> {
        (0..self.n()).filter(|&i| self.nodes[i].sm.is_some() && !self.nodes[i].byzantine).collect()
    }

    fn heights(&self) -> Vec<u64> {
        self.nodes.iter().map(|n| n.app.height()).collect()
    }

    fn dispatch(&mut self, event: Event) {
        match event {
            Event::Deliver { to, from, message } => {
                let peer = self.nodes[from].peer;
                if self.rng.per_mille(self.net.garbage_per_mille) {
                    let junk = self.corrupt(&message);
                    if let Ok(m) = ConsensusMessage::decode(&junk) {
                        self.feed(to, Input::Message { from: peer, message: m });
                    }
                }
                self.feed(to, Input::Message { from: peer, message });
            }
            Event::Timer { node, epoch, timeout } => {
                if self.nodes[node].epoch == epoch {
                    self.feed(node, Input::Timeout(timeout));
                }
            }
            Event::Input { node, epoch, input } => {
                if self.nodes[node].epoch == epoch {
                    self.feed(node, input);
                }
            }
        }
    }

    fn corrupt(&mut self, message: &ConsensusMessage) -> Vec<u8> {
        let mut bytes = message.encode();
        for _ in 0..1 + self.rng.below(3) {
            let i = self.rng.below(bytes.len() as u64) as usize;
            bytes[i] ^= 1 << self.rng.below(8);
        }
        if self.rng.per_mille(100) {
            bytes.truncate(self.rng.below(bytes.len() as u64) as usize);
        }
        bytes
    }

    fn feed(&mut self, i: usize, input: Input) {
        let Some(sm) = self.nodes[i].sm.as_mut() else { return };
        let out = sm.handle(input);
        self.apply(i, out);
    }

    fn apply(&mut self, i: usize, outputs: Vec<Output>) {
        for output in outputs {
            if self.nodes[i].sm.is_none() {
                return; // crashed while performing outputs
            }
            let epoch = self.nodes[i].epoch;
            match output {
                Output::PersistWal(record) => {
                    let node = &mut self.nodes[i];
                    let k = node.wal_writes;
                    node.wal_writes += 1;
                    if node.crash_point == Some(CrashPoint::TornWal(k)) {
                        node.crash_point = None;
                        self.crash(i);
                        return;
                    }
                    node.wal.push(record);
                    if node.crash_point == Some(CrashPoint::AfterWal(k)) {
                        node.crash_point = None;
                        self.crash(i);
                        return;
                    }
                    if std::mem::take(&mut self.nodes[i].crash_after_next_wal) {
                        // The worst moment: logged, not yet broadcast.
                        self.crash(i);
                        return;
                    }
                }
                Output::Broadcast(message) => self.broadcast(i, message),
                Output::SendTo { peer, message } => {
                    if let Some(j) = self.nodes.iter().position(|n| n.peer == peer) {
                        self.send(i, j, message);
                    }
                }
                Output::ScheduleTimeout { timeout, after } => {
                    let delay = after.as_millis() as u64;
                    self.schedule(delay, Event::Timer { node: i, epoch, timeout });
                }
                Output::BuildProposal { height, round, proposer, min_timestamp_ms } => {
                    let timestamp_ms = (GENESIS_MS + self.now).max(min_timestamp_ms);
                    let ctx = ProposalContext { height, timestamp_ms, proposer };
                    let input = match self.nodes[i].app.propose(ctx) {
                        Ok(mut block) => {
                            if self.nodes[i].bad_builder {
                                block.header.extra_data = Bytes::from_static(b"bad");
                            }
                            Input::ProposalBuilt { height, round, block: Box::new(block) }
                        }
                        Err(_) => Input::ProposalFailed { height, round },
                    };
                    self.schedule(self.net.build_delay, Event::Input { node: i, epoch, input });
                }
                Output::VerifyBlock { height, block } => {
                    let valid = self.nodes[i].app.verify(&block).is_ok();
                    let input = Input::BlockVerified { height, block_hash: block.hash(), valid };
                    self.schedule(self.net.verify_delay, Event::Input { node: i, epoch, input });
                }
                Output::Commit { block, certificate } => {
                    let height = block.header.number;
                    let node = &mut self.nodes[i];
                    let k = node.commits_done;
                    node.commits_done += 1;
                    if node.crash_point == Some(CrashPoint::BeforeCommit(k)) {
                        node.crash_point = None;
                        self.crash(i);
                        return;
                    }
                    let committed = node.app.commit(&block, &certificate);
                    if !node.byzantine {
                        committed.expect("honest node commits a certified block");
                        let hash = block.hash();
                        match self.commits.get(&height) {
                            Some(h) if *h != hash => self
                                .forks
                                .push(format!("height {height}: {h} vs {hash} (node {i})")),
                            Some(_) => {}
                            None => {
                                self.commits.insert(height, hash);
                            }
                        }
                    }
                    if node.crash_point == Some(CrashPoint::AfterCommit(k)) {
                        node.crash_point = None;
                        self.crash(i);
                        return;
                    }
                    node.wal.clear();
                    let head = node.app.head().unwrap();
                    let validators = node.app.validator_set(head.number + 1).unwrap();
                    let input = Input::Committed { height, head: Box::new(head), validators };
                    self.schedule(1, Event::Input { node: i, epoch, input });
                }
                Output::Evidence(_) => self.nodes[i].evidence += 1,
                Output::ServeDecision { peer, height } => {
                    let Some((block, certificate)) = self.nodes[i].app.decision(height) else {
                        continue;
                    };
                    if let Some(j) = self.nodes.iter().position(|n| n.peer == peer) {
                        self.send(i, j, Decision { block, certificate }.into());
                    }
                }
            }
        }
    }

    fn broadcast(&mut self, i: usize, message: ConsensusMessage) {
        if self.nodes[i].byzantine {
            self.byzantine_broadcast(i, message);
            return;
        }
        self.check_double_sign(i, &message);
        for j in 0..self.n() {
            if j != i {
                self.send(i, j, message.clone());
            }
        }
    }

    fn check_double_sign(&mut self, i: usize, message: &ConsensusMessage) {
        let (height, round, kind, hash) = match message {
            ConsensusMessage::Proposal(p) => (p.height, p.round, 0u8, p.block.hash()),
            // Relayed proof-of-lock prevotes of others are not ours.
            ConsensusMessage::Vote(v) if v.validator_index as usize == i => {
                (v.vote.height, v.vote.round, v.vote.kind as u8, v.vote.block_hash)
            }
            _ => return,
        };
        match self.signed.get(&(i, height, round, kind)) {
            Some(h) if *h != hash => self.double_signs.push(format!(
                "node {i} signed {h} and {hash} at height {height} round {round} kind {kind}"
            )),
            Some(_) => {}
            None => {
                self.signed.insert((i, height, round, kind), hash);
            }
        }
    }

    fn send(&mut self, from: usize, to: usize, message: ConsensusMessage) {
        if self.blocked.contains(&(from, to)) || self.rng.per_mille(self.net.drop_per_mille) {
            return;
        }
        let delay =
            self.net.min_delay + self.rng.below(self.net.max_delay - self.net.min_delay + 1);
        self.schedule(delay, Event::Deliver { to, from, message });
    }

    /// Send the honest message and a conflicting twin to everyone, each
    /// with its own random delay, so nodes see them in random order.
    fn byzantine_broadcast(&mut self, i: usize, message: ConsensusMessage) {
        let twin: Option<ConsensusMessage> = match &message {
            ConsensusMessage::Proposal(p) => self.twin_proposal(i, p).map(Into::into),
            ConsensusMessage::Vote(v) if v.validator_index as usize == i => {
                Some(self.twin_vote(i, v).into())
            }
            _ => None,
        };
        let split = self.nodes[i].byz_mode == ByzMode::Split;
        for j in 0..self.n() {
            if j == i {
                continue;
            }
            match &twin {
                Some(t) if split => {
                    let m = if self.rng.per_mille(500) { t.clone() } else { message.clone() };
                    self.send(i, j, m);
                }
                Some(t) => {
                    self.send(i, j, message.clone());
                    self.send(i, j, t.clone());
                }
                None => self.send(i, j, message.clone()),
            }
        }
    }

    /// A Byzantine node "forgets" everything it signed (and its locks) and
    /// starts over at its current height, so it signs conflicting messages
    /// for rounds it already voted in.
    fn amnesia(&mut self, i: usize) {
        if self.nodes[i].sm.is_some() {
            self.nodes[i].wal.clear();
            self.crash(i);
            self.restart(i);
        }
    }

    fn twin_proposal(&mut self, i: usize, p: &Proposal) -> Option<Proposal> {
        let key = &self.nodes[i].key;
        let mut header = p.block.header.clone();
        if header.proposer != key.address() {
            return None; // re-proposal of someone else's block: cannot reseal
        }
        header.extra_data = Bytes::from_static(b"evil twin");
        let block = ProposedBlock { header, transactions: vec![] }.seal(key).ok()?;
        let twin = Proposal::sign(CHAIN, p.height, p.round, p.pol_round, block, key).ok()?;
        let (a, b) = (p.block.hash(), twin.block.hash());
        self.twin_of.insert(a, b);
        self.twin_of.insert(b, a);
        self.twin_at.insert(p.height, b);
        Some(twin)
    }

    fn twin_vote(&mut self, i: usize, v: &SignedVote) -> SignedVote {
        let target = if v.vote.block_hash == B256::ZERO {
            self.twin_at.get(&v.vote.height).copied().unwrap_or(B256::repeat_byte(0x66))
        } else {
            self.twin_of.get(&v.vote.block_hash).copied().unwrap_or(B256::ZERO)
        };
        let vote = Vote { block_hash: target, ..v.vote.clone() };
        SignedVote::sign(vote, v.validator_index, &self.nodes[i].key).unwrap()
    }

    /// No forks, no double signatures, and honest chains agree.
    fn assert_safe(&self) {
        assert!(self.forks.is_empty(), "forks: {:?}", self.forks);
        assert!(self.double_signs.is_empty(), "double signs: {:?}", self.double_signs);
        let honest: Vec<Vec<B256>> = (0..self.n())
            .filter(|&i| !self.nodes[i].byzantine)
            .map(|i| self.nodes[i].app.hashes())
            .collect();
        for a in &honest {
            for b in &honest {
                let common = a.len().min(b.len());
                assert_eq!(a[..common], b[..common], "honest chains diverge");
            }
        }
    }
}

// ----------------------------------------------------------------------
// Scenarios
// ----------------------------------------------------------------------

#[test]
fn four_honest_validators_commit_identical_blocks() {
    let mut sim = Sim::new(&[1; 4], 1, Net::good());
    sim.start_all();
    assert!(sim.run_until_height(25, 120_000), "heights {:?}", sim.heights());
    sim.assert_safe();
    let chain = sim.nodes[0].app.hashes();
    for node in &sim.nodes {
        assert_eq!(node.app.hashes()[..25], chain[..25]);
    }
    // Every validator got to propose, and every certificate is canonical.
    let proposers: BTreeSet<_> =
        sim.nodes[0].app.blocks().iter().map(|b| b.header.proposer).collect();
    assert_eq!(proposers.len(), 4);
    for c in sim.nodes[1].app.certificates() {
        assert!(c.signatures.windows(2).all(|w| w[0].validator_index < w[1].validator_index));
    }
}

#[test]
fn lossy_reordering_network_stays_safe_and_live() {
    for seed in [2, 3, 4] {
        let mut sim = Sim::new(&[1; 4], seed, Net::lossy());
        sim.start_all();
        assert!(sim.run_until_height(10, 300_000), "seed {seed}: heights {:?}", sim.heights());
        sim.assert_safe();
    }
}

#[test]
fn simulation_is_deterministic() {
    let run = || {
        let mut sim = Sim::new(&[1; 4], 42, Net::lossy());
        sim.start_all();
        sim.run_until(20_000);
        (sim.nodes[0].app.hashes(), sim.heights(), sim.seq)
    };
    assert_eq!(run(), run());
}

#[test]
fn one_crashed_validator_does_not_stop_progress() {
    let mut sim = Sim::new(&[1; 4], 5, Net::good());
    sim.start_all();
    assert!(sim.run_until_height(3, 60_000));
    sim.crash(2);
    assert!(sim.run_until_height(12, 300_000), "heights {:?}", sim.heights());
    sim.assert_safe();
}

#[test]
fn two_crashed_validators_halt_without_safety_violation() {
    let mut sim = Sim::new(&[1; 4], 6, Net::good());
    sim.start_all();
    assert!(sim.run_until_height(3, 60_000));
    sim.crash(2);
    sim.crash(3);
    sim.run_for(5_000);
    let frozen = sim.heights();
    sim.run_for(120_000);
    assert_eq!(sim.heights(), frozen, "no quorum, no commits");
    // Without 2f+1 messages no round can even time out: the survivors wait.
    let live = sim.nodes[0].sm.as_ref().unwrap();
    assert_eq!(live.height(), frozen[0] + 1);
    sim.assert_safe();
    // Bringing one back restores liveness.
    sim.restart(2);
    assert!(sim.run_until_height(frozen[0] + 3, 300_000), "heights {:?}", sim.heights());
    sim.assert_safe();
}

#[test]
fn byzantine_equivocator_never_forks_four_nodes() {
    for seed in [7, 8, 9] {
        let mut sim = Sim::new(&[1; 4], seed, Net { drop_per_mille: 30, ..Net::good() });
        sim.nodes[seed as usize % 4].byzantine = true;
        sim.start_all();
        assert!(sim.run_until_height(12, 400_000), "seed {seed}: heights {:?}", sim.heights());
        sim.assert_safe();
        let evidence: usize = sim.nodes.iter().filter(|n| !n.byzantine).map(|n| n.evidence).sum();
        assert!(evidence > 0, "equivocation was detected");
        for n in sim.nodes.iter().filter(|n| !n.byzantine) {
            let sm = n.sm.as_ref().unwrap();
            assert!(sm.evidence().iter().all(|e| e.height() >= 1));
        }
    }
}

#[test]
fn two_byzantine_of_seven_never_fork() {
    let mut sim = Sim::new(&[1; 7], 10, Net { drop_per_mille: 20, ..Net::good() });
    sim.nodes[1].byzantine = true;
    sim.nodes[4].byzantine = true;
    sim.start_all();
    assert!(sim.run_until_height(8, 400_000), "heights {:?}", sim.heights());
    sim.assert_safe();
}

#[test]
fn partition_then_heal_resumes_progress() {
    let mut sim = Sim::new(&[1; 4], 11, Net::good());
    sim.start_all();
    assert!(sim.run_until_height(3, 60_000));
    sim.partition(&[0, 1], &[2, 3]);
    sim.run_for(2_000);
    let during = sim.heights();
    sim.run_for(60_000);
    assert_eq!(sim.heights(), during, "neither half has a quorum");
    sim.assert_safe();
    sim.heal();
    let target = during.iter().max().unwrap() + 5;
    assert!(sim.run_until_height(target, 300_000), "heights {:?}", sim.heights());
    sim.assert_safe();
}

#[test]
fn restart_from_wal_never_double_signs() {
    let mut sim = Sim::new(&[1; 4], 12, Net { drop_per_mille: 20, ..Net::good() });
    sim.start_all();
    let mut crashes = 0;
    for step in 0..40u64 {
        // Crash a random node right after its next WAL write (before the
        // broadcast), then bring it back a little later.
        let victim = sim.rng.below(4) as usize;
        sim.nodes[victim].crash_after_next_wal = true;
        let wait = 300 + sim.rng.below(700);
        sim.run_for(wait);
        if sim.nodes[victim].sm.is_none() {
            crashes += 1;
            let down = sim.rng.below(400);
            sim.run_for(down);
            sim.restart(victim);
        }
        sim.nodes[victim].crash_after_next_wal = false;
        if step % 10 == 9 {
            sim.assert_safe();
        }
    }
    assert!(crashes >= 20, "only {crashes} crashes happened");
    assert!(sim.run_until_height(sim.heights().into_iter().min().unwrap() + 3, 300_000));
    sim.assert_safe();
}

#[test]
fn whole_network_restart_resumes_from_wal() {
    let mut sim = Sim::new(&[1; 4], 13, Net::good());
    sim.start_all();
    assert!(sim.run_until_height(3, 60_000));
    for _ in 0..5 {
        let wait = 50 + sim.rng.below(300);
        sim.run_for(wait);
        for i in 0..4 {
            sim.crash(i);
        }
        sim.queue.clear(); // everything in flight is lost
        sim.run_for(100);
        for i in 0..4 {
            sim.restart(i);
        }
    }
    let target = sim.heights().into_iter().max().unwrap() + 3;
    assert!(sim.run_until_height(target, 300_000), "heights {:?}", sim.heights());
    sim.assert_safe();
}

#[test]
fn unequal_voting_power() {
    // Validator 0 has 5 of 8: quorum is 6.
    let mut sim = Sim::new(&[5, 1, 1, 1], 14, Net::good());
    sim.start_all();
    assert!(sim.run_until_height(3, 60_000));
    // 0 + 1 hold 6 ≥ quorum: progress without 2 and 3.
    sim.crash(2);
    sim.crash(3);
    assert!(sim.run_until_height(8, 300_000), "heights {:?}", sim.heights());
    sim.assert_safe();

    // Without the heavy validator, 3 small ones cannot commit.
    let mut sim = Sim::new(&[5, 1, 1, 1], 15, Net::good());
    sim.start_all();
    assert!(sim.run_until_height(3, 60_000));
    sim.crash(0);
    sim.run_for(5_000);
    let frozen = sim.heights();
    sim.run_for(60_000);
    assert_eq!(sim.heights(), frozen);
    sim.assert_safe();
}

#[test]
fn lagging_node_catches_up_via_decision() {
    let mut sim = Sim::new(&[1; 4], 16, Net::good());
    // A realistic pause between blocks: the lag must stay within the
    // decision cache until the node reconnects.
    sim.timeouts.commit = std::time::Duration::from_millis(300);
    sim.start_all();
    sim.isolate(3);
    assert!(sim.run_until_nodes_reach(&[0, 1, 2], 6, 300_000), "heights {:?}", sim.heights());
    assert_eq!(sim.nodes[3].app.height(), 0, "isolated node made no progress");
    sim.heal();
    let start = sim.now;
    let target = sim.nodes[0].app.height() + 1;
    assert!(sim.run_until_height(target, 60_000), "heights {:?}", sim.heights());
    assert!(sim.now - start < 20_000, "catch-up took {} ms", sim.now - start);
    sim.assert_safe();
    let reference = sim.nodes[0].app.certificates();
    let caught_up = sim.nodes[3].app.certificates();
    // The first heights were committed from others' certificates.
    for h in 0..6 {
        assert_eq!(caught_up[h].block_hash, reference[h].block_hash);
    }
}

#[test]
fn garbage_traffic_never_crashes_or_forks() {
    let net = Net { garbage_per_mille: 300, drop_per_mille: 20, ..Net::good() };
    let mut sim = Sim::new(&[1; 4], 17, net);
    sim.start_all();
    // Plus raw junk that does not even decode.
    for k in 0..500u64 {
        let len = sim.rng.below(200) as usize;
        let junk: Vec<u8> = (0..len).map(|_| sim.rng.next() as u8).collect();
        let _ = ConsensusMessage::decode(&junk);
        if k % 50 == 0 {
            sim.run_for(100);
        }
    }
    assert!(sim.run_until_height(10, 300_000), "heights {:?}", sim.heights());
    sim.assert_safe();
}

#[test]
fn invalid_blocks_are_never_committed() {
    // Node 1's application builds blocks the others reject; it still
    // prevotes its own blocks, but they never gather a quorum.
    let mut sim = Sim::new(&[1; 4], 18, Net::good());
    sim.nodes[1].bad_builder = true;
    sim.start_all();
    assert!(sim.run_until_height(10, 300_000), "heights {:?}", sim.heights());
    sim.assert_safe();
    let builders: BTreeSet<_> =
        sim.nodes[0].app.blocks().iter().map(|b| b.header.proposer).collect();
    assert!(!builders.contains(&sim.nodes[1].key.address()));
    assert!(sim.nodes[0].app.blocks().iter().all(|b| b.header.extra_data.as_ref() != b"bad"));
    // Node 1 still follows the chain.
    assert!(sim.nodes[1].app.height() >= 10);
}

/// Randomised mix of everything above, over many seeds: Byzantine nodes,
/// crashes at the worst moment, losses, reordering, unequal power. Faults
/// never exceed f, so the network must stay both safe and live.
///
/// Slow; run with `ARTEX_SIM_SEEDS=500 cargo test -p artex-consensus
/// --test simulation -- --ignored` (`ARTEX_SIM_FIRST_SEED` picks the first).
#[test]
#[ignore]
fn randomized_seed_sweep() {
    let env = |name: &str, default: u64| {
        std::env::var(name).ok().and_then(|s| s.parse().ok()).unwrap_or(default)
    };
    let first = env("ARTEX_SIM_FIRST_SEED", 0);
    for seed in first..first + env("ARTEX_SIM_SEEDS", 100) {
        let mut pick = Rng(seed ^ 0xdead_beef);
        let n = [4usize, 4, 5, 7][pick.below(4) as usize];
        let powers: Vec<u64> = if pick.per_mille(300) {
            (0..n).map(|_| 1 + pick.below(3)).collect()
        } else {
            vec![1; n]
        };
        let net = Net {
            min_delay: 1,
            max_delay: 20 + pick.below(300),
            drop_per_mille: pick.below(150),
            garbage_per_mille: pick.below(100),
            ..Net::good()
        };
        let mut sim = Sim::new(&powers, seed, net);
        // Faulty power must stay below 1/3: pick Byzantine nodes greedily.
        let total: u64 = powers.iter().sum();
        let mut faulty = 0u64;
        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by_key(|_| pick.next());
        let mut byzantine = Vec::new();
        for &i in &order {
            if (faulty + powers[i]) * 3 < total && pick.per_mille(700) {
                faulty += powers[i];
                byzantine.push(i);
            }
        }
        for &i in &byzantine {
            sim.nodes[i].byzantine = true;
            if pick.per_mille(500) {
                sim.nodes[i].byz_mode = ByzMode::Split;
            }
        }
        let amnesiac = pick.per_mille(500);
        sim.start_all();
        // Honest nodes crash (at the worst moment) only when that keeps the
        // faulty power below 1/3.
        let honest: Vec<usize> = (0..n).filter(|i| !byzantine.contains(i)).collect();
        for _ in 0..15 {
            let victim = honest[pick.below(honest.len() as u64) as usize];
            let crashable = (faulty + powers[victim]) * 3 < total;
            if crashable {
                sim.nodes[victim].crash_after_next_wal = true;
            }
            let wait = 200 + pick.below(1500);
            sim.run_for(wait);
            sim.nodes[victim].crash_after_next_wal = false;
            if sim.nodes[victim].sm.is_none() {
                let down = pick.below(2000);
                sim.run_for(down);
                sim.restart(victim);
            }
            if amnesiac {
                for &b in &byzantine {
                    sim.amnesia(b);
                }
            }
            sim.assert_safe();
        }
        let target = sim.heights().into_iter().max().unwrap() + 4;
        let live = sim.run_until_height(target, 600_000);
        sim.assert_safe();
        let states: Vec<_> = sim
            .nodes
            .iter()
            .map(|node| node.sm.as_ref().map(|sm| (sm.round(), sm.step(), sm.lock_state().locked)))
            .collect();
        assert!(
            live,
            "seed {seed}: n={n} powers={powers:?} byzantine={byzantine:?} amnesiac={amnesiac} \
             heights {:?} (round, step, lock) {states:?}",
            sim.heights()
        );
    }
}

/// Byzantine nodes that equivocate to different halves of the network and
/// periodically forget their own votes and locks (so they sign conflicting
/// messages in rounds they already voted in), over lossy links.
#[test]
fn split_brain_amnesiac_byzantine_never_forks() {
    for (powers, byzantine, seed) in [
        (vec![1; 4], vec![0], 30),
        (vec![1; 4], vec![2], 31),
        (vec![1; 7], vec![1, 5], 32),
        (vec![3, 1, 1, 2, 2], vec![1, 3], 33),
    ] {
        let net = Net { drop_per_mille: 50, max_delay: 250, ..Net::good() };
        let mut sim = Sim::new(&powers, seed, net);
        for &b in &byzantine {
            sim.nodes[b].byzantine = true;
            sim.nodes[b].byz_mode = ByzMode::Split;
        }
        sim.start_all();
        for _ in 0..30 {
            let wait = 100 + sim.rng.below(900);
            sim.run_for(wait);
            for &b in &byzantine {
                sim.amnesia(b);
            }
            sim.assert_safe();
        }
        let target = sim.heights().into_iter().max().unwrap() + 3;
        assert!(sim.run_until_height(target, 600_000), "seed {seed}: heights {:?}", sim.heights());
        sim.assert_safe();
    }
}

/// Crash one validator at every durable step of a run in turn: right after
/// each WAL write, in the middle of each WAL write (the record is lost),
/// and just before and just after each application commit (the WAL still
/// holds the committed height). After a restart it must never sign a
/// second, different message, and the network must stay live.
#[test]
fn crash_at_every_durable_step_never_double_signs() {
    const SEED: u64 = 40;
    const TARGET: u64 = 4;
    for victim in [0usize, 1] {
        let (wal_writes, commits) = {
            let mut sim = Sim::new(&[1; 4], SEED, Net::good());
            sim.start_all();
            assert!(sim.run_until_height(TARGET, 120_000));
            (sim.nodes[victim].wal_writes, sim.nodes[victim].commits_done)
        };
        assert!(wal_writes >= 2 * TARGET as usize, "{wal_writes} WAL writes");
        let mut points = Vec::new();
        for k in 0..wal_writes {
            points.extend([CrashPoint::AfterWal(k), CrashPoint::TornWal(k)]);
        }
        for k in 0..commits {
            points.extend([CrashPoint::BeforeCommit(k), CrashPoint::AfterCommit(k)]);
        }
        for (n, point) in points.into_iter().enumerate() {
            let mut sim = Sim::new(&[1; 4], SEED, Net::good());
            sim.nodes[victim].crash_point = Some(point);
            sim.start_all();
            let deadline = sim.now + 120_000;
            while sim.nodes[victim].sm.is_some() && sim.now < deadline {
                sim.run_for(10);
            }
            assert!(sim.nodes[victim].sm.is_none(), "victim {victim}: {point:?} never reached");
            // Down for a varying while: from "immediately back" to "the
            // others moved on without it".
            sim.run_for((n as u64 * 337) % 2_500);
            sim.restart(victim);
            let target = sim.heights().into_iter().max().unwrap() + 2;
            let live = sim.run_until_height(target, 300_000);
            sim.assert_safe();
            assert!(live, "victim {victim}: {point:?}: heights {:?}", sim.heights());
        }
    }
}
