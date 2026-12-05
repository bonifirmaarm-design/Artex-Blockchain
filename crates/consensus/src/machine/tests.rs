//! Unit tests of the state machine: one node driven by hand-crafted inputs.

#![allow(clippy::arithmetic_side_effects)]

use super::*;
use artex_primitives::{Bloom, Bytes, Validator, tx_root};

const CHAIN: u64 = 7777;
const H: u64 = 1;

fn timeouts() -> Timeouts {
    Timeouts {
        propose: Duration::from_millis(100),
        propose_delta: Duration::from_millis(10),
        prevote: Duration::from_millis(100),
        prevote_delta: Duration::from_millis(10),
        precommit: Duration::from_millis(100),
        precommit_delta: Duration::from_millis(10),
        commit: Duration::ZERO,
        rebroadcast: Duration::from_millis(50),
    }
}

/// Validators with keys in canonical index order.
struct Fx {
    keys: Vec<Keypair>,
    set: ValidatorSet,
    genesis: Header,
}

impl Fx {
    fn new(n: usize) -> Self {
        Self::with_powers(&vec![1; n])
    }

    /// `powers[i]` is the power of canonical validator `i`.
    fn with_powers(powers: &[u64]) -> Self {
        let mut keys: Vec<Keypair> =
            (0..powers.len()).map(|i| Keypair::from_seed(&[i as u8 + 1; 32])).collect();
        keys.sort_by_key(Keypair::address);
        let set = ValidatorSet::new(
            keys.iter()
                .zip(powers)
                .map(|(k, p)| Validator { public_key: k.public_key(), voting_power: *p })
                .collect(),
        )
        .unwrap();
        for (i, k) in keys.iter().enumerate() {
            assert_eq!(set.index_of(&k.address()), Some(i as u32));
        }
        let genesis = Header {
            chain_id: CHAIN,
            parent_hash: B256::ZERO,
            number: 0,
            timestamp_ms: 1_000,
            proposer: Address::ZERO,
            validators_hash: set.hash(),
            state_root: B256::repeat_byte(1),
            tx_root: tx_root(&[]),
            receipts_root: B256::ZERO,
            logs_bloom: Bloom::ZERO,
            gas_used: 0,
            gas_limit: 30_000_000,
            base_fee_per_gas: 1,
            extra_data: Bytes::new(),
        };
        Self { keys, set, genesis }
    }

    fn machine(&self, i: usize) -> StateMachine {
        StateMachine::new(
            CHAIN,
            timeouts(),
            self.keys[i].clone(),
            self.genesis.clone(),
            self.set.clone(),
        )
    }

    fn started(&self, i: usize) -> StateMachine {
        let mut sm = self.machine(i);
        sm.handle(Input::Start);
        sm
    }

    fn proposer(&self, height: u64, round: u32) -> usize {
        self.set.index_of(&self.set.proposer(height, round).address()).unwrap() as usize
    }

    fn header(&self, builder: usize, tag: u8) -> Header {
        Header {
            chain_id: CHAIN,
            parent_hash: self.genesis.hash(),
            number: H,
            timestamp_ms: self.genesis.timestamp_ms + 1,
            proposer: self.keys[builder].address(),
            validators_hash: self.set.hash(),
            state_root: B256::repeat_byte(2),
            tx_root: tx_root(&[]),
            receipts_root: B256::ZERO,
            logs_bloom: Bloom::ZERO,
            gas_used: 0,
            gas_limit: 30_000_000,
            base_fee_per_gas: 1,
            extra_data: Bytes::from(vec![tag]),
        }
    }

    fn seal(&self, builder: usize, header: Header) -> Block {
        ProposedBlock { header, transactions: vec![] }.seal(&self.keys[builder]).unwrap()
    }

    /// A valid block for height 1 built by `builder`.
    fn block(&self, builder: usize, tag: u8) -> Block {
        self.seal(builder, self.header(builder, tag))
    }

    /// Proposal signed by the round proposer.
    fn proposal(&self, round: u32, pol: Option<u32>, block: &Block) -> ConsensusMessage {
        let p = self.proposer(H, round);
        Proposal::sign(CHAIN, H, round, pol, block.clone(), &self.keys[p]).unwrap().into()
    }

    fn vote_at(&self, i: usize, kind: VoteKind, height: u64, round: u32, hash: B256) -> SignedVote {
        let vote = Vote { kind, chain_id: CHAIN, height, round, block_hash: hash };
        SignedVote::sign(vote, i as u32, &self.keys[i]).unwrap()
    }

    fn vote(&self, i: usize, kind: VoteKind, round: u32, hash: B256) -> ConsensusMessage {
        self.vote_at(i, kind, H, round, hash).into()
    }

    /// A certificate for `block` at height 1 signed by `signers`.
    fn certificate(&self, block: &Block, round: u32, signers: &[usize]) -> CommitCertificate {
        CommitCertificate {
            height: H,
            round,
            block_hash: block.hash(),
            signatures: signers
                .iter()
                .map(|&i| CommitSignature {
                    validator_index: i as u32,
                    signature: self
                        .vote_at(i, VoteKind::Precommit, H, round, block.hash())
                        .signature,
                })
                .collect(),
        }
    }
}

fn peer(n: u8) -> PeerId {
    PeerId(B256::repeat_byte(n))
}

fn msg(m: ConsensusMessage) -> Input {
    Input::Message { from: peer(0xee), message: m }
}

fn verified(block: &Block, valid: bool) -> Input {
    Input::BlockVerified { height: block.header.number, block_hash: block.hash(), valid }
}

fn timeout(kind: TimeoutKind, round: u32) -> Input {
    Input::Timeout(Timeout { height: H, round, kind })
}

const PREVOTE: VoteKind = VoteKind::Prevote;
const PRECOMMIT: VoteKind = VoteKind::Precommit;
const NIL: B256 = B256::ZERO;

fn votes(out: &[Output]) -> Vec<(VoteKind, u32, B256)> {
    out.iter()
        .filter_map(|o| match o {
            Output::Broadcast(ConsensusMessage::Vote(v)) => {
                Some((v.vote.kind, v.vote.round, v.vote.block_hash))
            }
            _ => None,
        })
        .collect()
}

fn proposals(out: &[Output]) -> Vec<Proposal> {
    out.iter()
        .filter_map(|o| match o {
            Output::Broadcast(ConsensusMessage::Proposal(p)) => Some((**p).clone()),
            _ => None,
        })
        .collect()
}

fn wal(out: &[Output]) -> Vec<WalRecord> {
    out.iter()
        .filter_map(|o| match o {
            Output::PersistWal(r) => Some(r.clone()),
            _ => None,
        })
        .collect()
}

fn scheduled(out: &[Output], kind: TimeoutKind) -> bool {
    out.iter().any(|o| matches!(o, Output::ScheduleTimeout { timeout, .. } if timeout.kind == kind))
}

fn verify_requests(out: &[Output]) -> Vec<B256> {
    out.iter()
        .filter_map(|o| match o {
            Output::VerifyBlock { block, .. } => Some(block.hash()),
            _ => None,
        })
        .collect()
}

fn commit_of(out: &[Output]) -> Option<(Block, CommitCertificate)> {
    out.iter().find_map(|o| match o {
        Output::Commit { block, certificate } => Some(((**block).clone(), certificate.clone())),
        _ => None,
    })
}

fn evidence_of(out: &[Output]) -> Vec<Evidence> {
    out.iter()
        .filter_map(|o| match o {
            Output::Evidence(e) => Some((**e).clone()),
            _ => None,
        })
        .collect()
}

/// Node 0 (not the round-0 proposer) prevoted a valid block from node 1.
fn prevoted(fx: &Fx) -> (StateMachine, Block) {
    assert_eq!(fx.proposer(H, 0), 1);
    let mut sm = fx.started(0);
    let b = fx.block(1, 1);
    let out = sm.handle(msg(fx.proposal(0, None, &b)));
    assert_eq!(verify_requests(&out), [b.hash()]);
    assert!(votes(&out).is_empty(), "waits for the application's verdict");
    let out = sm.handle(verified(&b, true));
    assert_eq!(votes(&out), [(PREVOTE, 0, b.hash())]);
    assert_eq!(sm.step(), Step::Prevote);
    (sm, b)
}

/// Node 0 locked on `b` in round 0 and precommitted it.
fn locked(fx: &Fx) -> (StateMachine, Block) {
    let (mut sm, b) = prevoted(fx);
    sm.handle(msg(fx.vote(1, PREVOTE, 0, b.hash())));
    let out = sm.handle(msg(fx.vote(2, PREVOTE, 0, b.hash())));
    assert_eq!(votes(&out), [(PRECOMMIT, 0, b.hash())]);
    assert_eq!(sm.lock_state().locked, Some((0, b.hash())));
    assert_eq!(sm.lock_state().valid, Some((0, b.hash())));
    (sm, b)
}

// ----------------------------------------------------------------------
// Proposals and prevotes
// ----------------------------------------------------------------------

#[test]
fn start_arms_propose_timeout_and_rebroadcast() {
    let fx = Fx::new(4);
    let mut sm = fx.machine(0);
    assert_eq!(sm.step(), Step::NewHeight);
    let out = sm.handle(Input::Start);
    assert_eq!(sm.step(), Step::Propose);
    assert!(scheduled(&out, TimeoutKind::Propose));
    assert!(scheduled(&out, TimeoutKind::Rebroadcast));
    assert!(sm.handle(Input::Start).is_empty(), "start is idempotent");
}

#[test]
fn prevote_is_logged_before_broadcast() {
    let fx = Fx::new(4);
    let mut sm = fx.started(0);
    let b = fx.block(1, 1);
    sm.handle(msg(fx.proposal(0, None, &b)));
    let out = sm.handle(verified(&b, true));
    let wal_pos = out.iter().position(|o| matches!(o, Output::PersistWal(_))).unwrap();
    let send_pos = out.iter().position(|o| matches!(o, Output::Broadcast(_))).unwrap();
    assert!(wal_pos < send_pos);
    match &wal(&out)[..] {
        [WalRecord::Signed { lock, message: ConsensusMessage::Vote(v) }] => {
            assert_eq!(lock.height, H);
            assert_eq!(v.vote.block_hash, b.hash());
        }
        other => panic!("unexpected WAL records {other:?}"),
    }
}

#[test]
fn proposer_builds_signs_and_prevotes_its_block() {
    let fx = Fx::new(4);
    let me = fx.proposer(H, 0);
    let mut sm = fx.machine(me);
    let out = sm.handle(Input::Start);
    let (height, round, proposer, min_ts) = out
        .iter()
        .find_map(|o| match o {
            Output::BuildProposal { height, round, proposer, min_timestamp_ms } => {
                Some((*height, *round, *proposer, *min_timestamp_ms))
            }
            _ => None,
        })
        .unwrap();
    assert_eq!((height, round, proposer), (H, 0, fx.keys[me].address()));
    assert_eq!(min_ts, fx.genesis.timestamp_ms + 1);
    let header = fx.header(me, 0);
    let out = sm.handle(Input::ProposalBuilt {
        height: H,
        round: 0,
        block: Box::new(ProposedBlock { header: header.clone(), transactions: vec![] }),
    });
    let p = &proposals(&out)[0];
    assert_eq!((p.height, p.round, p.pol_round), (H, 0, None));
    p.verify(CHAIN, &fx.keys[me].public_key()).unwrap();
    p.block.verify_signature(&fx.keys[me].public_key()).unwrap();
    assert_eq!(votes(&out), [(PREVOTE, 0, header.hash())]);
    assert_eq!(wal(&out).len(), 2, "proposal and prevote are both logged");
    assert!(verify_requests(&out).is_empty(), "own block needs no verification");
}

#[test]
fn rejected_block_gets_nil_prevote() {
    let fx = Fx::new(4);
    let mut sm = fx.started(0);
    let b = fx.block(1, 1);
    sm.handle(msg(fx.proposal(0, None, &b)));
    let out = sm.handle(verified(&b, false));
    assert_eq!(votes(&out), [(PREVOTE, 0, NIL)]);
}

#[test]
fn bad_headers_get_nil_prevote_without_asking_the_app() {
    let fx = Fx::new(4);
    let mutations: Vec<fn(&mut Header)> = vec![
        |h| h.number = 2,
        |h| h.parent_hash = B256::repeat_byte(9),
        |h| h.chain_id = 1,
        |h| h.validators_hash = B256::repeat_byte(9),
        |h| h.timestamp_ms = 1_000,
    ];
    for (i, m) in mutations.into_iter().enumerate() {
        let mut sm = fx.started(0);
        let mut header = fx.header(1, 1);
        m(&mut header);
        let b = fx.seal(1, header);
        let out = sm.handle(msg(fx.proposal(0, None, &b)));
        assert!(verify_requests(&out).is_empty(), "case {i}");
        assert_eq!(votes(&out), [(PREVOTE, 0, NIL)], "case {i}");
    }
}

#[test]
fn fresh_proposal_must_be_built_by_round_proposer() {
    let fx = Fx::new(4);
    let mut sm = fx.started(0);
    let b = fx.block(2, 1); // built by 2, proposed by 1 without a proof-of-lock
    let out = sm.handle(msg(fx.proposal(0, None, &b)));
    assert_eq!(votes(&out), [(PREVOTE, 0, NIL)]);
}

#[test]
fn forged_and_tampered_proposals_are_ignored() {
    let fx = Fx::new(4);
    let mut sm = fx.started(0);
    let b = fx.block(1, 1);

    // Signed by someone who is not the round proposer.
    let wrong = Proposal::sign(CHAIN, H, 0, None, b.clone(), &fx.keys[2]).unwrap();
    assert!(sm.handle(msg(wrong.into())).is_empty());

    // Correct proposal signature, but a relay swapped the transactions or the
    // block signature: dropped without blaming the proposer.
    let ConsensusMessage::Proposal(good) = fx.proposal(0, None, &b) else { unreachable!() };
    let mut txs = (*good).clone();
    txs.block.header.tx_root = B256::repeat_byte(7);
    assert!(sm.handle(msg(txs.into())).is_empty());
    let mut sig = (*good).clone();
    sig.block.signature = fx.keys[3].sign(artex_crypto::Domain::BlockProposal, b"x").unwrap();
    assert!(sm.handle(msg(sig.into())).is_empty());
    let mut chain = (*good).clone();
    chain.height = H + 5;
    assert!(sm.handle(msg(chain.into())).is_empty());
    let mut pol = (*good).clone();
    pol.pol_round = Some(0); // proof-of-lock must be from an earlier round
    assert!(sm.handle(msg(pol.into())).is_empty());
    assert_eq!(sm.step(), Step::Propose);

    // The genuine proposal is still accepted afterwards.
    let out = sm.handle(msg(ConsensusMessage::Proposal(good)));
    assert_eq!(verify_requests(&out), [b.hash()]);
}

#[test]
fn timeouts_vote_nil() {
    let fx = Fx::new(4);
    let mut sm = fx.started(0);
    let out = sm.handle(timeout(TimeoutKind::Propose, 0));
    assert_eq!(votes(&out), [(PREVOTE, 0, NIL)]);
    assert_eq!(sm.step(), Step::Prevote);
    // A stale timeout does nothing.
    assert!(votes(&sm.handle(timeout(TimeoutKind::Propose, 0))).is_empty());

    // Mixed prevotes: 2f+1 for anything arms the prevote timeout (line 34).
    sm.handle(msg(fx.vote(1, PREVOTE, 0, B256::repeat_byte(5))));
    let out = sm.handle(msg(fx.vote(2, PREVOTE, 0, B256::repeat_byte(6))));
    assert!(scheduled(&out, TimeoutKind::Prevote));
    let out = sm.handle(timeout(TimeoutKind::Prevote, 0));
    assert_eq!(votes(&out), [(PRECOMMIT, 0, NIL)]);
    assert_eq!(sm.step(), Step::Precommit);
}

#[test]
fn nil_polka_precommits_nil() {
    let fx = Fx::new(4);
    let mut sm = fx.started(0);
    sm.handle(timeout(TimeoutKind::Propose, 0));
    sm.handle(msg(fx.vote(1, PREVOTE, 0, NIL)));
    let out = sm.handle(msg(fx.vote(2, PREVOTE, 0, NIL)));
    assert_eq!(votes(&out), [(PRECOMMIT, 0, NIL)]);
}

#[test]
fn precommit_quorum_then_timeout_starts_next_round() {
    let fx = Fx::new(4);
    let mut sm = fx.started(0);
    sm.handle(msg(fx.vote(1, PRECOMMIT, 0, NIL)));
    sm.handle(msg(fx.vote(2, PRECOMMIT, 0, NIL)));
    // Line 47 has no step condition: our own nil precommit completes 2f+1.
    sm.handle(timeout(TimeoutKind::Propose, 0));
    sm.handle(msg(fx.vote(3, PREVOTE, 0, NIL)));
    let out = sm.handle(msg(fx.vote(1, PREVOTE, 0, NIL)));
    assert_eq!(votes(&out), [(PRECOMMIT, 0, NIL)]);
    assert!(scheduled(&out, TimeoutKind::Precommit));
    let out = sm.handle(timeout(TimeoutKind::Precommit, 0));
    assert_eq!((sm.round(), sm.step()), (1, Step::Propose));
    assert!(scheduled(&out, TimeoutKind::Propose));
}

#[test]
fn proposal_with_pol_round_waits_for_the_proof() {
    let fx = Fx::new(4);
    let mut sm = fx.started(0);
    let b = fx.block(1, 1);
    sm.handle(msg(fx.vote(2, PREVOTE, 0, b.hash())));
    sm.handle(msg(fx.vote(3, PREVOTE, 0, b.hash())));
    sm.handle(msg(fx.vote(1, PRECOMMIT, 1, NIL)));
    sm.handle(msg(fx.vote(3, PRECOMMIT, 1, NIL)));
    assert_eq!(sm.round(), 1);
    // Round 1: B re-proposed with a proof-of-lock from round 0 we lack.
    let out = sm.handle(msg(fx.proposal(1, Some(0), &b)));
    assert_eq!(verify_requests(&out), [b.hash()]);
    assert!(votes(&sm.handle(verified(&b, true))).is_empty());
    assert_eq!(sm.step(), Step::Propose);
    // The third round-0 prevote completes the proof (line 28).
    let out = sm.handle(msg(fx.vote(1, PREVOTE, 0, b.hash())));
    assert_eq!(votes(&out), [(PREVOTE, 1, b.hash())]);
}

// ----------------------------------------------------------------------
// Locking
// ----------------------------------------------------------------------

#[test]
fn polka_locks_and_precommits() {
    let fx = Fx::new(4);
    let (_sm, _b) = locked(&fx);
}

#[test]
fn precommit_record_carries_the_lock() {
    let fx = Fx::new(4);
    let (mut sm, b) = prevoted(&fx);
    sm.handle(msg(fx.vote(1, PREVOTE, 0, b.hash())));
    let out = sm.handle(msg(fx.vote(2, PREVOTE, 0, b.hash())));
    let records = wal(&out);
    let WalRecord::Signed { lock, .. } = records.last().unwrap() else { panic!() };
    assert_eq!(lock.locked, Some((0, b.hash())));
}

#[test]
fn polka_seen_late_updates_valid_value_only() {
    let fx = Fx::new(4);
    let mut sm = fx.started(0);
    let b = fx.block(1, 1);
    sm.handle(msg(fx.proposal(0, None, &b)));
    // We time out before the application answers and prevote nil.
    sm.handle(timeout(TimeoutKind::Propose, 0));
    sm.handle(msg(fx.vote(1, PREVOTE, 0, b.hash())));
    sm.handle(msg(fx.vote(2, PREVOTE, 0, b.hash())));
    let out = sm.handle(timeout(TimeoutKind::Prevote, 0));
    assert_eq!(votes(&out), [(PRECOMMIT, 0, NIL)]);
    sm.handle(verified(&b, true));
    // Line 36 with step = precommit: a polka for B sets validValue only.
    let out = sm.handle(msg(fx.vote(3, PREVOTE, 0, b.hash())));
    assert!(votes(&out).is_empty());
    assert_eq!(sm.lock_state().locked, None);
    assert_eq!(sm.lock_state().valid, Some((0, b.hash())));
}

#[test]
fn locked_node_prevotes_nil_for_another_block() {
    let fx = Fx::new(4);
    let (mut sm, _b) = locked(&fx);
    sm.handle(msg(fx.vote(1, PRECOMMIT, 0, NIL)));
    sm.handle(msg(fx.vote(2, PRECOMMIT, 0, NIL)));
    sm.handle(timeout(TimeoutKind::Precommit, 0));
    assert_eq!(sm.round(), 1);
    let other = fx.block(2, 2);
    // Locked on another value: nil at once, no need to wait for the app.
    let out = sm.handle(msg(fx.proposal(1, None, &other)));
    assert_eq!(votes(&out), [(PREVOTE, 1, NIL)]);
    assert!(votes(&sm.handle(verified(&other, true))).is_empty());
}

#[test]
fn locked_node_prevotes_locked_block_reproposed_with_pol() {
    let fx = Fx::new(4);
    let (mut sm, b) = locked(&fx);
    sm.handle(msg(fx.vote(1, PRECOMMIT, 0, NIL)));
    sm.handle(msg(fx.vote(2, PRECOMMIT, 0, NIL)));
    sm.handle(timeout(TimeoutKind::Precommit, 0));
    // Round 1's proposer (2) re-proposes B with its proof-of-lock from round 0.
    let out = sm.handle(msg(fx.proposal(1, Some(0), &b)));
    assert!(verify_requests(&out).is_empty(), "already known valid");
    assert_eq!(votes(&out), [(PREVOTE, 1, b.hash())]);
}

#[test]
fn newer_proof_of_lock_unlocks() {
    let fx = Fx::new(4);
    let (mut sm, b) = locked(&fx);
    let other = fx.block(2, 2);
    sm.handle(msg(fx.vote(1, PRECOMMIT, 0, NIL)));
    sm.handle(msg(fx.vote(2, PRECOMMIT, 0, NIL)));
    sm.handle(timeout(TimeoutKind::Precommit, 0));
    // Round 1: we see no proposal and prevote nil; the others prevote OTHER.
    sm.handle(timeout(TimeoutKind::Propose, 1));
    for i in 1..=3 {
        sm.handle(msg(fx.vote(i, PREVOTE, 1, other.hash())));
    }
    sm.handle(timeout(TimeoutKind::Prevote, 1));
    sm.handle(msg(fx.vote(1, PRECOMMIT, 1, NIL)));
    sm.handle(msg(fx.vote(2, PRECOMMIT, 1, NIL)));
    sm.handle(timeout(TimeoutKind::Precommit, 1));
    assert_eq!(sm.round(), 2);
    assert_eq!(sm.lock_state().locked, Some((0, b.hash())));
    // Round 2: OTHER with a proof-of-lock from round 1 > lockedRound 0.
    let out = sm.handle(msg(fx.proposal(2, Some(1), &other)));
    assert_eq!(verify_requests(&out), [other.hash()]);
    let out = sm.handle(verified(&other, true));
    assert_eq!(votes(&out), [(PREVOTE, 2, other.hash())]);
}

#[test]
fn older_proof_of_lock_does_not_unlock() {
    let fx = Fx::new(4);
    let (mut sm, b) = locked(&fx); // locked on B in round 0
    let other = fx.block(2, 2);
    // Others prevoted OTHER in round 0 too? Impossible with B's polka, so
    // lock on OTHER in round 1 instead and re-propose B from round 0.
    sm.handle(msg(fx.vote(1, PRECOMMIT, 0, NIL)));
    sm.handle(msg(fx.vote(2, PRECOMMIT, 0, NIL)));
    sm.handle(timeout(TimeoutKind::Precommit, 0));
    sm.handle(msg(fx.proposal(1, None, &other)));
    sm.handle(verified(&other, true)); // prevote nil: locked on B
    for i in 1..=3 {
        sm.handle(msg(fx.vote(i, PREVOTE, 1, other.hash())));
    }
    // Line 36: polka for OTHER in round 1 while in prevote step → relock.
    assert_eq!(sm.lock_state().locked, Some((1, other.hash())));
    sm.handle(msg(fx.vote(1, PRECOMMIT, 1, NIL)));
    sm.handle(msg(fx.vote(2, PRECOMMIT, 1, NIL)));
    sm.handle(timeout(TimeoutKind::Precommit, 1));
    // Round 2: B with its (older) proof-of-lock from round 0 → nil.
    let out = sm.handle(msg(fx.proposal(2, Some(0), &b)));
    assert_eq!(votes(&out), [(PREVOTE, 2, NIL)]);
}

#[test]
fn proposer_reproposes_valid_value_with_pol_round() {
    let fx = Fx::new(4);
    let (mut sm, b) = locked(&fx);
    assert_eq!(fx.proposer(H, 3), 0);
    // f+1 messages from round 3 make us skip there (line 55).
    sm.handle(msg(fx.vote(1, PRECOMMIT, 3, NIL)));
    let out = sm.handle(msg(fx.vote(2, PRECOMMIT, 3, NIL)));
    assert_eq!(sm.round(), 3);
    let p = &proposals(&out)[0];
    assert_eq!((p.round, p.pol_round), (3, Some(0)));
    assert_eq!(p.block, b);
    assert_eq!(votes(&out), [(PREVOTE, 3, b.hash())]);
}

// ----------------------------------------------------------------------
// Round skips
// ----------------------------------------------------------------------

#[test]
fn skips_to_round_with_f_plus_one_senders() {
    let fx = Fx::new(4);
    let mut sm = fx.started(0);
    sm.handle(msg(fx.vote(1, PREVOTE, 5, NIL)));
    assert_eq!(sm.round(), 0, "f messages are not enough");
    sm.handle(msg(fx.vote(1, PRECOMMIT, 5, NIL)));
    assert_eq!(sm.round(), 0, "same sender twice still counts once");
    let out = sm.handle(msg(fx.vote(2, PREVOTE, 5, NIL)));
    assert_eq!(sm.round(), 5);
    assert!(scheduled(&out, TimeoutKind::Propose));
}

#[test]
fn proposal_counts_towards_round_skip() {
    let fx = Fx::new(4);
    let mut sm = fx.started(0);
    let b = fx.block(fx.proposer(H, 4), 4);
    sm.handle(msg(fx.proposal(4, None, &b)));
    assert_eq!(sm.round(), 0);
    sm.handle(msg(fx.vote(3, PREVOTE, 4, NIL)));
    assert_eq!(sm.round(), 4);
}

#[test]
fn future_rounds_are_bounded_per_validator() {
    let fx = Fx::new(4);
    let mut sm = fx.started(0);
    for r in 10..30 {
        sm.handle(msg(fx.vote(1, PREVOTE, r, NIL)));
    }
    assert_eq!(sm.rounds.len(), MAX_FUTURE_ROUNDS_PER_VALIDATOR);
    // Other validators are not affected.
    sm.handle(msg(fx.vote(2, PREVOTE, 29, NIL)));
    assert!(sm.rounds.contains_key(&29));
    assert_eq!(sm.round(), 0);
}

// ----------------------------------------------------------------------
// Commit
// ----------------------------------------------------------------------

#[test]
fn commits_with_canonical_certificate_and_moves_on() {
    let fx = Fx::new(4);
    let (mut sm, b) = locked(&fx);
    sm.handle(msg(fx.vote(2, PRECOMMIT, 0, b.hash())));
    let out = sm.handle(msg(fx.vote(1, PRECOMMIT, 0, b.hash())));
    let (block, cert) = commit_of(&out).unwrap();
    assert_eq!(block, b);
    assert_eq!(sm.step(), Step::Commit);
    cert.verify(CHAIN, &fx.set).unwrap();
    let idx: Vec<u32> = cert.signatures.iter().map(|s| s.validator_index).collect();
    assert_eq!(idx, [0, 1, 2], "sorted by validator index");
    // Messages for the decided height are ignored while committing.
    assert!(sm.handle(msg(fx.vote(3, PRECOMMIT, 0, b.hash()))).is_empty());

    let mut head = b.header.clone();
    head.number = H;
    let out =
        sm.handle(Input::Committed { height: H, head: Box::new(head), validators: fx.set.clone() });
    assert!(out.iter().any(|o| matches!(o, Output::Broadcast(ConsensusMessage::Decision(_)))));
    assert_eq!((sm.height(), sm.round(), sm.step()), (H + 1, 0, Step::Propose));
    assert_eq!(sm.lock_state(), LockState { height: H + 1, locked: None, valid: None });
}

#[test]
fn commit_needs_the_block_and_its_validity() {
    let fx = Fx::new(4);
    let mut sm = fx.started(0);
    let b = fx.block(1, 1);
    for i in 1..=3 {
        sm.handle(msg(fx.vote(i, PRECOMMIT, 0, b.hash())));
    }
    assert_eq!(sm.step(), Step::Propose, "no block yet");
    let out = sm.handle(msg(fx.proposal(0, None, &b)));
    assert!(commit_of(&out).is_none(), "not verified yet");
    let out = sm.handle(verified(&b, true));
    assert_eq!(commit_of(&out).unwrap().0, b);
}

#[test]
fn commit_from_an_earlier_round() {
    let fx = Fx::new(4);
    let (mut sm, b) = locked(&fx);
    sm.handle(msg(fx.vote(1, PREVOTE, 1, NIL)));
    sm.handle(msg(fx.vote(2, PREVOTE, 1, NIL)));
    assert_eq!(sm.round(), 1);
    sm.handle(msg(fx.vote(1, PRECOMMIT, 0, b.hash())));
    let out = sm.handle(msg(fx.vote(2, PRECOMMIT, 0, b.hash())));
    let (block, cert) = commit_of(&out).unwrap();
    assert_eq!((block, cert.round), (b, 0));
}

#[test]
fn unequal_power_quorum_and_skip() {
    // Canonical validator 1 has power 5 of 8: quorum is 6, skip needs 3.
    let fx = Fx::with_powers(&[1, 5, 1, 1]);
    assert_eq!(fx.set.quorum(), 6);
    let mut sm = fx.started(0);
    sm.handle(msg(fx.vote(1, PREVOTE, 2, NIL)));
    assert_eq!(sm.round(), 2, "the heavy validator alone exceeds 1/3");
    let b = fx.block(1, 1);
    sm.handle(msg(fx.proposal(0, None, &b)));
    sm.handle(verified(&b, true));
    sm.handle(msg(fx.vote(1, PRECOMMIT, 0, b.hash())));
    assert_eq!(sm.step(), Step::Propose, "5 < 6");
    let out = sm.handle(msg(fx.vote(3, PRECOMMIT, 0, b.hash())));
    let (_, cert) = commit_of(&out).unwrap();
    cert.verify(CHAIN, &fx.set).unwrap();
}

#[test]
fn non_validator_follows_without_voting() {
    let fx = Fx::new(4);
    let outsider = Keypair::from_seed(&[200; 32]);
    let mut sm = StateMachine::new(CHAIN, timeouts(), outsider, fx.genesis.clone(), fx.set.clone());
    sm.handle(Input::Start);
    assert_eq!(sm.validator_index(), None);
    let b = fx.block(1, 1);
    sm.handle(msg(fx.proposal(0, None, &b)));
    let out = sm.handle(verified(&b, true));
    assert!(votes(&out).is_empty() && wal(&out).is_empty());
    for i in 0..3 {
        sm.handle(msg(fx.vote(i, PRECOMMIT, 0, b.hash())));
    }
    assert_eq!(sm.step(), Step::Commit);
}

// ----------------------------------------------------------------------
// Byzantine inputs
// ----------------------------------------------------------------------

#[test]
fn forged_foreign_and_wrong_chain_votes_are_ignored() {
    let fx = Fx::new(4);
    let mut sm = fx.started(0);
    let hash = B256::repeat_byte(4);
    let mut forged = fx.vote_at(1, PRECOMMIT, H, 0, hash);
    forged.validator_index = 2; // signed by 1, claims to be 2
    let outsider = Keypair::from_seed(&[99; 32]);
    let vote = Vote { kind: PRECOMMIT, chain_id: CHAIN, height: H, round: 0, block_hash: hash };
    let foreign = SignedVote::sign(vote.clone(), 9, &outsider).unwrap();
    let mut other_chain = vote;
    other_chain.chain_id = 1;
    let wrong_chain = SignedVote::sign(other_chain, 1, &fx.keys[1]).unwrap();
    for v in [forged, foreign, wrong_chain] {
        assert!(sm.handle(msg(v.into())).is_empty());
    }
    assert!(sm.rounds.get(&0).is_none_or(|rs| rs.precommits.total_power() == 0));
}

#[test]
fn equivocating_votes_are_evidence_and_counted_once() {
    let fx = Fx::new(4);
    let mut sm = fx.started(0);
    let (a, b) = (B256::repeat_byte(0xa), B256::repeat_byte(0xb));
    assert!(evidence_of(&sm.handle(msg(fx.vote(1, PREVOTE, 0, a)))).is_empty());
    let out = sm.handle(msg(fx.vote(1, PREVOTE, 0, b)));
    match &evidence_of(&out)[..] {
        [Evidence::ConflictingVotes { first, second }] => {
            assert_eq!(first.vote.block_hash, a);
            assert_eq!(second.vote.block_hash, b);
            assert_eq!(first.validator_index, 1);
        }
        other => panic!("{other:?}"),
    }
    // A third version is ignored, without new evidence.
    assert!(sm.handle(msg(fx.vote(1, PREVOTE, 0, NIL))).is_empty());
    let rs = &sm.rounds[&0];
    assert_eq!((rs.prevotes.power_for(&a), rs.prevotes.power_for(&b)), (1, 0));
    assert_eq!(sm.evidence().len(), 1);
    assert_eq!(sm.evidence()[0].height(), H);
}

#[test]
fn equivocating_proposer_is_evidence_and_second_block_can_win() {
    let fx = Fx::new(4);
    let mut sm = fx.started(0);
    let (b1, b2) = (fx.block(1, 1), fx.block(1, 2));
    sm.handle(msg(fx.proposal(0, None, &b1)));
    let out = sm.handle(msg(fx.proposal(0, None, &b2)));
    assert!(matches!(&evidence_of(&out)[..], [Evidence::ConflictingProposals { .. }]));
    assert_eq!(verify_requests(&out), [b2.hash()]);
    sm.handle(verified(&b1, true));
    sm.handle(verified(&b2, true));
    // We prevoted the first; the network agreed on the second.
    assert_eq!(sm.signed_votes[&(0, PREVOTE as u8)].vote.block_hash, b1.hash());
    for i in 1..=3 {
        sm.handle(msg(fx.vote(i, PREVOTE, 0, b2.hash())));
    }
    for i in 1..=3 {
        sm.handle(msg(fx.vote(i, PRECOMMIT, 0, b2.hash())));
    }
    assert_eq!(sm.step(), Step::Commit);
    assert_eq!(sm.decided.as_ref().unwrap().block, b2);
}

#[test]
fn duplicates_are_cheap_no_ops() {
    let fx = Fx::new(4);
    let (mut sm, b) = prevoted(&fx);
    let p = fx.proposal(0, None, &b);
    assert!(sm.handle(msg(p)).is_empty());
    let v = fx.vote(1, PREVOTE, 0, b.hash());
    sm.handle(msg(v.clone()));
    assert!(sm.handle(msg(v)).is_empty());
}

// ----------------------------------------------------------------------
// Decisions and other heights
// ----------------------------------------------------------------------

#[test]
fn decision_commits_lagging_node() {
    let fx = Fx::new(4);
    let mut sm = fx.started(0);
    let b = fx.block(1, 1);
    let d = Decision { block: b.clone(), certificate: fx.certificate(&b, 3, &[0, 2, 3]) };
    let out = sm.handle(msg(d.into()));
    let (block, cert) = commit_of(&out).unwrap();
    assert_eq!((block, cert.round), (b, 3));
}

#[test]
fn bad_decisions_are_rejected() {
    let fx = Fx::new(4);
    let mut sm = fx.started(0);
    let b = fx.block(1, 1);
    let no_quorum = Decision { block: b.clone(), certificate: fx.certificate(&b, 0, &[0, 2]) };
    let other = fx.block(2, 2);
    let wrong_block = Decision { block: other, certificate: fx.certificate(&b, 0, &[0, 1, 2]) };
    let mut header = fx.header(1, 3);
    header.parent_hash = B256::repeat_byte(1);
    let fork = fx.seal(1, header);
    let wrong_parent =
        Decision { block: fork.clone(), certificate: fx.certificate(&fork, 0, &[0, 1, 2]) };
    let mut tampered =
        Decision { block: b.clone(), certificate: fx.certificate(&b, 0, &[0, 1, 2]) };
    tampered.block.header.tx_root = B256::repeat_byte(1);
    for d in [no_quorum, wrong_block, wrong_parent, tampered] {
        assert!(commit_of(&sm.handle(msg(d.into()))).is_none());
    }
    assert_eq!(sm.step(), Step::Propose);
}

#[test]
fn lagging_peers_get_decisions_rate_limited() {
    let fx = Fx::new(4);
    let mut sm = fx.started(0);
    let b = fx.block(1, 1);
    let d = Decision { block: b.clone(), certificate: fx.certificate(&b, 0, &[0, 1, 2]) };
    sm.handle(msg(d.into()));
    sm.handle(Input::Committed {
        height: H,
        head: Box::new(b.header.clone()),
        validators: fx.set.clone(),
    });
    assert_eq!(sm.height(), 2);
    let old = fx.vote(3, PREVOTE, 0, NIL); // height 1
    let from = peer(3);
    let sent = |out: &[Output]| {
        out.iter()
            .filter(|o| matches!(o, Output::SendTo { peer, message: ConsensusMessage::Decision(_) } if *peer == from))
            .count()
    };
    assert_eq!(sent(&sm.handle(Input::Message { from, message: old.clone() })), 1);
    assert_eq!(sent(&sm.handle(Input::Message { from, message: old.clone() })), 0);
    sm.handle(Input::Timeout(Timeout { height: 2, round: 0, kind: TimeoutKind::Rebroadcast }));
    assert_eq!(sent(&sm.handle(Input::Message { from, message: old })), 1);
}

#[test]
fn uncached_decisions_are_served_from_the_block_store() {
    let fx = Fx::new(4);
    // A node at height 21 (restarted: nothing cached).
    let mut head = fx.genesis.clone();
    head.number = 20;
    let mut sm = StateMachine::new(CHAIN, timeouts(), fx.keys[0].clone(), head, fx.set.clone());
    sm.handle(Input::Start);
    let from = peer(3);
    let served = |out: &[Output]| -> Vec<u64> {
        out.iter()
            .filter_map(|o| match o {
                Output::ServeDecision { peer, height } if *peer == from => Some(*height),
                _ => None,
            })
            .collect()
    };
    let at = |height: u64| -> ConsensusMessage { fx.vote_at(3, PREVOTE, height, 0, NIL).into() };
    assert_eq!(served(&sm.handle(Input::Message { from, message: at(5) })), [5]);
    assert!(served(&sm.handle(Input::Message { from, message: at(5) })).is_empty(), "deduped");
    assert!(served(&sm.handle(Input::Message { from, message: at(0) })).is_empty(), "genesis");
    // A peer that sends its decision for 12 needs 13 next.
    let b = fx.block(1, 1);
    let mut d = Decision { block: b.clone(), certificate: fx.certificate(&b, 0, &[0, 1, 2]) };
    d.certificate.height = 12;
    assert_eq!(served(&sm.handle(Input::Message { from, message: d.clone().into() })), [13]);
    // Up to date: our own latest decision needs no answer.
    d.certificate.height = 20;
    assert!(served(&sm.handle(Input::Message { from, message: d.into() })).is_empty());
    // Rate-limited per tick, across peers.
    let mut requests = 0;
    for h in 1..20 {
        for p in [1, 2] {
            requests += sm
                .handle(Input::Message { from: peer(p), message: at(h) })
                .iter()
                .filter(|o| matches!(o, Output::ServeDecision { .. }))
                .count();
        }
    }
    assert_eq!(requests, MAX_DECISION_REPLIES_PER_TICK - 2);
    sm.handle(Input::Timeout(Timeout { height: 21, round: 0, kind: TimeoutKind::Rebroadcast }));
    assert_eq!(served(&sm.handle(Input::Message { from, message: at(7) })), [7], "budget renewed");
}

#[test]
fn next_height_messages_are_buffered_and_bounded() {
    let fx = Fx::new(4);
    let mut sm = fx.started(0);
    let from = peer(1);
    for r in 0..(MAX_FUTURE_MESSAGES_PER_PEER as u32 + 10) {
        let v = fx.vote_at(1, PREVOTE, H + 1, r, NIL);
        sm.handle(Input::Message { from, message: v.into() });
    }
    assert_eq!(sm.future.len(), MAX_FUTURE_MESSAGES_PER_PEER);
    // Further heights are dropped outright.
    sm.handle(msg(fx.vote_at(2, PREVOTE, H + 2, 0, NIL).into()));
    assert_eq!(sm.future.len(), MAX_FUTURE_MESSAGES_PER_PEER);

    // After the commit, buffered votes are verified and counted.
    let next = fx.vote_at(2, PREVOTE, H + 1, 0, NIL);
    sm.handle(Input::Message { from: peer(2), message: next.into() });
    let b = fx.block(1, 1);
    sm.handle(msg(
        Decision { block: b.clone(), certificate: fx.certificate(&b, 0, &[0, 1, 2]) }.into()
    ));
    sm.handle(Input::Committed {
        height: H,
        head: Box::new(b.header.clone()),
        validators: fx.set.clone(),
    });
    assert_eq!(sm.height(), H + 1);
    assert!(sm.future.is_empty());
    assert_eq!(sm.rounds[&0].prevotes.total_power(), 2);
}

// ----------------------------------------------------------------------
// WAL replay
// ----------------------------------------------------------------------

/// All WAL records emitted while node 0 prevotes and locks.
fn locked_with_wal(fx: &Fx) -> (Vec<WalRecord>, Block) {
    let mut records = Vec::new();
    let mut sm = fx.started(0);
    let b = fx.block(1, 1);
    let mut feed = |sm: &mut StateMachine, input| records.extend(wal(&sm.handle(input)));
    feed(&mut sm, msg(fx.proposal(0, None, &b)));
    feed(&mut sm, verified(&b, true));
    feed(&mut sm, msg(fx.vote(1, PREVOTE, 0, b.hash())));
    feed(&mut sm, msg(fx.vote(2, PREVOTE, 0, b.hash())));
    assert_eq!(sm.step(), Step::Precommit);
    (records, b)
}

#[test]
fn restart_from_wal_resends_and_never_double_signs() {
    let fx = Fx::new(4);
    let (records, b) = locked_with_wal(&fx);
    let mut sm = fx.machine(0);
    sm.restore(&records).unwrap();
    assert_eq!(sm.lock_state().locked, Some((0, b.hash())));
    let out = sm.handle(Input::Start);
    assert_eq!(sm.step(), Step::Precommit);
    assert_eq!(votes(&out), [(PREVOTE, 0, b.hash()), (PRECOMMIT, 0, b.hash())]);
    assert!(wal(&out).is_empty(), "nothing new is signed");
    // Timeouts that would make a fresh node vote nil change nothing.
    for kind in [TimeoutKind::Propose, TimeoutKind::Prevote] {
        let out = sm.handle(timeout(kind, 0));
        assert!(votes(&out).iter().all(|(_, _, h)| *h == b.hash()));
    }
    // The lock survives into the next round.
    sm.handle(msg(fx.vote(1, PRECOMMIT, 0, NIL)));
    sm.handle(msg(fx.vote(2, PRECOMMIT, 0, NIL)));
    sm.handle(timeout(TimeoutKind::Precommit, 0));
    let other = fx.block(2, 2);
    // Locked on another value: nil at once, no need to wait for the app.
    let out = sm.handle(msg(fx.proposal(1, None, &other)));
    assert_eq!(votes(&out), [(PREVOTE, 1, NIL)]);
    assert!(votes(&sm.handle(verified(&other, true))).is_empty());
}

#[test]
fn restart_without_wal_would_double_sign() {
    // Negative control for the test above: a node that forgets its WAL
    // signs a conflicting prevote for the same round.
    let fx = Fx::new(4);
    let (records, b) = locked_with_wal(&fx);
    let mut sm = fx.started(0);
    let out = sm.handle(timeout(TimeoutKind::Propose, 0));
    assert_eq!(votes(&out), [(PREVOTE, 0, NIL)]);
    let WalRecord::Signed { message: ConsensusMessage::Vote(before), .. } = &records[0] else {
        panic!()
    };
    assert_eq!(before.vote.block_hash, b.hash());
}

#[test]
fn restored_proposer_resends_the_same_proposal() {
    let fx = Fx::new(4);
    let me = fx.proposer(H, 0);
    let mut sm = fx.machine(me);
    sm.handle(Input::Start);
    let out = sm.handle(Input::ProposalBuilt {
        height: H,
        round: 0,
        block: Box::new(ProposedBlock { header: fx.header(me, 0), transactions: vec![] }),
    });
    let first = proposals(&out).remove(0);
    let records = wal(&out);
    let mut restarted = fx.machine(me);
    restarted.restore(&records).unwrap();
    let out = restarted.handle(Input::Start);
    assert_eq!(proposals(&out), [first]);
    assert!(!out.iter().any(|o| matches!(o, Output::BuildProposal { .. })));
}

#[test]
fn restore_rejects_wal_ahead_or_foreign() {
    let fx = Fx::new(4);
    let (records, _) = locked_with_wal(&fx);
    // The application lost height 1: the WAL is ahead.
    let mut behind = fx.machine(0);
    behind.height = 0;
    assert!(matches!(behind.restore(&records), Err(RestoreError::AheadOfApplication { .. })));
    // Another validator's WAL.
    assert_eq!(fx.machine(1).restore(&records), Err(RestoreError::ForeignRecord(H)));
    // Records of committed heights are ignored.
    let mut next = fx.machine(0);
    next.height = 2;
    next.restore(&records).unwrap();
    assert_eq!(next.restored_round, None);
    // Replay after start is refused.
    assert_eq!(fx.started(0).restore(&records), Err(RestoreError::AlreadyStarted));
}

#[test]
fn rebroadcast_resends_recent_votes_and_proof_of_lock() {
    let fx = Fx::new(4);
    let (mut sm, b) = locked(&fx);
    let out =
        sm.handle(Input::Timeout(Timeout { height: H, round: 0, kind: TimeoutKind::Rebroadcast }));
    assert!(scheduled(&out, TimeoutKind::Rebroadcast));
    let sent = votes(&out);
    assert!(sent.contains(&(PREVOTE, 0, b.hash())));
    assert!(sent.contains(&(PRECOMMIT, 0, b.hash())));
    // The proof-of-lock prevotes of 1 and 2 are relayed too.
    let relayed: Vec<u32> = out
        .iter()
        .filter_map(|o| match o {
            Output::Broadcast(ConsensusMessage::Vote(v)) if v.vote.kind == PREVOTE => {
                Some(v.validator_index)
            }
            _ => None,
        })
        .collect();
    assert_eq!(relayed, [0, 1, 2]);
    assert!(wal(&out).is_empty());
}

#[test]
fn garbage_inputs_never_panic_or_count() {
    let fx = Fx::new(4);
    let (mut sm, b) = prevoted(&fx);
    let good = fx.vote(1, PRECOMMIT, 0, b.hash()).encode();
    let mut seed = 3u64;
    for _ in 0..2000 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let mut bytes = good.clone();
        let i = (seed >> 33) as usize % bytes.len();
        bytes[i] ^= 1 << ((seed >> 20) % 8);
        if let Ok(m) = ConsensusMessage::decode(&bytes) {
            sm.handle(msg(m));
        }
    }
    // Nothing but the untouched vote could have been counted.
    let precommits = sm.rounds.get(&0).map_or(0, |rs| rs.precommits.total_power());
    assert!(precommits <= 1);
    assert!(
        sm.handle(Input::Timeout(Timeout { height: 99, round: 7, kind: TimeoutKind::Precommit }))
            .is_empty()
    );
    assert!(
        sm.handle(Input::BlockVerified { height: 99, block_hash: NIL, valid: true }).is_empty()
    );
    assert!(sm.handle(Input::ProposalFailed { height: H, round: 0 }).is_empty());
}
