//! The deterministic Tendermint state machine.
//!
//! This is Algorithm 1 of Buchman, Kwon and Milosevic, "The latest gossip on
//! BFT consensus" (arXiv:1807.04938), written as a pure function of its
//! inputs: [`StateMachine::handle`] takes an [`Input`] and returns the
//! [`Output`]s the driver must perform, in order. There are no clocks, no
//! randomness, no I/O and no unordered iteration, so the same inputs always
//! produce the same outputs — which is what makes the simulation tests
//! possible.
//!
//! Comments of the form `(line 22)` refer to the lines of Algorithm 1.

use crate::message::{ConsensusMessage, Decision, Proposal, SignedVote};
use crate::votes::{AddVote, VoteSet};
use crate::wal::WalRecord;
use artex_crypto::{Domain, Keypair};
use artex_interfaces::PeerId;
use artex_primitives::{
    Address, B256, Block, CommitCertificate, CommitSignature, Header, ProposedBlock, ValidatorSet,
    Vote, VoteKind,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Duration;

#[cfg(test)]
mod tests;

/// At most this many future rounds (above our current round) are tracked
/// per validator; more would let one validator fill our memory.
pub const MAX_FUTURE_ROUNDS_PER_VALIDATOR: usize = 4;
/// At most this many messages for the next height are buffered.
pub const MAX_FUTURE_MESSAGES: usize = 512;
/// At most this many buffered next-height messages per peer.
pub const MAX_FUTURE_MESSAGES_PER_PEER: usize = 64;
/// At most this many buffered next-height proposals and decisions (they
/// carry whole blocks).
pub const MAX_FUTURE_BLOCK_MESSAGES: usize = 8;
/// Number of recent decisions kept in memory to help lagging peers; older
/// ones are requested from the block store with [`Output::ServeDecision`].
pub const DECISION_CACHE: usize = 8;
/// At most this many decisions sent to lagging peers per rebroadcast tick.
pub const MAX_DECISION_REPLIES_PER_TICK: usize = 32;
/// At most this many of them go to the same peer per tick (still faster
/// than the chain grows, so a lagging peer catches up).
const MAX_DECISION_REPLIES_PER_PEER: usize = 4;
/// At most this many pieces of evidence are kept in memory.
pub const MAX_EVIDENCE: usize = 1024;
/// Our own messages from this many rounds back are re-sent on every tick.
pub const REBROADCAST_ROUNDS: u32 = 2;
/// Proposals stored per round: the first one, plus one conflicting one so
/// that a block the network did agree on can still be committed.
const MAX_PROPOSALS_PER_ROUND: usize = 2;
/// Safety net for the rule fixpoint; each rule fires at most once per
/// state change, so this is never reached in practice.
const MAX_RULE_STEPS: usize = 64;
/// Evidence key kind for proposals (votes use `VoteKind as u8`).
const PROPOSAL_KIND: u8 = 0;

/// Round timeouts. Each grows linearly with the round number, so after the
/// network stabilises the timeouts eventually exceed the message delay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// Wait for a proposal in round 0.
    pub propose: Duration,
    /// Added to `propose` per round.
    pub propose_delta: Duration,
    /// Wait after seeing 2/3+ prevotes for anything.
    pub prevote: Duration,
    /// Added to `prevote` per round.
    pub prevote_delta: Duration,
    /// Wait after seeing 2/3+ precommits for anything.
    pub precommit: Duration,
    /// Added to `precommit` per round.
    pub precommit_delta: Duration,
    /// Pause between committing a block and starting the next height.
    pub commit: Duration,
    /// Interval at which our latest messages are re-sent (lost messages
    /// would otherwise stall a round forever).
    pub rebroadcast: Duration,
}

impl Timeouts {
    /// `timeoutPropose(round)`.
    pub fn propose(&self, round: u32) -> Duration {
        self.propose.saturating_add(self.propose_delta.saturating_mul(round))
    }
    /// `timeoutPrevote(round)`.
    pub fn prevote(&self, round: u32) -> Duration {
        self.prevote.saturating_add(self.prevote_delta.saturating_mul(round))
    }
    /// `timeoutPrecommit(round)`.
    pub fn precommit(&self, round: u32) -> Duration {
        self.precommit.saturating_add(self.precommit_delta.saturating_mul(round))
    }
}

impl Default for Timeouts {
    /// CometBFT-like defaults: ~1 s blocks on a healthy network.
    fn default() -> Self {
        Self {
            propose: Duration::from_millis(3000),
            propose_delta: Duration::from_millis(500),
            prevote: Duration::from_millis(1000),
            prevote_delta: Duration::from_millis(500),
            precommit: Duration::from_millis(1000),
            precommit_delta: Duration::from_millis(500),
            commit: Duration::from_millis(1000),
            rebroadcast: Duration::from_millis(1000),
        }
    }
}

/// Where the state machine is within a height.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Step {
    /// The height is set up but round 0 has not started (waiting for
    /// [`Input::Start`] or the commit pause).
    NewHeight,
    /// Waiting for the round's proposal.
    Propose,
    /// Prevoted; waiting for prevotes.
    Prevote,
    /// Precommitted; waiting for precommits.
    Precommit,
    /// A block is decided; waiting for the application to commit it.
    Commit,
}

impl Step {
    fn is_active(self) -> bool {
        matches!(self, Self::Propose | Self::Prevote | Self::Precommit)
    }
}

/// Kinds of timers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TimeoutKind {
    /// `OnTimeoutPropose`.
    Propose,
    /// `OnTimeoutPrevote`.
    Prevote,
    /// `OnTimeoutPrecommit`.
    Precommit,
    /// End of the pause after a commit: start round 0.
    NewHeight,
    /// Periodic re-send of our latest messages.
    Rebroadcast,
}

/// A timer the driver must fire after the requested delay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timeout {
    /// Height it was scheduled at.
    pub height: u64,
    /// Round it was scheduled at.
    pub round: u32,
    /// What it is for.
    pub kind: TimeoutKind,
}

/// Locked and valid values (Tendermint's `lockedValue/lockedRound` and
/// `validValue/validRound`), identified by block hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LockState {
    /// Height these values belong to.
    pub height: u64,
    /// `(lockedRound, id(lockedValue))`, or `None` for `lockedRound = -1`.
    pub locked: Option<(u32, B256)>,
    /// `(validRound, id(validValue))`, or `None` for `validRound = -1`.
    pub valid: Option<(u32, B256)>,
}

/// Proof that a validator signed two conflicting messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Evidence {
    /// Two different votes for the same height, round and kind.
    ConflictingVotes {
        /// The vote that was counted.
        first: SignedVote,
        /// The conflicting vote, which was not counted.
        second: SignedVote,
    },
    /// Two different proposals for the same height and round.
    ///
    /// Their blocks are kept without transactions: both signatures cover
    /// only the header hash (which commits to the transactions through
    /// `tx_root`), so the proof still verifies, and a Byzantine proposer
    /// cannot make us hold two full blocks per piece of evidence.
    ConflictingProposals {
        /// The proposal received first.
        first: Box<Proposal>,
        /// The conflicting proposal.
        second: Box<Proposal>,
    },
}

/// `p` with its block's transactions dropped, for evidence (see
/// [`Evidence::ConflictingProposals`]).
fn without_transactions(p: Proposal) -> Proposal {
    Proposal { block: Block { transactions: Vec::new(), ..p.block }, ..p }
}

impl Evidence {
    /// Height of the offence.
    pub fn height(&self) -> u64 {
        match self {
            Self::ConflictingVotes { first, .. } => first.vote.height,
            Self::ConflictingProposals { first, .. } => first.height,
        }
    }
}

/// Everything that can happen to the state machine.
#[derive(Debug, Clone)]
pub enum Input {
    /// Start consensus (once, after construction and WAL replay).
    Start,
    /// A decoded message from a peer.
    Message {
        /// Who sent it (only used to answer lagging peers).
        from: PeerId,
        /// The message.
        message: ConsensusMessage,
    },
    /// A timer fired.
    Timeout(Timeout),
    /// Answer to [`Output::BuildProposal`].
    ProposalBuilt {
        /// Height it was requested for.
        height: u64,
        /// Round it was requested for.
        round: u32,
        /// The unsigned block from the application.
        block: Box<ProposedBlock>,
    },
    /// The application could not build a proposal.
    ProposalFailed {
        /// Height it was requested for.
        height: u64,
        /// Round it was requested for.
        round: u32,
    },
    /// Answer to [`Output::VerifyBlock`].
    BlockVerified {
        /// Height of the block.
        height: u64,
        /// The block's hash.
        block_hash: B256,
        /// Whether the application accepts it.
        valid: bool,
    },
    /// The application committed the block from [`Output::Commit`].
    Committed {
        /// The committed height.
        height: u64,
        /// The new head header (`app.head()`).
        head: Box<Header>,
        /// Validators for the next height (`app.validator_set(height + 1)`).
        validators: ValidatorSet,
    },
}

/// Actions the driver must perform, in the order given.
#[derive(Debug, Clone)]
pub enum Output {
    /// Append to the WAL and `fsync` **before** performing any later output.
    PersistWal(WalRecord),
    /// Send to every peer.
    Broadcast(ConsensusMessage),
    /// Send to one peer.
    SendTo {
        /// Recipient.
        peer: PeerId,
        /// The message.
        message: ConsensusMessage,
    },
    /// Feed `Input::Timeout(timeout)` back after `after`.
    ScheduleTimeout {
        /// The timer.
        timeout: Timeout,
        /// Delay.
        after: Duration,
    },
    /// Call `app.propose` (off the consensus thread) and answer with
    /// [`Input::ProposalBuilt`] or [`Input::ProposalFailed`].
    BuildProposal {
        /// Height of the block to build.
        height: u64,
        /// Round it is for.
        round: u32,
        /// Our address, for the header.
        proposer: Address,
        /// The block time must be at least this (parent time + 1 ms).
        min_timestamp_ms: u64,
    },
    /// Call `app.verify` (off the consensus thread) and answer with
    /// [`Input::BlockVerified`].
    VerifyBlock {
        /// Height of the block.
        height: u64,
        /// The block.
        block: Box<Block>,
    },
    /// Call `app.commit` and answer with [`Input::Committed`].
    Commit {
        /// The decided block.
        block: Box<Block>,
        /// Its certificate.
        certificate: CommitCertificate,
    },
    /// A validator misbehaved; log it and keep it for slashing.
    Evidence(Box<Evidence>),
    /// `peer` is behind and needs the decision for `height`, which is
    /// committed but no longer cached: load the block and its certificate
    /// from the block store, if there is one, and send them to `peer` as a
    /// [`Decision`]. Rate-limited like cached replies.
    ServeDecision {
        /// Recipient.
        peer: PeerId,
        /// Committed height it needs (at least 1).
        height: u64,
    },
}

/// Reasons a WAL cannot be replayed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RestoreError {
    /// The WAL holds messages for a height the application has not reached:
    /// the application lost committed blocks. Starting would risk signing
    /// twice at that height.
    #[error("WAL has records for height {wal} but the application is at height {app}")]
    AheadOfApplication {
        /// Highest height in the WAL.
        wal: u64,
        /// Height the application expects next.
        app: u64,
    },
    /// A record was not signed by this validator (wrong WAL directory?).
    #[error("WAL record at height {0} was not signed by this validator")]
    ForeignRecord(u64),
    /// Replay must happen before [`Input::Start`].
    #[error("WAL replay after start")]
    AlreadyStarted,
}

/// Validity of a block as far as we know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Validity {
    /// Sent to the application, no answer yet.
    Pending,
    Valid,
    Invalid,
}

#[derive(Debug, Clone)]
struct StoredProposal {
    proposal: Proposal,
    hash: B256,
}

#[derive(Debug, Clone, Default)]
struct RoundState {
    /// The first proposal is the one we act on (lines 22/28); a second,
    /// conflicting one is kept so its block can still be locked/committed
    /// if the network agreed on it.
    proposals: Vec<StoredProposal>,
    prevotes: VoteSet,
    precommits: VoteSet,
}

impl RoundState {
    fn votes(&self, kind: VoteKind) -> &VoteSet {
        match kind {
            VoteKind::Prevote => &self.prevotes,
            VoteKind::Precommit => &self.precommits,
        }
    }

    fn votes_mut(&mut self, kind: VoteKind) -> &mut VoteSet {
        match kind {
            VoteKind::Prevote => &mut self.prevotes,
            VoteKind::Precommit => &mut self.precommits,
        }
    }

    /// Validators that sent any message in this round.
    fn senders(&self, proposer: Option<u32>) -> BTreeSet<u32> {
        let mut s: BTreeSet<u32> = self.prevotes.voters().chain(self.precommits.voters()).collect();
        if !self.proposals.is_empty() {
            s.extend(proposer);
        }
        s
    }
}

/// The consensus state machine of one node.
#[derive(Debug)]
pub struct StateMachine {
    chain_id: u64,
    timeouts: Timeouts,
    key: Keypair,
    address: Address,

    // --- current height ---
    height: u64,
    parent: Header,
    parent_hash: B256,
    validators: ValidatorSet,
    validators_hash: B256,
    my_index: Option<u32>,
    round: u32,
    step: Step,
    locked: Option<(u32, B256)>,
    valid: Option<(u32, B256)>,
    rounds: BTreeMap<u32, RoundState>,
    blocks: BTreeMap<B256, Block>,
    validity: BTreeMap<B256, Validity>,
    seen: BTreeSet<B256>,
    signed_proposals: BTreeMap<u32, Proposal>,
    signed_votes: BTreeMap<(u32, u8), SignedVote>,
    wal_blocks: BTreeSet<B256>,
    own_block: Option<Block>,
    build_in_flight: bool,
    prevote_timeout_scheduled: bool,
    precommit_timeout_scheduled: bool,
    polka_seen: bool,
    restored_round: Option<u32>,
    decided: Option<Decision>,
    evidence_keys: BTreeSet<(u32, u32, u8)>,

    // --- across heights ---
    started: bool,
    future: Vec<(PeerId, ConsensusMessage)>,
    future_keys: BTreeSet<B256>,
    decisions: VecDeque<Decision>,
    replies: BTreeSet<(PeerId, u64)>,
    evidence: Vec<Evidence>,
}

impl StateMachine {
    /// A state machine for the height after `parent` (the committed head).
    ///
    /// `key` may belong to a non-validator: the node then follows consensus
    /// without proposing or voting.
    pub fn new(
        chain_id: u64,
        timeouts: Timeouts,
        key: Keypair,
        parent: Header,
        validators: ValidatorSet,
    ) -> Self {
        let address = key.address();
        Self {
            chain_id,
            timeouts,
            key,
            address,
            height: parent.number.saturating_add(1),
            parent_hash: parent.hash(),
            parent,
            validators_hash: validators.hash(),
            my_index: validators.index_of(&address),
            validators,
            round: 0,
            step: Step::NewHeight,
            locked: None,
            valid: None,
            rounds: BTreeMap::new(),
            blocks: BTreeMap::new(),
            validity: BTreeMap::new(),
            seen: BTreeSet::new(),
            signed_proposals: BTreeMap::new(),
            signed_votes: BTreeMap::new(),
            wal_blocks: BTreeSet::new(),
            own_block: None,
            build_in_flight: false,
            prevote_timeout_scheduled: false,
            precommit_timeout_scheduled: false,
            polka_seen: false,
            restored_round: None,
            decided: None,
            evidence_keys: BTreeSet::new(),
            started: false,
            future: Vec::new(),
            future_keys: BTreeSet::new(),
            decisions: VecDeque::new(),
            replies: BTreeSet::new(),
            evidence: Vec::new(),
        }
    }

    /// Current height.
    pub fn height(&self) -> u64 {
        self.height
    }

    /// Current round.
    pub fn round(&self) -> u32 {
        self.round
    }

    /// Current step.
    pub fn step(&self) -> Step {
        self.step
    }

    /// Locked and valid values.
    pub fn lock_state(&self) -> LockState {
        LockState { height: self.height, locked: self.locked, valid: self.valid }
    }

    /// Validators of the current height.
    pub fn validators(&self) -> &ValidatorSet {
        &self.validators
    }

    /// Our index in the current validator set, if we are a validator.
    pub fn validator_index(&self) -> Option<u32> {
        self.my_index
    }

    /// Misbehaviour seen so far (bounded by [`MAX_EVIDENCE`]).
    pub fn evidence(&self) -> &[Evidence] {
        &self.evidence
    }

    /// Replay our WAL. Must be called before [`Input::Start`].
    ///
    /// Records for heights below the current one are ignored (those heights
    /// are committed). Our signed messages for the current height are
    /// restored as already sent, together with the latest lock state, so we
    /// resume in the round we crashed in and re-send exactly the same
    /// messages.
    pub fn restore(&mut self, records: &[WalRecord]) -> Result<(), RestoreError> {
        if self.started {
            return Err(RestoreError::AlreadyStarted);
        }
        // A logged decision means the application committed that height; a
        // signed message means we reached it. Either beyond the application's
        // head means the application lost blocks.
        let ahead = |r: &WalRecord| match r {
            WalRecord::Decision(d) => d.certificate.height >= self.height,
            other => other.height() > self.height,
        };
        if let Some(r) = records.iter().find(|r| ahead(r)) {
            return Err(RestoreError::AheadOfApplication { wal: r.height(), app: self.height });
        }
        for record in records {
            if let WalRecord::Decision(d) = record {
                self.remember_decision((**d).clone());
            }
        }
        let height = self.height;
        for record in records.iter().filter(|r| r.height() == height) {
            match record {
                WalRecord::Block { block, .. } => {
                    let hash = block.hash();
                    self.validity.insert(hash, Validity::Valid);
                    self.wal_blocks.insert(hash);
                    self.blocks.insert(hash, (**block).clone());
                }
                WalRecord::Signed { lock, message } => {
                    self.locked = lock.locked;
                    self.valid = lock.valid;
                    self.restore_message(message)?;
                }
                WalRecord::Decision(_) => {}
            }
        }
        Ok(())
    }

    fn restore_message(&mut self, message: &ConsensusMessage) -> Result<(), RestoreError> {
        let foreign = RestoreError::ForeignRecord(self.height);
        let round = match message {
            ConsensusMessage::Proposal(p) => {
                let me = self.my_index.ok_or(foreign.clone())?;
                if self.proposer_index(p.round) != Some(me)
                    || p.verify(self.chain_id, &self.key.public_key()).is_err()
                {
                    return Err(foreign);
                }
                let hash = p.block.hash();
                self.validity.insert(hash, Validity::Valid);
                self.wal_blocks.insert(hash);
                self.blocks.insert(hash, p.block.clone());
                self.seen.insert(message.dedupe_key());
                let rs = self.rounds.entry(p.round).or_default();
                if rs.proposals.is_empty() {
                    rs.proposals.push(StoredProposal { proposal: (**p).clone(), hash });
                }
                self.signed_proposals.insert(p.round, (**p).clone());
                p.round
            }
            ConsensusMessage::Vote(v) => {
                let me = self.my_index.ok_or(foreign.clone())?;
                if v.validator_index != me
                    || v.vote.chain_id != self.chain_id
                    || v.verify(&self.key.public_key()).is_err()
                {
                    return Err(foreign);
                }
                let power = self.power_of(me);
                let round = v.vote.round;
                self.rounds.entry(round).or_default().votes_mut(v.vote.kind).add(v.clone(), power);
                self.signed_votes.insert((round, v.vote.kind as u8), v.clone());
                round
            }
            ConsensusMessage::Decision(_) => return Ok(()),
        };
        self.restored_round = Some(self.restored_round.map_or(round, |r| r.max(round)));
        Ok(())
    }

    /// Process one input and return what the driver must do, in order.
    pub fn handle(&mut self, input: Input) -> Vec<Output> {
        let mut out = Vec::new();
        match input {
            Input::Start => self.on_start(&mut out),
            Input::Message { from, message } => self.on_message(from, message, &mut out),
            Input::Timeout(t) => self.on_timeout(t, &mut out),
            Input::ProposalBuilt { height, block, .. } => {
                self.on_proposal_built(height, *block, &mut out)
            }
            Input::ProposalFailed { height, round } => {
                if height == self.height {
                    tracing::warn!(height, round, "application failed to build a proposal");
                    self.build_in_flight = false;
                }
            }
            Input::BlockVerified { height, block_hash, valid } => {
                if height == self.height
                    && self.validity.get(&block_hash) == Some(&Validity::Pending)
                {
                    if valid {
                        self.validity.insert(block_hash, Validity::Valid);
                    } else {
                        tracing::info!(height, %block_hash, "application rejected proposed block");
                        self.validity.insert(block_hash, Validity::Invalid);
                        self.blocks.remove(&block_hash);
                    }
                }
            }
            Input::Committed { height, head, validators } => {
                self.on_committed(height, *head, validators, &mut out)
            }
        }
        self.run_rules(&mut out);
        out
    }

    // ------------------------------------------------------------------
    // Inputs
    // ------------------------------------------------------------------

    fn on_start(&mut self, out: &mut Vec<Output>) {
        if self.started {
            return;
        }
        self.started = true;
        self.schedule(TimeoutKind::Rebroadcast, self.timeouts.rebroadcast, out);
        if self.step != Step::NewHeight {
            // Decided before start (a decision arrived during replay).
            return;
        }
        match self.restored_round {
            Some(round) => {
                tracing::info!(height = self.height, round, "resuming from WAL");
                self.start_round(round, out);
                self.resume_restored_step(round, out);
            }
            None => self.start_round(0, out),
        }
    }

    /// After a restart, continue from the furthest step we signed in and
    /// re-send what we signed (it is already in the WAL).
    fn resume_restored_step(&mut self, round: u32, out: &mut Vec<Output>) {
        let prevote = self.signed_votes.get(&(round, VoteKind::Prevote as u8)).cloned();
        let precommit = self.signed_votes.get(&(round, VoteKind::Precommit as u8)).cloned();
        if precommit.is_some() {
            self.step = Step::Precommit;
        } else if prevote.is_some() {
            self.step = Step::Prevote;
        }
        for v in [prevote, precommit].into_iter().flatten() {
            out.push(Output::Broadcast(v.into()));
        }
    }

    fn on_message(&mut self, from: PeerId, message: ConsensusMessage, out: &mut Vec<Output>) {
        let height = message.height();
        if height < self.height {
            // The peer is behind: send it the decision it needs next. A peer
            // that sends a decision for `height` has committed it and needs
            // `height + 1` (if that is also behind us; two up-to-date nodes
            // exchanging their latest decisions must not answer each other).
            let needed = match message {
                ConsensusMessage::Decision(_) => height.saturating_add(1),
                _ => height,
            };
            if needed < self.height {
                self.reply_with_decision(from, needed, out);
            }
            return;
        }
        if height > self.height {
            if Some(height) == self.height.checked_add(1) {
                self.buffer_future(from, message);
            }
            return;
        }
        if self.step == Step::Commit {
            return;
        }
        match message {
            ConsensusMessage::Proposal(p) => self.on_proposal(*p, out),
            ConsensusMessage::Vote(v) => self.on_vote(v, out),
            ConsensusMessage::Decision(d) => self.on_decision(*d, out),
        }
    }

    fn on_proposal(&mut self, p: Proposal, out: &mut Vec<Output>) {
        let round = p.round;
        if p.pol_round.is_some_and(|vr| vr >= round) {
            return; // malformed: the proof-of-lock must be from an earlier round
        }
        let Some(proposer_index) = self.proposer_index(round) else { return };
        if !self.accepts_round_from(proposer_index, round) {
            return;
        }
        // Such a header is never valid. Dropping it here keeps oversized
        // blocks out of storage and evidence (the extra data is covered by
        // the signatures, so it could not be stripped from evidence later).
        if p.block.header.extra_data.len() > Header::MAX_EXTRA_DATA {
            return;
        }
        let key = p.dedupe_key();
        if self.seen.contains(&key) {
            return;
        }
        // Signatures first: they only need the header hash, while checking
        // the transactions hashes the whole block (up to megabytes), which a
        // forged message must not make us do.
        let Some(proposer) = self.validators.get(proposer_index) else { return };
        if p.verify(self.chain_id, &proposer.public_key).is_err() {
            return;
        }
        if let Some(builder) =
            self.validators.index_of(&p.block.header.proposer).and_then(|i| self.validators.get(i))
            && p.block.verify_signature(&builder.public_key).is_err()
        {
            return;
        }
        // Not covered by the proposal signature, so a relay could have
        // tampered with these: drop the message without blaming the proposer.
        if !p.block.tx_root_matches() {
            return;
        }
        self.seen.insert(key);
        let hash = p.block.hash();

        let rs = self.rounds.entry(round).or_default();
        let conflict = match rs.proposals.first() {
            None => None,
            Some(first) if first.hash == hash && first.proposal.pol_round == p.pol_round => {
                return; // the same proposal with another valid signature encoding
            }
            Some(first) => Some(first.proposal.clone()),
        };
        let novel = rs.proposals.iter().all(|s| s.hash != hash);
        let stored = novel && rs.proposals.len() < MAX_PROPOSALS_PER_ROUND;
        if stored {
            rs.proposals.push(StoredProposal { proposal: p.clone(), hash });
        }
        let block = stored.then(|| p.block.clone());
        if let Some(first) = conflict {
            let evidence = Evidence::ConflictingProposals {
                first: Box::new(without_transactions(first)),
                second: Box::new(without_transactions(p)),
            };
            self.record_evidence(proposer_index, round, PROPOSAL_KIND, evidence, out);
        }
        if let Some(block) = block {
            self.note_block(block, hash, out);
        }
    }

    /// Remember a proposed block and ask the application about it.
    fn note_block(&mut self, block: Block, hash: B256, out: &mut Vec<Output>) {
        match self.validity.get(&hash) {
            Some(Validity::Invalid) => {}
            Some(_) => {
                self.blocks.entry(hash).or_insert(block);
            }
            None if self.header_is_valid(&block) => {
                self.validity.insert(hash, Validity::Pending);
                out.push(Output::VerifyBlock {
                    height: self.height,
                    block: Box::new(block.clone()),
                });
                self.blocks.insert(hash, block);
            }
            None => {
                tracing::info!(height = self.height, %hash, "proposed block fails header checks");
                self.validity.insert(hash, Validity::Invalid);
            }
        }
    }

    /// Checks of the header against our head that every honest node agrees
    /// on (the application re-executes the block on top of that).
    fn header_is_valid(&self, block: &Block) -> bool {
        let h = &block.header;
        h.chain_id == self.chain_id
            && h.number == self.height
            && h.parent_hash == self.parent_hash
            && h.validators_hash == self.validators_hash
            && h.timestamp_ms > self.parent.timestamp_ms
            && self.validators.index_of(&h.proposer).is_some()
    }

    fn on_vote(&mut self, sv: SignedVote, out: &mut Vec<Output>) {
        let vote = &sv.vote;
        if vote.chain_id != self.chain_id {
            return;
        }
        let index = sv.validator_index;
        let (round, kind) = (vote.round, vote.kind);
        let Some(validator) = self.validators.get(index) else { return };
        if !self.accepts_round_from(index, round) {
            return;
        }
        // Duplicates (retransmissions) and floods of conflicting votes are
        // dropped before paying for a signature check. The exception is a
        // prevote that a proof-of-lock we were shown needs: an equivocator
        // that signed many prevotes in the round could otherwise fill our
        // slots with junk first, hide the one vote the proof counts, and
        // keep the honest node locked on that proof from ever convincing us
        // (halting the height for good).
        let rs = self.rounds.get(&round);
        let past_cap = match rs {
            Some(rs) if !rs.votes(kind).accepts(index, &vote.block_hash) => {
                if kind != VoteKind::Prevote
                    || !rs.prevotes.accepts_past_cap(index, &vote.block_hash)
                    || !self.proof_of_lock_claimed(round, &vote.block_hash)
                {
                    return;
                }
                true
            }
            _ => false,
        };
        if sv.verify(&validator.public_key).is_err() {
            return;
        }
        let power = validator.voting_power;
        if past_cap {
            self.add_vote_past_cap(sv, power, out);
        } else {
            self.add_vote(sv, power, out);
        }
    }

    /// Whether a stored proposal re-proposes `hash` with a proof-of-lock
    /// from `pol_round`. There are at most [`MAX_PROPOSALS_PER_ROUND`]
    /// proposals per later round, which bounds the votes
    /// [`VoteSet::add_past_cap`] keeps.
    fn proof_of_lock_claimed(&self, pol_round: u32, hash: &B256) -> bool {
        self.rounds.range(pol_round.saturating_add(1)..).any(|(_, rs)| {
            rs.proposals
                .iter()
                .any(|sp| sp.hash == *hash && sp.proposal.pol_round == Some(pol_round))
        })
    }

    fn add_vote(&mut self, sv: SignedVote, power: u64, out: &mut Vec<Output>) {
        let (round, kind) = (sv.vote.round, sv.vote.kind);
        let result = self.rounds.entry(round).or_default().votes_mut(kind).add(sv.clone(), power);
        self.on_vote_added(sv, result, out);
    }

    fn add_vote_past_cap(&mut self, sv: SignedVote, power: u64, out: &mut Vec<Output>) {
        let (round, kind) = (sv.vote.round, sv.vote.kind);
        let result =
            self.rounds.entry(round).or_default().votes_mut(kind).add_past_cap(sv.clone(), power);
        self.on_vote_added(sv, result, out);
    }

    fn on_vote_added(&mut self, sv: SignedVote, result: AddVote, out: &mut Vec<Output>) {
        let (index, round, kind) = (sv.validator_index, sv.vote.round, sv.vote.kind);
        if let AddVote::Conflict(first) = result {
            let evidence = Evidence::ConflictingVotes { first: *first, second: sv };
            self.record_evidence(index, round, kind as u8, evidence, out);
        }
    }

    fn on_decision(&mut self, d: Decision, out: &mut Vec<Output>) {
        let cert = &d.certificate;
        if cert.height != self.height
            || d.block.header.number != self.height
            || cert.block_hash != d.block.hash()
        {
            return;
        }
        if d.block.header.parent_hash != self.parent_hash {
            // Not authenticated yet: anyone can send this, so no loud log.
            tracing::debug!(height = self.height, "decision does not extend our head");
            return;
        }
        // The certificate before the transactions, whose hash costs the whole
        // block; and refuted cheaply (see `verify_certificate`).
        if !self.verify_certificate(cert, out) {
            tracing::debug!(height = self.height, "invalid decision certificate");
            return;
        }
        if !d.block.tx_root_matches() {
            return;
        }
        tracing::info!(height = self.height, hash = %cert.block_hash, "committing from decision");
        self.decide(d, out);
    }

    /// [`CommitCertificate::verify`] against the current validators, made
    /// cheap to refute because decisions are not deduplicated and anyone may
    /// send them: the signers' power is checked before any signature, a
    /// signature identical to a precommit we already verified is not checked
    /// again, and each signature that does verify is kept as that
    /// validator's precommit. Real precommits replayed next to a forged
    /// signature thus cost one signature check, not one per signer.
    fn verify_certificate(&mut self, cert: &CommitCertificate, out: &mut Vec<Output>) -> bool {
        if cert.block_hash == B256::ZERO {
            return false;
        }
        let mut last: Option<u32> = None;
        let mut signed_power = 0u64;
        for s in &cert.signatures {
            if last.is_some_and(|l| s.validator_index <= l) {
                return false; // not canonical: duplicates could fake a quorum
            }
            last = Some(s.validator_index);
            let Some(validator) = self.validators.get(s.validator_index) else { return false };
            signed_power = signed_power.saturating_add(validator.voting_power);
        }
        if signed_power < self.validators.quorum() {
            return false;
        }
        let vote = cert.vote(self.chain_id);
        let payload = vote.signing_payload();
        for s in &cert.signatures {
            let index = s.validator_index;
            let precommits = self.rounds.get(&cert.round).map(|rs| &rs.precommits);
            if precommits
                .and_then(|p| p.signed(index, &cert.block_hash))
                .is_some_and(|known| known.signature == s.signature)
            {
                continue; // verified when it arrived as a vote
            }
            let Some(validator) = self.validators.get(index) else { return false };
            let power = validator.voting_power;
            if validator.public_key.verify(Domain::ConsensusVote, &payload, &s.signature).is_err() {
                return false;
            }
            // A genuine precommit, however it reached us.
            if self.accepts_round_from(index, cert.round)
                && precommits.is_none_or(|p| p.accepts(index, &cert.block_hash))
            {
                let signed = SignedVote {
                    vote: vote.clone(),
                    validator_index: index,
                    signature: s.signature.clone(),
                };
                self.add_vote(signed, power, out);
            }
        }
        true
    }

    fn on_timeout(&mut self, t: Timeout, out: &mut Vec<Output>) {
        let current = t.height == self.height && t.round == self.round;
        match t.kind {
            TimeoutKind::Rebroadcast => {
                self.schedule(TimeoutKind::Rebroadcast, self.timeouts.rebroadcast, out);
                self.replies.clear();
                self.rebroadcast(out);
            }
            TimeoutKind::NewHeight => {
                if t.height == self.height && self.step == Step::NewHeight && self.started {
                    self.start_round(0, out);
                }
            }
            // OnTimeoutPropose (line 57).
            TimeoutKind::Propose => {
                if current && self.step == Step::Propose {
                    self.cast_vote(VoteKind::Prevote, B256::ZERO, out);
                    self.step = Step::Prevote;
                }
            }
            // OnTimeoutPrevote (line 61).
            TimeoutKind::Prevote => {
                if current && self.step == Step::Prevote {
                    self.cast_vote(VoteKind::Precommit, B256::ZERO, out);
                    self.step = Step::Precommit;
                }
            }
            // OnTimeoutPrecommit (line 65).
            TimeoutKind::Precommit => {
                if current
                    && self.step.is_active()
                    && let Some(next) = self.round.checked_add(1)
                {
                    self.start_round(next, out);
                }
            }
        }
    }

    fn on_proposal_built(&mut self, height: u64, proposed: ProposedBlock, out: &mut Vec<Output>) {
        if height != self.height {
            return;
        }
        self.build_in_flight = false;
        let h = &proposed.header;
        if h.number != self.height
            || h.parent_hash != self.parent_hash
            || h.proposer != self.address
            || h.chain_id != self.chain_id
        {
            tracing::error!(height, "application built a block for the wrong parent or proposer");
            return;
        }
        let block = match proposed.seal(&self.key) {
            Ok(b) => b,
            Err(e) => {
                tracing::error!(height, error = %e, "cannot seal proposed block");
                return;
            }
        };
        let hash = block.hash();
        self.validity.insert(hash, Validity::Valid);
        self.blocks.insert(hash, block.clone());
        self.own_block = Some(block);
        if self.step == Step::Propose
            && self.is_proposer(self.round)
            && !self.signed_proposals.contains_key(&self.round)
        {
            self.propose_for_round(out);
        }
    }

    fn on_committed(
        &mut self,
        height: u64,
        head: Header,
        validators: ValidatorSet,
        out: &mut Vec<Output>,
    ) {
        if height != self.height || self.step != Step::Commit {
            return;
        }
        if head.number < height {
            // The application did not persist the block. Entering the height
            // after `head` would start this height again with a clean slate
            // and sign conflicting votes; wait instead (the driver halts).
            tracing::error!(height, head = head.number, "application did not commit the block");
            return;
        }
        let Some(decision) = self.decided.take() else { return };
        if head.hash() != decision.block.hash() {
            tracing::error!(height, "application head differs from the committed block");
        }
        // Keep the decision across restarts so lagging peers can still get it
        // (the driver cleared the WAL when the application committed).
        out.push(Output::PersistWal(WalRecord::Decision(Box::new(decision.clone()))));
        out.push(Output::Broadcast(decision.clone().into()));
        self.remember_decision(decision);
        self.enter_height(head, validators, out);
    }

    // ------------------------------------------------------------------
    // Rules
    // ------------------------------------------------------------------

    /// Fire `upon` rules until none applies.
    fn run_rules(&mut self, out: &mut Vec<Output>) {
        for _ in 0..MAX_RULE_STEPS {
            if !self.started || !self.step.is_active() || !self.apply_one_rule(out) {
                return;
            }
        }
    }

    fn apply_one_rule(&mut self, out: &mut Vec<Output>) -> bool {
        if self.try_decide(out) || self.try_skip_round(out) {
            return true;
        }
        if self.step == Step::Propose && self.try_prevote_on_proposal(out) {
            return true;
        }
        let q = self.validators.quorum();
        let round = self.round;
        let (prevotes_any, prevotes_nil, precommits_any) = self
            .rounds
            .get(&round)
            .map(|rs| {
                (
                    rs.prevotes.total_power(),
                    rs.prevotes.power_for(&B256::ZERO),
                    rs.precommits.total_power(),
                )
            })
            .unwrap_or_default();

        // Line 34: 2f+1 prevotes for anything, first time.
        if self.step == Step::Prevote && !self.prevote_timeout_scheduled && prevotes_any >= q {
            self.prevote_timeout_scheduled = true;
            self.schedule(TimeoutKind::Prevote, self.timeouts.prevote(round), out);
            return true;
        }
        // Line 36: proposal + 2f+1 prevotes for it, valid, step >= prevote, first time.
        if self.step >= Step::Prevote
            && !self.polka_seen
            && let Some(hash) = self.polka_block(round)
        {
            self.polka_seen = true;
            // Update before signing so the WAL record carries the new state.
            self.valid = Some((round, hash));
            if self.step == Step::Prevote {
                self.locked = Some((round, hash));
                self.cast_vote(VoteKind::Precommit, hash, out);
                self.step = Step::Precommit;
            }
            return true;
        }
        // Line 44: 2f+1 nil prevotes.
        if self.step == Step::Prevote && prevotes_nil >= q {
            self.cast_vote(VoteKind::Precommit, B256::ZERO, out);
            self.step = Step::Precommit;
            return true;
        }
        // Line 47: 2f+1 precommits for anything, first time.
        if !self.precommit_timeout_scheduled && precommits_any >= q {
            self.precommit_timeout_scheduled = true;
            self.schedule(TimeoutKind::Precommit, self.timeouts.precommit(round), out);
            return true;
        }
        false
    }

    /// Lines 22 and 28: prevote on the round's proposal.
    fn try_prevote_on_proposal(&mut self, out: &mut Vec<Output>) -> bool {
        let round = self.round;
        let Some(sp) = self.rounds.get(&round).and_then(|rs| rs.proposals.first()) else {
            return false;
        };
        let (hash, pol_round, builder) =
            (sp.hash, sp.proposal.pol_round, sp.proposal.block.header.proposer);
        let validity = self.validity.get(&hash).copied().unwrap_or(Validity::Invalid);
        let acceptable = match pol_round {
            // Line 22: fresh proposal.
            None => {
                let built_by_proposer = self.proposer_address(round) == Some(builder);
                let lock_ok = self.locked.is_none_or(|(_, locked)| locked == hash);
                if built_by_proposer && lock_ok && validity == Validity::Pending {
                    return false; // wait for the application's verdict
                }
                built_by_proposer && lock_ok && validity == Validity::Valid
            }
            // Line 28: re-proposal of a value with a proof-of-lock from `vr`.
            Some(vr) => {
                // A proof-of-lock is a set of 2f+1 distinct signers; an
                // equivocator's conflicting prevote still proves what it signed.
                let polka = self.rounds.get(&vr).map_or(0, |rs| rs.prevotes.proof_power_for(&hash));
                if vr >= round || polka < self.validators.quorum() {
                    return false; // wait for the proof-of-lock (or the timeout)
                }
                let lock_ok = self.locked.is_none_or(|(lr, locked)| lr <= vr || locked == hash);
                if lock_ok && validity == Validity::Pending {
                    return false;
                }
                lock_ok && validity == Validity::Valid
            }
        };
        let target = if acceptable { hash } else { B256::ZERO };
        self.cast_vote(VoteKind::Prevote, target, out);
        self.step = Step::Prevote;
        true
    }

    /// A valid proposed block of `round` with 2f+1 prevotes.
    fn polka_block(&self, round: u32) -> Option<B256> {
        let rs = self.rounds.get(&round)?;
        let q = self.validators.quorum();
        rs.proposals.iter().map(|sp| sp.hash).find(|h| {
            rs.prevotes.power_for(h) >= q && self.validity.get(h) == Some(&Validity::Valid)
        })
    }

    /// Line 49: 2f+1 precommits for a block we have and consider valid, in
    /// any round.
    fn try_decide(&mut self, out: &mut Vec<Output>) -> bool {
        let q = self.validators.quorum();
        let found = self
            .rounds
            .iter()
            .find_map(|(r, rs)| rs.precommits.block_with_power(q).map(|h| (*r, h)));
        let Some((round, hash)) = found else { return false };
        if self.validity.get(&hash) != Some(&Validity::Valid) {
            return false;
        }
        let Some(block) = self.blocks.get(&hash).cloned() else { return false };
        let signatures = self
            .rounds
            .get(&round)
            .map(|rs| {
                rs.precommits
                    .votes_for(&hash)
                    .map(|v| CommitSignature {
                        validator_index: v.validator_index,
                        signature: v.signature.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        let certificate =
            CommitCertificate { height: self.height, round, block_hash: hash, signatures };
        tracing::info!(height = self.height, round, %hash, "block decided");
        self.decide(Decision { block, certificate }, out);
        true
    }

    /// Line 55: f+1 voting power sent messages for a higher round.
    fn try_skip_round(&mut self, out: &mut Vec<Output>) -> bool {
        let threshold = self.validators.total_power().saturating_div(3).saturating_add(1);
        let target = self
            .rounds
            .iter()
            .rev()
            .take_while(|(r, _)| **r > self.round)
            .find(|(r, rs)| {
                let senders = rs.senders(self.proposer_index(**r));
                senders.into_iter().map(|i| self.power_of(i)).fold(0u64, u64::saturating_add)
                    >= threshold
            })
            .map(|(r, _)| *r);
        match target {
            Some(round) => {
                tracing::debug!(height = self.height, from = self.round, to = round, "round skip");
                self.start_round(round, out);
                true
            }
            None => false,
        }
    }

    // ------------------------------------------------------------------
    // Actions
    // ------------------------------------------------------------------

    /// `StartRound(round)` (line 10).
    fn start_round(&mut self, round: u32, out: &mut Vec<Output>) {
        self.round = round;
        self.step = Step::Propose;
        self.prevote_timeout_scheduled = false;
        self.precommit_timeout_scheduled = false;
        self.polka_seen = false;
        // Deviation: the proposer also arms the propose timeout, so a slow or
        // failing `app.propose` cannot stall it in this step forever.
        self.schedule(TimeoutKind::Propose, self.timeouts.propose(round), out);
        if self.is_proposer(round) {
            self.propose_for_round(out);
        }
    }

    /// Propose `validValue` if we have one, else our own block, else ask the
    /// application to build one.
    fn propose_for_round(&mut self, out: &mut Vec<Output>) {
        let round = self.round;
        if let Some(p) = self.signed_proposals.get(&round) {
            out.push(Output::Broadcast(p.clone().into())); // restored from the WAL
            return;
        }
        if let Some((vr, hash)) = self.valid
            && let Some(block) = self.blocks.get(&hash).cloned()
        {
            self.sign_proposal(block, Some(vr), out);
            return;
        }
        if let Some(block) = self.own_block.clone() {
            self.sign_proposal(block, None, out);
            return;
        }
        if !self.build_in_flight {
            self.build_in_flight = true;
            out.push(Output::BuildProposal {
                height: self.height,
                round,
                proposer: self.address,
                min_timestamp_ms: self.parent.timestamp_ms.saturating_add(1),
            });
        }
    }

    fn sign_proposal(&mut self, block: Block, pol_round: Option<u32>, out: &mut Vec<Output>) {
        let round = self.round;
        if self.my_index.is_none() || self.signed_proposals.contains_key(&round) {
            return;
        }
        let proposal =
            match Proposal::sign(self.chain_id, self.height, round, pol_round, block, &self.key) {
                Ok(p) => p,
                Err(e) => {
                    tracing::error!(error = %e, "cannot sign proposal");
                    return;
                }
            };
        let hash = proposal.block.hash();
        self.validity.insert(hash, Validity::Valid);
        self.blocks.insert(hash, proposal.block.clone());
        // The proposal carries the block, so it needs no separate record.
        self.wal_blocks.insert(hash);
        let message: ConsensusMessage = proposal.clone().into();
        self.persist_signed(message.clone(), out);
        out.push(Output::Broadcast(message.clone()));
        self.seen.insert(message.dedupe_key());
        self.signed_proposals.insert(round, proposal.clone());
        let rs = self.rounds.entry(round).or_default();
        if rs.proposals.is_empty() {
            rs.proposals.push(StoredProposal { proposal, hash });
        }
    }

    /// Sign, log, broadcast and count our own vote — unless we already
    /// signed a vote for this round and kind, in which case the earlier one
    /// is re-sent if it is the same and nothing is sent if it differs.
    fn cast_vote(&mut self, kind: VoteKind, block_hash: B256, out: &mut Vec<Output>) {
        let Some(index) = self.my_index else { return };
        let round = self.round;
        if let Some(existing) = self.signed_votes.get(&(round, kind as u8)) {
            if existing.vote.block_hash == block_hash {
                out.push(Output::Broadcast(existing.clone().into()));
            } else {
                tracing::warn!(
                    height = self.height,
                    round,
                    ?kind,
                    "refusing to sign a second, different vote"
                );
            }
            return;
        }
        let vote = Vote { kind, chain_id: self.chain_id, height: self.height, round, block_hash };
        let signed = match SignedVote::sign(vote, index, &self.key) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!(error = %e, "cannot sign vote");
                return;
            }
        };
        let message: ConsensusMessage = signed.clone().into();
        self.persist_signed(message.clone(), out);
        out.push(Output::Broadcast(message));
        self.signed_votes.insert((round, kind as u8), signed.clone());
        let power = self.power_of(index);
        self.add_vote(signed, power, out);
    }

    /// WAL records that must precede the broadcast of `message`: any locked
    /// or valid block not yet logged, then the message with the lock state.
    fn persist_signed(&mut self, message: ConsensusMessage, out: &mut Vec<Output>) {
        for (_, hash) in [self.locked, self.valid].into_iter().flatten() {
            if !self.wal_blocks.contains(&hash)
                && let Some(block) = self.blocks.get(&hash)
            {
                out.push(Output::PersistWal(WalRecord::Block {
                    height: self.height,
                    block: Box::new(block.clone()),
                }));
                self.wal_blocks.insert(hash);
            }
        }
        out.push(Output::PersistWal(WalRecord::Signed { lock: self.lock_state(), message }));
    }

    fn decide(&mut self, decision: Decision, out: &mut Vec<Output>) {
        self.step = Step::Commit;
        out.push(Output::Commit {
            block: Box::new(decision.block.clone()),
            certificate: decision.certificate.clone(),
        });
        self.decided = Some(decision);
    }

    /// Move to the height after `parent` with a clean per-height state.
    fn enter_height(&mut self, parent: Header, validators: ValidatorSet, out: &mut Vec<Output>) {
        self.height = parent.number.saturating_add(1);
        self.parent_hash = parent.hash();
        self.parent = parent;
        self.validators_hash = validators.hash();
        self.my_index = validators.index_of(&self.address);
        self.validators = validators;
        self.round = 0;
        self.step = Step::NewHeight;
        self.locked = None;
        self.valid = None;
        self.rounds.clear();
        self.blocks.clear();
        self.validity.clear();
        self.seen.clear();
        self.signed_proposals.clear();
        self.signed_votes.clear();
        self.wal_blocks.clear();
        self.own_block = None;
        self.build_in_flight = false;
        self.prevote_timeout_scheduled = false;
        self.precommit_timeout_scheduled = false;
        self.polka_seen = false;
        self.restored_round = None;
        self.decided = None;
        self.evidence_keys.clear();

        let buffered = std::mem::take(&mut self.future);
        self.future_keys.clear();
        for (from, message) in buffered {
            self.on_message(from, message, out);
        }
        if self.step != Step::NewHeight {
            return; // a buffered decision already finished this height
        }
        if self.timeouts.commit.is_zero() {
            self.start_round(0, out);
        } else {
            self.schedule(TimeoutKind::NewHeight, self.timeouts.commit, out);
        }
    }

    /// Re-send our recent messages, plus the prevotes proving our valid
    /// value so peers can accept its re-proposal (line 28).
    fn rebroadcast(&self, out: &mut Vec<Output>) {
        if !self.step.is_active() {
            return;
        }
        let from = self.round.saturating_sub(REBROADCAST_ROUNDS);
        for round in from..=self.round {
            if let Some(p) = self.signed_proposals.get(&round) {
                out.push(Output::Broadcast(p.clone().into()));
            }
            for kind in [VoteKind::Prevote, VoteKind::Precommit] {
                if let Some(v) = self.signed_votes.get(&(round, kind as u8)) {
                    out.push(Output::Broadcast(v.clone().into()));
                }
            }
        }
        if let Some((vr, hash)) = self.valid
            && let Some(rs) = self.rounds.get(&vr)
        {
            for v in rs.prevotes.proof_votes_for(&hash) {
                if Some(v.validator_index) != self.my_index || vr < from {
                    out.push(Output::Broadcast(v.clone().into()));
                }
            }
        }
    }

    fn remember_decision(&mut self, decision: Decision) {
        self.decisions.retain(|d| d.certificate.height != decision.certificate.height);
        self.decisions.push_back(decision);
        while self.decisions.len() > DECISION_CACHE {
            self.decisions.pop_front();
        }
    }

    /// Help a lagging peer with the decision for `height` (< `self.height`):
    /// from the cache if it is recent, otherwise ask the driver to load it.
    fn reply_with_decision(&mut self, from: PeerId, height: u64, out: &mut Vec<Output>) {
        // Height 0 is genesis: there is no decision to send.
        if height == 0 || self.replies.len() >= MAX_DECISION_REPLIES_PER_TICK {
            return;
        }
        // Requests are unauthenticated and a reply can be a whole block: one
        // peer must not use up everybody's budget.
        let per_peer = self.replies.range((from, 0)..=(from, u64::MAX)).count();
        if per_peer >= MAX_DECISION_REPLIES_PER_PEER {
            return;
        }
        if !self.replies.insert((from, height)) {
            return;
        }
        match self.decisions.iter().find(|d| d.certificate.height == height) {
            Some(decision) => {
                out.push(Output::SendTo { peer: from, message: decision.clone().into() });
            }
            None => out.push(Output::ServeDecision { peer: from, height }),
        }
    }

    fn buffer_future(&mut self, from: PeerId, message: ConsensusMessage) {
        if self.future.len() >= MAX_FUTURE_MESSAGES {
            return;
        }
        let carries_block = |m: &ConsensusMessage| !matches!(m, ConsensusMessage::Vote(_));
        if carries_block(&message)
            && self.future.iter().filter(|(_, m)| carries_block(m)).count()
                >= MAX_FUTURE_BLOCK_MESSAGES
        {
            return;
        }
        if self.future.iter().filter(|(p, _)| *p == from).count() >= MAX_FUTURE_MESSAGES_PER_PEER {
            return;
        }
        if self.future_keys.insert(message.dedupe_key()) {
            self.future.push((from, message));
        }
    }

    fn record_evidence(
        &mut self,
        validator: u32,
        round: u32,
        kind: u8,
        evidence: Evidence,
        out: &mut Vec<Output>,
    ) {
        if !self.evidence_keys.insert((validator, round, kind)) {
            return;
        }
        tracing::warn!(height = self.height, round, validator, kind, "validator equivocated");
        if self.evidence.len() < MAX_EVIDENCE {
            self.evidence.push(evidence.clone());
        }
        out.push(Output::Evidence(Box::new(evidence)));
    }

    fn schedule(&self, kind: TimeoutKind, after: Duration, out: &mut Vec<Output>) {
        out.push(Output::ScheduleTimeout {
            timeout: Timeout { height: self.height, round: self.round, kind },
            after,
        });
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    fn proposer_address(&self, round: u32) -> Option<Address> {
        (!self.validators.is_empty())
            .then(|| self.validators.proposer(self.height, round).address())
    }

    fn proposer_index(&self, round: u32) -> Option<u32> {
        self.proposer_address(round).and_then(|a| self.validators.index_of(&a))
    }

    fn is_proposer(&self, round: u32) -> bool {
        self.my_index.is_some() && self.proposer_index(round) == self.my_index
    }

    fn power_of(&self, index: u32) -> u64 {
        self.validators.get(index).map_or(0, |v| v.voting_power)
    }

    /// Bound the number of future rounds each validator can occupy.
    fn accepts_round_from(&self, index: u32, round: u32) -> bool {
        if round <= self.round {
            return true;
        }
        let mut occupied = 0usize;
        for (r, rs) in self.rounds.range(self.round.saturating_add(1)..) {
            let from_index = rs.prevotes.get(index).is_some()
                || rs.precommits.get(index).is_some()
                || (!rs.proposals.is_empty() && self.proposer_index(*r) == Some(index));
            if from_index {
                if *r == round {
                    return true;
                }
                occupied = occupied.saturating_add(1);
            }
        }
        occupied < MAX_FUTURE_ROUNDS_PER_VALIDATOR
    }
}
