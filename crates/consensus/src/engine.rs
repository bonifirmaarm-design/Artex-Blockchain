//! The Tokio driver around the [`StateMachine`].
//!
//! One task owns the state machine and the WAL. It receives decoded network
//! messages, timer events and application results over channels, feeds them
//! to [`StateMachine::handle`] and performs the outputs in order. Slow
//! application calls (`propose`, `verify`, `commit`) run on the blocking
//! thread pool and report back as inputs, so the state machine keeps
//! counting votes and firing timeouts meanwhile.

use crate::machine::{Evidence, Input, Output, StateMachine, Step, Timeout, Timeouts};
use crate::message::{ConsensusMessage, Decision, MAX_MESSAGE_BYTES, MessageError};
use crate::wal::Wal;
use artex_crypto::Keypair;
use artex_interfaces::{
    AppError, Application, BlockStore, Network, PeerId, ProposalContext, Topic,
};
use artex_primitives::{B256, Bytes, Header, ValidatorSet};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// Default capacity of the inbound message queue.
pub const DEFAULT_INBOUND_CAPACITY: usize = 4096;
/// At most this many pieces of evidence are kept for [`ConsensusHandle::evidence`].
const EVIDENCE_LOG: usize = 1024;
/// Bytes of queued payloads allowed per slot of the inbound queue (256 MiB
/// for the default capacity): votes never come close, but the queue cannot
/// hold thousands of block-sized messages.
const INBOUND_BYTES_PER_SLOT: usize = 64 * 1024;
/// A proposed block dated more than this far ahead of our clock gets a nil
/// prevote. Every later block must be later still, so accepting one would
/// skew the chain's time for good (with `u64::MAX`, halt it).
const MAX_BLOCK_TIME_DRIFT_MS: u64 = 15_000;

/// Configuration of a consensus engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsensusConfig {
    /// Chain id (bound into every vote and proposal signature).
    pub chain_id: u64,
    /// Round timeouts.
    pub timeouts: Timeouts,
    /// Directory of the write-ahead log. Must survive restarts and must not
    /// be shared between validators.
    pub wal_dir: PathBuf,
    /// Capacity of the inbound message queue; messages beyond it are dropped
    /// (they are re-sent by their authors). The queue's size in bytes is
    /// bounded in proportion (64 KiB per slot, at least two messages of the
    /// largest size).
    pub inbound_capacity: usize,
}

impl ConsensusConfig {
    /// Default timeouts and queue size.
    pub fn new(chain_id: u64, wal_dir: impl Into<PathBuf>) -> Self {
        Self {
            chain_id,
            timeouts: Timeouts::default(),
            wal_dir: wal_dir.into(),
            inbound_capacity: DEFAULT_INBOUND_CAPACITY,
        }
    }
}

/// A snapshot of the engine's progress.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsensusStatus {
    /// Height being decided.
    pub height: u64,
    /// Current round.
    pub round: u32,
    /// Current step.
    pub step: Step,
    /// Last height committed by this engine and its block hash.
    pub last_committed: Option<(u64, B256)>,
    /// Why the engine stopped, if it halted on an error.
    pub halted: Option<String>,
}

/// Why an inbound payload was not queued.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InboundError {
    /// The payload is not a valid consensus message.
    #[error(transparent)]
    Malformed(#[from] MessageError),
    /// The engine is overloaded; the message was dropped.
    #[error("consensus inbound queue is full")]
    QueueFull,
    /// The engine has stopped.
    #[error("consensus engine stopped")]
    Stopped,
}

/// Entry point for running consensus.
#[derive(Debug)]
pub struct ConsensusEngine;

impl ConsensusEngine {
    /// Start consensus on the current Tokio runtime.
    ///
    /// Reads the head and validator set from `app`, replays the WAL from
    /// `config.wal_dir` and starts voting. Failures (at startup or later, e.g.
    /// a storage error) halt the engine; see [`ConsensusStatus::halted`]. If
    /// there is no Tokio runtime, the returned handle is already halted.
    ///
    /// Without a block store the engine can only help peers that lag by at
    /// most [`DECISION_CACHE`](crate::DECISION_CACHE) heights; see
    /// [`Self::spawn_with_block_store`].
    pub fn spawn(
        config: ConsensusConfig,
        key: Keypair,
        app: Arc<dyn Application>,
        network: Arc<dyn Network>,
    ) -> ConsensusHandle {
        Self::start(config, key, app, network, None)
    }

    /// Like [`Self::spawn`], and serve older committed blocks (with their
    /// certificates) from `blocks` to peers that lag further behind, so they
    /// can catch up from any height.
    pub fn spawn_with_block_store(
        config: ConsensusConfig,
        key: Keypair,
        app: Arc<dyn Application>,
        network: Arc<dyn Network>,
        blocks: Arc<dyn BlockStore>,
    ) -> ConsensusHandle {
        Self::start(config, key, app, network, Some(blocks))
    }

    fn start(
        config: ConsensusConfig,
        key: Keypair,
        app: Arc<dyn Application>,
        network: Arc<dyn Network>,
        blocks: Option<Arc<dyn BlockStore>>,
    ) -> ConsensusHandle {
        let initial = ConsensusStatus {
            height: 0,
            round: 0,
            step: Step::NewHeight,
            last_committed: None,
            halted: None,
        };
        let (status_tx, status_rx) = watch::channel(initial);
        let evidence = Arc::new(Mutex::new(VecDeque::new()));
        let capacity = config.inbound_capacity.max(1);
        let budget = Arc::new(ByteBudget {
            used: AtomicUsize::new(0),
            limit: capacity
                .saturating_mul(INBOUND_BYTES_PER_SLOT)
                .max(MAX_MESSAGE_BYTES.saturating_mul(2)),
        });
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            status_tx.send_modify(|s| s.halted = Some("no Tokio runtime".to_string()));
            return ConsensusHandle {
                inner: Arc::new(Inner {
                    inbound: None,
                    budget,
                    events: None,
                    status: status_rx,
                    evidence,
                    task: Mutex::new(None),
                }),
            };
        };
        let (inbound_tx, inbound_rx) = mpsc::channel(capacity);
        let (events_tx, events_rx) = mpsc::unbounded_channel();
        let task = runtime.spawn(run(
            config,
            key,
            Services { app, network, blocks },
            Inbound { rx: inbound_rx, budget: budget.clone() },
            events_rx,
            events_tx.clone(),
            status_tx,
            evidence.clone(),
        ));
        ConsensusHandle {
            inner: Arc::new(Inner {
                inbound: Some(inbound_tx),
                budget,
                events: Some(events_tx),
                status: status_rx,
                evidence,
                task: Mutex::new(Some(task)),
            }),
        }
    }
}

/// Handle to a running engine. Cheap to clone.
#[derive(Debug, Clone)]
pub struct ConsensusHandle {
    inner: Arc<Inner>,
}

/// A queued inbound message and the size of its payload.
type Queued = (PeerId, ConsensusMessage, usize);

#[derive(Debug)]
struct Inner {
    inbound: Option<mpsc::Sender<Queued>>,
    budget: Arc<ByteBudget>,
    events: Option<mpsc::UnboundedSender<Event>>,
    status: watch::Receiver<ConsensusStatus>,
    evidence: Arc<Mutex<VecDeque<Evidence>>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl ConsensusHandle {
    /// Queue a [`Topic::Consensus`] payload received from `peer`.
    ///
    /// Never blocks: the payload is decoded (size limits and strict RLP) on
    /// the caller's thread and dropped if the queue is full. Signatures are
    /// checked later by the engine. The error can be used for peer scoring.
    pub fn on_message(&self, peer: PeerId, payload: &[u8]) -> Result<(), InboundError> {
        let message = ConsensusMessage::decode(payload)?;
        let tx = self.inner.inbound.as_ref().ok_or(InboundError::Stopped)?;
        let size = payload.len();
        if !self.inner.budget.take(size) {
            return Err(InboundError::QueueFull);
        }
        tx.try_send((peer, message, size)).map_err(|e| {
            self.inner.budget.give_back(size);
            match e {
                mpsc::error::TrySendError::Full(_) => InboundError::QueueFull,
                mpsc::error::TrySendError::Closed(_) => InboundError::Stopped,
            }
        })
    }

    /// Current status.
    pub fn status(&self) -> ConsensusStatus {
        self.inner.status.borrow().clone()
    }

    /// Height currently being decided.
    pub fn height(&self) -> u64 {
        self.inner.status.borrow().height
    }

    /// A receiver that is notified on every status change.
    pub fn watch_status(&self) -> watch::Receiver<ConsensusStatus> {
        self.inner.status.clone()
    }

    /// Equivocation evidence collected so far (most recent last, bounded).
    pub fn evidence(&self) -> Vec<Evidence> {
        self.inner.evidence.lock().unwrap_or_else(PoisonError::into_inner).iter().cloned().collect()
    }

    /// Stop the engine and wait for its task to finish.
    pub async fn shutdown(&self) {
        if let Some(events) = &self.inner.events {
            let _ = events.send(Event::Shutdown);
        }
        let task = self.inner.task.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(task) = task {
            let _ = task.await;
        }
    }
}

/// Bytes of payloads waiting in the inbound queue, and the most allowed.
#[derive(Debug)]
struct ByteBudget {
    used: AtomicUsize,
    limit: usize,
}

impl ByteBudget {
    /// Reserve `n` bytes; false if that would exceed the limit.
    fn take(&self, n: usize) -> bool {
        self.used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(n).filter(|total| *total <= self.limit)
            })
            .is_ok()
    }

    fn give_back(&self, n: usize) {
        let _ = self
            .used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| Some(used.saturating_sub(n)));
    }
}

/// The receiving end of the inbound queue.
struct Inbound {
    rx: mpsc::Receiver<Queued>,
    budget: Arc<ByteBudget>,
}

/// Events from helper tasks and the handle.
#[derive(Debug)]
enum Event {
    Input(Input),
    Committed { height: u64, hash: B256, result: Result<Box<(Header, ValidatorSet)>, String> },
    Halt(String),
    Shutdown,
}

#[allow(clippy::too_many_arguments)]
async fn run(
    config: ConsensusConfig,
    key: Keypair,
    services: Services,
    Inbound { rx: mut inbound, budget }: Inbound,
    mut events: mpsc::UnboundedReceiver<Event>,
    events_tx: mpsc::UnboundedSender<Event>,
    status: watch::Sender<ConsensusStatus>,
    evidence: Arc<Mutex<VecDeque<Evidence>>>,
) {
    let mut driver = match Driver::start(config, key, services, events_tx, status, evidence).await {
        Ok(d) => d,
        Err((status, reason)) => {
            tracing::error!(%reason, "consensus failed to start");
            status.send_modify(|s| s.halted = Some(reason));
            return;
        }
    };
    let mut inbound_open = true;
    loop {
        // Due timers go first: a peer that keeps the inbound queue full must
        // not delay the timeouts that move rounds and start heights.
        let event = if let Some(t) = driver.pop_due_timer() {
            // Stay cooperative even if timers keep coming due.
            tokio::task::coop::consume_budget().await;
            Event::Input(Input::Timeout(t))
        } else {
            let deadline = driver.timers.peek().map(|Reverse((at, _, _))| *at);
            tokio::select! {
                biased;
                ev = events.recv() => ev.unwrap_or(Event::Shutdown),
                msg = inbound.recv(), if inbound_open => match msg {
                    Some((from, message, size)) => {
                        budget.give_back(size);
                        Event::Input(Input::Message { from, message })
                    }
                    None => {
                        inbound_open = false;
                        continue;
                    }
                },
                () = sleep_until(deadline) => match driver.pop_due_timer() {
                    Some(t) => Event::Input(Input::Timeout(t)),
                    None => continue,
                },
            }
        };
        let result = match event {
            Event::Shutdown => break,
            Event::Halt(reason) => Err(reason),
            Event::Input(input) => driver.step(input),
            Event::Committed { height, hash, result } => driver.on_committed(height, hash, result),
        };
        if let Err(reason) = result {
            tracing::error!(%reason, "consensus halted");
            driver.status.send_modify(|s| s.halted = Some(reason));
            return;
        }
        driver.publish_status();
    }
}

async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// What the engine talks to.
struct Services {
    app: Arc<dyn Application>,
    network: Arc<dyn Network>,
    blocks: Option<Arc<dyn BlockStore>>,
}

struct Driver {
    sm: StateMachine,
    wal: Wal,
    app: Arc<dyn Application>,
    network: Arc<dyn Network>,
    blocks: Option<Arc<dyn BlockStore>>,
    events: mpsc::UnboundedSender<Event>,
    timers: BinaryHeap<Reverse<(Instant, u64, Timeout)>>,
    timer_seq: u64,
    status: watch::Sender<ConsensusStatus>,
    evidence: Arc<Mutex<VecDeque<Evidence>>>,
    last_committed: Option<(u64, B256)>,
}

type StartError = (watch::Sender<ConsensusStatus>, String);

impl Driver {
    async fn start(
        config: ConsensusConfig,
        key: Keypair,
        Services { app, network, blocks }: Services,
        events: mpsc::UnboundedSender<Event>,
        status: watch::Sender<ConsensusStatus>,
        evidence: Arc<Mutex<VecDeque<Evidence>>>,
    ) -> Result<Self, StartError> {
        let app2 = app.clone();
        let loaded = tokio::task::spawn_blocking(move || head_and_validators(app2.as_ref())).await;
        let (head, validators) = match loaded {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => return Err((status, format!("application error at startup: {e}"))),
            Err(e) => return Err((status, format!("startup task failed: {e}"))),
        };
        let (wal, records) = match Wal::open(&config.wal_dir) {
            Ok(v) => v,
            Err(e) => return Err((status, e.to_string())),
        };
        let mut sm = StateMachine::new(config.chain_id, config.timeouts, key, head, validators);
        if let Err(e) = sm.restore(&records) {
            return Err((status, e.to_string()));
        }
        let mut driver = Self {
            sm,
            wal,
            app,
            network,
            blocks,
            events,
            timers: BinaryHeap::new(),
            timer_seq: 0,
            status,
            evidence,
            last_committed: None,
        };
        if let Err(reason) = driver.step(Input::Start) {
            return Err((driver.status, reason));
        }
        driver.publish_status();
        Ok(driver)
    }

    fn step(&mut self, input: Input) -> Result<(), String> {
        for output in self.sm.handle(input) {
            self.execute(output)?;
        }
        Ok(())
    }

    fn execute(&mut self, output: Output) -> Result<(), String> {
        match output {
            // Must succeed before anything after it (in particular the
            // broadcast of the logged message) happens; otherwise halt.
            Output::PersistWal(record) => {
                self.wal.append(&record).map_err(|e| format!("cannot write WAL: {e}"))?;
            }
            Output::Broadcast(message) => {
                let payload = Bytes::from(message.encode());
                if let Err(e) = self.network.broadcast(Topic::Consensus, payload) {
                    tracing::debug!(error = %e, "consensus broadcast failed");
                }
            }
            Output::SendTo { peer, message } => {
                let payload = Bytes::from(message.encode());
                if let Err(e) = self.network.send(peer, Topic::Consensus, payload) {
                    tracing::debug!(error = %e, %peer, "consensus send failed");
                }
            }
            Output::ScheduleTimeout { timeout, after } => {
                let now = Instant::now();
                let at = now
                    .checked_add(after)
                    .or_else(|| now.checked_add(Duration::from_secs(86_400)))
                    .unwrap_or(now);
                self.timer_seq = self.timer_seq.wrapping_add(1);
                self.timers.push(Reverse((at, self.timer_seq, timeout)));
            }
            Output::BuildProposal { height, round, proposer, min_timestamp_ms } => {
                let app = self.app.clone();
                let timestamp_ms = unix_millis().max(min_timestamp_ms);
                let ctx = ProposalContext { height, timestamp_ms, proposer };
                self.blocking(Event::Input(Input::ProposalFailed { height, round }), move || {
                    match app.propose(ctx) {
                        Ok(block) => Event::Input(Input::ProposalBuilt {
                            height,
                            round,
                            block: Box::new(block),
                        }),
                        Err(AppError::Storage(e)) => {
                            Event::Halt(format!("storage failure while proposing: {e}"))
                        }
                        Err(e) => {
                            tracing::warn!(height, round, error = %e, "app.propose failed");
                            Event::Input(Input::ProposalFailed { height, round })
                        }
                    }
                });
            }
            Output::VerifyBlock { height, block } => {
                let block_hash = block.hash();
                let latest = unix_millis().saturating_add(MAX_BLOCK_TIME_DRIFT_MS);
                if block.header.timestamp_ms > latest {
                    tracing::info!(
                        height,
                        %block_hash,
                        timestamp_ms = block.header.timestamp_ms,
                        "proposed block is dated too far in the future"
                    );
                    let rejected = Input::BlockVerified { height, block_hash, valid: false };
                    let _ = self.events.send(Event::Input(rejected));
                    return Ok(());
                }
                let app = self.app.clone();
                let rejected =
                    Event::Input(Input::BlockVerified { height, block_hash, valid: false });
                self.blocking(rejected, move || match app.verify(&block) {
                    Ok(()) => Event::Input(Input::BlockVerified { height, block_hash, valid: true }),
                    Err(AppError::Storage(e)) => {
                        Event::Halt(format!("storage failure while verifying: {e}"))
                    }
                    Err(e) => {
                        tracing::info!(height, %block_hash, error = %e, "app.verify rejected block");
                        Event::Input(Input::BlockVerified { height, block_hash, valid: false })
                    }
                });
            }
            Output::Commit { block, certificate } => {
                let app = self.app.clone();
                let height = block.header.number;
                let hash = block.hash();
                let crashed = Event::Committed {
                    height,
                    hash,
                    result: Err("commit task panicked".to_string()),
                };
                self.blocking(crashed, move || {
                    let result = app
                        .commit(&block, &certificate)
                        .and_then(|()| head_and_validators(app.as_ref()))
                        .map(Box::new)
                        .map_err(|e| format!("cannot commit block {height}: {e}"));
                    Event::Committed { height, hash, result }
                });
            }
            Output::Evidence(evidence) => {
                let mut log = self.evidence.lock().unwrap_or_else(PoisonError::into_inner);
                if log.len() >= EVIDENCE_LOG {
                    log.pop_front();
                }
                log.push_back(*evidence);
            }
            Output::ServeDecision { peer, height } => {
                let Some(blocks) = self.blocks.clone() else { return Ok(()) };
                let network = self.network.clone();
                // Best effort, off the consensus thread; failures only mean
                // the peer asks again (or another peer answers).
                drop(tokio::task::spawn_blocking(move || {
                    serve_decision(blocks.as_ref(), network.as_ref(), peer, height);
                }));
            }
        }
        Ok(())
    }

    /// Run `f` on the blocking pool and send its event; send `on_panic`
    /// instead if it panics.
    fn blocking<F>(&self, on_panic: Event, f: F)
    where
        F: FnOnce() -> Event + Send + 'static,
    {
        let tx = self.events.clone();
        let job = tokio::task::spawn_blocking(f);
        tokio::spawn(async move {
            let event = job.await.unwrap_or(on_panic);
            let _ = tx.send(event);
        });
    }

    fn on_committed(
        &mut self,
        height: u64,
        hash: B256,
        result: Result<Box<(Header, ValidatorSet)>, String>,
    ) -> Result<(), String> {
        let (head, validators) = *result?;
        if head.number < height {
            // Clearing the WAL would let us sign at this height again.
            return Err(format!(
                "application did not commit block {height}: its head is at {}",
                head.number
            ));
        }
        // The height is durable in the application: we never sign at it again.
        self.wal.clear().map_err(|e| format!("cannot clear WAL: {e}"))?;
        self.last_committed = Some((height, hash));
        self.step(Input::Committed { height, head: Box::new(head), validators })
    }

    fn pop_due_timer(&mut self) -> Option<Timeout> {
        let Reverse((at, _, _)) = self.timers.peek()?;
        if *at > Instant::now() {
            return None;
        }
        self.timers.pop().map(|Reverse((_, _, t))| t)
    }

    fn publish_status(&self) {
        let next = ConsensusStatus {
            height: self.sm.height(),
            round: self.sm.round(),
            step: self.sm.step(),
            last_committed: self.last_committed,
            halted: None,
        };
        self.status.send_if_modified(|s| {
            if *s == next {
                false
            } else {
                *s = next;
                true
            }
        });
    }
}

fn head_and_validators(app: &dyn Application) -> Result<(Header, ValidatorSet), AppError> {
    let head = app.head()?;
    let validators = app.validator_set(head.number.saturating_add(1))?;
    Ok((head, validators))
}

/// Send the committed block at `height` and its certificate to `peer`.
fn serve_decision(blocks: &dyn BlockStore, network: &dyn Network, peer: PeerId, height: u64) {
    let loaded = blocks.block_by_number(height).and_then(|block| {
        let certificate = blocks.certificate(height)?;
        Ok(block.zip(certificate))
    });
    let (block, certificate) = match loaded {
        Ok(Some(found)) => found,
        Ok(None) => {
            tracing::debug!(height, %peer, "no stored block to serve");
            return;
        }
        Err(e) => {
            tracing::warn!(height, %peer, error = %e, "cannot load block to serve");
            return;
        }
    };
    if certificate.height != height || certificate.block_hash != block.hash() {
        tracing::warn!(height, "stored certificate does not match the stored block");
        return;
    }
    let payload = Bytes::from(ConsensusMessage::from(Decision { block, certificate }).encode());
    if let Err(e) = network.send(peer, Topic::Consensus, payload) {
        tracing::debug!(error = %e, %peer, "consensus send failed");
    }
}

fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
