//! Block sync: how new and lagging nodes catch up.
//!
//! Messages on [`Topic::Sync`] are one tag byte followed by RLP:
//!
//! | Tag | Message | Meaning |
//! |---|---|---|
//! | 1 | [`Status`] `[genesis_hash, head, head_hash]` | "my head is …" — sent on connect and when the head changes (at most once per tick) |
//! | 2 | [`GetBlocks`] `[from, max]` | "send blocks `from..from+max`" |
//! | 3 | `Blocks` `[[block, certificate], …]` | at most [`MAX_BLOCKS_PER_RESPONSE`] blocks and [`MAX_RESPONSE_BYTES`] |
//!
//! The requester asks the peers that are far enough ahead in turn (the one
//! asked least recently first, newly announced peers last), accepts only
//! the response it is waiting for, checks that it starts at the requested
//! height and is consecutive, checks every certificate against the
//! validator set, fully verifies and commits each block
//! ([`NodeApp::import_certified`]), and asks again until it reaches the
//! peer's head. A peer that sends garbage, an invalid block, blocks other
//! than the ones requested, an empty answer or nothing in time is ignored
//! for [`PENALTY`].
//!
//! Peers are rotated rather than picked by the highest reported head: a
//! head is only a claim, and a peer claiming `u64::MAX` must not be able to
//! keep every request to itself.

use crate::{NetworkSlot, NodeApp};
use alloy_rlp::{Encodable, RlpDecodable, RlpEncodable};
use artex_interfaces::{Application, PeerId, Storage, StorageError, Topic};
use artex_network::MAX_SYNC_PAYLOAD;
use artex_primitives::{B256, Block, Bytes, CommitCertificate, rlp_decode_exact, rlp_encode};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Most blocks in one `Blocks` response.
pub const MAX_BLOCKS_PER_RESPONSE: u64 = 64;
/// Most encoded bytes of the blocks in one response (a maximum-size block
/// with its certificate always fits).
pub const MAX_RESPONSE_BYTES: usize = MAX_SYNC_PAYLOAD.saturating_sub(64 * 1024);
/// A request not answered within this time is abandoned.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// How long a misbehaving peer is ignored by sync.
pub const PENALTY: Duration = Duration::from_secs(30);
/// How often [`SyncManager::tick`] should run.
pub const TICK_INTERVAL: Duration = Duration::from_secs(1);

/// Largest accepted `Status` or `GetBlocks` message.
const MAX_SMALL_MESSAGE: usize = 256;
/// Most `GetBlocks` requests served at the same time (one per peer).
const MAX_CONCURRENT_SERVES: usize = 8;
/// Most penalised peers remembered.
const MAX_PENALIZED: usize = 1024;

const TAG_STATUS: u8 = 1;
const TAG_GET_BLOCKS: u8 = 2;
const TAG_BLOCKS: u8 = 3;

/// "My head is …".
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct Status {
    /// Hash of block 0: peers of another network are ignored.
    pub genesis_hash: B256,
    /// Height of the sender's head.
    pub head: u64,
    /// Hash of the sender's head.
    pub head_hash: B256,
}

/// "Send me blocks `from..from + max`".
#[derive(Debug, Clone, Copy, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct GetBlocks {
    /// First height wanted.
    pub from: u64,
    /// Most blocks wanted (capped at [`MAX_BLOCKS_PER_RESPONSE`]).
    pub max: u64,
}

/// A finalised block with the certificate that finalised it.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct CertifiedBlock {
    /// The block.
    pub block: Block,
    /// Its commit certificate.
    pub certificate: CommitCertificate,
}

/// A sync message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncMessage {
    /// Head announcement.
    Status(Status),
    /// Block request.
    GetBlocks(GetBlocks),
    /// Block response.
    Blocks(Vec<CertifiedBlock>),
}

/// Reasons a sync message is rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SyncDecodeError {
    /// No tag byte.
    #[error("empty message")]
    Empty,
    /// Unknown tag byte.
    #[error("unknown message tag {0}")]
    UnknownTag(u8),
    /// Larger than the message type allows.
    #[error("message too large: {0} bytes")]
    TooLarge(usize),
    /// More blocks than [`MAX_BLOCKS_PER_RESPONSE`].
    #[error("too many blocks: {0}")]
    TooManyBlocks(usize),
    /// Malformed RLP.
    #[error("malformed message: {0}")]
    Rlp(String),
}

impl SyncMessage {
    /// Tag byte followed by the RLP body.
    pub fn encode(&self) -> Vec<u8> {
        let (tag, body) = match self {
            Self::Status(s) => (TAG_STATUS, rlp_encode(s)),
            Self::GetBlocks(g) => (TAG_GET_BLOCKS, rlp_encode(g)),
            Self::Blocks(b) => (TAG_BLOCKS, rlp_encode(b)),
        };
        let mut out = Vec::with_capacity(body.len().saturating_add(1));
        out.push(tag);
        out.extend_from_slice(&body);
        out
    }

    /// Strict decoding with per-type size limits.
    pub fn decode(bytes: &[u8]) -> Result<Self, SyncDecodeError> {
        let rlp = |e: alloy_rlp::Error| SyncDecodeError::Rlp(e.to_string());
        let (&tag, body) = bytes.split_first().ok_or(SyncDecodeError::Empty)?;
        match tag {
            TAG_STATUS | TAG_GET_BLOCKS if bytes.len() > MAX_SMALL_MESSAGE => {
                Err(SyncDecodeError::TooLarge(bytes.len()))
            }
            TAG_STATUS => rlp_decode_exact(body).map(Self::Status).map_err(rlp),
            TAG_GET_BLOCKS => rlp_decode_exact(body).map(Self::GetBlocks).map_err(rlp),
            TAG_BLOCKS => {
                if bytes.len() > MAX_SYNC_PAYLOAD {
                    return Err(SyncDecodeError::TooLarge(bytes.len()));
                }
                let blocks: Vec<CertifiedBlock> = rlp_decode_exact(body).map_err(rlp)?;
                let limit = usize::try_from(MAX_BLOCKS_PER_RESPONSE).unwrap_or(usize::MAX);
                if blocks.len() > limit {
                    return Err(SyncDecodeError::TooManyBlocks(blocks.len()));
                }
                Ok(Self::Blocks(blocks))
            }
            other => Err(SyncDecodeError::UnknownTag(other)),
        }
    }
}

/// The blocks (with certificates) answering `req`, bounded by
/// [`MAX_BLOCKS_PER_RESPONSE`] and [`MAX_RESPONSE_BYTES`]. Genesis is never
/// sent: every node already has it.
pub fn build_response(
    storage: &dyn Storage,
    req: GetBlocks,
) -> Result<Vec<CertifiedBlock>, StorageError> {
    let head = storage.head()?.number;
    let count = usize::try_from(req.max.min(MAX_BLOCKS_PER_RESPONSE)).unwrap_or(0);
    let mut out = Vec::new();
    let mut size = 0usize;
    let mut n = req.from.max(1);
    while out.len() < count && n <= head {
        let (Some(block), Some(certificate)) =
            (storage.block_by_number(n)?, storage.certificate(n)?)
        else {
            break;
        };
        let item = CertifiedBlock { block, certificate };
        let total = size.saturating_add(item.length());
        if total > MAX_RESPONSE_BYTES {
            break;
        }
        size = total;
        out.push(item);
        n = match n.checked_add(1) {
            Some(next) => next,
            None => break,
        };
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy)]
struct Request {
    peer: PeerId,
    sent: Instant,
    /// First height requested: the response must start there.
    from: u64,
}

/// What we know about a connected peer.
#[derive(Debug, Clone, Copy)]
struct PeerHead {
    /// Head height it reported (a claim, not a proof).
    head: u64,
    /// When we last asked it for blocks (initially: when it announced
    /// itself, so newcomers queue behind known peers).
    last_asked: Instant,
}

#[derive(Debug, Default)]
struct SyncState {
    /// Heads reported by connected peers.
    heads: BTreeMap<PeerId, PeerHead>,
    /// Peers ignored until the given instant.
    penalized: BTreeMap<PeerId, Instant>,
    /// The outstanding request, if any.
    in_flight: Option<Request>,
    /// A response is being imported.
    importing: bool,
    /// Head hash last announced to all peers.
    announced: Option<B256>,
}

impl SyncState {
    fn penalize(&mut self, peer: PeerId, now: Instant) {
        self.heads.remove(&peer);
        if self.in_flight.is_some_and(|r| r.peer == peer) {
            self.in_flight = None;
        }
        self.penalized.retain(|_, until| *until > now);
        if self.penalized.len() < MAX_PENALIZED {
            self.penalized.insert(peer, now.checked_add(PENALTY).unwrap_or(now));
        }
    }

    fn is_penalized(&self, peer: &PeerId, now: Instant) -> bool {
        self.penalized.get(peer).is_some_and(|until| *until > now)
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Runs the sync protocol for one node: serves blocks to peers and pulls
/// missing blocks from them.
///
/// All entry points return quickly; storage reads for serving and block
/// imports run on the tokio blocking pool.
pub struct SyncManager {
    app: Arc<NodeApp>,
    genesis_hash: B256,
    network: Arc<NetworkSlot>,
    runtime: tokio::runtime::Handle,
    state: Mutex<SyncState>,
    serving: Mutex<BTreeSet<PeerId>>,
    min_lag: AtomicU64,
}

impl core::fmt::Debug for SyncManager {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SyncManager").field("state", &*lock(&self.state)).finish_non_exhaustive()
    }
}

impl SyncManager {
    /// A sync manager for `app`; messages go out through `network` once it
    /// is set, blocking work runs on `runtime`.
    pub fn new(
        app: Arc<NodeApp>,
        genesis_hash: B256,
        network: Arc<NetworkSlot>,
        runtime: tokio::runtime::Handle,
    ) -> Arc<Self> {
        Arc::new(Self {
            app,
            genesis_hash,
            network,
            runtime,
            state: Mutex::new(SyncState::default()),
            serving: Mutex::new(BTreeSet::new()),
            min_lag: AtomicU64::new(1),
        })
    }

    /// Request blocks only from peers at least `lag` (≥ 1) heights ahead.
    /// Validators running consensus use
    /// [`crate::consensus::VALIDATOR_SYNC_LAG`], leaving small gaps to the
    /// engine's own catch-up.
    pub fn set_min_lag(&self, lag: u64) {
        self.min_lag.store(lag.max(1), Ordering::Relaxed);
    }

    /// Our current [`Status`].
    pub fn status(&self) -> Result<Status, StorageError> {
        let head = self.app.storage().head()?;
        Ok(Status { genesis_hash: self.genesis_hash, head: head.number, head_hash: head.hash() })
    }

    /// Highest head reported by any (non-penalised) peer.
    pub fn best_peer_head(&self) -> Option<u64> {
        let now = Instant::now();
        let st = lock(&self.state);
        st.heads.iter().filter(|(p, _)| !st.is_penalized(p, now)).map(|(_, h)| h.head).max()
    }

    fn send(&self, peer: PeerId, msg: &SyncMessage) -> bool {
        let Some(network) = self.network.get() else {
            return false;
        };
        match network.send(peer, Topic::Sync, Bytes::from(msg.encode())) {
            Ok(()) => true,
            Err(e) => {
                tracing::debug!(%peer, error = %e, "cannot send sync message");
                false
            }
        }
    }

    fn penalize(&self, peer: PeerId) {
        lock(&self.state).penalize(peer, Instant::now());
    }

    /// A peer connected: tell it our head.
    pub fn on_peer_connected(self: &Arc<Self>, peer: PeerId) {
        match self.status() {
            Ok(status) => {
                self.send(peer, &SyncMessage::Status(status));
            }
            Err(e) => tracing::warn!(error = %e, "cannot read head for sync status"),
        }
    }

    /// A peer disconnected: forget it and re-route an outstanding request.
    pub fn on_peer_disconnected(self: &Arc<Self>, peer: PeerId) {
        {
            let mut st = lock(&self.state);
            st.heads.remove(&peer);
            if st.in_flight.is_some_and(|r| r.peer == peer) {
                st.in_flight = None;
            }
        }
        self.maybe_request();
    }

    /// A [`Topic::Sync`] message arrived.
    pub fn on_message(self: &Arc<Self>, from: PeerId, payload: Bytes) {
        if payload.first() == Some(&TAG_BLOCKS) {
            // Large: decoded off the network task, and only if requested.
            self.on_blocks(from, payload);
            return;
        }
        match SyncMessage::decode(&payload) {
            Ok(SyncMessage::Status(status)) => self.on_status(from, status),
            Ok(SyncMessage::GetBlocks(req)) => self.serve(from, req),
            Ok(SyncMessage::Blocks(_)) => {}
            Err(e) => {
                tracing::debug!(%from, error = %e, "malformed sync message");
                self.penalize(from);
            }
        }
    }

    fn on_status(self: &Arc<Self>, from: PeerId, status: Status) {
        if status.genesis_hash != self.genesis_hash {
            tracing::debug!(%from, "peer has a different genesis; ignored by sync");
            return;
        }
        {
            let now = Instant::now();
            let mut st = lock(&self.state);
            if st.is_penalized(&from, now) {
                return;
            }
            st.heads
                .entry(from)
                .and_modify(|p| p.head = status.head)
                .or_insert(PeerHead { head: status.head, last_asked: now });
        }
        self.maybe_request();
    }

    fn serve(self: &Arc<Self>, peer: PeerId, req: GetBlocks) {
        {
            let mut serving = lock(&self.serving);
            if serving.len() >= MAX_CONCURRENT_SERVES || !serving.insert(peer) {
                tracing::trace!(%peer, "sync request dropped: busy");
                return;
            }
        }
        let this = Arc::clone(self);
        self.runtime.spawn_blocking(move || {
            match build_response(this.app.storage().as_ref(), req) {
                Ok(blocks) => {
                    this.send(peer, &SyncMessage::Blocks(blocks));
                }
                Err(e) => tracing::warn!(error = %e, "cannot read blocks for a sync request"),
            }
            lock(&this.serving).remove(&peer);
        });
    }

    fn on_blocks(self: &Arc<Self>, from: PeerId, payload: Bytes) {
        let request = {
            let mut st = lock(&self.state);
            let Some(request) = st.in_flight.filter(|r| r.peer == from) else {
                tracing::trace!(%from, "unsolicited sync blocks dropped");
                return;
            };
            st.in_flight = None;
            st.importing = true;
            request
        };
        let this = Arc::clone(self);
        self.runtime.spawn_blocking(move || {
            let result = match SyncMessage::decode(&payload) {
                Ok(SyncMessage::Blocks(blocks)) => this.import_response(request.from, &blocks),
                Ok(_) => Err("not a blocks message".to_string()),
                Err(e) => Err(e.to_string()),
            };
            lock(&this.state).importing = false;
            match result {
                Ok(0) => {}
                Ok(n) => {
                    let head = this.app.storage().head().map(|h| h.number).unwrap_or_default();
                    tracing::info!(imported = n, head, %from, "synced blocks");
                }
                Err(reason) => {
                    tracing::warn!(%from, %reason, "sync response rejected");
                    this.penalize(from);
                }
            }
            this.maybe_request();
        });
    }

    /// Import the answer to a request for blocks from height `from`: it
    /// must hold exactly the consecutive blocks `from, from + 1, …`.
    /// Anything else (in particular blocks we already have, which would
    /// import nothing) is the peer's fault.
    fn import_response(&self, from: u64, blocks: &[CertifiedBlock]) -> Result<usize, String> {
        let first = blocks.first().ok_or("empty response")?.block.header.number;
        if first != from {
            return Err(format!("response starts at block {first}, requested {from}"));
        }
        self.import(blocks)
    }

    /// Import consecutive blocks in order, skipping those at or below our
    /// head (consensus may have committed them meanwhile). Returns how many
    /// blocks were committed.
    fn import(&self, blocks: &[CertifiedBlock]) -> Result<usize, String> {
        if blocks.is_empty() {
            return Err("empty response".into());
        }
        for pair in blocks.windows(2) {
            if let [a, b] = pair
                && a.block.header.number.checked_add(1) != Some(b.block.header.number)
            {
                return Err(format!(
                    "block {} follows block {} in the response",
                    b.block.header.number, a.block.header.number
                ));
            }
        }
        let mut imported = 0usize;
        for cb in blocks {
            let head = self.app.head().map_err(|e| e.to_string())?;
            let number = cb.block.header.number;
            if number <= head.number {
                continue;
            }
            if Some(number) != head.number.checked_add(1) {
                return Err(format!("block {number} does not follow our head {}", head.number));
            }
            self.app
                .import_certified(&cb.block, &cb.certificate)
                .map_err(|e| format!("block {number}: {e}"))?;
            imported = imported.saturating_add(1);
        }
        Ok(imported)
    }

    /// Ask the next peer far enough ahead (least recently asked first) for
    /// the next blocks, unless a request or an import is already under way.
    pub fn maybe_request(&self) {
        let our = match self.app.storage().head() {
            Ok(h) => h.number,
            Err(_) => return,
        };
        let wanted = our.saturating_add(self.min_lag.load(Ordering::Relaxed));
        let now = Instant::now();
        let peer = {
            let mut st = lock(&self.state);
            if st.in_flight.is_some() || st.importing {
                return;
            }
            st.penalized.retain(|_, until| *until > now);
            let next = st
                .heads
                .iter()
                .filter(|(p, h)| h.head >= wanted && !st.penalized.contains_key(p))
                .min_by_key(|(p, h)| (h.last_asked, **p))
                .map(|(p, _)| *p);
            let Some(peer) = next else {
                return;
            };
            if let Some(h) = st.heads.get_mut(&peer) {
                h.last_asked = now;
            }
            st.in_flight = Some(Request { peer, sent: now, from: our.saturating_add(1) });
            peer
        };
        let req = GetBlocks { from: our.saturating_add(1), max: MAX_BLOCKS_PER_RESPONSE };
        tracing::debug!(%peer, from = req.from, "requesting blocks");
        if !self.send(peer, &SyncMessage::GetBlocks(req)) {
            let mut st = lock(&self.state);
            if st.in_flight.is_some_and(|r| r.peer == peer) {
                st.in_flight = None;
            }
        }
    }

    /// Periodic work: abandon a timed-out request, announce a new head to
    /// all peers, and request blocks if behind.
    pub fn tick(&self) {
        let now = Instant::now();
        {
            let mut st = lock(&self.state);
            if let Some(r) = st.in_flight
                && now.saturating_duration_since(r.sent) > REQUEST_TIMEOUT
            {
                tracing::debug!(peer = %r.peer, "sync request timed out");
                st.penalize(r.peer, now);
            }
        }
        self.announce();
        self.maybe_request();
    }

    fn announce(&self) {
        let Ok(status) = self.status() else {
            return;
        };
        {
            let mut st = lock(&self.state);
            if st.announced == Some(status.head_hash) {
                return;
            }
            st.announced = Some(status.head_hash);
        }
        if let Some(network) = self.network.get()
            && let Err(e) =
                network.broadcast(Topic::Sync, Bytes::from(SyncMessage::Status(status).encode()))
        {
            tracing::debug!(error = %e, "cannot announce head");
        }
    }
}

#[cfg(test)]
mod tests;
