//! The network service: listener, dialers and per-connection tasks.

use crate::cipher::{CipherState, Session};
use crate::config::NetworkConfig;
use crate::handshake::{
    Established, HandshakeError, LocalIdentity, initiator_start, responder_start,
};
use crate::limiter::RateLimiter;
use crate::queue::{OutboundQueue, PushError};
use crate::wire::{
    Frame, WireError, check_frame_len, max_payload_size, open_frame, parse_frame, read_body,
    read_len, seal_keepalive, seal_message,
};
use artex_crypto::Keypair;
use artex_interfaces::{Network, NetworkError, NetworkHandler, PeerId, Topic};
use artex_primitives::Bytes;
use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, sleep_until, timeout, timeout_at};

/// How long [`NetworkService::shutdown`] waits for a task before aborting it.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
/// Pause after a failed `accept` (e.g. out of file descriptors).
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(100);

/// Errors from [`NetworkService::start`].
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// The configuration is unusable.
    #[error("invalid network config: {0}")]
    InvalidConfig(&'static str),
    /// The listen address could not be bound.
    #[error("cannot listen on {addr}: {source}")]
    Bind {
        /// The configured listen address.
        addr: SocketAddr,
        /// The operating system error.
        source: io::Error,
    },
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // All guarded state is updated with plain field writes, so it stays
    // consistent even if a holder panicked; never propagate poisoning.
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A one-shot, level-triggered stop signal.
#[derive(Clone)]
struct Signal(Arc<watch::Sender<bool>>);

impl Signal {
    fn new() -> Self {
        Self(Arc::new(watch::Sender::new(false)))
    }

    fn trigger(&self) {
        self.0.send_replace(true);
    }

    fn is_triggered(&self) -> bool {
        *self.0.borrow()
    }

    /// Resolves once triggered (immediately if it already was).
    async fn wait(&self) {
        let mut rx = self.0.subscribe();
        // Only fails if the sender is gone, which cannot happen while `self`
        // holds it.
        let _ = rx.wait_for(|stopped| *stopped).await;
    }
}

/// One live connection to a peer.
struct Conn {
    id: u64,
    /// Who dialed: used to break ties between simultaneous connections.
    initiator: PeerId,
    queue: OutboundQueue,
    closed: Signal,
}

impl Conn {
    fn close(&self) {
        self.queue.close();
        self.closed.trigger();
    }
}

/// Closes and unregisters a connection when its task ends, however it ends.
struct ConnGuard<'a> {
    shared: &'a Shared,
    peer: PeerId,
    conn: Arc<Conn>,
}

impl Drop for ConnGuard<'_> {
    fn drop(&mut self) {
        self.conn.close();
        // Never call into the handler while unwinding from a panic.
        self.shared.unregister(self.peer, self.conn.id, !std::thread::panicking());
    }
}

/// What happened to a message handed to a peer's queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Enqueued {
    Queued,
    /// Best-effort topic and the queue is full: the message was dropped.
    Dropped,
    /// The peer was (or is now, being too slow) disconnected.
    Disconnected,
}

/// Outcome of one dial attempt.
enum Dial {
    /// A session ran (and has ended).
    Connected(PeerId),
    /// The peer at this address is known, but no session was established
    /// (e.g. it is already connected through another connection).
    Rejected(PeerId),
    /// The address is our own listener.
    OurselvesStop,
    /// Connection or handshake failure.
    Failed,
}

struct Shared {
    config: NetworkConfig,
    local: LocalIdentity,
    handler: Arc<dyn NetworkHandler>,
    peers: Mutex<BTreeMap<PeerId, Arc<Conn>>>,
    /// Serialises "change `peers` + notify the handler" so that connect and
    /// disconnect notifications for a peer are delivered in order.
    events: Mutex<()>,
    /// Incremented on every disconnect; wakes idle dialers.
    disconnects: watch::Sender<u64>,
    shutdown: Signal,
    next_conn_id: AtomicU64,
    handshake_slots: Arc<Semaphore>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl Shared {
    fn new(config: NetworkConfig, local: LocalIdentity, handler: Arc<dyn NetworkHandler>) -> Self {
        Self {
            local,
            handler,
            peers: Mutex::new(BTreeMap::new()),
            events: Mutex::new(()),
            disconnects: watch::Sender::new(0),
            shutdown: Signal::new(),
            next_conn_id: AtomicU64::new(0),
            handshake_slots: Arc::new(Semaphore::new(config.max_pending_handshakes)),
            tasks: Mutex::new(Vec::new()),
            config,
        }
    }

    fn spawn(&self, fut: impl Future<Output = ()> + Send + 'static) {
        let handle = tokio::spawn(fut);
        let mut tasks = lock(&self.tasks);
        tasks.retain(|t| !t.is_finished());
        tasks.push(handle);
    }

    fn is_connected(&self, peer: &PeerId) -> bool {
        lock(&self.peers).contains_key(peer)
    }

    fn peer_count(&self) -> usize {
        lock(&self.peers).len()
    }

    /// May a connection to `peer`, dialed by `initiator`, be added?
    ///
    /// Returns the connection it would replace, if any. Two connections to
    /// the same peer can appear when both sides dial each other at once;
    /// both sides then keep the one dialed by the smaller `PeerId`, so they
    /// agree without talking. A second connection in the same direction is a
    /// duplicate and is refused.
    fn admission(
        &self,
        peers: &BTreeMap<PeerId, Arc<Conn>>,
        peer: &PeerId,
        initiator: &PeerId,
    ) -> Result<Option<Arc<Conn>>, &'static str> {
        if self.shutdown.is_triggered() {
            return Err("shutting down");
        }
        match peers.get(peer) {
            Some(existing) => {
                let preferred = (*peer).min(self.local.peer_id());
                if existing.initiator != *initiator && *initiator == preferred {
                    Ok(Some(existing.clone()))
                } else {
                    Err("duplicate connection")
                }
            }
            None if peers.len() >= self.config.max_peers => Err("too many peers"),
            None => Ok(None),
        }
    }

    /// Non-binding admission check, used mid-handshake to abort early.
    fn precheck(&self, peer: &PeerId, initiator: &PeerId) -> Result<(), HandshakeError> {
        let peers = lock(&self.peers);
        self.admission(&peers, peer, initiator).map(|_| ()).map_err(HandshakeError::Rejected)
    }

    /// Add an authenticated connection and announce new peers.
    fn register(&self, peer: PeerId, initiator: PeerId) -> Result<Arc<Conn>, HandshakeError> {
        let _events = lock(&self.events);
        let mut peers = lock(&self.peers);
        let replaced =
            self.admission(&peers, &peer, &initiator).map_err(HandshakeError::Rejected)?;
        let conn = Arc::new(Conn {
            id: self.next_conn_id.fetch_add(1, Ordering::Relaxed),
            initiator,
            queue: OutboundQueue::new(
                self.config.max_queue_bytes_per_peer,
                self.config.max_queue_messages_per_peer,
            ),
            closed: Signal::new(),
        });
        peers.insert(peer, conn.clone());
        drop(peers);
        match replaced {
            // The peer stays connected from the handler's point of view.
            Some(old) => old.close(),
            None => self.handler.on_peer_connected(peer),
        }
        Ok(conn)
    }

    /// Remove a connection (if it is still the current one for `peer`) and
    /// announce the disconnect (unless `notify` is false).
    fn unregister(&self, peer: PeerId, conn_id: u64, notify: bool) {
        let _events = lock(&self.events);
        let removed = {
            let mut peers = lock(&self.peers);
            if peers.get(&peer).is_some_and(|c| c.id == conn_id) {
                peers.remove(&peer);
                true
            } else {
                false
            }
        };
        if removed {
            if notify {
                self.handler.on_peer_disconnected(peer);
            }
            self.disconnects.send_modify(|n| *n = n.wrapping_add(1));
        }
    }

    /// Hand a message to a peer's writer, applying the slow-peer policy.
    fn enqueue(&self, conn: &Conn, topic: Topic, payload: Bytes) -> Enqueued {
        match conn.queue.push(topic, payload) {
            Ok(()) => Enqueued::Queued,
            Err(PushError::Full) if topic == Topic::Transactions => Enqueued::Dropped,
            Err(PushError::Full) => {
                conn.close();
                Enqueued::Disconnected
            }
            Err(PushError::Closed) => Enqueued::Disconnected,
        }
    }

    /// Run one handshake step under the shared deadline, aborting on
    /// shutdown.
    async fn step<T>(
        &self,
        deadline: Instant,
        fut: impl Future<Output = Result<T, HandshakeError>>,
    ) -> Result<T, HandshakeError> {
        tokio::select! {
            biased;
            () = self.shutdown.wait() => Err(HandshakeError::Rejected("shutting down")),
            res = timeout_at(deadline, fut) => res.map_err(|_| HandshakeError::Timeout)?,
        }
    }

    fn handshake_deadline(&self) -> Instant {
        let now = Instant::now();
        now.checked_add(self.config.handshake_timeout).unwrap_or(now)
    }

    async fn accept_loop(self: Arc<Self>, listener: TcpListener) {
        loop {
            let accepted = tokio::select! {
                biased;
                () = self.shutdown.wait() => break,
                res = listener.accept() => res,
            };
            let (stream, _addr) = match accepted {
                Ok(conn) => conn,
                Err(_) => {
                    tokio::select! {
                        () = self.shutdown.wait() => break,
                        () = sleep(ACCEPT_ERROR_PAUSE) => continue,
                    }
                }
            };
            // Cheap rejections first: no handshake work for excess peers.
            if self.peer_count() >= self.config.max_peers {
                drop(stream);
                continue;
            }
            let Ok(permit) = self.handshake_slots.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let shared = self.clone();
            self.spawn(async move { shared.handle_inbound(stream, permit).await });
        }
    }

    async fn handle_inbound(self: Arc<Self>, mut stream: TcpStream, permit: OwnedSemaphorePermit) {
        let _ = stream.set_nodelay(true);
        let deadline = self.handshake_deadline();
        let local = &self.local;
        let result = async {
            let hello = self.step(deadline, responder_start(&mut stream, local)).await?;
            let remote = hello.remote_id();
            // Admission is decided after flight 2 on purpose: the initiator
            // then learns who we are and, if it is a duplicate, aborts by
            // itself and stops redialing until a disconnect. Excess peers
            // were already turned away in `accept_loop`.
            let verified = self.step(deadline, hello.respond(&mut stream, local)).await?;
            self.precheck(&remote, &remote)?;
            self.step(deadline, verified.confirm(&mut stream, local)).await
        }
        .await;
        drop(permit);
        let Ok(est) = result else { return };
        let peer = est.peer_id;
        if let Ok(conn) = self.register(peer, peer) {
            self.run_connection(stream, est, conn).await;
        }
    }

    async fn dial_loop(self: Arc<Self>, addr: SocketAddr) {
        let min = self.config.reconnect_backoff_min;
        let max = self.config.reconnect_backoff_max;
        let mut backoff = min;
        let mut known: Option<PeerId> = None;
        loop {
            if self.shutdown.is_triggered() {
                return;
            }
            // Subscribe before checking so a disconnect in between is seen.
            let mut disconnects = self.disconnects.subscribe();
            if let Some(id) = known
                && self.is_connected(&id)
            {
                // Connected some other way (e.g. it dialed us): wait for a
                // disconnect, re-checking now and then.
                tokio::select! {
                    () = self.shutdown.wait() => return,
                    _ = disconnects.changed() => {}
                    () = sleep(max) => {}
                }
                continue;
            }
            let had_session = match self.dial_once(addr).await {
                Dial::Connected(id) => {
                    known = Some(id);
                    true
                }
                Dial::Rejected(id) => {
                    known = Some(id);
                    false
                }
                Dial::OurselvesStop => return,
                Dial::Failed => false,
            };
            if had_session {
                // The session ended: reconnect promptly.
                backoff = min;
            }
            tokio::select! {
                () = self.shutdown.wait() => return,
                () = sleep(with_jitter(backoff)) => {}
            }
            if !had_session {
                backoff = backoff.saturating_mul(2).min(max);
            }
        }
    }

    async fn dial_once(self: &Arc<Self>, addr: SocketAddr) -> Dial {
        let connect = timeout(self.config.connect_timeout, TcpStream::connect(addr));
        let mut stream = tokio::select! {
            biased;
            () = self.shutdown.wait() => return Dial::Failed,
            res = connect => match res {
                Ok(Ok(stream)) => stream,
                _ => return Dial::Failed,
            },
        };
        let _ = stream.set_nodelay(true);
        let deadline = self.handshake_deadline();
        let local_id = self.local.peer_id();

        let pending = match self.step(deadline, initiator_start(&mut stream, &self.local)).await {
            Ok(p) => p,
            Err(HandshakeError::SelfConnection) => return Dial::OurselvesStop,
            Err(_) => return Dial::Failed,
        };
        let remote = pending.remote_id();
        if self.precheck(&remote, &local_id).is_err() {
            return Dial::Rejected(remote);
        }
        let Ok(est) = self.step(deadline, pending.finish(&mut stream, &self.local)).await else {
            return Dial::Failed;
        };
        let peer = est.peer_id;
        match self.register(peer, local_id) {
            Ok(conn) => {
                self.run_connection(stream, est, conn).await;
                Dial::Connected(peer)
            }
            Err(_) => Dial::Rejected(peer),
        }
    }

    /// Drive an authenticated, registered connection until it ends.
    async fn run_connection(
        self: &Arc<Self>,
        stream: TcpStream,
        est: Established,
        conn: Arc<Conn>,
    ) {
        let peer = est.peer_id;
        // Cleans up even if this task is aborted (shutdown grace expired).
        let guard = ConnGuard { shared: self, peer, conn: conn.clone() };
        let Session { send, recv } = est.session;
        let (reader, writer) = stream.into_split();
        let writer_task = tokio::spawn(self.clone().writer_loop(writer, send, conn.clone()));
        self.reader_loop(reader, recv, &conn, peer).await;
        conn.close();
        let _ = writer_task.await;
        drop(guard);
    }

    async fn reader_loop(
        &self,
        mut reader: OwnedReadHalf,
        mut cs: CipherState,
        conn: &Conn,
        peer: PeerId,
    ) {
        let mut limiter = RateLimiter::new(&self.config.rate_limit, Instant::now());
        loop {
            let next = tokio::select! {
                biased;
                () = conn.closed.wait() => return,
                () = self.shutdown.wait() => return,
                frame = self.read_frame(&mut reader, &mut cs, &mut limiter) => frame,
            };
            match next {
                Ok(Frame::Keepalive) => {}
                Ok(Frame::Message(topic, payload)) => self.handler.on_message(peer, topic, payload),
                // Garbage, oversize, bad tag, idle or closed socket: drop.
                Err(_) => return,
            }
        }
    }

    async fn read_frame(
        &self,
        reader: &mut OwnedReadHalf,
        cs: &mut CipherState,
        limiter: &mut RateLimiter,
    ) -> Result<Frame, WireError> {
        let idle = self.config.idle_timeout;
        let idle_err = |_| WireError::Io(io::ErrorKind::TimedOut.into());
        let len = timeout(idle, read_len(reader)).await.map_err(idle_err)??;
        check_frame_len(len)?;
        let pause = limiter.acquire(len, Instant::now());
        if !pause.is_zero() {
            sleep(pause).await;
        }
        let body = timeout(idle, read_body(reader, len)).await.map_err(idle_err)??;
        let header = u32::try_from(len).map_err(|_| WireError::Oversize(len))?.to_be_bytes();
        parse_frame(open_frame(cs, header, body)?)
    }

    async fn writer_loop(
        self: Arc<Self>,
        mut writer: OwnedWriteHalf,
        mut cs: CipherState,
        conn: Arc<Conn>,
    ) {
        let keepalive = self.config.keepalive_interval;
        let mut last_write = Instant::now();
        loop {
            let keepalive_at = last_write.checked_add(keepalive).unwrap_or(last_write);
            let sealed = tokio::select! {
                biased;
                () = conn.closed.wait() => break,
                () = self.shutdown.wait() => break,
                item = conn.queue.pop() => match item {
                    Some((topic, payload)) => seal_message(&mut cs, topic, &payload),
                    None => break,
                },
                () = sleep_until(keepalive_at) => seal_keepalive(&mut cs),
            };
            // Counter exhaustion (or an impossible encoding error): close.
            let Ok(bytes) = sealed else { break };
            // A peer that does not drain its socket within `idle_timeout` is
            // dropped; a close request interrupts a stuck write at once.
            let written = tokio::select! {
                biased;
                () = conn.closed.wait() => false,
                () = self.shutdown.wait() => false,
                res = timeout(self.config.idle_timeout, writer.write_all(&bytes)) => {
                    matches!(res, Ok(Ok(())))
                }
            };
            if !written {
                break;
            }
            last_write = Instant::now();
        }
        conn.close();
        let _ = timeout(Duration::from_secs(1), writer.shutdown()).await;
    }
}

/// Whether dialing `addr` would reach our own listener. Other self-dials
/// (e.g. through a public address) are caught by the handshake, which
/// rejects our own node key.
fn is_own_address(addr: SocketAddr, local: SocketAddr) -> bool {
    addr == local
        || (local.ip().is_unspecified()
            && addr.port() == local.port()
            && (addr.ip().is_loopback() || addr.ip().is_unspecified()))
}

/// Add up to 25 % random jitter so that peers do not redial in lockstep.
fn with_jitter(d: Duration) -> Duration {
    let mut b = [0u8; 4];
    if getrandom::fill(&mut b).is_err() {
        return d;
    }
    let span = (d.as_millis() / 4).saturating_add(1);
    let j = u128::from(u32::from_le_bytes(b)).checked_rem(span).unwrap_or(0);
    d.saturating_add(Duration::from_millis(u64::try_from(j).unwrap_or(0)))
}

/// Peer-to-peer network service over TCP with post-quantum encryption.
///
/// See the crate documentation for the protocol. Dropping the last handle
/// stops all tasks in the background; [`NetworkService::shutdown`] does the
/// same and waits until every connection is closed and the listen port is
/// released.
pub struct NetworkService {
    shared: Arc<Shared>,
    local_addr: SocketAddr,
}

impl NetworkService {
    /// Bind the listener, dial the bootstrap peers and start serving.
    ///
    /// Must be called inside a tokio runtime. `identity` is the node's
    /// ML-DSA key; its Keccak-256 is the [`PeerId`] others see.
    pub async fn start(
        config: NetworkConfig,
        identity: Keypair,
        handler: Arc<dyn NetworkHandler>,
    ) -> Result<Arc<Self>, StartError> {
        config.validate().map_err(StartError::InvalidConfig)?;
        let local = LocalIdentity::new(identity, config.chain_id);
        let addr = config.listen_addr;
        let listener =
            TcpListener::bind(addr).await.map_err(|source| StartError::Bind { addr, source })?;
        let local_addr =
            listener.local_addr().map_err(|source| StartError::Bind { addr, source })?;
        let bootstrap: BTreeSet<SocketAddr> = config
            .bootstrap_peers
            .iter()
            .copied()
            .filter(|a| !is_own_address(*a, local_addr))
            .collect();

        let shared = Arc::new(Shared::new(config, local, handler));
        shared.spawn(shared.clone().accept_loop(listener));
        for addr in bootstrap {
            shared.spawn(shared.clone().dial_loop(addr));
        }
        Ok(Arc::new(Self { shared, local_addr }))
    }

    /// The address the listener is bound to (resolves port `0`).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stop accepting and dialing, close every connection (the handler gets
    /// `on_peer_disconnected` for each) and wait for all tasks to finish.
    pub async fn shutdown(&self) {
        self.shared.shutdown.trigger();
        loop {
            let tasks = std::mem::take(&mut *lock(&self.shared.tasks));
            if tasks.is_empty() {
                break;
            }
            for mut task in tasks {
                if timeout(SHUTDOWN_GRACE, &mut task).await.is_err() {
                    task.abort();
                    let _ = task.await;
                }
            }
        }
    }

    fn check_outgoing(&self, topic: Topic, payload: &Bytes) -> Result<(), NetworkError> {
        if self.shared.shutdown.is_triggered() {
            return Err(NetworkError::Stopped);
        }
        if payload.len() > max_payload_size(topic) {
            return Err(NetworkError::TooLarge(payload.len()));
        }
        Ok(())
    }
}

impl Drop for NetworkService {
    fn drop(&mut self) {
        self.shared.shutdown.trigger();
    }
}

impl fmt::Debug for NetworkService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkService")
            .field("local_peer_id", &self.shared.local.peer_id())
            .field("local_addr", &self.local_addr)
            .field("peers", &self.shared.peer_count())
            .finish()
    }
}

impl Network for NetworkService {
    /// Queue `payload` for every connected peer. There are no per-topic
    /// subscriptions: every peer receives every topic. Peers whose queue is
    /// full lose `Transactions` messages and are disconnected for other
    /// topics.
    fn broadcast(&self, topic: Topic, payload: Bytes) -> Result<(), NetworkError> {
        self.check_outgoing(topic, &payload)?;
        let conns: Vec<Arc<Conn>> = lock(&self.shared.peers).values().cloned().collect();
        for conn in conns {
            self.shared.enqueue(&conn, topic, payload.clone());
        }
        Ok(())
    }

    /// Queue `payload` for one peer. A full queue drops a `Transactions`
    /// message (still `Ok`) and disconnects the peer for other topics
    /// (`NotConnected`).
    fn send(&self, peer: PeerId, topic: Topic, payload: Bytes) -> Result<(), NetworkError> {
        self.check_outgoing(topic, &payload)?;
        let conn = lock(&self.shared.peers).get(&peer).cloned();
        let conn = conn.ok_or(NetworkError::NotConnected(peer))?;
        match self.shared.enqueue(&conn, topic, payload) {
            Enqueued::Queued | Enqueued::Dropped => Ok(()),
            Enqueued::Disconnected => Err(NetworkError::NotConnected(peer)),
        }
    }

    fn peers(&self) -> Vec<PeerId> {
        lock(&self.shared.peers).keys().copied().collect()
    }

    fn local_peer_id(&self) -> PeerId {
        self.shared.local.peer_id()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]
    use super::*;
    use artex_primitives::B256;

    #[derive(Default)]
    struct Events(Mutex<Vec<(bool, PeerId)>>);

    impl NetworkHandler for Events {
        fn on_message(&self, _: PeerId, _: Topic, _: Bytes) {}
        fn on_peer_connected(&self, peer: PeerId) {
            self.0.lock().unwrap().push((true, peer));
        }
        fn on_peer_disconnected(&self, peer: PeerId) {
            self.0.lock().unwrap().push((false, peer));
        }
    }

    impl Events {
        fn take(&self) -> Vec<(bool, PeerId)> {
            std::mem::take(&mut self.0.lock().unwrap())
        }
    }

    fn shared(max_peers: usize) -> (Shared, Arc<Events>, PeerId, PeerId, PeerId) {
        let mut config = NetworkConfig::new(SocketAddr::from(([127, 0, 0, 1], 0)), 1);
        config.max_peers = max_peers;
        let events = Arc::new(Events::default());
        let local = LocalIdentity::new(Keypair::from_seed(&[1; 32]), 1);
        let me = local.peer_id();
        let low = PeerId(B256::repeat_byte(0x00));
        let high = PeerId(B256::repeat_byte(0xff));
        assert!(low < me && me < high);
        (Shared::new(config, local, events.clone()), events, me, low, high)
    }

    #[test]
    fn same_direction_duplicates_are_refused() {
        let (s, events, me, low, _) = shared(10);
        let first = s.register(low, me).unwrap();
        assert_eq!(events.take(), vec![(true, low)]);
        assert!(matches!(s.register(low, me), Err(HandshakeError::Rejected(_))));
        assert!(s.precheck(&low, &me).is_err());
        assert!(!first.closed.is_triggered());
        assert!(events.take().is_empty());
    }

    #[test]
    fn crossed_connections_keep_the_one_dialed_by_the_smaller_id() {
        let (s, events, me, low, high) = shared(10);

        // `low < me`: the connection `low` dialed wins.
        let ours = s.register(low, me).unwrap();
        assert!(s.precheck(&low, &low).is_ok());
        let theirs = s.register(low, low).unwrap();
        assert!(ours.closed.is_triggered(), "the losing connection is closed");
        assert!(!theirs.closed.is_triggered());
        assert!(s.register(low, me).is_err());
        assert!(s.register(low, low).is_err(), "and now it is a plain duplicate");

        // `me < high`: the connection we dialed wins.
        let theirs = s.register(high, high).unwrap();
        assert!(s.precheck(&high, &high).is_err());
        let ours = s.register(high, me).unwrap();
        assert!(theirs.closed.is_triggered());
        assert!(s.register(high, high).is_err());

        // One "connected" per peer; replacements are invisible to the handler.
        assert_eq!(events.take(), vec![(true, low), (true, high)]);

        // The replaced connection's teardown must not disconnect the peer.
        s.unregister(high, theirs.id, true);
        assert!(s.is_connected(&high));
        assert!(events.take().is_empty());
        s.unregister(high, ours.id, true);
        assert!(!s.is_connected(&high));
        assert_eq!(events.take(), vec![(false, high)]);
    }

    #[test]
    fn max_peers_limits_new_peers_only() {
        let (s, _, me, low, high) = shared(1);
        s.register(low, me).unwrap();
        assert!(matches!(s.register(high, me), Err(HandshakeError::Rejected("too many peers"))));
        assert!(s.precheck(&high, &high).is_err());
        // Replacing the connection of an existing peer is still allowed.
        s.register(low, low).unwrap();
        assert_eq!(s.peer_count(), 1);
    }

    #[test]
    fn nothing_is_admitted_after_shutdown() {
        let (s, _, me, low, _) = shared(10);
        s.shutdown.trigger();
        assert!(s.register(low, me).is_err());
    }

    #[test]
    fn slow_peer_policy() {
        let (s, events, me, low, _) = shared(10);
        let mut config = s.config.clone();
        config.max_queue_bytes_per_peer = 10;
        let s = Shared::new(config, LocalIdentity::new(Keypair::from_seed(&[1; 32]), 1), events);
        let conn = s.register(low, me).unwrap();
        let big = Bytes::from(vec![0u8; 8]);
        assert_eq!(s.enqueue(&conn, Topic::Transactions, big.clone()), Enqueued::Queued);
        assert_eq!(s.enqueue(&conn, Topic::Transactions, big.clone()), Enqueued::Dropped);
        assert!(!conn.closed.is_triggered());
        assert_eq!(s.enqueue(&conn, Topic::Consensus, big.clone()), Enqueued::Disconnected);
        assert!(conn.closed.is_triggered());
        assert_eq!(s.enqueue(&conn, Topic::Transactions, big), Enqueued::Disconnected);
    }

    #[test]
    fn own_address_detection() {
        let local: SocketAddr = "127.0.0.1:4000".parse().unwrap();
        assert!(is_own_address(local, local));
        assert!(!is_own_address("127.0.0.1:4001".parse().unwrap(), local));
        let any: SocketAddr = "0.0.0.0:4000".parse().unwrap();
        assert!(is_own_address("127.0.0.1:4000".parse().unwrap(), any));
        assert!(!is_own_address("10.0.0.1:4000".parse().unwrap(), any));
    }

    #[test]
    fn jitter_stays_within_a_quarter() {
        for ms in [0u64, 1, 50, 400, 30_000] {
            let d = Duration::from_millis(ms);
            for _ in 0..50 {
                let j = with_jitter(d);
                assert!(j >= d && j <= d + Duration::from_millis(ms / 4 + 1), "{ms}: {j:?}");
            }
        }
    }
}
