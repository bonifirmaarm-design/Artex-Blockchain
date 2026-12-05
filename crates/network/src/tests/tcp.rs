//! The service over real TCP on 127.0.0.1.

use super::{CHAIN, key, within};
use crate::cipher::Session;
use crate::handshake::{HandshakeError, LocalIdentity, initiate};
use crate::wire::{Frame, MAX_FRAME_LEN, WireError, read_frame, seal_frame, seal_message};
use crate::{
    MAX_TRANSACTIONS_PAYLOAD, NetworkConfig, NetworkService, StartError, max_payload_size,
    peer_id_of,
};
use artex_interfaces::{Network, NetworkError, NetworkHandler, PeerId, Topic};
use artex_primitives::{Bytes, MAX_BLOCK_SIZE_BYTES};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep};

const TOPICS: [Topic; 3] = [Topic::Transactions, Topic::Consensus, Topic::Sync];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Event {
    Connected(PeerId),
    Disconnected(PeerId),
    Message(PeerId, Topic, Bytes),
}

/// Handler that records everything.
#[derive(Default)]
pub(super) struct Recorder {
    events: Mutex<Vec<Event>>,
}

impl NetworkHandler for Recorder {
    fn on_message(&self, from: PeerId, topic: Topic, payload: Bytes) {
        self.events.lock().unwrap().push(Event::Message(from, topic, payload));
    }
    fn on_peer_connected(&self, peer: PeerId) {
        self.events.lock().unwrap().push(Event::Connected(peer));
    }
    fn on_peer_disconnected(&self, peer: PeerId) {
        self.events.lock().unwrap().push(Event::Disconnected(peer));
    }
}

impl Recorder {
    pub(super) fn events(&self) -> Vec<Event> {
        self.events.lock().unwrap().clone()
    }

    pub(super) fn messages(&self) -> Vec<(PeerId, Topic, Bytes)> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                Event::Message(p, t, b) => Some((p, t, b)),
                _ => None,
            })
            .collect()
    }

    pub(super) fn has(&self, e: &Event) -> bool {
        self.events().contains(e)
    }

    pub(super) fn count(&self, e: &Event) -> usize {
        self.events().iter().filter(|x| *x == e).count()
    }

    /// Whether the last connect/disconnect event for `peer` is a connect.
    pub(super) fn believes_connected(&self, peer: PeerId) -> bool {
        self.events()
            .iter()
            .rev()
            .find_map(|e| match e {
                Event::Connected(p) if *p == peer => Some(true),
                Event::Disconnected(p) if *p == peer => Some(false),
                _ => None,
            })
            .unwrap_or(false)
    }
}

/// Poll `cond` until it holds (or fail after 20 s).
pub(super) async fn eventually(what: &str, cond: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        sleep(Duration::from_millis(10)).await;
    }
}

pub(super) fn localhost() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

/// `N` distinct free ports (bound together, then released).
pub(super) fn free_addrs<const N: usize>() -> [SocketAddr; N] {
    let listeners: Vec<_> =
        (0..N).map(|_| std::net::TcpListener::bind(localhost()).unwrap()).collect();
    std::array::from_fn(|i| listeners[i].local_addr().unwrap())
}

pub(super) fn config(listen: SocketAddr, bootstrap: Vec<SocketAddr>) -> NetworkConfig {
    let mut c = NetworkConfig::new(listen, CHAIN);
    c.bootstrap_peers = bootstrap;
    c.connect_timeout = Duration::from_secs(2);
    c.handshake_timeout = Duration::from_secs(5);
    c.keepalive_interval = Duration::from_secs(1);
    c.idle_timeout = Duration::from_secs(10);
    c.reconnect_backoff_min = Duration::from_millis(50);
    c.reconnect_backoff_max = Duration::from_millis(400);
    c
}

pub(super) struct Node {
    pub(super) svc: Arc<NetworkService>,
    pub(super) rec: Arc<Recorder>,
    pub(super) id: PeerId,
    pub(super) addr: SocketAddr,
}

pub(super) async fn start(seed: u8, config: NetworkConfig) -> Node {
    let rec = Arc::new(Recorder::default());
    let svc = NetworkService::start(config, key(seed), rec.clone()).await.unwrap();
    let id = svc.local_peer_id();
    assert_eq!(id, peer_id_of(&key(seed).public_key()));
    let addr = svc.local_addr();
    Node { svc, rec, id, addr }
}

fn sorted(mut v: Vec<PeerId>) -> Vec<PeerId> {
    v.sort();
    v
}

/// A hand-driven peer speaking the wire protocol directly.
pub(super) struct RawPeer {
    pub(super) stream: TcpStream,
    pub(super) session: Session,
    pub(super) id: PeerId,
}

pub(super) async fn raw_connect(addr: SocketAddr, seed: u8) -> Result<RawPeer, HandshakeError> {
    let stream = TcpStream::connect(addr).await.map_err(WireError::Io)?;
    raw_handshake(stream, seed).await
}

/// Open a TCP connection to `addr` from the local address `src` (any
/// `127.0.0.0/8` address works on Linux), to act as a distinct remote host.
pub(super) async fn connect_from(src: [u8; 4], addr: SocketAddr) -> std::io::Result<TcpStream> {
    let socket = tokio::net::TcpSocket::new_v4()?;
    socket.bind(SocketAddr::from((src, 0)))?;
    socket.connect(addr).await
}

/// Like [`raw_connect`], from the local address `src`.
pub(super) async fn raw_connect_from(
    src: [u8; 4],
    addr: SocketAddr,
    seed: u8,
) -> Result<RawPeer, HandshakeError> {
    let stream = connect_from(src, addr).await.map_err(WireError::Io)?;
    raw_handshake(stream, seed).await
}

async fn raw_handshake(mut stream: TcpStream, seed: u8) -> Result<RawPeer, HandshakeError> {
    let local = LocalIdentity::new(key(seed), CHAIN);
    let est = initiate(&mut stream, &local).await?;
    Ok(RawPeer { stream, session: est.session, id: local.peer_id() })
}

impl RawPeer {
    pub(super) async fn send(&mut self, topic: Topic, payload: &[u8]) {
        let frame = seal_message(&mut self.session.send, topic, payload).unwrap();
        self.stream.write_all(&frame).await.unwrap();
    }

    pub(super) async fn recv(&mut self) -> Result<Frame, WireError> {
        read_frame(&mut self.stream, &mut self.session.recv).await
    }

    /// Read (ignoring keepalives and messages) until the node hangs up.
    pub(super) async fn expect_closed(&mut self) {
        within("node closes the connection", async { while self.recv().await.is_ok() {} }).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_nodes_connect_and_exchange_on_every_topic() {
    let a = start(1, config(localhost(), vec![])).await;
    let b = start(2, config(localhost(), vec![a.addr])).await;
    let c = start(3, config(localhost(), vec![a.addr, b.addr])).await;
    let nodes = [&a, &b, &c];

    // `peers()` is updated just before the handler is told, so wait for both.
    let announced =
        |n: &Node| nodes.iter().filter(|m| m.id != n.id).all(|m| n.rec.believes_connected(m.id));
    eventually("full mesh", || nodes.iter().all(|n| n.svc.peers().len() == 2 && announced(n)))
        .await;
    assert_eq!(sorted(a.svc.peers()), sorted(vec![b.id, c.id]));
    assert_eq!(sorted(b.svc.peers()), sorted(vec![a.id, c.id]));
    assert_eq!(sorted(c.svc.peers()), sorted(vec![a.id, b.id]));
    for n in nodes {
        for m in nodes {
            if n.id != m.id {
                assert_eq!(n.rec.count(&Event::Connected(m.id)), 1);
            }
        }
    }

    // Broadcast reaches everybody on every topic.
    for topic in TOPICS {
        let payload = Bytes::from(format!("{topic:?} from a").into_bytes());
        a.svc.broadcast(topic, payload.clone()).unwrap();
        for n in [&b, &c] {
            let e = Event::Message(a.id, topic, payload.clone());
            eventually("broadcast delivered", || n.rec.has(&e)).await;
        }
    }

    // Direct sends reach exactly one peer.
    for topic in TOPICS {
        let payload = Bytes::from(format!("{topic:?} b->c").into_bytes());
        b.svc.send(c.id, topic, payload.clone()).unwrap();
        let e = Event::Message(b.id, topic, payload.clone());
        eventually("send delivered", || c.rec.has(&e)).await;
        let payload = Bytes::from(format!("{topic:?} c->a").into_bytes());
        c.svc.send(a.id, topic, payload.clone()).unwrap();
        let e = Event::Message(c.id, topic, payload);
        eventually("send delivered", || a.rec.has(&e)).await;
    }
    sleep(Duration::from_millis(100)).await;
    assert!(a.rec.messages().iter().all(|(from, _, _)| *from == c.id));
    assert!(b.rec.messages().iter().all(|(from, _, _)| *from == a.id));

    // Order is preserved within a topic.
    for i in 0u32..200 {
        a.svc.broadcast(Topic::Consensus, Bytes::from(i.to_be_bytes().to_vec())).unwrap();
    }
    let ordered = |n: &Node| {
        n.rec
            .messages()
            .into_iter()
            .filter(|(from, t, p)| *from == a.id && *t == Topic::Consensus && p.len() == 4)
            .map(|(_, _, p)| u32::from_be_bytes(p[..].try_into().unwrap()))
            .collect::<Vec<_>>()
    };
    eventually("200 votes", || ordered(&b).len() == 200 && ordered(&c).len() == 200).await;
    assert_eq!(ordered(&b), (0..200).collect::<Vec<_>>());

    // A full-size block goes through intact.
    let block: Vec<u8> = (0..MAX_BLOCK_SIZE_BYTES).map(|i| (i % 251) as u8).collect();
    let block = Bytes::from(block);
    a.svc.send(b.id, Topic::Sync, block.clone()).unwrap();
    let e = Event::Message(a.id, Topic::Sync, block);
    eventually("8 MiB block", || b.rec.has(&e)).await;

    // Local errors.
    let stranger = peer_id_of(&key(99).public_key());
    assert_eq!(
        a.svc.send(stranger, Topic::Sync, Bytes::new()),
        Err(NetworkError::NotConnected(stranger))
    );
    let max_tx = Bytes::from(vec![0u8; MAX_TRANSACTIONS_PAYLOAD]);
    a.svc.broadcast(Topic::Transactions, max_tx).unwrap();
    for topic in TOPICS {
        let too_big = Bytes::from(vec![0u8; max_payload_size(topic) + 1]);
        assert_eq!(
            a.svc.broadcast(topic, too_big.clone()),
            Err(NetworkError::TooLarge(too_big.len()))
        );
        assert_eq!(
            a.svc.send(b.id, topic, too_big.clone()),
            Err(NetworkError::TooLarge(too_big.len()))
        );
    }

    for n in nodes {
        n.svc.shutdown().await;
    }
    assert_eq!(a.svc.broadcast(Topic::Sync, Bytes::new()), Err(NetworkError::Stopped));
    assert!(a.svc.peers().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_restart_is_noticed_and_reconnected() {
    let a = start(1, config(localhost(), vec![])).await;
    let b = start(2, config(localhost(), vec![a.addr])).await;
    let c = start(3, config(localhost(), vec![a.addr, b.addr])).await;
    eventually("full mesh", || [&a, &b, &c].iter().all(|n| n.svc.peers().len() == 2)).await;

    // Stop b.
    let (b_id, b_addr) = (b.id, b.addr);
    b.svc.shutdown().await;
    assert!(b.rec.has(&Event::Disconnected(a.id)) && b.rec.has(&Event::Disconnected(c.id)));
    drop(b);
    eventually("a sees b leave", || a.rec.has(&Event::Disconnected(b_id))).await;
    eventually("c sees b leave", || c.rec.has(&Event::Disconnected(b_id))).await;
    assert_eq!(a.svc.peers(), vec![c.id]);
    assert_eq!(c.svc.peers(), vec![a.id]);

    // Restart b on the same address with the same key.
    sleep(Duration::from_millis(200)).await;
    let b = start(2, config(b_addr, vec![a.addr])).await;
    assert_eq!(b.id, b_id);
    eventually("mesh restored", || {
        [&a, &b, &c].iter().all(|n| n.svc.peers().len() == 2)
            && a.rec.believes_connected(b_id)
            && c.rec.believes_connected(b_id) // c redialed b with backoff
            && b.rec.believes_connected(a.id)
            && b.rec.believes_connected(c.id)
    })
    .await;
    assert_eq!(c.rec.count(&Event::Connected(b_id)), 2);

    // And traffic flows again.
    c.svc.send(b_id, Topic::Consensus, Bytes::from_static(b"welcome back")).unwrap();
    let e = Event::Message(c.id, Topic::Consensus, Bytes::from_static(b"welcome back"));
    eventually("message to restarted b", || b.rec.has(&e)).await;

    for n in [&a, &b, &c] {
        n.svc.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn protocol_violations_disconnect_the_peer() {
    let a = start(1, config(localhost(), vec![])).await;

    // A well-behaved raw peer works.
    let mut p = raw_connect(a.addr, 10).await.unwrap();
    eventually("raw peer connected", || a.rec.has(&Event::Connected(p.id))).await;
    p.send(Topic::Transactions, b"tx").await;
    let e = Event::Message(p.id, Topic::Transactions, Bytes::from_static(b"tx"));
    eventually("raw message", || a.rec.has(&e)).await;
    a.svc.send(p.id, Topic::Consensus, Bytes::from_static(b"hi raw")).unwrap();
    loop {
        match p.recv().await.unwrap() {
            Frame::Keepalive => continue,
            f => {
                assert_eq!(f, Frame::Message(Topic::Consensus, Bytes::from_static(b"hi raw")));
                break;
            }
        }
    }

    // 1. Length prefix above the frame limit.
    let len = u32::try_from(MAX_FRAME_LEN + 1).unwrap();
    p.stream.write_all(&len.to_be_bytes()).await.unwrap();
    p.expect_closed().await;
    eventually("oversize frame → disconnect", || a.rec.has(&Event::Disconnected(p.id))).await;

    // 2. Valid frame, but the payload exceeds the per-topic limit.
    let mut p = raw_connect(a.addr, 11).await.unwrap();
    p.send(Topic::Transactions, &vec![0u8; MAX_TRANSACTIONS_PAYLOAD + 1]).await;
    p.expect_closed().await;
    eventually("topic limit → disconnect", || a.rec.has(&Event::Disconnected(p.id))).await;

    // 3. A flipped ciphertext bit.
    let mut p = raw_connect(a.addr, 12).await.unwrap();
    let mut frame = seal_message(&mut p.session.send, Topic::Consensus, b"vote").unwrap();
    frame[6] ^= 0x01;
    p.stream.write_all(&frame).await.unwrap();
    p.expect_closed().await;
    eventually("bad tag → disconnect", || a.rec.has(&Event::Disconnected(p.id))).await;

    // 4. Unknown frame kind.
    let mut p = raw_connect(a.addr, 13).await.unwrap();
    let frame = seal_frame(&mut p.session.send, &[&[0x7f], b"?"]).unwrap();
    p.stream.write_all(&frame).await.unwrap();
    p.expect_closed().await;
    eventually("unknown kind → disconnect", || a.rec.has(&Event::Disconnected(p.id))).await;

    // 5. Plain garbage instead of a handshake.
    let mut s = TcpStream::connect(a.addr).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: artex\r\n\r\n").await.unwrap();
    let mut buf = Vec::new();
    within("garbage rejected", s.read_to_end(&mut buf)).await.ok();
    assert!(buf.is_empty());

    // None of this hurt the node: no messages were delivered from the bad
    // peers and new peers still connect.
    let msgs = a.rec.messages();
    assert_eq!(msgs.len(), 1);
    let ok = raw_connect(a.addr, 14).await.unwrap();
    eventually("node still serves", || a.svc.peers().contains(&ok.id)).await;
    a.svc.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn max_peers_is_enforced() {
    let mut cfg = config(localhost(), vec![]);
    cfg.max_peers = 1;
    let a = start(1, cfg).await;
    let b = start(2, config(localhost(), vec![a.addr])).await;
    eventually("b connected", || a.svc.peers() == vec![b.id]).await;

    let c = start(3, config(localhost(), vec![a.addr])).await;
    sleep(Duration::from_millis(1500)).await;
    assert_eq!(a.svc.peers(), vec![b.id], "c must not get in");
    assert!(c.svc.peers().is_empty());
    assert!(!c.rec.has(&Event::Connected(a.id)));
    assert!(raw_connect(a.addr, 20).await.is_err(), "raw peers are refused as well");

    // Once b leaves, c's redial gets in.
    b.svc.shutdown().await;
    eventually("c takes the free slot", || {
        a.svc.peers() == vec![c.id] && c.rec.believes_connected(a.id)
    })
    .await;
    for n in [&a, &c] {
        n.svc.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_connection_is_rejected() {
    let a = start(1, config(localhost(), vec![])).await;
    let mut first = raw_connect(a.addr, 30).await.unwrap();
    eventually("first connected", || a.svc.peers() == vec![first.id]).await;

    let second = raw_connect(a.addr, 30).await;
    assert!(second.is_err(), "same identity, same direction: refused");
    sleep(Duration::from_millis(100)).await;
    assert_eq!(a.svc.peers(), vec![first.id]);
    assert_eq!(a.rec.count(&Event::Connected(first.id)), 1);
    assert!(!a.rec.has(&Event::Disconnected(first.id)));

    // The original connection is unaffected.
    first.send(Topic::Sync, b"still here").await;
    let e = Event::Message(first.id, Topic::Sync, Bytes::from_static(b"still here"));
    eventually("first still works", || a.rec.has(&e)).await;
    a.svc.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simultaneous_dials_converge_on_one_connection() {
    let [addr_a, addr_b] = free_addrs();
    let a = start(1, config(addr_a, vec![addr_b])).await;
    let b = start(2, config(addr_b, vec![addr_a])).await;
    eventually("connected", || a.svc.peers() == vec![b.id] && b.svc.peers() == vec![a.id]).await;
    sleep(Duration::from_millis(1000)).await;
    assert_eq!(a.svc.peers(), vec![b.id]);
    assert_eq!(b.svc.peers(), vec![a.id]);
    assert!(a.rec.believes_connected(b.id) && b.rec.believes_connected(a.id));

    a.svc.send(b.id, Topic::Consensus, Bytes::from_static(b"ab")).unwrap();
    b.svc.send(a.id, Topic::Consensus, Bytes::from_static(b"ba")).unwrap();
    let ab = Event::Message(a.id, Topic::Consensus, Bytes::from_static(b"ab"));
    let ba = Event::Message(b.id, Topic::Consensus, Bytes::from_static(b"ba"));
    eventually("both directions", || b.rec.has(&ab) && a.rec.has(&ba)).await;
    for n in [&a, &b] {
        n.svc.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn foreign_chain_and_self_dial_never_connect() {
    let [own] = free_addrs();
    // Bootstraps to itself (a shared config file): ignored.
    let a = start(1, config(own, vec![own])).await;
    let mut foreign = config(localhost(), vec![a.addr]);
    foreign.chain_id = CHAIN + 1;
    let f = start(2, foreign).await;
    sleep(Duration::from_millis(1000)).await;
    assert!(a.svc.peers().is_empty() && f.svc.peers().is_empty());
    assert!(a.rec.events().is_empty() && f.rec.events().is_empty());
    for n in [&a, &f] {
        n.svc.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_connection_times_out_and_frees_the_slot() {
    let mut cfg = config(localhost(), vec![]);
    cfg.handshake_timeout = Duration::from_millis(300);
    cfg.max_pending_handshakes = 1;
    let a = start(1, cfg).await;

    let started = Instant::now();
    let mut silent = TcpStream::connect(a.addr).await.unwrap();
    let mut buf = [0u8; 1];
    let n = within("handshake timeout", silent.read(&mut buf)).await.unwrap_or(0);
    assert_eq!(n, 0, "closed without a word");
    assert!(started.elapsed() >= Duration::from_millis(250));

    // The single handshake slot is free again.
    let p = raw_connect(a.addr, 40).await.unwrap();
    eventually("slot reused", || a.svc.peers() == vec![p.id]).await;
    a.svc.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_peer_is_disconnected() {
    let mut cfg = config(localhost(), vec![]);
    cfg.keepalive_interval = Duration::from_millis(100);
    cfg.idle_timeout = Duration::from_millis(500);
    let a = start(1, cfg).await;
    // The raw peer never sends anything after the handshake (no keepalives).
    let mut p = raw_connect(a.addr, 45).await.unwrap();
    eventually("connected", || a.svc.peers() == vec![p.id]).await;
    // Meanwhile the node keeps sending keepalives.
    assert_eq!(p.recv().await.unwrap(), Frame::Keepalive);
    eventually("idle → disconnect", || a.rec.has(&Event::Disconnected(p.id))).await;
    p.expect_closed().await;
    a.svc.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_peer_is_disconnected_and_transactions_are_dropped() {
    let mut cfg = config(localhost(), vec![]);
    cfg.max_queue_bytes_per_peer = 256 * 1024;
    let a = start(1, cfg).await;

    // A peer that never reads: its socket buffers fill up, then its queue.
    let slow = raw_connect(a.addr, 50).await.unwrap();
    eventually("connected", || a.svc.peers() == vec![slow.id]).await;

    // Transactions overflow: dropped, the peer stays.
    let tx = Bytes::from(vec![7u8; 64 * 1024]);
    for _ in 0..2_000 {
        assert_eq!(a.svc.send(slow.id, Topic::Transactions, tx.clone()), Ok(()));
    }
    assert_eq!(a.svc.peers(), vec![slow.id], "transaction overflow only drops messages");

    // Consensus overflow: the slow peer is disconnected.
    let vote = Bytes::from(vec![9u8; 64 * 1024]);
    let mut disconnected = false;
    for _ in 0..2_000 {
        if a.svc.send(slow.id, Topic::Consensus, vote.clone()).is_err() {
            disconnected = true;
            break;
        }
    }
    assert!(disconnected, "a full consensus queue disconnects");
    eventually("slow peer gone", || a.rec.has(&Event::Disconnected(slow.id))).await;
    assert!(a.svc.peers().is_empty());
    drop(slow);
    a.svc.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flooding_peer_is_throttled_not_dropped() {
    let mut cfg = config(localhost(), vec![]);
    cfg.rate_limit.messages_per_sec = 50;
    cfg.rate_limit.message_burst = 10;
    let a = start(1, cfg).await;
    let mut p = raw_connect(a.addr, 60).await.unwrap();
    eventually("connected", || a.svc.peers() == vec![p.id]).await;

    let started = Instant::now();
    for i in 0u8..60 {
        p.send(Topic::Transactions, &[i]).await;
    }
    sleep(Duration::from_millis(400)).await;
    let early = a.rec.messages().len();
    // Burst of 10 plus 50/s for ~0.4 s, with slack for scheduling.
    assert!(early <= 40, "rate limit not applied: {early} messages after 400 ms");

    eventually("all delivered eventually", || a.rec.messages().len() == 60).await;
    assert!(
        started.elapsed() >= Duration::from_millis(900),
        "60 frames at 50/s after a burst of 10"
    );
    let order: Vec<u8> = a.rec.messages().iter().map(|(_, _, b)| b[0]).collect();
    assert_eq!(order, (0u8..60).collect::<Vec<_>>());
    assert!(a.svc.peers().contains(&p.id));
    a.svc.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_rejects_bad_config_and_busy_port() {
    let rec = Arc::new(Recorder::default());
    let mut cfg = config(localhost(), vec![]);
    cfg.max_peers = 0;
    assert!(matches!(
        NetworkService::start(cfg, key(1), rec.clone()).await,
        Err(StartError::InvalidConfig(_))
    ));

    let a = start(1, config(localhost(), vec![])).await;
    assert!(matches!(
        NetworkService::start(config(a.addr, vec![]), key(2), rec).await,
        Err(StartError::Bind { .. })
    ));
    a.svc.shutdown().await;
    // The port is released after shutdown.
    let again = start(1, config(a.addr, vec![])).await;
    assert_eq!(again.addr, a.addr);
    again.svc.shutdown().await;
}
