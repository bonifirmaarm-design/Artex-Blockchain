//! Regression tests from the security audit: connection-slot exhaustion,
//! dial-loop poisoning through unauthenticated handshake messages, and
//! panics inside the handler.
//!
//! Distinct remote hosts are simulated by binding client sockets to
//! `127.0.0.2`, `127.0.0.3`, … (any `127.0.0.0/8` address works on Linux).

use super::tcp::{
    Event, Recorder, config, connect_from, eventually, free_addrs, localhost, raw_connect,
    raw_connect_from, start,
};
use super::{CHAIN, key, within};
use crate::handshake::{HELLO_LEN, Hello, PROTOCOL_VERSION};
use crate::wire::{read_plain_exact, write_plain};
use crate::{NetworkService, peer_id_of};
use artex_crypto::{HYBRID_CIPHERTEXT_LEN, KemKeypair};
use artex_interfaces::{Network, NetworkHandler, PeerId, Topic};
use artex_primitives::Bytes;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::time::{sleep, timeout};

const ATTACKER: [u8; 4] = [127, 0, 0, 2];
const HONEST: [u8; 4] = [127, 0, 0, 3];

/// One host must not be able to occupy every peer slot with throwaway
/// identities (identities cost nothing), locking out everybody else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_address_cannot_take_every_inbound_slot() {
    let mut cfg = config(localhost(), vec![]);
    cfg.max_peers = 6;
    let a = start(1, cfg).await;

    let mut sybils = Vec::new();
    for seed in 100..106 {
        if let Ok(p) = raw_connect_from(ATTACKER, a.addr, seed).await {
            sybils.push(p);
        }
    }
    sleep(Duration::from_millis(200)).await;
    let taken = a.svc.peers().len();
    assert!(taken <= 4, "one address holds {taken} of 6 peer slots");

    let honest = within("honest handshake", raw_connect_from(HONEST, a.addr, 42)).await;
    let honest = honest.expect("a peer on another address must still get in");
    eventually("honest peer admitted", || a.svc.peers().contains(&honest.id)).await;
    a.svc.shutdown().await;
}

/// Inbound peers must never use up the slots needed to dial the bootstrap
/// peers, or an attacker who fills them eclipses the node completely.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inbound_peers_cannot_lock_out_bootstrap_dials() {
    let [addr_b] = free_addrs();
    let mut cfg = config(localhost(), vec![addr_b]);
    cfg.max_peers = 4;
    let a = start(1, cfg).await;

    // Inbound peers from four different addresses (no per-address limit
    // applies) try to take all four slots before the bootstrap peer is up.
    let mut inbound = Vec::new();
    for i in 0u8..4 {
        if let Ok(p) = raw_connect_from([127, 0, 0, 2 + i], a.addr, 110 + i).await {
            inbound.push(p);
        }
    }
    sleep(Duration::from_millis(200)).await;
    assert_eq!(a.svc.peers().len(), 3, "one slot stays reserved for the bootstrap peer");

    let b = start(2, config(addr_b, vec![])).await;
    eventually("a reaches its bootstrap peer", || a.svc.peers().contains(&b.id)).await;
    for n in [&a, &b] {
        n.svc.shutdown().await;
    }
}

/// Silent connections from one host must not hold every handshake slot.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn half_open_connections_from_one_address_do_not_block_handshakes() {
    let mut cfg = config(localhost(), vec![]);
    cfg.max_pending_handshakes = 4;
    cfg.handshake_timeout = Duration::from_secs(5);
    let a = start(1, cfg).await;

    let mut silent = Vec::new();
    for _ in 0..4 {
        silent.push(connect_from(ATTACKER, a.addr).await.unwrap());
    }
    sleep(Duration::from_millis(200)).await;

    let honest = within("honest handshake", raw_connect_from(HONEST, a.addr, 41)).await;
    let honest = honest.expect("handshake slots must not all go to one address");
    eventually("honest peer admitted", || a.svc.peers().contains(&honest.id)).await;

    // The surplus silent connections were closed straight away.
    let mut closed = 0;
    for s in &mut silent {
        let mut buf = [0u8; 1];
        if matches!(timeout(Duration::from_millis(300), s.read(&mut buf)).await, Ok(Ok(0))) {
            closed += 1;
        }
    }
    assert!(closed >= 2, "only {closed} surplus connections were closed");
    a.svc.shutdown().await;
}

/// Accept one dial at `listener` and answer flight 1 with `flight2(hello_i)`,
/// then wait until the dialer hangs up.
async fn fake_responder(listener: &TcpListener, flight2: impl FnOnce(Vec<u8>) -> Vec<u8>) {
    let (mut s, _) = within("dial reaches the fake responder", listener.accept()).await.unwrap();
    let hello_i = read_plain_exact(&mut s, HELLO_LEN).await.unwrap();
    write_plain(&mut s, &flight2(hello_i)).await.unwrap();
    let mut sink = Vec::new();
    let _ = within("dialer hangs up", s.read_to_end(&mut sink)).await;
}

/// Flight 2 is unauthenticated: whoever answers at (or on the path to) a
/// bootstrap address can echo the dialer's own Hello. That must not stop
/// the node from ever dialing that address again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reflected_hello_does_not_stop_dialing_forever() {
    let [x] = free_addrs();
    let fake = TcpListener::bind(x).await.unwrap();
    let a = start(1, config(localhost(), vec![x])).await;
    fake_responder(&fake, |hello_i| {
        let mut flight2 = hello_i;
        flight2.extend_from_slice(&[0u8; HYBRID_CIPHERTEXT_LEN]);
        flight2
    })
    .await;
    drop(fake);

    // The real peer takes over the address.
    let b = start(2, config(x, vec![])).await;
    eventually("a dials the bootstrap address again", || a.svc.peers().contains(&b.id)).await;
    for n in [&a, &b] {
        n.svc.shutdown().await;
    }
}

/// A responder that merely *claims* (in unauthenticated flight 2) to be a
/// peer we are already connected to must not stop us from dialing that
/// address for as long as the real peer stays connected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unauthenticated_identity_claim_does_not_suppress_redial() {
    let [x] = free_addrs();
    let fake = TcpListener::bind(x).await.unwrap();
    let mut cfg = config(localhost(), vec![x]);
    cfg.idle_timeout = Duration::from_secs(30); // keep the silent raw peer
    let a = start(1, cfg).await;

    // A connected peer whose id is smaller than ours, so that a second
    // connection to it that we dial counts as a duplicate.
    let p_seed =
        (100u8..=255).find(|s| peer_id_of(&key(*s).public_key()) < a.id).expect("some seed");
    let p = raw_connect(a.addr, p_seed).await.unwrap();
    eventually("p connected", || a.svc.peers().contains(&p.id)).await;

    // Whoever answers at `x` claims to be `p` (it cannot authenticate).
    fake_responder(&fake, |_| {
        let mut flight2 = Hello {
            version: PROTOCOL_VERSION,
            chain_id: CHAIN,
            node_key: key(p_seed).public_key(),
            kem_key: KemKeypair::generate().unwrap().public_key(),
            nonce: [0; 32],
        }
        .encode();
        flight2.extend_from_slice(&[0u8; HYBRID_CIPHERTEXT_LEN]);
        flight2
    })
    .await;
    drop(fake);

    let b = start(2, config(x, vec![])).await;
    eventually("a dials the bootstrap address again", || a.svc.peers().contains(&b.id)).await;
    assert!(a.svc.peers().contains(&p.id));
    for n in [&a, &b] {
        n.svc.shutdown().await;
    }
}

/// A handler with bugs: panics on the payload `boom`, and on the first
/// connect notification if `panic_on_connect` is set.
#[derive(Default)]
struct Fragile {
    rec: Recorder,
    panic_on_connect: AtomicBool,
}

impl NetworkHandler for Fragile {
    fn on_message(&self, from: PeerId, topic: Topic, payload: Bytes) {
        if payload.as_ref() == b"boom" {
            panic!("handler bug triggered by a message");
        }
        self.rec.on_message(from, topic, payload);
    }
    fn on_peer_connected(&self, peer: PeerId) {
        self.rec.on_peer_connected(peer);
        if self.panic_on_connect.swap(false, Ordering::SeqCst) {
            panic!("handler bug in on_peer_connected");
        }
    }
    fn on_peer_disconnected(&self, peer: PeerId) {
        self.rec.on_peer_disconnected(peer);
    }
}

async fn start_fragile(
    seed: u8,
    bootstrap: Vec<SocketAddr>,
) -> (Arc<NetworkService>, Arc<Fragile>) {
    let handler = Arc::new(Fragile::default());
    let svc = NetworkService::start(config(localhost(), bootstrap), key(seed), handler.clone())
        .await
        .unwrap();
    (svc, handler)
}

/// A panic in `on_message` (a node bug a peer can trigger) must not kill
/// the dial loop: the node must reconnect to its bootstrap peer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handler_panic_does_not_kill_the_dial_loop() {
    let b = start(2, config(localhost(), vec![])).await;
    let (a, h) = start_fragile(1, vec![b.addr]).await;
    let a_id = a.local_peer_id();
    eventually("connected", || b.svc.peers() == vec![a_id] && h.rec.believes_connected(b.id)).await;

    b.svc.send(a_id, Topic::Consensus, Bytes::from_static(b"boom")).unwrap();
    eventually("a tells its handler that b is gone", || h.rec.has(&Event::Disconnected(b.id)))
        .await;
    eventually("a redials b", || b.rec.count(&Event::Connected(a_id)) == 2).await;
    eventually("a believes b connected", || h.rec.believes_connected(b.id)).await;

    b.svc.send(a_id, Topic::Consensus, Bytes::from_static(b"after")).unwrap();
    let e = Event::Message(b.id, Topic::Consensus, Bytes::from_static(b"after"));
    eventually("traffic flows again", || h.rec.has(&e)).await;
    a.shutdown().await;
    b.svc.shutdown().await;
}

/// A panic in `on_peer_connected` must not leave a dead entry in the peer
/// table (it would hold a slot forever and refuse the peer as a duplicate).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handler_panic_on_connect_does_not_leak_the_peer_slot() {
    let (a, h) = start_fragile(1, vec![]).await;
    h.panic_on_connect.store(true, Ordering::SeqCst);

    let p = raw_connect(a.local_addr(), 80).await.unwrap();
    let p_id = p.id;
    eventually("handler was told", || h.rec.has(&Event::Connected(p_id))).await;
    drop(p);
    eventually("closed connection leaves the peer table", || a.peers().is_empty()).await;

    let again = raw_connect(a.local_addr(), 80).await.expect("not refused as a duplicate");
    eventually("same identity reconnects", || a.peers() == vec![again.id]).await;
    a.shutdown().await;
}
