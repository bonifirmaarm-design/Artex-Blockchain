//! Peer policy over real sockets: expected bootstrap identities, priority
//! peers, configurable per-host limits and exemptions, the per-host
//! handshake rate, the global outbound budget, reputation and bans.
//!
//! Distinct remote hosts are simulated by binding client sockets to
//! `127.0.0.2`, `127.0.0.3`, … (any `127.0.0.0/8` address works on Linux).

use super::tcp::{
    Event, Node, config, connect_from, eventually, free_addrs, localhost, raw_connect,
    raw_connect_from, start,
};
use super::{identity, key, within};
use crate::handshake::respond;
use crate::peer_id_of;
use crate::wire::seal_message;
use artex_interfaces::{Misbehaviour, Network, PeerId, Topic};
use artex_primitives::Bytes;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{Instant, sleep, sleep_until};

const ATTACKER: [u8; 4] = [127, 0, 0, 2];
const HONEST: [u8; 4] = [127, 0, 0, 3];
const OTHER: [u8; 4] = [127, 0, 0, 4];

fn id(seed: u8) -> PeerId {
    peer_id_of(&key(seed).public_key())
}

/// Whoever answers at a bootstrap address with an expected identity, even a
/// genuine Artex node, is dropped unless it is that identity; the address
/// keeps being dialed with backoff until the right peer answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bootstrap_address_with_the_wrong_identity_is_never_admitted() {
    let [x] = free_addrs();
    let impostor = TcpListener::bind(x).await.unwrap();
    let (attempts, admitted) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    // A complete, honest responder for identity 3 (not the one expected).
    let fake = tokio::spawn({
        let (attempts, admitted) = (attempts.clone(), admitted.clone());
        async move {
            let local = identity(3);
            while let Ok((mut s, _)) = impostor.accept().await {
                attempts.fetch_add(1, Ordering::SeqCst);
                if respond(&mut s, &local).await.is_ok() {
                    admitted.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
    });

    // Listed only in `bootstrap_peer_ids`: dialed all the same.
    let mut cfg = config(localhost(), vec![]);
    cfg.bootstrap_peer_ids.insert(x, id(2));
    let a = start(1, cfg).await;
    eventually("the address is redialed", || attempts.load(Ordering::SeqCst) >= 3).await;
    assert_eq!(admitted.load(Ordering::SeqCst), 0, "a hangs up before authenticating it");
    assert!(a.svc.peers().is_empty() && a.rec.events().is_empty());
    fake.abort();
    let _ = fake.await;

    let b = start(2, config(x, vec![])).await;
    eventually("a reaches the expected peer", || {
        a.svc.peers() == vec![b.id] && a.rec.believes_connected(b.id)
    })
    .await;
    for n in [&a, &b] {
        n.svc.shutdown().await;
    }
}

/// Priority peers (validators) are admitted beyond `max_peers` and the
/// per-host limit, and their known addresses are always redialed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn priority_peers_have_reserved_slots_and_are_redialed() {
    let [addr_v] = free_addrs();
    let (v_id, p_seed, promoted_seed) = (id(2), 120, 122);
    let mut cfg = config(localhost(), vec![]);
    cfg.max_peers = 1;
    cfg.max_inbound_per_host = 1;
    cfg.priority_peers = [v_id, id(p_seed)].into();
    cfg.bootstrap_peer_ids.insert(addr_v, v_id);
    let a = start(1, cfg).await;

    // A regular peer takes the only regular slot and its host's share.
    let regular = raw_connect_from(ATTACKER, a.addr, 121).await.unwrap();
    eventually("regular peer admitted", || a.svc.peers() == vec![regular.id]).await;
    assert!(raw_connect_from(HONEST, a.addr, promoted_seed).await.is_err(), "the node is full");

    // A priority peer still gets in, from the very same host.
    let p = within("priority handshake", raw_connect_from(ATTACKER, a.addr, p_seed)).await;
    let p = p.expect("priority peers bypass max_peers and the per-host limit");
    eventually("priority peer admitted", || a.svc.peers().contains(&p.id)).await;

    // The priority bootstrap peer is dialed even though the node is full.
    let v = start(2, config(addr_v, vec![])).await;
    eventually("a dials its validator", || a.svc.peers().contains(&v_id)).await;
    assert_eq!(a.svc.peers().len(), 3);

    // It is redialed after a restart, with the regular slot still taken.
    v.svc.shutdown().await;
    drop(v);
    eventually("a sees v leave", || a.rec.has(&Event::Disconnected(v_id))).await;
    let v = start(2, config(addr_v, vec![])).await;
    eventually("a redials v", || {
        a.svc.peers().contains(&v_id) && a.rec.count(&Event::Connected(v_id)) == 2
    })
    .await;

    // The set can change at run time (a new validator set).
    a.svc.set_priority_peers([v_id, id(p_seed), id(promoted_seed)]);
    let promoted = raw_connect_from(HONEST, a.addr, promoted_seed).await;
    let promoted = promoted.expect("promoted at run time");
    eventually("promoted peer admitted", || a.svc.peers().contains(&promoted.id)).await;
    assert_eq!(a.svc.peers().len(), 4);
    for n in [&a, &v] {
        n.svc.shutdown().await;
    }
}

/// The per-host limits are configuration, and the loopback exemption is an
/// explicit list that can be changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_host_limits_and_exemptions_are_configurable() {
    let mut cfg = config(localhost(), vec![]);
    cfg.max_inbound_per_host = 1;
    cfg.max_pending_handshakes_per_host = 1;
    cfg.host_limit_exempt = [IpAddr::from(ATTACKER)].into();
    let a = start(1, cfg).await;

    // 127.0.0.1 is no longer exempt: one connection only.
    let first = raw_connect(a.addr, 130).await.unwrap();
    eventually("first admitted", || a.svc.peers() == vec![first.id]).await;
    assert!(raw_connect(a.addr, 131).await.is_err(), "loopback is limited like any host");

    // The exempt address is not limited.
    let mut exempt = Vec::new();
    for seed in 132..136 {
        exempt.push(raw_connect_from(ATTACKER, a.addr, seed).await.unwrap());
    }
    eventually("exempt peers admitted", || a.svc.peers().len() == 5).await;

    // One handshake in progress per host: a silent connection blocks the
    // next one from its host only.
    let _silent = connect_from(HONEST, a.addr).await.unwrap();
    sleep(Duration::from_millis(100)).await;
    assert!(raw_connect_from(HONEST, a.addr, 137).await.is_err());
    let other = raw_connect_from(OTHER, a.addr, 138).await.expect("another host");
    eventually("other host admitted", || a.svc.peers().contains(&other.id)).await;
    a.svc.shutdown().await;
}

/// A host that opens connections faster than its handshake rate is cut off
/// before any handshake work, and recovers as its bucket refills.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn handshake_rate_is_limited_per_host() {
    let mut cfg = config(localhost(), vec![]);
    cfg.handshake_burst_per_host = 2;
    cfg.handshakes_per_host_per_minute = 60;
    let a = start(1, cfg).await;
    let started = Instant::now();
    let mut kept = Vec::new();
    for seed in [140, 141] {
        kept.push(raw_connect_from(ATTACKER, a.addr, seed).await.unwrap());
    }

    // Closed without a word, and a refusal costs the host nothing more.
    let mut s = connect_from(ATTACKER, a.addr).await.unwrap();
    let mut buf = [0u8; 1];
    let n = within("rate-limited connection closed", s.read(&mut buf)).await.unwrap_or(0);
    assert_eq!(n, 0);
    assert!(raw_connect_from(ATTACKER, a.addr, 142).await.is_err());
    kept.push(raw_connect_from(HONEST, a.addr, 143).await.expect("other hosts are unaffected"));

    // 60 per minute: one more after a second (but not two before two).
    sleep_until(started + Duration::from_millis(1_500)).await;
    kept.push(raw_connect_from(ATTACKER, a.addr, 144).await.expect("bucket refilled"));
    assert!(raw_connect_from(ATTACKER, a.addr, 145).await.is_err());
    let ids: Vec<PeerId> = kept.iter().map(|p| p.id).collect();
    eventually("all admitted", || ids.iter().all(|id| a.svc.peers().contains(id))).await;
    a.svc.shutdown().await;
}

const MSG: usize = 64 * 1024;

/// Push gossip at `peer` until its socket is stuck and the queue stops
/// draining, i.e. until `stuck` holds after a pause.
async fn stall(a: &Node, peer: PeerId, stuck: impl Fn() -> bool) {
    let tx = Bytes::from(vec![7u8; MSG]);
    within("peer stalls", async {
        loop {
            for _ in 0..32 {
                assert_eq!(a.svc.send(peer, Topic::Transactions, tx.clone()), Ok(()));
            }
            sleep(Duration::from_millis(50)).await;
            if stuck() {
                break;
            }
        }
    })
    .await;
}

/// All outbound queues together stay within `max_queue_bytes_total`; when
/// a message other than gossip needs room, the slowest peer goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn global_outbound_budget_disconnects_the_slowest_peer() {
    const PER_PEER: usize = 1024 * 1024;
    const TOTAL: usize = PER_PEER + PER_PEER / 2;
    let mut cfg = config(localhost(), vec![]);
    cfg.idle_timeout = Duration::from_secs(30); // the raw peers stay silent
    cfg.max_queue_bytes_per_peer = PER_PEER;
    cfg.max_queue_bytes_total = TOTAL;
    let a = start(1, cfg).await;
    let b = start(2, config(localhost(), vec![a.addr])).await;
    // Two peers that never read.
    let s1 = raw_connect(a.addr, 150).await.unwrap();
    let s2 = raw_connect(a.addr, 151).await.unwrap();
    eventually("all connected", || a.svc.peers().len() == 3).await;

    stall(&a, s1.id, || a.svc.queued_bytes(&s1.id) > PER_PEER - MSG).await;
    // s2 only gets what is left of the global budget.
    stall(&a, s2.id, || a.svc.queued_bytes(&s2.id) > 0 && a.svc.outbound_bytes() > TOTAL - MSG)
        .await;
    assert!(a.svc.outbound_bytes() <= TOTAL);
    assert!(a.svc.queued_bytes(&s2.id) < PER_PEER / 2 + MSG);
    assert_eq!(a.svc.peers().len(), 3, "gossip that does not fit disconnects nobody");

    // A vote for the healthy peer needs room: s1, furthest behind, goes.
    let vote = Bytes::from_static(b"vote");
    a.svc.send(b.id, Topic::Consensus, vote.clone()).unwrap();
    eventually("s1 disconnected", || a.rec.has(&Event::Disconnected(s1.id))).await;
    let e = Event::Message(a.id, Topic::Consensus, vote);
    eventually("vote delivered", || b.rec.has(&e)).await;
    let peers = a.svc.peers();
    assert!(peers.contains(&s2.id) && peers.contains(&b.id));
    assert!(a.svc.outbound_bytes() < TOTAL / 2);
    drop((s1, s2));
    for n in [&a, &b] {
        n.svc.shutdown().await;
    }
}

/// A banned peer is disconnected; its identity (from any host) and its host
/// (with any identity) are refused until the ban ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn banned_peer_and_host_are_refused_until_the_ban_ends() {
    let a = start(1, config(localhost(), vec![])).await;
    let mut p = raw_connect_from(ATTACKER, a.addr, 160).await.unwrap();
    eventually("connected", || a.svc.peers() == vec![p.id]).await;

    let banned_at = Instant::now();
    a.svc.ban(&p.id, Duration::from_secs(2));
    p.expect_closed().await;
    eventually("handler told", || a.rec.has(&Event::Disconnected(p.id))).await;
    assert!(a.svc.is_banned(&p.id));
    assert!(raw_connect_from(ATTACKER, a.addr, 161).await.is_err(), "banned host");
    assert!(raw_connect_from(HONEST, a.addr, 160).await.is_err(), "banned identity");
    let other = raw_connect_from(HONEST, a.addr, 162).await.expect("others are unaffected");
    eventually("other admitted", || a.svc.peers() == vec![other.id]).await;
    assert!(banned_at.elapsed() < Duration::from_millis(1_500), "checked during the ban");

    sleep_until(banned_at + Duration::from_millis(2_100)).await;
    assert!(!a.svc.is_banned(&p.id));
    let back = raw_connect_from(ATTACKER, a.addr, 160).await.expect("the ban has ended");
    eventually("readmitted", || a.svc.peers().contains(&back.id)).await;
    a.svc.shutdown().await;
}

/// Bans apply to our own dials too: a banned bootstrap peer is not
/// admitted again until the ban ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn banned_bootstrap_peer_is_not_readmitted_until_the_ban_ends() {
    let b = start(2, config(localhost(), vec![])).await;
    let a = start(1, config(localhost(), vec![b.addr])).await;
    eventually("connected", || a.svc.peers() == vec![b.id] && b.svc.peers() == vec![a.id]).await;

    let banned_at = Instant::now();
    a.svc.ban(&b.id, Duration::from_secs(2));
    eventually("b sees a leave", || b.rec.has(&Event::Disconnected(a.id))).await;
    // The dial loop keeps trying (backoff ≤ 400 ms) but never completes.
    sleep_until(banned_at + Duration::from_millis(1_200)).await;
    assert!(a.svc.peers().is_empty() && b.svc.peers().is_empty());
    assert_eq!(b.rec.count(&Event::Connected(a.id)), 1);

    eventually("reconnected after the ban", || {
        a.svc.peers() == vec![b.id] && b.rec.count(&Event::Connected(a.id)) == 2
    })
    .await;
    assert!(banned_at.elapsed() >= Duration::from_secs(2));
    for n in [&a, &b] {
        n.svc.shutdown().await;
    }
}

/// Reports from the node and protocol violations seen by the network add
/// up to a ban; priority peers are exempt from automatic bans.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reports_and_protocol_violations_lead_to_a_ban() {
    let a = start(1, config(localhost(), vec![])).await;
    let net: Arc<dyn Network> = a.svc.clone();

    // 25 points per invalid message, banned at 100.
    let mut p = raw_connect_from(ATTACKER, a.addr, 170).await.unwrap();
    eventually("connected", || a.svc.peers() == vec![p.id]).await;
    for _ in 0..3 {
        net.report_peer(&p.id, Misbehaviour::Invalid);
    }
    assert!(a.svc.peers().contains(&p.id) && !a.svc.is_banned(&p.id));
    net.report_peer(&p.id, Misbehaviour::Invalid);
    p.expect_closed().await;
    assert!(a.svc.is_banned(&p.id));
    assert!(raw_connect_from(ATTACKER, a.addr, 171).await.is_err(), "its host is banned too");

    // A forged frame from an authenticated peer counts as invalid: four
    // strikes in quick succession (a fifth if the penalty decayed meanwhile).
    let q_id = id(172);
    let mut strikes = 0;
    while !a.svc.is_banned(&q_id) {
        assert!(strikes < 5, "still not banned after {strikes} strikes");
        let mut q = raw_connect_from(HONEST, a.addr, 172).await.expect("not banned yet");
        let mut frame = seal_message(&mut q.session.send, Topic::Consensus, b"vote").unwrap();
        frame[6] ^= 0x01;
        q.stream.write_all(&frame).await.unwrap();
        q.expect_closed().await;
        eventually("q unregistered", || !a.svc.peers().contains(&q_id)).await;
        strikes += 1;
        assert!(strikes >= 4 || !a.svc.is_banned(&q_id), "banned after {strikes} strikes");
    }
    assert!(raw_connect_from(HONEST, a.addr, 172).await.is_err());

    // Priority peers are never banned by reports (only by `ban`).
    let v_id = id(173);
    a.svc.set_priority_peers([v_id]);
    let v = raw_connect_from(OTHER, a.addr, 173).await.unwrap();
    eventually("validator connected", || a.svc.peers().contains(&v.id)).await;
    net.report_peer(&v_id, Misbehaviour::Malicious);
    sleep(Duration::from_millis(100)).await;
    assert!(a.svc.peers().contains(&v_id) && !a.svc.is_banned(&v_id));
    a.svc.shutdown().await;
}
