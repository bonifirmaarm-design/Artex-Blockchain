//! Handshake state machine over `tokio::io::duplex`, including active
//! man-in-the-middle attacks.

use super::{CHAIN, identity, key, within};
use crate::cipher::{CipherError, SessionKeys};
use crate::handshake::{
    AUTH_FRAME_LEN, Established, FLIGHT2_LEN, HELLO_LEN, HandshakeError, Hello, LocalIdentity,
    PROTOCOL_VERSION, initiate, offload, peer_id_of, respond, transcript,
};
use crate::wire::{
    Frame, WireError, open_frame, parse_frame, read_body, read_len, read_plain_exact,
    read_sealed_exact, seal_frame, seal_message, write_plain,
};
use artex_crypto::{HYBRID_CIPHERTEXT_LEN, KemCiphertext, KemKeypair};
use artex_interfaces::Topic;
use artex_primitives::Bytes;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, duplex};

type HsResult = Result<Established, HandshakeError>;

const BUF: usize = 1 << 16;

async fn run_initiator(mut s: DuplexStream, local: LocalIdentity) -> HsResult {
    let res = initiate(&mut s, &local).await;
    drop(s); // make sure the other side sees EOF if we failed
    res
}

async fn run_responder(mut s: DuplexStream, local: LocalIdentity) -> HsResult {
    let res = respond(&mut s, &local).await;
    drop(s);
    res
}

/// Honest pipe between the two sides.
async fn pair(i: LocalIdentity, r: LocalIdentity) -> (HsResult, HsResult) {
    let (a, b) = duplex(BUF);
    within("handshake", async { tokio::join!(run_initiator(a, i), run_responder(b, r)) }).await
}

/// Forward length-prefixed messages, letting `tamper` edit message `n`.
async fn pump<R, W>(mut r: R, mut w: W, mut tamper: impl FnMut(usize, &mut Vec<u8>))
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut n = 0;
    loop {
        let Ok(len) = read_len(&mut r).await else { break };
        let Ok(mut body) = read_body(&mut r, len).await else { break };
        tamper(n, &mut body);
        let mut out = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        out.extend_from_slice(&body);
        if w.write_all(&out).await.is_err() {
            break;
        }
        n += 1;
    }
    let _ = w.shutdown().await;
}

/// Run a handshake through a tampering relay.
///
/// Initiator → responder messages: 0 = Hello_I, 1 = ct_I, 2 = sealed sig_I.
/// Responder → initiator messages: 0 = Hello_R ‖ ct_R, 1 = sealed sig_R.
async fn through_relay(
    i: LocalIdentity,
    r: LocalIdentity,
    i_to_r: impl FnMut(usize, &mut Vec<u8>),
    r_to_i: impl FnMut(usize, &mut Vec<u8>),
) -> (HsResult, HsResult) {
    let (a, mi) = duplex(BUF);
    let (mr, b) = duplex(BUF);
    let (mi_r, mi_w) = tokio::io::split(mi);
    let (mr_r, mr_w) = tokio::io::split(mr);
    within("relayed handshake", async {
        let (ri, rr, (), ()) = tokio::join!(
            run_initiator(a, i),
            run_responder(b, r),
            pump(mi_r, mr_w, i_to_r),
            pump(mr_r, mi_w, r_to_i),
        );
        (ri, rr)
    })
    .await
}

fn no_tamper(_: usize, _: &mut Vec<u8>) {}

fn is_auth_failure(e: &HandshakeError) -> bool {
    matches!(
        e,
        HandshakeError::BadSignature
            | HandshakeError::Wire(WireError::Cipher(CipherError::Decrypt))
    )
}

#[track_caller]
fn assert_auth_failure(res: &HsResult) {
    match res {
        Err(e) => assert!(is_auth_failure(e), "expected an authentication failure, got {e:?}"),
        Ok(_) => panic!("handshake unexpectedly succeeded"),
    }
}

/// Send a frame from one established session to the other.
fn transfer(from: &mut Established, to: &mut Established, topic: Topic, msg: &[u8]) -> Frame {
    let wire = seal_message(&mut from.session.send, topic, msg).unwrap();
    let header: [u8; 4] = wire[..4].try_into().unwrap();
    parse_frame(open_frame(&mut to.session.recv, header, wire[4..].to_vec()).unwrap()).unwrap()
}

#[tokio::test]
async fn handshake_succeeds_and_sessions_interoperate() {
    let (alice, bob) = (identity(1), identity(2));
    let (alice_id, bob_id) = (alice.peer_id(), bob.peer_id());
    let (ri, rr) = pair(alice, bob).await;
    let (mut ini, mut res) = (ri.unwrap(), rr.unwrap());

    assert_eq!(ini.peer_id, bob_id);
    assert_eq!(res.peer_id, alice_id);
    assert_eq!(ini.peer_key, key(2).public_key());
    assert_eq!(res.peer_key, key(1).public_key());
    assert_eq!(peer_id_of(&res.peer_key), alice_id);
    assert_eq!(ini.transcript, res.transcript);

    // Counter 0 of each direction carried the signatures.
    assert_eq!(ini.session.send.counter(), 1);
    assert_eq!(ini.session.recv.counter(), 1);
    assert_eq!(res.session.send.counter(), 1);
    assert_eq!(res.session.recv.counter(), 1);

    for topic in [Topic::Transactions, Topic::Consensus, Topic::Sync] {
        let got = transfer(&mut ini, &mut res, topic, b"to bob");
        assert_eq!(got, Frame::Message(topic, Bytes::from_static(b"to bob")));
        let got = transfer(&mut res, &mut ini, topic, b"to alice");
        assert_eq!(got, Frame::Message(topic, Bytes::from_static(b"to alice")));
    }
    assert_eq!(ini.session.send.counter(), 4);
    assert_eq!(res.session.recv.counter(), 4);
}

#[tokio::test]
async fn every_handshake_has_fresh_keys() {
    let (r1, _) = pair(identity(1), identity(2)).await;
    let (r2, _) = pair(identity(1), identity(2)).await;
    let (mut s1, mut s2) = (r1.unwrap(), r2.unwrap());
    assert_ne!(s1.transcript, s2.transcript);
    // The same plaintext at the same counter encrypts differently.
    let a = seal_message(&mut s1.session.send, Topic::Sync, b"same").unwrap();
    let b = seal_message(&mut s2.session.send, Topic::Sync, b"same").unwrap();
    assert_ne!(a, b);
}

#[tokio::test]
async fn frames_of_one_session_are_ordered_and_not_replayable() {
    let (ri, rr) = pair(identity(1), identity(2)).await;
    let (mut ini, mut res) = (ri.unwrap(), rr.unwrap());
    let f1 = seal_message(&mut ini.session.send, Topic::Consensus, b"one").unwrap();
    let f2 = seal_message(&mut ini.session.send, Topic::Consensus, b"two").unwrap();
    let open = |res: &mut Established, f: &[u8]| {
        open_frame(&mut res.session.recv, f[..4].try_into().unwrap(), f[4..].to_vec())
    };
    // Reordered: fails.
    assert!(matches!(open(&mut res, &f2), Err(WireError::Cipher(CipherError::Decrypt))));
    assert!(open(&mut res, &f1).is_ok());
    // Replayed: fails.
    assert!(open(&mut res, &f1).is_err());
    assert!(open(&mut res, &f2).is_ok());

    // Keys are directional: a frame reflected back to its sender does not
    // open, even at the counter the sender expects next.
    let (ri, rr) = pair(identity(1), identity(2)).await;
    let (_, mut res) = (ri.unwrap(), rr.unwrap());
    assert_eq!(res.session.send.counter(), res.session.recv.counter());
    let own = seal_message(&mut res.session.send, Topic::Consensus, b"x").unwrap();
    assert!(open(&mut res, &own).is_err());
}

#[tokio::test]
async fn wrong_chain_id_is_rejected() {
    let alice = LocalIdentity::new(key(1), CHAIN + 1);
    let (ri, rr) = pair(alice, identity(2)).await;
    assert!(matches!(
        rr,
        Err(HandshakeError::ChainId { ours: CHAIN, theirs }) if theirs == CHAIN + 1
    ));
    assert!(ri.is_err(), "the responder never answers a foreign chain");

    // The initiator checks the responder's chain id as well.
    let bob = LocalIdentity::new(key(2), CHAIN + 1);
    let (ri, _) = pair(identity(1), bob).await;
    assert!(ri.is_err());
}

#[tokio::test]
async fn wrong_version_or_magic_is_rejected() {
    let bump_version = |n: usize, m: &mut Vec<u8>| {
        if n == 0 {
            m[4..6].copy_from_slice(&(PROTOCOL_VERSION + 1).to_be_bytes());
        }
    };
    let (ri, rr) = through_relay(identity(1), identity(2), bump_version, no_tamper).await;
    assert!(matches!(rr, Err(HandshakeError::Version(v)) if v == PROTOCOL_VERSION + 1));
    assert!(ri.is_err());

    let (ri, rr) = through_relay(identity(1), identity(2), no_tamper, bump_version).await;
    assert!(matches!(ri, Err(HandshakeError::Version(_))));
    assert!(rr.is_err());

    let bad_magic = |n: usize, m: &mut Vec<u8>| {
        if n == 0 {
            m[0] = b'X';
        }
    };
    let (_, rr) = through_relay(identity(1), identity(2), bad_magic, no_tamper).await;
    assert!(matches!(rr, Err(HandshakeError::BadMagic)));
}

#[tokio::test]
async fn self_connection_is_rejected() {
    let (ri, rr) = pair(identity(1), identity(1)).await;
    assert!(matches!(rr, Err(HandshakeError::SelfConnection)));
    assert!(ri.is_err());

    // Reflection: a relay echoes the initiator's own Hello back to it.
    let saved = Arc::new(Mutex::new(Vec::new()));
    let save = {
        let saved = saved.clone();
        move |n: usize, m: &mut Vec<u8>| {
            if n == 0 {
                *saved.lock().unwrap() = m.clone();
            }
        }
    };
    let reflect = move |n: usize, m: &mut Vec<u8>| {
        if n == 0 {
            m[..HELLO_LEN].copy_from_slice(&saved.lock().unwrap());
        }
    };
    let (ri, _) = through_relay(identity(1), identity(2), save, reflect).await;
    assert!(matches!(ri, Err(HandshakeError::SelfConnection)));
}

#[tokio::test]
async fn tampered_initiator_hello_fails_authentication() {
    // Node key, KEM key (ML-KEM part and X25519 part) and nonce.
    let node_key_at = 14 + 100;
    let kem_at = 14 + artex_crypto::PUBLIC_KEY_LEN + 3;
    let x25519_at = 14 + artex_crypto::PUBLIC_KEY_LEN + artex_crypto::HYBRID_PUBLIC_KEY_LEN - 5;
    for pos in [node_key_at, kem_at, x25519_at, HELLO_LEN - 1] {
        let flip = move |n: usize, m: &mut Vec<u8>| {
            if n == 0 {
                m[pos] ^= 0x01;
            }
        };
        let (ri, rr) = through_relay(identity(1), identity(2), flip, no_tamper).await;
        assert!(ri.is_err(), "pos {pos}");
        // A flipped ML-KEM coefficient may already fail key validation.
        match rr {
            Err(HandshakeError::Crypto(_)) if pos == kem_at => {}
            other => assert_auth_failure(&other),
        }
    }
}

#[tokio::test]
async fn tampered_responder_hello_fails_authentication() {
    let x25519_at = 14 + artex_crypto::PUBLIC_KEY_LEN + artex_crypto::HYBRID_PUBLIC_KEY_LEN - 5;
    for pos in [20, x25519_at, HELLO_LEN - 1] {
        let flip = move |n: usize, m: &mut Vec<u8>| {
            if n == 0 {
                m[pos] ^= 0x01;
            }
        };
        let (ri, rr) = through_relay(identity(1), identity(2), no_tamper, flip).await;
        assert!(ri.is_err(), "pos {pos}");
        // The initiator derived other keys, so its signature frame does not
        // open on the responder's side.
        assert_auth_failure(&rr);
    }
}

#[tokio::test]
async fn tampered_ciphertexts_fail() {
    // ct_R: ML-KEM part and X25519 part.
    for pos in [HELLO_LEN + 7, FLIGHT2_LEN - 2] {
        let flip = move |n: usize, m: &mut Vec<u8>| {
            if n == 0 {
                m[pos] ^= 0x10;
            }
        };
        let (ri, rr) = through_relay(identity(1), identity(2), no_tamper, flip).await;
        assert!(ri.is_err() && rr.is_err(), "ct_R pos {pos}");
        if let Err(e) = &rr {
            assert!(is_auth_failure(e), "{e:?}");
        }
    }
    // ct_I.
    for pos in [7, HYBRID_CIPHERTEXT_LEN - 2] {
        let flip = move |n: usize, m: &mut Vec<u8>| {
            if n == 1 {
                m[pos] ^= 0x10;
            }
        };
        let (ri, rr) = through_relay(identity(1), identity(2), flip, no_tamper).await;
        assert!(ri.is_err() && rr.is_err(), "ct_I pos {pos}");
        match &rr {
            Err(HandshakeError::Crypto(_)) => {} // low-order X25519 point
            other => assert_auth_failure(other),
        }
    }
}

#[tokio::test]
async fn flipped_bit_in_signature_frame_fails_decryption() {
    let flip = |n: usize, m: &mut Vec<u8>| {
        if n == 2 {
            m[100] ^= 0x01;
        }
    };
    let (ri, rr) = through_relay(identity(1), identity(2), flip, no_tamper).await;
    assert!(matches!(rr, Err(HandshakeError::Wire(WireError::Cipher(CipherError::Decrypt)))));
    assert!(ri.is_err());

    let flip = |n: usize, m: &mut Vec<u8>| {
        if n == 1 {
            m[AUTH_FRAME_LEN - 1] ^= 0x01; // inside the tag
        }
    };
    let (ri, rr) = through_relay(identity(1), identity(2), no_tamper, flip).await;
    assert!(matches!(ri, Err(HandshakeError::Wire(WireError::Cipher(CipherError::Decrypt)))));
    // The responder finished its part; the initiator rejects the session.
    assert!(rr.is_ok());
}

#[tokio::test]
async fn mitm_swapping_one_kem_key_fails() {
    let eve = KemKeypair::from_seed(&[0xee; artex_crypto::KEM_SEED_LEN]);
    let eve_pk = eve.public_key();
    let swap = move |n: usize, m: &mut Vec<u8>| {
        if n == 0 {
            let mut hello = Hello::decode(m).unwrap();
            hello.kem_key = eve_pk.clone();
            *m = hello.encode();
        }
    };
    let (ri, rr) = through_relay(identity(1), identity(2), swap, no_tamper).await;
    assert!(ri.is_err());
    assert_auth_failure(&rr);
}

/// The strongest active attacker: substitutes its own ephemeral KEM keys in
/// both Hellos, terminates both key exchanges, and re-encrypts the
/// initiator's signature for the responder. It does learn both legs' keys,
/// but the responder still rejects the session because the initiator signed
/// a different transcript.
#[tokio::test]
async fn full_mitm_with_key_substitution_fails_signature_check() {
    let (alice, bob) = (identity(1), identity(2));
    let (a, mut to_alice) = duplex(BUF);
    let (mut to_bob, b) = duplex(BUF);

    let mitm = async move {
        // Flight 1: replace Alice's ephemeral key.
        let hello_i_bytes = read_plain_exact(&mut to_alice, HELLO_LEN).await.unwrap();
        let hello_i = Hello::decode(&hello_i_bytes).unwrap();
        let m1 = KemKeypair::generate().unwrap();
        let mut forged_i = hello_i.clone();
        forged_i.kem_key = m1.public_key();
        let forged_i_bytes = forged_i.encode();
        write_plain(&mut to_bob, &forged_i_bytes).await.unwrap();

        // Flight 2: terminate Bob's KEM, replace his ephemeral key.
        let flight2 = read_plain_exact(&mut to_bob, FLIGHT2_LEN).await.unwrap();
        let hello_r_bytes = flight2[..HELLO_LEN].to_vec();
        let hello_r = Hello::decode(&hello_r_bytes).unwrap();
        let ct_r = KemCiphertext::from_bytes(&flight2[HELLO_LEN..]).unwrap();
        let ss_r_bob_leg = m1.decapsulate(&ct_r).unwrap();
        let m2 = KemKeypair::generate().unwrap();
        let mut forged_r = hello_r.clone();
        forged_r.kem_key = m2.public_key();
        let forged_r_bytes = forged_r.encode();
        let (ct_r_alice_leg, ss_r_alice_leg) = hello_i.kem_key.encapsulate().unwrap();
        let mut forged_flight2 = forged_r_bytes.clone();
        forged_flight2.extend_from_slice(ct_r_alice_leg.as_bytes());
        write_plain(&mut to_alice, &forged_flight2).await.unwrap();

        // Flight 3: terminate Alice's KEM, decrypt her signature.
        let ct_i_bytes = read_plain_exact(&mut to_alice, HYBRID_CIPHERTEXT_LEN).await.unwrap();
        let ct_i = KemCiphertext::from_bytes(&ct_i_bytes).unwrap();
        let ss_i_alice_leg = m2.decapsulate(&ct_i).unwrap();
        let t_alice = transcript(&hello_i_bytes, &forged_r_bytes, &ct_i, &ct_r_alice_leg);
        let mut alice_leg = SessionKeys::derive(&t_alice, &ss_i_alice_leg, &ss_r_alice_leg)
            .unwrap()
            .responder_session();
        let sig_i = read_sealed_exact(&mut to_alice, &mut alice_leg.recv, AUTH_FRAME_LEN)
            .await
            .expect("the MITM really holds Alice's session keys");

        // Re-encrypt Alice's signature towards Bob on Bob's leg.
        let (ct_i_bob_leg, ss_i_bob_leg) = hello_r.kem_key.encapsulate().unwrap();
        let t_bob = transcript(&forged_i_bytes, &hello_r_bytes, &ct_i_bob_leg, &ct_r);
        let mut bob_leg =
            SessionKeys::derive(&t_bob, &ss_i_bob_leg, &ss_r_bob_leg).unwrap().initiator_session();
        write_plain(&mut to_bob, ct_i_bob_leg.as_bytes()).await.unwrap();
        let frame = seal_frame(&mut bob_leg.send, &[&sig_i]).unwrap();
        to_bob.write_all(&frame).await.unwrap();
        // Hang up on Alice; keep Bob's side open until he decides.
        drop(to_alice);
        let mut sink = Vec::new();
        let _ = tokio::io::AsyncReadExt::read_to_end(&mut to_bob, &mut sink).await;
        assert_ne!(t_alice, t_bob);
    };

    let (ri, rr, ()) = within("mitm", async {
        tokio::join!(run_initiator(a, alice), run_responder(b, bob), mitm)
    })
    .await;
    assert!(matches!(rr, Err(HandshakeError::BadSignature)), "{rr:?}");
    assert!(ri.is_err());
}

#[tokio::test]
async fn impostor_claiming_another_identity_fails() {
    // Eve presents Alice's node key but can only sign with her own.
    let eve_as_alice = LocalIdentity::impostor(key(66), key(1).public_key(), CHAIN);
    let (ri, rr) = pair(eve_as_alice, identity(2)).await;
    assert!(matches!(rr, Err(HandshakeError::BadSignature)), "{rr:?}");
    assert!(ri.is_err());

    // Same as a responder.
    let eve_as_bob = LocalIdentity::impostor(key(66), key(2).public_key(), CHAIN);
    let (ri, rr) = pair(identity(1), eve_as_bob).await;
    assert!(matches!(ri, Err(HandshakeError::BadSignature)), "{ri:?}");
    // The impostor responder "succeeds" locally but the session is unusable:
    // the initiator rejected it.
    assert!(rr.is_ok());
}

#[tokio::test]
async fn oversize_hello_is_rejected_before_reading_the_body() {
    for len in [HELLO_LEN + 1, usize::try_from(u32::MAX).unwrap()] {
        let (mut a, b) = duplex(BUF);
        // Only the prefix is sent; the responder must not wait for a body.
        a.write_all(&u32::try_from(len).unwrap().to_be_bytes()).await.unwrap();
        let rr = within("oversize", run_responder(b, identity(2))).await;
        assert!(matches!(rr, Err(HandshakeError::Wire(WireError::Oversize(l))) if l == len));
    }

    // A responder sending an oversize flight 2.
    let (a, mut b) = duplex(BUF);
    let initiator = tokio::spawn(run_initiator(a, identity(1)));
    let _ = read_plain_exact(&mut b, HELLO_LEN).await.unwrap();
    b.write_all(&u32::try_from(FLIGHT2_LEN + 1).unwrap().to_be_bytes()).await.unwrap();
    let ri = within("oversize flight 2", initiator).await.unwrap();
    assert!(matches!(ri, Err(HandshakeError::Wire(WireError::Oversize(_)))));
}

#[tokio::test]
async fn garbage_and_truncated_hellos_are_rejected() {
    // Random bytes of the right length.
    let mut junk = vec![0u8; HELLO_LEN];
    getrandom::fill(&mut junk).unwrap();
    junk[0] = 0;
    let (mut a, b) = duplex(BUF);
    write_plain(&mut a, &junk).await.unwrap();
    assert!(matches!(run_responder(b, identity(2)).await, Err(HandshakeError::BadMagic)));

    // Valid header, invalid ML-KEM key (coefficients >= q).
    let kem = KemKeypair::generate().unwrap();
    let mut hello = Hello {
        version: PROTOCOL_VERSION,
        chain_id: CHAIN,
        node_key: key(1).public_key(),
        kem_key: kem.public_key(),
        nonce: [1; 32],
    }
    .encode();
    let kem_at = 14 + artex_crypto::PUBLIC_KEY_LEN;
    hello[kem_at..kem_at + 1000].fill(0xff);
    let (mut a, b) = duplex(BUF);
    write_plain(&mut a, &hello).await.unwrap();
    assert!(matches!(run_responder(b, identity(2)).await, Err(HandshakeError::Crypto(_))));

    // Too short.
    let (mut a, b) = duplex(BUF);
    write_plain(&mut a, &[0u8; 10]).await.unwrap();
    assert!(matches!(run_responder(b, identity(2)).await, Err(HandshakeError::Wire(_))));

    // Truncated: correct prefix, half a body, then EOF.
    let (mut a, b) = duplex(BUF);
    a.write_all(&u32::try_from(HELLO_LEN).unwrap().to_be_bytes()).await.unwrap();
    a.write_all(&junk[..HELLO_LEN / 2]).await.unwrap();
    drop(a);
    assert!(matches!(
        run_responder(b, identity(2)).await,
        Err(HandshakeError::Wire(WireError::Io(_)))
    ));
}

#[tokio::test]
async fn recorded_handshake_cannot_be_replayed() {
    // Record everything an honest initiator sends.
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let record = {
        let recorded = recorded.clone();
        move |_: usize, m: &mut Vec<u8>| recorded.lock().unwrap().push(m.clone())
    };
    let (ri, rr) = through_relay(identity(1), identity(2), record, no_tamper).await;
    assert!(ri.is_ok() && rr.is_ok());
    let messages = recorded.lock().unwrap().clone();
    assert_eq!(messages.len(), 3);

    // Replay it to a fresh responder with the same identity.
    let (mut a, b) = duplex(BUF);
    for m in &messages {
        write_plain(&mut a, m).await.unwrap();
    }
    let rr = within("replay", run_responder(b, identity(2))).await;
    assert_auth_failure(&rr);
}

#[tokio::test]
async fn hello_roundtrip_and_strict_length() {
    let kem = KemKeypair::generate().unwrap();
    let hello = Hello {
        version: PROTOCOL_VERSION,
        chain_id: CHAIN,
        node_key: key(3).public_key(),
        kem_key: kem.public_key(),
        nonce: [9; 32],
    };
    let bytes = hello.encode();
    assert_eq!(bytes.len(), HELLO_LEN);
    assert_eq!(Hello::decode(&bytes).unwrap(), hello);
    assert!(Hello::decode(&bytes[1..]).is_err());
    let mut longer = bytes.clone();
    longer.push(0);
    assert!(Hello::decode(&longer).is_err());
}

/// Handshake crypto runs on the blocking pool, not on the thread that
/// drives the connection, and a panic there is contained.
#[tokio::test]
async fn crypto_runs_on_the_blocking_pool() {
    let caller = std::thread::current().id();
    let worker = offload(|| Ok(std::thread::current().id())).await.unwrap();
    assert_ne!(caller, worker);
    let panicked: Result<(), _> = offload(|| panic!("bug in the crypto")).await;
    assert!(matches!(panicked, Err(HandshakeError::Worker)));
    // A full handshake still works on a single-threaded runtime.
    let (ri, rr) = pair(identity(1), identity(2)).await;
    assert_eq!(ri.unwrap().transcript, rr.unwrap().transcript);
}
