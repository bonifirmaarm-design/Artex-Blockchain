//! Post-quantum, mutually authenticated handshake.
//!
//! Four flights, initiator (`I`, the dialer) and responder (`R`):
//!
//! ```text
//! 1. I → R  Hello_I                          (plaintext)
//! 2. R → I  Hello_R ‖ ct_R                   (plaintext)  ct_R = Encap(eph_I) → ss_R
//! 3. I → R  ct_I, AEAD_i2r(sig_I)                         ct_I = Encap(eph_R) → ss_I
//! 4. R → I  AEAD_r2i(sig_R)
//!
//! Hello = "ARTX" ‖ version: u16 ‖ chain_id: u64 ‖ ML-DSA node key ‖
//!         fresh ephemeral hybrid KEM key ‖ 32-byte random nonce
//! T     = SHA3-256("ARTEX-P2P-HANDSHAKE-v1" ‖ Hello_I ‖ Hello_R ‖ ct_I ‖ ct_R)
//! keys  = HKDF-SHA256(salt = T, ikm = ss_I ‖ ss_R) → k_i2r, k_r2i
//! sig_X = ML-DSA.Sign(node key of X, Domain::PeerHandshake,
//!                     "ARTEX-P2P-AUTH-v1" ‖ role_X ‖ T)
//! ```
//!
//! Every field of both Hellos and both ciphertexts is in `T`, `T` is signed
//! by both identities and salts the key derivation, and the signatures travel
//! inside the first AEAD frame of each direction (counter 0). So:
//!
//! * a man in the middle who substitutes any KEM key or ciphertext produces
//!   different transcripts on the two sides, and cannot re-sign them;
//! * a peer that claims someone else's node key cannot produce the signature;
//! * each side proves possession of the session key (key confirmation) and
//!   an identity cannot be "relayed" onto a session the relay cannot decrypt;
//! * a recorded handshake cannot be replayed: the other side's fresh
//!   ephemeral key and nonce change `T` and the shared secrets;
//! * the session keys need both `ss_I` and `ss_R`, i.e. breaking both
//!   ephemeral hybrid ML-KEM-768 + X25519 exchanges; the ephemeral keys are
//!   dropped after the handshake (forward secrecy).
//!
//! The responder checks magic, version, chain id and self-connection before
//! doing any expensive work, and only answers flight 1 if they pass.
//!
//! The expensive work itself (ML-KEM key generation, encapsulation and
//! decapsulation, ML-DSA signing and verification) runs on tokio's blocking
//! thread pool, so that a burst of handshakes cannot stall the async worker
//! threads that carry consensus traffic.

use crate::PeerId;
use crate::cipher::{CipherError, Session, SessionKeys, TAG_LEN};
use crate::wire::{WireError, read_plain_exact, read_sealed_exact, seal_frame};
use artex_crypto::{
    CryptoError, Domain, HYBRID_CIPHERTEXT_LEN, HYBRID_PUBLIC_KEY_LEN, KemCiphertext, KemKeypair,
    KemPublicKey, Keypair, PUBLIC_KEY_LEN, PublicKey, SIGNATURE_LEN, Signature,
};
use sha3::{Digest, Sha3_256};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

/// Version of the wire protocol. Peers must match exactly.
pub const PROTOCOL_VERSION: u16 = 1;

pub(crate) const MAGIC: [u8; 4] = *b"ARTX";
pub(crate) const NONCE_LEN: usize = 32;
/// Encoded length of a Hello.
pub(crate) const HELLO_LEN: usize = 4 + 2 + 8 + PUBLIC_KEY_LEN + HYBRID_PUBLIC_KEY_LEN + NONCE_LEN;
/// Body length of flight 2.
pub(crate) const FLIGHT2_LEN: usize = HELLO_LEN + HYBRID_CIPHERTEXT_LEN;
/// Body length of an encrypted signature frame.
pub(crate) const AUTH_FRAME_LEN: usize = SIGNATURE_LEN + TAG_LEN;

const TRANSCRIPT_LABEL: &[u8] = b"ARTEX-P2P-HANDSHAKE-v1";
const AUTH_LABEL: &[u8] = b"ARTEX-P2P-AUTH-v1";

const OFF_VERSION: usize = 4;
const OFF_CHAIN: usize = OFF_VERSION + 2;
const OFF_NODE_KEY: usize = OFF_CHAIN + 8;
const OFF_KEM_KEY: usize = OFF_NODE_KEY + PUBLIC_KEY_LEN;
const OFF_NONCE: usize = OFF_KEM_KEY + HYBRID_PUBLIC_KEY_LEN;

/// Why a handshake failed.
#[derive(Debug, thiserror::Error)]
pub enum HandshakeError {
    /// Transport or framing failure, including a failed AEAD check of an
    /// authentication frame (which is what most tampering ends in).
    #[error(transparent)]
    Wire(#[from] WireError),
    /// The peer does not speak the Artex protocol.
    #[error("not an Artex peer")]
    BadMagic,
    /// The peer uses another protocol version.
    #[error("unsupported protocol version {0}")]
    Version(u16),
    /// The peer is on another chain.
    #[error("peer is on chain {theirs}, we are on {ours}")]
    ChainId {
        /// Our chain id.
        ours: u64,
        /// The peer's chain id.
        theirs: u64,
    },
    /// The peer presented our own node key.
    #[error("connection to ourselves")]
    SelfConnection,
    /// A key or ciphertext failed to parse, or key generation failed.
    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),
    /// The peer's identity signature over the transcript is invalid.
    #[error("peer signature does not verify")]
    BadSignature,
    /// We refused the peer (duplicate connection, too many peers, …).
    #[error("peer rejected: {0}")]
    Rejected(&'static str),
    /// The handshake did not finish in time.
    #[error("handshake timed out")]
    Timeout,
    /// The blocking task running the handshake crypto failed (the runtime is
    /// shutting down).
    #[error("handshake worker failed")]
    Worker,
}

impl From<CipherError> for HandshakeError {
    fn from(e: CipherError) -> Self {
        Self::Wire(WireError::Cipher(e))
    }
}

/// The side of a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// We dialed.
    Initiator,
    /// We accepted.
    Responder,
}

impl Role {
    fn label(self) -> u8 {
        match self {
            Role::Initiator => 1,
            Role::Responder => 2,
        }
    }
}

/// `PeerId = keccak256(ML-DSA node public key)`.
pub fn peer_id_of(node_key: &PublicKey) -> PeerId {
    PeerId(artex_crypto::keccak256(node_key.as_bytes()))
}

/// Our node identity and the chain we are on.
pub(crate) struct LocalIdentity {
    /// Behind an `Arc`: an expanded ML-DSA-65 key is ~35 KB, too much to
    /// move around inside futures, and the blocking threads that sign
    /// transcripts share it.
    keypair: Arc<Keypair>,
    /// The node key we present. Equal to `keypair.public_key()` except in
    /// tests that forge identities.
    public: PublicKey,
    peer_id: PeerId,
    chain_id: u64,
}

impl LocalIdentity {
    pub(crate) fn new(keypair: Keypair, chain_id: u64) -> Self {
        let public = keypair.public_key();
        let peer_id = peer_id_of(&public);
        Self { keypair: Arc::new(keypair), public, peer_id, chain_id }
    }

    /// Test hook: present `claimed` as our node key while signing with
    /// `keypair` (an impostor).
    #[cfg(test)]
    pub(crate) fn impostor(keypair: Keypair, claimed: PublicKey, chain_id: u64) -> Self {
        let peer_id = peer_id_of(&claimed);
        Self { keypair: Arc::new(keypair), public: claimed, peer_id, chain_id }
    }

    pub(crate) fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Sign the transcript `t` in `role`, on the blocking pool.
    async fn sign_transcript(&self, role: Role, t: [u8; 32]) -> Result<Signature, HandshakeError> {
        let keypair = self.keypair.clone();
        offload(move || Ok(keypair.sign(Domain::PeerHandshake, &auth_message(role, &t))?)).await
    }

    /// Validate a peer's Hello against our own parameters.
    fn check(&self, hello: &Hello) -> Result<PeerId, HandshakeError> {
        if hello.version != PROTOCOL_VERSION {
            return Err(HandshakeError::Version(hello.version));
        }
        if hello.chain_id != self.chain_id {
            return Err(HandshakeError::ChainId { ours: self.chain_id, theirs: hello.chain_id });
        }
        let id = peer_id_of(&hello.node_key);
        if id == self.peer_id {
            return Err(HandshakeError::SelfConnection);
        }
        Ok(id)
    }

    fn hello(&self, kem: &KemKeypair) -> Result<Hello, HandshakeError> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| CryptoError::Rng)?;
        Ok(Hello {
            version: PROTOCOL_VERSION,
            chain_id: self.chain_id,
            node_key: self.public.clone(),
            kem_key: kem.public_key(),
            nonce,
        })
    }
}

/// The first message of each side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Hello {
    pub(crate) version: u16,
    pub(crate) chain_id: u64,
    pub(crate) node_key: PublicKey,
    pub(crate) kem_key: KemPublicKey,
    pub(crate) nonce: [u8; NONCE_LEN],
}

impl Hello {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HELLO_LEN);
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.chain_id.to_be_bytes());
        out.extend_from_slice(self.node_key.as_bytes());
        out.extend_from_slice(self.kem_key.as_bytes());
        out.extend_from_slice(&self.nonce);
        out
    }

    /// Decode and validate the structure (keys are parsed, the ML-KEM key
    /// passes the FIPS 203 modulus check). Semantic checks happen in
    /// [`LocalIdentity::check`].
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, HandshakeError> {
        if bytes.len() != HELLO_LEN {
            return Err(WireError::Malformed("hello length").into());
        }
        let field = |from: usize, to: usize| {
            bytes.get(from..to).ok_or(HandshakeError::Wire(WireError::Malformed("hello")))
        };
        if field(0, OFF_VERSION)? != MAGIC {
            return Err(HandshakeError::BadMagic);
        }
        let version = u16::from_be_bytes(
            field(OFF_VERSION, OFF_CHAIN)?.try_into().map_err(|_| WireError::Malformed("hello"))?,
        );
        let chain_id = u64::from_be_bytes(
            field(OFF_CHAIN, OFF_NODE_KEY)?
                .try_into()
                .map_err(|_| WireError::Malformed("hello"))?,
        );
        let node_key = PublicKey::from_bytes(field(OFF_NODE_KEY, OFF_KEM_KEY)?)?;
        let kem_key = KemPublicKey::from_bytes(field(OFF_KEM_KEY, OFF_NONCE)?)?;
        let nonce =
            field(OFF_NONCE, HELLO_LEN)?.try_into().map_err(|_| WireError::Malformed("hello"))?;
        Ok(Self { version, chain_id, node_key, kem_key, nonce })
    }
}

/// `SHA3-256(label ‖ Hello_I ‖ Hello_R ‖ ct_I ‖ ct_R)`. All parts have fixed
/// lengths, so the concatenation is unambiguous.
pub(crate) fn transcript(
    hello_i: &[u8],
    hello_r: &[u8],
    ct_i: &KemCiphertext,
    ct_r: &KemCiphertext,
) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(TRANSCRIPT_LABEL);
    h.update(hello_i);
    h.update(hello_r);
    h.update(ct_i.as_bytes());
    h.update(ct_r.as_bytes());
    h.finalize().into()
}

/// The message each side signs.
pub(crate) fn auth_message(role: Role, t: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(AUTH_LABEL.len().saturating_add(33));
    m.extend_from_slice(AUTH_LABEL);
    m.push(role.label());
    m.extend_from_slice(t);
    m
}

/// Run CPU-heavy handshake crypto on tokio's blocking pool instead of an
/// async worker thread. A panic in `work` becomes an error, not a crash.
pub(crate) async fn offload<T: Send + 'static>(
    work: impl FnOnce() -> Result<T, HandshakeError> + Send + 'static,
) -> Result<T, HandshakeError> {
    tokio::task::spawn_blocking(work).await.map_err(|_| HandshakeError::Worker)?
}

/// Check the peer's signature over `t` (on the blocking pool); returns the
/// key on success.
async fn verify_peer(
    key: PublicKey,
    role: Role,
    t: [u8; 32],
    plaintext: Vec<u8>,
) -> Result<PublicKey, HandshakeError> {
    offload(move || {
        let sig = Signature::from_bytes(&plaintext).map_err(|_| HandshakeError::BadSignature)?;
        key.verify(Domain::PeerHandshake, &auth_message(role, &t), &sig)
            .map_err(|_| HandshakeError::BadSignature)?;
        Ok(key)
    })
    .await
}

fn plain_message(body: &[u8]) -> Result<Vec<u8>, HandshakeError> {
    let len = u32::try_from(body.len()).map_err(|_| WireError::Oversize(body.len()))?;
    let mut out = Vec::with_capacity(body.len().saturating_add(4));
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    Ok(out)
}

async fn send<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) -> Result<(), HandshakeError> {
    stream.write_all(bytes).await.map_err(WireError::Io)?;
    stream.flush().await.map_err(WireError::Io)?;
    Ok(())
}

/// A completed handshake.
#[derive(Debug)]
pub(crate) struct Established {
    /// The authenticated identity of the peer.
    pub(crate) peer_id: PeerId,
    /// Its node key.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) peer_key: PublicKey,
    /// Both directions of the channel; counters are at 1 (0 was used by the
    /// authentication frames).
    pub(crate) session: Session,
    /// The transcript hash both sides signed.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) transcript: [u8; 32],
}

/// Initiator after flight 2: the responder's identity is known (not yet
/// authenticated) so the caller can abort early, e.g. on a duplicate.
pub(crate) struct InitiatorAwait {
    local_hello: Vec<u8>,
    remote_hello: Vec<u8>,
    remote: Hello,
    remote_id: PeerId,
    kem: KemKeypair,
    ct_r: KemCiphertext,
}

/// Flight 1 out, flight 2 in.
pub(crate) async fn initiator_start<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    local: &LocalIdentity,
) -> Result<InitiatorAwait, HandshakeError> {
    let kem = offload(|| Ok(KemKeypair::generate()?)).await?;
    let local_hello = local.hello(&kem)?.encode();
    send(stream, &plain_message(&local_hello)?).await?;

    let mut flight2 = read_plain_exact(stream, FLIGHT2_LEN).await?;
    let ct_bytes = flight2.split_off(HELLO_LEN);
    let remote = Hello::decode(&flight2)?;
    let remote_id = local.check(&remote)?;
    let ct_r = KemCiphertext::from_bytes(&ct_bytes)?;
    Ok(InitiatorAwait { local_hello, remote_hello: flight2, remote, remote_id, kem, ct_r })
}

impl InitiatorAwait {
    /// The identity the responder claims.
    pub(crate) fn remote_id(&self) -> PeerId {
        self.remote_id
    }

    /// Flight 3 out, flight 4 in.
    pub(crate) async fn finish<S: AsyncRead + AsyncWrite + Unpin>(
        self,
        stream: &mut S,
        local: &LocalIdentity,
    ) -> Result<Established, HandshakeError> {
        let Self { local_hello, remote_hello, remote, remote_id, kem, ct_r } = self;
        let Hello { node_key, kem_key, .. } = remote;
        let (ct_i, mut session, t) = offload(move || {
            let ss_r = kem.decapsulate(&ct_r)?;
            drop(kem); // ephemeral secret no longer needed
            let (ct_i, ss_i) = kem_key.encapsulate()?;
            let t = transcript(&local_hello, &remote_hello, &ct_i, &ct_r);
            let session = SessionKeys::derive(&t, &ss_i, &ss_r)?.initiator_session();
            Ok((ct_i, session, t))
        })
        .await?;

        let sig = local.sign_transcript(Role::Initiator, t).await?;
        let mut flight3 = plain_message(ct_i.as_bytes())?;
        flight3.extend_from_slice(&seal_frame(&mut session.send, &[sig.as_bytes()])?);
        send(stream, &flight3).await?;

        let pt = read_sealed_exact(stream, &mut session.recv, AUTH_FRAME_LEN).await?;
        let peer_key = verify_peer(node_key, Role::Responder, t, pt).await?;
        Ok(Established { peer_id: remote_id, peer_key, session, transcript: t })
    }
}

/// Responder after flight 1: chain, version and self-connection are checked.
pub(crate) struct ResponderHello {
    remote_hello: Vec<u8>,
    remote: Hello,
    remote_id: PeerId,
}

/// Flight 1 in.
pub(crate) async fn responder_start<S: AsyncRead + Unpin>(
    stream: &mut S,
    local: &LocalIdentity,
) -> Result<ResponderHello, HandshakeError> {
    let remote_hello = read_plain_exact(stream, HELLO_LEN).await?;
    let remote = Hello::decode(&remote_hello)?;
    let remote_id = local.check(&remote)?;
    Ok(ResponderHello { remote_hello, remote, remote_id })
}

impl ResponderHello {
    /// The identity the initiator claims (not yet authenticated).
    pub(crate) fn remote_id(&self) -> PeerId {
        self.remote_id
    }

    /// Flight 2 out, flight 3 in; verifies the initiator's signature.
    pub(crate) async fn respond<S: AsyncRead + AsyncWrite + Unpin>(
        self,
        stream: &mut S,
        local: &LocalIdentity,
    ) -> Result<ResponderVerified, HandshakeError> {
        let Self { remote_hello, remote, remote_id } = self;
        let Hello { node_key, kem_key, .. } = remote;
        let (kem, ct_r, ss_r) = offload(move || {
            let kem = KemKeypair::generate()?;
            let (ct_r, ss_r) = kem_key.encapsulate()?;
            Ok((kem, ct_r, ss_r))
        })
        .await?;
        let local_hello = local.hello(&kem)?.encode();
        let mut flight2 = Vec::with_capacity(FLIGHT2_LEN);
        flight2.extend_from_slice(&local_hello);
        flight2.extend_from_slice(ct_r.as_bytes());
        send(stream, &plain_message(&flight2)?).await?;

        let ct_bytes = read_plain_exact(stream, HYBRID_CIPHERTEXT_LEN).await?;
        let ct_i = KemCiphertext::from_bytes(&ct_bytes)?;
        let (mut session, t) = offload(move || {
            let ss_i = kem.decapsulate(&ct_i)?;
            drop(kem); // ephemeral secret no longer needed
            let t = transcript(&remote_hello, &local_hello, &ct_i, &ct_r);
            Ok((SessionKeys::derive(&t, &ss_i, &ss_r)?.responder_session(), t))
        })
        .await?;

        let pt = read_sealed_exact(stream, &mut session.recv, AUTH_FRAME_LEN).await?;
        let remote_key = verify_peer(node_key, Role::Initiator, t, pt).await?;
        Ok(ResponderVerified { remote_id, remote_key, session, t })
    }
}

/// Responder after flight 3: the initiator is authenticated. The caller
/// decides whether to admit it before [`ResponderVerified::confirm`].
pub(crate) struct ResponderVerified {
    remote_id: PeerId,
    remote_key: PublicKey,
    session: Session,
    t: [u8; 32],
}

impl ResponderVerified {
    /// Flight 4 out.
    pub(crate) async fn confirm<S: AsyncWrite + Unpin>(
        mut self,
        stream: &mut S,
        local: &LocalIdentity,
    ) -> Result<Established, HandshakeError> {
        let sig = local.sign_transcript(Role::Responder, self.t).await?;
        let frame = seal_frame(&mut self.session.send, &[sig.as_bytes()])?;
        send(stream, &frame).await?;
        Ok(Established {
            peer_id: self.remote_id,
            peer_key: self.remote_key,
            session: self.session,
            transcript: self.t,
        })
    }
}

/// Run a complete initiator handshake (no admission checks).
#[cfg(test)]
pub(crate) async fn initiate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    local: &LocalIdentity,
) -> Result<Established, HandshakeError> {
    initiator_start(stream, local).await?.finish(stream, local).await
}

/// Run a complete responder handshake (no admission checks).
#[cfg(test)]
pub(crate) async fn respond<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    local: &LocalIdentity,
) -> Result<Established, HandshakeError> {
    let hello = responder_start(stream, local).await?;
    let verified = hello.respond(stream, local).await?;
    verified.confirm(stream, local).await
}
