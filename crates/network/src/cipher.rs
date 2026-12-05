//! Session encryption: ChaCha20-Poly1305 with per-direction keys from HKDF.
//!
//! Composition only: HKDF-SHA256 (RFC 5869) and ChaCha20-Poly1305
//! (RFC 8439) come from RustCrypto, the shared secrets from `artex-crypto`.

use artex_crypto::SharedSecret;
use chacha20poly1305::aead::AeadInPlace;
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce, Tag};
use core::fmt;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

/// Length of the Poly1305 authentication tag.
pub(crate) const TAG_LEN: usize = 16;

/// HKDF `info` for the initiator → responder key.
const INFO_I2R: &[u8] = b"ARTEX-P2P-v1 key initiator->responder";
/// HKDF `info` for the responder → initiator key.
const INFO_R2I: &[u8] = b"ARTEX-P2P-v1 key responder->initiator";

/// Errors of the record layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CipherError {
    /// The 64-bit nonce counter is used up; the connection must be closed.
    #[error("nonce counter exhausted")]
    NonceExhausted,
    /// Authentication failed: wrong key, wrong order, or tampered data.
    #[error("decryption failed")]
    Decrypt,
    /// The message is too large to encrypt.
    #[error("message too large")]
    TooLarge,
    /// Key derivation failed (cannot happen with the fixed output sizes).
    #[error("key derivation failed")]
    Kdf,
}

/// One direction of an encrypted channel.
///
/// The nonce is a 64-bit counter (`0x00000000 ‖ counter_be`) that starts at
/// zero and is incremented after every successful operation. A counter value
/// is never used twice with the same key; when it would wrap, every further
/// operation fails with [`CipherError::NonceExhausted`].
pub(crate) struct CipherState {
    aead: ChaCha20Poly1305,
    counter: u64,
}

impl CipherState {
    /// A fresh state for `key`, counter at zero.
    pub(crate) fn new(key: &[u8; 32]) -> Self {
        let mut key = Key::from(*key);
        let aead = ChaCha20Poly1305::new(&key);
        key[..].zeroize();
        Self { aead, counter: 0 }
    }

    /// The counter value the next operation will use.
    #[cfg(test)]
    pub(crate) fn counter(&self) -> u64 {
        self.counter
    }

    /// Test hook: jump the counter (e.g. close to exhaustion).
    #[cfg(test)]
    pub(crate) fn set_counter(&mut self, counter: u64) {
        self.counter = counter;
    }

    fn nonce(&self) -> Result<Nonce, CipherError> {
        // `u64::MAX` is reserved so that incrementing can never wrap.
        if self.counter == u64::MAX {
            return Err(CipherError::NonceExhausted);
        }
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&self.counter.to_be_bytes());
        Ok(Nonce::from(n))
    }

    fn advance(&mut self) {
        // Cannot overflow: `nonce()` refused `u64::MAX` above.
        self.counter = self.counter.saturating_add(1);
    }

    /// Encrypt `buf` in place and return the tag.
    pub(crate) fn seal_in_place(
        &mut self,
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; TAG_LEN], CipherError> {
        let nonce = self.nonce()?;
        let tag = self
            .aead
            .encrypt_in_place_detached(&nonce, aad, buf)
            .map_err(|_| CipherError::TooLarge)?;
        self.advance();
        Ok(tag.into())
    }

    /// Decrypt `buf` in place after checking `tag`.
    ///
    /// On failure the counter does not move, but the caller must drop the
    /// connection anyway.
    pub(crate) fn open_in_place(
        &mut self,
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), CipherError> {
        let nonce = self.nonce()?;
        self.aead
            .decrypt_in_place_detached(&nonce, aad, buf, &Tag::from(*tag))
            .map_err(|_| CipherError::Decrypt)?;
        self.advance();
        Ok(())
    }
}

impl fmt::Debug for CipherState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CipherState").field("counter", &self.counter).finish_non_exhaustive()
    }
}

/// Both directions of an established channel.
#[derive(Debug)]
pub(crate) struct Session {
    /// Encrypts what we send.
    pub(crate) send: CipherState,
    /// Decrypts what we receive.
    pub(crate) recv: CipherState,
}

/// The two directional keys of a session.
pub(crate) struct SessionKeys {
    pub(crate) initiator_to_responder: Zeroizing<[u8; 32]>,
    pub(crate) responder_to_initiator: Zeroizing<[u8; 32]>,
}

impl SessionKeys {
    /// Derive session keys:
    ///
    /// ```text
    /// prk     = HKDF-Extract(salt = transcript, ikm = ss_initiator ‖ ss_responder)
    /// k_i2r   = HKDF-Expand(prk, "ARTEX-P2P-v1 key initiator->responder", 32)
    /// k_r2i   = HKDF-Expand(prk, "ARTEX-P2P-v1 key responder->initiator", 32)
    /// ```
    ///
    /// `ss_initiator` is the secret the initiator encapsulated to the
    /// responder's ephemeral key, `ss_responder` the reverse. Recovering the
    /// keys requires both, i.e. breaking both ephemeral hybrid KEM instances.
    pub(crate) fn derive(
        transcript: &[u8; 32],
        ss_initiator: &SharedSecret,
        ss_responder: &SharedSecret,
    ) -> Result<Self, CipherError> {
        let mut ikm = Zeroizing::new([0u8; 64]);
        ikm[..32].copy_from_slice(ss_initiator.as_bytes());
        ikm[32..].copy_from_slice(ss_responder.as_bytes());
        let hk = Hkdf::<Sha256>::new(Some(transcript), &ikm[..]);
        let mut i2r = Zeroizing::new([0u8; 32]);
        let mut r2i = Zeroizing::new([0u8; 32]);
        // 32 bytes is far below HKDF-SHA256's output limit, so this never
        // fails in practice; the error is propagated rather than assumed.
        hk.expand(INFO_I2R, &mut i2r[..]).map_err(|_| CipherError::Kdf)?;
        hk.expand(INFO_R2I, &mut r2i[..]).map_err(|_| CipherError::Kdf)?;
        Ok(Self { initiator_to_responder: i2r, responder_to_initiator: r2i })
    }

    /// The session as seen by the initiator.
    pub(crate) fn initiator_session(&self) -> Session {
        Session {
            send: CipherState::new(&self.initiator_to_responder),
            recv: CipherState::new(&self.responder_to_initiator),
        }
    }

    /// The session as seen by the responder.
    pub(crate) fn responder_session(&self) -> Session {
        Session {
            send: CipherState::new(&self.responder_to_initiator),
            recv: CipherState::new(&self.initiator_to_responder),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (CipherState, CipherState) {
        let key = [7u8; 32];
        (CipherState::new(&key), CipherState::new(&key))
    }

    fn seal(cs: &mut CipherState, msg: &[u8]) -> (Vec<u8>, [u8; TAG_LEN]) {
        let mut buf = msg.to_vec();
        let tag = cs.seal_in_place(b"aad", &mut buf).unwrap();
        (buf, tag)
    }

    #[test]
    fn roundtrip_and_counter_advances() {
        let (mut tx, mut rx) = pair();
        for i in 0..3u64 {
            assert_eq!(tx.counter(), i);
            let (mut ct, tag) = seal(&mut tx, b"hello");
            assert_ne!(&ct[..], b"hello");
            rx.open_in_place(b"aad", &mut ct, &tag).unwrap();
            assert_eq!(&ct[..], b"hello");
            assert_eq!(rx.counter(), i + 1);
        }
    }

    #[test]
    fn same_plaintext_encrypts_differently_per_counter() {
        let (mut tx, _) = pair();
        let a = seal(&mut tx, b"same");
        let b = seal(&mut tx, b"same");
        assert_ne!(a, b);
    }

    #[test]
    fn replay_and_reorder_fail() {
        let (mut tx, mut rx) = pair();
        let first = seal(&mut tx, b"one");
        let second = seal(&mut tx, b"two");

        // Out of order: the receiver expects counter 0.
        let (mut ct, tag) = second.clone();
        assert_eq!(rx.open_in_place(b"aad", &mut ct, &tag), Err(CipherError::Decrypt));
        assert_eq!(rx.counter(), 0);

        let (mut ct, tag) = first.clone();
        rx.open_in_place(b"aad", &mut ct, &tag).unwrap();
        // Replay of an already accepted frame.
        let (mut ct, tag) = first;
        assert_eq!(rx.open_in_place(b"aad", &mut ct, &tag), Err(CipherError::Decrypt));
    }

    #[test]
    fn tampering_fails() {
        let (mut tx, mut rx) = pair();
        let (mut ct, tag) = seal(&mut tx, b"payload");
        ct[0] ^= 1;
        assert_eq!(rx.open_in_place(b"aad", &mut ct, &tag), Err(CipherError::Decrypt));

        let (mut tx, mut rx) = pair();
        let (mut ct, tag) = seal(&mut tx, b"payload");
        assert_eq!(rx.open_in_place(b"other aad", &mut ct, &tag), Err(CipherError::Decrypt));

        let (mut tx, mut rx) = pair();
        let (mut ct, mut tag) = seal(&mut tx, b"payload");
        tag[15] ^= 0x80;
        assert_eq!(rx.open_in_place(b"aad", &mut ct, &tag), Err(CipherError::Decrypt));
    }

    #[test]
    fn counter_exhaustion_is_fatal() {
        let (mut tx, mut rx) = pair();
        tx.set_counter(u64::MAX - 1);
        rx.set_counter(u64::MAX - 1);
        let (mut ct, tag) = seal(&mut tx, b"last");
        rx.open_in_place(b"aad", &mut ct, &tag).unwrap();
        assert_eq!(tx.counter(), u64::MAX);

        let mut buf = b"one more".to_vec();
        assert_eq!(tx.seal_in_place(b"aad", &mut buf), Err(CipherError::NonceExhausted));
        assert_eq!(&buf[..], b"one more", "nothing was encrypted");
        assert_eq!(
            rx.open_in_place(b"aad", &mut buf, &[0u8; TAG_LEN]),
            Err(CipherError::NonceExhausted)
        );
    }

    #[test]
    fn derived_keys_are_directional_and_bound_to_transcript() {
        let kem = artex_crypto::KemKeypair::generate().unwrap();
        let (ct1, ss_i) = kem.public_key().encapsulate().unwrap();
        let (ct2, ss_r) = kem.public_key().encapsulate().unwrap();
        let ss_i2 = kem.decapsulate(&ct1).unwrap();
        let ss_r2 = kem.decapsulate(&ct2).unwrap();

        let a = SessionKeys::derive(&[1; 32], &ss_i, &ss_r).unwrap();
        let b = SessionKeys::derive(&[1; 32], &ss_i2, &ss_r2).unwrap();
        assert_eq!(*a.initiator_to_responder, *b.initiator_to_responder);
        assert_eq!(*a.responder_to_initiator, *b.responder_to_initiator);
        assert_ne!(*a.initiator_to_responder, *a.responder_to_initiator);

        let other_transcript = SessionKeys::derive(&[2; 32], &ss_i, &ss_r).unwrap();
        assert_ne!(*a.initiator_to_responder, *other_transcript.initiator_to_responder);
        let swapped = SessionKeys::derive(&[1; 32], &ss_r, &ss_i).unwrap();
        assert_ne!(*a.initiator_to_responder, *swapped.initiator_to_responder);

        // Initiator's send key is the responder's receive key.
        let mut ini = a.initiator_session();
        let mut res = b.responder_session();
        let mut buf = b"ping".to_vec();
        let tag = ini.send.seal_in_place(b"", &mut buf).unwrap();
        res.recv.open_in_place(b"", &mut buf, &tag).unwrap();
        assert_eq!(&buf[..], b"ping");
    }
}
