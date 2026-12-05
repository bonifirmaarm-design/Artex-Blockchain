//! Hybrid post-quantum key encapsulation: ML-KEM-768 (FIPS 203) + X25519.
//!
//! Used to establish encrypted node-to-node channels. The shared secret stays
//! safe as long as **either** ML-KEM-768 **or** X25519 is unbroken: a quantum
//! computer breaks X25519 but not ML-KEM, and if a flaw were ever found in the
//! young ML-KEM standard, X25519 still protects today's traffic. This is the
//! same approach as the `X25519MLKEM768` group deployed in TLS 1.3.
//!
//! The combiner follows the X-Wing construction
//! (draft-connolly-cfrg-xwing-kem):
//!
//! ```text
//! ss = SHA3-256(ss_mlkem || ss_x25519 || ct_x25519 || pk_x25519 || "ARTEX-HYBRID-KEM-v1")
//! ```
//!
//! It is not wire-compatible with X-Wing (different label and key layout).

use crate::CryptoError;
use crate::error::check_len;
use core::fmt;
use ml_kem::array::Array;
use ml_kem::kem::{Decapsulate, Encapsulate, KeyExport};
use ml_kem::{DecapsulationKey768, EncapsulationKey768};
use sha3::{Digest, Sha3_256};
use x25519_dalek::{EphemeralSecret, StaticSecret};
use zeroize::Zeroizing;

const MLKEM_SEED_LEN: usize = 64;
const MLKEM_EK_LEN: usize = 1184;
const MLKEM_CT_LEN: usize = 1088;
const X25519_LEN: usize = 32;
const COMBINER_LABEL: &[u8] = b"ARTEX-HYBRID-KEM-v1";

/// Length of a hybrid key-pair seed: 64 bytes for ML-KEM, 32 for X25519.
pub const KEM_SEED_LEN: usize = MLKEM_SEED_LEN + X25519_LEN;
/// Length of an encoded hybrid public key.
pub const HYBRID_PUBLIC_KEY_LEN: usize = MLKEM_EK_LEN + X25519_LEN;
/// Length of an encoded hybrid ciphertext.
pub const HYBRID_CIPHERTEXT_LEN: usize = MLKEM_CT_LEN + X25519_LEN;

/// A 32-byte shared secret, zeroized on drop.
///
/// Deliberately has no `PartialEq` so it cannot be compared in variable time
/// by accident; feed it into a KDF / AEAD instead.
pub struct SharedSecret(Zeroizing<[u8; 32]>);

impl SharedSecret {
    /// The secret bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSecret(<redacted>)")
    }
}

/// A hybrid KEM key pair (the receiving side of a key exchange).
pub struct KemKeypair {
    seed: Zeroizing<[u8; KEM_SEED_LEN]>,
    mlkem: DecapsulationKey768,
    x25519: StaticSecret,
    public: KemPublicKey,
}

impl KemKeypair {
    /// Derive a key pair deterministically from a 96-byte seed.
    pub fn from_seed(seed: &[u8; KEM_SEED_LEN]) -> Self {
        let mut mlkem_seed = Zeroizing::new(ml_kem::Seed::default());
        mlkem_seed.copy_from_slice(&seed[..MLKEM_SEED_LEN]);
        let mlkem = DecapsulationKey768::from_seed(*mlkem_seed);

        let mut x_bytes = Zeroizing::new([0u8; X25519_LEN]);
        x_bytes.copy_from_slice(&seed[MLKEM_SEED_LEN..]);
        let x25519 = StaticSecret::from(*x_bytes);

        let mut public = Box::new([0u8; HYBRID_PUBLIC_KEY_LEN]);
        public[..MLKEM_EK_LEN].copy_from_slice(&mlkem.encapsulation_key().to_bytes());
        public[MLKEM_EK_LEN..].copy_from_slice(x25519_dalek::PublicKey::from(&x25519).as_bytes());

        Self { seed: Zeroizing::new(*seed), mlkem, x25519, public: KemPublicKey(public) }
    }

    /// Generate a fresh key pair from the operating system CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut seed = Zeroizing::new([0u8; KEM_SEED_LEN]);
        crate::os_random(&mut seed[..])?;
        Ok(Self::from_seed(&seed))
    }

    /// The secret seed. This is key material.
    pub fn seed(&self) -> Zeroizing<[u8; KEM_SEED_LEN]> {
        self.seed.clone()
    }

    /// The public key to hand to peers.
    pub fn public_key(&self) -> KemPublicKey {
        self.public.clone()
    }

    /// Recover the shared secret from a ciphertext produced by
    /// [`KemPublicKey::encapsulate`].
    ///
    /// A tampered ML-KEM ciphertext does not produce an error: per FIPS 203
    /// it yields an unrelated pseudo-random secret ("implicit rejection"), so
    /// the channel simply fails to authenticate later.
    pub fn decapsulate(&self, ct: &KemCiphertext) -> Result<SharedSecret, CryptoError> {
        let (ct_m, ct_x) = ct.0.split_at(MLKEM_CT_LEN);
        let ct_m =
            Array::try_from(ct_m).map_err(|_| CryptoError::InvalidKey("ML-KEM ciphertext"))?;
        let ss_m = Zeroizing::new(self.mlkem.decapsulate(&ct_m));

        let mut eph = [0u8; X25519_LEN];
        eph.copy_from_slice(ct_x);
        let ss_x = self.x25519.diffie_hellman(&x25519_dalek::PublicKey::from(eph));
        if !ss_x.was_contributory() {
            return Err(CryptoError::NonContributory);
        }
        let pk_x = &self.public.0[MLKEM_EK_LEN..];
        Ok(combine(&ss_m, ss_x.as_bytes(), ct_x, pk_x))
    }
}

impl fmt::Debug for KemKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KemKeypair").field("public", &self.public).finish_non_exhaustive()
    }
}

/// A hybrid KEM public key: ML-KEM-768 encapsulation key || X25519 public key.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct KemPublicKey(Box<[u8; HYBRID_PUBLIC_KEY_LEN]>);

impl KemPublicKey {
    /// Parse and validate a public key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        check_len("KEM public key", HYBRID_PUBLIC_KEY_LEN, bytes)?;
        // Validate the ML-KEM part now (FIPS 203 modulus check) so that bad
        // keys are rejected at the boundary, not deep inside a handshake.
        mlkem_ek(&bytes[..MLKEM_EK_LEN])?;
        let mut arr = Box::new([0u8; HYBRID_PUBLIC_KEY_LEN]);
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }

    /// The raw encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0[..]
    }

    /// Create a fresh shared secret for the holder of this key, together with
    /// the ciphertext to send them.
    pub fn encapsulate(&self) -> Result<(KemCiphertext, SharedSecret), CryptoError> {
        let ek = mlkem_ek(&self.0[..MLKEM_EK_LEN])?;
        let (ct_m, ss_m) = ek.encapsulate();
        let ss_m = Zeroizing::new(ss_m);

        let mut pk_x = [0u8; X25519_LEN];
        pk_x.copy_from_slice(&self.0[MLKEM_EK_LEN..]);
        let eph = EphemeralSecret::random();
        let eph_pub = x25519_dalek::PublicKey::from(&eph);
        let ss_x = eph.diffie_hellman(&x25519_dalek::PublicKey::from(pk_x));
        if !ss_x.was_contributory() {
            return Err(CryptoError::NonContributory);
        }

        let mut ct = Box::new([0u8; HYBRID_CIPHERTEXT_LEN]);
        ct[..MLKEM_CT_LEN].copy_from_slice(&ct_m);
        ct[MLKEM_CT_LEN..].copy_from_slice(eph_pub.as_bytes());
        let ss = combine(&ss_m, ss_x.as_bytes(), eph_pub.as_bytes(), &pk_x);
        Ok((KemCiphertext(ct), ss))
    }
}

impl fmt::Debug for KemPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KemPublicKey({})", crate::keccak256(&self.0[..]))
    }
}

/// A hybrid KEM ciphertext: ML-KEM-768 ciphertext || ephemeral X25519 key.
#[derive(Clone, PartialEq, Eq)]
pub struct KemCiphertext(Box<[u8; HYBRID_CIPHERTEXT_LEN]>);

impl KemCiphertext {
    /// Parse a ciphertext (length check only).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        check_len("KEM ciphertext", HYBRID_CIPHERTEXT_LEN, bytes)?;
        let mut arr = Box::new([0u8; HYBRID_CIPHERTEXT_LEN]);
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }

    /// The raw encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0[..]
    }
}

impl fmt::Debug for KemCiphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KemCiphertext(0x{}…)", hex::encode(&self.0[..8]))
    }
}

fn mlkem_ek(bytes: &[u8]) -> Result<EncapsulationKey768, CryptoError> {
    let arr = Array::try_from(bytes).map_err(|_| CryptoError::InvalidKey("ML-KEM key"))?;
    EncapsulationKey768::new(&arr).map_err(|_| CryptoError::InvalidKey("ML-KEM key"))
}

fn combine(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> SharedSecret {
    let mut h = Sha3_256::new();
    h.update(ss_m);
    h.update(ss_x);
    h.update(ct_x);
    h.update(pk_x);
    h.update(COMBINER_LABEL);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&h.finalize());
    SharedSecret(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(n: u8) -> [u8; KEM_SEED_LEN] {
        [n; KEM_SEED_LEN]
    }

    #[test]
    fn sizes() {
        let kp = KemKeypair::from_seed(&seed(1));
        assert_eq!(kp.public_key().as_bytes().len(), HYBRID_PUBLIC_KEY_LEN);
        let (ct, _) = kp.public_key().encapsulate().unwrap();
        assert_eq!(ct.as_bytes().len(), HYBRID_CIPHERTEXT_LEN);
    }

    #[test]
    fn both_sides_agree() {
        let bob = KemKeypair::generate().unwrap();
        let (ct, alice_ss) = bob.public_key().encapsulate().unwrap();
        let bob_ss = bob.decapsulate(&ct).unwrap();
        assert_eq!(alice_ss.as_bytes(), bob_ss.as_bytes());
    }

    #[test]
    fn every_encapsulation_is_fresh() {
        let bob = KemKeypair::from_seed(&seed(2));
        let (ct1, ss1) = bob.public_key().encapsulate().unwrap();
        let (ct2, ss2) = bob.public_key().encapsulate().unwrap();
        assert_ne!(ct1, ct2);
        assert_ne!(ss1.as_bytes(), ss2.as_bytes());
    }

    #[test]
    fn wrong_recipient_gets_different_secret() {
        let bob = KemKeypair::from_seed(&seed(3));
        let eve = KemKeypair::from_seed(&seed(4));
        let (ct, ss) = bob.public_key().encapsulate().unwrap();
        assert_ne!(eve.decapsulate(&ct).unwrap().as_bytes(), ss.as_bytes());
    }

    #[test]
    fn tampering_either_half_changes_secret() {
        let bob = KemKeypair::from_seed(&seed(5));
        let (ct, ss) = bob.public_key().encapsulate().unwrap();
        // Flip a bit in the ML-KEM part, then in the X25519 part.
        for pos in [10, MLKEM_CT_LEN + 5] {
            let mut bytes = ct.as_bytes().to_vec();
            bytes[pos] ^= 0x01;
            let bad = KemCiphertext::from_bytes(&bytes).unwrap();
            let got = bob.decapsulate(&bad);
            assert!(got.is_err() || got.unwrap().as_bytes() != ss.as_bytes(), "pos {pos}");
        }
    }

    #[test]
    fn rejects_low_order_x25519_point() {
        let bob = KemKeypair::from_seed(&seed(6));
        let (ct, _) = bob.public_key().encapsulate().unwrap();
        let mut bytes = ct.as_bytes().to_vec();
        bytes[MLKEM_CT_LEN..].fill(0); // the identity point
        let bad = KemCiphertext::from_bytes(&bytes).unwrap();
        assert!(matches!(bob.decapsulate(&bad), Err(CryptoError::NonContributory)));
    }

    /// Every X25519 point that forces an all-zero shared secret (small order,
    /// and their non-canonical encodings, with and without the ignored top
    /// bit) must be refused on both sides of the exchange.
    #[test]
    fn rejects_every_low_order_x25519_point() {
        let mut points: Vec<[u8; 32]> = Vec::new();
        let mut p = [0u8; 32];
        points.push(p); // 0
        p[0] = 1;
        points.push(p); // 1
        points.push([
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ]);
        points.push([
            0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
            0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
            0xd0, 0x9f, 0x11, 0x57,
        ]);
        for low in [0xec, 0xed, 0xee] {
            // p - 1, p, p + 1
            let mut q = [0xffu8; 32];
            q[0] = low;
            q[31] = 0x7f;
            points.push(q);
        }
        let with_top_bit: Vec<[u8; 32]> = points
            .iter()
            .map(|p| {
                let mut q = *p;
                q[31] |= 0x80;
                q
            })
            .collect();
        points.extend(with_top_bit);

        let bob = KemKeypair::from_seed(&seed(10));
        let (ct, _) = bob.public_key().encapsulate().unwrap();
        for point in &points {
            let mut bytes = ct.as_bytes().to_vec();
            bytes[MLKEM_CT_LEN..].copy_from_slice(point);
            let bad = KemCiphertext::from_bytes(&bytes).unwrap();
            assert!(matches!(bob.decapsulate(&bad), Err(CryptoError::NonContributory)));

            let mut pk = bob.public_key().as_bytes().to_vec();
            pk[MLKEM_EK_LEN..].copy_from_slice(point);
            let pk = KemPublicKey::from_bytes(&pk).unwrap();
            assert!(matches!(pk.encapsulate(), Err(CryptoError::NonContributory)));
        }
    }

    #[test]
    fn seed_is_deterministic() {
        let a = KemKeypair::from_seed(&seed(7));
        let b = KemKeypair::from_seed(&a.seed());
        assert_eq!(a.public_key(), b.public_key());
        // A ciphertext made for `a` opens with `b`.
        let (ct, ss) = a.public_key().encapsulate().unwrap();
        assert_eq!(b.decapsulate(&ct).unwrap().as_bytes(), ss.as_bytes());
    }

    #[test]
    fn public_key_parsing_validates() {
        let pk = KemKeypair::from_seed(&seed(8)).public_key();
        assert_eq!(KemPublicKey::from_bytes(pk.as_bytes()).unwrap(), pk);
        assert!(KemPublicKey::from_bytes(&pk.as_bytes()[1..]).is_err());
        // Coefficients >= q (0xFFF..) violate the FIPS 203 modulus check.
        let mut bad = pk.as_bytes().to_vec();
        bad[..MLKEM_EK_LEN - 32].fill(0xff);
        assert!(KemPublicKey::from_bytes(&bad).is_err());
    }

    #[test]
    fn debug_redacts_secrets() {
        let kp = KemKeypair::from_seed(&seed(9));
        let (_, ss) = kp.public_key().encapsulate().unwrap();
        assert_eq!(format!("{ss:?}"), "SharedSecret(<redacted>)");
        assert!(!format!("{kp:?}").contains(&hex::encode(&kp.seed()[..16])));
    }
}
