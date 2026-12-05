//! ML-DSA-65 (FIPS 204) signatures.

use crate::error::check_len;
use crate::{CryptoError, address_of};
use alloy_primitives::Address;
use alloy_rlp::{Decodable, Encodable, Header};
use core::fmt;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, KeyExport, MlDsa65, VerifyingKey,
};
use zeroize::Zeroizing;

/// Length of an encoded ML-DSA-65 public key in bytes.
pub const PUBLIC_KEY_LEN: usize = 1952;
/// Length of an encoded ML-DSA-65 signature in bytes.
pub const SIGNATURE_LEN: usize = 3309;
/// Length of a private key seed in bytes.
pub const SEED_LEN: usize = 32;

/// A 32-byte secret seed from which a full ML-DSA-65 key pair is derived.
pub type Seed = [u8; SEED_LEN];

/// What a signature is for.
///
/// The domain is passed as the FIPS 204 context string, so a signature made
/// in one domain never verifies in another (e.g. a transaction signature can
/// never be presented as a consensus vote).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Domain {
    /// A user transaction.
    Transaction,
    /// A block header signed by its proposer.
    BlockProposal,
    /// A consensus vote by a validator.
    ConsensusVote,
    /// A node identity proof during the peer-to-peer handshake.
    PeerHandshake,
    /// An arbitrary user message verified by a smart contract through the
    /// ML-DSA precompile (permits, meta-transactions, off-chain orders).
    Message,
}

impl Domain {
    /// The context string bound into the signature.
    pub const fn context(self) -> &'static [u8] {
        match self {
            Domain::Transaction => b"ARTEX-TX-v1",
            Domain::BlockProposal => b"ARTEX-BLOCK-v1",
            Domain::ConsensusVote => b"ARTEX-VOTE-v1",
            Domain::PeerHandshake => b"ARTEX-P2P-v1",
            Domain::Message => b"ARTEX-MSG-v1",
        }
    }
}

/// An ML-DSA-65 signing key pair.
#[derive(Clone)]
pub struct Keypair {
    seed: Zeroizing<Seed>,
    signing: ExpandedSigningKey<MlDsa65>,
    public: PublicKey,
}

impl Keypair {
    /// Derive a key pair deterministically from a 32-byte seed.
    pub fn from_seed(seed: &Seed) -> Self {
        // The library takes its own seed type; keep that copy zeroized too.
        let xi: Zeroizing<ml_dsa::Seed> = Zeroizing::new((*seed).into());
        let signing = ExpandedSigningKey::<MlDsa65>::from_seed(&xi);
        let public = PublicKey(Box::new(signing.verifying_key().to_bytes().into()));
        Self { seed: Zeroizing::new(*seed), signing, public }
    }

    /// Generate a fresh key pair from the operating system CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        crate::os_random(&mut seed[..])?;
        Ok(Self::from_seed(&seed))
    }

    /// The secret seed. This is key material: store it encrypted.
    pub fn seed(&self) -> Zeroizing<Seed> {
        self.seed.clone()
    }

    /// The public key.
    pub fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    /// The account address controlled by this key pair.
    pub fn address(&self) -> Address {
        address_of(&self.public)
    }

    /// Sign `message` in `domain`.
    ///
    /// Uses the deterministic ML-DSA variant: the same input always yields the
    /// same signature, which keeps tests reproducible and removes any
    /// dependence on RNG quality at signing time.
    pub fn sign(&self, domain: Domain, message: &[u8]) -> Result<Signature, CryptoError> {
        let sig = self
            .signing
            .sign_deterministic(message, domain.context())
            .map_err(|_| CryptoError::SigningFailed)?;
        Ok(Signature(Box::new(sig.encode().into())))
    }
}

impl fmt::Debug for Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keypair").field("address", &self.address()).finish_non_exhaustive()
    }
}

/// An encoded ML-DSA-65 public key.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PublicKey(Box<[u8; PUBLIC_KEY_LEN]>);

impl PublicKey {
    /// Parse a public key from its encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        check_len("public key", PUBLIC_KEY_LEN, bytes)?;
        let mut arr = Box::new([0u8; PUBLIC_KEY_LEN]);
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }

    /// Parse from a hex string (with or without `0x`).
    pub fn from_hex(s: &str) -> Result<Self, CryptoError> {
        let bytes =
            hex::decode(s.trim_start_matches("0x")).map_err(|e| CryptoError::Hex(e.to_string()))?;
        Self::from_bytes(&bytes)
    }

    /// The raw encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0[..]
    }

    /// The address derived from this key.
    pub fn address(&self) -> Address {
        address_of(self)
    }

    /// Verify `signature` over `message` in `domain`.
    pub fn verify(
        &self,
        domain: Domain,
        message: &[u8],
        signature: &Signature,
    ) -> Result<(), CryptoError> {
        let enc_vk: EncodedVerifyingKey<MlDsa65> = (*self.0).into();
        let vk = VerifyingKey::<MlDsa65>::decode(&enc_vk);
        let enc_sig: EncodedSignature<MlDsa65> = (*signature.0).into();
        let sig =
            ml_dsa::Signature::<MlDsa65>::decode(&enc_sig).ok_or(CryptoError::InvalidSignature)?;
        if vk.verify_with_context(message, domain.context(), &sig) {
            Ok(())
        } else {
            Err(CryptoError::InvalidSignature)
        }
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({})", self.address())
    }
}

/// An encoded ML-DSA-65 signature.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Signature(Box<[u8; SIGNATURE_LEN]>);

impl Signature {
    /// Parse a signature from its encoding. Only the length is checked here;
    /// everything else is checked by [`PublicKey::verify`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        check_len("signature", SIGNATURE_LEN, bytes)?;
        let mut arr = Box::new([0u8; SIGNATURE_LEN]);
        arr.copy_from_slice(bytes);
        Ok(Self(arr))
    }

    /// The raw encoding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0[..]
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature(0x{}…)", hex::encode(&self.0[..8]))
    }
}

/// RLP: fixed-length byte strings with strict length checks.
macro_rules! rlp_fixed_bytes {
    ($ty:ty, $len:expr, $name:literal) => {
        impl Encodable for $ty {
            fn encode(&self, out: &mut dyn alloy_rlp::BufMut) {
                self.as_bytes().encode(out);
            }
            fn length(&self) -> usize {
                self.as_bytes().length()
            }
        }

        impl Decodable for $ty {
            fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
                let header = Header::decode(buf)?;
                if header.list {
                    return Err(alloy_rlp::Error::UnexpectedList);
                }
                if header.payload_length != $len {
                    return Err(alloy_rlp::Error::Custom(concat!("invalid ", $name, " length")));
                }
                let (bytes, rest) =
                    buf.split_at_checked($len).ok_or(alloy_rlp::Error::InputTooShort)?;
                *buf = rest;
                Self::from_bytes(bytes)
                    .map_err(|_| alloy_rlp::Error::Custom(concat!("invalid ", $name)))
            }
        }
    };
}

rlp_fixed_bytes!(PublicKey, PUBLIC_KEY_LEN, "public key");
rlp_fixed_bytes!(Signature, SIGNATURE_LEN, "signature");

#[cfg(test)]
mod tests {
    use super::*;

    fn kp(n: u8) -> Keypair {
        Keypair::from_seed(&[n; 32])
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let k = kp(1);
        let sig = k.sign(Domain::Transaction, b"hello artex").unwrap();
        assert_eq!(sig.as_bytes().len(), SIGNATURE_LEN);
        assert_eq!(k.public_key().as_bytes().len(), PUBLIC_KEY_LEN);
        k.public_key().verify(Domain::Transaction, b"hello artex", &sig).unwrap();
    }

    #[test]
    fn signing_is_deterministic() {
        let k = kp(3);
        assert_eq!(
            k.sign(Domain::Transaction, b"m").unwrap(),
            k.sign(Domain::Transaction, b"m").unwrap()
        );
    }

    #[test]
    fn rejects_wrong_message() {
        let k = kp(1);
        let sig = k.sign(Domain::Transaction, b"pay 1").unwrap();
        assert_eq!(
            k.public_key().verify(Domain::Transaction, b"pay 1000", &sig),
            Err(CryptoError::InvalidSignature)
        );
    }

    #[test]
    fn rejects_wrong_key() {
        let sig = kp(1).sign(Domain::Transaction, b"m").unwrap();
        assert!(kp(2).public_key().verify(Domain::Transaction, b"m", &sig).is_err());
    }

    #[test]
    fn domains_are_separated() {
        let k = kp(1);
        let all = [
            Domain::Transaction,
            Domain::BlockProposal,
            Domain::ConsensusVote,
            Domain::PeerHandshake,
            Domain::Message,
        ];
        for signed in all {
            let sig = k.sign(signed, b"m").unwrap();
            for checked in all {
                let ok = k.public_key().verify(checked, b"m", &sig).is_ok();
                assert_eq!(ok, signed == checked, "{signed:?} vs {checked:?}");
            }
        }
    }

    #[test]
    fn rejects_tampered_signature() {
        let k = kp(1);
        let sig = k.sign(Domain::Transaction, b"m").unwrap();
        for pos in [0, 100, SIGNATURE_LEN - 1] {
            let mut bytes = sig.as_bytes().to_vec();
            bytes[pos] ^= 0x01;
            let bad = Signature::from_bytes(&bytes).unwrap();
            assert!(k.public_key().verify(Domain::Transaction, b"m", &bad).is_err(), "pos {pos}");
        }
    }

    #[test]
    fn rejects_garbage_signature() {
        let k = kp(1);
        let junk = Signature::from_bytes(&[0xff; SIGNATURE_LEN]).unwrap();
        assert!(k.public_key().verify(Domain::Transaction, b"m", &junk).is_err());
    }

    #[test]
    fn seed_roundtrip() {
        let k = Keypair::generate().unwrap();
        assert_eq!(k.public_key(), Keypair::from_seed(&k.seed()).public_key());
    }

    #[test]
    fn generated_keys_are_unique() {
        assert_ne!(Keypair::generate().unwrap().address(), Keypair::generate().unwrap().address());
    }

    #[test]
    fn length_checks() {
        assert!(matches!(
            PublicKey::from_bytes(&[0u8; 10]),
            Err(CryptoError::InvalidLength { expected: PUBLIC_KEY_LEN, actual: 10, .. })
        ));
        assert!(Signature::from_bytes(&[0u8; SIGNATURE_LEN - 1]).is_err());
    }

    #[test]
    fn hex_roundtrip() {
        let pk = kp(4).public_key();
        let s = format!("0x{}", hex::encode(pk.as_bytes()));
        assert_eq!(PublicKey::from_hex(&s).unwrap(), pk);
        assert!(PublicKey::from_hex("0xzz").is_err());
    }

    #[test]
    fn rlp_roundtrip() {
        let k = kp(5);
        let pk = k.public_key();
        let sig = k.sign(Domain::Transaction, b"x").unwrap();

        let mut buf = Vec::new();
        pk.encode(&mut buf);
        assert_eq!(buf.len(), pk.length());
        assert_eq!(PublicKey::decode(&mut buf.as_slice()).unwrap(), pk);

        let mut buf = Vec::new();
        sig.encode(&mut buf);
        assert_eq!(Signature::decode(&mut buf.as_slice()).unwrap(), sig);
    }

    #[test]
    fn rlp_rejects_wrong_length_and_truncation() {
        let mut buf = Vec::new();
        [0u8; 32].as_slice().encode(&mut buf);
        assert!(PublicKey::decode(&mut buf.as_slice()).is_err());

        let mut buf = Vec::new();
        kp(5).public_key().encode(&mut buf);
        buf.truncate(buf.len() - 1);
        assert!(PublicKey::decode(&mut buf.as_slice()).is_err());
    }

    /// ML-DSA-65 signature layout: `c_tilde (48) || z (3200) || hint (55 + 6)`.
    const HINT_START: usize = SIGNATURE_LEN - (55 + 6);
    const OMEGA: usize = 55;

    #[test]
    fn malformed_signatures_and_keys_are_rejected_without_panicking() {
        let k = kp(1);
        let pk = k.public_key();
        let good = k.sign(Domain::Transaction, b"m").unwrap();
        let mut cases: Vec<Vec<u8>> = vec![
            vec![0x00; SIGNATURE_LEN],
            vec![0xff; SIGNATURE_LEN],
            (0..SIGNATURE_LEN).map(|i| (i * 31 + 7) as u8).collect(),
        ];
        let hint = |f: &dyn Fn(&mut [u8])| {
            let mut b = good.as_bytes().to_vec();
            f(&mut b[HINT_START..]);
            b
        };
        // Cut points must be monotonic and at most omega.
        cases.push(hint(&|h| h[OMEGA] = 0xff));
        cases.push(hint(&|h| h[OMEGA + 5] = (OMEGA + 1) as u8));
        cases.push(hint(&|h| {
            h[OMEGA] = 3;
            h[OMEGA + 1] = 2;
        }));
        // Indices within one polynomial must be strictly increasing.
        cases.push(hint(&|h| {
            h[..OMEGA + 6].fill(0);
            h[0] = 5;
            h[1] = 5;
            h[OMEGA..].fill(2);
        }));
        // Unused index slots must be zero.
        cases.push(hint(&|h| {
            h[..OMEGA + 6].fill(0);
            h[OMEGA - 1] = 1;
        }));
        // z coefficients out of range (encoded 0 means z = gamma1).
        cases.push({
            let mut b = good.as_bytes().to_vec();
            b[48..48 + 3200].fill(0);
            b
        });
        for bytes in &cases {
            let sig = Signature::from_bytes(bytes).unwrap();
            assert!(pk.verify(Domain::Transaction, b"m", &sig).is_err());
        }
        // Arbitrary 1952-byte strings are accepted as keys but never verify
        // somebody else's signature.
        for fill in [0x00u8, 0xff, 0x5a] {
            let junk = PublicKey::from_bytes(&[fill; PUBLIC_KEY_LEN]).unwrap();
            assert!(junk.verify(Domain::Transaction, b"m", &good).is_err());
        }
    }

    /// A third party must not be able to produce a second valid encoding of
    /// a signature (the transaction hash covers the signature bytes).
    #[test]
    fn no_single_bit_flip_yields_a_valid_signature() {
        let k = kp(2);
        let pk = k.public_key();
        let sig = k.sign(Domain::ConsensusVote, b"vote").unwrap();
        let positions = (0..HINT_START).step_by(37).chain(HINT_START..SIGNATURE_LEN);
        for pos in positions {
            for bit in 0..8 {
                let mut bytes = sig.as_bytes().to_vec();
                bytes[pos] ^= 1 << bit;
                let bad = Signature::from_bytes(&bytes).unwrap();
                assert!(
                    pk.verify(Domain::ConsensusVote, b"vote", &bad).is_err(),
                    "byte {pos} bit {bit}"
                );
            }
        }
    }

    #[test]
    fn debug_does_not_leak_secret() {
        let k = kp(9);
        assert!(!format!("{k:?}").contains(&hex::encode(*k.seed())));
    }
}
