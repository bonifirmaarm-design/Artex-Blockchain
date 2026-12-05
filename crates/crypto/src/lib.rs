//! Post-quantum cryptography for the Artex blockchain.
//!
//! | Purpose                     | Algorithm                         | Standard        |
//! |-----------------------------|-----------------------------------|-----------------|
//! | Signatures (tx, blocks, votes) | ML-DSA-65                      | NIST FIPS 204   |
//! | Key exchange (node-to-node) | ML-KEM-768 + X25519 hybrid        | NIST FIPS 203   |
//! | Hashing, addresses          | Keccak-256                        | as in Ethereum  |
//!
//! Rules for everyone touching this crate:
//!
//! * **No home-made cryptographic primitives.** We only compose well-reviewed
//!   implementations (RustCrypto, dalek).
//! * Every signature is bound to a [`Domain`] so it cannot be replayed in
//!   another context.
//! * Secret material is zeroized on drop and never printed by `Debug`.

mod error;
mod hash;
mod kem;
mod sig;

pub use error::CryptoError;
pub use hash::{address_of, keccak256};
pub use kem::{
    HYBRID_CIPHERTEXT_LEN, HYBRID_PUBLIC_KEY_LEN, KEM_SEED_LEN, KemCiphertext, KemKeypair,
    KemPublicKey, SharedSecret,
};
pub use sig::{
    Domain, Keypair, PUBLIC_KEY_LEN, PublicKey, SEED_LEN, SIGNATURE_LEN, Seed, Signature,
};

/// Fill `buf` from the operating system CSPRNG.
pub(crate) fn os_random(buf: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::fill(buf).map_err(|_| CryptoError::Rng)
}
