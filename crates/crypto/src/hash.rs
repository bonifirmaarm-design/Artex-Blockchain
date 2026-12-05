use crate::PublicKey;
use alloy_primitives::{Address, B256};

/// Domain-separation prefix for address derivation.
const ADDRESS_DOMAIN: &[u8] = b"ARTEX-ADDRESS-v1";

/// Keccak-256, the protocol hash function.
///
/// Grover's algorithm only halves its security to 128 bits, which is still
/// considered safe, so hashing needs no post-quantum replacement.
pub fn keccak256(data: impl AsRef<[u8]>) -> B256 {
    alloy_primitives::keccak256(data)
}

/// Derive the 20-byte account address of an ML-DSA public key.
///
/// `address = keccak256("ARTEX-ADDRESS-v1" || public_key)[12..32]`
///
/// Addresses keep Ethereum's 20-byte format so Solidity contracts and tooling
/// work unchanged. The prefix makes collisions with secp256k1-derived
/// Ethereum addresses of the same bytes impossible by construction.
pub fn address_of(public_key: &PublicKey) -> Address {
    let mut buf = Vec::with_capacity(ADDRESS_DOMAIN.len().saturating_add(crate::PUBLIC_KEY_LEN));
    buf.extend_from_slice(ADDRESS_DOMAIN);
    buf.extend_from_slice(public_key.as_bytes());
    Address::from_slice(&keccak256(&buf)[12..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Keypair;

    #[test]
    fn address_is_deterministic_and_key_specific() {
        let a = Keypair::from_seed(&[1u8; 32]);
        let b = Keypair::from_seed(&[2u8; 32]);
        assert_eq!(address_of(&a.public_key()), a.address());
        assert_eq!(a.address(), Keypair::from_seed(&[1u8; 32]).address());
        assert_ne!(a.address(), b.address());
    }

    #[test]
    fn address_uses_domain_prefix() {
        let kp = Keypair::from_seed(&[7u8; 32]);
        let naive = Address::from_slice(&keccak256(kp.public_key().as_bytes())[12..]);
        assert_ne!(naive, kp.address());
    }

    #[test]
    fn keccak_matches_ethereum() {
        // keccak256("") from the Ethereum yellow paper.
        assert_eq!(
            keccak256([]).to_string(),
            "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
    }
}
