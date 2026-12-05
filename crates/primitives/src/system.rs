//! System accounts with protocol-defined meaning.

use alloy_primitives::{Address, U256, address, keccak256};
use artex_crypto::PublicKey;

/// The key registry: a code-less system account whose storage commits to
/// every registered ML-DSA public key.
///
/// `storage[key_registry_slot(account)] = key_commitment(public_key)`
///
/// Because it lives in ordinary account storage, registered keys are part
/// of the Ethereum-compatible state root and can be proven with
/// `eth_getProof`. It has no code, so no contract can ever write to it; only
/// the protocol does, when an account's first transaction attaches its key.
/// Created at genesis with nonce 1 so it is never pruned as empty.
pub const KEY_REGISTRY_ADDRESS: Address = address!("0x0000000000000000000000000000000000005051");

/// Precompile that verifies an ML-DSA-65 signature from a smart contract.
///
/// Input: `public_key (1952 bytes) || signature (3309 bytes) || message`.
/// The signature must be made in [`artex_crypto::Domain::Message`].
/// Output: 32 bytes, `1` (valid) or `0` (invalid), right-aligned.
pub const ML_DSA_VERIFY_PRECOMPILE: Address =
    address!("0x0000000000000000000000000000000000005052");

/// Storage slot of `account` in the key registry.
pub fn key_registry_slot(account: &Address) -> U256 {
    U256::from_be_bytes(keccak256(account).0)
}

/// Value stored for a registered key (never zero in practice).
pub fn key_commitment(key: &PublicKey) -> U256 {
    U256::from_be_bytes(keccak256(key.as_bytes()).0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use artex_crypto::Keypair;

    #[test]
    fn slots_and_commitments_are_distinct() {
        let a = Keypair::from_seed(&[1; 32]);
        let b = Keypair::from_seed(&[2; 32]);
        assert_ne!(key_registry_slot(&a.address()), key_registry_slot(&b.address()));
        assert_ne!(key_commitment(&a.public_key()), key_commitment(&b.public_key()));
        assert_ne!(key_commitment(&a.public_key()), U256::ZERO);
    }
}
