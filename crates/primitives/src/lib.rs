//! Consensus-critical data types of the Artex blockchain.
//!
//! Everything here is part of the protocol: changing a field or an encoding
//! is a hard fork. All types are RLP-encoded (as in Ethereum) and hashed with
//! Keccak-256; encodings are canonical, which the tests enforce.

mod block;
mod consensus;
mod fee;
mod genesis;
mod merkle;
mod receipt;
mod system;
mod transaction;

pub use alloy_primitives::{
    Address, B256, Bloom, Bytes, KECCAK256_EMPTY, Log, LogData, TxKind, U256,
};
pub use block::{Block, Header, ProposedBlock, tx_root};
pub use consensus::{
    CertificateError, CommitCertificate, CommitSignature, Validator, ValidatorSet,
    ValidatorSetError, Vote, VoteKind,
};
pub use fee::{
    BASE_FEE_MAX_CHANGE_DENOMINATOR, ELASTICITY_MULTIPLIER, MAX_BLOCK_SIZE_BYTES,
    MAX_TX_SIZE_BYTES, MIN_BASE_FEE_PER_GAS, next_base_fee,
};
pub use genesis::{Genesis, GenesisAccount, GenesisError};
pub use merkle::merkle_root;
pub use receipt::{Receipt, receipts_root};
pub use system::{
    KEY_REGISTRY_ADDRESS, ML_DSA_VERIFY_PRECOMPILE, key_commitment, key_registry_slot,
};
pub use transaction::{PQ_TX_TYPE, SignedTransaction, Transaction, TxError};

/// Hash of a transaction.
pub type TxHash = B256;
/// Hash of a block header.
pub type BlockHash = B256;
/// Height of a block.
pub type BlockNumber = u64;

/// The native coin has 18 decimals, like ETH.
pub const NATIVE_DECIMALS: u8 = 18;

/// `10^18`: one whole native coin in its smallest unit (wei).
pub const ONE_COIN: U256 = U256::from_limbs([1_000_000_000_000_000_000, 0, 0, 0]);

/// Encode an RLP value into a fresh buffer.
pub fn rlp_encode<T: alloy_rlp::Encodable + ?Sized>(value: &T) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.length());
    value.encode(&mut out);
    out
}

/// Decode an RLP value, requiring the whole input to be consumed.
pub fn rlp_decode_exact<T: alloy_rlp::Decodable>(mut bytes: &[u8]) -> alloy_rlp::Result<T> {
    let value = T::decode(&mut bytes)?;
    if !bytes.is_empty() {
        return Err(alloy_rlp::Error::Custom("trailing bytes"));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_coin_is_ten_pow_18() {
        assert_eq!(ONE_COIN, U256::from(10u64).pow(U256::from(NATIVE_DECIMALS)));
    }
}
