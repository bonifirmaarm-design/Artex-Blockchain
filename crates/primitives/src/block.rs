//! Block headers and blocks.

use crate::{SignedTransaction, merkle_root};
use alloy_primitives::{Address, B256, Bloom, Bytes, keccak256};
use alloy_rlp::{RlpDecodable, RlpEncodable};
use artex_crypto::{CryptoError, Domain, Keypair, PublicKey, Signature};

/// A block header. Its Keccak-256 hash is the block hash.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct Header {
    /// Network the block belongs to.
    pub chain_id: u64,
    /// Hash of the parent header (zero for genesis).
    pub parent_hash: B256,
    /// Height; genesis is 0.
    pub number: u64,
    /// Unix time in milliseconds.
    pub timestamp_ms: u64,
    /// Validator that proposed the block; receives the priority fees.
    pub proposer: Address,
    /// Hash of the validator set that must sign this block.
    pub validators_hash: B256,
    /// World-state root after executing this block.
    pub state_root: B256,
    /// Merkle root of transaction hashes.
    pub tx_root: B256,
    /// Merkle root of receipt hashes.
    pub receipts_root: B256,
    /// Union of all receipt blooms, for fast log search.
    pub logs_bloom: Bloom,
    /// Gas used by all transactions.
    pub gas_used: u64,
    /// Gas limit of the block.
    pub gas_limit: u64,
    /// EIP-1559 base fee per gas, in wei (burned).
    pub base_fee_per_gas: u64,
    /// Free-form data, at most [`Header::MAX_EXTRA_DATA`] bytes.
    pub extra_data: Bytes,
}

impl Header {
    /// Maximum length of [`Header::extra_data`].
    pub const MAX_EXTRA_DATA: usize = 32;

    /// The block hash.
    pub fn hash(&self) -> B256 {
        keccak256(crate::rlp_encode(self))
    }
}

/// A block built by the proposer but not yet signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProposedBlock {
    /// The header, with all roots filled in.
    pub header: Header,
    /// Transactions in execution order.
    pub transactions: Vec<SignedTransaction>,
}

impl ProposedBlock {
    /// Sign the header as its proposer.
    pub fn seal(self, proposer: &Keypair) -> Result<Block, CryptoError> {
        if proposer.address() != self.header.proposer {
            return Err(CryptoError::InvalidKey("proposer key does not match header.proposer"));
        }
        let signature = proposer.sign(Domain::BlockProposal, self.header.hash().as_slice())?;
        Ok(Block { header: self.header, signature, transactions: self.transactions })
    }
}

/// A full block: header, proposer signature and transactions.
///
/// Note: the proposer signature only proves *who proposed* the block.
/// Finality comes from the [`crate::CommitCertificate`] stored next to it.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct Block {
    /// The header.
    pub header: Header,
    /// ML-DSA-65 signature of the proposer over the header hash.
    pub signature: Signature,
    /// Transactions in execution order.
    pub transactions: Vec<SignedTransaction>,
}

impl Block {
    /// The block hash.
    pub fn hash(&self) -> B256 {
        self.header.hash()
    }

    /// Check the proposer signature.
    pub fn verify_signature(&self, proposer_key: &PublicKey) -> Result<(), CryptoError> {
        if proposer_key.address() != self.header.proposer {
            return Err(CryptoError::InvalidSignature);
        }
        proposer_key.verify(Domain::BlockProposal, self.hash().as_slice(), &self.signature)
    }

    /// Check that the header commits to exactly these transactions.
    pub fn tx_root_matches(&self) -> bool {
        tx_root(&self.transactions) == self.header.tx_root
    }

    /// Canonical encoding.
    pub fn encode_bytes(&self) -> Vec<u8> {
        crate::rlp_encode(self)
    }

    /// Decode from [`Self::encode_bytes`] output.
    pub fn decode_bytes(bytes: &[u8]) -> alloy_rlp::Result<Self> {
        crate::rlp_decode_exact(bytes)
    }
}

/// Merkle root over transaction hashes.
pub fn tx_root(txs: &[SignedTransaction]) -> B256 {
    let hashes: Vec<B256> = txs.iter().map(SignedTransaction::hash).collect();
    merkle_root(&hashes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Transaction;
    use alloy_primitives::{TxKind, U256};

    pub(crate) fn header(proposer: Address) -> Header {
        Header {
            chain_id: 7777,
            parent_hash: B256::repeat_byte(1),
            number: 1,
            timestamp_ms: 1_700_000_000_000,
            proposer,
            validators_hash: B256::repeat_byte(3),
            state_root: B256::repeat_byte(2),
            tx_root: B256::ZERO,
            receipts_root: B256::ZERO,
            logs_bloom: Bloom::ZERO,
            gas_used: 0,
            gas_limit: 30_000_000,
            base_fee_per_gas: 1_000_000_000,
            extra_data: Bytes::new(),
        }
    }

    fn tx(k: &Keypair, nonce: u64) -> SignedTransaction {
        Transaction {
            chain_id: 7777,
            nonce,
            max_priority_fee_per_gas: 1,
            max_fee_per_gas: 2_000_000_000,
            gas_limit: 50_000,
            to: TxKind::Call(Address::repeat_byte(5)),
            value: U256::from(1u64),
            input: Bytes::new(),
        }
        .sign(k, nonce == 0)
        .unwrap()
    }

    #[test]
    fn seal_verify_roundtrip() {
        let proposer = Keypair::from_seed(&[10; 32]);
        let user = Keypair::from_seed(&[11; 32]);
        let txs = vec![tx(&user, 0), tx(&user, 1)];
        let mut h = header(proposer.address());
        h.tx_root = tx_root(&txs);
        let block = ProposedBlock { header: h, transactions: txs }.seal(&proposer).unwrap();

        block.verify_signature(&proposer.public_key()).unwrap();
        assert!(block.tx_root_matches());
        let bytes = block.encode_bytes();
        let back = Block::decode_bytes(&bytes).unwrap();
        assert_eq!(back, block);
        assert_eq!(back.encode_bytes(), bytes);
    }

    #[test]
    fn cannot_seal_for_someone_else() {
        let proposer = Keypair::from_seed(&[10; 32]);
        let other = Keypair::from_seed(&[12; 32]);
        let pb = ProposedBlock { header: header(proposer.address()), transactions: vec![] };
        assert!(pb.seal(&other).is_err());
    }

    #[test]
    fn signature_binds_header_and_proposer() {
        let proposer = Keypair::from_seed(&[10; 32]);
        let pb = ProposedBlock { header: header(proposer.address()), transactions: vec![] };
        let mut block = pb.seal(&proposer).unwrap();
        assert!(block.verify_signature(&Keypair::from_seed(&[12; 32]).public_key()).is_err());
        block.header.gas_used = 1;
        assert!(block.verify_signature(&proposer.public_key()).is_err());
    }

    #[test]
    fn swapped_transactions_detected() {
        let proposer = Keypair::from_seed(&[10; 32]);
        let user = Keypair::from_seed(&[11; 32]);
        let txs = vec![tx(&user, 0), tx(&user, 1)];
        let mut h = header(proposer.address());
        h.tx_root = tx_root(&txs);
        let mut block = ProposedBlock { header: h, transactions: txs }.seal(&proposer).unwrap();
        block.transactions.swap(0, 1);
        assert!(!block.tx_root_matches());
    }

    #[test]
    fn hash_covers_every_field() {
        let base = header(Address::ZERO);
        let mutations: Vec<fn(&mut Header)> = vec![
            |h| h.chain_id = 1,
            |h| h.parent_hash = B256::ZERO,
            |h| h.number = 2,
            |h| h.timestamp_ms = 0,
            |h| h.proposer = Address::repeat_byte(1),
            |h| h.validators_hash = B256::ZERO,
            |h| h.state_root = B256::ZERO,
            |h| h.tx_root = B256::repeat_byte(9),
            |h| h.receipts_root = B256::repeat_byte(9),
            |h| h.logs_bloom = Bloom::repeat_byte(1),
            |h| h.gas_used = 1,
            |h| h.gas_limit = 1,
            |h| h.base_fee_per_gas = 0,
            |h| h.extra_data = Bytes::from_static(b"x"),
        ];
        for (i, m) in mutations.into_iter().enumerate() {
            let mut h = base.clone();
            m(&mut h);
            assert_ne!(h.hash(), base.hash(), "field {i} not hashed");
        }
    }
}
