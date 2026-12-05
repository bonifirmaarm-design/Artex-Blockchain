//! Transaction receipts.

use crate::merkle_root;
use alloy_primitives::{B256, Bloom, Log, keccak256, logs_bloom};
use alloy_rlp::{RlpDecodable, RlpEncodable};

/// Outcome of executing one transaction, as in Ethereum.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct Receipt {
    /// Whether execution succeeded (a reverted call still pays gas).
    pub success: bool,
    /// Gas used by this and all previous transactions in the block.
    pub cumulative_gas_used: u64,
    /// Logs (events) emitted by contracts.
    pub logs: Vec<Log>,
}

impl Receipt {
    /// Bloom filter over this receipt's logs (for `eth_getLogs`).
    pub fn bloom(&self) -> Bloom {
        logs_bloom(self.logs.iter())
    }

    /// Keccak-256 of the RLP encoding.
    pub fn hash(&self) -> B256 {
        keccak256(crate::rlp_encode(self))
    }
}

/// Merkle root over receipt hashes, committed in the block header.
pub fn receipts_root(receipts: &[Receipt]) -> B256 {
    let hashes: Vec<B256> = receipts.iter().map(Receipt::hash).collect();
    merkle_root(&hashes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Address, Bytes, LogData};

    fn log() -> Log {
        Log {
            address: Address::repeat_byte(0xaa),
            data: LogData::new_unchecked(vec![B256::repeat_byte(1)], Bytes::from_static(b"x")),
        }
    }

    #[test]
    fn rlp_roundtrip() {
        let r = Receipt { success: true, cumulative_gas_used: 21_000, logs: vec![log(), log()] };
        let bytes = crate::rlp_encode(&r);
        assert_eq!(crate::rlp_decode_exact::<Receipt>(&bytes).unwrap(), r);
    }

    #[test]
    fn bloom_contains_log_address_and_topic() {
        let r = Receipt { success: true, cumulative_gas_used: 1, logs: vec![log()] };
        let bloom = r.bloom();
        assert!(bloom.contains_input(alloy_primitives::BloomInput::Raw(
            Address::repeat_byte(0xaa).as_slice()
        )));
        assert!(
            bloom
                .contains_input(alloy_primitives::BloomInput::Raw(B256::repeat_byte(1).as_slice()))
        );
        assert_eq!(Receipt { logs: vec![], ..r }.bloom(), Bloom::ZERO);
    }

    #[test]
    fn status_is_committed() {
        let ok = Receipt { success: true, cumulative_gas_used: 5, logs: vec![] };
        let failed = Receipt { success: false, ..ok.clone() };
        assert_ne!(receipts_root(&[ok]), receipts_root(&[failed]));
    }
}
