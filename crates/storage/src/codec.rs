//! Encoding of values stored in the database.

use alloy_primitives::{Address, B256, U256};
use alloy_rlp::{RlpDecodable, RlpEncodable};
use artex_interfaces::{AccountInfo, StorageError, TxLocation};
use artex_primitives::{rlp_decode_exact, rlp_encode};

/// Map any database error into [`StorageError::Database`].
pub(crate) fn db<E: core::fmt::Display>(e: E) -> StorageError {
    StorageError::Database(e.to_string())
}

/// Decode an RLP value read from disk; failure means corruption.
pub(crate) fn decode<T: alloy_rlp::Decodable>(what: &str, bytes: &[u8]) -> Result<T, StorageError> {
    rlp_decode_exact(bytes).map_err(|e| StorageError::Corrupted(format!("{what}: {e}")))
}

#[derive(RlpEncodable, RlpDecodable)]
struct AccountRecord {
    nonce: u64,
    balance: U256,
    code_hash: B256,
}

pub(crate) fn encode_account(info: &AccountInfo) -> Vec<u8> {
    rlp_encode(&AccountRecord {
        nonce: info.nonce,
        balance: info.balance,
        code_hash: info.code_hash,
    })
}

pub(crate) fn decode_account(bytes: &[u8]) -> Result<AccountInfo, StorageError> {
    let r: AccountRecord = decode("account", bytes)?;
    Ok(AccountInfo { nonce: r.nonce, balance: r.balance, code_hash: r.code_hash })
}

/// `address ‖ slot` (20 + 32 bytes), so one account's slots are contiguous.
pub(crate) fn storage_key(address: &Address, slot: &U256) -> [u8; 52] {
    let mut k = [0u8; 52];
    k[..20].copy_from_slice(address.as_slice());
    k[20..].copy_from_slice(&slot.to_be_bytes::<32>());
    k
}

/// Inclusive key range covering every slot of `address`.
pub(crate) fn storage_range(address: &Address) -> ([u8; 52], [u8; 52]) {
    (storage_key(address, &U256::ZERO), storage_key(address, &U256::MAX))
}

pub(crate) fn slot_from_key(key: &[u8]) -> Result<U256, StorageError> {
    let slot: [u8; 32] = key
        .get(20..52)
        .and_then(|s| s.try_into().ok())
        .ok_or_else(|| StorageError::Corrupted("storage key length".into()))?;
    Ok(U256::from_be_bytes(slot))
}

pub(crate) fn decode_u256(bytes: &[u8]) -> Result<U256, StorageError> {
    let arr: [u8; 32] =
        bytes.try_into().map_err(|_| StorageError::Corrupted("storage value length".into()))?;
    Ok(U256::from_be_bytes(arr))
}

pub(crate) fn decode_b256(what: &str, bytes: &[u8]) -> Result<B256, StorageError> {
    B256::try_from(bytes).map_err(|_| StorageError::Corrupted(format!("{what} length")))
}

pub(crate) fn encode_location(block_number: u64, index: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&block_number.to_be_bytes());
    out[8..].copy_from_slice(&index.to_be_bytes());
    out
}

pub(crate) fn decode_location(
    bytes: &[u8],
    block_hash: impl FnOnce(u64) -> Result<B256, StorageError>,
) -> Result<TxLocation, StorageError> {
    let arr: [u8; 12] =
        bytes.try_into().map_err(|_| StorageError::Corrupted("tx location length".into()))?;
    let mut n = [0u8; 8];
    n.copy_from_slice(&arr[..8]);
    let mut i = [0u8; 4];
    i.copy_from_slice(&arr[8..]);
    let block_number = u64::from_be_bytes(n);
    Ok(TxLocation {
        block_hash: block_hash(block_number)?,
        block_number,
        index: u32::from_be_bytes(i),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_roundtrip() {
        let info =
            AccountInfo { nonce: 7, balance: U256::from(99u64), code_hash: B256::repeat_byte(3) };
        assert_eq!(decode_account(&encode_account(&info)).unwrap(), info);
        assert!(decode_account(&[0xc0]).is_err());
    }

    #[test]
    fn storage_keys_sort_by_account_then_slot() {
        let a = Address::repeat_byte(1);
        let b = Address::repeat_byte(2);
        assert!(storage_key(&a, &U256::MAX) < storage_key(&b, &U256::ZERO));
        assert!(storage_key(&a, &U256::from(1u64)) < storage_key(&a, &U256::from(256u64)));
        let k = storage_key(&a, &U256::from(42u64));
        assert_eq!(slot_from_key(&k).unwrap(), U256::from(42u64));
    }

    #[test]
    fn location_roundtrip() {
        let enc = encode_location(123_456, 7);
        let loc = decode_location(&enc, |_| Ok(B256::repeat_byte(9))).unwrap();
        assert_eq!(
            (loc.block_number, loc.index, loc.block_hash),
            (123_456, 7, B256::repeat_byte(9))
        );
        assert!(decode_location(&enc[..11], |_| Ok(B256::ZERO)).is_err());
    }
}
