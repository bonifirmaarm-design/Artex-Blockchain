//! Encoding of values stored in the database.

use alloy_primitives::{B256, U256};
use alloy_rlp::{RlpDecodable, RlpEncodable};
use alloy_trie::Nibbles;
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

/// What the store keeps per account: the EVM-visible fields plus where its
/// storage lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StoredAccount {
    /// Nonce, balance and code hash.
    pub info: AccountInfo,
    /// Root of the account's storage trie.
    pub storage_root: B256,
    /// Id of the account's storage trie ([`crate::tables::NO_STORAGE`] if
    /// it has no storage).
    pub storage_id: u64,
}

#[derive(RlpEncodable, RlpDecodable)]
struct AccountRecord {
    nonce: u64,
    balance: U256,
    code_hash: B256,
    storage_root: B256,
    storage_id: u64,
}

pub(crate) fn encode_account(account: &StoredAccount) -> Vec<u8> {
    rlp_encode(&AccountRecord {
        nonce: account.info.nonce,
        balance: account.info.balance,
        code_hash: account.info.code_hash,
        storage_root: account.storage_root,
        storage_id: account.storage_id,
    })
}

pub(crate) fn decode_account(bytes: &[u8]) -> Result<StoredAccount, StorageError> {
    let r: AccountRecord = decode("account", bytes)?;
    Ok(StoredAccount {
        info: AccountInfo { nonce: r.nonce, balance: r.balance, code_hash: r.code_hash },
        storage_root: r.storage_root,
        storage_id: r.storage_id,
    })
}

/// `storage id ‖ slot` (8 + 32 bytes), so one storage trie's slots are
/// contiguous and can be collected by range.
pub(crate) fn storage_key(storage_id: u64, slot: &U256) -> [u8; 40] {
    let mut k = [0u8; 40];
    k[..8].copy_from_slice(&storage_id.to_be_bytes());
    k[8..].copy_from_slice(&slot.to_be_bytes::<32>());
    k
}

/// Inclusive key range covering every slot of a storage trie.
pub(crate) fn storage_range(storage_id: u64) -> ([u8; 40], [u8; 40]) {
    (storage_key(storage_id, &U256::ZERO), storage_key(storage_id, &U256::MAX))
}

/// `trie id ‖ path length ‖ packed path` (at most 8 + 1 + 32 bytes).
pub(crate) fn node_key(trie: u64, path: &Nibbles) -> Vec<u8> {
    let packed = path.pack();
    let mut k = Vec::with_capacity(packed.len().saturating_add(9));
    k.extend_from_slice(&trie.to_be_bytes());
    // A path has at most 64 nibbles, so its length fits in a byte.
    k.push(u8::try_from(path.len()).unwrap_or(u8::MAX));
    k.extend_from_slice(&packed);
    k
}

/// Inclusive key range covering every node of a trie.
pub(crate) fn node_range(trie: u64) -> ([u8; 8], [u8; 42]) {
    let mut end = [0xffu8; 42];
    end[..8].copy_from_slice(&trie.to_be_bytes());
    (trie.to_be_bytes(), end)
}

/// The trie id and path of a [`node_key`].
#[cfg(test)]
pub(crate) fn decode_node_key(key: &[u8]) -> Result<(u64, Nibbles), StorageError> {
    let bad = || StorageError::Corrupted("trie node key".into());
    let id: [u8; 8] = key.get(..8).and_then(|s| s.try_into().ok()).ok_or_else(bad)?;
    let len = usize::from(*key.get(8).ok_or_else(bad)?);
    let packed = key.get(9..).ok_or_else(bad)?;
    if len > 64 || packed.len() != len.div_ceil(2) {
        return Err(bad());
    }
    let path = Nibbles::unpack(packed).slice_unchecked(0, len);
    Ok((u64::from_be_bytes(id), path))
}

pub(crate) fn decode_u256(bytes: &[u8]) -> Result<U256, StorageError> {
    let arr: [u8; 32] =
        bytes.try_into().map_err(|_| StorageError::Corrupted("storage value length".into()))?;
    Ok(U256::from_be_bytes(arr))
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
        let account = StoredAccount {
            info: AccountInfo {
                nonce: 7,
                balance: U256::from(99u64),
                code_hash: B256::repeat_byte(3),
            },
            storage_root: B256::repeat_byte(4),
            storage_id: 12,
        };
        assert_eq!(decode_account(&encode_account(&account)).unwrap(), account);
        assert!(decode_account(&[0xc0]).is_err());
    }

    #[test]
    fn storage_keys_sort_by_trie_then_slot() {
        assert!(storage_key(1, &U256::MAX) < storage_key(2, &U256::ZERO));
        assert!(storage_key(1, &U256::from(1u64)) < storage_key(1, &U256::from(256u64)));
        let (start, end) = storage_range(5);
        assert!(start <= storage_key(5, &U256::from(9u64)) && storage_key(5, &U256::MAX) <= end);
        assert!(end < storage_key(6, &U256::ZERO));
    }

    #[test]
    fn node_keys_roundtrip_and_stay_in_their_trie_range() {
        let key = B256::repeat_byte(0xab);
        let full = Nibbles::unpack(key);
        for len in [0usize, 1, 2, 31, 63, 64] {
            let path = full.slice(..len);
            let k = node_key(3, &path);
            assert_eq!(decode_node_key(&k).unwrap(), (3, path));
            let (start, end) = node_range(3);
            assert!(start.as_slice() <= k.as_slice() && k.as_slice() <= end.as_slice());
            assert!(k.as_slice() < node_range(4).0.as_slice());
        }
        // Same packed bytes, different lengths: different keys.
        assert_ne!(node_key(0, &full.slice(..1)), node_key(0, &full.slice(..2)));
        assert!(decode_node_key(&[0; 8]).is_err());
        assert!(decode_node_key(&[0, 0, 0, 0, 0, 0, 0, 0, 3, 0xab]).is_err());
        assert!(decode_node_key(&[0, 0, 0, 0, 0, 0, 0, 0, 65]).is_err());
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
