//! Binary Merkle tree over Keccak-256.

use alloy_primitives::{B256, keccak256};

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

/// Root of a binary Merkle tree over `leaves`.
///
/// * Leaves and inner nodes are domain-separated (`0x00` / `0x01`), so an
///   inner node can never be passed off as a leaf (second-preimage attack).
/// * An odd node is promoted unchanged instead of being duplicated, which
///   avoids the CVE-2012-2459 class of bugs from Bitcoin's tree.
/// * The root of an empty list is `keccak256([])`.
pub fn merkle_root(leaves: &[B256]) -> B256 {
    if leaves.is_empty() {
        return keccak256([]);
    }
    let mut level: Vec<B256> = leaves.iter().map(|l| hash_pair(LEAF_PREFIX, l, None)).collect();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| match pair {
                [a, b] => hash_pair(NODE_PREFIX, a, Some(b)),
                [a] => *a,
                _ => unreachable!("chunks(2) yields 1 or 2 items"),
            })
            .collect();
    }
    level[0]
}

fn hash_pair(prefix: u8, a: &B256, b: Option<&B256>) -> B256 {
    let mut buf = [0u8; 65];
    buf[0] = prefix;
    buf[1..33].copy_from_slice(a.as_slice());
    match b {
        Some(b) => {
            buf[33..].copy_from_slice(b.as_slice());
            keccak256(buf)
        }
        None => keccak256(&buf[..33]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(n: u8) -> B256 {
        B256::repeat_byte(n)
    }

    #[test]
    fn empty_and_single() {
        assert_eq!(merkle_root(&[]), keccak256([]));
        assert_ne!(merkle_root(&[h(1)]), h(1), "leaf must be hashed with prefix");
    }

    #[test]
    fn order_matters() {
        assert_ne!(merkle_root(&[h(1), h(2)]), merkle_root(&[h(2), h(1)]));
    }

    #[test]
    fn no_duplicate_last_leaf_collision() {
        assert_ne!(merkle_root(&[h(1), h(2), h(3)]), merkle_root(&[h(1), h(2), h(3), h(3)]));
    }

    #[test]
    fn inner_node_is_not_a_leaf() {
        let inner = hash_pair(NODE_PREFIX, &h(1), Some(&h(2)));
        assert_ne!(merkle_root(&[inner]), merkle_root(&[h(1), h(2)]));
    }

    #[test]
    fn every_leaf_affects_root() {
        let base: Vec<B256> = (0..9).map(h).collect();
        let root = merkle_root(&base);
        for i in 0..base.len() {
            let mut changed = base.clone();
            changed[i] = h(200);
            assert_ne!(merkle_root(&changed), root, "leaf {i} not committed");
        }
    }
}
