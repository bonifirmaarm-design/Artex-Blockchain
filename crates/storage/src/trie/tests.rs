//! The incremental trie against alloy-trie's `HashBuilder`, built from
//! scratch over the same leaves.
//!
//! Keys are crafted rather than hashed: families of keys share long
//! prefixes and differ in a few nibbles anywhere, down to the last one, so
//! the tries get deep branches, long extensions, splits and collapses at
//! every depth, and short leaves and branches embedded in their parents.

#![allow(clippy::arithmetic_side_effects)] // test arithmetic on small known values

use super::*;
use alloy_trie::HashBuilder;
use proptest::collection::vec;
use proptest::prelude::*;
use std::cell::Cell;

/// An in-memory node table that counts reads.
#[derive(Default)]
struct Mem {
    nodes: BTreeMap<Nibbles, Vec<u8>>,
    reads: Cell<usize>,
}

impl NodeSource for Mem {
    fn node(&self, path: &Nibbles) -> Result<Option<Vec<u8>>, StorageError> {
        self.reads.set(self.reads.get() + 1);
        Ok(self.nodes.get(path).cloned())
    }
}

impl Mem {
    fn apply(&mut self, updates: &NodeUpdates) {
        assert!(
            updates.written.keys().all(|p| !updates.removed.contains(p)),
            "a path is both written and removed"
        );
        for p in &updates.removed {
            self.nodes.remove(p);
        }
        for (p, rlp) in &updates.written {
            self.nodes.insert(*p, rlp.clone());
        }
    }
}

fn reference_root(leaves: &BTreeMap<B256, Vec<u8>>) -> B256 {
    let mut hb = HashBuilder::default();
    for (k, v) in leaves {
        hb.add_leaf(Nibbles::unpack(k), v);
    }
    hb.root()
}

type Op = (B256, Option<Vec<u8>>);

/// Apply `ops` on top of the stored trie; nothing is written.
fn run(mem: &Mem, root: B256, ops: &[Op]) -> (B256, NodeUpdates) {
    let mut trie = Trie::new(mem, root);
    for (k, v) in ops {
        match v {
            Some(v) => trie.insert(k, v.clone()).unwrap(),
            None => trie.remove(k).unwrap(),
        }
    }
    trie.commit().unwrap()
}

fn apply_model(model: &mut BTreeMap<B256, Vec<u8>>, ops: &[Op]) {
    for (k, v) in ops {
        match v {
            Some(v) if !v.is_empty() => {
                model.insert(*k, v.clone());
            }
            _ => {
                model.remove(k);
            }
        }
    }
}

/// The stored nodes are exactly the trie reachable from `root`.
fn assert_tidy(mem: &Mem, root: B256) {
    let reachable = walk(mem, root).unwrap();
    let stored: BTreeSet<Nibbles> = mem.nodes.keys().copied().collect();
    assert_eq!(reachable, stored, "stale or missing nodes");
}

fn key_from_nibbles(nibbles: &[u8; 64]) -> B256 {
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = (nibbles[2 * i] << 4) | nibbles[2 * i + 1];
    }
    B256::from(out)
}

/// A key of one of a few families: a constant nibble pattern with up to
/// three nibbles changed at arbitrary depths.
fn key() -> impl Strategy<Value = B256> {
    (0u8..3, vec((0usize..64, 0u8..16), 0..4)).prop_map(|(family, edits)| {
        let mut nibbles = [family; 64];
        for (pos, value) in edits {
            nibbles[pos] = value;
        }
        key_from_nibbles(&nibbles)
    })
}

/// Short values make deep leaves (and branches over them) shorter than 32
/// bytes, so they are embedded in their parents instead of hashed.
fn value() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![vec(any::<u8>(), 1..4), vec(any::<u8>(), 1..48)]
}

fn batches() -> impl Strategy<Value = (Vec<Vec<Op>>, Vec<Op>)> {
    vec(key(), 1..40).prop_flat_map(|pool| {
        let n = pool.len();
        let ops = move || vec((0..n, proptest::option::weighted(0.7, value())), 0..24);
        (vec(ops(), 1..10), ops()).prop_map(move |(batches, decoy)| {
            let resolve = |ops: Vec<(usize, Option<Vec<u8>>)>| -> Vec<Op> {
                ops.into_iter().map(|(i, v)| (pool[i], v)).collect()
            };
            (batches.into_iter().map(resolve).collect(), resolve(decoy))
        })
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn incremental_root_matches_a_from_scratch_build((batches, decoy) in batches()) {
        let mut mem = Mem::default();
        let mut root = EMPTY_ROOT_HASH;
        let mut model = BTreeMap::new();
        for ops in &batches {
            // A dry run of unrelated changes leaves no trace.
            let mut with_decoy = model.clone();
            apply_model(&mut with_decoy, &decoy);
            prop_assert_eq!(run(&mem, root, &decoy).0, reference_root(&with_decoy));

            let (new_root, updates) = run(&mem, root, ops);
            apply_model(&mut model, ops);
            prop_assert_eq!(new_root, reference_root(&model));
            mem.apply(&updates);
            root = new_root;
            assert_tidy(&mem, root);

            // Re-applying the same values changes nothing and writes nothing.
            let same: Vec<Op> = model.iter().map(|(k, v)| (*k, Some(v.clone()))).collect();
            let (again, updates) = run(&mem, root, &same);
            prop_assert_eq!(again, root);
            prop_assert!(updates.is_empty(), "no-op wrote {:?}", updates);
        }
        // Removing everything empties the table.
        let all: Vec<Op> = model.keys().map(|k| (*k, None)).collect();
        let (empty, updates) = run(&mem, root, &all);
        prop_assert_eq!(empty, EMPTY_ROOT_HASH);
        mem.apply(&updates);
        prop_assert!(mem.nodes.is_empty());
    }
}

#[test]
fn embedded_nodes_are_exercised() {
    // Two keys differing only in the last nibble, with one-byte values:
    // both leaves and the branch over them are shorter than 32 bytes.
    let a = [0u8; 64];
    let mut b = a;
    b[63] = 1;
    let (a_key, b_key) = (key_from_nibbles(&a), key_from_nibbles(&b));
    let mem = Mem::default();
    let ops = vec![(a_key, Some(vec![1])), (b_key, Some(vec![2]))];
    let (root, updates) = run(&mem, EMPTY_ROOT_HASH, &ops);
    let mut model = BTreeMap::new();
    apply_model(&mut model, &ops);
    assert_eq!(root, reference_root(&model));
    let embedded = updates.written.iter().filter(|(p, rlp)| !p.is_empty() && rlp.len() < 32);
    assert_eq!(embedded.count(), 3, "two leaves and a branch are embedded");
}

#[test]
fn reads_follow_the_changes_not_the_size() {
    let mut mem = Mem::default();
    let leaves: Vec<Op> = (0u64..20_000)
        .map(|i| (keccak256(i.to_be_bytes()), Some(vec![0x80 | (i % 100) as u8; 33])))
        .collect();
    let (root, updates) = run(&mem, EMPTY_ROOT_HASH, &leaves);
    assert_eq!(mem.reads.get(), 0, "an empty trie reads nothing");
    mem.apply(&updates);
    let mut model = BTreeMap::new();
    apply_model(&mut model, &leaves);
    assert_eq!(root, reference_root(&model));

    // 20k keys: about 4 levels of branches. One insert, update or removal
    // reads one path, plus at most a sibling to collapse into.
    for op in [
        (keccak256(b"new"), Some(vec![1; 40])),
        (keccak256(7u64.to_be_bytes()), Some(vec![2; 40])),
        (keccak256(9u64.to_be_bytes()), None),
    ] {
        mem.reads.set(0);
        let (new_root, updates) = run(&mem, root, std::slice::from_ref(&op));
        assert!(mem.reads.get() <= 8, "{} reads", mem.reads.get());
        assert!(updates.written.len() <= 8, "{} writes", updates.written.len());
        let mut m = model.clone();
        apply_model(&mut m, &[op]);
        assert_eq!(new_root, reference_root(&m));
    }
}

#[test]
fn damaged_nodes_are_reported() {
    let mut mem = Mem::default();
    let leaves: Vec<Op> =
        (0u64..300).map(|i| (keccak256(i.to_be_bytes()), Some(vec![1; 40]))).collect();
    let (root, updates) = run(&mem, EMPTY_ROOT_HASH, &leaves);
    mem.apply(&updates);
    let op = [(keccak256(1u64.to_be_bytes()), Some(vec![2; 40]))];
    let first_byte = Nibbles::unpack(op[0].0).get(0).unwrap();
    let below_root = Nibbles::from_nibbles_unchecked([first_byte]);

    for path in [Nibbles::new(), below_root] {
        // Altered.
        let original = mem.nodes.get(&path).unwrap().clone();
        let mut bad = original.clone();
        *bad.last_mut().unwrap() ^= 1;
        mem.nodes.insert(path, bad);
        let mut trie = Trie::new(&mem, root);
        assert!(matches!(trie.insert(&op[0].0, vec![2; 40]), Err(StorageError::Corrupted(_))));
        // Missing.
        mem.nodes.remove(&path);
        let mut trie = Trie::new(&mem, root);
        assert!(matches!(trie.remove(&op[0].0), Err(StorageError::Corrupted(_))));
        mem.nodes.insert(path, original);
    }
    // A wrong expected root is caught at the first read.
    let mut trie = Trie::new(&mem, B256::repeat_byte(1));
    assert!(matches!(trie.insert(&op[0].0, vec![2; 40]), Err(StorageError::Corrupted(_))));
    assert!(matches!(walk(&mem, B256::repeat_byte(1)), Err(StorageError::Corrupted(_))));
    // Intact again.
    assert_eq!(run(&mem, root, &[]).0, root);
    assert_tidy(&mem, root);
}

#[test]
fn untouched_trie_keeps_its_root_without_reading() {
    let mem = Mem::default();
    let root = B256::repeat_byte(7);
    let (same, updates) = Trie::new(&mem, root).commit().unwrap();
    assert_eq!((same, updates.is_empty(), mem.reads.get()), (root, true, 0));
    // Removing from an empty trie, or inserting an empty value, is a no-op.
    let mut trie = Trie::new(&mem, EMPTY_ROOT_HASH);
    trie.remove(&B256::ZERO).unwrap();
    trie.insert(&B256::ZERO, vec![]).unwrap();
    assert_eq!(trie.commit().unwrap(), (EMPTY_ROOT_HASH, NodeUpdates::default()));
}
