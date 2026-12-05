//! Incremental Ethereum Merkle-Patricia trie over path-indexed nodes.
//!
//! Every node of a trie (branch, extension, leaf — embedded ones too) is
//! stored under its absolute nibble path, as the RLP Ethereum hashes. A
//! [`Trie`] starts from a known root hash and loads only the nodes on the
//! paths it touches; updates are applied in memory, and [`Trie::commit`]
//! re-hashes the changed nodes bottom-up and returns the root together with
//! the node writes and deletions. Nothing is written by this module: the
//! caller applies [`NodeUpdates`] in its own transaction, or drops them for
//! a dry run.
//!
//! Each loaded node is checked against the reference its parent holds (its
//! hash, or its bytes when embedded) and the root against the expected root
//! hash, so a missing or altered node surfaces as
//! [`StorageError::Corrupted`] instead of a wrong root.
//!
//! The encoding is alloy-trie's (`LeafNodeRef`, `ExtensionNodeRef`,
//! `BranchNodeRef`, `RlpNode`), the same `HashBuilder` uses, so roots are
//! bit-identical to Ethereum's.

use alloy_primitives::{B256, keccak256};
use alloy_rlp::{Decodable, Encodable};
use alloy_trie::nodes::{BranchNodeRef, ExtensionNodeRef, LeafNodeRef, RlpNode, TrieNode};
use alloy_trie::{EMPTY_ROOT_HASH, Nibbles, TrieMask};
use artex_interfaces::StorageError;
use std::collections::{BTreeMap, BTreeSet};

/// Length of every key, in nibbles: keys are Keccak-256 hashes.
pub(crate) const KEY_NIBBLES: usize = 64;

/// Where the nodes of one trie are read from.
pub(crate) trait NodeSource {
    /// RLP of the node stored at `path`, if any.
    fn node(&self, path: &Nibbles) -> Result<Option<Vec<u8>>, StorageError>;
}

/// Node changes produced by [`Trie::commit`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct NodeUpdates {
    /// New RLP of every changed or new node, by path.
    pub written: BTreeMap<Nibbles, Vec<u8>>,
    /// Paths whose node no longer exists (disjoint from `written`).
    pub removed: BTreeSet<Nibbles>,
}

impl NodeUpdates {
    /// Whether there is nothing to write.
    pub(crate) fn is_empty(&self) -> bool {
        self.written.is_empty() && self.removed.is_empty()
    }
}

enum Node {
    /// `key` is the rest of the full key below the node's path.
    Leaf { key: Nibbles, value: Vec<u8> },
    /// `key` is never empty and the child is always a branch.
    Extension { key: Nibbles, child: Child },
    /// At least two children; secure-trie branches never hold a value.
    Branch { children: Box<[Child; 16]> },
}

enum Child {
    Empty,
    /// Unchanged subtree, known only by the reference its parent holds.
    Stored(RlpNode),
    /// A node held in memory: loaded (and possibly changed) or new.
    Live {
        node: Box<Node>,
        /// The reference the node was loaded with, if it was loaded from
        /// this very path: an unchanged node is not written again.
        loaded: Option<RlpNode>,
    },
}

impl Child {
    fn live(node: Node) -> Self {
        Self::Live { node: Box::new(node), loaded: None }
    }

    fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }
}

fn corrupted(what: &str, path: &Nibbles) -> StorageError {
    StorageError::Corrupted(format!("trie node at {path:?}: {what}"))
}

/// `a ‖ b`, refusing paths longer than a key.
fn join(a: &Nibbles, b: &Nibbles) -> Result<Nibbles, StorageError> {
    if a.len().saturating_add(b.len()) > KEY_NIBBLES {
        return Err(corrupted("path longer than a key", a));
    }
    Ok(a.join(b))
}

/// `path ‖ nibble`.
fn child_path(path: &Nibbles, nibble: u8) -> Result<Nibbles, StorageError> {
    if path.len() >= KEY_NIBBLES || nibble > 0xf {
        return Err(corrupted("branch at full key depth", path));
    }
    let mut p = *path;
    p.push_unchecked(nibble);
    Ok(p)
}

/// Nibbles `from..` of `n` (empty if `from` is past the end).
fn suffix(n: &Nibbles, from: usize) -> Nibbles {
    n.slice_unchecked(from.min(n.len()), n.len())
}

/// Nibbles `..to` of `n`.
fn prefix(n: &Nibbles, to: usize) -> Nibbles {
    n.slice_unchecked(0, to.min(n.len()))
}

fn nibble_at(n: &Nibbles, i: usize, path: &Nibbles) -> Result<u8, StorageError> {
    n.get(i).ok_or_else(|| corrupted("key too short", path))
}

fn slot(children: &mut [Child; 16], nibble: u8) -> Result<&mut Child, StorageError> {
    children
        .get_mut(usize::from(nibble))
        .ok_or_else(|| StorageError::Corrupted(format!("nibble {nibble} out of range")))
}

fn empty_children() -> Box<[Child; 16]> {
    Box::new(std::array::from_fn(|_| Child::Empty))
}

/// A trie being updated. Created from a root hash; reads nodes on demand.
pub(crate) struct Trie<'s, S: NodeSource + ?Sized> {
    source: &'s S,
    root: Child,
    removed: BTreeSet<Nibbles>,
}

impl<'s, S: NodeSource + ?Sized> Trie<'s, S> {
    /// The trie whose root hash is `root`, with nodes in `source`.
    pub(crate) fn new(source: &'s S, root: B256) -> Self {
        let root = if root == EMPTY_ROOT_HASH {
            Child::Empty
        } else {
            Child::Stored(RlpNode::word_rlp(&root))
        };
        Self { source, root, removed: BTreeSet::new() }
    }

    /// Set `key` to `value`; an empty value removes the key.
    pub(crate) fn insert(&mut self, key: &B256, value: Vec<u8>) -> Result<(), StorageError> {
        if value.is_empty() {
            return self.remove(key);
        }
        let key = Nibbles::unpack(key);
        insert_at(self.source, &mut self.root, Nibbles::new(), &key, value)
    }

    /// Remove `key` (a no-op if it is absent).
    pub(crate) fn remove(&mut self, key: &B256) -> Result<(), StorageError> {
        let key = Nibbles::unpack(key);
        remove_at(self.source, &mut self.removed, &mut self.root, Nibbles::new(), &key).map(drop)
    }

    /// The root hash after the updates, and the node changes that store it.
    pub(crate) fn commit(self) -> Result<(B256, NodeUpdates), StorageError> {
        let mut updates = NodeUpdates::default();
        let mut present = BTreeSet::new();
        let root = match &self.root {
            Child::Empty => EMPTY_ROOT_HASH,
            Child::Stored(r) => {
                r.as_hash().ok_or_else(|| corrupted("root is not a hash", &Nibbles::new()))?
            }
            Child::Live { node, loaded } => {
                let path = Nibbles::new();
                let rlp = encode(node, &path, &mut updates, &mut present)?;
                let hash = keccak256(&rlp);
                present.insert(path);
                // The root is always referenced by hash, even when short.
                if loaded.as_ref().and_then(|r| r.as_hash()) != Some(hash) {
                    updates.written.insert(path, rlp);
                }
                hash
            }
        };
        updates.removed = self.removed.into_iter().filter(|p| !present.contains(p)).collect();
        Ok((root, updates))
    }
}

/// Load the node a parent references as `reference`, stored at `path`.
fn load<S: NodeSource + ?Sized>(
    source: &S,
    path: &Nibbles,
    reference: &RlpNode,
) -> Result<Node, StorageError> {
    let rlp = source.node(path)?.ok_or_else(|| corrupted("missing", path))?;
    let matches = match reference.as_hash() {
        Some(hash) => keccak256(&rlp) == hash,
        None => rlp.as_slice() == reference.as_slice(),
    };
    if !matches {
        return Err(corrupted("does not match its parent's reference", path));
    }
    let node = TrieNode::decode(&mut rlp.as_slice())
        .map_err(|e| corrupted(&format!("undecodable: {e}"), path))?;
    let depth = path.len();
    match node {
        TrieNode::Leaf(leaf) if depth.saturating_add(leaf.key.len()) == KEY_NIBBLES => {
            Ok(Node::Leaf { key: leaf.key, value: leaf.value })
        }
        TrieNode::Extension(ext)
            if !ext.key.is_empty() && depth.saturating_add(ext.key.len()) < KEY_NIBBLES =>
        {
            Ok(Node::Extension { key: ext.key, child: Child::Stored(ext.child) })
        }
        TrieNode::Branch(branch) if depth < KEY_NIBBLES && branch.state_mask.count_ones() >= 2 => {
            let mut children = empty_children();
            let mut stack = branch.stack.into_iter();
            for nibble in 0..16u8 {
                if branch.state_mask.is_bit_set(nibble) {
                    let r = stack.next().ok_or_else(|| corrupted("short branch", path))?;
                    *slot(&mut children, nibble)? = Child::Stored(r);
                }
            }
            Ok(Node::Branch { children })
        }
        _ => Err(corrupted("malformed for its depth", path)),
    }
}

/// Turn a `Stored` child into a `Live` one.
fn resolve<S: NodeSource + ?Sized>(
    source: &S,
    child: &mut Child,
    path: &Nibbles,
) -> Result<(), StorageError> {
    if let Child::Stored(r) = child {
        let node = load(source, path, r)?;
        *child = Child::Live { node: Box::new(node), loaded: Some(r.clone()) };
    }
    Ok(())
}

fn insert_at<S: NodeSource + ?Sized>(
    source: &S,
    child: &mut Child,
    path: Nibbles,
    key: &Nibbles,
    value: Vec<u8>,
) -> Result<(), StorageError> {
    resolve(source, child, &path)?;
    let rest = suffix(key, path.len());
    let node = match child {
        Child::Empty => {
            *child = Child::live(Node::Leaf { key: rest, value });
            return Ok(());
        }
        Child::Live { node, .. } => node,
        Child::Stored(_) => return Err(corrupted("unresolved", &path)),
    };
    match node.as_mut() {
        Node::Leaf { key: leaf_key, value: leaf_value } => {
            if *leaf_key == rest {
                *leaf_value = value;
                return Ok(());
            }
            // Both keys have the same length and differ: split at the first
            // differing nibble. The old leaf moves one level down.
            let common = leaf_key.common_prefix_length(&rest);
            let old_nibble = nibble_at(leaf_key, common, &path)?;
            let new_nibble = nibble_at(&rest, common, &path)?;
            let below = common.saturating_add(1);
            let mut children = empty_children();
            *slot(&mut children, old_nibble)? = Child::live(Node::Leaf {
                key: suffix(leaf_key, below),
                value: std::mem::take(leaf_value),
            });
            *slot(&mut children, new_nibble)? =
                Child::live(Node::Leaf { key: suffix(&rest, below), value });
            **node = with_prefix(prefix(&rest, common), Node::Branch { children });
        }
        Node::Extension { key: ext_key, child: ext_child } => {
            let common = ext_key.common_prefix_length(&rest);
            if common == ext_key.len() {
                let below = join(&path, ext_key)?;
                return insert_at(source, ext_child, below, key, value);
            }
            // The new key leaves the extension part-way: a branch takes the
            // place of the differing nibble. The extension's child keeps its
            // absolute path, so it is moved, not rewritten.
            let ext_nibble = nibble_at(ext_key, common, &path)?;
            let new_nibble = nibble_at(&rest, common, &path)?;
            let below = common.saturating_add(1);
            let old_child = std::mem::replace(ext_child, Child::Empty);
            let mut children = empty_children();
            *slot(&mut children, ext_nibble)? = if below == ext_key.len() {
                old_child
            } else {
                Child::live(Node::Extension { key: suffix(ext_key, below), child: old_child })
            };
            *slot(&mut children, new_nibble)? =
                Child::live(Node::Leaf { key: suffix(&rest, below), value });
            **node = with_prefix(prefix(&rest, common), Node::Branch { children });
        }
        Node::Branch { children } => {
            let nibble = nibble_at(&rest, 0, &path)?;
            let below = child_path(&path, nibble)?;
            return insert_at(source, slot(children, nibble)?, below, key, value);
        }
    }
    Ok(())
}

/// `branch`, behind an extension over `key` unless `key` is empty.
fn with_prefix(key: Nibbles, branch: Node) -> Node {
    if key.is_empty() { branch } else { Node::Extension { key, child: Child::live(branch) } }
}

/// Remove `key` below `child`; returns whether it was present.
fn remove_at<S: NodeSource + ?Sized>(
    source: &S,
    removed: &mut BTreeSet<Nibbles>,
    child: &mut Child,
    path: Nibbles,
    key: &Nibbles,
) -> Result<bool, StorageError> {
    if child.is_empty() {
        return Ok(false);
    }
    resolve(source, child, &path)?;
    let rest = suffix(key, path.len());
    let Child::Live { node, .. } = child else {
        return Err(corrupted("unresolved", &path));
    };
    match node.as_mut() {
        Node::Leaf { key: leaf_key, .. } => {
            if *leaf_key != rest {
                return Ok(false);
            }
            removed.insert(path);
            *child = Child::Empty;
        }
        Node::Extension { key: ext_key, child: ext_child } => {
            if !rest.starts_with(ext_key) {
                return Ok(false);
            }
            let below = join(&path, ext_key)?;
            if !remove_at(source, removed, ext_child, below, key)? {
                return Ok(false);
            }
            // The branch below may have collapsed into a leaf or an
            // extension: absorb it.
            let ext_key = *ext_key;
            let taken = std::mem::replace(ext_child, Child::Empty);
            **node = match taken {
                Child::Empty => {
                    removed.insert(path);
                    *child = Child::Empty;
                    return Ok(true);
                }
                Child::Live { node: below_node, loaded } => match *below_node {
                    Node::Leaf { key: k, value } => {
                        removed.insert(below);
                        Node::Leaf { key: join(&ext_key, &k)?, value }
                    }
                    Node::Extension { key: k, child: c } => {
                        removed.insert(below);
                        Node::Extension { key: join(&ext_key, &k)?, child: c }
                    }
                    branch @ Node::Branch { .. } => Node::Extension {
                        key: ext_key,
                        child: Child::Live { node: Box::new(branch), loaded },
                    },
                },
                stored @ Child::Stored(_) => Node::Extension { key: ext_key, child: stored },
            };
        }
        Node::Branch { children } => {
            let nibble = nibble_at(&rest, 0, &path)?;
            let below = child_path(&path, nibble)?;
            if !remove_at(source, removed, slot(children, nibble)?, below, key)? {
                return Ok(false);
            }
            let mut left = children.iter().enumerate().filter(|(_, c)| !c.is_empty());
            let (only, more) = (left.next().map(|(i, _)| i), left.next().is_some());
            if more {
                return Ok(true);
            }
            let Some(only) = only.and_then(|i| u8::try_from(i).ok()) else {
                // Not reachable for a well-formed branch (two or more
                // children before the removal); handled anyway.
                removed.insert(path);
                *child = Child::Empty;
                return Ok(true);
            };
            // One child left: the branch collapses into it.
            let only_path = child_path(&path, only)?;
            let taken = std::mem::replace(slot(children, only)?, Child::Empty);
            let (only_node, loaded) = match taken {
                Child::Live { node, loaded } => (node, loaded),
                Child::Stored(r) => {
                    let loaded = load(source, &only_path, &r)?;
                    if matches!(loaded, Node::Branch { .. }) {
                        // A branch stays where it is, unchanged.
                        **node = Node::Extension {
                            key: Nibbles::from_nibbles_unchecked([only]),
                            child: Child::Stored(r),
                        };
                        return Ok(true);
                    }
                    (Box::new(loaded), Some(r))
                }
                Child::Empty => return Err(corrupted("lost branch child", &path)),
            };
            let head = Nibbles::from_nibbles_unchecked([only]);
            **node = match *only_node {
                Node::Leaf { key: k, value } => {
                    removed.insert(only_path);
                    Node::Leaf { key: join(&head, &k)?, value }
                }
                Node::Extension { key: k, child: c } => {
                    removed.insert(only_path);
                    Node::Extension { key: join(&head, &k)?, child: c }
                }
                branch @ Node::Branch { .. } => Node::Extension {
                    key: head,
                    child: Child::Live { node: Box::new(branch), loaded },
                },
            };
        }
    }
    Ok(true)
}

/// RLP of a live node; writes every changed node below it into `updates`.
fn encode(
    node: &Node,
    path: &Nibbles,
    updates: &mut NodeUpdates,
    present: &mut BTreeSet<Nibbles>,
) -> Result<Vec<u8>, StorageError> {
    let mut rlp = Vec::new();
    match node {
        Node::Leaf { key, value } => LeafNodeRef::new(key, value).encode(&mut rlp),
        Node::Extension { key, child } => {
            let below = join(path, key)?;
            let reference = reference(child, &below, updates, present)?
                .ok_or_else(|| corrupted("extension without a child", path))?;
            ExtensionNodeRef::new(key, &reference).encode(&mut rlp);
        }
        Node::Branch { children } => {
            let mut stack = Vec::with_capacity(16);
            let mut mask = TrieMask::default();
            for (nibble, child) in (0u8..).zip(children.iter()) {
                if child.is_empty() {
                    continue;
                }
                let below = child_path(path, nibble)?;
                if let Some(r) = reference(child, &below, updates, present)? {
                    stack.push(r);
                    mask.set_bit(nibble);
                }
            }
            BranchNodeRef::new(&stack, mask).encode(&mut rlp);
        }
    }
    Ok(rlp)
}

/// How a parent refers to `child` (its RLP if short, else its hash).
fn reference(
    child: &Child,
    path: &Nibbles,
    updates: &mut NodeUpdates,
    present: &mut BTreeSet<Nibbles>,
) -> Result<Option<RlpNode>, StorageError> {
    match child {
        Child::Empty => Ok(None),
        Child::Stored(r) => Ok(Some(r.clone())),
        Child::Live { node, loaded } => {
            let rlp = encode(node, path, updates, present)?;
            let r = RlpNode::from_rlp(&rlp);
            present.insert(*path);
            if loaded.as_ref() != Some(&r) {
                updates.written.insert(*path, rlp);
            }
            Ok(Some(r))
        }
    }
}

/// Paths of every node reachable from `root`, each checked against its
/// parent's reference: the stored trie, as the store sees it.
#[cfg(test)]
pub(crate) fn walk<S: NodeSource + ?Sized>(
    source: &S,
    root: B256,
) -> Result<BTreeSet<Nibbles>, StorageError> {
    fn visit<S: NodeSource + ?Sized>(
        source: &S,
        path: Nibbles,
        reference: &RlpNode,
        out: &mut BTreeSet<Nibbles>,
    ) -> Result<(), StorageError> {
        let node = load(source, &path, reference)?;
        out.insert(path);
        match node {
            Node::Leaf { .. } => {}
            Node::Extension { key, child: Child::Stored(r) } => {
                visit(source, join(&path, &key)?, &r, out)?;
            }
            Node::Branch { children } => {
                for (nibble, child) in (0u8..).zip(children.iter()) {
                    if let Child::Stored(r) = child {
                        visit(source, child_path(&path, nibble)?, r, out)?;
                    }
                }
            }
            Node::Extension { .. } => return Err(corrupted("extension child", &path)),
        }
        Ok(())
    }
    let mut out = BTreeSet::new();
    if root != EMPTY_ROOT_HASH {
        visit(source, Nibbles::new(), &RlpNode::word_rlp(&root), &mut out)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
