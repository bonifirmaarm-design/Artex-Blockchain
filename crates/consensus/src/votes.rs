//! Vote counting for one `(height, round, kind)`.

use crate::message::SignedVote;
use artex_primitives::B256;
use std::collections::BTreeMap;

/// Conflicting votes kept per validator (beyond the counted one).
pub(crate) const MAX_CONFLICTING_PER_VALIDATOR: usize = 2;

/// Result of adding a vote to a [`VoteSet`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AddVote {
    /// First vote of this validator: counted.
    Added,
    /// A vote this validator already sent: ignored.
    Duplicate,
    /// Same validator, different block: equivocation. The new vote is not
    /// counted, only kept as a signed statement; the counted vote is
    /// returned for the evidence.
    Conflict(Box<SignedVote>),
    /// The validator already sent too many conflicting votes: dropped.
    Ignored,
}

#[derive(Debug, Clone)]
struct Entry {
    /// The first vote received: the only one counted.
    vote: SignedVote,
    power: u64,
    /// Later votes for other blocks (equivocation), bounded.
    conflicting: Vec<SignedVote>,
}

impl Entry {
    fn signed_for(&self, block_hash: &B256) -> Option<&SignedVote> {
        std::iter::once(&self.vote)
            .chain(&self.conflicting)
            .find(|v| v.vote.block_hash == *block_hash)
    }
}

/// Votes of one kind in one round.
///
/// Each validator is **counted** once, with its first vote: every tally
/// (`power_for`, `total_power`, quorums for locking, timeouts and commits)
/// uses only counted votes. Conflicting votes are kept as signed statements:
/// they are evidence, and they may still prove that 2f+1 distinct validators
/// signed a prevote for a block ([`Self::proof_power_for`]), which is what a
/// proof-of-lock is. Without that, an equivocator could show different
/// votes to different honest nodes and leave them unable to agree on any
/// proof-of-lock, stalling the network (CometBFT solves the same problem
/// with its "peer maj23" messages).
///
/// The caller verifies signatures and the vote's height/round/kind before
/// adding.
#[derive(Debug, Clone, Default)]
pub(crate) struct VoteSet {
    entries: BTreeMap<u32, Entry>,
    power_by_block: BTreeMap<B256, u64>,
    total_power: u64,
}

impl VoteSet {
    /// Whether [`Self::add`] would keep a vote of `index` for `block_hash`
    /// (checked before spending time on its signature).
    pub(crate) fn accepts(&self, index: u32, block_hash: &B256) -> bool {
        match self.entries.get(&index) {
            None => true,
            Some(e) => {
                e.signed_for(block_hash).is_none()
                    && e.conflicting.len() < MAX_CONFLICTING_PER_VALIDATOR
            }
        }
    }

    /// Whether [`Self::add_past_cap`] would keep a vote of `index` for
    /// `block_hash`.
    pub(crate) fn accepts_past_cap(&self, index: u32, block_hash: &B256) -> bool {
        self.entries.get(&index).is_none_or(|e| e.signed_for(block_hash).is_none())
    }

    /// Add `vote` of a validator with `power`.
    pub(crate) fn add(&mut self, vote: SignedVote, power: u64) -> AddVote {
        self.add_inner(vote, power, false)
    }

    /// Like [`Self::add`], but a conflicting vote is kept even past the cap.
    /// Only for a vote that a proof-of-lock we are checking needs: an
    /// equivocator must not be able to hide it behind junk votes. The caller
    /// bounds how many blocks that can be.
    pub(crate) fn add_past_cap(&mut self, vote: SignedVote, power: u64) -> AddVote {
        self.add_inner(vote, power, true)
    }

    fn add_inner(&mut self, vote: SignedVote, power: u64, past_cap: bool) -> AddVote {
        let hash = vote.vote.block_hash;
        match self.entries.get_mut(&vote.validator_index) {
            Some(e) if e.signed_for(&hash).is_some() => AddVote::Duplicate,
            Some(e) if !past_cap && e.conflicting.len() >= MAX_CONFLICTING_PER_VALIDATOR => {
                AddVote::Ignored
            }
            Some(e) => {
                e.conflicting.push(vote);
                AddVote::Conflict(Box::new(e.vote.clone()))
            }
            None => {
                let entry = self.power_by_block.entry(hash).or_insert(0);
                *entry = entry.saturating_add(power);
                self.total_power = self.total_power.saturating_add(power);
                self.entries
                    .insert(vote.validator_index, Entry { vote, power, conflicting: Vec::new() });
                AddVote::Added
            }
        }
    }

    /// The counted vote of validator `index`.
    pub(crate) fn get(&self, index: u32) -> Option<&SignedVote> {
        self.entries.get(&index).map(|e| &e.vote)
    }

    /// The vote of validator `index` for `block_hash`, counted or
    /// conflicting, if we have one.
    pub(crate) fn signed(&self, index: u32, block_hash: &B256) -> Option<&SignedVote> {
        self.entries.get(&index).and_then(|e| e.signed_for(block_hash))
    }

    /// Counted power for `block_hash` (`B256::ZERO` = nil).
    pub(crate) fn power_for(&self, block_hash: &B256) -> u64 {
        self.power_by_block.get(block_hash).copied().unwrap_or(0)
    }

    /// Counted power of all votes, whatever they are for.
    pub(crate) fn total_power(&self) -> u64 {
        self.total_power
    }

    /// Power of distinct validators that signed a vote for `block_hash`,
    /// counted or conflicting. Each validator still contributes once.
    pub(crate) fn proof_power_for(&self, block_hash: &B256) -> u64 {
        self.entries
            .values()
            .filter(|e| e.signed_for(block_hash).is_some())
            .map(|e| e.power)
            .fold(0u64, u64::saturating_add)
    }

    /// One signed vote for `block_hash` per validator that has one, counted
    /// or conflicting, in increasing validator index.
    pub(crate) fn proof_votes_for<'a>(
        &'a self,
        block_hash: &'a B256,
    ) -> impl Iterator<Item = &'a SignedVote> + 'a {
        self.entries.values().filter_map(move |e| e.signed_for(block_hash))
    }

    /// A non-nil block with at least `threshold` counted power, if any.
    pub(crate) fn block_with_power(&self, threshold: u64) -> Option<B256> {
        self.power_by_block
            .iter()
            .find(|(hash, power)| **hash != B256::ZERO && **power >= threshold)
            .map(|(hash, _)| *hash)
    }

    /// Counted votes for `block_hash`, in increasing validator index.
    pub(crate) fn votes_for<'a>(
        &'a self,
        block_hash: &'a B256,
    ) -> impl Iterator<Item = &'a SignedVote> + 'a {
        self.entries.values().map(|e| &e.vote).filter(move |v| v.vote.block_hash == *block_hash)
    }

    /// Indices of everyone who voted.
    pub(crate) fn voters(&self) -> impl Iterator<Item = u32> + '_ {
        self.entries.keys().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use artex_crypto::Keypair;
    use artex_primitives::{Vote, VoteKind};

    fn vote(index: u32, hash: B256) -> SignedVote {
        // Signatures are not checked by the set; any valid encoding will do.
        let key = Keypair::from_seed(&[index as u8; 32]);
        let vote =
            Vote { kind: VoteKind::Prevote, chain_id: 1, height: 1, round: 0, block_hash: hash };
        SignedVote::sign(vote, index, &key).unwrap()
    }

    #[test]
    fn counts_power_per_block_and_total() {
        let a = B256::repeat_byte(0xaa);
        let mut set = VoteSet::default();
        assert_eq!(set.add(vote(0, a), 5), AddVote::Added);
        assert_eq!(set.add(vote(1, a), 1), AddVote::Added);
        assert_eq!(set.add(vote(2, B256::ZERO), 2), AddVote::Added);
        assert_eq!(set.power_for(&a), 6);
        assert_eq!(set.power_for(&B256::ZERO), 2);
        assert_eq!(set.power_for(&B256::repeat_byte(1)), 0);
        assert_eq!(set.total_power(), 8);
        assert_eq!(set.voters().collect::<Vec<_>>(), [0, 1, 2]);
    }

    #[test]
    fn duplicate_is_not_counted_twice() {
        let a = B256::repeat_byte(0xaa);
        let mut set = VoteSet::default();
        set.add(vote(0, a), 3);
        assert!(!set.accepts(0, &a));
        assert_eq!(set.add(vote(0, a), 3), AddVote::Duplicate);
        assert_eq!(set.power_for(&a), 3);
        assert_eq!(set.total_power(), 3);
    }

    #[test]
    fn equivocation_is_reported_and_never_counted() {
        let a = B256::repeat_byte(0xaa);
        let b = B256::repeat_byte(0xbb);
        let mut set = VoteSet::default();
        let first = vote(0, a);
        set.add(first.clone(), 3);
        assert!(set.accepts(0, &b));
        assert_eq!(set.add(vote(0, b), 3), AddVote::Conflict(Box::new(first.clone())));
        assert_eq!(set.add(vote(0, b), 3), AddVote::Duplicate);
        assert_eq!(set.add(vote(0, B256::ZERO), 3), AddVote::Conflict(Box::new(first)));
        // Bounded: a fourth version is dropped.
        assert!(!set.accepts(0, &B256::repeat_byte(0xcc)));
        assert_eq!(set.add(vote(0, B256::repeat_byte(0xcc)), 3), AddVote::Ignored);
        // Tallies only see the first vote.
        assert_eq!(set.power_for(&a), 3);
        assert_eq!(set.power_for(&b), 0);
        assert_eq!(set.total_power(), 3);
        assert_eq!(set.get(0).unwrap().vote.block_hash, a);
        assert_eq!(set.votes_for(&b).count(), 0);
    }

    #[test]
    fn proof_power_counts_each_signer_once() {
        let a = B256::repeat_byte(0xaa);
        let b = B256::repeat_byte(0xbb);
        let mut set = VoteSet::default();
        set.add(vote(0, a), 1);
        set.add(vote(1, b), 1);
        set.add(vote(1, a), 1); // 1 equivocates
        set.add(vote(2, a), 1);
        assert_eq!(set.power_for(&a), 2, "the counted tally ignores the conflict");
        assert_eq!(set.proof_power_for(&a), 3, "three distinct validators signed A");
        assert_eq!(set.proof_power_for(&b), 1);
        let signers: Vec<u32> = set.proof_votes_for(&a).map(|v| v.validator_index).collect();
        assert_eq!(signers, [0, 1, 2]);
        assert!(set.proof_votes_for(&a).all(|v| v.vote.block_hash == a));
    }

    #[test]
    fn quorum_block_ignores_nil() {
        let a = B256::repeat_byte(0xaa);
        let mut set = VoteSet::default();
        set.add(vote(0, B256::ZERO), 1);
        set.add(vote(1, B256::ZERO), 1);
        set.add(vote(2, B256::ZERO), 1);
        assert_eq!(set.block_with_power(3), None, "nil never forms a block quorum");
        set.add(vote(3, a), 1);
        assert_eq!(set.block_with_power(1), Some(a));
        assert_eq!(set.block_with_power(2), None);
    }

    #[test]
    fn votes_for_is_sorted_by_index() {
        let a = B256::repeat_byte(0xaa);
        let mut set = VoteSet::default();
        for i in [3, 0, 2] {
            set.add(vote(i, a), 1);
        }
        set.add(vote(1, B256::ZERO), 1);
        let idx: Vec<u32> = set.votes_for(&a).map(|v| v.validator_index).collect();
        assert_eq!(idx, [0, 2, 3]);
    }

    #[test]
    fn saturates_instead_of_overflowing() {
        let a = B256::repeat_byte(0xaa);
        let mut set = VoteSet::default();
        set.add(vote(0, a), u64::MAX);
        set.add(vote(1, a), u64::MAX);
        assert_eq!(set.power_for(&a), u64::MAX);
        assert_eq!(set.total_power(), u64::MAX);
        assert_eq!(set.proof_power_for(&a), u64::MAX);
    }
}
