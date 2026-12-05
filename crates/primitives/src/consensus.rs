//! Validator sets, votes and commit certificates.
//!
//! These types are shared by consensus, storage, sync and light clients, so
//! they live here rather than in the consensus crate.

use alloy_primitives::{Address, B256, keccak256};
use alloy_rlp::{RlpDecodable, RlpEncodable};
use artex_crypto::{Domain, Keypair, PublicKey, Signature};

/// A validator and its voting power.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct Validator {
    /// ML-DSA-65 key used for proposals and votes.
    pub public_key: PublicKey,
    /// Voting weight (stake). Must be positive.
    pub voting_power: u64,
}

impl Validator {
    /// The validator's address.
    pub fn address(&self) -> Address {
        self.public_key.address()
    }
}

/// Reasons a validator set is invalid.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum ValidatorSetError {
    /// No validators.
    #[error("validator set is empty")]
    Empty,
    /// A validator has zero power.
    #[error("validator {0} has zero voting power")]
    ZeroPower(Address),
    /// The same key appears twice.
    #[error("duplicate validator {0}")]
    Duplicate(Address),
    /// Total power does not fit in `u64`.
    #[error("total voting power overflows")]
    Overflow,
}

/// An ordered, validated set of validators.
///
/// Validators are sorted by address so the set (and its hash) does not depend
/// on the order in which they were supplied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorSet {
    validators: Vec<Validator>,
    total_power: u64,
}

impl ValidatorSet {
    /// Validate and build a set.
    pub fn new(mut validators: Vec<Validator>) -> Result<Self, ValidatorSetError> {
        if validators.is_empty() {
            return Err(ValidatorSetError::Empty);
        }
        validators.sort_by_key(Validator::address);
        let mut total: u64 = 0;
        let mut prev: Option<Address> = None;
        for v in &validators {
            let addr = v.address();
            if v.voting_power == 0 {
                return Err(ValidatorSetError::ZeroPower(addr));
            }
            if prev == Some(addr) {
                return Err(ValidatorSetError::Duplicate(addr));
            }
            prev = Some(addr);
            total = total.checked_add(v.voting_power).ok_or(ValidatorSetError::Overflow)?;
        }
        Ok(Self { validators, total_power: total })
    }

    /// Validators in canonical (address) order.
    pub fn validators(&self) -> &[Validator] {
        &self.validators
    }

    /// Number of validators.
    pub fn len(&self) -> usize {
        self.validators.len()
    }

    /// Always false: a valid set is never empty.
    pub fn is_empty(&self) -> bool {
        self.validators.is_empty()
    }

    /// Validator at canonical index `index`.
    pub fn get(&self, index: u32) -> Option<&Validator> {
        self.validators.get(usize::try_from(index).ok()?)
    }

    /// Canonical index of `address`.
    pub fn index_of(&self, address: &Address) -> Option<u32> {
        let i = self.validators.binary_search_by_key(address, Validator::address).ok()?;
        u32::try_from(i).ok()
    }

    /// Sum of all voting power.
    pub fn total_power(&self) -> u64 {
        self.total_power
    }

    /// Minimum power for a quorum: strictly more than 2/3 of the total.
    ///
    /// With `n = 3f + 1` equal validators this is `2f + 1`, so the network
    /// stays safe while at most `f` validators are malicious.
    pub fn quorum(&self) -> u64 {
        let q = u128::from(self.total_power).saturating_mul(2).saturating_div(3).saturating_add(1);
        u64::try_from(q).unwrap_or(u64::MAX)
    }

    /// Commitment to the set, stored in every header as `validators_hash`.
    pub fn hash(&self) -> B256 {
        let mut buf = b"ARTEX-VALSET-v1".to_vec();
        alloy_rlp::encode_list::<Validator, Validator>(&self.validators, &mut buf);
        keccak256(buf)
    }

    /// Proposer for `(height, round)`: simple round-robin.
    ///
    /// Stage 5 replaces this with stake-weighted selection.
    pub fn proposer(&self, height: u64, round: u32) -> &Validator {
        let n = self.validators.len() as u128; // never 0, see `new`
        let i = u128::from(height).saturating_add(u128::from(round)).checked_rem(n).unwrap_or(0);
        &self.validators[usize::try_from(i).unwrap_or(0)]
    }
}

/// Phase of a vote in the Tendermint-style BFT protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum VoteKind {
    /// First voting phase: "this proposal is valid".
    Prevote = 1,
    /// Second voting phase: "commit this block". 2/3+ precommits = final.
    Precommit = 2,
}

impl alloy_rlp::Encodable for VoteKind {
    fn encode(&self, out: &mut dyn alloy_rlp::BufMut) {
        (*self as u8).encode(out);
    }
    fn length(&self) -> usize {
        (*self as u8).length()
    }
}

impl alloy_rlp::Decodable for VoteKind {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        match u8::decode(buf)? {
            1 => Ok(Self::Prevote),
            2 => Ok(Self::Precommit),
            _ => Err(alloy_rlp::Error::Custom("unknown vote kind")),
        }
    }
}

/// The message a validator signs when voting.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct Vote {
    /// Voting phase.
    pub kind: VoteKind,
    /// Chain id (prevents cross-chain vote replay).
    pub chain_id: u64,
    /// Block height.
    pub height: u64,
    /// Consensus round within the height.
    pub round: u32,
    /// Block voted for; `B256::ZERO` is a "nil" vote (no valid proposal).
    pub block_hash: B256,
}

impl Vote {
    /// Bytes covered by the validator's signature.
    pub fn signing_payload(&self) -> Vec<u8> {
        crate::rlp_encode(self)
    }

    /// Sign this vote.
    pub fn sign(&self, key: &Keypair) -> Result<Signature, artex_crypto::CryptoError> {
        key.sign(Domain::ConsensusVote, &self.signing_payload())
    }
}

/// One validator's signature inside a [`CommitCertificate`].
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct CommitSignature {
    /// Canonical index of the validator in the [`ValidatorSet`].
    pub validator_index: u32,
    /// Signature over the precommit [`Vote`].
    pub signature: Signature,
}

/// Reasons a commit certificate is rejected.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum CertificateError {
    /// Signatures are not sorted by strictly increasing validator index.
    #[error("signatures not in strictly increasing validator order")]
    NotCanonical,
    /// A validator index is out of range.
    #[error("unknown validator index {0}")]
    UnknownValidator(u32),
    /// A signature does not verify.
    #[error("invalid signature from validator {0}")]
    BadSignature(u32),
    /// Signed power is below the quorum.
    #[error("insufficient voting power: {signed} < quorum {quorum}")]
    NoQuorum {
        /// Power that signed.
        signed: u64,
        /// Required power.
        quorum: u64,
    },
    /// The certificate commits to a nil vote.
    #[error("certificate for nil block")]
    NilBlock,
}

/// Proof that more than 2/3 of the voting power precommitted a block.
///
/// Stored next to each block; it is what makes a block final and lets new
/// nodes and light clients verify the chain without trusting peers.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct CommitCertificate {
    /// Block height.
    pub height: u64,
    /// Round in which the block was committed.
    pub round: u32,
    /// Committed block.
    pub block_hash: B256,
    /// Precommit signatures, sorted by validator index.
    pub signatures: Vec<CommitSignature>,
}

impl CommitCertificate {
    /// The precommit vote every signature covers.
    pub fn vote(&self, chain_id: u64) -> Vote {
        Vote {
            kind: VoteKind::Precommit,
            chain_id,
            height: self.height,
            round: self.round,
            block_hash: self.block_hash,
        }
    }

    /// Verify against the validator set responsible for `self.height`.
    pub fn verify(&self, chain_id: u64, set: &ValidatorSet) -> Result<(), CertificateError> {
        if self.block_hash == B256::ZERO {
            return Err(CertificateError::NilBlock);
        }
        let payload = self.vote(chain_id).signing_payload();
        let mut last: Option<u32> = None;
        let mut signed: u64 = 0;
        for s in &self.signatures {
            if last.is_some_and(|l| s.validator_index <= l) {
                return Err(CertificateError::NotCanonical);
            }
            last = Some(s.validator_index);
            let v = set
                .get(s.validator_index)
                .ok_or(CertificateError::UnknownValidator(s.validator_index))?;
            v.public_key
                .verify(Domain::ConsensusVote, &payload, &s.signature)
                .map_err(|_| CertificateError::BadSignature(s.validator_index))?;
            // Cannot overflow: total power of a valid set fits in u64.
            signed = signed.saturating_add(v.voting_power);
        }
        if signed < set.quorum() {
            return Err(CertificateError::NoQuorum { signed, quorum: set.quorum() });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHAIN: u64 = 7777;

    fn keys(n: u8) -> Vec<Keypair> {
        (1..=n).map(|i| Keypair::from_seed(&[i; 32])).collect()
    }

    fn set_of(keys: &[Keypair], power: u64) -> ValidatorSet {
        ValidatorSet::new(
            keys.iter()
                .map(|k| Validator { public_key: k.public_key(), voting_power: power })
                .collect(),
        )
        .unwrap()
    }

    /// Certificate signed by the validators at the given canonical indices.
    fn cert(keys: &[Keypair], set: &ValidatorSet, signers: &[u32]) -> CommitCertificate {
        let mut c = CommitCertificate {
            height: 5,
            round: 0,
            block_hash: B256::repeat_byte(0xbb),
            signatures: vec![],
        };
        let vote = c.vote(CHAIN);
        for &i in signers {
            let addr = set.get(i).unwrap().address();
            let key = keys.iter().find(|k| k.address() == addr).unwrap();
            c.signatures
                .push(CommitSignature { validator_index: i, signature: vote.sign(key).unwrap() });
        }
        c
    }

    #[test]
    fn set_is_order_independent() {
        let k = keys(4);
        let mut rev = k.clone();
        rev.reverse();
        assert_eq!(set_of(&k, 10).hash(), set_of(&rev, 10).hash());
    }

    #[test]
    fn set_validation() {
        let k = keys(2);
        assert_eq!(ValidatorSet::new(vec![]), Err(ValidatorSetError::Empty));
        let zero = Validator { public_key: k[0].public_key(), voting_power: 0 };
        assert!(matches!(ValidatorSet::new(vec![zero]), Err(ValidatorSetError::ZeroPower(_))));
        let v = Validator { public_key: k[0].public_key(), voting_power: 1 };
        assert!(matches!(
            ValidatorSet::new(vec![v.clone(), v.clone()]),
            Err(ValidatorSetError::Duplicate(_))
        ));
        let big = |i: usize| Validator { public_key: k[i].public_key(), voting_power: u64::MAX };
        assert_eq!(ValidatorSet::new(vec![big(0), big(1)]), Err(ValidatorSetError::Overflow));
    }

    #[test]
    fn quorum_is_more_than_two_thirds() {
        assert_eq!(set_of(&keys(4), 1).quorum(), 3); // n = 3f+1, f = 1
        assert_eq!(set_of(&keys(7), 1).quorum(), 5); // f = 2
        assert_eq!(set_of(&keys(3), 1).quorum(), 3);
        assert_eq!(set_of(&keys(1), 1).quorum(), 1);
        assert_eq!(set_of(&keys(3), 100).quorum(), 201);
    }

    #[test]
    fn proposer_rotates() {
        let set = set_of(&keys(4), 1);
        let a = set.proposer(0, 0).address();
        assert_ne!(a, set.proposer(1, 0).address());
        assert_ne!(a, set.proposer(0, 1).address(), "next round, next proposer");
        assert_eq!(a, set.proposer(4, 0).address());
    }

    #[test]
    fn index_lookup() {
        let k = keys(4);
        let set = set_of(&k, 1);
        for (i, v) in set.validators().iter().enumerate() {
            assert_eq!(set.index_of(&v.address()), Some(i as u32));
        }
        assert_eq!(set.index_of(&Address::ZERO), None);
    }

    #[test]
    fn certificate_with_quorum_verifies() {
        let k = keys(4);
        let set = set_of(&k, 1);
        cert(&k, &set, &[0, 1, 2]).verify(CHAIN, &set).unwrap();
        cert(&k, &set, &[0, 1, 2, 3]).verify(CHAIN, &set).unwrap();
    }

    #[test]
    fn certificate_without_quorum_fails() {
        let k = keys(4);
        let set = set_of(&k, 1);
        assert_eq!(
            cert(&k, &set, &[0, 3]).verify(CHAIN, &set),
            Err(CertificateError::NoQuorum { signed: 2, quorum: 3 })
        );
    }

    #[test]
    fn duplicate_signer_cannot_fake_quorum() {
        let k = keys(4);
        let set = set_of(&k, 1);
        let mut c = cert(&k, &set, &[0, 1]);
        c.signatures.push(c.signatures[1].clone());
        assert_eq!(c.verify(CHAIN, &set), Err(CertificateError::NotCanonical));
    }

    #[test]
    fn certificate_bound_to_block_height_round_and_chain() {
        let k = keys(4);
        let set = set_of(&k, 1);
        let good = cert(&k, &set, &[0, 1, 2]);
        let mut c = good.clone();
        c.block_hash = B256::repeat_byte(0xcc);
        assert!(matches!(c.verify(CHAIN, &set), Err(CertificateError::BadSignature(_))));
        let mut c = good.clone();
        c.height += 1;
        assert!(c.verify(CHAIN, &set).is_err());
        let mut c = good.clone();
        c.round += 1;
        assert!(c.verify(CHAIN, &set).is_err());
        assert!(good.verify(1, &set).is_err());
    }

    #[test]
    fn prevotes_do_not_count_as_precommits() {
        let k = keys(4);
        let set = set_of(&k, 1);
        let mut c = cert(&k, &set, &[]);
        let mut prevote = c.vote(CHAIN);
        prevote.kind = VoteKind::Prevote;
        for i in 0..3u32 {
            let addr = set.get(i).unwrap().address();
            let key = k.iter().find(|x| x.address() == addr).unwrap();
            c.signatures.push(CommitSignature {
                validator_index: i,
                signature: prevote.sign(key).unwrap(),
            });
        }
        assert!(matches!(c.verify(CHAIN, &set), Err(CertificateError::BadSignature(0))));
    }

    #[test]
    fn foreign_validator_rejected() {
        let k = keys(4);
        let set = set_of(&k, 1);
        let mut c = cert(&k, &set, &[0, 1, 2]);
        c.signatures.push(CommitSignature {
            validator_index: 9,
            signature: c.signatures[0].signature.clone(),
        });
        assert_eq!(c.verify(CHAIN, &set), Err(CertificateError::UnknownValidator(9)));
    }

    #[test]
    fn nil_certificate_rejected() {
        let k = keys(1);
        let set = set_of(&k, 1);
        let mut c = cert(&k, &set, &[0]);
        c.block_hash = B256::ZERO;
        assert_eq!(c.verify(CHAIN, &set), Err(CertificateError::NilBlock));
    }

    #[test]
    fn rlp_roundtrips() {
        let k = keys(4);
        let set = set_of(&k, 1);
        let c = cert(&k, &set, &[0, 1, 2]);
        assert_eq!(
            crate::rlp_decode_exact::<CommitCertificate>(&crate::rlp_encode(&c)).unwrap(),
            c
        );
        let v = c.vote(CHAIN);
        assert_eq!(crate::rlp_decode_exact::<Vote>(&v.signing_payload()).unwrap(), v);
    }
}
