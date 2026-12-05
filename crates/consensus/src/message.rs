//! Wire messages of the consensus protocol.
//!
//! Every message is `type_tag || rlp(body)`. Decoding is strict: the size is
//! checked against a per-type limit before anything is parsed, encodings must
//! be canonical and trailing bytes are rejected. Decoding never checks
//! signatures; the state machine does that before a message is counted.

use alloy_rlp::{BufMut, Decodable, Encodable, RlpDecodable, RlpEncodable};
use artex_crypto::{CryptoError, Domain, Keypair, PublicKey, SIGNATURE_LEN, Signature, keccak256};
use artex_primitives::{
    B256, Block, CommitCertificate, MAX_BLOCK_SIZE_BYTES, Vote, rlp_decode_exact,
};

/// Type tag of a [`Proposal`].
pub const PROPOSAL_TAG: u8 = 0x01;
/// Type tag of a [`SignedVote`].
pub const VOTE_TAG: u8 = 0x02;
/// Type tag of a [`Decision`].
pub const DECISION_TAG: u8 = 0x03;

/// Maximum encoded size of a vote message (a vote is ~3.4 KB).
pub const MAX_VOTE_BYTES: usize = 4 * 1024;
/// Maximum encoded size of a proposal: a full block plus a small envelope.
pub const MAX_PROPOSAL_BYTES: usize = MAX_BLOCK_SIZE_BYTES.saturating_add(64 * 1024);
/// Largest number of signatures a [`Decision`] may carry.
pub const MAX_CERTIFICATE_SIGNATURES: usize = 1024;
/// Maximum encoded size of a decision: a block plus a full certificate.
pub const MAX_DECISION_BYTES: usize = MAX_PROPOSAL_BYTES
    .saturating_add(MAX_CERTIFICATE_SIGNATURES.saturating_mul(SIGNATURE_LEN.saturating_add(16)));
/// Maximum size of any consensus message.
pub const MAX_MESSAGE_BYTES: usize = MAX_DECISION_BYTES;

/// Reasons an incoming payload is rejected before it reaches the state machine.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MessageError {
    /// The payload is empty.
    #[error("empty consensus message")]
    Empty,
    /// The type tag is unknown.
    #[error("unknown consensus message type {0:#04x}")]
    UnknownType(u8),
    /// The payload exceeds the limit for its type.
    #[error("consensus message too large: {size} > {limit} bytes")]
    TooLarge {
        /// Size of the payload.
        size: usize,
        /// Limit for this message type.
        limit: usize,
    },
    /// The body is not valid canonical RLP for its type.
    #[error("malformed consensus message: {0}")]
    Malformed(#[from] alloy_rlp::Error),
}

/// `Option<u32>` encoded as an RLP list of zero or one element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OptRound(pub(crate) Option<u32>);

impl Encodable for OptRound {
    fn encode(&self, out: &mut dyn BufMut) {
        match &self.0 {
            Some(r) => encode_list(&[r], out),
            None => encode_list(&[], out),
        }
    }
    fn length(&self) -> usize {
        match &self.0 {
            Some(r) => list_length(&[r]),
            None => list_length(&[]),
        }
    }
}

impl Decodable for OptRound {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let mut payload = alloy_rlp::Header::decode_bytes(buf, true)?;
        if payload.is_empty() {
            return Ok(Self(None));
        }
        let round = u32::decode(&mut payload)?;
        if !payload.is_empty() {
            return Err(alloy_rlp::Error::Custom("optional round has more than one element"));
        }
        Ok(Self(Some(round)))
    }
}

fn payload_length(fields: &[&dyn Encodable]) -> usize {
    fields.iter().map(|f| f.length()).fold(0usize, usize::saturating_add)
}

/// Encode heterogeneous fields as one RLP list.
pub(crate) fn encode_list(fields: &[&dyn Encodable], out: &mut dyn BufMut) {
    alloy_rlp::Header { list: true, payload_length: payload_length(fields) }.encode(out);
    for f in fields {
        f.encode(out);
    }
}

/// Encoded length of [`encode_list`] output.
pub(crate) fn list_length(fields: &[&dyn Encodable]) -> usize {
    let payload = payload_length(fields);
    payload.saturating_add(alloy_rlp::length_of_length(payload))
}

/// Bytes signed by a proposer for a [`Proposal`]:
/// `rlp(["proposal", chain_id, height, round, pol_round, block_hash])`.
///
/// The payload is always longer than 32 bytes, so it can never be confused
/// with a block header signature (which signs the 32-byte header hash in the
/// same [`Domain::BlockProposal`]).
pub fn proposal_signing_payload(
    chain_id: u64,
    height: u64,
    round: u32,
    pol_round: Option<u32>,
    block_hash: &B256,
) -> Vec<u8> {
    let tag: &[u8] = b"proposal";
    let pol = OptRound(pol_round);
    let fields: [&dyn Encodable; 6] = [&tag, &chain_id, &height, &round, &pol, block_hash];
    let mut out = Vec::with_capacity(list_length(&fields));
    encode_list(&fields, &mut out);
    out
}

/// A block proposed for `(height, round)` by `ValidatorSet::proposer(height, round)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    /// Block height.
    pub height: u64,
    /// Round within the height.
    pub round: u32,
    /// Proof-of-lock round: the round in which more than 2/3 prevoted this
    /// block (Tendermint's `validRound`), or `None` for a fresh proposal.
    pub pol_round: Option<u32>,
    /// The proposed block, sealed by the validator that built it.
    pub block: Block,
    /// Signature of the round proposer over [`proposal_signing_payload`].
    pub signature: Signature,
}

impl Proposal {
    /// Sign a proposal as the round proposer.
    pub fn sign(
        chain_id: u64,
        height: u64,
        round: u32,
        pol_round: Option<u32>,
        block: Block,
        key: &Keypair,
    ) -> Result<Self, CryptoError> {
        let payload = proposal_signing_payload(chain_id, height, round, pol_round, &block.hash());
        let signature = key.sign(Domain::BlockProposal, &payload)?;
        Ok(Self { height, round, pol_round, block, signature })
    }

    /// Check the proposal signature against the round proposer's key.
    ///
    /// This does not check the block's own header signature.
    pub fn verify(&self, chain_id: u64, proposer: &PublicKey) -> Result<(), CryptoError> {
        let payload = proposal_signing_payload(
            chain_id,
            self.height,
            self.round,
            self.pol_round,
            &self.block.hash(),
        );
        proposer.verify(Domain::BlockProposal, &payload, &self.signature)
    }
}

impl Proposal {
    /// Identity used to drop exact duplicates without hashing the
    /// transactions: the state machine only accepts a proposal whose header
    /// commits to its transactions, so the header hash plus both signatures
    /// identify it.
    pub(crate) fn dedupe_key(&self) -> B256 {
        let mut buf = vec![PROPOSAL_TAG];
        let pol = OptRound(self.pol_round);
        let block_hash = self.block.hash();
        let block_sig = keccak256(self.block.signature.as_bytes());
        encode_list(
            &[&self.height, &self.round, &pol, &block_hash, &block_sig, &self.signature],
            &mut buf,
        );
        keccak256(buf)
    }
}

impl Encodable for Proposal {
    fn encode(&self, out: &mut dyn BufMut) {
        let pol = OptRound(self.pol_round);
        encode_list(&[&self.height, &self.round, &pol, &self.block, &self.signature], out);
    }
    fn length(&self) -> usize {
        let pol = OptRound(self.pol_round);
        list_length(&[&self.height, &self.round, &pol, &self.block, &self.signature])
    }
}

impl Decodable for Proposal {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let mut payload = alloy_rlp::Header::decode_bytes(buf, true)?;
        let height = u64::decode(&mut payload)?;
        let round = u32::decode(&mut payload)?;
        let pol_round = OptRound::decode(&mut payload)?.0;
        let block = Block::decode(&mut payload)?;
        let signature = Signature::decode(&mut payload)?;
        if !payload.is_empty() {
            return Err(alloy_rlp::Error::Custom("trailing fields in proposal"));
        }
        Ok(Self { height, round, pol_round, block, signature })
    }
}

/// A validator's signed prevote or precommit.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct SignedVote {
    /// The vote.
    pub vote: Vote,
    /// Canonical index of the voter in the validator set of `vote.height`.
    pub validator_index: u32,
    /// Signature over [`Vote::signing_payload`] in [`Domain::ConsensusVote`].
    pub signature: Signature,
}

impl SignedVote {
    /// Sign `vote` as the validator at `validator_index`.
    pub fn sign(vote: Vote, validator_index: u32, key: &Keypair) -> Result<Self, CryptoError> {
        let signature = vote.sign(key)?;
        Ok(Self { vote, validator_index, signature })
    }

    /// Check the signature against the voter's key.
    pub fn verify(&self, key: &PublicKey) -> Result<(), CryptoError> {
        key.verify(Domain::ConsensusVote, &self.vote.signing_payload(), &self.signature)
    }
}

/// A committed block with its commit certificate.
///
/// Broadcast after committing, and sent to peers that are still voting on a
/// height we already finished, so lagging nodes can commit directly after
/// [`CommitCertificate::verify`].
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct Decision {
    /// The committed block.
    pub block: Block,
    /// More than 2/3 of precommits for it.
    pub certificate: CommitCertificate,
}

/// Any consensus message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsensusMessage {
    /// A block proposal.
    Proposal(Box<Proposal>),
    /// A prevote or precommit.
    Vote(SignedVote),
    /// A committed block with its certificate.
    Decision(Box<Decision>),
}

impl ConsensusMessage {
    /// Height the message refers to.
    pub fn height(&self) -> u64 {
        match self {
            Self::Proposal(p) => p.height,
            Self::Vote(v) => v.vote.height,
            Self::Decision(d) => d.certificate.height,
        }
    }

    /// Round the message refers to, if it belongs to a round.
    pub fn round(&self) -> Option<u32> {
        match self {
            Self::Proposal(p) => Some(p.round),
            Self::Vote(v) => Some(v.vote.round),
            Self::Decision(_) => None,
        }
    }

    /// Wire encoding: `type_tag || rlp(body)`.
    pub fn encode(&self) -> Vec<u8> {
        let (tag, body): (u8, &dyn Encodable) = match self {
            Self::Proposal(p) => (PROPOSAL_TAG, p.as_ref()),
            Self::Vote(v) => (VOTE_TAG, v),
            Self::Decision(d) => (DECISION_TAG, d.as_ref()),
        };
        let mut out = Vec::with_capacity(body.length().saturating_add(1));
        out.push(tag);
        body.encode(&mut out);
        out
    }

    /// Decode a payload received from the network.
    pub fn decode(bytes: &[u8]) -> Result<Self, MessageError> {
        let (&tag, body) = bytes.split_first().ok_or(MessageError::Empty)?;
        let limit = match tag {
            PROPOSAL_TAG => MAX_PROPOSAL_BYTES,
            VOTE_TAG => MAX_VOTE_BYTES,
            DECISION_TAG => MAX_DECISION_BYTES,
            other => return Err(MessageError::UnknownType(other)),
        };
        if bytes.len() > limit {
            return Err(MessageError::TooLarge { size: bytes.len(), limit });
        }
        Ok(match tag {
            PROPOSAL_TAG => Self::Proposal(Box::new(rlp_decode_exact(body)?)),
            VOTE_TAG => Self::Vote(rlp_decode_exact(body)?),
            _ => {
                let decision: Decision = rlp_decode_exact(body)?;
                if decision.certificate.signatures.len() > MAX_CERTIFICATE_SIGNATURES {
                    return Err(MessageError::Malformed(alloy_rlp::Error::Custom(
                        "too many certificate signatures",
                    )));
                }
                Self::Decision(Box::new(decision))
            }
        })
    }

    /// Identity used to drop exact duplicates cheaply.
    pub(crate) fn dedupe_key(&self) -> B256 {
        let mut buf = Vec::new();
        match self {
            Self::Proposal(p) => return p.dedupe_key(),
            Self::Vote(v) => {
                buf.push(VOTE_TAG);
                v.encode(&mut buf);
            }
            Self::Decision(d) => {
                buf.push(DECISION_TAG);
                let block_hash = d.block.hash();
                encode_list(&[&block_hash, &d.certificate], &mut buf);
            }
        }
        keccak256(buf)
    }
}

impl From<Proposal> for ConsensusMessage {
    fn from(p: Proposal) -> Self {
        Self::Proposal(Box::new(p))
    }
}

impl From<SignedVote> for ConsensusMessage {
    fn from(v: SignedVote) -> Self {
        Self::Vote(v)
    }
}

impl From<Decision> for ConsensusMessage {
    fn from(d: Decision) -> Self {
        Self::Decision(Box::new(d))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]

    use super::*;
    use artex_primitives::{
        Bloom, Bytes, CommitSignature, Header, ProposedBlock, VoteKind, tx_root,
    };

    const CHAIN: u64 = 7777;

    fn key() -> Keypair {
        Keypair::from_seed(&[42; 32])
    }

    fn block(key: &Keypair) -> Block {
        let header = Header {
            chain_id: CHAIN,
            parent_hash: B256::repeat_byte(1),
            number: 5,
            timestamp_ms: 1_700_000_000_000,
            proposer: key.address(),
            validators_hash: B256::repeat_byte(2),
            state_root: B256::repeat_byte(3),
            tx_root: tx_root(&[]),
            receipts_root: B256::ZERO,
            logs_bloom: Bloom::ZERO,
            gas_used: 0,
            gas_limit: 30_000_000,
            base_fee_per_gas: 1_000_000_000,
            extra_data: Bytes::new(),
        };
        ProposedBlock { header, transactions: vec![] }.seal(key).unwrap()
    }

    fn samples() -> Vec<ConsensusMessage> {
        let k = key();
        let b = block(&k);
        let proposal = Proposal::sign(CHAIN, 5, 2, Some(1), b.clone(), &k).unwrap();
        let fresh = Proposal::sign(CHAIN, 5, 0, None, b.clone(), &k).unwrap();
        let vote = Vote {
            kind: VoteKind::Precommit,
            chain_id: CHAIN,
            height: 5,
            round: 2,
            block_hash: b.hash(),
        };
        let signed = SignedVote::sign(vote.clone(), 3, &k).unwrap();
        let certificate = CommitCertificate {
            height: 5,
            round: 2,
            block_hash: b.hash(),
            signatures: vec![CommitSignature {
                validator_index: 3,
                signature: signed.signature.clone(),
            }],
        };
        vec![
            proposal.into(),
            fresh.into(),
            signed.into(),
            Decision { block: b, certificate }.into(),
        ]
    }

    /// Deterministic pseudo-random bytes for the garbage tests.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    #[test]
    fn roundtrip_all_types() {
        for m in samples() {
            let bytes = m.encode();
            let back = ConsensusMessage::decode(&bytes).unwrap();
            assert_eq!(back, m);
            assert_eq!(back.encode(), bytes, "encoding is canonical");
        }
    }

    #[test]
    fn proposal_payload_is_never_32_bytes() {
        for (h, r, pol) in [(0, 0, None), (u64::MAX, u32::MAX, Some(u32::MAX)), (1, 0, Some(0))] {
            let p = proposal_signing_payload(0, h, r, pol, &B256::ZERO);
            assert_ne!(p.len(), 32);
            assert!(p.len() > 32);
        }
    }

    #[test]
    fn proposal_signature_binds_every_field() {
        let k = key();
        let p = Proposal::sign(CHAIN, 5, 2, Some(1), block(&k), &k).unwrap();
        p.verify(CHAIN, &k.public_key()).unwrap();
        assert!(p.verify(CHAIN + 1, &k.public_key()).is_err());
        let mut q = p.clone();
        q.height += 1;
        assert!(q.verify(CHAIN, &k.public_key()).is_err());
        let mut q = p.clone();
        q.round += 1;
        assert!(q.verify(CHAIN, &k.public_key()).is_err());
        let mut q = p.clone();
        q.pol_round = None;
        assert!(q.verify(CHAIN, &k.public_key()).is_err());
        let mut q = p.clone();
        q.block.header.gas_used = 1;
        assert!(q.verify(CHAIN, &k.public_key()).is_err());
        assert!(p.verify(CHAIN, &Keypair::from_seed(&[1; 32]).public_key()).is_err());
    }

    #[test]
    fn header_signature_cannot_be_replayed_as_proposal() {
        // The block's header signature is over the 32-byte header hash in the
        // same domain; it must not verify as a proposal signature.
        let k = key();
        let b = block(&k);
        let forged = Proposal {
            height: 5,
            round: 0,
            pol_round: None,
            signature: b.signature.clone(),
            block: b,
        };
        assert!(forged.verify(CHAIN, &k.public_key()).is_err());
    }

    #[test]
    fn rejects_empty_unknown_and_oversized() {
        assert_eq!(ConsensusMessage::decode(&[]), Err(MessageError::Empty));
        assert_eq!(ConsensusMessage::decode(&[0x09, 0xc0]), Err(MessageError::UnknownType(9)));
        let big = vec![VOTE_TAG; MAX_VOTE_BYTES + 1];
        assert!(matches!(ConsensusMessage::decode(&big), Err(MessageError::TooLarge { .. })));
    }

    #[test]
    fn rejects_trailing_bytes_and_wrong_tag() {
        for m in samples() {
            let mut bytes = m.encode();
            bytes.push(0);
            assert!(ConsensusMessage::decode(&bytes).is_err());
        }
        // A vote body under the proposal tag.
        let vote = samples().remove(2).encode();
        let mut swapped = vote.clone();
        swapped[0] = PROPOSAL_TAG;
        assert!(ConsensusMessage::decode(&swapped).is_err());
    }

    #[test]
    fn truncations_never_decode_or_panic() {
        for m in samples() {
            let bytes = m.encode();
            for len in 0..bytes.len() {
                assert!(ConsensusMessage::decode(&bytes[..len]).is_err(), "len {len}");
            }
        }
    }

    #[test]
    fn bit_flips_never_panic() {
        let mut rng = Rng(1);
        for m in samples() {
            let bytes = m.encode();
            for _ in 0..400 {
                let mut b = bytes.clone();
                for _ in 0..1 + rng.below(4) {
                    let i = rng.below(b.len());
                    b[i] ^= 1 << rng.below(8);
                }
                let _ = ConsensusMessage::decode(&b);
            }
        }
    }

    #[test]
    fn random_garbage_never_panics() {
        let mut rng = Rng(2);
        for _ in 0..5000 {
            let len = rng.below(300);
            let mut b: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            if !b.is_empty() {
                b[0] = [PROPOSAL_TAG, VOTE_TAG, DECISION_TAG][rng.below(3)];
            }
            // Random RLP list headers claiming huge payloads.
            if b.len() > 9 && rng.below(4) == 0 {
                b[1] = 0xff;
            }
            let _ = ConsensusMessage::decode(&b);
        }
    }

    #[test]
    fn opt_round_is_strict() {
        let mut out = Vec::new();
        OptRound(None).encode(&mut out);
        assert_eq!(out, [0xc0]);
        let mut out = Vec::new();
        OptRound(Some(7)).encode(&mut out);
        assert_eq!(out, [0xc1, 0x07]);
        assert_eq!(OptRound(Some(7)).length(), 2);
        // Two elements, a string instead of a list, a non-canonical integer.
        for bad in [&[0xc2, 0x01, 0x02][..], &[0x80], &[0xc2, 0x81, 0x05]] {
            assert!(rlp_decode_exact::<OptRound>(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn dedupe_key_distinguishes_messages() {
        let keys: Vec<B256> = samples().iter().map(ConsensusMessage::dedupe_key).collect();
        for i in 0..keys.len() {
            for j in i + 1..keys.len() {
                assert_ne!(keys[i], keys[j]);
            }
        }
        let m = samples().remove(0);
        assert_eq!(m.dedupe_key(), m.clone().dedupe_key());
    }

    #[test]
    fn decision_signature_count_is_bounded() {
        let k = key();
        let b = block(&k);
        let sig = k.sign(Domain::ConsensusVote, b"x").unwrap();
        let certificate = CommitCertificate {
            height: 5,
            round: 0,
            block_hash: b.hash(),
            signatures: (0..=MAX_CERTIFICATE_SIGNATURES as u32)
                .map(|i| CommitSignature { validator_index: i, signature: sig.clone() })
                .collect(),
        };
        let m: ConsensusMessage = Decision { block: b, certificate }.into();
        assert!(ConsensusMessage::decode(&m.encode()).is_err());
    }
}
