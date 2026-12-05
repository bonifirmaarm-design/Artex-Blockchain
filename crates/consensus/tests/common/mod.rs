//! Shared helpers for the integration tests: validator keys and a mock
//! application with simple deterministic blocks.

#![allow(dead_code)] // each test binary uses a different subset
#![allow(clippy::arithmetic_side_effects)]
// Test code: clippy.toml allows unwrap/expect/panic in tests, but only
// recognises `#[test]` functions, not the harness helpers around them.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use artex_consensus::Timeouts;
use artex_crypto::{Keypair, keccak256};
use artex_interfaces::{
    AppError, Application, BlockStore, ProposalContext, StorageError, TxLocation,
};
use artex_primitives::{
    Address, B256, Block, BlockHash, BlockNumber, Bloom, Bytes, CommitCertificate, Header,
    ProposedBlock, Receipt, SignedTransaction, TxHash, Validator, ValidatorSet, tx_root,
};
use std::sync::Mutex;
use std::time::Duration;

pub const CHAIN: u64 = 7777;
pub const GENESIS_MS: u64 = 1_700_000_000_000;

/// `n` validator keys in canonical (address) order, so key `i` is
/// validator index `i`.
pub fn validator_keys(n: usize) -> Vec<Keypair> {
    let mut keys: Vec<Keypair> = (0..n).map(|i| Keypair::from_seed(&[i as u8 + 1; 32])).collect();
    keys.sort_by_key(Keypair::address);
    keys
}

/// `powers[i]` is the power of validator `i` (key `keys[i]`).
pub fn validator_set(keys: &[Keypair], powers: &[u64]) -> ValidatorSet {
    let set = ValidatorSet::new(
        keys.iter()
            .zip(powers)
            .map(|(k, p)| Validator { public_key: k.public_key(), voting_power: *p })
            .collect(),
    )
    .unwrap();
    for (i, k) in keys.iter().enumerate() {
        assert_eq!(set.index_of(&k.address()), Some(i as u32));
    }
    set
}

pub fn genesis(set: &ValidatorSet) -> Header {
    Header {
        chain_id: CHAIN,
        parent_hash: B256::ZERO,
        number: 0,
        timestamp_ms: GENESIS_MS,
        proposer: Address::ZERO,
        validators_hash: set.hash(),
        state_root: keccak256(b"genesis state"),
        tx_root: tx_root(&[]),
        receipts_root: B256::ZERO,
        logs_bloom: Bloom::ZERO,
        gas_used: 0,
        gas_limit: 30_000_000,
        base_fee_per_gas: 1_000_000_000,
        extra_data: Bytes::new(),
    }
}

/// Fast timeouts for tests.
pub fn test_timeouts() -> Timeouts {
    Timeouts {
        propose: Duration::from_millis(1000),
        propose_delta: Duration::from_millis(500),
        prevote: Duration::from_millis(500),
        prevote_delta: Duration::from_millis(250),
        precommit: Duration::from_millis(500),
        precommit_delta: Duration::from_millis(250),
        commit: Duration::from_millis(20),
        rebroadcast: Duration::from_millis(1000),
    }
}

/// A chain of empty blocks. The "state root" of a block is a hash of the
/// parent's root and the height, so verification is deterministic.
#[derive(Debug)]
pub struct MockApp {
    set: ValidatorSet,
    genesis: Header,
    chain: Mutex<Vec<(Block, CommitCertificate)>>,
}

impl MockApp {
    pub fn new(set: ValidatorSet) -> Self {
        let genesis = genesis(&set);
        Self { set, genesis, chain: Mutex::new(Vec::new()) }
    }

    pub fn height(&self) -> u64 {
        self.chain.lock().unwrap().len() as u64
    }

    /// Hashes of committed blocks, height 1 first.
    pub fn hashes(&self) -> Vec<B256> {
        self.chain.lock().unwrap().iter().map(|(b, _)| b.hash()).collect()
    }

    pub fn blocks(&self) -> Vec<Block> {
        self.chain.lock().unwrap().iter().map(|(b, _)| b.clone()).collect()
    }

    pub fn certificates(&self) -> Vec<CommitCertificate> {
        self.chain.lock().unwrap().iter().map(|(_, c)| c.clone()).collect()
    }

    /// The committed block at `height` and its certificate.
    pub fn decision(&self, height: u64) -> Option<(Block, CommitCertificate)> {
        let index = usize::try_from(height.checked_sub(1)?).ok()?;
        self.chain.lock().unwrap().get(index).cloned()
    }

    fn state_root_after(parent: &Header) -> B256 {
        let mut buf = parent.state_root.to_vec();
        buf.extend_from_slice(&(parent.number + 1).to_be_bytes());
        keccak256(buf)
    }
}

impl Application for MockApp {
    fn head(&self) -> Result<Header, AppError> {
        Ok(self
            .chain
            .lock()
            .unwrap()
            .last()
            .map_or(self.genesis.clone(), |(b, _)| b.header.clone()))
    }

    fn validator_set(&self, _height: u64) -> Result<ValidatorSet, AppError> {
        Ok(self.set.clone())
    }

    fn propose(&self, ctx: ProposalContext) -> Result<ProposedBlock, AppError> {
        let parent = Application::head(self)?;
        if ctx.height != parent.number + 1 {
            return Err(AppError::InvalidBlock("not the next height".into()));
        }
        let header = Header {
            chain_id: CHAIN,
            parent_hash: parent.hash(),
            number: ctx.height,
            timestamp_ms: ctx.timestamp_ms,
            proposer: ctx.proposer,
            validators_hash: self.set.hash(),
            state_root: Self::state_root_after(&parent),
            tx_root: tx_root(&[]),
            receipts_root: B256::ZERO,
            logs_bloom: Bloom::ZERO,
            gas_used: 0,
            gas_limit: parent.gas_limit,
            base_fee_per_gas: parent.base_fee_per_gas,
            extra_data: Bytes::new(),
        };
        Ok(ProposedBlock { header, transactions: vec![] })
    }

    fn verify(&self, block: &Block) -> Result<(), AppError> {
        let parent = Application::head(self)?;
        let h = &block.header;
        let bad = |why: &str| Err(AppError::InvalidBlock(why.to_string()));
        if h.chain_id != CHAIN || h.number != parent.number + 1 {
            return bad("wrong chain or height");
        }
        if h.parent_hash != parent.hash() || h.timestamp_ms <= parent.timestamp_ms {
            return bad("wrong parent or time");
        }
        if h.validators_hash != self.set.hash() || h.state_root != Self::state_root_after(&parent) {
            return bad("wrong roots");
        }
        if !block.tx_root_matches() || h.extra_data.len() > Header::MAX_EXTRA_DATA {
            return bad("bad body");
        }
        if h.extra_data.as_ref() == b"bad" {
            return bad("marked bad");
        }
        let Some(builder) = self.set.index_of(&h.proposer).and_then(|i| self.set.get(i)) else {
            return bad("unknown proposer");
        };
        block
            .verify_signature(&builder.public_key)
            .map_err(|_| AppError::InvalidBlock("sig".into()))
    }

    fn commit(&self, block: &Block, certificate: &CommitCertificate) -> Result<(), AppError> {
        let mut chain = self.chain.lock().unwrap();
        if chain.last().is_some_and(|(b, _)| b == block) {
            return Ok(()); // idempotent
        }
        let parent = chain.last().map_or(self.genesis.clone(), |(b, _)| b.header.clone());
        if block.header.number != parent.number + 1 || block.header.parent_hash != parent.hash() {
            return Err(AppError::InvalidBlock("does not extend head".into()));
        }
        if certificate.block_hash != block.hash() || certificate.height != block.header.number {
            return Err(AppError::InvalidBlock("certificate for another block".into()));
        }
        certificate
            .verify(CHAIN, &self.set)
            .map_err(|e| AppError::InvalidBlock(format!("certificate: {e}")))?;
        chain.push((block.clone(), certificate.clone()));
        Ok(())
    }
}

/// Serves committed blocks to lagging peers.
impl BlockStore for MockApp {
    fn head(&self) -> Result<Header, StorageError> {
        Ok(Application::head(self).unwrap())
    }

    fn header_by_number(&self, number: BlockNumber) -> Result<Option<Header>, StorageError> {
        Ok(self.decision(number).map(|(b, _)| b.header))
    }

    fn block_by_hash(&self, hash: &BlockHash) -> Result<Option<Block>, StorageError> {
        Ok(self.blocks().into_iter().find(|b| b.hash() == *hash))
    }

    fn block_by_number(&self, number: BlockNumber) -> Result<Option<Block>, StorageError> {
        Ok(self.decision(number).map(|(b, _)| b))
    }

    fn certificate(&self, number: BlockNumber) -> Result<Option<CommitCertificate>, StorageError> {
        Ok(self.decision(number).map(|(_, c)| c))
    }

    fn transaction(
        &self,
        _hash: &TxHash,
    ) -> Result<Option<(SignedTransaction, TxLocation)>, StorageError> {
        Ok(None)
    }

    fn receipt(&self, _hash: &TxHash) -> Result<Option<Receipt>, StorageError> {
        Ok(None)
    }
}
