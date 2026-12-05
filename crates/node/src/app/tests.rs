//! `NodeApp` tests: the propose → verify → commit round trip, every header
//! rule, the execution checks, caching and idempotent commits.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use super::*;
use crate::self_certificate;
use artex_crypto::Keypair;
use artex_execution::EvmExecutor;
use artex_interfaces::{CallRequest, CallResult, ExecutionOutcome, StateView};
use artex_primitives::{
    Address, CommitSignature, Genesis, GenesisAccount, MIN_BASE_FEE_PER_GAS, ONE_COIN,
    ProposedBlock, SignedTransaction, Transaction, TxKind, U256, Validator,
};
use artex_storage::Store;
use artex_txpool::{Pool, PoolConfig};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

const CHAIN_ID: u64 = 4242;
const GENESIS_MS: u64 = 1_700_000_000_000;
const GAS_LIMIT: u64 = 30_000_000;

struct FixedClock(AtomicU64);

impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// The EVM, counting block executions.
struct CountingExecutor {
    inner: EvmExecutor,
    executions: Arc<AtomicUsize>,
    overshoot: Arc<AtomicBool>,
}

impl Executor for CountingExecutor {
    fn execute(
        &self,
        state: &dyn StateView,
        env: &BlockEnv,
        txs: &[SignedTransaction],
        strict: bool,
    ) -> Result<ExecutionOutcome, ExecutionError> {
        self.executions.fetch_add(1, Ordering::SeqCst);
        let mut outcome = self.inner.execute(state, env, txs, strict)?;
        if self.overshoot.load(Ordering::SeqCst) && !outcome.included.is_empty() {
            outcome.gas_used = env.gas_limit + 1;
        }
        Ok(outcome)
    }

    fn validate_transaction(
        &self,
        state: &dyn StateView,
        tx: &SignedTransaction,
        base_fee_per_gas: u64,
    ) -> Result<(), ExecutionError> {
        self.inner.validate_transaction(state, tx, base_fee_per_gas)
    }

    fn call(
        &self,
        state: &dyn StateView,
        env: &BlockEnv,
        request: &CallRequest,
    ) -> Result<CallResult, ExecutionError> {
        self.inner.call(state, env, request)
    }
}

struct Fixture {
    app: NodeApp,
    storage: Arc<dyn Storage>,
    pool: Arc<dyn TxPool>,
    validators: Vec<Keypair>,
    user: Keypair,
    executions: Arc<AtomicUsize>,
    overshoot: Arc<AtomicBool>,
    clock: Arc<FixedClock>,
}

fn validator_keys(n: usize) -> Vec<Keypair> {
    (0..n).map(|i| Keypair::from_seed(&[u8::try_from(i).unwrap() + 1; 32])).collect()
}

fn user_key() -> Keypair {
    Keypair::from_seed(&[0xaa; 32])
}

fn genesis(validators: &[Keypair]) -> Genesis {
    Genesis {
        chain_id: CHAIN_ID,
        timestamp_ms: GENESIS_MS,
        gas_limit: GAS_LIMIT,
        base_fee_per_gas: MIN_BASE_FEE_PER_GAS,
        accounts: vec![GenesisAccount {
            address: user_key().address(),
            balance: ONE_COIN * U256::from(1_000u64),
        }],
        validators: validators
            .iter()
            .map(|k| Validator { public_key: k.public_key(), voting_power: 1 })
            .collect(),
    }
}

/// A fresh application over its own in-memory store, with `n` validators.
fn fixture(n: usize) -> Fixture {
    let validators = validator_keys(n);
    let genesis = genesis(&validators);
    let store = Store::in_memory().unwrap();
    store.init_genesis(&genesis).unwrap();
    let set = genesis.validate().unwrap();
    let storage: Arc<dyn Storage> = Arc::new(store);
    let executions = Arc::new(AtomicUsize::new(0));
    let overshoot = Arc::new(AtomicBool::new(false));
    let executor: Arc<dyn Executor> = Arc::new(CountingExecutor {
        inner: EvmExecutor::new(CHAIN_ID),
        executions: Arc::clone(&executions),
        overshoot: Arc::clone(&overshoot),
    });
    let pool: Arc<dyn TxPool> =
        Arc::new(Pool::new(PoolConfig::default(), Arc::clone(&executor), Arc::clone(&storage)));
    let clock = Arc::new(FixedClock(AtomicU64::new(GENESIS_MS + 60_000)));
    let app = NodeApp::new(CHAIN_ID, Arc::clone(&storage), executor, Arc::clone(&pool), set)
        .with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    Fixture { app, storage, pool, validators, user: user_key(), executions, overshoot, clock }
}

fn transfer(key: &Keypair, nonce: u64, to: Address, value: u64) -> SignedTransaction {
    Transaction {
        chain_id: CHAIN_ID,
        nonce,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 10_000_000_000,
        gas_limit: 200_000,
        to: TxKind::Call(to),
        value: U256::from(value),
        input: Bytes::new(),
    }
    .sign(key, nonce == 0)
    .unwrap()
}

/// A certificate signed by the first `signers` of `keys` (all validators).
fn certificate(block: &Block, keys: &[Keypair], signers: usize) -> CommitCertificate {
    let set = genesis(keys).validate().unwrap();
    let mut cert = CommitCertificate {
        height: block.header.number,
        round: 0,
        block_hash: block.hash(),
        signatures: Vec::new(),
    };
    let vote = cert.vote(CHAIN_ID);
    for key in keys.iter().take(signers) {
        cert.signatures.push(CommitSignature {
            validator_index: set.index_of(&key.address()).unwrap(),
            signature: vote.sign(key).unwrap(),
        });
    }
    // The set is ordered: signatures must be too.
    cert.signatures.sort_by_key(|s| s.validator_index);
    cert
}

impl Fixture {
    fn head(&self) -> Header {
        self.storage.head().unwrap()
    }

    /// Propose the next block as validator 0 and seal it.
    fn propose_block(&self) -> Block {
        let head = self.head();
        let key = &self.validators[0];
        let ctx = ProposalContext {
            height: head.number + 1,
            timestamp_ms: head.timestamp_ms + 1_000,
            proposer: key.address(),
        };
        self.app.propose(ctx).unwrap().seal(key).unwrap()
    }

    fn quorum_certificate(&self, block: &Block) -> CommitCertificate {
        let quorum = self.validators.len() * 2 / 3 + 1;
        certificate(block, &self.validators, quorum)
    }
}

/// Change the header of `block` and sign it again as validator 0, so only
/// the rule under test fails.
fn tampered(block: &Block, key: &Keypair, edit: impl FnOnce(&mut Header)) -> Block {
    let mut header = block.header.clone();
    edit(&mut header);
    ProposedBlock { header, transactions: block.transactions.clone() }.seal(key).unwrap()
}

fn expect_invalid(result: Result<(), AppError>, needle: &str) {
    match result {
        Err(AppError::InvalidBlock(reason)) => {
            assert!(reason.contains(needle), "expected {needle:?}, got {reason:?}");
        }
        other => panic!("expected an invalid block ({needle:?}), got {other:?}"),
    }
}

#[test]
fn propose_verify_commit_round_trip() {
    let a = fixture(1);
    let b = fixture(1);
    let to = Address::repeat_byte(0x42);
    a.pool.insert(transfer(&a.user, 0, to, 1_000)).unwrap();
    let block = a.propose_block();
    assert_eq!(block.header.number, 1);
    assert_eq!(block.transactions.len(), 1);
    assert!(block.header.gas_used > 0);

    // Another node checks and commits the same block.
    b.app.verify(&block).unwrap();
    let cert = self_certificate(&block, &a.validators[0], a.app.validators(), CHAIN_ID).unwrap();
    a.app.commit(&block, &cert).unwrap();
    b.app.commit(&block, &cert).unwrap();
    assert_eq!(a.head(), block.header);
    assert_eq!(b.head(), block.header);
    let receipt = a.storage.receipt(&block.transactions[0].hash()).unwrap().unwrap();
    assert!(receipt.success);
    assert_eq!(receipt.cumulative_gas_used, block.header.gas_used);
    let state = b.storage.latest_state().unwrap();
    assert_eq!(state.state_root(), block.header.state_root);
    assert_eq!(a.pool.len(), 0, "included transactions leave the pool");

    // The next block builds on the new head.
    let next = a.propose_block();
    assert_eq!(next.header.parent_hash, block.hash());
    b.app.verify(&next).unwrap();
}

#[test]
fn propose_checks_height_and_proposer() {
    let f = fixture(1);
    let head = f.head();
    let ctx = |height, proposer| ProposalContext { height, timestamp_ms: GENESIS_MS + 1, proposer };
    let proposer = f.validators[0].address();
    assert!(f.app.propose(ctx(head.number + 2, proposer)).is_err());
    assert!(f.app.propose(ctx(head.number, proposer)).is_err());
    assert!(f.app.propose(ctx(head.number + 1, Address::repeat_byte(9))).is_err());
    // The timestamp is raised above the parent's.
    let block = f.app.propose(ctx(head.number + 1, proposer)).unwrap();
    assert!(block.header.timestamp_ms > head.timestamp_ms);
}

#[test]
fn every_header_rule_rejects_a_tampered_block() {
    let f = fixture(1);
    f.pool.insert(transfer(&f.user, 0, Address::repeat_byte(1), 5)).unwrap();
    let block = f.propose_block();
    let key = &f.validators[0];
    let parent = f.head();
    f.app.verify(&block).unwrap();

    type Edit = Box<dyn FnOnce(&mut Header)>;
    let cases: Vec<(Edit, &str)> = vec![
        (Box::new(|h| h.chain_id += 1), "chain id"),
        (Box::new(|h| h.number += 1), "block number"),
        (Box::new(|h| h.parent_hash = B256::repeat_byte(7)), "parent hash"),
        (Box::new(move |h| h.timestamp_ms = parent.timestamp_ms), "is not after the parent"),
        (Box::new(|h| h.timestamp_ms = GENESIS_MS + 60_000 + 10_001), "in the future"),
        (Box::new(|h| h.gas_limit += 1), "gas limit"),
        (Box::new(|h| h.base_fee_per_gas += 1), "base fee"),
        (
            Box::new(|h| h.extra_data = Bytes::from(vec![0; Header::MAX_EXTRA_DATA + 1])),
            "extra data",
        ),
        (Box::new(|h| h.gas_used = h.gas_limit + 1), "exceeds the gas limit"),
        (Box::new(|h| h.validators_hash = B256::repeat_byte(3)), "validators hash"),
        (Box::new(|h| h.tx_root = B256::repeat_byte(4)), "transaction root"),
        (Box::new(|h| h.state_root = B256::repeat_byte(5)), "state root"),
        (Box::new(|h| h.receipts_root = B256::repeat_byte(6)), "receipts root"),
        (Box::new(|h| h.logs_bloom = Bloom::repeat_byte(1)), "logs bloom"),
        (Box::new(|h| h.gas_used -= 1), "gas used"),
    ];
    for (edit, needle) in cases {
        expect_invalid(f.app.verify(&tampered(&block, key, edit)), needle);
    }

    // A proposer outside the validator set.
    let outsider = Keypair::from_seed(&[0x77; 32]);
    let foreign = tampered(&block, &outsider, |h| h.proposer = outsider.address());
    expect_invalid(f.app.verify(&foreign), "is not a validator");

    // A header changed after sealing.
    let mut forged = block.clone();
    forged.header.timestamp_ms += 1;
    expect_invalid(f.app.verify(&forged), "invalid proposer signature");

    // Transactions that do not match the transaction root.
    let mut stripped = block.clone();
    stripped.transactions.clear();
    expect_invalid(f.app.verify(&stripped), "transaction root");

    // The untouched block is still valid.
    f.app.verify(&block).unwrap();
}

#[test]
fn oversized_block_is_rejected() {
    let f = fixture(1);
    let big = Transaction {
        chain_id: CHAIN_ID,
        nonce: 0,
        max_priority_fee_per_gas: 1,
        max_fee_per_gas: 10_000_000_000,
        gas_limit: 5_000_000,
        to: TxKind::Call(Address::repeat_byte(1)),
        value: U256::ZERO,
        input: Bytes::from(vec![1; 120 * 1024]),
    }
    .sign(&f.user, true)
    .unwrap();
    let block = f.propose_block();
    let mut header = block.header.clone();
    let transactions = vec![big; 70];
    header.tx_root = artex_primitives::tx_root(&transactions);
    let oversized = ProposedBlock { header, transactions }.seal(&f.validators[0]).unwrap();
    assert!(oversized.length() > MAX_BLOCK_SIZE_BYTES);
    expect_invalid(f.app.verify(&oversized), &format!("the limit is {MAX_BLOCK_SIZE_BYTES}"));
}

#[test]
fn invalid_transaction_in_a_block_is_rejected() {
    let f = fixture(1);
    let block = f.propose_block();
    // A transaction with a future nonce (and no registered key) cannot run.
    let bad = transfer(&f.user, 5, Address::repeat_byte(2), 1);
    let mut header = block.header.clone();
    let transactions = vec![bad];
    header.tx_root = artex_primitives::tx_root(&transactions);
    let block = ProposedBlock { header, transactions }.seal(&f.validators[0]).unwrap();
    expect_invalid(f.app.verify(&block), "invalid transaction");
}

#[test]
fn future_timestamp_fails_verify_but_a_certificate_overrides_the_clock() {
    let f = fixture(1);
    let b = fixture(1);
    // Our clock is far behind the proposer's.
    f.clock.0.store(GENESIS_MS - 1_000_000, Ordering::Relaxed);
    let block = b.propose_block();
    expect_invalid(f.app.verify(&block), "in the future");
    let cert = b.quorum_certificate(&block);
    f.app.commit(&block, &cert).unwrap();
    assert_eq!(f.head(), block.header);
}

#[test]
fn commit_requires_a_quorum_certificate() {
    let a = fixture(4);
    let b = fixture(4);
    let block = a.propose_block();
    b.app.verify(&block).unwrap();
    for signers in 0..3 {
        let cert = certificate(&block, &a.validators, signers);
        expect_invalid(b.app.commit(&block, &cert), "invalid commit certificate");
    }
    let mut other = certificate(&block, &a.validators, 3);
    other.block_hash = B256::repeat_byte(1);
    expect_invalid(b.app.commit(&block, &other), "another block");
    assert_eq!(b.head().number, 0);
    b.app.commit(&block, &certificate(&block, &a.validators, 3)).unwrap();
    assert_eq!(b.head(), block.header);
}

#[test]
fn commit_is_idempotent_and_refuses_conflicts() {
    let f = fixture(1);
    let block = f.propose_block();
    let cert = f.quorum_certificate(&block);
    f.app.commit(&block, &cert).unwrap();
    // Same block again (e.g. consensus and sync racing): a no-op.
    f.app.commit(&block, &cert).unwrap();
    f.app.import_certified(&block, &cert).unwrap();
    assert_eq!(f.head(), block.header);

    // Another block at the same height.
    let other = tampered(&block, &f.validators[0], |h| h.timestamp_ms += 1);
    let other_cert = f.quorum_certificate(&other);
    expect_invalid(f.app.commit(&other, &other_cert), "conflicts");
    assert_eq!(f.head(), block.header);
}

#[test]
fn commit_reuses_the_cached_execution() {
    let a = fixture(1);
    a.pool.insert(transfer(&a.user, 0, Address::repeat_byte(1), 5)).unwrap();
    let block = a.propose_block();
    assert_eq!(a.executions.load(Ordering::SeqCst), 1);
    a.app.commit(&block, &a.quorum_certificate(&block)).unwrap();
    assert_eq!(a.executions.load(Ordering::SeqCst), 1, "commit after propose re-executed");

    let b = fixture(1);
    b.app.verify(&block).unwrap();
    assert_eq!(b.executions.load(Ordering::SeqCst), 1);
    b.app.commit(&block, &a.quorum_certificate(&block)).unwrap();
    assert_eq!(b.executions.load(Ordering::SeqCst), 1, "commit after verify re-executed");
}

#[test]
fn commit_without_verify_executes_and_checks_the_block() {
    // Blocks decided by consensus may reach `commit` without `verify`.
    let a = fixture(4);
    a.pool.insert(transfer(&a.user, 0, Address::repeat_byte(1), 5)).unwrap();
    let block = a.propose_block();
    let cert = a.quorum_certificate(&block);

    let b = fixture(4);
    let bad = tampered(&block, &a.validators[0], |h| h.state_root = B256::repeat_byte(9));
    expect_invalid(b.app.commit(&bad, &a.quorum_certificate(&bad)), "state root");
    assert_eq!(b.head().number, 0);

    b.app.commit(&block, &cert).unwrap();
    assert_eq!(b.executions.load(Ordering::SeqCst), 2);
    assert_eq!(b.head(), block.header);
    assert_eq!(b.storage.latest_state().unwrap().state_root(), block.header.state_root);
    assert!(b.storage.certificate(1).unwrap().is_some());
}

#[test]
fn import_certified_checks_the_certificate_first() {
    let a = fixture(4);
    let b = fixture(4);
    let block = a.propose_block();
    expect_invalid(
        b.app.import_certified(&block, &certificate(&block, &a.validators, 2)),
        "invalid commit certificate",
    );
    b.app.import_certified(&block, &a.quorum_certificate(&block)).unwrap();
    assert_eq!(b.head(), block.header);
}

fn tx_with(key: &Keypair, nonce: u64, gas_limit: u64, tip: u128) -> SignedTransaction {
    Transaction {
        chain_id: CHAIN_ID,
        nonce,
        max_priority_fee_per_gas: tip,
        max_fee_per_gas: 100_000_000_000,
        gas_limit,
        to: TxKind::Call(Address::repeat_byte(0x33)),
        value: U256::from(1u64),
        input: Bytes::new(),
    }
    // Later nonces are admitted before the first one registers the key.
    .sign(key, true)
    .unwrap()
}

#[test]
fn a_huge_gas_limit_does_not_crowd_out_the_block() {
    // The pool budgets by gas limits: a transaction asking for the whole
    // block (with the best tip) must not leave the block nearly empty.
    let f = fixture(1);
    f.pool.insert(tx_with(&f.user, 0, GAS_LIMIT, 50_000_000_000)).unwrap();
    for nonce in 1..5 {
        f.pool.insert(tx_with(&f.user, nonce, 200_000, 1_000_000_000)).unwrap();
    }
    let block = f.propose_block();
    assert_eq!(block.transactions.len(), 5);
    assert!(block.header.gas_used <= block.header.gas_limit);
    assert!(block.length() <= MAX_BLOCK_SIZE_BYTES);
    fixture(1).app.verify(&block).unwrap();

    // A second whole-block transaction no longer fits after the first and
    // is left out (as is everything after it from the same sender).
    let g = fixture(1);
    g.pool.insert(tx_with(&g.user, 0, GAS_LIMIT, 50_000_000_000)).unwrap();
    g.pool.insert(tx_with(&g.user, 1, GAS_LIMIT, 50_000_000_000)).unwrap();
    g.pool.insert(tx_with(&g.user, 2, 200_000, 1_000_000_000)).unwrap();
    let block = g.propose_block();
    assert_eq!(block.transactions.len(), 1);
    assert!(block.header.gas_used <= block.header.gas_limit);
}

#[test]
fn a_proposal_over_the_limits_is_trimmed() {
    // An executor that reports more gas than the block allows: the proposal
    // falls back to an empty block instead of breaking the rules.
    let f = fixture(1);
    f.pool.insert(transfer(&f.user, 0, Address::repeat_byte(1), 5)).unwrap();
    f.overshoot.store(true, Ordering::SeqCst);
    let block = f.propose_block();
    assert!(block.transactions.is_empty());
    assert!(block.header.gas_used <= block.header.gas_limit);
    // The full attempt, one trimmed attempt, then the empty block.
    assert_eq!(f.executions.load(Ordering::SeqCst), 3);
    fixture(1).app.verify(&block).unwrap();
}

/// A copy of `block` whose proposer signature a relaying peer replaced
/// (here by a valid signature of another validator over the same header).
/// The block hash, which is what a commit certificate signs, is unchanged.
fn resigned_by(block: &Block, key: &Keypair) -> Block {
    let mut forged = block.clone();
    forged.signature =
        key.sign(artex_crypto::Domain::BlockProposal, block.hash().as_slice()).unwrap();
    assert_eq!(forged.hash(), block.hash());
    forged
}

/// PoC: the block hash does not cover the proposer signature, so anyone who
/// relays a decided block (a consensus `Decision`, a sync response) can
/// replace it while the certificate stays valid. `commit` of such a block
/// on a node that had not verified it failed ("invalid proposer
/// signature"), and the consensus engine halts when a commit fails: one
/// forged `Decision` stopped a lagging validator. A certified block is final
/// whatever its proposer signature says, so it now commits.
#[test]
fn a_certified_block_with_a_replaced_proposer_signature_still_commits() {
    let a = fixture(4);
    a.pool.insert(transfer(&a.user, 0, Address::repeat_byte(1), 5)).unwrap();
    let block = a.propose_block();
    let cert = a.quorum_certificate(&block);
    let forged = resigned_by(&block, &a.validators[1]);
    assert!(forged.verify_signature(&a.validators[0].public_key()).is_err());

    let b = fixture(4);
    b.app.commit(&forged, &cert).unwrap();
    assert_eq!(b.head(), block.header);
    assert_eq!(b.storage.latest_state().unwrap().state_root(), block.header.state_root);

    // A node syncing from `b` accepts what `b` stored.
    let stored = b.storage.block_by_number(1).unwrap().unwrap();
    let c = fixture(4);
    c.app.import_certified(&stored, &cert).unwrap();
    assert_eq!(c.head(), block.header);

    // Before finality the signature still matters.
    let d = fixture(4);
    expect_invalid(d.app.verify(&forged), "invalid proposer signature");
}

/// PoC: after verifying the genuine proposal, a node committing a relayed
/// copy with a replaced signature stored the forged signature (the cached
/// execution skipped every header check), so every node syncing from it
/// rejected the block. The verified signature is stored instead.
#[test]
fn the_verified_proposer_signature_is_stored_not_a_relayed_one() {
    let a = fixture(4);
    a.pool.insert(transfer(&a.user, 0, Address::repeat_byte(1), 5)).unwrap();
    let block = a.propose_block();
    let cert = a.quorum_certificate(&block);
    let b = fixture(4);
    b.app.verify(&block).unwrap();
    b.app.commit(&resigned_by(&block, &a.validators[2]), &cert).unwrap();
    assert_eq!(b.executions.load(Ordering::SeqCst), 1, "the cached execution is reused");
    assert_eq!(b.storage.block_by_number(1).unwrap().unwrap(), block);
}
