//! End to end with `artex-storage`: execute on a snapshot, compute the state
//! root, commit the block and read the result back.

// Test arithmetic on small known values; helpers (not only `#[test]`
// functions) may unwrap, expect and panic.
#![allow(clippy::arithmetic_side_effects, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use artex_crypto::Keypair;
use artex_interfaces::{BlockEnv, BlockStore, ExecutionOutcome, Executor, StateStore, StateView};
use artex_primitives::{
    Address, Block, Bloom, Bytes, CommitCertificate, Genesis, GenesisAccount, Header,
    KEY_REGISTRY_ADDRESS, ProposedBlock, SignedTransaction, U256, Validator, key_commitment,
    key_registry_slot, next_base_fee, receipts_root, tx_root,
};
use artex_storage::Store;
use common::*;
use revm::primitives::keccak256;

fn validator() -> Keypair {
    key(100)
}

fn genesis() -> Genesis {
    Genesis {
        chain_id: CHAIN,
        timestamp_ms: GENESIS_MS,
        gas_limit: BLOCK_GAS_LIMIT,
        base_fee_per_gas: BASE_FEE,
        accounts: vec![
            GenesisAccount { address: alice().address(), balance: coins(100) },
            GenesisAccount { address: bob().address(), balance: coins(5) },
        ],
        validators: vec![Validator { public_key: validator().public_key(), voting_power: 1 }],
    }
}

/// Propose a block on top of the head (non-strict), verify it (strict),
/// seal, certify and commit it.
fn produce_block(store: &Store, txs: &[SignedTransaction]) -> (Block, ExecutionOutcome) {
    let parent = store.head().unwrap();
    let env = BlockEnv {
        chain_id: CHAIN,
        number: parent.number + 1,
        timestamp_ms: parent.timestamp_ms + 1_000,
        proposer: validator().address(),
        gas_limit: parent.gas_limit,
        base_fee_per_gas: next_base_fee(&parent),
    };
    let snapshot = store.latest_state().unwrap();
    let outcome = executor().execute(snapshot.as_ref(), &env, txs, false).unwrap();
    assert!(outcome.rejected.is_empty(), "{:?}", outcome.rejected);
    let verified = executor().execute(snapshot.as_ref(), &env, &outcome.included, true).unwrap();
    assert_eq!(verified, outcome);
    drop(snapshot);

    let mut logs_bloom = Bloom::ZERO;
    for r in &outcome.receipts {
        logs_bloom.accrue_bloom(&r.bloom());
    }
    let header = Header {
        chain_id: CHAIN,
        parent_hash: parent.hash(),
        number: env.number,
        timestamp_ms: env.timestamp_ms,
        proposer: env.proposer,
        validators_hash: parent.validators_hash,
        state_root: store.state_root_with(&outcome.changes).unwrap(),
        tx_root: tx_root(&outcome.included),
        receipts_root: receipts_root(&outcome.receipts),
        logs_bloom,
        gas_used: outcome.gas_used,
        gas_limit: env.gas_limit,
        base_fee_per_gas: env.base_fee_per_gas,
        extra_data: Bytes::new(),
    };
    let block = ProposedBlock { header, transactions: outcome.included.clone() }
        .seal(&validator())
        .unwrap();
    let cert = CommitCertificate {
        height: block.header.number,
        round: 0,
        block_hash: block.hash(),
        signatures: vec![],
    };
    store.commit(&block, &cert, &outcome.receipts, &outcome.changes).unwrap();
    (block, outcome)
}

fn total_supply(state: &dyn StateView, accounts: &[Address]) -> U256 {
    accounts
        .iter()
        .map(|a| state.account(a).unwrap().map_or(U256::ZERO, |i| i.balance))
        .fold(U256::ZERO, |s, b| s + b)
}

#[test]
fn execute_commit_and_read_back() {
    let (a, b, c) = (alice(), bob(), carol());
    let store = Store::in_memory().unwrap();
    store.init_genesis(&genesis()).unwrap();
    let contract = a.address().create(1);
    let everyone = [
        a.address(),
        b.address(),
        c.address(),
        validator().address(),
        contract,
        KEY_REGISTRY_ADDRESS,
    ];
    let supply = genesis().total_supply();

    // Block 1: Alice registers her key with a transfer, deploys a contract
    // and calls it — all in one block.
    let txs = [
        transfer(&a, 0, b.address(), coins(1)),
        deploy_tx(&a, 1, fixture("SimpleStorage")),
        call_tx(&a, 2, contract, abi_call("set(uint256)", &[word(U256::from(42))])),
    ];
    let (block, outcome) = produce_block(&store, &txs);
    assert!(outcome.receipts.iter().all(|r| r.success));

    let state = store.snapshot().unwrap();
    assert_eq!(state.state_root(), block.header.state_root);
    assert_eq!(store.head().unwrap().hash(), block.hash());
    assert_eq!(state.account(&a.address()).unwrap().unwrap().nonce, 3);
    assert_eq!(state.account(&b.address()).unwrap().unwrap().balance, coins(6));
    assert_eq!(state.public_key(&a.address()).unwrap(), Some(a.public_key()));
    assert_eq!(
        state.storage(&KEY_REGISTRY_ADDRESS, &key_registry_slot(&a.address())).unwrap(),
        key_commitment(&a.public_key())
    );
    let info = state.account(&contract).unwrap().unwrap();
    let code = state.code(&info.code_hash).unwrap().unwrap();
    assert_eq!(keccak256(&code), info.code_hash);
    assert_eq!(state.storage(&contract, &U256::ZERO).unwrap(), U256::from(42));
    let burned = U256::from(outcome.gas_used) * U256::from(block.header.base_fee_per_gas);
    assert_eq!(total_supply(&state, &everyone), supply - burned);
    let receipt = store.receipt(&txs[2].hash()).unwrap().unwrap();
    assert_eq!(receipt, outcome.receipts[2]);
    drop(state);

    // Block 2: Bob's first transaction registers his key; Alice no longer
    // attaches hers.
    let txs = [
        call_tx(&b, 0, contract, abi_call("set(uint256)", &[word(U256::from(7))])),
        transfer(&a, 3, c.address(), coins(2)),
    ];
    assert!(txs[1].public_key.is_none());
    let (block, outcome2) = produce_block(&store, &txs);
    assert_eq!(
        outcome2.receipts[1].cumulative_gas_used - outcome2.receipts[0].cumulative_gas_used,
        TRANSFER_GAS
    );

    let state = store.snapshot().unwrap();
    assert_eq!(state.state_root(), block.header.state_root);
    assert_eq!(state.public_key(&b.address()).unwrap(), Some(b.public_key()));
    assert_eq!(state.storage(&contract, &U256::ZERO).unwrap(), U256::from(7));
    assert_eq!(state.account(&c.address()).unwrap().unwrap().balance, coins(2));
    let burned2 = U256::from(outcome2.gas_used) * U256::from(block.header.base_fee_per_gas);
    assert_eq!(total_supply(&state, &everyone), supply - burned - burned2);

    // Re-executing block 2 against the new head must fail: the nonces are spent.
    let replay = executor().execute(&state, &env(3), &txs, true);
    assert!(replay.is_err());
}

/// Coins sent to the key registry (directly, or as a SELFDESTRUCT
/// beneficiary) in the same block as key registrations: execution reports
/// the registry's new balance, storage adds the key slots, and the block
/// commits with a matching state root. Only the protocol writes registry
/// slots.
#[test]
fn registry_receiving_coins_alongside_key_registrations() {
    use artex_primitives::TxKind;

    let (a, b) = (alice(), bob());
    let store = Store::in_memory().unwrap();
    store.init_genesis(&genesis()).unwrap();
    let registry = |state: &dyn StateView| state.account(&KEY_REGISTRY_ADDRESS).unwrap().unwrap();
    let before = registry(&store.snapshot().unwrap());

    // PUSH2 0x5051 SELFDESTRUCT, run as init code with a 2-coin endowment.
    let to_registry = vec![0x61, 0x50, 0x51, 0xff];
    let txs = [
        transfer(&a, 0, KEY_REGISTRY_ADDRESS, coins(3)),
        sign(&a, body(1, TxKind::Create, coins(2), to_registry, 200_000)),
        transfer(&b, 0, KEY_REGISTRY_ADDRESS, coins(1)),
    ];
    let (block, outcome) = produce_block(&store, &txs);
    assert!(outcome.receipts.iter().all(|r| r.success));

    let state = store.snapshot().unwrap();
    assert_eq!(state.state_root(), block.header.state_root);
    let after = registry(&state);
    assert_eq!(after.balance, before.balance + coins(6));
    assert_eq!((after.nonce, after.code_hash), (before.nonce, before.code_hash));
    for k in [&a, &b] {
        assert_eq!(state.public_key(&k.address()).unwrap(), Some(k.public_key()));
        assert_eq!(
            state.storage(&KEY_REGISTRY_ADDRESS, &key_registry_slot(&k.address())).unwrap(),
            key_commitment(&k.public_key())
        );
    }
    assert!(state.account(&a.address().create(1)).unwrap().is_none(), "destroyed (EIP-6780)");
}
