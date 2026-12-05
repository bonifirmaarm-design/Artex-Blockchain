//! Adversarial scenarios: hostile senders, contracts and RPC callers.
//!
//! Every test here is a proof of concept for a suspected weakness. Those
//! that pass guard against regressions; ignored ones document a known
//! issue whose fix lives outside this crate.

// Test arithmetic on small known values; helpers (not only `#[test]`
// functions) may unwrap, expect and panic.
#![allow(clippy::arithmetic_side_effects, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use artex_execution::gas;
use artex_execution::precompile::ML_DSA_INPUT_MIN_LEN;
use artex_interfaces::{AccountChange, AccountInfo, CallRequest, ExecutionError, Executor};
use artex_primitives::{
    Address, Bytes, KEY_REGISTRY_ADDRESS, ML_DSA_VERIFY_PRECOMPILE, TxKind, U256, key_registry_slot,
};
use common::*;
use revm::primitives::keccak256;
use std::collections::BTreeMap;

/// Init code that deploys `runtime` as the contract code.
fn init_code(runtime: &[u8]) -> Vec<u8> {
    let len = u16::try_from(runtime.len()).unwrap().to_be_bytes();
    // PUSH2 len, DUP1, PUSH1 12, PUSH1 0, CODECOPY, PUSH1 0, RETURN
    let mut code = vec![0x61, len[0], len[1], 0x80, 0x60, 0x0c, 0x60, 0x00, 0x39, 0x60, 0x00, 0xf3];
    code.extend_from_slice(runtime);
    code
}

/// `PUSH2 0x5051` (the key registry address fits in two bytes).
const PUSH_REGISTRY: [u8; 3] = [0x61, 0x50, 0x51];

fn reason(res: Result<(), ExecutionError>) -> String {
    match res {
        Err(ExecutionError::InvalidTransaction { reason, .. }) => reason,
        other => panic!("expected InvalidTransaction, got {other:?}"),
    }
}

/// A state mirroring genesis: the key registry exists with nonce 1.
fn with_registry(accounts: &[(Address, U256)]) -> MemState {
    let mut state = MemState::funded(accounts);
    state.accounts.insert(KEY_REGISTRY_ADDRESS, AccountInfo { nonce: 1, ..AccountInfo::default() });
    state
}

/// revm multiplies `gas_limit × max_fee` in checked `u128` and rejects the
/// transaction on overflow. The pool check used to do the same sum in
/// `U256`, so a sender with a huge balance (e.g. a devnet genesis) could get
/// transactions admitted that no block can ever include; they would sit in
/// the pool forever and be retried (and signature-checked) by every
/// proposer.
#[test]
fn max_cost_overflowing_u128_is_refused_by_the_pool_like_by_the_evm() {
    let a = alice();
    let mut state = MemState::funded(&[(a.address(), U256::MAX)]);
    state.keys.insert(a.address(), a.public_key());
    let mut b = body(0, TxKind::Call(bob().address()), U256::ZERO, vec![], 100_000);
    b.max_fee_per_gas = u128::MAX / 50_000;
    b.max_priority_fee_per_gas = b.max_fee_per_gas;
    let tx = b.sign(&a, false).unwrap();
    assert!(U256::from(tx.tx.gas_limit) * U256::from(tx.tx.max_fee_per_gas) < U256::MAX);

    // The EVM can never include it...
    assert!(matches!(
        executor().execute(&state, &env(1), std::slice::from_ref(&tx), true),
        Err(ExecutionError::InvalidTransaction { .. })
    ));
    // ...so the pool must not admit it either.
    let why = reason(executor().validate_transaction(&state, &tx, BASE_FEE));
    assert!(why.contains("maximum cost overflows"), "{why}");
}

/// The `public_key` field of a transaction is not covered by its signature.
/// Anyone relaying a transaction (or the proposer including it) can attach
/// the sender's already registered public key: the transaction stays valid,
/// its hash changes (wallets and explorers tracking the original hash never
/// see it mined) and the sender pays for 1952 extra key bytes (31 232 gas)
/// as long as the gas limit has that much headroom.
///
/// Fixing it needs a primitives change (sign over the key, or hash without
/// it) and a matching change in the pool, which relies on attaching pending
/// keys to probe copies; see the audit report.
#[test]
#[ignore = "known issue: the attached public key is not signed (needs a primitives change)"]
fn third_party_cannot_attach_the_registered_key_to_a_transaction() {
    let a = alice();
    let mut state = MemState::funded(&[(a.address(), coins(10))]);
    state.keys.insert(a.address(), a.public_key());
    let original =
        body(0, TxKind::Call(bob().address()), coins(1), vec![], 100_000).sign(&a, false).unwrap();
    let mut relayed = original.clone();
    relayed.public_key = Some(a.public_key());

    let accepted = executor().validate_transaction(&state, &relayed, BASE_FEE).is_ok();
    let cost = |tx| executor().execute(&state, &env(1), &[tx], true).map(|o| o.gas_used).ok();
    let malleable = accepted
        && (relayed.hash() != original.hash() || cost(relayed.clone()) != cost(original.clone()));
    assert!(!malleable, "a third party changed the hash or the cost of a signed transaction");
}

/// Contracts cannot write the key registry: it has no code, so CALL,
/// CALLCODE and DELEGATECALL into it do nothing, SSTORE always targets the
/// executing contract, and SELFDESTRUCT can only add to its balance. The
/// registry is never deleted, re-created or given code.
#[test]
fn contracts_cannot_write_or_destroy_the_key_registry() {
    let a = alice();
    let mut state = with_registry(&[(a.address(), coins(10))]);
    let slot = key_registry_slot(&a.address()).to_be_bytes::<32>();

    // CALL(gas, registry, 1, 0, 0, 0, 0); DELEGATECALL(gas, registry, 0, 0, 0, 0);
    // CALLCODE(gas, registry, 1, 0, 0, 0, 0); SSTORE(registry slot of Alice, 0x66);
    // SELFDESTRUCT(registry).
    let mut poke = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 1];
    poke.extend_from_slice(&PUSH_REGISTRY);
    poke.extend_from_slice(&[0x5a, 0xf1, 0x50]);
    poke.extend_from_slice(&[0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0]);
    poke.extend_from_slice(&PUSH_REGISTRY);
    poke.extend_from_slice(&[0x5a, 0xf4, 0x50]);
    poke.extend_from_slice(&[0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 1]);
    poke.extend_from_slice(&PUSH_REGISTRY);
    poke.extend_from_slice(&[0x5a, 0xf2, 0x50]);
    poke.extend_from_slice(&[0x60, 0x66, 0x7f]);
    poke.extend_from_slice(&slot);
    poke.push(0x55);
    poke.extend_from_slice(&PUSH_REGISTRY);
    poke.push(0xff);

    // 1. As init code: the contract is created and destroyed in one
    //    transaction (EIP-6780), its 5 wei end up in the registry.
    let tx = sign(&a, body(0, TxKind::Create, U256::from(5), poke.clone(), 1_000_000));
    let out = state.execute(1, &[tx]);
    assert!(out.receipts[0].success);
    let (info, wipe, storage, code, key) = updated(&out.changes, &KEY_REGISTRY_ADDRESS);
    assert_eq!(info, AccountInfo { nonce: 1, balance: U256::from(5), ..AccountInfo::default() });
    assert!(!wipe && storage.is_empty() && code.is_none() && key.is_none());
    assert!(!out.changes.accounts.contains_key(&a.address().create(0)));

    // 2. As runtime code of a contract called later: SELFDESTRUCT only moves
    //    the balance, the SSTORE lands in the contract's own storage.
    let deploy = sign(&a, body(1, TxKind::Create, U256::from(7), init_code(&poke), 1_000_000));
    let contract = a.address().create(1);
    state.execute(2, &[deploy]);
    let out = state.execute(3, &[call_tx(&a, 2, contract, vec![])]);
    assert!(out.receipts[0].success);
    let (info, wipe, storage, code, key) = updated(&out.changes, &KEY_REGISTRY_ADDRESS);
    assert_eq!(info.balance, U256::from(12));
    assert_eq!((info.nonce, info.code_hash), (1, artex_primitives::KECCAK256_EMPTY));
    assert!(!wipe && storage.is_empty() && code.is_none() && key.is_none());
    let (_, _, storage, ..) = updated(&out.changes, &contract);
    assert_eq!(storage, BTreeMap::from([(key_registry_slot(&a.address()), U256::from(0x66))]));
    assert!(state.storage.keys().all(|(address, _)| *address != KEY_REGISTRY_ADDRESS));
}

/// A contract re-created with CREATE2 inside one block (created and
/// destroyed in one transaction, then created again in a later one) must
/// end exactly as when the transactions run in separate blocks: no storage
/// of the destroyed incarnation may leak into the new one.
#[test]
fn create2_reincarnation_in_one_block_matches_separate_blocks() {
    let a = alice();
    // Factory: CALLDATACOPY the init code, CREATE2(callvalue, 0, size, salt 0),
    // store the new address in slot 0.
    let factory =
        [0x36, 0x60, 0, 0x60, 0, 0x37, 0x60, 0, 0x36, 0x60, 0, 0x34, 0xf5, 0x60, 0, 0x55, 0x00];
    // Init code: slot1 = 0xAA; with a value: slot3 = 0xCC and SELFDESTRUCT to
    // the caller; without: slot2 = 0xBB and deploy the 1-byte code STOP.
    let init = vec![
        0x60, 0xaa, 0x60, 0x01, 0x55, 0x34, 0x60, 0x13, 0x57, 0x60, 0xbb, 0x60, 0x02, 0x55, 0x60,
        0x01, 0x60, 0x00, 0xf3, 0x5b, 0x60, 0xcc, 0x60, 0x03, 0x55, 0x33, 0xff,
    ];
    let txs = [
        sign(&a, body(0, TxKind::Create, U256::ZERO, init_code(&factory), 1_000_000)),
        sign(
            &a,
            body(1, TxKind::Call(a.address().create(0)), U256::from(1), init.clone(), 500_000),
        ),
        sign(&a, body(2, TxKind::Call(a.address().create(0)), U256::ZERO, init.clone(), 500_000)),
    ];

    let start = MemState::funded(&[(a.address(), coins(10))]);
    let mut together = start.clone();
    let out = together.execute(1, &txs);
    assert!(out.receipts.iter().all(|r| r.success));
    let mut apart = start;
    for (i, tx) in txs.iter().enumerate() {
        apart.execute(i as u64 + 1, std::slice::from_ref(tx));
    }
    assert_eq!(together, apart);

    let salt_address =
        a.address().create(0).create2(artex_primitives::B256::ZERO, keccak256(&init));
    assert_eq!(together.slot(&salt_address, 1), U256::from(0xaa));
    assert_eq!(together.slot(&salt_address, 2), U256::from(0xbb));
    assert_eq!(together.slot(&salt_address, 3), U256::ZERO, "storage of the destroyed incarnation");
    assert_eq!(together.accounts[&salt_address].code_hash, keccak256([0x00]));
}

/// Native coins are neither minted nor lost: the supply drops by exactly
/// the burned base fee, including with gas refunds, plus any endowment a
/// contract burns by self-destructing to itself in its creation
/// transaction (Cancun semantics).
#[test]
fn supply_changes_only_by_the_burn() {
    let a = alice();
    let mut state = MemState::funded(&[(a.address(), coins(100))]);
    state.execute(1, &[deploy_tx(&a, 0, fixture("SimpleStorage"))]);
    let contract = a.address().create(0);
    let set = |nonce, v: u64| {
        call_tx(&a, nonce, contract, abi_call("set(uint256)", &[word(U256::from(v))]))
    };
    state.execute(2, &[set(1, 42)]);

    // Clearing the slot earns a refund.
    let supply = state.total_supply();
    let out = state.execute(3, &[set(2, 0), transfer(&a, 3, proposer(), coins(1))]);
    assert_eq!(state.total_supply(), supply - U256::from(out.gas_used) * U256::from(BASE_FEE));

    // ADDRESS SELFDESTRUCT in init code burns the endowment.
    let supply = state.total_supply();
    let burner = sign(&a, body(4, TxKind::Create, coins(2), vec![0x30, 0xff], 100_000));
    let out = state.execute(4, &[burner]);
    assert!(out.receipts[0].success);
    let burned = U256::from(out.gas_used) * U256::from(BASE_FEE) + coins(2);
    assert_eq!(state.total_supply(), supply - burned);
    assert!(!state.accounts.contains_key(&a.address().create(4)));
}

/// The ML-DSA precompile charges its gas before verifying, also for
/// malformed input, and halts (consuming the call's gas) when the gas is
/// short.
#[test]
fn ml_dsa_precompile_charges_gas_for_hostile_input() {
    let a = alice();
    let mut state = MemState::funded(&[(a.address(), coins(10))]);
    state.keys.insert(a.address(), a.public_key());
    let to = TxKind::Call(ML_DSA_VERIFY_PRECOMPILE);
    let lengths = [0, 1, 1951, 1952, ML_DSA_INPUT_MIN_LEN - 1, ML_DSA_INPUT_MIN_LEN];
    for len in lengths.into_iter().chain([ML_DSA_INPUT_MIN_LEN + 64]) {
        let input = vec![0xff; len];
        let intrinsic = gas::ethereum_intrinsic_gas(&to, &input) + gas::pq_intrinsic_gas(false);
        let cost = gas::ml_dsa_precompile_gas(len.saturating_sub(ML_DSA_INPUT_MIN_LEN));

        // One gas short: the precompile halts and all the gas is spent.
        let short = body(0, to, U256::ZERO, input.clone(), intrinsic + cost - 1).sign(&a, false);
        let short = short.unwrap();
        let out = executor().execute(&state, &env(1), &[short], true).unwrap();
        assert!(!out.receipts[0].success, "len {len}");
        assert_eq!(out.gas_used, intrinsic + cost - 1, "len {len}");

        // Exactly enough: the call succeeds and reports `false`.
        let res = executor()
            .call(
                &state,
                &env(1),
                &CallRequest {
                    from: Some(a.address()),
                    to,
                    value: U256::ZERO,
                    input: input.into(),
                    gas_limit: Some(intrinsic + cost),
                    gas_price: None,
                },
            )
            .unwrap();
        assert!(res.success, "len {len}");
        assert_eq!(res.output.as_ref(), &word(U256::ZERO), "len {len}");
        assert_eq!(res.gas_used, intrinsic + cost, "len {len}");
    }
}

/// A call chain at the EVM's maximum depth must not overflow the node's
/// native stack (revm runs frames in a loop, not by recursion).
#[test]
fn maximum_call_depth_does_not_crash() {
    // Each frame calls itself with depth + 1 as calldata and returns what the
    // deepest frame returned: the depth of the first call that failed.
    let runtime = [
        0x60, 0x00, 0x35, 0x60, 0x01, 0x01, 0x60, 0x00,
        0x52, // mstore(0, calldataload(0) + 1)
        0x60, 0x20, 0x60, 0x00, 0x60, 0x20, 0x60, 0x00, 0x60, 0x00, 0x30, 0x5a,
        0xf1, // call(gas, self, 0, 0, 32, 0, 32)
        0x50, 0x60, 0x20, 0x60, 0x00, 0xf3, // pop; return(0, 32)
    ];
    let a = alice();
    let mut state = MemState::funded(&[(a.address(), coins(10))]);
    state.execute(1, &[deploy_tx(&a, 0, init_code(&runtime))]);
    let contract = a.address().create(0);

    let mut deep = env(2);
    // Enough gas for 1/64 to remain at depth 1024 (EIP-150).
    deep.gas_limit = 1_000_000_000_000;
    let request = CallRequest {
        from: None,
        to: TxKind::Call(contract),
        value: U256::ZERO,
        input: Bytes::new(),
        gas_limit: None,
        gas_price: None,
    };
    let res = executor().call(&state, &deep, &request).unwrap();
    assert!(res.success);
    assert_eq!(as_u256(&res.output), U256::from(1025), "frames at depths 0..=1024");

    // Also inside a block, with a full block of gas.
    let out = state
        .execute(2, &[sign(&a, body(1, TxKind::Call(contract), U256::ZERO, vec![], 29_000_000))]);
    assert!(out.receipts[0].success);
}

/// `call` is reachable from a public RPC: absurd parameters are errors, not
/// panics or overflows.
#[test]
fn call_with_absurd_parameters_fails_cleanly() {
    let a = alice();
    let state = MemState::funded(&[(a.address(), coins(10))]);
    let base = CallRequest {
        from: Some(a.address()),
        to: TxKind::Call(bob().address()),
        value: U256::ZERO,
        input: Bytes::new(),
        gas_limit: None,
        gas_price: None,
    };
    let call = |r: CallRequest| executor().call(&state, &env(1), &r);

    for request in [
        CallRequest { gas_limit: Some(u64::MAX), ..base.clone() },
        CallRequest { gas_limit: Some(0), ..base.clone() },
        CallRequest { gas_price: Some(u128::MAX), ..base.clone() },
        CallRequest { gas_price: Some(u128::MAX), gas_limit: Some(30_000), ..base.clone() },
        CallRequest { value: U256::MAX, ..base.clone() },
        CallRequest { value: U256::MAX, gas_price: Some(u128::MAX), ..base.clone() },
        CallRequest { input: vec![1; 2_000_000].into(), ..base.clone() },
        CallRequest {
            to: TxKind::Create,
            input: vec![0; gas::MAX_INIT_CODE_SIZE + 1].into(),
            ..base.clone()
        },
    ] {
        assert!(matches!(call(request), Err(ExecutionError::InvalidTransaction { .. })));
    }
    // The largest affordable payload is fine.
    let big = CallRequest { input: vec![1; 1_800_000].into(), ..base.clone() };
    assert!(call(big).unwrap().success);
}

/// BLOCKHASH is zero for every height (StateView has no block hashes) and
/// TIMESTAMP is the block time in whole seconds, rounded down: the same on
/// every node.
#[test]
fn blockhash_and_timestamp_are_deterministic() {
    // TIMESTAMP, then BLOCKHASH(NUMBER - 1), BLOCKHASH(NUMBER - 256),
    // BLOCKHASH(0), BLOCKHASH(NUMBER), stored to memory and returned.
    let runtime = [
        0x42, 0x60, 0x00, 0x52, // mstore(0, timestamp)
        0x60, 0x01, 0x43, 0x03, 0x40, 0x60, 0x20, 0x52, // mstore(32, blockhash(number - 1))
        0x61, 0x01, 0x00, 0x43, 0x03, 0x40, 0x60, 0x40,
        0x52, // mstore(64, blockhash(number - 256))
        0x60, 0x00, 0x40, 0x60, 0x60, 0x52, // mstore(96, blockhash(0))
        0x43, 0x40, 0x60, 0x80, 0x52, // mstore(128, blockhash(number))
        0x60, 0xa0, 0x60, 0x00, 0xf3, // return(0, 160)
    ];
    let a = alice();
    let mut state = MemState::funded(&[(a.address(), coins(10))]);
    state.execute(1, &[deploy_tx(&a, 0, init_code(&runtime))]);
    let mut block = env(300);
    block.timestamp_ms = 1_999;
    let request = CallRequest {
        from: None,
        to: TxKind::Call(a.address().create(0)),
        value: U256::ZERO,
        input: Bytes::new(),
        gas_limit: None,
        gas_price: None,
    };
    let res = executor().call(&state, &block, &request).unwrap();
    assert!(res.success);
    let words: Vec<U256> = res.output.chunks(32).map(U256::from_be_slice).collect();
    assert_eq!(words, vec![U256::from(1), U256::ZERO, U256::ZERO, U256::ZERO, U256::ZERO]);
}

/// A transaction that does not fit in the rest of the block fails a block
/// in strict mode before its signature is checked; one that fits exactly
/// is accepted.
#[test]
fn block_gas_is_checked_against_the_transaction_gas_limit() {
    let a = alice();
    let state = MemState::funded(&[(a.address(), coins(10))]);
    let mut block = env(1);
    block.gas_limit = TRANSFER_WITH_KEY_GAS;
    let exact =
        sign(&a, body(0, TxKind::Call(bob().address()), U256::ZERO, vec![], TRANSFER_WITH_KEY_GAS));
    let out = executor().execute(&state, &block, std::slice::from_ref(&exact), true).unwrap();
    assert_eq!(out.gas_used, block.gas_limit);

    let mut forged = exact;
    forged.tx.gas_limit += 1;
    assert!(matches!(
        executor().execute(&state, &block, &[forged], true),
        Err(ExecutionError::GasLimitExceeded)
    ));
}

/// A sender left with a zero balance is not deleted as empty (its nonce
/// is at least 1), so the key it registers always has an `Updated` record
/// for storage to commit.
#[test]
fn registering_sender_drained_to_zero_keeps_its_key() {
    let a = alice();
    // Alice registers her key and her only transaction leaves her balance
    // at zero; she is not deleted because her nonce is now 1.
    let max_cost = coins(1) + U256::from(TRANSFER_WITH_KEY_GAS) * U256::from(MAX_FEE);
    let state = MemState::funded(&[(a.address(), max_cost)]);
    let mut b = body(0, TxKind::Call(bob().address()), coins(1), vec![], TRANSFER_WITH_KEY_GAS);
    b.max_priority_fee_per_gas = MAX_FEE - u128::from(BASE_FEE);
    let out = executor().execute(&state, &env(1), &[sign(&a, b)], true).unwrap();
    match out.changes.accounts.get(&a.address()) {
        Some(AccountChange::Updated { info, public_key, .. }) => {
            assert_eq!((info.nonce, info.balance), (1, U256::ZERO));
            assert_eq!(public_key.as_ref(), Some(&a.public_key()));
        }
        other => panic!("expected Updated, got {other:?}"),
    }
}
