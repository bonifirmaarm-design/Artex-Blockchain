//! Block execution scenarios against an in-memory state.

// Test arithmetic on small known values; helpers (not only `#[test]`
// functions) may unwrap, expect and panic.
#![allow(clippy::arithmetic_side_effects, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use artex_crypto::Domain;
use artex_execution::precompile::ML_DSA_INPUT_MIN_LEN;
use artex_execution::{EvmExecutor, gas};
use artex_interfaces::{AccountChange, CallRequest, ExecutionError, ExecutionOutcome, Executor};
use artex_primitives::{
    Address, B256, Bytes, KEY_REGISTRY_ADDRESS, ML_DSA_VERIFY_PRECOMPILE, Receipt,
    SignedTransaction, TxKind, U256, receipts_root, rlp_encode,
};
use common::*;
use revm::primitives::keccak256;
use std::collections::BTreeMap;

/// `txs[bad]` must fail the block in strict mode and be skipped otherwise.
fn expect_invalid(state: &MemState, txs: &[SignedTransaction], bad: usize, needle: &str) {
    match executor().execute(state, &env(1), txs, true) {
        Err(ExecutionError::InvalidTransaction { hash, reason }) => {
            assert_eq!(hash, txs[bad].hash());
            assert!(reason.contains(needle), "reason {reason:?} lacks {needle:?}");
        }
        other => panic!("expected InvalidTransaction, got {other:?}"),
    }
    let out = executor().execute(state, &env(1), txs, false).unwrap();
    let rejected = out.rejected.iter().find(|r| r.hash == txs[bad].hash()).expect("not rejected");
    assert!(rejected.reason.contains(needle), "{rejected:?}");
    assert_eq!(out.included.len() + out.rejected.len(), txs.len());
}

fn fee(gas: u64, price: u128) -> U256 {
    U256::from(gas) * U256::from(price)
}

/// Effective gas price of the default fees: base fee + full tip.
const PRICE: u128 = BASE_FEE as u128 + TIP;

#[test]
fn transfer_moves_value_and_pays_fees() {
    let (a, b) = (alice(), bob());
    let mut state = MemState::funded(&[(a.address(), coins(100))]);
    let tx = transfer(&a, 0, b.address(), coins(1));
    let out = state.execute(1, std::slice::from_ref(&tx));

    assert_eq!(out.included, vec![tx]);
    assert!(out.rejected.is_empty());
    assert_eq!(out.gas_used, TRANSFER_WITH_KEY_GAS);
    assert_eq!(
        out.receipts,
        vec![Receipt { success: true, cumulative_gas_used: TRANSFER_WITH_KEY_GAS, logs: vec![] }]
    );
    assert_eq!(state.balance(&a.address()), coins(99) - fee(TRANSFER_WITH_KEY_GAS, PRICE));
    assert_eq!(state.nonce(&a.address()), 1);
    assert_eq!(state.balance(&b.address()), coins(1));
    assert_eq!(state.balance(&proposer()), fee(TRANSFER_WITH_KEY_GAS, TIP));
    let touched: Vec<Address> = out.changes.accounts.keys().copied().collect();
    let mut expected = vec![a.address(), b.address(), proposer()];
    expected.sort();
    assert_eq!(touched, expected);
}

#[test]
fn first_transaction_registers_the_key() {
    let a = alice();
    let state = MemState::funded(&[(a.address(), coins(10))]);
    let tx = transfer(&a, 0, bob().address(), coins(1));
    assert!(tx.public_key.is_some());
    let out = executor().execute(&state, &env(1), &[tx], true).unwrap();

    let (info, wipe, storage, code, key) = updated(&out.changes, &a.address());
    assert_eq!(key, Some(a.public_key()));
    assert_eq!(info.nonce, 1);
    assert!(!wipe && storage.is_empty() && code.is_none());
    assert_eq!(updated(&out.changes, &bob().address()).4, None);
    assert!(
        !out.changes.accounts.contains_key(&KEY_REGISTRY_ADDRESS),
        "registry slots are written by storage, not by execution"
    );
}

#[test]
fn later_transactions_use_the_registered_key() {
    let (a, b) = (alice(), bob());
    let mut state = MemState::funded(&[(a.address(), coins(10))]);

    // Same block: the second transaction relies on the key the first registers.
    let txs = [transfer(&a, 0, b.address(), coins(1)), transfer(&a, 1, b.address(), coins(1))];
    assert!(txs[1].public_key.is_none());
    let out = state.execute(1, &txs);
    assert_eq!(out.included.len(), 2);
    assert_eq!(out.gas_used, TRANSFER_WITH_KEY_GAS + TRANSFER_GAS);
    assert_eq!(state.keys.get(&a.address()), Some(&a.public_key()));

    // Next block: the key comes from state.
    let out = state.execute(2, &[transfer(&a, 2, b.address(), coins(1))]);
    assert_eq!(out.gas_used, TRANSFER_GAS);
    assert_eq!(updated(&out.changes, &a.address()).4, None);

    // Attaching the registered key again is allowed, pays for its bytes and
    // registers nothing.
    let again = body(3, TxKind::Call(b.address()), coins(1), vec![], 100_000).sign(&a, true);
    let out = state.execute(3, &[again.unwrap()]);
    assert_eq!(out.gas_used, TRANSFER_WITH_KEY_GAS);
    assert_eq!(updated(&out.changes, &a.address()).4, None);
    assert_eq!(state.balance(&b.address()), coins(4));
}

#[test]
fn transaction_without_any_key_is_rejected() {
    let a = alice();
    let state = MemState::funded(&[(a.address(), coins(10))]);
    let tx = body(0, TxKind::Call(bob().address()), coins(1), vec![], 100_000).sign(&a, false);
    expect_invalid(&state, &[tx.unwrap()], 0, "no registered public key");
}

#[test]
fn attached_key_must_match_the_registered_one() {
    let a = alice();
    let mut state = MemState::funded(&[(a.address(), coins(10))]);
    // A registry entry holding another key for Alice's address.
    state.keys.insert(a.address(), bob().public_key());
    let tx = transfer(&a, 0, carol().address(), coins(1));
    expect_invalid(&state, &[tx], 0, "differs from the registered");
}

#[test]
fn forged_sender_is_rejected() {
    let (a, m) = (alice(), mallory());
    let mut state = MemState::funded(&[(a.address(), coins(10)), (m.address(), coins(10))]);

    // Mallory signs, attaches her own key and claims to be Alice.
    let mut forged = transfer(&m, 0, m.address(), coins(5));
    forged.from = a.address();
    expect_invalid(&state, &[forged], 0, "invalid signature");

    // A body altered after signing.
    let mut altered = transfer(&a, 0, m.address(), coins(1));
    altered.tx.value = coins(9);
    expect_invalid(&state, &[altered], 0, "invalid signature");

    // With Alice's key registered, a forgery without a key fails as well.
    state.keys.insert(a.address(), a.public_key());
    let mut forged =
        body(0, TxKind::Call(m.address()), coins(5), vec![], 100_000).sign(&m, false).unwrap();
    forged.from = a.address();
    expect_invalid(&state, &[forged], 0, "invalid signature");
}

#[test]
fn wrong_chain_is_rejected() {
    let a = alice();
    let state = MemState::funded(&[(a.address(), coins(10))]);
    let mut b = body(0, TxKind::Call(bob().address()), coins(1), vec![], 100_000);
    b.chain_id = 1;
    expect_invalid(&state, &[sign(&a, b)], 0, "wrong chain id 1");
}

#[test]
fn bad_nonce_is_rejected() {
    let a = alice();
    let state = MemState::funded(&[(a.address(), coins(10))]);
    let too_high = body(1, TxKind::Call(bob().address()), coins(1), vec![], 100_000);
    expect_invalid(&state, &[too_high.sign(&a, true).unwrap()], 0, "nonce 1, but the account");

    // Replaying a transaction inside one block.
    let tx = transfer(&a, 0, bob().address(), coins(1));
    expect_invalid(&state, &[tx.clone(), tx], 1, "nonce 0, but the account nonce is 1");
}

#[test]
fn insufficient_funds_are_rejected() {
    let a = alice();
    let max_cost = coins(1) + fee(100_000, MAX_FEE);
    let tx = transfer(&a, 0, bob().address(), coins(1));

    let state = MemState::funded(&[(a.address(), max_cost - U256::from(1))]);
    expect_invalid(&state, std::slice::from_ref(&tx), 0, "insufficient funds");

    // Exactly the maximum cost is enough; the unused gas is refunded.
    let mut state = MemState::funded(&[(a.address(), max_cost)]);
    state.execute(1, &[tx]);
    assert_eq!(state.balance(&a.address()), fee(100_000, MAX_FEE) - fee(57_232, PRICE));
}

#[test]
fn fee_fields_size_and_gas_limit_are_checked() {
    let a = alice();
    let state = MemState::funded(&[(a.address(), coins(10))]);
    let to = TxKind::Call(bob().address());

    let mut b = body(0, to, U256::ZERO, vec![], 100_000);
    b.max_priority_fee_per_gas = MAX_FEE + 1;
    expect_invalid(&state, &[sign(&a, b)], 0, "exceeds max fee");

    let mut b = body(0, to, U256::ZERO, vec![], 100_000);
    (b.max_fee_per_gas, b.max_priority_fee_per_gas) = (u128::from(BASE_FEE) - 1, 0);
    expect_invalid(&state, &[sign(&a, b)], 0, "below the base fee");

    let b = body(0, to, U256::ZERO, vec![], TRANSFER_WITH_KEY_GAS - 1);
    expect_invalid(&state, &[sign(&a, b)], 0, "below the intrinsic gas");
    let exact = sign(&a, body(0, to, U256::ZERO, vec![], TRANSFER_WITH_KEY_GAS));
    assert_eq!(executor().execute(&state, &env(1), &[exact], true).unwrap().gas_used, 57_232);

    let b = body(0, to, U256::ZERO, vec![1; 130_000], 25_000_000);
    expect_invalid(&state, &[sign(&a, b)], 0, "the limit is 131072");

    let b = body(0, TxKind::Create, U256::ZERO, vec![0; gas::MAX_INIT_CODE_SIZE + 1], 5_000_000);
    expect_invalid(&state, &[sign(&a, b)], 0, "init code is 49153 bytes");
}

#[test]
fn sender_with_code_is_rejected() {
    let a = alice();
    let mut state = MemState::funded(&[(a.address(), coins(10))]);
    state.set_code(a.address(), &[0x00]);
    let tx = transfer(&a, 1, bob().address(), coins(1));
    expect_invalid(&state, &[tx], 0, "EIP-3607");
}

#[test]
fn base_fee_is_burned_and_tips_go_to_the_proposer() {
    let (a, b, c) = (alice(), bob(), carol());
    let mut state = MemState::funded(&[(a.address(), coins(100)), (b.address(), coins(100))]);
    let supply = state.total_supply();

    // Bob's tip is capped by his max fee: he pays the base fee plus 1 wei.
    let mut capped = body(0, TxKind::Call(c.address()), coins(1), vec![], 100_000);
    capped.max_fee_per_gas = u128::from(BASE_FEE) + 1;
    capped.max_priority_fee_per_gas = capped.max_fee_per_gas;
    let txs = [
        transfer(&a, 0, c.address(), coins(3)),
        transfer(&a, 1, c.address(), coins(2)),
        sign(&b, capped),
    ];
    let out = state.execute(1, &txs);

    let (gas_a, gas_b) = (TRANSFER_WITH_KEY_GAS + TRANSFER_GAS, TRANSFER_WITH_KEY_GAS);
    assert_eq!(out.gas_used, gas_a + gas_b);
    let burned = fee(out.gas_used, BASE_FEE.into());
    assert_eq!(state.total_supply(), supply - burned, "supply drops by exactly the burn");
    assert_eq!(state.balance(&proposer()), fee(gas_a, TIP) + fee(gas_b, 1));
    assert_eq!(state.balance(&a.address()), coins(95) - fee(gas_a, PRICE));
    assert_eq!(state.balance(&b.address()), coins(99) - fee(gas_b, u128::from(BASE_FEE) + 1));
    assert_eq!(state.balance(&c.address()), coins(6));
}

#[test]
fn deploy_and_call_a_storage_contract() {
    let a = alice();
    let mut state = MemState::funded(&[(a.address(), coins(100))]);
    let out = state.execute(1, &[deploy_tx(&a, 0, fixture("SimpleStorage"))]);
    assert!(out.receipts[0].success);

    let contract = a.address().create(0);
    let (info, wipe, storage, code, _) = updated(&out.changes, &contract);
    assert_eq!(info.nonce, 1, "EIP-161: contracts start at nonce 1");
    assert!(!wipe && storage.is_empty());
    let code = code.expect("deployed code");
    assert!(!code.is_empty());
    assert_eq!(keccak256(&code), info.code_hash);

    let set = |nonce, v: u64| {
        call_tx(&a, nonce, contract, abi_call("set(uint256)", &[word(U256::from(v))]))
    };
    let out = state.execute(2, &[set(1, 42)]);
    let receipt = &out.receipts[0];
    assert!(receipt.success);
    assert_eq!(receipt.logs.len(), 1);
    let log = &receipt.logs[0];
    assert_eq!(log.address, contract);
    assert_eq!(
        log.topics(),
        &[topic("ValueSet(address,uint256)"), B256::from(address_word(a.address()))]
    );
    assert_eq!(log.data.data.as_ref(), &word(U256::from(42)));
    assert_eq!(updated(&out.changes, &contract).2, BTreeMap::from([(U256::ZERO, U256::from(42))]));
    assert_eq!(state.slot(&contract, 0), U256::from(42));
    let value = state.call(None, contract, abi_call("value()", &[]));
    assert!(value.success);
    assert_eq!(as_u256(&value.output), U256::from(42));

    // London refunds: clearing the slot refunds 4800 gas, 42 → 5 refunds
    // nothing; the calls differ only by one non-zero calldata byte (+12).
    let out = state.execute(3, &[set(2, 5), set(3, 0)]);
    let gas_5 = out.receipts[0].cumulative_gas_used;
    let gas_0 = out.receipts[1].cumulative_gas_used - gas_5;
    assert_eq!(gas_5 - gas_0, 4_800 + 12);
    // The net change is 42 → 0: a zero value deletes the slot.
    assert_eq!(updated(&out.changes, &contract).2, BTreeMap::from([(U256::ZERO, U256::ZERO)]));
    assert!(state.storage.is_empty());
}

#[test]
fn reverted_transaction_is_included_and_pays_gas() {
    let a = alice();
    let mut state = MemState::funded(&[(a.address(), coins(100))]);
    state.execute(1, &[deploy_tx(&a, 0, fixture("SimpleStorage"))]);
    let contract = a.address().create(0);
    let before = state.balance(&a.address());

    let tx = call_tx(&a, 1, contract, abi_call("fail()", &[]));
    let out = state.execute(2, std::slice::from_ref(&tx));
    assert_eq!(out.included, vec![tx]);
    let receipt = &out.receipts[0];
    assert!(!receipt.success);
    assert!(receipt.logs.is_empty());
    assert!(out.gas_used > TRANSFER_GAS);
    assert_eq!(state.nonce(&a.address()), 2);
    assert_eq!(state.balance(&a.address()), before - fee(out.gas_used, PRICE));

    let res = state.call(Some(a.address()), contract, abi_call("fail()", &[]));
    assert!(!res.success);
    assert_eq!(&res.output[..4], &selector("Error(string)"));
}

#[test]
fn erc20_deploy_transfer_and_events() {
    let (a, b) = (alice(), bob());
    let mut state = MemState::funded(&[(a.address(), coins(100)), (b.address(), coins(100))]);
    let supply = coins(1_000_000);
    let mut init = fixture("ArtexToken");
    init.extend_from_slice(&word(supply));
    let out = state.execute(1, &[deploy_tx(&a, 0, init)]);
    let token = a.address().create(0);

    // The constructor mints the supply to the deployer.
    let receipt = &out.receipts[0];
    assert!(receipt.success, "deployment failed");
    assert_eq!(receipt.logs.len(), 1);
    assert_transfer_log(&receipt.logs[0], token, Address::ZERO, a.address(), supply);

    let view = |state: &MemState, input: Vec<u8>| {
        let res = state.call(None, token, input);
        assert!(res.success);
        res.output
    };
    let balance_of = |state: &MemState, who: Address| {
        as_u256(&view(state, abi_call("balanceOf(address)", &[address_word(who)])))
    };
    assert_eq!(as_u256(&view(&state, abi_call("totalSupply()", &[]))), supply);
    assert_eq!(as_u256(&view(&state, abi_call("decimals()", &[]))), U256::from(18));
    assert_eq!(balance_of(&state, a.address()), supply);

    let transfer_call = |to: Address, amount: U256| {
        abi_call("transfer(address,uint256)", &[address_word(to), word(amount)])
    };

    // Alice sends 250 tokens to Bob.
    let amount = coins(250);
    let out = state.execute(2, &[call_tx(&a, 1, token, transfer_call(b.address(), amount))]);
    let receipt = &out.receipts[0];
    assert!(receipt.success);
    assert_eq!(receipt.logs.len(), 1);
    assert_transfer_log(&receipt.logs[0], token, a.address(), b.address(), amount);
    assert_eq!(balance_of(&state, a.address()), supply - amount);
    assert_eq!(balance_of(&state, b.address()), amount);

    // Bob's first transaction (registering his key) returns 50; spending
    // more than he has reverts but is still included.
    let back = call_tx(&b, 0, token, transfer_call(a.address(), coins(50)));
    let too_much = call_tx(&b, 1, token, transfer_call(a.address(), coins(1_000)));
    let out = state.execute(3, &[back, too_much]);
    assert_eq!(out.included.len(), 2);
    assert!(out.receipts[0].success);
    assert_transfer_log(&out.receipts[0].logs[0], token, b.address(), a.address(), coins(50));
    assert!(!out.receipts[1].success);
    assert!(out.receipts[1].logs.is_empty());
    assert_eq!(updated(&out.changes, &b.address()).4, Some(b.public_key()));
    assert_eq!(balance_of(&state, a.address()), supply - amount + coins(50));
    assert_eq!(balance_of(&state, b.address()), amount - coins(50));

    let res = state.call(Some(b.address()), token, transfer_call(a.address(), coins(1_000)));
    assert!(!res.success);
    assert_eq!(&res.output[..4], &selector("ERC20InsufficientBalance(address,uint256,uint256)"));
}

fn message_input(message: &[u8]) -> Vec<u8> {
    let signer = carol();
    let signature = signer.sign(Domain::Message, message).unwrap();
    [signer.public_key().as_bytes(), signature.as_bytes(), message].concat()
}

#[test]
fn ml_dsa_precompile_from_a_contract() {
    let a = alice();
    let mut state = MemState::funded(&[(a.address(), coins(100))]);
    state.execute(1, &[deploy_tx(&a, 0, fixture("MlDsaVerifier"))]);
    let verifier = a.address().create(0);

    let valid = message_input(b"pay 10 ATT to bob, nonce 7");
    let mut tampered = valid.clone();
    *tampered.last_mut().unwrap() ^= 1;
    let short = valid[..ML_DSA_INPUT_MIN_LEN - 1].to_vec();

    let verify =
        |nonce, input: &[u8]| call_tx(&a, nonce, verifier, abi_call_bytes("verify(bytes)", input));
    let out = state.execute(2, &[verify(1, &valid), verify(2, &tampered), verify(3, &short)]);
    let results: Vec<bool> = out
        .receipts
        .iter()
        .map(|r| {
            assert!(r.success);
            assert_eq!(r.logs[0].topics(), &[topic("Verified(bool)")]);
            as_u256(&r.logs[0].data.data) == U256::from(1)
        })
        .collect();
    assert_eq!(results, [true, false, false]);
    assert_eq!(state.slot(&verifier, 0), U256::ZERO, "last result was false");

    let check = |input: &[u8]| {
        let res = state.call(None, verifier, abi_call_bytes("check(bytes)", input));
        assert!(res.success);
        as_u256(&res.output)
    };
    assert_eq!(check(&valid), U256::from(1));
    assert_eq!(check(&tampered), U256::ZERO);
}

#[test]
fn ml_dsa_precompile_direct_call_and_gas() {
    let state = MemState::default();
    let message = vec![0x42; 100];
    let valid = message_input(&message);
    let to = TxKind::Call(ML_DSA_VERIFY_PRECOMPILE);

    // From the zero address (no registered key), so key bytes are charged.
    let res = state.call(None, ML_DSA_VERIFY_PRECOMPILE, valid.clone());
    assert!(res.success);
    assert_eq!(res.output.as_ref(), &word(U256::from(1)));
    let expected = gas::ethereum_intrinsic_gas(&to, &valid)
        + gas::pq_intrinsic_gas(true)
        + gas::ML_DSA_PRECOMPILE_BASE
        + 4 * gas::ML_DSA_PRECOMPILE_WORD; // 100 bytes = 4 words
    assert_eq!(res.gas_used, expected);

    let short = vec![1u8; 10];
    let res = state.call(None, ML_DSA_VERIFY_PRECOMPILE, short.clone());
    assert!(res.success);
    assert_eq!(res.output.as_ref(), &word(U256::ZERO));
    assert_eq!(
        res.gas_used,
        gas::ethereum_intrinsic_gas(&to, &short) + gas::pq_intrinsic_gas(true) + 6_000
    );
}

#[test]
fn strict_mode_fails_the_block_non_strict_skips() {
    let a = alice();
    let state = MemState::funded(&[(a.address(), coins(10))]);
    let good0 = transfer(&a, 0, bob().address(), coins(1));
    let bad = transfer(&a, 5, bob().address(), coins(1));
    let good1 = transfer(&a, 1, bob().address(), coins(1));
    let txs = [good0.clone(), bad.clone(), good1.clone()];

    match executor().execute(&state, &env(1), &txs, true) {
        Err(ExecutionError::InvalidTransaction { hash, reason }) => {
            assert_eq!(hash, bad.hash());
            assert!(reason.contains("nonce 5"), "{reason}");
        }
        other => panic!("expected InvalidTransaction, got {other:?}"),
    }

    let proposal = executor().execute(&state, &env(1), &txs, false).unwrap();
    assert_eq!(proposal.included, vec![good0, good1]);
    assert_eq!(proposal.receipts.len(), 2);
    assert_eq!(proposal.rejected.len(), 1);
    assert_eq!(proposal.rejected[0].hash, bad.hash());

    // Validators re-execute the proposal strictly and get the same result.
    let verified = executor().execute(&state, &env(1), &proposal.included, true).unwrap();
    assert_eq!(verified, ExecutionOutcome { rejected: vec![], ..proposal });
}

#[test]
fn block_gas_limit_is_enforced() {
    let a = alice();
    let state = MemState::funded(&[(a.address(), coins(10))]);
    let mut small = env(1);
    small.gas_limit = 100_000;
    let to = TxKind::Call(bob().address());
    // The first uses 57 232 gas, leaving 42 768: not enough for a 60 000 limit.
    let tx0 = sign(&a, body(0, to, coins(1), vec![], 60_000));
    let tx1 = sign(&a, body(1, to, coins(1), vec![], 60_000));
    let txs = [tx0.clone(), tx1.clone()];

    assert!(matches!(
        executor().execute(&state, &small, &txs, true),
        Err(ExecutionError::GasLimitExceeded)
    ));
    let out = executor().execute(&state, &small, &txs, false).unwrap();
    assert_eq!(out.included, vec![tx0]);
    assert_eq!(out.rejected.len(), 1);
    assert_eq!(out.rejected[0].hash, tx1.hash());
    assert!(out.rejected[0].reason.contains("42768 gas left"), "{:?}", out.rejected[0]);

    let huge = sign(&a, body(0, to, coins(1), vec![], 100_001));
    assert!(matches!(
        executor().execute(&state, &small, &[huge], true),
        Err(ExecutionError::GasLimitExceeded)
    ));
}

#[test]
fn same_input_gives_identical_outcome() {
    let (a, b) = (alice(), bob());
    let mut state = MemState::funded(&[(a.address(), coins(100)), (b.address(), coins(100))]);
    let mut init = fixture("ArtexToken");
    init.extend_from_slice(&word(coins(1_000)));
    state.execute(1, &[deploy_tx(&a, 0, init)]);
    let token = a.address().create(0);
    let txs = vec![
        call_tx(
            &a,
            1,
            token,
            abi_call("transfer(address,uint256)", &[address_word(b.address()), word(coins(5))]),
        ),
        transfer(&b, 0, carol().address(), coins(1)),
        transfer(&b, 7, carol().address(), coins(1)), // rejected: bad nonce
        call_tx(&b, 1, token, abi_call("transfer(address,uint256)", &[[0; 32], word(coins(9))])),
        transfer(&a, 2, Address::repeat_byte(0xee), U256::ZERO),
    ];

    let first = executor().execute(&state, &env(2), &txs, false).unwrap();
    let second = executor().execute(&state.clone(), &env(2), &txs, false).unwrap();
    assert_eq!(first, second);
    assert_eq!(rlp_encode(&first.receipts), rlp_encode(&second.receipts));
    assert_eq!(receipts_root(&first.receipts), receipts_root(&second.receipts));
    assert_eq!(format!("{:?}", first.changes), format!("{:?}", second.changes));
    assert_eq!(first.rejected.len(), 1);
    assert_eq!(first.included.len(), 4);
}

#[test]
fn pool_admission_checks() {
    let a = alice();
    let mut state = MemState::funded(&[(a.address(), coins(10))]);
    let ex = executor();
    let to = bob().address();
    let reason = |res: Result<(), ExecutionError>| match res {
        Err(ExecutionError::InvalidTransaction { reason, .. }) => reason,
        other => panic!("expected InvalidTransaction, got {other:?}"),
    };

    ex.validate_transaction(&state, &transfer(&a, 0, to, coins(1)), BASE_FEE).unwrap();
    assert!(
        reason(ex.validate_transaction(&state, &transfer(&a, 1, to, coins(1)), BASE_FEE))
            .contains("no registered public key")
    );

    // Once the key is registered, future nonces are admitted, past ones not.
    state.keys.insert(a.address(), a.public_key());
    state.accounts.get_mut(&a.address()).unwrap().nonce = 3;
    ex.validate_transaction(&state, &transfer(&a, 7, to, coins(1)), BASE_FEE).unwrap();
    assert!(
        reason(ex.validate_transaction(&state, &transfer(&a, 2, to, coins(1)), BASE_FEE))
            .contains("below the account nonce")
    );

    // No block-gas check in the pool.
    let big = sign(&a, body(3, TxKind::Call(to), U256::ZERO, vec![], BLOCK_GAS_LIMIT + 1));
    ex.validate_transaction(&state, &big, BASE_FEE).unwrap();

    let tx = transfer(&a, 3, to, coins(1));
    assert!(
        reason(ex.validate_transaction(&state, &tx, MAX_FEE as u64 + 1))
            .contains("below the base fee")
    );
    assert!(
        reason(EvmExecutor::new(1).validate_transaction(&state, &tx, BASE_FEE))
            .contains("wrong chain id")
    );
    assert!(
        reason(ex.validate_transaction(&state, &transfer(&a, 3, to, coins(10)), BASE_FEE))
            .contains("insufficient funds")
    );
    let mut forged = tx.clone();
    forged.tx.value = coins(2);
    assert!(reason(ex.validate_transaction(&state, &forged, BASE_FEE)).contains("signature"));
}

#[test]
fn call_charges_post_quantum_gas_and_writes_nothing() {
    let a = alice();
    let mut state = MemState::funded(&[(a.address(), coins(10))]);
    let request = |from, value| CallRequest {
        from,
        to: TxKind::Call(bob().address()),
        value,
        input: Bytes::new(),
        gas_limit: None,
        gas_price: None,
    };
    let ex = executor();
    let before = state.clone();

    let res = ex.call(&state, &env(1), &request(Some(a.address()), coins(1))).unwrap();
    assert!(res.success);
    assert_eq!(res.gas_used, TRANSFER_WITH_KEY_GAS, "includes key registration");
    assert_eq!(state, before, "a call writes nothing");

    state.keys.insert(a.address(), a.public_key());
    let res = ex.call(&state, &env(1), &request(Some(a.address()), coins(1))).unwrap();
    assert_eq!(res.gas_used, TRANSFER_GAS);

    // `from` defaults to the zero address, which cannot pay 1 coin.
    assert!(matches!(
        ex.call(&state, &env(1), &request(None, coins(1))),
        Err(ExecutionError::InvalidTransaction { .. })
    ));
    assert!(ex.call(&state, &env(1), &request(None, U256::ZERO)).unwrap().success);

    // A gas limit below the intrinsic gas is an error.
    let mut low = request(Some(a.address()), U256::ZERO);
    low.gas_limit = Some(TRANSFER_GAS - 1);
    assert!(ex.call(&state, &env(1), &low).is_err());

    // An explicit gas price must be affordable; any price is accepted.
    let mut priced = request(Some(a.address()), U256::ZERO);
    priced.gas_price = Some(1);
    assert!(ex.call(&state, &env(1), &priced).unwrap().success);
    priced.gas_price = Some(u128::from(u64::MAX));
    assert!(ex.call(&state, &env(1), &priced).is_err(), "cannot pay for the gas");
}

#[test]
fn contracts_see_the_block_environment() {
    let a = alice();
    let mut state = MemState::funded(&[(a.address(), coins(100))]);
    state.execute(1, &[deploy_tx(&a, 0, fixture("SimpleStorage"))]);
    let res = state.call(None, a.address().create(0), abi_call("blockInfo()", &[]));
    assert!(res.success);
    let words: Vec<U256> = res.output.chunks(32).map(U256::from_be_slice).collect();
    let block = env(1_000);
    assert_eq!(
        words,
        vec![
            U256::from(block.number),
            U256::from(block.timestamp_ms / 1000),
            U256::from_be_slice(&address_word(proposer())),
            U256::from(BASE_FEE),
            U256::from(CHAIN),
            U256::from(BLOCK_GAS_LIMIT),
            U256::ZERO, // PREVRANDAO
            U256::ZERO, // BLOCKHASH: not available to the executor
        ]
    );
}

#[test]
fn self_destruct_follows_eip_6780() {
    let (a, b) = (alice(), bob());
    let mut state = MemState::funded(&[(a.address(), coins(10))]);

    // Init code that self-destructs at once, sending its endowment to Bob.
    let init = [&[0x73][..], b.address().as_slice(), &[0xff]].concat();
    let out = state.execute(1, &[sign(&a, body(0, TxKind::Create, coins(1), init, 200_000))]);
    assert!(out.receipts[0].success);
    assert!(
        !out.changes.accounts.contains_key(&a.address().create(0)),
        "created and destroyed in the same transaction"
    );
    assert_eq!(state.balance(&b.address()), coins(1));

    // A contract whose code self-destructs to Bob, deployed with 2 coins.
    let runtime = [&[0x73][..], b.address().as_slice(), &[0xff]].concat();
    let mut init = vec![0x60, 0x16, 0x80, 0x60, 0x0b, 0x60, 0x00, 0x39, 0x60, 0x00, 0xf3];
    init.extend_from_slice(&runtime);
    let out = state.execute(2, &[sign(&a, body(1, TxKind::Create, coins(2), init, 200_000))]);
    let survivor = a.address().create(1);
    assert_eq!(updated(&out.changes, &survivor).3, Some(Bytes::from(runtime.clone())));
    assert_eq!(state.balance(&survivor), coins(2));

    // Destroyed in a later transaction: only the balance moves (Cancun).
    let out = state.execute(3, &[call_tx(&a, 2, survivor, vec![])]);
    assert!(out.receipts[0].success);
    let (info, wipe, ..) = updated(&out.changes, &survivor);
    assert_eq!((info.nonce, info.balance, info.code_hash), (1, U256::ZERO, keccak256(&runtime)));
    assert!(!wipe);
    assert_eq!(state.balance(&b.address()), coins(3));
}

#[test]
fn touched_empty_accounts_are_deleted() {
    let a = alice();
    let empty = Address::repeat_byte(0xee);
    let mut state = MemState::funded(&[(a.address(), coins(10)), (empty, U256::ZERO)]);
    let out = state.execute(1, &[transfer(&a, 0, empty, U256::ZERO)]);
    assert_eq!(out.changes.accounts.get(&empty), Some(&AccountChange::Deleted));
    assert!(!state.accounts.contains_key(&empty));

    // An absent account touched the same way leaves no trace.
    let fresh = Address::repeat_byte(0xef);
    let out = state.execute(2, &[transfer(&a, 1, fresh, U256::ZERO)]);
    assert!(!out.changes.accounts.contains_key(&fresh));
}

#[test]
fn executor_rejects_a_block_of_another_chain() {
    let state = MemState::default();
    let mut other = env(1);
    other.chain_id = CHAIN + 1;
    assert!(matches!(
        executor().execute(&state, &other, &[], true),
        Err(ExecutionError::Internal(_))
    ));
    let out = executor().execute(&state, &env(1), &[], true).unwrap();
    assert_eq!(out, ExecutionOutcome::default());
}
