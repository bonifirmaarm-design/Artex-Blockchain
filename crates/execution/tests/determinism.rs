//! Property test: the same input always produces a byte-identical outcome,
//! and a proposal re-executed strictly (as validators do) reproduces it.

#![allow(clippy::arithmetic_side_effects)] // test arithmetic on small known values

mod common;

use artex_crypto::Keypair;
use artex_execution::EvmExecutor;
use artex_interfaces::Executor;
use artex_primitives::{Address, SignedTransaction, TxKind, U256, receipts_root, rlp_encode};
use common::*;
use proptest::prelude::*;
use std::sync::OnceLock;

/// Senders, and a state where they are funded and sender 0 has deployed
/// `SimpleStorage` (key registered, nonce 1).
fn world() -> &'static (Vec<Keypair>, MemState) {
    static WORLD: OnceLock<(Vec<Keypair>, MemState)> = OnceLock::new();
    WORLD.get_or_init(|| {
        let keys: Vec<Keypair> = (10..13).map(key).collect();
        let funded: Vec<(Address, U256)> = keys.iter().map(|k| (k.address(), coins(5))).collect();
        let mut state = MemState::funded(&funded);
        state.execute(1, &[deploy_tx(&keys[0], 0, fixture("SimpleStorage"))]);
        (keys, state)
    })
}

#[derive(Debug, Clone)]
enum Action {
    /// Native transfer, possibly to a fresh or empty address.
    Transfer { from: usize, to: u8, milli_coins: u64 },
    /// `SimpleStorage.set(value)`.
    Set { from: usize, value: u64 },
    /// `SimpleStorage.fail()`: reverts but is included.
    Fail { from: usize },
    /// A transaction with a wrong nonce: rejected.
    BadNonce { from: usize },
    /// A transfer the sender cannot afford: rejected.
    TooExpensive { from: usize },
}

fn action() -> impl Strategy<Value = Action> {
    let from = 0..3usize;
    prop_oneof![
        (from.clone(), any::<u8>(), 0..2_000u64)
            .prop_map(|(from, to, milli_coins)| Action::Transfer { from, to, milli_coins }),
        (from.clone(), any::<u64>()).prop_map(|(from, value)| Action::Set { from, value }),
        from.clone().prop_map(|from| Action::Fail { from }),
        from.clone().prop_map(|from| Action::BadNonce { from }),
        from.prop_map(|from| Action::TooExpensive { from }),
    ]
}

fn build(actions: &[Action]) -> Vec<SignedTransaction> {
    let (keys, state) = world();
    let contract = keys[0].address().create(0);
    let mut nonces: Vec<u64> = keys.iter().map(|k| state.nonce(&k.address())).collect();
    let next = |nonces: &mut Vec<u64>, from: usize| {
        let n = nonces[from];
        nonces[from] += 1;
        n
    };
    actions
        .iter()
        .map(|a| match *a {
            Action::Transfer { from, to, milli_coins } => {
                let value = coins(1) * U256::from(milli_coins) / U256::from(1_000);
                transfer(&keys[from], next(&mut nonces, from), Address::repeat_byte(to), value)
            }
            Action::Set { from, value } => call_tx(
                &keys[from],
                next(&mut nonces, from),
                contract,
                abi_call("set(uint256)", &[word(U256::from(value))]),
            ),
            Action::Fail { from } => {
                call_tx(&keys[from], next(&mut nonces, from), contract, abi_call("fail()", &[]))
            }
            Action::BadNonce { from } => {
                let nonce = nonces[from] + 1_000;
                sign(&keys[from], body(nonce, TxKind::Call(contract), U256::ZERO, vec![], 50_000))
            }
            Action::TooExpensive { from } => {
                let nonce = nonces[from];
                transfer(&keys[from], nonce, contract, coins(1_000))
            }
        })
        .collect()
}

proptest! {
    // Every case signs and verifies several ML-DSA transactions.
    #![proptest_config(ProptestConfig { cases: 32, ..ProptestConfig::default() })]

    #[test]
    fn execution_is_deterministic(actions in prop::collection::vec(action(), 1..10)) {
        let (_, state) = world();
        let txs = build(&actions);

        let first = executor().execute(state, &env(2), &txs, false).unwrap();
        let second = EvmExecutor::new(CHAIN).execute(&state.clone(), &env(2), &txs, false).unwrap();
        prop_assert_eq!(&first, &second);
        prop_assert_eq!(rlp_encode(&first.receipts), rlp_encode(&second.receipts));
        prop_assert_eq!(format!("{:?}", first.changes), format!("{:?}", second.changes));
        prop_assert_eq!(first.included.len() + first.rejected.len(), txs.len());

        // Validators re-execute the proposal strictly and must agree.
        let verified = executor().execute(state, &env(2), &first.included, true).unwrap();
        prop_assert_eq!(&verified.receipts, &first.receipts);
        prop_assert_eq!(receipts_root(&verified.receipts), receipts_root(&first.receipts));
        prop_assert_eq!(&verified.changes, &first.changes);
        prop_assert_eq!(verified.gas_used, first.gas_used);
        prop_assert!(verified.rejected.is_empty());

        // Fees: the supply shrinks by exactly the burned base fee.
        let mut after = state.clone();
        after.apply(&first.changes);
        let burned = U256::from(first.gas_used) * U256::from(BASE_FEE);
        prop_assert_eq!(after.total_supply(), state.total_supply() - burned);
    }
}
