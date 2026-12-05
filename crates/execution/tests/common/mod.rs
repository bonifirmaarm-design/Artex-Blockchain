//! Helpers shared by the integration tests: an in-memory state, keys,
//! transaction builders, fixtures and minimal ABI encoding.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use artex_crypto::{Keypair, PublicKey};
use artex_execution::EvmExecutor;
use artex_interfaces::{
    AccountChange, AccountInfo, BlockEnv, CallRequest, CallResult, ExecutionOutcome, Executor,
    StateChanges, StateView, StorageError,
};
use artex_primitives::{
    Address, B256, Bytes, KECCAK256_EMPTY, Log, ONE_COIN, SignedTransaction, Transaction, TxKind,
    U256,
};
use revm::primitives::keccak256;
use std::collections::BTreeMap;

pub const CHAIN: u64 = 7777;
pub const GWEI: u128 = 1_000_000_000;
pub const BASE_FEE: u64 = 1_000_000_000;
pub const TIP: u128 = 2 * GWEI;
pub const MAX_FEE: u128 = 10 * GWEI;
pub const BLOCK_GAS_LIMIT: u64 = 30_000_000;
pub const GENESIS_MS: u64 = 1_767_225_600_000;

/// Intrinsic gas of a plain transfer that attaches (registers) a key.
pub const TRANSFER_WITH_KEY_GAS: u64 = 21_000 + 5_000 + 16 * 1952;
/// Intrinsic gas of a plain transfer signed with a registered key.
pub const TRANSFER_GAS: u64 = 21_000 + 5_000;

pub fn key(n: u8) -> Keypair {
    Keypair::from_seed(&[n; 32])
}
pub fn alice() -> Keypair {
    key(1)
}
pub fn bob() -> Keypair {
    key(2)
}
pub fn carol() -> Keypair {
    key(3)
}
pub fn mallory() -> Keypair {
    key(66)
}
pub fn proposer() -> Address {
    Address::repeat_byte(0xc0)
}
pub fn coins(n: u64) -> U256 {
    ONE_COIN * U256::from(n)
}

pub fn executor() -> EvmExecutor {
    EvmExecutor::new(CHAIN)
}

pub fn env(number: u64) -> BlockEnv {
    BlockEnv {
        chain_id: CHAIN,
        number,
        timestamp_ms: GENESIS_MS + number * 1_500,
        proposer: proposer(),
        gas_limit: BLOCK_GAS_LIMIT,
        base_fee_per_gas: BASE_FEE,
    }
}

/// A simple world state that applies [`StateChanges`] the way storage does.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemState {
    pub accounts: BTreeMap<Address, AccountInfo>,
    pub storage: BTreeMap<(Address, U256), U256>,
    pub code: BTreeMap<B256, Bytes>,
    pub keys: BTreeMap<Address, PublicKey>,
}

impl MemState {
    pub fn funded(accounts: &[(Address, U256)]) -> Self {
        let mut s = Self::default();
        for (a, b) in accounts {
            s.fund(*a, *b);
        }
        s
    }

    pub fn fund(&mut self, address: Address, balance: U256) {
        self.accounts.entry(address).or_default().balance = balance;
    }

    pub fn set_code(&mut self, address: Address, code: &[u8]) {
        let hash = keccak256(code);
        self.code.insert(hash, Bytes::copy_from_slice(code));
        let acc = self.accounts.entry(address).or_default();
        acc.code_hash = hash;
        acc.nonce = acc.nonce.max(1);
    }

    pub fn balance(&self, a: &Address) -> U256 {
        self.accounts.get(a).map_or(U256::ZERO, |i| i.balance)
    }

    pub fn nonce(&self, a: &Address) -> u64 {
        self.accounts.get(a).map_or(0, |i| i.nonce)
    }

    pub fn slot(&self, a: &Address, slot: u64) -> U256 {
        self.storage.get(&(*a, U256::from(slot))).copied().unwrap_or_default()
    }

    pub fn total_supply(&self) -> U256 {
        self.accounts.values().fold(U256::ZERO, |s, a| s + a.balance)
    }

    pub fn apply(&mut self, changes: &StateChanges) {
        for (address, change) in &changes.accounts {
            match change {
                AccountChange::Deleted => {
                    self.accounts.remove(address);
                    self.storage.retain(|(a, _), _| a != address);
                }
                AccountChange::Updated { info, wipe_storage, storage, code, public_key } => {
                    if *wipe_storage {
                        self.storage.retain(|(a, _), _| a != address);
                    }
                    self.accounts.insert(*address, info.clone());
                    for (slot, value) in storage {
                        if value.is_zero() {
                            self.storage.remove(&(*address, *slot));
                        } else {
                            self.storage.insert((*address, *slot), *value);
                        }
                    }
                    if let Some(code) = code {
                        assert_eq!(keccak256(code), info.code_hash, "code hash mismatch");
                        self.code.insert(info.code_hash, code.clone());
                    }
                    if let Some(pk) = public_key {
                        assert_eq!(pk.address(), *address);
                        assert!(self.keys.insert(*address, pk.clone()).is_none(), "re-registered");
                    }
                }
            }
        }
    }

    /// Execute `txs` strictly as block `number` and apply the result.
    pub fn execute(&mut self, number: u64, txs: &[SignedTransaction]) -> ExecutionOutcome {
        let outcome = executor().execute(self, &env(number), txs, true).unwrap();
        self.apply(&outcome.changes);
        outcome
    }

    pub fn call(&self, from: Option<Address>, to: Address, input: Vec<u8>) -> CallResult {
        let request = CallRequest {
            from,
            to: TxKind::Call(to),
            value: U256::ZERO,
            input: input.into(),
            gas_limit: None,
            gas_price: None,
        };
        executor().call(self, &env(1_000), &request).unwrap()
    }
}

impl StateView for MemState {
    fn account(&self, address: &Address) -> Result<Option<AccountInfo>, StorageError> {
        Ok(self.accounts.get(address).cloned())
    }
    fn storage(&self, address: &Address, slot: &U256) -> Result<U256, StorageError> {
        Ok(self.storage.get(&(*address, *slot)).copied().unwrap_or_default())
    }
    fn code(&self, code_hash: &B256) -> Result<Option<Bytes>, StorageError> {
        if *code_hash == KECCAK256_EMPTY {
            return Ok(Some(Bytes::new()));
        }
        Ok(self.code.get(code_hash).cloned())
    }
    fn public_key(&self, address: &Address) -> Result<Option<PublicKey>, StorageError> {
        Ok(self.keys.get(address).cloned())
    }
    fn state_root(&self) -> B256 {
        B256::ZERO
    }
}

/// Transaction body with the default fees.
pub fn body(nonce: u64, to: TxKind, value: U256, input: Vec<u8>, gas_limit: u64) -> Transaction {
    Transaction {
        chain_id: CHAIN,
        nonce,
        max_priority_fee_per_gas: TIP,
        max_fee_per_gas: MAX_FEE,
        gas_limit,
        to,
        value,
        input: input.into(),
    }
}

/// Sign; the key is attached to the account's first transaction (nonce 0).
pub fn sign(key: &Keypair, tx: Transaction) -> SignedTransaction {
    let attach = tx.nonce == 0;
    tx.sign(key, attach).unwrap()
}

pub fn transfer(key: &Keypair, nonce: u64, to: Address, value: U256) -> SignedTransaction {
    sign(key, body(nonce, TxKind::Call(to), value, vec![], 100_000))
}

pub fn call_tx(key: &Keypair, nonce: u64, to: Address, input: Vec<u8>) -> SignedTransaction {
    sign(key, body(nonce, TxKind::Call(to), U256::ZERO, input, 1_000_000))
}

pub fn deploy_tx(key: &Keypair, nonce: u64, init_code: Vec<u8>) -> SignedTransaction {
    sign(key, body(nonce, TxKind::Create, U256::ZERO, init_code, 5_000_000))
}

/// Creation bytecode of a compiled fixture contract.
pub fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}.hex", env!("CARGO_MANIFEST_DIR"));
    hex::decode(std::fs::read_to_string(path).unwrap().trim()).unwrap()
}

pub fn selector(signature: &str) -> [u8; 4] {
    let h = keccak256(signature.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

pub fn topic(signature: &str) -> B256 {
    keccak256(signature.as_bytes())
}

pub fn word(v: U256) -> [u8; 32] {
    v.to_be_bytes()
}

pub fn address_word(a: Address) -> [u8; 32] {
    B256::left_padding_from(a.as_slice()).0
}

/// ABI-encode a call with static (32-byte) arguments.
pub fn abi_call(signature: &str, args: &[[u8; 32]]) -> Vec<u8> {
    let mut out = selector(signature).to_vec();
    for a in args {
        out.extend_from_slice(a);
    }
    out
}

/// ABI-encode a call with one `bytes` argument.
pub fn abi_call_bytes(signature: &str, data: &[u8]) -> Vec<u8> {
    let mut out = selector(signature).to_vec();
    out.extend_from_slice(&word(U256::from(32)));
    out.extend_from_slice(&word(U256::from(data.len())));
    out.extend_from_slice(data);
    out.resize(out.len() + (32 - data.len() % 32) % 32, 0);
    out
}

pub fn as_u256(out: &[u8]) -> U256 {
    U256::from_be_slice(&out[..32])
}

/// Assert `log` is `Transfer(from, to, amount)` emitted by `token`.
pub fn assert_transfer_log(log: &Log, token: Address, from: Address, to: Address, amount: U256) {
    assert_eq!(log.address, token);
    assert_eq!(
        log.topics(),
        &[
            topic("Transfer(address,address,uint256)"),
            B256::from(address_word(from)),
            B256::from(address_word(to)),
        ]
    );
    assert_eq!(log.data.data.as_ref(), &word(amount));
}

/// The `Updated` change of `address`, or panic.
pub fn updated(
    changes: &StateChanges,
    address: &Address,
) -> (AccountInfo, bool, BTreeMap<U256, U256>, Option<Bytes>, Option<PublicKey>) {
    match changes.accounts.get(address) {
        Some(AccountChange::Updated { info, wipe_storage, storage, code, public_key }) => {
            (info.clone(), *wipe_storage, storage.clone(), code.clone(), public_key.clone())
        }
        other => panic!("{address}: expected Updated, got {other:?}"),
    }
}
