//! [`EvmExecutor`]: transaction validation and block execution.

use crate::evm::{self, TxOutput};
use crate::gas;
use crate::state::{BlockState, DbError};
use artex_crypto::PublicKey;
use artex_interfaces::{
    AccountInfo, BlockEnv, CallRequest, CallResult, ExecutionError, ExecutionOutcome, Executor,
    RejectedTx, StateView, StorageError,
};
use artex_primitives::{
    Address, B256, Bytes, KECCAK256_EMPTY, MAX_TX_SIZE_BYTES, Receipt, SignedTransaction, U256,
};
use revm::context::TxEnv;
use revm::context::result::{EVMError, ExecutionResult};
use revm::context_interface::transaction::TransactionType;
use std::collections::BTreeMap;

/// The Artex [`Executor`]: post-quantum transaction checks in front of revm
/// with Ethereum's Cancun rules.
///
/// Stateless and cheap to clone; all state comes from the [`StateView`]
/// passed to each call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvmExecutor {
    chain_id: u64,
}

impl EvmExecutor {
    /// An executor for the network `chain_id`.
    ///
    /// [`Executor::execute`] and [`Executor::call`] take the chain id from
    /// their [`BlockEnv`]; [`Executor::validate_transaction`] has no block
    /// environment and uses this one.
    pub const fn new(chain_id: u64) -> Self {
        Self { chain_id }
    }

    /// The chain id this executor serves.
    pub const fn chain_id(&self) -> u64 {
        self.chain_id
    }
}

/// Why a transaction cannot be included.
enum Failure {
    /// The transaction is invalid.
    Invalid(String),
    /// The transaction is valid but no longer fits in the block.
    DoesNotFit(String),
    /// Execution itself failed (storage or internal error).
    Fatal(ExecutionError),
}

impl From<StorageError> for Failure {
    fn from(e: StorageError) -> Self {
        Self::Fatal(ExecutionError::Storage(e))
    }
}

impl From<EVMError<DbError>> for Failure {
    fn from(e: EVMError<DbError>) -> Self {
        match e {
            EVMError::Transaction(e) => Self::Invalid(format!("rejected by the EVM: {e}")),
            EVMError::Database(DbError(e)) => Self::Fatal(ExecutionError::Storage(e)),
            EVMError::Header(e) => Self::Fatal(ExecutionError::Internal(format!("header: {e}"))),
            EVMError::Custom(e) => Self::Fatal(ExecutionError::Internal(e)),
            EVMError::CustomAny(e) => Self::Fatal(ExecutionError::Internal(e.to_string())),
        }
    }
}

/// Checks that need no state. Returns the intrinsic gas.
fn check_stateless(tx: &SignedTransaction, chain_id: u64, base_fee: u64) -> Result<u64, String> {
    let t = &tx.tx;
    if t.chain_id != chain_id {
        return Err(format!("wrong chain id {} (this chain is {chain_id})", t.chain_id));
    }
    let size = tx.encoded_len();
    if size > MAX_TX_SIZE_BYTES {
        return Err(format!("transaction is {size} bytes, the limit is {MAX_TX_SIZE_BYTES}"));
    }
    if t.max_priority_fee_per_gas > t.max_fee_per_gas {
        return Err(format!(
            "max priority fee {} exceeds max fee {}",
            t.max_priority_fee_per_gas, t.max_fee_per_gas
        ));
    }
    if t.max_fee_per_gas < u128::from(base_fee) {
        return Err(format!("max fee {} is below the base fee {base_fee}", t.max_fee_per_gas));
    }
    if t.to.is_create() && t.input.len() > gas::MAX_INIT_CODE_SIZE {
        return Err(format!(
            "init code is {} bytes, the limit is {}",
            t.input.len(),
            gas::MAX_INIT_CODE_SIZE
        ));
    }
    if t.nonce == u64::MAX {
        return Err("nonce overflow".into());
    }
    let intrinsic = gas::intrinsic_gas(tx);
    if t.gas_limit < intrinsic {
        return Err(format!("gas limit {} is below the intrinsic gas {intrinsic}", t.gas_limit));
    }
    Ok(intrinsic)
}

/// Which nonces are acceptable.
#[derive(Clone, Copy)]
enum NonceRule {
    /// Exactly the account nonce (block execution).
    Exact,
    /// The account nonce or a later one (pool admission).
    NotPast,
}

/// Checks against the sender's account.
fn check_sender(
    tx: &SignedTransaction,
    account: Option<&AccountInfo>,
    rule: NonceRule,
) -> Result<(), String> {
    let empty = AccountInfo::default();
    let account = account.unwrap_or(&empty);
    // EIP-3607: only externally owned accounts send transactions.
    if account.code_hash != KECCAK256_EMPTY {
        return Err(format!("sender {} is a contract (EIP-3607)", tx.from));
    }
    let (nonce, expected) = (tx.tx.nonce, account.nonce);
    match rule {
        NonceRule::Exact if nonce != expected => {
            return Err(format!("nonce {nonce}, but the account nonce is {expected}"));
        }
        NonceRule::NotPast if nonce < expected => {
            return Err(format!("nonce {nonce} is below the account nonce {expected}"));
        }
        _ => {}
    }
    // The fee product is taken in `u128` exactly as revm does: a product
    // that overflows it makes the EVM reject the transaction whatever the
    // balance, so the pool must not admit it either.
    let max_cost = u128::from(tx.tx.gas_limit)
        .checked_mul(tx.tx.max_fee_per_gas)
        .and_then(|fees| U256::from(fees).checked_add(tx.tx.value))
        .ok_or_else(|| "maximum cost overflows".to_string())?;
    if account.balance < max_cost {
        return Err(format!(
            "insufficient funds: balance {}, maximum cost {max_cost}",
            account.balance
        ));
    }
    Ok(())
}

/// Pick the verifying key and check the signature. Returns the key if the
/// transaction registers it.
fn check_signature(
    tx: &SignedTransaction,
    registered: Option<PublicKey>,
) -> Result<Option<PublicKey>, String> {
    let (key, registers) = match (&tx.public_key, registered) {
        (Some(attached), Some(registered)) => {
            if *attached != registered {
                return Err("attached public key differs from the registered one".into());
            }
            (registered, false)
        }
        (Some(attached), None) => (attached.clone(), true),
        (None, Some(registered)) => (registered, false),
        (None, None) => {
            return Err(format!("{} has no registered public key and none is attached", tx.from));
        }
    };
    tx.verify_with(&key).map_err(|e| format!("invalid signature: {e}"))?;
    Ok(registers.then_some(key))
}

/// Block-level bookkeeping while executing a block.
struct BlockRun<'a> {
    state: BlockState<'a>,
    env: &'a BlockEnv,
    evm_block: revm::context::BlockEnv,
    /// Keys registered by included transactions.
    new_keys: BTreeMap<Address, PublicKey>,
    gas_used: u64,
}

impl BlockRun<'_> {
    /// Validate and execute one transaction, committing its effects.
    fn apply(&mut self, tx: &SignedTransaction) -> Result<Receipt, Failure> {
        let env = self.env;
        let intrinsic =
            check_stateless(tx, env.chain_id, env.base_fee_per_gas).map_err(Failure::Invalid)?;
        let gas_left = env.gas_limit.saturating_sub(self.gas_used);
        if tx.tx.gas_limit > gas_left {
            return Err(Failure::DoesNotFit(format!(
                "gas limit {} exceeds the {gas_left} gas left in the block",
                tx.tx.gas_limit
            )));
        }
        let account = self.state.account(&tx.from)?;
        check_sender(tx, account.as_ref(), NonceRule::Exact).map_err(Failure::Invalid)?;
        let registered = match self.new_keys.get(&tx.from) {
            Some(key) => Some(key.clone()),
            None => self.state.committed_public_key(&tx.from)?,
        };
        let new_key = check_signature(tx, registered).map_err(Failure::Invalid)?;

        let TxOutput { result, state } = evm::transact(
            &mut self.state,
            self.evm_block.clone(),
            evm::cfg(env.chain_id),
            evm::tx_env(tx),
            intrinsic,
        )?;
        self.state.commit(state);
        if let Some(key) = new_key {
            self.new_keys.insert(tx.from, key);
        }
        self.gas_used = self.gas_used.saturating_add(result.tx_gas_used());
        Ok(Receipt {
            success: result.is_success(),
            cumulative_gas_used: self.gas_used,
            logs: result.into_logs(),
        })
    }
}

impl Executor for EvmExecutor {
    fn execute(
        &self,
        state: &dyn StateView,
        env: &BlockEnv,
        txs: &[SignedTransaction],
        strict: bool,
    ) -> Result<ExecutionOutcome, ExecutionError> {
        if env.chain_id != self.chain_id {
            return Err(ExecutionError::Internal(format!(
                "block for chain {} given to the executor of chain {}",
                env.chain_id, self.chain_id
            )));
        }
        let mut run = BlockRun {
            state: BlockState::new(state),
            env,
            evm_block: evm::block_env(env),
            new_keys: BTreeMap::new(),
            gas_used: 0,
        };
        let mut outcome = ExecutionOutcome::default();
        for tx in txs {
            match run.apply(tx) {
                Ok(receipt) => {
                    outcome.included.push(tx.clone());
                    outcome.receipts.push(receipt);
                }
                Err(Failure::Fatal(e)) => return Err(e),
                Err(Failure::DoesNotFit(_)) if strict => {
                    return Err(ExecutionError::GasLimitExceeded);
                }
                Err(Failure::Invalid(reason)) if strict => {
                    return Err(ExecutionError::InvalidTransaction { hash: tx.hash(), reason });
                }
                Err(Failure::Invalid(reason) | Failure::DoesNotFit(reason)) => {
                    outcome.rejected.push(RejectedTx { hash: tx.hash(), reason });
                }
            }
        }
        outcome.gas_used = run.gas_used;
        outcome.changes = run.state.into_changes(&run.new_keys)?;
        Ok(outcome)
    }

    fn validate_transaction(
        &self,
        state: &dyn StateView,
        tx: &SignedTransaction,
        base_fee_per_gas: u64,
    ) -> Result<(), ExecutionError> {
        let invalid = |reason| ExecutionError::InvalidTransaction { hash: tx.hash(), reason };
        check_stateless(tx, self.chain_id, base_fee_per_gas).map_err(invalid)?;
        let account = state.account(&tx.from)?;
        check_sender(tx, account.as_ref(), NonceRule::NotPast).map_err(invalid)?;
        check_signature(tx, state.public_key(&tx.from)?).map_err(invalid)?;
        Ok(())
    }

    fn call(
        &self,
        state: &dyn StateView,
        env: &BlockEnv,
        request: &CallRequest,
    ) -> Result<CallResult, ExecutionError> {
        let from = request.from.unwrap_or(Address::ZERO);
        // Charge what the equivalent signed transaction would pay.
        let registers_key = state.public_key(&from)?.is_none();
        let intrinsic = gas::ethereum_intrinsic_gas(&request.to, &request.input)
            .saturating_add(gas::pq_intrinsic_gas(registers_key));
        let mut block = BlockState::new(state);
        let nonce = block.account(&from)?.map_or(0, |a| a.nonce);
        let tx = TxEnv {
            tx_type: TransactionType::Legacy as u8,
            caller: from,
            gas_limit: request.gas_limit.unwrap_or(env.gas_limit),
            gas_price: request.gas_price.unwrap_or(0),
            kind: request.to,
            value: request.value,
            data: request.input.clone(),
            nonce,
            chain_id: Some(env.chain_id),
            ..TxEnv::default()
        };
        // Like `eth_call` in geth: no nonce or EOA checks, and a gas price
        // below the base fee (zero by default) is accepted.
        let mut cfg = evm::cfg(env.chain_id);
        cfg.disable_nonce_check = true;
        cfg.disable_base_fee = true;
        cfg.disable_eip3607 = true;

        let output =
            evm::transact(&mut block, evm::block_env(env), cfg, tx, intrinsic).map_err(|e| {
                match Failure::from(e) {
                    Failure::Fatal(e) => e,
                    Failure::Invalid(reason) | Failure::DoesNotFit(reason) => {
                        // A call has no transaction hash.
                        ExecutionError::InvalidTransaction { hash: B256::ZERO, reason }
                    }
                }
            })?;
        let result = output.result;
        let success = result.is_success();
        let gas_used = result.tx_gas_used();
        let (output, logs) = match result {
            ExecutionResult::Success { output, logs, .. } => (output.into_data(), logs),
            ExecutionResult::Revert { output, logs, .. } => (output, logs),
            ExecutionResult::Halt { logs, .. } => (Bytes::new(), logs),
        };
        Ok(CallResult { success, output, gas_used, logs })
    }
}
