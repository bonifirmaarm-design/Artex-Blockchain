//! revm glue: environment conversion and a handler that charges the
//! post-quantum intrinsic gas.

use crate::precompile::precompiles;
use crate::state::{BlockState, DbError};
use artex_primitives::{B256, SignedTransaction, U256};
use core::marker::PhantomData;
use revm::context::result::{EVMError, ExecutionResult, HaltReason, InvalidTransaction};
use revm::context::{BlockEnv, CfgEnv, Context, ContextTr, Evm, JournalTr, Transaction, TxEnv};
use revm::context_interface::transaction::TransactionType;
use revm::handler::instructions::EthInstructions;
use revm::handler::{
    ContextTrDbError, EthFrame, EthPrecompiles, EvmTr, FrameResult, FrameTr, Handler,
};
use revm::interpreter::InitialAndFloorGas;
use revm::interpreter::interpreter::EthInterpreter;
use revm::interpreter::interpreter_action::FrameInit;
use revm::primitives::eip4844::BLOB_BASE_FEE_UPDATE_FRACTION_CANCUN;
use revm::primitives::hardfork::SpecId;
use revm::state::EvmState;

/// Ethereum rules the EVM follows.
pub(crate) const SPEC: SpecId = SpecId::CANCUN;

type ArtexContext<'s, 'a> = Context<BlockEnv, TxEnv, CfgEnv, &'s mut BlockState<'a>>;
type ArtexEvm<'s, 'a> = Evm<
    ArtexContext<'s, 'a>,
    (),
    EthInstructions<EthInterpreter, ArtexContext<'s, 'a>>,
    EthPrecompiles,
    EthFrame<EthInterpreter>,
>;

/// Outcome of one transaction inside the EVM.
pub(crate) struct TxOutput {
    pub(crate) result: ExecutionResult<HaltReason>,
    pub(crate) state: EvmState,
}

/// revm's block environment for an Artex block.
pub(crate) fn block_env(env: &artex_interfaces::BlockEnv) -> BlockEnv {
    let mut block = BlockEnv {
        number: U256::from(env.number),
        beneficiary: env.proposer,
        timestamp: U256::from(env.timestamp_ms.checked_div(1000).unwrap_or(0)),
        gas_limit: env.gas_limit,
        basefee: env.base_fee_per_gas,
        difficulty: U256::ZERO,
        // No beacon chain: PREVRANDAO is always zero (never a randomness source).
        prevrandao: Some(B256::ZERO),
        ..BlockEnv::default()
    };
    // Cancun requires a blob gas price even though Artex has no blob
    // transactions; BLOBBASEFEE reports the minimum.
    block.set_blob_excess_gas_and_price(0, BLOB_BASE_FEE_UPDATE_FRACTION_CANCUN);
    block
}

/// revm configuration for `chain_id`.
pub(crate) fn cfg(chain_id: u64) -> CfgEnv {
    let mut cfg = CfgEnv::new_with_spec(SPEC);
    cfg.chain_id = chain_id;
    cfg
}

/// A signed Artex transaction as an EIP-1559 transaction for revm.
pub(crate) fn tx_env(tx: &SignedTransaction) -> TxEnv {
    TxEnv {
        tx_type: TransactionType::Eip1559 as u8,
        caller: tx.from,
        gas_limit: tx.tx.gas_limit,
        gas_price: tx.tx.max_fee_per_gas,
        gas_priority_fee: Some(tx.tx.max_priority_fee_per_gas),
        kind: tx.tx.to,
        value: tx.tx.value,
        data: tx.tx.input.clone(),
        nonce: tx.tx.nonce,
        chain_id: Some(tx.tx.chain_id),
        ..TxEnv::default()
    }
}

/// Execute one transaction on top of `db` without committing to it.
///
/// `intrinsic_gas` replaces Ethereum's intrinsic gas: it must already
/// include the post-quantum costs (see [`crate::gas`]).
pub(crate) fn transact(
    db: &mut BlockState<'_>,
    block: BlockEnv,
    cfg: CfgEnv,
    tx: TxEnv,
    intrinsic_gas: u64,
) -> Result<TxOutput, EVMError<DbError>> {
    let mut ctx: ArtexContext<'_, '_> = Context::new(db, SPEC);
    ctx.cfg = cfg;
    ctx.block = block;
    ctx.tx = tx;
    let mut evm: ArtexEvm<'_, '_> = Evm::new(
        ctx,
        EthInstructions::new_mainnet_with_spec(SPEC),
        EthPrecompiles { precompiles: precompiles(), spec: SPEC },
    );
    let result = PqHandler::new(intrinsic_gas).run(&mut evm);
    let state = evm.ctx.journal_mut().finalize();
    Ok(TxOutput { result: result?, state })
}

/// Mainnet handler whose intrinsic gas includes post-quantum costs.
///
/// Charging them as intrinsic gas (rather than outside the EVM) keeps fee
/// payment, the refund cap and `gas_used` exactly as revm computes them.
struct PqHandler<EVM> {
    intrinsic_gas: u64,
    _evm: PhantomData<fn() -> EVM>,
}

impl<EVM> PqHandler<EVM> {
    fn new(intrinsic_gas: u64) -> Self {
        Self { intrinsic_gas, _evm: PhantomData }
    }
}

impl<EVM> Handler for PqHandler<EVM>
where
    EVM: EvmTr<
            Context: ContextTr<Journal: JournalTr<State = EvmState>>,
            Frame: FrameTr<FrameResult = FrameResult, FrameInit = FrameInit>,
        >,
{
    type Evm = EVM;
    type Error = EVMError<ContextTrDbError<EVM::Context>>;
    type HaltReason = HaltReason;

    fn validate_initial_tx_gas(&self, evm: &mut EVM) -> Result<InitialAndFloorGas, Self::Error> {
        let gas_limit = evm.ctx_ref().tx().gas_limit();
        if self.intrinsic_gas > gas_limit {
            return Err(InvalidTransaction::CallGasCostMoreThanGasLimit {
                gas_limit,
                initial_gas: self.intrinsic_gas,
            }
            .into());
        }
        // No EIP-7623 floor: it is a Prague rule.
        Ok(InitialAndFloorGas::new(self.intrinsic_gas, 0))
    }
}
