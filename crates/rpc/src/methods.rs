//! The JSON-RPC methods.
//!
//! Every handler has the shape `fn(&RpcContext, Params) -> RpcResult<T>`
//! and is registered in [`crate::server`]. Handlers that touch storage or
//! the executor run on tokio's blocking pool.

use crate::config::RpcConfig;
use crate::encoding::{
    BlockId, HexAddress, HexBytes, HexHash, Qty, Qty128, Qty256, data, hash, qty, qty_u256,
    qty_usize,
};
use crate::error::{
    RpcResult, execution, header_not_found, historical_state, internal, invalid_params,
    limit_exceeded, pool, reverted, server_error, storage,
};
use crate::filter::LogFilter;
use crate::pubsub::LogsCache;
use crate::types::{
    Inclusion, RpcBlock, RpcCertificate, RpcFeeHistory, RpcLog, RpcReceipt, RpcTransaction,
    effective_gas_price,
};
use alloy_primitives::{B256, Log, TxKind, U256, keccak256};
use artex_interfaces::{
    BlockEnv, CallRequest, CallResult, ExecutionError, Executor, StateView, Storage, TxPool,
};
use artex_primitives::{
    Block, Header, MAX_TX_SIZE_BYTES, Receipt, SignedTransaction, next_base_fee,
};
use jsonrpsee::types::Params;
use serde::Deserialize;
use serde_json::Value;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, watch};

/// Reported by `web3_clientVersion`.
pub(crate) const CLIENT_VERSION: &str = concat!("artex/v", env!("CARGO_PKG_VERSION"), "/rust");
/// Largest `eth_feeHistory` block count (as geth).
pub(crate) const MAX_FEE_HISTORY_BLOCKS: u64 = 1024;
/// Largest `eth_feeHistory` block count when reward percentiles are asked
/// for: each block then needs its receipts.
pub(crate) const MAX_FEE_HISTORY_REWARD_BLOCKS: u64 = 128;
/// Largest number of reward percentiles.
const MAX_REWARD_PERCENTILES: usize = 100;
/// How often `state_at` re-reads a moving head before giving up.
const STATE_ATTEMPTS: usize = 3;
/// Longest an `eth_getLogs` scan or an `eth_estimateGas` search may run;
/// checked between blocks and between EVM runs (a single EVM run cannot be
/// interrupted, it is bounded by the gas cap).
pub(crate) const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

/// Everything a handler needs.
pub(crate) struct RpcContext {
    pub storage: Arc<dyn Storage>,
    pub pool: Arc<dyn TxPool>,
    pub executor: Arc<dyn Executor>,
    pub config: RpcConfig,
    /// Height of the head block, refreshed by the head watcher.
    pub head: watch::Receiver<u64>,
    /// Permits of [`Lane::Heavy`].
    pub heavy: Arc<Semaphore>,
    /// Permits of [`Lane::Light`].
    pub light: Arc<Semaphore>,
    /// Logs of recent blocks, shared by `logs` subscriptions.
    pub logs_cache: LogsCache,
}

/// Which concurrency limit a blocking handler runs under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lane {
    /// A few storage reads.
    Light,
    /// EVM runs and reads of many blocks or receipts: one call can keep a
    /// thread busy for seconds, so only about one per CPU runs at a time.
    Heavy,
}

/// A log of a block with its position, before filtering.
#[derive(Debug, Clone)]
pub(crate) struct BlockLog {
    pub log: Log,
    pub at: Inclusion,
    pub tx_hash: B256,
    pub log_index: u64,
}

impl BlockLog {
    pub(crate) fn to_rpc(&self) -> RpcLog {
        RpcLog::new(&self.log, &self.at, &self.tx_hash, self.log_index)
    }
}

/// Approximate size of `log` in a JSON response (the strings plus field
/// names and punctuation).
fn json_size(log: &RpcLog) -> usize {
    const FIXED: usize = 200;
    let topics: usize = log.topics.iter().map(|t| t.len().saturating_add(3)).sum();
    [
        &log.address,
        &log.data,
        &log.block_number,
        &log.block_hash,
        &log.block_timestamp,
        &log.transaction_hash,
        &log.transaction_index,
        &log.log_index,
    ]
    .iter()
    .map(|s| s.len())
    .fold(FIXED.saturating_add(topics), usize::saturating_add)
}

fn index_u32(i: usize) -> u32 {
    u32::try_from(i).unwrap_or(u32::MAX)
}

fn tx_hashes(block: &Block) -> Vec<B256> {
    block.transactions.iter().map(SignedTransaction::hash).collect()
}

impl RpcContext {
    /// The semaphore of `lane`.
    pub(crate) fn lane(&self, lane: Lane) -> &Arc<Semaphore> {
        match lane {
            Lane::Light => &self.light,
            Lane::Heavy => &self.heavy,
        }
    }

    pub(crate) fn head(&self) -> RpcResult<Header> {
        self.storage.head().map_err(storage)
    }

    /// The header `id` selects, if it exists.
    pub(crate) fn header(&self, id: BlockId) -> RpcResult<Option<Header>> {
        match id {
            BlockId::Hash(h) => {
                Ok(self.storage.block_by_hash(&h).map_err(storage)?.map(|b| b.header))
            }
            BlockId::Earliest => self.storage.header_by_number(0).map_err(storage),
            BlockId::Number(n) => self.storage.header_by_number(n).map_err(storage),
            BlockId::Latest | BlockId::Pending | BlockId::Safe | BlockId::Finalized => {
                self.head().map(Some)
            }
        }
    }

    /// The block `id` selects, if it exists.
    pub(crate) fn block(&self, id: BlockId) -> RpcResult<Option<Block>> {
        let number = match id {
            BlockId::Hash(h) => return self.storage.block_by_hash(&h).map_err(storage),
            BlockId::Earliest => 0,
            BlockId::Number(n) => n,
            BlockId::Latest | BlockId::Pending | BlockId::Safe | BlockId::Finalized => {
                self.head()?.number
            }
        };
        self.storage.block_by_number(number).map_err(storage)
    }

    /// The state after block `id`, and that block's header.
    ///
    /// Only the latest state is stored. A request is still served for an
    /// older block whose state root equals the current one (e.g. after
    /// empty blocks), because then the state is identical.
    pub(crate) fn state_at(&self, id: BlockId) -> RpcResult<(Arc<dyn StateView>, Header)> {
        for _ in 0..STATE_ATTEMPTS {
            let header = self.header(id)?.ok_or_else(header_not_found)?;
            let state = self.storage.latest_state().map_err(storage)?;
            if state.state_root() == header.state_root {
                return Ok((state, header));
            }
            // The state is newer than `header`. For an explicit block that
            // means its state is gone; for a tag the head just moved.
            if !id.follows_head() {
                return Err(historical_state(header.number));
            }
        }
        Err(internal("the head kept moving while reading state; retry"))
    }

    /// Execution context of a call on top of `header`'s state: the block
    /// itself (as geth does), or the next block for `pending`.
    fn block_env(&self, header: &Header, id: BlockId) -> BlockEnv {
        let pending = id == BlockId::Pending;
        BlockEnv {
            chain_id: self.config.chain_id,
            number: if pending { header.number.saturating_add(1) } else { header.number },
            timestamp_ms: header.timestamp_ms,
            proposer: header.proposer,
            gas_limit: header.gas_limit,
            base_fee_per_gas: if pending { next_base_fee(header) } else { header.base_fee_per_gas },
        }
    }

    /// The receipts of `block`, in transaction order (one storage read).
    fn receipts(&self, block: &Block) -> RpcResult<Vec<Receipt>> {
        let number = block.header.number;
        let receipts = self
            .storage
            .block_receipts(number)
            .map_err(storage)?
            .ok_or_else(|| internal(format!("missing receipts of block {number}")))?;
        if receipts.len() != block.transactions.len() {
            return Err(internal(format!("receipt count mismatch in block {number}")));
        }
        Ok(receipts)
    }

    /// Receipt objects of `block` for the transactions `want` selects.
    fn receipt_objects(
        &self,
        block: &Block,
        count: usize,
        want: impl Fn(usize) -> bool,
    ) -> RpcResult<Vec<RpcReceipt>> {
        let hashes: Vec<B256> = block.transactions.iter().take(count).map(|t| t.hash()).collect();
        let receipts = self.receipts(block)?;
        let block_hash = block.hash();
        let mut prev_gas = 0u64;
        let mut log_index = 0u64;
        let mut out = Vec::new();
        for (i, ((tx, tx_hash), receipt)) in
            block.transactions.iter().zip(&hashes).zip(&receipts).enumerate()
        {
            if want(i) {
                let at = Inclusion::new(&block.header, block_hash, index_u32(i));
                out.push(RpcReceipt::new(tx, tx_hash, &at, receipt, prev_gas, log_index));
            }
            prev_gas = receipt.cumulative_gas_used;
            log_index = log_index.saturating_add(receipt.logs.len() as u64);
        }
        Ok(out)
    }

    /// Call `each` for every log of `block`, in order, with its position.
    fn for_each_log(
        &self,
        block: &Block,
        mut each: impl FnMut(&Log, &Inclusion, &B256, u64) -> RpcResult<()>,
    ) -> RpcResult<()> {
        let hashes = tx_hashes(block);
        let receipts = self.receipts(block)?;
        let block_hash = block.hash();
        let mut log_index = 0u64;
        for (i, (tx_hash, receipt)) in hashes.iter().zip(&receipts).enumerate() {
            let at = Inclusion::new(&block.header, block_hash, index_u32(i));
            for log in &receipt.logs {
                each(log, &at, tx_hash, log_index)?;
                log_index = log_index.saturating_add(1);
            }
        }
        Ok(())
    }

    /// Every log of block `number` (empty if the block does not exist).
    pub(crate) fn all_block_logs(&self, number: u64) -> RpcResult<Vec<BlockLog>> {
        let mut out = Vec::new();
        if let Some(block) = self.storage.block_by_number(number).map_err(storage)? {
            self.for_each_log(&block, |log, at, tx_hash, log_index| {
                out.push(BlockLog { log: log.clone(), at: *at, tx_hash: *tx_hash, log_index });
                Ok(())
            })?;
        }
        Ok(out)
    }

    /// Append the logs of `block` matching `filter` to `out`, failing as
    /// soon as `out` holds more than `max_logs` logs or `max_response_size`
    /// bytes of JSON (`bytes` carries the running size).
    fn block_logs(
        &self,
        block: &Block,
        filter: &LogFilter,
        out: &mut Vec<RpcLog>,
        bytes: &mut usize,
    ) -> RpcResult<()> {
        let max_bytes = usize::try_from(self.config.max_response_size).unwrap_or(usize::MAX);
        self.for_each_log(block, |log, at, tx_hash, log_index| {
            if !filter.matches(log) {
                return Ok(());
            }
            let rpc = RpcLog::new(log, at, tx_hash, log_index);
            *bytes = bytes.saturating_add(json_size(&rpc));
            out.push(rpc);
            if out.len() > self.config.max_logs {
                return Err(limit_exceeded(format!(
                    "query returned more than {} results; narrow the block range",
                    self.config.max_logs
                )));
            }
            if *bytes > max_bytes {
                return Err(limit_exceeded(format!(
                    "query returned more than {max_bytes} bytes; narrow the block range"
                )));
            }
            Ok(())
        })
    }

    /// `eth_getLogs`.
    pub(crate) fn logs(&self, filter: &LogFilter) -> RpcResult<Vec<RpcLog>> {
        let mut out = Vec::new();
        let mut bytes = 0usize;
        if let Some(h) = filter.block_hash {
            let block = self
                .storage
                .block_by_hash(&h)
                .map_err(storage)?
                .ok_or_else(|| server_error("unknown block"))?;
            self.block_logs(&block, filter, &mut out, &mut bytes)?;
            return Ok(out);
        }

        let head = self.head()?.number;
        let bound = |id: Option<BlockId>| match id.unwrap_or(BlockId::Latest) {
            BlockId::Earliest => 0,
            BlockId::Number(n) => n,
            // Hashes are rejected when the filter is parsed.
            BlockId::Latest
            | BlockId::Pending
            | BlockId::Safe
            | BlockId::Finalized
            | BlockId::Hash(_) => head,
        };
        let from = bound(filter.from_block);
        let to = bound(filter.to_block);
        if from > to {
            return Err(invalid_params(format!(
                "invalid block range: fromBlock {from} > toBlock {to}"
            )));
        }
        if from > head {
            return Ok(out);
        }
        let to = to.min(head);
        let span = to.saturating_sub(from).saturating_add(1);
        if span > self.config.max_logs_block_range {
            return Err(limit_exceeded(format!(
                "query exceeds max block range {}",
                self.config.max_logs_block_range
            )));
        }
        let started = Instant::now();
        for number in from..=to {
            let Some(header) = self.storage.header_by_number(number).map_err(storage)? else {
                break;
            };
            // Also skips every block without logs, whatever the filter.
            if !filter.bloom_may_match(&header.logs_bloom) {
                continue;
            }
            // Blocks with many transactions are expensive to scan (receipts
            // are read one by one), so the whole scan has a time budget.
            if started.elapsed() > QUERY_TIMEOUT {
                return Err(limit_exceeded(format!(
                    "query timeout exceeded ({}s); narrow the block range",
                    QUERY_TIMEOUT.as_secs()
                )));
            }
            let block = self
                .storage
                .block_by_number(number)
                .map_err(storage)?
                .ok_or_else(|| internal(format!("missing block {number}")))?;
            self.block_logs(&block, filter, &mut out, &mut bytes)?;
        }
        Ok(out)
    }

    /// Rewards (effective tips) at the given gas-weighted percentiles of a
    /// block, computed as geth does.
    fn block_rewards(&self, header: &Header, percentiles: &[f64]) -> RpcResult<Vec<String>> {
        let zeros = || vec![qty(0u64); percentiles.len()];
        let Some(block) = self.storage.block_by_number(header.number).map_err(storage)? else {
            return Err(internal(format!("missing block {}", header.number)));
        };
        if block.transactions.is_empty() {
            return Ok(zeros());
        }
        let receipts = self.receipts(&block)?;
        let base = header.base_fee_per_gas;
        let mut prev = 0u64;
        let mut tips: Vec<(u128, u64)> = block
            .transactions
            .iter()
            .zip(&receipts)
            .map(|(tx, r)| {
                let tip = effective_gas_price(&tx.tx, base).saturating_sub(u128::from(base));
                let gas = r.cumulative_gas_used.saturating_sub(prev);
                prev = r.cumulative_gas_used;
                (tip, gas)
            })
            .collect();
        tips.sort_unstable_by_key(|t| t.0);
        let Some(first) = tips.first() else {
            return Ok(zeros());
        };
        let mut sum = first.1;
        let mut i = 0usize;
        let last = tips.len().saturating_sub(1);
        let mut out = Vec::with_capacity(percentiles.len());
        for p in percentiles {
            // Float math only shapes this advisory statistic, never state.
            let threshold = (header.gas_used as f64 * p / 100.0) as u64;
            while sum < threshold && i < last {
                i = i.saturating_add(1);
                sum = sum.saturating_add(tips.get(i).map_or(0, |t| t.1));
            }
            out.push(qty(tips.get(i).map_or(0, |t| t.0)));
        }
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// web3_*, net_*, constants
// ---------------------------------------------------------------------------

pub(crate) fn web3_client_version(_: &RpcContext, _: Params<'_>) -> RpcResult<&'static str> {
    Ok(CLIENT_VERSION)
}

pub(crate) fn web3_sha3(_: &RpcContext, p: Params<'_>) -> RpcResult<String> {
    let HexBytes(input) = p.sequence().next()?;
    Ok(hash(&keccak256(&input)))
}

pub(crate) fn net_version(ctx: &RpcContext, _: Params<'_>) -> RpcResult<String> {
    Ok(ctx.config.chain_id.to_string())
}

pub(crate) fn net_listening(_: &RpcContext, _: Params<'_>) -> RpcResult<bool> {
    Ok(true)
}

pub(crate) fn chain_id(ctx: &RpcContext, _: Params<'_>) -> RpcResult<String> {
    Ok(qty(ctx.config.chain_id))
}

pub(crate) fn syncing(_: &RpcContext, _: Params<'_>) -> RpcResult<bool> {
    Ok(false)
}

pub(crate) fn accounts(_: &RpcContext, _: Params<'_>) -> RpcResult<Vec<String>> {
    Ok(Vec::new())
}

pub(crate) fn block_number(ctx: &RpcContext, _: Params<'_>) -> RpcResult<String> {
    Ok(qty(ctx.head()?.number))
}

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/// `(address, block = latest)` parameters of the state getters.
fn address_and_block(p: &Params<'_>) -> RpcResult<(alloy_primitives::Address, BlockId)> {
    let mut seq = p.sequence();
    let HexAddress(a) = seq.next()?;
    let block = seq.optional_next::<BlockId>()?.unwrap_or(BlockId::Latest);
    Ok((a, block))
}

pub(crate) fn get_balance(ctx: &RpcContext, p: Params<'_>) -> RpcResult<String> {
    let (a, block) = address_and_block(&p)?;
    let (state, _) = ctx.state_at(block)?;
    let balance = state.account(&a).map_err(storage)?.map_or(U256::ZERO, |acc| acc.balance);
    Ok(qty_u256(balance))
}

/// The nonce in state. With `pending` this does not count pool
/// transactions: the pool interface cannot report them per sender.
pub(crate) fn get_transaction_count(ctx: &RpcContext, p: Params<'_>) -> RpcResult<String> {
    let (a, block) = address_and_block(&p)?;
    let (state, _) = ctx.state_at(block)?;
    let nonce = state.account(&a).map_err(storage)?.map_or(0, |acc| acc.nonce);
    if block == BlockId::Pending {
        // Count executable pooled transactions so wallets don't reuse nonces.
        return Ok(qty(ctx.pool.pending_nonce(&a).map_or(nonce, |n| n.max(nonce))));
    }
    Ok(qty(nonce))
}

pub(crate) fn get_code(ctx: &RpcContext, p: Params<'_>) -> RpcResult<String> {
    let (a, block) = address_and_block(&p)?;
    let (state, _) = ctx.state_at(block)?;
    let Some(acc) = state.account(&a).map_err(storage)? else {
        return Ok(data(&[]));
    };
    if acc.code_hash == alloy_primitives::KECCAK256_EMPTY {
        return Ok(data(&[]));
    }
    Ok(data(&state.code(&acc.code_hash).map_err(storage)?.unwrap_or_default()))
}

pub(crate) fn get_storage_at(ctx: &RpcContext, p: Params<'_>) -> RpcResult<String> {
    let mut seq = p.sequence();
    let HexAddress(a) = seq.next()?;
    let Qty256(slot) = seq.next()?;
    let block = seq.optional_next::<BlockId>()?.unwrap_or(BlockId::Latest);
    let (state, _) = ctx.state_at(block)?;
    let value = state.storage(&a, &slot).map_err(storage)?;
    Ok(data(&value.to_be_bytes::<32>()))
}

// ---------------------------------------------------------------------------
// Fees
// ---------------------------------------------------------------------------

pub(crate) fn gas_price(ctx: &RpcContext, _: Params<'_>) -> RpcResult<String> {
    let next = u128::from(next_base_fee(&ctx.head()?));
    Ok(qty(next.saturating_add(ctx.config.suggested_priority_fee)))
}

pub(crate) fn max_priority_fee_per_gas(ctx: &RpcContext, _: Params<'_>) -> RpcResult<String> {
    Ok(qty(ctx.config.suggested_priority_fee))
}

pub(crate) fn fee_history(ctx: &RpcContext, p: Params<'_>) -> RpcResult<RpcFeeHistory> {
    let mut seq = p.sequence();
    let Qty(count) = seq.next()?;
    let newest: BlockId = seq.next()?;
    let percentiles: Option<Vec<f64>> = seq.optional_next()?;
    if let Some(ps) = &percentiles {
        if ps.len() > MAX_REWARD_PERCENTILES {
            return Err(invalid_params(format!("at most {MAX_REWARD_PERCENTILES} percentiles")));
        }
        let in_range = ps.iter().all(|p| (0.0..=100.0).contains(p));
        let sorted = ps.windows(2).all(|w| matches!(w, [a, b] if a <= b));
        if !in_range || !sorted {
            return Err(invalid_params("reward percentiles must be increasing values in [0, 100]"));
        }
    }
    let max =
        if percentiles.is_some() { MAX_FEE_HISTORY_REWARD_BLOCKS } else { MAX_FEE_HISTORY_BLOCKS };
    let count = count.min(max);
    let newest = ctx.header(newest)?.ok_or_else(header_not_found)?;
    if count == 0 {
        return Ok(RpcFeeHistory {
            oldest_block: qty(0u64),
            base_fee_per_gas: Vec::new(),
            gas_used_ratio: Vec::new(),
            reward: None,
        });
    }
    let oldest = newest.number.saturating_sub(count.saturating_sub(1));
    let mut base_fee_per_gas = Vec::new();
    let mut gas_used_ratio = Vec::new();
    let mut reward = percentiles.as_ref().map(|_| Vec::new());
    for number in oldest..=newest.number {
        let header = if number == newest.number {
            newest.clone()
        } else {
            ctx.storage
                .header_by_number(number)
                .map_err(storage)?
                .ok_or_else(|| internal(format!("missing header {number}")))?
        };
        base_fee_per_gas.push(qty(header.base_fee_per_gas));
        gas_used_ratio.push(if header.gas_limit == 0 {
            0.0
        } else {
            header.gas_used as f64 / header.gas_limit as f64
        });
        if let (Some(rewards), Some(ps)) = (reward.as_mut(), percentiles.as_deref()) {
            rewards.push(ctx.block_rewards(&header, ps)?);
        }
    }
    base_fee_per_gas.push(qty(next_base_fee(&newest)));
    Ok(RpcFeeHistory { oldest_block: qty(oldest), base_fee_per_gas, gas_used_ratio, reward })
}

// ---------------------------------------------------------------------------
// Blocks
// ---------------------------------------------------------------------------

pub(crate) fn get_block_by_number(ctx: &RpcContext, p: Params<'_>) -> RpcResult<Option<RpcBlock>> {
    let mut seq = p.sequence();
    let id: BlockId = seq.next()?;
    let full = seq.optional_next::<bool>()?.unwrap_or(false);
    Ok(ctx.block(id)?.map(|b| RpcBlock::new(&b, full)))
}

pub(crate) fn get_block_by_hash(ctx: &RpcContext, p: Params<'_>) -> RpcResult<Option<RpcBlock>> {
    let mut seq = p.sequence();
    let HexHash(h) = seq.next()?;
    let full = seq.optional_next::<bool>()?.unwrap_or(false);
    Ok(ctx.block(BlockId::Hash(h))?.map(|b| RpcBlock::new(&b, full)))
}

pub(crate) fn get_block_transaction_count_by_number(
    ctx: &RpcContext,
    p: Params<'_>,
) -> RpcResult<Option<String>> {
    let id: BlockId = p.sequence().next()?;
    Ok(ctx.block(id)?.map(|b| qty_usize(b.transactions.len())))
}

pub(crate) fn get_block_transaction_count_by_hash(
    ctx: &RpcContext,
    p: Params<'_>,
) -> RpcResult<Option<String>> {
    let HexHash(h) = p.sequence().next()?;
    Ok(ctx.block(BlockId::Hash(h))?.map(|b| qty_usize(b.transactions.len())))
}

pub(crate) fn get_block_receipts(
    ctx: &RpcContext,
    p: Params<'_>,
) -> RpcResult<Option<Vec<RpcReceipt>>> {
    let id: BlockId = p.sequence().next()?;
    let Some(block) = ctx.block(id)? else {
        return Ok(None);
    };
    ctx.receipt_objects(&block, usize::MAX, |_| true).map(Some)
}

// ---------------------------------------------------------------------------
// Transactions and receipts
// ---------------------------------------------------------------------------

pub(crate) fn get_transaction_by_hash(
    ctx: &RpcContext,
    p: Params<'_>,
) -> RpcResult<Option<RpcTransaction>> {
    let HexHash(h) = p.sequence().next()?;
    if let Some((tx, loc)) = ctx.storage.transaction(&h).map_err(storage)? {
        let header = ctx
            .storage
            .header_by_number(loc.block_number)
            .map_err(storage)?
            .ok_or_else(|| internal(format!("missing header {}", loc.block_number)))?;
        let at = Inclusion::new(&header, loc.block_hash, loc.index);
        return Ok(Some(RpcTransaction::new(&tx, &h, Some(at))));
    }
    Ok(ctx.pool.get(&h).map(|tx| RpcTransaction::new(&tx, &h, None)))
}

/// `eth_getRawTransactionByHash`: the signed `0x50` envelope of a committed or
/// pending transaction, or `null`.
pub(crate) fn get_raw_transaction_by_hash(
    ctx: &RpcContext,
    p: Params<'_>,
) -> RpcResult<Option<String>> {
    let HexHash(h) = p.sequence().next()?;
    if let Some((tx, _)) = ctx.storage.transaction(&h).map_err(storage)? {
        return Ok(Some(data(&tx.encode_bytes())));
    }
    Ok(ctx.pool.get(&h).map(|tx| data(&tx.encode_bytes())))
}

fn transaction_in_block(
    ctx: &RpcContext,
    id: BlockId,
    index: u64,
) -> RpcResult<Option<RpcTransaction>> {
    let Some(block) = ctx.block(id)? else {
        return Ok(None);
    };
    let Some(tx) = usize::try_from(index).ok().and_then(|i| block.transactions.get(i)) else {
        return Ok(None);
    };
    let at = Inclusion::new(&block.header, block.hash(), u32::try_from(index).unwrap_or(u32::MAX));
    Ok(Some(RpcTransaction::new(tx, &tx.hash(), Some(at))))
}

pub(crate) fn get_transaction_by_block_number_and_index(
    ctx: &RpcContext,
    p: Params<'_>,
) -> RpcResult<Option<RpcTransaction>> {
    let mut seq = p.sequence();
    let id: BlockId = seq.next()?;
    let Qty(index) = seq.next()?;
    transaction_in_block(ctx, id, index)
}

pub(crate) fn get_transaction_by_block_hash_and_index(
    ctx: &RpcContext,
    p: Params<'_>,
) -> RpcResult<Option<RpcTransaction>> {
    let mut seq = p.sequence();
    let HexHash(h) = seq.next()?;
    let Qty(index) = seq.next()?;
    transaction_in_block(ctx, BlockId::Hash(h), index)
}

pub(crate) fn get_transaction_receipt(
    ctx: &RpcContext,
    p: Params<'_>,
) -> RpcResult<Option<RpcReceipt>> {
    let HexHash(h) = p.sequence().next()?;
    let Some((_, loc)) = ctx.storage.transaction(&h).map_err(storage)? else {
        return Ok(None);
    };
    let block = ctx
        .storage
        .block_by_number(loc.block_number)
        .map_err(storage)?
        .ok_or_else(|| internal(format!("missing block {}", loc.block_number)))?;
    let index = usize::try_from(loc.index).unwrap_or(usize::MAX);
    // Receipts before this one give its gas used and first log index.
    let mut found = ctx.receipt_objects(&block, index.saturating_add(1), |i| i == index)?;
    Ok(found.pop())
}

pub(crate) fn send_raw_transaction(ctx: &RpcContext, p: Params<'_>) -> RpcResult<String> {
    let HexBytes(raw) = p.sequence().next()?;
    if raw.len() > MAX_TX_SIZE_BYTES {
        return Err(pool(artex_interfaces::PoolError::TooLarge(raw.len())));
    }
    let tx = SignedTransaction::decode_bytes(&raw)
        .map_err(|e| invalid_params(format!("invalid raw transaction: {e}")))?;
    if tx.tx.chain_id != ctx.config.chain_id {
        return Err(server_error(format!(
            "invalid chain id: expected {}, got {}",
            ctx.config.chain_id, tx.tx.chain_id
        )));
    }
    let tx_hash = ctx.pool.insert(tx).map_err(pool)?;
    Ok(hash(&tx_hash))
}

// ---------------------------------------------------------------------------
// eth_call, eth_estimateGas
// ---------------------------------------------------------------------------

/// The call object of `eth_call` / `eth_estimateGas`.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct CallArgs {
    from: Option<HexAddress>,
    to: Option<HexAddress>,
    gas: Option<Qty>,
    gas_price: Option<Qty128>,
    max_fee_per_gas: Option<Qty128>,
    max_priority_fee_per_gas: Option<Qty128>,
    value: Option<Qty256>,
    data: Option<HexBytes>,
    input: Option<HexBytes>,
}

impl CallArgs {
    fn into_request(self, env: &BlockEnv) -> RpcResult<CallRequest> {
        let input = match (self.input, self.data) {
            (Some(i), Some(d)) if i != d => {
                return Err(invalid_params("both \"data\" and \"input\" are set and differ"));
            }
            (i, d) => i.or(d).map(|b| b.0).unwrap_or_default(),
        };
        let base = u128::from(env.base_fee_per_gas);
        let max_fee = self.max_fee_per_gas.map(|q| q.0);
        let tip = self.max_priority_fee_per_gas.map(|q| q.0);
        let gas_price = match (self.gas_price, max_fee, tip) {
            (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
                return Err(invalid_params(
                    "both gasPrice and (maxFeePerGas or maxPriorityFeePerGas) specified",
                ));
            }
            (Some(Qty128(price)), None, None) => (price > 0).then_some(price),
            (None, None, None) | (None, Some(0), None | Some(0)) => None,
            (None, None, Some(tip)) => Some(base.saturating_add(tip)),
            (None, Some(max), tip) => {
                let tip = tip.unwrap_or(0);
                if tip > max {
                    return Err(invalid_params("maxPriorityFeePerGas is higher than maxFeePerGas"));
                }
                if max < base {
                    return Err(server_error(format!(
                        "max fee per gas less than block base fee: maxFeePerGas {max}, \
                         baseFee {base}"
                    )));
                }
                Some(max.min(base.saturating_add(tip)))
            }
        };
        Ok(CallRequest {
            from: self.from.map(|a| a.0),
            to: self.to.map_or(TxKind::Create, |a| TxKind::Call(a.0)),
            value: self.value.map_or(U256::ZERO, |v| v.0),
            input,
            gas_limit: self.gas.map(|g| g.0),
            gas_price,
        })
    }
}

/// `(call, block = latest)`; state overrides are refused rather than
/// silently ignored.
fn call_params(p: &Params<'_>) -> RpcResult<(CallArgs, BlockId)> {
    let mut seq = p.sequence();
    let args: CallArgs = seq.next()?;
    let block = seq.optional_next::<BlockId>()?.unwrap_or(BlockId::Latest);
    if seq.optional_next::<Value>()?.is_some() {
        return Err(invalid_params("state overrides are not supported"));
    }
    Ok((args, block))
}

/// A failed call: code 3 with the revert data, or, without revert data,
/// geth's plain "execution reverted".
fn failed_call(output: &[u8]) -> jsonrpsee::types::ErrorObjectOwned {
    if output.is_empty() { server_error("execution reverted") } else { reverted(output) }
}

pub(crate) fn call(ctx: &RpcContext, p: Params<'_>) -> RpcResult<String> {
    let (args, block) = call_params(&p)?;
    let (state, header) = ctx.state_at(block)?;
    let env = ctx.block_env(&header, block);
    let mut request = args.into_request(&env)?;
    request.gas_limit = Some(request.gas_limit.unwrap_or(env.gas_limit).min(ctx.config.gas_cap));
    let result = ctx.executor.call(state.as_ref(), &env, &request).map_err(execution)?;
    if !result.success {
        return Err(failed_call(&result.output));
    }
    Ok(data(&result.output))
}

pub(crate) fn estimate_gas(ctx: &RpcContext, p: Params<'_>) -> RpcResult<String> {
    let (args, block) = call_params(&p)?;
    let (state, header) = ctx.state_at(block)?;
    let env = ctx.block_env(&header, block);
    let request = args.into_request(&env)?;
    let mut cap =
        request.gas_limit.unwrap_or(env.gas_limit).min(env.gas_limit).min(ctx.config.gas_cap);
    // A sender paying for gas can only afford so much of it.
    if let (Some(price), Some(from)) = (request.gas_price, request.from)
        && price > 0
    {
        let balance = state.account(&from).map_err(storage)?.map_or(U256::ZERO, |a| a.balance);
        let available = balance
            .checked_sub(request.value)
            .ok_or_else(|| server_error("insufficient funds for transfer"))?;
        let allowance = available.checked_div(U256::from(price)).unwrap_or(U256::ZERO);
        if let Ok(allowance) = u64::try_from(allowance) {
            cap = cap.min(allowance);
        }
    }
    let gas = estimate(ctx.executor.as_ref(), state.as_ref(), &env, request, cap, QUERY_TIMEOUT)?;
    Ok(qty(gas))
}

/// Gas added to the first measurement for the optimistic first guess: the
/// call stipend, then the 63/64 rule of EIP-150 (as geth does).
const CALL_STIPEND: u64 = 2_300;

/// Smallest gas limit in `(gas_used - 1, cap]` with which the call
/// succeeds, by binary search; `gas_used` of a call at the cap is a lower
/// bound (refunds and the 63/64 rule can make the needed limit higher).
///
/// The search runs the EVM up to ~27 times at up to `cap` gas, so it gives
/// up once `timeout` has passed.
pub(crate) fn estimate(
    executor: &dyn Executor,
    state: &dyn StateView,
    env: &BlockEnv,
    mut request: CallRequest,
    cap: u64,
    timeout: Duration,
) -> RpcResult<u64> {
    let started = Instant::now();
    let mut runs = 0u32;
    let mut run = |gas: u64| -> RpcResult<Result<CallResult, ExecutionError>> {
        if runs > 0 && started.elapsed() > timeout {
            return Err(server_error(format!(
                "execution aborted (timeout = {}s)",
                timeout.as_secs()
            )));
        }
        runs = runs.saturating_add(1);
        request.gas_limit = Some(gas);
        Ok(executor.call(state, env, &request))
    };
    let first = run(cap)?.map_err(execution)?;
    if !first.success {
        if first.output.is_empty() {
            return Err(server_error(format!(
                "execution reverted or ran out of gas: gas required exceeds allowance ({cap})"
            )));
        }
        return Err(reverted(&first.output));
    }
    let succeeds = |r: Result<CallResult, ExecutionError>| match r {
        Ok(r) => Ok(r.success),
        // Too little gas for intrinsic costs and the like: just "fails".
        Err(ExecutionError::InvalidTransaction { .. } | ExecutionError::GasLimitExceeded) => {
            Ok(false)
        }
        Err(e) => Err(execution(e)),
    };
    let mut hi = cap;
    let mut lo = first.gas_used.saturating_sub(1).min(hi.saturating_sub(1));
    let guess = first.gas_used.saturating_add(CALL_STIPEND).saturating_mul(64) / 63;
    if guess > lo && guess < hi {
        if succeeds(run(guess)?)? {
            hi = guess;
        } else {
            lo = guess;
        }
    }
    while lo.saturating_add(1) < hi {
        let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
        if succeeds(run(mid)?)? {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    Ok(hi)
}

// ---------------------------------------------------------------------------
// eth_getLogs
// ---------------------------------------------------------------------------

pub(crate) fn get_logs(ctx: &RpcContext, p: Params<'_>) -> RpcResult<Vec<RpcLog>> {
    let filter: LogFilter = p.sequence().next()?;
    ctx.logs(&filter)
}

// ---------------------------------------------------------------------------
// artex_*
// ---------------------------------------------------------------------------

/// The ML-DSA key registered for an account, or `null`.
pub(crate) fn artex_get_public_key(ctx: &RpcContext, p: Params<'_>) -> RpcResult<Option<String>> {
    let (a, block) = address_and_block(&p)?;
    let (state, _) = ctx.state_at(block)?;
    Ok(state.public_key(&a).map_err(storage)?.map(|k| data(k.as_bytes())))
}

/// The commit certificate that finalised a block, or `null` (genesis has
/// none).
pub(crate) fn artex_get_certificate(
    ctx: &RpcContext,
    p: Params<'_>,
) -> RpcResult<Option<RpcCertificate>> {
    let id: BlockId = p.sequence().next()?;
    let number = match id {
        BlockId::Hash(_) => match ctx.header(id)? {
            Some(h) => h.number,
            None => return Ok(None),
        },
        BlockId::Earliest => 0,
        BlockId::Number(n) => n,
        BlockId::Latest | BlockId::Pending | BlockId::Safe | BlockId::Finalized => {
            ctx.head()?.number
        }
    };
    Ok(ctx.storage.certificate(number).map_err(storage)?.map(|c| RpcCertificate::new(&c)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Address, Bytes};
    use artex_interfaces::{AccountInfo, ExecutionOutcome, StorageError};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct NoState;

    impl StateView for NoState {
        fn account(&self, _: &Address) -> Result<Option<AccountInfo>, StorageError> {
            Ok(None)
        }
        fn storage(&self, _: &Address, _: &U256) -> Result<U256, StorageError> {
            Ok(U256::ZERO)
        }
        fn code(&self, _: &B256) -> Result<Option<Bytes>, StorageError> {
            Ok(None)
        }
        fn public_key(&self, _: &Address) -> Result<Option<artex_crypto::PublicKey>, StorageError> {
            Ok(None)
        }
        fn state_root(&self) -> B256 {
            B256::ZERO
        }
    }

    /// Succeeds with at least 50 000 gas and reports 21 000 used.
    #[derive(Default)]
    struct Counter {
        calls: AtomicUsize,
    }

    impl Executor for Counter {
        fn execute(
            &self,
            _: &dyn StateView,
            _: &BlockEnv,
            _: &[SignedTransaction],
            _: bool,
        ) -> Result<ExecutionOutcome, ExecutionError> {
            Err(ExecutionError::Internal("unused".into()))
        }
        fn validate_transaction(
            &self,
            _: &dyn StateView,
            _: &SignedTransaction,
            _: u64,
        ) -> Result<(), ExecutionError> {
            Err(ExecutionError::Internal("unused".into()))
        }
        fn call(
            &self,
            _: &dyn StateView,
            _: &BlockEnv,
            request: &CallRequest,
        ) -> Result<CallResult, ExecutionError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(CallResult {
                success: request.gas_limit.unwrap_or(0) >= 50_000,
                output: Bytes::new(),
                gas_used: 21_000,
                logs: vec![],
            })
        }
    }

    fn env() -> BlockEnv {
        BlockEnv {
            chain_id: 1,
            number: 1,
            timestamp_ms: 0,
            proposer: Address::ZERO,
            gas_limit: 30_000_000,
            base_fee_per_gas: 1,
        }
    }

    fn request() -> CallRequest {
        CallRequest {
            from: None,
            to: TxKind::Call(Address::ZERO),
            value: U256::ZERO,
            input: Bytes::new(),
            gas_limit: None,
            gas_price: None,
        }
    }

    #[test]
    fn estimate_finds_the_smallest_limit() {
        let ex = Counter::default();
        let gas = estimate(&ex, &NoState, &env(), request(), 30_000_000, QUERY_TIMEOUT).unwrap();
        assert_eq!(gas, 50_000);
        assert!(ex.calls.load(Ordering::SeqCst) <= 30);
    }

    #[test]
    fn estimate_gives_up_after_its_time_budget() {
        let ex = Counter::default();
        let err =
            estimate(&ex, &NoState, &env(), request(), 30_000_000, Duration::ZERO).unwrap_err();
        assert!(err.message().contains("timeout"), "{}", err.message());
        assert_eq!(ex.calls.load(Ordering::SeqCst), 1, "only the first run");
    }
}
