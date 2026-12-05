//! JSON shapes of blocks, transactions, receipts and logs.
//!
//! Field names and encodings follow the Ethereum JSON-RPC specification so
//! explorers and Foundry/`cast` read them unchanged. Artex-specific data is
//! added under extra fields (`pqPublicKey`, `pqSignature`, `timestampMs`,
//! `validatorsHash`).

use crate::encoding::{address, data, hash, qty, qty_u256, qty_usize};
use alloy_primitives::{B256, Log, TxKind};
use artex_primitives::{
    Block, CommitCertificate, Header, PQ_TX_TYPE, Receipt, SignedTransaction, Transaction,
};
use serde::Serialize;

/// `keccak256(rlp([]))`: the uncles hash of a block without uncles.
const EMPTY_UNCLES_HASH: &str =
    "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347";
/// A zero 32-byte word (`mixHash`).
const ZERO_HASH: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";
/// A zero 8-byte proof-of-work nonce.
const ZERO_NONCE: &str = "0x0000000000000000";

/// Where a transaction was included.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Inclusion {
    pub block_hash: B256,
    pub block_number: u64,
    pub base_fee_per_gas: u64,
    pub timestamp_ms: u64,
    pub index: u32,
}

impl Inclusion {
    pub(crate) fn new(header: &Header, block_hash: B256, index: u32) -> Self {
        Self {
            block_hash,
            block_number: header.number,
            base_fee_per_gas: header.base_fee_per_gas,
            timestamp_ms: header.timestamp_ms,
            index,
        }
    }
}

/// A block header (also the payload of `newHeads` notifications).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RpcHeader {
    pub hash: String,
    pub parent_hash: String,
    pub sha3_uncles: &'static str,
    pub miner: String,
    pub state_root: String,
    pub transactions_root: String,
    pub receipts_root: String,
    pub logs_bloom: String,
    pub difficulty: &'static str,
    pub number: String,
    pub gas_limit: String,
    pub gas_used: String,
    /// Seconds, as Ethereum tools expect.
    pub timestamp: String,
    pub extra_data: String,
    pub mix_hash: &'static str,
    pub nonce: &'static str,
    pub base_fee_per_gas: String,
    /// Artex: the exact block time in milliseconds.
    pub timestamp_ms: String,
    /// Artex: hash of the validator set that signs this block.
    pub validators_hash: String,
}

impl RpcHeader {
    pub(crate) fn new(header: &Header, block_hash: &B256) -> Self {
        Self {
            hash: hash(block_hash),
            parent_hash: hash(&header.parent_hash),
            sha3_uncles: EMPTY_UNCLES_HASH,
            miner: address(&header.proposer),
            state_root: hash(&header.state_root),
            transactions_root: hash(&header.tx_root),
            receipts_root: hash(&header.receipts_root),
            logs_bloom: data(header.logs_bloom.as_slice()),
            difficulty: "0x0",
            number: qty(header.number),
            gas_limit: qty(header.gas_limit),
            gas_used: qty(header.gas_used),
            timestamp: qty(header.timestamp_ms / 1000),
            extra_data: data(&header.extra_data),
            mix_hash: ZERO_HASH,
            nonce: ZERO_NONCE,
            base_fee_per_gas: qty(header.base_fee_per_gas),
            timestamp_ms: qty(header.timestamp_ms),
            validators_hash: hash(&header.validators_hash),
        }
    }
}

/// Transactions of a block: hashes only, or full objects.
#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub(crate) enum BlockTransactions {
    Hashes(Vec<String>),
    Full(Vec<RpcTransaction>),
}

/// A block.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RpcBlock {
    #[serde(flatten)]
    pub header: RpcHeader,
    pub total_difficulty: &'static str,
    /// Size of the RLP-encoded block (with the proposer signature).
    pub size: String,
    pub transactions: BlockTransactions,
    pub uncles: [String; 0],
}

impl RpcBlock {
    pub(crate) fn new(block: &Block, full: bool) -> Self {
        let block_hash = block.hash();
        let index = |i: usize| u32::try_from(i).unwrap_or(u32::MAX);
        let transactions = if full {
            BlockTransactions::Full(
                block
                    .transactions
                    .iter()
                    .enumerate()
                    .map(|(i, tx)| {
                        let at = Inclusion::new(&block.header, block_hash, index(i));
                        RpcTransaction::new(tx, &tx.hash(), Some(at))
                    })
                    .collect(),
            )
        } else {
            BlockTransactions::Hashes(
                block.transactions.iter().map(|tx| hash(&tx.hash())).collect(),
            )
        };
        Self {
            header: RpcHeader::new(&block.header, &block_hash),
            total_difficulty: "0x0",
            size: qty_usize(alloy_rlp::Encodable::length(block)),
            transactions,
            uncles: [],
        }
    }
}

/// A type-`0x50` transaction.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RpcTransaction {
    pub block_hash: Option<String>,
    pub block_number: Option<String>,
    pub transaction_index: Option<String>,
    pub hash: String,
    #[serde(rename = "type")]
    pub tx_type: String,
    pub chain_id: String,
    pub nonce: String,
    pub from: String,
    pub to: Option<String>,
    pub value: String,
    pub gas: String,
    /// The effective price once included; `maxFeePerGas` while pending.
    pub gas_price: String,
    pub max_fee_per_gas: String,
    pub max_priority_fee_per_gas: String,
    pub input: String,
    pub access_list: [String; 0],
    /// ECDSA fields do not apply: always zero (the ML-DSA signature is in
    /// `pqSignature`), as for other signature-less transaction types.
    pub v: &'static str,
    pub r: &'static str,
    pub s: &'static str,
    pub y_parity: &'static str,
    /// The ML-DSA-65 public key, when the transaction carries it (an
    /// account's first transaction).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pq_public_key: Option<String>,
    /// The ML-DSA-65 signature.
    pub pq_signature: String,
}

/// Gas price a transaction pays at `base_fee` (never fails for an included
/// transaction; a pending one that cannot pay reports its maximum).
pub(crate) fn effective_gas_price(tx: &Transaction, base_fee: u64) -> u128 {
    tx.effective_gas_price(base_fee).unwrap_or(tx.max_fee_per_gas)
}

impl RpcTransaction {
    pub(crate) fn new(stx: &SignedTransaction, tx_hash: &B256, at: Option<Inclusion>) -> Self {
        let tx = &stx.tx;
        let gas_price = match at {
            Some(at) => effective_gas_price(tx, at.base_fee_per_gas),
            None => tx.max_fee_per_gas,
        };
        Self {
            block_hash: at.map(|a| hash(&a.block_hash)),
            block_number: at.map(|a| qty(a.block_number)),
            transaction_index: at.map(|a| qty(a.index)),
            hash: hash(tx_hash),
            tx_type: qty(PQ_TX_TYPE),
            chain_id: qty(tx.chain_id),
            nonce: qty(tx.nonce),
            from: address(&stx.from),
            to: match tx.to {
                TxKind::Call(to) => Some(address(&to)),
                TxKind::Create => None,
            },
            value: qty_u256(tx.value),
            gas: qty(tx.gas_limit),
            gas_price: qty(gas_price),
            max_fee_per_gas: qty(tx.max_fee_per_gas),
            max_priority_fee_per_gas: qty(tx.max_priority_fee_per_gas),
            input: data(&tx.input),
            access_list: [],
            v: "0x0",
            r: "0x0",
            s: "0x0",
            y_parity: "0x0",
            pq_public_key: stx.public_key.as_ref().map(|k| data(k.as_bytes())),
            pq_signature: data(stx.signature.as_bytes()),
        }
    }
}

/// A log with its position in the chain.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RpcLog {
    pub address: String,
    pub topics: Vec<String>,
    pub data: String,
    pub block_number: String,
    pub block_hash: String,
    pub block_timestamp: String,
    pub transaction_hash: String,
    pub transaction_index: String,
    /// Position among all logs of the block.
    pub log_index: String,
    /// Always false: committed blocks are final, nothing is ever reorged.
    pub removed: bool,
}

impl RpcLog {
    pub(crate) fn new(log: &Log, at: &Inclusion, tx_hash: &B256, log_index: u64) -> Self {
        Self {
            address: address(&log.address),
            topics: log.topics().iter().map(hash).collect(),
            data: data(&log.data.data),
            block_number: qty(at.block_number),
            block_hash: hash(&at.block_hash),
            block_timestamp: qty(at.timestamp_ms / 1000),
            transaction_hash: hash(tx_hash),
            transaction_index: qty(at.index),
            log_index: qty(log_index),
            removed: false,
        }
    }
}

/// A transaction receipt.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RpcReceipt {
    pub transaction_hash: String,
    pub transaction_index: String,
    pub block_hash: String,
    pub block_number: String,
    pub from: String,
    pub to: Option<String>,
    pub cumulative_gas_used: String,
    pub gas_used: String,
    pub effective_gas_price: String,
    pub contract_address: Option<String>,
    pub logs: Vec<RpcLog>,
    pub logs_bloom: String,
    #[serde(rename = "type")]
    pub tx_type: String,
    pub status: &'static str,
}

impl RpcReceipt {
    /// `prev_cumulative_gas` is the cumulative gas of the previous receipt
    /// in the block (zero for the first); `first_log_index` is the number
    /// of logs emitted by earlier transactions of the block.
    pub(crate) fn new(
        stx: &SignedTransaction,
        tx_hash: &B256,
        at: &Inclusion,
        receipt: &Receipt,
        prev_cumulative_gas: u64,
        first_log_index: u64,
    ) -> Self {
        let tx = &stx.tx;
        let logs = receipt
            .logs
            .iter()
            .enumerate()
            .map(|(i, log)| {
                let i = u64::try_from(i).unwrap_or(u64::MAX);
                RpcLog::new(log, at, tx_hash, first_log_index.saturating_add(i))
            })
            .collect();
        let (to, contract_address) = match tx.to {
            TxKind::Call(to) => (Some(address(&to)), None),
            TxKind::Create => (None, Some(address(&stx.from.create(tx.nonce)))),
        };
        Self {
            transaction_hash: hash(tx_hash),
            transaction_index: qty(at.index),
            block_hash: hash(&at.block_hash),
            block_number: qty(at.block_number),
            from: address(&stx.from),
            to,
            cumulative_gas_used: qty(receipt.cumulative_gas_used),
            gas_used: qty(receipt.cumulative_gas_used.saturating_sub(prev_cumulative_gas)),
            effective_gas_price: qty(effective_gas_price(tx, at.base_fee_per_gas)),
            contract_address,
            logs,
            logs_bloom: data(receipt.bloom().as_slice()),
            tx_type: qty(PQ_TX_TYPE),
            status: if receipt.success { "0x1" } else { "0x0" },
        }
    }
}

/// One validator signature of a commit certificate.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RpcCommitSignature {
    pub validator_index: String,
    pub signature: String,
}

/// A commit certificate (`artex_getCertificate`).
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RpcCertificate {
    pub height: String,
    pub round: String,
    pub block_hash: String,
    pub signatures: Vec<RpcCommitSignature>,
}

impl RpcCertificate {
    pub(crate) fn new(cert: &CommitCertificate) -> Self {
        Self {
            height: qty(cert.height),
            round: qty(cert.round),
            block_hash: hash(&cert.block_hash),
            signatures: cert
                .signatures
                .iter()
                .map(|s| RpcCommitSignature {
                    validator_index: qty(s.validator_index),
                    signature: data(s.signature.as_bytes()),
                })
                .collect(),
        }
    }
}

/// Result of `eth_feeHistory`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RpcFeeHistory {
    pub oldest_block: String,
    /// One entry per block plus the base fee of the next block.
    pub base_fee_per_gas: Vec<String>,
    pub gas_used_ratio: Vec<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reward: Option<Vec<Vec<String>>>,
}
