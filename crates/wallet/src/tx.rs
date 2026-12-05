//! Building, signing and sending transactions over RPC.

use crate::WalletError;
use crate::rpc::{self, CallArgs, RpcClient};
use crate::units::GWEI;
use artex_crypto::Keypair;
use artex_primitives::{Address, B256, Bytes, SignedTransaction, Transaction, TxKind, U256};
use serde_json::Value;
use std::time::{Duration, Instant};

/// Tip used when the node has no `eth_maxPriorityFeePerGas`.
const FALLBACK_TIP: u128 = GWEI;
/// Extra gas over the estimate for contract calls and deployments, percent.
const GAS_MARGIN_PERCENT: u64 = 20;
/// Poll interval of [`wait_for_receipt`].
const POLL_INTERVAL: Duration = Duration::from_millis(250);

/// What to send. Unset fields are filled from the node.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TxRequest {
    /// Recipient; `None` deploys `data` as init code.
    pub to: Option<Address>,
    /// Native coin to send, in wei.
    pub value: U256,
    /// Call data or init code.
    pub data: Bytes,
    /// Gas limit (default: estimate, plus a margin for contracts).
    pub gas_limit: Option<u64>,
    /// Maximum fee per gas, wei (default: 2 × base fee + tip).
    pub max_fee_per_gas: Option<u128>,
    /// Tip per gas, wei (default: `eth_maxPriorityFeePerGas`).
    pub max_priority_fee_per_gas: Option<u128>,
    /// Nonce (default: `eth_getTransactionCount(from, "pending")`).
    pub nonce: Option<u64>,
    /// Expected chain id. The wallet signs for the chain the node reports
    /// (`eth_chainId`); with this set it refuses to sign for any other, so a
    /// wrong or malicious endpoint cannot obtain a transaction that is valid
    /// on another network (e.g. mainnet instead of a testnet).
    pub chain_id: Option<u64>,
}

/// The parts of a receipt the wallet uses; `raw` is the full JSON.
#[derive(Debug, Clone, PartialEq)]
pub struct TxReceipt {
    /// Transaction hash.
    pub transaction_hash: B256,
    /// Whether execution succeeded.
    pub status: bool,
    /// Block that included it.
    pub block_number: u64,
    /// Gas used by this transaction.
    pub gas_used: u64,
    /// Address of the deployed contract, for deployments.
    pub contract_address: Option<Address>,
    /// Number of logs emitted.
    pub logs: usize,
    /// The receipt as returned by the node.
    pub raw: Value,
}

impl TxReceipt {
    /// Parse an `eth_getTransactionReceipt` result.
    pub fn from_json(raw: Value) -> Result<Self, WalletError> {
        let contract_address = match &raw["contractAddress"] {
            Value::Null => None,
            v => Some(rpc::parse_address(v, "contractAddress")?),
        };
        Ok(Self {
            transaction_hash: rpc::parse_hash(&raw["transactionHash"], "transactionHash")?,
            status: rpc::parse_u64(&raw["status"], "status")? == 1,
            block_number: rpc::parse_u64(&raw["blockNumber"], "blockNumber")?,
            gas_used: rpc::parse_u64(&raw["gasUsed"], "gasUsed")?,
            contract_address,
            logs: raw["logs"].as_array().map_or(0, Vec::len),
            raw,
        })
    }
}

/// Fill in every unset field from the node, attach the public key if the
/// account has none registered yet, and sign.
pub fn prepare_transaction(
    client: &RpcClient,
    key: &Keypair,
    req: &TxRequest,
) -> Result<SignedTransaction, WalletError> {
    let from = key.address();
    let chain_id = client.chain_id()?;
    if let Some(expected) = req.chain_id
        && expected != chain_id
    {
        return Err(WalletError::response(format!(
            "the node is on chain {chain_id}, not the expected chain {expected}; nothing was signed"
        )));
    }
    let nonce = match req.nonce {
        Some(n) => n,
        None => client.nonce(from)?,
    };
    let attach_key = match client.public_key(from)? {
        None => true,
        Some(registered) => {
            if registered.as_ref() != key.public_key().as_bytes() {
                return Err(WalletError::response(format!(
                    "the node reports a different public key for {from}"
                )));
            }
            false
        }
    };
    let (base_fee, block_gas_limit) = client.latest_fees()?;
    let tip = match req.max_priority_fee_per_gas {
        Some(t) => t,
        None => client.max_priority_fee().unwrap_or(FALLBACK_TIP),
    };
    let max_fee = match req.max_fee_per_gas {
        Some(f) => f,
        None => u128::from(base_fee).saturating_mul(2).saturating_add(tip),
    };
    if tip > max_fee {
        return Err(WalletError::input(format!("tip {tip} exceeds the maximum fee {max_fee}")));
    }
    let gas_limit = match req.gas_limit {
        Some(g) => g,
        None => {
            let args =
                CallArgs { from: Some(from), to: req.to, value: req.value, data: req.data.clone() };
            let estimate = client.estimate_gas(&args)?;
            let plain_transfer = req.to.is_some() && req.data.is_empty();
            if plain_transfer {
                // Intrinsic gas only: the estimate is exact.
                estimate
            } else {
                let margin = estimate.saturating_mul(GAS_MARGIN_PERCENT).saturating_div(100);
                estimate.saturating_add(margin).min(block_gas_limit)
            }
        }
    };
    let tx = Transaction {
        chain_id,
        nonce,
        max_priority_fee_per_gas: tip,
        max_fee_per_gas: max_fee,
        gas_limit,
        to: req.to.map_or(TxKind::Create, TxKind::Call),
        value: req.value,
        input: req.data.clone(),
    };
    tx.sign(key, attach_key).map_err(|e| WalletError::Sign(e.to_string()))
}

/// Prepare, sign and submit a transaction; returns its hash.
pub fn send_transaction(
    client: &RpcClient,
    key: &Keypair,
    req: &TxRequest,
) -> Result<B256, WalletError> {
    let signed = prepare_transaction(client, key, req)?;
    let hash = signed.hash();
    let reported = client.send_raw_transaction(&signed.encode_bytes())?;
    if reported != hash {
        return Err(WalletError::response(format!(
            "node reported hash {reported}, expected {hash}"
        )));
    }
    Ok(hash)
}

/// Poll for the receipt of `hash` until it appears or `timeout` passes.
pub fn wait_for_receipt(
    client: &RpcClient,
    hash: B256,
    timeout: Duration,
) -> Result<TxReceipt, WalletError> {
    let start = Instant::now();
    loop {
        if let Some(raw) = client.receipt(hash)? {
            return TxReceipt::from_json(raw);
        }
        if start.elapsed() >= timeout {
            return Err(WalletError::Timeout(format!("the receipt of {hash}")));
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;

    /// A JSON-RPC endpoint answering every method from a fixed table (an
    /// endpoint that lies about the chain).
    fn fake_node(answers: Vec<(&'static str, Value)>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut len = 0usize;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        len = v.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; len];
                reader.read_exact(&mut body).unwrap();
                let request: Value = serde_json::from_slice(&body).unwrap();
                let method = request["method"].as_str().unwrap();
                let result = answers.iter().find(|(m, _)| *m == method).map(|(_, v)| v.clone());
                let reply =
                    json!({ "jsonrpc": "2.0", "id": request["id"], "result": result }).to_string();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{reply}",
                    reply.len()
                )
                .unwrap();
            }
        });
        url
    }

    /// PoC: the wallet signed for whatever chain the endpoint reported, so a
    /// wrong or malicious endpoint obtained a transaction valid on another
    /// network (same key, nonce, recipient and value), ready to replay
    /// there. `TxRequest::chain_id` (`--chain-id`) pins the network.
    #[test]
    fn a_pinned_chain_id_refuses_an_endpoint_on_another_chain() {
        let url = fake_node(vec![
            ("eth_chainId", json!("0x1")),
            ("eth_getTransactionCount", json!("0x0")),
            ("artex_getPublicKey", Value::Null),
            (
                "eth_getBlockByNumber",
                json!({ "baseFeePerGas": "0x3b9aca00", "gasLimit": "0x1c9c380" }),
            ),
            ("eth_maxPriorityFeePerGas", json!("0x3b9aca00")),
            ("eth_estimateGas", json!("0x5208")),
        ]);
        let client = RpcClient::new(url);
        let key = Keypair::from_seed(&[7; 32]);
        let req = TxRequest {
            to: Some(Address::repeat_byte(1)),
            value: U256::from(1u64),
            ..TxRequest::default()
        };
        // Without a pin the wallet signs for the chain the endpoint names.
        let signed = prepare_transaction(&client, &key, &req).unwrap();
        assert_eq!(signed.tx.chain_id, 1);
        let pinned = TxRequest { chain_id: Some(7777), ..req.clone() };
        match prepare_transaction(&client, &key, &pinned) {
            Err(WalletError::Response(m)) => assert!(m.contains("7777"), "{m}"),
            other => panic!("expected a refusal, got {other:?}"),
        }
        let matching = TxRequest { chain_id: Some(1), ..req };
        assert_eq!(prepare_transaction(&client, &key, &matching).unwrap().tx.chain_id, 1);
    }

    #[test]
    fn receipt_parsing() {
        let raw = json!({
            "transactionHash": format!("0x{}", "11".repeat(32)),
            "status": "0x1",
            "blockNumber": "0x5",
            "gasUsed": "0x5208",
            "contractAddress": format!("0x{}", "22".repeat(20)),
            "logs": [{}, {}],
        });
        let r = TxReceipt::from_json(raw).unwrap();
        assert!(r.status);
        assert_eq!(r.block_number, 5);
        assert_eq!(r.gas_used, 21_000);
        assert_eq!(r.contract_address, Some(Address::repeat_byte(0x22)));
        assert_eq!(r.logs, 2);
        let failed = json!({
            "transactionHash": format!("0x{}", "11".repeat(32)),
            "status": "0x0", "blockNumber": "0x1", "gasUsed": "0x1", "contractAddress": null,
        });
        let r = TxReceipt::from_json(failed).unwrap();
        assert!(!r.status);
        assert_eq!(r.contract_address, None);
        assert!(TxReceipt::from_json(json!({})).is_err());
    }
}
