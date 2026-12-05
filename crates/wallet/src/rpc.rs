//! A small blocking JSON-RPC client (HTTP/HTTPS via `ureq`).
//!
//! Proxies come from the usual `HTTPS_PROXY` / `NO_PROXY` environment.

use crate::WalletError;
use artex_primitives::{Address, B256, Bytes, U256};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Largest response body read (a full block with transactions in hex).
const MAX_RESPONSE_BYTES: u64 = 64 * 1024 * 1024;
/// Timeout of one request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// JSON-RPC client for one endpoint.
pub struct RpcClient {
    url: String,
    agent: ureq::Agent,
    next_id: AtomicU64,
}

impl core::fmt::Debug for RpcClient {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RpcClient").field("url", &self.url).finish_non_exhaustive()
    }
}

/// `0x`-prefixed lowercase hex.
pub fn to_hex(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

/// `0x`-prefixed quantity without leading zeros.
pub fn qty(v: impl Into<U256>) -> String {
    format!("{:#x}", v.into())
}

fn as_str<'a>(v: &'a Value, what: &str) -> Result<&'a str, WalletError> {
    v.as_str().ok_or_else(|| WalletError::response(format!("{what}: expected a string, got {v}")))
}

/// Parse a hex quantity (`"0x1a"`).
pub fn parse_u256(v: &Value, what: &str) -> Result<U256, WalletError> {
    let s = as_str(v, what)?;
    let digits = s
        .strip_prefix("0x")
        .filter(|d| !d.is_empty())
        .ok_or_else(|| WalletError::response(format!("{what}: {s:?} is not a hex quantity")))?;
    U256::from_str_radix(digits, 16)
        .map_err(|_| WalletError::response(format!("{what}: {s:?} is not a hex quantity")))
}

/// Parse a hex quantity that must fit in `u64`.
pub fn parse_u64(v: &Value, what: &str) -> Result<u64, WalletError> {
    u64::try_from(parse_u256(v, what)?)
        .map_err(|_| WalletError::response(format!("{what}: does not fit in 64 bits")))
}

/// Parse a hex quantity that must fit in `u128`.
pub fn parse_u128(v: &Value, what: &str) -> Result<u128, WalletError> {
    u128::try_from(parse_u256(v, what)?)
        .map_err(|_| WalletError::response(format!("{what}: does not fit in 128 bits")))
}

/// Parse hex data (`"0x…"`).
pub fn parse_bytes(v: &Value, what: &str) -> Result<Bytes, WalletError> {
    let s = as_str(v, what)?;
    let digits = s
        .strip_prefix("0x")
        .ok_or_else(|| WalletError::response(format!("{what}: not hex data")))?;
    hex::decode(digits)
        .map(Bytes::from)
        .map_err(|_| WalletError::response(format!("{what}: not hex data")))
}

/// Parse a 32-byte hash.
pub fn parse_hash(v: &Value, what: &str) -> Result<B256, WalletError> {
    let b = parse_bytes(v, what)?;
    if b.len() != 32 {
        return Err(WalletError::response(format!("{what}: expected 32 bytes")));
    }
    Ok(B256::from_slice(&b))
}

/// Parse a 20-byte address.
pub fn parse_address(v: &Value, what: &str) -> Result<Address, WalletError> {
    let b = parse_bytes(v, what)?;
    if b.len() != 20 {
        return Err(WalletError::response(format!("{what}: expected 20 bytes")));
    }
    Ok(Address::from_slice(&b))
}

/// The call object of `eth_call` / `eth_estimateGas`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallArgs {
    /// Caller.
    pub from: Option<Address>,
    /// Callee; `None` simulates a deployment.
    pub to: Option<Address>,
    /// Coin sent along.
    pub value: U256,
    /// Call data or init code.
    pub data: Bytes,
}

impl CallArgs {
    fn to_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        if let Some(from) = self.from {
            obj.insert("from".into(), json!(format!("{from:#x}")));
        }
        if let Some(to) = self.to {
            obj.insert("to".into(), json!(format!("{to:#x}")));
        }
        if !self.value.is_zero() {
            obj.insert("value".into(), json!(qty(self.value)));
        }
        if !self.data.is_empty() {
            obj.insert("data".into(), json!(to_hex(&self.data)));
        }
        Value::Object(obj)
    }
}

impl RpcClient {
    /// A client for `url` (`http://` or `https://`).
    pub fn new(url: impl Into<String>) -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(REQUEST_TIMEOUT))
            .http_status_as_error(false)
            .build();
        Self { url: url.into(), agent: config.into(), next_id: AtomicU64::new(1) }
    }

    /// The endpoint.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Call `method` with `params` and return the `result`.
    pub fn request(&self, method: &str, params: Value) -> Result<Value, WalletError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let body = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        let http = |reason: String| WalletError::Http { url: self.url.clone(), reason };
        let mut response = self
            .agent
            .post(&self.url)
            .header("content-type", "application/json")
            .send(body.to_string())
            .map_err(|e| http(e.to_string()))?;
        let status = response.status();
        let text = response
            .body_mut()
            .with_config()
            .limit(MAX_RESPONSE_BYTES)
            .read_to_string()
            .map_err(|e| http(e.to_string()))?;
        let reply: Value = serde_json::from_str(&text).map_err(|_| {
            let preview: String = text.chars().take(200).collect();
            http(format!("HTTP {status}: not a JSON-RPC response: {preview}"))
        })?;
        if let Some(err) = reply.get("error").filter(|e| !e.is_null()) {
            return Err(WalletError::Rpc {
                code: err.get("code").and_then(Value::as_i64).unwrap_or_default(),
                message: err.get("message").and_then(Value::as_str).unwrap_or("").to_string(),
                data: err.get("data").cloned(),
            });
        }
        reply
            .get("result")
            .cloned()
            .ok_or_else(|| WalletError::response(format!("{method}: no result in {reply}")))
    }

    /// `eth_chainId`.
    pub fn chain_id(&self) -> Result<u64, WalletError> {
        parse_u64(&self.request("eth_chainId", json!([]))?, "eth_chainId")
    }

    /// `eth_blockNumber`.
    pub fn block_number(&self) -> Result<u64, WalletError> {
        parse_u64(&self.request("eth_blockNumber", json!([]))?, "eth_blockNumber")
    }

    /// `eth_getBalance(address, "latest")`, in wei.
    pub fn balance(&self, address: Address) -> Result<U256, WalletError> {
        let v = self.request("eth_getBalance", json!([format!("{address:#x}"), "latest"]))?;
        parse_u256(&v, "eth_getBalance")
    }

    /// `eth_getTransactionCount(address, "pending")`: the next nonce.
    pub fn nonce(&self, address: Address) -> Result<u64, WalletError> {
        let v =
            self.request("eth_getTransactionCount", json!([format!("{address:#x}"), "pending"]))?;
        parse_u64(&v, "eth_getTransactionCount")
    }

    /// `eth_getCode(address, "latest")`.
    pub fn code(&self, address: Address) -> Result<Bytes, WalletError> {
        let v = self.request("eth_getCode", json!([format!("{address:#x}"), "latest"]))?;
        parse_bytes(&v, "eth_getCode")
    }

    /// `eth_maxPriorityFeePerGas`, in wei.
    pub fn max_priority_fee(&self) -> Result<u128, WalletError> {
        parse_u128(
            &self.request("eth_maxPriorityFeePerGas", json!([]))?,
            "eth_maxPriorityFeePerGas",
        )
    }

    /// The latest block (header fields only).
    pub fn latest_block(&self) -> Result<Value, WalletError> {
        let block = self.request("eth_getBlockByNumber", json!(["latest", false]))?;
        if block.is_null() {
            return Err(WalletError::response("node has no latest block"));
        }
        Ok(block)
    }

    /// `(baseFeePerGas, gasLimit)` of the latest block.
    pub fn latest_fees(&self) -> Result<(u64, u64), WalletError> {
        let block = self.latest_block()?;
        let base_fee = parse_u64(&block["baseFeePerGas"], "baseFeePerGas")?;
        let gas_limit = parse_u64(&block["gasLimit"], "gasLimit")?;
        Ok((base_fee, gas_limit))
    }

    /// `eth_estimateGas`.
    pub fn estimate_gas(&self, args: &CallArgs) -> Result<u64, WalletError> {
        parse_u64(&self.request("eth_estimateGas", json!([args.to_json()]))?, "eth_estimateGas")
    }

    /// `eth_call` at the latest block.
    pub fn call(&self, args: &CallArgs) -> Result<Bytes, WalletError> {
        parse_bytes(&self.request("eth_call", json!([args.to_json(), "latest"]))?, "eth_call")
    }

    /// `eth_sendRawTransaction`; returns the hash reported by the node.
    pub fn send_raw_transaction(&self, raw: &[u8]) -> Result<B256, WalletError> {
        parse_hash(&self.request("eth_sendRawTransaction", json!([to_hex(raw)]))?, "tx hash")
    }

    /// `eth_getTransactionReceipt` (`None` until the transaction is in a block).
    pub fn receipt(&self, hash: B256) -> Result<Option<Value>, WalletError> {
        let v = self.request("eth_getTransactionReceipt", json!([format!("{hash:#x}")]))?;
        Ok((!v.is_null()).then_some(v))
    }

    /// `artex_getPublicKey`: the ML-DSA key registered for `address`, or
    /// `None` if its first transaction has not been included yet.
    pub fn public_key(&self, address: Address) -> Result<Option<Bytes>, WalletError> {
        let v = self.request("artex_getPublicKey", json!([format!("{address:#x}"), "latest"]))?;
        if v.is_null() {
            return Ok(None);
        }
        parse_bytes(&v, "artex_getPublicKey").map(Some)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quantities_strictly() {
        assert_eq!(parse_u64(&json!("0x1a"), "x").unwrap(), 26);
        assert_eq!(parse_u256(&json!("0x0"), "x").unwrap(), U256::ZERO);
        for bad in [json!("1a"), json!("0x"), json!("0xzz"), json!(5), json!(null)] {
            assert!(parse_u64(&bad, "x").is_err(), "{bad}");
        }
        assert!(parse_u64(&json!(format!("0x1{}", "0".repeat(16))), "x").is_err());
        assert_eq!(parse_bytes(&json!("0x"), "x").unwrap(), Bytes::new());
        assert!(parse_hash(&json!("0x00"), "x").is_err());
        assert!(parse_address(&json!(format!("0x{}", "11".repeat(20))), "x").is_ok());
    }

    #[test]
    fn call_args_json() {
        let args = CallArgs {
            from: Some(Address::repeat_byte(1)),
            to: None,
            value: U256::from(16),
            data: Bytes::from_static(&[0xab]),
        };
        let v = args.to_json();
        assert_eq!(v["value"], "0x10");
        assert_eq!(v["data"], "0xab");
        assert!(v.get("to").is_none());
    }

    #[test]
    fn unreachable_node_is_an_error() {
        // Port 9 (discard) on loopback is closed in test environments.
        let client = RpcClient::new("http://127.0.0.1:9");
        assert!(matches!(client.chain_id(), Err(WalletError::Http { .. })));
    }
}
