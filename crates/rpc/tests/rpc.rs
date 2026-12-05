//! End-to-end tests: a real server on 127.0.0.1:0 over HTTP and WebSocket,
//! backed by an in-memory `artex-storage` store, a mock pool and a mock
//! executor.

#![allow(clippy::arithmetic_side_effects)] // test arithmetic on small known values
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test helpers outside #[test]

#[allow(dead_code)] // shared with tests/hardening.rs
mod support;

use alloy_primitives::{Address, B256, TxKind, U256, keccak256};
use artex_interfaces::{BlockStore, PoolError, StateChanges, TxPool};
use artex_primitives::{ONE_COIN, PQ_TX_TYPE, Receipt, Transaction, next_base_fee};
use artex_rpc::error::{EXECUTION_REVERTED, INVALID_PARAMS, LIMIT_EXCEEDED, SERVER_ERROR};
use jsonrpsee_core::client::{ClientT, Subscription, SubscriptionClientT};
use jsonrpsee_core::rpc_params;
use serde_json::{Value, json};
use std::sync::atomic::Ordering;
use std::time::Duration;
use support::*;

fn addr(a: &Address) -> String {
    hex(a.as_slice())
}
fn h256(h: &B256) -> String {
    hex(h.as_slice())
}
fn qty(v: u128) -> String {
    format!("0x{v:x}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binds_port_zero_and_stops() {
    let h = start().await;
    assert_ne!(h.addr.port(), 0);
    assert_eq!(h.handle.http_url(), format!("http://{}", h.addr));
    assert_eq!(h.handle.ws_url(), format!("ws://{}", h.addr));
    let version = h.ok("web3_clientVersion", json!([])).await;
    assert!(version.as_str().unwrap().starts_with("artex/v"), "{version}");

    h.handle.stop();
    h.handle.stop(); // idempotent
    let addr = h.addr;
    tokio::time::timeout(Duration::from_secs(10), h.handle.stopped()).await.unwrap();
    assert!(tokio::net::TcpStream::connect(addr).await.is_err(), "still accepting");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejects_misconfiguration() {
    let chain = chain();
    let deps = || artex_rpc::RpcDeps {
        storage: chain.store.clone(),
        pool: std::sync::Arc::new(MockPool::default()),
        executor: std::sync::Arc::new(MockExecutor::default()),
    };
    let mut config = artex_rpc::RpcConfig::new(1);
    config.listen_addr = "127.0.0.1:0".parse().unwrap();
    let err = artex_rpc::RpcServer::start(config.clone(), deps()).await.unwrap_err();
    assert!(matches!(
        err,
        artex_rpc::RpcServerError::ChainIdMismatch { configured: 1, stored: CHAIN }
    ));

    config.chain_id = CHAIN;
    config.cors_allowed_origins = vec!["bad\norigin".into()];
    let err = artex_rpc::RpcServer::start(config.clone(), deps()).await.unwrap_err();
    assert!(matches!(err, artex_rpc::RpcServerError::Config(_)), "{err}");

    config.cors_allowed_origins.clear();
    config.max_request_size = 0;
    assert!(artex_rpc::RpcServer::start(config, deps()).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn constant_and_head_methods() {
    let h = start().await;
    assert_eq!(h.ok("net_version", json!([])).await, "7777");
    assert_eq!(h.ok("net_listening", json!([])).await, true);
    assert_eq!(h.ok("eth_chainId", json!([])).await, "0x1e61");
    assert_eq!(h.ok("eth_syncing", json!([])).await, false);
    assert_eq!(h.ok("eth_accounts", json!([])).await, json!([]));
    assert_eq!(h.ok("eth_blockNumber", json!([])).await, "0x3");
    assert_eq!(h.ok("web3_sha3", json!(["0x"])).await, h256(&keccak256([])));
    assert_eq!(h.ok("eth_maxPriorityFeePerGas", json!([])).await, "0x3b9aca00");
    let head = h.chain.store.head().unwrap();
    let price = u128::from(next_base_fee(&head)) + GWEI;
    assert_eq!(h.ok("eth_gasPrice", json!([])).await, qty(price));
    assert_eq!(h.err("eth_mine", json!([])).await.0, -32601);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn state_queries_serve_latest_state_only() {
    let h = start().await;
    let alice = addr(&alice().address());
    let balance = qty(97 * 10u128.pow(18));
    let head_hash = h256(&h.chain.blocks[3].hash());
    for block in [
        json!("latest"),
        json!("pending"),
        json!("safe"),
        json!("finalized"),
        json!("0x3"),
        json!(3),
        json!({"blockHash": head_hash}),
        json!({"blockNumber": "0x3"}),
    ] {
        assert_eq!(h.ok("eth_getBalance", json!([alice, block])).await, balance, "{block}");
    }
    assert_eq!(h.ok("eth_getBalance", json!([alice])).await, balance, "block defaults to latest");
    // Block 2 has the same state root as the head (block 3 is empty).
    assert_eq!(h.ok("eth_getBalance", json!([alice, "0x2"])).await, balance);

    let (code, msg, _) = h.err("eth_getBalance", json!([alice, "0x1"])).await;
    assert_eq!(code, SERVER_ERROR);
    assert!(msg.contains("historical state"), "{msg}");
    assert!(h.err("eth_getBalance", json!([alice, "earliest"])).await.1.contains("historical"));
    let b1 = h256(&h.chain.blocks[1].hash());
    assert!(h.err("eth_getCode", json!([alice, {"blockHash": b1}])).await.1.contains("historical"));
    let (code, msg, _) = h.err("eth_getBalance", json!([alice, "0x10"])).await;
    assert_eq!((code, msg.as_str()), (SERVER_ERROR, "header not found"));
    let unknown = h256(&B256::repeat_byte(7));
    assert_eq!(h.err("eth_getBalance", json!([alice, unknown])).await.1, "header not found");

    assert_eq!(h.ok("eth_getBalance", json!([addr(&bob()), "latest"])).await, "0xde0b6b3a7640000");
    let nobody = addr(&Address::repeat_byte(0x42));
    assert_eq!(h.ok("eth_getBalance", json!([nobody, "latest"])).await, "0x0");
    assert_eq!(h.ok("eth_getTransactionCount", json!([alice, "latest"])).await, "0x4");
    assert_eq!(h.ok("eth_getTransactionCount", json!([alice, "pending"])).await, "0x4");
    assert_eq!(h.ok("eth_getTransactionCount", json!([nobody, "latest"])).await, "0x0");

    let contract = addr(&h.chain.contract);
    assert_eq!(h.ok("eth_getCode", json!([contract, "latest"])).await, hex(&h.chain.code));
    assert_eq!(h.ok("eth_getCode", json!([alice, "latest"])).await, "0x");
    assert_eq!(h.ok("eth_getCode", json!([nobody, "latest"])).await, "0x");
    let slot_value = format!("0x{:064x}", 42);
    assert_eq!(h.ok("eth_getStorageAt", json!([contract, "0x1", "latest"])).await, slot_value);
    let padded = format!("0x{:064x}", 1);
    assert_eq!(h.ok("eth_getStorageAt", json!([contract, padded, "latest"])).await, slot_value);
    assert_eq!(
        h.ok("eth_getStorageAt", json!([contract, "0x0", "latest"])).await,
        format!("0x{}", "0".repeat(64))
    );

    for bad in [json!(["0x1234", "latest"]), json!([]), json!([alice, "soon"]), json!([5])] {
        assert_eq!(h.err("eth_getBalance", bad.clone()).await.0, INVALID_PARAMS, "{bad}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocks_have_the_ethereum_shape() {
    let h = start().await;
    let b3 = &h.chain.blocks[3];
    let block = h.ok("eth_getBlockByNumber", json!(["latest", false])).await;
    let keys = [
        "hash",
        "parentHash",
        "sha3Uncles",
        "miner",
        "stateRoot",
        "transactionsRoot",
        "receiptsRoot",
        "logsBloom",
        "difficulty",
        "totalDifficulty",
        "number",
        "gasLimit",
        "gasUsed",
        "timestamp",
        "extraData",
        "mixHash",
        "nonce",
        "baseFeePerGas",
        "size",
        "transactions",
        "uncles",
        "timestampMs",
        "validatorsHash",
    ];
    for k in keys {
        assert!(block.get(k).is_some(), "missing {k}: {block}");
    }
    assert_eq!(block.as_object().unwrap().len(), keys.len(), "unexpected fields: {block}");
    assert_eq!(block["number"], "0x3");
    assert_eq!(block["hash"], h256(&b3.hash()));
    assert_eq!(block["parentHash"], h256(&h.chain.blocks[2].hash()));
    assert_eq!(block["miner"], addr(&validator().address()));
    assert_eq!(block["difficulty"], "0x0");
    assert_eq!(block["totalDifficulty"], "0x0");
    assert_eq!(block["nonce"], "0x0000000000000000");
    assert_eq!(block["mixHash"], h256(&B256::ZERO));
    assert_eq!(
        block["sha3Uncles"],
        "0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347"
    );
    assert_eq!(block["uncles"], json!([]));
    assert_eq!(block["transactions"], json!([]));
    assert_eq!(block["size"], qty(b3.encode_bytes().len() as u128));
    assert_eq!(block["gasUsed"], "0x0");
    assert_eq!(block["gasLimit"], qty(30_000_000));
    assert_eq!(block["baseFeePerGas"], qty(u128::from(b3.header.base_fee_per_gas)));
    assert_eq!(block["timestamp"], qty(u128::from(b3.header.timestamp_ms / 1000)));
    assert_eq!(block["timestampMs"], qty(u128::from(b3.header.timestamp_ms)));
    assert_eq!(block["extraData"], "0x");
    assert_eq!(block["logsBloom"], format!("0x{}", "0".repeat(512)));
    assert_eq!(block["stateRoot"], h256(&b3.header.state_root));
    for tag in ["safe", "finalized", "pending"] {
        assert_eq!(h.ok("eth_getBlockByNumber", json!([tag, false])).await["number"], "0x3");
    }

    let tx_hashes: Vec<String> = h.chain.txs[1..].iter().map(|t| h256(&t.hash())).collect();
    let b2 = h.ok("eth_getBlockByNumber", json!(["0x2", false])).await;
    assert_eq!(b2["transactions"], json!(tx_hashes));
    assert_eq!(b2["gasUsed"], qty(111_000));

    let full = h.ok("eth_getBlockByNumber", json!(["0x2", true])).await;
    let create = &full["transactions"][0];
    assert_eq!(create["type"], "0x50");
    assert_eq!(create["hash"], tx_hashes[0]);
    assert_eq!(create["from"], addr(&alice().address()));
    assert_eq!(create["to"], Value::Null);
    assert_eq!(create["nonce"], "0x1");
    assert_eq!(create["gas"], qty(200_000));
    assert_eq!(create["value"], "0x0");
    assert_eq!(create["input"], hex(&h.chain.code));
    assert_eq!(create["chainId"], "0x1e61");
    assert_eq!(create["blockHash"], h256(&h.chain.blocks[2].hash()));
    assert_eq!(create["blockNumber"], "0x2");
    assert_eq!(create["transactionIndex"], "0x0");
    assert_eq!(create["maxFeePerGas"], qty(2 * GWEI));
    assert_eq!(create["maxPriorityFeePerGas"], qty(GWEI / 2));
    assert_eq!(create["gasPrice"], qty(GWEI + GWEI / 2), "base fee + tip");
    assert_eq!(create["pqSignature"].as_str().unwrap().len(), 2 + 2 * artex_crypto::SIGNATURE_LEN);
    assert!(create.get("pqPublicKey").is_none(), "key not attached: {create}");
    assert_eq!(
        (&create["v"], &create["r"], &create["s"]),
        (&json!("0x0"), &json!("0x0"), &json!("0x0"))
    );
    assert_eq!(full["transactions"][2]["transactionIndex"], "0x2");

    let genesis = h.ok("eth_getBlockByNumber", json!(["earliest", false])).await;
    assert_eq!(genesis["number"], "0x0");
    assert_eq!(genesis["miner"], addr(&Address::ZERO));
    assert_eq!(h.ok("eth_getBlockByNumber", json!(["0x99", false])).await, Value::Null);
    let b1_hash = h256(&h.chain.blocks[1].hash());
    assert_eq!(h.ok("eth_getBlockByHash", json!([b1_hash, false])).await["number"], "0x1");
    let unknown = h256(&B256::repeat_byte(9));
    assert_eq!(h.ok("eth_getBlockByHash", json!([unknown, true])).await, Value::Null);

    assert_eq!(h.ok("eth_getBlockTransactionCountByNumber", json!(["0x2"])).await, "0x3");
    assert_eq!(h.ok("eth_getBlockTransactionCountByNumber", json!(["latest"])).await, "0x0");
    assert_eq!(h.ok("eth_getBlockTransactionCountByHash", json!([b1_hash])).await, "0x1");
    assert_eq!(h.ok("eth_getBlockTransactionCountByNumber", json!(["0x99"])).await, Value::Null);
    assert_eq!(h.ok("eth_getBlockTransactionCountByHash", json!([unknown])).await, Value::Null);

    for bad in [json!(["0xzz", false]), json!([]), json!(["latest", "yes"]), json!([{}, false])] {
        assert_eq!(h.err("eth_getBlockByNumber", bad.clone()).await.0, INVALID_PARAMS, "{bad}");
    }
    assert_eq!(h.err("eth_getBlockByHash", json!(["0x1234", false])).await.0, INVALID_PARAMS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transactions_and_receipts() {
    let h = start().await;
    let txs = &h.chain.txs;
    let hash = |i: usize| h256(&txs[i].hash());
    let b2 = h256(&h.chain.blocks[2].hash());

    let tx0 = h.ok("eth_getTransactionByHash", json!([hash(0)])).await;
    assert_eq!(
        tx0["pqPublicKey"],
        hex(alice().public_key().as_bytes()),
        "first tx carries the key"
    );
    assert_eq!(tx0["to"], addr(&bob()));
    assert_eq!(tx0["value"], "0xde0b6b3a7640000");
    assert_eq!(tx0["blockNumber"], "0x1");
    assert_eq!(tx0["transactionIndex"], "0x0");
    assert_eq!(tx0["hash"], hash(0));
    assert_eq!(
        h.ok("eth_getTransactionByBlockNumberAndIndex", json!(["0x2", "0x1"])).await["hash"],
        hash(2)
    );
    assert_eq!(
        h.ok("eth_getTransactionByBlockHashAndIndex", json!([b2, "0x2"])).await["hash"],
        hash(3)
    );
    assert_eq!(
        h.ok("eth_getTransactionByBlockNumberAndIndex", json!(["0x2", "0x3"])).await,
        Value::Null
    );
    assert_eq!(
        h.ok("eth_getTransactionByBlockNumberAndIndex", json!(["0x9", "0x0"])).await,
        Value::Null
    );
    assert_eq!(
        h.ok("eth_getRawTransactionByHash", json!([hash(0)])).await,
        hex(&txs[0].encode_bytes())
    );
    let unknown = h256(&B256::repeat_byte(5));
    assert_eq!(h.ok("eth_getTransactionByHash", json!([unknown])).await, Value::Null);
    assert_eq!(h.ok("eth_getRawTransactionByHash", json!([unknown])).await, Value::Null);
    assert_eq!(h.ok("eth_getTransactionReceipt", json!([unknown])).await, Value::Null);

    // The contract creation.
    let r1 = h.ok("eth_getTransactionReceipt", json!([hash(1)])).await;
    assert_eq!(r1["contractAddress"], addr(&alice().address().create(1)));
    assert_eq!(r1["contractAddress"], addr(&h.chain.contract));
    assert_eq!(r1["to"], Value::Null);
    assert_eq!(r1["from"], addr(&alice().address()));
    assert_eq!(r1["status"], "0x1");
    assert_eq!(r1["type"], "0x50");
    assert_eq!(r1["gasUsed"], qty(60_000));
    assert_eq!(r1["cumulativeGasUsed"], qty(60_000));
    assert_eq!(r1["effectiveGasPrice"], qty(GWEI + GWEI / 2));
    assert_eq!(r1["blockHash"], b2);
    assert_eq!(r1["blockNumber"], "0x2");
    assert_eq!(r1["transactionIndex"], "0x0");
    assert_eq!(r1["transactionHash"], hash(1));
    assert_eq!(r1["logs"][0]["logIndex"], "0x0");
    assert_ne!(r1["logsBloom"], format!("0x{}", "0".repeat(512)));

    // Gas used is the difference of cumulative gas; log indexes are per block.
    let r2 = h.ok("eth_getTransactionReceipt", json!([hash(2)])).await;
    assert_eq!(r2["gasUsed"], qty(30_000));
    assert_eq!(r2["cumulativeGasUsed"], qty(90_000));
    assert_eq!(r2["contractAddress"], Value::Null);
    assert_eq!(r2["to"], addr(&h.chain.contract));
    assert_eq!(r2["transactionIndex"], "0x1");
    let logs = r2["logs"].as_array().unwrap();
    assert_eq!(logs.len(), 2);
    assert_eq!(logs[0]["logIndex"], "0x1");
    assert_eq!(logs[1]["logIndex"], "0x2");
    assert_eq!(logs[0]["transactionHash"], hash(2));
    assert_eq!(logs[0]["transactionIndex"], "0x1");
    assert_eq!(logs[0]["address"], addr(&c1()));
    assert_eq!(logs[0]["topics"], json!([h256(&topic(TC)), h256(&topic(TB))]));
    assert_eq!(logs[0]["data"], "0x0203");
    assert_eq!(logs[0]["removed"], false);

    let r3 = h.ok("eth_getTransactionReceipt", json!([hash(3)])).await;
    assert_eq!(r3["status"], "0x0");
    assert_eq!(r3["gasUsed"], qty(21_000));
    assert_eq!(r3["logs"], json!([]));

    let r0 = h.ok("eth_getTransactionReceipt", json!([hash(0)])).await;
    assert_eq!(r0["gasUsed"], qty(21_000));
    assert_eq!(r0["blockNumber"], "0x1");

    let all = h.ok("eth_getBlockReceipts", json!(["0x2"])).await;
    assert_eq!(all, json!([r1, r2, r3]));
    assert_eq!(h.ok("eth_getBlockReceipts", json!(["latest"])).await, json!([]));
    assert_eq!(h.ok("eth_getBlockReceipts", json!(["0x99"])).await, Value::Null);
    assert_eq!(h.err("eth_getTransactionReceipt", json!(["0x12"])).await.0, INVALID_PARAMS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn send_raw_transaction_validates_and_inserts() {
    let h = start().await;
    let tx = alice_tx(4, TxKind::Call(bob()), b"hi", false);
    let raw = hex(&tx.encode_bytes());
    let tx_hash = h256(&tx.hash());
    assert_eq!(h.ok("eth_sendRawTransaction", json!([raw])).await, tx_hash);
    assert!(h.pool.get(&tx.hash()).is_some());

    let pending = h.ok("eth_getTransactionByHash", json!([tx_hash])).await;
    assert_eq!(pending["blockHash"], Value::Null);
    assert_eq!(pending["blockNumber"], Value::Null);
    assert_eq!(pending["transactionIndex"], Value::Null);
    assert_eq!(pending["gasPrice"], pending["maxFeePerGas"]);
    assert_eq!(pending["input"], "0x6869");
    assert_eq!(h.ok("eth_getRawTransactionByHash", json!([tx_hash])).await, raw);
    // "pending" counts the pooled transaction; "latest" does not.
    let alice_addr = addr(&alice().address());
    assert_eq!(h.ok("eth_getTransactionCount", json!([alice_addr, "pending"])).await, "0x5");
    assert_eq!(h.ok("eth_getTransactionCount", json!([alice_addr, "latest"])).await, "0x4");

    let (code, msg, _) = h.err("eth_sendRawTransaction", json!([raw])).await;
    assert_eq!((code, msg.as_str()), (SERVER_ERROR, "already known"));

    // Garbage, truncated and forged envelopes never reach the pool.
    let bytes = tx.encode_bytes();
    let mut wrong_type = bytes.clone();
    wrong_type[0] = 0x02;
    let mut trailing = bytes.clone();
    trailing.push(0);
    for bad in [
        json!(["0x"]),
        json!(["0x1234"]),
        json!(["0xzz"]),
        json!(["50"]),
        json!([5]),
        json!([]),
        json!([hex(&bytes[..bytes.len() - 1])]),
        json!([hex(&bytes[..10])]),
        json!([hex(&trailing)]),
        json!([hex(&wrong_type)]),
        json!([hex(&[PQ_TX_TYPE])]),
        json!([hex(&[PQ_TX_TYPE, 0xc0])]),
    ] {
        let (code, _, _) = h.err("eth_sendRawTransaction", bad.clone()).await;
        assert_eq!(code, INVALID_PARAMS, "{bad}");
    }
    assert_eq!(h.pool.txs.lock().unwrap().len(), 1);

    let other_chain = Transaction { chain_id: 1, ..tx.tx.clone() }.sign(&alice(), false).unwrap();
    let (code, msg, _) =
        h.err("eth_sendRawTransaction", json!([hex(&other_chain.encode_bytes())])).await;
    assert_eq!(code, SERVER_ERROR);
    assert!(msg.contains("invalid chain id"), "{msg}");

    let mut huge = vec![PQ_TX_TYPE];
    huge.resize(artex_primitives::MAX_TX_SIZE_BYTES + 1, 0);
    let (code, msg, _) = h.err("eth_sendRawTransaction", json!([hex(&huge)])).await;
    assert_eq!(code, SERVER_ERROR);
    assert!(msg.contains("oversized"), "{msg}");

    let fresh = hex(&alice_tx(5, TxKind::Call(bob()), b"", false).encode_bytes());
    for (e, expected) in [
        (PoolError::ReplacementUnderpriced, "replacement transaction underpriced"),
        (PoolError::Full, "txpool is full"),
        (PoolError::Invalid("nonce too low".into()), "invalid transaction: nonce too low"),
    ] {
        *h.pool.reject.lock().unwrap() = Some(e);
        let (code, msg, _) = h.err("eth_sendRawTransaction", json!([fresh])).await;
        assert_eq!((code, msg.as_str()), (SERVER_ERROR, expected));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eth_call_runs_on_latest_state() {
    let h = start().await;
    let alice = addr(&alice().address());
    let to = addr(&c1());
    let expected = |number: u64| {
        let mut out = number.to_be_bytes().to_vec();
        out.extend_from_slice(&(ONE_COIN * U256::from(97u64)).to_be_bytes::<32>());
        out.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        hex(&out)
    };
    let call = json!({"from": alice, "to": to, "data": "0xdeadbeef"});
    assert_eq!(h.ok("eth_call", json!([call, "latest"])).await, expected(3));
    assert_eq!(h.ok("eth_call", json!([call])).await, expected(3));
    assert_eq!(h.ok("eth_call", json!([call, "pending"])).await, expected(4), "next block env");
    let with_input = json!({"from": alice, "to": to, "input": "0xdeadbeef", "gas": "0x100000"});
    assert_eq!(h.ok("eth_call", json!([with_input, "latest"])).await, expected(3));

    let (code, msg, data) = h.err("eth_call", json!([{"to": addr(&reverter())}, "latest"])).await;
    assert_eq!(code, EXECUTION_REVERTED);
    assert_eq!(msg, "execution reverted: nope");
    assert_eq!(data, hex(&error_string("nope")));

    let (code, msg, _) = h.err("eth_call", json!([call, "0x1"])).await;
    assert_eq!(code, SERVER_ERROR);
    assert!(msg.contains("historical"), "{msg}");

    let differ = json!({"to": to, "data": "0x01", "input": "0x02"});
    assert_eq!(h.err("eth_call", json!([differ, "latest"])).await.0, INVALID_PARAMS);
    let both = json!({"to": to, "gasPrice": "0x1", "maxFeePerGas": "0x1"});
    assert_eq!(h.err("eth_call", json!([both, "latest"])).await.0, INVALID_PARAMS);
    let low_fee = json!({"to": to, "maxFeePerGas": "0x1"});
    assert!(h.err("eth_call", json!([low_fee, "latest"])).await.1.contains("base fee"));
    let overrides = json!([call, "latest", {alice.clone(): {"balance": "0x1"}}]);
    assert_eq!(h.err("eth_call", overrides).await.0, INVALID_PARAMS);
    assert_eq!(h.err("eth_call", json!([{"to": "0x12"}])).await.0, INVALID_PARAMS);
    // Not enough gas for the mock's needs: a failure without revert data.
    let (code, msg, _) = h.err("eth_call", json!([{"to": to, "gas": "0x1"}])).await;
    assert_eq!((code, msg.as_str()), (SERVER_ERROR, "execution reverted"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn estimate_gas_binary_search() {
    let h = start().await;
    // Needs a 60 000 limit although it reports 45 000 used.
    h.executor.calls.store(0, Ordering::SeqCst);
    let est = h.ok("eth_estimateGas", json!([{"to": addr(&hungry())}])).await;
    assert_eq!(est, qty(60_000));
    let calls = h.executor.calls.load(Ordering::SeqCst);
    assert!((3..=40).contains(&calls), "{calls} executor calls");

    let plain = json!({"from": addr(&alice().address()), "to": addr(&c1()), "data": "0x01020304"});
    assert_eq!(h.ok("eth_estimateGas", json!([plain, "latest"])).await, qty(21_064));
    assert_eq!(h.ok("eth_estimateGas", json!([plain, "pending"])).await, qty(21_064));

    let (code, msg, data) = h.err("eth_estimateGas", json!([{"to": addr(&reverter())}])).await;
    assert_eq!((code, msg.as_str()), (EXECUTION_REVERTED, "execution reverted: nope"));
    assert_eq!(data, hex(&error_string("nope")));

    // The caller's own gas limit caps the search.
    let capped = json!({"to": addr(&hungry()), "gas": qty(50_000)});
    let (code, msg, _) = h.err("eth_estimateGas", json!([capped])).await;
    assert_eq!(code, SERVER_ERROR);
    assert!(msg.contains("gas required exceeds allowance (50000)"), "{msg}");

    // Bob (1 coin) at 10^14 wei per gas affords only 10 000 gas.
    let poor =
        json!({"from": addr(&bob()), "to": addr(&hungry()), "gasPrice": qty(10u128.pow(14))});
    let (code, msg, _) = h.err("eth_estimateGas", json!([poor])).await;
    assert_eq!(code, SERVER_ERROR);
    assert!(msg.contains("intrinsic gas too low"), "{msg}");
    let broke = json!({"from": addr(&bob()), "to": addr(&c1()), "value": qty(10u128.pow(19)), "gasPrice": "0x1"});
    assert!(h.err("eth_estimateGas", json!([broke])).await.1.contains("insufficient funds"));
    assert!(h.err("eth_estimateGas", json!([plain, "0x1"])).await.1.contains("historical"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_logs_filter_semantics() {
    let h = start().await;
    let logs = |filter: Value| {
        let h = &h;
        async move {
            let result = h.ok("eth_getLogs", json!([filter])).await;
            result.as_array().unwrap().clone()
        }
    };
    let positions = |logs: &[Value]| -> Vec<(String, String)> {
        logs.iter()
            .map(|l| {
                (l["blockNumber"].as_str().unwrap().into(), l["logIndex"].as_str().unwrap().into())
            })
            .collect()
    };
    let p = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs.iter().map(|(b, i)| (b.to_string(), i.to_string())).collect()
    };
    let all = p(&[("0x1", "0x0"), ("0x2", "0x0"), ("0x2", "0x1"), ("0x2", "0x2")]);
    let (ta, tb, tc) = (h256(&topic(TA)), h256(&topic(TB)), h256(&topic(TC)));

    let everything = logs(json!({"fromBlock": "earliest"})).await;
    assert_eq!(positions(&everything), all);
    let first = &everything[0];
    assert_eq!(first["address"], addr(&c1()));
    assert_eq!(first["topics"], json!([ta, tb]));
    assert_eq!(first["data"], "0x01");
    assert_eq!(first["blockHash"], h256(&h.chain.blocks[1].hash()));
    assert_eq!(first["transactionHash"], h256(&h.chain.txs[0].hash()));
    assert_eq!(first["transactionIndex"], "0x0");
    assert_eq!(first["removed"], false);
    assert_eq!(
        first["blockTimestamp"],
        qty(u128::from(h.chain.blocks[1].header.timestamp_ms / 1000))
    );
    assert_eq!(everything[3]["transactionIndex"], "0x1");

    assert_eq!(logs(json!({})).await, Vec::<Value>::new(), "defaults to latest (empty block)");
    let c1_logs = p(&[("0x1", "0x0"), ("0x2", "0x1")]);
    assert_eq!(
        positions(&logs(json!({"fromBlock": "0x0", "address": addr(&c1())})).await),
        c1_logs
    );
    let both =
        json!({"fromBlock": "0x0", "toBlock": "latest", "address": [addr(&c1()), addr(&c2())]});
    assert_eq!(positions(&logs(both).await), all);
    let ta_first = p(&[("0x1", "0x0"), ("0x2", "0x0")]);
    assert_eq!(positions(&logs(json!({"fromBlock": "0x0", "topics": [ta]})).await), ta_first);
    let tb_second = p(&[("0x1", "0x0"), ("0x2", "0x1")]);
    assert_eq!(
        positions(&logs(json!({"fromBlock": "0x0", "topics": [null, tb]})).await),
        tb_second
    );
    let either = p(&[("0x1", "0x0"), ("0x2", "0x0"), ("0x2", "0x1")]);
    assert_eq!(positions(&logs(json!({"fromBlock": "0x0", "topics": [[ta, tc]]})).await), either);
    assert_eq!(positions(&logs(json!({"fromBlock": "0x0", "topics": [[ta, null]]})).await), either);
    assert_eq!(positions(&logs(json!({"fromBlock": "0x0", "topics": [null]})).await), either);
    let and = json!({"fromBlock": "0x0", "address": addr(&c2()), "topics": [ta]});
    assert_eq!(positions(&logs(and).await), p(&[("0x2", "0x0")]));
    let none = json!({"fromBlock": "0x0", "address": addr(&c2()), "topics": [tb]});
    assert!(logs(none).await.is_empty());

    let b2 = h256(&h.chain.blocks[2].hash());
    let by_hash = logs(json!({"blockHash": b2})).await;
    assert_eq!(positions(&by_hash), p(&[("0x2", "0x0"), ("0x2", "0x1"), ("0x2", "0x2")]));
    let range = logs(json!({"fromBlock": "0x2", "toBlock": "0x2"})).await;
    assert_eq!(range, by_hash);
    assert!(logs(json!({"fromBlock": "0x10", "toBlock": "0x20"})).await.is_empty(), "past head");

    let unknown = h256(&B256::repeat_byte(3));
    assert_eq!(h.err("eth_getLogs", json!([{"blockHash": unknown}])).await.1, "unknown block");
    for bad in [
        json!([{"blockHash": b2, "fromBlock": "0x1"}]),
        json!([{"fromBlock": "0x3", "toBlock": "0x1"}]),
        json!([{"topics": [ta, ta, ta, ta, ta]}]),
        json!([{"address": "0xc1"}]),
        json!([{"topics": [[5]]}]),
        json!(["latest"]),
        json!([]),
    ] {
        assert_eq!(h.err("eth_getLogs", bad.clone()).await.0, INVALID_PARAMS, "{bad}");
    }

    // Bloom pre-filter: blocks whose bloom cannot match are never loaded.
    h.storage.reset();
    let absent = json!({"fromBlock": "earliest", "address": addr(&Address::repeat_byte(0xdd))});
    assert!(logs(absent).await.is_empty());
    assert_eq!((h.storage.blocks(), h.storage.receipts()), (0, 0));
    h.storage.reset();
    logs(json!({"fromBlock": "earliest", "address": addr(&c1())})).await;
    assert_eq!(h.storage.blocks(), 2, "only blocks 1 and 2 match the bloom");
    assert_eq!(h.storage.receipts(), 2, "one receipts read per matching block");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_logs_limits() {
    let h = start_with(|c| {
        c.max_logs_block_range = 2;
        c.max_logs = 3;
    })
    .await;
    let (code, msg, _) = h.err("eth_getLogs", json!([{"fromBlock": "earliest"}])).await;
    assert_eq!(code, LIMIT_EXCEEDED);
    assert!(msg.contains("max block range 2"), "{msg}");
    let ok = h.ok("eth_getLogs", json!([{"fromBlock": "0x2"}])).await;
    assert_eq!(ok.as_array().unwrap().len(), 3);
    let (code, msg, _) =
        h.err("eth_getLogs", json!([{"fromBlock": "0x1", "toBlock": "0x2"}])).await;
    assert_eq!(code, LIMIT_EXCEEDED);
    assert!(msg.contains("more than 3"), "{msg}");
    // A block range beyond the head is clamped before the cap applies.
    let ok = h.ok("eth_getLogs", json!([{"fromBlock": "0x2", "toBlock": "0xffffffff"}])).await;
    assert_eq!(ok.as_array().unwrap().len(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fee_history() {
    let h = start().await;
    let fh = h.ok("eth_feeHistory", json!(["0x2", "latest", [25, 75]])).await;
    assert_eq!(fh["oldestBlock"], "0x2");
    let base = qty(u128::from(h.chain.blocks[3].header.base_fee_per_gas));
    assert_eq!(fh["baseFeePerGas"].as_array().unwrap().len(), 3);
    assert_eq!(fh["baseFeePerGas"][1], base);
    let ratio = fh["gasUsedRatio"].as_array().unwrap();
    assert!((ratio[0].as_f64().unwrap() - 111_000.0 / 30_000_000.0).abs() < 1e-12);
    assert_eq!(ratio[1], 0.0);
    let tip = qty(GWEI / 2);
    assert_eq!(fh["reward"], json!([[tip, tip], ["0x0", "0x0"]]));

    let fh = h.ok("eth_feeHistory", json!([16, "0x1"])).await;
    assert_eq!(fh["oldestBlock"], "0x0");
    assert_eq!(fh["baseFeePerGas"].as_array().unwrap().len(), 3);
    assert!(fh.get("reward").is_none());
    let next = next_base_fee(&h.chain.blocks[1].header);
    assert_eq!(fh["baseFeePerGas"][2], qty(u128::from(next)));

    for bad in [json!(["0x2", "latest", [80, 20]]), json!(["0x2", "latest", [101]]), json!(["0x2"])]
    {
        assert_eq!(h.err("eth_feeHistory", bad.clone()).await.0, INVALID_PARAMS, "{bad}");
    }
    assert_eq!(h.err("eth_feeHistory", json!(["0x2", "0x99"])).await.1, "header not found");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn artex_methods() {
    let h = start().await;
    let key = h.ok("artex_getPublicKey", json!([addr(&alice().address())])).await;
    assert_eq!(key, hex(alice().public_key().as_bytes()));
    assert_eq!(h.ok("artex_getPublicKey", json!([addr(&bob()), "latest"])).await, Value::Null);
    assert!(
        h.err("artex_getPublicKey", json!([addr(&bob()), "0x1"])).await.1.contains("historical")
    );

    let cert = h.ok("artex_getCertificate", json!(["0x1"])).await;
    assert_eq!(cert["height"], "0x1");
    assert_eq!(cert["round"], "0x0");
    assert_eq!(cert["blockHash"], h256(&h.chain.blocks[1].hash()));
    assert_eq!(cert["signatures"][0]["validatorIndex"], "0x0");
    let sig = cert["signatures"][0]["signature"].as_str().unwrap();
    assert_eq!(sig.len(), 2 + 2 * artex_crypto::SIGNATURE_LEN);
    assert_eq!(h.ok("artex_getCertificate", json!(["latest"])).await["height"], "0x3");
    let b2 = h256(&h.chain.blocks[2].hash());
    assert_eq!(h.ok("artex_getCertificate", json!([b2])).await["height"], "0x2");
    assert_eq!(h.ok("artex_getCertificate", json!(["earliest"])).await, Value::Null, "genesis");
    assert_eq!(h.ok("artex_getCertificate", json!(["0x99"])).await, Value::Null);
    assert_eq!(h.err("artex_getCertificate", json!([])).await.0, INVALID_PARAMS);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversize_requests_are_rejected() {
    let h = start_with(|c| c.max_request_size = 1024).await;
    let small = json!({"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []});
    let resp = http_post(h.addr, &small.to_string(), &[]).await;
    assert_eq!(resp.status, 200);
    let big = json!({
        "jsonrpc": "2.0", "id": 1, "method": "eth_sendRawTransaction",
        "params": [format!("0x{}", "ab".repeat(4096))]
    });
    let resp = http_post(h.addr, &big.to_string(), &[]).await;
    assert_eq!(resp.status, 413, "{}", resp.body);
    assert!(h.pool.txs.lock().unwrap().is_empty());
    // The server is still healthy.
    assert_eq!(h.ok("eth_chainId", json!([])).await, "0x1e61");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn batches_and_malformed_json() {
    let h = start_with(|c| c.max_batch_len = 2).await;
    let batch = json!([
        {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId", "params": []},
        {"jsonrpc": "2.0", "id": 2, "method": "eth_blockNumber", "params": []},
    ]);
    let resp: Value =
        serde_json::from_str(&http_post(h.addr, &batch.to_string(), &[]).await.body).unwrap();
    let mut results: Vec<_> =
        resp.as_array().unwrap().iter().map(|r| r["result"].clone()).collect();
    results.sort_by_key(|v| v.to_string());
    assert_eq!(results, vec![json!("0x1e61"), json!("0x3")]);

    let too_big = json!([
        {"jsonrpc": "2.0", "id": 1, "method": "eth_chainId"},
        {"jsonrpc": "2.0", "id": 2, "method": "eth_chainId"},
        {"jsonrpc": "2.0", "id": 3, "method": "eth_chainId"},
    ]);
    let resp: Value =
        serde_json::from_str(&http_post(h.addr, &too_big.to_string(), &[]).await.body).unwrap();
    assert!(resp["error"].is_object(), "{resp}");

    let resp: Value =
        serde_json::from_str(&http_post(h.addr, "{not json", &[]).await.body).unwrap();
    assert_eq!(resp["error"]["code"], -32700);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hostile_params_never_crash_the_server() {
    let h = start().await;
    let methods = [
        "eth_getBalance",
        "eth_getTransactionCount",
        "eth_getCode",
        "eth_getStorageAt",
        "eth_feeHistory",
        "eth_getBlockByNumber",
        "eth_getBlockByHash",
        "eth_getBlockTransactionCountByNumber",
        "eth_getBlockTransactionCountByHash",
        "eth_getBlockReceipts",
        "eth_getTransactionByHash",
        "eth_getTransactionByBlockNumberAndIndex",
        "eth_getTransactionByBlockHashAndIndex",
        "eth_getTransactionReceipt",
        "eth_sendRawTransaction",
        "eth_call",
        "eth_estimateGas",
        "eth_getLogs",
        "artex_getPublicKey",
        "artex_getCertificate",
        "web3_sha3",
    ];
    let deep = (0..200).fold(json!(0), |acc, _| json!([acc]));
    let garbage = [
        json!(null),
        json!({}),
        json!([null]),
        json!(["0x"]),
        json!([{}]),
        json!([[]]),
        json!(["0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"]),
        json!([-1, -1, -1]),
        json!([1e300, "latest"]),
        json!([{"fromBlock": "0x0", "toBlock": "0xffffffffffffffff"}]),
        json!([{"to": "0x0000000000000000000000000000000000000000", "gas": "0xffffffffffffffff"}]),
        json!(["0x0", "0xffffffffffffffff", [0, 100]]),
        json!(["\u{0000}\u{ffff}", true, false, "latest"]),
        deep,
    ];
    for method in methods {
        for params in &garbage {
            let resp = h.call(method, params.clone()).await;
            assert!(
                resp.get("result").is_some() || resp["error"].is_object(),
                "{method}({params}): {resp}"
            );
        }
    }
    assert_eq!(h.ok("eth_blockNumber", json!([])).await, "0x3");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cors_allow_list() {
    let origin = "https://explorer.example";
    let h = start_with(|c| c.cors_allowed_origins = vec![origin.into()]).await;
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "eth_chainId"}).to_string();
    let resp = http_post(h.addr, &body, &[("Origin", origin)]).await;
    assert!(
        resp.headers.contains(&format!("access-control-allow-origin: {origin}")),
        "{}",
        resp.headers
    );
    let resp = http_post(h.addr, &body, &[("Origin", "https://evil.example")]).await;
    assert!(!resp.headers.contains("access-control-allow-origin"), "{}", resp.headers);

    let plain = start().await;
    let resp = http_post(plain.addr, &body, &[("Origin", origin)]).await;
    assert_eq!(resp.status, 200);
    assert!(!resp.headers.contains("access-control-allow-origin"));

    let any = start_with(|c| c.cors_allowed_origins = vec!["*".into()]).await;
    let resp = http_post(any.addr, &body, &[("Origin", "https://anyone.example")]).await;
    assert!(resp.headers.contains("access-control-allow-origin: *"), "{}", resp.headers);
}

async fn next(sub: &mut Subscription<Value>) -> Value {
    tokio::time::timeout(Duration::from_secs(10), sub.next())
        .await
        .expect("no notification within 10 s")
        .expect("subscription closed")
        .expect("bad notification")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscriptions_deliver_new_heads_and_logs() {
    let h = start().await;
    let client =
        jsonrpsee_ws_client::WsClientBuilder::default().build(h.handle.ws_url()).await.unwrap();
    assert_eq!(client.request::<String, _>("eth_chainId", rpc_params![]).await.unwrap(), "0x1e61");

    let mut heads: Subscription<Value> = client
        .subscribe("eth_subscribe", rpc_params!["newHeads"], "eth_unsubscribe")
        .await
        .unwrap();
    let mut logs: Subscription<Value> = client
        .subscribe(
            "eth_subscribe",
            rpc_params!["logs", json!({"address": addr(&c1())})],
            "eth_unsubscribe",
        )
        .await
        .unwrap();
    match heads.kind() {
        jsonrpsee_core::client::SubscriptionKind::Subscription(id) => {
            let id = serde_json::to_value(id).unwrap();
            assert!(id.as_str().unwrap().starts_with("0x"), "{id}");
        }
        other => panic!("unexpected subscription kind {other:?}"),
    }
    assert!(
        client
            .subscribe::<Value, _>("eth_subscribe", rpc_params!["bogus"], "eth_unsubscribe")
            .await
            .is_err()
    );

    // Commit block 4 with one log of C1 and one of C2.
    let tx = alice_tx(4, TxKind::Call(c1()), b"", false);
    let receipt = Receipt {
        success: true,
        cumulative_gas_used: 25_000,
        logs: vec![log(c2(), &[topic(TA)], &[]), log(c1(), &[topic(TB)], &[7])],
    };
    let mut changes = StateChanges::default();
    changes.accounts.insert(alice().address(), account(5, ONE_COIN * U256::from(96u64)));
    let b4 = commit_block(&h.chain.store, vec![tx.clone()], vec![receipt], changes);

    let head = next(&mut heads).await;
    assert_eq!(head["number"], "0x4");
    assert_eq!(head["hash"], h256(&b4.hash()));
    assert_eq!(head["parentHash"], h256(&h.chain.blocks[3].hash()));
    assert!(head.get("transactions").is_none(), "a header, not a block");

    let log = next(&mut logs).await;
    assert_eq!(log["address"], addr(&c1()));
    assert_eq!(log["blockNumber"], "0x4");
    assert_eq!(log["logIndex"], "0x1");
    assert_eq!(log["transactionHash"], h256(&tx.hash()));
    assert_eq!(log["data"], "0x07");

    // Block 5 (empty) arrives as the next head; the C2 log never arrived.
    commit_block(&h.chain.store, vec![], vec![], StateChanges::default());
    assert_eq!(next(&mut heads).await["number"], "0x5");
    let nothing = tokio::time::timeout(Duration::from_millis(300), logs.next()).await;
    assert!(nothing.is_err(), "unexpected log notification: {nothing:?}");

    heads.unsubscribe().await.unwrap();
    logs.unsubscribe().await.unwrap();
    assert_eq!(client.request::<String, _>("eth_blockNumber", rpc_params![]).await.unwrap(), "0x5");
}
