//! Regression tests for denial-of-service issues found in a security review.
//! Each test failed before its fix.

#![allow(clippy::arithmetic_side_effects)] // test arithmetic on small known values
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test helpers outside #[test]

#[allow(dead_code)] // shared with tests/rpc.rs
mod support;

use alloy_primitives::{Address, B256, TxKind, U256};
use artex_interfaces::{StateChanges, StateStore};
use artex_primitives::{ONE_COIN, Receipt};
use artex_rpc::error::{INVALID_PARAMS, LIMIT_EXCEEDED};
use jsonrpsee_core::client::{Subscription, SubscriptionClientT};
use jsonrpsee_core::rpc_params;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Duration;
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

fn addr(a: &Address) -> String {
    hex(a.as_slice())
}

/// Open a WebSocket connection by hand, with a tiny receive buffer so the
/// kernel absorbs almost nothing of what the server sends.
async fn raw_ws(addr: SocketAddr) -> TcpStream {
    let socket = TcpSocket::new_v4().unwrap();
    socket.set_recv_buffer_size(4096).unwrap();
    let mut stream = socket.connect(addr).await.unwrap();
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        head.push(byte[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 101"), "{}", String::from_utf8_lossy(&head));
    stream
}

/// A masked client text frame (the zero mask leaves the payload as is).
fn ws_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0x81];
    match payload.len() {
        n if n < 126 => frame.push(0x80 | n as u8),
        n if n <= 0xffff => {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(n as u16).to_be_bytes());
        }
        n => {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(n as u64).to_be_bytes());
        }
    }
    frame.extend_from_slice(&[0; 4]);
    frame.extend_from_slice(payload);
    frame
}

/// Wait until `read` stops changing (or a deadline passes) and return it.
async fn settled(read: impl Fn() -> usize) -> usize {
    let mut last = read();
    let mut stable = 0;
    for _ in 0..200 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let now = read();
        if now == last {
            stable += 1;
            if stable >= 20 {
                break;
            }
        } else {
            stable = 0;
            last = now;
        }
    }
    last
}

/// A WebSocket client that sends requests but never reads the responses
/// must not make the server execute and buffer an unbounded number of them
/// (jsonrpsee's default allows 1024 calls in flight plus 1024 buffered
/// responses per connection, each up to `max_response_size`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ws_client_that_never_reads_cannot_pile_up_responses() {
    let h = start().await;
    let stream = raw_ws(h.addr).await;
    let (read_half, mut write_half) = stream.into_split();
    // About 12 KB of JSON per call (the block carries a public key and a
    // signature), so 1.2 MB per batch.
    let call = json!({"jsonrpc": "2.0", "id": 1, "method": "eth_getBlockByNumber", "params": ["0x1", true]});
    let batch = Value::Array(vec![call; 100]).to_string();
    let frame = ws_frame(batch.as_bytes());
    h.storage.reset();
    let writer = tokio::spawn(async move {
        for _ in 0..300 {
            if write_half.write_all(&frame).await.is_err() {
                break;
            }
        }
        write_half
    });
    let executed = settled(|| h.storage.blocks()).await;
    assert!(
        executed <= 8_000,
        "{executed} block reads executed for a client that reads nothing (of 30 000 requested)"
    );
    writer.abort();
    drop(read_half);
    // Other clients are still served.
    assert_eq!(h.ok("eth_chainId", json!([])).await, "0x1e61");
}

/// Calls that run the EVM go to a bounded pool: a flood of them cannot take
/// every thread of tokio's blocking pool (shared with the rest of the node).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn heavy_calls_run_with_bounded_concurrency() {
    let h = start().await;
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "eth_call",
        "params": [{"to": addr(&slow())}, "latest"]
    })
    .to_string();
    let target = h.addr;
    let flood = (0..80).map(|_| {
        let body = body.clone();
        async move { http_post(target, &body, &[]).await }
    });
    let responses = futures_join_all(flood).await;
    for r in &responses {
        let v: Value = serde_json::from_str(&r.body).unwrap();
        assert_eq!(v["result"], "0x", "{v}");
    }
    let max = h.executor.max_running.load(Ordering::SeqCst);
    assert!(max <= 32, "{max} EVM calls ran at the same time");
}

/// `futures::future::join_all` without the dependency.
async fn futures_join_all<F: std::future::Future + Send + 'static>(
    futures: impl Iterator<Item = F>,
) -> Vec<F::Output>
where
    F::Output: Send + 'static,
{
    let handles: Vec<_> = futures.map(tokio::spawn).collect();
    let mut out = Vec::with_capacity(handles.len());
    for handle in handles {
        out.push(handle.await.unwrap());
    }
    out
}

/// Log filters with huge address or topic lists are refused: every block of
/// the range (and every block seen by a subscription) would hash each entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn log_filters_with_huge_lists_are_refused() {
    let h = start().await;
    let addresses: Vec<String> =
        (0..1001u32).map(|i| addr(&Address::left_padding_from(&i.to_be_bytes()))).collect();
    let topics: Vec<String> =
        (0..1001u32).map(|i| hex(B256::left_padding_from(&i.to_be_bytes()).as_slice())).collect();
    let (code, _, _) =
        h.err("eth_getLogs", json!([{"fromBlock": "earliest", "address": addresses}])).await;
    assert_eq!(code, INVALID_PARAMS);
    let (code, _, _) =
        h.err("eth_getLogs", json!([{"fromBlock": "earliest", "topics": [topics]}])).await;
    assert_eq!(code, INVALID_PARAMS);
    // At the limit it still works.
    let ok: Vec<String> = addresses[..1000].to_vec();
    h.ok("eth_getLogs", json!([{"fromBlock": "earliest", "address": ok}])).await;

    let client =
        jsonrpsee_ws_client::WsClientBuilder::default().build(h.handle.ws_url()).await.unwrap();
    let sub = client
        .subscribe::<Value, _>(
            "eth_subscribe",
            rpc_params!["logs", json!({"address": addresses})],
            "eth_unsubscribe",
        )
        .await;
    assert!(sub.is_err(), "a logs subscription with 1001 addresses was accepted");
}

/// `eth_getLogs` never loads a block whose bloom is empty: it has no logs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_logs_skips_blocks_without_logs() {
    let h = start().await;
    // Block 4: a transaction without logs.
    let tx = alice_tx(4, TxKind::Call(bob()), b"", false);
    let receipt = Receipt { success: true, cumulative_gas_used: 21_000, logs: vec![] };
    let mut changes = StateChanges::default();
    changes.accounts.insert(alice().address(), account(5, ONE_COIN * U256::from(96u64)));
    commit_block(&h.chain.store, vec![tx], vec![receipt], changes);

    h.storage.reset();
    let logs = h.ok("eth_getLogs", json!([{"fromBlock": "earliest"}])).await;
    assert_eq!(logs.as_array().unwrap().len(), 4);
    // One block read and one receipts read per block with logs.
    assert_eq!((h.storage.blocks(), h.storage.receipts()), (2, 2), "only blocks 1 and 2 have logs");
}

/// `eth_getLogs` stops collecting once the result is larger than a response
/// may be, instead of building the whole (possibly gigabytes) result first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_logs_result_size_is_bounded_while_scanning() {
    let h = start_with(|c| c.max_response_size = 512 * 1024).await;
    // Blocks 4, 5 and 6, each with a 400 KB (in hex) log.
    commit_log_blocks(&h, 3, &vec![0xab; 200 * 1024]);
    h.storage.reset();
    let (code, msg, _) = h.err("eth_getLogs", json!([{"fromBlock": "0x4"}])).await;
    assert_eq!(code, LIMIT_EXCEEDED, "{msg}");
    assert!(h.storage.blocks() <= 2, "{} blocks scanned", h.storage.blocks());
    // A range that fits is still served.
    let one = h.ok("eth_getLogs", json!([{"fromBlock": "0x4", "toBlock": "0x4"}])).await;
    assert_eq!(one.as_array().unwrap().len(), 1);
}

/// Commit `count` blocks on top of the chain, each with one transaction of
/// Alice emitting one log of C1 with `data`.
fn commit_log_blocks(h: &Harness, count: u64, data: &[u8]) {
    let state = h.chain.store.latest_state().unwrap();
    let start = state.account(&alice().address()).unwrap().unwrap().nonce;
    for nonce in start..start + count {
        let tx = alice_tx(nonce, TxKind::Call(c1()), b"", false);
        let receipt = Receipt {
            success: true,
            cumulative_gas_used: 21_000,
            logs: vec![log(c1(), &[topic(TA)], data)],
        };
        let mut changes = StateChanges::default();
        changes
            .accounts
            .insert(alice().address(), account(nonce + 1, ONE_COIN * U256::from(90u64)));
        commit_block(&h.chain.store, vec![tx], vec![receipt], changes);
    }
}

/// A log query over expensive blocks gives up after its time budget instead
/// of keeping a thread (and a slot of the heavy lane) busy for minutes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_logs_scan_has_a_time_budget() {
    let h = start().await;
    commit_log_blocks(&h, 4, &[1]);
    // Six blocks with logs, 1.5 s each: 9 s of work.
    h.storage.block_delay_ms.store(1_500, Ordering::SeqCst);
    h.storage.reset();
    let (code, msg, _) = h.err("eth_getLogs", json!([{"fromBlock": "earliest"}])).await;
    assert_eq!(code, LIMIT_EXCEEDED, "{msg}");
    assert!(msg.contains("timeout"), "{msg}");
    assert!(h.storage.blocks() < 6, "{} blocks scanned", h.storage.blocks());
}

/// Many `logs` subscriptions read a new block and its receipts once, not
/// once per subscription.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn logs_subscriptions_share_block_reads() {
    let h = start().await;
    let client =
        jsonrpsee_ws_client::WsClientBuilder::default().build(h.handle.ws_url()).await.unwrap();
    let mut subs: Vec<Subscription<Value>> = Vec::new();
    for _ in 0..8 {
        subs.push(
            client
                .subscribe("eth_subscribe", rpc_params!["logs", json!({})], "eth_unsubscribe")
                .await
                .unwrap(),
        );
    }
    h.storage.reset();
    let tx = alice_tx(4, TxKind::Call(c1()), b"", false);
    let receipt = Receipt {
        success: true,
        cumulative_gas_used: 21_000,
        logs: vec![log(c1(), &[topic(TB)], &[7])],
    };
    let mut changes = StateChanges::default();
    changes.accounts.insert(alice().address(), account(5, ONE_COIN * U256::from(96u64)));
    commit_block(&h.chain.store, vec![tx], vec![receipt], changes);
    for sub in &mut subs {
        let log = tokio::time::timeout(Duration::from_secs(10), sub.next())
            .await
            .expect("no notification")
            .unwrap()
            .unwrap();
        assert_eq!(log["blockNumber"], "0x4");
        assert_eq!(log["data"], "0x07");
    }
    assert_eq!(
        (h.storage.blocks(), h.storage.receipts()),
        (1, 1),
        "8 subscriptions should share one read of the block"
    );
}
