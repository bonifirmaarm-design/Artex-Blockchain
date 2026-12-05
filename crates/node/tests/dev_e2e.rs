//! End to end: `artex-node dev` in process, driven over JSON-RPC by the
//! wallet library — a coin transfer, an ERC-20 deployment and a token
//! transfer, with receipts, balances and `eth_call` checked over RPC.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use artex_crypto::Keypair;
use artex_node::dev::{self, DevOptions};
use artex_primitives::{Address, B256, Bytes, ONE_COIN, U256};
use artex_wallet::rpc::CallArgs;
use artex_wallet::units::parse_coins;
use artex_wallet::{RpcClient, TxReceipt, TxRequest, abi, send_transaction, wait_for_receipt};
use std::time::Duration;

const TOKEN_INIT_CODE: &str = include_str!("../../execution/tests/fixtures/ArtexToken.hex");
const RECEIPT_TIMEOUT: Duration = Duration::from_secs(30);

fn send(client: &RpcClient, key: &Keypair, req: &TxRequest) -> (B256, TxReceipt) {
    let hash = send_transaction(client, key, req).unwrap();
    let receipt = wait_for_receipt(client, hash, RECEIPT_TIMEOUT).unwrap();
    assert_eq!(receipt.transaction_hash, hash);
    (hash, receipt)
}

fn token_balance(client: &RpcClient, token: Address, owner: Address) -> U256 {
    let data = abi::encode_call("balanceOf(address)", &[format!("{owner:#x}")]).unwrap();
    let out = client
        .call(&CallArgs { from: None, to: Some(token), value: U256::ZERO, data: Bytes::from(data) })
        .unwrap();
    abi::decode_uint(&out).unwrap()
}

/// The whole wallet session (blocking HTTP).
fn wallet_session(url: &str, sender: &Keypair) {
    let client = RpcClient::new(url);
    assert_eq!(client.chain_id().unwrap(), dev::DEV_CHAIN_ID);
    let recipient = Keypair::from_seed(&[0x77; 32]).address();
    let before = client.balance(sender.address()).unwrap();
    assert_eq!(before, ONE_COIN * U256::from(dev::DEFAULT_DEV_BALANCE_COINS));
    assert_eq!(client.public_key(sender.address()).unwrap(), None);

    // 1. A coin transfer (the first transaction also registers the key).
    let value = parse_coins("1.5").unwrap();
    let req = TxRequest { to: Some(recipient), value, ..TxRequest::default() };
    let (_, receipt) = send(&client, sender, &req);
    assert!(receipt.status);
    assert!(receipt.block_number >= 1);
    assert!(receipt.gas_used > 21_000, "key registration costs gas");
    assert_eq!(client.balance(recipient).unwrap(), value);
    let after = client.balance(sender.address()).unwrap();
    assert!(after < before - value, "fees were paid");
    assert_eq!(
        client.public_key(sender.address()).unwrap().as_deref().map(|b| &b[..]),
        Some(sender.public_key().as_bytes())
    );
    assert_eq!(client.nonce(sender.address()).unwrap(), 1);

    // 2. Deploy ArtexToken(1_000_000).
    let mut code = hex::decode(TOKEN_INIT_CODE.trim()).unwrap();
    code.extend(abi::encode_constructor("constructor(uint256)", &["1000000".into()]).unwrap());
    let req = TxRequest { data: Bytes::from(code), ..TxRequest::default() };
    let (deploy_hash, receipt) = send(&client, sender, &req);
    assert!(receipt.status, "deployment reverted: {}", receipt.raw);
    let token = receipt.contract_address.expect("contract address in the receipt");
    assert!(!client.code(token).unwrap().is_empty());
    assert_eq!(token_balance(&client, token, sender.address()), U256::from(1_000_000u64));
    let raw = client.receipt(deploy_hash).unwrap().unwrap();
    assert_eq!(raw["status"], "0x1");
    assert_eq!(raw["contractAddress"], format!("{token:#x}"));

    // 3. A token transfer through the ABI encoder.
    let data =
        abi::encode_call("transfer(address,uint256)", &[format!("{recipient:#x}"), "250".into()])
            .unwrap();
    let req = TxRequest { to: Some(token), data: Bytes::from(data), ..TxRequest::default() };
    let (_, receipt) = send(&client, sender, &req);
    assert!(receipt.status);
    assert_eq!(receipt.logs, 1, "one Transfer event");
    assert_eq!(token_balance(&client, token, recipient), U256::from(250u64));
    assert_eq!(token_balance(&client, token, sender.address()), U256::from(999_750u64));
    assert_eq!(client.nonce(sender.address()).unwrap(), 3);
    assert!(client.block_number().unwrap() >= receipt.block_number);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dev_chain_transfer_and_erc20_over_rpc() {
    let opts = DevOptions {
        block_time: Duration::from_millis(100),
        rpc_listen: "127.0.0.1:0".parse().unwrap(),
        ..DevOptions::default()
    };
    let dev = dev::start_dev(opts).await.unwrap();
    assert!(dev.running.is_producing());
    assert!(!dev.running.has_consensus());
    let url = dev.running.rpc_url().unwrap();
    let sender = dev.accounts[0].clone();
    tokio::task::spawn_blocking(move || wallet_session(&url, &sender)).await.unwrap();
    dev.running.shutdown().await;
}
