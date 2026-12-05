//! Helpers for in-process multi-node tests over the real network.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use artex_crypto::Keypair;
use artex_node::node::{self, NetworkOptions, NodeOptions, RpcOptions};
use artex_node::{ConsensusConfig, Node, RunningNode};
use artex_primitives::{
    Address, B256, Bytes, Genesis, GenesisAccount, MIN_BASE_FEE_PER_GAS, ONE_COIN,
    SignedTransaction, Transaction, TxKind, U256, Validator,
};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

pub const CHAIN_ID: u64 = 31_337;

/// Short timeouts so that tests produce blocks quickly.
pub fn fast_consensus() -> ConsensusConfig {
    ConsensusConfig {
        block_time_ms: 10,
        propose_timeout_ms: 400,
        prevote_timeout_ms: 200,
        precommit_timeout_ms: 200,
        timeout_delta_ms: 100,
        rebroadcast_ms: 200,
    }
}

pub fn init_logging() {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).with_test_writer().try_init();
}

pub fn validator_keys(n: usize) -> Vec<Keypair> {
    (0..n).map(|i| Keypair::from_seed(&[u8::try_from(i).unwrap() + 1; 32])).collect()
}

pub fn user_key() -> Keypair {
    Keypair::from_seed(&[0xaa; 32])
}

/// Equal-power validators; the user key is funded.
pub fn genesis(validators: &[Keypair]) -> Genesis {
    Genesis {
        chain_id: CHAIN_ID,
        timestamp_ms: artex_node::unix_time_ms(),
        gas_limit: 30_000_000,
        base_fee_per_gas: MIN_BASE_FEE_PER_GAS,
        accounts: vec![GenesisAccount {
            address: user_key().address(),
            balance: ONE_COIN * U256::from(1_000u64),
        }],
        validators: validators
            .iter()
            .map(|k| Validator { public_key: k.public_key(), voting_power: 1 })
            .collect(),
    }
}

pub fn transfer(key: &Keypair, nonce: u64, to: Address, value: U256) -> SignedTransaction {
    Transaction {
        chain_id: CHAIN_ID,
        nonce,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 10_000_000_000,
        gas_limit: 200_000,
        to: TxKind::Call(to),
        value,
        input: Bytes::new(),
    }
    .sign(key, nonce == 0)
    .unwrap()
}

/// How to start one test node.
pub struct Spec<'a> {
    pub genesis: &'a Genesis,
    /// Database and consensus WAL (one per node, never shared).
    pub data_dir: &'a Path,
    pub validator: Option<Keypair>,
    pub node_key: Keypair,
    pub bootstrap: Vec<SocketAddr>,
    pub rpc: bool,
}

pub async fn start(spec: Spec<'_>) -> RunningNode {
    let node = Node::open(spec.data_dir, spec.genesis.clone()).unwrap();
    let wal_dir = spec.data_dir.join(artex_node::consensus::WAL_DIR_NAME);
    let opts = NodeOptions {
        network: Some(NetworkOptions {
            listen: "127.0.0.1:0".parse().unwrap(),
            bootstrap: spec.bootstrap,
            node_key: spec.node_key,
            max_peers: 50,
        }),
        rpc: spec.rpc.then(|| RpcOptions { listen: "127.0.0.1:0".parse().unwrap(), cors: vec![] }),
        validator_key: spec.validator,
        consensus: fast_consensus(),
        wal_dir: Some(wal_dir),
        solo_producer: false,
    };
    node::start(node, opts).await.unwrap()
}

pub fn head(node: &RunningNode) -> u64 {
    node.node.storage.head().unwrap().number
}

pub fn hash_at(node: &RunningNode, number: u64) -> Option<B256> {
    node.node.storage.header_by_number(number).unwrap().map(|h| h.hash())
}

pub fn balance(node: &RunningNode, address: &Address) -> U256 {
    let state = node.node.storage.latest_state().unwrap();
    state.account(address).unwrap().map(|a| a.balance).unwrap_or_default()
}

/// Poll `check` every 50 ms until it holds or `timeout` passes.
pub async fn wait_until(what: &str, timeout: Duration, mut check: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + timeout;
    while !check() {
        if tokio::time::Instant::now() >= deadline {
            panic!("timed out after {timeout:?} waiting for {what}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// All nodes agree on every block up to the lowest head among them.
pub fn assert_same_chain(nodes: &[&RunningNode]) {
    let common = nodes.iter().map(|n| head(n)).min().unwrap();
    for number in 1..=common {
        let first = hash_at(nodes[0], number);
        for n in &nodes[1..] {
            assert_eq!(hash_at(n, number), first, "fork at height {number}");
        }
    }
}
