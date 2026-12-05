//! Four validators running BFT consensus over the real network on
//! 127.0.0.1: agreement, transaction inclusion, and liveness with one
//! validator down (plus its recovery after a restart).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

mod support;

use artex_crypto::Keypair;
use artex_interfaces::TxPool;
use artex_node::RunningNode;
use artex_primitives::{Address, Genesis, U256};
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;
use support::*;
use tempfile::TempDir;

const TIMEOUT: Duration = Duration::from_secs(90);

fn node_key(i: usize) -> Keypair {
    Keypair::from_seed(&[u8::try_from(i).unwrap() + 100; 32])
}

async fn start_validator(
    genesis: &Genesis,
    dir: &Path,
    i: usize,
    bootstrap: Vec<SocketAddr>,
) -> RunningNode {
    start(Spec {
        genesis,
        data_dir: dir,
        validator: Some(validator_keys(genesis.validators.len())[i].clone()),
        node_key: node_key(i),
        bootstrap,
        rpc: false,
    })
    .await
}

/// Start `n` validators, each dialing every node started before it.
async fn start_network(genesis: &Genesis, dirs: &[TempDir]) -> Vec<RunningNode> {
    let mut nodes: Vec<RunningNode> = Vec::new();
    for (i, dir) in dirs.iter().enumerate() {
        let bootstrap = nodes.iter().map(|n| n.p2p_addr().unwrap()).collect();
        nodes.push(start_validator(genesis, dir.path(), i, bootstrap).await);
    }
    for n in &nodes {
        assert!(n.has_consensus(), "validators run consensus");
        assert!(!n.is_producing(), "no solo producer on a network");
    }
    nodes
}

fn tempdirs(n: usize) -> Vec<TempDir> {
    (0..n).map(|_| tempfile::tempdir().unwrap()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_validators_agree_and_include_transactions() {
    init_logging();
    let keys = validator_keys(4);
    let genesis = genesis(&keys);
    let dirs = tempdirs(4);
    let nodes = start_network(&genesis, &dirs).await;

    wait_until("height 5 on every validator", TIMEOUT, || nodes.iter().all(|n| head(n) >= 5)).await;
    let refs: Vec<&RunningNode> = nodes.iter().collect();
    assert_same_chain(&refs);
    let at5 = hash_at(&nodes[0], 5).unwrap();
    assert!(nodes.iter().all(|n| hash_at(n, 5) == Some(at5)));
    // Every committed block carries a quorum certificate.
    let cert = nodes[1].node.storage.certificate(5).unwrap().unwrap();
    assert!(cert.signatures.len() >= 3);

    // A transaction submitted to one validator (as RPC would) is gossiped,
    // included and visible on all four.
    let to = Address::repeat_byte(0x42);
    let value = U256::from(123_456u64);
    let tx = transfer(&user_key(), 0, to, value);
    let hash = nodes[2].node.gossip_pool.insert(tx).unwrap();
    wait_until("the receipt on every validator", TIMEOUT, || {
        nodes.iter().all(|n| n.node.storage.receipt(&hash).unwrap().is_some())
    })
    .await;
    for n in &nodes {
        assert_eq!(balance(n, &to), value);
        let (_, location) = n.node.storage.transaction(&hash).unwrap().unwrap();
        assert_eq!(hash_at(n, location.block_number), Some(location.block_hash));
    }
    wait_until("pools drained", TIMEOUT, || nodes.iter().all(|n| n.node.pool.is_empty())).await;
    assert_same_chain(&refs);

    for n in nodes {
        n.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_of_four_validators_keep_producing() {
    init_logging();
    let keys = validator_keys(4);
    let genesis = genesis(&keys);
    let dirs = tempdirs(4);
    let mut nodes = start_network(&genesis, &dirs).await;
    wait_until("height 3", TIMEOUT, || nodes.iter().all(|n| head(n) >= 3)).await;

    // Stop validator 3: the other three still hold 3/4 > 2/3 of the power.
    let stopped = nodes.pop().unwrap();
    let stopped_at = head(&stopped);
    stopped.shutdown().await;
    let start = nodes.iter().map(head).max().unwrap();
    wait_until("5 more blocks without validator 3", TIMEOUT, || {
        nodes.iter().all(|n| head(n) >= start + 5)
    })
    .await;
    let refs: Vec<&RunningNode> = nodes.iter().collect();
    assert_same_chain(&refs);

    // Restarted from its database and WAL, validator 3 catches up and
    // rejoins consensus.
    let bootstrap = nodes.iter().map(|n| n.p2p_addr().unwrap()).collect();
    let restarted = start_validator(&genesis, dirs[3].path(), 3, bootstrap).await;
    assert!(head(&restarted) >= stopped_at);
    let target = nodes.iter().map(head).max().unwrap() + 2;
    wait_until("validator 3 catching up", TIMEOUT, || head(&restarted) >= target).await;
    nodes.push(restarted);
    let refs: Vec<&RunningNode> = nodes.iter().collect();
    assert_same_chain(&refs);
    assert!(nodes[3].consensus().unwrap().status().halted.is_none());

    for n in nodes {
        n.shutdown().await;
    }
}
