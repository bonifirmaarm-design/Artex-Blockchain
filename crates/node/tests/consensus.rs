//! Four validators running BFT consensus over the real network on
//! 127.0.0.1: agreement, transaction inclusion, and liveness with one
//! validator down (plus its recovery after a restart); and a validator
//! that survives a relayed `Decision` whose proposer signature was replaced.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

mod support;

use artex_consensus::{ConsensusMessage, Decision};
use artex_crypto::{Domain, Keypair};
use artex_interfaces::{
    Application, Network, NetworkHandler, PeerId, ProposalContext, Topic, TxPool,
};
use artex_network::{NetworkConfig, NetworkService};
use artex_node::{Node, RunningNode};
use artex_primitives::{Address, Bytes, CommitCertificate, CommitSignature, Genesis, U256};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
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

/// A network peer that only sends.
struct Silent;

impl NetworkHandler for Silent {
    fn on_message(&self, _: PeerId, _: Topic, _: Bytes) {}
    fn on_peer_connected(&self, _: PeerId) {}
    fn on_peer_disconnected(&self, _: PeerId) {}
}

/// PoC: the block hash (what a commit certificate signs) does not cover the
/// proposer signature. Any peer (not even a validator) could take a decided
/// block, replace its proposer signature and send it as a `Decision` to a
/// validator that had not decided the height yet: `NodeApp::commit`
/// rejected the signature, and the consensus engine halts on a failed
/// commit (`artex-node run` then exits). The validator now commits the
/// decided block and keeps running.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relayed_decision_with_a_replaced_signature_does_not_halt_a_validator() {
    init_logging();
    let keys = validator_keys(4);
    let genesis = genesis(&keys);
    let dir = tempfile::tempdir().unwrap();
    // Only validator 3 runs: without a quorum it stays at height 1.
    let v = start_validator(&genesis, dir.path(), 3, vec![]).await;

    // Block 1 as the other three validators decided it, with their
    // certificate.
    let other = Node::in_memory(genesis.clone()).unwrap();
    let proposer = &keys[0];
    let ctx = ProposalContext {
        height: 1,
        timestamp_ms: artex_node::unix_time_ms(),
        proposer: proposer.address(),
    };
    let block = other.app.propose(ctx).unwrap().seal(proposer).unwrap();
    let set = genesis.validate().unwrap();
    let mut certificate =
        CommitCertificate { height: 1, round: 0, block_hash: block.hash(), signatures: vec![] };
    let vote = certificate.vote(CHAIN_ID);
    for key in &keys[..3] {
        certificate.signatures.push(CommitSignature {
            validator_index: set.index_of(&key.address()).unwrap(),
            signature: vote.sign(key).unwrap(),
        });
    }
    certificate.signatures.sort_by_key(|s| s.validator_index);

    // A relaying peer replaces the proposer signature.
    let mut forged = block.clone();
    forged.signature = keys[1].sign(Domain::BlockProposal, block.hash().as_slice()).unwrap();
    assert_eq!(forged.hash(), block.hash());

    let mut config = NetworkConfig::new("127.0.0.1:0".parse().unwrap(), CHAIN_ID);
    config.bootstrap_peers = vec![v.p2p_addr().unwrap()];
    let relay = NetworkService::start(config, Keypair::from_seed(&[0x5e; 32]), Arc::new(Silent))
        .await
        .unwrap();
    let target = v.peer_id().unwrap();
    wait_until("the relay connected", TIMEOUT, || relay.peers().contains(&target)).await;
    let decision = ConsensusMessage::Decision(Box::new(Decision { block: forged, certificate }));
    relay.send(target, Topic::Consensus, Bytes::from(decision.encode())).unwrap();

    let engine = v.consensus().unwrap().clone();
    wait_until("block 1 committed (or the engine halted)", TIMEOUT, || {
        head(&v) >= 1 || engine.status().halted.is_some()
    })
    .await;
    assert_eq!(engine.status().halted, None, "the validator's consensus halted");
    assert_eq!(hash_at(&v, 1), Some(block.hash()));
    // The engine moved on to height 2.
    wait_until("height 2", TIMEOUT, || engine.height() >= 2).await;

    relay.shutdown().await;
    v.shutdown().await;
}
