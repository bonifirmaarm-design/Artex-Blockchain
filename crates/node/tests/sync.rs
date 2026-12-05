//! Block sync between in-process nodes over the real network: a full node
//! joins late, catches up over several responses and keeps following;
//! transactions it receives reach the validator.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

mod support;

use artex_crypto::Keypair;
use artex_interfaces::TxPool;
use artex_node::RunningNode;
use artex_node::sync::MAX_BLOCKS_PER_RESPONSE;
use artex_primitives::{Address, U256};
use std::time::Duration;
use support::*;

const TIMEOUT: Duration = Duration::from_secs(90);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_node_catches_up_and_follows() {
    init_logging();
    let keys = validator_keys(1);
    let genesis = genesis(&keys);
    let (dir_a, dir_b, dir_c) =
        (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());

    let a = start(Spec {
        genesis: &genesis,
        data_dir: dir_a.path(),
        validator: Some(keys[0].clone()),
        node_key: Keypair::from_seed(&[200; 32]),
        bootstrap: vec![],
        rpc: false,
    })
    .await;
    assert!(a.has_consensus());

    // More blocks than one sync response carries.
    let backlog = MAX_BLOCKS_PER_RESPONSE + 6;
    wait_until("the validator's backlog", TIMEOUT, || head(&a) >= backlog).await;

    let b = start(Spec {
        genesis: &genesis,
        data_dir: dir_b.path(),
        validator: None,
        node_key: Keypair::from_seed(&[201; 32]),
        bootstrap: vec![a.p2p_addr().unwrap()],
        rpc: false,
    })
    .await;
    assert!(!b.has_consensus());
    assert_eq!(head(&b), 0);
    // A key outside the validator set: also only a follower.
    let c = start(Spec {
        genesis: &genesis,
        data_dir: dir_c.path(),
        validator: Some(Keypair::from_seed(&[0x66; 32])),
        node_key: Keypair::from_seed(&[202; 32]),
        bootstrap: vec![a.p2p_addr().unwrap(), b.p2p_addr().unwrap()],
        rpc: false,
    })
    .await;
    assert!(!c.has_consensus());

    let target = head(&a);
    wait_until("followers catching up", TIMEOUT, || head(&b) >= target && head(&c) >= target).await;
    assert_same_chain(&[&a, &b, &c]);

    // A transaction submitted to a follower is gossiped to the validator,
    // included, and synced back.
    let to = Address::repeat_byte(0x24);
    let value = U256::from(777u64);
    let hash = b.node.gossip_pool.insert(transfer(&user_key(), 0, to, value)).unwrap();
    wait_until("the receipt on every node", TIMEOUT, || {
        [&a, &b, &c].iter().all(|n| n.node.storage.receipt(&hash).unwrap().is_some())
    })
    .await;
    for n in [&a, &b, &c] {
        assert_eq!(balance(n, &to), value);
    }
    let later = head(&a) + 3;
    wait_until("followers still following", TIMEOUT, || head(&b) >= later && head(&c) >= later)
        .await;
    assert_same_chain(&[&a, &b, &c]);
    assert!(b.sync().unwrap().best_peer_head().is_some());

    for n in [a, b, c] {
        RunningNode::shutdown(n).await;
    }
}
