//! `artex-node testnet` output: every file parses, keys, genesis and
//! configs agree, and a generated node runs (and restarts) with `run`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::arithmetic_side_effects)]

use artex_node::config::{GenesisFile, NodeConfig, P2pConfig, RpcSection};
use artex_node::consensus::WAL_DIR_NAME;
use artex_node::dev::{DevOptions, dev_genesis, dev_validator_key};
use artex_node::keys;
use artex_node::node::run_from_config;
use artex_node::testnet::{self, TestnetOptions};
use artex_primitives::{ONE_COIN, U256};
use std::collections::BTreeSet;
use std::time::Duration;

#[test]
fn local_testnet_is_consistent() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("net");
    let mut opts = TestnetOptions::new(4, &out);
    opts.full_nodes = 1;
    opts.faucet_coins = 5_000;
    let net = testnet::generate(&opts).unwrap();
    assert_eq!(net.nodes.len(), 5);

    let genesis = GenesisFile::load_genesis(&out.join("genesis.json")).unwrap();
    assert_eq!(genesis, net.genesis);
    assert_eq!(genesis.chain_id, testnet::DEFAULT_CHAIN_ID);
    let set = genesis.validate().unwrap();
    assert_eq!(set.len(), 4);
    let faucet = keys::load_key(&testnet::faucet_key_path(&out)).unwrap();
    assert_eq!(faucet.address(), net.faucet);
    assert_eq!(genesis.accounts.len(), 1);
    assert_eq!(genesis.accounts[0].address, net.faucet);
    assert_eq!(genesis.accounts[0].balance, ONE_COIN * U256::from(5_000u64));

    let mut p2p = BTreeSet::new();
    let mut rpc = BTreeSet::new();
    let mut node_ids = BTreeSet::new();
    for (i, node) in net.nodes.iter().enumerate() {
        let config = NodeConfig::load(&node.dir.join("config.toml")).unwrap();
        // Every node directory is self-contained.
        assert_eq!(GenesisFile::load_genesis(&config.genesis).unwrap(), genesis);
        assert!(config.genesis.starts_with(&node.dir));
        assert!(config.data_dir.starts_with(&node.dir));
        let node_key = keys::load_key(&config.node_key_path()).unwrap();
        assert!(node_ids.insert(node_key.address()), "node keys are distinct");
        match &config.validator_key {
            Some(path) => {
                assert!(i < 4, "validators come first");
                let key = keys::load_key(path).unwrap();
                assert_eq!(node.validator, Some(key.address()));
                assert!(set.index_of(&key.address()).is_some());
                assert_ne!(key.address(), node_key.address());
            }
            None => {
                assert_eq!(i, 4);
                assert_eq!(node.validator, None);
            }
        }
        // Local mode: loopback, consecutive ports, everyone dials everyone.
        assert!(config.p2p.listen.ip().is_loopback());
        assert!(p2p.insert(config.p2p.listen));
        assert!(rpc.insert(config.rpc.listen));
        assert_eq!(config.p2p.listen.to_string(), node.p2p_addr);
        assert_eq!(config.p2p.bootstrap.len(), 4);
        assert!(!config.p2p.bootstrap.contains(&node.p2p_addr));
        assert!(config.rpc.enabled);
        assert_eq!(config.rpc.cors, ["*"]);
        assert_eq!(config.consensus.block_time_ms, opts.block_time_ms);
    }
    let addresses: BTreeSet<String> = net.nodes.iter().map(|n| n.p2p_addr.clone()).collect();
    for node in &net.nodes {
        let config = NodeConfig::load(&node.dir.join("config.toml")).unwrap();
        let mut dialed: BTreeSet<String> = config.p2p.bootstrap.into_iter().collect();
        dialed.insert(node.p2p_addr.clone());
        assert_eq!(dialed, addresses);
    }

    // Never overwrites an existing testnet.
    assert!(testnet::generate(&opts).is_err());
}

#[test]
fn multi_host_testnet_and_bad_options() {
    let dir = tempfile::tempdir().unwrap();
    let mut opts = TestnetOptions::new(4, dir.path().join("hosts"));
    opts.hosts = ["10.0.0.1", "10.0.0.2", "val3.example.org", "::1"].map(String::from).to_vec();
    let net = testnet::generate(&opts).unwrap();
    assert_eq!(net.nodes[2].p2p_addr, "val3.example.org:30333");
    assert_eq!(net.nodes[3].p2p_addr, "[::1]:30333");
    assert_eq!(net.nodes[0].rpc_url, "http://10.0.0.1:8545");
    let config = NodeConfig::load(&net.nodes[0].dir.join("config.toml")).unwrap();
    assert_eq!(config.p2p.listen.to_string(), "0.0.0.0:30333");
    assert_eq!(config.rpc.listen.to_string(), "0.0.0.0:8545");
    assert!(config.p2p.bootstrap.contains(&"val3.example.org:30333".to_string()));

    for (validators, hosts) in [(0, vec![]), (2, vec!["a".to_string()]), (1, vec!["a b".into()])] {
        let mut bad = TestnetOptions::new(validators, dir.path().join(format!("bad{validators}")));
        bad.hosts = hosts;
        assert!(testnet::generate(&bad).is_err());
    }
    let mut too_many = TestnetOptions::new(testnet::MAX_NODES + 1, dir.path().join("big"));
    too_many.chain_id = 1;
    assert!(testnet::generate(&too_many).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn generated_single_validator_node_runs_and_restarts() {
    let dir = tempfile::tempdir().unwrap();
    let mut opts = TestnetOptions::new(1, dir.path());
    // Port 0: any free port.
    opts.p2p_port = 0;
    opts.rpc_port = 0;
    opts.block_time_ms = 10;
    testnet::generate(&opts).unwrap();
    let config = NodeConfig::load(&dir.path().join("node0/config.toml")).unwrap();

    let running = run_from_config(&config).await.unwrap();
    assert!(running.has_consensus());
    assert!(running.rpc_url().is_some());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while running.node.storage.head().unwrap().number < 3 {
        assert!(tokio::time::Instant::now() < deadline, "no blocks");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(config.data_dir.join(WAL_DIR_NAME).is_dir());
    running.shutdown().await;

    // The chain survives a restart and keeps growing.
    let running = run_from_config(&config).await.unwrap();
    let head = running.node.storage.head().unwrap().number;
    assert!(head >= 3);
    while running.node.storage.head().unwrap().number < head + 3 {
        assert!(tokio::time::Instant::now() < deadline, "no blocks after restart");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(running.node.storage.certificate(head + 1).unwrap().is_some());
    running.shutdown().await;
}

/// PoC: `run` accepted the public, deterministic dev validator key and a
/// genesis whose validator set is the dev validator (e.g. the genesis saved
/// by `artex-node dev --data-dir`), so a "real" network could be started
/// with a validator anyone can sign for. Both are refused now.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_refuses_the_public_dev_keys() {
    let dir = tempfile::tempdir().unwrap();
    let dev_genesis_path = dir.path().join("dev-genesis.json");
    GenesisFile::from_genesis(&dev_genesis(&DevOptions::default()).unwrap())
        .save(&dev_genesis_path)
        .unwrap();
    let dev_key_path = dir.path().join("dev.key");
    keys::write_key(&dev_key_path, &dev_validator_key()).unwrap();

    // A regular testnet genesis, for the key-only case.
    let mut opts = TestnetOptions::new(1, dir.path().join("net"));
    opts.p2p_port = 0;
    opts.rpc_port = 0;
    testnet::generate(&opts).unwrap();
    let net_genesis = dir.path().join("net/genesis.json");

    let config =
        |name: &str, genesis: &std::path::Path, key: Option<&std::path::Path>| NodeConfig {
            data_dir: dir.path().join(name),
            genesis: genesis.to_path_buf(),
            validator_key: key.map(std::path::Path::to_path_buf),
            p2p: P2pConfig { listen: "127.0.0.1:0".parse().unwrap(), ..P2pConfig::default() },
            rpc: RpcSection { enabled: false, ..RpcSection::default() },
            consensus: Default::default(),
        };
    for (name, genesis, key) in [
        ("dev-validator", dev_genesis_path.as_path(), Some(dev_key_path.as_path())),
        ("dev-genesis", dev_genesis_path.as_path(), None),
        ("dev-key", net_genesis.as_path(), Some(dev_key_path.as_path())),
    ] {
        match run_from_config(&config(name, genesis, key)).await {
            Ok(running) => {
                running.shutdown().await;
                panic!("{name}: `run` accepted the public dev keys");
            }
            Err(e) => assert!(e.to_string().contains("dev"), "{name}: {e}"),
        }
    }
    // The generated (non-dev) testnet node still starts.
    let ok = config("ok", &net_genesis, Some(&dir.path().join("net/node0/validator.key")));
    run_from_config(&ok).await.unwrap().shutdown().await;
}
