//! `artex-node dev`: a single-validator chain for developers, like anvil.
//!
//! No network and no consensus: one deterministic dev validator produces a
//! block every `block_time` (propose → seal → self-signed commit
//! certificate → commit), and JSON-RPC is served with CORS open. Dev
//! accounts are derived from public, well-known seeds and funded at
//! genesis. **Never send real value to them.**

use crate::node::{self, NodeOptions, RpcOptions, RunningNode};
use crate::{ConsensusConfig, GenesisFile, Node, NodeError, unix_time_ms};
use artex_crypto::{Keypair, keccak256};
use artex_primitives::{
    Address, Genesis, GenesisAccount, MIN_BASE_FEE_PER_GAS, ONE_COIN, U256, Validator,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

/// Chain id of dev chains (the usual Ethereum dev chain id).
pub const DEV_CHAIN_ID: u64 = 1337;
/// Block gas limit of dev chains.
pub const DEV_GAS_LIMIT: u64 = 30_000_000;
/// Default number of funded dev accounts.
pub const DEFAULT_DEV_ACCOUNTS: u32 = 4;
/// Default balance of each dev account, in whole coins.
pub const DEFAULT_DEV_BALANCE_COINS: u64 = 10_000;

/// The dev validator: `seed = keccak256("ARTEX-DEV-VALIDATOR-v1")`.
pub fn dev_validator_key() -> Keypair {
    Keypair::from_seed(&keccak256(b"ARTEX-DEV-VALIDATOR-v1").0)
}

/// Dev account `index`: `seed = keccak256("ARTEX-DEV-ACCOUNT-v1" || index_be32)`.
pub fn dev_account_key(index: u32) -> Keypair {
    let mut buf = b"ARTEX-DEV-ACCOUNT-v1".to_vec();
    buf.extend_from_slice(&index.to_be_bytes());
    Keypair::from_seed(&keccak256(&buf).0)
}

/// Refuse the public dev keys on a node that joins a network: the dev
/// validator's seed is published, so anyone could sign blocks and votes as
/// it. `validators` is the genesis set, `validator_key` the node's key.
/// Funded dev accounts are only warned about (their coins are anyone's).
pub fn refuse_dev_keys(
    genesis: &Genesis,
    validator_key: Option<&Keypair>,
) -> Result<(), NodeError> {
    let dev = dev_validator_key();
    if genesis.validators.iter().any(|v| v.public_key == dev.public_key()) {
        return Err(NodeError::Config(format!(
            "the genesis makes the public dev validator {} a validator: anyone can sign for it; \
             dev chains run with `artex-node dev` only",
            dev.address()
        )));
    }
    if validator_key.is_some_and(|k| k.address() == dev.address()) {
        return Err(NodeError::Config(
            "the validator key is the public dev validator key; dev keys are for `artex-node dev` \
             only"
                .into(),
        ));
    }
    let funded: Vec<Address> = (0..DEV_ACCOUNTS_CHECKED)
        .map(|i| dev_account_key(i).address())
        .filter(|a| genesis.accounts.iter().any(|g| g.address == *a))
        .collect();
    if !funded.is_empty() {
        tracing::warn!(
            accounts = ?funded,
            "the genesis funds public dev accounts: anyone can spend their coins"
        );
    }
    Ok(())
}

/// How many dev accounts [`refuse_dev_keys`] looks for in a genesis.
const DEV_ACCOUNTS_CHECKED: u32 = 16;

/// Options of `artex-node dev`.
#[derive(Debug, Clone)]
pub struct DevOptions {
    /// Chain id.
    pub chain_id: u64,
    /// Time between blocks.
    pub block_time: Duration,
    /// RPC address (port 0: any free port).
    pub rpc_listen: SocketAddr,
    /// CORS origins.
    pub cors: Vec<String>,
    /// Number of funded dev accounts.
    pub accounts: u32,
    /// Balance of each dev account, in wei.
    pub account_balance: U256,
    /// Extra funded genesis accounts.
    pub fund: Vec<(Address, U256)>,
    /// Persist the chain here (`None`: in memory). The generated genesis is
    /// saved as `genesis.json` and reused on the next start.
    pub data_dir: Option<PathBuf>,
}

impl Default for DevOptions {
    fn default() -> Self {
        Self {
            chain_id: DEV_CHAIN_ID,
            block_time: Duration::from_secs(1),
            rpc_listen: artex_rpc::DEFAULT_LISTEN_ADDR,
            cors: vec!["*".into()],
            accounts: DEFAULT_DEV_ACCOUNTS,
            account_balance: ONE_COIN.saturating_mul(U256::from(DEFAULT_DEV_BALANCE_COINS)),
            fund: Vec::new(),
            data_dir: None,
        }
    }
}

/// The genesis of a fresh dev chain (timestamp: now).
pub fn dev_genesis(opts: &DevOptions) -> Result<Genesis, NodeError> {
    let mut accounts: Vec<GenesisAccount> = (0..opts.accounts)
        .map(|i| GenesisAccount {
            address: dev_account_key(i).address(),
            balance: opts.account_balance,
        })
        .collect();
    for (address, balance) in &opts.fund {
        match accounts.iter_mut().find(|a| a.address == *address) {
            Some(a) => a.balance = a.balance.saturating_add(*balance),
            None => accounts.push(GenesisAccount { address: *address, balance: *balance }),
        }
    }
    let genesis = Genesis {
        chain_id: opts.chain_id,
        timestamp_ms: unix_time_ms(),
        gas_limit: DEV_GAS_LIMIT,
        base_fee_per_gas: MIN_BASE_FEE_PER_GAS,
        accounts,
        validators: vec![Validator {
            public_key: dev_validator_key().public_key(),
            voting_power: 1,
        }],
    };
    genesis.validate().map_err(|e| NodeError::Config(format!("dev genesis: {e}")))?;
    Ok(genesis)
}

/// A running dev chain.
#[derive(Debug)]
pub struct DevNode {
    /// The node (RPC and block production).
    pub running: RunningNode,
    /// The funded dev accounts.
    pub accounts: Vec<Keypair>,
}

/// Start a dev chain.
pub async fn start_dev(opts: DevOptions) -> Result<DevNode, NodeError> {
    if opts.block_time.is_zero() {
        return Err(NodeError::Config("block time must be positive".into()));
    }
    let node = match &opts.data_dir {
        Some(dir) => {
            let path = dir.join("genesis.json");
            let genesis = if path.exists() {
                tracing::info!(path = %path.display(), "reusing the saved dev genesis");
                GenesisFile::load_genesis(&path)?
            } else {
                let genesis = dev_genesis(&opts)?;
                GenesisFile::from_genesis(&genesis).save(&path)?;
                genesis
            };
            Node::open(dir, genesis)?
        }
        None => Node::in_memory(dev_genesis(&opts)?)?,
    };
    let block_time_ms = u64::try_from(opts.block_time.as_millis()).unwrap_or(u64::MAX).max(1);
    let node_opts = NodeOptions {
        network: None,
        rpc: Some(RpcOptions { listen: opts.rpc_listen, cors: opts.cors.clone() }),
        validator_key: Some(dev_validator_key()),
        consensus: ConsensusConfig { block_time_ms, ..ConsensusConfig::default() },
        wal_dir: None,
        solo_producer: true,
    };
    let running = node::start(node, node_opts).await?;
    if !running.is_producing() {
        return Err(NodeError::Config("the dev validator cannot produce blocks".into()));
    }
    Ok(DevNode { running, accounts: (0..opts.accounts).map(dev_account_key).collect() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_keys_are_deterministic_and_distinct() {
        assert_eq!(dev_account_key(0).address(), dev_account_key(0).address());
        assert_ne!(dev_account_key(0).address(), dev_account_key(1).address());
        assert_ne!(dev_validator_key().address(), dev_account_key(0).address());
    }

    #[test]
    fn dev_genesis_funds_accounts_and_extras() {
        let extra = Address::repeat_byte(7);
        let opts = DevOptions {
            accounts: 2,
            fund: vec![(extra, U256::from(5)), (dev_account_key(0).address(), U256::from(1))],
            ..DevOptions::default()
        };
        let g = dev_genesis(&opts).unwrap();
        assert_eq!(g.accounts.len(), 3);
        assert_eq!(g.accounts[0].balance, opts.account_balance.saturating_add(U256::from(1)));
        assert_eq!(g.accounts[2], GenesisAccount { address: extra, balance: U256::from(5) });
        assert_eq!(g.validators.len(), 1);
        assert_eq!(g.chain_id, DEV_CHAIN_ID);
    }
}
