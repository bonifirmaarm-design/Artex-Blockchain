//! Configuration files: `genesis.json` and the node's `config.toml`.
//!
//! ## `genesis.json`
//!
//! ```json
//! {
//!   "chain_id": 7777,
//!   "timestamp_ms": 1767225600000,
//!   "gas_limit": 30000000,
//!   "base_fee_per_gas": 1000000000,
//!   "accounts": [{ "address": "0x…", "balance": "1000000000000000000000" }],
//!   "validators": [{ "public_key": "0x…1952 bytes…", "power": 1 }]
//! }
//! ```
//!
//! Balances are strings (decimal wei, or `0x` hex) so that no JSON tool
//! rounds them. Unknown fields are rejected to catch typos.
//!
//! ## `config.toml`
//!
//! ```toml
//! data_dir = "data"
//! genesis = "genesis.json"
//! validator_key = "validator.key"   # optional: absent on full nodes
//!
//! [p2p]
//! listen = "0.0.0.0:30333"
//! bootstrap = ["10.0.0.2:30333", "node1.example.org:30333"]
//! node_key = "node.key"             # optional: <data_dir>/node.key by default
//!
//! [rpc]
//! listen = "127.0.0.1:8545"
//! cors = ["*"]
//!
//! [consensus]                        # BFT timeouts, milliseconds
//! block_time_ms = 1000               # pause after a commit
//! propose_timeout_ms = 3000
//! prevote_timeout_ms = 1000
//! precommit_timeout_ms = 1000
//! timeout_delta_ms = 500             # added per round
//! rebroadcast_ms = 1000
//! ```
//!
//! Relative paths are resolved against the directory of the config file.

use crate::NodeError;
use artex_consensus::Timeouts;
use artex_crypto::PublicKey;
use artex_primitives::{
    Address, Genesis, GenesisAccount, KEY_REGISTRY_ADDRESS, MIN_BASE_FEE_PER_GAS, U256, Validator,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Largest configuration or genesis file accepted.
const MAX_CONFIG_FILE_LEN: u64 = 64 * 1024 * 1024;

fn read_text(path: &Path) -> Result<String, NodeError> {
    let meta = fs::metadata(path).map_err(|e| NodeError::io(path, e))?;
    if meta.len() > MAX_CONFIG_FILE_LEN {
        return Err(NodeError::Config(format!("{}: file too large", path.display())));
    }
    fs::read_to_string(path).map_err(|e| NodeError::io(path, e))
}

fn write_text(path: &Path, text: &str) -> Result<(), NodeError> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir).map_err(|e| NodeError::io(dir, e))?;
    }
    fs::write(path, text).map_err(|e| NodeError::io(path, e))
}

// ---------------------------------------------------------------------------
// genesis.json
// ---------------------------------------------------------------------------

/// The genesis file as written on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisFile {
    /// Network identifier.
    pub chain_id: u64,
    /// Genesis time, Unix milliseconds.
    pub timestamp_ms: u64,
    /// Block gas limit (fixed for the prototype).
    pub gas_limit: u64,
    /// Initial EIP-1559 base fee, in wei.
    pub base_fee_per_gas: u64,
    /// Funded accounts.
    #[serde(default)]
    pub accounts: Vec<GenesisAccountEntry>,
    /// Initial validators.
    pub validators: Vec<GenesisValidatorEntry>,
}

/// A funded account in `genesis.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisAccountEntry {
    /// `0x`-prefixed 20-byte address.
    pub address: String,
    /// Balance in wei: decimal digits or `0x` hex.
    pub balance: String,
}

/// A validator in `genesis.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenesisValidatorEntry {
    /// ML-DSA-65 public key, hex (1952 bytes).
    pub public_key: String,
    /// Voting power; must be positive.
    pub power: u64,
}

/// Parse an address (`0x` + 40 hex digits).
pub fn parse_address(s: &str) -> Result<Address, String> {
    let hex_part = s.trim().strip_prefix("0x").ok_or("address must start with 0x")?;
    if hex_part.len() != 40 {
        return Err(format!("address must have 40 hex digits, got {}", hex_part.len()));
    }
    let bytes = hex::decode(hex_part).map_err(|_| "address is not hex".to_string())?;
    Ok(Address::from_slice(&bytes))
}

/// Parse an amount in wei: decimal digits or `0x` hex.
pub fn parse_wei(s: &str) -> Result<U256, String> {
    let s = s.trim();
    let parsed = match s.strip_prefix("0x") {
        Some(h) if !h.is_empty() => U256::from_str_radix(h, 16),
        Some(_) => return Err("empty hex amount".into()),
        None if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            U256::from_str_radix(s, 10)
        }
        None => return Err(format!("amount {s:?} is not a decimal or 0x-hex integer")),
    };
    parsed.map_err(|e| format!("amount {s:?}: {e}"))
}

impl GenesisFile {
    /// Read and parse a genesis file (not yet validated; see
    /// [`Self::to_genesis`]).
    pub fn load(path: &Path) -> Result<Self, NodeError> {
        let text = read_text(path)?;
        serde_json::from_str(&text)
            .map_err(|e| NodeError::Config(format!("{}: {e}", path.display())))
    }

    /// Read, parse and validate a genesis file.
    pub fn load_genesis(path: &Path) -> Result<Genesis, NodeError> {
        Self::load(path)?
            .to_genesis()
            .map_err(|e| NodeError::Config(format!("{}: {e}", path.display())))
    }

    /// Write as pretty-printed JSON.
    pub fn save(&self, path: &Path) -> Result<(), NodeError> {
        let mut text = serde_json::to_string_pretty(self)
            .map_err(|e| NodeError::Config(format!("cannot encode genesis: {e}")))?;
        text.push('\n');
        write_text(path, &text)
    }

    /// Convert to the protocol type, checking every field.
    pub fn to_genesis(&self) -> Result<Genesis, String> {
        if self.base_fee_per_gas < MIN_BASE_FEE_PER_GAS {
            return Err(format!(
                "base_fee_per_gas {} is below the protocol minimum {MIN_BASE_FEE_PER_GAS}",
                self.base_fee_per_gas
            ));
        }
        let accounts = self
            .accounts
            .iter()
            .enumerate()
            .map(|(i, a)| {
                let address =
                    parse_address(&a.address).map_err(|e| format!("accounts[{i}]: {e}"))?;
                if address == KEY_REGISTRY_ADDRESS {
                    return Err(format!("accounts[{i}]: cannot fund the key registry"));
                }
                let balance = parse_wei(&a.balance).map_err(|e| format!("accounts[{i}]: {e}"))?;
                Ok(GenesisAccount { address, balance })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let validators = self
            .validators
            .iter()
            .enumerate()
            .map(|(i, v)| {
                let public_key = PublicKey::from_hex(v.public_key.trim())
                    .map_err(|e| format!("validators[{i}].public_key: {e}"))?;
                Ok(Validator { public_key, voting_power: v.power })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let genesis = Genesis {
            chain_id: self.chain_id,
            timestamp_ms: self.timestamp_ms,
            gas_limit: self.gas_limit,
            base_fee_per_gas: self.base_fee_per_gas,
            accounts,
            validators,
        };
        genesis.validate().map_err(|e| e.to_string())?;
        Ok(genesis)
    }

    /// The file form of a protocol genesis.
    pub fn from_genesis(genesis: &Genesis) -> Self {
        Self {
            chain_id: genesis.chain_id,
            timestamp_ms: genesis.timestamp_ms,
            gas_limit: genesis.gas_limit,
            base_fee_per_gas: genesis.base_fee_per_gas,
            accounts: genesis
                .accounts
                .iter()
                .map(|a| GenesisAccountEntry {
                    address: format!("{:#x}", a.address),
                    balance: a.balance.to_string(),
                })
                .collect(),
            validators: genesis
                .validators
                .iter()
                .map(|v| GenesisValidatorEntry {
                    public_key: format!("0x{}", hex::encode(v.public_key.as_bytes())),
                    power: v.voting_power,
                })
                .collect(),
        }
    }
}

// ---------------------------------------------------------------------------
// config.toml
// ---------------------------------------------------------------------------

/// The node configuration (`config.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    /// Directory of the database (and of the node key by default).
    pub data_dir: PathBuf,
    /// Path of `genesis.json`.
    pub genesis: PathBuf,
    /// Validator key file (hex seed). Absent on full nodes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validator_key: Option<PathBuf>,
    /// Peer-to-peer settings.
    #[serde(default)]
    pub p2p: P2pConfig,
    /// JSON-RPC settings.
    #[serde(default)]
    pub rpc: RpcSection,
    /// Consensus settings.
    #[serde(default)]
    pub consensus: ConsensusConfig,
}

/// `[p2p]`: the peer-to-peer network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct P2pConfig {
    /// Address to accept peers on.
    #[serde(default = "default_p2p_listen")]
    pub listen: SocketAddr,
    /// Peers to dial: `ip:port` or `host:port` (resolved at start).
    #[serde(default)]
    pub bootstrap: Vec<String>,
    /// Node identity key (hex seed); `<data_dir>/node.key` if absent.
    /// Created on first start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_key: Option<PathBuf>,
    /// Maximum number of connected peers.
    #[serde(default = "default_max_peers")]
    pub max_peers: usize,
}

fn default_p2p_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 30333))
}
const fn default_max_peers() -> usize {
    50
}

impl Default for P2pConfig {
    fn default() -> Self {
        Self {
            listen: default_p2p_listen(),
            bootstrap: Vec::new(),
            node_key: None,
            max_peers: default_max_peers(),
        }
    }
}

/// `[rpc]`: the JSON-RPC server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcSection {
    /// Whether to serve JSON-RPC at all.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// HTTP and WebSocket address.
    #[serde(default = "default_rpc_listen")]
    pub listen: SocketAddr,
    /// Origins allowed by CORS (`"*"` for any; empty: no CORS headers).
    #[serde(default)]
    pub cors: Vec<String>,
}

const fn default_true() -> bool {
    true
}
fn default_rpc_listen() -> SocketAddr {
    artex_rpc::DEFAULT_LISTEN_ADDR
}

impl Default for RpcSection {
    fn default() -> Self {
        Self { enabled: true, listen: default_rpc_listen(), cors: Vec::new() }
    }
}

/// `[consensus]`: timeouts of the BFT engine ([`Self::timeouts`]).
///
/// `block_time_ms` also paces the single-validator producer of `dev`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsensusConfig {
    /// Pause between committing a block and starting the next height (the
    /// commit timeout), milliseconds. The block interval is this plus one
    /// round of proposal and votes.
    #[serde(default = "default_block_time")]
    pub block_time_ms: u64,
    /// How long to wait for a proposal in round 0, milliseconds.
    #[serde(default = "default_propose_timeout")]
    pub propose_timeout_ms: u64,
    /// How long to wait for more prevotes after 2/3+ of any, milliseconds.
    #[serde(default = "default_vote_timeout")]
    pub prevote_timeout_ms: u64,
    /// How long to wait for more precommits after 2/3+ of any, milliseconds.
    #[serde(default = "default_vote_timeout")]
    pub precommit_timeout_ms: u64,
    /// Added to every timeout per round, milliseconds.
    #[serde(default = "default_timeout_delta")]
    pub timeout_delta_ms: u64,
    /// How often a validator re-sends its latest messages (lost messages
    /// would otherwise stall a round), milliseconds.
    #[serde(default = "default_rebroadcast")]
    pub rebroadcast_ms: u64,
}

const fn default_block_time() -> u64 {
    1_000
}
const fn default_propose_timeout() -> u64 {
    3_000
}
const fn default_vote_timeout() -> u64 {
    1_000
}
const fn default_timeout_delta() -> u64 {
    500
}
const fn default_rebroadcast() -> u64 {
    1_000
}

impl Default for ConsensusConfig {
    fn default() -> Self {
        Self {
            block_time_ms: default_block_time(),
            propose_timeout_ms: default_propose_timeout(),
            prevote_timeout_ms: default_vote_timeout(),
            precommit_timeout_ms: default_vote_timeout(),
            timeout_delta_ms: default_timeout_delta(),
            rebroadcast_ms: default_rebroadcast(),
        }
    }
}

impl ConsensusConfig {
    /// [`Self::block_time_ms`] as a duration.
    pub fn block_time(&self) -> Duration {
        Duration::from_millis(self.block_time_ms)
    }

    /// The engine's round timeouts; `timeout_delta_ms` is the per-round
    /// increase of all three step timeouts.
    pub fn timeouts(&self) -> Timeouts {
        let ms = Duration::from_millis;
        Timeouts {
            propose: ms(self.propose_timeout_ms),
            propose_delta: ms(self.timeout_delta_ms),
            prevote: ms(self.prevote_timeout_ms),
            prevote_delta: ms(self.timeout_delta_ms),
            precommit: ms(self.precommit_timeout_ms),
            precommit_delta: ms(self.timeout_delta_ms),
            commit: ms(self.block_time_ms),
            rebroadcast: ms(self.rebroadcast_ms),
        }
    }

    fn validate(&self) -> Result<(), String> {
        const MAX_MS: u64 = 10 * 60 * 1000;
        for (name, v) in [
            ("block_time_ms", self.block_time_ms),
            ("propose_timeout_ms", self.propose_timeout_ms),
            ("prevote_timeout_ms", self.prevote_timeout_ms),
            ("precommit_timeout_ms", self.precommit_timeout_ms),
            ("rebroadcast_ms", self.rebroadcast_ms),
        ] {
            if v == 0 || v > MAX_MS {
                return Err(format!("consensus.{name} must be between 1 and {MAX_MS}"));
            }
        }
        if self.timeout_delta_ms > MAX_MS {
            return Err(format!("consensus.timeout_delta_ms must be at most {MAX_MS}"));
        }
        Ok(())
    }
}

impl NodeConfig {
    /// Read and validate a config file; relative paths are resolved
    /// against its directory.
    pub fn load(path: &Path) -> Result<Self, NodeError> {
        let text = read_text(path)?;
        let mut config: Self = toml::from_str(&text)
            .map_err(|e| NodeError::Config(format!("{}: {e}", path.display())))?;
        let base = path.parent().unwrap_or(Path::new("."));
        config.resolve_paths(base);
        config.validate().map_err(|e| NodeError::Config(format!("{}: {e}", path.display())))?;
        Ok(config)
    }

    /// Encode as TOML.
    pub fn to_toml(&self) -> Result<String, NodeError> {
        toml::to_string(self).map_err(|e| NodeError::Config(format!("cannot encode config: {e}")))
    }

    /// Write as TOML, with `header` (comment lines) on top.
    pub fn save(&self, path: &Path, header: &str) -> Result<(), NodeError> {
        let text = format!("{header}{}", self.to_toml()?);
        write_text(path, &text)
    }

    fn resolve_paths(&mut self, base: &Path) {
        let resolve = |p: &mut PathBuf| {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        };
        resolve(&mut self.data_dir);
        resolve(&mut self.genesis);
        if let Some(p) = self.validator_key.as_mut() {
            resolve(p);
        }
        if let Some(p) = self.p2p.node_key.as_mut() {
            resolve(p);
        }
    }

    fn validate(&self) -> Result<(), String> {
        if self.p2p.max_peers == 0 {
            return Err("p2p.max_peers must be at least 1".into());
        }
        if self.p2p.bootstrap.iter().any(|b| b.trim().is_empty() || !b.contains(':')) {
            return Err("p2p.bootstrap entries must be host:port".into());
        }
        self.consensus.validate()
    }

    /// Path of the node identity key.
    pub fn node_key_path(&self) -> PathBuf {
        self.p2p.node_key.clone().unwrap_or_else(|| self.data_dir.join("node.key"))
    }

    /// Path of the database file.
    pub fn database_path(&self) -> PathBuf {
        database_path(&self.data_dir)
    }
}

/// Database file inside a data directory.
pub fn database_path(data_dir: &Path) -> PathBuf {
    data_dir.join("chain.redb")
}

#[cfg(test)]
mod tests {
    use super::*;
    use artex_crypto::Keypair;
    use artex_primitives::ONE_COIN;

    fn genesis_file() -> GenesisFile {
        let v = Keypair::from_seed(&[1; 32]);
        GenesisFile {
            chain_id: 7777,
            timestamp_ms: 1_767_225_600_000,
            gas_limit: 30_000_000,
            base_fee_per_gas: 1_000_000_000,
            accounts: vec![GenesisAccountEntry {
                address: format!("{:#x}", Address::repeat_byte(0xaa)),
                balance: "1000000000000000000".into(),
            }],
            validators: vec![GenesisValidatorEntry {
                public_key: format!("0x{}", hex::encode(v.public_key().as_bytes())),
                power: 1,
            }],
        }
    }

    #[test]
    fn genesis_roundtrip() {
        let file = genesis_file();
        let genesis = file.to_genesis().unwrap();
        assert_eq!(genesis.accounts[0].balance, ONE_COIN);
        assert_eq!(GenesisFile::from_genesis(&genesis), file);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("g.json");
        file.save(&path).unwrap();
        assert_eq!(GenesisFile::load_genesis(&path).unwrap(), genesis);
    }

    #[test]
    fn genesis_rejects_bad_fields() {
        type Case = (fn(&mut GenesisFile), &'static str);
        let cases: Vec<Case> = vec![
            (|g| g.chain_id = 0, "chain id"),
            (|g| g.gas_limit = 0, "gas limit"),
            (|g| g.base_fee_per_gas = 1, "below the protocol minimum"),
            (|g| g.accounts[0].address = "0x1234".into(), "40 hex digits"),
            (|g| g.accounts[0].address = "aa".repeat(20), "start with 0x"),
            (|g| g.accounts[0].balance = "-1".into(), "not a decimal"),
            (|g| g.accounts[0].balance = "1.5".into(), "not a decimal"),
            (|g| g.accounts[0].balance = format!("0x1{}", "0".repeat(64)), "amount"),
            (|g| g.accounts.push(g.accounts[0].clone()), "duplicate"),
            (|g| g.accounts[0].address = format!("{:#x}", KEY_REGISTRY_ADDRESS), "key registry"),
            (|g| g.validators[0].public_key = "0x1234".into(), "public_key"),
            (|g| g.validators[0].power = 0, "zero voting power"),
            (|g| g.validators.clear(), "empty"),
            (|g| g.validators.push(g.validators[0].clone()), "duplicate validator"),
        ];
        for (mutate, expected) in cases {
            let mut g = genesis_file();
            mutate(&mut g);
            let err = g.to_genesis().unwrap_err();
            assert!(err.contains(expected), "expected {expected:?} in {err:?}");
        }
    }

    #[test]
    fn genesis_json_rejects_unknown_fields_and_number_balances() {
        let mut v = serde_json::to_value(genesis_file()).unwrap();
        v["extra"] = serde_json::json!(1);
        assert!(serde_json::from_value::<GenesisFile>(v).is_err());
        let mut v = serde_json::to_value(genesis_file()).unwrap();
        v["accounts"][0]["balance"] = serde_json::json!(1);
        assert!(serde_json::from_value::<GenesisFile>(v).is_err());
        assert_eq!(parse_wei("0x10").unwrap(), U256::from(16));
        assert!(parse_wei("0x").is_err());
        assert!(parse_wei("").is_err());
    }

    #[test]
    fn config_defaults_and_relative_paths() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "data_dir = \"data\"\ngenesis = \"g.json\"\n").unwrap();
        let c = NodeConfig::load(&path).unwrap();
        assert_eq!(c.data_dir, dir.path().join("data"));
        assert_eq!(c.genesis, dir.path().join("g.json"));
        assert_eq!(c.validator_key, None);
        assert_eq!(c.p2p, P2pConfig::default());
        assert_eq!(c.rpc, RpcSection::default());
        assert_eq!(c.consensus, ConsensusConfig::default());
        assert_eq!(c.node_key_path(), dir.path().join("data/node.key"));
    }

    #[test]
    fn config_full_and_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let text = r#"
data_dir = "/var/lib/artex"
genesis = "genesis.json"
validator_key = "v.key"

[p2p]
listen = "0.0.0.0:4000"
bootstrap = ["10.0.0.2:30333", "node1.example.org:30333"]
node_key = "n.key"
max_peers = 10

[rpc]
enabled = false
listen = "0.0.0.0:9000"
cors = ["*"]

[consensus]
block_time_ms = 500
"#;
        fs::write(&path, text).unwrap();
        let c = NodeConfig::load(&path).unwrap();
        assert_eq!(c.data_dir, PathBuf::from("/var/lib/artex"));
        assert_eq!(c.validator_key, Some(dir.path().join("v.key")));
        assert_eq!(c.p2p.bootstrap.len(), 2);
        assert_eq!(c.p2p.listen.port(), 4000);
        assert!(!c.rpc.enabled);
        assert_eq!(c.consensus.block_time_ms, 500);
        assert_eq!(c.consensus.propose_timeout_ms, 3_000);
        // Serialising and loading again gives the same (absolute) config.
        let again = dir.path().join("again.toml");
        c.save(&again, "# test\n").unwrap();
        assert_eq!(NodeConfig::load(&again).unwrap(), c);
    }

    #[test]
    fn config_rejects_bad_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        for extra in [
            "typo = 1\n",
            "[p2p]\nlisten = \"nonsense\"\n",
            "[p2p]\nmax_peers = 0\n",
            "[p2p]\nbootstrap = [\"no-port\"]\n",
            "[consensus]\nblock_time_ms = 0\n",
            "[rpc]\nunknown = true\n",
        ] {
            fs::write(&path, format!("data_dir = \"d\"\ngenesis = \"g\"\n{extra}")).unwrap();
            assert!(NodeConfig::load(&path).is_err(), "{extra:?}");
        }
        fs::write(&path, "genesis = \"g\"\n").unwrap();
        assert!(NodeConfig::load(&path).is_err(), "data_dir is required");
    }
}
