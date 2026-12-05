//! The `artex-node` command line.

use artex_node::config::{GenesisFile, NodeConfig, database_path, parse_address, parse_wei};
use artex_node::dev::{self, DevOptions};
use artex_node::testnet::{self, TestnetOptions};
use artex_node::{Node, NodeError, RunningNode, keys};
use artex_primitives::{Address, ONE_COIN, U256};
use clap::{Parser, Subcommand};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "artex-node", version, about = "Artex post-quantum blockchain node")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a new ML-DSA-65 key (hex seed file, as `artex-wallet new`).
    Keygen {
        /// Where to write the key (must not exist).
        #[arg(long)]
        out: PathBuf,
    },
    /// Create a database from a genesis file (optional: `run` does it too).
    Init {
        /// genesis.json
        #[arg(long)]
        genesis: PathBuf,
        /// Data directory.
        #[arg(long)]
        data_dir: PathBuf,
    },
    /// Run a single-validator development chain (no network, like anvil).
    Dev {
        /// Time between blocks, milliseconds.
        #[arg(long, default_value_t = 1000)]
        block_time: u64,
        /// JSON-RPC address.
        #[arg(long, default_value = "127.0.0.1:8545")]
        rpc: SocketAddr,
        /// CORS origin allowed by RPC (repeatable).
        #[arg(long = "cors", default_value = "*")]
        cors: Vec<String>,
        /// Chain id.
        #[arg(long, default_value_t = dev::DEV_CHAIN_ID)]
        chain_id: u64,
        /// Number of funded dev accounts.
        #[arg(long, default_value_t = dev::DEFAULT_DEV_ACCOUNTS)]
        accounts: u32,
        /// Balance of each dev account, whole coins.
        #[arg(long, default_value_t = dev::DEFAULT_DEV_BALANCE_COINS)]
        balance: u64,
        /// Fund an extra genesis account: ADDRESS or ADDRESS=COINS (default
        /// 1000 coins). Repeatable.
        #[arg(long = "fund", value_name = "ADDRESS[=COINS]")]
        fund: Vec<String>,
        /// Keep the chain in this directory (default: in memory).
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Run a node from its config.toml (validators run BFT consensus).
    Run {
        /// config.toml
        #[arg(long)]
        config: PathBuf,
    },
    /// Generate keys, genesis.json and per-node config.toml for a testnet.
    Testnet {
        /// Number of validators.
        #[arg(long)]
        validators: usize,
        /// Output directory.
        #[arg(long)]
        out: PathBuf,
        /// Number of extra full (non-validator) nodes.
        #[arg(long, default_value_t = 0)]
        full_nodes: usize,
        /// Chain id.
        #[arg(long, default_value_t = testnet::DEFAULT_CHAIN_ID)]
        chain_id: u64,
        /// One host per node, comma-separated (IPs or DNS names; validators
        /// first). Default: all nodes on 127.0.0.1 with consecutive ports.
        #[arg(long, value_delimiter = ',')]
        hosts: Vec<String>,
        /// Peer-to-peer port (first port in local mode).
        #[arg(long, default_value_t = testnet::DEFAULT_P2P_PORT)]
        p2p_port: u16,
        /// RPC port (first port in local mode).
        #[arg(long, default_value_t = testnet::DEFAULT_RPC_PORT)]
        rpc_port: u16,
        /// Faucet balance, whole coins.
        #[arg(long, default_value_t = testnet::DEFAULT_FAUCET_COINS)]
        faucet_coins: u64,
        /// Target time between blocks, milliseconds.
        #[arg(long, default_value_t = 1000)]
        block_time: u64,
    },
    /// Show protocol parameters and module status.
    Info,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_logging();
    let result = match cli.command {
        Command::Keygen { out } => keygen(&out),
        Command::Init { genesis, data_dir } => init(&genesis, &data_dir),
        Command::Dev { block_time, rpc, cors, chain_id, accounts, balance, fund, data_dir } => {
            parse_fund(&fund).and_then(|fund| {
                let opts = DevOptions {
                    chain_id,
                    block_time: Duration::from_millis(block_time),
                    rpc_listen: rpc,
                    cors,
                    accounts,
                    account_balance: ONE_COIN.saturating_mul(U256::from(balance)),
                    fund,
                    data_dir,
                };
                block_on(run_dev(opts))
            })
        }
        Command::Run { config } => block_on(run(config)),
        Command::Testnet {
            validators,
            out,
            full_nodes,
            chain_id,
            hosts,
            p2p_port,
            rpc_port,
            faucet_coins,
            block_time,
        } => {
            let opts = TestnetOptions {
                validators,
                full_nodes,
                out,
                chain_id,
                hosts: hosts.into_iter().map(|h| h.trim().to_string()).collect(),
                p2p_port,
                rpc_port,
                faucet_coins,
                block_time_ms: block_time,
                timestamp_ms: None,
            };
            generate_testnet(&opts)
        }
        Command::Info => {
            print_info();
            Ok(())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn init_logging() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ =
        tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).try_init();
}

fn block_on<F: Future<Output = Result<(), NodeError>>>(fut: F) -> Result<(), NodeError> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("artex")
        .build()
        .map_err(|e| NodeError::Config(format!("cannot start the async runtime: {e}")))?;
    runtime.block_on(fut)
}

/// Resolves on Ctrl-C or (on Unix) SIGTERM, as sent by `docker stop`.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// Run until Ctrl-C / SIGTERM, or until the consensus engine halts (then
/// exit with an error, so a supervisor can restart the node).
async fn run_until_signal(running: RunningNode) -> Result<(), NodeError> {
    let result = tokio::select! {
        () = shutdown_signal() => Ok(()),
        reason = running.consensus_halted() => Err(NodeError::Consensus(reason)),
    };
    tracing::info!("shutting down");
    running.shutdown().await;
    result
}

fn keygen(out: &std::path::Path) -> Result<(), NodeError> {
    let key = keys::generate_key(out)?;
    println!("address:    {}", key.address());
    println!("public key: 0x{}", hex::encode(key.public_key().as_bytes()));
    println!("key saved to {} — keep it secret", out.display());
    Ok(())
}

fn init(genesis: &std::path::Path, data_dir: &std::path::Path) -> Result<(), NodeError> {
    let genesis = GenesisFile::load_genesis(genesis)?;
    let node = Node::open(data_dir, genesis)?;
    println!("chain id:     {}", node.genesis.chain_id);
    println!("genesis hash: {}", node.genesis_hash);
    println!("database:     {}", database_path(data_dir).display());
    Ok(())
}

fn parse_fund(entries: &[String]) -> Result<Vec<(Address, U256)>, NodeError> {
    entries
        .iter()
        .map(|entry| {
            let (addr, coins) = match entry.split_once('=') {
                Some((a, c)) => (a, Some(c)),
                None => (entry.as_str(), None),
            };
            let address = parse_address(addr)
                .map_err(|e| NodeError::Config(format!("--fund {entry}: {e}")))?;
            let coins = match coins {
                Some(c) => {
                    parse_wei(c).map_err(|e| NodeError::Config(format!("--fund {entry}: {e}")))?
                }
                None => U256::from(1000u64),
            };
            Ok((address, ONE_COIN.saturating_mul(coins)))
        })
        .collect()
}

async fn run_dev(opts: DevOptions) -> Result<(), NodeError> {
    let chain_id = opts.chain_id;
    let block_time = opts.block_time;
    let dev = dev::start_dev(opts).await?;
    println!();
    println!("Artex dev chain — DO NOT use these keys for real value");
    println!("  chain id    {chain_id}");
    println!("  block time  {} ms", block_time.as_millis());
    if let Some(url) = dev.running.rpc_url() {
        println!("  RPC         {url}");
    }
    println!("  validator   {}", dev::dev_validator_key().address());
    println!();
    println!("Funded accounts (seed = private key file content for artex-wallet --key):");
    for (i, key) in dev.accounts.iter().enumerate() {
        println!("  ({i}) {}  seed {}", key.address(), hex::encode(*key.seed()));
    }
    println!();
    run_until_signal(dev.running).await
}

async fn run(config_path: PathBuf) -> Result<(), NodeError> {
    let config = NodeConfig::load(&config_path)?;
    let running = artex_node::node::run_from_config(&config).await?;
    run_until_signal(running).await
}

fn generate_testnet(opts: &TestnetOptions) -> Result<(), NodeError> {
    let net = testnet::generate(opts)?;
    println!("testnet written to {}", opts.out.display());
    println!("  chain id  {}", net.genesis.chain_id);
    println!("  faucet    {} ({})", net.faucet, testnet::faucet_key_path(&opts.out).display());
    for node in &net.nodes {
        let role = match node.validator {
            Some(a) => format!("validator {a}"),
            None => "full node".to_string(),
        };
        println!("  {:<6} p2p {:<22} rpc {:<28} {role}", node.name, node.p2p_addr, node.rpc_url);
    }
    println!();
    println!("start a node: artex-node run --config {}/node0/config.toml", opts.out.display());
    Ok(())
}

fn print_info() {
    println!("Artex node v{}", env!("CARGO_PKG_VERSION"));
    println!();
    println!("Cryptography");
    println!("  signatures     ML-DSA-65 (FIPS 204)");
    println!("    public key   {} bytes", artex_crypto::PUBLIC_KEY_LEN);
    println!("    signature    {} bytes", artex_crypto::SIGNATURE_LEN);
    println!("  key exchange   ML-KEM-768 (FIPS 203) + X25519 hybrid");
    println!("    public key   {} bytes", artex_crypto::HYBRID_PUBLIC_KEY_LEN);
    println!("    ciphertext   {} bytes", artex_crypto::HYBRID_CIPHERTEXT_LEN);
    println!("  hashing        Keccak-256");
    println!();
    println!("Protocol");
    println!(
        "  tx type        0x{:02x} (post-quantum, EIP-2718 envelope)",
        artex_primitives::PQ_TX_TYPE
    );
    println!("  native coin    {} decimals", artex_primitives::NATIVE_DECIMALS);
    println!("  consensus      Tendermint-style BFT, quorum > 2/3 of voting power");
    println!();
    println!("Modules");
    for (name, status) in [
        ("crypto", "ready"),
        ("primitives", "ready"),
        ("interfaces", "ready"),
        ("storage", "ready"),
        ("execution", "ready"),
        ("txpool", "ready"),
        ("network", "ready"),
        ("consensus", "ready: Tendermint BFT with WAL"),
        ("rpc", "ready"),
        ("node", "ready: dev, run (BFT validators, full nodes), testnet, sync"),
    ] {
        println!("  {name:<12} {status}");
    }
}
