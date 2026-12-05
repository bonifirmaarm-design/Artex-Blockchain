//! The `artex-wallet` command line. See the library documentation.

use artex_primitives::{Address, B256, Bytes, U256};
use artex_wallet::rpc::{CallArgs, to_hex};
use artex_wallet::units::{format_coins, parse_coins, parse_gwei};
use artex_wallet::{
    COIN_SYMBOL, DEFAULT_RPC_URL, RpcClient, TxReceipt, TxRequest, WalletError, abi, keyfile,
    send_transaction, wait_for_receipt,
};
use clap::{Args, Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "artex-wallet", version, about = "Artex post-quantum wallet")]
struct Cli {
    /// JSON-RPC endpoint of an Artex node.
    #[arg(long, global = true, default_value = DEFAULT_RPC_URL)]
    rpc: String,
    #[command(subcommand)]
    command: Command,
}

/// Fee, gas and nonce overrides shared by `send` and `deploy`.
#[derive(Args)]
struct TxOptions {
    /// Gas limit (default: estimated by the node).
    #[arg(long)]
    gas_limit: Option<u64>,
    /// Maximum fee per gas, in gwei (default: 2 × base fee + tip).
    #[arg(long)]
    max_fee: Option<String>,
    /// Priority fee (tip) per gas, in gwei (default: from the node).
    #[arg(long)]
    tip: Option<String>,
    /// Nonce (default: next nonce from the node).
    #[arg(long)]
    nonce: Option<u64>,
    /// Refuse to sign unless the node reports this chain id (recommended:
    /// a wrong or malicious RPC endpoint could otherwise get a transaction
    /// valid on another network).
    #[arg(long)]
    chain_id: Option<u64>,
    /// Do not wait for the receipt.
    #[arg(long)]
    no_wait: bool,
    /// How long to wait for the receipt, seconds.
    #[arg(long, default_value_t = 60)]
    timeout: u64,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new ML-DSA-65 key and save its seed to FILE.
    New {
        /// Where to write the key file (must not exist).
        file: PathBuf,
    },
    /// Show the address of a key file.
    Address {
        /// Key file created by `new`.
        file: PathBuf,
    },
    /// Print the full public key (hex) of a key file.
    PublicKey {
        /// Key file created by `new`.
        file: PathBuf,
    },
    /// Show the balance of an address.
    Balance {
        /// 0x-prefixed address.
        address: String,
    },
    /// Send coins, or call a contract (`--data` or `--sig`).
    Send {
        /// Key file of the sender.
        #[arg(long)]
        key: PathBuf,
        /// Recipient address.
        #[arg(long)]
        to: String,
        /// Amount: whole coins with decimals (`1.5`), or `…gwei` / `…wei`.
        #[arg(long, default_value = "0")]
        value: String,
        /// Raw call data (hex).
        #[arg(long, conflicts_with = "sig")]
        data: Option<String>,
        /// Function signature, e.g. "transfer(address,uint256)"; its
        /// arguments follow as positional values.
        #[arg(long)]
        sig: Option<String>,
        /// Arguments for --sig.
        args: Vec<String>,
        #[command(flatten)]
        opts: TxOptions,
    },
    /// Deploy a contract.
    Deploy {
        /// Key file of the deployer.
        #[arg(long)]
        key: PathBuf,
        /// Init code: hex, or a file holding hex.
        #[arg(long)]
        bytecode: String,
        /// Constructor signature, e.g. "constructor(uint256)"; its arguments
        /// follow as positional values.
        #[arg(long)]
        sig: Option<String>,
        /// Arguments for --sig.
        args: Vec<String>,
        /// Coins sent to the constructor.
        #[arg(long, default_value = "0")]
        value: String,
        #[command(flatten)]
        opts: TxOptions,
    },
    /// Call a contract without sending a transaction (eth_call).
    Call {
        /// Contract address.
        #[arg(long)]
        to: String,
        /// Raw call data (hex).
        #[arg(long, conflicts_with = "sig")]
        data: Option<String>,
        /// Function signature, e.g. "balanceOf(address)".
        #[arg(long)]
        sig: Option<String>,
        /// Arguments for --sig.
        args: Vec<String>,
        /// Caller address.
        #[arg(long)]
        from: Option<String>,
    },
    /// Show the receipt of a transaction.
    Receipt {
        /// Transaction hash.
        hash: String,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let client = RpcClient::new(cli.rpc);
    let result = match cli.command {
        Command::New { file } => keyfile::create(&file).map(|k| {
            println!("address: {}", k.address());
            println!("key saved to {} — keep it secret, there is no recovery", file.display());
        }),
        Command::Address { file } => keyfile::load(&file).map(|k| println!("{}", k.address())),
        Command::PublicKey { file } => {
            keyfile::load(&file).map(|k| println!("{}", to_hex(k.public_key().as_bytes())))
        }
        Command::Balance { address } => balance(&client, &address),
        Command::Send { key, to, value, data, sig, args, opts } => {
            send(&client, &key, &to, &value, data.as_deref(), sig.as_deref(), &args, &opts)
        }
        Command::Deploy { key, bytecode, sig, args, value, opts } => {
            deploy(&client, &key, &bytecode, sig.as_deref(), &args, &value, &opts)
        }
        Command::Call { to, data, sig, args, from } => {
            call(&client, &to, data.as_deref(), sig.as_deref(), &args, from.as_deref())
        }
        Command::Receipt { hash } => receipt(&client, &hash),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            if let WalletError::Rpc { data: Some(data), .. } = &e {
                eprintln!("data: {data}");
            }
            ExitCode::FAILURE
        }
    }
}

fn parse_address(s: &str) -> Result<Address, WalletError> {
    let digits = s.trim().strip_prefix("0x").unwrap_or(s.trim());
    match hex::decode(digits) {
        Ok(b) if b.len() == 20 => Ok(Address::from_slice(&b)),
        _ => Err(WalletError::Input(format!("invalid address {s:?}"))),
    }
}

fn parse_hex(s: &str, what: &str) -> Result<Vec<u8>, WalletError> {
    let t = s.trim();
    hex::decode(t.strip_prefix("0x").unwrap_or(t))
        .map_err(|_| WalletError::Input(format!("{what} is not valid hex")))
}

/// Call data from `--data` or `--sig` + arguments.
fn call_data(data: Option<&str>, sig: Option<&str>, args: &[String]) -> Result<Bytes, WalletError> {
    match (data, sig) {
        (Some(d), _) => {
            if !args.is_empty() {
                return Err(WalletError::Input("positional arguments need --sig".into()));
            }
            parse_hex(d, "--data").map(Bytes::from)
        }
        (None, Some(sig)) => abi::encode_call(sig, args).map(Bytes::from),
        (None, None) if args.is_empty() => Ok(Bytes::new()),
        (None, None) => Err(WalletError::Input("positional arguments need --sig".into())),
    }
}

/// Bytecode given inline as hex, or as a path to a file holding hex.
fn load_bytecode(arg: &str) -> Result<Vec<u8>, WalletError> {
    let t = arg.trim();
    let looks_hex =
        t.starts_with("0x") || (!t.is_empty() && t.bytes().all(|b| b.is_ascii_hexdigit()));
    if looks_hex && !Path::new(t).exists() {
        return parse_hex(t, "--bytecode");
    }
    let text = std::fs::read_to_string(t)
        .map_err(|e| WalletError::Input(format!("cannot read bytecode file {t}: {e}")))?;
    parse_hex(&text, "bytecode file")
}

fn request(value: &str, opts: &TxOptions) -> Result<TxRequest, WalletError> {
    Ok(TxRequest {
        value: parse_coins(value)?,
        gas_limit: opts.gas_limit,
        max_fee_per_gas: opts.max_fee.as_deref().map(parse_gwei).transpose()?,
        max_priority_fee_per_gas: opts.tip.as_deref().map(parse_gwei).transpose()?,
        nonce: opts.nonce,
        chain_id: opts.chain_id,
        ..TxRequest::default()
    })
}

fn submit(
    client: &RpcClient,
    key_path: &Path,
    req: &TxRequest,
    opts: &TxOptions,
) -> Result<Option<TxReceipt>, WalletError> {
    let key = keyfile::load(key_path)?;
    println!("from:    {}", key.address());
    let hash = send_transaction(client, &key, req)?;
    println!("tx hash: {hash:#x}");
    if opts.no_wait {
        return Ok(None);
    }
    let receipt = wait_for_receipt(client, hash, Duration::from_secs(opts.timeout))?;
    println!(
        "status:  {} (block {}, gas used {})",
        if receipt.status { "success" } else { "FAILED" },
        receipt.block_number,
        receipt.gas_used
    );
    Ok(Some(receipt))
}

fn balance(client: &RpcClient, address: &str) -> Result<(), WalletError> {
    let wei = client.balance(parse_address(address)?)?;
    println!("{} {COIN_SYMBOL} ({wei} wei)", format_coins(wei));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn send(
    client: &RpcClient,
    key: &Path,
    to: &str,
    value: &str,
    data: Option<&str>,
    sig: Option<&str>,
    args: &[String],
    opts: &TxOptions,
) -> Result<(), WalletError> {
    let mut req = request(value, opts)?;
    req.to = Some(parse_address(to)?);
    req.data = call_data(data, sig, args)?;
    if let Some(r) = submit(client, key, &req, opts)?
        && !r.status
    {
        return Err(WalletError::Input("the transaction was included but reverted".into()));
    }
    Ok(())
}

fn deploy(
    client: &RpcClient,
    key: &Path,
    bytecode: &str,
    sig: Option<&str>,
    args: &[String],
    value: &str,
    opts: &TxOptions,
) -> Result<(), WalletError> {
    let mut code = load_bytecode(bytecode)?;
    match sig {
        Some(sig) => code.extend_from_slice(&abi::encode_constructor(sig, args)?),
        None if !args.is_empty() => {
            return Err(WalletError::Input("constructor arguments need --sig".into()));
        }
        None => {}
    }
    let mut req = request(value, opts)?;
    req.data = Bytes::from(code);
    match submit(client, key, &req, opts)? {
        Some(r) if r.status => match r.contract_address {
            Some(a) => println!("contract: {a}"),
            None => println!("contract: (no address in receipt)"),
        },
        Some(_) => return Err(WalletError::Input("the deployment reverted".into())),
        None => {}
    }
    Ok(())
}

fn call(
    client: &RpcClient,
    to: &str,
    data: Option<&str>,
    sig: Option<&str>,
    args: &[String],
    from: Option<&str>,
) -> Result<(), WalletError> {
    let call = CallArgs {
        from: from.map(parse_address).transpose()?,
        to: Some(parse_address(to)?),
        value: U256::ZERO,
        data: call_data(data, sig, args)?,
    };
    let output = client.call(&call)?;
    println!("{}", to_hex(&output));
    if output.len() == 32
        && let Some(v) = abi::decode_uint(&output)
    {
        println!("uint256: {v}");
    }
    Ok(())
}

fn receipt(client: &RpcClient, hash: &str) -> Result<(), WalletError> {
    let bytes = parse_hex(hash, "transaction hash")?;
    if bytes.len() != 32 {
        return Err(WalletError::Input("a transaction hash has 32 bytes".into()));
    }
    match client.receipt(B256::from_slice(&bytes))? {
        Some(r) => {
            let text = serde_json::to_string_pretty(&r)
                .map_err(|e| WalletError::Response(e.to_string()))?;
            println!("{text}");
            Ok(())
        }
        None => Err(WalletError::Input("no receipt: unknown or still pending".into())),
    }
}
