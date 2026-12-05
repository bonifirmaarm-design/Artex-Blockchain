//! # artex-wallet
//!
//! **Поток:** C · **Этап:** 6 · **Статус:** создание ключей готово
//!
//! Консольный кошелёк для постквантовых аккаунтов. Сейчас умеет создавать
//! ключи ML-DSA-65 и показывать адрес; отправка транзакций появится вместе
//! с RPC на этапе 6.
//!
//! Ключ хранится как hex-seed (32 байта) в файле с правами `0600`.
//! Шифрование файла паролем — задача этапа 6.

use artex_crypto::{Keypair, SEED_LEN, Seed};
use clap::{Parser, Subcommand};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "artex-wallet", version, about = "Artex post-quantum wallet")]
struct Cli {
    #[command(subcommand)]
    command: Command,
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
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Command::New { file } => new_key(&file),
        Command::Address { file } => load(&file).map(|k| println!("{}", k.address())),
        Command::PublicKey { file } => {
            load(&file).map(|k| println!("0x{}", hex::encode(k.public_key().as_bytes())))
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn new_key(file: &Path) -> Result<(), String> {
    let key = Keypair::generate().map_err(|e| e.to_string())?;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(file).map_err(|e| format!("cannot create {}: {e}", file.display()))?;
    let hex_seed = Zeroizing::new(hex::encode(*key.seed()));
    f.write_all(hex_seed.as_bytes()).map_err(|e| e.to_string())?;
    println!("address: {}", key.address());
    println!("key saved to {} — keep it secret, there is no recovery", file.display());
    Ok(())
}

fn load(file: &Path) -> Result<Keypair, String> {
    let text = Zeroizing::new(
        fs::read_to_string(file).map_err(|e| format!("cannot read {}: {e}", file.display()))?,
    );
    let bytes = Zeroizing::new(hex::decode(text.trim()).map_err(|_| "key file is not hex")?);
    let seed: Seed =
        bytes.as_slice().try_into().map_err(|_| format!("key file must hold {SEED_LEN} bytes"))?;
    let seed = Zeroizing::new(seed);
    Ok(Keypair::from_seed(&seed))
}
