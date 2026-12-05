//! # artex-node
//!
//! **Поток:** C · **Этап:** 3 (сборка модулей), 7 (запуск сети) · **Статус:** заготовка
//!
//! Узел соединяет модули через трейты из `artex-interfaces`. Пока модули не
//! готовы, бинарник умеет только показывать параметры протокола.

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "artex-node", version, about = "Artex post-quantum blockchain node")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show protocol parameters and module status.
    Info,
}

fn main() {
    match Cli::parse().command {
        Command::Info => print_info(),
    }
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
        ("storage", "stage 2 — not started"),
        ("execution", "stage 2 — not started"),
        ("txpool", "stage 3 — not started"),
        ("network", "stage 4 — not started"),
        ("consensus", "stage 5 — not started"),
        ("rpc", "stage 6 — not started"),
    ] {
        println!("  {name:<12} {status}");
    }
}
