//! Tests of the handshake state machine (over in-memory pipes) and of the
//! service over real TCP on 127.0.0.1.

#![allow(clippy::arithmetic_side_effects)] // test arithmetic on small known values

mod handshake;
mod hardening;
mod policy;
mod tcp;

use crate::handshake::LocalIdentity;
use artex_crypto::Keypair;
use std::future::Future;
use std::time::Duration;

const CHAIN: u64 = 7777;

fn key(n: u8) -> Keypair {
    Keypair::from_seed(&[n; 32])
}

fn identity(n: u8) -> LocalIdentity {
    LocalIdentity::new(key(n), CHAIN)
}

/// Fail the test instead of hanging forever.
async fn within<T>(what: &str, fut: impl Future<Output = T>) -> T {
    match tokio::time::timeout(Duration::from_secs(60), fut).await {
        Ok(v) => v,
        Err(_) => panic!("timed out: {what}"),
    }
}
