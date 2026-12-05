//! Wallet errors.

use serde_json::Value;
use std::path::PathBuf;

/// Everything that can go wrong in the wallet.
#[derive(Debug, thiserror::Error)]
pub enum WalletError {
    /// Bad user input (amount, address, hex, ABI arguments, …).
    #[error("{0}")]
    Input(String),
    /// A key file could not be read, parsed or written.
    #[error("key file {path}: {reason}")]
    Key {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        reason: String,
    },
    /// The HTTP request failed (connection, TLS, status).
    #[error("request to {url} failed: {reason}")]
    Http {
        /// The endpoint.
        url: String,
        /// What went wrong.
        reason: String,
    },
    /// The node answered with a JSON-RPC error.
    #[error("RPC error {code}: {message}")]
    Rpc {
        /// JSON-RPC error code.
        code: i64,
        /// Error message.
        message: String,
        /// Optional error data (e.g. revert data).
        data: Option<Value>,
    },
    /// The node's answer did not have the expected shape.
    #[error("unexpected RPC response: {0}")]
    Response(String),
    /// Signing failed.
    #[error("signing failed: {0}")]
    Sign(String),
    /// Waiting for something took too long.
    #[error("timed out waiting for {0}")]
    Timeout(String),
}

impl WalletError {
    pub(crate) fn input(msg: impl Into<String>) -> Self {
        Self::Input(msg.into())
    }

    pub(crate) fn response(msg: impl Into<String>) -> Self {
        Self::Response(msg.into())
    }
}
