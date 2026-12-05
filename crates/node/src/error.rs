//! Node-level errors (start-up, configuration, block production, consensus).

use artex_interfaces::{AppError, StorageError};
use std::path::PathBuf;

/// Everything that can stop the node from starting or producing blocks.
#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    /// A file could not be read or written.
    #[error("{path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// The operating system error.
        source: std::io::Error,
    },
    /// A configuration or genesis file is invalid.
    #[error("{0}")]
    Config(String),
    /// A key file is invalid.
    #[error("key file {path}: {reason}")]
    Key {
        /// The key file.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },
    /// Storage failed.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// The application refused or failed.
    #[error(transparent)]
    App(#[from] AppError),
    /// Signing failed.
    #[error("signing failed: {0}")]
    Crypto(#[from] artex_crypto::CryptoError),
    /// The network service could not start.
    #[error(transparent)]
    Network(#[from] artex_network::StartError),
    /// The RPC server could not start.
    #[error(transparent)]
    Rpc(#[from] artex_rpc::RpcServerError),
    /// The consensus engine halted (e.g. a storage failure).
    #[error("consensus halted: {0}")]
    Consensus(String),
}

impl NodeError {
    /// A [`NodeError::Io`] for `path`.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io { path: path.into(), source }
    }
}
