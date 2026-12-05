/// Errors produced by `artex-crypto`.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    /// A byte string had the wrong length for the requested type.
    #[error("invalid length for {kind}: expected {expected} bytes, got {actual}")]
    InvalidLength {
        /// What was being decoded.
        kind: &'static str,
        /// Expected length in bytes.
        expected: usize,
        /// Actual length in bytes.
        actual: usize,
    },
    /// A key could not be parsed.
    #[error("invalid {0}")]
    InvalidKey(&'static str),
    /// A signature did not verify against the given key, domain and message.
    #[error("signature verification failed")]
    InvalidSignature,
    /// The signing primitive failed.
    #[error("signing failed")]
    SigningFailed,
    /// The peer sent a low-order X25519 point (no contributory behaviour).
    #[error("non-contributory key exchange")]
    NonContributory,
    /// The operating system random number generator failed.
    #[error("random number generator failure")]
    Rng,
    /// A hex string could not be parsed.
    #[error("invalid hex: {0}")]
    Hex(String),
}

pub(crate) fn check_len(
    kind: &'static str,
    expected: usize,
    bytes: &[u8],
) -> Result<(), CryptoError> {
    if bytes.len() == expected {
        Ok(())
    } else {
        Err(CryptoError::InvalidLength { kind, expected, actual: bytes.len() })
    }
}
