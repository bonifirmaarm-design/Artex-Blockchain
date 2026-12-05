//! JSON-RPC error codes and the mapping of node errors onto them.
//!
//! Codes follow geth and EIP-1474 so that wallets and tools recognise them.

use crate::encoding;
use artex_interfaces::{ExecutionError, PoolError, StorageError};
use jsonrpsee::types::ErrorObjectOwned;

/// Invalid method parameters.
pub const INVALID_PARAMS: i32 = -32602;
/// Internal error of the node (storage failure, a bug).
pub const INTERNAL_ERROR: i32 = -32603;
/// Generic server error, as geth uses it: unknown block, historical state
/// unavailable, transaction refused by the pool, invalid call.
pub const SERVER_ERROR: i32 = -32000;
/// A request limit was exceeded (EIP-1474): block range or result size.
pub const LIMIT_EXCEEDED: i32 = -32005;
/// The call reverted; `data` holds the revert data (as geth).
pub const EXECUTION_REVERTED: i32 = 3;

/// Result of an RPC method.
pub(crate) type RpcResult<T> = Result<T, ErrorObjectOwned>;

pub(crate) fn invalid_params(message: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(INVALID_PARAMS, message, None::<()>)
}

pub(crate) fn internal(message: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(INTERNAL_ERROR, message, None::<()>)
}

pub(crate) fn server_error(message: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(SERVER_ERROR, message, None::<()>)
}

pub(crate) fn limit_exceeded(message: impl Into<String>) -> ErrorObjectOwned {
    ErrorObjectOwned::owned(LIMIT_EXCEEDED, message, None::<()>)
}

/// A storage failure: never the caller's fault.
pub(crate) fn storage(e: StorageError) -> ErrorObjectOwned {
    internal(format!("storage error: {e}"))
}

/// The requested block does not exist (yet).
pub(crate) fn header_not_found() -> ErrorObjectOwned {
    server_error("header not found")
}

/// State was requested for a block older than the head.
pub(crate) fn historical_state(number: u64) -> ErrorObjectOwned {
    server_error(format!(
        "historical state is not available for block {number}: this node keeps only the \
         latest state; query \"latest\""
    ))
}

/// A transaction refused by the pool, with geth's wording where it exists.
pub(crate) fn pool(e: PoolError) -> ErrorObjectOwned {
    let message = match e {
        PoolError::AlreadyKnown => "already known".to_string(),
        PoolError::ReplacementUnderpriced => "replacement transaction underpriced".to_string(),
        PoolError::Full => "txpool is full".to_string(),
        PoolError::TooLarge(n) => format!("oversized data: transaction is {n} bytes"),
        PoolError::Invalid(reason) => format!("invalid transaction: {reason}"),
    };
    server_error(message)
}

/// A failure of `Executor::call`.
pub(crate) fn execution(e: ExecutionError) -> ErrorObjectOwned {
    match e {
        ExecutionError::Storage(e) => storage(e),
        ExecutionError::InvalidTransaction { reason, .. } => server_error(reason),
        ExecutionError::GasLimitExceeded => server_error("gas limit exceeded"),
        ExecutionError::Internal(e) => internal(format!("execution error: {e}")),
    }
}

/// A reverted (or halted) call: code 3, the revert data in `data`, and the
/// decoded `Error(string)` reason in the message when there is one.
pub(crate) fn reverted(output: &[u8]) -> ErrorObjectOwned {
    let message = match revert_reason(output) {
        Some(reason) => format!("execution reverted: {reason}"),
        None => "execution reverted".to_string(),
    };
    ErrorObjectOwned::owned(EXECUTION_REVERTED, message, Some(encoding::data(output)))
}

/// Selector of Solidity's `Error(string)`.
const ERROR_SELECTOR: [u8; 4] = [0x08, 0xc3, 0x79, 0xa0];

/// Decode the reason of a `revert("...")` / `require(.., "...")`.
pub(crate) fn revert_reason(output: &[u8]) -> Option<String> {
    let (selector, body) = output.split_first_chunk::<4>()?;
    if *selector != ERROR_SELECTOR {
        return None;
    }
    let word = |at: usize| -> Option<usize> {
        let bytes = body.get(at..at.checked_add(32)?)?;
        let (high, low) = bytes.split_at(24);
        if high.iter().any(|b| *b != 0) {
            return None;
        }
        usize::try_from(u64::from_be_bytes(low.try_into().ok()?)).ok()
    };
    let offset = word(0)?;
    let len = word(offset)?;
    let start = offset.checked_add(32)?;
    let text = body.get(start..start.checked_add(len)?)?;
    Some(String::from_utf8_lossy(text).into_owned())
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)] // test arithmetic on small known values
mod tests {
    use super::*;

    /// ABI encoding of `Error(string)`.
    fn error_string(reason: &str) -> Vec<u8> {
        let mut out = ERROR_SELECTOR.to_vec();
        let mut word = [0u8; 32];
        word[31] = 32;
        out.extend_from_slice(&word);
        let mut len = [0u8; 32];
        len[24..].copy_from_slice(&(reason.len() as u64).to_be_bytes());
        out.extend_from_slice(&len);
        out.extend_from_slice(reason.as_bytes());
        out.resize(4 + (out.len() - 4).div_ceil(32) * 32, 0);
        out
    }

    #[test]
    fn decodes_revert_reasons() {
        assert_eq!(revert_reason(&error_string("not owner")).as_deref(), Some("not owner"));
        assert_eq!(revert_reason(&error_string("")).as_deref(), Some(""));
        assert_eq!(revert_reason(&[]), None);
        assert_eq!(revert_reason(&[0xde, 0xad, 0xbe, 0xef]), None);
    }

    #[test]
    fn hostile_revert_data_does_not_panic() {
        let good = error_string("hello");
        for cut in 0..good.len() {
            let _ = revert_reason(&good[..cut]);
        }
        let mut huge = good.clone();
        huge[4..36].fill(0xff); // absurd offset
        assert_eq!(revert_reason(&huge), None);
        let mut long = good;
        long[36 + 24..36 + 32].copy_from_slice(&u64::MAX.to_be_bytes()); // absurd length
        assert_eq!(revert_reason(&long), None);
    }

    #[test]
    fn revert_error_carries_data() {
        let e = reverted(&error_string("nope"));
        assert_eq!(e.code(), EXECUTION_REVERTED);
        assert_eq!(e.message(), "execution reverted: nope");
        assert!(e.data().unwrap().get().starts_with("\"0x08c379a0"));
    }
}
