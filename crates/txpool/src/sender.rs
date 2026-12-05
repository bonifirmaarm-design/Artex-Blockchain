//! Per-sender queues ordered by nonce.

use crate::tx::PooledTx;
use artex_crypto::PublicKey;
use artex_primitives::U256;
use std::collections::BTreeMap;

/// One sender's transactions, keyed by nonce.
///
/// Invariant: no transaction has a nonce below [`Self::nonce`] (stale ones
/// are dropped whenever the nonce is refreshed). The run `nonce, nonce + 1,
/// …` is *pending* (executable in order); whatever follows a gap is
/// *queued*.
#[derive(Debug)]
pub(crate) struct SenderQueue {
    /// Account nonce as last read from state: the first pending nonce.
    pub(crate) nonce: u64,
    /// Account balance as last read from state.
    pub(crate) balance: U256,
    pub(crate) txs: BTreeMap<u64, PooledTx>,
}

impl SenderQueue {
    pub(crate) fn new(nonce: u64, balance: U256) -> Self {
        Self { nonce, balance, txs: BTreeMap::new() }
    }

    /// Number of pending transactions.
    pub(crate) fn pending_len(&self) -> usize {
        contiguous_from(self.nonce, self.txs.keys().copied())
    }

    /// Number of queued transactions.
    pub(crate) fn queued_len(&self) -> usize {
        self.txs.len().saturating_sub(self.pending_len())
    }

    /// The key attached by a pooled transaction with a nonce below `nonce`:
    /// the sender's key registration that has not reached the chain yet.
    pub(crate) fn key_before(&self, nonce: u64) -> Option<&PublicKey> {
        self.txs.range(..nonce).find_map(|(_, t)| t.tx.public_key.as_ref())
    }
}

/// Length of the run `start, start + 1, …` at the beginning of the
/// ascending `nonces` (values below `start` are ignored).
pub(crate) fn contiguous_from(start: u64, nonces: impl IntoIterator<Item = u64>) -> usize {
    let mut expected = Some(start);
    let mut run = 0usize;
    for nonce in nonces {
        match expected {
            Some(e) if nonce < e => continue,
            Some(e) if nonce == e => {
                run = run.saturating_add(1);
                expected = e.checked_add(1);
            }
            _ => break,
        }
    }
    run
}

#[cfg(test)]
mod tests {
    use super::contiguous_from;

    #[test]
    fn contiguous_runs() {
        assert_eq!(contiguous_from(0, []), 0);
        assert_eq!(contiguous_from(0, [0, 1, 2]), 3);
        assert_eq!(contiguous_from(0, [0, 2, 3]), 1);
        assert_eq!(contiguous_from(5, [1, 5, 6, 8]), 2);
        assert_eq!(contiguous_from(5, [6, 7]), 0);
        assert_eq!(contiguous_from(u64::MAX - 1, [u64::MAX - 1, u64::MAX]), 2);
    }
}
