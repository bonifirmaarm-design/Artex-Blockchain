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

    /// Whether the transaction with nonce `nonce` (one of [`Self::txs`]) is
    /// pending: every nonce from the account nonce up to it is present.
    pub(crate) fn is_pending(&self, nonce: u64) -> bool {
        let run = u64::try_from(self.pending_len()).unwrap_or(u64::MAX);
        nonce >= self.nonce && nonce.saturating_sub(self.nonce) < run
    }

    /// Whether the transaction with the highest nonce is pending, i.e. the
    /// queue has no gap. Constant time: nonces are distinct, so they fill
    /// `first..=last` exactly when there are `last - first + 1` of them.
    pub(crate) fn tail_is_pending(&self) -> bool {
        let (Some(&first), Some(&last)) = (self.txs.keys().next(), self.txs.keys().next_back())
        else {
            return true;
        };
        let span = last.checked_sub(first).and_then(|d| d.checked_add(1));
        first == self.nonce && span == u64::try_from(self.txs.len()).ok()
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
    use super::{SenderQueue, contiguous_from};
    use crate::tx::PooledTx;
    use artex_crypto::{SIGNATURE_LEN, Signature};
    use artex_primitives::{Address, B256, SignedTransaction, Transaction, TxKind, U256};

    fn queue(account_nonce: u64, nonces: &[u64]) -> SenderQueue {
        let mut q = SenderQueue::new(account_nonce, U256::ZERO);
        for &nonce in nonces {
            let tx = SignedTransaction {
                tx: Transaction {
                    chain_id: 1,
                    nonce,
                    max_priority_fee_per_gas: 0,
                    max_fee_per_gas: 0,
                    gas_limit: 0,
                    to: TxKind::Create,
                    value: U256::ZERO,
                    input: Default::default(),
                },
                from: Address::ZERO,
                public_key: None,
                signature: Signature::from_bytes(&[0; SIGNATURE_LEN]).unwrap(),
            };
            q.txs.insert(nonce, PooledTx::new(tx, B256::ZERO, U256::ZERO));
        }
        q
    }

    #[test]
    fn pending_classification() {
        let q = queue(5, &[5, 6, 8, 9]);
        assert!(q.is_pending(5) && q.is_pending(6));
        assert!(!q.is_pending(8) && !q.is_pending(9));
        assert!(!q.tail_is_pending());
        assert!(queue(5, &[5, 6, 7]).tail_is_pending());
        assert!(!queue(5, &[6, 7]).tail_is_pending(), "gap at the account nonce");
        assert!(queue(5, &[]).tail_is_pending());
        let top = queue(u64::MAX - 1, &[u64::MAX - 1, u64::MAX]);
        assert!(top.tail_is_pending() && top.is_pending(u64::MAX));
    }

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
