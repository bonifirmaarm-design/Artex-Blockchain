//! The pool's data behind its lock.
//!
//! Nothing here touches storage or the executor: the caller reads state
//! and validates first, then hands the results over with the lock held.

use crate::config::PoolConfig;
use crate::pool::SenderContent;
use crate::sender::{SenderQueue, contiguous_from};
use crate::tx::{FeeRank, PooledTx, is_sufficient_bump};
use artex_crypto::PublicKey;
use artex_interfaces::PoolError;
use artex_primitives::{Address, SignedTransaction, TxHash, U256};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

/// The account fields the pool tracks per sender.
#[derive(Debug, Clone, Copy)]
pub(crate) struct AccountState {
    pub(crate) nonce: u64,
    pub(crate) balance: U256,
}

/// A transaction that passed the executor's checks, ready for the pool's own.
#[derive(Debug)]
pub(crate) struct Admission {
    pub(crate) tx: PooledTx,
    /// The not-yet-registered key it was validated with, taken from an
    /// earlier pooled transaction of the same sender.
    pub(crate) pending_key: Option<PublicKey>,
    /// Whether state now has a key registered for the sender. Only
    /// meaningful together with `pending_key`.
    pub(crate) key_registered: bool,
    /// The sender as read from state with the lock held.
    pub(crate) account: AccountState,
    /// Base fee of the next block, for comparing fees.
    pub(crate) base_fee: u64,
}

#[derive(Debug, Default)]
pub(crate) struct Inner {
    pub(crate) senders: BTreeMap<Address, SenderQueue>,
    pub(crate) by_hash: BTreeMap<TxHash, (Address, u64)>,
    /// Sum of [`PooledTx::size`] over the pool.
    pub(crate) bytes: usize,
    next_seq: u64,
}

fn invalid(reason: impl Into<String>) -> PoolError {
    PoolError::Invalid(reason.into())
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

impl Inner {
    /// The pool's own admission rules, applied atomically.
    pub(crate) fn admit(
        &mut self,
        config: &PoolConfig,
        admission: Admission,
    ) -> Result<TxHash, PoolError> {
        let Admission { tx, pending_key, key_registered, account, base_fee } = admission;
        let sender = tx.tx.from;
        let nonce = tx.nonce();
        if self.by_hash.contains_key(&tx.hash) {
            return Err(PoolError::AlreadyKnown);
        }

        let account_nonce = self.resync(&sender, account, None);
        if nonce < account_nonce {
            return Err(invalid(format!("nonce {nonce} below account nonce {account_nonce}")));
        }
        if nonce.saturating_sub(account_nonce) >= to_u64(config.max_txs_per_sender) {
            return Err(invalid(format!(
                "nonce {nonce} too far ahead of account nonce {account_nonce} (at most {} \
                 transactions per sender)",
                config.max_txs_per_sender
            )));
        }

        let queue = self.senders.get(&sender);
        if let Some(key) = &pending_key {
            let still_pending = queue.and_then(|q| q.key_before(nonce)) == Some(key);
            if !still_pending && !key_registered {
                return Err(invalid("the transaction registering the sender's key left the pool"));
            }
        }

        let replaced = queue.and_then(|q| q.txs.get(&nonce));
        if let Some(old) = replaced
            && !is_sufficient_bump(&old.tx.tx, &tx.tx.tx, config.price_bump_percent)
        {
            return Err(PoolError::ReplacementUnderpriced);
        }
        let replaced_size = replaced.map(|old| old.size);
        let own_drops = plan_sender_limits(config, queue, account_nonce, nonce)?;

        // Every pooled transaction of the sender may execute, so together
        // they must stay within the balance.
        let mut total = tx.max_cost;
        for (n, t) in queue.iter().flat_map(|q| q.txs.iter()) {
            if *n != nonce && !own_drops.contains(n) {
                total = total
                    .checked_add(t.max_cost)
                    .ok_or_else(|| invalid("total cost of the sender's transactions overflows"))?;
            }
        }
        if total > account.balance {
            return Err(invalid(format!(
                "insufficient funds: the sender's pooled transactions may cost {total}, balance \
                 is {}",
                account.balance
            )));
        }

        let own_freed_bytes = own_drops
            .iter()
            .filter_map(|n| queue.and_then(|q| q.txs.get(n)))
            .fold(replaced_size.unwrap_or(0), |acc, t| acc.saturating_add(t.size));
        let own_freed_count = own_drops.len().saturating_add(usize::from(replaced.is_some()));
        // Executable right away: every nonce from the account nonce up to
        // it is pooled (own drops all have higher nonces, so they do not
        // matter here).
        let gap_before = nonce.saturating_sub(account_nonce);
        let present_before = queue.map_or(0, |q| q.txs.range(account_nonce..nonce).count());
        let newcomer = Newcomer { tx: &tx, pending: to_u64(present_before) == gap_before };
        let evictions = self.plan_evictions(
            config,
            &sender,
            own_freed_count,
            own_freed_bytes,
            &newcomer,
            base_fee,
        )?;

        // Every check passed: apply.
        for n in own_drops {
            self.remove(&sender, n);
        }
        for (victim, n) in evictions {
            self.remove(&victim, n);
        }
        if replaced_size.is_some() {
            self.remove(&sender, nonce);
        }
        Ok(self.push(tx, AccountState { nonce: account_nonce, balance: account.balance }))
    }

    /// Which transactions of *other* senders to evict so that the pool, with
    /// `newcomer` added and `freed_*` already given up, fits its global
    /// limits. If that is not possible, the newcomer is refused with
    /// [`PoolError::Full`].
    ///
    /// Queued transactions cannot execute, so their sender never pays their
    /// declared fees: they are evicted before any pending one, and a queued
    /// newcomer never evicts a pending transaction. Within each class a
    /// victim must pay strictly less than the newcomer. Otherwise gapped
    /// transactions with a huge declared tip would lock honest ones out of
    /// the pool at no cost.
    fn plan_evictions(
        &self,
        config: &PoolConfig,
        sender: &Address,
        freed_count: usize,
        freed_bytes: usize,
        newcomer: &Newcomer<'_>,
        base_fee: u64,
    ) -> Result<Vec<(Address, u64)>, PoolError> {
        let mut count = self.by_hash.len().saturating_sub(freed_count).saturating_add(1);
        let mut bytes = self.bytes.saturating_sub(freed_bytes).saturating_add(newcomer.tx.size);
        if count <= config.max_txs && bytes <= config.max_bytes {
            return Ok(Vec::new());
        }

        // Candidates are the highest nonce of every other sender, so that
        // eviction never leaves a gap behind. Queued before pending, then
        // cheapest first; among equals, the most recent arrival goes first.
        let candidate = |sender: &Address, t: &PooledTx, pending: bool| {
            Reverse(Candidate {
                pending,
                rank: t.rank(base_fee),
                newest_first: Reverse(t.seq),
                sender: *sender,
                nonce: t.nonce(),
                size: t.size,
            })
        };
        let mut heap: BinaryHeap<Reverse<Candidate>> = self
            .senders
            .iter()
            .filter(|(a, _)| *a != sender)
            .filter_map(|(a, q)| {
                q.txs.values().next_back().map(|t| candidate(a, t, q.tail_is_pending()))
            })
            .collect();

        let new_key = (newcomer.pending, newcomer.tx.rank(base_fee));
        let mut plan = Vec::new();
        while count > config.max_txs || bytes > config.max_bytes {
            let Some(Reverse(cheapest)) = heap.pop() else {
                return Err(PoolError::Full);
            };
            if (cheapest.pending, cheapest.rank) >= new_key {
                return Err(PoolError::Full);
            }
            count = count.saturating_sub(1);
            bytes = bytes.saturating_sub(cheapest.size);
            if let Some(queue) = self.senders.get(&cheapest.sender)
                && let Some((_, next)) = queue.txs.range(..cheapest.nonce).next_back()
            {
                // Below a pending transaction everything is pending.
                let pending = cheapest.pending || queue.is_pending(next.nonce());
                heap.push(candidate(&cheapest.sender, next, pending));
            }
            plan.push((cheapest.sender, cheapest.nonce));
        }
        Ok(plan)
    }

    /// Insert a transaction whose slot is free.
    fn push(&mut self, mut tx: PooledTx, account: AccountState) -> TxHash {
        tx.seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let hash = tx.hash;
        let sender = tx.tx.from;
        let nonce = tx.nonce();
        self.by_hash.insert(hash, (sender, nonce));
        self.bytes = self.bytes.saturating_add(tx.size);
        let queue = self
            .senders
            .entry(sender)
            .or_insert_with(|| SenderQueue::new(account.nonce, account.balance));
        queue.nonce = queue.nonce.max(account.nonce);
        queue.balance = account.balance;
        queue.txs.insert(nonce, tx);
        hash
    }

    /// Remove one transaction; forgets the sender once it has none left.
    pub(crate) fn remove(&mut self, sender: &Address, nonce: u64) -> Option<PooledTx> {
        let queue = self.senders.get_mut(sender)?;
        let tx = queue.txs.remove(&nonce)?;
        if queue.txs.is_empty() {
            self.senders.remove(sender);
        }
        self.by_hash.remove(&tx.hash);
        self.bytes = self.bytes.saturating_sub(tx.size);
        Some(tx)
    }

    pub(crate) fn remove_by_hash(&mut self, hash: &TxHash) -> Option<PooledTx> {
        let (sender, nonce) = *self.by_hash.get(hash)?;
        self.remove(&sender, nonce)
    }

    /// Bring a sender in line with state and drop what can no longer
    /// execute, all cheap to detect:
    ///
    /// 1. nonces below the account nonce (already used on-chain);
    /// 2. if `key_registered` is given and reports no key in state:
    ///    keyless transactions with no key-carrying one before them;
    /// 3. the highest nonces whose cumulative cost the balance no longer
    ///    covers.
    ///
    /// Nonces only grow (BFT finality, no reorgs), so the larger of the
    /// cached and the given nonce wins. Returns that nonce.
    pub(crate) fn resync(
        &mut self,
        sender: &Address,
        account: AccountState,
        key_registered: Option<&dyn Fn() -> bool>,
    ) -> u64 {
        let Some(queue) = self.senders.get_mut(sender) else {
            return account.nonce;
        };
        let nonce = queue.nonce.max(account.nonce);
        queue.nonce = nonce;
        queue.balance = account.balance;

        let first_live_keyless =
            queue.txs.range(nonce..).next().is_some_and(|(_, t)| t.tx.public_key.is_none());
        let mut need_carrier =
            first_live_keyless && key_registered.is_some_and(|registered| !registered());
        let mut total = U256::ZERO;
        let mut over_budget = false;
        let mut doomed = Vec::new();
        for (n, t) in &queue.txs {
            if *n < nonce {
                doomed.push(*n);
                continue;
            }
            if need_carrier {
                if t.tx.public_key.is_none() {
                    doomed.push(*n);
                    continue;
                }
                need_carrier = false;
            }
            if !over_budget {
                match total.checked_add(t.max_cost) {
                    Some(sum) if sum <= account.balance => {
                        total = sum;
                        continue;
                    }
                    _ => over_budget = true,
                }
            }
            doomed.push(*n);
        }
        for n in doomed {
            self.remove(sender, n);
        }
        nonce
    }

    /// Best transactions for a block; see [`crate::Pool`].
    pub(crate) fn select(
        &self,
        base_fee: u64,
        gas_limit: u64,
        max_bytes: usize,
    ) -> Vec<SignedTransaction> {
        let head = |sender: &Address, t: &PooledTx| {
            t.tip(base_fee).map(|tip| Head {
                tip,
                oldest_first: Reverse(t.seq),
                sender: *sender,
                nonce: t.nonce(),
            })
        };
        // One entry per sender: its next pending transaction.
        let mut heap: BinaryHeap<Head> = self
            .senders
            .iter()
            .filter_map(|(a, q)| q.txs.get(&q.nonce).and_then(|t| head(a, t)))
            .collect();

        let mut gas_left = gas_limit;
        let mut bytes_left = max_bytes;
        let mut out = Vec::new();
        while let Some(best) = heap.pop() {
            let Some(queue) = self.senders.get(&best.sender) else { continue };
            let Some(t) = queue.txs.get(&best.nonce) else { continue };
            // A transaction that does not fit ends its sender's run: the
            // later nonces cannot go in without it.
            let (Some(gas), Some(bytes)) =
                (gas_left.checked_sub(t.gas_limit()), bytes_left.checked_sub(t.block_size))
            else {
                continue;
            };
            gas_left = gas;
            bytes_left = bytes;
            out.push(t.tx.clone());
            if let Some(next) = best
                .nonce
                .checked_add(1)
                .and_then(|n| queue.txs.get(&n))
                .and_then(|next| head(&best.sender, next))
            {
                heap.push(next);
            }
        }
        out
    }

    pub(crate) fn get(&self, hash: &TxHash) -> Option<SignedTransaction> {
        let (sender, nonce) = self.by_hash.get(hash)?;
        self.senders.get(sender)?.txs.get(nonce).map(|t| t.tx.clone())
    }

    pub(crate) fn pending_count(&self) -> usize {
        self.senders.values().fold(0usize, |acc, q| acc.saturating_add(q.pending_len()))
    }

    pub(crate) fn queued_count(&self) -> usize {
        self.senders.values().fold(0usize, |acc, q| acc.saturating_add(q.queued_len()))
    }

    /// One past the last consecutive nonce pooled from the account nonce, or
    /// `None` if the sender has no executable transaction here.
    pub(crate) fn pending_nonce(&self, sender: &Address) -> Option<u64> {
        let queue = self.senders.get(sender)?;
        let mut next = queue.nonce;
        for n in queue.txs.range(queue.nonce..).map(|(n, _)| *n) {
            if n != next {
                break;
            }
            next = next.checked_add(1)?;
        }
        (next != queue.nonce).then_some(next)
    }

    pub(crate) fn content_of(&self, sender: &Address) -> SenderContent {
        let mut content = SenderContent::default();
        let Some(queue) = self.senders.get(sender) else {
            return content;
        };
        let mut expected = Some(queue.nonce);
        for (n, t) in queue.txs.range(queue.nonce..) {
            if expected == Some(*n) {
                content.pending.push(t.tx.clone());
                expected = n.checked_add(1);
            } else {
                expected = None;
                content.queued.push(t.tx.clone());
            }
        }
        content
    }
}

/// A sender's next pending transaction in `select`'s heap (a max-heap:
/// highest tip first, then the oldest arrival).
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Head {
    tip: u128,
    oldest_first: Reverse<u64>,
    sender: Address,
    nonce: u64,
}

/// A transaction asking for room in a full pool.
struct Newcomer<'a> {
    tx: &'a PooledTx,
    /// Executable right away (no nonce gap before it).
    pending: bool,
}

/// An eviction candidate (popped queued first, then cheapest first,
/// through `Reverse`).
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Candidate {
    /// `false` (queued) sorts before `true` (pending).
    pending: bool,
    rank: FeeRank,
    newest_first: Reverse<u64>,
    sender: Address,
    nonce: u64,
    size: usize,
}

/// Which of the sender's own transactions to drop so that, with `nonce`
/// added, the sender stays within its limits. Only transactions with a
/// higher nonce than the newcomer are given up for it (they are further
/// from executable); otherwise the newcomer is refused.
fn plan_sender_limits(
    config: &PoolConfig,
    queue: Option<&SenderQueue>,
    account_nonce: u64,
    nonce: u64,
) -> Result<Vec<u64>, PoolError> {
    let mut nonces: BTreeSet<u64> =
        queue.map(|q| q.txs.keys().copied().collect()).unwrap_or_default();
    if !nonces.insert(nonce) {
        return Ok(Vec::new()); // a replacement changes no count
    }
    let mut drops = Vec::new();
    loop {
        let total = nonces.len();
        let queued = total.saturating_sub(contiguous_from(account_nonce, nonces.iter().copied()));
        if total <= config.max_txs_per_sender && queued <= config.max_queued_per_sender {
            return Ok(drops);
        }
        match nonces.last().copied() {
            Some(highest) if highest > nonce => {
                nonces.remove(&highest);
                drops.push(highest);
            }
            _ => return Err(PoolError::Full),
        }
    }
}
