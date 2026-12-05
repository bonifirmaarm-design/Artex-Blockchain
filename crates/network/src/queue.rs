//! Bounded per-peer outbound queues with topic priorities, and the global
//! outbound byte budget they share.

use artex_interfaces::Topic;
use artex_primitives::Bytes;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::Notify;

/// Why a message could not be queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PushError {
    /// The byte or message budget is exhausted: the peer is too slow.
    Full,
    /// The connection is closing.
    Closed,
}

/// Payload bytes queued for all peers together.
///
/// A message holds a [`Charge`] from the moment it is accepted until the
/// last queue holding it hands it to its writer or is closed. A broadcast
/// payload is one shared allocation, so it is charged once however many
/// peers it is queued for.
#[derive(Debug)]
pub(crate) struct Budget {
    used: AtomicUsize,
    limit: usize,
}

impl Budget {
    pub(crate) fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self { used: AtomicUsize::new(0), limit })
    }

    /// Reserve `bytes`; `None` if that would exceed the limit.
    pub(crate) fn try_charge(self: &Arc<Self>, bytes: usize) -> Option<Arc<Charge>> {
        let fits = |used: usize| used.checked_add(bytes).filter(|n| *n <= self.limit);
        self.used.fetch_update(Ordering::AcqRel, Ordering::Acquire, fits).ok()?;
        Some(Arc::new(Charge { budget: self.clone(), bytes }))
    }

    /// Bytes currently reserved.
    #[cfg(test)]
    pub(crate) fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }
}

/// A reservation in the [`Budget`], released when dropped.
#[derive(Debug)]
pub(crate) struct Charge {
    budget: Arc<Budget>,
    bytes: usize,
}

impl Drop for Charge {
    fn drop(&mut self) {
        // Cannot underflow: exactly these bytes were added by `try_charge`.
        self.budget.used.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

/// Index into the priority array: lower is served first.
fn priority(topic: Topic) -> usize {
    match topic {
        Topic::Consensus => 0,
        Topic::Sync => 1,
        Topic::Transactions => 2,
    }
}

struct Entry {
    topic: Topic,
    payload: Bytes,
    /// Released when the writer takes the message (or the queue closes).
    _charge: Arc<Charge>,
}

#[derive(Default)]
struct State {
    queues: [VecDeque<Entry>; 3],
    bytes: usize,
    messages: usize,
    closed: bool,
}

/// Messages waiting to be written to one peer.
///
/// Producers (`broadcast` / `send`) never block: when the budget is
/// exhausted [`OutboundQueue::push`] fails and the caller applies the
/// slow-peer policy. The single consumer is the connection's writer task,
/// which always takes the highest-priority message first
/// (`Consensus` > `Sync` > `Transactions`).
pub(crate) struct OutboundQueue {
    state: Mutex<State>,
    notify: Notify,
    max_bytes: usize,
    max_messages: usize,
}

impl OutboundQueue {
    pub(crate) fn new(max_bytes: usize, max_messages: usize) -> Self {
        Self { state: Mutex::new(State::default()), notify: Notify::new(), max_bytes, max_messages }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // The state stays consistent even if a holder panicked: every update
        // is a few field writes with no early return in between.
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Queue a message, holding `charge` (its share of the global budget)
    /// until the writer takes it.
    pub(crate) fn push(
        &self,
        topic: Topic,
        payload: Bytes,
        charge: Arc<Charge>,
    ) -> Result<(), PushError> {
        let mut st = self.lock();
        if st.closed {
            return Err(PushError::Closed);
        }
        let bytes = st.bytes.checked_add(payload.len()).ok_or(PushError::Full)?;
        if bytes > self.max_bytes || st.messages >= self.max_messages {
            return Err(PushError::Full);
        }
        st.bytes = bytes;
        st.messages = st.messages.saturating_add(1);
        if let Some(q) = st.queues.get_mut(priority(topic)) {
            q.push_back(Entry { topic, payload, _charge: charge });
        }
        drop(st);
        self.notify.notify_one();
        Ok(())
    }

    fn try_pop(&self) -> Option<Option<(Topic, Bytes)>> {
        let mut st = self.lock();
        if st.closed {
            return Some(None);
        }
        let entry = st.queues.iter_mut().find_map(VecDeque::pop_front)?;
        st.bytes = st.bytes.saturating_sub(entry.payload.len());
        st.messages = st.messages.saturating_sub(1);
        Some(Some((entry.topic, entry.payload)))
    }

    /// Wait for the next message; `None` once the queue is closed.
    ///
    /// Cancel-safe: a message is only taken out of the queue synchronously
    /// right before it is returned.
    pub(crate) async fn pop(&self) -> Option<(Topic, Bytes)> {
        loop {
            if let Some(item) = self.try_pop() {
                return item;
            }
            self.notify.notified().await;
        }
    }

    /// Close the queue: pending and future messages are discarded and their
    /// budget is released before this returns.
    pub(crate) fn close(&self) {
        let mut st = self.lock();
        st.closed = true;
        let discarded = std::mem::take(&mut st.queues);
        st.bytes = 0;
        st.messages = 0;
        drop(st);
        drop(discarded);
        self.notify.notify_one();
    }

    /// Bytes currently queued: how far behind this peer is.
    pub(crate) fn queued_bytes(&self) -> usize {
        self.lock().bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn msg(n: usize) -> Bytes {
        Bytes::from(vec![0u8; n])
    }

    /// Push with a charge from an unlimited budget.
    trait PushFree {
        fn push_free(&self, topic: Topic, payload: Bytes) -> Result<(), PushError>;
    }

    impl PushFree for OutboundQueue {
        fn push_free(&self, topic: Topic, payload: Bytes) -> Result<(), PushError> {
            let charge = Budget::new(usize::MAX).try_charge(payload.len()).unwrap();
            self.push(topic, payload, charge)
        }
    }

    #[test]
    fn global_budget_is_shared_and_released() {
        let budget = Budget::new(100);
        let (a, b) = (OutboundQueue::new(100, 10), OutboundQueue::new(100, 10));
        // A broadcast payload queued for two peers is charged once.
        let shared = budget.try_charge(60).unwrap();
        a.push(Topic::Consensus, msg(60), shared.clone()).unwrap();
        b.push(Topic::Consensus, msg(60), shared).unwrap();
        assert_eq!(budget.used(), 60);
        assert!(budget.try_charge(41).is_none(), "over the limit");
        let c = budget.try_charge(40).unwrap();
        assert_eq!(budget.used(), 100);
        drop(c);
        // Released only once no queue holds the payload any more.
        a.close();
        assert_eq!(budget.used(), 60);
        assert!(b.try_pop().unwrap().is_some());
        assert_eq!(budget.used(), 0);
        assert!(budget.try_charge(usize::MAX).is_none(), "no overflow");
    }

    #[test]
    fn a_rejected_push_keeps_nothing() {
        let budget = Budget::new(1000);
        let q = OutboundQueue::new(10, 10);
        let charge = budget.try_charge(11).unwrap();
        assert_eq!(q.push(Topic::Sync, msg(11), charge), Err(PushError::Full));
        assert_eq!(budget.used(), 0, "the charge went away with the message");
    }

    #[test]
    fn byte_budget_is_enforced() {
        let q = OutboundQueue::new(100, 1000);
        q.push_free(Topic::Transactions, msg(60)).unwrap();
        q.push_free(Topic::Transactions, msg(40)).unwrap();
        assert_eq!(q.push_free(Topic::Transactions, msg(1)), Err(PushError::Full));
        assert_eq!(q.queued_bytes(), 100);
        // A single message larger than the budget never fits.
        let q = OutboundQueue::new(100, 1000);
        assert_eq!(q.push_free(Topic::Consensus, msg(101)), Err(PushError::Full));
    }

    #[test]
    fn message_budget_is_enforced() {
        let q = OutboundQueue::new(1 << 20, 2);
        q.push_free(Topic::Sync, msg(0)).unwrap();
        q.push_free(Topic::Sync, msg(0)).unwrap();
        assert_eq!(q.push_free(Topic::Sync, msg(0)), Err(PushError::Full));
    }

    #[tokio::test]
    async fn pops_by_priority_then_fifo() {
        let q = OutboundQueue::new(1 << 20, 100);
        q.push_free(Topic::Transactions, Bytes::from_static(b"t1")).unwrap();
        q.push_free(Topic::Sync, Bytes::from_static(b"s1")).unwrap();
        q.push_free(Topic::Consensus, Bytes::from_static(b"c1")).unwrap();
        q.push_free(Topic::Transactions, Bytes::from_static(b"t2")).unwrap();
        q.push_free(Topic::Consensus, Bytes::from_static(b"c2")).unwrap();
        let mut order = Vec::new();
        for _ in 0..5 {
            order.push(q.pop().await.unwrap().1);
        }
        let expected: Vec<Bytes> = ["c1", "c2", "s1", "t1", "t2"]
            .iter()
            .map(|s| Bytes::from(s.as_bytes().to_vec()))
            .collect();
        assert_eq!(order, expected);
        assert_eq!(q.queued_bytes(), 0);
    }

    #[tokio::test]
    async fn pop_frees_budget() {
        let q = OutboundQueue::new(10, 10);
        q.push_free(Topic::Sync, msg(10)).unwrap();
        assert_eq!(q.push_free(Topic::Sync, msg(1)), Err(PushError::Full));
        q.pop().await.unwrap();
        q.push_free(Topic::Sync, msg(10)).unwrap();
    }

    #[tokio::test]
    async fn close_wakes_consumer_and_rejects_producers() {
        let q = Arc::new(OutboundQueue::new(100, 100));
        let consumer = tokio::spawn({
            let q = q.clone();
            async move { q.pop().await }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        q.close();
        assert_eq!(consumer.await.unwrap(), None);
        assert_eq!(q.push_free(Topic::Sync, msg(1)), Err(PushError::Closed));
    }

    #[tokio::test]
    async fn waiting_consumer_receives_later_push() {
        let q = Arc::new(OutboundQueue::new(100, 100));
        let consumer = tokio::spawn({
            let q = q.clone();
            async move { q.pop().await }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        q.push_free(Topic::Consensus, Bytes::from_static(b"x")).unwrap();
        assert_eq!(consumer.await.unwrap(), Some((Topic::Consensus, Bytes::from_static(b"x"))));
    }
}
