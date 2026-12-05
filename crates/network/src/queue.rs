//! Bounded per-peer outbound queue with topic priorities.

use artex_interfaces::Topic;
use artex_primitives::Bytes;
use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard};
use tokio::sync::Notify;

/// Why a message could not be queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PushError {
    /// The byte or message budget is exhausted: the peer is too slow.
    Full,
    /// The connection is closing.
    Closed,
}

/// Index into the priority array: lower is served first.
fn priority(topic: Topic) -> usize {
    match topic {
        Topic::Consensus => 0,
        Topic::Sync => 1,
        Topic::Transactions => 2,
    }
}

#[derive(Default)]
struct State {
    queues: [VecDeque<(Topic, Bytes)>; 3],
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

    /// Queue a message.
    pub(crate) fn push(&self, topic: Topic, payload: Bytes) -> Result<(), PushError> {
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
            q.push_back((topic, payload));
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
        let item = st.queues.iter_mut().find_map(VecDeque::pop_front)?;
        st.bytes = st.bytes.saturating_sub(item.1.len());
        st.messages = st.messages.saturating_sub(1);
        Some(Some(item))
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

    /// Close the queue: pending and future messages are discarded.
    pub(crate) fn close(&self) {
        let mut st = self.lock();
        st.closed = true;
        st.queues.iter_mut().for_each(VecDeque::clear);
        st.bytes = 0;
        st.messages = 0;
        drop(st);
        self.notify.notify_one();
    }

    /// Bytes currently queued.
    #[cfg(test)]
    pub(crate) fn queued_bytes(&self) -> usize {
        self.lock().bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    fn msg(n: usize) -> Bytes {
        Bytes::from(vec![0u8; n])
    }

    #[test]
    fn byte_budget_is_enforced() {
        let q = OutboundQueue::new(100, 1000);
        q.push(Topic::Transactions, msg(60)).unwrap();
        q.push(Topic::Transactions, msg(40)).unwrap();
        assert_eq!(q.push(Topic::Transactions, msg(1)), Err(PushError::Full));
        assert_eq!(q.queued_bytes(), 100);
        // A single message larger than the budget never fits.
        let q = OutboundQueue::new(100, 1000);
        assert_eq!(q.push(Topic::Consensus, msg(101)), Err(PushError::Full));
    }

    #[test]
    fn message_budget_is_enforced() {
        let q = OutboundQueue::new(1 << 20, 2);
        q.push(Topic::Sync, msg(0)).unwrap();
        q.push(Topic::Sync, msg(0)).unwrap();
        assert_eq!(q.push(Topic::Sync, msg(0)), Err(PushError::Full));
    }

    #[tokio::test]
    async fn pops_by_priority_then_fifo() {
        let q = OutboundQueue::new(1 << 20, 100);
        q.push(Topic::Transactions, Bytes::from_static(b"t1")).unwrap();
        q.push(Topic::Sync, Bytes::from_static(b"s1")).unwrap();
        q.push(Topic::Consensus, Bytes::from_static(b"c1")).unwrap();
        q.push(Topic::Transactions, Bytes::from_static(b"t2")).unwrap();
        q.push(Topic::Consensus, Bytes::from_static(b"c2")).unwrap();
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
        q.push(Topic::Sync, msg(10)).unwrap();
        assert_eq!(q.push(Topic::Sync, msg(1)), Err(PushError::Full));
        q.pop().await.unwrap();
        q.push(Topic::Sync, msg(10)).unwrap();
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
        assert_eq!(q.push(Topic::Sync, msg(1)), Err(PushError::Closed));
    }

    #[tokio::test]
    async fn waiting_consumer_receives_later_push() {
        let q = Arc::new(OutboundQueue::new(100, 100));
        let consumer = tokio::spawn({
            let q = q.clone();
            async move { q.pop().await }
        });
        tokio::time::sleep(Duration::from_millis(20)).await;
        q.push(Topic::Consensus, Bytes::from_static(b"x")).unwrap();
        assert_eq!(consumer.await.unwrap(), Some((Topic::Consensus, Bytes::from_static(b"x"))));
    }
}
