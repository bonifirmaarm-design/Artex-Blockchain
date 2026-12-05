//! The node's [`NetworkHandler`]: transaction gossip, consensus forwarding
//! and block sync, plus [`GossipPool`], which gossips transactions submitted
//! over RPC.
//!
//! The network does not relay anything by itself, so the node decides what
//! to forward: a gossiped transaction is relayed to every peer except its
//! sender, and only if the pool accepted it as new. Known, invalid and
//! already-included transactions stop spreading at the first honest node.

use crate::ConsensusSink;
use crate::consensus::NoConsensus;
use crate::sync::SyncManager;
use artex_interfaces::{Network, NetworkHandler, PeerId, PoolError, Topic, TxPool};
use artex_primitives::{Address, Block, Bytes, MAX_TX_SIZE_BYTES, SignedTransaction, TxHash};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock, Weak};
use tokio::sync::{Mutex as AsyncMutex, mpsc, watch};
use tokio::task::JoinHandle;

/// Gossiped transactions waiting for validation; more are dropped.
const TX_QUEUE_CAPACITY: usize = 4_096;
/// Encoded bytes of the gossiped transactions waiting for validation; more
/// are dropped. Each also holds a decoded copy, so memory is about twice
/// this (without it, 4096 transactions of 128 KiB: about 1 GiB).
const TX_QUEUE_MAX_BYTES: usize = 32 * 1024 * 1024;
/// Transactions validated in parallel (signature checks are CPU-bound).
const TX_WORKERS: usize = 4;

/// The network, set once it has started.
///
/// Components are built before the network (the network needs the handler
/// at start) and reach it through this slot. It holds a weak reference, so
/// it never keeps a stopped network alive.
#[derive(Default)]
pub struct NetworkSlot(OnceLock<Weak<dyn Network>>);

impl core::fmt::Debug for NetworkSlot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple("NetworkSlot").field(&self.get().is_some()).finish()
    }
}

impl NetworkSlot {
    /// Register the started network. Later calls are ignored.
    pub fn set<N: Network + 'static>(&self, network: &Arc<N>) {
        let weak: Weak<dyn Network> = Arc::downgrade(network) as Weak<dyn Network>;
        let _ = self.0.set(weak);
    }

    /// The network, if started and still alive.
    pub fn get(&self) -> Option<Arc<dyn Network>> {
        self.0.get().and_then(Weak::upgrade)
    }
}

/// Send `payload` to every peer except `except`.
fn relay(network: &dyn Network, except: Option<PeerId>, topic: Topic, payload: &Bytes) {
    for peer in network.peers() {
        if Some(peer) != except
            && let Err(e) = network.send(peer, topic, payload.clone())
        {
            tracing::trace!(%peer, error = %e, "relay failed");
        }
    }
}

/// A [`TxPool`] that broadcasts every newly accepted transaction to all
/// peers. The RPC server inserts through it, so transactions submitted to
/// any node reach the validators.
pub struct GossipPool {
    inner: Arc<dyn TxPool>,
    network: Arc<NetworkSlot>,
}

impl core::fmt::Debug for GossipPool {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GossipPool").field("len", &self.inner.len()).finish_non_exhaustive()
    }
}

impl GossipPool {
    /// Wrap `inner`; gossip goes out through `network` once it is set.
    pub fn new(inner: Arc<dyn TxPool>, network: Arc<NetworkSlot>) -> Self {
        Self { inner, network }
    }
}

impl TxPool for GossipPool {
    fn insert(&self, tx: SignedTransaction) -> Result<TxHash, PoolError> {
        let payload = Bytes::from(tx.encode_bytes());
        let hash = self.inner.insert(tx)?;
        if let Some(network) = self.network.get() {
            relay(network.as_ref(), None, Topic::Transactions, &payload);
        }
        Ok(hash)
    }

    fn select(&self, base_fee: u64, gas_limit: u64, max_bytes: usize) -> Vec<SignedTransaction> {
        self.inner.select(base_fee, gas_limit, max_bytes)
    }

    fn on_block_committed(&self, block: &Block) {
        self.inner.on_block_committed(block);
    }

    fn get(&self, hash: &TxHash) -> Option<SignedTransaction> {
        self.inner.get(hash)
    }

    fn len(&self) -> usize {
        self.inner.len()
    }

    fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    fn pending_nonce(&self, sender: &Address) -> Option<u64> {
        self.inner.pending_nonce(sender)
    }
}

/// A gossiped transaction waiting for validation.
struct IncomingTx {
    from: PeerId,
    tx: SignedTransaction,
    payload: Bytes,
}

/// The node's [`NetworkHandler`].
///
/// * `Transactions`: one encoded transaction per message (at most
///   `MAX_TX_SIZE_BYTES`). Decoded on the network task, validated by the
///   pool on worker tasks, relayed if new.
/// * `Consensus`: forwarded to the consensus engine ([`ConsensusSink`]).
/// * `Sync`: handled by the [`SyncManager`].
pub struct NodeHandler {
    sync: Arc<SyncManager>,
    consensus: RwLock<Arc<dyn ConsensusSink>>,
    txs: mpsc::Sender<IncomingTx>,
    /// Encoded bytes queued in `txs`.
    queued_bytes: Arc<AtomicUsize>,
    workers: std::sync::Mutex<Vec<JoinHandle<()>>>,
}

impl core::fmt::Debug for NodeHandler {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NodeHandler").finish_non_exhaustive()
    }
}

impl NodeHandler {
    /// A handler inserting gossiped transactions into `pool` (the plain
    /// pool, not a [`GossipPool`]: the handler relays by itself). Spawns the
    /// validation workers on `runtime`; they stop when `stop` turns true or
    /// the handler is dropped.
    pub fn new(
        pool: Arc<dyn TxPool>,
        network: Arc<NetworkSlot>,
        sync: Arc<SyncManager>,
        runtime: &tokio::runtime::Handle,
        stop: watch::Receiver<bool>,
    ) -> Arc<Self> {
        let (txs, rx) = mpsc::channel(TX_QUEUE_CAPACITY);
        let rx = Arc::new(AsyncMutex::new(rx));
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        let workers = (0..TX_WORKERS)
            .map(|_| {
                runtime.spawn(tx_worker(
                    Arc::clone(&rx),
                    Arc::clone(&queued_bytes),
                    Arc::clone(&pool),
                    Arc::clone(&network),
                    stop.clone(),
                ))
            })
            .collect();
        Arc::new(Self {
            sync,
            consensus: RwLock::new(Arc::new(NoConsensus)),
            txs,
            queued_bytes,
            workers: std::sync::Mutex::new(workers),
        })
    }

    /// The transaction validation workers, for the caller to await at
    /// shutdown (they hold the pool, and through it the database).
    pub fn take_workers(&self) -> Vec<JoinHandle<()>> {
        std::mem::take(&mut *self.workers.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Route consensus messages to `engine`.
    pub fn set_consensus(&self, engine: Arc<dyn ConsensusSink>) {
        *self.consensus.write().unwrap_or_else(PoisonError::into_inner) = engine;
    }

    fn consensus(&self) -> Arc<dyn ConsensusSink> {
        Arc::clone(&self.consensus.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// The sync manager.
    pub fn sync(&self) -> &Arc<SyncManager> {
        &self.sync
    }

    fn on_transaction(&self, from: PeerId, payload: Bytes) {
        if payload.len() > MAX_TX_SIZE_BYTES {
            tracing::debug!(%from, len = payload.len(), "oversized gossiped transaction dropped");
            return;
        }
        let tx = match SignedTransaction::decode_bytes(&payload) {
            Ok(tx) => tx,
            Err(e) => {
                tracing::debug!(%from, error = %e, "malformed gossiped transaction dropped");
                return;
            }
        };
        let len = payload.len();
        let queued = self.queued_bytes.fetch_add(len, Ordering::Relaxed);
        if queued.saturating_add(len) > TX_QUEUE_MAX_BYTES
            || self.txs.try_send(IncomingTx { from, tx, payload }).is_err()
        {
            self.queued_bytes.fetch_sub(len, Ordering::Relaxed);
            tracing::trace!(%from, "transaction queue full; gossiped transaction dropped");
        }
    }
}

async fn tx_worker(
    rx: Arc<AsyncMutex<mpsc::Receiver<IncomingTx>>>,
    queued_bytes: Arc<AtomicUsize>,
    pool: Arc<dyn TxPool>,
    network: Arc<NetworkSlot>,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        let next = tokio::select! {
            item = async { rx.lock().await.recv().await } => item,
            _ = stop.wait_for(|s| *s) => None,
        };
        let Some(IncomingTx { from, tx, payload }) = next else {
            break;
        };
        queued_bytes.fetch_sub(payload.len(), Ordering::Relaxed);
        let pool = Arc::clone(&pool);
        match tokio::task::spawn_blocking(move || pool.insert(tx)).await {
            Ok(Ok(hash)) => {
                tracing::trace!(%hash, %from, "gossiped transaction accepted");
                if let Some(network) = network.get() {
                    relay(network.as_ref(), Some(from), Topic::Transactions, &payload);
                }
            }
            Ok(Err(e)) => tracing::trace!(%from, error = %e, "gossiped transaction refused"),
            Err(e) => tracing::warn!(error = %e, "transaction validation task failed"),
        }
    }
}

impl NetworkHandler for NodeHandler {
    fn on_message(&self, from: PeerId, topic: Topic, payload: Bytes) {
        match topic {
            Topic::Transactions => self.on_transaction(from, payload),
            Topic::Consensus => self.consensus().on_message(from, payload),
            Topic::Sync => self.sync.on_message(from, payload),
        }
    }

    fn on_peer_connected(&self, peer: PeerId) {
        tracing::info!(%peer, "peer connected");
        self.sync.on_peer_connected(peer);
    }

    fn on_peer_disconnected(&self, peer: PeerId) {
        tracing::info!(%peer, "peer disconnected");
        self.sync.on_peer_disconnected(peer);
    }
}

#[cfg(test)]
mod tests;
