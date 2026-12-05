//! Assembling and running a node: storage → executor → pool → application,
//! then network (with block sync and, on validators, BFT consensus), the
//! single-validator producer of `dev`, and RPC as configured.

use crate::config::database_path;
use crate::consensus::{self, VALIDATOR_SYNC_LAG, WAL_DIR_NAME};
use crate::sync::{SyncManager, TICK_INTERVAL};
use crate::{
    ConsensusConfig, GenesisFile, GossipPool, NetworkSlot, NodeApp, NodeConfig, NodeError,
    NodeHandler, SoloProducer, keys,
};
use artex_consensus::{ConsensusHandle, ConsensusStatus};
use artex_crypto::Keypair;
use artex_execution::EvmExecutor;
use artex_interfaces::{Application, BlockStore, Executor, Network, PeerId, Storage, TxPool};
use artex_network::{NetworkConfig, NetworkService};
use artex_primitives::{B256, Genesis};
use artex_rpc::{RpcConfig, RpcDeps, RpcHandle, RpcServer};
use artex_storage::Store;
use artex_txpool::{Pool, PoolConfig};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// How long [`RunningNode::shutdown`] waits for each background task.
const TASK_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
/// How long `run` keeps retrying to resolve bootstrap host names.
const RESOLVE_ATTEMPTS: u32 = 10;

/// The wired components of a node, before anything is started.
pub struct Node {
    /// The genesis this node was created from.
    pub genesis: Genesis,
    /// Hash of block 0.
    pub genesis_hash: B256,
    /// Blocks and state.
    pub storage: Arc<dyn Storage>,
    /// The EVM.
    pub executor: Arc<dyn Executor>,
    /// The transaction pool (no gossip).
    pub pool: Arc<dyn TxPool>,
    /// The pool as seen by RPC: inserts are gossiped to peers.
    pub gossip_pool: Arc<GossipPool>,
    /// Block building, verification and commits.
    pub app: Arc<NodeApp>,
    /// The network, once started.
    pub network: Arc<NetworkSlot>,
}

impl core::fmt::Debug for Node {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Node")
            .field("chain_id", &self.genesis.chain_id)
            .field("genesis_hash", &self.genesis_hash)
            .finish_non_exhaustive()
    }
}

impl Node {
    /// Wire a node over `store`, writing the genesis block or checking that
    /// the stored chain starts from the same genesis.
    pub fn new(store: Store, genesis: Genesis) -> Result<Self, NodeError> {
        let validators =
            genesis.validate().map_err(|e| NodeError::Config(format!("genesis: {e}")))?;
        let genesis_header = store.init_genesis(&genesis)?;
        let chain_id = genesis.chain_id;
        let storage: Arc<dyn Storage> = Arc::new(store);
        let executor: Arc<dyn Executor> = Arc::new(EvmExecutor::new(chain_id));
        let pool: Arc<dyn TxPool> =
            Arc::new(Pool::new(PoolConfig::default(), Arc::clone(&executor), Arc::clone(&storage)));
        let network = Arc::new(NetworkSlot::default());
        let gossip_pool = Arc::new(GossipPool::new(Arc::clone(&pool), Arc::clone(&network)));
        let app = Arc::new(NodeApp::new(
            chain_id,
            Arc::clone(&storage),
            Arc::clone(&executor),
            Arc::clone(&pool),
            validators,
        ));
        Ok(Self {
            genesis,
            genesis_hash: genesis_header.hash(),
            storage,
            executor,
            pool,
            gossip_pool,
            app,
            network,
        })
    }

    /// A node with its database in `data_dir` (created if missing).
    pub fn open(data_dir: &Path, genesis: Genesis) -> Result<Self, NodeError> {
        std::fs::create_dir_all(data_dir).map_err(|e| NodeError::io(data_dir, e))?;
        Self::new(Store::open(database_path(data_dir))?, genesis)
    }

    /// A node with an in-memory database.
    pub fn in_memory(genesis: Genesis) -> Result<Self, NodeError> {
        Self::new(Store::in_memory()?, genesis)
    }
}

/// Peer-to-peer settings for [`start`].
pub struct NetworkOptions {
    /// Address to accept peers on (port 0: any free port).
    pub listen: SocketAddr,
    /// Peers to dial.
    pub bootstrap: Vec<SocketAddr>,
    /// Node identity.
    pub node_key: Keypair,
    /// Maximum number of peers.
    pub max_peers: usize,
}

/// JSON-RPC settings for [`start`].
#[derive(Debug, Clone)]
pub struct RpcOptions {
    /// HTTP and WebSocket address (port 0: any free port).
    pub listen: SocketAddr,
    /// CORS origins (`"*"` for any).
    pub cors: Vec<String>,
}

/// What [`start`] runs.
#[derive(Default)]
pub struct NodeOptions {
    /// Join the peer-to-peer network (block sync; consensus on validators).
    pub network: Option<NetworkOptions>,
    /// Serve JSON-RPC.
    pub rpc: Option<RpcOptions>,
    /// This node's validator key, if it is a validator.
    pub validator_key: Option<Keypair>,
    /// Consensus timeouts; `block_time_ms` also paces the solo producer.
    pub consensus: ConsensusConfig,
    /// Write-ahead log of the consensus engine (one per validator, never
    /// shared). Required for a validator that joins a network.
    pub wal_dir: Option<PathBuf>,
    /// Without a network: produce blocks with [`SoloProducer`] if the
    /// validator key alone holds a quorum (`artex-node dev`).
    pub solo_producer: bool,
}

/// A started node. Dropping it stops block production, consensus and the
/// network in the background; [`RunningNode::shutdown`] stops everything
/// and waits.
pub struct RunningNode {
    /// The components.
    pub node: Node,
    network: Option<Arc<NetworkService>>,
    sync: Option<Arc<SyncManager>>,
    rpc: Option<RpcHandle>,
    consensus: Option<ConsensusHandle>,
    producing: bool,
    stop: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    /// References to the shared components held by `node` itself, taken
    /// before anything else cloned them.
    baseline: Refs,
}

/// Strong counts of the components that (directly or not) own the database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Refs {
    storage: usize,
    pool: usize,
    gossip_pool: usize,
    app: usize,
    network: usize,
}

impl Refs {
    fn of(node: &Node) -> Self {
        Self {
            storage: Arc::strong_count(&node.storage),
            pool: Arc::strong_count(&node.pool),
            gossip_pool: Arc::strong_count(&node.gossip_pool),
            app: Arc::strong_count(&node.app),
            network: Arc::strong_count(&node.network),
        }
    }

    /// Whether some background job still holds a component.
    fn above(self, baseline: Self) -> bool {
        self.storage > baseline.storage
            || self.pool > baseline.pool
            || self.gossip_pool > baseline.gossip_pool
            || self.app > baseline.app
            || self.network > baseline.network
    }
}

impl core::fmt::Debug for RunningNode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RunningNode")
            .field("node", &self.node)
            .field("p2p", &self.p2p_addr())
            .field("rpc", &self.rpc_addr())
            .field("consensus", &self.consensus.is_some())
            .field("producing", &self.producing)
            .finish_non_exhaustive()
    }
}

impl RunningNode {
    /// The RPC address, if RPC runs.
    pub fn rpc_addr(&self) -> Option<SocketAddr> {
        self.rpc.as_ref().map(RpcHandle::local_addr)
    }

    /// `http://` URL of the RPC server, if it runs.
    pub fn rpc_url(&self) -> Option<String> {
        self.rpc.as_ref().map(RpcHandle::http_url)
    }

    /// The peer-to-peer listen address, if the network runs.
    pub fn p2p_addr(&self) -> Option<SocketAddr> {
        self.network.as_ref().map(|n| n.local_addr())
    }

    /// Our peer id, if the network runs.
    pub fn peer_id(&self) -> Option<PeerId> {
        self.network.as_ref().map(|n| n.local_peer_id())
    }

    /// The network service, if it runs.
    pub fn network(&self) -> Option<&Arc<NetworkService>> {
        self.network.as_ref()
    }

    /// The sync manager, if the network runs.
    pub fn sync(&self) -> Option<&Arc<SyncManager>> {
        self.sync.as_ref()
    }

    /// The BFT engine, if this node is a validator on a network.
    pub fn consensus(&self) -> Option<&ConsensusHandle> {
        self.consensus.as_ref()
    }

    /// Whether this node produces blocks on its own ([`SoloProducer`]).
    pub fn is_producing(&self) -> bool {
        self.producing
    }

    /// Whether a BFT consensus engine runs.
    pub fn has_consensus(&self) -> bool {
        self.consensus.is_some()
    }

    /// Resolves with the reason once the consensus engine halts; never
    /// resolves if no engine runs.
    pub async fn consensus_halted(&self) -> String {
        let Some(handle) = &self.consensus else {
            return std::future::pending().await;
        };
        let mut status = handle.watch_status();
        match status.wait_for(|s: &ConsensusStatus| s.halted.is_some()).await {
            Ok(s) => s.halted.clone().unwrap_or_default(),
            Err(_) => "consensus engine stopped".to_string(),
        }
    }

    /// Stop block production, consensus, RPC and the network, and wait
    /// for background tasks. When it returns the database is closed (or a
    /// warning says which grace period ran out), so the same data directory
    /// can be opened again.
    pub async fn shutdown(mut self) {
        self.stop.send_replace(true);
        if let Some(engine) = self.consensus.take() {
            engine.shutdown().await;
        }
        if let Some(rpc) = self.rpc.take() {
            rpc.stop();
            rpc.stopped().await;
        }
        if let Some(network) = self.network.take() {
            network.shutdown().await;
        }
        for task in std::mem::take(&mut self.tasks) {
            let abort = task.abort_handle();
            if tokio::time::timeout(TASK_SHUTDOWN_GRACE, task).await.is_err() {
                abort.abort();
            }
        }
        // Blocking jobs already running (a block import, a proposal being
        // built, a commit the consensus engine started before it stopped)
        // still hold the storage, directly or through the pool, the
        // application or the network handler; let them finish so that the
        // database is closed when this returns. The sync manager holds the
        // application and the network slot too: drop it first, or every
        // networked node would wait out the whole grace period.
        drop(self.sync.take());
        let now = tokio::time::Instant::now();
        let deadline = now.checked_add(TASK_SHUTDOWN_GRACE).unwrap_or(now);
        while Refs::of(&self.node).above(self.baseline) {
            if tokio::time::Instant::now() >= deadline {
                tracing::warn!("background jobs still hold the database after shutdown");
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

impl Drop for RunningNode {
    fn drop(&mut self) {
        self.stop.send_replace(true);
        if let Some(engine) = self.consensus.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(async move { engine.shutdown().await });
        }
    }
}

/// The validator key, if it belongs to the validator set.
fn active_validator(node: &Node, key: Option<&Keypair>) -> Option<Keypair> {
    let key = key?;
    if node.app.validators().index_of(&key.address()).is_some() {
        Some(key.clone())
    } else {
        tracing::warn!(
            validator = %key.address(),
            "validator key is not in the genesis validator set; running as a full node"
        );
        None
    }
}

/// Start the parts of `node` selected by `opts`.
///
/// Must run inside a multi-threaded tokio runtime.
pub async fn start(node: Node, opts: NodeOptions) -> Result<RunningNode, NodeError> {
    let runtime = tokio::runtime::Handle::try_current()
        .map_err(|_| NodeError::Config("the node must run inside a tokio runtime".into()))?;
    let (stop, stop_rx) = watch::channel(false);
    let mut tasks = Vec::new();
    let chain_id = node.genesis.chain_id;
    let baseline = Refs::of(&node);
    if opts.network.is_some() {
        crate::dev::refuse_dev_keys(&node.genesis, opts.validator_key.as_ref())?;
    }
    let validator = active_validator(&node, opts.validator_key.as_ref());
    if opts.network.is_some() && validator.is_some() && opts.wal_dir.is_none() {
        return Err(NodeError::Config("a validator needs a consensus WAL directory".into()));
    }

    let mut network = None;
    let mut sync = None;
    let mut engine = None;
    if let Some(net) = opts.network {
        let sync_manager = SyncManager::new(
            Arc::clone(&node.app),
            node.genesis_hash,
            Arc::clone(&node.network),
            runtime.clone(),
        );
        let handler = NodeHandler::new(
            Arc::clone(&node.pool),
            Arc::clone(&node.network),
            Arc::clone(&sync_manager),
            &runtime,
            stop_rx.clone(),
        );
        tasks.extend(handler.take_workers());
        let mut config = NetworkConfig::new(net.listen, chain_id);
        config.bootstrap_peers = net.bootstrap;
        config.max_peers = net.max_peers;
        let service = NetworkService::start(config, net.node_key, handler.clone()).await?;
        node.network.set(&service);
        tracing::info!(
            peer_id = %service.local_peer_id(),
            addr = %service.local_addr(),
            "p2p network listening"
        );

        if let (Some(key), Some(wal_dir)) = (&validator, &opts.wal_dir) {
            let handle = consensus::start_engine(
                consensus::engine_config(chain_id, &opts.consensus, wal_dir),
                key.clone(),
                Arc::clone(&node.app) as Arc<dyn Application>,
                Arc::clone(&service) as Arc<dyn Network>,
                Arc::clone(&node.storage) as Arc<dyn BlockStore>,
            );
            handler.set_consensus(Arc::new(handle.clone()));
            sync_manager.set_min_lag(VALIDATOR_SYNC_LAG);
            engine = Some(handle);
        }

        tasks.push(spawn_sync_ticker(&runtime, Arc::clone(&sync_manager), stop_rx.clone()));
        network = Some(service);
        sync = Some(sync_manager);
    }

    let mut producing = false;
    if network.is_none()
        && opts.solo_producer
        && let Some(key) = &validator
    {
        if SoloProducer::can_produce(node.app.validators(), key) {
            let producer = Arc::new(SoloProducer::new(Arc::clone(&node.app), key.clone())?);
            tasks.push(producer.spawn(opts.consensus.block_time(), stop_rx.clone()));
            producing = true;
            tracing::info!(
                validator = %key.address(),
                block_time_ms = opts.consensus.block_time_ms,
                "producing blocks as the only validator"
            );
        } else {
            tracing::warn!(
                validator = %key.address(),
                "without a network only a validator holding a quorum alone can produce blocks"
            );
        }
    }

    let mut rpc = None;
    if let Some(r) = opts.rpc {
        let mut config = RpcConfig::new(chain_id);
        config.listen_addr = r.listen;
        config.cors_allowed_origins = r.cors;
        let deps = RpcDeps {
            storage: Arc::clone(&node.storage),
            pool: Arc::clone(&node.gossip_pool) as Arc<dyn TxPool>,
            executor: Arc::clone(&node.executor),
        };
        let handle = RpcServer::start(config, deps).await?;
        tracing::info!(url = %handle.http_url(), "JSON-RPC listening");
        rpc = Some(handle);
    }

    Ok(RunningNode {
        node,
        network,
        sync,
        rpc,
        consensus: engine,
        producing,
        stop,
        tasks,
        baseline,
    })
}

fn spawn_sync_ticker(
    runtime: &tokio::runtime::Handle,
    sync: Arc<SyncManager>,
    mut stop: watch::Receiver<bool>,
) -> JoinHandle<()> {
    runtime.spawn(async move {
        let mut ticker = tokio::time::interval(TICK_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = ticker.tick() => sync.tick(),
                _ = stop.wait_for(|s| *s) => break,
            }
        }
    })
}

/// Resolve `host:port` entries, retrying names that do not resolve yet
/// (e.g. containers that are still starting). Unresolvable entries are
/// skipped with a warning.
pub async fn resolve_peers(entries: &[String], attempts: u32) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for entry in entries {
        if let Ok(addr) = entry.parse::<SocketAddr>() {
            out.push(addr);
            continue;
        }
        let mut resolved = None;
        for attempt in 0..attempts.max(1) {
            if let Ok(mut addrs) = tokio::net::lookup_host(entry.as_str()).await
                && let Some(addr) = addrs.next()
            {
                resolved = Some(addr);
                break;
            }
            if attempt.saturating_add(1) < attempts {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
        match resolved {
            Some(addr) => out.push(addr),
            None => tracing::warn!(peer = %entry, "cannot resolve bootstrap peer; skipped"),
        }
    }
    out
}

/// `artex-node run`: start a node from its configuration file. Validators
/// run BFT consensus with the WAL in `<data_dir>/consensus-wal`; other
/// nodes follow the chain through block sync.
pub async fn run_from_config(config: &NodeConfig) -> Result<RunningNode, NodeError> {
    let genesis = GenesisFile::load_genesis(&config.genesis)?;
    let node = Node::open(&config.data_dir, genesis)?;
    let validator_key = config.validator_key.as_deref().map(keys::load_key).transpose()?;
    let node_key = keys::load_or_generate(&config.node_key_path())?;
    tracing::info!(
        chain_id = node.genesis.chain_id,
        genesis = %node.genesis_hash,
        head = node.storage.head()?.number,
        data_dir = %config.data_dir.display(),
        "node starting"
    );
    let bootstrap = resolve_peers(&config.p2p.bootstrap, RESOLVE_ATTEMPTS).await;
    let opts = NodeOptions {
        network: Some(NetworkOptions {
            listen: config.p2p.listen,
            bootstrap,
            node_key,
            max_peers: config.p2p.max_peers,
        }),
        rpc: config
            .rpc
            .enabled
            .then(|| RpcOptions { listen: config.rpc.listen, cors: config.rpc.cors.clone() }),
        validator_key,
        consensus: config.consensus,
        wal_dir: Some(config.data_dir.join(WAL_DIR_NAME)),
        solo_producer: false,
    };
    start(node, opts).await
}
