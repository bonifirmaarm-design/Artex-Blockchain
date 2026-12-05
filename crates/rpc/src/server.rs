//! Server start-up, method registration and the running-server handle.

use crate::config::RpcConfig;
use crate::error::RpcResult;
use crate::methods::{self as m, RpcContext};
use crate::pubsub::{self, HexIdProvider};
use artex_interfaces::{Executor, Storage, StorageError, TxPool};
use http::{HeaderValue, Method, header};
use jsonrpsee::RpcModule;
use jsonrpsee::server::{BatchRequestConfig, Server, ServerConfig, ServerHandle};
use jsonrpsee::types::Params;
use serde::Serialize;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tower_http::cors::{AllowOrigin, CorsLayer};

/// The node components the RPC server reads from and writes to.
#[derive(Clone)]
pub struct RpcDeps {
    /// Committed blocks and the latest state.
    pub storage: Arc<dyn Storage>,
    /// Where `eth_sendRawTransaction` puts transactions; also searched by
    /// `eth_getTransactionByHash`.
    pub pool: Arc<dyn TxPool>,
    /// Runs `eth_call` and `eth_estimateGas`.
    pub executor: Arc<dyn Executor>,
}

impl core::fmt::Debug for RpcDeps {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RpcDeps").finish_non_exhaustive()
    }
}

/// Reasons the server cannot start.
#[derive(Debug, thiserror::Error)]
pub enum RpcServerError {
    /// The configuration is unusable.
    #[error("invalid RPC configuration: {0}")]
    Config(String),
    /// The listen address could not be bound.
    #[error("cannot bind the RPC server: {0}")]
    Bind(#[from] std::io::Error),
    /// Storage could not be read (e.g. no genesis yet).
    #[error("cannot read storage: {0}")]
    Storage(#[from] StorageError),
    /// Storage holds a different network than the configuration names.
    #[error("chain id mismatch: configured {configured}, storage has {stored}")]
    ChainIdMismatch {
        /// [`RpcConfig::chain_id`].
        configured: u64,
        /// Chain id of the head block in storage.
        stored: u64,
    },
    /// A method could not be registered (a bug).
    #[error("cannot register RPC methods: {0}")]
    Register(String),
}

/// The JSON-RPC server: HTTP and WebSocket on one port.
#[derive(Debug, Clone, Copy)]
pub struct RpcServer;

impl RpcServer {
    /// Bind `config.listen_addr` and start serving on the current tokio
    /// runtime. Storage must already hold a genesis block of
    /// `config.chain_id`.
    pub async fn start(config: RpcConfig, deps: RpcDeps) -> Result<RpcHandle, RpcServerError> {
        config.validate().map_err(RpcServerError::Config)?;
        let cors = cors_layer(&config.cors_allowed_origins)?;
        let head = deps.storage.head()?;
        if head.chain_id != config.chain_id {
            return Err(RpcServerError::ChainIdMismatch {
                configured: config.chain_id,
                stored: head.chain_id,
            });
        }

        let (head_tx, head_rx) = watch::channel(head.number);
        let ctx = RpcContext {
            storage: Arc::clone(&deps.storage),
            pool: deps.pool,
            executor: deps.executor,
            config: config.clone(),
            head: head_rx,
        };
        let module = build_module(ctx).map_err(|e| RpcServerError::Register(e.to_string()))?;

        let server_config = ServerConfig::builder()
            .max_request_body_size(config.max_request_size)
            .max_response_body_size(config.max_response_size)
            .max_connections(config.max_connections)
            .max_subscriptions_per_connection(config.max_subscriptions_per_connection)
            .set_batch_request_config(BatchRequestConfig::Limit(config.max_batch_len))
            .set_id_provider(HexIdProvider::new(
                format!("{:?}{:?}", std::time::SystemTime::now(), config.listen_addr).as_bytes(),
            ))
            .build();
        let server = Server::builder()
            .set_config(server_config)
            .set_http_middleware(tower::ServiceBuilder::new().option_layer(cors))
            .build(config.listen_addr)
            .await?;
        let local_addr = server.local_addr()?;
        let server = server.start(module);
        let head_watcher =
            tokio::spawn(pubsub::watch_head(deps.storage, head_tx, config.head_poll_interval));
        Ok(RpcHandle { local_addr, server, head_watcher })
    }
}

/// A running server. Dropping the handle stops the server.
#[derive(Debug)]
pub struct RpcHandle {
    local_addr: SocketAddr,
    server: ServerHandle,
    head_watcher: JoinHandle<()>,
}

impl RpcHandle {
    /// The address the server listens on (the real port when configured
    /// with port 0).
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// `http://` URL of the server.
    pub fn http_url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    /// `ws://` URL of the server (same port).
    pub fn ws_url(&self) -> String {
        format!("ws://{}", self.local_addr)
    }

    /// Stop accepting connections and shut the server down. Calling it
    /// again is harmless.
    pub fn stop(&self) {
        self.head_watcher.abort();
        // An error only means the server was already stopped.
        let _ = self.server.stop();
    }

    /// Whether the server has shut down.
    pub fn is_stopped(&self) -> bool {
        self.server.is_stopped()
    }

    /// Wait until the server has shut down (after [`Self::stop`]).
    pub async fn stopped(self) {
        self.server.clone().stopped().await;
    }
}

impl Drop for RpcHandle {
    fn drop(&mut self) {
        self.head_watcher.abort();
    }
}

/// The CORS layer for `origins` (`None`: no CORS headers at all).
fn cors_layer(origins: &[String]) -> Result<Option<CorsLayer>, RpcServerError> {
    if origins.is_empty() {
        return Ok(None);
    }
    let allow = if origins.iter().any(|o| o.trim() == "*") {
        AllowOrigin::any()
    } else {
        let list = origins
            .iter()
            .map(|o| {
                HeaderValue::from_str(o.trim())
                    .map_err(|_| RpcServerError::Config(format!("invalid CORS origin {o:?}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        AllowOrigin::list(list)
    };
    Ok(Some(
        CorsLayer::new()
            .allow_origin(allow)
            .allow_methods([Method::POST, Method::GET, Method::OPTIONS])
            .allow_headers([header::CONTENT_TYPE]),
    ))
}

type Handler<T> = for<'a> fn(&RpcContext, Params<'a>) -> RpcResult<T>;

/// Register a handler that does not touch storage: it runs inline.
fn inline<T>(module: &mut RpcModule<RpcContext>, name: &'static str, f: Handler<T>) -> Reg
where
    T: Serialize + Clone + Send + 'static,
{
    module.register_method(name, move |params, ctx, _| f(ctx, params)).map(|_| ())
}

/// Register a handler that reads storage or runs the EVM: it runs on the
/// blocking pool so it never stalls the async runtime.
fn blocking<T>(module: &mut RpcModule<RpcContext>, name: &'static str, f: Handler<T>) -> Reg
where
    T: Serialize + Clone + Send + 'static,
{
    module.register_blocking_method(name, move |params, ctx, _| f(&ctx, params)).map(|_| ())
}

type Reg = Result<(), jsonrpsee::core::RegisterMethodError>;

/// Every method the server offers.
pub(crate) fn build_module(
    ctx: RpcContext,
) -> Result<RpcModule<RpcContext>, jsonrpsee::core::RegisterMethodError> {
    let mut module = RpcModule::new(ctx);
    let md = &mut module;

    inline(md, "web3_clientVersion", m::web3_client_version)?;
    inline(md, "web3_sha3", m::web3_sha3)?;
    inline(md, "net_version", m::net_version)?;
    inline(md, "net_listening", m::net_listening)?;
    inline(md, "eth_chainId", m::chain_id)?;
    inline(md, "eth_syncing", m::syncing)?;
    inline(md, "eth_accounts", m::accounts)?;
    inline(md, "eth_maxPriorityFeePerGas", m::max_priority_fee_per_gas)?;

    blocking(md, "eth_blockNumber", m::block_number)?;
    blocking(md, "eth_getBalance", m::get_balance)?;
    blocking(md, "eth_getTransactionCount", m::get_transaction_count)?;
    blocking(md, "eth_getCode", m::get_code)?;
    blocking(md, "eth_getStorageAt", m::get_storage_at)?;
    blocking(md, "eth_gasPrice", m::gas_price)?;
    blocking(md, "eth_feeHistory", m::fee_history)?;

    blocking(md, "eth_getBlockByNumber", m::get_block_by_number)?;
    blocking(md, "eth_getBlockByHash", m::get_block_by_hash)?;
    blocking(md, "eth_getBlockTransactionCountByNumber", m::get_block_transaction_count_by_number)?;
    blocking(md, "eth_getBlockTransactionCountByHash", m::get_block_transaction_count_by_hash)?;
    blocking(md, "eth_getBlockReceipts", m::get_block_receipts)?;

    blocking(md, "eth_getTransactionByHash", m::get_transaction_by_hash)?;
    blocking(md, "eth_getRawTransactionByHash", m::get_raw_transaction_by_hash)?;
    blocking(
        md,
        "eth_getTransactionByBlockNumberAndIndex",
        m::get_transaction_by_block_number_and_index,
    )?;
    blocking(
        md,
        "eth_getTransactionByBlockHashAndIndex",
        m::get_transaction_by_block_hash_and_index,
    )?;
    blocking(md, "eth_getTransactionReceipt", m::get_transaction_receipt)?;
    blocking(md, "eth_sendRawTransaction", m::send_raw_transaction)?;

    blocking(md, "eth_call", m::call)?;
    blocking(md, "eth_estimateGas", m::estimate_gas)?;
    blocking(md, "eth_getLogs", m::get_logs)?;

    blocking(md, "artex_getPublicKey", m::artex_get_public_key)?;
    blocking(md, "artex_getCertificate", m::artex_get_certificate)?;

    module.register_subscription(
        "eth_subscribe",
        "eth_subscription",
        "eth_unsubscribe",
        |params, pending, ctx, _| pubsub::subscribe(params, pending, ctx),
    )?;
    Ok(module)
}
