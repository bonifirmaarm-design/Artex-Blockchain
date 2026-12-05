//! `eth_subscribe`: `newHeads` and `logs` over WebSocket.
//!
//! One background task polls the head of storage (every
//! [`crate::RpcConfig::head_poll_interval`]) and publishes its height on a
//! `watch` channel. Each subscription waits on that channel and then reads
//! the new blocks from storage itself, so a slow subscriber never loses a
//! block (up to [`MAX_BACKLOG`]) and an idle server polls only once.
//!
//! The logs of a new block are read once, into [`LogsCache`], and shared by
//! every `logs` subscription: reading them costs O(n²) storage work for a
//! block of n transactions.

use crate::error::invalid_params;
use crate::filter::LogFilter;
use crate::methods::{BlockLog, RpcContext};
use crate::server::run_blocking;
use crate::types::RpcHeader;
use alloy_primitives::keccak256;
use artex_interfaces::Storage;
use jsonrpsee::server::{IdProvider, PendingSubscriptionSink, SubscriptionSink};
use jsonrpsee::types::{ErrorObjectOwned, Params, SubscriptionId};
use serde::Serialize;
use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{OnceCell, Semaphore, watch};

/// A subscriber further behind than this skips to the most recent blocks.
pub(crate) const MAX_BACKLOG: u64 = 128;
/// Blocks whose logs [`LogsCache`] keeps.
const LOGS_CACHE_BLOCKS: usize = 4;

/// The logs of one block, loaded at most once.
type SharedLogs = Arc<OnceCell<Arc<Vec<BlockLog>>>>;

/// Logs of the most recent blocks, shared by all `logs` subscriptions.
#[derive(Default)]
pub(crate) struct LogsCache {
    blocks: Mutex<VecDeque<(u64, SharedLogs)>>,
}

impl LogsCache {
    /// The (possibly not yet loaded) logs of block `number`.
    fn entry(&self, number: u64) -> SharedLogs {
        let mut blocks = self.blocks.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, logs)) = blocks.iter().find(|(n, _)| *n == number) {
            return Arc::clone(logs);
        }
        let logs = SharedLogs::default();
        blocks.push_back((number, Arc::clone(&logs)));
        while blocks.len() > LOGS_CACHE_BLOCKS {
            blocks.pop_front();
        }
        logs
    }
}

/// What a subscription delivers.
enum Kind {
    NewHeads,
    Logs(Box<LogFilter>),
}

fn parse_kind(params: &Params<'_>) -> Result<Kind, ErrorObjectOwned> {
    let mut seq = params.sequence();
    let name: String = seq.next()?;
    match name.as_str() {
        "newHeads" => Ok(Kind::NewHeads),
        "logs" => {
            let filter: LogFilter = seq.optional_next()?.unwrap_or_default();
            if filter.block_hash.is_some() {
                return Err(invalid_params("blockHash is not supported in a logs subscription"));
            }
            // fromBlock/toBlock are ignored: a subscription delivers new
            // blocks only.
            Ok(Kind::Logs(Box::new(filter)))
        }
        "newPendingTransactions" | "syncing" => {
            Err(invalid_params(format!("subscription {name:?} is not supported")))
        }
        _ => Err(invalid_params(format!("unknown subscription {name:?}"))),
    }
}

async fn send(sink: &SubscriptionSink, item: &impl Serialize) -> bool {
    match serde_json::value::to_raw_value(item) {
        Ok(raw) => sink.send(raw).await.is_ok(),
        Err(_) => false,
    }
}

/// Handler of `eth_subscribe`.
pub(crate) async fn subscribe(
    params: Params<'static>,
    pending: PendingSubscriptionSink,
    ctx: Arc<RpcContext>,
) {
    let kind = match parse_kind(&params) {
        Ok(kind) => kind,
        Err(e) => {
            pending.reject(e).await;
            return;
        }
    };
    let mut head = ctx.head.clone();
    // Start from the current head: only blocks committed from now on.
    let mut last = *head.borrow_and_update();
    let Ok(sink) = pending.accept().await else {
        return;
    };
    loop {
        tokio::select! {
            () = sink.closed() => return,
            changed = head.changed() => if changed.is_err() { return },
        }
        let latest = *head.borrow_and_update();
        if latest.saturating_sub(last) > MAX_BACKLOG {
            last = latest.saturating_sub(MAX_BACKLOG);
        }
        while last < latest {
            last = last.saturating_add(1);
            let delivered = match &kind {
                Kind::NewHeads => send_head(&sink, &ctx, last).await,
                Kind::Logs(filter) => send_logs(&sink, &ctx, filter, last).await,
            };
            if !delivered {
                return;
            }
        }
    }
}

/// Send the header of block `number`. False if the subscription is over.
async fn send_head(sink: &SubscriptionSink, ctx: &Arc<RpcContext>, number: u64) -> bool {
    let reader = Arc::clone(ctx);
    let header = run_blocking(&ctx.light, move || reader.storage.header_by_number(number)).await;
    match header {
        Some(Ok(Some(h))) => send(sink, &RpcHeader::new(&h, &h.hash())).await,
        // Storage trouble: skip the block rather than drop the subscriber.
        _ => true,
    }
}

/// Send each log of block `number` matching `filter`.
async fn send_logs(
    sink: &SubscriptionSink,
    ctx: &Arc<RpcContext>,
    filter: &LogFilter,
    number: u64,
) -> bool {
    let reader = Arc::clone(ctx);
    let header = run_blocking(&ctx.light, move || reader.storage.header_by_number(number)).await;
    // Storage trouble: skip the block rather than drop the subscriber.
    let Some(Ok(Some(header))) = header else {
        return true;
    };
    if !filter.bloom_may_match(&header.logs_bloom) {
        return true;
    }
    let shared = ctx.logs_cache.entry(number);
    let logs = shared
        .get_or_try_init(|| async {
            let reader = Arc::clone(ctx);
            match run_blocking(&ctx.heavy, move || reader.all_block_logs(number)).await {
                Some(Ok(logs)) => Ok(Arc::new(logs)),
                _ => Err(()),
            }
        })
        .await;
    let Ok(logs) = logs else {
        return true;
    };
    for log in logs.iter().filter(|l| filter.matches(&l.log)) {
        if !send(sink, &log.to_rpc()).await {
            return false;
        }
    }
    true
}

/// Poll the head of storage and publish its height.
pub(crate) async fn watch_head(
    storage: Arc<dyn Storage>,
    head: watch::Sender<u64>,
    interval: Duration,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // Its own permit, so a busy RPC never delays new-block notifications.
    let lane = Arc::new(Semaphore::new(1));
    loop {
        ticker.tick().await;
        let reader = Arc::clone(&storage);
        if let Some(Ok(h)) = run_blocking(&lane, move || reader.head()).await {
            head.send_if_modified(|current| {
                let changed = *current != h.number;
                *current = h.number;
                changed
            });
        }
    }
}

/// Subscription ids in geth's format: a random-looking 128-bit quantity.
///
/// Ids only have to be unique: jsonrpsee scopes them to their connection,
/// so another client cannot cancel a subscription by guessing its id.
#[derive(Debug)]
pub(crate) struct HexIdProvider {
    salt: [u8; 32],
    counter: AtomicU64,
}

impl HexIdProvider {
    pub(crate) fn new(seed: &[u8]) -> Self {
        Self { salt: keccak256(seed).0, counter: AtomicU64::new(0) }
    }
}

impl IdProvider for HexIdProvider {
    fn next_id(&self) -> SubscriptionId<'static> {
        let n = self.counter.fetch_add(1, Ordering::Relaxed);
        let mut input = self.salt.to_vec();
        input.extend_from_slice(&n.to_be_bytes());
        let digest = keccak256(&input);
        let mut word = [0u8; 16];
        word.copy_from_slice(&digest[..16]);
        let id = u128::from_be_bytes(word);
        SubscriptionId::Str(Cow::Owned(format!("0x{id:x}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique_hex_quantities() {
        let p = HexIdProvider::new(b"seed");
        let ids: std::collections::BTreeSet<String> = (0..1000)
            .map(|_| match p.next_id() {
                SubscriptionId::Str(s) => s.into_owned(),
                SubscriptionId::Num(_) => panic!("numeric id"),
            })
            .collect();
        assert_eq!(ids.len(), 1000);
        for id in &ids {
            let digits = id.strip_prefix("0x").unwrap();
            assert!(!digits.is_empty() && digits.len() <= 32);
            assert!(!digits.starts_with('0'), "leading zero in {id}");
        }
    }

    #[test]
    fn parses_subscription_kinds() {
        let p = |json: &'static str| parse_kind(&Params::new(Some(json)));
        assert!(matches!(p(r#"["newHeads"]"#), Ok(Kind::NewHeads)));
        assert!(matches!(p(r#"["logs"]"#), Ok(Kind::Logs(_))));
        assert!(matches!(p(r#"["logs",{"topics":[null]}]"#), Ok(Kind::Logs(_))));
        assert!(p(r#"["logs",{"blockHash":"0x1111111111111111111111111111111111111111111111111111111111111111"}]"#).is_err());
        assert!(p(r#"["newPendingTransactions"]"#).is_err());
        assert!(p(r#"["bogus"]"#).is_err());
        assert!(p(r#"[]"#).is_err());
        assert!(p(r#"[5]"#).is_err());
    }
}
