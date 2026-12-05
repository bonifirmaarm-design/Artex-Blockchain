//! `eth_subscribe`: `newHeads` and `logs` over WebSocket.
//!
//! One background task polls the head of storage (every
//! [`crate::RpcConfig::head_poll_interval`]) and publishes its height on a
//! `watch` channel. Each subscription waits on that channel and then reads
//! the new blocks from storage itself, so a slow subscriber never loses a
//! block (up to [`MAX_BACKLOG`]) and an idle server polls only once.

use crate::error::{internal, invalid_params};
use crate::filter::LogFilter;
use crate::methods::RpcContext;
use crate::types::{RpcHeader, RpcLog};
use alloy_primitives::keccak256;
use artex_interfaces::Storage;
use jsonrpsee::server::{IdProvider, PendingSubscriptionSink, SubscriptionSink};
use jsonrpsee::types::{ErrorObjectOwned, Params, SubscriptionId};
use serde::Serialize;
use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::watch;

/// A subscriber further behind than this skips to the most recent blocks.
pub(crate) const MAX_BACKLOG: u64 = 128;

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

/// Run a storage read on the blocking pool.
async fn blocking<T, F>(f: F) -> Option<T>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    tokio::task::spawn_blocking(f).await.ok()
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
                Kind::NewHeads => send_head(&sink, &ctx.storage, last).await,
                Kind::Logs(filter) => send_logs(&sink, &ctx, filter, last).await,
            };
            if !delivered {
                return;
            }
        }
    }
}

/// Send the header of block `number`. False if the subscription is over.
async fn send_head(sink: &SubscriptionSink, storage: &Arc<dyn Storage>, number: u64) -> bool {
    let storage = Arc::clone(storage);
    let header = blocking(move || storage.header_by_number(number)).await;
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
    let filter = filter.clone();
    let logs = blocking(move || -> Result<Vec<RpcLog>, ErrorObjectOwned> {
        let mut out = Vec::new();
        if !reader
            .storage
            .header_by_number(number)
            .map_err(|e| internal(e.to_string()))?
            .is_some_and(|h| filter.bloom_may_match(&h.logs_bloom))
        {
            return Ok(out);
        }
        if let Some(block) =
            reader.storage.block_by_number(number).map_err(|e| internal(e.to_string()))?
        {
            reader.block_logs(&block, &filter, &mut out)?;
        }
        Ok(out)
    })
    .await;
    let Some(Ok(logs)) = logs else {
        return true;
    };
    for log in &logs {
        if !send(sink, log).await {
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
    loop {
        ticker.tick().await;
        let reader = Arc::clone(&storage);
        if let Some(Ok(h)) = blocking(move || reader.head()).await {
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
