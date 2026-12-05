//! Log filters (`eth_getLogs`, `logs` subscriptions).

use crate::encoding::{BlockId, parse_fixed};
use alloy_primitives::{Address, B256, Bloom, BloomInput, Log, keccak256};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::collections::BTreeSet;

/// Ethereum logs have at most four topics.
const MAX_TOPICS: usize = 4;
/// Most addresses one filter may list (as geth).
pub(crate) const MAX_ADDRESSES: usize = 1000;
/// Most alternatives one topic position may list (as geth).
pub(crate) const MAX_TOPIC_ALTERNATIVES: usize = 1000;

/// A parsed log filter.
///
/// `topics[i]` constrains topic `i`: `None` matches anything, `Some(set)`
/// matches any topic in the set. As in geth, a filter with `n` topic
/// positions only matches logs with at least `n` topics.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LogFilter {
    pub block_hash: Option<B256>,
    pub from_block: Option<BlockId>,
    pub to_block: Option<BlockId>,
    /// Empty: any address.
    pub addresses: BTreeSet<Address>,
    pub topics: Vec<Option<BTreeSet<B256>>>,
    /// Keccak-256 of each address, for the bloom check (hashed once here
    /// rather than once per scanned block).
    address_hashes: Vec<B256>,
    /// Keccak-256 of each topic alternative, position by position.
    topic_hashes: Vec<Option<Vec<B256>>>,
}

impl LogFilter {
    /// Whether `log` satisfies the address and topic constraints.
    pub(crate) fn matches(&self, log: &Log) -> bool {
        if !self.addresses.is_empty() && !self.addresses.contains(&log.address) {
            return false;
        }
        let topics = log.topics();
        if self.topics.len() > topics.len() {
            return false;
        }
        self.topics
            .iter()
            .zip(topics)
            .all(|(want, have)| want.as_ref().is_none_or(|w| w.contains(have)))
    }

    /// Whether a block with this bloom can contain a matching log. False
    /// positives are possible, false negatives are not. A block with an
    /// empty bloom has no logs at all, so it never matches.
    pub(crate) fn bloom_may_match(&self, bloom: &Bloom) -> bool {
        if bloom.is_zero() {
            return false;
        }
        let has = |hash: &B256| bloom.contains_input(BloomInput::Hash(*hash));
        let address_ok = self.address_hashes.is_empty() || self.address_hashes.iter().any(has);
        address_ok
            && self.topic_hashes.iter().all(|t| t.as_ref().is_none_or(|set| set.iter().any(has)))
    }

    fn from_value(v: Value) -> Result<Self, String> {
        let Value::Object(mut map) = v else {
            return Err("filter must be an object".into());
        };
        let block = |v: Option<Value>| -> Result<Option<BlockId>, String> {
            match v {
                None | Some(Value::Null) => Ok(None),
                Some(v) => serde_json::from_value(v).map(Some).map_err(|e| e.to_string()),
            }
        };
        let from_block = block(map.remove("fromBlock"))?;
        let to_block = block(map.remove("toBlock"))?;
        let block_hash = match map.remove("blockHash") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => Some(B256::from(parse_fixed::<32>(&s, "blockHash")?)),
            Some(_) => return Err("blockHash must be a string".into()),
        };
        if block_hash.is_some() && (from_block.is_some() || to_block.is_some()) {
            return Err("cannot specify both blockHash and fromBlock/toBlock".into());
        }
        for id in [from_block, to_block].into_iter().flatten() {
            if matches!(id, BlockId::Hash(_)) {
                return Err("fromBlock/toBlock must be a block number or tag; use blockHash".into());
            }
        }

        let addresses: BTreeSet<Address> = match map.remove("address") {
            None | Some(Value::Null) => BTreeSet::new(),
            Some(Value::String(s)) => BTreeSet::from([parse_address(&s)?]),
            Some(Value::Array(list)) => {
                if list.len() > MAX_ADDRESSES {
                    return Err(format!("at most {MAX_ADDRESSES} addresses are allowed"));
                }
                list.iter()
                    .map(|a| match a {
                        Value::String(s) => parse_address(s),
                        _ => Err("address must be a string".into()),
                    })
                    .collect::<Result<_, _>>()?
            }
            Some(_) => return Err("address must be a string or an array".into()),
        };

        let topics: Vec<Option<BTreeSet<B256>>> = match map.remove("topics") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(list)) => {
                if list.len() > MAX_TOPICS {
                    return Err(format!("at most {MAX_TOPICS} topic positions are allowed"));
                }
                list.iter().map(parse_topic_position).collect::<Result<_, _>>()?
            }
            Some(_) => return Err("topics must be an array".into()),
        };
        let address_hashes = addresses.iter().map(keccak256).collect();
        let topic_hashes = topics
            .iter()
            .map(|t| t.as_ref().map(|set| set.iter().map(keccak256).collect()))
            .collect();
        Ok(Self {
            block_hash,
            from_block,
            to_block,
            addresses,
            topics,
            address_hashes,
            topic_hashes,
        })
    }
}

fn parse_address(s: &str) -> Result<Address, String> {
    parse_fixed::<20>(s, "address").map(Address::from)
}

fn parse_topic(s: &str) -> Result<B256, String> {
    parse_fixed::<32>(s, "topic").map(B256::from)
}

/// One topic position: `null` (any), a topic, or an OR-list of topics. A
/// `null` inside the list, or an empty list, also matches any topic.
fn parse_topic_position(v: &Value) -> Result<Option<BTreeSet<B256>>, String> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) => Ok(Some(BTreeSet::from([parse_topic(s)?]))),
        Value::Array(list) => {
            if list.len() > MAX_TOPIC_ALTERNATIVES {
                return Err(format!(
                    "at most {MAX_TOPIC_ALTERNATIVES} alternatives per topic position are allowed"
                ));
            }
            let mut set = BTreeSet::new();
            let mut wildcard = list.is_empty();
            for t in list {
                match t {
                    Value::Null => wildcard = true,
                    Value::String(s) => {
                        set.insert(parse_topic(s)?);
                    }
                    _ => return Err("topic must be a string or null".into()),
                }
            }
            Ok(if wildcard { None } else { Some(set) })
        }
        _ => Err("topic must be a string, null or an array".into()),
    }
}

impl<'de> Deserialize<'de> for LogFilter {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::from_value(Value::deserialize(d)?).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Bytes, LogData, logs_bloom};

    fn t(n: u8) -> B256 {
        B256::repeat_byte(n)
    }
    fn a(n: u8) -> Address {
        Address::repeat_byte(n)
    }
    fn log(addr: u8, topics: &[u8]) -> Log {
        Log {
            address: a(addr),
            data: LogData::new_unchecked(topics.iter().map(|n| t(*n)).collect(), Bytes::new()),
        }
    }
    fn filter(json: &str) -> LogFilter {
        serde_json::from_str(json).unwrap()
    }
    fn hx(n: u8, len: usize) -> String {
        format!("\"0x{}\"", hex::encode(vec![n; len]))
    }

    #[test]
    fn address_and_topic_semantics() {
        let l = log(1, &[10, 20]);
        assert!(filter("{}").matches(&l));
        assert!(filter(&format!(r#"{{"address":{}}}"#, hx(1, 20))).matches(&l));
        assert!(!filter(&format!(r#"{{"address":{}}}"#, hx(2, 20))).matches(&l));
        assert!(filter(&format!(r#"{{"address":[{},{}]}}"#, hx(2, 20), hx(1, 20))).matches(&l));
        assert!(filter(r#"{"address":[]}"#).matches(&l));

        let topics = |json: String| filter(&format!(r#"{{"topics":{json}}}"#));
        assert!(topics(format!("[{}]", hx(10, 32))).matches(&l));
        assert!(!topics(format!("[{}]", hx(20, 32))).matches(&l));
        assert!(topics(format!("[null,{}]", hx(20, 32))).matches(&l));
        assert!(topics(format!("[[{},{}]]", hx(30, 32), hx(10, 32))).matches(&l));
        assert!(!topics(format!("[[{},{}]]", hx(30, 32), hx(40, 32))).matches(&l));
        assert!(topics(format!("[[{},null]]", hx(30, 32))).matches(&l), "null in OR = any");
        assert!(topics("[[]]".into()).matches(&l), "empty OR = any");
        assert!(topics("[null,null]".into()).matches(&l));
        assert!(!topics("[null,null,null]".into()).matches(&l), "needs three topics");
    }

    #[test]
    fn bloom_prefilter_has_no_false_negatives() {
        let logs = [log(1, &[10, 20]), log(2, &[30])];
        let bloom = logs_bloom(logs.iter());
        let f = |json: String| filter(&json).bloom_may_match(&bloom);
        assert!(f("{}".into()));
        assert!(f(format!(r#"{{"address":{}}}"#, hx(2, 20))));
        assert!(!f(format!(r#"{{"address":{}}}"#, hx(3, 20))));
        assert!(f(format!(r#"{{"topics":[null,{}]}}"#, hx(20, 32))));
        assert!(!f(format!(r#"{{"topics":[{}]}}"#, hx(99, 32))));
        let one = filter(&format!(r#"{{"address":{}}}"#, hx(1, 20)));
        assert!(!one.bloom_may_match(&Bloom::ZERO));
        assert!(!filter("{}").bloom_may_match(&Bloom::ZERO), "an empty bloom means no logs");
        let topic_or = filter(&format!(r#"{{"topics":[[{},{}]]}}"#, hx(99, 32), hx(30, 32)));
        assert!(topic_or.bloom_may_match(&bloom));
    }

    #[test]
    fn list_lengths_are_bounded() {
        let list = |n: usize, len: usize| {
            format!("[{}]", (0..n).map(|i| hx((i % 251) as u8, len)).collect::<Vec<_>>().join(","))
        };
        let addresses =
            |n| serde_json::from_str::<LogFilter>(&format!(r#"{{"address":{}}}"#, list(n, 20)));
        assert!(addresses(MAX_ADDRESSES).is_ok());
        assert!(addresses(MAX_ADDRESSES + 1).is_err());
        let topics =
            |n| serde_json::from_str::<LogFilter>(&format!(r#"{{"topics":[{}]}}"#, list(n, 32)));
        assert!(topics(MAX_TOPIC_ALTERNATIVES).is_ok());
        assert!(topics(MAX_TOPIC_ALTERNATIVES + 1).is_err());
    }

    #[test]
    fn rejects_malformed_filters() {
        let h = hx(1, 32);
        for bad in [
            "[]".to_string(),
            r#"{"address":"0x12"}"#.into(),
            r#"{"address":5}"#.into(),
            r#"{"address":[5]}"#.into(),
            r#"{"topics":"0x00"}"#.into(),
            r#"{"topics":[5]}"#.into(),
            r#"{"topics":[[5]]}"#.into(),
            format!(r#"{{"topics":[{h},{h},{h},{h},{h}]}}"#),
            format!(r#"{{"blockHash":{h},"fromBlock":"0x1"}}"#),
            format!(r#"{{"fromBlock":{h}}}"#),
            r#"{"fromBlock":"soon"}"#.into(),
        ] {
            assert!(serde_json::from_str::<LogFilter>(&bad).is_err(), "{bad} accepted");
        }
        let f = filter(&format!(r#"{{"blockHash":{h}}}"#));
        assert_eq!(f.block_hash, Some(t(1)));
        let f = filter(r#"{"fromBlock":"earliest","toBlock":"0x5"}"#);
        assert_eq!((f.from_block, f.to_block), (Some(BlockId::Earliest), Some(BlockId::Number(5))));
    }
}
