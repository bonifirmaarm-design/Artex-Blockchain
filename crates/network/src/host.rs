//! Remote hosts: the unit of per-host limits, the handshake rate limit and
//! host bans.

use crate::limiter::TokenBucket;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::time::Instant;

/// Tokens one handshake costs. Rates are configured per minute and token
/// buckets refill per second, so a rate of `n` tokens per second with this
/// cost admits `n` handshakes per minute.
const HANDSHAKE_COST: u64 = 60;

/// Most hosts whose handshake rate is tracked at once. Entries whose bucket
/// has refilled are forgotten first; if the table is still full, new hosts
/// are refused (fail closed: this needs that many distinct hosts dialing
/// within one refill period).
const MAX_TRACKED_HOSTS: usize = 16_384;

/// The remote host a connection is counted against: an IPv4 address, or
/// the /64 prefix of an IPv6 address (a single machine usually controls a
/// whole /64).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Host {
    V4(Ipv4Addr),
    V6(u64),
}

/// IPv4-mapped IPv6 addresses count as the IPv4 address they carry.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

/// Maps remote addresses to hosts, leaving out exempt addresses.
#[derive(Debug)]
pub(crate) struct Hosts {
    exempt: BTreeSet<IpAddr>,
}

impl Hosts {
    pub(crate) fn new(exempt: &BTreeSet<IpAddr>) -> Self {
        Self { exempt: exempt.iter().copied().map(canonical).collect() }
    }

    /// The host of a remote address, or `None` if the address is exempt
    /// from per-host limits and host bans.
    pub(crate) fn of(&self, addr: SocketAddr) -> Option<Host> {
        let ip = canonical(addr.ip());
        if self.exempt.contains(&ip) {
            return None;
        }
        Some(match ip {
            IpAddr::V4(v4) => Host::V4(v4),
            IpAddr::V6(v6) => Host::V6(u64::try_from(v6.to_bits() >> 64).unwrap_or(u64::MAX)),
        })
    }
}

/// Per-host rate limit on new inbound connections (token buckets).
#[derive(Debug)]
pub(crate) struct HandshakeRate {
    per_minute: u64,
    burst: u64,
    buckets: BTreeMap<Host, TokenBucket>,
}

impl HandshakeRate {
    pub(crate) fn new(per_minute: u64, burst: u64) -> Self {
        Self { per_minute, burst, buckets: BTreeMap::new() }
    }

    /// Account for one new connection from `host`; `false` if the host is
    /// over its rate (the connection must be closed without any work).
    pub(crate) fn allow(&mut self, host: Host, now: Instant) -> bool {
        if !self.buckets.contains_key(&host) && self.buckets.len() >= MAX_TRACKED_HOSTS {
            // A full bucket is the same as no entry: forget those.
            self.buckets.retain(|_, b| !b.is_full(now));
            if self.buckets.len() >= MAX_TRACKED_HOSTS {
                return false;
            }
        }
        let (rate, capacity) = (self.per_minute, self.burst.saturating_mul(HANDSHAKE_COST));
        let bucket =
            self.buckets.entry(host).or_insert_with(|| TokenBucket::new(rate, capacity, now));
        bucket.try_acquire(HANDSHAKE_COST, now)
    }

    #[cfg(test)]
    pub(crate) fn tracked(&self) -> usize {
        self.buckets.len()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]
    use super::*;
    use std::time::Duration;

    fn loopback() -> Hosts {
        Hosts::new(&["127.0.0.1", "::1"].iter().map(|s| s.parse().unwrap()).collect())
    }

    fn host(addr: &str) -> Option<Host> {
        loopback().of(addr.parse().unwrap())
    }

    #[test]
    fn hosts_group_ipv6_by_prefix_and_exempt_default_loopback() {
        assert_eq!(host("10.0.0.1:1"), Some(Host::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert_ne!(host("10.0.0.1:1"), host("10.0.0.2:1"));
        assert_eq!(host("10.0.0.1:1"), host("10.0.0.1:2"), "the port does not matter");
        assert_eq!(host("[::ffff:10.0.0.1]:1"), host("10.0.0.1:1"), "IPv4-mapped");
        assert_eq!(host("[2001:db8:1:2::1]:1"), host("[2001:db8:1:2:ffff::9]:1"), "same /64");
        assert_ne!(host("[2001:db8:1:2::1]:1"), host("[2001:db8:1:3::1]:1"));
        assert_eq!(host("127.0.0.1:1"), None);
        assert_eq!(host("[::1]:1"), None);
        assert_eq!(host("[::ffff:127.0.0.1]:1"), None);
        assert!(host("127.0.0.2:1").is_some(), "only the listed addresses are exempt");
    }

    #[test]
    fn exemptions_are_configurable() {
        let none = Hosts::new(&BTreeSet::new());
        assert!(none.of("127.0.0.1:1".parse().unwrap()).is_some(), "loopback is not special");
        let mapped: BTreeSet<IpAddr> =
            ["::ffff:10.0.0.7"].iter().map(|s| s.parse().unwrap()).collect();
        let hosts = Hosts::new(&mapped);
        assert_eq!(hosts.of("10.0.0.7:9".parse().unwrap()), None, "entries are canonicalised");
        assert!(hosts.of("10.0.0.8:9".parse().unwrap()).is_some());
    }

    #[test]
    fn handshake_rate_is_per_host_and_refills() {
        let t0 = Instant::now();
        let mut rate = HandshakeRate::new(60, 3);
        let (a, b) = (host("10.0.0.1:1").unwrap(), host("10.0.0.2:1").unwrap());
        for _ in 0..3 {
            assert!(rate.allow(a, t0));
        }
        assert!(!rate.allow(a, t0), "burst used up");
        assert!(!rate.allow(a, t0), "refusals do not go into debt");
        assert!(rate.allow(b, t0), "other hosts are unaffected");
        // 60 per minute: one more after a second.
        assert!(!rate.allow(a, t0 + Duration::from_millis(900)));
        assert!(rate.allow(a, t0 + Duration::from_millis(1_100)));
        assert!(!rate.allow(a, t0 + Duration::from_millis(1_200)));
    }

    #[test]
    fn handshake_rate_table_is_bounded() {
        let t0 = Instant::now();
        let mut rate = HandshakeRate::new(60, 1);
        let h = |n: u32| Host::V4(Ipv4Addr::from(n));
        for n in 0..MAX_TRACKED_HOSTS as u32 {
            assert!(rate.allow(h(n), t0));
        }
        // Every bucket is in use: a new host is refused, a known one counted.
        assert!(!rate.allow(h(u32::MAX), t0));
        assert_eq!(rate.tracked(), MAX_TRACKED_HOSTS);
        // Once they have refilled the entries are forgotten.
        let later = t0 + Duration::from_secs(2);
        assert!(rate.allow(h(u32::MAX), later));
        assert_eq!(rate.tracked(), 1);
    }
}
