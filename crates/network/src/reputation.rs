//! Peer reputation: penalty scores from misbehaviour reports, and bans.
//!
//! Each report adds a penalty to the peer's score; the score decays by one
//! point per full second. At [`BAN_THRESHOLD`] points the peer is banned. A ban
//! is keyed by the peer's `PeerId` and, when known, by its remote host, so
//! that neither the same identity nor fresh identities from the same host
//! get back in before it expires.
//!
//! All tables are bounded: identities cost nothing, so an attacker could
//! otherwise grow them without limit.

use crate::config::MAX_BAN_DURATION;
use crate::host::Host;
use artex_interfaces::{Misbehaviour, PeerId};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::time::Instant;

/// Score at which a peer is banned.
const BAN_THRESHOLD: u64 = 100;
/// Penalty of a [`Misbehaviour::Useless`] report.
const USELESS: u64 = 5;
/// Penalty of a [`Misbehaviour::Invalid`] report.
const INVALID: u64 = 25;
/// Most scores tracked; the least suspicious peer is forgotten first.
const MAX_SCORES: usize = 4_096;
/// Most bans of each kind (by identity, by host); the ban that ends
/// soonest makes room first.
const MAX_BANS: usize = 4_096;

/// Penalty for one report.
pub(crate) fn penalty(reason: Misbehaviour) -> u64 {
    match reason {
        Misbehaviour::Useless => USELESS,
        Misbehaviour::Invalid => INVALID,
        Misbehaviour::Malicious => BAN_THRESHOLD,
        // A kind added later: count it as the mildest until it is mapped.
        _ => USELESS,
    }
}

#[derive(Debug)]
struct Score {
    /// Points as of `at`.
    penalty: u64,
    /// When decay was last applied. Only whole seconds are consumed, so a
    /// peer reported more often than once a second still decays.
    at: Instant,
    /// Where the peer last connected from, for a later ban.
    host: Option<Host>,
}

impl Score {
    fn current(&self, now: Instant) -> u64 {
        self.penalty.saturating_sub(now.saturating_duration_since(self.at).as_secs())
    }

    /// Apply the decay up to `now`.
    fn decay(&mut self, now: Instant) {
        let secs = now.saturating_duration_since(self.at).as_secs();
        self.penalty = self.penalty.saturating_sub(secs);
        self.at = self.at.checked_add(Duration::from_secs(secs)).unwrap_or(now);
    }
}

/// Scores and bans of all peers.
#[derive(Debug, Default)]
pub(crate) struct Reputation {
    scores: BTreeMap<PeerId, Score>,
    banned_peers: BTreeMap<PeerId, Instant>,
    banned_hosts: BTreeMap<Host, Instant>,
}

/// The end of a ban of `duration` starting `now` (capped at
/// [`MAX_BAN_DURATION`]).
pub(crate) fn ban_end(now: Instant, duration: Duration) -> Instant {
    now.checked_add(duration.min(MAX_BAN_DURATION)).unwrap_or(now)
}

impl Reputation {
    /// Add the penalty for `reason` to `peer`, connected from `host` (if
    /// known). Returns `true` if this put the peer over the threshold: it is
    /// then banned (with its host) for `ban_for` and its score starts over.
    pub(crate) fn report(
        &mut self,
        peer: PeerId,
        host: Option<Host>,
        reason: Misbehaviour,
        now: Instant,
        ban_for: Duration,
    ) -> bool {
        if !self.scores.contains_key(&peer) && self.scores.len() >= MAX_SCORES {
            self.scores.retain(|_, s| s.current(now) > 0);
            if self.scores.len() >= MAX_SCORES {
                let mildest = self.scores.iter().min_by_key(|(_, s)| s.current(now));
                if let Some(id) = mildest.map(|(id, _)| *id) {
                    self.scores.remove(&id);
                }
            }
        }
        let score = self.scores.entry(peer).or_insert(Score { penalty: 0, at: now, host });
        score.decay(now);
        score.penalty = score.penalty.saturating_add(penalty(reason));
        score.host = host.or(score.host);
        if score.penalty < BAN_THRESHOLD {
            return false;
        }
        self.ban(peer, host, ban_end(now, ban_for), now);
        true
    }

    /// Ban `peer` and `host` (or, if `None`, the host the peer was last
    /// reported from) until `until`. A longer ban already in place is kept.
    pub(crate) fn ban(&mut self, peer: PeerId, host: Option<Host>, until: Instant, now: Instant) {
        let host = host.or_else(|| self.scores.get(&peer).and_then(|s| s.host));
        self.scores.remove(&peer);
        insert_ban(&mut self.banned_peers, peer, until, now);
        if let Some(host) = host {
            insert_ban(&mut self.banned_hosts, host, until, now);
        }
    }

    pub(crate) fn is_peer_banned(&mut self, peer: &PeerId, now: Instant) -> bool {
        is_banned(&mut self.banned_peers, peer, now)
    }

    /// Exempt hosts (`None`) are never banned.
    pub(crate) fn is_host_banned(&mut self, host: Option<Host>, now: Instant) -> bool {
        host.is_some_and(|h| is_banned(&mut self.banned_hosts, &h, now))
    }

    #[cfg(test)]
    fn score(&self, peer: &PeerId, now: Instant) -> u64 {
        self.scores.get(peer).map_or(0, |s| s.current(now))
    }
}

fn insert_ban<K: Ord + Copy>(
    bans: &mut BTreeMap<K, Instant>,
    key: K,
    until: Instant,
    now: Instant,
) {
    if until <= now {
        return;
    }
    if !bans.contains_key(&key) && bans.len() >= MAX_BANS {
        bans.retain(|_, end| *end > now);
        if bans.len() >= MAX_BANS {
            let soonest = bans.iter().min_by_key(|(_, end)| **end).map(|(k, _)| *k);
            if let Some(k) = soonest {
                bans.remove(&k);
            }
        }
    }
    let end = bans.entry(key).or_insert(until);
    *end = (*end).max(until);
}

/// Whether `key` is banned at `now`; an expired ban is removed.
fn is_banned<K: Ord>(bans: &mut BTreeMap<K, Instant>, key: &K, now: Instant) -> bool {
    match bans.get(key) {
        Some(end) if *end > now => true,
        Some(_) => {
            bans.remove(key);
            false
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]
    use super::*;
    use artex_primitives::B256;
    use std::net::Ipv4Addr;

    const HOUR: Duration = Duration::from_secs(3_600);

    fn peer(n: u8) -> PeerId {
        PeerId(B256::repeat_byte(n))
    }

    fn host(n: u8) -> Option<Host> {
        Some(Host::V4(Ipv4Addr::new(10, 0, 0, n)))
    }

    #[test]
    fn penalties_accumulate_decay_and_ban() {
        let t0 = Instant::now();
        let mut r = Reputation::default();
        for i in 0..3 {
            assert!(!r.report(peer(1), host(1), Misbehaviour::Invalid, t0, HOUR), "report {i}");
        }
        assert_eq!(r.score(&peer(1), t0), 75);
        // One point per second.
        let t1 = t0 + Duration::from_secs(10);
        assert_eq!(r.score(&peer(1), t1), 65);
        assert!(!r.report(peer(1), host(1), Misbehaviour::Invalid, t1, HOUR), "90 points");
        assert!(!r.is_peer_banned(&peer(1), t1));
        assert!(!r.report(peer(1), host(1), Misbehaviour::Useless, t1, HOUR), "95 points");
        assert!(r.report(peer(1), host(1), Misbehaviour::Useless, t1, HOUR), "100 points");
        assert!(r.is_peer_banned(&peer(1), t1) && r.is_host_banned(host(1), t1));
        assert_eq!(r.score(&peer(1), t1), 0, "the score starts over");
        // Decay counts whole seconds, also across frequent reports.
        let t2 = t1 + HOUR + Duration::from_secs(10);
        for i in 0..20 {
            r.report(
                peer(3),
                None,
                Misbehaviour::Useless,
                t2 + Duration::from_millis(600 * i),
                HOUR,
            );
        }
        // 20 × 5 points over 11.4 s: 100 − 11.
        assert_eq!(r.score(&peer(3), t2 + Duration::from_millis(11_400)), 89);
        // The ban expires.
        assert!(r.is_peer_banned(&peer(1), t1 + HOUR - Duration::from_millis(1)));
        assert!(!r.is_peer_banned(&peer(1), t1 + HOUR));
        assert!(!r.is_host_banned(host(1), t1 + HOUR));
        // Slow, steady useless traffic never reaches the threshold.
        let mut t = t1 + HOUR;
        for _ in 0..1_000 {
            assert!(!r.report(peer(2), host(2), Misbehaviour::Useless, t, HOUR));
            t += Duration::from_secs(5);
        }
    }

    #[test]
    fn malicious_bans_at_once_and_exempt_hosts_are_never_banned() {
        let now = Instant::now();
        let mut r = Reputation::default();
        assert!(r.report(peer(1), None, Misbehaviour::Malicious, now, HOUR));
        assert!(r.is_peer_banned(&peer(1), now));
        assert!(!r.is_host_banned(None, now));
    }

    #[test]
    fn explicit_bans_extend_and_remember_the_reported_host() {
        let t0 = Instant::now();
        let mut r = Reputation::default();
        r.report(peer(1), host(1), Misbehaviour::Useless, t0, HOUR);
        // Banned while disconnected: the host comes from the score.
        r.ban(peer(1), None, t0 + HOUR, t0);
        assert!(r.is_host_banned(host(1), t0));
        // A shorter ban does not shorten the existing one.
        r.ban(peer(1), None, t0 + Duration::from_secs(1), t0);
        assert!(r.is_peer_banned(&peer(1), t0 + Duration::from_secs(10)));
        // A ban that has already ended is not recorded.
        r.ban(peer(2), host(2), t0, t0);
        assert!(!r.is_peer_banned(&peer(2), t0) && !r.is_host_banned(host(2), t0));
        assert!(ban_end(t0, Duration::MAX) <= t0 + MAX_BAN_DURATION);
    }

    #[test]
    fn tables_are_bounded() {
        let now = Instant::now();
        let mut r = Reputation::default();
        let id = |n: usize| PeerId(B256::from(id_bytes(n)));
        for n in 0..MAX_SCORES + 10 {
            r.report(id(n), None, Misbehaviour::Useless, now, HOUR);
        }
        assert_eq!(r.scores.len(), MAX_SCORES);
        for n in 0..MAX_BANS + 10 {
            r.ban(id(n), Some(Host::V6(n as u64)), now + HOUR + Duration::from_secs(n as u64), now);
        }
        assert_eq!(r.banned_peers.len(), MAX_BANS);
        assert_eq!(r.banned_hosts.len(), MAX_BANS);
        // The newest (longest) bans were kept.
        assert!(r.is_peer_banned(&id(MAX_BANS + 9), now));
        assert!(!r.is_peer_banned(&id(0), now));
    }

    fn id_bytes(n: usize) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[24..].copy_from_slice(&(n as u64).to_be_bytes());
        b
    }
}
