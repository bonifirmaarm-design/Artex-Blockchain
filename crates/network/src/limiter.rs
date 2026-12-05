//! Per-peer inbound rate limiting with integer token buckets.

use crate::config::RateLimit;
use crate::wire::MAX_FRAME_LEN;
use std::time::Duration;
use tokio::time::Instant;

/// Tokens are tracked in millionths so refill needs no floating point.
const SCALE: i128 = 1_000_000;

/// A token bucket that may go into debt: [`TokenBucket::acquire`] always
/// takes the tokens and returns how long the caller must wait to pay them
/// back. A caller that honours the wait never exceeds `rate` on average.
#[derive(Debug)]
pub(crate) struct TokenBucket {
    rate: i128,
    capacity: i128,
    tokens: i128,
    last: Instant,
}

impl TokenBucket {
    /// A full bucket.
    pub(crate) fn new(rate_per_sec: u64, capacity: u64, now: Instant) -> Self {
        let capacity = i128::from(capacity).saturating_mul(SCALE);
        Self { rate: i128::from(rate_per_sec.max(1)), capacity, tokens: capacity, last: now }
    }

    fn refill(&mut self, now: Instant) {
        let elapsed_us = i128::try_from(now.saturating_duration_since(self.last).as_micros())
            .unwrap_or(i128::MAX);
        // `elapsed_us * rate` micro-tokens per microsecond is `rate` per second.
        let add = elapsed_us.saturating_mul(self.rate);
        self.tokens = self.tokens.saturating_add(add).min(self.capacity);
        self.last = now;
    }

    /// Take `cost` tokens; returns the time to wait before proceeding.
    pub(crate) fn acquire(&mut self, cost: u64, now: Instant) -> Duration {
        self.refill(now);
        self.tokens = self.tokens.saturating_sub(i128::from(cost).saturating_mul(SCALE));
        if self.tokens >= 0 {
            return Duration::ZERO;
        }
        let debt = self.tokens.saturating_neg();
        // Round up so the debt is fully paid after the wait.
        let wait_us = debt.saturating_add(self.rate.saturating_sub(1)).checked_div(self.rate);
        Duration::from_micros(wait_us.and_then(|w| u64::try_from(w).ok()).unwrap_or(u64::MAX))
    }

    /// Take `cost` tokens only if all of them are available (no debt).
    pub(crate) fn try_acquire(&mut self, cost: u64, now: Instant) -> bool {
        self.refill(now);
        let cost = i128::from(cost).saturating_mul(SCALE);
        if self.tokens < cost {
            return false;
        }
        self.tokens = self.tokens.saturating_sub(cost);
        true
    }

    /// Whether the bucket has refilled completely, i.e. is indistinguishable
    /// from a new one.
    pub(crate) fn is_full(&mut self, now: Instant) -> bool {
        self.refill(now);
        self.tokens >= self.capacity
    }
}

/// Message and byte budgets of one peer.
#[derive(Debug)]
pub(crate) struct RateLimiter {
    messages: TokenBucket,
    bytes: TokenBucket,
}

impl RateLimiter {
    pub(crate) fn new(limit: &RateLimit, now: Instant) -> Self {
        // A maximum-size frame must always fit, or it could never be read.
        let max_frame = u64::try_from(MAX_FRAME_LEN).unwrap_or(u64::MAX);
        Self {
            messages: TokenBucket::new(limit.messages_per_sec, limit.message_burst, now),
            bytes: TokenBucket::new(limit.bytes_per_sec, limit.byte_burst.max(max_frame), now),
        }
    }

    /// Account for one frame of `len` bytes; returns how long to pause
    /// reading from this peer.
    pub(crate) fn acquire(&mut self, len: usize, now: Instant) -> Duration {
        let len = u64::try_from(len).unwrap_or(u64::MAX);
        self.messages.acquire(1, now).max(self.bytes.acquire(len, now))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::arithmetic_side_effects)]
    use super::*;

    #[test]
    fn burst_then_throttle() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(10, 5, t0);
        for _ in 0..5 {
            assert_eq!(b.acquire(1, t0), Duration::ZERO);
        }
        // Sixth token: 1 token of debt at 10/s = 100 ms.
        assert_eq!(b.acquire(1, t0), Duration::from_millis(100));
        // Seventh: 2 tokens of debt.
        assert_eq!(b.acquire(1, t0), Duration::from_millis(200));
    }

    #[test]
    fn refills_over_time_up_to_capacity() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(10, 5, t0);
        for _ in 0..5 {
            b.acquire(1, t0);
        }
        // After 300 ms, 3 tokens are back.
        let t1 = t0 + Duration::from_millis(300);
        for _ in 0..3 {
            assert_eq!(b.acquire(1, t1), Duration::ZERO);
        }
        assert!(b.acquire(1, t1) > Duration::ZERO);
        // A long pause refills only to capacity.
        let t2 = t1 + Duration::from_secs(3600);
        for _ in 0..5 {
            assert_eq!(b.acquire(1, t2), Duration::ZERO);
        }
        assert!(b.acquire(1, t2) > Duration::ZERO);
    }

    #[test]
    fn honouring_waits_keeps_the_average_rate() {
        let mut now = Instant::now();
        let mut b = TokenBucket::new(100, 10, now);
        let start = now;
        for _ in 0..1_010 {
            now += b.acquire(1, now);
        }
        // 10 burst + 1000 at 100/s = 10 s.
        let took = now - start;
        assert!(took >= Duration::from_millis(9_990) && took <= Duration::from_millis(10_010));
    }

    #[test]
    fn large_frames_always_fit_the_byte_bucket() {
        let now = Instant::now();
        let limit =
            RateLimit { messages_per_sec: 1, message_burst: 1, bytes_per_sec: 1, byte_burst: 1 };
        let mut l = RateLimiter::new(&limit, now);
        assert_eq!(l.acquire(MAX_FRAME_LEN, now), Duration::ZERO);
        assert!(l.acquire(1, now) > Duration::ZERO);
    }

    #[test]
    fn extreme_values_do_not_panic() {
        let now = Instant::now();
        let mut b = TokenBucket::new(u64::MAX, u64::MAX, now);
        b.acquire(u64::MAX, now);
        b.acquire(u64::MAX, now + Duration::from_secs(1 << 40));
        let mut b = TokenBucket::new(0, 0, now);
        assert!(b.acquire(u64::MAX, now) > Duration::ZERO);
        let mut b = TokenBucket::new(u64::MAX, u64::MAX, now);
        assert!(b.try_acquire(u64::MAX, now + Duration::from_secs(1 << 40)));
        assert!(!b.is_full(now));
    }

    #[test]
    fn try_acquire_never_goes_into_debt() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(10, 2, t0);
        assert!(b.is_full(t0));
        assert!(b.try_acquire(1, t0) && b.try_acquire(1, t0));
        assert!(!b.is_full(t0));
        assert!(!b.try_acquire(1, t0));
        assert!(!b.try_acquire(3, t0 + Duration::from_secs(10)), "more than the capacity");
        // A refusal took nothing: one token is back after 100 ms.
        assert!(b.try_acquire(1, t0 + Duration::from_millis(100)));
        assert!(b.is_full(t0 + Duration::from_secs(1)));
    }
}
