//! Per-account throughput limits.
//!
//! Each account has one token bucket per direction, shared by all of its
//! devices and transport lanes. Packets beyond the configured rate are
//! dropped (policing); tunneled TCP adapts to the loss like it would to a
//! slower link.

use crate::ops::metrics::Metrics;
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// Smallest burst allowance: enough for several full-size packets so that
/// low limits still carry interactive traffic.
const MIN_BURST_BYTES: f64 = 64.0 * 1024.0;
/// Minimum burst allowance for the node-wide peak egress shaper.
const MIN_NODE_BURST_BYTES: f64 = 128.0 * 1024.0;
/// Burst allowance as a fraction of one second of the configured rate.
const BURST_SECONDS: f64 = 0.2;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    Uplink,
    Downlink,
}

#[derive(Default)]
pub struct RateLimiters {
    accounts: RwLock<HashMap<String, Arc<AccountRateLimiter>>>,
    /// True when at least one per-account rate limit is active.
    any_account_limited: AtomicBool,
    /// Lets the packet path skip lookups while neither account limits nor
    /// `--max-egress-mbps` node shaping are active.
    any_limited: AtomicBool,
    /// Node-wide aggregate egress rate in bytes/sec; `0` means unlimited.
    node_rate: AtomicU64,
    node_bucket: Mutex<Bucket>,
    node_shaped_packets: AtomicU64,
    metrics: Option<Arc<Metrics>>,
}

impl RateLimiters {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn with_metrics(metrics: Arc<Metrics>) -> Arc<Self> {
        Arc::new(Self {
            metrics: Some(metrics),
            ..Self::default()
        })
    }

    pub fn any_limited(&self) -> bool {
        self.any_limited.load(Ordering::Relaxed)
    }

    pub fn any_account_limited(&self) -> bool {
        self.any_account_limited.load(Ordering::Relaxed)
    }

    /// Sets or clears the node-wide aggregate egress bandwidth ceiling in
    /// megabits per second (`--max-egress-mbps`).
    pub fn set_node_egress_mbps(&self, mbps: Option<u32>) {
        let rate_bytes = mbps.map_or(0, |val| u64::from(val) * 1_000_000 / 8);
        self.node_rate.store(rate_bytes, Ordering::Relaxed);
        let account_limited = self.any_account_limited.load(Ordering::Relaxed);
        self.any_limited
            .store(account_limited || rate_bytes != 0, Ordering::Relaxed);
    }

    /// Configured node-wide egress bandwidth limit in bits per second (`0` when unlimited).
    pub fn node_egress_limit_bps(&self) -> u64 {
        self.node_rate.load(Ordering::Relaxed).saturating_mul(8)
    }

    /// Total packets dropped by the node-wide `--max-egress-mbps` shaper.
    pub fn node_shaped_packets(&self) -> u64 {
        self.node_shaped_packets.load(Ordering::Relaxed)
    }

    /// Polices `bytes` against the shared node-wide `--max-egress-mbps` bucket.
    pub fn allow_node(&self, bytes: usize) -> bool {
        if self.node_rate.load(Ordering::Relaxed) == 0 {
            return true;
        }
        self.allow_node_at(bytes, Instant::now())
    }

    fn allow_node_at(&self, bytes: usize, now: Instant) -> bool {
        let rate = self.node_rate.load(Ordering::Relaxed);
        if rate == 0 {
            return true;
        }
        let rate = rate as f64;
        let burst = (rate * BURST_SECONDS).max(MIN_NODE_BURST_BYTES);
        let mut bucket = self.node_bucket.lock();
        bucket.tokens = match bucket.updated {
            Some(updated) => (bucket.tokens
                + now.saturating_duration_since(updated).as_secs_f64() * rate)
                .min(burst),
            None => burst,
        };
        bucket.updated = Some(bucket.updated.map_or(now, |updated| updated.max(now)));
        let bytes = bytes as f64;
        if bucket.tokens >= bytes {
            bucket.tokens -= bytes;
            true
        } else {
            self.node_shaped_packets.fetch_add(1, Ordering::Relaxed);
            false
        }
    }

    /// Returns the account's shared limiter, creating an unlimited one.
    pub fn limiter(&self, account_id: &str) -> Arc<AccountRateLimiter> {
        if let Some(limiter) = self.accounts.read().get(account_id) {
            return limiter.clone();
        }
        self.accounts
            .write()
            .entry(account_id.to_owned())
            .or_default()
            .clone()
    }

    /// Applies the configured limits; accounts not listed become unlimited.
    pub fn configure(&self, limits: impl IntoIterator<Item = (String, Option<u32>)>) {
        let mut configured = HashMap::new();
        for (account_id, kbps) in limits {
            configured.insert(account_id, kbps);
        }
        let mut any = false;
        {
            let mut accounts = self.accounts.write();
            for (account_id, kbps) in &configured {
                if let Some(kbps) = kbps {
                    any = true;
                    accounts
                        .entry(account_id.clone())
                        .or_default()
                        .set_rate_kbps(*kbps);
                }
            }
            accounts.retain(|account_id, limiter| {
                if !configured
                    .get(account_id)
                    .is_some_and(|kbps| kbps.is_some())
                {
                    limiter.set_rate_kbps(0);
                }
                // Keep limiters that live sessions still reference.
                configured.contains_key(account_id) || Arc::strong_count(limiter) > 1
            });
        }
        self.any_account_limited.store(any, Ordering::Relaxed);
        let node_limited = self.node_rate.load(Ordering::Relaxed) != 0;
        self.any_limited
            .store(any || node_limited, Ordering::Relaxed);
    }

    pub fn record_drop(&self) {
        if let Some(metrics) = &self.metrics {
            metrics.queue_drop("rate_limited");
        }
    }
}

#[derive(Default)]
pub struct AccountRateLimiter {
    /// Bytes per second; zero means unlimited.
    rate: AtomicU64,
    uplink: Mutex<Bucket>,
    downlink: Mutex<Bucket>,
}

#[derive(Default)]
struct Bucket {
    tokens: f64,
    updated: Option<Instant>,
}

impl AccountRateLimiter {
    fn set_rate_kbps(&self, kbps: u32) {
        self.rate
            .store(u64::from(kbps) * 1000 / 8, Ordering::Relaxed);
    }

    pub fn is_limited(&self) -> bool {
        self.rate.load(Ordering::Relaxed) != 0
    }

    /// Consumes `bytes` from the direction's bucket, or returns false when
    /// the packet exceeds the account's rate.
    pub fn allow(&self, direction: Direction, bytes: usize) -> bool {
        self.allow_at(direction, bytes, Instant::now())
    }

    fn allow_at(&self, direction: Direction, bytes: usize, now: Instant) -> bool {
        let rate = self.rate.load(Ordering::Relaxed);
        if rate == 0 {
            return true;
        }
        let rate = rate as f64;
        let burst = (rate * BURST_SECONDS).max(MIN_BURST_BYTES);
        let mut bucket = match direction {
            Direction::Uplink => self.uplink.lock(),
            Direction::Downlink => self.downlink.lock(),
        };
        bucket.tokens = match bucket.updated {
            Some(updated) => (bucket.tokens
                + now.saturating_duration_since(updated).as_secs_f64() * rate)
                .min(burst),
            None => burst,
        };
        bucket.updated = Some(bucket.updated.map_or(now, |updated| updated.max(now)));
        let bytes = bytes as f64;
        if bucket.tokens >= bytes {
            bucket.tokens -= bytes;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn unlimited_accounts_pass_without_configuration() {
        let limiters = RateLimiters::new();
        let limiter = limiters.limiter("a");
        assert!(!limiters.any_limited());
        for _ in 0..10_000 {
            assert!(limiter.allow(Direction::Uplink, 1500));
        }
    }

    #[test]
    fn policing_enforces_the_rate_after_the_burst() {
        let limiters = RateLimiters::new();
        limiters.configure([("a".to_owned(), Some(8_000))]);
        assert!(limiters.any_limited());
        let limiter = limiters.limiter("a");
        // 8 Mbit/s = 1 MB/s; burst is 200 kB.
        let start = Instant::now();
        let mut sent = 0;
        while limiter.allow_at(Direction::Downlink, 1000, start) {
            sent += 1000;
        }
        assert_eq!(sent, 200_000);
        assert!(!limiter.allow_at(Direction::Downlink, 1000, start));
        // 100 ms refills 100 kB.
        let later = start + Duration::from_millis(100);
        let mut refilled = 0;
        while limiter.allow_at(Direction::Downlink, 1000, later) {
            refilled += 1000;
        }
        assert_eq!(refilled, 100_000);
        // Directions are independent.
        assert!(limiter.allow_at(Direction::Uplink, 1000, start));
    }

    #[test]
    fn small_limits_keep_a_minimum_burst_and_removal_unlimits_live_sessions() {
        let limiters = RateLimiters::new();
        limiters.configure([("a".to_owned(), Some(64))]);
        let limiter = limiters.limiter("a");
        let now = Instant::now();
        let mut sent = 0;
        while limiter.allow_at(Direction::Uplink, 1500, now) {
            sent += 1500;
        }
        assert!(sent >= 64 * 1024 - 1500);
        limiters.configure([("a".to_owned(), None)]);
        assert!(!limiters.any_limited());
        assert!(!limiter.is_limited());
        assert!(limiter.allow_at(Direction::Uplink, 1500, now));
        // Accounts that disappear keep their limiter while sessions use it.
        limiters.configure(Vec::new());
        assert!(Arc::ptr_eq(&limiter, &limiters.limiter("a")));
    }

    #[test]
    fn node_egress_shaper_caps_aggregate_bandwidth_and_tracks_shaped_packets() {
        let limiters = RateLimiters::new();
        assert_eq!(limiters.node_egress_limit_bps(), 0);
        limiters.set_node_egress_mbps(Some(16));
        assert!(limiters.any_limited());
        assert!(!limiters.any_account_limited());
        assert_eq!(limiters.node_egress_limit_bps(), 16_000_000);

        // 16 Mbps = 2,000,000 B/s -> 0.2s burst = 400,000 bytes.
        let t0 = Instant::now();
        let mut allowed_bytes = 0;
        while limiters.allow_node_at(1000, t0) {
            allowed_bytes += 1000;
        }
        assert_eq!(allowed_bytes, 400_000);
        assert_eq!(limiters.node_shaped_packets(), 1);

        // 50ms refills 100,000 bytes across the node.
        let t1 = t0 + Duration::from_millis(50);
        let mut refilled = 0;
        while limiters.allow_node_at(1000, t1) {
            refilled += 1000;
        }
        assert_eq!(refilled, 100_000);
        assert_eq!(limiters.node_shaped_packets(), 2);

        limiters.set_node_egress_mbps(None);
        assert!(!limiters.any_limited());
        assert!(limiters.allow_node_at(10_000, t1));
    }

    #[test]
    fn out_of_order_timestamps_do_not_rewind_bucket_and_double_credit() {
        let limiters = RateLimiters::new();
        limiters.set_node_egress_mbps(Some(16));
        let t0 = Instant::now();
        while limiters.allow_node_at(1000, t0) {}
        let t2 = t0 + Duration::from_millis(50);
        while limiters.allow_node_at(1000, t2) {}
        // Delayed thread arriving with stale timestamp t1 < t2 must not rewind `updated`.
        let t1 = t0 + Duration::from_millis(10);
        assert!(!limiters.allow_node_at(1000, t1));
        assert!(!limiters.allow_node_at(1000, t2));
    }
}
