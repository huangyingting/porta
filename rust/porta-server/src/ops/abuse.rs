use crate::ops::alerts::{AlertDispatcher, AlertSeverity};
use crate::ops::metrics::Metrics;
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct AbuseSnapshot {
    pub tracked_entries: usize,
    pub max_entries: usize,
    pub actively_throttled: usize,
    pub rejections_by_surface: BTreeMap<String, u64>,
}

const SHARDS: usize = 64;
const SURFACES: usize = 4;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(usize)]
pub enum Surface {
    Native = 0,
    Proxy = 1,
    Portal = 2,
    Invitation = 3,
}

impl Surface {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Proxy => "proxy",
            Self::Portal => "portal",
            Self::Invitation => "invitation",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub burst: u32,
    pub refill_interval: Duration,
}

#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: f64,
    updated: Instant,
    last_seen: Instant,
}

#[derive(Debug)]
struct Shard {
    entries: HashMap<(Surface, IpAddr), Bucket>,
    overflow: [Option<Bucket>; SURFACES],
    next_prune: Instant,
}

pub struct AbuseGuard {
    shards: Box<[Mutex<Shard>]>,
    policies: [Policy; SURFACES],
    entries: AtomicUsize,
    max_entries: usize,
    idle_expiry: Duration,
    metrics: Arc<Metrics>,
    alerts: parking_lot::RwLock<Option<AlertDispatcher>>,
}

pub struct Reservation<'a> {
    guard: &'a AbuseGuard,
    surface: Surface,
    address: IpAddr,
    shard: usize,
    overflow: bool,
    released: bool,
}

impl AbuseGuard {
    pub fn default_with_metrics(metrics: Arc<Metrics>) -> Self {
        Self::new(
            [
                Policy {
                    burst: 32,
                    refill_interval: Duration::from_secs(2),
                },
                Policy {
                    burst: 32,
                    refill_interval: Duration::from_secs(5),
                },
                Policy {
                    burst: 12,
                    refill_interval: Duration::from_secs(10),
                },
                Policy {
                    burst: 12,
                    refill_interval: Duration::from_secs(10),
                },
            ],
            4096,
            Duration::from_secs(15 * 60),
            metrics,
        )
    }

    pub fn new(
        policies: [Policy; SURFACES],
        max_entries: usize,
        idle_expiry: Duration,
        metrics: Arc<Metrics>,
    ) -> Self {
        assert!(max_entries > 0);
        assert!(!idle_expiry.is_zero());
        for policy in policies {
            assert!(policy.burst > 0);
            assert!(!policy.refill_interval.is_zero());
        }
        let now = Instant::now();
        let shards = (0..SHARDS)
            .map(|_| {
                Mutex::new(Shard {
                    entries: HashMap::with_capacity(max_entries.div_ceil(SHARDS)),
                    overflow: [None; SURFACES],
                    next_prune: now,
                })
            })
            .collect();
        Self {
            shards,
            policies,
            entries: AtomicUsize::new(0),
            max_entries,
            idle_expiry,
            metrics,
            alerts: parking_lot::RwLock::new(None),
        }
    }

    pub fn set_alerts(&self, alerts: Option<AlertDispatcher>) {
        *self.alerts.write() = alerts;
    }

    /// Privacy-safe summary of current AbuseGuard rate-limiting posture for Admin UI.
    pub fn snapshot(&self) -> AbuseSnapshot {
        let now = Instant::now();
        let mut actively_throttled = 0usize;
        for shard_lock in self.shards.iter() {
            let shard = shard_lock.lock();
            for (&(surface, _), bucket) in &shard.entries {
                let mut copy = *bucket;
                refill(&mut copy, self.policies[surface as usize], now);
                if copy.tokens < 1.0 {
                    actively_throttled += 1;
                }
            }
        }
        AbuseSnapshot {
            tracked_entries: self.entries.load(Ordering::Relaxed),
            max_entries: self.max_entries,
            actively_throttled,
            rejections_by_surface: self.metrics.abuse_totals(),
        }
    }

    pub fn reserve(&self, surface: Surface, address: IpAddr) -> Option<Reservation<'_>> {
        let address = normalize_address(address);
        let shard_index = address_shard(address);
        let now = Instant::now();
        let mut shard = self.shards[shard_index].lock();
        let key = (surface, address);
        let overflow = if shard.entries.contains_key(&key) {
            false
        } else {
            if now >= shard.next_prune {
                let expiry = self.idle_expiry;
                let previous_len = shard.entries.len();
                shard
                    .entries
                    .retain(|_, bucket| now.duration_since(bucket.last_seen) < expiry);
                self.entries
                    .fetch_sub(previous_len - shard.entries.len(), Ordering::Relaxed);
                shard.next_prune = now + self.idle_expiry.min(Duration::from_secs(60));
            }
            // Reserve a slot without exceeding the bound. An explicit loop keeps
            // this portable across toolchains that renamed `fetch_update`.
            let mut entries = self.entries.load(Ordering::Relaxed);
            let reserved = loop {
                if entries >= self.max_entries {
                    break false;
                }
                match self.entries.compare_exchange_weak(
                    entries,
                    entries + 1,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break true,
                    Err(current) => entries = current,
                }
            };
            if reserved {
                let policy = self.policies[surface as usize];
                shard.entries.insert(
                    key,
                    Bucket {
                        tokens: f64::from(policy.burst),
                        updated: now,
                        last_seen: now,
                    },
                );
                false
            } else {
                // Before spilling into the shared overflow bucket, try evicting the
                // oldest unthrottled (idle) entry in this shard so legitimate clients
                // do not collide while actively rate-limited attackers remain pinned.
                let evict_key = shard
                    .entries
                    .iter_mut()
                    .filter_map(|(entry_key, bucket)| {
                        let entry_policy = self.policies[entry_key.0 as usize];
                        refill(bucket, entry_policy, now);
                        (bucket.tokens >= f64::from(entry_policy.burst) * 0.5)
                            .then_some((*entry_key, bucket.last_seen))
                    })
                    .min_by_key(|(_, seen)| *seen)
                    .map(|(k, _)| k);
                if let Some(victim) = evict_key {
                    shard.entries.remove(&victim);
                    let policy = self.policies[surface as usize];
                    shard.entries.insert(
                        key,
                        Bucket {
                            tokens: f64::from(policy.burst),
                            updated: now,
                            last_seen: now,
                        },
                    );
                    false
                } else {
                    true
                }
            }
        };
        let bucket = if overflow {
            shard.overflow[surface as usize].get_or_insert(Bucket {
                tokens: f64::from(self.policies[surface as usize].burst),
                updated: now,
                last_seen: now,
            })
        } else {
            shard.entries.get_mut(&key).expect("entry was inserted")
        };
        let policy = self.policies[surface as usize];
        refill(bucket, policy, now);
        bucket.last_seen = bucket.last_seen.max(now);
        if bucket.tokens < 1.0 {
            drop(shard);
            self.metrics.abuse_rejected(surface.as_str());
            if let Some(dispatcher) = self.alerts.read().as_ref() {
                dispatcher.notify(
                    &format!("abuse-{}", surface.as_str()),
                    Duration::from_secs(300),
                    AlertSeverity::Warning,
                    "security.abuse_throttled",
                    format!("Rate limiter triggered on {} surface", surface.as_str()),
                    format!("Repeated authentication failures from {address} were throttled."),
                    serde_json::json!({ "surface": surface.as_str(), "source": address.to_string() }),
                );
            }
            return None;
        }
        bucket.tokens -= 1.0;
        Some(Reservation {
            guard: self,
            surface,
            address,
            shard: shard_index,
            overflow,
            released: false,
        })
    }
}

impl Reservation<'_> {
    pub fn refund(mut self) {
        self.refund_inner();
    }

    fn refund_inner(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        let now = Instant::now();
        let policy = self.guard.policies[self.surface as usize];
        let mut shard = self.guard.shards[self.shard].lock();
        let bucket = if self.overflow {
            shard.overflow[self.surface as usize].as_mut()
        } else {
            shard.entries.get_mut(&(self.surface, self.address))
        };
        if let Some(bucket) = bucket {
            refill(bucket, policy, now);
            bucket.tokens = bucket.tokens.min(f64::from(policy.burst) - 1.0) + 1.0;
            bucket.last_seen = bucket.last_seen.max(now);
        }
    }
}

fn refill(bucket: &mut Bucket, policy: Policy, now: Instant) {
    if now > bucket.updated {
        let elapsed = now.duration_since(bucket.updated);
        bucket.tokens = (bucket.tokens
            + elapsed.as_secs_f64() / policy.refill_interval.as_secs_f64())
        .min(f64::from(policy.burst));
        bucket.updated = now;
    }
}

fn normalize_address(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(address) => {
            if let Some(mapped) = address.to_ipv4_mapped() {
                IpAddr::V4(mapped)
            } else if address.is_loopback() || address.is_unspecified() {
                IpAddr::V6(address)
            } else {
                // Bucket non-loopback IPv6 clients by their `/64` allocation prefix so
                // rotating `2^64` interface IDs within a single `/64` VPS/ISP subnet
                // cannot bypass authentication rate limits or exhaust shard capacity.
                let s = address.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        }
        address => address,
    }
}

fn address_shard(address: IpAddr) -> usize {
    let mut hash = 2166136261u32;
    match address {
        IpAddr::V4(address) => {
            for value in address.octets() {
                hash = (hash ^ u32::from(value)).wrapping_mul(16777619);
            }
        }
        IpAddr::V6(address) => {
            for value in address.octets() {
                hash = (hash ^ u32::from(value)).wrapping_mul(16777619);
            }
        }
    }
    hash as usize % SHARDS
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn only_explicit_refund_restores_capacity() {
        let metrics = Arc::new(Metrics::default());
        let guard = AbuseGuard::new(
            [Policy {
                burst: 1,
                refill_interval: Duration::from_secs(60),
            }; SURFACES],
            64,
            Duration::from_secs(60),
            metrics,
        );
        let address = IpAddr::V4(Ipv4Addr::LOCALHOST);
        {
            let _reservation = guard.reserve(Surface::Native, address).unwrap();
            assert!(guard.reserve(Surface::Native, address).is_none());
        }
        assert!(guard.reserve(Surface::Native, address).is_none());

        let other = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2));
        let reservation = guard.reserve(Surface::Native, other).unwrap();
        reservation.refund();
        assert!(guard.reserve(Surface::Native, other).is_some());
    }

    #[test]
    fn ipv6_64_prefix_bucketing_and_idle_lru_eviction_protect_legitimate_clients() {
        let metrics = Arc::new(Metrics::default());
        let guard = AbuseGuard::new(
            [Policy {
                burst: 2,
                refill_interval: Duration::from_secs(60),
            }; SURFACES],
            // Force tight global slot limit so shard LRU eviction is exercised.
            SHARDS,
            Duration::from_secs(60),
            metrics,
        );

        // Rotating 64-bit interface IDs inside the same `/64` subnet shares one bucket!
        let v6_a: IpAddr = "2001:db8:abcd:1234::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:abcd:1234:dead:beef:cafe:9999".parse().unwrap();
        let v6_other_subnet: IpAddr = "2001:db8:abcd:5678::1".parse().unwrap();

        assert!(guard.reserve(Surface::Portal, v6_a).is_some());
        assert!(guard.reserve(Surface::Portal, v6_b).is_some());
        // Third attempt from yet another IID in the same /64 is rate-limited!
        let v6_c: IpAddr = "2001:db8:abcd:1234:1111:2222:3333:4444".parse().unwrap();
        assert!(guard.reserve(Surface::Portal, v6_c).is_none());
        // Distinct /64 subnet remains unaffected.
        assert!(guard.reserve(Surface::Portal, v6_other_subnet).is_some());

        // Fill remaining global slots with refunded (idle/healthy) client IPs, then verify
        // a brand-new legitimate client evicts an idle slot rather than failing AND does NOT
        // un-throttle the rate-limited `2001:db8:abcd:1234::/64` attacker!
        for idx in 0..(SHARDS * 3) {
            let ip = IpAddr::V4(Ipv4Addr::new(
                198,
                51,
                ((idx >> 8) & 0xff) as u8,
                (idx & 0xff) as u8,
            ));
            let res = guard
                .reserve(Surface::Portal, ip)
                .expect("legitimate client should acquire idle-evicted slot");
            res.refund();
        }
        assert!(
            guard.reserve(Surface::Portal, v6_c).is_none(),
            "throttled /64 attacker bucket must never be evicted by idle LRU churn"
        );
    }
}
