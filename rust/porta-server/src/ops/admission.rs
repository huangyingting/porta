use crate::ops::metrics::Metrics;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

const SOURCE_SHARDS: usize = 64;
const RETRY_BUCKETS: usize = 4096;
const RETRY_BUCKETS_PER_SHARD: usize = RETRY_BUCKETS / SOURCE_SHARDS;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    Global,
    Source,
    Unverified,
}

impl Rejection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Source => "source",
            Self::Unverified => "unverified",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Transport {
    Tcp,
    Quic,
}

impl Transport {
    fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Quic => "quic",
        }
    }
}

pub struct ConnectionAdmission {
    inner: Arc<AdmissionInner>,
}

struct AdmissionInner {
    active_tcp: AtomicUsize,
    active_quic: AtomicUsize,
    unverified_quic: AtomicUsize,
    tcp_sources: Box<[Mutex<HashMap<IpAddr, usize>>]>,
    quic_sources: Box<[Mutex<HashMap<IpAddr, usize>>]>,
    trusted_proxies: crate::config::TrustedProxies,
    max_global: usize,
    max_per_source: usize,
    max_unverified: usize,
    retry_threshold: usize,
    metrics: Arc<Metrics>,
}

pub struct AdmissionPermit {
    inner: Arc<AdmissionInner>,
    transport: Transport,
    source: Option<IpAddr>,
    verified: bool,
}

impl ConnectionAdmission {
    pub fn new(metrics: Arc<Metrics>) -> Self {
        Self::with_limits(4096, 256, 512, 384, metrics)
    }

    pub fn with_limits(
        max_global: usize,
        max_per_source: usize,
        max_unverified: usize,
        retry_threshold: usize,
        metrics: Arc<Metrics>,
    ) -> Self {
        assert!(max_global > 0 && max_unverified > 0);
        let sources = || {
            (0..SOURCE_SHARDS)
                .map(|_| Mutex::new(HashMap::new()))
                .collect()
        };
        Self {
            inner: Arc::new(AdmissionInner {
                active_tcp: AtomicUsize::new(0),
                active_quic: AtomicUsize::new(0),
                unverified_quic: AtomicUsize::new(0),
                tcp_sources: sources(),
                quic_sources: sources(),
                trusted_proxies: crate::config::TrustedProxies::default(),
                max_global,
                max_per_source,
                max_unverified,
                retry_threshold,
                metrics,
            }),
        }
    }

    /// Exempts trusted reverse proxies, Cloudflare CDN POPs, and local relays
    /// from the per-source connection cap while continuing to enforce the
    /// node-wide `max_global` capacity ceiling.
    pub fn with_trusted_proxies(mut self, trusted_proxies: crate::config::TrustedProxies) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("ConnectionAdmission has not been shared yet")
            .trusted_proxies = trusted_proxies;
        self
    }

    pub fn admit_tcp(&self, remote: SocketAddr) -> Result<AdmissionPermit, Rejection> {
        self.admit(Transport::Tcp, remote.ip(), true)
    }

    pub fn admit_quic(
        &self,
        remote: SocketAddr,
        verified: bool,
    ) -> Result<AdmissionPermit, Rejection> {
        self.admit(Transport::Quic, remote.ip(), verified)
    }

    pub fn under_unverified_pressure(&self) -> bool {
        self.inner.unverified_quic.load(Ordering::Relaxed) >= self.inner.retry_threshold
    }

    fn admit(
        &self,
        transport: Transport,
        source: IpAddr,
        verified: bool,
    ) -> Result<AdmissionPermit, Rejection> {
        let active = match transport {
            Transport::Tcp => &self.inner.active_tcp,
            Transport::Quic => &self.inner.active_quic,
        };
        if active.fetch_add(1, Ordering::AcqRel) >= self.inner.max_global {
            active.fetch_sub(1, Ordering::AcqRel);
            self.reject(transport, Rejection::Global);
            return Err(Rejection::Global);
        }
        if transport == Transport::Quic
            && !verified
            && self.inner.unverified_quic.fetch_add(1, Ordering::AcqRel)
                >= self.inner.max_unverified
        {
            self.inner.unverified_quic.fetch_sub(1, Ordering::AcqRel);
            active.fetch_sub(1, Ordering::AcqRel);
            self.reject(transport, Rejection::Unverified);
            return Err(Rejection::Unverified);
        }
        let exact_source = normalize_mapped_address(source);
        let exempt_source = self.inner.trusted_proxies.contains(exact_source);
        let source = canonical_source_bucket(exact_source);
        if verified && !exempt_source && self.inner.max_per_source > 0 {
            let shards = match transport {
                Transport::Tcp => &self.inner.tcp_sources,
                Transport::Quic => &self.inner.quic_sources,
            };
            let mut shard = shards[address_shard(source, SOURCE_SHARDS)].lock();
            let count = shard.entry(source).or_default();
            if *count >= self.inner.max_per_source {
                active.fetch_sub(1, Ordering::AcqRel);
                self.reject(transport, Rejection::Source);
                return Err(Rejection::Source);
            }
            *count += 1;
        }
        self.inner
            .metrics
            .public_connection_opened(transport.as_str());
        Ok(AdmissionPermit {
            inner: self.inner.clone(),
            transport,
            source: (verified && !exempt_source).then_some(source),
            verified,
        })
    }

    fn reject(&self, transport: Transport, rejection: Rejection) {
        self.inner
            .metrics
            .public_connection_rejected(transport.as_str(), rejection.as_str());
    }
}

impl Drop for AdmissionPermit {
    fn drop(&mut self) {
        let active = match self.transport {
            Transport::Tcp => &self.inner.active_tcp,
            Transport::Quic => &self.inner.active_quic,
        };
        active.fetch_sub(1, Ordering::AcqRel);
        if self.transport == Transport::Quic && !self.verified {
            self.inner.unverified_quic.fetch_sub(1, Ordering::AcqRel);
        }

        if let Some(source) = self.source {
            let shards = match self.transport {
                Transport::Tcp => &self.inner.tcp_sources,
                Transport::Quic => &self.inner.quic_sources,
            };
            let mut shard = shards[address_shard(source, SOURCE_SHARDS)].lock();
            if let Some(count) = shard.get_mut(&source) {
                *count -= 1;
                if *count == 0 {
                    shard.remove(&source);
                }
            }
        }
        self.inner
            .metrics
            .public_connection_closed(self.transport.as_str());
    }
}

impl AdmissionPermit {
    pub fn mark_verified(&mut self, remote: SocketAddr) -> Result<(), Rejection> {
        if self.transport != Transport::Quic || self.verified {
            return Ok(());
        }
        let exact_source = normalize_mapped_address(remote.ip());
        let exempt_source = self.inner.trusted_proxies.contains(exact_source);
        let source = canonical_source_bucket(exact_source);
        if !exempt_source && self.inner.max_per_source > 0 {
            let mut shard = self.inner.quic_sources[address_shard(source, SOURCE_SHARDS)].lock();
            let count = shard.entry(source).or_default();
            if *count >= self.inner.max_per_source {
                self.inner
                    .metrics
                    .public_connection_rejected("quic", Rejection::Source.as_str());
                return Err(Rejection::Source);
            }
            *count += 1;
        }
        self.inner.unverified_quic.fetch_sub(1, Ordering::AcqRel);
        self.source = (!exempt_source).then_some(source);
        self.verified = true;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
struct RetryBucket {
    tokens: f64,
    updated: Instant,
}

pub struct RetryController {
    global: Mutex<RetryBucket>,
    sources: Box<[Mutex<[Option<RetryBucket>; RETRY_BUCKETS_PER_SHARD]>]>,
    admission: Arc<AdmissionInner>,
    metrics: Arc<Metrics>,
    rate: f64,
    burst: f64,
    source_burst: f64,
}

impl RetryController {
    pub fn new(admission: &ConnectionAdmission, metrics: Arc<Metrics>) -> Self {
        let now = Instant::now();
        Self {
            global: Mutex::new(RetryBucket {
                tokens: 1000.0,
                updated: now,
            }),
            sources: (0..SOURCE_SHARDS)
                .map(|_| Mutex::new([None; RETRY_BUCKETS_PER_SHARD]))
                .collect(),
            admission: admission.inner.clone(),
            metrics,
            rate: 500.0,
            burst: 1000.0,
            source_burst: 8.0,
        }
    }

    pub fn should_retry(&self, remote: SocketAddr) -> bool {
        if self.admission.unverified_quic.load(Ordering::Relaxed) >= self.admission.retry_threshold
        {
            self.metrics.quic_retry();
            return true;
        }
        let now = Instant::now();
        let global_allowed = {
            let mut bucket = self.global.lock();
            refill_retry(&mut bucket, self.rate, self.burst, now);
            let allowed = bucket.tokens >= 1.0;
            if allowed {
                bucket.tokens -= 1.0;
            }
            allowed
        };
        let exact_source = normalize_mapped_address(remote.ip());
        if self.admission.trusted_proxies.contains(exact_source) {
            if !global_allowed {
                self.metrics.quic_retry();
            }
            return !global_allowed;
        }
        let normalized_source = canonical_source_bucket(exact_source);
        let bucket_index = address_shard(normalized_source, RETRY_BUCKETS);
        let shard_index = bucket_index / RETRY_BUCKETS_PER_SHARD;
        let local_index = bucket_index % RETRY_BUCKETS_PER_SHARD;
        let source_allowed = {
            let mut shard = self.sources[shard_index].lock();
            let bucket = shard[local_index].get_or_insert(RetryBucket {
                tokens: self.source_burst,
                updated: now,
            });
            refill_retry(bucket, 1.0, self.source_burst, now);
            let allowed = bucket.tokens >= 1.0;
            if allowed {
                bucket.tokens -= 1.0;
            }
            allowed
        };
        let retry = !global_allowed || !source_allowed;
        if retry {
            self.metrics.quic_retry();
        }
        retry
    }
}

fn refill_retry(bucket: &mut RetryBucket, rate: f64, burst: f64, now: Instant) {
    if now > bucket.updated {
        let elapsed = now.duration_since(bucket.updated);
        bucket.tokens = (bucket.tokens + elapsed.as_secs_f64() * rate).min(burst);
        bucket.updated = now;
    }
}

fn normalize_mapped_address(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(address)),
        address => address,
    }
}

fn canonical_source_bucket(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(address) => {
            if let Some(mapped) = address.to_ipv4_mapped() {
                IpAddr::V4(mapped)
            } else if address.is_loopback() || address.is_unspecified() {
                IpAddr::V6(address)
            } else {
                // Bucket non-exempt IPv6 sources by `/64` prefix so rotating `2^64`
                // interface IDs within one `/64` allocation cannot exhaust global
                // connection slots or bypass per-source QUIC Retry rate limits.
                let s = address.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        }
        address => address,
    }
}

fn address_shard(address: IpAddr, shards: usize) -> usize {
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
    hash as usize % shards
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[test]
    fn enforces_and_releases_per_source_limit() {
        let metrics = Arc::new(Metrics::default());
        let admission = ConnectionAdmission::with_limits(4, 1, 2, 1, metrics);
        let remote = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234));
        let permit = admission.admit_tcp(remote).unwrap();
        assert!(matches!(
            admission.admit_tcp(remote),
            Err(Rejection::Source)
        ));
        drop(permit);
        assert!(admission.admit_tcp(remote).is_ok());
    }

    #[test]
    fn unverified_pressure_requests_retry() {
        let metrics = Arc::new(Metrics::default());
        let admission = ConnectionAdmission::with_limits(4, 4, 2, 1, metrics.clone());
        let remote = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234));
        let _permit = admission.admit_quic(remote, false).unwrap();
        let retry = RetryController::new(&admission, metrics);
        assert!(retry.should_retry(remote));
    }

    #[test]
    fn quic_permit_transitions_to_verified_source_accounting() {
        let metrics = Arc::new(Metrics::default());
        let admission = ConnectionAdmission::with_limits(4, 1, 2, 2, metrics);
        let remote = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234));
        let mut first = admission.admit_quic(remote, false).unwrap();
        first.mark_verified(remote).unwrap();
        let mut second = admission.admit_quic(remote, false).unwrap();
        assert_eq!(second.mark_verified(remote), Err(Rejection::Source));
        drop(first);
        second.mark_verified(remote).unwrap();
    }

    #[test]
    fn trusted_proxies_bypass_per_source_cap_but_respect_global_limit() {
        let metrics = Arc::new(Metrics::default());
        let mut proxies = crate::config::TrustedProxies::default();
        proxies.add_spec("loopback").unwrap();
        proxies.add_spec("173.245.48.0/20").unwrap();
        let admission =
            ConnectionAdmission::with_limits(3, 1, 2, 2, metrics).with_trusted_proxies(proxies);

        // Trusted Cloudflare POP and loopback reverse proxy can exceed max_per_source=1.
        let cf_peer: SocketAddr = "173.245.48.10:443".parse().unwrap();
        let p1 = admission.admit_tcp(cf_peer).unwrap();
        let p2 = admission.admit_tcp(cf_peer).unwrap();

        // Untrusted client IP is still capped at max_per_source=1.
        let direct_peer: SocketAddr = "198.51.100.25:55000".parse().unwrap();
        let p3 = admission.admit_tcp(direct_peer).unwrap();

        // Global limit (3) still applies even to trusted proxy peers.
        assert!(matches!(
            admission.admit_tcp(cf_peer),
            Err(Rejection::Global)
        ));
        drop((p1, p2, p3));
        assert!(admission.admit_tcp(direct_peer).is_ok());
    }

    #[test]
    fn ipv6_sources_share_per_64_cap_and_source_retry_buckets_refill() {
        let metrics = Arc::new(Metrics::default());
        let mut proxies = crate::config::TrustedProxies::default();
        proxies.add_spec("2001:db8:1234:5678::1/128").unwrap();
        let admission = ConnectionAdmission::with_limits(16, 1, 16, 16, metrics.clone())
            .with_trusted_proxies(proxies);

        // Two distinct interface IDs inside the same /64 share max_per_source=1.
        let v6_a: SocketAddr = "[2001:db8:abcd:0001::10]:443".parse().unwrap();
        let v6_b: SocketAddr = "[2001:db8:abcd:0001::9999]:443".parse().unwrap();
        let p_a = admission.admit_tcp(v6_a).unwrap();
        assert!(matches!(admission.admit_tcp(v6_b), Err(Rejection::Source)));

        // Exact /128 trusted proxy in another /64 is exempt without exempting siblings in its /64.
        let proxy_v6: SocketAddr = "[2001:db8:1234:5678::1]:443".parse().unwrap();
        let sibling_v6: SocketAddr = "[2001:db8:1234:5678::2]:443".parse().unwrap();
        let _p_proxy1 = admission.admit_tcp(proxy_v6).unwrap();
        let _p_proxy2 = admission.admit_tcp(proxy_v6).unwrap();
        let _p_sib1 = admission.admit_tcp(sibling_v6).unwrap();
        assert!(matches!(
            admission.admit_tcp(sibling_v6),
            Err(Rejection::Source)
        ));
        drop(p_a);

        // Exhaust per-source retry burst (8), verify retry triggers, then advance bucket timestamp
        // and confirm tokens refill instead of permanently forcing Retry.
        let retry = RetryController::new(&admission, metrics);
        for _ in 0..8 {
            assert!(!retry.should_retry(v6_a));
        }
        assert!(retry.should_retry(v6_b));
        let bucket_index = address_shard(canonical_source_bucket(v6_a.ip()), RETRY_BUCKETS);
        retry.sources[bucket_index / RETRY_BUCKETS_PER_SHARD].lock()
            [bucket_index % RETRY_BUCKETS_PER_SHARD]
            .as_mut()
            .unwrap()
            .updated -= std::time::Duration::from_secs(2);
        assert!(!retry.should_retry(v6_b));
    }
}
