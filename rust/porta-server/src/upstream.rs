//! Cascade relay: carry this gateway's client traffic through another Porta
//! gateway instead of exiting locally.
//!
//! The gateway joins the next hop as an ordinary native device and owns a
//! second TUN interface for that tunnel. The kernel policy-routes packets that
//! arrive from local clients to the upstream interface and masquerades them to
//! a fixed local relay address (see `scripts/server-up.sh`). This process
//! exchanges that address with the current upstream lease while moving packets
//! between the interface and the tunnel. The lease is never a local address,
//! so every hop can keep the default client pool, and hops chain
//! (A -> B -> C) without nested encapsulation.

use crate::data::tun::NativeTun;
use crate::ops::metrics::Metrics;
use anyhow::{Context, Result};
use parking_lot::Mutex;
use porta_client::identity::Identity;
use porta_client::manifest::{ManifestCache, ManifestClientError};
use porta_client::tunnel::{self, ClientConfig, ClientError, Connection, Lease, Transport};
use porta_wire::manifest::{Manifest, ManifestTransport};
use porta_wire::nat::{translate, Direction};
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const STABLE_CONNECTION: Duration = Duration::from_secs(30);
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(30);
/// Per-target TLS handshake probe timeout used when ranking multiple ready
/// next-hop gateways or verifying primary recovery before failback.
const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
/// Small RTT stickiness bonus awarded to primary index `0` so backups win
/// only when meaningfully faster than the primary next hop.
const PRIMARY_PREFERENCE_MS: u64 = 15;
/// Maximum RTT penalty (ms) applied to lower-weight manifest exit gateways so
/// capacity weights steer Entry Relays across exit nodes within the same region
/// without sending relays across oceans.
const WEIGHT_CUSHION_MS: u64 = 25;
/// Interval between non-disruptive health probes of primary index `0` while
/// running on a backup exit so temporary primary outages automatically
/// fail back without operator intervention.
const PRIMARY_FAILBACK_INTERVAL: Duration = Duration::from_secs(600);
/// Interval between background `--upstream-manifest` fleet refreshes while a
/// next-hop tunnel is connected, enabling proactive switchover off `weight = 0`
/// draining exit gateways before operator maintenance tears down the exit.
const MANIFEST_REFRESH_INTERVAL: Duration = Duration::from_secs(300);
/// Maximum concurrent RTT probes when ranking ready next-hop targets.
const MAX_CONCURRENT_RTT_PROBES: usize = 6;
/// Interface MTU used until the first upstream lease is known.
const INITIAL_MTU: usize = 1280;

#[derive(Clone, Debug)]
pub struct UpstreamTarget {
    pub url: String,
    pub transport: Transport,
    pub dial_address: Option<SocketAddr>,
    pub tls_sni: Option<String>,
    pub ws_path: Option<String>,
    pub thumbprint: Option<String>,
}

#[derive(Clone)]
pub struct UpstreamConfig {
    pub url: Option<String>,
    pub token: Zeroizing<String>,
    pub transport: Transport,
    pub dial_address: Option<SocketAddr>,
    pub tls_sni: Option<String>,
    pub ws_path: Option<String>,
    pub interface: String,
    /// Fixed address of the upstream interface; client traffic is
    /// masqueraded to it before translation to the upstream lease.
    pub local_address: Ipv4Addr,
    pub identity_path: PathBuf,
    pub ca_path: Option<PathBuf>,
    pub thumbprint: Option<String>,
    pub backups: Vec<UpstreamTarget>,
    pub doh_urls: Vec<reqwest::Url>,
    pub manifest_urls: Vec<String>,
    pub manifest_key: Option<String>,
    pub manifest_secret: Option<Zeroizing<Vec<u8>>>,
}

/// Connection state shared with readiness and logging.
#[derive(Default)]
pub struct UpstreamStatus {
    inner: Mutex<StatusInner>,
}

#[derive(Default)]
struct StatusInner {
    connected: Option<(String, Lease, Transport)>,
    error: Option<String>,
}

impl UpstreamStatus {
    pub fn check(&self) -> Result<(), String> {
        let inner = self.inner.lock();
        if inner.connected.is_some() {
            return Ok(());
        }
        Err(match &inner.error {
            Some(error) => format!("next-hop tunnel is down: {error}"),
            None => "next-hop tunnel is connecting".to_owned(),
        })
    }

    pub fn lease(&self) -> Option<Lease> {
        self.inner
            .lock()
            .connected
            .as_ref()
            .map(|(_, lease, _)| *lease)
    }

    /// Current next-hop state for operators.
    pub fn snapshot(&self) -> UpstreamSnapshot {
        let inner = self.inner.lock();
        UpstreamSnapshot {
            connected: inner.connected.is_some(),
            url: inner
                .connected
                .as_ref()
                .and_then(|(url, _, _)| (!url.is_empty()).then(|| url.clone())),
            address: inner
                .connected
                .as_ref()
                .map(|(_, lease, _)| lease.address.addr().to_string()),
            transport: inner
                .connected
                .as_ref()
                .map(|(_, _, transport)| transport.as_str()),
            error: inner.error.clone(),
        }
    }

    #[cfg(test)]
    fn connected(&self, lease: Lease, transport: Transport) {
        self.connected_to(String::new(), lease, transport);
    }

    fn connected_to(&self, url: String, lease: Lease, transport: Transport) {
        let mut inner = self.inner.lock();
        inner.connected = Some((url, lease, transport));
        inner.error = None;
    }

    fn failed(&self, error: impl Into<String>) {
        let mut inner = self.inner.lock();
        inner.connected = None;
        inner.error = Some(error.into());
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UpstreamSnapshot {
    pub connected: bool,
    pub url: Option<String>,
    pub address: Option<String>,
    pub transport: Option<&'static str>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct TargetKey {
    url: String,
    dial_address: Option<SocketAddr>,
    transport: &'static str,
    tls_sni: Option<String>,
    ws_path: Option<String>,
}

#[derive(Clone)]
struct PreparedTarget {
    url: String,
    transport: Transport,
    dial_address: Option<SocketAddr>,
    tls_sni: Option<String>,
    ws_path: Option<String>,
    evasion: porta_wire::evasion::EvasionConfig,
    ech_config: Option<Vec<u8>>,
    weight: u16,
    from_manifest: bool,
    tls: Arc<rustls::ClientConfig>,
}

impl PreparedTarget {
    fn key(&self) -> TargetKey {
        TargetKey {
            url: self.url.clone(),
            dial_address: self.dial_address,
            transport: self.transport.as_str(),
            tls_sni: self.tls_sni.clone(),
            ws_path: self.ws_path.clone(),
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
enum RelayExit {
    Interrupted(String),
    FailbackToPrimary,
    DrainCurrentTarget,
}

#[derive(Clone)]
struct TargetSelector {
    cooldowns: Vec<Option<Instant>>,
    strikes: Vec<u32>,
    permanent_failures: Vec<bool>,
    weights: Vec<u16>,
    from_manifest: Vec<bool>,
}

impl TargetSelector {
    #[cfg(test)]
    fn new(count: usize) -> Self {
        let len = count.max(1);
        Self {
            cooldowns: vec![None; len],
            strikes: vec![0; len],
            permanent_failures: vec![false; len],
            weights: vec![100; len],
            from_manifest: vec![false; len],
        }
    }

    fn with_weights(weights: Vec<u16>, from_manifest: Vec<bool>) -> Self {
        if weights.is_empty() {
            return Self {
                cooldowns: vec![None],
                strikes: vec![0],
                permanent_failures: vec![false],
                weights: vec![100],
                from_manifest: vec![false],
            };
        }
        let len = weights.len();
        let mut flags = from_manifest;
        flags.resize(len, false);
        Self {
            cooldowns: vec![None; len],
            strikes: vec![0; len],
            permanent_failures: vec![false; len],
            weights,
            from_manifest: flags,
        }
    }

    fn from_targets(targets: &[PreparedTarget]) -> Self {
        Self::with_weights(
            targets.iter().map(|t| t.weight).collect(),
            targets.iter().map(|t| t.from_manifest).collect(),
        )
    }

    fn sync_targets(&mut self, old_keys: &[TargetKey], new_targets: &[PreparedTarget]) {
        if new_targets.is_empty() {
            return;
        }
        let mut prior: HashMap<&TargetKey, (Option<Instant>, u32, bool)> =
            HashMap::with_capacity(old_keys.len());
        for (idx, key) in old_keys.iter().enumerate() {
            if let (Some(&cd), Some(&st), Some(&perm)) = (
                self.cooldowns.get(idx),
                self.strikes.get(idx),
                self.permanent_failures.get(idx),
            ) {
                prior.insert(key, (cd, st, perm));
            }
        }
        let mut cooldowns = Vec::with_capacity(new_targets.len());
        let mut strikes = Vec::with_capacity(new_targets.len());
        let mut permanent_failures = Vec::with_capacity(new_targets.len());
        let mut weights = Vec::with_capacity(new_targets.len());
        let mut from_manifest = Vec::with_capacity(new_targets.len());
        for target in new_targets {
            let key = target.key();
            let (cd, st, perm) = prior.get(&key).copied().unwrap_or((None, 0, false));
            cooldowns.push(cd);
            strikes.push(st);
            permanent_failures.push(perm);
            weights.push(target.weight);
            from_manifest.push(target.from_manifest);
        }
        self.cooldowns = cooldowns;
        self.strikes = strikes;
        self.permanent_failures = permanent_failures;
        self.weights = weights;
        self.from_manifest = from_manifest;
    }

    fn select(&self, now: Instant) -> usize {
        for (idx, cooldown) in self.cooldowns.iter().enumerate() {
            let w = self.weights.get(idx).copied().unwrap_or(100);
            if w > 0 && cooldown.is_none_or(|until| until <= now) {
                return idx;
            }
        }
        for (idx, cooldown) in self.cooldowns.iter().enumerate() {
            if cooldown.is_none_or(|until| until <= now) {
                return idx;
            }
        }
        self.cooldowns
            .iter()
            .enumerate()
            .filter(|(idx, _)| self.weights.get(*idx).copied().unwrap_or(100) > 0)
            .min_by_key(|(_, cooldown)| cooldown.unwrap_or(now))
            .or_else(|| {
                self.cooldowns
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, cooldown)| cooldown.unwrap_or(now))
            })
            .map(|(idx, _)| idx)
            .unwrap_or(0)
    }

    fn ready_indices(&self, now: Instant) -> Vec<usize> {
        let positive: Vec<usize> = self
            .cooldowns
            .iter()
            .enumerate()
            .filter_map(|(idx, cooldown)| {
                let w = self.weights.get(idx).copied().unwrap_or(100);
                (w > 0 && cooldown.is_none_or(|until| until <= now)).then_some(idx)
            })
            .collect();
        if !positive.is_empty() {
            return positive;
        }
        self.cooldowns
            .iter()
            .enumerate()
            .filter_map(|(idx, cooldown)| cooldown.is_none_or(|until| until <= now).then_some(idx))
            .collect()
    }

    fn pick_lowest_rtt(&self, now: Instant, rtts: &[(usize, Option<Duration>)]) -> usize {
        let max_weight = rtts
            .iter()
            .filter_map(|&(idx, maybe_rtt)| {
                if idx >= self.cooldowns.len()
                    || self.cooldowns[idx].is_some_and(|until| until > now)
                    || maybe_rtt.is_none()
                {
                    return None;
                }
                Some(u64::from(self.weights.get(idx).copied().unwrap_or(100)))
            })
            .max()
            .unwrap_or(0);

        let mut best: Option<(u8, u64, usize)> = None;
        for &(idx, maybe_rtt) in rtts {
            if idx >= self.cooldowns.len() || self.cooldowns[idx].is_some_and(|until| until > now) {
                continue;
            }
            let Some(rtt) = maybe_rtt else {
                continue;
            };
            let w = u64::from(self.weights.get(idx).copied().unwrap_or(100));
            let drain_tier = u8::from(w == 0);
            let rtt_ms = u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX / 2);
            let weight_penalty = if max_weight > 0 && w > 0 && max_weight > w {
                ((max_weight - w) * WEIGHT_CUSHION_MS) / max_weight
            } else {
                0
            };
            let is_manifest = self.from_manifest.get(idx).copied().unwrap_or(false);
            let stickiness = if is_manifest || idx == 0 {
                0
            } else {
                PRIMARY_PREFERENCE_MS
            };
            let score = rtt_ms
                .saturating_add(weight_penalty)
                .saturating_add(stickiness);
            if best.is_none_or(|(best_tier, best_score, best_idx)| {
                (drain_tier, score, idx) < (best_tier, best_score, best_idx)
            }) {
                best = Some((drain_tier, score, idx));
            }
        }
        best.map(|(_, _, idx)| idx)
            .unwrap_or_else(|| self.select(now))
    }

    fn primary_cooldown_remaining(&self, now: Instant) -> Duration {
        self.cooldowns
            .first()
            .and_then(|c| *c)
            .map_or(Duration::ZERO, |until| until.saturating_duration_since(now))
    }

    fn has_ready_alternative(&self, current: usize, now: Instant) -> bool {
        self.cooldowns
            .iter()
            .enumerate()
            .any(|(idx, cooldown)| idx != current && cooldown.is_none_or(|until| until <= now))
    }

    fn has_ready_positive_weight_alternative(
        &self,
        current_key: &TargetKey,
        targets: &[PreparedTarget],
        now: Instant,
    ) -> bool {
        targets.iter().enumerate().any(|(idx, target)| {
            target.weight > 0
                && target.key() != *current_key
                && self
                    .cooldowns
                    .get(idx)
                    .copied()
                    .flatten()
                    .is_none_or(|until| until <= now)
        })
    }

    fn record_failure(&mut self, index: usize, now: Instant, retryable: bool) {
        if index >= self.cooldowns.len() {
            return;
        }
        self.strikes[index] = self.strikes[index].saturating_add(1);
        self.permanent_failures[index] = !retryable;
        let duration = if !retryable {
            Duration::from_secs(300)
        } else {
            let exp = self.strikes[index].saturating_sub(1).min(2);
            Duration::from_secs(15_u64 << exp).min(Duration::from_secs(60))
        };
        self.cooldowns[index] = Some(now + duration);
    }

    fn record_stable(&mut self, index: usize) {
        if index < self.cooldowns.len() {
            self.strikes[index] = 0;
            self.permanent_failures[index] = false;
            self.cooldowns[index] = None;
        }
    }

    fn is_ready(&self, index: usize, now: Instant) -> bool {
        self.cooldowns
            .get(index)
            .copied()
            .flatten()
            .is_none_or(|until| until <= now)
    }

    fn is_permanently_failed(&self, index: usize) -> bool {
        self.permanent_failures.get(index).copied().unwrap_or(false)
    }
}

fn effective_doh_urls_for_host(
    configured: &[reqwest::Url],
    manifest_doh: &[reqwest::Url],
    builtin: &[reqwest::Url],
    host: &str,
) -> Vec<reqwest::Url> {
    if !configured.is_empty() || !manifest_doh.is_empty() {
        let mut combined = configured.to_vec();
        for url in manifest_doh {
            if !combined.contains(url) {
                combined.push(url.clone());
            }
        }
        return combined;
    }
    if porta_client::doh::is_local_or_reserved_domain(host) {
        Vec::new()
    } else {
        builtin.to_vec()
    }
}

fn effective_doh_urls_for_manifest_sources(
    configured: &[reqwest::Url],
    manifest_doh: &[reqwest::Url],
    builtin: &[reqwest::Url],
    sources: &[String],
) -> Vec<reqwest::Url> {
    if !configured.is_empty() || !manifest_doh.is_empty() {
        let mut combined = configured.to_vec();
        for url in manifest_doh {
            if !combined.contains(url) {
                combined.push(url.clone());
            }
        }
        return combined;
    }
    let needs_public_doh = sources.iter().any(|raw| {
        let trimmed = raw.trim();
        if let Some(domain) = trimmed.strip_prefix("dns:") {
            return !porta_client::doh::is_local_or_reserved_domain(domain);
        }
        reqwest::Url::parse(trimmed)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .is_some_and(|h| {
                let clean = h.trim_matches(['[', ']']);
                clean.parse::<std::net::IpAddr>().is_err()
                    && !porta_client::doh::is_local_or_reserved_domain(clean)
            })
    });
    if needs_public_doh {
        builtin.to_vec()
    } else {
        Vec::new()
    }
}

fn map_manifest_transport(mode: ManifestTransport, default_transport: Transport) -> Transport {
    match mode {
        ManifestTransport::Auto => default_transport,
        ManifestTransport::PreferH2 => Transport::PreferHttp2,
        ManifestTransport::H3 => Transport::Http3,
        ManifestTransport::H2 => Transport::Http2,
        ManifestTransport::Ws => Transport::WebSocket,
    }
}

fn deterministic_device_shard_rank(device_id: &str, url: &str) -> u64 {
    use std::hash::{Hash as _, Hasher as _};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    device_id.hash(&mut hasher);
    url.hash(&mut hasher);
    hasher.finish()
}

fn manifest_to_targets(
    manifest: &Manifest,
    device_id: &str,
    ca_path: Option<&Path>,
    default_transport: Transport,
    default_tls_sni: Option<&str>,
    default_ws_path: Option<&str>,
    default_thumbprint: Option<&str>,
) -> Vec<PreparedTarget> {
    let mut gateways: Vec<_> = manifest.gateways.iter().collect();
    // Order higher-weight gateways first and deterministically shard equal-weight
    // gateways by `(device_id, gateway.url)` so multiple Entry Relays spread
    // across the exit fleet while each relay stays sticky across reconnects.
    gateways.sort_by(|a, b| {
        b.weight.cmp(&a.weight).then_with(|| {
            deterministic_device_shard_rank(device_id, &a.url)
                .cmp(&deterministic_device_shard_rank(device_id, &b.url))
        })
    });

    let mut targets = Vec::new();
    for gw in gateways {
        let transport = map_manifest_transport(gw.transport, default_transport);
        let tls_sni = (!gw.sni.is_empty())
            .then(|| gw.sni.clone())
            .or_else(|| default_tls_sni.map(str::to_owned));
        let ws_path = (!gw.ws_path.is_empty())
            .then(|| gw.ws_path.clone())
            .or_else(|| default_ws_path.map(str::to_owned));
        let thumbprint = (!gw.thumbprint.is_empty())
            .then(|| gw.thumbprint.clone())
            .or_else(|| default_thumbprint.map(str::to_owned));
        let tls = match porta_client::tls::config(ca_path, thumbprint.as_deref(), false) {
            Ok(cfg) => cfg,
            Err(error) => {
                tracing::warn!(
                    gateway = %gw.url,
                    %error,
                    "skipping --upstream-manifest gateway with invalid TLS configuration"
                );
                continue;
            }
        };
        let ech_config = if gw.ech_config.trim().is_empty() {
            None
        } else {
            match porta_wire::evasion::decode_ech_config_base64(&gw.ech_config) {
                Ok(bytes) => Some(bytes),
                Err(error) => {
                    tracing::warn!(
                        gateway = %gw.url,
                        %error,
                        "skipping --upstream-manifest gateway with invalid ECHConfigList"
                    );
                    continue;
                }
            }
        };
        let parsed_dials: Vec<SocketAddr> = gw.dial.iter().copied().take(4).collect();
        if parsed_dials.is_empty() {
            targets.push(PreparedTarget {
                url: gw.url.clone(),
                transport,
                dial_address: None,
                tls_sni,
                ws_path,
                evasion: gw.evasion,
                ech_config,
                weight: gw.weight,
                from_manifest: true,
                tls,
            });
        } else {
            for dial in parsed_dials {
                targets.push(PreparedTarget {
                    url: gw.url.clone(),
                    transport,
                    dial_address: Some(dial),
                    tls_sni: tls_sni.clone(),
                    ws_path: ws_path.clone(),
                    evasion: gw.evasion,
                    ech_config: ech_config.clone(),
                    weight: gw.weight,
                    from_manifest: true,
                    tls: tls.clone(),
                });
            }
        }
    }
    targets
}

fn merge_fleet_targets(
    dynamic_targets: &[PreparedTarget],
    static_targets: &[PreparedTarget],
) -> Vec<PreparedTarget> {
    let mut merged = Vec::with_capacity(dynamic_targets.len() + static_targets.len());
    let push_unique = |dest: &mut Vec<PreparedTarget>, candidate: &PreparedTarget| {
        if !dest
            .iter()
            .any(|existing| existing.key() == candidate.key())
        {
            dest.push(candidate.clone());
        }
    };
    for target in dynamic_targets.iter().filter(|t| t.weight > 0) {
        push_unique(&mut merged, target);
    }
    let drained_keys: Vec<TargetKey> = dynamic_targets
        .iter()
        .filter(|t| t.weight == 0)
        .map(PreparedTarget::key)
        .collect();
    for target in static_targets {
        if drained_keys.iter().any(|k| *k == target.key()) {
            let mut drained = target.clone();
            drained.weight = 0;
            push_unique(&mut merged, &drained);
        } else {
            push_unique(&mut merged, target);
        }
    }
    for target in dynamic_targets.iter().filter(|t| t.weight == 0) {
        push_unique(&mut merged, target);
    }
    merged
}

pub struct Upstream {
    config: UpstreamConfig,
    display_url: String,
    static_targets: Vec<PreparedTarget>,
    dynamic_targets: Mutex<Vec<PreparedTarget>>,
    manifest_doh_urls: Mutex<Vec<reqwest::Url>>,
    builtin_doh_urls: Vec<reqwest::Url>,
    manifest_tls: Arc<rustls::ClientConfig>,
    manifest_cache: Option<ManifestCache>,
    doh_tls: Option<Arc<rustls::ClientConfig>>,
    device: Arc<NativeTun>,
    identity: Arc<Identity>,
    status: Arc<UpstreamStatus>,
    metrics: Arc<Metrics>,
    track_default_metric: bool,
}

impl Upstream {
    /// Validates credentials and opens the upstream interface. Call this
    /// before the network helper runs: it installs routes through the device.
    pub fn open(config: UpstreamConfig, metrics: Arc<Metrics>) -> Result<Self> {
        Self::open_with_role(config, metrics, true)
    }

    /// Opens a named per-account `--exit` tunnel without overwriting the
    /// gateway-wide default-upstream connectivity gauge.
    pub fn open_named_exit(config: UpstreamConfig, metrics: Arc<Metrics>) -> Result<Self> {
        Self::open_with_role(config, metrics, false)
    }

    fn open_with_role(
        config: UpstreamConfig,
        metrics: Arc<Metrics>,
        track_default_metric: bool,
    ) -> Result<Self> {
        let manifest_tls = porta_client::tls::config(config.ca_path.as_deref(), None, false)
            .context("configure next-hop manifest/DoH TLS verification")?;
        let doh_tls = config.ca_path.as_ref().map(|_| manifest_tls.clone());
        let mut static_targets =
            Vec::with_capacity(usize::from(config.url.is_some()) + config.backups.len());
        if let Some(primary_url) = &config.url {
            let primary_tls = porta_client::tls::config(
                config.ca_path.as_deref(),
                config.thumbprint.as_deref(),
                false,
            )
            .context("configure next-hop TLS verification")?;
            static_targets.push(PreparedTarget {
                url: primary_url.clone(),
                transport: config.transport,
                dial_address: config.dial_address,
                tls_sni: config.tls_sni.clone(),
                ws_path: config.ws_path.clone(),
                evasion: porta_wire::evasion::EvasionConfig::default(),
                ech_config: None,
                weight: 100,
                from_manifest: false,
                tls: primary_tls,
            });
        }
        for backup in &config.backups {
            if static_targets.iter().any(|existing| {
                existing.url == backup.url
                    && existing.dial_address == backup.dial_address
                    && existing.transport == backup.transport
                    && existing.tls_sni == backup.tls_sni
                    && existing.ws_path == backup.ws_path
            }) {
                continue;
            }
            let backup_tls = porta_client::tls::config(
                config.ca_path.as_deref(),
                backup.thumbprint.as_deref(),
                false,
            )
            .with_context(|| {
                format!(
                    "configure backup next-hop TLS verification for {}",
                    backup.url
                )
            })?;
            static_targets.push(PreparedTarget {
                url: backup.url.clone(),
                transport: backup.transport,
                dial_address: backup.dial_address,
                tls_sni: backup.tls_sni.clone(),
                ws_path: backup.ws_path.clone(),
                evasion: porta_wire::evasion::EvasionConfig::default(),
                ech_config: None,
                weight: 100,
                from_manifest: false,
                tls: backup_tls,
            });
        }
        if static_targets.is_empty() && config.manifest_urls.is_empty() {
            anyhow::bail!("either --upstream or --upstream-manifest must be configured");
        }
        porta_client::failover::set_lkg_cache_dir(config.identity_path.parent());
        let manifest_cache = config
            .manifest_key
            .as_deref()
            .filter(|_| !config.manifest_urls.is_empty())
            .map(|key| ManifestCache::beside(&config.identity_path, key));
        let identity = porta_client::identity::current_at(Some(&config.identity_path))
            .context("load next-hop device identity")?;
        let device = NativeTun::open(&config.interface, INITIAL_MTU)
            .with_context(|| format!("open upstream TUN {}", config.interface))?;
        device
            .set_ipv4_address(config.local_address)
            .with_context(|| format!("address upstream TUN {}", config.interface))?;
        device
            .set_up()
            .with_context(|| format!("bring up upstream TUN {}", config.interface))?;
        let display_url = config
            .url
            .clone()
            .or_else(|| config.manifest_urls.first().cloned())
            .unwrap_or_default();
        tracing::info!(
            upstream = %display_url,
            manifests = config.manifest_urls.len(),
            backups = config.backups.len(),
            interface = device.name(),
            device_id = %identity.id,
            device_name = %identity.name,
            "cascade relay enabled; enroll this device on the next-hop gateway if it is new"
        );
        if track_default_metric {
            metrics.set_upstream_configured(true);
        }
        Ok(Self {
            config,
            display_url,
            static_targets,
            dynamic_targets: Mutex::new(Vec::new()),
            manifest_doh_urls: Mutex::new(Vec::new()),
            builtin_doh_urls: porta_client::doh::builtin_doh_urls(),
            manifest_tls,
            manifest_cache,
            doh_tls,
            device: Arc::new(device),
            identity: Arc::new(identity),
            status: Arc::new(UpstreamStatus::default()),
            metrics,
            track_default_metric,
        })
    }

    pub fn status(&self) -> Arc<UpstreamStatus> {
        self.status.clone()
    }

    pub fn interface(&self) -> &str {
        self.device.name()
    }

    pub fn url(&self) -> &str {
        &self.display_url
    }

    fn current_targets(&self) -> Vec<PreparedTarget> {
        let dynamic = self.dynamic_targets.lock();
        merge_fleet_targets(&dynamic, &self.static_targets)
    }

    async fn refresh_manifest_fleet(
        &self,
        active_upstream: Option<&str>,
        cancellation: &CancellationToken,
    ) -> std::result::Result<bool, ManifestClientError> {
        let Some(key) = self.config.manifest_key.as_deref() else {
            return Ok(false);
        };
        if self.config.manifest_urls.is_empty() {
            return Ok(false);
        }
        let refresh_urls = porta_client::manifest::manifest_sources_with_active_gateway_gossip(
            &self.config.manifest_urls,
            active_upstream,
        );
        let current_manifest_doh = self.manifest_doh_urls.lock().clone();
        let doh_urls = effective_doh_urls_for_manifest_sources(
            &self.config.doh_urls,
            &current_manifest_doh,
            &self.builtin_doh_urls,
            &refresh_urls,
        );
        let secret = self.config.manifest_secret.as_ref().map(|s| s.as_slice());
        let manifest = porta_client::manifest::resolve_manifest(
            &refresh_urls,
            key,
            secret,
            self.manifest_cache.as_ref(),
            &doh_urls,
            &self.manifest_tls,
            porta_client::fingerprint::Browser::platform_default(),
            cancellation,
        )
        .await?;
        if let Ok(parsed_doh) = porta_client::doh::parse_doh_urls(&manifest.doh_urls) {
            *self.manifest_doh_urls.lock() = parsed_doh;
        }
        let discovered = manifest_to_targets(
            &manifest,
            &self.identity.id,
            self.config.ca_path.as_deref(),
            self.config.transport,
            self.config.tls_sni.as_deref(),
            self.config.ws_path.as_deref(),
            self.config.thumbprint.as_deref(),
        );
        *self.dynamic_targets.lock() = discovered;
        Ok(true)
    }

    /// Maintains the next-hop tunnel until cancelled, failing over across
    /// dynamic `--upstream-manifest` and static backup exits immediately on
    /// unreachable/flapping links, proactively draining off `weight = 0` exits,
    /// and reconnecting with bounded exponential backoff when all targets fail.
    pub async fn run(&self, cancellation: CancellationToken) -> Result<()> {
        let mut failures = 0_u32;
        let mut configured_mtu = None;
        let mut targets = self.current_targets();
        let mut selector = TargetSelector::from_targets(&targets);
        let mut force_primary = false;
        loop {
            if !self.config.manifest_urls.is_empty() {
                match self.refresh_manifest_fleet(None, &cancellation).await {
                    Ok(true) => {
                        let old_keys: Vec<TargetKey> =
                            targets.iter().map(PreparedTarget::key).collect();
                        let updated = self.current_targets();
                        selector.sync_targets(&old_keys, &updated);
                        targets = updated;
                    }
                    Ok(false) => {}
                    Err(error) => {
                        if cancellation.is_cancelled() {
                            return Ok(());
                        }
                        tracing::warn!(
                            %error,
                            "could not refresh --upstream-manifest; keeping existing next-hop targets"
                        );
                    }
                }
            }
            if targets.is_empty() {
                let msg = "no next-hop gateways resolved from --upstream-manifest yet";
                self.status.failed(msg);
                let delay = reconnect_delay(failures, &ClientError::unavailable(msg));
                failures = failures.saturating_add(1);
                tracing::warn!(
                    retry_in = %crate::wire::duration::format_duration(delay),
                    "{msg}"
                );
                if !sleep_or_cancel(delay, &cancellation).await {
                    return Ok(());
                }
                continue;
            }
            let target_idx = if force_primary {
                force_primary = false;
                0
            } else {
                tokio::select! {
                    biased;
                    _ = cancellation.cancelled() => return Ok(()),
                    idx = self.select_best_ready_target(&targets, &selector, &cancellation) => idx,
                }
            };
            let target = targets[target_idx].clone();
            let result = tokio::select! {
                biased;
                _ = cancellation.cancelled() => return Ok(()),
                result = self.connect_target(&target, &cancellation) => result,
            };
            let connection = match result {
                Ok(connection) => connection,
                Err(error) => {
                    let now = Instant::now();
                    selector.record_failure(target_idx, now, error.is_retryable());
                    self.status.failed(error.to_string());
                    if selector.has_ready_alternative(target_idx, now) {
                        tracing::warn!(
                            upstream = %target.url,
                            error = %error,
                            "next-hop tunnel connection failed; failing over to backup exit"
                        );
                        continue;
                    }
                    let delay = reconnect_delay(failures, &error);
                    failures = failures.saturating_add(1);
                    tracing::warn!(
                        upstream = %target.url,
                        error = %error,
                        retry_in = %crate::wire::duration::format_duration(delay),
                        "next-hop tunnel connection failed"
                    );
                    if !sleep_or_cancel(delay, &cancellation).await {
                        return Ok(());
                    }
                    continue;
                }
            };
            if let Err(error) = self.configure_mtu(connection.lease.mtu, configured_mtu) {
                connection.close().await;
                let delay = MAX_RECONNECT_DELAY;
                tracing::error!(
                    interface = self.device.name(),
                    error = %format!("{error:#}"),
                    retry_in = %crate::wire::duration::format_duration(delay),
                    "could not configure the upstream interface"
                );
                self.status.failed(format!("{error:#}"));
                if !sleep_or_cancel(delay, &cancellation).await {
                    return Ok(());
                }
                continue;
            }
            configured_mtu = Some(connection.lease.mtu);
            tracing::info!(
                upstream = %target.url,
                weight = target.weight,
                address = %connection.lease.address,
                mtu = connection.lease.mtu,
                transport = ?connection.transport,
                delivery = ?connection.delivery_mode,
                "next-hop tunnel connected"
            );
            self.status
                .connected_to(target.url.clone(), connection.lease, connection.transport);
            if self.track_default_metric {
                self.metrics.upstream_state(true);
            }
            let started = Instant::now();
            let primary_wait = selector
                .primary_cooldown_remaining(started)
                .max(PRIMARY_FAILBACK_INTERVAL);
            let exit = self
                .relay(
                    &targets,
                    target_idx,
                    primary_wait,
                    selector.is_permanently_failed(0),
                    &selector,
                    connection,
                    &cancellation,
                )
                .await;
            if self.track_default_metric {
                self.metrics.upstream_state(false);
            }
            if cancellation.is_cancelled() {
                return Ok(());
            }
            let reason = match exit {
                RelayExit::FailbackToPrimary => {
                    self.status
                        .failed("failing back to primary next-hop gateway");
                    failures = 0;
                    selector.record_stable(target_idx);
                    selector.record_stable(0);
                    force_primary = true;
                    continue;
                }
                RelayExit::DrainCurrentTarget => {
                    self.status
                        .failed("switching away from draining next-hop exit");
                    failures = 0;
                    selector.record_stable(target_idx);
                    continue;
                }
                RelayExit::Interrupted(reason) => reason,
            };
            self.status.failed(reason.clone());
            if started.elapsed() >= STABLE_CONNECTION {
                failures = 0;
                selector.record_stable(target_idx);
            } else {
                let now = Instant::now();
                selector.record_failure(target_idx, now, true);
                if selector.has_ready_alternative(target_idx, now) {
                    tracing::warn!(
                        upstream = %target.url,
                        reason = %reason,
                        "next-hop tunnel dropped quickly; failing over to backup exit"
                    );
                    continue;
                }
            }
            let delay = reconnect_delay(failures, &ClientError::Closed);
            failures = failures.saturating_add(1);
            tracing::warn!(
                upstream = %target.url,
                reason = %reason,
                retry_in = %crate::wire::duration::format_duration(delay),
                "next-hop tunnel interrupted"
            );
            if !sleep_or_cancel(delay, &cancellation).await {
                return Ok(());
            }
        }
    }

    async fn connect_target(
        &self,
        target: &PreparedTarget,
        cancellation: &CancellationToken,
    ) -> std::result::Result<Connection, ClientError> {
        if let Some(dial) = target.dial_address {
            return tunnel::connect(self.client_config_for(target, Some(dial), cancellation)).await;
        }
        let parsed = reqwest::Url::parse(&target.url)
            .map_err(|err| ClientError::permanent(format!("invalid upstream URL: {err}")))?;
        let raw_host = parsed
            .host_str()
            .ok_or_else(|| ClientError::permanent("upstream URL has no host"))?;
        let host = raw_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw_host);
        let port = parsed.port_or_known_default().unwrap_or(443);
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            let addr = SocketAddr::new(ip, port);
            return tunnel::connect(self.client_config_for(target, Some(addr), cancellation)).await;
        }
        let manifest_doh = self.manifest_doh_urls.lock().clone();
        let doh_urls = effective_doh_urls_for_host(
            &self.config.doh_urls,
            &manifest_doh,
            &self.builtin_doh_urls,
            host,
        );
        let addrs = porta_client::doh::resolve_host_resilient(
            &doh_urls,
            host,
            port,
            self.doh_tls.as_ref(),
            porta_client::fingerprint::Browser::Chrome,
            cancellation,
        )
        .await
        .map_err(|err| ClientError::unavailable(format!("resolve {host}: {err}")))?;
        let mut last_error = None;
        for addr in addrs.into_iter().take(4) {
            match tunnel::connect(self.client_config_for(target, Some(addr), cancellation)).await {
                Ok(conn) => {
                    porta_client::failover::record_verified_endpoint(&target.url, addr);
                    return Ok(conn);
                }
                Err(err) => {
                    if !err.is_retryable() || cancellation.is_cancelled() {
                        return Err(err);
                    }
                    last_error = Some(err);
                }
            }
        }
        Err(last_error
            .unwrap_or_else(|| ClientError::unavailable(format!("no reachable IP for {host}"))))
    }

    async fn select_best_ready_target(
        &self,
        targets: &[PreparedTarget],
        selector: &TargetSelector,
        cancellation: &CancellationToken,
    ) -> usize {
        let now = Instant::now();
        let ready = selector.ready_indices(now);
        if ready.len() <= 1 {
            return ready
                .first()
                .copied()
                .unwrap_or_else(|| selector.select(now));
        }
        let probes = ready
            .into_iter()
            .take(MAX_CONCURRENT_RTT_PROBES)
            .map(|idx| async move {
                let rtt = self.probe_target_rtt(&targets[idx], cancellation).await;
                (idx, rtt)
            });
        let results = futures_util::future::join_all(probes).await;
        selector.pick_lowest_rtt(Instant::now(), &results)
    }

    async fn probe_target_rtt(
        &self,
        target: &PreparedTarget,
        cancellation: &CancellationToken,
    ) -> Option<Duration> {
        let parsed = reqwest::Url::parse(&target.url).ok()?;
        let raw_host = parsed.host_str().unwrap_or_default();
        let clean_host = raw_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw_host);
        let manifest_doh = self.manifest_doh_urls.lock().clone();
        let doh_urls = effective_doh_urls_for_host(
            &self.config.doh_urls,
            &manifest_doh,
            &self.builtin_doh_urls,
            clean_host,
        );
        let addr = if let Some(dial) = target.dial_address {
            dial
        } else {
            if raw_host.is_empty() {
                return None;
            }
            let port = parsed.port_or_known_default().unwrap_or(443);
            if let Ok(ip) = clean_host.parse::<std::net::IpAddr>() {
                SocketAddr::new(ip, port)
            } else {
                tokio::time::timeout(
                    PROBE_TIMEOUT,
                    porta_client::doh::resolve_host_resilient(
                        &doh_urls,
                        clean_host,
                        port,
                        self.doh_tls.as_ref(),
                        porta_client::fingerprint::Browser::Chrome,
                        cancellation,
                    ),
                )
                .await
                .ok()
                .and_then(|res| res.ok())
                .and_then(|addrs| addrs.into_iter().next())?
            }
        };
        tunnel::measure_verified_endpoint_rtt(
            target.transport,
            &parsed,
            addr,
            &target.tls,
            target.tls_sni.as_deref(),
            target.evasion,
            target.ech_config.as_deref(),
            &doh_urls,
            porta_client::fingerprint::Browser::platform_default(),
            None,
            PROBE_TIMEOUT,
            cancellation,
        )
        .await
    }

    fn client_config_for(
        &self,
        target: &PreparedTarget,
        dial_address: Option<SocketAddr>,
        cancellation: &CancellationToken,
    ) -> ClientConfig {
        let identity = self.identity.clone();
        let token = self.config.token.clone();
        let manifest_doh = self.manifest_doh_urls.lock().clone();
        let target_host = reqwest::Url::parse(&target.url)
            .ok()
            .and_then(|u| u.host_str().map(ToOwned::to_owned))
            .unwrap_or_default();
        let clean_host = target_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(&target_host);
        let doh_urls = effective_doh_urls_for_host(
            &self.config.doh_urls,
            &manifest_doh,
            &self.builtin_doh_urls,
            clean_host,
        );
        ClientConfig {
            url: target.url.clone(),
            token: self.config.token.to_string(),
            transport: target.transport,
            tls: target.tls.clone(),
            tls_sni: target.tls_sni.clone(),
            ws_path: target.ws_path.clone(),
            doh_urls,
            timeout: CONNECT_TIMEOUT,
            dial_address,
            proof: Arc::new(move |method: &str, path: &str| {
                identity
                    .proof(&token, method, path)
                    .map_err(ClientError::permanent)
            }),
            socket_protector: None,
            cancellation: cancellation.child_token(),
            browser: porta_client::fingerprint::Browser::platform_default(),
            evasion: target.evasion,
            ech_config: target.ech_config.clone(),
        }
    }

    fn configure_mtu(&self, mtu: u16, previous: Option<u16>) -> Result<()> {
        if previous != Some(mtu) {
            self.device.set_mtu(usize::from(mtu))?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn relay(
        &self,
        targets: &[PreparedTarget],
        target_idx: usize,
        initial_failback_wait: Duration,
        primary_failed_permanently: bool,
        selector_snapshot: &TargetSelector,
        connection: Connection,
        cancellation: &CancellationToken,
    ) -> RelayExit {
        let connection = Arc::new(connection);
        let lease = connection.lease;
        let local = self.config.local_address;
        let pumps = cancellation.child_token();
        let current_target = targets[target_idx].clone();
        let current_key = current_target.key();

        let upload = tokio::spawn({
            let connection = connection.clone();
            let device = self.device.clone();
            let metrics = self.metrics.clone();
            let pumps = pumps.clone();
            async move {
                let mut warned = false;
                loop {
                    let mut packet = tokio::select! {
                        biased;
                        _ = pumps.cancelled() => return None,
                        result = device.read_packet() => match result {
                            Ok(packet) => packet,
                            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                                metrics.upstream_dropped();
                                continue;
                            }
                            Err(error) => return Some(format!("read upstream TUN: {error}")),
                        },
                    };
                    match relayable(&packet, local, lease.mtu) {
                        Relayable::Yes => {}
                        Relayable::ForeignSource(source) => {
                            metrics.upstream_dropped();
                            if !warned {
                                warned = true;
                                tracing::warn!(
                                    source = %source,
                                    relay_address = %local,
                                    "dropping upstream packet that was not masqueraded; check the Porta NAT rules"
                                );
                            }
                            continue;
                        }
                        Relayable::Invalid => {
                            metrics.upstream_dropped();
                            continue;
                        }
                    }
                    if translate(
                        &mut packet,
                        Direction::Outbound,
                        local,
                        lease.address.addr(),
                    )
                    .is_err()
                    {
                        metrics.upstream_dropped();
                        continue;
                    }
                    let result = tokio::select! {
                        biased;
                        _ = pumps.cancelled() => return None,
                        result = connection.send(&packet) => result,
                    };
                    if let Err(error) = result {
                        return Some(error.to_string());
                    }
                    metrics.upstream_sent();
                }
            }
        });

        let download = tokio::spawn({
            let connection = connection.clone();
            let device = self.device.clone();
            let metrics = self.metrics.clone();
            let pumps = pumps.clone();
            async move {
                loop {
                    let mut packet = tokio::select! {
                        biased;
                        _ = pumps.cancelled() => return None,
                        result = connection.receive() => match result {
                            Ok(packet) => Vec::from(packet),
                            Err(error) => return Some(error.to_string()),
                        },
                    };
                    if translate(&mut packet, Direction::Inbound, lease.address.addr(), local)
                        .is_err()
                    {
                        metrics.upstream_dropped();
                        continue;
                    }
                    let result = tokio::select! {
                        biased;
                        _ = pumps.cancelled() => return None,
                        result = device.write_packet(&packet) => result,
                    };
                    match result {
                        Ok(()) => metrics.upstream_received(),
                        Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
                            metrics.upstream_dropped();
                        }
                        Err(error) => return Some(format!("write upstream TUN: {error}")),
                    }
                }
            }
        });

        let upload_abort = upload.abort_handle();
        let download_abort = download.abort_handle();
        let failback_check = async {
            if target_idx == 0
                || targets.len() <= 1
                || targets
                    .first()
                    .is_none_or(|primary| primary.weight == 0 || primary.from_manifest)
            {
                return std::future::pending::<()>().await;
            }
            let retry_interval = if primary_failed_permanently {
                Duration::from_secs(15 * 60)
            } else {
                PRIMARY_FAILBACK_INTERVAL
            };
            let mut delay = initial_failback_wait.max(retry_interval);
            loop {
                if !sleep_or_cancel(delay, &pumps).await {
                    return std::future::pending::<()>().await;
                }
                delay = retry_interval;
                if let Some(rtt) = self.probe_target_rtt(&targets[0], &pumps).await {
                    tracing::info!(
                        primary = %targets[0].url,
                        backup = %targets[target_idx].url,
                        rtt_ms = rtt.as_millis() as u64,
                        "primary next-hop gateway recovered; failing back from backup exit"
                    );
                    return;
                }
            }
        };
        let manifest_drain_check = async {
            if self.config.manifest_urls.is_empty() {
                return std::future::pending::<()>().await;
            }
            let mut next_refresh_delay = if !current_target.from_manifest
                || self.config.manifest_urls.iter().any(|u| {
                    u.trim()
                        .starts_with(porta_wire::manifest::INLINE_MANIFEST_PREFIX)
                }) {
                Duration::from_secs(15)
            } else {
                MANIFEST_REFRESH_INTERVAL
            };
            loop {
                if !sleep_or_cancel(next_refresh_delay, &pumps).await {
                    return std::future::pending::<()>().await;
                }
                next_refresh_delay = MANIFEST_REFRESH_INTERVAL;
                if self
                    .refresh_manifest_fleet(Some(current_target.url.as_str()), &pumps)
                    .await
                    .ok()
                    != Some(true)
                {
                    continue;
                }
                let refreshed = self.current_targets();
                let current_draining = refreshed
                    .iter()
                    .find(|candidate| candidate.key() == current_key)
                    .map(|candidate| candidate.weight == 0)
                    .unwrap_or(current_target.from_manifest);
                if !current_draining {
                    continue;
                }
                let now = Instant::now();
                let old_keys: Vec<TargetKey> = targets.iter().map(PreparedTarget::key).collect();
                let mut selector_check = selector_snapshot.clone();
                selector_check.sync_targets(&old_keys, &refreshed);
                if !selector_check.has_ready_positive_weight_alternative(
                    &current_key,
                    &refreshed,
                    now,
                ) {
                    continue;
                }
                for (idx, candidate) in refreshed.iter().enumerate() {
                    if candidate.weight == 0
                        || candidate.key() == current_key
                        || !selector_check.is_ready(idx, now)
                    {
                        continue;
                    }
                    if let Some(rtt) = self.probe_target_rtt(candidate, &pumps).await {
                        tracing::info!(
                            draining_exit = %current_target.url,
                            replacement_exit = %candidate.url,
                            rtt_ms = rtt.as_millis() as u64,
                            "active next-hop exit is draining in --upstream-manifest; switching proactively to healthy exit"
                        );
                        return;
                    }
                }
            }
        };
        let outcome = tokio::select! {
            _ = cancellation.cancelled() => RelayExit::Interrupted("gateway shutting down".to_owned()),
            _ = failback_check => RelayExit::FailbackToPrimary,
            _ = manifest_drain_check => RelayExit::DrainCurrentTarget,
            result = upload => RelayExit::Interrupted(
                result
                    .unwrap_or_else(|error| Some(error.to_string()))
                    .unwrap_or_else(|| "gateway shutting down".to_owned()),
            ),
            result = download => RelayExit::Interrupted(
                result
                    .unwrap_or_else(|error| Some(error.to_string()))
                    .unwrap_or_else(|| "gateway shutting down".to_owned()),
            ),
        };
        pumps.cancel();
        connection.close().await;
        upload_abort.abort();
        download_abort.abort();
        outcome
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Relayable {
    Yes,
    ForeignSource(Ipv4Addr),
    Invalid,
}

fn relayable(packet: &[u8], local: Ipv4Addr, mtu: u16) -> Relayable {
    if packet.len() > usize::from(mtu) {
        return Relayable::Invalid;
    }
    match porta_wire::ip::parse_ipv4(packet) {
        Ok(info) if info.source == local => Relayable::Yes,
        Ok(info) => Relayable::ForeignSource(info.source),
        Err(_) => Relayable::Invalid,
    }
}

fn reconnect_delay(failures: u32, error: &ClientError) -> Duration {
    if !error.is_retryable() {
        // Authentication or protocol rejection needs operator action; retry
        // slowly so a fixed token or enrollment recovers without a restart.
        return MAX_RECONNECT_DELAY;
    }
    Duration::from_secs(1_u64 << failures.min(5)).min(MAX_RECONNECT_DELAY)
}

async fn sleep_or_cancel(delay: Duration, cancellation: &CancellationToken) -> bool {
    tokio::select! {
        _ = cancellation.cancelled() => false,
        _ = tokio::time::sleep(delay) => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lease() -> Lease {
        Lease {
            address: "10.77.0.5/32".parse().unwrap(),
            gateway: Some(Ipv4Addr::new(10, 77, 0, 1)),
            dns: None,
            mtu: 1280,
            address6: None,
        }
    }

    fn packet(source: [u8; 4], length: usize) -> Vec<u8> {
        let mut packet = vec![0_u8; length];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(length as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&[1, 1, 1, 1]);
        packet
    }

    #[test]
    fn relays_only_masqueraded_packets_within_the_lease_mtu() {
        let local = Ipv4Addr::new(169, 254, 66, 1);
        assert_eq!(
            relayable(&packet([169, 254, 66, 1], 60), local, 1280),
            Relayable::Yes
        );
        assert_eq!(
            relayable(&packet([10, 66, 0, 2], 60), local, 1280),
            Relayable::ForeignSource(Ipv4Addr::new(10, 66, 0, 2))
        );
        assert_eq!(
            relayable(&packet([169, 254, 66, 1], 1281), local, 1280),
            Relayable::Invalid
        );
        assert_eq!(relayable(&[0x45, 0, 0], local, 1280), Relayable::Invalid);
    }

    #[test]
    fn rejected_credentials_retry_slowly_and_transient_failures_back_off() {
        assert_eq!(
            reconnect_delay(0, &ClientError::retryable("reset")),
            Duration::from_secs(1)
        );
        assert_eq!(
            reconnect_delay(3, &ClientError::unavailable("udp blocked")),
            Duration::from_secs(8)
        );
        assert_eq!(
            reconnect_delay(40, &ClientError::Closed),
            MAX_RECONNECT_DELAY
        );
        assert_eq!(
            reconnect_delay(0, &ClientError::permanent("401 Unauthorized")),
            MAX_RECONNECT_DELAY
        );
    }

    #[test]
    fn status_reports_the_last_failure_until_connected() {
        let status = UpstreamStatus::default();
        assert_eq!(status.check().unwrap_err(), "next-hop tunnel is connecting");
        status.failed("401 Unauthorized");
        assert!(status.check().unwrap_err().contains("401 Unauthorized"));
        status.connected(lease(), Transport::Http3);
        assert!(status.check().is_ok());
        assert_eq!(status.lease(), Some(lease()));
        status.failed("tunnel is closed");
        assert!(status.check().is_err());
        assert_eq!(status.lease(), None);
    }

    #[test]
    fn target_selector_fails_over_immediately_and_prefers_primary_after_cooldown() {
        let mut selector = TargetSelector::new(3);
        let t0 = Instant::now();
        assert_eq!(selector.select(t0), 0);
        assert!(selector.has_ready_alternative(0, t0));

        // Primary fails -> immediately selects backup 1, then backup 2.
        selector.record_failure(0, t0, true);
        assert_eq!(selector.select(t0), 1);
        selector.record_failure(1, t0 + Duration::from_secs(2), true);
        assert_eq!(selector.select(t0 + Duration::from_secs(2)), 2);

        // Once primary's 15s cooldown expires, primary is preferred again.
        assert_eq!(selector.select(t0 + Duration::from_secs(16)), 0);
        selector.record_stable(0);
        assert_eq!(selector.select(t0 + Duration::from_secs(16)), 0);

        let status = UpstreamStatus::default();
        status.connected_to(
            "https://sg-backup.example.com".into(),
            lease(),
            Transport::WebSocket,
        );
        assert_eq!(
            status.snapshot().url.as_deref(),
            Some("https://sg-backup.example.com")
        );
    }

    #[test]
    fn target_selector_rtt_ranking_prefers_faster_backup_with_primary_stickiness() {
        let mut selector = TargetSelector::new(3);
        let t0 = Instant::now();
        // Backup 1 is only 10ms faster than primary (< 15ms stickiness) -> primary stays selected.
        assert_eq!(
            selector.pick_lowest_rtt(
                t0,
                &[
                    (0, Some(Duration::from_millis(45))),
                    (1, Some(Duration::from_millis(35))),
                    (2, None),
                ],
            ),
            0
        );
        // Primary is congested at 220ms while backup 1 is 38ms -> selects backup 1.
        assert_eq!(
            selector.pick_lowest_rtt(
                t0,
                &[
                    (0, Some(Duration::from_millis(220))),
                    (1, Some(Duration::from_millis(38))),
                    (2, Some(Duration::from_millis(90))),
                ],
            ),
            1
        );
        // When all TCP RTT probes time out (e.g. UDP-only QUIC port), falls back to ready order.
        selector.record_failure(0, t0, true);
        assert_eq!(selector.pick_lowest_rtt(t0, &[(1, None), (2, None)]), 1);
        assert!(selector.primary_cooldown_remaining(t0) > Duration::ZERO);
    }

    #[test]
    fn manifest_fleet_discovery_demotes_draining_exits_shards_relays_and_enables_doh() {
        use porta_wire::manifest::{Manifest, ManifestGateway, MANIFEST_VERSION};

        let manifest = Manifest {
            version: MANIFEST_VERSION,
            sequence: 12,
            issued_at: 1_700_000_000,
            expires_at: 1_900_000_000,
            gateways: vec![
                ManifestGateway {
                    url: "https://jp-drain.exit-net.org".to_owned(),
                    region: "jp".to_owned(),
                    transport: ManifestTransport::PreferH2,
                    dial: vec!["198.51.100.10:443".parse().unwrap()],
                    sni: "cdn-jp.exit-net.org".to_owned(),
                    ws_path: "/cdn/live".to_owned(),
                    thumbprint: String::new(),
                    weight: 0,
                    evasion: Default::default(),
                    ech_config: String::new(),
                },
                ManifestGateway {
                    url: "https://jp-a.exit-net.org".to_owned(),
                    region: "jp".to_owned(),
                    transport: ManifestTransport::H2,
                    dial: vec!["198.51.100.11:443".parse().unwrap()],
                    sni: String::new(),
                    ws_path: String::new(),
                    thumbprint: String::new(),
                    weight: 100,
                    evasion: Default::default(),
                    ech_config: String::new(),
                },
                ManifestGateway {
                    url: "https://jp-b.exit-net.org".to_owned(),
                    region: "jp".to_owned(),
                    transport: ManifestTransport::H2,
                    dial: vec!["198.51.100.12:443".parse().unwrap()],
                    sni: String::new(),
                    ws_path: String::new(),
                    thumbprint: String::new(),
                    weight: 40,
                    evasion: Default::default(),
                    ech_config: String::new(),
                },
            ],
            bootstrap_urls: Vec::new(),
            doh_urls: vec!["https://1.1.1.1/dns-query".to_owned()],
        };

        let tls = porta_client::tls::config(None, None, false).unwrap();
        let static_backup = vec![PreparedTarget {
            url: "https://sg-fallback.exit-net.org".to_owned(),
            transport: Transport::WebSocket,
            dial_address: None,
            tls_sni: None,
            ws_path: None,
            evasion: porta_wire::evasion::EvasionConfig::default(),
            ech_config: None,
            weight: 100,
            from_manifest: false,
            tls: tls.clone(),
        }];

        let dynamic = manifest_to_targets(
            &manifest,
            "relay-cn-shanghai-1",
            None,
            Transport::Auto,
            Some("default-sni.exit-net.org"),
            Some("/default-ws"),
            None,
        );
        let merged = merge_fleet_targets(&dynamic, &static_backup);
        assert_eq!(merged.len(), 4);
        assert_eq!(merged[0].url, "https://jp-a.exit-net.org");
        assert_eq!(
            merged[0].tls_sni.as_deref(),
            Some("default-sni.exit-net.org")
        );
        assert_eq!(merged[1].url, "https://jp-b.exit-net.org");
        assert_eq!(merged[2].url, "https://sg-fallback.exit-net.org");
        // Draining weight=0 exit must be placed strictly behind positive-weight and static exits.
        assert_eq!(merged[3].url, "https://jp-drain.exit-net.org");
        assert_eq!(merged[3].weight, 0);

        let mut selector = TargetSelector::from_targets(&merged);
        let t0 = Instant::now();
        // Ready indices exclude weight=0 draining exit while positive-weight exits exist.
        assert_eq!(selector.ready_indices(t0), vec![0, 1, 2]);
        // Even if draining exit had 10ms RTT, positive-weight exits win; and weight=100 beats
        // weight=40 when RTTs are within the capacity cushion.
        assert_eq!(
            selector.pick_lowest_rtt(
                t0,
                &[
                    (0, Some(Duration::from_millis(42))),
                    (1, Some(Duration::from_millis(34))),
                    (3, Some(Duration::from_millis(10))),
                ],
            ),
            0
        );

        // Cooldown strikes survive dynamic manifest target reordering.
        let old_keys: Vec<TargetKey> = merged.iter().map(PreparedTarget::key).collect();
        selector.record_failure(0, t0, true);
        let reordered = vec![merged[1].clone(), merged[0].clone(), merged[2].clone()];
        selector.sync_targets(&old_keys, &reordered);
        assert_eq!(selector.select(t0), 0);
        assert!(selector.cooldowns[1].is_some());
        assert!(selector.has_ready_positive_weight_alternative(&merged[3].key(), &reordered, t0));

        // Equal-weight exits deterministically shard across relay device IDs.
        let equal_manifest = Manifest {
            gateways: (0..4)
                .map(|i| ManifestGateway {
                    url: format!("https://jp-{i}.exit-net.org"),
                    region: "jp".to_owned(),
                    transport: ManifestTransport::H2,
                    dial: Vec::new(),
                    sni: String::new(),
                    ws_path: String::new(),
                    thumbprint: String::new(),
                    weight: 100,
                    evasion: Default::default(),
                    ech_config: String::new(),
                })
                .collect(),
            ..manifest
        };
        let picked_first: std::collections::HashSet<String> = (0..12)
            .map(|i| {
                manifest_to_targets(
                    &equal_manifest,
                    &format!("relay-cn-{i}"),
                    None,
                    Transport::Auto,
                    None,
                    None,
                    None,
                )[0]
                .url
                .clone()
            })
            .collect();
        assert!(picked_first.len() >= 2);

        // Built-in DoH resolvers activate automatically on public internet exit hostnames,
        // preventing GFW UDP/53 public-IP DNS poisoning, while skipping local/reserved domains.
        let builtin = porta_client::doh::builtin_doh_urls();
        assert!(!effective_doh_urls_for_host(&[], &[], &builtin, "jp-a.exit-net.org").is_empty());
        assert!(effective_doh_urls_for_host(&[], &[], &builtin, "exit.example").is_empty());
        assert!(effective_doh_urls_for_host(&[], &[], &builtin, "localhost").is_empty());
        assert!(effective_doh_urls_for_manifest_sources(
            &[],
            &[],
            &builtin,
            &["https://127.0.0.1:8443/v1/manifest".to_owned()],
        )
        .is_empty());
        assert!(!effective_doh_urls_for_manifest_sources(
            &[],
            &[],
            &builtin,
            &["dns:_porta.exit-net.org".to_owned()],
        )
        .is_empty());

        // Distinct SNI or WS-path overrides on the same endpoint preserve distinct TargetKeys,
        // and permanent primary failures mark the primary permanently failed for 300s while
        // keeping backup alternatives immediately eligible.
        let sni_variant = PreparedTarget {
            tls_sni: Some("alt-sni.exit-net.org".to_owned()),
            ..static_backup[0].clone()
        };
        assert_eq!(merge_fleet_targets(&[sni_variant], &static_backup).len(), 2);
        let mut perm_selector = TargetSelector::new(2);
        let now = Instant::now();
        perm_selector.record_failure(0, now, false);
        assert!(perm_selector.is_permanently_failed(0));
        assert!(perm_selector.has_ready_alternative(0, now));
        assert_eq!(perm_selector.select(now), 1);
    }
}
