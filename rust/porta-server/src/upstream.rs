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
use porta_client::tunnel::{self, ClientConfig, ClientError, Connection, Lease, Transport};
use porta_wire::nat::{translate, Direction};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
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
/// Interval between non-disruptive health probes of primary index `0` while
/// running on a backup exit so temporary primary outages automatically
/// fail back without operator intervention.
const PRIMARY_FAILBACK_INTERVAL: Duration = Duration::from_secs(600);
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
    pub url: String,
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

struct PreparedTarget {
    url: String,
    transport: Transport,
    dial_address: Option<SocketAddr>,
    tls_sni: Option<String>,
    ws_path: Option<String>,
    tls: Arc<rustls::ClientConfig>,
}

#[derive(Debug, Eq, PartialEq)]
enum RelayExit {
    Interrupted(String),
    FailbackToPrimary,
}

struct TargetSelector {
    cooldowns: Vec<Option<Instant>>,
    strikes: Vec<u32>,
}

impl TargetSelector {
    fn new(count: usize) -> Self {
        Self {
            cooldowns: vec![None; count.max(1)],
            strikes: vec![0; count.max(1)],
        }
    }

    fn select(&self, now: Instant) -> usize {
        for (idx, cooldown) in self.cooldowns.iter().enumerate() {
            if cooldown.is_none_or(|until| until <= now) {
                return idx;
            }
        }
        self.cooldowns
            .iter()
            .enumerate()
            .min_by_key(|(_, cooldown)| cooldown.unwrap_or(now))
            .map(|(idx, _)| idx)
            .unwrap_or(0)
    }

    fn ready_indices(&self, now: Instant) -> Vec<usize> {
        self.cooldowns
            .iter()
            .enumerate()
            .filter_map(|(idx, cooldown)| cooldown.is_none_or(|until| until <= now).then_some(idx))
            .collect()
    }

    fn pick_lowest_rtt(&self, now: Instant, rtts: &[(usize, Option<Duration>)]) -> usize {
        let mut best: Option<(u64, usize)> = None;
        for &(idx, maybe_rtt) in rtts {
            if idx >= self.cooldowns.len() || self.cooldowns[idx].is_some_and(|until| until > now) {
                continue;
            }
            let Some(rtt) = maybe_rtt else {
                continue;
            };
            let rtt_ms = u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX / 2);
            let score = rtt_ms.saturating_add(if idx == 0 { 0 } else { PRIMARY_PREFERENCE_MS });
            if best.is_none_or(|(best_score, best_idx)| (score, idx) < (best_score, best_idx)) {
                best = Some((score, idx));
            }
        }
        best.map(|(_, idx)| idx).unwrap_or_else(|| self.select(now))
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

    fn record_failure(&mut self, index: usize, now: Instant, retryable: bool) {
        if index >= self.cooldowns.len() {
            return;
        }
        self.strikes[index] = self.strikes[index].saturating_add(1);
        let duration = if !retryable {
            MAX_RECONNECT_DELAY
        } else {
            let exp = self.strikes[index].saturating_sub(1).min(2);
            Duration::from_secs(15_u64 << exp).min(Duration::from_secs(60))
        };
        self.cooldowns[index] = Some(now + duration);
    }

    fn record_stable(&mut self, index: usize) {
        if index < self.cooldowns.len() {
            self.strikes[index] = 0;
            self.cooldowns[index] = None;
        }
    }
}

pub struct Upstream {
    config: UpstreamConfig,
    targets: Vec<PreparedTarget>,
    doh_tls: Option<Arc<rustls::ClientConfig>>,
    device: Arc<NativeTun>,
    identity: Arc<Identity>,
    status: Arc<UpstreamStatus>,
    metrics: Arc<Metrics>,
}

impl Upstream {
    /// Validates credentials and opens the upstream interface. Call this
    /// before the network helper runs: it installs routes through the device.
    pub fn open(config: UpstreamConfig, metrics: Arc<Metrics>) -> Result<Self> {
        let doh_tls = match config.ca_path.as_deref() {
            Some(ca) => Some(
                porta_client::tls::config(Some(ca), None, false)
                    .context("configure next-hop DoH TLS verification")?,
            ),
            None => None,
        };
        let mut targets = Vec::with_capacity(1 + config.backups.len());
        let primary_tls = porta_client::tls::config(
            config.ca_path.as_deref(),
            config.thumbprint.as_deref(),
            false,
        )
        .context("configure next-hop TLS verification")?;
        targets.push(PreparedTarget {
            url: config.url.clone(),
            transport: config.transport,
            dial_address: config.dial_address,
            tls_sni: config.tls_sni.clone(),
            ws_path: config.ws_path.clone(),
            tls: primary_tls,
        });
        for backup in &config.backups {
            if targets.iter().any(|existing| {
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
            targets.push(PreparedTarget {
                url: backup.url.clone(),
                transport: backup.transport,
                dial_address: backup.dial_address,
                tls_sni: backup.tls_sni.clone(),
                ws_path: backup.ws_path.clone(),
                tls: backup_tls,
            });
        }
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
        tracing::info!(
            upstream = %config.url,
            backups = config.backups.len(),
            interface = device.name(),
            device_id = %identity.id,
            device_name = %identity.name,
            "cascade relay enabled; enroll this device on the next-hop gateway if it is new"
        );
        Ok(Self {
            config,
            targets,
            doh_tls,
            device: Arc::new(device),
            identity: Arc::new(identity),
            status: Arc::new(UpstreamStatus::default()),
            metrics,
        })
    }

    pub fn status(&self) -> Arc<UpstreamStatus> {
        self.status.clone()
    }

    pub fn interface(&self) -> &str {
        self.device.name()
    }

    pub fn url(&self) -> &str {
        &self.config.url
    }

    /// Maintains the next-hop tunnel until cancelled, failing over across
    /// configured backup exits immediately on unreachable/flapping links and
    /// reconnecting with bounded exponential backoff when all targets fail.
    pub async fn run(&self, cancellation: CancellationToken) -> Result<()> {
        let mut failures = 0_u32;
        let mut configured_mtu = None;
        let mut selector = TargetSelector::new(self.targets.len());
        let mut force_primary = false;
        loop {
            let target_idx = if force_primary {
                force_primary = false;
                0
            } else {
                tokio::select! {
                    biased;
                    _ = cancellation.cancelled() => return Ok(()),
                    idx = self.select_best_ready_target(&selector, &cancellation) => idx,
                }
            };
            let target = &self.targets[target_idx];
            let result = tokio::select! {
                biased;
                _ = cancellation.cancelled() => return Ok(()),
                result = self.connect_target(target, &cancellation) => result,
            };
            let connection = match result {
                Ok(connection) => connection,
                Err(error) => {
                    let now = Instant::now();
                    selector.record_failure(target_idx, now, error.is_retryable());
                    self.status.failed(error.to_string());
                    if error.is_retryable() && selector.has_ready_alternative(target_idx, now) {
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
                address = %connection.lease.address,
                mtu = connection.lease.mtu,
                transport = ?connection.transport,
                delivery = ?connection.delivery_mode,
                "next-hop tunnel connected"
            );
            self.status
                .connected_to(target.url.clone(), connection.lease, connection.transport);
            self.metrics.upstream_state(true);
            let started = Instant::now();
            let primary_wait = selector
                .primary_cooldown_remaining(started)
                .max(PRIMARY_FAILBACK_INTERVAL);
            let exit = self
                .relay(target_idx, primary_wait, connection, &cancellation)
                .await;
            self.metrics.upstream_state(false);
            if cancellation.is_cancelled() {
                return Ok(());
            }
            let reason = match exit {
                RelayExit::FailbackToPrimary => {
                    failures = 0;
                    selector.record_stable(target_idx);
                    selector.record_stable(0);
                    force_primary = true;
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
        let addrs = porta_client::doh::resolve_host_resilient(
            &self.config.doh_urls,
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
                Ok(conn) => return Ok(conn),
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
        let probes = ready.iter().copied().map(|idx| async move {
            let rtt = self
                .probe_target_rtt(&self.targets[idx], cancellation)
                .await;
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
        let dial = if let Some(dial) = target.dial_address {
            Some(dial)
        } else {
            let raw_host = parsed.host_str()?;
            let host = raw_host
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(raw_host);
            let port = parsed.port_or_known_default().unwrap_or(443);
            if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                Some(SocketAddr::new(ip, port))
            } else {
                tokio::time::timeout(
                    PROBE_TIMEOUT,
                    porta_client::doh::resolve_host_resilient(
                        &self.config.doh_urls,
                        host,
                        port,
                        self.doh_tls.as_ref(),
                        porta_client::fingerprint::Browser::Chrome,
                        cancellation,
                    ),
                )
                .await
                .ok()
                .and_then(|res| res.ok())
                .and_then(|addrs| addrs.into_iter().next())
            }
        };
        let addr = dial?;
        tunnel::measure_with_sni(
            &parsed,
            addr,
            &target.tls,
            target.tls_sni.as_deref(),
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
        ClientConfig {
            url: target.url.clone(),
            token: self.config.token.to_string(),
            transport: target.transport,
            tls: target.tls.clone(),
            tls_sni: target.tls_sni.clone(),
            ws_path: target.ws_path.clone(),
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
        }
    }

    fn configure_mtu(&self, mtu: u16, previous: Option<u16>) -> Result<()> {
        if previous != Some(mtu) {
            self.device.set_mtu(usize::from(mtu))?;
        }
        Ok(())
    }

    async fn relay(
        &self,
        target_idx: usize,
        initial_failback_wait: Duration,
        connection: Connection,
        cancellation: &CancellationToken,
    ) -> RelayExit {
        let connection = Arc::new(connection);
        let lease = connection.lease;
        let local = self.config.local_address;
        let pumps = cancellation.child_token();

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
            if target_idx == 0 || self.targets.len() <= 1 {
                return std::future::pending::<()>().await;
            }
            let mut delay = initial_failback_wait;
            loop {
                if !sleep_or_cancel(delay, &pumps).await {
                    return std::future::pending::<()>().await;
                }
                delay = PRIMARY_FAILBACK_INTERVAL;
                if let Some(rtt) = self.probe_target_rtt(&self.targets[0], &pumps).await {
                    tracing::info!(
                        primary = %self.targets[0].url,
                        backup = %self.targets[target_idx].url,
                        rtt_ms = rtt.as_millis() as u64,
                        "primary next-hop gateway recovered; failing back from backup exit"
                    );
                    return;
                }
            }
        };
        let outcome = tokio::select! {
            _ = cancellation.cancelled() => RelayExit::Interrupted("gateway shutting down".to_owned()),
            _ = failback_check => RelayExit::FailbackToPrimary,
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
}
