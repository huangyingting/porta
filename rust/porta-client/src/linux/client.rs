use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tokio::time::{interval_at, timeout, Instant as TokioInstant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::failover::{self, Candidate};
use crate::identity::{self, IdentityError};
use crate::tls::{self, TlsConfigError};
use crate::tunnel::{
    self, AccountStatus, ClientConfig, ClientError, Connection, DeliveryMode, Lease, Transport,
};

use super::network::{NetworkError, NetworkManager};
use super::tun::Tun;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(20);
const STABLE_CONNECTION: Duration = Duration::from_secs(30);
const PACKET_QUEUE: usize = 256;
const MAX_GATEWAYS: usize = porta_wire::manifest::MAX_MANIFEST_GATEWAYS;

#[derive(Clone, Debug)]
pub struct Config {
    /// Gateways sharing one account registry, tried fastest first.
    pub server_urls: Vec<String>,
    pub token: String,
    pub transport: Transport,
    /// The browser whose handshakes the connections copy.
    pub browser: crate::fingerprint::Browser,
    pub interface_name: String,
    pub identity_path: Option<PathBuf>,
    pub ca_path: Option<PathBuf>,
    pub thumbprint: Option<String>,
    pub tls_sni: Option<String>,
    pub ws_path: Option<String>,
    /// Optional DPI evasion settings (default: off — clean browser mimicry).
    pub evasion: porta_wire::evasion::EvasionConfig,
    /// Optional explicit RFC 9849 `ECHConfigList` bytes (overrides DoH `HTTPS` RR discovery).
    pub ech_config: Option<Vec<u8>>,
    pub insecure: bool,
    pub reconnect: bool,
    pub reconnect_max_delay: Duration,
    pub manual_network: bool,
    pub network_state: PathBuf,
    /// Forward and masquerade tunnel traffic to the subnets the gateway
    /// routes to this device.
    pub subnet_router: bool,
    /// In a full tunnel, keep the directly connected private networks
    /// reachable outside the tunnel.
    pub allow_lan: bool,
    /// Dial this `IP[:PORT]`, a relay that forwards to the only gateway,
    /// instead of the gateway's own address.
    pub relay: Option<String>,
    /// Repeatable `GATEWAY_URL=IP[:PORT]` per-gateway transit relays.
    pub relays: Vec<String>,
    /// Optional DoH resolver URLs (or `"auto"`) used instead of UDP/53 DNS.
    pub doh_urls: Vec<String>,
    /// Optional signed/encrypted manifest sources (`https://...` or `dns:<domain>`).
    pub manifest_sources: Vec<String>,
    /// Base64url ECDSA P-256 SPKI public key verifying `manifest_sources`.
    pub manifest_key: Option<String>,
    /// Optional base64url symmetric secret decrypting `EncryptedManifest` payloads.
    pub manifest_secret: Option<String>,
    /// Optional per-gateway weights (`100` = default, `0` = drain).
    pub gateway_weights: Vec<u16>,
    /// Optional per-gateway transport hints from a manifest.
    pub gateway_transports: Vec<Option<Transport>>,
    /// Optional per-gateway TLS `ClientHello` SNI overrides from a manifest.
    pub gateway_snis: Vec<Option<String>>,
    /// Optional per-gateway WebSocket upgrade path overrides from a manifest.
    pub gateway_ws_paths: Vec<Option<String>>,
    /// Optional per-gateway DPI evasion hints from a manifest.
    pub gateway_evasions: Vec<porta_wire::evasion::EvasionConfig>,
    /// Optional per-gateway explicit `ECHConfigList` bytes from a manifest.
    pub gateway_ech_configs: Vec<Option<Vec<u8>>>,
    /// Full-tunnel prefixes bypassed locally (`--exclude-route`, `--bypass-china`).
    pub exclude_routes: Vec<ipnet::IpNet>,
    /// Full-tunnel domains/wildcards bypassed dynamically via live DNS snooping.
    pub exclude_domains: Vec<String>,
    /// Keep the device key in the computer's TPM, so that the gateway can
    /// verify it is hardware-protected.
    pub hardware_key: bool,
    /// Enable pure-Rust Linux NFQUEUE + raw-socket TCP/IP DPI evasion
    /// (bad-checksum decoy ClientHello, mid-SNI TCP segmentation, inbound RST
    /// dropping). Requires root or `CAP_NET_ADMIN` + `CAP_NET_RAW`.
    pub tcp_evasion: bool,
    /// Linux NFQUEUE queue number used when `tcp_evasion` is enabled.
    pub tcp_evasion_queue: u16,
    /// Install fail-closed network protection before attempting the first
    /// handshake (used when reconnecting after a temporary sign-in pause).
    pub protect_before_connect: bool,
    /// Previously protected gateway endpoints to fall back to when
    /// `protect_before_connect` is set and fresh DNS resolution fails.
    pub fallback_endpoints: Vec<SocketAddr>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Connecting,
    Configuring,
    Connected,
    Reconnecting,
    /// Reconnecting while the network intercepts the gateway, as a captive
    /// network does until the user signs in; see [`crate::captive`].
    SignInRequired,
    Disconnected,
    Error,
}

#[derive(Clone, Debug)]
pub struct Event {
    pub state: State,
    pub message: String,
    pub lease: Option<Lease>,
    /// Account limits the gateway reported when the tunnel was established.
    pub account: AccountStatus,
    pub transport: Transport,
    pub delivery_mode: DeliveryMode,
    pub connected_at: Option<SystemTime>,
    /// Active gateway URL once connected (empty before connection).
    pub connected_server: String,
    /// Routes and DNS domains of the current tunnel.
    pub routing: crate::tunnel::Routing,
    /// Devices the tunnel currently reaches directly.
    pub direct_peers: Vec<crate::tunnel::DirectPeer>,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
    pub packets_uploaded: u64,
    pub packets_downloaded: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum RunError {
    #[error("{0}")]
    Invalid(String),
    #[error("resolve device identity: {0}")]
    Identity(#[from] IdentityError),
    #[error(transparent)]
    Tls(#[from] TlsConfigError),
    #[error("{0}")]
    Tunnel(#[from] ClientError),
    #[error("automatic networking: {0}")]
    Network(#[from] NetworkError),
    #[error("TUN device: {0}")]
    Device(#[from] io::Error),
    #[error("client task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
    #[error("operation cancelled")]
    Cancelled,
    #[error(
        "{0}; automatic cleanup was not attempted: use --cleanup-network for network recovery"
    )]
    GuardRetained(String),
    #[error("restore network: {0}")]
    Cleanup(NetworkError),
    #[error("restore network: deadline exceeded")]
    CleanupTimeout,
    #[error(transparent)]
    TcpEvasion(#[from] crate::tcp_evasion::TcpEvasionError),
}

#[derive(Default)]
struct Counters {
    bytes_uploaded: AtomicU64,
    bytes_downloaded: AtomicU64,
    packets_uploaded: AtomicU64,
    packets_downloaded: AtomicU64,
}

/// Connection fields reported with an event.
#[derive(Clone)]
struct EventDetails {
    lease: Option<Lease>,
    account: AccountStatus,
    transport: Transport,
    delivery_mode: DeliveryMode,
    connected_at: Option<SystemTime>,
    connected_server: String,
    routing: crate::tunnel::Routing,
    direct_peers: Vec<crate::tunnel::DirectPeer>,
}

impl Counters {
    fn event(&self, state: State, message: impl Into<String>, details: EventDetails) -> Event {
        Event {
            state,
            message: message.into(),
            lease: details.lease,
            account: details.account,
            transport: details.transport,
            delivery_mode: details.delivery_mode,
            connected_at: details.connected_at,
            connected_server: details.connected_server,
            routing: details.routing,
            direct_peers: details.direct_peers,
            bytes_uploaded: self.bytes_uploaded.load(Ordering::Relaxed),
            bytes_downloaded: self.bytes_downloaded.load(Ordering::Relaxed),
            packets_uploaded: self.packets_uploaded.load(Ordering::Relaxed),
            packets_downloaded: self.packets_downloaded.load(Ordering::Relaxed),
        }
    }
}

struct DeviceReader {
    cancellation: CancellationToken,
    task: Option<JoinHandle<()>>,
}

impl DeviceReader {
    fn start(
        device: Tun,
        outbound: mpsc::Sender<bytes::Bytes>,
        errors: mpsc::Sender<io::Error>,
        parent: &CancellationToken,
    ) -> Self {
        let cancellation = parent.child_token();
        let task_cancellation = cancellation.clone();
        let task = tokio::spawn(async move {
            loop {
                let packet = tokio::select! {
                    _ = task_cancellation.cancelled() => return,
                    result = device.read_packet_bytes() => match result {
                        Ok(packet) => packet,
                        Err(error) => {
                            if !task_cancellation.is_cancelled() {
                                let _ = errors.send(error).await;
                            }
                            return;
                        }
                    },
                };
                if porta_wire::ip::parse_ip(&packet).is_err() {
                    continue;
                }
                tokio::select! {
                    _ = task_cancellation.cancelled() => return,
                    result = outbound.send(packet) => {
                        if result.is_err() {
                            return;
                        }
                    }
                }
            }
        });
        Self {
            cancellation,
            task: Some(task),
        }
    }

    async fn stop(&mut self) -> Result<(), RunError> {
        self.cancellation.cancel();
        if let Some(task) = self.task.take() {
            task.await?;
        }
        Ok(())
    }
}

struct Runtime {
    network: Option<NetworkManager>,
    network_started: bool,
    device: Option<Tun>,
    reader: Option<DeviceReader>,
    outbound_tx: mpsc::Sender<bytes::Bytes>,
    outbound_rx: Arc<Mutex<mpsc::Receiver<bytes::Bytes>>>,
    device_error_tx: mpsc::Sender<io::Error>,
    device_error_rx: mpsc::Receiver<io::Error>,
    lease: Option<Lease>,
    account: AccountStatus,
    transport: Transport,
    delivery_mode: DeliveryMode,
    connected_at: Option<SystemTime>,
    connected_server: String,
    routing: crate::tunnel::Routing,
    direct_peers: Vec<crate::tunnel::DirectPeer>,
    counters: Arc<Counters>,
}

impl Runtime {
    fn new(network: Option<NetworkManager>, transport: Transport) -> Self {
        let (outbound_tx, outbound_rx) = mpsc::channel(PACKET_QUEUE);
        let (device_error_tx, device_error_rx) = mpsc::channel(1);
        Self {
            network,
            network_started: false,
            device: None,
            reader: None,
            outbound_tx,
            outbound_rx: Arc::new(Mutex::new(outbound_rx)),
            device_error_tx,
            device_error_rx,
            lease: None,
            account: AccountStatus::default(),
            transport,
            delivery_mode: DeliveryMode::Unknown,
            connected_at: None,
            connected_server: String::new(),
            routing: crate::tunnel::Routing::default(),
            direct_peers: Vec::new(),
            counters: Arc::new(Counters::default()),
        }
    }

    async fn replace_device(&mut self, name: &str, lease: Lease) -> Result<(), RunError> {
        self.stop_reader().await?;
        self.device.take();
        {
            let mut outbound = self.outbound_rx.lock().await;
            while outbound.try_recv().is_ok() {}
        }
        while self.device_error_rx.try_recv().is_ok() {}
        self.device = Some(Tun::open(name, lease.mtu)?);
        Ok(())
    }

    fn ensure_reader(&mut self, cancellation: &CancellationToken) {
        if self.reader.is_none() {
            self.reader = Some(DeviceReader::start(
                self.device
                    .as_ref()
                    .expect("device exists before reader starts")
                    .clone(),
                self.outbound_tx.clone(),
                self.device_error_tx.clone(),
                cancellation,
            ));
        }
    }

    async fn stop_reader(&mut self) -> Result<(), RunError> {
        if let Some(mut reader) = self.reader.take() {
            reader.stop().await?;
        }
        Ok(())
    }

    fn event(&self, state: State, message: impl Into<String>) -> Event {
        self.counters.event(
            state,
            message,
            EventDetails {
                lease: self.lease,
                account: self.account,
                transport: self.transport,
                delivery_mode: self.delivery_mode,
                connected_at: self.connected_at,
                connected_server: self.connected_server.clone(),
                routing: self.routing.clone(),
                direct_peers: self.direct_peers.clone(),
            },
        )
    }
}

fn hardware_summary(result: &porta_wire::attestation::AttestationResult) -> String {
    if result.vendor.is_empty() {
        "the gateway verified that the device key is in the TPM".to_owned()
    } else {
        format!(
            "the gateway verified that the device key is in the {} TPM",
            result.vendor
        )
    }
}

fn split_tunnel_summary(routing: &crate::tunnel::Routing) -> String {
    let routes = routing
        .routes
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let mut summary = format!("split tunnel routes={routes}");
    if !routing.dns_domains.is_empty() {
        summary.push_str(" dns_domains=");
        summary.push_str(&routing.dns_domains.join(","));
    }
    summary
}

pub async fn cleanup_network(
    state_path: PathBuf,
    cancellation: &CancellationToken,
) -> Result<(), RunError> {
    crate::tcp_evasion::cleanup_stale_rules();
    let mut network = NetworkManager::open(state_path)?;
    tokio::select! {
        _ = cancellation.cancelled() => Err(RunError::Cancelled),
        result = timeout(CLEANUP_TIMEOUT, network.down()) => match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(RunError::Cleanup(error)),
            Err(_) => Err(RunError::CleanupTimeout),
        }
    }
}

pub async fn run(
    config: Config,
    cancellation: &CancellationToken,
    mut observer: impl FnMut(Event),
) -> Result<(), RunError> {
    validate_config(&config)?;
    failover::set_lkg_cache_dir(
        config
            .network_state
            .parent()
            .filter(|p| !p.as_os_str().is_empty()),
    );
    let mut doh_urls = crate::doh::parse_doh_urls(&config.doh_urls).map_err(RunError::Invalid)?;
    let tls = tls::config(
        config.ca_path.as_deref(),
        config.thumbprint.as_deref(),
        config.insecure,
    )?;
    // Public DoH resolvers and CDN manifest mirrors use WebPKI (plus optional CA),
    // never a single gateway's pinned self-signed thumbprint.
    let bootstrap_tls = tls::config(config.ca_path.as_deref(), None, config.insecure)?;

    let mut effective_server_urls = config.server_urls.clone();
    let mut effective_relays = config.relays.clone();
    let mut gateway_weights = config.gateway_weights.clone();
    let mut gateway_transports = config.gateway_transports.clone();
    let mut gateway_snis = config.gateway_snis.clone();
    let mut gateway_ws_paths = config.gateway_ws_paths.clone();
    let mut gateway_evasions = config.gateway_evasions.clone();
    let mut gateway_ech_configs = config.gateway_ech_configs.clone();
    let mut gateway_tls: Vec<Option<Arc<rustls::ClientConfig>>> = Vec::new();
    let mut manifest_bootstrapped = false;

    if !config.manifest_sources.is_empty() {
        let raw_key = config
            .manifest_key
            .as_deref()
            .filter(|k| !k.trim().is_empty())
            .ok_or_else(|| {
                RunError::Invalid(
                    "--manifest-key is required when --manifest sources are configured".to_owned(),
                )
            })?;
        let _ = porta_wire::manifest::parse_verifying_keys(raw_key)
            .map_err(|err| RunError::Invalid(err.to_string()))?;
        let secret_bytes = config
            .manifest_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.as_bytes().to_vec());
        let cache = crate::manifest::ManifestCache::beside(&config.network_state, raw_key);
        match crate::manifest::resolve_manifest_with_protector_and_evasion(
            &config.manifest_sources,
            raw_key,
            secret_bytes.as_deref(),
            Some(&cache),
            &doh_urls,
            &bootstrap_tls,
            config.browser,
            config.evasion,
            None,
            cancellation,
        )
        .await
        {
            Ok(manifest) => {
                let now_unix = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let has_live_source = config.manifest_sources.iter().any(|s| {
                    !s.trim()
                        .starts_with(porta_wire::manifest::INLINE_MANIFEST_PREFIX)
                });
                manifest_bootstrapped = has_live_source && manifest.expires_at > now_unix;
                effective_server_urls.clear();
                gateway_weights.clear();
                gateway_transports.clear();
                gateway_snis.clear();
                gateway_ws_paths.clear();
                gateway_evasions.clear();
                gateway_ech_configs.clear();
                gateway_tls.clear();
                for gw in &manifest.gateways {
                    effective_server_urls.push(gw.url.clone());
                    gateway_weights.push(gw.weight);
                    let hint = match gw.transport {
                        porta_wire::manifest::ManifestTransport::Auto => None,
                        other => Some(Transport::from(other)),
                    };
                    gateway_transports.push(hint);
                    let sni = gw.sni.trim();
                    gateway_snis.push(if sni.is_empty() {
                        None
                    } else {
                        Some(sni.to_ascii_lowercase())
                    });
                    let ws = gw.ws_path.trim();
                    gateway_ws_paths.push(if ws.is_empty() {
                        None
                    } else {
                        Some(ws.to_owned())
                    });
                    gateway_evasions.push(gw.evasion);
                    let ech_b64 = gw.ech_config.trim();
                    gateway_ech_configs.push(if ech_b64.is_empty() {
                        None
                    } else {
                        porta_wire::evasion::decode_ech_config_base64(ech_b64).ok()
                    });
                    let tp = gw.thumbprint.trim();
                    if tp.is_empty() {
                        gateway_tls.push(None);
                    } else {
                        gateway_tls.push(Some(tls::config(
                            config.ca_path.as_deref(),
                            Some(tp),
                            config.insecure,
                        )?));
                    }
                    for dial in &gw.dial {
                        effective_relays.push(format!("{}={dial}", gw.url));
                    }
                }
                let has_bare_relay = config
                    .relay
                    .as_deref()
                    .is_some_and(|r| !r.trim().is_empty())
                    || effective_relays.iter().any(|r| !r.contains('='));
                if !has_bare_relay {
                    for (idx, fallback) in config.server_urls.iter().enumerate() {
                        if effective_server_urls.len()
                            >= porta_wire::manifest::MAX_MANIFEST_GATEWAYS
                        {
                            break;
                        }
                        let Ok(fallback_url) = parse_origin(fallback) else {
                            continue;
                        };
                        let already_present = effective_server_urls.iter().any(|existing| {
                            parse_origin(existing)
                                .map(|parsed| failover::same_gateway_origin(&parsed, &fallback_url))
                                .unwrap_or_else(|_| existing == fallback)
                        });
                        if !already_present {
                            effective_server_urls.push(fallback.clone());
                            gateway_weights.push(0);
                            gateway_transports
                                .push(config.gateway_transports.get(idx).copied().flatten());
                            gateway_snis.push(config.gateway_snis.get(idx).cloned().flatten());
                            gateway_ws_paths
                                .push(config.gateway_ws_paths.get(idx).cloned().flatten());
                            gateway_evasions.push(
                                config
                                    .gateway_evasions
                                    .get(idx)
                                    .copied()
                                    .unwrap_or_default(),
                            );
                            gateway_ech_configs
                                .push(config.gateway_ech_configs.get(idx).and_then(|e| e.clone()));
                            gateway_tls.push(None);
                        }
                    }
                }
                if doh_urls.is_empty() && !manifest.doh_urls.is_empty() {
                    doh_urls = crate::doh::parse_doh_urls(&manifest.doh_urls)
                        .map_err(RunError::Invalid)?;
                }
            }
            Err(err) if !effective_server_urls.is_empty() => {
                observer(Event {
                    state: State::Connecting,
                    message: format!(
                        "manifest bootstrap failed ({err}); falling back to static gateways"
                    ),
                    lease: None,
                    account: AccountStatus::default(),
                    transport: config.transport,
                    delivery_mode: DeliveryMode::Unknown,
                    connected_at: None,
                    connected_server: String::new(),
                    bytes_uploaded: 0,
                    bytes_downloaded: 0,
                    packets_uploaded: 0,
                    packets_downloaded: 0,
                    routing: crate::tunnel::Routing::default(),
                    direct_peers: Vec::new(),
                });
            }
            Err(err) => {
                if config.protect_before_connect && !config.manual_network {
                    if let Ok(mut net) = NetworkManager::open(config.network_state.clone()) {
                        net.set_subnet_router(config.subnet_router);
                        net.set_allow_lan(config.allow_lan);
                        if net.recovery_endpoints().is_ok_and(|eps| eps.is_empty()) {
                            if let Some(&fallback) = config.fallback_endpoints.first() {
                                let _ = net.prepare(fallback).await;
                            } else {
                                let _ = net.lockdown().await;
                            }
                        }
                    }
                    return Err(RunError::GuardRetained(format!(
                        "manifest bootstrap failed: {err}"
                    )));
                }
                return Err(RunError::Invalid(err.to_string()));
            }
        }
    }

    let mut gateways = effective_server_urls
        .iter()
        .map(|url| parse_origin(url))
        .collect::<Result<Vec<_>, _>>()?;
    if gateways.is_empty() {
        return Err(RunError::Invalid(
            "server URL and token are required".to_owned(),
        ));
    }
    if config
        .relay
        .as_deref()
        .is_some_and(|r| !r.trim().is_empty())
        && !effective_relays.is_empty()
    {
        return Err(RunError::Invalid(
            "cannot combine --relay-address with per-gateway --relay entries".to_owned(),
        ));
    }
    let relay =
        failover::relay_candidate(&gateways, config.relay.as_deref()).map_err(RunError::Invalid)?;
    if let Some(relay) = relay {
        if !config.manual_network && !usable_endpoint(relay.address.ip()) {
            return Err(RunError::Invalid(
                "automatic networking requires an unscoped unicast relay address".to_owned(),
            ));
        }
    }
    let mut mapped_relays =
        failover::relay_map(&gateways, &effective_relays).map_err(RunError::Invalid)?;
    if !config.manual_network {
        for addrs in &mapped_relays {
            for addr in addrs {
                if !usable_endpoint(addr.ip()) {
                    return Err(RunError::Invalid(
                        "automatic networking requires an unscoped unicast relay address"
                            .to_owned(),
                    ));
                }
            }
        }
    }
    let identity = Arc::new(if config.hardware_key {
        identity::current_in_tpm_at(config.identity_path.as_deref())?
    } else {
        identity::current_at(config.identity_path.as_deref())?
    });
    observer(Event {
        state: State::Connecting,
        message: format!("Device: {} ({})", identity.name, identity.id),
        lease: None,
        account: AccountStatus::default(),
        transport: config.transport,
        delivery_mode: DeliveryMode::Unknown,
        connected_at: None,
        connected_server: String::new(),
        bytes_uploaded: 0,
        bytes_downloaded: 0,
        packets_uploaded: 0,
        packets_downloaded: 0,
        routing: crate::tunnel::Routing::default(),
        direct_peers: Vec::new(),
    });
    observer(Event {
        state: State::Connecting,
        message: "Connecting".to_owned(),
        lease: None,
        account: AccountStatus::default(),
        transport: config.transport,
        delivery_mode: DeliveryMode::Unknown,
        connected_at: None,
        connected_server: String::new(),
        bytes_uploaded: 0,
        bytes_downloaded: 0,
        packets_uploaded: 0,
        packets_downloaded: 0,
        routing: crate::tunnel::Routing::default(),
        direct_peers: Vec::new(),
    });

    let network = if config.manual_network {
        None
    } else {
        let mut network = NetworkManager::open(config.network_state.clone())?;
        network.set_subnet_router(config.subnet_router);
        network.set_allow_lan(config.allow_lan);
        Some(network)
    };
    let mut runtime = Runtime::new(network, config.transport);
    let mut candidates = if let Some(network) = runtime.network.as_ref() {
        let recovered = network.recovery_endpoints()?;
        if recovered.is_empty() {
            Vec::new()
        } else {
            runtime.network_started = true;
            match relay {
                Some(relay) => vec![relay],
                None => restored_candidates(&gateways, &mapped_relays, recovered)?,
            }
        }
    } else {
        Vec::new()
    };
    if let Some(relay) = relay {
        candidates = vec![relay];
        observer(runtime.event(
            State::Connecting,
            format!("relay {} forwards to {}", relay.address, gateways[0]),
        ));
    }

    let token = Arc::new(config.token.clone());
    let proof_identity = identity.clone();
    let proof_token = token.clone();
    let base_tunnel_config = ClientConfig {
        url: gateways[0].to_string(),
        token: config.token.clone(),
        transport: config.transport,
        tls,
        tls_sni: config.tls_sni.clone(),
        ws_path: config.ws_path.clone(),
        doh_urls: doh_urls.clone(),
        timeout: CONNECT_TIMEOUT,
        dial_address: None,
        proof: Arc::new(move |method: &str, path: &str| {
            proof_identity
                .proof(&proof_token, method, path)
                .map_err(|error| {
                    if error.is_retryable() {
                        ClientError::retryable(error)
                    } else {
                        ClientError::permanent(error)
                    }
                })
        }),
        socket_protector: None,
        cancellation: cancellation.clone(),
        browser: config.browser,
        evasion: config.evasion,
        ech_config: config.ech_config.clone(),
    };

    let result = run_loop(
        &config,
        &identity,
        relay,
        &mut mapped_relays,
        &mut doh_urls,
        &bootstrap_tls,
        &mut gateway_weights,
        &mut gateway_transports,
        &mut gateway_snis,
        &mut gateway_ws_paths,
        &mut gateway_evasions,
        &mut gateway_ech_configs,
        &mut gateway_tls,
        &mut gateways,
        manifest_bootstrapped,
        &base_tunnel_config,
        &mut runtime,
        &mut candidates,
        cancellation,
        &mut observer,
    )
    .await;

    let reader_result = runtime.stop_reader().await;
    let cancelled = matches!(result, Err(RunError::Cancelled)) || cancellation.is_cancelled();
    let cleanup_result = if cancelled && runtime.network_started {
        match runtime.network.as_mut() {
            Some(network) => match timeout(CLEANUP_TIMEOUT, network.down()).await {
                Ok(Ok(())) => {
                    runtime.network_started = false;
                    Ok(())
                }
                Ok(Err(error)) => Err(RunError::Cleanup(error)),
                Err(_) => Err(RunError::CleanupTimeout),
            },
            None => Ok(()),
        }
    } else {
        Ok(())
    };
    runtime.device.take();

    if let Err(error) = cleanup_result {
        observer(runtime.event(State::Error, error.to_string()));
        return Err(error);
    }
    if let Err(error) = reader_result {
        observer(runtime.event(State::Error, error.to_string()));
        return Err(error);
    }
    if cancelled {
        observer(runtime.event(State::Disconnected, "Disconnected"));
        return Err(RunError::Cancelled);
    }
    match result {
        Err(RunError::Cancelled) => {
            observer(runtime.event(State::Disconnected, "Disconnected"));
            Err(RunError::Cancelled)
        }
        Err(error) if runtime.network_started => {
            observer(runtime.event(State::Error, error.to_string()));
            Err(RunError::GuardRetained(error.to_string()))
        }
        Err(error) => {
            observer(runtime.event(State::Error, error.to_string()));
            Err(error)
        }
        Ok(()) => {
            observer(runtime.event(State::Disconnected, "Disconnected"));
            Ok(())
        }
    }
}

const MANIFEST_REFRESH_INTERVAL: Duration = Duration::from_secs(30 * 60);
const MANIFEST_FALLBACK_REFRESH_DELAY: Duration = Duration::from_secs(10);

struct RefreshedManifestPool {
    gateways: Vec<Url>,
    weights: Vec<u16>,
    transports: Vec<Option<Transport>>,
    snis: Vec<Option<String>>,
    ws_paths: Vec<Option<String>>,
    evasions: Vec<porta_wire::evasion::EvasionConfig>,
    ech_configs: Vec<Option<Vec<u8>>>,
    tls: Vec<Option<Arc<rustls::ClientConfig>>>,
    mapped_relays: Vec<Vec<SocketAddr>>,
    doh_urls: Vec<Url>,
    candidates: Vec<Candidate>,
}

#[allow(clippy::too_many_arguments)]
async fn refresh_manifest_pool_in_tunnel(
    config: Config,
    active_gateway: Url,
    doh_urls: Vec<Url>,
    bootstrap_tls: Arc<rustls::ClientConfig>,
    hot_pool: Arc<std::sync::Mutex<Option<RefreshedManifestPool>>>,
    drain_migration: CancellationToken,
    fast_initial: bool,
    cancellation: CancellationToken,
) {
    let Some(raw_key) = config
        .manifest_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .map(ToOwned::to_owned)
    else {
        return;
    };
    let secret_bytes = config
        .manifest_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.as_bytes().to_vec());
    let cache = crate::manifest::ManifestCache::beside(&config.network_state, &raw_key);
    let mut current_doh = doh_urls;
    let mut next_delay = if fast_initial {
        MANIFEST_FALLBACK_REFRESH_DELAY
    } else {
        MANIFEST_REFRESH_INTERVAL
    };

    loop {
        tokio::select! {
            _ = cancellation.cancelled() => return,
            _ = tokio::time::sleep(next_delay) => {}
        }
        next_delay = MANIFEST_REFRESH_INTERVAL;

        let refresh_sources = crate::manifest::manifest_sources_with_active_gateway_gossip(
            &config.manifest_sources,
            Some(active_gateway.as_str()),
        );
        let Ok(manifest) = crate::manifest::resolve_manifest_with_protector_and_evasion(
            &refresh_sources,
            &raw_key,
            secret_bytes.as_deref(),
            Some(&cache),
            &current_doh,
            &bootstrap_tls,
            config.browser,
            config.evasion,
            None,
            &cancellation,
        )
        .await
        else {
            continue;
        };

        if current_doh.is_empty() && !manifest.doh_urls.is_empty() {
            if let Ok(parsed) = crate::doh::parse_doh_urls(&manifest.doh_urls) {
                current_doh = parsed;
            }
        }
        let mut next_gateways = Vec::new();
        let mut next_weights = Vec::new();
        let mut next_transports = Vec::new();
        let mut next_snis = Vec::new();
        let mut next_ws_paths = Vec::new();
        let mut next_evasions = Vec::new();
        let mut next_ech_configs = Vec::new();
        let mut next_tls = Vec::new();
        let mut next_relays = config.relays.clone();

        for gw in &manifest.gateways {
            let Ok(parsed) = parse_origin(&gw.url) else {
                continue;
            };
            let tp = gw.thumbprint.trim();
            let gw_tls = if tp.is_empty() {
                None
            } else {
                let Ok(cfg) = tls::config(config.ca_path.as_deref(), Some(tp), config.insecure)
                else {
                    continue;
                };
                Some(cfg)
            };
            for dial in &gw.dial {
                if config.manual_network || usable_endpoint(dial.ip()) {
                    next_relays.push(format!("{}={dial}", gw.url));
                }
            }
            let hint = match gw.transport {
                porta_wire::manifest::ManifestTransport::Auto => None,
                other => Some(Transport::from(other)),
            };
            let sni = gw.sni.trim();
            let ws = gw.ws_path.trim();
            next_gateways.push(parsed);
            next_weights.push(gw.weight);
            next_transports.push(hint);
            next_snis.push(if sni.is_empty() {
                None
            } else {
                Some(sni.to_ascii_lowercase())
            });
            next_ws_paths.push(if ws.is_empty() {
                None
            } else {
                Some(ws.to_owned())
            });
            next_evasions.push(gw.evasion);
            let ech_b64 = gw.ech_config.trim();
            next_ech_configs.push(if ech_b64.is_empty() {
                None
            } else {
                porta_wire::evasion::decode_ech_config_base64(ech_b64).ok()
            });
            next_tls.push(gw_tls);
        }
        let has_bare_relay = config
            .relay
            .as_deref()
            .is_some_and(|r| !r.trim().is_empty())
            || next_relays.iter().any(|r| !r.contains('='));
        if !has_bare_relay {
            for (idx, fallback) in config.server_urls.iter().enumerate() {
                if next_gateways.len() >= porta_wire::manifest::MAX_MANIFEST_GATEWAYS {
                    break;
                }
                let Ok(fallback_url) = parse_origin(fallback) else {
                    continue;
                };
                if !next_gateways
                    .iter()
                    .any(|existing| failover::same_gateway_origin(existing, &fallback_url))
                {
                    next_gateways.push(fallback_url);
                    next_weights.push(0);
                    next_transports.push(config.gateway_transports.get(idx).copied().flatten());
                    next_snis.push(config.gateway_snis.get(idx).cloned().flatten());
                    next_ws_paths.push(config.gateway_ws_paths.get(idx).cloned().flatten());
                    next_evasions.push(
                        config
                            .gateway_evasions
                            .get(idx)
                            .copied()
                            .unwrap_or_default(),
                    );
                    next_ech_configs
                        .push(config.gateway_ech_configs.get(idx).and_then(|e| e.clone()));
                    next_tls.push(None);
                }
            }
        }
        if next_gateways.is_empty() {
            continue;
        }
        let Ok(next_mapped) = failover::relay_map(&next_gateways, &next_relays) else {
            continue;
        };
        let next_candidates = if config.manual_network {
            Vec::new()
        } else {
            let Ok(resolved) = gateway_candidates(
                &next_gateways,
                &next_mapped,
                &current_doh,
                &bootstrap_tls,
                config.browser,
                &cancellation,
            )
            .await
            else {
                continue;
            };
            failover::order_unprobed_weighted(&next_gateways, &resolved, &next_weights)
        };
        let should_migrate = failover::should_migrate_draining_gateway(
            &active_gateway,
            &next_gateways,
            &next_weights,
        ) && (config.manual_network || !next_candidates.is_empty());
        if let Ok(mut guard) = hot_pool.lock() {
            *guard = Some(RefreshedManifestPool {
                gateways: next_gateways,
                weights: next_weights,
                transports: next_transports,
                snis: next_snis,
                ws_paths: next_ws_paths,
                evasions: next_evasions,
                ech_configs: next_ech_configs,
                tls: next_tls,
                mapped_relays: next_mapped,
                doh_urls: current_doh.clone(),
                candidates: next_candidates,
            });
        }
        if should_migrate {
            let jitter = failover::jittered_drain_migration_delay();
            tokio::select! {
                _ = cancellation.cancelled() => return,
                _ = tokio::time::sleep(jitter) => {}
            }
            drain_migration.cancel();
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_loop(
    config: &Config,
    identity: &Arc<identity::Identity>,
    relay: Option<failover::Candidate>,
    mapped_relays: &mut Vec<Vec<SocketAddr>>,
    doh_urls: &mut Vec<Url>,
    bootstrap_tls: &Arc<rustls::ClientConfig>,
    gateway_weights: &mut Vec<u16>,
    gateway_transports: &mut Vec<Option<Transport>>,
    gateway_snis: &mut Vec<Option<String>>,
    gateway_ws_paths: &mut Vec<Option<String>>,
    gateway_evasions: &mut Vec<porta_wire::evasion::EvasionConfig>,
    gateway_ech_configs: &mut Vec<Option<Vec<u8>>>,
    gateway_tls: &mut Vec<Option<Arc<rustls::ClientConfig>>>,
    gateways: &mut Vec<Url>,
    manifest_bootstrapped: bool,
    base_tunnel_config: &ClientConfig,
    runtime: &mut Runtime,
    candidates: &mut Vec<Candidate>,
    cancellation: &CancellationToken,
    observer: &mut impl FnMut(Event),
) -> Result<(), RunError> {
    let mut failures = 0_u32;
    // Rotates through gateways and their endpoints on every failed attempt.
    let mut attempts = 0_usize;
    // A TPM key is proven to the gateway once per run; only marked true after verification.
    let attested = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut opportunistic_attest_attempted = false;
    let mut retry_error: Option<ClientError> = None;
    let hot_pool: Arc<std::sync::Mutex<Option<RefreshedManifestPool>>> =
        Arc::new(std::sync::Mutex::new(None));
    let mut static_candidates_refresh: Arc<std::sync::Mutex<Option<Vec<Candidate>>>> =
        Arc::new(std::sync::Mutex::new(None));
    let mut fast_manifest_refresh = !manifest_bootstrapped && !config.manifest_sources.is_empty();
    let mut active_tcp_evasion: Option<(Vec<SocketAddr>, crate::tcp_evasion::TcpEvasionGuard)> =
        None;
    loop {
        if cancellation.is_cancelled() {
            return Err(RunError::Cancelled);
        }
        if let Some(error) = retry_error.take() {
            // With protection active, an intercepting network blocks its own
            // sign-in page, so keep trying until the user signs in.
            let intercepted = error.is_intercepted() && runtime.network_started;
            if !config.reconnect || !(error.is_retryable() || intercepted) {
                return Err(RunError::Tunnel(error));
            }
            let delay = reconnect_delay(failures, config.reconnect_max_delay);
            failures = failures.saturating_add(1);
            attempts = attempts.wrapping_add(1);
            observer(runtime.event(
                if intercepted {
                    State::SignInRequired
                } else {
                    State::Reconnecting
                },
                format!("Reconnecting in {delay:?} after: {error}"),
            ));
            tokio::select! {
                _ = cancellation.cancelled() => return Err(RunError::Cancelled),
                error = runtime.device_error_rx.recv(), if runtime.reader.is_some() => {
                    return Err(RunError::Device(error.unwrap_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))));
                }
                _ = tokio::time::sleep(delay) => {}
            }
        }

        if let Some(refreshed) = hot_pool.lock().ok().and_then(|mut g| g.take()) {
            *gateways = refreshed.gateways;
            *gateway_weights = refreshed.weights;
            *gateway_transports = refreshed.transports;
            *gateway_snis = refreshed.snis;
            *gateway_ws_paths = refreshed.ws_paths;
            *gateway_evasions = refreshed.evasions;
            *gateway_ech_configs = refreshed.ech_configs;
            *gateway_tls = refreshed.tls;
            *mapped_relays = refreshed.mapped_relays;
            *doh_urls = refreshed.doh_urls;
            if relay.is_none() {
                attempts = 0;
                if runtime.network.is_some() && !refreshed.candidates.is_empty() {
                    *candidates = refreshed.candidates;
                }
            }
            fast_manifest_refresh = false;
        }

        if let Some(updated_static) = static_candidates_refresh
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
        {
            if relay.is_none() && runtime.network.is_some() && !updated_static.is_empty() {
                *candidates = updated_static;
                attempts = 0;
            }
        }

        let (gateway, dial_address) = if runtime.network.is_some() {
            if !runtime.network_started
                && relay.is_none()
                && !candidates.is_empty()
                && attempts > 0
                && attempts.is_multiple_of(candidates.len().saturating_mul(2).max(1))
            {
                candidates.clear();
            }
            if candidates.is_empty() {
                match gateway_candidates(
                    gateways,
                    mapped_relays,
                    doh_urls,
                    bootstrap_tls,
                    base_tunnel_config.browser,
                    cancellation,
                )
                .await
                {
                    Ok(mut resolved) => {
                        // Before protection is active, every gateway can be
                        // measured; fail over in that order afterwards.
                        *candidates = if resolved.len() > 1 && !runtime.network_started {
                            let mut latencies = failover::probe_with_options_sni_and_evasion(
                                gateways,
                                &resolved,
                                &base_tunnel_config.tls,
                                gateway_tls,
                                base_tunnel_config.tls_sni.as_deref(),
                                gateway_snis,
                                base_tunnel_config.evasion,
                                gateway_evasions,
                                base_tunnel_config.ech_config.as_deref(),
                                gateway_ech_configs,
                                doh_urls,
                                base_tunnel_config.browser,
                                None,
                                failover::PROBE_TIMEOUT,
                                cancellation,
                            )
                            .await;
                            if latencies.iter().all(Option::is_none)
                                && failover::gateways_eligible_for_doh_rescue(
                                    gateways,
                                    mapped_relays,
                                    doh_urls,
                                )
                            {
                                let rescued = failover::rescue_gateways_via_doh(
                                    gateways,
                                    mapped_relays,
                                    &[],
                                    None,
                                    base_tunnel_config.browser,
                                    None,
                                    cancellation,
                                )
                                .await;
                                if !rescued.is_empty() && rescued != resolved {
                                    *doh_urls = crate::doh::builtin_doh_urls();
                                    resolved = rescued;
                                    latencies = if resolved.len() > 1 {
                                        failover::probe_with_options_sni_and_evasion(
                                            gateways,
                                            &resolved,
                                            &base_tunnel_config.tls,
                                            gateway_tls,
                                            base_tunnel_config.tls_sni.as_deref(),
                                            gateway_snis,
                                            base_tunnel_config.evasion,
                                            gateway_evasions,
                                            base_tunnel_config.ech_config.as_deref(),
                                            gateway_ech_configs,
                                            doh_urls,
                                            base_tunnel_config.browser,
                                            None,
                                            failover::PROBE_TIMEOUT,
                                            cancellation,
                                        )
                                        .await
                                    } else {
                                        vec![None]
                                    };
                                }
                            }
                            let penalized =
                                failover::penalize_latencies(gateways, &resolved, &latencies);
                            let ordered =
                                failover::order_weighted(&resolved, &penalized, gateway_weights);
                            observer(runtime.event(
                                State::Connecting,
                                format!(
                                    "gateway order: {}",
                                    failover::describe_ordered(
                                        &ordered,
                                        &resolved,
                                        &latencies,
                                        |index| {
                                            gateways[index]
                                                .host_str()
                                                .unwrap_or_default()
                                                .to_owned()
                                        }
                                    )
                                ),
                            ));
                            ordered
                        } else {
                            resolved
                        };
                    }
                    Err(error) => {
                        if config.protect_before_connect {
                            let restored = (!config.fallback_endpoints.is_empty())
                                .then(|| {
                                    restored_candidates(
                                        gateways,
                                        mapped_relays,
                                        config.fallback_endpoints.clone(),
                                    )
                                    .ok()
                                })
                                .flatten()
                                .filter(|list| !list.is_empty());
                            if let Some(restored) = restored {
                                *candidates = restored;
                            } else if !runtime.network_started {
                                if let Some(network) = runtime.network.as_mut() {
                                    runtime.network_started = true;
                                    network.lockdown().await?;
                                }
                                retry_error = Some(error);
                                continue;
                            } else {
                                retry_error = Some(error);
                                continue;
                            }
                        } else {
                            retry_error = Some(error);
                            continue;
                        }
                    }
                }
            }
            let candidate = candidates[attempts % candidates.len()];
            (candidate.gateway, Some(candidate.address))
        } else {
            let gw_idx = attempts % gateways.len();
            let mapped = mapped_relays
                .get(gw_idx)
                .filter(|list| !list.is_empty())
                .map(|list| list[(attempts / gateways.len()) % list.len()]);
            (gw_idx, relay.map(|relay| relay.address).or(mapped))
        };

        if runtime.network_started || (config.protect_before_connect && runtime.network.is_some()) {
            runtime.network_started = true;
            if let Err(err) = runtime
                .network
                .as_mut()
                .expect("network-started state has a manager")
                .prepare(dial_address.expect("automatic networking pins an endpoint"))
                .await
            {
                if err.is_transient_underlay_loss() {
                    retry_error = Some(ClientError::unavailable(format!(
                        "waiting for physical network route: {err}"
                    )));
                    continue;
                }
                return Err(RunError::Network(err));
            }
        }

        let mut tunnel_config = base_tunnel_config.clone();
        tunnel_config.url = gateways[gateway].to_string();
        tunnel_config.doh_urls = doh_urls.clone();
        tunnel_config.dial_address = dial_address;
        if let Some(Some(custom_tls)) = gateway_tls.get(gateway) {
            tunnel_config.tls = custom_tls.clone();
        }
        if let Some(Some(custom_sni)) = gateway_snis.get(gateway) {
            tunnel_config.tls_sni = Some(custom_sni.clone());
        }
        if let Some(Some(custom_ws_path)) = gateway_ws_paths.get(gateway) {
            tunnel_config.ws_path = Some(custom_ws_path.clone());
        }
        if let Some(gw_evasion) = gateway_evasions.get(gateway).copied() {
            tunnel_config.evasion = gw_evasion.merge(base_tunnel_config.evasion);
        }
        if let Some(Some(custom_ech)) = gateway_ech_configs.get(gateway) {
            tunnel_config.ech_config = Some(custom_ech.clone());
        }
        if tunnel_config.transport == Transport::Auto {
            if let Some(Some(override_transport)) = gateway_transports.get(gateway) {
                tunnel_config.transport = *override_transport;
            }
        }
        if config.tcp_evasion {
            let mut targets = Vec::new();
            if let Some(addr) = dial_address {
                targets.push(addr);
            } else if let Some(host) = gateways[gateway].host_str() {
                let port = gateways[gateway].port_or_known_default().unwrap_or(443);
                if let Ok(resolved) = tokio::net::lookup_host((host, port)).await {
                    for addr in resolved {
                        if !targets.contains(&addr) {
                            targets.push(addr);
                        }
                    }
                }
            }
            if !targets.is_empty()
                && active_tcp_evasion.as_ref().map(|(prev, _)| prev) != Some(&targets)
            {
                drop(active_tcp_evasion.take());
                let guard = crate::tcp_evasion::TcpEvasionGuard::start(
                    crate::tcp_evasion::TcpEvasionConfig::new(
                        config.tcp_evasion_queue,
                        targets.clone(),
                    ),
                )?;
                observer(runtime.event(
                    State::Connecting,
                    format!(
                        "TCP/IP NFQUEUE evasion active on queue {} for {} target(s)",
                        config.tcp_evasion_queue,
                        targets.len()
                    ),
                ));
                active_tcp_evasion = Some((targets, guard));
            }
        }
        let attestation_config = tunnel_config.clone();
        let connection = tokio::select! {
            _ = cancellation.cancelled() => return Err(RunError::Cancelled),
            result = tunnel::connect(tunnel_config) => match result {
                Ok(mut connection) => {
                    connection.routing = connection.routing.with_exclusions(&config.exclude_routes);
                    connection
                }
                Err(error) => {
                    let already_attested = attested.load(Ordering::Acquire);
                    let key = identity.tpm_key().filter(|_| !already_attested);
                    if let (Some(crate::tunnel::AccountDenial::HardwareRequired), Some(key)) = (error.denial(), key) {
                        // Prove the key, then connect again at once.
                        observer(runtime.event(
                            State::Connecting,
                            "proving to the gateway that the device key is in the TPM",
                        ));
                        let verdict = tokio::select! {
                            _ = cancellation.cancelled() => return Err(RunError::Cancelled),
                            verdict = crate::tpm::attest(&attestation_config, Arc::clone(key)) => verdict,
                        };
                        match verdict {
                            Ok(result) => {
                                attested.store(true, Ordering::Release);
                                observer(runtime.event(State::Connecting, hardware_summary(&result)));
                                continue;
                            }
                            Err(reason) if reason.is_retryable() => {
                                retry_error = Some(reason);
                                continue;
                            }
                            Err(reason) => {
                                return Err(RunError::Tunnel(ClientError::permanent(format!(
                                    "the account requires a hardware-protected device key, and the TPM could not prove this one: {reason}"
                                ))));
                            }
                        }
                    }
                    retry_error = Some(error);
                    continue;
                }
            }
        };

        if cancellation.is_cancelled() {
            connection.close().await;
            return Err(RunError::Cancelled);
        }
        if let Some(network) = runtime
            .network
            .as_mut()
            .filter(|_| !runtime.network_started)
        {
            runtime.network_started = true;
            if let Err(error) = network.prepare(connection.remote_address).await {
                connection.close().await;
                return Err(RunError::Network(error));
            }
        }

        let replace_device = runtime.lease.is_none_or(|lease| {
            lease.address != connection.lease.address
                || lease.ipv6() != connection.lease.ipv6()
                || lease.mtu != connection.lease.mtu
        });
        if replace_device {
            if let Err(error) = runtime
                .replace_device(&config.interface_name, connection.lease)
                .await
            {
                connection.close().await;
                return Err(error);
            }
        }
        runtime.transport = connection.transport;
        runtime.delivery_mode = connection.delivery_mode;
        if !connection.routing.is_full_tunnel() {
            observer(runtime.event(
                State::Configuring,
                split_tunnel_summary(&connection.routing),
            ));
        }
        if !connection.routing.subnets.is_empty() {
            let subnets = connection
                .routing
                .subnets
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            observer(runtime.event(
                State::Configuring,
                if config.subnet_router {
                    format!("subnet router subnets={subnets}")
                } else {
                    format!(
                        "the gateway routes {subnets} to this device; run with --subnet-router to forward them"
                    )
                },
            ));
        }
        if let Some(network) = runtime.network.as_mut() {
            observer(runtime.counters.event(
                State::Configuring,
                "Configuring network",
                EventDetails {
                    lease: Some(connection.lease),
                    account: connection.account(),
                    transport: connection.transport,
                    delivery_mode: connection.delivery_mode,
                    connected_at: runtime.connected_at,
                    connected_server: gateways[gateway].as_str().trim_end_matches('/').to_owned(),
                    routing: connection.routing.clone(),
                    direct_peers: Vec::new(),
                },
            ));
            if let Err(error) = network
                .up(
                    runtime
                        .device
                        .as_ref()
                        .expect("device exists before network configuration")
                        .name(),
                    connection.remote_address,
                    connection.lease,
                    &connection.routing,
                )
                .await
            {
                connection.close().await;
                return Err(RunError::Network(error));
            }
        }
        runtime.lease = Some(connection.lease);
        runtime.routing = connection.routing.clone();
        runtime.account = connection.account();
        runtime.direct_peers.clear();
        runtime.ensure_reader(cancellation);
        runtime.connected_at.get_or_insert_with(SystemTime::now);
        let active_gateway = gateways[gateway].clone();
        runtime.connected_server = active_gateway.as_str().trim_end_matches('/').to_owned();
        observer(runtime.event(State::Connected, "Connected"));
        if let Some(key) = identity
            .tpm_key()
            .filter(|_| !attested.load(Ordering::Acquire) && !opportunistic_attest_attempted)
        {
            // Let the gateway record the key as hardware-protected; the
            // tunnel does not wait for it, and only a successful proof marks
            // `attested` so a later `HardwareRequired` response can still retry.
            opportunistic_attest_attempted = true;
            let key = Arc::clone(key);
            let attested_flag = Arc::clone(&attested);
            tokio::spawn(async move {
                if crate::tpm::attest(&attestation_config, key).await.is_ok() {
                    attested_flag.store(true, Ordering::Release);
                }
            });
        }

        let drain_migration = CancellationToken::new();
        let refresh_guard = if !config.manifest_sources.is_empty() && relay.is_none() {
            let token = cancellation.child_token();
            let handle = tokio::spawn(refresh_manifest_pool_in_tunnel(
                config.clone(),
                active_gateway,
                doh_urls.clone(),
                Arc::clone(bootstrap_tls),
                Arc::clone(&hot_pool),
                drain_migration.clone(),
                fast_manifest_refresh,
                token.clone(),
            ));
            Some((token, handle))
        } else if relay.is_none() && runtime.network.is_some() {
            let token = cancellation.child_token();
            let gateways_snapshot = gateways.clone();
            let mapped_snapshot = mapped_relays.clone();
            let doh_snapshot = doh_urls.clone();
            let tls_snapshot = Arc::clone(bootstrap_tls);
            let browser = base_tunnel_config.browser;
            static_candidates_refresh = Arc::new(std::sync::Mutex::new(None));
            let target_slot = Arc::clone(&static_candidates_refresh);
            let token_inner = token.clone();
            let handle = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = token_inner.cancelled() => return,
                        _ = tokio::time::sleep(Duration::from_secs(15 * 60)) => {}
                    }
                    if let Ok(resolved) = gateway_candidates(
                        &gateways_snapshot,
                        &mapped_snapshot,
                        &doh_snapshot,
                        &tls_snapshot,
                        browser,
                        &token_inner,
                    )
                    .await
                    {
                        if !resolved.is_empty() {
                            if let Ok(mut slot) = target_slot.lock() {
                                *slot = Some(resolved);
                            }
                        }
                    }
                }
            });
            Some((token, handle))
        } else {
            None
        };

        let started = Instant::now();
        let domain_matcher = Arc::new(crate::domain_router::DomainRuleMatcher::from_domains(
            &config.exclude_domains,
        ));
        let exit = run_connection(
            connection,
            runtime,
            domain_matcher,
            cancellation,
            &drain_migration,
            observer,
        )
        .await;
        if let Some((token, handle)) = refresh_guard {
            token.cancel();
            let _ = handle.await;
        }
        match exit {
            SessionExit::DrainMigration => {
                failures = 0;
                attempts = 0;
                retry_error = None;
                observer(runtime.event(
                    State::Reconnecting,
                    "Active gateway is draining; migrating to a healthy gateway",
                ));
                continue;
            }
            SessionExit::Run(error) => {
                if started.elapsed() >= STABLE_CONNECTION {
                    failures = 0;
                }
                match error {
                    RunError::Tunnel(error) => retry_error = Some(error),
                    error => return Err(error),
                }
            }
        }
    }
}

enum SessionExit {
    Run(RunError),
    DrainMigration,
}

async fn run_connection(
    connection: Connection,
    runtime: &mut Runtime,
    domain_matcher: Arc<crate::domain_router::DomainRuleMatcher>,
    cancellation: &CancellationToken,
    drain_migration: &CancellationToken,
    observer: &mut impl FnMut(Event),
) -> SessionExit {
    enum PumpError {
        Tunnel(ClientError),
        Device(io::Error),
    }

    let connection = Arc::new(connection);
    let pumps = cancellation.child_token();
    let (errors_tx, mut errors_rx) = mpsc::channel::<PumpError>(2);
    let (dns_bypass_tx, mut dns_bypass_rx) =
        mpsc::channel::<(String, Vec<(std::net::IpAddr, u32)>)>(32);
    let base_routing = connection.routing.clone();
    let trusted_dns = connection.lease.dns.map(std::net::IpAddr::V4);
    let mut dynamic_domains = crate::domain_router::DynamicDomainCache::new();

    let upload_connection = connection.clone();
    let upload_cancellation = pumps.clone();
    let upload_errors = errors_tx.clone();
    let outbound = runtime.outbound_rx.clone();
    let upload_counters = runtime.counters.clone();
    let lease = connection.lease;
    let routing = connection.routing.clone();
    let upload = tokio::spawn(async move {
        loop {
            let packet = tokio::select! {
                _ = upload_cancellation.cancelled() => return,
                packet = async {
                    let mut receiver = outbound.lock().await;
                    receiver.recv().await
                } => match packet {
                    Some(packet) => packet,
                    None => return,
                }
            };
            if !packet_has_source(&packet, &lease, &routing) {
                continue;
            }
            let packet_len = packet.len() as u64;
            let result = tokio::select! {
                _ = upload_cancellation.cancelled() => return,
                result = upload_connection.send_bytes_pipelined(packet) => result,
            };
            if let Err(error) = result {
                let _ = upload_errors.send(PumpError::Tunnel(error)).await;
                return;
            }
            upload_counters
                .bytes_uploaded
                .fetch_add(packet_len, Ordering::Relaxed);
            upload_counters
                .packets_uploaded
                .fetch_add(1, Ordering::Relaxed);
        }
    });

    let download_connection = connection.clone();
    let download_cancellation = pumps.clone();
    let download_errors = errors_tx;
    let download_matcher = Arc::clone(&domain_matcher);
    let download_dns_tx = dns_bypass_tx;
    let device = runtime
        .device
        .as_ref()
        .expect("connected session has a TUN")
        .clone();
    let download_counters = runtime.counters.clone();
    let download = tokio::spawn(async move {
        loop {
            let packet = tokio::select! {
                _ = download_cancellation.cancelled() => return,
                result = download_connection.receive() => match result {
                    Ok(packet) => packet,
                    Err(error) => {
                        let _ = download_errors.send(PumpError::Tunnel(error)).await;
                        return;
                    }
                }
            };
            if let Some(dns_ip) = trusted_dns.filter(|_| !download_matcher.is_empty()) {
                if let Some(matched) =
                    crate::domain_router::extract_dns_bypass_ips(&packet, dns_ip, &download_matcher)
                {
                    let _ = download_dns_tx.try_send(matched);
                }
            }
            let result = tokio::select! {
                _ = download_cancellation.cancelled() => return,
                result = device.write_packet(&packet) => result,
            };
            if let Err(error) = result {
                let _ = download_errors.send(PumpError::Device(error)).await;
                return;
            }
            download_counters
                .bytes_downloaded
                .fetch_add(packet.len() as u64, Ordering::Relaxed);
            download_counters
                .packets_downloaded
                .fetch_add(1, Ordering::Relaxed);
        }
    });

    let mut progress = interval_at(
        TokioInstant::now() + Duration::from_secs(1),
        Duration::from_secs(1),
    );
    progress.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut wake_rx = crate::sleep_watch::spawn_wake_watcher(pumps.clone());
    let mut direct = connection.direct_peers();
    let result = loop {
        tokio::select! {
            _ = cancellation.cancelled() => break SessionExit::Run(RunError::Cancelled),
            _ = drain_migration.cancelled() => break SessionExit::DrainMigration,
            changed = async { direct.as_mut().expect("guarded").changed().await }, if direct.is_some() => {
                let Some(peers) = direct.as_mut().filter(|_| changed.is_ok()) else {
                    direct = None;
                    continue;
                };
                runtime.direct_peers = peers.borrow_and_update().clone();
                observer(runtime.event(
                    State::Connected,
                    crate::tunnel::direct_summary(&runtime.direct_peers),
                ));
            }
            error = runtime.device_error_rx.recv() => {
                break SessionExit::Run(RunError::Device(error.unwrap_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))));
            }
            error = errors_rx.recv() => {
                break SessionExit::Run(match error {
                    Some(PumpError::Tunnel(error)) => RunError::Tunnel(error),
                    Some(PumpError::Device(error)) => RunError::Device(error),
                    None => RunError::Tunnel(ClientError::Closed),
                });
            }
            Some((domain, ips)) = dns_bypass_rx.recv(), if !domain_matcher.is_empty() => {
                if base_routing.is_full_tunnel() {
                    let mut protected = vec![connection.remote_address.ip()];
                    if let Some(dns_ip) = trusted_dns {
                        protected.push(dns_ip);
                    }
                    let now = Instant::now();
                    let mut candidate_cache = dynamic_domains.clone();
                    let added = candidate_cache.record(&ips, &protected, now);
                    if !added.is_empty() {
                        // Rebuild from base_routing so expired dynamic entries are pruned.
                        let active_dynamic = candidate_cache.active_prefixes(now);
                        let updated_routing = base_routing.with_exclusions(&active_dynamic);
                        if let (Some(network), Some(dev)) = (runtime.network.as_mut(), runtime.device.as_ref()) {
                            if network
                                .up(
                                    dev.name(),
                                    connection.remote_address,
                                    connection.lease,
                                    &updated_routing,
                                )
                                .await
                                .is_ok()
                            {
                                dynamic_domains = candidate_cache;
                                runtime.routing = updated_routing;
                                observer(runtime.event(
                                    State::Connected,
                                    format!(
                                        "Dynamic bypass for {domain} (+{} route{})",
                                        added.len(),
                                        if added.len() == 1 { "" } else { "s" }
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
            Some(gap) = wake_rx.recv() => {
                crate::notify_network_change();
                if connection.transport == Transport::Http3
                    && connection.migrate_network(None).await.is_ok()
                {
                    // Drain any wake event queued while migration was running.
                    while wake_rx.try_recv().is_ok() {}
                    observer(runtime.event(
                        State::Connected,
                        format!(
                            "System resumed after {}s sleep; migrated HTTP/3 session seamlessly",
                            gap.as_secs()
                        ),
                    ));
                } else {
                    break SessionExit::Run(RunError::Tunnel(ClientError::retryable(
                        format!(
                            "system resumed after {}s sleep; refreshing tunnel",
                            gap.as_secs()
                        ),
                    )));
                }
            }
            _ = progress.tick() => {
                runtime.account = connection.account();
                observer(runtime.event(State::Connected, "Connected"));
            }
        }
    };
    pumps.cancel();
    connection.close().await;
    for task in [upload, download] {
        if let Err(error) = task.await {
            return SessionExit::Run(RunError::Task(error));
        }
    }
    result
}

fn validate_config(config: &Config) -> Result<(), RunError> {
    let has_servers = !config.server_urls.is_empty()
        && config.server_urls.iter().all(|url| !url.trim().is_empty());
    let has_manifest = !config.manifest_sources.is_empty();
    if (!has_servers && !has_manifest)
        || config.server_urls.iter().any(|url| url.trim().is_empty())
        || config.token.is_empty()
    {
        return Err(RunError::Invalid(
            "server URL (or --manifest) and token are required".to_owned(),
        ));
    }
    let max_gateways = if has_manifest {
        porta_wire::manifest::MAX_MANIFEST_GATEWAYS
    } else {
        MAX_GATEWAYS
    };
    if config.server_urls.len() > max_gateways {
        return Err(RunError::Invalid(format!(
            "a profile lists at most {max_gateways} gateways"
        )));
    }
    if config.interface_name.is_empty() {
        return Err(RunError::Invalid(
            "TUN interface name is required".to_owned(),
        ));
    }
    if let Some(ws_path) = config
        .ws_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !porta_wire::manifest::valid_ws_path(ws_path) {
            return Err(RunError::Invalid(format!(
                "--ws-path {ws_path:?} must start with '/' and contain only URL-safe path segments"
            )));
        }
    }
    if config.subnet_router && config.manual_network {
        return Err(RunError::Invalid(
            "--subnet-router needs automatic networking; with --manual-network configure forwarding yourself"
                .to_owned(),
        ));
    }
    Ok(())
}

fn parse_origin(value: &str) -> Result<Url, RunError> {
    let url = Url::parse(value)
        .map_err(|error| RunError::Invalid(format!("invalid server URL: {error}")))?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(RunError::Invalid(
            "server URL must be an HTTPS origin".to_owned(),
        ));
    }
    Ok(url)
}

async fn resolve_endpoints(
    endpoint: &Url,
    doh_urls: &[Url],
    bootstrap_tls: &Arc<rustls::ClientConfig>,
    browser: crate::fingerprint::Browser,
    cancellation: &CancellationToken,
) -> Result<Vec<SocketAddr>, ClientError> {
    let host = endpoint
        .host_str()
        .ok_or_else(|| ClientError::permanent("gateway URL has no hostname"))?
        .trim_matches(['[', ']']);
    if host.contains('%') {
        return Err(ClientError::permanent(
            "automatic networking does not support scoped gateway addresses",
        ));
    }
    let port = endpoint
        .port_or_known_default()
        .ok_or_else(|| ClientError::permanent("gateway URL has no port"))?;
    let is_ip_literal = host.parse::<IpAddr>().is_ok();
    let mut addresses = if let Ok(address) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(normalize_ip(address), port)]
    } else {
        crate::doh::resolve_host_resilient(
            doh_urls,
            host,
            port,
            Some(bootstrap_tls),
            browser,
            cancellation,
        )
        .await?
        .into_iter()
        .map(|a| SocketAddr::new(normalize_ip(a.ip()), a.port()))
        .collect()
    };
    addresses.retain(|address| usable_endpoint(address.ip()));
    addresses.sort_by_key(|address| if address.is_ipv4() { 0 } else { 1 });
    let mut seen = HashSet::new();
    addresses.retain(|address| seen.insert(*address));
    if addresses.is_empty() {
        return Err(if is_ip_literal {
            ClientError::permanent("gateway has no supported unscoped unicast IP endpoint")
        } else {
            ClientError::unavailable("gateway resolved to no usable unicast IP endpoints")
        });
    }
    Ok(addresses)
}

/// Every endpoint of every gateway, resolved concurrently with bounded
/// parallelism and emitted in deterministic profile order.
async fn gateway_candidates(
    gateways: &[Url],
    mapped_relays: &[Vec<SocketAddr>],
    doh_urls: &[Url],
    bootstrap_tls: &Arc<rustls::ClientConfig>,
    browser: crate::fingerprint::Browser,
    cancellation: &CancellationToken,
) -> Result<Vec<Candidate>, ClientError> {
    let semaphore = Arc::new(tokio::sync::Semaphore::new(
        failover::MAX_CONCURRENT_RESOLVES,
    ));
    let results =
        futures_util::future::join_all(gateways.iter().enumerate().map(|(index, gateway)| {
            let semaphore = Arc::clone(&semaphore);
            let pinned = mapped_relays.get(index).cloned().unwrap_or_default();
            async move {
                if !pinned.is_empty() {
                    return Ok::<Vec<SocketAddr>, ClientError>(pinned);
                }
                let _permit = tokio::select! {
                    _ = cancellation.cancelled() => return Err(ClientError::Closed),
                    permit = semaphore.acquire_owned() => {
                        permit.map_err(|_| ClientError::Closed)?
                    }
                };
                resolve_endpoints(gateway, doh_urls, bootstrap_tls, browser, cancellation).await
            }
        }))
        .await;

    let mut candidates = Vec::new();
    let mut last_error = None;
    for (index, result) in results.into_iter().enumerate() {
        match result {
            Ok(addresses) => candidates.extend(addresses.into_iter().map(|address| Candidate {
                gateway: index,
                address,
            })),
            Err(ClientError::Closed) => return Err(ClientError::Closed),
            // Another gateway may still resolve.
            Err(error) => last_error = Some(error),
        }
    }
    if candidates.is_empty() {
        return Err(last_error.unwrap_or_else(|| ClientError::unavailable("no gateway endpoint")));
    }
    Ok(candidates)
}

/// Endpoints cached in the recovery journal, matched to the gateways they
/// can belong to; protection blocks DNS until a tunnel is up again.
fn restored_candidates(
    gateways: &[Url],
    mapped_relays: &[Vec<SocketAddr>],
    saved: Vec<SocketAddr>,
) -> Result<Vec<Candidate>, RunError> {
    let mut candidates = Vec::new();
    let mut last_error = None;
    for (index, gateway) in gateways.iter().enumerate() {
        if let Some(relays) = mapped_relays.get(index).filter(|list| !list.is_empty()) {
            candidates.extend(relays.iter().copied().map(|address| Candidate {
                gateway: index,
                address,
            }));
            continue;
        }
        match restored_endpoints(gateway, saved.clone()) {
            Ok(addresses) => candidates.extend(addresses.into_iter().map(|address| Candidate {
                gateway: index,
                address,
            })),
            Err(error) => last_error = Some(error),
        }
    }
    if candidates.is_empty() {
        return Err(last_error.expect("at least one gateway is configured"));
    }
    Ok(candidates)
}

fn restored_endpoints(endpoint: &Url, saved: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, RunError> {
    let host = endpoint
        .host_str()
        .ok_or_else(|| RunError::Invalid("gateway URL has no hostname".to_owned()))?
        .trim_matches(['[', ']']);
    let port = endpoint
        .port_or_known_default()
        .ok_or_else(|| RunError::Invalid("gateway URL has no port".to_owned()))?;
    if let Ok(address) = host.parse::<IpAddr>() {
        let address = normalize_ip(address);
        if !usable_endpoint(address) {
            return Err(RunError::Invalid(
                "automatic networking requires an unscoped unicast gateway endpoint".to_owned(),
            ));
        }
        return Ok(vec![SocketAddr::new(address, port)]);
    }
    let mut seen = HashSet::new();
    let endpoints = saved
        .into_iter()
        .filter(|address| {
            address.port() == port && usable_endpoint(address.ip()) && seen.insert(*address)
        })
        .collect::<Vec<_>>();
    if endpoints.is_empty() {
        return Err(RunError::Invalid(
            "network protection is active but no cached endpoint matches this gateway port"
                .to_owned(),
        ));
    }
    Ok(endpoints)
}

/// Whether the tunnel may carry `packet`: it comes from the lease or, on a
/// subnet router, from a network behind this device.
fn packet_has_source(packet: &[u8], lease: &Lease, routing: &crate::tunnel::Routing) -> bool {
    porta_wire::ip::parse_ip(packet)
        .is_ok_and(|info| lease.owns(info.source) || routing.serves(info.source))
}

fn normalize_ip(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map_or(IpAddr::V6(address), IpAddr::V4),
        address => address,
    }
}

fn usable_endpoint(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            !address.is_unspecified()
                && !address.is_loopback()
                && !address.is_link_local()
                && !address.is_multicast()
                && address != Ipv4Addr::BROADCAST
        }
        IpAddr::V6(address) => {
            !address.is_unspecified()
                && !address.is_loopback()
                && !address.is_multicast()
                && !address.is_unicast_link_local()
                && address != Ipv6Addr::LOCALHOST
        }
    }
}

/// Waits 250 ms before the first retry, so a session a restarting gateway
/// ended resumes at once, then doubles up to `maximum`.
pub fn reconnect_delay(failures: u32, maximum: Duration) -> Duration {
    let maximum = maximum.max(Duration::from_secs(1));
    Duration::from_millis(250_u64 << failures.min(7)).min(maximum)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_origins_and_reconnect_bounds() {
        assert!(parse_origin("https://vpn.example.com:8443").is_ok());
        for invalid in [
            "http://vpn.example.com",
            "https://user@vpn.example.com",
            "https://vpn.example.com/path",
            "https://vpn.example.com/?query",
        ] {
            assert!(parse_origin(invalid).is_err(), "{invalid}");
        }
        assert_eq!(
            reconnect_delay(0, Duration::ZERO),
            Duration::from_millis(250)
        );
        assert_eq!(reconnect_delay(3, Duration::ZERO), Duration::from_secs(1));
        assert_eq!(
            reconnect_delay(100, Duration::from_secs(5)),
            Duration::from_secs(5)
        );
    }

    #[test]
    fn upload_packets_must_match_the_active_lease_source() {
        let mut packet = vec![0_u8; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&20_u16.to_be_bytes());
        packet[12..16].copy_from_slice(&[10, 66, 0, 2]);
        packet[16..20].copy_from_slice(&[198, 51, 100, 1]);
        let lease = |address: &str| Lease {
            address: address.parse().unwrap(),
            gateway: None,
            dns: None,
            mtu: 1400,
            address6: Some("fd66::2/128".parse().unwrap()),
        };

        let full = crate::tunnel::Routing::default();
        assert!(packet_has_source(&packet, &lease("10.66.0.2/32"), &full));
        assert!(!packet_has_source(&packet, &lease("192.0.2.10/32"), &full));
        assert!(!packet_has_source(
            &packet[..10],
            &lease("10.66.0.2/32"),
            &full
        ));

        // IPv6 packets must come from the IPv6 lease.
        let mut ipv6 = vec![0_u8; 40];
        ipv6[0] = 0x60;
        ipv6[6] = 59;
        ipv6[8..24].copy_from_slice(&"fd66::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
        assert!(packet_has_source(&ipv6, &lease("10.66.0.2/32"), &full));
        ipv6[23] = 3;
        assert!(!packet_has_source(&ipv6, &lease("10.66.0.2/32"), &full));

        // A subnet router also carries packets from the networks behind it.
        packet[12..16].copy_from_slice(&[10, 30, 0, 5]);
        let router = crate::tunnel::Routing {
            subnets: vec!["10.30.0.0/24".parse().unwrap()],
            ..crate::tunnel::Routing::default()
        };
        assert!(!packet_has_source(&packet, &lease("10.66.0.2/32"), &full));
        assert!(packet_has_source(&packet, &lease("10.66.0.2/32"), &router));
    }

    #[tokio::test]
    async fn numeric_and_recovered_endpoints_are_strict() {
        let cancellation = CancellationToken::new();
        let tls = crate::tls::config(None, None, true).unwrap();
        let ipv4 = parse_origin("https://192.0.2.1").unwrap();
        assert_eq!(
            resolve_endpoints(
                &ipv4,
                &[],
                &tls,
                crate::fingerprint::Browser::Firefox,
                &cancellation
            )
            .await
            .unwrap(),
            ["192.0.2.1:443".parse().unwrap()]
        );
        let ipv6 = parse_origin("https://[2001:db8::1]:8443").unwrap();
        assert_eq!(
            resolve_endpoints(
                &ipv6,
                &[],
                &tls,
                crate::fingerprint::Browser::Firefox,
                &cancellation
            )
            .await
            .unwrap(),
            ["[2001:db8::1]:8443".parse().unwrap()]
        );
        let named = parse_origin("https://vpn.example.com:443").unwrap();
        assert_eq!(
            restored_endpoints(
                &named,
                vec![
                    "198.51.100.10:443".parse().unwrap(),
                    "198.51.100.10:8443".parse().unwrap(),
                ],
            )
            .unwrap(),
            ["198.51.100.10:443".parse().unwrap()]
        );
        assert!(restored_endpoints(&named, vec!["127.0.0.1:443".parse().unwrap()]).is_err());

        // Per-gateway mapped relays (including non-443 ports and numeric gateways)
        // take precedence over saved journal endpoints during crash recovery.
        let custom_relay: SocketAddr = "198.51.100.10:9443".parse().unwrap();
        let recovered = restored_candidates(
            &[named.clone(), ipv4.clone()],
            &[vec![custom_relay], vec![custom_relay]],
            vec!["203.0.113.5:443".parse().unwrap()],
        )
        .unwrap();
        assert_eq!(recovered.len(), 2);
        assert_eq!(recovered[0].address, custom_relay);
        assert_eq!(recovered[1].address, custom_relay);
    }
}
