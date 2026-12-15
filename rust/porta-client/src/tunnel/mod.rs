mod error;
pub(crate) mod h2;
mod h2_queue;
mod h3;
mod peer;
pub mod ws;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use porta_wire::device_auth::Proof;
use rustls::ClientConfig as RustlsClientConfig;
use tokio::sync::{mpsc, Mutex, Notify};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

pub use error::{AccountDenial, ClientError};
pub use h2::random_h2_chaff as h2_chaff_frame;
pub(crate) use h2::tcp_socket_descriptor;
pub use peer::{direct_summary, DirectPeer};

pub const TUNNEL_PATH: &str = "/v1/tunnel";
/// The app version clients report, so gateways can require a minimum.
pub const HEADER_CLIENT_VERSION: &str = "x-porta-client-version";
pub const MASQUE_PATH: &str = "/.well-known/masque/ip/%2A/%2A/";
pub const MASQUE_AUTH_PATH: &str = "/.well-known/masque/ip/*/*/";

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Transport {
    #[default]
    Auto,
    /// Tries 4-lane HTTP/2 first (avoiding GFW UDP/443 QUIC blackhole delays),
    /// then falls back to `/v1/ws` WebSocket or HTTP/3.
    PreferHttp2,
    Http2,
    Http3,
    /// Browser-impersonated TLS + RFC 6455 WebSocket (`/v1/ws`) for CDN edges
    /// and HTTP/1.1-only networks.
    WebSocket,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::PreferHttp2 => "prefer-h2",
            Self::Http2 => "h2",
            Self::Http3 => "h3",
            Self::WebSocket => "ws",
        }
    }

    pub fn parse_setting(value: &str) -> Result<Self, String> {
        match value.trim() {
            "" | "auto" => Ok(Self::Auto),
            "prefer-h2" | "prefer_h2" => Ok(Self::PreferHttp2),
            "h2" => Ok(Self::Http2),
            "h3" => Ok(Self::Http3),
            "ws" | "websocket" => Ok(Self::WebSocket),
            other => Err(format!(
                "transport must be auto, prefer-h2, h2, h3, or ws (got {other:?})"
            )),
        }
    }
}

impl From<porta_wire::manifest::ManifestTransport> for Transport {
    fn from(value: porta_wire::manifest::ManifestTransport) -> Self {
        use porta_wire::manifest::ManifestTransport;
        match value {
            ManifestTransport::Auto => Self::Auto,
            ManifestTransport::PreferH2 => Self::PreferHttp2,
            ManifestTransport::H3 => Self::Http3,
            ManifestTransport::H2 => Self::Http2,
            ManifestTransport::Ws => Self::WebSocket,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DeliveryMode {
    #[default]
    Unknown,
    Framed,
    Capsule,
    Datagram,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Lease {
    pub address: Ipv4Net,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
    pub mtu: u16,
    /// The device's IPv6 /128 on a dual-stack gateway.
    pub address6: Option<Ipv6Net>,
}

impl Lease {
    /// The IPv6 address the device configures: only when the tunnel MTU
    /// meets the IPv6 minimum, below which operating systems disable IPv6
    /// on the interface. Without it, clients keep IPv6 off the tunnel and
    /// guarded.
    pub fn ipv6(&self) -> Option<Ipv6Net> {
        self.address6
            .filter(|_| usize::from(self.mtu) >= porta_wire::ip::IPV6_MIN_MTU)
    }

    /// Whether `address` is one of the lease's own addresses.
    pub fn owns(&self, address: IpAddr) -> bool {
        match address {
            IpAddr::V4(address) => address == self.address.addr(),
            IpAddr::V6(address) => self.ipv6().is_some_and(|ipv6| ipv6.addr() == address),
        }
    }
}

pub trait ProofProvider: Send + Sync {
    fn proof(&self, method: &str, path: &str) -> Result<Proof, ClientError>;
}

impl<F> ProofProvider for F
where
    F: Fn(&str, &str) -> Result<Proof, ClientError> + Send + Sync,
{
    fn proof(&self, method: &str, path: &str) -> Result<Proof, ClientError> {
        self(method, path)
    }
}

pub trait SocketProtector: Send + Sync {
    fn prepare(&self, descriptor: i64) -> Result<(), ClientError>;
}

#[derive(Clone)]
pub struct ClientConfig {
    pub url: String,
    pub token: String,
    pub transport: Transport,
    pub tls: Arc<RustlsClientConfig>,
    /// Optional TLS `ClientHello` SNI override (RFC 6066 DNS hostname) for SNI
    /// cloaking; the server's X.509 certificate is still verified against `url`.
    pub tls_sni: Option<String>,
    /// Optional custom HTTP/1.1 WebSocket tunnel upgrade path (defaults to `/v1/ws`).
    pub ws_path: Option<String>,
    /// Optional RFC 8484 DNS-over-HTTPS resolver URLs used when `dial_address` is `None`.
    pub doh_urls: Vec<url::Url>,
    /// Optional wire-level TLS/QUIC DPI evasion settings (defaults to all-off,
    /// preserving Porta's exact browser fingerprint).
    pub evasion: porta_wire::evasion::EvasionConfig,
    /// Optional raw RFC 9849 `ECHConfigList` bytes (from `--ech-config`,
    /// profile `ech_config=`, or `ManifestGateway.ech_config`). When set,
    /// takes precedence over DoH `HTTPS` RR discovery whenever `tls_ech` is
    /// not `Off` (or even if supplied explicitly on a gateway).
    pub ech_config: Option<Vec<u8>>,
    pub timeout: Duration,
    pub dial_address: Option<SocketAddr>,
    pub proof: Arc<dyn ProofProvider>,
    pub socket_protector: Option<Arc<dyn SocketProtector>>,
    pub cancellation: CancellationToken,
    /// The browser whose handshakes the connections copy.
    pub browser: crate::fingerprint::Browser,
}

/// Account limits reported by the gateway when the tunnel was established.
/// Usage is a snapshot taken at connection time.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AccountStatus {
    /// Unix time in seconds at which the account expires.
    pub expires_at: Option<i64>,
    pub quota_bytes: Option<u64>,
    pub quota_used_bytes: Option<u64>,
    pub rate_limit_kbps: Option<u32>,
}

impl AccountStatus {
    pub fn is_limited(&self) -> bool {
        self.expires_at.is_some() || self.quota_bytes.is_some() || self.rate_limit_kbps.is_some()
    }
}

pub const HEADER_ACCOUNT_EXPIRES: &str = "x-porta-account-expires";
pub const HEADER_QUOTA_BYTES: &str = "x-porta-quota-bytes";
pub const HEADER_QUOTA_USED_BYTES: &str = "x-porta-quota-used-bytes";
pub const HEADER_RATE_LIMIT_KBPS: &str = "x-porta-rate-limit-kbps";

/// Reads optional account headers; malformed values are ignored because
/// they are informational and never affect tunnel behavior.
pub fn parse_account_status(headers: &http::HeaderMap) -> AccountStatus {
    fn value<T: std::str::FromStr>(headers: &http::HeaderMap, name: &str) -> Option<T> {
        headers.get(name)?.to_str().ok()?.trim().parse().ok()
    }
    AccountStatus {
        expires_at: value(headers, HEADER_ACCOUNT_EXPIRES),
        quota_bytes: value(headers, HEADER_QUOTA_BYTES),
        quota_used_bytes: value(headers, HEADER_QUOTA_USED_BYTES),
        rate_limit_kbps: value(headers, HEADER_RATE_LIMIT_KBPS),
    }
}

/// Destinations the gateway routes through the tunnel and the DNS domains it
/// resolves. No routes means a full tunnel.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Routing {
    pub routes: Vec<Ipv4Net>,
    /// IPv6 split-tunnel prefixes; they apply only with an IPv6 lease.
    pub routes6: Vec<Ipv6Net>,
    /// IPv4 prefixes bypassed outside a full tunnel (`x-porta-exclude-routes`,
    /// `--exclude-route`, `--bypass-china`).
    pub exclude_routes: Vec<Ipv4Net>,
    /// IPv6 prefixes bypassed outside a full tunnel when an IPv6 lease is active.
    pub exclude_routes6: Vec<Ipv6Net>,
    pub dns_domains: Vec<String>,
    /// Networks behind this device that the gateway routes to it, when the
    /// device is a subnet router.
    pub subnets: Vec<Ipv4Net>,
}

impl Routing {
    pub fn is_full_tunnel(&self) -> bool {
        self.routes.is_empty()
    }

    /// Whether `address` lies in a network this device routes for others.
    pub fn serves(&self, address: IpAddr) -> bool {
        match address {
            IpAddr::V4(address) => self.subnets.iter().any(|subnet| subnet.contains(&address)),
            IpAddr::V6(_) => false,
        }
    }

    /// Whether `address` is sent through the tunnel.
    pub fn routes_address(&self, address: Ipv4Addr) -> bool {
        if self.is_full_tunnel() {
            !self
                .exclude_routes
                .iter()
                .any(|route| route.contains(&address))
        } else {
            self.routes.iter().any(|route| route.contains(&address))
        }
    }

    /// Merges client-configured full-tunnel exclusions (`--exclude-route`,
    /// `--bypass-china`) with any exclusions advertised by the gateway.
    pub fn with_exclusions(&self, extra: &[IpNet]) -> Self {
        if !self.is_full_tunnel() || extra.is_empty() {
            return self.clone();
        }
        let mut v4 = self.exclude_routes.clone();
        let mut v6 = self.exclude_routes6.clone();
        for prefix in extra {
            match prefix.trunc() {
                IpNet::V4(net) if net.prefix_len() > 0 => v4.push(net),
                IpNet::V6(net) if net.prefix_len() > 0 => v6.push(net),
                _ => {}
            }
        }
        let mut merged = self.clone();
        merged.exclude_routes = porta_wire::routes::normalize_ipv4_nets(&v4);
        merged.exclude_routes6 = porta_wire::routes::normalize_ipv6_nets(&v6);
        merged
    }

    /// Excluded IPv4 prefixes after punching out `keep` (such as the tunnel's
    /// own IPv4 address and DNS resolver) so essential tunnel endpoints stay
    /// inside the tunnel.
    pub fn effective_exclusions_v4(&self, keep: &[Ipv4Addr]) -> Vec<Ipv4Net> {
        if !self.is_full_tunnel() || self.exclude_routes.is_empty() {
            return Vec::new();
        }
        let keep_nets: Vec<Ipv4Net> = keep
            .iter()
            .filter_map(|addr| Ipv4Net::new(*addr, 32).ok())
            .collect();
        porta_wire::routes::subtract_ipv4_prefixes(&self.exclude_routes, &keep_nets)
    }

    /// Excluded IPv6 prefixes after punching out `keep` (such as the tunnel's
    /// own IPv6 address).
    pub fn effective_exclusions_v6(&self, keep: &[Ipv6Addr]) -> Vec<Ipv6Net> {
        if !self.is_full_tunnel() || self.exclude_routes6.is_empty() {
            return Vec::new();
        }
        let keep_nets: Vec<Ipv6Net> = keep
            .iter()
            .filter_map(|addr| Ipv6Net::new(*addr, 128).ok())
            .collect();
        porta_wire::routes::subtract_ipv6_prefixes(&self.exclude_routes6, &keep_nets)
    }
}

pub const HEADER_ROUTES: &str = "x-porta-routes";
pub const HEADER_EXCLUDE_ROUTES: &str = porta_wire::routes::HEADER_EXCLUDE_ROUTES;
pub const HEADER_SUBNETS: &str = "x-porta-subnets";
const MAX_SUBNETS: usize = 16;
pub const HEADER_DNS_DOMAINS: &str = "x-porta-dns-domains";
const MAX_ROUTES: usize = 64;
const MAX_EXCLUDE_ROUTES: usize = porta_wire::routes::MAX_EXCLUDE_ROUTES;
const MAX_DNS_DOMAINS: usize = 16;

/// Reads split-tunnel routes. A malformed advertisement fails the tunnel
/// rather than silently becoming a full tunnel or dropping routes.
pub fn parse_routing(headers: &http::HeaderMap) -> Result<Routing, ClientError> {
    let text = |name: &str| -> Result<Option<String>, ClientError> {
        headers
            .get(name)
            .map(|value| {
                value
                    .to_str()
                    .map(str::to_owned)
                    .map_err(|_| ClientError::permanent(format!("gateway sent an invalid {name}")))
            })
            .transpose()
    };
    let prefixes = |name: &str| -> Result<Vec<IpNet>, ClientError> {
        let mut prefixes = Vec::new();
        if let Some(value) = text(name)? {
            for item in value
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
            {
                let prefix = item
                    .parse::<IpNet>()
                    .ok()
                    .filter(|prefix| prefix.prefix_len() > 0 && *prefix == prefix.trunc())
                    .ok_or_else(|| {
                        ClientError::permanent(format!("gateway sent an invalid route {item:?}"))
                    })?;
                prefixes.push(prefix);
            }
        }
        Ok(prefixes)
    };
    let mut routes = Vec::new();
    let mut routes6 = Vec::new();
    for route in prefixes(HEADER_ROUTES)? {
        match route {
            IpNet::V4(route) => routes.push(route),
            IpNet::V6(route) => routes6.push(route),
        }
    }
    let subnets = prefixes(HEADER_SUBNETS)?
        .into_iter()
        .map(|subnet| match subnet {
            IpNet::V4(subnet) => Ok(subnet),
            IpNet::V6(subnet) => Err(ClientError::permanent(format!(
                "gateway sent an IPv6 subnet {subnet}; subnet routing is IPv4"
            ))),
        })
        .collect::<Result<Vec<_>, _>>()?;
    if subnets.len() > MAX_SUBNETS {
        return Err(ClientError::permanent("gateway sent too many subnets"));
    }
    let mut dns_domains = Vec::new();
    if let Some(value) = text(HEADER_DNS_DOMAINS)? {
        for item in value
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
        {
            let valid = item.len() <= 253
                && item.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && label
                            .bytes()
                            .all(|value| value.is_ascii_alphanumeric() || value == b'-')
                });
            if !valid {
                return Err(ClientError::permanent(format!(
                    "gateway sent an invalid DNS domain {item:?}"
                )));
            }
            dns_domains.push(item.to_ascii_lowercase());
        }
    }
    if routes.len() + routes6.len() > MAX_ROUTES || dns_domains.len() > MAX_DNS_DOMAINS {
        return Err(ClientError::permanent(
            "gateway sent too many routes or DNS domains",
        ));
    }
    if routes.is_empty() && !dns_domains.is_empty() {
        return Err(ClientError::permanent(
            "gateway sent DNS domains without split routes",
        ));
    }
    if routes.is_empty() && !routes6.is_empty() {
        return Err(ClientError::permanent(
            "gateway sent IPv6 routes without IPv4 split routes",
        ));
    }
    let raw_excluded = prefixes(HEADER_EXCLUDE_ROUTES)?;
    if raw_excluded.len() > MAX_EXCLUDE_ROUTES {
        return Err(ClientError::permanent(
            "gateway sent too many excluded routes",
        ));
    }
    if !routes.is_empty() && !raw_excluded.is_empty() {
        return Err(ClientError::permanent(
            "gateway sent excluded routes with split routes",
        ));
    }
    let mut exclude_routes = Vec::new();
    let mut exclude_routes6 = Vec::new();
    for route in raw_excluded {
        if route.addr().is_unspecified()
            || route.addr().is_loopback()
            || route.addr().is_multicast()
        {
            return Err(ClientError::permanent(format!(
                "gateway sent a non-routable excluded prefix {route}"
            )));
        }
        match route {
            IpNet::V4(v4) => exclude_routes.push(v4),
            IpNet::V6(v6) => {
                if v6.addr().is_unicast_link_local() {
                    return Err(ClientError::permanent(format!(
                        "gateway sent a link-local excluded prefix {v6}"
                    )));
                }
                exclude_routes6.push(v6);
            }
        }
    }
    Ok(Routing {
        routes,
        routes6,
        exclude_routes: porta_wire::routes::normalize_ipv4_nets(&exclude_routes),
        exclude_routes6: porta_wire::routes::normalize_ipv6_nets(&exclude_routes6),
        dns_domains,
        subnets,
    })
}

pub struct Connection {
    pub lease: Lease,
    /// Routes and DNS domains advertised when the tunnel was established.
    pub routing: Routing,
    /// Latest gateway-reported limits; HTTP/2 lanes that reconnect within a
    /// connection update it. Read with [`Connection::account`].
    account: Arc<StdMutex<AccountStatus>>,
    pub remote_address: SocketAddr,
    pub transport: Transport,
    pub delivery_mode: DeliveryMode,
    pub mtu_automatic: bool,
    pub mtu_ceiling: Option<u16>,
    /// Direct paths to other devices, when the gateway coordinates them.
    peers: Option<Arc<peer::Peers>>,
    inner: Arc<ConnectionInner>,
}

/// Transport buffer & queue sizing profile.
///
/// iOS `NEPacketTunnelProvider` extensions are killed by jetsam at a hard 50 MiB
/// RSS ceiling, so iOS uses `CONSTRAINED` windows while desktop/Android use
/// `STANDARD` high-BDP windows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryProfile {
    pub quic_receive_window: u32,
    pub quic_stream_receive_window: u32,
    pub quic_send_window: u64,
    pub quic_datagram_buffer: usize,
    pub udp_socket_buffer: usize,
    pub channel_capacity: usize,
    pub h2_stream_window: u32,
    pub h2_conn_window: u32,
}

impl MemoryProfile {
    pub const STANDARD: Self = Self {
        quic_receive_window: 15 << 20,
        quic_stream_receive_window: 6 << 20,
        quic_send_window: 16 << 20,
        quic_datagram_buffer: 4 << 20,
        udp_socket_buffer: 4 << 20,
        channel_capacity: 256,
        h2_stream_window: 6 << 20,
        h2_conn_window: 15 << 20,
    };

    pub const CONSTRAINED: Self = Self {
        quic_receive_window: 4 << 20,
        quic_stream_receive_window: 2 << 20,
        quic_send_window: 4 << 20,
        quic_datagram_buffer: 512 << 10,
        udp_socket_buffer: 512 << 10,
        channel_capacity: 96,
        h2_stream_window: 1 << 20,
        h2_conn_window: 3 << 20,
    };

    pub const fn current() -> Self {
        if cfg!(target_os = "ios") {
            Self::CONSTRAINED
        } else {
            Self::STANDARD
        }
    }
}

/// Shared adaptive power-saving keepalive state for a live tunnel session.
#[derive(Debug)]
pub(crate) struct PowerSaveState {
    enabled: AtomicBool,
    changed: Notify,
    last_tx_epoch_ms: AtomicU64,
}

impl Default for PowerSaveState {
    fn default() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            changed: Notify::new(),
            last_tx_epoch_ms: AtomicU64::new(epoch_ms_now()),
        }
    }
}

impl PowerSaveState {
    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    pub(crate) fn set(&self, enabled: bool) {
        let prev = self.enabled.swap(enabled, Ordering::AcqRel);
        if prev != enabled {
            self.changed.notify_waiters();
        }
    }

    pub(crate) fn record_tx(&self) {
        self.last_tx_epoch_ms
            .store(epoch_ms_now(), Ordering::Relaxed);
    }

    pub(crate) fn idle_since_tx(&self) -> Duration {
        let last = self.last_tx_epoch_ms.load(Ordering::Relaxed);
        Duration::from_millis(epoch_ms_now().saturating_sub(last))
    }

    pub(crate) fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.changed.notified()
    }
}

fn epoch_ms_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[derive(Clone)]
pub(crate) struct QuicMigrationHandle {
    pub(crate) endpoint: quinn::Endpoint,
    pub(crate) quic: quinn::Connection,
    pub(crate) remote_address: SocketAddr,
}

struct ConnectionInner {
    outbound: mpsc::Sender<Outbound>,
    inbound: Mutex<mpsc::Receiver<Inbound>>,
    failure: Arc<FailureSignal>,
    cancellation: CancellationToken,
    tasks: TaskTracker,
    closed: AtomicBool,
    power_save: Arc<PowerSaveState>,
    quic_migration: Option<QuicMigrationHandle>,
}

struct CancellationGuard {
    cancellation: Option<CancellationToken>,
}

impl CancellationGuard {
    fn new(cancellation: CancellationToken) -> Self {
        Self {
            cancellation: Some(cancellation),
        }
    }

    fn disarm(&mut self) {
        self.cancellation = None;
    }
}

impl Drop for CancellationGuard {
    fn drop(&mut self) {
        if let Some(cancellation) = self.cancellation.take() {
            cancellation.cancel();
        }
    }
}

#[derive(Clone, Debug)]
struct EndpointHealthTracker {
    origin_url: String,
    remote_address: SocketAddr,
    transport: Transport,
    connected_at: std::time::Instant,
}

/// Duration a tunnel session must stay alive before a subsequent drop is
/// treated as a normal network blip rather than a broken/flapping endpoint.
const STABLE_SESSION_WINDOW: Duration = Duration::from_secs(15);

/// Maximum time `Transport::Auto` spends attempting QUIC/HTTP3 before falling
/// back to TCP HTTP/2 or WebSocket when UDP/443 is silently dropped (e.g. GFW
/// or restrictive enterprise Wi-Fi).
const AUTO_H3_MAX_TIMEOUT: Duration = Duration::from_millis(2500);

fn auto_h3_timeout(total: Duration) -> Duration {
    let floor = Duration::from_millis(400).min(total);
    (total / 5).max(floor).min(AUTO_H3_MAX_TIMEOUT).min(total)
}

fn fallback_step_timeout(total: Duration, divisor: u32) -> Duration {
    let floor = Duration::from_millis(400).min(total);
    (total / divisor).max(floor).min(total)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerCloseKind {
    Unexpected,
    Restarting,
    ShuttingDown,
}

#[derive(Default)]
struct FailureSignal {
    failed: AtomicBool,
    error: StdMutex<Option<ClientError>>,
    changed: Notify,
    health: std::sync::OnceLock<EndpointHealthTracker>,
}

impl FailureSignal {
    fn arm_health_tracker(
        &self,
        origin_url: String,
        remote_address: SocketAddr,
        transport: Transport,
    ) {
        let _ = self.health.set(EndpointHealthTracker {
            origin_url,
            remote_address,
            transport,
            connected_at: std::time::Instant::now(),
        });
    }

    fn report_clean_close(&self) {
        if self.failed.load(Ordering::Acquire) {
            return;
        }
        if let Some(tracker) = self.health.get() {
            let age = tracker.connected_at.elapsed();
            if age >= STABLE_SESSION_WINDOW {
                crate::failover::record_endpoint_success(
                    &tracker.origin_url,
                    Some(tracker.remote_address),
                );
            }
            if tracker.transport == Transport::Http3
                && age >= crate::failover::QUIC_BLACKHOLE_SESSION_WINDOW
            {
                crate::failover::clear_quic_blackhole(
                    &tracker.origin_url,
                    Some(tracker.remote_address),
                );
            }
        }
    }

    fn set(&self, error: ClientError) -> bool {
        self.set_with_close(error, PeerCloseKind::Unexpected)
    }

    /// Records an in-place `SIGHUP` gateway restart (`QUIC APPLICATION_CLOSE(0)`
    /// `"gateway restarting"`), waking the session reconnect loop without
    /// penalizing the gateway's circuit breaker or demoting HTTP/3.
    pub(crate) fn set_peer_drain(&self, error: ClientError) -> bool {
        self.set_with_close(error, PeerCloseKind::Restarting)
    }

    /// Records a graceful gateway shutdown (`SIGTERM` `"server shutting down"`
    /// or WebSocket `1000`/`1001` Going Away): keeps HTTP/3 healthy (not a UDP
    /// blackhole), while penalizing this endpoint so multi-gateway clients
    /// fail over immediately to a live peer instead of re-dialing the stopping node.
    pub(crate) fn set_peer_shutdown(&self, error: ClientError) -> bool {
        self.set_with_close(error, PeerCloseKind::ShuttingDown)
    }

    fn set_with_close(&self, error: ClientError, close: PeerCloseKind) -> bool {
        let mut current = self.error.lock().expect("tunnel failure lock poisoned");
        if current.is_some() {
            return false;
        }
        if !matches!(error, ClientError::Closed) {
            if let Some(tracker) = self.health.get() {
                let age = tracker.connected_at.elapsed();
                let graceful_close = !matches!(close, PeerCloseKind::Unexpected);
                if tracker.transport == Transport::Http3 {
                    if !graceful_close && age < crate::failover::QUIC_BLACKHOLE_SESSION_WINDOW {
                        crate::failover::record_quic_blackhole(
                            &tracker.origin_url,
                            Some(tracker.remote_address),
                        );
                    } else if graceful_close
                        && age >= crate::failover::QUIC_BLACKHOLE_SESSION_WINDOW
                    {
                        crate::failover::clear_quic_blackhole(
                            &tracker.origin_url,
                            Some(tracker.remote_address),
                        );
                    }
                }
                if matches!(close, PeerCloseKind::ShuttingDown)
                    || (!graceful_close && age < STABLE_SESSION_WINDOW)
                {
                    crate::failover::record_endpoint_failure(
                        &tracker.origin_url,
                        Some(tracker.remote_address),
                    );
                } else if age >= STABLE_SESSION_WINDOW {
                    crate::failover::record_endpoint_success(
                        &tracker.origin_url,
                        Some(tracker.remote_address),
                    );
                }
            }
        }
        *current = Some(error);
        self.failed.store(true, Ordering::Release);
        drop(current);
        self.changed.notify_waiters();
        true
    }

    fn current(&self) -> Option<ClientError> {
        if !self.failed.load(Ordering::Acquire) {
            return None;
        }
        self.error
            .lock()
            .expect("tunnel failure lock poisoned")
            .clone()
    }

    async fn next(&self, inbound: &mut mpsc::Receiver<Inbound>) -> Result<Inbound, ClientError> {
        if let Some(error) = self.current() {
            if !error.is_retryable() && !matches!(error, ClientError::Closed) {
                return Err(error);
            }
        }
        if let Ok(value) = inbound.try_recv() {
            return Ok(value);
        }
        loop {
            let changed = self.changed.notified();
            if let Some(error) = self.current() {
                if error.is_retryable() || matches!(error, ClientError::Closed) {
                    if let Ok(value) = inbound.try_recv() {
                        return Ok(value);
                    }
                }
                return Err(error);
            }
            tokio::select! {
                biased;
                value = inbound.recv() => {
                    if let Some(error) = self.current() {
                        if !error.is_retryable() && !matches!(error, ClientError::Closed) {
                            return Err(error);
                        }
                    }
                    return value.ok_or_else(|| self.current().unwrap_or(ClientError::Closed));
                }
                _ = changed => {}
            }
        }
    }
}

enum Outbound {
    Packet {
        packet: Bytes,
        result: tokio::sync::oneshot::Sender<Result<(), ClientError>>,
    },
    /// High-throughput fire-and-forget data-plane packet (zero per-packet
    /// `oneshot` allocation and zero writer round-trip wait; fatal transport
    /// errors still propagate through `FailureSignal`).
    PacketNoAck { packet: Bytes },
    Datagram {
        payload: Bytes,
        result: tokio::sync::oneshot::Sender<Result<DatagramSend, ClientError>>,
    },
    Capsule {
        capsule_type: u64,
        value: Bytes,
        result: tokio::sync::oneshot::Sender<Result<(), ClientError>>,
    },
    CapsuleBatch {
        encoded: Bytes,
        result: tokio::sync::oneshot::Sender<Result<(), ClientError>>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DatagramSend {
    Sent,
    TooLarge,
}

/// The addresses an ADDRESS_ASSIGN capsule gives the client.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Assignment {
    ipv4: Ipv4Net,
    ipv6: Option<Ipv6Net>,
}

enum Inbound {
    Packet(Bytes),
    MtuProbe(porta_wire::masque::MtuProbe),
    MtuSelected(Bytes),
    Address(Assignment),
    Peers(Vec<porta_wire::peer::Peer>),
    Failure(ClientError),
}

impl Connection {
    /// Account limits most recently reported by the gateway.
    pub fn account(&self) -> AccountStatus {
        *self.account.lock().expect("tunnel account lock poisoned")
    }

    /// The devices this tunnel reaches directly, as they change; `None`
    /// when the gateway does not coordinate direct paths.
    pub fn direct_peers(&self) -> Option<tokio::sync::watch::Receiver<Vec<DirectPeer>>> {
        self.peers.as_ref().map(|peers| peers.status())
    }

    /// Toggles adaptive mobile power-saving keepalive mode on this connection
    /// (e.g., screen-off, Android Doze, or iOS `NEPacketTunnelProvider.sleep`).
    pub fn set_power_save(&self, enabled: bool) {
        self.inner.power_save.set(enabled);
    }

    /// Returns whether adaptive mobile power-saving keepalive mode is active.
    pub fn is_power_save(&self) -> bool {
        self.inner.power_save.is_enabled()
    }

    /// Attempts live QUIC connection migration onto a freshly bound (and, on
    /// Android, newly protected/bound) UDP socket without tearing down the
    /// tunnel lease or dropping active TCP flows.
    ///
    /// Returns `Err(ClientError::Unavailable)` on non-QUIC transports (HTTP/2,
    /// WebSocket) or `Err(ClientError::Retryable)` if the migrated path fails
    /// liveness validation within the probe deadline, allowing callers to fall
    /// back seamlessly to full reconnect.
    pub async fn migrate_network(
        &self,
        protector: Option<&Arc<dyn SocketProtector>>,
    ) -> Result<(), ClientError> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(ClientError::Closed);
        }
        if let Some(error) = self.inner.failure.current() {
            return Err(error);
        }
        let Some(handle) = self.inner.quic_migration.as_ref() else {
            return Err(ClientError::unavailable(
                "active transport does not support live connection migration",
            ));
        };
        h3::migrate_connection(
            handle,
            &self.inner.outbound,
            &self.inner.failure,
            &self.inner.cancellation,
            protector,
        )
        .await
    }

    pub async fn send(&self, packet: &[u8]) -> Result<(), ClientError> {
        self.send_bytes(Bytes::copy_from_slice(packet)).await
    }

    /// Sends an already-owned IP packet buffer without an extra heap copy.
    pub async fn send_bytes(&self, packet: Bytes) -> Result<(), ClientError> {
        let Some(packet) = self.prepare_outbound_packet(packet)? else {
            return Ok(());
        };
        send_outbound(&self.inner.outbound, &self.inner.failure, |result| {
            Outbound::Packet { packet, result }
        })
        .await
    }

    /// Pipelined data-plane send for TUN pumps: validates the packet inline and
    /// enqueues it onto the bounded outbound channel with **zero `oneshot`
    /// allocation and zero per-packet writer ACK stall**. Fatal transport errors
    /// propagate via `FailureSignal`.
    pub async fn send_bytes_pipelined(&self, packet: Bytes) -> Result<(), ClientError> {
        let Some(packet) = self.prepare_outbound_packet(packet)? else {
            return Ok(());
        };
        if self
            .inner
            .outbound
            .send(Outbound::PacketNoAck { packet })
            .await
            .is_err()
        {
            return Err(self.inner.failure.current().unwrap_or(ClientError::Closed));
        }
        Ok(())
    }

    fn prepare_outbound_packet(&self, packet: Bytes) -> Result<Option<Bytes>, ClientError> {
        if self.inner.closed.load(Ordering::Acquire) {
            return Err(ClientError::Closed);
        }
        if let Some(error) = self.inner.failure.current() {
            return Err(error);
        }
        if packet.len() > usize::from(self.lease.mtu) {
            return Err(ClientError::permanent(format!(
                "packet length {} exceeds tunnel MTU {}",
                packet.len(),
                self.lease.mtu
            )));
        }
        let info = porta_wire::ip::parse_ip(&packet)
            .map_err(|error| ClientError::permanent(error.to_string()))?;
        if !self.lease.owns(info.source) && !self.routing.serves(info.source) {
            return Err(ClientError::permanent(format!(
                "packet source {} does not match lease {}",
                info.source, self.lease.address
            )));
        }
        self.inner.power_save.record_tx();
        if let Some(peers) = &self.peers {
            if self.lease.owns(info.source) && peers.send(info.destination, &packet) {
                return Ok(None);
            }
        }
        Ok(Some(packet))
    }

    /// Non-blocking drain of the next already-queued inbound IP packet, for
    /// batch FFI consumers (such as Apple `porta_receive_batch`).
    pub fn try_receive(&self) -> Option<Result<Bytes, ClientError>> {
        let mut inbound = self.inner.inbound.try_lock().ok()?;
        loop {
            match inbound.try_recv() {
                Ok(Inbound::Packet(packet)) => {
                    if packet.len() > usize::from(self.lease.mtu) {
                        continue;
                    }
                    let Ok(info) = porta_wire::ip::parse_ip(&packet) else {
                        continue;
                    };
                    if self.lease.owns(info.destination) || self.routing.serves(info.destination) {
                        return Some(Ok(packet));
                    }
                }
                Ok(Inbound::Peers(listed)) => {
                    if let Some(peers) = &self.peers {
                        peers.update(listed);
                    }
                }
                Ok(Inbound::Failure(error)) => return Some(Err(error)),
                Ok(_) => {}
                Err(_) => return self.inner.failure.current().map(Err),
            }
        }
    }

    pub async fn receive(&self) -> Result<Bytes, ClientError> {
        let mut inbound = tokio::select! {
            biased;
            guard = self.inner.inbound.lock() => guard,
            _ = self.inner.cancellation.cancelled() => {
                return Err(self.inner.failure.current().unwrap_or(ClientError::Closed));
            }
        };
        loop {
            let item = tokio::select! {
                biased;
                next = self.inner.failure.next(&mut inbound) => next?,
                _ = self.inner.cancellation.cancelled() => {
                    if let Some(error) = self.inner.failure.current() {
                        if !error.is_retryable() && !matches!(error, ClientError::Closed) {
                            return Err(error);
                        }
                    }
                    match inbound.try_recv() {
                        Ok(item) => item,
                        Err(_) => {
                            return Err(self.inner.failure.current().unwrap_or(ClientError::Closed));
                        }
                    }
                }
            };
            match item {
                Inbound::Packet(packet) => {
                    if packet.len() > usize::from(self.lease.mtu) {
                        continue;
                    }
                    let Ok(info) = porta_wire::ip::parse_ip(&packet) else {
                        continue;
                    };
                    if self.lease.owns(info.destination) || self.routing.serves(info.destination) {
                        return Ok(packet);
                    }
                }
                Inbound::Peers(listed) => {
                    if let Some(peers) = &self.peers {
                        peers.update(listed);
                    }
                }
                Inbound::Failure(error) => return Err(error),
                _ => {}
            }
        }
    }

    pub async fn close(&self) {
        self.inner.failure.report_clean_close();
        let _ = self.inner.failure.set(ClientError::Closed);
        if !self.inner.closed.swap(true, Ordering::AcqRel) {
            self.inner.cancellation.cancel();
            self.inner.tasks.close();
        }
        self.inner.tasks.wait().await;
    }
}

impl Drop for ConnectionInner {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

/// Sends device key evidence to the gateway, which records the device as
/// hardware-protected when the evidence holds.
pub async fn attest(
    config: &ClientConfig,
    request: &porta_wire::attestation::AttestationRequest,
) -> Result<porta_wire::attestation::AttestationResult, ClientError> {
    let body = serde_json::to_vec(request).map_err(ClientError::permanent)?;
    let answer = h2::post_signed(config, porta_wire::attestation::ATTESTATION_PATH, body).await?;
    serde_json::from_slice(&answer)
        .map_err(|_| ClientError::permanent("the gateway's attestation answer is malformed"))
}

/// Asks the gateway for a TPM credential challenge for this device key.
pub async fn tpm_challenge(
    config: &ClientConfig,
    request: &porta_wire::attestation::TpmChallengeRequest,
) -> Result<porta_wire::attestation::TpmChallenge, ClientError> {
    let body = serde_json::to_vec(request).map_err(ClientError::permanent)?;
    let answer = h2::post_signed(
        config,
        porta_wire::attestation::ATTESTATION_CHALLENGE_PATH,
        body,
    )
    .await?;
    serde_json::from_slice(&answer)
        .map_err(|_| ClientError::permanent("the gateway's challenge is malformed"))
}

/// Validates and normalizes client-side `--exclude-route` / `exclude=` CIDRs
/// and expands Mainland China domestic supernets when `bypass_china` is set.
pub fn expand_client_exclude_routes(
    raw_cidrs: &[String],
    bypass_china: bool,
) -> Result<Vec<ipnet::IpNet>, String> {
    expand_client_exclude_routes_with_extras(raw_cidrs, &[], bypass_china)
}

/// Validates and normalizes client-side `raw_cidrs`, merges any pre-resolved
/// host prefixes (`extra_nets`, such as resolved `exclude_domains` IPs), and
/// optionally expands Mainland China domestic supernets.
pub fn expand_client_exclude_routes_with_extras(
    raw_cidrs: &[String],
    extra_nets: &[ipnet::IpNet],
    bypass_china: bool,
) -> Result<Vec<ipnet::IpNet>, String> {
    let mut parsed = Vec::with_capacity(raw_cidrs.len() + extra_nets.len());
    for item in raw_cidrs {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let net: ipnet::IpNet = trimmed
            .parse()
            .map_err(|_| format!("invalid excluded route CIDR {trimmed:?}"))?;
        parsed.push(net);
    }
    parsed.extend_from_slice(extra_nets);
    expand_client_exclude_ipnets(&parsed, bypass_china)
}

/// Best-effort concurrent DNS resolution for user-configured `exclude_domains`,
/// converting every routable unicast IPv4/IPv6 answer into a `/32` or `/128`
/// host bypass prefix. Unresolvable domains are skipped without failing setup.
pub async fn resolve_exclude_domain_routes(
    domains: &[String],
    timeout: Duration,
) -> Vec<ipnet::IpNet> {
    if domains.is_empty() {
        return Vec::new();
    }
    let mut tasks = tokio::task::JoinSet::new();
    for raw in domains
        .iter()
        .take(porta_wire::profile::MAX_PROFILE_EXCLUDE_DOMAINS)
    {
        let Some(domain) = porta_wire::profile::normalize_exclude_domain(raw) else {
            continue;
        };
        tasks.spawn(async move {
            let mut resolved = Vec::new();
            if let Ok(Ok(addrs)) =
                tokio::time::timeout(timeout, tokio::net::lookup_host((domain.as_str(), 443))).await
            {
                for addr in addrs {
                    let ip = match addr.ip() {
                        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
                        ip => ip,
                    };
                    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
                        continue;
                    }
                    match ip {
                        IpAddr::V4(v4) => {
                            if let Ok(net) = ipnet::Ipv4Net::new(v4, 32) {
                                resolved.push(ipnet::IpNet::V4(net));
                            }
                        }
                        IpAddr::V6(v6) => {
                            if !v6.is_unicast_link_local() {
                                if let Ok(net) = ipnet::Ipv6Net::new(v6, 128) {
                                    resolved.push(ipnet::IpNet::V6(net));
                                }
                            }
                        }
                    }
                }
            }
            resolved
        });
    }
    let mut out = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        if let Ok(nets) = joined {
            out.extend(nets);
        }
    }
    porta_wire::routes::normalize_ip_nets(&out)
}

/// Validates pre-parsed `IpNet` exclusions and optionally merges Mainland
/// China domestic IPv4/IPv6 supernets.
pub fn expand_client_exclude_ipnets(
    raw: &[ipnet::IpNet],
    bypass_china: bool,
) -> Result<Vec<ipnet::IpNet>, String> {
    let mut routes = Vec::with_capacity(raw.len());
    for route in raw {
        let normalized = route.trunc();
        if normalized.prefix_len() == 0 {
            return Err(format!(
                "excluded route {normalized} excludes the entire address family"
            ));
        }
        if normalized.addr().is_unspecified()
            || normalized.addr().is_loopback()
            || normalized.addr().is_multicast()
        {
            return Err(format!(
                "excluded route {normalized} is not a routable unicast prefix"
            ));
        }
        if let ipnet::IpNet::V6(v6) = normalized {
            if v6.addr().is_unicast_link_local() {
                return Err(format!(
                    "excluded route {normalized} is not a routable unicast prefix"
                ));
            }
        }
        routes.push(normalized);
    }
    if bypass_china {
        routes.extend(porta_wire::routes::china_domestic_cidrs());
    }
    let normalized = porta_wire::routes::normalize_ip_nets(&routes);
    if normalized.len() > porta_wire::routes::MAX_EXCLUDE_ROUTES {
        return Err(format!(
            "at most {} excluded prefixes are supported",
            porta_wire::routes::MAX_EXCLUDE_ROUTES
        ));
    }
    Ok(normalized)
}

/// Parses where to dial instead of the gateway's resolved address, such as
/// a relay that forwards TCP and UDP to the gateway unchanged: `IP:PORT`,
/// `[IPv6]:PORT`, or a bare IP that uses `default_port`. The URL, TLS name
/// and certificate stay the gateway's.
pub fn parse_dial_address(value: &str, default_port: u16) -> Result<SocketAddr, String> {
    let value = value.trim();
    let address = value
        .parse::<SocketAddr>()
        .or_else(|_| {
            value
                .parse::<IpAddr>()
                .map(|ip| SocketAddr::new(ip, default_port))
        })
        .map_err(|_| format!("{value:?} is not an IP address with an optional port"))?;
    let ip = match address.ip() {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
        ip => ip,
    };
    if ip.is_unspecified() || ip.is_multicast() || ip == IpAddr::V4(Ipv4Addr::BROADCAST) {
        return Err(format!("{value:?} is not a unicast address"));
    }
    if address.port() == 0 {
        return Err(format!("{value:?} has no port"));
    }
    Ok(SocketAddr::new(ip, address.port()))
}

/// Measures how long the gateway at `url` takes to accept a connection at
/// `address`, shaping the connection as `browser`'s; see [`h2::measure`].
pub async fn measure(
    url: &url::Url,
    address: SocketAddr,
    tls: &Arc<RustlsClientConfig>,
    browser: crate::fingerprint::Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    timeout: Duration,
    cancellation: &CancellationToken,
) -> Option<Duration> {
    measure_with_sni(
        url,
        address,
        tls,
        None,
        browser,
        protector,
        timeout,
        cancellation,
    )
    .await
}

/// Like [`measure`], with an optional TLS `ClientHello` SNI override `tls_sni`
/// so pre-connect latency probes match tunnel SNI cloaking.
#[allow(clippy::too_many_arguments)]
pub async fn measure_with_sni(
    url: &url::Url,
    address: SocketAddr,
    tls: &Arc<RustlsClientConfig>,
    tls_sni: Option<&str>,
    browser: crate::fingerprint::Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    timeout: Duration,
    cancellation: &CancellationToken,
) -> Option<Duration> {
    measure_with_sni_and_evasion(
        url,
        address,
        tls,
        tls_sni,
        porta_wire::evasion::EvasionConfig::default(),
        None,
        &[],
        browser,
        protector,
        timeout,
        cancellation,
    )
    .await
}

/// Like [`measure_with_sni`], applying wire-level TLS evasion (`evasion`) and
/// optional ECH (`ech_config` / `doh_urls`) so pre-connect probes match tunnel
/// ClientHello shaping, fragmentation, and ECH policy.
#[allow(clippy::too_many_arguments)]
pub async fn measure_with_sni_and_evasion(
    url: &url::Url,
    address: SocketAddr,
    tls: &Arc<RustlsClientConfig>,
    tls_sni: Option<&str>,
    evasion: porta_wire::evasion::EvasionConfig,
    ech_config: Option<&[u8]>,
    doh_urls: &[url::Url],
    browser: crate::fingerprint::Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    timeout: Duration,
    cancellation: &CancellationToken,
) -> Option<Duration> {
    h2::measure(
        url,
        address,
        tls,
        tls_sni,
        evasion,
        ech_config,
        doh_urls,
        browser,
        protector,
        timeout,
        cancellation,
    )
    .await
}

/// Like [`measure_with_sni`], but requires the TLS 1.3 handshake and X.509 /
/// thumbprint verification to succeed before returning `Some(latency)`.
#[allow(clippy::too_many_arguments)]
pub async fn measure_verified_tls_with_sni(
    url: &url::Url,
    address: SocketAddr,
    tls: &Arc<RustlsClientConfig>,
    tls_sni: Option<&str>,
    browser: crate::fingerprint::Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    timeout: Duration,
    cancellation: &CancellationToken,
) -> Option<Duration> {
    h2::measure_verified_tls(
        url,
        address,
        tls,
        tls_sni,
        porta_wire::evasion::EvasionConfig::default(),
        None,
        &[],
        browser,
        protector,
        timeout,
        cancellation,
    )
    .await
}

/// Measures a verified TLS/QUIC handshake appropriate for `transport`: QUIC
/// (`h3`) for explicit HTTP/3 targets, and TCP TLS 1.3 otherwise.
#[allow(clippy::too_many_arguments)]
pub async fn measure_verified_endpoint_rtt(
    transport: Transport,
    url: &url::Url,
    address: SocketAddr,
    tls: &Arc<RustlsClientConfig>,
    tls_sni: Option<&str>,
    evasion: porta_wire::evasion::EvasionConfig,
    ech_config: Option<&[u8]>,
    doh_urls: &[url::Url],
    browser: crate::fingerprint::Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    timeout: Duration,
    cancellation: &CancellationToken,
) -> Option<Duration> {
    if transport == Transport::Http3 {
        h3::measure_verified_quic(
            url,
            address,
            tls,
            tls_sni,
            evasion,
            ech_config,
            doh_urls,
            browser,
            protector,
            timeout,
            cancellation,
        )
        .await
    } else {
        h2::measure_verified_tls(
            url,
            address,
            tls,
            tls_sni,
            evasion,
            ech_config,
            doh_urls,
            browser,
            protector,
            timeout,
            cancellation,
        )
        .await
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn resolve_ech_config_bytes(
    evasion: porta_wire::evasion::EvasionConfig,
    explicit_ech: Option<&[u8]>,
    host: &str,
    doh_urls: &[url::Url],
    doh_tls: Option<&Arc<rustls::ClientConfig>>,
    browser: crate::fingerprint::Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    cancellation: &CancellationToken,
) -> Result<Option<Vec<u8>>, ClientError> {
    if evasion.tls_ech == porta_wire::evasion::TlsEchMode::Off {
        return Ok(None);
    }
    let clean_host = host.trim().trim_end_matches('.').trim_matches(['[', ']']);
    if let Some(bytes) = explicit_ech.filter(|b| !b.is_empty()) {
        if !porta_wire::evasion::valid_ech_config_list_bytes(bytes) {
            return Err(ClientError::permanent(
                "configured TLS ECHConfigList bytes are malformed",
            ));
        }
        return Ok(Some(bytes.to_vec()));
    }
    match evasion.tls_ech {
        porta_wire::evasion::TlsEchMode::Off => Ok(None),
        porta_wire::evasion::TlsEchMode::Auto | porta_wire::evasion::TlsEchMode::Require => {
            if clean_host.is_empty() || clean_host.parse::<std::net::IpAddr>().is_ok() {
                if evasion.tls_ech == porta_wire::evasion::TlsEchMode::Require {
                    return Err(ClientError::permanent(
                        "TLS ECH requires a DNS hostname or explicit --ech-config",
                    ));
                }
                crate::evasion::record_ech_fallback();
                return Ok(None);
            }
            let default_tls;
            let effective_doh_tls = match doh_tls {
                Some(cfg) => cfg,
                None => {
                    default_tls = crate::doh::default_doh_tls()?;
                    &default_tls
                }
            };
            match crate::doh::resolve_ech_config_with_protector(
                doh_urls,
                clean_host,
                effective_doh_tls,
                browser,
                protector,
                cancellation,
            )
            .await
            {
                Ok(Some(bytes)) => Ok(Some(bytes)),
                Ok(None) => {
                    if evasion.tls_ech == porta_wire::evasion::TlsEchMode::Require {
                        Err(ClientError::permanent(format!(
                            "TLS ECH is required for {clean_host}, but no HTTPS RR ECHConfigList was found and no --ech-config was supplied"
                        )))
                    } else {
                        crate::evasion::record_ech_fallback();
                        Ok(None)
                    }
                }
                Err(ClientError::Closed) => Err(ClientError::Closed),
                Err(err) => {
                    if evasion.tls_ech == porta_wire::evasion::TlsEchMode::Require {
                        Err(ClientError::unavailable(format!(
                            "TLS ECH discovery failed for {clean_host}: {err}"
                        )))
                    } else {
                        crate::evasion::record_ech_fallback();
                        Ok(None)
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_tls_and_sni_with_ech(
    base_tls: &RustlsClientConfig,
    browser: crate::fingerprint::Browser,
    quic: bool,
    http1_only: bool,
    url_host: &str,
    tls_sni: Option<&str>,
    evasion: porta_wire::evasion::EvasionConfig,
    ech_config: Option<&[u8]>,
) -> Result<(RustlsClientConfig, String), ClientError> {
    evasion
        .validate()
        .map_err(|err| ClientError::permanent(err.to_string()))?;
    let clean_host = url_host.trim().trim_matches(['[', ']']);
    if let Some(ech_bytes) = ech_config.filter(|b| !b.is_empty()) {
        // ECH encrypts the real origin hostname inside ClientHelloInner while
        // advertising the ECHConfig public_name on the outer ClientHello, so
        // SNI cloaking / omit / trailing-dot mutations are suppressed on the
        // ECH handshake to preserve HPKE transcript integrity.
        let ech_evasion = porta_wire::evasion::EvasionConfig {
            tls_sni_mode: porta_wire::evasion::TlsSniMode::Normal,
            tls_padding: 0,
            ..evasion
        };
        let base_browser = if http1_only {
            browser.tls_http1_with_evasion(base_tls, ech_evasion)
        } else {
            browser.tls_with_evasion(base_tls, quic, ech_evasion)
        };
        match crate::tls::apply_ech_config(&base_browser, ech_bytes) {
            Ok(ech_tls) => {
                crate::evasion::record_ech_handshake();
                return Ok((ech_tls, clean_host.to_owned()));
            }
            Err(err) => {
                if evasion.tls_ech == porta_wire::evasion::TlsEchMode::Require {
                    return Err(ClientError::permanent(err.to_string()));
                }
                crate::evasion::record_ech_fallback();
            }
        }
    }
    let mut tls = if http1_only {
        browser.tls_http1_with_evasion(base_tls, evasion)
    } else {
        browser.tls_with_evasion(base_tls, quic, evasion)
    };
    let resolved_sni = if let Some(raw_sni) = tls_sni.map(str::trim).filter(|s| !s.is_empty()) {
        let normalized_sni = raw_sni.to_ascii_lowercase();
        if !porta_wire::manifest::valid_tls_sni_host(&normalized_sni) {
            return Err(ClientError::permanent(format!(
                "TLS SNI override {raw_sni:?} must be a valid DNS hostname"
            )));
        }
        crate::tls::override_verify_hostname(&mut tls, clean_host)
            .map_err(|err| ClientError::permanent(err.to_string()))?;
        normalized_sni
    } else {
        clean_host.to_owned()
    };
    if evasion.tls_sni_mode == porta_wire::evasion::TlsSniMode::HexPunycode
        && porta_wire::evasion::encode_hex_punycode_sni(&resolved_sni).is_none()
    {
        return Err(ClientError::permanent(format!(
            "TLS SNI hostname {resolved_sni:?} cannot be encoded as Hex-Punycode (must be an ASCII DNS hostname of at most 110 bytes)"
        )));
    }
    Ok((tls, resolved_sni))
}

/// Checks that the gateway at `url` answers with a certificate `tls`
/// trusts, as it does once a captive network lets it through. It neither
/// authenticates nor opens a tunnel.
pub async fn probe(
    url: &str,
    tls: &Arc<RustlsClientConfig>,
    browser: crate::fingerprint::Browser,
    timeout: Duration,
    cancellation: &CancellationToken,
) -> Result<(), ClientError> {
    probe_with_options(url, tls, None, None, browser, timeout, cancellation).await
}

/// Like [`probe`], supporting an optional TLS `ClientHello` SNI override
/// (`tls_sni`) and anti-poisoning encrypted DoH resolvers (`doh_urls`).
pub async fn probe_with_options(
    url: &str,
    tls: &Arc<RustlsClientConfig>,
    tls_sni: Option<&str>,
    doh_urls: Option<&[url::Url]>,
    browser: crate::fingerprint::Browser,
    timeout: Duration,
    cancellation: &CancellationToken,
) -> Result<(), ClientError> {
    probe_with_dial_and_options(
        url,
        tls,
        tls_sni,
        &[],
        doh_urls,
        browser,
        timeout,
        cancellation,
    )
    .await
}

/// Like [`probe_with_options`], also accepting pinned clean-IP / BGP-relay
/// `dial_addresses` (with NAT64 synthesis and multi-IP TLS fallback) before
/// falling back to DoH or system DNS.
#[allow(clippy::too_many_arguments)]
pub async fn probe_with_dial_and_options(
    url: &str,
    tls: &Arc<RustlsClientConfig>,
    tls_sni: Option<&str>,
    dial_addresses: &[SocketAddr],
    doh_urls: Option<&[url::Url]>,
    browser: crate::fingerprint::Browser,
    timeout: Duration,
    cancellation: &CancellationToken,
) -> Result<(), ClientError> {
    probe_with_dial_options_and_evasion(
        url,
        tls,
        tls_sni,
        dial_addresses,
        doh_urls,
        porta_wire::evasion::EvasionConfig::default(),
        None,
        browser,
        timeout,
        cancellation,
    )
    .await
}

/// Like [`probe_with_dial_and_options`], applying wire-level TLS evasion
/// settings (`evasion`) and optional ECH configuration (`ech_config`).
#[allow(clippy::too_many_arguments)]
pub async fn probe_with_dial_options_and_evasion(
    url: &str,
    tls: &Arc<RustlsClientConfig>,
    tls_sni: Option<&str>,
    dial_addresses: &[SocketAddr],
    doh_urls: Option<&[url::Url]>,
    evasion: porta_wire::evasion::EvasionConfig,
    ech_config: Option<&[u8]>,
    browser: crate::fingerprint::Browser,
    timeout: Duration,
    cancellation: &CancellationToken,
) -> Result<(), ClientError> {
    let url = url::Url::parse(url).map_err(ClientError::permanent)?;
    if url.scheme() != "https" {
        return Err(ClientError::permanent("gateway URL must use https"));
    }
    tokio::time::timeout(
        timeout,
        h2::probe(
            &url,
            tls,
            tls_sni,
            dial_addresses,
            doh_urls,
            evasion,
            ech_config,
            browser,
            cancellation,
        ),
    )
    .await
    .unwrap_or_else(|_| {
        Err(ClientError::unavailable(
            "the gateway did not answer in time",
        ))
    })
}

pub async fn connect(config: ClientConfig) -> Result<Connection, ClientError> {
    if config.url.is_empty() || config.token.is_empty() {
        return Err(ClientError::permanent("gateway URL and token are required"));
    }
    config
        .evasion
        .validate()
        .map_err(|err| ClientError::permanent(err.to_string()))?;
    if let Some(address) = config.dial_address {
        if address.port() == 0 || address.ip().is_unspecified() || address.ip().is_multicast() {
            return Err(ClientError::permanent(
                "dial address must be a numeric unicast IP and port",
            ));
        }
    }
    let mut config = config;
    if config.timeout.is_zero() {
        config.timeout = Duration::from_secs(15);
    }
    let origin_url = config.url.clone();
    let dial_address = config.dial_address;
    let rescue_template = config.clone();

    let mut result = connect_transport_cascade(config).await;
    if let Err(ref first_err) = result {
        if !rescue_template.cancellation.is_cancelled()
            && rescue_template.doh_urls.is_empty()
            && (first_err.is_transport_unavailable() || first_err.is_intercepted())
        {
            if let Ok(parsed_url) = url::Url::parse(&origin_url) {
                let host = parsed_url
                    .host_str()
                    .unwrap_or_default()
                    .trim_matches(['[', ']']);
                let port = parsed_url.port_or_known_default().unwrap_or(443);
                if !host.is_empty()
                    && host.parse::<IpAddr>().is_err()
                    && !crate::doh::is_local_or_reserved_domain(host)
                    && dial_address
                        .is_none_or(|addr| crate::doh::was_resolved_by_system_dns(host, addr.ip()))
                {
                    if let Ok(rescued_addrs) = crate::doh::rescue_host_via_doh_with_protector(
                        &[],
                        None,
                        host,
                        port,
                        rescue_template.browser,
                        rescue_template.socket_protector.as_ref(),
                        &rescue_template.cancellation,
                    )
                    .await
                    {
                        let builtin_doh = crate::doh::builtin_doh_urls();
                        for candidate_addr in rescued_addrs
                            .into_iter()
                            .filter(|addr| Some(*addr) != dial_address)
                            .take(2)
                        {
                            let mut retry_cfg = rescue_template.clone();
                            retry_cfg.dial_address = Some(candidate_addr);
                            retry_cfg.doh_urls = builtin_doh.clone();
                            match connect_transport_cascade(retry_cfg).await {
                                Ok(conn) => {
                                    result = Ok(conn);
                                    break;
                                }
                                Err(ClientError::Closed) => {
                                    result = Err(ClientError::Closed);
                                    break;
                                }
                                Err(retry_err) => {
                                    let permanent = retry_err.is_permanent();
                                    result = Err(retry_err);
                                    if permanent {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    match result {
        Ok(connection) => {
            crate::failover::record_verified_endpoint(&origin_url, connection.remote_address);
            connection.inner.failure.arm_health_tracker(
                origin_url,
                connection.remote_address,
                connection.transport,
            );
            Ok(connection)
        }
        Err(error) => {
            if !error.is_permanent()
                && !matches!(error, ClientError::Closed | ClientError::Intercepted(_))
            {
                crate::failover::record_endpoint_failure(&origin_url, dial_address);
            }
            Err(error)
        }
    }
}

async fn connect_transport_cascade(mut config: ClientConfig) -> Result<Connection, ClientError> {
    let origin_url = config.url.clone();
    let dial_address = config.dial_address;
    let total_timeout = config.timeout;
    let effective_transport = if config.transport == Transport::Auto
        && crate::failover::is_quic_demoted(&origin_url, dial_address)
    {
        Transport::PreferHttp2
    } else {
        config.transport
    };

    match effective_transport {
        Transport::Http3 => h3::connect(config).await,
        Transport::Http2 => h2::connect(config).await,
        Transport::WebSocket => ws::connect(config).await,
        Transport::Auto => {
            let started = std::time::Instant::now();
            let mut h3_cfg = config.clone();
            h3_cfg.timeout = auto_h3_timeout(total_timeout);
            match h3::connect(h3_cfg).await {
                Ok(connection) => Ok(connection),
                Err(error) if error.is_transport_unavailable() => {
                    let mut h2_cfg = config.clone();
                    h2_cfg.timeout = fallback_step_timeout(total_timeout, 2);
                    match h2::connect(h2_cfg).await {
                        Ok(connection) => Ok(connection),
                        Err(h2_err) if h2_err.is_transport_unavailable() => {
                            let remaining = total_timeout.saturating_sub(started.elapsed());
                            config.timeout = remaining.max(fallback_step_timeout(total_timeout, 3));
                            ws::connect(config).await
                        }
                        Err(h2_err) => Err(h2_err),
                    }
                }
                Err(error) => Err(error),
            }
        }
        Transport::PreferHttp2 => {
            let started = std::time::Instant::now();
            let mut h2_cfg = config.clone();
            h2_cfg.timeout = fallback_step_timeout(total_timeout, 2);
            match h2::connect(h2_cfg).await {
                Ok(connection) => Ok(connection),
                Err(h2_err) if h2_err.is_transport_unavailable() => {
                    let mut ws_cfg = config.clone();
                    ws_cfg.timeout = fallback_step_timeout(total_timeout, 2);
                    match ws::connect(ws_cfg).await {
                        Ok(connection) => Ok(connection),
                        Err(ws_err) if ws_err.is_transport_unavailable() => {
                            let remaining = total_timeout.saturating_sub(started.elapsed());
                            config.timeout = remaining.max(auto_h3_timeout(total_timeout));
                            h3::connect(config).await
                        }
                        Err(ws_err) => Err(ws_err),
                    }
                }
                Err(h2_err) => Err(h2_err),
            }
        }
    }
}

async fn send_outbound<T>(
    sender: &mpsc::Sender<Outbound>,
    failure: &FailureSignal,
    build: impl FnOnce(tokio::sync::oneshot::Sender<Result<T, ClientError>>) -> Outbound,
) -> Result<T, ClientError> {
    if let Some(error) = failure.current() {
        return Err(error);
    }
    let (result_tx, result_rx) = tokio::sync::oneshot::channel();
    if sender.send(build(result_tx)).await.is_err() {
        return Err(failure.current().unwrap_or(ClientError::Closed));
    }
    match result_rx.await {
        Ok(Ok(result)) => Ok(result),
        Ok(Err(error)) => Err(failure.current().unwrap_or(error)),
        Err(_) => Err(failure.current().unwrap_or(ClientError::Closed)),
    }
}

/// Response header explaining why a gateway refused valid credentials.
pub const REASON_HEADER: &str = "x-porta-reason";

/// Returns the account denial a refused tunnel request reports, so users
/// learn why access ended rather than only an HTTP status.
fn account_denial(status: http::StatusCode, reason: Option<&str>) -> Option<ClientError> {
    (status == http::StatusCode::FORBIDDEN)
        .then(|| reason.and_then(AccountDenial::from_reason))
        .flatten()
        .map(ClientError::Denied)
}

fn valid_unicast6(address: std::net::Ipv6Addr) -> bool {
    !address.is_unspecified()
        && !address.is_loopback()
        && !address.is_multicast()
        && !address.is_unicast_link_local()
        && address.to_ipv4_mapped().is_none()
}

fn valid_unicast(address: Ipv4Addr) -> bool {
    !address.is_unspecified()
        && !address.is_loopback()
        && !address.is_link_local()
        && !address.is_multicast()
        && address != Ipv4Addr::BROADCAST
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dial_addresses_are_unicast_ips_with_ports() {
        let origin = "https://sighup-drain-test.example.net:443";
        let remote: SocketAddr = "198.51.100.77:443".parse().unwrap();
        let signal = FailureSignal::default();
        signal.arm_health_tracker(origin.to_owned(), remote, Transport::Http3);
        assert!(signal.set_peer_drain(ClientError::retryable("gateway restarting")));
        assert!(!crate::failover::is_quic_demoted(origin, Some(remote)));
        assert_eq!(
            crate::failover::endpoint_penalty(origin, remote),
            Duration::ZERO
        );

        let shutdown_origin = "https://sigterm-shutdown-test.example.net:443";
        let shutdown_remote: SocketAddr = "198.51.100.78:443".parse().unwrap();
        let shutdown_signal = FailureSignal::default();
        shutdown_signal.arm_health_tracker(
            shutdown_origin.to_owned(),
            shutdown_remote,
            Transport::Http3,
        );
        assert!(shutdown_signal.set_peer_shutdown(ClientError::retryable("server shutting down")));
        assert!(!crate::failover::is_quic_demoted(
            shutdown_origin,
            Some(shutdown_remote)
        ));
        assert!(
            crate::failover::endpoint_penalty(shutdown_origin, shutdown_remote) > Duration::ZERO
        );

        assert_eq!(
            parse_dial_address("203.0.113.7:9443", 8443).unwrap(),
            "203.0.113.7:9443".parse().unwrap()
        );
        assert_eq!(
            parse_dial_address(" 203.0.113.7 ", 8443).unwrap(),
            "203.0.113.7:8443".parse().unwrap()
        );
        assert_eq!(
            parse_dial_address("[2001:db8::7]:443", 8443).unwrap(),
            "[2001:db8::7]:443".parse().unwrap()
        );
        assert_eq!(
            parse_dial_address("[::ffff:203.0.113.7]:443", 8443).unwrap(),
            "203.0.113.7:443".parse().unwrap()
        );
        for invalid in [
            "",
            "relay.example.com:443",
            "0.0.0.0:443",
            "224.0.0.1:443",
            "255.255.255.255:443",
            "203.0.113.7:0",
            "203.0.113.7:99999",
        ] {
            assert!(parse_dial_address(invalid, 8443).is_err(), "{invalid}");
        }
    }

    #[tokio::test]
    async fn repeated_close_waits_for_workers_even_if_the_first_close_was_cancelled() {
        for abort_first in [false, true] {
            let cancellation = CancellationToken::new();
            let tasks = TaskTracker::new();
            let finish = Arc::new(Notify::new());
            let worker_finish = finish.clone();
            tasks.spawn(async move { worker_finish.notified().await });
            let (outbound, _) = mpsc::channel(1);
            let (_, inbound) = mpsc::channel(1);
            let connection = Arc::new(Connection {
                account: Default::default(),
                routing: Routing::default(),
                lease: Lease {
                    address: "10.66.0.2/32".parse().unwrap(),
                    gateway: None,
                    dns: None,
                    mtu: 1100,
                    address6: None,
                },
                remote_address: "127.0.0.1:443".parse().unwrap(),
                transport: Transport::Http3,
                delivery_mode: DeliveryMode::Capsule,
                mtu_automatic: false,
                mtu_ceiling: None,
                peers: None,
                inner: Arc::new(ConnectionInner {
                    outbound,
                    inbound: Mutex::new(inbound),
                    failure: Arc::new(FailureSignal::default()),
                    cancellation: cancellation.clone(),
                    tasks: tasks.clone(),
                    closed: AtomicBool::new(false),
                    power_save: Arc::new(PowerSaveState::default()),
                    quic_migration: None,
                }),
            });
            let first_connection = connection.clone();
            let first = tokio::spawn(async move { first_connection.close().await });
            cancellation.cancelled().await;
            if abort_first {
                first.abort();
            }
            let closing = connection.close();
            tokio::pin!(closing);
            assert!(
                tokio::time::timeout(Duration::from_millis(30), &mut closing)
                    .await
                    .is_err(),
                "close returned before the transport worker exited"
            );
            finish.notify_one();
            tokio::time::timeout(Duration::from_secs(1), closing)
                .await
                .unwrap();
            if abort_first {
                assert!(first.await.unwrap_err().is_cancelled());
            } else {
                first.await.unwrap();
            }
            assert!(tasks.is_empty());
            connection.close().await;
        }
    }

    #[test]
    fn setup_cancellation_guard_cancels_only_while_armed() {
        let cancelled = CancellationToken::new();
        {
            let _guard = CancellationGuard::new(cancelled.clone());
        }
        assert!(cancelled.is_cancelled());

        let retained = CancellationToken::new();
        {
            let mut guard = CancellationGuard::new(retained.clone());
            guard.disarm();
        }
        assert!(!retained.is_cancelled());
    }

    #[test]
    fn account_denials_are_structured_permanent_errors() {
        let forbidden = http::StatusCode::FORBIDDEN;
        let expired = account_denial(forbidden, Some("account-expired")).unwrap();
        assert_eq!(expired.denial(), Some(AccountDenial::Expired));
        assert!(expired.is_permanent() && !expired.is_retryable());
        assert!(expired.to_string().contains("expired"));
        assert_eq!(
            account_denial(forbidden, Some("quota-exceeded"))
                .unwrap()
                .denial(),
            Some(AccountDenial::QuotaExceeded)
        );
        for (code, denial) in [
            ("device-pending", AccountDenial::DevicePending),
            ("enrollment-closed", AccountDenial::EnrollmentClosed),
            ("device-denied", AccountDenial::DeviceDenied),
        ] {
            let error = account_denial(forbidden, Some(code)).unwrap();
            assert_eq!(error.denial(), Some(denial));
            assert_eq!(denial.code(), code);
            assert!(error.is_permanent());
        }
        assert!(account_denial(forbidden, Some("<script>")).is_none());
        assert!(account_denial(http::StatusCode::UNAUTHORIZED, Some("account-expired")).is_none());
    }

    #[test]
    fn split_routing_headers_are_strict() {
        let mut headers = http::HeaderMap::new();
        let full = parse_routing(&headers).unwrap();
        assert!(full.is_full_tunnel());
        assert!(full.routes_address(Ipv4Addr::new(8, 8, 8, 8)));
        headers.insert(HEADER_ROUTES, "10.0.0.0/8, 192.168.5.0/24".parse().unwrap());
        headers.insert(HEADER_DNS_DOMAINS, "Corp.Example,internal".parse().unwrap());
        let split = parse_routing(&headers).unwrap();
        assert_eq!(split.routes.len(), 2);
        assert_eq!(split.dns_domains, vec!["corp.example", "internal"]);
        assert!(split.routes_address(Ipv4Addr::new(10, 1, 2, 3)));
        assert!(!split.routes_address(Ipv4Addr::new(8, 8, 8, 8)));
        for invalid in ["10.0.0.1/8", "0.0.0.0/0", "not-a-route"] {
            headers.insert(HEADER_ROUTES, invalid.parse().unwrap());
            assert!(parse_routing(&headers).is_err(), "{invalid}");
        }
        headers.remove(HEADER_ROUTES);
        assert!(parse_routing(&headers).is_err());

        let mut headers = http::HeaderMap::new();
        headers.insert(HEADER_SUBNETS, "10.30.0.0/24".parse().unwrap());
        let router = parse_routing(&headers).unwrap();
        assert!(router.is_full_tunnel());
        assert!(router.serves(IpAddr::V4(Ipv4Addr::new(10, 30, 0, 5))));
        assert!(!router.serves(IpAddr::V4(Ipv4Addr::new(10, 31, 0, 5))));
        headers.insert(HEADER_SUBNETS, "10.30.0.1/24".parse().unwrap());
        assert!(parse_routing(&headers).is_err());
        headers.insert(HEADER_SUBNETS, "fd00::/64".parse().unwrap());
        assert!(parse_routing(&headers).is_err());

        let mut headers = http::HeaderMap::new();
        headers.insert(
            HEADER_ROUTES,
            "10.0.0.0/8,2001:db8::/32,fd66::/64".parse().unwrap(),
        );
        let dual = parse_routing(&headers).unwrap();
        assert_eq!(dual.routes.len(), 1);
        assert_eq!(dual.routes6.len(), 2);
        headers.insert(HEADER_ROUTES, "2001:db8::/32".parse().unwrap());
        assert!(parse_routing(&headers).is_err());
        headers.insert(HEADER_ROUTES, "10.0.0.0/8,::/0".parse().unwrap());
        assert!(parse_routing(&headers).is_err());

        let mut headers = http::HeaderMap::new();
        headers.insert(
            HEADER_EXCLUDE_ROUTES,
            "36.0.0.0/10, 223.5.5.0/24, 240e::/18".parse().unwrap(),
        );
        let excluded = parse_routing(&headers).unwrap();
        assert!(excluded.is_full_tunnel());
        assert!(!excluded.routes_address("36.1.2.3".parse().unwrap()));
        assert!(excluded.routes_address("1.1.1.1".parse().unwrap()));
        let with_dns_overlap = excluded.with_exclusions(&["223.5.5.0/24".parse().unwrap()]);
        let effective = with_dns_overlap.effective_exclusions_v4(&["223.5.5.5".parse().unwrap()]);
        assert!(!effective
            .iter()
            .any(|net| net.contains(&"223.5.5.5".parse::<Ipv4Addr>().unwrap())));
        assert!(effective
            .iter()
            .any(|net| net.contains(&"223.5.5.6".parse::<Ipv4Addr>().unwrap())));
        headers.insert(HEADER_ROUTES, "10.20.0.0/16".parse().unwrap());
        assert!(parse_routing(&headers).is_err());
    }

    #[test]
    fn auto_transport_caps_quic_blackhole_stall_and_scales_short_budgets() {
        assert_eq!(
            auto_h3_timeout(Duration::from_secs(15)),
            Duration::from_millis(2500)
        );
        assert_eq!(
            auto_h3_timeout(Duration::from_secs(20)),
            Duration::from_millis(2500)
        );
        assert_eq!(
            auto_h3_timeout(Duration::from_secs(5)),
            Duration::from_secs(1)
        );
        assert_eq!(
            auto_h3_timeout(Duration::from_millis(900)),
            Duration::from_millis(400)
        );
        assert_eq!(
            auto_h3_timeout(Duration::from_millis(150)),
            Duration::from_millis(150)
        );
        let chaff = h2_chaff_frame(24);
        assert!(!chaff.is_empty() && chaff.len() <= 48 && chaff.len().is_multiple_of(2));
        assert!(chaff.iter().all(|&b| b == 0));
    }

    #[test]
    fn ipv6_leases_need_the_ipv6_minimum_mtu() {
        let mut lease = Lease {
            address: "10.66.0.2/32".parse().unwrap(),
            gateway: None,
            dns: None,
            mtu: 1400,
            address6: Some("fd66::2/128".parse().unwrap()),
        };
        assert_eq!(lease.ipv6(), lease.address6);
        assert!(lease.owns("fd66::2".parse().unwrap()));
        assert!(lease.owns("10.66.0.2".parse().unwrap()));
        assert!(!lease.owns("fd66::3".parse().unwrap()));
        lease.mtu = 1200;
        assert_eq!(lease.ipv6(), None);
        assert!(!lease.owns("fd66::2".parse().unwrap()));
    }

    #[test]
    fn account_status_headers_are_optional_and_tolerant() {
        let mut headers = http::HeaderMap::new();
        assert_eq!(parse_account_status(&headers), AccountStatus::default());
        assert!(!AccountStatus::default().is_limited());
        headers.insert(HEADER_ACCOUNT_EXPIRES, "1900000000".parse().unwrap());
        headers.insert(HEADER_QUOTA_BYTES, "2147483648".parse().unwrap());
        headers.insert(HEADER_QUOTA_USED_BYTES, "not-a-number".parse().unwrap());
        headers.insert(HEADER_RATE_LIMIT_KBPS, "5000".parse().unwrap());
        let status = parse_account_status(&headers);
        assert_eq!(status.expires_at, Some(1_900_000_000));
        assert_eq!(status.quota_bytes, Some(2_147_483_648));
        assert_eq!(status.quota_used_bytes, None);
        assert_eq!(status.rate_limit_kbps, Some(5000));
        assert!(status.is_limited());
    }

    #[tokio::test]
    async fn pending_send_returns_the_stored_terminal_failure() {
        let failure = Arc::new(FailureSignal::default());
        let (outbound, mut requests) = mpsc::channel(1);
        let pending_failure = failure.clone();
        let pending = tokio::spawn(async move {
            send_outbound(&outbound, &pending_failure, |result| Outbound::Packet {
                packet: Bytes::new(),
                result,
            })
            .await
        });
        let Outbound::Packet { result, .. } =
            requests.recv().await.expect("pending outbound request")
        else {
            panic!("unexpected outbound request");
        };

        assert!(failure.set(ClientError::permanent("invalid tunnel response")));
        result
            .send(Err(ClientError::retryable("connection cancelled")))
            .expect("pending request receiver");
        assert!(matches!(
            pending.await.unwrap(),
            Err(ClientError::Permanent(message)) if message == "invalid tunnel response"
        ));
    }

    #[tokio::test]
    async fn resolve_ech_config_bytes_respects_off_mode_and_cancellation() {
        let cancel = CancellationToken::new();
        let off = porta_wire::evasion::EvasionConfig {
            tls_ech: porta_wire::evasion::TlsEchMode::Off,
            ..Default::default()
        };
        let explicit = porta_wire::evasion::decode_ech_config_base64("AAT+DQAA").unwrap();
        let off_result = resolve_ech_config_bytes(
            off,
            Some(&explicit),
            "gw.example.com",
            &[],
            None,
            crate::fingerprint::Browser::Chrome,
            None,
            &cancel,
        )
        .await
        .unwrap();
        assert_eq!(off_result, None);

        let auto = porta_wire::evasion::EvasionConfig {
            tls_ech: porta_wire::evasion::TlsEchMode::Auto,
            ..Default::default()
        };
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let closed_result = resolve_ech_config_bytes(
            auto,
            None,
            "gw.porta.dev",
            &[],
            None,
            crate::fingerprint::Browser::Chrome,
            None,
            &cancelled,
        )
        .await;
        assert!(matches!(closed_result, Err(ClientError::Closed)));
    }
}
