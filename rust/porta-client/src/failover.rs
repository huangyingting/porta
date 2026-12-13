//! Multi-gateway profiles: a profile may list several gateways that share an
//! account registry. Clients measure how quickly each gateway's endpoints
//! accept a TCP connection, which they then use for a browser's TLS
//! handshake, try the fastest first, and fail over to the next on errors.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use rand::RngExt as _;
use rustls::ClientConfig as RustlsClientConfig;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::fingerprint::Browser;
use crate::tunnel::{ClientError, SocketProtector, Transport};

/// How long a latency probe waits for one endpoint.
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);

/// Maximum concurrent DoH hostname lookups or TLS `ClientHello` probes in flight
/// so multi-country manifests (10–30 endpoints) neither serialize behind slow/
/// poisoned resolvers nor emit simultaneous handshake bursts on constrained NATs.
pub(crate) const MAX_CONCURRENT_RESOLVES: usize = 6;
const MAX_CONCURRENT_PROBES: usize = 6;
const MAX_PROBE_JITTER_MS: u64 = 12;
const MAX_LOAD_CUSHION_MS: u64 = 36;

/// Cooldown window during which failed/overloaded/flapping endpoints receive
/// an artificial latency penalty so broken low-RTT CDN edges (`502`/`503`) or
/// GFW-throttled relays do not outrank healthy gateways on reconnect.
const ENDPOINT_PENALTY_TTL: Duration = Duration::from_secs(90);
const ENDPOINT_PENALTY_STEP: Duration = Duration::from_millis(500);
const ENDPOINT_PENALTY_MAX: Duration = Duration::from_millis(4000);
const MAX_PENALTY_ENTRIES: usize = 256;

/// Session age below which an unexpected HTTP/3 drop is classified as a mid-
/// session ISP UDP/QUIC blackhole, demoting `Transport::Auto` to
/// `Transport::PreferHttp2` for [`QUIC_DEMOTION_TTL`].
pub(crate) const QUIC_BLACKHOLE_SESSION_WINDOW: Duration = Duration::from_secs(45);
const QUIC_DEMOTION_TTL: Duration = Duration::from_secs(600);

/// Persistent Last-Known-Good (`LKG`) endpoint retention window (`7 days`) so
/// clients restarting on networks where all DoH resolvers and UDP/53 are
/// simultaneously blocked/poisoned can still dial previously authenticated
/// gateway IPs with full TLS certificate/thumbprint verification.
const LKG_MAX_AGE_SECS: u64 = 7 * 24 * 60 * 60;
const MAX_LKG_ORIGINS: usize = 64;
const MAX_LKG_ADDRS_PER_ORIGIN: usize = 4;
const LKG_CACHE_FILENAME: &str = "porta-lkg-endpoints.json";

#[derive(Clone, Copy, Debug)]
struct EndpointPenalty {
    failures: u32,
    expires_at: Instant,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct LkgEndpointEntry {
    addresses: Vec<SocketAddr>,
    verified_at_unix: u64,
}

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct PersistedLkgState {
    #[serde(default)]
    origins: HashMap<String, LkgEndpointEntry>,
}

/// Retention window for per-endpoint adaptive TLS/QUIC evasion escalation
/// triggered when an initial clean handshake fails with DPI-indicative errors
/// under `auto` mode. Cleared automatically on network roam.
const EVASION_ESCALATION_TTL: Duration = Duration::from_secs(900);

static ENDPOINT_COOLDOWNS: LazyLock<Mutex<HashMap<String, EndpointPenalty>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

static QUIC_DEMOTIONS: LazyLock<Mutex<HashMap<String, Instant>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Clone, Copy, Debug)]
struct TlsEscalationState {
    /// Escalation stage under `TlsFragmentMode::Auto`:
    /// `1` = TLS record-layer `Header` fragmentation,
    /// `2` = `Header` fragmentation + `HexPunycode` SNI rewrite.
    level: u8,
    expires_at: Instant,
}

static TLS_EVASION_ESCALATIONS: LazyLock<Mutex<HashMap<SocketAddr, TlsEscalationState>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Clone, Copy, Debug)]
struct QuicEscalationState {
    /// Escalation stage under `QuicEvasionMode::Auto`:
    /// `1` = bounded decoy CRYPTO frame,
    /// `2` = decoy CRYPTO + leading `ACK(0)` prefix frame.
    level: u8,
    expires_at: Instant,
}

static QUIC_EVASION_ESCALATIONS: LazyLock<Mutex<HashMap<SocketAddr, QuicEscalationState>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

static LAST_KNOWN_GOOD: LazyLock<Mutex<HashMap<String, LkgEndpointEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

static LKG_CACHE_PATH: LazyLock<Mutex<Option<std::path::PathBuf>>> =
    LazyLock::new(|| Mutex::new(None));
static LKG_PERSIST_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Resets transient network-path failover penalties, QUIC blackhole demotions,
/// and adaptive TLS/QUIC evasion escalations when the client roams across
/// Wi-Fi / cellular networks.
pub fn clear_runtime_endpoint_state() {
    if let Ok(mut cooldowns) = ENDPOINT_COOLDOWNS.lock() {
        cooldowns.clear();
    }
    if let Ok(mut demotions) = QUIC_DEMOTIONS.lock() {
        demotions.clear();
    }
    if let Ok(mut tls_esc) = TLS_EVASION_ESCALATIONS.lock() {
        tls_esc.clear();
    }
    if let Ok(mut quic_esc) = QUIC_EVASION_ESCALATIONS.lock() {
        quic_esc.clear();
    }
}

/// Returns the active adaptive TLS evasion escalation level for `addr` under
/// `TlsFragmentMode::Auto`:
/// - `0`: clean browser TLS ClientHello
/// - `1`: TLS record-layer `Header` fragmentation
/// - `2`: TLS record-layer `Header` fragmentation + `HexPunycode` SNI rewrite
pub fn tls_evasion_escalation_level(addr: SocketAddr) -> u8 {
    let now = Instant::now();
    let Ok(mut map) = TLS_EVASION_ESCALATIONS.lock() else {
        return 0;
    };
    match map.get(&addr).copied() {
        Some(state) if state.expires_at > now => state.level,
        Some(_) => {
            map.remove(&addr);
            0
        }
        None => 0,
    }
}

/// Returns true if `addr` recently experienced a DPI-indicative TLS handshake
/// failure and is currently escalated under `TlsFragmentMode::Auto`.
pub fn is_tls_evasion_escalated(addr: SocketAddr) -> bool {
    tls_evasion_escalation_level(addr) > 0
}

/// Records a transient adaptive TLS evasion escalation at `level` (`1` or `2`)
/// for `addr` lasting [`EVASION_ESCALATION_TTL`]. Never downgrades an existing
/// higher active escalation level.
pub fn record_tls_evasion_escalation_level(addr: SocketAddr, level: u8) {
    let level = level.clamp(1, 2);
    let now = Instant::now();
    let mut escalated = false;
    if let Ok(mut map) = TLS_EVASION_ESCALATIONS.lock() {
        map.retain(|_, state| state.expires_at > now);
        if map.len() >= MAX_PENALTY_ENTRIES && !map.contains_key(&addr) {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, state)| state.expires_at)
                .map(|(key, _)| *key)
            {
                map.remove(&oldest);
            }
        }
        let prev_level = map.get(&addr).map_or(0, |state| state.level);
        let next_level = prev_level.max(level);
        map.insert(
            addr,
            TlsEscalationState {
                level: next_level,
                expires_at: now + EVASION_ESCALATION_TTL,
            },
        );
        escalated = next_level > prev_level;
    }
    if escalated {
        crate::evasion::record_tls_auto_escalation_event();
    }
}

/// Records a transient adaptive TLS fragmentation escalation (level 1) for
/// `addr` lasting [`EVASION_ESCALATION_TTL`].
pub fn record_tls_evasion_escalation(addr: SocketAddr) {
    record_tls_evasion_escalation_level(addr, 1);
}

/// Clears any cached adaptive TLS evasion escalation for `addr` so a failed
/// escalated rung falls back to clean handshakes instead of locking out peers.
pub fn clear_tls_evasion_escalation(addr: SocketAddr) {
    if let Ok(mut map) = TLS_EVASION_ESCALATIONS.lock() {
        map.remove(&addr);
    }
}

/// Number of gateway endpoints currently escalated to TLS evasion under
/// `TlsFragmentMode::Auto`.
pub fn active_tls_evasion_escalation_count() -> usize {
    let now = Instant::now();
    let Ok(mut map) = TLS_EVASION_ESCALATIONS.lock() else {
        return 0;
    };
    map.retain(|_, state| state.expires_at > now);
    map.len()
}

/// Returns the active adaptive QUIC evasion escalation level for `addr` under
/// `QuicEvasionMode::Auto`:
/// - `0`: clean browser QUIC Initial
/// - `1`: bounded decoy CRYPTO frame
/// - `2`: bounded decoy CRYPTO + leading `ACK(0)` prefix frame
pub fn quic_evasion_escalation_level(addr: SocketAddr) -> u8 {
    let now = Instant::now();
    let Ok(mut map) = QUIC_EVASION_ESCALATIONS.lock() else {
        return 0;
    };
    match map.get(&addr).copied() {
        Some(state) if state.expires_at > now => state.level,
        Some(_) => {
            map.remove(&addr);
            0
        }
        None => 0,
    }
}

/// Returns true if `addr` recently experienced a clean QUIC Initial handshake
/// timeout/failure and is currently escalated under `QuicEvasionMode::Auto`.
pub fn is_quic_evasion_escalated(addr: SocketAddr) -> bool {
    quic_evasion_escalation_level(addr) > 0
}

/// Records a transient adaptive QUIC evasion escalation at `level` (`1` or `2`)
/// for `addr` lasting [`EVASION_ESCALATION_TTL`]. Never downgrades an existing
/// higher active escalation level.
pub fn record_quic_evasion_escalation_level(addr: SocketAddr, level: u8) {
    let level = level.clamp(1, 2);
    let now = Instant::now();
    let mut escalated = false;
    if let Ok(mut map) = QUIC_EVASION_ESCALATIONS.lock() {
        map.retain(|_, state| state.expires_at > now);
        if map.len() >= MAX_PENALTY_ENTRIES && !map.contains_key(&addr) {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, state)| state.expires_at)
                .map(|(key, _)| *key)
            {
                map.remove(&oldest);
            }
        }
        let prev_level = map.get(&addr).map_or(0, |state| state.level);
        let next_level = prev_level.max(level);
        map.insert(
            addr,
            QuicEscalationState {
                level: next_level,
                expires_at: now + EVASION_ESCALATION_TTL,
            },
        );
        escalated = next_level > prev_level;
    }
    if escalated {
        crate::evasion::record_quic_auto_escalation_event();
    }
}

/// Records a transient adaptive QUIC decoy CRYPTO escalation (level 1) for
/// `addr` lasting [`EVASION_ESCALATION_TTL`].
pub fn record_quic_evasion_escalation(addr: SocketAddr) {
    record_quic_evasion_escalation_level(addr, 1);
}

/// Clears any cached adaptive QUIC evasion escalation for `addr` so a failed
/// escalated mode falls back to clean QUIC Initials instead of locking out peers.
pub fn clear_quic_evasion_escalation(addr: SocketAddr) {
    if let Ok(mut map) = QUIC_EVASION_ESCALATIONS.lock() {
        map.remove(&addr);
    }
}

/// Number of gateway endpoints currently escalated to QUIC Initial evasion
/// under `QuicEvasionMode::Auto`.
pub fn active_quic_evasion_escalation_count() -> usize {
    let now = Instant::now();
    let Ok(mut map) = QUIC_EVASION_ESCALATIONS.lock() else {
        return 0;
    };
    map.retain(|_, state| state.expires_at > now);
    map.len()
}

#[cfg(test)]
pub(crate) fn clear_lkg_endpoints() {
    if let Ok(mut map) = LAST_KNOWN_GOOD.lock() {
        map.clear();
    }
    if let Ok(mut guard) = LKG_CACHE_PATH.lock() {
        *guard = None;
    }
}

/// Configures the directory where cryptographically verified Last-Known-Good
/// gateway `SocketAddr`s are persisted (`porta-lkg-endpoints.json`) and merges
/// any unexpired entries from disk into memory.
pub fn set_lkg_cache_dir(dir: Option<&std::path::Path>) {
    let _persist_guard = LKG_PERSIST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let Some(dir) = dir.filter(|p| !p.as_os_str().is_empty()) else {
        if let Ok(mut guard) = LKG_CACHE_PATH.lock() {
            *guard = None;
        }
        return;
    };
    let file_path = dir.join(LKG_CACHE_FILENAME);
    if let Ok(mut guard) = LKG_CACHE_PATH.lock() {
        *guard = Some(file_path.clone());
    }
    let Ok(bytes) = std::fs::read(&file_path) else {
        return;
    };
    let Ok(parsed) = serde_json::from_slice::<PersistedLkgState>(&bytes) else {
        return;
    };
    let now = now_unix_secs();
    let Ok(mut map) = LAST_KNOWN_GOOD.lock() else {
        return;
    };
    map.retain(|_, entry| now.saturating_sub(entry.verified_at_unix) <= LKG_MAX_AGE_SECS);
    for (origin, mut disk_entry) in parsed.origins {
        if now.saturating_sub(disk_entry.verified_at_unix) > LKG_MAX_AGE_SECS {
            continue;
        }
        let Some(parsed_origin) = Url::parse(&origin).ok() else {
            continue;
        };
        let Some(host) = parsed_origin.host_str() else {
            continue;
        };
        disk_entry
            .addresses
            .retain(|addr| crate::doh::is_usable_resolved_ip(addr.ip(), host));
        disk_entry.addresses.truncate(MAX_LKG_ADDRS_PER_ORIGIN);
        if disk_entry.addresses.is_empty() {
            continue;
        }
        match map.get_mut(&origin) {
            Some(existing) if existing.verified_at_unix >= disk_entry.verified_at_unix => {
                for addr in disk_entry.addresses {
                    if existing.addresses.len() < MAX_LKG_ADDRS_PER_ORIGIN
                        && !existing.addresses.contains(&addr)
                    {
                        existing.addresses.push(addr);
                    }
                }
            }
            _ => {
                if map.len() < MAX_LKG_ORIGINS || map.contains_key(&origin) {
                    map.insert(origin, disk_entry);
                }
            }
        }
    }
}

#[cfg(test)]
static ALLOW_LOOPBACK_LKG_FOR_TEST: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

#[cfg(test)]
pub(crate) struct AllowLoopbackLkgGuard;

#[cfg(test)]
impl AllowLoopbackLkgGuard {
    pub(crate) fn enable() -> Self {
        ALLOW_LOOPBACK_LKG_FOR_TEST.store(true, std::sync::atomic::Ordering::SeqCst);
        Self
    }
}

#[cfg(test)]
impl Drop for AllowLoopbackLkgGuard {
    fn drop(&mut self) {
        ALLOW_LOOPBACK_LKG_FOR_TEST.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

fn is_lkg_eligible_ip(ip: std::net::IpAddr, host: &str) -> bool {
    #[cfg(test)]
    if ALLOW_LOOPBACK_LKG_FOR_TEST.load(std::sync::atomic::Ordering::SeqCst) && ip.is_loopback() {
        return true;
    }
    crate::doh::is_usable_resolved_ip(ip, host)
}

/// Records a gateway `(origin_url, address)` pair after TLS verification and
/// authenticated session establishment succeed so future cold boots survive
/// simultaneous DoH + UDP/53 blackouts.
pub fn record_verified_endpoint(origin_url: &str, address: SocketAddr) {
    let Ok(parsed) = Url::parse(origin_url.trim()) else {
        return;
    };
    if parsed.scheme() != "https" {
        return;
    }
    let Some(raw_host) = parsed.host_str() else {
        return;
    };
    let host = raw_host
        .trim()
        .trim_end_matches('.')
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    if host.is_empty()
        || host == "localhost"
        || host.parse::<std::net::IpAddr>().is_ok()
        || !is_lkg_eligible_ip(address.ip(), &host)
    {
        return;
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    let key = format!("https://{host}:{port}");
    let now = now_unix_secs();

    let _persist_guard = LKG_PERSIST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let snapshot = {
        let Ok(mut map) = LAST_KNOWN_GOOD.lock() else {
            return;
        };
        map.retain(|_, entry| now.saturating_sub(entry.verified_at_unix) <= LKG_MAX_AGE_SECS);
        if !map.contains_key(&key) && map.len() >= MAX_LKG_ORIGINS {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, e)| e.verified_at_unix)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        let entry = map.entry(key).or_default();
        entry.addresses.retain(|existing| *existing != address);
        entry.addresses.insert(0, address);
        entry.addresses.truncate(MAX_LKG_ADDRS_PER_ORIGIN);
        entry.verified_at_unix = now;
        PersistedLkgState {
            origins: map.clone(),
        }
    };

    let target_path = LKG_CACHE_PATH.lock().ok().and_then(|g| g.clone());
    if let Some(path) = target_path {
        let _ = persist_lkg_state(&path, &snapshot);
    }
}

fn persist_lkg_state(path: &std::path::Path, state: &PersistedLkgState) -> std::io::Result<()> {
    use std::io::Write as _;

    let mut serialized = serde_json::to_vec_pretty(state).map_err(std::io::Error::other)?;
    serialized.push(b'\n');
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let suffix: u64 = rand::rng().random();
    let temp = path.with_extension(format!("tmp-{suffix:016x}"));
    let write_res = (|| -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let mut file = options.open(&temp)?;
        file.write_all(&serialized)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    write_res
}

/// Returns non-expired Last-Known-Good `SocketAddr`s previously authenticated
/// for `https://{host}:{port}`.
pub fn lookup_lkg_addresses_for_host(host: &str, port: u16) -> Vec<SocketAddr> {
    let clean = host
        .trim()
        .trim_end_matches('.')
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    if clean.is_empty() || clean == "localhost" || clean.parse::<std::net::IpAddr>().is_ok() {
        return Vec::new();
    }
    let key = format!("https://{clean}:{port}");
    let now = now_unix_secs();
    let Ok(mut map) = LAST_KNOWN_GOOD.lock() else {
        return Vec::new();
    };
    match map.get(&key) {
        Some(entry) if now.saturating_sub(entry.verified_at_unix) <= LKG_MAX_AGE_SECS => entry
            .addresses
            .iter()
            .copied()
            .filter(|addr| is_lkg_eligible_ip(addr.ip(), &clean))
            .collect(),
        Some(_) => {
            map.remove(&key);
            Vec::new()
        }
        None => Vec::new(),
    }
}

/// Records a mid-session HTTP/3 QUIC drop so subsequent `Transport::Auto`
/// connections to `origin_url` / `address` skip UDP/QUIC and dial TCP HTTP/2
/// directly for [`QUIC_DEMOTION_TTL`].
pub fn record_quic_blackhole(origin_url: &str, address: Option<SocketAddr>) {
    let now = Instant::now();
    let Some(expires_at) = now.checked_add(QUIC_DEMOTION_TTL) else {
        return;
    };
    let Ok(mut map) = QUIC_DEMOTIONS.lock() else {
        return;
    };
    map.retain(|_, exp| *exp > now);
    for key in [
        endpoint_key(origin_url, address),
        address.and_then(|_| endpoint_key(origin_url, None)),
    ]
    .into_iter()
    .flatten()
    {
        if !map.contains_key(&key) && map.len() >= MAX_PENALTY_ENTRIES {
            if let Some(oldest) = map
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest);
            }
        }
        map.insert(key, expires_at);
    }
}

/// Clears any active QUIC blackhole demotion on `origin_url` / `address`.
pub fn clear_quic_blackhole(origin_url: &str, address: Option<SocketAddr>) {
    let Ok(mut map) = QUIC_DEMOTIONS.lock() else {
        return;
    };
    if let Some(specific) = endpoint_key(origin_url, address) {
        map.remove(&specific);
    }
    if let Some(origin_only) = endpoint_key(origin_url, None) {
        map.remove(&origin_only);
    }
}

/// Returns `true` when `origin_url` / `address` recently experienced a mid-
/// session QUIC blackhole and `Transport::Auto` should prefer TCP (`PreferHttp2`).
pub fn is_quic_demoted(origin_url: &str, address: Option<SocketAddr>) -> bool {
    let now = Instant::now();
    let Ok(mut map) = QUIC_DEMOTIONS.lock() else {
        return false;
    };
    for key in [
        endpoint_key(origin_url, address),
        address.and_then(|_| endpoint_key(origin_url, None)),
    ]
    .into_iter()
    .flatten()
    {
        match map.get(&key).copied() {
            Some(exp) if exp > now => return true,
            Some(_) => {
                map.remove(&key);
            }
            None => {}
        }
    }
    false
}

fn endpoint_key(origin_url: &str, address: Option<SocketAddr>) -> Option<String> {
    let parsed = Url::parse(origin_url.trim()).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let port = parsed.port_or_known_default().unwrap_or(443);
    Some(match address {
        Some(addr) => format!("{}://{host}:{port}@{addr}", parsed.scheme()),
        None => format!("{}://{host}:{port}", parsed.scheme()),
    })
}

/// Records a transient connection failure, `503 server-overloaded` refusal, or
/// rapid post-handshake session flap against `origin_url` (and `address` when
/// known) so subsequent candidate ordering demotes it behind healthy gateways.
pub fn record_endpoint_failure(origin_url: &str, address: Option<SocketAddr>) {
    let now = Instant::now();
    let Ok(mut map) = ENDPOINT_COOLDOWNS.lock() else {
        return;
    };
    map.retain(|_, entry| entry.expires_at > now);
    let Some(key) = endpoint_key(origin_url, address) else {
        return;
    };
    if !map.contains_key(&key) && map.len() >= MAX_PENALTY_ENTRIES {
        if let Some(oldest) = map
            .iter()
            .min_by_key(|(_, entry)| entry.expires_at)
            .map(|(k, _)| k.clone())
        {
            map.remove(&oldest);
        }
    }
    let entry = map.entry(key).or_insert(EndpointPenalty {
        failures: 0,
        expires_at: now + ENDPOINT_PENALTY_TTL,
    });
    entry.failures = entry.failures.saturating_add(1);
    entry.expires_at = now + ENDPOINT_PENALTY_TTL;
}

/// Clears any active failure cooldown on `origin_url` / `address` once a
/// tunnel session has proven stable.
pub fn record_endpoint_success(origin_url: &str, address: Option<SocketAddr>) {
    let Ok(mut map) = ENDPOINT_COOLDOWNS.lock() else {
        return;
    };
    if let Some(specific) = endpoint_key(origin_url, address) {
        map.remove(&specific);
    }
    if let Some(origin_only) = endpoint_key(origin_url, None) {
        map.remove(&origin_only);
    }
}

/// Returns the active RTT penalty for `(origin_url, address)`, or `ZERO` if
/// healthy / expired.
pub fn endpoint_penalty(origin_url: &str, address: SocketAddr) -> Duration {
    let now = Instant::now();
    let Ok(mut map) = ENDPOINT_COOLDOWNS.lock() else {
        return Duration::ZERO;
    };
    let specific =
        endpoint_key(origin_url, Some(address)).and_then(|key| match map.get(&key).copied() {
            Some(entry) if entry.expires_at > now => Some(entry.failures),
            Some(_) => {
                map.remove(&key);
                None
            }
            None => None,
        });
    let failures = specific.or_else(|| {
        let key = endpoint_key(origin_url, None)?;
        match map.get(&key).copied() {
            Some(entry) if entry.expires_at > now => Some(entry.failures),
            Some(_) => {
                map.remove(&key);
                None
            }
            None => None,
        }
    });
    match failures {
        Some(count) if count > 0 => ENDPOINT_PENALTY_STEP
            .saturating_mul(count)
            .min(ENDPOINT_PENALTY_MAX),
        _ => Duration::ZERO,
    }
}

/// Inflates measured candidate latencies by any active endpoint failure
/// cooldown so broken low-RTT CDN proxies or overloaded gateways rank behind
/// healthy alternatives while remaining ahead of completely unreachable (`None`)
/// endpoints.
pub fn penalize_latencies(
    gateways: &[Url],
    candidates: &[Candidate],
    latencies: &[Option<Duration>],
) -> Vec<Option<Duration>> {
    candidates
        .iter()
        .enumerate()
        .map(|(idx, cand)| {
            let measured = latencies.get(idx).copied().flatten()?;
            let penalty = gateways.get(cand.gateway).map_or(Duration::ZERO, |gw| {
                endpoint_penalty(gw.as_str(), cand.address)
            });
            Some(measured.saturating_add(penalty))
        })
        .collect()
}

/// One endpoint of one gateway in a profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    /// Index of the gateway in the profile.
    pub gateway: usize,
    pub address: SocketAddr,
}

/// The one candidate of a profile that dials `relay`, a host forwarding TCP
/// and UDP unchanged to its only gateway. Every attempt and reconnect goes
/// through the relay, never directly to the gateway.
pub fn relay_candidate(
    gateways: &[url::Url],
    relay: Option<&str>,
) -> Result<Option<Candidate>, String> {
    let Some(relay) = relay.map(str::trim).filter(|relay| !relay.is_empty()) else {
        return Ok(None);
    };
    if gateways.len() != 1 {
        return Err(
            "a relay forwards to one gateway; remove the backup gateways or the relay".to_owned(),
        );
    }
    let port = gateways[0].port_or_known_default().unwrap_or(443);
    let address = crate::tunnel::parse_dial_address(relay, port)
        .map_err(|error| format!("invalid relay address: {error}"))?;
    Ok(Some(Candidate {
        gateway: 0,
        address,
    }))
}

/// Measures the TCP connect time of every candidate of `gateways`
/// concurrently, completing a TLS handshake as `browser` on each connection
/// before closing it; `None` marks an endpoint that did not answer in time.
pub async fn probe(
    gateways: &[Url],
    candidates: &[Candidate],
    tls: &Arc<RustlsClientConfig>,
    browser: Browser,
    timeout: Duration,
    cancellation: &CancellationToken,
) -> Vec<Option<Duration>> {
    probe_with_options(
        gateways,
        candidates,
        tls,
        &[],
        browser,
        None,
        timeout,
        cancellation,
    )
    .await
}

/// Concurrent TCP + browser-impersonated TLS latency probe supporting
/// per-gateway TLS certificate pinning (`gateway_tls`) and platform socket
/// protection (`protector`, e.g., Android `VpnService`).
#[allow(clippy::too_many_arguments)]
pub async fn probe_with_options(
    gateways: &[Url],
    candidates: &[Candidate],
    default_tls: &Arc<RustlsClientConfig>,
    gateway_tls: &[Option<Arc<RustlsClientConfig>>],
    browser: Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    timeout: Duration,
    cancellation: &CancellationToken,
) -> Vec<Option<Duration>> {
    probe_with_options_and_sni(
        gateways,
        candidates,
        default_tls,
        gateway_tls,
        None,
        &[],
        browser,
        protector,
        timeout,
        cancellation,
    )
    .await
}

/// Concurrent TCP + browser-impersonated TLS latency probe supporting both
/// per-gateway TLS thumbprints and TLS `ClientHello` SNI overrides.
///
/// Bounds in-flight handshakes to [`MAX_CONCURRENT_PROBES`] and applies up to
/// [`MAX_PROBE_JITTER_MS`] of pre-dial pacing jitter (outside the RTT stopwatch)
/// to desynchronize `ClientHello` bursts across multi-country manifests.
#[allow(clippy::too_many_arguments)]
pub async fn probe_with_options_and_sni(
    gateways: &[Url],
    candidates: &[Candidate],
    default_tls: &Arc<RustlsClientConfig>,
    gateway_tls: &[Option<Arc<RustlsClientConfig>>],
    default_sni: Option<&str>,
    gateway_snis: &[Option<String>],
    browser: Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    timeout: Duration,
    cancellation: &CancellationToken,
) -> Vec<Option<Duration>> {
    probe_with_options_sni_and_evasion(
        gateways,
        candidates,
        default_tls,
        gateway_tls,
        default_sni,
        gateway_snis,
        porta_wire::evasion::EvasionConfig::default(),
        &[],
        None,
        &[],
        &[],
        browser,
        protector,
        timeout,
        cancellation,
    )
    .await
}

/// Like [`probe_with_options_and_sni`], also applying per-gateway wire-level
/// TLS evasion (`gateway_evasions`, merged over `default_evasion`) and optional
/// ECH (`gateway_ech_configs` / `default_ech_config` / `doh_urls`).
#[allow(clippy::too_many_arguments)]
pub async fn probe_with_options_sni_and_evasion(
    gateways: &[Url],
    candidates: &[Candidate],
    default_tls: &Arc<RustlsClientConfig>,
    gateway_tls: &[Option<Arc<RustlsClientConfig>>],
    default_sni: Option<&str>,
    gateway_snis: &[Option<String>],
    default_evasion: porta_wire::evasion::EvasionConfig,
    gateway_evasions: &[porta_wire::evasion::EvasionConfig],
    default_ech_config: Option<&[u8]>,
    gateway_ech_configs: &[Option<Vec<u8>>],
    doh_urls: &[Url],
    browser: Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    timeout: Duration,
    cancellation: &CancellationToken,
) -> Vec<Option<Duration>> {
    let semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_PROBES));
    let jitters_ms: Vec<u64> = (0..candidates.len())
        .map(|idx| {
            if idx == 0 {
                0
            } else {
                rand::rng().random_range(0..=MAX_PROBE_JITTER_MS)
            }
        })
        .collect();
    let probes = candidates.iter().enumerate().map(|(idx, candidate)| {
        let semaphore = Arc::clone(&semaphore);
        let jitter_ms = jitters_ms[idx];
        async move {
            let _permit = tokio::select! {
                _ = cancellation.cancelled() => return None,
                permit = semaphore.acquire_owned() => permit.ok()?,
            };
            if jitter_ms > 0 {
                tokio::select! {
                    _ = cancellation.cancelled() => return None,
                    _ = tokio::time::sleep(Duration::from_millis(jitter_ms)) => {}
                }
            }
            let url = gateways.get(candidate.gateway)?;
            let tls = gateway_tls
                .get(candidate.gateway)
                .and_then(Option::as_ref)
                .unwrap_or(default_tls);
            let sni = gateway_snis
                .get(candidate.gateway)
                .and_then(|s| s.as_deref())
                .or(default_sni);
            let evasion = gateway_evasions
                .get(candidate.gateway)
                .copied()
                .map(|gw| gw.merge(default_evasion))
                .unwrap_or(default_evasion);
            let ech_config = gateway_ech_configs
                .get(candidate.gateway)
                .and_then(|e| e.as_deref())
                .or(default_ech_config);
            crate::tunnel::measure_with_sni_and_evasion(
                url,
                candidate.address,
                tls,
                sni,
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
    });
    futures_util::future::join_all(probes).await
}

fn default_candidate_weight() -> u16 {
    porta_wire::manifest::DEFAULT_GATEWAY_WEIGHT
}

/// Minimum random jitter applied before an active client tunnel proactively
/// migrates off a gateway whose manifest weight dropped to `0` (draining) or
/// that was removed from a refreshed manifest, preventing fleet reconnect
/// stampedes while keeping live traffic flowing during the jitter window.
pub const DRAIN_MIGRATION_MIN_JITTER: Duration = Duration::from_secs(5);

/// Maximum random jitter applied before proactive gateway drain migration.
pub const DRAIN_MIGRATION_MAX_JITTER: Duration = Duration::from_secs(25);

/// Returns a uniform random delay in `[5s, 25s]` for proactive drain migration.
pub fn jittered_drain_migration_delay() -> Duration {
    let min_ms = DRAIN_MIGRATION_MIN_JITTER.as_millis() as u64;
    let max_ms = DRAIN_MIGRATION_MAX_JITTER.as_millis() as u64;
    Duration::from_millis(rand::rng().random_range(min_ms..=max_ms))
}

pub(crate) fn same_gateway_origin(left: &Url, right: &Url) -> bool {
    left.scheme().eq_ignore_ascii_case(right.scheme())
        && left
            .host_str()
            .zip(right.host_str())
            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b))
        && left.port_or_known_default() == right.port_or_known_default()
}

/// Returns `true` when `active_origin` is no longer a positive-weight gateway
/// in `gateways`/`weights` (either `weight == 0` draining or removed from the
/// fleet) AND at least one other gateway in `gateways` has `weight > 0`.
pub fn should_migrate_draining_gateway(
    active_origin: &Url,
    gateways: &[Url],
    weights: &[u16],
) -> bool {
    let default_weight = default_candidate_weight();
    let active_positive = gateways.iter().enumerate().any(|(idx, gw)| {
        same_gateway_origin(gw, active_origin)
            && weights.get(idx).copied().unwrap_or(default_weight) > 0
    });
    if active_positive {
        return false;
    }
    gateways.iter().enumerate().any(|(idx, gw)| {
        !same_gateway_origin(gw, active_origin)
            && weights.get(idx).copied().unwrap_or(default_weight) > 0
    })
}

/// Returns `true` when `doh_urls` is empty and at least one non-pinned gateway
/// uses a public DNS hostname whose UDP/53 resolution could have been poisoned
/// with forged global unicast IPs by an on-path censor (e.g. GFW).
pub fn gateways_eligible_for_doh_rescue(
    gateways: &[Url],
    mapped_relays: &[Vec<SocketAddr>],
    doh_urls: &[Url],
) -> bool {
    if !doh_urls.is_empty() {
        return false;
    }
    gateways.iter().enumerate().any(|(idx, gw)| {
        if mapped_relays
            .get(idx)
            .is_some_and(|pinned| !pinned.is_empty())
        {
            return false;
        }
        let host = gw.host_str().unwrap_or_default().trim_matches(['[', ']']);
        !host.is_empty()
            && host.parse::<std::net::IpAddr>().is_err()
            && !crate::doh::is_local_or_reserved_domain(host)
    })
}

/// Re-resolves non-pinned public gateway domains over encrypted DoH after
/// every UDP/53-derived candidate failed TLS probing (defeating GFW forged
/// global unicast `A`/`AAAA` injection without adding probe latency on clean networks).
pub async fn rescue_gateways_via_doh(
    gateways: &[Url],
    mapped_relays: &[Vec<SocketAddr>],
    doh_urls: &[Url],
    doh_tls: Option<&Arc<rustls::ClientConfig>>,
    browser: Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    cancellation: &CancellationToken,
) -> Vec<Candidate> {
    let semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_RESOLVES));
    let per_gateway =
        futures_util::future::join_all(gateways.iter().enumerate().map(|(idx, gw)| {
            let semaphore = Arc::clone(&semaphore);
            let pinned = mapped_relays.get(idx).cloned().unwrap_or_default();
            async move {
                if !pinned.is_empty() {
                    return Ok::<Vec<SocketAddr>, ClientError>(pinned);
                }
                let host = gw.host_str().unwrap_or_default().trim_matches(['[', ']']);
                let port = gw.port_or_known_default().unwrap_or(443);
                if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                    return Ok(vec![SocketAddr::new(ip, port)]);
                }
                let _permit = tokio::select! {
                    _ = cancellation.cancelled() => return Err(ClientError::Closed),
                    permit = semaphore.acquire_owned() => permit.map_err(|_| ClientError::Closed)?,
                };
                crate::doh::rescue_host_via_doh_with_protector(
                    doh_urls,
                    doh_tls,
                    host,
                    port,
                    browser,
                    protector,
                    cancellation,
                )
                .await
            }
        }))
        .await;

    let mut rescued = Vec::new();
    for (idx, res) in per_gateway.into_iter().enumerate() {
        if let Ok(addrs) = res {
            for address in addrs {
                rescued.push(Candidate {
                    gateway: idx,
                    address,
                });
            }
        }
    }
    rescued
}

/// Ordered endpoint emitted for mobile/FFI packet tunnel providers (Apple
/// NetworkExtension and Android `VpnService`) after manifest bootstrap, DoH
/// resolution, concurrent browser-impersonated probing, and weighted sampling.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResolvedCandidate {
    pub server: String,
    pub remote_address: String,
    pub transport: String,
    pub thumbprint: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sni: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ws_path: String,
    #[serde(
        default,
        skip_serializing_if = "porta_wire::evasion::EvasionConfig::is_default"
    )]
    pub evasion: porta_wire::evasion::EvasionConfig,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ech_config: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub doh_urls: Vec<String>,
    #[serde(default = "default_candidate_weight")]
    pub weight: u16,
}

#[derive(Clone, Debug, Default)]
pub struct ResolveCandidatesInput {
    pub server_urls: Vec<String>,
    pub relays: Vec<String>,
    pub manifest_sources: Vec<String>,
    pub manifest_key: Option<String>,
    pub manifest_secret: Option<String>,
    pub doh_urls: Vec<String>,
    pub ca_path: Option<std::path::PathBuf>,
    pub thumbprint: Option<String>,
    pub tls_sni: Option<String>,
    pub ws_path: Option<String>,
    pub evasion: porta_wire::evasion::EvasionConfig,
    pub ech_config: Option<String>,
    pub transport: Transport,
    pub browser: Browser,
    pub cache_dir: Option<std::path::PathBuf>,
    /// When `true` (e.g. during periodic in-tunnel manifest refreshes while
    /// VPN routing is active), skips fleet-wide TCP/TLS latency probes and
    /// orders candidates purely by gateway `weight` + active failure penalties.
    pub skip_probes: bool,
}

/// Resolves signed/encrypted manifests, encrypted DoH (`A`/`AAAA`/`TXT`),
/// per-gateway `dial`/`thumbprint`/`transport`, and orders candidates by
/// browser-impersonated RTT + gateway weights.
pub async fn resolve_profile_candidates(
    input: &ResolveCandidatesInput,
    protector: Option<&Arc<dyn SocketProtector>>,
    cancellation: &CancellationToken,
) -> Result<Vec<ResolvedCandidate>, String> {
    set_lkg_cache_dir(input.cache_dir.as_deref());
    let mut doh_raw = input.doh_urls.clone();
    if doh_raw.is_empty() && !input.manifest_sources.is_empty() {
        doh_raw.push("auto".to_owned());
    }
    let mut doh_urls = crate::doh::parse_doh_urls(&doh_raw)?;
    let bootstrap_tls =
        crate::tls::config(input.ca_path.as_deref(), None, false).map_err(|err| err.to_string())?;
    let default_thumbprint = input
        .thumbprint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let default_tls = crate::tls::config(input.ca_path.as_deref(), default_thumbprint, false)
        .map_err(|err| err.to_string())?;

    let mut effective_urls: Vec<String> = input
        .server_urls
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let mut weights: Vec<u16> = Vec::new();
    let mut transports: Vec<Option<Transport>> = Vec::new();
    let mut thumbprints: Vec<Option<String>> = Vec::new();
    let mut gateway_snis: Vec<Option<String>> = Vec::new();
    let mut gateway_ws_paths: Vec<Option<String>> = Vec::new();
    let mut gateway_evasions: Vec<porta_wire::evasion::EvasionConfig> = Vec::new();
    let mut gateway_ech_configs: Vec<Option<String>> = Vec::new();
    let default_sni = input
        .tls_sni
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let default_ws_path = input
        .ws_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let default_ech_config = input
        .ech_config
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(ws_path) = default_ws_path {
        if !porta_wire::manifest::valid_ws_path(ws_path) {
            return Err(format!("invalid WebSocket tunnel path {ws_path:?}"));
        }
    }
    if let Some(ech_b64) = default_ech_config {
        if !porta_wire::evasion::valid_ech_config_base64(ech_b64) {
            return Err("invalid TLS ECHConfigList base64".to_owned());
        }
    }
    input.evasion.validate().map_err(|err| err.to_string())?;
    let mut relays: Vec<String> = input
        .relays
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();

    if !input.manifest_sources.is_empty() {
        let raw_key = input
            .manifest_key
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .ok_or_else(|| "manifest_key is required when manifest sources are set".to_owned())?;
        let _ =
            porta_wire::manifest::parse_verifying_keys(raw_key).map_err(|err| err.to_string())?;
        let secret_bytes = input
            .manifest_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.as_bytes().to_vec());
        let cache = input.cache_dir.as_deref().map(|dir| {
            crate::manifest::ManifestCache::beside(&dir.join("manifest-anchor"), raw_key)
        });
        match crate::manifest::resolve_manifest_with_protector_and_evasion(
            &input.manifest_sources,
            raw_key,
            secret_bytes.as_deref(),
            cache.as_ref(),
            &doh_urls,
            &bootstrap_tls,
            input.browser,
            input.evasion,
            protector,
            cancellation,
        )
        .await
        {
            Ok(manifest) => {
                let static_fallbacks = std::mem::take(&mut effective_urls);
                let has_bare_relay = relays.iter().any(|entry| !entry.contains('='));
                weights.clear();
                transports.clear();
                thumbprints.clear();
                gateway_snis.clear();
                gateway_ws_paths.clear();
                gateway_evasions.clear();
                gateway_ech_configs.clear();
                if manifest.gateways.len() > 1 {
                    relays.retain(|entry| entry.contains('='));
                }
                for gw in &manifest.gateways {
                    effective_urls.push(gw.url.clone());
                    weights.push(gw.weight);
                    transports.push(match gw.transport {
                        porta_wire::manifest::ManifestTransport::Auto => None,
                        other => Some(Transport::from(other)),
                    });
                    let tp = gw.thumbprint.trim();
                    thumbprints.push(if tp.is_empty() {
                        None
                    } else {
                        Some(tp.to_owned())
                    });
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
                    let ech = gw.ech_config.trim();
                    gateway_ech_configs.push(if ech.is_empty() {
                        None
                    } else {
                        Some(ech.to_owned())
                    });
                    for dial in &gw.dial {
                        relays.push(format!("{}={dial}", gw.url));
                    }
                }
                if !has_bare_relay {
                    for fallback in static_fallbacks {
                        if effective_urls.len() >= porta_wire::manifest::MAX_MANIFEST_GATEWAYS {
                            break;
                        }
                        let Ok(fallback_url) = Url::parse(&fallback) else {
                            continue;
                        };
                        let already_present = effective_urls.iter().any(|existing| {
                            Url::parse(existing)
                                .map(|parsed| same_gateway_origin(&parsed, &fallback_url))
                                .unwrap_or_else(|_| existing == &fallback)
                        });
                        if !already_present {
                            effective_urls.push(fallback);
                            weights.push(0);
                            transports.push(None);
                            thumbprints.push(None);
                            gateway_snis.push(None);
                            gateway_ws_paths.push(None);
                            gateway_evasions.push(Default::default());
                            gateway_ech_configs.push(None);
                        }
                    }
                }
                if input.doh_urls.is_empty() && !manifest.doh_urls.is_empty() {
                    doh_urls = crate::doh::parse_doh_urls(&manifest.doh_urls)?;
                }
            }
            Err(err) if !effective_urls.is_empty() => {
                let _ = err;
            }
            Err(err) => return Err(err.to_string()),
        }
    }

    if effective_urls.is_empty() {
        return Err("server URL (or manifest) is required".to_owned());
    }

    let mut gateways = Vec::with_capacity(effective_urls.len());
    for raw in &effective_urls {
        let url = Url::parse(raw).map_err(|err| format!("invalid server URL {raw:?}: {err}"))?;
        if url.scheme() != "https" || url.host_str().is_none() {
            return Err(format!("server URL {raw:?} must be an https:// origin"));
        }
        gateways.push(url);
    }

    let mapped_relays = relay_map(&gateways, &relays)?;
    let mut gateway_tls = Vec::with_capacity(gateways.len());
    for idx in 0..gateways.len() {
        if let Some(Some(tp)) = thumbprints.get(idx) {
            let cfg = crate::tls::config(input.ca_path.as_deref(), Some(tp), false)
                .map_err(|err| err.to_string())?;
            gateway_tls.push(Some(cfg));
        } else {
            gateway_tls.push(None);
        }
    }

    let resolve_semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_RESOLVES));
    let resolved_per_gateway =
        futures_util::future::join_all(gateways.iter().enumerate().map(|(idx, gw)| {
            let semaphore = Arc::clone(&resolve_semaphore);
            let pinned = mapped_relays.get(idx).cloned().unwrap_or_default();
            let doh_urls = &doh_urls;
            let bootstrap_tls = &bootstrap_tls;
            let browser = input.browser;
            async move {
                if !pinned.is_empty() {
                    return Ok::<Vec<SocketAddr>, String>(pinned);
                }
                let host = gw.host_str().unwrap_or_default().trim_matches(['[', ']']);
                let port = gw.port_or_known_default().unwrap_or(443);
                if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                    return Ok(vec![SocketAddr::new(ip, port)]);
                }
                let _permit = tokio::select! {
                    _ = cancellation.cancelled() => return Err("cancelled".to_owned()),
                    permit = semaphore.acquire_owned() => permit.map_err(|e| e.to_string())?,
                };
                crate::doh::resolve_host_resilient_with_protector(
                    doh_urls,
                    host,
                    port,
                    Some(bootstrap_tls),
                    browser,
                    protector,
                    cancellation,
                )
                .await
                .map_err(|err| err.to_string())
            }
        }))
        .await;

    let mut candidates = Vec::new();
    let mut last_resolve_err = None;
    for (idx, res) in resolved_per_gateway.into_iter().enumerate() {
        match res {
            Ok(addrs) => {
                for addr in addrs {
                    candidates.push(Candidate {
                        gateway: idx,
                        address: addr,
                    });
                }
            }
            Err(err) => last_resolve_err = Some(err),
        }
    }

    if candidates.is_empty() {
        return Err(last_resolve_err.unwrap_or_else(|| "no gateway addresses resolved".to_owned()));
    }

    let ordered = if candidates.len() > 1 {
        if input.skip_probes {
            order_unprobed_weighted(&gateways, &candidates, &weights)
        } else {
            let default_ech_bytes = default_ech_config
                .and_then(|raw| porta_wire::evasion::decode_ech_config_base64(raw).ok());
            let gateway_ech_bytes: Vec<Option<Vec<u8>>> = gateway_ech_configs
                .iter()
                .map(|entry| {
                    entry
                        .as_deref()
                        .and_then(|raw| porta_wire::evasion::decode_ech_config_base64(raw).ok())
                })
                .collect();
            let mut latencies = probe_with_options_sni_and_evasion(
                &gateways,
                &candidates,
                &default_tls,
                &gateway_tls,
                default_sni,
                &gateway_snis,
                input.evasion,
                &gateway_evasions,
                default_ech_bytes.as_deref(),
                &gateway_ech_bytes,
                &doh_urls,
                input.browser,
                protector,
                PROBE_TIMEOUT,
                cancellation,
            )
            .await;
            if latencies.iter().all(Option::is_none)
                && gateways_eligible_for_doh_rescue(&gateways, &mapped_relays, &doh_urls)
            {
                let rescued = rescue_gateways_via_doh(
                    &gateways,
                    &mapped_relays,
                    &[],
                    None,
                    input.browser,
                    protector,
                    cancellation,
                )
                .await;
                if !rescued.is_empty() && rescued != candidates {
                    candidates = rescued;
                    latencies = if candidates.len() > 1 {
                        probe_with_options_sni_and_evasion(
                            &gateways,
                            &candidates,
                            &default_tls,
                            &gateway_tls,
                            default_sni,
                            &gateway_snis,
                            input.evasion,
                            &gateway_evasions,
                            default_ech_bytes.as_deref(),
                            &gateway_ech_bytes,
                            &doh_urls,
                            input.browser,
                            protector,
                            PROBE_TIMEOUT,
                            cancellation,
                        )
                        .await
                    } else {
                        vec![None]
                    };
                }
            }
            let penalized = penalize_latencies(&gateways, &candidates, &latencies);
            order_weighted(&candidates, &penalized, &weights)
        }
    } else {
        candidates
    };

    Ok(ordered
        .into_iter()
        .map(|cand| {
            let effective_transport = if input.transport == Transport::Auto {
                transports
                    .get(cand.gateway)
                    .copied()
                    .flatten()
                    .unwrap_or(Transport::Auto)
            } else {
                input.transport
            };
            let effective_thumbprint = thumbprints
                .get(cand.gateway)
                .and_then(|tp| tp.clone())
                .or_else(|| default_thumbprint.map(str::to_owned))
                .unwrap_or_default();
            let effective_sni = gateway_snis
                .get(cand.gateway)
                .and_then(|sni| sni.clone())
                .or_else(|| default_sni.map(str::to_owned))
                .unwrap_or_default();
            let effective_ws_path = gateway_ws_paths
                .get(cand.gateway)
                .and_then(|ws| ws.clone())
                .or_else(|| default_ws_path.map(str::to_owned))
                .unwrap_or_default();
            let effective_evasion = gateway_evasions
                .get(cand.gateway)
                .copied()
                .map(|gw| gw.merge(input.evasion))
                .unwrap_or(input.evasion);
            let effective_ech_config = gateway_ech_configs
                .get(cand.gateway)
                .and_then(|ech| ech.clone())
                .or_else(|| default_ech_config.map(str::to_owned))
                .unwrap_or_default();
            let effective_weight = weights
                .get(cand.gateway)
                .copied()
                .unwrap_or_else(default_candidate_weight);
            let effective_doh_urls: Vec<String> =
                doh_urls.iter().map(ToString::to_string).collect();
            ResolvedCandidate {
                server: effective_urls[cand.gateway].clone(),
                remote_address: cand.address.to_string(),
                transport: effective_transport.as_str().to_owned(),
                thumbprint: effective_thumbprint,
                sni: effective_sni,
                ws_path: effective_ws_path,
                evasion: effective_evasion,
                ech_config: effective_ech_config,
                doh_urls: effective_doh_urls,
                weight: effective_weight,
            }
        })
        .collect())
}

/// Width of a latency tier within which gateway weights distribute connections
/// probabilistically to prevent thundering herds onto a single lowest-RTT VPS.
pub const LATENCY_BAND: Duration = Duration::from_millis(20);

/// Parses repeatable `GATEWAY_URL=IP[:PORT]` entries (such as China BGP transit
/// relays forwarding to specific overseas gateways) and returns a `Vec` aligned
/// with `gateways` holding pinned dial addresses per gateway.
pub fn relay_map(gateways: &[url::Url], relays: &[String]) -> Result<Vec<Vec<SocketAddr>>, String> {
    let mut mapped = vec![Vec::new(); gateways.len()];
    for entry in relays {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((raw_origin, raw_dial)) = entry.split_once('=') else {
            return Err(format!(
                "invalid --relay {entry:?}: expected GATEWAY_URL=IP[:PORT] (use --relay-address for a single-gateway relay)"
            ));
        };
        let target = Url::parse(raw_origin.trim())
            .map_err(|error| format!("invalid relay gateway URL {raw_origin:?}: {error}"))?;
        let Some(index) = gateways.iter().position(|gw| gw == &target) else {
            return Err(format!(
                "relay gateway {target} is not in the configured server list"
            ));
        };
        let default_port = gateways[index].port_or_known_default().unwrap_or(443);
        let addr = crate::tunnel::parse_dial_address(raw_dial, default_port)
            .map_err(|error| format!("invalid relay address for {target}: {error}"))?;
        if !mapped[index].contains(&addr) {
            mapped[index].push(addr);
        }
    }
    Ok(mapped)
}

/// Orders candidates fastest first. Unreachable endpoints follow in their
/// listed order, so failover still reaches them.
pub fn order(candidates: &[Candidate], latencies: &[Option<Duration>]) -> Vec<Candidate> {
    let mut indexed = candidates.iter().copied().enumerate().collect::<Vec<_>>();
    indexed.sort_by_key(|(index, _)| {
        (
            latencies.get(*index).copied().flatten().is_none(),
            latencies.get(*index).copied().flatten(),
            *index,
        )
    });
    indexed
        .into_iter()
        .map(|(_, candidate)| candidate)
        .collect()
}

/// Orders candidates using 25 ms latency bands and per-gateway `weights`
/// (default weight `100`; `0` = drain/standby):
/// - Healthy gateways within 25 ms of each tier's fastest candidate are sampled
///   without replacement proportional to their `weight`, spreading load across
///   nearby countries/nodes without sending users to distant continents.
/// - `weight == 0` reachable gateways follow positive-weight reachable gateways.
/// - Unreachable (`None`) endpoints follow last in profile order for failover.
pub fn order_weighted(
    candidates: &[Candidate],
    latencies: &[Option<Duration>],
    weights: &[u16],
) -> Vec<Candidate> {
    let mut rng = rand::rng();
    order_weighted_with_rng(candidates, latencies, weights, &mut rng)
}

pub fn order_weighted_with_rng<R: rand::Rng + ?Sized>(
    candidates: &[Candidate],
    latencies: &[Option<Duration>],
    weights: &[u16],
    rng: &mut R,
) -> Vec<Candidate> {
    let mut active: Vec<(usize, Candidate, Duration, Duration, u64)> = Vec::new();
    let mut drain: Vec<(usize, Candidate, Duration)> = Vec::new();
    let mut unreachable: Vec<(usize, Candidate)> = Vec::new();

    for (idx, &cand) in candidates.iter().enumerate() {
        let weight = weights.get(cand.gateway).copied().unwrap_or(100);
        match latencies.get(idx).copied().flatten() {
            Some(rtt) if weight > 0 => {
                let weight_u64 = u64::from(weight);
                // Smooth congestion cushion: gateways whose manifest weight has
                // been scaled below 100 due to tunnel/monthly-budget saturation
                // receive up to 36ms of virtual band score so nearby unloaded
                // countries (+20..50ms away) smoothly absorb new sessions before
                // the closest gateway hits `503 server-overloaded`.
                let load_cushion_ms =
                    ((100_u64.saturating_sub(weight_u64)) * MAX_LOAD_CUSHION_MS) / 100;
                let effective_rtt = rtt.saturating_add(Duration::from_millis(load_cushion_ms));
                active.push((idx, cand, effective_rtt, rtt, weight_u64));
            }
            Some(rtt) => drain.push((idx, cand, rtt)),
            None => unreachable.push((idx, cand)),
        }
    }

    active.sort_by_key(|(idx, _, effective_rtt, rtt, _)| (*effective_rtt, *rtt, *idx));
    drain.sort_by_key(|(idx, _, rtt)| (*rtt, *idx));

    let mut result = Vec::with_capacity(candidates.len());
    let mut cursor = 0;
    while cursor < active.len() {
        let floor = active[cursor].2;
        let ceiling = floor.saturating_add(LATENCY_BAND);
        let mut band_end = cursor + 1;
        while band_end < active.len() && active[band_end].2 <= ceiling {
            band_end += 1;
        }
        let mut band = active[cursor..band_end].to_vec();
        while !band.is_empty() {
            if band.len() == 1 {
                result.push(band.remove(0).1);
                break;
            }
            // Sample distinct gateways once per gateway weight so multi-IP
            // DNS records do not multiply a gateway's selection probability,
            // then emit the lowest-RTT candidate of the selected gateway.
            let mut distinct_gateways: Vec<(usize, u64)> = Vec::new();
            for item in &band {
                if !distinct_gateways
                    .iter()
                    .any(|(gw, _)| *gw == item.1.gateway)
                {
                    distinct_gateways.push((item.1.gateway, item.4));
                }
            }
            let total_weight: u64 = distinct_gateways.iter().map(|(_, w)| *w).sum();
            let ticket = rng.random_range(0..total_weight.max(1));
            let mut acc = 0_u64;
            let mut chosen_gateway = distinct_gateways.last().map_or(0, |(gw, _)| *gw);
            for &(gw, w) in &distinct_gateways {
                acc += w;
                if ticket < acc {
                    chosen_gateway = gw;
                    break;
                }
            }
            let chosen = band
                .iter()
                .position(|item| item.1.gateway == chosen_gateway)
                .unwrap_or(0);
            result.push(band.remove(chosen).1);
        }
        cursor = band_end;
    }

    result.extend(drain.into_iter().map(|(_, cand, _)| cand));
    result.extend(unreachable.into_iter().map(|(_, cand)| cand));
    result
}

/// Orders candidates without opening TCP/TLS latency probes (used when
/// refreshing manifests inside an active VPN tunnel where underlay RTT cannot
/// be measured directly). Positive-weight gateways are sampled proportionally
/// to `weight` (respecting load-cushioning and active endpoint failure
/// cooldowns), while `weight == 0` draining gateways rank strictly last.
pub fn order_unprobed_weighted(
    gateways: &[Url],
    candidates: &[Candidate],
    weights: &[u16],
) -> Vec<Candidate> {
    let mut rng = rand::rng();
    order_unprobed_weighted_with_rng(gateways, candidates, weights, &mut rng)
}

pub fn order_unprobed_weighted_with_rng<R: rand::Rng + ?Sized>(
    gateways: &[Url],
    candidates: &[Candidate],
    weights: &[u16],
    rng: &mut R,
) -> Vec<Candidate> {
    let synthetic = vec![Some(Duration::ZERO); candidates.len()];
    let penalized = penalize_latencies(gateways, candidates, &synthetic);
    order_weighted_with_rng(candidates, &penalized, weights, rng)
}

/// A human-readable summary of a probe, fastest first.
pub fn describe(
    candidates: &[Candidate],
    latencies: &[Option<Duration>],
    gateway_name: impl Fn(usize) -> String,
) -> String {
    let ordered = order(candidates, latencies);
    describe_ordered(&ordered, candidates, latencies, gateway_name)
}

/// Formats an already-ordered candidate slice with measured latencies.
pub fn describe_ordered(
    ordered: &[Candidate],
    candidates: &[Candidate],
    latencies: &[Option<Duration>],
    gateway_name: impl Fn(usize) -> String,
) -> String {
    ordered
        .iter()
        .map(|candidate| {
            let index = candidates
                .iter()
                .position(|known| known == candidate)
                .expect("ordered candidates come from the input");
            match latencies.get(index).copied().flatten() {
                Some(latency) => format!(
                    "{} {} ({} ms)",
                    gateway_name(candidate.gateway),
                    candidate.address,
                    latency.as_millis()
                ),
                None => format!(
                    "{} {} (no answer)",
                    gateway_name(candidate.gateway),
                    candidate.address
                ),
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(gateway: usize, port: u16) -> Candidate {
        Candidate {
            gateway,
            address: SocketAddr::from(([127, 0, 0, 1], port)),
        }
    }

    #[test]
    fn faster_endpoints_come_first_and_silent_ones_last() {
        let candidates = [
            candidate(0, 1),
            candidate(1, 2),
            candidate(2, 3),
            candidate(3, 4),
        ];
        let latencies = [
            Some(Duration::from_millis(80)),
            None,
            Some(Duration::from_millis(5)),
            None,
        ];
        assert_eq!(
            order(&candidates, &latencies),
            vec![candidates[2], candidates[0], candidates[1], candidates[3]]
        );
        let summary = describe(&candidates, &latencies, |gateway| format!("g{gateway}"));
        assert!(
            summary.starts_with("g2 127.0.0.1:3 (5 ms), g0"),
            "{summary}"
        );
        assert!(summary.ends_with("g3 127.0.0.1:4 (no answer)"), "{summary}");
    }

    #[test]
    fn weighted_ordering_balances_within_band_and_keeps_distant_and_drain_nodes_behind() {
        use rand::SeedableRng as _;

        let candidates = [
            candidate(0, 1001), // HK: 38ms, weight 50
            candidate(1, 1002), // JP: 44ms, weight 150 (within 25ms band of 38ms!)
            candidate(2, 1003), // US: 165ms, weight 200 (different latency band)
            candidate(3, 1004), // Drain node: 30ms, weight 0
            candidate(4, 1005), // Unreachable
        ];
        let latencies = [
            Some(Duration::from_millis(38)),
            Some(Duration::from_millis(44)),
            Some(Duration::from_millis(165)),
            Some(Duration::from_millis(30)),
            None,
        ];
        let weights = [50_u16, 150, 200, 0, 100];
        let mut rng = rand::rngs::StdRng::seed_from_u64(0x5eed_cafe);
        let mut jp_first = 0_usize;
        for _ in 0..400 {
            let ordered = order_weighted_with_rng(&candidates, &latencies, &weights, &mut rng);
            // First two must always be HK and JP (the 38-63ms band), followed by US, Drain, Unreachable
            assert!(ordered[0] == candidates[0] || ordered[0] == candidates[1]);
            assert!(ordered[1] == candidates[0] || ordered[1] == candidates[1]);
            assert_eq!(ordered[2], candidates[2]);
            assert_eq!(ordered[3], candidates[3]);
            assert_eq!(ordered[4], candidates[4]);
            if ordered[0] == candidates[1] {
                jp_first += 1;
            }
        }
        // Weight 150 / (50 + 150) = 75% expected (~300 of 400)
        assert!(
            (250..=350).contains(&jp_first),
            "expected ~75% JP selection, got {jp_first}/400"
        );
    }

    #[test]
    fn relay_map_assigns_per_gateway_dial_addresses() {
        let gateways = vec![
            Url::parse("https://jp1.example.com").unwrap(),
            Url::parse("https://sg1.example.com:8443").unwrap(),
        ];
        let mapped = relay_map(
            &gateways,
            &[
                "https://jp1.example.com=203.0.113.10".to_owned(),
                "https://sg1.example.com:8443=198.51.100.20:9443".to_owned(),
            ],
        )
        .unwrap();
        assert_eq!(mapped[0], vec!["203.0.113.10:443".parse().unwrap()]);
        assert_eq!(mapped[1], vec!["198.51.100.20:9443".parse().unwrap()]);
        assert!(relay_map(
            &gateways,
            &["https://unknown.example.com=1.2.3.4".to_owned()]
        )
        .is_err());
    }

    #[tokio::test]
    async fn probes_measure_listening_endpoints_and_time_out_others() {
        use tokio::io::AsyncReadExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap();
        // The endpoint accepts TCP and reads the client's first record, but
        // never answers TLS, so the probe still measures it.
        let first_record = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = [0; 6];
            stream.read_exact(&mut head).await.unwrap();
            head
        });
        // A bound but never accepting socket still completes the handshake,
        // so use a closed port for the unreachable case.
        let closed = {
            let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            socket.local_addr().unwrap()
        };
        let gateways = [Url::parse("https://gateway.example.com").unwrap()];
        let candidates = [
            Candidate {
                gateway: 0,
                address: open,
            },
            Candidate {
                gateway: 0,
                address: closed,
            },
        ];
        let tls = crate::tls::config(None, None, true).unwrap();
        let latencies = probe(
            &gateways,
            &candidates,
            &tls,
            Browser::Firefox,
            Duration::from_millis(500),
            &CancellationToken::new(),
        )
        .await;
        assert!(latencies[0].is_some());
        assert!(latencies[1].is_none());
        let head = first_record.await.unwrap();
        assert_eq!(head[0], 0x16, "a TLS handshake record");
        assert_eq!(head[5], 1, "carrying a ClientHello");
    }

    #[test]
    fn endpoint_cooldown_demotes_broken_low_rtt_cdn_edge_behind_healthy_gateway() {
        let _guard = crate::test_global_state_lock().blocking_lock();
        let gateways = [
            Url::parse("https://cdn-broken-test.example.com").unwrap(),
            Url::parse("https://jp-healthy-test.example.com").unwrap(),
            Url::parse("https://dead-test.example.com").unwrap(),
        ];
        let candidates = [
            Candidate {
                gateway: 0,
                address: "198.51.100.10:443".parse().unwrap(),
            },
            Candidate {
                gateway: 1,
                address: "203.0.113.20:443".parse().unwrap(),
            },
            Candidate {
                gateway: 2,
                address: "203.0.113.30:443".parse().unwrap(),
            },
        ];
        let raw_latencies = [
            Some(Duration::from_millis(8)),
            Some(Duration::from_millis(45)),
            None,
        ];
        let weights = [100_u16, 100, 100];

        record_endpoint_failure(gateways[0].as_str(), Some(candidates[0].address));
        let penalized = penalize_latencies(&gateways, &candidates, &raw_latencies);
        assert!(penalized[0].unwrap() >= Duration::from_millis(508));
        assert_eq!(penalized[1], Some(Duration::from_millis(45)));
        assert_eq!(penalized[2], None);

        let ordered = order_weighted(&candidates, &penalized, &weights);
        assert_eq!(ordered[0], candidates[1], "healthy 45ms gateway wins");
        assert_eq!(
            ordered[1], candidates[0],
            "penalized CDN edge stays ahead of dead node"
        );
        assert_eq!(ordered[2], candidates[2]);

        record_endpoint_success(gateways[0].as_str(), Some(candidates[0].address));
        let restored = penalize_latencies(&gateways, &candidates, &raw_latencies);
        assert_eq!(restored[0], Some(Duration::from_millis(8)));
    }

    #[test]
    fn quic_blackhole_demotes_auto_to_http2_until_cleared() {
        let _guard = crate::test_global_state_lock().blocking_lock();
        let origin = "https://quic-qos-test.example.com";
        let addr: SocketAddr = "198.51.100.77:443".parse().unwrap();
        assert!(!is_quic_demoted(origin, Some(addr)));

        record_quic_blackhole(origin, Some(addr));
        assert!(is_quic_demoted(origin, Some(addr)));
        assert!(is_quic_demoted(origin, None));

        clear_quic_blackhole(origin, Some(addr));
        assert!(!is_quic_demoted(origin, Some(addr)));
        assert!(!is_quic_demoted(origin, None));
    }

    #[test]
    fn tls_evasion_escalation_climbs_without_downgrading() {
        let _guard = crate::test_global_state_lock().blocking_lock();
        let addr: SocketAddr = "198.51.100.88:443".parse().unwrap();
        assert_eq!(tls_evasion_escalation_level(addr), 0);
        assert!(!is_tls_evasion_escalated(addr));

        record_tls_evasion_escalation(addr);
        assert_eq!(tls_evasion_escalation_level(addr), 1);
        assert!(is_tls_evasion_escalated(addr));

        record_tls_evasion_escalation_level(addr, 2);
        assert_eq!(tls_evasion_escalation_level(addr), 2);

        // Recording a lower level while level 2 is active must not downgrade.
        record_tls_evasion_escalation_level(addr, 1);
        assert_eq!(tls_evasion_escalation_level(addr), 2);
    }

    #[test]
    fn load_cushion_sheds_heavily_loaded_gateway_to_nearby_country_without_picking_distant_continent(
    ) {
        use rand::SeedableRng as _;

        let candidates = [
            candidate(0, 2001), // Tokyo: 38ms physical RTT, 90% full -> weight 10
            candidate(1, 2002), // Singapore: 68ms physical RTT (+30ms), unloaded -> weight 100
            candidate(2, 2003), // Frankfurt: 185ms physical RTT, unloaded -> weight 100
        ];
        let latencies = [
            Some(Duration::from_millis(38)),
            Some(Duration::from_millis(68)),
            Some(Duration::from_millis(185)),
        ];
        let weights = [10_u16, 100, 100];
        let mut rng = rand::rngs::StdRng::seed_from_u64(0x1234_5678);
        let mut sg_first = 0_usize;
        for _ in 0..300 {
            let ordered = order_weighted_with_rng(&candidates, &latencies, &weights, &mut rng);
            assert_eq!(
                ordered[2], candidates[2],
                "cross-continent Frankfurt must stay behind regional gateways"
            );
            if ordered[0] == candidates[1] {
                sg_first += 1;
            }
        }
        // Without load cushion, 68ms > 38ms + 20ms would send 0% to Singapore!
        // With load cushion (38ms + 32ms = 70ms vs 68ms), Singapore absorbs ~91% (100/110).
        assert!(
            sg_first >= 240,
            "expected unloaded nearby Singapore gateway to absorb majority of sessions, got {sg_first}/300"
        );
    }

    #[tokio::test]
    async fn persistent_lkg_endpoint_cache_rescues_cold_boot_under_total_dns_blackout() {
        let _guard = crate::test_global_state_lock().lock().await;
        let temp_dir = tempfile::tempdir().unwrap();
        set_lkg_cache_dir(Some(temp_dir.path()));

        let origin = "https://lkg-coldboot-gw.porta-edge.io:8443";
        let verified_addr: SocketAddr = "198.51.100.212:8443".parse().unwrap();
        record_verified_endpoint(origin, verified_addr);
        assert!(temp_dir.path().join(LKG_CACHE_FILENAME).is_file());

        // Simulate a cold app restart by wiping in-memory LKG state and reloading from disk.
        LAST_KNOWN_GOOD.lock().unwrap().clear();
        assert!(lookup_lkg_addresses_for_host("lkg-coldboot-gw.porta-edge.io", 8443).is_empty());

        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_doh = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let cancel = CancellationToken::new();
        let resolved = resolve_profile_candidates(
            &ResolveCandidatesInput {
                server_urls: vec![origin.to_owned()],
                doh_urls: vec![format!("https://{dead_doh}/dns-query")],
                cache_dir: Some(temp_dir.path().to_path_buf()),
                ..ResolveCandidatesInput::default()
            },
            None,
            &cancel,
        )
        .await
        .unwrap();
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].server, origin);
        assert_eq!(resolved[0].remote_address, verified_addr.to_string());

        LAST_KNOWN_GOOD.lock().unwrap().clear();
        *LKG_CACHE_PATH.lock().unwrap() = None;
    }

    #[tokio::test]
    async fn skip_probes_orders_active_manifest_gateways_ahead_of_draining_without_tls_probes() {
        let _guard = crate::test_global_state_lock().lock().await;
        let temp_dir = tempfile::tempdir().unwrap();
        let signing = p256::ecdsa::SigningKey::from_bytes((&[53_u8; 32]).into()).unwrap();
        let public_key =
            porta_wire::manifest::encode_verifying_key(signing.verifying_key()).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let gateway_probe_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let drain_gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let drain_gw_addr = drain_gw_listener.local_addr().unwrap();
        let active_gw_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let active_gw_addr = active_gw_listener.local_addr().unwrap();
        for listener in [drain_gw_listener, active_gw_listener] {
            let hits = Arc::clone(&gateway_probe_hits);
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    drop(stream);
                }
            });
        }

        let payload = porta_wire::manifest::Manifest {
            version: porta_wire::manifest::MANIFEST_VERSION,
            sequence: 12,
            issued_at: now - 10,
            expires_at: now + 3600,
            gateways: vec![
                porta_wire::manifest::ManifestGateway {
                    url: "https://draining-jp.porta-edge.io:8443".to_owned(),
                    dial: vec![drain_gw_addr],
                    weight: 0,
                    transport: porta_wire::manifest::ManifestTransport::Auto,
                    region: "jp".to_owned(),
                    thumbprint: String::new(),
                    sni: String::new(),
                    ws_path: String::new(),
                    evasion: Default::default(),
                    ech_config: String::new(),
                },
                porta_wire::manifest::ManifestGateway {
                    url: "https://active-sg.porta-edge.io:8443".to_owned(),
                    dial: vec![active_gw_addr],
                    weight: 150,
                    transport: porta_wire::manifest::ManifestTransport::Auto,
                    region: "sg".to_owned(),
                    thumbprint: String::new(),
                    sni: "cdn.benign.example.com".to_owned(),
                    ws_path: "/api/v2/realtime".to_owned(),
                    evasion: Default::default(),
                    ech_config: String::new(),
                },
            ],
            bootstrap_urls: Vec::new(),
            doh_urls: Vec::new(),
        };
        let signed =
            porta_wire::manifest::sign_payload(&signing, &serde_json::to_vec(&payload).unwrap())
                .unwrap();
        let cache = crate::manifest::ManifestCache::beside(
            &temp_dir.path().join("manifest-anchor"),
            &public_key,
        );
        cache
            .save(payload.sequence, &serde_json::to_string(&signed).unwrap())
            .unwrap();

        let reset_manifest_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_manifest = reset_manifest_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = reset_manifest_listener.accept().await {
                drop(stream);
            }
        });

        let cancel = CancellationToken::new();
        let resolved = resolve_profile_candidates(
            &ResolveCandidatesInput {
                manifest_sources: vec![format!("https://{dead_manifest}/v1/manifest")],
                manifest_key: Some(public_key),
                cache_dir: Some(temp_dir.path().to_path_buf()),
                skip_probes: true,
                ..ResolveCandidatesInput::default()
            },
            None,
            &cancel,
        )
        .await
        .unwrap();

        assert_eq!(
            gateway_probe_hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "skip_probes must never open TCP/TLS probe connections to manifest gateways"
        );
        assert_eq!(resolved.len(), 2);
        assert_eq!(resolved[0].server, "https://active-sg.porta-edge.io:8443");
        assert_eq!(resolved[0].sni, "cdn.benign.example.com");
        assert_eq!(resolved[0].ws_path, "/api/v2/realtime");
        assert_eq!(resolved[0].weight, 150);
        assert_eq!(resolved[1].server, "https://draining-jp.porta-edge.io:8443");
        assert_eq!(resolved[1].weight, 0);
    }

    #[test]
    fn proactive_drain_migration_triggers_only_when_active_drains_and_healthy_peer_exists() {
        let hk = Url::parse("https://hk1.porta-edge.io:443").unwrap();
        let hk_implicit = Url::parse("https://HK1.porta-edge.io").unwrap();
        let jp = Url::parse("https://jp1.porta-edge.io").unwrap();
        let sg = Url::parse("https://sg1.porta-edge.io").unwrap();

        // Active still has positive weight (including case/default-port equivalence) -> stay put.
        assert!(!should_migrate_draining_gateway(
            &hk,
            &[hk_implicit.clone(), jp.clone()],
            &[100, 100],
        ));
        // Active weight dropped to 0 and healthy alternative exists -> migrate!
        assert!(should_migrate_draining_gateway(
            &hk,
            &[hk_implicit.clone(), jp.clone()],
            &[0, 100],
        ));
        // Active gateway retired/removed from manifest and healthy alternative exists -> migrate!
        assert!(should_migrate_draining_gateway(
            &hk,
            &[jp.clone(), sg.clone()],
            &[50, 100],
        ));
        // All gateways have weight 0 (no healthy replacement) -> never churn!
        assert!(!should_migrate_draining_gateway(
            &hk,
            &[hk_implicit, jp],
            &[0, 0],
        ));

        for _ in 0..16 {
            let jitter = jittered_drain_migration_delay();
            assert!(jitter >= DRAIN_MIGRATION_MIN_JITTER && jitter <= DRAIN_MIGRATION_MAX_JITTER);
        }
    }
}
