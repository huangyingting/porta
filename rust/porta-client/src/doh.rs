//! Censorship-resistant DNS-over-HTTPS (RFC 8484 `application/dns-message`)
//! resolver shaped with the client's browser TLS and HTTP/2 fingerprint.
//!
//! On networks where UDP/53 is poisoned (such as the Great Firewall of China),
//! clients resolve gateway `A`/`AAAA` addresses and decentralized manifest
//! `TXT` records over HTTPS to numeric-IP public DoH resolvers (`223.5.5.5`
//! AliDNS, `1.12.12.12` DNSPod, `1.1.1.1` Cloudflare) or custom DoH URLs.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use http::{Method, Request, StatusCode};
use rand::RngExt as _;
use rustls::pki_types::ServerName;
use tokio::net::TcpSocket;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;
use url::Url;

use crate::fingerprint::Browser;
use crate::tunnel::{tcp_socket_descriptor, ClientError, SocketProtector};

/// Built-in numeric-IP DoH endpoints requiring zero UDP/53 bootstrap:
/// uncensored global IP-SAN endpoints (`1.1.1.1` Cloudflare, `9.9.9.9` Quad9 —
/// IP-literal TLS omits plaintext SNI per RFC 6066) are queried first across
/// independent ASNs so target gateway names never leak to domestic resolvers or
/// hit domestic DNS sinkholes when global DoH is reachable, followed by
/// mainland China resolvers (`223.5.5.5`, `1.12.12.12`) and secondary IPv4/IPv6
/// endpoints raced with a 250ms Happy-Eyeballs stagger during blackouts.
pub const DEFAULT_DOH_URLS: &[&str] = &[
    "https://1.1.1.1/dns-query",
    "https://9.9.9.9/dns-query",
    "https://223.5.5.5/dns-query",
    "https://1.12.12.12/dns-query",
    "https://1.0.0.1/dns-query",
    "https://[2606:4700:4700::1111]/dns-query",
    "https://[2400:3200::1]/dns-query",
];

const DOH_CONTENT_TYPE: &str = "application/dns-message";
const DOH_TIMEOUT: Duration = Duration::from_secs(5);
const DOH_STAGGER_DELAY: Duration = Duration::from_millis(250);
const MAX_CONCURRENT_DOH: usize = 4;
const DOH_COOLDOWN_DURATION: Duration = Duration::from_secs(90);
const MAX_DNS_MESSAGE: usize = 64 * 1024;
const MIN_CACHE_TTL: Duration = Duration::from_secs(15);
const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(60);
const MAX_CACHE_TTL: Duration = Duration::from_secs(300);
/// RFC 8767 `stale-if-error` retention window: expired DoH/DNS records remain
/// available for up to 24 hours strictly as a last-resort rescue when all live
/// DoH resolvers and system DNS are simultaneously blocked or returning bogons.
const STALE_DNS_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const MAX_CACHE_ENTRIES: usize = 256;
const QTYPE_A: u16 = 1;
const QTYPE_CNAME: u16 = 5;
const QTYPE_TXT: u16 = 16;
const QTYPE_AAAA: u16 = 28;
const QTYPE_HTTPS: u16 = 65;
const QCLASS_IN: u16 = 1;
const SVC_PARAM_KEY_ECH: u16 = 5;

#[derive(Clone)]
struct CachedDnsIps {
    ips: Vec<IpAddr>,
    expires_at: Instant,
    stale_until: Instant,
}

#[derive(Clone)]
struct CachedDnsEch {
    ech_config_list: Option<Vec<u8>>,
    expires_at: Instant,
}

type DnsCacheMap = HashMap<(String, String), CachedDnsIps>;
type DnsEchCacheMap = HashMap<(String, String), CachedDnsEch>;
type DohCooldownMap = HashMap<String, Instant>;
type DohH2PoolKey = (String, usize, u8);
type DohH2PoolMap = HashMap<DohH2PoolKey, PooledDohH2>;

const MAX_DOH_H2_POOL_ENTRIES: usize = 16;
const DOH_H2_IDLE_TTL: Duration = Duration::from_secs(45);

#[derive(Clone)]
struct PooledDohH2 {
    requests: h2::client::SendRequest<Bytes>,
    _driver: Arc<AbortOnDropHandle<Result<(), h2::Error>>>,
    tls_weak: std::sync::Weak<rustls::ClientConfig>,
    dialed_addr: SocketAddr,
    last_used: Instant,
}

fn dns_ip_cache() -> &'static Mutex<DnsCacheMap> {
    static CACHE: OnceLock<Mutex<DnsCacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn dns_ech_cache() -> &'static Mutex<DnsEchCacheMap> {
    static CACHE: OnceLock<Mutex<DnsEchCacheMap>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn doh_cooldowns() -> &'static Mutex<DohCooldownMap> {
    static COOLDOWNS: OnceLock<Mutex<DohCooldownMap>> = OnceLock::new();
    COOLDOWNS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn doh_h2_pool() -> &'static Mutex<DohH2PoolMap> {
    static POOL: OnceLock<Mutex<DohH2PoolMap>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn browser_pool_tag(browser: Browser) -> u8 {
    match browser {
        Browser::Chrome => 1,
        Browser::Edge => 2,
        Browser::Firefox => 3,
    }
}

fn doh_pool_key(
    resolver: &Url,
    host: &str,
    port: u16,
    tls: &Arc<rustls::ClientConfig>,
    browser: Browser,
) -> DohH2PoolKey {
    (
        format!(
            "{}://{}:{}",
            resolver.scheme(),
            host.to_ascii_lowercase(),
            port
        ),
        Arc::as_ptr(tls) as usize,
        browser_pool_tag(browser),
    )
}

fn get_pooled_doh_h2(key: &DohH2PoolKey, tls: &Arc<rustls::ClientConfig>) -> Option<PooledDohH2> {
    let now = Instant::now();
    let mut guard = doh_h2_pool().lock().ok()?;
    guard.retain(|_, entry| now.saturating_duration_since(entry.last_used) < DOH_H2_IDLE_TTL);
    let entry = guard.get_mut(key)?;
    if !entry
        .tls_weak
        .upgrade()
        .is_some_and(|cached| Arc::ptr_eq(&cached, tls))
    {
        guard.remove(key);
        return None;
    }
    entry.last_used = now;
    Some(entry.clone())
}

fn evict_pooled_doh_h2(key: &DohH2PoolKey) {
    if let Ok(mut guard) = doh_h2_pool().lock() {
        guard.remove(key);
    }
}

fn store_pooled_doh_h2(key: DohH2PoolKey, entry: PooledDohH2) {
    let now = Instant::now();
    let Ok(mut guard) = doh_h2_pool().lock() else {
        return;
    };
    guard.retain(|_, item| now.saturating_duration_since(item.last_used) < DOH_H2_IDLE_TTL);
    if guard.len() >= MAX_DOH_H2_POOL_ENTRIES && !guard.contains_key(&key) {
        if let Some(oldest_key) = guard
            .iter()
            .min_by_key(|(_, item)| item.last_used)
            .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }
    }
    guard.insert(key, entry);
}

fn note_doh_failure(resolver: &Url) {
    let Some(until) = Instant::now().checked_add(DOH_COOLDOWN_DURATION) else {
        return;
    };
    if let Ok(mut guard) = doh_cooldowns().lock() {
        let now = Instant::now();
        guard.retain(|_, exp| *exp > now);
        if guard.len() < MAX_CACHE_ENTRIES {
            guard.insert(resolver.as_str().to_owned(), until);
        }
    }
}

fn note_doh_success(resolver: &Url) {
    if let Ok(mut guard) = doh_cooldowns().lock() {
        guard.remove(resolver.as_str());
    }
}

/// Orders `doh_urls` with healthy resolvers ahead of resolvers currently in a
/// 90-second failure/poisoning cooldown so subsequent hostname lookups do not
/// repeatedly stall on blackholed DoH endpoints, while still keeping cooled-down
/// resolvers at the tail if every healthy resolver also fails.
fn order_resolvers_by_cooldown(doh_urls: &[Url]) -> Vec<&Url> {
    let now = Instant::now();
    let Ok(mut guard) = doh_cooldowns().lock() else {
        return doh_urls.iter().collect();
    };
    guard.retain(|_, until| *until > now);
    if guard.is_empty() {
        return doh_urls.iter().collect();
    }
    let mut healthy = Vec::with_capacity(doh_urls.len());
    let mut cooling = Vec::new();
    for url in doh_urls {
        if guard.contains_key(url.as_str()) {
            cooling.push(url);
        } else {
            healthy.push(url);
        }
    }
    healthy.extend(cooling);
    healthy
}

/// Resets transient network-dependent DoH state (per-resolver cooldowns and
/// cached NAT64 `/96` prefix discovery) when the device roams between networks.
pub fn clear_doh_runtime_state() {
    if let Ok(mut guard) = doh_cooldowns().lock() {
        guard.clear();
    }
    if let Ok(mut guard) = nat64_prefix_cache().lock() {
        *guard = None;
    }
    if let Ok(mut guard) = doh_h2_pool().lock() {
        guard.clear();
    }
    if let Ok(mut guard) = dns_ech_cache().lock() {
        guard.clear();
    }
}

fn lookup_cached_ech(doh_urls: &[Url], host: &str) -> Option<Option<Vec<u8>>> {
    let key = (cache_resolver_key(doh_urls), host.to_ascii_lowercase());
    let now = Instant::now();
    let mut guard = dns_ech_cache().lock().ok()?;
    match guard.get(&key) {
        Some(entry) if entry.expires_at > now => Some(entry.ech_config_list.clone()),
        Some(_) => {
            guard.remove(&key);
            None
        }
        None => None,
    }
}

fn store_cached_ech(
    doh_urls: &[Url],
    host: &str,
    ech_config_list: Option<Vec<u8>>,
    min_ttl_secs: Option<u32>,
) {
    let ttl = if ech_config_list.is_some() {
        match min_ttl_secs {
            Some(0) => return,
            Some(secs) => Duration::from_secs(u64::from(secs)).min(MAX_CACHE_TTL),
            None => DEFAULT_CACHE_TTL,
        }
    } else {
        // Negative ECH cache stays brief so newly published HTTPS records are
        // picked up quickly without hammering resolvers on every reconnect.
        MIN_CACHE_TTL
    };
    let now = Instant::now();
    let Some(expires_at) = now.checked_add(ttl) else {
        return;
    };
    let Ok(mut guard) = dns_ech_cache().lock() else {
        return;
    };
    guard.retain(|_, entry| entry.expires_at > now);
    if guard.len() >= MAX_CACHE_ENTRIES {
        if let Some(oldest_key) = guard
            .iter()
            .min_by_key(|(_, entry)| entry.expires_at)
            .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }
    }
    guard.insert(
        (cache_resolver_key(doh_urls), host.to_ascii_lowercase()),
        CachedDnsEch {
            ech_config_list,
            expires_at,
        },
    );
}

fn cache_resolver_key(doh_urls: &[Url]) -> String {
    let mut key = String::new();
    for (idx, url) in doh_urls.iter().enumerate() {
        if idx > 0 {
            key.push(',');
        }
        key.push_str(url.as_str());
    }
    key
}

fn lookup_cached_ips(doh_urls: &[Url], host: &str) -> Option<Vec<IpAddr>> {
    let key = (cache_resolver_key(doh_urls), host.to_ascii_lowercase());
    let now = Instant::now();
    let mut guard = dns_ip_cache().lock().ok()?;
    match guard.get(&key) {
        Some(entry) if entry.expires_at > now => Some(entry.ips.clone()),
        Some(entry) if entry.stale_until <= now => {
            guard.remove(&key);
            None
        }
        _ => None,
    }
}

fn lookup_stale_cached_ips(doh_urls: &[Url], host: &str) -> Option<Vec<IpAddr>> {
    let host_lower = host.to_ascii_lowercase();
    let exact_key = (cache_resolver_key(doh_urls), host_lower);
    let now = Instant::now();
    let mut guard = dns_ip_cache().lock().ok()?;
    guard.retain(|_, entry| entry.stale_until > now);
    guard.get(&exact_key).map(|entry| entry.ips.clone())
}

fn store_cached_ips(doh_urls: &[Url], host: &str, ips: &[IpAddr], min_ttl_secs: Option<u32>) {
    if ips.is_empty() {
        return;
    }
    let key = (cache_resolver_key(doh_urls), host.to_ascii_lowercase());
    let ttl = match min_ttl_secs {
        Some(0) => {
            if let Ok(mut guard) = dns_ip_cache().lock() {
                guard.remove(&key);
            }
            return;
        }
        Some(secs) => Duration::from_secs(u64::from(secs)).min(MAX_CACHE_TTL),
        None => DEFAULT_CACHE_TTL,
    };
    let now = Instant::now();
    let Some(expires_at) = now.checked_add(ttl) else {
        return;
    };
    let stale_until = now
        .checked_add(STALE_DNS_MAX_AGE.max(ttl))
        .unwrap_or(expires_at);
    let Ok(mut guard) = dns_ip_cache().lock() else {
        return;
    };
    guard.retain(|_, entry| entry.stale_until > now);
    if guard.len() >= MAX_CACHE_ENTRIES {
        if let Some(oldest_key) = guard
            .iter()
            .min_by_key(|(_, entry)| entry.stale_until)
            .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
        }
    }
    guard.insert(
        key,
        CachedDnsIps {
            ips: ips.to_vec(),
            expires_at,
            stale_until,
        },
    );
}

/// Returns `true` when `ip` is currently recorded in the unauthenticated
/// system UDP/53 (`"system"`) cache for `host`.
///
/// GFW DNS injectors return real foreign global unicast IPs (e.g. Facebook
/// `31.13.x.x` or Twitter `199.59.x.x`) that pass bogon checks; when a TLS
/// handshake to such an IP fails certificate verification or TCP/QUIC dial,
/// callers check this predicate to confirm the address came from system DNS
/// (rather than an explicit `--relay`) before rescuing over encrypted DoH.
pub fn was_resolved_by_system_dns(host: &str, ip: IpAddr) -> bool {
    let clean = host
        .trim()
        .trim_end_matches('.')
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    let Ok(guard) = dns_ip_cache().lock() else {
        return false;
    };
    guard
        .get(&(cache_resolver_key(&[]), clean))
        .is_some_and(|entry| entry.ips.contains(&ip))
}

/// Purges any cached system UDP/53 (`""`) resolution for `host` so
/// forged unicast answers cannot be reused or resurrected by stale-if-error.
pub fn evict_system_dns_cache(host: &str) {
    let clean = host
        .trim()
        .trim_end_matches('.')
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    if let Ok(mut guard) = dns_ip_cache().lock() {
        guard.remove(&(cache_resolver_key(&[]), clean));
    }
}

#[cfg(test)]
pub(crate) fn seed_doh_dns_cache_for_test(doh_urls: &[Url], host: &str, ips: &[IpAddr]) {
    store_cached_ips(doh_urls, host, ips, Some(60));
}

#[cfg(test)]
pub(crate) fn seed_system_dns_cache_for_test(host: &str, ips: &[IpAddr]) {
    store_cached_ips(&[], host, ips, Some(60));
}

/// Evicts any poisoned system UDP/53 cache entry for `host` and resolves
/// `host:port` strictly over encrypted DoH (`doh_urls`, or [`builtin_doh_urls`]
/// when empty) without falling back to unauthenticated `lookup_host`.
pub async fn rescue_host_via_doh_with_protector(
    doh_urls: &[Url],
    doh_tls: Option<&Arc<rustls::ClientConfig>>,
    host: &str,
    port: u16,
    browser: Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    cancellation: &CancellationToken,
) -> Result<Vec<SocketAddr>, ClientError> {
    let host = host.trim().trim_end_matches('.').trim_matches(['[', ']']);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    evict_system_dns_cache(host);
    let builtin;
    let effective_urls: &[Url] = if doh_urls.is_empty() {
        if is_local_or_reserved_domain(host) {
            return Err(ClientError::unavailable(format!(
                "local/reserved host {host} is not eligible for public DoH rescue"
            )));
        }
        builtin = builtin_doh_urls();
        &builtin
    } else {
        doh_urls
    };
    let fallback_tls;
    let tls = match doh_tls {
        Some(cfg) => cfg,
        None => {
            fallback_tls = default_doh_tls()?;
            &fallback_tls
        }
    };
    resolve_ips_with_protector(
        effective_urls,
        host,
        port,
        tls,
        browser,
        protector,
        cancellation,
    )
    .await
}

#[cfg(test)]
pub(crate) fn clear_dns_ip_cache() {
    if let Ok(mut guard) = dns_ip_cache().lock() {
        guard.clear();
    }
    clear_doh_runtime_state();
}

/// Built-in numeric-IP [`DEFAULT_DOH_URLS`] parsed as [`Url`]s.
pub fn builtin_doh_urls() -> Vec<Url> {
    DEFAULT_DOH_URLS
        .iter()
        .filter_map(|raw| Url::parse(raw).ok())
        .collect()
}

/// Shared platform WebPKI TLS configuration used when querying built-in
/// numeric-IP DoH resolvers (`1.1.1.1`, `223.5.5.5`, etc.) so custom gateway
/// CA or thumbprint settings never break public DoH certificate verification.
pub fn default_doh_tls() -> Result<Arc<rustls::ClientConfig>, ClientError> {
    static TLS: OnceLock<Result<Arc<rustls::ClientConfig>, String>> = OnceLock::new();
    match TLS.get_or_init(|| crate::tls::platform_config().map_err(|err| err.to_string())) {
        Ok(cfg) => Ok(cfg.clone()),
        Err(msg) => Err(ClientError::permanent(msg.clone())),
    }
}

/// Returns `true` for local/LAN/RFC 2606 reserved names that must not be sent
/// to public internet DoH resolvers when no explicit `--doh` was configured.
pub fn is_local_or_reserved_domain(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    !lower.contains('.')
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".lan")
        || lower.ends_with(".home.arpa")
        || lower == "invalid"
        || lower.ends_with(".invalid")
        || lower == "test"
        || lower.ends_with(".test")
        || lower == "example"
        || lower.ends_with(".example")
        || lower == "example.com"
        || lower.ends_with(".example.com")
        || lower == "example.net"
        || lower.ends_with(".example.net")
        || lower == "example.org"
        || lower.ends_with(".example.org")
}

/// Parses `--doh` settings (`"auto"` expands to [`DEFAULT_DOH_URLS`]; comma-
/// separated or repeated `https://` URLs are validated).
pub fn parse_doh_urls(values: &[String]) -> Result<Vec<Url>, String> {
    let mut urls = Vec::new();
    let mut seen = HashSet::new();
    for raw in values {
        for item in raw
            .split(',')
            .map(str::trim)
            .filter(|item| !item.is_empty())
        {
            if item.eq_ignore_ascii_case("auto") {
                for builtin in DEFAULT_DOH_URLS {
                    let parsed = Url::parse(builtin).expect("built-in DoH URL is valid");
                    if seen.insert(parsed.as_str().to_owned()) {
                        urls.push(parsed);
                    }
                }
                continue;
            }
            let parsed =
                Url::parse(item).map_err(|error| format!("invalid DoH URL {item:?}: {error}"))?;
            if parsed.scheme() != "https"
                || parsed.host_str().is_none()
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.fragment().is_some()
            {
                return Err(format!("DoH URL {item:?} must be an https:// endpoint"));
            }
            if seen.insert(parsed.as_str().to_owned()) {
                urls.push(parsed);
            }
        }
    }
    Ok(urls)
}

/// Resolves `A` and `AAAA` records for `host` via the configured DoH endpoints,
/// returning IPv4 endpoints ahead of IPv6 endpoints and rejecting DNS sinkhole
/// / bogon answers (`0.0.0.0`, `127.0.0.0/8`, `::`, `::1`, link-local, etc.).
pub async fn resolve_ips(
    doh_urls: &[Url],
    host: &str,
    port: u16,
    tls: &Arc<rustls::ClientConfig>,
    browser: Browser,
    cancellation: &CancellationToken,
) -> Result<Vec<SocketAddr>, ClientError> {
    resolve_ips_with_protector(doh_urls, host, port, tls, browser, None, cancellation).await
}

enum DohAttemptOutcome<T> {
    Winner(T),
    EmptyClean(ClientError),
    Failed(ClientError),
    Cancelled,
}

/// Races ordered DoH resolvers with a 250ms Happy-Eyeballs stagger (up to
/// [`MAX_CONCURRENT_DOH`] in flight) so blackholed international DoH IPs never
/// cause multi-resolver sequential `5s` timeouts while fast primary resolvers
/// still win before secondary resolvers are ever contacted.
async fn race_doh_resolvers<T, F, Fut>(
    ordered_resolvers: Vec<Url>,
    cancellation: &CancellationToken,
    mut attempt: F,
    fallback_error: impl FnOnce() -> ClientError,
) -> Result<T, ClientError>
where
    F: FnMut(Url, CancellationToken) -> Fut,
    Fut: std::future::Future<Output = (Url, DohAttemptOutcome<T>)>,
{
    use futures_util::stream::{FuturesUnordered, StreamExt as _};

    if ordered_resolvers.is_empty() {
        return Err(fallback_error());
    }
    if ordered_resolvers.len() == 1 {
        let single = ordered_resolvers.into_iter().next().expect("len == 1");
        if cancellation.is_cancelled() {
            return Err(ClientError::Closed);
        }
        let (resolver, outcome) = attempt(single, cancellation.child_token()).await;
        return match outcome {
            DohAttemptOutcome::Winner(value) => {
                note_doh_success(&resolver);
                Ok(value)
            }
            DohAttemptOutcome::EmptyClean(err) => {
                note_doh_success(&resolver);
                Err(err)
            }
            DohAttemptOutcome::Failed(err) => {
                if !cancellation.is_cancelled() {
                    note_doh_failure(&resolver);
                }
                Err(err)
            }
            DohAttemptOutcome::Cancelled => Err(ClientError::Closed),
        };
    }

    let race_cancel = cancellation.child_token();
    let mut in_flight = FuturesUnordered::new();
    let mut next_idx = 0usize;
    let mut last_error: Option<ClientError> = None;

    in_flight.push(attempt(
        ordered_resolvers[next_idx].clone(),
        race_cancel.clone(),
    ));
    next_idx += 1;

    let stagger = tokio::time::sleep(DOH_STAGGER_DELAY);
    tokio::pin!(stagger);

    while next_idx < ordered_resolvers.len() || !in_flight.is_empty() {
        let can_stagger_next =
            next_idx < ordered_resolvers.len() && in_flight.len() < MAX_CONCURRENT_DOH;
        tokio::select! {
            _ = cancellation.cancelled() => {
                race_cancel.cancel();
                return Err(ClientError::Closed);
            }
            Some((resolver, outcome)) = in_flight.next(), if !in_flight.is_empty() => {
                match outcome {
                    DohAttemptOutcome::Winner(value) => {
                        note_doh_success(&resolver);
                        race_cancel.cancel();
                        return Ok(value);
                    }
                    DohAttemptOutcome::EmptyClean(err) => {
                        note_doh_success(&resolver);
                        last_error = Some(err);
                    }
                    DohAttemptOutcome::Failed(err) => {
                        if !race_cancel.is_cancelled() {
                            note_doh_failure(&resolver);
                        }
                        last_error = Some(err);
                    }
                    DohAttemptOutcome::Cancelled => {
                        if cancellation.is_cancelled() {
                            race_cancel.cancel();
                            return Err(ClientError::Closed);
                        }
                    }
                }
                if next_idx < ordered_resolvers.len() && in_flight.len() < MAX_CONCURRENT_DOH {
                    in_flight.push(attempt(
                        ordered_resolvers[next_idx].clone(),
                        race_cancel.clone(),
                    ));
                    next_idx += 1;
                    stagger
                        .as_mut()
                        .reset(tokio::time::Instant::now() + DOH_STAGGER_DELAY);
                }
            }
            _ = &mut stagger, if can_stagger_next => {
                in_flight.push(attempt(
                    ordered_resolvers[next_idx].clone(),
                    race_cancel.clone(),
                ));
                next_idx += 1;
                stagger
                    .as_mut()
                    .reset(tokio::time::Instant::now() + DOH_STAGGER_DELAY);
            }
        }
    }

    Err(last_error.unwrap_or_else(fallback_error))
}

pub async fn resolve_ips_with_protector(
    doh_urls: &[Url],
    host: &str,
    port: u16,
    tls: &Arc<rustls::ClientConfig>,
    browser: Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    cancellation: &CancellationToken,
) -> Result<Vec<SocketAddr>, ClientError> {
    resolve_ips_with_protector_inner(
        doh_urls,
        host,
        port,
        tls,
        browser,
        protector,
        true,
        cancellation,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn resolve_ips_with_protector_inner(
    doh_urls: &[Url],
    host: &str,
    port: u16,
    tls: &Arc<rustls::ClientConfig>,
    browser: Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    allow_stale: bool,
    cancellation: &CancellationToken,
) -> Result<Vec<SocketAddr>, ClientError> {
    let host = host.trim().trim_end_matches('.').trim_matches(['[', ']']);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    if doh_urls.is_empty() {
        return Err(ClientError::permanent("no DoH resolver URLs configured"));
    }
    if let Some(cached_ips) = lookup_cached_ips(doh_urls, host) {
        return Ok(cached_ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect());
    }
    let query_a = Arc::new(encode_dns_query(host, QTYPE_A)?);
    let query_aaaa = Arc::new(encode_dns_query(host, QTYPE_AAAA)?);
    let ordered = order_resolvers_by_cooldown(doh_urls)
        .into_iter()
        .cloned()
        .collect::<Vec<_>>();
    let host_owned = host.to_owned();
    let saw_clean_empty = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_failure = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw_clean_empty_ref = Arc::clone(&saw_clean_empty);
    let saw_failure_ref = Arc::clone(&saw_failure);

    let raced = race_doh_resolvers(
        ordered,
        cancellation,
        |resolver, attempt_cancel| {
            let qa = Arc::clone(&query_a);
            let qaaaa = Arc::clone(&query_aaaa);
            let tls = Arc::clone(tls);
            let protector = protector.cloned();
            let host_ref = host_owned.clone();
            let clean_flag = Arc::clone(&saw_clean_empty_ref);
            let fail_flag = Arc::clone(&saw_failure_ref);
            async move {
                if attempt_cancel.is_cancelled() {
                    return (resolver, DohAttemptOutcome::Cancelled);
                }
                let (res_a, res_aaaa) = query_doh_pair(
                    &resolver,
                    &qa,
                    &qaaaa,
                    &tls,
                    browser,
                    protector.as_ref(),
                    &attempt_cancel,
                )
                .await;
                let mut raw_ips = Vec::new();
                let mut min_ttl: Option<u32> = None;
                let mut any_valid_response = false;
                let mut any_query_failed = false;
                let mut err_out: Option<ClientError> = None;
                match res_a {
                    Ok(bytes) => match decode_dns_ips_for_host_with_ttl(&bytes, &host_ref, QTYPE_A)
                    {
                        Ok((found, ttl)) => {
                            any_valid_response = true;
                            if let Some(t) = ttl {
                                min_ttl = Some(min_ttl.map_or(t, |cur| cur.min(t)));
                            }
                            raw_ips.extend(found);
                        }
                        Err(error) => {
                            any_query_failed = true;
                            err_out = Some(error);
                        }
                    },
                    Err(ClientError::Closed) => return (resolver, DohAttemptOutcome::Cancelled),
                    Err(error) => {
                        any_query_failed = true;
                        err_out = Some(error);
                    }
                }
                match res_aaaa {
                    Ok(bytes) => {
                        match decode_dns_ips_for_host_with_ttl(&bytes, &host_ref, QTYPE_AAAA) {
                            Ok((found, ttl)) => {
                                any_valid_response = true;
                                if let Some(t) = ttl {
                                    min_ttl = Some(min_ttl.map_or(t, |cur| cur.min(t)));
                                }
                                raw_ips.extend(found);
                            }
                            Err(error) => {
                                any_query_failed = true;
                                err_out = Some(error);
                            }
                        }
                    }
                    Err(ClientError::Closed) => return (resolver, DohAttemptOutcome::Cancelled),
                    Err(error) => {
                        any_query_failed = true;
                        err_out = Some(error);
                    }
                }
                if !any_valid_response {
                    fail_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                    return (
                        resolver.clone(),
                        DohAttemptOutcome::Failed(err_out.unwrap_or_else(|| {
                            ClientError::unavailable(format!(
                                "DoH resolver {resolver} failed for {host_ref}"
                            ))
                        })),
                    );
                }
                let had_raw = !raw_ips.is_empty();
                let mut seen = HashSet::new();
                let mut addrs = raw_ips
                    .into_iter()
                    .filter(|ip| is_usable_resolved_ip(*ip, &host_ref))
                    .map(|ip| SocketAddr::new(ip, port))
                    .filter(|addr| seen.insert(*addr))
                    .collect::<Vec<_>>();
                let prefer_ipv6 = addrs
                    .iter()
                    .find_map(|addr| match addr {
                        SocketAddr::V4(v4) => Some(*v4),
                        SocketAddr::V6(_) => None,
                    })
                    .is_some_and(|v4| ipv4_route_unavailable(v4, protector.as_ref()));
                addrs.sort_by_key(|addr| match (prefer_ipv6, addr.is_ipv6()) {
                    (true, true) | (false, false) => 0,
                    _ => 1,
                });
                if !addrs.is_empty() {
                    return (resolver, DohAttemptOutcome::Winner((addrs, min_ttl)));
                }
                if had_raw {
                    fail_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                    (
                        resolver.clone(),
                        DohAttemptOutcome::Failed(ClientError::unavailable(format!(
                            "DoH resolver {resolver} returned sinkhole/bogon address for {host_ref}"
                        ))),
                    )
                } else if any_query_failed {
                    fail_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                    (
                        resolver.clone(),
                        DohAttemptOutcome::Failed(err_out.unwrap_or_else(|| {
                            ClientError::unavailable(format!(
                                "DoH resolver {resolver} partially failed for {host_ref}"
                            ))
                        })),
                    )
                } else {
                    clean_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                    (
                        resolver.clone(),
                        DohAttemptOutcome::EmptyClean(ClientError::unavailable(format!(
                            "DoH resolver {resolver} returned no addresses for {host_ref}"
                        ))),
                    )
                }
            }
        },
        || ClientError::unavailable(format!("DoH resolvers returned no addresses for {host}")),
    )
    .await;

    let clean_negative = saw_clean_empty.load(std::sync::atomic::Ordering::Relaxed)
        && !saw_failure.load(std::sync::atomic::Ordering::Relaxed);
    if clean_negative {
        if let Ok(mut guard) = dns_ip_cache().lock() {
            guard.remove(&(cache_resolver_key(doh_urls), host.to_ascii_lowercase()));
        }
    }

    match raced {
        Ok((addrs, min_ttl)) => {
            let ordered_ips = addrs.iter().map(SocketAddr::ip).collect::<Vec<_>>();
            store_cached_ips(doh_urls, host, &ordered_ips, min_ttl);
            Ok(addrs)
        }
        Err(ClientError::Closed) => Err(ClientError::Closed),
        Err(last_error) => {
            if allow_stale && !clean_negative {
                if let Some(stale_ips) = lookup_stale_cached_ips(doh_urls, host) {
                    return Ok(stale_ips
                        .into_iter()
                        .map(|ip| SocketAddr::new(ip, port))
                        .collect());
                }
            }
            Err(last_error)
        }
    }
}

/// Resolves `host:port` resiliently across censored networks:
/// 1. Queries explicit `doh_urls` when configured (with TTL caching and
///    numeric-IP DoH bootstrap for custom DoH hostnames).
/// 2. Falls back to system DNS (`lookup_host`) with bogon/sinkhole/fake-IP
///    filtering ([`is_usable_resolved_ip`]).
/// 3. If no explicit `doh_urls` were configured and system DNS returned only
///    sinkhole/bogon/fake-IP addresses (classic GFW UDP/53 poisoning), rescues
///    resolution automatically via [`DEFAULT_DOH_URLS`].
pub async fn resolve_host_resilient(
    doh_urls: &[Url],
    host: &str,
    port: u16,
    doh_tls: Option<&Arc<rustls::ClientConfig>>,
    browser: Browser,
    cancellation: &CancellationToken,
) -> Result<Vec<SocketAddr>, ClientError> {
    resolve_host_resilient_with_protector(
        doh_urls,
        host,
        port,
        doh_tls,
        browser,
        None,
        cancellation,
    )
    .await
}

pub async fn resolve_host_resilient_with_protector(
    doh_urls: &[Url],
    host: &str,
    port: u16,
    doh_tls: Option<&Arc<rustls::ClientConfig>>,
    browser: Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    cancellation: &CancellationToken,
) -> Result<Vec<SocketAddr>, ClientError> {
    let host = host.trim().trim_end_matches('.').trim_matches(['[', ']']);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let mut last_error = None;
    if !doh_urls.is_empty() {
        let fallback_tls;
        let tls = match doh_tls {
            Some(cfg) => cfg,
            None => {
                fallback_tls = default_doh_tls()?;
                &fallback_tls
            }
        };
        match resolve_ips_with_protector_inner(
            doh_urls,
            host,
            port,
            tls,
            browser,
            protector,
            false,
            cancellation,
        )
        .await
        {
            Ok(addrs) if !addrs.is_empty() => return Ok(addrs),
            Ok(_) => {}
            Err(ClientError::Closed) => return Err(ClientError::Closed),
            Err(err) => last_error = Some(err),
        }
    }

    let system_lookup = tokio::select! {
        _ = cancellation.cancelled() => return Err(ClientError::Closed),
        res = timeout(Duration::from_secs(3), tokio::net::lookup_host((host, port))) => {
            res.map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "system DNS lookup timed out"))
                .and_then(|inner| inner)
        }
    };
    match system_lookup {
        Ok(iter) => {
            let raw = iter.collect::<Vec<_>>();
            let system_had_raw = !raw.is_empty();
            let mut seen = HashSet::new();
            let mut usable = raw
                .into_iter()
                .filter(|addr| is_usable_resolved_ip(addr.ip(), host))
                .filter(|addr| seen.insert(*addr))
                .collect::<Vec<_>>();
            let prefer_ipv6 = usable
                .iter()
                .find_map(|addr| match addr {
                    SocketAddr::V4(v4) => Some(*v4),
                    SocketAddr::V6(_) => None,
                })
                .is_some_and(|v4| ipv4_route_unavailable(v4, protector));
            usable.sort_by_key(|addr| match (prefer_ipv6, addr.is_ipv6()) {
                (true, true) | (false, false) => 0,
                _ => 1,
            });
            if !usable.is_empty() {
                let ordered_ips = usable.iter().map(SocketAddr::ip).collect::<Vec<_>>();
                store_cached_ips(&[], host, &ordered_ips, None);
                return Ok(usable);
            }
            if system_had_raw {
                last_error = Some(ClientError::unavailable(format!(
                    "system DNS returned sinkhole/bogon address for {host}"
                )));
            }
        }
        Err(err) => {
            if last_error.is_none() {
                last_error = Some(ClientError::unavailable(err));
            }
        }
    }

    // Rescue via built-in numeric-IP DoH whenever system UDP/53 was either
    // poisoned (returned bogons) OR dropped/blocked (`lookup_host` failed/empty).
    if doh_urls.is_empty() && !is_local_or_reserved_domain(host) {
        if let Ok(platform_tls) = default_doh_tls() {
            let builtin = builtin_doh_urls();
            match resolve_ips_with_protector_inner(
                &builtin,
                host,
                port,
                &platform_tls,
                browser,
                protector,
                false,
                cancellation,
            )
            .await
            {
                Ok(addrs) if !addrs.is_empty() => return Ok(addrs),
                Ok(_) => {}
                Err(ClientError::Closed) => return Err(ClientError::Closed),
                Err(err) => {
                    if last_error.is_none() {
                        last_error = Some(err);
                    }
                }
            }
        }
    }

    if let Some(stale_ips) = lookup_stale_cached_ips(doh_urls, host) {
        return Ok(stale_ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect());
    }

    let lkg = crate::failover::lookup_lkg_addresses_for_host(host, port);
    if !lkg.is_empty() {
        return Ok(lkg);
    }

    Err(last_error.unwrap_or_else(|| {
        ClientError::unavailable(format!("host {host} resolved to no usable addresses"))
    }))
}

/// Extracts an IPv4 address embedded inside an RFC 6052 Well-Known NAT64
/// (`64:ff9b::/96`) or RFC 8215 Local-Use NAT64 (`64:ff9b:1:<subnet>::/96`)
/// IPv6 address so poisoned DNS64 answers (`64:ff9b::127.0.0.1`,
/// `64:ff9b::198.18.0.1`, etc.) are subject to the same bogon rules as `A` RRs.
pub(crate) fn extract_nat64_embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = v6.segments();
    let is_wkp_96 =
        s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0;
    let is_local_nat64_96 = s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 1 && s[4] == 0 && s[5] == 0;
    if is_wkp_96 || is_local_nat64_96 {
        return Some(Ipv4Addr::new(
            (s[6] >> 8) as u8,
            s[6] as u8,
            (s[7] >> 8) as u8,
            s[7] as u8,
        ));
    }
    None
}

pub(crate) const RFC6052_WELL_KNOWN_PREFIX96: [u16; 6] = [0x0064, 0xff9b, 0, 0, 0, 0];

/// Synthesizes an IPv6 address from a `/96` NAT64 prefix and an IPv4 target.
pub(crate) fn synthesize_nat64_ipv6(prefix96: [u16; 6], v4: Ipv4Addr) -> Ipv6Addr {
    let o = v4.octets();
    Ipv6Addr::new(
        prefix96[0],
        prefix96[1],
        prefix96[2],
        prefix96[3],
        prefix96[4],
        prefix96[5],
        u16::from_be_bytes([o[0], o[1]]),
        u16::from_be_bytes([o[2], o[3]]),
    )
}

/// Extracts the active `/96` DNS64/NAT64 prefix from RFC 7050 (`ipv4only.arpa`
/// -> `192.0.0.170` / `192.0.0.171`) `AAAA` responses.
pub(crate) fn extract_rfc7050_nat64_prefix(addrs: &[IpAddr]) -> Option<[u16; 6]> {
    for addr in addrs {
        if let IpAddr::V6(v6) = addr {
            if v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unicast_link_local()
                || v6.to_ipv4_mapped().is_some()
            {
                continue;
            }
            let s = v6.segments();
            if s[6] == 0xc000 && (s[7] == 0x00aa || s[7] == 0x00ab) {
                return Some([s[0], s[1], s[2], s[3], s[4], s[5]]);
            }
        }
    }
    None
}

type Nat64PrefixCache = Mutex<Option<([u16; 6], Instant)>>;

fn nat64_prefix_cache() -> &'static Nat64PrefixCache {
    static CACHE: OnceLock<Nat64PrefixCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

/// Discovers the local network's `/96` NAT64 prefix via RFC 7050
/// (`ipv4only.arpa`), falling back to `64:ff9b::/96` and caching for 60s.
pub(crate) async fn discover_nat64_prefix96(cancellation: &CancellationToken) -> [u16; 6] {
    let now = Instant::now();
    if let Ok(guard) = nat64_prefix_cache().lock() {
        if let Some((prefix, expires)) = *guard {
            if expires > now {
                return prefix;
            }
        }
    }
    let lookup = tokio::select! {
        _ = cancellation.cancelled() => None,
        res = timeout(Duration::from_millis(1200), tokio::net::lookup_host(("ipv4only.arpa", 443))) => {
            res.ok().and_then(Result::ok).map(|iter| iter.map(|sa| sa.ip()).collect::<Vec<_>>())
        }
    };
    let prefix = lookup
        .as_deref()
        .and_then(extract_rfc7050_nat64_prefix)
        .unwrap_or(RFC6052_WELL_KNOWN_PREFIX96);
    if let Ok(mut guard) = nat64_prefix_cache().lock() {
        if let Some(expires) = Instant::now().checked_add(Duration::from_secs(60)) {
            *guard = Some((prefix, expires));
        }
    }
    prefix
}

/// Performs a zero-packet kernel routing-table probe to detect IPv6-only
/// networks where IPv4 destinations have no local FIB route (`ENETUNREACH` /
/// `EADDRNOTAVAIL`).
pub(crate) fn ipv4_route_unavailable(
    target: std::net::SocketAddrV4,
    protector: Option<&Arc<dyn SocketProtector>>,
) -> bool {
    if !is_usable_resolved_ip(IpAddr::V4(*target.ip()), "") {
        return false;
    }
    let Ok(udp) = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)) else {
        return true;
    };
    if let Some(protector) = protector {
        #[cfg(unix)]
        let fd = {
            use std::os::fd::AsRawFd as _;
            i64::from(udp.as_raw_fd())
        };
        #[cfg(windows)]
        let fd = {
            use std::os::windows::io::AsRawSocket as _;
            udp.as_raw_socket() as i64
        };
        if protector.prepare(fd).is_err() {
            return false;
        }
    }
    match udp.connect(SocketAddr::V4(target)) {
        Ok(()) => false,
        Err(err) => is_ipv4_unroutable_io_error(&err),
    }
}

pub(crate) fn is_ipv4_unroutable_io_error(err: &std::io::Error) -> bool {
    if matches!(err.kind(), std::io::ErrorKind::AddrNotAvailable) {
        return true;
    }
    match err.raw_os_error() {
        // Linux/Android: ENETUNREACH=101, EADDRNOTAVAIL=99, EHOSTUNREACH=113, ENETDOWN=100
        // Apple/BSD: ENETUNREACH=51, EADDRNOTAVAIL=49, EHOSTUNREACH=65, ENETDOWN=50
        // Windows: WSAENETUNREACH=10051, WSAEADDRNOTAVAIL=10049, WSAEHOSTUNREACH=10065, WSAENETDOWN=10050
        Some(101 | 99 | 113 | 100 | 51 | 49 | 65 | 50 | 10051 | 10049 | 10065 | 10050) => true,
        _ => err.to_string().to_ascii_lowercase().contains("unreachable"),
    }
}

/// Synthesizes a NAT64 `SocketAddr::V6` for a public IPv4 socket address.
pub(crate) async fn synthesize_nat64_socket_addr(
    target: std::net::SocketAddrV4,
    cancellation: &CancellationToken,
) -> SocketAddr {
    let prefix = discover_nat64_prefix96(cancellation).await;
    SocketAddr::new(
        IpAddr::V6(synthesize_nat64_ipv6(prefix, *target.ip())),
        target.port(),
    )
}

/// RFC 8305 §5 Connection Attempt Delay between staggered dual-stack TCP
/// connection attempts.
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

/// Formats an RFC 9112 §3.2 `Host:` header value, wrapping IPv6 literal hosts
/// in `[...]` and appending `:port` whenever `port != 443`.
pub(crate) fn format_http1_host_header(host: &str, port: u16) -> String {
    let bare = host.trim_matches(['[', ']']);
    let host_part = if bare.contains(':') {
        format!("[{bare}]")
    } else {
        bare.to_owned()
    };
    if port == 443 {
        host_part
    } else {
        format!("{host_part}:{port}")
    }
}

/// Returns `true` when `candidate` is either the exact `dialed` socket address
/// or `candidate` is an IPv4 address whose synthesized NAT64 IPv6 address
/// (`prefix96 + v4_octets`) was dialed on the same port.
pub(crate) fn matches_dialed_or_nat64(candidate: SocketAddr, dialed: SocketAddr) -> bool {
    if candidate == dialed {
        return true;
    }
    if candidate.port() != dialed.port() {
        return false;
    }
    if let (IpAddr::V4(v4), IpAddr::V6(v6)) = (candidate.ip(), dialed.ip()) {
        if !v6.is_loopback() && !v6.is_unspecified() && v6.octets()[12..16] == v4.octets() {
            return true;
        }
    }
    false
}

/// Interleaves candidate socket addresses by address family per RFC 8305 §4,
/// preserving relative order within IPv4 and within IPv6 while starting with
/// the family of the first candidate.
pub(crate) fn interleave_address_families(addresses: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut v4 = std::collections::VecDeque::new();
    let mut v6 = std::collections::VecDeque::new();
    let mut seen = HashSet::with_capacity(addresses.len());
    for &addr in addresses {
        if !seen.insert(addr) {
            continue;
        }
        match addr {
            SocketAddr::V4(_) => v4.push_back(addr),
            SocketAddr::V6(_) => v6.push_back(addr),
        }
    }
    let mut prefer_v6 = addresses.first().is_some_and(SocketAddr::is_ipv6);
    let mut out = Vec::with_capacity(v4.len() + v6.len());
    while !v4.is_empty() || !v6.is_empty() {
        let next = if prefer_v6 {
            v6.pop_front().or_else(|| v4.pop_front())
        } else {
            v4.pop_front().or_else(|| v6.pop_front())
        };
        if let Some(addr) = next {
            out.push(addr);
        }
        prefer_v6 = !prefer_v6;
    }
    out
}

async fn connect_candidate_with_nat64(
    address: SocketAddr,
    protector: Option<Arc<dyn SocketProtector>>,
    cancellation: CancellationToken,
) -> Result<Result<(tokio::net::TcpStream, SocketAddr), std::io::Error>, ClientError> {
    match connect_one_tcp(address, protector.as_ref(), &cancellation).await? {
        Ok(stream) => Ok(Ok((stream, address))),
        Err(err) => {
            if let SocketAddr::V4(v4) = address {
                if is_usable_resolved_ip(IpAddr::V4(*v4.ip()), "")
                    && is_ipv4_unroutable_io_error(&err)
                {
                    let nat64_addr = synthesize_nat64_socket_addr(v4, &cancellation).await;
                    return match connect_one_tcp(nat64_addr, protector.as_ref(), &cancellation)
                        .await?
                    {
                        Ok(stream) => Ok(Ok((stream, nat64_addr))),
                        Err(nat64_err) => Ok(Err(nat64_err)),
                    };
                }
            }
            Ok(Err(err))
        }
    }
}

async fn race_happy_eyeballs<T, F, Fut>(
    ordered: &[SocketAddr],
    stagger_delay: Duration,
    cancellation: &CancellationToken,
    mut dial: F,
) -> Result<T, ClientError>
where
    F: FnMut(SocketAddr, CancellationToken) -> Fut,
    Fut: std::future::Future<Output = Result<Result<T, std::io::Error>, ClientError>>,
{
    use futures_util::stream::{FuturesUnordered, StreamExt as _};

    if ordered.is_empty() {
        return Err(ClientError::unavailable(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no TCP addresses to connect",
        )));
    }
    if ordered.len() == 1 {
        return dial(ordered[0], cancellation.clone())
            .await?
            .map_err(ClientError::unavailable);
    }

    let race_cancel = cancellation.child_token();
    let mut in_flight = FuturesUnordered::new();
    let mut next_idx = 0usize;
    let mut last_error: Option<std::io::Error> = None;

    in_flight.push(dial(ordered[next_idx], race_cancel.clone()));
    next_idx += 1;

    let stagger = tokio::time::sleep(stagger_delay);
    tokio::pin!(stagger);

    while next_idx < ordered.len() || !in_flight.is_empty() {
        tokio::select! {
            _ = cancellation.cancelled() => {
                race_cancel.cancel();
                return Err(ClientError::Closed);
            }
            Some(outcome) = in_flight.next(), if !in_flight.is_empty() => {
                match outcome {
                    Ok(Ok(winner)) => {
                        race_cancel.cancel();
                        return Ok(winner);
                    }
                    Ok(Err(err)) => {
                        last_error = Some(err);
                        if next_idx < ordered.len() {
                            in_flight.push(dial(ordered[next_idx], race_cancel.clone()));
                            next_idx += 1;
                            stagger
                                .as_mut()
                                .reset(tokio::time::Instant::now() + stagger_delay);
                        }
                    }
                    Err(client_err) => {
                        race_cancel.cancel();
                        return Err(client_err);
                    }
                }
            }
            _ = &mut stagger, if next_idx < ordered.len() => {
                in_flight.push(dial(ordered[next_idx], race_cancel.clone()));
                next_idx += 1;
                if next_idx < ordered.len() {
                    stagger
                        .as_mut()
                        .reset(tokio::time::Instant::now() + stagger_delay);
                }
            }
        }
    }

    Err(ClientError::unavailable(last_error.unwrap_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::NotFound, "no TCP addresses to connect")
    })))
}

/// Connects a TCP stream using RFC 8305 Happy Eyeballs v2 dual-stack racing
/// (`250ms` staggered family-interleaved attempts) and automatically falls back
/// to RFC 7050 / RFC 6052 NAT64 synthesis when a public IPv4 target fails with
/// `ENETUNREACH`/`EADDRNOTAVAIL` on IPv6-only mobile or Wi-Fi networks.
pub(crate) async fn connect_tcp_with_nat64_fallback(
    addresses: &[SocketAddr],
    protector: Option<&Arc<dyn SocketProtector>>,
    cancellation: &CancellationToken,
) -> Result<(tokio::net::TcpStream, SocketAddr), ClientError> {
    let ordered = interleave_address_families(addresses);
    race_happy_eyeballs(
        &ordered,
        HAPPY_EYEBALLS_DELAY,
        cancellation,
        |addr, token| connect_candidate_with_nat64(addr, protector.cloned(), token),
    )
    .await
}

async fn connect_one_tcp(
    address: SocketAddr,
    protector: Option<&Arc<dyn SocketProtector>>,
    cancellation: &CancellationToken,
) -> Result<Result<tokio::net::TcpStream, std::io::Error>, ClientError> {
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }
    .map_err(ClientError::unavailable)?;
    if let Some(protector) = protector {
        protector.prepare(tcp_socket_descriptor(&socket))?;
    }
    let connected = tokio::select! {
        _ = cancellation.cancelled() => return Err(ClientError::Closed),
        result = socket.connect(address) => result,
    };
    if let Ok(ref stream) = connected {
        configure_client_tcp_stream(stream);
    }
    Ok(connected)
}

pub(crate) fn configure_client_tcp_stream(stream: &tokio::net::TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock = socket2::SockRef::from(stream);
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10));
    let _ = sock.set_tcp_keepalive(&keepalive);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let _ = sock.set_tcp_user_timeout(Some(Duration::from_secs(45)));
    }
}

/// Filters out DNS sinkhole, non-routable bogon, private RFC 1918, CGNAT,
/// benchmarking/fake-IP (`198.18.0.0/15`), and reserved answers commonly
/// injected by censored resolvers or transparent DNS hijackers unless the
/// queried hostname is explicitly local (`localhost`, `.local`, `.internal`,
/// `.lan`, `.home.arpa`).
pub(crate) fn is_usable_resolved_ip(ip: IpAddr, host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let allow_local = lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".lan")
        || lower.ends_with(".home.arpa");
    match ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            if v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_link_local()
                || octets[0] == 0
                || octets[0] >= 240
            {
                return false;
            }
            let is_cgnat = octets[0] == 100 && (octets[1] & 0b1100_0000) == 64;
            let is_benchmark = octets[0] == 198 && (octets[1] == 18 || octets[1] == 19);
            let is_ietf_protocol = octets[0] == 192 && octets[1] == 0 && octets[2] == 0;
            allow_local
                || !(v4.is_loopback()
                    || v4.is_private()
                    || is_cgnat
                    || is_benchmark
                    || is_ietf_protocol)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_usable_resolved_ip(IpAddr::V4(mapped), host);
            }
            if let Some(nat64_v4) = extract_nat64_embedded_ipv4(v6) {
                return is_usable_resolved_ip(IpAddr::V4(nat64_v4), host);
            }
            let segments = v6.segments();
            let is_discard =
                segments[0] == 0x0100 && segments[1] == 0 && segments[2] == 0 && segments[3] == 0;
            if v6.is_unspecified() || v6.is_multicast() || v6.is_unicast_link_local() || is_discard
            {
                return false;
            }
            let is_unique_local = (segments[0] & 0xfe00) == 0xfc00;
            allow_local || !(v6.is_loopback() || is_unique_local)
        }
    }
}

/// Resolves `TXT` records for `domain` via the configured DoH endpoints,
/// concatenating multi-string chunks within each `TXT` resource record per
/// RFC 1035.
pub async fn resolve_txt(
    doh_urls: &[Url],
    domain: &str,
    tls: &Arc<rustls::ClientConfig>,
    browser: Browser,
    cancellation: &CancellationToken,
) -> Result<Vec<String>, ClientError> {
    resolve_txt_with_protector(doh_urls, domain, tls, browser, None, cancellation).await
}

pub async fn resolve_txt_with_protector(
    doh_urls: &[Url],
    domain: &str,
    tls: &Arc<rustls::ClientConfig>,
    browser: Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    cancellation: &CancellationToken,
) -> Result<Vec<String>, ClientError> {
    let domain = domain.trim().trim_end_matches('.');
    if doh_urls.is_empty() {
        return Err(ClientError::permanent("no DoH resolver URLs configured"));
    }
    let query = Arc::new(encode_dns_query(domain, QTYPE_TXT)?);
    let ordered = order_resolvers_by_cooldown(doh_urls)
        .into_iter()
        .cloned()
        .collect::<Vec<_>>();
    let domain_owned = domain.to_owned();

    race_doh_resolvers(
        ordered,
        cancellation,
        |resolver, attempt_cancel| {
            let query = Arc::clone(&query);
            let tls = Arc::clone(tls);
            let protector = protector.cloned();
            let domain_ref = domain_owned.clone();
            async move {
                if attempt_cancel.is_cancelled() {
                    return (resolver, DohAttemptOutcome::Cancelled);
                }
                match query_doh(
                    &resolver,
                    &query,
                    &tls,
                    browser,
                    protector.as_ref(),
                    &attempt_cancel,
                )
                .await
                {
                    Ok(bytes) => match decode_dns_txt_for_domain(&bytes, Some(&domain_ref)) {
                        Ok(records) if !records.is_empty() => {
                            (resolver, DohAttemptOutcome::Winner(records))
                        }
                        Ok(_) => (
                            resolver.clone(),
                            DohAttemptOutcome::EmptyClean(ClientError::unavailable(format!(
                                "DoH resolver {resolver} returned no TXT records for {domain_ref}"
                            ))),
                        ),
                        Err(error) => (resolver, DohAttemptOutcome::Failed(error)),
                    },
                    Err(ClientError::Closed) => (resolver, DohAttemptOutcome::Cancelled),
                    Err(error) => (resolver, DohAttemptOutcome::Failed(error)),
                }
            }
        },
        || {
            ClientError::unavailable(format!(
                "DoH resolvers returned no TXT records for {domain}"
            ))
        },
    )
    .await
}

/// Resolves an RFC 9460 `HTTPS` (`QTYPE=65`) record for `domain` via DoH and
/// returns the first valid `ECHConfigList` (`SvcParamKey = 5`) payload, if any.
///
/// Results (including negative lookups) are TTL-cached in memory. When
/// `doh_urls` is empty, built-in numeric-IP DoH resolvers are used so ECH
/// discovery works without UDP/53.
pub async fn resolve_ech_config(
    doh_urls: &[Url],
    domain: &str,
    tls: &Arc<rustls::ClientConfig>,
    browser: Browser,
    cancellation: &CancellationToken,
) -> Result<Option<Vec<u8>>, ClientError> {
    resolve_ech_config_with_protector(doh_urls, domain, tls, browser, None, cancellation).await
}

pub async fn resolve_ech_config_with_protector(
    doh_urls: &[Url],
    domain: &str,
    tls: &Arc<rustls::ClientConfig>,
    browser: Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    cancellation: &CancellationToken,
) -> Result<Option<Vec<u8>>, ClientError> {
    let domain = domain.trim().trim_end_matches('.');
    if domain.is_empty() || domain.parse::<IpAddr>().is_ok() {
        return Ok(None);
    }
    if doh_urls.is_empty() && is_local_or_reserved_domain(domain) {
        return Ok(None);
    }
    let fallback;
    let active_urls: &[Url] = if doh_urls.is_empty() {
        fallback = builtin_doh_urls();
        &fallback
    } else {
        doh_urls
    };
    if active_urls.is_empty() {
        return Ok(None);
    }
    if let Some(cached) = lookup_cached_ech(active_urls, domain) {
        return Ok(cached);
    }

    let query = Arc::new(encode_dns_query(domain, QTYPE_HTTPS)?);
    let ordered = order_resolvers_by_cooldown(active_urls)
        .into_iter()
        .cloned()
        .collect::<Vec<_>>();
    let domain_owned = domain.to_owned();

    let result = race_doh_resolvers(
        ordered,
        cancellation,
        |resolver, attempt_cancel| {
            let query = Arc::clone(&query);
            let tls = Arc::clone(tls);
            let protector = protector.cloned();
            let domain_ref = domain_owned.clone();
            async move {
                if attempt_cancel.is_cancelled() {
                    return (resolver, DohAttemptOutcome::Cancelled);
                }
                match query_doh(
                    &resolver,
                    &query,
                    &tls,
                    browser,
                    protector.as_ref(),
                    &attempt_cancel,
                )
                .await
                {
                    Ok(bytes) => {
                        match decode_dns_https_ech_for_domain_with_ttl(&bytes, Some(&domain_ref)) {
                            Ok((configs, ttl)) if !configs.is_empty() => (
                                resolver,
                                DohAttemptOutcome::Winner((Some(configs[0].clone()), ttl)),
                            ),
                            Ok((_, ttl)) => {
                                let msg = format!(
                                    "DoH resolver {resolver} returned no HTTPS ECH config for {domain_ref} (ttl={ttl:?})"
                                );
                                (
                                    resolver,
                                    DohAttemptOutcome::EmptyClean(ClientError::unavailable(msg)),
                                )
                            }
                            Err(error) => (resolver, DohAttemptOutcome::Failed(error)),
                        }
                    }
                    Err(ClientError::Closed) => (resolver, DohAttemptOutcome::Cancelled),
                    Err(error) => (resolver, DohAttemptOutcome::Failed(error)),
                }
            }
        },
        || {
            ClientError::unavailable(format!(
                "DoH resolvers returned no HTTPS ECH config for {domain}"
            ))
        },
    )
    .await;

    match result {
        Ok((ech, ttl)) => {
            store_cached_ech(active_urls, domain, ech.clone(), ttl);
            Ok(ech)
        }
        Err(ClientError::Closed) => Err(ClientError::Closed),
        Err(_) => {
            store_cached_ech(active_urls, domain, None, None);
            Ok(None)
        }
    }
}

async fn resolve_doh_endpoint_addrs(
    host: &str,
    port: u16,
    browser: Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    cancellation: &CancellationToken,
) -> Result<Vec<SocketAddr>, ClientError> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let mut bootstrapped = Vec::new();
    if !is_local_or_reserved_domain(host) {
        if let Ok(platform_tls) = default_doh_tls() {
            let builtin = builtin_doh_urls();
            if let Ok(found) = Box::pin(resolve_ips_with_protector(
                &builtin,
                host,
                port,
                &platform_tls,
                browser,
                protector,
                cancellation,
            ))
            .await
            {
                bootstrapped = found;
            }
        }
    }
    let addresses = if !bootstrapped.is_empty() {
        let mut seen: HashSet<SocketAddr> = bootstrapped.iter().copied().collect();
        for addr in crate::failover::lookup_lkg_addresses_for_host(host, port) {
            if is_usable_resolved_ip(addr.ip(), host) && seen.insert(addr) {
                bootstrapped.push(addr);
            }
        }
        bootstrapped
    } else {
        let mut seen = HashSet::new();
        let mut sys = match tokio::net::lookup_host((host, port)).await {
            Ok(iter) => iter
                .filter(|addr| is_usable_resolved_ip(addr.ip(), host))
                .filter(|addr| seen.insert(*addr))
                .collect::<Vec<_>>(),
            Err(err) => {
                let lkg = crate::failover::lookup_lkg_addresses_for_host(host, port)
                    .into_iter()
                    .filter(|addr| is_usable_resolved_ip(addr.ip(), host))
                    .filter(|addr| seen.insert(*addr))
                    .collect::<Vec<_>>();
                if lkg.is_empty() {
                    return Err(ClientError::unavailable(err));
                }
                lkg
            }
        };
        sys.sort_by_key(|addr| if addr.is_ipv4() { 0 } else { 1 });
        for addr in crate::failover::lookup_lkg_addresses_for_host(host, port) {
            if is_usable_resolved_ip(addr.ip(), host) && seen.insert(addr) {
                sys.push(addr);
            }
        }
        sys
    };
    if addresses.is_empty() {
        return Err(ClientError::unavailable(
            "DoH host resolved to no addresses",
        ));
    }
    Ok(addresses)
}

async fn connect_doh_tls_stream(
    addresses: &[SocketAddr],
    server_name: ServerName<'static>,
    tls: &Arc<rustls::ClientConfig>,
    browser: Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    cancellation: &CancellationToken,
) -> Result<
    (
        tokio_rustls::client::TlsStream<crate::evasion::TlsFragmentStream<tokio::net::TcpStream>>,
        SocketAddr,
    ),
    ClientError,
> {
    let connector = TlsConnector::from(Arc::new(browser.tls(tls, false)));
    let allow_fragment_retry = matches!(server_name, ServerName::DnsName(_));
    let mut remaining: Vec<SocketAddr> = addresses.to_vec();
    let mut last_err: Option<ClientError> = None;
    for _ in 0..4 {
        if remaining.is_empty() {
            break;
        }
        let (tcp, dialed) =
            match connect_tcp_with_nat64_fallback(&remaining, protector, cancellation).await {
                Ok(pair) => pair,
                Err(err) => return Err(err),
            };
        let wrapped =
            crate::evasion::TlsFragmentStream::new(tcp, crate::evasion::TlsFragmentMode::Off);
        let first_attempt = if allow_fragment_retry {
            timeout(
                crate::evasion::ADAPTIVE_CLEAN_HANDSHAKE_TIMEOUT,
                connector.connect(server_name.clone(), wrapped),
            )
            .await
        } else {
            Ok(connector.connect(server_name.clone(), wrapped).await)
        };
        match first_attempt {
            Ok(Ok(stream)) => return Ok((stream, dialed)),
            Ok(Err(err)) => {
                let dpi_like =
                    allow_fragment_retry && crate::evasion::is_dpi_indicative_tls_error(&err);
                if dpi_like {
                    crate::evasion::record_doh_fragment_retry();
                    if let Ok((retry_tcp, retry_dialed)) =
                        connect_tcp_with_nat64_fallback(&[dialed], protector, cancellation).await
                    {
                        let frag = crate::evasion::TlsFragmentStream::new(
                            retry_tcp,
                            crate::evasion::TlsFragmentMode::Header,
                        );
                        if let Ok(stream) = connector.connect(server_name.clone(), frag).await {
                            return Ok((stream, retry_dialed));
                        }
                    }
                }
                last_err = Some(ClientError::unavailable(err));
                remaining.retain(|candidate| !matches_dialed_or_nat64(*candidate, dialed));
            }
            Err(_) => {
                // Handshake blackholed on a hostname DoH resolver: retry the
                // same address with TLS ClientHello fragmentation before
                // moving on.
                crate::evasion::record_doh_fragment_retry();
                if let Ok((retry_tcp, retry_dialed)) =
                    connect_tcp_with_nat64_fallback(&[dialed], protector, cancellation).await
                {
                    let frag = crate::evasion::TlsFragmentStream::new(
                        retry_tcp,
                        crate::evasion::TlsFragmentMode::Header,
                    );
                    if let Ok(stream) = connector.connect(server_name.clone(), frag).await {
                        return Ok((stream, retry_dialed));
                    }
                }
                last_err = Some(ClientError::unavailable("DoH TLS handshake timed out"));
                remaining.retain(|candidate| !matches_dialed_or_nat64(*candidate, dialed));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| ClientError::unavailable("DoH TLS handshake failed")))
}

async fn send_doh_h2_stream(
    requests: h2::client::SendRequest<Bytes>,
    resolver: &Url,
    dns_query: &[u8],
    browser: Browser,
) -> Result<Bytes, ClientError> {
    let mut requests = requests.ready().await.map_err(ClientError::unavailable)?;
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(resolver.as_str())
        .header(http::header::CONTENT_TYPE, DOH_CONTENT_TYPE)
        .header(http::header::ACCEPT, DOH_CONTENT_TYPE)
        .header(http::header::CONTENT_LENGTH, dns_query.len())
        .header(http::header::USER_AGENT, browser.user_agent())
        .body(())
        .map_err(ClientError::permanent)?;
    browser.h2_headers(&mut request);
    let (response, mut sender) = requests
        .send_request(request, false)
        .map_err(ClientError::unavailable)?;
    sender
        .send_data(Bytes::copy_from_slice(dns_query), true)
        .map_err(ClientError::unavailable)?;
    let response = response.await.map_err(ClientError::unavailable)?;
    if response.status() != StatusCode::OK {
        return Err(ClientError::unavailable(format!(
            "DoH resolver {resolver} returned HTTP {}",
            response.status()
        )));
    }
    let age_secs = response
        .headers()
        .get(http::header::AGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let mut body = response.into_body();
    let mut received = BytesMut::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.map_err(ClientError::unavailable)?;
        let _ = body.flow_control().release_capacity(chunk.len());
        if received.len() + chunk.len() > MAX_DNS_MESSAGE {
            return Err(ClientError::unavailable("DoH answer exceeds size limit"));
        }
        received.extend_from_slice(&chunk);
    }
    if age_secs > 0 {
        adjust_dns_wire_ttls_for_age(&mut received, age_secs);
    }
    Ok(received.freeze())
}

/// Multiplexes `A` and `AAAA` RFC 8484 queries onto a single shared TCP+TLS+HTTP/2
/// connection (falling back cleanly to parallel HTTP/1.1 only when the resolver
/// does not negotiate `h2`).
async fn query_doh_pair(
    resolver: &Url,
    query_a: &[u8],
    query_aaaa: &[u8],
    tls: &Arc<rustls::ClientConfig>,
    browser: Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    cancellation: &CancellationToken,
) -> (Result<Bytes, ClientError>, Result<Bytes, ClientError>) {
    let Some(raw_host) = resolver.host_str() else {
        return (
            Err(ClientError::permanent("DoH URL has no host")),
            Err(ClientError::permanent("DoH URL has no host")),
        );
    };
    let host = raw_host.trim_matches(['[', ']']).to_owned();
    let port = resolver.port_or_known_default().unwrap_or(443);
    let Ok(server_name) = ServerName::try_from(host.clone()) else {
        return (
            Err(ClientError::permanent("DoH host is invalid for TLS")),
            Err(ClientError::permanent("DoH host is invalid for TLS")),
        );
    };

    let pool_key = protector
        .is_none()
        .then(|| doh_pool_key(resolver, &host, port, tls, browser));

    let exchange = async {
        let timed_out = || ClientError::unavailable(format!("DoH resolver {resolver} timed out"));
        if let Some(ref key) = pool_key {
            if let Some(pooled) = get_pooled_doh_h2(key, tls) {
                let pooled_deadline = Instant::now() + DOH_TIMEOUT;
                let pooled_req_a = pooled.requests.clone();
                let pooled_req_aaaa = pooled.requests;
                let (ra, raaaa) = tokio::join!(
                    async move {
                        tokio::time::timeout_at(
                            pooled_deadline.into(),
                            send_doh_h2_stream(pooled_req_a, resolver, query_a, browser),
                        )
                        .await
                        .unwrap_or_else(|_| Err(timed_out()))
                    },
                    async move {
                        tokio::time::timeout_at(
                            pooled_deadline.into(),
                            send_doh_h2_stream(pooled_req_aaaa, resolver, query_aaaa, browser),
                        )
                        .await
                        .unwrap_or_else(|_| Err(timed_out()))
                    },
                );
                if ra.is_ok() || raaaa.is_ok() {
                    crate::failover::record_verified_endpoint(
                        resolver.as_str(),
                        pooled.dialed_addr,
                    );
                    return (ra, raaaa);
                }
                evict_pooled_doh_h2(key);
            }
        }

        let deadline = Instant::now() + DOH_TIMEOUT;
        let addresses = match tokio::time::timeout_at(
            deadline.into(),
            resolve_doh_endpoint_addrs(&host, port, browser, protector, cancellation),
        )
        .await
        {
            Ok(Ok(addrs)) => addrs,
            Ok(Err(err)) => {
                let msg = err.to_string();
                return (Err(err), Err(ClientError::unavailable(msg)));
            }
            Err(_) => return (Err(timed_out()), Err(timed_out())),
        };
        let (stream, dialed_addr) = match tokio::time::timeout_at(
            deadline.into(),
            connect_doh_tls_stream(
                &addresses,
                server_name.clone(),
                tls,
                browser,
                protector,
                cancellation,
            ),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                let msg = err.to_string();
                return (Err(err), Err(ClientError::unavailable(msg)));
            }
            Err(_) => return (Err(timed_out()), Err(timed_out())),
        };

        let (ra, raaaa) = if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
            let (requests, connection) = match tokio::time::timeout_at(
                deadline.into(),
                browser.h2_client().handshake(stream),
            )
            .await
            {
                Ok(Ok(pair)) => pair,
                Ok(Err(err)) => {
                    let msg = err.to_string();
                    return (
                        Err(ClientError::unavailable(err)),
                        Err(ClientError::unavailable(msg)),
                    );
                }
                Err(_) => return (Err(timed_out()), Err(timed_out())),
            };
            let driver = Arc::new(AbortOnDropHandle::new(tokio::spawn(connection)));
            if let Some(ref key) = pool_key {
                store_pooled_doh_h2(
                    key.clone(),
                    PooledDohH2 {
                        requests: requests.clone(),
                        _driver: Arc::clone(&driver),
                        tls_weak: Arc::downgrade(tls),
                        dialed_addr,
                        last_used: Instant::now(),
                    },
                );
            }
            let req_a = requests.clone();
            let req_aaaa = requests;
            let out = tokio::join!(
                async move {
                    tokio::time::timeout_at(
                        deadline.into(),
                        send_doh_h2_stream(req_a, resolver, query_a, browser),
                    )
                    .await
                    .unwrap_or_else(|_| Err(timed_out()))
                },
                async move {
                    tokio::time::timeout_at(
                        deadline.into(),
                        send_doh_h2_stream(req_aaaa, resolver, query_aaaa, browser),
                    )
                    .await
                    .unwrap_or_else(|_| Err(timed_out()))
                },
            );
            if out.0.is_err() && out.1.is_err() {
                if let Some(ref key) = pool_key {
                    evict_pooled_doh_h2(key);
                }
            }
            out
        } else {
            let second_aaaa = async {
                let (stream2, _) = connect_doh_tls_stream(
                    &addresses,
                    server_name,
                    tls,
                    browser,
                    protector,
                    cancellation,
                )
                .await?;
                query_doh_http1(stream2, resolver, &host, query_aaaa, browser).await
            };
            tokio::join!(
                async {
                    tokio::time::timeout_at(
                        deadline.into(),
                        query_doh_http1(stream, resolver, &host, query_a, browser),
                    )
                    .await
                    .unwrap_or_else(|_| Err(timed_out()))
                },
                async {
                    tokio::time::timeout_at(deadline.into(), second_aaaa)
                        .await
                        .unwrap_or_else(|_| Err(timed_out()))
                },
            )
        };
        if ra.is_ok() || raaaa.is_ok() {
            crate::failover::record_verified_endpoint(resolver.as_str(), dialed_addr);
        }
        (ra, raaaa)
    };

    tokio::select! {
        _ = cancellation.cancelled() => (Err(ClientError::Closed), Err(ClientError::Closed)),
        result = exchange => result,
    }
}

async fn query_doh(
    resolver: &Url,
    dns_query: &[u8],
    tls: &Arc<rustls::ClientConfig>,
    browser: Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    cancellation: &CancellationToken,
) -> Result<Bytes, ClientError> {
    let host = resolver
        .host_str()
        .ok_or_else(|| ClientError::permanent("DoH URL has no host"))?
        .trim_matches(['[', ']'])
        .to_owned();
    let port = resolver.port_or_known_default().unwrap_or(443);
    let server_name = ServerName::try_from(host.clone())
        .map_err(|_| ClientError::permanent("DoH host is invalid for TLS"))?;

    let pool_key = protector
        .is_none()
        .then(|| doh_pool_key(resolver, &host, port, tls, browser));

    let exchange = async {
        if let Some(ref key) = pool_key {
            if let Some(pooled) = get_pooled_doh_h2(key, tls) {
                if let Ok(answer) =
                    send_doh_h2_stream(pooled.requests, resolver, dns_query, browser).await
                {
                    crate::failover::record_verified_endpoint(
                        resolver.as_str(),
                        pooled.dialed_addr,
                    );
                    return Ok(answer);
                }
                evict_pooled_doh_h2(key);
            }
        }

        let addresses =
            resolve_doh_endpoint_addrs(&host, port, browser, protector, cancellation).await?;
        let (stream, dialed_addr) = connect_doh_tls_stream(
            &addresses,
            server_name,
            tls,
            browser,
            protector,
            cancellation,
        )
        .await?;

        let result = if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
            let (requests, connection) = browser
                .h2_client()
                .handshake(stream)
                .await
                .map_err(ClientError::unavailable)?;
            let driver = Arc::new(AbortOnDropHandle::new(tokio::spawn(connection)));
            if let Some(ref key) = pool_key {
                store_pooled_doh_h2(
                    key.clone(),
                    PooledDohH2 {
                        requests: requests.clone(),
                        _driver: Arc::clone(&driver),
                        tls_weak: Arc::downgrade(tls),
                        dialed_addr,
                        last_used: Instant::now(),
                    },
                );
            }
            let out = send_doh_h2_stream(requests, resolver, dns_query, browser).await;
            if out.is_err() {
                if let Some(ref key) = pool_key {
                    evict_pooled_doh_h2(key);
                }
            }
            out
        } else {
            query_doh_http1(stream, resolver, &host, dns_query, browser).await
        };
        if result.is_ok() {
            crate::failover::record_verified_endpoint(resolver.as_str(), dialed_addr);
        }
        result
    };

    tokio::select! {
        _ = cancellation.cancelled() => Err(ClientError::Closed),
        result = timeout(DOH_TIMEOUT, exchange) => match result {
            Ok(out) => out,
            Err(_) => {
                if let Some(ref key) = pool_key {
                    evict_pooled_doh_h2(key);
                }
                Err(ClientError::unavailable(format!(
                    "DoH resolver {resolver} timed out"
                )))
            }
        },
    }
}

async fn query_doh_http1<S>(
    mut stream: S,
    resolver: &Url,
    host: &str,
    dns_query: &[u8],
    browser: Browser,
) -> Result<Bytes, ClientError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let mut path = resolver.path().to_owned();
    if path.is_empty() {
        path.push('/');
    }
    if let Some(query) = resolver.query() {
        path.push('?');
        path.push_str(query);
    }
    let host_header =
        format_http1_host_header(host, resolver.port_or_known_default().unwrap_or(443));
    let header = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {}\r\nContent-Type: {DOH_CONTENT_TYPE}\r\nAccept: {DOH_CONTENT_TYPE}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        browser.user_agent(),
        dns_query.len()
    );
    stream
        .write_all(header.as_bytes())
        .await
        .map_err(ClientError::unavailable)?;
    stream
        .write_all(dns_query)
        .await
        .map_err(ClientError::unavailable)?;
    stream.flush().await.map_err(ClientError::unavailable)?;

    let mut raw = Vec::with_capacity(1024);
    let mut chunk = [0_u8; 2048];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(ClientError::unavailable)?;
        if n == 0 {
            break;
        }
        if raw.len() + n > MAX_DNS_MESSAGE + 4096 {
            return Err(ClientError::unavailable("DoH HTTP/1.1 response too large"));
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(ClientError::unavailable("malformed DoH HTTP/1.1 response"));
    };
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| ClientError::unavailable("invalid DoH HTTP/1.1 header"))?;
    let status_ok = head
        .lines()
        .next()
        .is_some_and(|line| line.starts_with("HTTP/1.1 200 ") || line.starts_with("HTTP/1.0 200 "));
    if !status_ok {
        return Err(ClientError::unavailable("DoH HTTP/1.1 returned non-200"));
    }
    let age_secs = head
        .lines()
        .skip(1)
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("age")
                .then(|| v.trim().parse::<u32>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let body_raw = &raw[split + 4..];
    let is_chunked = head.lines().skip(1).any(|line| {
        line.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.split(',')
                    .any(|enc| enc.trim().eq_ignore_ascii_case("chunked"))
        })
    });
    let mut decoded = if is_chunked {
        decode_http1_chunked_body(body_raw)?
    } else if let Some(content_length) = head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("content-length")
            .then(|| v.trim().parse::<usize>().ok())
            .flatten()
    }) {
        if body_raw.len() < content_length || content_length > MAX_DNS_MESSAGE {
            return Err(ClientError::unavailable(
                "DoH HTTP/1.1 body length does not match Content-Length",
            ));
        }
        body_raw[..content_length].to_vec()
    } else {
        body_raw.to_vec()
    };
    if age_secs > 0 {
        adjust_dns_wire_ttls_for_age(&mut decoded, age_secs);
    }
    Ok(Bytes::from(decoded))
}

fn decode_http1_chunked_body(input: &[u8]) -> Result<Vec<u8>, ClientError> {
    let mut out = Vec::with_capacity(input.len());
    let mut pos = 0;
    loop {
        let Some(rel_end) = input[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(ClientError::unavailable(
                "truncated DoH HTTP/1.1 chunk size line",
            ));
        };
        let size_line = std::str::from_utf8(&input[pos..pos + rel_end])
            .map_err(|_| ClientError::unavailable("invalid DoH HTTP/1.1 chunk size"))?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| ClientError::unavailable("malformed DoH HTTP/1.1 chunk size"))?;
        pos += rel_end + 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > MAX_DNS_MESSAGE {
            return Err(ClientError::unavailable(
                "DoH HTTP/1.1 chunked response too large",
            ));
        }
        if pos + chunk_len + 2 > input.len()
            || &input[pos + chunk_len..pos + chunk_len + 2] != b"\r\n"
        {
            return Err(ClientError::unavailable(
                "truncated DoH HTTP/1.1 chunk payload",
            ));
        }
        out.extend_from_slice(&input[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
}

pub(crate) fn encode_dns_query(name: &str, qtype: u16) -> Result<Vec<u8>, ClientError> {
    let name = name.trim().trim_end_matches('.');
    if name.is_empty() || name.len() > 253 {
        return Err(ClientError::permanent("DNS query name is invalid"));
    }
    let mut buf = Vec::with_capacity(64);
    let id: u16 = rand::rng().random();
    buf.extend_from_slice(&id.to_be_bytes());
    // Flags: RD = 1 (0x0100)
    buf.extend_from_slice(&0x0100_u16.to_be_bytes());
    // QDCOUNT = 1, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
    buf.extend_from_slice(&1_u16.to_be_bytes());
    buf.extend_from_slice(&0_u16.to_be_bytes());
    buf.extend_from_slice(&0_u16.to_be_bytes());
    buf.extend_from_slice(&0_u16.to_be_bytes());
    for label in name.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(ClientError::permanent("DNS label length is invalid"));
        }
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&QCLASS_IN.to_be_bytes());
    Ok(buf)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn decode_dns_ips(
    message: &[u8],
    expected_qtype: u16,
) -> Result<Vec<IpAddr>, ClientError> {
    decode_dns_ips_with_ttl(message, expected_qtype).map(|(ips, _)| ips)
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn decode_dns_ips_with_ttl(
    message: &[u8],
    expected_qtype: u16,
) -> Result<(Vec<IpAddr>, Option<u32>), ClientError> {
    decode_dns_ips_inner(message, None, expected_qtype)
}

pub(crate) fn decode_dns_ips_for_host_with_ttl(
    message: &[u8],
    expected_host: &str,
    expected_qtype: u16,
) -> Result<(Vec<IpAddr>, Option<u32>), ClientError> {
    decode_dns_ips_inner(message, Some(expected_host), expected_qtype)
}

fn decode_dns_ips_inner(
    message: &[u8],
    expected_host: Option<&str>,
    expected_qtype: u16,
) -> Result<(Vec<IpAddr>, Option<u32>), ClientError> {
    let records = parse_dns_answers(message, expected_host, expected_qtype)?;
    let mut ips = Vec::new();
    let mut min_ttl: Option<u32> = None;
    for (rtype, rclass, ttl, rdata) in records {
        if rclass != QCLASS_IN {
            continue;
        }
        match (expected_qtype, rtype) {
            (QTYPE_A, QTYPE_A) if rdata.len() == 4 => {
                min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
                ips.push(IpAddr::V4(Ipv4Addr::new(
                    rdata[0], rdata[1], rdata[2], rdata[3],
                )));
            }
            (QTYPE_AAAA, QTYPE_AAAA) if rdata.len() == 16 => {
                min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
                let mut octets = [0_u8; 16];
                octets.copy_from_slice(rdata);
                ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
            }
            (_, QTYPE_CNAME) => {
                min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
            }
            _ => {}
        }
    }
    Ok((ips, min_ttl))
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn decode_dns_txt(message: &[u8]) -> Result<Vec<String>, ClientError> {
    decode_dns_txt_for_domain(message, None)
}

pub(crate) fn decode_dns_txt_for_domain(
    message: &[u8],
    expected_domain: Option<&str>,
) -> Result<Vec<String>, ClientError> {
    let records = parse_dns_answers(message, expected_domain, QTYPE_TXT)?;
    let mut out = Vec::new();
    for (rtype, rclass, _ttl, rdata) in records {
        if rclass != QCLASS_IN || rtype != QTYPE_TXT || rdata.is_empty() {
            continue;
        }
        let mut cursor = 0;
        let mut assembled = Vec::with_capacity(rdata.len());
        let mut valid = true;
        while cursor < rdata.len() {
            let seg_len = usize::from(rdata[cursor]);
            cursor += 1;
            if cursor + seg_len > rdata.len() {
                valid = false;
                break;
            }
            assembled.extend_from_slice(&rdata[cursor..cursor + seg_len]);
            cursor += seg_len;
        }
        if valid {
            if let Ok(text) = String::from_utf8(assembled) {
                out.push(text);
            }
        }
    }
    Ok(out)
}

/// Decodes RFC 9460 `HTTPS` (`QTYPE=65`) ServiceMode answers (`SvcPriority > 0`)
/// and extracts every structurally valid `ECHConfigList` (`SvcParamKey = 5`)
/// along with the minimum observed RR TTL.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn decode_dns_https_ech_with_ttl(
    message: &[u8],
) -> Result<(Vec<Vec<u8>>, Option<u32>), ClientError> {
    decode_dns_https_ech_for_domain_with_ttl(message, None)
}

pub(crate) fn decode_dns_https_ech_for_domain_with_ttl(
    message: &[u8],
    expected_domain: Option<&str>,
) -> Result<(Vec<Vec<u8>>, Option<u32>), ClientError> {
    let records = parse_dns_answers(message, expected_domain, QTYPE_HTTPS)?;
    let mut configs: Vec<(u16, usize, Vec<u8>)> = Vec::new();
    let mut min_ttl: Option<u32> = None;
    for (rec_idx, (rtype, rclass, ttl, rdata)) in records.into_iter().enumerate() {
        if rclass != QCLASS_IN || rtype != QTYPE_HTTPS || rdata.len() < 3 {
            continue;
        }
        let priority = u16::from_be_bytes([rdata[0], rdata[1]]);
        // Priority 0 is AliasMode (no SvcParams carrying ECH config).
        if priority == 0 {
            continue;
        }
        // RFC 9460 §2.2: TargetName inside HTTPS RDATA is an uncompressed DNS
        // wire-format domain name.
        let mut cursor = 2;
        let mut valid_name = false;
        while cursor < rdata.len() {
            let label_len = rdata[cursor];
            if label_len == 0 {
                cursor += 1;
                valid_name = true;
                break;
            }
            if (label_len & 0b1100_0000) != 0 {
                break;
            }
            let step = 1 + usize::from(label_len);
            if cursor + step > rdata.len() {
                break;
            }
            cursor += step;
        }
        if !valid_name {
            continue;
        }
        // Parse ordered SvcParams: (key: u16, value_len: u16, value: [u8; value_len]).
        // RFC 9460 §2.2 requires rejecting malformed RRs rather than accepting partial params.
        let mut prev_key: Option<u16> = None;
        let mut record_ech: Option<Vec<u8>> = None;
        let mut params_valid = true;
        while cursor < rdata.len() {
            if cursor + 4 > rdata.len() {
                params_valid = false;
                break;
            }
            let key = u16::from_be_bytes([rdata[cursor], rdata[cursor + 1]]);
            let val_len = usize::from(u16::from_be_bytes([rdata[cursor + 2], rdata[cursor + 3]]));
            cursor += 4;
            if cursor + val_len > rdata.len() || prev_key.is_some_and(|prev| key <= prev) {
                params_valid = false;
                break;
            }
            prev_key = Some(key);
            let value = &rdata[cursor..cursor + val_len];
            if key == SVC_PARAM_KEY_ECH && porta_wire::evasion::valid_ech_config_list_bytes(value) {
                record_ech = Some(value.to_vec());
            }
            cursor += val_len;
        }
        if params_valid {
            if let Some(ech_bytes) = record_ech {
                min_ttl = Some(min_ttl.map_or(ttl, |cur| cur.min(ttl)));
                configs.push((priority, rec_idx, ech_bytes));
            }
        }
    }
    configs.sort_by_key(|(priority, rec_idx, _)| (*priority, *rec_idx));
    let ordered = configs.into_iter().map(|(_, _, bytes)| bytes).collect();
    Ok((ordered, min_ttl))
}

type DnsAnswer<'a> = (u16, u16, u32, &'a [u8]);

fn parse_dns_answers<'a>(
    message: &'a [u8],
    expected_name: Option<&str>,
    expected_qtype: u16,
) -> Result<Vec<DnsAnswer<'a>>, ClientError> {
    if message.len() < 12 || message.len() > MAX_DNS_MESSAGE {
        return Err(ClientError::unavailable("DNS message header is truncated"));
    }
    let flags = u16::from_be_bytes([message[2], message[3]]);
    let qr = (flags >> 15) & 1;
    let tc = (flags >> 9) & 1;
    let rcode = flags & 0x000f;
    if qr != 1 {
        return Err(ClientError::unavailable("DNS message is not a response"));
    }
    if tc != 0 {
        return Err(ClientError::unavailable("DNS response is truncated (TC=1)"));
    }
    // NXDOMAIN (3) or NOERROR (0) with 0 answers are valid empty results; other rcodes fail.
    if rcode != 0 && rcode != 3 {
        return Err(ClientError::unavailable(format!(
            "DNS response returned RCODE {rcode}"
        )));
    }
    let qdcount = usize::from(u16::from_be_bytes([message[4], message[5]]));
    let ancount = usize::from(u16::from_be_bytes([message[6], message[7]]));
    if qdcount != 1 {
        return Err(ClientError::unavailable(
            "DNS response must echo exactly one question",
        ));
    }

    let (qname, mut offset) = decode_dns_name_lowercase(message, 12)?;
    if offset + 4 > message.len() {
        return Err(ClientError::unavailable("DNS question truncated"));
    }
    let qtype = u16::from_be_bytes([message[offset], message[offset + 1]]);
    let qclass = u16::from_be_bytes([message[offset + 2], message[offset + 3]]);
    offset += 4;
    if qclass != QCLASS_IN || qtype != expected_qtype {
        return Err(ClientError::unavailable(
            "DNS response question type or class mismatch",
        ));
    }
    if let Some(expected) = expected_name {
        let normalized_expected = expected.trim().trim_end_matches('.').to_ascii_lowercase();
        if qname != normalized_expected {
            return Err(ClientError::unavailable(
                "DNS response question name does not match query",
            ));
        }
    }

    let mut raw_answers: Vec<(String, u16, u16, u32, usize, usize)> =
        Vec::with_capacity(ancount.min(64));
    for _ in 0..ancount {
        let (owner, next_offset) = decode_dns_name_lowercase(message, offset)?;
        offset = next_offset;
        if offset + 10 > message.len() {
            return Err(ClientError::unavailable("DNS answer RR header truncated"));
        }
        let rtype = u16::from_be_bytes([message[offset], message[offset + 1]]);
        let rclass = u16::from_be_bytes([message[offset + 2], message[offset + 3]]);
        let ttl = u32::from_be_bytes([
            message[offset + 4],
            message[offset + 5],
            message[offset + 6],
            message[offset + 7],
        ]);
        let rdlength = usize::from(u16::from_be_bytes([
            message[offset + 8],
            message[offset + 9],
        ]));
        offset += 10;
        if offset + rdlength > message.len() {
            return Err(ClientError::unavailable("DNS answer RDATA truncated"));
        }
        raw_answers.push((owner, rtype, rclass, ttl, offset, rdlength));
        offset += rdlength;
    }

    let mut valid_owners: std::collections::HashSet<String> = std::collections::HashSet::new();
    valid_owners.insert(qname);
    for _ in 0..8 {
        let mut progressed = false;
        for (owner, rtype, rclass, _ttl, rdata_offset, rdlength) in &raw_answers {
            if *rclass == QCLASS_IN
                && *rtype == QTYPE_CNAME
                && *rdlength > 0
                && valid_owners.contains(owner)
            {
                let (cname_target, target_end) = decode_dns_name_lowercase(message, *rdata_offset)?;
                if target_end == rdata_offset + rdlength && valid_owners.insert(cname_target) {
                    progressed = true;
                }
            }
        }
        if !progressed {
            break;
        }
    }

    let mut answers = Vec::with_capacity(raw_answers.len());
    for (owner, rtype, rclass, ttl, rdata_offset, rdlength) in raw_answers {
        if valid_owners.contains(&owner) {
            answers.push((
                rtype,
                rclass,
                ttl,
                &message[rdata_offset..rdata_offset + rdlength],
            ));
        }
    }
    Ok(answers)
}

fn decode_dns_name_lowercase(
    message: &[u8],
    start_offset: usize,
) -> Result<(String, usize), ClientError> {
    let end_offset = skip_dns_name(message, start_offset)?;
    let mut labels: Vec<&str> = Vec::new();
    let mut cursor = start_offset;
    let mut hops = 0_usize;
    let mut total_bytes = 0_usize;
    loop {
        if cursor >= message.len() || hops > 64 {
            return Err(ClientError::unavailable("invalid or looping DNS name"));
        }
        let len_byte = message[cursor];
        if len_byte == 0 {
            break;
        }
        if (len_byte & 0b1100_0000) == 0b1100_0000 {
            if cursor + 1 >= message.len() {
                return Err(ClientError::unavailable(
                    "truncated DNS compression pointer",
                ));
            }
            cursor = usize::from(u16::from_be_bytes([
                len_byte & 0b0011_1111,
                message[cursor + 1],
            ]));
            hops += 1;
            continue;
        }
        if (len_byte & 0b1100_0000) != 0 {
            return Err(ClientError::unavailable("unsupported DNS label type"));
        }
        let label_len = usize::from(len_byte);
        cursor += 1;
        if cursor + label_len > message.len() {
            return Err(ClientError::unavailable("DNS label exceeds message bounds"));
        }
        let label = std::str::from_utf8(&message[cursor..cursor + label_len])
            .map_err(|_| ClientError::unavailable("non-UTF-8 DNS label"))?;
        total_bytes = total_bytes.saturating_add(label_len + usize::from(!labels.is_empty()));
        if total_bytes > 253 {
            return Err(ClientError::unavailable("DNS name exceeds maximum length"));
        }
        labels.push(label);
        cursor += label_len;
        hops += 1;
    }
    let mut out = String::with_capacity(total_bytes);
    for (idx, label) in labels.iter().enumerate() {
        if idx > 0 {
            out.push('.');
        }
        for b in label.bytes() {
            out.push((b.to_ascii_lowercase()) as char);
        }
    }
    Ok((out, end_offset))
}

fn adjust_dns_wire_ttls_for_age(message: &mut [u8], age_secs: u32) {
    if age_secs == 0 || message.len() < 12 {
        return;
    }
    let qdcount = usize::from(u16::from_be_bytes([message[4], message[5]]));
    let ancount = usize::from(u16::from_be_bytes([message[6], message[7]]));
    let mut offset = 12;
    for _ in 0..qdcount {
        let Ok(next) = skip_dns_name(message, offset) else {
            return;
        };
        if next + 4 > message.len() {
            return;
        }
        offset = next + 4;
    }
    for _ in 0..ancount {
        let Ok(next) = skip_dns_name(message, offset) else {
            return;
        };
        if next + 10 > message.len() {
            return;
        }
        let ttl = u32::from_be_bytes([
            message[next + 4],
            message[next + 5],
            message[next + 6],
            message[next + 7],
        ]);
        let adjusted = ttl.saturating_sub(age_secs);
        message[next + 4..next + 8].copy_from_slice(&adjusted.to_be_bytes());
        let rdlength = usize::from(u16::from_be_bytes([message[next + 8], message[next + 9]]));
        if next + 10 + rdlength > message.len() {
            return;
        }
        offset = next + 10 + rdlength;
    }
}

fn skip_dns_name(message: &[u8], mut offset: usize) -> Result<usize, ClientError> {
    let mut wire_bytes = 0_usize;
    loop {
        if offset >= message.len() || wire_bytes > 255 {
            return Err(ClientError::unavailable("invalid or looping DNS name"));
        }
        let length = message[offset];
        if length == 0 {
            return Ok(offset + 1);
        }
        if (length & 0b1100_0000) == 0b1100_0000 {
            if offset + 1 >= message.len() {
                return Err(ClientError::unavailable(
                    "truncated DNS compression pointer",
                ));
            }
            let target = usize::from(u16::from_be_bytes([
                length & 0b0011_1111,
                message[offset + 1],
            ]));
            validate_pointer_chain(message, target, 1, wire_bytes)?;
            return Ok(offset + 2);
        }
        if (length & 0b1100_0000) != 0 {
            return Err(ClientError::unavailable("unsupported DNS label type"));
        }
        let step = 1 + usize::from(length);
        if offset + step > message.len() {
            return Err(ClientError::unavailable("DNS label exceeds message bounds"));
        }
        offset += step;
        wire_bytes += step;
    }
}

fn validate_pointer_chain(
    message: &[u8],
    mut offset: usize,
    mut jumps: usize,
    mut wire_bytes: usize,
) -> Result<(), ClientError> {
    loop {
        if offset >= message.len() || jumps > 16 || wire_bytes > 255 {
            return Err(ClientError::unavailable("DNS compression pointer loop"));
        }
        let length = message[offset];
        if length == 0 {
            return Ok(());
        }
        if (length & 0b1100_0000) == 0b1100_0000 {
            if offset + 1 >= message.len() {
                return Err(ClientError::unavailable(
                    "truncated DNS compression pointer",
                ));
            }
            offset = usize::from(u16::from_be_bytes([
                length & 0b0011_1111,
                message[offset + 1],
            ]));
            jumps += 1;
            continue;
        }
        if (length & 0b1100_0000) != 0 {
            return Err(ClientError::unavailable("unsupported DNS label type"));
        }
        let step = 1 + usize::from(length);
        if offset + step > message.len() {
            return Err(ClientError::unavailable("DNS label exceeds message bounds"));
        }
        offset += step;
        wire_bytes += step;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_doh_queries_uncensored_global_ip_before_domestic_fallback() {
        assert_eq!(DEFAULT_DOH_URLS[0], "https://1.1.1.1/dns-query");
        assert_eq!(DEFAULT_DOH_URLS[1], "https://9.9.9.9/dns-query");
        assert!(DEFAULT_DOH_URLS.contains(&"https://1.0.0.1/dns-query"));
        assert!(DEFAULT_DOH_URLS.contains(&"https://[2606:4700:4700::1111]/dns-query"));
        assert!(DEFAULT_DOH_URLS.contains(&"https://223.5.5.5/dns-query"));
        assert!(DEFAULT_DOH_URLS.contains(&"https://1.12.12.12/dns-query"));
        assert!(DEFAULT_DOH_URLS.contains(&"https://[2400:3200::1]/dns-query"));
        assert_eq!(builtin_doh_urls().len(), DEFAULT_DOH_URLS.len());
    }

    #[test]
    fn filters_nat64_bogon_ips_and_synthesizes_rfc7050_nat64_addresses() {
        for poisoned_nat64 in [
            "64:ff9b::127.0.0.1",
            "64:ff9b::0.0.0.0",
            "64:ff9b::10.0.0.1",
            "64:ff9b::198.18.0.10",
            "64:ff9b:1::192.168.1.1",
        ] {
            assert!(
                !is_usable_resolved_ip(poisoned_nat64.parse().unwrap(), "hk1.porta-edge.io"),
                "expected NAT64 bogon {poisoned_nat64} to be rejected"
            );
        }
        assert!(is_usable_resolved_ip(
            "64:ff9b::198.51.100.42".parse().unwrap(),
            "hk1.porta-edge.io"
        ));
        assert!(is_usable_resolved_ip(
            "64:ff9b:1:2::203.0.113.10".parse().unwrap(),
            "hk1.porta-edge.io"
        ));

        let custom_dns64_answers = vec![
            IpAddr::V6("2001:db8:6464::192.0.0.170".parse().unwrap()),
            IpAddr::V6("2001:db8:6464::192.0.0.171".parse().unwrap()),
        ];
        let prefix = extract_rfc7050_nat64_prefix(&custom_dns64_answers).unwrap();
        assert_eq!(prefix, [0x2001, 0x0db8, 0x6464, 0, 0, 0]);
        let synth = synthesize_nat64_ipv6(prefix, "203.0.113.10".parse().unwrap());
        assert_eq!(
            synth,
            "2001:db8:6464::203.0.113.10".parse::<Ipv6Addr>().unwrap()
        );
    }

    #[test]
    fn filters_dns_sinkhole_and_bogon_ips_for_internet_hosts() {
        assert!(!is_usable_resolved_ip(
            "0.0.0.0".parse().unwrap(),
            "hk1.vpn.example.com"
        ));
        assert!(!is_usable_resolved_ip(
            "127.0.0.1".parse().unwrap(),
            "hk1.vpn.example.com"
        ));
        assert!(!is_usable_resolved_ip(
            "::".parse().unwrap(),
            "hk1.vpn.example.com"
        ));
        assert!(!is_usable_resolved_ip(
            "::1".parse().unwrap(),
            "hk1.vpn.example.com"
        ));
        assert!(!is_usable_resolved_ip(
            "::ffff:127.0.0.1".parse().unwrap(),
            "hk1.vpn.example.com"
        ));
        assert!(!is_usable_resolved_ip(
            "169.254.1.1".parse().unwrap(),
            "hk1.vpn.example.com"
        ));
        for poisoned in [
            "10.10.10.10",
            "172.16.5.4",
            "192.168.1.1",
            "100.64.1.9",
            "198.18.0.12",
            "192.0.0.8",
            "240.0.0.1",
            "fd00::1",
            "100::1",
        ] {
            assert!(
                !is_usable_resolved_ip(poisoned.parse().unwrap(), "hk1.vpn.example.com"),
                "expected {poisoned} to be rejected for public gateway hostname"
            );
        }
        assert!(is_usable_resolved_ip(
            "127.0.0.1".parse().unwrap(),
            "localhost"
        ));
        assert!(is_usable_resolved_ip(
            "10.0.0.5".parse().unwrap(),
            "gw.porta.internal"
        ));
        assert!(is_usable_resolved_ip(
            "198.51.100.42".parse().unwrap(),
            "hk1.vpn.example.com"
        ));
    }

    #[test]
    fn parses_auto_and_custom_doh_urls() {
        let urls = parse_doh_urls(&["auto,https://dns.google/dns-query".to_owned()]).unwrap();
        assert_eq!(urls.len(), DEFAULT_DOH_URLS.len() + 1);
        assert!(parse_doh_urls(&["http://insecure.example/dns-query".to_owned()]).is_err());
    }

    #[test]
    fn encodes_and_decodes_a_aaaa_and_chunked_txt_answers() {
        let mut msg = encode_dns_query("jp1.vpn.example.com", QTYPE_A).unwrap();
        // Turn query into response: QR=1, RD=1, RA=1 (0x8180), ANCOUNT=2
        msg[2] = 0x81;
        msg[3] = 0x80;
        msg[6] = 0;
        msg[7] = 2;
        // Answer 1: CNAME with pointer 0xc00c -> 0xc00c
        msg.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0, 0, 0, 60, 0, 2, 0xc0, 0x0c,
        ]);
        // Answer 2: A record 198.51.100.42
        msg.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 198, 51, 100, 42,
        ]);
        let ips = decode_dns_ips(&msg, QTYPE_A).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))]);

        // Multi-chunk TXT record (>255 bytes style split into two strings)
        let mut txt_msg = encode_dns_query("_porta.example.com", QTYPE_TXT).unwrap();
        txt_msg[2] = 0x81;
        txt_msg[3] = 0x80;
        txt_msg[6] = 0;
        txt_msg[7] = 1;
        let part1 = b"porta-manifest=eyJ2Ijox";
        let part2 = b"LCJzZXEiOjV9";
        let rdlen = (1 + part1.len() + 1 + part2.len()) as u16;
        txt_msg.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x10, 0x00, 0x01, 0, 0, 0, 60]);
        txt_msg.extend_from_slice(&rdlen.to_be_bytes());
        txt_msg.push(part1.len() as u8);
        txt_msg.extend_from_slice(part1);
        txt_msg.push(part2.len() as u8);
        txt_msg.extend_from_slice(part2);
        let txts = decode_dns_txt(&txt_msg).unwrap();
        assert_eq!(txts, vec!["porta-manifest=eyJ2IjoxLCJzZXEiOjV9"]);
    }

    #[test]
    fn rejects_self_referencing_dns_compression_pointer() {
        let mut msg = encode_dns_query("loop.example", QTYPE_A).unwrap();
        msg[2] = 0x81;
        msg[3] = 0x80;
        msg[6] = 0;
        msg[7] = 1;
        let ptr_offset = msg.len() as u16;
        let ptr = 0xc000 | ptr_offset;
        msg.extend_from_slice(&ptr.to_be_bytes());
        msg.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        assert!(decode_dns_ips(&msg, QTYPE_A).is_err());
    }

    #[test]
    fn extracts_minimum_rr_ttl_and_serves_cached_ips_across_ports() {
        clear_dns_ip_cache();
        let mut msg = encode_dns_query("edge.porta-prod.io", QTYPE_A).unwrap();
        msg[2] = 0x81;
        msg[3] = 0x80;
        msg[6] = 0;
        msg[7] = 2;
        // First A RR TTL = 180s
        msg.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 180, 0, 4, 198, 51, 100, 10,
        ]);
        // Second A RR TTL = 45s
        msg.extend_from_slice(&[
            0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 45, 0, 4, 198, 51, 100, 11,
        ]);
        let (ips, min_ttl) = decode_dns_ips_with_ttl(&msg, QTYPE_A).unwrap();
        assert_eq!(min_ttl, Some(45));
        assert_eq!(ips.len(), 2);

        let urls = builtin_doh_urls();
        let _guard = crate::test_global_state_lock().blocking_lock();
        store_cached_ips(&urls, "Edge.Porta-Prod.io", &ips, min_ttl);
        let hit = lookup_cached_ips(&urls, "edge.porta-prod.io").unwrap();
        assert_eq!(hit, ips);

        // Different DoH resolver key stays isolated (prevents mock test collisions)
        let other = vec![Url::parse("https://9.9.9.9/dns-query").unwrap()];
        assert!(lookup_cached_ips(&other, "edge.porta-prod.io").is_none());
        clear_dns_ip_cache();
    }

    #[test]
    fn formats_rfc9112_http1_host_header_and_evicts_failed_nat64_pairs() {
        assert_eq!(
            format_http1_host_header("2400:3200::1", 443),
            "[2400:3200::1]"
        );
        assert_eq!(
            format_http1_host_header("[2400:3200::1]", 8443),
            "[2400:3200::1]:8443"
        );
        assert_eq!(format_http1_host_header("doh.pub", 443), "doh.pub");
        assert_eq!(format_http1_host_header("doh.pub", 8443), "doh.pub:8443");

        let dialed_nat64: SocketAddr = "[64:ff9b::198.51.100.10]:443".parse().unwrap();
        let underlying_v4: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let fallback_port_v4: SocketAddr = "198.51.100.10:8443".parse().unwrap();
        let clean_backup_v4: SocketAddr = "203.0.113.20:443".parse().unwrap();
        let mut remaining = vec![underlying_v4, fallback_port_v4, clean_backup_v4];
        remaining.retain(|addr| !matches_dialed_or_nat64(*addr, dialed_nat64));
        assert_eq!(remaining, vec![fallback_port_v4, clean_backup_v4]);
    }

    #[tokio::test]
    async fn resolve_host_resilient_resolves_localhost_without_external_doh() {
        let cancel = CancellationToken::new();
        let addrs = resolve_host_resilient(&[], "localhost", 8443, None, Browser::Chrome, &cancel)
            .await
            .unwrap();
        assert!(!addrs.is_empty());
        assert!(addrs
            .iter()
            .all(|a| a.port() == 8443 && a.ip().is_loopback()));
    }

    #[tokio::test]
    async fn multiplexes_a_and_aaaa_over_single_h2_connection_and_cools_down_dead_resolver() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        let _guard = crate::test_global_state_lock().lock().await;
        clear_dns_ip_cache();
        clear_doh_runtime_state();
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        // Generate a self-signed cert with IP SAN 127.0.0.1.
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .subject_alt_names
            .push(rcgen::SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        let key_pair = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der()),
        );
        let mut server_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        server_tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_tls));

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client_tls = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );

        // Dead resolver: immediately drops accepted TCP connections (simulating GFW RST).
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        let dead_accepts = Arc::new(AtomicUsize::new(0));
        let dead_counter = dead_accepts.clone();
        let _dead_task = AbortOnDropHandle::new(tokio::spawn(async move {
            while let Ok((stream, _)) = dead_listener.accept().await {
                dead_counter.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        }));

        // Healthy H2 DoH resolver: counts TCP accepts & H2 streams, answers A + AAAA.
        let good_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good_addr = good_listener.local_addr().unwrap();
        let good_accepts = Arc::new(AtomicUsize::new(0));
        let good_streams = Arc::new(AtomicUsize::new(0));
        let good_accept_counter = good_accepts.clone();
        let good_stream_counter = good_streams.clone();
        let _good_task = AbortOnDropHandle::new(tokio::spawn(async move {
            while let Ok((tcp, _)) = good_listener.accept().await {
                good_accept_counter.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let stream_counter = good_stream_counter.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let Ok(mut h2_conn) = h2::server::handshake(tls).await else {
                        return;
                    };
                    while let Some(Ok((req, mut respond))) = h2_conn.accept().await {
                        stream_counter.fetch_add(1, Ordering::SeqCst);
                        tokio::spawn(async move {
                            let mut body = req.into_body();
                            let mut query = Vec::new();
                            while let Some(Ok(chunk)) = body.data().await {
                                query.extend_from_slice(&chunk);
                            }
                            let qtype = if query.len() >= 4 {
                                u16::from_be_bytes([query[query.len() - 4], query[query.len() - 3]])
                            } else {
                                QTYPE_A
                            };
                            let mut reply = query;
                            if reply.len() >= 12 {
                                reply[2] = 0x81;
                                reply[3] = 0x80;
                                reply[6] = 0;
                                reply[7] = 1;
                                if qtype == QTYPE_AAAA {
                                    reply.extend_from_slice(&[
                                        0xc0, 0x0c, 0x00, 0x1c, 0x00, 0x01, 0, 0, 0, 60, 0, 16,
                                    ]);
                                    reply.extend_from_slice(
                                        &"2001:db8::77".parse::<Ipv6Addr>().unwrap().octets(),
                                    );
                                } else {
                                    reply.extend_from_slice(&[
                                        0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 198,
                                        51, 100, 77,
                                    ]);
                                }
                            }
                            let resp = http::Response::builder()
                                .status(StatusCode::OK)
                                .header(http::header::CONTENT_TYPE, DOH_CONTENT_TYPE)
                                .body(())
                                .unwrap();
                            if let Ok(mut sender) = respond.send_response(resp, false) {
                                let _ = sender.send_data(Bytes::from(reply), true);
                            }
                        });
                    }
                });
            }
        }));

        let doh_urls = vec![
            Url::parse(&format!("https://{dead_addr}/dns-query")).unwrap(),
            Url::parse(&format!("https://{good_addr}/dns-query")).unwrap(),
        ];
        let cancel = CancellationToken::new();

        // First lookup hits dead_addr once (marking it on 90s cooldown), then multiplexes
        // both A and AAAA onto ONE TCP+TLS+H2 connection to good_addr!
        let resolved1 = resolve_ips(
            &doh_urls,
            "gw1.porta-edge.io",
            443,
            &client_tls,
            Browser::Chrome,
            &cancel,
        )
        .await
        .unwrap();
        assert_eq!(resolved1.len(), 2);
        assert_eq!(dead_accepts.load(Ordering::SeqCst), 1);
        assert_eq!(good_accepts.load(Ordering::SeqCst), 1);
        assert_eq!(good_streams.load(Ordering::SeqCst), 2);

        // Second lookup for a DIFFERENT hostname skips dead_addr completely due to cooldown
        // AND reuses the pooled HTTP/2 DoH session to good_addr (0 extra TCP/TLS handshakes)!
        let resolved2 = resolve_ips(
            &doh_urls,
            "gw2.porta-edge.io",
            443,
            &client_tls,
            Browser::Chrome,
            &cancel,
        )
        .await
        .unwrap();
        assert_eq!(resolved2.len(), 2);
        assert_eq!(dead_accepts.load(Ordering::SeqCst), 1);
        assert_eq!(good_accepts.load(Ordering::SeqCst), 1);
        assert_eq!(good_streams.load(Ordering::SeqCst), 4);

        // Network-roam reset evicts the pooled H2 session and opens a fresh connection.
        clear_doh_runtime_state();
        let resolved3 = resolve_ips(
            &doh_urls[1..],
            "gw3.porta-edge.io",
            443,
            &client_tls,
            Browser::Chrome,
            &cancel,
        )
        .await
        .unwrap();
        assert_eq!(resolved3.len(), 2);
        assert_eq!(good_accepts.load(Ordering::SeqCst), 2);
        assert_eq!(good_streams.load(Ordering::SeqCst), 6);

        // Multi-IP TLS retry: when candidate IP #1 accepts TCP and resets during TLS ClientHello,
        // connect_doh_tls_stream transparently retries candidate IP #2!
        let (tls_stream, dialed) = connect_doh_tls_stream(
            &[dead_addr, good_addr],
            ServerName::try_from("127.0.0.1".to_owned()).unwrap(),
            &client_tls,
            Browser::Chrome,
            None,
            &cancel,
        )
        .await
        .unwrap();
        assert_eq!(dialed, good_addr);
        drop(tls_stream);

        clear_dns_ip_cache();
        clear_doh_runtime_state();
    }

    #[tokio::test]
    async fn configures_tcp_keepalive_and_nodelay_on_client_sockets() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move { listener.accept().await.unwrap() });
        let cancel = CancellationToken::new();
        let (stream, connected_addr) = connect_tcp_with_nat64_fallback(&[addr], None, &cancel)
            .await
            .unwrap();
        assert_eq!(connected_addr, addr);
        assert!(stream.nodelay().unwrap());
        assert!(socket2::SockRef::from(&stream).keepalive().unwrap());
        let _ = accept_task.await.unwrap();
    }

    #[tokio::test]
    async fn stale_if_error_rescues_expired_dns_when_all_resolvers_fail() {
        let _guard = crate::test_global_state_lock().lock().await;
        clear_dns_ip_cache();
        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let doh_urls = vec![Url::parse(&format!("https://{dead_addr}/dns-query")).unwrap()];
        let host = "stale-rescue-gw.porta-edge.io";
        let expected_ip: IpAddr = "203.0.113.88".parse().unwrap();

        // Seed an already-expired TTL entry that is still within the 24h stale-if-error window.
        let now = Instant::now();
        dns_ip_cache().lock().unwrap().insert(
            (cache_resolver_key(&doh_urls), host.to_owned()),
            CachedDnsIps {
                ips: vec![expected_ip],
                expires_at: now.checked_sub(Duration::from_secs(10)).unwrap_or(now),
                stale_until: now + Duration::from_secs(3600),
            },
        );
        // Normal fresh-cache lookup returns None so live refresh is attempted first.
        assert!(lookup_cached_ips(&doh_urls, host).is_none());

        let tls = default_doh_tls().unwrap();
        let cancel = CancellationToken::new();
        // Live DoH fails (connection refused), so RFC 8767 stale-if-error rescues expected_ip!
        let rescued = resolve_ips(&doh_urls, host, 8443, &tls, Browser::Chrome, &cancel)
            .await
            .unwrap();
        assert_eq!(rescued, vec![SocketAddr::new(expected_ip, 8443)]);
        clear_dns_ip_cache();
    }

    #[tokio::test]
    async fn happy_eyeballs_interleaves_families_and_defeats_blackholed_primary_candidate() {
        let v4_a: SocketAddr = "203.0.113.10:443".parse().unwrap();
        let v4_b: SocketAddr = "203.0.113.11:443".parse().unwrap();
        let v6_a: SocketAddr = "[2001:db8::10]:443".parse().unwrap();
        let v6_b: SocketAddr = "[2001:db8::11]:443".parse().unwrap();

        assert_eq!(
            interleave_address_families(&[v4_a, v4_b, v6_a, v6_b, v4_a]),
            vec![v4_a, v6_a, v4_b, v6_b]
        );
        assert_eq!(
            interleave_address_families(&[v6_a, v6_b, v4_a]),
            vec![v6_a, v4_a, v6_b]
        );

        // Simulate GFW SYN blackhole on v4_a (10s hang) while v6_a succeeds in 10ms:
        // Happy Eyeballs launches v6_a after 50ms stagger and cancels + drops v4_a immediately!
        struct CancelDropCheck {
            token: CancellationToken,
            dropped_and_cancelled: Arc<std::sync::atomic::AtomicBool>,
        }
        impl Drop for CancelDropCheck {
            fn drop(&mut self) {
                if self.token.is_cancelled() {
                    self.dropped_and_cancelled
                        .store(true, std::sync::atomic::Ordering::SeqCst);
                }
            }
        }

        let blackhole_aborted = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let blackhole_flag = Arc::clone(&blackhole_aborted);
        let cancel = CancellationToken::new();
        let started = Instant::now();
        let ordered = interleave_address_families(&[v4_a, v4_b, v6_a]);
        let winner = race_happy_eyeballs(
            &ordered,
            Duration::from_millis(50),
            &cancel,
            move |addr, token| {
                let flag = Arc::clone(&blackhole_flag);
                async move {
                    if addr == v4_a {
                        let _guard = CancelDropCheck {
                            token: token.clone(),
                            dropped_and_cancelled: flag,
                        };
                        tokio::select! {
                            _ = token.cancelled() => Err(ClientError::Closed),
                            _ = tokio::time::sleep(Duration::from_secs(10)) => {
                                Ok(Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "syn blackhole")))
                            }
                        }
                    } else {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        Ok(Ok(addr))
                    }
                }
            },
        )
        .await
        .unwrap();

        assert_eq!(winner, v6_a);
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(blackhole_aborted.load(std::sync::atomic::Ordering::SeqCst));

        // Immediate ECONNREFUSED on candidate 0 advances straight to candidate 1
        // without waiting for the 250ms Happy Eyeballs stagger.
        let instant_fail_start = Instant::now();
        let fast_winner = race_happy_eyeballs(
            &ordered,
            HAPPY_EYEBALLS_DELAY,
            &cancel,
            |addr, _branch_cancel| async move {
                if addr == v4_a {
                    Ok(Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        "refused",
                    )))
                } else {
                    Ok(Ok(addr))
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(fast_winner, v6_a);
        assert!(instant_fail_start.elapsed() < HAPPY_EYEBALLS_DELAY);

        // Real OS TCP socket check: reaches live_addr well under 1s (including on
        // Windows where Winsock SYN-retransmits closed loopback ports for ~2s).
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let live_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live_listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move { live_listener.accept().await.unwrap() });

        let fast_start = Instant::now();
        let (_stream, connected_addr) =
            connect_tcp_with_nat64_fallback(&[closed_addr, live_addr], None, &cancel)
                .await
                .unwrap();
        assert_eq!(connected_addr, live_addr);
        assert!(fast_start.elapsed() < Duration::from_secs(1));
        let _ = accept_task.await.unwrap();
    }

    #[tokio::test]
    async fn staggered_doh_race_defeats_blackholed_primary_without_penalizing_cancelled_peers() {
        let _guard = crate::test_global_state_lock().lock().await;
        clear_dns_ip_cache();

        let blackhole1 = Url::parse("https://198.51.100.1/dns-query").unwrap();
        let blackhole2 = Url::parse("https://198.51.100.2/dns-query").unwrap();
        let slow_healthy = Url::parse("https://198.51.100.3/dns-query").unwrap();
        let fast_healthy = Url::parse("https://198.51.100.4/dns-query").unwrap();

        let cancel = CancellationToken::new();
        let started = Instant::now();
        let winner = race_doh_resolvers(
            vec![
                blackhole1.clone(),
                blackhole2.clone(),
                slow_healthy.clone(),
                fast_healthy.clone(),
            ],
            &cancel,
            |resolver, attempt_cancel| async move {
                match resolver.host_str().unwrap_or_default() {
                    "198.51.100.1" => {
                        // Immediate GFW RST / poisoned answer -> marked failed, advances immediately.
                        (
                            resolver,
                            DohAttemptOutcome::Failed(ClientError::unavailable("poisoned")),
                        )
                    }
                    "198.51.100.2" => {
                        // Silent TCP blackhole -> hangs until cancelled by winner.
                        tokio::select! {
                            _ = attempt_cancel.cancelled() => (resolver, DohAttemptOutcome::Cancelled),
                            _ = tokio::time::sleep(Duration::from_secs(10)) => (
                                resolver,
                                DohAttemptOutcome::Failed(ClientError::unavailable("timeout")),
                            ),
                        }
                    }
                    "198.51.100.3" => {
                        // Healthy but 2s slow -> cancelled by fast_healthy, MUST NOT enter cooldown!
                        tokio::select! {
                            _ = attempt_cancel.cancelled() => (resolver, DohAttemptOutcome::Cancelled),
                            _ = tokio::time::sleep(Duration::from_secs(2)) => (
                                resolver,
                                DohAttemptOutcome::Winner(3_u32),
                            ),
                        }
                    }
                    _ => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        (resolver, DohAttemptOutcome::Winner(4_u32))
                    }
                }
            },
            || ClientError::unavailable("all failed"),
        )
        .await
        .unwrap();

        assert_eq!(winner, 4);
        assert!(
            started.elapsed() < Duration::from_millis(1200),
            "staggered DoH race took {:?}",
            started.elapsed()
        );
        let guard = doh_cooldowns().lock().unwrap();
        assert!(
            guard.contains_key(blackhole1.as_str()),
            "explicitly failed/poisoned resolver should enter cooldown"
        );
        assert!(
            !guard.contains_key(slow_healthy.as_str()),
            "cancelled in-flight peer must not be penalized with a 90s cooldown"
        );
        drop(guard);
        clear_dns_ip_cache();
    }

    #[tokio::test]
    async fn fake_unicast_system_dns_is_evicted_and_never_resurrected_by_stale_cache() {
        let _guard = crate::test_global_state_lock().lock().await;
        clear_dns_ip_cache();

        let host = "poisoned-gw.porta-edge.io";
        let forged_facebook_ip: IpAddr = "31.13.73.1".parse().unwrap();
        let explicit_relay_ip: IpAddr = "203.0.113.55".parse().unwrap();

        seed_system_dns_cache_for_test(host, &[forged_facebook_ip]);
        assert!(was_resolved_by_system_dns(host, forged_facebook_ip));
        assert!(!was_resolved_by_system_dns(host, explicit_relay_ip));

        // Simulate DoH rescue against an unreachable local port: rescue must evict the
        // poisoned system-DNS entry FIRST so stale-if-error cannot resurrect 31.13.73.1!
        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);
        let dead_doh = vec![Url::parse(&format!("https://{dead_addr}/dns-query")).unwrap()];
        let cancel = CancellationToken::new();

        let res = rescue_host_via_doh_with_protector(
            &dead_doh,
            None,
            host,
            443,
            Browser::Chrome,
            None,
            &cancel,
        )
        .await;
        assert!(res.is_err());
        assert!(!was_resolved_by_system_dns(host, forged_facebook_ip));
        assert!(lookup_stale_cached_ips(&dead_doh, host).is_none());
        clear_dns_ip_cache();
    }

    #[test]
    fn decodes_https_rr_ech_svc_param_and_skips_alias_mode() {
        let query = encode_dns_query("edge.example.com", QTYPE_HTTPS).unwrap();
        let mut msg = query.clone();
        // Response, no error, 2 answers (one AliasMode priority=0, one ServiceMode priority=1).
        msg[2] = 0x81;
        msg[3] = 0x80;
        msg[6] = 0x00;
        msg[7] = 0x02;

        // Answer 1: AliasMode (priority=0, target="alias.example.") -> must be skipped.
        let alias_rdata: Vec<u8> = vec![0x00, 0x00, 0x05, b'a', b'l', b'i', b'a', b's', 0x00];
        msg.extend_from_slice(&[0xc0, 0x0c]); // name pointer
        msg.extend_from_slice(&QTYPE_HTTPS.to_be_bytes());
        msg.extend_from_slice(&QCLASS_IN.to_be_bytes());
        msg.extend_from_slice(&120u32.to_be_bytes());
        msg.extend_from_slice(&(alias_rdata.len() as u16).to_be_bytes());
        msg.extend_from_slice(&alias_rdata);

        // Answer 2: ServiceMode (priority=1, target=".", alpn="h2", ech=valid_ech_list).
        let ech_payload: Vec<u8> = vec![0x00, 0x08, 0xfe, 0x0d, 0x00, 0x04, 1, 2, 3, 4];
        let mut svc_rdata = Vec::new();
        svc_rdata.extend_from_slice(&1u16.to_be_bytes()); // priority = 1
        svc_rdata.push(0x00); // target = "."
                              // SvcParamKey 1 (alpn): "\x02h2"
        svc_rdata.extend_from_slice(&1u16.to_be_bytes());
        svc_rdata.extend_from_slice(&3u16.to_be_bytes());
        svc_rdata.extend_from_slice(&[2, b'h', b'2']);
        // SvcParamKey 5 (ech): valid ECHConfigList
        svc_rdata.extend_from_slice(&SVC_PARAM_KEY_ECH.to_be_bytes());
        svc_rdata.extend_from_slice(&(ech_payload.len() as u16).to_be_bytes());
        svc_rdata.extend_from_slice(&ech_payload);

        msg.extend_from_slice(&[0xc0, 0x0c]);
        msg.extend_from_slice(&QTYPE_HTTPS.to_be_bytes());
        msg.extend_from_slice(&QCLASS_IN.to_be_bytes());
        msg.extend_from_slice(&300u32.to_be_bytes());
        msg.extend_from_slice(&(svc_rdata.len() as u16).to_be_bytes());
        msg.extend_from_slice(&svc_rdata);

        let (configs, ttl) = decode_dns_https_ech_with_ttl(&msg).unwrap();
        assert_eq!(configs, vec![ech_payload]);
        assert_eq!(ttl, Some(300));
    }

    #[tokio::test]
    async fn resolve_ech_config_skips_local_and_ip_hosts_without_network() {
        let tls = default_doh_tls().unwrap();
        let cancel = CancellationToken::new();
        for host in ["localhost", "gw.local", "edge.internal", "127.0.0.1", "::1"] {
            let res =
                resolve_ech_config_with_protector(&[], host, &tls, Browser::Chrome, None, &cancel)
                    .await
                    .unwrap();
            assert_eq!(res, None, "expected no ECH DoH lookup for {host}");
        }
    }

    #[test]
    fn decodes_http1_chunked_doh_body_and_enforces_dns_question_and_cname_owners() {
        let query = encode_dns_query("gw.example.com", QTYPE_A).unwrap();
        let mut resp = query.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0;
        resp[7] = 2; // 2 answers: 1 unrelated owner + 1 matching owner

        // Answer 1: unrelated owner "evil.example" -> must be ignored!
        let evil_name = b"\x04evil\x07example\x00";
        resp.extend_from_slice(evil_name);
        resp.extend_from_slice(&QTYPE_A.to_be_bytes());
        resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[203, 0, 113, 99]);

        // Answer 2: matching owner pointer 0xc00c -> 198.51.100.77
        resp.extend_from_slice(&[0xc0, 0x0c]);
        resp.extend_from_slice(&QTYPE_A.to_be_bytes());
        resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[198, 51, 100, 77]);

        // Frame `resp` across two HTTP/1.1 chunks with a chunk extension.
        let split = resp.len() / 2;
        let mut chunked = Vec::new();
        chunked.extend_from_slice(format!("{:x};ext=1\r\n", split).as_bytes());
        chunked.extend_from_slice(&resp[..split]);
        chunked.extend_from_slice(b"\r\n");
        chunked.extend_from_slice(format!("{:x}\r\n", resp.len() - split).as_bytes());
        chunked.extend_from_slice(&resp[split..]);
        chunked.extend_from_slice(b"\r\n0\r\n\r\n");
        let unchunked = decode_http1_chunked_body(&chunked).unwrap();
        assert_eq!(unchunked, resp);

        let (ips, _) =
            decode_dns_ips_for_host_with_ttl(&unchunked, "gw.example.com", QTYPE_A).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77))]);

        // Mismatched expected hostname is rejected.
        assert!(
            decode_dns_ips_for_host_with_ttl(&unchunked, "other.example.com", QTYPE_A).is_err()
        );
    }

    #[test]
    fn supports_33_label_names_cname_age_ttl_bounds_and_rejects_malformed_https_params() {
        // 33 single-char labels (valid 67-byte DNS wire name) must parse cleanly.
        let deep_host = (0..33).map(|_| "a").collect::<Vec<_>>().join(".");
        let mut msg = encode_dns_query(&deep_host, QTYPE_A).unwrap();
        msg[2] = 0x81;
        msg[3] = 0x80;
        msg[6] = 0;
        msg[7] = 2;
        // CNAME (TTL = 10s) -> "t.io"
        let target_wire = b"\x01t\x02io\x00";
        msg.extend_from_slice(&[0xc0, 0x0c]);
        msg.extend_from_slice(&QTYPE_CNAME.to_be_bytes());
        msg.extend_from_slice(&QCLASS_IN.to_be_bytes());
        msg.extend_from_slice(&10u32.to_be_bytes());
        msg.extend_from_slice(&(target_wire.len() as u16).to_be_bytes());
        msg.extend_from_slice(target_wire);
        // A for "t.io" (TTL = 300s) -> min_ttl must honor CNAME's 10s, minus HTTP Age 4s = 6s!
        msg.extend_from_slice(target_wire);
        msg.extend_from_slice(&QTYPE_A.to_be_bytes());
        msg.extend_from_slice(&QCLASS_IN.to_be_bytes());
        msg.extend_from_slice(&300u32.to_be_bytes());
        msg.extend_from_slice(&4u16.to_be_bytes());
        msg.extend_from_slice(&[198, 51, 100, 42]);

        adjust_dns_wire_ttls_for_age(&mut msg, 4);
        let (ips, min_ttl) = decode_dns_ips_for_host_with_ttl(&msg, &deep_host, QTYPE_A).unwrap();
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))]);
        assert_eq!(min_ttl, Some(6));

        // HTTPS RR with valid ECH followed by truncated trailing bytes must reject the RR.
        let mut bad_https = encode_dns_query("edge.example.com", QTYPE_HTTPS).unwrap();
        bad_https[2] = 0x81;
        bad_https[3] = 0x80;
        bad_https[6] = 0;
        bad_https[7] = 1;
        let ech_payload: Vec<u8> = vec![0x00, 0x08, 0xfe, 0x0d, 0x00, 0x04, 1, 2, 3, 4];
        let mut rdata = Vec::new();
        rdata.extend_from_slice(&1u16.to_be_bytes());
        rdata.push(0x00);
        rdata.extend_from_slice(&SVC_PARAM_KEY_ECH.to_be_bytes());
        rdata.extend_from_slice(&(ech_payload.len() as u16).to_be_bytes());
        rdata.extend_from_slice(&ech_payload);
        rdata.extend_from_slice(&[0x00, 0x06]); // truncated 2-byte trailing SvcParam header!
        bad_https.extend_from_slice(&[0xc0, 0x0c]);
        bad_https.extend_from_slice(&QTYPE_HTTPS.to_be_bytes());
        bad_https.extend_from_slice(&QCLASS_IN.to_be_bytes());
        bad_https.extend_from_slice(&60u32.to_be_bytes());
        bad_https.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        bad_https.extend_from_slice(&rdata);
        let (configs, _) = decode_dns_https_ech_with_ttl(&bad_https).unwrap();
        assert!(configs.is_empty());
    }
}
