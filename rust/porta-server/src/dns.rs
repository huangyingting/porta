//! Built-in resolver on the gateway's tunnel address.
//!
//! Clients that run with `--dns-resolver` resolve device names under
//! [`ZONE`] (`laptop.alice.porta.internal`), and their reverse lookups,
//! from the live sessions they may reach; names they may not reach do not
//! exist for them. Other names are refused when a blocklist lists them or
//! their parent domain, and otherwise forwarded unchanged to the upstream
//! resolvers. Only live clients and the gateway host may query it.

use anyhow::{Context, Result};
use parking_lot::{Mutex, RwLock};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

/// Zone of device names.
pub const ZONE: &str = "porta.internal";
const TTL: u32 = 30;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(2);
const UPSTREAM_COOLDOWN: Duration = Duration::from_secs(30);
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CONCURRENT_QUERIES: usize = 512;
const MAX_TCP_QUERIES: usize = 32;
const BLOCKLIST_CHECK_INTERVAL: Duration = Duration::from_secs(60);
const MAX_DNS_CACHE_ENTRIES: usize = 4096;
const MIN_POSITIVE_CACHE_TTL: Duration = Duration::from_secs(5);
const MAX_POSITIVE_CACHE_TTL: Duration = Duration::from_secs(300);
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(15);

const TYPE_A: u16 = 1;
const TYPE_PTR: u16 = 12;
const TYPE_AAAA: u16 = 28;
const TYPE_OPT: u16 = 41;
const TYPE_ANY: u16 = 255;
const EDNS_OPT_ECS: u16 = 8;
const EDNS_SAFE_UDP_PAYLOAD: u16 = 1232;
const DEFAULT_CHINA_ECS_IPV4: Ipv4Addr = Ipv4Addr::new(114, 114, 114, 0);
const RCODE_FORMERR: u8 = 1;
const RCODE_SERVFAIL: u8 = 2;
const RCODE_NXDOMAIN: u8 = 3;
const RCODE_NOTIMP: u8 = 4;
const RCODE_REFUSED: u8 = 5;

fn is_upstream_failure_rcode(rcode: u8) -> bool {
    matches!(rcode, RCODE_SERVFAIL | RCODE_NOTIMP | RCODE_REFUSED)
}

/// Live devices the resolver names, and who may see them.
pub trait Directory: Send + Sync {
    /// Whether `address` is a live client that may use the resolver.
    fn is_client(&self, address: Ipv4Addr) -> bool;
    /// Verified public peer IP of `querier`, used only when masking `/24` or
    /// `/56` Mainland China EDNS Client Subnet prefixes.
    fn client_ip(&self, _querier: Ipv4Addr) -> Option<IpAddr> {
        None
    }
    /// The addresses of the device `name` (relative to [`ZONE`]) when
    /// `querier` may reach it.
    fn resolve(&self, querier: Ipv4Addr, name: &str) -> Option<DeviceAddresses>;
    /// The name (relative to [`ZONE`]) of the device at `address` when
    /// `querier` may reach it.
    fn reverse(&self, querier: Ipv4Addr, address: IpAddr) -> Option<String>;
}

/// A live device's addresses: IPv6 only on a dual-stack gateway.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceAddresses {
    pub ipv4: Ipv4Addr,
    pub ipv6: Option<Ipv6Addr>,
}

pub struct ResolverConfig {
    /// The gateway's tunnel address, which clients use as their DNS server.
    pub listen: Ipv4Addr,
    pub upstreams: Vec<SocketAddr>,
    /// Optional Mainland China DNS resolvers queried first only for domains
    /// matching [`porta_wire::routes::is_china_domestic_domain`].
    pub china_upstreams: Vec<SocketAddr>,
    /// Attach privacy-preserving `/24` (IPv4) or `/56` (IPv6) RFC 7871 EDNS
    /// Client Subnet on domestic Chinese domain lookups so authoritative CDNs
    /// return Mainland China edge nodes matching `--bypass-china`.
    pub china_ecs: bool,
    /// Resolvers for particular domains and their subdomains.
    pub forwards: Vec<(String, SocketAddr)>,
    pub blocklist: Option<PathBuf>,
}

pub struct Listeners {
    udp: UdpSocket,
    tcp: TcpListener,
}

pub struct Resolver {
    config: ResolverConfig,
    directory: Arc<dyn Directory>,
    metrics: Arc<crate::ops::metrics::Metrics>,
    blocklist: RwLock<Blocklist>,
    cache: Mutex<HashMap<DnsCacheKey, CachedDnsEntry>>,
    upstream_cooldowns: Mutex<HashMap<SocketAddr, Instant>>,
    queries: Arc<Semaphore>,
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct DnsCacheKey {
    /// Case-folded raw wire QNAME labels (preserving exact label boundaries).
    wire_qname: Vec<u8>,
    qtype: u16,
    qclass: u16,
    ecs_scope: Option<[u8; 8]>,
    client_edns: bool,
    edns_do_bit: bool,
    cd_bit: bool,
    rd_bit: bool,
}

const STALE_DNS_MAX_AGE: Duration = Duration::from_secs(3600);
const STALE_SERVE_TTL_SECS: u32 = 5;

#[derive(Clone, Debug)]
struct CachedDnsEntry {
    packet: Vec<u8>,
    question_end: usize,
    ttl_offsets: Vec<(usize, u32)>,
    stored_at: Instant,
    expires_at: Instant,
    stale_until: Instant,
}

enum ForwardResult {
    Cached(Vec<u8>),
    Forwarded(Vec<u8>),
}

/// Sentinel `--dns-blocklist` value enabling the curated built-in ad and
/// telemetry Safe-DNS filter without managing an external file.
pub const BUILTIN_SAFE_BLOCKLIST: &str = "builtin:safe";

/// Zero-false-positive curated ad-network and tracking domains enabled by
/// `--dns-blocklist builtin:safe`.
const BUILTIN_SAFE_DOMAINS: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "adnxs.com",
    "adsrvr.org",
    "criteo.com",
    "taboola.com",
    "outbrain.com",
    "pubmatic.com",
    "rubiconproject.com",
    "openx.net",
    "casalemedia.com",
    "scorecardresearch.com",
    "quantserve.com",
    "appsflyer.com",
    "adjust.com",
    "unityads.unity3d.com",
    "applovin.com",
    "vungle.com",
    "ironsrc.com",
    "chartboost.com",
    "pangle-global.com",
    "pangolin-sdk-toutiao.com",
    "ad.qq.com",
    "gdt.qq.com",
    "pos.baidu.com",
    "cpro.baidu.com",
    "eclick.baidu.com",
    "tanx.com",
    "mmstat.com",
];

#[derive(Default)]
struct Blocklist {
    domains: HashSet<String>,
    allow: HashSet<String>,
    modified: Option<SystemTime>,
}

/// What a query asks for.
struct Question {
    id: u16,
    recursion_desired: bool,
    name: String,
    kind: u16,
    /// End of the question section in the query.
    end: usize,
}

impl Resolver {
    pub fn new(
        config: ResolverConfig,
        directory: Arc<dyn Directory>,
        metrics: Arc<crate::ops::metrics::Metrics>,
    ) -> Result<Arc<Self>> {
        let resolver = Arc::new(Self {
            config,
            directory,
            metrics,
            blocklist: RwLock::new(Blocklist::default()),
            cache: Mutex::new(HashMap::new()),
            upstream_cooldowns: Mutex::new(HashMap::new()),
            queries: Arc::new(Semaphore::new(MAX_CONCURRENT_QUERIES)),
        });
        resolver.reload_blocklist()?;
        Ok(resolver)
    }

    /// Binds UDP and TCP port 53 of the gateway address, which works before
    /// `server-up.sh` assigns that address.
    pub fn bind(&self) -> Result<Listeners> {
        let address = SocketAddr::from((self.config.listen, 53));
        let listeners = Listeners {
            udp: bind_udp(address)?,
            tcp: bind_tcp(address)?,
        };
        tracing::info!(%address, upstreams = ?self.config.upstreams, "built-in DNS resolver listening");
        Ok(listeners)
    }

    /// Serves queries until cancelled.
    pub async fn run(
        self: Arc<Self>,
        listeners: Listeners,
        cancellation: CancellationToken,
    ) -> Result<()> {
        let udp = Arc::new(listeners.udp);
        let tcp = listeners.tcp;
        let mut buffer = vec![0_u8; 4096];
        let mut blocklist_check = tokio::time::interval(BLOCKLIST_CHECK_INTERVAL);
        loop {
            tokio::select! {
                _ = cancellation.cancelled() => return Ok(()),
                _ = blocklist_check.tick() => {
                    if let Err(error) = self.reload_blocklist() {
                        tracing::warn!(%error, "could not reload the DNS blocklist");
                    }
                }
                received = udp.recv_from(&mut buffer) => {
                    let Ok((length, peer)) = received else { continue };
                    let Some(querier) = self.querier(peer) else { continue };
                    // Queries beyond the limit are dropped; clients retry.
                    let Ok(permit) = self.queries.clone().try_acquire_owned() else { continue };
                    let query = buffer[..length].to_vec();
                    let resolver = self.clone();
                    let udp = udp.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Some(reply) = resolver.answer(querier, &query, false).await {
                            let _ = udp.send_to(&reply, peer).await;
                        }
                    });
                }
                accepted = tcp.accept() => {
                    let Ok((stream, peer)) = accepted else { continue };
                    let Some(querier) = self.querier(peer) else { continue };
                    let Ok(conn_permit) = self.queries.clone().try_acquire_owned() else { continue };
                    let resolver = self.clone();
                    let cancellation = cancellation.clone();
                    tokio::spawn(async move {
                        let _conn_permit = conn_permit;
                        tokio::select! {
                            _ = cancellation.cancelled() => {}
                            _ = resolver.serve_tcp(querier, stream) => {}
                        }
                    });
                }
            }
        }
    }

    /// The client address of a permitted querier.
    fn querier(&self, peer: SocketAddr) -> Option<Ipv4Addr> {
        let IpAddr::V4(address) = peer.ip() else {
            return None;
        };
        (address == self.config.listen || self.directory.is_client(address)).then_some(address)
    }

    async fn serve_tcp(&self, querier: Ipv4Addr, mut stream: TcpStream) {
        for _ in 0..MAX_TCP_QUERIES {
            let mut length = [0_u8; 2];
            let read = tokio::time::timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut length)).await;
            if !matches!(read, Ok(Ok(_))) {
                return;
            }
            let msg_len = usize::from(u16::from_be_bytes(length));
            if msg_len > 4096 {
                return;
            }
            let mut query = vec![0_u8; msg_len];
            if !matches!(
                tokio::time::timeout(TCP_IDLE_TIMEOUT, stream.read_exact(&mut query)).await,
                Ok(Ok(_))
            ) {
                return;
            }
            let Some(reply) = self.answer(querier, &query, true).await else {
                return;
            };
            let Ok(length) = u16::try_from(reply.len()) else {
                return;
            };
            let wrote = tokio::time::timeout(TCP_IDLE_TIMEOUT, async {
                stream.write_all(&length.to_be_bytes()).await?;
                stream.write_all(&reply).await
            })
            .await;
            if !matches!(wrote, Ok(Ok(()))) {
                return;
            }
        }
    }

    /// The reply to `query` from `querier`, or nothing for responses and
    /// messages too short to answer.
    pub async fn answer(&self, querier: Ipv4Addr, query: &[u8], tcp: bool) -> Option<Vec<u8>> {
        let (response, outcome) = self.respond(querier, query, tcp).await?;
        self.metrics.dns_answer(outcome);
        Some(response)
    }

    /// The reply to `query` and how it was answered, for metrics.
    async fn respond(
        &self,
        querier: Ipv4Addr,
        query: &[u8],
        tcp: bool,
    ) -> Option<(Vec<u8>, &'static str)> {
        if query.len() < 12 || query[2] & 0x80 != 0 {
            return None;
        }
        let opcode = (query[2] >> 3) & 0x0f;
        let question = match parse_question(query) {
            Some(question) if opcode == 0 => question,
            Some(question) => {
                return Some((reply(query, &question, RCODE_NOTIMP, false, &[]), "invalid"))
            }
            None => {
                let id = u16::from_be_bytes([query[0], query[1]]);
                return Some((
                    header_only(id, query[2] & 0x01 != 0, RCODE_FORMERR),
                    "invalid",
                ));
            }
        };
        if let Some(relative) = zone_relative(&question.name) {
            let address = match relative {
                Some(name) => self.directory.resolve(querier, name),
                None => None,
            };
            return Some((
                match (address, question.kind) {
                    (Some(address), TYPE_A | TYPE_AAAA | TYPE_ANY) => {
                        let mut records = Vec::new();
                        if question.kind != TYPE_AAAA {
                            records.push(record(TYPE_A, &address.ipv4.octets()));
                        }
                        if let Some(ipv6) = address.ipv6.filter(|_| question.kind != TYPE_A) {
                            records.push(record(TYPE_AAAA, &ipv6.octets()));
                        }
                        reply(query, &question, 0, true, &records)
                    }
                    // The name exists but has no record of the requested type.
                    (Some(_), _) => reply(query, &question, 0, true, &[]),
                    (None, _) if relative.is_none() => reply(query, &question, 0, true, &[]),
                    (None, _) => reply(query, &question, RCODE_NXDOMAIN, true, &[]),
                },
                "local",
            ));
        }
        if let Some(address) = reverse_address(&question.name) {
            if question.kind == TYPE_PTR || question.kind == TYPE_ANY {
                if let Some(name) = self.directory.reverse(querier, address) {
                    let target = encode_name(&format!("{name}.{ZONE}"));
                    return Some((
                        reply(query, &question, 0, true, &[record(TYPE_PTR, &target)]),
                        "local",
                    ));
                }
            }
        }
        if self.blocked(&question.name) {
            return Some((
                reply(query, &question, RCODE_NXDOMAIN, false, &[]),
                "blocked",
            ));
        }
        Some(match self.forward(querier, query, &question, tcp).await {
            Some(ForwardResult::Cached(response)) => (response, "cached"),
            Some(ForwardResult::Forwarded(response)) => (response, "forwarded"),
            None => (
                reply(query, &question, RCODE_SERVFAIL, false, &[]),
                "failed",
            ),
        })
    }

    fn blocked(&self, name: &str) -> bool {
        let blocklist = self.blocklist.read();
        if blocklist.domains.is_empty() {
            return false;
        }
        // Check allowlist exceptions (`@@||safe.example^`) before block rules.
        if !blocklist.allow.is_empty() {
            let mut suffix = name;
            loop {
                if blocklist.allow.contains(suffix) {
                    return false;
                }
                match suffix.split_once('.') {
                    Some((_, parent)) => suffix = parent,
                    None => break,
                }
            }
        }
        let mut suffix = name;
        loop {
            if blocklist.domains.contains(suffix) {
                return true;
            }
            match suffix.split_once('.') {
                Some((_, parent)) => suffix = parent,
                None => return false,
            }
        }
    }

    fn select_china_ecs_ip(&self, querier: Ipv4Addr) -> IpAddr {
        if let Some(peer_ip) = self.directory.client_ip(querier) {
            let normalized = match peer_ip {
                IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(v6)),
                other => other,
            };
            if porta_wire::routes::is_china_domestic_ip(normalized) {
                return normalized;
            }
        }
        IpAddr::V4(DEFAULT_CHINA_ECS_IPV4)
    }

    fn order_upstreams(&self, candidates: &[SocketAddr]) -> Vec<SocketAddr> {
        let now = Instant::now();
        let mut cooldowns = self.upstream_cooldowns.lock();
        cooldowns.retain(|_, until| *until > now);
        let mut healthy = Vec::with_capacity(candidates.len());
        let mut cooling = Vec::new();
        for &upstream in candidates {
            if cooldowns.contains_key(&upstream) {
                cooling.push(upstream);
            } else {
                healthy.push(upstream);
            }
        }
        healthy.extend(cooling);
        healthy
    }

    fn mark_upstream_failed(&self, upstream: SocketAddr) {
        self.upstream_cooldowns
            .lock()
            .insert(upstream, Instant::now() + UPSTREAM_COOLDOWN);
    }

    fn mark_upstream_healthy(&self, upstream: SocketAddr) {
        self.upstream_cooldowns.lock().remove(&upstream);
    }

    fn lookup_cache(
        &self,
        key: &DnsCacheKey,
        query: &[u8],
        question: &Question,
        tcp: bool,
    ) -> Option<Vec<u8>> {
        let now = Instant::now();
        let mut cache = self.cache.lock();
        let entry = cache.get(key)?;
        if now >= entry.expires_at {
            if now >= entry.stale_until {
                cache.remove(key);
            }
            return None;
        }
        if entry.question_end != question.end
            || entry.packet.len() < entry.question_end
            || query.len() < question.end
        {
            return None;
        }
        let elapsed_secs = u32::try_from(now.saturating_duration_since(entry.stored_at).as_secs())
            .unwrap_or(u32::MAX);
        let mut out = entry.packet.clone();
        out[0..2].copy_from_slice(&query[0..2]);
        // Preserve caller RD (0x01) and CD (0x10) flags, plus 0x20 QNAME case bits.
        out[2] = (out[2] & !0x01) | (query[2] & 0x01);
        out[3] = (out[3] & !0x10) | (query[3] & 0x10);
        out[12..question.end].copy_from_slice(&query[12..question.end]);
        for &(ttl_offset, orig_ttl) in &entry.ttl_offsets {
            if ttl_offset + 4 <= out.len() {
                let remaining = orig_ttl.saturating_sub(elapsed_secs).max(1);
                out[ttl_offset..ttl_offset + 4].copy_from_slice(&remaining.to_be_bytes());
            }
        }
        Some(fit_udp_or_truncate(out, query, question, tcp))
    }

    /// RFC 8767 `stale-if-error` rescue: serves a recently expired positive
    /// DNS answer with a short TTL strictly when all upstream resolvers time
    /// out or fail.
    fn lookup_stale_cache(
        &self,
        key: &DnsCacheKey,
        query: &[u8],
        question: &Question,
        tcp: bool,
    ) -> Option<Vec<u8>> {
        let now = Instant::now();
        let mut cache = self.cache.lock();
        let entry = cache.get(key)?;
        if now >= entry.stale_until || entry.ttl_offsets.is_empty() {
            if now >= entry.stale_until {
                cache.remove(key);
            }
            return None;
        }
        if entry.question_end != question.end
            || entry.packet.len() < entry.question_end
            || query.len() < question.end
        {
            return None;
        }
        let mut out = entry.packet.clone();
        out[0..2].copy_from_slice(&query[0..2]);
        out[2] = (out[2] & !0x01) | (query[2] & 0x01);
        out[3] = (out[3] & !0x10) | (query[3] & 0x10);
        out[12..question.end].copy_from_slice(&query[12..question.end]);
        for &(ttl_offset, _) in &entry.ttl_offsets {
            if ttl_offset + 4 <= out.len() {
                out[ttl_offset..ttl_offset + 4]
                    .copy_from_slice(&STALE_SERVE_TTL_SECS.to_be_bytes());
            }
        }
        Some(fit_udp_or_truncate(out, query, question, tcp))
    }

    fn store_cache(&self, key: DnsCacheKey, response: &[u8], expected_question_end: usize) {
        let Some((ttl, ttl_offsets)) = inspect_cacheable_response(response, expected_question_end)
        else {
            return;
        };
        let now = Instant::now();
        let positive_answer = (response[3] & 0x0f) == 0 && !ttl_offsets.is_empty();
        let stale_until = if positive_answer {
            now + ttl + STALE_DNS_MAX_AGE
        } else {
            now + ttl
        };
        let mut cache = self.cache.lock();
        if cache.len() >= MAX_DNS_CACHE_ENTRIES && !cache.contains_key(&key) {
            cache.retain(|_, v| v.stale_until > now);
            if cache.len() >= MAX_DNS_CACHE_ENTRIES {
                if let Some(oldest_key) = cache
                    .iter()
                    .min_by_key(|(_, v)| (v.expires_at > now, v.expires_at))
                    .map(|(k, _)| k.clone())
                {
                    cache.remove(&oldest_key);
                }
            }
        }
        cache.insert(
            key,
            CachedDnsEntry {
                packet: response.to_vec(),
                question_end: expected_question_end,
                ttl_offsets,
                stored_at: now,
                expires_at: now + ttl,
                stale_until,
            },
        );
    }

    /// Forwards over UDP, and for a TCP client over TCP too when the UDP
    /// answer is truncated.
    async fn forward(
        &self,
        querier: Ipv4Addr,
        query: &[u8],
        question: &Question,
        tcp: bool,
    ) -> Option<ForwardResult> {
        let name = question.name.as_str();
        let client_id = [query[0], query[1]];
        let expected_question_slice = &query[12..question.end];
        let valid_upstream_response = |response: &[u8], expected_id: [u8; 2]| -> bool {
            if response.len() < question.end || response[..2] != expected_id {
                return false;
            }
            // Require QR = 1 (response), OPCODE = 0 (standard query), QDCOUNT = 1,
            // and a case-insensitive match of the echoed DNS question section.
            if (response[2] & 0xf8) != 0x80 || u16::from_be_bytes([response[4], response[5]]) != 1 {
                return false;
            }
            response[12..question.end].eq_ignore_ascii_case(expected_question_slice)
        };
        // The most specific conditional forward wins over the upstreams.
        let conditional = self
            .config
            .forwards
            .iter()
            .filter(|(domain, _)| {
                name == domain
                    || name
                        .strip_suffix(domain.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.'))
            })
            .max_by_key(|(domain, _)| domain.len())
            .map(|(_, upstream)| vec![*upstream]);

        let china_split = conditional.is_none()
            && (self.config.china_ecs || !self.config.china_upstreams.is_empty())
            && porta_wire::routes::is_china_domestic_domain(name);

        let ecs_client_ip =
            (china_split && self.config.china_ecs).then(|| self.select_china_ecs_ip(querier));
        let ecs_augmented = ecs_client_ip.and_then(|ip| inject_edns_ecs(query, question.end, ip));

        let cache_key = if question.kind != TYPE_ANY {
            query_cache_edns_profile(query, question.end).map(|(client_edns, edns_do_bit)| {
                let qclass = u16::from_be_bytes([query[question.end - 2], query[question.end - 1]]);
                DnsCacheKey {
                    wire_qname: canonical_wire_qname(query, question.end),
                    qtype: question.kind,
                    qclass,
                    ecs_scope: ecs_client_ip.map(mask_ecs_scope_key),
                    client_edns,
                    edns_do_bit,
                    cd_bit: (query[3] & 0x10) != 0,
                    rd_bit: question.recursion_desired,
                }
            })
        } else {
            None
        };

        if let Some(ref key) = cache_key {
            if let Some(cached) = self.lookup_cache(key, query, question, tcp) {
                return Some(ForwardResult::Cached(cached));
            }
        }

        let mut china_chain = Vec::new();
        let base_upstreams: &[SocketAddr] = if let Some(explicit) = conditional.as_ref() {
            explicit.as_slice()
        } else if china_split && !self.config.china_upstreams.is_empty() {
            china_chain.extend_from_slice(&self.config.china_upstreams);
            for fallback in &self.config.upstreams {
                if !china_chain.contains(fallback) {
                    china_chain.push(*fallback);
                }
            }
            china_chain.as_slice()
        } else {
            self.config.upstreams.as_slice()
        };

        let ordered_upstreams = self.order_upstreams(base_upstreams);
        let mut fallback_error_response: Option<Vec<u8>> = None;

        for upstream in ordered_upstreams {
            let mut upstream_id = [0_u8; 2];
            rand::Rng::fill_bytes(&mut rand::rng(), &mut upstream_id);
            let mut wire_query = match &ecs_augmented {
                Some((augmented, _)) => augmented.clone(),
                None => query.to_vec(),
            };
            wire_query[0..2].copy_from_slice(&upstream_id);
            let mut used_fresh_opt = ecs_augmented.as_ref().is_some_and(|(_, fresh)| *fresh);
            let mut effective_query = wire_query.clone();
            let mut response =
                match tokio::time::timeout(UPSTREAM_TIMEOUT, forward_udp(upstream, &wire_query))
                    .await
                {
                    Ok(Ok(resp)) if valid_upstream_response(&resp, upstream_id) => {
                        if ecs_augmented.is_some() && (resp[3] & 0x0f) == RCODE_FORMERR {
                            used_fresh_opt = false;
                            let mut plain_query = query.to_vec();
                            plain_query[0..2].copy_from_slice(&upstream_id);
                            effective_query = plain_query;
                            match tokio::time::timeout(
                                UPSTREAM_TIMEOUT,
                                forward_udp(upstream, &effective_query),
                            )
                            .await
                            {
                                Ok(Ok(plain)) if valid_upstream_response(&plain, upstream_id) => {
                                    plain
                                }
                                _ => {
                                    self.mark_upstream_failed(upstream);
                                    continue;
                                }
                            }
                        } else {
                            resp
                        }
                    }
                    Ok(Ok(_)) => {
                        self.mark_upstream_failed(upstream);
                        continue;
                    }
                    Ok(Err(error)) => {
                        tracing::debug!(%error, %upstream, "DNS upstream failed");
                        self.mark_upstream_failed(upstream);
                        continue;
                    }
                    Err(_) => {
                        self.mark_upstream_failed(upstream);
                        continue;
                    }
                };
            if is_upstream_failure_rcode(response[3] & 0x0f) {
                self.mark_upstream_failed(upstream);
                if fallback_error_response.is_none() {
                    if used_fresh_opt {
                        strip_trailing_opt(&mut response, question.end);
                    }
                    response[0..2].copy_from_slice(&client_id);
                    fallback_error_response = Some(response);
                }
                continue;
            }
            let truncated = response[2] & 0x02 != 0;
            if truncated {
                let mut tcp_wire = effective_query;
                tcp_wire[0..2].copy_from_slice(&upstream_id);
                let tcp_ok =
                    match tokio::time::timeout(UPSTREAM_TIMEOUT, forward_tcp(upstream, &tcp_wire))
                        .await
                    {
                        Ok(Ok(full))
                            if valid_upstream_response(&full, upstream_id)
                                && !is_upstream_failure_rcode(full[3] & 0x0f) =>
                        {
                            response = full;
                            true
                        }
                        _ => false,
                    };
                if !tcp_ok {
                    self.mark_upstream_failed(upstream);
                    if !tcp && fallback_error_response.is_none() {
                        if used_fresh_opt {
                            strip_trailing_opt(&mut response, question.end);
                        }
                        response[0..2].copy_from_slice(&client_id);
                        fallback_error_response = Some(response);
                    }
                    continue;
                }
            }
            self.mark_upstream_healthy(upstream);
            response[0..2].copy_from_slice(&client_id);
            if used_fresh_opt {
                strip_trailing_opt(&mut response, question.end);
            }
            if let Some(key) = cache_key {
                self.store_cache(key, &response, question.end);
            }
            return Some(ForwardResult::Forwarded(fit_udp_or_truncate(
                response, query, question, tcp,
            )));
        }
        if let Some(ref key) = cache_key {
            if let Some(stale) = self.lookup_stale_cache(key, query, question, tcp) {
                return Some(ForwardResult::Cached(stale));
            }
        }
        fallback_error_response.map(|err_pkt| {
            ForwardResult::Forwarded(fit_udp_or_truncate(err_pkt, query, question, tcp))
        })
    }

    fn reload_blocklist(&self) -> Result<()> {
        let Some(path) = &self.config.blocklist else {
            return Ok(());
        };
        if path.to_str() == Some(BUILTIN_SAFE_BLOCKLIST) {
            if !self.blocklist.read().domains.is_empty() {
                return Ok(());
            }
            let domains: HashSet<String> = BUILTIN_SAFE_DOMAINS
                .iter()
                .map(|d| (*d).to_owned())
                .collect();
            let count = domains.len();
            self.metrics.set_dns_blocklist_domains(count as u64);
            tracing::info!(
                domains = count,
                preset = BUILTIN_SAFE_BLOCKLIST,
                "loaded built-in Safe-DNS blocklist"
            );
            *self.blocklist.write() = Blocklist {
                domains,
                allow: HashSet::new(),
                modified: None,
            };
            return Ok(());
        }
        let modified = std::fs::metadata(path)
            .and_then(|metadata| metadata.modified())
            .with_context(|| format!("read DNS blocklist {}", path.display()))?;
        if self.blocklist.read().modified == Some(modified) {
            return Ok(());
        }
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("read DNS blocklist {}", path.display()))?;
        let (domains, allow) = parse_blocklist_rules(&text);
        let count = domains.len();
        self.metrics.set_dns_blocklist_domains(count as u64);
        tracing::info!(
            domains = count,
            exceptions = allow.len(),
            path = %path.display(),
            "loaded DNS blocklist"
        );
        *self.blocklist.write() = Blocklist {
            domains,
            allow,
            modified: Some(modified),
        };
        Ok(())
    }
}

fn normalize_blocklist_domain(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches("*.")
        .trim_start_matches('.')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (!trimmed.is_empty()
        && trimmed != "localhost"
        && trimmed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_')))
    .then_some(trimmed)
}

/// Parses plain domains, `*.wildcard`, hosts-file lines (`0.0.0.0 ads.example`),
/// AdGuard/OISD rules (`||ads.example^`), and allowlist exceptions (`@@||safe.example^`).
fn parse_blocklist_rules(text: &str) -> (HashSet<String>, HashSet<String>) {
    let mut domains = HashSet::new();
    let mut allow = HashSet::new();
    for raw_line in text.lines() {
        let stripped = raw_line.split('#').next().unwrap_or_default().trim();
        if stripped.is_empty() || stripped.starts_with('!') || stripped.starts_with('[') {
            continue;
        }
        if let Some(rest) = stripped.strip_prefix("@@") {
            let candidate = rest
                .trim_start_matches("||")
                .split(['^', '$', '/'])
                .next()
                .unwrap_or_default();
            if let Some(domain) = normalize_blocklist_domain(candidate) {
                allow.insert(domain);
            }
            continue;
        }
        if let Some(rest) = stripped.strip_prefix("||") {
            let candidate = rest.split(['^', '$', '/']).next().unwrap_or_default();
            if let Some(domain) = normalize_blocklist_domain(candidate) {
                domains.insert(domain);
            }
            continue;
        }
        let mut fields = stripped.split_whitespace();
        let Some(first) = fields.next() else {
            continue;
        };
        // hosts files: "0.0.0.0 ads.example"
        let token = match fields.next() {
            Some(second) if first.parse::<IpAddr>().is_ok() => second,
            _ => first,
        };
        let candidate = token.split(['^', '$']).next().unwrap_or_default();
        if let Some(domain) = normalize_blocklist_domain(candidate) {
            domains.insert(domain);
        }
    }
    (domains, allow)
}

/// Domains of a blocklist in plain, hosts-file, wildcard, or AdGuard format.
#[cfg(test)]
fn parse_blocklist(text: &str) -> HashSet<String> {
    parse_blocklist_rules(text).0
}

/// For a name in [`ZONE`]: `Some(None)` for the zone apex, `Some(Some(relative))`
/// for a name below it.
fn zone_relative(name: &str) -> Option<Option<&str>> {
    if name == ZONE {
        return Some(None);
    }
    name.strip_suffix(ZONE)
        .and_then(|prefix| prefix.strip_suffix('.'))
        .filter(|relative| !relative.is_empty())
        .map(Some)
}

/// The address of an `in-addr.arpa` or `ip6.arpa` name.
fn reverse_address(name: &str) -> Option<IpAddr> {
    if let Some(nibbles) = name.strip_suffix(".ip6.arpa") {
        let nibbles = nibbles
            .split('.')
            .map(|nibble| match nibble.as_bytes() {
                [digit] => (*digit as char).to_digit(16),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()?;
        if nibbles.len() != 32 {
            return None;
        }
        let value = nibbles
            .iter()
            .rev()
            .fold(0_u128, |value, nibble| (value << 4) | u128::from(*nibble));
        return Some(IpAddr::V6(Ipv6Addr::from(value)));
    }
    reverse_ipv4(name).map(IpAddr::V4)
}

fn reverse_ipv4(name: &str) -> Option<Ipv4Addr> {
    let octets = name.strip_suffix(".in-addr.arpa")?;
    let mut parts = octets
        .split('.')
        .map(|part| part.parse::<u8>().ok())
        .collect::<Option<Vec<_>>>()?;
    if parts.len() != 4 {
        return None;
    }
    parts.reverse();
    Some(Ipv4Addr::new(parts[0], parts[1], parts[2], parts[3]))
}

fn parse_question(query: &[u8]) -> Option<Question> {
    if u16::from_be_bytes([query[4], query[5]]) != 1 {
        return None;
    }
    let mut offset = 12;
    let mut labels = Vec::new();
    loop {
        let length = usize::from(*query.get(offset)?);
        offset += 1;
        if length == 0 {
            break;
        }
        // Queries carry uncompressed names of at most 63-byte labels.
        if length > 63 || labels.len() >= 127 {
            return None;
        }
        let label = query.get(offset..offset + length)?;
        labels.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        offset += length;
    }
    let kind = u16::from_be_bytes([*query.get(offset)?, *query.get(offset + 1)?]);
    query.get(offset + 3)?;
    Some(Question {
        id: u16::from_be_bytes([query[0], query[1]]),
        recursion_desired: query[2] & 0x01 != 0,
        name: labels.join("."),
        kind,
        end: offset + 4,
    })
}

fn canonical_wire_qname(query: &[u8], question_end: usize) -> Vec<u8> {
    let qname_end = question_end.saturating_sub(4);
    let mut out = Vec::with_capacity(qname_end.saturating_sub(12));
    let mut offset = 12;
    while offset < qname_end {
        let len = usize::from(query[offset]);
        out.push(query[offset]);
        offset += 1;
        if len == 0 || offset + len > qname_end {
            break;
        }
        for &b in &query[offset..offset + len] {
            out.push(b.to_ascii_lowercase());
        }
        offset += len;
    }
    out
}

fn header_only(id: u16, recursion_desired: bool, rcode: u8) -> Vec<u8> {
    let mut reply = Vec::with_capacity(12);
    reply.extend_from_slice(&id.to_be_bytes());
    reply.push(0x80 | u8::from(recursion_desired));
    reply.push(0x80 | rcode);
    reply.extend_from_slice(&[0; 8]);
    reply
}

/// A reply that repeats the question, with `answers` already encoded.
fn reply(
    query: &[u8],
    question: &Question,
    rcode: u8,
    authoritative: bool,
    answers: &[Vec<u8>],
) -> Vec<u8> {
    let mut reply = header_only(question.id, question.recursion_desired, rcode);
    if authoritative {
        reply[2] |= 0x04;
    }
    reply[4..6].copy_from_slice(&1_u16.to_be_bytes());
    reply[6..8].copy_from_slice(&(answers.len() as u16).to_be_bytes());
    reply.extend_from_slice(&query[12..question.end]);
    for answer in answers {
        reply.extend_from_slice(answer);
    }
    reply
}

/// A resource record for the question's name.
fn record(kind: u16, data: &[u8]) -> Vec<u8> {
    let mut record = vec![0xc0, 0x0c];
    record.extend_from_slice(&kind.to_be_bytes());
    record.extend_from_slice(&1_u16.to_be_bytes());
    record.extend_from_slice(&TTL.to_be_bytes());
    record.extend_from_slice(&(data.len() as u16).to_be_bytes());
    record.extend_from_slice(data);
    record
}

fn encode_name(name: &str) -> Vec<u8> {
    let mut encoded = Vec::new();
    for label in name.split('.').filter(|label| !label.is_empty()) {
        encoded.push(label.len() as u8);
        encoded.extend_from_slice(label.as_bytes());
    }
    encoded.push(0);
    encoded
}

/// Builds an RFC 7871 EDNS0 Client Subnet option (`OPTION-CODE = 8`) masked to
/// `/24` for IPv4 (3 address octets) or `/56` for IPv6 (7 address octets),
/// preserving individual client host privacy while steering authoritative CDNs.
fn encode_edns_ecs_option(client_ip: IpAddr) -> Vec<u8> {
    let mut opt = Vec::with_capacity(15);
    opt.extend_from_slice(&EDNS_OPT_ECS.to_be_bytes());
    match client_ip {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            // Option length: 2 (family) + 1 (source=24) + 1 (scope=0) + 3 (prefix octets) = 7
            opt.extend_from_slice(&7_u16.to_be_bytes());
            opt.extend_from_slice(&1_u16.to_be_bytes());
            opt.push(24);
            opt.push(0);
            opt.extend_from_slice(&octets[..3]);
        }
        IpAddr::V6(v6) => {
            let octets = v6.octets();
            // Option length: 2 (family) + 1 (source=56) + 1 (scope=0) + 7 (prefix octets) = 11
            opt.extend_from_slice(&11_u16.to_be_bytes());
            opt.extend_from_slice(&2_u16.to_be_bytes());
            opt.push(56);
            opt.push(0);
            opt.extend_from_slice(&octets[..7]);
        }
    }
    opt
}

fn edns_rdata_contains_option(mut rdata: &[u8], wanted_code: u16) -> bool {
    while rdata.len() >= 4 {
        let code = u16::from_be_bytes([rdata[0], rdata[1]]);
        let len = usize::from(u16::from_be_bytes([rdata[2], rdata[3]]));
        if rdata.len() < 4 + len {
            return true;
        }
        if code == wanted_code {
            return true;
        }
        rdata = &rdata[4 + len..];
    }
    !rdata.is_empty()
}

/// Injects an RFC 7871 ECS option into `query`, returning `(modified_query, added_fresh_opt)`.
/// Leaves queries that already carry an ECS option or complex additional records untouched.
fn inject_edns_ecs(
    query: &[u8],
    question_end: usize,
    client_ip: IpAddr,
) -> Option<(Vec<u8>, bool)> {
    if query.len() < question_end || question_end < 12 {
        return None;
    }
    let an_count = u16::from_be_bytes([query[6], query[7]]);
    let ns_count = u16::from_be_bytes([query[8], query[9]]);
    let ar_count = u16::from_be_bytes([query[10], query[11]]);
    if an_count != 0 || ns_count != 0 {
        return None;
    }
    let ecs_opt = encode_edns_ecs_option(client_ip);
    if ar_count == 0 && query.len() == question_end {
        let mut out = Vec::with_capacity(query.len() + 11 + ecs_opt.len());
        out.extend_from_slice(query);
        out[10..12].copy_from_slice(&1_u16.to_be_bytes());
        // Root domain (0x00), TYPE = OPT (41), UDP payload size = 1232, TTL/flags = 0
        out.push(0);
        out.extend_from_slice(&TYPE_OPT.to_be_bytes());
        out.extend_from_slice(&EDNS_SAFE_UDP_PAYLOAD.to_be_bytes());
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.extend_from_slice(&(ecs_opt.len() as u16).to_be_bytes());
        out.extend_from_slice(&ecs_opt);
        return Some((out, true));
    }
    if ar_count == 1 && query.len() >= question_end + 11 {
        let opt = &query[question_end..];
        if opt[0] == 0 && u16::from_be_bytes([opt[1], opt[2]]) == TYPE_OPT {
            let rdlen = usize::from(u16::from_be_bytes([opt[9], opt[10]]));
            if opt.len() == 11 + rdlen {
                let rdata = &opt[11..];
                if edns_rdata_contains_option(rdata, EDNS_OPT_ECS) {
                    return None;
                }
                let Ok(new_rdlen) = u16::try_from(rdlen + ecs_opt.len()) else {
                    return None;
                };
                let mut out = Vec::with_capacity(query.len() + ecs_opt.len());
                out.extend_from_slice(&query[..question_end + 9]);
                out.extend_from_slice(&new_rdlen.to_be_bytes());
                out.extend_from_slice(rdata);
                out.extend_from_slice(&ecs_opt);
                return Some((out, false));
            }
        }
    }
    None
}

fn skip_dns_name(packet: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumps = 0_usize;
    loop {
        let b = *packet.get(offset)?;
        if b == 0 {
            return Some(offset + 1);
        }
        if (b & 0xc0) == 0xc0 {
            packet.get(offset + 1)?;
            return Some(offset + 2);
        }
        if (b & 0xc0) != 0 {
            return None;
        }
        offset = offset.checked_add(1 + usize::from(b))?;
        jumps += 1;
        if jumps > 128 || offset > packet.len() {
            return None;
        }
    }
}

fn skip_dns_rr(packet: &[u8], offset: usize) -> Option<usize> {
    let after_name = skip_dns_name(packet, offset)?;
    let rdlen = usize::from(u16::from_be_bytes([
        *packet.get(after_name + 8)?,
        *packet.get(after_name + 9)?,
    ]));
    let end = after_name.checked_add(10)?.checked_add(rdlen)?;
    (end <= packet.len()).then_some(end)
}

/// Strips a single trailing root OPT RR when we synthesized EDNS0 on behalf of
/// a non-EDNS stub client (`ARCOUNT == 0` in original query).
fn strip_trailing_opt(response: &mut Vec<u8>, min_question_end: usize) {
    if response.len() < min_question_end || response.len() < 12 {
        return;
    }
    let qd = u16::from_be_bytes([response[4], response[5]]);
    let an = u16::from_be_bytes([response[6], response[7]]);
    let ns = u16::from_be_bytes([response[8], response[9]]);
    let ar = u16::from_be_bytes([response[10], response[11]]);
    if qd != 1 || ar != 1 {
        return;
    }
    let Some(mut cursor) = skip_dns_name(response, 12).and_then(|end| end.checked_add(4)) else {
        return;
    };
    for _ in 0..(usize::from(an) + usize::from(ns)) {
        let Some(next) = skip_dns_rr(response, cursor) else {
            return;
        };
        cursor = next;
    }
    if response.len() >= cursor + 11
        && response[cursor] == 0
        && u16::from_be_bytes([response[cursor + 1], response[cursor + 2]]) == TYPE_OPT
    {
        let rdlen = usize::from(u16::from_be_bytes([
            response[cursor + 9],
            response[cursor + 10],
        ]));
        if cursor + 11 + rdlen == response.len() {
            response.truncate(cursor);
            response[10..12].copy_from_slice(&0_u16.to_be_bytes());
        }
    }
}

fn mask_ecs_scope_key(ip: IpAddr) -> [u8; 8] {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            [4, o[0], o[1], o[2], 0, 0, 0, 0]
        }
        IpAddr::V6(v6) => {
            let o = v6.octets();
            [6, o[0], o[1], o[2], o[3], o[4], o[5], o[6]]
        }
    }
}

/// Maximum UDP DNS payload bytes the querying client can safely receive
/// (`512` bytes per RFC 1035 without EDNS0, or the client's advertised EDNS0
/// UDP payload size clamped to `[512, EDNS_SAFE_UDP_PAYLOAD]`).
fn client_max_udp_payload(query: &[u8], question_end: usize) -> (usize, Option<(u8, u8)>) {
    if query.len() >= question_end + 11 && u16::from_be_bytes([query[10], query[11]]) >= 1 {
        let mut cursor = question_end;
        let an = usize::from(u16::from_be_bytes([query[6], query[7]]));
        let ns = usize::from(u16::from_be_bytes([query[8], query[9]]));
        let ar = usize::from(u16::from_be_bytes([query[10], query[11]]));
        for _ in 0..an.saturating_add(ns) {
            let Some(next) = skip_dns_rr(query, cursor) else {
                return (512, None);
            };
            cursor = next;
        }
        for _ in 0..ar {
            if cursor + 11 <= query.len()
                && query[cursor] == 0
                && u16::from_be_bytes([query[cursor + 1], query[cursor + 2]]) == TYPE_OPT
            {
                let advertised =
                    usize::from(u16::from_be_bytes([query[cursor + 3], query[cursor + 4]]));
                let clamped = advertised.clamp(512, usize::from(EDNS_SAFE_UDP_PAYLOAD));
                return (clamped, Some((query[cursor + 6], query[cursor + 7] & 0x80)));
            }
            let Some(next) = skip_dns_rr(query, cursor) else {
                break;
            };
            cursor = next;
        }
    }
    (512, None)
}

/// Ensures UDP replies never exceed the client's RFC 1035 / EDNS0 UDP payload
/// ceiling (such as when a large TCP/EDNS answer was cached), returning a
/// compliant `TC=1` truncated header so the client retries over TCP.
fn fit_udp_or_truncate(packet: Vec<u8>, query: &[u8], question: &Question, tcp: bool) -> Vec<u8> {
    if tcp {
        return packet;
    }
    let (max_payload, client_opt_meta) = client_max_udp_payload(query, question.end);
    if packet.len() <= max_payload {
        return packet;
    }
    let mut truncated = Vec::with_capacity(question.end + 11);
    truncated.extend_from_slice(&query[0..2]);
    let flags_hi = 0x80 | (packet.get(2).copied().unwrap_or(0) & 0x78) | 0x02 | (query[2] & 0x01);
    let flags_lo = (packet.get(3).copied().unwrap_or(0x80) & 0x8f) | (query[3] & 0x10);
    truncated.push(flags_hi);
    truncated.push(flags_lo);
    truncated.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT = 1
    truncated.extend_from_slice(&0_u16.to_be_bytes()); // ANCOUNT = 0
    truncated.extend_from_slice(&0_u16.to_be_bytes()); // NSCOUNT = 0
    let ar_count: u16 = u16::from(client_opt_meta.is_some());
    truncated.extend_from_slice(&ar_count.to_be_bytes());
    truncated.extend_from_slice(&query[12..question.end]);
    if let Some((edns_ver, do_flag)) = client_opt_meta {
        truncated.push(0); // root owner
        truncated.extend_from_slice(&TYPE_OPT.to_be_bytes());
        truncated.extend_from_slice(&EDNS_SAFE_UDP_PAYLOAD.to_be_bytes());
        truncated.extend_from_slice(&[0, edns_ver, do_flag, 0]);
        truncated.extend_from_slice(&0_u16.to_be_bytes()); // RDLENGTH = 0
    }
    truncated
}

/// Returns `Some((client_edns, edns_do_bit))` if `query` carries either no
/// additional records or a standard root EDNS0 OPT record without custom
/// per-client options (such as Cookie or client-supplied ECS).
fn query_cache_edns_profile(query: &[u8], question_end: usize) -> Option<(bool, bool)> {
    if query.len() < question_end || question_end < 16 {
        return None;
    }
    let an = u16::from_be_bytes([query[6], query[7]]);
    let ns = u16::from_be_bytes([query[8], query[9]]);
    let ar = u16::from_be_bytes([query[10], query[11]]);
    if an != 0 || ns != 0 {
        return None;
    }
    if ar == 0 && query.len() == question_end {
        return Some((false, false));
    }
    if ar == 1 && query.len() == question_end + 11 {
        let opt = &query[question_end..];
        if opt[0] == 0
            && u16::from_be_bytes([opt[1], opt[2]]) == TYPE_OPT
            && opt[6] == 0
            && u16::from_be_bytes([opt[9], opt[10]]) == 0
        {
            let do_bit = (opt[7] & 0x80) != 0;
            return Some((true, do_bit));
        }
    }
    None
}

/// Validates all RR sections in `response`, returning `(cache_ttl, non_opt_ttl_offsets)`
/// when the packet is a complete, non-truncated `NOERROR` or `NXDOMAIN` answer
/// with positive record TTLs.
fn inspect_cacheable_response(
    response: &[u8],
    expected_question_end: usize,
) -> Option<(Duration, Vec<(usize, u32)>)> {
    if response.len() < expected_question_end || response.len() < 12 {
        return None;
    }
    // Must be a non-truncated response (`QR=1`, `TC=0`).
    if (response[2] & 0x80) == 0 || (response[2] & 0x02) != 0 {
        return None;
    }
    let rcode = response[3] & 0x0f;
    if rcode != 0 && rcode != RCODE_NXDOMAIN {
        return None;
    }
    let qd = u16::from_be_bytes([response[4], response[5]]);
    let an = usize::from(u16::from_be_bytes([response[6], response[7]]));
    let ns = usize::from(u16::from_be_bytes([response[8], response[9]]));
    let ar = usize::from(u16::from_be_bytes([response[10], response[11]]));
    if qd != 1 {
        return None;
    }
    let resp_q_end = skip_dns_name(response, 12)?.checked_add(4)?;
    if resp_q_end != expected_question_end {
        return None;
    }
    let total_rrs = an.checked_add(ns)?.checked_add(ar)?;
    if total_rrs > 256 {
        return None;
    }
    let mut cursor = resp_q_end;
    let mut ttl_offsets = Vec::with_capacity(total_rrs);
    let mut min_answer_ttl: Option<u32> = None;
    for idx in 0..total_rrs {
        let after_name = skip_dns_name(response, cursor)?;
        let header_end = after_name.checked_add(10)?;
        if header_end > response.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([response[after_name], response[after_name + 1]]);
        let ttl = u32::from_be_bytes([
            response[after_name + 4],
            response[after_name + 5],
            response[after_name + 6],
            response[after_name + 7],
        ]);
        let rdlen = usize::from(u16::from_be_bytes([
            response[after_name + 8],
            response[after_name + 9],
        ]));
        let next = header_end.checked_add(rdlen)?;
        if next > response.len() {
            return None;
        }
        if rtype == TYPE_OPT {
            // Reject responses carrying a non-zero EDNS extended RCODE (e.g. BADVERS)
            // or non-zero EDNS version.
            if response[after_name + 4] != 0 || response[after_name + 5] != 0 {
                return None;
            }
        } else {
            if ttl == 0 {
                return None;
            }
            ttl_offsets.push((after_name + 4, ttl));
            if idx < an {
                min_answer_ttl = Some(min_answer_ttl.map_or(ttl, |cur| cur.min(ttl)));
            }
        }
        cursor = next;
    }
    if cursor != response.len() {
        return None;
    }
    let ttl = if rcode == 0 && an > 0 {
        let secs = u64::from(min_answer_ttl?);
        Duration::from_secs(secs).clamp(MIN_POSITIVE_CACHE_TTL, MAX_POSITIVE_CACHE_TTL)
    } else {
        let rd = (response[2] & 0x01) != 0;
        let aa = (response[2] & 0x04) != 0;
        let ra = (response[3] & 0x80) != 0;
        if !(rd && (ra || aa)) {
            return None;
        }
        NEGATIVE_CACHE_TTL
    };
    Some((ttl, ttl_offsets))
}

async fn forward_udp(upstream: SocketAddr, query: &[u8]) -> std::io::Result<Vec<u8>> {
    let local: SocketAddr = if upstream.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0_u16; 8], 0))
    };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(upstream).await?;
    socket.send(query).await?;
    let mut buffer = vec![0_u8; 65_535];
    let length = socket.recv(&mut buffer).await?;
    buffer.truncate(length);
    Ok(buffer)
}

async fn forward_tcp(upstream: SocketAddr, query: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(upstream).await?;
    let length =
        u16::try_from(query.len()).map_err(|_| std::io::Error::other("DNS query too long"))?;
    stream.write_all(&length.to_be_bytes()).await?;
    stream.write_all(query).await?;
    let mut length = [0_u8; 2];
    stream.read_exact(&mut length).await?;
    let mut response = vec![0_u8; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut response).await?;
    Ok(response)
}

/// Allows binding the gateway address before it is assigned.
#[cfg(not(target_os = "linux"))]
fn set_freebind(_socket: &socket2::Socket) -> std::io::Result<()> {
    Ok(())
}

/// Allows binding the gateway address before it is assigned.
#[cfg(target_os = "linux")]
fn set_freebind(socket: &socket2::Socket) -> std::io::Result<()> {
    let enabled: libc::c_int = 1;
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IP,
            libc::IP_FREEBIND,
            (&enabled as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn bind_udp(address: SocketAddr) -> Result<UdpSocket> {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?;
    set_freebind(&socket)?;
    socket.set_nonblocking(true)?;
    socket
        .bind(&address.into())
        .with_context(|| format!("bind DNS resolver to UDP {address}"))?;
    Ok(UdpSocket::from_std(socket.into())?)
}

fn bind_tcp(address: SocketAddr) -> Result<TcpListener> {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)?;
    set_freebind(&socket)?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket
        .bind(&address.into())
        .with_context(|| format!("bind DNS resolver to TCP {address}"))?;
    socket.listen(128)?;
    Ok(TcpListener::from_std(socket.into())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeDirectory;

    impl Directory for FakeDirectory {
        fn is_client(&self, address: Ipv4Addr) -> bool {
            address == Ipv4Addr::new(10, 66, 0, 2)
        }

        fn resolve(&self, querier: Ipv4Addr, name: &str) -> Option<DeviceAddresses> {
            let ipv6 = || Some("fd66::3".parse().unwrap());
            match name {
                "laptop.alice" if self.is_client(querier) => Some(DeviceAddresses {
                    ipv4: Ipv4Addr::new(10, 66, 0, 3),
                    ipv6: None,
                }),
                "desktop.alice" if self.is_client(querier) => Some(DeviceAddresses {
                    ipv4: Ipv4Addr::new(10, 66, 0, 3),
                    ipv6: ipv6(),
                }),
                _ => None,
            }
        }

        fn reverse(&self, _querier: Ipv4Addr, address: IpAddr) -> Option<String> {
            (address == IpAddr::V4(Ipv4Addr::new(10, 66, 0, 3))
                || address == IpAddr::V6("fd66::3".parse().unwrap()))
            .then(|| "laptop.alice".to_owned())
        }
    }

    fn query(name: &str, kind: u16) -> Vec<u8> {
        let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(&encode_name(name));
        query.extend_from_slice(&kind.to_be_bytes());
        query.extend_from_slice(&1_u16.to_be_bytes());
        query
    }

    fn rcode(reply: &[u8]) -> u8 {
        reply[3] & 0x0f
    }

    fn answers(reply: &[u8]) -> u16 {
        u16::from_be_bytes([reply[6], reply[7]])
    }

    async fn resolver(upstreams: Vec<SocketAddr>, blocklist: Option<PathBuf>) -> Arc<Resolver> {
        Resolver::new(
            ResolverConfig {
                listen: Ipv4Addr::new(10, 66, 0, 1),
                upstreams,
                china_upstreams: Vec::new(),
                china_ecs: false,
                forwards: Vec::new(),
                blocklist,
            },
            Arc::new(FakeDirectory),
            Arc::default(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn device_names_resolve_only_for_permitted_queriers() {
        let resolver = resolver(Vec::new(), None).await;
        let client = Ipv4Addr::new(10, 66, 0, 2);
        let reply = resolver
            .answer(client, &query("Laptop.Alice.porta.internal", TYPE_A), false)
            .await
            .unwrap();
        assert_eq!(&reply[..2], &[0x12, 0x34]);
        assert_eq!(reply[2] & 0x84, 0x84, "authoritative response");
        assert_eq!((rcode(&reply), answers(&reply)), (0, 1));
        assert_eq!(&reply[reply.len() - 4..], &[10, 66, 0, 3]);

        // Other record types exist without data; unknown names do not.
        let aaaa = resolver
            .answer(client, &query("laptop.alice.porta.internal", 28), false)
            .await
            .unwrap();
        assert_eq!((rcode(&aaaa), answers(&aaaa)), (0, 0));
        let missing = resolver
            .answer(client, &query("phone.alice.porta.internal", TYPE_A), false)
            .await
            .unwrap();
        assert_eq!(rcode(&missing), RCODE_NXDOMAIN);
        let stranger = resolver
            .answer(
                Ipv4Addr::new(10, 66, 0, 9),
                &query("laptop.alice.porta.internal", TYPE_A),
                false,
            )
            .await
            .unwrap();
        assert_eq!(rcode(&stranger), RCODE_NXDOMAIN);

        let reverse = resolver
            .answer(client, &query("3.0.66.10.in-addr.arpa", TYPE_PTR), false)
            .await
            .unwrap();
        assert_eq!(answers(&reverse), 1);
        assert!(reverse.ends_with(&encode_name("laptop.alice.porta.internal")));

        // Dual-stack devices also have AAAA records and ip6.arpa names.
        let aaaa = resolver
            .answer(
                client,
                &query("desktop.alice.porta.internal", TYPE_AAAA),
                false,
            )
            .await
            .unwrap();
        assert_eq!((rcode(&aaaa), answers(&aaaa)), (0, 1));
        assert_eq!(
            &aaaa[aaaa.len() - 16..],
            &"fd66::3".parse::<Ipv6Addr>().unwrap().octets()
        );
        let any = resolver
            .answer(
                client,
                &query("desktop.alice.porta.internal", TYPE_ANY),
                false,
            )
            .await
            .unwrap();
        assert_eq!(answers(&any), 2);
        let only_a = resolver
            .answer(
                client,
                &query("desktop.alice.porta.internal", TYPE_A),
                false,
            )
            .await
            .unwrap();
        assert_eq!(answers(&only_a), 1);
        let nibbles = "3.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.6.d.f.ip6.arpa";
        let reverse6 = resolver
            .answer(client, &query(nibbles, TYPE_PTR), false)
            .await
            .unwrap();
        assert_eq!(answers(&reverse6), 1);

        // Malformed and response messages.
        assert!(resolver.answer(client, &[0; 4], false).await.is_none());
        let mut response = query("example.com", TYPE_A);
        response[2] |= 0x80;
        assert!(resolver.answer(client, &response, false).await.is_none());
        let mut two = query("example.com", TYPE_A);
        two[5] = 2;
        assert_eq!(
            rcode(&resolver.answer(client, &two, false).await.unwrap()),
            RCODE_FORMERR
        );
    }

    #[tokio::test]
    async fn blocklists_refuse_domains_and_subdomains_and_others_are_forwarded() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0_u8; 512];
            loop {
                let (length, peer) = upstream.recv_from(&mut buffer).await.unwrap();
                let mut reply = buffer[..length].to_vec();
                reply[2] |= 0x80;
                reply[7] = 1;
                reply.extend_from_slice(&record(TYPE_A, &[192, 0, 2, 10]));
                upstream.send_to(&reply, peer).await.unwrap();
            }
        });
        let directory = tempfile::tempdir().unwrap();
        let blocklist = directory.path().join("blocklist.txt");
        std::fs::write(&blocklist, "# ads\n0.0.0.0 ads.example\ntracker.example.\n").unwrap();
        let resolver = resolver(
            vec![SocketAddr::from(([127, 0, 0, 1], 9)), upstream_address],
            Some(blocklist),
        )
        .await;
        // Conditional forwarding sends a zone's queries to its own resolver.
        let conditional = Resolver::new(
            ResolverConfig {
                listen: Ipv4Addr::new(10, 66, 0, 1),
                upstreams: vec![SocketAddr::from(([127, 0, 0, 1], 9))],
                china_upstreams: Vec::new(),
                china_ecs: false,
                forwards: vec![("corp.example".to_owned(), upstream_address)],
                blocklist: None,
            },
            Arc::new(FakeDirectory),
            Arc::default(),
        )
        .unwrap();
        let client = Ipv4Addr::new(10, 66, 0, 2);
        let internal = conditional
            .answer(client, &query("db.corp.example", TYPE_A), false)
            .await
            .unwrap();
        assert_eq!(answers(&internal), 1);
        let elsewhere = conditional
            .answer(client, &query("notcorp.example", TYPE_A), false)
            .await
            .unwrap();
        assert_eq!(rcode(&elsewhere), RCODE_SERVFAIL);
        let client = Ipv4Addr::new(10, 66, 0, 2);
        for blocked in ["ads.example", "x.y.tracker.example"] {
            let reply = resolver
                .answer(client, &query(blocked, TYPE_A), false)
                .await
                .unwrap();
            assert_eq!(rcode(&reply), RCODE_NXDOMAIN, "{blocked}");
        }
        // The first upstream refuses; the second answers.
        let forwarded = resolver
            .answer(client, &query("www.example", TYPE_A), false)
            .await
            .unwrap();
        assert_eq!((rcode(&forwarded), answers(&forwarded)), (0, 1));
        assert!(forwarded.ends_with(&[192, 0, 2, 10]));
    }

    #[test]
    fn helpers_parse_names_zones_and_reverse_addresses() {
        assert_eq!(zone_relative("porta.internal"), Some(None));
        assert_eq!(zone_relative("a.b.porta.internal"), Some(Some("a.b")));
        assert_eq!(zone_relative("evilporta.internal"), None);
        assert_eq!(
            reverse_ipv4("4.3.2.1.in-addr.arpa"),
            Some(Ipv4Addr::new(1, 2, 3, 4))
        );
        assert_eq!(reverse_address("3.2.1.in-addr.arpa"), None);
        assert_eq!(reverse_address("1.0.ip6.arpa"), None);
        assert_eq!(reverse_address("x.ip6.arpa"), None);
        let domains =
            parse_blocklist("127.0.0.1 localhost\nbad_domain.example\n::1 v6.example # comment\n");
        assert!(domains.contains("bad_domain.example") && domains.contains("v6.example"));
        assert!(!domains.contains("localhost"));
    }

    #[tokio::test]
    async fn china_domestic_domains_use_china_upstream_and_masked_ecs_without_leaking_foreign_queries(
    ) {
        use std::sync::Mutex;

        struct ChinaClientDirectory;
        impl Directory for ChinaClientDirectory {
            fn is_client(&self, address: Ipv4Addr) -> bool {
                matches!(
                    address,
                    addr if addr == Ipv4Addr::new(10, 66, 0, 2)
                        || addr == Ipv4Addr::new(10, 66, 0, 3)
                        || addr == Ipv4Addr::new(10, 66, 0, 4)
                )
            }
            fn client_ip(&self, querier: Ipv4Addr) -> Option<IpAddr> {
                match querier.octets() {
                    // Mainland China Telecom IPv4 client -> masked to 36.152.44.0/24
                    [10, 66, 0, 2] => Some("36.152.44.199".parse().unwrap()),
                    // Mainland China Telecom IPv6 client -> masked to 240e:0390:1234:5600::/56
                    [10, 66, 0, 3] => Some("240e:390:1234:5678::abcd".parse().unwrap()),
                    // Client connected via non-CN Cloudflare relay -> fallback 114.114.114.0/24
                    [10, 66, 0, 4] => Some("172.68.10.25".parse().unwrap()),
                    _ => None,
                }
            }
            fn resolve(&self, _: Ipv4Addr, _: &str) -> Option<DeviceAddresses> {
                None
            }
            fn reverse(&self, _: Ipv4Addr, _: IpAddr) -> Option<String> {
                None
            }
        }

        let cn_captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
        let global_captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));

        let cn_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let cn_addr = cn_sock.local_addr().unwrap();
        let cn_cap_clone = cn_captured.clone();
        tokio::spawn(async move {
            let mut buf = [0_u8; 1024];
            loop {
                let (len, peer) = cn_sock.recv_from(&mut buf).await.unwrap();
                cn_cap_clone.lock().unwrap().push(buf[..len].to_vec());
                let q = parse_question(&buf[..len]).unwrap();
                let mut resp = reply(
                    &buf[..len],
                    &q,
                    0,
                    false,
                    &[record(TYPE_A, &[36, 152, 44, 95])],
                );
                // Echo back an OPT RR to verify strip_trailing_opt cleans it for non-EDNS clients.
                resp[10..12].copy_from_slice(&1_u16.to_be_bytes());
                resp.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0]);
                cn_sock.send_to(&resp, peer).await.unwrap();
            }
        });

        let global_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let global_addr = global_sock.local_addr().unwrap();
        let global_cap_clone = global_captured.clone();
        tokio::spawn(async move {
            let mut buf = [0_u8; 1024];
            loop {
                let (len, peer) = global_sock.recv_from(&mut buf).await.unwrap();
                global_cap_clone.lock().unwrap().push(buf[..len].to_vec());
                let q = parse_question(&buf[..len]).unwrap();
                let resp = reply(
                    &buf[..len],
                    &q,
                    0,
                    false,
                    &[record(TYPE_A, &[142, 250, 190, 46])],
                );
                global_sock.send_to(&resp, peer).await.unwrap();
            }
        });

        let resolver = Resolver::new(
            ResolverConfig {
                listen: Ipv4Addr::new(10, 66, 0, 1),
                upstreams: vec![global_addr],
                china_upstreams: vec![cn_addr],
                china_ecs: true,
                forwards: Vec::new(),
                blocklist: None,
            },
            Arc::new(ChinaClientDirectory),
            Arc::default(),
        )
        .unwrap();

        // 1. Domestic video CDN domain (upos-sz-mirrorcos.bilivideo.com) from CN IPv4 client:
        //    routed to cn_upstream with /24 ECS (36.152.44 — host byte .199 never sent!)
        let bili_ans = resolver
            .answer(
                Ipv4Addr::new(10, 66, 0, 2),
                &query("upos-sz-mirrorcos.bilivideo.com", TYPE_A),
                false,
            )
            .await
            .unwrap();
        assert_eq!((rcode(&bili_ans), answers(&bili_ans)), (0, 1));
        // Synthetic OPT stripped cleanly for non-EDNS stub client!
        assert_eq!(u16::from_be_bytes([bili_ans[10], bili_ans[11]]), 0);
        assert!(bili_ans.ends_with(&[36, 152, 44, 95]));

        // 2. Domestic .cn domain from CN IPv6 client -> /56 ECS (7 prefix bytes, byte 7 = 0x56).
        let _ = resolver
            .answer(
                Ipv4Addr::new(10, 66, 0, 3),
                &query("www.gov.cn", TYPE_A),
                false,
            )
            .await
            .unwrap();

        // 3. Domestic domain from CDN-proxied client -> fallback 114.114.114.0/24 ECS.
        let _ = resolver
            .answer(
                Ipv4Addr::new(10, 66, 0, 4),
                &query("item.taobao.com", TYPE_A),
                false,
            )
            .await
            .unwrap();

        // 4. International domain (api.openai.com) NEVER touches cn_upstream and carries NO ECS!
        let foreign_ans = resolver
            .answer(
                Ipv4Addr::new(10, 66, 0, 2),
                &query("api.openai.com", TYPE_A),
                false,
            )
            .await
            .unwrap();
        assert!(foreign_ans.ends_with(&[142, 250, 190, 46]));

        let cn_packets = cn_captured.lock().unwrap();
        assert_eq!(cn_packets.len(), 3);
        // Packet 0 ends with RFC 7871 IPv4 /24 ECS: code=8, len=7, family=1, src=24, scope=0, [36, 152, 44]
        assert!(cn_packets[0].ends_with(&[0, 8, 0, 7, 0, 1, 24, 0, 36, 152, 44]));
        assert!(!cn_packets[0].windows(4).any(|w| w == [36, 152, 44, 199]));
        // Packet 1 ends with RFC 7871 IPv6 /56 ECS: code=8, len=11, family=2, src=56, scope=0, 240e:0390:1234:56
        assert!(cn_packets[1]
            .ends_with(&[0, 8, 0, 11, 0, 2, 56, 0, 0x24, 0x0e, 0x03, 0x90, 0x12, 0x34, 0x56]));
        // Packet 2 ends with fallback 114.114.114.0/24 ECS
        assert!(cn_packets[2].ends_with(&[0, 8, 0, 7, 0, 1, 24, 0, 114, 114, 114]));

        let global_packets = global_captured.lock().unwrap();
        assert_eq!(global_packets.len(), 1);
        // ARCOUNT on foreign query is 0 — no ECS leaked to global upstream!
        assert_eq!(
            u16::from_be_bytes([global_packets[0][10], global_packets[0][11]]),
            0
        );
    }

    #[tokio::test]
    async fn dns_cache_preserves_ecs_scope_0x20_case_ages_ttls_and_cools_down_dead_upstreams() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct SubnetDirectory;
        impl Directory for SubnetDirectory {
            fn is_client(&self, address: Ipv4Addr) -> bool {
                matches!(address.octets(), [10, 66, 0, 2..=4])
            }
            fn client_ip(&self, querier: Ipv4Addr) -> Option<IpAddr> {
                match querier.octets() {
                    // Clients .2 and .3 share the same /24 (36.152.44.0/24).
                    [10, 66, 0, 2] => Some("36.152.44.10".parse().unwrap()),
                    [10, 66, 0, 3] => Some("36.152.44.220".parse().unwrap()),
                    // Client .4 is in a different /24 (223.5.5.0/24).
                    [10, 66, 0, 4] => Some("223.5.5.88".parse().unwrap()),
                    _ => None,
                }
            }
            fn resolve(&self, _: Ipv4Addr, _: &str) -> Option<DeviceAddresses> {
                None
            }
            fn reverse(&self, _: Ipv4Addr, _: IpAddr) -> Option<String> {
                None
            }
        }

        // Silent primary upstream simulates a dead/blackholed UDP/53 resolver.
        let silent_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent_sock.local_addr().unwrap();
        let silent_hits = Arc::new(AtomicUsize::new(0));
        let silent_hits_srv = silent_hits.clone();
        tokio::spawn(async move {
            let mut buf = [0_u8; 512];
            while silent_sock.recv_from(&mut buf).await.is_ok() {
                silent_hits_srv.fetch_add(1, Ordering::SeqCst);
            }
        });

        let healthy_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let healthy_addr = healthy_sock.local_addr().unwrap();
        let healthy_hits = Arc::new(AtomicUsize::new(0));
        let healthy_hits_srv = healthy_hits.clone();
        tokio::spawn(async move {
            let mut buf = [0_u8; 512];
            loop {
                let Ok((len, peer)) = healthy_sock.recv_from(&mut buf).await else {
                    break;
                };
                let seq = healthy_hits_srv.fetch_add(1, Ordering::SeqCst) as u8;
                let q = parse_question(&buf[..len]).unwrap();
                let ttl_bytes = if q.name == "zerottl.example" {
                    0_u32.to_be_bytes()
                } else {
                    120_u32.to_be_bytes()
                };
                let mut rec = vec![0xc0, 0x0c];
                rec.extend_from_slice(&TYPE_A.to_be_bytes());
                rec.extend_from_slice(&1_u16.to_be_bytes());
                rec.extend_from_slice(&ttl_bytes);
                rec.extend_from_slice(&4_u16.to_be_bytes());
                rec.extend_from_slice(&[198, 51, 100, 10 + seq]);
                let resp = reply(&buf[..len], &q, 0, false, &[rec]);
                healthy_sock.send_to(&resp, peer).await.unwrap();
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let blocklist = dir.path().join("blocklist.txt");
        std::fs::write(&blocklist, "").unwrap();
        let metrics = Arc::new(crate::ops::metrics::Metrics::default());
        let resolver = Resolver::new(
            ResolverConfig {
                listen: Ipv4Addr::new(10, 66, 0, 1),
                upstreams: vec![silent_addr, healthy_addr],
                china_upstreams: Vec::new(),
                china_ecs: true,
                forwards: Vec::new(),
                blocklist: Some(blocklist.clone()),
            },
            Arc::new(SubnetDirectory),
            metrics.clone(),
        )
        .unwrap();

        // 1. First query times out on silent_addr (~2s), puts it into 30s cooldown, and caches answer.
        let mut q1 = query("bilibili.com", TYPE_A);
        q1[0..2].copy_from_slice(&[0xaa, 0x11]);
        let r1 = resolver
            .answer(Ipv4Addr::new(10, 66, 0, 2), &q1, false)
            .await
            .unwrap();
        assert_eq!(&r1[0..2], &[0xaa, 0x11]);
        assert!(r1.ends_with(&[198, 51, 100, 10]));
        assert_eq!(silent_hits.load(Ordering::SeqCst), 1);
        assert_eq!(healthy_hits.load(Ordering::SeqCst), 1);

        // 2. Second query from ANOTHER client in the SAME /24 (10.66.0.3) with 0x20 mixed case
        //    and new TXID hits cache immediately (0 upstream packets) and preserves 0x20 QNAME case!
        let mut q2 = query("BiLiBiLi.CoM", TYPE_A);
        q2[0..2].copy_from_slice(&[0xbb, 0x22]);
        let r2 = resolver
            .answer(Ipv4Addr::new(10, 66, 0, 3), &q2, false)
            .await
            .unwrap();
        assert_eq!(&r2[0..2], &[0xbb, 0x22]);
        assert_eq!(&r2[12..12 + 14], &q2[12..12 + 14]);
        assert!(r2.ends_with(&[198, 51, 100, 10]));
        assert_eq!(healthy_hits.load(Ordering::SeqCst), 1);
        assert!(metrics
            .render_prometheus()
            .contains("porta_dns_answers_total{outcome=\"cached\"} 1"));

        // 3. Query from a DIFFERENT /24 (10.66.0.4 -> 223.5.5.0/24) does NOT share the 36.152.44.0/24
        //    ECS cache entry AND skips the cooled-down silent_addr in < 500ms!
        let started = Instant::now();
        let r3 = resolver
            .answer(
                Ipv4Addr::new(10, 66, 0, 4),
                &query("bilibili.com", TYPE_A),
                false,
            )
            .await
            .unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "dead upstream cooldown bypassed 2s timeout"
        );
        assert_eq!(silent_hits.load(Ordering::SeqCst), 1);
        assert_eq!(healthy_hits.load(Ordering::SeqCst), 2);
        assert!(r3.ends_with(&[198, 51, 100, 11]));

        // 4. Zero-TTL responses respect RFC 2181 and are never cached.
        let _ = resolver
            .answer(
                Ipv4Addr::new(10, 66, 0, 2),
                &query("zerottl.example", TYPE_A),
                false,
            )
            .await
            .unwrap();
        let _ = resolver
            .answer(
                Ipv4Addr::new(10, 66, 0, 2),
                &query("zerottl.example", TYPE_A),
                false,
            )
            .await
            .unwrap();
        assert_eq!(healthy_hits.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn stale_if_error_serves_expired_positive_answer_when_upstreams_fail() {
        let upstream_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_sock.local_addr().unwrap();
        let upstream_task = tokio::spawn(async move {
            let mut buf = [0_u8; 512];
            // Serve exactly 1 positive 1-second TTL A response and 1 NXDOMAIN response, then exit.
            for _ in 0..2 {
                let Ok((len, peer)) = upstream_sock.recv_from(&mut buf).await else {
                    break;
                };
                let q = parse_question(&buf[..len]).unwrap();
                let resp = if q.name == "nx.example" {
                    reply(&buf[..len], &q, RCODE_NXDOMAIN, false, &[])
                } else {
                    let mut rec = vec![0xc0, 0x0c];
                    rec.extend_from_slice(&TYPE_A.to_be_bytes());
                    rec.extend_from_slice(&1_u16.to_be_bytes());
                    rec.extend_from_slice(&1_u32.to_be_bytes()); // 1s TTL
                    rec.extend_from_slice(&4_u16.to_be_bytes());
                    rec.extend_from_slice(&[203, 0, 113, 88]);
                    reply(&buf[..len], &q, 0, false, &[rec])
                };
                upstream_sock.send_to(&resp, peer).await.unwrap();
            }
        });

        let resolver = resolver(vec![upstream_addr], None).await;
        let client = Ipv4Addr::new(10, 66, 0, 2);

        let fresh = resolver
            .answer(client, &query("resilient.example", TYPE_A), false)
            .await
            .unwrap();
        assert_eq!(rcode(&fresh), 0);
        assert!(fresh.ends_with(&[203, 0, 113, 88]));

        let nx = resolver
            .answer(client, &query("nx.example", TYPE_A), false)
            .await
            .unwrap();
        assert_eq!(rcode(&nx), RCODE_NXDOMAIN);

        upstream_task.await.unwrap();
        // Force both cached entries past their `expires_at` while keeping positive `stale_until` valid.
        {
            let past = Instant::now() - Duration::from_secs(10);
            let mut guard = resolver.cache.lock();
            for entry in guard.values_mut() {
                let had_positive_stale = entry.stale_until > entry.expires_at;
                entry.stored_at = past;
                entry.expires_at = past;
                if !had_positive_stale {
                    entry.stale_until = past;
                }
            }
        }

        // Upstream is now closed (`ConnectionRefused`); positive entry is rescued via RFC 8767 stale-if-error!
        let mut stale_q = query("Resilient.Example", TYPE_A);
        stale_q[0..2].copy_from_slice(&[0xde, 0xad]);
        let rescued = resolver.answer(client, &stale_q, false).await.unwrap();
        assert_eq!(&rescued[0..2], &[0xde, 0xad]);
        assert_eq!(rcode(&rescued), 0);
        assert!(rescued.ends_with(&[203, 0, 113, 88]));
        // Rewritten TTL at end-10..end-6 is STALE_SERVE_TTL_SECS (5s).
        let ttl_pos = rescued.len() - 10;
        assert_eq!(
            u32::from_be_bytes(rescued[ttl_pos..ttl_pos + 4].try_into().unwrap()),
            STALE_SERVE_TTL_SECS
        );

        // Expired NXDOMAIN is NOT served stale; returns SERVFAIL when upstream is dead.
        let nx_dead = resolver
            .answer(client, &query("nx.example", TYPE_A), false)
            .await
            .unwrap();
        assert_eq!(rcode(&nx_dead), RCODE_SERVFAIL);
    }

    #[tokio::test]
    async fn adguard_allowlist_and_builtin_safe_blocklist_filter_cleanly() {
        let (domains, allow) = parse_blocklist_rules(
            "! AdGuard comment\n\
             [Adblock Plus]\n\
             ||ads.example.com^$important\n\
             @@||safe.ads.example.com^\n\
             *.tracker.example.net\n\
             0.0.0.0 metrics.example.org # inline comment\n\
             127.0.0.1 localhost\n",
        );
        assert!(domains.contains("ads.example.com"));
        assert!(domains.contains("tracker.example.net"));
        assert!(domains.contains("metrics.example.org"));
        assert!(!domains.contains("localhost"));
        assert!(allow.contains("safe.ads.example.com"));

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("safe.txt");
        std::fs::write(
            &file,
            "||ads.example.com^\n@@||safe.ads.example.com^\n*.tracker.example.net\n",
        )
        .unwrap();
        let resolver_custom = resolver(vec!["127.0.0.1:9".parse().unwrap()], Some(file)).await;
        assert!(resolver_custom.blocked("sub.ads.example.com"));
        assert!(!resolver_custom.blocked("safe.ads.example.com"));
        assert!(!resolver_custom.blocked("api.safe.ads.example.com"));
        assert!(resolver_custom.blocked("a.tracker.example.net"));

        let resolver_builtin = resolver(
            vec!["127.0.0.1:9".parse().unwrap()],
            Some(PathBuf::from(BUILTIN_SAFE_BLOCKLIST)),
        )
        .await;
        assert!(resolver_builtin.blocked("stats.g.doubleclick.net"));
        assert!(!resolver_builtin.blocked("example.com"));
        assert!(resolver_builtin
            .metrics
            .render_prometheus()
            .contains(&format!(
                "porta_dns_blocklist_domains {}",
                BUILTIN_SAFE_DOMAINS.len()
            )));
    }

    #[tokio::test]
    async fn servfail_and_refused_fail_over_and_cached_large_answers_truncate_for_udp() {
        let refused_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let refused_addr = refused_sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0_u8; 512];
            while let Ok((len, peer)) = refused_sock.recv_from(&mut buf).await {
                if let Some(q) = parse_question(&buf[..len]) {
                    let resp = reply(&buf[..len], &q, RCODE_REFUSED, false, &[]);
                    let _ = refused_sock.send_to(&resp, peer).await;
                }
            }
        });

        // Healthy upstream serves a ~700-byte TXT answer over TCP after signalling TC=1 over UDP.
        let healthy_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let healthy_addr = healthy_udp.local_addr().unwrap();
        let healthy_tcp = tokio::net::TcpListener::bind(healthy_addr).await.unwrap();
        tokio::spawn(async move {
            let mut buf = [0_u8; 512];
            while let Ok((len, peer)) = healthy_udp.recv_from(&mut buf).await {
                if let Some(q) = parse_question(&buf[..len]) {
                    // Signal TC=1 over UDP so gateway upgrades over TCP and caches the full record.
                    let mut tc = reply(&buf[..len], &q, 0, false, &[]);
                    tc[2] |= 0x02;
                    let _ = healthy_udp.send_to(&tc, peer).await;
                }
            }
        });
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = healthy_tcp.accept().await {
                let mut len_buf = [0_u8; 2];
                if stream.read_exact(&mut len_buf).await.is_err() {
                    continue;
                }
                let qlen = usize::from(u16::from_be_bytes(len_buf));
                let mut qbuf = vec![0_u8; qlen];
                if stream.read_exact(&mut qbuf).await.is_err() {
                    continue;
                }
                if let Some(q) = parse_question(&qbuf) {
                    // Build 3 TXT chunks totalling > 600 bytes (> 512 RFC 1035 UDP limit, <= 1232 EDNS0).
                    let mut rdata = Vec::new();
                    for ch in *b"xyz" {
                        rdata.push(210);
                        rdata.extend(std::iter::repeat_n(ch, 210));
                    }
                    let mut rec = vec![0xc0, 0x0c];
                    rec.extend_from_slice(&16_u16.to_be_bytes()); // TXT
                    rec.extend_from_slice(&1_u16.to_be_bytes());
                    rec.extend_from_slice(&120_u32.to_be_bytes());
                    rec.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                    rec.extend_from_slice(&rdata);
                    let full = reply(&qbuf, &q, 0, false, &[rec]);
                    let _ = stream.write_all(&(full.len() as u16).to_be_bytes()).await;
                    let _ = stream.write_all(&full).await;
                }
            }
        });

        let resolver = resolver(vec![refused_addr, healthy_addr], None).await;
        let client = Ipv4Addr::new(10, 66, 0, 2);

        // 1. Plain 512-byte UDP client fails over past REFUSED upstream, warms cache via TCP upgrade,
        //    and receives a compliant <=512-byte TC=1 truncated reply so it retries over TCP!
        let udp_plain = resolver
            .answer(client, &query("bigtxt.example", 16), false)
            .await
            .unwrap();
        assert_eq!(rcode(&udp_plain), 0);
        assert_ne!(
            udp_plain[2] & 0x02,
            0,
            "expected TC=1 for >512B non-EDNS UDP query"
        );
        assert!(udp_plain.len() <= 512);

        // 2. Subsequent TCP client hits the warm cache and receives the full >600B answer with TC=0!
        let tcp_full = resolver
            .answer(client, &query("bigtxt.example", 16), true)
            .await
            .unwrap();
        assert_eq!(rcode(&tcp_full), 0);
        assert_eq!(tcp_full[2] & 0x02, 0, "TCP reply must have TC=0");
        assert!(tcp_full.len() > 600);

        // 3. EDNS0 UDP client advertising 1232B payload also gets the full cached >600B answer with TC=0!
        let mut edns_q = query("bigtxt.example", 16);
        edns_q[10..12].copy_from_slice(&1_u16.to_be_bytes()); // ARCOUNT = 1
        edns_q.push(0); // root OPT
        edns_q.extend_from_slice(&TYPE_OPT.to_be_bytes());
        edns_q.extend_from_slice(&1232_u16.to_be_bytes());
        edns_q.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        let udp_edns = resolver.answer(client, &edns_q, false).await.unwrap();
        assert_eq!(rcode(&udp_edns), 0);
        assert_eq!(udp_edns[2] & 0x02, 0);
        assert!(udp_edns.len() > 600 && udp_edns.len() <= 1232);
    }

    #[test]
    fn wire_qname_cache_key_preserves_label_boundaries_and_rd_negative_guard() {
        let mut normal = vec![0, 1, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        normal.extend_from_slice(b"\x03www\x06google\x03com\x00");
        normal.extend_from_slice(&[0, 1, 0, 1]);

        let mut dotted_label = vec![0, 2, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        dotted_label.extend_from_slice(b"\x0awww.google\x03com\x00");
        dotted_label.extend_from_slice(&[0, 1, 0, 1]);

        let q1 = parse_question(&normal).unwrap();
        let q2 = parse_question(&dotted_label).unwrap();
        assert_eq!(q1.name, q2.name);
        assert_ne!(
            canonical_wire_qname(&normal, q1.end),
            canonical_wire_qname(&dotted_label, q2.end)
        );

        // An RD=0 referral/empty response must NOT be cached as a negative answer.
        let mut rd0_resp = normal.clone();
        rd0_resp[2] = 0x80; // QR=1, RD=0, AA=0
        rd0_resp[3] = 0x80; // RA=1, NOERROR, ANCOUNT=0
        assert!(inspect_cacheable_response(&rd0_resp, q1.end).is_none());

        // An RD=1, RA=1 NXDOMAIN IS cacheable.
        rd0_resp[2] = 0x81; // QR=1, RD=1
        rd0_resp[3] = 0x80 | RCODE_NXDOMAIN;
        assert!(inspect_cacheable_response(&rd0_resp, q1.end).is_some());
    }
}
