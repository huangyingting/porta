use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::ops::analytics::AnalyticsStore;

const PUBLIC_TRANSPORTS: usize = 2;
const PUBLIC_REJECTIONS: usize = 5;
const ABUSE_SURFACES: usize = 4;
const TUNNEL_LANES: usize = 4;
const DNS_OUTCOMES: [&str; 6] = [
    "local",
    "forwarded",
    "cached",
    "blocked",
    "failed",
    "invalid",
];
const HTTP_SURFACES: [&str; 7] = [
    "portal",
    "admin",
    "tunnel",
    "proxy",
    "attestation",
    "federation",
    "landing",
];
const HTTP_STATUS_CLASSES: [&str; 4] = ["2xx", "3xx", "4xx", "5xx"];
const HTTP_LATENCY_BOUNDS_MS: [u64; 10] = [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000];
const TUNNEL_TRANSPORTS: [&str; 4] = ["h3", "h2", "ws", "proxy"];
const DISCONNECT_REASONS: [&str; 7] = [
    "closed",
    "cancelled",
    "timeout",
    "error",
    "policy",
    "shutdown",
    "other",
];
const SESSION_DURATION_BOUNDS_SECS: [u64; 7] = [10, 60, 300, 1800, 3600, 14400, 86400];
const AUTH_DENIAL_REASONS: [&str; 9] = [
    "invalid_token",
    "disabled",
    "expired",
    "quota_exceeded",
    "device_limit",
    "pending_approval",
    "hardware_required",
    "min_version",
    "other",
];

#[derive(Debug)]
struct StartTime(Instant);

impl Default for StartTime {
    fn default() -> Self {
        Self(Instant::now())
    }
}

#[derive(Default)]
struct AnalyticsHook(parking_lot::RwLock<Option<Arc<AnalyticsStore>>>);

impl std::fmt::Debug for AnalyticsHook {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AnalyticsHook")
    }
}

/// Aggregated live counter snapshot consumed by `GET /api/analytics` and `GET /api/security`.
#[derive(Clone, Debug, Default)]
pub struct AnalyticsCounters {
    pub uptime_seconds: u64,
    pub active_tunnels: i64,
    pub active_by_transport: BTreeMap<String, i64>,
    pub connections_by_transport: BTreeMap<String, u64>,
    pub disconnect_reasons: BTreeMap<String, u64>,
    pub auth_denials: BTreeMap<String, u64>,
    pub dns_total: u64,
    pub dns_blocked: u64,
    pub dns_blocklist_domains: u64,
    pub http_requests_total: u64,
    pub http_5xx_total: u64,
    pub resident_memory_bytes: u64,
    pub open_fds: u64,
}

/// Renders metrics owned by other components, such as the served TLS
/// certificate or account federation, when `/metrics` is scraped.
pub type Collector = Box<dyn Fn(&mut String) + Send + Sync>;

#[derive(Default)]
struct Collectors(parking_lot::Mutex<Vec<Collector>>);

impl std::fmt::Debug for Collectors {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Collectors")
    }
}

#[derive(Debug, Default)]
pub struct Metrics {
    started_at: StartTime,
    analytics: AnalyticsHook,
    collectors: Collectors,
    bytes_from_client: AtomicU64,
    bytes_to_client: AtomicU64,
    dns_answers: [AtomicU64; DNS_OUTCOMES.len()],
    dns_blocklist_domains: AtomicU64,
    active_tunnels: AtomicI64,
    connections_total: AtomicU64,
    auth_failures: AtomicU64,
    auth_denials: [AtomicU64; AUTH_DENIAL_REASONS.len()],
    tunnel_active_by_transport: [AtomicI64; TUNNEL_TRANSPORTS.len()],
    tunnel_connections_by_transport: [AtomicU64; TUNNEL_TRANSPORTS.len()],
    tunnel_disconnects: [[AtomicU64; DISCONNECT_REASONS.len()]; TUNNEL_TRANSPORTS.len()],
    session_duration_buckets: [AtomicU64; SESSION_DURATION_BOUNDS_SECS.len() + 1],
    session_duration_sum_ms: AtomicU64,
    session_duration_count: AtomicU64,
    http_requests: [[AtomicU64; HTTP_STATUS_CLASSES.len()]; HTTP_SURFACES.len()],
    http_duration_buckets: [AtomicU64; HTTP_LATENCY_BOUNDS_MS.len() + 1],
    http_duration_sum_us: AtomicU64,
    http_duration_count: AtomicU64,
    audit_write_failures: AtomicU64,
    alert_webhook_deliveries: [AtomicU64; 2],
    public_connections: [AtomicI64; PUBLIC_TRANSPORTS],
    public_connections_total: [AtomicU64; PUBLIC_TRANSPORTS],
    public_connection_rejected: [AtomicU64; PUBLIC_REJECTIONS],
    quic_retries: AtomicU64,
    abuse_rejected: [AtomicU64; ABUSE_SURFACES],
    packets_from_client: AtomicU64,
    packets_to_client: AtomicU64,
    dropped_packets_from_client: AtomicU64,
    datagram_oversize: AtomicU64,
    datagram_mtu_reductions: AtomicU64,
    queue_oldest_drops: AtomicU64,
    queue_full_drops: AtomicU64,
    queue_tail_drops: AtomicU64,
    queue_expired_drops: AtomicU64,
    lane_collapsed_groups: AtomicU64,
    queue_bytes_current: [AtomicI64; TUNNEL_LANES],
    queue_bytes_high_water: [AtomicU64; TUNNEL_LANES],
    closed_session_drops: AtomicU64,
    invalid_tun_drops: AtomicU64,
    no_session_drops: AtomicU64,
    rate_limited_drops: AtomicU64,
    policy_denied_drops: AtomicU64,
    ttl_expired_drops: AtomicU64,
    mtu_fragmented: AtomicU64,
    mtu_icmp_sent: AtomicU64,
    mtu_icmp_suppressed: AtomicU64,
    mtu_icmp_rate_limited: AtomicU64,
    upstream_configured: AtomicI64,
    upstream_connected: AtomicI64,
    upstream_connections_total: AtomicU64,
    upstream_packets_sent: AtomicU64,
    upstream_packets_received: AtomicU64,
    upstream_packets_dropped: AtomicU64,
    capacity_rejections: AtomicU64,
    websocket_tunnels_active: AtomicI64,
    websocket_tunnels_total: AtomicU64,
    manifest_requests: [AtomicU64; 2],
}

impl Metrics {
    /// Attaches a rolling time-series `AnalyticsStore` so traffic, tunnel,
    /// DNS block, and auth failure counters automatically populate `/api/analytics`.
    pub fn set_analytics(&self, store: Arc<AnalyticsStore>) {
        *self.analytics.0.write() = Some(store);
    }

    /// Adds metrics rendered by `collector` on every scrape.
    pub fn register(&self, collector: Collector) {
        self.collectors.0.lock().push(collector);
    }

    /// IP bytes accounted to tunnel clients in each direction.
    /// Strictly lock-free on the hot VPN packet path; `AnalyticsStore` folds
    /// deltas asynchronously via `sync_traffic_from_metrics`.
    pub fn traffic(&self, from_client: u64, to_client: u64) {
        self.bytes_from_client
            .fetch_add(from_client, Ordering::Relaxed);
        self.bytes_to_client.fetch_add(to_client, Ordering::Relaxed);
    }

    pub fn traffic_totals(&self) -> (u64, u64) {
        (
            self.bytes_from_client.load(Ordering::Relaxed),
            self.bytes_to_client.load(Ordering::Relaxed),
        )
    }

    /// One DNS answer: `local`, `forwarded`, `blocked`, `failed` or `invalid`.
    pub fn dns_answer(&self, outcome: &str) {
        if let Some(index) = DNS_OUTCOMES.iter().position(|known| *known == outcome) {
            self.dns_answers[index].fetch_add(1, Ordering::Relaxed);
            if outcome == "blocked" {
                if let Some(store) = self.analytics.0.read().as_ref() {
                    store.record_dns_blocked();
                }
            }
        }
    }

    pub fn set_dns_blocklist_domains(&self, count: u64) {
        self.dns_blocklist_domains.store(count, Ordering::Relaxed);
    }

    pub fn dns_blocklist_domains(&self) -> u64 {
        self.dns_blocklist_domains.load(Ordering::Relaxed)
    }

    pub fn dns_blocked_total(&self) -> u64 {
        DNS_OUTCOMES
            .iter()
            .position(|known| *known == "blocked")
            .map_or(0, |idx| self.dns_answers[idx].load(Ordering::Relaxed))
    }

    pub fn set_upstream_configured(&self, configured: bool) {
        self.upstream_configured
            .store(i64::from(configured), Ordering::Relaxed);
    }

    pub fn upstream_state(&self, connected: bool) {
        if connected {
            self.upstream_connections_total
                .fetch_add(1, Ordering::Relaxed);
        }
        self.upstream_connected
            .store(i64::from(connected), Ordering::Relaxed);
    }

    pub fn is_upstream_connected(&self) -> bool {
        self.upstream_connected.load(Ordering::Relaxed) != 0
    }

    pub fn capacity_rejected(&self) {
        self.capacity_rejections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn websocket_connected(&self) {
        self.websocket_tunnels_total.fetch_add(1, Ordering::Relaxed);
        self.websocket_tunnels_active
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn websocket_disconnected(&self) {
        self.websocket_tunnels_active
            .fetch_sub(1, Ordering::Relaxed);
    }

    pub fn manifest_served(&self, ok: bool) {
        let index = if ok { 0 } else { 1 };
        self.manifest_requests[index].fetch_add(1, Ordering::Relaxed);
    }

    pub fn upstream_sent(&self) {
        self.upstream_packets_sent.fetch_add(1, Ordering::Relaxed);
    }

    pub fn upstream_received(&self) {
        self.upstream_packets_received
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn upstream_dropped(&self) {
        self.upstream_packets_dropped
            .fetch_add(1, Ordering::Relaxed);
    }
    pub fn public_connection_opened(&self, transport: &str) {
        if let Some(index) = public_transport_index(transport) {
            self.public_connections[index].fetch_add(1, Ordering::Relaxed);
            self.public_connections_total[index].fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn public_connection_closed(&self, transport: &str) {
        if let Some(index) = public_transport_index(transport) {
            self.public_connections[index].fetch_sub(1, Ordering::Relaxed);
        }
    }

    pub fn public_connection_rejected(&self, transport: &str, reason: &str) {
        let index = match (transport, reason) {
            ("tcp", "global") => 0,
            ("tcp", "source") => 1,
            ("quic", "global") => 2,
            ("quic", "source") => 3,
            ("quic", "unverified") => 4,
            _ => return,
        };
        self.public_connection_rejected[index].fetch_add(1, Ordering::Relaxed);
    }

    pub fn quic_retry(&self) {
        self.quic_retries.fetch_add(1, Ordering::Relaxed);
    }

    pub fn abuse_rejected(&self, surface: &str) {
        let index = match surface {
            "native" => 0,
            "proxy" => 1,
            "portal" => 2,
            "invitation" => 3,
            _ => return,
        };
        self.abuse_rejected[index].fetch_add(1, Ordering::Relaxed);
    }

    pub fn connected(&self) {
        self.connections_total.fetch_add(1, Ordering::Relaxed);
        self.active_tunnels.fetch_add(1, Ordering::Relaxed);
        if let Some(store) = self.analytics.0.read().as_ref() {
            store.record_connection_opened();
        }
    }

    pub fn disconnected(&self) {
        self.active_tunnels.fetch_sub(1, Ordering::Relaxed);
        if let Some(store) = self.analytics.0.read().as_ref() {
            store.record_connection_closed();
        }
    }

    pub fn tunnel_connected_transport(&self, transport: &str) {
        let idx = tunnel_transport_index(transport);
        self.tunnel_connections_by_transport[idx].fetch_add(1, Ordering::Relaxed);
        self.tunnel_active_by_transport[idx].fetch_add(1, Ordering::Relaxed);
    }

    pub fn tunnel_disconnected_transport(&self, transport: &str, reason: &str, duration: Duration) {
        let tidx = tunnel_transport_index(transport);
        let ridx = disconnect_reason_index(reason);
        self.tunnel_active_by_transport[tidx].fetch_sub(1, Ordering::Relaxed);
        self.tunnel_disconnects[tidx][ridx].fetch_add(1, Ordering::Relaxed);
        let secs = duration.as_secs();
        let ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        self.session_duration_sum_ms
            .fetch_add(ms, Ordering::Relaxed);
        self.session_duration_count.fetch_add(1, Ordering::Relaxed);
        let bucket = SESSION_DURATION_BOUNDS_SECS
            .iter()
            .position(|&bound| secs <= bound)
            .unwrap_or(SESSION_DURATION_BOUNDS_SECS.len());
        self.session_duration_buckets[bucket].fetch_add(1, Ordering::Relaxed);
    }

    pub fn authentication_failed(&self) {
        self.auth_failures.fetch_add(1, Ordering::Relaxed);
        if let Some(store) = self.analytics.0.read().as_ref() {
            store.record_auth_failure();
        }
    }

    pub fn auth_denied_reason(&self, reason: &str) {
        let idx = auth_denial_index(reason);
        self.auth_denials[idx].fetch_add(1, Ordering::Relaxed);
    }

    pub fn http_request(&self, surface: &str, status: u16, duration: Duration) {
        let Some(sidx) = HTTP_SURFACES.iter().position(|known| *known == surface) else {
            return;
        };
        let cidx = match status {
            200..=299 => 0,
            300..=399 => 1,
            400..=499 => 2,
            _ => 3,
        };
        self.http_requests[sidx][cidx].fetch_add(1, Ordering::Relaxed);
        let us = u64::try_from(duration.as_micros()).unwrap_or(u64::MAX);
        let ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        self.http_duration_sum_us.fetch_add(us, Ordering::Relaxed);
        self.http_duration_count.fetch_add(1, Ordering::Relaxed);
        let bucket = HTTP_LATENCY_BOUNDS_MS
            .iter()
            .position(|&bound| ms <= bound)
            .unwrap_or(HTTP_LATENCY_BOUNDS_MS.len());
        self.http_duration_buckets[bucket].fetch_add(1, Ordering::Relaxed);
    }

    pub fn audit_write_failed(&self) {
        self.audit_write_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub fn alert_webhook_delivered(&self, ok: bool) {
        self.alert_webhook_deliveries[usize::from(!ok)].fetch_add(1, Ordering::Relaxed);
    }

    pub fn abuse_totals(&self) -> BTreeMap<String, u64> {
        ["native", "proxy", "portal", "invitation"]
            .into_iter()
            .enumerate()
            .map(|(idx, surface)| {
                (
                    surface.to_owned(),
                    self.abuse_rejected[idx].load(Ordering::Relaxed),
                )
            })
            .collect()
    }

    pub fn analytics_counters(&self) -> AnalyticsCounters {
        let active_by_transport = TUNNEL_TRANSPORTS
            .iter()
            .enumerate()
            .map(|(i, name)| {
                (
                    (*name).to_owned(),
                    self.tunnel_active_by_transport[i]
                        .load(Ordering::Relaxed)
                        .max(0),
                )
            })
            .collect();
        let connections_by_transport = TUNNEL_TRANSPORTS
            .iter()
            .enumerate()
            .map(|(i, name)| {
                (
                    (*name).to_owned(),
                    self.tunnel_connections_by_transport[i].load(Ordering::Relaxed),
                )
            })
            .collect();
        let mut disconnect_reasons = BTreeMap::new();
        for (ridx, reason) in DISCONNECT_REASONS.iter().enumerate() {
            let sum: u64 = self
                .tunnel_disconnects
                .iter()
                .map(|row| row[ridx].load(Ordering::Relaxed))
                .sum();
            if sum > 0 {
                disconnect_reasons.insert((*reason).to_owned(), sum);
            }
        }
        let mut auth_denials = BTreeMap::new();
        for (i, reason) in AUTH_DENIAL_REASONS.iter().enumerate() {
            let val = self.auth_denials[i].load(Ordering::Relaxed);
            if val > 0 {
                auth_denials.insert((*reason).to_owned(), val);
            }
        }
        let dns_total: u64 = self
            .dns_answers
            .iter()
            .map(|a| a.load(Ordering::Relaxed))
            .sum();
        let mut http_requests_total = 0u64;
        let mut http_5xx_total = 0u64;
        for row in &self.http_requests {
            for (cidx, counter) in row.iter().enumerate() {
                let v = counter.load(Ordering::Relaxed);
                http_requests_total = http_requests_total.saturating_add(v);
                if cidx == 3 {
                    http_5xx_total = http_5xx_total.saturating_add(v);
                }
            }
        }
        let (rss, fds) = read_process_stats();
        AnalyticsCounters {
            uptime_seconds: self.started_at.0.elapsed().as_secs(),
            active_tunnels: self.active_tunnels.load(Ordering::Relaxed).max(0),
            active_by_transport,
            connections_by_transport,
            disconnect_reasons,
            auth_denials,
            dns_total,
            dns_blocked: self.dns_blocked_total(),
            dns_blocklist_domains: self.dns_blocklist_domains(),
            http_requests_total,
            http_5xx_total,
            resident_memory_bytes: rss,
            open_fds: fds,
        }
    }

    pub fn received_from_client(&self) {
        self.packets_from_client.fetch_add(1, Ordering::Relaxed);
    }

    pub fn sent_to_client(&self) {
        self.packets_to_client.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dropped_from_client(&self) {
        self.dropped_packets_from_client
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn datagram_oversize(&self) {
        self.datagram_oversize.fetch_add(1, Ordering::Relaxed);
    }

    pub fn datagram_mtu_reduced(&self) {
        self.datagram_mtu_reductions.fetch_add(1, Ordering::Relaxed);
    }

    pub fn queue_drop(&self, reason: &str) {
        let target = match reason {
            "queue_oldest" => &self.queue_oldest_drops,
            "queue_full" => &self.queue_full_drops,
            "queue_tail" => &self.queue_tail_drops,
            "queue_expired" => &self.queue_expired_drops,
            "session_closed" => &self.closed_session_drops,
            "invalid_tun_packet" => &self.invalid_tun_drops,
            "no_session" => &self.no_session_drops,
            "rate_limited" => &self.rate_limited_drops,
            "policy_denied" => &self.policy_denied_drops,
            "ttl_expired" => &self.ttl_expired_drops,
            _ => return,
        };
        target.fetch_add(1, Ordering::Relaxed);
    }

    pub fn lane_collapsed(&self) {
        self.lane_collapsed_groups.fetch_add(1, Ordering::Relaxed);
    }

    pub fn mtu_action(&self, action: &str) {
        let target = match action {
            "fragmented" => &self.mtu_fragmented,
            "icmp_sent" => &self.mtu_icmp_sent,
            "icmp_suppressed" => &self.mtu_icmp_suppressed,
            "icmp_rate_limited" => &self.mtu_icmp_rate_limited,
            _ => return,
        };
        target.fetch_add(1, Ordering::Relaxed);
    }

    pub fn adjust_queue_bytes(&self, lane: usize, delta: i64) {
        let Some(current) = self.queue_bytes_current.get(lane) else {
            return;
        };
        let value = current.fetch_add(delta, Ordering::Relaxed) + delta;
        let value = if value < 0 {
            current.store(0, Ordering::Relaxed);
            0
        } else {
            value as u64
        };
        let high_water = &self.queue_bytes_high_water[lane];
        let mut previous = high_water.load(Ordering::Relaxed);
        while value > previous {
            match high_water.compare_exchange_weak(
                previous,
                value,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(next) => previous = next,
            }
        }
    }

    pub fn render_prometheus(&self) -> String {
        let mut output = String::with_capacity(4096);
        family(
            &mut output,
            "porta_build_info",
            "gauge",
            "The running gateway's version.",
            [(format!("version={:?}", crate::VERSION.trim()), 1)],
        );
        family(
            &mut output,
            "porta_traffic_bytes_total",
            "counter",
            "IP bytes accounted to tunnel clients by direction, as counted toward usage.",
            [
                ("from_client", &self.bytes_from_client),
                ("to_client", &self.bytes_to_client),
            ]
            .into_iter()
            .map(|(direction, value)| {
                (
                    format!("direction={direction:?}"),
                    value.load(Ordering::Relaxed),
                )
            }),
        );
        family(
            &mut output,
            "porta_dns_answers_total",
            "counter",
            "Built-in resolver answers by outcome: device names, forwarded, blocklisted, upstream failure or malformed query.",
            DNS_OUTCOMES
                .iter()
                .zip(&self.dns_answers)
                .map(|(outcome, value)| {
                    (format!("outcome={outcome:?}"), value.load(Ordering::Relaxed))
                }),
        );
        metric(
            &mut output,
            "porta_dns_blocklist_domains",
            "gauge",
            "Domains currently active in the built-in Safe-DNS blocklist.",
            self.dns_blocklist_domains.load(Ordering::Relaxed),
        );
        metric(
            &mut output,
            "porta_active_tunnels",
            "gauge",
            "Current authenticated tunnel connections.",
            self.active_tunnels.load(Ordering::Relaxed),
        );
        metric(
            &mut output,
            "porta_connections_total",
            "counter",
            "Authenticated tunnel connections accepted.",
            self.connections_total.load(Ordering::Relaxed),
        );
        metric(
            &mut output,
            "porta_auth_failures_total",
            "counter",
            "Rejected tunnel authentication attempts.",
            self.auth_failures.load(Ordering::Relaxed),
        );
        metric(
            &mut output,
            "porta_packets_from_client_total",
            "counter",
            "IPv4 packets accepted from tunnel clients.",
            self.packets_from_client.load(Ordering::Relaxed),
        );
        metric(
            &mut output,
            "porta_packets_to_client_total",
            "counter",
            "IPv4 downlink packets accounted for by tunnel transports, not confirmed delivered.",
            self.packets_to_client.load(Ordering::Relaxed),
        );
        metric(
            &mut output,
            "porta_dropped_packets_from_client_total",
            "counter",
            "Invalid or source-mismatched packets dropped from tunnel clients.",
            self.dropped_packets_from_client.load(Ordering::Relaxed),
        );
        metric(
            &mut output,
            "porta_datagram_oversize_total",
            "counter",
            "Oversized downlink packets submitted to the capsule compatibility queue, not confirmed delivered.",
            self.datagram_oversize.load(Ordering::Relaxed),
        );
        metric(
            &mut output,
            "porta_datagram_mtu_reductions_total",
            "counter",
            "Live HTTP/3 downlink packet MTU reductions; negotiated interface MTUs are unchanged.",
            self.datagram_mtu_reductions.load(Ordering::Relaxed),
        );
        family(
            &mut output,
            "porta_public_connections",
            "gauge",
            "Current accepted public transport connections.",
            ["tcp", "quic"]
                .into_iter()
                .enumerate()
                .map(|(index, label)| {
                    (
                        format!("transport={label:?}"),
                        self.public_connections[index].load(Ordering::Relaxed),
                    )
                }),
        );
        family(
            &mut output,
            "porta_public_connections_total",
            "counter",
            "Accepted public transport connections.",
            ["tcp", "quic"]
                .into_iter()
                .enumerate()
                .map(|(index, label)| {
                    (
                        format!("transport={label:?}"),
                        self.public_connections_total[index].load(Ordering::Relaxed),
                    )
                }),
        );
        family(
            &mut output,
            "porta_public_connection_rejections_total",
            "counter",
            "Public transport connections rejected by admission controls.",
            [
                ("tcp", "global"),
                ("tcp", "source"),
                ("quic", "global"),
                ("quic", "source"),
                ("quic", "unverified"),
            ]
            .into_iter()
            .enumerate()
            .map(|(index, (transport, reason))| {
                (
                    format!("transport={transport:?},reason={reason:?}"),
                    self.public_connection_rejected[index].load(Ordering::Relaxed),
                )
            }),
        );
        metric(
            &mut output,
            "porta_quic_retries_total",
            "counter",
            "QUIC handshakes required to validate their source address under pressure.",
            self.quic_retries.load(Ordering::Relaxed),
        );
        family(
            &mut output,
            "porta_abuse_rejections_total",
            "counter",
            "Authentication attempts rejected by the bounded failure limiter.",
            ["native", "proxy", "portal", "invitation"]
                .into_iter()
                .enumerate()
                .map(|(index, surface)| {
                    (
                        format!("surface={surface:?}"),
                        self.abuse_rejected[index].load(Ordering::Relaxed),
                    )
                }),
        );
        family(
            &mut output,
            "porta_router_dropped_packets_total",
            "counter",
            "Packets dropped by the gateway router by reason.",
            [
                ("queue_oldest", &self.queue_oldest_drops),
                ("queue_full", &self.queue_full_drops),
                ("queue_tail", &self.queue_tail_drops),
                ("queue_expired", &self.queue_expired_drops),
                ("session_closed", &self.closed_session_drops),
                ("invalid_tun_packet", &self.invalid_tun_drops),
                ("no_session", &self.no_session_drops),
                ("rate_limited", &self.rate_limited_drops),
                ("policy_denied", &self.policy_denied_drops),
                ("ttl_expired", &self.ttl_expired_drops),
            ]
            .into_iter()
            .map(|(reason, value)| (format!("reason={reason:?}"), value.load(Ordering::Relaxed))),
        );
        family(
            &mut output,
            "porta_router_queue_bytes",
            "gauge",
            "Current queued packet bytes by HTTP/2 lane.",
            self.queue_bytes_current
                .iter()
                .enumerate()
                .map(|(lane, value)| {
                    (
                        format!("lane={:?}", lane.to_string()),
                        value.load(Ordering::Relaxed),
                    )
                }),
        );
        family(
            &mut output,
            "porta_router_queue_bytes_high_water",
            "gauge",
            "Largest observed aggregate packet queue size by HTTP/2 lane.",
            self.queue_bytes_high_water
                .iter()
                .enumerate()
                .map(|(lane, value)| {
                    (
                        format!("lane={:?}", lane.to_string()),
                        value.load(Ordering::Relaxed),
                    )
                }),
        );
        metric(
            &mut output,
            "porta_http2_collapsed_lane_groups_total",
            "counter",
            "HTTP/2 lane groups observed on fewer backend TCP connections than lanes.",
            self.lane_collapsed_groups.load(Ordering::Relaxed),
        );
        family(
            &mut output,
            "porta_mtu_packets_total",
            "counter",
            "Oversized downlink packets handled by action.",
            [
                ("fragmented", &self.mtu_fragmented),
                ("icmp_sent", &self.mtu_icmp_sent),
                ("icmp_suppressed", &self.mtu_icmp_suppressed),
                ("icmp_rate_limited", &self.mtu_icmp_rate_limited),
            ]
            .into_iter()
            .map(|(action, value)| (format!("action={action:?}"), value.load(Ordering::Relaxed))),
        );
        metric(
            &mut output,
            "porta_upstream_configured",
            "gauge",
            "Whether this gateway is configured as a cascade relay to a next-hop gateway.",
            self.upstream_configured.load(Ordering::Relaxed),
        );
        metric(
            &mut output,
            "porta_upstream_connected",
            "gauge",
            "Whether the cascade relay tunnel to the next-hop gateway is established.",
            self.upstream_connected.load(Ordering::Relaxed),
        );
        metric(
            &mut output,
            "porta_upstream_connections_total",
            "counter",
            "Cascade relay tunnels established to the next-hop gateway.",
            self.upstream_connections_total.load(Ordering::Relaxed),
        );
        family(
            &mut output,
            "porta_upstream_packets_total",
            "counter",
            "Packets relayed through the next-hop gateway by direction or drop.",
            [
                ("sent", &self.upstream_packets_sent),
                ("received", &self.upstream_packets_received),
                ("dropped", &self.upstream_packets_dropped),
            ]
            .into_iter()
            .map(|(direction, value)| {
                (
                    format!("direction={direction:?}"),
                    value.load(Ordering::Relaxed),
                )
            }),
        );
        metric(
            &mut output,
            "porta_tunnel_capacity_rejections_total",
            "counter",
            "Tunnel session attempts shed with 503 server-overloaded at --max-tunnels.",
            self.capacity_rejections.load(Ordering::Relaxed),
        );
        metric(
            &mut output,
            "porta_websocket_tunnels_active",
            "gauge",
            "Current authenticated WebSocket (/v1/ws) rescue tunnels.",
            self.websocket_tunnels_active.load(Ordering::Relaxed),
        );
        metric(
            &mut output,
            "porta_websocket_tunnels_total",
            "counter",
            "Authenticated WebSocket (/v1/ws) rescue tunnels accepted.",
            self.websocket_tunnels_total.load(Ordering::Relaxed),
        );
        family(
            &mut output,
            "porta_manifest_requests_total",
            "counter",
            "Dynamic gateway manifest (/v1/manifest) responses by outcome.",
            ["ok", "error"].into_iter().enumerate().map(|(i, outcome)| {
                (
                    format!("outcome={outcome:?}"),
                    self.manifest_requests[i].load(Ordering::Relaxed),
                )
            }),
        );
        family(
            &mut output,
            "porta_tunnel_active_by_transport",
            "gauge",
            "Current active tunnels broken down by transport protocol.",
            TUNNEL_TRANSPORTS.iter().enumerate().map(|(i, transport)| {
                (
                    format!("transport={transport:?}"),
                    self.tunnel_active_by_transport[i].load(Ordering::Relaxed),
                )
            }),
        );
        family(
            &mut output,
            "porta_tunnel_connections_total",
            "counter",
            "Authenticated tunnels established by transport protocol.",
            TUNNEL_TRANSPORTS.iter().enumerate().map(|(i, transport)| {
                (
                    format!("transport={transport:?}"),
                    self.tunnel_connections_by_transport[i].load(Ordering::Relaxed),
                )
            }),
        );
        family(
            &mut output,
            "porta_tunnel_disconnects_total",
            "counter",
            "Completed tunnel sessions by transport protocol and disconnect reason.",
            TUNNEL_TRANSPORTS
                .iter()
                .enumerate()
                .flat_map(|(tidx, transport)| {
                    DISCONNECT_REASONS
                        .iter()
                        .enumerate()
                        .map(move |(ridx, reason)| {
                            (
                                format!("transport={transport:?},reason={reason:?}"),
                                self.tunnel_disconnects[tidx][ridx].load(Ordering::Relaxed),
                            )
                        })
                }),
        );
        render_histogram(
            &mut output,
            "porta_tunnel_session_duration_seconds",
            "Completed tunnel session duration in seconds.",
            &SESSION_DURATION_BOUNDS_SECS
                .iter()
                .map(|&s| s as f64)
                .collect::<Vec<_>>(),
            &self.session_duration_buckets,
            (self.session_duration_sum_ms.load(Ordering::Relaxed) as f64) / 1000.0,
            self.session_duration_count.load(Ordering::Relaxed),
        );
        family(
            &mut output,
            "porta_auth_denials_total",
            "counter",
            "Rejected tunnel authentications by specific reason.",
            AUTH_DENIAL_REASONS.iter().enumerate().map(|(i, reason)| {
                (
                    format!("reason={reason:?}"),
                    self.auth_denials[i].load(Ordering::Relaxed),
                )
            }),
        );
        family(
            &mut output,
            "porta_http_requests_total",
            "counter",
            "HTTP requests served by surface and status class.",
            HTTP_SURFACES
                .iter()
                .enumerate()
                .flat_map(|(sidx, surface)| {
                    HTTP_STATUS_CLASSES
                        .iter()
                        .enumerate()
                        .map(move |(cidx, class)| {
                            (
                                format!("surface={surface:?},status_class={class:?}"),
                                self.http_requests[sidx][cidx].load(Ordering::Relaxed),
                            )
                        })
                }),
        );
        render_histogram(
            &mut output,
            "porta_http_request_duration_seconds",
            "HTTP request latency distribution in seconds.",
            &HTTP_LATENCY_BOUNDS_MS
                .iter()
                .map(|&ms| (ms as f64) / 1000.0)
                .collect::<Vec<_>>(),
            &self.http_duration_buckets,
            (self.http_duration_sum_us.load(Ordering::Relaxed) as f64) / 1_000_000.0,
            self.http_duration_count.load(Ordering::Relaxed),
        );
        metric(
            &mut output,
            "porta_audit_write_failures_total",
            "counter",
            "Audit log events that failed to persist to disk.",
            self.audit_write_failures.load(Ordering::Relaxed),
        );
        family(
            &mut output,
            "porta_alert_webhook_deliveries_total",
            "counter",
            "Real-time alert webhook delivery attempts by outcome.",
            ["ok", "failed"]
                .into_iter()
                .enumerate()
                .map(|(i, outcome)| {
                    (
                        format!("outcome={outcome:?}"),
                        self.alert_webhook_deliveries[i].load(Ordering::Relaxed),
                    )
                }),
        );
        let (rss_bytes, open_fds) = read_process_stats();
        metric(
            &mut output,
            "porta_process_uptime_seconds",
            "gauge",
            "Seconds elapsed since the gateway process started.",
            self.started_at.0.elapsed().as_secs(),
        );
        metric(
            &mut output,
            "porta_process_resident_memory_bytes",
            "gauge",
            "Resident set size (RSS) of the gateway process in bytes.",
            rss_bytes,
        );
        metric(
            &mut output,
            "porta_process_open_fds",
            "gauge",
            "Number of currently open file descriptors in the gateway process.",
            open_fds,
        );
        for collector in self.collectors.0.lock().iter() {
            collector(&mut output);
        }
        output.push('\n');
        output
    }
}

fn tunnel_transport_index(raw: &str) -> usize {
    let lc = raw.to_ascii_lowercase();
    if lc.contains("h3") || lc.contains("http3") {
        0
    } else if lc.contains("ws") || lc.contains("websocket") {
        2
    } else if lc.contains("proxy") {
        3
    } else {
        // Includes HTTP/2 CONNECT-IP ("masque-h2-capsule") and legacy HTTP/2.
        1
    }
}

fn disconnect_reason_index(raw: &str) -> usize {
    let lc = raw.to_ascii_lowercase();
    if lc.contains("shutdown") || lc.contains("drain") {
        5
    } else if lc.contains("cancel") {
        1
    } else if lc.contains("timeout") || lc.contains("idle") || lc.contains("expired") {
        2
    } else if lc.contains("policy")
        || lc.contains("quota")
        || lc.contains("revok")
        || lc.contains("disabled")
    {
        4
    } else if lc.contains("error")
        || lc.contains("fail")
        || lc.contains("reset")
        || lc.contains("io")
    {
        3
    } else if lc.contains("close") || lc.contains("eof") || lc.contains("normal") {
        0
    } else {
        6
    }
}

fn auth_denial_index(raw: &str) -> usize {
    AUTH_DENIAL_REASONS
        .iter()
        .position(|known| *known == raw)
        .unwrap_or(AUTH_DENIAL_REASONS.len() - 1)
}

fn render_histogram(
    output: &mut String,
    name: &str,
    help: &str,
    bounds: &[f64],
    buckets: &[AtomicU64],
    sum: f64,
    count: u64,
) {
    let _ = writeln!(output, "# HELP {name} {help}");
    let _ = writeln!(output, "# TYPE {name} histogram");
    let mut cumulative = 0u64;
    for (idx, bound) in bounds.iter().enumerate() {
        cumulative = cumulative.saturating_add(buckets[idx].load(Ordering::Relaxed));
        let _ = writeln!(output, "{name}_bucket{{le=\"{bound}\"}} {cumulative}");
    }
    cumulative = cumulative.saturating_add(buckets[bounds.len()].load(Ordering::Relaxed));
    let _ = writeln!(output, "{name}_bucket{{le=\"+Inf\"}} {cumulative}");
    let _ = writeln!(output, "{name}_sum {sum:.6}");
    let _ = writeln!(output, "{name}_count {count}");
}

fn read_process_stats() -> (u64, u64) {
    #[cfg(target_os = "linux")]
    {
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as u64;
        let rss = std::fs::read_to_string("/proc/self/statm")
            .ok()
            .and_then(|s| s.split_whitespace().nth(1)?.parse::<u64>().ok())
            .map_or(0, |pages| pages.saturating_mul(page_size));
        let fds = std::fs::read_dir("/proc/self/fd")
            .map(|iter| iter.count() as u64)
            .unwrap_or(0);
        (rss, fds)
    }
    #[cfg(not(target_os = "linux"))]
    {
        (0, 0)
    }
}

fn public_transport_index(transport: &str) -> Option<usize> {
    match transport {
        "tcp" => Some(0),
        "quic" => Some(1),
        _ => None,
    }
}

pub fn metric(
    output: &mut String,
    name: &str,
    kind: &str,
    help: &str,
    value: impl std::fmt::Display,
) {
    let _ = writeln!(output, "# HELP {name} {help}");
    let _ = writeln!(output, "# TYPE {name} {kind}");
    let _ = writeln!(output, "{name} {value}");
}

pub fn family<V>(
    output: &mut String,
    name: &str,
    kind: &str,
    help: &str,
    values: impl IntoIterator<Item = (String, V)>,
) where
    V: std::fmt::Display,
{
    let _ = writeln!(output, "# HELP {name} {help}");
    let _ = writeln!(output, "# TYPE {name} {kind}");
    for (labels, value) in values {
        let _ = writeln!(output, "{name}{{{labels}}} {value}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_compatible_metric_names() {
        let metrics = Metrics::default();
        metrics.public_connection_opened("tcp");
        metrics.connected();
        metrics.datagram_mtu_reduced();
        metrics.datagram_oversize();
        metrics.adjust_queue_bytes(1, 4096);
        let output = metrics.render_prometheus();
        assert!(output.contains("porta_active_tunnels 1"));
        assert!(output.contains("porta_public_connections{transport=\"tcp\"} 1"));
        assert!(output.contains("not confirmed delivered"));
        assert!(output.contains("porta_datagram_mtu_reductions_total 1"));
        assert!(output.contains("porta_datagram_oversize_total 1"));
    }

    #[test]
    fn renders_traffic_dns_build_and_collected_metrics() {
        let metrics = Metrics::default();
        metrics.traffic(1200, 0);
        metrics.traffic(0, 3000);
        metrics.dns_answer("blocked");
        metrics.dns_answer("not-an-outcome");
        metrics.register(Box::new(|output| {
            metric(output, "porta_example", "gauge", "An example.", 7)
        }));
        let output = metrics.render_prometheus();
        assert!(output.contains("porta_traffic_bytes_total{direction=\"from_client\"} 1200"));
        assert!(output.contains("porta_traffic_bytes_total{direction=\"to_client\"} 3000"));
        assert!(output.contains("porta_dns_answers_total{outcome=\"blocked\"} 1"));
        assert!(output.contains("porta_dns_answers_total{outcome=\"local\"} 0"));
        assert!(output.contains(&format!(
            "porta_build_info{{version=\"{}\"}} 1",
            crate::VERSION.trim()
        )));
        assert!(output.contains("porta_example 7"));
    }

    #[test]
    fn renders_upstream_relay_state() {
        let metrics = Metrics::default();
        assert!(metrics
            .render_prometheus()
            .contains("porta_upstream_configured 0"));
        assert!(metrics
            .render_prometheus()
            .contains("porta_upstream_connected 0"));
        metrics.set_upstream_configured(true);
        assert!(metrics
            .render_prometheus()
            .contains("porta_upstream_configured 1"));
        metrics.upstream_state(true);
        metrics.upstream_sent();
        metrics.upstream_dropped();
        let output = metrics.render_prometheus();
        assert!(output.contains("porta_upstream_connected 1"));
        assert!(output.contains("porta_upstream_connections_total 1"));
        assert!(output.contains("porta_upstream_packets_total{direction=\"sent\"} 1"));
        assert!(output.contains("porta_upstream_packets_total{direction=\"dropped\"} 1"));
        metrics.upstream_state(false);
        assert!(!metrics.is_upstream_connected());
        assert!(metrics
            .render_prometheus()
            .contains("porta_upstream_connected 0"));
    }

    #[test]
    fn renders_capacity_websocket_and_manifest_metrics() {
        let metrics = Metrics::default();
        metrics.capacity_rejected();
        metrics.websocket_connected();
        metrics.manifest_served(true);
        let output = metrics.render_prometheus();
        assert!(output.contains("porta_tunnel_capacity_rejections_total 1"));
        assert!(output.contains("porta_websocket_tunnels_active 1"));
        assert!(output.contains("porta_websocket_tunnels_total 1"));
        assert!(output.contains("porta_manifest_requests_total{outcome=\"ok\"} 1"));
        assert!(output.contains("porta_manifest_requests_total{outcome=\"error\"} 0"));
        metrics.websocket_disconnected();
        assert!(metrics
            .render_prometheus()
            .contains("porta_websocket_tunnels_active 0"));
    }
}
