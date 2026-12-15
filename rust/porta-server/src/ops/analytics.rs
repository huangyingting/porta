//! Privacy-preserving operational analytics & rolling time-series telemetry.
//!
//! Tracks aggregate traffic, peak active sessions, transport mix (`h3`/`h2`/`ws`/`proxy`),
//! disconnect reasons, authentication denial reasons, and Safe-DNS block counts across
//! 24-hour hourly buckets and 30-day daily rollups without ever recording destination IPs,
//! domains, or user browsing history.

use std::collections::{BTreeMap, HashMap};

use parking_lot::Mutex;
use serde::Serialize;
use time::OffsetDateTime;

use crate::ops::metrics::Metrics;
use crate::web::admin::ClientSummary;

const HOURLY_RETENTION: usize = 24;
const DAILY_RETENTION: usize = 30;

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct TimeBucket {
    /// UTC bucket start unix timestamp (seconds).
    pub ts: i64,
    pub label: String,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
    pub connections: u64,
    pub peak_active_tunnels: u64,
    pub auth_failures: u64,
    pub dns_blocked: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct TopClientEntry {
    pub id: String,
    pub name: String,
    pub active_sessions: u64,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
    pub total_bytes: u64,
    pub quota_used_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly_quota_bytes: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AnalyticsSnapshot {
    pub generated_at: String,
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
    pub hourly: Vec<TimeBucket>,
    pub daily: Vec<TimeBucket>,
    pub top_clients: Vec<TopClientEntry>,
}

#[derive(Default)]
struct RollingState {
    hourly: HashMap<i64, TimeBucket>,
    daily: HashMap<i64, TimeBucket>,
    active_tunnels: u64,
    last_from_client: u64,
    last_to_client: u64,
}

#[derive(Default)]
pub struct AnalyticsStore {
    state: Mutex<RollingState>,
}

impl AnalyticsStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_traffic(&self, from_client: u64, to_client: u64) {
        if from_client == 0 && to_client == 0 {
            return;
        }
        let now = OffsetDateTime::now_utc();
        let mut guard = self.state.lock();
        update_buckets(&mut guard, now, |b| {
            b.uploaded_bytes = b.uploaded_bytes.saturating_add(from_client);
            b.downloaded_bytes = b.downloaded_bytes.saturating_add(to_client);
        });
    }

    /// Folds lock-free cumulative byte deltas from `Metrics` into the current
    /// hourly/daily buckets (called periodically and before every snapshot).
    pub fn sync_from_metrics(&self, metrics: &Metrics) {
        let (total_up, total_down) = metrics.traffic_totals();
        let now = OffsetDateTime::now_utc();
        let mut guard = self.state.lock();
        let delta_up = total_up.saturating_sub(guard.last_from_client);
        let delta_down = total_down.saturating_sub(guard.last_to_client);
        guard.last_from_client = total_up;
        guard.last_to_client = total_down;
        if delta_up > 0 || delta_down > 0 {
            update_buckets(&mut guard, now, |b| {
                b.uploaded_bytes = b.uploaded_bytes.saturating_add(delta_up);
                b.downloaded_bytes = b.downloaded_bytes.saturating_add(delta_down);
            });
        }
    }

    pub fn record_connection_opened(&self) {
        let now = OffsetDateTime::now_utc();
        let mut guard = self.state.lock();
        guard.active_tunnels = guard.active_tunnels.saturating_add(1);
        let current = guard.active_tunnels;
        update_buckets(&mut guard, now, |b| {
            b.connections = b.connections.saturating_add(1);
            if current > b.peak_active_tunnels {
                b.peak_active_tunnels = current;
            }
        });
    }

    pub fn record_connection_closed(&self) {
        let mut guard = self.state.lock();
        guard.active_tunnels = guard.active_tunnels.saturating_sub(1);
    }

    pub fn record_auth_failure(&self) {
        let now = OffsetDateTime::now_utc();
        let mut guard = self.state.lock();
        update_buckets(&mut guard, now, |b| {
            b.auth_failures = b.auth_failures.saturating_add(1);
        });
    }

    pub fn record_dns_blocked(&self) {
        let now = OffsetDateTime::now_utc();
        let mut guard = self.state.lock();
        update_buckets(&mut guard, now, |b| {
            b.dns_blocked = b.dns_blocked.saturating_add(1);
        });
    }

    pub fn snapshot(&self, metrics: &Metrics, clients: &[ClientSummary]) -> AnalyticsSnapshot {
        self.sync_from_metrics(metrics);
        let now = OffsetDateTime::now_utc();
        let current_hour = floor_hour(now.unix_timestamp());
        let current_day = floor_day(now.unix_timestamp());

        let (hourly, daily) = {
            let guard = self.state.lock();
            let mut h = Vec::with_capacity(HOURLY_RETENTION);
            for offset in (0..HOURLY_RETENTION as i64).rev() {
                let ts = current_hour - offset * 3600;
                if let Some(existing) = guard.hourly.get(&ts) {
                    h.push(existing.clone());
                } else {
                    h.push(TimeBucket {
                        ts,
                        label: format_hour_label(ts),
                        ..TimeBucket::default()
                    });
                }
            }
            let mut d = Vec::with_capacity(DAILY_RETENTION);
            for offset in (0..DAILY_RETENTION as i64).rev() {
                let ts = current_day - offset * 86400;
                if let Some(existing) = guard.daily.get(&ts) {
                    d.push(existing.clone());
                } else {
                    d.push(TimeBucket {
                        ts,
                        label: format_day_label(ts),
                        ..TimeBucket::default()
                    });
                }
            }
            (h, d)
        };

        let mut top_clients: Vec<TopClientEntry> = clients
            .iter()
            .map(|c| TopClientEntry {
                id: c.id.clone(),
                name: c.name.clone(),
                active_sessions: c.active_sessions,
                bytes_uploaded: c.bytes_uploaded,
                bytes_downloaded: c.bytes_downloaded,
                total_bytes: c.bytes_uploaded.saturating_add(c.bytes_downloaded),
                quota_used_bytes: c.quota_used_bytes.unwrap_or(0),
                monthly_quota_bytes: c.monthly_quota_bytes,
            })
            .collect();
        top_clients.sort_by(|a, b| {
            b.total_bytes
                .cmp(&a.total_bytes)
                .then_with(|| a.name.cmp(&b.name))
        });
        top_clients.truncate(10);

        let snap = metrics.analytics_counters();
        let generated_at = now
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default();

        AnalyticsSnapshot {
            generated_at,
            uptime_seconds: snap.uptime_seconds,
            active_tunnels: snap.active_tunnels,
            active_by_transport: snap.active_by_transport,
            connections_by_transport: snap.connections_by_transport,
            disconnect_reasons: snap.disconnect_reasons,
            auth_denials: snap.auth_denials,
            dns_total: snap.dns_total,
            dns_blocked: snap.dns_blocked,
            dns_blocklist_domains: snap.dns_blocklist_domains,
            http_requests_total: snap.http_requests_total,
            http_5xx_total: snap.http_5xx_total,
            resident_memory_bytes: snap.resident_memory_bytes,
            open_fds: snap.open_fds,
            hourly,
            daily,
            top_clients,
        }
    }
}

fn floor_hour(unix: i64) -> i64 {
    unix.div_euclid(3600) * 3600
}

fn floor_day(unix: i64) -> i64 {
    unix.div_euclid(86400) * 86400
}

fn format_hour_label(ts: i64) -> String {
    OffsetDateTime::from_unix_timestamp(ts)
        .map(|dt| format!("{:02}:00", dt.hour()))
        .unwrap_or_default()
}

fn format_day_label(ts: i64) -> String {
    OffsetDateTime::from_unix_timestamp(ts)
        .map(|dt| format!("{:02}-{:02}", u8::from(dt.month()), dt.day()))
        .unwrap_or_default()
}

fn update_buckets(
    state: &mut RollingState,
    now: OffsetDateTime,
    mut f: impl FnMut(&mut TimeBucket),
) {
    let unix = now.unix_timestamp();
    let hour_ts = floor_hour(unix);
    let day_ts = floor_day(unix);

    let hb = state.hourly.entry(hour_ts).or_insert_with(|| TimeBucket {
        ts: hour_ts,
        label: format_hour_label(hour_ts),
        ..TimeBucket::default()
    });
    f(hb);

    let db = state.daily.entry(day_ts).or_insert_with(|| TimeBucket {
        ts: day_ts,
        label: format_day_label(day_ts),
        ..TimeBucket::default()
    });
    f(db);

    if state.hourly.len() > HOURLY_RETENTION + 4 {
        let cutoff = hour_ts - (HOURLY_RETENTION as i64) * 3600;
        state.hourly.retain(|&ts, _| ts >= cutoff);
    }
    if state.daily.len() > DAILY_RETENTION + 4 {
        let cutoff = day_ts - (DAILY_RETENTION as i64) * 86400;
        state.daily.retain(|&ts, _| ts >= cutoff);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rolling_store_aggregates_hourly_daily_and_top_clients() {
        let store = AnalyticsStore::new();
        let metrics = Metrics::default();
        store.record_connection_opened();
        store.record_connection_opened();
        store.record_traffic(1024, 4096);
        store.record_auth_failure();
        store.record_dns_blocked();
        store.record_connection_closed();

        let clients = vec![
            ClientSummary {
                id: "c1".into(),
                name: "Alpha".into(),
                bytes_uploaded: 100,
                bytes_downloaded: 200,
                ..ClientSummary::default()
            },
            ClientSummary {
                id: "c2".into(),
                name: "Beta".into(),
                bytes_uploaded: 500,
                bytes_downloaded: 900,
                ..ClientSummary::default()
            },
        ];

        let snap = store.snapshot(&metrics, &clients);
        assert_eq!(snap.hourly.len(), 24);
        assert_eq!(snap.daily.len(), 30);
        let latest_hour = snap.hourly.last().unwrap();
        assert_eq!(latest_hour.uploaded_bytes, 1024);
        assert_eq!(latest_hour.downloaded_bytes, 4096);
        assert_eq!(latest_hour.connections, 2);
        assert_eq!(latest_hour.peak_active_tunnels, 2);
        assert_eq!(latest_hour.auth_failures, 1);
        assert_eq!(latest_hour.dns_blocked, 1);
        assert_eq!(snap.top_clients.len(), 2);
        assert_eq!(snap.top_clients[0].id, "c2");
    }
}
