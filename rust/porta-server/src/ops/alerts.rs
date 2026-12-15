//! Built-in, rate-limited, SSRF-safe HTTPS alert webhook dispatcher.
//!
//! Delivers structured operational & security alerts (break-glass login,
//! brute-force spike, TLS cert expiry, federation stall, upstream disconnect,
//! monthly transfer budget >=85%) asynchronously with HMAC-SHA256 signing
//! (`X-Porta-Signature: sha256=<hex>`) and per-event cooldown deduplication.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use hmac::{Hmac, Mac as _};
use parking_lot::Mutex;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use serde::Serialize;
use sha2::Sha256;
use time::OffsetDateTime;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::ops::metrics::Metrics;
use crate::proxy::dial::public_address;

const QUEUE_CAPACITY: usize = 64;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
const MAX_COOLDOWN_KEYS: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

#[derive(Clone, Debug, Serialize)]
pub struct AlertPayload {
    pub event: String,
    pub severity: AlertSeverity,
    pub title: String,
    pub message: String,
    /// Universal text field rendered natively by Slack, Discord, and Feishu bots.
    pub text: String,
    pub timestamp: String,
    pub gateway_version: String,
    #[serde(skip_serializing_if = "serde_json::Value::is_null")]
    pub detail: serde_json::Value,
}

/// Validates an `--alert-webhook-url` value, enforcing HTTPS and blocking
/// loopback, link-local, metadata, and RFC1918/ULA literal addresses to
/// prevent SSRF into internal host/cloud services.
pub fn validate_webhook_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("alert webhook URL cannot be empty".into());
    }
    let parsed =
        reqwest::Url::parse(trimmed).map_err(|_| "alert webhook URL is malformed".to_owned())?;
    if parsed.scheme() != "https" {
        return Err("alert webhook URL must use https://".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("alert webhook URL must not embed credentials".into());
    }
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "alert webhook URL must include a host".to_owned())?;
    let host_lc = host
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if host_lc.is_empty()
        || host_lc == "localhost"
        || host_lc.ends_with(".localhost")
        || host_lc.ends_with(".local")
    {
        return Err("alert webhook URL must not target localhost".into());
    }
    if let Ok(ip) = host_lc.parse::<IpAddr>() {
        if !is_public_webhook_ip(ip) {
            return Err(format!(
                "alert webhook URL must not target private or reserved IP {ip}"
            ));
        }
    }
    Ok(parsed.to_string())
}

pub fn is_public_webhook_ip(ip: IpAddr) -> bool {
    public_address(ip)
}

/// Custom single-resolution DNS resolver pinned onto `reqwest::Client` so DNS
/// is resolved once per connection attempt (eliminating TOCTOU DNS-rebinding
/// SSRF), handles unbracketed IPv6 literals cleanly, and rejects if ANY
/// returned address is private or reserved.
struct PublicOnlyResolver;

impl Resolve for PublicOnlyResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().trim_matches(['[', ']']).to_owned();
        Box::pin(async move {
            if let Ok(ip) = host.parse::<IpAddr>() {
                if !is_public_webhook_ip(ip) {
                    return Err(Box::new(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "alert webhook target IP is non-public",
                    ))
                        as Box<dyn std::error::Error + Send + Sync>);
                }
                let addrs: Addrs = Box::new(std::iter::once(SocketAddr::new(ip, 0)));
                return Ok(addrs);
            }
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if resolved.is_empty() || resolved.iter().any(|addr| !is_public_webhook_ip(addr.ip())) {
                return Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "alert webhook DNS resolved to a non-public address",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            let addrs: Addrs = Box::new(resolved.into_iter());
            Ok(addrs)
        })
    }
}

/// Computes `sha256=<lowercase_hex>` HMAC-SHA256 over `body` for `X-Porta-Signature`.
pub fn sign_webhook_body(secret: &[u8], body: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(secret)
        .expect("HMAC accepts keys of any length");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

#[derive(Clone)]
pub struct AlertDispatcher {
    tx: mpsc::Sender<AlertPayload>,
    cooldowns: Arc<Mutex<HashMap<String, Instant>>>,
}

impl AlertDispatcher {
    /// Spawns a non-blocking background webhook delivery worker.
    pub fn spawn(
        url: String,
        secret: Option<Zeroizing<String>>,
        metrics: Arc<Metrics>,
    ) -> Result<Self, String> {
        let validated = validate_webhook_url(&url)?;
        let client = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .no_proxy()
            .dns_resolver(Arc::new(PublicOnlyResolver))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("configure alert webhook client: {e}"))?;
        let (tx, mut rx) = mpsc::channel::<AlertPayload>(QUEUE_CAPACITY);

        tokio::spawn(async move {
            while let Some(payload) = rx.recv().await {
                let Ok(body) = serde_json::to_vec(&payload) else {
                    metrics.alert_webhook_delivered(false);
                    continue;
                };
                let mut req = client
                    .post(&validated)
                    .header("Content-Type", "application/json")
                    .header(
                        "User-Agent",
                        format!("porta-server/{}", crate::VERSION.trim()),
                    );
                if let Some(sec) = &secret {
                    if !sec.is_empty() {
                        req = req.header(
                            "X-Porta-Signature",
                            sign_webhook_body(sec.as_bytes(), &body),
                        );
                    }
                }
                match req.body(body).send().await {
                    Ok(resp) if resp.status().is_success() => {
                        metrics.alert_webhook_delivered(true);
                    }
                    Ok(resp) => {
                        tracing::warn!(
                            event = %payload.event,
                            status = resp.status().as_u16(),
                            "alert webhook returned non-2xx status"
                        );
                        metrics.alert_webhook_delivered(false);
                    }
                    Err(error) => {
                        // Strip embedded webhook secret path from error logs.
                        tracing::warn!(
                            event = %payload.event,
                            error = %error.without_url(),
                            "alert webhook delivery failed"
                        );
                        metrics.alert_webhook_delivered(false);
                    }
                }
            }
        });

        Ok(Self {
            tx,
            cooldowns: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    /// Enqueues an alert if `dedup_key` is outside its `cooldown` window.
    /// Never blocks the caller even if the webhook endpoint is slow or offline.
    #[allow(clippy::too_many_arguments)]
    pub fn notify(
        &self,
        dedup_key: &str,
        cooldown: Duration,
        severity: AlertSeverity,
        event: &str,
        title: impl Into<String>,
        message: impl Into<String>,
        detail: serde_json::Value,
    ) {
        let now = Instant::now();
        {
            let mut guard = self.cooldowns.lock();
            if let Some(&last) = guard.get(dedup_key) {
                if now.saturating_duration_since(last) < cooldown {
                    return;
                }
            }
            if guard.len() >= MAX_COOLDOWN_KEYS {
                guard
                    .retain(|_, ts| now.saturating_duration_since(*ts) < Duration::from_secs(3600));
                if guard.len() >= MAX_COOLDOWN_KEYS {
                    guard.clear();
                }
            }
            guard.insert(dedup_key.to_owned(), now);
        }

        let title = title.into();
        let message = message.into();
        let sev_tag = match severity {
            AlertSeverity::Critical => "CRITICAL",
            AlertSeverity::Warning => "WARNING",
            AlertSeverity::Info => "INFO",
        };
        let timestamp = OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_default();
        let payload = AlertPayload {
            event: event.to_owned(),
            severity,
            text: format!("[Porta {sev_tag}] {title}: {message}"),
            title,
            message,
            timestamp,
            gateway_version: crate::VERSION.trim().to_owned(),
            detail,
        };
        let _ = self.tx.try_send(payload);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_url_validator_blocks_http_localhost_and_private_ips() {
        assert!(validate_webhook_url("https://hooks.slack.com/services/T/B/X").is_ok());
        assert!(validate_webhook_url("http://hooks.slack.com/services/T/B/X").is_err());
        assert!(validate_webhook_url("https://localhost/hook").is_err());
        assert!(validate_webhook_url("https://localhost./hook").is_err());
        assert!(validate_webhook_url("https://127.0.0.1/hook").is_err());
        assert!(validate_webhook_url("https://0.0.0.1/hook").is_err());
        assert!(validate_webhook_url("https://[64:ff9b::169.254.169.254]/hook").is_err());
        assert!(validate_webhook_url("https://[::127.0.0.1]/hook").is_err());
        assert!(validate_webhook_url("https://169.254.169.254/latest/meta-data").is_err());
        assert!(validate_webhook_url("https://10.0.0.1/hook").is_err());
        assert!(validate_webhook_url("https://user:pass@hooks.example.com/x").is_err());
    }

    #[test]
    fn hmac_signature_is_deterministic_sha256_prefix() {
        let sig = sign_webhook_body(b"secret-key", br#"{"event":"test"}"#);
        assert!(sig.starts_with("sha256="));
        assert_eq!(sig.len(), 7 + 64);
        assert_eq!(
            sig,
            sign_webhook_body(b"secret-key", br#"{"event":"test"}"#)
        );
    }

    #[test]
    fn cooldown_deduplicates_identical_keys_without_blocking_when_channel_is_full() {
        // Capacity 2 ensures a duplicate "k1" would be enqueued (and caught below)
        // if cooldown deduplication failed, while a distinct "k3" exercises
        // non-blocking drop when the bounded queue is full.
        let (tx, mut rx) = mpsc::channel(2);
        let dispatcher = AlertDispatcher {
            tx,
            cooldowns: Arc::new(Mutex::new(HashMap::new())),
        };
        // First alert for key "k1" enters slot 1.
        dispatcher.notify(
            "k1",
            Duration::from_secs(60),
            AlertSeverity::Warning,
            "security.abuse_throttled",
            "Title",
            "Body",
            serde_json::Value::Null,
        );
        // Immediate duplicate key "k1" must be suppressed even though slot 2 is free.
        dispatcher.notify(
            "k1",
            Duration::from_secs(60),
            AlertSeverity::Warning,
            "security.abuse_throttled",
            "Title",
            "Body",
            serde_json::Value::Null,
        );
        // Different key "k2" enters slot 2.
        dispatcher.notify(
            "k2",
            Duration::from_secs(60),
            AlertSeverity::Critical,
            "ops.tls_expiry",
            "TLS",
            "Expiring",
            serde_json::Value::Null,
        );
        // Third distinct key "k3" hits the full queue and drops non-blockingly.
        dispatcher.notify(
            "k3",
            Duration::from_secs(60),
            AlertSeverity::Critical,
            "ops.overflow",
            "Overflow",
            "Dropped",
            serde_json::Value::Null,
        );
        let first = rx.try_recv().expect("first alert queued");
        assert_eq!(first.event, "security.abuse_throttled");
        assert!(first.text.starts_with("[Porta WARNING]"));
        let second = rx.try_recv().expect("second distinct alert queued");
        assert_eq!(second.event, "ops.tls_expiry");
        assert!(second.text.starts_with("[Porta CRITICAL]"));
        assert!(
            rx.try_recv().is_err(),
            "duplicate k1 suppressed and k3 overflow non-blocking"
        );
    }
}
