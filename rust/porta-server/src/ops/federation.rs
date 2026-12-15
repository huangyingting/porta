//! Account federation: a replica gateway mirrors the accounts, devices and
//! policies of a primary gateway, so one profile can list both and fail
//! over between them. The primary serves its registry to replicas that
//! present the shared federation token; replicas poll it, keep the last copy
//! for restarts, and treat accounts as read-only.

use crate::attestation::service::AttestationService;
use crate::integration::AccountPolicyEnforcer;
use crate::state::registry::{ClientRegistry, RegistryError, RegistryFile};
use crate::state::usage;
use crate::web::session::{RequestContext, Response};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use parking_lot::Mutex;
use porta_wire::device_auth;
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::net::SocketAddr;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use time::OffsetDateTime;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

/// Prefix of all federation control-plane endpoints on the primary gateway.
pub const FEDERATION_PREFIX: &str = "/federation/v1/";
/// Path of the primary's registry endpoint on its public listener.
pub const REGISTRY_PATH: &str = "/federation/v1/registry";
/// Path where replicas proxy first-time device enrollments to the primary.
pub const ENROLL_PATH: &str = "/federation/v1/enroll";
/// Path where replicas report per-account lifetime IP usage to the primary.
pub const USAGE_PATH: &str = "/federation/v1/usage";
/// Path where replicas proxy hardware attestation requests to the primary.
pub const ATTESTATION_PROXY_PATH: &str = "/federation/v1/attestation";
/// Path where replicas proxy authenticated self-service device removal to the primary.
pub const FORGET_DEVICE_PATH: &str = "/federation/v1/forget-device";
/// Path where keyless edge replicas mirror the primary's pre-signed/encrypted
/// gateway manifest so every global edge node can serve `/v1/manifest` without
/// holding ECDSA P-256 private signing keys.
pub const MANIFEST_FEDERATION_PATH: &str = "/federation/v1/manifest";

const SYNC_INTERVAL: Duration = Duration::from_secs(15);
const RETRY_INTERVAL: Duration = Duration::from_secs(5);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_REGISTRY_BYTES: usize = 64 << 20;
const MAX_TRACKED_REPLICAS: usize = 256;
/// Replicas push telemetry every 15s; missing 6 consecutive reports (>90s)
/// marks a previously seen replica unhealthy (`weight = 0`) in `/v1/manifest`.
pub const REPLICA_TELEMETRY_STALE_AFTER: Duration = Duration::from_secs(90);
pub const MIN_TOKEN_LENGTH: usize = 32;

/// Live node capacity, monthly transfer budget, and upstream health reported by
/// a federated replica gateway so the primary can dynamically scale or drain
/// that replica's gateway weight in `GET /v1/manifest`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct ReplicaNodeTelemetry {
    pub origin: String,
    #[serde(default)]
    pub active_tunnels: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_tunnels: Option<usize>,
    #[serde(default)]
    pub monthly_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_monthly_bytes: Option<u64>,
    #[serde(default = "default_true")]
    pub healthy: bool,
}

const fn default_true() -> bool {
    true
}

pub type ReplicaTelemetryProvider = Arc<dyn Fn() -> Option<ReplicaNodeTelemetry> + Send + Sync>;

/// The latest sync with the primary, for operators.
#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize)]
pub struct FederationStatus {
    pub primary: String,
    pub connected: bool,
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub last_sync: Option<OffsetDateTime>,
    pub clients: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ReplicaUsageReport {
    pub replica_id: String,
    pub accounts: HashMap<String, u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_accounts: Option<HashMap<String, u64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub month: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<ReplicaNodeTelemetry>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FederationEnrollRequest {
    pub token: String,
    pub device_id: String,
    pub name: String,
    pub public_key: String,
    pub timestamp: String,
    pub nonce: String,
    pub signature: String,
    pub method: String,
    pub path: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FederationEnrollResponse {
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<RegistryFile>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FederationAttestationRequest {
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body_base64: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FederationAttestationResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body_base64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<RegistryFile>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FederationForgetDeviceRequest {
    pub client_id: String,
    pub device_id: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FederationForgetDeviceResponse {
    pub outcome: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry: Option<RegistryFile>,
}

/// Backup origin, static dial, and mirrored-manifest static export configuration
/// for [`FederationClient`].
#[derive(Clone, Debug, Default)]
pub struct FederationEndpointOptions {
    pub backups: Vec<String>,
    pub dial_overrides: Vec<(String, SocketAddr)>,
    pub manifest_export_path: Option<PathBuf>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct PersistedMirroredManifest {
    document: String,
    manifest_path: String,
    #[serde(default)]
    public_key_b64: String,
    #[serde(default)]
    bootstrap_urls: Vec<String>,
}

/// Pre-signed (and optionally pre-encrypted) manifest snapshot mirrored from a
/// federation primary onto a keyless edge replica.
#[derive(Clone, Debug)]
pub struct FederatedManifestSnapshot {
    pub document: String,
    pub gzip_document: Vec<u8>,
    pub etag: String,
    pub gzip_etag: String,
    pub manifest_path: String,
    pub public_key_b64: String,
    pub bootstrap_urls: Vec<String>,
    pub encrypted: bool,
}

/// Thread-safe handle to the latest primary-signed manifest mirrored by
/// [`FederationClient`].
#[derive(Clone, Default)]
pub struct MirroredManifest {
    inner: Arc<Mutex<Option<Arc<FederatedManifestSnapshot>>>>,
}

impl MirroredManifest {
    pub fn get(&self) -> Option<Arc<FederatedManifestSnapshot>> {
        self.inner.lock().clone()
    }

    pub fn store(&self, snapshot: FederatedManifestSnapshot) {
        *self.inner.lock() = Some(Arc::new(snapshot));
    }
}

/// Shared client handle used by a replica gateway to mirror accounts, push
/// usage totals, and optionally proxy device enrollments and hardware
/// attestation to a non-public primary gateway.
#[derive(Clone)]
pub struct FederationClient {
    inner: Arc<FederationClientInner>,
}

struct FederationClientInner {
    endpoints: Vec<String>,
    preferred: AtomicUsize,
    replica_id: String,
    boot_id: String,
    boot_baseline: HashMap<String, u64>,
    token: Zeroizing<String>,
    http: reqwest::Client,
    registry: Arc<ClientRegistry>,
    usage: Option<Arc<usage::Store>>,
    telemetry: Mutex<Option<ReplicaTelemetryProvider>>,
    mirrored_manifest: MirroredManifest,
    mirrored_manifest_cache_path: Option<PathBuf>,
    manifest_export_path: Option<PathBuf>,
    sync_lock: tokio::sync::Mutex<()>,
    apply_epoch: std::sync::atomic::AtomicU64,
    last_registry_sync: Mutex<Option<(String, usize)>>,
}

impl FederationClient {
    pub fn new(
        primary: &str,
        token: Zeroizing<String>,
        ca: Option<&Path>,
        registry: Arc<ClientRegistry>,
        usage: Option<Arc<usage::Store>>,
    ) -> anyhow::Result<Self> {
        Self::with_options(
            primary,
            token,
            ca,
            registry,
            usage,
            FederationEndpointOptions::default(),
        )
    }

    pub fn with_options(
        primary: &str,
        token: Zeroizing<String>,
        ca: Option<&Path>,
        registry: Arc<ClientRegistry>,
        usage: Option<Arc<usage::Store>>,
        options: FederationEndpointOptions,
    ) -> anyhow::Result<Self> {
        let mut builder = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none());
        if let Some(path) = ca {
            let pem = std::fs::read(path)?;
            builder = builder.add_root_certificate(reqwest::Certificate::from_pem(&pem)?);
        }
        let mut by_host: BTreeMap<String, Vec<SocketAddr>> = BTreeMap::new();
        for (host, addr) in options.dial_overrides {
            let entry = by_host.entry(host).or_default();
            if !entry.contains(&addr) {
                entry.push(addr);
            }
        }
        for (host, addrs) in by_host {
            builder = builder.resolve_to_addrs(&host, &addrs);
        }
        let mut endpoints = Vec::with_capacity(1 + options.backups.len());
        let primary_clean = primary.trim_end_matches('/').to_owned();
        endpoints.push(primary_clean);
        for backup in options.backups {
            let clean = backup.trim_end_matches('/').to_owned();
            if !clean.is_empty() && !endpoints.contains(&clean) {
                endpoints.push(clean);
            }
        }
        let replica_id = load_or_create_replica_id(registry.path());
        let mut boot_nonce = [0_u8; 8];
        rand::rng().fill_bytes(&mut boot_nonce);
        let boot_id = hex::encode(boot_nonce);
        let boot_baseline = usage
            .as_ref()
            .map(|u| {
                u.snapshot()
                    .clients
                    .iter()
                    .map(|(id, c)| (id.clone(), c.bytes_uploaded + c.bytes_downloaded))
                    .collect::<HashMap<_, _>>()
            })
            .unwrap_or_default();
        registry.seed_unanchored_replica_baselines(&boot_baseline);
        let mirrored_manifest_cache_path = registry
            .path()
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|parent| parent.join("mirrored-manifest.json"));
        let manifest_export_path = options
            .manifest_export_path
            .filter(|p| !p.as_os_str().is_empty());
        let mirrored_manifest = MirroredManifest::default();
        if let Some(cache_path) = &mirrored_manifest_cache_path {
            if let Some(restored) = load_persisted_mirrored_manifest(cache_path) {
                if let Some(export_path) = &manifest_export_path {
                    export_mirrored_manifest_files(export_path, &restored);
                }
                mirrored_manifest.store(restored);
            }
        }
        Ok(Self {
            inner: Arc::new(FederationClientInner {
                endpoints,
                preferred: AtomicUsize::new(0),
                replica_id,
                boot_id,
                boot_baseline,
                token,
                http: builder.build()?,
                registry,
                usage,
                telemetry: Mutex::new(None),
                mirrored_manifest,
                mirrored_manifest_cache_path,
                manifest_export_path,
                sync_lock: tokio::sync::Mutex::new(()),
                apply_epoch: std::sync::atomic::AtomicU64::new(0),
                last_registry_sync: Mutex::new(None),
            }),
        })
    }

    /// Keyless pre-signed manifest snapshot mirrored from the primary gateway.
    pub fn mirrored_manifest(&self) -> MirroredManifest {
        self.inner.mirrored_manifest.clone()
    }

    /// Attaches a live node capacity/health callback included on every 15s
    /// `/federation/v1/usage` push to the primary gateway.
    pub fn set_telemetry(&self, provider: ReplicaTelemetryProvider) {
        *self.inner.telemetry.lock() = Some(provider);
    }

    pub fn replica_id(&self) -> &str {
        &self.inner.replica_id
    }

    pub fn active_url(&self) -> String {
        let count = self.inner.endpoints.len();
        let idx = self.inner.preferred.load(Ordering::Relaxed) % count;
        self.inner.endpoints[idx].clone()
    }

    fn ordered_endpoints(&self) -> Vec<(usize, &str)> {
        let count = self.inner.endpoints.len();
        let start = self.inner.preferred.load(Ordering::Relaxed) % count;
        (0..count)
            .map(|offset| {
                let idx = (start + offset) % count;
                (idx, self.inner.endpoints[idx].as_str())
            })
            .collect()
    }

    async fn read_response_bounded(
        mut resp: reqwest::Response,
        max_bytes: usize,
    ) -> Result<(u16, reqwest::header::HeaderMap, Vec<u8>), String> {
        if resp
            .content_length()
            .is_some_and(|len| len > max_bytes as u64)
        {
            return Err("response exceeds size bounds".to_owned());
        }
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let mut out = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|err| err.to_string())? {
            if out.len() + chunk.len() > max_bytes {
                return Err("response exceeds size bounds".to_owned());
            }
            out.extend_from_slice(&chunk);
        }
        Ok((status, headers, out))
    }

    async fn get_with_failover_etag(
        &self,
        path: &str,
        if_none_match: Option<&str>,
        max_bytes: usize,
    ) -> Result<(u16, reqwest::header::HeaderMap, Vec<u8>), String> {
        let candidates = self.ordered_endpoints();
        let mut last_error = String::new();
        for (idx, base_url) in candidates {
            let mut req = self
                .inner
                .http
                .get(format!("{base_url}{path}"))
                .header(
                    "Authorization",
                    format!("Bearer {}", self.inner.token.as_str()),
                )
                .header("Accept-Encoding", "gzip")
                .header("X-Porta-Replica-Id", self.inner.replica_id.as_str());
            if let Some(etag) = if_none_match {
                req = req.header("If-None-Match", etag);
            }
            match req.send().await {
                Ok(resp) if resp.status().is_server_error() || resp.status().as_u16() == 429 => {
                    last_error = format!("primary returned {}", resp.status());
                }
                Ok(resp) => match Self::read_response_bounded(resp, max_bytes).await {
                    Ok((status, headers, body)) => {
                        if (200..300).contains(&status) || status == 304 {
                            self.inner.preferred.store(idx, Ordering::Relaxed);
                        }
                        return Ok((status, headers, body));
                    }
                    Err(error) => {
                        last_error = format!("body read failed: {error}");
                    }
                },
                Err(error) => {
                    last_error = format!("request failed: {error}");
                }
            }
        }
        Err(last_error)
    }

    async fn post_json_with_failover(
        &self,
        path: &str,
        body: &[u8],
        max_bytes: usize,
    ) -> Result<(u16, Vec<u8>), String> {
        let candidates = self.ordered_endpoints();
        let mut last_error = String::new();
        for (idx, base_url) in candidates {
            match self
                .inner
                .http
                .post(format!("{base_url}{path}"))
                .header(
                    "Authorization",
                    format!("Bearer {}", self.inner.token.as_str()),
                )
                .header("Content-Type", "application/json")
                .body(body.to_vec())
                .send()
                .await
            {
                Ok(resp) if resp.status().is_server_error() || resp.status().as_u16() == 429 => {
                    last_error = format!("primary returned {}", resp.status());
                }
                Ok(resp) => match Self::read_response_bounded(resp, max_bytes).await {
                    Ok((status, _headers, resp_body)) => {
                        if (200..300).contains(&status) {
                            self.inner.preferred.store(idx, Ordering::Relaxed);
                        }
                        return Ok((status, resp_body));
                    }
                    Err(error) => {
                        last_error = format!("body read failed: {error}");
                    }
                },
                Err(error) => {
                    last_error = format!("request failed: {error}");
                }
            }
        }
        Err(last_error)
    }

    fn local_account_totals(&self) -> Option<HashMap<String, u64>> {
        self.inner.usage.as_ref().map(|usage| {
            usage
                .snapshot()
                .clients
                .iter()
                .map(|(id, client)| (id.clone(), client.bytes_uploaded + client.bytes_downloaded))
                .collect::<HashMap<_, _>>()
        })
    }

    pub async fn sync(&self) -> Result<usize, String> {
        let _sync_guard = self.inner.sync_lock.lock().await;
        let pushed_accounts = match self.push_usage_snapshot(false).await {
            Ok(pushed) => pushed,
            Err(error) => {
                tracing::debug!(%error, "could not push replica usage to primary gateway");
                None
            }
        };
        let clients = self.sync_registry_locked(pushed_accounts, true).await?;
        if let Err(error) = self.sync_manifest().await {
            tracing::debug!(%error, "could not mirror signed manifest from primary gateway");
        }
        Ok(clients)
    }

    async fn sync_registry_locked(
        &self,
        pushed_accounts: Option<HashMap<String, u64>>,
        allow_etag: bool,
    ) -> Result<usize, String> {
        let cached_sync =
            if allow_etag && pushed_accounts.is_none() && self.inner.registry.is_ready() {
                self.inner.last_registry_sync.lock().clone()
            } else {
                None
            };
        let (status, headers, raw_body) = self
            .get_with_failover_etag(
                REGISTRY_PATH,
                cached_sync.as_ref().map(|(etag, _)| etag.as_str()),
                MAX_REGISTRY_BYTES,
            )
            .await?;
        if status == 304 {
            if let Some((_, cached_clients)) = cached_sync {
                return Ok(cached_clients);
            }
        }
        if !(200..300).contains(&status) {
            return Err(format!("primary returned {status}"));
        }
        let response_etag = headers
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(ToOwned::to_owned);
        let reconciled_pushed = pushed_accounts.or_else(|| {
            let ack_b64 = headers.get("x-porta-replica-ack")?.to_str().ok()?.trim();
            let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(ack_b64)
                .ok()?;
            let tracker: crate::state::registry::ReplicaBootTracker =
                serde_json::from_slice(&decoded).ok()?;
            if tracker.boot_id != self.inner.boot_id {
                return None;
            }
            Some(
                tracker
                    .last_boot_bytes
                    .into_iter()
                    .map(|(id, acked_boot)| {
                        let base = self.inner.boot_baseline.get(&id).copied().unwrap_or(0);
                        (id, base.saturating_add(acked_boot))
                    })
                    .collect(),
            )
        });
        let is_gzip = headers
            .get("content-encoding")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("gzip"));
        let decoded_vec;
        let body: &[u8] = if is_gzip {
            decoded_vec = porta_client::manifest::gunzip_bounded(&raw_body, MAX_REGISTRY_BYTES)?;
            &decoded_vec
        } else {
            &raw_body
        };
        let file: RegistryFile =
            serde_json::from_slice(body).map_err(|error| format!("invalid registry: {error}"))?;
        let current_local = self.local_account_totals();
        let sync = self
            .inner
            .registry
            .replace_from_primary_with_usage(
                file,
                reconciled_pushed.as_ref(),
                current_local.as_ref(),
            )
            .await
            .map_err(|error| error.to_string())?;
        self.inner
            .apply_epoch
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        *self.inner.last_registry_sync.lock() = response_etag.map(|etag| (etag, sync.clients));
        if sync.ended_accounts > 0 || sync.ended_devices > 0 {
            tracing::info!(
                accounts = sync.ended_accounts,
                devices = sync.ended_devices,
                "ended sessions the primary gateway revoked"
            );
        }
        Ok(sync.clients)
    }

    async fn sync_manifest(&self) -> Result<(), String> {
        let prev_etag = self.inner.mirrored_manifest.get().map(|s| s.etag.clone());
        let max_manifest_raw = porta_wire::manifest::MAX_MANIFEST_BYTES * 2;
        let (status, headers, raw_body) = self
            .get_with_failover_etag(
                MANIFEST_FEDERATION_PATH,
                prev_etag.as_deref(),
                max_manifest_raw,
            )
            .await?;
        if status == 304 || status == 404 {
            return Ok(());
        }
        if !(200..300).contains(&status) {
            return Err(format!("primary manifest endpoint returned {status}"));
        }
        let manifest_path = headers
            .get("x-porta-manifest-path")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|p| !p.is_empty() && porta_wire::manifest::valid_ws_path(p))
            .unwrap_or(porta_wire::manifest::MANIFEST_PATH)
            .to_owned();
        let public_key_b64 = headers
            .get("x-porta-manifest-key")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|k| !k.is_empty() && porta_wire::manifest::parse_verifying_keys(k).is_ok())
            .unwrap_or_default()
            .to_owned();
        let header_bootstraps: Vec<String> = headers
            .get("x-porta-manifest-bootstraps")
            .and_then(|v| v.to_str().ok())
            .and_then(|b64| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(b64.trim())
                    .ok()
            })
            .and_then(|raw| serde_json::from_slice::<Vec<String>>(&raw).ok())
            .unwrap_or_default()
            .into_iter()
            .filter(|u| porta_wire::manifest::valid_bootstrap_source(u))
            .collect();
        let is_gzip = headers
            .get("content-encoding")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("gzip"));
        let body = if is_gzip || raw_body.starts_with(&[0x1f, 0x8b]) {
            porta_client::manifest::gunzip_bounded(&raw_body, max_manifest_raw)?
        } else {
            raw_body
        };
        if body.is_empty() || body.len() > max_manifest_raw {
            return Err("primary manifest exceeds size bounds".into());
        }
        let document = String::from_utf8(body)
            .map_err(|_| "primary manifest is not valid UTF-8".to_owned())?;
        let snapshot = build_validated_mirrored_snapshot(
            document,
            manifest_path,
            public_key_b64,
            header_bootstraps,
        )?;
        if let Some(cache_path) = &self.inner.mirrored_manifest_cache_path {
            persist_mirrored_manifest(cache_path, &snapshot);
        }
        if let Some(export_path) = &self.inner.manifest_export_path {
            export_mirrored_manifest_files(export_path, &snapshot);
        }
        self.inner.mirrored_manifest.store(snapshot);
        Ok(())
    }

    pub async fn push_usage(&self) -> Result<(), String> {
        self.push_usage_with_shutdown(false).await
    }

    pub async fn push_usage_with_shutdown(&self, shutting_down: bool) -> Result<(), String> {
        self.push_usage_snapshot(shutting_down).await.map(|_| ())
    }

    async fn push_usage_snapshot(
        &self,
        shutting_down: bool,
    ) -> Result<Option<HashMap<String, u64>>, String> {
        let mut node = self
            .inner
            .telemetry
            .lock()
            .as_ref()
            .and_then(|provider| provider());
        if shutting_down {
            if let Some(telemetry) = &mut node {
                telemetry.healthy = false;
            }
        }
        if self.inner.usage.is_none() && node.is_none() {
            return Ok(None);
        }
        let now_utc = OffsetDateTime::now_utc();
        let current_month = format!("{:04}-{:02}", now_utc.year(), u8::from(now_utc.month()));
        let accounts = self.local_account_totals().unwrap_or_default();
        let boot_accounts: HashMap<String, u64> = accounts
            .iter()
            .map(|(id, &total)| {
                let base = self.inner.boot_baseline.get(id).copied().unwrap_or(0);
                (id.clone(), total.saturating_sub(base))
            })
            .collect();
        let pushed_snapshot = self.inner.usage.is_some().then(|| accounts.clone());
        let report = ReplicaUsageReport {
            replica_id: self.inner.replica_id.clone(),
            accounts,
            boot_id: Some(self.inner.boot_id.clone()),
            boot_accounts: Some(boot_accounts),
            month: Some(current_month),
            node,
        };
        let body =
            serde_json::to_vec(&report).map_err(|error| format!("encode usage report: {error}"))?;
        let (status, _) = self
            .post_json_with_failover(USAGE_PATH, &body, 4096)
            .await
            .map_err(|error| format!("usage report failed: {error}"))?;
        if (200..300).contains(&status) {
            Ok(pushed_snapshot)
        } else if status == 404 {
            Ok(None)
        } else {
            Err(format!("primary usage endpoint returned {status}"))
        }
    }

    /// Proxies a first-time device enrollment to the primary gateway and
    /// immediately mirrors the updated registry locally.
    pub async fn enroll_device(
        &self,
        token: &str,
        proof: &device_auth::Proof,
        method: &str,
        path: &str,
    ) -> Result<(), RegistryError> {
        let payload = FederationEnrollRequest {
            token: token.to_owned(),
            device_id: proof.device_id.clone(),
            name: proof.name.clone(),
            public_key: proof.public_key.clone(),
            timestamp: proof.timestamp.clone(),
            nonce: proof.nonce.clone(),
            signature: proof.signature.clone(),
            method: method.to_owned(),
            path: path.to_owned(),
        };
        let epoch_before = self
            .inner
            .apply_epoch
            .load(std::sync::atomic::Ordering::Acquire);
        let body = serde_json::to_vec(&payload).map_err(|_| RegistryError::EnrollOnPrimary)?;
        let (status, bytes) = self
            .post_json_with_failover(ENROLL_PATH, &body, MAX_REGISTRY_BYTES)
            .await
            .map_err(|error| {
                tracing::warn!(%error, "could not reach primary gateway for device enrollment");
                RegistryError::EnrollOnPrimary
            })?;
        if !(200..300).contains(&status) {
            return Err(RegistryError::EnrollOnPrimary);
        }
        let parsed: FederationEnrollResponse =
            serde_json::from_slice(&bytes).map_err(|_| RegistryError::EnrollOnPrimary)?;
        if let Some(file) = parsed.registry {
            let _sync_guard = self.inner.sync_lock.lock().await;
            *self.inner.last_registry_sync.lock() = None;
            if self
                .inner
                .apply_epoch
                .load(std::sync::atomic::Ordering::Acquire)
                == epoch_before
            {
                let current_local = self.local_account_totals();
                self.inner
                    .registry
                    .replace_from_primary_with_usage(file, None, current_local.as_ref())
                    .await?;
                self.inner
                    .apply_epoch
                    .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            } else {
                self.sync_registry_locked(None, false)
                    .await
                    .map_err(|_| RegistryError::EnrollOnPrimary)?;
            }
        }
        match parsed.outcome.as_str() {
            "enrolled" => Ok(()),
            "device_pending" => Err(RegistryError::DevicePending),
            "hardware_required" => Err(RegistryError::HardwareRequired),
            "enrollment_closed" => Err(RegistryError::EnrollmentClosed),
            "device_denied" => Err(RegistryError::DeviceDenied),
            "device_limit" => Err(RegistryError::DeviceLimit),
            "expired" => Err(RegistryError::Expired),
            "quota_exceeded" => Err(RegistryError::QuotaExceeded),
            "disabled" => Err(RegistryError::Disabled),
            "unauthorized" => Err(RegistryError::Unauthorized),
            "invalid_proof" => Err(RegistryError::InvalidDeviceProof),
            _ => Err(RegistryError::EnrollOnPrimary),
        }
    }

    /// Proxies an authenticated client self-service device removal to the
    /// primary gateway and immediately mirrors the updated registry locally.
    pub async fn forget_device(
        &self,
        client_id: &str,
        device_id: &str,
    ) -> Result<(), RegistryError> {
        let payload = FederationForgetDeviceRequest {
            client_id: client_id.to_owned(),
            device_id: device_id.to_owned(),
        };
        let epoch_before = self
            .inner
            .apply_epoch
            .load(std::sync::atomic::Ordering::Acquire);
        let body = serde_json::to_vec(&payload).map_err(|_| RegistryError::EnrollOnPrimary)?;
        let (status, bytes) = self
            .post_json_with_failover(FORGET_DEVICE_PATH, &body, MAX_REGISTRY_BYTES)
            .await
            .map_err(|error| {
                tracing::warn!(%error, "could not reach primary gateway to forget device");
                RegistryError::EnrollOnPrimary
            })?;
        if !(200..300).contains(&status) {
            return Err(RegistryError::EnrollOnPrimary);
        }
        let parsed: FederationForgetDeviceResponse =
            serde_json::from_slice(&bytes).map_err(|_| RegistryError::EnrollOnPrimary)?;
        if let Some(file) = parsed.registry {
            let _sync_guard = self.inner.sync_lock.lock().await;
            *self.inner.last_registry_sync.lock() = None;
            if self
                .inner
                .apply_epoch
                .load(std::sync::atomic::Ordering::Acquire)
                == epoch_before
            {
                let current_local = self.local_account_totals();
                self.inner
                    .registry
                    .replace_from_primary_with_usage(file, None, current_local.as_ref())
                    .await?;
                self.inner
                    .apply_epoch
                    .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            } else {
                let _ = self.sync_registry_locked(None, false).await;
            }
        }
        match parsed.outcome.as_str() {
            "forgotten" => Ok(()),
            "not_found" => Err(RegistryError::NotFound),
            _ => Err(RegistryError::EnrollOnPrimary),
        }
    }

    /// Proxies a device hardware attestation request to the primary gateway
    /// and mirrors any updated hardware record before returning.
    pub async fn proxy_attestation(&self, request: &RequestContext) -> Response {
        let payload = FederationAttestationRequest {
            path: request.path.clone(),
            headers: request.headers.clone(),
            body_base64: STANDARD.encode(&request.body),
        };
        let Ok(body) = serde_json::to_vec(&payload) else {
            return Response::json(
                503,
                b"{\"error\":\"the gateway cannot verify devices right now\"}".to_vec(),
            );
        };
        let epoch_before = self
            .inner
            .apply_epoch
            .load(std::sync::atomic::Ordering::Acquire);
        let bytes = match self
            .post_json_with_failover(ATTESTATION_PROXY_PATH, &body, MAX_REGISTRY_BYTES)
            .await
        {
            Ok((status, resp_bytes)) if (200..300).contains(&status) => resp_bytes,
            _ => {
                return Response::json(
                    503,
                    b"{\"error\":\"the primary gateway could not be reached for attestation\"}"
                        .to_vec(),
                )
            }
        };
        let Ok(parsed) = serde_json::from_slice::<FederationAttestationResponse>(&bytes) else {
            return Response::json(
                503,
                b"{\"error\":\"malformed response from the primary gateway\"}".to_vec(),
            );
        };
        if let Some(file) = parsed.registry {
            let _sync_guard = self.inner.sync_lock.lock().await;
            *self.inner.last_registry_sync.lock() = None;
            if self
                .inner
                .apply_epoch
                .load(std::sync::atomic::Ordering::Acquire)
                == epoch_before
            {
                let current_local = self.local_account_totals();
                let _ = self
                    .inner
                    .registry
                    .replace_from_primary_with_usage(file, None, current_local.as_ref())
                    .await;
                self.inner
                    .apply_epoch
                    .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
            } else {
                let _ = self.sync_registry_locked(None, false).await;
            }
        }
        let decoded_body = STANDARD.decode(&parsed.body_base64).unwrap_or_default();
        let mut out = Response::new(parsed.status);
        out.body = decoded_body;
        for (name, value) in parsed.headers {
            out.set_header(name, value);
        }
        out
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReplicaHealthSummary {
    pub origin: String,
    pub active_tunnels: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_tunnels: Option<usize>,
    pub monthly_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_monthly_bytes: Option<u64>,
    pub healthy: bool,
    pub stale: bool,
    pub age_secs: u64,
}

#[derive(Clone, Debug)]
struct RecordedReplicaNode {
    origin: String,
    load: crate::web::portal::LocalNodeLoad,
    updated_at: Instant,
}

/// Primary-side federation endpoint handler for `/federation/v1/*`.
pub struct FederationHub {
    token: Zeroizing<String>,
    registry: Arc<ClientRegistry>,
    enforcer: Option<Arc<AccountPolicyEnforcer>>,
    attestation: Option<Arc<AttestationService>>,
    manifest: Mutex<Option<Arc<crate::web::portal::ManifestPublisher>>>,
    usage_path: Option<PathBuf>,
    usage_persist_lock: Mutex<()>,
    replicas: Mutex<HashMap<String, RecordedReplicaNode>>,
}

impl FederationHub {
    pub fn new(token: Zeroizing<String>, registry: Arc<ClientRegistry>) -> Self {
        let usage_path = registry
            .path()
            .parent()
            .map(|parent| parent.join("federation-usage.json"));
        if let Some(path) = &usage_path {
            if let Ok(bytes) = std::fs::read(path) {
                if let Ok(persisted) =
                    serde_json::from_slice::<crate::state::registry::PersistedReplicaUsage>(&bytes)
                {
                    registry.restore_replica_usage_state(persisted);
                } else if let Ok(snapshot) =
                    serde_json::from_slice::<HashMap<String, HashMap<String, u64>>>(&bytes)
                {
                    registry.restore_replica_usage(snapshot);
                }
            }
        }
        Self {
            token,
            registry,
            enforcer: None,
            attestation: None,
            manifest: Mutex::new(None),
            usage_path,
            usage_persist_lock: Mutex::new(()),
            replicas: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_enforcer(mut self, enforcer: Arc<AccountPolicyEnforcer>) -> Self {
        self.enforcer = Some(enforcer);
        self
    }

    pub fn with_attestation(mut self, attestation: Arc<AttestationService>) -> Self {
        self.attestation = Some(attestation);
        self
    }

    pub fn with_manifest(self, manifest: Arc<crate::web::portal::ManifestPublisher>) -> Self {
        *self.manifest.lock() = Some(manifest);
        self
    }

    pub fn set_manifest(&self, manifest: Option<Arc<crate::web::portal::ManifestPublisher>>) {
        *self.manifest.lock() = manifest;
    }

    pub fn token(&self) -> &str {
        self.token.as_str()
    }

    /// Number of federated replicas that have reported live node telemetry.
    pub fn tracked_replica_count(&self) -> usize {
        self.replicas.lock().len()
    }

    /// Number of tracked federated replicas that are currently unhealthy or
    /// have missed more than `REPLICA_TELEMETRY_STALE_AFTER` (90s) of pushes.
    pub fn stale_replica_count(&self) -> usize {
        self.stale_replica_count_at(Instant::now())
    }

    pub fn stale_replica_count_at(&self, now: Instant) -> usize {
        let guard = self.replicas.lock();
        guard
            .values()
            .filter(|entry| {
                !entry.load.healthy
                    || now.saturating_duration_since(entry.updated_at)
                        > REPLICA_TELEMETRY_STALE_AFTER
            })
            .count()
    }

    /// Snapshot of all tracked federated replicas for the Admin Fleet overview.
    pub fn replica_summaries(&self) -> Vec<ReplicaHealthSummary> {
        self.replica_summaries_at(Instant::now())
    }

    pub fn replica_summaries_at(&self, now: Instant) -> Vec<ReplicaHealthSummary> {
        let guard = self.replicas.lock();
        let mut out: Vec<ReplicaHealthSummary> = guard
            .values()
            .map(|entry| {
                let age = now.saturating_duration_since(entry.updated_at);
                let stale = age > REPLICA_TELEMETRY_STALE_AFTER;
                ReplicaHealthSummary {
                    origin: entry.origin.clone(),
                    active_tunnels: entry.load.active_tunnels,
                    max_tunnels: entry.load.max_tunnels,
                    monthly_bytes: entry.load.monthly_bytes,
                    max_monthly_bytes: entry.load.max_monthly_bytes,
                    healthy: entry.load.healthy,
                    stale,
                    age_secs: age.as_secs(),
                }
            })
            .collect();
        out.sort_by(|a, b| a.origin.cmp(&b.origin));
        out
    }

    /// Aggregated live load per normalized gateway HTTPS origin across all
    /// replicas that have checked in since primary start. Origins that have
    /// never reported are omitted so cold-boot primaries preserve configured
    /// static weights until replicas report on their 15s tick.
    pub fn peer_loads(&self) -> HashMap<String, crate::web::portal::LocalNodeLoad> {
        self.peer_loads_at(Instant::now())
    }

    pub fn peer_loads_at(
        &self,
        now: Instant,
    ) -> HashMap<String, crate::web::portal::LocalNodeLoad> {
        #[derive(Default)]
        struct OriginAgg {
            any_fresh_healthy: bool,
            active_tunnels: usize,
            max_tunnels_sum: usize,
            all_have_max_tunnels: bool,
            monthly_bytes: u64,
            max_monthly_bytes_sum: u64,
            all_have_max_monthly_bytes: bool,
            fresh_healthy_count: usize,
        }

        let guard = self.replicas.lock();
        let mut by_origin: HashMap<String, OriginAgg> = HashMap::new();
        for entry in guard.values() {
            let fresh =
                now.saturating_duration_since(entry.updated_at) <= REPLICA_TELEMETRY_STALE_AFTER;
            let live_healthy = fresh && entry.load.healthy;
            let agg = by_origin
                .entry(entry.origin.clone())
                .or_insert_with(|| OriginAgg {
                    all_have_max_tunnels: true,
                    all_have_max_monthly_bytes: true,
                    ..OriginAgg::default()
                });
            if live_healthy {
                agg.any_fresh_healthy = true;
                agg.fresh_healthy_count += 1;
                agg.active_tunnels = agg.active_tunnels.saturating_add(entry.load.active_tunnels);
                match entry.load.max_tunnels {
                    Some(max) => agg.max_tunnels_sum = agg.max_tunnels_sum.saturating_add(max),
                    None => agg.all_have_max_tunnels = false,
                }
                agg.monthly_bytes = agg.monthly_bytes.saturating_add(entry.load.monthly_bytes);
                match entry.load.max_monthly_bytes {
                    Some(max) => {
                        agg.max_monthly_bytes_sum = agg.max_monthly_bytes_sum.saturating_add(max)
                    }
                    None => agg.all_have_max_monthly_bytes = false,
                }
            }
        }

        by_origin
            .into_iter()
            .map(|(origin, agg)| {
                if !agg.any_fresh_healthy {
                    (
                        origin,
                        crate::web::portal::LocalNodeLoad {
                            active_tunnels: 0,
                            max_tunnels: None,
                            monthly_bytes: 0,
                            max_monthly_bytes: None,
                            healthy: false,
                        },
                    )
                } else {
                    (
                        origin,
                        crate::web::portal::LocalNodeLoad {
                            active_tunnels: agg.active_tunnels,
                            max_tunnels: (agg.all_have_max_tunnels && agg.fresh_healthy_count > 0)
                                .then_some(agg.max_tunnels_sum),
                            monthly_bytes: agg.monthly_bytes,
                            max_monthly_bytes: (agg.all_have_max_monthly_bytes
                                && agg.fresh_healthy_count > 0)
                                .then_some(agg.max_monthly_bytes_sum),
                            healthy: true,
                        },
                    )
                }
            })
            .collect()
    }

    fn record_replica_node(&self, replica_id: &str, telemetry: ReplicaNodeTelemetry, now: Instant) {
        if replica_id.trim().is_empty() || replica_id.len() > 128 {
            return;
        }
        let Ok(origin) = crate::web::portal::client_access_origin(&telemetry.origin) else {
            return;
        };
        let load = crate::web::portal::LocalNodeLoad {
            active_tunnels: telemetry.active_tunnels,
            max_tunnels: telemetry.max_tunnels,
            monthly_bytes: telemetry.monthly_bytes,
            max_monthly_bytes: telemetry.max_monthly_bytes,
            healthy: telemetry.healthy,
        };
        let mut guard = self.replicas.lock();
        if !guard.contains_key(replica_id) && guard.len() >= MAX_TRACKED_REPLICAS {
            if let Some(oldest_id) = guard
                .iter()
                .min_by_key(|(_, entry)| entry.updated_at)
                .map(|(id, _)| id.clone())
            {
                guard.remove(&oldest_id);
            }
        }
        guard.insert(
            replica_id.to_owned(),
            RecordedReplicaNode {
                origin,
                load,
                updated_at: now,
            },
        );
    }

    pub async fn handle_authenticated(&self, request: &RequestContext) -> Response {
        match (request.method.as_str(), request.path.as_str()) {
            ("GET", REGISTRY_PATH) => {
                let mut response = crate::web::portal::negotiated_registry_response(
                    request,
                    serde_json::to_vec(&self.registry.export()).unwrap_or_default(),
                );
                if let Some(replica_id) = request
                    .header("x-porta-replica-id")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if let Some(watermark) = self.registry.replica_boot_watermark(replica_id) {
                        if let Ok(json) = serde_json::to_vec(&watermark) {
                            response.set_header(
                                "X-Porta-Replica-Ack",
                                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json),
                            );
                        }
                    }
                }
                response
            }
            ("GET", MANIFEST_FEDERATION_PATH) => {
                let Some(publisher) = self.manifest.lock().clone() else {
                    return Response::not_found();
                };
                let now_unix = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(1);
                let host_fallback = request
                    .header("host")
                    .map(str::trim)
                    .filter(|h| !h.is_empty())
                    .map(|h| format!("https://{h}"));
                let fallback = publisher.self_origin().or(host_fallback.as_deref());
                match publisher.render_with_etag(fallback, now_unix) {
                    Ok((document, etag)) => {
                        let not_modified = request.header("if-none-match").is_some_and(|inm| {
                            crate::web::portal::if_none_match_matches(inm, &etag)
                        });
                        let mut response = if not_modified {
                            Response::new(304)
                        } else {
                            Response::json(200, document.into_bytes())
                        };
                        response.set_header("Cache-Control", "no-store");
                        response.set_header("ETag", etag);
                        response.set_header("X-Porta-Manifest-Path", publisher.manifest_path());
                        response.set_header("X-Porta-Manifest-Key", publisher.public_key_base64());
                        if !publisher.bootstrap_urls().is_empty() {
                            if let Ok(json) = serde_json::to_vec(publisher.bootstrap_urls()) {
                                response.set_header(
                                    "X-Porta-Manifest-Bootstraps",
                                    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json),
                                );
                            }
                        }
                        response
                    }
                    Err(error) => {
                        tracing::warn!(%error, "could not render /federation/v1/manifest");
                        Response::text(
                            503,
                            "text/plain; charset=utf-8",
                            b"manifest unavailable\n".to_vec(),
                        )
                    }
                }
            }
            ("POST", USAGE_PATH) => {
                let Ok(report) = serde_json::from_slice::<ReplicaUsageReport>(&request.body) else {
                    return Response::text(
                        400,
                        "text/plain; charset=utf-8",
                        b"invalid replica usage report\n".to_vec(),
                    );
                };
                self.registry
                    .record_replica_usage_report(
                        &report.replica_id,
                        report.accounts,
                        report.boot_id.as_deref(),
                        report.boot_accounts,
                        report.month.as_deref(),
                    )
                    .await;
                if let Some(node) = report.node {
                    self.record_replica_node(&report.replica_id, node, Instant::now());
                }
                if let Some(path) = &self.usage_path {
                    let _persist_guard = self.usage_persist_lock.lock();
                    let snapshot = self.registry.replica_usage_state_snapshot();
                    match serde_json::to_vec(&snapshot) {
                        Ok(encoded) => {
                            if let Err(error) = write_atomic_private(path, &encoded) {
                                tracing::warn!(
                                    path = %path.display(),
                                    %error,
                                    "could not persist federation-usage.json"
                                );
                                return Response::text(
                                    503,
                                    "text/plain; charset=utf-8",
                                    b"replica usage persistence failed\n".to_vec(),
                                );
                            }
                        }
                        Err(error) => {
                            tracing::warn!(%error, "could not encode federation-usage.json");
                        }
                    }
                }
                if let Some(enforcer) = &self.enforcer {
                    enforcer.enforce(OffsetDateTime::now_utc()).await;
                }
                let mut response = Response::new(204);
                response.set_header("Cache-Control", "no-store");
                response
            }
            ("POST", ENROLL_PATH) => {
                let Ok(payload) = serde_json::from_slice::<FederationEnrollRequest>(&request.body)
                else {
                    return Response::text(
                        400,
                        "text/plain; charset=utf-8",
                        b"invalid enrollment request\n".to_vec(),
                    );
                };
                let proof = device_auth::Proof {
                    device_id: payload.device_id,
                    name: payload.name,
                    public_key: payload.public_key,
                    timestamp: payload.timestamp,
                    nonce: payload.nonce,
                    signature: payload.signature,
                };
                let (outcome, include_registry) = match self
                    .registry
                    .enroll_from_replica(&payload.token, &proof, &payload.method, &payload.path)
                    .await
                {
                    Ok(()) => ("enrolled", true),
                    Err(RegistryError::DevicePending) => ("device_pending", true),
                    Err(RegistryError::HardwareRequired) => ("hardware_required", true),
                    Err(RegistryError::EnrollmentClosed) => ("enrollment_closed", false),
                    Err(RegistryError::DeviceDenied) => ("device_denied", false),
                    Err(RegistryError::DeviceLimit) => ("device_limit", false),
                    Err(RegistryError::Expired) => ("expired", false),
                    Err(RegistryError::QuotaExceeded) => ("quota_exceeded", false),
                    Err(RegistryError::Disabled) => ("disabled", false),
                    Err(RegistryError::Unauthorized) => ("unauthorized", false),
                    Err(RegistryError::InvalidDeviceProof) => ("invalid_proof", false),
                    Err(_) => ("unavailable", false),
                };
                let body = FederationEnrollResponse {
                    outcome: outcome.to_owned(),
                    registry: include_registry.then(|| self.registry.export()),
                };
                let mut response =
                    Response::json(200, serde_json::to_vec(&body).unwrap_or_default());
                response.set_header("Cache-Control", "no-store");
                response
            }
            ("POST", FORGET_DEVICE_PATH) => {
                let Ok(payload) =
                    serde_json::from_slice::<FederationForgetDeviceRequest>(&request.body)
                else {
                    return Response::text(
                        400,
                        "text/plain; charset=utf-8",
                        b"invalid forget-device request\n".to_vec(),
                    );
                };
                if payload.client_id.trim().is_empty() || payload.device_id.trim().is_empty() {
                    return Response::text(
                        400,
                        "text/plain; charset=utf-8",
                        b"invalid forget-device request\n".to_vec(),
                    );
                }
                let (outcome, include_registry) = match self
                    .registry
                    .forget_device(&payload.client_id, &payload.device_id)
                    .await
                {
                    Ok(()) => ("forgotten", true),
                    Err(RegistryError::NotFound) => ("not_found", false),
                    Err(_) => ("unavailable", false),
                };
                let body = FederationForgetDeviceResponse {
                    outcome: outcome.to_owned(),
                    registry: include_registry.then(|| self.registry.export()),
                };
                let mut response =
                    Response::json(200, serde_json::to_vec(&body).unwrap_or_default());
                response.set_header("Cache-Control", "no-store");
                response
            }
            ("POST", ATTESTATION_PROXY_PATH) => {
                let Some(attestation) = &self.attestation else {
                    return Response::not_found();
                };
                let Ok(payload) =
                    serde_json::from_slice::<FederationAttestationRequest>(&request.body)
                else {
                    return Response::text(
                        400,
                        "text/plain; charset=utf-8",
                        b"invalid attestation proxy request\n".to_vec(),
                    );
                };
                let Ok(decoded_body) = STANDARD.decode(&payload.body_base64) else {
                    return Response::text(
                        400,
                        "text/plain; charset=utf-8",
                        b"invalid attestation body\n".to_vec(),
                    );
                };
                let mut inner_ctx =
                    RequestContext::new("POST", &payload.path).with_body(decoded_body);
                inner_ctx.headers = payload.headers;
                let inner_resp = attestation
                    .handle(&inner_ctx)
                    .await
                    .unwrap_or_else(Response::not_found);
                let include_registry = inner_resp.status == 200;
                let wrapped = FederationAttestationResponse {
                    status: inner_resp.status,
                    headers: inner_resp.headers,
                    body_base64: STANDARD.encode(&inner_resp.body),
                    registry: include_registry.then(|| self.registry.export()),
                };
                let mut response =
                    Response::json(200, serde_json::to_vec(&wrapped).unwrap_or_default());
                response.set_header("Cache-Control", "no-store");
                response
            }
            _ => Response::not_found(),
        }
    }
}

pub struct FederationSync {
    client: FederationClient,
    status: Arc<Mutex<FederationStatus>>,
}

impl FederationSync {
    /// Starts an empty status for `primary`, to report before syncing.
    pub fn status_for(primary: &str) -> Arc<Mutex<FederationStatus>> {
        Arc::new(Mutex::new(FederationStatus {
            primary: primary.to_owned(),
            ..FederationStatus::default()
        }))
    }

    pub fn new(
        primary: &str,
        token: Zeroizing<String>,
        ca: Option<&Path>,
        registry: Arc<ClientRegistry>,
        status: Arc<Mutex<FederationStatus>>,
    ) -> anyhow::Result<Self> {
        Self::with_usage(primary, token, ca, registry, None, status)
    }

    pub fn with_usage(
        primary: &str,
        token: Zeroizing<String>,
        ca: Option<&Path>,
        registry: Arc<ClientRegistry>,
        usage: Option<Arc<usage::Store>>,
        status: Arc<Mutex<FederationStatus>>,
    ) -> anyhow::Result<Self> {
        Self::with_options(
            primary,
            token,
            ca,
            registry,
            usage,
            status,
            FederationEndpointOptions::default(),
        )
    }

    pub fn with_options(
        primary: &str,
        token: Zeroizing<String>,
        ca: Option<&Path>,
        registry: Arc<ClientRegistry>,
        usage: Option<Arc<usage::Store>>,
        status: Arc<Mutex<FederationStatus>>,
        options: FederationEndpointOptions,
    ) -> anyhow::Result<Self> {
        let client = FederationClient::with_options(primary, token, ca, registry, usage, options)?;
        Ok(Self { client, status })
    }

    pub fn client(&self) -> FederationClient {
        self.client.clone()
    }

    pub fn status(&self) -> Arc<Mutex<FederationStatus>> {
        self.status.clone()
    }

    /// Mirrors the primary until cancelled.
    pub async fn run(self, cancellation: CancellationToken) -> anyhow::Result<()> {
        loop {
            let delay = match self.client.sync().await {
                Ok(clients) => {
                    let active = self.client.active_url();
                    let mut status = self.status.lock();
                    status.primary = active;
                    status.connected = true;
                    status.last_sync = Some(OffsetDateTime::now_utc());
                    status.clients = clients;
                    status.error = None;
                    SYNC_INTERVAL
                }
                Err(error) => {
                    let active = self.client.active_url();
                    tracing::warn!(
                        %error,
                        primary = %active,
                        "could not mirror accounts from the primary gateway"
                    );
                    let mut status = self.status.lock();
                    status.connected = false;
                    status.error = Some(error);
                    RETRY_INTERVAL
                }
            };
            tokio::select! {
                _ = cancellation.cancelled() => {
                    if !crate::ops::shutdown::restarting() {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            self.client.push_usage_with_shutdown(true),
                        )
                        .await;
                    }
                    return Ok(());
                }
                _ = tokio::time::sleep(delay) => {}
            }
        }
    }
}

fn build_validated_mirrored_snapshot(
    document: String,
    manifest_path: String,
    public_key_b64: String,
    fallback_bootstraps: Vec<String>,
) -> Result<FederatedManifestSnapshot, String> {
    if document.is_empty() || document.len() > porta_wire::manifest::MAX_MANIFEST_BYTES * 2 {
        return Err("mirrored manifest exceeds size bounds".into());
    }
    let clean_path = {
        let trimmed = manifest_path.trim();
        if !trimmed.is_empty() && porta_wire::manifest::valid_ws_path(trimmed) {
            trimmed.to_owned()
        } else {
            porta_wire::manifest::MANIFEST_PATH.to_owned()
        }
    };
    let clean_key = {
        let trimmed = public_key_b64.trim();
        if !trimmed.is_empty() && porta_wire::manifest::parse_verifying_keys(trimmed).is_ok() {
            trimmed.to_owned()
        } else {
            String::new()
        }
    };
    let clean_bootstraps: Vec<String> = fallback_bootstraps
        .into_iter()
        .filter(|u| porta_wire::manifest::valid_bootstrap_source(u))
        .collect();
    let (encrypted, bootstrap_urls) = if let Ok(env) =
        serde_json::from_str::<porta_wire::manifest::EncryptedManifest>(&document)
    {
        if env.v != porta_wire::manifest::MANIFEST_VERSION
            || env.nonce.is_empty()
            || env.ciphertext.is_empty()
        {
            return Err("invalid encrypted manifest envelope from primary".into());
        }
        (true, clean_bootstraps)
    } else if let Ok(signed) =
        serde_json::from_str::<porta_wire::manifest::SignedManifest>(&document)
    {
        if !clean_key.is_empty() {
            let payload = porta_wire::manifest::verify_signed_payload(&signed, &clean_key)
                .map_err(|err| format!("primary manifest signature invalid: {err}"))?;
            let parsed: porta_wire::manifest::Manifest = serde_json::from_slice(&payload)
                .map_err(|err| format!("primary manifest payload invalid: {err}"))?;
            (false, parsed.bootstrap_urls)
        } else {
            (false, clean_bootstraps)
        }
    } else {
        return Err("unrecognized manifest JSON from primary".into());
    };
    let etag = crate::web::portal::manifest_etag(&document);
    let gzip_etag = crate::web::portal::manifest_gzip_etag(&document);
    let gzip_document =
        porta_client::manifest::gzip_compress_manifest(document.as_bytes()).unwrap_or_default();
    Ok(FederatedManifestSnapshot {
        document,
        gzip_document,
        etag,
        gzip_etag,
        manifest_path: clean_path,
        public_key_b64: clean_key,
        bootstrap_urls,
        encrypted,
    })
}

fn persist_mirrored_manifest(cache_path: &Path, snapshot: &FederatedManifestSnapshot) {
    let record = PersistedMirroredManifest {
        document: snapshot.document.clone(),
        manifest_path: snapshot.manifest_path.clone(),
        public_key_b64: snapshot.public_key_b64.clone(),
        bootstrap_urls: snapshot.bootstrap_urls.clone(),
    };
    if let Ok(encoded) = serde_json::to_vec(&record) {
        if let Err(error) = write_atomic_private(cache_path, &encoded) {
            tracing::warn!(
                path = %cache_path.display(),
                %error,
                "could not persist mirrored manifest snapshot"
            );
        }
    }
}

fn load_persisted_mirrored_manifest(cache_path: &Path) -> Option<FederatedManifestSnapshot> {
    let bytes = std::fs::read(cache_path).ok()?;
    if bytes.is_empty() || bytes.len() > porta_wire::manifest::MAX_MANIFEST_BYTES * 3 {
        return None;
    }
    let parsed: PersistedMirroredManifest = serde_json::from_slice(&bytes).ok()?;
    build_validated_mirrored_snapshot(
        parsed.document,
        parsed.manifest_path,
        parsed.public_key_b64,
        parsed.bootstrap_urls,
    )
    .ok()
}

fn export_mirrored_manifest_files(export_path: &Path, snapshot: &FederatedManifestSnapshot) {
    if let Err(error) =
        crate::web::portal::atomic_export_file(export_path, snapshot.document.as_bytes())
    {
        tracing::warn!(
            path = %export_path.display(),
            %error,
            "could not export mirrored manifest file"
        );
        return;
    }
    if !snapshot.gzip_document.is_empty() {
        let gz_path = PathBuf::from(format!("{}.gz", export_path.display()));
        let _ = crate::web::portal::atomic_export_file(&gz_path, &snapshot.gzip_document);
    }
}

fn load_or_create_replica_id(registry_path: &Path) -> String {
    let sidecar = registry_path
        .parent()
        .map(|parent| parent.join("replica.id"));
    if let Some(path) = &sidecar {
        if let Ok(existing) = std::fs::read_to_string(path) {
            let trimmed = existing.trim();
            if trimmed.len() >= 16 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
                return trimmed.to_owned();
            }
        }
    }
    let mut random_bytes = [0_u8; 8];
    rand::rng().fill_bytes(&mut random_bytes);
    let generated = hex::encode(random_bytes);
    if let Some(path) = &sidecar {
        let _ = write_atomic_private(path, generated.as_bytes());
    }
    generated
}

fn write_atomic_private(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut nonce = [0_u8; 6];
    rand::rng().fill_bytes(&mut nonce);
    let tmp = parent.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("state"),
        hex::encode(nonce)
    ));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(content)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)?;
    std::fs::File::open(parent)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attestation::{android::AndroidVerifier, service::AttestationService};
    use crate::data::ratelimit::RateLimiters;
    use crate::integration::{NativeAuthenticator, WebRegistryAdapter};
    use crate::ops::{
        abuse::{AbuseGuard, Policy},
        metrics::Metrics,
        shutdown::Drain,
        tls::StaticCertificateResolver,
    };
    use crate::server::{serve_tcp, Handler, ServeOptions};
    use crate::state::registry::{AccountLimits, EnrollmentPolicy};
    use crate::transport::{
        http2::{Http2Config, Http2Handler},
        session::{
            AuthenticationError, AuthenticationRequest, Authenticator, DeviceProof, Lease,
            LeaseAllocator, LeaseError, LeaseRequest, NoopCleanup, NoopMetrics, NoopUsage,
            PacketQueue, PacketRouter, QueueConfig, RouteError, RouteRequest, RouteSession,
            Services, TUNNEL_PATH,
        },
    };
    use crate::web::{landing::LandingSite, portal::Portal};
    use bytes::Bytes;
    use futures_util::future::BoxFuture;

    struct DummyLeases;
    impl LeaseAllocator for DummyLeases {
        fn acquire(&self, _request: LeaseRequest) -> BoxFuture<'static, Result<Lease, LeaseError>> {
            Box::pin(async {
                Ok(Lease {
                    address: "10.66.0.2".parse().unwrap(),
                    prefix_len: 24,
                    gateway: "10.66.0.1".parse().unwrap(),
                    opaque_id: 1,
                    ipv6: None,
                })
            })
        }
        fn release(&self, _lease: &Lease) {}
    }

    struct DummyRouter;
    impl PacketRouter for DummyRouter {
        fn register(
            &self,
            request: RouteRequest,
        ) -> BoxFuture<'static, Result<RouteSession, RouteError>> {
            Box::pin(async move {
                Ok(RouteSession {
                    downlink: PacketQueue::new(QueueConfig::HTTP2, 0, Arc::new(NoopMetrics)),
                    cancellation: request.parent.child_token(),
                    collapsed_backend: false,
                    cleanup: Arc::new(NoopCleanup),
                })
            })
        }
        fn inject_from_client(
            &self,
            _cancellation: CancellationToken,
            _lease: std::net::Ipv4Addr,
            _packet: Bytes,
        ) -> BoxFuture<'static, Result<(), RouteError>> {
            Box::pin(async { Ok(()) })
        }
        fn inject_validated(
            &self,
            _cancellation: CancellationToken,
            _packet: Bytes,
        ) -> BoxFuture<'static, Result<(), RouteError>> {
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn replica_proxies_enrollment_attestation_and_enforces_global_quota() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = tempfile::tempdir_in(".").unwrap();
        let primary_dir = dir.path().join("primary");
        let replica_dir = dir.path().join("replica");
        std::fs::create_dir_all(&primary_dir).unwrap();
        std::fs::create_dir_all(&replica_dir).unwrap();

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_path = dir.path().join("ca.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
        let resolver = StaticCertificateResolver::open(&cert_path, &key_path).unwrap();
        let tls_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
            resolver.server_config(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
        ));

        // Set up Primary gateway (non-public control plane).
        let client_token = "fed-client-token-0123456789";
        let fed_token = Zeroizing::new("fed-shared-secret-token-0123456789".to_owned());
        let primary_registry = Arc::new(
            ClientRegistry::open(primary_dir.join("clients.json"), client_token)
                .await
                .unwrap(),
        );
        let account_id = primary_registry.list()[0].id.clone();
        primary_registry
            .set_enrollment(&account_id, EnrollmentPolicy::Open, None)
            .await
            .unwrap();
        primary_registry
            .set_limits(
                &account_id,
                AccountLimits {
                    monthly_quota_bytes: Some(1_000),
                    ..AccountLimits::default()
                },
            )
            .await
            .unwrap();

        let primary_usage = Arc::new(usage::Store::in_memory());
        let primary_enforcer = Arc::new(AccountPolicyEnforcer::new(
            primary_registry.clone(),
            primary_usage.clone(),
            Arc::new(RateLimiters::default()),
        ));
        let primary_attestation = Arc::new(AttestationService::new(
            primary_registry.clone(),
            Arc::new(AndroidVerifier::new()),
        ));

        let metrics = Arc::new(Metrics::default());
        let abuse = Arc::new(AbuseGuard::new(
            [Policy {
                burst: 50,
                refill_interval: Duration::from_secs(1),
            }; 4],
            256,
            Duration::from_secs(60),
            metrics.clone(),
        ));
        let primary_services = Arc::new(Services {
            shutdown: CancellationToken::new(),
            authenticator: NativeAuthenticator::with_usage(
                primary_registry.clone(),
                abuse.clone(),
                primary_usage.clone(),
                None,
            ),
            leases: Arc::new(DummyLeases),
            router: Arc::new(DummyRouter),
            usage: Arc::new(NoopUsage),
            metrics: metrics.clone(),
            capacity: Default::default(),
            routing: Default::default(),
        });
        let primary_h2 = Arc::new(
            Http2Handler::new(
                primary_services,
                Http2Config {
                    mtu: 1400,
                    dns: None,
                    keepalive_interval: Duration::from_secs(30),
                    response_queue_chunks: 4,
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let mut primary_portal = Portal::new(
            WebRegistryAdapter::new(primary_registry.clone(), primary_usage.clone()),
            "admin-primary-0123456789",
            "",
            false,
        )
        .unwrap();
        let manifest_signing =
            p256::ecdsa::SigningKey::from_bytes((&[0x77_u8; 32]).into()).unwrap();
        let manifest_pub_b64 =
            porta_wire::manifest::encode_verifying_key(manifest_signing.verifying_key()).unwrap();
        let primary_manifest = Arc::new(
            crate::web::portal::ManifestPublisher::new(
                manifest_signing,
                None,
                vec![porta_wire::manifest::ManifestGateway {
                    url: "https://edge-jp.porta.example".into(),
                    region: "jp-tyo".into(),
                    weight: 120,
                    transport: porta_wire::manifest::ManifestTransport::PreferH2,
                    dial: Vec::new(),
                    thumbprint: String::new(),
                    sni: String::new(),
                    ws_path: "/api/v2/realtime".into(),
                    evasion: Default::default(),
                    ech_config: String::new(),
                }],
                vec!["https://cdn.porta.example/manifest.json".into()],
                vec!["https://9.9.9.9/dns-query".into()],
                Duration::from_secs(3600),
            )
            .unwrap()
            .with_manifest_path("/assets/v2/config.json"),
        );
        primary_portal.set_federation_hub(Some(Arc::new(
            FederationHub::new(fed_token.clone(), primary_registry.clone())
                .with_enforcer(primary_enforcer.clone())
                .with_attestation(primary_attestation.clone())
                .with_manifest(primary_manifest),
        )));
        let drain = Drain::new();
        let primary_handler: Arc<dyn Handler> = Arc::new(
            crate::http_handler::PublicHttpHandler::new(
                None,
                Arc::new(primary_portal),
                Arc::new(LandingSite::new(true)),
                primary_h2,
                false,
                drain.cancellation(),
            )
            .with_attestation(primary_attestation),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let primary_addr = listener.local_addr().unwrap();
        let primary_drain = drain.clone();
        let primary_task = tokio::spawn(async move {
            serve_tcp(
                listener,
                Some(tls_acceptor),
                primary_handler,
                ServeOptions {
                    admission: None,
                    drain: primary_drain,
                    connections: tokio_util::task::TaskTracker::new(),
                    initial_timeout: Duration::from_secs(5),
                    idle_timeout: Duration::from_secs(30),
                },
            )
            .await
        });

        // Set up Replica gateway pointing at Primary.
        let replica_registry = Arc::new(
            ClientRegistry::open_replica(replica_dir.join("clients.json"))
                .await
                .unwrap(),
        );
        let replica_usage = Arc::new(usage::Store::in_memory());
        let fed_status = Arc::new(Mutex::new(FederationStatus::default()));
        let fed_sync = FederationSync::with_options(
            "https://127.0.0.1:1",
            fed_token.clone(),
            Some(&cert_path),
            replica_registry.clone(),
            Some(replica_usage.clone()),
            fed_status,
            FederationEndpointOptions {
                backups: vec!["https://localhost".to_owned()],
                dial_overrides: vec![("localhost".to_owned(), primary_addr)],
                ..Default::default()
            },
        )
        .unwrap();
        let fed_client = fed_sync.client();
        assert_eq!(fed_client.sync().await.unwrap(), 1);
        assert_eq!(fed_client.active_url(), "https://localhost");

        // Keyless replica mirrors primary's pre-signed manifest and serves it
        // (plain + gzip + 304 ETag + inline setup URI) without private keys!
        let mirrored_snap = fed_client
            .mirrored_manifest()
            .get()
            .expect("replica should mirror primary signed manifest");
        assert_eq!(mirrored_snap.manifest_path, "/assets/v2/config.json");
        assert_eq!(mirrored_snap.public_key_b64, manifest_pub_b64);
        // Second sync exercises conditional If-None-Match -> 304 Not Modified.
        assert_eq!(fed_client.sync().await.unwrap(), 1);

        let mut replica_portal = Portal::new(
            WebRegistryAdapter::new(replica_registry.clone(), replica_usage.clone()),
            "admin-replica-0123456789",
            "",
            false,
        )
        .unwrap();
        replica_portal.set_mirrored_manifest(Some(fed_client.mirrored_manifest()), "/v1/manifest");
        replica_portal.set_profile_options(crate::web::portal::PortalProfileOptions {
            manifest_only: true,
            inline_manifest: true,
            ..Default::default()
        });
        let gz_manifest_resp = replica_portal
            .handle(
                &crate::web::session::RequestContext::new("GET", "/assets/v2/config.json")
                    .with_host("edge-jp.porta.example")
                    .with_header("Accept-Encoding", "gzip"),
            )
            .await
            .expect("replica portal should serve mirrored manifest");
        assert_eq!(gz_manifest_resp.status, 200);
        assert_eq!(gz_manifest_resp.header("Content-Encoding"), Some("gzip"));
        assert!(gz_manifest_resp
            .header("CDN-Cache-Control")
            .unwrap_or_default()
            .contains("stale-if-error=86400"));
        let gz_etag = gz_manifest_resp.header("ETag").unwrap().to_owned();
        let decompressed =
            porta_client::manifest::gunzip_manifest_bounded(&gz_manifest_resp.body).unwrap();
        let now_check = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let verified_on_replica = porta_client::manifest::decode_manifest_document(
            &decompressed,
            &manifest_pub_b64,
            None,
            now_check,
            None,
        )
        .unwrap();
        assert_eq!(
            verified_on_replica.gateways[0].url,
            "https://edge-jp.porta.example"
        );
        let not_mod = replica_portal
            .handle(
                &crate::web::session::RequestContext::new("GET", "/assets/v2/config.json")
                    .with_host("edge-jp.porta.example")
                    .with_header("Accept-Encoding", "gzip")
                    .with_header("If-None-Match", &gz_etag),
            )
            .await
            .unwrap();
        assert_eq!(not_mod.status, 304);

        // Direct negotiation check on /federation/v1/state: gzip + SHA-256 ETag + 304 Not Modified.
        let large_raw = format!(
            "{{\"clients\":[{}]}}",
            vec!["{\"id\":\"c-1\",\"name\":\"alice\"}"; 20].join(",")
        )
        .into_bytes();
        let reg_gz = crate::web::portal::negotiated_registry_response(
            &crate::web::session::RequestContext::new("GET", REGISTRY_PATH)
                .with_header("Accept-Encoding", "gzip"),
            large_raw.clone(),
        );
        assert_eq!(reg_gz.status, 200);
        assert_eq!(reg_gz.header("Content-Encoding"), Some("gzip"));
        assert!(reg_gz.body.len() < large_raw.len());
        let reg_etag = reg_gz.header("ETag").unwrap().to_owned();
        assert!(reg_etag.ends_with("-gzip\""));
        let reg_304 = crate::web::portal::negotiated_registry_response(
            &crate::web::session::RequestContext::new("GET", REGISTRY_PATH)
                .with_header("Accept-Encoding", "gzip")
                .with_header("If-None-Match", &reg_etag),
            large_raw,
        );
        assert_eq!(reg_304.status, 304);
        assert!(reg_304.body.is_empty());

        // Cold-restart resilience + replica static export: even when the primary is
        // completely unreachable on reboot, a restarted replica reloads the verified
        // mirrored-manifest.json sidecar from disk and writes --manifest-export-path + .gz!
        let replica_export_path = replica_dir.join("static-cdn").join("manifest.json");
        let offline_client = FederationClient::with_options(
            "https://127.0.0.1:1",
            fed_token,
            Some(&cert_path),
            replica_registry.clone(),
            Some(replica_usage.clone()),
            FederationEndpointOptions {
                backups: Vec::new(),
                dial_overrides: Vec::new(),
                manifest_export_path: Some(replica_export_path.clone()),
            },
        )
        .unwrap();
        let restored_snap = offline_client
            .mirrored_manifest()
            .get()
            .expect("rebooted replica must restore verified mirrored manifest from disk while primary is down");
        assert_eq!(restored_snap.etag, mirrored_snap.etag);
        assert!(replica_export_path.exists());
        assert!(PathBuf::from(format!("{}.gz", replica_export_path.display())).exists());

        let replica_auth = NativeAuthenticator::with_federation_proxy(
            replica_registry.clone(),
            abuse,
            replica_usage.clone(),
            None,
            Some(fed_client.clone()),
        );
        let replica_attestation =
            AttestationService::new(replica_registry.clone(), Arc::new(AndroidVerifier::new()))
                .with_federation_proxy(Some(fed_client.clone()));

        // 1. Brand-new device connects ONLY to Replica -> proxied enrollment succeeds in 1 step!
        let signing_key = p256::ecdsa::SigningKey::from_bytes((&[5_u8; 32]).into()).unwrap();
        let identity =
            porta_client::identity::Identity::from_signing_key(signing_key, "fed-test").unwrap();
        let make_auth_req = || {
            let p = identity.proof(client_token, "POST", TUNNEL_PATH).unwrap();
            AuthenticationRequest {
                bearer_token: client_token.to_owned(),
                proof: DeviceProof {
                    device_id: identity.id.clone(),
                    name: identity.name.clone(),
                    public_key: p.public_key,
                    timestamp: p.timestamp,
                    nonce: p.nonce,
                    signature: p.signature,
                },
                method: http::Method::POST,
                path: TUNNEL_PATH.into(),
                peer: "198.51.100.25:54321".parse().unwrap(),
                standard: false,
                client_version: None,
            }
        };

        let authed = replica_auth.authenticate(make_auth_req()).await.unwrap();
        assert_eq!(authed.identity.account_id, account_id);
        assert_eq!(primary_registry.list()[0].devices.len(), 1);
        let (terminated_tx, terminated_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            authed.cancellation.token().cancelled().await;
            authed.cleanup.close();
            let _ = terminated_tx.send(());
        });

        // 2. Attestation challenge on Replica transparently proxies to Primary!
        let challenge_path = porta_wire::attestation::ATTESTATION_CHALLENGE_PATH;
        let att_proof = identity
            .proof(client_token, "POST", challenge_path)
            .unwrap();
        let challenge_req = RequestContext::new("POST", challenge_path)
            .with_header("Authorization", format!("Bearer {client_token}"))
            .with_header(device_auth::HEADER_CLIENT_ID, &identity.id)
            .with_header(device_auth::HEADER_NAME, &identity.name)
            .with_header(device_auth::HEADER_PUBLIC_KEY, &att_proof.public_key)
            .with_header(device_auth::HEADER_TIMESTAMP, &att_proof.timestamp)
            .with_header(device_auth::HEADER_NONCE, &att_proof.nonce)
            .with_header(device_auth::HEADER_SIGNATURE, &att_proof.signature);
        let challenge_resp = replica_attestation.handle(&challenge_req).await.unwrap();
        assert_eq!(challenge_resp.status, 404);
        let challenge_json: serde_json::Value =
            serde_json::from_slice(&challenge_resp.body).unwrap();
        assert_eq!(
            challenge_json["error"].as_str(),
            Some("this gateway does not verify TPM keys")
        );

        // 3. Global cross-replica quota enforcement: 600B on Primary + 500B on Replica > 1,000B!
        primary_usage
            .begin("", &account_id, &identity.id, "ws", "10.66.0.2", "primary")
            .add_uploaded(600, 1);
        replica_usage
            .begin("", &account_id, &identity.id, "ws", "10.66.0.2", "replica")
            .add_downloaded(500, 1);
        assert_eq!(fed_client.sync().await.unwrap(), 1);
        tokio::time::timeout(Duration::from_secs(1), terminated_rx)
            .await
            .expect("active replica session terminated on global quota block")
            .unwrap();
        assert!(primary_dir.join("federation-usage.json").is_file());
        assert_eq!(
            replica_registry.federated_quota_used(&account_id),
            Some(1_100)
        );

        let quota_err = replica_auth
            .authenticate(make_auth_req())
            .await
            .err()
            .unwrap();
        assert!(
            matches!(
                quota_err,
                AuthenticationError::Forbidden(
                    crate::transport::session::DenialReason::QuotaExceeded
                )
            ),
            "expected quota-exceeded, got {quota_err:?}"
        );

        // 4. Replica with --federation-proxy-enrollment proxies self-service device
        // forget cleanly to the primary and immediately mirrors the updated state.
        primary_registry
            .set_limits(&account_id, AccountLimits::default())
            .await
            .unwrap();
        primary_registry.set_quota_blocked(&account_id, false).await;
        assert_eq!(fed_client.sync().await.unwrap(), 1);
        let mut replica_portal = Portal::new(
            WebRegistryAdapter::new(replica_registry.clone(), replica_usage.clone()),
            "replica-admin-token-0123456789abcdef",
            "",
            false,
        )
        .unwrap();
        replica_portal.set_federation_proxy(Some(fed_client.clone()));
        let sign_in = replica_portal
            .handle(
                &RequestContext::new("POST", "/access")
                    .with_host("replica.example")
                    .with_header("Origin", "https://replica.example")
                    .with_body(format!("token={client_token}").into_bytes()),
            )
            .await
            .unwrap();
        assert_eq!(sign_in.status, 303);
        let cookie = sign_in
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("Set-Cookie"))
            .unwrap()
            .1
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let acct = replica_portal
            .handle(
                &RequestContext::new("GET", "/portal/api/account")
                    .with_host("replica.example")
                    .with_header("Cookie", &cookie),
            )
            .await
            .unwrap();
        assert_eq!(acct.status, 200);
        let acct_json: serde_json::Value = serde_json::from_slice(&acct.body).unwrap();
        assert_eq!(acct_json["read_only"], true);
        assert_eq!(acct_json["can_forget_devices"], true);
        assert_eq!(acct_json["device_count"], 1);

        let del = replica_portal
            .handle(
                &RequestContext::new("DELETE", format!("/portal/api/devices/{}", identity.id))
                    .with_host("replica.example")
                    .with_header("Origin", "https://replica.example")
                    .with_header("Cookie", &cookie),
            )
            .await
            .unwrap();
        assert_eq!(del.status, 200);
        assert_eq!(
            primary_registry
                .list_with_usage(&primary_usage.snapshot())
                .into_iter()
                .find(|c| c.id == account_id)
                .unwrap()
                .device_count,
            0
        );
        assert_eq!(
            replica_registry
                .list_with_usage(&replica_usage.snapshot())
                .into_iter()
                .find(|c| c.id == account_id)
                .unwrap()
                .device_count,
            0
        );

        drain.stop();
        let _ = tokio::time::timeout(Duration::from_secs(2), primary_task).await;
        replica_registry.close().await.unwrap();
        primary_registry.close().await.unwrap();
    }

    #[tokio::test]
    async fn federation_hub_scales_and_drains_remote_replica_manifest_weights() {
        let dir = tempfile::tempdir_in(".").unwrap();
        let registry = Arc::new(
            ClientRegistry::open(
                &dir.path().join("clients.json"),
                "bootstrap-token-unused-123456",
            )
            .await
            .unwrap(),
        );
        let hub = Arc::new(FederationHub::new(
            Zeroizing::new("fed-secret-token-0123456789abcdef0123456789".to_owned()),
            registry.clone(),
        ));

        let key = p256::ecdsa::SigningKey::from_bytes((&[0x41_u8; 32]).into()).unwrap();
        let pub_b64 = porta_wire::manifest::encode_verifying_key(key.verifying_key()).unwrap();
        let hk = crate::config::parse_manifest_gateway_spec(
            "https://hk1.porta.example:443;region=hk;weight=200;transport=prefer-h2",
        )
        .unwrap();
        let jp = crate::config::parse_manifest_gateway_spec(
            "https://jp1.porta.example:443;region=jp;weight=200;transport=auto",
        )
        .unwrap();
        let sg = crate::config::parse_manifest_gateway_spec(
            "https://sg1.porta.example:443;region=sg;weight=200;transport=auto",
        )
        .unwrap();

        let hub_for_manifest = hub.clone();
        let publisher = crate::web::portal::ManifestPublisher::new(
            key,
            None,
            vec![hk, jp, sg],
            Vec::new(),
            Vec::new(),
            Duration::from_secs(3600),
        )
        .unwrap()
        .with_local_load(
            Some("https://hk1.porta.example".into()),
            Arc::new(crate::web::portal::LocalNodeLoad::default),
        )
        .with_peer_loads(Arc::new(move || hub_for_manifest.peer_loads()));

        let now_unix = 1_700_010_000_u64;
        // 1. Cold-boot primary before replicas check in preserves static weights (200/200/200).
        let cold = porta_client::manifest::decode_manifest_document(
            publisher.render(None, now_unix).unwrap().as_bytes(),
            &pub_b64,
            None,
            now_unix as i64,
            None,
        )
        .unwrap();
        assert_eq!(
            cold.gateways.iter().map(|g| g.weight).collect::<Vec<_>>(),
            vec![200, 200, 200]
        );

        // 2. JP reports 85/100 active tunnels (~100 weight); SG reports 100% monthly cap (0 weight).
        let t0 = Instant::now();
        hub.record_replica_node(
            "replica-jp-00000001",
            ReplicaNodeTelemetry {
                origin: "https://jp1.porta.example:443".into(),
                active_tunnels: 85,
                max_tunnels: Some(100),
                monthly_bytes: 0,
                max_monthly_bytes: None,
                healthy: true,
            },
            t0,
        );
        hub.record_replica_node(
            "replica-sg-00000002",
            ReplicaNodeTelemetry {
                origin: "https://sg1.porta.example".into(),
                active_tunnels: 10,
                max_tunnels: Some(100),
                monthly_bytes: 1_000_000_000,
                max_monthly_bytes: Some(1_000_000_000),
                healthy: true,
            },
            t0,
        );
        assert_eq!(hub.tracked_replica_count(), 2);
        assert_eq!(hub.stale_replica_count_at(t0), 0);

        let live = porta_client::manifest::decode_manifest_document(
            publisher.render(None, now_unix + 1).unwrap().as_bytes(),
            &pub_b64,
            None,
            (now_unix + 1) as i64,
            None,
        )
        .unwrap();
        assert_eq!(live.gateways[0].weight, 200);
        assert_eq!(live.gateways[1].weight, 100);
        assert_eq!(live.gateways[2].weight, 0);

        // 3. After >90s without heartbeat from JP, peer_loads_at marks JP unhealthy (weight = 0).
        let stale_loads =
            hub.peer_loads_at(t0 + REPLICA_TELEMETRY_STALE_AFTER + Duration::from_secs(1));
        assert!(
            !stale_loads
                .get("https://jp1.porta.example")
                .unwrap()
                .healthy
        );
        assert_eq!(
            hub.stale_replica_count_at(t0 + REPLICA_TELEMETRY_STALE_AFTER + Duration::from_secs(1)),
            2
        );

        // 4. Multi-replica Anycast pool sharing one origin aggregates healthy capacity.
        hub.record_replica_node(
            "replica-jp-00000001",
            ReplicaNodeTelemetry {
                origin: "https://jp1.porta.example".into(),
                active_tunnels: 90,
                max_tunnels: Some(100),
                monthly_bytes: 0,
                max_monthly_bytes: None,
                healthy: true,
            },
            t0 + Duration::from_secs(10),
        );
        hub.record_replica_node(
            "replica-jp-00000003",
            ReplicaNodeTelemetry {
                origin: "https://jp1.porta.example".into(),
                active_tunnels: 10,
                max_tunnels: Some(100),
                monthly_bytes: 0,
                max_monthly_bytes: None,
                healthy: true,
            },
            t0 + Duration::from_secs(10),
        );
        let anycast_loads = hub.peer_loads_at(t0 + Duration::from_secs(15));
        let jp_pool = anycast_loads.get("https://jp1.porta.example").unwrap();
        assert!(jp_pool.healthy);
        assert_eq!(jp_pool.active_tunnels, 100);
        assert_eq!(jp_pool.max_tunnels, Some(200));

        registry.close().await.unwrap();
    }

    #[tokio::test]
    async fn replica_enforces_combined_global_and_unsynced_local_quota_without_double_counting() {
        let dir = tempfile::tempdir().unwrap();
        let primary_registry = Arc::new(
            ClientRegistry::open(
                dir.path().join("primary/clients.json"),
                "0123456789abcdef0123456789abcdef",
            )
            .await
            .unwrap(),
        );
        let primary_usage = Arc::new(usage::Store::in_memory());
        let primary_enforcer = Arc::new(AccountPolicyEnforcer::new(
            primary_registry.clone(),
            primary_usage.clone(),
            Arc::new(crate::data::ratelimit::RateLimiters::default()),
        ));

        let replica_registry = Arc::new(
            ClientRegistry::open_replica(dir.path().join("replica/clients.json"))
                .await
                .unwrap(),
        );
        let replica_usage = Arc::new(usage::Store::in_memory());
        let replica_enforcer = Arc::new(AccountPolicyEnforcer::new(
            replica_registry.clone(),
            replica_usage.clone(),
            Arc::new(crate::data::ratelimit::RateLimiters::default()),
        ));

        let (summary, client_token) = primary_registry.create("traveler", 4).await.unwrap();
        let account_id = summary.id.clone();
        primary_registry
            .set_limits(
                &account_id,
                crate::state::registry::AccountLimits {
                    expires_at: None,
                    monthly_quota_bytes: Some(1_000),
                    rate_limit_kbps: None,
                },
            )
            .await
            .unwrap();

        let now = OffsetDateTime::now_utc();
        // Start the monthly quota period from 0, then record 750B on Primary.
        primary_enforcer.enforce(now).await;
        primary_usage
            .begin("p1", &account_id, "dev-1", "h2", "10.66.0.2", "")
            .add_uploaded(750, 1);
        primary_enforcer.enforce(now).await;

        let local_map = HashMap::new();
        replica_registry
            .replace_from_primary_with_usage(
                primary_registry.export(),
                Some(&local_map),
                Some(&local_map),
            )
            .await
            .unwrap();
        // Unenrolled logical devices must enroll on the primary, not on a replica.
        assert!(matches!(
            replica_registry
                .authenticate_proxy_session(&client_token)
                .await,
            Err(crate::state::registry::RegistryError::EnrollOnPrimary)
        ));

        // Enroll the logical proxy device on the primary, then replicate.
        primary_registry
            .authenticate_proxy_session(&client_token)
            .await
            .unwrap();
        replica_registry
            .replace_from_primary_with_usage(
                primary_registry.export(),
                Some(&local_map),
                Some(&local_map),
            )
            .await
            .unwrap();

        // Initial connect status reflects the primary's 750B global total.
        assert_eq!(
            crate::integration::account_status(
                &replica_registry,
                Some(&replica_usage),
                &account_id
            )
            .quota_used_bytes,
            Some(750)
        );
        assert!(replica_registry
            .authenticate_proxy_session(&client_token)
            .await
            .is_ok());

        // Before the next 15s federation sync (or while Primary is unreachable),
        // client transfers 300B on the replica: 750 + 300 = 1,050 >= 1,000!
        replica_usage
            .begin("r1", &account_id, "dev-1", "h2", "10.66.0.3", "")
            .add_downloaded(300, 1);

        // X-Porta-Quota-Used-Bytes and admin summary reflect combined 1,050B.
        assert_eq!(
            crate::integration::account_status(
                &replica_registry,
                Some(&replica_usage),
                &account_id
            )
            .quota_used_bytes,
            Some(1_050)
        );
        assert_eq!(
            replica_registry
                .list_with_usage(&replica_usage.snapshot())
                .into_iter()
                .find(|c| c.id == account_id)
                .unwrap()
                .quota_used_bytes,
            Some(1_050)
        );

        // Replica's local 5s enforcer immediately blocks the account without
        // waiting for Primary!
        replica_enforcer.enforce(now).await;
        assert!(matches!(
            replica_registry
                .authenticate_proxy_session(&client_token)
                .await,
            Err(RegistryError::QuotaExceeded)
        ));

        // When replica usage (300B) later syncs to Primary, total remains 1,050B
        // (zero double-counting!).
        let mut pushed = HashMap::new();
        pushed.insert(account_id.clone(), 300_u64);
        primary_registry.record_replica_usage("replica-test", pushed.clone());
        primary_enforcer.enforce(now).await;
        replica_registry
            .replace_from_primary_with_usage(
                primary_registry.export(),
                Some(&pushed),
                Some(&pushed),
            )
            .await
            .unwrap();
        assert_eq!(
            crate::integration::account_status(
                &replica_registry,
                Some(&replica_usage),
                &account_id
            )
            .quota_used_bytes,
            Some(1_050)
        );

        // If the UTC month rolls over before Primary has synced the new month,
        // the replica unblocks the account for the new period immediately.
        let next_month = now + time::Duration::days(32);
        replica_enforcer.enforce(next_month).await;
        assert!(replica_registry
            .authenticate_proxy_session(&client_token)
            .await
            .is_ok());

        replica_registry.close().await.unwrap();
        primary_registry.close().await.unwrap();
    }
}
