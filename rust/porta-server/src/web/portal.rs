use super::admin::{
    json_response, AdminActor, AdminService, ClientRegistry, RegistryError, ADMIN_SCRIPT,
    ADMIN_SCRIPT_PATH, WEB_PREFS_SCRIPT, WEB_PREFS_SCRIPT_PATH,
};
use super::downloads::{
    download_content_type, open_download_file, DownloadService, CLIENT_DOWNLOAD_PREFIX,
};
use super::landing::set_crawler_policy;
use super::oidc::{OidcClient, OidcIdentity, SignInPurpose};
use super::session::{
    constant_time_eq, expired_oidc_binding_cookie, expired_session_cookie, form_urlencode,
    hash_token, html_escape, oidc_binding_cookie, parse_form, unix_time_now, CredentialCipher,
    PortalRole, PortalSession, RequestContext, Response, SessionStore, OIDC_BINDING_COOKIE_NAME,
    PORTAL_COOKIE_NAME, PORTAL_DOWNLOAD_SESSION_TTL_SECS, PORTAL_SESSION_TTL_SECS,
};
use crate::ops::abuse::{AbuseGuard, Surface};
use crate::ops::audit::{Actor, AuditEvent, AuditLog};
use crate::state::admins::{AdminError, AdminStore};
use crate::state::sso_users::{email_domain, SsoUser, SsoUsers};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use rand::TryRng;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::io::Read;
use std::net::IpAddr;
use std::sync::Arc;
use zeroize::Zeroizing;

pub const DOWNLOAD_TICKET_TTL_SECS: u64 = 10 * 60;
pub const CLIENT_ACCESS_ERROR: &str =
    "This access link is invalid or no longer authorized. Ask your administrator for a new link.";
pub const PORTAL_JOIN_SCRIPT_PATH: &str = "/assets/portal-join.js";
pub const PORTAL_CLIENT_SCRIPT_PATH: &str = "/assets/portal-client.js";
const ACCESS_DENIED: &str = "Access could not be verified.";
const SSO_TOKEN_PURPOSE: &str = "sso-user-token-v1";

const PORTAL_ACCESS_HTML: &str = include_str!("../../assets/portal-access.html");
const ADMIN_SIGN_IN_HTML: &str = include_str!("../../assets/admin-sign-in.html");
const PORTAL_DOWNLOADS_HTML: &str = include_str!("../../assets/portal-downloads.html");
const PORTAL_JOIN_HTML: &str = include_str!("../../assets/portal-join.html");
const PORTAL_JOIN_SCRIPT: &str = include_str!("../../assets/portal-join.js");
const PORTAL_CLIENT_SETUP_HTML: &str = include_str!("../../assets/portal-client-setup.html");
const PORTAL_CLIENT_SCRIPT: &str = include_str!("../../assets/portal-client.js");

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientAccessInput {
    pub origin: String,
    pub token: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientAccessClaim {
    pub client_id: String,
    pub token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

/// Strictly download-only portal ticket minted by `POST /v1/portal-ticket`.
/// Never embeds the plaintext access token and redeems only into a
/// `PortalRole::DownloadsOnly` session limited to `/portal/downloads` and
/// `/download/*`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DownloadAccessClaim {
    pub client_id: String,
    pub client_name: String,
    pub token_hash: String,
    pub expires_at: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileQrInput {
    pub name: String,
    pub server: String,
    pub token: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DownloadProfile {
    pub server: String,
    pub token: String,
    pub qr_code: String,
    pub notice: String,
    pub setup_uri: String,
}

pub struct Portal {
    registry: Arc<dyn ClientRegistry>,
    admin: AdminService,
    admin_token: Zeroizing<String>,
    downloads_directory: String,
    downloads: DownloadService,
    trusted_proxies: crate::config::TrustedProxies,
    download_ticket_key: Zeroizing<[u8; 32]>,
    token_cipher: CredentialCipher,
    sessions: SessionStore,
    abuse: Option<Arc<AbuseGuard>>,
    admins: Option<Arc<AdminStore>>,
    audit: Option<Arc<AuditLog>>,
    oidc: Option<Arc<OidcClient>>,
    user_sign_in: Option<UserSso>,
    federation: Option<FederationSource>,
    federation_hub: Option<Arc<crate::ops::federation::FederationHub>>,
    federation_proxy: Option<crate::ops::federation::FederationClient>,
    download_base_url: Option<String>,
    manifest: Option<Arc<ManifestPublisher>>,
    mirrored_manifest: Option<(crate::ops::federation::MirroredManifest, String)>,
    metrics: Option<Arc<crate::ops::metrics::Metrics>>,
    alerts: Option<crate::ops::alerts::AlertDispatcher>,
    profile_options: PortalProfileOptions,
    camouflage: bool,
    public_portal_disabled: bool,
}

/// Extra single-profile / GFW-resilience fields embedded into `porta://profile`
/// setup URIs and QR codes rendered on `/portal/downloads`.
#[derive(Clone, Debug, Default)]
pub struct PortalProfileOptions {
    pub backup_servers: Vec<String>,
    pub transport: Option<String>,
    pub doh_urls: Vec<String>,
    pub relays: Vec<String>,
    pub manifest_only: bool,
    pub inline_manifest: bool,
    pub bypass_china: bool,
    pub exclude_routes: Vec<String>,
    pub ws_path: Option<String>,
    pub tls_sni: Option<String>,
    pub thumbprint: Option<String>,
    pub evasion: porta_wire::evasion::EvasionConfig,
    pub ech_config: Option<String>,
}

/// Live capacity, monthly transfer budget, and cascade-relay health snapshot
/// used by [`ManifestPublisher`] to scale down or drain (`weight = 0`) this
/// gateway in `GET /v1/manifest` before clients encounter `503 server-overloaded`
/// or cloud bandwidth overage bills.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalNodeLoad {
    pub active_tunnels: usize,
    pub max_tunnels: Option<usize>,
    pub monthly_bytes: u64,
    pub max_monthly_bytes: Option<u64>,
    /// `false` when this node requires an `--upstream` relay that is currently
    /// disconnected or replica sync is not yet ready.
    pub healthy: bool,
}

impl Default for LocalNodeLoad {
    fn default() -> Self {
        Self {
            active_tunnels: 0,
            max_tunnels: None,
            monthly_bytes: 0,
            max_monthly_bytes: None,
            healthy: true,
        }
    }
}

pub type LocalNodeLoadProvider = Arc<dyn Fn() -> LocalNodeLoad + Send + Sync>;
pub type PeerNodeLoadProvider =
    Arc<dyn Fn() -> std::collections::HashMap<String, LocalNodeLoad> + Send + Sync>;

pub fn scale_gateway_weight(base_weight: u16, load: LocalNodeLoad) -> u16 {
    if !load.healthy || base_weight == 0 {
        return 0;
    }
    let tunnel_weight = match load.max_tunnels.filter(|&m| m > 0) {
        None => base_weight,
        Some(max) if load.active_tunnels >= max => return 0,
        Some(max) if load.active_tunnels.saturating_mul(10) > max.saturating_mul(7) => {
            // Begin smoothly shifting new clients to sibling gateways above 70% load.
            let remaining = load.active_tunnels.abs_diff(max) as u64;
            let window = (max.saturating_mul(3)).div_ceil(10).max(1) as u64;
            ((u64::from(base_weight).saturating_mul(remaining)) / window)
                .clamp(1, u64::from(base_weight)) as u16
        }
        Some(_) => base_weight,
    };
    let bandwidth_weight = match load.max_monthly_bytes.filter(|&m| m > 0) {
        None => base_weight,
        Some(max_bytes) if load.monthly_bytes >= max_bytes => return 0,
        Some(max_bytes) if u128::from(load.monthly_bytes) * 10 > u128::from(max_bytes) * 8 => {
            // Drain smoothly between 80% and 100% of the monthly transfer cap.
            let remaining = u128::from(max_bytes - load.monthly_bytes);
            let window = (u128::from(max_bytes) * 2).div_ceil(10).max(1);
            ((u128::from(base_weight) * remaining) / window).clamp(1, u128::from(base_weight))
                as u16
        }
        Some(_) => base_weight,
    };
    tunnel_weight.min(bandwidth_weight)
}

const MANIFEST_SNAPSHOT_TTL_SECS: u64 = 30;

struct CachedManifestSnapshot {
    fallback_origin: Option<String>,
    gateways: Vec<porta_wire::manifest::ManifestGateway>,
    rendered_at_unix: u64,
    document: String,
    etag: String,
    gzip_document: Vec<u8>,
    gzip_etag: String,
}

pub(crate) fn manifest_etag(document: &str) -> String {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(document.as_bytes());
    format!("\"{}\"", hex::encode(&digest[..16]))
}

pub(crate) fn manifest_gzip_etag(document: &str) -> String {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(document.as_bytes());
    format!("\"{}-gzip\"", hex::encode(&digest[..16]))
}

pub(crate) fn negotiated_registry_response(
    request: &RequestContext,
    raw_json: Vec<u8>,
) -> Response {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(&raw_json);
    let digest_hex = hex::encode(&digest[..16]);
    let accepts_gzip = accept_encoding_allows_gzip(request.header("accept-encoding"));
    let compressed = if accepts_gzip && raw_json.len() >= 256 {
        porta_client::manifest::gzip_compress_manifest(&raw_json)
            .ok()
            .filter(|gz| !gz.is_empty() && gz.len() < raw_json.len())
    } else {
        None
    };
    let (body, etag, is_gzip) = match compressed {
        Some(gz) => (gz, format!("\"{digest_hex}-gzip\""), true),
        None => (raw_json, format!("\"{digest_hex}\""), false),
    };
    let not_modified = request
        .header("if-none-match")
        .is_some_and(|inm| if_none_match_matches(inm, &etag));
    let mut response = if not_modified {
        Response::new(304)
    } else {
        Response::json(200, body)
    };
    if !not_modified && is_gzip {
        response.set_header("Content-Encoding", "gzip");
    }
    response.set_header("Cache-Control", "no-store");
    response.set_header("Vary", "Accept-Encoding");
    response.set_header("ETag", etag);
    response
}

fn accept_encoding_allows_gzip(header_value: Option<&str>) -> bool {
    let Some(raw) = header_value else {
        return false;
    };
    for part in raw.split(',') {
        let mut segments = part.split(';');
        let Some(coding) = segments.next().map(str::trim) else {
            continue;
        };
        if !coding.eq_ignore_ascii_case("gzip") && !coding.eq_ignore_ascii_case("x-gzip") {
            continue;
        }
        let mut allowed = true;
        for param in segments {
            let trimmed = param.trim();
            if let Some(qval) = trimmed
                .strip_prefix("q=")
                .or_else(|| trimmed.strip_prefix("Q="))
            {
                if qval.trim().parse::<f32>().is_ok_and(|q| q <= 0.0) {
                    allowed = false;
                }
            }
        }
        if allowed {
            return true;
        }
    }
    false
}

pub(crate) fn atomic_export_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    let mut nonce = [0_u8; 6];
    let _ = rand::rngs::SysRng.try_fill_bytes(&mut nonce);
    let file_name = path
        .file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_else(|| "manifest.json".to_owned());
    let temp = path.with_file_name(format!(".{file_name}.tmp-{}", hex::encode(nonce)));
    let res = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o644);
        }
        let mut file = opts.open(&temp)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
        }
        std::io::Write::write_all(&mut file, bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    res
}

pub(crate) fn if_none_match_matches(header_value: &str, etag: &str) -> bool {
    let target = etag.trim().strip_prefix("W/").unwrap_or(etag.trim());
    for candidate in header_value.split(',') {
        let trimmed = candidate.trim();
        if trimmed == "*" {
            return true;
        }
        let normalized = trimmed.strip_prefix("W/").unwrap_or(trimmed).trim();
        if !normalized.is_empty() && normalized == target {
            return true;
        }
    }
    false
}

/// Signs (and optionally AES-256-GCM encrypts) dynamic gateway manifests at
/// `GET /v1/manifest` (or a configured stealth `--manifest-path`).
pub struct ManifestPublisher {
    signing_key: p256::ecdsa::SigningKey,
    extra_signing_keys: Vec<p256::ecdsa::SigningKey>,
    public_key_b64: String,
    secret: Option<Zeroizing<String>>,
    gateways: Vec<porta_wire::manifest::ManifestGateway>,
    bootstrap_urls: Vec<String>,
    doh_urls: Vec<String>,
    ttl_seconds: u64,
    last_sequence: std::sync::atomic::AtomicU64,
    self_origin: Option<String>,
    manifest_path: String,
    default_ws_path: String,
    local_load: Option<LocalNodeLoadProvider>,
    peer_loads: Option<PeerNodeLoadProvider>,
    export_path: Option<std::path::PathBuf>,
    render_lock: parking_lot::Mutex<()>,
    snapshot_cache: parking_lot::Mutex<Option<CachedManifestSnapshot>>,
}

impl ManifestPublisher {
    pub fn new(
        signing_key: p256::ecdsa::SigningKey,
        secret: Option<Zeroizing<String>>,
        gateways: Vec<porta_wire::manifest::ManifestGateway>,
        bootstrap_urls: Vec<String>,
        doh_urls: Vec<String>,
        ttl: std::time::Duration,
    ) -> Result<Self, String> {
        let public_key_b64 =
            porta_wire::manifest::encode_verifying_key(signing_key.verifying_key())
                .map_err(|err| err.to_string())?;
        Ok(Self {
            signing_key,
            extra_signing_keys: Vec::new(),
            public_key_b64,
            secret: secret.filter(|s| !s.is_empty()),
            gateways,
            bootstrap_urls,
            doh_urls,
            ttl_seconds: ttl.as_secs().max(60),
            last_sequence: std::sync::atomic::AtomicU64::new(0),
            self_origin: None,
            manifest_path: porta_wire::manifest::MANIFEST_PATH.to_owned(),
            default_ws_path: String::new(),
            local_load: None,
            peer_loads: None,
            export_path: None,
            render_lock: parking_lot::Mutex::new(()),
            snapshot_cache: parking_lot::Mutex::new(None),
        })
    }

    /// Atomically exports every freshly rendered manifest snapshot (and a
    /// pre-compressed `<path>.gz` sibling) to local disk for zero-egress R2/S3/CDN sync.
    pub fn with_export_path(mut self, export_path: Option<std::path::PathBuf>) -> Self {
        self.export_path = export_path.filter(|p| !p.as_os_str().is_empty());
        if let Some(path) = &self.export_path {
            let seq_path = std::path::PathBuf::from(format!("{}.seq", path.display()));
            if let Ok(raw) = std::fs::read_to_string(&seq_path) {
                if let Ok(saved_seq) = raw.trim().parse::<u64>() {
                    self.last_sequence
                        .fetch_max(saved_seq, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
        self
    }

    pub fn export_path(&self) -> Option<&std::path::Path> {
        self.export_path.as_deref()
    }

    pub fn with_manifest_path(mut self, manifest_path: impl Into<String>) -> Self {
        let manifest_path = manifest_path.into();
        let trimmed = manifest_path.trim();
        if !trimmed.is_empty() && porta_wire::manifest::valid_ws_path(trimmed) {
            self.manifest_path = trimmed.to_owned();
        }
        self
    }

    pub fn manifest_path(&self) -> &str {
        &self.manifest_path
    }

    pub fn with_default_ws_path(mut self, ws_path: impl Into<String>) -> Self {
        let ws_path = ws_path.into();
        if ws_path != porta_wire::ws::WS_TUNNEL_PATH {
            self.default_ws_path = ws_path;
        } else {
            self.default_ws_path.clear();
        }
        self
    }

    /// Attaches secondary P-256 signing keys for zero-downtime key rotation and
    /// exports all active public keys in portal `manifest_key` URIs.
    pub fn with_extra_signing_keys(
        mut self,
        extra_keys: Vec<p256::ecdsa::SigningKey>,
    ) -> Result<Self, String> {
        let mut pub_keys =
            vec![
                porta_wire::manifest::encode_verifying_key(self.signing_key.verifying_key())
                    .map_err(|err| err.to_string())?,
            ];
        let mut deduped = Vec::new();
        for key in extra_keys {
            let encoded = porta_wire::manifest::encode_verifying_key(key.verifying_key())
                .map_err(|err| err.to_string())?;
            if !pub_keys.contains(&encoded) {
                pub_keys.push(encoded);
                deduped.push(key);
            }
        }
        self.extra_signing_keys = deduped;
        self.public_key_b64 = pub_keys.join(",");
        Ok(self)
    }

    /// Dynamically scales or drains (`weight = 0`) this gateway's advertised
    /// weight in `GET /v1/manifest` based on live `--max-tunnels` utilization
    /// and `--upstream` relay health.
    pub fn with_local_load(
        mut self,
        self_origin: Option<String>,
        provider: LocalNodeLoadProvider,
    ) -> Self {
        self.self_origin = self_origin.and_then(|o| client_access_origin(&o).ok());
        self.local_load = Some(provider);
        self
    }

    /// Dynamically scales or drains (`weight = 0`) remote country replica
    /// gateways in `GET /v1/manifest` using live telemetry pushed via
    /// `/federation/v1/usage`.
    pub fn with_peer_loads(mut self, provider: PeerNodeLoadProvider) -> Self {
        self.peer_loads = Some(provider);
        self
    }

    pub fn public_key_base64(&self) -> &str {
        &self.public_key_b64
    }

    pub fn self_origin(&self) -> Option<&str> {
        self.self_origin.as_deref()
    }

    pub fn bootstrap_urls(&self) -> &[String] {
        &self.bootstrap_urls
    }

    pub fn render(&self, fallback_origin: Option<&str>, now_unix: u64) -> Result<String, String> {
        self.render_with_etag(fallback_origin, now_unix)
            .map(|(doc, _)| doc)
    }

    pub fn render_with_etag(
        &self,
        fallback_origin: Option<&str>,
        now_unix: u64,
    ) -> Result<(String, String), String> {
        let effective_fallback = self.self_origin.as_deref().or(fallback_origin);
        let mut gateways = if !self.gateways.is_empty() {
            self.gateways.clone()
        } else if let Some(origin) = effective_fallback {
            vec![porta_wire::manifest::ManifestGateway {
                url: origin.to_owned(),
                region: String::new(),
                weight: 100,
                transport: porta_wire::manifest::ManifestTransport::Auto,
                dial: Vec::new(),
                thumbprint: String::new(),
                sni: String::new(),
                ws_path: self.default_ws_path.clone(),
                evasion: porta_wire::evasion::EvasionConfig::default(),
                ech_config: String::new(),
            }]
        } else {
            return Err("no manifest gateways configured".into());
        };
        let peer_loads = self.peer_loads.as_ref().map(|provider| provider());
        let local_load = self.local_load.as_ref().map(|provider| provider());
        let fallback_norm = effective_fallback.and_then(|o| client_access_origin(o).ok());
        if local_load.is_some() || peer_loads.is_some() {
            for gw in &mut gateways {
                let gw_origin = client_access_origin(&gw.url).ok();
                let matches_self = gw_origin.is_some()
                    && (gw_origin == self.self_origin || gw_origin == fallback_norm);
                if matches_self {
                    if let Some(load) = local_load {
                        gw.weight = scale_gateway_weight(gw.weight, load);
                    }
                } else if let (Some(peers), Some(origin)) = (&peer_loads, gw_origin.as_deref()) {
                    if let Some(&peer_load) = peers.get(origin) {
                        gw.weight = scale_gateway_weight(gw.weight, peer_load);
                    }
                }
            }
        }
        let max_snapshot_age = MANIFEST_SNAPSHOT_TTL_SECS.min(self.ttl_seconds / 2).max(1);
        {
            let guard = self.snapshot_cache.lock();
            if let Some(snap) = guard.as_ref() {
                if snap.fallback_origin == fallback_norm
                    && snap.gateways == gateways
                    && now_unix >= snap.rendered_at_unix
                    && now_unix.saturating_sub(snap.rendered_at_unix) < max_snapshot_age
                {
                    return Ok((snap.document.clone(), snap.etag.clone()));
                }
            }
        }
        let _render_guard = self.render_lock.lock();
        {
            let guard = self.snapshot_cache.lock();
            if let Some(snap) = guard.as_ref() {
                if snap.fallback_origin == fallback_norm
                    && snap.gateways == gateways
                    && now_unix >= snap.rendered_at_unix
                    && now_unix.saturating_sub(snap.rendered_at_unix) < max_snapshot_age
                {
                    return Ok((snap.document.clone(), snap.etag.clone()));
                }
            }
        }
        let snap = self.build_and_store_snapshot(fallback_norm, gateways, now_unix)?;
        Ok((snap.document, snap.etag))
    }

    /// Renders and negotiates an optional `gzip` representation, returning
    /// `(body_bytes, negotiated_etag, is_gzip)`.
    pub fn render_negotiated(
        &self,
        fallback_origin: Option<&str>,
        now_unix: u64,
        accepts_gzip: bool,
    ) -> Result<(Vec<u8>, String, bool), String> {
        let (doc, etag) = self.render_with_etag(fallback_origin, now_unix)?;
        if accepts_gzip {
            let guard = self.snapshot_cache.lock();
            if let Some(snap) = guard.as_ref() {
                if snap.etag == etag
                    && !snap.gzip_document.is_empty()
                    && snap.gzip_document.len() < snap.document.len()
                {
                    return Ok((snap.gzip_document.clone(), snap.gzip_etag.clone(), true));
                }
            }
        }
        Ok((doc.into_bytes(), etag, false))
    }

    /// Refreshes and writes the exported static manifest files (`<path>` and
    /// `<path>.gz`) when `--manifest-export-path` is configured.
    pub fn export_now(&self, now_unix: u64) -> Result<(), String> {
        if self.export_path.is_none() {
            return Ok(());
        }
        let fallback = self.self_origin.clone();
        let _ = self.render_with_etag(fallback.as_deref(), now_unix)?;
        Ok(())
    }

    fn build_and_store_snapshot(
        &self,
        fallback_norm: Option<String>,
        gateways: Vec<porta_wire::manifest::ManifestGateway>,
        now_unix: u64,
    ) -> Result<CachedManifestSnapshot, String> {
        let mut sequence = now_unix.max(1);
        let prev = self
            .last_sequence
            .load(std::sync::atomic::Ordering::Relaxed);
        if sequence <= prev {
            sequence = prev.saturating_add(1);
        }
        self.last_sequence
            .fetch_max(sequence, std::sync::atomic::Ordering::Relaxed);
        let issued_at = now_unix as i64;
        let expires_at = issued_at.saturating_add(self.ttl_seconds as i64);
        let manifest = porta_wire::manifest::Manifest {
            version: porta_wire::manifest::MANIFEST_VERSION,
            sequence,
            issued_at,
            expires_at,
            gateways: gateways.clone(),
            bootstrap_urls: self.bootstrap_urls.clone(),
            doh_urls: self.doh_urls.clone(),
        };
        manifest
            .validate(issued_at, None)
            .map_err(|err| err.to_string())?;
        let document = porta_client::manifest::encode_manifest_document_with_extra_keys(
            &manifest,
            &self.signing_key,
            &self.extra_signing_keys,
            self.secret.as_ref().map(|s| s.as_bytes()),
        )
        .map_err(|err| err.to_string())?;
        let etag = manifest_etag(&document);
        let gzip_document =
            porta_client::manifest::gzip_compress_manifest(document.as_bytes()).unwrap_or_default();
        let gzip_etag = manifest_gzip_etag(&document);
        // Never export a request-derived Host origin when neither explicit
        // `--manifest-gateway` entries nor `--public-origin` (`self_origin`) are set.
        if (!self.gateways.is_empty() || self.self_origin.is_some()) && self.export_path.is_some() {
            if let Some(export_path) = &self.export_path {
                if let Err(error) = atomic_export_file(export_path, document.as_bytes()) {
                    tracing::warn!(
                        path = %export_path.display(),
                        %error,
                        "could not export signed manifest file"
                    );
                } else {
                    let seq_path =
                        std::path::PathBuf::from(format!("{}.seq", export_path.display()));
                    let _ = atomic_export_file(&seq_path, format!("{sequence}\n").as_bytes());
                    if !gzip_document.is_empty() {
                        let gz_path =
                            std::path::PathBuf::from(format!("{}.gz", export_path.display()));
                        let _ = atomic_export_file(&gz_path, &gzip_document);
                    }
                }
            }
        }
        let snapshot = CachedManifestSnapshot {
            fallback_origin: fallback_norm,
            gateways,
            rendered_at_unix: now_unix,
            document,
            etag,
            gzip_document,
            gzip_etag,
        };
        *self.snapshot_cache.lock() = Some(CachedManifestSnapshot {
            fallback_origin: snapshot.fallback_origin.clone(),
            gateways: snapshot.gateways.clone(),
            rendered_at_unix: snapshot.rendered_at_unix,
            document: snapshot.document.clone(),
            etag: snapshot.etag.clone(),
            gzip_document: snapshot.gzip_document.clone(),
            gzip_etag: snapshot.gzip_etag.clone(),
        });
        Ok(snapshot)
    }
}

/// User single sign-on: a verified email in one of `domains` gets an
/// account, created on first sign-in with `max_devices` devices.
pub struct UserSignIn {
    pub users: Arc<SsoUsers>,
    pub domains: Vec<String>,
    pub max_devices: usize,
}

struct UserSso {
    users: Arc<SsoUsers>,
    domains: Vec<String>,
    max_devices: usize,
    /// Seals account tokens in the store; derived from the admin token.
    cipher: CredentialCipher,
    /// Concurrent first sign-ins of one user must create one account.
    provisioning: tokio::sync::Mutex<()>,
}

/// What a primary gateway serves to replicas that present its token.
pub struct FederationSource {
    pub token: Zeroizing<String>,
    pub export: Arc<dyn Fn() -> Vec<u8> + Send + Sync>,
}

impl Portal {
    pub fn new(
        registry: Arc<dyn ClientRegistry>,
        admin_token: impl Into<String>,
        downloads_directory: impl Into<String>,
        trust_proxy_headers: bool,
    ) -> Result<Self, &'static str> {
        let admin_token = admin_token.into();
        let downloads_directory = downloads_directory.into();
        let mut download_ticket_key = [0_u8; 32];
        rand::rngs::SysRng
            .try_fill_bytes(&mut download_ticket_key)
            .map_err(|_| "generate download ticket key")?;
        let token_cipher = CredentialCipher::derive(&download_ticket_key, "session-token-v1");
        Ok(Self {
            admin: AdminService::new(Arc::clone(&registry), admin_token.as_bytes().to_vec()),
            registry,
            admin_token: Zeroizing::new(admin_token),
            downloads: DownloadService::new(downloads_directory.clone()),
            downloads_directory,
            trusted_proxies: if trust_proxy_headers {
                crate::config::TrustedProxies::loopback()
            } else {
                crate::config::TrustedProxies::empty()
            },
            download_ticket_key: Zeroizing::new(download_ticket_key),
            token_cipher,
            sessions: SessionStore::default(),
            abuse: None,
            admins: None,
            audit: None,
            oidc: None,
            user_sign_in: None,
            federation: None,
            federation_hub: None,
            federation_proxy: None,
            download_base_url: None,
            manifest: None,
            mirrored_manifest: None,
            metrics: None,
            alerts: None,
            profile_options: PortalProfileOptions::default(),
            camouflage: false,
            public_portal_disabled: false,
        })
    }

    /// Enables active-probing stealth on internal `/federation/v1/*` paths so
    /// unauthenticated or wrong-token probes fall through to `--camouflage-upstream`
    /// instead of leaking `401 invalid federation token`.
    pub fn set_camouflage(&mut self, camouflage: bool) {
        self.camouflage = camouflage;
    }

    /// Disables public `/join`, `/access`, `/admin/sign-in`, `/portal/*`,
    /// `/api/*`, and `/download/*` HTML/API endpoints on the public listener
    /// while preserving signed manifest and authenticated federation sync.
    pub fn set_public_portal_disabled(&mut self, disabled: bool) {
        self.public_portal_disabled = disabled;
    }

    pub fn set_trusted_proxies(&mut self, trusted_proxies: crate::config::TrustedProxies) {
        self.trusted_proxies = trusted_proxies;
    }

    /// Lets users sign in with the single sign-on provider; needs the admin
    /// token, which keys the sealed account tokens.
    pub fn set_user_sign_in(&mut self, sign_in: Option<UserSignIn>) -> Result<(), &'static str> {
        let Some(sign_in) = sign_in else {
            self.user_sign_in = None;
            return Ok(());
        };
        if self.admin_token.is_empty() {
            return Err("user single sign-on requires PORTA_ADMIN_TOKEN");
        }
        self.user_sign_in = Some(UserSso {
            users: sign_in.users,
            domains: sign_in
                .domains
                .iter()
                .map(|domain| domain.trim().to_ascii_lowercase())
                .collect(),
            max_devices: sign_in.max_devices,
            cipher: CredentialCipher::derive(self.admin_token.as_bytes(), SSO_TOKEN_PURPOSE),
            provisioning: tokio::sync::Mutex::new(()),
        });
        Ok(())
    }

    fn user_sso_enabled(&self) -> bool {
        self.oidc.is_some() && self.user_sign_in.is_some()
    }

    fn access_page(&self, request: &RequestContext, message: &str, status: u16) -> Response {
        render_access_page(request, self.user_sso_enabled(), message, status)
    }

    /// Serves this primary gateway's accounts to replicas.
    pub fn set_federation(&mut self, federation: Option<FederationSource>) {
        self.federation = federation;
    }

    /// Serves all `/federation/v1/*` endpoints (registry mirror, replica usage
    /// aggregation, and enrollment/attestation proxying) from this primary.
    pub fn set_federation_hub(&mut self, hub: Option<Arc<crate::ops::federation::FederationHub>>) {
        self.federation_hub = hub;
    }

    /// Configures a replica federation proxy client so signed-in portal users
    /// on edge replicas with `--federation-proxy-enrollment` can self-service
    /// forget their own devices directly without switching to the primary URL.
    pub fn set_federation_proxy(
        &mut self,
        proxy: Option<crate::ops::federation::FederationClient>,
    ) {
        self.federation_proxy = proxy;
    }

    /// Redirects verified `/download/<artifact>` requests to an external CDN
    /// or object store (`302 Found`).
    pub fn set_download_base_url(&mut self, base_url: Option<String>) {
        self.download_base_url = base_url;
    }

    /// Publishes signed/encrypted gateway manifests at `GET /v1/manifest` and
    /// embeds manifest discovery metadata in portal setup profiles.
    pub fn set_manifest(&mut self, manifest: Option<Arc<ManifestPublisher>>) {
        self.manifest = manifest;
    }

    /// Serves a keyless pre-signed/encrypted manifest mirrored from a
    /// `--federation-primary` gateway on edge replicas.
    pub fn set_mirrored_manifest(
        &mut self,
        mirrored: Option<crate::ops::federation::MirroredManifest>,
        configured_path: impl Into<String>,
    ) {
        let configured_path = configured_path.into();
        let path = if porta_wire::manifest::valid_ws_path(configured_path.trim()) {
            configured_path.trim().to_owned()
        } else {
            porta_wire::manifest::MANIFEST_PATH.to_owned()
        };
        self.mirrored_manifest = mirrored.map(|m| (m, path));
    }

    pub fn set_metrics(&mut self, metrics: Option<Arc<crate::ops::metrics::Metrics>>) {
        self.metrics = metrics;
    }

    /// Configures backup servers, transport mode, and DoH hints embedded into
    /// portal `porta://profile` URIs.
    pub fn set_profile_options(&mut self, options: PortalProfileOptions) {
        self.profile_options = options;
    }

    /// Constant-time check whether an HTTP `Authorization` header presents the
    /// configured federation bearer token, used to admit larger authenticated
    /// `/federation/v1/*` request bodies before full buffering.
    pub fn is_federation_authorized(&self, authorization: Option<&str>) -> bool {
        let expected_token = if let Some(hub) = &self.federation_hub {
            hub.token().as_bytes()
        } else if let Some(federation) = &self.federation {
            federation.token.as_bytes()
        } else {
            return false;
        };
        authorization
            .map(str::trim)
            .and_then(|value| value.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .is_some_and(|presented| constant_time_eq(presented.as_bytes(), expected_token))
    }

    async fn serve_federation(&self, request: &RequestContext) -> Option<Response> {
        let expected_token = if let Some(hub) = &self.federation_hub {
            hub.token().as_bytes()
        } else if let Some(federation) = &self.federation {
            federation.token.as_bytes()
        } else {
            return (!self.camouflage).then(Response::not_found);
        };
        let presented_opt = request
            .header("authorization")
            .map(str::trim)
            .and_then(|value| value.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|value| !value.is_empty());
        if self.camouflage && presented_opt.is_none() {
            return None;
        }
        let reservation = match self.reserve_authentication(request, Surface::Portal) {
            Ok(reservation) => reservation,
            Err(_) => {
                if self.camouflage {
                    return None;
                }
                return Some(Response::text(
                    429,
                    "text/plain; charset=utf-8",
                    b"too many attempts\n".to_vec(),
                ));
            }
        };
        let presented = presented_opt.unwrap_or_default();
        if !constant_time_eq(presented.as_bytes(), expected_token) {
            self.record(
                AuditEvent::new(
                    Actor {
                        kind: "replica",
                        id: String::new(),
                        name: String::new(),
                    },
                    "federation.sync",
                    "",
                )
                .outcome("denied")
                .address(request.client_ip.or(request.peer_ip)),
            );
            if self.camouflage {
                return None;
            }
            return Some(Response::text(
                401,
                "text/plain; charset=utf-8",
                b"invalid federation token\n".to_vec(),
            ));
        }
        if let Some(reservation) = reservation {
            reservation.refund();
        }
        if let Some(hub) = &self.federation_hub {
            return Some(hub.handle_authenticated(request).await);
        }
        if request.method == "GET" && request.path == crate::ops::federation::REGISTRY_PATH {
            if let Some(federation) = &self.federation {
                return Some(negotiated_registry_response(request, (federation.export)()));
            }
        }
        (!self.camouflage).then(Response::not_found)
    }

    fn serve_manifest(&self, request: &RequestContext, now: u64) -> Option<Response> {
        let publisher = self.manifest.as_ref()?;
        if !request.is_get_or_head() {
            let mut response = Response::new(405);
            response.set_header("Allow", "GET, HEAD");
            return Some(response);
        }
        let fallback_origin = if let Some(origin) = publisher.self_origin() {
            Some(origin.to_owned())
        } else {
            client_access_origin(&format!(
                "https://{}",
                portal_request_host_with_proxies(request, &self.trusted_proxies)
            ))
            .ok()
        };
        let accepts_gzip = accept_encoding_allows_gzip(request.header("accept-encoding"));
        match publisher.render_negotiated(fallback_origin.as_deref(), now, accepts_gzip) {
            Ok((body, etag, is_gzip)) => {
                if let Some(metrics) = &self.metrics {
                    metrics.manifest_served(true);
                }
                let not_modified = request
                    .header("if-none-match")
                    .is_some_and(|inm| if_none_match_matches(inm, &etag));
                let mut response = if not_modified {
                    Response::new(304)
                } else {
                    Response::json(200, body)
                };
                if !not_modified && is_gzip {
                    response.set_header("Content-Encoding", "gzip");
                }
                let ttl = publisher.ttl_seconds.max(1);
                let client_max_age = (ttl / 3).clamp(1, 60);
                let client_swr = (ttl / 2).clamp(1, 300);
                let cdn_max_age = (ttl / 2).clamp(1, 120);
                let cdn_swr = (ttl / 2).clamp(1, 600);
                let cdn_sie = ttl.min(86_400);
                response.set_header(
                    "Cache-Control",
                    format!(
                        "public, max-age={client_max_age}, stale-while-revalidate={client_swr}"
                    ),
                );
                response.set_header(
                    "CDN-Cache-Control",
                    format!(
                        "public, max-age={cdn_max_age}, stale-while-revalidate={cdn_swr}, stale-if-error={cdn_sie}"
                    ),
                );
                response.set_header(
                    "Surrogate-Control",
                    format!(
                        "max-age={cdn_max_age}, stale-while-revalidate={cdn_swr}, stale-if-error={cdn_sie}"
                    ),
                );
                response.set_header("Vary", "Accept-Encoding");
                response.set_header("ETag", etag);
                response.set_header("Access-Control-Allow-Origin", "*");
                response.set_header("X-Content-Type-Options", "nosniff");
                Some(response.without_body_for_head(request))
            }
            Err(error) => {
                if let Some(metrics) = &self.metrics {
                    metrics.manifest_served(false);
                }
                tracing::warn!(%error, "could not render /v1/manifest");
                Some(Response::text(
                    503,
                    "text/plain; charset=utf-8",
                    b"manifest unavailable\n".to_vec(),
                ))
            }
        }
    }

    /// Named administrators, the audit log, and single sign-on.
    pub fn set_identity(
        &mut self,
        admins: Option<Arc<AdminStore>>,
        audit: Option<Arc<AuditLog>>,
        oidc: Option<Arc<OidcClient>>,
    ) {
        let admin = std::mem::replace(
            &mut self.admin,
            AdminService::new(Arc::clone(&self.registry), Vec::new()),
        );
        self.admin = admin.with_identity(admins.clone(), audit.clone());
        self.admins = admins;
        self.audit = audit;
        self.oidc = oidc;
    }

    fn record(&self, event: AuditEvent) {
        if let Some(audit) = &self.audit {
            audit.record(event);
        }
    }

    /// The administrator behind a portal session. Sessions of deleted or
    /// disabled administrators no longer authorize anything.
    fn admin_actor(&self, session: &PortalSession) -> Option<AdminActor> {
        if session.role != PortalRole::Admin {
            return None;
        }
        if session.client_id.is_empty() {
            return Some(AdminActor::break_glass());
        }
        let identity = self.admins.as_ref()?.get(&session.client_id)?;
        Some(AdminActor {
            kind: if session.admin_kind.is_empty() {
                "admin"
            } else {
                session.admin_kind
            },
            id: identity.id,
            name: identity.username,
            role: identity.role,
        })
    }

    pub fn set_abuse_guard(&mut self, abuse: Option<Arc<AbuseGuard>>) {
        self.abuse = abuse;
    }

    /// Reports gateway state, such as the cascade relay, on the admin page.
    pub fn set_gateway_status(&mut self, provider: super::admin::GatewayStatusProvider) {
        let admin = std::mem::replace(
            &mut self.admin,
            AdminService::new(Arc::clone(&self.registry), Vec::new()),
        );
        self.admin = admin.with_gateway_status(provider);
    }

    /// Attaches analytics, security-posture, and metrics providers to the embedded admin API.
    pub fn set_ops(&mut self, ops: super::admin::OpsContext) {
        let admin = std::mem::replace(
            &mut self.admin,
            AdminService::new(Arc::clone(&self.registry), Vec::new()),
        );
        self.admin = admin.with_ops(ops);
    }

    /// Attaches an optional real-time HTTPS alert webhook dispatcher.
    pub fn set_alerts(&mut self, alerts: Option<crate::ops::alerts::AlertDispatcher>) {
        self.alerts = alerts;
    }

    fn serve_mirrored_manifest(
        &self,
        request: &RequestContext,
        snapshot: &crate::ops::federation::FederatedManifestSnapshot,
    ) -> Response {
        if !request.is_get_or_head() {
            let mut response = Response::new(405);
            response.set_header("Allow", "GET, HEAD");
            return response;
        }
        if let Some(metrics) = &self.metrics {
            metrics.manifest_served(true);
        }
        let accepts_gzip = accept_encoding_allows_gzip(request.header("accept-encoding"));
        let use_gzip = accepts_gzip
            && !snapshot.gzip_document.is_empty()
            && snapshot.gzip_document.len() < snapshot.document.len();
        let (body, etag) = if use_gzip {
            (snapshot.gzip_document.clone(), snapshot.gzip_etag.as_str())
        } else {
            (
                snapshot.document.as_bytes().to_vec(),
                snapshot.etag.as_str(),
            )
        };
        let not_modified = request
            .header("if-none-match")
            .is_some_and(|inm| if_none_match_matches(inm, etag));
        let mut response = if not_modified {
            Response::new(304)
        } else {
            Response::json(200, body)
        };
        if !not_modified && use_gzip {
            response.set_header("Content-Encoding", "gzip");
        }
        response.set_header(
            "Cache-Control",
            "public, max-age=60, stale-while-revalidate=300",
        );
        response.set_header(
            "CDN-Cache-Control",
            "public, max-age=120, stale-while-revalidate=600, stale-if-error=86400",
        );
        response.set_header(
            "Surrogate-Control",
            "max-age=120, stale-while-revalidate=600, stale-if-error=86400",
        );
        response.set_header("Vary", "Accept-Encoding");
        response.set_header("ETag", etag);
        response.set_header("Access-Control-Allow-Origin", "*");
        response.set_header("X-Content-Type-Options", "nosniff");
        response.without_body_for_head(request)
    }

    pub async fn handle(&self, request: &RequestContext) -> Option<Response> {
        let now = unix_time_now();
        if let Some(publisher) = &self.manifest {
            if publisher.manifest_path() == request.path {
                return self.serve_manifest(request, now);
            }
        } else if let Some((mirrored, configured_path)) = &self.mirrored_manifest {
            if let Some(snapshot) = mirrored.get() {
                if request.path == snapshot.manifest_path || request.path == *configured_path {
                    return Some(self.serve_mirrored_manifest(request, &snapshot));
                }
            }
        }
        if request
            .path
            .starts_with(crate::ops::federation::FEDERATION_PREFIX)
        {
            return self.serve_federation(request).await;
        }
        if self.public_portal_disabled {
            return None;
        }
        match request.path.as_str() {
            "/v1/version" if request.is_get_or_head() => Some(self.serve_version(request)),
            "/v1/portal-ticket" if request.method == "POST" => {
                Some(self.serve_portal_ticket(request, now))
            }
            PORTAL_JOIN_SCRIPT_PATH if request.is_get_or_head() => {
                Some(serve_portal_script(request, PORTAL_JOIN_SCRIPT))
            }
            PORTAL_CLIENT_SCRIPT_PATH if request.is_get_or_head() => {
                Some(serve_portal_script(request, PORTAL_CLIENT_SCRIPT))
            }
            ADMIN_SCRIPT_PATH if request.is_get_or_head() => self
                .session(request, now)
                .and_then(|s| self.admin_actor(&s))
                .map(|_| serve_portal_script(request, ADMIN_SCRIPT)),
            WEB_PREFS_SCRIPT_PATH if request.is_get_or_head() => {
                Some(serve_portal_script(request, WEB_PREFS_SCRIPT))
            }
            "/join" => {
                if !request.is_get_or_head() {
                    Some(Response::not_found())
                } else {
                    Some(join_response(request, "", 200))
                }
            }
            "/join/redeem" => {
                if request.method != "POST" {
                    Some(Response::not_found())
                } else {
                    Some(self.redeem_client_access(request, now))
                }
            }
            "/access" if request.is_get_or_head() => Some(self.access_page(request, "", 200)),
            "/access" if request.method == "POST" => Some(self.sign_in(request, now)),
            "/admin/sign-in" if request.is_get_or_head() => Some(admin_sign_in_page(
                request,
                self.oidc.is_some(),
                "",
                "",
                200,
            )),
            "/admin/sign-in" if request.method == "POST" => Some(self.admin_sign_in(request, now)),
            "/auth/oidc/start" if request.method == "GET" => Some(self.oidc_start(request).await),
            "/auth/sso/start" if request.method == "GET" => {
                Some(self.user_sso_start(request).await)
            }
            "/auth/oidc/callback" if request.method == "GET" => {
                Some(self.oidc_callback(request, now).await)
            }
            "/portal/logout" if request.method == "POST" => Some(self.sign_out(request)),
            "/portal/admin" => Some(self.serve_admin_page(request, now).await),
            "/portal/downloads" => Some(self.serve_downloads_page(request, now)),
            "/portal/api/account" if request.is_get_or_head() => {
                Some(self.serve_portal_account(request, now))
            }
            "/portal/api/setup" if request.method == "POST" => {
                Some(self.serve_portal_setup(request, now))
            }
            path if path.starts_with("/portal/api/devices/") && request.method == "DELETE" => {
                Some(self.forget_portal_device(request, now).await)
            }
            path if path.starts_with("/api/") => self.serve_admin_api(request, now).await,
            path if path.starts_with(CLIENT_DOWNLOAD_PREFIX) => {
                Some(self.serve_download(request, now))
            }
            _ => None,
        }
    }

    fn serve_version(&self, request: &RequestContext) -> Response {
        let staged = read_download_version(&self.downloads_directory);
        let staged_clean = staged.trim().trim_start_matches(['v', 'V']);
        let advertised = if !staged_clean.is_empty()
            && !staged_clean.eq_ignore_ascii_case("unknown")
            && staged_clean
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'))
        {
            staged_clean
        } else {
            env!("CARGO_PKG_VERSION")
        };
        let body = serde_json::to_vec(&serde_json::json!({
            "version": advertised,
            "portal_path": "/portal/downloads",
        }))
        .unwrap_or_else(|_| b"{}".to_vec());
        let mut response = Response::json(200, body);
        response.set_header("Cache-Control", "no-store");
        response.set_header("X-Content-Type-Options", "nosniff");
        response.without_body_for_head(request)
    }

    /// Mints a short-lived (15-minute), download-only `/join#invite=<ticket>`
    /// URL for an authenticated client presenting `Authorization: Bearer <client_token>`,
    /// allowing native apps to open `/portal/downloads` directly in the user's
    /// browser without embedding raw tokens in URLs or granting credential
    /// export / device-management privileges.
    fn serve_portal_ticket(&self, request: &RequestContext, now: u64) -> Response {
        const PORTAL_TICKET_TTL_SECS: u64 = 15 * 60;
        let Some(auth) = request.header("authorization") else {
            return error_json(401, "Missing client authorization");
        };
        let token = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
            .map(str::trim)
            .unwrap_or_default();
        if !(16..=512).contains(&token.len()) {
            return error_json(401, "Invalid client token");
        }
        let origin = match client_access_origin(&format!(
            "https://{}",
            portal_request_host_with_proxies(request, &self.trusted_proxies)
        )) {
            Ok(origin) => origin,
            Err(_) => return error_json(400, "A valid public HTTPS host is required"),
        };
        let reservation = match self.reserve_authentication(request, Surface::Portal) {
            Ok(reservation) => reservation,
            Err(_) => {
                let mut resp = error_json(429, "Too many authentication attempts");
                resp.set_header("Retry-After", "5");
                return resp;
            }
        };
        let identity = match self.registry.authenticate_portal(token) {
            Ok(identity) => identity,
            Err(RegistryError::Unauthorized | RegistryError::Disabled) => {
                return error_json(401, "Client access is not available for this token");
            }
            Err(_) => return error_json(503, "Service unavailable"),
        };
        let expires_at =
            i64::try_from(now.saturating_add(PORTAL_TICKET_TTL_SECS)).unwrap_or(i64::MAX);
        let ticket = match seal_download_access(
            &self.admin_token,
            &origin,
            &DownloadAccessClaim {
                client_id: identity.id,
                client_name: identity.name,
                token_hash: hash_token(token),
                expires_at,
            },
        ) {
            Ok(ticket) => ticket,
            Err(_) => return error_json(500, "Unable to create portal ticket"),
        };
        if let Some(reservation) = reservation {
            reservation.refund();
        }
        let url = format!("{origin}/join#invite={ticket}");
        let mut response = json_response(
            200,
            &serde_json::json!({
                "url": url,
                "expires_in": PORTAL_TICKET_TTL_SECS,
                "scope": "downloads",
            }),
        );
        response.set_header("Cache-Control", "private, no-store");
        response.set_header("X-Content-Type-Options", "nosniff");
        response
    }

    fn build_download_profile(
        &self,
        request: &RequestContext,
        session: &PortalSession,
        now: u64,
        include_qr: bool,
    ) -> Result<DownloadProfile, Response> {
        let binding = format!("{}\n{}", session.client_id, session.token_hash);
        let token = match self
            .token_cipher
            .open(&session.encrypted_token, &binding, 4096)
        {
            Ok(token) if hash_token(&String::from_utf8_lossy(&token)) == session.token_hash => {
                String::from_utf8_lossy(&token).into_owned()
            }
            _ => {
                return Err(Response::text(
                    503,
                    "text/plain; charset=utf-8",
                    b"profile configuration unavailable; sign in again\n".to_vec(),
                ))
            }
        };
        let origin = match client_access_origin(&format!(
            "https://{}",
            portal_request_host_with_proxies(request, &self.trusted_proxies)
        )) {
            Ok(origin) => origin,
            Err(_) => {
                return Err(Response::text(
                    503,
                    "text/plain; charset=utf-8",
                    b"public server address is invalid\n".to_vec(),
                ))
            }
        };
        let setup_result =
            self.build_portal_profile_uri(&session.client_name, &origin, &token, now);
        let mirrored_snap = self
            .mirrored_manifest
            .as_ref()
            .and_then(|(m, _)| m.get())
            .filter(|s| !s.public_key_b64.is_empty() && !s.encrypted);
        let has_manifest_profile = self.manifest.is_some() || mirrored_snap.is_some();
        let display_server = if self.profile_options.manifest_only && has_manifest_profile {
            if let Some(m) = &self.manifest {
                m.bootstrap_urls.first().cloned().unwrap_or_else(|| {
                    format!("{}{}", origin.trim_end_matches('/'), m.manifest_path())
                })
            } else if let Some(snap) = &mirrored_snap {
                snap.bootstrap_urls.first().cloned().unwrap_or_else(|| {
                    format!("{}{}", origin.trim_end_matches('/'), snap.manifest_path)
                })
            } else {
                format!(
                    "{}{}",
                    origin.trim_end_matches('/'),
                    porta_wire::manifest::MANIFEST_PATH
                )
            }
        } else {
            origin.clone()
        };
        let mut value = DownloadProfile {
            server: display_server,
            token: token.clone(),
            ..DownloadProfile::default()
        };
        match setup_result {
            Ok(payload) => {
                value.setup_uri = payload.clone();
                if include_qr {
                    match qr_code_data_uri(&payload).or_else(|err| {
                        if self.profile_options.inline_manifest {
                            let compact = self
                                .build_portal_profile_uri_inner(
                                    &session.client_name,
                                    &origin,
                                    &token,
                                    now,
                                    false,
                                )
                                .map_err(|_| ())?;
                            qr_code_data_uri(&compact)
                        } else {
                            Err(err)
                        }
                    }) {
                        Ok(image) => value.qr_code = image,
                        Err(_) => {
                            value.notice = "QR setup is unavailable for this credential. Use the setup URI or server and token.".into();
                        }
                    }
                }
            }
            Err(_) => {
                value.notice =
                    "QR setup is unavailable for this credential. Use the server and token for manual setup."
                        .into();
            }
        }
        Ok(value)
    }

    fn serve_portal_setup(&self, request: &RequestContext, now: u64) -> Response {
        if !same_origin_portal_request_with_proxies(request, &self.trusted_proxies) {
            return Response::json(
                403,
                br#"{"error":"cross-origin request rejected"}"#.to_vec(),
            );
        }
        let session = match self.session(request, now) {
            Some(s) if s.role == PortalRole::Client => s,
            Some(s) if s.role == PortalRole::DownloadsOnly => {
                return Response::json(
                    403,
                    br#"{"error":"download-only session cannot access setup credentials"}"#
                        .to_vec(),
                );
            }
            _ => {
                return Response::json(401, br#"{"error":"authentication required"}"#.to_vec());
            }
        };
        let profile = match self.build_download_profile(request, &session, now, false) {
            Ok(profile) => profile,
            Err(_) => {
                return Response::json(
                    503,
                    br#"{"error":"profile configuration unavailable; sign in again"}"#.to_vec(),
                )
            }
        };
        let body = serde_json::to_vec(&serde_json::json!({
            "server": profile.server,
            "token": profile.token,
            "setup_uri": profile.setup_uri,
        }))
        .unwrap_or_else(|_| b"{}".to_vec());
        let mut response = Response::json(200, body);
        response.set_header("Cache-Control", "private, no-store");
        set_portal_security_headers(&mut response);
        response
    }

    fn serve_portal_account(&self, request: &RequestContext, now: u64) -> Response {
        let session = match self.client_status_session(request, now) {
            Some(s) if s.role == PortalRole::Client => s,
            Some(s) if s.role == PortalRole::DownloadsOnly => {
                return Response::json(
                    403,
                    br#"{"error":"download-only session cannot access account details"}"#.to_vec(),
                );
            }
            _ => return Response::json(401, br#"{"error":"sign in required"}"#.to_vec()),
        };
        let clients = match self.registry.list_clients() {
            Ok(list) => list,
            Err(_) => {
                return Response::json(503, br#"{"error":"account state unavailable"}"#.to_vec());
            }
        };
        let Some(client) = clients.into_iter().find(|c| c.id == session.client_id) else {
            return Response::json(404, br#"{"error":"account not found"}"#.to_vec());
        };
        let can_forget_devices = !self.registry.is_read_only() || self.federation_proxy.is_some();
        let body = serde_json::to_vec(&serde_json::json!({
            "id": client.id,
            "name": client.name,
            "status": client.status,
            "enabled": client.enabled,
            "max_devices": client.max_devices,
            "device_count": client.device_count,
            "active_sessions": client.active_sessions,
            "bytes_uploaded": client.bytes_uploaded,
            "bytes_downloaded": client.bytes_downloaded,
            "expires_at": client.expires_at,
            "monthly_quota_bytes": client.monthly_quota_bytes,
            "quota_used_bytes": client.quota_used_bytes,
            "rate_limit_kbps": client.rate_limit_kbps,
            "read_only": self.registry.is_read_only(),
            "can_forget_devices": can_forget_devices,
            "devices": client.devices,
        }))
        .unwrap_or_else(|_| b"{}".to_vec());
        let mut response = Response::json(200, body);
        response.set_header("Cache-Control", "private, no-store");
        response.set_header("X-Content-Type-Options", "nosniff");
        response.without_body_for_head(request)
    }

    async fn forget_portal_device(&self, request: &RequestContext, now: u64) -> Response {
        if !same_origin_portal_request_with_proxies(request, &self.trusted_proxies) {
            return Response::json(403, br#"{"error":"cross-site request rejected"}"#.to_vec());
        }
        let session = match self.session(request, now) {
            Some(s) if s.role == PortalRole::Client => s,
            Some(s) if s.role == PortalRole::DownloadsOnly => {
                return Response::json(
                    403,
                    br#"{"error":"download-only session cannot manage devices"}"#.to_vec(),
                );
            }
            _ => return Response::json(401, br#"{"error":"sign in required"}"#.to_vec()),
        };
        if self.registry.is_read_only() && self.federation_proxy.is_none() {
            return Response::json(
                403,
                br#"{"error":"devices must be managed on the primary gateway"}"#.to_vec(),
            );
        }
        let raw_id = request
            .path
            .strip_prefix("/portal/api/devices/")
            .unwrap_or_default();
        if raw_id.is_empty() || raw_id.contains('/') {
            return Response::json(400, br#"{"error":"invalid device id"}"#.to_vec());
        }
        let Some(device_id) =
            super::admin::path_unescape(raw_id).filter(|id| !id.is_empty() && !id.contains('/'))
        else {
            return Response::json(400, br#"{"error":"invalid device id"}"#.to_vec());
        };
        let owns_device = self
            .registry
            .list_clients()
            .ok()
            .and_then(|list| list.into_iter().find(|c| c.id == session.client_id))
            .is_some_and(|c| c.devices.iter().any(|d| d.id == device_id));
        if !owns_device {
            return Response::json(404, br#"{"error":"device not found"}"#.to_vec());
        }
        if self.registry.is_read_only() {
            let Some(proxy) = &self.federation_proxy else {
                return Response::json(
                    403,
                    br#"{"error":"devices must be managed on the primary gateway"}"#.to_vec(),
                );
            };
            return match proxy.forget_device(&session.client_id, &device_id).await {
                Ok(()) => {
                    self.record(
                        AuditEvent::new(
                            crate::ops::audit::Actor {
                                kind: "client",
                                id: session.client_id.clone(),
                                name: session.client_name.clone(),
                            },
                            "portal.device.forget",
                            &device_id,
                        )
                        .address(request.client_ip.or(request.peer_ip)),
                    );
                    let mut resp = Response::json(
                        200,
                        serde_json::to_vec(&serde_json::json!({ "forgotten": device_id }))
                            .unwrap_or_else(|_| b"{}".to_vec()),
                    );
                    resp.set_header("Cache-Control", "private, no-store");
                    resp
                }
                Err(crate::state::registry::RegistryError::NotFound) => {
                    Response::json(404, br#"{"error":"device not found"}"#.to_vec())
                }
                Err(_) => Response::json(
                    502,
                    br#"{"error":"primary gateway could not be reached to remove device"}"#
                        .to_vec(),
                ),
            };
        }
        match self
            .registry
            .forget_device(&session.client_id, &device_id)
            .await
        {
            Ok(()) => {
                self.record(
                    AuditEvent::new(
                        crate::ops::audit::Actor {
                            kind: "client",
                            id: session.client_id.clone(),
                            name: session.client_name.clone(),
                        },
                        "portal.device.forget",
                        &device_id,
                    )
                    .address(request.client_ip.or(request.peer_ip)),
                );
                let mut resp = Response::json(
                    200,
                    serde_json::to_vec(&serde_json::json!({ "forgotten": device_id }))
                        .unwrap_or_else(|_| b"{}".to_vec()),
                );
                resp.set_header("Cache-Control", "private, no-store");
                resp
            }
            Err(RegistryError::NotFound) => {
                Response::json(404, br#"{"error":"device not found"}"#.to_vec())
            }
            Err(RegistryError::Invalid(msg)) => Response::json(
                403,
                serde_json::to_vec(&serde_json::json!({ "error": msg }))
                    .unwrap_or_else(|_| b"{}".to_vec()),
            ),
            Err(_) => Response::json(503, br#"{"error":"could not remove device"}"#.to_vec()),
        }
    }

    fn sign_in(&self, request: &RequestContext, now: u64) -> Response {
        // Without this, another site could sign a visitor in with the
        // attacker's token and show them the attacker's VPN profile.
        if !same_origin_portal_request_with_proxies(request, &self.trusted_proxies) {
            return self.access_page(request, ACCESS_DENIED, 403);
        }
        let Some(form) = parse_form(&request.body, 4 << 10) else {
            return self.access_page(request, ACCESS_DENIED, 401);
        };
        let token = form
            .iter()
            .find_map(|(key, value)| (key == "token").then_some(value.trim()))
            .unwrap_or_default();
        if !(16..=512).contains(&token.len()) {
            return self.access_page(request, ACCESS_DENIED, 401);
        }
        let reservation = match self.reserve_authentication(request, Surface::Portal) {
            Ok(reservation) => reservation,
            Err(mut response) => {
                response.set_header("Retry-After", "5");
                return response;
            }
        };
        if !self.admin_token.is_empty()
            && constant_time_eq(token.as_bytes(), self.admin_token.as_bytes())
        {
            if let Some(reservation) = reservation {
                reservation.refund();
            }
            self.record(
                AuditEvent::new(AdminActor::break_glass().audit_actor(), "admin.sign_in", "")
                    .address(request.client_ip.or(request.peer_ip)),
            );
            if let Some(dispatcher) = &self.alerts {
                let source = request
                    .client_ip
                    .or(request.peer_ip)
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|| "unknown".to_owned());
                dispatcher.notify(
                    "break-glass-signin",
                    std::time::Duration::from_secs(60),
                    crate::ops::alerts::AlertSeverity::Warning,
                    "security.break_glass_login",
                    "Break-glass admin token sign-in",
                    format!("An administrator signed in with the break-glass token from {source}."),
                    serde_json::json!({ "source": source }),
                );
            }
            return self.start_session(PortalSession::admin(now), "/portal/admin", now);
        }
        let session = match self.client_session(token, now) {
            Ok(session) => session,
            Err(RegistryError::Unauthorized | RegistryError::Disabled) => {
                return self.access_page(request, ACCESS_DENIED, 401)
            }
            Err(_) => {
                if let Some(reservation) = reservation {
                    reservation.refund();
                }
                return Response::text(
                    503,
                    "text/plain; charset=utf-8",
                    b"service unavailable\n".to_vec(),
                );
            }
        };
        if let Some(reservation) = reservation {
            reservation.refund();
        }
        self.start_session(session, "/portal/downloads", now)
    }

    fn admin_sign_in(&self, request: &RequestContext, now: u64) -> Response {
        let sso = self.oidc.is_some();
        if !same_origin_portal_request_with_proxies(request, &self.trusted_proxies) {
            return admin_sign_in_page(request, sso, "", "Access could not be verified.", 403);
        }
        let Some(store) = &self.admins else {
            return admin_sign_in_page(
                request,
                sso,
                "",
                "Named administrators are not enabled.",
                404,
            );
        };
        let Some(form) = parse_form(&request.body, 4 << 10) else {
            return admin_sign_in_page(request, sso, "", "Access could not be verified.", 400);
        };
        let field = |name: &str| {
            form.iter()
                .find_map(|(key, value)| (key == name).then(|| value.trim().to_owned()))
                .unwrap_or_default()
        };
        let raw_field = |name: &str| {
            form.iter()
                .find_map(|(key, value)| (key == name).then(|| value.clone()))
                .unwrap_or_default()
        };
        let (username, password, code) = (field("username"), raw_field("password"), field("code"));
        let reservation = match self.reserve_authentication(request, Surface::Portal) {
            Ok(reservation) => reservation,
            Err(_) => {
                let mut response = admin_sign_in_page(
                    request,
                    sso,
                    &username,
                    "Too many attempts. Wait a moment and try again.",
                    429,
                );
                response.set_header("Retry-After", "5");
                return response;
            }
        };
        let attempted = Actor {
            kind: "admin",
            id: String::new(),
            name: username.to_ascii_lowercase(),
        };
        let address = request.client_ip.or(request.peer_ip);
        match store.authenticate(&username, &password, &code, time::OffsetDateTime::now_utc()) {
            Ok(identity) => {
                if let Some(reservation) = reservation {
                    reservation.refund();
                }
                self.record(
                    AuditEvent::new(
                        Actor {
                            kind: "admin",
                            id: identity.id.clone(),
                            name: identity.username.clone(),
                        },
                        "admin.sign_in",
                        "",
                    )
                    .address(address),
                );
                self.start_session(
                    PortalSession::named_admin(&identity.id, &identity.username, "admin", now),
                    "/portal/admin",
                    now,
                )
            }
            Err(AdminError::CodeRequired) => {
                // The password was right; ask for the second factor.
                if let Some(reservation) = reservation {
                    reservation.refund();
                }
                admin_sign_in_page(
                    request,
                    sso,
                    &username,
                    "Enter the code from your authenticator app.",
                    401,
                )
            }
            Err(_) => {
                self.record(
                    AuditEvent::new(attempted, "admin.sign_in", "")
                        .outcome("denied")
                        .address(address),
                );
                admin_sign_in_page(
                    request,
                    sso,
                    &username,
                    "Access could not be verified.",
                    401,
                )
            }
        }
    }

    async fn oidc_start(&self, request: &RequestContext) -> Response {
        let Some(oidc) = &self.oidc else {
            return Response::not_found();
        };
        let _reservation = match self.reserve_authentication(request, Surface::Portal) {
            Ok(reservation) => reservation,
            Err(_) => {
                let mut response = admin_sign_in_page(
                    request,
                    true,
                    "",
                    "Too many attempts. Wait a moment and try again.",
                    429,
                );
                response.set_header("Retry-After", "5");
                return response;
            }
        };
        match oidc.start(SignInPurpose::Admin).await {
            Ok(start) => {
                let mut response = Response::redirect(&start.url);
                response.set_header("Cache-Control", "no-store");
                response.set_header("Set-Cookie", oidc_binding_cookie(&start.binding_token));
                response
            }
            Err(error) => {
                tracing::warn!(%error, "single sign-on could not start");
                admin_sign_in_page(
                    request,
                    true,
                    "",
                    "Single sign-on is unavailable right now.",
                    503,
                )
            }
        }
    }

    async fn user_sso_start(&self, request: &RequestContext) -> Response {
        let Some(oidc) = self.oidc.as_ref().filter(|_| self.user_sign_in.is_some()) else {
            return Response::not_found();
        };
        let _reservation = match self.reserve_authentication(request, Surface::Portal) {
            Ok(reservation) => reservation,
            Err(_) => {
                let mut response = self.access_page(
                    request,
                    "Too many attempts. Wait a moment and try again.",
                    429,
                );
                response.set_header("Retry-After", "5");
                return response;
            }
        };
        match oidc.start(SignInPurpose::User).await {
            Ok(start) => {
                let mut response = Response::redirect(&start.url);
                response.set_header("Cache-Control", "no-store");
                response.set_header("Set-Cookie", oidc_binding_cookie(&start.binding_token));
                response
            }
            Err(error) => {
                tracing::warn!(%error, "user single sign-on could not start");
                self.access_page(request, "Single sign-on is unavailable right now.", 503)
            }
        }
    }

    async fn oidc_callback(&self, request: &RequestContext, now: u64) -> Response {
        let Some(oidc) = &self.oidc else {
            return Response::not_found();
        };
        let parameter = |name: &str| {
            request
                .query
                .split('&')
                .find_map(|pair| pair.strip_prefix(&format!("{name}=")))
                .and_then(form_value)
                .unwrap_or_default()
        };
        let (code, state) = (parameter("code"), parameter("state"));
        let address = request.client_ip.or(request.peer_ip);
        if code.is_empty() || state.is_empty() {
            return admin_sign_in_page(request, true, "", "Single sign-on was cancelled.", 400);
        }
        let binding_token = request.cookie(OIDC_BINDING_COOKIE_NAME);
        let identity = match oidc.finish(&code, &state, binding_token).await {
            Ok((identity, SignInPurpose::User)) => {
                let mut response = self.user_sso_finish(request, identity, now).await;
                response.add_header("Set-Cookie", expired_oidc_binding_cookie());
                return response;
            }
            Ok((identity, SignInPurpose::Admin)) => identity,
            Err(error) => {
                tracing::warn!(%error, "single sign-on failed");
                self.record(
                    AuditEvent::new(
                        Actor {
                            kind: "sso",
                            id: String::new(),
                            name: String::new(),
                        },
                        "admin.sign_in",
                        "",
                    )
                    .outcome("denied")
                    .address(address)
                    .detail(serde_json::json!({ "error": error.to_string() })),
                );
                return admin_sign_in_page(
                    request,
                    true,
                    "",
                    "Single sign-on could not be verified.",
                    401,
                );
            }
        };
        let Some(store) = &self.admins else {
            let mut response = Response::not_found();
            response.add_header("Set-Cookie", expired_oidc_binding_cookie());
            return response;
        };
        let admin = identity
            .email_verified
            .then(|| store.sso_admin(&identity.email))
            .flatten();
        let Some(admin) = admin else {
            self.record(
                AuditEvent::new(
                    Actor {
                        kind: "sso",
                        id: identity.subject.clone(),
                        name: identity.email.clone(),
                    },
                    "admin.sign_in",
                    "",
                )
                .outcome("denied")
                .address(address)
                .detail(serde_json::json!({ "error": "no administrator for this verified email" })),
            );
            let mut response = admin_sign_in_page(
                request,
                true,
                "",
                "This account is not an administrator of this gateway.",
                403,
            );
            response.add_header("Set-Cookie", expired_oidc_binding_cookie());
            return response;
        };
        self.record(
            AuditEvent::new(
                Actor {
                    kind: "sso",
                    id: admin.id.clone(),
                    name: admin.username.clone(),
                },
                "admin.sign_in",
                "",
            )
            .address(address)
            .detail(serde_json::json!({ "email": identity.email })),
        );
        let mut response = self.start_session(
            PortalSession::named_admin(&admin.id, &admin.username, "sso", now),
            "/portal/admin",
            now,
        );
        response.add_header("Set-Cookie", expired_oidc_binding_cookie());
        response
    }

    /// Signs a user in with their account, provisioned on first sign-in.
    async fn user_sso_finish(
        &self,
        request: &RequestContext,
        identity: OidcIdentity,
        now: u64,
    ) -> Response {
        let Some(sign_in) = &self.user_sign_in else {
            return Response::not_found();
        };
        let address = request.client_ip.or(request.peer_ip);
        let actor = Actor {
            kind: "sso",
            id: identity.subject.clone(),
            name: identity.email.clone(),
        };
        let refuse = |reason: &str, message: &str, status: u16| {
            self.record(
                AuditEvent::new(actor.clone(), "user.sign_in", "")
                    .outcome("denied")
                    .address(address)
                    .detail(serde_json::json!({ "error": reason })),
            );
            self.access_page(request, message, status)
        };
        let domain = email_domain(&identity.email);
        if !identity.email_verified
            || !domain.is_some_and(|domain| sign_in.domains.contains(&domain))
        {
            return refuse(
                "email not verified or outside the allowed domains",
                "This account cannot use this gateway. Sign in with your organisation account.",
                403,
            );
        }
        let token = match self.sso_account_token(sign_in, &identity).await {
            Ok(token) => token,
            Err(RegistryError::Disabled) => {
                return refuse(
                    "account disabled",
                    "Your account is disabled. Ask your administrator.",
                    403,
                )
            }
            Err(error) => {
                tracing::warn!(?error, "user single sign-on could not provision an account");
                return refuse(
                    "account unavailable",
                    "Your account could not be set up right now. Try again later.",
                    503,
                );
            }
        };
        let session = match self.client_session(&token, now) {
            Ok(session) => session,
            Err(RegistryError::Disabled) => {
                return refuse(
                    "account disabled",
                    "Your account is disabled. Ask your administrator.",
                    403,
                )
            }
            Err(_) => {
                return refuse(
                    "account unavailable",
                    "Your account could not be set up right now. Try again later.",
                    503,
                )
            }
        };
        self.record(AuditEvent::new(actor, "user.sign_in", &session.client_id).address(address));
        self.start_session(session, "/portal/downloads", now)
    }

    /// The token of the user's account, creating the account on first
    /// sign-in. A token rotated by an administrator is rotated again, as
    /// the sealed copy no longer matches; the user sets up devices anew.
    async fn sso_account_token(
        &self,
        sign_in: &UserSso,
        identity: &OidcIdentity,
    ) -> Result<Zeroizing<String>, RegistryError> {
        let _provisioning = sign_in.provisioning.lock().await;
        let binding = |client_id: &str| {
            format!(
                "{SSO_TOKEN_PURPOSE}
{}
{client_id}",
                identity.subject
            )
        };
        let email = identity.email.trim().to_ascii_lowercase();
        let store = |client_id: &str, token: &str, created_at| {
            let sealed_token = sign_in
                .cipher
                .seal(token.as_bytes(), &binding(client_id))
                .map_err(|_| RegistryError::Internal)?;
            sign_in
                .users
                .put(SsoUser {
                    subject: identity.subject.clone(),
                    email: email.clone(),
                    client_id: client_id.to_owned(),
                    sealed_token,
                    created_at,
                })
                .map_err(|error| {
                    tracing::warn!(%error, "could not save a single sign-on user");
                    RegistryError::Internal
                })
        };
        if let Some(user) = sign_in.users.get(&identity.subject) {
            let account = self
                .registry
                .list_clients()?
                .into_iter()
                .find(|client| client.id == user.client_id);
            if let Some(account) = account {
                if !account.enabled {
                    return Err(RegistryError::Disabled);
                }
                let sealed = sign_in
                    .cipher
                    .open(&user.sealed_token, &binding(&user.client_id), 4096)
                    .ok()
                    .and_then(|token| String::from_utf8(token).ok())
                    .map(Zeroizing::new);
                if let Some(token) = sealed.filter(|token| {
                    self.registry
                        .portal_client_token_matches(&user.client_id, &hash_token(token))
                }) {
                    if user.email != email {
                        store(&user.client_id, &token, user.created_at)?;
                    }
                    return Ok(token);
                }
                if let Ok((_, Some(vaulted), true)) =
                    self.registry.client_access_token(&user.client_id)
                {
                    if self
                        .registry
                        .portal_client_token_matches(&user.client_id, &hash_token(&vaulted))
                    {
                        store(&user.client_id, &vaulted, user.created_at)?;
                        return Ok(vaulted);
                    }
                }
                let token =
                    Zeroizing::new(self.registry.rotate_client_token(&user.client_id).await?);
                store(&user.client_id, &token, user.created_at)?;
                return Ok(token);
            }
            // The administrator deleted the account: start afresh.
        }
        let name = email.chars().take(80).collect::<String>();
        let (account, token) = self
            .registry
            .create_client(&name, sign_in.max_devices)
            .await?;
        let token = Zeroizing::new(token);
        if let Err(err) = store(&account.id, &token, time::OffsetDateTime::now_utc()) {
            let _ = self.registry.delete_client(&account.id).await;
            return Err(err);
        }
        self.record(
            AuditEvent::new(
                Actor {
                    kind: "sso",
                    id: identity.subject.clone(),
                    name: email.clone(),
                },
                "client.create",
                &account.id,
            )
            .detail(serde_json::json!({ "provisioned": "single sign-on" })),
        );
        Ok(token)
    }

    fn reserve_authentication(
        &self,
        request: &RequestContext,
        surface: Surface,
    ) -> Result<Option<crate::ops::abuse::Reservation<'_>>, Response> {
        let Some(abuse) = &self.abuse else {
            return Ok(None);
        };
        let address = request
            .client_ip
            .or(request.peer_ip)
            .unwrap_or_else(|| std::net::Ipv4Addr::UNSPECIFIED.into());
        abuse
            .reserve(surface, address)
            .map(Some)
            .ok_or_else(|| match surface {
                Surface::Portal => self.access_page(request, ACCESS_DENIED, 429),
                Surface::Invitation => join_response(request, CLIENT_ACCESS_ERROR, 429),
                _ => Response::not_found(),
            })
    }

    fn client_session(&self, token: &str, now: u64) -> Result<PortalSession, RegistryError> {
        let identity = self.registry.authenticate_portal(token)?;
        let token_hash = hash_token(token);
        let encrypted_token = self
            .token_cipher
            .seal(token.as_bytes(), &format!("{}\n{token_hash}", identity.id))
            .map_err(|_| RegistryError::Internal)?;
        Ok(PortalSession {
            role: PortalRole::Client,
            client_id: identity.id,
            client_name: identity.name,
            token_hash,
            encrypted_token,
            expires_at: now.saturating_add(PORTAL_SESSION_TTL_SECS),
            admin_kind: "",
        })
    }

    fn start_session(&self, session: PortalSession, destination: &str, now: u64) -> Response {
        match self.sessions.start(session, now) {
            Ok((_, cookie)) => {
                let mut response = Response::redirect(destination);
                response.set_header("Set-Cookie", cookie);
                response
            }
            Err(_) => Response::text(
                503,
                "text/plain; charset=utf-8",
                b"service unavailable\n".to_vec(),
            ),
        }
    }

    fn sign_out(&self, request: &RequestContext) -> Response {
        if !same_origin_portal_request_with_proxies(request, &self.trusted_proxies) {
            return Response::text(
                403,
                "text/plain; charset=utf-8",
                b"invalid request origin\n".to_vec(),
            );
        }
        if let Some(id) = request.cookie(PORTAL_COOKIE_NAME) {
            self.sessions.remove(id);
        }
        let mut response = Response::redirect("/");
        response.set_header("Set-Cookie", expired_session_cookie());
        response
    }

    async fn serve_admin_page(&self, request: &RequestContext, now: u64) -> Response {
        if !request.is_get_or_head() {
            return Response::not_found();
        }
        let Some(actor) = self
            .session(request, now)
            .and_then(|session| self.admin_actor(&session))
        else {
            return Response::redirect("/");
        };
        let mut admin_request = request.clone();
        admin_request.path = "/".into();
        self.admin
            .handle(&admin_request, Some(actor))
            .await
            .unwrap_or_else(Response::not_found)
    }

    async fn serve_admin_api(&self, request: &RequestContext, now: u64) -> Option<Response> {
        let Some(actor) = self
            .session(request, now)
            .and_then(|session| self.admin_actor(&session))
        else {
            return if request.is_get_or_head() {
                None
            } else {
                Some(Response::not_found())
            };
        };
        if !request.is_get_or_head()
            && !same_origin_portal_request_with_proxies(request, &self.trusted_proxies)
        {
            return Some(Response::text(
                403,
                "text/plain; charset=utf-8",
                b"invalid request origin\n".to_vec(),
            ));
        }
        let response = self.admin.handle(request, Some(actor)).await;
        if request.method == "POST"
            && (request.path == "/api/client-access"
                || (request.path.starts_with("/api/clients/") && request.path.ends_with("/share")))
        {
            if let Some(mut resp) = response {
                if resp.status == 200 {
                    self.enrich_admin_access_response(request, &mut resp, now);
                }
                return Some(resp);
            }
        }
        response
    }

    fn enrich_admin_access_response(
        &self,
        request: &RequestContext,
        response: &mut Response,
        now: u64,
    ) {
        let Ok(mut body_json) = serde_json::from_slice::<serde_json::Value>(&response.body) else {
            return;
        };
        let Some(obj) = body_json.as_object_mut() else {
            return;
        };
        let req_json = serde_json::from_slice::<serde_json::Value>(&request.body).ok();
        let origin_raw = req_json
            .as_ref()
            .and_then(|v| v.get("origin"))
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        let Ok(origin) = client_access_origin(origin_raw) else {
            return;
        };
        let token = obj
            .get("token")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .or_else(|| {
                req_json
                    .as_ref()
                    .and_then(|v| v.get("token"))
                    .and_then(|v| v.as_str())
                    .map(str::to_owned)
            });
        let Some(token) = token else {
            return;
        };
        let client_name = obj
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::to_owned)
            .or_else(|| {
                self.registry
                    .authenticate_portal(&token)
                    .ok()
                    .map(|i| i.name)
            })
            .unwrap_or_else(|| "Porta".to_owned());
        if let Ok(payload) = self.build_portal_profile_uri(&client_name, &origin, &token, now) {
            let qr = qr_code_data_uri(&payload).or_else(|err| {
                if self.profile_options.inline_manifest {
                    let compact = self
                        .build_portal_profile_uri_inner(&client_name, &origin, &token, now, false)
                        .map_err(|_| ())?;
                    qr_code_data_uri(&compact)
                } else {
                    Err(err)
                }
            });
            obj.insert("profile_uri".into(), serde_json::Value::String(payload));
            match qr {
                Ok(qr_img) => {
                    obj.insert("profile_qr".into(), serde_json::Value::String(qr_img));
                }
                Err(_) => {
                    // Never leave an unenriched/unpinned fallback QR when the enriched URI exceeds QR capacity.
                    obj.remove("profile_qr");
                }
            }
            if let Ok(mut encoded) = serde_json::to_vec(&body_json) {
                encoded.push(b'\n');
                response.body = encoded;
            }
        }
    }

    fn serve_downloads_page(&self, request: &RequestContext, now: u64) -> Response {
        if !request.is_get_or_head() {
            return Response::not_found();
        }
        let Some(session) = self.session(request, now) else {
            return Response::redirect("/");
        };
        let name = if session.role == PortalRole::Admin {
            "Administrator".to_owned()
        } else {
            session.client_name.clone()
        };
        let mut profile = None;
        if request.method == "GET" && session.role == PortalRole::Client {
            match self.build_download_profile(request, &session, now, true) {
                Ok(value) => profile = Some(value),
                Err(response) => return response,
            }
        }
        let local_artifacts = available_downloads(&self.downloads_directory);
        let artifacts = if self.download_base_url.is_some() {
            let local_sizes: std::collections::HashMap<String, u64> = local_artifacts
                .into_iter()
                .map(|a| (a.name, a.size))
                .collect();
            catalog_downloads()
                .into_iter()
                .map(|mut a| {
                    if let Some(&sz) = local_sizes.get(&a.name) {
                        a.size = sz;
                    }
                    a
                })
                .collect()
        } else {
            local_artifacts
        };
        let rows = artifacts
            .iter()
            .map(|artifact| {
                let ticket = self.issue_download_ticket(&artifact.name, now + DOWNLOAD_TICKET_TTL_SECS);
                let recommended = if artifact.recommended { "<span class=\"recommended\">Recommended</span>" } else { "" };
                let size_label = if artifact.size > 0 {
                    format_download_size(artifact.size)
                } else {
                    "CDN".to_owned()
                };
                format!(
                    "<article class=\"download-row\"><div class=\"platform-icon\">{}</div><div class=\"package\"><div class=\"platform-line\"><h2>{}</h2>{recommended}</div><p>{}</p></div><div class=\"meta\"><span>{}</span><span>{}</span></div><a class=\"download-button\" href=\"/download/{}?ticket={}\" download>Download <span>↓</span></a></article>",
                    artifact.platform.chars().next().unwrap_or('?'),
                    html_escape(artifact.platform),
                    html_escape(artifact.description),
                    html_escape(artifact.architecture),
                    size_label,
                    artifact.name,
                    html_escape(&ticket),
                )
            })
            .collect::<String>();
        let rows = if rows.is_empty() {
            "<div class=\"empty\"><strong>Downloads are being prepared.</strong><span>Check back shortly.</span></div>".into()
        } else {
            rows
        };
        let release_tickets = ReleaseDownloadTickets {
            checksums: self.issue_download_ticket("SHA256SUMS", now + DOWNLOAD_TICKET_TTL_SECS),
            signature: self.issue_download_ticket("SHA256SUMS.sig", now + DOWNLOAD_TICKET_TTL_SECS),
            certificate: self
                .issue_download_ticket("release-signing-cert.der", now + DOWNLOAD_TICKET_TTL_SECS),
        };
        let account = if session.role == PortalRole::Client {
            self.registry
                .list_clients()
                .ok()
                .and_then(|clients| {
                    clients
                        .into_iter()
                        .find(|client| client.id == session.client_id)
                })
                .map(|client| account_status_html(&client, now))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let body = downloads_page_html(
            &name,
            &portal_request_host_with_proxies(request, &self.trusted_proxies),
            &read_download_version(&self.downloads_directory),
            &rows,
            &release_tickets,
            profile.as_ref(),
            &account,
        );
        let mut response = Response::html(200, body.into_bytes());
        response.set_header("Cache-Control", "no-store");
        set_portal_security_headers(&mut response);
        response.without_body_for_head(request)
    }

    fn build_portal_profile_uri(
        &self,
        name: &str,
        origin: &str,
        token: &str,
        now: u64,
    ) -> Result<String, &'static str> {
        self.build_portal_profile_uri_inner(
            name,
            origin,
            token,
            now,
            self.profile_options.inline_manifest,
        )
    }

    fn build_portal_profile_uri_inner(
        &self,
        name: &str,
        origin: &str,
        token: &str,
        now: u64,
        include_inline: bool,
    ) -> Result<String, &'static str> {
        let mirrored_snap = self
            .mirrored_manifest
            .as_ref()
            .and_then(|(m, _)| m.get())
            .filter(|s| !s.public_key_b64.is_empty() && !s.encrypted);
        let has_extra = !self.profile_options.backup_servers.is_empty()
            || self.profile_options.transport.is_some()
            || !self.profile_options.doh_urls.is_empty()
            || !self.profile_options.relays.is_empty()
            || self.profile_options.manifest_only
            || include_inline
            || self.profile_options.bypass_china
            || !self.profile_options.exclude_routes.is_empty()
            || self.profile_options.ws_path.is_some()
            || self.profile_options.tls_sni.is_some()
            || self.profile_options.thumbprint.is_some()
            || self.profile_options.evasion != porta_wire::evasion::EvasionConfig::default()
            || self.profile_options.ech_config.is_some()
            || self.manifest.is_some()
            || mirrored_snap.is_some();
        if !has_extra {
            return profile_qr_payload(&ProfileQrInput {
                name: name.to_owned(),
                server: origin.to_owned(),
                token: token.to_owned(),
            });
        }
        let transport = self
            .profile_options
            .transport
            .as_deref()
            .and_then(|t| t.parse().ok())
            .unwrap_or(porta_wire::manifest::ManifestTransport::Auto);
        let mut manifest_urls = Vec::new();
        let mut manifest_key = String::new();
        let mut manifest_secret = String::new();
        let has_manifest_profile = self.manifest.is_some() || mirrored_snap.is_some();
        let manifest_only = self.profile_options.manifest_only && has_manifest_profile;
        if let Some(publisher) = &self.manifest {
            if !publisher.bootstrap_urls.is_empty() {
                manifest_urls.clone_from(&publisher.bootstrap_urls);
            } else {
                manifest_urls.push(format!(
                    "{}{}",
                    origin.trim_end_matches('/'),
                    publisher.manifest_path()
                ));
            }
            if include_inline {
                let fallback = (!manifest_only).then_some(origin);
                if let Ok(doc) = publisher.render(fallback, now) {
                    if let Ok(inline_src) =
                        porta_client::manifest::encode_inline_manifest_source(doc.as_bytes())
                    {
                        manifest_urls.push(inline_src);
                    }
                }
            }
            manifest_key = publisher.public_key_base64().to_owned();
            if let Some(secret) = &publisher.secret {
                manifest_secret = secret.as_str().to_owned();
            }
        } else if let Some(snap) = &mirrored_snap {
            if !snap.bootstrap_urls.is_empty() {
                manifest_urls.clone_from(&snap.bootstrap_urls);
            } else {
                manifest_urls.push(format!(
                    "{}{}",
                    origin.trim_end_matches('/'),
                    snap.manifest_path
                ));
            }
            if include_inline {
                if let Ok(inline_src) =
                    porta_client::manifest::encode_inline_manifest_source(snap.document.as_bytes())
                {
                    manifest_urls.push(inline_src);
                }
            }
            manifest_key.clone_from(&snap.public_key_b64);
        }
        let build_uri = |urls: Vec<String>| porta_wire::profile::ProfileUri {
            name: name.to_owned(),
            server: if manifest_only {
                String::new()
            } else {
                origin.to_owned()
            },
            backup_servers: self
                .profile_options
                .backup_servers
                .iter()
                .filter(|b| manifest_only || b.as_str() != origin)
                .cloned()
                .collect(),
            token: token.to_owned(),
            transport,
            relays: self.profile_options.relays.clone(),
            manifest_urls: urls,
            manifest_key: manifest_key.clone(),
            manifest_secret: manifest_secret.clone(),
            doh_urls: self.profile_options.doh_urls.clone(),
            bypass_china: self.profile_options.bypass_china,
            exclude_routes: self.profile_options.exclude_routes.clone(),
            exclude_domains: Vec::new(),
            ws_path: self.profile_options.ws_path.clone().unwrap_or_default(),
            sni: self.profile_options.tls_sni.clone().unwrap_or_default(),
            thumbprint: self.profile_options.thumbprint.clone().unwrap_or_default(),
            evasion: self.profile_options.evasion,
            ech_config: self.profile_options.ech_config.clone().unwrap_or_default(),
        };
        match build_uri(manifest_urls.clone()).to_uri() {
            Ok(uri) => Ok(uri),
            Err(porta_wire::profile::ProfileUriError::TooLong) if include_inline => {
                let without_inline: Vec<String> = manifest_urls
                    .into_iter()
                    .filter(|u| !u.starts_with(porta_wire::manifest::INLINE_MANIFEST_PREFIX))
                    .collect();
                build_uri(without_inline)
                    .to_uri()
                    .map_err(|_| "Invalid profile URI")
            }
            Err(_) => Err("Invalid profile URI"),
        }
    }

    fn serve_download(&self, request: &RequestContext, now: u64) -> Response {
        let name = request
            .path
            .strip_prefix(CLIENT_DOWNLOAD_PREFIX)
            .unwrap_or_default();
        if self.session(request, now).is_none() {
            let ticket = query_parameter(&request.query, "ticket").unwrap_or_default();
            if !self.valid_download_ticket(name, &ticket, now) {
                return Response::not_found();
            }
        }
        if let Some(base_url) = &self.download_base_url {
            if !request.is_get_or_head() || download_content_type(name).is_none() {
                return Response::not_found();
            }
            let target = format!("{}/{name}", base_url.trim_end_matches('/'));
            let mut response = Response::redirect(&target);
            response.status = 302;
            response.set_header("Cache-Control", "private, no-store");
            set_portal_security_headers(&mut response);
            return response;
        }
        self.downloads
            .handle(request)
            .unwrap_or_else(Response::not_found)
    }

    fn session(&self, request: &RequestContext, now: u64) -> Option<PortalSession> {
        let id = request.cookie(PORTAL_COOKIE_NAME)?;
        let session = self.sessions.get(id, now)?;
        if matches!(session.role, PortalRole::Client | PortalRole::DownloadsOnly)
            && !self
                .registry
                .portal_client_active(&session.client_id, &session.token_hash)
        {
            self.sessions.remove(id);
            return None;
        }
        Some(session)
    }

    /// Validates a client session for read-only account-status inspection
    /// (`/portal/api/account`), keeping enabled accounts with a valid token
    /// readable even when quota-exhausted or expired while revoking disabled
    /// or rotated tokens.
    fn client_status_session(&self, request: &RequestContext, now: u64) -> Option<PortalSession> {
        let id = request.cookie(PORTAL_COOKIE_NAME)?;
        let session = self.sessions.get(id, now)?;
        if matches!(session.role, PortalRole::Client | PortalRole::DownloadsOnly)
            && !self
                .registry
                .portal_client_token_matches(&session.client_id, &session.token_hash)
        {
            self.sessions.remove(id);
            return None;
        }
        Some(session)
    }

    pub fn issue_download_ticket(&self, name: &str, expires_at: u64) -> String {
        let expires = expires_at.to_be_bytes();
        let mut data = Vec::with_capacity(name.len() + 9);
        data.extend_from_slice(name.as_bytes());
        data.push(0);
        data.extend_from_slice(&expires);
        let mac = hmac_sha256(self.download_ticket_key.as_slice(), &data);
        let mut payload = Vec::with_capacity(40);
        payload.extend_from_slice(&expires);
        payload.extend_from_slice(&mac);
        URL_SAFE_NO_PAD.encode(payload)
    }

    pub fn valid_download_ticket(&self, name: &str, ticket: &str, now: u64) -> bool {
        let Ok(payload) = URL_SAFE_NO_PAD.decode(ticket) else {
            return false;
        };
        if payload.len() != 40 {
            return false;
        }
        let expires_at = u64::from_be_bytes(payload[..8].try_into().expect("ticket expiry"));
        if now > expires_at {
            return false;
        }
        let expected = self.issue_download_ticket(name, expires_at);
        super::session::constant_time_eq(expected.as_bytes(), ticket.as_bytes())
    }

    fn redeem_client_access(&self, request: &RequestContext, now: u64) -> Response {
        if !same_origin_portal_request_with_proxies(request, &self.trusted_proxies) {
            return join_response(request, CLIENT_ACCESS_ERROR, 403);
        }
        if !request.query.is_empty() {
            return join_response(request, CLIENT_ACCESS_ERROR, 400);
        }
        let Some(form) = parse_form(&request.body, 4 << 10) else {
            return join_response(request, CLIENT_ACCESS_ERROR, 400);
        };
        if form.len() != 1 || form[0].0 != "ticket" {
            return join_response(request, CLIENT_ACCESS_ERROR, 400);
        }
        let origin = match client_access_origin(&format!(
            "https://{}",
            portal_request_host_with_proxies(request, &self.trusted_proxies)
        )) {
            Ok(origin) => origin,
            Err(_) => return join_response(request, CLIENT_ACCESS_ERROR, 400),
        };
        let reservation = match self.reserve_authentication(request, Surface::Invitation) {
            Ok(reservation) => reservation,
            Err(mut response) => {
                response.set_header("Retry-After", "5");
                return response;
            }
        };
        if let Ok(claim) = open_client_access(&self.admin_token, &origin, &form[0].1) {
            if claim
                .expires_at
                .is_some_and(|exp| exp <= 0 || now > exp as u64)
            {
                return join_response(request, CLIENT_ACCESS_ERROR, 401);
            }
            let session = match self.client_session(&claim.token, now) {
                Ok(session) if session.client_id == claim.client_id => session,
                Ok(_) | Err(RegistryError::Unauthorized | RegistryError::Disabled) => {
                    return join_response(request, CLIENT_ACCESS_ERROR, 401)
                }
                Err(_) => {
                    return join_response(
                        request,
                        "Service unavailable. Please try again later.",
                        503,
                    )
                }
            };
            if let Some(reservation) = reservation {
                reservation.refund();
            }
            return self.start_session(session, "/portal/downloads", now);
        }
        let claim = match open_download_access(&self.admin_token, &origin, &form[0].1) {
            Ok(claim) => claim,
            Err(_) => return join_response(request, CLIENT_ACCESS_ERROR, 401),
        };
        if claim.expires_at <= 0 || now > claim.expires_at as u64 {
            return join_response(request, CLIENT_ACCESS_ERROR, 401);
        }
        if !self
            .registry
            .portal_client_active(&claim.client_id, &claim.token_hash)
        {
            return join_response(request, CLIENT_ACCESS_ERROR, 401);
        }
        if let Some(reservation) = reservation {
            reservation.refund();
        }
        let session = PortalSession {
            role: PortalRole::DownloadsOnly,
            client_id: claim.client_id,
            client_name: claim.client_name,
            token_hash: claim.token_hash,
            encrypted_token: String::new(),
            expires_at: now.saturating_add(PORTAL_DOWNLOAD_SESSION_TTL_SECS),
            admin_kind: "",
        };
        self.start_session(session, "/portal/downloads", now)
    }
}

pub fn create_client_access(
    registry: &dyn ClientRegistry,
    admin_token: &str,
    input: ClientAccessInput,
) -> Response {
    let origin = match client_access_origin(&input.origin) {
        Ok(origin) => origin,
        Err(_) => return error_json(400, "A valid public HTTPS origin is required"),
    };
    if !(16..=512).contains(&input.token.len()) {
        return error_json(400, "Invalid client token");
    }
    let identity = match registry.authenticate_portal(&input.token) {
        Ok(identity) => identity,
        Err(_) => return error_json(400, "Client access is not available for this token"),
    };
    build_client_access_response(identity, &input.token, None, admin_token, &origin)
}

pub fn create_existing_client_access(
    identity: super::admin::ClientIdentity,
    token: &str,
    enabled: bool,
    admin_token: &str,
    raw_origin: &str,
) -> Response {
    let origin = match client_access_origin(raw_origin) {
        Ok(origin) => origin,
        Err(_) => return error_json(400, "A valid public HTTPS origin is required"),
    };
    if !(16..=512).contains(&token.len()) {
        return error_json(400, "Invalid client token");
    }
    build_client_access_response(identity, token, Some(enabled), admin_token, &origin)
}

fn build_client_access_response(
    identity: super::admin::ClientIdentity,
    token: &str,
    include_existing_meta: Option<bool>,
    admin_token: &str,
    origin: &str,
) -> Response {
    let profile_uri = match profile_qr_payload(&ProfileQrInput {
        name: identity.name.clone(),
        server: origin.to_owned(),
        token: token.to_owned(),
    }) {
        Ok(uri) => uri,
        Err(message) => return error_json(400, message),
    };
    let profile_qr = qr_code_data_uri(&profile_uri).unwrap_or_default();
    let ticket = match seal_client_access(
        admin_token,
        origin,
        &ClientAccessClaim {
            client_id: identity.id,
            token: token.to_owned(),
            expires_at: None,
        },
    ) {
        Ok(ticket) => ticket,
        Err(_) => return error_json(500, "Unable to create client access"),
    };
    let link = format!("{origin}/join#invite={ticket}");
    if link.len() > 2048 {
        return error_json(400, "Client access link is too large for a QR code");
    }
    let image = match qr_code_data_uri(&link) {
        Ok(image) => image,
        Err(_) => return error_json(500, "Unable to create access QR code"),
    };
    if let Some(enabled) = include_existing_meta {
        json_response(
            200,
            &serde_json::json!({
                "url": link,
                "image": image,
                "profile_uri": profile_uri,
                "profile_qr": profile_qr,
                "token": token,
                "name": identity.name,
                "enabled": enabled,
            }),
        )
    } else {
        json_response(
            200,
            &serde_json::json!({
                "url": link,
                "image": image,
                "profile_uri": profile_uri,
                "profile_qr": profile_qr,
            }),
        )
    }
}

fn error_json(status: u16, message: &str) -> Response {
    json_response(status, &serde_json::json!({ "error": message }))
}

pub fn seal_client_access(
    admin_token: &str,
    origin: &str,
    claim: &ClientAccessClaim,
) -> Result<String, &'static str> {
    if admin_token.len() < 16 {
        return Err(CLIENT_ACCESS_ERROR);
    }
    let value = serde_json::to_vec(claim).map_err(|_| CLIENT_ACCESS_ERROR)?;
    CredentialCipher::derive(admin_token.as_bytes(), "client-access-v1")
        .seal(&value, &format!("client-access-v1\n{origin}"))
        .map_err(|_| CLIENT_ACCESS_ERROR)
}

pub fn open_client_access(
    admin_token: &str,
    origin: &str,
    ticket: &str,
) -> Result<ClientAccessClaim, &'static str> {
    if admin_token.len() < 16 {
        return Err(CLIENT_ACCESS_ERROR);
    }
    let value = CredentialCipher::derive(admin_token.as_bytes(), "client-access-v1")
        .open(ticket, &format!("client-access-v1\n{origin}"), 4096)
        .map_err(|_| CLIENT_ACCESS_ERROR)?;
    let mut decoder = serde_json::Deserializer::from_slice(&value);
    let claim = ClientAccessClaim::deserialize(&mut decoder).map_err(|_| CLIENT_ACCESS_ERROR)?;
    decoder.end().map_err(|_| CLIENT_ACCESS_ERROR)?;
    if claim.client_id.is_empty() || !(16..=512).contains(&claim.token.len()) {
        return Err(CLIENT_ACCESS_ERROR);
    }
    Ok(claim)
}

pub fn seal_download_access(
    admin_token: &str,
    origin: &str,
    claim: &DownloadAccessClaim,
) -> Result<String, &'static str> {
    if admin_token.len() < 16 {
        return Err(CLIENT_ACCESS_ERROR);
    }
    let value = serde_json::to_vec(claim).map_err(|_| CLIENT_ACCESS_ERROR)?;
    CredentialCipher::derive(admin_token.as_bytes(), "portal-downloads-v1")
        .seal(&value, &format!("portal-downloads-v1\n{origin}"))
        .map_err(|_| CLIENT_ACCESS_ERROR)
}

pub fn open_download_access(
    admin_token: &str,
    origin: &str,
    ticket: &str,
) -> Result<DownloadAccessClaim, &'static str> {
    if admin_token.len() < 16 {
        return Err(CLIENT_ACCESS_ERROR);
    }
    let value = CredentialCipher::derive(admin_token.as_bytes(), "portal-downloads-v1")
        .open(ticket, &format!("portal-downloads-v1\n{origin}"), 4096)
        .map_err(|_| CLIENT_ACCESS_ERROR)?;
    let mut decoder = serde_json::Deserializer::from_slice(&value);
    let claim = DownloadAccessClaim::deserialize(&mut decoder).map_err(|_| CLIENT_ACCESS_ERROR)?;
    decoder.end().map_err(|_| CLIENT_ACCESS_ERROR)?;
    if claim.client_id.is_empty()
        || claim.token_hash.len() != 64
        || !claim.token_hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(CLIENT_ACCESS_ERROR);
    }
    Ok(claim)
}

pub fn client_access_origin(origin: &str) -> Result<String, &'static str> {
    let parsed = parse_https_origin(origin).ok_or(CLIENT_ACCESS_ERROR)?;
    let host = parsed.host.to_ascii_lowercase();
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    if parsed.port.is_some_and(|port| port != 443) {
        Ok(format!("https://{host}:{}", parsed.port.unwrap()))
    } else {
        Ok(format!("https://{host}"))
    }
}

struct ParsedOrigin {
    host: String,
    port: Option<u16>,
}

fn parse_https_origin(value: &str) -> Option<ParsedOrigin> {
    if value.len() > 512
        || value.trim() != value
        || !value.starts_with("https://")
        || value.contains('?')
        || value.contains('#')
        || value.contains('@')
    {
        return None;
    }
    let authority = value.strip_prefix("https://")?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.is_empty() || authority.contains('/') {
        return None;
    }
    let (host, port) = if authority.starts_with('[') {
        let close = authority.find(']')?;
        let host = &authority[1..close];
        if !host.contains(':') || host.parse::<IpAddr>().ok()?.is_ipv4() {
            return None;
        }
        let suffix = &authority[close + 1..];
        let port = if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix(':')?.parse::<u16>().ok()?)
        };
        (host, port)
    } else {
        if authority.matches(':').count() > 1 {
            return None;
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) => (host, Some(port.parse::<u16>().ok()?)),
            None => (authority, None),
        };
        if host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_ipv6())
        {
            return None;
        }
        (host, port)
    };
    if port == Some(0) || !valid_profile_qr_host(host) {
        return None;
    }
    Some(ParsedOrigin {
        host: host.into(),
        port,
    })
}

fn valid_profile_qr_host(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let labels = host.split('.').collect::<Vec<_>>();
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return false;
        }
    }
    labels.len() == 1
        || labels
            .last()
            .and_then(|label| label.bytes().next())
            .is_some_and(|byte| byte.is_ascii_alphabetic())
}

pub fn profile_qr_payload(input: &ProfileQrInput) -> Result<String, &'static str> {
    if parse_https_origin(&input.server).is_none() {
        return Err(
            "Enter a valid HTTPS server origin, without a path, credentials, query, or fragment",
        );
    }
    if input.token.is_empty()
        || input.token.len() > 512
        || input.token.trim() != input.token
        || !input
            .token
            .bytes()
            .all(|character| (b' '..=b'~').contains(&character))
    {
        return Err("Invalid client token");
    }
    if input.name.len() > 80
        || input.name.trim() != input.name
        || input.name.chars().any(char::is_control)
    {
        return Err("Invalid profile name");
    }
    let mut parameters = Vec::with_capacity(4);
    if !input.name.is_empty() {
        parameters.push(format!("name={}", form_urlencode(&input.name)));
    }
    parameters.push(format!("server={}", form_urlencode(&input.server)));
    parameters.push(format!("token={}", form_urlencode(&input.token)));
    parameters.push("v=1".into());
    let payload = format!("porta://profile?{}", parameters.join("&"));
    if payload.len() > 2048 {
        return Err("Profile is too large for a QR code");
    }
    Ok(payload)
}

pub fn profile_qr_code(input: &ProfileQrInput) -> Result<String, &'static str> {
    let payload = profile_qr_payload(input)?;
    qr_code_data_uri(&payload).map_err(|_| "Unable to generate profile QR code")
}

pub fn same_origin_portal_request(request: &RequestContext, trust_proxy_headers: bool) -> bool {
    let proxies = if trust_proxy_headers {
        crate::config::TrustedProxies::loopback()
    } else {
        crate::config::TrustedProxies::empty()
    };
    same_origin_portal_request_with_proxies(request, &proxies)
}

pub fn same_origin_portal_request_with_proxies(
    request: &RequestContext,
    trusted_proxies: &crate::config::TrustedProxies,
) -> bool {
    // Browsers mark where a request comes from; pages cannot forge this.
    let fetch_site = request.header("sec-fetch-site");
    if fetch_site.is_some_and(|site| !matches!(site, "same-origin" | "none")) {
        return false;
    }
    let Some(origin) = request.header("origin") else {
        return true;
    };
    // Portal pages send no referrer, so browsers report a same-origin form
    // post's origin as "null".
    if origin == "null" {
        return fetch_site == Some("same-origin");
    }
    let Some(parsed) = parse_https_origin(origin) else {
        return false;
    };
    let origin_host = if parsed.host.contains(':') {
        format!(
            "[{}]{}",
            parsed.host,
            parsed.port.map_or(String::new(), |port| format!(":{port}"))
        )
    } else {
        format!(
            "{}{}",
            parsed.host,
            parsed.port.map_or(String::new(), |port| format!(":{port}"))
        )
    };
    origin_host.eq_ignore_ascii_case(&portal_request_host_with_proxies(request, trusted_proxies))
}

pub fn portal_request_host(request: &RequestContext, trust_proxy_headers: bool) -> String {
    let proxies = if trust_proxy_headers {
        crate::config::TrustedProxies::loopback()
    } else {
        crate::config::TrustedProxies::empty()
    };
    portal_request_host_with_proxies(request, &proxies)
}

pub fn portal_request_host_with_proxies(
    request: &RequestContext,
    trusted_proxies: &crate::config::TrustedProxies,
) -> String {
    if request
        .peer_ip
        .is_some_and(|address| trusted_proxies.contains(address))
    {
        if let Some(host) = request.header("x-forwarded-host").map(str::trim) {
            if !host.is_empty() && !host.contains(',') {
                return host.to_owned();
            }
        }
    }
    request.host.clone()
}

#[derive(Clone)]
struct DownloadArtifact {
    name: String,
    platform: &'static str,
    architecture: &'static str,
    description: &'static str,
    size: u64,
    recommended: bool,
}

struct ReleaseDownloadTickets {
    checksums: String,
    signature: String,
    certificate: String,
}

const DOWNLOAD_CATALOG: &[(&str, &str, &str, &str, bool)] = &[
    (
        "porta-client-windows-amd64.zip",
        "Windows",
        "x86-64",
        "Desktop app, command line client, and Wintun runtime",
        true,
    ),
    (
        "porta-client-windows-arm64.zip",
        "Windows",
        "ARM64",
        "Command line client, FFI library, and ARM64 Wintun runtime",
        false,
    ),
    (
        "porta-android-arm64-v8a.apk",
        "Android",
        "ARM64",
        "For most modern Android phones and tablets",
        false,
    ),
    (
        "porta-client-linux-amd64",
        "Linux",
        "x86-64",
        "Command line client for Intel and AMD systems",
        false,
    ),
    (
        "porta-desktop-linux-amd64.tar.gz",
        "Linux",
        "x86-64",
        "Desktop app with tray, and the client service it controls",
        false,
    ),
    (
        "porta-client-linux-arm64",
        "Linux",
        "ARM64",
        "Command line client for ARM servers and devices",
        false,
    ),
    (
        "porta-android-armeabi-v7a.apk",
        "Android",
        "ARMv7",
        "For older 32-bit Android devices",
        false,
    ),
    (
        "porta-android-x86_64.apk",
        "Android",
        "x86-64",
        "For Android emulators and x86-64 devices",
        false,
    ),
];

fn available_downloads(directory: &str) -> Vec<DownloadArtifact> {
    DOWNLOAD_CATALOG
        .iter()
        .filter_map(|(name, platform, architecture, description, recommended)| {
            let file = open_download_file(directory, name).ok()?;
            let metadata = file.metadata().ok()?;
            metadata.is_file().then(|| DownloadArtifact {
                name: (*name).into(),
                platform,
                architecture,
                description,
                size: metadata.len(),
                recommended: *recommended,
            })
        })
        .collect()
}

fn catalog_downloads() -> Vec<DownloadArtifact> {
    DOWNLOAD_CATALOG
        .iter()
        .map(
            |(name, platform, architecture, description, recommended)| DownloadArtifact {
                name: (*name).into(),
                platform,
                architecture,
                description,
                size: 0,
                recommended: *recommended,
            },
        )
        .collect()
}

fn read_download_version(directory: &str) -> String {
    let Ok(file) = open_download_file(directory, "CLIENT_VERSION") else {
        return "Unknown".into();
    };
    let mut value = String::new();
    if file.take(128).read_to_string(&mut value).is_err() || value.trim().is_empty() {
        "Unknown".into()
    } else {
        value.trim().into()
    }
}

pub fn format_download_size(size: u64) -> String {
    if size >= 1024 * 1024 {
        format!("{:.1} MB", size as f64 / (1024.0 * 1024.0))
    } else if size >= 1024 {
        format!("{:.0} KB", size as f64 / 1024.0)
    } else {
        format!("{size} B")
    }
}

/// Formats data quotas, which commonly span gigabytes or terabytes.
fn format_quota_size(size: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = size as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{size} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Decodes one `application/x-www-form-urlencoded` value.
fn form_value(value: &str) -> Option<String> {
    parse_form(format!("v={value}").as_bytes(), 8 << 10)?
        .into_iter()
        .next()
        .map(|(_, value)| value)
}

fn admin_sign_in_page(
    request: &RequestContext,
    sso: bool,
    username: &str,
    message: &str,
    status: u16,
) -> Response {
    let message = if message.is_empty() {
        String::new()
    } else {
        format!(
            "<p class=\"error\" role=\"alert\">{}</p>",
            html_escape(message)
        )
    };
    let sso = if sso {
        "<a class=\"sso\" href=\"/auth/oidc/start\">Sign in with single sign-on</a>"
    } else {
        ""
    };
    let body = render_asset_template(
        ADMIN_SIGN_IN_HTML,
        &[
            ("%%PORTA_ADMIN_MESSAGE%%", message.as_str()),
            ("%%PORTA_ADMIN_USERNAME%%", html_escape(username).as_str()),
            ("%%PORTA_ADMIN_SSO%%", sso),
        ],
    );
    let mut response = Response::html(status, body.into_bytes());
    response.set_header("Cache-Control", "no-store");
    set_portal_security_headers(&mut response);
    response.without_body_for_head(request)
}

fn render_access_page(request: &RequestContext, sso: bool, message: &str, status: u16) -> Response {
    let message = if message.is_empty() {
        String::new()
    } else {
        format!(
            "<p class=\"error\" role=\"alert\">{}</p>",
            html_escape(message)
        )
    };
    let sso = if sso {
        "<a class=\"sso\" href=\"/auth/sso/start\">Sign in with your organisation</a>"
    } else {
        ""
    };
    let body = render_asset_template(
        PORTAL_ACCESS_HTML,
        &[
            ("%%PORTA_ACCESS_MESSAGE%%", message.as_str()),
            ("%%PORTA_ACCESS_SSO%%", sso),
        ],
    );
    let mut response = Response::html(status, body.into_bytes());
    response.set_header("Cache-Control", "no-store");
    set_portal_security_headers(&mut response);
    response.without_body_for_head(request)
}

fn join_response(request: &RequestContext, message: &str, status: u16) -> Response {
    let state = if message.is_empty() { "auto" } else { "error" };
    let heading = if message.is_empty() {
        "Opening downloads"
    } else {
        "Link unavailable"
    };
    let detail = if message.is_empty() {
        "Preparing your private access. No access key needed."
    } else {
        message
    };
    let detail = html_escape(detail);
    let body = render_asset_template(
        PORTAL_JOIN_HTML,
        &[
            ("%%PORTA_JOIN_STATE%%", state),
            ("%%PORTA_JOIN_HEADING%%", heading),
            ("%%PORTA_JOIN_DETAIL%%", &detail),
        ],
    );
    let mut response = Response::html(status, body.into_bytes());
    response.set_header("Cache-Control", "no-store");
    response.set_header("Referrer-Policy", "same-origin");
    set_portal_security_headers_without_referrer(&mut response);
    response.without_body_for_head(request)
}

fn serve_portal_script(request: &RequestContext, script: &str) -> Response {
    if !request.is_get_or_head() {
        return Response::not_found();
    }
    let mut response = Response::text(
        200,
        "text/javascript; charset=utf-8",
        script.as_bytes().to_vec(),
    );
    response.set_header("Cache-Control", "no-cache");
    set_portal_security_headers(&mut response);
    response.without_body_for_head(request)
}

fn client_setup_html(profile: Option<&DownloadProfile>) -> String {
    let Some(profile) = profile else {
        return String::new();
    };
    let qr = profile
        .qr_code
        .strip_prefix("data:image/png;base64,")
        .and_then(|encoded| STANDARD.decode(encoded).ok())
        .filter(|image| !image.is_empty())
        .map(|_| format!("<img id=\"setup-qr\" class=\"setup-qr\" src=\"{}\" alt=\"Private Porta profile QR code containing your server and token\">", html_escape(&profile.qr_code)))
        .unwrap_or_else(|| "<p class=\"setup-unavailable\">Profile QR unavailable. Use the server and token below to add your profile manually.</p>".into());
    let notice = if profile.notice.is_empty() {
        String::new()
    } else {
        format!(
            "<p class=\"setup-notice\">{}</p>",
            html_escape(&profile.notice)
        )
    };
    let setup = if profile.setup_uri.is_empty() {
        String::new()
    } else {
        "<div class=\"setup-phone\" data-has-setup=\"1\"><p data-i18n-en=\"On this device: import directly into the Porta app or copy your private setup URI.\" data-i18n-zh=\"在当前设备上：直接一键导入 Porta 客户端，或复制配置链接手动粘贴。\">On this device: import directly into the Porta app or copy your private setup URI.</p><div class=\"setup-quick-actions\"><button id=\"setup-open-app\" class=\"setup-primary\" type=\"button\" data-i18n-en=\"Open in Porta\" data-i18n-zh=\"在 Porta 中一键导入\">Open in Porta</button><button id=\"setup-copy-uri\" type=\"button\" data-i18n-en=\"Copy setup\" data-i18n-zh=\"复制配置链接\">Copy setup</button></div></div>".to_owned()
    };
    let server = html_escape(&profile.server);
    render_asset_template(
        PORTAL_CLIENT_SETUP_HTML,
        &[
            ("%%PORTA_SETUP_NOTICE%%", &notice),
            ("%%PORTA_SETUP_QR%%", &qr),
            ("%%PORTA_SETUP_COPY%%", &setup),
            ("%%PORTA_SETUP_SERVER%%", &server),
        ],
    )
}

fn render_asset_template(template: &str, replacements: &[(&str, &str)]) -> String {
    let mut rendered = String::with_capacity(template.len());
    let mut index = 0;
    while index < template.len() {
        let rest = &template[index..];
        if let Some((token, value)) = replacements
            .iter()
            .find(|(token, _)| rest.starts_with(*token))
        {
            rendered.push_str(value);
            index += token.len();
            continue;
        }
        let character = rest
            .chars()
            .next()
            .expect("template slice should not be empty");
        rendered.push(character);
        index += character.len_utf8();
    }
    rendered
}

/// Describes the signed-in client's account limits, or nothing when the
/// account is unrestricted.
fn account_status_html(client: &super::admin::ClientSummary, now: u64) -> String {
    let mut lines = Vec::new();
    if let Some(expires) = client.expires_at.as_deref().and_then(|value| {
        time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339).ok()
    }) {
        let date = format!(
            "{:04}-{:02}-{:02}",
            expires.year(),
            u8::from(expires.month()),
            expires.day()
        );
        let soon = expires.unix_timestamp() - now as i64 <= 7 * 86_400;
        lines.push((format!("Access until {date} (UTC)"), soon));
    }
    if let Some(quota) = client.monthly_quota_bytes {
        let used = client.quota_used_bytes.unwrap_or(0);
        lines.push((
            format!(
                "{} of {} used this month",
                format_quota_size(used),
                format_quota_size(quota)
            ),
            used >= quota / 10 * 9,
        ));
    }
    if let Some(rate) = client.rate_limit_kbps {
        let rate = rate as f64 / 1000.0;
        lines.push((format!("Speed limited to {rate} Mbit/s"), false));
    }
    if lines.is_empty() {
        return String::new();
    }
    let lines = lines
        .into_iter()
        .map(|(text, warning)| {
            format!(
                "<span{}>{}</span>",
                if warning { " class=\"warning\"" } else { "" },
                html_escape(&text)
            )
        })
        .collect::<String>();
    format!("<div class=\"account-status\"><small>Your access</small>{lines}</div>")
}

fn downloads_page_html(
    client_name: &str,
    host: &str,
    version: &str,
    rows: &str,
    release_tickets: &ReleaseDownloadTickets,
    profile: Option<&DownloadProfile>,
    account: &str,
) -> String {
    let version = html_escape(version);
    let client_name = html_escape(client_name);
    let host = html_escape(host);
    let setup = client_setup_html(profile);
    let checksums = html_escape(&release_tickets.checksums);
    let signature = html_escape(&release_tickets.signature);
    let certificate = html_escape(&release_tickets.certificate);
    render_asset_template(
        PORTAL_DOWNLOADS_HTML,
        &[
            ("%%PORTA_VERSION%%", &version),
            ("%%PORTA_CLIENT_NAME%%", &client_name),
            ("%%PORTA_HOST%%", &host),
            ("%%PORTA_DOWNLOAD_ROWS%%", rows),
            ("%%PORTA_CLIENT_SETUP%%", &setup),
            ("%%PORTA_CHECKSUMS_TICKET%%", &checksums),
            ("%%PORTA_SIGNATURE_TICKET%%", &signature),
            ("%%PORTA_CERTIFICATE_TICKET%%", &certificate),
            ("%%PORTA_ACCOUNT_STATUS%%", account),
        ],
    )
}

pub fn set_portal_security_headers(response: &mut Response) {
    set_portal_security_headers_without_referrer(response);
    response.set_header("Referrer-Policy", "no-referrer");
}

fn set_portal_security_headers_without_referrer(response: &mut Response) {
    set_crawler_policy(response);
    response.set_header(
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'",
    );
    response.set_header(
        "Permissions-Policy",
        "camera=(), microphone=(), geolocation=()",
    );
    response.set_header(
        "Strict-Transport-Security",
        "max-age=31536000; includeSubDomains",
    );
    response.set_header("X-Content-Type-Options", "nosniff");
    response.set_header("X-Frame-Options", "DENY");
}

fn query_parameter(query: &str, key: &str) -> Option<String> {
    parse_form(query.as_bytes(), 8192)?
        .into_iter()
        .find_map(|(candidate, value)| (candidate == key).then_some(value))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key)
        .expect("HMAC accepts keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

pub(crate) fn qr_code_data_uri(payload: &str) -> Result<String, ()> {
    let qr = QrCode::encode(payload.as_bytes())?;
    Ok(format!(
        "data:image/png;base64,{}",
        STANDARD.encode(qr.to_png(512))
    ))
}

// Compact QR Model 2 byte-mode encoder (medium error correction). The implementation
// follows ISO/IEC 18004 and keeps QR generation local, so invitation credentials are
// never sent to an external image service.
struct QrCode {
    version: usize,
    size: usize,
    modules: Vec<bool>,
    function: Vec<bool>,
}

impl QrCode {
    fn encode(data: &[u8]) -> Result<Self, ()> {
        let version = (1..=40)
            .find(|version| {
                let count_bits = if *version <= 9 { 8 } else { 16 };
                4 + count_bits + data.len() * 8 <= qr_data_codewords(*version) * 8
                    && data.len() < (1_usize << count_bits)
            })
            .ok_or(())?;
        let capacity = qr_data_codewords(version);
        let mut bits = Vec::with_capacity(capacity * 8);
        append_bits(&mut bits, 0b0100, 4);
        append_bits(
            &mut bits,
            data.len() as u32,
            if version <= 9 { 8 } else { 16 },
        );
        for byte in data {
            append_bits(&mut bits, u32::from(*byte), 8);
        }
        bits.resize((bits.len() + 4).min(capacity * 8), false);
        while bits.len() % 8 != 0 {
            bits.push(false);
        }
        let mut codewords = pack_bits(&bits);
        for pad in [0xec, 0x11].into_iter().cycle() {
            if codewords.len() >= capacity {
                break;
            }
            codewords.push(pad);
        }
        let size = version * 4 + 17;
        let mut qr = Self {
            version,
            size,
            modules: vec![false; size * size],
            function: vec![false; size * size],
        };
        qr.draw_function_patterns();
        let all = qr.add_ecc_and_interleave(&codewords);
        qr.draw_codewords(&all);
        let mut best_mask = 0;
        let mut best_penalty = u32::MAX;
        for mask in 0..8 {
            qr.apply_mask(mask);
            qr.draw_format_bits(mask);
            let penalty = qr.penalty();
            if penalty < best_penalty {
                best_penalty = penalty;
                best_mask = mask;
            }
            qr.apply_mask(mask);
        }
        qr.apply_mask(best_mask);
        qr.draw_format_bits(best_mask);
        Ok(qr)
    }

    fn index(&self, x: usize, y: usize) -> usize {
        y * self.size + x
    }

    fn set_function(&mut self, x: usize, y: usize, dark: bool) {
        let index = self.index(x, y);
        self.modules[index] = dark;
        self.function[index] = true;
    }

    fn draw_function_patterns(&mut self) {
        for coordinate in 0..self.size {
            self.set_function(6, coordinate, coordinate % 2 == 0);
            self.set_function(coordinate, 6, coordinate % 2 == 0);
        }
        self.draw_finder(3, 3);
        self.draw_finder(self.size - 4, 3);
        self.draw_finder(3, self.size - 4);
        let align = self.alignment_positions();
        for (row, y) in align.iter().enumerate() {
            for (column, x) in align.iter().enumerate() {
                let last = align.len() - 1;
                if !((row == 0 && (column == 0 || column == last)) || (row == last && column == 0))
                {
                    self.draw_alignment(*x, *y);
                }
            }
        }
        self.draw_format_bits(0);
        self.draw_version();
    }

    fn draw_finder(&mut self, center_x: usize, center_y: usize) {
        for dy in -4_i32..=4 {
            for dx in -4_i32..=4 {
                let x = center_x as i32 + dx;
                let y = center_y as i32 + dy;
                if x >= 0 && y >= 0 && x < self.size as i32 && y < self.size as i32 {
                    let distance = dx.abs().max(dy.abs());
                    self.set_function(x as usize, y as usize, distance != 2 && distance != 4);
                }
            }
        }
    }

    fn draw_alignment(&mut self, center_x: usize, center_y: usize) {
        for dy in -2_i32..=2 {
            for dx in -2_i32..=2 {
                self.set_function(
                    (center_x as i32 + dx) as usize,
                    (center_y as i32 + dy) as usize,
                    dx.abs().max(dy.abs()) != 1,
                );
            }
        }
    }

    fn alignment_positions(&self) -> Vec<usize> {
        if self.version == 1 {
            return Vec::new();
        }
        let count = self.version / 7 + 2;
        let step = (self.version * 8 + count * 3 + 5) / (count * 4 - 4) * 2;
        let mut result = (0..count - 1)
            .map(|index| self.size - 7 - index * step)
            .collect::<Vec<_>>();
        result.push(6);
        result.reverse();
        result
    }

    fn draw_format_bits(&mut self, mask: usize) {
        let data = mask as u32;
        let mut remainder = data;
        for _ in 0..10 {
            remainder = (remainder << 1) ^ ((remainder >> 9) * 0x537);
        }
        let bits = (data << 10 | remainder) ^ 0x5412;
        for index in 0..6 {
            self.set_function(8, index, bit(bits, index));
        }
        self.set_function(8, 7, bit(bits, 6));
        self.set_function(8, 8, bit(bits, 7));
        self.set_function(7, 8, bit(bits, 8));
        for index in 9..15 {
            self.set_function(14 - index, 8, bit(bits, index));
        }
        for index in 0..8 {
            self.set_function(self.size - 1 - index, 8, bit(bits, index));
        }
        for index in 8..15 {
            self.set_function(8, self.size - 15 + index, bit(bits, index));
        }
        self.set_function(8, self.size - 8, true);
    }

    fn draw_version(&mut self) {
        if self.version < 7 {
            return;
        }
        let data = self.version as u32;
        let mut remainder = data;
        for _ in 0..12 {
            remainder = (remainder << 1) ^ ((remainder >> 11) * 0x1f25);
        }
        let bits = data << 12 | remainder;
        for index in 0..18 {
            let a = self.size - 11 + index % 3;
            let b = index / 3;
            self.set_function(a, b, bit(bits, index));
            self.set_function(b, a, bit(bits, index));
        }
    }

    fn add_ecc_and_interleave(&self, data: &[u8]) -> Vec<u8> {
        let blocks = QR_MEDIUM_BLOCKS[self.version] as usize;
        let ecc_len = QR_MEDIUM_ECC[self.version] as usize;
        let raw = qr_raw_modules(self.version) / 8;
        let short_blocks = blocks - raw % blocks;
        let short_len = raw / blocks;
        let divisor = reed_solomon_divisor(ecc_len);
        let mut offset = 0;
        let mut split = Vec::with_capacity(blocks);
        for block_index in 0..blocks {
            let data_len = short_len - ecc_len + usize::from(block_index >= short_blocks);
            let mut block = data[offset..offset + data_len].to_vec();
            offset += data_len;
            let ecc = reed_solomon_remainder(&block, &divisor);
            if block_index < short_blocks {
                block.push(0);
            }
            block.extend_from_slice(&ecc);
            split.push(block);
        }
        let mut result = Vec::with_capacity(raw);
        for index in 0..=short_len {
            for (block_index, block) in split.iter().enumerate() {
                if index != short_len - ecc_len || block_index >= short_blocks {
                    result.push(block[index]);
                }
            }
        }
        result
    }

    fn draw_codewords(&mut self, data: &[u8]) {
        let mut bit_index = 0;
        let mut right = self.size - 1;
        while right >= 1 {
            if right == 6 {
                right = 5;
            }
            for vertical in 0..self.size {
                for offset in 0..2 {
                    let x = right - offset;
                    let upward = (right + 1) & 2 == 0;
                    let y = if upward {
                        self.size - 1 - vertical
                    } else {
                        vertical
                    };
                    let index = self.index(x, y);
                    if !self.function[index] && bit_index < data.len() * 8 {
                        self.modules[index] =
                            ((data[bit_index >> 3] >> (7 - (bit_index & 7))) & 1) != 0;
                        bit_index += 1;
                    }
                }
            }
            right = right.saturating_sub(2);
            if right == 0 {
                break;
            }
        }
    }

    fn apply_mask(&mut self, mask: usize) {
        for y in 0..self.size {
            for x in 0..self.size {
                let invert = match mask {
                    0 => (x + y) % 2 == 0,
                    1 => y % 2 == 0,
                    2 => x % 3 == 0,
                    3 => (x + y) % 3 == 0,
                    4 => (x / 3 + y / 2) % 2 == 0,
                    5 => x * y % 2 + x * y % 3 == 0,
                    6 => (x * y % 2 + x * y % 3) % 2 == 0,
                    7 => ((x + y) % 2 + x * y % 3) % 2 == 0,
                    _ => false,
                };
                let index = self.index(x, y);
                if invert && !self.function[index] {
                    self.modules[index] = !self.modules[index];
                }
            }
        }
    }

    fn penalty(&self) -> u32 {
        let mut score = 0;
        for y in 0..self.size {
            score += line_penalty((0..self.size).map(|x| self.modules[self.index(x, y)]));
        }
        for x in 0..self.size {
            score += line_penalty((0..self.size).map(|y| self.modules[self.index(x, y)]));
        }
        for y in 0..self.size - 1 {
            for x in 0..self.size - 1 {
                let color = self.modules[self.index(x, y)];
                if self.modules[self.index(x + 1, y)] == color
                    && self.modules[self.index(x, y + 1)] == color
                    && self.modules[self.index(x + 1, y + 1)] == color
                {
                    score += 3;
                }
            }
        }
        let dark = self.modules.iter().filter(|module| **module).count() as i32;
        let total = (self.size * self.size) as i32;
        score + ((((dark * 20 - total * 10).abs() + total - 1) / total - 1).max(0) * 10) as u32
    }

    fn to_png(&self, dimensions: usize) -> Vec<u8> {
        let border = 4;
        let span = self.size + border * 2;
        let scale = (dimensions / span).max(1);
        let drawn = span * scale;
        let margin = dimensions.saturating_sub(drawn) / 2;
        let row_bytes = dimensions.div_ceil(8);
        let mut image = vec![0xff_u8; (row_bytes + 1) * dimensions];
        for y in 0..dimensions {
            image[y * (row_bytes + 1)] = 0;
        }
        for module_y in 0..self.size {
            for module_x in 0..self.size {
                if !self.modules[self.index(module_x, module_y)] {
                    continue;
                }
                let start_x = margin + (module_x + border) * scale;
                let start_y = margin + (module_y + border) * scale;
                for y in start_y..(start_y + scale).min(dimensions) {
                    for x in start_x..(start_x + scale).min(dimensions) {
                        let byte = y * (row_bytes + 1) + 1 + x / 8;
                        image[byte] &= !(1 << (7 - x % 8));
                    }
                }
            }
        }
        png_grayscale_1bit(dimensions as u32, dimensions as u32, &image)
    }
}

fn append_bits(bits: &mut Vec<bool>, value: u32, count: usize) {
    for index in (0..count).rev() {
        bits.push(((value >> index) & 1) != 0);
    }
}

fn pack_bits(bits: &[bool]) -> Vec<u8> {
    let mut output = vec![0_u8; bits.len() / 8];
    for (index, value) in bits.iter().enumerate() {
        output[index / 8] |= u8::from(*value) << (7 - index % 8);
    }
    output
}

fn bit(value: u32, index: usize) -> bool {
    ((value >> index) & 1) != 0
}

fn qr_raw_modules(version: usize) -> usize {
    let mut result = (16 * version + 128) * version + 64;
    if version >= 2 {
        let align = version / 7 + 2;
        result -= (25 * align - 10) * align - 55;
        if version >= 7 {
            result -= 36;
        }
    }
    result
}

fn qr_data_codewords(version: usize) -> usize {
    qr_raw_modules(version) / 8
        - QR_MEDIUM_ECC[version] as usize * QR_MEDIUM_BLOCKS[version] as usize
}

fn reed_solomon_divisor(degree: usize) -> Vec<u8> {
    let mut result = vec![0_u8; degree];
    result[degree - 1] = 1;
    let mut root = 1_u8;
    for _ in 0..degree {
        for index in 0..degree {
            result[index] = reed_solomon_multiply(result[index], root);
            if index + 1 < degree {
                result[index] ^= result[index + 1];
            }
        }
        root = reed_solomon_multiply(root, 2);
    }
    result
}

fn reed_solomon_remainder(data: &[u8], divisor: &[u8]) -> Vec<u8> {
    let mut result = vec![0_u8; divisor.len()];
    for byte in data {
        let factor = byte ^ result[0];
        result.rotate_left(1);
        *result.last_mut().expect("nonempty divisor") = 0;
        for (value, coefficient) in result.iter_mut().zip(divisor) {
            *value ^= reed_solomon_multiply(*coefficient, factor);
        }
    }
    result
}

fn reed_solomon_multiply(left: u8, right: u8) -> u8 {
    let mut product = 0_u8;
    for index in (0..8).rev() {
        product = (product << 1) ^ ((product >> 7) * 0x1d);
        product ^= ((right >> index) & 1) * left;
    }
    product
}

fn line_penalty<I: Iterator<Item = bool>>(line: I) -> u32 {
    let values = line.collect::<Vec<_>>();
    let mut score = 0;
    let mut run = 1;
    for index in 1..values.len() {
        if values[index] == values[index - 1] {
            run += 1;
            if run == 5 {
                score += 3;
            } else if run > 5 {
                score += 1;
            }
        } else {
            run = 1;
        }
    }
    for window in values.windows(11) {
        let first = [
            true, false, true, true, true, false, true, false, false, false, false,
        ];
        let second = [
            false, false, false, false, true, false, true, true, true, false, true,
        ];
        if window == first || window == second {
            score += 40;
        }
    }
    score
}

fn png_grayscale_1bit(width: u32, height: u32, image: &[u8]) -> Vec<u8> {
    let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut header = Vec::with_capacity(13);
    header.extend_from_slice(&width.to_be_bytes());
    header.extend_from_slice(&height.to_be_bytes());
    header.extend_from_slice(&[1, 0, 0, 0, 0]);
    png_chunk(&mut png, b"IHDR", &header);
    let mut zlib = vec![0x78, 0x01];
    for (index, chunk) in image.chunks(65_535).enumerate() {
        let final_block = index == image.len().saturating_sub(1) / 65_535;
        zlib.push(u8::from(final_block));
        let length = chunk.len() as u16;
        zlib.extend_from_slice(&length.to_le_bytes());
        zlib.extend_from_slice(&(!length).to_le_bytes());
        zlib.extend_from_slice(chunk);
    }
    zlib.extend_from_slice(&adler32(image).to_be_bytes());
    png_chunk(&mut png, b"IDAT", &zlib);
    png_chunk(&mut png, b"IEND", &[]);
    png
}

fn png_chunk(output: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    output.extend_from_slice(&(data.len() as u32).to_be_bytes());
    output.extend_from_slice(kind);
    output.extend_from_slice(data);
    let start = output.len() - data.len() - 4;
    let checksum = crc32(&output[start..]);
    output.extend_from_slice(&checksum.to_be_bytes());
}

fn crc32(data: &[u8]) -> u32 {
    let mut value = u32::MAX;
    for byte in data {
        value ^= u32::from(*byte);
        for _ in 0..8 {
            value = (value >> 1) ^ (0xedb8_8320 & (0_u32.wrapping_sub(value & 1)));
        }
    }
    !value
}

fn adler32(data: &[u8]) -> u32 {
    let mut first = 1_u32;
    let mut second = 0_u32;
    for byte in data {
        first = (first + u32::from(*byte)) % 65_521;
        second = (second + first) % 65_521;
    }
    second << 16 | first
}

const QR_MEDIUM_ECC: [u8; 41] = [
    0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28,
];
const QR_MEDIUM_BLOCKS: [u8; 41] = [
    0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23,
    25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49,
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::abuse::Policy;
    use crate::ops::metrics::Metrics;
    use crate::web::admin::{ClientIdentity, ClientSummary, DeviceSummary};
    use std::net::Ipv4Addr;
    use std::sync::Mutex;
    use std::time::Duration;

    struct Registry {
        enabled: Mutex<bool>,
        token_hash: Mutex<String>,
    }

    impl Registry {
        fn new(token: &str) -> Self {
            Self {
                enabled: Mutex::new(true),
                token_hash: Mutex::new(hash_token(token)),
            }
        }
    }

    impl ClientRegistry for Registry {
        fn list_clients(&self) -> Result<Vec<ClientSummary>, RegistryError> {
            Ok(Vec::new())
        }
        fn create_client<'a>(
            &'a self,
            _: &'a str,
            _: usize,
        ) -> futures_util::future::BoxFuture<'a, Result<(ClientSummary, String), RegistryError>>
        {
            Box::pin(async { Err(RegistryError::Internal) })
        }
        fn update_client<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: usize,
            _: bool,
        ) -> futures_util::future::BoxFuture<'a, Result<ClientSummary, RegistryError>> {
            Box::pin(async { Err(RegistryError::Internal) })
        }
        fn delete_client<'a>(
            &'a self,
            _: &'a str,
        ) -> futures_util::future::BoxFuture<'a, Result<(), RegistryError>> {
            Box::pin(async { Err(RegistryError::Internal) })
        }
        fn rotate_client_token<'a>(
            &'a self,
            _: &'a str,
        ) -> futures_util::future::BoxFuture<'a, Result<String, RegistryError>> {
            Box::pin(async { Err(RegistryError::Internal) })
        }
        fn disconnect<'a>(
            &'a self,
            _: &'a str,
            _: Option<&'a str>,
        ) -> futures_util::future::BoxFuture<'a, Result<usize, RegistryError>> {
            Box::pin(async { Ok(0) })
        }
        fn forget_device<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
        ) -> futures_util::future::BoxFuture<'a, Result<(), RegistryError>> {
            Box::pin(async { Ok(()) })
        }
        fn authenticate_portal(&self, token: &str) -> Result<ClientIdentity, RegistryError> {
            if *self.enabled.lock().unwrap()
                && hash_token(token) == *self.token_hash.lock().unwrap()
            {
                Ok(ClientIdentity {
                    id: "client".into(),
                    name: "Phone".into(),
                })
            } else {
                Err(RegistryError::Unauthorized)
            }
        }
        fn portal_client_active(&self, client_id: &str, token_hash: &str) -> bool {
            client_id == "client"
                && *self.enabled.lock().unwrap()
                && token_hash == *self.token_hash.lock().unwrap()
        }
    }

    #[test]
    fn invitation_is_random_origin_bound_and_admin_key_bound() {
        let claim = ClientAccessClaim {
            client_id: "client".into(),
            token: "client-access-test-token-0123456789".into(),
            expires_at: None,
        };
        let origin = "https://porta.example.com:8443";
        let first = seal_client_access("admin-token-0123456789", origin, &claim).unwrap();
        let second = seal_client_access("admin-token-0123456789", origin, &claim).unwrap();
        assert_ne!(first, second);
        assert_eq!(
            open_client_access("admin-token-0123456789", origin, &first).unwrap(),
            claim
        );
        assert!(
            open_client_access("admin-token-0123456789", "https://other.example", &first).is_err()
        );
        assert!(open_client_access("rotated-admin-token-012345", origin, &first).is_err());
    }

    #[test]
    fn qr_codes_are_local_512_pixel_pngs() {
        let image = qr_code_data_uri("https://porta.example.com/join#invite=private").unwrap();
        let png = STANDARD
            .decode(image.strip_prefix("data:image/png;base64,").unwrap())
            .unwrap();
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(u32::from_be_bytes(png[16..20].try_into().unwrap()), 512);
        assert_eq!(u32::from_be_bytes(png[20..24].try_into().unwrap()), 512);
    }

    #[test]
    fn profile_payload_matches_android_fixture_and_rejects_bad_inputs() {
        let input = ProfileQrInput {
            name: "Example + phone".into(),
            server: "https://[2001:db8::1]:8443".into(),
            token: "example-not-a-secret+123/=&?%".into(),
        };
        assert_eq!(
            profile_qr_payload(&input).unwrap(),
            "porta://profile?name=Example+%2B+phone&server=https%3A%2F%2F%5B2001%3Adb8%3A%3A1%5D%3A8443&token=example-not-a-secret%2B123%2F%3D%26%3F%25&v=1"
        );
        for server in [
            "http://example.com",
            "https://user@example.com",
            "https://example.com/path",
            "https://example.com?x",
        ] {
            let mut invalid = input.clone();
            invalid.server = server.into();
            assert!(profile_qr_payload(&invalid).is_err());
        }
    }

    #[test]
    fn origin_normalization_and_proxy_rules_match_go() {
        assert_eq!(
            client_access_origin("https://EXAMPLE.com:443/").unwrap(),
            "https://example.com"
        );
        assert_eq!(
            client_access_origin("https://[2001:db8::1]:8443/").unwrap(),
            "https://[2001:db8::1]:8443"
        );
        let mut request = RequestContext::new("POST", "/api/clients")
            .with_host("127.0.0.1:8080")
            .with_header("Origin", "https://porta.example.com")
            .with_header("X-Forwarded-Host", "porta.example.com");
        request.peer_ip = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(!same_origin_portal_request(&request, false));
        assert!(same_origin_portal_request(&request, true));

        // Browsers send "Origin: null" for same-origin form posts from pages
        // without a referrer; Sec-Fetch-Site tells them apart.
        let form = |site: Option<&str>| {
            let request = RequestContext::new("POST", "/access")
                .with_host("vpn.example.com")
                .with_header("Origin", "null");
            match site {
                Some(site) => request.with_header("Sec-Fetch-Site", site),
                None => request,
            }
        };
        assert!(same_origin_portal_request(
            &form(Some("same-origin")),
            false
        ));
        assert!(!same_origin_portal_request(
            &form(Some("cross-site")),
            false
        ));
        assert!(!same_origin_portal_request(&form(None), false));
        let forged = RequestContext::new("POST", "/access")
            .with_host("vpn.example.com")
            .with_header("Origin", "https://vpn.example.com")
            .with_header("Sec-Fetch-Site", "cross-site");
        assert!(!same_origin_portal_request(&forged, false));
    }

    #[test]
    fn join_and_setup_markup_escape_credentials() {
        let request = RequestContext::new("GET", "/join");
        let page = join_response(&request, "<script>secret</script>", 400);
        let page = String::from_utf8(page.body).unwrap();
        assert!(page.contains("data-join-state=\"error\""));
        assert!(!page.contains("<script>secret</script>"));

        let profile = DownloadProfile {
            server: "https://porta.test/\"<server>".into(),
            token: "\" autofocus onfocus=\"alert(1)".into(),
            notice: "<script>alert(1)</script>".into(),
            setup_uri: "porta://profile?v=1&token=\"<setup>".into(),
            ..DownloadProfile::default()
        };
        let setup = client_setup_html(Some(&profile));
        assert!(!setup.contains(&profile.token));
        assert!(!setup.contains(&profile.notice));
        assert!(setup.contains("type=\"password\""));
        assert!(setup.contains("Copy setup"));
    }

    fn assert_private_portal_headers(response: &Response) {
        assert_eq!(
            response.header("Content-Type"),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(response.header("Cache-Control"), Some("no-store"));
        assert_eq!(response.header("Referrer-Policy"), Some("no-referrer"));
        assert_eq!(
            response.header("Content-Security-Policy"),
            Some("default-src 'self'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        );
        assert_eq!(
            response.header("Permissions-Policy"),
            Some("camera=(), microphone=(), geolocation=()")
        );
    }

    #[test]
    fn access_page_restores_go_layout_and_responsive_styles() {
        for (method, invalid, status) in [("GET", false, 200), ("POST", true, 401)] {
            let request = RequestContext::new(method, "/access");
            let response = render_access_page(
                &request,
                false,
                if invalid { ACCESS_DENIED } else { "" },
                status,
            );
            assert_eq!(response.status, status);
            assert_private_portal_headers(&response);
            let page = String::from_utf8(response.body).unwrap();
            for fragment in [
                "font-weight:200 900;font-display:swap",
                ":root[data-theme=\"dark\"]{color-scheme:dark;",
                "*{box-sizing:border-box}",
                "body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:radial-gradient(",
                ".card{width:min(430px,100%);padding:30px;",
                ".brand{display:flex;align-items:center;gap:10px;",
                "<script defer src=\"/assets/web-prefs.js\"></script>",
                "data-lang-toggle",
                "data-theme-toggle",
                "data-pw-toggle=\"token\"",
                "@media(max-width:430px)",
                "<a class=\"brand\" href=\"/\">",
                "<form method=\"post\" action=\"/access\">",
                "<div class=\"field\">",
                "<input id=\"token\" name=\"token\" type=\"password\" autocomplete=\"current-password\" autofocus required>",
                "Credentials are exchanged for a secure, temporary browser session.",
                "href=\"/admin/sign-in\"",
            ] {
                assert!(page.contains(fragment), "missing access design: {fragment}");
            }
            assert_eq!(
                page.contains(
                    "<p class=\"error\" role=\"alert\">Access could not be verified.</p>"
                ),
                invalid
            );
            assert!(!page.contains("%%PORTA_"));
            assert_eq!(page.matches("<script").count(), 1);
            assert!(page.contains("<script defer src=\"/assets/web-prefs.js\"></script>"));
        }
        let head = render_access_page(&RequestContext::new("HEAD", "/access"), false, "", 200);
        assert_eq!(head.status, 200);
        assert_private_portal_headers(&head);
        assert!(head.body.is_empty());
    }

    #[test]
    fn downloads_page_restores_go_layout_and_responsive_styles() {
        let tickets = ReleaseDownloadTickets {
            checksums: "checksums-ticket".into(),
            signature: "signature-ticket".into(),
            certificate: "certificate-ticket".into(),
        };
        let page = downloads_page_html("Phone", "porta.test", "v1.2.3", "", &tickets, None, "");
        for fragment in [
            "@font-face{font-family:\"Mona Sans\";src:url(\"/assets/mona-sans.woff2\") format(\"woff2-variations\");font-weight:200 900;font-display:swap}",
            ":root[data-theme=\"dark\"]{color-scheme:dark;",
            "<script defer src=\"/assets/web-prefs.js\"></script>",
            "data-lang-toggle",
            "data-theme-toggle",
            "<main class=\"page\">",
            "<div class=\"top\">",
            "<div class=\"brand\"><img src=\"/assets/porta-mark.svg\" alt=\"\">Porta</div>",
            "action=\"/portal/logout\"",
            "<section class=\"hero\">",
            "<span class=\"version\">v1.2.3</span>",
            "Phone",
            "<code>https://porta.test</code>",
            "<section class=\"files\" id=\"download-files\">",
            "<div class=\"support\">",
            "<span class=\"release-links\">",
            "@media(max-width:680px)",
            "@media(max-width:430px)",
        ] {
            assert!(page.contains(fragment), "missing downloads design: {fragment}");
        }
        assert!(!page.contains("%%PORTA_"));
    }

    #[test]
    fn downloads_page_escapes_values_without_replacing_injected_template_markers() {
        let name = "<name> & \"' %%PORTA_DOWNLOAD_ROWS%%";
        let host = "porta.test/\"<&' %%PORTA_CLIENT_SETUP%%";
        let version = "<version> & \"' %%PORTA_CLIENT_NAME%%";
        let tickets = ReleaseDownloadTickets {
            checksums: "<checksums> & \"' %%PORTA_SIGNATURE_TICKET%%".into(),
            signature: "<signature> & \"' %%PORTA_CERTIFICATE_TICKET%%".into(),
            certificate: "<certificate> & \"' %%PORTA_VERSION%%".into(),
        };
        let profile = DownloadProfile {
            server: "https://\"<&' %%PORTA_SETUP_TOKEN%% %%PORTA_DOWNLOAD_ROWS%%".into(),
            token: "<private> & \"' %%PORTA_CLIENT_NAME%%".into(),
            notice: "<notice> & \"' %%PORTA_SETUP_SERVER%%".into(),
            setup_uri: "porta://profile?v=1&token=\"<&' %%PORTA_VERSION%%".into(),
            qr_code: "javascript:alert(1)".into(),
        };
        let rows = "<article class=\"download-row\">trusted row</article>";
        let page = downloads_page_html(name, host, version, rows, &tickets, Some(&profile), "");
        for value in [
            name,
            host,
            version,
            &tickets.checksums,
            &tickets.signature,
            &tickets.certificate,
            &profile.server,
            &profile.notice,
        ] {
            assert!(!page.contains(value), "unescaped value: {value}");
            assert!(
                page.contains(&html_escape(value)),
                "missing escaped value: {value}"
            );
        }
        // Raw plaintext token and setup_uri must NEVER be embedded in initial HTML
        // (they are loaded on demand via authenticated POST /portal/api/setup).
        for secret in [&profile.token, &profile.setup_uri] {
            assert!(
                !page.contains(secret),
                "leaked raw secret in HTML: {secret}"
            );
            assert!(
                !page.contains(&html_escape(secret)),
                "leaked escaped secret in HTML: {secret}"
            );
        }
        for (file, ticket) in [
            ("SHA256SUMS", &tickets.checksums),
            ("SHA256SUMS.sig", &tickets.signature),
            ("release-signing-cert.der", &tickets.certificate),
        ] {
            assert!(page.contains(&format!(
                "href=\"/download/{file}?ticket={}\" download",
                html_escape(ticket)
            )));
        }
        assert_eq!(page.matches(rows).count(), 1);
        assert_eq!(page.matches("id=\"client-setup\"").count(), 1);
        assert!(page.contains("id=\"setup-token\" type=\"password\" value=\"\""));
        assert!(page.contains("id=\"setup-open-app\""));
        assert!(!page.contains(&profile.qr_code));
    }

    #[test]
    fn downloads_portal_keeps_all_packages_signed_links_and_client_only_setup() {
        let directory = tempfile::tempdir_in(".").unwrap();
        for (name, ..) in DOWNLOAD_CATALOG {
            std::fs::write(directory.path().join(name), b"package").unwrap();
        }
        std::fs::write(directory.path().join("CLIENT_VERSION"), b"v1.2.3\n").unwrap();
        let client_token = "client-token-0123456789";
        let admin_token = "admin-token-0123456789";
        let registry: Arc<dyn ClientRegistry> = Arc::new(Registry::new(client_token));
        let portal = Portal::new(
            registry,
            admin_token,
            directory.path().to_str().unwrap(),
            false,
        )
        .unwrap();
        let now = 1_000;
        let request_for_token = |token: &str| {
            let sign_in = portal.sign_in(
                &RequestContext::new("POST", "/access")
                    .with_body(format!("token={}", form_urlencode(token)).into_bytes()),
                now,
            );
            assert_eq!(sign_in.status, 303);
            RequestContext::new("GET", "/portal/downloads")
                .with_host("porta.test")
                .with_header(
                    "Cookie",
                    sign_in
                        .header("Set-Cookie")
                        .unwrap()
                        .split(';')
                        .next()
                        .unwrap(),
                )
        };
        let client_request = request_for_token(client_token);
        let admin_request = request_for_token(admin_token);
        for (request, is_client) in [(&client_request, true), (&admin_request, false)] {
            let response = portal.serve_downloads_page(request, now);
            assert_eq!(response.status, 200);
            assert_private_portal_headers(&response);
            let page = String::from_utf8(response.body).unwrap();
            let packages = DOWNLOAD_CATALOG.len();
            assert_eq!(
                page.matches("<article class=\"download-row\">").count(),
                packages
            );
            assert_eq!(page.matches("<span class=\"recommended\">").count(), 1);
            assert_eq!(page.matches("<div class=\"meta\">").count(), packages);
            assert!(page.contains("<span class=\"version\">v1.2.3</span>"));
            for name in DOWNLOAD_CATALOG.iter().map(|artifact| artifact.0).chain([
                "SHA256SUMS",
                "SHA256SUMS.sig",
                "release-signing-cert.der",
            ]) {
                let prefix = format!("href=\"/download/{name}?ticket=");
                let ticket = page
                    .split_once(&prefix)
                    .unwrap()
                    .1
                    .split('"')
                    .next()
                    .unwrap();
                assert!(portal.valid_download_ticket(name, ticket, now), "{name}");
            }
            for fragment in [
                "id=\"client-setup\"",
                "id=\"setup-qr\" class=\"setup-qr\" src=\"data:image/png;base64,",
                "id=\"setup-server\" value=\"https://porta.test\"",
                "id=\"setup-token\" type=\"password\" value=\"\"",
                "id=\"setup-copy-server\"",
                "id=\"setup-copy-token\"",
                "id=\"setup-copy-cli\"",
                "id=\"setup-reveal-token\"",
                "id=\"setup-open-app\"",
                "id=\"setup-copy-uri\"",
                "<script defer src=\"/assets/portal-client.js\"></script>",
            ] {
                assert_eq!(page.contains(fragment), is_client, "{fragment}");
            }
            // Initial HTML must NEVER expose plaintext client or admin tokens.
            assert!(!page.contains(client_token));
            assert!(!page.contains(admin_token));
            assert!(!page.contains("%%PORTA_"));
            assert_eq!(page.matches("<script").count(), 1 + usize::from(is_client));

            // On-demand POST /portal/api/setup enforces client auth & same-origin.
            let mut setup_req = (*request).clone();
            setup_req.method = "POST".into();
            setup_req.path = "/portal/api/setup".into();
            let setup_resp = portal.serve_portal_setup(&setup_req, now);
            if is_client {
                assert_eq!(setup_resp.status, 200);
                let json: serde_json::Value = serde_json::from_slice(&setup_resp.body).unwrap();
                assert_eq!(json["server"], "https://porta.test");
                assert_eq!(json["token"], client_token);
                assert!(json["setup_uri"]
                    .as_str()
                    .unwrap()
                    .starts_with("porta://profile?"));
            } else {
                assert_eq!(setup_resp.status, 401);
            }
            let cross_origin_resp = portal.serve_portal_setup(
                &setup_req
                    .clone()
                    .with_header("Origin", "https://evil.example"),
                now,
            );
            assert_eq!(cross_origin_resp.status, 403);
            let mut head_request = (*request).clone();
            head_request.method = "HEAD".into();
            let head = portal.serve_downloads_page(&head_request, now);
            assert_eq!(head.status, 200);
            assert_private_portal_headers(&head);
            assert!(head.body.is_empty());
        }
        for (name, ..) in DOWNLOAD_CATALOG {
            std::fs::remove_file(directory.path().join(name)).unwrap();
        }
        let empty = portal.serve_downloads_page(&admin_request, now);
        let page = String::from_utf8(empty.body).unwrap();
        assert!(page.contains("<div class=\"empty\"><strong>Downloads are being prepared.</strong><span>Check back shortly.</span></div>"));
        assert!(!page.contains("<article class=\"download-row\">"));
    }

    #[tokio::test]
    async fn imports_do_not_expose_persisted_hashes() {
        let _ = DeviceSummary::default();
        let registry: Arc<dyn ClientRegistry> = Arc::new(Registry::new("client-token-0123456789"));
        let portal = Portal::new(registry, "admin-token-0123456789", "", false).unwrap();
        let request = RequestContext::new("POST", "/access")
            .with_body(b"token=client-token-0123456789".to_vec());
        let response = portal.handle(&request).await.unwrap();
        assert_eq!(response.status, 303);
        assert_eq!(response.header("Location"), Some("/portal/downloads"));
        assert!(response
            .header("Set-Cookie")
            .unwrap()
            .contains("Secure; HttpOnly; SameSite=Strict"));
    }

    #[test]
    fn client_portal_shows_account_limits_only_when_configured() {
        let now = 1_900_000_000;
        assert_eq!(
            account_status_html(&crate::web::admin::ClientSummary::default(), now),
            ""
        );
        let client = crate::web::admin::ClientSummary {
            expires_at: Some("2030-03-15T23:59:59Z".into()),
            monthly_quota_bytes: Some(2 << 30),
            quota_used_bytes: Some(1_950_000_000),
            rate_limit_kbps: Some(5_000),
            ..Default::default()
        };
        let html = account_status_html(&client, now);
        assert!(html.contains("Your access"));
        assert!(html.contains("Access until 2030-03-15 (UTC)"));
        assert!(html.contains("1.8 GB of 2.0 GB used this month"), "{html}");
        assert_eq!(format_quota_size(5 << 40), "5.0 TB");
        assert_eq!(format_quota_size(512), "512 B");
        assert!(html.contains("<span class=\"warning\">"));
        assert!(html.contains("Speed limited to 5 Mbit/s"));
        let page = downloads_page_html(
            "Phone",
            "porta.test",
            "v1",
            "",
            &ReleaseDownloadTickets {
                checksums: String::new(),
                signature: String::new(),
                certificate: String::new(),
            },
            None,
            &html,
        );
        assert!(page.contains("Your access"));
        assert!(!page.contains("%%PORTA_ACCOUNT_STATUS%%"));
    }

    #[tokio::test]
    async fn cross_site_sign_in_and_sign_out_are_rejected() {
        let token = "client-token-0123456789";
        let registry: Arc<dyn ClientRegistry> = Arc::new(Registry::new(token));
        let portal = Portal::new(registry, "admin-token-0123456789", "", false).unwrap();
        let body = format!("token={token}").into_bytes();

        let forged = RequestContext::new("POST", "/access")
            .with_host("porta.example.com")
            .with_header("Origin", "https://attacker.example")
            .with_body(body.clone());
        let response = portal.handle(&forged).await.unwrap();
        assert_eq!(response.status, 403);
        assert!(response.header("Set-Cookie").is_none());

        let same_site = RequestContext::new("POST", "/access")
            .with_host("porta.example.com")
            .with_header("Origin", "https://porta.example.com")
            .with_body(body);
        let response = portal.handle(&same_site).await.unwrap();
        assert_eq!(response.status, 303);
        assert!(response.header("Set-Cookie").is_some());

        let forged = RequestContext::new("POST", "/portal/logout")
            .with_host("porta.example.com")
            .with_header("Origin", "https://attacker.example");
        let response = portal.handle(&forged).await.unwrap();
        assert_eq!(response.status, 403);
        assert!(response.header("Set-Cookie").is_none());
    }

    #[tokio::test]
    async fn access_invitation_redeems_into_client_session() {
        let token = "client-token-0123456789";
        let registry: Arc<dyn ClientRegistry> = Arc::new(Registry::new(token));
        let portal =
            Portal::new(Arc::clone(&registry), "admin-token-0123456789", "", false).unwrap();
        let issued = create_client_access(
            registry.as_ref(),
            "admin-token-0123456789",
            ClientAccessInput {
                origin: "https://porta.example.com:8443".into(),
                token: token.into(),
            },
        );
        assert_eq!(issued.status, 200);
        let value: serde_json::Value = serde_json::from_slice(&issued.body).unwrap();
        let url = value["url"].as_str().unwrap();
        assert!(!url.contains(token));
        let ticket = url.split("#invite=").nth(1).unwrap();
        let request = RequestContext::new("POST", "/join/redeem")
            .with_host("porta.example.com:8443")
            .with_header("Origin", "https://porta.example.com:8443")
            .with_body(format!("ticket={}", form_urlencode(ticket)).into_bytes());
        let response = portal.handle(&request).await.unwrap();
        assert_eq!(response.status, 303);
        assert_eq!(response.header("Location"), Some("/portal/downloads"));
        assert!(response.header("Set-Cookie").is_some());
    }

    #[tokio::test]
    async fn failed_portal_and_invitation_authentication_are_rate_limited() {
        let registry: Arc<dyn ClientRegistry> = Arc::new(Registry::new("client-token-0123456789"));
        let mut portal = Portal::new(registry, "admin-token-0123456789", "", false).unwrap();
        portal.set_abuse_guard(Some(Arc::new(AbuseGuard::new(
            [Policy {
                burst: 1,
                refill_interval: Duration::from_secs(3600),
            }; 4],
            64,
            Duration::from_secs(3600),
            Arc::new(Metrics::default()),
        ))));

        let mut sign_in = RequestContext::new("POST", "/access")
            .with_body(b"token=wrong-token-0123456789".to_vec());
        sign_in.client_ip = Some(Ipv4Addr::new(192, 0, 2, 1).into());
        assert_eq!(portal.handle(&sign_in).await.unwrap().status, 401);
        let limited = portal.handle(&sign_in).await.unwrap();
        assert_eq!(limited.status, 429);
        assert_eq!(limited.header("Retry-After"), Some("5"));

        let mut redeem = RequestContext::new("POST", "/join/redeem")
            .with_host("porta.example.com")
            .with_header("Origin", "https://porta.example.com")
            .with_body(b"ticket=invalid-ticket-value".to_vec());
        redeem.client_ip = Some(Ipv4Addr::new(192, 0, 2, 2).into());
        assert_eq!(portal.handle(&redeem).await.unwrap().status, 401);
        let limited = portal.handle(&redeem).await.unwrap();
        assert_eq!(limited.status, 429);
        assert_eq!(limited.header("Retry-After"), Some("5"));
    }

    #[tokio::test]
    async fn manifest_endpoint_cdn_download_redirect_and_enriched_profile_uri() {
        let client_token = "client-token-0123456789";
        let registry: Arc<dyn ClientRegistry> = Arc::new(Registry::new(client_token));
        let mut portal = Portal::new(registry, "admin-token-0123456789", "", false).unwrap();

        let signing_key = p256::ecdsa::SigningKey::from_bytes((&[7_u8; 32]).into()).unwrap();
        let public_b64 =
            porta_wire::manifest::encode_verifying_key(signing_key.verifying_key()).unwrap();
        let secret = "manifest-shared-secret-xyz";
        let gateway = crate::config::parse_manifest_gateway_spec(
            "https://hk1.porta.example:443;region=hk;weight=250;transport=prefer-h2;dial=203.0.113.10:443",
        )
        .unwrap();
        let publisher = ManifestPublisher::new(
            signing_key,
            Some(Zeroizing::new(secret.to_owned())),
            vec![gateway],
            vec!["https://cdn.example.net/porta-manifest.json".into()],
            vec!["https://223.5.5.5/dns-query".into()],
            Duration::from_secs(3600),
        )
        .unwrap();
        assert_eq!(publisher.public_key_base64(), public_b64);
        portal.set_manifest(Some(Arc::new(publisher)));
        portal.set_download_base_url(Some("https://cdn.example.net/releases".into()));
        portal.set_profile_options(PortalProfileOptions {
            backup_servers: vec!["https://jp1.porta.example".into()],
            transport: Some("prefer-h2".into()),
            doh_urls: vec!["https://223.5.5.5/dns-query".into()],
            relays: Vec::new(),
            manifest_only: false,
            inline_manifest: false,
            bypass_china: false,
            exclude_routes: Vec::new(),
            ws_path: None,
            tls_sni: None,
            thumbprint: None,
            evasion: porta_wire::evasion::EvasionConfig::default(),
            ech_config: None,
        });

        // 1. GET /v1/manifest serves encrypted + signed manifest verifiable with public_b64 & secret,
        // plus ETag + stale-while-revalidate and 304 Not Modified conditional revalidation.
        let manifest_req =
            RequestContext::new("GET", "/v1/manifest").with_host("hk1.porta.example");
        let manifest_resp = portal.handle(&manifest_req).await.unwrap();
        assert_eq!(manifest_resp.status, 200);
        assert_eq!(
            manifest_resp.header("Cache-Control"),
            Some("public, max-age=60, stale-while-revalidate=300")
        );
        let etag = manifest_resp
            .header("ETag")
            .expect("ETag header")
            .to_owned();
        let cond_req = RequestContext::new("GET", "/v1/manifest")
            .with_host("hk1.porta.example")
            .with_header("If-None-Match", &etag);
        let cond_resp = portal.handle(&cond_req).await.unwrap();
        assert_eq!(cond_resp.status, 304);
        assert!(cond_resp.body.is_empty());
        assert_eq!(cond_resp.header("ETag"), Some(etag.as_str()));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let decoded = porta_client::manifest::decode_manifest_document(
            &manifest_resp.body,
            &public_b64,
            Some(secret.as_bytes()),
            now as i64,
            None,
        )
        .unwrap();
        assert_eq!(decoded.gateways.len(), 1);
        assert_eq!(decoded.gateways[0].url, "https://hk1.porta.example:443");
        assert_eq!(decoded.gateways[0].region, "hk");
        assert_eq!(decoded.gateways[0].weight, 250);

        // 2. Sign in to /portal/downloads -> verify CDN rows + enriched porta://profile URI.
        let sign_in = RequestContext::new("POST", "/access")
            .with_host("hk1.porta.example")
            .with_header("Origin", "https://hk1.porta.example")
            .with_body(format!("token={client_token}").into_bytes());
        let sign_in_resp = portal.handle(&sign_in).await.unwrap();
        let cookie = sign_in_resp
            .header("Set-Cookie")
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();

        let dl_page_req = RequestContext::new("GET", "/portal/downloads")
            .with_host("hk1.porta.example")
            .with_header("Cookie", &cookie);
        let dl_page_resp = portal.handle(&dl_page_req).await.unwrap();
        assert_eq!(dl_page_resp.status, 200);
        let html = String::from_utf8(dl_page_resp.body).unwrap();
        assert!(html.contains("<span>CDN</span>"), "{html}");
        assert!(
            !html.contains(client_token),
            "plaintext token leaked in HTML"
        );

        let setup_resp = portal
            .handle(
                &RequestContext::new("POST", "/portal/api/setup")
                    .with_host("hk1.porta.example")
                    .with_header("Origin", "https://hk1.porta.example")
                    .with_header("Cookie", &cookie),
            )
            .await
            .unwrap();
        assert_eq!(setup_resp.status, 200);
        let setup_json: serde_json::Value = serde_json::from_slice(&setup_resp.body).unwrap();
        let uri_attr = setup_json["setup_uri"].as_str().unwrap().to_owned();
        let parsed_uri = porta_wire::profile::ProfileUri::parse(&uri_attr).unwrap();
        assert_eq!(parsed_uri.server, "https://hk1.porta.example");
        assert_eq!(parsed_uri.backup_servers, vec!["https://jp1.porta.example"]);
        assert_eq!(
            parsed_uri.transport,
            porta_wire::manifest::ManifestTransport::PreferH2
        );
        assert_eq!(parsed_uri.manifest_key, public_b64);
        assert_eq!(parsed_uri.manifest_secret, secret);
        assert_eq!(
            parsed_uri.manifest_urls,
            vec!["https://cdn.example.net/porta-manifest.json"]
        );
        assert_eq!(parsed_uri.doh_urls, vec!["https://223.5.5.5/dns-query"]);

        // 3. Verify 302 CDN download redirect and allowlist protection.
        let ticket = html
            .split("href=\"/download/porta-client-windows-amd64.zip?ticket=")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let dl_req = RequestContext::new(
            "GET",
            format!("/download/porta-client-windows-amd64.zip?ticket={ticket}"),
        )
        .with_host("hk1.porta.example");
        let dl_resp = portal.handle(&dl_req).await.unwrap();
        assert_eq!(dl_resp.status, 302);
        assert_eq!(
            dl_resp.header("Location"),
            Some("https://cdn.example.net/releases/porta-client-windows-amd64.zip")
        );

        // Non-catalog artifact must never redirect even with a valid session cookie.
        let bad_req = RequestContext::new("GET", "/download/arbitrary.bin")
            .with_host("hk1.porta.example")
            .with_header("Cookie", &cookie);
        let bad_resp = portal.handle(&bad_req).await.unwrap();
        assert_eq!(bad_resp.status, 404);
    }

    #[tokio::test]
    async fn manifest_only_profile_omits_primary_origin_embeds_relays_and_renders_large_qr() {
        let client_token = "client-token-0123456789abcdef0123456789abcdef";
        let registry: Arc<dyn ClientRegistry> = Arc::new(Registry::new(client_token));
        let mut portal = Portal::new(registry, "admin-token-0123456789", "", false).unwrap();

        let signing_key = p256::ecdsa::SigningKey::from_bytes((&[11_u8; 32]).into()).unwrap();
        let public_b64 =
            porta_wire::manifest::encode_verifying_key(signing_key.verifying_key()).unwrap();
        let secret = "manifest-aes256-secret-key-for-china";
        let gateway = crate::config::parse_manifest_gateway_spec(
            "https://hk1.porta.example:443;region=hk;weight=300;transport=prefer-h2;dial=203.0.113.10:443",
        )
        .unwrap();
        let publisher = ManifestPublisher::new(
            signing_key,
            Some(Zeroizing::new(secret.to_owned())),
            vec![gateway],
            vec![
                "https://pub-r2.example.net/manifest.json".into(),
                "https://cdn-mirror.example.org/manifest.json".into(),
                "dns:_porta.manifest.example.net".into(),
            ],
            vec![
                "https://1.0.0.1/dns-query".into(),
                "https://223.5.5.5/dns-query".into(),
            ],
            Duration::from_secs(3600),
        )
        .unwrap();
        portal.set_manifest(Some(Arc::new(publisher)));
        portal.set_profile_options(PortalProfileOptions {
            backup_servers: vec![
                "https://hk1.porta.example".into(),
                "https://jp1.porta.example".into(),
            ],
            transport: Some("prefer-h2".into()),
            doh_urls: vec!["auto".into(), "https://223.5.5.5/dns-query".into()],
            relays: vec![
                "https://hk1.porta.example=203.0.113.10:443".into(),
                "https://jp1.porta.example=198.51.100.20:443".into(),
            ],
            manifest_only: true,
            inline_manifest: true,
            bypass_china: true,
            exclude_routes: vec!["36.0.0.0/10".into()],
            ws_path: Some("/api/v2/realtime".into()),
            tls_sni: Some("cdn.cloudflare.com".into()),
            thumbprint: Some(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            ),
            evasion: porta_wire::evasion::EvasionConfig::default(),
            ech_config: None,
        });

        let sign_in = RequestContext::new("POST", "/access")
            .with_host("control-plane-only.porta.example")
            .with_header("Origin", "https://control-plane-only.porta.example")
            .with_body(format!("token={client_token}").into_bytes());
        let sign_in_resp = portal.handle(&sign_in).await.unwrap();
        let cookie = sign_in_resp
            .header("Set-Cookie")
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();

        let dl_resp = portal
            .handle(
                &RequestContext::new("GET", "/portal/downloads")
                    .with_host("control-plane-only.porta.example")
                    .with_header("Cookie", &cookie),
            )
            .await
            .unwrap();
        assert_eq!(dl_resp.status, 200);
        let html = String::from_utf8(dl_resp.body).unwrap();

        let setup_resp = portal
            .handle(
                &RequestContext::new("POST", "/portal/api/setup")
                    .with_host("ctrl.porta.example")
                    .with_header("Origin", "https://ctrl.porta.example")
                    .with_header("Cookie", &cookie),
            )
            .await
            .unwrap();
        assert_eq!(setup_resp.status, 200);
        let setup_json: serde_json::Value = serde_json::from_slice(&setup_resp.body).unwrap();
        let uri_attr = setup_json["setup_uri"].as_str().unwrap().to_owned();
        assert!(
            uri_attr.len() > 550,
            "expected multi-mirror decentralized URI > 550 bytes, got {}",
            uri_attr.len()
        );
        // QR PNG must still encode cleanly even for 550+ byte decentralized URIs!
        assert!(
            html.contains("id=\"setup-qr\" class=\"setup-qr\" src=\"data:image/png;base64,"),
            "QR PNG missing for large manifest URI"
        );

        let parsed = porta_wire::profile::ProfileUri::parse(&uri_attr).unwrap();
        // Control-plane hostname is NEVER exposed as a tunnel target when manifest_only=true.
        assert_eq!(parsed.server, "");
        assert!(!uri_attr.contains("control-plane-only.porta.example"));
        assert_eq!(
            parsed.backup_servers,
            vec!["https://hk1.porta.example", "https://jp1.porta.example"]
        );
        assert_eq!(
            parsed.relays,
            vec![
                "https://hk1.porta.example=203.0.113.10:443",
                "https://jp1.porta.example=198.51.100.20:443",
            ]
        );
        assert_eq!(parsed.manifest_key, public_b64);
        assert_eq!(parsed.manifest_secret, secret);
        assert_eq!(parsed.manifest_urls.len(), 4);
        assert!(parsed.manifest_urls[3].starts_with("inline:"));
        let (inline_decoded, _) = porta_client::manifest::decode_first_inline_manifest(
            &parsed.manifest_urls,
            &public_b64,
            Some(secret.as_bytes()),
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(inline_decoded.gateways.len(), 1);
        assert_eq!(
            inline_decoded.gateways[0].url,
            "https://hk1.porta.example:443"
        );
    }

    #[test]
    fn manifest_publisher_scales_load_drains_on_upstream_loss_and_dual_signs_rotations() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let old_key = p256::ecdsa::SigningKey::from_bytes((&[0x31_u8; 32]).into()).unwrap();
        let new_key = p256::ecdsa::SigningKey::from_bytes((&[0x32_u8; 32]).into()).unwrap();
        let old_pub = porta_wire::manifest::encode_verifying_key(old_key.verifying_key()).unwrap();
        let new_pub = porta_wire::manifest::encode_verifying_key(new_key.verifying_key()).unwrap();

        let hk = crate::config::parse_manifest_gateway_spec(
            "https://hk1.porta.example:443;region=hk;weight=300;transport=prefer-h2",
        )
        .unwrap();
        let jp = crate::config::parse_manifest_gateway_spec(
            "https://jp1.porta.example:443;region=jp;weight=100;transport=auto",
        )
        .unwrap();

        let active = Arc::new(AtomicUsize::new(20));
        let healthy = Arc::new(AtomicBool::new(true));
        let active_ref = Arc::clone(&active);
        let healthy_ref = Arc::clone(&healthy);
        let publisher = ManifestPublisher::new(
            new_key,
            None,
            vec![hk, jp],
            Vec::new(),
            Vec::new(),
            Duration::from_secs(3600),
        )
        .unwrap()
        .with_extra_signing_keys(vec![old_key])
        .unwrap()
        .with_local_load(
            Some("https://hk1.porta.example".into()),
            Arc::new(move || LocalNodeLoad {
                active_tunnels: active_ref.load(Ordering::Relaxed),
                max_tunnels: Some(100),
                healthy: healthy_ref.load(Ordering::Relaxed),
                ..LocalNodeLoad::default()
            }),
        );
        assert_eq!(
            publisher.public_key_base64(),
            format!("{new_pub},{old_pub}")
        );

        let now = 1_700_000_500_u64;
        // 1. At 20% load: full configured weight (300), verifiable by both old & new keys.
        let doc_normal = publisher.render(None, now).unwrap();
        let decoded_old = porta_client::manifest::decode_manifest_document(
            doc_normal.as_bytes(),
            &old_pub,
            None,
            now as i64,
            None,
        )
        .unwrap();
        let decoded_new = porta_client::manifest::decode_manifest_document(
            doc_normal.as_bytes(),
            &new_pub,
            None,
            now as i64,
            None,
        )
        .unwrap();
        assert_eq!(decoded_old, decoded_new);
        assert_eq!(decoded_new.gateways[0].weight, 300);
        assert_eq!(decoded_new.gateways[1].weight, 100);

        // 2. At 85% load (> 70% threshold): local weight scales down (~150) while sibling stays 100.
        active.store(85, Ordering::Relaxed);
        let doc_busy = publisher.render(None, now + 1).unwrap();
        let busy = porta_client::manifest::decode_manifest_document(
            doc_busy.as_bytes(),
            &old_pub,
            None,
            (now + 1) as i64,
            None,
        )
        .unwrap();
        assert_eq!(busy.gateways[0].weight, 150);
        assert_eq!(busy.gateways[1].weight, 100);

        // 3. At 100% saturation: local gateway advertises weight=0 (drain/standby).
        active.store(100, Ordering::Relaxed);
        let doc_full = publisher.render(None, now + 2).unwrap();
        let full = porta_client::manifest::decode_manifest_document(
            doc_full.as_bytes(),
            &new_pub,
            None,
            (now + 2) as i64,
            None,
        )
        .unwrap();
        assert_eq!(full.gateways[0].weight, 0);
        assert_eq!(full.gateways[1].weight, 100);

        // 4. Disconnected upstream relay also drains local gateway (weight=0) even at low load.
        active.store(5, Ordering::Relaxed);
        healthy.store(false, Ordering::Relaxed);
        let doc_unhealthy = publisher.render(None, now + 3).unwrap();
        let unhealthy = porta_client::manifest::decode_manifest_document(
            doc_unhealthy.as_bytes(),
            &new_pub,
            None,
            (now + 3) as i64,
            None,
        )
        .unwrap();
        assert_eq!(unhealthy.gateways[0].weight, 0);

        // 5. Monthly bandwidth budget drains smoothly above 80% and hits 0 at 100%.
        let cap = crate::config::parse_byte_limit("2TiB").unwrap();
        assert_eq!(cap, 2_199_023_255_552);
        assert_eq!(
            scale_gateway_weight(
                300,
                LocalNodeLoad {
                    monthly_bytes: (cap / 10) * 8,
                    max_monthly_bytes: Some(cap),
                    ..LocalNodeLoad::default()
                }
            ),
            300
        );
        assert_eq!(
            scale_gateway_weight(
                300,
                LocalNodeLoad {
                    monthly_bytes: (cap / 10) * 9,
                    max_monthly_bytes: Some(cap),
                    ..LocalNodeLoad::default()
                }
            ),
            150
        );
        assert_eq!(
            scale_gateway_weight(
                300,
                LocalNodeLoad {
                    monthly_bytes: cap,
                    max_monthly_bytes: Some(cap),
                    ..LocalNodeLoad::default()
                }
            ),
            0
        );
    }

    #[tokio::test]
    async fn stealth_manifest_path_hides_default_endpoint_and_embeds_custom_manifest_url() {
        let client_token = "client-token-0123456789abcdef0123456789abcdef";
        let registry: Arc<dyn ClientRegistry> = Arc::new(Registry::new(client_token));
        let mut portal = Portal::new(registry, "admin-token-0123456789", "", false).unwrap();

        let signing_key = p256::ecdsa::SigningKey::from_bytes((&[0x44_u8; 32]).into()).unwrap();
        let public_b64 =
            porta_wire::manifest::encode_verifying_key(signing_key.verifying_key()).unwrap();
        let gateway = crate::config::parse_manifest_gateway_spec(
            "https://hk1.porta.example:443;region=hk;weight=200;transport=prefer-h2;ws_path=/api/v2/realtime",
        )
        .unwrap();
        let publisher = ManifestPublisher::new(
            signing_key,
            None,
            vec![gateway],
            Vec::new(),
            Vec::new(),
            Duration::from_secs(3600),
        )
        .unwrap()
        .with_manifest_path("/feeds/v1/catalog.json");
        assert_eq!(publisher.manifest_path(), "/feeds/v1/catalog.json");
        portal.set_manifest(Some(Arc::new(publisher)));

        // 1. Default `/v1/manifest` returns `None` so active probes fall through to camouflage.
        let default_req = RequestContext::new("GET", "/v1/manifest").with_host("hk1.porta.example");
        assert!(portal.handle(&default_req).await.is_none());

        // 2. Configured stealth path serves the signed manifest and supports ETag 304.
        let custom_req =
            RequestContext::new("GET", "/feeds/v1/catalog.json").with_host("hk1.porta.example");
        let custom_resp = portal.handle(&custom_req).await.unwrap();
        assert_eq!(custom_resp.status, 200);
        let etag = custom_resp.header("ETag").unwrap().to_owned();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let decoded = porta_client::manifest::decode_manifest_document(
            &custom_resp.body,
            &public_b64,
            None,
            now as i64,
            None,
        )
        .unwrap();
        assert_eq!(decoded.gateways.len(), 1);
        assert_eq!(decoded.gateways[0].ws_path, "/api/v2/realtime");

        let cond_req = RequestContext::new("GET", "/feeds/v1/catalog.json")
            .with_host("hk1.porta.example")
            .with_header("If-None-Match", &etag);
        assert_eq!(portal.handle(&cond_req).await.unwrap().status, 304);

        // 3. Portal profile setup URI automatically points `manifest=` at the stealth path.
        let sign_in = RequestContext::new("POST", "/access")
            .with_host("hk1.porta.example")
            .with_header("Origin", "https://hk1.porta.example")
            .with_body(format!("token={client_token}").into_bytes());
        let cookie = portal
            .handle(&sign_in)
            .await
            .unwrap()
            .header("Set-Cookie")
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let dl_resp = portal
            .handle(
                &RequestContext::new("GET", "/portal/downloads")
                    .with_host("hk1.porta.example")
                    .with_header("Cookie", &cookie),
            )
            .await
            .unwrap();
        assert_eq!(dl_resp.status, 200);
        let setup_resp = portal
            .handle(
                &RequestContext::new("POST", "/portal/api/setup")
                    .with_host("hk1.porta.example")
                    .with_header("Origin", "https://hk1.porta.example")
                    .with_header("Cookie", &cookie),
            )
            .await
            .unwrap();
        assert_eq!(setup_resp.status, 200);
        let setup_json: serde_json::Value = serde_json::from_slice(&setup_resp.body).unwrap();
        let uri_attr = setup_json["setup_uri"].as_str().unwrap().to_owned();
        let parsed = porta_wire::profile::ProfileUri::parse(&uri_attr).unwrap();
        assert_eq!(
            parsed.manifest_urls,
            vec!["https://hk1.porta.example/feeds/v1/catalog.json"]
        );
    }

    #[tokio::test]
    async fn manifest_endpoint_negotiates_gzip_and_exports_static_r2_files() {
        let dir = tempfile::tempdir_in(".").unwrap();
        let export_path = dir.path().join("r2-sync").join("manifest.json");
        let export_gz_path = dir.path().join("r2-sync").join("manifest.json.gz");

        let signing = p256::ecdsa::SigningKey::from_bytes((&[55_u8; 32]).into()).unwrap();
        let pub_b64 = porta_wire::manifest::encode_verifying_key(signing.verifying_key()).unwrap();
        let gateways = (1..=8)
            .map(|idx| porta_wire::manifest::ManifestGateway {
                url: format!("https://gw{idx}.global-edge.example"),
                region: format!("ap-east-{idx}"),
                weight: 100,
                dial: vec![format!("198.51.100.{idx}:443").parse().unwrap()],
                transport: porta_wire::manifest::ManifestTransport::Auto,
                thumbprint: String::new(),
                sni: "cdn.cloudflare.com".to_owned(),
                ws_path: "/v1/ws".to_owned(),
                evasion: porta_wire::evasion::EvasionConfig::default(),
                ech_config: String::new(),
            })
            .collect::<Vec<_>>();
        let publisher = Arc::new(
            ManifestPublisher::new(
                signing,
                None,
                gateways,
                vec!["https://pub-r2.example/manifest.json".to_owned()],
                vec!["https://223.5.5.5/dns-query".to_owned()],
                std::time::Duration::from_secs(3600),
            )
            .unwrap()
            .with_export_path(Some(export_path.clone())),
        );

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        publisher.export_now(now).unwrap();
        assert!(export_path.is_file());
        assert!(export_gz_path.is_file());
        let exported_raw = std::fs::read(&export_path).unwrap();
        let exported_gz = std::fs::read(&export_gz_path).unwrap();
        assert!(
            exported_gz.len() < exported_raw.len(),
            "gzip export ({} B) should be smaller than raw JSON ({} B)",
            exported_gz.len(),
            exported_raw.len()
        );
        let gunzipped = porta_client::manifest::gunzip_manifest_bounded(&exported_gz).unwrap();
        assert_eq!(gunzipped, exported_raw);

        let registry: Arc<dyn ClientRegistry> = Arc::new(Registry::new(
            "client-token-0123456789abcdef0123456789abcdef",
        ));
        let mut portal = Portal::new(registry, "admin-token-0123456789", "", false).unwrap();
        portal.set_manifest(Some(publisher));

        // 1. Plain request without Accept-Encoding gets uncompressed JSON and base ETag.
        let plain_resp = portal
            .handle(&RequestContext::new("GET", "/v1/manifest").with_host("gw1.example"))
            .await
            .unwrap();
        assert_eq!(plain_resp.status, 200);
        assert!(plain_resp.header("Content-Encoding").is_none());
        assert_eq!(plain_resp.header("Vary"), Some("Accept-Encoding"));
        let plain_etag = plain_resp.header("ETag").unwrap().to_owned();
        assert!(!plain_etag.contains("-gzip"));

        // 2. Request with Accept-Encoding: br, gzip;q=0.9 gets gzip body and distinct -gzip ETag!
        let gz_resp = portal
            .handle(
                &RequestContext::new("GET", "/v1/manifest")
                    .with_host("gw1.example")
                    .with_header("Accept-Encoding", "br, gzip;q=0.9"),
            )
            .await
            .unwrap();
        assert_eq!(gz_resp.status, 200);
        assert_eq!(gz_resp.header("Content-Encoding"), Some("gzip"));
        let gz_etag = gz_resp.header("ETag").unwrap().to_owned();
        assert!(gz_etag.ends_with("-gzip\""), "{gz_etag}");
        assert_ne!(gz_etag, plain_etag);
        let decoded = porta_client::manifest::decode_manifest_document(
            &porta_client::manifest::gunzip_manifest_bounded(&gz_resp.body).unwrap(),
            &pub_b64,
            None,
            now as i64,
            None,
        )
        .unwrap();
        assert_eq!(decoded.gateways.len(), 8);

        // 3. Conditional If-None-Match with -gzip ETag returns 304 Not Modified; plain ETag does not collide!
        let not_mod = portal
            .handle(
                &RequestContext::new("GET", "/v1/manifest")
                    .with_host("gw1.example")
                    .with_header("Accept-Encoding", "gzip")
                    .with_header("If-None-Match", &gz_etag),
            )
            .await
            .unwrap();
        assert_eq!(not_mod.status, 304);

        let mismatch_encoding = portal
            .handle(
                &RequestContext::new("GET", "/v1/manifest")
                    .with_host("gw1.example")
                    .with_header("Accept-Encoding", "gzip;q=0")
                    .with_header("If-None-Match", &gz_etag),
            )
            .await
            .unwrap();
        assert_eq!(mismatch_encoding.status, 200);
        assert!(mismatch_encoding.header("Content-Encoding").is_none());
    }

    #[test]
    fn zero_base_weight_stays_zero_under_high_tunnel_and_bandwidth_load() {
        let load = LocalNodeLoad {
            active_tunnels: 85,
            max_tunnels: Some(100),
            monthly_bytes: 900,
            max_monthly_bytes: Some(1_000),
            healthy: true,
        };
        assert_eq!(scale_gateway_weight(0, load), 0);
    }

    #[tokio::test]
    async fn version_endpoint_serves_semver_only_when_public_portal_enabled() {
        let registry: Arc<dyn ClientRegistry> = Arc::new(Registry::new(
            "client-token-0123456789abcdef0123456789abcdef",
        ));
        let portal = Portal::new(registry.clone(), "admin-token-0123456789", "", false).unwrap();
        let resp = portal
            .handle(&RequestContext::new("GET", "/v1/version").with_host("gw.example"))
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(body["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(body["portal_path"], "/portal/downloads");

        // When staged CLIENT_VERSION is present, /v1/version advertises it.
        let dl_dir = tempfile::tempdir().unwrap();
        std::fs::write(dl_dir.path().join("CLIENT_VERSION"), b"v9.8.7\n").unwrap();
        let staged_portal = Portal::new(
            registry.clone(),
            "admin-token-0123456789",
            dl_dir.path().to_str().unwrap(),
            false,
        )
        .unwrap();
        let staged_resp = staged_portal
            .handle(&RequestContext::new("GET", "/v1/version").with_host("gw.example"))
            .await
            .unwrap();
        assert_eq!(staged_resp.status, 200);
        let staged_body: serde_json::Value = serde_json::from_slice(&staged_resp.body).unwrap();
        assert_eq!(staged_body["version"], "9.8.7");

        let mut stealth =
            Portal::new(registry.clone(), "admin-token-0123456789", "", false).unwrap();
        stealth.set_public_portal_disabled(true);
        assert!(stealth
            .handle(&RequestContext::new("GET", "/v1/version").with_host("gw.example"))
            .await
            .is_none());
        assert!(stealth
            .handle(
                &RequestContext::new("POST", "/v1/portal-ticket")
                    .with_host("gw.example")
                    .with_header(
                        "Authorization",
                        "Bearer client-token-0123456789abcdef0123456789abcdef",
                    )
            )
            .await
            .is_none());
    }

    #[tokio::test]
    async fn portal_ticket_mints_expiring_invite_and_enforces_auth_and_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let artifact = "porta-client-linux-amd64";
        std::fs::write(dir.path().join(artifact), b"release-binary").unwrap();
        let token = "client-token-0123456789abcdef0123456789abcdef";
        let reg = Arc::new(Registry::new(token));
        let registry: Arc<dyn ClientRegistry> = reg.clone();
        let portal = Portal::new(
            Arc::clone(&registry),
            "admin-token-0123456789",
            dir.path().to_str().unwrap(),
            false,
        )
        .unwrap();

        // Missing or wrong bearer token is rejected.
        let unauth = portal
            .handle(&RequestContext::new("POST", "/v1/portal-ticket").with_host("gw.example:8443"))
            .await
            .unwrap();
        assert_eq!(unauth.status, 401);

        let wrong = portal
            .handle(
                &RequestContext::new("POST", "/v1/portal-ticket")
                    .with_host("gw.example:8443")
                    .with_header("Authorization", "Bearer wrong-token-0123456789abcdef"),
            )
            .await
            .unwrap();
        assert_eq!(wrong.status, 401);

        // Valid bearer token mints a 15-minute, downloads-only /join#invite= URL without exposing raw token.
        let resp = portal
            .handle(
                &RequestContext::new("POST", "/v1/portal-ticket")
                    .with_host("gw.example:8443")
                    .with_header("Authorization", format!("Bearer {token}")),
            )
            .await
            .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.header("Cache-Control"), Some("private, no-store"));
        let body: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        let url = body["url"].as_str().unwrap();
        assert!(url.starts_with("https://gw.example:8443/join#invite="));
        assert!(!url.contains(token));
        assert_eq!(body["expires_in"], 900);
        assert_eq!(body["scope"], "downloads");

        // Download ticket is domain-separated from full client onboarding invites.
        let ticket = url.split("#invite=").nth(1).unwrap();
        assert!(
            open_client_access("admin-token-0123456789", "https://gw.example:8443", ticket)
                .is_err()
        );
        let claim =
            open_download_access("admin-token-0123456789", "https://gw.example:8443", ticket)
                .unwrap();
        assert_eq!(claim.client_id, "client");
        assert_eq!(claim.token_hash, hash_token(token));

        // Ticket redeems cleanly into a /portal/downloads session before expiry.
        let redeem = RequestContext::new("POST", "/join/redeem")
            .with_host("gw.example:8443")
            .with_header("Origin", "https://gw.example:8443")
            .with_body(format!("ticket={ticket}").into_bytes());
        let ok = portal.handle(&redeem).await.unwrap();
        assert_eq!(ok.status, 303);
        assert_eq!(ok.header("Location"), Some("/portal/downloads"));
        let cookie = ok
            .header("Set-Cookie")
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();

        // DownloadsOnly session can render /portal/downloads (without setup/QR/token) and fetch /download/*.
        let dl_page = portal
            .handle(
                &RequestContext::new("GET", "/portal/downloads")
                    .with_host("gw.example:8443")
                    .with_header("Cookie", &cookie),
            )
            .await
            .unwrap();
        assert_eq!(dl_page.status, 200);
        let dl_html = String::from_utf8(dl_page.body).unwrap();
        assert!(dl_html.contains(artifact));
        assert!(!dl_html.contains("id=\"client-setup\""));
        assert!(!dl_html.contains("id=\"setup-qr\""));
        assert!(!dl_html.contains("id=\"setup-token\""));
        assert!(!dl_html.contains(token));

        let dl_file = portal
            .handle(
                &RequestContext::new("GET", format!("/download/{artifact}"))
                    .with_host("gw.example:8443")
                    .with_header("Cookie", &cookie),
            )
            .await
            .unwrap();
        assert_eq!(dl_file.status, 200);

        // DownloadsOnly session is strictly denied setup credential export, account read, and device revocation.
        let setup_denied = portal
            .handle(
                &RequestContext::new("POST", "/portal/api/setup")
                    .with_host("gw.example:8443")
                    .with_header("Origin", "https://gw.example:8443")
                    .with_header("Cookie", &cookie),
            )
            .await
            .unwrap();
        assert_eq!(setup_denied.status, 403);

        let account_denied = portal
            .handle(
                &RequestContext::new("GET", "/portal/api/account")
                    .with_host("gw.example:8443")
                    .with_header("Cookie", &cookie),
            )
            .await
            .unwrap();
        assert_eq!(account_denied.status, 403);

        let forget_denied = portal
            .handle(
                &RequestContext::new("DELETE", "/portal/api/devices/dev-1")
                    .with_host("gw.example:8443")
                    .with_header("Origin", "https://gw.example:8443")
                    .with_header("Cookie", &cookie),
            )
            .await
            .unwrap();
        assert_eq!(forget_denied.status, 403);

        // Expired ticket is rejected by redeem_client_access.
        let expired_now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .saturating_add(1000);
        let expired = portal.redeem_client_access(&redeem, expired_now);
        assert_eq!(expired.status, 401);
        assert!(expired.header("Set-Cookie").is_none());

        // Disabling the client immediately revokes both active DownloadsOnly sessions and pending tickets.
        *reg.enabled.lock().unwrap() = false;
        let revoked_dl = portal
            .handle(
                &RequestContext::new("GET", format!("/download/{artifact}"))
                    .with_host("gw.example:8443")
                    .with_header("Cookie", &cookie),
            )
            .await
            .unwrap();
        assert_eq!(revoked_dl.status, 404);
        let revoked_redeem = portal.handle(&redeem).await.unwrap();
        assert_eq!(revoked_redeem.status, 401);
    }

    #[tokio::test]
    async fn portal_self_service_account_and_device_forget_enforces_isolation_and_csrf() {
        use crate::integration::WebRegistryAdapter;
        use crate::state::registry::ClientRegistry as StateRegistry;
        use crate::state::usage::Store as UsageStore;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;
        use p256::ecdsa::signature::hazmat::PrehashSigner as _;
        use p256::ecdsa::{Signature, SigningKey};
        use p256::elliptic_curve::Generate as _;
        use p256::pkcs8::EncodePublicKey as _;
        use sha2::{Digest as _, Sha256};

        let dir = tempfile::tempdir().unwrap();
        let token_a = "user-a-token-0123456789abcdef0123";
        let state = Arc::new(
            StateRegistry::open(dir.path().join("clients.json"), token_a)
                .await
                .unwrap(),
        );
        let (summary_b, token_b) = state.create("User B", 3).await.unwrap();
        let usage = Arc::new(UsageStore::in_memory());

        let enroll_device = |token: String, name: &'static str, nonce_byte: u8| {
            let state = state.clone();
            async move {
                let key = SigningKey::generate();
                let pub_der = key
                    .verifying_key()
                    .to_public_key_der()
                    .unwrap()
                    .as_bytes()
                    .to_vec();
                let device_id = crate::wire::device_auth::device_id_from_encoded(&pub_der).unwrap();
                let mut proof = crate::wire::device_auth::Proof {
                    device_id: device_id.clone(),
                    name: name.into(),
                    public_key: URL_SAFE_NO_PAD.encode(&pub_der),
                    timestamp: time::OffsetDateTime::now_utc().unix_timestamp().to_string(),
                    nonce: URL_SAFE_NO_PAD.encode([nonce_byte; 16]),
                    signature: String::new(),
                };
                let digest = Sha256::digest(crate::wire::device_auth::signature_payload(
                    &proof,
                    &token,
                    "POST",
                    "/v1/tunnel",
                ));
                let sig: Signature = key.sign_prehash(&digest).unwrap();
                proof.signature = URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes());
                let sess = state
                    .authenticate_device_session(&token, &proof, "POST", "/v1/tunnel")
                    .await
                    .unwrap();
                drop(sess);
                device_id
            }
        };

        let dev_a = enroll_device(token_a.to_owned(), "Phone-A", 1).await;
        let dev_b = enroll_device(token_b.clone(), "Phone-B", 2).await;
        assert_ne!(dev_a, dev_b);
        let _ = summary_b;

        let audit_path = dir.path().join("audit.log");
        let audit = Arc::new(crate::ops::audit::AuditLog::open(&audit_path).unwrap());
        let mut portal = Portal::new(
            WebRegistryAdapter::new(state.clone(), usage),
            "admin-token-0123456789abcdef",
            "",
            false,
        )
        .unwrap();
        portal.audit = Some(audit);

        // 1. Unauthenticated /portal/api/account is rejected with 401.
        let unauth = portal
            .handle(&RequestContext::new("GET", "/portal/api/account").with_host("gw.example"))
            .await
            .unwrap();
        assert_eq!(unauth.status, 401);

        // 2. Sign in as User A.
        let sign_in = portal
            .handle(
                &RequestContext::new("POST", "/access")
                    .with_host("gw.example")
                    .with_header("Origin", "https://gw.example")
                    .with_body(format!("token={token_a}").into_bytes()),
            )
            .await
            .unwrap();
        assert_eq!(sign_in.status, 303);
        let cookie_a = sign_in
            .header("Set-Cookie")
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();

        // 3. GET /portal/api/account returns ONLY User A's account and devices.
        let acct_resp = portal
            .handle(
                &RequestContext::new("GET", "/portal/api/account")
                    .with_host("gw.example")
                    .with_header("Cookie", &cookie_a),
            )
            .await
            .unwrap();
        assert_eq!(acct_resp.status, 200);
        let acct_json: serde_json::Value = serde_json::from_slice(&acct_resp.body).unwrap();
        assert_eq!(acct_json["device_count"], 1);
        assert_eq!(acct_json["devices"].as_array().unwrap().len(), 1);
        assert_eq!(acct_json["devices"][0]["id"], dev_a);
        assert_eq!(acct_json["read_only"], false);

        // 4. Cross-site DELETE is rejected with 403 CSRF guard.
        let csrf_resp = portal
            .handle(
                &RequestContext::new("DELETE", format!("/portal/api/devices/{dev_a}"))
                    .with_host("gw.example")
                    .with_header("Origin", "https://evil.example")
                    .with_header("Cookie", &cookie_a),
            )
            .await
            .unwrap();
        assert_eq!(csrf_resp.status, 403);

        // 5. User A cannot forget User B's device (404 isolation).
        let cross_acct = portal
            .handle(
                &RequestContext::new("DELETE", format!("/portal/api/devices/{dev_b}"))
                    .with_host("gw.example")
                    .with_header("Origin", "https://gw.example")
                    .with_header("Cookie", &cookie_a),
            )
            .await
            .unwrap();
        assert_eq!(cross_acct.status, 404);

        // 6. User A can forget User A's own device (200), removing it and recording an audit event.
        let del_ok = portal
            .handle(
                &RequestContext::new("DELETE", format!("/portal/api/devices/{dev_a}"))
                    .with_host("gw.example")
                    .with_header("Origin", "https://gw.example")
                    .with_header("Cookie", &cookie_a),
            )
            .await
            .unwrap();
        assert_eq!(del_ok.status, 200);

        let after_resp = portal
            .handle(
                &RequestContext::new("GET", "/portal/api/account")
                    .with_host("gw.example")
                    .with_header("Cookie", &cookie_a),
            )
            .await
            .unwrap();
        let after_json: serde_json::Value = serde_json::from_slice(&after_resp.body).unwrap();
        assert_eq!(after_json["device_count"], 0);
        assert!(after_json["devices"].as_array().unwrap().is_empty());

        let audit_text = std::fs::read_to_string(&audit_path).unwrap();
        assert!(audit_text.contains("portal.device.forget"));
        assert!(audit_text.contains(&dev_a));

        // 7. An existing client session can still inspect /portal/api/account when
        // quota-blocked so the user sees why the tunnel stopped, while disabling
        // the account still revokes the session with 401.
        let id_a = acct_json["id"].as_str().unwrap().to_owned();
        let name_a = acct_json["name"].as_str().unwrap().to_owned();
        state.set_quota_blocked(&id_a, true).await;
        let quota_resp = portal
            .handle(
                &RequestContext::new("GET", "/portal/api/account")
                    .with_host("gw.example")
                    .with_header("Cookie", &cookie_a),
            )
            .await
            .unwrap();
        assert_eq!(quota_resp.status, 200);
        state.update(&id_a, &name_a, 3, false).await.unwrap();
        let disabled_resp = portal
            .handle(
                &RequestContext::new("GET", "/portal/api/account")
                    .with_host("gw.example")
                    .with_header("Cookie", &cookie_a),
            )
            .await
            .unwrap();
        assert_eq!(disabled_resp.status, 401);
        state.close().await.unwrap();
    }
}
