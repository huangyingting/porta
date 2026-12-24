use std::collections::VecDeque;
use std::ffi::{c_char, CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write};
use std::net::SocketAddr;
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::{Local, SecondsFormat, Utc};
use porta_client::fingerprint::Browser;
use porta_client::tunnel::Transport;
use porta_client::windows::client::{self, Event};
use porta_client::windows::network::NetworkManager;
use porta_client::windows::paths;
use porta_client::windows::profiles::{Profile, Store};
use porta_client::{captive, tls};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::runtime::Runtime;
use tokio_util::sync::CancellationToken;
use url::Url;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

const MAX_ACTIVITY_LINES: usize = 200;
const MAX_QUEUED_EVENTS: usize = 256;
const NETWORK_ACTION_TIMEOUT: Duration = Duration::from_secs(65);
/// Prefix for the per-user scheduled task that connects a profile at logon.
const LOGIN_TASK_PREFIX: &str = "Porta";

static LAST_INIT_ERROR: Mutex<Option<String>> = Mutex::new(None);

/// Opaque handle held by the Flutter Windows FFI client.
///
/// Automatically attaches to the elevated `PortaClient` Windows Service over
/// `\\.\pipe\porta-client-control` when running, allowing unprivileged UI
/// operation; otherwise falls back to in-process Wintun/WFP control for
/// portable elevated launches.
pub struct PortaWinHandle(HandleInner);

enum HandleInner {
    InProcess {
        runtime: Runtime,
        controller: Arc<Controller>,
    },
    ServicePipe {
        runtime: Runtime,
        pipe: crate::service::PipeClient,
    },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProfileInput {
    #[serde(default)]
    id: String,
    name: String,
    server_url: String,
    #[serde(default)]
    backup_servers: Vec<String>,
    #[serde(default)]
    transport: String,
    #[serde(default)]
    token: String,
    #[serde(default)]
    allow_lan: bool,
    #[serde(default)]
    connect_at_login: bool,
    #[serde(default)]
    bypass_china: Option<bool>,
    #[serde(default)]
    relay: String,
    /// `auto` or a browser; absent keeps the saved setting.
    #[serde(default)]
    browser: Option<String>,
    /// DPI evasion preset (`off`, `auto`, `aggressive`); absent keeps the saved setting.
    #[serde(default)]
    evasion: Option<String>,
    /// TLS ECH mode (`off`, `auto`, `require`); absent keeps the saved setting.
    #[serde(default)]
    tls_ech: Option<String>,
    /// Optional base64-encoded RFC 9849 `ECHConfigList`; absent keeps the saved setting.
    #[serde(default)]
    ech_config: Option<String>,
    /// Custom bypassed IPv4/IPv6 CIDRs; absent keeps the saved setting.
    #[serde(default)]
    exclude_routes: Option<Vec<String>>,
    /// Custom bypassed DNS domains; absent keeps the saved setting.
    #[serde(default)]
    exclude_domains: Option<Vec<String>>,
    /// Optional local HTTP/SOCKS5 proxy bind address; absent keeps the saved setting.
    #[serde(default)]
    local_proxy: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DesktopProfile {
    id: String,
    name: String,
    server_url: String,
    backup_servers: Vec<String>,
    manifest_sources: Vec<String>,
    bypass_china: bool,
    transport: String,
    allow_lan: bool,
    connect_at_login: bool,
    relay: String,
    /// `auto` or the browser the profile's connections copy.
    browser: String,
    /// DPI evasion preset (`off`, `auto`, `aggressive`, or `custom`).
    evasion: String,
    /// TLS ECH mode (`off`, `auto`, `require`).
    tls_ech: String,
    /// Optional base64-encoded RFC 9849 `ECHConfigList`.
    ech_config: String,
    exclude_routes: Vec<String>,
    exclude_domains: Vec<String>,
    local_proxy: String,
    selected: bool,
    active: bool,
    status: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DesktopSnapshot {
    platform: String,
    version: String,
    profiles: Vec<DesktopProfile>,
    selected_profile_id: String,
    active_profile_id: String,
    status: String,
    detail: String,
    tone: String,
    running: bool,
    connected: bool,
    restoring: bool,
    disconnecting: bool,
    recovery_available: bool,
    startup_blocked: bool,
    address: String,
    transport: String,
    mtu: u16,
    connected_at: String,
    connected_server: String,
    bytes_uploaded: u64,
    bytes_downloaded: u64,
    upload_rate: u64,
    download_rate: u64,
    /// Unix seconds; zero when the account does not expire.
    account_expires_at: i64,
    quota_bytes: u64,
    quota_used_bytes: Option<u64>,
    rate_limit_kbps: u32,
    /// `account-expired` or `quota-exceeded` when an account limit ended
    /// the last connection attempt.
    account_denial: String,
    /// Tunneled prefixes of a split tunnel; empty while a full tunnel is up.
    split_routes: Vec<String>,
    split_dns_domains: Vec<String>,
    /// Devices reached directly, as `address via endpoint`.
    direct_peers: Vec<String>,
    /// RFC 3339 end of a network sign-in pause; empty when not paused.
    sign_in_until: String,
    /// The network appears to hold the gateway until the user signs in.
    sign_in_suggested: bool,
    /// Client-side DPI evasion and ECH telemetry counters.
    evasion_telemetry: porta_client::evasion::EvasionTelemetry,
    activity: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DesktopTraffic {
    bytes_uploaded: u64,
    bytes_downloaded: u64,
    upload_rate: u64,
    download_rate: u64,
}

struct DesktopState {
    selected_id: String,
    active_id: String,
    cancellation: Option<CancellationToken>,
    running: bool,
    connected: bool,
    disconnecting: bool,
    restoring: bool,
    quitting: bool,
    op_generation: u64,
    recovery: bool,
    startup_blocked: bool,
    status: String,
    detail: String,
    tone: String,
    address: String,
    transport: String,
    mtu: u16,
    connected_at: String,
    connected_server: String,
    bytes_uploaded: u64,
    bytes_downloaded: u64,
    upload_rate: u64,
    download_rate: u64,
    account: porta_client::tunnel::AccountStatus,
    account_denial: String,
    routing: porta_client::tunnel::Routing,
    direct_peers: Vec<porta_client::tunnel::DirectPeer>,
    /// The end of a network sign-in pause, and its cancellation.
    sign_in: Option<(String, CancellationToken)>,
    /// The profile and pre-pause endpoints to pause for sign-in once the running session stops.
    sign_in_after_stop: Option<(String, Vec<SocketAddr>)>,
    sign_in_suggested: bool,
    last_sample_at: Option<Instant>,
    last_uploaded: u64,
    last_downloaded: u64,
    activity: Vec<String>,
}

pub(crate) struct Controller {
    store: Store,
    network_state: PathBuf,
    log: ActivityLog,
    startup_error: Option<String>,
    running_as_service: bool,
    state: Mutex<DesktopState>,
    log_lock: Mutex<()>,
    events: Mutex<VecDeque<String>>,
}

impl Controller {
    fn new(
        store: Store,
        network_state: PathBuf,
        log: ActivityLog,
        startup_error: Option<String>,
        running_as_service: bool,
    ) -> Result<Self, String> {
        let profiles = store.list().map_err(|error| error.to_string())?;
        let selected_id = profiles
            .first()
            .map_or(String::new(), |profile| profile.id.clone());
        let recovery = if startup_error.is_none() {
            NetworkManager::open(network_state.clone())
                .map_err(|error| error.to_string())?
                .needs_cleanup()
        } else {
            false
        };
        let (status, detail, tone) = if let Some(error) = startup_error.as_ref() {
            (
                "Action required".to_owned(),
                error.clone(),
                "danger".to_owned(),
            )
        } else if recovery {
            (
                "Network recovery available".to_owned(),
                "Reconnect to resume, or restore normal connectivity.".to_owned(),
                "warning".to_owned(),
            )
        } else if profiles.is_empty() {
            (
                "Disconnected".to_owned(),
                "Add a profile to connect securely.".to_owned(),
                "offline".to_owned(),
            )
        } else {
            (
                "Ready".to_owned(),
                "Choose a profile to connect securely.".to_owned(),
                "offline".to_owned(),
            )
        };
        let mut activity = load_activity(&mut log.open().map_err(|error| error.to_string())?);
        if recovery {
            push_activity(
                &mut activity,
                "Retained network protection is ready for recovery.",
            );
        }
        if let Some(error) = startup_error.as_deref() {
            push_activity(&mut activity, &format!("Startup blocked: {error}"));
        }
        let startup_blocked = startup_error.is_some();
        Ok(Self {
            store,
            network_state,
            log,
            startup_error,
            running_as_service,
            state: Mutex::new(DesktopState {
                selected_id,
                active_id: String::new(),
                cancellation: None,
                running: false,
                connected: false,
                disconnecting: false,
                restoring: false,
                quitting: false,
                op_generation: 0,
                recovery,
                startup_blocked,
                status,
                detail,
                tone,
                address: String::new(),
                transport: String::new(),
                mtu: 0,
                connected_at: String::new(),
                connected_server: String::new(),
                bytes_uploaded: 0,
                bytes_downloaded: 0,
                upload_rate: 0,
                download_rate: 0,
                account: Default::default(),
                account_denial: String::new(),
                routing: Default::default(),
                direct_peers: Vec::new(),
                sign_in: None,
                sign_in_after_stop: None,
                sign_in_suggested: false,
                last_sample_at: None,
                last_uploaded: 0,
                last_downloaded: 0,
                activity,
            }),
            log_lock: Mutex::new(()),
            events: Mutex::new(VecDeque::new()),
        })
    }

    fn push_event(&self, payload: Value) {
        let Ok(encoded) = serde_json::to_string(&payload) else {
            return;
        };
        let mut queue = self
            .events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if queue.len() >= MAX_QUEUED_EVENTS {
            queue.pop_front();
        }
        queue.push_back(encoded);
    }

    pub(crate) fn pop_event(&self) -> Option<String> {
        self.events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop_front()
    }

    fn snapshot(&self) -> Result<DesktopSnapshot, String> {
        let profiles = self.store.list().map_err(|error| error.to_string())?;
        let state = self
            .state
            .lock()
            .map_err(|_| "desktop state lock is poisoned".to_owned())?;
        Ok(snapshot_from(&state, profiles))
    }

    fn ensure_operational(&self) -> Result<(), String> {
        match self.startup_error.as_ref() {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }

    fn publish(&self) {
        let Ok(snapshot) = self.snapshot() else {
            return;
        };
        self.push_event(json!({"event": "snapshot", "data": snapshot}));
    }

    fn select_profile(&self, id: &str) -> Result<DesktopSnapshot, String> {
        self.ensure_operational()?;
        let profile = self.profile(id)?;
        {
            let mut state = self.lock_state()?;
            if state.running && id != state.active_id {
                return Err("disconnect the active profile before selecting another one".to_owned());
            }
            state.selected_id = id.to_owned();
            if !state.running && !state.restoring {
                state.status = "Ready".to_owned();
                state.detail = format!("{} - {}", profile.name, profile.display_endpoint());
                state.tone = "offline".to_owned();
            }
        }
        self.publish();
        self.snapshot()
    }

    fn save_profile(&self, input: ProfileInput) -> Result<DesktopSnapshot, String> {
        self.ensure_operational()?;
        {
            let state = self.lock_state()?;
            if state.running || state.restoring {
                return Err("profiles cannot be changed while Porta is busy".to_owned());
            }
        }
        let name = input.name.trim();
        let raw_server_url = input.server_url.trim();
        let existing = if input.id.trim().is_empty() {
            None
        } else {
            Some(self.profile(input.id.trim())?)
        };
        let mut effective_token = input.token.trim().to_owned();

        let mut profile = if raw_server_url.starts_with("porta://") {
            let parsed = porta_wire::profile::ProfileUri::parse(raw_server_url)
                .map_err(|error| error.to_string())?;
            let mut single_relay = String::new();
            let mut mapped_relays = Vec::new();
            for item in parsed.relays {
                if item.contains('=') {
                    mapped_relays.push(item);
                } else if single_relay.is_empty() {
                    single_relay = item;
                }
            }
            let transport = if matches!(input.transport.trim(), "" | "auto")
                && parsed.transport != porta_wire::manifest::ManifestTransport::Auto
            {
                parsed.transport.into()
            } else if input.transport.trim().is_empty() {
                Transport::Auto
            } else {
                parse_transport(input.transport.trim())?
            };
            if effective_token.is_empty() {
                effective_token = parsed.token;
            }
            let mut profile = match existing {
                Some(mut existing) => {
                    existing.name = name.to_owned();
                    existing.server_url = parsed.server;
                    existing.transport = transport;
                    existing
                }
                None => Profile::new(name, parsed.server, transport),
            };
            profile.backup_servers = parsed.backup_servers;
            profile.relay = if input.relay.trim().is_empty() {
                single_relay
            } else {
                input.relay.trim().to_owned()
            };
            profile.relays = mapped_relays;
            profile.doh_urls = parsed.doh_urls;
            profile.manifest_sources = parsed.manifest_urls;
            profile.manifest_key = parsed.manifest_key;
            profile.manifest_secret = parsed.manifest_secret;
            profile.bypass_china = input.bypass_china.unwrap_or(parsed.bypass_china);
            profile.exclude_routes = parsed.exclude_routes;
            profile.exclude_domains = parsed.exclude_domains;
            profile.ws_path = parsed.ws_path;
            profile.tls_sni = parsed.sni;
            profile.thumbprint = parsed.thumbprint;
            profile.evasion = parsed.evasion;
            profile.ech_config = parsed.ech_config;
            profile
        } else {
            let has_saved_manifest = existing
                .as_ref()
                .is_some_and(|p| !p.manifest_sources.is_empty() && !p.manifest_key.is_empty());
            if !raw_server_url.is_empty() || !has_saved_manifest {
                parse_origin(raw_server_url)?;
            }
            let backup_servers = input
                .backup_servers
                .iter()
                .map(|server| server.trim())
                .filter(|server| !server.is_empty())
                .map(|server| parse_origin(server).map(|_| server.to_owned()))
                .collect::<Result<Vec<_>, _>>()?;
            let transport = parse_transport(if input.transport.trim().is_empty() {
                "auto"
            } else {
                input.transport.trim()
            })?;
            let mut profile = match existing {
                Some(mut profile) => {
                    if effective_token.is_empty() {
                        let allowed_origins = std::iter::once(profile.server_url.as_str())
                            .chain(profile.backup_servers.iter().map(String::as_str))
                            .filter_map(|s| parse_origin(s.trim()).ok())
                            .collect::<Vec<_>>();
                        let next_origins = std::iter::once(raw_server_url)
                            .chain(backup_servers.iter().map(String::as_str))
                            .filter(|s| !s.trim().is_empty())
                            .map(parse_origin)
                            .collect::<Result<Vec<_>, _>>()?;
                        if next_origins.iter().any(|u| !allowed_origins.contains(u)) {
                            return Err(
                                "re-enter the access token when changing the gateway or adding backup servers"
                                    .to_owned(),
                            );
                        }
                    }
                    profile.name = name.to_owned();
                    profile.server_url = raw_server_url.to_owned();
                    profile.backup_servers.clone_from(&backup_servers);
                    profile.transport = transport;
                    if profile.manifest_sources.is_empty() {
                        let next_gateways = std::iter::once(profile.server_url.as_str())
                            .chain(profile.backup_servers.iter().map(String::as_str))
                            .filter_map(|s| parse_origin(s.trim()).ok())
                            .collect::<Vec<_>>();
                        profile.relays.retain(|entry| match entry.split_once('=') {
                            Some((orig, _)) => {
                                parse_origin(orig.trim()).is_ok_and(|u| next_gateways.contains(&u))
                            }
                            None => true,
                        });
                    }
                    profile
                }
                None => {
                    let mut profile = Profile::new(name, raw_server_url, transport);
                    profile.backup_servers.clone_from(&backup_servers);
                    profile
                }
            };
            profile.relay = input.relay.trim().to_owned();
            if let Some(bypass_china) = input.bypass_china {
                profile.bypass_china = bypass_china;
            }
            profile
        };

        profile.allow_lan = input.allow_lan;
        profile.connect_at_login = input.connect_at_login;
        if let Some(raw_excludes) = &input.exclude_routes {
            let trimmed: Vec<String> = raw_excludes
                .iter()
                .map(|item| item.trim())
                .filter(|item| !item.is_empty())
                .map(str::to_owned)
                .collect();
            let normalized: Vec<String> =
                porta_client::tunnel::expand_client_exclude_routes(&trimmed, false)?
                    .into_iter()
                    .map(|net| net.to_string())
                    .collect();
            if normalized.len() > porta_wire::profile::MAX_PROFILE_EXCLUDES {
                return Err(format!(
                    "at most {} custom excluded routes are supported",
                    porta_wire::profile::MAX_PROFILE_EXCLUDES
                ));
            }
            profile.exclude_routes = normalized;
        }
        if let Some(raw_domains) = &input.exclude_domains {
            let mut normalized = Vec::new();
            for item in raw_domains {
                let trimmed = item.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let domain = porta_wire::profile::normalize_exclude_domain(trimmed)
                    .ok_or_else(|| format!("invalid excluded domain {trimmed:?}"))?;
                if !normalized.contains(&domain) {
                    normalized.push(domain);
                }
            }
            if normalized.len() > porta_wire::profile::MAX_PROFILE_EXCLUDE_DOMAINS {
                return Err(format!(
                    "at most {} custom excluded domains are supported",
                    porta_wire::profile::MAX_PROFILE_EXCLUDE_DOMAINS
                ));
            }
            profile.exclude_domains = normalized;
        }
        if let Some(raw_proxy) = input.local_proxy.as_deref().map(str::trim) {
            if raw_proxy.is_empty() {
                profile.local_proxy.clear();
            } else {
                profile.local_proxy = raw_proxy.to_owned();
            }
        }
        if !profile.local_proxy.is_empty() {
            profile.local_proxy = porta_client::local_proxy::parse_desktop_bind_addr(
                &profile.local_proxy,
                profile.allow_lan,
            )?
            .to_string();
        }
        match input.browser.as_deref().map(str::trim) {
            None => {}
            Some("" | "auto") => profile.browser.clear(),
            Some(browser) => {
                profile.browser = browser
                    .parse::<Browser>()
                    .map_err(|error| error.to_string())?
                    .as_str()
                    .to_owned();
            }
        }
        let imported_from_uri = raw_server_url.starts_with("porta://");
        if let Some(raw_evasion) = input.evasion.as_deref().map(str::trim) {
            let preserved_ech = profile.evasion.tls_ech;
            let preserve_uri_evasion = imported_from_uri
                && (raw_evasion.is_empty()
                    || (raw_evasion.eq_ignore_ascii_case("auto")
                        && (profile.evasion.tls_fragment
                            != porta_wire::evasion::TlsFragmentMode::Off
                            || profile.evasion.tls_sni_mode
                                != porta_wire::evasion::TlsSniMode::Normal
                            || profile.evasion.tls_padding != 0
                            || profile.evasion.quic_evasion
                                != porta_wire::evasion::QuicEvasionMode::Off)));
            if preserve_uri_evasion || raw_evasion.eq_ignore_ascii_case("custom") {
                // Keep evasion imported from the URI or custom profile settings.
            } else if raw_evasion.is_empty() {
                profile.evasion = porta_wire::evasion::EvasionConfig::default();
                profile.evasion.tls_ech = preserved_ech;
            } else {
                let mut next = if raw_evasion.starts_with('{') {
                    serde_json::from_str::<porta_wire::evasion::EvasionConfig>(raw_evasion)
                        .map_err(|error| format!("invalid custom evasion JSON: {error}"))?
                } else {
                    porta_wire::evasion::EvasionConfig::from_preset(raw_evasion)
                        .map_err(|error| error.to_string())?
                };
                next.tls_ech = preserved_ech;
                profile.evasion = next;
            }
        }
        if let Some(raw_tls_ech) = input.tls_ech.as_deref().map(str::trim) {
            let preserve_uri_ech = imported_from_uri
                && (raw_tls_ech.is_empty()
                    || (raw_tls_ech.eq_ignore_ascii_case("auto")
                        && profile.evasion.tls_ech != porta_wire::evasion::TlsEchMode::Off));
            if !preserve_uri_ech {
                profile.evasion.tls_ech = if raw_tls_ech.is_empty() {
                    porta_wire::evasion::TlsEchMode::Off
                } else {
                    raw_tls_ech.parse().map_err(
                        |error: porta_wire::evasion::EvasionParseError| error.to_string(),
                    )?
                };
            }
        }
        if let Some(raw_ech_config) = input.ech_config.as_deref().map(str::trim) {
            if !raw_ech_config.is_empty() {
                porta_wire::evasion::decode_ech_config_base64(raw_ech_config)
                    .map_err(|error| error.to_string())?;
                profile.ech_config = raw_ech_config.to_owned();
            } else if !imported_from_uri {
                profile.ech_config.clear();
            }
        }
        profile
            .evasion
            .validate()
            .map_err(|error| error.to_string())?;
        let gateways = std::iter::once(&profile.server_url)
            .chain(&profile.backup_servers)
            .filter(|server| !server.trim().is_empty())
            .map(|server| parse_origin(server))
            .collect::<Result<Vec<_>, _>>()?;
        if !gateways.is_empty() || !profile.relay.is_empty() {
            porta_client::failover::relay_candidate(&gateways, Some(&profile.relay))?;
        }
        profile.id = input.id.trim().to_owned();
        let saved = self
            .store
            .save(profile, &effective_token)
            .map_err(|error| error.to_string())?;
        if saved.connect_at_login {
            for mut other in self.store.list().map_err(|error| error.to_string())? {
                if other.id != saved.id && other.connect_at_login {
                    other.connect_at_login = false;
                    self.store
                        .save(other, "")
                        .map_err(|error| error.to_string())?;
                }
            }
        }
        self.sync_login_task()?;
        let line;
        {
            let mut state = self.lock_state()?;
            state.selected_id = saved.id.clone();
            state.status = "Ready".to_owned();
            state.detail = format!("{} - {}", saved.name, saved.display_endpoint());
            state.tone = "offline".to_owned();
            line = add_activity(&mut state, &format!("Saved profile {}", saved.name));
        }
        self.write_activity(line);
        self.publish();
        self.snapshot()
    }

    fn delete_profile(&self, id: &str) -> Result<DesktopSnapshot, String> {
        self.ensure_operational()?;
        {
            let state = self.lock_state()?;
            if state.running || state.restoring {
                return Err("profiles cannot be deleted while Porta is busy".to_owned());
            }
        }
        let profile = self.profile(id)?;
        self.store.delete(id).map_err(|error| error.to_string())?;
        let profiles = self.store.list().map_err(|error| error.to_string())?;
        self.sync_login_task()?;
        let line;
        {
            let mut state = self.lock_state()?;
            state.selected_id = profiles
                .first()
                .map_or(String::new(), |profile| profile.id.clone());
            if let Some(first) = profiles.first() {
                state.status = "Ready".to_owned();
                state.detail = format!("{} - {}", first.name, first.display_endpoint());
            } else {
                state.status = "Disconnected".to_owned();
                state.detail = "Add a profile to connect securely.".to_owned();
            }
            state.tone = "offline".to_owned();
            line = add_activity(&mut state, &format!("Deleted profile {}", profile.name));
        }
        self.write_activity(line);
        self.publish();
        self.snapshot()
    }

    /// Keeps this user's per-SID logon task in step with the profiles.
    fn sync_login_task(&self) -> Result<(), String> {
        if self.running_as_service {
            // The PortaClient Windows Service auto-starts on boot and connects
            // any profile marked `connect_at_login` directly without schtasks.
            return Ok(());
        }
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let enabled = self
            .store
            .list()
            .map_err(|error| error.to_string())?
            .iter()
            .any(|profile| profile.connect_at_login);
        let task_name = match paths::current_user_sid_string() {
            Ok(sid) => format!("{LOGIN_TASK_PREFIX}-{sid}"),
            Err(error) => {
                return Err(format!(
                    "could not determine current Windows user SID for login task: {error}"
                ))
            }
        };
        let schtasks = std::path::Path::new(
            &std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()),
        )
        .join("System32")
        .join("schtasks.exe");
        let mut command = std::process::Command::new(schtasks);
        command.creation_flags(CREATE_NO_WINDOW);
        if enabled {
            let executable = std::env::current_exe().map_err(|error| error.to_string())?;
            let install_dir = executable
                .parent()
                .ok_or_else(|| "could not locate Porta installation directory".to_owned())?;
            paths::validate_elevated_install_directory(install_dir)
                .map_err(|error| error.to_string())?;
            command.args([
                "/Create",
                "/TN",
                &task_name,
                "/TR",
                &format!("\"{}\" --connect-at-login", executable.display()),
                "/SC",
                "ONLOGON",
                "/RL",
                "HIGHEST",
                "/F",
            ]);
            let output = command.output().map_err(|error| error.to_string())?;
            if !output.status.success() {
                return Err(format!(
                    "could not register Porta to start at sign-in: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
        } else {
            command.args(["/Delete", "/TN", &task_name, "/F"]);
            let _ = command.output();
        }
        Ok(())
    }

    fn connect(
        self: &Arc<Self>,
        rt: &tokio::runtime::Handle,
        id: &str,
    ) -> Result<DesktopSnapshot, String> {
        self.connect_internal(rt, id, false, Vec::new(), None)
    }

    fn connect_internal(
        self: &Arc<Self>,
        rt: &tokio::runtime::Handle,
        id: &str,
        protect_before_connect: bool,
        fallback_endpoints: Vec<SocketAddr>,
        expected_sign_in_gen: Option<u64>,
    ) -> Result<DesktopSnapshot, String> {
        self.ensure_operational()?;
        let selected = if id.trim().is_empty() {
            self.lock_state()?.selected_id.clone()
        } else {
            id.trim().to_owned()
        };
        let profile = self.profile(&selected)?;
        let token = self
            .store
            .token(&profile.id)
            .map_err(|error| error.to_string())?;
        let cancellation = CancellationToken::new();
        let line;
        {
            let mut state = self.lock_state()?;
            if state.quitting {
                return Err("Porta is shutting down".to_owned());
            }
            if let Some(expected_gen) = expected_sign_in_gen {
                if state.op_generation != expected_gen || state.running || state.restoring {
                    drop(state);
                    return self.snapshot();
                }
            }
            if state.running || state.restoring {
                return Err("Porta is already connecting or restoring the network".to_owned());
            }
            state.op_generation = state.op_generation.wrapping_add(1);
            state.sign_in_after_stop = None;
            if let Some((_, pause)) = state.sign_in.take() {
                pause.cancel();
                if expected_sign_in_gen.is_some() {
                    let _ = add_activity(&mut state, "Network sign-in pause ended");
                }
            }
            state.sign_in_suggested = false;
            state.selected_id = profile.id.clone();
            state.active_id = profile.id.clone();
            state.cancellation = Some(cancellation.clone());
            state.running = true;
            state.account_denial.clear();
            state.connected = false;
            state.disconnecting = false;
            state.status = "Connecting".to_owned();
            state.detail = "Establishing a secure tunnel...".to_owned();
            state.tone = "warning".to_owned();
            reset_connection(&mut state);
            line = add_activity(
                &mut state,
                &format!(
                    "Connecting {} to {}",
                    profile.name,
                    profile.display_endpoint()
                ),
            );
        }
        self.write_activity(line);
        self.publish();

        let controller = Arc::clone(self);
        let handle = rt.clone();
        rt.spawn(async move {
            controller
                .run_connection(
                    handle,
                    profile,
                    token,
                    cancellation,
                    protect_before_connect,
                    fallback_endpoints,
                )
                .await;
        });
        self.snapshot()
    }

    fn disconnect(&self) -> Result<DesktopSnapshot, String> {
        self.ensure_operational()?;
        let (cancellation, pause_line) = {
            let mut state = self.lock_state()?;
            if state.restoring {
                return Err("network restoration is already in progress".to_owned());
            }
            state.op_generation = state.op_generation.wrapping_add(1);
            state.sign_in_after_stop = None;
            let pause_line = if let Some((_, pause)) = state.sign_in.take() {
                pause.cancel();
                add_activity(&mut state, "Network sign-in pause ended")
            } else {
                None
            };
            let Some(cancellation) = state.cancellation.clone() else {
                if pause_line.is_some() {
                    state.status = "Disconnected".to_owned();
                    state.detail = "Choose a profile to reconnect securely.".to_owned();
                    state.tone = "offline".to_owned();
                }
                drop(state);
                if let Some(line) = pause_line {
                    self.write_activity(Some(line));
                    self.publish();
                }
                return self.snapshot();
            };
            state.disconnecting = true;
            state.status = "Disconnecting".to_owned();
            state.detail = "Restoring normal network access...".to_owned();
            state.tone = "warning".to_owned();
            (cancellation, pause_line)
        };
        if let Some(line) = pause_line {
            self.write_activity(Some(line));
        }
        self.publish();
        cancellation.cancel();
        self.snapshot()
    }

    async fn run_connection(
        self: Arc<Self>,
        rt: tokio::runtime::Handle,
        profile: Profile,
        token: String,
        cancellation: CancellationToken,
        protect_before_connect: bool,
        fallback_endpoints: Vec<SocketAddr>,
    ) {
        let result = async {
            let servers = std::iter::once(&profile.server_url)
                .chain(&profile.backup_servers)
                .filter(|server| !server.trim().is_empty())
                .map(|server| parse_origin(server))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| (error, None))?;
            let ca_path = (!profile.ca_path.is_empty()).then(|| PathBuf::from(&profile.ca_path));
            let thumbprint =
                (!profile.thumbprint.is_empty()).then_some(profile.thumbprint.as_str());
            let tls = tls::config(ca_path.as_deref(), thumbprint, false)
                .map_err(|error| (error.to_string(), None))?;
            let domain_routes = porta_client::tunnel::resolve_exclude_domain_routes(
                &profile.exclude_domains,
                Duration::from_secs(2),
            )
            .await;
            let exclude_routes = porta_client::tunnel::expand_client_exclude_routes_with_extras(
                &profile.exclude_routes,
                &domain_routes,
                profile.bypass_china,
            )
            .map_err(|error| (error, None))?;
            let ech_config = if profile.ech_config.trim().is_empty() {
                None
            } else {
                Some(
                    porta_wire::evasion::decode_ech_config_base64(profile.ech_config.trim())
                        .map_err(|error| (error.to_string(), None))?,
                )
            };
            let proxy_gate = porta_client::local_proxy::LocalProxyGate::new(false);
            let local_proxy = if profile.local_proxy.trim().is_empty() {
                None
            } else {
                match porta_client::local_proxy::parse_desktop_bind_addr(
                    &profile.local_proxy,
                    profile.allow_lan,
                ) {
                    Ok(addr) => {
                        match porta_client::local_proxy::LocalProxy::start(
                            addr,
                            proxy_gate.clone(),
                            cancellation.clone(),
                        )
                        .await
                        {
                            Ok(proxy) => {
                                if let Ok(mut state) = self.lock_state() {
                                    let _ = add_activity(
                                        &mut state,
                                        &format!(
                                            "Local HTTP/SOCKS5 proxy listening on {} (active while connected)",
                                            proxy.local_addr()
                                        ),
                                    );
                                }
                                Some(proxy)
                            }
                            Err(err) => {
                                if let Ok(mut state) = self.lock_state() {
                                    let _ = add_activity(
                                        &mut state,
                                        &format!("Local proxy failed to bind {addr}: {err}"),
                                    );
                                }
                                None
                            }
                        }
                    }
                    Err(err) => {
                        if let Ok(mut state) = self.lock_state() {
                            let _ = add_activity(
                                &mut state,
                                &format!("Refusing to start local proxy: {err}"),
                            );
                        }
                        None
                    }
                }
            };
            let observer_controller = Arc::clone(&self);
            let event_gate = proxy_gate.clone();
            let client_outcome = client::run(
                client::Config {
                    servers,
                    token,
                    tls,
                    tls_sni: (!profile.tls_sni.is_empty()).then(|| profile.tls_sni.clone()),
                    ws_path: (!profile.ws_path.is_empty()).then(|| profile.ws_path.clone()),
                    evasion: profile.evasion,
                    ech_config,
                    transport: profile.transport,
                    browser: profile.browser(),
                    interface_name: "Porta".to_owned(),
                    network_state_path: self.network_state.clone(),
                    wintun_path: None,
                    manual_network: false,
                    reconnect: profile.reconnect,
                    connect_timeout: Duration::from_secs(15),
                    reconnect_max_delay: profile.reconnect_max_delay,
                    allow_lan: profile.allow_lan,
                    relay: (!profile.relay.is_empty()).then(|| profile.relay.clone()),
                    ca_path,
                    insecure: false,
                    relays: profile.relays.clone(),
                    doh_urls: profile.doh_urls.clone(),
                    manifest_sources: profile.manifest_sources.clone(),
                    manifest_key: (!profile.manifest_key.is_empty())
                        .then(|| profile.manifest_key.clone()),
                    manifest_secret: (!profile.manifest_secret.is_empty())
                        .then(|| profile.manifest_secret.clone()),
                    gateway_weights: Vec::new(),
                    gateway_transports: Vec::new(),
                    gateway_snis: Vec::new(),
                    gateway_ws_paths: Vec::new(),
                    gateway_evasions: Vec::new(),
                    gateway_ech_configs: Vec::new(),
                    exclude_routes,
                    exclude_domains: profile.exclude_domains.clone(),
                    protect_before_connect,
                    fallback_endpoints,
                },
                cancellation,
                Arc::new(move |event| {
                    observer_controller.handle_connection_event(event);
                    let connected = observer_controller
                        .lock_state()
                        .is_ok_and(|state| state.connected);
                    event_gate.set_active(connected);
                }),
            )
            .await;
            proxy_gate.set_active(false);
            if let Some(proxy) = local_proxy {
                proxy.shutdown().await;
            }
            match client_outcome {
                Ok(()) | Err(client::RunError::Cancelled) => Ok(()),
                Err(error) => Err((
                    error.to_string(),
                    error
                        .account_denial()
                        .map(|denial| denial.code().to_owned()),
                )),
            }
        }
        .await;

        let recovery = network_recovery(&self.network_state).unwrap_or(true);
        let line;
        let should_exit;
        let sign_in;
        let sign_in_gen;
        {
            let mut state = match self.lock_state() {
                Ok(state) => state,
                Err(_) => return,
            };
            state.running = false;
            state.connected = false;
            state.disconnecting = false;
            state.cancellation = None;
            state.active_id.clear();
            state.recovery = recovery;
            state.sign_in_suggested = false;
            reset_connection(&mut state);
            should_exit = state.quitting && result.is_ok() && !recovery;
            sign_in = state
                .sign_in_after_stop
                .take()
                .filter(|_| result.is_ok() && !recovery && !state.quitting);
            sign_in_gen = state.op_generation;
            if let Err((error, denial)) = result {
                state.quitting = false;
                state.status = "Connection error".to_owned();
                state.detail = error.clone();
                state.account_denial = denial.unwrap_or_default();
                state.tone = "danger".to_owned();
                line = add_activity(&mut state, &format!("Connection error: {error}"));
            } else {
                state.status = "Disconnected".to_owned();
                state.detail = "Choose a profile to reconnect securely.".to_owned();
                state.tone = "offline".to_owned();
                line = add_activity(&mut state, "Disconnected");
            }
        }
        self.write_activity(line);
        if let Some((id, endpoints)) = sign_in {
            self.start_sign_in(&rt, &id, endpoints, sign_in_gen);
        }
        self.publish();
        if should_exit {
            self.push_event(json!({"event": "exit"}));
        } else if self.lock_state().is_ok_and(|state| state.quitting) {
            if let Ok(mut state) = self.lock_state() {
                state.quitting = false;
            }
        }
    }

    fn handle_connection_event(&self, event: Event) {
        let activity;
        let mut traffic = None;
        let mut account_changed = false;
        {
            let mut state = match self.lock_state() {
                Ok(state) => state,
                Err(_) => return,
            };
            activity = match event {
                Event::RecoveringNetwork => {
                    state.status = "Recovering network".to_owned();
                    state.detail = "Resuming retained fail-closed protection...".to_owned();
                    state.tone = "warning".to_owned();
                    add_activity(&mut state, "Recovering retained network protection")
                }
                Event::Connecting {
                    attempt,
                    gateway,
                    remote_address,
                } => {
                    state.status = "Connecting".to_owned();
                    state.detail = format!("Secure endpoint {remote_address}");
                    state.tone = "warning".to_owned();
                    state.connected_server = gateway.clone();
                    add_activity(
                        &mut state,
                        &format!("Connection attempt {attempt} to {gateway} ({remote_address})"),
                    )
                }
                Event::ConfiguringNetwork => {
                    state.status = "Configuring network".to_owned();
                    state.detail = "Applying private routes, DNS, and tunnel MTU...".to_owned();
                    state.tone = "warning".to_owned();
                    add_activity(&mut state, "Configuring fail-closed network")
                }
                Event::Connected(info) => {
                    let info = *info;
                    state.status = "Connected".to_owned();
                    state.detail = match info.transport {
                        Transport::Http3 => format!(
                            "HTTP/3 MASQUE - fast and resilient - MTU {}",
                            info.lease.mtu
                        ),
                        Transport::Http2 => format!(
                            "4-lane HTTP/2 fallback - encrypted - MTU {}",
                            info.lease.mtu
                        ),
                        Transport::WebSocket => format!(
                            "WebSocket rescue tunnel - CDN-compatible - MTU {}",
                            info.lease.mtu
                        ),
                        Transport::Auto | Transport::PreferHttp2 => {
                            format!("Encrypted tunnel active - MTU {}", info.lease.mtu)
                        }
                    };
                    state.tone = "connected".to_owned();
                    state.connected = true;
                    state.sign_in_suggested = false;
                    state.address = match info.lease.ipv6() {
                        Some(ipv6) => format!("{} · {}", info.lease.address.addr(), ipv6.addr()),
                        None => info.lease.address.to_string(),
                    };
                    state.transport = transport_name(info.transport).to_owned();
                    state.mtu = info.lease.mtu;
                    state.account = info.account;
                    state.account_denial.clear();
                    state.routing = info.routing;
                    state.connected_at = Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true);
                    add_activity(
                        &mut state,
                        &format!(
                            "Connected over {} to {}",
                            transport_name(info.transport),
                            info.remote_address
                        ),
                    )
                }
                Event::Progress {
                    uploaded_bytes,
                    downloaded_bytes,
                    account,
                } => {
                    account_changed = state.account != account;
                    state.account = account;
                    update_rates(&mut state, uploaded_bytes, downloaded_bytes);
                    traffic = Some(traffic_from(&state));
                    None
                }
                Event::DirectPeers(peers) => {
                    let line = porta_client::tunnel::direct_summary(&peers);
                    state.direct_peers = peers;
                    add_activity(&mut state, &line)
                }
                Event::Reconnecting {
                    reason,
                    delay,
                    sign_in_required,
                } => {
                    state.direct_peers.clear();
                    if sign_in_required {
                        state.status = "Network sign-in required".to_owned();
                        state.detail = reason.clone();
                        state.sign_in_suggested = true;
                    } else {
                        state.status = "Reconnecting".to_owned();
                        state.detail =
                            "The network changed; restoring the secure tunnel...".to_owned();
                    }
                    state.tone = "warning".to_owned();
                    state.connected = false;
                    add_activity(
                        &mut state,
                        &format!(
                            "Reconnecting in {}: {reason}",
                            porta_wire::duration::format_duration(delay)
                        ),
                    )
                }
                Event::Stopping => {
                    state.status = "Disconnecting".to_owned();
                    state.detail = "Restoring normal network access...".to_owned();
                    state.tone = "warning".to_owned();
                    add_activity(&mut state, "Stopping tunnel")
                }
            };
        }
        if let Some(traffic) = traffic {
            self.push_event(json!({"event": "traffic", "data": traffic}));
            if !account_changed {
                return;
            }
        }
        if let Some(line) = activity {
            self.write_activity(Some(line));
        }
        self.publish();
    }

    fn sign_in_network(
        self: &Arc<Self>,
        rt: &tokio::runtime::Handle,
    ) -> Result<DesktopSnapshot, String> {
        self.ensure_operational()?;
        let pre_pause_endpoints = NetworkManager::peek_recovery_endpoints(&self.network_state);
        let mut state = self.lock_state()?;
        if state.quitting {
            return Err("Porta is shutting down".to_owned());
        }
        if state.sign_in.is_some() {
            return Err("protection is already paused for network sign-in".to_owned());
        }
        if state.restoring || state.disconnecting {
            return Err("Porta is busy; try again in a moment".to_owned());
        }
        if state.running {
            if state.connected {
                return Err("the tunnel is connected, so the network needs no sign-in".to_owned());
            }
            let Some(cancellation) = state.cancellation.clone() else {
                return Err("Porta is busy; try again in a moment".to_owned());
            };
            state.op_generation = state.op_generation.wrapping_add(1);
            state.sign_in_after_stop = Some((state.active_id.clone(), pre_pause_endpoints));
            state.disconnecting = true;
            state.status = "Pausing protection".to_owned();
            state.detail = "Lifting leak protection for network sign-in...".to_owned();
            state.tone = "warning".to_owned();
            drop(state);
            self.publish();
            cancellation.cancel();
            return self.snapshot();
        }
        let selected = state.selected_id.clone();
        if !state.recovery || selected.is_empty() {
            return Err(
                "Porta is not connecting, so nothing blocks the network's sign-in page".to_owned(),
            );
        }
        state.op_generation = state.op_generation.wrapping_add(1);
        let expected_gen = state.op_generation;
        state.restoring = true;
        state.status = "Pausing protection".to_owned();
        state.detail = "Lifting leak protection for network sign-in...".to_owned();
        state.tone = "warning".to_owned();
        drop(state);
        self.publish();
        let controller = Arc::clone(self);
        let handle = rt.clone();
        rt.spawn(async move {
            let result = async {
                let mut network = NetworkManager::open(controller.network_state.clone())
                    .map_err(|error| error.to_string())?;
                tokio::time::timeout(NETWORK_ACTION_TIMEOUT, network.down())
                    .await
                    .map_err(|_| "network restoration timed out".to_owned())?
                    .map_err(|error| error.to_string())
            }
            .await;
            let recovery = network_recovery(&controller.network_state).unwrap_or(true);
            let mut allow_pause = false;
            let line = {
                let Ok(mut state) = controller.lock_state() else {
                    return;
                };
                state.restoring = false;
                state.recovery = recovery;
                match result {
                    Ok(()) if !recovery => {
                        allow_pause = !state.quitting
                            && !state.running
                            && state.op_generation == expected_gen;
                        None
                    }
                    Ok(()) => {
                        state.status = "Network recovery failed".to_owned();
                        state.detail = "Network recovery remains pending.".to_owned();
                        state.tone = "danger".to_owned();
                        add_activity(&mut state, "Network recovery remains pending.")
                    }
                    Err(error) => {
                        state.status = "Network recovery failed".to_owned();
                        state.detail = error.clone();
                        state.tone = "danger".to_owned();
                        add_activity(&mut state, &format!("Network recovery failed: {error}"))
                    }
                }
            };
            if allow_pause {
                controller.start_sign_in(&handle, &selected, pre_pause_endpoints, expected_gen);
            }
            controller.write_activity(line);
            controller.publish();
        });
        self.snapshot()
    }

    fn start_sign_in(
        self: &Arc<Self>,
        rt: &tokio::runtime::Handle,
        id: &str,
        pre_pause_endpoints: Vec<SocketAddr>,
        expected_gen: u64,
    ) {
        let result = (|| {
            let profile = self.profile(id)?;
            let ca_path = (!profile.ca_path.is_empty()).then(|| Path::new(&profile.ca_path));
            let thumbprint =
                (!profile.thumbprint.is_empty()).then_some(profile.thumbprint.as_str());
            let tls = tls::config(ca_path, thumbprint, false).map_err(|error| error.to_string())?;
            Ok::<_, String>((profile, tls))
        })();
        let (profile, tls) = match result {
            Ok(value) => value,
            Err(error) => {
                self.record_error("Could not pause for network sign-in", &error);
                return;
            }
        };
        let pause = CancellationToken::new();
        let pause_gen;
        let line = {
            let Ok(mut state) = self.lock_state() else {
                return;
            };
            if state.quitting
                || state.running
                || state.restoring
                || state.sign_in.is_some()
                || state.op_generation != expected_gen
            {
                return;
            }
            state.op_generation = state.op_generation.wrapping_add(1);
            pause_gen = state.op_generation;
            let until =
                Utc::now() + chrono::Duration::from_std(captive::SIGN_IN_PAUSE).unwrap_or_default();
            state.sign_in = Some((
                until.to_rfc3339_opts(SecondsFormat::Secs, true),
                pause.clone(),
            ));
            state.status = "Paused for network sign-in".to_owned();
            state.detail =
                "Sign in to the network in your browser; Porta reconnects automatically."
                    .to_owned();
            state.tone = "warning".to_owned();
            add_activity(&mut state, "Leak protection paused for network sign-in")
        };
        self.write_activity(line);
        let controller = Arc::clone(self);
        let handle = rt.clone();
        rt.spawn(async move {
            let ca_path = (!profile.ca_path.is_empty()).then(|| Path::new(&profile.ca_path));
            let tls_sni = (!profile.tls_sni.is_empty()).then_some(profile.tls_sni.as_str());
            let decoded_ech = (!profile.ech_config.trim().is_empty())
                .then(|| {
                    porta_wire::evasion::decode_ech_config_base64(profile.ech_config.trim()).ok()
                })
                .flatten();
            let (targets, doh_urls) = captive::build_sign_in_targets(&captive::SignInProfile {
                server_url: &profile.server_url,
                backup_servers: &profile.backup_servers,
                relay: (!profile.relay.is_empty()).then_some(profile.relay.as_str()),
                relays: &profile.relays,
                default_tls: &tls,
                ca_path,
                tls_sni,
                evasion: profile.evasion,
                ech_config: decoded_ech.as_deref(),
                doh_urls: &profile.doh_urls,
                manifest_sources: &profile.manifest_sources,
                manifest_key: &profile.manifest_key,
                manifest_secret: &profile.manifest_secret,
                state_anchor: &controller.network_state,
            });
            if !captive::wait_for_sign_in_targets(
                &targets,
                &doh_urls,
                profile.browser(),
                captive::SIGN_IN_PAUSE,
                &pause,
            )
            .await
            {
                return;
            }
            if pause.is_cancelled() {
                return;
            }
            // Atomically check `pause_gen` and transition directly into a
            // fail-closed reconnect under a single state lock so a concurrent
            // disconnect cannot race between clearing `sign_in` and connecting.
            if let Err(error) = controller.connect_internal(
                &handle,
                &profile.id,
                true,
                pre_pause_endpoints,
                Some(pause_gen),
            ) {
                controller.record_error("Could not reconnect after network sign-in", &error);
            }
        });
    }

    fn restore_network(
        self: &Arc<Self>,
        rt: &tokio::runtime::Handle,
        exit_after: bool,
    ) -> Result<DesktopSnapshot, String> {
        self.ensure_operational()?;
        {
            let mut state = self.lock_state()?;
            if state.running {
                return Err("disconnect before restoring retained network state".to_owned());
            }
            if state.restoring {
                return Err("network restoration is already in progress".to_owned());
            }
            state.restoring = true;
            state.status = "Restoring network".to_owned();
            state.detail = "Removing retained routes and leak protection...".to_owned();
            state.tone = "warning".to_owned();
        }
        self.publish();
        let controller = Arc::clone(self);
        rt.spawn(async move {
            let result = async {
                let mut network = NetworkManager::open(controller.network_state.clone())
                    .map_err(|error| error.to_string())?;
                tokio::time::timeout(NETWORK_ACTION_TIMEOUT, network.down())
                    .await
                    .map_err(|_| "network restoration timed out".to_owned())?
                    .map_err(|error| error.to_string())
            }
            .await;
            let recovery = network_recovery(&controller.network_state).unwrap_or(true);
            let line;
            let should_exit;
            {
                let mut state = match controller.lock_state() {
                    Ok(state) => state,
                    Err(_) => return,
                };
                state.restoring = false;
                state.recovery = recovery;
                should_exit = exit_after && state.quitting && result.is_ok() && !recovery;
                match result {
                    Ok(()) if !recovery => {
                        state.status = "Disconnected".to_owned();
                        state.detail = "Normal network access has been restored.".to_owned();
                        state.tone = "offline".to_owned();
                        line = add_activity(
                            &mut state,
                            "Restored network and removed retained protection.",
                        );
                    }
                    Ok(()) => {
                        state.quitting = false;
                        state.status = "Network recovery failed".to_owned();
                        state.detail = "Network recovery remains pending.".to_owned();
                        state.tone = "danger".to_owned();
                        line = add_activity(&mut state, "Network recovery remains pending.");
                    }
                    Err(error) => {
                        state.quitting = false;
                        state.status = "Network recovery failed".to_owned();
                        state.detail = error.clone();
                        state.tone = "danger".to_owned();
                        line =
                            add_activity(&mut state, &format!("Network recovery failed: {error}"));
                    }
                }
            }
            controller.write_activity(line);
            controller.publish();
            if should_exit {
                controller.push_event(json!({"event": "exit"}));
            }
        });
        self.snapshot()
    }

    fn quit(self: &Arc<Self>, rt: &tokio::runtime::Handle) -> Result<DesktopSnapshot, String> {
        let action = {
            let mut state = self.lock_state()?;
            if state.quitting {
                drop(state);
                return self.snapshot();
            }
            state.quitting = true;
            state.op_generation = state.op_generation.wrapping_add(1);
            state.sign_in_after_stop = None;
            if let Some((_, pause)) = state.sign_in.take() {
                pause.cancel();
            }
            if state.running {
                state.disconnecting = true;
                state.status = "Disconnecting".to_owned();
                state.detail = "Restoring normal network access before exit...".to_owned();
                state.tone = "warning".to_owned();
                state
                    .cancellation
                    .clone()
                    .map_or(QuitAction::None, QuitAction::Cancel)
            } else if state.recovery {
                QuitAction::Restore
            } else {
                QuitAction::Exit
            }
        };
        self.publish();
        match action {
            QuitAction::Cancel(cancellation) => cancellation.cancel(),
            QuitAction::Restore => {
                if self.restore_network(rt, true).is_err() {
                    if let Ok(mut state) = self.lock_state() {
                        state.quitting = false;
                    }
                }
            }
            QuitAction::Exit => self.push_event(json!({"event": "exit"})),
            QuitAction::None => {}
        }
        self.snapshot()
    }

    fn clear_activity(&self) -> Result<DesktopSnapshot, String> {
        let _log = self
            .log_lock
            .lock()
            .map_err(|_| "activity log lock is poisoned".to_owned())?;
        self.log.validate().map_err(|error| error.to_string())?;
        let rotated = self.log.path.with_extension("log.1");
        for path in [&self.log.path, &rotated] {
            remove_log_file(path).map_err(|error| error.to_string())?;
        }
        self.lock_state()?.activity.clear();
        self.publish();
        self.snapshot()
    }

    fn resolve_portal_target(&self, id: &str) -> Result<(String, String, Option<String>), String> {
        let trimmed_id = id.trim();
        let profile = self
            .store
            .list()
            .map_err(|error| error.to_string())?
            .into_iter()
            .find(|p| p.id == trimmed_id)
            .ok_or_else(|| format!("profile {trimmed_id} was not found"))?;
        let token = self
            .store
            .token(&profile.id)
            .map_err(|error| error.to_string())?;
        let active_origin = {
            let state = self.lock_state()?;
            if state.connected
                && state.active_id == trimmed_id
                && !state.connected_server.trim().is_empty()
            {
                Some(state.connected_server.clone())
            } else {
                None
            }
        };
        let origin = active_origin
            .or_else(|| (!profile.server_url.trim().is_empty()).then_some(profile.server_url))
            .or_else(|| {
                profile
                    .backup_servers
                    .into_iter()
                    .find(|s| !s.trim().is_empty())
            })
            .ok_or_else(|| "Profile has no configured gateway URL.".to_owned())?;
        Ok((
            origin,
            token.as_str().to_owned(),
            (!profile.thumbprint.trim().is_empty()).then_some(profile.thumbprint),
        ))
    }

    fn account_overview(&self, rt: &tokio::runtime::Handle, id: &str) -> Result<Value, String> {
        let (origin, token, thumbprint) = self.resolve_portal_target(id)?;
        rt.block_on(porta_client::portal_account::fetch_account(
            &origin,
            &token,
            thumbprint.as_deref(),
        ))
    }

    fn forget_device(
        &self,
        rt: &tokio::runtime::Handle,
        id: &str,
        device_id: &str,
    ) -> Result<(), String> {
        let (origin, token, thumbprint) = self.resolve_portal_target(id)?;
        rt.block_on(porta_client::portal_account::forget_device(
            &origin,
            &token,
            device_id,
            thumbprint.as_deref(),
        ))
    }

    fn portal_ticket(&self, rt: &tokio::runtime::Handle, id: &str) -> Result<String, String> {
        let (origin, token, thumbprint) = self.resolve_portal_target(id)?;
        rt.block_on(porta_client::portal_account::request_portal_ticket(
            &origin,
            &token,
            thumbprint.as_deref(),
        ))
    }

    fn export_encrypted_backup(&self, passphrase: &str) -> Result<String, String> {
        let profiles = self.store.list().map_err(|error| error.to_string())?;
        let mut out = Vec::with_capacity(profiles.len());
        for p in profiles {
            let token = self.store.token(&p.id).unwrap_or_default();
            let evasion_value = if p.evasion.preset_label() == "custom" {
                serde_json::to_string(&p.evasion)
                    .unwrap_or_else(|_| p.evasion.preset_label().to_owned())
            } else {
                p.evasion.preset_label().to_owned()
            };
            out.push(json!({
                "id": p.id,
                "name": p.name,
                "serverUrl": p.server_url,
                "token": token.as_str(),
                "backupServers": p.backup_servers,
                "manifestSources": p.manifest_sources,
                "manifestKey": p.manifest_key,
                "manifestSecret": p.manifest_secret,
                "dohUrls": p.doh_urls,
                "wsPath": p.ws_path,
                "tlsSni": p.tls_sni,
                "thumbprint": p.thumbprint,
                "relays": p.relays,
                "bypassChina": p.bypass_china,
                "transport": p.transport.as_str(),
                "allowLan": p.allow_lan,
                "connectAtLogin": p.connect_at_login,
                "relay": p.relay,
                "browser": if p.browser.is_empty() { "auto" } else { &p.browser },
                "evasion": evasion_value,
                "tlsEch": p.evasion.tls_ech.as_str(),
                "echConfig": p.ech_config,
                "excludeRoutes": p.exclude_routes,
                "excludeDomains": p.exclude_domains,
                "localProxy": p.local_proxy,
            }));
        }
        porta_client::backup::encrypt_profiles_backup(
            &out,
            passphrase,
            porta_client::backup::DEFAULT_ITERATIONS,
        )
    }

    fn save_activity_log(&self) -> Result<String, String> {
        let activity = self.lock_state()?.activity.clone();
        if activity.is_empty() {
            return Ok(String::new());
        }
        self.log.validate().map_err(|error| error.to_string())?;
        let directory = self.log.directory_path().join("exports");
        let secured_directory =
            paths::prepare_admin_directory(&directory).map_err(|error| error.to_string())?;
        paths::validate_admin_directory(&secured_directory).map_err(|error| error.to_string())?;
        let path = directory.join(format!(
            "porta-activity-{}.log",
            Local::now().format("%Y%m%d-%H%M%S-%3f")
        ));
        let mut file = create_log_file(&path).map_err(|error| error.to_string())?;
        for line in activity {
            writeln!(file, "{line}").map_err(|error| error.to_string())?;
        }
        file.sync_all().map_err(|error| error.to_string())?;
        Ok(path.display().to_string())
    }

    fn connect_at_login(
        self: &Arc<Self>,
        rt: &tokio::runtime::Handle,
    ) -> Result<DesktopSnapshot, String> {
        let automatic = self
            .store
            .list()
            .ok()
            .and_then(|profiles| profiles.into_iter().find(|p| p.connect_at_login));
        if let Some(profile) = automatic {
            self.connect(rt, &profile.id)
        } else {
            self.snapshot()
        }
    }

    fn profile(&self, id: &str) -> Result<Profile, String> {
        self.store
            .list()
            .map_err(|error| error.to_string())?
            .into_iter()
            .find(|profile| profile.id == id)
            .ok_or_else(|| "profile not found".to_owned())
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, DesktopState>, String> {
        self.state
            .lock()
            .map_err(|_| "desktop state lock is poisoned".to_owned())
    }

    fn write_activity(&self, line: Option<String>) {
        let Some(line) = line else {
            return;
        };
        let Ok(_guard) = self.log_lock.lock() else {
            return;
        };
        let Ok(mut file) = self.log.open_for_append() else {
            return;
        };
        let _ = writeln!(
            file,
            "{} {line}",
            Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
        );
    }

    fn record_error(&self, action: &str, error: &str) {
        let line = if let Ok(mut state) = self.lock_state() {
            state.status = action.to_owned();
            state.detail = error.to_owned();
            state.tone = "danger".to_owned();
            add_activity(&mut state, &format!("{action}: {error}"))
        } else {
            None
        };
        self.write_activity(line);
        self.publish();
    }

    pub(crate) fn dispatch(self: &Arc<Self>, rt: &tokio::runtime::Handle, request: Value) -> Value {
        let command = request
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or_default();
        match command {
            "snapshot" => match self.snapshot() {
                Ok(snapshot) => json!({"snapshot": snapshot}),
                Err(error) => json!({"error": error}),
            },
            "select_profile" => {
                let id = request
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                match self.select_profile(id) {
                    Ok(snapshot) => json!({"snapshot": snapshot}),
                    Err(error) => json!({"error": error}),
                }
            }
            "save_profile" => {
                let Some(input) = request.get("input") else {
                    return json!({"error": "missing profile input"});
                };
                match serde_json::from_value::<ProfileInput>(input.clone())
                    .map_err(|error| error.to_string())
                    .and_then(|parsed| self.save_profile(parsed))
                {
                    Ok(snapshot) => json!({"snapshot": snapshot}),
                    Err(error) => json!({"error": error}),
                }
            }
            "delete_profile" => {
                let id = request
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                match self.delete_profile(id) {
                    Ok(snapshot) => json!({"snapshot": snapshot}),
                    Err(error) => json!({"error": error}),
                }
            }
            "connect" => {
                let id = request
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                match self.connect(rt, id) {
                    Ok(snapshot) => json!({"snapshot": snapshot}),
                    Err(error) => json!({"error": error}),
                }
            }
            "disconnect" => match self.disconnect() {
                Ok(snapshot) => json!({"snapshot": snapshot}),
                Err(error) => json!({"error": error}),
            },
            "restore_network" => match self.restore_network(rt, false) {
                Ok(snapshot) => json!({"snapshot": snapshot}),
                Err(error) => json!({"error": error}),
            },
            "sign_in_network" => match self.sign_in_network(rt) {
                Ok(snapshot) => json!({"snapshot": snapshot}),
                Err(error) => json!({"error": error}),
            },
            "clear_activity" => match self.clear_activity() {
                Ok(snapshot) => json!({"snapshot": snapshot}),
                Err(error) => json!({"error": error}),
            },
            "save_activity_log" => match self.save_activity_log() {
                Ok(path) => json!({"path": path}),
                Err(error) => json!({"error": error}),
            },
            "export_encrypted_backup" => {
                let passphrase = request
                    .get("passphrase")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                match self.export_encrypted_backup(passphrase) {
                    Ok(backup) => json!({"backup": backup}),
                    Err(error) => json!({"error": error}),
                }
            }
            "account_overview" => {
                let id = request
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                match self.account_overview(rt, id) {
                    Ok(account) => json!({"account": account}),
                    Err(error) => json!({"error": error}),
                }
            }
            "forget_device" => {
                let id = request
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let device_id = request
                    .get("device_id")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                match self.forget_device(rt, id, device_id) {
                    Ok(()) => json!({"ok": true}),
                    Err(error) => json!({"error": error}),
                }
            }
            "portal_ticket" => {
                let id = request
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                match self.portal_ticket(rt, id) {
                    Ok(url) => json!({"url": url}),
                    Err(error) => json!({"error": error}),
                }
            }
            "connect_at_login" => match self.connect_at_login(rt) {
                Ok(snapshot) => json!({"snapshot": snapshot}),
                Err(error) => json!({"error": error}),
            },
            "quit" => match self.quit(rt) {
                Ok(snapshot) => json!({"snapshot": snapshot}),
                Err(error) => json!({"error": error}),
            },
            other => json!({"error": format!("unknown command: {other}")}),
        }
    }
}

fn into_c_string(text: String) -> *mut c_char {
    let sanitized = text.replace('\0', " ");
    CString::new(sanitized)
        .map(CString::into_raw)
        .unwrap_or(ptr::null_mut())
}

fn set_init_error(error: String) {
    if let Ok(mut guard) = LAST_INIT_ERROR.lock() {
        *guard = Some(error);
    }
}

impl Controller {
    pub(crate) fn shutdown_gracefully(&self, _runtime: &Runtime) {
        if let Ok(mut state) = self.state.lock() {
            state.quitting = true;
            state.op_generation = state.op_generation.wrapping_add(1);
            state.sign_in_after_stop = None;
            if let Some((_, pause)) = state.sign_in.take() {
                pause.cancel();
            }
            if let Some(cancel) = state.cancellation.clone() {
                cancel.cancel();
            }
        }
        let deadline = Instant::now() + NETWORK_ACTION_TIMEOUT;
        while Instant::now() < deadline {
            let busy = self
                .state
                .lock()
                .map(|s| s.running || s.restoring)
                .unwrap_or(false);
            if !busy {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

pub(crate) fn create_in_process_controller(
    running_as_service: bool,
) -> Result<(Runtime, Arc<Controller>), String> {
    let data_directory = paths::roaming_app_data()
        .map_err(|error| error.to_string())?
        .join("Porta");
    let (network_state, startup_error) = match paths::network_state_path() {
        Ok(path) => (path, None),
        Err(error) => (
            paths::current_network_state_path().map_err(|e| e.to_string())?,
            Some(error.to_string()),
        ),
    };
    fs::create_dir_all(&data_directory).map_err(|error| error.to_string())?;
    let store =
        Store::open(data_directory.join("profiles.json")).map_err(|error| error.to_string())?;
    let log = ActivityLog::new()
        .map_err(|error| format!("initialize protected activity log: {error}"))?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    let controller = Arc::new(Controller::new(
        store,
        network_state,
        log,
        startup_error,
        running_as_service,
    )?);
    Ok((runtime, controller))
}

fn create_handle() -> Result<PortaWinHandle, String> {
    // Prefer the elevated PortaClient Windows Service over Named Pipe when
    // installed and running so porta.exe can operate without UAC elevation.
    let pipe_runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| error.to_string())?;
    if let Some(pipe) = crate::service::PipeClient::try_connect(&pipe_runtime) {
        return Ok(PortaWinHandle(HandleInner::ServicePipe {
            runtime: pipe_runtime,
            pipe,
        }));
    }
    drop(pipe_runtime);
    let (runtime, controller) = create_in_process_controller(false)?;
    Ok(PortaWinHandle(HandleInner::InProcess {
        runtime,
        controller,
    }))
}

/// Initializes the Windows VPN controller handle. Returns null on error;
/// inspect `porta_win_last_init_error` for details.
#[no_mangle]
pub extern "C" fn porta_win_create() -> *mut PortaWinHandle {
    match std::panic::catch_unwind(create_handle) {
        Ok(Ok(handle)) => Box::into_raw(Box::new(handle)),
        Ok(Err(error)) => {
            set_init_error(error);
            ptr::null_mut()
        }
        Err(_) => {
            set_init_error("panic while initializing Porta Windows controller".to_owned());
            ptr::null_mut()
        }
    }
}

/// Returns the last initialization error as a newly allocated UTF-8 C string, or null.
#[no_mangle]
pub extern "C" fn porta_win_last_init_error() -> *mut c_char {
    std::panic::catch_unwind(|| {
        LAST_INIT_ERROR
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
            .map(into_c_string)
            .unwrap_or(ptr::null_mut())
    })
    .unwrap_or(ptr::null_mut())
}

/// Executes a JSON request against the Windows controller and returns a JSON response.
///
/// # Safety
/// `handle` must be a valid pointer returned by `porta_win_create`, and
/// `request_json` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn porta_win_call_json(
    handle: *mut PortaWinHandle,
    request_json: *const c_char,
) -> *mut c_char {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if handle.is_null() {
            return into_c_string(
                json!({"error": "invalid Windows controller handle"}).to_string(),
            );
        }
        if request_json.is_null() {
            return into_c_string(json!({"error": "empty request"}).to_string());
        }
        let handle = &*handle;
        let raw = match CStr::from_ptr(request_json).to_str() {
            Ok(text) => text,
            Err(error) => {
                return into_c_string(
                    json!({"error": format!("invalid UTF-8 request: {error}")}).to_string(),
                );
            }
        };
        let request: Value = match serde_json::from_str(raw) {
            Ok(value) => value,
            Err(error) => {
                return into_c_string(
                    json!({"error": format!("invalid JSON request: {error}")}).to_string(),
                );
            }
        };
        let response = match &handle.0 {
            HandleInner::InProcess {
                runtime,
                controller,
            } => controller.dispatch(runtime.handle(), request),
            HandleInner::ServicePipe { runtime, pipe } => pipe.call_json(runtime, request),
        };
        into_c_string(response.to_string())
    }))
    .unwrap_or_else(|_| {
        into_c_string(json!({"error": "internal panic in Porta Windows controller"}).to_string())
    })
}

/// Polls the next queued event JSON string (`snapshot`, `traffic`, or `exit`), or null.
///
/// # Safety
/// `handle` must be a valid pointer returned by `porta_win_create`.
#[no_mangle]
pub unsafe extern "C" fn porta_win_poll_event_json(handle: *mut PortaWinHandle) -> *mut c_char {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if handle.is_null() {
            return ptr::null_mut();
        }
        let handle = &*handle;
        let next = match &handle.0 {
            HandleInner::InProcess { controller, .. } => controller.pop_event(),
            HandleInner::ServicePipe { runtime, pipe } => pipe.pop_event(runtime),
        };
        next.map(into_c_string).unwrap_or(ptr::null_mut())
    }))
    .unwrap_or(ptr::null_mut())
}

/// Destroys a handle created by `porta_win_create`.
///
/// # Safety
/// `handle` must be either null or a pointer returned by `porta_win_create` not previously freed.
#[no_mangle]
pub unsafe extern "C" fn porta_win_destroy(handle: *mut PortaWinHandle) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !handle.is_null() {
            match (*Box::from_raw(handle)).0 {
                HandleInner::InProcess {
                    runtime,
                    controller,
                } => {
                    controller.shutdown_gracefully(&runtime);
                    runtime.shutdown_timeout(Duration::from_secs(5));
                }
                HandleInner::ServicePipe { runtime, pipe } => {
                    // Detach from the background Windows Service cleanly without
                    // tearing down the active tunnel.
                    drop(pipe);
                    runtime.shutdown_timeout(Duration::from_secs(1));
                }
            }
        }
    }));
}

/// Frees a C string allocated by this library.
///
/// # Safety
/// `ptr` must be either null or a pointer returned by one of the `porta_win_*` functions.
#[no_mangle]
pub unsafe extern "C" fn porta_win_free_string(ptr: *mut c_char) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if !ptr.is_null() {
            drop(CString::from_raw(ptr));
        }
    }));
}

struct ActivityLog {
    path: PathBuf,
    root: File,
    directory: File,
}

impl ActivityLog {
    fn new() -> std::io::Result<Self> {
        let program_data = paths::program_data()?;
        let root = paths::prepare_admin_directory(&program_data.join("Porta"))?;
        let directory_path = activity_log_directory(&program_data);
        let directory = paths::prepare_admin_directory(&directory_path)?;
        let log = Self {
            path: directory_path.join("porta.log"),
            root,
            directory,
        };
        log.open()?;
        Ok(log)
    }

    fn directory_path(&self) -> &Path {
        self.path.parent().expect("activity log has a directory")
    }

    fn validate(&self) -> std::io::Result<()> {
        paths::validate_admin_directory(&self.root)?;
        paths::validate_admin_directory(&self.directory)
    }

    fn open(&self) -> std::io::Result<File> {
        self.validate()?;
        match create_log_file(&self.path) {
            Ok(file) => Ok(file),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                open_log_file(&self.path)
            }
            Err(error) => Err(error),
        }
    }

    fn open_for_append(&self) -> std::io::Result<File> {
        let file = self.open()?;
        if file.metadata()?.len() < 1 << 20 {
            return Ok(file);
        }
        drop(file);
        let rotated = self.path.with_extension("log.1");
        remove_log_file(&rotated)?;
        fs::rename(&self.path, rotated)?;
        self.open()
    }
}

fn activity_log_directory(program_data: &Path) -> PathBuf {
    program_data.join("Porta").join("logs")
}

fn log_file_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .append(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    options
}

fn create_log_file(path: &Path) -> std::io::Result<File> {
    let file = log_file_options().create_new(true).open(path)?;
    paths::secure_new_admin_file(path, &file)?;
    paths::validate_admin_file(&file)?;
    Ok(file)
}

fn open_log_file(path: &Path) -> std::io::Result<File> {
    let file = log_file_options().open(path)?;
    paths::validate_admin_file(&file)?;
    Ok(file)
}

fn remove_log_file(path: &Path) -> std::io::Result<()> {
    match open_log_file(path) {
        Ok(file) => {
            drop(file);
            fs::remove_file(path)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

enum QuitAction {
    Cancel(CancellationToken),
    Restore,
    Exit,
    None,
}

fn snapshot_from(state: &DesktopState, profiles: Vec<Profile>) -> DesktopSnapshot {
    let profiles = profiles
        .into_iter()
        .map(|profile| {
            let status = if profile.id == state.active_id {
                state.status.clone()
            } else if profile.id == state.selected_id {
                "Selected profile".to_owned()
            } else if profile.reconnect {
                "Auto reconnect enabled".to_owned()
            } else {
                "Ready".to_owned()
            };
            DesktopProfile {
                selected: profile.id == state.selected_id,
                active: profile.id == state.active_id && state.running,
                id: profile.id,
                name: profile.name,
                server_url: profile.server_url,
                backup_servers: profile.backup_servers,
                manifest_sources: profile.manifest_sources,
                bypass_china: profile.bypass_china,
                transport: transport_name(profile.transport).to_owned(),
                allow_lan: profile.allow_lan,
                connect_at_login: profile.connect_at_login,
                browser: if profile.browser.is_empty() {
                    "auto".to_owned()
                } else {
                    profile.browser.clone()
                },
                evasion: profile.evasion.preset_label().to_owned(),
                tls_ech: profile.evasion.tls_ech.as_str().to_owned(),
                ech_config: profile.ech_config,
                exclude_routes: profile.exclude_routes,
                exclude_domains: profile.exclude_domains,
                local_proxy: profile.local_proxy,
                relay: profile.relay,
                status,
            }
        })
        .collect();
    DesktopSnapshot {
        platform: "windows".to_owned(),
        version: porta_client::VERSION.trim().to_owned(),
        profiles,
        selected_profile_id: state.selected_id.clone(),
        active_profile_id: state.active_id.clone(),
        status: state.status.clone(),
        detail: state.detail.clone(),
        tone: state.tone.clone(),
        running: state.running,
        connected: state.connected,
        restoring: state.restoring,
        disconnecting: state.disconnecting,
        recovery_available: state.recovery,
        startup_blocked: state.startup_blocked,
        address: state.address.clone(),
        transport: state.transport.clone(),
        mtu: state.mtu,
        connected_at: state.connected_at.clone(),
        connected_server: if state.connected {
            state.connected_server.clone()
        } else {
            String::new()
        },
        bytes_uploaded: state.bytes_uploaded,
        bytes_downloaded: state.bytes_downloaded,
        upload_rate: state.upload_rate,
        download_rate: state.download_rate,
        account_expires_at: state.account.expires_at.unwrap_or_default(),
        quota_bytes: state.account.quota_bytes.unwrap_or_default(),
        quota_used_bytes: state.account.quota_used_bytes,
        rate_limit_kbps: state.account.rate_limit_kbps.unwrap_or_default(),
        account_denial: state.account_denial.clone(),
        split_routes: state
            .routing
            .routes
            .iter()
            .map(ToString::to_string)
            .collect(),
        split_dns_domains: state.routing.dns_domains.clone(),
        direct_peers: state.direct_peers.iter().map(ToString::to_string).collect(),
        sign_in_until: state
            .sign_in
            .as_ref()
            .map(|(until, _)| until.clone())
            .unwrap_or_default(),
        sign_in_suggested: state.sign_in_suggested,
        evasion_telemetry: porta_client::evasion::telemetry_snapshot(),
        activity: state.activity.clone(),
    }
}

fn traffic_from(state: &DesktopState) -> DesktopTraffic {
    DesktopTraffic {
        bytes_uploaded: state.bytes_uploaded,
        bytes_downloaded: state.bytes_downloaded,
        upload_rate: state.upload_rate,
        download_rate: state.download_rate,
    }
}

fn parse_transport(value: &str) -> Result<Transport, String> {
    Transport::parse_setting(value)
}

fn transport_name(value: Transport) -> &'static str {
    value.as_str()
}

fn parse_origin(value: &str) -> Result<Url, String> {
    let url = Url::parse(value).map_err(|error| format!("invalid server URL: {error}"))?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("server URL must be an HTTPS origin".to_owned());
    }
    Ok(url)
}

fn reset_connection(state: &mut DesktopState) {
    state.address.clear();
    state.transport.clear();
    state.mtu = 0;
    state.connected_at.clear();
    state.connected_server.clear();
    state.bytes_uploaded = 0;
    state.bytes_downloaded = 0;
    state.upload_rate = 0;
    state.download_rate = 0;
    state.account = Default::default();
    state.routing = Default::default();
    state.direct_peers.clear();
    state.last_sample_at = None;
    state.last_uploaded = 0;
    state.last_downloaded = 0;
}

fn update_rates(state: &mut DesktopState, uploaded: u64, downloaded: u64) {
    let now = Instant::now();
    if let Some(previous) = state.last_sample_at {
        let elapsed = now.duration_since(previous).as_secs_f64();
        if elapsed > 0.0 {
            if uploaded >= state.last_uploaded {
                state.upload_rate = ((uploaded - state.last_uploaded) as f64 / elapsed) as u64;
            }
            if downloaded >= state.last_downloaded {
                state.download_rate =
                    ((downloaded - state.last_downloaded) as f64 / elapsed) as u64;
            }
        }
    }
    state.last_sample_at = Some(now);
    state.last_uploaded = uploaded;
    state.last_downloaded = downloaded;
    state.bytes_uploaded = uploaded;
    state.bytes_downloaded = downloaded;
}

fn add_activity(state: &mut DesktopState, message: &str) -> Option<String> {
    let line = activity_line(message)?;
    state.activity.push(line.clone());
    if state.activity.len() > MAX_ACTIVITY_LINES {
        state
            .activity
            .drain(..state.activity.len() - MAX_ACTIVITY_LINES);
    }
    Some(line)
}

fn push_activity(activity: &mut Vec<String>, message: &str) {
    let Some(line) = activity_line(message) else {
        return;
    };
    activity.push(line);
    if activity.len() > MAX_ACTIVITY_LINES {
        activity.drain(..activity.len() - MAX_ACTIVITY_LINES);
    }
}

fn activity_line(message: &str) -> Option<String> {
    let message = sanitize_activity(message);
    let message = message.trim();
    if message.is_empty() {
        return None;
    }
    Some(format!(
        "{}  {message}",
        Local::now().format("%Y-%m-%d %H:%M:%S")
    ))
}

fn sanitize_activity(message: &str) -> String {
    message
        .chars()
        .map(|character| {
            if character.is_control() || matches!(character, '\u{2028}' | '\u{2029}') {
                ' '
            } else {
                character
            }
        })
        .collect()
}

fn load_activity(file: &mut File) -> Vec<String> {
    let mut contents = String::new();
    if file.read_to_string(&mut contents).is_err() {
        return Vec::new();
    }
    let mut lines = contents
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(sanitize_activity)
        .collect::<Vec<_>>();
    if lines.len() > MAX_ACTIVITY_LINES {
        lines.drain(..lines.len() - MAX_ACTIVITY_LINES);
    }
    lines
}

fn network_recovery(path: &Path) -> Result<bool, String> {
    NetworkManager::open(path.to_owned())
        .map(|network| network.needs_cleanup())
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let path = std::env::current_dir().unwrap().join(format!(
                ".porta-log-test-{}-{}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn activity_messages_cannot_inject_records_or_terminal_controls() {
        let message = "Profile\r\nforged\t\0\u{1b}\u{7f}\u{85}\u{2028}\u{2029}é";
        assert_eq!(sanitize_activity(message), "Profile  forged       é");
        let line = activity_line(message).unwrap();
        assert_eq!(line.lines().count(), 1);
        assert!(!line.chars().any(char::is_control));
        assert!(
            line.len() > 21 && &line[4..5] == "-" && &line[7..8] == "-" && &line[10..11] == " "
        );
        assert!(activity_line("\r\n\t\0").is_none());
        let mut activity = Vec::new();
        push_activity(&mut activity, message);
        assert_eq!(activity.len(), 1);
        assert!(activity[0].ends_with(&sanitize_activity(message)));
    }

    #[test]
    fn logs_are_selected_under_program_data_not_the_profile_directory() {
        assert_eq!(
            activity_log_directory(Path::new(r"C:\ProgramData")),
            PathBuf::from(r"C:\ProgramData\Porta\logs")
        );
    }

    #[test]
    fn existing_log_and_export_hard_links_are_rejected_without_modification() {
        let directory = TestDirectory::new();
        let target = directory.0.join("target");
        let log = directory.0.join("porta.log");
        fs::write(&target, b"unchanged").unwrap();
        fs::hard_link(&target, &log).unwrap();
        let error = open_log_file(&log).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("singly linked"), "{error}");
        assert!(create_log_file(&log).is_err());
        assert!(remove_log_file(&log).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"unchanged");
        assert!(log.exists());
    }

    #[test]
    fn existing_logs_with_user_directory_acls_are_not_adopted() {
        let directory = TestDirectory::new();
        let log = directory.0.join("porta.log");
        fs::write(&log, b"unchanged").unwrap();
        let error = open_log_file(&log).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(fs::read(&log).unwrap(), b"unchanged");
    }
}
