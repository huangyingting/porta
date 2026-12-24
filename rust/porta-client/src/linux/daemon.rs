//! Background service behind the Linux desktop app.
//!
//! `porta-client --daemon` runs as root under systemd and owns networking,
//! the profile store (root-only, with tokens) and at most one tunnel. The
//! unprivileged desktop app talks to it over a Unix socket that only root
//! and the members of the control group may open. Each request is one JSON
//! line, such as `{"command":"connect","id":"..."}`, and each response is
//! one JSON line holding either `snapshot`, the same state the Windows app
//! shows, or `error`.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::net::SocketAddr;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::Rng as _;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio_util::sync::CancellationToken;
use url::Url;
use zeroize::Zeroizing;

use super::client::{self, Event, RunError, State};
use crate::captive;
use crate::fingerprint::Browser;
use crate::tunnel::{AccountStatus, Routing, Transport};

const STORE_VERSION: u8 = 1;
const MAX_STORE_SIZE: u64 = 1024 * 1024;
const MAX_REQUEST: usize = 64 * 1024;
const MAX_PROFILES: usize = 64;
const MAX_ACTIVITY_LINES: usize = 200;
const MAX_CLIENTS: usize = 16;

pub struct DaemonConfig {
    /// Keep the device key in the computer's TPM.
    pub hardware_key: bool,
    pub control_socket: PathBuf,
    pub profiles: PathBuf,
    pub network_state: PathBuf,
    pub identity_path: Option<PathBuf>,
    pub interface_name: String,
    /// Group whose members may use the control socket; root only without it.
    pub group: Option<String>,
    /// Trust for privately signed gateways, applied to every profile.
    pub ca_path: Option<PathBuf>,
    pub thumbprint: Option<String>,
    /// The browser whose handshakes profiles without their own setting copy.
    pub browser: Browser,
    /// Enable Linux NFQUEUE kernel-level TCP DPI evasion by default for profiles.
    pub tcp_evasion: bool,
    /// Default NFQUEUE queue number when Linux TCP DPI evasion is enabled.
    pub tcp_evasion_queue: u16,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct StoredProfile {
    id: String,
    name: String,
    server_url: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    backup_servers: Vec<String>,
    transport: String,
    token: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    allow_lan: bool,
    /// Connected when the service starts; at most one profile has it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    connect_at_login: bool,
    /// `IP[:PORT]` of a relay that forwards to the gateway.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    relay: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    relays: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    doh_urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    manifest_sources: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    manifest_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    manifest_secret: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    bypass_china: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    exclude_routes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    exclude_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    local_proxy: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    ws_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    tls_sni: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    thumbprint: String,
    #[serde(
        default,
        skip_serializing_if = "porta_wire::evasion::EvasionConfig::is_off"
    )]
    evasion: porta_wire::evasion::EvasionConfig,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    ech_config: String,
    /// The browser whose handshakes connections copy; empty for the default.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    browser: String,
    /// Enable Linux NFQUEUE kernel-level TCP DPI evasion for this profile.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    tcp_evasion: bool,
    /// Optional per-profile NFQUEUE queue number (defaults to daemon setting).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tcp_evasion_queue: Option<u16>,
}

#[derive(Debug, Default, Deserialize, Serialize)]
struct StoreFile {
    version: u8,
    #[serde(default)]
    selected: String,
    #[serde(default)]
    profiles: Vec<StoredProfile>,
}

/// A profile as the desktop app edits it; an empty token keeps the saved one.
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
    /// DPI evasion preset (`off`, `auto`, `aggressive`, or `custom`); absent keeps the saved setting.
    #[serde(default)]
    evasion: Option<String>,
    /// RFC 9849 TLS ECH mode (`off`, `auto`, `require`); absent keeps the saved setting.
    #[serde(default)]
    tls_ech: Option<String>,
    /// Optional base64-encoded RFC 9849 `ECHConfigList`; absent keeps the saved setting.
    #[serde(default)]
    ech_config: Option<String>,
    /// Enable Linux NFQUEUE kernel-level TCP DPI evasion; absent keeps the saved setting.
    #[serde(default)]
    tcp_evasion: Option<bool>,
    /// Optional per-profile NFQUEUE queue number; absent keeps the saved setting.
    #[serde(default)]
    tcp_evasion_queue: Option<u16>,
    /// Custom bypassed IPv4/IPv6 CIDRs; absent keeps the saved setting.
    #[serde(default)]
    exclude_routes: Option<Vec<String>>,
    /// Custom bypassed DNS domains; absent keeps the saved setting.
    #[serde(default)]
    exclude_domains: Option<Vec<String>>,
    /// Optional local HTTP/SOCKS5 proxy bind address (e.g. `127.0.0.1:1080`); absent keeps saved.
    #[serde(default)]
    local_proxy: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
enum Request {
    Snapshot,
    SelectProfile {
        id: String,
    },
    SaveProfile {
        input: Box<ProfileInput>,
    },
    DeleteProfile {
        id: String,
    },
    Connect {
        id: String,
    },
    Disconnect,
    RestoreNetwork,
    /// Lift protection for a while so the user can sign in to the network.
    SignInNetwork,
    ClearActivity,
    ExportEncryptedBackup {
        passphrase: String,
    },
    AccountOverview {
        id: String,
    },
    ForgetDevice {
        id: String,
        device_id: String,
    },
    PortalTicket {
        id: String,
    },
}

#[derive(Debug, Default, Serialize)]
struct Response {
    #[serde(skip_serializing_if = "Option::is_none")]
    snapshot: Option<Snapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backup: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    account: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
struct SnapshotProfile {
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
    /// RFC 9849 TLS ECH mode (`off`, `auto`, or `require`).
    tls_ech: String,
    /// Optional base64-encoded RFC 9849 `ECHConfigList`.
    ech_config: String,
    /// Effective Linux NFQUEUE TCP DPI evasion state for this profile.
    tcp_evasion: bool,
    /// Effective Linux NFQUEUE queue number when TCP DPI evasion is enabled.
    tcp_evasion_queue: u16,
    exclude_routes: Vec<String>,
    exclude_domains: Vec<String>,
    local_proxy: String,
    selected: bool,
    active: bool,
    status: String,
}

/// The desktop app's view, field for field the Windows app's snapshot.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    platform: &'static str,
    version: String,
    profiles: Vec<SnapshotProfile>,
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
    account_expires_at: i64,
    quota_bytes: u64,
    quota_used_bytes: Option<u64>,
    rate_limit_kbps: u32,
    account_denial: String,
    split_routes: Vec<String>,
    split_dns_domains: Vec<String>,
    direct_peers: Vec<String>,
    /// RFC 3339 end of a network sign-in pause; empty when not paused.
    sign_in_until: String,
    /// The network appears to hold the gateway until the user signs in.
    sign_in_suggested: bool,
    /// Live DPI evasion escalation and ECH telemetry counters.
    evasion_telemetry: crate::evasion::EvasionTelemetry,
    activity: Vec<String>,
}

/// Protection lifted so the user can sign in to a captive network.
struct SignIn {
    until: SystemTime,
    cancellation: CancellationToken,
}

#[derive(Default)]
struct Status {
    active_id: String,
    cancellation: Option<CancellationToken>,
    running: bool,
    connected: bool,
    disconnecting: bool,
    restoring: bool,
    shutting_down: bool,
    op_generation: u64,
    recovery: bool,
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
    last_sample: Option<(Instant, u64, u64)>,
    account: AccountStatus,
    account_denial: String,
    routing: Routing,
    direct_peers: Vec<crate::tunnel::DirectPeer>,
    sign_in: Option<SignIn>,
    /// The profile and pre-pause endpoints to pause for sign-in once the running session stops.
    sign_in_after_stop: Option<(String, Vec<SocketAddr>)>,
    sign_in_suggested: bool,
    activity: Vec<String>,
}

struct Daemon {
    config: DaemonConfig,
    store: Mutex<StoreFile>,
    status: Mutex<Status>,
    daemon_cancel: CancellationToken,
    tasks: tokio_util::task::TaskTracker,
}

/// Serves the control socket until cancelled, then ends any tunnel.
pub async fn run(config: DaemonConfig, cancellation: &CancellationToken) -> Result<(), RunError> {
    let store = load_store(&config.profiles)?;
    let recovery = network_recovery(&config.network_state);
    let (listener, _socket_lock) =
        bind_control_socket(&config.control_socket, config.group.as_deref())?;
    let daemon = Arc::new(Daemon {
        config,
        store: Mutex::new(store),
        status: Mutex::new(Status {
            status: "Disconnected".to_owned(),
            detail: "Choose a profile to connect securely.".to_owned(),
            tone: "offline".to_owned(),
            recovery,
            ..Status::default()
        }),
        daemon_cancel: cancellation.child_token(),
        tasks: tokio_util::task::TaskTracker::new(),
    });
    daemon.log("Porta service started");
    let automatic = daemon
        .lock_store()
        .profiles
        .iter()
        .find(|profile| profile.connect_at_login)
        .map(|profile| (profile.id.clone(), profile.name.clone()));
    if let Some((id, name)) = automatic {
        match daemon.connect(&id) {
            Ok(()) => daemon.log(&format!("Connecting {name} automatically")),
            Err(error) => daemon.log(&format!("Could not connect {name} automatically: {error}")),
        }
    }
    let clients = Arc::new(tokio::sync::Semaphore::new(MAX_CLIENTS));
    loop {
        tokio::select! {
            _ = cancellation.cancelled() => break,
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { continue };
                let Ok(permit) = clients.clone().try_acquire_owned() else { continue };
                let daemon = daemon.clone();
                let tasks = daemon.tasks.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    daemon.serve(stream).await;
                });
            }
        }
    }
    {
        let mut status = daemon.lock_status();
        status.shutting_down = true;
        status.op_generation = status.op_generation.wrapping_add(1);
        status.sign_in_after_stop = None;
        if let Some(sign_in) = status.sign_in.take() {
            sign_in.cancellation.cancel();
        }
        if let Some(session) = status.cancellation.clone() {
            session.cancel();
        }
    }
    daemon.daemon_cancel.cancel();
    daemon.tasks.close();
    let _ = tokio::time::timeout(Duration::from_secs(20), daemon.tasks.wait()).await;
    let _ = fs::remove_file(&daemon.config.control_socket);
    Ok(())
}

impl Daemon {
    /// Answers one request per connection.
    async fn serve(self: Arc<Self>, stream: UnixStream) {
        let peer_uid = stream.peer_cred().ok().map(|cred| cred.uid());
        let (reader, mut writer) = stream.into_split();
        let mut reader = BufReader::new(reader.take(MAX_REQUEST as u64));
        let mut line = String::new();
        {
            match tokio::time::timeout(Duration::from_secs(10), reader.read_line(&mut line)).await {
                Ok(Ok(length)) if length > 0 => {}
                _ => return,
            }
            let response = match serde_json::from_str::<Request>(line.trim()) {
                Ok(Request::ExportEncryptedBackup { passphrase }) => {
                    if self.lock_status().shutting_down {
                        Response {
                            error: Some("Porta daemon is shutting down".to_owned()),
                            ..Response::default()
                        }
                    } else if peer_uid != Some(0) {
                        Response {
                            error: Some(
                                "Encrypted backup export requires root privileges so daemon-stored credentials stay isolated from unprivileged local processes."
                                    .to_owned(),
                            ),
                            ..Response::default()
                        }
                    } else {
                        match self.export_encrypted_backup(&passphrase) {
                            Ok(encoded) => Response {
                                backup: Some(encoded),
                                ..Response::default()
                            },
                            Err(error) => Response {
                                error: Some(error),
                                ..Response::default()
                            },
                        }
                    }
                }
                Ok(Request::AccountOverview { id }) => match self.account_overview(&id).await {
                    Ok(account) => Response {
                        account: Some(account),
                        ..Response::default()
                    },
                    Err(error) => Response {
                        error: Some(error),
                        ..Response::default()
                    },
                },
                Ok(Request::ForgetDevice { id, device_id }) => {
                    match self.forget_device(&id, &device_id).await {
                        Ok(()) => Response {
                            snapshot: Some(self.snapshot()),
                            ..Response::default()
                        },
                        Err(error) => Response {
                            error: Some(error),
                            ..Response::default()
                        },
                    }
                }
                // Download-only portal tickets (`scope == "downloads"`, enforced inside
                // `portal_account::request_portal_ticket`) never expose plaintext tokens,
                // setup URIs, or device-management access, preserving credential isolation.
                Ok(Request::PortalTicket { id }) => match self.portal_ticket(&id).await {
                    Ok(url) => Response {
                        url: Some(url),
                        ..Response::default()
                    },
                    Err(error) => Response {
                        error: Some(error),
                        ..Response::default()
                    },
                },
                Ok(request) => match self.handle(request) {
                    Ok(snapshot) => Response {
                        snapshot: Some(snapshot),
                        ..Response::default()
                    },
                    Err(error) => Response {
                        error: Some(error),
                        ..Response::default()
                    },
                },
                Err(error) => Response {
                    error: Some(format!("invalid request: {error}")),
                    ..Response::default()
                },
            };
            let mut encoded = serde_json::to_vec(&response).unwrap_or_default();
            encoded.push(b'\n');
            // A client that stops reading must not hold its slot forever.
            let _ = tokio::time::timeout(Duration::from_secs(10), writer.write_all(&encoded)).await;
        }
    }

    fn handle(self: &Arc<Self>, request: Request) -> Result<Snapshot, String> {
        if !matches!(request, Request::Snapshot | Request::Disconnect)
            && self.lock_status().shutting_down
        {
            return Err("Porta daemon is shutting down".to_owned());
        }
        match request {
            Request::Snapshot => {}
            Request::SelectProfile { id } => self.select_profile(&id)?,
            Request::SaveProfile { input } => self.save_profile(*input)?,
            Request::DeleteProfile { id } => self.delete_profile(&id)?,
            Request::Connect { id } => self.connect(&id)?,
            Request::Disconnect => self.disconnect(),
            Request::RestoreNetwork => self.restore_network()?,
            Request::SignInNetwork => self.sign_in_network()?,
            Request::ClearActivity => self.lock_status().activity.clear(),
            Request::ExportEncryptedBackup { .. }
            | Request::AccountOverview { .. }
            | Request::ForgetDevice { .. }
            | Request::PortalTicket { .. } => {}
        }
        Ok(self.snapshot())
    }

    fn resolve_portal_target(&self, id: &str) -> Result<(String, String, Option<String>), String> {
        let trimmed_id = id.trim();
        let (server_url, backup_servers, token, thumbprint) = {
            let store = self.lock_store();
            let profile = store
                .profiles
                .iter()
                .find(|p| p.id == trimmed_id)
                .ok_or_else(|| format!("profile {trimmed_id} was not found"))?;
            (
                profile.server_url.clone(),
                profile.backup_servers.clone(),
                profile.token.clone(),
                profile.thumbprint.clone(),
            )
        };
        let active_origin = {
            let status = self.lock_status();
            if status.connected
                && status.active_id == trimmed_id
                && !status.connected_server.trim().is_empty()
            {
                Some(status.connected_server.clone())
            } else {
                None
            }
        };
        let origin = active_origin
            .or_else(|| (!server_url.trim().is_empty()).then_some(server_url))
            .or_else(|| backup_servers.into_iter().find(|s| !s.trim().is_empty()))
            .ok_or_else(|| "Profile has no configured gateway URL.".to_owned())?;
        Ok((
            origin,
            token,
            (!thumbprint.trim().is_empty()).then_some(thumbprint),
        ))
    }

    async fn account_overview(&self, id: &str) -> Result<serde_json::Value, String> {
        if self.lock_status().shutting_down {
            return Err("Porta daemon is shutting down".to_owned());
        }
        let (origin, token, thumbprint) = self.resolve_portal_target(id)?;
        crate::portal_account::fetch_account(&origin, &token, thumbprint.as_deref()).await
    }

    async fn forget_device(&self, id: &str, device_id: &str) -> Result<(), String> {
        if self.lock_status().shutting_down {
            return Err("Porta daemon is shutting down".to_owned());
        }
        let (origin, token, thumbprint) = self.resolve_portal_target(id)?;
        crate::portal_account::forget_device(&origin, &token, device_id, thumbprint.as_deref())
            .await
    }

    async fn portal_ticket(&self, id: &str) -> Result<String, String> {
        if self.lock_status().shutting_down {
            return Err("Porta daemon is shutting down".to_owned());
        }
        let (origin, token, thumbprint) = self.resolve_portal_target(id)?;
        crate::portal_account::request_portal_ticket(&origin, &token, thumbprint.as_deref()).await
    }

    fn export_encrypted_backup(&self, passphrase: &str) -> Result<String, String> {
        let raw_profiles: Vec<serde_json::Value> = {
            let store = self.lock_store();
            store
                .profiles
                .iter()
                .map(|p| {
                    let evasion_value = if p.evasion.preset_label() == "custom" {
                        serde_json::to_string(&p.evasion)
                            .unwrap_or_else(|_| p.evasion.preset_label().to_owned())
                    } else {
                        p.evasion.preset_label().to_owned()
                    };
                    serde_json::json!({
                        "id": p.id,
                        "name": p.name,
                        "serverUrl": p.server_url,
                        "token": p.token,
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
                        "transport": p.transport,
                        "allowLan": p.allow_lan,
                        "connectAtLogin": p.connect_at_login,
                        "relay": p.relay,
                        "browser": if p.browser.is_empty() { "auto" } else { &p.browser },
                        "evasion": evasion_value,
                        "tlsEch": p.evasion.tls_ech.as_str(),
                        "echConfig": p.ech_config,
                        "tcpEvasion": p.tcp_evasion,
                        "tcpEvasionQueue": p.tcp_evasion_queue,
                        "excludeRoutes": p.exclude_routes,
                        "excludeDomains": p.exclude_domains,
                        "localProxy": p.local_proxy,
                    })
                })
                .collect()
        };
        crate::backup::encrypt_profiles_backup(
            &raw_profiles,
            passphrase,
            crate::backup::DEFAULT_ITERATIONS,
        )
    }

    fn lock_status(&self) -> std::sync::MutexGuard<'_, Status> {
        self.status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_store(&self) -> std::sync::MutexGuard<'_, StoreFile> {
        self.store
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn log(&self, message: &str) {
        add_activity(&mut self.lock_status().activity, message);
    }

    fn snapshot(&self) -> Snapshot {
        let store = self.lock_store();
        let status = self.lock_status();
        let mut profiles = store
            .profiles
            .iter()
            .map(|profile| SnapshotProfile {
                id: profile.id.clone(),
                name: profile.name.clone(),
                server_url: profile.server_url.clone(),
                backup_servers: profile.backup_servers.clone(),
                manifest_sources: profile.manifest_sources.clone(),
                bypass_china: profile.bypass_china,
                transport: profile.transport.clone(),
                allow_lan: profile.allow_lan,
                connect_at_login: profile.connect_at_login,
                relay: profile.relay.clone(),
                browser: if profile.browser.is_empty() {
                    "auto".to_owned()
                } else {
                    profile.browser.clone()
                },
                evasion: profile.evasion.preset_label().to_owned(),
                tls_ech: profile.evasion.tls_ech.as_str().to_owned(),
                ech_config: profile.ech_config.clone(),
                tcp_evasion: profile.tcp_evasion || self.config.tcp_evasion,
                tcp_evasion_queue: profile
                    .tcp_evasion_queue
                    .unwrap_or(self.config.tcp_evasion_queue),
                exclude_routes: profile.exclude_routes.clone(),
                exclude_domains: profile.exclude_domains.clone(),
                local_proxy: profile.local_proxy.clone(),
                selected: profile.id == store.selected,
                active: profile.id == status.active_id && status.running,
                status: if profile.id == status.active_id {
                    status.status.clone()
                } else if profile.id == store.selected {
                    "Selected profile".to_owned()
                } else {
                    "Ready".to_owned()
                },
            })
            .collect::<Vec<_>>();
        profiles.sort_by_cached_key(|profile| profile.name.to_lowercase());
        Snapshot {
            platform: "linux",
            version: crate::VERSION.trim().to_owned(),
            profiles,
            selected_profile_id: store.selected.clone(),
            active_profile_id: status.active_id.clone(),
            status: status.status.clone(),
            detail: status.detail.clone(),
            tone: status.tone.clone(),
            running: status.running,
            connected: status.connected,
            restoring: status.restoring,
            disconnecting: status.disconnecting,
            recovery_available: status.recovery,
            startup_blocked: false,
            address: status.address.clone(),
            transport: status.transport.clone(),
            mtu: status.mtu,
            connected_at: status.connected_at.clone(),
            connected_server: if status.connected {
                status.connected_server.clone()
            } else {
                String::new()
            },
            bytes_uploaded: status.bytes_uploaded,
            bytes_downloaded: status.bytes_downloaded,
            upload_rate: status.upload_rate,
            download_rate: status.download_rate,
            account_expires_at: status.account.expires_at.unwrap_or_default(),
            quota_bytes: status.account.quota_bytes.unwrap_or_default(),
            quota_used_bytes: status.account.quota_used_bytes,
            rate_limit_kbps: status.account.rate_limit_kbps.unwrap_or_default(),
            account_denial: status.account_denial.clone(),
            split_routes: status
                .routing
                .routes
                .iter()
                .map(ToString::to_string)
                .chain(status.routing.routes6.iter().map(ToString::to_string))
                .collect(),
            split_dns_domains: status.routing.dns_domains.clone(),
            direct_peers: status
                .direct_peers
                .iter()
                .map(ToString::to_string)
                .collect(),
            sign_in_until: status
                .sign_in
                .as_ref()
                .map(|sign_in| rfc3339(sign_in.until))
                .unwrap_or_default(),
            sign_in_suggested: status.sign_in_suggested,
            evasion_telemetry: crate::evasion::telemetry_snapshot(),
            activity: status.activity.clone(),
        }
    }

    fn select_profile(&self, id: &str) -> Result<(), String> {
        let mut store = self.lock_store();
        if !store.profiles.iter().any(|profile| profile.id == id) {
            return Err("profile not found".to_owned());
        }
        let status = self.lock_status();
        if status.running && id != status.active_id {
            return Err("disconnect the active profile before selecting another one".to_owned());
        }
        drop(status);
        store.selected = id.to_owned();
        persist_store(&self.config.profiles, &store).map_err(|error| error.to_string())
    }

    fn save_profile(&self, input: ProfileInput) -> Result<(), String> {
        {
            let status = self.lock_status();
            if status.running || status.restoring {
                return Err("profiles cannot be changed while Porta is busy".to_owned());
            }
        }
        let name = input.name.trim().to_owned();
        if name.is_empty() || name.chars().count() > 80 {
            return Err("profile name must contain 1 to 80 characters".to_owned());
        }
        let id = input.id.trim().to_owned();
        let existing_profile = if id.is_empty() {
            None
        } else {
            let store = self.lock_store();
            let found = store
                .profiles
                .iter()
                .find(|profile| profile.id == id)
                .cloned();
            if found.is_none() {
                return Err("profile not found".to_owned());
            }
            found
        };
        let raw_server_url = input.server_url.trim().to_owned();
        let imported_from_uri = raw_server_url.starts_with("porta://");
        let (
            server_url,
            backup_servers,
            relay,
            relays,
            doh_urls,
            manifest_sources,
            manifest_key,
            manifest_secret,
            bypass_china,
            mut exclude_routes,
            mut exclude_domains,
            ws_path,
            tls_sni,
            thumbprint,
            mut evasion,
            mut ech_config,
            uri_transport,
            uri_token,
        ) = if raw_server_url.starts_with("porta://") {
            let parsed = porta_wire::profile::ProfileUri::parse(&raw_server_url)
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
            (
                parsed.server,
                parsed.backup_servers,
                if input.relay.trim().is_empty() {
                    single_relay
                } else {
                    input.relay.trim().to_owned()
                },
                mapped_relays,
                parsed.doh_urls,
                parsed.manifest_urls,
                parsed.manifest_key,
                parsed.manifest_secret,
                parsed.bypass_china,
                parsed.exclude_routes,
                parsed.exclude_domains,
                parsed.ws_path,
                parsed.sni,
                parsed.thumbprint,
                parsed.evasion,
                parsed.ech_config,
                Some(parsed.transport.as_str().to_owned()),
                Some(parsed.token),
            )
        } else {
            let has_saved_manifest = existing_profile
                .as_ref()
                .is_some_and(|p| !p.manifest_sources.is_empty() && !p.manifest_key.is_empty());
            if !raw_server_url.is_empty() || !has_saved_manifest {
                parse_origin(&raw_server_url)?;
            }
            let backup_servers = input
                .backup_servers
                .iter()
                .map(|server| server.trim())
                .filter(|server| !server.is_empty())
                .map(|server| parse_origin(server).map(|_| server.to_owned()))
                .collect::<Result<Vec<_>, _>>()?;
            if backup_servers.len() > porta_wire::profile::MAX_PROFILE_BACKUPS {
                return Err(format!(
                    "a profile lists at most {} backup gateways",
                    porta_wire::profile::MAX_PROFILE_BACKUPS
                ));
            }
            let relay = input.relay.trim().to_owned();
            let gateways = std::iter::once(raw_server_url.as_str())
                .chain(backup_servers.iter().map(String::as_str))
                .filter(|server| !server.is_empty())
                .map(parse_origin)
                .collect::<Result<Vec<_>, _>>()?;
            if !gateways.is_empty() || !relay.is_empty() {
                crate::failover::relay_candidate(&gateways, Some(&relay))?;
            }
            let existing_manifest_sources = existing_profile
                .as_ref()
                .map_or_else(Vec::new, |p| p.manifest_sources.clone());
            let pruned_relays = existing_profile.as_ref().map_or_else(Vec::new, |p| {
                if !existing_manifest_sources.is_empty() {
                    return p.relays.clone();
                }
                p.relays
                    .iter()
                    .filter(|entry| match entry.split_once('=') {
                        Some((orig, _)) => {
                            parse_origin(orig.trim()).is_ok_and(|u| gateways.contains(&u))
                        }
                        None => true,
                    })
                    .cloned()
                    .collect()
            });
            (
                raw_server_url,
                backup_servers,
                relay,
                pruned_relays,
                existing_profile
                    .as_ref()
                    .map_or_else(Vec::new, |p| p.doh_urls.clone()),
                existing_manifest_sources,
                existing_profile
                    .as_ref()
                    .map_or_else(String::new, |p| p.manifest_key.clone()),
                existing_profile
                    .as_ref()
                    .map_or_else(String::new, |p| p.manifest_secret.clone()),
                input
                    .bypass_china
                    .unwrap_or_else(|| existing_profile.as_ref().is_some_and(|p| p.bypass_china)),
                existing_profile
                    .as_ref()
                    .map_or_else(Vec::new, |p| p.exclude_routes.clone()),
                existing_profile
                    .as_ref()
                    .map_or_else(Vec::new, |p| p.exclude_domains.clone()),
                existing_profile
                    .as_ref()
                    .map_or_else(String::new, |p| p.ws_path.clone()),
                existing_profile
                    .as_ref()
                    .map_or_else(String::new, |p| p.tls_sni.clone()),
                existing_profile
                    .as_ref()
                    .map_or_else(String::new, |p| p.thumbprint.clone()),
                existing_profile
                    .as_ref()
                    .map_or_else(Default::default, |p| p.evasion),
                existing_profile
                    .as_ref()
                    .map_or_else(String::new, |p| p.ech_config.clone()),
                None,
                None,
            )
        };
        if let Some(raw_excludes) = &input.exclude_routes {
            let mut normalized = Vec::new();
            for item in raw_excludes {
                let trimmed = item.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let net: ipnet::IpNet = trimmed
                    .parse()
                    .map_err(|_| format!("invalid excluded route CIDR {trimmed:?}"))?;
                let canonical = net.trunc().to_string();
                if !normalized.contains(&canonical) {
                    normalized.push(canonical);
                }
            }
            if normalized.len() > porta_wire::profile::MAX_PROFILE_EXCLUDES {
                return Err(format!(
                    "at most {} custom excluded routes are supported",
                    porta_wire::profile::MAX_PROFILE_EXCLUDES
                ));
            }
            crate::tunnel::expand_client_exclude_routes(&normalized, false)?;
            exclude_routes = normalized;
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
            exclude_domains = normalized;
        }
        let raw_local_proxy = match input.local_proxy.as_deref().map(str::trim) {
            None => existing_profile
                .as_ref()
                .map_or_else(String::new, |p| p.local_proxy.clone()),
            Some("") => String::new(),
            Some(raw) => raw.to_owned(),
        };
        let local_proxy = if raw_local_proxy.is_empty() {
            String::new()
        } else {
            crate::local_proxy::parse_desktop_bind_addr(&raw_local_proxy, input.allow_lan)?
                .to_string()
        };
        if let Some(raw_evasion) = input.evasion.as_deref().map(str::trim) {
            let preserve_uri_evasion = imported_from_uri
                && raw_evasion.eq_ignore_ascii_case("auto")
                && (evasion.tls_fragment != porta_wire::evasion::TlsFragmentMode::Off
                    || evasion.tls_sni_mode != porta_wire::evasion::TlsSniMode::Normal
                    || evasion.tls_padding != 0
                    || evasion.quic_evasion != porta_wire::evasion::QuicEvasionMode::Off);
            if !raw_evasion.is_empty()
                && !raw_evasion.eq_ignore_ascii_case("custom")
                && !preserve_uri_evasion
            {
                let mut parsed = if raw_evasion.starts_with('{') {
                    serde_json::from_str::<porta_wire::evasion::EvasionConfig>(raw_evasion)
                        .map_err(|error| format!("invalid custom evasion JSON: {error}"))?
                } else {
                    porta_wire::evasion::EvasionConfig::from_preset(raw_evasion)
                        .map_err(|error| error.to_string())?
                };
                parsed.tls_ech = evasion.tls_ech;
                evasion = parsed;
            }
        }
        if let Some(raw_ech) = input.tls_ech.as_deref().map(str::trim) {
            let preserve_uri_ech = imported_from_uri
                && (raw_ech.is_empty()
                    || (raw_ech.eq_ignore_ascii_case("auto")
                        && evasion.tls_ech != porta_wire::evasion::TlsEchMode::Off));
            if !preserve_uri_ech && !raw_ech.is_empty() {
                evasion.tls_ech = raw_ech
                    .parse()
                    .map_err(|error: porta_wire::evasion::EvasionParseError| error.to_string())?;
            }
        }
        if let Some(raw_ech_config) = input.ech_config.as_deref().map(str::trim) {
            if raw_ech_config.is_empty() {
                if !imported_from_uri {
                    ech_config.clear();
                }
            } else {
                porta_wire::evasion::decode_ech_config_base64(raw_ech_config)
                    .map_err(|error| error.to_string())?;
                ech_config = raw_ech_config.to_owned();
            }
        }
        evasion.validate().map_err(|error| error.to_string())?;
        let effective_transport_str = if matches!(input.transport.trim(), "" | "auto") {
            uri_transport.as_deref().unwrap_or("auto")
        } else {
            input.transport.trim()
        };
        let transport = Transport::parse_setting(effective_transport_str)?
            .as_str()
            .to_owned();
        let browser = match input.browser.as_deref().map(str::trim) {
            None => None,
            Some("" | "auto") => Some(String::new()),
            Some(browser) => Some(
                browser
                    .parse::<Browser>()
                    .map_err(|error| error.to_string())?
                    .as_str()
                    .to_owned(),
            ),
        };
        let raw_token = if input.token.trim().is_empty() {
            uri_token.as_deref().unwrap_or("").trim().to_owned()
        } else {
            input.token.trim().to_owned()
        };
        let token = Zeroizing::new(raw_token);
        if !token.is_empty()
            && (token.len() > 512 || !token.bytes().all(|byte| byte.is_ascii_graphic()))
        {
            return Err("token contains unsupported characters".to_owned());
        }
        let mut store = self.lock_store();
        {
            let status = self.lock_status();
            if status.running || status.restoring {
                return Err("profiles cannot be changed while Porta is busy".to_owned());
            }
        }
        let id = input.id.trim();
        let index = store.profiles.iter().position(|profile| profile.id == id);
        if !id.is_empty() && index.is_none() {
            return Err("profile not found".to_owned());
        }
        let previous_token = index.map(|index| store.profiles[index].token.clone());
        // An app that does not know the setting keeps the saved one.
        let browser = browser
            .or_else(|| index.map(|index| store.profiles[index].browser.clone()))
            .unwrap_or_default();
        let tcp_evasion = input
            .tcp_evasion
            .unwrap_or_else(|| index.is_some_and(|index| store.profiles[index].tcp_evasion));
        let tcp_evasion_queue = input
            .tcp_evasion_queue
            .or_else(|| index.and_then(|index| store.profiles[index].tcp_evasion_queue));
        let token = if token.is_empty() {
            if let Some(idx) = index {
                let existing = &store.profiles[idx];
                let allowed_origins: Vec<_> = std::iter::once(existing.server_url.as_str())
                    .chain(existing.backup_servers.iter().map(String::as_str))
                    .filter(|s| !s.trim().is_empty())
                    .filter_map(|s| parse_origin(s.trim()).ok())
                    .collect();
                let next_origins: Vec<_> = std::iter::once(server_url.as_str())
                    .chain(backup_servers.iter().map(String::as_str))
                    .filter(|s| !s.trim().is_empty())
                    .filter_map(|s| parse_origin(s.trim()).ok())
                    .collect();
                let new_destination = next_origins.iter().any(|u| !allowed_origins.contains(u))
                    || manifest_sources
                        .iter()
                        .any(|src| !existing.manifest_sources.contains(src))
                    || (!manifest_key.is_empty() && manifest_key != existing.manifest_key)
                    || (!existing.thumbprint.is_empty() && thumbprint != existing.thumbprint);
                if new_destination {
                    return Err(
                        "re-enter the access token when changing the gateway, manifest, or certificate pin"
                            .to_owned(),
                    );
                }
            }
            previous_token.ok_or_else(|| "token is required for a new profile".to_owned())?
        } else {
            token.to_string()
        };
        if index.is_none() && store.profiles.len() >= MAX_PROFILES {
            return Err(format!("at most {MAX_PROFILES} profiles are supported"));
        }
        let profile = StoredProfile {
            id: if id.is_empty() {
                random_id()
            } else {
                id.to_owned()
            },
            name,
            server_url,
            backup_servers,
            transport,
            token,
            allow_lan: input.allow_lan,
            connect_at_login: input.connect_at_login,
            relay,
            relays,
            doh_urls,
            manifest_sources,
            manifest_key,
            manifest_secret,
            bypass_china,
            exclude_routes,
            exclude_domains,
            local_proxy,
            ws_path,
            tls_sni,
            thumbprint,
            evasion,
            ech_config,
            browser,
            tcp_evasion,
            tcp_evasion_queue,
        };
        let previous_profiles = store.profiles.clone();
        if profile.connect_at_login {
            for other in &mut store.profiles {
                other.connect_at_login = false;
            }
        }
        match index {
            Some(index) => store.profiles[index] = profile.clone(),
            None => store.profiles.push(profile.clone()),
        }
        let previous_selected = std::mem::replace(&mut store.selected, profile.id.clone());
        if let Err(error) = persist_store(&self.config.profiles, &store) {
            store.profiles = previous_profiles;
            store.selected = previous_selected;
            return Err(error.to_string());
        }
        drop(store);
        self.log(&format!("Saved profile {}", profile.name));
        Ok(())
    }

    fn delete_profile(&self, id: &str) -> Result<(), String> {
        let mut store = self.lock_store();
        {
            let status = self.lock_status();
            if (status.running || status.restoring) && status.active_id == id {
                return Err("disconnect the profile before deleting it".to_owned());
            }
        }
        let index = store
            .profiles
            .iter()
            .position(|profile| profile.id == id)
            .ok_or_else(|| "profile not found".to_owned())?;
        let removed = store.profiles.remove(index);
        let previous_selected = store.selected.clone();
        if store.selected == id {
            store.selected = store
                .profiles
                .first()
                .map(|profile| profile.id.clone())
                .unwrap_or_default();
        }
        if let Err(error) = persist_store(&self.config.profiles, &store) {
            store.profiles.insert(index, removed);
            store.selected = previous_selected;
            return Err(error.to_string());
        }
        drop(store);
        self.log(&format!("Deleted profile {}", removed.name));
        Ok(())
    }

    fn connect(self: &Arc<Self>, id: &str) -> Result<(), String> {
        self.connect_internal(id, false, Vec::new())
    }

    fn connect_internal(
        self: &Arc<Self>,
        id: &str,
        protect_before_connect: bool,
        fallback_endpoints: Vec<SocketAddr>,
    ) -> Result<(), String> {
        let cancellation = self.daemon_cancel.child_token();
        let profile = {
            let mut store = self.lock_store();
            let id = if id.trim().is_empty() {
                store.selected.clone()
            } else {
                id.trim().to_owned()
            };
            let profile = store
                .profiles
                .iter()
                .find(|profile| profile.id == id)
                .cloned()
                .ok_or_else(|| "choose a profile first".to_owned())?;
            if store.selected != profile.id {
                store.selected = profile.id.clone();
                let _ = persist_store(&self.config.profiles, &store);
            }
            let mut status = self.lock_status();
            if status.shutting_down {
                return Err("Porta daemon is shutting down".to_owned());
            }
            if status.running || status.restoring {
                return Err("Porta is already connecting or restoring the network".to_owned());
            }
            status.op_generation = status.op_generation.wrapping_add(1);
            status.sign_in_after_stop = None;
            if let Some(sign_in) = status.sign_in.take() {
                sign_in.cancellation.cancel();
            }
            status.sign_in_suggested = false;
            status.active_id = profile.id.clone();
            status.cancellation = Some(cancellation.clone());
            status.running = true;
            status.connected = false;
            status.disconnecting = false;
            status.account_denial.clear();
            status.status = "Connecting".to_owned();
            status.detail = "Establishing a secure tunnel...".to_owned();
            status.tone = "warning".to_owned();
            reset_connection(&mut status);
            let target = if !profile.server_url.is_empty() {
                profile.server_url.as_str()
            } else if let Some(first) = profile
                .manifest_sources
                .iter()
                .find(|s| !s.starts_with(porta_wire::manifest::INLINE_MANIFEST_PREFIX))
            {
                first.as_str()
            } else {
                "manifest"
            };
            add_activity(
                &mut status.activity,
                &format!("Connecting {} to {target}", profile.name),
            );
            profile
        };
        let daemon = Arc::clone(self);
        self.tasks.spawn(async move {
            daemon
                .run_connection(
                    profile,
                    cancellation,
                    protect_before_connect,
                    fallback_endpoints,
                )
                .await
        });
        Ok(())
    }

    async fn run_connection(
        self: Arc<Self>,
        profile: StoredProfile,
        cancellation: CancellationToken,
        protect_before_connect: bool,
        fallback_endpoints: Vec<SocketAddr>,
    ) {
        let observer = {
            let daemon = Arc::clone(&self);
            move |event: Event| daemon.handle_event(event)
        };
        let server_urls: Vec<String> = std::iter::once(profile.server_url.clone())
            .chain(profile.backup_servers.iter().cloned())
            .filter(|url| !url.trim().is_empty())
            .collect();
        let domain_routes = crate::tunnel::resolve_exclude_domain_routes(
            &profile.exclude_domains,
            Duration::from_secs(2),
        )
        .await;
        let exclude_routes = match crate::tunnel::expand_client_exclude_routes_with_extras(
            &profile.exclude_routes,
            &domain_routes,
            profile.bypass_china,
        ) {
            Ok(routes) => routes,
            Err(err) => {
                let mut status = self.lock_status();
                status.running = false;
                status.connected = false;
                status.disconnecting = false;
                status.cancellation = None;
                status.active_id.clear();
                status.status = "Connection error".to_owned();
                status.detail = err.clone();
                status.tone = "error".to_owned();
                add_activity(&mut status.activity, &format!("Connection failed: {err}"));
                return;
            }
        };
        let proxy_gate = crate::local_proxy::LocalProxyGate::new(false);
        let local_proxy = if profile.local_proxy.trim().is_empty() {
            None
        } else {
            match crate::local_proxy::parse_desktop_bind_addr(
                &profile.local_proxy,
                profile.allow_lan,
            ) {
                Ok(addr) => {
                    match crate::local_proxy::LocalProxy::start(
                        addr,
                        proxy_gate.clone(),
                        cancellation.clone(),
                    )
                    .await
                    {
                        Ok(proxy) => {
                            self.log(&format!(
                                "Local HTTP/SOCKS5 proxy listening on {} (active while connected)",
                                proxy.local_addr()
                            ));
                            Some(proxy)
                        }
                        Err(err) => {
                            self.log(&format!("Local proxy failed to bind {addr}: {err}"));
                            None
                        }
                    }
                }
                Err(err) => {
                    self.log(&format!("Refusing to start local proxy: {err}"));
                    None
                }
            }
        };
        let observer = {
            let event_gate = proxy_gate.clone();
            move |event: Event| {
                event_gate.set_active(event.state == State::Connected);
                observer(event);
            }
        };
        let result = client::run(
            client::Config {
                server_urls,
                token: profile.token.clone(),
                transport: Transport::parse_setting(&profile.transport).unwrap_or(Transport::Auto),
                browser: self.browser(&profile),
                interface_name: self.config.interface_name.clone(),
                identity_path: self.config.identity_path.clone(),
                ca_path: self.config.ca_path.clone(),
                thumbprint: self.config.thumbprint.clone().or_else(|| {
                    (!profile.thumbprint.is_empty()).then(|| profile.thumbprint.clone())
                }),
                tls_sni: (!profile.tls_sni.is_empty()).then(|| profile.tls_sni.clone()),
                ws_path: (!profile.ws_path.is_empty()).then(|| profile.ws_path.clone()),
                evasion: profile.evasion,
                ech_config: (!profile.ech_config.is_empty())
                    .then(|| {
                        porta_wire::evasion::decode_ech_config_base64(&profile.ech_config).ok()
                    })
                    .flatten(),
                insecure: false,
                reconnect: true,
                reconnect_max_delay: Duration::from_secs(30),
                manual_network: false,
                network_state: self.config.network_state.clone(),
                subnet_router: false,
                allow_lan: profile.allow_lan,
                relay: (!profile.relay.is_empty()).then(|| profile.relay.clone()),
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
                hardware_key: self.config.hardware_key,
                tcp_evasion: profile.tcp_evasion || self.config.tcp_evasion,
                tcp_evasion_queue: profile
                    .tcp_evasion_queue
                    .unwrap_or(self.config.tcp_evasion_queue),
                protect_before_connect,
                fallback_endpoints,
            },
            &cancellation,
            observer,
        )
        .await;
        proxy_gate.set_active(false);
        if let Some(proxy) = local_proxy {
            proxy.shutdown().await;
        }
        let recovery = network_recovery(&self.config.network_state);
        let mut status = self.lock_status();
        status.running = false;
        status.connected = false;
        status.disconnecting = false;
        status.cancellation = None;
        status.active_id.clear();
        status.recovery = recovery;
        status.sign_in_suggested = false;
        reset_connection(&mut status);
        let sign_in = status.sign_in_after_stop.take();
        match result {
            Ok(()) | Err(RunError::Cancelled) => {
                status.status = "Disconnected".to_owned();
                status.detail = "Choose a profile to reconnect securely.".to_owned();
                status.tone = "offline".to_owned();
                add_activity(&mut status.activity, "Disconnected");
                if let Some((id, endpoints)) =
                    sign_in.filter(|_| !recovery && !status.shutting_down)
                {
                    let expected_gen = status.op_generation;
                    drop(status);
                    self.start_sign_in(&id, endpoints, expected_gen);
                }
            }
            Err(error) => {
                status.status = "Connection error".to_owned();
                status.detail = error.to_string();
                status.account_denial = match &error {
                    RunError::Tunnel(error) => error
                        .denial()
                        .map(|denial| denial.code().to_owned())
                        .unwrap_or_default(),
                    _ => String::new(),
                };
                status.tone = "danger".to_owned();
                let line = format!("Connection error: {error}");
                add_activity(&mut status.activity, &line);
            }
        }
    }

    fn handle_event(&self, event: Event) {
        let mut status = self.lock_status();
        match event.state {
            State::Connected => {
                let transport = event.transport.as_str();
                if !status.connected {
                    add_activity(&mut status.activity, &format!("Connected over {transport}"));
                }
                status.connected = true;
                status.sign_in_suggested = false;
                status.status = "Connected".to_owned();
                if !event.connected_server.is_empty() {
                    status.connected_server = event.connected_server;
                }
                if let Some(lease) = event.lease {
                    status.detail = match event.transport {
                        Transport::Http3 => {
                            format!("HTTP/3 MASQUE - fast and resilient - MTU {}", lease.mtu)
                        }
                        Transport::Http2 => {
                            format!("4-lane HTTP/2 fallback - encrypted - MTU {}", lease.mtu)
                        }
                        Transport::WebSocket => {
                            format!(
                                "WebSocket rescue tunnel - CDN-compatible - MTU {}",
                                lease.mtu
                            )
                        }
                        Transport::Auto | Transport::PreferHttp2 => {
                            format!("Encrypted tunnel active - MTU {}", lease.mtu)
                        }
                    };
                    status.address = match lease.ipv6() {
                        Some(ipv6) => format!("{} · {}", lease.address.addr(), ipv6.addr()),
                        None => lease.address.to_string(),
                    };
                    status.mtu = lease.mtu;
                }
                status.tone = "connected".to_owned();
                status.transport = transport.to_owned();
                status.account = event.account;
                status.routing = event.routing;
                if status.direct_peers != event.direct_peers {
                    add_activity(
                        &mut status.activity,
                        &crate::tunnel::direct_summary(&event.direct_peers),
                    );
                    status.direct_peers = event.direct_peers;
                }
                status.connected_at = event.connected_at.map(rfc3339).unwrap_or_default();
                update_rates(&mut status, event.bytes_uploaded, event.bytes_downloaded);
            }
            State::Connecting
            | State::Configuring
            | State::Reconnecting
            | State::SignInRequired => {
                if status.disconnecting {
                    return;
                }
                status.connected = false;
                status.status = match event.state {
                    State::Configuring => "Configuring network",
                    State::Reconnecting => "Reconnecting",
                    State::SignInRequired => "Network sign-in required",
                    _ => "Connecting",
                }
                .to_owned();
                if event.state == State::SignInRequired {
                    status.sign_in_suggested = true;
                }
                status.detail = event.message.clone();
                status.tone = "warning".to_owned();
                add_activity(&mut status.activity, &event.message);
            }
            State::Disconnected | State::Error => {
                add_activity(&mut status.activity, &event.message);
            }
        }
    }

    fn disconnect(&self) {
        let mut status = self.lock_status();
        status.op_generation = status.op_generation.wrapping_add(1);
        status.sign_in_after_stop = None;
        let ended_sign_in = if let Some(sign_in) = status.sign_in.take() {
            sign_in.cancellation.cancel();
            add_activity(&mut status.activity, "Network sign-in pause ended");
            true
        } else {
            false
        };
        let Some(cancellation) = status.cancellation.clone() else {
            if ended_sign_in {
                status.status = "Disconnected".to_owned();
                status.detail = "Choose a profile to reconnect securely.".to_owned();
                status.tone = "offline".to_owned();
            }
            return;
        };
        status.disconnecting = true;
        status.status = "Disconnecting".to_owned();
        status.detail = "Restoring normal network access...".to_owned();
        status.tone = "warning".to_owned();
        drop(status);
        cancellation.cancel();
    }

    /// Lifts leak protection for [`captive::SIGN_IN_PAUSE`] so the user can
    /// sign in to a captive network, then reconnects the profile.
    fn sign_in_network(self: &Arc<Self>) -> Result<(), String> {
        let selected = self.lock_store().selected.clone();
        let pre_pause_endpoints =
            super::network::peek_recovery_endpoints(&self.config.network_state);
        let mut status = self.lock_status();
        if status.sign_in.is_some() {
            return Err("protection is already paused for network sign-in".to_owned());
        }
        if status.restoring || status.disconnecting {
            return Err("Porta is busy; try again in a moment".to_owned());
        }
        if status.running {
            if status.connected {
                return Err("the tunnel is connected, so the network needs no sign-in".to_owned());
            }
            let Some(cancellation) = status.cancellation.clone() else {
                return Err("Porta is busy; try again in a moment".to_owned());
            };
            status.sign_in_after_stop = Some((status.active_id.clone(), pre_pause_endpoints));
            status.disconnecting = true;
            status.status = "Pausing protection".to_owned();
            status.detail = "Lifting leak protection for network sign-in...".to_owned();
            status.tone = "warning".to_owned();
            drop(status);
            cancellation.cancel();
            return Ok(());
        }
        if !status.recovery || selected.is_empty() {
            return Err(
                "Porta is not connecting, so nothing blocks the network's sign-in page".to_owned(),
            );
        }
        // Protection was retained after an error: remove it, then pause.
        status.op_generation = status.op_generation.wrapping_add(1);
        let expected_gen = status.op_generation;
        status.restoring = true;
        status.status = "Pausing protection".to_owned();
        status.detail = "Lifting leak protection for network sign-in...".to_owned();
        status.tone = "warning".to_owned();
        drop(status);
        let daemon = Arc::clone(self);
        let cleanup_cancel = self.daemon_cancel.child_token();
        self.tasks.spawn(async move {
            let result =
                client::cleanup_network(daemon.config.network_state.clone(), &cleanup_cancel).await;
            let recovery = network_recovery(&daemon.config.network_state);
            let mut status = daemon.lock_status();
            status.restoring = false;
            status.recovery = recovery;
            match result {
                Ok(())
                    if !recovery
                        && !status.shutting_down
                        && status.op_generation == expected_gen =>
                {
                    drop(status);
                    daemon.start_sign_in(&selected, pre_pause_endpoints, expected_gen);
                }
                Ok(()) => {}
                Err(error) => {
                    status.status = "Restore failed".to_owned();
                    status.detail = error.to_string();
                    status.tone = "danger".to_owned();
                    let line = format!("Network restore failed: {error}");
                    add_activity(&mut status.activity, &line);
                }
            }
        });
        Ok(())
    }

    /// Starts a sign-in pause for the profile, whose end reconnects it.
    /// The browser `profile`'s connections copy.
    fn browser(&self, profile: &StoredProfile) -> Browser {
        profile.browser.parse().unwrap_or(self.config.browser)
    }

    fn start_sign_in(
        self: &Arc<Self>,
        id: &str,
        pre_pause_endpoints: Vec<SocketAddr>,
        expected_gen: u64,
    ) {
        let profile = self
            .lock_store()
            .profiles
            .iter()
            .find(|profile| profile.id == id)
            .cloned();
        let Some(profile) = profile else { return };
        let thumbprint =
            self.config.thumbprint.as_deref().or_else(|| {
                (!profile.thumbprint.is_empty()).then_some(profile.thumbprint.as_str())
            });
        let tls = match crate::tls::config(self.config.ca_path.as_deref(), thumbprint, false) {
            Ok(tls) => tls,
            Err(error) => {
                self.log(&format!("Could not pause for network sign-in: {error}"));
                return;
            }
        };
        let cancellation = self.daemon_cancel.child_token();
        let pause_gen = {
            let mut status = self.lock_status();
            if status.shutting_down
                || status.running
                || status.restoring
                || status.sign_in.is_some()
                || status.op_generation != expected_gen
            {
                return;
            }
            status.op_generation = status.op_generation.wrapping_add(1);
            status.sign_in = Some(SignIn {
                until: SystemTime::now() + captive::SIGN_IN_PAUSE,
                cancellation: cancellation.clone(),
            });
            status.status = "Paused for network sign-in".to_owned();
            status.detail =
                "Sign in to the network in your browser; Porta reconnects automatically."
                    .to_owned();
            status.tone = "warning".to_owned();
            add_activity(
                &mut status.activity,
                "Leak protection paused for network sign-in",
            );
            status.op_generation
        };
        let daemon = Arc::clone(self);
        self.tasks.spawn(async move {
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
                ca_path: daemon.config.ca_path.as_deref(),
                tls_sni,
                evasion: profile.evasion,
                ech_config: decoded_ech.as_deref(),
                doh_urls: &profile.doh_urls,
                manifest_sources: &profile.manifest_sources,
                manifest_key: &profile.manifest_key,
                manifest_secret: &profile.manifest_secret,
                state_anchor: &daemon.config.network_state,
            });
            let browser = daemon.browser(&profile);
            if !captive::wait_for_sign_in_targets(
                &targets,
                &doh_urls,
                browser,
                captive::SIGN_IN_PAUSE,
                &cancellation,
            )
            .await
            {
                return;
            }
            {
                let mut status = daemon.lock_status();
                // A connect, disconnect, or shutdown ended the pause first.
                if cancellation.is_cancelled()
                    || status.shutting_down
                    || status.running
                    || status.restoring
                    || status.op_generation != pause_gen
                {
                    return;
                }
                status.sign_in = None;
                add_activity(&mut status.activity, "Network sign-in pause ended");
            }
            if let Err(error) = daemon.connect_internal(&profile.id, true, pre_pause_endpoints) {
                daemon.log(&format!(
                    "Could not reconnect after network sign-in: {error}"
                ));
            }
        });
    }

    fn restore_network(self: &Arc<Self>) -> Result<(), String> {
        {
            let mut status = self.lock_status();
            if status.shutting_down {
                return Err("Porta daemon is shutting down".to_owned());
            }
            if status.running || status.restoring {
                return Err("disconnect before restoring the network".to_owned());
            }
            status.restoring = true;
            status.status = "Restoring network".to_owned();
            status.detail = "Removing retained leak protection...".to_owned();
            status.tone = "warning".to_owned();
        }
        let daemon = Arc::clone(self);
        let cleanup_cancel = self.daemon_cancel.child_token();
        self.tasks.spawn(async move {
            let result =
                client::cleanup_network(daemon.config.network_state.clone(), &cleanup_cancel).await;
            let recovery = network_recovery(&daemon.config.network_state);
            let mut status = daemon.lock_status();
            status.restoring = false;
            status.recovery = recovery;
            match result {
                Ok(()) => {
                    status.status = "Disconnected".to_owned();
                    status.detail = "Normal network access is restored.".to_owned();
                    status.tone = "offline".to_owned();
                    add_activity(&mut status.activity, "Restored normal network access");
                }
                Err(error) => {
                    status.status = "Restore failed".to_owned();
                    status.detail = error.to_string();
                    status.tone = "danger".to_owned();
                    let line = format!("Network restore failed: {error}");
                    add_activity(&mut status.activity, &line);
                }
            }
        });
        Ok(())
    }
}

fn reset_connection(status: &mut Status) {
    status.address.clear();
    status.transport.clear();
    status.mtu = 0;
    status.connected_at.clear();
    status.connected_server.clear();
    status.bytes_uploaded = 0;
    status.bytes_downloaded = 0;
    status.upload_rate = 0;
    status.download_rate = 0;
    status.last_sample = None;
    status.account = AccountStatus::default();
    status.routing = Routing::default();
    status.direct_peers.clear();
}

fn update_rates(status: &mut Status, uploaded: u64, downloaded: u64) {
    let now = Instant::now();
    if let Some((previous, last_uploaded, last_downloaded)) = status.last_sample {
        let elapsed = now.duration_since(previous).as_secs_f64();
        if elapsed > 0.0 {
            status.upload_rate = (uploaded.saturating_sub(last_uploaded) as f64 / elapsed) as u64;
            status.download_rate =
                (downloaded.saturating_sub(last_downloaded) as f64 / elapsed) as u64;
        }
    }
    status.last_sample = Some((now, uploaded, downloaded));
    status.bytes_uploaded = uploaded;
    status.bytes_downloaded = downloaded;
}

fn add_activity(activity: &mut Vec<String>, message: &str) {
    let message = message
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect::<String>();
    let message = message.trim();
    if message.is_empty() {
        return;
    }
    activity.push(format!("{}  {message}", local_clock()));
    if activity.len() > MAX_ACTIVITY_LINES {
        activity.drain(..activity.len() - MAX_ACTIVITY_LINES);
    }
}

/// The local wall-clock date and time as `YYYY-MM-DD HH:MM:SS`.
fn local_clock() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs()) as libc::time_t;
    // SAFETY: localtime_r writes only into the provided zeroed struct.
    let mut parts: libc::tm = unsafe { std::mem::zeroed() };
    if unsafe { libc::localtime_r(&seconds, &mut parts) }.is_null() {
        return "0000-00-00 --:--:--".to_owned();
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        parts.tm_year + 1900,
        parts.tm_mon + 1,
        parts.tm_mday,
        parts.tm_hour,
        parts.tm_min,
        parts.tm_sec
    )
}

/// An RFC 3339 UTC timestamp.
fn rfc3339(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let days = (seconds / 86_400) as i64;
    let remainder = seconds % 86_400;
    // Civil date from days since the epoch (Howard Hinnant's algorithm).
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        remainder / 3600,
        remainder % 3600 / 60,
        remainder % 60
    )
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

fn random_id() -> String {
    let mut bytes = [0_u8; 12];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Whether a retained fail-closed guard can be restored.
fn network_recovery(path: &Path) -> bool {
    path.exists()
}

fn load_store(path: &Path) -> Result<StoreFile, RunError> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

    let invalid =
        |message: String| RunError::Invalid(format!("profile store {}: {message}", path.display()));
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(StoreFile {
                version: STORE_VERSION,
                ..StoreFile::default()
            })
        }
        Err(error) => return Err(invalid(error.to_string())),
    };
    let metadata = file
        .metadata()
        .map_err(|error| invalid(error.to_string()))?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(invalid("must be a singly linked regular file".to_owned()));
    }
    if metadata.uid() != unsafe { libc::geteuid() } {
        return Err(invalid(
            "must be owned by the user running the daemon".to_owned(),
        ));
    }
    if metadata.len() > MAX_STORE_SIZE {
        return Err(invalid("is too large".to_owned()));
    }
    if metadata.permissions().mode() & 0o077 != 0 {
        return Err(invalid("must not be readable by other users".to_owned()));
    }
    let mut data = Vec::new();
    file.read_to_end(&mut data)
        .map_err(|error| invalid(error.to_string()))?;
    let store: StoreFile =
        serde_json::from_slice(&data).map_err(|error| invalid(error.to_string()))?;
    if store.version != STORE_VERSION {
        return Err(invalid(format!(
            "has unsupported version {}",
            store.version
        )));
    }
    Ok(store)
}

fn persist_store(path: &Path, store: &StoreFile) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    fs::create_dir_all(directory)?;
    let dir_meta = fs::symlink_metadata(directory)?;
    if !dir_meta.is_dir() || dir_meta.uid() != unsafe { libc::geteuid() } {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "profile store directory is not owned by the daemon user",
        ));
    }
    fs::set_permissions(directory, fs::Permissions::from_mode(0o700))?;
    let mut data = serde_json::to_vec_pretty(store).map_err(std::io::Error::other)?;
    data.push(b'\n');
    if data.len() as u64 > MAX_STORE_SIZE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "profile store exceeds the 1 MiB limit",
        ));
    }
    let pending = directory.join(format!(".profiles-{}.tmp", random_id()));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&pending)?;
        file.write_all(&data)?;
        file.sync_all()?;
        fs::rename(&pending, path)?;
        File::open(directory)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&pending);
    }
    result
}

/// Binds the control socket: owner root, and the control group's members
/// may connect when a group is configured. Holds an exclusive `flock` on a
/// sibling `.lock` file so a duplicate daemon start fails before unlinking
/// an active daemon's socket.
fn bind_control_socket(path: &Path, group: Option<&str>) -> Result<(UnixListener, File), RunError> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::MetadataExt as _;

    let invalid = |message: String| {
        RunError::Invalid(format!("control socket {}: {message}", path.display()))
    };
    let euid = unsafe { libc::geteuid() };
    let gid = match group {
        Some(group) => {
            Some(group_id(group).ok_or_else(|| invalid(format!("group {group} does not exist")))?)
        }
        None => None,
    };
    if let Some(directory) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(directory).map_err(|error| invalid(error.to_string()))?;
        let dir_meta =
            fs::symlink_metadata(directory).map_err(|error| invalid(error.to_string()))?;
        let mode = dir_meta.permissions().mode();
        let egid = unsafe { libc::getegid() };
        let unsafe_world_write = mode & 0o002 != 0 && mode & 0o1000 == 0;
        let unsafe_group_write =
            mode & 0o020 != 0 && mode & 0o1000 == 0 && (euid == 0 || dir_meta.gid() != egid);
        if !dir_meta.is_dir() || dir_meta.uid() != euid || unsafe_world_write || unsafe_group_write
        {
            return Err(invalid(
                "parent directory must be owned by the daemon user and not writable by unprivileged users"
                    .to_owned(),
            ));
        }
    }
    let mut lock_os = path.as_os_str().to_os_string();
    lock_os.push(".lock");
    let lock_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(Path::new(&lock_os))
        .map_err(|error| invalid(error.to_string()))?;
    // SAFETY: `lock_file` is an open file descriptor owned for the lifetime of the daemon.
    if unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(invalid(
            "another Porta daemon is already listening on this control socket".to_owned(),
        ));
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) if std::os::unix::fs::FileTypeExt::is_socket(&metadata.file_type()) => {
            fs::remove_file(path).map_err(|error| invalid(error.to_string()))?;
        }
        Ok(_) => return Err(invalid("exists and is not a socket".to_owned())),
        Err(_) => {}
    }
    let listener = UnixListener::bind(path).map_err(|error| invalid(error.to_string()))?;
    let bound_meta = fs::symlink_metadata(path).map_err(|error| invalid(error.to_string()))?;
    if !std::os::unix::fs::FileTypeExt::is_socket(&bound_meta.file_type())
        || bound_meta.uid() != euid
    {
        return Err(invalid(
            "bound path changed unexpectedly after bind".to_owned(),
        ));
    }
    if let Some(gid) = gid {
        std::os::unix::fs::lchown(path, Some(0), Some(gid))
            .map_err(|error| invalid(error.to_string()))?;
    }
    fs::set_permissions(
        path,
        fs::Permissions::from_mode(if gid.is_some() { 0o660 } else { 0o600 }),
    )
    .map_err(|error| invalid(error.to_string()))?;
    Ok((listener, lock_file))
}

/// The numeric ID of a group from /etc/group.
fn group_id(name: &str) -> Option<u32> {
    let groups = fs::read_to_string("/etc/group").ok()?;
    groups.lines().find_map(|line| {
        let mut fields = line.split(':');
        (fields.next()? == name).then_some(())?;
        fields.nth(1)?.parse().ok()
    })
}

/// Sends one request to a daemon and returns its snapshot, for the desktop
/// app and tests.
pub async fn request(
    socket: &Path,
    request: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let stream = UnixStream::connect(socket).await.map_err(|error| {
        format!(
            "cannot reach the Porta service at {}: {error}",
            socket.display()
        )
    })?;
    let (reader, mut writer) = stream.into_split();
    let mut line = serde_json::to_vec(request).map_err(|error| error.to_string())?;
    line.push(b'\n');
    writer
        .write_all(&line)
        .await
        .map_err(|error| error.to_string())?;
    let mut reader = BufReader::new(reader);
    let mut response = String::new();
    reader
        .read_line(&mut response)
        .await
        .map_err(|error| error.to_string())?;
    let mut response: HashMap<String, serde_json::Value> = serde_json::from_str(&response)
        .map_err(|error| format!("invalid service response: {error}"))?;
    if let Some(error) = response.remove("error") {
        return Err(error.as_str().unwrap_or("Porta service error").to_owned());
    }
    response
        .remove("snapshot")
        .ok_or_else(|| "Porta service response has no snapshot".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn timestamps_are_rfc3339_utc() {
        assert_eq!(rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        assert_eq!(
            rfc3339(UNIX_EPOCH + Duration::from_secs(1_795_000_000)),
            "2026-11-18T11:06:40Z"
        );
        assert_eq!(
            rfc3339(UNIX_EPOCH + Duration::from_secs(951_782_400)),
            "2000-02-29T00:00:00Z"
        );
        let stamp = local_clock();
        assert_eq!(stamp.len(), 19, "expected YYYY-MM-DD HH:MM:SS, got {stamp}");
        assert_eq!(&stamp[4..5], "-");
        assert_eq!(&stamp[7..8], "-");
        assert_eq!(&stamp[10..11], " ");
        assert_eq!(&stamp[13..14], ":");
        assert_eq!(&stamp[16..17], ":");
    }

    #[tokio::test]
    async fn profiles_are_managed_over_the_control_socket() {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("control.sock");
        let profiles = directory.path().join("state/profiles.json");
        let cancellation = CancellationToken::new();
        let daemon = tokio::spawn({
            let config = DaemonConfig {
                hardware_key: false,
                control_socket: socket.clone(),
                profiles: profiles.clone(),
                network_state: directory.path().join("network.json"),
                identity_path: None,
                interface_name: "porta0".to_owned(),
                group: None,
                ca_path: None,
                thumbprint: None,
                browser: Browser::Firefox,
                tcp_evasion: false,
                tcp_evasion_queue: crate::tcp_evasion::DEFAULT_QUEUE_NUM,
            };
            let cancellation = cancellation.clone();
            async move { run(config, &cancellation).await }
        });
        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let snapshot = request(&socket, &json!({"command": "snapshot"}))
            .await
            .unwrap();
        assert_eq!(snapshot["platform"], "linux");
        assert_eq!(snapshot["status"], "Disconnected");
        assert!(snapshot["profiles"].as_array().unwrap().is_empty());

        let error = request(
            &socket,
            &json!({"command": "save_profile", "input": {"name": "Home", "serverUrl": "https://vpn.example.com"}}),
        )
        .await
        .unwrap_err();
        assert_eq!(error, "token is required for a new profile");
        let snapshot = request(
            &socket,
            &json!({"command": "save_profile", "input": {
                "name": "Home", "serverUrl": "https://vpn.example.com",
                "backupServers": ["https://backup.example.com", " "], "transport": "h3",
                "token": "token-0123456789abcdef"}}),
        )
        .await
        .unwrap();
        let profile = &snapshot["profiles"][0];
        assert_eq!(profile["name"], "Home");
        assert_eq!(
            profile["backupServers"],
            json!(["https://backup.example.com"])
        );
        assert_eq!(profile["selected"], true);
        assert!(profile.get("token").is_none());
        let id = profile["id"].as_str().unwrap().to_owned();
        assert_eq!(
            fs::metadata(&profiles).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(fs::read_to_string(&profiles)
            .unwrap()
            .contains("token-0123456789abcdef"));

        // Editing without a token keeps it; redirecting to a new gateway without
        // re-supplying the token is refused so unprivileged callers cannot exfiltrate it.
        let redirect_err = request(
            &socket,
            &json!({"command": "save_profile", "input": {"id": id, "name": "Work",
                "serverUrl": "https://attacker.example.com"}}),
        )
        .await
        .unwrap_err();
        assert!(
            redirect_err.contains("re-enter the access token"),
            "{redirect_err}"
        );
        // Promoting an already-configured backup gateway (preferred-exit switch)
        // preserves the saved token without asking the user to re-enter it.
        let promoted = request(
            &socket,
            &json!({"command": "save_profile", "input": {"id": id, "name": "Work",
                "serverUrl": "https://backup.example.com",
                "backupServers": ["https://vpn.example.com"]}}),
        )
        .await
        .unwrap();
        assert_eq!(
            promoted["profiles"][0]["serverUrl"],
            "https://backup.example.com"
        );
        assert_eq!(
            promoted["profiles"][0]["backupServers"],
            json!(["https://vpn.example.com"])
        );
        request(
            &socket,
            &json!({"command": "save_profile", "input": {"id": id, "name": "Work",
                "serverUrl": "https://vpn.example.com"}}),
        )
        .await
        .unwrap();
        assert!(fs::read_to_string(&profiles)
            .unwrap()
            .contains("token-0123456789abcdef"));
        // A relay forwards to one gateway and is an IP address.
        let snapshot = request(
            &socket,
            &json!({"command": "save_profile", "input": {"id": id, "name": "Work",
                "serverUrl": "https://vpn.example.com", "relay": " 203.0.113.7:9443 "}}),
        )
        .await
        .unwrap();
        assert_eq!(snapshot["profiles"][0]["relay"], "203.0.113.7:9443");
        assert_eq!(snapshot["profiles"][0]["browser"], "auto");
        // A browser setting survives an app that does not send it.
        for (browser, shown) in [
            (Some("Chrome"), "chrome"),
            (None, "chrome"),
            (Some("auto"), "auto"),
        ] {
            let mut input = json!({"id": id, "name": "Work", "serverUrl": "https://vpn.example.com",
                "relay": "203.0.113.7:9443"});
            if let Some(browser) = browser {
                input["browser"] = json!(browser);
            }
            let snapshot = request(&socket, &json!({"command": "save_profile", "input": input}))
                .await
                .unwrap();
            assert_eq!(snapshot["profiles"][0]["browser"], shown);
        }
        // Linux NFQUEUE TCP evasion settings round-trip and survive edits that omit them.
        assert_eq!(snapshot["profiles"][0]["tcpEvasion"], false);
        assert_eq!(
            snapshot["profiles"][0]["tcpEvasionQueue"],
            crate::tcp_evasion::DEFAULT_QUEUE_NUM
        );
        let snapshot = request(
            &socket,
            &json!({"command": "save_profile", "input": {"id": id, "name": "Work",
                "serverUrl": "https://vpn.example.com", "relay": "203.0.113.7:9443",
                "tcpEvasion": true, "tcpEvasionQueue": 4200}}),
        )
        .await
        .unwrap();
        assert_eq!(snapshot["profiles"][0]["tcpEvasion"], true);
        assert_eq!(snapshot["profiles"][0]["tcpEvasionQueue"], 4200);
        let snapshot = request(
            &socket,
            &json!({"command": "save_profile", "input": {"id": id, "name": "Work",
                "serverUrl": "https://vpn.example.com", "relay": "203.0.113.7:9443"}}),
        )
        .await
        .unwrap();
        assert_eq!(snapshot["profiles"][0]["tcpEvasion"], true);
        assert_eq!(snapshot["profiles"][0]["tcpEvasionQueue"], 4200);
        let snapshot = request(
            &socket,
            &json!({"command": "save_profile", "input": {"id": id, "name": "Work",
                "serverUrl": "https://vpn.example.com", "relay": "203.0.113.7:9443",
                "tcpEvasion": false}}),
        )
        .await
        .unwrap();
        assert_eq!(snapshot["profiles"][0]["tcpEvasion"], false);
        assert_eq!(snapshot["profiles"][0]["tcpEvasionQueue"], 4200);
        let error = request(
            &socket,
            &json!({"command": "save_profile", "input": {"id": id, "name": "Work",
                "serverUrl": "https://vpn.example.com", "browser": "safari"}}),
        )
        .await
        .unwrap_err();
        assert_eq!(error, "browser must be auto, chrome, edge, or firefox");
        let error = request(
            &socket,
            &json!({"command": "save_profile", "input": {"id": id, "name": "Work",
                "serverUrl": "https://vpn.example.com",
                "backupServers": ["https://backup.example.com"], "relay": "203.0.113.7"}}),
        )
        .await
        .unwrap_err();
        assert!(error.contains("a relay forwards to one gateway"), "{error}");

        // localProxy rejects privileged ports (< 1024) and non-loopback binds without allowLan.
        assert!(request(
            &socket,
            &json!({"command": "save_profile", "input": {"id": id, "name": "Work",
                "serverUrl": "https://vpn.example.com", "localProxy": "127.0.0.1:80"}}),
        )
        .await
        .is_err());
        assert!(request(
            &socket,
            &json!({"command": "save_profile", "input": {"id": id, "name": "Work",
                "serverUrl": "https://vpn.example.com", "allowLan": true, "localProxy": "0.0.0.0:443"}}),
        )
        .await
        .is_err());
        assert!(request(
            &socket,
            &json!({"command": "save_profile", "input": {"id": id, "name": "Work",
                "serverUrl": "https://vpn.example.com", "allowLan": false, "localProxy": "0.0.0.0:1080"}}),
        )
        .await
        .is_err());
        let snapshot = request(
            &socket,
            &json!({"command": "save_profile", "input": {"id": id, "name": "Work",
                "serverUrl": "https://vpn.example.com", "allowLan": true, "localProxy": "0.0.0.0:1080"}}),
        )
        .await
        .unwrap();
        assert_eq!(snapshot["profiles"][0]["localProxy"], "0.0.0.0:1080");
        // Disabling allowLan while keeping a saved non-loopback localProxy must be rejected.
        assert!(request(
            &socket,
            &json!({"command": "save_profile", "input": {"id": id, "name": "Work",
                "serverUrl": "https://vpn.example.com", "allowLan": false}}),
        )
        .await
        .is_err());
        let snapshot = request(
            &socket,
            &json!({"command": "save_profile", "input": {"id": id, "name": "Work",
                "serverUrl": "https://vpn.example.com", "allowLan": false, "localProxy": "127.0.0.1:1080"}}),
        )
        .await
        .unwrap();
        assert_eq!(snapshot["profiles"][0]["localProxy"], "127.0.0.1:1080");
        for input in [
            json!({"name": "x", "serverUrl": "https://vpn.example.com", "relay": "relay.example.com:443", "token": "t"}),
            json!({"name": "x", "serverUrl": "http://vpn.example.com", "token": "t"}),
            json!({"name": "", "serverUrl": "https://vpn.example.com", "token": "t"}),
            json!({"name": "x", "serverUrl": "https://vpn.example.com", "transport": "udp", "token": "t"}),
        ] {
            assert!(
                request(&socket, &json!({"command": "save_profile", "input": input}))
                    .await
                    .is_err()
            );
        }
        assert!(request(&socket, &json!({"command": "unknown"}))
            .await
            .is_err());

        let snapshot = request(&socket, &json!({"command": "delete_profile", "id": id}))
            .await
            .unwrap();
        assert!(snapshot["profiles"].as_array().unwrap().is_empty());

        // Manifest-only porta://profile URI import and subsequent edit preserve manifest settings.
        let manifest_pub = porta_wire::manifest::encode_verifying_key(
            p256::ecdsa::SigningKey::from_bytes((&[0x42_u8; 32]).into())
                .unwrap()
                .verifying_key(),
        )
        .unwrap();
        let manifest_uri = format!(
            "porta://profile?token=tok-manifest-123456&manifest=https://cdn.example.com/m.json&manifest_key={manifest_pub}&doh=auto&transport=prefer-h2"
        );
        let snapshot = request(
            &socket,
            &json!({"command": "save_profile", "input": {
                "name": "Global",
                "serverUrl": manifest_uri,
                "transport": "auto",
                "token": ""
            }}),
        )
        .await
        .unwrap();
        let m_profile = &snapshot["profiles"][0];
        assert_eq!(m_profile["name"], "Global");
        assert_eq!(m_profile["serverUrl"], "");
        assert_eq!(m_profile["transport"], "prefer-h2");
        assert_eq!(
            m_profile["manifestSources"],
            json!(["https://cdn.example.com/m.json"])
        );
        let m_id = m_profile["id"].as_str().unwrap().to_owned();
        let edited = request(
            &socket,
            &json!({"command": "save_profile", "input": {
                "id": m_id,
                "name": "Global",
                "serverUrl": "",
                "transport": "prefer-h2",
                "allowLan": true,
                "token": ""
            }}),
        )
        .await
        .unwrap();
        assert_eq!(edited["profiles"][0]["allowLan"], true);
        assert_eq!(
            edited["profiles"][0]["manifestSources"],
            json!(["https://cdn.example.com/m.json"])
        );
        let _ = request(&socket, &json!({"command": "delete_profile", "id": m_id}))
            .await
            .unwrap();

        assert!(snapshot["activity"]
            .as_array()
            .unwrap()
            .iter()
            .any(|line| line.as_str().unwrap().ends_with("Deleted profile Work")));
        cancellation.cancel();
        daemon.await.unwrap().unwrap();
        assert!(!socket.exists());
    }

    #[tokio::test]
    async fn daemon_tcp_evasion_defaults_apply_to_legacy_profiles() {
        let directory = tempfile::tempdir().unwrap();
        let socket = directory.path().join("control.sock");
        let profiles = directory.path().join("state/profiles.json");
        fs::create_dir_all(profiles.parent().unwrap()).unwrap();
        // Legacy profiles.json without tcp_evasion or tcp_evasion_queue fields.
        fs::write(
            &profiles,
            serde_json::to_vec(&json!({
                "version": 1,
                "selected": "p1",
                "profiles": [{
                    "id": "p1",
                    "name": "Legacy",
                    "server_url": "https://vpn.example.com",
                    "transport": "auto",
                    "token": "tok-legacy-0123456789"
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        fs::set_permissions(&profiles, fs::Permissions::from_mode(0o600)).unwrap();

        let cancellation = CancellationToken::new();
        let daemon = tokio::spawn({
            let config = DaemonConfig {
                hardware_key: false,
                control_socket: socket.clone(),
                profiles: profiles.clone(),
                network_state: directory.path().join("network.json"),
                identity_path: None,
                interface_name: "porta0".to_owned(),
                group: None,
                ca_path: None,
                thumbprint: None,
                browser: Browser::Firefox,
                tcp_evasion: true,
                tcp_evasion_queue: 4100,
            };
            let cancellation = cancellation.clone();
            async move { run(config, &cancellation).await }
        });
        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let snapshot = request(&socket, &json!({"command": "snapshot"}))
            .await
            .unwrap();
        assert_eq!(snapshot["profiles"].as_array().unwrap().len(), 1);
        assert_eq!(snapshot["profiles"][0]["tcpEvasion"], true);
        assert_eq!(snapshot["profiles"][0]["tcpEvasionQueue"], 4100);

        cancellation.cancel();
        daemon.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn stale_sign_in_generation_cannot_clobber_active_connection_and_busy_save_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let profiles = directory.path().join("state/profiles.json");
        let daemon = Arc::new(Daemon {
            config: DaemonConfig {
                hardware_key: false,
                control_socket: directory.path().join("control.sock"),
                profiles: profiles.clone(),
                network_state: directory.path().join("network.json"),
                identity_path: None,
                interface_name: "porta0".to_owned(),
                group: None,
                ca_path: None,
                thumbprint: None,
                browser: Browser::default(),
                tcp_evasion: false,
                tcp_evasion_queue: crate::tcp_evasion::DEFAULT_QUEUE_NUM,
            },
            store: Mutex::new(StoreFile {
                version: STORE_VERSION,
                selected: "p1".to_owned(),
                profiles: vec![StoredProfile {
                    id: "p1".to_owned(),
                    name: "Work".to_owned(),
                    server_url: "https://vpn.example.com".to_owned(),
                    backup_servers: Vec::new(),
                    transport: "auto".to_owned(),
                    token: "tok-0123456789abcdef".to_owned(),
                    allow_lan: false,
                    connect_at_login: false,
                    relay: String::new(),
                    relays: Vec::new(),
                    doh_urls: Vec::new(),
                    manifest_sources: Vec::new(),
                    manifest_key: String::new(),
                    manifest_secret: String::new(),
                    bypass_china: false,
                    exclude_routes: Vec::new(),
                    exclude_domains: Vec::new(),
                    local_proxy: String::new(),
                    ws_path: String::new(),
                    tls_sni: String::new(),
                    thumbprint: String::new(),
                    evasion: porta_wire::evasion::EvasionConfig::default(),
                    ech_config: String::new(),
                    browser: String::new(),
                    tcp_evasion: false,
                    tcp_evasion_queue: None,
                }],
            }),
            status: Mutex::new(Status {
                running: true,
                active_id: "p1".to_owned(),
                op_generation: 5,
                cancellation: Some(CancellationToken::new()),
                status: "Connecting".to_owned(),
                ..Status::default()
            }),
            daemon_cancel: CancellationToken::new(),
            tasks: tokio_util::task::TaskTracker::new(),
        });

        // Stale generation from an older stopping session must not install sign_in
        // over the active connection.
        daemon.start_sign_in("p1", Vec::new(), 4);
        {
            let status = daemon.lock_status();
            assert!(status.sign_in.is_none());
            assert!(status.running);
            assert_eq!(status.status, "Connecting");
        }

        // Saving while busy must be rejected.
        let save_err = daemon
            .save_profile(ProfileInput {
                id: "p1".to_owned(),
                name: "Work".to_owned(),
                server_url: "https://vpn.example.com".to_owned(),
                backup_servers: Vec::new(),
                transport: "auto".to_owned(),
                token: String::new(),
                allow_lan: true,
                connect_at_login: false,
                bypass_china: None,
                relay: String::new(),
                browser: None,
                evasion: None,
                tls_ech: None,
                ech_config: None,
                tcp_evasion: None,
                tcp_evasion_queue: None,
                exclude_routes: None,
                exclude_domains: None,
                local_proxy: None,
            })
            .unwrap_err();
        assert!(save_err.contains("busy"));

        // Disconnect cancels an active session even if sign_in were somehow set.
        let session_cancel = daemon.lock_status().cancellation.clone().unwrap();
        daemon.disconnect();
        assert!(session_cancel.is_cancelled());
    }
}
