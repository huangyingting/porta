use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write};
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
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
use tauri::menu::MenuBuilder;
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter as _, Manager as _, State, WindowEvent};
use tokio_util::sync::CancellationToken;
use url::Url;
use windows_sys::Win32::Globalization::GetUserDefaultLocaleName;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

const MAX_ACTIVITY_LINES: usize = 200;
const NETWORK_ACTION_TIMEOUT: Duration = Duration::from_secs(20);
/// The scheduled task that connects a profile when the user signs in.
const LOGIN_TASK: &str = "Porta";

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProfileInput {
    id: String,
    name: String,
    server_url: String,
    #[serde(default)]
    backup_servers: Vec<String>,
    transport: String,
    token: String,
    #[serde(default)]
    allow_lan: bool,
    #[serde(default)]
    connect_at_login: bool,
    #[serde(default)]
    relay: String,
    /// `auto` or a browser; absent keeps the saved setting.
    #[serde(default)]
    browser: Option<String>,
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
    selected: bool,
    active: bool,
    status: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DesktopSnapshot {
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
    recovery: bool,
    startup_blocked: bool,
    status: String,
    detail: String,
    tone: String,
    address: String,
    transport: String,
    mtu: u16,
    connected_at: String,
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
    /// The profile to pause for sign-in once the running session stops.
    sign_in_after_stop: Option<String>,
    sign_in_suggested: bool,
    last_sample_at: Option<Instant>,
    last_uploaded: u64,
    last_downloaded: u64,
    activity: Vec<String>,
}

struct Controller {
    store: Store,
    network_state: PathBuf,
    log: ActivityLog,
    startup_error: Option<String>,
    state: Mutex<DesktopState>,
    log_lock: Mutex<()>,
}

impl Controller {
    fn new(
        store: Store,
        network_state: PathBuf,
        log: ActivityLog,
        startup_error: Option<String>,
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
            state: Mutex::new(DesktopState {
                selected_id,
                active_id: String::new(),
                cancellation: None,
                running: false,
                connected: false,
                disconnecting: false,
                restoring: false,
                quitting: false,
                recovery,
                startup_blocked,
                status,
                detail,
                tone,
                address: String::new(),
                transport: String::new(),
                mtu: 0,
                connected_at: String::new(),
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
        })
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

    fn publish(&self, app: &AppHandle) {
        let Ok(snapshot) = self.snapshot() else {
            return;
        };
        let _ = app.emit("porta:snapshot", snapshot.clone());
        if let Some(tray) = app.tray_by_id("porta") {
            let _ = tray.set_tooltip(Some(format!("Porta - {}", tray_status(&snapshot.status))));
        }
    }

    fn select_profile(&self, app: &AppHandle, id: &str) -> Result<DesktopSnapshot, String> {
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
        self.publish(app);
        self.snapshot()
    }

    fn save_profile(
        &self,
        app: &AppHandle,
        input: ProfileInput,
    ) -> Result<DesktopSnapshot, String> {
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
            profile.bypass_china = parsed.bypass_china;
            profile.exclude_routes = parsed.exclude_routes;
            profile.ws_path = parsed.ws_path;
            profile.tls_sni = parsed.sni;
            profile.thumbprint = parsed.thumbprint;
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
                    profile.name = name.to_owned();
                    profile.server_url = raw_server_url.to_owned();
                    profile.backup_servers.clone_from(&backup_servers);
                    profile.transport = transport;
                    profile
                }
                None => {
                    let mut profile = Profile::new(name, raw_server_url, transport);
                    profile.backup_servers.clone_from(&backup_servers);
                    profile
                }
            };
            profile.relay = input.relay.trim().to_owned();
            profile
        };

        profile.allow_lan = input.allow_lan;
        profile.connect_at_login = input.connect_at_login;
        // An app that does not know the setting keeps the saved one.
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
        self.publish(app);
        self.snapshot()
    }

    fn delete_profile(&self, app: &AppHandle, id: &str) -> Result<DesktopSnapshot, String> {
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
        self.publish(app);
        self.snapshot()
    }

    /// Keeps the "Porta" logon task in step with the profiles. Windows
    /// starts the app elevated and hidden at sign-in to connect the profile
    /// marked Connect at login; a Run key cannot start an elevated app.
    fn sync_login_task(&self) -> Result<(), String> {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let enabled = self
            .store
            .list()
            .map_err(|error| error.to_string())?
            .iter()
            .any(|profile| profile.connect_at_login);
        let schtasks = std::path::Path::new(
            &std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()),
        )
        .join("System32")
        .join("schtasks.exe");
        let mut command = std::process::Command::new(schtasks);
        command.creation_flags(CREATE_NO_WINDOW);
        if enabled {
            let executable = std::env::current_exe().map_err(|error| error.to_string())?;
            command.args([
                "/Create",
                "/TN",
                LOGIN_TASK,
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
            // Deleting a task that does not exist fails harmlessly.
            command.args(["/Delete", "/TN", LOGIN_TASK, "/F"]);
            let _ = command.output();
        }
        Ok(())
    }

    fn connect(self: &Arc<Self>, app: &AppHandle, id: &str) -> Result<(), String> {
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
            if state.running || state.restoring {
                return Err("Porta is already connecting or restoring the network".to_owned());
            }
            if let Some((_, pause)) = state.sign_in.take() {
                pause.cancel();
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
        self.publish(app);

        let controller = Arc::clone(self);
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            controller
                .run_connection(app, profile, token, cancellation)
                .await;
        });
        Ok(())
    }

    fn disconnect(&self, app: &AppHandle) -> Result<(), String> {
        self.ensure_operational()?;
        let cancellation = {
            let mut state = self.lock_state()?;
            if state.restoring {
                return Err("network restoration is already in progress".to_owned());
            }
            if let Some((_, pause)) = state.sign_in.take() {
                pause.cancel();
                state.status = "Disconnected".to_owned();
                state.detail = "Choose a profile to reconnect securely.".to_owned();
                state.tone = "offline".to_owned();
                let line = add_activity(&mut state, "Network sign-in pause ended");
                drop(state);
                self.write_activity(line);
                self.publish(app);
                return Ok(());
            }
            let Some(cancellation) = state.cancellation.clone() else {
                return Ok(());
            };
            state.disconnecting = true;
            state.status = "Disconnecting".to_owned();
            state.detail = "Restoring normal network access...".to_owned();
            state.tone = "warning".to_owned();
            cancellation
        };
        self.publish(app);
        cancellation.cancel();
        Ok(())
    }

    fn toggle(self: &Arc<Self>, app: &AppHandle) -> Result<(), String> {
        let (running, selected) = {
            let state = self.lock_state()?;
            (state.running, state.selected_id.clone())
        };
        if running {
            self.disconnect(app)
        } else {
            self.connect(app, &selected)
        }
    }

    async fn run_connection(
        self: Arc<Self>,
        app: AppHandle,
        profile: Profile,
        token: String,
        cancellation: CancellationToken,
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
            let exclude_routes = porta_client::tunnel::expand_client_exclude_routes(
                &profile.exclude_routes,
                profile.bypass_china,
            )
            .map_err(|error| (error, None))?;
            let observer_controller = Arc::clone(&self);
            let observer_app = app.clone();
            match client::run(
                client::Config {
                    servers,
                    token,
                    tls,
                    tls_sni: (!profile.tls_sni.is_empty()).then(|| profile.tls_sni.clone()),
                    ws_path: (!profile.ws_path.is_empty()).then(|| profile.ws_path.clone()),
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
                    exclude_routes,
                },
                cancellation,
                Arc::new(move |event| {
                    observer_controller.handle_connection_event(&observer_app, event);
                }),
            )
            .await
            {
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
        if let Some(id) = sign_in {
            self.start_sign_in(&app, &id);
        }
        self.publish(&app);
        if should_exit {
            app.exit(0);
        } else if self.lock_state().is_ok_and(|state| state.quitting) {
            if let Ok(mut state) = self.lock_state() {
                state.quitting = false;
            }
            show_window(&app);
        }
    }

    fn handle_connection_event(&self, app: &AppHandle, event: Event) {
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
            let _ = app.emit("porta:traffic", traffic);
            if !account_changed {
                return;
            }
        }
        if let Some(line) = activity {
            self.write_activity(Some(line));
        }
        self.publish(app);
    }

    /// Lifts leak protection for [`captive::SIGN_IN_PAUSE`] so the user can
    /// sign in to a captive network, then reconnects the profile.
    fn sign_in_network(self: &Arc<Self>, app: &AppHandle) -> Result<(), String> {
        self.ensure_operational()?;
        let mut state = self.lock_state()?;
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
            state.sign_in_after_stop = Some(state.active_id.clone());
            state.disconnecting = true;
            state.status = "Pausing protection".to_owned();
            state.detail = "Lifting leak protection for network sign-in...".to_owned();
            state.tone = "warning".to_owned();
            drop(state);
            self.publish(app);
            cancellation.cancel();
            return Ok(());
        }
        let selected = state.selected_id.clone();
        if !state.recovery || selected.is_empty() {
            return Err(
                "Porta is not connecting, so nothing blocks the network's sign-in page".to_owned(),
            );
        }
        // Protection was retained after an error: remove it, then pause.
        state.restoring = true;
        state.status = "Pausing protection".to_owned();
        state.detail = "Lifting leak protection for network sign-in...".to_owned();
        state.tone = "warning".to_owned();
        drop(state);
        self.publish(app);
        let controller = Arc::clone(self);
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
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
            let line = {
                let Ok(mut state) = controller.lock_state() else {
                    return;
                };
                state.restoring = false;
                state.recovery = recovery;
                match result {
                    Ok(()) if !recovery => None,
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
            if line.is_none() {
                controller.start_sign_in(&app, &selected);
            }
            controller.write_activity(line);
            controller.publish(&app);
        });
        Ok(())
    }

    /// Starts a sign-in pause for the profile, whose end reconnects it.
    fn start_sign_in(self: &Arc<Self>, app: &AppHandle, id: &str) {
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
                self.record_error(app, "Could not pause for network sign-in", &error);
                return;
            }
        };
        let pause = CancellationToken::new();
        let line = {
            let Ok(mut state) = self.lock_state() else {
                return;
            };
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
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            let ca_path = (!profile.ca_path.is_empty()).then(|| Path::new(&profile.ca_path));
            let tls_sni = (!profile.tls_sni.is_empty()).then_some(profile.tls_sni.as_str());
            let (targets, doh_urls) = captive::build_sign_in_targets(&captive::SignInProfile {
                server_url: &profile.server_url,
                backup_servers: &profile.backup_servers,
                relay: (!profile.relay.is_empty()).then_some(profile.relay.as_str()),
                relays: &profile.relays,
                default_tls: &tls,
                ca_path,
                tls_sni,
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
            let line = {
                let Ok(mut state) = controller.lock_state() else {
                    return;
                };
                // A connect or disconnect ended the pause first.
                if pause.is_cancelled() {
                    return;
                }
                state.sign_in = None;
                add_activity(&mut state, "Network sign-in pause ended")
            };
            controller.write_activity(line);
            if let Err(error) = controller.connect(&app, &profile.id) {
                controller.record_error(&app, "Could not reconnect after network sign-in", &error);
            }
        });
    }

    fn restore_network(self: &Arc<Self>, app: &AppHandle, exit_after: bool) -> Result<(), String> {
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
        self.publish(app);
        let controller = Arc::clone(self);
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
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
            controller.publish(&app);
            if should_exit {
                app.exit(0);
            } else if exit_after {
                show_window(&app);
            }
        });
        Ok(())
    }

    fn quit(self: &Arc<Self>, app: &AppHandle) {
        let action = {
            let mut state = match self.lock_state() {
                Ok(state) => state,
                Err(_) => return,
            };
            if state.quitting {
                return;
            }
            state.quitting = true;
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
        self.publish(app);
        match action {
            QuitAction::Cancel(cancellation) => cancellation.cancel(),
            QuitAction::Restore => {
                if self.restore_network(app, true).is_err() {
                    if let Ok(mut state) = self.lock_state() {
                        state.quitting = false;
                    }
                    show_window(app);
                }
            }
            QuitAction::Exit => app.exit(0),
            QuitAction::None => {}
        }
    }

    fn clear_activity(&self, app: &AppHandle) -> Result<(), String> {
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
        self.publish(app);
        Ok(())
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

#[tauri::command]
fn snapshot(controller: State<'_, Arc<Controller>>) -> Result<DesktopSnapshot, String> {
    controller.snapshot()
}

#[tauri::command]
fn select_profile(
    app: AppHandle,
    controller: State<'_, Arc<Controller>>,
    id: String,
) -> Result<DesktopSnapshot, String> {
    controller.select_profile(&app, &id)
}

#[tauri::command]
fn save_profile(
    app: AppHandle,
    controller: State<'_, Arc<Controller>>,
    input: ProfileInput,
) -> Result<DesktopSnapshot, String> {
    controller.save_profile(&app, input)
}

#[tauri::command]
fn delete_profile(
    app: AppHandle,
    controller: State<'_, Arc<Controller>>,
    id: String,
) -> Result<DesktopSnapshot, String> {
    controller.delete_profile(&app, &id)
}

#[tauri::command]
fn connect(
    app: AppHandle,
    controller: State<'_, Arc<Controller>>,
    id: String,
) -> Result<(), String> {
    controller.inner().connect(&app, &id)
}

#[tauri::command]
fn disconnect(app: AppHandle, controller: State<'_, Arc<Controller>>) -> Result<(), String> {
    controller.disconnect(&app)
}

#[tauri::command]
fn restore_network(app: AppHandle, controller: State<'_, Arc<Controller>>) -> Result<(), String> {
    controller.inner().restore_network(&app, false)
}

#[tauri::command]
fn clear_activity(app: AppHandle, controller: State<'_, Arc<Controller>>) -> Result<(), String> {
    controller.clear_activity(&app)
}

#[tauri::command]
fn sign_in_network(app: AppHandle, controller: State<'_, Arc<Controller>>) -> Result<(), String> {
    controller.sign_in_network(&app)
}

#[tauri::command]
fn save_activity_log(controller: State<'_, Arc<Controller>>) -> Result<String, String> {
    controller.save_activity_log()
}

pub fn run() -> Result<(), Box<dyn std::error::Error>> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    if arguments.len() == 1 && matches!(arguments[0].as_str(), "--version" | "-version") {
        println!("{}", porta_client::VERSION.trim());
        return Ok(());
    }
    let data_directory = paths::roaming_app_data()?.join("Porta");
    let (network_state, startup_error) = match paths::network_state_path() {
        Ok(path) => (path, None),
        Err(error) => (
            paths::current_network_state_path()?,
            Some(error.to_string()),
        ),
    };
    if arguments == ["--cleanup-network"] {
        if let Some(error) = startup_error.as_deref() {
            return Err(error.to_owned().into());
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        runtime.block_on(async {
            let mut network = NetworkManager::open(network_state)?;
            network.down().await
        })?;
        return Ok(());
    }
    let at_login = arguments == ["--connect-at-login"];
    if !arguments.is_empty() && !at_login {
        return Err(
            "unsupported arguments; use --version, --cleanup-network or --connect-at-login".into(),
        );
    }
    fs::create_dir_all(&data_directory)?;
    let store = Store::open(data_directory.join("profiles.json"))?;
    let log = ActivityLog::new()
        .map_err(|error| format!("initialize protected activity log: {error}"))?;
    let controller = Arc::new(Controller::new(store, network_state, log, startup_error)?);

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            show_window(app);
        }))
        .manage(controller)
        .invoke_handler(tauri::generate_handler![
            snapshot,
            select_profile,
            save_profile,
            delete_profile,
            connect,
            disconnect,
            restore_network,
            sign_in_network,
            clear_activity,
            save_activity_log
        ])
        .setup(move |app| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_title(&format!("Porta {}", porta_client::VERSION.trim()));
            }
            let labels = tray_labels();
            let menu = MenuBuilder::new(app)
                .text("open", labels.open)
                .text("connect", labels.connect)
                .text("activity", labels.log)
                .text("restore", labels.restore)
                .separator()
                .text("quit", labels.quit)
                .build()?;
            let icon = app
                .default_window_icon()
                .cloned()
                .ok_or_else(|| std::io::Error::other("Porta window icon is unavailable"))?;
            TrayIconBuilder::with_id("porta")
                .icon(icon)
                .tooltip(format!("Porta - {}", tray_status("Disconnected")))
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| {
                    let controller = app.state::<Arc<Controller>>().inner().clone();
                    match event.id().as_ref() {
                        "open" => show_window(app),
                        "connect" => {
                            if let Err(error) = controller.toggle(app) {
                                controller.record_error(app, "Connection action failed", &error);
                            }
                        }
                        "activity" => {
                            show_window(app);
                            let _ = app.emit("porta:view", "activity");
                        }
                        "restore" => {
                            if let Err(error) = controller.restore_network(app, false) {
                                controller.record_error(app, "Network recovery failed", &error);
                            }
                        }
                        "quit" => controller.quit(app),
                        _ => {}
                    }
                })
                .on_tray_icon_event(|tray, event| match event {
                    TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    }
                    | TrayIconEvent::DoubleClick {
                        button: MouseButton::Left,
                        ..
                    } => show_window(tray.app_handle()),
                    _ => {}
                })
                .build(app)?;
            let controller = app.state::<Arc<Controller>>().inner().clone();
            controller.publish(app.handle());
            if at_login {
                // Started by the logon task: stay in the tray and connect.
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.hide();
                }
                let automatic = controller.store.list().ok().and_then(|profiles| {
                    profiles
                        .into_iter()
                        .find(|profile| profile.connect_at_login)
                });
                if let Some(profile) = automatic {
                    if let Err(error) = controller.connect(app.handle(), &profile.id) {
                        controller.record_error(
                            app.handle(),
                            "Automatic connection failed",
                            &error,
                        );
                    }
                }
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .run(tauri::generate_context!())?;
    Ok(())
}

impl Controller {
    fn record_error(&self, app: &AppHandle, action: &str, error: &str) {
        let line = if let Ok(mut state) = self.lock_state() {
            state.status = action.to_owned();
            state.detail = error.to_owned();
            state.tone = "danger".to_owned();
            add_activity(&mut state, &format!("{action}: {error}"))
        } else {
            None
        };
        self.write_activity(line);
        self.publish(app);
    }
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
                relay: profile.relay,
                status,
            }
        })
        .collect();
    DesktopSnapshot {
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

struct TrayLabels {
    open: &'static str,
    connect: &'static str,
    log: &'static str,
    restore: &'static str,
    quit: &'static str,
}

fn tray_labels() -> TrayLabels {
    if uses_chinese_locale() {
        TrayLabels {
            open: "打开 Porta",
            connect: "连接或断开",
            log: "连接日志",
            restore: "恢复网络",
            quit: "退出 Porta",
        }
    } else {
        TrayLabels {
            open: "Open Porta",
            connect: "Connect or disconnect",
            log: "Connection log",
            restore: "Restore network",
            quit: "Quit Porta",
        }
    }
}

fn tray_status(status: &str) -> String {
    if !uses_chinese_locale() {
        return status.to_owned();
    }
    match status {
        "Action required" => "需要处理",
        "Configuring network" => "正在配置网络",
        "Connected" => "已连接",
        "Connecting" => "正在连接",
        "Connection error" => "连接错误",
        "Disconnected" => "已断开",
        "Disconnecting" => "正在断开",
        "Network recovery available" => "可以恢复网络",
        "Network recovery failed" => "网络恢复失败",
        "Ready" => "就绪",
        "Reconnecting" => "正在重新连接",
        "Recovering network" => "正在恢复网络",
        "Restoring network" => "正在恢复网络",
        _ => status,
    }
    .to_owned()
}

fn uses_chinese_locale() -> bool {
    let mut name = [0_u16; 85];
    // SAFETY: Windows writes at most the supplied UTF-16 buffer length.
    let length = unsafe { GetUserDefaultLocaleName(name.as_mut_ptr(), name.len() as i32) };
    if length <= 1 || length as usize > name.len() {
        return false;
    }
    String::from_utf16_lossy(&name[..length as usize - 1])
        .to_ascii_lowercase()
        .starts_with("zh")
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
    Some(format!("{}  {message}", Local::now().format("%H:%M:%S")))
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

fn show_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            // Parallel tests can read the same coarse Windows clock value.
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
