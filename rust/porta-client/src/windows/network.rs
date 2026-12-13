use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

#[cfg(windows)]
use std::ffi::OsStr;
#[cfg(windows)]
use std::process::Stdio;
#[cfg(windows)]
use std::time::Duration;
#[cfg(windows)]
use tokio::io::AsyncWriteExt as _;
#[cfg(windows)]
use tokio::process::Command;
#[cfg(windows)]
use tokio::time::timeout;

use crate::tunnel::{Lease, Routing};

#[cfg(windows)]
use super::paths;

const EXACT_OWNERSHIP_STATE_VERSION: i32 = 2;
const NATIVE_MTU_STATE_VERSION: i32 = 3;
const MAX_STATE_SIZE: u64 = 1024 * 1024;
const MAX_GUARD_FILTERS: usize = 128;
const MAX_BOOT_FILTERS: usize = 32;
const MAX_RECOVERY_ENDPOINTS: usize = 32;
const MAX_SPLIT_PREFIXES: usize = 65;
const MAX_BYPASS_PREFIXES: usize = 2048;
const MAX_TUNNEL_COMPLEMENT_PREFIXES: usize = 4096;
const MAX_NRPT_DOMAINS: usize = 16;
#[cfg(windows)]
const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
#[cfg(windows)]
const NETWORK_SCRIPT: &str = include_str!("network.ps1");
#[cfg(windows)]
const POWERSHELL_BOOTSTRAP: &str = concat!(
    "$ErrorActionPreference = 'Stop'; try { ",
    "[Console]::InputEncoding = [Text.UTF8Encoding]::new($false); ",
    "& ([ScriptBlock]::Create([Console]::In.ReadToEnd())); exit 0 ",
    "} catch { [Console]::Error.WriteLine($_.ToString()); exit 1 }"
);

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("{0}")]
    Invalid(String),
    #[error(
        "another Porta process owns this network state; disconnect or close that process first"
    )]
    StateInUse,
    #[error("{action}: {source}")]
    Io {
        action: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("{command}: {detail}")]
    Command { command: String, detail: String },
    #[error("{action}: Windows error {code:#x}")]
    Windows { action: &'static str, code: u32 },
    #[error("{0}")]
    Combined(String),
    #[error("Windows network configuration is unavailable on this platform")]
    Unsupported,
    #[error("decode network recovery journal: {0}")]
    Decode(#[from] serde_json::Error),
}

impl NetworkError {
    /// Returns `true` when `prepare()` failed because the physical underlay
    /// temporarily lacks a default/escape route during Wi-Fi/cellular handover.
    pub fn is_transient_underlay_loss(&self) -> bool {
        matches!(
            self,
            Self::Command { detail, .. }
                if detail.contains("No physical route to the pinned transport endpoint")
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct EndpointState {
    ip: IpAddr,
    port: u16,
}

impl Default for EndpointState {
    fn default() -> Self {
        Self {
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: 0,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct RouteState {
    #[serde(skip_serializing_if = "String::is_empty")]
    kind: String,
    prefix: String,
    interface_index: i32,
    interface_guid: String,
    next_hop: String,
    metric: i32,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct DnsState {
    interface_index: i32,
    automatic: bool,
    original: Vec<String>,
    applied: String,
    pending: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    original_metric: Option<i32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    automatic_metric: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct MtuState {
    original: u32,
    applied: i32,
    pending: i32,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
struct NetworkState {
    version: i32,
    interface: String,
    server_ip: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    guard_key: String,
    /// True once WFP guard filters were successfully committed in BFE.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    guard_active: bool,
    endpoint: EndpointState,
    /// Additional pinned gateway endpoints persisted for crash recovery failover.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    recovery_endpoints: Vec<EndpointState>,
    #[serde(skip_serializing_if = "String::is_empty")]
    application: String,
    #[serde(skip_serializing_if = "is_zero_u64")]
    interface_luid: u64,
    #[serde(skip_serializing_if = "is_zero_i32")]
    interface_index: i32,
    #[serde(skip_serializing_if = "String::is_empty")]
    interface_guid: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    original_dhcp: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    addresses: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    routes: Vec<RouteState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dns: Option<DnsState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mtu: Option<MtuState>,
    /// The tunnel interface's IPv6 MTU, owned like `mtu` with an IPv6 lease.
    #[serde(skip_serializing_if = "Option::is_none")]
    mtu6: Option<MtuState>,
    /// Tunneled prefixes of a split tunnel; empty for a full tunnel.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    split_prefixes: Vec<String>,
    /// Domains whose NRPT rules send queries to the tunnel resolver.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    nrpt_domains: Vec<String>,
    /// Full tunnel with local network access: connected private networks
    /// leak protection lets through outside the tunnel.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    local_networks: Vec<String>,
    /// Full tunnel route exclusions (`--exclude-route`, `--bypass-china`, or
    /// `x-porta-exclude-routes`): prefixes permitted outside the tunnel on
    /// non-DNS ports without enabling LAN discovery.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    excluded_routes: Vec<String>,
    /// Full-tunnel complement prefixes installed on the tunnel adapter when
    /// `excluded_routes` is non-empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    tunnel_prefixes: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct GuardSpec {
    key: String,
    interface_luid: u64,
    endpoint: EndpointState,
    application: String,
    /// When non-empty only these prefixes are guarded (split tunnel).
    split_prefixes: Vec<IpNet>,
    /// IPv6 may leave through the tunnel interface (an IPv6 lease); otherwise
    /// a full tunnel blocks IPv6 everywhere.
    ipv6: bool,
    /// Full tunnel: private networks reachable outside the tunnel, except
    /// for DNS, together with link-local, multicast and broadcast.
    local_networks: Vec<IpNet>,
    /// Full tunnel: excluded prefixes reachable outside the tunnel on non-DNS
    /// ports without multicast/broadcast discovery.
    excluded_routes: Vec<IpNet>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Condition {
    Loopback,
    Interface(u64),
    Application(String),
    Address(IpNet),
    Protocol(u8),
    RemotePort(u16),
    LocalPort(u16),
    /// An inclusive remote port range; WFP ORs ranges on one field.
    RemotePortRange(u16, u16),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Filter {
    layer: &'static str,
    permit: bool,
    conditions: Vec<Condition>,
}

pub struct NetworkManager {
    state_path: PathBuf,
    directory: File,
    lock: Option<File>,
    state: NetworkState,
    protected: bool,
    allow_lan: bool,
}

impl NetworkManager {
    /// In a full tunnel, keeps directly connected private networks, such as
    /// printers and media players on the LAN, reachable outside the tunnel.
    pub fn set_allow_lan(&mut self, enabled: bool) {
        self.allow_lan = enabled;
    }

    pub fn open(state_path: PathBuf) -> Result<Self, NetworkError> {
        if state_path.as_os_str().is_empty() || state_path.file_name().is_none() {
            return Err(NetworkError::Invalid(
                "network recovery state path is required".to_owned(),
            ));
        }
        let state_path = absolute(state_path)?;
        let directory = prepare_directory(&state_path)?;
        let state = match read_state(&state_path)? {
            Some(state) => {
                validate_state(&state)?;
                state
            }
            None => NetworkState::default(),
        };
        Ok(Self {
            state_path,
            directory,
            lock: None,
            state,
            protected: false,
            allow_lan: false,
        })
    }

    pub fn needs_cleanup(&self) -> bool {
        !self.state.interface.is_empty() || !self.state.guard_key.is_empty()
    }

    pub fn recovery_endpoints(&self) -> Result<Vec<SocketAddr>, NetworkError> {
        if self.state.guard_key.is_empty() {
            return Ok(Vec::new());
        }
        let mut endpoints = Vec::new();
        if self.state.endpoint.port != 0 {
            endpoints.push(endpoint_socket(&self.state.endpoint)?);
        }
        for extra in &self.state.recovery_endpoints {
            let addr = endpoint_socket(extra)?;
            if !endpoints.contains(&addr) {
                endpoints.push(addr);
            }
        }
        Ok(endpoints)
    }

    /// Reads persisted protected endpoints from `path` without taking the
    /// exclusive lock, for capturing active endpoints before pausing for sign-in.
    pub fn peek_recovery_endpoints(path: &Path) -> Vec<SocketAddr> {
        let Ok(Some(state)) = read_state(path) else {
            return Vec::new();
        };
        if validate_state(&state).is_err() || state.guard_key.is_empty() {
            return Vec::new();
        }
        let mut endpoints = Vec::new();
        if state.endpoint.port != 0 {
            if let Ok(addr) = endpoint_socket(&state.endpoint) {
                endpoints.push(addr);
            }
        }
        for extra in &state.recovery_endpoints {
            if let Ok(addr) = endpoint_socket(extra) {
                if !endpoints.contains(&addr) {
                    endpoints.push(addr);
                }
            }
        }
        endpoints
    }

    /// Records candidate endpoints in the journal so crash recovery retains
    /// failover alternatives if the primary pinned IP becomes unreachable.
    pub fn record_recovery_endpoints(&mut self, endpoints: &[SocketAddr]) {
        let mut parsed = Vec::new();
        for addr in endpoints.iter().take(MAX_RECOVERY_ENDPOINTS) {
            if let Ok(ep) = parse_endpoint(addr) {
                if !parsed.contains(&ep) {
                    parsed.push(ep);
                }
            }
        }
        self.state.recovery_endpoints = parsed;
    }

    /// Installs the fail-closed WFP guard with loopback-only permit when
    /// protection must resume before any gateway endpoint can be resolved
    /// (for example after a sign-in pause expires on an offline network).
    pub async fn lockdown(&mut self, interface_name: &str) -> Result<(), NetworkError> {
        let interface_name = interface_name.trim();
        if interface_name.is_empty() || interface_name.contains('\0') {
            return Err(NetworkError::Invalid(
                "tunnel interface name is required".to_owned(),
            ));
        }
        self.acquire()?;
        if !self.state.interface.is_empty() && self.state.interface != interface_name {
            return Err(NetworkError::Invalid(
                "saved network state belongs to a different interface; explicitly disconnect it first"
                    .to_owned(),
            ));
        }
        let had_existing_state = self.state.guard_active
            || !self.state.routes.is_empty()
            || !self.state.addresses.is_empty();
        let mut next = self.state.clone();
        if next.version == 0 {
            next.version = EXACT_OWNERSHIP_STATE_VERSION;
        }
        next.interface = interface_name.to_owned();
        next.server_ip = Ipv4Addr::UNSPECIFIED.to_string();
        next.endpoint = EndpointState {
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: 0,
        };
        if next.guard_key.is_empty() {
            next.guard_key = object_key(&self.state_path.to_string_lossy().to_lowercase(), -2);
        }
        next.application = std::env::current_exe()
            .map_err(|source| NetworkError::Io {
                action: "determine transport executable",
                source,
            })?
            .to_string_lossy()
            .into_owned();
        let previous = std::mem::replace(&mut self.state, next);
        if let Err(error) = self.persist() {
            self.state = previous;
            return Err(error);
        }
        let spec = GuardSpec {
            key: self.state.guard_key.clone(),
            interface_luid: 0,
            endpoint: self.state.endpoint.clone(),
            application: self.state.application.clone(),
            split_prefixes: Vec::new(),
            ipv6: false,
            local_networks: Vec::new(),
            excluded_routes: Vec::new(),
        };
        if let Err(error) = replace_guard(&spec) {
            if !had_existing_state {
                let _ = remove_if_exists(&self.state_path, "rollback unconfirmed network state");
                self.state = NetworkState::default();
            }
            return Err(NetworkError::Combined(format!(
                "activate fail-closed Windows leak protection: {error}"
            )));
        }
        self.state.guard_active = true;
        let _ = self.persist();
        self.protected = true;
        Ok(())
    }

    pub fn protected(&self) -> bool {
        self.protected
    }

    pub async fn prepare(
        &mut self,
        interface_name: &str,
        remote_address: &SocketAddr,
    ) -> Result<(), NetworkError> {
        self.prepare_inner(interface_name, remote_address, false, None, false)
            .await
    }

    pub async fn up(
        &mut self,
        interface_name: &str,
        remote_address: &SocketAddr,
        lease: Lease,
        routing: &Routing,
    ) -> Result<(), NetworkError> {
        validate_lease(interface_name, remote_address, lease, routing)?;
        // Local networks must not hold the tunnel's own addresses or DNS.
        self.state.local_networks = if self.allow_lan && routing.is_full_tunnel() {
            let excluded = [
                Some(IpAddr::V4(lease.address.addr())),
                lease.dns.map(IpAddr::V4),
            ]
            .into_iter()
            .flatten()
            .chain(lease.ipv6().map(|address| IpAddr::V6(address.addr())))
            .chain(std::iter::once(remote_address.ip()))
            .collect::<Vec<_>>();
            native_local_networks(native_interface_luid(interface_name)?, &excluded)?
        } else {
            Vec::new()
        };
        let dns = lease
            .dns
            .filter(|_| routing.is_full_tunnel() || !routing.dns_domains.is_empty());
        // IPv6 rides the tunnel only with an IPv6 lease on an adapter that
        // has IPv6; otherwise a full tunnel keeps blocking it.
        let address6 = lease.ipv6().filter(|_| {
            native_interface_luid(interface_name)
                .and_then(|luid| native_interface_mtu(luid, Family::Ipv6))
                .is_ok()
        });
        if routing.is_full_tunnel() {
            let keep_v4: Vec<Ipv4Addr> = std::iter::once(lease.address.addr())
                .chain(lease.dns)
                .collect();
            let excluded_v4 = routing.effective_exclusions_v4(&keep_v4);
            let excluded_v6 = if address6.is_some() {
                let keep_v6: Vec<Ipv6Addr> =
                    lease.ipv6().map(|net| net.addr()).into_iter().collect();
                routing.effective_exclusions_v6(&keep_v6)
            } else {
                Vec::new()
            };
            self.state.excluded_routes = excluded_v4
                .iter()
                .map(ToString::to_string)
                .chain(excluded_v6.iter().map(ToString::to_string))
                .collect();
            self.state.tunnel_prefixes = if self.state.excluded_routes.is_empty() {
                Vec::new()
            } else {
                let mut prefixes: Vec<String> =
                    porta_wire::routes::full_tunnel_ipv4_prefixes(&excluded_v4)
                        .into_iter()
                        .map(|net| net.to_string())
                        .collect();
                if address6.is_some() {
                    prefixes.extend(
                        porta_wire::routes::full_tunnel_ipv6_prefixes(&excluded_v6)
                            .into_iter()
                            .map(|net| net.to_string()),
                    );
                }
                prefixes
            };
        } else {
            self.state.excluded_routes.clear();
            self.state.tunnel_prefixes.clear();
        }
        let mut split_prefixes = routing
            .routes
            .iter()
            .map(ToString::to_string)
            .chain(
                routing
                    .routes6
                    .iter()
                    .filter(|_| address6.is_some())
                    .map(ToString::to_string),
            )
            .collect::<Vec<_>>();
        if let Some(dns) = dns.filter(|_| !routing.is_full_tunnel()) {
            let dns = format!("{dns}/32");
            if !split_prefixes.contains(&dns) {
                split_prefixes.push(dns);
            }
        }
        self.prepare_inner(
            interface_name,
            remote_address,
            true,
            Some(split_prefixes),
            address6.is_some(),
        )
        .await?;

        let dns = dns.map(|dns| dns.to_string()).unwrap_or_default();
        let routes = routing
            .routes
            .iter()
            .map(ToString::to_string)
            .chain(
                routing
                    .routes6
                    .iter()
                    .filter(|_| address6.is_some())
                    .map(ToString::to_string),
            )
            .collect::<Vec<_>>()
            .join(",");
        let address6 = address6
            .map(|address| address.to_string())
            .unwrap_or_default();
        let domains = routing.dns_domains.join(",");
        let configure = self
            .invoke([
                OsString::from("configure-interface"),
                self.state_path.as_os_str().to_owned(),
                OsString::from(lease.address.to_string()),
                OsString::from(&dns),
                OsString::from(lease.mtu.to_string()),
                OsString::from(&routes),
                OsString::from(&domains),
                OsString::from(&address6),
            ])
            .await;
        let reload = self.reload_required();
        combine(configure.map(|_| ()), reload)?;

        self.apply_mtu(u32::from(lease.mtu))?;
        if address6.is_empty() {
            self.restore_mtu6()?;
        } else {
            self.apply_mtu6(u32::from(lease.mtu))?;
        }

        let up = self
            .invoke([
                OsString::from("up"),
                self.state_path.as_os_str().to_owned(),
                OsString::from(lease.address.to_string()),
                OsString::from(dns),
                OsString::from(lease.mtu.to_string()),
                OsString::from(routes),
                OsString::from(domains),
                OsString::from(address6),
            ])
            .await;
        let reload = self.reload_required();
        combine(up.map(|_| ()), reload)
    }

    pub async fn reconfigure(
        &mut self,
        interface_name: &str,
        remote_address: &SocketAddr,
        lease: Lease,
        routing: &Routing,
    ) -> Result<(), NetworkError> {
        self.up(interface_name, remote_address, lease, routing)
            .await
    }

    pub async fn down(&mut self) -> Result<(), NetworkError> {
        self.acquire()?;
        if !self.needs_cleanup() {
            remove_if_exists(
                &pending_path(&self.state_path),
                "remove pending network state",
            )?;
            return self.release();
        }

        self.restore_mtu()?;
        self.restore_mtu6()?;
        let down = self
            .invoke([
                OsString::from("down"),
                self.state_path.as_os_str().to_owned(),
            ])
            .await;
        let reload = self.reload_required();
        combine(down.map(|_| ()), reload)?;

        if !self.state.guard_key.is_empty() {
            remove_guard(&self.state.guard_key)?;
            self.protected = false;
        }
        remove_if_exists(
            &pending_path(&self.state_path),
            "remove pending network state",
        )?;
        remove_if_exists(&self.state_path, "remove network state")?;
        self.state = NetworkState::default();
        self.release()
    }

    async fn prepare_inner(
        &mut self,
        interface_name: &str,
        remote_address: &SocketAddr,
        require_interface: bool,
        split_prefixes: Option<Vec<String>>,
        ipv6: bool,
    ) -> Result<(), NetworkError> {
        let interface_name = interface_name.trim();
        if interface_name.is_empty() || interface_name.contains('\0') {
            return Err(NetworkError::Invalid(
                "tunnel interface name is required".to_owned(),
            ));
        }
        let endpoint = parse_endpoint(remote_address)?;
        self.acquire()?;
        if !self.state.interface.is_empty() && self.state.interface != interface_name {
            return Err(NetworkError::Invalid(
                "saved network state belongs to a different interface; explicitly disconnect it first"
                    .to_owned(),
            ));
        }

        let mut interface_luid = 0;
        let mut interface_guid = String::new();
        if require_interface {
            interface_luid = native_interface_luid(interface_name)?;
            interface_guid = native_interface_guid(interface_luid)?;
            if self.state.interface_luid != 0
                && (self.state.interface_luid != interface_luid
                    || !self
                        .state
                        .interface_guid
                        .eq_ignore_ascii_case(&interface_guid))
            {
                let retire = self
                    .invoke([
                        OsString::from("retire-interface"),
                        self.state_path.as_os_str().to_owned(),
                    ])
                    .await;
                let reload = self.reload_required();
                combine(retire.map(|_| ()), reload).map_err(|error| {
                    NetworkError::Combined(format!(
                        "retire replaced tunnel interface while retaining protection: {error}"
                    ))
                })?;
                if self.state.interface_luid != 0 {
                    return Err(NetworkError::Invalid(
                        "previous tunnel interface still exists; explicitly disconnect it first"
                            .to_owned(),
                    ));
                }
            }
        }

        let mut next = self.state.clone();
        if next.version == 0 {
            next.version = EXACT_OWNERSHIP_STATE_VERSION;
        }
        next.interface = interface_name.to_owned();
        next.server_ip = endpoint.ip.to_string();
        next.endpoint = endpoint.clone();
        if next.guard_key.is_empty() {
            next.guard_key = object_key(&self.state_path.to_string_lossy().to_lowercase(), -2);
        }
        next.application = std::env::current_exe()
            .map_err(|source| NetworkError::Io {
                action: "determine transport executable",
                source,
            })?
            .to_string_lossy()
            .into_owned();
        if require_interface {
            next.interface_luid = interface_luid;
            next.interface_guid = interface_guid;
        }
        if let Some(split_prefixes) = split_prefixes {
            next.split_prefixes = split_prefixes;
        }
        let guarded = parse_split_prefixes(&next.split_prefixes)?;
        validate_state(&next)?;

        let had_existing_state = self.state.guard_active
            || !self.state.routes.is_empty()
            || !self.state.addresses.is_empty()
            || self.state.dns.is_some()
            || self.state.mtu.is_some();
        let journal_existed = self.state_path.exists();
        let previous = std::mem::replace(&mut self.state, next);
        if let Err(error) = self.persist() {
            self.state = previous;
            return Err(error);
        }
        let spec = GuardSpec {
            key: self.state.guard_key.clone(),
            interface_luid,
            endpoint,
            application: self.state.application.clone(),
            split_prefixes: guarded,
            ipv6,
            local_networks: parse_split_prefixes(&self.state.local_networks)?,
            excluded_routes: parse_bypass_prefixes(&self.state.excluded_routes)?,
        };
        if let Err(error) = replace_guard(&spec) {
            if !had_existing_state && !journal_existed {
                // First WFP install aborted in BFE before any filter or route
                // existed; clear the pending journal so we do not falsely
                // claim leak protection is retained.
                let _ = remove_if_exists(&self.state_path, "rollback unconfirmed network state");
                self.state = NetworkState::default();
                let _ = self.release();
                return Err(NetworkError::Combined(format!(
                    "activate persistent Windows leak protection: {error}"
                )));
            }
            return Err(NetworkError::Combined(format!(
                "activate persistent Windows leak protection (explicit Disconnect restores owned state): {error}"
            )));
        }
        self.state.guard_active = true;
        self.protected = true;
        self.persist().map_err(|error| {
            NetworkError::Combined(format!(
                "record active Windows leak protection state (explicit Disconnect restores owned state): {error}"
            ))
        })?;

        let prepare = self
            .invoke([
                OsString::from("prepare"),
                self.state_path.as_os_str().to_owned(),
            ])
            .await;
        let reload = self.reload_required();
        combine(prepare.map(|_| ()), reload)
    }

    fn acquire(&mut self) -> Result<(), NetworkError> {
        if self.lock.is_some() {
            return Ok(());
        }
        validate_directory(&self.directory)?;
        let lock = open_lock(&lock_path(&self.state_path))?;
        remove_if_exists(
            &pending_path(&self.state_path),
            "remove abandoned pending network state",
        )?;
        let state = match read_state(&self.state_path) {
            Ok(Some(state)) => {
                if let Err(error) = validate_state(&state) {
                    drop(lock);
                    return Err(error);
                }
                state
            }
            Ok(None) => NetworkState::default(),
            Err(error) => {
                drop(lock);
                return Err(error);
            }
        };
        self.state = state;
        self.lock = Some(lock);
        Ok(())
    }

    fn release(&mut self) -> Result<(), NetworkError> {
        if let Some(lock) = self.lock.take() {
            unlock_file(&lock)?;
        }
        Ok(())
    }

    fn reload_required(&mut self) -> Result<(), NetworkError> {
        let state = read_state(&self.state_path)?.ok_or_else(|| {
            NetworkError::Invalid("network recovery journal disappeared".to_owned())
        })?;
        validate_state(&state)?;
        self.state = state;
        Ok(())
    }

    fn persist(&self) -> Result<(), NetworkError> {
        let bytes = serde_json::to_vec(&self.state)?;
        validate_directory(&self.directory)?;
        let pending = pending_path(&self.state_path);
        remove_if_exists(&pending, "remove abandoned pending network state")?;
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt as _;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
            };
            options
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let mut file = options.open(&pending).map_err(|source| NetworkError::Io {
            action: "write network state",
            source,
        })?;
        secure_new_file(&pending, &file, "secure pending network state")?;
        let write_result = file
            .write_all(&bytes)
            .and_then(|_| file.sync_all())
            .and_then(|_| file.flush());
        drop(file);
        if let Err(source) = write_result {
            let _ = fs::remove_file(&pending);
            return Err(NetworkError::Io {
                action: "flush network state",
                source,
            });
        }
        if let Err(error) = replace_journal(&pending, &self.state_path) {
            let _ = fs::remove_file(&pending);
            return Err(error);
        }
        secure_existing_file(&self.state_path, "secure network state")?;
        Ok(())
    }

    fn apply_mtu(&mut self, mtu: u32) -> Result<(), NetworkError> {
        if self.state.interface_luid == 0 {
            return Err(NetworkError::Invalid(
                "tunnel interface identity is unavailable for native MTU configuration".to_owned(),
            ));
        }
        if self.state.mtu.is_none() {
            let original = native_interface_mtu(self.state.interface_luid, Family::Ipv4)?;
            if original == 0 {
                return Err(NetworkError::Invalid(
                    "Windows IP Helper API returned a zero tunnel interface MTU".to_owned(),
                ));
            }
            self.state.mtu = Some(MtuState {
                original,
                applied: 0,
                pending: 0,
            });
        }
        self.state.version = NATIVE_MTU_STATE_VERSION;
        self.state.mtu.as_mut().expect("MTU state").pending = mtu as i32;
        self.persist()?;
        set_native_interface_mtu(self.state.interface_luid, Family::Ipv4, mtu)?;
        let state = self.state.mtu.as_mut().expect("MTU state");
        state.applied = mtu as i32;
        state.pending = 0;
        self.persist()
    }

    fn restore_mtu(&mut self) -> Result<(), NetworkError> {
        let Some(mtu) = self.state.mtu.clone() else {
            return Ok(());
        };
        if self.state.interface_luid == 0 || self.state.interface_guid.is_empty() {
            return Ok(());
        }
        let Ok(current_guid) = native_interface_guid(self.state.interface_luid) else {
            return Ok(());
        };
        if !current_guid.eq_ignore_ascii_case(&self.state.interface_guid) {
            return Ok(());
        }
        let current = native_interface_mtu(self.state.interface_luid, Family::Ipv4)?;
        let owned = (mtu.applied != 0 && current == mtu.applied as u32)
            || (mtu.pending != 0 && current == mtu.pending as u32);
        if owned {
            set_native_interface_mtu(self.state.interface_luid, Family::Ipv4, mtu.original)?;
        }
        self.state.mtu = None;
        self.persist()
    }

    /// Sets the tunnel interface's IPv6 MTU, which Windows keeps apart from
    /// the IPv4 one, journaling the value it replaces.
    fn apply_mtu6(&mut self, mtu: u32) -> Result<(), NetworkError> {
        if self.state.interface_luid == 0 {
            return Err(NetworkError::Invalid(
                "tunnel interface identity is unavailable for native MTU configuration".to_owned(),
            ));
        }
        if self.state.mtu6.is_none() {
            let original = native_interface_mtu(self.state.interface_luid, Family::Ipv6)?;
            if original == 0 {
                return Err(NetworkError::Invalid(
                    "Windows IP Helper API returned a zero tunnel IPv6 MTU".to_owned(),
                ));
            }
            self.state.mtu6 = Some(MtuState {
                original,
                applied: 0,
                pending: 0,
            });
        }
        self.state.mtu6.as_mut().expect("IPv6 MTU state").pending = mtu as i32;
        self.persist()?;
        set_native_interface_mtu(self.state.interface_luid, Family::Ipv6, mtu)?;
        let state = self.state.mtu6.as_mut().expect("IPv6 MTU state");
        state.applied = mtu as i32;
        state.pending = 0;
        self.persist()
    }

    fn restore_mtu6(&mut self) -> Result<(), NetworkError> {
        let Some(mtu) = self.state.mtu6.clone() else {
            return Ok(());
        };
        if self.state.interface_luid != 0 && !self.state.interface_guid.is_empty() {
            let same = native_interface_guid(self.state.interface_luid)
                .is_ok_and(|guid| guid.eq_ignore_ascii_case(&self.state.interface_guid));
            if same {
                if let Ok(current) = native_interface_mtu(self.state.interface_luid, Family::Ipv6) {
                    let owned = (mtu.applied != 0 && current == mtu.applied as u32)
                        || (mtu.pending != 0 && current == mtu.pending as u32);
                    if owned {
                        set_native_interface_mtu(
                            self.state.interface_luid,
                            Family::Ipv6,
                            mtu.original,
                        )?;
                    }
                }
            }
        }
        self.state.mtu6 = None;
        self.persist()
    }

    async fn invoke<I>(&self, arguments: I) -> Result<String, NetworkError>
    where
        I: IntoIterator<Item = OsString>,
    {
        invoke_powershell(&self.state_path, arguments).await
    }
}

fn validate_lease(
    interface_name: &str,
    remote_address: &SocketAddr,
    lease: Lease,
    routing: &Routing,
) -> Result<(), NetworkError> {
    if interface_name.trim().is_empty() {
        return Err(NetworkError::Invalid(
            "tunnel interface name is required".to_owned(),
        ));
    }
    if !valid_ipv4_unicast(lease.address.addr()) {
        return Err(NetworkError::Invalid(
            "tunnel requires a valid IPv4 lease".to_owned(),
        ));
    }
    if routing.routes.len() >= MAX_SPLIT_PREFIXES || routing.dns_domains.len() > MAX_NRPT_DOMAINS {
        return Err(NetworkError::Invalid(
            "gateway advertised too many split-tunnel routes or DNS domains".to_owned(),
        ));
    }
    if routing
        .dns_domains
        .iter()
        .any(|domain| !valid_dns_domain(domain))
    {
        return Err(NetworkError::Invalid(
            "gateway advertised an invalid split-tunnel DNS domain".to_owned(),
        ));
    }
    let needs_dns = routing.is_full_tunnel() || !routing.dns_domains.is_empty();
    let dns = lease.dns.filter(|address| valid_ipv4_unicast(*address));
    let dns = match dns {
        Some(dns) => dns,
        None if !needs_dns => Ipv4Addr::UNSPECIFIED,
        None => {
            return Err(NetworkError::Invalid(
                "tunnel DNS requires an IPv4 resolver reachable through the tunnel".to_owned(),
            ));
        }
    };
    if !(576..=9000).contains(&lease.mtu) {
        return Err(NetworkError::Invalid(format!(
            "tunnel MTU {} is outside 576..9000",
            lease.mtu
        )));
    }
    let endpoint = parse_endpoint(remote_address)?;
    if needs_dns && endpoint.ip == IpAddr::V4(dns) {
        return Err(NetworkError::Invalid(
            "tunnel DNS cannot be the transport endpoint (its host route bypasses the tunnel)"
                .to_owned(),
        ));
    }
    Ok(())
}

fn parse_endpoint(address: &SocketAddr) -> Result<EndpointState, NetworkError> {
    if address.port() == 0 {
        return Err(NetworkError::Invalid(
            "tunnel endpoint port is invalid".to_owned(),
        ));
    }
    if matches!(address.port(), 53 | 853) {
        return Err(NetworkError::Invalid(
            "DNS ports 53 and 853 cannot be exempted for the tunnel transport".to_owned(),
        ));
    }
    if let SocketAddr::V6(address) = address {
        if address.scope_id() != 0 {
            return Err(NetworkError::Invalid(
                "tunnel endpoint must be an unscoped unicast IP address".to_owned(),
            ));
        }
    }
    let ip = unmap(address.ip());
    if !valid_ip_unicast(ip) {
        return Err(NetworkError::Invalid(
            "tunnel endpoint must be an unscoped unicast IP address".to_owned(),
        ));
    }
    Ok(EndpointState {
        ip,
        port: address.port(),
    })
}

fn endpoint_socket(endpoint: &EndpointState) -> Result<SocketAddr, NetworkError> {
    let address = match endpoint.ip {
        IpAddr::V4(address) => SocketAddr::from((address, endpoint.port)),
        IpAddr::V6(address) => SocketAddr::from((address, endpoint.port)),
    };
    let parsed = parse_endpoint(&address)?;
    if parsed != *endpoint {
        return Err(NetworkError::Invalid(
            "invalid pinned recovery endpoint".to_owned(),
        ));
    }
    Ok(address)
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(address)),
        other => other,
    }
}

fn valid_ip_unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(address) => valid_ipv4_unicast(address),
        IpAddr::V6(address) => valid_ipv6_unicast(address),
    }
}

fn valid_ipv4_unicast(address: Ipv4Addr) -> bool {
    !address.is_unspecified()
        && !address.is_loopback()
        && !address.is_link_local()
        && !address.is_multicast()
        && address != Ipv4Addr::BROADCAST
}

fn valid_ipv6_unicast(address: Ipv6Addr) -> bool {
    !address.is_unspecified()
        && !address.is_loopback()
        && !address.is_multicast()
        && !is_ipv6_link_local(address)
}

fn is_ipv6_link_local(address: Ipv6Addr) -> bool {
    let first = address.segments()[0];
    first & 0xffc0 == 0xfe80
}

fn validate_state(state: &NetworkState) -> Result<(), NetworkError> {
    if state.version != EXACT_OWNERSHIP_STATE_VERSION && state.version != NATIVE_MTU_STATE_VERSION {
        return Err(NetworkError::Invalid(format!(
            "unsupported version {}; restore older journals with the client that created them",
            state.version
        )));
    }
    if state.interface.trim().is_empty()
        || state.interface.contains('\0')
        || !valid_journal_guid(&state.guard_key)
    {
        return Err(NetworkError::Invalid(
            "missing interface or guard ownership".to_owned(),
        ));
    }
    let is_lockdown = state.endpoint.port == 0
        && state.endpoint.ip == IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        && state.server_ip == Ipv4Addr::UNSPECIFIED.to_string();
    if !is_lockdown {
        let endpoint = endpoint_socket(&state.endpoint)?;
        if endpoint.ip() != state.endpoint.ip
            || state.server_ip != state.endpoint.ip.to_string()
            || parse_endpoint(&endpoint)? != state.endpoint
        {
            return Err(NetworkError::Invalid("invalid pinned endpoint".to_owned()));
        }
    }
    if state.recovery_endpoints.len() > MAX_RECOVERY_ENDPOINTS {
        return Err(NetworkError::Invalid(
            "too many recovery endpoints".to_owned(),
        ));
    }
    for extra in &state.recovery_endpoints {
        endpoint_socket(extra)?;
    }
    if state.interface_luid != 0 && !valid_journal_guid(&state.interface_guid) {
        return Err(NetworkError::Invalid(
            "missing tunnel adapter identity".to_owned(),
        ));
    }
    let owns_tunnel_interface = !state.addresses.is_empty()
        || state.dns.is_some()
        || state.mtu.is_some()
        || state.mtu6.is_some()
        || state
            .routes
            .iter()
            .any(|route| matches!(route.kind.as_str(), "tunnel" | "dns"));
    if owns_tunnel_interface
        && (state.interface_luid == 0 || !valid_journal_guid(&state.interface_guid))
    {
        return Err(NetworkError::Invalid(
            "network recovery ownership is not bound to a tunnel adapter".to_owned(),
        ));
    }
    for route in &state.routes {
        let prefix: IpNet = route
            .prefix
            .parse()
            .map_err(|_| NetworkError::Invalid("invalid route ownership".to_owned()))?;
        let next_hop: IpAddr = route
            .next_hop
            .parse()
            .map_err(|_| NetworkError::Invalid("invalid route ownership".to_owned()))?;
        if next_hop.is_ipv4() != prefix.addr().is_ipv4()
            || route.interface_index <= 0
            || !valid_journal_guid(&route.interface_guid)
            || route.metric < 0
        {
            return Err(NetworkError::Invalid("invalid route ownership".to_owned()));
        }
        match route.kind.as_str() {
            "tunnel" => {
                if prefix.prefix_len() == 0 {
                    return Err(NetworkError::Invalid("invalid tunnel route".to_owned()));
                }
            }
            "dns" | "escape" => {
                let host_bits = if prefix.addr().is_ipv4() { 32 } else { 128 };
                if prefix.prefix_len() != host_bits
                    || (route.kind == "dns" && !prefix.addr().is_ipv4())
                {
                    return Err(NetworkError::Invalid("invalid owned host route".to_owned()));
                }
            }
            _ => {
                return Err(NetworkError::Invalid("missing route kind".to_owned()));
            }
        }
    }
    parse_split_prefixes(&state.split_prefixes)?;
    parse_bypass_prefixes(&state.excluded_routes)?;
    parse_tunnel_complement_prefixes(&state.tunnel_prefixes)?;
    if state.nrpt_domains.len() > MAX_NRPT_DOMAINS
        || state
            .nrpt_domains
            .iter()
            .any(|domain| !valid_dns_domain(domain))
    {
        return Err(NetworkError::Invalid(
            "invalid split DNS recovery state".to_owned(),
        ));
    }
    for address in &state.addresses {
        let prefix: IpNet = address
            .parse()
            .map_err(|_| NetworkError::Invalid("invalid owned address".to_owned()))?;
        let valid = match prefix {
            IpNet::V4(prefix) => valid_ipv4_unicast(prefix.addr()),
            IpNet::V6(prefix) => prefix.prefix_len() == 128 && valid_ipv6_unicast(prefix.addr()),
        };
        if !valid {
            return Err(NetworkError::Invalid("invalid owned address".to_owned()));
        }
    }
    for mtu in [&state.mtu, &state.mtu6].into_iter().flatten() {
        if mtu.original == 0 || !optional_mtu(mtu.applied) || !optional_mtu(mtu.pending) {
            return Err(NetworkError::Invalid(
                "invalid MTU recovery state".to_owned(),
            ));
        }
    }
    if let Some(dns) = &state.dns {
        if dns.interface_index <= 0 || dns.original.len() > 16 {
            return Err(NetworkError::Invalid(
                "invalid DNS recovery state".to_owned(),
            ));
        }
        for value in &dns.original {
            if value.is_empty() {
                continue;
            }
            let address: IpAddr = value
                .parse()
                .map_err(|_| NetworkError::Invalid("invalid DNS recovery state".to_owned()))?;
            if address.is_unspecified() || address.is_multicast() {
                return Err(NetworkError::Invalid(
                    "invalid DNS recovery state".to_owned(),
                ));
            }
        }
        for value in [&dns.applied, &dns.pending] {
            if value.is_empty() {
                continue;
            }
            let address: Ipv4Addr = value
                .parse()
                .map_err(|_| NetworkError::Invalid("invalid DNS recovery state".to_owned()))?;
            if !valid_ipv4_unicast(address) {
                return Err(NetworkError::Invalid(
                    "invalid DNS recovery state".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn parse_split_prefixes(values: &[String]) -> Result<Vec<IpNet>, NetworkError> {
    if values.len() > MAX_SPLIT_PREFIXES {
        return Err(NetworkError::Invalid(
            "too many split-tunnel prefixes".to_owned(),
        ));
    }
    values
        .iter()
        .map(|value| {
            value
                .parse::<IpNet>()
                .ok()
                .filter(|prefix| prefix.prefix_len() > 0 && prefix.trunc() == *prefix)
                .ok_or_else(|| NetworkError::Invalid("invalid split-tunnel prefix".to_owned()))
        })
        .collect()
}

fn parse_bypass_prefixes(values: &[String]) -> Result<Vec<IpNet>, NetworkError> {
    if values.len() > MAX_BYPASS_PREFIXES {
        return Err(NetworkError::Invalid(
            "too many full-tunnel bypass prefixes".to_owned(),
        ));
    }
    values
        .iter()
        .map(|value| {
            value
                .parse::<IpNet>()
                .ok()
                .filter(|prefix| prefix.prefix_len() > 0 && prefix.trunc() == *prefix)
                .ok_or_else(|| NetworkError::Invalid("invalid bypass prefix".to_owned()))
        })
        .collect()
}

fn parse_tunnel_complement_prefixes(values: &[String]) -> Result<Vec<IpNet>, NetworkError> {
    if values.len() > MAX_TUNNEL_COMPLEMENT_PREFIXES {
        return Err(NetworkError::Invalid(
            "too many derived tunnel complement prefixes".to_owned(),
        ));
    }
    values
        .iter()
        .map(|value| {
            value
                .parse::<IpNet>()
                .ok()
                .filter(|prefix| prefix.prefix_len() > 0 && prefix.trunc() == *prefix)
                .ok_or_else(|| NetworkError::Invalid("invalid bypass prefix".to_owned()))
        })
        .collect()
}

/// A DNS suffix safe to pass to the PowerShell helper and NRPT.
fn valid_dns_domain(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn optional_mtu(value: i32) -> bool {
    value == 0 || (576..=9000).contains(&value)
}

fn valid_journal_guid(value: &str) -> bool {
    parse_guid(value).is_some()
}

fn object_key(owner: &str, index: i32) -> String {
    let mut hash = Sha256::digest(format!("Porta full tunnel v1:{owner}:{index}").as_bytes());
    hash[6] = (hash[6] & 0x0f) | 0x50;
    hash[8] = (hash[8] & 0x3f) | 0x80;
    format!(
        "{}-{}-{}-{}-{}",
        hex::encode(&hash[0..4]),
        hex::encode(&hash[4..6]),
        hex::encode(&hash[6..8]),
        hex::encode(&hash[8..10]),
        hex::encode(&hash[10..16])
    )
}

fn guard_filters(spec: &GuardSpec) -> Vec<Filter> {
    if !spec.split_prefixes.is_empty() {
        return split_guard_filters(spec);
    }
    let mut filters = Vec::new();
    for family in [4_u8, 6_u8] {
        for kind in ["packet", "transport", "connect", "accept"] {
            let layer = layer_name(kind, family);
            filters.push(Filter {
                layer,
                permit: true,
                conditions: vec![Condition::Loopback],
            });
            if (family == 4 || spec.ipv6) && spec.interface_luid != 0 {
                filters.push(Filter {
                    layer,
                    permit: true,
                    conditions: vec![Condition::Interface(spec.interface_luid)],
                });
            }
            if spec.endpoint.port != 0 && (family == 4) == spec.endpoint.ip.is_ipv4() {
                let endpoint = IpNet::new(spec.endpoint.ip, if family == 4 { 32 } else { 128 })
                    .expect("valid endpoint prefix");
                if kind == "packet" {
                    filters.push(Filter {
                        layer,
                        permit: true,
                        conditions: vec![Condition::Address(endpoint)],
                    });
                } else {
                    for protocol in [6_u8, 17_u8] {
                        let mut conditions = vec![
                            Condition::Address(endpoint),
                            Condition::Protocol(protocol),
                            Condition::RemotePort(spec.endpoint.port),
                        ];
                        if kind == "connect" || kind == "accept" {
                            conditions.push(Condition::Application(spec.application.clone()));
                        }
                        filters.push(Filter {
                            layer,
                            permit: true,
                            conditions,
                        });
                    }
                }
            }
            let need_ipv6_ndp = (spec.endpoint.port != 0 && spec.endpoint.ip.is_ipv6())
                || spec.excluded_routes.iter().any(|r| r.addr().is_ipv6());
            if family == 6 && need_ipv6_ndp {
                for prefix in ["fe80::/10", "ff02::/16"] {
                    let address = Condition::Address(prefix.parse().expect("static IPv6 prefix"));
                    if kind == "packet" {
                        filters.push(Filter {
                            layer,
                            permit: true,
                            conditions: vec![address],
                        });
                    } else {
                        let mut types = vec![133_u16, 135_u16, 136_u16];
                        if kind == "accept" {
                            types.push(134);
                        }
                        for icmp_type in types {
                            filters.push(Filter {
                                layer,
                                permit: true,
                                conditions: vec![
                                    address.clone(),
                                    Condition::Protocol(58),
                                    Condition::LocalPort(icmp_type),
                                    Condition::RemotePort(0),
                                ],
                            });
                        }
                    }
                }
            }
            // Permit physical DHCPv4 (UDP 68 <-> 67) and link-local/multicast DHCPv6
            // (UDP 546 <-> 547) even when `allow_lan = false` so Wi-Fi lease renewals
            // and network handovers succeed without losing physical connectivity.
            if family == 4 {
                let dhcp_bcast = Condition::Address(
                    "255.255.255.255/32"
                        .parse()
                        .expect("static IPv4 broadcast prefix"),
                );
                if kind == "packet" {
                    filters.push(Filter {
                        layer,
                        permit: true,
                        conditions: vec![dhcp_bcast],
                    });
                } else {
                    filters.push(Filter {
                        layer,
                        permit: true,
                        conditions: vec![
                            Condition::Protocol(17),
                            Condition::LocalPort(68),
                            Condition::RemotePort(67),
                        ],
                    });
                }
            } else if spec.endpoint.ip.is_ipv6() && kind != "packet" {
                for prefix in ["fe80::/10", "ff02::/16"] {
                    filters.push(Filter {
                        layer,
                        permit: true,
                        conditions: vec![
                            Condition::Address(prefix.parse().expect("static IPv6 prefix")),
                            Condition::Protocol(17),
                            Condition::LocalPort(546),
                            Condition::RemotePort(547),
                        ],
                    });
                }
            }
            if !spec.local_networks.is_empty() {
                filters.push(local_network_permit(spec, kind, family, layer));
            }
            if let Some(permit) = excluded_route_permit(spec, kind, family, layer) {
                filters.push(permit);
            }
            filters.push(Filter {
                layer,
                permit: false,
                conditions: Vec::new(),
            });
        }
        filters.push(Filter {
            layer: if family == 4 { "forward4" } else { "forward6" },
            permit: false,
            conditions: Vec::new(),
        });
    }
    filters
}

/// Boot-time filters installed alongside persistent full-tunnel filters so
/// early TCP/IP traffic during Windows startup before BFE initializes cannot
/// escape outside the tunnel. Boot-time filters disallow ALE app-id conditions
/// and use 8-bit weights per WFP rules.
fn boot_guard_filters(spec: &GuardSpec) -> Vec<Filter> {
    if !spec.split_prefixes.is_empty() {
        return Vec::new();
    }
    let mut filters = Vec::new();
    for family in [4_u8, 6_u8] {
        for kind in ["packet", "transport", "connect", "accept"] {
            let layer = layer_name(kind, family);
            filters.push(Filter {
                layer,
                permit: true,
                conditions: vec![Condition::Loopback],
            });
            filters.push(Filter {
                layer,
                permit: false,
                conditions: Vec::new(),
            });
        }
        filters.push(Filter {
            layer: if family == 4 { "forward4" } else { "forward6" },
            permit: false,
            conditions: Vec::new(),
        });
    }
    filters
}

/// Lets traffic to the local networks of `family` through, except DNS (53)
/// and DNS over TLS (853), which stay in the tunnel. The IP packet layer has
/// no ports; the connection layers decide those flows first.
fn local_network_permit(spec: &GuardSpec, kind: &str, family: u8, layer: &'static str) -> Filter {
    let discovery: &[&str] = if family == 4 {
        &["224.0.0.0/4", "255.255.255.255/32"]
    } else {
        &["fe80::/10", "ff00::/8"]
    };
    let mut conditions = spec
        .local_networks
        .iter()
        .filter(|network| network.addr().is_ipv4() == (family == 4))
        .copied()
        .chain(
            discovery
                .iter()
                .map(|prefix| prefix.parse().expect("static discovery prefix")),
        )
        .map(Condition::Address)
        .collect::<Vec<_>>();
    if kind != "packet" {
        conditions.extend([
            Condition::RemotePortRange(0, 52),
            Condition::RemotePortRange(54, 852),
            Condition::RemotePortRange(854, u16::MAX),
        ]);
    }
    Filter {
        layer,
        permit: true,
        conditions,
    }
}

/// Permits traffic to excluded full-tunnel prefixes of `family` outside the
/// tunnel, except DNS (53) and DNS over TLS (853), without enabling LAN
/// multicast or broadcast discovery.
fn excluded_route_permit(
    spec: &GuardSpec,
    kind: &str,
    family: u8,
    layer: &'static str,
) -> Option<Filter> {
    let mut conditions: Vec<Condition> = spec
        .excluded_routes
        .iter()
        .filter(|network| network.addr().is_ipv4() == (family == 4))
        .copied()
        .map(Condition::Address)
        .collect();
    if conditions.is_empty() {
        return None;
    }
    if kind != "packet" {
        conditions.extend([
            Condition::RemotePortRange(0, 52),
            Condition::RemotePortRange(54, 852),
            Condition::RemotePortRange(854, u16::MAX),
        ]);
    }
    Some(Filter {
        layer,
        permit: true,
        conditions,
    })
}

/// A split tunnel guards only the tunneled prefixes: traffic to them may
/// leave through loopback, the tunnel adapter, or the pinned transport, and
/// is blocked everywhere else. All other destinations keep the host's normal
/// routing, so no catch-all or forwarding blocks are installed, and IPv6
/// layers only when IPv6 prefixes are tunneled. WFP ORs conditions on the
/// same field, so one filter blocks every prefix of a family.
fn split_guard_filters(spec: &GuardSpec) -> Vec<Filter> {
    let mut filters = Vec::new();
    for family in [4_u8, 6_u8] {
        let prefixes = spec
            .split_prefixes
            .iter()
            .filter(|prefix| prefix.addr().is_ipv4() == (family == 4))
            .copied()
            .collect::<Vec<_>>();
        if prefixes.is_empty() {
            continue;
        }
        for kind in ["packet", "transport", "connect", "accept"] {
            let layer = layer_name(kind, family);
            filters.push(Filter {
                layer,
                permit: true,
                conditions: vec![Condition::Loopback],
            });
            if spec.interface_luid != 0 {
                filters.push(Filter {
                    layer,
                    permit: true,
                    conditions: vec![Condition::Interface(spec.interface_luid)],
                });
            }
            if spec.endpoint.ip.is_ipv4() == (family == 4) {
                let endpoint = IpNet::new(spec.endpoint.ip, if family == 4 { 32 } else { 128 })
                    .expect("host prefix");
                if kind == "packet" {
                    filters.push(Filter {
                        layer,
                        permit: true,
                        conditions: vec![Condition::Address(endpoint)],
                    });
                } else {
                    for protocol in [6_u8, 17_u8] {
                        let mut conditions = vec![
                            Condition::Address(endpoint),
                            Condition::Protocol(protocol),
                            Condition::RemotePort(spec.endpoint.port),
                        ];
                        if kind == "connect" || kind == "accept" {
                            conditions.push(Condition::Application(spec.application.clone()));
                        }
                        filters.push(Filter {
                            layer,
                            permit: true,
                            conditions,
                        });
                    }
                }
            }
            filters.push(Filter {
                layer,
                permit: false,
                conditions: prefixes.iter().copied().map(Condition::Address).collect(),
            });
        }
    }
    filters
}

fn layer_name(kind: &str, family: u8) -> &'static str {
    match (kind, family) {
        ("packet", 4) => "packet4",
        ("packet", 6) => "packet6",
        ("transport", 4) => "transport4",
        ("transport", 6) => "transport6",
        ("connect", 4) => "connect4",
        ("connect", 6) => "connect6",
        ("accept", 4) => "accept4",
        ("accept", 6) => "accept6",
        _ => unreachable!("known policy layer"),
    }
}

fn absolute(path: PathBuf) -> Result<PathBuf, NetworkError> {
    let path = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()
            .map(|directory| directory.join(path))
            .map_err(|source| NetworkError::Io {
                action: "resolve network state path",
                source,
            })?
    };
    Ok(clean_path(&path))
}

fn clean_path(path: &Path) -> PathBuf {
    use std::path::Component;

    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                clean.pop();
            }
            component => clean.push(component.as_os_str()),
        }
    }
    clean
}

fn prepare_directory(path: &Path) -> Result<File, NetworkError> {
    let parent = path.parent().ok_or_else(|| {
        NetworkError::Invalid("network state path has no parent directory".to_owned())
    })?;
    prepare_owned_directory(parent).map_err(|source| NetworkError::Io {
        action: "create network ownership directory",
        source,
    })
}

fn read_state(path: &Path) -> Result<Option<NetworkState>, NetworkError> {
    let file = match open_state_file(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(NetworkError::Io {
                action: "read network helper state",
                source,
            });
        }
    };
    secure_open_file(path, &file, "secure network state")?;
    let length = file
        .metadata()
        .map_err(|source| NetworkError::Io {
            action: "inspect network helper state",
            source,
        })?
        .len();
    if length > MAX_STATE_SIZE {
        return Err(NetworkError::Invalid(
            "network recovery journal exceeds 1 MiB".to_owned(),
        ));
    }
    let mut bytes = Vec::with_capacity(length as usize);
    file.take(MAX_STATE_SIZE + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| NetworkError::Io {
            action: "read network helper state",
            source,
        })?;
    if bytes.len() as u64 > MAX_STATE_SIZE {
        return Err(NetworkError::Invalid(
            "network recovery journal exceeds 1 MiB".to_owned(),
        ));
    }
    Ok(Some(serde_json::from_slice(&bytes)?))
}

#[cfg(windows)]
fn prepare_owned_directory(path: &Path) -> std::io::Result<File> {
    paths::prepare_admin_directory(path)
}

#[cfg(not(windows))]
fn prepare_owned_directory(path: &Path) -> std::io::Result<File> {
    fs::create_dir_all(path)?;
    File::open(path)
}

#[cfg(windows)]
fn validate_directory(directory: &File) -> Result<(), NetworkError> {
    paths::validate_admin_directory(directory).map_err(|source| NetworkError::Io {
        action: "validate network ownership directory",
        source,
    })
}

#[cfg(not(windows))]
fn validate_directory(_directory: &File) -> Result<(), NetworkError> {
    Ok(())
}

#[cfg(windows)]
fn open_state_file(path: &Path) -> std::io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt as _;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ};

    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

#[cfg(not(windows))]
fn open_state_file(path: &Path) -> std::io::Result<File> {
    File::open(path)
}

#[cfg(windows)]
fn secure_open_file(_path: &Path, file: &File, action: &'static str) -> Result<(), NetworkError> {
    paths::validate_admin_file(file).map_err(|source| NetworkError::Io { action, source })
}

#[cfg(not(windows))]
fn secure_open_file(_path: &Path, _file: &File, _action: &'static str) -> Result<(), NetworkError> {
    Ok(())
}

fn secure_existing_file(path: &Path, action: &'static str) -> Result<(), NetworkError> {
    let file = open_state_file(path).map_err(|source| NetworkError::Io { action, source })?;
    secure_open_file(path, &file, action)
}

#[cfg(windows)]
fn secure_new_file(path: &Path, file: &File, action: &'static str) -> Result<(), NetworkError> {
    paths::secure_new_admin_file(path, file).map_err(|source| NetworkError::Io { action, source })
}

#[cfg(not(windows))]
fn secure_new_file(_path: &Path, _file: &File, _action: &'static str) -> Result<(), NetworkError> {
    Ok(())
}

fn lock_path(path: &Path) -> PathBuf {
    append_suffix(path, ".lock")
}

fn pending_path(path: &Path) -> PathBuf {
    append_suffix(path, ".pending")
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_owned();
    value.push(suffix);
    PathBuf::from(value)
}

fn remove_if_exists(path: &Path, action: &'static str) -> Result<(), NetworkError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(NetworkError::Io { action, source }),
    }
}

fn combine(
    first: Result<(), NetworkError>,
    second: Result<(), NetworkError>,
) -> Result<(), NetworkError> {
    match (first, second) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(first), Err(second)) => Err(NetworkError::Combined(format!("{first}; {second}"))),
    }
}

#[cfg(windows)]
async fn invoke_powershell<I>(state_path: &Path, arguments: I) -> Result<String, NetworkError>
where
    I: IntoIterator<Item = OsString>,
{
    use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

    let arguments = arguments.into_iter().collect::<Vec<_>>();
    let operation = arguments
        .first()
        .ok_or_else(|| NetworkError::Invalid("network helper operation is required".to_owned()))?;
    let passed_state = arguments
        .get(1)
        .ok_or_else(|| NetworkError::Invalid("network helper state path is required".to_owned()))?;
    if Path::new(passed_state) != state_path {
        return Err(NetworkError::Invalid(
            "network helper state path does not match".to_owned(),
        ));
    }
    let operation_text = operation.to_string_lossy();
    let expected = match operation_text.as_ref() {
        "prepare" | "down" | "retire-interface" => 2,
        "configure-interface" | "up" => 8,
        _ => {
            return Err(NetworkError::Invalid(
                "invalid network helper operation".to_owned(),
            ))
        }
    };
    if arguments.len() != expected {
        return Err(NetworkError::Invalid(
            "invalid network helper arguments".to_owned(),
        ));
    }
    let system_directory = paths::system_directory().map_err(|source| NetworkError::Io {
        action: "locate trusted Windows system directory",
        source,
    })?;
    let windows_directory = system_directory.parent().ok_or_else(|| {
        NetworkError::Invalid("Windows system directory has no parent".to_owned())
    })?;
    let powershell = system_directory
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    let powershell_directory = powershell.parent().expect("PowerShell path has a parent");
    let trusted_path = std::env::join_paths([system_directory.as_path(), powershell_directory])
        .map_err(|error| NetworkError::Invalid(format!("build trusted Windows PATH: {error}")))?;
    let module_path = powershell_directory.join("Modules");
    let windows_temp = windows_directory.join("Temp");
    let system_drive = windows_directory
        .components()
        .next()
        .map(|component| component.as_os_str().to_os_string());
    let mut command = Command::new(powershell);
    command
        .arg("-NoProfile")
        .arg("-NonInteractive")
        .arg("-ExecutionPolicy")
        .arg("Bypass")
        .arg("-Command")
        .arg(POWERSHELL_BOOTSTRAP)
        .current_dir(&system_directory)
        .env_clear()
        .env("SystemRoot", windows_directory)
        .env("WINDIR", windows_directory)
        .env("PATH", trusted_path)
        .env("PATHEXT", ".COM;.EXE;.BAT;.CMD")
        .env("ComSpec", system_directory.join("cmd.exe"))
        .env("PSModulePath", module_path)
        .env("TEMP", &windows_temp)
        .env("TMP", windows_temp)
        .env("PORTA_NETWORK_OPERATION", operation)
        .env("PORTA_NETWORK_STATE_PATH", state_path)
        .env(
            "PORTA_NETWORK_ADDRESS_CIDR",
            arguments.get(2).map_or_else(OsString::new, Clone::clone),
        )
        .env(
            "PORTA_NETWORK_DNS_SERVER",
            arguments.get(3).map_or_else(OsString::new, Clone::clone),
        )
        .env(
            "PORTA_NETWORK_MTU",
            arguments
                .get(4)
                .cloned()
                .unwrap_or_else(|| OsString::from("1100")),
        )
        .env(
            "PORTA_NETWORK_ROUTES",
            arguments.get(5).map_or_else(OsString::new, Clone::clone),
        )
        .env(
            "PORTA_NETWORK_DNS_DOMAINS",
            arguments.get(6).map_or_else(OsString::new, Clone::clone),
        )
        .env(
            "PORTA_NETWORK_ADDRESS6_CIDR",
            arguments.get(7).map_or_else(OsString::new, Clone::clone),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .kill_on_drop(true);
    if let Some(system_drive) = system_drive {
        command.env("SystemDrive", system_drive);
    }
    let output = timeout(COMMAND_TIMEOUT, async move {
        let mut child = command.spawn()?;
        let mut stdin = child.stdin.take().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "network helper standard input is unavailable",
            )
        })?;
        stdin.write_all(NETWORK_SCRIPT.as_bytes()).await?;
        stdin.shutdown().await?;
        drop(stdin);
        child.wait_with_output().await
    })
    .await
    .map_err(|_| NetworkError::Command {
        command: "network helper".to_owned(),
        detail: "timed out after 20 seconds".to_owned(),
    })?
    .map_err(|source| NetworkError::Io {
        action: "start network helper",
        source,
    })?;
    if !output.status.success() {
        let detail = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout).trim(),
            String::from_utf8_lossy(&output.stderr)
        );
        return Err(NetworkError::Command {
            command: "network helper".to_owned(),
            detail: detail.trim().to_owned(),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(not(windows))]
async fn invoke_powershell<I>(_state_path: &Path, _arguments: I) -> Result<String, NetworkError>
where
    I: IntoIterator<Item = OsString>,
{
    Err(NetworkError::Unsupported)
}

#[cfg(windows)]
fn open_lock(path: &Path) -> Result<File, NetworkError> {
    use fs2::FileExt;
    use std::os::windows::fs::OpenOptionsExt as _;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };

    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let (file, created) = match options.create_new(true).open(path) {
        Ok(file) => (file, true),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            options.create_new(false);
            (
                options.open(path).map_err(|source| NetworkError::Io {
                    action: "open network ownership lock",
                    source,
                })?,
                false,
            )
        }
        Err(source) => {
            return Err(NetworkError::Io {
                action: "open network ownership lock",
                source,
            });
        }
    };
    if created {
        secure_new_file(path, &file, "secure network ownership lock")?;
    } else {
        paths::adopt_admin_file(path, &file).map_err(|source| NetworkError::Io {
            action: "secure network ownership lock",
            source,
        })?;
    }
    FileExt::try_lock_exclusive(&file).map_err(|source| {
        if source.kind() == std::io::ErrorKind::WouldBlock {
            NetworkError::StateInUse
        } else {
            NetworkError::Io {
                action: "lock network ownership",
                source,
            }
        }
    })?;
    Ok(file)
}

#[cfg(not(windows))]
fn open_lock(path: &Path) -> Result<File, NetworkError> {
    OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(path)
        .map_err(|source| NetworkError::Io {
            action: "open network ownership lock",
            source,
        })
}

#[cfg(windows)]
fn unlock_file(file: &File) -> Result<(), NetworkError> {
    use fs2::FileExt;

    FileExt::unlock(file).map_err(|source| NetworkError::Io {
        action: "unlock network ownership",
        source,
    })
}

#[cfg(not(windows))]
fn unlock_file(_file: &File) -> Result<(), NetworkError> {
    Ok(())
}

#[cfg(windows)]
fn replace_journal(source: &Path, destination: &Path) -> Result<(), NetworkError> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let source: Vec<u16> = source.as_os_str().encode_wide().chain(Some(0)).collect();
    let destination: Vec<u16> = destination
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    let result = unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if result == 0 {
        return Err(NetworkError::Io {
            action: "replace network state",
            source: std::io::Error::last_os_error(),
        });
    }
    Ok(())
}

#[cfg(not(windows))]
fn replace_journal(source: &Path, destination: &Path) -> Result<(), NetworkError> {
    fs::rename(source, destination).map_err(|source| NetworkError::Io {
        action: "replace network state",
        source,
    })
}

#[cfg(windows)]
fn native_interface_luid(name: &str) -> Result<u64, NetworkError> {
    use std::os::windows::ffi::OsStrExt as _;
    use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceAliasToLuid;
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    let name: Vec<u16> = OsStr::new(name).encode_wide().chain(Some(0)).collect();
    let mut luid = NET_LUID_LH::default();
    let code = unsafe { ConvertInterfaceAliasToLuid(name.as_ptr(), &mut luid) };
    if code != 0 {
        return Err(NetworkError::Windows {
            action: "resolve tunnel interface LUID",
            code,
        });
    }
    let value = unsafe { luid.Value };
    if value == 0 {
        return Err(NetworkError::Invalid(
            "tunnel interface LUID is zero".to_owned(),
        ));
    }
    Ok(value)
}

#[cfg(not(windows))]
fn native_interface_luid(_name: &str) -> Result<u64, NetworkError> {
    Err(NetworkError::Unsupported)
}

/// Whether `network` is private: RFC 1918, link-local, or IPv6 unique local.
fn is_private_network(network: &IpNet) -> bool {
    match network {
        IpNet::V4(network) => {
            (network.addr().is_private() || network.addr().is_link_local())
                && network.prefix_len() >= 8
        }
        IpNet::V6(network) => {
            network.addr().segments()[0] & 0xfe00 == 0xfc00 && network.prefix_len() >= 48
        }
    }
}

/// Private networks the host reaches directly (on-link routes) through
/// adapters other than the tunnel's, which do not contain `excluded`.
#[cfg(windows)]
fn native_local_networks(
    tunnel_luid: u64,
    excluded: &[std::net::IpAddr],
) -> Result<Vec<String>, NetworkError> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpForwardTable2, MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};

    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let code = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) };
    if code != 0 {
        return Err(NetworkError::Windows {
            action: "read the routing table",
            code,
        });
    }
    let rows = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
    };
    let mut networks = Vec::new();
    for row in rows {
        if unsafe { row.InterfaceLuid.Value } == tunnel_luid {
            continue;
        }
        let prefix = &row.DestinationPrefix;
        let length = prefix.PrefixLength;
        let (network, on_link) = unsafe {
            match prefix.Prefix.si_family {
                AF_INET => {
                    let address = std::net::Ipv4Addr::from(u32::from_be(
                        prefix.Prefix.Ipv4.sin_addr.S_un.S_addr,
                    ));
                    let next_hop = u32::from_be(row.NextHop.Ipv4.sin_addr.S_un.S_addr);
                    (
                        ipnet::Ipv4Net::new(address, length).ok().map(IpNet::V4),
                        next_hop == 0,
                    )
                }
                AF_INET6 => {
                    let address = std::net::Ipv6Addr::from(prefix.Prefix.Ipv6.sin6_addr.u.Byte);
                    let next_hop = std::net::Ipv6Addr::from(row.NextHop.Ipv6.sin6_addr.u.Byte);
                    (
                        ipnet::Ipv6Net::new(address, length).ok().map(IpNet::V6),
                        next_hop.is_unspecified(),
                    )
                }
                _ => (None, false),
            }
        };
        let Some(network) = network.map(|network| network.trunc()) else {
            continue;
        };
        if on_link
            && is_private_network(&network)
            && !excluded.iter().any(|address| network.contains(address))
        {
            networks.push(network.to_string());
        }
    }
    unsafe { FreeMibTable(table.cast()) };
    networks.sort();
    networks.dedup();
    Ok(networks)
}

#[cfg(not(windows))]
fn native_local_networks(
    _tunnel_luid: u64,
    _excluded: &[std::net::IpAddr],
) -> Result<Vec<String>, NetworkError> {
    Err(NetworkError::Unsupported)
}

#[cfg(windows)]
fn native_interface_guid(luid: u64) -> Result<String, NetworkError> {
    use windows_sys::core::GUID;
    use windows_sys::Win32::NetworkManagement::IpHelper::ConvertInterfaceLuidToGuid;
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    let luid = NET_LUID_LH { Value: luid };
    let mut guid = GUID::default();
    let code = unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) };
    if code != 0 {
        return Err(NetworkError::Windows {
            action: "resolve tunnel interface GUID",
            code,
        });
    }
    if guid.data1 == 0 && guid.data2 == 0 && guid.data3 == 0 && guid.data4 == [0; 8] {
        return Err(NetworkError::Invalid(
            "tunnel interface GUID is zero".to_owned(),
        ));
    }
    Ok(format_guid(guid))
}

#[cfg(not(windows))]
fn native_interface_guid(_luid: u64) -> Result<String, NetworkError> {
    Err(NetworkError::Unsupported)
}

/// An address family of the tunnel interface's IP configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Family {
    Ipv4,
    Ipv6,
}

#[cfg(windows)]
impl Family {
    fn native(self) -> windows_sys::Win32::Networking::WinSock::ADDRESS_FAMILY {
        use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
        match self {
            Self::Ipv4 => AF_INET,
            Self::Ipv6 => AF_INET6,
        }
    }
}

#[cfg(windows)]
fn native_interface_mtu(luid: u64, family: Family) -> Result<u32, NetworkError> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetIpInterfaceEntry, MIB_IPINTERFACE_ROW,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    let mut row = MIB_IPINTERFACE_ROW {
        Family: family.native(),
        InterfaceLuid: NET_LUID_LH { Value: luid },
        ..Default::default()
    };
    let code = unsafe { GetIpInterfaceEntry(&mut row) };
    if code != 0 {
        return Err(NetworkError::Windows {
            action: "GetIpInterfaceEntry",
            code,
        });
    }
    Ok(row.NlMtu)
}

#[cfg(not(windows))]
fn native_interface_mtu(_luid: u64, _family: Family) -> Result<u32, NetworkError> {
    Err(NetworkError::Unsupported)
}

#[cfg(windows)]
fn set_native_interface_mtu(luid: u64, family: Family, mtu: u32) -> Result<(), NetworkError> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetIpInterfaceEntry, SetIpInterfaceEntry, MIB_IPINTERFACE_ROW,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;

    let mut row = MIB_IPINTERFACE_ROW {
        Family: family.native(),
        InterfaceLuid: NET_LUID_LH { Value: luid },
        ..Default::default()
    };
    let code = unsafe { GetIpInterfaceEntry(&mut row) };
    if code != 0 {
        return Err(NetworkError::Windows {
            action: "GetIpInterfaceEntry before update",
            code,
        });
    }
    row.NlMtu = mtu;
    row.SitePrefixLength = 0;
    let code = unsafe { SetIpInterfaceEntry(&mut row) };
    if code != 0 {
        return Err(NetworkError::Windows {
            action: "SetIpInterfaceEntry",
            code,
        });
    }
    Ok(())
}

#[cfg(not(windows))]
fn set_native_interface_mtu(_luid: u64, _family: Family, _mtu: u32) -> Result<(), NetworkError> {
    Err(NetworkError::Unsupported)
}

#[cfg(windows)]
fn replace_guard(spec: &GuardSpec) -> Result<(), NetworkError> {
    with_wfp_transaction(|engine| install_guard(engine, spec))
}

#[cfg(not(windows))]
fn replace_guard(_spec: &GuardSpec) -> Result<(), NetworkError> {
    Err(NetworkError::Unsupported)
}

#[cfg(windows)]
fn remove_guard(owner: &str) -> Result<(), NetworkError> {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmSubLayerDeleteByKey0;

    with_wfp_transaction(|engine| {
        delete_filters(engine, owner)?;
        let key = guid_from_key(&object_key(owner, -1));
        let code = unsafe { FwpmSubLayerDeleteByKey0(engine, &key) };
        if code != 0 && code != 0x8032_0007 {
            return Err(NetworkError::Windows {
                action: "remove owned WFP sublayer",
                code,
            });
        }
        Ok(())
    })
}

#[cfg(not(windows))]
fn remove_guard(_owner: &str) -> Result<(), NetworkError> {
    Err(NetworkError::Unsupported)
}

#[cfg(windows)]
fn with_wfp_transaction(
    change: impl FnOnce(windows_sys::Win32::Foundation::HANDLE) -> Result<(), NetworkError>,
) -> Result<(), NetworkError> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmEngineClose0, FwpmEngineOpen0, FwpmTransactionAbort0, FwpmTransactionBegin0,
        FwpmTransactionCommit0,
    };
    use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

    let mut engine: HANDLE = null_mut();
    let code = unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), null(), &mut engine) };
    if code != 0 {
        return Err(NetworkError::Windows {
            action: "FwpmEngineOpen0",
            code,
        });
    }
    let result = (|| {
        let code = unsafe { FwpmTransactionBegin0(engine, 0) };
        if code != 0 {
            return Err(NetworkError::Windows {
                action: "FwpmTransactionBegin0",
                code,
            });
        }
        match change(engine) {
            Ok(()) => {
                let code = unsafe { FwpmTransactionCommit0(engine) };
                if code == 0 {
                    Ok(())
                } else {
                    unsafe {
                        FwpmTransactionAbort0(engine);
                    }
                    Err(NetworkError::Windows {
                        action: "FwpmTransactionCommit0",
                        code,
                    })
                }
            }
            Err(error) => {
                unsafe {
                    FwpmTransactionAbort0(engine);
                }
                Err(error)
            }
        }
    })();
    let close = unsafe { FwpmEngineClose0(engine) };
    combine(
        result,
        if close == 0 {
            Ok(())
        } else {
            Err(NetworkError::Windows {
                action: "FwpmEngineClose0",
                code: close,
            })
        },
    )
}

#[cfg(windows)]
fn delete_filters(
    engine: windows_sys::Win32::Foundation::HANDLE,
    owner: &str,
) -> Result<(), NetworkError> {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmFilterDeleteByKey0;

    for index in 0..(MAX_GUARD_FILTERS + MAX_BOOT_FILTERS) {
        let key = guid_from_key(&object_key(owner, index as i32));
        let code = unsafe { FwpmFilterDeleteByKey0(engine, &key) };
        if code != 0 && code != 0x8032_0003 {
            return Err(NetworkError::Windows {
                action: "remove owned WFP filter",
                code,
            });
        }
    }
    Ok(())
}

#[cfg(windows)]
fn install_guard(
    engine: windows_sys::Win32::Foundation::HANDLE,
    spec: &GuardSpec,
) -> Result<(), NetworkError> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt as _;
    use std::ptr::{null_mut, NonNull};
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FWPM_DISPLAY_DATA0, FWPM_SUBLAYER0,
        FWPM_SUBLAYER_FLAG_PERSISTENT, FWP_BYTE_BLOB,
    };

    let policy = guard_filters(spec);
    if policy.len() > MAX_GUARD_FILTERS {
        return Err(NetworkError::Invalid("too many guard filters".to_owned()));
    }
    let path: Vec<u16> = OsStr::new(&spec.application)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let mut app_id: *mut FWP_BYTE_BLOB = null_mut();
    let code = unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut app_id) };
    if code != 0 {
        return Err(NetworkError::Windows {
            action: "FwpmGetAppIdFromFileName0",
            code,
        });
    }
    let app_id = NonNull::new(app_id).ok_or_else(|| {
        NetworkError::Invalid("WFP returned an empty application identity".to_owned())
    })?;
    struct AppId(*mut c_void);
    impl Drop for AppId {
        fn drop(&mut self) {
            unsafe {
                windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmFreeMemory0(
                    &mut self.0,
                );
            }
        }
    }
    let _app_id_guard = AppId(app_id.as_ptr().cast());

    let mut name: Vec<u16> = OsStr::new("Porta persistent full-tunnel guard")
        .encode_wide()
        .chain(Some(0))
        .collect();
    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: guid_from_key(&object_key(&spec.key, -1)),
        displayData: FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: null_mut(),
        },
        flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
        weight: u16::MAX,
        ..Default::default()
    };
    let code = unsafe { FwpmSubLayerAdd0(engine, &sublayer, null_mut()) };
    if code != 0 && code != 0x8032_0009 {
        return Err(NetworkError::Windows {
            action: "add persistent WFP sublayer",
            code,
        });
    }
    delete_filters(engine, &spec.key)?;
    for (index, filter) in policy.iter().enumerate() {
        add_guard_filter(
            engine,
            &spec.key,
            index,
            filter,
            name.as_mut_ptr(),
            app_id.as_ptr(),
        )
        .map_err(|error| {
            NetworkError::Combined(format!("install {} filter {index}: {error}", filter.layer))
        })?;
    }
    let boot_policy = boot_guard_filters(spec);
    if boot_policy.len() > MAX_BOOT_FILTERS {
        return Err(NetworkError::Invalid(
            "too many boot-time guard filters".to_owned(),
        ));
    }
    for (offset, filter) in boot_policy.iter().enumerate() {
        let index = MAX_GUARD_FILTERS + offset;
        add_boot_guard_filter(engine, &spec.key, index, filter, name.as_mut_ptr()).map_err(
            |error| {
                NetworkError::Combined(format!(
                    "install {} boot-time filter {index}: {error}",
                    filter.layer
                ))
            },
        )?;
    }
    drop(_app_id_guard);
    Ok(())
}

#[cfg(windows)]
fn add_boot_guard_filter(
    engine: windows_sys::Win32::Foundation::HANDLE,
    owner: &str,
    index: usize,
    rule: &Filter,
    name: *mut u16,
) -> Result<(), NetworkError> {
    use std::ptr::null_mut;
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmFilterAdd0, FWPM_ACTION0, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_FLAG_BOOTTIME,
        FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_UINT8, FWP_VALUE0, FWP_VALUE0_0,
    };

    let mut conditions = NativeConditions::new(&rule.conditions, null_mut());
    let filter = FWPM_FILTER0 {
        filterKey: guid_from_key(&object_key(owner, index as i32)),
        displayData: FWPM_DISPLAY_DATA0 {
            name,
            description: null_mut(),
        },
        flags: FWPM_FILTER_FLAG_BOOTTIME,
        layerKey: layer_guid(rule.layer),
        subLayerKey: guid_from_key(&object_key(owner, -1)),
        weight: FWP_VALUE0 {
            r#type: FWP_UINT8,
            Anonymous: FWP_VALUE0_0 {
                uint8: if rule.permit { 15 } else { 1 },
            },
        },
        numFilterConditions: conditions.values.len() as u32,
        filterCondition: if conditions.values.is_empty() {
            null_mut()
        } else {
            conditions.values.as_mut_ptr()
        },
        action: FWPM_ACTION0 {
            r#type: if rule.permit {
                FWP_ACTION_PERMIT
            } else {
                FWP_ACTION_BLOCK
            },
            ..FWPM_ACTION0::default()
        },
        ..Default::default()
    };
    let code = unsafe { FwpmFilterAdd0(engine, &filter, null_mut(), null_mut()) };
    if code != 0 {
        return Err(NetworkError::Windows {
            action: "FwpmFilterAdd0(boottime)",
            code,
        });
    }
    Ok(())
}

#[cfg(windows)]
fn add_guard_filter(
    engine: windows_sys::Win32::Foundation::HANDLE,
    owner: &str,
    index: usize,
    rule: &Filter,
    name: *mut u16,
    app_id: *mut windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_BYTE_BLOB,
) -> Result<(), NetworkError> {
    use std::ptr::null_mut;
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
        FwpmFilterAdd0, FWPM_ACTION0, FWPM_DISPLAY_DATA0, FWPM_FILTER0,
        FWPM_FILTER_FLAG_PERSISTENT, FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_UINT64, FWP_VALUE0,
        FWP_VALUE0_0,
    };

    let mut conditions = NativeConditions::new(&rule.conditions, app_id);
    let mut weight = Box::new(if rule.permit { 100_u64 } else { 1_u64 });
    let filter = FWPM_FILTER0 {
        filterKey: guid_from_key(&object_key(owner, index as i32)),
        displayData: FWPM_DISPLAY_DATA0 {
            name,
            description: null_mut(),
        },
        flags: FWPM_FILTER_FLAG_PERSISTENT,
        layerKey: layer_guid(rule.layer),
        subLayerKey: guid_from_key(&object_key(owner, -1)),
        weight: FWP_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_VALUE0_0 {
                uint64: weight.as_mut(),
            },
        },
        numFilterConditions: conditions.values.len() as u32,
        filterCondition: if conditions.values.is_empty() {
            null_mut()
        } else {
            conditions.values.as_mut_ptr()
        },
        action: FWPM_ACTION0 {
            r#type: if rule.permit {
                FWP_ACTION_PERMIT
            } else {
                FWP_ACTION_BLOCK
            },
            ..FWPM_ACTION0::default()
        },
        ..Default::default()
    };
    let code = unsafe { FwpmFilterAdd0(engine, &filter, null_mut(), null_mut()) };
    if code != 0 {
        return Err(NetworkError::Windows {
            action: "FwpmFilterAdd0",
            code,
        });
    }
    Ok(())
}

#[cfg(windows)]
#[allow(clippy::vec_box)] // WFP condition values retain pointers into these stable allocations.
struct NativeConditions {
    values: Vec<
        windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_FILTER_CONDITION0,
    >,
    _luids: Vec<Box<u64>>,
    _v4_masks: Vec<
        Box<windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_V4_ADDR_AND_MASK>,
    >,
    _v6_masks: Vec<
        Box<windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_V6_ADDR_AND_MASK>,
    >,
    _ranges: Vec<Box<windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_RANGE0>>,
}

#[cfg(windows)]
impl NativeConditions {
    fn new(
        input: &[Condition],
        app_id: *mut windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_BYTE_BLOB,
    ) -> Self {
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FWPM_FILTER_CONDITION0, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_FLAG_IS_LOOPBACK,
            FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_MATCH_FLAGS_ALL_SET,
            FWP_UINT16, FWP_UINT32, FWP_UINT64, FWP_UINT8, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK,
            FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
        };

        let mut result = Self {
            values: Vec::with_capacity(input.len()),
            _luids: Vec::new(),
            _v4_masks: Vec::new(),
            _v6_masks: Vec::new(),
            _ranges: Vec::new(),
        };
        for condition in input {
            let mut native = FWPM_FILTER_CONDITION0 {
                matchType: FWP_MATCH_EQUAL,
                ..Default::default()
            };
            match condition {
                Condition::Loopback => {
                    native.fieldKey = condition_guid("loopback");
                    native.matchType = FWP_MATCH_FLAGS_ALL_SET;
                    native.conditionValue = FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT32,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                        },
                    };
                }
                Condition::Interface(luid) => {
                    native.fieldKey = condition_guid("interface");
                    let mut value = Box::new(*luid);
                    native.conditionValue = FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT64,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint64: value.as_mut(),
                        },
                    };
                    result._luids.push(value);
                }
                Condition::Application(_) => {
                    native.fieldKey = condition_guid("application");
                    native.conditionValue = FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
                    };
                }
                Condition::Protocol(protocol) => {
                    native.fieldKey = condition_guid("protocol");
                    native.conditionValue = FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint8: *protocol },
                    };
                }
                Condition::RemotePortRange(low, high) => {
                    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
                        FWP_MATCH_RANGE, FWP_RANGE0, FWP_RANGE_TYPE, FWP_VALUE0, FWP_VALUE0_0,
                    };
                    native.fieldKey = condition_guid("port");
                    native.matchType = FWP_MATCH_RANGE;
                    let value = |port: u16| FWP_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_VALUE0_0 { uint16: port },
                    };
                    let mut range = Box::new(FWP_RANGE0 {
                        valueLow: value(*low),
                        valueHigh: value(*high),
                    });
                    native.conditionValue = FWP_CONDITION_VALUE0 {
                        r#type: FWP_RANGE_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            rangeValue: range.as_mut(),
                        },
                    };
                    result._ranges.push(range);
                }
                Condition::RemotePort(port) | Condition::LocalPort(port) => {
                    native.fieldKey =
                        condition_guid(if matches!(condition, Condition::RemotePort(_)) {
                            "port"
                        } else {
                            "local-port"
                        });
                    native.conditionValue = FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_CONDITION_VALUE0_0 { uint16: *port },
                    };
                }
                Condition::Address(prefix) => match prefix {
                    IpNet::V4(prefix) => {
                        native.fieldKey = condition_guid("address");
                        let bits = prefix.prefix_len();
                        let mut mask = Box::new(FWP_V4_ADDR_AND_MASK {
                            addr: u32::from_be_bytes(prefix.addr().octets()),
                            mask: if bits == 0 {
                                0
                            } else {
                                u32::MAX << (32 - bits)
                            },
                        });
                        native.conditionValue = FWP_CONDITION_VALUE0 {
                            r#type: FWP_V4_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                v4AddrMask: mask.as_mut(),
                            },
                        };
                        result._v4_masks.push(mask);
                    }
                    IpNet::V6(prefix) => {
                        native.fieldKey = condition_guid("address");
                        let mut mask = Box::new(FWP_V6_ADDR_AND_MASK {
                            addr: prefix.addr().octets(),
                            prefixLength: prefix.prefix_len(),
                        });
                        native.conditionValue = FWP_CONDITION_VALUE0 {
                            r#type: FWP_V6_ADDR_MASK,
                            Anonymous: FWP_CONDITION_VALUE0_0 {
                                v6AddrMask: mask.as_mut(),
                            },
                        };
                        result._v6_masks.push(mask);
                    }
                },
            }
            result.values.push(native);
        }
        result
    }
}

#[cfg(windows)]
fn layer_guid(layer: &str) -> windows_sys::core::GUID {
    guid_from_key(match layer {
        "packet4" => "1e5c9fae-8a84-4135-a331-950b54229ecd",
        "packet6" => "a3b3ab6b-3564-488c-9117-f34e82142763",
        "transport4" => "09e61aea-d214-46e2-9b21-b26b0b2f28c8",
        "transport6" => "e1735bde-013f-4655-b351-a49e15762df0",
        "connect4" => "c38d57d1-05a7-4c33-904f-7fbceee60e82",
        "connect6" => "4a72393b-319f-44bc-84c3-ba54dcb3b6b4",
        "accept4" => "e1cd9fe7-f4b5-4273-96c0-592e487b8650",
        "accept6" => "a3b42c97-9f04-4672-b87e-cee9c483257f",
        "forward4" => "a82acc24-4ee1-4ee1-b465-fd1d25cb10a4",
        "forward6" => "7b964818-19c7-493a-b71f-832c3684d28c",
        _ => unreachable!("known WFP layer"),
    })
}

#[cfg(windows)]
fn condition_guid(condition: &str) -> windows_sys::core::GUID {
    guid_from_key(match condition {
        "interface" => "4cd62a49-59c3-4969-b7f3-bda5d32890a4",
        "application" => "d78e1e87-8644-4ea5-9437-d809ecefc971",
        "address" => "b235ae9a-1d64-49b8-a44c-5ff3d9095045",
        "port" => "c35a604d-d22b-4e1a-91b4-68f674ee674b",
        "local-port" => "0c1ba1af-5765-453f-af22-a8f791ac775b",
        "protocol" => "3971ef2b-623e-4f9a-8cb1-6e79b806b9a7",
        "loopback" => "632ce23b-5167-435c-86d7-e903684aa80c",
        _ => unreachable!("known WFP condition"),
    })
}

fn parse_guid(value: &str) -> Option<[u8; 16]> {
    let value = value
        .strip_prefix('{')
        .and_then(|value| value.strip_suffix('}'))
        .unwrap_or(value);
    if value.len() != 36
        || value.as_bytes().get(8) != Some(&b'-')
        || value.as_bytes().get(13) != Some(&b'-')
        || value.as_bytes().get(18) != Some(&b'-')
        || value.as_bytes().get(23) != Some(&b'-')
    {
        return None;
    }
    let compact = value.replace('-', "");
    let decoded = hex::decode(compact).ok()?;
    decoded.try_into().ok()
}

#[cfg(windows)]
fn guid_from_key(value: &str) -> windows_sys::core::GUID {
    let bytes = parse_guid(value).expect("static or generated GUID");
    windows_sys::core::GUID::from_u128(u128::from_be_bytes(bytes))
}

#[cfg(windows)]
fn format_guid(guid: windows_sys::core::GUID) -> String {
    format!(
        "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{}}}",
        guid.data1,
        guid.data2,
        guid.data3,
        guid.data4[0],
        guid.data4[1],
        hex::encode(&guid.data4[2..])
    )
}

fn is_zero_i32(value: &i32) -> bool {
    *value == 0
}

fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[cfg(windows)]
    async fn native_script(script: &str) -> std::process::Output {
        let powershell = paths::system_directory()
            .unwrap()
            .join(r"WindowsPowerShell\v1.0\powershell.exe");
        // Cold Windows PowerShell startup under parallel cargo test load on CI
        // runners can occasionally exceed production COMMAND_TIMEOUT.
        timeout(Duration::from_secs(60), async {
            let mut child = Command::new(powershell)
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    POWERSHELL_BOOTSTRAP,
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .spawn()
                .unwrap();
            let mut stdin = child.stdin.take().unwrap();
            stdin.write_all(script.as_bytes()).await.unwrap();
            stdin.shutdown().await.unwrap();
            drop(stdin);
            child.wait_with_output().await.unwrap()
        })
        .await
        .expect("PowerShell bootstrap timed out")
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn native_powershell_bootstrap_executes_one_eof_terminated_script() {
        let output = native_script(
            "if ($true) {\n    Write-Output 'multiline-é'\n}\nreturn\nWrite-Output 'unreachable'",
        )
        .await;
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("multiline-"), "{output:?}");
        assert!(!stdout.contains("unreachable"), "{output:?}");

        let output = native_script("if ($true) {\n    throw 'bootstrap-failure'\n}").await;
        assert!(!output.status.success(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("bootstrap-failure"),
            "{output:?}"
        );
    }

    #[cfg(windows)]
    struct WfpAllocation<T>(*mut T);

    #[cfg(windows)]
    impl<T> WfpAllocation<T> {
        fn get(&self) -> Result<&T, NetworkError> {
            unsafe { self.0.as_ref() }
                .ok_or_else(|| NetworkError::Invalid("BFE returned a null object".to_owned()))
        }
    }

    #[cfg(windows)]
    impl<T> Drop for WfpAllocation<T> {
        fn drop(&mut self) {
            if self.0.is_null() {
                return;
            }
            let mut raw = self.0.cast();
            unsafe {
                windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FwpmFreeMemory0(
                    &mut raw,
                );
            }
        }
    }

    fn test_state() -> NetworkState {
        NetworkState {
            version: NATIVE_MTU_STATE_VERSION,
            interface: "Porta".to_owned(),
            server_ip: "192.0.2.1".to_owned(),
            guard_key: "{aaaaaaaa-aaaa-5aaa-8aaa-aaaaaaaaaaaa}".to_owned(),
            endpoint: EndpointState {
                ip: "192.0.2.1".parse().unwrap(),
                port: 443,
            },
            application: r"C:\Porta\porta.exe".to_owned(),
            interface_luid: 77,
            interface_index: 77,
            interface_guid: "{77777777-7777-7777-7777-777777777777}".to_owned(),
            original_dhcp: "Disabled".to_owned(),
            addresses: vec!["10.0.0.2/24".to_owned()],
            routes: vec![RouteState {
                kind: "escape".to_owned(),
                prefix: "192.0.2.1/32".to_owned(),
                interface_index: 7,
                interface_guid: "{11111111-1111-1111-1111-111111111111}".to_owned(),
                next_hop: "192.0.2.254".to_owned(),
                metric: 1,
            }],
            dns: Some(DnsState {
                interface_index: 77,
                automatic: false,
                original: vec!["9.9.9.9".to_owned()],
                applied: "1.1.1.1".to_owned(),
                pending: String::new(),
                original_metric: None,
                automatic_metric: false,
            }),
            mtu: Some(MtuState {
                original: 1500,
                applied: 1280,
                pending: 0,
            }),
            split_prefixes: Vec::new(),
            nrpt_domains: Vec::new(),
            mtu6: None,
            local_networks: Vec::new(),
            excluded_routes: Vec::new(),
            tunnel_prefixes: Vec::new(),
            guard_active: true,
            recovery_endpoints: Vec::new(),
        }
    }

    #[cfg(windows)]
    fn native_journal_replacements_preserve_guards_and_recovery() {
        use std::os::windows::ffi::OsStrExt as _;
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION};
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };

        let temporary = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let path = temporary.path().join("guarded").join("network-state.json");
        let mut manager = NetworkManager::open(path.clone()).unwrap();
        let directory_guard = paths::prepare_admin_directory(path.parent().unwrap()).unwrap();
        manager.acquire().unwrap();
        manager.state = test_state();
        manager.persist().expect("create guarded recovery journal");
        assert_eq!(read_state(&path).unwrap().unwrap(), manager.state);

        let previous = fs::read(&path).unwrap();
        let pending = pending_path(&path);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&pending)
            .unwrap();
        secure_new_file(&pending, &file, "secure regression journal").unwrap();
        file.write_all(&previous).unwrap();
        file.sync_all().unwrap();
        drop(file);
        let source: Vec<u16> = pending.as_os_str().encode_wide().chain(Some(0)).collect();
        let destination: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let legacy_directory_guard = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path.parent().unwrap())
            .unwrap();
        let legacy = unsafe {
            MoveFileExW(
                source.as_ptr(),
                destination.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        assert_eq!(
            legacy, 0,
            "legacy rename must reproduce the guarded-directory conflict"
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(ERROR_SHARING_VIOLATION as i32)
        );
        assert_eq!(fs::read(&path).unwrap(), previous);
        fs::remove_file(&pending).unwrap();
        drop(legacy_directory_guard);

        for mtu in [1360, 1400, 1280] {
            manager.state.mtu.as_mut().unwrap().pending = mtu;
            manager.persist().expect("replace guarded recovery journal");
            assert_eq!(read_state(&path).unwrap().unwrap(), manager.state);
            assert!(!pending_path(&path).exists());
        }

        let previous = fs::read(&path).unwrap();
        let reader = open_state_file(&path).unwrap();
        let overwrite = OpenOptions::new().write(true).open(&path).unwrap_err();
        assert_eq!(
            overwrite.raw_os_error(),
            Some(ERROR_SHARING_VIOLATION as i32)
        );
        manager.state.mtu.as_mut().unwrap().pending = 1300;
        let failure = manager.persist().unwrap_err();
        assert!(
            matches!(failure, NetworkError::Io { ref source, .. }
                if source.raw_os_error().is_some_and(|code|
                    code == ERROR_ACCESS_DENIED as i32
                        || code == ERROR_SHARING_VIOLATION as i32)),
            "{failure}"
        );
        assert_eq!(fs::read(&path).unwrap(), previous);
        assert!(!pending_path(&path).exists());
        drop(reader);
        manager
            .persist()
            .expect("retry after an external reader closes");
        assert_eq!(read_state(&path).unwrap().unwrap(), manager.state);

        let expected = manager.state.clone();
        drop(manager);
        let rename = fs::rename(path.parent().unwrap(), temporary.path().join("renamed"));
        assert_eq!(
            rename.unwrap_err().raw_os_error(),
            Some(ERROR_SHARING_VIOLATION as i32)
        );
        paths::validate_admin_directory(&directory_guard).unwrap();
        drop(directory_guard);
        let reopened = NetworkManager::open(path).unwrap();
        assert_eq!(reopened.state, expected);
    }

    fn test_spec(ip: &str) -> GuardSpec {
        GuardSpec {
            key: "test".to_owned(),
            interface_luid: 77,
            endpoint: EndpointState {
                ip: ip.parse().unwrap(),
                port: 443,
            },
            application: r"C:\Porta\porta.exe".to_owned(),
            split_prefixes: Vec::new(),
            ipv6: false,
            local_networks: Vec::new(),
            excluded_routes: Vec::new(),
        }
    }

    #[cfg(windows)]
    fn native_with_engine(
        operation: impl FnOnce(windows_sys::Win32::Foundation::HANDLE) -> Result<(), NetworkError>,
    ) -> Result<(), NetworkError> {
        use std::ptr::{null, null_mut};
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FwpmEngineClose0, FwpmEngineOpen0,
        };
        use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

        let mut engine = null_mut();
        let code =
            unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), null(), &mut engine) };
        if code != 0 {
            return Err(NetworkError::Windows {
                action: "open BFE for native acceptance",
                code,
            });
        }
        let result = operation(engine);
        let code = unsafe { FwpmEngineClose0(engine) };
        combine(
            result,
            if code == 0 {
                Ok(())
            } else {
                Err(NetworkError::Windows {
                    action: "close BFE after native acceptance",
                    code,
                })
            },
        )
    }

    #[cfg(windows)]
    fn native_with_rollback(
        operation: impl FnOnce(windows_sys::Win32::Foundation::HANDLE) -> Result<(), NetworkError>,
    ) -> Result<(), NetworkError> {
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FwpmTransactionAbort0, FwpmTransactionBegin0,
        };

        native_with_engine(|engine| {
            let code = unsafe { FwpmTransactionBegin0(engine, 0) };
            if code != 0 {
                return Err(NetworkError::Windows {
                    action: "begin native WFP acceptance transaction",
                    code,
                });
            }
            let result = operation(engine);
            let code = unsafe { FwpmTransactionAbort0(engine) };
            combine(
                result,
                if code == 0 {
                    Ok(())
                } else {
                    Err(NetworkError::Windows {
                        action: "abort native WFP acceptance transaction",
                        code,
                    })
                },
            )
        })
    }

    #[cfg(windows)]
    fn native_process_is_elevated() -> Result<bool, NetworkError> {
        use std::mem::size_of;
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let mut token = null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(NetworkError::Io {
                action: "open process token for native WFP acceptance",
                source: std::io::Error::last_os_error(),
            });
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned = 0;
        let queried = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut returned,
            )
        };
        let query_error = (queried == 0).then(std::io::Error::last_os_error);
        let close_error = (unsafe { CloseHandle(token) } == 0).then(std::io::Error::last_os_error);
        if let Some(source) = query_error {
            return Err(NetworkError::Io {
                action: "query process elevation for native WFP acceptance",
                source,
            });
        }
        if let Some(source) = close_error {
            return Err(NetworkError::Io {
                action: "close process token after native WFP acceptance",
                source,
            });
        }
        Ok(elevation.TokenIsElevated != 0)
    }

    #[cfg(windows)]
    fn native_loopback_luid() -> Result<u64, NetworkError> {
        use std::ffi::c_void;
        use std::ptr::null_mut;
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            FreeMibTable, GetIfTable2, IF_TYPE_SOFTWARE_LOOPBACK, MIB_IF_TABLE2,
        };

        struct InterfaceTable(*mut MIB_IF_TABLE2);
        impl Drop for InterfaceTable {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe {
                        FreeMibTable(self.0.cast::<c_void>());
                    }
                }
            }
        }

        let mut table = null_mut();
        let code = unsafe { GetIfTable2(&mut table) };
        if code != 0 {
            return Err(NetworkError::Windows {
                action: "enumerate interfaces for native WFP acceptance",
                code,
            });
        }
        let table = InterfaceTable(table);
        let table = unsafe { table.0.as_ref() }
            .ok_or_else(|| NetworkError::Invalid("IP Helper returned a null table".to_owned()))?;
        let rows =
            unsafe { std::slice::from_raw_parts(table.Table.as_ptr(), table.NumEntries as usize) };
        rows.iter()
            .find(|row| row.Type == IF_TYPE_SOFTWARE_LOOPBACK)
            .map(|row| unsafe { row.InterfaceLuid.Value })
            .filter(|luid| *luid != 0)
            .ok_or_else(|| {
                NetworkError::Invalid(
                    "no loopback interface is available for native WFP acceptance".to_owned(),
                )
            })
    }

    #[cfg(windows)]
    fn same_guid(left: &windows_sys::core::GUID, right: &windows_sys::core::GUID) -> bool {
        left.data1 == right.data1
            && left.data2 == right.data2
            && left.data3 == right.data3
            && left.data4 == right.data4
    }

    #[cfg(windows)]
    fn native_filter_absent(
        engine: windows_sys::Win32::Foundation::HANDLE,
        owner: &str,
        index: usize,
    ) -> Result<(), NetworkError> {
        use std::ptr::null_mut;
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FwpmFilterGetByKey0, FWPM_FILTER0,
        };

        let key = guid_from_key(&object_key(owner, index as i32));
        let mut filter: *mut FWPM_FILTER0 = null_mut();
        let code = unsafe { FwpmFilterGetByKey0(engine, &key, &mut filter) };
        let allocation = WfpAllocation(filter);
        if code == 0x8032_0003 && allocation.0.is_null() {
            Ok(())
        } else {
            Err(NetworkError::Invalid(format!(
                "native WFP filter {index} exists or absence query failed with {code:#x}"
            )))
        }
    }

    #[cfg(windows)]
    fn native_guard_absent(
        engine: windows_sys::Win32::Foundation::HANDLE,
        owner: &str,
    ) -> Result<(), NetworkError> {
        use std::ptr::null_mut;
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FwpmSubLayerGetByKey0, FWPM_SUBLAYER0,
        };

        let key = guid_from_key(&object_key(owner, -1));
        let mut sublayer: *mut FWPM_SUBLAYER0 = null_mut();
        let code = unsafe { FwpmSubLayerGetByKey0(engine, &key, &mut sublayer) };
        let allocation = WfpAllocation(sublayer);
        if code != 0x8032_0007 || !allocation.0.is_null() {
            return Err(NetworkError::Invalid(format!(
                "native WFP sublayer exists or absence query failed with {code:#x}"
            )));
        }
        for index in 0..(MAX_GUARD_FILTERS + MAX_BOOT_FILTERS) {
            native_filter_absent(engine, owner, index)?;
        }
        Ok(())
    }

    #[cfg(windows)]
    fn native_application_id(
        path: &str,
    ) -> Result<
        WfpAllocation<
            windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_BYTE_BLOB,
        >,
        NetworkError,
    > {
        use std::os::windows::ffi::OsStrExt as _;
        use std::ptr::null_mut;
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FwpmGetAppIdFromFileName0, FWP_BYTE_BLOB,
        };

        let path: Vec<u16> = std::ffi::OsStr::new(path)
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut application: *mut FWP_BYTE_BLOB = null_mut();
        let code = unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut application) };
        if code != 0 {
            return Err(NetworkError::Windows {
                action: "resolve native WFP application identity",
                code,
            });
        }
        let allocation = WfpAllocation(application);
        let value = allocation.get()?;
        if value.size == 0 || value.data.is_null() {
            return Err(NetworkError::Invalid(
                "BFE returned an empty application identity".to_owned(),
            ));
        }
        Ok(allocation)
    }

    #[cfg(windows)]
    fn native_condition_matches(
        expected: &Condition,
        actual: &windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_FILTER_CONDITION0,
        expected_application: &[u8],
    ) -> bool {
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FWP_BYTE_BLOB_TYPE, FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_MATCH_EQUAL,
            FWP_MATCH_FLAGS_ALL_SET, FWP_UINT16, FWP_UINT32, FWP_UINT64, FWP_UINT8,
            FWP_V4_ADDR_MASK, FWP_V6_ADDR_MASK,
        };

        let expected_field = condition_guid(match expected {
            Condition::Loopback => "loopback",
            Condition::Interface(_) => "interface",
            Condition::Application(_) => "application",
            Condition::Address(_) => "address",
            Condition::Protocol(_) => "protocol",
            Condition::RemotePort(_) | Condition::RemotePortRange(..) => "port",
            Condition::LocalPort(_) => "local-port",
        });
        if !same_guid(&actual.fieldKey, &expected_field) {
            return false;
        }
        let expected_match = match expected {
            Condition::Loopback => FWP_MATCH_FLAGS_ALL_SET,
            Condition::RemotePortRange(..) => {
                windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_MATCH_RANGE
            }
            _ => FWP_MATCH_EQUAL,
        };
        if actual.matchType != expected_match {
            return false;
        }
        match expected {
            Condition::Loopback => {
                actual.conditionValue.r#type == FWP_UINT32
                    && unsafe { actual.conditionValue.Anonymous.uint32 }
                        == FWP_CONDITION_FLAG_IS_LOOPBACK
            }
            Condition::Interface(expected) => {
                let value = unsafe { actual.conditionValue.Anonymous.uint64 };
                actual.conditionValue.r#type == FWP_UINT64
                    && !value.is_null()
                    && unsafe { *value } == *expected
            }
            Condition::Application(_) => {
                let value = unsafe { actual.conditionValue.Anonymous.byteBlob };
                if actual.conditionValue.r#type != FWP_BYTE_BLOB_TYPE || value.is_null() {
                    return false;
                }
                let value = unsafe { &*value };
                if value.size == 0 || value.data.is_null() {
                    return false;
                }
                (unsafe { std::slice::from_raw_parts(value.data, value.size as usize) })
                    == expected_application
            }
            Condition::Protocol(expected) => {
                actual.conditionValue.r#type == FWP_UINT8
                    && unsafe { actual.conditionValue.Anonymous.uint8 } == *expected
            }
            Condition::RemotePort(expected) | Condition::LocalPort(expected) => {
                actual.conditionValue.r#type == FWP_UINT16
                    && unsafe { actual.conditionValue.Anonymous.uint16 } == *expected
            }
            Condition::RemotePortRange(low, high) => {
                let range = unsafe { actual.conditionValue.Anonymous.rangeValue };
                actual.conditionValue.r#type
                    == windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWP_RANGE_TYPE
                    && !range.is_null()
                    && unsafe {
                        (*range).valueLow.r#type == FWP_UINT16
                            && (*range).valueHigh.r#type == FWP_UINT16
                            && (*range).valueLow.Anonymous.uint16 == *low
                            && (*range).valueHigh.Anonymous.uint16 == *high
                    }
            }
            Condition::Address(IpNet::V4(expected)) => {
                let value = unsafe { actual.conditionValue.Anonymous.v4AddrMask };
                let bits = expected.prefix_len();
                let expected_mask = if bits == 0 {
                    0
                } else {
                    u32::MAX << (32 - bits)
                };
                actual.conditionValue.r#type == FWP_V4_ADDR_MASK
                    && !value.is_null()
                    && unsafe {
                        (*value).addr == u32::from_be_bytes(expected.addr().octets())
                            && (*value).mask == expected_mask
                    }
            }
            Condition::Address(IpNet::V6(expected)) => {
                let value = unsafe { actual.conditionValue.Anonymous.v6AddrMask };
                actual.conditionValue.r#type == FWP_V6_ADDR_MASK
                    && !value.is_null()
                    && unsafe {
                        (*value).addr == expected.addr().octets()
                            && (*value).prefixLength == expected.prefix_len()
                    }
            }
        }
    }

    #[cfg(windows)]
    fn native_staged_filter(
        engine: windows_sys::Win32::Foundation::HANDLE,
        owner: &str,
        index: usize,
        expected: &Filter,
        expected_application: &[u8],
    ) -> Result<(), NetworkError> {
        use std::ptr::null_mut;
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FwpmFilterGetByKey0, FWPM_FILTER0, FWPM_FILTER_FLAG_PERSISTENT, FWP_ACTION_BLOCK,
            FWP_ACTION_PERMIT, FWP_UINT64,
        };

        let key = guid_from_key(&object_key(owner, index as i32));
        let mut filter: *mut FWPM_FILTER0 = null_mut();
        let code = unsafe { FwpmFilterGetByKey0(engine, &key, &mut filter) };
        if code != 0 {
            return Err(NetworkError::Windows {
                action: "read staged native WFP filter",
                code,
            });
        }
        let allocation = WfpAllocation(filter);
        let actual = allocation.get()?;
        let sublayer = guid_from_key(&object_key(owner, -1));
        let action = if expected.permit {
            FWP_ACTION_PERMIT
        } else {
            FWP_ACTION_BLOCK
        };
        if !same_guid(&actual.filterKey, &key)
            || !same_guid(&actual.layerKey, &layer_guid(expected.layer))
            || !same_guid(&actual.subLayerKey, &sublayer)
            || actual.flags & !0x40 != FWPM_FILTER_FLAG_PERSISTENT
            || actual.action.r#type != action
            || actual.numFilterConditions != expected.conditions.len() as u32
        {
            return Err(NetworkError::Invalid(format!(
                "BFE changed native WFP filter {index} identity or policy"
            )));
        }
        for (name, value) in [
            ("weight", actual.weight),
            ("effective weight", actual.effectiveWeight),
        ] {
            let weight = unsafe { value.Anonymous.uint64 };
            let expected_weight = if expected.permit { 100 } else { 1 };
            if value.r#type != FWP_UINT64
                || weight.is_null()
                || unsafe { *weight } != expected_weight
            {
                return Err(NetworkError::Invalid(format!(
                    "BFE changed native WFP filter {index} {name}"
                )));
            }
        }
        let conditions = if actual.numFilterConditions == 0 {
            &[][..]
        } else {
            if actual.filterCondition.is_null() {
                return Err(NetworkError::Invalid(format!(
                    "BFE returned null conditions for native WFP filter {index}"
                )));
            }
            unsafe {
                std::slice::from_raw_parts(
                    actual.filterCondition,
                    actual.numFilterConditions as usize,
                )
            }
        };
        for expected in &expected.conditions {
            if !conditions
                .iter()
                .any(|actual| native_condition_matches(expected, actual, expected_application))
            {
                return Err(NetworkError::Invalid(format!(
                    "BFE changed a condition on native WFP filter {index}"
                )));
            }
        }
        Ok(())
    }

    #[cfg(windows)]
    fn native_staged_guard(
        engine: windows_sys::Win32::Foundation::HANDLE,
        spec: &GuardSpec,
    ) -> Result<(), NetworkError> {
        use std::ptr::null_mut;
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FwpmSubLayerGetByKey0, FWPM_SUBLAYER0, FWPM_SUBLAYER_FLAG_PERSISTENT,
        };

        let key = guid_from_key(&object_key(&spec.key, -1));
        let mut sublayer: *mut FWPM_SUBLAYER0 = null_mut();
        let code = unsafe { FwpmSubLayerGetByKey0(engine, &key, &mut sublayer) };
        if code != 0 {
            return Err(NetworkError::Windows {
                action: "read staged native WFP sublayer",
                code,
            });
        }
        let allocation = WfpAllocation(sublayer);
        let actual = allocation.get()?;
        if !same_guid(&actual.subLayerKey, &key)
            || actual.flags != FWPM_SUBLAYER_FLAG_PERSISTENT
            || actual.weight != u16::MAX
        {
            return Err(NetworkError::Invalid(
                "BFE changed the native WFP sublayer".to_owned(),
            ));
        }
        let application = native_application_id(&spec.application)?;
        let application = application.get()?;
        let application =
            unsafe { std::slice::from_raw_parts(application.data, application.size as usize) };
        let policy = guard_filters(spec);
        for (index, filter) in policy.iter().enumerate() {
            native_staged_filter(engine, &spec.key, index, filter, application)?;
        }
        for index in policy.len()..MAX_GUARD_FILTERS {
            native_filter_absent(engine, &spec.key, index)?;
        }
        let boot_policy = boot_guard_filters(spec);
        for (offset, filter) in boot_policy.iter().enumerate() {
            native_staged_boot_filter(engine, &spec.key, MAX_GUARD_FILTERS + offset, filter)?;
        }
        for index in (MAX_GUARD_FILTERS + boot_policy.len())..(MAX_GUARD_FILTERS + MAX_BOOT_FILTERS)
        {
            native_filter_absent(engine, &spec.key, index)?;
        }
        Ok(())
    }

    #[cfg(windows)]
    fn native_staged_boot_filter(
        engine: windows_sys::Win32::Foundation::HANDLE,
        owner: &str,
        index: usize,
        expected: &Filter,
    ) -> Result<(), NetworkError> {
        use std::ptr::null_mut;
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FwpmFilterGetByKey0, FWPM_FILTER0, FWPM_FILTER_FLAG_BOOTTIME, FWP_ACTION_BLOCK,
            FWP_ACTION_PERMIT, FWP_UINT8,
        };

        let key = guid_from_key(&object_key(owner, index as i32));
        let mut filter: *mut FWPM_FILTER0 = null_mut();
        let code = unsafe { FwpmFilterGetByKey0(engine, &key, &mut filter) };
        if code != 0 {
            return Err(NetworkError::Windows {
                action: "read staged native boot-time WFP filter",
                code,
            });
        }
        let allocation = WfpAllocation(filter);
        let actual = allocation.get()?;
        let sublayer = guid_from_key(&object_key(owner, -1));
        let action = if expected.permit {
            FWP_ACTION_PERMIT
        } else {
            FWP_ACTION_BLOCK
        };
        let expected_weight = if expected.permit { 15_u8 } else { 1_u8 };
        if !same_guid(&actual.filterKey, &key)
            || !same_guid(&actual.layerKey, &layer_guid(expected.layer))
            || !same_guid(&actual.subLayerKey, &sublayer)
            || actual.flags & !0x40 != FWPM_FILTER_FLAG_BOOTTIME
            || actual.action.r#type != action
            || actual.weight.r#type != FWP_UINT8
            || unsafe { actual.weight.Anonymous.uint8 } != expected_weight
            || actual.numFilterConditions != expected.conditions.len() as u32
        {
            return Err(NetworkError::Invalid(format!(
                "BFE changed native boot-time WFP filter {index} identity or policy"
            )));
        }
        Ok(())
    }

    #[cfg(windows)]
    fn native_guard_rollback(mut spec: GuardSpec) -> Result<(), NetworkError> {
        native_with_engine(|engine| native_guard_absent(engine, &spec.key))?;
        native_with_rollback(|engine| {
            for pass in 0..2 {
                if pass == 1 {
                    spec.endpoint.ip = if spec.endpoint.ip.is_ipv4() {
                        "2001:db8::1".parse().expect("static IPv6 endpoint")
                    } else {
                        "192.0.2.1".parse().expect("static IPv4 endpoint")
                    };
                }
                install_guard(engine, &spec)?;
                native_staged_guard(engine, &spec)?;
            }
            Ok(())
        })?;
        native_with_engine(|engine| native_guard_absent(engine, &spec.key))
    }

    #[test]
    fn journal_versions_two_and_three_are_compatible() {
        for version in [EXACT_OWNERSHIP_STATE_VERSION, NATIVE_MTU_STATE_VERSION] {
            let mut state = test_state();
            state.version = version;
            let data = serde_json::to_vec(&state).unwrap();
            let decoded: NetworkState = serde_json::from_slice(&data).unwrap();
            validate_state(&decoded).unwrap();
        }
    }

    #[test]
    fn retiring_interface_preserves_only_physical_routes_and_guard_ownership() {
        let script = include_str!("network.ps1");
        let retirement = script
            .split("if ($Operation -eq \"retire-interface\") {")
            .nth(1)
            .unwrap()
            .split("if ($Operation -eq \"down\") {")
            .next()
            .unwrap();
        let retire_routes = retirement
            .find("Where-Object { $_.kind -in @(\"tunnel\", \"dns\") }")
            .unwrap();
        assert!(retirement[retire_routes..].contains("Retire-OwnedRoute $owned"));
        assert!(
            retire_routes
                < retirement
                    .find("Set-StateField \"interface_luid\" 0")
                    .unwrap()
        );
        assert!(!retirement.contains("guard_key"));
        assert!(!retirement.contains("\"escape\""));

        let mut state = test_state();
        let escape = state.routes.clone();
        let guard = state.guard_key.clone();
        for (kind, prefix) in [("tunnel", "0.0.0.0/1"), ("dns", "1.1.1.1/32")] {
            state.routes.push(RouteState {
                kind: kind.to_owned(),
                prefix: prefix.to_owned(),
                interface_index: state.interface_index,
                interface_guid: state.interface_guid.clone(),
                next_hop: "0.0.0.0".to_owned(),
                metric: 1,
            });
        }
        validate_state(&state).unwrap();
        state
            .routes
            .retain(|route| !matches!(route.kind.as_str(), "tunnel" | "dns"));
        state.interface_luid = 0;
        state.interface_index = 0;
        state.interface_guid.clear();
        state.addresses.clear();
        state.dns = None;
        state.mtu = None;
        state.original_dhcp.clear();
        let persisted = serde_json::to_vec(&state).unwrap();
        let restored: NetworkState = serde_json::from_slice(&persisted).unwrap();
        validate_state(&restored).unwrap();
        assert_eq!(restored.routes, escape);
        assert_eq!(restored.guard_key, guard);
    }

    #[test]
    fn journal_rejects_incomplete_or_inexact_ownership() {
        type StateDamage = Box<dyn Fn(&mut NetworkState)>;
        let damages: Vec<StateDamage> = vec![
            Box::new(|state| state.version = 4),
            Box::new(|state| state.interface.clear()),
            Box::new(|state| state.guard_key.clear()),
            Box::new(|state| state.interface_guid.clear()),
            Box::new(|state| state.server_ip = "203.0.113.1".to_owned()),
            Box::new(|state| state.routes[0].interface_guid.clear()),
            Box::new(|state| state.mtu = Some(MtuState::default())),
            Box::new(|state| {
                state.dns.as_mut().unwrap().pending = "invalid".to_owned();
            }),
        ];
        for damage in damages {
            let mut state = test_state();
            damage(&mut state);
            assert!(validate_state(&state).is_err());
        }
    }

    #[test]
    fn object_keys_are_stable_unique_and_owner_scoped() {
        let mut seen = HashSet::new();
        for owner in ["profile-a", "profile-b"] {
            for index in -2..MAX_GUARD_FILTERS as i32 {
                let key = object_key(owner, index);
                assert_eq!(key, object_key(owner, index));
                assert_eq!(key.len(), 36);
                assert!(valid_journal_guid(&key));
                assert!(seen.insert(key));
            }
        }
    }

    #[test]
    fn policy_has_final_blocks_and_narrow_transport_permits() {
        for endpoint in ["192.0.2.1", "2001:db8::1"] {
            let spec = test_spec(endpoint);
            let filters = guard_filters(&spec);
            assert!(filters.len() <= MAX_GUARD_FILTERS);
            for layer in [
                "packet4",
                "transport4",
                "connect4",
                "accept4",
                "packet6",
                "transport6",
                "connect6",
                "accept6",
                "forward4",
                "forward6",
            ] {
                let rules: Vec<_> = filters
                    .iter()
                    .filter(|filter| filter.layer == layer)
                    .collect();
                assert!(!rules.is_empty(), "missing {layer}");
                assert!(!rules.last().unwrap().permit, "{layer} lacks final block");
            }
            for filter in filters.iter().filter(|filter| {
                filter.permit
                    && (filter.layer.starts_with("connect") || filter.layer.starts_with("accept"))
                    && filter
                        .conditions
                        .iter()
                        .any(|condition| matches!(condition, Condition::RemotePort(443)))
            }) {
                assert!(filter
                    .conditions
                    .iter()
                    .any(|condition| matches!(condition, Condition::Protocol(6 | 17))));
                assert!(filter.conditions.iter().any(
                    |condition| matches!(condition, Condition::Application(path) if path == &spec.application)
                ));
            }
            assert!(filters
                .iter()
                .filter(|filter| filter.layer.starts_with("forward"))
                .all(|filter| !filter.permit));
        }
    }

    #[test]
    fn split_policy_blocks_only_tunneled_prefixes_off_the_tunnel() {
        let mut spec = test_spec("192.0.2.1");
        spec.split_prefixes = vec![
            "10.20.0.0/16".parse().unwrap(),
            "1.1.1.1/32".parse().unwrap(),
        ];
        let filters = guard_filters(&spec);
        assert!(filters.len() <= MAX_GUARD_FILTERS);
        assert!(filters.iter().all(|filter| filter.layer.ends_with('4')));
        assert!(!filters
            .iter()
            .any(|filter| filter.layer.starts_with("forward")));
        for layer in ["packet4", "transport4", "connect4", "accept4"] {
            let rules: Vec<_> = filters
                .iter()
                .filter(|filter| filter.layer == layer)
                .collect();
            let block = rules.last().unwrap();
            assert!(!block.permit);
            assert_eq!(
                block.conditions,
                vec![
                    Condition::Address("10.20.0.0/16".parse().unwrap()),
                    Condition::Address("1.1.1.1/32".parse().unwrap()),
                ]
            );
            assert_eq!(rules.iter().filter(|filter| !filter.permit).count(), 1);
            assert!(rules
                .iter()
                .any(|filter| filter.conditions == vec![Condition::Interface(77)]));
        }

        // The maximum advertised route set still fits one filter per layer.
        spec.split_prefixes = (0..MAX_SPLIT_PREFIXES as u32)
            .map(|index| {
                IpNet::V4(
                    ipnet::Ipv4Net::new(Ipv4Addr::from(0x0a00_0000 + (index << 8)), 24).unwrap(),
                )
            })
            .collect();
        assert!(guard_filters(&spec).len() <= MAX_GUARD_FILTERS);
    }

    #[test]
    fn ipv6_leases_open_the_tunnel_interface_on_ipv6_layers() {
        let mut spec = test_spec("192.0.2.1");
        let interface_permits = |filters: &[Filter], layer: &str| {
            filters.iter().any(|filter| {
                filter.layer == layer
                    && filter.permit
                    && filter.conditions == vec![Condition::Interface(77)]
            })
        };
        let full = guard_filters(&spec);
        assert!(interface_permits(&full, "connect4"));
        assert!(!interface_permits(&full, "connect6"));
        spec.ipv6 = true;
        let dual = guard_filters(&spec);
        assert!(interface_permits(&dual, "connect6"));
        assert!(dual
            .iter()
            .any(|filter| filter.layer == "forward6" && !filter.permit));

        // Split tunnels guard IPv6 prefixes on the IPv6 layers only.
        spec.split_prefixes = vec![
            "10.20.0.0/16".parse().unwrap(),
            "2001:db8::/32".parse().unwrap(),
        ];
        let split = guard_filters(&spec);
        let block6 = split
            .iter()
            .filter(|filter| filter.layer == "connect6" && !filter.permit)
            .collect::<Vec<_>>();
        assert_eq!(block6.len(), 1);
        assert_eq!(
            block6[0].conditions,
            vec![Condition::Address("2001:db8::/32".parse().unwrap())]
        );
        assert!(interface_permits(&split, "connect6"));
        spec.split_prefixes.pop();
        assert!(!guard_filters(&spec)
            .iter()
            .any(|filter| filter.layer.ends_with('6')));
    }

    #[test]
    fn local_network_access_permits_the_lan_except_dns_before_the_final_block() {
        let mut spec = test_spec("192.0.2.1");
        assert!(!guard_filters(&spec).iter().any(|filter| filter
            .conditions
            .iter()
            .any(|condition| matches!(condition, Condition::RemotePortRange(..)))));
        spec.local_networks = vec![
            "192.168.1.0/24".parse().unwrap(),
            "fd12::/64".parse().unwrap(),
        ];
        let filters = guard_filters(&spec);
        for layer in ["connect4", "accept4", "transport4", "connect6"] {
            let rules = filters
                .iter()
                .filter(|filter| filter.layer == layer)
                .collect::<Vec<_>>();
            let lan = rules
                .iter()
                .position(|filter| {
                    filter.permit
                        && filter
                            .conditions
                            .contains(&Condition::RemotePortRange(54, 852))
                })
                .unwrap_or_else(|| panic!("{layer} lacks the local network permit"));
            assert_eq!(
                lan,
                rules.len() - 2,
                "{layer} permit precedes the final block"
            );
            let conditions = &rules[lan].conditions;
            assert!(!conditions.contains(&Condition::RemotePortRange(0, u16::MAX)));
            let family_lan = if layer.ends_with('4') {
                "192.168.1.0/24"
            } else {
                "fd12::/64"
            };
            assert!(conditions.contains(&Condition::Address(family_lan.parse().unwrap())));
        }
        let packet = filters
            .iter()
            .find(|filter| {
                filter.layer == "packet4"
                    && filter.permit
                    && filter
                        .conditions
                        .contains(&Condition::Address("224.0.0.0/4".parse().unwrap()))
            })
            .expect("IP packet layer permits discovery multicast");
        assert!(!packet
            .conditions
            .iter()
            .any(|condition| matches!(condition, Condition::RemotePortRange(..))));

        // Split tunnels leave the LAN alone already.
        spec.split_prefixes = vec!["10.20.0.0/16".parse().unwrap()];
        assert!(!guard_filters(&spec).iter().any(|filter| filter
            .conditions
            .iter()
            .any(|condition| matches!(condition, Condition::RemotePortRange(..)))));
    }

    #[test]
    fn split_journal_validates_prefixes_domains_and_tunnel_routes() {
        let mut state = test_state();
        state.split_prefixes = vec!["10.20.0.0/16".to_owned(), "1.1.1.1/32".to_owned()];
        state.nrpt_domains = vec!["corp.example".to_owned()];
        state.routes.push(RouteState {
            kind: "tunnel".to_owned(),
            prefix: "10.20.0.0/16".to_owned(),
            interface_index: state.interface_index,
            interface_guid: state.interface_guid.clone(),
            next_hop: "0.0.0.0".to_owned(),
            metric: 5,
        });
        let data = serde_json::to_vec(&state).unwrap();
        validate_state(&serde_json::from_slice(&data).unwrap()).unwrap();

        type StateDamage = Box<dyn Fn(&mut NetworkState)>;
        let damages: Vec<StateDamage> = vec![
            Box::new(|state| state.split_prefixes.push("0.0.0.0/0".to_owned())),
            Box::new(|state| state.split_prefixes.push("10.20.0.1/16".to_owned())),
            Box::new(|state| state.split_prefixes.push("2001:db8::1/32".to_owned())),
            Box::new(|state| state.nrpt_domains.push("bad domain;".to_owned())),
            Box::new(|state| state.routes.last_mut().unwrap().prefix = "0.0.0.0/0".to_owned()),
            Box::new(|state| state.routes.last_mut().unwrap().prefix = "2001:db8::/32".to_owned()),
        ];
        for damage in damages {
            let mut damaged = state.clone();
            damage(&mut damaged);
            assert!(validate_state(&damaged).is_err());
        }
    }

    #[test]
    fn split_lease_needs_dns_only_for_dns_domains() {
        let endpoint = "192.0.2.1:443".parse().unwrap();
        let mut lease = crate::tunnel::Lease {
            address: "10.0.0.2/24".parse().unwrap(),
            gateway: None,
            dns: None,
            mtu: 1280,
            address6: None,
        };
        let mut routing = Routing {
            routes: vec!["10.20.0.0/16".parse().unwrap()],
            dns_domains: Vec::new(),
            ..Routing::default()
        };
        validate_lease("Porta", &endpoint, lease, &routing).unwrap();
        assert!(validate_lease("Porta", &endpoint, lease, &Routing::default()).is_err());
        routing.dns_domains.push("corp.example".to_owned());
        assert!(validate_lease("Porta", &endpoint, lease, &routing).is_err());
        lease.dns = Some("1.1.1.1".parse().unwrap());
        validate_lease("Porta", &endpoint, lease, &routing).unwrap();
        routing.dns_domains = vec!["corp_example".to_owned()];
        assert!(validate_lease("Porta", &endpoint, lease, &routing).is_err());
    }

    #[test]
    fn no_interface_policy_never_adds_interface_permits() {
        let mut spec = test_spec("192.0.2.1");
        spec.interface_luid = 0;
        assert!(guard_filters(&spec).iter().all(|filter| {
            !filter
                .conditions
                .iter()
                .any(|condition| matches!(condition, Condition::Interface(_)))
        }));
    }

    #[test]
    fn endpoint_rejects_dns_ports_and_scoped_or_non_unicast_addresses() {
        for endpoint in [
            "0.0.0.0:443".parse().unwrap(),
            "127.0.0.1:443".parse().unwrap(),
            "192.0.2.1:53".parse().unwrap(),
            "192.0.2.1:853".parse().unwrap(),
            "[fe80::1%7]:443".parse().unwrap(),
        ] {
            assert!(parse_endpoint(&endpoint).is_err(), "{endpoint}");
        }
    }

    #[test]
    fn boot_time_policy_guards_full_tunnels_without_app_id_and_skips_split_tunnels() {
        let mut spec = test_spec("192.0.2.1");
        let boot = boot_guard_filters(&spec);
        assert!(!boot.is_empty());
        assert!(boot.len() <= MAX_BOOT_FILTERS);
        assert!(boot.iter().all(|f| {
            !f.conditions
                .iter()
                .any(|c| matches!(c, Condition::Application(_)))
        }));
        assert!(boot.iter().any(|f| f.layer == "packet4"
            && f.permit
            && f.conditions == vec![Condition::Loopback]));
        assert!(boot
            .iter()
            .any(|f| f.layer == "forward6" && !f.permit && f.conditions.is_empty()));

        spec.split_prefixes = vec!["10.20.0.0/16".parse().unwrap()];
        assert!(boot_guard_filters(&spec).is_empty());
    }

    #[test]
    fn ipv4_gateway_with_ipv6_bypass_permits_scoped_ndp_and_lockdown_blocks_all_endpoints() {
        let mut spec = test_spec("192.0.2.1");
        spec.excluded_routes = vec!["2400:3200::/32".parse().unwrap()];
        let filters = guard_filters(&spec);
        assert!(filters.iter().any(|f| {
            f.layer == "transport6"
                && f.permit
                && f.conditions.contains(&Condition::Protocol(58))
                && f.conditions.contains(&Condition::LocalPort(135))
        }));

        // Pure lockdown (port 0, 0.0.0.0) omits all transport endpoint permits.
        let mut lockdown = test_spec("192.0.2.1");
        lockdown.interface_luid = 0;
        lockdown.endpoint = EndpointState {
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: 0,
        };
        let lockdown_filters = guard_filters(&lockdown);
        assert!(!lockdown_filters.iter().any(|f| {
            f.permit
                && f.conditions
                    .iter()
                    .any(|c| matches!(c, Condition::RemotePort(443)))
        }));

        // Lockdown journal state validates cleanly alongside multi-endpoint recovery.
        let mut state = test_state();
        state.server_ip = "0.0.0.0".to_owned();
        state.endpoint = EndpointState {
            ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: 0,
        };
        state.recovery_endpoints = vec![
            EndpointState {
                ip: "198.51.100.1".parse().unwrap(),
                port: 443,
            },
            EndpointState {
                ip: "198.51.100.2".parse().unwrap(),
                port: 8443,
            },
        ];
        validate_state(&state).unwrap();
    }

    #[test]
    fn windows_helper_batches_routes_deduplicates_dns_and_prioritizes_full_tunnel_dns() {
        let script = include_str!("network.ps1");
        assert!(script.contains("Test-RouteIdentity"));
        assert!(script.contains("$pendingNewRoutes"));
        assert!(script.contains("-WeakHostSend Disabled -WeakHostReceive Disabled"));
        assert!(script.contains("-InterfaceMetric 1"));
        assert!(script.contains("original_metric"));
    }

    #[cfg(windows)]
    #[test]
    fn native_wfp_verifier_rejects_mismatched_policy_values() {
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::{
            FWPM_FILTER_CONDITION0, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0,
            FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK,
        };

        let mut address = FWP_V4_ADDR_AND_MASK { addr: 0, mask: 0 };
        let actual_address = FWPM_FILTER_CONDITION0 {
            fieldKey: condition_guid("address"),
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_V4_ADDR_MASK,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    v4AddrMask: &mut address,
                },
            },
        };
        assert!(!native_condition_matches(
            &Condition::Address("192.0.2.1/32".parse().unwrap()),
            &actual_address,
            &[],
        ));

        let mut application_bytes = [1_u8, 2];
        let mut application = FWP_BYTE_BLOB {
            size: application_bytes.len() as u32,
            data: application_bytes.as_mut_ptr(),
        };
        let actual_application = FWPM_FILTER_CONDITION0 {
            fieldKey: condition_guid("application"),
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_BYTE_BLOB_TYPE,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    byteBlob: &mut application,
                },
            },
        };
        assert!(!native_condition_matches(
            &Condition::Application(r"C:\Porta\porta.exe".to_owned()),
            &actual_application,
            &[3, 4],
        ));
    }

    #[cfg(windows)]
    #[test]
    fn native_wfp_transaction_rollback_accepts_generated_policy() {
        let enabled = match std::env::var("PORTA_WFP_NATIVE_TEST") {
            Ok(value) => value,
            Err(std::env::VarError::NotPresent) => return,
            Err(error) => panic!("read PORTA_WFP_NATIVE_TEST: {error}"),
        };
        assert_eq!(enabled, "1", "PORTA_WFP_NATIVE_TEST must be 1 or unset");
        assert!(
            native_process_is_elevated().unwrap(),
            "native WFP acceptance requires an elevated administrator token"
        );
        native_journal_replacements_preserve_guards_and_recovery();
        let application = std::env::current_exe()
            .expect("resolve native WFP test executable")
            .to_string_lossy()
            .into_owned();
        let luid = native_loopback_luid().unwrap();
        for (case, endpoint) in ["192.0.2.1", "2001:db8::1"].into_iter().enumerate() {
            for (variant, interface_luid) in [0, luid].into_iter().enumerate() {
                let mut spec = test_spec(endpoint);
                spec.key = format!("native-abort-{}-{case}-{variant}", std::process::id());
                spec.application.clone_from(&application);
                spec.interface_luid = interface_luid;
                native_guard_rollback(spec.clone()).unwrap();
                spec.key.push_str("-split");
                spec.split_prefixes = vec![
                    "10.20.0.0/16".parse().unwrap(),
                    "1.1.1.1/32".parse().unwrap(),
                ];
                native_guard_rollback(spec).unwrap();
            }
        }
        if let Some(marker) = std::env::var_os("PORTA_WFP_NATIVE_TEST_MARKER") {
            std::fs::write(marker, b"native WFP rollback acceptance passed\n")
                .expect("write native WFP acceptance marker");
        }
    }
}
