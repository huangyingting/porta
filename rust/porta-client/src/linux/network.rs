use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ipnet::IpNet;
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::io::AsyncWriteExt as _;
use tokio::process::Command;
use tokio::time::timeout;

use crate::tunnel::{Lease, Routing};

const STATE_VERSION: u8 = 2;
const ROUTE_PROTOCOL: u16 = 186;
const MAX_STATE_SIZE: u64 = 4 * 1024 * 1024;
const MAX_ENDPOINTS: usize = 256;
const MAX_ACTIONS: usize = 8192;
const MAX_DERIVED_EXCLUSIONS: usize = 2048;

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("{0}")]
    Invalid(String),
    #[error("{action}: {source}")]
    Io {
        action: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("{command}: {detail}")]
    Command { command: String, detail: String },
    #[error("decode network recovery state: {0}")]
    Decode(#[from] serde_json::Error),
}

impl NetworkError {
    /// Returns `true` when `prepare()` failed because the physical underlay
    /// temporarily lacks a default/escape route during Wi-Fi/cellular roam.
    pub fn is_transient_underlay_loss(&self) -> bool {
        match self {
            Self::Command { command, .. } => command == "ip" || command.starts_with("ip "),
            Self::Invalid(msg) => {
                msg.contains("unique physical endpoint route")
                    || msg.contains("no supported physical gateway route")
                    || msg.contains("physical interface")
            }
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct EndpointState {
    ip: String,
    port: u16,
}

impl EndpointState {
    fn address(&self) -> Result<IpAddr, NetworkError> {
        self.ip
            .parse()
            .map_err(|_| NetworkError::Invalid("invalid network journal endpoint".to_owned()))
    }

    fn prefix(&self) -> Result<String, NetworkError> {
        let address = self.address()?;
        Ok(format!(
            "{address}/{}",
            if address.is_ipv4() { 32 } else { 128 }
        ))
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
struct Action {
    kind: String,
    interface: String,
    index: u32,
    #[serde(skip_serializing_if = "String::is_empty")]
    link_kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    link_address: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    link_alias: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    previous_alias: String,
    #[serde(skip_serializing_if = "is_zero_u8")]
    family: u8,
    #[serde(skip_serializing_if = "String::is_empty")]
    destination: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    gateway: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    address: String,
    #[serde(skip_serializing_if = "is_zero_u16")]
    mtu: u16,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    was_up: bool,
    /// A sysctl value to restore, for `forwarding`.
    #[serde(skip_serializing_if = "String::is_empty")]
    previous_value: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
struct NetworkState {
    version: u8,
    table: String,
    metric: u32,
    #[serde(skip_serializing_if = "String::is_empty")]
    interface: String,
    #[serde(skip_serializing_if = "is_zero_u32")]
    index: u32,
    endpoints: Vec<EndpointState>,
    undo: Vec<Action>,
    /// Split tunnel: prefixes that may only leave through the tunnel. Empty
    /// means a full tunnel, which guards all traffic.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    split_prefixes: Vec<String>,
    /// Subnet router: networks behind this device that tunnel traffic is
    /// forwarded and masqueraded to.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    subnet_routes: Vec<String>,
    /// Full tunnel with local network access: the directly connected
    /// private networks the firewall lets through outside the tunnel.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    local_networks: Vec<String>,
    /// Full tunnel route exclusions (`--exclude-route`, `--bypass-china`, or
    /// `x-porta-exclude-routes`): prefixes permitted outside the tunnel on
    /// non-DNS ports without enabling LAN multicast/broadcast discovery.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    excluded_routes: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct LinkInfo {
    #[serde(rename = "ifindex")]
    index: u32,
    #[serde(rename = "ifname")]
    name: String,
    #[serde(default)]
    address: String,
    #[serde(default, rename = "ifalias")]
    alias: String,
    mtu: u32,
    #[serde(default)]
    flags: Vec<String>,
    #[serde(default, rename = "linkinfo")]
    link_info: LinkKind,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct LinkKind {
    #[serde(default, rename = "info_kind")]
    kind: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
struct RouteInfo {
    #[serde(default, rename = "dst")]
    destination: String,
    #[serde(default, rename = "dev")]
    device: String,
    #[serde(default)]
    gateway: String,
    #[serde(default)]
    metric: u32,
    #[serde(default)]
    protocol: Value,
    #[serde(default, rename = "type")]
    route_type: String,
    #[serde(default)]
    multipath: Value,
    #[serde(default)]
    nexthops: Value,
    #[serde(default)]
    nhid: u32,
}

impl RouteInfo {
    fn is_multipath(&self) -> bool {
        !self.multipath.is_null() || !self.nexthops.is_null() || self.nhid != 0
    }
}

pub struct NetworkManager {
    state_path: PathBuf,
    _lock: File,
    state: NetworkState,
    commands: Arc<dyn CommandRunner>,
    subnet_router: bool,
    allow_lan: bool,
}

impl NetworkManager {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, NetworkError> {
        Self::open_with_commands(path.into(), Arc::new(SystemCommandRunner))
    }

    fn open_with_commands(
        state_path: PathBuf,
        commands: Arc<dyn CommandRunner>,
    ) -> Result<Self, NetworkError> {
        if state_path.as_os_str().is_empty() || state_path.file_name().is_none() {
            return Err(NetworkError::Invalid(
                "network recovery state path is required".to_owned(),
            ));
        }
        let state_path = absolute(state_path)?;
        prepare_directory(&state_path)?;
        let lock = open_lock(&lock_path(&state_path))?;
        let state = match read_state(&state_path)? {
            Some(state) => {
                validate_state(&state)?;
                state
            }
            None => NetworkState::default(),
        };
        Ok(Self {
            subnet_router: false,
            allow_lan: false,
            state_path,
            _lock: lock,
            state,
            commands,
        })
    }

    pub fn recovery_endpoints(&self) -> Result<Vec<SocketAddr>, NetworkError> {
        self.state
            .endpoints
            .iter()
            .map(|endpoint| Ok(SocketAddr::new(endpoint.address()?, endpoint.port)))
            .collect()
    }

    /// Installs the fail-closed output guard without allowing any gateway
    /// endpoints yet, used when protection must resume before a gateway
    /// address can be resolved (for example after a sign-in pause expires on
    /// an offline network).
    pub async fn lockdown(&mut self) -> Result<(), NetworkError> {
        self.commands.check_resolver()?;
        self.invoke("resolvectl", &["status"], "").await?;
        self.check_rules(4).await?;
        if self.state.table.is_empty() {
            self.initialize_state()?;
        }
        self.protect().await
    }

    pub async fn prepare(&mut self, endpoint: SocketAddr) -> Result<(), NetworkError> {
        let endpoint = parse_endpoint(endpoint)?;
        self.preflight(&endpoint).await?;
        if self.state.table.is_empty() {
            self.initialize_state()?;
        }
        if !self.state.endpoints.contains(&endpoint) {
            if self.state.endpoints.len() >= MAX_ENDPOINTS {
                return Err(NetworkError::Invalid(
                    "protected endpoint limit reached; explicit cleanup is required".to_owned(),
                ));
            }
            self.state.endpoints.push(endpoint.clone());
            if let Err(error) = self.persist() {
                self.state.endpoints.pop();
                return Err(error);
            }
        }
        self.protect().await?;
        self.ensure_escape(&endpoint).await
    }

    /// Forwards and masquerades tunnel traffic to the subnets the gateway
    /// routes to this device.
    pub fn set_subnet_router(&mut self, enabled: bool) {
        self.subnet_router = enabled;
    }

    /// In a full tunnel, keeps directly connected private networks, such as
    /// printers and media players on the LAN, reachable outside the tunnel.
    pub fn set_allow_lan(&mut self, enabled: bool) {
        self.allow_lan = enabled;
    }

    /// Directly connected private networks other than the tunnel's, which
    /// must not contain the tunnel's addresses or DNS server.
    async fn local_networks(
        &self,
        interface: &str,
        lease: &Lease,
    ) -> Result<Vec<String>, NetworkError> {
        let tunnel_addresses = [
            Some(IpAddr::V4(lease.address.addr())),
            lease.dns.map(IpAddr::V4),
        ]
        .into_iter()
        .flatten()
        .chain(lease.ipv6().map(|address| IpAddr::V6(address.addr())))
        .collect::<Vec<_>>();
        let mut networks = Vec::new();
        for family in [4, 6] {
            for route in self.routes(family, Some(("scope", "link"))).await? {
                let Ok(network) = route.destination.parse::<ipnet::IpNet>() else {
                    continue;
                };
                let private = match network {
                    ipnet::IpNet::V4(network) => {
                        network.addr().is_private() || network.addr().is_link_local()
                    }
                    // Unique local addresses (fc00::/7).
                    ipnet::IpNet::V6(network) => network.addr().segments()[0] & 0xfe00 == 0xfc00,
                };
                if route.device != interface
                    && private
                    && network.prefix_len() >= if family == 4 { 8 } else { 48 }
                    && !tunnel_addresses
                        .iter()
                        .any(|address| network.contains(address))
                {
                    networks.push(network.trunc().to_string());
                }
            }
        }
        networks.sort();
        networks.dedup();
        Ok(networks)
    }

    pub async fn up(
        &mut self,
        interface: &str,
        endpoint: SocketAddr,
        lease: Lease,
        routing: &Routing,
    ) -> Result<(), NetworkError> {
        // Full tunnels resolve every name through the tunnel; split tunnels
        // only their DNS domains, and leave DNS alone without any.
        let tunnel_dns = routing.is_full_tunnel() || !routing.dns_domains.is_empty();
        validate_lease(interface, lease, tunnel_dns)?;
        self.prepare(endpoint).await?;
        if lease.dns
            == Some(match endpoint.ip() {
                IpAddr::V4(address) => address,
                IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
            })
        {
            return Err(NetworkError::Invalid(
                "tunnel DNS cannot be the physical transport endpoint".to_owned(),
            ));
        }
        let mut link = self
            .link(interface)
            .await?
            .ok_or_else(|| NetworkError::Invalid("TUN interface does not exist".to_owned()))?;
        if link.link_info.kind != "tun" || !link.flags.iter().any(|flag| flag == "POINTOPOINT") {
            return Err(NetworkError::Invalid(
                "automatic networking requires a point-to-point TUN interface".to_owned(),
            ));
        }
        let alias = format!("porta:{}", self.state.table);
        let mut previous_interface = self.state.interface.as_str();
        let mut previous_index = self.state.index;
        if previous_interface.is_empty() {
            if let Some(action) = self
                .state
                .undo
                .iter()
                .find(|action| matches!(action.kind.as_str(), "link" | "alias"))
            {
                previous_interface = &action.interface;
                previous_index = action.index;
            }
        }
        if !previous_interface.is_empty()
            && (previous_interface != interface
                || previous_index != link.index
                || link.alias != alias)
        {
            self.cleanup_matching(|action| action.kind != "escape")
                .await?;
            self.state.interface.clear();
            self.state.index = 0;
            self.state.subnet_routes.clear();
            self.persist()?;
            link = self
                .link(interface)
                .await?
                .ok_or_else(|| NetworkError::Invalid("TUN interface does not exist".to_owned()))?;
        }
        if link.alias != alias {
            if !link.alias.is_empty() {
                return Err(NetworkError::Invalid(
                    "automatic networking refuses to overwrite a pre-existing interface alias"
                        .to_owned(),
                ));
            }
            let action = link_action("alias", &link, &alias);
            self.record(action).await?;
            self.invoke(
                "ip",
                &["link", "set", "dev", interface, "alias", &alias],
                "",
            )
            .await?;
            link.alias = alias.clone();
        }
        if !self.has_action("link", interface, "") {
            if !self.addresses(interface).await?.is_empty() {
                return Err(NetworkError::Invalid(
                    "refusing to configure a TUN interface with pre-existing addresses".to_owned(),
                ));
            }
            let mut action = link_action("link", &link, &alias);
            action.mtu = u16::try_from(link.mtu).map_err(|_| {
                NetworkError::Invalid("TUN interface MTU cannot be restored safely".to_owned())
            })?;
            action.was_up = link.flags.iter().any(|flag| flag == "UP");
            self.record(action).await?;
        }
        if self.state.interface != interface || self.state.index != link.index {
            self.state.interface = interface.to_owned();
            self.state.index = link.index;
            self.persist()?;
        }
        self.invoke(
            "ip",
            &[
                "link",
                "set",
                "dev",
                interface,
                "mtu",
                &lease.mtu.to_string(),
                "up",
            ],
            "",
        )
        .await?;
        let address = lease.address.to_string();
        if !self.has_action("address", interface, &address) {
            let mut action = link_action("address", &link, &alias);
            action.address = address.clone();
            self.record(action).await?;
        }
        if !self.addresses(interface).await?.contains(&address) {
            self.invoke(
                "ip",
                &[
                    "-4",
                    "address",
                    "add",
                    &address,
                    "dev",
                    interface,
                    "noprefixroute",
                ],
                "",
            )
            .await?;
        }
        // IPv6 rides the tunnel only with an IPv6 lease; otherwise a full
        // tunnel keeps blocking it and a split tunnel leaves it alone.
        let address6 = match lease.ipv6() {
            Some(address6) if self.enable_ipv6(interface).await? => Some(address6.to_string()),
            _ => None,
        };
        if address6.is_some() && !endpoint.is_ipv6() {
            self.check_rules(6).await?;
        }
        if let Some(address6) = &address6 {
            if !self.has_action("address", interface, address6) {
                let mut action = link_action("address", &link, &alias);
                action.address = address6.clone();
                self.record(action).await?;
            }
            if !self.addresses(interface).await?.contains(address6) {
                self.invoke(
                    "ip",
                    &[
                        "-6",
                        "address",
                        "add",
                        address6,
                        "dev",
                        interface,
                        "nodad",
                        "noprefixroute",
                    ],
                    "",
                )
                .await?;
            }
        }
        let keep_v4: Vec<Ipv4Addr> = std::iter::once(lease.address.addr())
            .chain(lease.dns)
            .collect();
        let excluded_v4 = if routing.is_full_tunnel() {
            routing.effective_exclusions_v4(&keep_v4)
        } else {
            Vec::new()
        };
        let excluded_v6 = if routing.is_full_tunnel() && address6.is_some() {
            let keep_v6: Vec<std::net::Ipv6Addr> =
                lease.ipv6().map(|net| net.addr()).into_iter().collect();
            routing.effective_exclusions_v6(&keep_v6)
        } else {
            Vec::new()
        };
        let mut destinations: Vec<String> = if routing.is_full_tunnel() {
            porta_wire::routes::full_tunnel_ipv4_prefixes(&excluded_v4)
                .into_iter()
                .map(|net| net.to_string())
                .collect()
        } else {
            routing.routes.iter().map(ToString::to_string).collect()
        };
        if address6.is_some() {
            if routing.is_full_tunnel() {
                destinations.extend(
                    porta_wire::routes::full_tunnel_ipv6_prefixes(&excluded_v6)
                        .into_iter()
                        .map(|net| net.to_string()),
                );
            } else {
                destinations.extend(routing.routes6.iter().map(ToString::to_string));
            }
        }
        if destinations.len().saturating_add(32) > MAX_ACTIONS
            || excluded_v4.len().saturating_add(excluded_v6.len()) > MAX_DERIVED_EXCLUSIONS
        {
            return Err(NetworkError::Invalid(
                "derived route or exclusion set exceeds recovery journal capacity".to_owned(),
            ));
        }
        self.cleanup_matching(|action| {
            action.kind == "dns-route" && destinations.contains(&action.destination)
        })
        .await?;
        for destination in &destinations {
            let mut action = link_action("route", &link, &alias);
            action.family = if destination.contains(':') { 6 } else { 4 };
            action.destination = destination.clone();
            self.ensure_route(action).await?;
        }
        let dns_destination = if tunnel_dns {
            let dns = lease
                .dns
                .expect("validated automatic Linux lease includes DNS");
            let dns_destination = format!("{dns}/32");
            let already_routed = destinations.contains(&dns_destination);
            if !already_routed {
                let mut dns_route = link_action("dns-route", &link, &alias);
                dns_route.family = 4;
                dns_route.destination = dns_destination.clone();
                self.ensure_route(dns_route).await?;
            }
            self.configure_dns(interface, &link, &alias, dns, routing)
                .await?;
            (!already_routed).then_some(dns_destination)
        } else {
            self.cleanup_matching(|action| matches!(action.kind.as_str(), "dns" | "dns-route"))
                .await?;
            None
        };
        let endpoint = parse_endpoint(endpoint)?;
        let previous = std::mem::replace(&mut self.state.endpoints, vec![endpoint.clone()]);
        let mut split_prefixes = if routing.is_full_tunnel() {
            Vec::new()
        } else {
            destinations.clone()
        };
        if let Some(dns) = dns_destination
            .as_ref()
            .filter(|_| !routing.is_full_tunnel())
        {
            split_prefixes.push(dns.clone());
        }
        let subnet_routes = if self.subnet_router {
            routing.subnets.iter().map(ToString::to_string).collect()
        } else {
            Vec::new()
        };
        if !subnet_routes.is_empty() {
            self.ensure_forwarding(&link, &alias).await?;
        }
        let local_networks = if self.allow_lan && split_prefixes.is_empty() {
            self.local_networks(interface, &lease).await?
        } else {
            Vec::new()
        };
        let excluded_routes: Vec<String> = if split_prefixes.is_empty() {
            excluded_v4
                .iter()
                .map(ToString::to_string)
                .chain(excluded_v6.iter().map(ToString::to_string))
                .collect()
        } else {
            Vec::new()
        };
        let previous_split = std::mem::replace(&mut self.state.split_prefixes, split_prefixes);
        let previous_subnets = std::mem::replace(&mut self.state.subnet_routes, subnet_routes);
        let previous_local = std::mem::replace(&mut self.state.local_networks, local_networks);
        let previous_excluded = std::mem::replace(&mut self.state.excluded_routes, excluded_routes);
        if let Err(error) = self.persist() {
            self.state.endpoints = previous;
            self.state.split_prefixes = previous_split;
            self.state.subnet_routes = previous_subnets;
            self.state.local_networks = previous_local;
            self.state.excluded_routes = previous_excluded;
            return Err(error);
        }
        self.protect().await?;
        if self.state.subnet_routes.is_empty() {
            self.cleanup_matching(|action| action.kind == "forwarding")
                .await?;
        }
        let address_copy = address.clone();
        let address6_copy = address6.unwrap_or_default();
        let dns_copy = dns_destination.unwrap_or_default();
        let endpoint_prefix = endpoint.prefix()?;
        self.cleanup_matching(move |action| {
            (action.kind == "address"
                && action.address != address_copy
                && action.address != address6_copy)
                || (action.kind == "route" && !destinations.contains(&action.destination))
                || (action.kind == "dns-route" && action.destination != dns_copy)
                || (action.kind == "escape" && action.destination != endpoint_prefix)
        })
        .await
    }

    /// Turns IPv6 on for the TUN, which hosts may disable for new interfaces.
    /// The setting belongs to the TUN and disappears with it. Returns false
    /// when the kernel has no IPv6.
    async fn enable_ipv6(&self, interface: &str) -> Result<bool, NetworkError> {
        let key = format!("net/ipv6/conf/{interface}/disable_ipv6");
        let Ok(current) = self.invoke("sysctl", &["-n", &key], "").await else {
            return Ok(false);
        };
        if current.trim() != "0" {
            self.invoke("sysctl", &["-w", &format!("{key}=0")], "")
                .await?;
        }
        Ok(true)
    }

    /// Enables IPv4 forwarding for a subnet router, journaling the value it
    /// replaces. Forwarding that was already on is left to its owner.
    async fn ensure_forwarding(
        &mut self,
        link: &LinkInfo,
        alias: &str,
    ) -> Result<(), NetworkError> {
        if self
            .state
            .undo
            .iter()
            .any(|action| action.kind == "forwarding")
        {
            return Ok(());
        }
        let current = self
            .invoke("sysctl", &["-n", "net.ipv4.ip_forward"], "")
            .await?;
        if current.trim() == "1" {
            return Ok(());
        }
        let mut action = link_action("forwarding", link, alias);
        action.previous_value = current.trim().to_owned();
        self.record(action).await?;
        self.invoke("sysctl", &["-w", "net.ipv4.ip_forward=1"], "")
            .await?;
        Ok(())
    }

    /// Points systemd-resolved at the tunnel DNS server: for every name in a
    /// full tunnel, or only for the advertised domains in a split tunnel.
    async fn configure_dns(
        &mut self,
        interface: &str,
        link: &LinkInfo,
        alias: &str,
        dns: Ipv4Addr,
        routing: &Routing,
    ) -> Result<(), NetworkError> {
        if !self.has_action("dns", interface, "") {
            for property in ["dns", "domain"] {
                let output = self
                    .invoke("resolvectl", &[property, interface], "")
                    .await?;
                let current = output
                    .trim()
                    .split_once(':')
                    .map(|(_, value)| value.trim())
                    .ok_or_else(|| {
                        NetworkError::Invalid(
                            "could not inspect TUN resolver configuration".to_owned(),
                        )
                    })?;
                if !current.is_empty() {
                    return Err(NetworkError::Invalid(
                        "refusing to overwrite pre-existing TUN resolver configuration".to_owned(),
                    ));
                }
            }
            self.record(link_action("dns", link, alias)).await?;
        }
        let dns = dns.to_string();
        if !routing.is_full_tunnel() && !routing.dns_domains.is_empty() {
            self.check_split_dns_conflicts(interface, &routing.dns_domains)
                .await?;
        }
        let mut domains = vec!["domain".to_owned(), interface.to_owned()];
        if routing.is_full_tunnel() {
            domains.push("~.".to_owned());
        } else {
            domains.extend(
                routing
                    .dns_domains
                    .iter()
                    .map(|domain| format!("~{domain}")),
            );
        }
        let default_route = if routing.is_full_tunnel() {
            "yes"
        } else {
            "no"
        };
        self.invoke("resolvectl", &["dns", interface, &dns], "")
            .await?;
        self.invoke_owned("resolvectl", domains, "").await?;
        self.invoke(
            "resolvectl",
            &["default-route", interface, default_route],
            "",
        )
        .await?;
        Ok(())
    }

    /// Rejects split-DNS configuration when `Global` or another link claims
    /// the same or a more-specific domain suffix, which would cause
    /// systemd-resolved to duplicate or steer protected queries to that link.
    async fn check_split_dns_conflicts(
        &self,
        interface: &str,
        protected_domains: &[String],
    ) -> Result<(), NetworkError> {
        let output = self.invoke("resolvectl", &["domain"], "").await?;
        let normalized_protected: Vec<String> = protected_domains
            .iter()
            .filter_map(|domain| normalize_dns_domain(domain))
            .collect();
        if normalized_protected.is_empty() {
            return Ok(());
        }
        let tun_tag = format!("({interface})");
        for line in output.lines() {
            let Some((scope, raw_domains)) = line.split_once(':') else {
                continue;
            };
            let scope = scope.trim();
            if scope.ends_with(&tun_tag) {
                continue;
            }
            for token in raw_domains.split_whitespace() {
                let Some(other) = normalize_dns_domain(token) else {
                    continue;
                };
                for protected in &normalized_protected {
                    if other == *protected
                        || other
                            .strip_suffix(protected.as_str())
                            .is_some_and(|prefix| prefix.ends_with('.'))
                    {
                        return Err(NetworkError::Invalid(format!(
                            "cannot safely configure split DNS for {protected}: resolver scope {scope} also claims {other}"
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    pub async fn down(&mut self) -> Result<(), NetworkError> {
        self.cleanup_matching(|_| true).await?;
        if !self.state.table.is_empty() && self.table_exists().await? {
            let table = self.state.table.clone();
            self.invoke("nft", &["-f", "-"], &format!("delete table inet {table}\n"))
                .await?;
        }
        match fs::remove_file(&self.state_path) {
            Ok(()) => sync_directory(&self.state_path)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(NetworkError::Io {
                    action: "remove network recovery state",
                    source,
                });
            }
        }
        self.state = NetworkState::default();
        Ok(())
    }

    fn initialize_state(&mut self) -> Result<(), NetworkError> {
        let mut random = [0_u8; 8];
        rand::rng().fill_bytes(&mut random);
        self.state = NetworkState {
            version: STATE_VERSION,
            table: format!("porta_{}", hex::encode(random)),
            metric: 40_000 + ((u32::from(random[0]) << 4) + u32::from(random[1])) % 10_001,
            ..NetworkState::default()
        };
        if let Err(error) = self.persist() {
            self.state = NetworkState::default();
            return Err(error);
        }
        Ok(())
    }

    async fn preflight(&self, endpoint: &EndpointState) -> Result<(), NetworkError> {
        self.commands.check_resolver()?;
        self.invoke("resolvectl", &["status"], "").await?;
        self.check_rules(4).await?;
        if endpoint.address()?.is_ipv6() {
            self.check_rules(6).await?;
        }
        Ok(())
    }

    async fn protect(&self) -> Result<(), NetworkError> {
        let exists = self.table_exists().await?;
        let mut script = String::new();
        let split = !self.state.split_prefixes.is_empty();
        if exists {
            // Redeclaring the base chain updates its policy, which differs
            // between full and split tunnels, in the same transaction.
            script.push_str(&format!("flush chain inet {} output\n", self.state.table));
            script.push_str(&format!(
                "add chain inet {} output {{ type filter hook output priority -150; policy {}; }}\n",
                self.state.table,
                if split { "accept" } else { "drop" }
            ));
        } else {
            script.push_str(&format!(
                "add table inet {} {{ comment \"Porta client {}\"; }}\n",
                self.state.table, self.state.table
            ));
            script.push_str(&format!(
                "add chain inet {} output {{ type filter hook output priority -150; policy {}; }}\n",
                self.state.table,
                if split { "accept" } else { "drop" }
            ));
        }
        if !self.state.subnet_routes.is_empty() {
            script.push_str(&format!(
                "add chain inet {table} postrouting {{ type nat hook postrouting priority srcnat; policy accept; }}\n\
                 flush chain inet {table} postrouting\n\
                 add rule inet {table} postrouting iifname \"{interface}\" ip daddr {{ {subnets} }} masquerade\n",
                table = self.state.table,
                interface = self.state.interface,
                subnets = self.state.subnet_routes.join(", "),
            ));
        } else if exists && self.chain_exists("postrouting").await? {
            script.push_str(&format!(
                "delete chain inet {} postrouting\n",
                self.state.table
            ));
        }
        let mut add = |rule: &str| {
            script.push_str(&format!(
                "add rule inet {} output {rule}\n",
                self.state.table
            ));
        };
        add(r#"oifname "lo" accept"#);
        if !self.state.interface.is_empty() {
            if let Some(link) = self
                .action_link(&Action {
                    interface: self.state.interface.clone(),
                    index: self.state.index,
                    link_alias: format!("porta:{}", self.state.table),
                    link_kind: "tun".to_owned(),
                    ..Action::default()
                })
                .await?
            {
                add(&format!(
                    "oifname \"{}\" meta oif {} accept",
                    link.name, link.index
                ));
            }
        }
        let mut ipv6 = false;
        for endpoint in &self.state.endpoints {
            let family = if endpoint.address()?.is_ipv4() {
                "ip"
            } else {
                ipv6 = true;
                "ip6"
            };
            for protocol in ["tcp", "udp"] {
                add(&format!(
                    "{family} daddr {} {protocol} dport {} accept",
                    endpoint.ip, endpoint.port
                ));
            }
        }
        let need_ipv6_ndp = ipv6
            || (!split
                && self
                    .state
                    .excluded_routes
                    .iter()
                    .any(|route| route.contains(':')));
        if need_ipv6_ndp {
            add("ip6 daddr { fe80::/10, ff02::/16 } ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept");
        }
        if split {
            // Only tunneled destinations are guarded: they may not leave
            // through any other interface, except the pinned gateway endpoints
            // exempted immediately above. Other traffic, including IPv6
            // without an IPv6 lease, uses the device's own network.
            let (ipv6_split, ipv4_split): (Vec<_>, Vec<_>) = self
                .state
                .split_prefixes
                .iter()
                .map(String::as_str)
                .partition(|prefix| prefix.contains(':'));
            if !ipv4_split.is_empty() {
                add(&format!("ip daddr {{ {} }} drop", ipv4_split.join(", ")));
            }
            if !ipv6_split.is_empty() {
                add(&format!("ip6 daddr {{ {} }} drop", ipv6_split.join(", ")));
            }
            self.invoke("nft", &["-f", "-"], &script).await?;
            return Ok(());
        }
        add("udp dport { 53, 853 } drop");
        add("tcp dport { 53, 853 } drop");
        if !self.state.excluded_routes.is_empty() {
            let (ipv6_excl, ipv4_excl): (Vec<_>, Vec<_>) = self
                .state
                .excluded_routes
                .iter()
                .map(String::as_str)
                .partition(|network| network.contains(':'));
            if !ipv4_excl.is_empty() {
                add(&format!("ip daddr {{ {} }} accept", ipv4_excl.join(", ")));
            }
            if !ipv6_excl.is_empty() {
                add(&format!("ip6 daddr {{ {} }} accept", ipv6_excl.join(", ")));
            }
        }
        // Local network access: connected private networks, and the
        // multicast and broadcast that discovery (mDNS, SSDP) uses. DNS
        // stays in the tunnel because the rules above come first.
        if !self.state.local_networks.is_empty() {
            let (ipv6_lan, ipv4_lan): (Vec<_>, Vec<_>) = self
                .state
                .local_networks
                .iter()
                .map(String::as_str)
                .partition(|network| network.contains(':'));
            if !ipv4_lan.is_empty() {
                add(&format!("ip daddr {{ {} }} accept", ipv4_lan.join(", ")));
            }
            if !ipv6_lan.is_empty() {
                add(&format!("ip6 daddr {{ {} }} accept", ipv6_lan.join(", ")));
            }
            add("ip daddr { 224.0.0.0/4, 255.255.255.255 } accept");
            add("ip6 daddr { fe80::/10, ff00::/8 } accept");
        }
        self.invoke("nft", &["-f", "-"], &script).await?;
        Ok(())
    }

    async fn chain_exists(&self, chain: &str) -> Result<bool, NetworkError> {
        let output = self
            .invoke("nft", &["-j", "list", "chains", "inet"], "")
            .await?;
        let listing: Value = serde_json::from_str(&output)?;
        Ok(listing
            .get("nftables")
            .and_then(Value::as_array)
            .is_some_and(|items| {
                items.iter().any(|item| {
                    item.get("chain").is_some_and(|value| {
                        value.get("table").and_then(Value::as_str) == Some(&self.state.table)
                            && value.get("name").and_then(Value::as_str) == Some(chain)
                    })
                })
            }))
    }

    async fn table_exists(&self) -> Result<bool, NetworkError> {
        let output = self.invoke("nft", &["-j", "list", "tables"], "").await?;
        let listing: Value = serde_json::from_str(&output)?;
        let tables = listing
            .get("nftables")
            .and_then(Value::as_array)
            .ok_or_else(|| NetworkError::Invalid("invalid nftables listing".to_owned()))?;
        let mut found = false;
        for item in tables {
            let Some(table) = item.get("table") else {
                continue;
            };
            if table.get("family").and_then(Value::as_str) == Some("inet")
                && table.get("name").and_then(Value::as_str) == Some(&self.state.table)
            {
                found = true;
                break;
            }
        }
        if !found {
            return Ok(false);
        }
        let output = self
            .invoke(
                "nft",
                &["-j", "list", "table", "inet", &self.state.table],
                "",
            )
            .await?;
        let listing: Value = serde_json::from_str(&output)?;
        let owned = listing
            .get("nftables")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|item| item.get("table"))
            .any(|table| {
                table.get("family").and_then(Value::as_str) == Some("inet")
                    && table.get("name").and_then(Value::as_str) == Some(&self.state.table)
                    && table.get("comment").and_then(Value::as_str)
                        == Some(format!("Porta client {}", self.state.table).as_str())
            });
        if !owned {
            return Err(NetworkError::Invalid(
                "refusing to modify an nftables table without the journal ownership marker"
                    .to_owned(),
            ));
        }
        Ok(true)
    }

    async fn check_rules(&self, family: u8) -> Result<(), NetworkError> {
        let family_argument = format!("-{family}");
        let output = self
            .invoke("ip", &["-j", &family_argument, "rule", "show"], "")
            .await?;
        let rules: Vec<HashMap<String, Value>> = serde_json::from_str(&output)?;
        let mut local = false;
        let mut main = false;
        for rule in rules {
            if rule.keys().any(|key| {
                !matches!(
                    key.as_str(),
                    "priority" | "src" | "dst" | "table" | "protocol"
                )
            }) {
                return Err(NetworkError::Invalid(
                    "automatic full tunneling does not support custom policy-routing rules"
                        .to_owned(),
                ));
            }
            let priority = rule.get("priority").and_then(Value::as_u64).unwrap_or(0);
            let table = text_or_number(rule.get("table"));
            let source = rule.get("src").and_then(Value::as_str).unwrap_or_default();
            let destination = rule.get("dst").and_then(Value::as_str).unwrap_or_default();
            if !matches!(source, "" | "all") || !matches!(destination, "" | "all") {
                return Err(NetworkError::Invalid(
                    "automatic full tunneling does not support source/destination policy routing"
                        .to_owned(),
                ));
            }
            match (priority, table.as_str()) {
                (0, "local" | "255") => local = true,
                (32766, "main" | "254") => main = true,
                (32767, "default" | "253") => {}
                _ => {
                    return Err(NetworkError::Invalid(
                        "automatic full tunneling requires the standard local/main/default routing policy"
                            .to_owned(),
                    ));
                }
            }
        }
        if !local || !main {
            return Err(NetworkError::Invalid(
                "automatic full tunneling requires local and main routing rules".to_owned(),
            ));
        }
        Ok(())
    }

    async fn ensure_escape(&mut self, endpoint: &EndpointState) -> Result<(), NetworkError> {
        let family = if endpoint.address()?.is_ipv4() { 4 } else { 6 };
        let destination = endpoint.prefix()?;
        let routes = self.routes(family, Some(("exact", &destination))).await?;
        if routes.len() > 1 {
            return Err(NetworkError::Invalid(
                "multiple endpoint host routes are unsupported".to_owned(),
            ));
        }
        if let Some(route) = routes.first() {
            let owned_escape = self.state.undo.iter().any(|action| {
                action.kind == "escape"
                    && action.family == family
                    && action.destination == destination
                    && self.owned_route(route, action)
            });
            let mut stale_owned = false;
            if owned_escape {
                let mut defaults: Vec<RouteInfo> = self
                    .routes(family, Some(("default", "")))
                    .await?
                    .into_iter()
                    .filter(|candidate| candidate.device != self.state.interface)
                    .collect();
                defaults.sort_by_key(|candidate| candidate.metric);
                if let Some(best) = defaults.first() {
                    let unique = !defaults
                        .get(1)
                        .is_some_and(|second| second.metric == best.metric);
                    if unique
                        && (best.device != route.device || best.gateway != route.gateway)
                        && self.validate_physical_route(best, family).await.is_ok()
                    {
                        stale_owned = true;
                    }
                }
            }
            if !stale_owned {
                self.validate_physical_route(route, family).await?;
                return Ok(());
            }
            self.cleanup_matching(|action| {
                action.kind == "escape"
                    && action.family == family
                    && action.destination == destination
            })
            .await?;
        }
        let family_argument = format!("-{family}");
        let output = self
            .invoke(
                "ip",
                &["-j", &family_argument, "route", "get", &endpoint.ip],
                "",
            )
            .await?;
        let mut candidates: Vec<RouteInfo> = serde_json::from_str(&output)?;
        if candidates.len() != 1 {
            return Err(NetworkError::Invalid(
                "could not determine a unique physical endpoint route".to_owned(),
            ));
        }
        let mut chosen = candidates.remove(0);
        if chosen.device == self.state.interface && !self.state.interface.is_empty() {
            let defaults = self.routes(family, Some(("default", ""))).await?;
            let mut defaults = defaults
                .into_iter()
                .filter(|route| route.device != self.state.interface)
                .collect::<Vec<_>>();
            defaults.sort_by_key(|route| route.metric);
            chosen = defaults.first().cloned().ok_or_else(|| {
                NetworkError::Invalid(
                    "no supported physical gateway route for the tunnel endpoint".to_owned(),
                )
            })?;
            if defaults
                .get(1)
                .is_some_and(|route| route.metric == chosen.metric)
            {
                return Err(NetworkError::Invalid(
                    "multiple equal-cost physical gateways are unsupported".to_owned(),
                ));
            }
        }
        let link = self.validate_physical_route(&chosen, family).await?;
        let action = Action {
            kind: "escape".to_owned(),
            family,
            destination,
            interface: chosen.device,
            index: link.index,
            link_kind: link.link_info.kind,
            link_address: link.address,
            gateway: chosen.gateway,
            ..Action::default()
        };
        self.ensure_route(action).await
    }

    async fn validate_physical_route(
        &self,
        route: &RouteInfo,
        family: u8,
    ) -> Result<LinkInfo, NetworkError> {
        if !valid_interface(&route.device)
            || route.device == self.state.interface
            || !matches!(route.route_type.as_str(), "" | "unicast")
            || route.is_multipath()
        {
            return Err(NetworkError::Invalid(
                "no supported physical gateway route for the tunnel endpoint".to_owned(),
            ));
        }
        let link = self.link(&route.device).await?.ok_or_else(|| {
            NetworkError::Invalid("physical endpoint interface does not exist".to_owned())
        })?;
        if matches!(link.link_info.kind.as_str(), "tun" | "wireguard") {
            return Err(NetworkError::Invalid(
                "tunnel endpoint escape must use a non-tunnel interface".to_owned(),
            ));
        }
        if !route.gateway.is_empty() {
            let gateway: IpAddr = route
                .gateway
                .parse()
                .map_err(|_| NetworkError::Invalid("invalid physical gateway".to_owned()))?;
            if gateway.is_ipv4() != (family == 4) {
                return Err(NetworkError::Invalid("invalid physical gateway".to_owned()));
            }
        }
        Ok(link)
    }

    async fn ensure_route(&mut self, action: Action) -> Result<(), NetworkError> {
        let routes = self
            .routes(action.family, Some(("exact", action.destination.as_str())))
            .await?;
        if routes.len() > 1 {
            return Err(NetworkError::Invalid(format!(
                "multiple routes conflict with owned destination {}",
                action.destination
            )));
        }
        let recorded = self.state.undo.contains(&action);
        if let Some(route) = routes.first() {
            if recorded && self.owned_route(route, &action) {
                return Ok(());
            }
            return Err(NetworkError::Invalid(format!(
                "refusing to overwrite existing route {}",
                action.destination
            )));
        }
        if !recorded {
            self.record(action.clone()).await?;
        }
        let arguments = self.route_arguments("add", &action);
        self.invoke_owned("ip", arguments, "").await?;
        Ok(())
    }

    async fn cleanup_matching(
        &mut self,
        wanted: impl Fn(&Action) -> bool,
    ) -> Result<(), NetworkError> {
        let mut index = self.state.undo.len();
        while index > 0 {
            index -= 1;
            let action = self.state.undo[index].clone();
            if !wanted(&action) {
                continue;
            }
            self.undo(&action).await?;
            let previous = self.state.undo.clone();
            self.state.undo.remove(index);
            if let Err(error) = self.persist() {
                self.state.undo = previous;
                return Err(error);
            }
        }
        Ok(())
    }

    async fn undo(&self, action: &Action) -> Result<(), NetworkError> {
        if action.kind == "forwarding" {
            // Restore even when the TUN is already gone; leave a value that
            // something else changed since.
            let current = self
                .invoke("sysctl", &["-n", "net.ipv4.ip_forward"], "")
                .await?;
            if current.trim() == "1" {
                self.invoke(
                    "sysctl",
                    &[
                        "-w",
                        &format!("net.ipv4.ip_forward={}", action.previous_value),
                    ],
                    "",
                )
                .await?;
            }
            return Ok(());
        }
        let mut link = self.action_link(action).await?;
        if link.is_none() && action.kind == "escape" && !stable_link_identity(action) {
            let named = self.link(&action.interface).await?;
            if named
                .as_ref()
                .is_some_and(|link| link.index == action.index)
            {
                link = named;
            } else if self.link_by_index(action.index).await?.is_some() {
                return Err(NetworkError::Invalid(
                    "cannot verify renamed MAC-less escape interface ownership".to_owned(),
                ));
            }
        }
        let Some(link) = link else {
            return Ok(());
        };
        match action.kind.as_str() {
            "alias" => {
                self.invoke(
                    "ip",
                    &[
                        "link",
                        "set",
                        "dev",
                        &link.name,
                        "alias",
                        &action.previous_alias,
                    ],
                    "",
                )
                .await?;
            }
            "route" | "escape" | "dns-route" => {
                let mut current = action.clone();
                current.interface.clone_from(&link.name);
                let routes = self
                    .routes(action.family, Some(("exact", action.destination.as_str())))
                    .await?;
                if routes.iter().any(|route| self.owned_route(route, &current)) {
                    self.invoke_owned("ip", self.route_arguments("del", &current), "")
                        .await?;
                }
            }
            "address" => {
                if self.addresses(&link.name).await?.contains(&action.address) {
                    let family = if action.address.contains(':') {
                        "-6"
                    } else {
                        "-4"
                    };
                    self.invoke(
                        "ip",
                        &[family, "address", "del", &action.address, "dev", &link.name],
                        "",
                    )
                    .await?;
                }
            }
            "dns" => {
                self.invoke("resolvectl", &["revert", &link.name], "")
                    .await?;
            }
            "link" => {
                self.invoke(
                    "ip",
                    &[
                        "link",
                        "set",
                        "dev",
                        &link.name,
                        "mtu",
                        &action.mtu.to_string(),
                        if action.was_up { "up" } else { "down" },
                    ],
                    "",
                )
                .await?;
            }
            _ => {
                return Err(NetworkError::Invalid(
                    "unsupported network journal action".to_owned(),
                ));
            }
        }
        Ok(())
    }

    async fn action_link(&self, action: &Action) -> Result<Option<LinkInfo>, NetworkError> {
        let links = self.links().await?;
        if !action.link_alias.is_empty() {
            return Ok(links.into_iter().find(|link| {
                link.alias == action.link_alias
                    && link.index == action.index
                    && link.link_info.kind == action.link_kind
            }));
        }
        Ok(links
            .iter()
            .find(|link| {
                link.name == action.interface
                    && link.index == action.index
                    && same_link_identity(action, link)
            })
            .or_else(|| {
                links
                    .iter()
                    .find(|link| link.index == action.index && same_link_identity(action, link))
            })
            .cloned())
    }

    async fn record(&mut self, action: Action) -> Result<(), NetworkError> {
        if self.state.undo.len() >= MAX_ACTIONS {
            return Err(NetworkError::Invalid(
                "network journal action limit reached; explicit cleanup is required".to_owned(),
            ));
        }
        self.state.undo.push(action);
        if let Err(error) = self.persist() {
            self.state.undo.pop();
            return Err(error);
        }
        Ok(())
    }

    fn has_action(&self, kind: &str, interface: &str, address: &str) -> bool {
        self.state.undo.iter().any(|action| {
            action.kind == kind
                && action.interface == interface
                && (address.is_empty() || action.address == address)
        })
    }

    async fn links(&self) -> Result<Vec<LinkInfo>, NetworkError> {
        let output = self.invoke("ip", &["-j", "-d", "link", "show"], "").await?;
        Ok(serde_json::from_str(&output)?)
    }

    async fn link(&self, name: &str) -> Result<Option<LinkInfo>, NetworkError> {
        Ok(self
            .links()
            .await?
            .into_iter()
            .find(|link| link.name == name))
    }

    async fn link_by_index(&self, index: u32) -> Result<Option<LinkInfo>, NetworkError> {
        Ok(self
            .links()
            .await?
            .into_iter()
            .find(|link| link.index == index))
    }

    async fn addresses(&self, interface: &str) -> Result<Vec<String>, NetworkError> {
        let output = self
            .invoke("ip", &["-j", "address", "show", "dev", interface], "")
            .await?;
        let listing: Value = serde_json::from_str(&output)?;
        let mut addresses = Vec::new();
        for link in listing.as_array().into_iter().flatten() {
            for address in link
                .get("addr_info")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let (Some(local), Some(prefix)) = (
                    address.get("local").and_then(Value::as_str),
                    address.get("prefixlen").and_then(Value::as_u64),
                ) {
                    addresses.push(format!("{local}/{prefix}"));
                }
            }
        }
        Ok(addresses)
    }

    async fn routes(
        &self,
        family: u8,
        selector: Option<(&str, &str)>,
    ) -> Result<Vec<RouteInfo>, NetworkError> {
        let mut arguments = vec![
            "-j".to_owned(),
            "-N".to_owned(),
            format!("-{family}"),
            "route".to_owned(),
            "show".to_owned(),
            "table".to_owned(),
            "main".to_owned(),
        ];
        if let Some((kind, value)) = selector {
            arguments.push(kind.to_owned());
            if !value.is_empty() {
                arguments.push(value.to_owned());
            }
        }
        let output = self.invoke_owned("ip", arguments, "").await?;
        Ok(serde_json::from_str(&output)?)
    }

    fn owned_route(&self, route: &RouteInfo, action: &Action) -> bool {
        route.device == action.interface
            && route.gateway == action.gateway
            && route.metric == self.state.metric
            && text_or_number(Some(&route.protocol)) == ROUTE_PROTOCOL.to_string()
    }

    fn route_arguments(&self, operation: &str, action: &Action) -> Vec<String> {
        let mut arguments = vec![
            format!("-{}", action.family),
            "route".to_owned(),
            operation.to_owned(),
            action.destination.clone(),
            "table".to_owned(),
            "main".to_owned(),
        ];
        if !action.gateway.is_empty() {
            arguments.extend(["via".to_owned(), action.gateway.clone()]);
        }
        arguments.extend([
            "dev".to_owned(),
            action.interface.clone(),
            "proto".to_owned(),
            ROUTE_PROTOCOL.to_string(),
            "metric".to_owned(),
            self.state.metric.to_string(),
        ]);
        arguments
    }

    fn persist(&self) -> Result<(), NetworkError> {
        let encoded = serde_json::to_vec(&self.state)?;
        if encoded.len() as u64 > MAX_STATE_SIZE {
            return Err(NetworkError::Invalid(
                "network recovery state exceeds maximum size".to_owned(),
            ));
        }
        let mut random = [0_u8; 8];
        rand::rng().fill_bytes(&mut random);
        let pending = self
            .state_path
            .with_extension(format!("pending-{}", hex::encode(random)));
        let result = (|| -> std::io::Result<()> {
            let mut options = OpenOptions::new();
            use std::os::unix::fs::OpenOptionsExt as _;
            options
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
            let mut file = options.open(&pending)?;
            file.write_all(&encoded)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&pending, &self.state_path)?;
            File::open(
                self.state_path
                    .parent()
                    .expect("absolute state path has parent"),
            )?
            .sync_all()
        })();
        let _ = fs::remove_file(&pending);
        result.map_err(|source| NetworkError::Io {
            action: "persist network recovery state",
            source,
        })
    }

    async fn invoke(
        &self,
        program: &str,
        arguments: &[&str],
        input: &str,
    ) -> Result<String, NetworkError> {
        self.invoke_owned(
            program,
            arguments.iter().map(|value| (*value).to_owned()).collect(),
            input,
        )
        .await
    }

    async fn invoke_owned(
        &self,
        program: &str,
        arguments: Vec<String>,
        input: &str,
    ) -> Result<String, NetworkError> {
        self.commands
            .run(program, arguments, input.to_owned())
            .await
    }
}

#[async_trait]
trait CommandRunner: Send + Sync {
    fn check_resolver(&self) -> Result<(), NetworkError>;

    async fn run(
        &self,
        program: &str,
        arguments: Vec<String>,
        input: String,
    ) -> Result<String, NetworkError>;
}

struct SystemCommandRunner;

#[async_trait]
impl CommandRunner for SystemCommandRunner {
    fn check_resolver(&self) -> Result<(), NetworkError> {
        check_stub_resolver()
    }

    async fn run(
        &self,
        program: &str,
        arguments: Vec<String>,
        input: String,
    ) -> Result<String, NetworkError> {
        if unsafe { libc::geteuid() } != 0 {
            return Err(NetworkError::Invalid(
                "automatic Linux networking requires root".to_owned(),
            ));
        }
        let display = format!("{program} {}", arguments.join(" "));
        let mut command = Command::new(program);
        command
            .args(&arguments)
            .env("LC_ALL", "C")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = command.spawn().map_err(|source| NetworkError::Io {
            action: "start network command",
            source,
        })?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| NetworkError::Invalid("network command has no stdin".to_owned()))?;
        let input = input.into_bytes();
        let output = timeout(Duration::from_secs(10), async move {
            if !input.is_empty() {
                stdin.write_all(&input).await?;
            }
            drop(stdin);
            child.wait_with_output().await
        })
        .await
        .map_err(|_| NetworkError::Command {
            command: display.clone(),
            detail: "deadline exceeded".to_owned(),
        })?
        .map_err(|source| NetworkError::Io {
            action: "run network command",
            source,
        })?;
        if !output.status.success() {
            return Err(NetworkError::Command {
                command: display,
                detail: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            });
        }
        String::from_utf8(output.stdout).map_err(|error| {
            NetworkError::Invalid(format!("network command returned invalid UTF-8: {error}"))
        })
    }
}

fn is_zero_u8(value: &u8) -> bool {
    *value == 0
}

fn is_zero_u16(value: &u16) -> bool {
    *value == 0
}

fn is_zero_u32(value: &u32) -> bool {
    *value == 0
}

fn link_action(kind: &str, link: &LinkInfo, alias: &str) -> Action {
    Action {
        kind: kind.to_owned(),
        interface: link.name.clone(),
        index: link.index,
        link_kind: link.link_info.kind.clone(),
        link_address: link.address.clone(),
        link_alias: alias.to_owned(),
        ..Action::default()
    }
}

fn stable_link_identity(action: &Action) -> bool {
    !action.link_address.is_empty() && action.link_address != "00:00:00:00:00:00"
}

fn same_link_identity(action: &Action, link: &LinkInfo) -> bool {
    stable_link_identity(action)
        && action.link_address.eq_ignore_ascii_case(&link.address)
        && action.link_kind == link.link_info.kind
}

fn valid_link_address(address: &str) -> bool {
    if address.is_empty() {
        return true;
    }
    let separator = if address.contains(':') {
        ':'
    } else if address.contains('-') {
        '-'
    } else {
        return false;
    };
    let octets = address.split(separator).collect::<Vec<_>>();
    matches!(octets.len(), 6 | 8 | 20)
        && octets
            .iter()
            .all(|octet| octet.len() == 2 && u8::from_str_radix(octet, 16).is_ok())
}

fn absolute(path: PathBuf) -> Result<PathBuf, NetworkError> {
    if path.is_absolute() {
        return Ok(path);
    }
    Ok(std::env::current_dir()
        .map_err(|source| NetworkError::Io {
            action: "resolve network recovery state path",
            source,
        })?
        .join(path))
}

fn lock_path(path: &Path) -> PathBuf {
    let mut value = OsString::from(path.as_os_str());
    value.push(".lock");
    PathBuf::from(value)
}

fn prepare_directory(path: &Path) -> Result<(), NetworkError> {
    let directory = path.parent().ok_or_else(|| {
        NetworkError::Invalid("network recovery state path is required".to_owned())
    })?;
    use std::os::unix::fs::DirBuilderExt as _;
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder
        .create(directory)
        .map_err(|source| NetworkError::Io {
            action: "create network recovery directory",
            source,
        })?;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let metadata = fs::symlink_metadata(directory).map_err(|source| NetworkError::Io {
        action: "inspect network recovery directory",
        source,
    })?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o022 != 0
    {
        return Err(NetworkError::Invalid(
            "network state directory must be a non-symlink directory owned by the current user and not writable by other users"
                .to_owned(),
        ));
    }
    Ok(())
}

fn open_lock(path: &Path) -> Result<File, NetworkError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|source| NetworkError::Io {
            action: "open network recovery lock",
            source,
        })?;
    validate_private_file(&file)?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(NetworkError::Io {
            action: "lock network recovery state",
            source: std::io::Error::last_os_error(),
        });
    }
    Ok(file)
}

/// Reads persisted protected endpoints from `path` without taking the
/// exclusive lock, for capturing active endpoints before cancelling a session.
pub fn peek_recovery_endpoints(path: &Path) -> Vec<SocketAddr> {
    let Ok(Some(state)) = read_state(path) else {
        return Vec::new();
    };
    if validate_state(&state).is_err() {
        return Vec::new();
    }
    state
        .endpoints
        .iter()
        .filter_map(|endpoint| Some(SocketAddr::new(endpoint.address().ok()?, endpoint.port)))
        .collect()
}

fn normalize_dns_domain(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches('~')
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn read_state(path: &Path) -> Result<Option<NetworkState>, NetworkError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(None);
        }
        Err(source) => {
            return Err(NetworkError::Io {
                action: "open network recovery state",
                source,
            });
        }
    };
    validate_private_file(&file)?;
    let mut encoded = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_STATE_SIZE + 1)
        .read_to_end(&mut encoded)
        .map_err(|source| NetworkError::Io {
            action: "read network recovery state",
            source,
        })?;
    if encoded.len() as u64 > MAX_STATE_SIZE {
        return Err(NetworkError::Invalid(
            "network recovery state exceeds maximum size".to_owned(),
        ));
    }
    Ok(Some(serde_json::from_slice(&encoded)?))
}

fn validate_private_file(file: &File) -> Result<(), NetworkError> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let metadata = file.metadata().map_err(|source| NetworkError::Io {
        action: "inspect network recovery file",
        source,
    })?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(NetworkError::Invalid(
            "network recovery files must be private, singly linked regular files owned by the current user"
                .to_owned(),
        ));
    }
    Ok(())
}

fn validate_state(state: &NetworkState) -> Result<(), NetworkError> {
    if state.version != STATE_VERSION
        || state.table.len() != "porta_".len() + 16
        || !state.table.starts_with("porta_")
        || hex::decode(&state.table["porta_".len()..]).is_err()
        || !(40_000..=50_000).contains(&state.metric)
        || (!state.interface.is_empty() && (!valid_interface(&state.interface) || state.index == 0))
        || state.endpoints.len() > MAX_ENDPOINTS
        || state.undo.len() > MAX_ACTIONS
    {
        return Err(NetworkError::Invalid(
            "invalid network journal header".to_owned(),
        ));
    }
    if state.split_prefixes.len() > 128
        || state.split_prefixes.iter().any(|prefix| {
            prefix.parse::<IpNet>().map_or(true, |parsed| {
                parsed.prefix_len() == 0 || parsed != parsed.trunc()
            })
        })
    {
        return Err(NetworkError::Invalid(
            "invalid network journal split route".to_owned(),
        ));
    }
    if state.excluded_routes.len() > MAX_DERIVED_EXCLUSIONS
        || state.excluded_routes.iter().any(|prefix| {
            prefix.parse::<IpNet>().map_or(true, |parsed| {
                parsed.prefix_len() == 0 || parsed != parsed.trunc()
            })
        })
    {
        return Err(NetworkError::Invalid(
            "invalid network journal excluded route".to_owned(),
        ));
    }
    if state.subnet_routes.len() > 16
        || state.subnet_routes.iter().any(|prefix| {
            prefix.parse::<ipnet::Ipv4Net>().map_or(true, |parsed| {
                parsed.prefix_len() == 0 || parsed != parsed.trunc()
            })
        })
        || (!state.subnet_routes.is_empty() && !valid_interface(&state.interface))
    {
        return Err(NetworkError::Invalid(
            "invalid network journal subnet route".to_owned(),
        ));
    }
    for endpoint in &state.endpoints {
        let parsed = parse_endpoint(SocketAddr::new(endpoint.address()?, endpoint.port))?;
        if parsed != *endpoint {
            return Err(NetworkError::Invalid(
                "invalid network journal endpoint".to_owned(),
            ));
        }
    }
    for action in &state.undo {
        validate_action(action, state)?;
    }
    Ok(())
}

fn validate_action(action: &Action, state: &NetworkState) -> Result<(), NetworkError> {
    if !valid_interface(&action.interface)
        || action.index == 0
        || action.link_kind.len() > 64
        || action.link_address.len() > 64
        || !valid_link_address(&action.link_address)
        || action.link_alias.len() > 128
        || action.previous_alias.len() > 128
    {
        return Err(NetworkError::Invalid(
            "invalid network journal action interface".to_owned(),
        ));
    }
    if action.kind != "escape"
        && (action.link_alias != format!("porta:{}", state.table) || action.link_kind != "tun")
    {
        return Err(NetworkError::Invalid(
            "network journal action lacks tunnel ownership".to_owned(),
        ));
    }
    match action.kind.as_str() {
        "alias" if action.previous_alias.is_empty() => Ok(()),
        "link" if (68..=u16::MAX).contains(&action.mtu) => Ok(()),
        "address" => action
            .address
            .parse::<IpNet>()
            .ok()
            .filter(|prefix| match prefix {
                IpNet::V4(prefix) => valid_unicast(prefix.addr()),
                IpNet::V6(prefix) => {
                    prefix.prefix_len() == 128
                        && !prefix.addr().is_multicast()
                        && !prefix.addr().is_unspecified()
                        && !prefix.addr().is_loopback()
                }
            })
            .map(|_| ())
            .ok_or_else(|| NetworkError::Invalid("invalid network journal address".to_owned())),
        "route" | "escape" | "dns-route" => {
            let prefix: IpNet = action
                .destination
                .parse()
                .map_err(|_| NetworkError::Invalid("invalid network journal route".to_owned()))?;
            let gateway = if action.gateway.is_empty() {
                None
            } else {
                Some(action.gateway.parse::<IpAddr>().map_err(|_| {
                    NetworkError::Invalid("invalid network journal gateway".to_owned())
                })?)
            };
            if !matches!(action.family, 4 | 6)
                || prefix.addr().is_ipv4() != (action.family == 4)
                || (action.kind == "route"
                    && (prefix.prefix_len() == 0 || prefix != prefix.trunc()))
                || (action.kind == "escape"
                    && prefix.prefix_len() != if action.family == 4 { 32 } else { 128 })
                || (action.kind == "dns-route"
                    && (action.family != 4
                        || prefix.prefix_len() != 32
                        || !valid_unicast(match prefix.addr() {
                            IpAddr::V4(address) => address,
                            IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
                        })))
                || gateway.is_some_and(|gateway| gateway.is_ipv4() != (action.family == 4))
            {
                return Err(NetworkError::Invalid(
                    "invalid network journal route".to_owned(),
                ));
            }
            Ok(())
        }
        "dns" => Ok(()),
        "forwarding" if action.previous_value == "0" => Ok(()),
        _ => Err(NetworkError::Invalid(
            "invalid network journal action".to_owned(),
        )),
    }
}

fn parse_endpoint(endpoint: SocketAddr) -> Result<EndpointState, NetworkError> {
    if endpoint.port() == 0
        || matches!(endpoint.port(), 53 | 853)
        || !usable_endpoint(endpoint.ip())
    {
        return Err(NetworkError::Invalid(
            "tunnel endpoint requires a unicast IP and non-DNS TCP/UDP port".to_owned(),
        ));
    }
    Ok(EndpointState {
        ip: endpoint.ip().to_string(),
        port: endpoint.port(),
    })
}

fn usable_endpoint(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => valid_unicast(address),
        IpAddr::V6(address) => {
            !address.is_unspecified()
                && !address.is_loopback()
                && !address.is_multicast()
                && !address.is_unicast_link_local()
        }
    }
}

fn valid_unicast(address: Ipv4Addr) -> bool {
    !address.is_unspecified()
        && !address.is_loopback()
        && !address.is_link_local()
        && !address.is_multicast()
        && address != Ipv4Addr::BROADCAST
}

fn validate_lease(interface: &str, lease: Lease, tunnel_dns: bool) -> Result<(), NetworkError> {
    if !valid_interface(interface)
        || !valid_unicast(lease.address.addr())
        || (tunnel_dns
            && lease
                .dns
                .is_none_or(|dns| !valid_unicast(dns) || dns == lease.address.addr()))
        || !(576..=9000).contains(&lease.mtu)
    {
        return Err(NetworkError::Invalid(
            "automatic Linux networking requires an IPv4 unicast lease and DNS server, and MTU 576..9000"
                .to_owned(),
        ));
    }
    Ok(())
}

fn valid_interface(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name != "lo"
        && name
            .bytes()
            .all(|value| value.is_ascii_alphanumeric() || matches!(value, b'_' | b'-' | b'.'))
}

fn check_stub_resolver() -> Result<(), NetworkError> {
    let target = fs::canonicalize("/etc/resolv.conf").map_err(|source| NetworkError::Io {
        action: "inspect resolver configuration",
        source,
    })?;
    if target != Path::new("/run/systemd/resolve/stub-resolv.conf")
        && target != Path::new("/usr/lib/systemd/resolv.conf")
    {
        return Err(NetworkError::Invalid(
            "automatic DNS requires /etc/resolv.conf linked to systemd-resolved's local stub; other resolver managers are unsupported"
                .to_owned(),
        ));
    }
    let contents = fs::read_to_string("/etc/resolv.conf").map_err(|source| NetworkError::Io {
        action: "read resolver configuration",
        source,
    })?;
    let mut found = false;
    for line in contents.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if fields.first() != Some(&"nameserver") {
            continue;
        }
        if !matches!(fields.get(1), Some(&"127.0.0.53" | &"127.0.0.54")) {
            return Err(NetworkError::Invalid(
                "automatic DNS requires exclusively systemd-resolved loopback stub nameservers"
                    .to_owned(),
            ));
        }
        found = true;
    }
    if !found {
        return Err(NetworkError::Invalid(
            "systemd-resolved stub has no nameserver".to_owned(),
        ));
    }
    Ok(())
}

fn text_or_number(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(value)) => value.clone(),
        Some(Value::Number(value)) => value.to_string(),
        _ => String::new(),
    }
}

fn sync_directory(path: &Path) -> Result<(), NetworkError> {
    File::open(path.parent().expect("absolute state path has parent"))
        .and_then(|directory| directory.sync_all())
        .map_err(|source| NetworkError::Io {
            action: "sync network recovery directory",
            source,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_validation_rejects_injection_and_unowned_actions() {
        let state = NetworkState {
            version: STATE_VERSION,
            table: "porta_0011223344556677".to_owned(),
            metric: 40_100,
            endpoints: vec![EndpointState {
                ip: "198.51.100.10".to_owned(),
                port: 443,
            }],
            ..NetworkState::default()
        };
        assert!(validate_state(&state).is_ok());

        let mut injected = state.clone();
        injected.table = "porta_x; flush ruleset".to_owned();
        assert!(validate_state(&injected).is_err());

        let mut unowned = state;
        unowned.undo.push(Action {
            kind: "route".to_owned(),
            interface: "porta0".to_owned(),
            index: 10,
            link_kind: "tun".to_owned(),
            destination: "0.0.0.0/1".to_owned(),
            family: 4,
            ..Action::default()
        });
        assert!(validate_state(&unowned).is_err());
    }

    #[test]
    fn endpoint_and_interface_validation_are_strict() {
        assert!(parse_endpoint("198.51.100.10:443".parse().unwrap()).is_ok());
        for endpoint in [
            "0.0.0.0:443",
            "127.0.0.1:443",
            "224.0.0.1:443",
            "1.1.1.1:53",
        ] {
            assert!(
                parse_endpoint(endpoint.parse().unwrap()).is_err(),
                "{endpoint}"
            );
        }
        assert!(valid_interface("porta0"));
        assert!(!valid_interface("lo"));
        assert!(!valid_interface("porta0;reboot"));
    }

    #[test]
    fn accepts_supported_linux_link_layer_address_lengths() {
        assert!(valid_link_address(""));
        assert!(valid_link_address("02:00:00:00:00:01"));
        assert!(valid_link_address("02-00-00-ff-fe-00-00-01"));
        assert!(valid_link_address(
            "00:00:02:c9:00:00:00:00:00:00:00:00:00:00:00:00:00:00:00:01"
        ));
        assert!(!valid_link_address("02:00:00:00:00"));
        assert!(!valid_link_address("02:00:00:00:00:zz"));
    }

    #[test]
    fn transient_underlay_loss_matches_full_ip_route_command_strings() {
        let err = NetworkError::Command {
            command: "ip -j -4 route get 203.0.113.10".to_owned(),
            detail: "RTNETLINK answers: Network is unreachable".to_owned(),
        };
        assert!(err.is_transient_underlay_loss());

        let nft_err = NetworkError::Command {
            command: "nft -f -".to_owned(),
            detail: "syntax error".to_owned(),
        };
        assert!(!nft_err.is_transient_underlay_loss());
    }
}

#[cfg(test)]
#[path = "network_recovery_tests.rs"]
mod recovery_tests;
