use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::ClientConfig as RustlsClientConfig;
use thiserror::Error;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::failover::{self, Candidate};
use crate::identity::IdentityError;
use crate::tunnel::{self, ClientError, Connection, DeliveryMode, Lease, Transport};

use super::identity;
use super::network::{NetworkError, NetworkManager};
use super::tun::{Tun, TunError};

const PACKET_QUEUE: usize = 1024;
const STABLE_CONNECTION: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct Config {
    /// Gateways sharing one account registry, tried fastest first.
    pub servers: Vec<Url>,
    pub token: String,
    pub tls: Arc<RustlsClientConfig>,
    pub tls_sni: Option<String>,
    pub ws_path: Option<String>,
    /// Optional DPI evasion settings (default: off — clean browser mimicry).
    pub evasion: porta_wire::evasion::EvasionConfig,
    /// Optional explicit RFC 9849 `ECHConfigList` bytes (overrides DoH `HTTPS` RR discovery).
    pub ech_config: Option<Vec<u8>>,
    pub transport: Transport,
    /// The browser whose handshakes the connections copy.
    pub browser: crate::fingerprint::Browser,
    pub interface_name: String,
    pub network_state_path: PathBuf,
    pub wintun_path: Option<PathBuf>,
    pub manual_network: bool,
    pub reconnect: bool,
    pub connect_timeout: Duration,
    pub reconnect_max_delay: Duration,
    /// In a full tunnel, keep the directly connected private networks
    /// reachable outside the tunnel.
    pub allow_lan: bool,
    /// Dial this `IP[:PORT]`, a relay that forwards to the only gateway,
    /// instead of the gateway's own address.
    pub relay: Option<String>,
    /// Optional CA path used to build per-gateway thumbprint TLS configs.
    pub ca_path: Option<PathBuf>,
    /// Whether TLS verification is disabled (development only).
    pub insecure: bool,
    /// Per-gateway `origin=IP[:PORT]` relay mappings.
    pub relays: Vec<String>,
    /// DNS-over-HTTPS resolver URLs (`auto` uses built-in uncensored + domestic DoH).
    pub doh_urls: Vec<String>,
    /// Decentralized manifest URLs or `dns:domain` TXT sources.
    pub manifest_sources: Vec<String>,
    /// Base64url Ed25519 manifest public key.
    pub manifest_key: Option<String>,
    /// Optional base64url manifest encryption secret.
    pub manifest_secret: Option<String>,
    /// Optional per-gateway weights (index-aligned with `servers`).
    pub gateway_weights: Vec<u16>,
    /// Optional per-gateway preferred transports (index-aligned with `servers`).
    pub gateway_transports: Vec<Option<Transport>>,
    /// Optional per-gateway TLS `ClientHello` SNI overrides (index-aligned with `servers`).
    pub gateway_snis: Vec<Option<String>>,
    /// Optional per-gateway WebSocket upgrade path overrides (index-aligned with `servers`).
    pub gateway_ws_paths: Vec<Option<String>>,
    /// Optional per-gateway DPI evasion hints (index-aligned with `servers`).
    pub gateway_evasions: Vec<porta_wire::evasion::EvasionConfig>,
    /// Optional per-gateway explicit `ECHConfigList` bytes (index-aligned with `servers`).
    pub gateway_ech_configs: Vec<Option<Vec<u8>>>,
    /// Full-tunnel prefixes bypassed locally (`--exclude-route`, `--bypass-china`).
    pub exclude_routes: Vec<ipnet::IpNet>,
    /// Full-tunnel domains/wildcards bypassed dynamically via live DNS snooping.
    pub exclude_domains: Vec<String>,
    /// Install fail-closed WFP protection before attempting the first handshake
    /// (used when reconnecting after a temporary captive-portal sign-in pause).
    pub protect_before_connect: bool,
    /// Previously protected gateway endpoints to fall back to when
    /// `protect_before_connect` is set and fresh DNS/manifest bootstrap fails.
    pub fallback_endpoints: Vec<SocketAddr>,
}

#[derive(Clone, Debug)]
pub struct ConnectionInfo {
    pub transport: Transport,
    pub delivery_mode: DeliveryMode,
    pub remote_address: SocketAddr,
    pub lease: Lease,
    /// Account limits the gateway reported when the tunnel was established.
    pub account: crate::tunnel::AccountStatus,
    /// Destinations the gateway tunnels; empty routes mean a full tunnel.
    pub routing: crate::tunnel::Routing,
    pub connected_at: Instant,
}

#[derive(Clone, Debug)]
pub enum Event {
    RecoveringNetwork,
    Connecting {
        attempt: u64,
        /// The gateway's origin, from the profile's gateways.
        gateway: String,
        remote_address: SocketAddr,
    },
    ConfiguringNetwork,
    Connected(Box<ConnectionInfo>),
    Progress {
        uploaded_bytes: u64,
        downloaded_bytes: u64,
        /// Latest gateway-reported limits, which can change while connected.
        account: crate::tunnel::AccountStatus,
    },
    /// The devices the tunnel reaches directly changed.
    DirectPeers(Vec<crate::tunnel::DirectPeer>),
    Reconnecting {
        reason: String,
        delay: Duration,
        /// The network intercepts the gateway, as a captive network does
        /// until the user signs in; see [`crate::captive`].
        sign_in_required: bool,
    },
    Stopping,
}

pub trait Observer: Send + Sync {
    fn event(&self, event: Event);
}

impl<F> Observer for F
where
    F: Fn(Event) + Send + Sync,
{
    fn event(&self, event: Event) {
        self(event);
    }
}

#[derive(Debug, Error)]
pub enum RunError {
    #[error("{0}")]
    Invalid(String),
    #[error("resolve gateway endpoint: {0}")]
    Resolve(#[source] ClientError),
    #[error("device identity: {0}")]
    Identity(#[from] IdentityError),
    #[error("open Windows network manager: {0}")]
    Network(#[from] NetworkError),
    #[error("open Windows tunnel: {0}")]
    Tun(#[from] TunError),
    #[error("tunnel: {0}")]
    Runtime(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("tunnel failed while the fail-closed network guard remains active at {state_path}: {source}")]
    GuardRetained {
        state_path: PathBuf,
        #[source]
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("tunnel stopped")]
    Cancelled,
}

impl RunError {
    /// The account limit that ended the tunnel, if the gateway reported one.
    pub fn account_denial(&self) -> Option<crate::tunnel::AccountDenial> {
        let mut source: Option<&(dyn std::error::Error + 'static)> = Some(self);
        while let Some(error) = source {
            if let Some(denial) = error
                .downcast_ref::<ClientError>()
                .and_then(ClientError::denial)
            {
                return Some(denial);
            }
            source = error.source();
        }
        None
    }
}

pub async fn run(
    config: Config,
    cancellation: CancellationToken,
    observer: Arc<dyn Observer>,
) -> Result<(), RunError> {
    // The identity can change once: to a TPM key, when an account
    // requires hardware-protected devices.
    let identity = Arc::new(std::sync::RwLock::new(Arc::new(identity::current()?)));
    let current_identity = {
        let identity = Arc::clone(&identity);
        move || {
            Arc::clone(
                &identity
                    .read()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()),
            )
        }
    };
    let proof_token = config.token.clone();
    let proof_identity = current_identity.clone();
    let proof = Arc::new(move |method: &str, path: &str| {
        proof_identity()
            .proof(&proof_token, method, path)
            .map_err(|error| {
                if error.is_retryable() {
                    ClientError::retryable(error)
                } else {
                    ClientError::permanent(error)
                }
            })
    });
    let attested = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut opportunistic_attest_attempted = false;
    let mut upgraded = false;

    let mut network = if config.manual_network {
        None
    } else {
        let mut manager = NetworkManager::open(config.network_state_path.clone())?;
        manager.set_allow_lan(config.allow_lan);
        Some(manager)
    };
    let mut network_active = network.as_ref().is_some_and(NetworkManager::needs_cleanup);
    failover::set_lkg_cache_dir(
        config
            .network_state_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty()),
    );

    let mut servers = config.servers.clone();
    let mut gateway_weights = config.gateway_weights.clone();
    let mut gateway_transports = config.gateway_transports.clone();
    let mut gateway_snis = config.gateway_snis.clone();
    let mut gateway_ws_paths = config.gateway_ws_paths.clone();
    let mut gateway_evasions = config.gateway_evasions.clone();
    let mut gateway_ech_configs = config.gateway_ech_configs.clone();
    let mut gateway_tls: Vec<Option<Arc<RustlsClientConfig>>> = vec![None; servers.len()];
    let mut relay_mappings = config.relays.clone();
    let mut doh_urls = crate::doh::parse_doh_urls(&config.doh_urls).map_err(RunError::Invalid)?;
    let mut manifest_bootstrapped = false;

    if !config.manifest_sources.is_empty() {
        let raw_key = config
            .manifest_key
            .as_deref()
            .filter(|k| !k.trim().is_empty())
            .ok_or_else(|| {
                RunError::Invalid(
                    "manifest_key is required when manifest_sources are set".to_owned(),
                )
            })?;
        let _ = porta_wire::manifest::parse_verifying_keys(raw_key)
            .map_err(|err| RunError::Invalid(err.to_string()))?;
        let secret_bytes = config
            .manifest_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.as_bytes().to_vec());
        let bootstrap_tls = crate::tls::config(config.ca_path.as_deref(), None, config.insecure)
            .map_err(|error| RunError::Invalid(error.to_string()))?;
        let cache = crate::manifest::ManifestCache::beside(&config.network_state_path, raw_key);
        match crate::manifest::resolve_manifest_with_protector_and_evasion(
            &config.manifest_sources,
            raw_key,
            secret_bytes.as_deref(),
            Some(&cache),
            &doh_urls,
            &bootstrap_tls,
            config.browser,
            config.evasion,
            None,
            &cancellation,
        )
        .await
        {
            Ok(manifest) => {
                let now_unix = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                let has_live_source = config.manifest_sources.iter().any(|s| {
                    !s.trim()
                        .starts_with(porta_wire::manifest::INLINE_MANIFEST_PREFIX)
                });
                manifest_bootstrapped = has_live_source && manifest.expires_at > now_unix;
                if doh_urls.is_empty() && !manifest.doh_urls.is_empty() {
                    doh_urls = crate::doh::parse_doh_urls(&manifest.doh_urls)
                        .map_err(RunError::Invalid)?;
                }
                let mut m_servers = Vec::new();
                let mut m_weights = Vec::new();
                let mut m_transports = Vec::new();
                let mut m_snis = Vec::new();
                let mut m_ws_paths = Vec::new();
                let mut m_evasions = Vec::new();
                let mut m_ech_configs = Vec::new();
                let mut m_tls = Vec::new();
                for gw in &manifest.gateways {
                    let parsed = Url::parse(&gw.url).map_err(|error| {
                        RunError::Invalid(format!("manifest gateway URL: {error}"))
                    })?;
                    for dial in &gw.dial {
                        relay_mappings.push(format!("{}={dial}", gw.url));
                    }
                    let tp = gw.thumbprint.trim();
                    let gw_tls = if tp.is_empty() {
                        None
                    } else {
                        Some(
                            crate::tls::config(
                                config.ca_path.as_deref(),
                                Some(tp),
                                config.insecure,
                            )
                            .map_err(|error| {
                                RunError::Invalid(format!(
                                    "manifest gateway {} thumbprint: {error}",
                                    gw.url
                                ))
                            })?,
                        )
                    };
                    let gw_transport = match gw.transport {
                        porta_wire::manifest::ManifestTransport::Auto => None,
                        other => Some(Transport::from(other)),
                    };
                    let sni = gw.sni.trim();
                    let ws = gw.ws_path.trim();
                    m_servers.push(parsed);
                    m_weights.push(gw.weight);
                    m_transports.push(gw_transport);
                    m_snis.push(if sni.is_empty() {
                        None
                    } else {
                        Some(sni.to_ascii_lowercase())
                    });
                    m_ws_paths.push(if ws.is_empty() {
                        None
                    } else {
                        Some(ws.to_owned())
                    });
                    m_evasions.push(gw.evasion);
                    let ech_b64 = gw.ech_config.trim();
                    m_ech_configs.push(if ech_b64.is_empty() {
                        None
                    } else {
                        porta_wire::evasion::decode_ech_config_base64(ech_b64).ok()
                    });
                    m_tls.push(gw_tls);
                }
                let has_bare_relay = config
                    .relay
                    .as_deref()
                    .is_some_and(|r| !r.trim().is_empty())
                    || relay_mappings.iter().any(|r| !r.contains('='));
                if !has_bare_relay {
                    for (idx, fallback) in servers.into_iter().enumerate() {
                        if m_servers.len() >= porta_wire::manifest::MAX_MANIFEST_GATEWAYS {
                            break;
                        }
                        if !m_servers.iter().any(|existing| {
                            crate::failover::same_gateway_origin(existing, &fallback)
                        }) {
                            m_servers.push(fallback);
                            m_weights.push(0);
                            m_transports.push(gateway_transports.get(idx).copied().flatten());
                            m_snis.push(gateway_snis.get(idx).and_then(|s| s.clone()));
                            m_ws_paths.push(gateway_ws_paths.get(idx).and_then(|p| p.clone()));
                            m_evasions.push(gateway_evasions.get(idx).copied().unwrap_or_default());
                            m_ech_configs
                                .push(gateway_ech_configs.get(idx).and_then(|e| e.clone()));
                            m_tls.push(None);
                        }
                    }
                }
                servers = m_servers;
                gateway_weights = m_weights;
                gateway_transports = m_transports;
                gateway_snis = m_snis;
                gateway_ws_paths = m_ws_paths;
                gateway_evasions = m_evasions;
                gateway_ech_configs = m_ech_configs;
                gateway_tls = m_tls;
            }
            Err(error) if !servers.is_empty() => {
                let _ = error;
            }
            Err(error) => {
                if config.protect_before_connect && !network_active {
                    if let Some(manager) = network.as_mut() {
                        let _ = manager.lockdown(&config.interface_name).await;
                    }
                    return Err(retained_if_needed(
                        &config,
                        &network,
                        std::io::Error::other(format!("resolve manifest: {error}")),
                    ));
                }
                return Err(RunError::Invalid(format!("resolve manifest: {error}")));
            }
        }
    }
    if servers.is_empty() {
        return Err(RunError::Invalid("a profile needs a gateway".to_owned()));
    }

    let relay = crate::failover::relay_candidate(&servers, config.relay.as_deref())
        .map_err(RunError::Invalid)?;
    let mut endpoints = if let Some(relay) = relay {
        if network.as_ref().is_some_and(NetworkManager::needs_cleanup) {
            observer.event(Event::RecoveringNetwork);
        }
        vec![relay]
    } else if let Some(manager) = network.as_mut() {
        let saved = manager.recovery_endpoints()?;
        if saved.is_empty() {
            if network_active {
                let restored = (!config.fallback_endpoints.is_empty())
                    .then(|| {
                        restored_candidates(
                            &servers,
                            &relay_mappings,
                            config.fallback_endpoints.clone(),
                        )
                        .ok()
                    })
                    .flatten()
                    .filter(|list| !list.is_empty());
                if let Some(restored) = restored {
                    observer.event(Event::RecoveringNetwork);
                    restored
                } else {
                    return Err(retained(
                        &config.network_state_path,
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "network protection is active but its recovery journal has no gateway endpoint",
                        ),
                    ));
                }
            } else {
                match ordered_candidates(
                    &servers,
                    &gateway_tls,
                    &gateway_snis,
                    &gateway_evasions,
                    &gateway_ech_configs,
                    &gateway_weights,
                    &relay_mappings,
                    &doh_urls,
                    &config,
                    true,
                    &cancellation,
                )
                .await
                {
                    Ok(resolved) => resolved,
                    Err(err) if config.protect_before_connect => {
                        let restored = (!config.fallback_endpoints.is_empty())
                            .then(|| {
                                restored_candidates(
                                    &servers,
                                    &relay_mappings,
                                    config.fallback_endpoints.clone(),
                                )
                                .ok()
                            })
                            .flatten()
                            .filter(|list| !list.is_empty());
                        if let Some(restored) = restored {
                            restored
                        } else {
                            let _ = manager.lockdown(&config.interface_name).await;
                            return Err(retained_if_needed(&config, &network, err));
                        }
                    }
                    Err(err) => return Err(err),
                }
            }
        } else {
            observer.event(Event::RecoveringNetwork);
            restored_candidates(&servers, &relay_mappings, saved)?
        }
    } else {
        ordered_candidates(
            &servers,
            &gateway_tls,
            &gateway_snis,
            &gateway_evasions,
            &gateway_ech_configs,
            &gateway_weights,
            &relay_mappings,
            &doh_urls,
            &config,
            !network_active,
            &cancellation,
        )
        .await?
    };
    if let Some(manager) = network.as_mut() {
        let all_addrs: Vec<SocketAddr> = endpoints.iter().map(|c| c.address).collect();
        manager.record_recovery_endpoints(&all_addrs);
    }

    struct TunAbortGuard(Option<Tun>);
    impl TunAbortGuard {
        fn as_ref(&self) -> Option<&Tun> {
            self.0.as_ref()
        }
        fn is_none(&self) -> bool {
            self.0.is_none()
        }
        fn set(&mut self, value: Tun) {
            self.0 = Some(value);
        }
    }
    impl Drop for TunAbortGuard {
        fn drop(&mut self) {
            if let Some(tun) = self.0.take() {
                let _ = tun.shutdown();
            }
        }
    }

    let mut attempt = 0_u64;
    let mut failures = 0_u32;
    let mut endpoint_index = 0_usize;
    let mut tun = TunAbortGuard(None);
    let mut reader = None;
    let (packet_tx, mut packet_rx) = mpsc::channel(PACKET_QUEUE);
    let (device_error_tx, mut device_error_rx) = mpsc::channel(1);
    let hot_pool: Arc<std::sync::Mutex<Option<RefreshedWindowsPool>>> =
        Arc::new(std::sync::Mutex::new(None));
    let mut static_endpoints_refresh: Arc<std::sync::Mutex<Option<Vec<Candidate>>>> =
        Arc::new(std::sync::Mutex::new(None));
    let mut fast_manifest_refresh = !manifest_bootstrapped && !config.manifest_sources.is_empty();

    loop {
        if cancellation.is_cancelled() {
            return stop(
                &config,
                &mut network,
                tun.as_ref(),
                reader.take(),
                &observer,
            )
            .await;
        }

        if let Some(updated_static) = static_endpoints_refresh
            .lock()
            .ok()
            .and_then(|mut g| g.take())
        {
            if relay.is_none() && !updated_static.is_empty() {
                endpoints = updated_static;
                endpoint_index = 0;
            }
        }

        if let Some(refreshed) = hot_pool.lock().ok().and_then(|mut g| g.take()) {
            servers = refreshed.servers;
            gateway_transports = refreshed.transports;
            gateway_snis = refreshed.snis;
            gateway_ws_paths = refreshed.ws_paths;
            gateway_evasions = refreshed.evasions;
            gateway_ech_configs = refreshed.ech_configs;
            gateway_tls = refreshed.tls;
            doh_urls = refreshed.doh_urls;
            if relay.is_none() && !refreshed.endpoints.is_empty() {
                endpoints = refreshed.endpoints;
                endpoint_index = 0;
            }
            fast_manifest_refresh = false;
        }

        attempt += 1;
        let candidate = endpoints[endpoint_index % endpoints.len()];
        let remote_address = candidate.address;
        let gateway = &servers[candidate.gateway];
        endpoint_index = endpoint_index.wrapping_add(1);
        observer.event(Event::Connecting {
            attempt,
            gateway: gateway.to_string(),
            remote_address,
        });

        if let Some(manager) = network
            .as_mut()
            .filter(|_| network_active || config.protect_before_connect)
        {
            let all_addrs: Vec<SocketAddr> = endpoints.iter().map(|c| c.address).collect();
            manager.record_recovery_endpoints(&all_addrs);
            if let Err(source) = manager
                .prepare(&config.interface_name, &remote_address)
                .await
            {
                if manager.needs_cleanup() {
                    network_active = true;
                }
                if config.reconnect && source.is_transient_underlay_loss() {
                    let delay = reconnect_delay(failures, config.reconnect_max_delay);
                    failures = failures.saturating_add(1);
                    observer.event(Event::Reconnecting {
                        reason: source.to_string(),
                        delay,
                        sign_in_required: false,
                    });
                    if wait_or_cancel(delay, &cancellation).await {
                        continue;
                    }
                    return stop(
                        &config,
                        &mut network,
                        tun.as_ref(),
                        reader.take(),
                        &observer,
                    )
                    .await;
                }
                return Err(fail_after_device(
                    &config,
                    &network,
                    tun.as_ref(),
                    &mut reader,
                    source,
                )
                .await);
            }
            network_active = true;
        }

        let effective_transport = match config.transport {
            Transport::Auto => gateway_transports
                .get(candidate.gateway)
                .and_then(|transport| *transport)
                .unwrap_or(Transport::Auto),
            explicit => explicit,
        };
        let effective_tls = gateway_tls
            .get(candidate.gateway)
            .and_then(|tls| tls.clone())
            .unwrap_or_else(|| Arc::clone(&config.tls));
        let effective_sni = gateway_snis
            .get(candidate.gateway)
            .and_then(|sni| sni.clone())
            .or_else(|| config.tls_sni.clone());
        let effective_ws_path = gateway_ws_paths
            .get(candidate.gateway)
            .and_then(|ws| ws.clone())
            .or_else(|| config.ws_path.clone());
        let effective_evasion = gateway_evasions
            .get(candidate.gateway)
            .copied()
            .map(|gw| gw.merge(config.evasion))
            .unwrap_or(config.evasion);
        let effective_ech_config = gateway_ech_configs
            .get(candidate.gateway)
            .and_then(|ech| ech.clone())
            .or_else(|| config.ech_config.clone());

        let tunnel_config = tunnel::ClientConfig {
            url: gateway.to_string(),
            token: config.token.clone(),
            transport: effective_transport,
            tls: effective_tls,
            tls_sni: effective_sni,
            ws_path: effective_ws_path,
            doh_urls: doh_urls.clone(),
            timeout: config.connect_timeout,
            dial_address: Some(remote_address),
            proof: proof.clone(),
            socket_protector: None,
            cancellation: cancellation.child_token(),
            browser: config.browser,
            evasion: effective_evasion,
            ech_config: effective_ech_config,
        };
        let attestation_config = tunnel_config.clone();
        let connected = tunnel::connect(tunnel_config).await;
        let connection = match connected {
            Ok(mut connection) => {
                connection.routing = connection.routing.with_exclusions(&config.exclude_routes);
                Arc::new(connection)
            }
            Err(error)
                if error.denial() == Some(crate::tunnel::AccountDenial::HardwareRequired)
                    && !(attested.load(std::sync::atomic::Ordering::Acquire) && upgraded) =>
            {
                let current = current_identity();
                let already_attested = attested.load(std::sync::atomic::Ordering::Acquire);
                match current.tpm_key() {
                    Some(key) if !already_attested => {
                        // Prove the key, then connect again at once.
                        observer.event(Event::Reconnecting {
                            reason: "proving to the gateway that the device key is in the TPM"
                                .to_owned(),
                            delay: Duration::ZERO,
                            sign_in_required: false,
                        });
                        match crate::tpm::attest(&attestation_config, Arc::clone(key)).await {
                            Ok(_) => {
                                attested.store(true, std::sync::atomic::Ordering::Release);
                                endpoint_index = endpoint_index.saturating_sub(1);
                                continue;
                            }
                            Err(reason) if config.reconnect && reason.is_retryable() => {
                                let delay = reconnect_delay(failures, config.reconnect_max_delay);
                                failures = failures.saturating_add(1);
                                observer.event(Event::Reconnecting {
                                    reason: reason.to_string(),
                                    delay,
                                    sign_in_required: false,
                                });
                                if wait_or_cancel(delay, &cancellation).await {
                                    continue;
                                }
                                return stop(
                                    &config,
                                    &mut network,
                                    tun.as_ref(),
                                    reader.take(),
                                    &observer,
                                )
                                .await;
                            }
                            Err(reason) => {
                                return Err(fail_after_device(
                                    &config,
                                    &network,
                                    tun.as_ref(),
                                    &mut reader,
                                    ClientError::permanent(format!(
                                        "the account requires a hardware-protected device key, and the TPM could not prove this one: {reason}"
                                    )),
                                )
                                .await);
                            }
                        }
                    }
                    None if !upgraded => {
                        // A key from before TPM support: move to the TPM and
                        // enroll again, as a new device.
                        upgraded = true;
                        observer.event(Event::Reconnecting {
                            reason: "the account requires a hardware-protected key; creating one in the TPM"
                                .to_owned(),
                            delay: Duration::ZERO,
                            sign_in_required: false,
                        });
                        match tokio::task::spawn_blocking(identity::upgrade_to_tpm).await {
                            Ok(Ok(next)) => {
                                *identity
                                    .write()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                                    Arc::new(next);
                                endpoint_index = endpoint_index.saturating_sub(1);
                                continue;
                            }
                            Ok(Err(reason)) => {
                                return Err(fail_after_device(
                                    &config,
                                    &network,
                                    tun.as_ref(),
                                    &mut reader,
                                    ClientError::permanent(format!(
                                        "the account requires a hardware-protected device key, and this computer's TPM is unavailable: {reason}"
                                    )),
                                )
                                .await);
                            }
                            Err(reason) => {
                                return Err(fail_after_device(
                                    &config,
                                    &network,
                                    tun.as_ref(),
                                    &mut reader,
                                    ClientError::permanent(reason),
                                )
                                .await);
                            }
                        }
                    }
                    _ => {
                        return Err(fail_after_device(
                            &config,
                            &network,
                            tun.as_ref(),
                            &mut reader,
                            error,
                        )
                        .await);
                    }
                }
            }
            Err(_error) if cancellation.is_cancelled() => {
                return stop(
                    &config,
                    &mut network,
                    tun.as_ref(),
                    reader.take(),
                    &observer,
                )
                .await;
            }
            // With protection active, an intercepting network blocks its own
            // sign-in page, so keep trying until the user signs in.
            Err(error)
                if config.reconnect
                    && (error.is_retryable() || error.is_intercepted() && network_active) =>
            {
                let delay = reconnect_delay(failures, config.reconnect_max_delay);
                failures = failures.saturating_add(1);
                observer.event(Event::Reconnecting {
                    reason: error.to_string(),
                    delay,
                    sign_in_required: error.is_intercepted(),
                });
                if wait_or_cancel(delay, &cancellation).await {
                    continue;
                }
                return stop(
                    &config,
                    &mut network,
                    tun.as_ref(),
                    reader.take(),
                    &observer,
                )
                .await;
            }
            Err(error) => {
                return Err(
                    fail_after_device(&config, &network, tun.as_ref(), &mut reader, error).await,
                );
            }
        };

        if let Some(manager) = network.as_mut().filter(|_| !network_active) {
            if let Err(source) = manager
                .prepare(&config.interface_name, &connection.remote_address)
                .await
            {
                connection.close().await;
                return Err(retained_if_needed(&config, &network, source));
            }
            network_active = true;
        }

        if tun.is_none() {
            let opened = match Tun::open(&config.interface_name, config.wintun_path.as_deref()) {
                Ok(tun) => tun,
                Err(error) => return Err(retained_if_needed(&config, &network, error)),
            };
            let reader_tun = opened.clone();
            let reader_packets = packet_tx.clone();
            let reader_errors = device_error_tx.clone();
            reader = Some(tokio::task::spawn_blocking(move || loop {
                if reader_tun.is_stopped() || reader_packets.is_closed() {
                    break;
                }
                match reader_tun.read_packet() {
                    Ok(packet) => {
                        if reader_tun.is_stopped() {
                            break;
                        }
                        if matches!(
                            reader_packets.try_send(packet),
                            Err(tokio::sync::mpsc::error::TrySendError::Closed(_))
                        ) {
                            break;
                        }
                    }
                    Err(TunError::Read(wintun::Error::ShuttingDown)) => break,
                    Err(error) => {
                        let _ = reader_errors.try_send(error);
                        break;
                    }
                }
            }));
            tun.set(opened);
        }
        let device = tun.as_ref().expect("TUN initialized after successful dial");

        if let Some(manager) = network.as_mut() {
            observer.event(Event::ConfiguringNetwork);
            let result = manager
                .up(
                    device.name(),
                    &connection.remote_address,
                    connection.lease,
                    &connection.routing,
                )
                .await;
            if let Err(source) = result {
                connection.close().await;
                return Err(fail_after_device(
                    &config,
                    &network,
                    tun.as_ref(),
                    &mut reader,
                    source,
                )
                .await);
            }
        }
        while packet_rx.try_recv().is_ok() {}

        if let Some(key) = current_identity().tpm_key().filter(|_| {
            !opportunistic_attest_attempted && !attested.load(std::sync::atomic::Ordering::Acquire)
        }) {
            // Let the gateway record the key as hardware-protected; mark
            // `attested` only after the gateway accepts the proof.
            opportunistic_attest_attempted = true;
            let key = Arc::clone(key);
            let attested_flag = Arc::clone(&attested);
            tokio::spawn(async move {
                if crate::tpm::attest(&attestation_config, key).await.is_ok() {
                    attested_flag.store(true, std::sync::atomic::Ordering::Release);
                }
            });
        }
        observer.event(Event::Connected(Box::new(ConnectionInfo {
            transport: connection.transport,
            delivery_mode: connection.delivery_mode,
            remote_address: connection.remote_address,
            lease: connection.lease,
            account: connection.account(),
            routing: connection.routing.clone(),
            connected_at: Instant::now(),
        })));

        let drain_migration = CancellationToken::new();
        let refresh_guard = if !config.manifest_sources.is_empty() && relay.is_none() {
            let token = cancellation.child_token();
            let handle = tokio::spawn(refresh_windows_manifest_in_tunnel(
                config.clone(),
                gateway.clone(),
                doh_urls.clone(),
                Arc::clone(&hot_pool),
                drain_migration.clone(),
                fast_manifest_refresh,
                token.clone(),
            ));
            Some((token, handle))
        } else if relay.is_none() && !config.manual_network {
            let token = cancellation.child_token();
            let servers_snap = servers.clone();
            let tls_snap = gateway_tls.clone();
            let sni_snap = gateway_snis.clone();
            let ev_snap = gateway_evasions.clone();
            let ech_snap = gateway_ech_configs.clone();
            let weight_snap = gateway_weights.clone();
            let relay_snap = relay_mappings.clone();
            let doh_snap = doh_urls.clone();
            let cfg_snap = config.clone();
            static_endpoints_refresh = Arc::new(std::sync::Mutex::new(None));
            let target_slot = Arc::clone(&static_endpoints_refresh);
            let token_inner = token.clone();
            let handle = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = token_inner.cancelled() => return,
                        _ = tokio::time::sleep(Duration::from_secs(15 * 60)) => {}
                    }
                    if let Ok(resolved) = ordered_candidates(
                        &servers_snap,
                        &tls_snap,
                        &sni_snap,
                        &ev_snap,
                        &ech_snap,
                        &weight_snap,
                        &relay_snap,
                        &doh_snap,
                        &cfg_snap,
                        false,
                        &token_inner,
                    )
                    .await
                    {
                        if !resolved.is_empty() {
                            if let Ok(mut slot) = target_slot.lock() {
                                *slot = Some(resolved);
                            }
                        }
                    }
                }
            });
            Some((token, handle))
        } else {
            None
        };

        let session_started = Instant::now();
        let domain_matcher =
            crate::domain_router::DomainRuleMatcher::from_domains(&config.exclude_domains);
        let session = run_session(
            Arc::clone(&connection),
            device,
            &mut network,
            &domain_matcher,
            &mut packet_rx,
            &mut device_error_rx,
            &cancellation,
            &drain_migration,
            &observer,
        )
        .await;
        if let Some((token, handle)) = refresh_guard {
            token.cancel();
            let _ = handle.await;
        }
        connection.close().await;
        match session {
            SessionEnd::Cancelled => {
                return stop(
                    &config,
                    &mut network,
                    tun.as_ref(),
                    reader.take(),
                    &observer,
                )
                .await;
            }
            SessionEnd::DrainMigration => {
                failures = 0;
                endpoint_index = 0;
                observer.event(Event::Reconnecting {
                    reason: "active gateway is draining; migrating to a healthy gateway".to_owned(),
                    delay: Duration::ZERO,
                    sign_in_required: false,
                });
                continue;
            }
            SessionEnd::Retry(error) => {
                if !config.reconnect {
                    return Err(fail_after_device(
                        &config,
                        &network,
                        tun.as_ref(),
                        &mut reader,
                        std::io::Error::new(std::io::ErrorKind::ConnectionAborted, error),
                    )
                    .await);
                }
                if session_started.elapsed() >= STABLE_CONNECTION {
                    failures = 0;
                    endpoint_index = 0;
                }
                let delay = reconnect_delay(failures, config.reconnect_max_delay);
                failures = failures.saturating_add(1);
                observer.event(Event::Reconnecting {
                    reason: error,
                    delay,
                    sign_in_required: false,
                });
                if !wait_or_cancel(delay, &cancellation).await {
                    return stop(
                        &config,
                        &mut network,
                        tun.as_ref(),
                        reader.take(),
                        &observer,
                    )
                    .await;
                }
            }
            SessionEnd::Terminal(error) => {
                return Err(
                    fail_after_device(&config, &network, tun.as_ref(), &mut reader, error).await,
                );
            }
        }
    }
}

enum SessionEnd {
    Cancelled,
    DrainMigration,
    Retry(String),
    Terminal(Box<dyn std::error::Error + Send + Sync>),
}

const MANIFEST_REFRESH_INTERVAL: Duration = Duration::from_secs(30 * 60);
const MANIFEST_FALLBACK_REFRESH_DELAY: Duration = Duration::from_secs(10);

struct RefreshedWindowsPool {
    servers: Vec<Url>,
    transports: Vec<Option<Transport>>,
    snis: Vec<Option<String>>,
    ws_paths: Vec<Option<String>>,
    evasions: Vec<porta_wire::evasion::EvasionConfig>,
    ech_configs: Vec<Option<Vec<u8>>>,
    tls: Vec<Option<Arc<RustlsClientConfig>>>,
    doh_urls: Vec<Url>,
    endpoints: Vec<Candidate>,
}

async fn refresh_windows_manifest_in_tunnel(
    config: Config,
    active_gateway: Url,
    doh_urls: Vec<Url>,
    hot_pool: Arc<std::sync::Mutex<Option<RefreshedWindowsPool>>>,
    drain_migration: CancellationToken,
    fast_initial: bool,
    cancellation: CancellationToken,
) {
    let Some(raw_key) = config
        .manifest_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .map(ToOwned::to_owned)
    else {
        return;
    };
    let Ok(bootstrap_tls) = crate::tls::config(config.ca_path.as_deref(), None, config.insecure)
    else {
        return;
    };
    let secret_bytes = config
        .manifest_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.as_bytes().to_vec());
    let cache = crate::manifest::ManifestCache::beside(&config.network_state_path, &raw_key);
    let mut current_doh = doh_urls;
    let mut next_delay = if fast_initial {
        MANIFEST_FALLBACK_REFRESH_DELAY
    } else {
        MANIFEST_REFRESH_INTERVAL
    };

    loop {
        tokio::select! {
            _ = cancellation.cancelled() => return,
            _ = tokio::time::sleep(next_delay) => {}
        }
        next_delay = MANIFEST_REFRESH_INTERVAL;

        let refresh_sources = crate::manifest::manifest_sources_with_active_gateway_gossip(
            &config.manifest_sources,
            Some(active_gateway.as_str()),
        );
        let Ok(manifest) = crate::manifest::resolve_manifest_with_protector_and_evasion(
            &refresh_sources,
            &raw_key,
            secret_bytes.as_deref(),
            Some(&cache),
            &current_doh,
            &bootstrap_tls,
            config.browser,
            config.evasion,
            None,
            &cancellation,
        )
        .await
        else {
            continue;
        };

        if current_doh.is_empty() && !manifest.doh_urls.is_empty() {
            if let Ok(parsed) = crate::doh::parse_doh_urls(&manifest.doh_urls) {
                current_doh = parsed;
            }
        }
        let mut next_servers = Vec::new();
        let mut next_weights = Vec::new();
        let mut next_transports = Vec::new();
        let mut next_snis = Vec::new();
        let mut next_ws_paths = Vec::new();
        let mut next_evasions = Vec::new();
        let mut next_ech_configs = Vec::new();
        let mut next_tls = Vec::new();
        let mut next_relays = config.relays.clone();

        for gw in &manifest.gateways {
            let Ok(parsed) = Url::parse(&gw.url) else {
                continue;
            };
            let tp = gw.thumbprint.trim();
            let gw_tls = if tp.is_empty() {
                None
            } else {
                let Ok(cfg) =
                    crate::tls::config(config.ca_path.as_deref(), Some(tp), config.insecure)
                else {
                    continue;
                };
                Some(cfg)
            };
            for dial in &gw.dial {
                next_relays.push(format!("{}={dial}", gw.url));
            }
            let gw_transport = match gw.transport {
                porta_wire::manifest::ManifestTransport::Auto => None,
                other => Some(Transport::from(other)),
            };
            let sni = gw.sni.trim();
            let ws = gw.ws_path.trim();
            next_servers.push(parsed);
            next_weights.push(gw.weight);
            next_transports.push(gw_transport);
            next_snis.push(if sni.is_empty() {
                None
            } else {
                Some(sni.to_ascii_lowercase())
            });
            next_ws_paths.push(if ws.is_empty() {
                None
            } else {
                Some(ws.to_owned())
            });
            next_evasions.push(gw.evasion);
            let ech_b64 = gw.ech_config.trim();
            next_ech_configs.push(if ech_b64.is_empty() {
                None
            } else {
                porta_wire::evasion::decode_ech_config_base64(ech_b64).ok()
            });
            next_tls.push(gw_tls);
        }
        let has_bare_relay = config
            .relay
            .as_deref()
            .is_some_and(|r| !r.trim().is_empty())
            || next_relays.iter().any(|r| !r.contains('='));
        if !has_bare_relay {
            for (idx, fallback) in config.servers.iter().enumerate() {
                if next_servers.len() >= porta_wire::manifest::MAX_MANIFEST_GATEWAYS {
                    break;
                }
                if !next_servers
                    .iter()
                    .any(|existing| crate::failover::same_gateway_origin(existing, fallback))
                {
                    next_servers.push(fallback.clone());
                    next_weights.push(0);
                    next_transports.push(config.gateway_transports.get(idx).copied().flatten());
                    next_snis.push(config.gateway_snis.get(idx).and_then(|s| s.clone()));
                    next_ws_paths.push(config.gateway_ws_paths.get(idx).and_then(|p| p.clone()));
                    next_evasions.push(
                        config
                            .gateway_evasions
                            .get(idx)
                            .copied()
                            .unwrap_or_default(),
                    );
                    next_ech_configs
                        .push(config.gateway_ech_configs.get(idx).and_then(|e| e.clone()));
                    next_tls.push(None);
                }
            }
        }
        if next_servers.is_empty() {
            continue;
        }
        let Ok(next_endpoints) = ordered_candidates(
            &next_servers,
            &next_tls,
            &next_snis,
            &next_evasions,
            &next_ech_configs,
            &next_weights,
            &next_relays,
            &current_doh,
            &config,
            false,
            &cancellation,
        )
        .await
        else {
            continue;
        };
        if next_endpoints.is_empty() {
            continue;
        }
        let should_migrate = failover::should_migrate_draining_gateway(
            &active_gateway,
            &next_servers,
            &next_weights,
        );
        if let Ok(mut guard) = hot_pool.lock() {
            *guard = Some(RefreshedWindowsPool {
                servers: next_servers,
                transports: next_transports,
                snis: next_snis,
                ws_paths: next_ws_paths,
                evasions: next_evasions,
                ech_configs: next_ech_configs,
                tls: next_tls,
                doh_urls: current_doh.clone(),
                endpoints: next_endpoints,
            });
        }
        if should_migrate {
            let jitter = failover::jittered_drain_migration_delay();
            tokio::select! {
                _ = cancellation.cancelled() => return,
                _ = tokio::time::sleep(jitter) => {}
            }
            drain_migration.cancel();
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_session(
    connection: Arc<Connection>,
    tun: &Tun,
    network: &mut Option<NetworkManager>,
    domain_matcher: &crate::domain_router::DomainRuleMatcher,
    packets: &mut mpsc::Receiver<Vec<u8>>,
    device_errors: &mut mpsc::Receiver<TunError>,
    cancellation: &CancellationToken,
    drain_migration: &CancellationToken,
    observer: &Arc<dyn Observer>,
) -> SessionEnd {
    let mut uploaded_bytes = 0_u64;
    let mut downloaded_bytes = 0_u64;
    let base_routing = connection.routing.clone();
    let trusted_dns = connection.lease.dns.map(std::net::IpAddr::V4);
    let mut dynamic_domains = crate::domain_router::DynamicDomainCache::new();
    let mut progress = tokio::time::interval(Duration::from_secs(1));
    progress.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    progress.tick().await;
    let wake_cancel = cancellation.child_token();
    let mut wake_rx = crate::sleep_watch::spawn_wake_watcher(wake_cancel.clone());
    let mut direct = connection.direct_peers();

    // Offload Windows dynamic route/WFP updates to a coalesced background task
    // so the packet pump never stalls while powershell.exe updates routes.
    let shared_network = Arc::new(tokio::sync::Mutex::new(network.take()));
    let (route_tx, mut route_rx) =
        tokio::sync::watch::channel::<Option<crate::tunnel::Routing>>(None);
    let route_worker_net = Arc::clone(&shared_network);
    let route_worker_cancel = cancellation.child_token();
    let route_worker_cancel_task = route_worker_cancel.clone();
    let route_worker_conn = Arc::clone(&connection);
    let route_worker_tun = tun.name().to_owned();
    let route_worker = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = route_worker_cancel_task.cancelled() => break,
                changed = route_rx.changed() => {
                    if changed.is_err() { break; }
                    let Some(updated_routing) = route_rx.borrow_and_update().clone() else {
                        continue;
                    };
                    let mut guard = route_worker_net.lock().await;
                    if let Some(manager) = guard.as_mut() {
                        let _ = manager
                            .up(
                                &route_worker_tun,
                                &route_worker_conn.remote_address,
                                route_worker_conn.lease,
                                &updated_routing,
                            )
                            .await;
                    }
                }
            }
        }
    });

    let end = loop {
        tokio::select! {
            _ = cancellation.cancelled() => break SessionEnd::Cancelled,
            _ = drain_migration.cancelled() => break SessionEnd::DrainMigration,
            changed = async { direct.as_mut().expect("guarded").changed().await }, if direct.is_some() => {
                match direct.as_mut().filter(|_| changed.is_ok()) {
                    Some(peers) => observer.event(Event::DirectPeers(peers.borrow_and_update().clone())),
                    None => direct = None,
                }
            }
            Some(error) = device_errors.recv() => {
                break SessionEnd::Terminal(Box::new(error));
            }
            packet = packets.recv() => {
                let Some(packet) = packet else {
                    break SessionEnd::Terminal(Box::new(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "Wintun packet reader stopped",
                    )));
                };
                if !packet_matches_lease(&packet, connection.lease) {
                    continue;
                }
                match connection.send(&packet).await {
                    Ok(()) => uploaded_bytes = uploaded_bytes.saturating_add(packet.len() as u64),
                    Err(error) if error.is_retryable() => break SessionEnd::Retry(error.to_string()),
                    Err(error) => break SessionEnd::Terminal(Box::new(error)),
                }
            }
            packet = connection.receive() => {
                match packet {
                    Ok(packet) => {
                        if let Some(dns_ip) = trusted_dns
                            .filter(|_| !domain_matcher.is_empty() && base_routing.is_full_tunnel())
                        {
                            if let Some((_domain, ips)) = crate::domain_router::extract_dns_bypass_ips(
                                &packet,
                                dns_ip,
                                domain_matcher,
                            ) {
                                let protected = vec![connection.remote_address.ip(), dns_ip];
                                let now = Instant::now();
                                let added = dynamic_domains.record(&ips, &protected, now);
                                if !added.is_empty() {
                                    let active = dynamic_domains.active_prefixes(now);
                                    let _ = route_tx.send(Some(base_routing.with_exclusions(&active)));
                                }
                            }
                        }
                        match tun.write_packet(&packet) {
                            Ok(outcome) => downloaded_bytes = downloaded_bytes
                                .saturating_add(outcome.delivered_bytes(packet.len())),
                            Err(error) => break SessionEnd::Terminal(Box::new(error)),
                        }
                    }
                    Err(error) if error.is_retryable() => break SessionEnd::Retry(error.to_string()),
                    Err(error) => break SessionEnd::Terminal(Box::new(error)),
                }
            }
            Some(gap) = wake_rx.recv() => {
                crate::notify_network_change();
                let migrated = connection.transport == Transport::Http3
                    && connection.migrate_network(None).await.is_ok();
                if migrated {
                    while wake_rx.try_recv().is_ok() {}
                } else {
                    break SessionEnd::Retry(format!(
                        "system resumed after {}s sleep; refreshing tunnel",
                        gap.as_secs()
                    ));
                }
            }
            _ = progress.tick() => {
                observer.event(Event::Progress {
                    uploaded_bytes,
                    downloaded_bytes,
                    account: connection.account(),
                });
            }
        }
    };
    wake_cancel.cancel();
    route_worker_cancel.cancel();
    let _ = route_worker.await;
    *network = shared_network.lock().await.take();
    end
}

fn packet_matches_lease(packet: &[u8], lease: Lease) -> bool {
    packet.len() <= usize::from(lease.mtu)
        && porta_wire::ip::parse_ip(packet).is_ok_and(|info| lease.owns(info.source))
}

async fn wait_or_cancel(delay: Duration, cancellation: &CancellationToken) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(delay) => true,
        _ = cancellation.cancelled() => false,
    }
}

async fn stop(
    config: &Config,
    network: &mut Option<NetworkManager>,
    tun: Option<&Tun>,
    reader: Option<tokio::task::JoinHandle<()>>,
    observer: &Arc<dyn Observer>,
) -> Result<(), RunError> {
    observer.event(Event::Stopping);
    let mut reader = reader;
    let device_result = stop_device(tun, &mut reader).await;
    if let Some(manager) = network.as_mut() {
        manager
            .down()
            .await
            .map_err(|source| retained(&config.network_state_path, source))?;
    }
    if let Err(error) = device_result {
        return Err(RunError::Runtime(error));
    }
    Err(RunError::Cancelled)
}

async fn fail_after_device(
    config: &Config,
    network: &Option<NetworkManager>,
    tun: Option<&Tun>,
    reader: &mut Option<tokio::task::JoinHandle<()>>,
    source: impl Into<Box<dyn std::error::Error + Send + Sync>>,
) -> RunError {
    let source = source.into().to_string();
    let detail = match stop_device(tun, reader).await {
        Ok(()) => source,
        Err(cleanup) => format!("{source}; stopping the local tunnel also failed: {cleanup}"),
    };
    retained_if_needed(config, network, std::io::Error::other(detail))
}

async fn stop_device(
    tun: Option<&Tun>,
    reader: &mut Option<tokio::task::JoinHandle<()>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if let Some(tun) = tun {
        tun.shutdown()?;
    }
    if let Some(reader) = reader.take() {
        reader.await?;
    }
    Ok(())
}

fn retained(
    state_path: &std::path::Path,
    source: impl std::error::Error + Send + Sync + 'static,
) -> RunError {
    RunError::GuardRetained {
        state_path: state_path.to_owned(),
        source: Box::new(source),
    }
}

fn retained_if_needed(
    config: &Config,
    network: &Option<NetworkManager>,
    source: impl std::error::Error + Send + Sync + 'static,
) -> RunError {
    if network.as_ref().is_some_and(NetworkManager::needs_cleanup) {
        retained(&config.network_state_path, source)
    } else {
        RunError::Runtime(Box::new(source))
    }
}

/// Every endpoint of every gateway, fastest first when `probe_candidates` is
/// `true` (before leak-protection starts); when refreshing inside an active
/// tunnel (`probe_candidates == false`), orders by gateway `weight` + active
/// endpoint cooldowns without opening probes through the VPN exit.
#[allow(clippy::too_many_arguments)]
async fn ordered_candidates(
    gateways: &[Url],
    gateway_tls: &[Option<Arc<RustlsClientConfig>>],
    gateway_snis: &[Option<String>],
    gateway_evasions: &[porta_wire::evasion::EvasionConfig],
    gateway_ech_configs: &[Option<Vec<u8>>],
    gateway_weights: &[u16],
    relay_mappings: &[String],
    doh_urls: &[Url],
    config: &Config,
    probe_candidates: bool,
    cancellation: &CancellationToken,
) -> Result<Vec<Candidate>, RunError> {
    if gateways.is_empty() {
        return Err(RunError::Invalid("a profile needs a gateway".to_owned()));
    }
    let mapped_relays = failover::relay_map(gateways, relay_mappings).map_err(RunError::Invalid)?;
    let bootstrap_tls = if doh_urls.is_empty() {
        None
    } else {
        Some(
            crate::tls::config(config.ca_path.as_deref(), None, config.insecure)
                .map_err(|error| RunError::Invalid(error.to_string()))?,
        )
    };
    let semaphore = Arc::new(tokio::sync::Semaphore::new(
        failover::MAX_CONCURRENT_RESOLVES,
    ));
    let bootstrap_ref = bootstrap_tls.as_ref();
    let results =
        futures_util::future::join_all(gateways.iter().enumerate().map(|(index, gateway)| {
            let semaphore = Arc::clone(&semaphore);
            let pinned = mapped_relays.get(index).cloned().unwrap_or_default();
            let browser = config.browser;
            async move {
                if !pinned.is_empty() {
                    return Ok::<Vec<SocketAddr>, ClientError>(pinned);
                }
                let _permit = tokio::select! {
                    _ = cancellation.cancelled() => return Err(ClientError::Closed),
                    permit = semaphore.acquire_owned() => {
                        permit.map_err(|_| ClientError::Closed)?
                    }
                };
                resolve_endpoints(gateway, doh_urls, bootstrap_ref, browser, cancellation).await
            }
        }))
        .await;

    let mut candidates = Vec::new();
    let mut last_error = None;
    for (index, result) in results.into_iter().enumerate() {
        match result {
            Ok(addresses) => candidates.extend(addresses.into_iter().map(|address| Candidate {
                gateway: index,
                address,
            })),
            Err(ClientError::Closed) => return Err(RunError::Resolve(ClientError::Closed)),
            Err(error) => last_error = Some(error),
        }
    }
    if candidates.is_empty() {
        return Err(RunError::Resolve(last_error.unwrap_or_else(|| {
            ClientError::unavailable("no gateway endpoint")
        })));
    }
    if candidates.len() == 1 {
        return Ok(candidates);
    }
    if !probe_candidates {
        return Ok(failover::order_unprobed_weighted(
            gateways,
            &candidates,
            gateway_weights,
        ));
    }
    let mut latencies = failover::probe_with_options_sni_and_evasion(
        gateways,
        &candidates,
        &config.tls,
        gateway_tls,
        config.tls_sni.as_deref(),
        gateway_snis,
        config.evasion,
        gateway_evasions,
        config.ech_config.as_deref(),
        gateway_ech_configs,
        doh_urls,
        config.browser,
        None,
        failover::PROBE_TIMEOUT,
        cancellation,
    )
    .await;
    if latencies.iter().all(Option::is_none)
        && failover::gateways_eligible_for_doh_rescue(gateways, &mapped_relays, doh_urls)
    {
        let rescued = failover::rescue_gateways_via_doh(
            gateways,
            &mapped_relays,
            &[],
            None,
            config.browser,
            None,
            cancellation,
        )
        .await;
        if !rescued.is_empty() && rescued != candidates {
            candidates = rescued;
            if candidates.len() == 1 {
                return Ok(candidates);
            }
            latencies = failover::probe_with_options_sni_and_evasion(
                gateways,
                &candidates,
                &config.tls,
                gateway_tls,
                config.tls_sni.as_deref(),
                gateway_snis,
                config.evasion,
                gateway_evasions,
                config.ech_config.as_deref(),
                gateway_ech_configs,
                doh_urls,
                config.browser,
                None,
                failover::PROBE_TIMEOUT,
                cancellation,
            )
            .await;
        }
    }
    let penalized = failover::penalize_latencies(gateways, &candidates, &latencies);
    Ok(failover::order_weighted(
        &candidates,
        &penalized,
        gateway_weights,
    ))
}

fn restored_candidates(
    gateways: &[Url],
    relay_mappings: &[String],
    saved: Vec<SocketAddr>,
) -> Result<Vec<Candidate>, RunError> {
    let mapped = failover::relay_map(gateways, relay_mappings).map_err(RunError::Invalid)?;
    let mut candidates = Vec::new();
    let mut last_error = None;
    for (index, gateway) in gateways.iter().enumerate() {
        if let Some(relays) = mapped.get(index).filter(|list| !list.is_empty()) {
            candidates.extend(relays.iter().copied().map(|address| Candidate {
                gateway: index,
                address,
            }));
            continue;
        }
        match restored_endpoints(gateway, saved.clone()) {
            Ok(addresses) => candidates.extend(addresses.into_iter().map(|address| Candidate {
                gateway: index,
                address,
            })),
            Err(error) => last_error = Some(error),
        }
    }
    if candidates.is_empty() {
        return Err(
            last_error.unwrap_or_else(|| RunError::Invalid("a profile needs a gateway".to_owned()))
        );
    }
    Ok(candidates)
}

async fn resolve_endpoints(
    endpoint: &Url,
    doh_urls: &[Url],
    doh_tls: Option<&Arc<RustlsClientConfig>>,
    browser: crate::fingerprint::Browser,
    cancellation: &CancellationToken,
) -> Result<Vec<SocketAddr>, ClientError> {
    let host = endpoint
        .host_str()
        .ok_or_else(|| ClientError::permanent("gateway URL has no hostname"))?
        .trim_matches(['[', ']']);
    if host.contains('%') {
        return Err(ClientError::permanent(
            "automatic networking does not support scoped gateway addresses",
        ));
    }
    let port = endpoint
        .port_or_known_default()
        .ok_or_else(|| ClientError::permanent("gateway URL has no port"))?;
    let is_ip_literal = host.parse::<IpAddr>().is_ok();
    let mut addresses = if let Ok(address) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(normalize_ip(address), port)]
    } else {
        crate::doh::resolve_host_resilient(doh_urls, host, port, doh_tls, browser, cancellation)
            .await?
            .into_iter()
            .map(|addr| SocketAddr::new(normalize_ip(addr.ip()), addr.port()))
            .collect()
    };
    addresses.retain(|address| usable_endpoint(address.ip()));
    addresses.sort_by_key(|address| if address.is_ipv4() { 0 } else { 1 });
    let mut seen = HashSet::new();
    addresses.retain(|address| seen.insert(*address));
    if addresses.is_empty() {
        return Err(if is_ip_literal {
            ClientError::permanent("gateway has no supported unscoped unicast IP endpoint")
        } else {
            ClientError::unavailable("gateway resolved to no usable unicast IP endpoints")
        });
    }
    Ok(addresses)
}

fn restored_endpoints(endpoint: &Url, saved: Vec<SocketAddr>) -> Result<Vec<SocketAddr>, RunError> {
    let host = endpoint
        .host_str()
        .ok_or_else(|| RunError::Invalid("gateway URL has no hostname".to_owned()))?
        .trim_matches(['[', ']']);
    let port = endpoint
        .port_or_known_default()
        .ok_or_else(|| RunError::Invalid("gateway URL has no port".to_owned()))?;
    if let Ok(address) = host.parse::<IpAddr>() {
        let address = normalize_ip(address);
        if !usable_endpoint(address) {
            return Err(RunError::Invalid(
                "automatic networking requires an unscoped unicast gateway endpoint".to_owned(),
            ));
        }
        return Ok(vec![SocketAddr::new(address, port)]);
    }
    let mut seen = HashSet::new();
    let endpoints = saved
        .into_iter()
        .filter(|address| {
            address.port() == port && usable_endpoint(address.ip()) && seen.insert(*address)
        })
        .collect::<Vec<_>>();
    if endpoints.is_empty() {
        return Err(RunError::Invalid(
            "network protection is active but no cached endpoint matches this gateway port"
                .to_owned(),
        ));
    }
    Ok(endpoints)
}

fn normalize_ip(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map_or(IpAddr::V6(address), IpAddr::V4),
        address => address,
    }
}

fn usable_endpoint(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            !address.is_unspecified()
                && !address.is_loopback()
                && !address.is_link_local()
                && !address.is_multicast()
                && address != Ipv4Addr::BROADCAST
        }

        IpAddr::V6(address) => {
            !address.is_unspecified()
                && !address.is_loopback()
                && !address.is_multicast()
                && !address.is_unicast_link_local()
                && address != Ipv6Addr::LOCALHOST
        }
    }
}

/// Waits 250 ms before the first retry, so a session a restarting gateway
/// ended resumes at once, then doubles up to `maximum`.
pub fn reconnect_delay(failures: u32, maximum: Duration) -> Duration {
    let maximum = maximum.max(Duration::from_secs(1));
    Duration::from_millis(250_u64 << failures.min(7)).min(maximum)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outbound_packets_must_match_the_current_lease() {
        let lease = Lease {
            address: "10.0.0.2/24".parse().unwrap(),
            gateway: None,
            dns: Some("10.0.0.1".parse().unwrap()),
            mtu: 1280,
            address6: None,
        };
        let mut packet = vec![0; usize::from(lease.mtu)];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&lease.mtu.to_be_bytes());
        packet[12..16].copy_from_slice(&lease.address.addr().octets());
        assert!(packet_matches_lease(&packet, lease));

        let changed_address = Lease {
            address: "10.0.0.3/24".parse().unwrap(),
            ..lease
        };
        assert!(!packet_matches_lease(&packet, changed_address));
        let smaller_mtu = Lease { mtu: 1200, ..lease };
        assert!(!packet_matches_lease(&packet, smaller_mtu));

        packet[0] = 0x60;
        assert!(!packet_matches_lease(&packet, lease));
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&20_u16.to_be_bytes());
        assert!(!packet_matches_lease(&packet, lease));
        assert!(!packet_matches_lease(&[], lease));
        assert!(!packet_matches_lease(&packet[..19], lease));

        // IPv6 packets need the IPv6 lease as their source.
        let mut ipv6 = vec![0; 40];
        ipv6[0] = 0x60;
        ipv6[6] = 59;
        ipv6[8..24].copy_from_slice(&"fd66::2".parse::<std::net::Ipv6Addr>().unwrap().octets());
        assert!(!packet_matches_lease(&ipv6, lease));
        let dual = Lease {
            address6: Some("fd66::2/128".parse().unwrap()),
            ..lease
        };
        assert!(packet_matches_lease(&ipv6, dual));
        ipv6[23] = 9;
        assert!(!packet_matches_lease(&ipv6, dual));
    }

    #[test]
    fn reconnect_backoff_is_bounded() {
        assert_eq!(
            reconnect_delay(0, Duration::from_secs(30)),
            Duration::from_millis(250)
        );
        assert_eq!(
            reconnect_delay(4, Duration::from_secs(30)),
            Duration::from_secs(4)
        );
        assert_eq!(
            reconnect_delay(9, Duration::from_secs(30)),
            Duration::from_secs(30)
        );
        assert_eq!(reconnect_delay(9, Duration::ZERO), Duration::from_secs(1));
    }

    #[test]
    fn endpoint_filter_rejects_local_and_scoped_addresses() {
        for address in [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "::",
            "::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!usable_endpoint(address.parse().unwrap()), "{address}");
        }
        for address in ["192.0.2.1", "2001:db8::1"] {
            assert!(usable_endpoint(address.parse().unwrap()), "{address}");
        }
    }
}
