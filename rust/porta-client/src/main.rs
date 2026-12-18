#[cfg(all(target_os = "linux", not(target_os = "android")))]
mod linux {
    use std::path::PathBuf;
    use std::time::Duration;

    use clap::{ArgAction, Parser, ValueEnum};
    use porta_client::linux::client::{self, Event, State};
    use porta_client::tunnel::Transport;
    use tokio_util::sync::CancellationToken;

    #[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
    enum TransportArgument {
        #[default]
        Auto,
        #[value(name = "prefer-h2")]
        PreferH2,
        H3,
        H2,
        Ws,
    }

    impl From<TransportArgument> for Transport {
        fn from(value: TransportArgument) -> Self {
            match value {
                TransportArgument::Auto => Self::Auto,
                TransportArgument::PreferH2 => Self::PreferHttp2,
                TransportArgument::H3 => Self::Http3,
                TransportArgument::H2 => Self::Http2,
                TransportArgument::Ws => Self::WebSocket,
            }
        }
    }

    #[derive(Debug, Parser)]
    #[command(
        name = "porta-client",
        about = "Porta VPN tunnel client",
        disable_version_flag = true
    )]
    struct Arguments {
        #[arg(
            long = "server",
            help = "Gateway origin, for example https://vpn.example.com:8443; repeat it for gateways that share accounts to use the fastest and fail over"
        )]
        servers: Vec<String>,
        #[arg(
            long,
            value_enum,
            default_value_t,
            help = "Tunnel transport: auto (HTTP/3 -> HTTP/2 -> WebSocket), prefer-h2 (fast HTTP/2 -> WebSocket -> HTTP/3 for UDP-throttled networks), h3, h2, or ws"
        )]
        transport: TransportArgument,
        #[arg(
            long,
            help = "Read a single-profile porta://profile?... URI from an owner-only file (or set PORTA_PROFILE)"
        )]
        profile_file: Option<PathBuf>,
        #[arg(
            long = "manifest",
            help = "Signed/encrypted gateway manifest URL (https://...) or DoH DNS TXT domain (dns:_porta.example.com); repeat for fallback mirrors"
        )]
        manifests: Vec<String>,
        #[arg(
            long,
            help = "Base64url ECDSA P-256 SPKI public key verifying --manifest documents"
        )]
        manifest_key: Option<String>,
        #[arg(
            long,
            help = "Read the manifest decryption secret from an owner-only file (or set PORTA_MANIFEST_SECRET)"
        )]
        manifest_secret_file: Option<PathBuf>,
        #[arg(
            long = "doh",
            help = "Resolve gateway and manifest hostnames over HTTPS (auto for built-in China/Global DoH IPs, or https://... URL; repeatable)"
        )]
        doh: Vec<String>,
        #[arg(
            long = "relay",
            value_name = "GATEWAY_URL=IP[:PORT]",
            help = "Pin a transit relay for a specific gateway in a multi-gateway profile (repeatable)"
        )]
        relays: Vec<String>,
        #[arg(
            long,
            default_value = "auto",
            value_parser = porta_client::fingerprint::Browser::parse_setting,
            help = "Browser whose handshakes connections copy: auto (Firefox on Linux, Edge on Windows), chrome, edge, or firefox"
        )]
        browser: porta_client::fingerprint::Browser,
        #[arg(long, default_value = "porta0", help = "TUN interface name")]
        interface: String,
        #[arg(
            long,
            help = "Read the client token from an owner-only file instead of PORTA_TOKEN"
        )]
        token_file: Option<PathBuf>,
        #[arg(long, help = "Optional absolute private device identity path")]
        identity: Option<PathBuf>,
        #[arg(long, help = "Optional PEM CA certificate")]
        ca: Option<PathBuf>,
        #[arg(long, help = "Optional SHA-256 gateway certificate thumbprint")]
        thumbprint: Option<String>,
        #[arg(
            long = "tls-sni",
            value_name = "HOSTNAME",
            help = "Override the TLS ClientHello SNI hostname for SNI-cloaked gateways (X.509 certificate still verifies against --server)"
        )]
        tls_sni: Option<String>,
        #[arg(
            long = "ws-path",
            value_name = "PATH",
            help = "Custom HTTP/1.1 WebSocket tunnel upgrade path (defaults to /v1/ws)"
        )]
        ws_path: Option<String>,
        #[arg(
            long,
            action = ArgAction::SetTrue,
            help = "Skip TLS certificate verification (development only)"
        )]
        insecure: bool,
        #[arg(
            long,
            default_value_t = true,
            num_args = 0..=1,
            default_missing_value = "true",
            require_equals = true,
            action = ArgAction::Set,
            help = "Retry transient startup failures and interrupted tunnels"
        )]
        reconnect: bool,
        #[arg(
            long,
            default_value = "30s",
            value_parser = parse_duration,
            help = "Maximum reconnect delay"
        )]
        reconnect_max_delay: Duration,
        #[arg(
            long,
            default_value_t = false,
            num_args = 0..=1,
            default_missing_value = "true",
            require_equals = true,
            action = ArgAction::Set,
            help = "Manage routes, DNS, and leak protection yourself"
        )]
        manual_network: bool,
        #[arg(
            long,
            action = ArgAction::SetTrue,
            help = "Route the subnets the gateway assigns to this device: forward and masquerade tunnel traffic to them"
        )]
        subnet_router: bool,
        #[arg(
            long,
            action = ArgAction::SetTrue,
            help = "In a full tunnel, keep printers and other devices on the local network reachable"
        )]
        allow_lan: bool,
        #[arg(
            long = "exclude-route",
            value_name = "CIDR",
            help = "Bypass this IPv4/IPv6 CIDR outside a full tunnel on non-DNS ports (repeatable)"
        )]
        exclude_routes: Vec<ipnet::IpNet>,
        #[arg(
            long = "exclude-domain",
            value_name = "DOMAIN",
            help = "Bypass this domain and its subdomains outside a full tunnel via pre-connect & live DNS routing (repeatable)"
        )]
        exclude_domains: Vec<String>,
        #[arg(
            long,
            action = ArgAction::SetTrue,
            help = "Bypass Mainland China domestic ISP/ICP IPv4 and IPv6 supernets outside a full tunnel"
        )]
        bypass_china: bool,
        #[arg(
            long,
            value_name = "IP[:PORT]",
            help = "Dial a relay that forwards TCP and UDP to the gateway, instead of the gateway's own address; the gateway's name and certificate are still verified"
        )]
        relay_address: Option<String>,
        #[arg(
            long,
            value_name = "PRESET",
            help = "DPI evasion preset: off (default clean browser mimicry), auto (clean first, adaptive fallback), or aggressive (header TLS fragmentation + trailing-dot SNI + QUIC decoy CRYPTO)"
        )]
        evasion: Option<String>,
        #[arg(
            long,
            value_name = "MODE",
            help = "TLS ClientHello record fragmentation: off, auto, sni, header, or version_split"
        )]
        tls_fragment: Option<String>,
        #[arg(
            long,
            value_name = "MODE",
            help = "TLS ClientHello SNI shaping: normal, omit, trailing_dot, or hex_punycode"
        )]
        tls_sni_mode: Option<String>,
        #[arg(
            long,
            value_name = "BYTES",
            help = "RFC 7685 TLS ClientHello zero-padding length in bytes (0..=4096)"
        )]
        tls_padding: Option<u16>,
        #[arg(
            long,
            value_name = "MODE",
            help = "QUIC Initial DPI evasion: off, auto, decoy_crypto, ack_prefix, or decoy_and_ack"
        )]
        quic_evasion: Option<String>,
        #[arg(
            long,
            value_name = "MODE",
            help = "RFC 9849 TLS Encrypted Client Hello (ECH): off, auto (discover via DoH HTTPS RR), or require"
        )]
        tls_ech: Option<String>,
        #[arg(
            long,
            value_name = "BASE64",
            help = "Explicit base64-encoded RFC 9849 ECHConfigList (overrides DoH HTTPS RR discovery)"
        )]
        ech_config: Option<String>,
        #[arg(
            long,
            action = ArgAction::SetTrue,
            help = "Enable Linux NFQUEUE + raw-socket TCP/IP DPI evasion (bad-TCP-checksum decoy ClientHello, mid-SNI TCP segmentation, forged RST dropping); requires root or CAP_NET_ADMIN + CAP_NET_RAW"
        )]
        tcp_evasion: bool,
        #[arg(
            long,
            value_name = "NUM",
            default_value_t = porta_client::tcp_evasion::DEFAULT_QUEUE_NUM,
            help = "Linux NFQUEUE queue number used when --tcp-evasion is enabled"
        )]
        tcp_evasion_queue: u16,
        #[arg(
            long,
            action = ArgAction::SetTrue,
            help = "Keep the device key in this computer's TPM, for accounts that require hardware-protected devices; an existing key is replaced and the device enrolls again"
        )]
        hardware_key: bool,
        #[arg(
            long,
            value_name = "[HOST:]PORT",
            help = "Start a local HTTP CONNECT + SOCKS5 proxy while connected (e.g. 127.0.0.1:1080 or 0.0.0.0:1080 for LAN sharing)"
        )]
        local_proxy: Option<String>,
        #[arg(
            long,
            action = ArgAction::SetTrue,
            help = "Restore Porta networking and exit"
        )]
        cleanup_network: bool,
        #[arg(
            long,
            default_value = "/var/lib/porta/network-state.json",
            help = "Network recovery state file"
        )]
        network_state: PathBuf,
        #[arg(
            long,
            action = ArgAction::SetTrue,
            help = "Run as the background service of the desktop app: keep profiles and connect on request over --control-socket"
        )]
        daemon: bool,
        #[arg(
            long,
            default_value = "/run/porta-client/control.sock",
            help = "Control socket of --daemon"
        )]
        control_socket: PathBuf,
        #[arg(
            long,
            default_value = "/var/lib/porta-client/profiles.json",
            help = "Root-only profile store of --daemon"
        )]
        profiles: PathBuf,
        #[arg(
            long,
            help = "Group whose members may control --daemon; root only without it"
        )]
        control_group: Option<String>,
        #[arg(
            long,
            action = ArgAction::SetTrue,
            help = "Check --server /v1/version for a newer Porta client release and exit"
        )]
        check_update: bool,
    }

    fn parse_duration(value: &str) -> Result<Duration, String> {
        porta_wire::duration::parse_duration(value).map_err(|error| error.to_string())
    }

    pub async fn run() -> Result<(), client::RunError> {
        let arguments = Arguments::parse();
        let cancellation = CancellationToken::new();
        let signal_cancellation = cancellation.clone();
        let signal_task = tokio::spawn(async move {
            let mut terminate =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("install SIGTERM handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = terminate.recv() => {}
            }
            signal_cancellation.cancel();
        });

        let result = if arguments.check_update {
            let origin = arguments
                .servers
                .first()
                .cloned()
                .or_else(|| {
                    super::load_profile_uri(arguments.profile_file.as_deref())
                        .ok()
                        .flatten()
                        .map(|p| p.server)
                        .filter(|s| !s.is_empty())
                })
                .ok_or_else(|| {
                    client::RunError::Invalid(
                        "--check-update requires --server https://... or --profile-file".to_owned(),
                    )
                })?;
            let tls_cfg = porta_client::tls::config(
                arguments.ca.as_deref(),
                arguments.thumbprint.as_deref(),
                arguments.insecure,
            )
            .map_err(|e| client::RunError::Invalid(e.to_string()))?;
            let info = porta_client::updater::check_gateway_version(
                &origin,
                porta_client::VERSION.trim(),
                tls_cfg,
            )
            .await
            .map_err(|e| client::RunError::Invalid(e.to_string()))?;
            if info.update_available {
                println!(
                    "update available: {} -> {} ({}{})",
                    porta_client::VERSION.trim(),
                    info.latest_version,
                    origin.trim_end_matches('/'),
                    info.portal_path
                );
            } else {
                println!(
                    "up to date: {} (gateway advertises {})",
                    porta_client::VERSION.trim(),
                    info.latest_version
                );
            }
            Ok(())
        } else if arguments.cleanup_network {
            client::cleanup_network(arguments.network_state, &cancellation).await
        } else if arguments.daemon {
            porta_client::linux::daemon::run(
                porta_client::linux::daemon::DaemonConfig {
                    control_socket: arguments.control_socket,
                    profiles: arguments.profiles,
                    network_state: arguments.network_state,
                    identity_path: arguments.identity,
                    interface_name: arguments.interface,
                    group: arguments.control_group,
                    ca_path: arguments.ca,
                    thumbprint: arguments.thumbprint,
                    hardware_key: arguments.hardware_key,
                    browser: arguments.browser,
                    tcp_evasion: arguments.tcp_evasion,
                    tcp_evasion_queue: arguments.tcp_evasion_queue,
                },
                &cancellation,
            )
            .await
        } else {
            let local_proxy_addr = arguments
                .local_proxy
                .as_deref()
                .map(|raw| porta_client::local_proxy::parse_cli_bind_addr(raw, arguments.allow_lan))
                .transpose()
                .map_err(client::RunError::Invalid)?;
            let config = build_linux_config(arguments).map_err(client::RunError::Invalid)?;
            let proxy_gate = porta_client::local_proxy::LocalProxyGate::new(false);
            let local_proxy = match local_proxy_addr {
                Some(addr) => {
                    let proxy = porta_client::local_proxy::LocalProxy::start(
                        addr,
                        proxy_gate.clone(),
                        cancellation.clone(),
                    )
                    .await
                    .map_err(|err| {
                        client::RunError::Invalid(format!("bind local proxy on {addr}: {err}"))
                    })?;
                    eprintln!(
                        "porta-client: local HTTP/SOCKS5 proxy listening on {} (active while connected)",
                        proxy.local_addr()
                    );
                    Some(proxy)
                }
                None => None,
            };
            let event_gate = proxy_gate.clone();
            let run_result = client::run(config, &cancellation, move |event| {
                event_gate.set_active(event.state == State::Connected);
                print_event(event);
            })
            .await;
            proxy_gate.set_active(false);
            if let Some(proxy) = local_proxy {
                proxy.shutdown().await;
            }
            run_result
        };
        signal_task.abort();
        let _ = signal_task.await;
        result
    }

    fn build_linux_config(arguments: Arguments) -> Result<client::Config, String> {
        let profile = super::load_profile_uri(arguments.profile_file.as_deref())?;
        let mut server_urls = arguments.servers;
        let mut relays = arguments.relays;
        let mut single_relay = arguments.relay_address;
        let mut doh_urls = arguments.doh;
        let mut manifest_sources = arguments.manifests;
        let mut manifest_key = arguments.manifest_key;
        let mut manifest_secret = super::secret_value(
            arguments.manifest_secret_file.as_deref(),
            "PORTA_MANIFEST_SECRET",
        )?;
        let mut thumbprint = arguments
            .thumbprint
            .or_else(|| super::env_non_empty("PORTA_THUMBPRINT"));
        let mut tls_sni = arguments
            .tls_sni
            .or_else(|| super::env_non_empty("PORTA_TLS_SNI"))
            .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let mut transport: Transport = arguments.transport.into();
        let mut token = super::token(arguments.token_file.as_deref())?;
        let mut bypass_china = arguments.bypass_china;
        let mut profile_excludes: Vec<String> = Vec::new();
        let mut profile_exclude_domains: Vec<String> = Vec::new();
        let mut ws_path = arguments
            .ws_path
            .or_else(|| super::env_non_empty("PORTA_WS_PATH"))
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty());
        let env_evasion = super::env_non_empty("PORTA_EVASION");
        let mut profile_evasion = porta_wire::evasion::EvasionConfig::default();
        let mut profile_ech_config = String::new();

        if let Some(p) = profile {
            if token.is_empty() {
                token = p.token;
            }
            if server_urls.is_empty() {
                if !p.server.is_empty() {
                    server_urls.push(p.server);
                }
                server_urls.extend(p.backup_servers);
            }
            if relays.is_empty() && single_relay.is_none() {
                for r in p.relays {
                    if r.contains('=') {
                        relays.push(r);
                    } else if single_relay.is_none() {
                        single_relay = Some(r);
                    }
                }
            }
            if doh_urls.is_empty() {
                doh_urls = p.doh_urls;
            }
            if manifest_sources.is_empty() {
                manifest_sources = p.manifest_urls;
            }
            if manifest_key.is_none() && !p.manifest_key.is_empty() {
                manifest_key = Some(p.manifest_key);
            }
            if manifest_secret.is_none() && !p.manifest_secret.is_empty() {
                manifest_secret = Some(p.manifest_secret);
            }
            if transport == Transport::Auto
                && p.transport != porta_wire::manifest::ManifestTransport::Auto
            {
                transport = p.transport.into();
            }
            if ws_path.is_none() && !p.ws_path.is_empty() {
                ws_path = Some(p.ws_path);
            }
            if tls_sni.is_none() && !p.sni.is_empty() {
                tls_sni = Some(p.sni);
            }
            if thumbprint.is_none() && !p.thumbprint.is_empty() {
                thumbprint = Some(p.thumbprint);
            }
            bypass_china |= p.bypass_china;
            profile_excludes = p.exclude_routes;
            profile_exclude_domains = p.exclude_domains;
            profile_evasion = p.evasion;
            profile_ech_config = p.ech_config;
        }
        let evasion = super::resolve_cli_evasion(
            profile_evasion,
            arguments.evasion.as_deref().or(env_evasion.as_deref()),
            arguments.tls_fragment.as_deref(),
            arguments.tls_sni_mode.as_deref(),
            arguments.tls_padding,
            arguments.quic_evasion.as_deref(),
            arguments.tls_ech.as_deref(),
            arguments
                .ech_config
                .as_deref()
                .is_some_and(|v| !v.trim().is_empty()),
        )?;
        let ech_config =
            super::resolve_cli_ech_config(&profile_ech_config, arguments.ech_config.as_deref())?;

        let mut raw_exclude_nets = arguments.exclude_routes;
        for cidr in &profile_excludes {
            let net: ipnet::IpNet = cidr
                .parse()
                .map_err(|_| format!("invalid profile excluded route CIDR {cidr:?}"))?;
            raw_exclude_nets.push(net);
        }
        let mut exclude_domains = Vec::new();
        for raw in profile_exclude_domains
            .into_iter()
            .chain(arguments.exclude_domains)
        {
            let norm = porta_wire::profile::normalize_exclude_domain(&raw)
                .ok_or_else(|| format!("invalid excluded domain {raw:?}"))?;
            if !exclude_domains.contains(&norm) {
                exclude_domains.push(norm);
            }
        }
        let exclude_routes =
            porta_client::tunnel::expand_client_exclude_ipnets(&raw_exclude_nets, bypass_china)?;

        Ok(client::Config {
            server_urls,
            token,
            transport,
            browser: arguments.browser,
            interface_name: arguments.interface,
            identity_path: arguments.identity,
            ca_path: arguments.ca,
            thumbprint,
            tls_sni,
            ws_path,
            evasion,
            ech_config,
            insecure: arguments.insecure,
            reconnect: arguments.reconnect,
            reconnect_max_delay: arguments.reconnect_max_delay,
            manual_network: arguments.manual_network,
            network_state: arguments.network_state,
            subnet_router: arguments.subnet_router,
            allow_lan: arguments.allow_lan,
            relay: single_relay,
            relays,
            doh_urls,
            manifest_sources,
            manifest_key,
            manifest_secret,
            gateway_weights: Vec::new(),
            gateway_transports: Vec::new(),
            gateway_snis: Vec::new(),
            gateway_ws_paths: Vec::new(),
            gateway_evasions: Vec::new(),
            gateway_ech_configs: Vec::new(),
            exclude_routes,
            exclude_domains,
            hardware_key: arguments.hardware_key,
            tcp_evasion: arguments.tcp_evasion,
            tcp_evasion_queue: arguments.tcp_evasion_queue,
            protect_before_connect: false,
            fallback_endpoints: Vec::new(),
        })
    }

    fn print_event(event: Event) {
        if event.state == State::Connected {
            // Changes while connected, such as direct paths.
            if event.message != "Connected" {
                eprintln!("porta-client: {}", event.message);
            }
            let lease = event.lease.expect("connected event includes a lease");
            eprintln!(
                "porta-client: connected address={}{} dns={} mtu={} transport={} uploaded={} downloaded={}{}{}",
                lease.address,
                super::ipv6_summary(&lease),
                lease
                    .dns
                    .map_or_else(|| "-".to_owned(), |address| address.to_string()),
                lease.mtu,
                transport_name(event.transport),
                event.bytes_uploaded,
                event.bytes_downloaded,
                super::evasion_telemetry_summary(),
                super::account_summary(&event.account)
            );
        } else {
            eprintln!("porta-client: {}", event.message);
        }
    }

    fn transport_name(transport: Transport) -> &'static str {
        transport.as_str()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn automatic_networking_is_the_linux_default() {
            let arguments = Arguments::try_parse_from(["porta-client"]).unwrap();
            assert!(!arguments.manual_network);
        }

        #[test]
        fn linux_token_is_not_accepted_on_the_command_line() {
            let error =
                Arguments::try_parse_from(["porta-client", "--token", "secret"]).unwrap_err();
            assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
        }

        #[test]
        fn linux_identity_path_is_explicit() {
            let arguments =
                Arguments::try_parse_from(["porta-client", "--identity", "/run/porta/id.json"])
                    .unwrap();
            assert_eq!(
                arguments.identity,
                Some(PathBuf::from("/run/porta/id.json"))
            );
        }

        #[test]
        fn builds_config_from_private_profile_file() {
            use std::os::unix::fs::PermissionsExt as _;

            let dir = tempfile::tempdir().unwrap();
            let profile_path = dir.path().join("profile.uri");
            std::fs::write(
                &profile_path,
                "porta://profile?v=1&server=https%3A%2F%2Fjp1.example.com&backup=https%3A%2F%2Fsg1.example.com&token=tok-secret-123456&transport=prefer-h2&doh=auto&bypass_china=1&exclude=198.51.100.0%2F24&sni=edge.example.org&thumbprint=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
            )
            .unwrap();
            std::fs::set_permissions(&profile_path, std::fs::Permissions::from_mode(0o600))
                .unwrap();

            let arguments = Arguments::try_parse_from([
                "porta-client",
                "--profile-file",
                profile_path.to_str().unwrap(),
            ])
            .unwrap();
            let cfg_from_uri = build_linux_config(arguments).unwrap();
            assert_eq!(cfg_from_uri.tls_sni.as_deref(), Some("edge.example.org"));
            assert_eq!(
                cfg_from_uri.thumbprint.as_deref(),
                Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
            );

            let arguments = Arguments::try_parse_from([
                "porta-client",
                "--profile-file",
                profile_path.to_str().unwrap(),
                "--tls-sni",
                "cdn.cloudflare.com",
            ])
            .unwrap();
            let cfg = build_linux_config(arguments).unwrap();
            assert_eq!(
                cfg.server_urls,
                vec!["https://jp1.example.com", "https://sg1.example.com"]
            );
            assert_eq!(cfg.token, "tok-secret-123456");
            assert_eq!(cfg.transport, Transport::PreferHttp2);
            assert_eq!(cfg.doh_urls, vec!["auto"]);
            assert_eq!(cfg.tls_sni.as_deref(), Some("cdn.cloudflare.com"));
            assert!(cfg
                .exclude_routes
                .contains(&"198.51.100.0/24".parse().unwrap()));
            assert!(cfg.exclude_routes.len() > 20);
        }
    }
}

#[cfg(target_os = "windows")]
mod windows {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::Duration;

    use clap::{ArgAction, Parser, ValueEnum};
    use porta_client::tls;
    use porta_client::tunnel::Transport;
    use porta_client::windows::client::{self, Event};
    use porta_client::windows::{network::NetworkManager, paths};
    use tokio_util::sync::CancellationToken;
    use url::Url;

    #[derive(Clone, Copy, Debug, Default, ValueEnum)]
    enum TransportArgument {
        #[default]
        Auto,
        #[value(name = "prefer-h2")]
        PreferH2,
        H3,
        H2,
        Ws,
    }

    impl From<TransportArgument> for Transport {
        fn from(value: TransportArgument) -> Self {
            match value {
                TransportArgument::Auto => Self::Auto,
                TransportArgument::PreferH2 => Self::PreferHttp2,
                TransportArgument::H3 => Self::Http3,
                TransportArgument::H2 => Self::Http2,
                TransportArgument::Ws => Self::WebSocket,
            }
        }
    }

    #[derive(Debug, Parser)]
    #[command(
        name = "porta-client",
        about = "Porta VPN tunnel client",
        disable_version_flag = true
    )]
    struct Arguments {
        #[arg(
            long = "server",
            help = "Gateway origin, for example https://vpn.example.com:8443; repeat it for gateways that share accounts to use the fastest and fail over"
        )]
        servers: Vec<String>,
        #[arg(
            long,
            value_enum,
            default_value_t,
            help = "Tunnel transport: auto (HTTP/3 -> HTTP/2 -> WebSocket), prefer-h2, h3, h2, or ws"
        )]
        transport: TransportArgument,
        #[arg(
            long,
            help = "Read a single-profile porta://profile?... URI from a private file (or set PORTA_PROFILE)"
        )]
        profile_file: Option<PathBuf>,
        #[arg(
            long,
            default_value = "auto",
            value_parser = porta_client::fingerprint::Browser::parse_setting,
            help = "Browser whose handshakes connections copy: auto (Firefox on Linux, Edge on Windows), chrome, edge, or firefox"
        )]
        browser: porta_client::fingerprint::Browser,
        #[arg(long, default_value = "Porta", help = "Wintun interface name")]
        interface: String,
        #[arg(
            long,
            help = "Read the client token from a private file instead of PORTA_TOKEN"
        )]
        token_file: Option<PathBuf>,
        #[arg(long, help = "Optional PEM CA certificate")]
        ca: Option<PathBuf>,
        #[arg(long, help = "Optional SHA-256 gateway certificate thumbprint")]
        thumbprint: Option<String>,
        #[arg(
            long = "tls-sni",
            value_name = "HOSTNAME",
            help = "Override the TLS ClientHello SNI hostname for SNI-cloaked gateways (X.509 certificate still verifies against --server)"
        )]
        tls_sni: Option<String>,
        #[arg(
            long = "ws-path",
            value_name = "PATH",
            help = "Custom HTTP/1.1 WebSocket tunnel upgrade path (defaults to /v1/ws)"
        )]
        ws_path: Option<String>,
        #[arg(
            long,
            action = ArgAction::SetTrue,
            help = "Skip TLS certificate verification (development only)"
        )]
        insecure: bool,
        #[arg(
            long,
            default_value_t = true,
            num_args = 0..=1,
            default_missing_value = "true",
            require_equals = true,
            action = ArgAction::Set,
            help = "Retry transient startup failures and interrupted tunnels"
        )]
        reconnect: bool,
        #[arg(
            long,
            default_value = "30s",
            value_parser = parse_duration,
            help = "Maximum reconnect delay"
        )]
        reconnect_max_delay: Duration,
        #[arg(
            long,
            default_value_t = false,
            num_args = 0..=1,
            default_missing_value = "true",
            require_equals = true,
            action = ArgAction::Set,
            help = "Manage routes, DNS, and leak protection yourself"
        )]
        manual_network: bool,
        #[arg(
            long,
            action = ArgAction::SetTrue,
            help = "In a full tunnel, keep printers and other devices on the local network reachable"
        )]
        allow_lan: bool,
        #[arg(
            long = "exclude-route",
            value_name = "CIDR",
            help = "Bypass this IPv4/IPv6 CIDR outside a full tunnel on non-DNS ports (repeatable)"
        )]
        exclude_routes: Vec<ipnet::IpNet>,
        #[arg(
            long = "exclude-domain",
            value_name = "DOMAIN",
            help = "Bypass this domain and its subdomains outside a full tunnel via pre-connect & live DNS routing (repeatable)"
        )]
        exclude_domains: Vec<String>,
        #[arg(
            long,
            action = ArgAction::SetTrue,
            help = "Bypass Mainland China domestic ISP/ICP IPv4 and IPv6 supernets outside a full tunnel"
        )]
        bypass_china: bool,
        #[arg(
            long,
            value_name = "IP[:PORT]",
            help = "Dial a relay that forwards TCP and UDP to the gateway, instead of the gateway's own address; the gateway's name and certificate are still verified"
        )]
        relay_address: Option<String>,
        #[arg(
            long = "relay",
            value_name = "ORIGIN=IP[:PORT]",
            help = "Per-gateway domestic relay mapping, repeatable"
        )]
        relays: Vec<String>,
        #[arg(
            long = "doh",
            value_name = "URL|auto",
            help = "Resolve gateway and manifest hostnames over DNS-over-HTTPS (`auto` uses built-in resolvers)"
        )]
        doh_urls: Vec<String>,
        #[arg(
            long = "manifest",
            value_name = "URL|dns:DOMAIN",
            help = "Signed decentralized manifest URL or DNS TXT domain (`dns:manifest.example.com`), repeatable"
        )]
        manifest_sources: Vec<String>,
        #[arg(
            long,
            value_name = "BASE64URL",
            help = "Ed25519 public key (base64url) verifying signed gateway manifests"
        )]
        manifest_key: Option<String>,
        #[arg(
            long,
            value_name = "PATH",
            help = "Optional file containing the base64url secret decrypting encrypted gateway manifests"
        )]
        manifest_secret_file: Option<PathBuf>,
        #[arg(
            long,
            value_name = "PRESET",
            help = "DPI evasion preset: off (default clean browser mimicry), auto (clean first, adaptive fallback), or aggressive (header TLS fragmentation + trailing-dot SNI + QUIC decoy CRYPTO)"
        )]
        evasion: Option<String>,
        #[arg(
            long,
            value_name = "MODE",
            help = "TLS ClientHello record fragmentation: off, auto, sni, header, or version_split"
        )]
        tls_fragment: Option<String>,
        #[arg(
            long,
            value_name = "MODE",
            help = "TLS ClientHello SNI shaping: normal, omit, trailing_dot, or hex_punycode"
        )]
        tls_sni_mode: Option<String>,
        #[arg(
            long,
            value_name = "BYTES",
            help = "RFC 7685 TLS ClientHello zero-padding length in bytes (0..=4096)"
        )]
        tls_padding: Option<u16>,
        #[arg(
            long,
            value_name = "MODE",
            help = "QUIC Initial DPI evasion: off, auto, decoy_crypto, ack_prefix, or decoy_and_ack"
        )]
        quic_evasion: Option<String>,
        #[arg(
            long,
            value_name = "MODE",
            help = "RFC 9849 TLS Encrypted Client Hello (ECH): off, auto (discover via DoH HTTPS RR), or require"
        )]
        tls_ech: Option<String>,
        #[arg(
            long,
            value_name = "BASE64",
            help = "Explicit base64-encoded RFC 9849 ECHConfigList (overrides DoH HTTPS RR discovery)"
        )]
        ech_config: Option<String>,
        #[arg(
            long,
            action = ArgAction::SetTrue,
            help = "Restore Porta networking and exit"
        )]
        cleanup_network: bool,
        #[arg(
            long,
            value_name = "[HOST:]PORT",
            help = "Start a local HTTP CONNECT + SOCKS5 proxy while connected (e.g. 127.0.0.1:1080 or 0.0.0.0:1080 for LAN sharing)"
        )]
        local_proxy: Option<String>,
        #[arg(long, help = "Absolute path to the official wintun.dll")]
        wintun: Option<PathBuf>,
        #[arg(
            long,
            action = ArgAction::SetTrue,
            help = "Run as the privileged PortaClient Windows Service (SCM + Named Pipe)"
        )]
        service: bool,
        #[arg(
            long,
            action = ArgAction::SetTrue,
            help = "Run the Windows Named Pipe control daemon in the foreground"
        )]
        daemon: bool,
        #[arg(
            long,
            action = ArgAction::SetTrue,
            help = "Check --server /v1/version for a newer Porta client release and exit"
        )]
        check_update: bool,
    }

    pub fn run_service_sync(foreground: bool) -> Result<(), client::RunError> {
        run_windows_service_dll(foreground)
    }

    fn run_windows_service_dll(foreground: bool) -> Result<(), client::RunError> {
        use std::os::windows::ffi::OsStrExt as _;
        use windows_sys::Win32::Foundation::FreeLibrary;
        use windows_sys::Win32::System::LibraryLoader::{
            GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        };

        let exe = std::env::current_exe().map_err(|err| {
            client::RunError::Invalid(format!(
                "could not resolve current executable path for Windows service mode: {err}"
            ))
        })?;
        let install_dir = exe.parent().ok_or_else(|| {
            client::RunError::Invalid(
                "could not locate Porta installation directory for Windows service mode".to_owned(),
            )
        })?;
        let dll_path = install_dir.join("porta_windows.dll");
        // Verify install directory, ancestors, and DLL ownership/ACLs and keep
        // a read-only handle pinned across `LoadLibraryExW` to prevent hijacking.
        let _pinned_dll = paths::open_validated_elevated_binary(&dll_path).map_err(|err| {
            client::RunError::Invalid(format!(
                "refusing to load unverified {} for Windows service mode: {err}",
                dll_path.display()
            ))
        })?;
        let wide: Vec<u16> = dll_path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: `wide` is NUL-terminated; handle is freed before returning;
        // search flags restrict dependency resolution to the validated install
        // directory and System32 only.
        let module = unsafe {
            LoadLibraryExW(
                wide.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        drop(_pinned_dll);
        if module.is_null() {
            return Err(client::RunError::Invalid(format!(
                "could not load {} for Windows service mode",
                dll_path.display()
            )));
        }
        // SAFETY: `porta_win_run_service` is exported by `porta_windows.dll` with
        // signature `extern "C" fn(bool) -> i32`.
        let proc = unsafe { GetProcAddress(module, c"porta_win_run_service".as_ptr().cast()) };
        let code = match proc {
            Some(sym) => {
                let func: extern "C" fn(bool) -> i32 = unsafe { std::mem::transmute(sym) };
                func(foreground)
            }
            None => {
                unsafe { FreeLibrary(module) };
                return Err(client::RunError::Invalid(
                    "porta_windows.dll does not export porta_win_run_service".to_owned(),
                ));
            }
        };
        unsafe { FreeLibrary(module) };
        if code == 0 {
            Ok(())
        } else {
            Err(client::RunError::Invalid(format!(
                "Porta Windows service exited with status {code}"
            )))
        }
    }

    fn parse_duration(value: &str) -> Result<Duration, String> {
        porta_wire::duration::parse_duration(value).map_err(|error| error.to_string())
    }

    pub async fn run() -> Result<(), client::RunError> {
        let arguments = Arguments::parse();
        if arguments.service || arguments.daemon {
            return run_windows_service_dll(arguments.daemon);
        }
        if arguments.check_update {
            let origin = arguments
                .servers
                .first()
                .cloned()
                .or_else(|| {
                    super::load_profile_uri(arguments.profile_file.as_deref())
                        .ok()
                        .flatten()
                        .map(|p| p.server)
                        .filter(|s| !s.is_empty())
                })
                .ok_or_else(|| {
                    client::RunError::Invalid(
                        "--check-update requires --server https://... or --profile-file".to_owned(),
                    )
                })?;
            let ca_path = arguments.ca.map(absolute).transpose()?;
            let tls_cfg = tls::config(
                ca_path.as_deref(),
                arguments.thumbprint.as_deref(),
                arguments.insecure,
            )
            .map_err(|e| client::RunError::Invalid(e.to_string()))?;
            let info = porta_client::updater::check_gateway_version(
                &origin,
                porta_client::VERSION.trim(),
                tls_cfg,
            )
            .await
            .map_err(|e| client::RunError::Invalid(e.to_string()))?;
            if info.update_available {
                println!(
                    "update available: {} -> {} ({}{})",
                    porta_client::VERSION.trim(),
                    info.latest_version,
                    origin.trim_end_matches('/'),
                    info.portal_path
                );
            } else {
                println!(
                    "up to date: {} (gateway advertises {})",
                    porta_client::VERSION.trim(),
                    info.latest_version
                );
            }
            return Ok(());
        }
        let network_state = paths::network_state_path()
            .map_err(|error| client::RunError::Invalid(error.to_string()))?;
        if arguments.cleanup_network {
            let mut manager = NetworkManager::open(network_state)?;
            return manager.down().await.map_err(client::RunError::Network);
        }

        let profile = super::load_profile_uri(arguments.profile_file.as_deref())
            .map_err(client::RunError::Invalid)?;
        let mut raw_servers = arguments.servers;
        let mut token =
            super::token(arguments.token_file.as_deref()).map_err(client::RunError::Invalid)?;
        let mut transport: Transport = arguments.transport.into();
        let mut relay = arguments.relay_address;
        let mut relays = arguments.relays;
        let mut doh_urls = arguments.doh_urls;
        let mut manifest_sources = arguments.manifest_sources;
        let mut manifest_key = arguments.manifest_key;
        let mut manifest_secret = super::secret_value(
            arguments.manifest_secret_file.as_deref(),
            "PORTA_MANIFEST_SECRET",
        )
        .map_err(client::RunError::Invalid)?;
        let mut bypass_china = arguments.bypass_china;
        let mut profile_excludes: Vec<String> = Vec::new();
        let mut profile_exclude_domains: Vec<String> = Vec::new();
        let mut thumbprint = arguments
            .thumbprint
            .or_else(|| super::env_non_empty("PORTA_THUMBPRINT"));
        let mut tls_sni = arguments
            .tls_sni
            .or_else(|| super::env_non_empty("PORTA_TLS_SNI"))
            .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let mut ws_path = arguments
            .ws_path
            .or_else(|| super::env_non_empty("PORTA_WS_PATH"))
            .map(|p| p.trim().to_owned())
            .filter(|p| !p.is_empty());
        let env_evasion = super::env_non_empty("PORTA_EVASION");
        if let Some(ref raw_ws) = ws_path {
            if !porta_wire::manifest::valid_ws_path(raw_ws) {
                return Err(client::RunError::Invalid(format!(
                    "--ws-path {raw_ws:?} must start with '/' and contain only URL-safe path segments"
                )));
            }
        }
        let mut profile_evasion = porta_wire::evasion::EvasionConfig::default();
        let mut profile_ech_config = String::new();
        if let Some(p) = profile {
            if token.is_empty() {
                token = p.token;
            }
            if raw_servers.is_empty() {
                if !p.server.is_empty() {
                    raw_servers.push(p.server);
                }
                raw_servers.extend(p.backup_servers);
            }
            for item in p.relays {
                if item.contains('=') {
                    relays.push(item);
                } else if relay.is_none() {
                    relay = Some(item);
                }
            }
            if doh_urls.is_empty() {
                doh_urls = p.doh_urls;
            }
            if manifest_sources.is_empty() {
                manifest_sources = p.manifest_urls;
            }
            if manifest_key.is_none() && !p.manifest_key.is_empty() {
                manifest_key = Some(p.manifest_key);
            }
            if manifest_secret.is_none() && !p.manifest_secret.is_empty() {
                manifest_secret = Some(p.manifest_secret);
            }
            if transport == Transport::Auto
                && p.transport != porta_wire::manifest::ManifestTransport::Auto
            {
                transport = p.transport.into();
            }
            if ws_path.is_none() && !p.ws_path.is_empty() {
                ws_path = Some(p.ws_path);
            }
            if tls_sni.is_none() && !p.sni.is_empty() {
                tls_sni = Some(p.sni);
            }
            if thumbprint.is_none() && !p.thumbprint.is_empty() {
                thumbprint = Some(p.thumbprint);
            }
            bypass_china |= p.bypass_china;
            profile_excludes = p.exclude_routes;
            profile_exclude_domains = p.exclude_domains;
            profile_evasion = p.evasion;
            profile_ech_config = p.ech_config;
        }
        let evasion = super::resolve_cli_evasion(
            profile_evasion,
            arguments.evasion.as_deref().or(env_evasion.as_deref()),
            arguments.tls_fragment.as_deref(),
            arguments.tls_sni_mode.as_deref(),
            arguments.tls_padding,
            arguments.quic_evasion.as_deref(),
            arguments.tls_ech.as_deref(),
            arguments
                .ech_config
                .as_deref()
                .is_some_and(|v| !v.trim().is_empty()),
        )
        .map_err(client::RunError::Invalid)?;
        let ech_config =
            super::resolve_cli_ech_config(&profile_ech_config, arguments.ech_config.as_deref())
                .map_err(client::RunError::Invalid)?;
        if raw_servers.is_empty() && manifest_sources.is_empty() {
            return Err(client::RunError::Invalid(
                "--server or --manifest (or PORTA_PROFILE) is required".to_owned(),
            ));
        }
        let servers = raw_servers
            .iter()
            .map(|server| parse_origin(server))
            .collect::<Result<Vec<_>, _>>()?;
        if token.is_empty() {
            return Err(client::RunError::Invalid(
                "gateway token is required".to_owned(),
            ));
        }
        let ca_path = arguments.ca.map(absolute).transpose()?;
        let tls = tls::config(
            ca_path.as_deref(),
            thumbprint.as_deref(),
            arguments.insecure,
        )
        .map_err(|error| client::RunError::Invalid(error.to_string()))?;
        let wintun_path = arguments.wintun.map(absolute).transpose()?;
        let cancellation = CancellationToken::new();
        let signal_cancellation = cancellation.clone();
        let signal_task = tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            signal_cancellation.cancel();
        });
        let mut raw_exclude_nets = arguments.exclude_routes;
        for cidr in &profile_excludes {
            let net: ipnet::IpNet = cidr.parse().map_err(|_| {
                client::RunError::Invalid(format!("invalid profile excluded route CIDR {cidr:?}"))
            })?;
            raw_exclude_nets.push(net);
        }
        let mut exclude_domains = Vec::new();
        for raw in profile_exclude_domains
            .into_iter()
            .chain(arguments.exclude_domains)
        {
            let norm = porta_wire::profile::normalize_exclude_domain(&raw).ok_or_else(|| {
                client::RunError::Invalid(format!("invalid excluded domain {raw:?}"))
            })?;
            if !exclude_domains.contains(&norm) {
                exclude_domains.push(norm);
            }
        }
        let exclude_routes =
            porta_client::tunnel::expand_client_exclude_ipnets(&raw_exclude_nets, bypass_china)
                .map_err(client::RunError::Invalid)?;
        let local_proxy_addr = arguments
            .local_proxy
            .as_deref()
            .map(|raw| porta_client::local_proxy::parse_cli_bind_addr(raw, arguments.allow_lan))
            .transpose()
            .map_err(client::RunError::Invalid)?;
        let proxy_gate = porta_client::local_proxy::LocalProxyGate::new(false);
        let local_proxy = match local_proxy_addr {
            Some(addr) => {
                let proxy = porta_client::local_proxy::LocalProxy::start(
                    addr,
                    proxy_gate.clone(),
                    cancellation.clone(),
                )
                .await
                .map_err(|err| {
                    client::RunError::Invalid(format!("bind local proxy on {addr}: {err}"))
                })?;
                eprintln!(
                    "porta-client: local HTTP/SOCKS5 proxy listening on {} (active while connected)",
                    proxy.local_addr()
                );
                Some(proxy)
            }
            None => None,
        };
        let event_gate = proxy_gate.clone();
        let result = client::run(
            client::Config {
                servers,
                token,
                tls,
                tls_sni,
                ws_path,
                evasion,
                ech_config,
                transport,
                browser: arguments.browser,
                interface_name: arguments.interface,
                network_state_path: network_state,
                wintun_path,
                manual_network: arguments.manual_network,
                reconnect: arguments.reconnect,
                connect_timeout: Duration::from_secs(15),
                reconnect_max_delay: arguments.reconnect_max_delay,
                allow_lan: arguments.allow_lan,
                relay,
                ca_path,
                insecure: arguments.insecure,
                relays,
                doh_urls,
                manifest_sources,
                manifest_key,
                manifest_secret,
                gateway_weights: Vec::new(),
                gateway_transports: Vec::new(),
                gateway_snis: Vec::new(),
                gateway_ws_paths: Vec::new(),
                gateway_evasions: Vec::new(),
                gateway_ech_configs: Vec::new(),
                exclude_routes,
                exclude_domains,
                protect_before_connect: false,
                fallback_endpoints: Vec::new(),
            },
            cancellation,
            Arc::new(move |event: client::Event| {
                match &event {
                    client::Event::Connected(_) | client::Event::Progress { .. } => {
                        event_gate.set_active(true);
                    }
                    client::Event::Reconnecting { .. }
                    | client::Event::Connecting { .. }
                    | client::Event::ConfiguringNetwork => {
                        event_gate.set_active(false);
                    }
                    _ => {}
                }
                print_event(event);
            }),
        )
        .await;
        proxy_gate.set_active(false);
        if let Some(proxy) = local_proxy {
            proxy.shutdown().await;
        }
        signal_task.abort();
        let _ = signal_task.await;
        result
    }

    fn parse_origin(value: &str) -> Result<Url, client::RunError> {
        let url = Url::parse(value)
            .map_err(|error| client::RunError::Invalid(format!("invalid server URL: {error}")))?;
        if url.scheme() != "https"
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || !matches!(url.path(), "" | "/")
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(client::RunError::Invalid(
                "server URL must be an HTTPS origin".to_owned(),
            ));
        }
        Ok(url)
    }

    fn absolute(path: PathBuf) -> Result<PathBuf, client::RunError> {
        if path.is_absolute() {
            return Ok(path);
        }
        std::env::current_dir()
            .map(|directory| directory.join(path))
            .map_err(|error| client::RunError::Invalid(error.to_string()))
    }

    fn split_summary(routing: &porta_client::tunnel::Routing) -> String {
        if routing.is_full_tunnel() {
            return String::new();
        }
        let routes = routing
            .routes
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let mut summary = format!(" routes={}", routes.join(","));
        if !routing.dns_domains.is_empty() {
            summary.push_str(" dns_domains=");
            summary.push_str(&routing.dns_domains.join(","));
        }
        summary
    }

    fn print_event(event: Event) {
        match event {
            Event::RecoveringNetwork => {
                eprintln!("porta-client: recovering fail-closed network state")
            }
            Event::Connecting {
                attempt,
                gateway,
                remote_address,
            } => eprintln!(
                "porta-client: connecting attempt={attempt} gateway={gateway} endpoint={remote_address}"
            ),
            Event::ConfiguringNetwork => eprintln!("porta-client: configuring network"),
            Event::Connected(info) => eprintln!(
                "porta-client: connected address={}{} dns={} mtu={} transport={:?}{}{}",
                info.lease.address,
                super::ipv6_summary(&info.lease),
                info.lease
                    .dns
                    .map_or_else(|| "-".to_owned(), |address| address.to_string()),
                info.lease.mtu,
                info.transport,
                super::account_summary(&info.account),
                split_summary(&info.routing)
            ),
            Event::Progress {
                uploaded_bytes,
                downloaded_bytes,
                ..
            } => eprintln!("porta-client: uploaded={uploaded_bytes} downloaded={downloaded_bytes}"),
            Event::Reconnecting { reason, delay, .. } => eprintln!(
                "porta-client: reconnecting in {}: {reason}",
                porta_wire::duration::format_duration(delay)
            ),
            Event::DirectPeers(peers) => {
                eprintln!("porta-client: {}", porta_client::tunnel::direct_summary(&peers))
            }
            Event::Stopping => eprintln!("porta-client: stopping"),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn automatic_networking_is_the_windows_cli_default() {
            let arguments = Arguments::try_parse_from(["porta-client"]).unwrap();
            assert!(!arguments.manual_network);
        }

        #[test]
        fn windows_token_is_not_accepted_on_the_command_line() {
            let error =
                Arguments::try_parse_from(["porta-client", "--token", "secret"]).unwrap_err();
            assert_eq!(error.kind(), clap::error::ErrorKind::UnknownArgument);
        }
    }
}

/// The IPv6 address of a dual-stack lease, for the connected line.
#[cfg(any(
    all(target_os = "linux", not(target_os = "android")),
    target_os = "windows"
))]
fn ipv6_summary(lease: &porta_client::tunnel::Lease) -> String {
    lease
        .ipv6()
        .map_or_else(String::new, |address| format!(" ipv6={address}"))
}

/// Formats gateway-reported account limits for status lines, or nothing for
/// unrestricted accounts.
#[cfg(any(
    all(target_os = "linux", not(target_os = "android")),
    target_os = "windows"
))]
fn account_summary(account: &porta_client::tunnel::AccountStatus) -> String {
    let mut summary = String::new();
    if let Some(expires) = account
        .expires_at
        .and_then(|seconds| time::OffsetDateTime::from_unix_timestamp(seconds).ok())
        .and_then(|at| {
            at.format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
    {
        summary.push_str(&format!(" expires={expires}"));
    }
    if let Some(quota) = account.quota_bytes {
        let used = account
            .quota_used_bytes
            .map_or_else(|| "?".to_owned(), format_bytes);
        summary.push_str(&format!(" quota={used}/{}", format_bytes(quota)));
    }
    if let Some(rate) = account.rate_limit_kbps {
        summary.push_str(&format!(" rate-limit={}kbit/s", rate));
    }
    summary
}

#[cfg(any(
    all(target_os = "linux", not(target_os = "android")),
    target_os = "windows"
))]
fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes}B")
    } else {
        format!("{value:.1}{}", UNITS[unit])
    }
}

/// Returns the client token from `--token-file`, or else `PORTA_TOKEN`.
/// Tokens are never accepted as command-line values, which other local users
/// could read.
#[cfg(any(
    all(target_os = "linux", not(target_os = "android")),
    target_os = "windows"
))]
fn token(path: Option<&std::path::Path>) -> Result<String, String> {
    use std::io::Read as _;
    let Some(path) = path else {
        return Ok(std::env::var("PORTA_TOKEN").unwrap_or_default());
    };
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options
        .open(path)
        .map_err(|error| format!("read token file {}: {error}", path.display()))?;
    let metadata = file
        .metadata()
        .map_err(|error| format!("read token file {}: {error}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!(
            "token file {} is not a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "token file {} must be accessible only by its owner (chmod 600)",
                path.display()
            ));
        }
        // Another user's file could silently attach this host to their account.
        if metadata.uid() != unsafe { libc::geteuid() } {
            return Err(format!(
                "token file {} must be owned by the user running the client",
                path.display()
            ));
        }
    }
    let mut contents = String::new();
    file.read_to_string(&mut contents)
        .map_err(|error| format!("read token file {}: {error}", path.display()))?;
    let token = contents.trim();
    if token.is_empty() || token.contains(char::is_whitespace) {
        return Err(format!(
            "token file {} must contain exactly one token",
            path.display()
        ));
    }
    Ok(token.to_owned())
}

#[cfg(any(
    all(target_os = "linux", not(target_os = "android")),
    target_os = "windows"
))]
fn env_non_empty(env_name: &str) -> Option<String> {
    std::env::var(env_name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

#[cfg(any(
    all(target_os = "linux", not(target_os = "android")),
    target_os = "windows"
))]
fn secret_value(path: Option<&std::path::Path>, env_name: &str) -> Result<Option<String>, String> {
    if let Some(path) = path {
        let value = token(Some(path))?;
        return Ok(Some(value));
    }
    match std::env::var(env_name) {
        Ok(value) if !value.trim().is_empty() => Ok(Some(value.trim().to_owned())),
        _ => Ok(None),
    }
}

#[cfg(any(
    all(target_os = "linux", not(target_os = "android")),
    target_os = "windows"
))]
fn load_profile_uri(
    path: Option<&std::path::Path>,
) -> Result<Option<porta_wire::profile::ProfileUri>, String> {
    let Some(raw) = secret_value(path, "PORTA_PROFILE")? else {
        return Ok(None);
    };
    porta_wire::profile::ProfileUri::parse(&raw)
        .map(Some)
        .map_err(|error| error.to_string())
}

#[cfg(any(
    all(target_os = "linux", not(target_os = "android")),
    target_os = "windows"
))]
#[allow(clippy::too_many_arguments)]
fn resolve_cli_evasion(
    profile_evasion: porta_wire::evasion::EvasionConfig,
    preset: Option<&str>,
    tls_fragment: Option<&str>,
    tls_sni_mode: Option<&str>,
    tls_padding: Option<u16>,
    quic_evasion: Option<&str>,
    tls_ech: Option<&str>,
    has_cli_ech_config: bool,
) -> Result<porta_wire::evasion::EvasionConfig, String> {
    let mut evasion = match preset {
        Some(raw) => porta_wire::evasion::EvasionConfig::from_preset(raw)
            .map_err(|err| format!("--evasion {raw:?}: {err}"))?,
        None => profile_evasion,
    };
    if let Some(raw) = tls_fragment {
        evasion.tls_fragment = raw
            .parse()
            .map_err(|err| format!("--tls-fragment {raw:?}: {err}"))?;
    }
    if let Some(raw) = tls_sni_mode {
        evasion.tls_sni_mode = raw
            .parse()
            .map_err(|err| format!("--tls-sni-mode {raw:?}: {err}"))?;
    }
    if let Some(pad) = tls_padding {
        evasion.tls_padding = pad;
    }
    if let Some(raw) = quic_evasion {
        evasion.quic_evasion = raw
            .parse()
            .map_err(|err| format!("--quic-evasion {raw:?}: {err}"))?;
    }
    if let Some(raw) = tls_ech {
        evasion.tls_ech = raw
            .parse()
            .map_err(|err| format!("--tls-ech {raw:?}: {err}"))?;
    } else if has_cli_ech_config
        && preset
            .map(|p| !p.trim().eq_ignore_ascii_case("off"))
            .unwrap_or(true)
        && evasion.tls_ech == porta_wire::evasion::TlsEchMode::Off
    {
        evasion.tls_ech = porta_wire::evasion::TlsEchMode::Auto;
    }
    evasion
        .validate()
        .map_err(|err| format!("invalid evasion settings: {err}"))?;
    Ok(evasion)
}

#[cfg(any(
    all(target_os = "linux", not(target_os = "android")),
    target_os = "windows"
))]
fn resolve_cli_ech_config(
    profile_ech_config: &str,
    cli_ech_config: Option<&str>,
) -> Result<Option<Vec<u8>>, String> {
    let raw = cli_ech_config
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            let trimmed = profile_ech_config.trim();
            (!trimmed.is_empty()).then_some(trimmed)
        });
    match raw {
        None => Ok(None),
        Some(value) => porta_wire::evasion::decode_ech_config_base64(value)
            .map(Some)
            .map_err(|err| format!("--ech-config: {err}")),
    }
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
fn evasion_telemetry_summary() -> String {
    let snapshot = porta_client::evasion::telemetry_snapshot();
    let tcp = porta_client::tcp_evasion::telemetry_snapshot();
    if snapshot.tls_fragmented_handshakes == 0
        && snapshot.tls_hex_punycode_handshakes == 0
        && snapshot.quic_decoy_handshakes == 0
        && snapshot.quic_ack_prefix_handshakes == 0
        && snapshot.ech_handshakes == 0
        && snapshot.tls_auto_escalations == 0
        && snapshot.quic_auto_escalations == 0
        && tcp.client_hellos_evaded == 0
        && tcp.decoy_packets_sent == 0
        && tcp.rst_packets_dropped == 0
    {
        return String::new();
    }
    let mut out = format!(
        " evasion(tls_frag={} tls_hex={} quic_decoy={} quic_ack={} ech={} active_tls={} active_quic={}",
        snapshot.tls_fragmented_handshakes,
        snapshot.tls_hex_punycode_handshakes,
        snapshot.quic_decoy_handshakes,
        snapshot.quic_ack_prefix_handshakes,
        snapshot.ech_handshakes,
        snapshot.active_tls_escalations,
        snapshot.active_quic_escalations,
    );
    if tcp.client_hellos_evaded > 0 || tcp.decoy_packets_sent > 0 || tcp.rst_packets_dropped > 0 {
        out.push_str(&format!(
            " tcp_ch={} tcp_decoy={} tcp_rst_drop={}",
            tcp.client_hellos_evaded, tcp.decoy_packets_sent, tcp.rst_packets_dropped
        ));
    }
    out.push(')');
    out
}

#[cfg(all(test, target_os = "linux"))]
mod account_tests {
    use porta_client::tunnel::AccountStatus;

    #[test]
    fn account_summary_lists_only_configured_limits() {
        assert_eq!(super::account_summary(&AccountStatus::default()), "");
        let summary = super::account_summary(&AccountStatus {
            expires_at: Some(1_931_385_599),
            quota_bytes: Some(2 << 30),
            quota_used_bytes: Some(512 << 20),
            rate_limit_kbps: Some(5_000),
        });
        assert_eq!(
            summary,
            " expires=2031-03-15T23:59:59Z quota=512.0MiB/2.0GiB rate-limit=5000kbit/s"
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod token_tests {
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn token_file_must_be_private_and_contain_one_token() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("token");
        std::fs::write(&path, "  client-token-0123456789\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(super::token(Some(&path)).unwrap_err().contains("chmod 600"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            super::token(Some(&path)).unwrap(),
            "client-token-0123456789"
        );
        std::fs::write(&path, "two tokens\n").unwrap();
        assert!(super::token(Some(&path))
            .unwrap_err()
            .contains("exactly one token"));
        assert!(super::token(Some(&directory.path().join("missing"))).is_err());
    }

    #[test]
    fn cli_evasion_presets_and_overrides_resolve_correctly() {
        use porta_wire::evasion::{
            EvasionConfig, QuicEvasionMode, TlsEchMode, TlsFragmentMode, TlsSniMode,
        };

        let inherited = super::resolve_cli_evasion(
            EvasionConfig::adaptive(),
            None,
            None,
            None,
            None,
            None,
            None,
            false,
        )
        .unwrap();
        assert_eq!(inherited, EvasionConfig::adaptive());

        let auto_ech = super::resolve_cli_evasion(
            EvasionConfig::default(),
            None,
            None,
            None,
            None,
            None,
            None,
            true,
        )
        .unwrap();
        assert_eq!(auto_ech.tls_ech, TlsEchMode::Auto);

        let explicit_off_ech = super::resolve_cli_evasion(
            EvasionConfig::adaptive(),
            None,
            None,
            None,
            None,
            None,
            Some("off"),
            true,
        )
        .unwrap();
        assert_eq!(explicit_off_ech.tls_ech, TlsEchMode::Off);

        let preset_off_ech = super::resolve_cli_evasion(
            EvasionConfig::adaptive(),
            Some("off"),
            None,
            None,
            None,
            None,
            None,
            true,
        )
        .unwrap();
        assert_eq!(preset_off_ech.tls_ech, TlsEchMode::Off);

        let overridden = super::resolve_cli_evasion(
            EvasionConfig::default(),
            Some("aggressive"),
            Some("version-split"),
            Some("omit"),
            Some(512),
            Some("decoy"),
            Some("require"),
            false,
        )
        .unwrap();
        assert_eq!(overridden.tls_fragment, TlsFragmentMode::VersionSplit);
        assert_eq!(overridden.tls_sni_mode, TlsSniMode::Omit);
        assert_eq!(overridden.tls_padding, 512);
        assert_eq!(overridden.quic_evasion, QuicEvasionMode::DecoyCrypto);
        assert_eq!(overridden.tls_ech, TlsEchMode::Require);

        assert!(super::resolve_cli_evasion(
            EvasionConfig::default(),
            Some("unknown"),
            None,
            None,
            None,
            None,
            None,
            false,
        )
        .is_err());
        assert!(super::resolve_cli_evasion(
            EvasionConfig::default(),
            None,
            None,
            None,
            Some(9999),
            None,
            None,
            false,
        )
        .is_err());
        assert!(super::resolve_cli_evasion(
            EvasionConfig::default(),
            None,
            None,
            None,
            None,
            None,
            Some("bogus"),
            false,
        )
        .is_err());

        let valid_b64 = "AAT+DQAA"; // length=4, ECHConfig version=0xfe0d, len=0
        assert_eq!(
            super::resolve_cli_ech_config("", Some(valid_b64)).unwrap(),
            Some(vec![0x00, 0x04, 0xfe, 0x0d, 0x00, 0x00])
        );
        assert!(super::resolve_cli_ech_config("", Some("AAIAAQ==")).is_err());
        assert!(super::resolve_cli_ech_config("", Some("not-valid")).is_err());
    }
}

#[cfg(all(target_os = "linux", not(target_os = "android")))]
#[tokio::main]
async fn main() {
    let mut arguments = std::env::args_os().skip(1);
    if let (Some(first), None) = (arguments.next(), arguments.next()) {
        if first == "--version" || first == "-version" {
            println!("{}", porta_client::VERSION.trim());
            return;
        }
    }
    if let Err(error) = linux::run().await {
        if !matches!(error, porta_client::linux::client::RunError::Cancelled) {
            eprintln!("porta-client: {error}");
            std::process::exit(1);
        }
    }
}

#[cfg(target_os = "windows")]
fn main() {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && (args[0] == "--version" || args[0] == "-version") {
        println!("{}", porta_client::VERSION.trim());
        return;
    }
    // Run Windows Service / foreground Named Pipe daemon before creating any
    // Tokio runtime in porta-client.exe so porta_windows.dll owns its runtime
    // cleanly without nested block_on panics.
    if args.iter().any(|a| a == "--service" || a == "--daemon") {
        let foreground = args.iter().any(|a| a == "--daemon");
        if let Err(error) = windows::run_service_sync(foreground) {
            eprintln!("porta-client: {error}");
            std::process::exit(1);
        }
        return;
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(error) => {
            eprintln!("porta-client: failed to initialize async runtime: {error}");
            std::process::exit(1);
        }
    };
    if let Err(error) = runtime.block_on(windows::run()) {
        if !matches!(error, porta_client::windows::client::RunError::Cancelled) {
            eprintln!("porta-client: {error}");
            std::process::exit(1);
        }
    }
}

#[cfg(not(any(
    all(target_os = "linux", not(target_os = "android")),
    target_os = "windows"
)))]
fn main() {
    println!("{}", porta_client::VERSION.trim());
}
