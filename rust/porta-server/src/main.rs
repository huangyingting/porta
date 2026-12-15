use anyhow::{Context as _, Result};
use porta_server_rust::app::OperationsHandler;
use porta_server_rust::attestation::android::AndroidVerifier;
use porta_server_rust::attestation::service::AttestationService;
use porta_server_rust::attestation::tpm::TpmVerifier;
use porta_server_rust::config::{version_requested, Config};
use porta_server_rust::data::ratelimit::RateLimiters;
use porta_server_rust::data::router::Router;
use porta_server_rust::data::tun::NativeTun;
use porta_server_rust::dns::{Resolver, ResolverConfig};
use porta_server_rust::http_handler::{AdminHttpHandler, PublicHttpHandler};
use porta_server_rust::integration::{
    AbuseLimiter, AccountPolicyEnforcer, GatewayNetwork, NativeAuthenticator, PoolAdapter,
    ProxyUsageAdapter, RegistryProxyAuthorizer, RouterAdapter, SwitchConfig, UsageAdapter,
    WebRegistryAdapter,
};
use porta_server_rust::ops::abuse::AbuseGuard;
use porta_server_rust::ops::acme::{AutomaticCertificateConfig, AutomaticCertificateManager};
use porta_server_rust::ops::admission::{ConnectionAdmission, RetryController};
use porta_server_rust::ops::alerts::{AlertDispatcher, AlertSeverity};
use porta_server_rust::ops::analytics::AnalyticsStore;
use porta_server_rust::ops::audit::AuditLog;
use porta_server_rust::ops::exits::ExitRules;
use porta_server_rust::ops::federation::{
    FederationEndpointOptions, FederationHub, FederationSync,
};
use porta_server_rust::ops::metrics::Metrics;
use porta_server_rust::ops::shutdown::Drain;
use porta_server_rust::ops::system_readiness::{
    system_readiness, ReplicaReadiness, SystemReadinessConfig, UpstreamReadiness,
};
use porta_server_rust::ops::tls::StaticCertificateResolver;
use porta_server_rust::proxy::dial::PublicConnector;
use porta_server_rust::proxy::service::{ForwardProxy, DEFAULT_MAX_CONNECTIONS};
use porta_server_rust::server::{listen_tcp, listen_udp, serve_tcp, Handler, ServeOptions};
use porta_server_rust::state::admins::AdminStore;
use porta_server_rust::state::pool::Pool;
use porta_server_rust::state::registry::ClientRegistry;
use porta_server_rust::state::sso_users::SsoUsers;
use porta_server_rust::state::usage::Store as UsageStore;
use porta_server_rust::transport::http2::{Http2Config, Http2Handler};
use porta_server_rust::transport::http3::{serve_quinn, Http3Config, Http3Server};
use porta_server_rust::transport::session::{Services, TunnelCapacity, TunnelRouting};
use porta_server_rust::web::admin::FederationInfo;
use porta_server_rust::web::admin::{
    AdminService, ClientRegistry as WebClientRegistry, GatewayStatus, GatewayStatusProvider,
    OpsContext, UpstreamStatus,
};
use porta_server_rust::web::landing::{load_landing_template_set, LandingSite};
use porta_server_rust::web::oidc::{OidcClient, OidcConfig};
use porta_server_rust::web::portal::{
    LocalNodeLoad, ManifestPublisher, Portal, PortalProfileOptions, UserSignIn,
};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio_rustls::TlsAcceptor;
use tokio_util::task::TaskTracker;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

fn main() {
    if version_requested(std::env::args_os().skip(1)) {
        println!("{}", porta_server_rust::VERSION.trim());
        return;
    }
    #[cfg(unix)]
    let program = porta_server_rust::ops::handoff::Program::current();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("porta-server: start the async runtime: {error}");
            std::process::exit(1);
        }
    };
    let result = runtime.block_on(run());
    // No other thread may run while an in-place restart rearranges
    // descriptors: the runtime's own pipes are among them.
    runtime.shutdown_timeout(Duration::from_secs(5));
    match result {
        Ok(Stop::Exit) => {}
        #[cfg(unix)]
        Ok(Stop::Restart) => {
            let error = match program {
                Ok(program) => program.exec(),
                Err(error) => error,
            };
            eprintln!("porta-server: restart in place failed: {error}");
            std::process::exit(1);
        }
        #[cfg(not(unix))]
        Ok(Stop::Restart) => {}
        Err(error) => {
            eprintln!("porta-server: {error:#}");
            std::process::exit(1);
        }
    }
}

/// How the server stopped.
enum Stop {
    Exit,
    /// `SIGHUP`: re-execute in place, keeping sockets and interfaces.
    Restart,
}

async fn run() -> Result<Stop> {
    let mut config = Config::parse_and_validate()?;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    if config.json_logs {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }
    tracing::info!(
        version = porta_server_rust::VERSION.trim(),
        listen = %config.listen,
        admin_listen = ?config.admin_listen,
        "Rust server core initialized"
    );
    #[cfg(unix)]
    porta_server_rust::ops::handoff::adopt_from_environment();
    let metrics = Arc::new(Metrics::default());
    let pool = Arc::new(match &config.lease_state {
        Some(path) => Pool::from_prefix_persistent(config.pool, path)?,
        None => Pool::from_prefix(config.pool)?,
    });
    let usage = Arc::new(UsageStore::open(
        config
            .usage_state
            .as_ref()
            .expect("validated configuration has a usage-state path"),
    )?);
    // The upstream TUN must exist before the client TUN appears: the network
    // helper starts once the client TUN exists and routes through both.
    let relays = upstream::open(&mut config, &metrics)?;
    let exit_rules = {
        let tables = config.exit_tables();
        (!tables.is_empty()).then(|| ExitRules::new(config.interface.clone(), tables))
    };
    let federation_status = config
        .federation_primary
        .as_deref()
        .map(FederationSync::status_for);
    if let Some(status) = federation_status.clone() {
        metrics.register(Box::new(move |output| {
            let status = status.lock().clone();
            porta_server_rust::ops::metrics::metric(
                output,
                "porta_federation_connected",
                "gauge",
                "Whether this replica's last sync with its primary succeeded.",
                u8::from(status.connected),
            );
            if let Some(last_sync) = status.last_sync {
                porta_server_rust::ops::metrics::metric(
                    output,
                    "porta_federation_last_sync_timestamp_seconds",
                    "gauge",
                    "When this replica last mirrored its primary's accounts, in Unix seconds.",
                    last_sync.unix_timestamp(),
                );
            }
            porta_server_rust::ops::metrics::metric(
                output,
                "porta_federation_clients",
                "gauge",
                "Accounts mirrored from the primary.",
                status.clients,
            );
        }));
    }
    let federation_hub_slot: Arc<std::sync::OnceLock<Arc<FederationHub>>> =
        Arc::new(std::sync::OnceLock::new());
    let gateway_status = {
        let base = upstream::gateway_status(&relays);
        let federation = federation_status.clone();
        let hub_slot = federation_hub_slot.clone();
        let serves_replicas =
            config.federation_primary.is_none() && !config.federation_token.is_empty();
        let routes = config
            .routes
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let exclude_routes = config
            .exclude_routes
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let dns_domains = config.dns_domains.clone();
        let client_to_client = config.client_to_client;
        let peer_to_peer = config.peer_to_peer;
        let dns_resolver = config.dns_resolver;
        let exits = config.exit_names();
        let ipv6_pool = config.ipv6_pool.map(|prefix| prefix.to_string());
        let usage_for_status = usage.clone();
        let metrics_for_status = metrics.clone();
        let max_monthly_bytes = config.max_monthly_bytes;
        let provider: GatewayStatusProvider = Arc::new(move || {
            let (period, bytes) = usage_for_status.monthly_transfer();
            let replicas = hub_slot
                .get()
                .map(|hub| hub.replica_summaries())
                .unwrap_or_default();
            GatewayStatus {
                routes: routes.clone(),
                exclude_routes: exclude_routes.clone(),
                ipv6_pool: ipv6_pool.clone(),
                dns_domains: dns_domains.clone(),
                client_to_client,
                peer_to_peer,
                dns_resolver,
                dns_blocklist_domains: dns_resolver
                    .then(|| metrics_for_status.dns_blocklist_domains()),
                dns_blocked_total: dns_resolver.then(|| metrics_for_status.dns_blocked_total()),
                exits: exits.clone(),
                federation: match &federation {
                    Some(status) => Some(FederationInfo {
                        role: "replica",
                        status: status.lock().clone(),
                    }),
                    None => serves_replicas.then(|| FederationInfo {
                        role: "primary",
                        ..FederationInfo::default()
                    }),
                },
                monthly_transfer_period: Some(period),
                monthly_transfer_bytes: Some(bytes),
                max_monthly_bytes,
                version: env!("CARGO_PKG_VERSION").to_owned(),
                replicas,
                ..base()
            }
        });
        provider
    };
    let ipv6 = config.ipv6();
    let device = Arc::new(NativeTun::open_queues(
        &config.interface,
        usize::from(config.mtu),
        config.tun_queues,
    )?);
    let router = Arc::new(Router::with_ipv6(device, Some(metrics.clone()), ipv6));
    let bootstrap_token = Zeroizing::new(std::mem::take(&mut config.token));
    let registry = Arc::new(match &config.federation_primary {
        Some(primary) => {
            tracing::info!(%primary, "mirroring accounts from the primary gateway");
            ClientRegistry::open_replica(&config.client_registry).await?
        }
        None => {
            let reg =
                ClientRegistry::open(&config.client_registry, bootstrap_token.as_str()).await?;
            if !config.admin_token.is_empty() {
                reg.enable_token_vault(
                    config.admin_token.as_bytes(),
                    Some(bootstrap_token.as_str()),
                )
                .await?;
            }
            reg
        }
    });
    drop(bootstrap_token);
    let federation_token = Zeroizing::new(std::mem::take(&mut config.federation_token));
    let federation_sync = match (&config.federation_primary, &federation_status) {
        (Some(primary), Some(status)) => Some(FederationSync::with_options(
            primary,
            federation_token.clone(),
            config.federation_ca.as_deref(),
            registry.clone(),
            Some(usage.clone()),
            status.clone(),
            FederationEndpointOptions {
                backups: config.federation_backups.clone(),
                dial_overrides: config.parsed_federation_dials.clone(),
                manifest_export_path: config.manifest_export_path.clone(),
            },
        )?),
        _ => None,
    };
    let federation_client = federation_sync.as_ref().map(FederationSync::client);
    let federation_proxy_client = federation_client
        .clone()
        .filter(|_| config.federation_proxy_enrollment);
    let analytics = Arc::new(AnalyticsStore::new());
    metrics.set_analytics(analytics.clone());
    let alert_dispatcher = if !config.alert_webhook_url.is_empty() {
        let secret = (!config.alert_webhook_secret.is_empty())
            .then(|| Zeroizing::new(std::mem::take(&mut config.alert_webhook_secret)));
        let dispatcher =
            AlertDispatcher::spawn(config.alert_webhook_url.clone(), secret, metrics.clone())
                .map_err(anyhow::Error::msg)?;
        tracing::info!("real-time HTTPS alert webhook enabled");
        Some(dispatcher)
    } else {
        None
    };
    let abuse = Arc::new(AbuseGuard::default_with_metrics(metrics.clone()));
    abuse.set_alerts(alert_dispatcher.clone());
    let admins = Arc::new(
        AdminStore::open(
            config
                .admin_store
                .clone()
                .expect("validated configuration has an admin store"),
            "Porta",
        )
        .context("open the administrator store")?,
    );
    let audit = Arc::new(
        AuditLog::open(
            config
                .audit_log
                .clone()
                .expect("validated configuration has an audit log"),
        )
        .context("open the audit log")?,
    );
    audit.set_metrics(metrics.clone());
    let oidc = if config.oidc_issuer.is_empty() {
        None
    } else {
        Some(Arc::new(
            OidcClient::new(OidcConfig {
                issuer: config.oidc_issuer.clone(),
                client_id: config.oidc_client_id.clone(),
                client_secret: (!config.oidc_client_secret.is_empty())
                    .then(|| Zeroizing::new(std::mem::take(&mut config.oidc_client_secret))),
                redirect_url: config.oidc_redirect_url.clone(),
                ca: config.oidc_ca.clone(),
            })
            .map_err(anyhow::Error::msg)?,
        ))
    };
    let leases = PoolAdapter::with_ipv6(pool.clone(), ipv6);
    let rate_limits = RateLimiters::with_metrics(metrics.clone());
    rate_limits.set_node_egress_mbps(config.max_egress_mbps);
    let packet_router = RouterAdapter::with_switching(
        router.clone(),
        leases.clone(),
        rate_limits.clone(),
        SwitchConfig {
            client_to_client: config.client_to_client,
            peer_to_peer: config.peer_to_peer,
            always_reachable: [
                Some(IpAddr::V4(pool.gateway())),
                config.dns_address()?.map(IpAddr::V4),
                ipv6.map(|ipv6| IpAddr::V6(ipv6.gateway())),
            ]
            .into_iter()
            .flatten()
            .collect(),
            exits: exit_rules.clone(),
            names: Some(registry.clone()),
            subnet_registry: Some(registry.clone()),
        },
    );
    if config.peer_to_peer {
        let router = packet_router.clone();
        metrics.register(Box::new(move |output| {
            porta_server_rust::ops::metrics::metric(
                output,
                "porta_direct_path_devices",
                "gauge",
                "Connected devices published for direct paths (--peer-to-peer).",
                router.published_peers(),
            );
        }));
    }
    let resolver = if config.dns_resolver {
        Some(Resolver::new(
            ResolverConfig {
                listen: pool.gateway(),
                upstreams: config.resolver_upstreams()?,
                china_upstreams: config.resolver_china_upstreams()?,
                china_ecs: config.bypass_china || !config.dns_china_upstreams.is_empty(),
                forwards: config.resolver_forwards()?,
                blocklist: config.dns_blocklist.clone(),
            },
            packet_router.clone(),
            metrics.clone(),
        )?)
    } else {
        None
    };
    {
        let configured_max_tunnels = config.max_tunnels.unwrap_or(0);
        let configured_max_monthly_bytes = config.max_monthly_bytes.unwrap_or(0);
        let usage_for_metrics = usage.clone();
        let rate_limits_for_metrics = rate_limits.clone();
        metrics.register(Box::new(move |output| {
            porta_server_rust::ops::metrics::metric(
                output,
                "porta_max_tunnels",
                "gauge",
                "Configured --max-tunnels ceiling (0 when unlimited).",
                configured_max_tunnels,
            );
            porta_server_rust::ops::metrics::metric(
                output,
                "porta_node_monthly_transfer_bytes",
                "gauge",
                "Node-wide IP bytes transferred (upload + download) during the current UTC calendar month.",
                usage_for_metrics.monthly_transfer_bytes(),
            );
            porta_server_rust::ops::metrics::metric(
                output,
                "porta_node_monthly_limit_bytes",
                "gauge",
                "Configured --max-monthly-bytes ceiling (0 when unlimited).",
                configured_max_monthly_bytes,
            );
            porta_server_rust::ops::metrics::metric(
                output,
                "porta_node_egress_limit_bps",
                "gauge",
                "Configured --max-egress-mbps node-wide egress ceiling in bits per second (0 when unlimited).",
                rate_limits_for_metrics.node_egress_limit_bps(),
            );
            porta_server_rust::ops::metrics::metric(
                output,
                "porta_node_egress_shaped_packets_total",
                "counter",
                "Packets dropped by the node-wide --max-egress-mbps bandwidth shaper.",
                rate_limits_for_metrics.node_shaped_packets(),
            );
        }));
    }
    let tunnel_shutdown = tokio_util::sync::CancellationToken::new();
    let services = Arc::new(Services {
        shutdown: tunnel_shutdown.clone(),
        authenticator: NativeAuthenticator::with_federation(
            registry.clone(),
            abuse.clone(),
            usage.clone(),
            config
                .min_client_version
                .as_deref()
                .and_then(porta_server_rust::transport::session::parse_version),
            federation_client.clone(),
            config.federation_proxy_enrollment,
        ),
        leases: leases.clone(),
        router: packet_router,
        usage: UsageAdapter::with_audit(usage.clone(), Some(audit.clone())),
        metrics: metrics.clone(),
        capacity: {
            let usage_for_capacity = usage.clone();
            config
                .max_tunnels
                .map_or_else(TunnelCapacity::unlimited, TunnelCapacity::limited)
                .with_monthly_limit(
                    config.max_monthly_bytes,
                    Arc::new(move || usage_for_capacity.monthly_transfer_bytes()),
                )
        },
        routing: TunnelRouting {
            // Split tunnels also route the client pool so that peers and
            // their subnets stay reachable.
            routes: if config.routes.is_empty() {
                Vec::new()
            } else {
                let mut routes = config.routes.clone();
                let pool = ipnet::IpNet::V4(config.pool.trunc());
                if !routes.contains(&pool) {
                    routes.push(pool);
                }
                routes
            },
            exclude_routes: config.exclude_routes.clone(),
            dns_domains: config.dns_domains.clone(),
            subnets: Vec::new(),
            ipv6: false,
        },
    });
    let camouflage_stealth = config.landing_page
        && config
            .camouflage_upstream
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty());
    let dns = config.dns_address()?;
    let transport: Arc<dyn Handler> = Arc::new(Http2Handler::new(
        services.clone(),
        Http2Config {
            mtu: config.mtu,
            dns,
            ws_path: config.ws_path.clone(),
            camouflage_stealth,
            ..Http2Config::default()
        },
    )?);
    let public_address = config.listen_address()?;
    let readiness = system_readiness(SystemReadinessConfig {
        interface: config.interface.clone(),
        gateway: pool.gateway(),
        pool: pool.network(),
        mtu: u32::from(config.mtu),
        egress_interface: (!config.egress_interface.is_empty())
            .then(|| config.egress_interface.clone()),
        require_nat: config.readiness_require_nat,
        require_input_guard: !config.behind_proxy,
        public_port: if config.behind_proxy {
            0
        } else {
            public_address.port()
        },
        timeout: config.readiness_timeout,
        egress_url: (!config.readiness_egress_url.is_empty())
            .then(|| config.readiness_egress_url.clone()),
        dns_name: (!config.readiness_dns_name.is_empty())
            .then(|| config.readiness_dns_name.clone()),
        dns_address: config.dns_address()?.map(IpAddr::V4),
        upstream: relays
            .iter()
            .find(|relay| relay.name().is_none())
            .map(|relay| relay.readiness()),
        exits: relays
            .iter()
            .filter_map(|relay| Some((relay.name()?.to_owned(), relay.readiness())))
            .collect(),
        ipv6: ipv6.map(|ipv6| (ipv6.gateway(), ipv6.prefix())),
        ipv6_routed: config.ipv6_routed,
        replica: registry.is_replica().then(|| {
            let replica_registry = registry.clone();
            ReplicaReadiness {
                status: Arc::new(move || {
                    if replica_registry.is_ready() {
                        Ok(())
                    } else {
                        Err("waiting for initial account sync from primary gateway".to_owned())
                    }
                }),
            }
        }),
    })?;
    let metrics_token = Zeroizing::new(std::mem::take(&mut config.metrics_token));
    let operations: Arc<dyn Handler> = Arc::new(OperationsHandler::new(
        readiness,
        metrics.clone(),
        metrics_token.as_bytes().to_vec(),
        None,
    ));
    drop(metrics_token);
    let web_registry: Arc<dyn WebClientRegistry> = WebRegistryAdapter::with_network(
        registry.clone(),
        usage.clone(),
        GatewayNetwork {
            exits: config.exit_names(),
            reserved: vec![config.pool.trunc()],
        },
    );
    let drain = Drain::new();
    let enforcer = Arc::new(AccountPolicyEnforcer::new(
        registry.clone(),
        usage.clone(),
        rate_limits,
    ));
    let android_attestation = Arc::new(AndroidVerifier::new());
    android_attestation.require_revocation_list();
    let crl_cache_path = registry
        .path()
        .parent()
        .map(|parent| parent.join("android-revocations.json"));
    if let Some(path) = &crl_cache_path {
        if android_attestation.load_cached_revocations(path) {
            tracing::info!(
                path = %path.display(),
                "restored cached Android attestation revocation list"
            );
            let revoked = android_attestation.revoked_serials_snapshot();
            let _ = registry.revoke_hardware_serials(&revoked).await;
        }
    }
    {
        // Google's revocation list changes rarely; refresh it daily (or retry
        // every 30s on cold boot until loaded) and keep the last good copy.
        let verifier = android_attestation.clone();
        let crl_cache_path = crl_cache_path.clone();
        let revocation_registry = registry.clone();
        let shutdown = drain.cancellation();
        tokio::spawn(async move {
            let Ok(http) = reqwest::Client::builder()
                .timeout(Duration::from_secs(30))
                .build()
            else {
                return;
            };
            loop {
                match verifier.refresh_revocations(&http).await {
                    Ok(count) => {
                        if let Some(path) = &crl_cache_path {
                            let _ = verifier.save_cached_revocations(path);
                        }
                        let revoked = verifier.revoked_serials_snapshot();
                        match revocation_registry.revoke_hardware_serials(&revoked).await {
                            Ok(revoked_devices) if revoked_devices > 0 => {
                                tracing::warn!(
                                    revoked_devices,
                                    "invalidated previously attested Android devices matching revocation list"
                                );
                            }
                            Ok(_) => {}
                            Err(error) => {
                                tracing::warn!(%error, "could not apply Android revocation list to enrolled devices");
                            }
                        }
                        tracing::info!(
                            revoked = count,
                            "loaded the Android attestation revocation list"
                        );
                    }
                    Err(error) => {
                        tracing::warn!(%error, "could not load the Android attestation revocation list")
                    }
                }
                let wait = if verifier.has_loaded_revocations() {
                    Duration::from_secs(24 * 60 * 60)
                } else {
                    Duration::from_secs(30)
                };
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = tokio::time::sleep(wait) => {}
                }
            }
        });
    }
    let portal_federation_proxy = federation_proxy_client.clone();
    let mut attestation = AttestationService::new(registry.clone(), android_attestation)
        .with_federation_proxy(federation_proxy_client)
        .with_abuse_guard(Some(abuse.clone()))
        .with_camouflage(camouflage_stealth);
    if let Some(directory) = &config.tpm_ca_dir {
        let tpm = TpmVerifier::from_directory(directory)
            .with_context(|| format!("read the TPM vendor CAs in {}", directory.display()))?;
        if tpm.root_count() == 0 {
            anyhow::bail!(
                "{} has no TPM vendor root certificates",
                directory.display()
            );
        }
        tracing::info!(roots = tpm.root_count(), "TPM device keys are verified");
        attestation = attestation.with_tpm(Arc::new(tpm));
    }
    let attestation = Arc::new(attestation);

    let downloads = config
        .client_downloads
        .as_ref()
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_default();
    let trust_proxy_headers = config.behind_proxy
        || config.trust_proxy_headers
        || !config.parsed_trusted_proxies.is_empty();
    let trusted_proxies = config.parsed_trusted_proxies.clone();
    let admin_token = Zeroizing::new(std::mem::take(&mut config.admin_token));
    let mut portal = Portal::new(
        web_registry.clone(),
        admin_token.to_string(),
        downloads,
        trust_proxy_headers,
    )
    .map_err(anyhow::Error::msg)?;
    let tls_expiry_slot: Arc<
        std::sync::OnceLock<Arc<porta_server_rust::ops::tls::CertificateExpiry>>,
    > = Arc::new(std::sync::OnceLock::new());
    let ops_context = {
        let slot = tls_expiry_slot.clone();
        OpsContext {
            metrics: Some(metrics.clone()),
            analytics: Some(analytics.clone()),
            abuse: Some(abuse.clone()),
            tls_days_remaining: Some(Arc::new(move || {
                let not_after = slot.get()?.not_after()?;
                let now = time::OffsetDateTime::now_utc().unix_timestamp();
                Some((not_after - now) / 86_400)
            })),
            alert_webhook_configured: alert_dispatcher.is_some(),
        }
    };
    portal.set_trusted_proxies(trusted_proxies.clone());
    portal.set_abuse_guard(Some(abuse.clone()));
    portal.set_metrics(Some(metrics.clone()));
    portal.set_gateway_status(gateway_status.clone());
    portal.set_identity(Some(admins.clone()), Some(audit.clone()), oidc);
    portal.set_ops(ops_context.clone());
    portal.set_alerts(alert_dispatcher.clone());
    portal.set_federation_proxy(portal_federation_proxy);
    portal.set_download_base_url(config.download_base_url.clone());
    let self_origin = config.public_origin.clone().or_else(|| {
        let inferred_domain = config
            .acme_domain
            .clone()
            .or_else(|| {
                config
                    .tls_sni
                    .iter()
                    .find(|sni| !sni.starts_with("*."))
                    .cloned()
            })
            .or_else(|| {
                config
                    .tls_cert
                    .as_deref()
                    .and_then(porta_server_rust::ops::tls::first_certificate_host)
            });
        inferred_domain.map(|domain| {
            if config.behind_proxy || public_address.port() == 443 {
                format!("https://{domain}")
            } else {
                format!("https://{domain}:{}", public_address.port())
            }
        })
    });
    let requires_upstream = config.has_default_upstream() && !config.local_exit;
    if let (Some(fed_client), Some(origin)) = (&federation_client, self_origin.clone()) {
        let capacity_for_replica = services.capacity.clone();
        let metrics_for_replica = metrics.clone();
        let registry_for_replica = registry.clone();
        fed_client.set_telemetry(Arc::new(move || {
            Some(porta_server_rust::ops::federation::ReplicaNodeTelemetry {
                origin: origin.clone(),
                active_tunnels: capacity_for_replica.active_tunnels(),
                max_tunnels: capacity_for_replica.max_tunnels(),
                monthly_bytes: capacity_for_replica.monthly_transfer_bytes(),
                max_monthly_bytes: capacity_for_replica.max_monthly_bytes(),
                healthy: (!requires_upstream || metrics_for_replica.is_upstream_connected())
                    && registry_for_replica.is_ready(),
            })
        }));
    }
    let federation_hub = if config.federation_primary.is_none() && !federation_token.is_empty() {
        let hub = Arc::new(
            FederationHub::new(federation_token.clone(), registry.clone())
                .with_enforcer(enforcer.clone())
                .with_attestation(attestation.clone()),
        );
        let hub_for_metrics = hub.clone();
        metrics.register(Box::new(move |output| {
            porta_server_rust::ops::metrics::metric(
                output,
                "porta_federation_replicas_total",
                "gauge",
                "Number of federated replica gateways that have reported live telemetry.",
                hub_for_metrics.tracked_replica_count(),
            );
            porta_server_rust::ops::metrics::metric(
                output,
                "porta_federation_replicas_stale",
                "gauge",
                "Number of federated replica gateways that are unhealthy or missed >90s of telemetry pushes.",
                hub_for_metrics.stale_replica_count(),
            );
        }));
        let _ = federation_hub_slot.set(hub.clone());
        portal.set_federation_hub(Some(hub.clone()));
        Some(hub)
    } else {
        None
    };

    if let Some(fed_client) = &federation_client {
        portal.set_mirrored_manifest(
            Some(fed_client.mirrored_manifest()),
            config.manifest_path.clone(),
        );
    }
    let mut profile_excludes: Vec<String> = config
        .profile_exclude_routes
        .iter()
        .map(ToString::to_string)
        .collect();
    if config.routes.is_empty() {
        for cidr in &config.exclude_routes {
            if profile_excludes.len() >= porta_wire::profile::MAX_PROFILE_EXCLUDES {
                break;
            }
            let formatted = cidr.to_string();
            if !profile_excludes.contains(&formatted) {
                profile_excludes.push(formatted);
            }
        }
    }
    portal.set_profile_options(PortalProfileOptions {
        backup_servers: config.profile_backup_servers.clone(),
        transport: config.profile_transport.clone(),
        doh_urls: config.profile_doh.clone(),
        relays: config.profile_relays.clone(),
        manifest_only: config.profile_manifest_only,
        inline_manifest: config.profile_inline_manifest,
        bypass_china: config.profile_bypass_china || config.bypass_china,
        exclude_routes: profile_excludes,
        ws_path: config.profile_ws_path.clone().or_else(|| {
            (config.ws_path != porta_wire::ws::WS_TUNNEL_PATH).then(|| config.ws_path.clone())
        }),
        tls_sni: config.profile_tls_sni.clone(),
        thumbprint: config.profile_thumbprint.clone(),
        evasion: {
            let mut evasion = config
                .profile_evasion
                .as_deref()
                .and_then(|preset| porta_wire::evasion::EvasionConfig::from_preset(preset).ok())
                .unwrap_or_default();
            if let Some(raw_ech) = config.profile_tls_ech.as_deref() {
                if let Ok(mode) = raw_ech.parse::<porta_wire::evasion::TlsEchMode>() {
                    evasion.tls_ech = mode;
                }
            }
            evasion
        },
        ech_config: config.profile_ech_config.clone(),
    });
    if let Some(key_path) = &config.manifest_signing_key {
        let raw_key = std::fs::read_to_string(key_path)
            .with_context(|| format!("read --manifest-signing-key {}", key_path.display()))?;
        let signing_key = porta_wire::manifest::parse_signing_key(&raw_key)
            .context("parse --manifest-signing-key")?;
        let mut extra_signing_keys = Vec::with_capacity(config.manifest_extra_signing_keys.len());
        for extra_path in &config.manifest_extra_signing_keys {
            let extra_raw = std::fs::read_to_string(extra_path).with_context(|| {
                format!("read --manifest-extra-signing-key {}", extra_path.display())
            })?;
            extra_signing_keys.push(
                porta_wire::manifest::parse_signing_key(&extra_raw)
                    .context("parse --manifest-extra-signing-key")?,
            );
        }
        let gateways = config
            .manifest_gateways
            .iter()
            .map(|spec| porta_server_rust::config::parse_manifest_gateway_spec(spec))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(anyhow::Error::msg)?;
        let secret = (!config.manifest_secret.is_empty())
            .then(|| Zeroizing::new(std::mem::take(&mut config.manifest_secret)));
        let capacity_for_manifest = services.capacity.clone();
        let metrics_for_manifest = metrics.clone();
        let registry_for_manifest = registry.clone();
        let mut publisher = ManifestPublisher::new(
            signing_key,
            secret,
            gateways,
            config.manifest_bootstrap_urls.clone(),
            config.manifest_doh_urls.clone(),
            config.manifest_ttl,
        )
        .and_then(|pub_init| pub_init.with_extra_signing_keys(extra_signing_keys))
        .map_err(anyhow::Error::msg)?
        .with_manifest_path(config.manifest_path.clone())
        .with_default_ws_path(config.ws_path.clone())
        .with_export_path(config.manifest_export_path.clone())
        .with_local_load(
            self_origin,
            Arc::new(move || LocalNodeLoad {
                active_tunnels: capacity_for_manifest.active_tunnels(),
                max_tunnels: capacity_for_manifest.max_tunnels(),
                monthly_bytes: capacity_for_manifest.monthly_transfer_bytes(),
                max_monthly_bytes: capacity_for_manifest.max_monthly_bytes(),
                healthy: (!requires_upstream || metrics_for_manifest.is_upstream_connected())
                    && registry_for_manifest.is_ready(),
            }),
        );
        if let Some(hub) = &federation_hub {
            let hub_for_manifest = hub.clone();
            publisher = publisher.with_peer_loads(Arc::new(move || hub_for_manifest.peer_loads()));
        }
        let publisher = Arc::new(publisher);
        if let Some(hub) = &federation_hub {
            hub.set_manifest(Some(publisher.clone()));
        }
        if publisher.export_path().is_some() {
            let now_init = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(1);
            if let Err(error) = publisher.export_now(now_init) {
                tracing::warn!(%error, "initial --manifest-export-path write failed");
            }
            let export_pub = publisher.clone();
            let export_shutdown = drain.cancellation();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = export_shutdown.cancelled() => return,
                        _ = tokio::time::sleep(Duration::from_secs(30)) => {}
                    }
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(1);
                    if let Err(error) = export_pub.export_now(now) {
                        tracing::debug!(%error, "periodic --manifest-export-path refresh skipped");
                    }
                }
            });
        }
        portal.set_manifest(Some(publisher));
    }
    if let Some(path) = config.sso_users.clone() {
        let users = SsoUsers::open(&path)
            .with_context(|| format!("open the single sign-on users at {}", path.display()))?;
        portal
            .set_user_sign_in(Some(UserSignIn {
                users: Arc::new(users),
                domains: config.sso_user_domains.clone(),
                max_devices: config.sso_max_devices,
            }))
            .map_err(anyhow::Error::msg)?;
    }
    let camouflage = config
        .camouflage_upstream
        .as_deref()
        .map(porta_server_rust::web::landing::CamouflageProxy::new)
        .transpose()
        .map_err(anyhow::Error::msg)?;
    portal.set_camouflage(config.landing_page && camouflage.is_some());
    portal.set_public_portal_disabled(config.disable_public_portal);
    let portal = Arc::new(portal);
    let landing = Arc::new(
        match &config.landing_template_dir {
            Some(directory) => LandingSite::with_templates(
                config.landing_page,
                load_landing_template_set(directory).map_err(anyhow::Error::msg)?,
            ),
            None => LandingSite::new(config.landing_page),
        }
        .with_camouflage(camouflage)
        .with_public_portal_disabled(config.disable_public_portal),
    );
    let proxy = if config.disable_forward_proxy {
        None
    } else {
        let mut proxy = ForwardProxy::with_components(
            RegistryProxyAuthorizer::new(registry.clone()),
            Arc::new(PublicConnector::default()),
            ProxyUsageAdapter::new(usage.clone()),
            DEFAULT_MAX_CONNECTIONS,
        );
        proxy.set_camouflage(config.landing_page);
        proxy.set_authentication_limiter(Some(AbuseLimiter::new(abuse)));
        Some(Arc::new(proxy))
    };
    let http3 = Arc::new(
        Http3Server::new(
            services,
            portal.clone(),
            landing.clone(),
            Http3Config {
                mtu: config.mtu,
                dns,
                auto_mtu: config.auto_mtu,
                ..Http3Config::default()
            },
        )?
        .with_trusted_proxies(trusted_proxies.clone())
        .with_attestation(attestation.clone()),
    );
    let public_handler: Arc<dyn Handler> = Arc::new(
        PublicHttpHandler::new(
            proxy,
            portal,
            landing,
            transport,
            trust_proxy_headers,
            drain.cancellation(),
        )
        .with_metrics(metrics.clone())
        .with_ws_path(config.ws_path.clone())
        .with_trusted_proxies(trusted_proxies.clone())
        .with_attestation(attestation),
    );
    let admin_handler: Arc<dyn Handler> = Arc::new(
        AdminHttpHandler::new(
            Arc::new(
                AdminService::new(web_registry, admin_token.as_bytes().to_vec())
                    .with_gateway_status(gateway_status)
                    .with_identity(Some(admins), Some(audit))
                    .with_ops(ops_context),
            ),
            operations,
        )
        .with_metrics(metrics.clone()),
    );
    drop(admin_token);
    let connections = TaskTracker::new();
    let router_shutdown = tokio_util::sync::CancellationToken::new();
    let router_cancellation = router_shutdown.clone();
    let mut router_task = tokio::spawn({
        let router = router.clone();
        async move {
            router
                .run(&router_cancellation)
                .await
                .map_err(anyhow::Error::from)
        }
    });
    let usage_shutdown = tokio_util::sync::CancellationToken::new();
    let usage_cancellation = usage_shutdown.clone();
    let mut usage_task = tokio::spawn({
        let usage = usage.clone();
        async move {
            usage
                .run(usage_cancellation, Duration::from_secs(30))
                .await
                .map_err(anyhow::Error::from)
        }
    });
    let policy_shutdown = tokio_util::sync::CancellationToken::new();
    let policy_task = tokio::spawn({
        let enforcer = enforcer.clone();
        let cancellation = policy_shutdown.clone();
        async move { enforcer.run(cancellation).await }
    });
    let upstream_shutdown = tokio_util::sync::CancellationToken::new();
    let mut upstream_task = (!relays.is_empty()).then(|| {
        let cancellation = upstream_shutdown.clone();
        tokio::spawn(async move {
            futures_util::future::try_join_all(
                relays
                    .into_iter()
                    .map(|relay| relay.run(cancellation.clone())),
            )
            .await
            .map(|_| ())
        })
    });
    let exit_shutdown = tokio_util::sync::CancellationToken::new();
    let exit_task = exit_rules.map(|rules| tokio::spawn(rules.run(exit_shutdown.clone())));
    let federation_shutdown = tokio_util::sync::CancellationToken::new();
    let federation_task =
        federation_sync.map(|sync| tokio::spawn(sync.run(federation_shutdown.clone())));
    let resolver_shutdown = tokio_util::sync::CancellationToken::new();
    let mut resolver_task = match resolver {
        Some(resolver) => {
            let listeners = resolver.bind()?;
            Some(tokio::spawn(
                resolver.run(listeners, resolver_shutdown.clone()),
            ))
        }
        None => None,
    };
    let admission =
        Arc::new(ConnectionAdmission::new(metrics.clone()).with_trusted_proxies(trusted_proxies));
    let retry = Arc::new(RetryController::new(admission.as_ref(), metrics.clone()));
    let mut acme_manager = None;
    let mut tls_reload_task = None;
    let (tls, quinn_tls) = if config.behind_proxy {
        (None, None)
    } else if let (Some(certificate), Some(private_key)) = (&config.tls_cert, &config.tls_key) {
        let resolver = StaticCertificateResolver::open_for_gateway(
            certificate,
            private_key,
            config.tls_sni.clone(),
            config.allow_any_sni,
        )?;
        resolver.expiry().export(&metrics);
        let _ = tls_expiry_slot.set(resolver.expiry());
        tls_reload_task = Some(resolver.spawn_reload(Duration::from_secs(1), drain.cancellation()));
        let quinn = resolver.quinn_server_config()?;
        (
            Some(TlsAcceptor::from(Arc::new(
                resolver.server_config(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
            ))),
            Some(quinn),
        )
    } else {
        let manager = AutomaticCertificateManager::start(
            AutomaticCertificateConfig {
                domain: config
                    .acme_domain
                    .clone()
                    .expect("validated ACME mode has a domain"),
                email: config.acme_email.clone(),
                cache_directory: config.acme_cache.clone(),
                http_listen: config.acme_http_listen.clone(),
                https_port: public_address.port(),
            },
            drain.cancellation(),
        )
        .await?;
        manager.expiry().export(&metrics);
        let _ = tls_expiry_slot.set(manager.expiry());
        let acceptor = TlsAcceptor::from(manager.tcp_server_config());
        let quinn = manager.quinn_server_config();
        acme_manager = Some(manager);
        (Some(acceptor), Some(quinn))
    };

    if let Some(dispatcher) = alert_dispatcher.clone() {
        let cert_slot = tls_expiry_slot.clone();
        let usage_watch = usage.clone();
        let metrics_watch = metrics.clone();
        let hub_slot = federation_hub_slot.clone();
        let max_monthly = config.max_monthly_bytes;
        let has_upstream = config.has_default_upstream();
        let cancel = drain.cancellation();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(300));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = ticker.tick() => {
                        if let Some(not_after) = cert_slot.get().and_then(|e| e.not_after()) {
                            let days = (not_after - time::OffsetDateTime::now_utc().unix_timestamp()) / 86_400;
                            if days <= 7 {
                                let sev = if days <= 3 { AlertSeverity::Critical } else { AlertSeverity::Warning };
                                dispatcher.notify(
                                    "tls-expiry",
                                    Duration::from_secs(6 * 3600),
                                    sev,
                                    "ops.tls_expiry",
                                    "TLS certificate expiring soon",
                                    format!("Gateway TLS certificate expires in {days} day(s)."),
                                    serde_json::json!({ "days_remaining": days }),
                                );
                            }
                        }
                        if let Some(limit) = max_monthly.filter(|&v| v > 0) {
                            let used = usage_watch.monthly_transfer_bytes();
                            let pct = (used.saturating_mul(100)) / limit;
                            if pct >= 85 {
                                let sev = if pct >= 100 { AlertSeverity::Critical } else { AlertSeverity::Warning };
                                dispatcher.notify(
                                    "monthly-bandwidth",
                                    Duration::from_secs(6 * 3600),
                                    sev,
                                    "ops.monthly_bandwidth",
                                    format!("Monthly bandwidth at {pct}%"),
                                    format!("Node transferred {used} / {limit} bytes this UTC month."),
                                    serde_json::json!({ "used_bytes": used, "limit_bytes": limit, "percent": pct }),
                                );
                            }
                        }
                        if let Some(hub) = hub_slot.get() {
                            let stale = hub.stale_replica_count();
                            if stale > 0 {
                                dispatcher.notify(
                                    "federation-stale",
                                    Duration::from_secs(15 * 60),
                                    AlertSeverity::Warning,
                                    "ops.federation_stale",
                                    format!("{stale} federated replica(s) stale"),
                                    "One or more federated replicas missed live telemetry or reported unhealthy.",
                                    serde_json::json!({ "stale_replicas": stale }),
                                );
                            }
                        }
                        if has_upstream && !metrics_watch.is_upstream_connected() {
                            dispatcher.notify(
                                "upstream-down",
                                Duration::from_secs(10 * 60),
                                AlertSeverity::Critical,
                                "ops.upstream_disconnected",
                                "Cascade relay upstream disconnected",
                                "Next-hop relay tunnel is currently down; relayed client traffic is paused.",
                                serde_json::Value::Null,
                            );
                        }
                    }
                }
            }
        });
    }

    // Periodically fold lock-free packet byte counters into rolling hourly/daily analytics buckets.
    {
        let analytics_tick = analytics.clone();
        let metrics_tick = metrics.clone();
        let cancel = drain.cancellation();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(10));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = ticker.tick() => analytics_tick.sync_from_metrics(&metrics_tick),
                }
            }
        });
    }

    let public_listener = listen_tcp(public_address)?;
    let mut public = tokio::spawn(serve_tcp(
        public_listener,
        tls,
        public_handler,
        ServeOptions {
            admission: Some(admission.clone()),
            drain: drain.clone(),
            connections: connections.clone(),
            initial_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(90),
        },
    ));
    let mut http3_task = if let Some(server_config) = quinn_tls {
        let socket = listen_udp(public_address)?;
        let endpoint = quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_config),
            socket,
            Arc::new(quinn::TokioRuntime),
        )?;
        Some(tokio::spawn(serve_quinn(
            endpoint,
            http3,
            admission,
            retry,
            drain.cancellation(),
        )))
    } else {
        None
    };
    let mut admin = if let Some(address) = config.admin_address()? {
        let listener = listen_tcp(address)?;
        Some(tokio::spawn(serve_tcp(
            listener,
            None,
            admin_handler,
            ServeOptions {
                admission: None,
                drain: drain.clone(),
                connections: connections.clone(),
                initial_timeout: Duration::from_secs(5),
                idle_timeout: Duration::from_secs(30),
            },
        )))
    } else {
        None
    };

    let mut public_completed = false;
    let mut admin_completed = false;
    let mut http3_completed = false;
    let mut router_completed = false;
    let mut usage_completed = false;
    let mut upstream_completed = false;
    #[cfg(unix)]
    porta_server_rust::ops::handoff::release_unclaimed();
    let mut stop = Stop::Exit;
    let mut run_error = tokio::select! {
        signal = shutdown_signal() => match signal {
            Ok(next) => {
                stop = next;
                if matches!(stop, Stop::Restart) {
                    porta_server_rust::ops::shutdown::mark_restarting();
                    tracing::info!("restarting in place; clients reconnect to the new process");
                }
                None
            }
            Err(error) => Some(error),
        },
        result = &mut public => {
            public_completed = true;
            task_error(result)
        },
        result = async {
            match admin.as_mut() {
                Some(task) => task.await,
                None => std::future::pending::<Result<Result<()>, tokio::task::JoinError>>().await,
            }
        } => {
            admin_completed = true;
            task_error(result)
        },
        result = async {
            match http3_task.as_mut() {
                Some(task) => task.await,
                None => std::future::pending::<Result<Result<()>, tokio::task::JoinError>>().await,
            }
        } => {
            http3_completed = true;
            task_error(result)
        },
        result = &mut router_task => {
            router_completed = true;
            task_error(result)
        },
        result = &mut usage_task => {
            usage_completed = true;
            task_error(result)
        },
        result = async {
            match upstream_task.as_mut() {
                Some(task) => task.await,
                None => std::future::pending::<Result<Result<()>, tokio::task::JoinError>>().await,
            }
        } => {
            upstream_completed = true;
            task_error(result)
        },
    };
    drain.stop();
    tunnel_shutdown.cancel();
    connections.close();
    if !drain.wait(Duration::from_secs(10)).await {
        tracing::warn!(
            active = drain.active(),
            "handlers still active during shutdown"
        );
    }
    if tokio::time::timeout(Duration::from_secs(10), connections.wait())
        .await
        .is_err()
    {
        tracing::warn!("public connections still active during shutdown");
    }
    if !public_completed {
        let error = task_error(public.await);
        if run_error.is_none() {
            run_error = error;
        }
    }
    if let Some(admin) = admin {
        if !admin_completed {
            let error = task_error(admin.await);
            if run_error.is_none() {
                run_error = error;
            }
        }
    }
    if let Some(http3) = http3_task {
        if !http3_completed {
            match tokio::time::timeout(Duration::from_secs(5), http3).await {
                Ok(joined) => {
                    let error = task_error(joined);
                    if run_error.is_none() {
                        run_error = error;
                    }
                }
                Err(_) => {
                    tracing::warn!(
                        "HTTP/3 listener still draining after 5s; proceeding to persist state"
                    );
                }
            }
        }
    }
    if let Err(error) = registry.close().await {
        if run_error.is_none() {
            run_error = Some(error.into());
        }
    }
    policy_shutdown.cancel();
    if let Err(error) = policy_task.await {
        if run_error.is_none() {
            run_error = Some(error.into());
        }
    }
    resolver_shutdown.cancel();
    if let Some(task) = resolver_task.take() {
        let error = task_error(task.await);
        if run_error.is_none() {
            run_error = error;
        }
    }
    exit_shutdown.cancel();
    if let Some(task) = exit_task {
        let error = task_error(task.await);
        if run_error.is_none() {
            run_error = error;
        }
    }
    upstream_shutdown.cancel();
    if let Some(task) = upstream_task {
        if !upstream_completed {
            let error = task_error(task.await);
            if run_error.is_none() {
                run_error = error;
            }
        }
    }
    router_shutdown.cancel();
    if !router_completed {
        let error = task_error(router_task.await);
        if run_error.is_none() {
            run_error = error;
        }
    }
    usage_shutdown.cancel();
    if !usage_completed {
        let error = task_error(usage_task.await);
        if run_error.is_none() {
            run_error = error;
        }
    }
    if let Err(error) = usage.flush() {
        if run_error.is_none() {
            run_error = Some(error.into());
        }
    }
    federation_shutdown.cancel();
    if let Some(task) = federation_task {
        let error = task_error(task.await);
        if run_error.is_none() {
            run_error = error;
        }
    }
    if let Some(task) = tls_reload_task {
        let error = task.await.err().map(anyhow::Error::from);
        if run_error.is_none() {
            run_error = error;
        }
    }
    if let Some(manager) = acme_manager {
        let error = manager.shutdown().await.err();
        if run_error.is_none() {
            run_error = error;
        }
    }
    match run_error {
        Some(error) => Err(error),
        None => Ok(stop),
    }
}

fn task_error(
    result: std::result::Result<Result<()>, tokio::task::JoinError>,
) -> Option<anyhow::Error> {
    match result {
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(error),
        Err(error) => Some(error.into()),
    }
}

#[cfg(target_os = "linux")]
mod upstream {
    use super::*;
    use porta_client::tunnel::Transport;
    use porta_server_rust::config::UpstreamTransport;
    use porta_server_rust::upstream::{Upstream, UpstreamConfig, UpstreamTarget};
    use tokio_util::sync::CancellationToken;

    /// A next-hop tunnel: the default upstream (no name) or a named exit.
    pub struct Relay {
        name: Option<String>,
        upstream: Arc<Upstream>,
    }

    /// Opens the default upstream, if any, followed by every named exit.
    pub fn open(config: &mut Config, metrics: &Arc<Metrics>) -> Result<Vec<Relay>> {
        let map_transport = |mode: UpstreamTransport| match mode {
            UpstreamTransport::Auto => Transport::Auto,
            UpstreamTransport::PreferH2 => Transport::PreferHttp2,
            UpstreamTransport::H3 => Transport::Http3,
            UpstreamTransport::H2 => Transport::Http2,
            UpstreamTransport::Ws => Transport::WebSocket,
        };
        let default_transport = map_transport(config.upstream_transport);
        let identity_path = config.upstream_identity.clone();
        let default_thumbprint =
            (!config.upstream_thumbprint.is_empty()).then(|| config.upstream_thumbprint.clone());
        let default_tls_sni = config.upstream_tls_sni.clone();
        let default_ws_path = config.upstream_ws_path.clone();
        let doh_urls = config.parsed_upstream_doh.clone();
        #[allow(clippy::too_many_arguments)]
        let build = |url: Option<String>,
                     token: String,
                     transport: Transport,
                     dial_address: Option<std::net::SocketAddr>,
                     tls_sni: Option<String>,
                     ws_path: Option<String>,
                     thumbprint: Option<String>,
                     backups: Vec<UpstreamTarget>,
                     manifest_urls: Vec<String>,
                     manifest_key: Option<String>,
                     manifest_secret: Option<Zeroizing<Vec<u8>>>,
                     interface: String,
                     local_address| UpstreamConfig {
            url,
            token: Zeroizing::new(token),
            transport,
            dial_address,
            tls_sni,
            ws_path,
            interface,
            local_address,
            identity_path: identity_path
                .clone()
                .expect("validated upstream configuration has an identity path"),
            ca_path: config.upstream_ca.clone(),
            thumbprint,
            backups,
            doh_urls: doh_urls.clone(),
            manifest_urls,
            manifest_key,
            manifest_secret,
        };
        let mut relays = Vec::new();
        if config.has_default_upstream() {
            let backups = config
                .parsed_upstream_backups
                .iter()
                .map(|spec| UpstreamTarget {
                    url: spec.url.clone(),
                    transport: spec.transport.map_or(default_transport, map_transport),
                    dial_address: spec.dial_address,
                    tls_sni: spec.tls_sni.clone().or_else(|| default_tls_sni.clone()),
                    ws_path: spec.ws_path.clone().or_else(|| default_ws_path.clone()),
                    thumbprint: spec
                        .thumbprint
                        .clone()
                        .or_else(|| default_thumbprint.clone()),
                })
                .collect();
            let manifest_secret = (!config.upstream_manifest_secret.is_empty()).then(|| {
                Zeroizing::new(std::mem::take(&mut config.upstream_manifest_secret).into_bytes())
            });
            let upstream = Upstream::open(
                build(
                    config.upstream.clone(),
                    std::mem::take(&mut config.upstream_token),
                    default_transport,
                    config.upstream_dial_address,
                    default_tls_sni.clone(),
                    default_ws_path.clone(),
                    default_thumbprint.clone(),
                    backups,
                    config.upstream_manifests.clone(),
                    config.upstream_manifest_key.clone(),
                    manifest_secret,
                    config.upstream_interface.clone(),
                    config.upstream_address,
                ),
                metrics.clone(),
            )?;
            relays.push(Relay {
                name: None,
                upstream: Arc::new(upstream),
            });
        }
        for exit in &mut config.exits {
            let exit_transport = exit.transport.map_or(default_transport, map_transport);
            let exit_thumbprint = exit
                .thumbprint
                .clone()
                .or_else(|| default_thumbprint.clone());
            let upstream = Upstream::open_named_exit(
                build(
                    Some(exit.url.clone()),
                    std::mem::take(&mut exit.token),
                    exit_transport,
                    exit.dial_address,
                    exit.tls_sni.clone(),
                    exit.ws_path.clone(),
                    exit_thumbprint,
                    Vec::new(),
                    Vec::new(),
                    None,
                    None,
                    exit.interface.clone(),
                    exit.address,
                ),
                metrics.clone(),
            )
            .with_context(|| format!("open exit {}", exit.name))?;
            relays.push(Relay {
                name: Some(exit.name.clone()),
                upstream: Arc::new(upstream),
            });
        }
        if let (Some(path), false) = (&config.upstream_ca, relays.is_empty()) {
            tracing::info!(ca = %path.display(), "next-hop gateways use a private CA");
        }
        Ok(relays)
    }

    pub fn gateway_status(relays: &[Relay]) -> GatewayStatusProvider {
        let relays = relays
            .iter()
            .map(|relay| {
                (
                    relay.name.clone().unwrap_or_default(),
                    relay.upstream.status(),
                    relay.upstream.url().to_owned(),
                    relay.upstream.interface().to_owned(),
                )
            })
            .collect::<Vec<_>>();
        Arc::new(move || {
            let upstreams = relays
                .iter()
                .map(|(name, status, url, interface)| {
                    let snapshot = status.snapshot();
                    UpstreamStatus {
                        name: name.clone(),
                        url: snapshot.url.unwrap_or_else(|| url.clone()),
                        interface: interface.clone(),
                        connected: snapshot.connected,
                        address: snapshot.address,
                        transport: snapshot.transport.map(str::to_owned),
                        error: snapshot.error,
                    }
                })
                .collect::<Vec<_>>();
            GatewayStatus {
                version: porta_server_rust::VERSION.trim().to_owned(),
                upstream: upstreams
                    .iter()
                    .find(|upstream| upstream.name.is_empty())
                    .cloned(),
                upstreams,
                ..GatewayStatus::default()
            }
        })
    }

    impl Relay {
        pub fn name(&self) -> Option<&str> {
            self.name.as_deref()
        }

        pub fn readiness(&self) -> UpstreamReadiness {
            let status = self.upstream.status();
            UpstreamReadiness {
                interface: self.upstream.interface().to_owned(),
                status: Arc::new(move || status.check()),
            }
        }

        pub async fn run(self, cancellation: CancellationToken) -> Result<()> {
            self.upstream.run(cancellation).await
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod upstream {
    use super::*;

    pub struct Relay;

    pub fn gateway_status(_relays: &[Relay]) -> GatewayStatusProvider {
        Arc::new(|| GatewayStatus {
            version: porta_server_rust::VERSION.trim().to_owned(),
            ..GatewayStatus::default()
        })
    }

    pub fn open(config: &mut Config, _metrics: &Arc<Metrics>) -> Result<Vec<Relay>> {
        if config.has_default_upstream() || !config.exits.is_empty() {
            anyhow::bail!("--upstream, --upstream-manifest, and --exit relaying require Linux");
        }
        Ok(Vec::new())
    }

    impl Relay {
        pub fn name(&self) -> Option<&str> {
            None
        }

        pub fn readiness(&self) -> UpstreamReadiness {
            unreachable!("non-Linux builds never create an upstream relay")
        }

        pub async fn run(self, _cancellation: tokio_util::sync::CancellationToken) -> Result<()> {
            Ok(())
        }
    }
}

#[cfg(unix)]
async fn shutdown_signal() -> Result<Stop> {
    use tokio::signal::unix::{signal, SignalKind};

    let mut terminate = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    Ok(tokio::select! {
        result = tokio::signal::ctrl_c() => {
            result?;
            Stop::Exit
        }
        _ = terminate.recv() => Stop::Exit,
        _ = hangup.recv() => Stop::Restart,
    })
}

#[cfg(not(unix))]
async fn shutdown_signal() -> Result<Stop> {
    tokio::signal::ctrl_c().await?;
    Ok(Stop::Exit)
}
