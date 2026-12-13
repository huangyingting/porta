//! Signing in to captive networks.
//!
//! Hotel and airport networks hold every connection until the user signs in
//! on a web page, which leak protection blocks. Clients detect this when the
//! gateway's TLS handshake fails while protection is active, and offer a
//! short pause: protection is lifted, the user signs in, and the tunnel
//! comes back once the gateway answers with its own certificate again, or
//! when the pause ends.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::ClientConfig as RustlsClientConfig;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::fingerprint::Browser;

/// How long protection stays lifted for network sign-in.
pub const SIGN_IN_PAUSE: Duration = Duration::from_secs(5 * 60);
const PROBE_INTERVAL: Duration = Duration::from_secs(5);
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// A gateway endpoint checked during a captive-network sign-in pause, along
/// with its pinned/CA TLS configuration, optional TLS `ClientHello` SNI, and
/// pinned clean-IP / BGP-relay dial addresses.
#[derive(Clone, Debug)]
pub struct ProbeTarget {
    pub url: String,
    pub tls: Arc<RustlsClientConfig>,
    pub tls_sni: Option<String>,
    pub dial_addresses: Vec<std::net::SocketAddr>,
    pub evasion: porta_wire::evasion::EvasionConfig,
    pub ech_config: Option<Vec<u8>>,
}

/// Profile inputs used to assemble captive-network sign-in probe targets,
/// including manifest-only profiles backed by a local `ManifestCache`.
pub struct SignInProfile<'a> {
    pub server_url: &'a str,
    pub backup_servers: &'a [String],
    pub relay: Option<&'a str>,
    pub relays: &'a [String],
    pub default_tls: &'a Arc<RustlsClientConfig>,
    pub ca_path: Option<&'a Path>,
    pub tls_sni: Option<&'a str>,
    pub evasion: porta_wire::evasion::EvasionConfig,
    pub ech_config: Option<&'a [u8]>,
    pub doh_urls: &'a [String],
    pub manifest_sources: &'a [String],
    pub manifest_key: &'a str,
    pub manifest_secret: &'a str,
    pub state_anchor: &'a Path,
}

fn same_target_origin(left: &str, right: &str) -> bool {
    match (Url::parse(left), Url::parse(right)) {
        (Ok(a), Ok(b)) => crate::failover::same_gateway_origin(&a, &b),
        _ => left.eq_ignore_ascii_case(right),
    }
}

/// Builds captive-portal probe targets and anti-poisoning DoH URLs for a
/// profile, seamlessly supporting manifest-only profiles (`server_url == ""`),
/// per-gateway TLS certificate thumbprints, TLS SNI cloaking, clean-IP
/// `gw.dial` / `relays` overrides, and active-first gateway ordering
/// (`weight > 0` ahead of `weight == 0` draining gateways).
pub fn build_sign_in_targets(profile: &SignInProfile<'_>) -> (Vec<ProbeTarget>, Vec<Url>) {
    let default_tls_sni = profile
        .tls_sni
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    let mut static_urls: Vec<String> = std::iter::once(profile.server_url)
        .chain(profile.backup_servers.iter().map(String::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    static_urls.dedup();

    let mut doh_raw: Vec<String> = profile
        .doh_urls
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();

    let mut targets: Vec<ProbeTarget> = Vec::new();
    let mut draining_targets: Vec<ProbeTarget> = Vec::new();
    let push_unique =
        |list: &mut Vec<ProbeTarget>, other: &mut [ProbeTarget], item: ProbeTarget| {
            if let Some(existing) = list
                .iter_mut()
                .find(|existing| same_target_origin(&existing.url, &item.url))
                .or_else(|| {
                    other
                        .iter_mut()
                        .find(|existing| same_target_origin(&existing.url, &item.url))
                })
            {
                for addr in item.dial_addresses {
                    if !existing.dial_addresses.contains(&addr) {
                        existing.dial_addresses.push(addr);
                    }
                }
                return;
            }
            list.push(item);
        };

    let trimmed_key = profile.manifest_key.trim();
    if !profile.manifest_sources.is_empty() && !trimmed_key.is_empty() {
        let cache = crate::manifest::ManifestCache::beside(profile.state_anchor, trimmed_key);
        let secret_bytes = {
            let trimmed = profile.manifest_secret.trim();
            (!trimmed.is_empty()).then_some(trimmed.as_bytes())
        };
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        if let Ok(manifest) = cache
            .load_verified_stale_if_error(
                trimmed_key,
                secret_bytes,
                now_unix,
                crate::manifest::MAX_STALE_MANIFEST_AGE_SECS,
            )
            .or_else(|_| {
                crate::manifest::decode_first_inline_manifest(
                    profile.manifest_sources,
                    trimmed_key,
                    secret_bytes,
                    None,
                )
                .and_then(|opt| {
                    opt.map(|(m, _)| m).ok_or_else(|| {
                        crate::manifest::ManifestClientError::Fetch("no inline seed".into())
                    })
                })
            })
        {
            for gw in &manifest.gateways {
                let gw_url = gw.url.trim();
                if gw_url.is_empty() {
                    continue;
                }
                let mut dial_addresses = Vec::new();
                for &addr in &gw.dial {
                    if !dial_addresses.contains(&addr) {
                        dial_addresses.push(addr);
                    }
                }
                let tp = gw.thumbprint.trim();
                let gw_tls = if tp.is_empty() {
                    Arc::clone(profile.default_tls)
                } else {
                    crate::tls::config(profile.ca_path, Some(tp), false)
                        .unwrap_or_else(|_| Arc::clone(profile.default_tls))
                };
                let sni = gw.sni.trim();
                let tls_sni = if sni.is_empty() {
                    default_tls_sni.clone()
                } else {
                    Some(sni.to_ascii_lowercase())
                };
                let ech_config = if gw.ech_config.trim().is_empty() {
                    profile.ech_config.map(<[u8]>::to_vec)
                } else {
                    porta_wire::evasion::decode_ech_config_base64(&gw.ech_config)
                        .ok()
                        .or_else(|| profile.ech_config.map(<[u8]>::to_vec))
                };
                let target = ProbeTarget {
                    url: gw_url.to_owned(),
                    tls: gw_tls,
                    tls_sni,
                    dial_addresses,
                    evasion: gw.evasion.merge(profile.evasion),
                    ech_config,
                };
                if gw.weight > 0 {
                    push_unique(&mut targets, &mut draining_targets, target);
                } else {
                    push_unique(&mut draining_targets, &mut targets, target);
                }
            }
            if doh_raw.is_empty() && !manifest.doh_urls.is_empty() {
                doh_raw = manifest.doh_urls;
            }
        }
    }

    for url in static_urls {
        push_unique(
            &mut targets,
            &mut draining_targets,
            ProbeTarget {
                url,
                tls: Arc::clone(profile.default_tls),
                tls_sni: default_tls_sni.clone(),
                dial_addresses: Vec::new(),
                evasion: profile.evasion,
                ech_config: profile.ech_config.map(<[u8]>::to_vec),
            },
        );
    }
    targets.extend(draining_targets);

    // Apply profile-level per-origin (`origin=IP[:PORT]`) and single-gateway
    // (`relay`) clean-IP dial overrides so captive-portal sign-in probing works
    // on Mainland China Wi-Fi even when gateway DNS is poisoned or blocked.
    if !profile.relays.is_empty() {
        let parsed_urls: Vec<Url> = targets
            .iter()
            .filter_map(|t| Url::parse(&t.url).ok())
            .collect();
        let mapped_entries: Vec<String> = profile
            .relays
            .iter()
            .filter(|entry| entry.contains('='))
            .cloned()
            .collect();
        if parsed_urls.len() == targets.len() && !mapped_entries.is_empty() {
            if let Ok(mapped) = crate::failover::relay_map(&parsed_urls, &mapped_entries) {
                for (target, addrs) in targets.iter_mut().zip(mapped) {
                    for addr in addrs {
                        if !target.dial_addresses.contains(&addr) {
                            target.dial_addresses.push(addr);
                        }
                    }
                }
            }
        }
    }
    let single_relay = profile
        .relay
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            profile
                .relays
                .iter()
                .map(|s| s.trim())
                .find(|s| !s.is_empty() && !s.contains('='))
        });
    if targets.len() == 1 {
        if let Some(raw_relay) = single_relay {
            let default_port = Url::parse(&targets[0].url)
                .ok()
                .and_then(|u| u.port_or_known_default())
                .unwrap_or(443);
            if let Ok(addr) = crate::tunnel::parse_dial_address(raw_relay, default_port) {
                if !targets[0].dial_addresses.contains(&addr) {
                    targets[0].dial_addresses.insert(0, addr);
                }
            }
        }
    }

    if doh_raw.is_empty() && !profile.manifest_sources.is_empty() {
        let has_public_domain = targets.iter().any(|target| {
            Url::parse(&target.url)
                .ok()
                .and_then(|u| {
                    u.host_str()
                        .map(|h| !crate::doh::is_local_or_reserved_domain(h))
                })
                .unwrap_or(false)
        });
        if has_public_domain {
            doh_raw.push("auto".to_owned());
        }
    }

    let doh_urls = crate::doh::parse_doh_urls(&doh_raw).unwrap_or_default();
    (targets, doh_urls)
}

/// Waits out a sign-in pause of `pause`, returning early once any of
/// `gateways` passes [`crate::tunnel::probe`]. Returns `false` when
/// cancelled, so the caller must not reconnect.
pub async fn wait_for_sign_in(
    gateways: &[String],
    tls: &Arc<RustlsClientConfig>,
    browser: Browser,
    pause: Duration,
    cancellation: &CancellationToken,
) -> bool {
    let targets: Vec<ProbeTarget> = gateways
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|url| ProbeTarget {
            url: url.to_owned(),
            tls: Arc::clone(tls),
            tls_sni: None,
            dial_addresses: Vec::new(),
            evasion: porta_wire::evasion::EvasionConfig::default(),
            ech_config: None,
        })
        .collect();
    wait_targets(&targets, &[], browser, pause, PROBE_INTERVAL, cancellation).await
}

/// Like [`wait_for_sign_in`], supporting per-gateway TLS configs, TLS SNI
/// cloaking, and anti-poisoning encrypted DoH resolution (`doh_urls`).
pub async fn wait_for_sign_in_targets(
    targets: &[ProbeTarget],
    doh_urls: &[Url],
    browser: Browser,
    pause: Duration,
    cancellation: &CancellationToken,
) -> bool {
    wait_targets(
        targets,
        doh_urls,
        browser,
        pause,
        PROBE_INTERVAL,
        cancellation,
    )
    .await
}

#[cfg(test)]
async fn wait(
    gateways: &[String],
    tls: &Arc<RustlsClientConfig>,
    browser: Browser,
    pause: Duration,
    interval: Duration,
    cancellation: &CancellationToken,
) -> bool {
    let targets: Vec<ProbeTarget> = gateways
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|url| ProbeTarget {
            url: url.to_owned(),
            tls: Arc::clone(tls),
            tls_sni: None,
            dial_addresses: Vec::new(),
            evasion: porta_wire::evasion::EvasionConfig::default(),
            ech_config: None,
        })
        .collect();
    wait_targets(&targets, &[], browser, pause, interval, cancellation).await
}

async fn wait_targets(
    targets: &[ProbeTarget],
    doh_urls: &[Url],
    browser: Browser,
    pause: Duration,
    interval: Duration,
    cancellation: &CancellationToken,
) -> bool {
    let deadline = Instant::now() + pause;
    let doh_opt = (!doh_urls.is_empty()).then_some(doh_urls);
    loop {
        // Give the user time to sign in before the first check.
        let next = (Instant::now() + interval).min(deadline);
        tokio::select! {
            _ = cancellation.cancelled() => return false,
            _ = tokio::time::sleep_until(next) => {}
        }
        if Instant::now() >= deadline {
            return true;
        }
        let probe_cancel = cancellation.child_token();
        let mut in_flight = tokio::task::JoinSet::new();
        let mut next_idx = 0_usize;
        const MAX_CAPTIVE_PROBE_CONCURRENCY: usize = 6;
        while next_idx < targets.len() || !in_flight.is_empty() {
            while next_idx < targets.len() && in_flight.len() < MAX_CAPTIVE_PROBE_CONCURRENCY {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                let target = targets[next_idx].clone();
                next_idx += 1;
                let doh_owned = doh_opt.map(|d| d.to_vec());
                let probe_timeout = PROBE_TIMEOUT.min(remaining);
                let token = probe_cancel.clone();
                in_flight.spawn(async move {
                    crate::tunnel::probe_with_dial_options_and_evasion(
                        &target.url,
                        &target.tls,
                        target.tls_sni.as_deref(),
                        &target.dial_addresses,
                        doh_owned.as_deref(),
                        target.evasion,
                        target.ech_config.as_deref(),
                        browser,
                        probe_timeout,
                        &token,
                    )
                    .await
                    .is_ok()
                });
            }
            if in_flight.is_empty() {
                break;
            }
            tokio::select! {
                _ = cancellation.cancelled() => {
                    probe_cancel.cancel();
                    in_flight.abort_all();
                    return false;
                }
                Some(joined) = in_flight.join_next() => {
                    if matches!(joined, Ok(true)) {
                        probe_cancel.cancel();
                        in_flight.abort_all();
                        return !cancellation.is_cancelled();
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio::net::TcpListener;

    fn certificate(name: &str) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
        let key = KeyPair::generate().unwrap();
        let certificate = CertificateParams::new(vec![name.to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        (
            certificate.der().clone(),
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
    }

    fn trusting(certificate: &CertificateDer<'static>) -> Arc<RustlsClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        Arc::new(
            RustlsClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    /// A TLS server for `localhost` presenting `certificate`.
    async fn serve(certificate: (CertificateDer<'static>, PrivateKeyDer<'static>)) -> String {
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.0], certificate.1)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(stream).await;
                });
            }
        });
        format!("https://localhost:{port}")
    }

    #[tokio::test]
    async fn probes_accept_only_the_gateway_certificate() {
        let gateway = certificate("localhost");
        let trusted = trusting(&gateway.0);
        let url = serve(gateway).await;
        let cancellation = CancellationToken::new();
        crate::tunnel::probe(
            &url,
            &trusted,
            Browser::Chrome,
            PROBE_TIMEOUT,
            &cancellation,
        )
        .await
        .unwrap();

        // A captive network answering for the gateway has another certificate.
        let portal = serve(certificate("localhost")).await;
        let error = crate::tunnel::probe(
            &portal,
            &trusted,
            Browser::Chrome,
            PROBE_TIMEOUT,
            &cancellation,
        )
        .await
        .unwrap_err();
        assert!(error.is_intercepted(), "{error}");
        assert!(error.to_string().contains("sign in"), "{error}");
    }

    #[tokio::test]
    async fn sign_in_ends_when_the_gateway_answers_or_the_pause_ends() {
        let gateway = certificate("localhost");
        let trusted = trusting(&gateway.0);
        let url = serve(gateway).await;
        let portal = serve(certificate("localhost")).await;
        let cancellation = CancellationToken::new();
        let interval = Duration::from_millis(20);

        let started = Instant::now();
        let gateways = [portal.clone(), url];
        assert!(
            wait(
                &gateways,
                &trusted,
                Browser::Chrome,
                Duration::from_secs(30),
                interval,
                &cancellation
            )
            .await
        );
        assert!(started.elapsed() < Duration::from_secs(10));

        let started = Instant::now();
        let pause = Duration::from_millis(200);
        assert!(
            wait(
                std::slice::from_ref(&portal),
                &trusted,
                Browser::Chrome,
                pause,
                interval,
                &cancellation
            )
            .await
        );
        assert!(started.elapsed() >= pause);

        cancellation.cancel();
        assert!(
            !wait(
                &[portal],
                &trusted,
                Browser::Chrome,
                Duration::from_secs(30),
                interval,
                &cancellation
            )
            .await
        );
    }

    #[tokio::test]
    async fn sign_in_supports_manifest_only_profiles_and_sni_cloaked_gateways() {
        let gateway = certificate("localhost");
        let trusted = trusting(&gateway.0);

        // Bind a TLS server that demands `cdn.benign.example.com` in ClientHello
        // SNI while presenting the gateway's `localhost` certificate.
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![gateway.0.clone()], gateway.1)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(tls_stream) = acceptor.accept(stream).await {
                        let (_, server_conn) = tls_stream.get_ref();
                        assert_eq!(server_conn.server_name(), Some("cdn.benign.example.com"));
                    }
                });
            }
        });
        let cloaked_url = format!("https://localhost:{port}");

        // Populate a manifest-only profile cache (`server_url == ""`) containing a
        // draining gateway (`weight = 0`) and our active SNI-cloaked gateway.
        let temp_dir = tempfile::tempdir().unwrap();
        let anchor = temp_dir.path().join("network.json");
        let signing = p256::ecdsa::SigningKey::from_bytes((&[42_u8; 32]).into()).unwrap();
        let public_key =
            porta_wire::manifest::encode_verifying_key(signing.verifying_key()).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let payload = porta_wire::manifest::Manifest {
            version: porta_wire::manifest::MANIFEST_VERSION,
            sequence: 7,
            issued_at: now - 5,
            expires_at: now + 3600,
            gateways: vec![
                porta_wire::manifest::ManifestGateway {
                    url: "https://localhost:9".to_owned(),
                    dial: Vec::new(),
                    weight: 0,
                    transport: porta_wire::manifest::ManifestTransport::Auto,
                    region: "jp".to_owned(),
                    thumbprint: String::new(),
                    sni: String::new(),
                    ws_path: String::new(),
                    evasion: Default::default(),
                    ech_config: String::new(),
                },
                porta_wire::manifest::ManifestGateway {
                    url: cloaked_url.clone(),
                    dial: Vec::new(),
                    weight: 100,
                    transport: porta_wire::manifest::ManifestTransport::Auto,
                    region: "sg".to_owned(),
                    thumbprint: String::new(),
                    sni: "cdn.benign.example.com".to_owned(),
                    ws_path: String::new(),
                    evasion: Default::default(),
                    ech_config: String::new(),
                },
            ],
            bootstrap_urls: Vec::new(),
            doh_urls: Vec::new(),
        };
        let signed =
            porta_wire::manifest::sign_payload(&signing, &serde_json::to_vec(&payload).unwrap())
                .unwrap();
        let cache = crate::manifest::ManifestCache::beside(&anchor, &public_key);
        cache
            .save(payload.sequence, &serde_json::to_string(&signed).unwrap())
            .unwrap();

        let manifest_sources = vec!["https://manifest.example.com/v1/manifest".to_owned()];
        let (targets, doh_urls) = build_sign_in_targets(&SignInProfile {
            server_url: "",
            backup_servers: &[],
            relay: None,
            relays: &[],
            default_tls: &trusted,
            ca_path: None,
            tls_sni: None,
            evasion: porta_wire::evasion::EvasionConfig::default(),
            ech_config: None,
            doh_urls: &[],
            manifest_sources: &manifest_sources,
            manifest_key: &public_key,
            manifest_secret: "",
            state_anchor: &anchor,
        });
        assert_eq!(targets.len(), 2);
        // Active (`weight > 0`) gateway must be probed ahead of draining (`weight == 0`).
        assert_eq!(targets[0].url, cloaked_url);
        assert_eq!(
            targets[0].tls_sni.as_deref(),
            Some("cdn.benign.example.com")
        );
        assert_eq!(targets[1].url, "https://localhost:9");
        assert!(
            doh_urls.is_empty(),
            "localhost targets must not force public DoH"
        );

        let cancellation = CancellationToken::new();
        let started = Instant::now();
        assert!(
            wait_targets(
                &targets,
                &doh_urls,
                Browser::Chrome,
                Duration::from_secs(30),
                Duration::from_millis(20),
                &cancellation,
            )
            .await
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[tokio::test]
    async fn sign_in_probes_clean_dial_ips_and_deduplicates_normalized_origins() {
        let gateway = certificate("blocked.example.invalid");
        let trusted = trusting(&gateway.0);
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![gateway.0], gateway.1)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let clean_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(stream).await;
                });
            }
        });

        // Origin hostname `blocked.example.invalid` cannot resolve in DNS, so probing
        // succeeds ONLY because `build_sign_in_targets` preserves mapped `relays` clean IPs!
        let temp_dir = tempfile::tempdir().unwrap();
        let anchor = temp_dir.path().join("network.json");
        let backups = vec!["https://BLOCKED.example.invalid:443".to_owned()];
        let relays = vec![format!("https://blocked.example.invalid={clean_addr}")];
        let (targets, _) = build_sign_in_targets(&SignInProfile {
            server_url: "https://blocked.example.invalid/",
            backup_servers: &backups,
            relay: None,
            relays: &relays,
            default_tls: &trusted,
            ca_path: None,
            tls_sni: None,
            evasion: porta_wire::evasion::EvasionConfig::default(),
            ech_config: None,
            doh_urls: &[],
            manifest_sources: &[],
            manifest_key: "",
            manifest_secret: "",
            state_anchor: &anchor,
        });
        assert_eq!(targets.len(), 1, "normalized origins must deduplicate");
        assert_eq!(targets[0].dial_addresses, vec![clean_addr]);

        let cancellation = CancellationToken::new();
        assert!(
            wait_targets(
                &targets,
                &[],
                Browser::Chrome,
                Duration::from_secs(5),
                Duration::from_millis(20),
                &cancellation,
            )
            .await
        );
    }
}
