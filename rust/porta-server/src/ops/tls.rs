use anyhow::{bail, Context, Result};
use arc_swap::ArcSwap;
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::version::TLS13;
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

/// When the certificate the gateway serves expires, plus TLS ClientHello SNI
/// evasion counters, for monitoring.
#[derive(Debug, Default)]
pub struct CertificateExpiry {
    /// Unix seconds; zero until a certificate is known.
    not_after: AtomicI64,
    /// Whether any CA certificate in the served chain uses ECDSA P-256.
    deprecated_ca: AtomicBool,
    /// The certificate last recorded, to parse each one only once.
    recorded: AtomicUsize,
    /// Incoming ClientHellos carrying a trailing-dot SNI that were accepted.
    sni_trailing_dot_accepted: AtomicU64,
    /// Incoming ClientHellos carrying a trailing-dot SNI that were rejected.
    sni_trailing_dot_rejected: AtomicU64,
    /// Incoming ClientHellos omitting SNI (e.g. IP-literal or ECH/omitted) that were accepted.
    sni_omitted_accepted: AtomicU64,
    /// Incoming ClientHellos omitting SNI that were rejected by SNI filtering.
    sni_omitted_rejected: AtomicU64,
    /// Incoming ClientHellos carrying a CircumVolve Hex-Punycode SNI that were accepted.
    sni_hex_punycode_accepted: AtomicU64,
    /// Incoming ClientHellos carrying a CircumVolve Hex-Punycode SNI that were rejected.
    sni_hex_punycode_rejected: AtomicU64,
}

impl CertificateExpiry {
    pub fn not_after(&self) -> Option<i64> {
        Some(self.not_after.load(Ordering::Relaxed)).filter(|seconds| *seconds != 0)
    }

    pub fn has_deprecated_ca(&self) -> bool {
        self.deprecated_ca.load(Ordering::Relaxed)
    }

    pub fn sni_trailing_dot_accepted(&self) -> u64 {
        self.sni_trailing_dot_accepted.load(Ordering::Relaxed)
    }

    pub fn sni_trailing_dot_rejected(&self) -> u64 {
        self.sni_trailing_dot_rejected.load(Ordering::Relaxed)
    }

    pub fn sni_omitted_accepted(&self) -> u64 {
        self.sni_omitted_accepted.load(Ordering::Relaxed)
    }

    pub fn sni_omitted_rejected(&self) -> u64 {
        self.sni_omitted_rejected.load(Ordering::Relaxed)
    }

    pub fn sni_hex_punycode_accepted(&self) -> u64 {
        self.sni_hex_punycode_accepted.load(Ordering::Relaxed)
    }

    pub fn sni_hex_punycode_rejected(&self) -> u64 {
        self.sni_hex_punycode_rejected.load(Ordering::Relaxed)
    }

    /// Records DPI-evasion-relevant SNI traits observed on a TLS ClientHello
    /// (excluding ACME TLS-ALPN-01 challenges).
    pub fn record_client_hello_sni(
        &self,
        server_name: Option<&str>,
        trailing_dot: bool,
        accepted: bool,
    ) {
        match server_name {
            None | Some("") => {
                if accepted {
                    self.sni_omitted_accepted.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.sni_omitted_rejected.fetch_add(1, Ordering::Relaxed);
                }
            }
            Some(name) if porta_wire::evasion::decode_hex_punycode_sni(name).is_some() => {
                if accepted {
                    self.sni_hex_punycode_accepted
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    self.sni_hex_punycode_rejected
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            Some(name) if trailing_dot || name.ends_with('.') => {
                if accepted {
                    self.sni_trailing_dot_accepted
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    self.sni_trailing_dot_rejected
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            Some(_) => {}
        }
    }

    /// Records the leaf certificate of `key` if it is not the last one seen.
    pub fn record(&self, key: &Arc<CertifiedKey>) {
        let identity = Arc::as_ptr(key) as usize;
        if self.recorded.swap(identity, Ordering::Relaxed) == identity {
            return;
        }
        if let Some(not_after) = key.end_entity_cert().ok().and_then(certificate_not_after) {
            self.not_after.store(not_after, Ordering::Relaxed);
        }
        let p256_cas = p256_ca_certificates_in_chain(&key.cert);
        let has_deprecated = !p256_cas.is_empty();
        self.deprecated_ca.store(has_deprecated, Ordering::Relaxed);
        if has_deprecated {
            tracing::warn!(
                ca_subjects = ?p256_cas,
                "TLS certificate chain includes an ECDSA P-256 CA certificate; Chrome will distrust P-256 CA keys starting March 15, 2027 — switch to a P-384 or RSA CA chain"
            );
        }
    }

    /// Reports expiry and TLS SNI evasion metrics through `metrics` on every scrape.
    pub fn export(self: &Arc<Self>, metrics: &crate::ops::metrics::Metrics) {
        let expiry = self.clone();
        metrics.register(Box::new(move |output| {
            if let Some(not_after) = expiry.not_after() {
                crate::ops::metrics::metric(
                    output,
                    "porta_tls_certificate_expiry_timestamp_seconds",
                    "gauge",
                    "When the TLS certificate the gateway serves expires, in Unix seconds.",
                    not_after,
                );
                crate::ops::metrics::metric(
                    output,
                    "porta_tls_chain_deprecated_ca",
                    "gauge",
                    "1 when any CA certificate in the served TLS chain uses a deprecated key algorithm (ECDSA P-256), 0 otherwise.",
                    u64::from(expiry.has_deprecated_ca()),
                );
            }
            crate::ops::metrics::family(
                output,
                "porta_tls_evasion_sni_total",
                "counter",
                "Incoming TLS ClientHello handshakes exhibiting DPI-evasion SNI traits (trailing dot, hex punycode, or omitted SNI) by outcome.",
                [
                    (
                        "kind=\"trailing_dot\",outcome=\"accepted\"".to_string(),
                        expiry.sni_trailing_dot_accepted(),
                    ),
                    (
                        "kind=\"trailing_dot\",outcome=\"rejected\"".to_string(),
                        expiry.sni_trailing_dot_rejected(),
                    ),
                    (
                        "kind=\"hex_punycode\",outcome=\"accepted\"".to_string(),
                        expiry.sni_hex_punycode_accepted(),
                    ),
                    (
                        "kind=\"hex_punycode\",outcome=\"rejected\"".to_string(),
                        expiry.sni_hex_punycode_rejected(),
                    ),
                    (
                        "kind=\"omitted\",outcome=\"accepted\"".to_string(),
                        expiry.sni_omitted_accepted(),
                    ),
                    (
                        "kind=\"omitted\",outcome=\"rejected\"".to_string(),
                        expiry.sni_omitted_rejected(),
                    ),
                ],
            );
        }));
    }
}

/// Returns the subjects of any CA certificates (index 1+) in `chain` whose
/// public key uses ECDSA P-256 (`secp256r1` / `prime256v1`).
///
/// Chrome intends to stop trusting TLS certificate chains containing ECDSA
/// P-256 CA keys on March 15, 2027. Leaf certificates using P-256 (index 0)
/// are intentionally excluded.
pub fn p256_ca_certificates_in_chain(chain: &[CertificateDer<'_>]) -> Vec<String> {
    const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
    const OID_PRIME256V1: &str = "1.2.840.10045.3.1.7";

    chain
        .iter()
        .skip(1)
        .filter_map(|cert| {
            let (_, parsed) = x509_parser::parse_x509_certificate(cert.as_ref()).ok()?;
            let alg = &parsed.subject_pki.algorithm;
            if alg.algorithm.to_id_string() != OID_EC_PUBLIC_KEY {
                return None;
            }
            let curve_oid = alg.parameters.as_ref()?.as_oid().ok()?;
            if curve_oid.to_id_string() == OID_PRIME256V1 {
                Some(parsed.subject().to_string())
            } else {
                None
            }
        })
        .collect()
}

/// The Unix time at which `certificate` stops being valid.
pub fn certificate_not_after(certificate: &CertificateDer<'_>) -> Option<i64> {
    let (_, parsed) = x509_parser::parse_x509_certificate(certificate.as_ref()).ok()?;
    Some(parsed.validity().not_after.timestamp())
}

/// Extracts the first non-wildcard DNS name (or IP literal) from the leaf
/// certificate at `certificate_path` so static-TLS gateways can determine
/// their canonical public origin without requiring `--public-origin`.
pub fn first_certificate_host(certificate_path: &std::path::Path) -> Option<String> {
    use rustls::pki_types::pem::PemObject as _;
    use x509_parser::extensions::GeneralName;

    let leaf = CertificateDer::pem_file_iter(certificate_path)
        .ok()?
        .find_map(Result::ok)?;
    let (_, parsed) = x509_parser::parse_x509_certificate(leaf.as_ref()).ok()?;
    let san = parsed.subject_alternative_name().ok().flatten()?;
    for name in &san.value.general_names {
        if let GeneralName::DNSName(dns) = name {
            let trimmed = dns.trim().trim_end_matches('.').to_ascii_lowercase();
            if !trimmed.is_empty() && !trimmed.starts_with("*.") {
                return Some(trimmed);
            }
        }
    }
    for name in &san.value.general_names {
        if let GeneralName::IPAddress(raw) = name {
            if let Ok(octets) = <[u8; 4]>::try_from(*raw) {
                return Some(std::net::Ipv4Addr::from(octets).to_string());
            }
            if let Ok(octets) = <[u8; 16]>::try_from(*raw) {
                return Some(format!("[{}]", std::net::Ipv6Addr::from(octets)));
            }
        }
    }
    None
}

/// Records the expiry of every certificate another resolver serves.
#[derive(Debug)]
pub struct ExpiryRecordingResolver {
    pub inner: Arc<dyn ResolvesServerCert>,
    pub expiry: Arc<CertificateExpiry>,
}

impl ResolvesServerCert for ExpiryRecordingResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // TLS-ALPN-01 challenge certificates are not the gateway's.
        let challenge = client_hello
            .alpn()
            .is_some_and(|mut protocols| protocols.any(|protocol| protocol == b"acme-tls/1"));
        let server_name = client_hello.server_name().map(str::to_owned);
        let trailing_dot = client_hello.server_name_had_trailing_dot();
        let key = self.inner.resolve(client_hello);
        if !challenge {
            self.expiry.record_client_hello_sni(
                server_name.as_deref(),
                trailing_dot,
                key.is_some(),
            );
            if let Some(ref resolved) = key {
                self.expiry.record(resolved);
            }
        }
        key
    }
}

fn sni_matches_pattern_exact(name: &str, pat: &str) -> bool {
    if name.is_empty() || pat.is_empty() || name.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    if let Some(suffix_domain) = pat.strip_prefix("*.") {
        if suffix_domain.is_empty() || !suffix_domain.contains('.') {
            return false;
        }
        let dot_suffix = &pat[1..]; // ".example.com"
        if name.len() <= dot_suffix.len() {
            return false;
        }
        let split_idx = name.len() - dot_suffix.len();
        if !name.is_char_boundary(split_idx) {
            return false;
        }
        let (left_label, right_suffix) = name.split_at(split_idx);
        !left_label.is_empty()
            && !left_label.contains('.')
            && right_suffix.eq_ignore_ascii_case(dot_suffix)
    } else {
        name.eq_ignore_ascii_case(pat)
    }
}

/// Checks whether a TLS ClientHello SNI hostname matches an exact domain or
/// an RFC 6125 single-label wildcard (`*.example.com`). Also decodes
/// CircumVolve Hex-Punycode SNI (`xn--<hex>`) labels so gateways accept
/// hex-punycode cloaked handshakes without weakening SNI filtering.
pub fn sni_matches_pattern(server_name: &str, pattern: &str) -> bool {
    let name = server_name.trim().trim_end_matches('.');
    let pat = pattern.trim().trim_end_matches('.');
    if sni_matches_pattern_exact(name, pat) {
        return true;
    }
    if let Some(decoded) = porta_wire::evasion::decode_hex_punycode_sni(name) {
        return sni_matches_pattern_exact(&decoded, pat);
    }
    false
}

/// Rejects bare-IP or wrong-SNI TLS/QUIC ClientHellos before sending any
/// X.509 certificate, preventing active GFW / Censys / Shodan IP scans from
/// discovering the gateway's domain name.
#[derive(Debug)]
pub struct SniFilterResolver {
    inner: Arc<dyn ResolvesServerCert>,
    allowed_patterns: Vec<String>,
}

impl SniFilterResolver {
    pub fn new(inner: Arc<dyn ResolvesServerCert>, allowed_patterns: Vec<String>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            allowed_patterns,
        })
    }
}

impl ResolvesServerCert for SniFilterResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        if !self.allowed_patterns.is_empty() {
            let sni = client_hello.server_name()?;
            if !self
                .allowed_patterns
                .iter()
                .any(|pattern| sni_matches_pattern(sni, pattern))
            {
                return None;
            }
        }
        self.inner.resolve(client_hello)
    }
}

/// Extracts DNS SAN patterns from `key`'s leaf certificate when the certificate
/// covers DNS hostnames exclusively (no IP SANs) and is not a `localhost`-only
/// development certificate, allowing static-TLS gateways to block bare-IP and
/// wrong-SNI scanners automatically without requiring explicit `--tls-sni`.
pub fn extract_dns_only_certificate_sans(key: &CertifiedKey) -> Vec<String> {
    use x509_parser::extensions::GeneralName;

    let Ok(leaf) = key.end_entity_cert() else {
        return Vec::new();
    };
    let Ok((_, parsed)) = x509_parser::parse_x509_certificate(leaf.as_ref()) else {
        return Vec::new();
    };
    let Some(san) = parsed.subject_alternative_name().ok().flatten() else {
        return Vec::new();
    };
    let mut dns_names = Vec::new();
    for name in &san.value.general_names {
        match name {
            GeneralName::IPAddress(_) => return Vec::new(),
            GeneralName::DNSName(dns) => {
                let normalized = dns.trim().trim_end_matches('.').to_ascii_lowercase();
                if !normalized.is_empty() && !dns_names.contains(&normalized) {
                    dns_names.push(normalized);
                }
            }
            _ => {}
        }
    }
    if dns_names
        .iter()
        .all(|name| name == "localhost" || name.ends_with(".localhost"))
    {
        return Vec::new();
    }
    dns_names
}

struct ActiveCertificate {
    key: Arc<CertifiedKey>,
    allowed_sni: Vec<String>,
}

pub struct StaticCertificateResolver {
    certificate_path: PathBuf,
    private_key_path: PathBuf,
    expiry: Arc<CertificateExpiry>,
    active: ArcSwap<ActiveCertificate>,
    digest: Mutex<[u8; 32]>,
    stamps: Mutex<FileStamps>,
    explicit_sni: Vec<String>,
    auto_derive_sni: bool,
}

impl fmt::Debug for StaticCertificateResolver {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StaticCertificateResolver")
            .field("certificate_path", &self.certificate_path)
            .field("private_key_path", &self.private_key_path)
            .finish_non_exhaustive()
    }
}

/// Builds a high-BDP QUIC server transport configuration using BBR congestion
/// control and expanded flow-control / datagram buffers so 150–250ms trans-oceanic
/// or GFW-degraded links maintain full throughput despite random packet loss.
pub fn high_bdp_quic_transport_config() -> quinn::TransportConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
    transport.receive_window(quinn::VarInt::from_u32(16 << 20));
    transport.stream_receive_window(quinn::VarInt::from_u32(8 << 20));
    transport.send_window(16 << 20);
    transport.datagram_receive_buffer_size(Some(4 << 20));
    transport.datagram_send_buffer_size(4 << 20);
    // Let clients drive NAT keepalives according to their active/power-save state
    // rather than waking sleeping mobile cellular modems every 20s from the server.
    transport.keep_alive_interval(None);
    transport.tolerate_initial_ack_prefix(true);
    if let Ok(idle) = quinn::IdleTimeout::try_from(Duration::from_secs(180)) {
        transport.max_idle_timeout(Some(idle));
    }
    transport
}

impl StaticCertificateResolver {
    pub fn open(
        certificate_path: impl Into<PathBuf>,
        private_key_path: impl Into<PathBuf>,
    ) -> Result<Arc<Self>> {
        Self::open_with_sni(certificate_path, private_key_path, Vec::new())
    }

    pub fn open_with_sni(
        certificate_path: impl Into<PathBuf>,
        private_key_path: impl Into<PathBuf>,
        allowed_sni: Vec<String>,
    ) -> Result<Arc<Self>> {
        Self::open_internal(certificate_path, private_key_path, allowed_sni, false)
    }

    /// Opens a static TLS certificate for a public gateway listener: uses
    /// `explicit_sni` when provided, or automatically derives and hot-reloads
    /// the SNI allowlist from DNS-only X.509 SubjectAltNames unless
    /// `allow_any_sni` is set.
    pub fn open_for_gateway(
        certificate_path: impl Into<PathBuf>,
        private_key_path: impl Into<PathBuf>,
        explicit_sni: Vec<String>,
        allow_any_sni: bool,
    ) -> Result<Arc<Self>> {
        if allow_any_sni {
            return Self::open_internal(certificate_path, private_key_path, Vec::new(), false);
        }
        let auto_derive = explicit_sni.is_empty();
        Self::open_internal(
            certificate_path,
            private_key_path,
            explicit_sni,
            auto_derive,
        )
    }

    fn open_internal(
        certificate_path: impl Into<PathBuf>,
        private_key_path: impl Into<PathBuf>,
        explicit_sni: Vec<String>,
        auto_derive_sni: bool,
    ) -> Result<Arc<Self>> {
        let certificate_path = certificate_path.into();
        let private_key_path = private_key_path.into();
        let stamps = file_stamps(&certificate_path, &private_key_path)?;
        let loaded = load_key_pair(&certificate_path, &private_key_path)?;
        let expiry = Arc::new(CertificateExpiry::default());
        expiry.record(&loaded.key);
        let initial_sni = if auto_derive_sni {
            let derived = extract_dns_only_certificate_sans(&loaded.key);
            if !derived.is_empty() {
                tracing::info!(
                    sni = ?derived,
                    "enforcing TLS/QUIC SNI allowlist from X.509 certificate SANs"
                );
            }
            derived
        } else {
            explicit_sni.clone()
        };
        Ok(Arc::new(Self {
            certificate_path,
            private_key_path,
            expiry,
            active: ArcSwap::from_pointee(ActiveCertificate {
                key: loaded.key,
                allowed_sni: initial_sni,
            }),
            digest: Mutex::new(loaded.digest),
            stamps: Mutex::new(stamps),
            explicit_sni,
            auto_derive_sni,
        }))
    }

    pub fn allowed_sni(&self) -> Vec<String> {
        self.active.load().allowed_sni.clone()
    }

    pub fn expiry(&self) -> Arc<CertificateExpiry> {
        self.expiry.clone()
    }

    pub fn server_config(self: &Arc<Self>, alpn_protocols: Vec<Vec<u8>>) -> rustls::ServerConfig {
        let mut config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_cert_resolver(self.clone());
        config.alpn_protocols = alpn_protocols;
        config
    }

    pub fn quinn_server_config(self: &Arc<Self>) -> Result<quinn::ServerConfig> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&TLS13])
            .context("configure HTTP/3 TLS version")?
            .with_no_client_auth()
            .with_cert_resolver(self.clone());
        config.alpn_protocols = vec![b"h3".to_vec()];
        let crypto =
            QuicServerConfig::try_from(config).context("build Quinn rustls configuration")?;
        let mut quinn_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        quinn_config.transport_config(Arc::new(high_bdp_quic_transport_config()));
        Ok(quinn_config)
    }

    pub fn spawn_reload(
        self: &Arc<Self>,
        interval: Duration,
        shutdown: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let resolver = self.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => return,
                    _ = ticker.tick() => {
                        if let Err(error) = resolver.reload_if_changed() {
                            tracing::warn!(%error, "reload TLS certificate failed; keeping previous certificate");
                        }
                    }
                }
            }
        })
    }

    fn reload_if_changed(&self) -> Result<bool> {
        let stamps = file_stamps(&self.certificate_path, &self.private_key_path)?;
        if *self.stamps.lock().expect("TLS reload stamp mutex poisoned") == stamps {
            return Ok(false);
        }
        let loaded = load_key_pair(&self.certificate_path, &self.private_key_path)?;
        let mut digest = self
            .digest
            .lock()
            .expect("TLS reload digest mutex poisoned");
        if *digest == loaded.digest {
            *self.stamps.lock().expect("TLS reload stamp mutex poisoned") = stamps;
            return Ok(false);
        }
        self.expiry.record(&loaded.key);
        let allowed_sni = if self.auto_derive_sni {
            extract_dns_only_certificate_sans(&loaded.key)
        } else {
            self.explicit_sni.clone()
        };
        self.active.store(Arc::new(ActiveCertificate {
            key: loaded.key,
            allowed_sni,
        }));
        *digest = loaded.digest;
        *self.stamps.lock().expect("TLS reload stamp mutex poisoned") = stamps;
        tracing::info!("TLS certificate reloaded");
        Ok(true)
    }
}

impl ResolvesServerCert for StaticCertificateResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let server_name = client_hello.server_name();
        let trailing_dot = client_hello.server_name_had_trailing_dot();
        let active = self.active.load();
        if !active.allowed_sni.is_empty() {
            let Some(sni) = server_name else {
                self.expiry.record_client_hello_sni(None, false, false);
                return None;
            };
            if !active
                .allowed_sni
                .iter()
                .any(|pattern| sni_matches_pattern(sni, pattern))
            {
                self.expiry
                    .record_client_hello_sni(Some(sni), trailing_dot, false);
                return None;
            }
        }
        self.expiry
            .record_client_hello_sni(server_name, trailing_dot, true);
        Some(active.key.clone())
    }
}

struct LoadedKeyPair {
    key: Arc<CertifiedKey>,
    digest: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileStamp {
    length: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    device: u64,
    #[cfg(unix)]
    inode: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileStamps {
    certificate: FileStamp,
    private_key: FileStamp,
}

fn file_stamps(certificate_path: &Path, private_key_path: &Path) -> Result<FileStamps> {
    Ok(FileStamps {
        certificate: file_stamp(certificate_path)?,
        private_key: file_stamp(private_key_path)?,
    })
}

fn file_stamp(path: &Path) -> Result<FileStamp> {
    let metadata =
        std::fs::metadata(path).with_context(|| format!("stat TLS file {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        Ok(FileStamp {
            length: metadata.len(),
            modified: metadata.modified().ok(),
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }
    #[cfg(not(unix))]
    {
        Ok(FileStamp {
            length: metadata.len(),
            modified: metadata.modified().ok(),
        })
    }
}

fn load_key_pair(certificate_path: &Path, private_key_path: &Path) -> Result<LoadedKeyPair> {
    // When sync-cert.sh swaps `current` atomically between two sequential file
    // opens, retrying once reads both files from the same generation.
    for attempt in 0..2 {
        let cert_canonical = std::fs::canonicalize(certificate_path).ok();
        let certificate_bytes = std::fs::read(certificate_path)
            .with_context(|| format!("read TLS certificate {}", certificate_path.display()))?;
        let key_canonical = std::fs::canonicalize(private_key_path).ok();
        let private_key_bytes = Zeroizing::new(
            std::fs::read(private_key_path)
                .with_context(|| format!("read TLS private key {}", private_key_path.display()))?,
        );
        if attempt == 0
            && certificate_path.parent() == private_key_path.parent()
            && cert_canonical.as_ref().and_then(|path| path.parent())
                != key_canonical.as_ref().and_then(|path| path.parent())
        {
            continue;
        }
        let certificates = CertificateDer::pem_slice_iter(&certificate_bytes)
            .collect::<std::result::Result<Vec<CertificateDer<'static>>, _>>()
            .context("parse TLS certificate")?;
        if certificates.is_empty() {
            bail!("TLS certificate file is empty");
        }
        let private_key = private_key_from_pem(&private_key_bytes)
            .context("parse TLS private key")?
            .context("TLS private key file is empty")?;
        let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&private_key)
            .context("TLS private key is unsupported")?;
        let key = Arc::new(CertifiedKey::new(certificates, signing_key));
        if let Err(error) = key.keys_match() {
            if attempt == 0 {
                continue;
            }
            return Err(error).context("TLS private key does not match certificate");
        }
        let mut hasher = Sha256::new();
        hasher.update(&certificate_bytes);
        hasher.update([0]);
        hasher.update(private_key_bytes.as_slice());
        let digest = hasher.finalize().into();
        return Ok(LoadedKeyPair { key, digest });
    }
    unreachable!("loop always returns on attempt 1")
}

/// The first private key in `pem`, or `None` when it holds none.
pub(crate) fn private_key_from_pem(
    pem: &[u8],
) -> std::result::Result<Option<PrivateKeyDer<'static>>, rustls::pki_types::pem::Error> {
    match PrivateKeyDer::from_pem_slice(pem) {
        Ok(key) => Ok(Some(key)),
        Err(rustls::pki_types::pem::Error::NoItemsFound) => Ok(None),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{generate_simple_self_signed, CertifiedKey as GeneratedKey};

    fn generate(name: &str) -> (String, String) {
        let GeneratedKey { cert, signing_key } =
            generate_simple_self_signed(vec![name.to_owned()]).unwrap();
        (cert.pem(), signing_key.serialize_pem())
    }

    /// Replaces a file the way certificate tooling does, with a rename, so the
    /// change is visible even when the length and modification time match.
    fn replace(path: &Path, contents: impl AsRef<[u8]>) {
        let staged = path.with_extension("new");
        std::fs::write(&staged, contents).unwrap();
        std::fs::rename(&staged, path).unwrap();
    }

    #[test]
    fn records_the_served_certificate_expiry_once_per_certificate() {
        let mut params = rcgen::CertificateParams::new(vec!["vpn.example".to_owned()]).unwrap();
        params.not_after = rcgen::date_time_ymd(2031, 5, 17);
        let key = rcgen::KeyPair::generate().unwrap();
        let certificate = params.self_signed(&key).unwrap();
        assert_eq!(
            certificate_not_after(certificate.der()),
            Some(time::macros::datetime!(2031-05-17 0:00 UTC).unix_timestamp())
        );

        let directory = tempfile::tempdir().unwrap();
        let (cert_path, key_path) = (
            directory.path().join("c.pem"),
            directory.path().join("k.pem"),
        );
        std::fs::write(&cert_path, certificate.pem()).unwrap();
        std::fs::write(&key_path, key.serialize_pem()).unwrap();
        let resolver = StaticCertificateResolver::open(&cert_path, &key_path).unwrap();
        let expiry = resolver.expiry();
        assert_eq!(expiry.not_after(), certificate_not_after(certificate.der()));

        let metrics = crate::ops::metrics::Metrics::default();
        expiry.export(&metrics);
        assert!(metrics.render_prometheus().contains(&format!(
            "porta_tls_certificate_expiry_timestamp_seconds {}",
            expiry.not_after().unwrap()
        )));
        assert!(CertificateExpiry::default().not_after().is_none());
        assert!(certificate_not_after(&CertificateDer::from(vec![0_u8; 8])).is_none());
    }

    #[test]
    fn rejects_a_private_key_for_another_certificate() {
        let directory = tempfile::tempdir().unwrap();
        let certificate_path = directory.path().join("server.crt");
        let private_key_path = directory.path().join("server.key");
        let (certificate, _) = generate("first.example");
        let (_, private_key) = generate("second.example");
        std::fs::write(&certificate_path, certificate).unwrap();
        std::fs::write(&private_key_path, private_key).unwrap();

        let error = StaticCertificateResolver::open(certificate_path, private_key_path)
            .unwrap_err()
            .to_string();
        assert!(error.contains("does not match"));
    }

    #[test]
    fn reloads_valid_replacements_and_keeps_the_last_valid_key() {
        let directory = tempfile::tempdir().unwrap();
        let certificate_path = directory.path().join("server.crt");
        let private_key_path = directory.path().join("server.key");
        let (certificate, private_key) = generate("first.example");
        std::fs::write(&certificate_path, certificate).unwrap();
        std::fs::write(&private_key_path, private_key).unwrap();
        let resolver =
            StaticCertificateResolver::open(&certificate_path, &private_key_path).unwrap();
        resolver.quinn_server_config().unwrap();
        let first = resolver.active.load().key.cert[0].as_ref().to_vec();
        assert!(!resolver.reload_if_changed().unwrap());

        let (certificate, private_key) = generate("second.example");
        replace(&certificate_path, certificate);
        replace(&private_key_path, private_key);
        assert!(resolver.reload_if_changed().unwrap());
        let second = resolver.active.load().key.cert[0].as_ref().to_vec();
        assert_ne!(first, second);

        replace(&certificate_path, "invalid certificate");
        assert!(resolver.reload_if_changed().is_err());
        assert_eq!(resolver.active.load().key.cert[0].as_ref(), second);
    }

    #[tokio::test]
    async fn sni_cloaking_aborts_bare_ip_and_wrong_sni_handshakes_without_leaking_cert() {
        assert!(sni_matches_pattern("gw1.example.com", "GW1.Example.Com."));
        assert!(sni_matches_pattern("gw1.example.com", "*.example.com"));
        assert!(!sni_matches_pattern("example.com", "*.example.com"));
        assert!(!sni_matches_pattern("sub.gw1.example.com", "*.example.com"));
        assert!(!sni_matches_pattern("127.0.0.1", "127.0.0.1"));

        let directory = tempfile::tempdir().unwrap();
        let certificate_path = directory.path().join("server.crt");
        let private_key_path = directory.path().join("server.key");
        let (certificate, private_key) = generate("gw1.example.com");
        std::fs::write(&certificate_path, &certificate).unwrap();
        std::fs::write(&private_key_path, &private_key).unwrap();

        let resolver = StaticCertificateResolver::open_with_sni(
            &certificate_path,
            &private_key_path,
            vec!["gw1.example.com".into(), "*.edge.example.com".into()],
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
            resolver.server_config(vec![b"http/1.1".to_vec()]),
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            for _ in 0..3 {
                let (tcp, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(tcp).await;
                });
            }
        });

        let client_tls = porta_client::tls::config(None, None, true).unwrap();
        let connector = tokio_rustls::TlsConnector::from(client_tls);

        // 1. Bare IP handshake (no SNI extension) must fail with unrecognized_name alert.
        let tcp_ip = tokio::net::TcpStream::connect(addr).await.unwrap();
        let ip_name = rustls::pki_types::ServerName::IpAddress(addr.ip().into());
        assert!(connector.connect(ip_name, tcp_ip).await.is_err());

        // 2. Wrong SNI hostname must fail before receiving any certificate.
        let tcp_wrong = tokio::net::TcpStream::connect(addr).await.unwrap();
        let wrong_name = rustls::pki_types::ServerName::try_from("scanner.invalid").unwrap();
        assert!(connector.connect(wrong_name, tcp_wrong).await.is_err());

        // 3. Matching SNI (`gw1.example.com`) completes handshake cleanly.
        let tcp_ok = tokio::net::TcpStream::connect(addr).await.unwrap();
        let ok_name = rustls::pki_types::ServerName::try_from("gw1.example.com").unwrap();
        assert!(connector.connect(ok_name, tcp_ok).await.is_ok());

        let _ = accept_task.await;
    }

    #[test]
    fn open_for_gateway_auto_derives_and_hot_reloads_dns_only_certificate_sans() {
        let directory = tempfile::tempdir().unwrap();
        let cert_path = directory.path().join("gw.crt");
        let key_path = directory.path().join("gw.key");

        let (cert1, key1) = generate("jp1.example.com");
        std::fs::write(&cert_path, cert1).unwrap();
        std::fs::write(&key_path, key1).unwrap();
        let resolver =
            StaticCertificateResolver::open_for_gateway(&cert_path, &key_path, Vec::new(), false)
                .unwrap();
        assert_eq!(resolver.allowed_sni(), vec!["jp1.example.com".to_owned()]);

        // Hot-reloading a renewed cert for a new domain updates the enforced SNI allowlist.
        let (cert2, key2) = generate("sg1.example.com");
        replace(&cert_path, cert2);
        replace(&key_path, key2);
        assert!(resolver.reload_if_changed().unwrap());
        assert_eq!(resolver.allowed_sni(), vec!["sg1.example.com".to_owned()]);

        // --allow-any-sni disables automatic SAN derivation.
        let unrestricted =
            StaticCertificateResolver::open_for_gateway(&cert_path, &key_path, Vec::new(), true)
                .unwrap();
        assert!(unrestricted.allowed_sni().is_empty());

        // Certificates containing an IP SAN (e.g. 127.0.0.1) or localhost-only SAN
        // stay unrestricted so IP-literal development/IP-only certs continue working.
        let ip_cert =
            rcgen::generate_simple_self_signed(vec!["gw.example.com".into(), "127.0.0.1".into()])
                .unwrap();
        let ip_cert_path = directory.path().join("ip.crt");
        let ip_key_path = directory.path().join("ip.key");
        std::fs::write(&ip_cert_path, ip_cert.cert.pem()).unwrap();
        std::fs::write(&ip_key_path, ip_cert.signing_key.serialize_pem()).unwrap();
        let ip_resolver = StaticCertificateResolver::open_for_gateway(
            &ip_cert_path,
            &ip_key_path,
            Vec::new(),
            false,
        )
        .unwrap();
        assert!(ip_resolver.allowed_sni().is_empty());
    }

    #[test]
    fn detects_p256_ca_certificates_in_chain_without_flagging_p384_ca_or_p256_leaf() {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
            PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384,
        };

        let make_ca = |cn: &str, alg: &'static rcgen::SignatureAlgorithm| {
            let mut params = CertificateParams::default();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, cn);
            params.distinguished_name = dn;
            let key = KeyPair::generate_for(alg).unwrap();
            let cert = params.self_signed(&key).unwrap();
            (cert, params, key)
        };

        // 1. P-256 leaf signed by a P-384 CA (like Let's Encrypt YE1): must NOT trigger warning.
        let (p384_ca, p384_params, p384_ca_key) = make_ca("Test P384 CA", &PKCS_ECDSA_P384_SHA384);
        let p384_issuer = Issuer::from_params(&p384_params, &p384_ca_key);
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_params = CertificateParams::new(vec!["safe.example.com".to_owned()]).unwrap();
        let p384_leaf = leaf_params.signed_by(&leaf_key, &p384_issuer).unwrap();

        let directory = tempfile::tempdir().unwrap();
        let safe_chain = directory.path().join("safe-fullchain.pem");
        let safe_key = directory.path().join("safe-key.pem");
        std::fs::write(&safe_chain, format!("{}{}", p384_leaf.pem(), p384_ca.pem())).unwrap();
        std::fs::write(&safe_key, leaf_key.serialize_pem()).unwrap();

        let safe_resolver = StaticCertificateResolver::open(&safe_chain, &safe_key).unwrap();
        assert!(!safe_resolver.expiry().has_deprecated_ca());
        let metrics = crate::ops::metrics::Metrics::default();
        safe_resolver.expiry().export(&metrics);
        assert!(metrics
            .render_prometheus()
            .contains("porta_tls_chain_deprecated_ca 0"));

        // 2. Leaf signed by an ECDSA P-256 CA: MUST detect CA subject and set gauge to 1.
        let (p256_ca, p256_params, p256_ca_key) =
            make_ca("Deprecated P256 CA", &PKCS_ECDSA_P256_SHA256);
        let p256_issuer = Issuer::from_params(&p256_params, &p256_ca_key);
        let deprecated_leaf = leaf_params.signed_by(&leaf_key, &p256_issuer).unwrap();
        let flagged =
            p256_ca_certificates_in_chain(&[deprecated_leaf.der().clone(), p256_ca.der().clone()]);
        assert_eq!(flagged, vec!["CN=Deprecated P256 CA".to_owned()]);

        let dep_chain = directory.path().join("dep-fullchain.pem");
        std::fs::write(
            &dep_chain,
            format!("{}{}", deprecated_leaf.pem(), p256_ca.pem()),
        )
        .unwrap();
        let dep_resolver = StaticCertificateResolver::open(&dep_chain, &safe_key).unwrap();
        assert!(dep_resolver.expiry().has_deprecated_ca());
        let dep_metrics = crate::ops::metrics::Metrics::default();
        dep_resolver.expiry().export(&dep_metrics);
        assert!(dep_metrics
            .render_prometheus()
            .contains("porta_tls_chain_deprecated_ca 1"));
    }

    #[tokio::test]
    async fn records_tls_sni_evasion_prometheus_metrics() {
        let directory = tempfile::tempdir().unwrap();
        let cert_path = directory.path().join("evasion.crt");
        let key_path = directory.path().join("evasion.key");
        let (certificate, private_key) = generate("gw.example.com");
        std::fs::write(&cert_path, &certificate).unwrap();
        std::fs::write(&key_path, &private_key).unwrap();

        // Resolver 1: SNI allowlist enforced (omitted SNI rejected, trailing-dot SNI accepted).
        let strict = StaticCertificateResolver::open_with_sni(
            &cert_path,
            &key_path,
            vec!["gw.example.com".into()],
        )
        .unwrap();
        let strict_metrics = crate::ops::metrics::Metrics::default();
        strict.expiry().export(&strict_metrics);

        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
            strict.server_config(vec![b"http/1.1".to_vec()]),
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept_task = tokio::spawn(async move {
            for _ in 0..5 {
                let (tcp, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                let _ = acceptor.accept(tcp).await;
            }
        });

        let client_tls = porta_client::tls::config(None, None, true).unwrap();
        let connector = tokio_rustls::TlsConnector::from(client_tls.clone());

        // 1. Omitted SNI (IP literal): rejected by strict allowlist.
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let ip_name = rustls::pki_types::ServerName::IpAddress(addr.ip().into());
        assert!(connector.connect(ip_name, tcp).await.is_err());

        // 2. Wire-level trailing-dot SNI (`gw.example.com.`): emitted via
        //    a rustls ClientHello customizer calling the client evasion helper.
        #[derive(Debug)]
        struct TrailingDotCustomizer;
        impl rustls::client::ClientHelloCustomizer for TrailingDotCustomizer {
            fn customize(&self, hello: &mut rustls::client::ClientHelloParts) {
                porta_client::evasion::apply_client_hello_evasion(
                    &mut hello.extensions,
                    porta_wire::evasion::TlsSniMode::TrailingDot,
                    0,
                );
            }
        }
        let mut dot_cfg = (*client_tls).clone();
        dot_cfg.client_hello_customizer = Some(Arc::new(TrailingDotCustomizer));
        let dot_connector = tokio_rustls::TlsConnector::from(Arc::new(dot_cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let dot_name = rustls::pki_types::ServerName::try_from("gw.example.com").unwrap();
        assert!(dot_connector.connect(dot_name, tcp).await.is_ok());

        // 3. Wrong wire-level trailing-dot SNI (`other.invalid.`): rejected by strict allowlist.
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let wrong_dot = rustls::pki_types::ServerName::try_from("other.invalid").unwrap();
        assert!(dot_connector.connect(wrong_dot, tcp).await.is_err());

        // 4. Wire-level Hex-Punycode SNI (`xn--67772e...`): accepted by strict allowlist.
        #[derive(Debug)]
        struct HexPunycodeCustomizer;
        impl rustls::client::ClientHelloCustomizer for HexPunycodeCustomizer {
            fn customize(&self, hello: &mut rustls::client::ClientHelloParts) {
                porta_client::evasion::apply_client_hello_evasion(
                    &mut hello.extensions,
                    porta_wire::evasion::TlsSniMode::HexPunycode,
                    0,
                );
            }
        }
        let mut hex_cfg = (*client_tls).clone();
        hex_cfg.client_hello_customizer = Some(Arc::new(HexPunycodeCustomizer));
        let hex_connector = tokio_rustls::TlsConnector::from(Arc::new(hex_cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let hex_name = rustls::pki_types::ServerName::try_from("gw.example.com").unwrap();
        assert!(hex_connector.connect(hex_name, tcp).await.is_ok());

        // 5. Wrong wire-level Hex-Punycode SNI (`other.invalid`): rejected by strict allowlist.
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let wrong_hex = rustls::pki_types::ServerName::try_from("other.invalid").unwrap();
        assert!(hex_connector.connect(wrong_hex, tcp).await.is_err());

        accept_task.await.unwrap();

        let rendered = strict_metrics.render_prometheus();
        assert!(
            rendered
                .contains("porta_tls_evasion_sni_total{kind=\"omitted\",outcome=\"rejected\"} 1"),
            "expected omitted/rejected=1 in:\n{rendered}"
        );
        assert!(
            rendered.contains(
                "porta_tls_evasion_sni_total{kind=\"trailing_dot\",outcome=\"accepted\"} 1"
            ),
            "expected trailing_dot/accepted=1 in:\n{rendered}"
        );
        assert!(
            rendered.contains(
                "porta_tls_evasion_sni_total{kind=\"trailing_dot\",outcome=\"rejected\"} 1"
            ),
            "expected trailing_dot/rejected=1 in:\n{rendered}"
        );
        assert!(
            rendered.contains(
                "porta_tls_evasion_sni_total{kind=\"hex_punycode\",outcome=\"accepted\"} 1"
            ),
            "expected hex_punycode/accepted=1 in:\n{rendered}"
        );
        assert!(
            rendered.contains(
                "porta_tls_evasion_sni_total{kind=\"hex_punycode\",outcome=\"rejected\"} 1"
            ),
            "expected hex_punycode/rejected=1 in:\n{rendered}"
        );

        // Resolver 2: allow_any_sni accepts omitted SNI and counts omitted/accepted.
        let open =
            StaticCertificateResolver::open_for_gateway(&cert_path, &key_path, Vec::new(), true)
                .unwrap();
        let open_metrics = crate::ops::metrics::Metrics::default();
        open.expiry().export(&open_metrics);
        let open_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
            open.server_config(vec![b"http/1.1".to_vec()]),
        ));
        let open_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open_addr = open_listener.local_addr().unwrap();
        let open_task = tokio::spawn(async move {
            let (tcp, _) = open_listener.accept().await.unwrap();
            let _ = open_acceptor.accept(tcp).await;
        });
        let tcp = tokio::net::TcpStream::connect(open_addr).await.unwrap();
        let ip_name = rustls::pki_types::ServerName::IpAddress(open_addr.ip().into());
        assert!(connector.connect(ip_name, tcp).await.is_ok());
        open_task.await.unwrap();

        let open_rendered = open_metrics.render_prometheus();
        assert!(
            open_rendered
                .contains("porta_tls_evasion_sni_total{kind=\"omitted\",outcome=\"accepted\"} 1"),
            "expected omitted/accepted=1 in:\n{open_rendered}"
        );
    }

    #[test]
    fn sni_matches_pattern_accepts_hex_punycode_exact_and_wildcard() {
        let encoded =
            porta_wire::evasion::encode_hex_punycode_sni("gw.example.com").expect("encode");
        assert!(sni_matches_pattern(&encoded, "gw.example.com"));
        assert!(sni_matches_pattern(&encoded, "*.example.com"));
        assert!(sni_matches_pattern(
            &encoded.to_uppercase(),
            "gw.example.com"
        ));
        assert!(!sni_matches_pattern(&encoded, "other.example.com"));
        assert!(!sni_matches_pattern(&encoded, "example.com"));
    }
}
