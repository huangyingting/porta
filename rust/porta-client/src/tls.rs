use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientSessionMemoryCache, EchConfig, EchMode, Resumption};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, EchConfigListBytes, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use rustls_platform_verifier::Verifier;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq as _;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum TlsConfigError {
    #[error("--insecure and --thumbprint cannot be used together")]
    InsecureWithThumbprint,
    #[error(
        "thumbprint must be a 64-digit SHA-256 value (separators and a sha256: prefix are optional)"
    )]
    InvalidThumbprint,
    #[error("TLS verification hostname {0:?} is invalid")]
    InvalidVerifyHostname(String),
    #[error("read CA file: {0}")]
    ReadCa(#[source] std::io::Error),
    #[error("CA file contains no certificates")]
    EmptyCa,
    #[error("parse CA certificate: {0}")]
    ParseCa(#[source] rustls::pki_types::pem::Error),
    #[error("configure certificate verification: {0}")]
    Configure(#[from] RustlsError),
    #[error("configure certificate roots: {0}")]
    ConfigureRoots(#[from] rustls::client::VerifierBuilderError),
    #[error("configure TLS ECH: {0}")]
    Ech(#[source] RustlsError),
}

pub fn platform_config() -> Result<Arc<ClientConfig>, TlsConfigError> {
    config(None, None, false)
}

fn shared_platform_resumption() -> Resumption {
    static STORE: OnceLock<Arc<dyn rustls::client::ClientSessionStore>> = OnceLock::new();
    let store = STORE.get_or_init(|| {
        let capacity = if cfg!(target_os = "ios") { 32 } else { 64 };
        Arc::new(ClientSessionMemoryCache::new(capacity))
    });
    Resumption::store(Arc::clone(store))
}

pub fn config(
    ca_path: Option<&Path>,
    thumbprint: Option<&str>,
    insecure: bool,
) -> Result<Arc<ClientConfig>, TlsConfigError> {
    let thumbprint = parse_thumbprint(thumbprint.unwrap_or_default())?;
    if insecure && thumbprint.is_some() {
        return Err(TlsConfigError::InsecureWithThumbprint);
    }
    let provider = Arc::new(CryptoProvider {
        kx_groups: crate::fingerprint::key_exchange_groups(),
        ..rustls::crypto::aws_lc_rs::default_provider()
    });
    let verifier: Arc<dyn ServerCertVerifier> = if insecure {
        Arc::new(CertificateVerifier::new(provider.clone(), None, None))
    } else if let Some(thumbprint) = thumbprint {
        let inner = match ca_path {
            Some(_) => Some(platform_verifier(ca_path, provider.clone())?),
            None => None,
        };
        Arc::new(CertificateVerifier::new(
            provider.clone(),
            inner,
            Some(thumbprint),
        ))
    } else {
        platform_verifier(ca_path, provider.clone())?
    };
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    // Share TLS 1.3 session ticket resumption across verified platform dials
    // so mobile/desktop reconnects skip full handshake RTTs without ever
    // sharing session caches across distinct custom-CA/pinned/insecure trust domains.
    if ca_path.is_none() && thumbprint.is_none() && !insecure {
        config.resumption = shared_platform_resumption();
    }
    Ok(Arc::new(config))
}

#[cfg(target_os = "android")]
pub type AndroidVerifierFactory =
    fn(Arc<CryptoProvider>) -> Result<Arc<dyn ServerCertVerifier>, RustlsError>;

#[cfg(target_os = "android")]
static ANDROID_VERIFIER_FACTORY: OnceLock<AndroidVerifierFactory> = OnceLock::new();

/// Registers the Android platform certificate verifier factory used when no
/// custom CA file is configured. Called once during `nativeInitialize`.
#[cfg(target_os = "android")]
pub fn register_android_platform_verifier(factory: AndroidVerifierFactory) {
    let _ = ANDROID_VERIFIER_FACTORY.set(factory);
}

fn platform_verifier(
    ca_path: Option<&Path>,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, TlsConfigError> {
    let Some(path) = ca_path else {
        #[cfg(target_os = "android")]
        if let Some(factory) = ANDROID_VERIFIER_FACTORY.get() {
            return Ok(factory(provider)?);
        }
        return Ok(Arc::new(Verifier::new(provider)?));
    };
    let data = fs::read(path).map_err(TlsConfigError::ReadCa)?;
    let certificates = CertificateDer::pem_slice_iter(&data)
        .collect::<Result<Vec<_>, _>>()
        .map_err(TlsConfigError::ParseCa)?;
    if certificates.is_empty() {
        return Err(TlsConfigError::EmptyCa);
    }
    platform_verifier_with_extra_roots(certificates, provider)
}

#[cfg(not(target_os = "android"))]
fn platform_verifier_with_extra_roots(
    certificates: Vec<CertificateDer<'static>>,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, TlsConfigError> {
    Ok(Arc::new(Verifier::new_with_extra_roots(
        certificates,
        provider,
    )?))
}

#[cfg(target_os = "android")]
fn platform_verifier_with_extra_roots(
    certificates: Vec<CertificateDer<'static>>,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, TlsConfigError> {
    let mut roots = rustls::RootCertStore::empty();
    for certificate in certificates {
        roots.add(certificate)?;
    }
    Ok(
        rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()?,
    )
}

pub fn parse_thumbprint(value: &str) -> Result<Option<[u8; 32]>, TlsConfigError> {
    if value.is_empty() {
        return Ok(None);
    }
    let mut normalized = value.trim();
    if normalized
        .get(.."sha256:".len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("sha256:"))
    {
        normalized = &normalized["sha256:".len()..];
    }
    let normalized = normalized.replace([':', '-'], "");
    let mut thumbprint = [0_u8; 32];
    if normalized.len() != thumbprint.len() * 2
        || hex::decode_to_slice(normalized, &mut thumbprint).is_err()
    {
        return Err(TlsConfigError::InvalidThumbprint);
    }
    Ok(Some(thumbprint))
}

/// Overrides the hostname verified against the server's X.509 certificate chain
/// while allowing the wire TLS `ClientHello` SNI (`ServerName`) to carry an
/// independent decoy/fronting hostname (`tls_sni`).
///
/// In TLS 1.3 (over both TCP and QUIC), the server's `Certificate` message is
/// AEAD-encrypted while `ClientHello` SNI is plaintext, so verifying against
/// `expected_host` preserves full WebPKI/pinning authenticity without exposing
/// the origin hostname to passive SNI inspection or trusting a third-party decoy.
pub fn override_verify_hostname(
    config: &mut ClientConfig,
    expected_host: &str,
) -> Result<(), TlsConfigError> {
    let trimmed = expected_host.trim().trim_matches(['[', ']']);
    let expected = ServerName::try_from(trimmed.to_owned())
        .map_err(|_| TlsConfigError::InvalidVerifyHostname(expected_host.to_owned()))?;
    let mut danger = config.dangerous();
    let inner = Arc::clone(danger.verifier());
    danger.set_certificate_verifier(Arc::new(ExpectedHostVerifier { inner, expected }));
    Ok(())
}

/// Builds a TLS 1.3 `ClientConfig` derived from `base` with RFC 9849 Encrypted
/// Client Hello (ECH) enabled for the given wire `ECHConfigList` bytes.
///
/// Preserves the caller's crypto provider, certificate verifier (including CA,
/// pinning, or custom hostname verification), ALPN protocols, certificate
/// decompressors, and resumption store while clearing any custom ClientHello
/// extension rewriter so the outer/inner HPKE transcripts remain valid.
pub fn apply_ech_config(
    base: &ClientConfig,
    ech_config_list: &[u8],
) -> Result<ClientConfig, TlsConfigError> {
    let ech = EchConfig::new(
        EchConfigListBytes::from(ech_config_list.to_vec()),
        rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
    )
    .map_err(TlsConfigError::Ech)?;
    let mut cloned = base.clone();
    let verifier = Arc::clone(cloned.dangerous().verifier());
    let mut out = ClientConfig::builder_with_provider(Arc::clone(base.crypto_provider()))
        .with_ech(EchMode::Enable(ech))
        .map_err(TlsConfigError::Ech)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    out.alpn_protocols = base.alpn_protocols.clone();
    out.cert_decompressors = base.cert_decompressors.clone();
    out.enable_sni = true;
    out.enable_early_data = base.enable_early_data;
    out.enable_secret_extraction = base.enable_secret_extraction;
    out.max_fragment_size = base.max_fragment_size;
    out.resumption = base.resumption.clone();
    out.client_hello_customizer = None;
    Ok(out)
}

#[derive(Debug)]
struct ExpectedHostVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    expected: ServerName<'static>,
}

impl ServerCertVerifier for ExpectedHostVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            &self.expected,
            ocsp_response,
            now,
        )
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner
            .verify_tls12_signature(message, certificate, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner
            .verify_tls13_signature(message, certificate, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

struct CertificateVerifier {
    provider: Arc<CryptoProvider>,
    inner: Option<Arc<dyn ServerCertVerifier>>,
    thumbprint: Option<[u8; 32]>,
}

impl CertificateVerifier {
    fn new(
        provider: Arc<CryptoProvider>,
        inner: Option<Arc<dyn ServerCertVerifier>>,
        thumbprint: Option<[u8; 32]>,
    ) -> Self {
        Self {
            provider,
            inner,
            thumbprint,
        }
    }
}

impl fmt::Debug for CertificateVerifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CertificateVerifier")
            .field("platform_verification", &self.inner.is_some())
            .field("thumbprint", &self.thumbprint.is_some())
            .finish()
    }
}

impl ServerCertVerifier for CertificateVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        if let Some(inner) = &self.inner {
            inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;
        }
        if let Some(expected) = self.thumbprint {
            let actual: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
            if !bool::from(actual.ct_eq(&expected)) {
                return Err(RustlsError::General(format!(
                    "gateway certificate SHA-256 thumbprint mismatch: got {}",
                    hex::encode(actual)
                )));
            }
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        if let Some(inner) = &self.inner {
            inner.verify_tls12_signature(message, certificate, signature)
        } else {
            rustls::crypto::verify_tls12_signature(
                message,
                certificate,
                signature,
                &self.provider.signature_verification_algorithms,
            )
        }
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        if let Some(inner) = &self.inner {
            inner.verify_tls13_signature(message, certificate, signature)
        } else {
            rustls::crypto::verify_tls13_signature(
                message,
                certificate,
                signature,
                &self.provider.signature_verification_algorithms,
            )
        }
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.as_ref().map_or_else(
            || {
                self.provider
                    .signature_verification_algorithms
                    .supported_schemes()
            },
            |inner| inner.supported_verify_schemes(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_compatible_thumbprint_forms() {
        let expected = [0xab; 32];
        let plain = "ab".repeat(32);
        assert_eq!(parse_thumbprint(&plain).unwrap(), Some(expected));
        let separated = plain
            .as_bytes()
            .chunks(2)
            .map(|chunk| std::str::from_utf8(chunk).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(
            parse_thumbprint(&format!("SHA256:{separated}")).unwrap(),
            Some(expected)
        );
        assert!(parse_thumbprint("bad").is_err());
        assert_eq!(parse_thumbprint("").unwrap(), None);
    }

    #[tokio::test]
    async fn thumbprint_pinning_verifies_self_signed_leaf_and_rejects_mismatch() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let certified =
            rcgen::generate_simple_self_signed(vec!["203.0.113.10".to_owned()]).unwrap();
        let cert_der = CertificateDer::from(certified.cert.der().to_vec());
        let expected_hex = hex::encode(Sha256::digest(cert_der.as_ref()));
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der())
                .unwrap();
        let server_cfg = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((tcp, _)) = listener.accept().await {
                    let _ = acceptor.accept(tcp).await;
                }
            }
        });

        let pinned_ok = config(None, Some(&expected_hex), false).unwrap();
        let connector_ok = tokio_rustls::TlsConnector::from(pinned_ok);
        let tcp_ok = tokio::net::TcpStream::connect(addr).await.unwrap();
        let sni = ServerName::try_from("203.0.113.10".to_owned()).unwrap();
        connector_ok
            .connect(sni.clone(), tcp_ok)
            .await
            .expect("matching SHA-256 leaf thumbprint should succeed without external CA");

        let wrong_hex = "00".repeat(32);
        let pinned_bad = config(None, Some(&wrong_hex), false).unwrap();
        let connector_bad = tokio_rustls::TlsConnector::from(pinned_bad);
        let tcp_bad = tokio::net::TcpStream::connect(addr).await.unwrap();
        let err = connector_bad
            .connect(sni, tcp_bad)
            .await
            .expect_err("mismatched SHA-256 leaf thumbprint must abort TLS handshake");
        assert!(
            err.to_string().contains("thumbprint mismatch"),
            "unexpected TLS error: {err}"
        );
    }

    #[test]
    fn apply_ech_config_accepts_valid_ech_config_list_and_rejects_malformed() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let base = config(None, None, true).unwrap();

        // Reject truncated / malformed ECHConfigList.
        assert!(apply_ech_config(&base, &[0x00, 0x04, 0xfe, 0x0d]).is_err());

        // Construct a minimal RFC 9849 ECHConfigList with a valid X25519
        // KEM (0x0020) + HKDF-SHA256 (0x0001) + AES-128-GCM (0x0001) suite.
        let mut contents = Vec::new();
        contents.push(0x01); // config_id
        contents.extend_from_slice(&0x0020u16.to_be_bytes()); // DHKEM(X25519, HKDF-SHA256)
        let pub_key = [0x42u8; 32];
        contents.extend_from_slice(&(pub_key.len() as u16).to_be_bytes());
        contents.extend_from_slice(&pub_key);
        // cipher_suites: length 4 -> (kdf=0x0001, aead=0x0001)
        contents.extend_from_slice(&4u16.to_be_bytes());
        contents.extend_from_slice(&0x0001u16.to_be_bytes());
        contents.extend_from_slice(&0x0001u16.to_be_bytes());
        contents.push(64); // maximum_name_length
        let public_name = b"public.example.com";
        contents.push(public_name.len() as u8);
        contents.extend_from_slice(public_name);
        contents.extend_from_slice(&0u16.to_be_bytes()); // extensions length = 0

        let mut cfg_entry = Vec::new();
        cfg_entry.extend_from_slice(&0xfe0du16.to_be_bytes()); // ECH version
        cfg_entry.extend_from_slice(&(contents.len() as u16).to_be_bytes());
        cfg_entry.extend_from_slice(&contents);

        let mut ech_list = Vec::new();
        ech_list.extend_from_slice(&(cfg_entry.len() as u16).to_be_bytes());
        ech_list.extend_from_slice(&cfg_entry);

        let derived = apply_ech_config(&base, &ech_list)
            .expect("valid RFC 9849 ECHConfigList should configure rustls ECH");
        assert!(derived.enable_sni);
        assert!(derived.client_hello_customizer.is_none());
    }
}
