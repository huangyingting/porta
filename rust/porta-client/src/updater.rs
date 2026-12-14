//! Cryptographically verified release manifest validation & gateway update checks.
//!
//! Pins the exact SHA-256 fingerprint of Porta's offline release-signing X.509
//! certificate (`release-signing-cert.der`), extracts its SubjectPublicKeyInfo
//! in pure Rust, verifies `SHA256SUMS.sig` over `SHA256SUMS` via `aws-lc-rs`,
//! verifies artifact SHA-256 digests, and performs atomic binary replacement
//! with `.bak` rollback.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, RSA_PKCS1_2048_8192_SHA256};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

/// Pinned SHA-256 digest of Porta's DER release-signing X.509 certificate.
pub const PINNED_RELEASE_CERT_SHA256: &str =
    "763e9e1dd32d2f6538149d7b86809af698d1f96c9e29b4e30ec35fc1a8969bd8";

const MAX_VERSION_RESPONSE_BYTES: usize = 4096;
const VERSION_CHECK_TIMEOUT: Duration = Duration::from_secs(8);

// DER OID encodings for rsaEncryption (1.2.840.113549.1.1.1) and id-ecPublicKey (1.2.840.10045.2.1).
const OID_RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("release signing certificate does not match pinned SHA-256 fingerprint")]
    CertificatePinMismatch,
    #[error("malformed X.509 certificate DER: {0}")]
    InvalidCertificate(&'static str),
    #[error("unsupported release signing key algorithm")]
    UnsupportedKeyAlgorithm,
    #[error("release manifest signature verification failed")]
    InvalidSignature,
    #[error("malformed SHA256SUMS manifest")]
    InvalidManifest,
    #[error("artifact {0:?} not found in signed SHA256SUMS manifest")]
    ArtifactMissing(String),
    #[error("SHA-256 digest mismatch for artifact {0:?}")]
    DigestMismatch(String),
    #[error("invalid gateway origin: {0}")]
    InvalidOrigin(String),
    #[error("network/TLS error: {0}")]
    Network(String),
    #[error("filesystem error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GatewayVersionInfo {
    pub latest_version: String,
    pub portal_path: String,
    pub update_available: bool,
}

#[derive(Debug)]
enum ExtractedKey<'a> {
    Rsa(&'a [u8]),
    EcdsaP256(&'a [u8]),
}

/// Compares two semantic versions (`MAJOR.MINOR.PATCH`), ignoring leading `v`
/// and build/prerelease suffixes (`+...`, `-...`).
pub fn compare_semver(a: &str, b: &str) -> Ordering {
    fn parse(raw: &str) -> [u64; 3] {
        let cleaned = raw
            .trim()
            .trim_start_matches(['v', 'V'])
            .split(['+', '-'])
            .next()
            .unwrap_or_default();
        let mut parts = cleaned.split('.');
        let major = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let minor = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        let patch = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
        [major, minor, patch]
    }
    parse(a).cmp(&parse(b))
}

pub fn is_newer_version(candidate: &str, current: &str) -> bool {
    !candidate.trim().is_empty()
        && !current.trim().is_empty()
        && compare_semver(candidate, current) == Ordering::Greater
}

/// Verifies `release-signing-cert.der` against [`PINNED_RELEASE_CERT_SHA256`],
/// verifies `sig` over `sums`, and returns the parsed `filename -> sha256_hex`
/// map.
pub fn verify_release_manifest(
    cert_der: &[u8],
    sums: &[u8],
    sig: &[u8],
) -> Result<BTreeMap<String, String>, UpdateError> {
    verify_release_manifest_with_pin(cert_der, sums, sig, PINNED_RELEASE_CERT_SHA256)
}

/// Verifies a DER certificate against `expected_cert_sha256`, verifies `sig`
/// over `sums`, and parses `SHA256SUMS`.
pub fn verify_release_manifest_with_pin(
    cert_der: &[u8],
    sums: &[u8],
    sig: &[u8],
    expected_cert_sha256: &str,
) -> Result<BTreeMap<String, String>, UpdateError> {
    let actual_pin = hex::encode(Sha256::digest(cert_der));
    if !actual_pin.eq_ignore_ascii_case(expected_cert_sha256.trim()) {
        return Err(UpdateError::CertificatePinMismatch);
    }
    let key = extract_spki_key_from_x509_der(cert_der)?;
    match key {
        ExtractedKey::Rsa(bytes) => {
            UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, bytes)
                .verify(sums, sig)
                .map_err(|_| UpdateError::InvalidSignature)?;
        }
        ExtractedKey::EcdsaP256(bytes) => {
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, bytes)
                .verify(sums, sig)
                .map_err(|_| UpdateError::InvalidSignature)?;
        }
    }
    parse_sha256sums(sums)
}

/// Verifies `bytes` match the signed SHA-256 entry for `artifact_name`.
pub fn verify_artifact_sha256(
    artifact_name: &str,
    bytes: &[u8],
    manifest: &BTreeMap<String, String>,
) -> Result<(), UpdateError> {
    let expected = manifest
        .get(artifact_name)
        .ok_or_else(|| UpdateError::ArtifactMissing(artifact_name.to_owned()))?;
    let actual = hex::encode(Sha256::digest(bytes));
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(UpdateError::DigestMismatch(artifact_name.to_owned()));
    }
    Ok(())
}

/// Atomically replaces `target` with `new_bytes`, keeping a sibling `.bak` copy
/// and rolling back if installation fails.
pub fn atomic_replace_file(target: &Path, new_bytes: &[u8]) -> Result<PathBuf, UpdateError> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("porta-client");
    let staging_path = parent.join(format!(".{file_name}.update-{}", std::process::id()));
    let backup_path = parent.join(format!("{file_name}.bak"));

    {
        let mut f = File::create(&staging_path)?;
        f.write_all(new_bytes)?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&staging_path, fs::Permissions::from_mode(0o755))?;
    }

    let had_existing = target.exists();
    if had_existing {
        let _ = fs::remove_file(&backup_path);
        fs::rename(target, &backup_path)?;
    }
    if let Err(err) = fs::rename(&staging_path, target) {
        let _ = fs::remove_file(&staging_path);
        if had_existing {
            let _ = fs::rename(&backup_path, target);
        }
        return Err(UpdateError::Io(err));
    }
    Ok(backup_path)
}

/// Queries `<origin>/v1/version` over TLS without following redirects and
/// compares against `current_version`.
pub async fn check_gateway_version(
    origin: &str,
    current_version: &str,
    tls_config: Arc<rustls::ClientConfig>,
) -> Result<GatewayVersionInfo, UpdateError> {
    let url = Url::parse(origin.trim()).map_err(|e| UpdateError::InvalidOrigin(e.to_string()))?;
    if url.scheme() != "https" {
        return Err(UpdateError::InvalidOrigin(
            "gateway URL must use https://".to_owned(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| UpdateError::InvalidOrigin("missing host".to_owned()))?;
    let port = url.port().unwrap_or(443);
    let host_header = if port == 443 {
        host.to_owned()
    } else {
        format!("{host}:{port}")
    };

    let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| UpdateError::InvalidOrigin(format!("invalid TLS host {host:?}")))?;
    let tcp = tokio::time::timeout(VERSION_CHECK_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| UpdateError::Network("connection timed out".to_owned()))?
        .map_err(|e| UpdateError::Network(e.to_string()))?;
    let connector = TlsConnector::from(tls_config);
    let mut tls = tokio::time::timeout(VERSION_CHECK_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| UpdateError::Network("TLS handshake timed out".to_owned()))?
        .map_err(|e| UpdateError::Network(e.to_string()))?;

    let req = format!(
        "GET /v1/version HTTP/1.1\r\nHost: {host_header}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    tokio::time::timeout(VERSION_CHECK_TIMEOUT, tls.write_all(req.as_bytes()))
        .await
        .map_err(|_| UpdateError::Network("write timed out".to_owned()))?
        .map_err(|e| UpdateError::Network(e.to_string()))?;

    let mut raw = Vec::with_capacity(512);
    let mut chunk = [0_u8; 512];
    loop {
        let n = tokio::time::timeout(VERSION_CHECK_TIMEOUT, tls.read(&mut chunk))
            .await
            .map_err(|_| UpdateError::Network("read timed out".to_owned()))?
            .map_err(|e| UpdateError::Network(e.to_string()))?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
        if raw.len() > MAX_VERSION_RESPONSE_BYTES {
            return Err(UpdateError::Network(
                "gateway /v1/version response exceeded limit".to_owned(),
            ));
        }
    }
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| UpdateError::Network("malformed HTTP response".to_owned()))?;
    let status_line = std::str::from_utf8(&raw[..split])
        .unwrap_or_default()
        .lines()
        .next()
        .unwrap_or_default();
    if !status_line.contains(" 200 ") {
        return Err(UpdateError::Network(format!(
            "gateway returned non-200 status for /v1/version: {status_line}"
        )));
    }
    let body: serde_json::Value = serde_json::from_slice(&raw[split + 4..])
        .map_err(|e| UpdateError::Network(format!("invalid JSON from /v1/version: {e}")))?;
    let latest_version = body
        .get("version")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| UpdateError::Network("missing version field".to_owned()))?
        .to_owned();
    let portal_path = body
        .get("portal_path")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("/portal/downloads")
        .to_owned();
    let update_available = is_newer_version(&latest_version, current_version);
    Ok(GatewayVersionInfo {
        latest_version,
        portal_path,
        update_available,
    })
}

fn parse_sha256sums(sums: &[u8]) -> Result<BTreeMap<String, String>, UpdateError> {
    let text = std::str::from_utf8(sums).map_err(|_| UpdateError::InvalidManifest)?;
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let hash = parts.next().ok_or(UpdateError::InvalidManifest)?;
        let raw_name = parts.next().ok_or(UpdateError::InvalidManifest)?;
        if parts.next().is_some()
            || hash.len() != 64
            || !hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(UpdateError::InvalidManifest);
        }
        let name = raw_name.trim_start_matches('*');
        if name.is_empty() || name.contains('/') || name.contains('\\') {
            return Err(UpdateError::InvalidManifest);
        }
        map.insert(name.to_owned(), hash.to_ascii_lowercase());
    }
    if map.is_empty() {
        return Err(UpdateError::InvalidManifest);
    }
    Ok(map)
}

fn read_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), UpdateError> {
    if input.len() < 2 {
        return Err(UpdateError::InvalidCertificate("truncated TLV"));
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, header_len) = if (len_byte & 0x80) == 0 {
        (usize::from(len_byte), 2)
    } else {
        let count = usize::from(len_byte & 0x7f);
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err(UpdateError::InvalidCertificate("invalid DER length"));
        }
        let mut len = 0_usize;
        for &b in &input[2..2 + count] {
            len = (len << 8) | usize::from(b);
        }
        (len, 2 + count)
    };
    let end = header_len
        .checked_add(len)
        .ok_or(UpdateError::InvalidCertificate("DER length overflow"))?;
    if end > input.len() {
        return Err(UpdateError::InvalidCertificate("TLV exceeds buffer"));
    }
    Ok((tag, &input[header_len..end], &input[end..]))
}

/// Extracts the public key bytes from a DER-encoded X.509 certificate's
/// `SubjectPublicKeyInfo` (supporting RSA and ECDSA P-256).
fn extract_spki_key_from_x509_der(cert_der: &[u8]) -> Result<ExtractedKey<'_>, UpdateError> {
    let (cert_tag, cert_body, _) = read_der_tlv(cert_der)?;
    if cert_tag != 0x30 {
        return Err(UpdateError::InvalidCertificate(
            "expected Certificate SEQUENCE",
        ));
    }
    let (tbs_tag, mut tbs, _) = read_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return Err(UpdateError::InvalidCertificate(
            "expected TBSCertificate SEQUENCE",
        ));
    }
    // Optional explicit [0] version tag.
    if tbs.first() == Some(&0xa0) {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    // Skip serialNumber, signature, issuer, validity, subject (5 elements).
    for _ in 0..5 {
        let (_, _, rest) = read_der_tlv(tbs)?;
        tbs = rest;
    }
    let (spki_tag, spki, _) = read_der_tlv(tbs)?;
    if spki_tag != 0x30 {
        return Err(UpdateError::InvalidCertificate(
            "expected SubjectPublicKeyInfo SEQUENCE",
        ));
    }
    let (alg_tag, alg_body, rest) = read_der_tlv(spki)?;
    if alg_tag != 0x30 {
        return Err(UpdateError::InvalidCertificate(
            "expected AlgorithmIdentifier SEQUENCE",
        ));
    }
    let (oid_tag, oid_bytes, _) = read_der_tlv(alg_body)?;
    if oid_tag != 0x06 {
        return Err(UpdateError::InvalidCertificate("expected algorithm OID"));
    }
    let (bit_tag, bit_body, _) = read_der_tlv(rest)?;
    if bit_tag != 0x03 || bit_body.len() < 2 || bit_body[0] != 0 {
        return Err(UpdateError::InvalidCertificate(
            "expected subjectPublicKey BIT STRING",
        ));
    }
    let key_bytes = &bit_body[1..];
    if oid_bytes == OID_RSA_ENCRYPTION {
        Ok(ExtractedKey::Rsa(key_bytes))
    } else if oid_bytes == OID_EC_PUBLIC_KEY {
        Ok(ExtractedKey::EcdsaP256(key_bytes))
    } else {
        Err(UpdateError::UnsupportedKeyAlgorithm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    #[test]
    fn semver_comparison_handles_prefixes_and_build_metadata() {
        assert_eq!(compare_semver("v0.1.82+1080", "0.1.82"), Ordering::Equal);
        assert!(is_newer_version("0.1.83", "0.1.82"));
        assert!(!is_newer_version("0.1.81", "0.1.82"));
        assert!(is_newer_version("0.2.0", "0.1.99"));
    }

    #[test]
    fn verifies_pinned_cert_signature_manifest_and_rejects_tampering() {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref()).unwrap();
        let rcgen_kp = rcgen::KeyPair::try_from(pkcs8.as_ref()).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["porta-release.test".to_owned()])
            .unwrap()
            .self_signed(&rcgen_kp)
            .unwrap();
        let cert_der = cert.der().as_ref();
        let cert_pin = hex::encode(Sha256::digest(cert_der));

        let binary_payload = b"porta-client-verified-binary-bytes";
        let bin_hash = hex::encode(Sha256::digest(binary_payload));
        let sums = format!("{bin_hash}  porta-client-linux-amd64\n");
        let sig = kp.sign(&rng, sums.as_bytes()).unwrap();

        let manifest =
            verify_release_manifest_with_pin(cert_der, sums.as_bytes(), sig.as_ref(), &cert_pin)
                .expect("valid manifest");
        verify_artifact_sha256("porta-client-linux-amd64", binary_payload, &manifest).unwrap();

        // Wrong pin fails immediately.
        assert!(matches!(
            verify_release_manifest(cert_der, sums.as_bytes(), sig.as_ref()),
            Err(UpdateError::CertificatePinMismatch)
        ));
        // Tampered manifest fails signature check.
        let tampered = format!("{bin_hash}  porta-client-linux-arm64\n");
        assert!(matches!(
            verify_release_manifest_with_pin(
                cert_der,
                tampered.as_bytes(),
                sig.as_ref(),
                &cert_pin
            ),
            Err(UpdateError::InvalidSignature)
        ));
        // Tampered binary fails digest check.
        assert!(matches!(
            verify_artifact_sha256("porta-client-linux-amd64", b"tampered", &manifest),
            Err(UpdateError::DigestMismatch(_))
        ));
    }

    #[test]
    fn atomic_replace_swaps_binary_and_keeps_backup() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("porta-client");
        fs::write(&target, b"old-version").unwrap();
        let backup = atomic_replace_file(&target, b"new-version").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new-version");
        assert_eq!(fs::read(&backup).unwrap(), b"old-version");
    }
}
