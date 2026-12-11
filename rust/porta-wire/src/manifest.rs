//! Signed (and optionally encrypted) dynamic gateway manifests.
//!
//! A single permanent client profile pins `manifest_key` (an ECDSA P-256 SPKI
//! public key) and optional `manifest_secret` (an AES-256-GCM key seed), plus
//! one or more bootstrap locations (in-tunnel `/v1/manifest`, Cloudflare R2 /
//! Pages, GitHub, IPFS HTTP gateways, or DNS TXT records queried over DoH).
//! Clients reject expired manifests, untrusted signatures, and rollback
//! attempts (`sequence` lower than the highest verified sequence on disk).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;

use crate::evasion::EvasionConfig;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use p256::ecdsa::signature::hazmat::{PrehashSigner as _, PrehashVerifier as _};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey as _, DecodePublicKey as _, EncodePublicKey as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

pub const MANIFEST_VERSION: u8 = 1;
pub const MANIFEST_PATH: &str = "/v1/manifest";
pub const MANIFEST_DNS_TXT_PREFIX: &str = "porta-manifest=";
pub const MANIFEST_DNS_TXT_PART_PREFIX: &str = "porta-manifest-part=";
pub const MAX_DNS_TXT_CHARACTER_STRING: usize = 255;
pub const MAX_DNS_TXT_PARTS: usize = 64;
pub const MAX_MANIFEST_BYTES: usize = 64 << 10;
pub const MAX_MANIFEST_GATEWAYS: usize = 32;
pub const MAX_GATEWAY_DIALS: usize = 8;
pub const MAX_BOOTSTRAP_URLS: usize = 16;
pub const MAX_DOH_URLS: usize = 8;
pub const MAX_MANIFEST_SIGNATURES: usize = 8;
pub const MAX_CLOCK_SKEW_SECONDS: i64 = 5 * 60;
pub const ENCRYPTED_MANIFEST_AAD: &[u8] = b"porta/manifest-enc/v1";
pub const ENCRYPTED_MANIFEST_HKDF_INFO: &[u8] = b"porta/manifest-key/v1";

const SIGNING_DOMAIN: &[u8] = b"porta/manifest/v1\0";
const MAX_PUBLIC_KEY_BYTES: usize = 256;
const MAX_SIGNATURE_BYTES: usize = 128;

pub const DEFAULT_GATEWAY_WEIGHT: u16 = 100;

const fn default_weight() -> u16 {
    DEFAULT_GATEWAY_WEIGHT
}

const fn default_version() -> u8 {
    MANIFEST_VERSION
}

/// Per-gateway transport hint advertised in a manifest or profile URI.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManifestTransport {
    #[default]
    Auto,
    /// Race HTTP/2 immediately or prefer HTTP/2 on UDP-throttled networks
    /// (such as cross-border GFW links).
    PreferH2,
    H3,
    H2,
    /// RFC 6455 WebSocket upgrade at `/v1/ws`, compatible with CDN/reverse
    /// proxies (Cloudflare Anycast + ECH).
    Ws,
}

impl ManifestTransport {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::PreferH2 => "prefer_h2",
            Self::H3 => "h3",
            Self::H2 => "h2",
            Self::Ws => "ws",
        }
    }
}

impl fmt::Display for ManifestTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for ManifestTransport {
    type Err = ManifestError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok(Self::Auto),
            "prefer_h2" | "prefer-h2" => Ok(Self::PreferH2),
            "h3" | "http3" => Ok(Self::H3),
            "h2" | "http2" => Ok(Self::H2),
            "ws" | "websocket" => Ok(Self::Ws),
            _ => Err(ManifestError::InvalidTransport),
        }
    }
}

/// One gateway entry in a [`Manifest`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ManifestGateway {
    /// Canonical HTTPS origin, e.g. `https://hk1.example.com`.
    pub url: String,
    /// Optional region tag (e.g. `hk`, `jp`, `sg`, `us`) for observability.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub region: String,
    /// Relative capacity weight in `0..=1000` (default `100`; `0` places the
    /// gateway in drain/standby mode behind positive-weight gateways).
    #[serde(default = "default_weight")]
    pub weight: u16,
    /// Recommended transport mode for reaching this gateway.
    #[serde(default)]
    pub transport: ManifestTransport,
    /// Pre-resolved dial endpoints or dedicated relay `IP:PORT` addresses.
    /// When non-empty, clients can connect without resolving DNS first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dial: Vec<SocketAddr>,
    /// Optional SHA-256 hex certificate thumbprint for privately signed nodes.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub thumbprint: String,
    /// Optional TLS `ClientHello` SNI override (DNS hostname) for SNI cloaking
    /// against stateful middleboxes; the server's TLS 1.3 encrypted certificate
    /// is still verified against `url`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sni: String,
    /// Optional custom WebSocket upgrade path (e.g. `/api/v2/realtime`) replacing
    /// the default `/v1/ws` path to blend into site/CDN URL namespaces.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ws_path: String,
    /// Optional wire-level DPI evasion hint for reaching this gateway.
    #[serde(default, skip_serializing_if = "EvasionConfig::is_default")]
    pub evasion: EvasionConfig,
    /// Optional base64-encoded RFC 9849 `ECHConfigList` for encrypting the
    /// TLS ClientHello SNI without relying on DNS `HTTPS` RR discovery.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ech_config: String,
}

/// Verified dynamic endpoint manifest payload.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Manifest {
    #[serde(default = "default_version")]
    pub version: u8,
    /// Monotonic revision number; clients refuse manifests older than their
    /// cached sequence.
    pub sequence: u64,
    /// Creation timestamp (Unix seconds).
    pub issued_at: i64,
    /// Expiration timestamp (Unix seconds).
    pub expires_at: i64,
    pub gateways: Vec<ManifestGateway>,
    /// Additional HTTPS URLs or `dns:<domain>` TXT names where future
    /// manifests are published.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bootstrap_urls: Vec<String>,
    /// Numeric-IP DoH endpoints (e.g. `https://1.1.1.1/dns-query`) clients
    /// may use when UDP/53 is poisoned.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub doh_urls: Vec<String>,
}

/// Additional signature entry attached during zero-downtime manifest key
/// rotation so profiles pinning either the retiring or incoming key verify.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ManifestSignature {
    /// Base64url-encoded (no padding) SPKI DER P-256 public key.
    pub public_key: String,
    /// Base64url-encoded (no padding) DER ECDSA P-256 SHA-256 signature.
    pub signature: String,
}

/// Detached-style P-256 signed manifest envelope.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SignedManifest {
    /// Base64url-encoded (no padding) JSON [`Manifest`] bytes.
    pub payload: String,
    /// Base64url-encoded (no padding) SPKI DER P-256 public key.
    pub public_key: String,
    /// Base64url-encoded (no padding) DER ECDSA P-256 SHA-256 signature.
    pub signature: String,
    /// Optional additional signatures for seamless key rotation; omitted when
    /// empty so single-key manifests stay wire-identical for older clients.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub signatures: Vec<ManifestSignature>,
}

/// Optional outer AES-256-GCM envelope hiding gateway hostnames and IPs on
/// public mirrors (Cloudflare R2, GitHub, IPFS, DNS TXT).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedManifest {
    pub v: u8,
    /// Base64url-encoded 12-byte nonce.
    pub nonce: String,
    /// Base64url-encoded ciphertext + 16-byte authentication tag of a JSON
    /// [`SignedManifest`].
    pub ciphertext: String,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum ManifestError {
    #[error("manifest version is unsupported")]
    UnsupportedVersion,
    #[error("manifest is too large")]
    TooLarge,
    #[error("manifest public key is invalid")]
    InvalidPublicKey,
    #[error("manifest public key does not match the pinned key")]
    UntrustedPublicKey,
    #[error("manifest signature is invalid")]
    InvalidSignature,
    #[error("manifest payload encoding is invalid")]
    InvalidPayloadEncoding,
    #[error("manifest encryption envelope is invalid")]
    InvalidEncryption,
    #[error("manifest timestamp is invalid or in the future")]
    InvalidTimestamp,
    #[error("manifest has expired")]
    Expired,
    #[error("manifest sequence {got} is older than cached sequence {min}")]
    Rollback { got: u64, min: u64 },
    #[error("manifest must list between 1 and {MAX_MANIFEST_GATEWAYS} gateways")]
    InvalidGatewayCount,
    #[error("manifest gateway URL is invalid: {0}")]
    InvalidGatewayUrl(String),
    #[error("manifest gateway weight must be between 0 and 1000")]
    InvalidWeight,
    #[error("manifest gateway dial address is invalid")]
    InvalidDialAddress,
    #[error("manifest gateway thumbprint must be 64 hex characters")]
    InvalidThumbprint,
    #[error("manifest gateway TLS SNI hostname is invalid")]
    InvalidGatewaySni,
    #[error("manifest gateway WebSocket path is invalid")]
    InvalidGatewayWsPath,
    #[error("manifest gateway evasion configuration is invalid")]
    InvalidGatewayEvasion,
    #[error("manifest transport is invalid")]
    InvalidTransport,
    #[error("manifest bootstrap or DoH URL list is invalid")]
    InvalidBootstrapUrl,
    #[error("manifest signing key is invalid")]
    InvalidSigningKey,
}

impl Manifest {
    /// Validates structural invariants, freshness at `now_unix`, and optional
    /// anti-rollback `min_sequence`.
    pub fn validate(&self, now_unix: i64, min_sequence: Option<u64>) -> Result<(), ManifestError> {
        if self.version != MANIFEST_VERSION {
            return Err(ManifestError::UnsupportedVersion);
        }
        if self.issued_at > now_unix.saturating_add(MAX_CLOCK_SKEW_SECONDS)
            || self.expires_at <= self.issued_at
        {
            return Err(ManifestError::InvalidTimestamp);
        }
        if self.expires_at <= now_unix.saturating_sub(MAX_CLOCK_SKEW_SECONDS) {
            return Err(ManifestError::Expired);
        }
        if let Some(min) = min_sequence {
            if self.sequence < min {
                return Err(ManifestError::Rollback {
                    got: self.sequence,
                    min,
                });
            }
        }
        if self.gateways.is_empty() || self.gateways.len() > MAX_MANIFEST_GATEWAYS {
            return Err(ManifestError::InvalidGatewayCount);
        }
        for gateway in &self.gateways {
            if !valid_https_origin(&gateway.url) {
                return Err(ManifestError::InvalidGatewayUrl(gateway.url.clone()));
            }
            if gateway.region.len() > 32 || gateway.region.chars().any(char::is_control) {
                return Err(ManifestError::InvalidGatewayUrl(gateway.url.clone()));
            }
            if gateway.weight > 1000 {
                return Err(ManifestError::InvalidWeight);
            }
            if gateway.dial.len() > MAX_GATEWAY_DIALS
                || gateway.dial.iter().any(|addr| !valid_unicast_socket(*addr))
            {
                return Err(ManifestError::InvalidDialAddress);
            }
            if !gateway.thumbprint.is_empty() && !valid_sha256_hex(&gateway.thumbprint) {
                return Err(ManifestError::InvalidThumbprint);
            }
            if !gateway.sni.is_empty() && !valid_tls_sni_host(&gateway.sni) {
                return Err(ManifestError::InvalidGatewaySni);
            }
            if !gateway.ws_path.is_empty() && !valid_ws_path(&gateway.ws_path) {
                return Err(ManifestError::InvalidGatewayWsPath);
            }
            gateway
                .evasion
                .validate()
                .map_err(|_| ManifestError::InvalidGatewayEvasion)?;
            if !gateway.ech_config.is_empty()
                && !crate::evasion::valid_ech_config_base64(&gateway.ech_config)
            {
                return Err(ManifestError::InvalidGatewayEvasion);
            }
        }
        if self.bootstrap_urls.len() > MAX_BOOTSTRAP_URLS
            || self
                .bootstrap_urls
                .iter()
                .any(|entry| !valid_bootstrap_source(entry))
        {
            return Err(ManifestError::InvalidBootstrapUrl);
        }
        if self.doh_urls.len() > MAX_DOH_URLS
            || self.doh_urls.iter().any(|entry| !valid_https_url(entry))
        {
            return Err(ManifestError::InvalidBootstrapUrl);
        }
        Ok(())
    }
}

/// Domain-separated message signed by the manifest P-256 key.
pub fn signature_message(payload_bytes: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(SIGNING_DOMAIN.len() + payload_bytes.len());
    message.extend_from_slice(SIGNING_DOMAIN);
    message.extend_from_slice(payload_bytes);
    message
}

/// Parses a PKCS#8 PEM or base64url DER P-256 signing key.
pub fn parse_signing_key(input: &str) -> Result<SigningKey, ManifestError> {
    let trimmed = input.trim();
    if trimmed.starts_with("-----BEGIN ") {
        return SigningKey::from_pkcs8_pem(trimmed).map_err(|_| ManifestError::InvalidSigningKey);
    }
    let der = URL_SAFE_NO_PAD
        .decode(trimmed)
        .map_err(|_| ManifestError::InvalidSigningKey)?;
    SigningKey::from_pkcs8_der(&der).map_err(|_| ManifestError::InvalidSigningKey)
}

/// Encodes a P-256 verifying key as base64url SPKI DER (`manifest_key`).
pub fn encode_verifying_key(key: &VerifyingKey) -> Result<String, ManifestError> {
    let spki = key
        .to_public_key_der()
        .map_err(|_| ManifestError::InvalidPublicKey)?;
    Ok(URL_SAFE_NO_PAD.encode(spki.as_bytes()))
}

/// Parses a base64url SPKI DER P-256 verifying key.
pub fn parse_verifying_key(encoded: &str) -> Result<(VerifyingKey, Vec<u8>), ManifestError> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PUBLIC_KEY_BYTES * 2 {
        return Err(ManifestError::InvalidPublicKey);
    }
    let der = URL_SAFE_NO_PAD
        .decode(trimmed)
        .map_err(|_| ManifestError::InvalidPublicKey)?;
    if der.len() > MAX_PUBLIC_KEY_BYTES {
        return Err(ManifestError::InvalidPublicKey);
    }
    let key =
        VerifyingKey::from_public_key_der(&der).map_err(|_| ManifestError::InvalidPublicKey)?;
    let canonical = key
        .to_public_key_der()
        .map_err(|_| ManifestError::InvalidPublicKey)?
        .into_vec();
    Ok((key, canonical))
}

/// Parses one or more comma-separated base64url SPKI DER P-256 verifying keys
/// (`K1` or `K1,K2` during key rotation, up to [`MAX_MANIFEST_SIGNATURES`]).
pub fn parse_verifying_keys(encoded: &str) -> Result<Vec<(VerifyingKey, Vec<u8>)>, ManifestError> {
    let mut keys = Vec::new();
    for item in encoded.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            return Err(ManifestError::InvalidPublicKey);
        }
        if keys.len() >= MAX_MANIFEST_SIGNATURES {
            return Err(ManifestError::InvalidPublicKey);
        }
        let (key, canonical) = parse_verifying_key(trimmed)?;
        if !keys.iter().any(|(_, existing)| existing == &canonical) {
            keys.push((key, canonical));
        }
    }
    if keys.is_empty() {
        return Err(ManifestError::InvalidPublicKey);
    }
    Ok(keys)
}

/// Signs raw JSON `payload_bytes` with `signing_key`.
pub fn sign_payload(
    signing_key: &SigningKey,
    payload_bytes: &[u8],
) -> Result<SignedManifest, ManifestError> {
    sign_payload_with_extra_keys(signing_key, &[], payload_bytes)
}

/// Signs raw JSON `payload_bytes` with `signing_key` and optional `extra_keys`
/// so rolling key rotations keep both older and newer pinned profiles working.
pub fn sign_payload_with_extra_keys(
    signing_key: &SigningKey,
    extra_keys: &[SigningKey],
    payload_bytes: &[u8],
) -> Result<SignedManifest, ManifestError> {
    if payload_bytes.is_empty() || payload_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(ManifestError::TooLarge);
    }
    if extra_keys.len() > MAX_MANIFEST_SIGNATURES {
        return Err(ManifestError::InvalidSigningKey);
    }
    let public_key = encode_verifying_key(signing_key.verifying_key())?;
    let digest = Sha256::digest(signature_message(payload_bytes));
    let signature: Signature = signing_key
        .sign_prehash(&digest)
        .map_err(|_| ManifestError::InvalidSigningKey)?;
    let mut signatures = Vec::new();
    for extra in extra_keys {
        let extra_pub = encode_verifying_key(extra.verifying_key())?;
        if extra_pub == public_key
            || signatures
                .iter()
                .any(|entry: &ManifestSignature| entry.public_key == extra_pub)
        {
            continue;
        }
        let extra_sig: Signature = extra
            .sign_prehash(&digest)
            .map_err(|_| ManifestError::InvalidSigningKey)?;
        signatures.push(ManifestSignature {
            public_key: extra_pub,
            signature: URL_SAFE_NO_PAD.encode(extra_sig.to_der().as_bytes()),
        });
    }
    Ok(SignedManifest {
        payload: URL_SAFE_NO_PAD.encode(payload_bytes),
        public_key,
        signature: URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
        signatures,
    })
}

fn decode_der_signature(encoded: &str) -> Result<Signature, ManifestError> {
    if encoded.len() > MAX_SIGNATURE_BYTES * 2 {
        return Err(ManifestError::InvalidSignature);
    }
    let signature_der = URL_SAFE_NO_PAD
        .decode(encoded.trim())
        .map_err(|_| ManifestError::InvalidSignature)?;
    Signature::from_der(&signature_der).map_err(|_| ManifestError::InvalidSignature)
}

/// Verifies `signed` against one or more comma-separated trusted SPKI keys in
/// `trusted_public_key_b64` and returns the raw verified payload bytes.
pub fn verify_signed_payload(
    signed: &SignedManifest,
    trusted_public_key_b64: &str,
) -> Result<Vec<u8>, ManifestError> {
    let trusted_keys = parse_verifying_keys(trusted_public_key_b64)?;
    if signed.signatures.len() > MAX_MANIFEST_SIGNATURES {
        return Err(ManifestError::TooLarge);
    }
    if signed.payload.is_empty() || signed.payload.len() > MAX_MANIFEST_BYTES * 4 / 3 + 4 {
        return Err(ManifestError::TooLarge);
    }
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(signed.payload.trim())
        .map_err(|_| ManifestError::InvalidPayloadEncoding)?;
    if payload_bytes.is_empty() || payload_bytes.len() > MAX_MANIFEST_BYTES {
        return Err(ManifestError::TooLarge);
    }
    let digest = Sha256::digest(signature_message(&payload_bytes));
    let mut verified_any = false;
    for (pub_b64, sig_b64) in std::iter::once((&signed.public_key, &signed.signature)).chain(
        signed
            .signatures
            .iter()
            .map(|entry| (&entry.public_key, &entry.signature)),
    ) {
        let (_, presented_spki) = parse_verifying_key(pub_b64)?;
        let signature = decode_der_signature(sig_b64)?;
        if let Some((trusted_key, _)) = trusted_keys
            .iter()
            .find(|(_, trusted_spki)| trusted_spki == &presented_spki)
        {
            trusted_key
                .verify_prehash(&digest, &signature)
                .map_err(|_| ManifestError::InvalidSignature)?;
            verified_any = true;
        }
    }
    if !verified_any {
        return Err(ManifestError::UntrustedPublicKey);
    }
    Ok(payload_bytes)
}

pub fn valid_unicast_socket(address: SocketAddr) -> bool {
    if address.port() == 0 {
        return false;
    }
    match address.ip() {
        IpAddr::V4(ip) => !ip.is_unspecified() && !ip.is_multicast() && ip != Ipv4Addr::BROADCAST,
        IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_multicast(),
    }
}

pub fn valid_https_origin(value: &str) -> bool {
    if value.len() > 512
        || value.trim() != value
        || !value.starts_with("https://")
        || value.contains('?')
        || value.contains('#')
        || value.contains('@')
    {
        return false;
    }
    let Some(authority) = value.strip_prefix("https://") else {
        return false;
    };
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.is_empty() || authority.contains('/') {
        return false;
    }
    let (host, port) = if authority.starts_with('[') {
        let Some(close) = authority.find(']') else {
            return false;
        };
        let host = &authority[1..close];
        if !host.contains(':') || host.parse::<IpAddr>().ok().is_none_or(|ip| ip.is_ipv4()) {
            return false;
        }
        let suffix = &authority[close + 1..];
        let port = if suffix.is_empty() {
            None
        } else {
            let Some(port) = suffix.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()) else {
                return false;
            };
            Some(port)
        };
        (host, port)
    } else {
        if authority.matches(':').count() > 1 {
            return false;
        }
        match authority.rsplit_once(':') {
            Some((host, port)) => {
                let Ok(port) = port.parse::<u16>() else {
                    return false;
                };
                (host, Some(port))
            }
            None => (authority, None),
        }
    };
    if port == Some(0) || host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    host.trim_end_matches('.').split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Validates an RFC 6066 TLS SNI DNS hostname (non-empty, `<= 253` ASCII
/// bytes, no trailing dot or IP literal, valid LDH labels).
pub fn valid_tls_sni_host(value: &str) -> bool {
    if value.is_empty()
        || value.len() > 253
        || value.trim() != value
        || value.ends_with('.')
        || value.parse::<IpAddr>().is_ok()
    {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Validates a custom WebSocket upgrade URI path (`/...`, `2..=128` ASCII
/// bytes, non-empty normalized segments with URL-unreserved characters only,
/// no query/fragment/dot-segments/CRLF).
pub fn valid_ws_path(value: &str) -> bool {
    if value.len() < 2 || value.len() > 128 || value.trim() != value || !value.starts_with('/') {
        return false;
    }
    value[1..].split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
    })
}

pub fn valid_https_url(value: &str) -> bool {
    if value.len() > 1024
        || value.trim() != value
        || !value.starts_with("https://")
        || value.contains('#')
        || value.contains('@')
        || value.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let rest = &value["https://".len()..];
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    valid_https_origin(&format!("https://{}", &rest[..end]))
}

/// Prefix for an offline/zero-network gzipped + base64url-encoded signed or
/// encrypted manifest embedded directly inside `porta://profile?...` URIs.
pub const INLINE_MANIFEST_PREFIX: &str = "inline:";

/// Maximum UTF-8 byte length of an `inline:<base64url>` manifest bootstrap
/// source so multi-gateway manifests remain bounded in setup links.
pub const MAX_INLINE_MANIFEST_SOURCE_LEN: usize = 8192;

pub fn valid_bootstrap_source(value: &str) -> bool {
    if let Some(domain) = value.strip_prefix("dns:") {
        return !domain.is_empty()
            && domain.len() <= 253
            && domain.trim_end_matches('.').split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            });
    }
    if let Some(encoded) = value.strip_prefix(INLINE_MANIFEST_PREFIX) {
        return encoded.len() >= 16
            && value.len() <= MAX_INLINE_MANIFEST_SOURCE_LEN
            && encoded.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'+' | b'/' | b'=')
            });
    }
    valid_https_url(value)
}

pub fn normalize_sha256_thumbprint(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let without_prefix = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    let mut normalized = String::with_capacity(64);
    for ch in without_prefix.chars() {
        if ch == ':' {
            continue;
        }
        if !ch.is_ascii_hexdigit() {
            return None;
        }
        normalized.push(ch.to_ascii_lowercase());
    }
    (normalized.len() == 64).then_some(normalized)
}

fn valid_sha256_hex(value: &str) -> bool {
    normalize_sha256_thumbprint(value).is_some()
}

const DNS_TXT_PART_CHUNK_LEN: usize = 220;

/// Encodes a signed or encrypted manifest JSON document into one or more DNS
/// `TXT` record values, each guaranteed to fit within a single 255-octet RFC
/// 1035 `<character-string>` so operators can publish large multi-gateway
/// manifests on any DNS provider (Cloudflare, DNSPod, Aliyun, Route53, BIND)
/// even when records are returned in arbitrary RRset order.
pub fn encode_dns_txt_records(document: &str) -> Result<Vec<String>, ManifestError> {
    let trimmed = document.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_MANIFEST_BYTES * 2 {
        return Err(ManifestError::TooLarge);
    }
    let encoded = URL_SAFE_NO_PAD.encode(trimmed.as_bytes());
    let single = format!("{MANIFEST_DNS_TXT_PREFIX}{encoded}");
    if single.len() <= MAX_DNS_TXT_CHARACTER_STRING {
        return Ok(vec![single]);
    }
    let chunks: Vec<&str> = encoded
        .as_bytes()
        .chunks(DNS_TXT_PART_CHUNK_LEN)
        .map(|slice| std::str::from_utf8(slice).expect("base64url is ASCII"))
        .collect();
    if chunks.is_empty() || chunks.len() > MAX_DNS_TXT_PARTS {
        return Err(ManifestError::TooLarge);
    }
    let total = chunks.len();
    let records = chunks
        .into_iter()
        .enumerate()
        .map(|(idx, chunk)| format!("{MANIFEST_DNS_TXT_PART_PREFIX}{}/{total}:{chunk}", idx + 1))
        .collect();
    Ok(records)
}

/// Formats an arbitrary ASCII `TXT` value as RFC 1035 zone-file quoted
/// `<character-string>` segments (`<= 255` octets each).
pub fn format_dns_txt_zone_rdata(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return "\"\"".to_owned();
    }
    let mut parts = Vec::new();
    let bytes = trimmed.as_bytes();
    let mut cursor = 0;
    while cursor < bytes.len() {
        let mut end = (cursor + MAX_DNS_TXT_CHARACTER_STRING).min(bytes.len());
        while end > cursor && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        if end == cursor {
            break;
        }
        let seg = &trimmed[cursor..end];
        let escaped = seg.replace('\\', "\\\\").replace('"', "\\\"");
        parts.push(format!("\"{escaped}\""));
        cursor = end;
    }
    parts.join(" ")
}

fn normalize_txt_record(raw: &str) -> String {
    let trimmed = raw.trim();
    if !(trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2) {
        return trimmed.to_owned();
    }
    let mut out = String::with_capacity(trimmed.len());
    let mut chars = trimmed.chars().peekable();
    let mut in_quotes = false;
    while let Some(ch) = chars.next() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '\\' if in_quotes => {
                if let Some(escaped) = chars.next() {
                    out.push(escaped);
                }
            }
            c if in_quotes => out.push(c),
            c if c.is_whitespace() => {}
            _ => return trimmed.to_owned(),
        }
    }
    if in_quotes {
        trimmed.to_owned()
    } else {
        out
    }
}

fn decode_manifest_txt_payload(encoded: &str) -> Option<String> {
    let trimmed = encoded.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_MANIFEST_BYTES * 3 {
        return None;
    }
    if trimmed.starts_with('{') {
        return Some(trimmed.to_owned());
    }
    use base64::engine::general_purpose::{STANDARD, URL_SAFE};
    let bytes = URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .ok()?;
    if bytes.len() > MAX_MANIFEST_BYTES * 2 {
        return None;
    }
    let text = String::from_utf8(bytes).ok()?;
    text.trim_start().starts_with('{').then_some(text)
}

/// Extracts and reassembles all candidate Porta manifest JSON documents from a
/// DNS `TXT` RRset, supporting:
/// - single-record `porta-manifest=<base64url>` (including multi-string RFC 1035
///   RDATA and accidentally double-quoted zone strings), and
/// - multi-record `porta-manifest-part=<i>/<total>:<chunk>` split across up to
///   [`MAX_DNS_TXT_PARTS`] sibling `TXT` records returned in any order.
pub fn extract_dns_txt_manifests(records: &[String]) -> Vec<String> {
    use std::collections::BTreeMap;

    let mut candidates = Vec::new();
    let mut parts_by_total: BTreeMap<usize, BTreeMap<usize, String>> = BTreeMap::new();
    let mut conflicted_totals: std::collections::BTreeSet<usize> =
        std::collections::BTreeSet::new();

    for raw in records {
        let normalized = normalize_txt_record(raw);
        let trimmed = normalized.trim();
        if let Some(rest) = trimmed.strip_prefix(MANIFEST_DNS_TXT_PART_PREFIX) {
            let Some((header, chunk)) = rest.split_once(':') else {
                continue;
            };
            let Some((idx_str, total_str)) = header.split_once('/') else {
                continue;
            };
            let (Ok(idx), Ok(total)) = (idx_str.parse::<usize>(), total_str.parse::<usize>())
            else {
                continue;
            };
            let chunk = chunk.trim();
            if idx == 0
                || total == 0
                || idx > total
                || total > MAX_DNS_TXT_PARTS
                || chunk.is_empty()
                || chunk.len() > MAX_MANIFEST_BYTES * 2
            {
                continue;
            }
            let bucket = parts_by_total.entry(total).or_default();
            if let Some(existing) = bucket.get(&idx) {
                if existing != chunk {
                    conflicted_totals.insert(total);
                }
            } else {
                bucket.insert(idx, chunk.to_owned());
            }
            continue;
        }
        let body = if let Some(stripped) = trimmed.strip_prefix(MANIFEST_DNS_TXT_PREFIX) {
            stripped
        } else if trimmed.starts_with('{') {
            trimmed
        } else {
            continue;
        };
        if let Some(json) = decode_manifest_txt_payload(body) {
            if !candidates.contains(&json) {
                candidates.push(json);
            }
        }
    }

    for (total, parts) in parts_by_total {
        if conflicted_totals.contains(&total) || parts.len() != total {
            continue;
        }
        let mut combined = String::new();
        let mut complete = true;
        for idx in 1..=total {
            match parts.get(&idx) {
                Some(chunk) => {
                    if combined.len() + chunk.len() > MAX_MANIFEST_BYTES * 3 {
                        complete = false;
                        break;
                    }
                    combined.push_str(chunk);
                }
                None => {
                    complete = false;
                    break;
                }
            }
        }
        if complete {
            if let Some(json) = decode_manifest_txt_payload(&combined) {
                if !candidates.contains(&json) {
                    candidates.push(json);
                }
            }
        }
    }

    candidates
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_PKCS8_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg0m2vL1uA9k1r4p3W
xZ8H6Y5t7N2mK0qP4vR8sC1jF9ehRANCAATk9u7L4mP2xQ8vW1nK5rT9yH3jC6fD
0gB2sL7pM4wN8qR1tY5vZ3xC6bN9mK2pQ4wR7tY0uI3oP6aS9dF2gH5j
-----END PRIVATE KEY-----";

    fn sample_signing_key() -> SigningKey {
        SigningKey::from_bytes((&[0x42_u8; 32]).into()).unwrap()
    }

    #[test]
    fn sign_verify_and_anti_rollback_round_trip() {
        let _ = SAMPLE_PKCS8_PEM;
        let key = sample_signing_key();
        let pub_b64 = encode_verifying_key(key.verifying_key()).unwrap();
        let manifest = Manifest {
            version: 1,
            sequence: 10,
            issued_at: 1_700_000_000,
            expires_at: 1_700_086_400,
            gateways: vec![
                ManifestGateway {
                    url: "https://hk1.example.com".into(),
                    region: "hk".into(),
                    weight: 200,
                    transport: ManifestTransport::PreferH2,
                    dial: vec!["203.0.113.10:443".parse().unwrap()],
                    thumbprint: String::new(),
                    sni: "cdn.benign.example.com".into(),
                    ws_path: String::new(),
                    evasion: Default::default(),
                    ech_config: String::new(),
                },
                ManifestGateway {
                    url: "https://cdn.example.com".into(),
                    region: "anycast".into(),
                    weight: 50,
                    transport: ManifestTransport::Ws,
                    dial: Vec::new(),
                    thumbprint: String::new(),
                    sni: String::new(),
                    ws_path: "/api/v2/realtime".into(),
                    evasion: Default::default(),
                    ech_config: String::new(),
                },
            ],
            bootstrap_urls: vec![
                "https://pub.r2.dev/manifest.json".into(),
                "dns:_porta.example.com".into(),
            ],
            doh_urls: vec!["https://1.1.1.1/dns-query".into()],
        };
        let bytes = serde_json::to_vec(&manifest).unwrap();
        let signed = sign_payload(&key, &bytes).unwrap();
        let verified_bytes = verify_signed_payload(&signed, &pub_b64).unwrap();
        let decoded: Manifest = serde_json::from_slice(&verified_bytes).unwrap();
        assert_eq!(decoded, manifest);
        decoded.validate(1_700_001_000, Some(10)).unwrap();
        assert_eq!(
            decoded.validate(1_700_001_000, Some(11)),
            Err(ManifestError::Rollback { got: 10, min: 11 })
        );
        assert_eq!(
            decoded.validate(1_700_100_000, None),
            Err(ManifestError::Expired)
        );

        let wrong_key = SigningKey::from_bytes((&[0x24_u8; 32]).into()).unwrap();
        let wrong_pub = encode_verifying_key(wrong_key.verifying_key()).unwrap();
        assert_eq!(
            verify_signed_payload(&signed, &wrong_pub),
            Err(ManifestError::UntrustedPublicKey)
        );

        let mut tampered = signed.clone();
        tampered.payload = URL_SAFE_NO_PAD.encode(b"{}");
        assert_eq!(
            verify_signed_payload(&tampered, &pub_b64),
            Err(ManifestError::InvalidSignature)
        );
    }

    #[test]
    fn dual_signed_manifest_supports_zero_downtime_key_rotation_and_drain_weight() {
        let old_key = SigningKey::from_bytes((&[0x11_u8; 32]).into()).unwrap();
        let new_key = SigningKey::from_bytes((&[0x22_u8; 32]).into()).unwrap();
        let old_pub = encode_verifying_key(old_key.verifying_key()).unwrap();
        let new_pub = encode_verifying_key(new_key.verifying_key()).unwrap();
        let dual_pub = format!("{old_pub},{new_pub}");

        let manifest = Manifest {
            version: 1,
            sequence: 42,
            issued_at: 1_700_000_000,
            expires_at: 1_700_086_400,
            gateways: vec![
                ManifestGateway {
                    url: "https://hk1.example.com".into(),
                    region: "hk".into(),
                    weight: 0, // drain/standby
                    transport: ManifestTransport::PreferH2,
                    dial: Vec::new(),
                    thumbprint: String::new(),
                    sni: String::new(),
                    ws_path: String::new(),
                    evasion: Default::default(),
                    ech_config: String::new(),
                },
                ManifestGateway {
                    url: "https://jp1.example.com".into(),
                    region: "jp".into(),
                    weight: 100,
                    transport: ManifestTransport::Auto,
                    dial: Vec::new(),
                    thumbprint: String::new(),
                    sni: String::new(),
                    ws_path: String::new(),
                    evasion: Default::default(),
                    ech_config: String::new(),
                },
            ],
            bootstrap_urls: Vec::new(),
            doh_urls: Vec::new(),
        };
        manifest.validate(1_700_000_100, None).unwrap();
        let bytes = serde_json::to_vec(&manifest).unwrap();

        // Phase 1/2: manifest is dual-signed (new primary + retiring secondary).
        let dual_signed =
            sign_payload_with_extra_keys(&new_key, std::slice::from_ref(&old_key), &bytes).unwrap();
        assert_eq!(dual_signed.signatures.len(), 1);
        assert_eq!(
            verify_signed_payload(&dual_signed, &old_pub).unwrap(),
            bytes
        );
        assert_eq!(
            verify_signed_payload(&dual_signed, &new_pub).unwrap(),
            bytes
        );
        assert_eq!(
            verify_signed_payload(&dual_signed, &dual_pub).unwrap(),
            bytes
        );

        // Phase 3: old key retired; dual-pinned clients verify with new key alone.
        let new_only = sign_payload(&new_key, &bytes).unwrap();
        assert!(!serde_json::to_string(&new_only)
            .unwrap()
            .contains("\"signatures\""));
        assert_eq!(verify_signed_payload(&new_only, &dual_pub).unwrap(), bytes);
        assert_eq!(
            verify_signed_payload(&new_only, &old_pub),
            Err(ManifestError::UntrustedPublicKey)
        );
    }

    #[test]
    fn dns_txt_chunking_reassembles_out_of_order_and_rejects_conflicting_parts() {
        let small = r#"{"v":1,"s":"tiny"}"#;
        let small_records = encode_dns_txt_records(small).unwrap();
        assert_eq!(small_records.len(), 1);
        assert!(small_records[0].starts_with(MANIFEST_DNS_TXT_PREFIX));
        assert!(small_records[0].len() <= MAX_DNS_TXT_CHARACTER_STRING);
        assert_eq!(extract_dns_txt_manifests(&small_records), vec![small]);

        // Multi-gateway document exceeding RFC 1035's 255-byte <character-string> limit.
        let large_doc = format!(
            r#"{{"version":1,"sequence":99,"gateways":[{}]}}"#,
            (0..12)
                .map(|idx| format!(
                    r#"{{"url":"https://gw{idx}.global-edge.example.com","region":"ap-{idx}","weight":100}}"#
                ))
                .collect::<Vec<_>>()
                .join(",")
        );
        let records = encode_dns_txt_records(&large_doc).unwrap();
        assert!(records.len() >= 4);
        assert!(records
            .iter()
            .all(|rec| rec.len() <= MAX_DNS_TXT_CHARACTER_STRING
                && rec.starts_with(MANIFEST_DNS_TXT_PART_PREFIX)));

        // Simulate DNS RRset shuffling, unrelated TXT records (SPF/ACME), and duplicate RRs.
        let mut rrset = vec![
            "v=spf1 include:_spf.example.com ~all".to_owned(),
            records.last().unwrap().clone(),
        ];
        for rec in records.iter().rev() {
            rrset.push(rec.clone());
        }
        assert_eq!(extract_dns_txt_manifests(&rrset), vec![large_doc.clone()]);

        // Zone-quoted multi-segment single-record RDATA also normalizes cleanly.
        let single_long = format!(
            "{MANIFEST_DNS_TXT_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(large_doc.as_bytes())
        );
        let zone_quoted = format_dns_txt_zone_rdata(&single_long);
        assert!(zone_quoted.starts_with('"') && zone_quoted.contains("\" \""));
        assert_eq!(extract_dns_txt_manifests(&[zone_quoted]), vec![large_doc]);

        // Conflicting duplicate index must be rejected rather than producing a corrupt splice.
        let mut conflicted = records.clone();
        conflicted.push(format!(
            "{MANIFEST_DNS_TXT_PART_PREFIX}1/{}:AAAA",
            records.len()
        ));
        assert!(extract_dns_txt_manifests(&conflicted).is_empty());
    }

    #[test]
    fn manifest_ignores_unknown_future_fields_and_validates_ws_path() {
        let key = sample_signing_key();
        let pub_b64 = encode_verifying_key(key.verifying_key()).unwrap();
        let future_payload = br#"{
            "version": 1,
            "sequence": 77,
            "issued_at": 1700000000,
            "expires_at": 1700086400,
            "future_top_level_flag": true,
            "gateways": [{
                "url": "https://cdn.example.com",
                "region": "hk",
                "weight": 100,
                "transport": "ws",
                "ws_path": "/cdn-cgi/realtime_v2",
                "future_gateway_hint": {"ech": "base64"}
            }]
        }"#;
        let signed = sign_payload(&key, future_payload).unwrap();
        let mut signed_json: serde_json::Value =
            serde_json::to_value(&signed).expect("serialize signed");
        signed_json["future_envelope_meta"] = serde_json::json!("v2-ext");
        let reparsed: SignedManifest =
            serde_json::from_value(signed_json).expect("unknown envelope fields ignored");
        let verified = verify_signed_payload(&reparsed, &pub_b64).unwrap();
        let manifest: Manifest =
            serde_json::from_slice(&verified).expect("unknown manifest/gateway fields ignored");
        manifest.validate(1_700_000_500, None).unwrap();
        assert_eq!(manifest.gateways[0].ws_path, "/cdn-cgi/realtime_v2");

        for valid in ["/v1/ws", "/ws", "/api/v2/sync-stream", "/~edge/ch.1"] {
            assert!(valid_ws_path(valid), "expected valid ws_path: {valid}");
        }
        for invalid in [
            "",
            "/",
            "v1/ws",
            "/v1/ws/",
            "/v1//ws",
            "/v1/../admin",
            "/v1/./ws",
            "/v1/ws?token=1",
            "/v1/ws#frag",
            "/v1/ws\r\nHost:evil",
        ] {
            assert!(
                !valid_ws_path(invalid),
                "expected invalid ws_path: {invalid}"
            );
        }
    }
}
