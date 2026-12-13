//! Decentralized signed and optionally AES-256-GCM encrypted gateway manifests.
//!
//! Operators can publish a signed/encrypted manifest JSON on Cloudflare R2,
//! GitHub Pages, jsDelivr, OSS/COS, `GET /v1/manifest` on any gateway, or a
//! DNS `TXT` record (`dns:_porta.example.com`). Clients verify the offline
//! ECDSA P-256 signature, enforce monotonic `sequence` numbers against a local
//! disk cache to prevent rollback attacks, and fall back to the cached manifest
//! if all bootstrap mirrors are unreachable.

use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::hkdf::{KeyType, Salt, HKDF_SHA256};
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use bytes::{Bytes, BytesMut};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use http::{Method, Request, StatusCode};
use p256::ecdsa::SigningKey;
use porta_wire::manifest::{
    verify_signed_payload, EncryptedManifest, Manifest, ManifestError, SignedManifest,
    ENCRYPTED_MANIFEST_AAD, ENCRYPTED_MANIFEST_HKDF_INFO, INLINE_MANIFEST_PREFIX, MANIFEST_VERSION,
    MAX_INLINE_MANIFEST_SOURCE_LEN, MAX_MANIFEST_BYTES,
};
use rand::Rng as _;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use tokio::task::JoinSet;
use tokio::time::{timeout, Instant};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;
use url::Url;

use crate::doh;
use crate::fingerprint::Browser;
use crate::tunnel::SocketProtector;

const NONCE_LEN: usize = 12;
const FETCH_TIMEOUT: Duration = Duration::from_secs(8);
/// Happy-Eyeballs stagger delay before launching the next manifest mirror when
/// earlier mirrors have not yet returned a verified manifest.
pub const MANIFEST_STAGGER_DELAY: Duration = Duration::from_millis(600);
const MAX_PARALLEL_MANIFEST_SOURCES: usize = 4;
/// Maximum age past `expires_at` (7 days) that a cryptographically verified,
/// anti-rollback-checked cached manifest may rescue connectivity when every
/// live bootstrap mirror and DoH TXT source is unreachable.
pub const MAX_STALE_MANIFEST_AGE_SECS: i64 = 7 * 24 * 60 * 60;

#[derive(Debug, Error)]
pub enum ManifestClientError {
    #[error(transparent)]
    Wire(#[from] ManifestError),
    #[error("manifest JSON error: {0}")]
    Json(String),
    #[error("manifest secret must be at least 12 characters")]
    InvalidSecret,
    #[error("manifest encryption failed")]
    Encrypt,
    #[error("manifest decryption failed (wrong manifest_secret or tampered ciphertext)")]
    Decrypt,
    #[error("manifest requires encryption (manifest_secret is set) but source returned plaintext")]
    UnencryptedDowngrade,
    #[error(
        "manifest is encrypted; configure --manifest-secret-file or manifest_secret in the profile"
    )]
    MissingSecret,
    #[error("manifest cache I/O failed: {0}")]
    CacheIo(#[from] std::io::Error),
    #[error("fetch manifest failed: {0}")]
    Fetch(String),
}

struct Aes256KeyLen;

impl KeyType for Aes256KeyLen {
    fn len(&self) -> usize {
        32
    }
}

fn derive_aead_key(secret: &[u8], nonce_salt: &[u8]) -> Result<LessSafeKey, ManifestClientError> {
    if secret.len() < 12 || nonce_salt.len() != NONCE_LEN {
        return Err(ManifestClientError::InvalidSecret);
    }
    let prk = Salt::new(HKDF_SHA256, nonce_salt).extract(secret);
    let okm = prk
        .expand(&[ENCRYPTED_MANIFEST_HKDF_INFO], Aes256KeyLen)
        .map_err(|_| ManifestClientError::Decrypt)?;
    let mut key_bytes = [0_u8; 32];
    okm.fill(&mut key_bytes)
        .map_err(|_| ManifestClientError::Decrypt)?;
    let unbound =
        UnboundKey::new(&AES_256_GCM, &key_bytes).map_err(|_| ManifestClientError::Decrypt)?;
    Ok(LessSafeKey::new(unbound))
}

/// Signs `manifest` with `signing_key` and optionally encrypts the signed JSON
/// envelope using `secret` (AES-256-GCM with HKDF-SHA256 key derivation),
/// returning compact UTF-8 JSON ready to serve from `GET /v1/manifest`, object
/// storage, or base64url-encoded DNS `TXT` records.
pub fn encode_manifest_document(
    manifest: &Manifest,
    signing_key: &SigningKey,
    secret: Option<&[u8]>,
) -> Result<String, ManifestClientError> {
    encode_manifest_document_with_extra_keys(manifest, signing_key, &[], secret)
}

/// Like [`encode_manifest_document`], attaching additional ECDSA P-256
/// signatures from `extra_signing_keys` for zero-downtime key rotation.
pub fn encode_manifest_document_with_extra_keys(
    manifest: &Manifest,
    signing_key: &SigningKey,
    extra_signing_keys: &[SigningKey],
    secret: Option<&[u8]>,
) -> Result<String, ManifestClientError> {
    let payload_bytes =
        serde_json::to_vec(manifest).map_err(|err| ManifestClientError::Json(err.to_string()))?;
    let signed = porta_wire::manifest::sign_payload_with_extra_keys(
        signing_key,
        extra_signing_keys,
        &payload_bytes,
    )?;
    let signed_json =
        serde_json::to_vec(&signed).map_err(|err| ManifestClientError::Json(err.to_string()))?;
    let Some(secret) = secret else {
        return String::from_utf8(signed_json)
            .map_err(|err| ManifestClientError::Json(err.to_string()));
    };
    if secret.len() < 12 {
        return Err(ManifestClientError::InvalidSecret);
    }
    let mut nonce_bytes = [0_u8; NONCE_LEN];
    rand::rng().fill_bytes(&mut nonce_bytes);
    let key = derive_aead_key(secret, &nonce_bytes)?;
    let nonce =
        Nonce::try_assume_unique_for_key(&nonce_bytes).map_err(|_| ManifestClientError::Encrypt)?;
    let mut buffer = signed_json;
    key.seal_in_place_append_tag(nonce, Aad::from(ENCRYPTED_MANIFEST_AAD), &mut buffer)
        .map_err(|_| ManifestClientError::Encrypt)?;
    let encrypted = EncryptedManifest {
        v: MANIFEST_VERSION,
        nonce: URL_SAFE_NO_PAD.encode(nonce_bytes),
        ciphertext: URL_SAFE_NO_PAD.encode(buffer),
    };
    serde_json::to_string(&encrypted).map_err(|err| ManifestClientError::Json(err.to_string()))
}

/// Decodes, optionally decrypts, verifies the ECDSA P-256 signature against
/// `trusted_public_key_b64`, and validates freshness and anti-rollback
/// `min_sequence` of a manifest JSON document.
pub(crate) fn normalized_https_origin(raw: &str) -> Option<String> {
    let parsed = Url::parse(raw.trim()).ok()?;
    if !parsed.scheme().eq_ignore_ascii_case("https") {
        return None;
    }
    let host = parsed.host_str()?.to_ascii_lowercase();
    let port_suffix = parsed
        .port()
        .filter(|&p| p != 443)
        .map(|p| format!(":{p}"))
        .unwrap_or_default();
    Some(format!("https://{host}{port_suffix}"))
}

#[derive(Clone, Debug, Default)]
struct GatewayOriginHint {
    dial: Vec<std::net::SocketAddr>,
    sni: Option<String>,
    thumbprint: Option<String>,
}

fn collect_gateway_origin_hints(
    manifest: &Manifest,
    out: &mut std::collections::HashMap<String, GatewayOriginHint>,
) {
    for gw in &manifest.gateways {
        let Some(origin) = normalized_https_origin(&gw.url) else {
            continue;
        };
        if out.contains_key(&origin) {
            continue;
        }
        let sni = gw.sni.trim();
        let tp = gw.thumbprint.trim();
        if gw.dial.is_empty() && sni.is_empty() && tp.is_empty() {
            continue;
        }
        out.insert(
            origin,
            GatewayOriginHint {
                dial: gw.dial.clone(),
                sni: (!sni.is_empty()).then(|| sni.to_ascii_lowercase()),
                thumbprint: (!tp.is_empty()).then(|| tp.to_owned()),
            },
        );
    }
}

/// Returns `sources` augmented with `<active_gateway>/v1/manifest` as an
/// authenticated in-tunnel gossip fallback (inserted immediately before any
/// `inline:` cold-boot seeds so live P-256-signed updates and `weight = 0`
/// drain signals are discovered even on `inline:`-only profiles or when all
/// external CDN manifest mirrors are unreachable).
pub fn manifest_sources_with_active_gateway_gossip(
    sources: &[String],
    active_gateway_url: Option<&str>,
) -> Vec<String> {
    let Some(active_origin) = active_gateway_url.and_then(normalized_https_origin) else {
        return sources.to_vec();
    };
    if sources.iter().any(|existing| {
        normalized_https_origin(existing).as_deref() == Some(active_origin.as_str())
    }) {
        return sources.to_vec();
    }
    let gossip = format!("{active_origin}/v1/manifest");

    let mut out = Vec::with_capacity(sources.len() + 1);
    let mut inserted = false;
    for src in sources {
        let is_inline = src
            .trim()
            .get(..porta_wire::manifest::INLINE_MANIFEST_PREFIX.len())
            .is_some_and(|prefix| {
                prefix.eq_ignore_ascii_case(porta_wire::manifest::INLINE_MANIFEST_PREFIX)
            });
        if !inserted && is_inline {
            out.push(gossip.clone());
            inserted = true;
        }
        out.push(src.clone());
    }
    if !inserted {
        out.push(gossip);
    }
    out
}

pub fn decode_manifest_document(
    raw: &[u8],
    trusted_public_key_b64: &str,
    secret: Option<&[u8]>,
    now_unix: i64,
    min_sequence: Option<u64>,
) -> Result<Manifest, ManifestClientError> {
    if raw.len() > MAX_MANIFEST_BYTES * 2 {
        return Err(ManifestClientError::Wire(ManifestError::TooLarge));
    }
    let signed_bytes: Vec<u8> = if let Ok(envelope) =
        serde_json::from_slice::<EncryptedManifest>(raw)
    {
        if envelope.v != MANIFEST_VERSION {
            return Err(ManifestClientError::Wire(ManifestError::UnsupportedVersion));
        }
        let secret = secret.ok_or(ManifestClientError::MissingSecret)?;
        let nonce_bytes = decode_b64(&envelope.nonce).ok_or(ManifestClientError::Decrypt)?;
        if nonce_bytes.len() != NONCE_LEN {
            return Err(ManifestClientError::Decrypt);
        }
        let mut buffer = decode_b64(&envelope.ciphertext).ok_or(ManifestClientError::Decrypt)?;
        let key = derive_aead_key(secret, &nonce_bytes)?;
        let nonce = Nonce::try_assume_unique_for_key(&nonce_bytes)
            .map_err(|_| ManifestClientError::Decrypt)?;
        let plaintext = key
            .open_in_place(nonce, Aad::from(ENCRYPTED_MANIFEST_AAD), &mut buffer)
            .map_err(|_| ManifestClientError::Decrypt)?;
        plaintext.to_vec()
    } else {
        if secret.is_some() {
            return Err(ManifestClientError::UnencryptedDowngrade);
        }
        raw.to_vec()
    };

    let signed: SignedManifest = serde_json::from_slice(&signed_bytes)
        .map_err(|err| ManifestClientError::Json(err.to_string()))?;
    let payload_bytes = verify_signed_payload(&signed, trusted_public_key_b64)?;
    let manifest: Manifest = serde_json::from_slice(&payload_bytes)
        .map_err(|err| ManifestClientError::Json(err.to_string()))?;
    manifest.validate(now_unix, min_sequence)?;
    Ok(manifest)
}

fn decode_manifest_ignoring_expiry(
    raw: &[u8],
    trusted_public_key_b64: &str,
    secret: Option<&[u8]>,
    min_sequence: Option<u64>,
) -> Result<Manifest, ManifestClientError> {
    if raw.len() > MAX_MANIFEST_BYTES * 2 {
        return Err(ManifestClientError::Wire(ManifestError::TooLarge));
    }
    let signed_bytes: Vec<u8> = if let Ok(envelope) =
        serde_json::from_slice::<EncryptedManifest>(raw)
    {
        if envelope.v != MANIFEST_VERSION {
            return Err(ManifestClientError::Wire(ManifestError::UnsupportedVersion));
        }
        let secret = secret.ok_or(ManifestClientError::MissingSecret)?;
        let nonce_bytes = decode_b64(&envelope.nonce).ok_or(ManifestClientError::Decrypt)?;
        if nonce_bytes.len() != NONCE_LEN {
            return Err(ManifestClientError::Decrypt);
        }
        let mut buffer = decode_b64(&envelope.ciphertext).ok_or(ManifestClientError::Decrypt)?;
        let key = derive_aead_key(secret, &nonce_bytes)?;
        let nonce = Nonce::try_assume_unique_for_key(&nonce_bytes)
            .map_err(|_| ManifestClientError::Decrypt)?;
        let plaintext = key
            .open_in_place(nonce, Aad::from(ENCRYPTED_MANIFEST_AAD), &mut buffer)
            .map_err(|_| ManifestClientError::Decrypt)?;
        plaintext.to_vec()
    } else {
        if secret.is_some() {
            return Err(ManifestClientError::UnencryptedDowngrade);
        }
        raw.to_vec()
    };
    let signed: SignedManifest = serde_json::from_slice(&signed_bytes)
        .map_err(|err| ManifestClientError::Json(err.to_string()))?;
    let payload_bytes = verify_signed_payload(&signed, trusted_public_key_b64)?;
    let manifest: Manifest = serde_json::from_slice(&payload_bytes)
        .map_err(|err| ManifestClientError::Json(err.to_string()))?;
    // Verify structural invariants and anti-rollback sequence while allowing
    // expired cached manifests to supply rotated bootstrap mirror URLs.
    manifest.validate(manifest.issued_at, min_sequence)?;
    Ok(manifest)
}

fn decode_b64(value: &str) -> Option<Vec<u8>> {
    let trimmed = value.trim();
    URL_SAFE_NO_PAD
        .decode(trimmed)
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .ok()
}

/// Compresses a UTF-8 manifest document with gzip so large multi-region
/// manifests fit inside a single initial TCP congestion window (`IW10`) and
/// minimize CDN/gateway egress.
pub fn gzip_compress_manifest(raw: &[u8]) -> Result<Vec<u8>, ManifestClientError> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(raw)
        .map_err(|err| ManifestClientError::Fetch(format!("gzip manifest encode failed: {err}")))?;
    encoder
        .finish()
        .map_err(|err| ManifestClientError::Fetch(format!("gzip manifest finish failed: {err}")))
}

/// Safely decompresses a gzip-encoded manifest response, strictly enforcing the
/// `MAX_MANIFEST_BYTES * 2` ceiling against decompression bombs.
pub fn gunzip_manifest_bounded(compressed: &[u8]) -> Result<Vec<u8>, ManifestClientError> {
    let max_bytes = MAX_MANIFEST_BYTES * 2;
    gunzip_bounded(compressed, max_bytes).map_err(|err| {
        if err == "decompressed payload exceeds size limit" {
            ManifestClientError::Wire(ManifestError::TooLarge)
        } else {
            ManifestClientError::Fetch(err)
        }
    })
}

/// Safely decompresses a gzip-encoded payload while enforcing `max_bytes`
/// incrementally so decompression bombs cannot exhaust memory.
pub fn gunzip_bounded(compressed: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let decoder = GzDecoder::new(compressed);
    let mut limited = decoder.take((max_bytes + 1) as u64);
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|err| format!("invalid gzip manifest body: {err}"))?;
    if out.len() > max_bytes {
        return Err("decompressed payload exceeds size limit".to_owned());
    }
    Ok(out)
}

/// Encodes a signed (and optionally AES-256-GCM encrypted) manifest JSON
/// document as a compact `inline:<base64url>` bootstrap seed suitable for
/// embedding inside `porta://profile?...` setup URIs when CDN/DNS bootstrap
/// endpoints may be unreachable on cold boot.
pub fn encode_inline_manifest_source(raw: &[u8]) -> Result<String, ManifestClientError> {
    if raw.is_empty() || raw.len() > MAX_MANIFEST_BYTES * 2 {
        return Err(ManifestClientError::Wire(ManifestError::TooLarge));
    }
    let mut best_gz = GzEncoder::new(Vec::new(), Compression::best());
    best_gz
        .write_all(raw)
        .map_err(|err| ManifestClientError::Fetch(format!("gzip inline manifest failed: {err}")))?;
    let gz_bytes = best_gz.finish().map_err(|err| {
        ManifestClientError::Fetch(format!("gzip inline manifest finish failed: {err}"))
    })?;
    let payload = if gz_bytes.len() < raw.len() {
        gz_bytes.as_slice()
    } else {
        raw
    };
    let encoded = format!(
        "{INLINE_MANIFEST_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(payload)
    );
    if encoded.len() > MAX_INLINE_MANIFEST_SOURCE_LEN {
        return Err(ManifestClientError::Wire(ManifestError::TooLarge));
    }
    Ok(encoded)
}

/// Decodes an `inline:<base64url>` manifest source back into raw UTF-8 JSON
/// bytes, transparently decompressing gzip payloads with a strict size cap.
pub fn decode_inline_manifest_bytes(source: &str) -> Result<Vec<u8>, ManifestClientError> {
    let trimmed = source.trim();
    if trimmed.len() > MAX_INLINE_MANIFEST_SOURCE_LEN {
        return Err(ManifestClientError::Wire(ManifestError::TooLarge));
    }
    let payload_b64 = trimmed
        .strip_prefix(INLINE_MANIFEST_PREFIX)
        .unwrap_or(trimmed);
    if payload_b64.is_empty() {
        return Err(ManifestClientError::Fetch(
            "empty inline manifest payload".to_owned(),
        ));
    }
    let decoded = decode_b64(payload_b64).ok_or_else(|| {
        ManifestClientError::Fetch("invalid base64 in inline manifest".to_owned())
    })?;
    if decoded.len() > MAX_MANIFEST_BYTES * 2 {
        return Err(ManifestClientError::Wire(ManifestError::TooLarge));
    }
    if decoded.starts_with(&[0x1f, 0x8b]) {
        gunzip_manifest_bounded(&decoded)
    } else {
        Ok(decoded)
    }
}

/// Extracts and cryptographically verifies the highest-sequence `inline:` seed
/// manifest in `sources` (ignoring expiry so aged setup links still bootstrap
/// first-time connections while strictly enforcing ECDSA P-256 signatures,
/// optional AES-256-GCM decryption, and `min_sequence` anti-rollback).
pub fn decode_first_inline_manifest(
    sources: &[String],
    trusted_public_key_b64: &str,
    secret: Option<&[u8]>,
    min_sequence: Option<u64>,
) -> Result<Option<(Manifest, String)>, ManifestClientError> {
    let mut best: Option<(Manifest, String)> = None;
    let mut last_err: Option<ManifestClientError> = None;
    for raw_source in sources {
        let trimmed = raw_source.trim();
        if !trimmed.starts_with(INLINE_MANIFEST_PREFIX) {
            continue;
        }
        let bytes = match decode_inline_manifest_bytes(trimmed) {
            Ok(b) => b,
            Err(err) => {
                last_err = Some(err);
                continue;
            }
        };
        let raw_json = match String::from_utf8(bytes) {
            Ok(s) => s,
            Err(err) => {
                last_err = Some(ManifestClientError::Fetch(format!(
                    "inline manifest is not valid UTF-8: {err}"
                )));
                continue;
            }
        };
        let floor = best.as_ref().map(|(m, _)| m.sequence).or(min_sequence);
        match decode_manifest_ignoring_expiry(
            raw_json.as_bytes(),
            trusted_public_key_b64,
            secret,
            floor,
        ) {
            Ok(manifest) => {
                if best
                    .as_ref()
                    .is_none_or(|(cur, _)| manifest.sequence > cur.sequence)
                {
                    best = Some((manifest, raw_json));
                }
            }
            Err(err) => last_err = Some(err),
        }
    }
    if best.is_some() {
        Ok(best)
    } else if let Some(err) = last_err {
        Err(err)
    } else {
        Ok(None)
    }
}

fn decode_http1_chunked(body: &[u8]) -> Result<Vec<u8>, ManifestClientError> {
    let max_bytes = MAX_MANIFEST_BYTES * 2;
    let mut pos = 0;
    let mut out = Vec::new();
    loop {
        let Some(rel_end) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Err(ManifestClientError::Fetch(
                "truncated HTTP/1.1 chunk size line".to_owned(),
            ));
        };
        let size_line = std::str::from_utf8(&body[pos..pos + rel_end])
            .map_err(|_| ManifestClientError::Fetch("invalid HTTP/1.1 chunk size".to_owned()))?;
        let hex_part = size_line.split(';').next().unwrap_or_default().trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| ManifestClientError::Fetch("invalid HTTP/1.1 chunk length".to_owned()))?;
        pos += rel_end + 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(chunk_len) > max_bytes {
            return Err(ManifestClientError::Wire(ManifestError::TooLarge));
        }
        if pos.saturating_add(chunk_len).saturating_add(2) > body.len()
            || &body[pos + chunk_len..pos + chunk_len + 2] != b"\r\n"
        {
            return Err(ManifestClientError::Fetch(
                "truncated HTTP/1.1 chunk payload".to_owned(),
            ));
        }
        out.extend_from_slice(&body[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
}

/// On-disk state persisted atomically so clients survive temporary bootstrap
/// blackouts while preventing rollback to older manifest sequence numbers.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct CachedManifestState {
    highest_sequence: u64,
    raw_document: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    etag_source: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ManifestCache {
    path: PathBuf,
}

static MANIFEST_SAVE_LOCK: std::sync::LazyLock<std::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(()));
static MANIFEST_SEQUENCE_FLOORS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<PathBuf, u64>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

fn canonical_manifest_key_id(public_key_b64: &str) -> String {
    let mut parts: Vec<&str> = public_key_b64
        .split([',', ' ', '\t', '\r', '\n'])
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    if parts.len() <= 1 {
        return parts.first().copied().unwrap_or_default().to_owned();
    }
    parts.sort_unstable();
    parts.dedup();
    parts.join(",")
}

impl ManifestCache {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Derives a deterministic cache file path beside `anchor_path` (such as
    /// `network-state.json`) scoped to the canonicalized manifest verifying key(s).
    pub fn beside(anchor_path: &Path, public_key_b64: &str) -> Self {
        let canonical = canonical_manifest_key_id(public_key_b64);
        let digest = Sha256::digest(canonical.as_bytes());
        let suffix = hex::encode(&digest[..8]);
        let dir = anchor_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        Self {
            path: dir.join(format!("manifest-cache-{suffix}.json")),
        }
    }

    fn record_memory_floor(&self, sequence: u64) {
        if let Ok(mut floors) = MANIFEST_SEQUENCE_FLOORS.lock() {
            floors
                .entry(self.path.clone())
                .and_modify(|cur| *cur = (*cur).max(sequence))
                .or_insert(sequence);
        }
    }

    fn memory_floor(&self) -> Option<u64> {
        MANIFEST_SEQUENCE_FLOORS
            .lock()
            .ok()
            .and_then(|floors| floors.get(&self.path).copied())
    }

    fn disk_highest_sequence(&self) -> Option<u64> {
        let bytes = fs::read(&self.path).ok()?;
        let parsed: CachedManifestState = serde_json::from_slice(&bytes).ok()?;
        Some(parsed.highest_sequence)
    }

    pub fn highest_sequence(&self) -> Option<u64> {
        match (self.memory_floor(), self.disk_highest_sequence()) {
            (Some(mem), Some(disk)) => Some(mem.max(disk)),
            (Some(mem), None) => Some(mem),
            (None, Some(disk)) => Some(disk),
            (None, None) => None,
        }
    }

    /// Returns the highest sequence observed either in `self`, in any
    /// per-key sibling cache, or in any per-key rotation floor sidecar so
    /// key rotation (`K1 -> K1,K2 -> K2`) preserves rollback protection.
    pub fn highest_sequence_for_keys(&self, trusted_public_key_b64: &str) -> Option<u64> {
        let mut best = self.highest_sequence();
        let keys: Vec<&str> = trusted_public_key_b64
            .split([',', ' ', '\t', '\r', '\n'])
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .collect();
        for key in &keys {
            let single = Self::beside(&self.path, key);
            if single.path != self.path {
                if let Some(seq) = single.highest_sequence() {
                    best = Some(best.map_or(seq, |cur| cur.max(seq)));
                }
            }
            if let Some(seq) = self.read_key_floor(key) {
                best = Some(best.map_or(seq, |cur| cur.max(seq)));
            }
        }
        best
    }

    fn key_floor_path(&self, single_key: &str) -> PathBuf {
        let canonical = canonical_manifest_key_id(single_key);
        let digest = Sha256::digest(canonical.as_bytes());
        let suffix = hex::encode(&digest[..8]);
        let dir = self
            .path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        dir.join(format!("manifest-floor-{suffix}.seq"))
    }

    fn read_key_floor(&self, single_key: &str) -> Option<u64> {
        let path = self.key_floor_path(single_key);
        let mem = MANIFEST_SEQUENCE_FLOORS
            .lock()
            .ok()
            .and_then(|floors| floors.get(&path).copied());
        let disk = fs::read_to_string(&path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok());
        match (mem, disk) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Propagates the monotonic sequence floor to every individual verifying
    /// key so retiring an old key (`K1,K2 -> K2`) retains the floor.
    pub fn record_key_floors(&self, trusted_public_key_b64: &str, sequence: u64) {
        let _guard = MANIFEST_SAVE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.record_key_floors_locked(trusted_public_key_b64, sequence);
    }

    fn record_key_floors_locked(&self, trusted_public_key_b64: &str, sequence: u64) {
        let keys: Vec<&str> = trusted_public_key_b64
            .split([',', ' ', '\t', '\r', '\n'])
            .map(str::trim)
            .filter(|k| !k.is_empty())
            .collect();
        if keys.len() <= 1 {
            return;
        }
        for key in keys {
            let floor_path = self.key_floor_path(key);
            let next = self
                .read_key_floor(key)
                .map_or(sequence, |prev| prev.max(sequence));
            if let Ok(mut floors) = MANIFEST_SEQUENCE_FLOORS.lock() {
                floors
                    .entry(floor_path.clone())
                    .and_modify(|cur| *cur = (*cur).max(next))
                    .or_insert(next);
            }
            if let Some(parent) = floor_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                let _ = fs::create_dir_all(parent);
            }
            let mut random = [0_u8; 6];
            rand::rng().fill_bytes(&mut random);
            let temp = floor_path.with_extension(format!("tmp-{}", hex::encode(random)));
            let write_res = (|| -> std::io::Result<()> {
                let mut options = OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    options.mode(0o600);
                }
                let mut file = options.open(&temp)?;
                file.write_all(format!("{next}\n").as_bytes())?;
                file.sync_all()?;
                drop(file);
                fs::rename(&temp, &floor_path)
            })();
            if write_res.is_err() {
                let _ = fs::remove_file(&temp);
            }
        }
    }

    pub fn load_verified(
        &self,
        trusted_public_key_b64: &str,
        secret: Option<&[u8]>,
        now_unix: i64,
    ) -> Result<Manifest, ManifestClientError> {
        let bytes = fs::read(&self.path)?;
        let parsed: CachedManifestState = serde_json::from_slice(&bytes)
            .map_err(|err| ManifestClientError::Json(err.to_string()))?;
        decode_manifest_document(
            parsed.raw_document.as_bytes(),
            trusted_public_key_b64,
            secret,
            now_unix,
            Some(parsed.highest_sequence),
        )
    }

    /// Loads and cryptographically verifies the cached manifest (`stale-if-error`
    /// rescue) up to `max_stale_secs` past `expires_at` when all live bootstrap
    /// mirrors are unreachable during a censorship blackout, still enforcing
    /// ECDSA P-256 signatures, AES-256-GCM encryption, and `highest_sequence`
    /// anti-rollback invariants.
    pub fn load_verified_stale_if_error(
        &self,
        trusted_public_key_b64: &str,
        secret: Option<&[u8]>,
        now_unix: i64,
        max_stale_secs: i64,
    ) -> Result<Manifest, ManifestClientError> {
        let bytes = fs::read(&self.path)?;
        let parsed: CachedManifestState = serde_json::from_slice(&bytes)
            .map_err(|err| ManifestClientError::Json(err.to_string()))?;
        let manifest = decode_manifest_ignoring_expiry(
            parsed.raw_document.as_bytes(),
            trusted_public_key_b64,
            secret,
            Some(parsed.highest_sequence),
        )?;
        if now_unix < manifest.issued_at.saturating_sub(300) {
            return Err(ManifestClientError::Wire(ManifestError::InvalidTimestamp));
        }
        let grace = max_stale_secs.max(300);
        if now_unix > manifest.expires_at.saturating_add(grace) {
            return Err(ManifestClientError::Wire(ManifestError::Expired));
        }
        Ok(manifest)
    }

    /// Returns verified `bootstrap_urls` advertised by the last signed manifest
    /// even if that cached manifest's `expires_at` window has since elapsed, so
    /// clients self-heal if an original profile bootstrap domain is later
    /// blocked or retired.
    pub fn learned_bootstrap_urls(
        &self,
        trusted_public_key_b64: &str,
        secret: Option<&[u8]>,
    ) -> Vec<String> {
        self.load_verified_ignoring_expiry(trusted_public_key_b64, secret)
            .map(|manifest| manifest.bootstrap_urls)
            .unwrap_or_default()
    }

    fn load_verified_ignoring_expiry(
        &self,
        trusted_public_key_b64: &str,
        secret: Option<&[u8]>,
    ) -> Option<Manifest> {
        let bytes = fs::read(&self.path).ok()?;
        let parsed: CachedManifestState = serde_json::from_slice(&bytes).ok()?;
        decode_manifest_ignoring_expiry(
            parsed.raw_document.as_bytes(),
            trusted_public_key_b64,
            secret,
            Some(parsed.highest_sequence),
        )
        .ok()
    }

    /// Returns the cached HTTP `ETag` for `source_url` when the locally cached
    /// manifest is still cryptographically valid and has more than 60 seconds
    /// of remaining lifetime, allowing zero-payload `304 Not Modified`
    /// revalidation without risking expiry behind a static CDN mirror.
    pub fn conditional_etag_for(
        &self,
        source_url: &str,
        trusted_public_key_b64: &str,
        secret: Option<&[u8]>,
        now_unix: i64,
    ) -> Option<String> {
        let bytes = fs::read(&self.path).ok()?;
        let parsed: CachedManifestState = serde_json::from_slice(&bytes).ok()?;
        if parsed.etag_source.as_deref() != Some(source_url.trim()) {
            return None;
        }
        let etag = parsed
            .etag
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        let manifest = decode_manifest_document(
            parsed.raw_document.as_bytes(),
            trusted_public_key_b64,
            secret,
            now_unix,
            Some(parsed.highest_sequence),
        )
        .ok()?;
        if manifest.expires_at.saturating_sub(now_unix) <= 60 {
            return None;
        }
        Some(etag.to_owned())
    }

    pub fn save(&self, sequence: u64, raw_document: &str) -> Result<(), ManifestClientError> {
        self.save_with_etag(sequence, raw_document, None)
    }

    pub fn save_with_etag(
        &self,
        sequence: u64,
        raw_document: &str,
        etag_and_source: Option<(&str, &str)>,
    ) -> Result<(), ManifestClientError> {
        self.save_inner(sequence, raw_document, etag_and_source, false, None)
    }

    /// Atomically verifies `sequence >= highest_sequence` under the save lock
    /// before overwriting the cached manifest document so concurrent fetches
    /// can never clobber a newer manifest with a stale slower response.
    pub fn save_fresh_with_etag(
        &self,
        sequence: u64,
        raw_document: &str,
        etag_and_source: Option<(&str, &str)>,
    ) -> Result<(), ManifestClientError> {
        self.save_inner(sequence, raw_document, etag_and_source, true, None)
    }

    /// Atomically verifies `sequence >= highest_sequence_for_keys` under the
    /// save lock, writes the cached manifest, and persists per-key floors.
    pub fn save_fresh_with_etag_and_keys(
        &self,
        trusted_public_key_b64: &str,
        sequence: u64,
        raw_document: &str,
        etag_and_source: Option<(&str, &str)>,
    ) -> Result<(), ManifestClientError> {
        self.save_inner(
            sequence,
            raw_document,
            etag_and_source,
            true,
            Some(trusted_public_key_b64),
        )
    }

    fn save_inner(
        &self,
        sequence: u64,
        raw_document: &str,
        etag_and_source: Option<(&str, &str)>,
        reject_rollback: bool,
        trusted_public_key_b64: Option<&str>,
    ) -> Result<(), ManifestClientError> {
        let _guard = MANIFEST_SAVE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let existing_floor = match trusted_public_key_b64 {
            Some(keys) => self.highest_sequence_for_keys(keys),
            None => self.highest_sequence(),
        };
        if reject_rollback {
            if let Some(prev) = existing_floor {
                if sequence < prev {
                    return Err(ManifestClientError::Wire(ManifestError::Rollback {
                        got: sequence,
                        min: prev,
                    }));
                }
            }
        }
        let highest_sequence = existing_floor.map_or(sequence, |prev| prev.max(sequence));
        self.record_memory_floor(highest_sequence);
        let (etag, etag_source) = match etag_and_source {
            Some((tag, src)) if !tag.trim().is_empty() && !src.trim().is_empty() => {
                (Some(tag.trim().to_owned()), Some(src.trim().to_owned()))
            }
            _ => (None, None),
        };
        let state = CachedManifestState {
            highest_sequence,
            raw_document: raw_document.to_owned(),
            etag,
            etag_source,
        };
        let mut serialized = serde_json::to_vec_pretty(&state)
            .map_err(|err| ManifestClientError::Json(err.to_string()))?;
        serialized.push(b'\n');
        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        let mut random = [0_u8; 6];
        rand::rng().fill_bytes(&mut random);
        let temp = self
            .path
            .with_extension(format!("tmp-{}", hex::encode(random)));
        let write_res = (|| -> std::io::Result<()> {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            let mut file = options.open(&temp)?;
            file.write_all(&serialized)?;
            file.sync_all()?;
            drop(file);
            fs::rename(&temp, &self.path)
        })();
        if write_res.is_err() {
            let _ = fs::remove_file(&temp);
        }
        write_res?;
        if let Some(keys) = trusted_public_key_b64 {
            self.record_key_floors_locked(keys, highest_sequence);
        }
        Ok(())
    }
}

/// Bootstraps and verifies the latest manifest across `sources` (`https://...`
/// URLs and `dns:<domain>` DoH TXT records), updating `cache` on success and
/// falling back to `cache` if every network source is unreachable.
#[allow(clippy::too_many_arguments)]
pub async fn resolve_manifest(
    sources: &[String],
    trusted_public_key_b64: &str,
    secret: Option<&[u8]>,
    cache: Option<&ManifestCache>,
    doh_urls: &[Url],
    tls: &Arc<rustls::ClientConfig>,
    browser: Browser,
    cancellation: &CancellationToken,
) -> Result<Manifest, ManifestClientError> {
    resolve_manifest_with_protector(
        sources,
        trusted_public_key_b64,
        secret,
        cache,
        doh_urls,
        tls,
        browser,
        None,
        cancellation,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn resolve_manifest_with_protector(
    sources: &[String],
    trusted_public_key_b64: &str,
    secret: Option<&[u8]>,
    cache: Option<&ManifestCache>,
    doh_urls: &[Url],
    tls: &Arc<rustls::ClientConfig>,
    browser: Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    cancellation: &CancellationToken,
) -> Result<Manifest, ManifestClientError> {
    resolve_manifest_with_protector_and_evasion(
        sources,
        trusted_public_key_b64,
        secret,
        cache,
        doh_urls,
        tls,
        browser,
        porta_wire::evasion::EvasionConfig::default(),
        protector,
        cancellation,
    )
    .await
}

/// Like [`resolve_manifest_with_protector`], applying wire-level TLS evasion
/// (`tls_fragment`, `tls_padding`, `tls_sni_mode`, `tls_ech`) to HTTPS
/// manifest fetches so pre-tunnel bootstrap traffic inherits the client's DPI
/// evasion posture.
#[allow(clippy::too_many_arguments)]
pub async fn resolve_manifest_with_protector_and_evasion(
    sources: &[String],
    trusted_public_key_b64: &str,
    secret: Option<&[u8]>,
    cache: Option<&ManifestCache>,
    doh_urls: &[Url],
    tls: &Arc<rustls::ClientConfig>,
    browser: Browser,
    evasion: porta_wire::evasion::EvasionConfig,
    protector: Option<&Arc<dyn SocketProtector>>,
    cancellation: &CancellationToken,
) -> Result<Manifest, ManifestClientError> {
    let _ = porta_wire::manifest::parse_verifying_keys(trusted_public_key_b64)?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ManifestClientError::Fetch("system clock is before 1970".to_owned()))?
        .as_secs() as i64;
    let mut min_sequence = cache.and_then(|c| c.highest_sequence_for_keys(trusted_public_key_b64));
    let mut effective_sources: Vec<String> = sources
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && !s.starts_with(INLINE_MANIFEST_PREFIX))
        .map(ToOwned::to_owned)
        .collect();
    let mut origin_hints: std::collections::HashMap<String, GatewayOriginHint> =
        std::collections::HashMap::new();
    let inline_seed =
        match decode_first_inline_manifest(sources, trusted_public_key_b64, secret, min_sequence) {
            Ok(Some((seed_manifest, seed_raw))) => {
                min_sequence = Some(min_sequence.map_or(seed_manifest.sequence, |cur| {
                    cur.max(seed_manifest.sequence)
                }));
                for learned in &seed_manifest.bootstrap_urls {
                    let trimmed = learned.trim();
                    if !trimmed.is_empty()
                        && !trimmed.starts_with(INLINE_MANIFEST_PREFIX)
                        && !effective_sources.iter().any(|s| s == trimmed)
                    {
                        effective_sources.push(trimmed.to_owned());
                    }
                }
                Ok(Some((seed_manifest, seed_raw)))
            }
            Ok(None) => Ok(None),
            Err(err) => Err(err),
        };
    if let Some(cache) = cache {
        if let Some(cached_manifest) =
            cache.load_verified_ignoring_expiry(trusted_public_key_b64, secret)
        {
            collect_gateway_origin_hints(&cached_manifest, &mut origin_hints);
            for learned in cached_manifest.bootstrap_urls {
                let trimmed = learned.trim();
                if !trimmed.is_empty()
                    && !trimmed.starts_with(INLINE_MANIFEST_PREFIX)
                    && !effective_sources.iter().any(|s| s == trimmed)
                {
                    effective_sources.push(trimmed.to_owned());
                }
            }
        }
    }
    if let Ok(Some((ref seed_manifest, _))) = inline_seed {
        collect_gateway_origin_hints(seed_manifest, &mut origin_hints);
    }
    if effective_sources.is_empty() {
        if let Some(cache) = cache {
            if let Ok(cached) = cache.load_verified(trusted_public_key_b64, secret, now_unix) {
                if min_sequence.is_none_or(|floor| cached.sequence >= floor) {
                    return Ok(cached);
                }
            }
        }
        if let Ok(Some((seed_manifest, seed_raw))) = inline_seed {
            if let Some(cache) = cache {
                cache.record_memory_floor(seed_manifest.sequence);
                if cache
                    .highest_sequence_for_keys(trusted_public_key_b64)
                    .is_none_or(|prev| seed_manifest.sequence >= prev)
                {
                    let _ = cache.save_with_etag(seed_manifest.sequence, &seed_raw, None);
                }
            }
            return Ok(seed_manifest);
        }
        if let Some(cache) = cache {
            if let Ok(stale) = cache.load_verified_stale_if_error(
                trusted_public_key_b64,
                secret,
                now_unix,
                MAX_STALE_MANIFEST_AGE_SECS,
            ) {
                if min_sequence.is_none_or(|floor| stale.sequence >= floor) {
                    return Ok(stale);
                }
            }
        }
        if let Err(err) = inline_seed {
            return Err(err);
        }
        return Err(ManifestClientError::Fetch(
            "no manifest sources succeeded".to_owned(),
        ));
    }

    enum SourceRaceOutcome {
        NotModified {
            manifest: Manifest,
        },
        Fresh {
            manifest: Manifest,
            raw: String,
            etag_meta: Option<(String, String)>,
        },
    }

    fn prefer_manifest_error(
        current: Option<ManifestClientError>,
        incoming: ManifestClientError,
    ) -> ManifestClientError {
        let is_crypto = |err: &ManifestClientError| {
            matches!(
                err,
                ManifestClientError::InvalidSecret
                    | ManifestClientError::MissingSecret
                    | ManifestClientError::UnencryptedDowngrade
                    | ManifestClientError::Decrypt
                    | ManifestClientError::Wire(_)
            )
        };
        match current {
            Some(prev) if is_crypto(&prev) && !is_crypto(&incoming) => prev,
            _ => incoming,
        }
    }

    let trusted_key_owned = trusted_public_key_b64.to_owned();
    let secret_owned: Option<Arc<[u8]>> = secret.map(Arc::from);
    let cache_cloned = cache.cloned();
    let doh_owned: Arc<[Url]> = Arc::from(doh_urls.to_vec());
    let hints_owned = Arc::new(origin_hints);
    let protector_cloned = protector.cloned();
    let race_cancel = cancellation.child_token();

    let mut tasks: JoinSet<Result<SourceRaceOutcome, ManifestClientError>> = JoinSet::new();
    let spawn_source = |tasks: &mut JoinSet<Result<SourceRaceOutcome, ManifestClientError>>,
                        source: String| {
        let key = trusted_key_owned.clone();
        let sec = secret_owned.clone();
        let cache_opt = cache_cloned.clone();
        let doh = doh_owned.clone();
        let hints = hints_owned.clone();
        let tls_cfg = tls.clone();
        let prot = protector_cloned.clone();
        let task_cancel = race_cancel.child_token();
        tasks.spawn(async move {
            let trimmed_source = source.trim();
            if let Some(domain) = trimmed_source.strip_prefix("dns:") {
                let docs = fetch_dns_manifests(
                    domain.trim(),
                    &doh,
                    &tls_cfg,
                    browser,
                    prot.as_ref(),
                    &task_cancel,
                )
                .await?;
                let mut best_dns: Option<(Manifest, String)> = None;
                let mut dns_err: Option<ManifestClientError> = None;
                for raw in docs {
                    let floor = best_dns.as_ref().map(|(m, _)| m.sequence).or(min_sequence);
                    match decode_manifest_document(
                        raw.as_bytes(),
                        &key,
                        sec.as_deref(),
                        now_unix,
                        floor,
                    ) {
                        Ok(manifest) => {
                            if best_dns
                                .as_ref()
                                .is_none_or(|(cur, _)| manifest.sequence > cur.sequence)
                            {
                                best_dns = Some((manifest, raw));
                            }
                        }
                        Err(err) => dns_err = Some(prefer_manifest_error(dns_err, err)),
                    }
                }
                if let Some((manifest, raw)) = best_dns {
                    return Ok(SourceRaceOutcome::Fresh {
                        manifest,
                        raw,
                        etag_meta: None,
                    });
                }
                return Err(dns_err.unwrap_or_else(|| {
                    ManifestClientError::Fetch("no valid DNS TXT manifest".to_owned())
                }));
            }

            let if_none_match = cache_opt
                .as_ref()
                .filter(|c| {
                    min_sequence.is_none_or(|min_seq| c.highest_sequence() >= Some(min_seq))
                })
                .and_then(|c| {
                    c.conditional_etag_for(trimmed_source, &key, sec.as_deref(), now_unix)
                });
            let origin_hint =
                normalized_https_origin(trimmed_source).and_then(|orig| hints.get(&orig));
            match fetch_https_manifest(
                trimmed_source,
                if_none_match.as_deref(),
                origin_hint,
                &doh,
                &tls_cfg,
                browser,
                evasion,
                prot.as_ref(),
                &task_cancel,
            )
            .await?
            {
                HttpsManifestOutcome::NotModified { dialed_addr } => {
                    if let Some(c) = cache_opt.as_ref() {
                        if let Ok(cached) = c.load_verified(&key, sec.as_deref(), now_unix) {
                            if let Some(min_seq) = min_sequence {
                                if cached.sequence < min_seq {
                                    return Err(ManifestClientError::Wire(
                                        ManifestError::Rollback {
                                            got: cached.sequence,
                                            min: min_seq,
                                        },
                                    ));
                                }
                            }
                            crate::failover::record_verified_endpoint(trimmed_source, dialed_addr);
                            return Ok(SourceRaceOutcome::NotModified { manifest: cached });
                        }
                    }
                    Err(ManifestClientError::Fetch(
                        "manifest returned 304 without valid cache".to_owned(),
                    ))
                }
                HttpsManifestOutcome::Modified {
                    raw,
                    etag,
                    dialed_addr,
                } => {
                    let manifest = decode_manifest_document(
                        raw.as_bytes(),
                        &key,
                        sec.as_deref(),
                        now_unix,
                        min_sequence,
                    )?;
                    crate::failover::record_verified_endpoint(trimmed_source, dialed_addr);
                    let etag_meta = etag.map(|tag| (tag, trimmed_source.to_owned()));
                    Ok(SourceRaceOutcome::Fresh {
                        manifest,
                        raw,
                        etag_meta,
                    })
                }
            }
        });
    };

    let mut next_idx = 0usize;
    spawn_source(&mut tasks, effective_sources[next_idx].clone());
    next_idx += 1;
    let mut next_launch_at = Instant::now() + MANIFEST_STAGGER_DELAY;
    let mut last_error: Option<ManifestClientError> = None;

    while !tasks.is_empty() || next_idx < effective_sources.len() {
        let can_launch =
            next_idx < effective_sources.len() && tasks.len() < MAX_PARALLEL_MANIFEST_SOURCES;
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => {
                race_cancel.cancel();
                tasks.abort_all();
                return Err(ManifestClientError::Fetch("cancelled".to_owned()));
            }
            Some(joined) = tasks.join_next(), if !tasks.is_empty() => {
                match joined {
                    Ok(Ok(SourceRaceOutcome::NotModified { manifest })) => {
                        if let Some(cache) = cache {
                            if let Some(current_floor) =
                                cache.highest_sequence_for_keys(trusted_public_key_b64)
                            {
                                if manifest.sequence < current_floor {
                                    last_error = Some(ManifestClientError::Wire(
                                        ManifestError::Rollback {
                                            got: manifest.sequence,
                                            min: current_floor,
                                        },
                                    ));
                                    continue;
                                }
                            }
                        }
                        race_cancel.cancel();
                        tasks.abort_all();
                        return Ok(manifest);
                    }
                    Ok(Ok(SourceRaceOutcome::Fresh { manifest, raw, etag_meta })) => {
                        if let Some(cache) = cache {
                            let meta_ref = etag_meta
                                .as_ref()
                                .map(|(tag, src)| (tag.as_str(), src.as_str()));
                            if let Err(err @ ManifestClientError::Wire(ManifestError::Rollback { .. })) =
                                cache.save_fresh_with_etag_and_keys(
                                    trusted_public_key_b64,
                                    manifest.sequence,
                                    &raw,
                                    meta_ref,
                                )
                            {
                                last_error = Some(err);
                                continue;
                            }
                        }
                        race_cancel.cancel();
                        tasks.abort_all();
                        return Ok(manifest);
                    }
                    Ok(Err(err)) => {
                        last_error = Some(prefer_manifest_error(last_error, err));
                        if next_idx < effective_sources.len()
                            && tasks.len() < MAX_PARALLEL_MANIFEST_SOURCES
                        {
                            spawn_source(&mut tasks, effective_sources[next_idx].clone());
                            next_idx += 1;
                            next_launch_at = Instant::now() + MANIFEST_STAGGER_DELAY;
                        }
                    }
                    Err(join_err) => {
                        last_error = Some(prefer_manifest_error(
                            last_error,
                            ManifestClientError::Fetch(join_err.to_string()),
                        ));
                    }
                }
            }
            _ = tokio::time::sleep_until(next_launch_at), if can_launch => {
                spawn_source(&mut tasks, effective_sources[next_idx].clone());
                next_idx += 1;
                next_launch_at = Instant::now() + MANIFEST_STAGGER_DELAY;
            }
        }
    }

    let disallow_stale = matches!(
        last_error,
        Some(
            ManifestClientError::InvalidSecret
                | ManifestClientError::MissingSecret
                | ManifestClientError::UnencryptedDowngrade
        )
    );
    if let Some(cache) = cache {
        let effective_min = match (
            min_sequence,
            cache.highest_sequence_for_keys(trusted_public_key_b64),
        ) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        if let Ok(cached) = cache.load_verified(trusted_public_key_b64, secret, now_unix) {
            if effective_min.is_none_or(|min_seq| cached.sequence >= min_seq) {
                return Ok(cached);
            }
        }
        if !disallow_stale {
            if let Ok(stale) = cache.load_verified_stale_if_error(
                trusted_public_key_b64,
                secret,
                now_unix,
                MAX_STALE_MANIFEST_AGE_SECS,
            ) {
                if effective_min.is_none_or(|min_seq| stale.sequence >= min_seq) {
                    return Ok(stale);
                }
            }
        }
    }
    if !disallow_stale {
        if let Ok(Some((seed_manifest, seed_raw))) = inline_seed {
            if let Some(cache) = cache {
                if cache
                    .highest_sequence()
                    .is_none_or(|highest| seed_manifest.sequence > highest)
                {
                    let _ = cache.save_with_etag(seed_manifest.sequence, &seed_raw, None);
                }
            }
            return Ok(seed_manifest);
        }
    }
    if let Err(inline_err) = inline_seed {
        last_error = Some(prefer_manifest_error(last_error, inline_err));
    }

    Err(last_error
        .unwrap_or_else(|| ManifestClientError::Fetch("no manifest sources succeeded".to_owned())))
}

async fn fetch_dns_manifests(
    domain: &str,
    doh_urls: &[Url],
    tls: &Arc<rustls::ClientConfig>,
    browser: Browser,
    protector: Option<&Arc<dyn SocketProtector>>,
    cancellation: &CancellationToken,
) -> Result<Vec<String>, ManifestClientError> {
    let effective_doh = if doh_urls.is_empty() {
        doh::parse_doh_urls(&["auto".to_owned()]).map_err(ManifestClientError::Fetch)?
    } else {
        doh_urls.to_vec()
    };
    let records = doh::resolve_txt_with_protector(
        &effective_doh,
        domain,
        tls,
        browser,
        protector,
        cancellation,
    )
    .await
    .map_err(|err| ManifestClientError::Fetch(err.to_string()))?;
    let candidates = porta_wire::manifest::extract_dns_txt_manifests(&records);
    if !candidates.is_empty() {
        return Ok(candidates);
    }
    Err(ManifestClientError::Fetch(format!(
        "DNS TXT records at {domain} held no valid Porta manifest"
    )))
}

enum HttpsManifestOutcome {
    NotModified {
        dialed_addr: std::net::SocketAddr,
    },
    Modified {
        raw: String,
        etag: Option<String>,
        dialed_addr: std::net::SocketAddr,
    },
}

#[allow(clippy::too_many_arguments)]
async fn fetch_https_manifest(
    source_url: &str,
    if_none_match: Option<&str>,
    origin_hint: Option<&GatewayOriginHint>,
    doh_urls: &[Url],
    tls: &Arc<rustls::ClientConfig>,
    browser: Browser,
    evasion: porta_wire::evasion::EvasionConfig,
    protector: Option<&Arc<dyn SocketProtector>>,
    cancellation: &CancellationToken,
) -> Result<HttpsManifestOutcome, ManifestClientError> {
    let url = Url::parse(source_url)
        .map_err(|err| ManifestClientError::Fetch(format!("invalid manifest URL: {err}")))?;
    if url.scheme() != "https" {
        return Err(ManifestClientError::Fetch(
            "manifest URL must use https://".to_owned(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| ManifestClientError::Fetch("manifest URL has no host".to_owned()))?
        .trim_matches(['[', ']'])
        .to_owned();
    let port = url.port_or_known_default().unwrap_or(443);
    let effective_base_tls = match origin_hint.and_then(|h| h.thumbprint.as_deref()) {
        Some(tp) => crate::tls::config(None, Some(tp), false)
            .map_err(|err| ManifestClientError::Fetch(err.to_string()))?,
        None => Arc::clone(tls),
    };
    let resolved_ech = crate::tunnel::resolve_ech_config_bytes(
        evasion,
        None,
        &host,
        doh_urls,
        None,
        browser,
        protector,
        cancellation,
    )
    .await
    .map_err(|err| ManifestClientError::Fetch(err.to_string()))?;
    let (prepared_tls, wire_sni) = crate::tunnel::prepare_tls_and_sni_with_ech(
        &effective_base_tls,
        browser,
        false,
        false,
        &host,
        origin_hint.and_then(|h| h.sni.as_deref()),
        evasion,
        resolved_ech.as_deref(),
    )
    .map_err(|err| ManifestClientError::Fetch(err.to_string()))?;
    let server_name = ServerName::try_from(wire_sni)
        .map_err(|_| ManifestClientError::Fetch("invalid manifest TLS host".to_owned()))?;

    let exchange = async {
        let resolved_res = if let Some(hint_dials) = origin_hint
            .map(|h| h.dial.as_slice())
            .filter(|d| !d.is_empty())
        {
            Ok(hint_dials.to_vec())
        } else if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            Ok(vec![std::net::SocketAddr::new(ip, port)])
        } else if !doh_urls.is_empty() {
            doh::resolve_host_resilient_with_protector(
                doh_urls,
                &host,
                port,
                Some(tls),
                browser,
                protector,
                cancellation,
            )
            .await
            .map_err(|err| ManifestClientError::Fetch(err.to_string()))
        } else if !doh::is_local_or_reserved_domain(&host) {
            let builtin = doh::builtin_doh_urls();
            let platform_tls = doh::default_doh_tls().ok();
            doh::resolve_host_resilient_with_protector(
                &builtin,
                &host,
                port,
                platform_tls.as_ref().or(Some(tls)),
                browser,
                protector,
                cancellation,
            )
            .await
            .map_err(|err| ManifestClientError::Fetch(err.to_string()))
        } else {
            doh::resolve_host_resilient_with_protector(
                &[],
                &host,
                port,
                Some(tls),
                browser,
                protector,
                cancellation,
            )
            .await
            .map_err(|err| ManifestClientError::Fetch(err.to_string()))
        };
        let mut addresses = match resolved_res {
            Ok(addrs) if !addrs.is_empty() => addrs,
            Ok(_) | Err(_) => {
                let lkg = crate::failover::lookup_lkg_addresses_for_host(&host, port);
                if !lkg.is_empty() {
                    lkg
                } else if let Err(err) = resolved_res {
                    return Err(err);
                } else {
                    return Err(ManifestClientError::Fetch(format!(
                        "manifest host {host} resolved to no addresses"
                    )));
                }
            }
        };
        // Also append any previously verified LKG edge IPs at the tail so if all
        // freshly resolved Anycast IPs reset during TLS ClientHello, the known-good
        // IP is still tried within the multi-IP TLS retry loop.
        for lkg_addr in crate::failover::lookup_lkg_addresses_for_host(&host, port) {
            if !addresses.contains(&lkg_addr) {
                addresses.push(lkg_addr);
            }
        }
        let mut remaining = doh::interleave_address_families(&addresses);
        let connector = TlsConnector::from(Arc::new(prepared_tls));
        let mut tls_attempt = 0usize;
        let (tls_stream, dialed_addr) = loop {
            let (tcp, connected_addr) =
                doh::connect_tcp_with_nat64_fallback(&remaining, protector, cancellation)
                    .await
                    .map_err(|err| ManifestClientError::Fetch(err.to_string()))?;
            match crate::tunnel::h2::handshake_tls_with_evasion(
                tcp,
                connected_addr,
                &connector,
                server_name.clone(),
                evasion.tls_fragment,
                protector,
                cancellation,
            )
            .await
            {
                Ok(stream) => break (stream, connected_addr),
                Err(tls_err) => {
                    tls_attempt += 1;
                    remaining.retain(|cand| !doh::matches_dialed_or_nat64(*cand, connected_addr));
                    if remaining.is_empty() || tls_attempt >= 4 {
                        return Err(ManifestClientError::Fetch(tls_err.to_string()));
                    }
                }
            }
        };

        let (raw_bytes, etag) = if tls_stream.get_ref().1.alpn_protocol() == Some(b"h2") {
            let (requests, connection) = browser
                .h2_client()
                .handshake::<_, Bytes>(tls_stream)
                .await
                .map_err(|err| ManifestClientError::Fetch(err.to_string()))?;
            let _driver = AbortOnDropHandle::new(tokio::spawn(connection));
            let mut requests = requests
                .ready()
                .await
                .map_err(|err| ManifestClientError::Fetch(err.to_string()))?;
            let mut builder = Request::builder()
                .method(Method::GET)
                .uri(url.as_str())
                .header(http::header::ACCEPT, "application/json, text/plain, */*")
                .header(http::header::ACCEPT_ENCODING, "gzip")
                .header(http::header::USER_AGENT, browser.user_agent());
            if let Some(inm) = if_none_match {
                builder = builder.header(http::header::IF_NONE_MATCH, inm);
            } else {
                builder = builder.header(http::header::CACHE_CONTROL, "no-cache");
            }
            let mut req = builder
                .body(())
                .map_err(|err| ManifestClientError::Fetch(err.to_string()))?;
            browser.h2_headers(&mut req);
            let (resp_fut, _) = requests
                .send_request(req, true)
                .map_err(|err| ManifestClientError::Fetch(err.to_string()))?;
            let resp = resp_fut
                .await
                .map_err(|err| ManifestClientError::Fetch(err.to_string()))?;
            if resp.status() == StatusCode::NOT_MODIFIED && if_none_match.is_some() {
                return Ok(HttpsManifestOutcome::NotModified { dialed_addr });
            }
            if resp.status() != StatusCode::OK {
                return Err(ManifestClientError::Fetch(format!(
                    "manifest server {url} returned HTTP {}",
                    resp.status()
                )));
            }
            let etag = resp
                .headers()
                .get(http::header::ETAG)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let is_gzip = resp
                .headers()
                .get(http::header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|enc| {
                    let enc = enc.trim();
                    enc.eq_ignore_ascii_case("gzip") || enc.eq_ignore_ascii_case("x-gzip")
                });
            let mut body = resp.into_body();
            let mut buf = BytesMut::new();
            while let Some(chunk) = body.data().await {
                let chunk = chunk.map_err(|err| ManifestClientError::Fetch(err.to_string()))?;
                let _ = body.flow_control().release_capacity(chunk.len());
                if buf.len() + chunk.len() > MAX_MANIFEST_BYTES * 2 {
                    return Err(ManifestClientError::Wire(ManifestError::TooLarge));
                }
                buf.extend_from_slice(&chunk);
            }
            let decoded = if is_gzip || buf.starts_with(&[0x1f, 0x8b]) {
                Bytes::from(gunzip_manifest_bounded(&buf)?)
            } else {
                buf.freeze()
            };
            (decoded, etag)
        } else {
            match fetch_https_http1(tls_stream, &url, &host, if_none_match, browser).await? {
                None => return Ok(HttpsManifestOutcome::NotModified { dialed_addr }),
                Some(pair) => pair,
            }
        };
        // Also tolerate base64url-armored JSON files hosted on static CDNs.
        let text = String::from_utf8(raw_bytes.to_vec())
            .map_err(|_| ManifestClientError::Fetch("manifest response is not UTF-8".to_owned()))?;
        let trimmed = text.trim();
        let raw = if trimmed.starts_with('{') {
            trimmed.to_owned()
        } else if let Some(decoded) = decode_b64(trimmed) {
            String::from_utf8(decoded).map_err(|_| {
                ManifestClientError::Fetch("decoded manifest is not UTF-8".to_owned())
            })?
        } else {
            trimmed.to_owned()
        };
        Ok(HttpsManifestOutcome::Modified {
            raw,
            etag,
            dialed_addr,
        })
    };

    tokio::select! {
        _ = cancellation.cancelled() => Err(ManifestClientError::Fetch("cancelled".to_owned())),
        res = timeout(FETCH_TIMEOUT, exchange) => res
            .unwrap_or_else(|_| Err(ManifestClientError::Fetch(format!("fetch {url} timed out")))),
    }
}

async fn fetch_https_http1<S>(
    mut stream: S,
    url: &Url,
    host: &str,
    if_none_match: Option<&str>,
    browser: Browser,
) -> Result<Option<(Bytes, Option<String>)>, ManifestClientError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let mut target = url.path().to_owned();
    if target.is_empty() {
        target.push('/');
    }
    if let Some(query) = url.query() {
        target.push('?');
        target.push_str(query);
    }
    let cache_hdr = match if_none_match {
        Some(inm) if !inm.contains(['\r', '\n']) => format!("If-None-Match: {inm}\r\n"),
        _ => "Cache-Control: no-cache\r\n".to_owned(),
    };
    let host_header =
        doh::format_http1_host_header(host, url.port_or_known_default().unwrap_or(443));
    let req = format!(
        "GET {target} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {}\r\nAccept: application/json\r\nAccept-Encoding: gzip\r\n{cache_hdr}Connection: close\r\n\r\n",
        browser.user_agent()
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|err| ManifestClientError::Fetch(err.to_string()))?;
    stream
        .flush()
        .await
        .map_err(|err| ManifestClientError::Fetch(err.to_string()))?;
    let mut raw = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|err| ManifestClientError::Fetch(err.to_string()))?;
        if n == 0 {
            break;
        }
        if raw.len() + n > MAX_MANIFEST_BYTES * 2 + 4096 {
            return Err(ManifestClientError::Wire(ManifestError::TooLarge));
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(ManifestClientError::Fetch(
            "malformed HTTP/1.1 manifest response".to_owned(),
        ));
    };
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| ManifestClientError::Fetch("invalid HTTP/1.1 header".to_owned()))?;
    let status_line = head.lines().next().unwrap_or_default();
    if if_none_match.is_some()
        && (status_line.starts_with("HTTP/1.1 304") || status_line.starts_with("HTTP/1.0 304"))
    {
        return Ok(None);
    }
    let ok = status_line.starts_with("HTTP/1.1 200 ") || status_line.starts_with("HTTP/1.0 200 ");
    if !ok {
        return Err(ManifestClientError::Fetch(
            "HTTP/1.1 manifest source returned non-200".to_owned(),
        ));
    }
    let mut etag = None;
    let mut is_chunked = false;
    let mut is_gzip = false;
    for line in head.lines().skip(1) {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let val = val.trim();
        if name.eq_ignore_ascii_case("etag") && !val.is_empty() {
            etag = Some(val.to_owned());
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && val.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        } else if name.eq_ignore_ascii_case("content-encoding")
            && (val.eq_ignore_ascii_case("gzip") || val.eq_ignore_ascii_case("x-gzip"))
        {
            is_gzip = true;
        }
    }
    let body_raw = if is_chunked {
        decode_http1_chunked(&raw[split + 4..])?
    } else {
        raw[split + 4..].to_vec()
    };
    let body_bytes = if is_gzip || body_raw.starts_with(&[0x1f, 0x8b]) {
        Bytes::from(gunzip_manifest_bounded(&body_raw)?)
    } else {
        Bytes::from(body_raw)
    };
    Ok(Some((body_bytes, etag)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use porta_wire::manifest::{
        encode_verifying_key, ManifestGateway, ManifestTransport, MANIFEST_VERSION,
    };

    fn sample_manifest(seq: u64) -> Manifest {
        Manifest {
            version: MANIFEST_VERSION,
            sequence: seq,
            issued_at: 1_750_000_000,
            expires_at: 1_750_086_400,
            gateways: vec![
                ManifestGateway {
                    url: "https://jp1.vpn.example.com".to_owned(),
                    region: "jp-tyo".to_owned(),
                    weight: 100,
                    dial: vec!["198.51.100.10:443".parse().unwrap()],
                    transport: ManifestTransport::PreferH2,
                    thumbprint: String::new(),
                    sni: String::new(),
                    ws_path: String::new(),
                    evasion: Default::default(),
                    ech_config: String::new(),
                },
                ManifestGateway {
                    url: "https://sg1.vpn.example.com".to_owned(),
                    region: "sg-sin".to_owned(),
                    weight: 80,
                    dial: Vec::new(),
                    transport: ManifestTransport::Ws,
                    thumbprint: String::new(),
                    sni: String::new(),
                    ws_path: "/api/v2/realtime".to_owned(),
                    evasion: Default::default(),
                    ech_config: String::new(),
                },
            ],
            bootstrap_urls: Vec::new(),
            doh_urls: vec!["https://223.5.5.5/dns-query".to_owned()],
        }
    }

    #[test]
    fn seals_and_opens_encrypted_manifests_and_blocks_plaintext_downgrade() {
        let mut seed = [0_u8; 32];
        rand::rng().fill_bytes(&mut seed);
        let signing = SigningKey::from_bytes((&seed).into()).unwrap();
        let pub_b64 = encode_verifying_key(signing.verifying_key()).unwrap();
        let secret = b"0123456789abcdef0123456789abcdef";

        let manifest = sample_manifest(10);
        let encrypted_doc = encode_manifest_document(&manifest, &signing, Some(secret)).unwrap();
        assert!(
            !encrypted_doc.contains("jp1.vpn.example.com"),
            "encrypted manifest must hide gateway hostnames from GFW/CDN"
        );

        let opened = decode_manifest_document(
            encrypted_doc.as_bytes(),
            &pub_b64,
            Some(secret),
            1_750_000_100,
            Some(9),
        )
        .unwrap();
        assert_eq!(opened, manifest);

        // Wrong secret fails decryption
        let wrong_secret = b"fedcba9876543210fedcba9876543210";
        assert!(matches!(
            decode_manifest_document(
                encrypted_doc.as_bytes(),
                &pub_b64,
                Some(wrong_secret),
                1_750_000_100,
                None,
            ),
            Err(ManifestClientError::Decrypt)
        ));

        // Plaintext document rejected when secret is configured (anti-downgrade)
        let plaintext_doc = encode_manifest_document(&manifest, &signing, None).unwrap();
        assert!(matches!(
            decode_manifest_document(
                plaintext_doc.as_bytes(),
                &pub_b64,
                Some(secret),
                1_750_000_100,
                None,
            ),
            Err(ManifestClientError::UnencryptedDowngrade)
        ));
    }

    #[test]
    fn disk_cache_persists_and_enforces_monotonic_sequence() {
        let dir = tempfile::tempdir().unwrap();
        let mut seed = [7_u8; 32];
        seed[0] = 42;
        let signing = SigningKey::from_bytes((&seed).into()).unwrap();
        let pub_b64 = encode_verifying_key(signing.verifying_key()).unwrap();
        let cache = ManifestCache::beside(&dir.path().join("network-state.json"), &pub_b64);

        let m5 = sample_manifest(5);
        let doc5 = encode_manifest_document(&m5, &signing, None).unwrap();
        cache.save(5, &doc5).unwrap();
        assert_eq!(cache.highest_sequence(), Some(5));
        assert_eq!(
            cache.load_verified(&pub_b64, None, 1_750_000_100).unwrap(),
            m5
        );

        // Saving an older doc cannot lower highest_sequence, so rollback is caught
        let m4 = sample_manifest(4);
        let doc4 = encode_manifest_document(&m4, &signing, None).unwrap();
        cache.save(4, &doc4).unwrap();
        assert_eq!(cache.highest_sequence(), Some(5));
        assert!(matches!(
            cache.load_verified(&pub_b64, None, 1_750_000_100),
            Err(ManifestClientError::Wire(ManifestError::Rollback {
                got: 4,
                min: 5
            }))
        ));
    }

    #[tokio::test]
    async fn self_heals_via_learned_bootstrap_urls_when_original_source_is_dead() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let dir = tempfile::tempdir().unwrap();
        let mut seed = [9_u8; 32];
        seed[0] = 77;
        let signing = SigningKey::from_bytes((&seed).into()).unwrap();
        let pub_b64 = encode_verifying_key(signing.verifying_key()).unwrap();
        let cache = ManifestCache::beside(&dir.path().join("network-state.json"), &pub_b64);

        // Spin up a local TLS HTTP/1.1 mirror serving sequence=2.
        let certified =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("cert");
        let cert_der = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der())
                .expect("key");
        let server_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mirror_url = format!("https://localhost:{port}/v1/manifest");

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let mut m2 = sample_manifest(2);
        m2.issued_at = now - 60;
        m2.expires_at = now + 3600;
        let doc2 = encode_manifest_document(&m2, &signing, None).unwrap();
        let doc2_served = doc2.clone();
        tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                if let Ok(mut tls_stream) = acceptor.accept(tcp).await {
                    let mut req_buf = [0_u8; 1024];
                    let _ = tls_stream.read(&mut req_buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        doc2_served.len(),
                        doc2_served
                    );
                    let _ = tls_stream.write_all(resp.as_bytes()).await;
                    let _ = tls_stream.shutdown().await;
                }
            }
        });

        // Seed disk cache with an EXPIRED seq=1 manifest that advertised `mirror_url`.
        let mut m1_expired = sample_manifest(1);
        m1_expired.issued_at = 1_700_000_000;
        m1_expired.expires_at = 1_700_003_600;
        m1_expired.bootstrap_urls = vec![mirror_url.clone()];
        let doc1 = encode_manifest_document(&m1_expired, &signing, None).unwrap();
        cache.save(1, &doc1).unwrap();
        assert_eq!(
            cache.learned_bootstrap_urls(&pub_b64, None),
            vec![mirror_url]
        );

        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(cert_der).unwrap();
        let client_tls = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );
        let cancel = CancellationToken::new();
        let resolved = resolve_manifest(
            &["https://localhost:1/dead-manifest".to_owned()],
            &pub_b64,
            None,
            Some(&cache),
            &[],
            &client_tls,
            Browser::platform_default(),
            &cancel,
        )
        .await
        .expect("should self-heal via learned bootstrap URL from expired cached manifest");
        assert_eq!(resolved.sequence, 2);
        assert_eq!(cache.highest_sequence(), Some(2));
    }

    #[tokio::test]
    async fn revalidates_manifest_with_etag_and_304_not_modified() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let dir = tempfile::tempdir().unwrap();
        let signing = SigningKey::from_bytes((&[11_u8; 32]).into()).unwrap();
        let pub_b64 = encode_verifying_key(signing.verifying_key()).unwrap();
        let cache = ManifestCache::beside(&dir.path().join("network-state.json"), &pub_b64);

        let certified =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("cert");
        let cert_der = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der())
                .expect("key");
        let server_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let source_url = format!("https://localhost:{port}/v1/manifest");

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let mut m1 = sample_manifest(10);
        m1.issued_at = now - 30;
        m1.expires_at = now + 3600;
        let doc1 = encode_manifest_document(&m1, &signing, None).unwrap();
        let saw_304 = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_304_srv = saw_304.clone();
        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let Ok(mut tls_stream) = acceptor.accept(tcp).await else {
                    break;
                };
                let mut req_buf = [0_u8; 2048];
                let n = tls_stream.read(&mut req_buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let resp = if req_str
                    .to_ascii_lowercase()
                    .contains("if-none-match: \"v10\"")
                {
                    saw_304_srv.store(true, std::sync::atomic::Ordering::SeqCst);
                    "HTTP/1.1 304 Not Modified\r\nETag: \"v10\"\r\nConnection: close\r\n\r\n"
                        .to_owned()
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: \"v10\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        doc1.len(),
                        doc1
                    )
                };
                let _ = tls_stream.write_all(resp.as_bytes()).await;
                let _ = tls_stream.shutdown().await;
            }
        });

        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(cert_der).unwrap();
        let client_tls = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );
        let cancel = CancellationToken::new();
        let first = resolve_manifest(
            std::slice::from_ref(&source_url),
            &pub_b64,
            None,
            Some(&cache),
            &[],
            &client_tls,
            Browser::platform_default(),
            &cancel,
        )
        .await
        .unwrap();
        assert_eq!(first.sequence, 10);
        assert_eq!(
            cache.conditional_etag_for(&source_url, &pub_b64, None, now),
            Some("\"v10\"".into())
        );
        // Near expiry (within 60s), conditional_etag_for returns None so a static CDN 304 never strands an expiring cache.
        assert_eq!(
            cache.conditional_etag_for(&source_url, &pub_b64, None, m1.expires_at - 30),
            None
        );

        let second = resolve_manifest(
            std::slice::from_ref(&source_url),
            &pub_b64,
            None,
            Some(&cache),
            &[],
            &client_tls,
            Browser::platform_default(),
            &cancel,
        )
        .await
        .unwrap();
        assert_eq!(second.sequence, 10);
        assert!(saw_304.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn staggered_mirror_racing_defeats_blackholed_primary_and_serves_gzip_chunked() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let signing = SigningKey::from_bytes((&[21_u8; 32]).into()).unwrap();
        let pub_b64 = encode_verifying_key(signing.verifying_key()).unwrap();
        let certified =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("cert");
        let cert_der = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der())
                .expect("key");
        let server_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));

        // Primary mirror accepts TCP and hangs silently (simulating GFW SNI blackhole).
        let blackhole = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blackhole_port = blackhole.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((_tcp, _)) = blackhole.accept().await {
                tokio::time::sleep(Duration::from_secs(15)).await;
            }
        });

        // Secondary mirror responds immediately with HTTP/1.1 chunked + Content-Encoding: gzip!
        let healthy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let healthy_port = healthy.local_addr().unwrap().port();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let mut m = sample_manifest(33);
        m.issued_at = now - 30;
        m.expires_at = now + 3600;
        let raw_doc = encode_manifest_document(&m, &signing, None).unwrap();
        let gz = gzip_compress_manifest(raw_doc.as_bytes()).unwrap();
        let saw_accept_gzip = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let saw_accept_gzip_srv = saw_accept_gzip.clone();
        tokio::spawn(async move {
            if let Ok((tcp, _)) = healthy.accept().await {
                if let Ok(mut tls_stream) = acceptor.accept(tcp).await {
                    let mut req_buf = [0_u8; 2048];
                    let n = tls_stream.read(&mut req_buf).await.unwrap_or(0);
                    let req_str = String::from_utf8_lossy(&req_buf[..n]).to_ascii_lowercase();
                    if req_str.contains("accept-encoding: gzip") {
                        saw_accept_gzip_srv.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    let mut resp = Vec::new();
                    resp.extend_from_slice(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nETag: \"v33-gzip\"\r\nConnection: close\r\n\r\n",
                    );
                    resp.extend_from_slice(format!("{:x}\r\n", gz.len()).as_bytes());
                    resp.extend_from_slice(&gz);
                    resp.extend_from_slice(b"\r\n0\r\n\r\n");
                    let _ = tls_stream.write_all(&resp).await;
                    let _ = tls_stream.shutdown().await;
                }
            }
        });

        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(cert_der).unwrap();
        let client_tls = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );
        let sources = vec![
            format!("https://localhost:{blackhole_port}/v1/manifest"),
            format!("https://localhost:{healthy_port}/v1/manifest"),
        ];
        let started = Instant::now();
        let resolved = resolve_manifest(
            &sources,
            &pub_b64,
            None,
            None,
            &[],
            &client_tls,
            Browser::platform_default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(resolved.sequence, 33);
        assert!(saw_accept_gzip.load(std::sync::atomic::Ordering::SeqCst));
        assert!(
            elapsed < Duration::from_millis(3500),
            "staggered mirror race took {elapsed:?} instead of <3.5s (sequential timeout is 8s)"
        );

        // Bounded decompression rejects a gzip bomb > MAX_MANIFEST_BYTES * 2.
        let bomb_plain = vec![b'A'; MAX_MANIFEST_BYTES * 2 + 1024];
        let bomb_gz = gzip_compress_manifest(&bomb_plain).unwrap();
        assert!(bomb_gz.len() < 4096);
        assert!(matches!(
            gunzip_manifest_bounded(&bomb_gz),
            Err(ManifestClientError::Wire(ManifestError::TooLarge))
        ));
    }

    #[tokio::test]
    async fn stale_if_error_rescues_multi_day_blackouts_without_allowing_downgrade_or_ancient_cache(
    ) {
        let dir = tempfile::tempdir().unwrap();
        let signing = SigningKey::from_bytes((&[31_u8; 32]).into()).unwrap();
        let pub_b64 = encode_verifying_key(signing.verifying_key()).unwrap();
        let secret = b"0123456789abcdef0123456789abcdef";
        let cache = ManifestCache::beside(&dir.path().join("network-state.json"), &pub_b64);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        // Expired 3 days ago (within 7-day MAX_STALE_MANIFEST_AGE_SECS).
        let mut stale_ok = sample_manifest(15);
        stale_ok.issued_at = now - 4 * 86_400;
        stale_ok.expires_at = now - 3 * 86_400;
        let doc = encode_manifest_document(&stale_ok, &signing, Some(secret)).unwrap();
        cache.save(15, &doc).unwrap();

        // Direct load_verified fails (expired), while load_verified_stale_if_error succeeds.
        assert!(matches!(
            cache.load_verified(&pub_b64, Some(secret), now),
            Err(ManifestClientError::Wire(ManifestError::Expired))
        ));
        assert_eq!(
            cache
                .load_verified_stale_if_error(
                    &pub_b64,
                    Some(secret),
                    now,
                    MAX_STALE_MANIFEST_AGE_SECS,
                )
                .unwrap()
                .sequence,
            15
        );
        // Beyond 7 days (+8 days) is rejected even under stale-if-error.
        assert!(matches!(
            cache.load_verified_stale_if_error(
                &pub_b64,
                Some(secret),
                stale_ok.expires_at + MAX_STALE_MANIFEST_AGE_SECS + 86_400,
                MAX_STALE_MANIFEST_AGE_SECS,
            ),
            Err(ManifestClientError::Wire(ManifestError::Expired))
        ));

        // Unreachable live source rescues connectivity via verified 3-day-stale cache!
        let client_tls = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        );
        let rescued = resolve_manifest(
            &["http://invalid-non-https.example/manifest".to_owned()],
            &pub_b64,
            Some(secret),
            Some(&cache),
            &[],
            &client_tls,
            Browser::platform_default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(rescued.sequence, 15);

        // Unencrypted downgrade in cache is still strictly rejected!
        let plain_doc = encode_manifest_document(&stale_ok, &signing, None).unwrap();
        cache.save(15, &plain_doc).unwrap();
        assert!(resolve_manifest(
            &["http://invalid-non-https.example/manifest".to_owned()],
            &pub_b64,
            Some(secret),
            Some(&cache),
            &[],
            &client_tls,
            Browser::platform_default(),
            &CancellationToken::new(),
        )
        .await
        .is_err());
    }

    #[tokio::test]
    async fn inline_manifest_seed_rescues_cold_boot_enforces_sequence_and_learns_bootstraps() {
        let dir = tempfile::tempdir().unwrap();
        let signing = SigningKey::from_bytes((&[0x53_u8; 32]).into()).unwrap();
        let pub_b64 = encode_verifying_key(signing.verifying_key()).unwrap();
        let secret = b"inline-manifest-secret-0123456789";

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        // Seed manifest minted 14 days ago (long past 1h TTL AND 7d stale cap!).
        let mut seed_manifest = sample_manifest(10);
        seed_manifest.issued_at = now - 14 * 86_400;
        seed_manifest.expires_at = now - 14 * 86_400 + 3600;
        seed_manifest.bootstrap_urls = vec!["https://cdn-mirror.example.invalid/m.json".into()];

        let encrypted_doc =
            encode_manifest_document(&seed_manifest, &signing, Some(secret)).unwrap();
        let inline_source = encode_inline_manifest_source(encrypted_doc.as_bytes()).unwrap();
        assert!(inline_source.starts_with(INLINE_MANIFEST_PREFIX));
        assert!(porta_wire::manifest::valid_bootstrap_source(&inline_source));

        // ProfileUri round-trip with inline seed and zero static server!
        let profile_uri = porta_wire::profile::ProfileUri {
            name: "ZeroNet".into(),
            server: String::new(),
            token: "tok-inline-0123456789".into(),
            manifest_urls: vec![inline_source.clone()],
            manifest_key: pub_b64.clone(),
            manifest_secret: String::from_utf8(secret.to_vec()).unwrap(),
            ..Default::default()
        };
        let encoded_uri = profile_uri.to_uri().unwrap();
        let parsed_uri = porta_wire::profile::ProfileUri::parse(&encoded_uri).unwrap();
        assert_eq!(parsed_uri.manifest_urls, vec![inline_source.clone()]);

        // Cold-boot with empty cache and unreachable network bootstrap rescues via inline seed!
        let cache = ManifestCache::beside(&dir.path().join("state.json"), &pub_b64);
        let client_tls = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        );
        let resolved = resolve_manifest(
            &[
                "http://unreachable-non-https.example/manifest".to_owned(),
                inline_source.clone(),
            ],
            &pub_b64,
            Some(secret),
            Some(&cache),
            &[],
            &client_tls,
            Browser::platform_default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(resolved.sequence, 10);
        assert_eq!(
            cache.learned_bootstrap_urls(&pub_b64, Some(secret)),
            vec!["https://cdn-mirror.example.invalid/m.json".to_owned()]
        );

        // Once cache advances to sequence 20, an older inline seed (sequence 10) cannot roll back!
        let mut newer = sample_manifest(20);
        newer.issued_at = now;
        newer.expires_at = now + 3600;
        let newer_doc = encode_manifest_document(&newer, &signing, Some(secret)).unwrap();
        cache.save(20, &newer_doc).unwrap();
        let after_update = resolve_manifest(
            std::slice::from_ref(&inline_source),
            &pub_b64,
            Some(secret),
            Some(&cache),
            &[],
            &client_tls,
            Browser::platform_default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(after_update.sequence, 20);

        // Wrong secret on inline-only profile is strictly rejected!
        let empty_cache = ManifestCache::beside(&dir.path().join("empty.json"), &pub_b64);
        assert!(matches!(
            resolve_manifest(
                &[inline_source],
                &pub_b64,
                Some(b"wrong-secret-0123456789abcdef"),
                Some(&empty_cache),
                &[],
                &client_tls,
                Browser::platform_default(),
                &CancellationToken::new(),
            )
            .await,
            Err(ManifestClientError::Decrypt)
        ));
    }

    #[tokio::test]
    async fn https_manifest_retries_tls_rst_on_first_ip_and_populates_lkg_for_dns_blackout() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let _guard = crate::test_global_state_lock().lock().await;
        let dir = tempfile::tempdir().unwrap();
        crate::failover::set_lkg_cache_dir(Some(dir.path()));
        crate::failover::clear_lkg_endpoints();
        crate::doh::clear_dns_ip_cache();

        let host = "manifest-cdn.porta-edge.test";
        let signing = SigningKey::from_bytes((&[0x61_u8; 32]).into()).unwrap();
        let pub_b64 = encode_verifying_key(signing.verifying_key()).unwrap();
        let certified =
            rcgen::generate_simple_self_signed(vec![host.to_owned()]).expect("self-signed cert");
        let cert_der = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der())
                .expect("key");
        let server_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));

        // Bind a healthy HTTPS listener on 127.0.0.2:<port> and a TLS-RST listener on 127.0.0.1:<port>
        // (or fall back to LKG verification on 127.0.0.1 if 127.0.0.2 is unavailable on non-Linux).
        let healthy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = healthy.local_addr().unwrap().port();
        let healthy_addr = healthy.local_addr().unwrap();
        let rst_listener = tokio::net::TcpListener::bind(("127.0.0.2", port))
            .await
            .ok();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let mut m = sample_manifest(44);
        m.issued_at = now - 10;
        m.expires_at = now + 3600;
        let doc = encode_manifest_document(&m, &signing, None).unwrap();

        let dead_doh = vec![Url::parse("https://127.0.0.1:1/dns-query").unwrap()];
        if let Some(rst) = rst_listener.as_ref() {
            let rst_ip = rst.local_addr().unwrap().ip();
            crate::doh::seed_doh_dns_cache_for_test(&dead_doh, host, &[rst_ip, healthy_addr.ip()]);
        } else {
            crate::doh::seed_doh_dns_cache_for_test(&dead_doh, host, &[healthy_addr.ip()]);
        }
        if let Some(rst) = rst_listener {
            tokio::spawn(async move {
                while let Ok((tcp, _)) = rst.accept().await {
                    // Immediate drop before TLS ServerHello simulates GFW TCP RST after ClientHello!
                    drop(tcp);
                }
            });
        }
        tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((tcp, _)) = healthy.accept().await else {
                    break;
                };
                let Ok(mut tls_stream) = acceptor.accept(tcp).await else {
                    break;
                };
                let mut req_buf = [0_u8; 1024];
                let _ = tls_stream.read(&mut req_buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    doc.len(),
                    doc
                );
                let _ = tls_stream.write_all(resp.as_bytes()).await;
                let _ = tls_stream.shutdown().await;
            }
        });

        let mut root_store = rustls::RootCertStore::empty();
        root_store.add(cert_der).unwrap();
        let client_tls = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(root_store)
                .with_no_client_auth(),
        );
        let source = format!("https://{host}:{port}/v1/manifest");
        let _allow_loopback_lkg = crate::failover::AllowLoopbackLkgGuard::enable();

        // First fetch: 127.0.0.2 resets TLS, client immediately retries 127.0.0.1, verifies P-256 signature, and records LKG!
        let resolved1 = resolve_manifest(
            std::slice::from_ref(&source),
            &pub_b64,
            None,
            None,
            &dead_doh,
            &client_tls,
            Browser::platform_default(),
            &CancellationToken::new(),
        )
        .await
        .expect("multi-IP TLS retry should succeed on healthy secondary Anycast IP");
        assert_eq!(resolved1.sequence, 44);
        assert_eq!(
            crate::failover::lookup_lkg_addresses_for_host(host, port),
            vec![healthy_addr]
        );

        // Total DNS + DoH blackout: clear DNS cache completely while DoH points to dead port 1;
        // empty-cache cold-ish manifest refresh still succeeds via persisted LKG IP!
        crate::doh::clear_dns_ip_cache();
        let resolved2 = resolve_manifest(
            std::slice::from_ref(&source),
            &pub_b64,
            None,
            None,
            &dead_doh,
            &client_tls,
            Browser::platform_default(),
            &CancellationToken::new(),
        )
        .await
        .expect("verified LKG endpoint should rescue manifest fetch during total DNS/DoH blackout");
        assert_eq!(resolved2.sequence, 44);

        crate::failover::clear_lkg_endpoints();
        crate::failover::set_lkg_cache_dir(None);
        crate::doh::clear_dns_ip_cache();
    }

    #[test]
    fn active_gateway_gossip_source_inserts_before_inline_and_deduplicates() {
        let inline = "inline:eyJzZXF1ZW5jZSI6MX0".to_owned();
        let cdn = "https://cdn.example.com/manifest.json".to_owned();
        let merged = manifest_sources_with_active_gateway_gossip(
            &[cdn.clone(), inline.clone()],
            Some("https://hk1.porta-edge.io:8443/"),
        );
        assert_eq!(
            merged,
            vec![
                cdn,
                "https://hk1.porta-edge.io:8443/v1/manifest".to_owned(),
                inline.clone(),
            ]
        );
        // Duplicate active gateway or custom --manifest-path on same origin is not re-inserted.
        let dedup = manifest_sources_with_active_gateway_gossip(
            &merged,
            Some("https://HK1.porta-edge.io:8443"),
        );
        assert_eq!(dedup, merged);
        let custom_path = vec![
            "https://hk1.porta-edge.io:8443/static/fleet.json".to_owned(),
            inline,
        ];
        assert_eq!(
            manifest_sources_with_active_gateway_gossip(
                &custom_path,
                Some("https://hk1.porta-edge.io:8443")
            ),
            custom_path
        );
    }

    #[tokio::test]
    async fn active_gateway_gossip_honors_verified_dial_sni_and_thumbprint_hints() {
        use sha2::{Digest as _, Sha256};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let signing = SigningKey::from_bytes((&[0x77_u8; 32]).into()).unwrap();
        let pub_b64 = encode_verifying_key(signing.verifying_key()).unwrap();

        let origin_host = "cloaked-gw.porta.invalid";
        let decoy_sni = "cdn.decoy.example";
        let certified =
            rcgen::generate_simple_self_signed(vec![origin_host.to_owned()]).expect("cert");
        let cert_der_bytes = certified.cert.der().to_vec();
        let thumbprint_hex: String = Sha256::digest(&cert_der_bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let cert_der = rustls::pki_types::CertificateDer::from(cert_der_bytes);
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der())
                .expect("key");
        let server_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = listener.local_addr().unwrap();
        let port = local_addr.port();
        let origin_url = format!("https://{origin_host}:{port}");

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let gw_entry = ManifestGateway {
            url: origin_url.clone(),
            region: "hk".to_owned(),
            weight: 100,
            dial: vec![local_addr],
            transport: ManifestTransport::Auto,
            thumbprint: thumbprint_hex,
            sni: decoy_sni.to_owned(),
            ws_path: String::new(),
            evasion: Default::default(),
            ech_config: String::new(),
        };
        let seed_manifest = Manifest {
            version: 1,
            sequence: 1,
            issued_at: now - 7200,
            expires_at: now - 3600,
            gateways: vec![gw_entry.clone()],
            bootstrap_urls: Vec::new(),
            doh_urls: Vec::new(),
        };
        let seed_doc = encode_manifest_document(&seed_manifest, &signing, None).unwrap();
        let inline_seed = encode_inline_manifest_source(seed_doc.as_bytes()).unwrap();

        let live_manifest = Manifest {
            version: 1,
            sequence: 2,
            issued_at: now - 10,
            expires_at: now + 3600,
            gateways: vec![gw_entry],
            bootstrap_urls: Vec::new(),
            doh_urls: Vec::new(),
        };
        let live_doc = encode_manifest_document(&live_manifest, &signing, None).unwrap();

        let observed_sni = Arc::new(std::sync::Mutex::new(None::<String>));
        let observed_sni_srv = observed_sni.clone();
        tokio::spawn(async move {
            if let Ok((tcp, _)) = listener.accept().await {
                if let Ok(mut tls_stream) = acceptor.accept(tcp).await {
                    *observed_sni_srv.lock().unwrap() =
                        tls_stream.get_ref().1.server_name().map(ToOwned::to_owned);
                    let mut req_buf = [0_u8; 1024];
                    let _ = tls_stream.read(&mut req_buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        live_doc.len(),
                        live_doc
                    );
                    let _ = tls_stream.write_all(resp.as_bytes()).await;
                    let _ = tls_stream.shutdown().await;
                }
            }
        });

        // Empty root store proves thumbprint pinning + SNI override + dial hint all engaged!
        let empty_webpki_tls = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth(),
        );
        let gossip_sources = manifest_sources_with_active_gateway_gossip(
            std::slice::from_ref(&inline_seed),
            Some(origin_url.as_str()),
        );
        let refreshed = resolve_manifest(
            &gossip_sources,
            &pub_b64,
            None,
            None,
            &[],
            &empty_webpki_tls,
            Browser::platform_default(),
            &CancellationToken::new(),
        )
        .await
        .expect(
            "verified gateway dial/sni/thumbprint hints should allow in-tunnel manifest gossip",
        );
        assert_eq!(refreshed.sequence, 2);
        assert_eq!(observed_sni.lock().unwrap().as_deref(), Some(decoy_sni));

        // A stale disk cache (seq=1) cannot undercut a newer verified inline seed (seq=2).
        let dir = tempfile::tempdir().unwrap();
        let cache = ManifestCache::beside(&dir.path().join("network-state.json"), &pub_b64);
        let mut stale_m1 = sample_manifest(1);
        stale_m1.issued_at = now - 60;
        stale_m1.expires_at = now + 3600;
        let stale_doc1 = encode_manifest_document(&stale_m1, &signing, None).unwrap();
        cache
            .save_with_etag(1, &stale_doc1, Some(("\"v1\"", "https://localhost:1/dead")))
            .unwrap();

        let mut newer_seed_m2 = sample_manifest(2);
        newer_seed_m2.issued_at = now - 30;
        newer_seed_m2.expires_at = now + 3600;
        let newer_seed_doc2 = encode_manifest_document(&newer_seed_m2, &signing, None).unwrap();
        let newer_inline = encode_inline_manifest_source(newer_seed_doc2.as_bytes()).unwrap();
        let rescued = resolve_manifest(
            &["https://localhost:1/dead".to_owned(), newer_inline],
            &pub_b64,
            None,
            Some(&cache),
            &[],
            &empty_webpki_tls,
            Browser::platform_default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap();
        assert_eq!(rescued.sequence, 2);
        assert_eq!(cache.highest_sequence(), Some(2));
    }

    #[test]
    fn save_fresh_with_etag_and_keys_enforces_cross_key_floor_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let signing_a = SigningKey::from_bytes((&[0x81_u8; 32]).into()).unwrap();
        let signing_b = SigningKey::from_bytes((&[0x82_u8; 32]).into()).unwrap();
        let key_a = encode_verifying_key(signing_a.verifying_key()).unwrap();
        let key_b = encode_verifying_key(signing_b.verifying_key()).unwrap();
        let dual_keys = format!("{key_a},{key_b}");

        let anchor = dir.path().join("network-state.json");
        let dual_cache = ManifestCache::beside(&anchor, &dual_keys);
        let doc5 = encode_manifest_document(&sample_manifest(5), &signing_a, None).unwrap();
        dual_cache
            .save_fresh_with_etag_and_keys(&dual_keys, 5, &doc5, None)
            .unwrap();

        // Retiring key_a leaves key_b with floor=5; saving sequence 4 must be rejected.
        let key_b_cache = ManifestCache::beside(&anchor, &key_b);
        let doc4 = encode_manifest_document(&sample_manifest(4), &signing_b, None).unwrap();
        assert!(matches!(
            key_b_cache.save_fresh_with_etag_and_keys(&key_b, 4, &doc4, None),
            Err(ManifestClientError::Wire(ManifestError::Rollback {
                got: 4,
                min: 5
            }))
        ));
        let doc6 = encode_manifest_document(&sample_manifest(6), &signing_b, None).unwrap();
        key_b_cache
            .save_fresh_with_etag_and_keys(&key_b, 6, &doc6, None)
            .unwrap();
        assert_eq!(key_b_cache.highest_sequence_for_keys(&key_b), Some(6));
    }
}
