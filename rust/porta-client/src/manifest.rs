//! Decentralized signed and optionally AES-256-GCM encrypted gateway manifests.
//!
//! Operators can publish a signed/encrypted manifest JSON on Cloudflare R2,
//! GitHub Pages, jsDelivr, OSS/COS, `GET /v1/manifest` on any gateway, or a
//! DNS `TXT` record (`dns:_porta.example.com`). Clients verify the offline
//! ECDSA P-256 signature, enforce monotonic `sequence` numbers against a local
//! disk cache to prevent rollback attacks, and fall back to the cached manifest
//! if all bootstrap mirrors are unreachable.

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::hkdf::{KeyType, Salt, HKDF_SHA256};
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use bytes::{Bytes, BytesMut};
use http::{Method, Request, StatusCode};
use p256::ecdsa::SigningKey;
use porta_wire::manifest::{
    verify_signed_payload, EncryptedManifest, Manifest, ManifestError, SignedManifest,
    ENCRYPTED_MANIFEST_AAD, ENCRYPTED_MANIFEST_HKDF_INFO, MANIFEST_VERSION, MAX_MANIFEST_BYTES,
};
use rand::Rng as _;
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;
use url::Url;

use crate::doh;
use crate::fingerprint::Browser;
use crate::tunnel::SocketProtector;

const NONCE_LEN: usize = 12;
const FETCH_TIMEOUT: Duration = Duration::from_secs(8);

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

pub struct ManifestCache {
    path: PathBuf,
}

impl ManifestCache {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// Derives a deterministic cache file path beside `anchor_path` (such as
    /// `network-state.json`) scoped to the manifest verifying key.
    pub fn beside(anchor_path: &Path, public_key_b64: &str) -> Self {
        let digest = Sha256::digest(public_key_b64.trim().as_bytes());
        let suffix = hex::encode(&digest[..8]);
        let dir = anchor_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        Self {
            path: dir.join(format!("manifest-cache-{suffix}.json")),
        }
    }

    pub fn highest_sequence(&self) -> Option<u64> {
        let bytes = fs::read(&self.path).ok()?;
        let parsed: CachedManifestState = serde_json::from_slice(&bytes).ok()?;
        Some(parsed.highest_sequence)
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

    /// Returns verified `bootstrap_urls` advertised by the last signed manifest
    /// even if that cached manifest's `expires_at` window has since elapsed, so
    /// clients self-heal if an original profile bootstrap domain is later
    /// blocked or retired.
    pub fn learned_bootstrap_urls(
        &self,
        trusted_public_key_b64: &str,
        secret: Option<&[u8]>,
    ) -> Vec<String> {
        let Ok(bytes) = fs::read(&self.path) else {
            return Vec::new();
        };
        let Ok(parsed) = serde_json::from_slice::<CachedManifestState>(&bytes) else {
            return Vec::new();
        };
        decode_manifest_ignoring_expiry(
            parsed.raw_document.as_bytes(),
            trusted_public_key_b64,
            secret,
            Some(parsed.highest_sequence),
        )
        .map(|manifest| manifest.bootstrap_urls)
        .unwrap_or_default()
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
        let highest_sequence = self
            .highest_sequence()
            .map_or(sequence, |prev| prev.max(sequence));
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
    let _ = porta_wire::manifest::parse_verifying_keys(trusted_public_key_b64)?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ManifestClientError::Fetch("system clock is before 1970".to_owned()))?
        .as_secs() as i64;
    let min_sequence = cache.and_then(ManifestCache::highest_sequence);
    let mut effective_sources: Vec<String> = sources
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if let Some(cache) = cache {
        for learned in cache.learned_bootstrap_urls(trusted_public_key_b64, secret) {
            let trimmed = learned.trim();
            if !trimmed.is_empty() && !effective_sources.iter().any(|s| s == trimmed) {
                effective_sources.push(trimmed.to_owned());
            }
        }
    }
    struct BestManifestCandidate {
        manifest: Manifest,
        raw: String,
        etag_meta: Option<(String, String)>,
    }

    let mut best: Option<BestManifestCandidate> = None;
    let mut last_error: Option<ManifestClientError> = None;

    for source in &effective_sources {
        if cancellation.is_cancelled() {
            return Err(ManifestClientError::Fetch("cancelled".to_owned()));
        }
        let trimmed_source = source.trim();
        if let Some(domain) = trimmed_source.strip_prefix("dns:") {
            match fetch_dns_manifests(
                domain.trim(),
                doh_urls,
                tls,
                browser,
                protector,
                cancellation,
            )
            .await
            {
                Ok(docs) => {
                    let mut matched_source = false;
                    for raw in docs {
                        let floor = best.as_ref().map(|c| c.manifest.sequence).or(min_sequence);
                        match decode_manifest_document(
                            raw.as_bytes(),
                            trusted_public_key_b64,
                            secret,
                            now_unix,
                            floor,
                        ) {
                            Ok(manifest) => {
                                if best.as_ref().is_none_or(|current| {
                                    manifest.sequence > current.manifest.sequence
                                }) {
                                    best = Some(BestManifestCandidate {
                                        manifest,
                                        raw,
                                        etag_meta: None,
                                    });
                                }
                                matched_source = true;
                            }
                            Err(err) => last_error = Some(err),
                        }
                    }
                    if matched_source {
                        break;
                    }
                }
                Err(err) => last_error = Some(err),
            }
            continue;
        }

        let if_none_match = cache.and_then(|c| {
            c.conditional_etag_for(trimmed_source, trusted_public_key_b64, secret, now_unix)
        });
        match fetch_https_manifest(
            trimmed_source,
            if_none_match.as_deref(),
            doh_urls,
            tls,
            browser,
            protector,
            cancellation,
        )
        .await
        {
            Ok(HttpsManifestOutcome::NotModified) => {
                if let Some(cache) = cache {
                    if let Ok(cached) =
                        cache.load_verified(trusted_public_key_b64, secret, now_unix)
                    {
                        return Ok(cached);
                    }
                }
            }
            Ok(HttpsManifestOutcome::Modified { raw, etag }) => {
                let floor = best.as_ref().map(|c| c.manifest.sequence).or(min_sequence);
                match decode_manifest_document(
                    raw.as_bytes(),
                    trusted_public_key_b64,
                    secret,
                    now_unix,
                    floor,
                ) {
                    Ok(manifest) => {
                        let etag_meta = etag.map(|tag| (tag, trimmed_source.to_owned()));
                        best = Some(BestManifestCandidate {
                            manifest,
                            raw,
                            etag_meta,
                        });
                        break;
                    }
                    Err(err) => last_error = Some(err),
                }
            }
            Err(err) => last_error = Some(err),
        }
    }

    if let Some(BestManifestCandidate {
        manifest,
        raw,
        etag_meta,
    }) = best
    {
        if let Some(cache) = cache {
            let meta_ref = etag_meta
                .as_ref()
                .map(|(tag, src)| (tag.as_str(), src.as_str()));
            let _ = cache.save_with_etag(manifest.sequence, &raw, meta_ref);
        }
        return Ok(manifest);
    }

    if let Some(cache) = cache {
        if let Ok(cached) = cache.load_verified(trusted_public_key_b64, secret, now_unix) {
            return Ok(cached);
        }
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
    NotModified,
    Modified { raw: String, etag: Option<String> },
}

async fn fetch_https_manifest(
    source_url: &str,
    if_none_match: Option<&str>,
    doh_urls: &[Url],
    tls: &Arc<rustls::ClientConfig>,
    browser: Browser,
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
    let server_name = ServerName::try_from(host.clone())
        .map_err(|_| ManifestClientError::Fetch("invalid manifest TLS host".to_owned()))?;

    let exchange = async {
        let addresses = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            vec![std::net::SocketAddr::new(ip, port)]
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
            .map_err(|err| ManifestClientError::Fetch(err.to_string()))?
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
            .map_err(|err| ManifestClientError::Fetch(err.to_string()))?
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
            .map_err(|err| ManifestClientError::Fetch(err.to_string()))?
        };
        if addresses.is_empty() {
            return Err(ManifestClientError::Fetch(format!(
                "manifest host {host} resolved to no addresses"
            )));
        }
        let (tcp, _) = doh::connect_tcp_with_nat64_fallback(&addresses, protector, cancellation)
            .await
            .map_err(|err| ManifestClientError::Fetch(err.to_string()))?;
        let tls_cfg = browser.tls(tls, false);
        let tls_stream = TlsConnector::from(Arc::new(tls_cfg))
            .connect(server_name, tcp)
            .await
            .map_err(|err| ManifestClientError::Fetch(err.to_string()))?;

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
                return Ok(HttpsManifestOutcome::NotModified);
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
            (buf.freeze(), etag)
        } else {
            match fetch_https_http1(tls_stream, &url, &host, if_none_match, browser).await? {
                None => return Ok(HttpsManifestOutcome::NotModified),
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
        Ok(HttpsManifestOutcome::Modified { raw, etag })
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
    let req = format!(
        "GET {target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {}\r\nAccept: application/json\r\n{cache_hdr}Connection: close\r\n\r\n",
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
    let etag = head.lines().skip(1).find_map(|line| {
        let (name, val) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("etag") {
            let v = val.trim();
            (!v.is_empty()).then(|| v.to_owned())
        } else {
            None
        }
    });
    Ok(Some((Bytes::copy_from_slice(&raw[split + 4..]), etag)))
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
}
