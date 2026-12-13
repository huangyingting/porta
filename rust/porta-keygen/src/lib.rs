use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::hkdf::{KeyType, Salt, HKDF_SHA256};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use porta_wire::manifest::{
    encode_dns_txt_records, sign_payload_with_extra_keys, EncryptedManifest, Manifest,
    ManifestGateway, ENCRYPTED_MANIFEST_AAD, ENCRYPTED_MANIFEST_HKDF_INFO, MANIFEST_VERSION,
};
use rand::RngExt as _;
use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, KeyPair,
    KeyUsagePurpose, SerialNumber, PKCS_ECDSA_P256_SHA256,
};
use serde::Deserialize;
use thiserror::Error;
use time::OffsetDateTime;

const DEFAULT_VALIDITY: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const COMMON_NAME: &str = "Porta development gateway";

#[derive(Debug, Error)]
pub enum GenerateError {
    #[error("distinct certificate and key paths are required")]
    InvalidPaths,
    #[error("at least one DNS name or IP address is required")]
    MissingHosts,
    #[error("host list contained no usable names")]
    EmptyHosts,
    #[error("certificate validity is outside the supported time range")]
    InvalidValidity,
    #[error("generate private key: {0}")]
    GenerateKey(#[source] rcgen::Error),
    #[error("configure certificate: {0}")]
    Configure(#[source] rcgen::Error),
    #[error("create certificate: {0}")]
    CreateCertificate(#[source] rcgen::Error),
    #[error("create {path}: {source}")]
    Create {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("write {path}: {source}")]
    Write {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("close {path}: {source}")]
    Close {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("read {path}: {source}")]
    Read {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("manifest error: {0}")]
    Manifest(String),
}

pub struct Options {
    pub hosts: Vec<String>,
    pub valid_for: Duration,
}

pub fn generate(
    certificate_path: &Path,
    key_path: &Path,
    mut options: Options,
) -> Result<(), GenerateError> {
    if certificate_path.as_os_str().is_empty()
        || key_path.as_os_str().is_empty()
        || certificate_path == key_path
    {
        return Err(GenerateError::InvalidPaths);
    }
    if options.hosts.is_empty() {
        return Err(GenerateError::MissingHosts);
    }
    options.hosts = options
        .hosts
        .into_iter()
        .map(|host| host.trim().to_owned())
        .filter(|host| !host.is_empty())
        .collect();
    if options.hosts.is_empty() {
        return Err(GenerateError::EmptyHosts);
    }
    if options.valid_for.is_zero() {
        options.valid_for = DEFAULT_VALIDITY;
    }

    let now = OffsetDateTime::now_utc();
    let valid_for =
        time::Duration::try_from(options.valid_for).map_err(|_| GenerateError::InvalidValidity)?;
    let not_before = now
        .checked_sub(time::Duration::minutes(5))
        .ok_or(GenerateError::InvalidValidity)?;
    let not_after = now
        .checked_add(valid_for)
        .ok_or(GenerateError::InvalidValidity)?;

    let mut params = CertificateParams::new(options.hosts).map_err(GenerateError::Configure)?;
    params.not_before = not_before;
    params.not_after = not_after;
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, COMMON_NAME);
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let mut serial = [0_u8; 16];
    rand::rng().fill(&mut serial);
    serial[0] &= 0x7f;
    params.serial_number = Some(SerialNumber::from_slice(&serial));

    // Generate ECDSA P-256 so self-signed gateway certificates are compatible
    // with all browser TLS/QUIC signature_algorithms lists (Chrome, Edge, Firefox).
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(GenerateError::GenerateKey)?;
    let certificate = params
        .self_signed(&key)
        .map_err(GenerateError::CreateCertificate)?;
    let certificate_pem = certificate.pem();
    let key_pem = key.serialize_pem();

    write_exclusive(certificate_path, 0o644, certificate_pem.as_bytes())?;
    if let Err(error) = write_exclusive(key_path, 0o600, key_pem.as_bytes()) {
        let _ = fs::remove_file(certificate_path);
        return Err(error);
    }
    Ok(())
}

/// Generates an ECDSA P-256 manifest signing keypair: writes the PKCS#8 PEM
/// private key to `private_key_path` (`0600`) and the base64url SPKI public
/// key (`manifest_key`) to `public_key_path` (`0644`), returning the public
/// key string.
pub fn generate_manifest_keypair(
    private_key_path: &Path,
    public_key_path: &Path,
) -> Result<String, GenerateError> {
    if private_key_path.as_os_str().is_empty()
        || public_key_path.as_os_str().is_empty()
        || private_key_path == public_key_path
    {
        return Err(GenerateError::InvalidPaths);
    }
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(GenerateError::GenerateKey)?;
    let key_pem = key.serialize_pem();
    let signing_key = porta_wire::manifest::parse_signing_key(&key_pem)
        .expect("freshly generated P-256 PKCS#8 PEM is valid");
    let public_b64 = porta_wire::manifest::encode_verifying_key(signing_key.verifying_key())
        .expect("P-256 verifying key encodes as SPKI");
    let public_line = format!("{public_b64}\n");
    write_exclusive(public_key_path, 0o644, public_line.as_bytes())?;
    if let Err(error) = write_exclusive(private_key_path, 0o600, key_pem.as_bytes()) {
        let _ = fs::remove_file(public_key_path);
        return Err(error);
    }
    Ok(public_b64)
}

#[derive(Deserialize)]
struct UnsignedManifestInput {
    #[serde(default)]
    version: u8,
    #[serde(default)]
    sequence: u64,
    #[serde(default)]
    issued_at: i64,
    #[serde(default)]
    expires_at: i64,
    gateways: Vec<ManifestGateway>,
    #[serde(default)]
    bootstrap_urls: Vec<String>,
    #[serde(default)]
    doh_urls: Vec<String>,
}

struct Aes256KeyLen;

impl KeyType for Aes256KeyLen {
    fn len(&self) -> usize {
        32
    }
}

pub struct SignManifestOptions<'a> {
    pub input_path: &'a Path,
    pub signing_key_path: &'a Path,
    pub extra_signing_key_paths: &'a [std::path::PathBuf],
    pub output_path: &'a Path,
    pub secret_path: Option<&'a Path>,
    pub dns_txt_output_path: Option<&'a Path>,
    pub valid_for: Duration,
}

/// Signs (and optionally AES-256-GCM encrypts) a static gateway manifest JSON
/// file for publishing to Cloudflare R2, GitHub Pages, jsDelivr, OSS/COS, or
/// DNS `TXT` records (`porta-manifest=<base64url>`). Missing or zero
/// `issued_at`, `sequence`, and `expires_at` fields are populated automatically
/// from the current UTC timestamp and `valid_for`.
pub fn sign_manifest_file(options: SignManifestOptions<'_>) -> Result<Manifest, GenerateError> {
    let raw_input =
        fs::read_to_string(options.input_path).map_err(|source| GenerateError::Read {
            path: options.input_path.display().to_string(),
            source,
        })?;
    let parsed: UnsignedManifestInput = serde_json::from_str(&raw_input)
        .map_err(|err| GenerateError::Manifest(format!("parse unsigned manifest JSON: {err}")))?;
    let mut protected_inputs: Vec<&Path> = vec![options.signing_key_path];
    protected_inputs.extend(
        options
            .extra_signing_key_paths
            .iter()
            .map(std::path::PathBuf::as_path),
    );
    if let Some(secret_path) = options.secret_path {
        protected_inputs.push(secret_path);
    }
    let out_canon = fs::canonicalize(options.output_path).ok();
    for protected in protected_inputs {
        let same_raw = protected == options.output_path;
        let same_canon = out_canon.is_some() && fs::canonicalize(protected).ok() == out_canon;
        if same_raw || same_canon {
            return Err(GenerateError::Manifest(format!(
                "refusing to overwrite key/secret input file {}",
                options.output_path.display()
            )));
        }
    }
    let key_pem =
        fs::read_to_string(options.signing_key_path).map_err(|source| GenerateError::Read {
            path: options.signing_key_path.display().to_string(),
            source,
        })?;
    let signing_key = porta_wire::manifest::parse_signing_key(&key_pem)
        .map_err(|err| GenerateError::Manifest(err.to_string()))?;
    let mut extra_signing_keys = Vec::with_capacity(options.extra_signing_key_paths.len());
    for extra_path in options.extra_signing_key_paths {
        let extra_pem = fs::read_to_string(extra_path).map_err(|source| GenerateError::Read {
            path: extra_path.display().to_string(),
            source,
        })?;
        extra_signing_keys.push(
            porta_wire::manifest::parse_signing_key(&extra_pem)
                .map_err(|err| GenerateError::Manifest(err.to_string()))?,
        );
    }

    let secret = match options.secret_path {
        Some(path) => {
            let text = fs::read_to_string(path).map_err(|source| GenerateError::Read {
                path: path.display().to_string(),
                source,
            })?;
            let trimmed = text.trim().to_owned();
            if trimmed.len() < 12 {
                return Err(GenerateError::Manifest(
                    "manifest secret must be at least 12 characters".to_owned(),
                ));
            }
            Some(trimmed)
        }
        None => None,
    };

    let now_unix = OffsetDateTime::now_utc().unix_timestamp();
    let ttl_secs = if options.valid_for.is_zero() {
        DEFAULT_VALIDITY.as_secs() as i64
    } else {
        options.valid_for.as_secs().max(60) as i64
    };
    let issued_at = if parsed.issued_at > 0 {
        parsed.issued_at
    } else {
        now_unix
    };
    let sequence = if parsed.sequence > 0 {
        parsed.sequence
    } else {
        now_unix.max(1) as u64
    };
    let expires_at = if parsed.expires_at > 0 {
        parsed.expires_at
    } else {
        issued_at.saturating_add(ttl_secs)
    };
    let manifest = Manifest {
        version: if parsed.version == 0 {
            MANIFEST_VERSION
        } else {
            parsed.version
        },
        sequence,
        issued_at,
        expires_at,
        gateways: parsed.gateways,
        bootstrap_urls: parsed.bootstrap_urls,
        doh_urls: parsed.doh_urls,
    };
    manifest
        .validate(issued_at.max(now_unix), None)
        .map_err(|err| GenerateError::Manifest(err.to_string()))?;

    let payload = serde_json::to_vec(&manifest)
        .map_err(|err| GenerateError::Manifest(format!("serialize manifest: {err}")))?;
    let signed = sign_payload_with_extra_keys(&signing_key, &extra_signing_keys, &payload)
        .map_err(|err| GenerateError::Manifest(err.to_string()))?;
    let signed_json = serde_json::to_vec(&signed)
        .map_err(|err| GenerateError::Manifest(format!("serialize signed envelope: {err}")))?;

    let mut document = if let Some(secret) = secret.as_deref() {
        let mut nonce_bytes = [0_u8; 12];
        rand::rng().fill(&mut nonce_bytes);
        let prk = Salt::new(HKDF_SHA256, &nonce_bytes).extract(secret.as_bytes());
        let okm = prk
            .expand(&[ENCRYPTED_MANIFEST_HKDF_INFO], Aes256KeyLen)
            .map_err(|_| GenerateError::Manifest("HKDF expand failed".to_owned()))?;
        let mut key_bytes = [0_u8; 32];
        okm.fill(&mut key_bytes)
            .map_err(|_| GenerateError::Manifest("HKDF fill failed".to_owned()))?;
        let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
            .map_err(|_| GenerateError::Manifest("AES-256-GCM key init failed".to_owned()))?;
        let key = LessSafeKey::new(unbound);
        let nonce = Nonce::try_assume_unique_for_key(&nonce_bytes)
            .map_err(|_| GenerateError::Manifest("AES-256-GCM nonce failed".to_owned()))?;
        let mut buffer = signed_json;
        key.seal_in_place_append_tag(nonce, Aad::from(ENCRYPTED_MANIFEST_AAD), &mut buffer)
            .map_err(|_| GenerateError::Manifest("AES-256-GCM encryption failed".to_owned()))?;
        let encrypted = EncryptedManifest {
            v: MANIFEST_VERSION,
            nonce: URL_SAFE_NO_PAD.encode(nonce_bytes),
            ciphertext: URL_SAFE_NO_PAD.encode(buffer),
        };
        serde_json::to_string(&encrypted).map_err(|err| {
            GenerateError::Manifest(format!("serialize encrypted manifest: {err}"))
        })?
    } else {
        String::from_utf8(signed_json)
            .map_err(|err| GenerateError::Manifest(format!("UTF-8 manifest: {err}")))?
    };

    if let Some(txt_path) = options.dns_txt_output_path {
        let txt_records = encode_dns_txt_records(&document)
            .map_err(|err| GenerateError::Manifest(err.to_string()))?;
        let mut txt_output = txt_records.join("\n");
        txt_output.push('\n');
        write_overwrite_atomic(txt_path, 0o644, txt_output.as_bytes())?;
    }
    document.push('\n');
    write_overwrite_atomic(options.output_path, 0o644, document.as_bytes())?;
    Ok(manifest)
}

fn write_overwrite_atomic(path: &Path, mode: u32, contents: &[u8]) -> Result<(), GenerateError> {
    let mut nonce = [0_u8; 6];
    rand::rng().fill(&mut nonce);
    let temp = path.with_extension(format!(
        "tmp-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        nonce[0], nonce[1], nonce[2], nonce[3], nonce[4], nonce[5]
    ));
    write_exclusive(&temp, mode, contents)?;
    fs::rename(&temp, path).map_err(|source| {
        let _ = fs::remove_file(&temp);
        GenerateError::Write {
            path: path.display().to_string(),
            source,
        }
    })
}

fn write_exclusive(path: &Path, mode: u32, contents: &[u8]) -> Result<(), GenerateError> {
    #[cfg(windows)]
    let mut file = if mode & 0o077 == 0 {
        create_private_windows_file(path).map_err(|source| GenerateError::Create {
            path: path.display().to_string(),
            source,
        })?
    } else {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|source| GenerateError::Create {
                path: path.display().to_string(),
                source,
            })?
    };
    #[cfg(not(windows))]
    let mut file = {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(mode);
        }
        #[cfg(not(unix))]
        let _ = mode;
        options.open(path).map_err(|source| GenerateError::Create {
            path: path.display().to_string(),
            source,
        })?
    };
    if let Err(source) = file.write_all(contents) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(GenerateError::Write {
            path: path.display().to_string(),
            source,
        });
    }
    close(file, path)
}

#[cfg(windows)]
fn create_private_windows_file(path: &Path) -> std::io::Result<File> {
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt as _;
    use std::os::windows::io::FromRawHandle as _;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let user_sid = unsafe {
        let mut token = null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut len = 0u32;
        let _ = GetTokenInformation(token, TokenUser, null_mut(), 0, &mut len);
        if len == 0 {
            let err = std::io::Error::last_os_error();
            let _ = CloseHandle(token);
            return Err(err);
        }
        let mut buf = vec![0u8; len as usize];
        if GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len) == 0 {
            let err = std::io::Error::last_os_error();
            let _ = CloseHandle(token);
            return Err(err);
        }
        let token_user = &*(buf.as_ptr().cast::<TOKEN_USER>());
        let mut sid_wstr: *mut u16 = null_mut();
        if ConvertSidToStringSidW(token_user.User.Sid, &mut sid_wstr) == 0 || sid_wstr.is_null() {
            let err = std::io::Error::last_os_error();
            let _ = CloseHandle(token);
            return Err(err);
        }
        let mut slen = 0usize;
        while *sid_wstr.add(slen) != 0 {
            slen += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(sid_wstr, slen));
        let _ = LocalFree(sid_wstr.cast());
        let _ = CloseHandle(token);
        sid
    };

    let sddl = format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{user_sid})");
    let sddl_wide: Vec<u16> = sddl.encode_utf16().chain(std::iter::once(0)).collect();
    let mut sd = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    } == 0
        || sd.is_null()
    {
        return Err(std::io::Error::last_os_error());
    }
    let attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let wide_path: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            wide_path.as_ptr(),
            FILE_GENERIC_WRITE,
            0,
            &attrs,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    unsafe {
        let _ = LocalFree(sd);
    }
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_handle(handle.cast()) })
}

fn close(file: File, path: &Path) -> Result<(), GenerateError> {
    if let Err(source) = file.sync_all() {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(GenerateError::Close {
            path: path.display().to_string(),
            source,
        });
    }
    drop(file);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_self_signed_p256_certificate_and_private_key() {
        let directory = tempfile::tempdir().unwrap();
        let certificate_path = directory.path().join("server.crt");
        let key_path = directory.path().join("server.key");
        generate(
            &certificate_path,
            &key_path,
            Options {
                hosts: vec!["localhost".to_owned(), "127.0.0.1".to_owned()],
                valid_for: Duration::from_secs(3600),
            },
        )
        .unwrap();

        let certificate_pem = fs::read(&certificate_path).unwrap();
        let (_, pem) = x509_parser::pem::parse_x509_pem(&certificate_pem).unwrap();
        let certificate = pem.parse_x509().unwrap();
        assert_eq!(
            certificate
                .subject()
                .iter_common_name()
                .next()
                .unwrap()
                .as_str(),
            Ok(COMMON_NAME)
        );
        let alternatives = &certificate
            .subject_alternative_name()
            .unwrap()
            .unwrap()
            .value
            .general_names;
        assert!(alternatives.iter().any(|name| matches!(
            name,
            x509_parser::extensions::GeneralName::DNSName("localhost")
        )));
        assert!(alternatives.iter().any(|name| matches!(
            name,
            x509_parser::extensions::GeneralName::IPAddress(address)
                if *address == [127, 0, 0, 1]
        )));
        certificate.verify_signature(None).unwrap();

        let key = fs::read_to_string(&key_path).unwrap();
        assert_eq!(key.lines().next(), Some("-----BEGIN PRIVATE KEY-----"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                fs::metadata(key_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn never_clobbers_existing_outputs_or_leaves_an_orphaned_certificate() {
        for existing in ["server.crt", "server.key"] {
            let directory = tempfile::tempdir().unwrap();
            let certificate_path = directory.path().join("server.crt");
            let key_path = directory.path().join("server.key");
            fs::write(directory.path().join(existing), b"original").unwrap();
            assert!(generate(
                &certificate_path,
                &key_path,
                Options {
                    hosts: vec!["localhost".to_owned()],
                    valid_for: Duration::from_secs(3600),
                },
            )
            .is_err());
            assert_eq!(
                fs::read(directory.path().join(existing)).unwrap(),
                b"original"
            );
            if existing == "server.key" {
                assert!(!certificate_path.exists());
            }
        }
    }

    #[test]
    fn signs_and_encrypts_static_manifest_and_dns_txt_output() {
        let dir = tempfile::tempdir().unwrap();
        let priv_path = dir.path().join("manifest.key");
        let pub_path = dir.path().join("manifest.pub");
        let pub_key = generate_manifest_keypair(&priv_path, &pub_path).unwrap();

        let unsigned_path = dir.path().join("unsigned.json");
        fs::write(
            &unsigned_path,
            r#"{"gateways":[{"url":"https://hk1.example.com","region":"hk","weight":200,"transport":"prefer_h2"}]}"#,
        )
        .unwrap();

        let extra_priv_path = dir.path().join("manifest-next.key");
        let extra_pub_path = dir.path().join("manifest-next.pub");
        let extra_pub_key = generate_manifest_keypair(&extra_priv_path, &extra_pub_path).unwrap();

        let signed_out = dir.path().join("manifest.signed.json");
        let txt_out = dir.path().join("manifest.txt");
        let signed_manifest = sign_manifest_file(SignManifestOptions {
            input_path: &unsigned_path,
            signing_key_path: &priv_path,
            extra_signing_key_paths: std::slice::from_ref(&extra_priv_path),
            output_path: &signed_out,
            secret_path: None,
            dns_txt_output_path: Some(&txt_out),
            valid_for: Duration::from_secs(7200),
        })
        .unwrap();
        assert_eq!(signed_manifest.gateways.len(), 1);
        let raw_signed = fs::read_to_string(&signed_out).unwrap();
        let parsed_env: porta_wire::manifest::SignedManifest =
            serde_json::from_str(&raw_signed).unwrap();
        assert_eq!(parsed_env.signatures.len(), 1);
        let payload = porta_wire::manifest::verify_signed_payload(&parsed_env, &pub_key).unwrap();
        let payload_next =
            porta_wire::manifest::verify_signed_payload(&parsed_env, &extra_pub_key).unwrap();
        assert_eq!(payload, payload_next);
        let decoded: Manifest = serde_json::from_slice(&payload).unwrap();
        assert_eq!(decoded, signed_manifest);
        let txt = fs::read_to_string(&txt_out).unwrap();
        let txt_lines: Vec<String> = txt.lines().map(str::to_owned).collect();
        assert!(!txt_lines.is_empty());
        assert!(txt_lines
            .iter()
            .all(|line| line.len() <= porta_wire::manifest::MAX_DNS_TXT_CHARACTER_STRING));
        let mut shuffled = txt_lines.clone();
        shuffled.reverse();
        let reassembled = porta_wire::manifest::extract_dns_txt_manifests(&shuffled);
        assert_eq!(reassembled, vec![raw_signed.trim().to_owned()]);

        let secret_path = dir.path().join("manifest.secret");
        fs::write(&secret_path, "super-secret-manifest-seed-1234\n").unwrap();
        let enc_out = dir.path().join("manifest.enc.json");
        sign_manifest_file(SignManifestOptions {
            input_path: &unsigned_path,
            signing_key_path: &priv_path,
            extra_signing_key_paths: &[],
            output_path: &enc_out,
            secret_path: Some(&secret_path),
            dns_txt_output_path: None,
            valid_for: Duration::from_secs(7200),
        })
        .unwrap();
        let raw_enc = fs::read_to_string(&enc_out).unwrap();
        let enc_env: EncryptedManifest = serde_json::from_str(&raw_enc).unwrap();
        assert_eq!(enc_env.v, MANIFEST_VERSION);
        assert!(!enc_env.ciphertext.is_empty());
    }
}
