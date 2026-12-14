use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine as _;
use chrono::{SecondsFormat, Utc};
use rand::Rng as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use thiserror::Error;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0};
use windows_sys::Win32::Storage::FileSystem::{
    MoveFileExW, ReplaceFileW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
};
use windows_sys::Win32::System::Threading::{
    CreateMutexW, ReleaseMutex, WaitForSingleObject, INFINITE,
};
use zeroize::Zeroizing;

use crate::tunnel::Transport;

use super::dpapi;

const MAX_STORE_SIZE: u64 = 1024 * 1024;
const STATE_VERSION: u8 = 2;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    pub server_url: String,
    /// Further gateways sharing the account; the fastest one is used.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backup_servers: Vec<String>,
    #[serde(with = "transport_serde")]
    pub transport: Transport,
    #[serde(default)]
    pub ca_path: String,
    #[serde(default)]
    pub thumbprint: String,
    pub reconnect: bool,
    #[serde(with = "duration_nanos")]
    pub reconnect_max_delay: Duration,
    /// Keep the local network reachable in a full tunnel.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_lan: bool,
    /// Connected when the user signs in; at most one profile has it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub connect_at_login: bool,
    /// `IP[:PORT]` of a relay that forwards to the gateway.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub relay: String,
    /// Per-gateway `origin=IP[:PORT]` relay mappings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relays: Vec<String>,
    /// DNS-over-HTTPS resolver URLs (`auto` for built-in resolvers).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub doh_urls: Vec<String>,
    /// Signed manifest HTTPS URLs or `dns:domain` records.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub manifest_sources: Vec<String>,
    /// Ed25519 manifest verification public key (base64url).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub manifest_key: String,
    /// Optional manifest decryption secret (base64url).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub manifest_secret: String,
    /// Bypass Mainland China domestic IPv4/IPv6 supernets in a full tunnel.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bypass_china: bool,
    /// Full-tunnel excluded CIDRs imported from a single-profile URI.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_routes: Vec<String>,
    /// Full-tunnel excluded DNS domains resolved to host bypass routes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_domains: Vec<String>,
    /// Optional local HTTP/SOCKS5 proxy bind address (e.g. `127.0.0.1:1080`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub local_proxy: String,
    /// Custom HTTP/1.1 WebSocket tunnel upgrade path (empty uses `/v1/ws`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ws_path: String,
    /// Benign TLS ClientHello SNI hostname override imported from `porta://profile`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tls_sni: String,
    /// Optional DPI evasion settings imported from `porta://profile`.
    #[serde(
        default,
        skip_serializing_if = "porta_wire::evasion::EvasionConfig::is_off"
    )]
    pub evasion: porta_wire::evasion::EvasionConfig,
    /// Optional base64-encoded RFC 9849 `ECHConfigList`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ech_config: String,
    /// The browser whose handshakes connections copy; empty for the default.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub browser: String,
    pub created_at: String,
    pub updated_at: String,
}

impl Profile {
    /// The browser this profile's connections copy.
    pub fn browser(&self) -> crate::fingerprint::Browser {
        self.browser
            .parse()
            .unwrap_or_else(|_| crate::fingerprint::Browser::platform_default())
    }

    pub fn display_endpoint(&self) -> &str {
        if !self.server_url.is_empty() {
            &self.server_url
        } else if let Some(first) = self
            .manifest_sources
            .iter()
            .find(|s| !s.starts_with(porta_wire::manifest::INLINE_MANIFEST_PREFIX))
        {
            first.as_str()
        } else {
            "manifest"
        }
    }

    pub fn new(
        name: impl Into<String>,
        server_url: impl Into<String>,
        transport: Transport,
    ) -> Self {
        Self {
            id: String::new(),
            name: name.into(),
            server_url: server_url.into(),
            backup_servers: Vec::new(),
            transport,
            ca_path: String::new(),
            thumbprint: String::new(),
            reconnect: true,
            reconnect_max_delay: Duration::from_secs(30),
            allow_lan: false,
            connect_at_login: false,
            relay: String::new(),
            relays: Vec::new(),
            doh_urls: Vec::new(),
            manifest_sources: Vec::new(),
            manifest_key: String::new(),
            manifest_secret: String::new(),
            bypass_china: false,
            exclude_routes: Vec::new(),
            exclude_domains: Vec::new(),
            local_proxy: String::new(),
            ws_path: String::new(),
            tls_sni: String::new(),
            evasion: porta_wire::evasion::EvasionConfig::default(),
            ech_config: String::new(),
            browser: String::new(),
            created_at: String::new(),
            updated_at: String::new(),
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
struct Record {
    #[serde(flatten)]
    profile: Profile,
    protected_token: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    protected_manifest_secret: String,
}

#[derive(Clone, Deserialize, Serialize)]
struct State {
    version: u8,
    #[serde(default)]
    profiles: Vec<Record>,
}

pub struct Store {
    path: PathBuf,
    state: Mutex<State>,
}

#[derive(Debug, Error)]
pub enum ProfileError {
    #[error("profile store path is required")]
    MissingPath,
    #[error("read profile store: {0}")]
    Read(#[source] std::io::Error),
    #[error("profile store exceeds maximum size")]
    TooLarge,
    #[error("decode profile store: {0}")]
    Decode(#[from] serde_json::Error),
    #[error("unsupported profile store version {0}")]
    UnsupportedVersion(u8),
    #[error("profile {index}: {message}")]
    InvalidRecord { index: usize, message: String },
    #[error("{0}")]
    Invalid(String),
    #[error("profile not found")]
    NotFound,
    #[error("profile token is corrupt")]
    CorruptToken,
    #[error("protect profile token: {0}")]
    Protect(#[source] std::io::Error),
    #[error("unprotect profile token: {0}")]
    Unprotect(#[source] std::io::Error),
    #[error("profile store lock is poisoned")]
    Poisoned,
    #[error("persist profile store: {0}")]
    Persist(#[source] std::io::Error),
}

struct StoreProcessLock(HANDLE);

impl Drop for StoreProcessLock {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                let _ = ReleaseMutex(self.0);
                let _ = CloseHandle(self.0);
            }
        }
    }
}

fn lock_store_file(path: &Path) -> Result<StoreProcessLock, ProfileError> {
    let normalized = fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .to_lowercase();
    let digest = hex::encode(Sha256::digest(normalized.as_bytes()));
    let name: Vec<u16> = format!("Local\\PortaProfileStore-{digest}")
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
    if handle.is_null() {
        return Err(ProfileError::Persist(std::io::Error::last_os_error()));
    }
    let wait = unsafe { WaitForSingleObject(handle, INFINITE) };
    if wait != WAIT_OBJECT_0 && wait != WAIT_ABANDONED {
        let error = std::io::Error::last_os_error();
        unsafe {
            let _ = CloseHandle(handle);
        }
        return Err(ProfileError::Persist(error));
    }
    Ok(StoreProcessLock(handle))
}

fn load_state_from_disk(path: &Path) -> Result<State, ProfileError> {
    match fs::read(path) {
        Ok(data) => {
            if data.len() as u64 > MAX_STORE_SIZE {
                return Err(ProfileError::TooLarge);
            }
            let state: State = serde_json::from_slice(&data)?;
            if state.version != STATE_VERSION {
                return Err(ProfileError::UnsupportedVersion(state.version));
            }
            for (index, record) in state.profiles.iter().enumerate() {
                validate(&record.profile).map_err(|error| ProfileError::InvalidRecord {
                    index: index + 1,
                    message: error.to_string(),
                })?;
            }
            Ok(state)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(State {
            version: STATE_VERSION,
            profiles: Vec::new(),
        }),
        Err(error) => Err(ProfileError::Read(error)),
    }
}

fn unprotect_manifest_secret(record: &Record) -> Result<String, ProfileError> {
    if !record.protected_manifest_secret.is_empty() {
        let protected = Zeroizing::new(
            STANDARD_NO_PAD
                .decode(&record.protected_manifest_secret)
                .map_err(|_| ProfileError::CorruptToken)?,
        );
        let plain = Zeroizing::new(dpapi::unprotect(&protected).map_err(ProfileError::Unprotect)?);
        return String::from_utf8(plain.to_vec()).map_err(|_| ProfileError::CorruptToken);
    }
    // Transparent migration for pre-DPAPI legacy records.
    Ok(record.profile.manifest_secret.clone())
}

impl Store {
    pub fn open(path: PathBuf) -> Result<Self, ProfileError> {
        if path.as_os_str().is_empty() {
            return Err(ProfileError::MissingPath);
        }
        let _file_lock = lock_store_file(&path)?;
        let mut state = load_state_from_disk(&path)?;
        // Migrate any legacy plaintext manifest_secret entries to DPAPI immediately.
        let mut migrated = false;
        for record in &mut state.profiles {
            if record.protected_manifest_secret.is_empty()
                && !record.profile.manifest_secret.is_empty()
            {
                let protected = Zeroizing::new(
                    dpapi::protect(
                        record.profile.manifest_secret.as_bytes(),
                        false,
                        "Porta client manifest secret",
                    )
                    .map_err(ProfileError::Protect)?,
                );
                record.protected_manifest_secret = STANDARD_NO_PAD.encode(&protected);
                record.profile.manifest_secret.clear();
                migrated = true;
            }
        }
        if migrated {
            persist(&path, &state).map_err(ProfileError::Persist)?;
        }
        Ok(Self {
            path,
            state: Mutex::new(state),
        })
    }

    pub fn list(&self) -> Result<Vec<Profile>, ProfileError> {
        let mut state = self.state.lock().map_err(|_| ProfileError::Poisoned)?;
        let _file_lock = lock_store_file(&self.path)?;
        *state = load_state_from_disk(&self.path)?;
        let mut profiles = Vec::with_capacity(state.profiles.len());
        for record in &state.profiles {
            let mut profile = record.profile.clone();
            profile.manifest_secret = unprotect_manifest_secret(record)?;
            profiles.push(profile);
        }
        profiles.sort_by_cached_key(|profile| profile.name.to_lowercase());
        Ok(profiles)
    }

    pub fn save(&self, mut profile: Profile, token: &str) -> Result<Profile, ProfileError> {
        let now = Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true);
        if profile.id.is_empty() {
            profile.id = random_id();
            profile.created_at = now.clone();
        }
        profile.updated_at = now;
        if profile.reconnect_max_delay.is_zero() {
            profile.reconnect_max_delay = Duration::from_secs(30);
        }
        profile.name = profile.name.trim().to_owned();
        profile.server_url = profile.server_url.trim().to_owned();
        for server in &mut profile.backup_servers {
            *server = server.trim().to_owned();
        }
        profile.backup_servers.retain(|server| !server.is_empty());
        validate(&profile)?;

        let mut state = self.state.lock().map_err(|_| ProfileError::Poisoned)?;
        let _file_lock = lock_store_file(&self.path)?;
        *state = load_state_from_disk(&self.path)?;
        let index = state
            .profiles
            .iter()
            .position(|record| record.profile.id == profile.id);
        let mut protected_token = String::new();
        if let Some(index) = index {
            protected_token = state.profiles[index].protected_token.clone();
            profile.created_at = state.profiles[index].profile.created_at.clone();
        }
        if !token.is_empty() {
            let protected = Zeroizing::new(
                dpapi::protect(token.as_bytes(), false, "Porta client profile")
                    .map_err(ProfileError::Protect)?,
            );
            protected_token = STANDARD_NO_PAD.encode(&protected);
        }
        if protected_token.is_empty() {
            return Err(ProfileError::Invalid(
                "profile token is required".to_owned(),
            ));
        }

        let plain_manifest_secret = Zeroizing::new(profile.manifest_secret.trim().to_owned());
        let protected_manifest_secret = if plain_manifest_secret.is_empty() {
            String::new()
        } else {
            let protected = Zeroizing::new(
                dpapi::protect(
                    plain_manifest_secret.as_bytes(),
                    false,
                    "Porta client manifest secret",
                )
                .map_err(ProfileError::Protect)?,
            );
            STANDARD_NO_PAD.encode(&protected)
        };
        let mut disk_profile = profile.clone();
        disk_profile.manifest_secret.clear();

        let previous = state.clone();
        let record = Record {
            profile: disk_profile,
            protected_token,
            protected_manifest_secret,
        };
        if let Some(index) = index {
            state.profiles[index] = record;
        } else {
            state.profiles.push(record);
        }
        if let Err(error) = persist(&self.path, &state) {
            *state = previous;
            return Err(ProfileError::Persist(error));
        }
        profile.manifest_secret = plain_manifest_secret.to_string();
        Ok(profile)
    }

    pub fn token(&self, id: &str) -> Result<String, ProfileError> {
        let mut state = self.state.lock().map_err(|_| ProfileError::Poisoned)?;
        let _file_lock = lock_store_file(&self.path)?;
        *state = load_state_from_disk(&self.path)?;
        let record = state
            .profiles
            .iter()
            .find(|record| record.profile.id == id)
            .ok_or(ProfileError::NotFound)?;
        let protected = Zeroizing::new(
            STANDARD_NO_PAD
                .decode(&record.protected_token)
                .map_err(|_| ProfileError::CorruptToken)?,
        );
        let plain = Zeroizing::new(dpapi::unprotect(&protected).map_err(ProfileError::Unprotect)?);
        String::from_utf8(plain.to_vec()).map_err(|_| ProfileError::CorruptToken)
    }

    pub fn delete(&self, id: &str) -> Result<(), ProfileError> {
        let mut state = self.state.lock().map_err(|_| ProfileError::Poisoned)?;
        let _file_lock = lock_store_file(&self.path)?;
        *state = load_state_from_disk(&self.path)?;
        let index = state
            .profiles
            .iter()
            .position(|record| record.profile.id == id)
            .ok_or(ProfileError::NotFound)?;
        let previous = state.clone();
        state.profiles.remove(index);
        if let Err(error) = persist(&self.path, &state) {
            *state = previous;
            return Err(ProfileError::Persist(error));
        }
        Ok(())
    }
}

fn validate(profile: &Profile) -> Result<(), ProfileError> {
    if profile.id.is_empty() || profile.id.len() > 64 {
        return Err(ProfileError::Invalid("profile ID is invalid".to_owned()));
    }
    if profile.name.is_empty() || profile.name.chars().count() > 80 {
        return Err(ProfileError::Invalid(
            "profile name must contain 1 to 80 characters".to_owned(),
        ));
    }
    let has_manifest = !profile.manifest_sources.is_empty() && !profile.manifest_key.is_empty();
    if profile.server_url.is_empty() && !has_manifest {
        return Err(ProfileError::Invalid("server URL is required".to_owned()));
    }
    if profile.backup_servers.len() > porta_wire::profile::MAX_PROFILE_BACKUPS {
        return Err(ProfileError::Invalid(format!(
            "a profile lists at most {} backup gateways",
            porta_wire::profile::MAX_PROFILE_BACKUPS
        )));
    }
    Ok(())
}

fn random_id() -> String {
    let mut bytes = [0_u8; 12];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn persist(path: &Path, state: &State) -> std::io::Result<()> {
    let mut data = serde_json::to_vec_pretty(state)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    data.push(b'\n');
    if data.len() as u64 > MAX_STORE_SIZE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "profile store exceeds maximum size",
        ));
    }
    let directory = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "profile store has no parent directory",
        )
    })?;
    fs::create_dir_all(directory)?;
    let mut random = [0_u8; 8];
    rand::rng().fill_bytes(&mut random);
    let pending = directory.join(format!(".profiles-{}.tmp", hex::encode(random)));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&pending)?;
        file.write_all(&data)?;
        file.sync_all()?;
        drop(file);
        replace_file(&pending, path)
    })();
    let _ = fs::remove_file(&pending);
    result
}

fn replace_file(source: &Path, destination: &Path) -> std::io::Result<()> {
    let source = wide(source);
    let destination_wide = wide(destination);
    let success = unsafe {
        if destination.exists() {
            ReplaceFileW(
                destination_wide.as_ptr(),
                source.as_ptr(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                std::ptr::null(),
            )
        } else {
            MoveFileExW(
                source.as_ptr(),
                destination_wide.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        }
    };
    if success == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

mod transport_serde {
    use serde::{Deserialize, Deserializer, Serializer};

    use crate::tunnel::Transport;

    pub fn serialize<S>(value: &Transport, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(value.as_str())
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Transport, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Transport::parse_setting(&raw).map_err(serde::de::Error::custom)
    }
}

mod duration_nanos {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(value: &Duration, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let nanos = u64::try_from(value.as_nanos()).map_err(serde::ser::Error::custom)?;
        serializer.serialize_u64(nanos)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Duration, D::Error>
    where
        D: Deserializer<'de>,
    {
        Ok(Duration::from_nanos(u64::deserialize(deserializer)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_store_preserves_schema_and_protected_tokens() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("profiles.json");
        let store = Store::open(path.clone()).unwrap();
        let saved = store
            .save(
                Profile::new("Office", "https://porta.example:8443", Transport::Http3),
                "secret-token",
            )
            .unwrap();
        assert_eq!(store.token(&saved.id).unwrap(), "secret-token");

        let data = fs::read_to_string(&path).unwrap();
        assert!(data.ends_with('\n'));
        assert!(data.contains("\"version\": 2"));
        assert!(data.contains("\"reconnect_max_delay\": 30000000000"));
        assert!(!data.contains("secret-token"));

        let reopened = Store::open(path).unwrap();
        assert_eq!(reopened.token(&saved.id).unwrap(), "secret-token");
        assert_eq!(reopened.list().unwrap()[0].transport, Transport::Http3);
    }

    #[test]
    fn updates_keep_existing_tokens_and_sort_profiles() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::open(directory.path().join("profiles.json")).unwrap();
        let zulu = store
            .save(
                Profile::new("Zulu", "https://zulu.example", Transport::Auto),
                "zulu-token",
            )
            .unwrap();
        store
            .save(
                Profile::new("alpha", "https://alpha.example", Transport::Http2),
                "alpha-token",
            )
            .unwrap();
        let mut updated = zulu.clone();
        updated.name = "Beta".to_owned();
        let updated = store.save(updated, "").unwrap();
        assert_eq!(store.token(&updated.id).unwrap(), "zulu-token");
        assert_eq!(
            store
                .list()
                .unwrap()
                .into_iter()
                .map(|profile| profile.name)
                .collect::<Vec<_>>(),
            vec!["alpha".to_owned(), "Beta".to_owned()]
        );
        store.delete(&updated.id).unwrap();
        assert!(matches!(
            store.token(&updated.id),
            Err(ProfileError::NotFound)
        ));
    }

    #[test]
    fn oversized_changes_preserve_the_readable_store_and_existing_token() {
        let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let path = directory.path().join("profiles.json");
        let store = Store::open(path.clone()).unwrap();
        let saved = store
            .save(
                Profile::new("Office", "https://porta.example", Transport::Auto),
                "original-token",
            )
            .unwrap();
        let original = fs::read(&path).unwrap();

        for update in [true, false] {
            let mut oversized = saved.clone();
            if !update {
                oversized.id.clear();
            }
            oversized.ca_path = "\u{00e9}".repeat(MAX_STORE_SIZE as usize / 2);
            assert!(matches!(
                store.save(oversized, "replacement-token"),
                Err(ProfileError::Persist(error))
                    if error.kind() == std::io::ErrorKind::InvalidData
            ));
            assert_eq!(fs::read(&path).unwrap(), original);
            assert_eq!(store.list().unwrap().len(), 1);
            assert_eq!(store.token(&saved.id).unwrap(), "original-token");
            let reopened = Store::open(path.clone()).unwrap();
            assert_eq!(reopened.token(&saved.id).unwrap(), "original-token");
        }
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn persistence_limit_includes_the_final_newline() {
        let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let path = directory.path().join("profiles.json");
        let mut state = State {
            version: STATE_VERSION,
            profiles: vec![Record {
                profile: Profile {
                    id: "boundary".to_owned(),
                    ..Profile::new("Office", "https://porta.example", Transport::Auto)
                },
                protected_token: "unused".to_owned(),
                protected_manifest_secret: String::new(),
            }],
        };
        let length = serde_json::to_vec_pretty(&state).unwrap().len() + 1;
        state.profiles[0].profile.ca_path = "a".repeat(MAX_STORE_SIZE as usize - length);
        persist(&path, &state).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len(), MAX_STORE_SIZE);
        Store::open(path.clone()).unwrap();

        state.profiles[0].profile.ca_path.push('a');
        assert_eq!(
            persist(&path, &state).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        assert_eq!(fs::metadata(&path).unwrap().len(), MAX_STORE_SIZE);
        Store::open(path).unwrap();
    }

    #[test]
    fn manifest_secret_is_dpapi_protected_and_concurrent_handles_preserve_profiles() {
        let directory = tempfile::tempdir_in(std::env::current_dir().unwrap()).unwrap();
        let path = directory.path().join("profiles.json");
        let store_a = Store::open(path.clone()).unwrap();
        let store_b = Store::open(path.clone()).unwrap();

        let mut p1 = Profile::new("First", "https://one.example", Transport::Auto);
        p1.manifest_secret = "super-secret-manifest-key-0123456789".to_owned();
        store_a.save(p1, "token-one").unwrap();

        let raw = fs::read_to_string(&path).unwrap();
        assert!(
            !raw.contains("super-secret-manifest-key-0123456789"),
            "manifest_secret must not be stored in plaintext"
        );
        assert!(raw.contains("protected_manifest_secret"));

        // Second handle opened before p1 was saved must reload and preserve p1.
        let p2 = Profile::new("Second", "https://two.example", Transport::Auto);
        store_b.save(p2, "token-two").unwrap();
        let listed = store_a.list().unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(
            listed[0].manifest_secret,
            "super-secret-manifest-key-0123456789"
        );
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }
}
