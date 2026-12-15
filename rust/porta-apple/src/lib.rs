//! C interface to the Porta tunnel for the macOS and iOS apps.
//!
//! The apps' packet tunnel extension (`NEPacketTunnelProvider`) calls these
//! functions through `include/porta.h`: it creates a device identity, either
//! a key file or an external signer such as a Secure Enclave key, connects a
//! session, applies the session's addresses and routes to the tunnel's
//! network settings, and moves packets between `NEPacketTunnelFlow` and
//! [`porta_send`] / [`porta_receive`]. Sockets the extension opens are kept
//! out of its own tunnel by the system, so no socket protection is needed.
//!
//! Every function is safe to call from any thread. Errors are written as
//! NUL-terminated UTF-8 into the caller's buffer; account denials start with
//! `account-denied:CODE:` so the app can explain them.

use std::ffi::{c_char, c_void, CStr};
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use porta_client::identity::Identity;
use porta_client::tls;
use porta_client::tunnel::{ClientConfig, ClientError, Connection, ProofProvider, Transport};
use porta_wire::device_auth::{device_id_from_encoded, signature_payload, Proof, NONCE_SIZE};
use rand::Rng as _;
use serde_json::json;
use tokio::runtime::Runtime;
use tokio_util::sync::CancellationToken;
use url::Url;

pub const PORTA_OK: i32 = 0;
/// The tunnel failed in a way that reconnecting may fix.
pub const PORTA_RETRYABLE: i32 = -1;
/// Reconnecting with the same settings will fail again.
pub const PORTA_PERMANENT: i32 = -2;
/// The gateway refused the account or device; see the error text.
pub const PORTA_DENIED: i32 = -3;

pub const PORTA_TRANSPORT_AUTO: u32 = 0;
pub const PORTA_TRANSPORT_HTTP2: u32 = 2;
pub const PORTA_TRANSPORT_HTTP3: u32 = 3;
pub const PORTA_TRANSPORT_PREFER_HTTP2: u32 = 4;
pub const PORTA_TRANSPORT_WEBSOCKET: u32 = 5;

static PENDING_CANCELLATION: std::sync::LazyLock<std::sync::Mutex<CancellationToken>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(CancellationToken::new()));

fn pending_child_token() -> CancellationToken {
    PENDING_CANCELLATION
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .child_token()
}

/// Cancels any in-flight `porta_resolve_candidates` or `porta_connect` operations.
#[unsafe(no_mangle)]
pub extern "C" fn porta_cancel_pending() {
    PENDING_CANCELLATION
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .cancel();
}

/// Resets the shared pending cancellation token prior to starting a tunnel.
#[unsafe(no_mangle)]
pub extern "C" fn porta_reset_pending_cancellation() {
    *PENDING_CANCELLATION
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = CancellationToken::new();
}

const MAX_SIGNATURE: usize = 128;

/// Signs `message` with the device's P-256 key (ECDSA over SHA-256) and
/// writes the DER signature. Returns zero on success.
pub type PortaSignCallback = Option<
    unsafe extern "C" fn(
        context: *mut c_void,
        message: *const u8,
        message_length: usize,
        signature: *mut u8,
        signature_capacity: usize,
        signature_length: *mut usize,
    ) -> i32,
>;

/// What a session connects to; optional strings may be null.
#[repr(C)]
pub struct PortaConfig {
    /// Gateway origin, such as `https://vpn.example.com:8443`.
    pub server: *const c_char,
    pub token: *const c_char,
    /// Numeric gateway address to dial instead of resolving `server`.
    pub remote_address: *const c_char,
    /// PEM CA certificate for a privately signed gateway.
    pub ca_path: *const c_char,
    /// SHA-256 thumbprint the gateway certificate must match.
    pub thumbprint: *const c_char,
    /// Optional TLS `ClientHello` SNI hostname override.
    pub tls_sni: *const c_char,
    /// Optional custom HTTP/1.1 WebSocket upgrade path (defaults to `/v1/ws`).
    pub ws_path: *const c_char,
    /// Optional comma-separated IPv4/IPv6 CIDRs bypassed outside a full tunnel.
    pub exclude_routes: *const c_char,
    /// Optional comma-separated HTTPS DoH resolver URLs or `auto`.
    pub doh_urls: *const c_char,
    /// Non-zero to bypass Mainland China domestic IPv4/IPv6 supernets.
    pub bypass_china: u32,
    /// One of the `PORTA_TRANSPORT_` values.
    pub transport: u32,
    /// Connection deadline; zero means 15 seconds.
    pub timeout_ms: u32,
    /// Optional DPI evasion preset (`off`, `auto`, `aggressive`) or JSON `EvasionConfig`.
    pub evasion: *const c_char,
    /// Optional RFC 9849 TLS ECH mode (`off`, `auto`, `require`).
    pub tls_ech: *const c_char,
    /// Optional base64-encoded RFC 9849 `ECHConfigList`.
    pub ech_config: *const c_char,
}

/// A device key and name that prove the device to the gateway.
pub struct PortaIdentity {
    inner: Arc<IdentityKind>,
    device_id: std::ffi::CString,
}

impl PortaIdentity {
    fn new(inner: IdentityKind) -> *mut Self {
        let device_id = match &inner {
            IdentityKind::File(identity) => identity.id.clone(),
            IdentityKind::External(signer) => signer.device_id.clone(),
        };
        Box::into_raw(Box::new(Self {
            inner: Arc::new(inner),
            device_id: std::ffi::CString::new(device_id).unwrap_or_default(),
        }))
    }
}

enum IdentityKind {
    File(Identity),
    External(ExternalSigner),
}

struct ExternalSigner {
    device_id: String,
    name: String,
    public_key: String,
    sign: unsafe extern "C" fn(*mut c_void, *const u8, usize, *mut u8, usize, *mut usize) -> i32,
    context: usize,
    /// Guards `context` lifetime across orphaned background workers: signing
    /// holds a read lock while `porta_identity_free` takes a write lock and
    /// marks `alive = false` before returning to the caller.
    alive: std::sync::RwLock<bool>,
}

struct AppleDomainRouter {
    matcher: porta_client::domain_router::DomainRuleMatcher,
    cache: porta_client::domain_router::DynamicDomainCache,
    trusted_dns: Option<std::net::IpAddr>,
    protected_ips: Vec<std::net::IpAddr>,
    version: u64,
    last_snapshot: Vec<String>,
}

impl AppleDomainRouter {
    fn new(
        domains: &[String],
        lease: &porta_client::tunnel::Lease,
        remote_ip: std::net::IpAddr,
    ) -> Option<Self> {
        let matcher = porta_client::domain_router::DomainRuleMatcher::from_domains(domains);
        if matcher.is_empty() {
            return None;
        }
        let mut protected_ips = vec![std::net::IpAddr::V4(lease.address.addr()), remote_ip];
        if let Some(gw) = lease.gateway {
            protected_ips.push(std::net::IpAddr::V4(gw));
        }
        if let Some(dns) = lease.dns {
            protected_ips.push(std::net::IpAddr::V4(dns));
        }
        if let Some(v6) = lease.ipv6() {
            protected_ips.push(std::net::IpAddr::V6(v6.addr()));
        }
        Some(Self {
            matcher,
            cache: porta_client::domain_router::DynamicDomainCache::new(),
            trusted_dns: lease.dns.map(std::net::IpAddr::V4),
            protected_ips,
            version: 0,
            last_snapshot: Vec::new(),
        })
    }

    fn sorted_prefixes(&mut self, now: std::time::Instant) -> Vec<String> {
        let mut prefixes: Vec<String> = self
            .cache
            .active_prefixes(now)
            .into_iter()
            .map(|p| p.to_string())
            .collect();
        prefixes.sort();
        prefixes
    }

    fn snoop(&mut self, packet: &[u8]) {
        let Some(trusted_dns) = self.trusted_dns else {
            return;
        };
        let now = std::time::Instant::now();
        let mut changed = false;
        if let Some((_domain, resolved)) =
            porta_client::domain_router::extract_dns_bypass_ips(packet, trusted_dns, &self.matcher)
        {
            if !self
                .cache
                .record(&resolved, &self.protected_ips, now)
                .is_empty()
            {
                changed = true;
            }
        }
        let current = self.sorted_prefixes(now);
        if changed || current != self.last_snapshot {
            self.last_snapshot = current;
            self.version = self.version.saturating_add(1);
        }
    }

    fn poll(&mut self, last_version: u64) -> Option<(u64, String)> {
        let now = std::time::Instant::now();
        let current = self.sorted_prefixes(now);
        if current != self.last_snapshot {
            self.last_snapshot = current;
            self.version = self.version.saturating_add(1);
        }
        if self.version == last_version {
            return None;
        }
        Some((self.version, self.last_snapshot.join(",")))
    }
}

/// A connected tunnel.
pub struct PortaSession {
    connection: Arc<Connection>,
    cancellation: CancellationToken,
    domain_router: std::sync::Mutex<Option<AppleDomainRouter>>,
}

fn runtime() -> Result<&'static Runtime, String> {
    static RUNTIME: OnceLock<Result<Runtime, String>> = OnceLock::new();
    RUNTIME
        .get_or_init(|| {
            let worker_threads = if cfg!(target_os = "ios") {
                2
            } else {
                std::thread::available_parallelism()
                    .map(|n| n.get().clamp(2, 4))
                    .unwrap_or(2)
            };
            let max_blocking = if cfg!(target_os = "ios") { 4 } else { 8 };
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(worker_threads)
                .max_blocking_threads(max_blocking)
                .thread_stack_size(512 * 1024)
                .enable_all()
                .thread_name("porta")
                .build()
                .map_err(|error| format!("start the tunnel runtime: {error}"))
        })
        .as_ref()
        .map_err(Clone::clone)
}

/// Copies `message` into the caller's error buffer, truncating at a
/// character boundary and always NUL-terminating.
unsafe fn write_error(buffer: *mut c_char, capacity: usize, message: &str) {
    if buffer.is_null() || capacity == 0 {
        return;
    }
    let mut length = message.len().min(capacity - 1);
    while !message.is_char_boundary(length) {
        length -= 1;
    }
    std::ptr::copy_nonoverlapping(message.as_ptr(), buffer.cast::<u8>(), length);
    *buffer.add(length) = 0;
}

unsafe fn optional_string(value: *const c_char, field: &str) -> Result<Option<String>, String> {
    if value.is_null() {
        return Ok(None);
    }
    let value = CStr::from_ptr(value)
        .to_str()
        .map_err(|_| format!("{field} is not UTF-8"))?
        .trim();
    Ok((!value.is_empty()).then(|| value.to_owned()))
}

unsafe fn required_string(value: *const c_char, field: &str) -> Result<String, String> {
    optional_string(value, field)?.ok_or_else(|| format!("{field} is required"))
}

fn classify(error: &ClientError) -> (i32, String) {
    match error.denial() {
        Some(denial) => (
            PORTA_DENIED,
            format!("account-denied:{}: {}", denial.code(), denial.message()),
        ),
        None if error.is_permanent() => (PORTA_PERMANENT, error.to_string()),
        None => (PORTA_RETRYABLE, error.to_string()),
    }
}

/// An identity bound to the account token its proofs cover; sessions keep
/// it after the app frees the identity.
struct BoundIdentity {
    identity: Arc<IdentityKind>,
    token: String,
}

impl ProofProvider for BoundIdentity {
    fn proof(&self, method: &str, path: &str) -> Result<Proof, ClientError> {
        match &*self.identity {
            IdentityKind::File(identity) => identity
                .proof(&self.token, method, path)
                .map_err(|error| ClientError::permanent(error.to_string())),
            IdentityKind::External(signer) => signer.proof(&self.token, method, path),
        }
    }
}

impl ExternalSigner {
    fn proof(&self, token: &str, method: &str, path: &str) -> Result<Proof, ClientError> {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ClientError::permanent("the system clock is before 1970"))?
            .as_secs()
            .to_string();
        let mut nonce = [0_u8; NONCE_SIZE];
        rand::rng().fill_bytes(&mut nonce);
        let mut proof = Proof {
            device_id: self.device_id.clone(),
            name: self.name.clone(),
            public_key: self.public_key.clone(),
            timestamp,
            nonce: URL_SAFE_NO_PAD.encode(nonce),
            signature: String::new(),
        };
        let message = signature_payload(&proof, token, method, path);
        let mut signature = [0_u8; MAX_SIGNATURE];
        let mut length = 0_usize;
        let alive = self
            .alive
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !*alive {
            return Err(ClientError::Closed);
        }
        // SAFETY: `alive` is true and held under a read lock, so
        // `porta_identity_free` cannot return and let the caller free `context`
        // until this callback returns.
        let status = unsafe {
            (self.sign)(
                self.context as *mut c_void,
                message.as_ptr(),
                message.len(),
                signature.as_mut_ptr(),
                signature.len(),
                &mut length,
            )
        };
        drop(alive);
        if status != 0 || length == 0 || length > signature.len() {
            return Err(ClientError::permanent("the device key could not sign"));
        }
        proof.signature = URL_SAFE_NO_PAD.encode(&signature[..length]);
        Ok(proof)
    }
}

/// The library version, a static string.
#[unsafe(no_mangle)]
pub extern "C" fn porta_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

/// Loads the device key from `path`, creating it on first use. Returns null
/// and writes `error` on failure.
///
/// # Safety
///
/// `path` and `device_name` must be NUL-terminated strings; `error` must
/// point to `error_capacity` writable bytes or be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn porta_identity_file(
    path: *const c_char,
    device_name: *const c_char,
    error: *mut c_char,
    error_capacity: usize,
) -> *mut PortaIdentity {
    let result = (|| {
        let path = required_string(path, "identity path")?;
        let name = required_string(device_name, "device name")?;
        Identity::load_or_create(Path::new(&path), &name).map_err(|error| error.to_string())
    })();
    match result {
        Ok(identity) => PortaIdentity::new(IdentityKind::File(identity)),
        Err(message) => {
            write_error(error, error_capacity, &message);
            std::ptr::null_mut()
        }
    }
}

/// An identity whose key the app keeps, for example in the Secure Enclave:
/// `public_key` is its DER SubjectPublicKeyInfo and `sign` signs proofs.
/// `context` is passed back to `sign` and must outlive the identity and its
/// sessions.
///
/// # Safety
///
/// `public_key` must point to `public_key_length` readable bytes, the
/// strings must be NUL-terminated, and `sign` must be safe to call from any
/// thread with `context`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn porta_identity_external(
    public_key: *const u8,
    public_key_length: usize,
    device_name: *const c_char,
    sign: PortaSignCallback,
    context: *mut c_void,
    error: *mut c_char,
    error_capacity: usize,
) -> *mut PortaIdentity {
    let result = (|| {
        let sign = sign.ok_or_else(|| "a signing callback is required".to_owned())?;
        if public_key.is_null() || public_key_length == 0 || public_key_length > 1024 {
            return Err("a public key is required".to_owned());
        }
        let key = std::slice::from_raw_parts(public_key, public_key_length);
        let device_id = device_id_from_encoded(key).map_err(|error| error.to_string())?;
        let name =
            porta_client::identity::normalize_name(&required_string(device_name, "device name")?)
                .map_err(|error| error.to_string())?;
        Ok(ExternalSigner {
            device_id,
            name,
            public_key: URL_SAFE_NO_PAD.encode(key),
            sign,
            context: context as usize,
            alive: std::sync::RwLock::new(true),
        })
    })();
    match result {
        Ok(signer) => PortaIdentity::new(IdentityKind::External(signer)),
        Err(message) => {
            write_error(error, error_capacity, &message);
            std::ptr::null_mut()
        }
    }
}

/// The device ID (`d-...`) of an identity, valid until the identity is freed.
///
/// # Safety
///
/// `identity` must come from a `porta_identity_` function and not be freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn porta_identity_device_id(identity: *const PortaIdentity) -> *const c_char {
    identity
        .as_ref()
        .map_or(std::ptr::null(), |identity| identity.device_id.as_ptr())
}

/// Frees an identity. Sessions connected with it keep working.
///
/// # Safety
///
/// `identity` must come from a `porta_identity_` function or be null, and
/// must not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn porta_identity_free(identity: *mut PortaIdentity) {
    if !identity.is_null() {
        let identity = Box::from_raw(identity);
        if let IdentityKind::External(ref signer) = *identity.inner {
            // Wait for any in-flight sign callback to finish and block future
            // calls before returning so the caller can safely drop `context`.
            let mut alive = signer
                .alive
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *alive = false;
        }
        drop(identity);
    }
}

/// Connects a tunnel. Returns null and writes `error` on failure; `status`,
/// if not null, receives `PORTA_OK` or the failure class.
///
/// # Safety
///
/// `config` and `identity` must be valid; strings in `config` must be
/// NUL-terminated or null; `error` must point to `error_capacity` writable
/// bytes or be null; `status` must be writable or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn porta_connect(
    config: *const PortaConfig,
    identity: *const PortaIdentity,
    status: *mut i32,
    error: *mut c_char,
    error_capacity: usize,
) -> *mut PortaSession {
    let result = connect(config, identity);
    let (code, session) = match result {
        Ok(session) => (PORTA_OK, Box::into_raw(Box::new(session))),
        Err((code, message)) => {
            write_error(error, error_capacity, &message);
            (code, std::ptr::null_mut())
        }
    };
    if !status.is_null() {
        *status = code;
    }
    session
}

unsafe fn connect(
    config: *const PortaConfig,
    identity: *const PortaIdentity,
) -> Result<PortaSession, (i32, String)> {
    let permanent = |message: String| (PORTA_PERMANENT, message);
    let config = config
        .as_ref()
        .ok_or_else(|| permanent("configuration is required".to_owned()))?;
    let identity = identity
        .as_ref()
        .ok_or_else(|| permanent("identity is required".to_owned()))?;
    let server = required_string(config.server, "server").map_err(permanent)?;
    let token = required_string(config.token, "token").map_err(permanent)?;
    let ca_path = optional_string(config.ca_path, "CA path").map_err(permanent)?;
    let thumbprint = optional_string(config.thumbprint, "thumbprint").map_err(permanent)?;
    let tls_sni = optional_string(config.tls_sni, "TLS SNI").map_err(permanent)?;
    let ws_path = optional_string(config.ws_path, "WebSocket path").map_err(permanent)?;
    let raw_exclude_csv =
        optional_string(config.exclude_routes, "excluded routes").map_err(permanent)?;
    let raw_doh_csv = optional_string(config.doh_urls, "DoH URLs").map_err(permanent)?;
    let raw_evasion = optional_string(config.evasion, "evasion").map_err(permanent)?;
    let raw_tls_ech = optional_string(config.tls_ech, "TLS ECH mode").map_err(permanent)?;
    let raw_ech_config = optional_string(config.ech_config, "ECH config").map_err(permanent)?;
    let evasion = parse_evasion_settings(raw_evasion.as_deref(), raw_tls_ech.as_deref())
        .map_err(permanent)?;
    let ech_config = match raw_ech_config.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => Some(
            porta_wire::evasion::decode_ech_config_base64(raw)
                .map_err(|error| permanent(error.to_string()))?,
        ),
        _ => None,
    };
    let doh_specs: Vec<String> = raw_doh_csv
        .as_deref()
        .map(|csv| {
            csv.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let doh_urls = porta_client::doh::parse_doh_urls(&doh_specs)
        .map_err(|error| permanent(error.to_string()))?;
    let bypass_china = config.bypass_china != 0;
    let raw_excludes: Vec<String> = raw_exclude_csv
        .as_deref()
        .map(|csv| {
            csv.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let client_excludes =
        porta_client::tunnel::expand_client_exclude_routes(&raw_excludes, bypass_china)
            .map_err(permanent)?;
    let transport = match config.transport {
        PORTA_TRANSPORT_AUTO => Transport::Auto,
        PORTA_TRANSPORT_HTTP2 => Transport::Http2,
        PORTA_TRANSPORT_HTTP3 => Transport::Http3,
        PORTA_TRANSPORT_PREFER_HTTP2 => Transport::PreferHttp2,
        PORTA_TRANSPORT_WEBSOCKET => Transport::WebSocket,
        _ => return Err(permanent("unknown transport".to_owned())),
    };
    let dial_address =
        match optional_string(config.remote_address, "remote address").map_err(permanent)? {
            // The gateway's resolved IP, or a relay's `IP[:PORT]`.
            Some(address) => {
                let port = Url::parse(&server)
                    .ok()
                    .and_then(|url| url.port_or_known_default())
                    .ok_or_else(|| permanent("server must be an HTTPS origin".to_owned()))?;
                Some(
                    porta_client::tunnel::parse_dial_address(&address, port)
                        .map_err(|error| permanent(format!("invalid remote address: {error}")))?,
                )
            }
            None => None,
        };
    let tls = tls::config(
        ca_path.as_deref().map(Path::new),
        thumbprint.as_deref(),
        false,
    )
    .map_err(|error| permanent(error.to_string()))?;
    // Keep the established session's cancellation token decoupled from
    // `PENDING_CANCELLATION` so cancelling future pending resolves/dials never
    // terminates an already-connected session.
    let pending = pending_child_token();
    let session_cancellation = CancellationToken::new();
    let client = ClientConfig {
        url: server,
        token: token.clone(),
        transport,
        tls,
        tls_sni,
        ws_path,
        doh_urls,
        timeout: Duration::from_millis(if config.timeout_ms == 0 {
            15_000
        } else {
            u64::from(config.timeout_ms)
        }),
        dial_address,
        proof: Arc::new(BoundIdentity {
            identity: identity.inner.clone(),
            token,
        }),
        socket_protector: None,
        cancellation: session_cancellation.clone(),
        browser: porta_client::fingerprint::Browser::platform_default(),
        evasion,
        ech_config,
    };
    let runtime = runtime().map_err(permanent)?;
    let mut connection = runtime
        .block_on(async {
            let cancel_for_pending = session_cancellation.clone();
            tokio::select! {
                _ = pending.cancelled() => {
                    cancel_for_pending.cancel();
                    Err(ClientError::Closed)
                }
                result = porta_client::tunnel::connect(client) => result,
            }
        })
        .map_err(|error| classify(&error))?;
    if !client_excludes.is_empty() {
        connection.routing = connection.routing.with_exclusions(&client_excludes);
    }
    Ok(PortaSession {
        connection: Arc::new(connection),
        cancellation: session_cancellation,
        domain_router: std::sync::Mutex::new(None),
    })
}

/// Writes the session's network settings as JSON (addresses, DNS, MTU,
/// routes, transport and account limits) and returns the length the JSON
/// needs, without the NUL; call again with a larger buffer if it is not
/// smaller than `capacity`. Returns -1 for a null session.
///
/// # Safety
///
/// `session` must come from [`porta_connect`] and not be closed; `buffer`
/// must point to `capacity` writable bytes or be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn porta_session_info(
    session: *const PortaSession,
    buffer: *mut c_char,
    capacity: usize,
) -> i64 {
    let Some(session) = session.as_ref() else {
        return -1;
    };
    let connection = &session.connection;
    let lease = connection.lease;
    let account = connection.account();
    let keep_v4: Vec<std::net::Ipv4Addr> = std::iter::once(lease.address.addr())
        .chain(lease.dns)
        .collect();
    let keep_v6: Vec<std::net::Ipv6Addr> = lease.ipv6().map(|net| net.addr()).into_iter().collect();
    let info = json!({
        "address": lease.address.to_string(),
        "gateway": lease.gateway.map(|gateway| gateway.to_string()),
        "address6": lease.ipv6().map(|address| address.to_string()),
        "dns": lease.dns.map(|dns| dns.to_string()),
        "mtu": lease.mtu,
        "transport": connection.transport.as_str(),
        "routes": connection.routing.routes.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "routes6": if lease.ipv6().is_some() {
            connection.routing.routes6.iter().map(ToString::to_string).collect::<Vec<_>>()
        } else {
            Vec::new()
        },
        "excludeRoutes": connection
            .routing
            .effective_exclusions_v4(&keep_v4)
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        "excludeRoutes6": if lease.ipv6().is_some() || connection.routing.is_full_tunnel() {
            connection
                .routing
                .effective_exclusions_v6(&keep_v6)
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        },
        "dnsDomains": connection.routing.dns_domains,
        "fullTunnel": connection.routing.is_full_tunnel(),
        "remoteAddress": connection.remote_address.ip().to_string(),
        "account": {
            "expiresAt": account.expires_at,
            "quotaBytes": account.quota_bytes,
            "quotaUsedBytes": account.quota_used_bytes,
            "rateLimitKbps": account.rate_limit_kbps,
        },
        "evasionTelemetry": porta_client::evasion::telemetry_snapshot(),
    })
    .to_string();
    if !buffer.is_null() && capacity > info.len() {
        std::ptr::copy_nonoverlapping(info.as_ptr(), buffer.cast::<u8>(), info.len());
        *buffer.add(info.len()) = 0;
    }
    info.len() as i64
}

/// Sends one IP packet from the device into the tunnel. Returns `PORTA_OK`
/// or a failure class; packets the tunnel does not carry, such as those
/// from foreign sources, are failures the app may ignore.
///
/// # Safety
///
/// `session` must come from [`porta_connect`] and not be closed; `packet`
/// must point to `length` readable bytes; `error` must point to
/// `error_capacity` writable bytes or be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn porta_send(
    session: *const PortaSession,
    packet: *const u8,
    length: usize,
    error: *mut c_char,
    error_capacity: usize,
) -> i32 {
    let Some(session) = session.as_ref() else {
        write_error(error, error_capacity, "session is closed");
        return PORTA_PERMANENT;
    };
    if packet.is_null() || length == 0 {
        write_error(error, error_capacity, "packet is empty");
        return PORTA_PERMANENT;
    }
    let packet = std::slice::from_raw_parts(packet, length);
    let Ok(runtime) = runtime() else {
        return PORTA_PERMANENT;
    };
    match runtime.block_on(session.connection.send(packet)) {
        Ok(()) => PORTA_OK,
        Err(failure) => {
            let (code, message) = classify(&failure);
            write_error(error, error_capacity, &message);
            code
        }
    }
}

/// Sends a packed batch of IP packets (`[u16 BE len][bytes]...`) in a single
/// FFI crossing. Per-packet source-mismatch drops are skipped so valid packets
/// in the batch still flow.
///
/// # Safety
///
/// `session` must come from [`porta_connect`] and not be closed; `packed` must
/// point to `packed_length` readable bytes (when `packed_length > 0`);
/// `sent_bytes_out` and `error` must be writable or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn porta_send_batch(
    session: *const PortaSession,
    packed: *const u8,
    packed_length: usize,
    sent_bytes_out: *mut u64,
    error: *mut c_char,
    error_capacity: usize,
) -> i32 {
    if !sent_bytes_out.is_null() {
        *sent_bytes_out = 0;
    }
    let Some(session) = session.as_ref() else {
        write_error(error, error_capacity, "session is closed");
        return PORTA_PERMANENT;
    };
    if packed_length == 0 {
        return PORTA_OK;
    }
    if packed.is_null() {
        write_error(error, error_capacity, "packet batch is null");
        return PORTA_PERMANENT;
    }
    let slice = std::slice::from_raw_parts(packed, packed_length);
    let Ok(runtime) = runtime() else {
        return PORTA_PERMANENT;
    };
    // Copy the entire packed batch once and yield zero-copy sub-slices instead
    // of allocating a separate heap buffer per packet (64 allocs -> 1 alloc).
    let shared = bytes::Bytes::copy_from_slice(slice);
    let mut packets: Vec<bytes::Bytes> = Vec::with_capacity(16);
    let mut offset = 0usize;
    while offset + 2 <= shared.len() {
        let len = usize::from(u16::from_be_bytes([shared[offset], shared[offset + 1]]));
        offset += 2;
        if len == 0 || offset + len > shared.len() {
            break;
        }
        packets.push(shared.slice(offset..offset + len));
        offset += len;
        if packets.len() >= 64 {
            break;
        }
    }
    if packets.is_empty() {
        return PORTA_OK;
    }
    let connection = session.connection.clone();
    let (total_sent, outcome): (u64, Result<(), ClientError>) = runtime.block_on(async move {
        let mut sent = 0u64;
        for packet in packets {
            let len = packet.len() as u64;
            match connection.send_bytes_pipelined(packet).await {
                Ok(()) => sent += len,
                Err(ClientError::Permanent(_)) => {
                    // Foreign-source or oversized local packets are dropped per-packet.
                }
                Err(failure) => return (sent, Err(failure)),
            }
        }
        (sent, Ok(()))
    });
    if !sent_bytes_out.is_null() {
        *sent_bytes_out = total_sent;
    }
    match outcome {
        Ok(()) => PORTA_OK,
        Err(failure) => {
            let (code, message) = classify(&failure);
            write_error(error, error_capacity, &message);
            code
        }
    }
}

/// Waits up to `timeout_ms` for an IP packet for the device and copies it
/// into `buffer`. Returns its length, 0 on timeout, or a negative failure
/// class once the session has ended.
///
/// # Safety
///
/// `session` must come from [`porta_connect`] and not be closed; `buffer`
/// must point to `capacity` writable bytes; `error` must point to
/// `error_capacity` writable bytes or be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn porta_receive(
    session: *const PortaSession,
    buffer: *mut u8,
    capacity: usize,
    timeout_ms: u32,
    error: *mut c_char,
    error_capacity: usize,
) -> i64 {
    let Some(session) = session.as_ref() else {
        write_error(error, error_capacity, "session is closed");
        return i64::from(PORTA_PERMANENT);
    };
    let Ok(runtime) = runtime() else {
        return i64::from(PORTA_PERMANENT);
    };
    let connection = session.connection.clone();
    let cancellation = session.cancellation.clone();
    let result = runtime.block_on(async move {
        tokio::select! {
            _ = cancellation.cancelled() => Some(Err(ClientError::Closed)),
            packet = tokio::time::timeout(Duration::from_millis(u64::from(timeout_ms)), connection.receive()) => packet.ok(),
        }
    });
    match result {
        None => 0,
        Some(Ok(packet)) if packet.len() <= capacity && !buffer.is_null() => {
            if let Ok(mut guard) = session.domain_router.lock() {
                if let Some(router) = guard.as_mut() {
                    router.snoop(&packet);
                }
            }
            std::ptr::copy_nonoverlapping(packet.as_ptr(), buffer, packet.len());
            packet.len() as i64
        }
        Some(Ok(packet)) => {
            write_error(
                error,
                error_capacity,
                &format!("packet of {} bytes exceeds the buffer", packet.len()),
            );
            i64::from(PORTA_RETRYABLE)
        }
        Some(Err(failure)) => {
            let (code, message) = classify(&failure);
            write_error(error, error_capacity, &message);
            i64::from(code)
        }
    }
}

/// Waits up to `timeout_ms` for the first inbound IP packet, then greedily
/// drains up to `max_packets - 1` immediately queued packets into `buffer` as
/// repeated `[u16 BE len][bytes]` frames.
///
/// # Safety
///
/// `session` must come from [`porta_connect`] and not be closed; `buffer`
/// must point to `capacity` writable bytes; `error` must point to
/// `error_capacity` writable bytes or be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn porta_receive_batch(
    session: *const PortaSession,
    buffer: *mut u8,
    capacity: usize,
    max_packets: u32,
    timeout_ms: u32,
    error: *mut c_char,
    error_capacity: usize,
) -> i64 {
    let Some(session) = session.as_ref() else {
        write_error(error, error_capacity, "session is closed");
        return i64::from(PORTA_PERMANENT);
    };
    if buffer.is_null() || capacity < 4 {
        write_error(error, error_capacity, "receive batch buffer is too small");
        return i64::from(PORTA_PERMANENT);
    }
    let Ok(runtime) = runtime() else {
        return i64::from(PORTA_PERMANENT);
    };
    let max_pkts = usize::try_from(max_packets.clamp(1, 64)).unwrap_or(64);
    let connection = session.connection.clone();
    let cancellation = session.cancellation.clone();
    let first = runtime.block_on(async move {
        if timeout_ms == 0 {
            // Pure event-driven wait with zero timer wakeups while idle/sleeping.
            tokio::select! {
                _ = cancellation.cancelled() => Some(Err(ClientError::Closed)),
                packet = connection.receive() => Some(packet),
            }
        } else {
            tokio::select! {
                _ = cancellation.cancelled() => Some(Err(ClientError::Closed)),
                packet = tokio::time::timeout(Duration::from_millis(u64::from(timeout_ms)), connection.receive()) => packet.ok(),
            }
        }
    });
    let first_pkt = match first {
        None => return 0,
        Some(Ok(pkt)) => pkt,
        Some(Err(failure)) => {
            let (code, message) = classify(&failure);
            write_error(error, error_capacity, &message);
            return i64::from(code);
        }
    };
    if first_pkt.len() > usize::from(u16::MAX) || 2 + first_pkt.len() > capacity {
        write_error(
            error,
            error_capacity,
            &format!("packet of {} bytes exceeds batch buffer", first_pkt.len()),
        );
        return i64::from(PORTA_RETRYABLE);
    }

    let out = std::slice::from_raw_parts_mut(buffer, capacity);
    let mut written = 0usize;
    let mut count = 0usize;
    let append_packet = |pkt: &[u8], out: &mut [u8], written: &mut usize| -> bool {
        let Ok(len16) = u16::try_from(pkt.len()) else {
            return false;
        };
        if *written + 2 + pkt.len() > out.len() {
            return false;
        }
        if let Ok(mut guard) = session.domain_router.lock() {
            if let Some(router) = guard.as_mut() {
                router.snoop(pkt);
            }
        }
        out[*written..*written + 2].copy_from_slice(&len16.to_be_bytes());
        *written += 2;
        out[*written..*written + pkt.len()].copy_from_slice(pkt);
        *written += pkt.len();
        true
    };
    if append_packet(&first_pkt, out, &mut written) {
        count += 1;
    }
    let mtu_reserve = 2 + usize::from(session.connection.lease.mtu);
    while count < max_pkts {
        if out.len().saturating_sub(written) < mtu_reserve {
            break;
        }
        match session.connection.try_receive() {
            Some(Ok(pkt)) => {
                if !append_packet(&pkt, out, &mut written) {
                    break;
                }
                count += 1;
            }
            Some(Err(_)) | None => break,
        }
    }
    written as i64
}

/// Toggles adaptive mobile power-saving keepalive mode on `session`.
///
/// # Safety
///
/// `session` must come from [`porta_connect`] and not be closed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn porta_set_power_save(session: *const PortaSession, enabled: u32) {
    if let Some(session) = session.as_ref() {
        session.connection.set_power_save(enabled != 0);
    }
}

/// Attempts live QUIC connection migration onto a fresh UDP socket without
/// dropping the tunnel lease.
///
/// # Safety
///
/// `session` must come from [`porta_connect`] and not be closed; `error` must
/// point to `error_capacity` writable bytes or be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn porta_migrate_network(
    session: *const PortaSession,
    error: *mut c_char,
    error_capacity: usize,
) -> i32 {
    let Some(session) = session.as_ref() else {
        write_error(error, error_capacity, "session is closed");
        return PORTA_PERMANENT;
    };
    let Ok(runtime) = runtime() else {
        return PORTA_PERMANENT;
    };
    match runtime.block_on(session.connection.migrate_network(None)) {
        Ok(()) => PORTA_OK,
        Err(failure) => {
            let (code, message) = classify(&failure);
            write_error(error, error_capacity, &message);
            code
        }
    }
}

/// Configures comma-separated exclude domain patterns (`example.com`,
/// `*.example.com`) for live DNS response snooping on `session`.
///
/// # Safety
///
/// `session` must come from [`porta_connect`] and not be closed; `domains_csv`
/// may be null or a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn porta_session_set_exclude_domains(
    session: *const PortaSession,
    domains_csv: *const c_char,
) -> i32 {
    let Some(session) = session.as_ref() else {
        return PORTA_PERMANENT;
    };
    let csv = optional_string(domains_csv, "exclude domains")
        .ok()
        .flatten()
        .unwrap_or_default();
    let patterns: Vec<String> = csv
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if let Ok(mut guard) = session.domain_router.lock() {
        *guard = AppleDomainRouter::new(
            &patterns,
            &session.connection.lease,
            session.connection.remote_address.ip(),
        );
    }
    PORTA_OK
}

/// Polls dynamically learned bypass CIDRs (comma-separated) if the cache
/// version has changed since `*last_version_inout`.
///
/// # Safety
///
/// `session` must come from [`porta_connect`] and not be closed;
/// `last_version_inout` must be non-null and writable; `buffer` must point to
/// `capacity` writable bytes or be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn porta_session_poll_dynamic_excludes(
    session: *const PortaSession,
    last_version_inout: *mut u64,
    buffer: *mut c_char,
    capacity: usize,
) -> i64 {
    let Some(session) = session.as_ref() else {
        return -1;
    };
    if last_version_inout.is_null() {
        return -1;
    }
    let last_version = *last_version_inout;
    let polled = session
        .domain_router
        .lock()
        .ok()
        .and_then(|mut guard| guard.as_mut().and_then(|r| r.poll(last_version)));
    let Some((new_version, csv)) = polled else {
        return 0;
    };
    if !buffer.is_null() && capacity > csv.len() {
        std::ptr::copy_nonoverlapping(csv.as_ptr(), buffer.cast::<u8>(), csv.len());
        *buffer.add(csv.len()) = 0;
        *last_version_inout = new_version;
    }
    if csv.is_empty() {
        if !buffer.is_null() && capacity > 0 {
            *buffer = 0;
            *last_version_inout = new_version;
        }
        1
    } else {
        csv.len() as i64
    }
}

/// Ends the tunnel: pending and later [`porta_receive`] calls return a
/// failure. The session must still be freed with [`porta_close`].
///
/// # Safety
///
/// `session` must come from [`porta_connect`] and not be closed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn porta_cancel(session: *const PortaSession) {
    if let Some(session) = session.as_ref() {
        session.cancellation.cancel();
    }
}

#[derive(Default)]
struct ResolveConfigJson {
    server_urls: Vec<String>,
    relays: Vec<String>,
    manifest_sources: Vec<String>,
    manifest_key: String,
    manifest_secret: String,
    doh_urls: Vec<String>,
    ca_path: String,
    thumbprint: String,
    tls_sni: String,
    ws_path: String,
    evasion: porta_wire::evasion::EvasionConfig,
    ech_config: String,
    transport: String,
    cache_dir: String,
    skip_probes: bool,
}

fn parse_evasion_settings(
    evasion_raw: Option<&str>,
    tls_ech_raw: Option<&str>,
) -> Result<porta_wire::evasion::EvasionConfig, String> {
    let mut json_specified_ech = false;
    let mut evasion = match evasion_raw.map(str::trim) {
        None | Some("") => porta_wire::evasion::EvasionConfig::default(),
        Some(raw) if raw.starts_with('{') => {
            let value: serde_json::Value = serde_json::from_str(raw)
                .map_err(|error| format!("invalid evasion config JSON: {error}"))?;
            json_specified_ech = value
                .as_object()
                .is_some_and(|obj| obj.contains_key("tls_ech"));
            serde_json::from_value::<porta_wire::evasion::EvasionConfig>(value)
                .map_err(|error| format!("invalid evasion config JSON: {error}"))?
        }
        Some(preset) => porta_wire::evasion::EvasionConfig::from_preset(preset)
            .map_err(|error| error.to_string())?,
    };
    if !json_specified_ech {
        if let Some(raw_ech) = tls_ech_raw.map(str::trim).filter(|s| !s.is_empty()) {
            evasion.tls_ech = raw_ech
                .parse()
                .map_err(|error: porta_wire::evasion::EvasionParseError| error.to_string())?;
        }
    }
    evasion.validate().map_err(|error| error.to_string())?;
    Ok(evasion)
}

impl ResolveConfigJson {
    fn from_json(raw: &str) -> Result<Self, String> {
        let value: serde_json::Value =
            serde_json::from_str(raw).map_err(|err| format!("invalid resolve config: {err}"))?;
        let obj = value
            .as_object()
            .ok_or_else(|| "resolve config must be a JSON object".to_owned())?;
        let string_field = |key: &str| -> String {
            obj.get(key)
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned()
        };
        let list_field = |key: &str| -> Vec<String> {
            obj.get(key)
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        let bool_field =
            |key: &str| -> bool { obj.get(key).and_then(|v| v.as_bool()).unwrap_or(false) };
        let evasion_raw = match obj.get("evasion") {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(s)) => Some(s.clone()),
            Some(other @ serde_json::Value::Object(_)) => Some(other.to_string()),
            Some(_) => return Err("evasion must be a preset string or JSON object".to_owned()),
        };
        let tls_ech_raw = string_field("tlsEch");
        let evasion = parse_evasion_settings(
            evasion_raw.as_deref(),
            (!tls_ech_raw.is_empty()).then_some(tls_ech_raw.as_str()),
        )?;
        Ok(Self {
            server_urls: list_field("serverUrls"),
            relays: list_field("relays"),
            manifest_sources: list_field("manifestSources"),
            manifest_key: string_field("manifestKey"),
            manifest_secret: string_field("manifestSecret"),
            doh_urls: list_field("dohUrls"),
            ca_path: string_field("caPath"),
            thumbprint: string_field("thumbprint"),
            tls_sni: string_field("tlsSni"),
            ws_path: string_field("wsPath"),
            evasion,
            ech_config: string_field("echConfig"),
            transport: string_field("transport"),
            cache_dir: string_field("cacheDir"),
            skip_probes: bool_field("skipProbes"),
        })
    }
}

fn parse_transport_name(raw: &str) -> Result<Transport, String> {
    match raw.trim() {
        "" | "auto" => Ok(Transport::Auto),
        "prefer-h2" | "prefer_h2" => Ok(Transport::PreferHttp2),
        "h3" => Ok(Transport::Http3),
        "h2" => Ok(Transport::Http2),
        "ws" => Ok(Transport::WebSocket),
        other => Err(format!("unknown transport {other:?}")),
    }
}

/// Resolves signed/encrypted manifests, encrypted DoH (`A`/`AAAA`/`TXT`),
/// browser-impersonated latency probing, and weighted gateway ordering.
///
/// # Safety
///
/// `config_json` must be a NUL-terminated UTF-8 JSON object; `status` must be
/// writable or null; `error` must point to `error_capacity` writable bytes or
/// be null. Free a non-null result with [`porta_string_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn porta_resolve_candidates(
    config_json: *const c_char,
    status: *mut i32,
    error: *mut c_char,
    error_capacity: usize,
) -> *mut c_char {
    let result: Result<std::ffi::CString, (i32, String)> = (|| {
        let raw =
            required_string(config_json, "resolve config").map_err(|msg| (PORTA_PERMANENT, msg))?;
        let parsed = ResolveConfigJson::from_json(&raw).map_err(|msg| (PORTA_PERMANENT, msg))?;
        let transport =
            parse_transport_name(&parsed.transport).map_err(|msg| (PORTA_PERMANENT, msg))?;
        let input = porta_client::failover::ResolveCandidatesInput {
            server_urls: parsed.server_urls,
            relays: parsed.relays,
            manifest_sources: parsed.manifest_sources,
            manifest_key: (!parsed.manifest_key.trim().is_empty()).then_some(parsed.manifest_key),
            manifest_secret: (!parsed.manifest_secret.trim().is_empty())
                .then_some(parsed.manifest_secret),
            doh_urls: parsed.doh_urls,
            ca_path: (!parsed.ca_path.trim().is_empty())
                .then(|| std::path::PathBuf::from(parsed.ca_path.trim())),
            thumbprint: (!parsed.thumbprint.trim().is_empty()).then_some(parsed.thumbprint),
            tls_sni: (!parsed.tls_sni.trim().is_empty()).then_some(parsed.tls_sni),
            ws_path: (!parsed.ws_path.trim().is_empty()).then_some(parsed.ws_path),
            evasion: parsed.evasion,
            ech_config: (!parsed.ech_config.trim().is_empty()).then_some(parsed.ech_config),
            transport,
            browser: porta_client::fingerprint::Browser::platform_default(),
            cache_dir: (!parsed.cache_dir.trim().is_empty())
                .then(|| std::path::PathBuf::from(parsed.cache_dir.trim())),
            skip_probes: parsed.skip_probes,
        };
        let rt = runtime().map_err(|msg| (PORTA_PERMANENT, msg))?;
        let cancellation = pending_child_token();
        let resolved = rt
            .block_on(porta_client::failover::resolve_profile_candidates(
                &input,
                None,
                &cancellation,
            ))
            .map_err(|msg| (PORTA_RETRYABLE, msg))?;
        let encoded =
            serde_json::to_string(&resolved).map_err(|err| (PORTA_PERMANENT, err.to_string()))?;
        std::ffi::CString::new(encoded).map_err(|err| (PORTA_PERMANENT, err.to_string()))
    })();
    match result {
        Ok(value) => {
            if !status.is_null() {
                *status = PORTA_OK;
            }
            value.into_raw()
        }
        Err((code, message)) => {
            if !status.is_null() {
                *status = code;
            }
            write_error(error, error_capacity, &message);
            std::ptr::null_mut()
        }
    }
}

/// Frees a heap string returned by [`porta_resolve_candidates`].
///
/// # Safety
///
/// `value` must come from [`porta_resolve_candidates`] or be null, and must
/// not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn porta_string_free(value: *mut c_char) {
    if !value.is_null() {
        drop(std::ffi::CString::from_raw(value));
    }
}

/// Clears transient per-network DNS, NAT64, QUIC blackhole, and circuit-breaker
/// state when the underlying physical interface changes.
#[unsafe(no_mangle)]
pub extern "C" fn porta_notify_network_change() {
    porta_client::notify_network_change();
}

/// Opaque handle for an optional local HTTP `CONNECT` + SOCKS5 proxy.
pub struct PortaLocalProxy {
    gate: porta_client::local_proxy::LocalProxyGate,
    proxy: Option<porta_client::local_proxy::LocalProxy>,
}

/// Starts a local HTTP `CONNECT` + SOCKS5 proxy bound to `bind_addr`.
///
/// # Safety
///
/// `bind_addr` must be a valid NUL-terminated UTF-8 C string; `error` must
/// point to `error_capacity` writable bytes or be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn porta_local_proxy_start(
    bind_addr: *const c_char,
    error: *mut c_char,
    error_capacity: usize,
) -> *mut PortaLocalProxy {
    let raw = match optional_string(bind_addr, "bind address") {
        Ok(Some(v)) => v,
        Ok(None) => {
            write_error(error, error_capacity, "bind address is required");
            return std::ptr::null_mut();
        }
        Err(msg) => {
            write_error(error, error_capacity, &msg);
            return std::ptr::null_mut();
        }
    };
    let addr = match porta_client::local_proxy::parse_bind_addr(&raw) {
        Ok(addr) => addr,
        Err(msg) => {
            write_error(error, error_capacity, &msg);
            return std::ptr::null_mut();
        }
    };
    let Ok(rt) = runtime() else {
        write_error(error, error_capacity, "async runtime unavailable");
        return std::ptr::null_mut();
    };
    let gate = porta_client::local_proxy::LocalProxyGate::new(false);
    let cancel = CancellationToken::new();
    match rt.block_on(porta_client::local_proxy::LocalProxy::start(
        addr,
        gate.clone(),
        cancel,
    )) {
        Ok(proxy) => Box::into_raw(Box::new(PortaLocalProxy {
            gate,
            proxy: Some(proxy),
        })),
        Err(err) => {
            write_error(error, error_capacity, &format!("bind local proxy: {err}"));
            std::ptr::null_mut()
        }
    }
}

/// Updates tunnel readiness on `proxy`; setting `active == 0` cancels all live
/// relayed proxy streams immediately.
///
/// # Safety
///
/// `proxy` must come from [`porta_local_proxy_start`] or be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn porta_local_proxy_set_active(proxy: *const PortaLocalProxy, active: u32) {
    if let Some(proxy) = proxy.as_ref() {
        proxy.gate.set_active(active != 0);
    }
}

/// Shuts down and frees `proxy`.
///
/// # Safety
///
/// `proxy` must come from [`porta_local_proxy_start`] or be null, and must not
/// be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn porta_local_proxy_stop(proxy: *mut PortaLocalProxy) {
    if proxy.is_null() {
        return;
    }
    let mut handle = Box::from_raw(proxy);
    handle.gate.set_active(false);
    if let Some(proxy) = handle.proxy.take() {
        if let Ok(rt) = runtime() {
            rt.block_on(proxy.shutdown());
        }
    }
}

/// Closes the tunnel and frees the session. No other call on the session
/// may run concurrently; use [`porta_cancel`] first to end blocked calls.
///
/// # Safety
///
/// `session` must come from [`porta_connect`] or be null, and must not be
/// used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn porta_close(session: *mut PortaSession) {
    if session.is_null() {
        return;
    }
    let session = Box::from_raw(session);
    session.cancellation.cancel();
    if let Ok(runtime) = runtime() {
        runtime.block_on(session.connection.close());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer as _;
    use p256::ecdsa::{Signature, SigningKey};
    use p256::pkcs8::EncodePublicKey as _;

    unsafe extern "C" fn sign(
        context: *mut c_void,
        message: *const u8,
        message_length: usize,
        signature: *mut u8,
        signature_capacity: usize,
        signature_length: *mut usize,
    ) -> i32 {
        let key = &*(context as *const SigningKey);
        let message = std::slice::from_raw_parts(message, message_length);
        let signed: Signature = key.sign(message);
        let der = signed.to_der();
        if der.as_bytes().len() > signature_capacity {
            return 1;
        }
        std::ptr::copy_nonoverlapping(der.as_bytes().as_ptr(), signature, der.as_bytes().len());
        *signature_length = der.as_bytes().len();
        0
    }

    #[test]
    fn external_signers_produce_proofs_the_gateway_accepts() {
        let key = Box::new(<SigningKey as p256::elliptic_curve::Generate>::generate());
        let public_key = key.verifying_key().to_public_key_der().unwrap();
        let mut error = [0 as c_char; 256];
        let identity = unsafe {
            porta_identity_external(
                public_key.as_bytes().as_ptr(),
                public_key.as_bytes().len(),
                c"Test iPhone".as_ptr(),
                Some(sign),
                (&*key as *const SigningKey).cast_mut().cast(),
                error.as_mut_ptr(),
                error.len(),
            )
        };
        assert!(!identity.is_null());
        let device_id = unsafe { CStr::from_ptr(porta_identity_device_id(identity)) }
            .to_str()
            .unwrap()
            .to_owned();
        assert!(device_id.starts_with("d-"));
        let bound = BoundIdentity {
            identity: unsafe { (*identity).inner.clone() },
            token: "token-0123456789abcdef".to_owned(),
        };
        let proof = bound
            .proof("CONNECT", "/.well-known/masque/ip/*/*/")
            .unwrap();
        assert_eq!(proof.device_id, device_id);
        assert_eq!(proof.name, "Test-iPhone");
        porta_wire::device_auth::verify(
            &proof,
            "token-0123456789abcdef",
            "CONNECT",
            "/.well-known/masque/ip/*/*/",
            time::OffsetDateTime::now_utc(),
        )
        .unwrap();

        // Once the caller frees the external identity (before freeing `context`),
        // any orphaned background signer must fail closed without invoking `sign`.
        unsafe { porta_identity_free(identity) };
        drop(key);
        let after_free = bound.proof("CONNECT", "/.well-known/masque/ip/*/*/");
        assert!(matches!(after_free, Err(ClientError::Closed)));
    }

    #[test]
    fn invalid_input_is_reported_without_crashing() {
        let mut error = [0 as c_char; 64];
        let identity = unsafe {
            porta_identity_external(
                std::ptr::null(),
                0,
                c"Phone".as_ptr(),
                Some(sign),
                std::ptr::null_mut(),
                error.as_mut_ptr(),
                error.len(),
            )
        };
        assert!(identity.is_null());
        let message = unsafe { CStr::from_ptr(error.as_ptr()) }.to_str().unwrap();
        assert_eq!(message, "a public key is required");

        let mut status = 0;
        let session = unsafe {
            porta_connect(
                std::ptr::null(),
                std::ptr::null(),
                &mut status,
                error.as_mut_ptr(),
                error.len(),
            )
        };
        assert!(session.is_null());
        assert_eq!(status, PORTA_PERMANENT);
        assert_eq!(
            unsafe { porta_session_info(std::ptr::null(), std::ptr::null_mut(), 0) },
            -1
        );
        assert_eq!(
            unsafe { CStr::from_ptr(porta_version()) }.to_str().unwrap(),
            env!("CARGO_PKG_VERSION")
        );
        // Long messages are truncated at a character boundary.
        let mut small = [0 as c_char; 4];
        unsafe { write_error(small.as_mut_ptr(), small.len(), "éé") };
        assert_eq!(
            unsafe { CStr::from_ptr(small.as_ptr()) }.to_str().unwrap(),
            "é"
        );

        let mut resolve_status = 0;
        let resolved = unsafe {
            porta_resolve_candidates(
                std::ptr::null(),
                &mut resolve_status,
                error.as_mut_ptr(),
                error.len(),
            )
        };
        assert!(resolved.is_null());
        assert_eq!(resolve_status, PORTA_PERMANENT);
        unsafe { porta_string_free(std::ptr::null_mut()) };

        let valid_cfg = std::ffi::CString::new(
            serde_json::json!({
                "serverUrls": ["https://gw.example.com"],
                "relays": ["https://gw.example.com=203.0.113.10:8443"],
                "transport": "ws",
            })
            .to_string(),
        )
        .unwrap();
        let resolved = unsafe {
            porta_resolve_candidates(
                valid_cfg.as_ptr(),
                &mut resolve_status,
                error.as_mut_ptr(),
                error.len(),
            )
        };
        assert!(!resolved.is_null());
        assert_eq!(resolve_status, PORTA_OK);
        let json_str = unsafe { CStr::from_ptr(resolved) }
            .to_str()
            .unwrap()
            .to_owned();
        unsafe { porta_string_free(resolved) };
        let parsed: Vec<porta_client::failover::ResolvedCandidate> =
            serde_json::from_str(&json_str).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].server, "https://gw.example.com");
        assert_eq!(parsed[0].remote_address, "203.0.113.10:8443");
        assert_eq!(parsed[0].transport, "ws");

        let evasion_cfg = std::ffi::CString::new(
            serde_json::json!({
                "serverUrls": ["https://gw.example.com"],
                "relays": ["https://gw.example.com=203.0.113.10:8443"],
                "transport": "auto",
                "evasion": "aggressive",
                "tlsEch": "auto",
                "echConfig": "AAT+DQAA"
            })
            .to_string(),
        )
        .unwrap();
        let resolved_evasion = unsafe {
            porta_resolve_candidates(
                evasion_cfg.as_ptr(),
                &mut resolve_status,
                error.as_mut_ptr(),
                error.len(),
            )
        };
        assert!(!resolved_evasion.is_null());
        assert_eq!(resolve_status, PORTA_OK);
        let evasion_json = unsafe { CStr::from_ptr(resolved_evasion) }
            .to_str()
            .unwrap()
            .to_owned();
        unsafe { porta_string_free(resolved_evasion) };
        let parsed_evasion: Vec<porta_client::failover::ResolvedCandidate> =
            serde_json::from_str(&evasion_json).unwrap();
        assert_eq!(parsed_evasion.len(), 1);
        assert_eq!(parsed_evasion[0].evasion.preset_label(), "aggressive");
        assert_eq!(
            parsed_evasion[0].evasion.tls_ech,
            porta_wire::evasion::TlsEchMode::Auto
        );
        assert_eq!(parsed_evasion[0].ech_config, "AAT+DQAA");
    }

    #[test]
    fn parse_evasion_settings_handles_presets_json_and_ech() {
        let auto = parse_evasion_settings(Some("auto"), Some("require")).unwrap();
        assert_eq!(auto.preset_label(), "auto");
        assert_eq!(auto.tls_ech, porta_wire::evasion::TlsEchMode::Require);

        let serialized = serde_json::to_string(&auto).unwrap();
        let roundtrip = parse_evasion_settings(Some(&serialized), None).unwrap();
        assert_eq!(roundtrip, auto);
        let preserved = parse_evasion_settings(Some(&serialized), Some("off")).unwrap();
        assert_eq!(preserved.tls_ech, porta_wire::evasion::TlsEchMode::Require);

        // JSON omitting tls_ech still applies an explicit tls_ech parameter.
        let partial_json = r#"{"tls_fragment":"sni"}"#;
        let merged = parse_evasion_settings(Some(partial_json), Some("require")).unwrap();
        assert_eq!(merged.tls_ech, porta_wire::evasion::TlsEchMode::Require);

        assert!(parse_evasion_settings(Some("bogus"), None).is_err());
        assert!(parse_evasion_settings(Some("auto"), Some("bogus")).is_err());
    }

    #[test]
    fn pending_cancellation_cancels_and_resets_cleanly() {
        porta_reset_pending_cancellation();
        let first = pending_child_token();
        assert!(!first.is_cancelled());
        porta_cancel_pending();
        assert!(first.is_cancelled());

        porta_reset_pending_cancellation();
        let second = pending_child_token();
        assert!(!second.is_cancelled());
    }
}
