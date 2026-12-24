use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine;
use bytes::BytesMut;
use jni::objects::{Global, JByteArray, JClass, JObject, JObjectArray, JString, Reference};
use jni::signature::MethodSignature;
use jni::sys::{jboolean, jbyteArray, jint, jlong, jstring, JNI_FALSE, JNI_TRUE};
use jni::{jni_sig, jni_str, Env, EnvUnowned, JValue, JavaVM};
use porta_client::tls;
use porta_client::tunnel::{
    ClientConfig, ClientError, Connection, DeliveryMode, ProofProvider, SocketProtector, Transport,
};
use porta_wire::device_auth::{device_id_from_encoded, signature_payload, Proof};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, DigitallySignedStruct, Error as RustlsError, OtherError, SignatureScheme,
};
use serde::Deserialize;
use tokio::io::unix::AsyncFd;
use tokio::runtime::{Builder, Runtime};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use url::Url;

const MAX_PACKET_SIZE: usize = 65_535;
const TUN_SLAB_BYTES: usize = 64 * 1024;

static INITIALIZED: AtomicBool = AtomicBool::new(false);
static RUNTIME: OnceLock<Result<Runtime, String>> = OnceLock::new();
static HANDLES: OnceLock<Handles> = OnceLock::new();
static CERT_VERIFIER_JNI: OnceLock<AndroidCertVerifierJni> = OnceLock::new();

struct AndroidCertVerifierJni {
    vm: Arc<JavaVM>,
    class: Global<JClass<'static>>,
}

#[derive(Debug)]
struct AndroidEkuError;

impl std::fmt::Display for AndroidEkuError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("certificate does not permit TLS server authentication")
    }
}

impl std::error::Error for AndroidEkuError {}

#[derive(Debug)]
struct AndroidPlatformCertVerifier {
    provider: Arc<CryptoProvider>,
}

fn create_android_platform_verifier(
    provider: Arc<CryptoProvider>,
) -> Result<Arc<dyn ServerCertVerifier>, RustlsError> {
    if CERT_VERIFIER_JNI.get().is_none() {
        return Err(RustlsError::General(
            "Android certificate verifier is not initialized".to_owned(),
        ));
    }
    Ok(Arc::new(AndroidPlatformCertVerifier { provider }))
}

impl ServerCertVerifier for AndroidPlatformCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let jni_ctx = CERT_VERIFIER_JNI.get().ok_or_else(|| {
            RustlsError::General("Android certificate verifier is not initialized".to_owned())
        })?;
        let now_millis = i64::try_from(now.as_secs().saturating_mul(1000))
            .map_err(|_| RustlsError::FailedToGetCurrentTime)?;
        let raw_name = server_name.to_str();
        let trimmed_name = raw_name.strip_suffix('.').unwrap_or(&raw_name);

        let (code, message) = jni_ctx
            .vm
            .attach_current_thread(|env| -> jni::errors::Result<(i32, Option<String>)> {
                const VERIFY_SIG: MethodSignature<'static, 'static> = jni_sig!(
                    (
                        JString,
                        JString,
                        JString[],
                        byte[],
                        jlong,
                        byte[][]
                    ) -> portamobile.CertVerificationResult
                );

                let cert_list = JObjectArray::<JByteArray>::new(
                    env,
                    intermediates.len() + 1,
                    &JByteArray::null(),
                )?;
                for (idx, cert) in std::iter::once(end_entity).chain(intermediates).enumerate() {
                    let buf = env.byte_array_from_slice(cert.as_ref())?;
                    cert_list.set_element(env, idx, buf)?;
                }

                let allowed_ekus = JObjectArray::<JString>::new(env, 1, &JString::null())?;
                let server_auth = JString::from_str(env, "1.3.6.1.5.5.7.3.1")?;
                allowed_ekus.set_element(env, 0, server_auth)?;

                let ocsp = if ocsp_response.is_empty() {
                    JByteArray::null()
                } else {
                    env.byte_array_from_slice(ocsp_response)?
                };

                let host = JString::from_str(env, trimmed_name)?;
                let auth_method = JString::from_str(env, "RSA")?;

                let result = env
                    .call_static_method(
                        &jni_ctx.class,
                        jni_str!("verifyCertificateChain"),
                        VERIFY_SIG,
                        &[
                            JValue::Object(&host),
                            JValue::Object(&auth_method),
                            JValue::Object(&JObject::from(allowed_ekus)),
                            JValue::Object(&ocsp),
                            JValue::Long(now_millis),
                            JValue::Object(&JObject::from(cert_list)),
                        ],
                    )?
                    .l()?;

                let status_code = env
                    .get_field(&result, jni_str!("code"), jni_sig!(jint))?
                    .i()?;
                let msg_obj = env
                    .get_field(&result, jni_str!("message"), jni_sig!(JString))?
                    .l()?;
                let msg = if msg_obj.is_null() {
                    None
                } else {
                    env.cast_local::<JString>(msg_obj)
                        .ok()
                        .and_then(|s| s.try_to_string(env).ok())
                };
                Ok((status_code, msg))
            })
            .map_err(|error| {
                RustlsError::General(format!("Android certificate verifier JNI error: {error}"))
            })?;

        match code {
            0 => {
                rustls::client::verify_server_name(
                    &rustls::server::ParsedCertificate::try_from(end_entity)?,
                    server_name,
                )?;
                Ok(ServerCertVerified::assertion())
            }
            1 => Err(RustlsError::General(message.unwrap_or_else(|| {
                "No system trust stores available".to_owned()
            }))),
            2 => Err(RustlsError::InvalidCertificate(CertificateError::Expired)),
            3 => Err(RustlsError::InvalidCertificate(
                CertificateError::UnknownIssuer,
            )),
            4 => Err(RustlsError::InvalidCertificate(CertificateError::Revoked)),
            5 => Err(RustlsError::InvalidCertificate(
                CertificateError::BadEncoding,
            )),
            6 => Err(RustlsError::InvalidCertificate(CertificateError::Other(
                OtherError(Arc::new(AndroidEkuError)),
            ))),
            other => Err(RustlsError::General(format!(
                "unexpected Android verifier status {other}: {}",
                message.unwrap_or_default()
            ))),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug, thiserror::Error)]
enum BridgeError {
    #[error(transparent)]
    Jni(#[from] jni::errors::Error),
    #[error("{0}")]
    Message(String),
}

impl From<ClientError> for BridgeError {
    fn from(error: ClientError) -> Self {
        // Stable prefixes let the Android layer localize denials and distinguish
        // captive-portal TLS interception from permanent configuration errors.
        if let Some(denial) = error.denial() {
            return Self::Message(format!(
                "account-denied:{}: {}",
                denial.code(),
                denial.message()
            ));
        }
        if error.is_intercepted() {
            return Self::Message(format!("intercepted: {error}"));
        }
        Self::Message(error.to_string())
    }
}

impl From<tls::TlsConfigError> for BridgeError {
    fn from(error: tls::TlsConfigError) -> Self {
        Self::Message(error.to_string())
    }
}

struct Handles {
    next: AtomicI64,
    dialers: Mutex<HashMap<i64, Arc<DialerHandle>>>,
    sessions: Mutex<HashMap<i64, Arc<SessionHandle>>>,
}

impl Handles {
    fn new() -> Self {
        Self {
            next: AtomicI64::new(1),
            dialers: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashMap::new()),
        }
    }

    fn next_id(&self) -> Result<i64, BridgeError> {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        if id <= 0 {
            return Err(BridgeError::Message(
                "native handle space exhausted".to_string(),
            ));
        }
        Ok(id)
    }
}

struct DialerHandle {
    cancellation: CancellationToken,
}

#[derive(Default)]
struct DynamicDomainState {
    version: u64,
    snapshot: Vec<String>,
}

type SharedTunFd = Arc<AsyncFd<OwnedFd>>;

struct SessionHandle {
    connection: Arc<Connection>,
    cancellation: CancellationToken,
    bytes_uploaded: Arc<AtomicU64>,
    bytes_downloaded: Arc<AtomicU64>,
    fail_closed: Arc<AtomicBool>,
    tun_fd_tx: Mutex<Option<watch::Sender<Option<SharedTunFd>>>>,
    dynamic_domains: Arc<Mutex<DynamicDomainState>>,
}

fn dup_nonblocking_tun(fd: i32) -> Result<SharedTunFd, BridgeError> {
    if fd < 0 {
        return Err(BridgeError::Message(
            "invalid Android TUN descriptor".to_owned(),
        ));
    }
    let duplicated = unsafe { libc::dup(fd) };
    if duplicated < 0 {
        return Err(BridgeError::Message(format!(
            "dup Android TUN descriptor failed: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: `duplicated` is a brand-new owned fd from `libc::dup`.
    let owned = unsafe { OwnedFd::from_raw_fd(duplicated) };
    unsafe {
        let fd_flags = libc::fcntl(owned.as_raw_fd(), libc::F_GETFD);
        if fd_flags >= 0 {
            let _ = libc::fcntl(
                owned.as_raw_fd(),
                libc::F_SETFD,
                fd_flags | libc::FD_CLOEXEC,
            );
        }
        let fl = libc::fcntl(owned.as_raw_fd(), libc::F_GETFL);
        if fl < 0 || libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK) < 0 {
            return Err(BridgeError::Message(format!(
                "set O_NONBLOCK on Android TUN failed: {}",
                io::Error::last_os_error()
            )));
        }
    }
    // SAFETY: `owned` remains open and unchanged for the lifetime of `AsyncFd`.
    let async_fd = unsafe { AsyncFd::register(owned) }.map_err(|err| {
        BridgeError::Message(format!(
            "register Android TUN AsyncFd: {}",
            err.into_parts().1
        ))
    })?;
    Ok(Arc::new(async_fd))
}

struct AndroidSocketProtector {
    vm: Arc<JavaVM>,
    protector: Global<JObject<'static>>,
}

struct AndroidProofProvider {
    vm: Arc<JavaVM>,
    provider: Global<JObject<'static>>,
    device_id: Mutex<Option<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct JavaProof {
    public_key: String,
    timestamp: String,
    nonce: String,
    signature: String,
    device_name: String,
}

impl ProofProvider for AndroidProofProvider {
    fn proof(&self, method: &str, path: &str) -> Result<Proof, ClientError> {
        let encoded = self
            .vm
            .attach_current_thread(|env| -> jni::errors::Result<String> {
                let method = JString::from_str(env, method)?;
                let path = JString::from_str(env, path)?;
                let result = env.call_method(
                    &self.provider,
                    jni_str!("proof"),
                    jni_sig!((method: java.lang.String, path: java.lang.String) -> java.lang.String),
                    &[JValue::Object(&method), JValue::Object(&path)],
                )?;
                let result = result.l()?;
                if result.is_null() {
                    return Err(jni::errors::Error::NullPtr(
                        "Android proof callback returned null",
                    ));
                }
                env.cast_local::<JString>(result)?.try_to_string(env)
            })
            .map_err(|error| {
                ClientError::permanent(format!("Android proof callback failed: {error}"))
            })?;
        let value: JavaProof = serde_json::from_str(&encoded)
            .map_err(|error| ClientError::permanent(format!("invalid Android proof: {error}")))?;
        let public_key_der = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(value.public_key.as_bytes())
            .map_err(|error| ClientError::permanent(format!("invalid public key: {error}")))?;
        let device_id = device_id_from_encoded(&public_key_der)
            .map_err(|error| ClientError::permanent(error.to_string()))?;
        let mut expected = self
            .device_id
            .lock()
            .map_err(|_| ClientError::permanent("Android proof state is unavailable"))?;
        if let Some(expected) = expected.as_ref() {
            if expected != &device_id {
                return Err(ClientError::permanent(
                    "Android proof key changed during connection",
                ));
            }
        } else {
            *expected = Some(device_id.clone());
        }
        Ok(Proof {
            device_id,
            name: value.device_name,
            public_key: value.public_key,
            timestamp: value.timestamp,
            nonce: value.nonce,
            signature: value.signature,
        })
    }
}

impl SocketProtector for AndroidSocketProtector {
    fn prepare(&self, descriptor: i64) -> Result<(), ClientError> {
        let descriptor = i32::try_from(descriptor)
            .map_err(|_| ClientError::permanent("socket descriptor is out of range"))?;
        let message = self
            .vm
            .attach_current_thread(|env| -> jni::errors::Result<Option<String>> {
                let result = env.call_method(
                    &self.protector,
                    jni_str!("prepare"),
                    jni_sig!((fd: int) -> java.lang.String),
                    &[JValue::Int(descriptor)],
                )?;
                let object = result.l()?;
                if object.is_null() {
                    return Ok(None);
                }
                let message = env.cast_local::<JString>(object)?;
                Ok(Some(message.try_to_string(env)?))
            })
            .map_err(|error| {
                ClientError::permanent(format!(
                    "Android socket protection callback failed: {error}"
                ))
            })?;
        let Some(message) = message else {
            return Ok(());
        };
        if message.is_empty() {
            Ok(())
        } else {
            Err(classify_callback_error(&message))
        }
    }
}

fn classify_callback_error(message: &str) -> ClientError {
    if message.starts_with("transport unavailable:") {
        ClientError::unavailable(message.trim_start_matches("transport unavailable:").trim())
    } else if message.starts_with("retryable:") {
        ClientError::retryable(message.trim_start_matches("retryable:").trim())
    } else {
        ClientError::permanent(message)
    }
}

fn runtime() -> Result<&'static Runtime, BridgeError> {
    match RUNTIME.get_or_init(|| {
        Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(8)
            .thread_stack_size(512 * 1024)
            .enable_all()
            .thread_name("porta-android")
            .build()
            .map_err(|error| format!("could not start the native runtime: {error}"))
    }) {
        Ok(runtime) => Ok(runtime),
        Err(error) => Err(BridgeError::Message(error.clone())),
    }
}

fn handles() -> &'static Handles {
    HANDLES.get_or_init(Handles::new)
}

fn lock<T>(mutex: &Mutex<T>) -> Result<std::sync::MutexGuard<'_, T>, BridgeError> {
    mutex
        .lock()
        .map_err(|_| BridgeError::Message("native handle state is unavailable".to_string()))
}

fn read_string(env: &Env<'_>, value: &JString<'_>, field: &str) -> Result<String, BridgeError> {
    let value = value.try_to_string(env)?;
    if value.is_empty() {
        Err(BridgeError::Message(format!("{field} is required")))
    } else {
        Ok(value)
    }
}

fn parse_server(server: &str) -> Result<(String, u16), BridgeError> {
    let url = Url::parse(server)
        .map_err(|error| BridgeError::Message(format!("invalid server URL: {error}")))?;
    if url.scheme() != "https" {
        return Err(BridgeError::Message(
            "server URL must use https".to_string(),
        ));
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(BridgeError::Message(
            "server URL must not contain credentials, a query, or a fragment".to_string(),
        ));
    }
    if url.path() != "/" && !url.path().is_empty() {
        return Err(BridgeError::Message(
            "server URL must not contain a path".to_string(),
        ));
    }
    let host = url
        .host_str()
        .ok_or_else(|| BridgeError::Message("server URL has no host".to_string()))?
        .to_string();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| BridgeError::Message("server URL has no port".to_string()))?;
    Ok((host, port))
}

/// The address to dial: the gateway's resolved IP, or a relay's
/// `IP[:PORT]` that forwards to it.
fn parse_remote(remote: &str, port: u16) -> Result<SocketAddr, BridgeError> {
    porta_client::tunnel::parse_dial_address(remote, port)
        .map_err(|error| BridgeError::Message(format!("invalid remote address: {error}")))
}

fn get_dialer(id: jlong) -> Result<Arc<DialerHandle>, BridgeError> {
    lock(&handles().dialers)?
        .get(&id)
        .cloned()
        .ok_or_else(|| BridgeError::Message("tunnel dialer is closed".to_string()))
}

fn get_session(id: jlong) -> Result<Arc<SessionHandle>, BridgeError> {
    lock(&handles().sessions)?
        .get(&id)
        .cloned()
        .ok_or_else(|| BridgeError::Message("tunnel is closed".to_string()))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeInitialize(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    context: JObject<'_>,
) -> jboolean {
    env.with_env(|env| -> Result<jboolean, BridgeError> {
        rustls_platform_verifier::android::init_with_env(env, context)?;
        if CERT_VERIFIER_JNI.get().is_none() {
            let vm = Arc::new(env.get_java_vm()?);
            let cls = env.find_class(jni_str!("portamobile/AndroidCertVerifier"))?;
            let global_cls = env.new_global_ref(cls)?;
            let _ = CERT_VERIFIER_JNI.set(AndroidCertVerifierJni {
                vm,
                class: global_cls,
            });
        }
        tls::register_android_platform_verifier(create_android_platform_verifier);
        runtime()?;
        INITIALIZED.store(true, Ordering::Release);
        Ok(JNI_TRUE)
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeVersion(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
) -> jstring {
    env.with_env(|env| -> Result<jstring, BridgeError> {
        Ok(JString::from_str(env, env!("CARGO_PKG_VERSION"))?.into_raw())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeDeviceIDFromPublicKey(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    public_key: JByteArray<'_>,
) -> jstring {
    env.with_env(|env| -> Result<jstring, BridgeError> {
        let public_key = env.convert_byte_array(public_key)?;
        let device_id = device_id_from_encoded(&public_key)
            .map_err(|error| BridgeError::Message(error.to_string()))?;
        Ok(JString::from_str(env, device_id)?.into_raw())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_portamobile_Portamobile_nativeDeviceProofMessage(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    token: JString<'_>,
    method: JString<'_>,
    path: JString<'_>,
    device_id: JString<'_>,
    device_name: JString<'_>,
    timestamp: JString<'_>,
    nonce: JString<'_>,
) -> jbyteArray {
    env.with_env(|env| -> Result<jbyteArray, BridgeError> {
        let method = read_string(env, &method, "method")?;
        let path = read_string(env, &path, "path")?;
        let token = read_string(env, &token, "token")?;
        let proof = Proof {
            device_id: read_string(env, &device_id, "device ID")?,
            name: read_string(env, &device_name, "device name")?,
            public_key: String::new(),
            timestamp: read_string(env, &timestamp, "timestamp")?,
            nonce: read_string(env, &nonce, "nonce")?,
            signature: String::new(),
        };
        let payload = signature_payload(&proof, &token, &method, &path);
        Ok(env.byte_array_from_slice(&payload)?.into_raw())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeNewDialer(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
) -> jlong {
    env.with_env(|_env| -> Result<jlong, BridgeError> {
        let handles = handles();
        let id = handles.next_id()?;
        lock(&handles.dialers)?.insert(
            id,
            Arc::new(DialerHandle {
                cancellation: CancellationToken::new(),
            }),
        );
        Ok(id)
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeCloseDialer(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
) {
    env.with_env(|_env| -> Result<(), BridgeError> {
        if let Some(dialer) = lock(&handles().dialers)?.remove(&id) {
            dialer.cancellation.cancel();
        }
        Ok(())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeNotifyNetworkChange(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
) {
    env.with_env(|_env| -> Result<(), BridgeError> {
        porta_client::notify_network_change();
        Ok(())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

fn parse_transport(raw: &str) -> Result<Transport, BridgeError> {
    match raw.trim() {
        "" | "auto" => Ok(Transport::Auto),
        "prefer-h2" | "prefer_h2" => Ok(Transport::PreferHttp2),
        "h3" => Ok(Transport::Http3),
        "h2" => Ok(Transport::Http2),
        "ws" => Ok(Transport::WebSocket),
        other => Err(BridgeError::Message(format!(
            "unsupported tunnel transport {other}"
        ))),
    }
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AndroidResolveConfig {
    #[serde(default)]
    server_urls: Vec<String>,
    #[serde(default)]
    relays: Vec<String>,
    #[serde(default)]
    manifest_sources: Vec<String>,
    #[serde(default)]
    manifest_key: String,
    #[serde(default)]
    manifest_secret: String,
    #[serde(default)]
    doh_urls: Vec<String>,
    #[serde(default)]
    thumbprint: String,
    #[serde(default)]
    tls_sni: String,
    #[serde(default)]
    ws_path: String,
    #[serde(default)]
    evasion: Option<serde_json::Value>,
    #[serde(default)]
    tls_ech: String,
    #[serde(default)]
    ech_config: String,
    #[serde(default)]
    transport: String,
    #[serde(default)]
    cache_dir: String,
    #[serde(default)]
    skip_probes: bool,
}

fn parse_evasion_settings(
    evasion_raw: Option<&str>,
    tls_ech_raw: Option<&str>,
) -> Result<porta_wire::evasion::EvasionConfig, BridgeError> {
    let mut evasion = match evasion_raw.map(str::trim) {
        None | Some("") => porta_wire::evasion::EvasionConfig::default(),
        Some(raw) if raw.starts_with('{') => {
            let parsed = serde_json::from_str::<porta_wire::evasion::EvasionConfig>(raw).map_err(
                |error| BridgeError::Message(format!("invalid evasion config JSON: {error}")),
            )?;
            parsed
                .validate()
                .map_err(|error| BridgeError::Message(error.to_string()))?;
            return Ok(parsed);
        }
        Some(preset) => porta_wire::evasion::EvasionConfig::from_preset(preset)
            .map_err(|error| BridgeError::Message(error.to_string()))?,
    };
    if let Some(raw_ech) = tls_ech_raw.map(str::trim).filter(|s| !s.is_empty()) {
        evasion.tls_ech =
            raw_ech
                .parse()
                .map_err(|error: porta_wire::evasion::EvasionParseError| {
                    BridgeError::Message(error.to_string())
                })?;
    }
    evasion
        .validate()
        .map_err(|error| BridgeError::Message(error.to_string()))?;
    Ok(evasion)
}

fn parse_ech_config(raw: Option<&str>) -> Result<Option<Vec<u8>>, BridgeError> {
    match raw.map(str::trim) {
        Some(value) if !value.is_empty() => porta_wire::evasion::decode_ech_config_base64(value)
            .map(Some)
            .map_err(|error| BridgeError::Message(error.to_string())),
        _ => Ok(None),
    }
}

#[allow(clippy::too_many_arguments)]
fn dial_with_transport(
    env: &mut Env<'_>,
    dialer_id: jlong,
    server: &JString<'_>,
    token: &JString<'_>,
    remote_ip: &JString<'_>,
    transport: Transport,
    thumbprint: Option<&str>,
    tls_sni: Option<&str>,
    ws_path: Option<&str>,
    bypass_china: bool,
    exclude_routes_csv: Option<&str>,
    doh_urls_csv: Option<&str>,
    evasion_raw: Option<&str>,
    tls_ech_raw: Option<&str>,
    ech_config_raw: Option<&str>,
    proof_provider: JObject<'_>,
    protector: JObject<'_>,
) -> Result<jlong, BridgeError> {
    if !INITIALIZED.load(Ordering::Acquire) {
        return Err(BridgeError::Message(
            "native Android TLS is not initialized".to_string(),
        ));
    }
    let dialer = get_dialer(dialer_id)?;
    let server = read_string(env, server, "server")?;
    let token = read_string(env, token, "token")?;
    let remote_ip = read_string(env, remote_ip, "remote IP address")?;
    let (_server_name, port) = parse_server(&server)?;
    let remote = parse_remote(&remote_ip, port)?;
    let raw_excludes: Vec<String> = exclude_routes_csv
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
            .map_err(BridgeError::Message)?;
    let doh_specs: Vec<String> = doh_urls_csv
        .map(|csv| {
            csv.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let doh_urls = porta_client::doh::parse_doh_urls(&doh_specs).map_err(BridgeError::Message)?;
    let vm = Arc::new(env.get_java_vm()?);
    let proof_provider: Arc<dyn ProofProvider> = Arc::new(AndroidProofProvider {
        vm: Arc::clone(&vm),
        provider: env.new_global_ref(proof_provider)?,
        device_id: Mutex::new(None),
    });
    let socket_protector = Arc::new(AndroidSocketProtector {
        vm,
        protector: env.new_global_ref(protector)?,
    });
    let tls_config = match thumbprint.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pin) => tls::config(None, Some(pin), false)?,
        None => tls::platform_config()?,
    };
    let tls_sni = tls_sni
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let ws_path = ws_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let evasion = parse_evasion_settings(evasion_raw, tls_ech_raw)?;
    let ech_config = parse_ech_config(ech_config_raw)?;
    let session_cancellation = dialer.cancellation.child_token();
    let config = ClientConfig {
        url: server,
        token,
        transport,
        tls: tls_config,
        tls_sni,
        ws_path,
        doh_urls,
        timeout: Duration::from_secs(15),
        dial_address: Some(remote),
        proof: proof_provider,
        socket_protector: Some(socket_protector),
        cancellation: session_cancellation.clone(),
        browser: porta_client::fingerprint::Browser::platform_default(),
        evasion,
        ech_config,
    };
    let mut connection = runtime()?.block_on(porta_client::tunnel::connect(config))?;
    if !client_excludes.is_empty() {
        connection.routing = connection.routing.with_exclusions(&client_excludes);
    }
    let handles = handles();
    let id = handles.next_id()?;
    lock(&handles.sessions)?.insert(
        id,
        Arc::new(SessionHandle {
            connection: Arc::new(connection),
            cancellation: session_cancellation,
            bytes_uploaded: Arc::new(AtomicU64::new(0)),
            bytes_downloaded: Arc::new(AtomicU64::new(0)),
            fail_closed: Arc::new(AtomicBool::new(false)),
            tun_fd_tx: Mutex::new(None),
            dynamic_domains: Arc::new(Mutex::new(DynamicDomainState::default())),
        }),
    );
    Ok(id)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeResolveCandidates(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    dialer_id: jlong,
    config_json: JString<'_>,
    protector: JObject<'_>,
) -> jstring {
    env.with_env(|env| -> Result<jstring, BridgeError> {
        if !INITIALIZED.load(Ordering::Acquire) {
            return Err(BridgeError::Message(
                "native Android TLS is not initialized".to_string(),
            ));
        }
        let dialer = get_dialer(dialer_id)?;
        let raw_json = read_string(env, &config_json, "resolve config")?;
        let parsed: AndroidResolveConfig = serde_json::from_str(&raw_json)
            .map_err(|error| BridgeError::Message(format!("invalid resolve config: {error}")))?;
        let transport = parse_transport(&parsed.transport)?;
        let socket_protector: Arc<dyn SocketProtector> = Arc::new(AndroidSocketProtector {
            vm: Arc::new(env.get_java_vm()?),
            protector: env.new_global_ref(protector)?,
        });
        let evasion_raw = match parsed.evasion {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(s)) => Some(s),
            Some(other @ serde_json::Value::Object(_)) => Some(other.to_string()),
            Some(_) => {
                return Err(BridgeError::Message(
                    "evasion must be a preset string or JSON object".to_owned(),
                ));
            }
        };
        let evasion = parse_evasion_settings(
            evasion_raw.as_deref(),
            (!parsed.tls_ech.trim().is_empty()).then_some(parsed.tls_ech.as_str()),
        )?;
        let input = porta_client::failover::ResolveCandidatesInput {
            server_urls: parsed.server_urls,
            relays: parsed.relays,
            manifest_sources: parsed.manifest_sources,
            manifest_key: (!parsed.manifest_key.trim().is_empty()).then_some(parsed.manifest_key),
            manifest_secret: (!parsed.manifest_secret.trim().is_empty())
                .then_some(parsed.manifest_secret),
            doh_urls: parsed.doh_urls,
            ca_path: None,
            thumbprint: (!parsed.thumbprint.trim().is_empty()).then_some(parsed.thumbprint),
            tls_sni: (!parsed.tls_sni.trim().is_empty()).then_some(parsed.tls_sni),
            ws_path: (!parsed.ws_path.trim().is_empty()).then_some(parsed.ws_path),
            evasion,
            ech_config: (!parsed.ech_config.trim().is_empty()).then_some(parsed.ech_config),
            transport,
            browser: porta_client::fingerprint::Browser::platform_default(),
            cache_dir: (!parsed.cache_dir.trim().is_empty())
                .then(|| std::path::PathBuf::from(parsed.cache_dir.trim())),
            skip_probes: parsed.skip_probes,
        };
        let resolved = runtime()?
            .block_on(porta_client::failover::resolve_profile_candidates(
                &input,
                Some(&socket_protector),
                &dialer.cancellation,
            ))
            .map_err(|error| BridgeError::Message(format!("retryable: {error}")))?;
        let encoded = serde_json::to_string(&resolved)
            .map_err(|error| BridgeError::Message(error.to_string()))?;
        Ok(JString::from_str(env, encoded)?.into_raw())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_portamobile_Portamobile_nativeDial(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    dialer_id: jlong,
    server: JString<'_>,
    token: JString<'_>,
    remote_ip: JString<'_>,
    proof_provider: JObject<'_>,
    protector: JObject<'_>,
) -> jlong {
    env.with_env(|env| {
        dial_with_transport(
            env,
            dialer_id,
            &server,
            &token,
            &remote_ip,
            Transport::Auto,
            None,
            None,
            None,
            false,
            None,
            None,
            None,
            None,
            None,
            proof_provider,
            protector,
        )
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_portamobile_Portamobile_nativeDialWithTransport(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    dialer_id: jlong,
    server: JString<'_>,
    token: JString<'_>,
    remote_ip: JString<'_>,
    transport: JString<'_>,
    proof_provider: JObject<'_>,
    protector: JObject<'_>,
) -> jlong {
    env.with_env(|env| -> Result<jlong, BridgeError> {
        let transport = parse_transport(&read_string(env, &transport, "transport")?)?;
        dial_with_transport(
            env,
            dialer_id,
            &server,
            &token,
            &remote_ip,
            transport,
            None,
            None,
            None,
            false,
            None,
            None,
            None,
            None,
            None,
            proof_provider,
            protector,
        )
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_portamobile_Portamobile_nativeDialWithOptions(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    dialer_id: jlong,
    server: JString<'_>,
    token: JString<'_>,
    remote_ip: JString<'_>,
    transport: JString<'_>,
    thumbprint: JString<'_>,
    proof_provider: JObject<'_>,
    protector: JObject<'_>,
) -> jlong {
    env.with_env(|env| -> Result<jlong, BridgeError> {
        let raw_transport = transport.try_to_string(env)?;
        let transport = parse_transport(&raw_transport)?;
        let raw_thumbprint = thumbprint.try_to_string(env)?;
        dial_with_transport(
            env,
            dialer_id,
            &server,
            &token,
            &remote_ip,
            transport,
            Some(&raw_thumbprint),
            None,
            None,
            false,
            None,
            None,
            None,
            None,
            None,
            proof_provider,
            protector,
        )
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_portamobile_Portamobile_nativeDialWithFullOptions(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    dialer_id: jlong,
    server: JString<'_>,
    token: JString<'_>,
    remote_ip: JString<'_>,
    transport: JString<'_>,
    thumbprint: JString<'_>,
    tls_sni: JString<'_>,
    ws_path: JString<'_>,
    bypass_china: jni::sys::jboolean,
    exclude_routes_csv: JString<'_>,
    doh_urls_csv: JString<'_>,
    proof_provider: JObject<'_>,
    protector: JObject<'_>,
) -> jlong {
    env.with_env(|env| -> Result<jlong, BridgeError> {
        let raw_transport = transport.try_to_string(env)?;
        let transport = parse_transport(&raw_transport)?;
        let raw_thumbprint = thumbprint.try_to_string(env)?;
        let raw_sni = tls_sni.try_to_string(env)?;
        let raw_ws_path = ws_path.try_to_string(env)?;
        let raw_excludes = exclude_routes_csv.try_to_string(env)?;
        let raw_doh = doh_urls_csv.try_to_string(env)?;
        dial_with_transport(
            env,
            dialer_id,
            &server,
            &token,
            &remote_ip,
            transport,
            Some(&raw_thumbprint),
            Some(&raw_sni),
            Some(&raw_ws_path),
            bypass_china,
            Some(&raw_excludes),
            Some(&raw_doh),
            None,
            None,
            None,
            proof_provider,
            protector,
        )
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_portamobile_Portamobile_nativeDialWithEvasionOptions(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    dialer_id: jlong,
    server: JString<'_>,
    token: JString<'_>,
    remote_ip: JString<'_>,
    transport: JString<'_>,
    thumbprint: JString<'_>,
    tls_sni: JString<'_>,
    ws_path: JString<'_>,
    bypass_china: jni::sys::jboolean,
    exclude_routes_csv: JString<'_>,
    doh_urls_csv: JString<'_>,
    evasion: JString<'_>,
    tls_ech: JString<'_>,
    ech_config: JString<'_>,
    proof_provider: JObject<'_>,
    protector: JObject<'_>,
) -> jlong {
    env.with_env(|env| -> Result<jlong, BridgeError> {
        let raw_transport = transport.try_to_string(env)?;
        let transport = parse_transport(&raw_transport)?;
        let raw_thumbprint = thumbprint.try_to_string(env)?;
        let raw_sni = tls_sni.try_to_string(env)?;
        let raw_ws_path = ws_path.try_to_string(env)?;
        let raw_excludes = exclude_routes_csv.try_to_string(env)?;
        let raw_doh = doh_urls_csv.try_to_string(env)?;
        let raw_evasion = evasion.try_to_string(env)?;
        let raw_tls_ech = tls_ech.try_to_string(env)?;
        let raw_ech_config = ech_config.try_to_string(env)?;
        dial_with_transport(
            env,
            dialer_id,
            &server,
            &token,
            &remote_ip,
            transport,
            Some(&raw_thumbprint),
            Some(&raw_sni),
            Some(&raw_ws_path),
            bypass_china,
            Some(&raw_excludes),
            Some(&raw_doh),
            Some(&raw_evasion),
            Some(&raw_tls_ech),
            Some(&raw_ech_config),
            proof_provider,
            protector,
        )
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Measures how long the gateway at `server` takes to accept a TCP
/// connection at `remote_ip`, then completes a browser's TLS handshake on it
/// before closing; returns milliseconds, or -1 without an answer in time.
#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeProbe(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    server: JString<'_>,
    remote_ip: JString<'_>,
    timeout_millis: jint,
    protector: JObject<'_>,
) -> jlong {
    env.with_env(|env| -> Result<jlong, BridgeError> {
        if !INITIALIZED.load(Ordering::Acquire) {
            return Err(BridgeError::Message(
                "native Android TLS is not initialized".to_string(),
            ));
        }
        let server = read_string(env, &server, "server")?;
        let remote_ip = read_string(env, &remote_ip, "remote IP address")?;
        let (_server_name, port) = parse_server(&server)?;
        let remote = parse_remote(&remote_ip, port)?;
        let url = Url::parse(&server)
            .map_err(|error| BridgeError::Message(format!("invalid server URL: {error}")))?;
        let socket_protector: Arc<dyn SocketProtector> = Arc::new(AndroidSocketProtector {
            vm: Arc::new(env.get_java_vm()?),
            protector: env.new_global_ref(protector)?,
        });
        let tls = tls::platform_config()?;
        let latency = runtime()?
            .block_on(porta_client::tunnel::measure(
                &url,
                remote,
                &tls,
                porta_client::fingerprint::Browser::platform_default(),
                Some(&socket_protector),
                Duration::from_millis(u64::try_from(timeout_millis.max(0)).unwrap_or_default()),
                &CancellationToken::new(),
            ))
            .map(|measured| {
                measured.saturating_add(porta_client::failover::endpoint_penalty(
                    url.as_str(),
                    remote,
                ))
            });
        Ok(latency.map_or(-1, |latency| {
            jlong::try_from(latency.as_millis()).unwrap_or(jlong::MAX)
        }))
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[allow(clippy::too_many_arguments)]
fn attest_with_options(
    env: &mut Env<'_>,
    dialer_id: jlong,
    server: &JString<'_>,
    token: &JString<'_>,
    remote_ip: &JString<'_>,
    certificates: &JString<'_>,
    tls_sni: Option<&str>,
    thumbprint: Option<&str>,
    doh_urls_csv: Option<&str>,
    evasion_raw: Option<&str>,
    tls_ech_raw: Option<&str>,
    ech_config_raw: Option<&str>,
    proof_provider: JObject<'_>,
    protector: JObject<'_>,
) -> Result<jstring, BridgeError> {
    if !INITIALIZED.load(Ordering::Acquire) {
        return Err(BridgeError::Message(
            "native Android TLS is not initialized".to_string(),
        ));
    }
    let dialer = get_dialer(dialer_id)?;
    let server = read_string(env, server, "server")?;
    let token = read_string(env, token, "token")?;
    let remote_ip = read_string(env, remote_ip, "remote IP address")?;
    let certificates = read_string(env, certificates, "certificates")?
        .split(',')
        .filter(|certificate| !certificate.is_empty())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let (_server_name, port) = parse_server(&server)?;
    let remote = parse_remote(&remote_ip, port)?;
    let vm = Arc::new(env.get_java_vm()?);
    let proof_provider: Arc<dyn ProofProvider> = Arc::new(AndroidProofProvider {
        vm: Arc::clone(&vm),
        provider: env.new_global_ref(proof_provider)?,
        device_id: Mutex::new(None),
    });
    let socket_protector = Arc::new(AndroidSocketProtector {
        vm,
        protector: env.new_global_ref(protector)?,
    });
    let tls_config = match thumbprint.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pin) => tls::config(None, Some(pin), false)?,
        None => tls::platform_config()?,
    };
    let tls_sni = tls_sni
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let doh_specs: Vec<String> = doh_urls_csv
        .map(|csv| {
            csv.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let doh_urls = porta_client::doh::parse_doh_urls(&doh_specs).map_err(BridgeError::Message)?;
    let evasion = parse_evasion_settings(evasion_raw, tls_ech_raw)?;
    let ech_config = parse_ech_config(ech_config_raw)?;
    let config = ClientConfig {
        url: server,
        token,
        transport: Transport::Http2,
        tls: tls_config,
        tls_sni,
        ws_path: None,
        doh_urls,
        timeout: Duration::from_secs(15),
        dial_address: Some(remote),
        proof: proof_provider,
        socket_protector: Some(socket_protector),
        cancellation: dialer.cancellation.clone(),
        browser: porta_client::fingerprint::Browser::platform_default(),
        evasion,
        ech_config,
    };
    let request = porta_wire::attestation::AttestationRequest::Android { certificates };
    let result = runtime()?.block_on(porta_client::tunnel::attest(&config, &request))?;
    let encoded =
        serde_json::to_string(&result).map_err(|error| BridgeError::Message(error.to_string()))?;
    Ok(JString::from_str(env, encoded)?.into_raw())
}

/// Sends the device key's attestation certificate chain (base64url DER,
/// leaf first, comma-separated) to the gateway; returns its JSON verdict.
#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_portamobile_Portamobile_nativeAttest(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    dialer_id: jlong,
    server: JString<'_>,
    token: JString<'_>,
    remote_ip: JString<'_>,
    certificates: JString<'_>,
    proof_provider: JObject<'_>,
    protector: JObject<'_>,
) -> jstring {
    env.with_env(|env| {
        attest_with_options(
            env,
            dialer_id,
            &server,
            &token,
            &remote_ip,
            &certificates,
            None,
            None,
            None,
            None,
            None,
            None,
            proof_provider,
            protector,
        )
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_portamobile_Portamobile_nativeAttestWithOptions(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    dialer_id: jlong,
    server: JString<'_>,
    token: JString<'_>,
    remote_ip: JString<'_>,
    certificates: JString<'_>,
    tls_sni: JString<'_>,
    thumbprint: JString<'_>,
    doh_urls_csv: JString<'_>,
    proof_provider: JObject<'_>,
    protector: JObject<'_>,
) -> jstring {
    env.with_env(|env| -> Result<jstring, BridgeError> {
        let raw_sni = tls_sni.try_to_string(env)?;
        let raw_thumbprint = thumbprint.try_to_string(env)?;
        let raw_doh = doh_urls_csv.try_to_string(env)?;
        attest_with_options(
            env,
            dialer_id,
            &server,
            &token,
            &remote_ip,
            &certificates,
            Some(&raw_sni),
            Some(&raw_thumbprint),
            Some(&raw_doh),
            None,
            None,
            None,
            proof_provider,
            protector,
        )
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "system" fn Java_portamobile_Portamobile_nativeAttestWithEvasionOptions(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    dialer_id: jlong,
    server: JString<'_>,
    token: JString<'_>,
    remote_ip: JString<'_>,
    certificates: JString<'_>,
    tls_sni: JString<'_>,
    thumbprint: JString<'_>,
    doh_urls_csv: JString<'_>,
    evasion: JString<'_>,
    tls_ech: JString<'_>,
    ech_config: JString<'_>,
    proof_provider: JObject<'_>,
    protector: JObject<'_>,
) -> jstring {
    env.with_env(|env| -> Result<jstring, BridgeError> {
        let raw_sni = tls_sni.try_to_string(env)?;
        let raw_thumbprint = thumbprint.try_to_string(env)?;
        let raw_doh = doh_urls_csv.try_to_string(env)?;
        let raw_evasion = evasion.try_to_string(env)?;
        let raw_tls_ech = tls_ech.try_to_string(env)?;
        let raw_ech_config = ech_config.try_to_string(env)?;
        attest_with_options(
            env,
            dialer_id,
            &server,
            &token,
            &remote_ip,
            &certificates,
            Some(&raw_sni),
            Some(&raw_thumbprint),
            Some(&raw_doh),
            Some(&raw_evasion),
            Some(&raw_tls_ech),
            Some(&raw_ech_config),
            proof_provider,
            protector,
        )
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Returns the client's current DPI evasion and ECH telemetry counters as JSON.
#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeEvasionTelemetry(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
) -> jstring {
    env.with_env(|env| -> Result<jstring, BridgeError> {
        let encoded = serde_json::to_string(&porta_client::evasion::telemetry_snapshot())
            .map_err(|error| BridgeError::Message(error.to_string()))?;
        Ok(JString::from_str(env, encoded)?.into_raw())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeSessionTransport(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
) -> jstring {
    env.with_env(|env| -> Result<jstring, BridgeError> {
        let transport = match get_session(id)?.connection.transport {
            Transport::Http3 => "h3",
            Transport::Http2 => "h2",
            Transport::WebSocket => "ws",
            Transport::Auto | Transport::PreferHttp2 => {
                return Err(BridgeError::Message(
                    "native tunnel has no selected transport".to_string(),
                ));
            }
        };
        Ok(JString::from_str(env, transport)?.into_raw())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeSessionSend(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
    packet: JByteArray<'_>,
) {
    env.with_env(|env| -> Result<(), BridgeError> {
        let packet = env.convert_byte_array(packet)?;
        if packet.is_empty() || packet.len() > MAX_PACKET_SIZE {
            return Err(BridgeError::Message(format!(
                "invalid tunnel packet length {}",
                packet.len()
            )));
        }
        let session = get_session(id)?;
        runtime()?.block_on(session.connection.send(&packet))?;
        Ok(())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeSessionReceive(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
) -> jbyteArray {
    env.with_env(|env| -> Result<jbyteArray, BridgeError> {
        let session = get_session(id)?;
        let packet = runtime()?.block_on(session.connection.receive())?;
        Ok(env.byte_array_from_slice(&packet)?.into_raw())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeSessionAddress(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
) -> jstring {
    env.with_env(|env| -> Result<jstring, BridgeError> {
        let session = get_session(id)?;
        Ok(JString::from_str(env, session.connection.lease.address.addr().to_string())?.into_raw())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// The session's IPv6 address, or an empty string without one.
#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeSessionAddress6(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
) -> jstring {
    env.with_env(|env| -> Result<jstring, BridgeError> {
        let session = get_session(id)?;
        let address = session
            .connection
            .lease
            .ipv6()
            .map_or_else(String::new, |address| address.addr().to_string());
        Ok(JString::from_str(env, address)?.into_raw())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeSessionPrefixLength(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
) -> jint {
    env.with_env(|_env| -> Result<jint, BridgeError> {
        Ok(get_session(id)?
            .connection
            .lease
            .address
            .prefix_len()
            .into())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeSessionMTU(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
) -> jint {
    env.with_env(|_env| -> Result<jint, BridgeError> {
        Ok(get_session(id)?.connection.lease.mtu.into())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeSessionDNS(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
) -> jstring {
    env.with_env(|env| -> Result<jstring, BridgeError> {
        let session = get_session(id)?;
        let dns = session
            .connection
            .lease
            .dns
            .map_or_else(String::new, |address| address.to_string());
        Ok(JString::from_str(env, dns)?.into_raw())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Account limits as `expires|quota|used|rate`, with empty unset fields.
#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeSessionAccount(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
) -> jstring {
    env.with_env(|env| -> Result<jstring, BridgeError> {
        let session = get_session(id)?;
        Ok(JString::from_str(env, encode_account(&session.connection.account()))?.into_raw())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Split-tunnel routing as `route,route|domain,domain[|excluded,excluded]`;
/// no routes is a full tunnel.
#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeSessionRouting(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
) -> jstring {
    env.with_env(|env| -> Result<jstring, BridgeError> {
        let session = get_session(id)?;
        Ok(JString::from_str(
            env,
            encode_routing(&session.connection.routing, &session.connection.lease),
        )?
        .into_raw())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Devices the session reaches directly, as `address via endpoint` joined
/// by commas; empty without direct paths.
#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeSessionDirectPeers(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
) -> jstring {
    env.with_env(|env| -> Result<jstring, BridgeError> {
        let session = get_session(id)?;
        let peers = session
            .connection
            .direct_peers()
            .map(|peers| {
                peers
                    .borrow()
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .unwrap_or_default();
        Ok(JString::from_str(env, peers)?.into_raw())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// IPv6 routes are included only for a session with an IPv6 address.
fn encode_routing(
    routing: &porta_client::tunnel::Routing,
    lease: &porta_client::tunnel::Lease,
) -> String {
    let ipv6 = lease.ipv6().is_some();
    let routes = routing
        .routes
        .iter()
        .map(ToString::to_string)
        .chain(
            routing
                .routes6
                .iter()
                .filter(|_| ipv6)
                .map(ToString::to_string),
        )
        .collect::<Vec<_>>();
    let keep_v4: Vec<std::net::Ipv4Addr> = std::iter::once(lease.address.addr())
        .chain(lease.dns)
        .collect();
    let keep_v6: Vec<std::net::Ipv6Addr> = lease.ipv6().map(|net| net.addr()).into_iter().collect();
    let excluded = routing
        .effective_exclusions_v4(&keep_v4)
        .iter()
        .map(ToString::to_string)
        .chain(
            routing
                .effective_exclusions_v6(&keep_v6)
                .iter()
                .filter(|_| ipv6)
                .map(ToString::to_string),
        )
        .collect::<Vec<_>>();
    if excluded.is_empty() {
        format!("{}|{}", routes.join(","), routing.dns_domains.join(","))
    } else {
        format!(
            "{}|{}|{}",
            routes.join(","),
            routing.dns_domains.join(","),
            excluded.join(",")
        )
    }
}

fn encode_account(account: &porta_client::tunnel::AccountStatus) -> String {
    fn field(value: Option<impl ToString>) -> String {
        value.map(|value| value.to_string()).unwrap_or_default()
    }
    format!(
        "{}|{}|{}|{}",
        field(account.expires_at),
        field(account.quota_bytes),
        field(account.quota_used_bytes),
        field(account.rate_limit_kbps)
    )
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeSessionAutomaticMTU(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
) -> jboolean {
    env.with_env(|_env| -> Result<jboolean, BridgeError> {
        Ok(if get_session(id)?.connection.mtu_automatic {
            JNI_TRUE
        } else {
            JNI_FALSE
        })
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeSessionMaximumMTU(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
) -> jint {
    env.with_env(|_env| -> Result<jint, BridgeError> {
        Ok(get_session(id)?
            .connection
            .mtu_ceiling
            .unwrap_or_default()
            .into())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeSessionPacketDeliveryMode(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
) -> jstring {
    env.with_env(|env| -> Result<jstring, BridgeError> {
        let mode = match get_session(id)?.connection.delivery_mode {
            DeliveryMode::Datagram => "datagram",
            DeliveryMode::Capsule => "capsule",
            DeliveryMode::Framed => "framed",
            DeliveryMode::Unknown => "unknown",
        };
        Ok(JString::from_str(env, mode)?.into_raw())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Zero-copy native Android TUN data-plane pump: duplicates `tun_fd` into a
/// non-blocking Tokio `AsyncFd`, forwarding IPv4/IPv6 packets directly between
/// the kernel TUN interface and the active tunnel `Connection` without per-packet
/// JNI `ByteArray` allocations or JVM GC pressure.
#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeSessionRunTun(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
    tun_fd: jint,
    exclude_domains_csv: JString<'_>,
) {
    env.with_env(|env| -> Result<(), BridgeError> {
        let session = get_session(id)?;
        let domains_csv = exclude_domains_csv.try_to_string(env)?;
        let domain_patterns: Vec<String> = domains_csv
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();
        let matcher = porta_client::domain_router::DomainRuleMatcher::from_domains(&domain_patterns);
        let rt = runtime()?;
        rt.block_on(async {
            let initial_fd = dup_nonblocking_tun(tun_fd)?;
            let (tun_tx, mut uplink_tun_rx) = watch::channel(Some(initial_fd));
            let mut downlink_tun_rx = tun_tx.subscribe();
            *lock(&session.tun_fd_tx)? = Some(tun_tx);

            let connection = session.connection.clone();
            let lease = connection.lease;
            let cancellation = session.cancellation.child_token();
            let fail_closed = session.fail_closed.clone();
            let bytes_uploaded = session.bytes_uploaded.clone();
            let bytes_downloaded = session.bytes_downloaded.clone();
            let dynamic_domains = session.dynamic_domains.clone();

            let mut protected_ips = vec![
                std::net::IpAddr::V4(lease.address.addr()),
                connection.remote_address.ip(),
            ];
            if let Some(gw) = lease.gateway {
                protected_ips.push(std::net::IpAddr::V4(gw));
            }
            if let Some(dns) = lease.dns {
                protected_ips.push(std::net::IpAddr::V4(dns));
            }
            if let Some(v6) = lease.ipv6() {
                protected_ips.push(std::net::IpAddr::V6(v6.addr()));
            }
            let trusted_dns = lease.dns.map(std::net::IpAddr::V4);

            let up_conn = connection.clone();
            let up_cancel = cancellation.clone();
            let uplink = tokio::spawn(async move {
                const UPLINK_BATCH_MAX: usize = 32;
                let cap = usize::from(lease.mtu) + 256;
                let mut slab = BytesMut::with_capacity(cap.max(TUN_SLAB_BYTES));
                let mut batch: Vec<bytes::Bytes> = Vec::with_capacity(UPLINK_BATCH_MAX);
                let mut current_fd = uplink_tun_rx.borrow().clone();
                loop {
                    let Some(fd) = current_fd.as_ref() else {
                        return Ok::<(), BridgeError>(());
                    };
                    batch.clear();
                    let read_outcome = tokio::select! {
                        biased;
                        _ = up_cancel.cancelled() => return Ok(()),
                        changed = uplink_tun_rx.changed() => {
                            if changed.is_err() {
                                return Ok(());
                            }
                            current_fd = uplink_tun_rx.borrow().clone();
                            continue;
                        }
                        ready = fd.readable() => {
                            let mut guard = match ready {
                                Ok(g) => g,
                                Err(err) => return Err(BridgeError::Message(format!("retryable: TUN readable failed: {err}"))),
                            };
                            // Greedily drain up to UPLINK_BATCH_MAX packets per epoll wakeup.
                            let mut err_out: Option<BridgeError> = None;
                            while batch.len() < UPLINK_BATCH_MAX {
                                if slab.capacity() < cap {
                                    slab = BytesMut::with_capacity(cap.max(TUN_SLAB_BYTES));
                                }
                                slab.clear();
                                match guard.try_io(|inner| {
                                    let n = unsafe {
                                        libc::read(
                                            inner.get_ref().as_raw_fd(),
                                            slab.as_mut_ptr().cast::<libc::c_void>(),
                                            cap,
                                        )
                                    };
                                    if n < 0 {
                                        Err(io::Error::last_os_error())
                                    } else {
                                        Ok(n as usize)
                                    }
                                }) {
                                    Ok(Ok(0)) => {
                                        if uplink_tun_rx.has_changed().unwrap_or(false) {
                                            current_fd = uplink_tun_rx.borrow_and_update().clone();
                                            break;
                                        }
                                        err_out = Some(BridgeError::Message(
                                            "retryable: VPN packet reader reached EOF".to_owned(),
                                        ));
                                        break;
                                    }
                                    Ok(Ok(n)) => {
                                        // SAFETY: `libc::read` initialized `0..n` bytes (`n <= cap`).
                                        unsafe { slab.set_len(n) };
                                        batch.push(slab.split_to(n).freeze());
                                    }
                                    Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                                    Ok(Err(err)) => {
                                        if uplink_tun_rx.has_changed().unwrap_or(false) {
                                            current_fd = uplink_tun_rx.borrow_and_update().clone();
                                            break;
                                        }
                                        err_out = Some(BridgeError::Message(format!(
                                            "retryable: VPN packet read failed: {err}"
                                        )));
                                        break;
                                    }
                                    // WouldBlock (EAGAIN): epoll readiness cleared; send drained batch.
                                    Err(_) => break,
                                }
                            }
                            err_out
                        }
                    };
                    if let Some(err) = read_outcome {
                        if batch.is_empty() {
                            return Err(err);
                        }
                    }
                    if fail_closed.load(Ordering::Acquire) {
                        continue;
                    }
                    for packet in batch.drain(..) {
                        let packet_len = packet.len() as u64;
                        // `send_bytes_pipelined` already parses & validates IP lease/routing
                        // ownership, returning `ClientError::Permanent` for foreign packets.
                        let send_res = tokio::select! {
                            biased;
                            _ = up_cancel.cancelled() => return Ok(()),
                            res = up_conn.send_bytes_pipelined(packet) => res,
                        };
                        match send_res {
                            Ok(()) => {
                                bytes_uploaded.fetch_add(packet_len, Ordering::Relaxed);
                            }
                            Err(ClientError::Permanent(_)) => {}
                            Err(err) => return Err(BridgeError::from(err)),
                        }
                    }
                }
            });

            let down_conn = connection.clone();
            let down_cancel = cancellation.clone();
            let downlink = tokio::spawn(async move {
                const DOWNLINK_BATCH_MAX: usize = 32;
                let mut current_fd = downlink_tun_rx.borrow().clone();
                let mut cache = porta_client::domain_router::DynamicDomainCache::new();
                let mut last_snapshot: Vec<String> = Vec::new();
                let mut last_prune = Instant::now();
                let mut down_batch: Vec<bytes::Bytes> = Vec::with_capacity(DOWNLINK_BATCH_MAX);
                loop {
                    down_batch.clear();
                    let first_packet = tokio::select! {
                        biased;
                        _ = down_cancel.cancelled() => return Ok::<(), BridgeError>(()),
                        changed = downlink_tun_rx.changed() => {
                            if changed.is_err() {
                                return Ok(());
                            }
                            current_fd = downlink_tun_rx.borrow().clone();
                            continue;
                        }
                        res = down_conn.receive() => match res {
                            Ok(pkt) => pkt,
                            Err(err) => return Err(BridgeError::from(err)),
                        },
                    };
                    down_batch.push(first_packet);
                    // Greedily drain up to 31 more already-queued inbound packets so one
                    // `fd.writable()` readiness writes an entire burst without per-packet
                    // epoll / Tokio task scheduling overhead.
                    let mut deferred_err: Option<ClientError> = None;
                    while down_batch.len() < DOWNLINK_BATCH_MAX {
                        match down_conn.try_receive() {
                            Some(Ok(pkt)) => down_batch.push(pkt),
                            Some(Err(err)) => {
                                deferred_err = Some(err);
                                break;
                            }
                            None => break,
                        }
                    }
                    if !matcher.is_empty() {
                        if let Some(dns_ip) = trusted_dns {
                            let now = Instant::now();
                            let mut changed = false;
                            for pkt in &down_batch {
                                if let Some((_domain, resolved)) =
                                    porta_client::domain_router::extract_dns_bypass_ips(
                                        pkt,
                                        dns_ip,
                                        &matcher,
                                    )
                                {
                                    if !cache.record(&resolved, &protected_ips, now).is_empty() {
                                        changed = true;
                                    }
                                }
                            }
                            if changed || now.duration_since(last_prune) >= Duration::from_secs(5) {
                                last_prune = now;
                                let mut next: Vec<String> = cache
                                    .active_prefixes(now)
                                    .into_iter()
                                    .map(|p| p.to_string())
                                    .collect();
                                next.sort();
                                if next != last_snapshot {
                                    last_snapshot = next.clone();
                                    if let Ok(mut st) = dynamic_domains.lock() {
                                        st.snapshot = next;
                                        st.version = st.version.saturating_add(1);
                                    }
                                }
                            }
                        }
                    }
                    if downlink_tun_rx.has_changed().unwrap_or(false) {
                        current_fd = downlink_tun_rx.borrow_and_update().clone();
                    }
                    let mut idx = 0usize;
                    while idx < down_batch.len() {
                        let Some(fd) = current_fd.as_ref() else {
                            return Ok(());
                        };
                        let write_res = tokio::select! {
                            biased;
                            _ = down_cancel.cancelled() => return Ok(()),
                            changed = downlink_tun_rx.changed() => {
                                if changed.is_err() {
                                    return Ok(());
                                }
                                current_fd = downlink_tun_rx.borrow().clone();
                                continue;
                            }
                            ready = fd.writable() => {
                                let mut guard = match ready {
                                    Ok(g) => g,
                                    Err(err) => {
                                        if downlink_tun_rx.has_changed().unwrap_or(false) {
                                            current_fd = downlink_tun_rx.borrow_and_update().clone();
                                            continue;
                                        }
                                        return Err(BridgeError::Message(format!(
                                            "retryable: TUN writable failed: {err}"
                                        )));
                                    }
                                };
                                let mut batch_bytes = 0u64;
                                let mut fatal_err: Option<io::Error> = None;
                                while idx < down_batch.len() {
                                    let pkt = &down_batch[idx];
                                    match guard.try_io(|inner| {
                                        let res = unsafe {
                                            libc::write(
                                                inner.get_ref().as_raw_fd(),
                                                pkt.as_ptr().cast::<libc::c_void>(),
                                                pkt.len(),
                                            )
                                        };
                                        if res < 0 {
                                            Err(io::Error::last_os_error())
                                        } else {
                                            Ok(res as usize)
                                        }
                                    }) {
                                        Ok(Ok(_)) => {
                                            batch_bytes += pkt.len() as u64;
                                            idx += 1;
                                        }
                                        Ok(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                                        Ok(Err(err)) => {
                                            fatal_err = Some(err);
                                            break;
                                        }
                                        // WouldBlock (EAGAIN): epoll readiness cleared; re-await writable.
                                        Err(_) => break,
                                    }
                                }
                                if batch_bytes > 0 {
                                    bytes_downloaded.fetch_add(batch_bytes, Ordering::Relaxed);
                                }
                                fatal_err
                            }
                        };
                        if let Some(err) = write_res {
                            if downlink_tun_rx.has_changed().unwrap_or(false) {
                                current_fd = downlink_tun_rx.borrow_and_update().clone();
                                continue;
                            }
                            return Err(BridgeError::Message(format!(
                                "retryable: VPN packet write failed: {err}"
                            )));
                        }
                    }
                    if let Some(err) = deferred_err {
                        return Err(BridgeError::from(err));
                    }
                }
            });

            let result = tokio::select! {
                res = uplink => res.unwrap_or_else(|e| Err(BridgeError::Message(format!("retryable: uplink task failed: {e}")))),
                res = downlink => res.unwrap_or_else(|e| Err(BridgeError::Message(format!("retryable: downlink task failed: {e}")))),
            };
            cancellation.cancel();
            if let Ok(mut tx_slot) = session.tun_fd_tx.lock() {
                if let Some(tx) = tx_slot.take() {
                    let _ = tx.send(None);
                }
            }
            result
        })
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Hot-swaps the native Android TUN descriptor (e.g., after dynamic wildcard
/// domain routes update `VpnService.Builder.establish()`) without dropping the
/// active tunnel session.
#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeSessionUpdateTunFd(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
    tun_fd: jint,
) {
    env.with_env(|_env| -> Result<(), BridgeError> {
        let session = get_session(id)?;
        let _enter = runtime()?.enter();
        let next_fd = dup_nonblocking_tun(tun_fd)?;
        if let Some(tx) = lock(&session.tun_fd_tx)?.as_ref() {
            let _ = tx.send(Some(next_fd));
        }
        Ok(())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeSessionSetFailClosed(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
    enabled: jboolean,
) {
    env.with_env(|_env| -> Result<(), BridgeError> {
        if let Ok(session) = get_session(id) {
            session.fail_closed.store(enabled, Ordering::Release);
        }
        Ok(())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Returns cumulative native TUN byte counters formatted as `uploaded|downloaded`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeSessionStats(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
) -> jstring {
    env.with_env(|env| -> Result<jstring, BridgeError> {
        let session = get_session(id)?;
        let up = session.bytes_uploaded.load(Ordering::Relaxed);
        let down = session.bytes_downloaded.load(Ordering::Relaxed);
        Ok(JString::from_str(env, format!("{up}|{down}"))?.into_raw())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Toggles adaptive mobile power-saving keepalive mode (screen-off / Android Doze).
#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeSessionSetPowerSave(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
    enabled: jboolean,
) {
    env.with_env(|_env| -> Result<(), BridgeError> {
        if let Ok(session) = get_session(id) {
            session.connection.set_power_save(enabled);
        }
        Ok(())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Attempts live QUIC connection migration onto a new validated physical network
/// prepared by `protector` (`VpnService.protect` + `newNetwork.bindSocket`).
#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeSessionMigrateNetwork(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
    protector: JObject<'_>,
) -> jboolean {
    env.with_env(|env| -> Result<jboolean, BridgeError> {
        let session = get_session(id)?;
        let socket_protector: Arc<dyn SocketProtector> = Arc::new(AndroidSocketProtector {
            vm: Arc::new(env.get_java_vm()?),
            protector: env.new_global_ref(protector)?,
        });
        let migrated = runtime()?
            .block_on(session.connection.migrate_network(Some(&socket_protector)))
            .is_ok();
        Ok(if migrated { JNI_TRUE } else { JNI_FALSE })
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

/// Returns updated dynamically learned wildcard-domain bypass CIDRs as
/// `<version>|<cidr1>,<cidr2>...`, or an empty string if unchanged since `last_version`.
#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeSessionDynamicExcludes(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
    last_version: jlong,
) -> jstring {
    env.with_env(|env| -> Result<jstring, BridgeError> {
        let session = get_session(id)?;
        let state = lock(&session.dynamic_domains)?;
        let encoded = if state.version as i64 == last_version {
            String::new()
        } else {
            format!("{}|{}", state.version, state.snapshot.join(","))
        };
        Ok(JString::from_str(env, encoded)?.into_raw())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_portamobile_Portamobile_nativeCloseSession(
    mut env: EnvUnowned<'_>,
    _class: JClass<'_>,
    id: jlong,
) {
    env.with_env(|_env| -> Result<(), BridgeError> {
        if let Some(session) = lock(&handles().sessions)?.remove(&id) {
            // Cancel synchronously so active send/receive calls unblock immediately,
            // then drain QUIC/HTTP2 off the Android main/lifecycle thread to avoid ANRs.
            session.cancellation.cancel();
            runtime()?.spawn(async move {
                session.connection.close().await;
            });
        }
        Ok(())
    })
    .resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_evasion_and_ech_parsers_handle_presets_json_and_errors() {
        let auto = parse_evasion_settings(Some("auto"), Some("require")).unwrap();
        assert_eq!(auto.tls_ech, porta_wire::evasion::TlsEchMode::Require);
        let json = serde_json::to_string(&auto).unwrap();
        let preserved = parse_evasion_settings(Some(&json), Some("off")).unwrap();
        assert_eq!(preserved, auto);

        let cfg = parse_evasion_settings(Some("aggressive"), Some("auto")).unwrap();
        assert_eq!(cfg.preset_label(), "aggressive");
        assert_eq!(cfg.tls_ech, porta_wire::evasion::TlsEchMode::Auto);

        let as_json = serde_json::to_string(&cfg).unwrap();
        let roundtrip = parse_evasion_settings(Some(&as_json), None).unwrap();
        assert_eq!(roundtrip, cfg);

        assert!(parse_evasion_settings(Some("unknown"), None).is_err());
        assert!(parse_evasion_settings(None, Some("unknown")).is_err());

        assert_eq!(parse_ech_config(None).unwrap(), None);
        assert_eq!(parse_ech_config(Some("  ")).unwrap(), None);
        assert_eq!(
            parse_ech_config(Some("AAT+DQAA")).unwrap(),
            Some(vec![0x00, 0x04, 0xfe, 0x0d, 0x00, 0x00])
        );
        assert!(parse_ech_config(Some("not-valid-base64!!!")).is_err());
    }

    #[test]
    fn bridge_error_preserves_intercepted_prefix_for_android_failover() {
        let intercepted =
            ClientError::Intercepted("captive portal certificate mismatch".to_owned());
        let bridged = BridgeError::from(intercepted);
        assert!(
            bridged.to_string().starts_with("intercepted: "),
            "expected intercepted prefix, got: {bridged}"
        );
    }
}
