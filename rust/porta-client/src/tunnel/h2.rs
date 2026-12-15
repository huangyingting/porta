use std::collections::HashMap;
use std::future::poll_fn;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use bytes::{Buf, Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Version};
use ipnet::Ipv4Net;
use porta_wire::frame;
use porta_wire::ip::{FlowKey, PacketClass, PacketMetadata};
use rand::Rng as _;
use rustls::pki_types::ServerName;
#[cfg(unix)]
use std::os::fd::AsRawFd as _;
#[cfg(windows)]
use std::os::windows::io::AsRawSocket as _;
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{mpsc, Notify};
use tokio::time::{sleep, timeout, Instant};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;
use tokio_util::task::{AbortOnDropHandle, TaskTracker};
use url::Url;

use crate::fingerprint::Browser;

use super::h2_queue::{EnqueueError, UploadQueue};
use super::{
    valid_unicast, CancellationGuard, ClientConfig, ClientError, Connection, ConnectionInner,
    DeliveryMode, FailureSignal, Inbound, Lease, Outbound, Transport, TUNNEL_PATH,
};

// Mobile platforms use 3 lanes (1 dedicated control/DNS lane + 2 data lanes)
// to preserve multi-lane anti-HoL isolation while reducing TLS handshakes,
// iOS 50 MiB extension RSS, and cellular radio wakeups; desktops keep 4 lanes.
#[cfg(any(target_os = "android", target_os = "ios"))]
const LANE_COUNT: usize = 3;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const LANE_COUNT: usize = 4;
const UPLOAD_BATCH_PACKETS: usize = 16;
const UPLOAD_BATCH_BYTES: usize = 16 << 10;
const DOWNSTREAM_PACKETS: usize = 64;
const CONTROL_BURST: usize = 4;
const FLOW_LIMIT: usize = 4096;
const NO_FLOW_INDEX: u16 = u16::MAX;
const _: () = assert!(FLOW_LIMIT < NO_FLOW_INDEX as usize);
const RETRY_INITIAL: Duration = Duration::from_millis(100);
const RETRY_MAXIMUM: Duration = Duration::from_secs(2);
const LANE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(35);
const LANE_POWER_SAVE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(110);
const LANE_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
const STARTUP_CHAFF_BATCHES: usize = 16;
const SMALL_BATCH_THRESHOLD: usize = 600;
static ZERO_FRAME_CHAFF: [u8; 512] = [0_u8; 512];

/// Returns `1..=max_frames` coalesced zero-length frame headers (`[0, 0]`,
/// skipped by Porta v2 decoders) with zero heap allocation.
pub fn random_h2_chaff(max_frames: usize) -> Bytes {
    random_h2_chaff_range(1, max_frames)
}

fn random_h2_chaff_range(min_frames: usize, max_frames: usize) -> Bytes {
    let cap = ZERO_FRAME_CHAFF.len() / 2;
    let low = min_frames.clamp(1, cap);
    let high = max_frames.clamp(low, cap);
    let mut seed = [0_u8; 2];
    rand::rng().fill_bytes(&mut seed);
    let span = high - low + 1;
    let count = low + (usize::from(u16::from_le_bytes(seed)) % span);
    Bytes::from_static(&ZERO_FRAME_CHAFF[..count * 2])
}

#[derive(Clone, Copy)]
struct FlowEntry {
    flow: FlowKey,
    previous: u16,
    next: u16,
    lane: u8,
}

struct FlowTable {
    assignments: HashMap<FlowKey, u16>,
    entries: Vec<FlowEntry>,
    free: Vec<u16>,
    oldest: u16,
    newest: u16,
}

impl Default for FlowTable {
    fn default() -> Self {
        Self {
            assignments: HashMap::new(),
            entries: Vec::new(),
            free: Vec::new(),
            oldest: NO_FLOW_INDEX,
            newest: NO_FLOW_INDEX,
        }
    }
}

impl FlowTable {
    fn assignment(&self, flow: &FlowKey) -> Option<(u16, usize)> {
        let index = *self.assignments.get(flow)?;
        Some((index, usize::from(self.entries[usize::from(index)].lane)))
    }

    fn assign(&mut self, flow: FlowKey, lane: usize) {
        if let Some(index) = self.assignments.get(&flow).copied() {
            self.entries[usize::from(index)].lane = lane as u8;
            self.touch(index);
            return;
        }
        if self.assignments.len() >= FLOW_LIMIT {
            self.evict_oldest();
        }
        let entry = FlowEntry {
            flow,
            previous: NO_FLOW_INDEX,
            next: NO_FLOW_INDEX,
            lane: lane as u8,
        };
        let index = if let Some(index) = self.free.pop() {
            self.entries[usize::from(index)] = entry;
            index
        } else {
            let index = u16::try_from(self.entries.len()).expect("flow table index fits in u16");
            self.entries.push(entry);
            index
        };
        self.assignments.insert(flow, index);
        self.link_newest(index);
    }

    fn remove(&mut self, flow: &FlowKey) {
        if let Some(index) = self.assignments.remove(flow) {
            self.unlink(index);
            self.free.push(index);
        }
    }

    fn touch(&mut self, index: u16) {
        if index != self.newest {
            self.unlink(index);
            self.link_newest(index);
        }
    }

    fn evict_oldest(&mut self) {
        debug_assert_ne!(self.oldest, NO_FLOW_INDEX);
        let index = self.oldest;
        let flow = self.entries[usize::from(index)].flow;
        let removed = self.assignments.remove(&flow);
        debug_assert_eq!(removed, Some(index));
        self.unlink(index);
        self.free.push(index);
    }

    fn unlink(&mut self, index: u16) {
        let entry = self.entries[usize::from(index)];
        if entry.previous == NO_FLOW_INDEX {
            self.oldest = entry.next;
        } else {
            self.entries[usize::from(entry.previous)].next = entry.next;
        }
        if entry.next == NO_FLOW_INDEX {
            self.newest = entry.previous;
        } else {
            self.entries[usize::from(entry.next)].previous = entry.previous;
        }
    }

    fn link_newest(&mut self, index: u16) {
        let previous = self.newest;
        let entry = &mut self.entries[usize::from(index)];
        entry.previous = previous;
        entry.next = NO_FLOW_INDEX;
        if previous == NO_FLOW_INDEX {
            self.oldest = index;
        } else {
            self.entries[usize::from(previous)].next = index;
        }
        self.newest = index;
    }
}

struct Lane {
    index: usize,
    upload: Arc<UploadQueue>,
    downstream: mpsc::Sender<Bytes>,
    active: AtomicBool,
    remote_address: Mutex<Option<SocketAddr>>,
}

struct Group {
    config: ClientConfig,
    endpoint: Url,
    session: String,
    /// Backend IP pinned by the first lane so round-robin DNS never splits
    /// lanes across different gateway instances with mismatched leases.
    pinned_address: Mutex<Option<SocketAddr>>,
    /// Serializes initial unpinned DNS+TLS resolution so sibling lanes wait
    /// for the first lane to pin one backend IP rather than racing round-robin DNS.
    pin_lock: tokio::sync::Mutex<()>,
    lanes: [Arc<Lane>; LANE_COUNT],
    lease: Mutex<Option<Lease>>,
    /// Account status from the most recently established lane.
    account: Arc<Mutex<super::AccountStatus>>,
    /// Routing from the first lane that established the group.
    routing: Mutex<Option<super::Routing>>,
    flows: Mutex<FlowTable>,
    established: AtomicBool,
    failure: Arc<FailureSignal>,
    power_save: Arc<super::PowerSaveState>,
    cancellation: CancellationToken,
    state_changed: Notify,
    download_ready: Notify,
    inbound: mpsc::Sender<Inbound>,
}

struct LaneConnection {
    sender: ::h2::SendStream<Bytes>,
    receiver: ::h2::RecvStream,
    driver: AbortOnDropHandle<Result<(), ::h2::Error>>,
    remote_address: SocketAddr,
    lease: Lease,
    account: super::AccountStatus,
    routing: super::Routing,
}

pub(super) async fn connect(config: ClientConfig) -> Result<Connection, ClientError> {
    let origin = parse_origin(&config.url)?;
    let endpoint = origin
        .join(TUNNEL_PATH)
        .map_err(|error| ClientError::permanent(error.to_string()))?;
    let session = new_session_id()?;
    let cancellation = config.cancellation.child_token();
    let mut setup_guard = CancellationGuard::new(cancellation.clone());
    let tasks = TaskTracker::new();
    let chan_cap = super::MemoryProfile::current().channel_capacity;
    let (inbound_tx, inbound_rx) = mpsc::channel(chan_cap);
    let (outbound_tx, outbound_rx) = mpsc::channel(chan_cap);
    let failure = Arc::new(FailureSignal::default());
    let power_save = Arc::new(super::PowerSaveState::default());

    let mut receivers = Vec::with_capacity(LANE_COUNT);
    let lanes = std::array::from_fn(|index| {
        let (downstream, receiver) = mpsc::channel(DOWNSTREAM_PACKETS);
        receivers.push(receiver);
        let upload = Arc::new(UploadQueue::new());
        upload.deactivate_and_clear();
        Arc::new(Lane {
            index,
            upload,
            downstream,
            active: AtomicBool::new(false),
            remote_address: Mutex::new(None),
        })
    });
    let initial_pinned = config.dial_address;
    let group = Arc::new(Group {
        config,
        endpoint,
        session,
        pinned_address: Mutex::new(initial_pinned),
        pin_lock: tokio::sync::Mutex::new(()),
        lanes,
        lease: Mutex::new(None),
        account: Arc::default(),
        routing: Mutex::new(None),
        flows: Mutex::new(FlowTable::default()),
        established: AtomicBool::new(false),
        failure: failure.clone(),
        power_save: power_save.clone(),
        cancellation: cancellation.clone(),
        state_changed: Notify::new(),
        download_ready: Notify::new(),
        inbound: inbound_tx,
    });

    for lane in &group.lanes {
        tasks.spawn(run_lane(group.clone(), lane.clone()));
    }
    if let Err(error) = wait_for_startup(&group).await {
        shutdown_failed_setup(&group, &tasks).await;
        return Err(error);
    }
    group.established.store(true, Ordering::Release);

    let lease = group
        .lease
        .lock()
        .expect("HTTP/2 lease lock poisoned")
        .expect("required lane capacity established a lease");
    let remote_address = group.lanes[0]
        .remote_address
        .lock()
        .expect("HTTP/2 lane address lock poisoned")
        .expect("control lane has a remote address");

    let account = group.account.clone();
    let routing = group
        .routing
        .lock()
        .expect("HTTP/2 routing lock poisoned")
        .clone()
        .unwrap_or_default();
    tasks.spawn(dispatch_outbound(group.clone(), outbound_rx));
    tasks.spawn(merge_downstream(group.clone(), receivers));
    tasks.spawn(monitor_capacity(group));

    setup_guard.disarm();
    Ok(Connection {
        lease,
        account,
        routing,
        remote_address,
        transport: Transport::Http2,
        delivery_mode: DeliveryMode::Framed,
        mtu_automatic: false,
        mtu_ceiling: None,
        peers: None,
        inner: Arc::new(ConnectionInner {
            outbound: outbound_tx,
            inbound: tokio::sync::Mutex::new(inbound_rx),
            failure,
            cancellation,
            tasks,
            closed: AtomicBool::new(false),
            power_save,
            quic_migration: None,
        }),
    })
}

fn parse_origin(value: &str) -> Result<Url, ClientError> {
    let url = Url::parse(value).map_err(|error| ClientError::permanent(error.to_string()))?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(ClientError::permanent(
            "gateway URL must be an HTTPS origin",
        ));
    }
    Ok(url)
}

fn new_session_id() -> Result<String, ClientError> {
    let mut random = [0_u8; 18];
    rand::rng().fill_bytes(&mut random);
    let session = URL_SAFE_NO_PAD.encode(random);
    if session.len() < 16 {
        return Err(ClientError::permanent(
            "generated HTTP/2 lane session is too short",
        ));
    }
    Ok(session)
}

async fn wait_for_startup(group: &Group) -> Result<(), ClientError> {
    timeout(group.config.timeout, async {
        loop {
            if group.required_capacity() {
                return Ok(());
            }
            if let Some(error) = group.failure() {
                return Err(error);
            }
            let changed = group.state_changed.notified();
            if group.required_capacity() {
                return Ok(());
            }
            tokio::select! {
                _ = group.cancellation.cancelled() => {
                    return Err(group.failure().unwrap_or(ClientError::Closed));
                }
                _ = changed => {}
            }
        }
    })
    .await
    .map_err(|_| ClientError::unavailable("establish HTTP/2 lane capacity timed out"))?
}

async fn shutdown_failed_setup(group: &Group, tasks: &TaskTracker) {
    group.cancellation.cancel();
    for lane in &group.lanes {
        lane.upload.close();
    }
    tasks.close();
    let _ = timeout(Duration::from_secs(1), tasks.wait()).await;
}

async fn run_lane(group: Arc<Group>, lane: Arc<Lane>) {
    let mut backoff = RETRY_INITIAL;
    loop {
        if group.cancellation.is_cancelled() {
            return;
        }
        let connection = tokio::select! {
            _ = group.cancellation.cancelled() => return,
            result = timeout(group.config.timeout, establish_lane(&group, lane.index)) => {
                match result {
                    Ok(result) => result,
                    Err(_) => Err(ClientError::unavailable(format!(
                        "open HTTP/2 lane {} timed out",
                        lane.index
                    ))),
                }
            }
        };
        let connection = match connection {
            Ok(connection) => connection,
            Err(error) => {
                // A refusal or deterministic HTTP/2 proxy rejection before the
                // group is up means WebSocket fallback or another gateway
                // should be tried immediately rather than after setup timeout.
                let fast_setup_abort = !group.established.load(Ordering::Acquire)
                    && (matches!(error, ClientError::Refused(_))
                        || is_deterministic_h2_unsupported(&error));
                if error.is_permanent() || fast_setup_abort {
                    group.fail(error);
                    return;
                }
                if !wait_retry(&group.cancellation, backoff).await {
                    return;
                }
                backoff = (backoff * 2).min(RETRY_MAXIMUM);
                continue;
            }
        };
        let lease = connection.lease;
        *group.account.lock().expect("HTTP/2 account lock poisoned") = connection.account;
        let routing_changed = {
            let mut routing = group.routing.lock().expect("HTTP/2 routing lock poisoned");
            routing.get_or_insert_with(|| connection.routing.clone()) != &connection.routing
        };
        if routing_changed {
            // The gateway changed this device's routes or subnets, as after an
            // administrator update; reconnecting reconfigures the network.
            close_lane(connection).await;
            group.fail(ClientError::retryable("gateway routing changed"));
            return;
        }
        if let Err(error) = group.accept_lease(lease) {
            close_lane(connection).await;
            group.fail(error);
            return;
        }

        backoff = RETRY_INITIAL;
        group.activate(&lane, connection.remote_address);
        let error = run_connected_lane(&group, &lane, connection).await;
        group.deactivate(&lane);
        if group.cancellation.is_cancelled() {
            return;
        }
        if error.is_permanent() {
            group.fail(error);
            return;
        }
        if !wait_retry(&group.cancellation, backoff).await {
            return;
        }
        backoff = (backoff * 2).min(RETRY_MAXIMUM);
    }
}

async fn establish_lane(group: &Group, index: usize) -> Result<LaneConnection, ClientError> {
    let host = group
        .endpoint
        .host_str()
        .ok_or_else(|| ClientError::permanent("gateway URL has no hostname"))?
        .trim_matches(['[', ']']);
    let port = group
        .endpoint
        .port_or_known_default()
        .ok_or_else(|| ClientError::permanent("gateway URL has no port"))?;
    let mut pin_guard = None;
    let already_pinned = *group
        .pinned_address
        .lock()
        .expect("HTTP/2 pin lock poisoned");
    let dial_target = if let Some(addr) = group.config.dial_address {
        Some(addr)
    } else if let Some(addr) = already_pinned {
        Some(addr)
    } else {
        let guard = tokio::select! {
            biased;
            _ = group.cancellation.cancelled() => return Err(ClientError::Closed),
            guard = group.pin_lock.lock() => guard,
        };
        let pinned = *group
            .pinned_address
            .lock()
            .expect("HTTP/2 pin lock poisoned");
        if pinned.is_some() {
            drop(guard);
        } else {
            pin_guard = Some(guard);
        }
        pinned
    };
    let (stream, remote_address) = dial_and_handshake_tls(
        host,
        port,
        dial_target,
        &group.config.doh_urls,
        &group.config.tls,
        group.config.browser,
        false,
        group.config.tls_sni.as_deref(),
        group.config.evasion,
        group.config.ech_config.as_deref(),
        group.config.socket_protector.as_ref(),
        &group.cancellation,
    )
    .await?;
    {
        let mut pinned = group
            .pinned_address
            .lock()
            .expect("HTTP/2 pin lock poisoned");
        if pinned.is_none() {
            *pinned = Some(remote_address);
        }
    }
    drop(pin_guard);
    if stream.get_ref().1.alpn_protocol() != Some(b"h2") {
        return Err(ClientError::unavailable("gateway did not negotiate HTTP/2"));
    }

    let memory = super::MemoryProfile::current();
    let mut h2_builder = group.config.browser.h2_client();
    if cfg!(target_os = "ios") {
        h2_builder
            .initial_window_size(memory.h2_stream_window)
            .initial_connection_window_size(memory.h2_conn_window);
    }
    let (requests, connection) = h2_builder
        .handshake(stream)
        .await
        .map_err(classify_h2_startup)?;
    let driver = AbortOnDropHandle::new(tokio::spawn(connection));
    let established = async {
        let mut requests = requests.ready().await.map_err(classify_h2_startup)?;
        let request = lane_request(group, index)?;
        let (response, mut sender) = requests
            .send_request(request, false)
            .map_err(classify_h2_startup)?;
        send_h2_data(
            &mut sender,
            Bytes::from_static(&[0, 0]),
            &group.cancellation,
        )
        .await?;
        let response = response.await.map_err(classify_h2_startup)?;
        validate_response(&response, &group.session, index)?;
        let lease = lease_from_headers(response.headers())?;
        let account = super::parse_account_status(response.headers());
        let routing = super::parse_routing(response.headers())?;
        Ok((sender, response.into_body(), lease, account, routing))
    }
    .await;
    let (sender, receiver, lease, account, routing) = match established {
        Ok(established) => established,
        Err(error) => {
            driver.abort();
            let _ = driver.await;
            return Err(error);
        }
    };

    Ok(LaneConnection {
        sender,
        receiver,
        driver,
        remote_address,
        lease,
        account,
        routing,
    })
}

fn lane_request(group: &Group, index: usize) -> Result<Request<()>, ClientError> {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri(group.endpoint.as_str())
        .header(http::header::CONTENT_TYPE, frame::CONTENT_TYPE)
        .header(
            http::header::AUTHORIZATION,
            format!("Bearer {}", group.config.token),
        )
        .header(frame::HEADER_VERSION, frame::VERSION)
        .header(super::HEADER_CLIENT_VERSION, crate::VERSION.trim_ascii())
        .header("X-Porta-Lane-Session", &group.session)
        .header("X-Porta-Lane", index)
        .header("X-Porta-Lanes", LANE_COUNT)
        .body(())
        .map_err(ClientError::permanent)?;
    let proof = group
        .config
        .proof
        .proof(Method::POST.as_str(), TUNNEL_PATH)?;
    insert_proof(request.headers_mut(), proof)?;
    group.config.browser.h2_headers(&mut request);
    Ok(request)
}

pub(super) fn insert_proof(
    headers: &mut HeaderMap,
    proof: porta_wire::device_auth::Proof,
) -> Result<(), ClientError> {
    for (name, value) in [
        ("x-porta-client-id", proof.device_id),
        ("x-porta-device-name", proof.name),
        ("x-porta-device-key", proof.public_key),
        ("x-porta-device-time", proof.timestamp),
        ("x-porta-device-nonce", proof.nonce),
        ("x-porta-device-signature", proof.signature),
    ] {
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_str(&value)
                .map_err(|_| ClientError::permanent("device proof contains an invalid header"))?,
        );
    }
    Ok(())
}

/// The most of a response body [`post_signed`] reads.
const MAX_RESPONSE_BODY: usize = 64 << 10;

/// Sends JSON `body` to `path` on the gateway, signed like a tunnel request
/// with the account token and a device proof for `path`, and returns the
/// response body. It dials as the tunnel does: the configured address,
/// socket protector and TLS settings.
pub(super) async fn post_signed(
    config: &ClientConfig,
    path: &str,
    body: Vec<u8>,
) -> Result<Bytes, ClientError> {
    let exchange = async {
        let url = Url::parse(&config.url).map_err(ClientError::permanent)?;
        let host = url
            .host_str()
            .ok_or_else(|| ClientError::permanent("gateway URL has no hostname"))?
            .trim_matches(['[', ']'])
            .to_owned();
        let port = url
            .port_or_known_default()
            .ok_or_else(|| ClientError::permanent("gateway URL has no port"))?;
        let endpoint = url.join(path).map_err(ClientError::permanent)?;
        let prefer_http1 = matches!(config.transport, super::Transport::WebSocket);
        let (stream, _) = dial_and_handshake_tls(
            &host,
            port,
            config.dial_address,
            &config.doh_urls,
            &config.tls,
            config.browser,
            prefer_http1,
            config.tls_sni.as_deref(),
            config.evasion,
            config.ech_config.as_deref(),
            config.socket_protector.as_ref(),
            &config.cancellation,
        )
        .await?;
        let (status, reason, received) = if stream.get_ref().1.alpn_protocol() == Some(b"h2") {
            let (requests, connection) = config
                .browser
                .h2_client()
                .handshake(stream)
                .await
                .map_err(classify_h2_startup)?;
            let _driver = AbortOnDropHandle::new(tokio::spawn(connection));
            let mut requests = requests.ready().await.map_err(classify_h2_startup)?;
            let mut request = Request::builder()
                .method(Method::POST)
                .uri(endpoint.as_str())
                .header(http::header::CONTENT_TYPE, "application/json")
                .header(
                    http::header::AUTHORIZATION,
                    format!("Bearer {}", config.token),
                )
                .header(super::HEADER_CLIENT_VERSION, crate::VERSION.trim_ascii())
                .body(())
                .map_err(ClientError::permanent)?;
            insert_proof(
                request.headers_mut(),
                config.proof.proof(Method::POST.as_str(), path)?,
            )?;
            config.browser.h2_headers(&mut request);
            let (response, mut sender) = requests
                .send_request(request, false)
                .map_err(ClientError::retryable)?;
            sender
                .send_data(Bytes::from(body), true)
                .map_err(ClientError::retryable)?;
            let response = response.await.map_err(ClientError::retryable)?;
            let status = response.status();
            let reason = response
                .headers()
                .get(crate::tunnel::REASON_HEADER)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            let mut stream = response.into_body();
            let mut received = BytesMut::new();
            while let Some(chunk) = stream.data().await {
                let chunk = chunk.map_err(ClientError::retryable)?;
                let _ = stream.flow_control().release_capacity(chunk.len());
                if received.len() + chunk.len() > MAX_RESPONSE_BODY {
                    return Err(ClientError::permanent("the gateway's answer is too large"));
                }
                received.extend_from_slice(&chunk);
            }
            (status, reason, received.freeze())
        } else {
            post_signed_http1(stream, &endpoint, &host, port, path, config, &body).await?
        };
        if status == StatusCode::OK {
            return Ok(received);
        }
        if let Some(denial) = super::account_denial(status, reason.as_deref()) {
            return Err(denial);
        }
        let message = serde_json::from_slice::<serde_json::Value>(&received)
            .ok()
            .and_then(|value| value.get("error")?.as_str().map(str::to_owned))
            .unwrap_or_else(|| format!("the gateway answered {status}"));
        Err(
            if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
                ClientError::retryable(message)
            } else {
                ClientError::permanent(message)
            },
        )
    };
    tokio::select! {
        _ = config.cancellation.cancelled() => Err(ClientError::Closed),
        result = timeout(config.timeout, exchange) => result
            .unwrap_or_else(|_| Err(ClientError::unavailable("the gateway did not answer in time"))),
    }
}

/// HTTP/1.1 fallback for [`post_signed`] when the gateway sits behind a
/// WebSocket-only CDN edge or HTTP/1.1 reverse proxy whose TLS ALPN negotiates
/// `http/1.1` instead of `h2`.
async fn post_signed_http1<S>(
    mut stream: S,
    endpoint: &Url,
    host: &str,
    port: u16,
    proof_path: &str,
    config: &ClientConfig,
    body: &[u8],
) -> Result<(StatusCode, Option<String>, Bytes), ClientError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let auth_value = HeaderValue::from_str(&format!("Bearer {}", config.token))
        .map_err(|_| ClientError::permanent("account token contains an invalid HTTP header"))?;
    let mut proof_headers = HeaderMap::new();
    insert_proof(
        &mut proof_headers,
        config.proof.proof(Method::POST.as_str(), proof_path)?,
    )?;

    let host_bracketed = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let host_header = if port == 443 {
        host_bracketed
    } else {
        format!("{host_bracketed}:{port}")
    };
    let mut target = endpoint.path().to_owned();
    if target.is_empty() {
        target.push('/');
    }
    if let Some(q) = endpoint.query() {
        target.push('?');
        target.push_str(q);
    }

    let mut wire = Vec::with_capacity(512 + body.len());
    wire.extend_from_slice(
        format!(
            "POST {target} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAuthorization: {}\r\n{}: {}\r\n",
            config.browser.user_agent(),
            body.len(),
            auth_value.to_str().unwrap_or_default(),
            super::HEADER_CLIENT_VERSION,
            crate::VERSION.trim_ascii(),
        )
        .as_bytes(),
    );
    for (name, value) in &proof_headers {
        if let Ok(val_str) = value.to_str() {
            wire.extend_from_slice(name.as_str().as_bytes());
            wire.extend_from_slice(b": ");
            wire.extend_from_slice(val_str.as_bytes());
            wire.extend_from_slice(b"\r\n");
        }
    }
    wire.extend_from_slice(b"Connection: close\r\n\r\n");
    wire.extend_from_slice(body);

    stream
        .write_all(&wire)
        .await
        .map_err(ClientError::retryable)?;
    stream.flush().await.map_err(ClientError::retryable)?;

    const MAX_HTTP1_HEADER_BYTES: usize = 16 << 10;
    let mut raw = Vec::with_capacity(4096);
    let mut scratch = [0_u8; 4096];
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() > MAX_HTTP1_HEADER_BYTES {
            return Err(ClientError::permanent(
                "the gateway returned oversized HTTP/1.1 headers",
            ));
        }
        let n = stream
            .read(&mut scratch)
            .await
            .map_err(ClientError::retryable)?;
        if n == 0 {
            return Err(ClientError::retryable(
                "the gateway closed the HTTP/1.1 connection before responding",
            ));
        }
        raw.extend_from_slice(&scratch[..n]);
    };

    let header_text = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| ClientError::permanent("the gateway returned non-UTF-8 HTTP/1.1 headers"))?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| ClientError::permanent("missing HTTP/1.1 status line"))?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .and_then(|code| StatusCode::from_u16(code).ok())
        .ok_or_else(|| ClientError::permanent("invalid HTTP/1.1 status line"))?;

    let mut reason = None;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let name_lc = name.trim().to_ascii_lowercase();
        let val_trimmed = val.trim();
        if name_lc == crate::tunnel::REASON_HEADER {
            reason = Some(val_trimmed.to_owned());
        } else if name_lc == "content-length" {
            content_length = val_trimmed.parse::<usize>().ok();
        } else if name_lc == "transfer-encoding"
            && val_trimmed
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("chunked"))
        {
            chunked = true;
        }
    }

    if let Some(len) = content_length {
        if len > MAX_RESPONSE_BODY {
            return Err(ClientError::permanent("the gateway's answer is too large"));
        }
    }

    let mut remainder = raw.split_off(header_end + 4);
    let body_bytes = if chunked {
        loop {
            match try_decode_http1_chunked(&remainder)? {
                Some(decoded) => break Bytes::from(decoded),
                None => {
                    if remainder.len() > MAX_RESPONSE_BODY + 4096 {
                        return Err(ClientError::permanent("the gateway's answer is too large"));
                    }
                    let n = stream
                        .read(&mut scratch)
                        .await
                        .map_err(ClientError::retryable)?;
                    if n == 0 {
                        return Err(ClientError::retryable(
                            "truncated HTTP/1.1 chunked response from gateway",
                        ));
                    }
                    remainder.extend_from_slice(&scratch[..n]);
                }
            }
        }
    } else if let Some(expected) = content_length {
        while remainder.len() < expected {
            let n = stream
                .read(&mut scratch)
                .await
                .map_err(ClientError::retryable)?;
            if n == 0 {
                return Err(ClientError::retryable(
                    "truncated HTTP/1.1 response body from gateway",
                ));
            }
            if remainder.len() + n > MAX_RESPONSE_BODY {
                return Err(ClientError::permanent("the gateway's answer is too large"));
            }
            remainder.extend_from_slice(&scratch[..n]);
        }
        remainder.truncate(expected);
        Bytes::from(remainder)
    } else {
        loop {
            let n = stream
                .read(&mut scratch)
                .await
                .map_err(ClientError::retryable)?;
            if n == 0 {
                break;
            }
            if remainder.len() + n > MAX_RESPONSE_BODY {
                return Err(ClientError::permanent("the gateway's answer is too large"));
            }
            remainder.extend_from_slice(&scratch[..n]);
        }
        Bytes::from(remainder)
    };

    Ok((status_code, reason, body_bytes))
}

fn try_decode_http1_chunked(buf: &[u8]) -> Result<Option<Vec<u8>>, ClientError> {
    let mut pos = 0usize;
    let mut out = Vec::new();
    loop {
        let Some(rel_end) = buf[pos..].windows(2).position(|w| w == b"\r\n") else {
            return Ok(None);
        };
        let line = std::str::from_utf8(&buf[pos..pos + rel_end])
            .map_err(|_| ClientError::permanent("invalid HTTP/1.1 chunk header"))?;
        let hex_part = line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| ClientError::permanent("invalid HTTP/1.1 chunk size"))?;
        pos += rel_end + 2;
        if size == 0 {
            if buf.len() < pos + 2 {
                return Ok(None);
            }
            return Ok(Some(out));
        }
        if out.len().saturating_add(size) > MAX_RESPONSE_BODY {
            return Err(ClientError::permanent("the gateway's answer is too large"));
        }
        if buf.len() < pos + size + 2 {
            return Ok(None);
        }
        if &buf[pos + size..pos + size + 2] != b"\r\n" {
            return Err(ClientError::permanent("corrupt HTTP/1.1 chunk terminator"));
        }
        out.extend_from_slice(&buf[pos..pos + size]);
        pos += size + 2;
    }
}

pub(super) async fn dial_tcp(
    host: &str,
    port: u16,
    pinned: Option<SocketAddr>,
    doh_urls: &[Url],
    browser: Browser,
    protector: Option<&Arc<dyn super::SocketProtector>>,
    cancellation: &CancellationToken,
) -> Result<(TcpStream, SocketAddr), ClientError> {
    let addresses = if let Some(address) = pinned {
        vec![address]
    } else {
        crate::doh::resolve_host_resilient_with_protector(
            doh_urls,
            host,
            port,
            None,
            browser,
            protector,
            cancellation,
        )
        .await?
    };
    if addresses.is_empty() {
        return Err(ClientError::unavailable(
            "gateway hostname resolved to no addresses",
        ));
    }
    crate::doh::connect_tcp_with_nat64_fallback(&addresses, protector, cancellation).await
}

/// Dials TCP (with DoH / NAT64 fallback) and completes a browser-impersonated
/// TLS handshake, optionally wrapping the socket in [`crate::evasion::TlsFragmentStream`]
/// for Tier 1 record-layer fragmentation.
///
/// When `evasion.tls_fragment == TlsFragmentMode::Auto` and `remote_address`
/// has not yet been escalated, the initial handshake is attempted cleanly (no
/// fragmentation, zero fingerprint impact) under
/// [`crate::evasion::ADAPTIVE_CLEAN_HANDSHAKE_TIMEOUT`]. Only if that clean
/// handshake fails with a DPI-indicative error (TCP RST, unexpected EOF,
/// broken pipe, or timeout — never a certificate error or TLS alert) does
/// Porta record a transient escalation for `remote_address` and retry once on
/// a fresh socket with [`porta_wire::evasion::TlsFragmentMode::Header`].
#[allow(clippy::too_many_arguments)]
pub(super) async fn dial_and_handshake_tls(
    host: &str,
    port: u16,
    pinned: Option<SocketAddr>,
    doh_urls: &[Url],
    base_tls: &rustls::ClientConfig,
    browser: Browser,
    http1_only: bool,
    tls_sni: Option<&str>,
    evasion: porta_wire::evasion::EvasionConfig,
    ech_config: Option<&[u8]>,
    protector: Option<&Arc<dyn super::SocketProtector>>,
    cancellation: &CancellationToken,
) -> Result<
    (
        tokio_rustls::client::TlsStream<crate::evasion::TlsFragmentStream<TcpStream>>,
        SocketAddr,
    ),
    ClientError,
> {
    let resolved_ech = super::resolve_ech_config_bytes(
        evasion,
        ech_config,
        host,
        doh_urls,
        None,
        browser,
        protector,
        cancellation,
    )
    .await?;
    let (tcp, remote_address) = dial_tcp(
        host,
        port,
        pinned,
        doh_urls,
        browser,
        protector,
        cancellation,
    )
    .await?;
    let initial_level = crate::failover::tls_evasion_escalation_level(remote_address);
    let ech_active = resolved_ech.is_some();
    let effective = crate::evasion::effective_tls_evasion(evasion, initial_level, ech_active);
    let initial_evasion = porta_wire::evasion::EvasionConfig {
        tls_sni_mode: effective.tls_sni_mode,
        ..evasion
    };
    let (tls_cfg, wire_sni) = super::prepare_tls_and_sni_with_ech(
        base_tls,
        browser,
        false,
        http1_only,
        host,
        tls_sni,
        initial_evasion,
        resolved_ech.as_deref(),
    )?;
    let can_escalate_hex_punycode = evasion.tls_fragment == crate::evasion::TlsFragmentMode::Auto
        && initial_level < 2
        && !ech_active
        && evasion.tls_sni_mode == porta_wire::evasion::TlsSniMode::Normal
        && porta_wire::evasion::encode_hex_punycode_sni(&wire_sni).is_some();
    let hex_punycode_used = effective.tls_sni_mode == porta_wire::evasion::TlsSniMode::HexPunycode
        && porta_wire::evasion::encode_hex_punycode_sni(&wire_sni).is_some();
    let server_name = ServerName::try_from(wire_sni)
        .map_err(|_| ClientError::permanent("gateway hostname is invalid for TLS"))?;
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let build_hex = can_escalate_hex_punycode.then_some(move || {
        let hex_evasion = porta_wire::evasion::EvasionConfig {
            tls_sni_mode: porta_wire::evasion::TlsSniMode::HexPunycode,
            ..evasion
        };
        let (hex_cfg, _) = super::prepare_tls_and_sni_with_ech(
            base_tls,
            browser,
            false,
            http1_only,
            host,
            tls_sni,
            hex_evasion,
            None,
        )?;
        Ok(TlsConnector::from(Arc::new(hex_cfg)))
    });
    let stream = handshake_tls_with_evasion_ladder(
        tcp,
        remote_address,
        &connector,
        server_name,
        evasion.tls_fragment,
        initial_level,
        hex_punycode_used,
        build_hex,
        protector,
        cancellation,
    )
    .await?;
    Ok((stream, remote_address))
}

pub(crate) async fn handshake_tls_with_evasion(
    tcp: TcpStream,
    remote_address: SocketAddr,
    connector: &TlsConnector,
    server_name: ServerName<'static>,
    configured_mode: crate::evasion::TlsFragmentMode,
    protector: Option<&Arc<dyn super::SocketProtector>>,
    cancellation: &CancellationToken,
) -> Result<
    tokio_rustls::client::TlsStream<crate::evasion::TlsFragmentStream<TcpStream>>,
    ClientError,
> {
    let initial_level = crate::failover::tls_evasion_escalation_level(remote_address);
    handshake_tls_with_evasion_ladder(
        tcp,
        remote_address,
        connector,
        server_name,
        configured_mode,
        initial_level,
        false,
        None::<fn() -> Result<TlsConnector, ClientError>>,
        protector,
        cancellation,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handshake_tls_with_evasion_ladder<F>(
    tcp: TcpStream,
    remote_address: SocketAddr,
    connector: &TlsConnector,
    server_name: ServerName<'static>,
    configured_mode: crate::evasion::TlsFragmentMode,
    initial_level: u8,
    hex_punycode_used: bool,
    mut build_hex_punycode: Option<F>,
    protector: Option<&Arc<dyn super::SocketProtector>>,
    cancellation: &CancellationToken,
) -> Result<
    tokio_rustls::client::TlsStream<crate::evasion::TlsFragmentStream<TcpStream>>,
    ClientError,
>
where
    F: FnOnce() -> Result<TlsConnector, ClientError>,
{
    tcp.set_nodelay(true).map_err(ClientError::unavailable)?;
    let mode = crate::evasion::effective_tls_fragment_mode(configured_mode, initial_level > 0);
    if mode != crate::evasion::TlsFragmentMode::Off {
        crate::evasion::record_tls_fragmented_handshake();
    }
    if hex_punycode_used {
        crate::evasion::record_tls_hex_punycode_handshake();
    }
    let wrapped = crate::evasion::TlsFragmentStream::new(tcp, mode);

    let can_escalate_from_initial = configured_mode == crate::evasion::TlsFragmentMode::Auto
        && (initial_level == 0 || (initial_level == 1 && build_hex_punycode.is_some()));

    if !can_escalate_from_initial {
        return tokio::select! {
            _ = cancellation.cancelled() => Err(ClientError::Closed),
            res = connector.connect(server_name, wrapped) => res.map_err(classify_tls_error),
        };
    }

    let first_attempt = tokio::select! {
        _ = cancellation.cancelled() => return Err(ClientError::Closed),
        res = timeout(
            crate::evasion::ADAPTIVE_CLEAN_HANDSHAKE_TIMEOUT,
            connector.connect(server_name.clone(), wrapped),
        ) => res,
    };

    match first_attempt {
        Ok(Ok(stream)) => return Ok(stream),
        Ok(Err(io_err)) if !crate::evasion::is_dpi_indicative_io_error(&io_err) => {
            return Err(classify_tls_error(io_err));
        }
        Ok(Err(_)) | Err(_) => {}
    }

    // If we started at rung 0 (clean), climb to rung 1 (Header fragmentation).
    if initial_level == 0 {
        crate::evasion::record_tls_fragmented_handshake();
        let (retry_tcp, _) =
            crate::doh::connect_tcp_with_nat64_fallback(&[remote_address], protector, cancellation)
                .await?;
        retry_tcp
            .set_nodelay(true)
            .map_err(ClientError::unavailable)?;
        let retry_wrapped = crate::evasion::TlsFragmentStream::new(
            retry_tcp,
            crate::evasion::TlsFragmentMode::Header,
        );
        if build_hex_punycode.is_none() {
            let res = tokio::select! {
                _ = cancellation.cancelled() => return Err(ClientError::Closed),
                res = connector.connect(server_name, retry_wrapped) => res.map_err(classify_tls_error),
            };
            if res.is_ok() {
                crate::failover::record_tls_evasion_escalation_level(remote_address, 1);
            }
            return res;
        }
        let rung1_attempt = tokio::select! {
            _ = cancellation.cancelled() => return Err(ClientError::Closed),
            res = timeout(
                crate::evasion::ADAPTIVE_CLEAN_HANDSHAKE_TIMEOUT,
                connector.connect(server_name.clone(), retry_wrapped),
            ) => res,
        };
        match rung1_attempt {
            Ok(Ok(stream)) => {
                crate::failover::record_tls_evasion_escalation_level(remote_address, 1);
                return Ok(stream);
            }
            Ok(Err(io_err)) if !crate::evasion::is_dpi_indicative_io_error(&io_err) => {
                return Err(classify_tls_error(io_err));
            }
            Ok(Err(_)) | Err(_) => {}
        }
    }

    // Rung 2: Header fragmentation + HexPunycode SNI rewrite (for DPIs that
    // reassemble fragmented TLS ClientHello records and filter plaintext SNI).
    // Only cache level 2 after the handshake succeeds; clear cached escalation
    // on rejection so ordinary CDNs are never locked out.
    let build_hex = build_hex_punycode.take().expect("rung 2 requires builder");
    let hex_connector = build_hex()?;
    crate::evasion::record_tls_fragmented_handshake();
    crate::evasion::record_tls_hex_punycode_handshake();
    let (rung2_tcp, _) =
        crate::doh::connect_tcp_with_nat64_fallback(&[remote_address], protector, cancellation)
            .await?;
    rung2_tcp
        .set_nodelay(true)
        .map_err(ClientError::unavailable)?;
    let rung2_wrapped =
        crate::evasion::TlsFragmentStream::new(rung2_tcp, crate::evasion::TlsFragmentMode::Header);
    let rung2_res = tokio::select! {
        _ = cancellation.cancelled() => Err(ClientError::Closed),
        res = hex_connector.connect(server_name, rung2_wrapped) => res.map_err(classify_tls_error),
    };
    match rung2_res {
        Ok(stream) => {
            crate::failover::record_tls_evasion_escalation_level(remote_address, 2);
            Ok(stream)
        }
        Err(err) => {
            crate::failover::clear_tls_evasion_escalation(remote_address);
            Err(err)
        }
    }
}

/// Completes a TLS handshake with the gateway, verifying its certificate,
/// without opening a tunnel. Supports pinned clean-IP `dial_addresses`,
/// optional TLS `ClientHello` SNI cloaking (`tls_sni`), wire-level TLS
/// evasion (`evasion`), and anti-poisoning encrypted DoH resolution (`doh_urls`).
#[allow(clippy::too_many_arguments)]
pub(super) async fn probe(
    url: &Url,
    tls: &Arc<rustls::ClientConfig>,
    tls_sni: Option<&str>,
    dial_addresses: &[SocketAddr],
    doh_urls: Option<&[Url]>,
    evasion: porta_wire::evasion::EvasionConfig,
    ech_config: Option<&[u8]>,
    browser: Browser,
    cancellation: &CancellationToken,
) -> Result<(), ClientError> {
    let host = url
        .host_str()
        .ok_or_else(|| ClientError::permanent("gateway URL has no hostname"))?
        .trim_matches(['[', ']']);
    let port = url
        .port_or_known_default()
        .ok_or_else(|| ClientError::permanent("gateway URL has no port"))?;
    let resolved_ech = super::resolve_ech_config_bytes(
        evasion,
        ech_config,
        host,
        doh_urls.unwrap_or(&[]),
        None,
        browser,
        None,
        cancellation,
    )
    .await?;
    let ech_active = resolved_ech.is_some();
    let (tls_cfg, sni_host) = super::prepare_tls_and_sni_with_ech(
        tls,
        browser,
        false,
        false,
        host,
        tls_sni,
        evasion,
        resolved_ech.as_deref(),
    )?;
    let hex_eligible = evasion.tls_fragment == crate::evasion::TlsFragmentMode::Auto
        && !ech_active
        && evasion.tls_sni_mode == porta_wire::evasion::TlsSniMode::Normal
        && porta_wire::evasion::encode_hex_punycode_sni(&sni_host).is_some();
    let explicit_hex = evasion.tls_sni_mode == porta_wire::evasion::TlsSniMode::HexPunycode
        && !ech_active
        && porta_wire::evasion::encode_hex_punycode_sni(&sni_host).is_some();
    let server_name = ServerName::try_from(sni_host)
        .map_err(|_| ClientError::permanent("gateway hostname is invalid for TLS"))?;
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let make_hex_connector = || -> Result<TlsConnector, ClientError> {
        let hex_evasion = porta_wire::evasion::EvasionConfig {
            tls_sni_mode: porta_wire::evasion::TlsSniMode::HexPunycode,
            ..evasion
        };
        let (hex_cfg, _) = super::prepare_tls_and_sni_with_ech(
            tls,
            browser,
            false,
            false,
            host,
            tls_sni,
            hex_evasion,
            None,
        )?;
        Ok(TlsConnector::from(Arc::new(hex_cfg)))
    };

    if !dial_addresses.is_empty() {
        let mut remaining = crate::doh::interleave_address_families(dial_addresses);
        for _ in 0..4 {
            if remaining.is_empty() {
                break;
            }
            let Ok((tcp, dialed)) =
                crate::doh::connect_tcp_with_nat64_fallback(&remaining, None, cancellation).await
            else {
                break;
            };
            let level = crate::failover::tls_evasion_escalation_level(dialed);
            let use_hex_now = hex_eligible && level >= 2;
            let active_connector = if use_hex_now {
                make_hex_connector()?
            } else {
                connector.clone()
            };
            let build_hex = (hex_eligible && level < 2).then_some(make_hex_connector);
            match handshake_tls_with_evasion_ladder(
                tcp,
                dialed,
                &active_connector,
                server_name.clone(),
                evasion.tls_fragment,
                level,
                use_hex_now || explicit_hex,
                build_hex,
                None,
                cancellation,
            )
            .await
            {
                Ok(_) => return Ok(()),
                Err(mapped) => {
                    if !mapped.is_retryable() && !mapped.is_intercepted() {
                        return Err(mapped);
                    }
                    remaining.retain(|cand| !crate::doh::matches_dialed_or_nat64(*cand, dialed));
                }
            }
        }
    }

    let effective_doh = doh_urls.filter(|urls| !urls.is_empty());
    let (tcp, dialed) = if let Some(doh) = effective_doh {
        let bootstrap_tls = crate::tls::config(None, None, false)
            .map_err(|err| ClientError::permanent(err.to_string()))?;
        let addresses = crate::doh::resolve_host_resilient_with_protector(
            doh,
            host,
            port,
            Some(&bootstrap_tls),
            browser,
            None,
            cancellation,
        )
        .await?;
        if addresses.is_empty() {
            return Err(ClientError::unavailable(
                "gateway hostname resolved to no addresses",
            ));
        }
        crate::doh::connect_tcp_with_nat64_fallback(&addresses, None, cancellation).await?
    } else {
        dial_tcp(host, port, None, &[], browser, None, cancellation).await?
    };
    let level = crate::failover::tls_evasion_escalation_level(dialed);
    let use_hex_now = hex_eligible && level >= 2;
    let active_connector = if use_hex_now {
        make_hex_connector()?
    } else {
        connector
    };
    let build_hex = (hex_eligible && level < 2).then_some(make_hex_connector);
    handshake_tls_with_evasion_ladder(
        tcp,
        dialed,
        &active_connector,
        server_name,
        evasion.tls_fragment,
        level,
        use_hex_now || explicit_hex,
        build_hex,
        None,
        cancellation,
    )
    .await
    .map(drop)
}

/// Measures how long the gateway at `url` takes to accept a TCP connection
/// at `address`, then completes a TLS handshake there as `browser` would
/// before closing, so the measurement looks like a browser's preconnect.
/// Returns `None` if the connection was not accepted within `limit`, which
/// also bounds the handshake.
#[allow(clippy::too_many_arguments)]
pub(super) async fn measure(
    url: &Url,
    address: SocketAddr,
    tls: &Arc<rustls::ClientConfig>,
    tls_sni: Option<&str>,
    evasion: porta_wire::evasion::EvasionConfig,
    ech_config: Option<&[u8]>,
    doh_urls: &[Url],
    browser: Browser,
    protector: Option<&Arc<dyn super::SocketProtector>>,
    limit: Duration,
    cancellation: &CancellationToken,
) -> Option<Duration> {
    measure_inner(
        url,
        address,
        tls,
        tls_sni,
        evasion,
        ech_config,
        doh_urls,
        browser,
        protector,
        limit,
        false,
        cancellation,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn measure_verified_tls(
    url: &Url,
    address: SocketAddr,
    tls: &Arc<rustls::ClientConfig>,
    tls_sni: Option<&str>,
    evasion: porta_wire::evasion::EvasionConfig,
    ech_config: Option<&[u8]>,
    doh_urls: &[Url],
    browser: Browser,
    protector: Option<&Arc<dyn super::SocketProtector>>,
    limit: Duration,
    cancellation: &CancellationToken,
) -> Option<Duration> {
    measure_inner(
        url,
        address,
        tls,
        tls_sni,
        evasion,
        ech_config,
        doh_urls,
        browser,
        protector,
        limit,
        true,
        cancellation,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn measure_inner(
    url: &Url,
    address: SocketAddr,
    tls: &Arc<rustls::ClientConfig>,
    tls_sni: Option<&str>,
    evasion: porta_wire::evasion::EvasionConfig,
    ech_config: Option<&[u8]>,
    doh_urls: &[Url],
    browser: Browser,
    protector: Option<&Arc<dyn super::SocketProtector>>,
    limit: Duration,
    require_tls_handshake: bool,
    cancellation: &CancellationToken,
) -> Option<Duration> {
    let deadline = Instant::now() + limit;
    let host = url.host_str()?.trim_matches(['[', ']']).to_owned();
    let resolved_ech = tokio::time::timeout_at(
        deadline,
        super::resolve_ech_config_bytes(
            evasion,
            ech_config,
            &host,
            doh_urls,
            None,
            browser,
            protector,
            cancellation,
        ),
    )
    .await
    .ok()?
    .ok()?;
    let level = crate::failover::tls_evasion_escalation_level(address);
    let effective = crate::evasion::effective_tls_evasion(evasion, level, resolved_ech.is_some());
    let measure_evasion = porta_wire::evasion::EvasionConfig {
        tls_sni_mode: effective.tls_sni_mode,
        ..evasion
    };
    let (tls_cfg, wire_sni) = super::prepare_tls_and_sni_with_ech(
        tls,
        browser,
        false,
        false,
        &host,
        tls_sni,
        measure_evasion,
        resolved_ech.as_deref(),
    )
    .ok()?;
    let server_name = ServerName::try_from(wire_sni).ok()?;
    let socket = match address {
        SocketAddr::V4(_) => TcpSocket::new_v4(),
        SocketAddr::V6(_) => TcpSocket::new_v6(),
    }
    .ok()?;
    if let Some(protector) = protector {
        protector.prepare(tcp_socket_descriptor(&socket)).ok()?;
    }
    let started = Instant::now();
    let tcp = tokio::select! {
        _ = cancellation.cancelled() => return None,
        result = tokio::time::timeout_at(deadline, socket.connect(address)) => result.ok()?.ok()?,
    };
    let latency = started.elapsed();
    let _ = tcp.set_nodelay(true);
    let wrapped = crate::evasion::TlsFragmentStream::new(tcp, effective.tls_fragment);
    // The handshake only shapes the connection; its outcome does not change
    // the measurement.
    let handshake = TlsConnector::from(Arc::new(tls_cfg)).connect(server_name, wrapped);
    let handshake_outcome = tokio::select! {
        _ = cancellation.cancelled() => return None,
        res = tokio::time::timeout_at(deadline, handshake) => res,
    };
    match handshake_outcome {
        Ok(Ok(_)) => Some(latency),
        Ok(Err(io_err)) => {
            if require_tls_handshake || classify_tls_error(io_err).is_intercepted() {
                None
            } else {
                Some(latency)
            }
        }
        Err(_) => (!require_tls_handshake).then_some(latency),
    }
}

#[cfg(unix)]
pub(crate) fn tcp_socket_descriptor(socket: &TcpSocket) -> i64 {
    i64::from(socket.as_raw_fd())
}

#[cfg(windows)]
pub(crate) fn tcp_socket_descriptor(socket: &TcpSocket) -> i64 {
    socket.as_raw_socket() as i64
}

pub(super) fn classify_tls_error(error: std::io::Error) -> ClientError {
    if let Some(tls_err) = error
        .get_ref()
        .and_then(|cause| cause.downcast_ref::<rustls::Error>())
    {
        if matches!(
            tls_err,
            rustls::Error::AlertReceived(rustls::AlertDescription::NoApplicationProtocol)
        ) {
            return ClientError::unavailable(error);
        }
        ClientError::Intercepted(error.to_string())
    } else {
        ClientError::unavailable(error)
    }
}

fn classify_h2_startup(error: ::h2::Error) -> ClientError {
    if matches!(error.reason(), Some(::h2::Reason::NO_ERROR)) {
        ClientError::retryable(error)
    } else if error.is_io()
        || matches!(
            error.reason(),
            Some(
                ::h2::Reason::REFUSED_STREAM
                    | ::h2::Reason::HTTP_1_1_REQUIRED
                    | ::h2::Reason::PROTOCOL_ERROR
                    | ::h2::Reason::INTERNAL_ERROR
                    | ::h2::Reason::CANCEL
                    | ::h2::Reason::ENHANCE_YOUR_CALM
                    | ::h2::Reason::CONNECT_ERROR
            )
        )
    {
        ClientError::unavailable(error)
    } else {
        ClientError::permanent(error)
    }
}

fn is_deterministic_h2_unsupported(error: &ClientError) -> bool {
    let ClientError::TransportUnavailable(detail) = error else {
        return false;
    };
    detail.contains("did not negotiate HTTP/2")
        || detail.contains("NoApplicationProtocol")
        || detail.contains("gateway returned HTTP ")
        || detail.contains("HTTP_1_1_REQUIRED")
        || detail.contains("PROTOCOL_ERROR")
        || detail.contains("REFUSED_STREAM")
}

fn validate_response(
    response: &http::Response<::h2::RecvStream>,
    session: &str,
    lane: usize,
) -> Result<(), ClientError> {
    if !response.status().is_success() {
        let status = response.status();
        let versions = (
            header(response.headers(), frame::HEADER_MIN_VERSION),
            header(response.headers(), frame::HEADER_MAX_VERSION),
        );
        if let Some(denial) =
            super::account_denial(status, header(response.headers(), super::REASON_HEADER))
        {
            return Err(denial);
        }
        let detail = match header(response.headers(), super::REASON_HEADER) {
            Some(reason) => format!("gateway returned HTTP {status} ({reason})"),
            None => format!("gateway returned HTTP {status}"),
        };
        return match status {
            StatusCode::BAD_REQUEST
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::METHOD_NOT_ALLOWED
            | StatusCode::LENGTH_REQUIRED
            | StatusCode::UNSUPPORTED_MEDIA_TYPE
            | StatusCode::MISDIRECTED_REQUEST
            | StatusCode::NOT_IMPLEMENTED
            | StatusCode::HTTP_VERSION_NOT_SUPPORTED => Err(ClientError::unavailable(detail)),
            StatusCode::UPGRADE_REQUIRED if versions == (None, None) => {
                Err(ClientError::unavailable(detail))
            }
            StatusCode::SERVICE_UNAVAILABLE
                if header(response.headers(), super::REASON_HEADER).is_some() =>
            {
                Err(ClientError::Refused(detail))
            }
            StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_EARLY | StatusCode::TOO_MANY_REQUESTS => {
                Err(ClientError::retryable(detail))
            }
            s if s.is_server_error() => Err(ClientError::retryable(detail)),
            _ => Err(ClientError::permanent(detail)),
        };
    }
    if response.version() != Version::HTTP_2 {
        return Err(ClientError::permanent("gateway did not negotiate HTTP/2"));
    }
    if header(response.headers(), frame::HEADER_VERSION) != Some(frame::VERSION) {
        return Err(ClientError::permanent(format!(
            "gateway selected Porta protocol {:?}, client requires {:?}",
            header(response.headers(), frame::HEADER_VERSION),
            frame::VERSION
        )));
    }
    let content_type = header(response.headers(), "content-type")
        .and_then(|value| value.split(';').next())
        .map(str::trim);
    if content_type != Some(frame::CONTENT_TYPE) {
        return Err(ClientError::permanent(
            "gateway returned an invalid tunnel content type",
        ));
    }
    let lane = lane.to_string();
    let lane_count = LANE_COUNT.to_string();
    if header(response.headers(), "x-porta-lane-session") != Some(session)
        || header(response.headers(), "x-porta-lane") != Some(lane.as_str())
        || header(response.headers(), "x-porta-lanes") != Some(lane_count.as_str())
    {
        return Err(ClientError::permanent(
            "gateway rejected HTTP/2 lane negotiation",
        ));
    }
    Ok(())
}

pub(super) fn lease_from_headers(headers: &HeaderMap) -> Result<Lease, ClientError> {
    let address = header(headers, "x-porta-address")
        .ok_or_else(|| ClientError::permanent("gateway returned no IPv4 tunnel address"))?
        .parse::<Ipv4Net>()
        .map_err(|_| ClientError::permanent("gateway returned an invalid IPv4 tunnel address"))?;
    if !valid_unicast(address.addr()) || !(16..=32).contains(&address.prefix_len()) {
        return Err(ClientError::permanent(
            "gateway returned an invalid IPv4 tunnel address",
        ));
    }
    let gateway = header(headers, "x-porta-gateway")
        .ok_or_else(|| ClientError::permanent("gateway returned no IPv4 tunnel gateway"))?
        .parse::<Ipv4Addr>()
        .map_err(|_| ClientError::permanent("gateway returned an invalid IPv4 tunnel gateway"))?;
    if !valid_unicast(gateway) || gateway == address.addr() || !address.contains(&gateway) {
        return Err(ClientError::permanent(
            "gateway returned an invalid IPv4 tunnel gateway",
        ));
    }
    let mtu = header(headers, "x-porta-mtu")
        .and_then(|value| value.parse::<u16>().ok())
        .filter(|value| (576..=9000).contains(value))
        .ok_or_else(|| ClientError::permanent("gateway returned an invalid tunnel MTU"))?;
    let dns = match header(headers, "x-porta-dns") {
        Some(value) => {
            let address = value.parse::<Ipv4Addr>().map_err(|_| {
                ClientError::permanent("gateway returned an invalid IPv4 DNS address")
            })?;
            if !valid_unicast(address) {
                return Err(ClientError::permanent(
                    "gateway returned an invalid IPv4 DNS address",
                ));
            }
            Some(address)
        }
        None => None,
    };
    let address6 = match header(headers, "x-porta-address6") {
        Some(value) => {
            let address6 = value
                .parse::<ipnet::Ipv6Net>()
                .ok()
                .filter(|prefix| prefix.prefix_len() == 128 && super::valid_unicast6(prefix.addr()))
                .ok_or_else(|| {
                    ClientError::permanent("gateway returned an invalid IPv6 tunnel address")
                })?;
            Some(address6)
        }
        None => None,
    };
    Ok(Lease {
        address,
        gateway: Some(gateway),
        dns,
        mtu,
        address6,
    })
}

async fn run_connected_lane(group: &Group, lane: &Lane, connection: LaneConnection) -> ClientError {
    let LaneConnection {
        mut sender,
        mut receiver,
        driver,
        ..
    } = connection;
    let error = {
        let upload = upload_lane(group, lane, &mut sender);
        let download = download_lane(group, lane, &mut receiver);
        tokio::pin!(upload);
        tokio::pin!(download);
        tokio::select! {
            _ = group.cancellation.cancelled() => ClientError::Closed,
            result = &mut upload => result.unwrap_err_or_closed(),
            result = &mut download => result.unwrap_err_or_closed(),
        }
    };
    sender.send_reset(::h2::Reason::CANCEL);
    driver.abort();
    let _ = driver.await;
    error
}

trait ResultExt {
    fn unwrap_err_or_closed(self) -> ClientError;
}

impl ResultExt for Result<(), ClientError> {
    fn unwrap_err_or_closed(self) -> ClientError {
        match self {
            Ok(()) => ClientError::Closed,
            Err(error) => error,
        }
    }
}

async fn close_lane(mut connection: LaneConnection) {
    connection.sender.send_reset(::h2::Reason::CANCEL);
    connection.driver.abort();
    let _ = connection.driver.await;
}

async fn upload_lane(
    group: &Group,
    lane: &Lane,
    sender: &mut ::h2::SendStream<Bytes>,
) -> Result<(), ClientError> {
    let mut chaff_remaining = STARTUP_CHAFF_BATCHES;
    loop {
        let base_interval = if group.power_save.is_enabled() {
            LANE_POWER_SAVE_KEEPALIVE_INTERVAL
        } else {
            LANE_KEEPALIVE_INTERVAL
        };
        let wait_interval = super::ws::jitter_keepalive(base_interval);
        let batch = tokio::select! {
            _ = group.power_save.notified() => continue,
            res = timeout(
                wait_interval,
                lane.upload.take_batch(
                    &group.cancellation,
                    UPLOAD_BATCH_PACKETS,
                    UPLOAD_BATCH_BYTES,
                ),
            ) => match res {
                Ok(Some(batch)) => batch,
                Ok(None) => return Err(ClientError::Closed),
                Err(_) => {
                    send_h2_data(sender, random_h2_chaff(24), &group.cancellation).await?;
                    continue;
                }
            }
        };
        let mut framed =
            Vec::with_capacity(batch.iter().map(|packet| packet.len() + 2).sum::<usize>() + 512);
        for packet in batch {
            let size = u16::try_from(packet.len())
                .map_err(|_| ClientError::permanent("packet exceeds HTTP/2 frame size"))?;
            framed.extend_from_slice(&size.to_be_bytes());
            framed.extend_from_slice(&packet);
        }
        if chaff_remaining > 0 && framed.len() < SMALL_BATCH_THRESHOLD {
            chaff_remaining -= 1;
            let chaff = random_h2_chaff_range(8, 256);
            framed.extend_from_slice(&chaff);
        }
        send_h2_data(sender, Bytes::from(framed), &group.cancellation).await?;
    }
}

async fn send_h2_data(
    sender: &mut ::h2::SendStream<Bytes>,
    mut data: Bytes,
    cancellation: &CancellationToken,
) -> Result<(), ClientError> {
    const UPLOAD_FLOW_CONTROL_TIMEOUT: Duration = Duration::from_secs(15);
    while data.has_remaining() {
        sender.reserve_capacity(data.remaining());
        let capacity = tokio::select! {
            _ = cancellation.cancelled() => return Err(ClientError::Closed),
            result = tokio::time::timeout(
                UPLOAD_FLOW_CONTROL_TIMEOUT,
                poll_fn(|context| sender.poll_capacity(context)),
            ) => match result {
                Ok(result) => result,
                Err(_) => {
                    sender.send_reset(::h2::Reason::CANCEL);
                    return Err(ClientError::retryable(
                        "HTTP/2 upload flow-control window stalled",
                    ));
                }
            },
        };
        let capacity = capacity
            .ok_or_else(|| ClientError::retryable("HTTP/2 upload stream closed"))?
            .map_err(ClientError::retryable)?;
        let length = capacity.min(data.remaining());
        sender
            .send_data(data.split_to(length), false)
            .map_err(ClientError::retryable)?;
    }
    Ok(())
}

async fn download_lane(
    group: &Group,
    lane: &Lane,
    receiver: &mut ::h2::RecvStream,
) -> Result<(), ClientError> {
    let lease = group
        .lease
        .lock()
        .expect("HTTP/2 lease lock poisoned")
        .expect("active HTTP/2 lane has a lease");
    let routing = group
        .routing
        .lock()
        .expect("HTTP/2 routing lock poisoned")
        .clone()
        .unwrap_or_default();
    let mut framed = BytesMut::new();
    loop {
        let data = tokio::select! {
            _ = group.cancellation.cancelled() => return Err(ClientError::Closed),
            result = timeout(LANE_IDLE_TIMEOUT, receiver.data()) => match result {
                Ok(data) => data,
                Err(_) => return Err(ClientError::retryable("HTTP/2 lane timed out waiting for gateway keepalive")),
            },
        };
        let Some(data) = data else {
            return Err(ClientError::retryable(if framed.is_empty() {
                "HTTP/2 response stream ended"
            } else {
                "truncated HTTP/2 packet frame"
            }));
        };
        let data = data.map_err(ClientError::retryable)?;
        let length = data.len();
        framed.extend_from_slice(&data);
        receiver
            .flow_control()
            .release_capacity(length)
            .map_err(ClientError::retryable)?;
        while framed.len() >= 2 {
            let packet_length = usize::from(u16::from_be_bytes([framed[0], framed[1]]));
            if framed.len() < packet_length + 2 {
                break;
            }
            framed.advance(2);
            let packet = framed.split_to(packet_length).freeze();
            if packet.is_empty() || packet.len() > usize::from(lease.mtu) {
                continue;
            }
            let Ok(info) = porta_wire::ip::parse_ip(&packet) else {
                continue;
            };
            if !lease.owns(info.destination) && !routing.serves(info.destination) {
                continue;
            }
            tokio::select! {
                _ = group.cancellation.cancelled() => return Err(ClientError::Closed),
                result = lane.downstream.send(packet) => {
                    result.map_err(|_| ClientError::Closed)?;
                    group.download_ready.notify_one();
                }
            }
        }
    }
}

async fn dispatch_outbound(group: Arc<Group>, mut outbound: mpsc::Receiver<Outbound>) {
    loop {
        let outbound = tokio::select! {
            _ = group.cancellation.cancelled() => return,
            outbound = outbound.recv() => match outbound {
                Some(outbound) => outbound,
                None => return,
            }
        };
        match outbound {
            Outbound::Packet { packet, result } => {
                let _ = result.send(group.route(packet));
            }
            Outbound::PacketNoAck { packet } => {
                let _ = group.route(packet);
            }
            Outbound::Datagram { result, .. } => {
                let _ = result.send(Err(ClientError::permanent(
                    "invalid outbound operation for HTTP/2",
                )));
            }
            Outbound::Capsule { result, .. } | Outbound::CapsuleBatch { result, .. } => {
                let _ = result.send(Err(ClientError::permanent(
                    "invalid outbound operation for HTTP/2",
                )));
            }
        }
    }
}

async fn merge_downstream(group: Arc<Group>, mut receivers: Vec<mpsc::Receiver<Bytes>>) {
    let mut control_budget = CONTROL_BURST;
    let mut next_data_lane = 1;
    loop {
        if let Some(packet) =
            take_downstream(&mut receivers, &mut control_budget, &mut next_data_lane)
        {
            tokio::select! {
                _ = group.cancellation.cancelled() => return,
                result = group.inbound.send(Inbound::Packet(packet)) => {
                    if result.is_err() {
                        return;
                    }
                }
            }
            continue;
        }
        let ready = group.download_ready.notified();
        if let Some(packet) =
            take_downstream(&mut receivers, &mut control_budget, &mut next_data_lane)
        {
            tokio::select! {
                _ = group.cancellation.cancelled() => return,
                result = group.inbound.send(Inbound::Packet(packet)) => {
                    if result.is_err() {
                        return;
                    }
                }
            }
            continue;
        }
        tokio::select! {
            _ = group.cancellation.cancelled() => return,
            _ = ready => {}
        }
    }
}

fn take_downstream(
    receivers: &mut [mpsc::Receiver<Bytes>],
    control_budget: &mut usize,
    next_data_lane: &mut usize,
) -> Option<Bytes> {
    if *control_budget > 0 {
        if let Ok(packet) = receivers[0].try_recv() {
            *control_budget -= 1;
            return Some(packet);
        }
    }
    for offset in 0..LANE_COUNT - 1 {
        let index = 1 + (*next_data_lane - 1 + offset) % (LANE_COUNT - 1);
        if let Ok(packet) = receivers[index].try_recv() {
            *next_data_lane = 1 + index % (LANE_COUNT - 1);
            *control_budget = CONTROL_BURST;
            return Some(packet);
        }
    }
    if let Ok(packet) = receivers[0].try_recv() {
        *control_budget = control_budget.saturating_sub(1);
        return Some(packet);
    }
    None
}

async fn monitor_capacity(group: Arc<Group>) {
    loop {
        if group.cancellation.is_cancelled() {
            return;
        }
        if group.required_capacity() {
            let changed = group.state_changed.notified();
            if group.required_capacity() {
                tokio::select! {
                    _ = group.cancellation.cancelled() => return,
                    _ = changed => {}
                }
            }
            continue;
        }
        let recovered = timeout(group.config.timeout, async {
            loop {
                if group.required_capacity() {
                    return;
                }
                let changed = group.state_changed.notified();
                if group.required_capacity() {
                    return;
                }
                tokio::select! {
                    _ = group.cancellation.cancelled() => return,
                    _ = changed => {}
                }
            }
        })
        .await;
        if recovered.is_err() && !group.required_capacity() {
            group.fail(ClientError::retryable(
                "HTTP/2 required lane capacity unavailable: deadline exceeded",
            ));
            return;
        }
    }
}

impl Group {
    fn route(&self, packet: Bytes) -> Result<(), ClientError> {
        if let Some(error) = self.failure() {
            return Err(error);
        }
        if self.cancellation.is_cancelled() {
            return Err(ClientError::Closed);
        }
        let metadata = porta_wire::ip::classify_packet(&packet);
        let lane = if metadata.class == PacketClass::Control {
            self.control_lane()
        } else {
            self.data_lane(metadata, Instant::now()).or_else(|| {
                self.lanes[0]
                    .active
                    .load(Ordering::Acquire)
                    .then(|| self.lanes[0].clone())
            })
        };
        let Some(lane) = lane else {
            return Err(ClientError::retryable(
                "HTTP/2 upload capacity is unavailable",
            ));
        };
        let packet = match lane.upload.enqueue(packet, metadata, Instant::now()) {
            Ok(()) => return Ok(()),
            Err(EnqueueError::Full(_)) if metadata.class != PacketClass::Control => {
                // A healthy queue already owns this flow's prefix. Tail-drop
                // instead of moving later packets onto a faster lane.
                return Ok(());
            }
            Err(EnqueueError::Full(packet) | EnqueueError::Unavailable(packet)) => packet,
        };
        if metadata.class != PacketClass::Control {
            self.flows
                .lock()
                .expect("HTTP/2 flow lock poisoned")
                .remove(&metadata.flow);
        }
        let fallback = if metadata.class == PacketClass::Control {
            self.control_lane()
        } else {
            self.data_lane(metadata, Instant::now())
                .or_else(|| self.control_lane())
        };
        if let Some(fallback) = fallback.filter(|fallback| fallback.index != lane.index) {
            if fallback
                .upload
                .enqueue(packet, metadata, Instant::now())
                .is_ok()
            {
                return Ok(());
            }
        }
        // Bounded queue rejection is packet-level congestion, not a failed tunnel.
        Ok(())
    }

    fn control_lane(&self) -> Option<Arc<Lane>> {
        if self.lanes[0].active.load(Ordering::Acquire) {
            return Some(self.lanes[0].clone());
        }
        let now = Instant::now();
        self.lanes[1..]
            .iter()
            .filter(|lane| lane.active.load(Ordering::Acquire))
            .min_by_key(|lane| lane.upload.queued_bytes_at(now))
            .cloned()
    }

    fn data_lane(&self, metadata: PacketMetadata, now: Instant) -> Option<Arc<Lane>> {
        let mut flows = self.flows.lock().expect("HTTP/2 flow lock poisoned");
        if let Some((index, lane)) = flows.assignment(&metadata.flow) {
            if lane > 0 && lane < LANE_COUNT && self.lanes[lane].active.load(Ordering::Acquire) {
                flows.touch(index);
                return Some(self.lanes[lane].clone());
            }
            flows.remove(&metadata.flow);
        }
        let candidates = self.lanes[1..]
            .iter()
            .filter(|lane| lane.active.load(Ordering::Acquire))
            .cloned()
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            return None;
        }
        let start = metadata.hash as usize % candidates.len();
        let mut selected = candidates[start].clone();
        let mut selected_bytes = selected.upload.queued_bytes_at(now);
        for offset in 1..candidates.len() {
            let candidate = &candidates[(start + offset) % candidates.len()];
            let queued = candidate.upload.queued_bytes_at(now);
            if queued < selected_bytes {
                selected = candidate.clone();
                selected_bytes = queued;
            }
        }
        flows.assign(metadata.flow, selected.index);
        Some(selected)
    }

    fn accept_lease(&self, lease: Lease) -> Result<(), ClientError> {
        let mut current = self.lease.lock().expect("HTTP/2 lease lock poisoned");
        match *current {
            None => {
                *current = Some(lease);
                Ok(())
            }
            Some(existing) if existing == lease => Ok(()),
            Some(_) if self.established.load(Ordering::Acquire) && !self.has_active_lane() => Err(
                ClientError::retryable("HTTP/2 lease changed after a full lane outage"),
            ),
            Some(_) => Err(ClientError::permanent(
                "HTTP/2 lanes returned different tunnel leases",
            )),
        }
    }

    fn activate(&self, lane: &Lane, remote_address: SocketAddr) {
        *lane
            .remote_address
            .lock()
            .expect("HTTP/2 lane address lock poisoned") = Some(remote_address);
        lane.upload.activate();
        lane.active.store(true, Ordering::Release);
        self.state_changed.notify_waiters();
    }

    fn deactivate(&self, lane: &Lane) {
        lane.active.store(false, Ordering::Release);
        lane.upload.deactivate_and_clear();
        self.state_changed.notify_waiters();
    }

    fn required_capacity(&self) -> bool {
        self.lanes[0].active.load(Ordering::Acquire)
            && self.lanes[1..]
                .iter()
                .any(|lane| lane.active.load(Ordering::Acquire))
    }

    fn has_active_lane(&self) -> bool {
        self.lanes
            .iter()
            .any(|lane| lane.active.load(Ordering::Acquire))
    }

    fn fail(&self, error: ClientError) {
        if !self.failure.set(error.clone()) {
            return;
        }
        let _ = self.inbound.try_send(Inbound::Failure(error));
        self.cancellation.cancel();
        self.state_changed.notify_waiters();
        self.download_ready.notify_waiters();
    }

    fn failure(&self) -> Option<ClientError> {
        self.failure.current()
    }
}

async fn wait_retry(cancellation: &CancellationToken, duration: Duration) -> bool {
    tokio::select! {
        _ = cancellation.cancelled() => false,
        _ = sleep(duration) => true,
    }
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_group_with_full_upload_queues() -> (Arc<Group>, Vec<mpsc::Receiver<Bytes>>) {
        let mut receivers = Vec::with_capacity(LANE_COUNT);
        let lanes = std::array::from_fn(|index| {
            let (downstream, receiver) = mpsc::channel(1);
            receivers.push(receiver);
            Arc::new(Lane {
                index,
                upload: Arc::new(UploadQueue::with_limits(1, 64)),
                downstream,
                active: AtomicBool::new(true),
                remote_address: Mutex::new(None),
            })
        });
        let tls = rustls::ClientConfig::builder()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let (inbound, _received) = mpsc::channel(1);
        (
            Arc::new(Group {
                config: ClientConfig {
                    url: "https://porta.test".to_owned(),
                    token: "test".to_owned(),
                    transport: Transport::Http2,
                    tls: Arc::new(tls),
                    tls_sni: None,
                    ws_path: None,
                    doh_urls: Vec::new(),
                    timeout: Duration::from_secs(1),
                    dial_address: None,
                    proof: Arc::new(|_: &str, _: &str| {
                        unreachable!("queue routing test does not authenticate")
                    }),
                    socket_protector: None,
                    cancellation: CancellationToken::new(),
                    browser: crate::fingerprint::Browser::Chrome,
                    evasion: Default::default(),
                    ech_config: None,
                },
                endpoint: Url::parse("https://porta.test/v1/tunnel").unwrap(),
                session: "test".to_owned(),
                pinned_address: Mutex::new(None),
                pin_lock: tokio::sync::Mutex::new(()),
                lanes,
                lease: Mutex::new(None),
                account: Arc::default(),
                routing: Mutex::new(None),
                flows: Mutex::new(FlowTable::default()),
                established: AtomicBool::new(true),
                failure: Arc::new(FailureSignal::default()),
                power_save: Arc::new(super::super::PowerSaveState::default()),
                cancellation: CancellationToken::new(),
                state_changed: Notify::new(),
                download_ready: Notify::new(),
                inbound,
            }),
            receivers,
        )
    }

    fn tcp_packet(destination_port: u16) -> Bytes {
        let mut packet = vec![0_u8; 60];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&60_u16.to_be_bytes());
        packet[9] = 6;
        packet[12..16].copy_from_slice(&[10, 0, 0, 2]);
        packet[16..20].copy_from_slice(&[198, 51, 100, 10]);
        packet[20..22].copy_from_slice(&40_000_u16.to_be_bytes());
        packet[22..24].copy_from_slice(&destination_port.to_be_bytes());
        packet[32] = 0x50;
        packet[33] = 0x02;
        Bytes::from(packet)
    }

    fn lease_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("x-porta-address", "10.66.0.2/29"),
            ("x-porta-gateway", "10.66.0.1"),
            ("x-porta-dns", "1.1.1.1"),
            ("x-porta-mtu", "1300"),
        ] {
            headers.insert(
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
        }
        headers
    }

    #[test]
    fn validates_http2_lease_headers() {
        let lease = lease_from_headers(&lease_headers()).unwrap();
        assert_eq!(lease.address, "10.66.0.2/29".parse().unwrap());
        assert_eq!(lease.gateway, Some(Ipv4Addr::new(10, 66, 0, 1)));
        assert_eq!(lease.dns, Some(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(lease.mtu, 1300);

        for (name, value) in [
            ("x-porta-address", "127.0.0.1/32"),
            ("x-porta-address", "10.66.0.2/8"),
            ("x-porta-gateway", "10.66.1.1"),
            ("x-porta-dns", "169.254.1.1"),
            ("x-porta-mtu", "575"),
        ] {
            let mut headers = lease_headers();
            headers.insert(
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
            assert!(matches!(
                lease_from_headers(&headers),
                Err(ClientError::Permanent(_))
            ));
        }
    }

    #[test]
    fn graceful_goaway_is_retryable() {
        assert!(matches!(
            classify_h2_startup(::h2::Error::from(::h2::Reason::NO_ERROR)),
            ClientError::Retryable(_)
        ));
        assert!(matches!(
            classify_h2_startup(::h2::Error::from(::h2::Reason::REFUSED_STREAM)),
            ClientError::TransportUnavailable(_)
        ));
        assert!(matches!(
            classify_h2_startup(::h2::Error::from(::h2::Reason::PROTOCOL_ERROR)),
            ClientError::TransportUnavailable(_)
        ));
        assert!(matches!(
            classify_h2_startup(::h2::Error::from(::h2::Reason::FRAME_SIZE_ERROR)),
            ClientError::Permanent(_)
        ));
    }

    #[test]
    fn downstream_merge_prioritizes_control_without_starving_data() {
        let mut receivers = Vec::new();
        let mut senders = Vec::new();
        for _ in 0..LANE_COUNT {
            let (sender, receiver) = mpsc::channel(8);
            senders.push(sender);
            receivers.push(receiver);
        }
        for marker in 1..=5 {
            senders[0].try_send(Bytes::from(vec![marker])).unwrap();
        }
        senders[1].try_send(Bytes::from_static(&[99])).unwrap();
        let mut budget = CONTROL_BURST;
        let mut next = 1;
        for marker in 1..=4 {
            assert_eq!(
                take_downstream(&mut receivers, &mut budget, &mut next)
                    .unwrap()
                    .as_ref(),
                &[marker]
            );
        }
        assert_eq!(
            take_downstream(&mut receivers, &mut budget, &mut next)
                .unwrap()
                .as_ref(),
            &[99]
        );
    }

    #[test]
    fn flow_table_evicts_the_least_recent_assignment_in_constant_time() {
        fn flow(index: u32) -> FlowKey {
            let mut source = [0; 16];
            source[..4].copy_from_slice(&index.to_be_bytes());
            FlowKey {
                source,
                destination_port: index as u16,
                protocol: 17,
                ..FlowKey::default()
            }
        }

        let mut table = FlowTable::default();
        for index in 0..FLOW_LIMIT as u32 {
            table.assign(flow(index), 1 + index as usize % (LANE_COUNT - 1));
        }
        let (first, _) = table.assignment(&flow(0)).unwrap();
        table.touch(first);
        table.assign(flow(FLOW_LIMIT as u32), 2);

        assert_eq!(table.assignments.len(), FLOW_LIMIT);
        assert!(table.assignment(&flow(0)).is_some());
        assert!(table.assignment(&flow(1)).is_none());
        assert_eq!(table.assignment(&flow(FLOW_LIMIT as u32)).unwrap().1, 2);
    }

    #[test]
    fn saturated_upload_queues_drop_a_packet_without_failing_the_tunnel() {
        let (group, _receivers) = test_group_with_full_upload_queues();
        let queued = tcp_packet(443);
        let metadata = porta_wire::ip::classify_packet(&queued);
        assert_eq!(metadata.class, PacketClass::Tcp);
        for lane in &group.lanes {
            assert!(lane
                .upload
                .enqueue(queued.clone(), metadata, Instant::now())
                .is_ok());
        }

        assert!(group.route(tcp_packet(8443)).is_ok());
        assert!(!group.cancellation.is_cancelled());
        assert!(group.failure().is_none());
    }

    #[test]
    fn saturated_healthy_lane_preserves_tcp_flow_affinity() {
        let (group, _receivers) = test_group_with_full_upload_queues();
        let packet = tcp_packet(443);
        let metadata = porta_wire::ip::classify_packet(&packet);
        group
            .flows
            .lock()
            .expect("HTTP/2 flow lock poisoned")
            .assign(metadata.flow, 1);
        assert!(group.lanes[1]
            .upload
            .enqueue(packet.clone(), metadata, Instant::now())
            .is_ok());

        assert!(group.route(packet).is_ok());
        assert_eq!(
            group
                .flows
                .lock()
                .expect("HTTP/2 flow lock poisoned")
                .assignment(&metadata.flow)
                .expect("flow assignment remains")
                .1,
            1
        );
        for (index, lane) in group.lanes.iter().enumerate() {
            if index != 1 {
                assert_eq!(lane.upload.queued_bytes_at(Instant::now()), 0);
            }
        }
    }

    #[tokio::test]
    async fn post_signed_falls_back_to_http1_for_websocket_and_http1_only_edges() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let certified =
            rcgen::generate_simple_self_signed(vec!["ws-edge.porta.test".to_owned()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(certified.cert.der().to_vec());
        let key_der =
            rustls::pki_types::PrivateKeyDer::try_from(certified.signing_key.serialize_der())
                .unwrap();
        let mut server_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der.clone()], key_der)
            .unwrap();
        // Advertise ONLY http/1.1 (simulating a WebSocket/HTTP1.1-only reverse proxy or CDN edge).
        server_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            for idx in 0..2 {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let Ok(mut tls_stream) = acceptor.accept(tcp).await else {
                    break;
                };
                let mut buf = vec![0_u8; 4096];
                let n = tls_stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                assert!(req.starts_with("POST /v1/attest HTTP/1.1\r\n"));
                assert!(req
                    .to_ascii_lowercase()
                    .contains("authorization: bearer tok-ws-123"));
                assert!(req
                    .to_ascii_lowercase()
                    .contains("x-porta-client-id: d-test123"));
                let resp = if idx == 0 {
                    let payload = r#"{"attested":true,"mode":"http1-cl"}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                        payload.len(),
                    )
                } else {
                    let payload = r#"{"attested":true,"mode":"http1-chunked"}"#;
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{payload}\r\n0\r\n\r\n",
                        payload.len(),
                    )
                };
                let _ = tls_stream.write_all(resp.as_bytes()).await;
                let _ = tls_stream.shutdown().await;
            }
        });

        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert_der).unwrap();
        let client_tls = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let mk_proof = || {
            Ok(porta_wire::device_auth::Proof {
                device_id: "d-test123".to_owned(),
                name: "TestPhone".to_owned(),
                public_key: "pk-test".to_owned(),
                timestamp: "1700000000".to_owned(),
                nonce: "nonce-1".to_owned(),
                signature: "sig-1".to_owned(),
            })
        };

        // 1) Explicit Transport::WebSocket offers http/1.1 ALPN immediately and succeeds.
        let ws_cfg = ClientConfig {
            url: format!("https://ws-edge.porta.test:{}", addr.port()),
            token: "tok-ws-123".to_owned(),
            transport: Transport::WebSocket,
            tls: client_tls.clone(),
            tls_sni: None,
            ws_path: Some("/ws-custom".to_owned()),
            doh_urls: Vec::new(),
            timeout: Duration::from_secs(5),
            dial_address: Some(addr),
            proof: Arc::new(move |_: &str, _: &str| mk_proof()),
            socket_protector: None,
            cancellation: CancellationToken::new(),
            browser: crate::fingerprint::Browser::Chrome,
            evasion: Default::default(),
            ech_config: None,
        };
        let out1 = post_signed(&ws_cfg, "/v1/attest", br#"{"hello":1}"#.to_vec())
            .await
            .expect("WebSocket transport attestation should succeed over HTTP/1.1");
        assert_eq!(&out1[..], br#"{"attested":true,"mode":"http1-cl"}"#);

        // 2) Transport::Auto against an http/1.1-only edge also falls back cleanly (chunked body).
        let mut auto_cfg = ws_cfg;
        auto_cfg.transport = Transport::Auto;
        let out2 = post_signed(&auto_cfg, "/v1/attest", br#"{"hello":2}"#.to_vec())
            .await
            .expect("Auto transport should fall back to HTTP/1.1 when edge ALPN selects http/1.1");
        assert_eq!(&out2[..], br#"{"attested":true,"mode":"http1-chunked"}"#);
    }
}
