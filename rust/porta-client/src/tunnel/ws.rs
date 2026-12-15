//! Browser-impersonated WebSocket rescue tunnel (`GET /v1/ws`, RFC 6455).
//!
//! When UDP/443 QUIC is blocked and a CDN edge (Cloudflare, CloudFront, Fastly)
//! or corporate proxy only forwards HTTP/1.1 `Upgrade: websocket` streams,
//! Porta opens a browser-shaped TLS (`http/1.1` ALPN) WebSocket connection to
//! `/v1/ws`, authenticating with the account token and signed device proof
//! before exchanging IP packets in masked RFC 6455 binary frames.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use aws_lc_rs::digest::{digest, SHA1_FOR_LEGACY_USE_ONLY};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use bytes::{Buf as _, Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use porta_wire::frame;
use porta_wire::ws::{
    decode_frame, encode_frame, Opcode, MAX_WS_FRAME_PAYLOAD, WS_GUID, WS_TUNNEL_PATH,
};
use rand::Rng as _;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::{mpsc, Mutex};
use tokio::time::{sleep_until, timeout, Instant as TokioInstant};
use tokio_util::task::TaskTracker;
use url::Url;

use super::h2::{dial_and_handshake_tls, insert_proof, lease_from_headers};
use super::{
    account_denial, parse_account_status, parse_routing, CancellationGuard, ClientConfig,
    ClientError, Connection, ConnectionInner, DeliveryMode, FailureSignal, Inbound, Outbound,
    Transport, HEADER_CLIENT_VERSION, REASON_HEADER,
};

const WRITE_BATCH_MAX_PACKETS: usize = 16;
const WRITE_BATCH_MAX_BYTES: usize = 32 * 1024;
const MAX_HANDSHAKE_HEAD: usize = 16 * 1024;
const PING_INTERVAL: Duration = Duration::from_secs(35);
const POWER_SAVE_PING_INTERVAL: Duration = Duration::from_secs(75);
const READ_IDLE_TIMEOUT: Duration = Duration::from_secs(150);
const STARTUP_CHAFF_BATCHES: usize = 16;
const SMALL_BATCH_THRESHOLD: usize = 600;

/// Jitters a keepalive interval to `75%..=112.5%` of `base` so idle WebSocket
/// tunnels never emit fixed-cadence beacons to passive DPI observers while
/// remaining well under half of [`READ_IDLE_TIMEOUT`].
pub fn jitter_keepalive(base: Duration) -> Duration {
    let mut seed = [0_u8; 2];
    rand::rng().fill_bytes(&mut seed);
    let permille = 750_u64 + u64::from(u16::from_le_bytes(seed) % 376);
    Duration::from_nanos((base.as_nanos() as u64).saturating_mul(permille) / 1000)
        .max(Duration::from_millis(5))
}

/// Generates an opaque random RFC 6455 `Ping` payload (`8..=55` bytes) with no
/// fixed protocol identifier string.
pub fn random_ping_payload() -> Vec<u8> {
    let mut buf = [0_u8; 56];
    rand::rng().fill_bytes(&mut buf);
    let len = 8 + usize::from(buf[0]) % 48;
    buf[1..=len].to_vec()
}

/// Computes the RFC 6455 `Sec-WebSocket-Accept` value for `client_key`.
pub fn ws_accept_key(client_key: &str) -> String {
    let mut input = Vec::with_capacity(client_key.trim().len() + WS_GUID.len());
    input.extend_from_slice(client_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let sha1 = digest(&SHA1_FOR_LEGACY_USE_ONLY, &input);
    STANDARD.encode(sha1.as_ref())
}

pub(super) async fn connect(config: ClientConfig) -> Result<Connection, ClientError> {
    let url = parse_origin(&config.url)?;
    let host = url
        .host_str()
        .ok_or_else(|| ClientError::permanent("gateway URL has no hostname"))?
        .trim_matches(['[', ']'])
        .to_owned();
    let port = url
        .port_or_known_default()
        .ok_or_else(|| ClientError::permanent("gateway URL has no port"))?;
    let host_header = match url.port() {
        Some(explicit) => format!("{}:{explicit}", url.host_str().unwrap_or(&host)),
        None => url.host_str().unwrap_or(&host).to_owned(),
    };
    let origin = url.origin().ascii_serialization();

    let cancellation = config.cancellation.child_token();
    let mut setup_guard = CancellationGuard::new(cancellation.clone());

    let established = tokio::select! {
        biased;
        _ = cancellation.cancelled() => Err(ClientError::Closed),
        result = timeout(config.timeout, async {
            let (mut stream, remote_address) = dial_and_handshake_tls(
                &host,
                port,
                config.dial_address,
                &config.doh_urls,
                &config.tls,
                config.browser,
                true,
                config.tls_sni.as_deref(),
                config.evasion,
                config.ech_config.as_deref(),
                config.socket_protector.as_ref(),
                &cancellation,
            )
            .await?;
            if let Some(alpn) = stream.get_ref().1.alpn_protocol() {
                if alpn != b"http/1.1" {
                    return Err(ClientError::unavailable(
                        "gateway did not negotiate HTTP/1.1 for WebSocket upgrade",
                    ));
                }
            }

            let mut key_nonce = [0_u8; 16];
            rand::rng().fill_bytes(&mut key_nonce);
            let ws_key = STANDARD.encode(key_nonce);
            let expected_accept = ws_accept_key(&ws_key);

            let ws_path = match config.ws_path.as_deref().map(str::trim) {
                Some(path) if !path.is_empty() => {
                    if !porta_wire::manifest::valid_ws_path(path) {
                        return Err(ClientError::permanent(format!(
                            "invalid WebSocket tunnel path {path:?}"
                        )));
                    }
                    path
                }
                _ => WS_TUNNEL_PATH,
            };
            let proof = config.proof.proof("GET", ws_path)?;
            let mut proof_headers = HeaderMap::new();
            insert_proof(&mut proof_headers, proof)?;

            let mut req = String::with_capacity(768);
            req.push_str(&format!("GET {ws_path} HTTP/1.1\r\n"));
            req.push_str(&format!("Host: {host_header}\r\n"));
            req.push_str(&format!("User-Agent: {}\r\n", config.browser.user_agent()));
            req.push_str(&format!("Origin: {origin}\r\n"));
            req.push_str("Upgrade: websocket\r\n");
            req.push_str("Connection: Upgrade\r\n");
            req.push_str("Pragma: no-cache\r\n");
            req.push_str("Cache-Control: no-cache\r\n");
            req.push_str("Accept-Encoding: gzip, deflate, br\r\n");
            req.push_str("Accept-Language: en-US,en;q=0.9\r\n");
            req.push_str(&format!("Sec-WebSocket-Key: {ws_key}\r\n"));
            req.push_str("Sec-WebSocket-Version: 13\r\n");
            req.push_str(&format!("Authorization: Bearer {}\r\n", config.token));
            req.push_str(&format!(
                "{}: {}\r\n",
                frame::HEADER_VERSION,
                frame::VERSION
            ));
            req.push_str(&format!(
                "{HEADER_CLIENT_VERSION}: {}\r\n",
                crate::VERSION.trim_ascii()
            ));
            for (name, value) in &proof_headers {
                let value_str = value
                    .to_str()
                    .map_err(|_| ClientError::permanent("invalid proof header"))?;
                req.push_str(&format!("{}: {value_str}\r\n", name.as_str()));
            }
            req.push_str("\r\n");

            stream
                .write_all(req.as_bytes())
                .await
                .map_err(ClientError::unavailable)?;
            stream.flush().await.map_err(ClientError::unavailable)?;

            let (status, headers, leftover) = read_http_upgrade_response(&mut stream).await?;
            validate_ws_upgrade(status, &headers, &expected_accept)?;
            let lease = lease_from_headers(&headers)?;
            let account = parse_account_status(&headers);
            let routing = parse_routing(&headers)?;

            Ok::<_, ClientError>((stream, remote_address, lease, account, routing, leftover))
        }) => result
            .map_err(|_| ClientError::unavailable("WebSocket tunnel handshake timed out"))?,
    }?;

    let (stream, remote_address, lease, account_val, routing, leftover) = established;
    let (reader, writer) = tokio::io::split(stream);

    let chan_cap = super::MemoryProfile::current().channel_capacity;
    let (outbound_tx, outbound_rx) = mpsc::channel(chan_cap);
    let (inbound_tx, inbound_rx) = mpsc::channel(chan_cap);
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<(Opcode, Bytes)>(32);
    let failure = Arc::new(FailureSignal::default());
    let power_save = Arc::new(super::PowerSaveState::default());
    let tasks = TaskTracker::new();

    tasks.spawn(run_ws_writer(
        writer,
        outbound_rx,
        ctrl_rx,
        failure.clone(),
        power_save.clone(),
        cancellation.clone(),
    ));
    tasks.spawn(run_ws_reader(
        reader,
        leftover,
        lease,
        routing.clone(),
        inbound_tx,
        ctrl_tx,
        READ_IDLE_TIMEOUT,
        failure.clone(),
        cancellation.clone(),
    ));

    setup_guard.disarm();
    Ok(Connection {
        lease,
        routing,
        account: Arc::new(StdMutex::new(account_val)),
        remote_address,
        transport: Transport::WebSocket,
        delivery_mode: DeliveryMode::Framed,
        mtu_automatic: false,
        mtu_ceiling: None,
        peers: None,
        inner: Arc::new(ConnectionInner {
            outbound: outbound_tx,
            inbound: Mutex::new(inbound_rx),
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

async fn read_http_upgrade_response<S>(
    stream: &mut S,
) -> Result<(StatusCode, HeaderMap, BytesMut), ClientError>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut buf = BytesMut::with_capacity(1024);
    let mut temp = [0_u8; 1024];
    loop {
        if let Some(split) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head_bytes = buf.split_to(split + 4);
            let head_str = std::str::from_utf8(&head_bytes[..split])
                .map_err(|_| ClientError::permanent("gateway returned non-UTF-8 HTTP header"))?;
            let mut lines = head_str.split("\r\n");
            let status_line = lines
                .next()
                .ok_or_else(|| ClientError::permanent("empty HTTP status line"))?;
            let code_str = status_line
                .split_whitespace()
                .nth(1)
                .ok_or_else(|| ClientError::permanent("malformed HTTP status line"))?;
            let status = StatusCode::from_bytes(code_str.as_bytes())
                .map_err(|_| ClientError::permanent("invalid HTTP status code"))?;
            let mut headers = HeaderMap::new();
            for line in lines {
                if line.is_empty() {
                    continue;
                }
                let Some((name, value)) = line.split_once(':') else {
                    return Err(ClientError::permanent("malformed HTTP response header"));
                };
                let hname = HeaderName::from_bytes(name.trim().as_bytes())
                    .map_err(|_| ClientError::permanent("invalid HTTP header name"))?;
                let hval = HeaderValue::from_str(value.trim())
                    .map_err(|_| ClientError::permanent("invalid HTTP header value"))?;
                headers.append(hname, hval);
            }
            return Ok((status, headers, buf));
        }
        if buf.len() >= MAX_HANDSHAKE_HEAD {
            return Err(ClientError::permanent(
                "WebSocket handshake response headers exceed maximum size",
            ));
        }
        let n = stream
            .read(&mut temp)
            .await
            .map_err(ClientError::unavailable)?;
        if n == 0 {
            return Err(ClientError::unavailable(
                "gateway closed connection during WebSocket handshake",
            ));
        }
        buf.extend_from_slice(&temp[..n]);
    }
}

fn header_has_token(headers: &HeaderMap, name: &str, expected: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|part| part.trim().eq_ignore_ascii_case(expected))
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty())
}

fn validate_ws_upgrade(
    status: StatusCode,
    headers: &HeaderMap,
    expected_accept: &str,
) -> Result<(), ClientError> {
    if status != StatusCode::SWITCHING_PROTOCOLS {
        let reason = header_str(headers, REASON_HEADER);
        if let Some(denial) = account_denial(status, reason) {
            return Err(denial);
        }
        let detail = match reason {
            Some(r) => format!("gateway returned HTTP {status} ({r})"),
            None => format!("gateway returned HTTP {status}"),
        };
        return match status {
            StatusCode::BAD_REQUEST
            | StatusCode::FORBIDDEN
            | StatusCode::NOT_FOUND
            | StatusCode::METHOD_NOT_ALLOWED
            | StatusCode::MISDIRECTED_REQUEST
            | StatusCode::NOT_IMPLEMENTED
            | StatusCode::HTTP_VERSION_NOT_SUPPORTED => Err(ClientError::unavailable(detail)),
            StatusCode::SERVICE_UNAVAILABLE if reason.is_some() => {
                Err(ClientError::Refused(detail))
            }
            StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_EARLY | StatusCode::TOO_MANY_REQUESTS => {
                Err(ClientError::retryable(detail))
            }
            s if s.is_server_error() => Err(ClientError::retryable(detail)),
            _ => Err(ClientError::permanent(detail)),
        };
    }

    let upgrade_ok = header_has_token(headers, "upgrade", "websocket");
    let conn_ok = header_has_token(headers, "connection", "upgrade");
    let accept_ok = header_str(headers, "sec-websocket-accept") == Some(expected_accept);
    if !upgrade_ok || !conn_ok || !accept_ok {
        return Err(ClientError::permanent(
            "gateway returned an invalid WebSocket 101 upgrade header",
        ));
    }
    if header_str(headers, frame::HEADER_VERSION) != Some(frame::VERSION) {
        return Err(ClientError::permanent(format!(
            "gateway selected Porta protocol {:?}, client requires {:?}",
            header_str(headers, frame::HEADER_VERSION),
            frame::VERSION
        )));
    }
    Ok(())
}

async fn run_ws_writer<W>(
    mut writer: W,
    mut outbound: mpsc::Receiver<Outbound>,
    mut ctrl: mpsc::Receiver<(Opcode, Bytes)>,
    failure: Arc<FailureSignal>,
    power_save: Arc<super::PowerSaveState>,
    cancellation: tokio_util::sync::CancellationToken,
) where
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut batch = Vec::with_capacity(WRITE_BATCH_MAX_BYTES + 2048);
    let ping_interval = || {
        if power_save.is_enabled() {
            POWER_SAVE_PING_INTERVAL
        } else {
            PING_INTERVAL
        }
    };
    let mut next_ping = TokioInstant::now() + jitter_keepalive(ping_interval());
    let mut chaff_remaining = STARTUP_CHAFF_BATCHES;

    let fail_with = |error: ClientError| {
        failure.set(error);
        cancellation.cancel();
    };

    loop {
        batch.clear();
        let mut pending_acks = Vec::with_capacity(WRITE_BATCH_MAX_PACKETS);
        let mut closing = false;

        tokio::select! {
            _ = cancellation.cancelled() => {
                let mut close_payload: Option<Bytes> = None;
                while let Ok((opcode, payload)) = ctrl.try_recv() {
                    if opcode == Opcode::Close {
                        close_payload = Some(payload);
                        break;
                    }
                }
                let payload = close_payload
                    .unwrap_or_else(|| Bytes::copy_from_slice(&1000_u16.to_be_bytes()));
                let mut mask = [0_u8; 4];
                rand::rng().fill_bytes(&mut mask);
                let _ = encode_frame(Opcode::Close, &payload, Some(mask), &mut batch);
                let _ = timeout(Duration::from_secs(2), async {
                    let _ = writer.write_all(&batch).await;
                    let _ = writer.flush().await;
                })
                .await;
                return;
            }
            Some((opcode, payload)) = ctrl.recv() => {
                if opcode == Opcode::Close {
                    closing = true;
                }
                let mut mask = [0_u8; 4];
                rand::rng().fill_bytes(&mut mask);
                if let Err(err) = encode_frame(opcode, &payload, Some(mask), &mut batch) {
                    fail_with(ClientError::permanent(err.to_string()));
                    return;
                }
            }
            _ = power_save.notified() => {
                next_ping = TokioInstant::now() + jitter_keepalive(ping_interval());
                continue;
            }
            _ = sleep_until(next_ping) => {
                next_ping = TokioInstant::now() + jitter_keepalive(ping_interval());
                let mut mask = [0_u8; 4];
                rand::rng().fill_bytes(&mut mask);
                let payload = random_ping_payload();
                let _ = encode_frame(Opcode::Ping, &payload, Some(mask), &mut batch);
            }
            item = outbound.recv() => {
                let Some(first) = item else {
                    return;
                };
                enqueue_outbound_frame(first, &mut batch, &mut pending_acks);
                while pending_acks.len() < WRITE_BATCH_MAX_PACKETS
                    && batch.len() < WRITE_BATCH_MAX_BYTES
                {
                    match outbound.try_recv() {
                        Ok(more) => enqueue_outbound_frame(more, &mut batch, &mut pending_acks),
                        Err(_) => break,
                    }
                }
                // Coalesce 1..=4 unsolicited RFC 6455 Pong chaff frames (each
                // <= 120 payload bytes per RFC 6455 §5.5, totaling up to ~500
                // bytes) into the same TLS record during early small handshake
                // packets (DNS, TCP SYN, inner TLS ClientHello) to smear record
                // sizes against DPI classifiers.
                if chaff_remaining > 0 && !batch.is_empty() && batch.len() < SMALL_BATCH_THRESHOLD {
                    chaff_remaining -= 1;
                    let mut count_seed = [0_u8; 1];
                    rand::rng().fill_bytes(&mut count_seed);
                    let frames = 1 + usize::from(count_seed[0]) % 4;
                    let mut random_buf = [0_u8; 128];
                    for _ in 0..frames {
                        rand::rng().fill_bytes(&mut random_buf);
                        let mask = [random_buf[0], random_buf[1], random_buf[2], random_buf[3]];
                        let pad_len = 16 + usize::from(random_buf[4]) % 105;
                        let _ = encode_frame(
                            Opcode::Pong,
                            &random_buf[5..5 + pad_len],
                            Some(mask),
                            &mut batch,
                        );
                    }
                }
            }
        }

        if batch.is_empty() {
            continue;
        }
        if closing {
            let _ = timeout(Duration::from_secs(2), async {
                let _ = writer.write_all(&batch).await;
                let _ = writer.flush().await;
            })
            .await;
            return;
        }
        let write_result: Result<(), ClientError> = tokio::select! {
            _ = cancellation.cancelled() => {
                for ack in pending_acks {
                    let _ = ack.send(Err(ClientError::Closed));
                }
                return;
            }
            res = timeout(Duration::from_secs(30), async {
                writer.write_all(&batch).await?;
                writer.flush().await
            }) => match res {
                Ok(Ok(())) => Ok(()),
                Ok(Err(io_err)) => Err(ClientError::retryable(io_err)),
                Err(_) => Err(ClientError::retryable("WebSocket write timed out")),
            },
        };
        match write_result {
            Ok(()) => {
                for ack in pending_acks {
                    let _ = ack.send(Ok(()));
                }
            }
            Err(err) => {
                fail_with(err.clone());
                for ack in pending_acks {
                    let _ = ack.send(Err(err.clone()));
                }
                return;
            }
        }
    }
}

fn enqueue_outbound_frame(
    item: Outbound,
    batch: &mut Vec<u8>,
    acks: &mut Vec<tokio::sync::oneshot::Sender<Result<(), ClientError>>>,
) {
    match item {
        Outbound::Packet { packet, result } => {
            let mut mask = [0_u8; 4];
            rand::rng().fill_bytes(&mut mask);
            match encode_frame(Opcode::Binary, &packet, Some(mask), batch) {
                Ok(()) => acks.push(result),
                Err(err) => {
                    let _ = result.send(Err(ClientError::permanent(err.to_string())));
                }
            }
        }
        Outbound::PacketNoAck { packet } => {
            let mut mask = [0_u8; 4];
            rand::rng().fill_bytes(&mut mask);
            let _ = encode_frame(Opcode::Binary, &packet, Some(mask), batch);
        }
        Outbound::Datagram { result, .. } => {
            let _ = result.send(Err(ClientError::permanent(
                "invalid outbound operation for WebSocket",
            )));
        }
        Outbound::Capsule { result, .. } | Outbound::CapsuleBatch { result, .. } => {
            let _ = result.send(Err(ClientError::permanent(
                "invalid outbound operation for WebSocket",
            )));
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_ws_reader<R>(
    mut reader: R,
    mut buffer: BytesMut,
    lease: super::Lease,
    routing: super::Routing,
    inbound: mpsc::Sender<Inbound>,
    ctrl: mpsc::Sender<(Opcode, Bytes)>,
    idle_timeout: Duration,
    failure: Arc<FailureSignal>,
    cancellation: tokio_util::sync::CancellationToken,
) where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut chunk = [0_u8; 16 * 1024];
    let mut fragment_accumulator: Option<Vec<u8>> = None;
    let fail = |err: ClientError| {
        if failure.set(err.clone()) {
            let _ = inbound.try_send(Inbound::Failure(err));
        }
        cancellation.cancel();
    };

    loop {
        loop {
            match decode_frame(&buffer, false) {
                Ok(Some((frame, consumed))) => {
                    buffer.advance(consumed);
                    let completed_binary = match frame.opcode {
                        Opcode::Binary => {
                            if fragment_accumulator.is_some() {
                                fail(ClientError::retryable(
                                    "gateway sent new WebSocket binary frame before FIN",
                                ));
                                return;
                            }
                            if frame.fin {
                                Some(frame.payload)
                            } else {
                                fragment_accumulator = Some(frame.payload);
                                None
                            }
                        }
                        Opcode::Continuation => {
                            let Some(acc) = fragment_accumulator.as_mut() else {
                                fail(ClientError::retryable(
                                    "gateway sent unexpected WebSocket continuation frame",
                                ));
                                return;
                            };
                            if acc.len().saturating_add(frame.payload.len()) > MAX_WS_FRAME_PAYLOAD
                            {
                                fail(ClientError::retryable(
                                    "gateway sent oversized fragmented WebSocket message",
                                ));
                                return;
                            }
                            acc.extend_from_slice(&frame.payload);
                            if frame.fin {
                                fragment_accumulator.take()
                            } else {
                                None
                            }
                        }
                        Opcode::Ping => {
                            tokio::select! {
                                _ = cancellation.cancelled() => return,
                                _ = ctrl.send((Opcode::Pong, Bytes::from(frame.payload))) => {}
                            }
                            None
                        }
                        Opcode::Pong => None,
                        Opcode::Close => {
                            let close_code = (frame.payload.len() >= 2)
                                .then(|| u16::from_be_bytes([frame.payload[0], frame.payload[1]]));
                            let echo_code = close_code.unwrap_or(1000);
                            let _ = ctrl.try_send((
                                Opcode::Close,
                                Bytes::copy_from_slice(&echo_code.to_be_bytes()),
                            ));
                            if matches!(close_code, Some(1000 | 1001) | None) {
                                let err = ClientError::retryable(
                                    "gateway closed WebSocket tunnel (going away)",
                                );
                                if failure.set_peer_shutdown(err.clone()) {
                                    let _ = inbound.try_send(Inbound::Failure(err));
                                }
                                cancellation.cancel();
                            } else {
                                fail(ClientError::retryable("gateway closed WebSocket tunnel"));
                            }
                            return;
                        }
                        Opcode::Text => {
                            fail(ClientError::retryable(
                                "gateway sent unexpected non-binary WebSocket frame",
                            ));
                            return;
                        }
                    };
                    if let Some(payload) = completed_binary {
                        if payload.is_empty() || payload.len() > usize::from(lease.mtu) {
                            continue;
                        }
                        let Ok(info) = porta_wire::ip::parse_ip(&payload) else {
                            continue;
                        };
                        if !lease.owns(info.destination) && !routing.serves(info.destination) {
                            continue;
                        }
                        tokio::select! {
                            _ = cancellation.cancelled() => return,
                            res = inbound.send(Inbound::Packet(Bytes::from(payload))) => {
                                if res.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    fail(ClientError::retryable(format!(
                        "WebSocket frame protocol error: {err}"
                    )));
                    return;
                }
            }
        }

        let read_res = tokio::select! {
            _ = cancellation.cancelled() => return,
            res = timeout(idle_timeout, reader.read(&mut chunk)) => match res {
                Ok(res) => res,
                Err(_) => {
                    fail(ClientError::retryable(
                        "WebSocket tunnel timed out waiting for peer",
                    ));
                    return;
                }
            },
        };
        match read_res {
            Ok(0) => {
                fail(ClientError::retryable("WebSocket tunnel stream ended"));
                return;
            }
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            Err(err) => {
                fail(ClientError::retryable(err));
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_accept_vector_matches() {
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn upgrade_validation_maps_overload_503_to_refused() {
        let mut headers = HeaderMap::new();
        headers.insert(REASON_HEADER, "server-overloaded".parse().unwrap());
        let err =
            validate_ws_upgrade(StatusCode::SERVICE_UNAVAILABLE, &headers, "unused").unwrap_err();
        assert!(matches!(err, ClientError::Refused(_)));

        // Cloudflare 520-530 origin errors and WAF headerless 403 must remain retryable for multi-gateway failover.
        let empty = HeaderMap::new();
        for code in [403_u16, 520, 521, 522, 524, 530] {
            let err = validate_ws_upgrade(StatusCode::from_u16(code).unwrap(), &empty, "unused")
                .unwrap_err();
            assert!(err.is_retryable(), "HTTP {code} must be retryable: {err:?}");
        }
        let unauth = validate_ws_upgrade(StatusCode::UNAUTHORIZED, &empty, "unused").unwrap_err();
        assert!(matches!(unauth, ClientError::Permanent(_)));
    }

    #[tokio::test]
    async fn reader_detects_silent_tcp_blackhole_and_replies_to_pings() {
        let (mut server_io, client_reader) = tokio::io::duplex(4096);
        let lease = super::super::Lease {
            address: "10.66.0.2/24".parse().unwrap(),
            gateway: Some("10.66.0.1".parse().unwrap()),
            dns: None,
            mtu: 1400,
            address6: None,
        };
        let (inbound_tx, mut inbound_rx) = mpsc::channel(8);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel(8);
        let failure = Arc::new(FailureSignal::default());
        let cancellation = tokio_util::sync::CancellationToken::new();

        let reader_task = tokio::spawn(run_ws_reader(
            client_reader,
            BytesMut::new(),
            lease,
            super::super::Routing::default(),
            inbound_tx,
            ctrl_tx,
            Duration::from_millis(60),
            failure.clone(),
            cancellation.clone(),
        ));

        // Send an unmasked server Ping frame and verify Pong is queued and extends deadline.
        let mut ping_wire = Vec::new();
        encode_frame(Opcode::Ping, b"hb", None, &mut ping_wire).unwrap();
        server_io.write_all(&ping_wire).await.unwrap();
        let (op, payload) = timeout(Duration::from_secs(1), ctrl_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(op, Opcode::Pong);
        assert_eq!(&payload[..], b"hb");

        // Now keep server_io open without sending anything (simulating GFW TCP blackhole).
        reader_task.await.unwrap();
        assert!(cancellation.is_cancelled());
        let recorded = failure.current().expect("blackhole failure recorded");
        assert!(recorded.is_retryable());
        assert!(recorded.to_string().contains("timed out"));
        assert!(matches!(
            inbound_rx.try_recv(),
            Ok(Inbound::Failure(ClientError::Retryable(_)))
        ));
    }

    #[tokio::test]
    async fn writer_coalesces_startup_chaff_and_randomizes_ping_payloads() {
        let mut distinct_lengths = std::collections::HashSet::new();
        for _ in 0..32 {
            let p = random_ping_payload();
            assert!((8..=55).contains(&p.len()));
            assert_ne!(&p[..], b"porta");
            distinct_lengths.insert(p.len());
            let j = jitter_keepalive(Duration::from_secs(25));
            assert!(j >= Duration::from_millis(18_700) && j <= Duration::from_millis(28_200));
        }
        assert!(distinct_lengths.len() > 2);

        let (mut server_io, client_writer) = tokio::io::duplex(8192);
        let (outbound_tx, outbound_rx) = mpsc::channel(8);
        let (_ctrl_tx, ctrl_rx) = mpsc::channel(8);
        let failure = Arc::new(FailureSignal::default());
        let cancellation = tokio_util::sync::CancellationToken::new();
        let writer_task = tokio::spawn(run_ws_writer(
            client_writer,
            outbound_rx,
            ctrl_rx,
            failure,
            Arc::new(super::super::PowerSaveState::default()),
            cancellation.clone(),
        ));

        let mut pkt = vec![0_u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40_u16.to_be_bytes());
        let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
        outbound_tx
            .send(Outbound::Packet {
                packet: Bytes::from(pkt.clone()),
                result: ack_tx,
            })
            .await
            .unwrap();
        ack_rx.await.unwrap().unwrap();

        let mut wire = BytesMut::with_capacity(512);
        let n = server_io.read_buf(&mut wire).await.unwrap();
        assert!(n > 46 + 12, "coalesced TLS write includes startup chaff");
        let (first, c1) = decode_frame(&wire, true).unwrap().unwrap();
        wire.advance(c1);
        let (second, _) = decode_frame(&wire, true).unwrap().unwrap();
        assert_eq!(first.opcode, Opcode::Binary);
        assert_eq!(first.payload, pkt);
        assert_eq!(second.opcode, Opcode::Pong);
        assert!((16..=120).contains(&second.payload.len()));

        cancellation.cancel();
        writer_task.await.unwrap();
    }

    #[test]
    fn upgrade_validator_accepts_split_connection_and_upgrade_headers() {
        let accept = ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==");
        let mut headers = HeaderMap::new();
        headers.append("connection", "keep-alive".parse().unwrap());
        headers.append("connection", "Upgrade".parse().unwrap());
        headers.append("upgrade", "h2c".parse().unwrap());
        headers.append("upgrade", "websocket".parse().unwrap());
        headers.insert("sec-websocket-accept", accept.parse().unwrap());
        headers.insert(frame::HEADER_VERSION, frame::VERSION.parse().unwrap());
        validate_ws_upgrade(StatusCode::SWITCHING_PROTOCOLS, &headers, &accept).unwrap();
    }
}
