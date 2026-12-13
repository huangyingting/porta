use anyhow::{Context as _, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures_util::future::BoxFuture;
use http::{HeaderMap, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming, SizeHint};
use hyper_util::rt::TokioIo;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::http_handler::EffectiveClientAddress;
use crate::server::{plain_response, BoxError, Handler, RequestLifetime, ResponseBody};
use crate::transport::http3::{
    address_response, append_ip_capsule, clamp_packet_mss, decode_ip_bytes, inject_packet,
    take_capsule, unsolicited_assignment,
};
use crate::transport::session::{
    bearer_token, client_version, fragment_ipv4, icmp_fragmentation_needed, is_masque_path,
    is_standard_request, parse_lane_config, set_account_headers, AuthenticationRequest,
    DenialReason, DeviceProof, LaneConfig, LeaseError, MtuError, OpenSessionError,
    OpenSessionRequest, RouteError, RouteKind, Services, Session, BATCH_BYTES, CONTENT_TYPE,
    HEADER_ADDRESS6, HEADER_LANE, HEADER_LANES, HEADER_LANE_SESSION, HEADER_MAX_VERSION,
    HEADER_MIN_VERSION, HEADER_VERSION, MASQUE_AUTH_PATH, PACKET_BATCH, PROTOCOL_VERSION,
    REASON_HEADER, TUNNEL_PATH,
};
use crate::wire::ip::parse_ip;
use crate::wire::masque::{
    decode_address_assign, decode_route_advertisement, CAPSULE_ADDRESS_ASSIGN,
    CAPSULE_ADDRESS_REQUEST, CAPSULE_DATAGRAM, CAPSULE_ROUTE_ADVERTISEMENT, MAX_CAPSULE_SIZE,
};

const CAPSULE_PROTOCOL: &str = "capsule-protocol";
static ICMP_IDENTIFICATION: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
pub struct Http2Config {
    pub mtu: u16,
    pub dns: Option<std::net::Ipv4Addr>,
    pub keepalive_interval: Duration,
    pub response_queue_chunks: usize,
    pub ws_path: String,
    pub camouflage_stealth: bool,
}

impl Default for Http2Config {
    fn default() -> Self {
        Self {
            mtu: 1400,
            dns: None,
            keepalive_interval: Duration::from_secs(20),
            response_queue_chunks: 32,
            ws_path: porta_wire::ws::WS_TUNNEL_PATH.to_owned(),
            camouflage_stealth: false,
        }
    }
}

pub struct Http2Handler {
    services: Arc<Services>,
    config: Http2Config,
}

impl Http2Handler {
    pub fn new(services: Arc<Services>, config: Http2Config) -> Result<Self> {
        if !(576..=9000).contains(&config.mtu) {
            anyhow::bail!("MTU {} is outside 576..9000", config.mtu);
        }
        if config.keepalive_interval.is_zero() {
            anyhow::bail!("HTTP/2 keepalive interval must be positive");
        }
        if config.response_queue_chunks == 0 {
            anyhow::bail!("HTTP/2 response queue must be non-empty");
        }
        if !porta_wire::manifest::valid_ws_path(&config.ws_path) {
            anyhow::bail!("invalid WebSocket tunnel path {:?}", config.ws_path);
        }
        Ok(Self { services, config })
    }

    async fn handle(
        self: Arc<Self>,
        request: Request<Incoming>,
        peer: SocketAddr,
    ) -> Result<Response<ResponseBody>> {
        if is_masque_path(request.uri().path()) {
            return self.handle_masque(request, peer).await;
        }
        if request.uri().path() == self.config.ws_path {
            return self.handle_websocket(request, peer).await;
        }
        if request.uri().path() != TUNNEL_PATH {
            return Ok(plain_response(StatusCode::NOT_FOUND, "not found\n"));
        }
        let stealth = self.config.camouflage_stealth;
        if request.method() != http::Method::POST {
            if stealth {
                return Ok(plain_response(StatusCode::NOT_FOUND, "not found\n"));
            }
            let mut response =
                plain_response(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed\n");
            response
                .headers_mut()
                .insert(http::header::ALLOW, http::HeaderValue::from_static("POST"));
            return Ok(response);
        }
        if request.version() < Version::HTTP_2 {
            if stealth {
                return Ok(plain_response(StatusCode::NOT_FOUND, "not found\n"));
            }
            return Ok(plain_response(
                StatusCode::HTTP_VERSION_NOT_SUPPORTED,
                "HTTP/2 or HTTP/3 is required\n",
            ));
        }
        if !protocol_version_supported(request.headers()) {
            if stealth {
                return Ok(plain_response(StatusCode::NOT_FOUND, "not found\n"));
            }
            return Ok(version_error_response());
        }
        if media_type(request.headers()) != Some(CONTENT_TYPE) {
            if stealth {
                return Ok(plain_response(StatusCode::NOT_FOUND, "not found\n"));
            }
            return Ok(plain_response(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported content type\n",
            ));
        }
        let lanes = match parse_lane_config(request.headers()) {
            Ok(lanes) => lanes,
            Err(error) => {
                if stealth {
                    return Ok(plain_response(StatusCode::NOT_FOUND, "not found\n"));
                }
                return Ok(plain_response(
                    StatusCode::BAD_REQUEST,
                    match error {
                        crate::transport::session::LaneConfigError::Session => {
                            "invalid tunnel lane session\n"
                        }
                        crate::transport::session::LaneConfigError::Index => {
                            "invalid tunnel lane index\n"
                        }
                        crate::transport::session::LaneConfigError::Count => {
                            "invalid tunnel lane count\n"
                        }
                    },
                ));
            }
        };
        let token = match bearer_token(request.headers()) {
            Ok(token) => token,
            Err(_) => {
                self.services.metrics.authentication_failed();
                if stealth {
                    return Ok(plain_response(StatusCode::NOT_FOUND, "not found\n"));
                }
                return Ok(unauthorized_response());
            }
        };
        let authentication = AuthenticationRequest {
            bearer_token: token,
            proof: DeviceProof::from_headers(request.headers()),
            method: request.method().clone(),
            path: request.uri().path().to_owned(),
            peer: request
                .extensions()
                .get::<EffectiveClientAddress>()
                .map_or(peer, |address| SocketAddr::new(address.0, peer.port())),
            standard: false,
            client_version: client_version(request.headers()),
        };
        let session = match self
            .services
            .open(OpenSessionRequest {
                authentication,
                group_id: Some(lanes.session_id.clone()),
                route: RouteKind::Http2Lane {
                    session_id: lanes.session_id.clone(),
                    lane: lanes.index,
                    lanes: lanes.count,
                    backend_connection: peer.to_string(),
                },
                transport: format!("{:?}", request.version()),
            })
            .await
        {
            Ok(session) => session,
            Err(error) => return Ok(open_error_response_with_stealth(error, stealth)),
        };
        if session.collapsed_backend {
            tracing::warn!(
                address = %session.lease.address,
                session = %lanes.session_id,
                "HTTP/2 fallback lanes share a backend TCP connection; reverse-proxy multiplexing restores head-of-line blocking"
            );
        }

        let (sender, receiver) = mpsc::channel(self.config.response_queue_chunks);
        sender
            .try_send(porta_client::tunnel::h2_chaff_frame(24))
            .expect("new response queue has room for initial frame");
        let cancellation = session.cancellation.clone();
        let body = ChannelBody {
            receiver,
            cancellation,
        }
        .boxed();
        let response = success_response(&session, &lanes, self.config.mtu, self.config.dns, body);
        let config = self.config.clone();
        tokio::spawn(async move {
            if let Err(error) = run_tunnel(request.into_body(), session, sender, config).await {
                tracing::debug!(%peer, %error, "HTTP/2 tunnel stopped");
            }
        });
        Ok(response)
    }

    async fn handle_masque(
        self: Arc<Self>,
        mut request: Request<Incoming>,
        peer: SocketAddr,
    ) -> Result<Response<ResponseBody>> {
        let stealth = self.config.camouflage_stealth;
        if request.version() != Version::HTTP_2 {
            if stealth {
                return Ok(plain_response(StatusCode::NOT_FOUND, "not found\n"));
            }
            return Ok(plain_response(
                StatusCode::HTTP_VERSION_NOT_SUPPORTED,
                "CONNECT-IP requires HTTP/2\n",
            ));
        }
        if request.method() != http::Method::CONNECT
            || request
                .extensions()
                .get::<hyper::ext::Protocol>()
                .map(hyper::ext::Protocol::as_str)
                != Some("connect-ip")
        {
            if stealth {
                return Ok(plain_response(StatusCode::NOT_FOUND, "not found\n"));
            }
            return Ok(plain_response(
                StatusCode::BAD_REQUEST,
                "invalid CONNECT-IP request\n",
            ));
        }
        if request
            .headers()
            .get(CAPSULE_PROTOCOL)
            .and_then(|value| value.to_str().ok())
            != Some("?1")
        {
            if stealth {
                return Ok(plain_response(StatusCode::NOT_FOUND, "not found\n"));
            }
            return Ok(plain_response(
                StatusCode::BAD_REQUEST,
                "Capsule-Protocol is required\n",
            ));
        }
        let standard = is_standard_request(request.headers());
        if !standard && !protocol_version_supported(request.headers()) {
            if stealth {
                return Ok(plain_response(StatusCode::NOT_FOUND, "not found\n"));
            }
            return Ok(version_error_response());
        }
        let token = match bearer_token(request.headers()) {
            Ok(token) => token,
            Err(_) => {
                self.services.metrics.authentication_failed();
                if stealth {
                    return Ok(plain_response(StatusCode::NOT_FOUND, "not found\n"));
                }
                return Ok(unauthorized_response());
            }
        };
        let authentication = AuthenticationRequest {
            bearer_token: token,
            proof: if standard {
                DeviceProof::standard()
            } else {
                DeviceProof::from_headers(request.headers())
            },
            method: request.method().clone(),
            path: MASQUE_AUTH_PATH.to_owned(),
            peer: request
                .extensions()
                .get::<EffectiveClientAddress>()
                .map_or(peer, |address| SocketAddr::new(address.0, peer.port())),
            standard,
            client_version: client_version(request.headers()),
        };
        let session = match self
            .services
            .open(OpenSessionRequest {
                authentication,
                group_id: None,
                route: RouteKind::ConnectIp,
                transport: "masque-h2-capsule".to_owned(),
            })
            .await
        {
            Ok(session) => session,
            Err(error) => return Ok(open_error_response_with_stealth(error, stealth)),
        };

        let upgrade = hyper::upgrade::on(&mut request);
        let lifetime = request.extensions_mut().remove::<RequestLifetime>();
        let mut response = masque_success_response(
            self.config.mtu,
            self.config.dns,
            Full::new(Bytes::new())
                .map_err(|never| -> BoxError { match never {} })
                .boxed(),
        );
        set_account_headers(response.headers_mut(), &session.account);
        session.routing.set_headers(response.headers_mut());
        let mtu = self.config.mtu;
        tokio::spawn(async move {
            let _lifetime = lifetime;
            match upgrade.await {
                Ok(stream) => {
                    if let Err(error) = run_masque_tunnel(TokioIo::new(stream), session, mtu).await
                    {
                        tracing::debug!(%peer, %error, "HTTP/2 CONNECT-IP tunnel stopped");
                    }
                }
                Err(error) => {
                    tracing::debug!(%peer, %error, "HTTP/2 CONNECT-IP upgrade failed");
                }
            }
        });
        Ok(response)
    }

    async fn handle_websocket(
        self: Arc<Self>,
        mut request: Request<Incoming>,
        peer: SocketAddr,
    ) -> Result<Response<ResponseBody>> {
        let stealth = self.config.camouflage_stealth;
        if request.method() != http::Method::GET {
            if stealth {
                return Ok(plain_response(StatusCode::NOT_FOUND, "not found\n"));
            }
            let mut response =
                plain_response(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed\n");
            response
                .headers_mut()
                .insert(http::header::ALLOW, http::HeaderValue::from_static("GET"));
            return Ok(response);
        }
        if request.version() != Version::HTTP_11 {
            if stealth {
                return Ok(plain_response(StatusCode::NOT_FOUND, "not found\n"));
            }
            return Ok(plain_response(
                StatusCode::HTTP_VERSION_NOT_SUPPORTED,
                "WebSocket tunnel requires HTTP/1.1 Upgrade\n",
            ));
        }
        let connection_ok = request
            .headers()
            .get(http::header::CONNECTION)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
            });
        let upgrade_ok = request
            .headers()
            .get(http::header::UPGRADE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("websocket"));
        let ws_version_ok = request
            .headers()
            .get("sec-websocket-version")
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.trim() == "13");
        let ws_key = request
            .headers()
            .get("sec-websocket-key")
            .and_then(|value| value.to_str().ok())
            .map(str::trim)
            .filter(|key| {
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, *key)
                    .is_ok_and(|decoded| decoded.len() == 16)
            })
            .map(str::to_owned);
        let Some(ws_key) = ws_key.filter(|_| connection_ok && upgrade_ok && ws_version_ok) else {
            if stealth {
                return Ok(plain_response(StatusCode::NOT_FOUND, "not found\n"));
            }
            return Ok(plain_response(
                StatusCode::BAD_REQUEST,
                "invalid WebSocket upgrade headers\n",
            ));
        };
        if !protocol_version_supported(request.headers()) {
            if stealth {
                return Ok(plain_response(StatusCode::NOT_FOUND, "not found\n"));
            }
            return Ok(version_error_response());
        }
        let token = match bearer_token(request.headers()) {
            Ok(token) => token,
            Err(_) => {
                self.services.metrics.authentication_failed();
                if stealth {
                    return Ok(plain_response(StatusCode::NOT_FOUND, "not found\n"));
                }
                return Ok(unauthorized_response());
            }
        };
        let authentication = AuthenticationRequest {
            bearer_token: token,
            proof: DeviceProof::from_headers(request.headers()),
            method: request.method().clone(),
            path: request.uri().path().to_owned(),
            peer: request
                .extensions()
                .get::<EffectiveClientAddress>()
                .map_or(peer, |address| SocketAddr::new(address.0, peer.port())),
            standard: false,
            client_version: client_version(request.headers()),
        };
        let session = match self
            .services
            .open(OpenSessionRequest {
                authentication,
                group_id: None,
                route: RouteKind::ConnectIp,
                transport: "websocket".to_owned(),
            })
            .await
        {
            Ok(session) => session,
            Err(error) => return Ok(open_error_response_with_stealth(error, stealth)),
        };

        let accept = porta_client::tunnel::ws::ws_accept_key(&ws_key);
        let upgrade = hyper::upgrade::on(&mut request);
        let lifetime = request.extensions_mut().remove::<RequestLifetime>();
        let mut response = Response::new(
            Full::new(Bytes::new())
                .map_err(|never| -> BoxError { match never {} })
                .boxed(),
        );
        *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        {
            let headers = response.headers_mut();
            headers.insert(
                http::header::UPGRADE,
                http::HeaderValue::from_static("websocket"),
            );
            headers.insert(
                http::header::CONNECTION,
                http::HeaderValue::from_static("Upgrade"),
            );
            headers.insert("Sec-WebSocket-Accept", accept.parse().unwrap());
            headers.insert(
                http::header::CACHE_CONTROL,
                http::HeaderValue::from_static("no-store"),
            );
            headers.insert(
                "X-Content-Type-Options",
                http::HeaderValue::from_static("nosniff"),
            );
            headers.insert(
                "Referrer-Policy",
                http::HeaderValue::from_static("no-referrer"),
            );
            set_version_headers(headers);
            headers.insert("X-Porta-Address", session.lease.prefix().parse().unwrap());
            headers.insert(
                "X-Porta-Gateway",
                session.lease.gateway.to_string().parse().unwrap(),
            );
            if let Some(ipv6) = session.lease.ipv6 {
                headers.insert(
                    HEADER_ADDRESS6,
                    format!("{}/128", ipv6.address).parse().unwrap(),
                );
            }
            headers.insert("X-Porta-MTU", self.config.mtu.to_string().parse().unwrap());
            if let Some(dns) = self.config.dns {
                headers.insert("X-Porta-DNS", dns.to_string().parse().unwrap());
            }
            set_account_headers(headers, &session.account);
            session.routing.set_headers(headers);
        }
        let mtu = self.config.mtu;
        let keepalive = self.config.keepalive_interval;
        tokio::spawn(async move {
            let _lifetime = lifetime;
            match upgrade.await {
                Ok(stream) => {
                    if let Err(error) =
                        run_ws_tunnel(TokioIo::new(stream), session, mtu, keepalive).await
                    {
                        tracing::debug!(%peer, %error, "WebSocket tunnel stopped");
                    }
                }
                Err(error) => {
                    tracing::debug!(%peer, %error, "WebSocket upgrade failed");
                }
            }
        });
        Ok(response)
    }
}

impl Handler for Http2Handler {
    fn call(
        self: Arc<Self>,
        request: Request<Incoming>,
        peer: SocketAddr,
    ) -> BoxFuture<'static, Result<Response<ResponseBody>>> {
        Box::pin(async move { self.handle(request, peer).await })
    }
}

fn protocol_version_supported(headers: &HeaderMap) -> bool {
    headers
        .get(HEADER_VERSION)
        .and_then(|value| value.to_str().ok())
        == Some(PROTOCOL_VERSION)
}

fn media_type(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::trim)
}

fn set_version_headers(headers: &mut HeaderMap) {
    headers.insert(HEADER_VERSION, PROTOCOL_VERSION.parse().unwrap());
    headers.insert(HEADER_MIN_VERSION, PROTOCOL_VERSION.parse().unwrap());
    headers.insert(HEADER_MAX_VERSION, PROTOCOL_VERSION.parse().unwrap());
}

fn version_error_response() -> Response<ResponseBody> {
    let mut response = plain_response(
        StatusCode::UPGRADE_REQUIRED,
        "unsupported Porta protocol version\n",
    );
    set_version_headers(response.headers_mut());
    response
}

fn unauthorized_response() -> Response<ResponseBody> {
    let mut response = plain_response(StatusCode::UNAUTHORIZED, "unauthorized\n");
    response
        .headers_mut()
        .insert(http::header::WWW_AUTHENTICATE, porta_authenticate_header());
    response
}

fn porta_authenticate_header() -> http::HeaderValue {
    http::HeaderValue::from_str(&["Bearer", " realm=\"porta\""].concat())
        .expect("static authentication challenge is valid")
}

fn open_error_response_with_stealth(
    error: OpenSessionError,
    stealth: bool,
) -> Response<ResponseBody> {
    if stealth && matches!(error, OpenSessionError::Unauthorized) {
        return plain_response(StatusCode::NOT_FOUND, "not found\n");
    }
    open_error_response(error)
}

fn open_error_response(error: OpenSessionError) -> Response<ResponseBody> {
    match error {
        OpenSessionError::Unauthorized => unauthorized_response(),
        OpenSessionError::Forbidden(reason) => {
            let body = match reason {
                DenialReason::AccountExpired => "account-expired\n",
                DenialReason::QuotaExceeded => "quota-exceeded\n",
                DenialReason::DevicePending => "device-pending\n",
                DenialReason::EnrollmentClosed => "enrollment-closed\n",
                DenialReason::DeviceDenied => "device-denied\n",
                DenialReason::StandardClientsDisabled => "standard-clients-disabled\n",
                DenialReason::ClientOutdated => "client-outdated\n",
                DenialReason::HardwareRequired => "hardware-required\n",
            };
            let mut response = plain_response(StatusCode::FORBIDDEN, body);
            response.headers_mut().insert(
                REASON_HEADER,
                http::HeaderValue::from_static(reason.as_str()),
            );
            response
        }
        OpenSessionError::RateLimited {
            retry_after_seconds,
        } => {
            let mut response = plain_response(
                StatusCode::TOO_MANY_REQUESTS,
                "too many authentication attempts\n",
            );
            response.headers_mut().insert(
                http::header::RETRY_AFTER,
                retry_after_seconds.to_string().parse().unwrap(),
            );
            response
        }
        OpenSessionError::Unavailable(message) => {
            let mut response = plain_response(StatusCode::SERVICE_UNAVAILABLE, message);
            response.headers_mut().insert(
                http::header::RETRY_AFTER,
                http::HeaderValue::from_static("5"),
            );
            if let Ok(value) = http::HeaderValue::from_str(message) {
                response.headers_mut().insert(REASON_HEADER, value);
            }
            response
        }
        OpenSessionError::Lease(LeaseError::Exhausted | LeaseError::Internal) => plain_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "no tunnel addresses available\n",
        ),
        OpenSessionError::Route(RouteError::Conflict) => {
            plain_response(StatusCode::CONFLICT, "invalid tunnel lane group\n")
        }
        OpenSessionError::Route(RouteError::Unavailable) => plain_response(
            StatusCode::SERVICE_UNAVAILABLE,
            "packet router unavailable\n",
        ),
    }
}

fn success_response(
    session: &Session,
    lanes: &LaneConfig,
    mtu: u16,
    dns: Option<std::net::Ipv4Addr>,
    body: ResponseBody,
) -> Response<ResponseBody> {
    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static(CONTENT_TYPE),
    );
    headers.insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    headers.insert(
        "X-Content-Type-Options",
        http::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        "Referrer-Policy",
        http::HeaderValue::from_static("no-referrer"),
    );
    set_version_headers(headers);
    headers.insert("X-Porta-Address", session.lease.prefix().parse().unwrap());
    headers.insert(
        "X-Porta-Gateway",
        session.lease.gateway.to_string().parse().unwrap(),
    );
    if let Some(ipv6) = session.lease.ipv6 {
        headers.insert(
            HEADER_ADDRESS6,
            format!("{}/128", ipv6.address).parse().unwrap(),
        );
    }
    headers.insert("X-Porta-MTU", mtu.to_string().parse().unwrap());
    headers.insert(HEADER_LANE_SESSION, lanes.session_id.parse().unwrap());
    headers.insert(HEADER_LANE, lanes.index.to_string().parse().unwrap());
    headers.insert(HEADER_LANES, lanes.count.to_string().parse().unwrap());
    set_account_headers(headers, &session.account);
    session.routing.set_headers(headers);
    if let Some(dns) = dns {
        headers.insert("X-Porta-DNS", dns.to_string().parse().unwrap());
    }
    response
}

fn masque_success_response(
    mtu: u16,
    dns: Option<std::net::Ipv4Addr>,
    body: ResponseBody,
) -> Response<ResponseBody> {
    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(CAPSULE_PROTOCOL, http::HeaderValue::from_static("?1"));
    headers.insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    headers.insert(
        "X-Content-Type-Options",
        http::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        "Referrer-Policy",
        http::HeaderValue::from_static("no-referrer"),
    );
    set_version_headers(headers);
    headers.insert("X-Porta-MTU", mtu.to_string().parse().unwrap());
    if let Some(dns) = dns {
        headers.insert("X-Porta-DNS", dns.to_string().parse().unwrap());
    }
    response
}

async fn run_masque_tunnel<I>(io: I, session: Session, mtu: u16) -> Result<()>
where
    I: AsyncRead + AsyncWrite + Unpin,
{
    let (mut reader, mut writer) = tokio::io::split(io);
    let mut input = BytesMut::with_capacity(usize::from(mtu) * 2);
    let mut read_buffer = vec![0_u8; usize::from(mtu) * 2 + 256];
    let mut assigned = false;
    let mut downlink_ready = false;
    let mut icmp_after = Instant::now();
    // Standard clients may wait for the proxy to assign addresses unasked.
    if session.proof.is_standard() {
        let control = unsolicited_assignment(&session.lease, &session.routing)?;
        write_masque_output(&mut writer, &control, &session).await?;
        assigned = true;
        downlink_ready = true;
    }
    loop {
        if session.cancellation.is_cancelled() {
            return Ok(());
        }
        tokio::select! {
            _ = session.cancellation.cancelled() => return Ok(()),
            size = reader.read(&mut read_buffer) => {
                let size = size?;
                if size == 0 {
                    return Ok(());
                }
                input.extend_from_slice(&read_buffer[..size]);
                while let Some((capsule_type, value)) = take_capsule(&mut input)? {
                    match capsule_type {
                        CAPSULE_ADDRESS_REQUEST => {
                            let (response, now_assigned) =
                                address_response(&session.lease, &session.routing, assigned, &value)?;
                            assigned = now_assigned;
                            downlink_ready = downlink_ready || now_assigned;
                            write_masque_output(&mut writer, &response, &session).await?;
                        }
                        CAPSULE_DATAGRAM => {
                            if !assigned {
                                session.services().metrics.dropped_from_client();
                            } else if let Ok(packet) = decode_ip_bytes(value) {
                                inject_packet(&session, packet, mtu).await?;
                            } else {
                                session.services().metrics.dropped_from_client();
                            }
                        }
                        CAPSULE_ADDRESS_ASSIGN => {
                            decode_address_assign(&value).map_err(anyhow::Error::new)?;
                        }
                        CAPSULE_ROUTE_ADVERTISEMENT => {
                            decode_route_advertisement(&value).map_err(anyhow::Error::new)?;
                        }
                        _ => {}
                    }
                }
                if input.len() > MAX_CAPSULE_SIZE + 16 {
                    anyhow::bail!("CONNECT-IP capsule buffer exceeded its limit");
                }
            }
            packet = session.downlink.next_packet(), if downlink_ready => {
                let packet = packet.ok_or_else(|| anyhow::anyhow!("packet router closed"))?;
                send_masque_downlink(&session, packet, mtu, &mut writer, &mut icmp_after).await?;
            }
        }
    }
}

async fn prepare_downlink_packet(
    session: &Session,
    packet: Bytes,
    mtu_usize: usize,
    icmp_after: &mut Instant,
) -> Result<Vec<Bytes>> {
    let packet = clamp_packet_mss(packet, mtu_usize);
    if packet.len() <= mtu_usize {
        return Ok(vec![packet]);
    }
    match fragment_ipv4(&packet, mtu_usize) {
        Ok(fragments) => {
            session.services().metrics.mtu_fragmented();
            Ok(fragments)
        }
        Err(MtuError::FragmentationNeeded) => {
            let now = Instant::now();
            if now < *icmp_after {
                session.services().metrics.mtu_icmp_rate_limited();
                return Ok(Vec::new());
            }
            match icmp_fragmentation_needed(
                &packet,
                &session.lease,
                mtu_usize,
                ICMP_IDENTIFICATION.fetch_add(1, Ordering::Relaxed) as u16,
            ) {
                Ok(reply) => {
                    session
                        .services()
                        .router
                        .inject_validated(session.cancellation.clone(), reply)
                        .await
                        .map_err(anyhow::Error::new)?;
                    *icmp_after = now + Duration::from_millis(100);
                    session.services().metrics.mtu_icmp_sent();
                }
                Err(MtuError::IcmpSuppressed) => {
                    session.services().metrics.mtu_icmp_suppressed();
                }
                Err(_) => session.services().metrics.invalid_tun_packet(),
            }
            Ok(Vec::new())
        }
        Err(_) => {
            session.services().metrics.invalid_tun_packet();
            Ok(Vec::new())
        }
    }
}

async fn send_masque_downlink<W>(
    session: &Session,
    packet: Bytes,
    mtu: u16,
    output: &mut W,
    icmp_after: &mut Instant,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mtu_usize = usize::from(mtu);
    let mut control = BytesMut::with_capacity((packet.len() + 16).min(BATCH_BYTES));
    let mut next_packet = Some(packet);
    let mut count = 0;
    let mut bytes = 0;
    while let Some(packet) = next_packet {
        count += 1;
        for ready in prepare_downlink_packet(session, packet, mtu_usize, icmp_after).await? {
            append_ip_capsule(&mut control, &ready)?;
            bytes += ready.len();
            session.services().metrics.sent_to_client();
            session.usage.downloaded(ready.len() as u64, 1);
        }
        if count >= PACKET_BATCH || bytes >= BATCH_BYTES {
            break;
        }
        next_packet = session.downlink.try_packet();
    }
    if !control.is_empty() {
        write_masque_output(output, &control, session).await?;
    }
    Ok(())
}

const DOWNLINK_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

async fn write_masque_output<W>(output: &mut W, data: &[u8], session: &Session) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    tokio::select! {
        result = tokio::time::timeout(DOWNLINK_WRITE_TIMEOUT, async {
            output.write_all(data).await?;
            output.flush().await
        }) => match result {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(error.into()),
            Err(_) => anyhow::bail!("downlink write timed out"),
        },
        _ = session.cancellation.cancelled() => Ok(()),
    }
}

async fn run_ws_tunnel<I>(
    io: I,
    session: Session,
    mtu: u16,
    keepalive_interval: Duration,
) -> Result<()>
where
    I: AsyncRead + AsyncWrite + Unpin,
{
    use porta_wire::ws::{decode_frame, encode_frame, Opcode, MAX_WS_FRAME_PAYLOAD};

    struct WsMetricGuard<'a>(&'a dyn crate::transport::session::Metrics);
    impl Drop for WsMetricGuard<'_> {
        fn drop(&mut self) {
            self.0.websocket_disconnected();
        }
    }
    session.services().metrics.websocket_connected();
    let _ws_guard = WsMetricGuard(session.services().metrics.as_ref());

    let (mut reader, mut writer) = tokio::io::split(io);
    let mut input = BytesMut::with_capacity(usize::from(mtu) * 2 + 256);
    let mut read_buffer = vec![0_u8; usize::from(mtu) * 2 + 256];
    let mut out_buffer = Vec::with_capacity(BATCH_BYTES + 512);
    let mut fragment_accumulator: Option<Vec<u8>> = None;
    let mut icmp_after = Instant::now();
    let idle_timeout = keepalive_interval.saturating_mul(3);
    let mut idle_deadline = tokio::time::Instant::now() + idle_timeout;
    let mut next_ping = tokio::time::Instant::now()
        + porta_client::tunnel::ws::jitter_keepalive(keepalive_interval);

    let result: Result<()> = async {
        loop {
            if session.cancellation.is_cancelled() {
                out_buffer.clear();
                let reason: &[u8] = if crate::ops::shutdown::restarting() {
                    b"gateway restarting"
                } else {
                    b"server shutting down"
                };
                let mut close_payload = Vec::with_capacity(2 + reason.len());
                close_payload.extend_from_slice(&1001_u16.to_be_bytes());
                close_payload.extend_from_slice(reason);
                let _ = encode_frame(Opcode::Close, &close_payload, None, &mut out_buffer);
                let _ = tokio::time::timeout(Duration::from_secs(2), async {
                    let _ = writer.write_all(&out_buffer).await;
                    let _ = writer.flush().await;
                })
                .await;
                return Ok(());
            }
            tokio::select! {
                _ = session.cancellation.cancelled() => {
                    out_buffer.clear();
                    let reason: &[u8] = if crate::ops::shutdown::restarting() {
                        b"gateway restarting"
                    } else {
                        b"server shutting down"
                    };
                    let mut close_payload = Vec::with_capacity(2 + reason.len());
                    close_payload.extend_from_slice(&1001_u16.to_be_bytes());
                    close_payload.extend_from_slice(reason);
                    let _ = encode_frame(Opcode::Close, &close_payload, None, &mut out_buffer);
                    let _ = tokio::time::timeout(Duration::from_secs(2), async {
                        let _ = writer.write_all(&out_buffer).await;
                        let _ = writer.flush().await;
                    })
                    .await;
                    return Ok(());
                }
                size = reader.read(&mut read_buffer) => {
                    let size = size?;
                    if size == 0 {
                        return Ok(());
                    }
                    idle_deadline = tokio::time::Instant::now() + idle_timeout;
                    input.extend_from_slice(&read_buffer[..size]);
                    loop {
                        match decode_frame(&input, true) {
                            Ok(Some((frame, consumed))) => {
                                input.advance(consumed);
                                match frame.opcode {
                                    Opcode::Binary => {
                                        if fragment_accumulator.is_some() {
                                            anyhow::bail!(
                                                "received new WebSocket binary frame before FIN"
                                            );
                                        }
                                        if frame.fin {
                                            if frame.payload.is_empty() {
                                                session.services().metrics.dropped_from_client();
                                                continue;
                                            }
                                            inject_packet(&session, Bytes::from(frame.payload), mtu)
                                                .await?;
                                        } else {
                                            fragment_accumulator = Some(frame.payload);
                                        }
                                    }
                                    Opcode::Continuation => {
                                        let Some(acc) = fragment_accumulator.as_mut() else {
                                            anyhow::bail!(
                                                "unexpected unstarted WebSocket continuation frame"
                                            );
                                        };
                                        if acc.len().saturating_add(frame.payload.len())
                                            > MAX_WS_FRAME_PAYLOAD
                                        {
                                            anyhow::bail!(
                                                "fragmented WebSocket message exceeded limit"
                                            );
                                        }
                                        acc.extend_from_slice(&frame.payload);
                                        if frame.fin {
                                            let completed = fragment_accumulator
                                                .take()
                                                .unwrap_or_default();
                                            if completed.is_empty() {
                                                session.services().metrics.dropped_from_client();
                                                continue;
                                            }
                                            inject_packet(&session, Bytes::from(completed), mtu)
                                                .await?;
                                        }
                                    }
                                    Opcode::Ping => {
                                        out_buffer.clear();
                                        encode_frame(Opcode::Pong, &frame.payload, None, &mut out_buffer)
                                            .map_err(anyhow::Error::new)?;
                                        write_masque_output(&mut writer, &out_buffer, &session).await?;
                                    }
                                    Opcode::Pong => {}
                                    Opcode::Close => {
                                        out_buffer.clear();
                                        let close_echo: &[u8] = if frame.payload.len() >= 2 {
                                            &frame.payload[..2]
                                        } else {
                                            &1000_u16.to_be_bytes()
                                        };
                                        let _ = encode_frame(
                                            Opcode::Close,
                                            close_echo,
                                            None,
                                            &mut out_buffer,
                                        );
                                        let _ =
                                            tokio::time::timeout(Duration::from_secs(2), async {
                                                let _ = writer.write_all(&out_buffer).await;
                                                let _ = writer.flush().await;
                                            })
                                            .await;
                                        return Ok(());
                                    }
                                    Opcode::Text => {
                                        anyhow::bail!("unexpected non-binary WebSocket frame");
                                    }
                                }
                            }
                            Ok(None) => break,
                            Err(err) => anyhow::bail!("WebSocket protocol error: {err}"),
                        }
                    }
                    if input.len() > MAX_WS_FRAME_PAYLOAD + 32 {
                        anyhow::bail!("WebSocket input buffer exceeded limit");
                    }
                }
                packet = session.downlink.next_packet() => {
                    let packet = packet.ok_or_else(|| anyhow::anyhow!("packet router closed"))?;
                    send_ws_downlink(
                        &session,
                        packet,
                        mtu,
                        &mut writer,
                        &mut out_buffer,
                        &mut icmp_after,
                    )
                    .await?;
                }
                _ = tokio::time::sleep_until(next_ping) => {
                    next_ping = tokio::time::Instant::now()
                        + porta_client::tunnel::ws::jitter_keepalive(keepalive_interval);
                    out_buffer.clear();
                    let payload = porta_client::tunnel::ws::random_ping_payload();
                    encode_frame(Opcode::Ping, &payload, None, &mut out_buffer)
                        .map_err(anyhow::Error::new)?;
                    write_masque_output(&mut writer, &out_buffer, &session).await?;
                }
                _ = tokio::time::sleep_until(idle_deadline) => {
                    anyhow::bail!("WebSocket client keepalive timed out");
                }
            }
        }
    }
    .await;
    session.close();
    result
}

async fn send_ws_downlink<W>(
    session: &Session,
    packet: Bytes,
    mtu: u16,
    output: &mut W,
    out_buffer: &mut Vec<u8>,
    icmp_after: &mut Instant,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    use porta_wire::ws::{encode_frame, Opcode};

    out_buffer.clear();
    let mtu_usize = usize::from(mtu);
    let mut next_packet = Some(packet);
    let mut count = 0;
    let mut bytes = 0;
    while let Some(packet) = next_packet {
        count += 1;
        for ready in prepare_downlink_packet(session, packet, mtu_usize, icmp_after).await? {
            encode_frame(Opcode::Binary, &ready, None, out_buffer).map_err(anyhow::Error::new)?;
            bytes += ready.len();
            session.services().metrics.sent_to_client();
            session.usage.downloaded(ready.len() as u64, 1);
        }
        if count >= PACKET_BATCH || bytes >= BATCH_BYTES {
            break;
        }
        next_packet = session.downlink.try_packet();
    }
    if !out_buffer.is_empty() {
        write_masque_output(output, out_buffer, session).await?;
    }
    Ok(())
}

async fn run_tunnel<B>(
    mut body: B,
    session: Session,
    output: mpsc::Sender<Bytes>,
    config: Http2Config,
) -> Result<()>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let mut input = BytesMut::with_capacity(usize::from(config.mtu) * 2);
    let mut icmp_after = Instant::now();
    let mut next_keepalive = tokio::time::Instant::now()
        + porta_client::tunnel::ws::jitter_keepalive(config.keepalive_interval);
    loop {
        if session.cancellation.is_cancelled() {
            return Ok(());
        }
        tokio::select! {
            _ = session.cancellation.cancelled() => return Ok(()),
            frame = body.frame() => {
                let Some(frame) = frame else {
                    return Ok(());
                };
                let frame = frame.map_err(anyhow::Error::new)?;
                let Ok(data) = frame.into_data() else {
                    continue;
                };
                input.extend_from_slice(&data);
                consume_uploads(&mut input, &session, config.mtu).await?;
            }
            packet = session.downlink.next_packet() => {
                let Some(packet) = packet else {
                    return Ok(());
                };
                let batch = frame_downlink_batch(
                    packet,
                    &session,
                    usize::from(config.mtu),
                    &mut icmp_after,
                )
                .await?;
                if !batch.is_empty() && !send_output(&output, batch, &session).await {
                    return Ok(());
                }
            }
            _ = tokio::time::sleep_until(next_keepalive) => {
                next_keepalive = tokio::time::Instant::now()
                    + porta_client::tunnel::ws::jitter_keepalive(config.keepalive_interval);
                if !send_output(&output, porta_client::tunnel::h2_chaff_frame(24), &session).await {
                    return Ok(());
                }
            }
        }
    }
}

async fn send_output(output: &mpsc::Sender<Bytes>, data: Bytes, session: &Session) -> bool {
    tokio::select! {
        result = tokio::time::timeout(DOWNLINK_WRITE_TIMEOUT, output.send(data)) => {
            matches!(result, Ok(Ok(())))
        }
        _ = session.cancellation.cancelled() => false,
    }
}

async fn consume_uploads(input: &mut BytesMut, session: &Session, mtu: u16) -> Result<()> {
    loop {
        if input.len() < 2 {
            return Ok(());
        }
        let size = usize::from(u16::from_be_bytes([input[0], input[1]]));
        if input.len() < size + 2 {
            return Ok(());
        }
        input.advance(2);
        if size == 0 {
            continue;
        }
        let packet = input.split_to(size).freeze();
        if size > usize::from(mtu) {
            session.services().metrics.dropped_from_client();
            continue;
        }
        let Ok(info) = parse_ip(&packet) else {
            session.services().metrics.dropped_from_client();
            continue;
        };
        if !session.may_send_from(info.source) {
            session.services().metrics.dropped_from_client();
            continue;
        }
        let packet = clamp_packet_mss(packet, usize::from(mtu));
        session
            .services()
            .router
            .inject_from_client(
                session.cancellation.clone(),
                session.lease.address,
                packet.clone(),
            )
            .await
            .map_err(anyhow::Error::new)?;
        session.services().metrics.received_from_client();
        session.usage.uploaded(packet.len() as u64, 1);
    }
}

async fn frame_downlink_batch(
    first: Bytes,
    session: &Session,
    mtu: usize,
    icmp_after: &mut Instant,
) -> Result<Bytes> {
    let mut output = BytesMut::with_capacity((first.len() + 2).min(BATCH_BYTES));
    let mut next_packet = Some(first);
    let mut count = 0;
    let mut packet_bytes = 0;
    while let Some(packet) = next_packet {
        count += 1;
        for ready in prepare_downlink_packet(session, packet, mtu, icmp_after).await? {
            let length =
                u16::try_from(ready.len()).context("downlink packet exceeds u16 frame length")?;
            output.put_u16(length);
            output.extend_from_slice(&ready);
            packet_bytes += ready.len();
            session.services().metrics.sent_to_client();
            session.usage.downloaded(ready.len() as u64, 1);
        }
        if count >= PACKET_BATCH || packet_bytes >= BATCH_BYTES {
            break;
        }
        next_packet = session.downlink.try_packet();
    }
    Ok(output.freeze())
}

struct ChannelBody {
    receiver: mpsc::Receiver<Bytes>,
    cancellation: tokio_util::sync::CancellationToken,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        self.receiver
            .poll_recv(context)
            .map(|item| item.map(|data| Ok(Frame::data(data))))
    }

    fn is_end_stream(&self) -> bool {
        self.receiver.is_closed() && self.receiver.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

impl Drop for ChannelBody {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::session::MASQUE_PATH;
    use crate::transport::session::{
        Authenticated, AuthenticationError, Authenticator, ClientIdentity, Lease, LeaseAllocator,
        LeaseRequest, NoopCleanup, NoopMetrics, NoopUsage, PacketQueue, PacketRouter, PacketSource,
        QueueConfig, RouteRequest, RouteSession, TokenCancellation,
    };
    use crate::wire::masque::{encode_address_request, Address, Encoder};
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use ipnet::Ipv4Net;
    use std::sync::Mutex;
    use tokio::net::{TcpListener, TcpStream};
    use tokio_util::sync::CancellationToken;

    #[test]
    fn exact_protocol_status_and_headers() {
        let response = version_error_response();
        assert_eq!(response.status(), StatusCode::UPGRADE_REQUIRED);
        assert_eq!(response.headers()[HEADER_VERSION], "2");
        assert_eq!(response.headers()[HEADER_MIN_VERSION], "2");
        assert_eq!(response.headers()[HEADER_MAX_VERSION], "2");
        assert_eq!(
            media_type(
                &[(
                    http::header::CONTENT_TYPE,
                    "application/x-porta-packets; charset=binary"
                        .parse()
                        .unwrap()
                )]
                .into_iter()
                .collect()
            ),
            Some(CONTENT_TYPE)
        );
    }

    struct FakeAuthenticator;

    impl Authenticator for FakeAuthenticator {
        fn authenticate(
            &self,
            request: AuthenticationRequest,
        ) -> BoxFuture<'static, Result<Authenticated, AuthenticationError>> {
            Box::pin(async move {
                assert_eq!(request.proof.device_id, "d-test");
                let token = CancellationToken::new();
                Ok(Authenticated {
                    account: Default::default(),
                    identity: ClientIdentity {
                        account_id: "account".into(),
                        lease_id: "lease".into(),
                    },
                    cancellation: Arc::new(TokenCancellation::new(token)),
                    cleanup: Arc::new(NoopCleanup),
                    network: Default::default(),
                })
            })
        }
    }

    struct CancellableAuthenticator {
        cancellation: CancellationToken,
    }

    impl Authenticator for CancellableAuthenticator {
        fn authenticate(
            &self,
            _request: AuthenticationRequest,
        ) -> BoxFuture<'static, Result<Authenticated, AuthenticationError>> {
            let cancellation = self.cancellation.clone();
            Box::pin(async move {
                Ok(Authenticated {
                    account: Default::default(),
                    identity: ClientIdentity {
                        account_id: "account".into(),
                        lease_id: "lease".into(),
                    },
                    cancellation: Arc::new(TokenCancellation::new(cancellation)),
                    cleanup: Arc::new(NoopCleanup),
                    network: Default::default(),
                })
            })
        }
    }

    struct FakeLeases;

    impl LeaseAllocator for FakeLeases {
        fn acquire(&self, _request: LeaseRequest) -> BoxFuture<'static, Result<Lease, LeaseError>> {
            Box::pin(async {
                Ok(Lease {
                    address: "10.66.0.2".parse().unwrap(),
                    prefix_len: 24,
                    gateway: "10.66.0.1".parse().unwrap(),
                    opaque_id: 1,
                    ipv6: None,
                })
            })
        }

        fn release(&self, _lease: &Lease) {}
    }

    struct FakeRouter {
        uploads: Arc<Mutex<Vec<Bytes>>>,
        downlink: Arc<PacketQueue>,
    }

    impl PacketRouter for FakeRouter {
        fn register(
            &self,
            request: RouteRequest,
        ) -> BoxFuture<'static, Result<RouteSession, RouteError>> {
            let downlink = self.downlink.clone();
            Box::pin(async move {
                Ok(RouteSession {
                    downlink,
                    cancellation: request.parent.child_token(),
                    collapsed_backend: false,
                    cleanup: Arc::new(NoopCleanup),
                })
            })
        }

        fn inject_from_client(
            &self,
            _cancellation: CancellationToken,
            _lease: std::net::Ipv4Addr,
            packet: Bytes,
        ) -> BoxFuture<'static, Result<(), RouteError>> {
            let uploads = self.uploads.clone();
            let downlink = self.downlink.clone();
            Box::pin(async move {
                uploads.lock().unwrap().push(packet.clone());
                downlink.enqueue(packet);
                Ok(())
            })
        }

        fn inject_validated(
            &self,
            _cancellation: CancellationToken,
            packet: Bytes,
        ) -> BoxFuture<'static, Result<(), RouteError>> {
            self.inject_from_client(
                CancellationToken::new(),
                "10.66.0.2".parse().unwrap(),
                packet,
            )
        }
    }

    #[tokio::test]
    async fn fake_router_validates_source_and_batches_downlink() {
        let uploads = Arc::new(Mutex::new(Vec::new()));
        let downlink = PacketQueue::new(QueueConfig::HTTP2, 0, Arc::new(NoopMetrics));
        let services = Arc::new(Services {
            authenticator: Arc::new(FakeAuthenticator),
            leases: Arc::new(FakeLeases),
            router: Arc::new(FakeRouter {
                uploads: uploads.clone(),
                downlink: downlink.clone(),
            }),
            usage: Arc::new(NoopUsage),
            metrics: Arc::new(NoopMetrics),
            routing: Default::default(),
            capacity: Default::default(),
            shutdown: tokio_util::sync::CancellationToken::new(),
        });
        let session = services
            .open(OpenSessionRequest {
                authentication: AuthenticationRequest {
                    bearer_token: "0123456789abcdef".into(),
                    proof: DeviceProof {
                        device_id: "d-test".into(),
                        ..DeviceProof::default()
                    },
                    method: http::Method::POST,
                    path: TUNNEL_PATH.into(),
                    peer: "127.0.0.1:1234".parse().unwrap(),
                    standard: false,
                    client_version: None,
                },
                group_id: Some("session-12345678".into()),
                route: RouteKind::Http2Lane {
                    session_id: "session-12345678".into(),
                    lane: 0,
                    lanes: 2,
                    backend_connection: "peer".into(),
                },
                transport: "HTTP/2".into(),
            })
            .await
            .unwrap();
        let mut packet = vec![0; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28_u16.to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 66, 0, 2]);
        packet[16..20].copy_from_slice(&[1, 1, 1, 1]);
        let mut framed = BytesMut::new();
        framed.put_u16(packet.len() as u16);
        framed.extend_from_slice(&packet);
        consume_uploads(&mut framed, &session, 1400).await.unwrap();
        assert_eq!(uploads.lock().unwrap().len(), 1);
        let echoed = downlink.try_packet().unwrap();
        let mut icmp_after = Instant::now();
        let batch = frame_downlink_batch(echoed, &session, 1400, &mut icmp_after)
            .await
            .unwrap();
        assert_eq!(&batch[..2], &28_u16.to_be_bytes());
        assert_eq!(&batch[2..], &packet);

        packet[12] = 192;
        let mut spoofed = BytesMut::new();
        spoofed.put_u16(packet.len() as u16);
        spoofed.extend_from_slice(&packet);
        consume_uploads(&mut spoofed, &session, 1400).await.unwrap();
        assert_eq!(uploads.lock().unwrap().len(), 1);

        let (sender, mut receiver) = mpsc::channel(1);
        sender.send(Bytes::from_static(b"full")).await.unwrap();
        let cancellation = session.cancellation.clone();
        tokio::spawn(async move {
            tokio::task::yield_now().await;
            cancellation.cancel();
        });
        assert!(!send_output(&sender, Bytes::from_static(b"blocked"), &session).await);
        assert_eq!(receiver.recv().await.unwrap(), Bytes::from_static(b"full"));
    }

    #[tokio::test]
    async fn masque_capsules_assign_address_and_carry_packets() {
        let uploads = Arc::new(Mutex::new(Vec::new()));
        let downlink = PacketQueue::new(QueueConfig::HTTP2, 0, Arc::new(NoopMetrics));
        let services = Arc::new(Services {
            authenticator: Arc::new(FakeAuthenticator),
            leases: Arc::new(FakeLeases),
            router: Arc::new(FakeRouter {
                uploads: uploads.clone(),
                downlink,
            }),
            usage: Arc::new(NoopUsage),
            metrics: Arc::new(NoopMetrics),
            routing: Default::default(),
            capacity: Default::default(),
            shutdown: tokio_util::sync::CancellationToken::new(),
        });
        let session = services
            .open(OpenSessionRequest {
                authentication: AuthenticationRequest {
                    bearer_token: "0123456789abcdef".into(),
                    proof: DeviceProof {
                        device_id: "d-test".into(),
                        ..DeviceProof::default()
                    },
                    method: http::Method::CONNECT,
                    path: MASQUE_AUTH_PATH.into(),
                    peer: "127.0.0.1:1234".parse().unwrap(),
                    standard: false,
                    client_version: None,
                },
                group_id: None,
                route: RouteKind::ConnectIp,
                transport: "masque-h2-capsule".into(),
            })
            .await
            .unwrap();
        let cancellation = session.cancellation.clone();

        let request = encode_address_request(&[Address {
            request_id: 1,
            prefix: "0.0.0.0/32".parse::<Ipv4Net>().unwrap().into(),
        }])
        .unwrap();
        let mut packet = vec![0; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28_u16.to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 66, 0, 2]);
        packet[16..20].copy_from_slice(&[1, 1, 1, 1]);
        let mut encoder = Encoder::new(Vec::new());
        encoder.write(0xdead, &[0; 8192]).unwrap();
        encoder.write(CAPSULE_DATAGRAM, &[0, 0x45]).unwrap();
        encoder.write(CAPSULE_ADDRESS_REQUEST, &request).unwrap();
        encoder.write(CAPSULE_DATAGRAM, &[1, 0x45]).unwrap();
        let mut datagram = Vec::with_capacity(packet.len() + 1);
        datagram.push(0);
        datagram.extend_from_slice(&packet);
        encoder.write(CAPSULE_DATAGRAM, &datagram).unwrap();
        let (mut client, server) = tokio::io::duplex(8192);
        let tunnel = tokio::spawn(run_masque_tunnel(server, session, 1400));
        client.write_all(&encoder.into_inner()).await.unwrap();

        let mut received = BytesMut::new();
        while received
            .windows(packet.len())
            .all(|window| window != packet.as_slice())
        {
            let mut buffer = [0_u8; 2048];
            let size = tokio::time::timeout(Duration::from_secs(1), client.read(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_ne!(size, 0);
            received.extend_from_slice(&buffer[..size]);
        }
        let (grease_seen, (first_type, _)) = take_non_grease_capsule(&mut received);
        assert!((1..=3).contains(&grease_seen));
        assert_eq!(first_type, CAPSULE_ADDRESS_ASSIGN);
        assert_eq!(
            take_capsule(&mut received).unwrap().unwrap().0,
            CAPSULE_ROUTE_ADVERTISEMENT
        );
        let (capsule_type, value) = take_capsule(&mut received).unwrap().unwrap();
        assert_eq!(capsule_type, CAPSULE_DATAGRAM);
        assert_eq!(&decode_ip_bytes(value).unwrap()[..], &packet);
        assert_eq!(&uploads.lock().unwrap()[0][..], &packet);

        cancellation.cancel();
        tunnel.await.unwrap().unwrap();
    }

    fn take_non_grease_capsule(received: &mut BytesMut) -> (usize, (u64, Bytes)) {
        let mut grease_seen = 0_usize;
        loop {
            let (kind, value) = take_capsule(received).unwrap().unwrap();
            if crate::wire::masque::is_grease_capsule_type(kind) {
                assert!((16..=96).contains(&value.len()));
                grease_seen += 1;
                continue;
            }
            return (grease_seen, (kind, value));
        }
    }

    #[tokio::test]
    async fn hyper_extended_connect_ip_is_full_duplex() {
        let uploads = Arc::new(Mutex::new(Vec::new()));
        let downlink = PacketQueue::new(QueueConfig::HTTP2, 0, Arc::new(NoopMetrics));
        let services = Arc::new(Services {
            authenticator: Arc::new(FakeAuthenticator),
            leases: Arc::new(FakeLeases),
            router: Arc::new(FakeRouter { uploads, downlink }),
            usage: Arc::new(NoopUsage),
            metrics: Arc::new(NoopMetrics),
            routing: Default::default(),
            capacity: Default::default(),
            shutdown: tokio_util::sync::CancellationToken::new(),
        });
        let handler = Arc::new(
            Http2Handler::new(
                services,
                Http2Config {
                    mtu: 1400,
                    dns: None,
                    keepalive_interval: Duration::from_secs(30),
                    response_queue_chunks: 4,
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            let service = service_fn(move |request| handler.clone().call(request, peer));
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .enable_connect_protocol()
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        });

        let stream = TcpStream::connect(address).await.unwrap();
        let (mut sender, connection) =
            hyper::client::conn::http2::Builder::new(TokioExecutor::new())
                .handshake(TokioIo::new(stream))
                .await
                .unwrap();
        let client = tokio::spawn(async move {
            connection.await.unwrap();
        });
        tokio::time::sleep(Duration::from_millis(10)).await;

        let address_request = encode_address_request(&[Address {
            request_id: 1,
            prefix: "0.0.0.0/32".parse::<Ipv4Net>().unwrap().into(),
        }])
        .unwrap();
        let mut packet = vec![0; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28_u16.to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 66, 0, 2]);
        packet[16..20].copy_from_slice(&[1, 1, 1, 1]);
        let mut encoder = Encoder::new(Vec::new());
        encoder
            .write(CAPSULE_ADDRESS_REQUEST, &address_request)
            .unwrap();
        let mut datagram = vec![0];
        datagram.extend_from_slice(&packet);
        encoder.write(CAPSULE_DATAGRAM, &datagram).unwrap();
        let capsules = encoder.into_inner();
        let mut request = Request::new(Full::new(Bytes::new()));
        *request.method_mut() = http::Method::CONNECT;
        *request.version_mut() = Version::HTTP_2;
        *request.uri_mut() = format!("http://localhost{MASQUE_PATH}").parse().unwrap();
        request
            .extensions_mut()
            .insert(hyper::ext::Protocol::from_static("connect-ip"));
        request
            .headers_mut()
            .insert(CAPSULE_PROTOCOL, http::HeaderValue::from_static("?1"));
        request.headers_mut().insert(
            HEADER_VERSION,
            http::HeaderValue::from_static(PROTOCOL_VERSION),
        );
        request.headers_mut().insert(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_static("Bearer 0123456789abcdef"),
        );
        request.headers_mut().insert(
            "X-Porta-Client-ID",
            http::HeaderValue::from_static("d-test"),
        );

        let mut response =
            tokio::time::timeout(Duration::from_secs(1), sender.send_request(request))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[CAPSULE_PROTOCOL], "?1");
        let tunnel =
            tokio::time::timeout(Duration::from_secs(1), hyper::upgrade::on(&mut response))
                .await
                .unwrap()
                .unwrap();
        let mut tunnel = TokioIo::new(tunnel);
        tunnel.write_all(&capsules).await.unwrap();

        let mut received = BytesMut::new();
        while received
            .windows(packet.len())
            .all(|window| window != packet.as_slice())
        {
            let mut buffer = [0_u8; 2048];
            let size = tokio::time::timeout(Duration::from_secs(1), tunnel.read(&mut buffer))
                .await
                .unwrap()
                .unwrap();
            assert_ne!(size, 0);
            received.extend_from_slice(&buffer[..size]);
        }
        let (grease_seen, (first_type, _)) = take_non_grease_capsule(&mut received);
        assert!((1..=3).contains(&grease_seen));
        assert_eq!(first_type, CAPSULE_ADDRESS_ASSIGN);
        assert_eq!(
            take_capsule(&mut received).unwrap().unwrap().0,
            CAPSULE_ROUTE_ADVERTISEMENT
        );
        let (capsule_type, value) = take_capsule(&mut received).unwrap().unwrap();
        assert_eq!(capsule_type, CAPSULE_DATAGRAM);
        assert_eq!(&decode_ip_bytes(value).unwrap()[..], &packet);

        drop(tunnel);
        drop(response);
        drop(sender);
        tokio::time::timeout(Duration::from_secs(1), client)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
    }

    async fn assert_cancelling_blocked_connect_ip_releases_stream(include_echo: bool) {
        let authentication_cancellation = CancellationToken::new();
        let downlink = PacketQueue::new(QueueConfig::HTTP2, 0, Arc::new(NoopMetrics));
        let services = Arc::new(Services {
            authenticator: Arc::new(CancellableAuthenticator {
                cancellation: authentication_cancellation.clone(),
            }),
            leases: Arc::new(FakeLeases),
            router: Arc::new(FakeRouter {
                uploads: Arc::new(Mutex::new(Vec::new())),
                downlink,
            }),
            usage: Arc::new(NoopUsage),
            metrics: Arc::new(NoopMetrics),
            routing: Default::default(),
            capacity: Default::default(),
            shutdown: tokio_util::sync::CancellationToken::new(),
        });
        let handler = Arc::new(
            Http2Handler::new(
                services,
                Http2Config {
                    mtu: 1400,
                    dns: None,
                    keepalive_interval: Duration::from_secs(30),
                    response_queue_chunks: 4,
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            let service = service_fn(move |request| handler.clone().call(request, peer));
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .enable_connect_protocol()
                .max_concurrent_streams(1)
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        });

        let stream = TcpStream::connect(address).await.unwrap();
        let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        builder.initial_stream_window_size(1);
        let (mut sender, connection) = builder.handshake(TokioIo::new(stream)).await.unwrap();
        let client = tokio::spawn(async move {
            connection.await.unwrap();
        });
        tokio::time::sleep(Duration::from_millis(20)).await;

        let address_request = encode_address_request(&[Address {
            request_id: 1,
            prefix: "0.0.0.0/32".parse::<Ipv4Net>().unwrap().into(),
        }])
        .unwrap();
        let mut encoder = Encoder::new(Vec::new());
        encoder
            .write(CAPSULE_ADDRESS_REQUEST, &address_request)
            .unwrap();
        if include_echo {
            let mut packet = vec![0; 28];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&28_u16.to_be_bytes());
            packet[9] = 17;
            packet[12..16].copy_from_slice(&[10, 66, 0, 2]);
            packet[16..20].copy_from_slice(&[1, 1, 1, 1]);
            let mut datagram = vec![0];
            datagram.extend_from_slice(&packet);
            encoder.write(CAPSULE_DATAGRAM, &datagram).unwrap();
        }

        let mut request = Request::new(Full::new(Bytes::new()));
        *request.method_mut() = http::Method::CONNECT;
        *request.version_mut() = Version::HTTP_2;
        *request.uri_mut() = format!("http://localhost{MASQUE_PATH}").parse().unwrap();
        request
            .extensions_mut()
            .insert(hyper::ext::Protocol::from_static("connect-ip"));
        request
            .headers_mut()
            .insert(CAPSULE_PROTOCOL, http::HeaderValue::from_static("?1"));
        request.headers_mut().insert(
            HEADER_VERSION,
            http::HeaderValue::from_static(PROTOCOL_VERSION),
        );
        request.headers_mut().insert(
            http::header::AUTHORIZATION,
            http::HeaderValue::from_static("Bearer 0123456789abcdef"),
        );
        let mut response = sender.send_request(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let tunnel = hyper::upgrade::on(&mut response).await.unwrap();
        let mut tunnel = TokioIo::new(tunnel);
        tunnel.write_all(&encoder.into_inner()).await.unwrap();

        tokio::time::sleep(Duration::from_millis(20)).await;
        authentication_cancellation.cancel();
        let follow_up = Request::builder()
            .uri("http://localhost/not-found")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let follow_up =
            tokio::time::timeout(Duration::from_secs(1), sender.send_request(follow_up))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(follow_up.status(), StatusCode::NOT_FOUND);

        drop(follow_up);
        drop(tunnel);
        drop(response);
        drop(sender);
        tokio::time::timeout(Duration::from_secs(1), client)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn cancelling_flow_control_blocked_connect_ip_releases_the_stream() {
        assert_cancelling_blocked_connect_ip_releases_stream(false).await;
        assert_cancelling_blocked_connect_ip_releases_stream(true).await;
    }

    #[tokio::test]
    async fn graceful_upgraded_shutdown_drains_flow_controlled_data() {
        const PAYLOAD: &[u8] = b"accepted response data";

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(|mut request| async move {
                let upgrade = hyper::upgrade::on(&mut request);
                tokio::spawn(async move {
                    let stream = upgrade.await.unwrap();
                    let mut stream = TokioIo::new(stream);
                    stream.write_all(PAYLOAD).await.unwrap();
                    stream.shutdown().await.unwrap();
                });
                Ok::<_, std::convert::Infallible>(Response::<ResponseBody>::new(
                    Full::new(Bytes::new())
                        .map_err(|never| match never {})
                        .boxed(),
                ))
            });
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .enable_connect_protocol()
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        });

        let stream = TcpStream::connect(address).await.unwrap();
        let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        builder.initial_stream_window_size(1);
        let (mut sender, connection) = builder.handshake(TokioIo::new(stream)).await.unwrap();
        let client = tokio::spawn(async move {
            connection.await.unwrap();
        });
        tokio::time::sleep(Duration::from_millis(20)).await;

        let mut request = Request::new(Full::new(Bytes::new()));
        *request.method_mut() = http::Method::CONNECT;
        *request.version_mut() = Version::HTTP_2;
        *request.uri_mut() = "http://localhost/tunnel".parse().unwrap();
        request
            .extensions_mut()
            .insert(hyper::ext::Protocol::from_static("connect-ip"));
        let mut response = sender.send_request(request).await.unwrap();
        let stream = hyper::upgrade::on(&mut response).await.unwrap();
        let mut stream = TokioIo::new(stream);
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut received))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, PAYLOAD);

        drop(stream);
        drop(response);
        drop(sender);
        tokio::time::timeout(Duration::from_secs(1), client)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn dropping_a_pending_graceful_shutdown_aborts_the_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let service = service_fn(|mut request| async move {
                if request.method() != http::Method::CONNECT {
                    let mut response = Response::<ResponseBody>::new(
                        Full::new(Bytes::new())
                            .map_err(|never| -> BoxError { match never {} })
                            .boxed(),
                    );
                    *response.status_mut() = StatusCode::NO_CONTENT;
                    return Ok::<_, std::convert::Infallible>(response);
                }
                let upgrade = hyper::upgrade::on(&mut request);
                tokio::spawn(async move {
                    let stream = upgrade.await.unwrap();
                    let mut stream = TokioIo::new(stream);
                    stream.write_all(&[1; 4096]).await.unwrap();
                    stream.flush().await.unwrap();
                    stream.write_all(&[2; 4096]).await.unwrap();
                    let mut shutdown = Box::pin(stream.shutdown());
                    tokio::select! {
                        result = &mut shutdown => panic!("shutdown unexpectedly completed: {result:?}"),
                        _ = tokio::time::sleep(Duration::from_millis(20)) => {}
                    }
                    drop(shutdown);
                    drop(stream);
                });
                Ok::<_, std::convert::Infallible>(Response::<ResponseBody>::new(
                    Full::new(Bytes::new())
                        .map_err(|never| -> BoxError { match never {} })
                        .boxed(),
                ))
            });
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .enable_connect_protocol()
                .max_concurrent_streams(1)
                .serve_connection(TokioIo::new(stream), service)
                .await
                .unwrap();
        });

        let stream = TcpStream::connect(address).await.unwrap();
        let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
        builder.initial_stream_window_size(1);
        let (mut sender, connection) = builder.handshake(TokioIo::new(stream)).await.unwrap();
        let client = tokio::spawn(async move {
            connection.await.unwrap();
        });
        tokio::time::sleep(Duration::from_millis(20)).await;

        let mut request = Request::new(Full::new(Bytes::new()));
        *request.method_mut() = http::Method::CONNECT;
        *request.version_mut() = Version::HTTP_2;
        *request.uri_mut() = "http://localhost/tunnel".parse().unwrap();
        request
            .extensions_mut()
            .insert(hyper::ext::Protocol::from_static("connect-ip"));
        let mut response = sender.send_request(request).await.unwrap();
        let tunnel = hyper::upgrade::on(&mut response).await.unwrap();
        tokio::time::sleep(Duration::from_millis(60)).await;

        let follow_up = Request::builder()
            .uri("http://localhost/after-cancel")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let follow_up =
            tokio::time::timeout(Duration::from_secs(1), sender.send_request(follow_up))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(follow_up.status(), StatusCode::NO_CONTENT);

        drop(follow_up);
        drop(tunnel);
        drop(response);
        drop(sender);
        tokio::time::timeout(Duration::from_secs(1), client)
            .await
            .unwrap()
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .unwrap()
            .unwrap();
    }

    struct DynamicFakeAuthenticator;

    impl Authenticator for DynamicFakeAuthenticator {
        fn authenticate(
            &self,
            request: AuthenticationRequest,
        ) -> BoxFuture<'static, Result<Authenticated, AuthenticationError>> {
            Box::pin(async move {
                let token = CancellationToken::new();
                Ok(Authenticated {
                    account: Default::default(),
                    identity: ClientIdentity {
                        account_id: format!("acct-{}", request.proof.device_id),
                        lease_id: format!("lease-{}", request.proof.device_id),
                    },
                    cancellation: Arc::new(TokenCancellation::new(token)),
                    cleanup: Arc::new(NoopCleanup),
                    network: Default::default(),
                })
            })
        }
    }

    #[tokio::test]
    async fn tunnel_capacity_shares_multilane_lease_and_sheds_distinct_overload() {
        use crate::transport::session::{OpenSessionError, TunnelCapacity};

        let downlink = PacketQueue::new(QueueConfig::HTTP2, 0, Arc::new(NoopMetrics));
        let services = Arc::new(Services {
            authenticator: Arc::new(DynamicFakeAuthenticator),
            leases: Arc::new(FakeLeases),
            router: Arc::new(FakeRouter {
                uploads: Arc::new(Mutex::new(Vec::new())),
                downlink,
            }),
            usage: Arc::new(NoopUsage),
            metrics: Arc::new(NoopMetrics),
            routing: Default::default(),
            capacity: TunnelCapacity::limited(1),
            shutdown: CancellationToken::new(),
        });

        let make_req = |device_id: &str, lane: u8| OpenSessionRequest {
            authentication: AuthenticationRequest {
                bearer_token: "0123456789abcdef".into(),
                proof: DeviceProof {
                    device_id: device_id.into(),
                    ..DeviceProof::default()
                },
                method: http::Method::POST,
                path: TUNNEL_PATH.into(),
                peer: "127.0.0.1:1234".parse().unwrap(),
                standard: false,
                client_version: None,
            },
            group_id: Some(format!("grp-{device_id}")),
            route: RouteKind::Http2Lane {
                session_id: format!("grp-{device_id}"),
                lane,
                lanes: 2,
                backend_connection: "peer".into(),
            },
            transport: "HTTP/2".into(),
        };

        let lane0 = services.open(make_req("dev-1", 0)).await.unwrap();
        let lane1 = services.open(make_req("dev-1", 1)).await.unwrap();
        assert_eq!(services.capacity.active_tunnels(), 1);

        let overloaded = services.open(make_req("dev-2", 0)).await.err().unwrap();
        assert!(matches!(
            overloaded,
            OpenSessionError::Unavailable("server-overloaded")
        ));
        let resp = open_error_response(overloaded);
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(resp.headers()[http::header::RETRY_AFTER], "5");
        assert_eq!(resp.headers()["x-porta-reason"], "server-overloaded");

        drop(lane0);
        assert_eq!(services.capacity.active_tunnels(), 1);
        drop(lane1);
        assert_eq!(services.capacity.active_tunnels(), 0);

        let after_release = services.open(make_req("dev-2", 0)).await.unwrap();
        assert_eq!(services.capacity.active_tunnels(), 1);
        drop(after_release);
    }

    #[tokio::test]
    async fn websocket_upgrade_tunnel_exchanges_packets_and_pongs() {
        use porta_wire::ws::{decode_frame, encode_frame, Opcode, WS_TUNNEL_PATH};

        let uploads = Arc::new(Mutex::new(Vec::new()));
        let downlink = PacketQueue::new(QueueConfig::HTTP2, 0, Arc::new(NoopMetrics));
        let services = Arc::new(Services {
            authenticator: Arc::new(FakeAuthenticator),
            leases: Arc::new(FakeLeases),
            router: Arc::new(FakeRouter {
                uploads: uploads.clone(),
                downlink,
            }),
            usage: Arc::new(NoopUsage),
            metrics: Arc::new(NoopMetrics),
            routing: Default::default(),
            capacity: Default::default(),
            shutdown: CancellationToken::new(),
        });
        let handler = Arc::new(
            Http2Handler::new(
                services,
                Http2Config {
                    mtu: 1400,
                    dns: None,
                    keepalive_interval: Duration::from_secs(30),
                    response_queue_chunks: 4,
                    ..Default::default()
                },
            )
            .unwrap(),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            let service = service_fn(move |request| handler.clone().call(request, peer));
            hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades()
                .await
                .unwrap();
        });

        let mut client = TcpStream::connect(address).await.unwrap();
        let ws_key = "dGhlIHNhbXBsZSBub25jZQ==";
        let expected_accept = porta_client::tunnel::ws::ws_accept_key(ws_key);
        let handshake = format!(
            "GET {WS_TUNNEL_PATH} HTTP/1.1\r\n\
             Host: localhost\r\n\
             Connection: Upgrade\r\n\
             Upgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: {ws_key}\r\n\
             {HEADER_VERSION}: {PROTOCOL_VERSION}\r\n\
             Authorization: Bearer 0123456789abcdef\r\n\
             X-Porta-Client-ID: d-test\r\n\r\n"
        );
        client.write_all(handshake.as_bytes()).await.unwrap();

        let mut buf = BytesMut::with_capacity(4096);
        let head_end = loop {
            let n = client.read_buf(&mut buf).await.unwrap();
            assert!(n > 0);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = String::from_utf8(buf.split_to(head_end).to_vec()).unwrap();
        assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
        assert!(
            head.to_ascii_lowercase().contains(&format!(
                "sec-websocket-accept: {}",
                expected_accept.to_ascii_lowercase()
            )),
            "{head}"
        );
        assert!(
            head.to_ascii_lowercase()
                .contains("x-porta-address: 10.66.0.2/24"),
            "{head}"
        );

        let mut packet = vec![0_u8; 28];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&28_u16.to_be_bytes());
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[10, 66, 0, 2]);
        packet[16..20].copy_from_slice(&[1, 1, 1, 1]);

        let mut wire_out = Vec::new();
        encode_frame(
            Opcode::Ping,
            b"keepalive",
            Some([1, 2, 3, 4]),
            &mut wire_out,
        )
        .unwrap();
        encode_frame(Opcode::Binary, &packet, Some([5, 6, 7, 8]), &mut wire_out).unwrap();
        client.write_all(&wire_out).await.unwrap();

        let mut got_pong = false;
        let mut got_echo = false;
        while !(got_pong && got_echo) {
            while let Some((frame, consumed)) = decode_frame(&buf, false).unwrap() {
                buf.advance(consumed);
                match frame.opcode {
                    Opcode::Pong => {
                        assert_eq!(&frame.payload[..], b"keepalive");
                        got_pong = true;
                    }
                    Opcode::Binary => {
                        assert_eq!(&frame.payload[..], &packet[..]);
                        got_echo = true;
                    }
                    other => panic!("unexpected frame opcode {other:?}"),
                }
            }
            if !(got_pong && got_echo) {
                let n = tokio::time::timeout(Duration::from_secs(2), client.read_buf(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert!(n > 0);
            }
        }
        assert_eq!(uploads.lock().unwrap().len(), 1);

        let mut close_out = Vec::new();
        encode_frame(Opcode::Close, &[], Some([9, 9, 9, 9]), &mut close_out).unwrap();
        client.write_all(&close_out).await.unwrap();
        drop(client);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
    }

    struct FakeDualStackLeases;

    impl LeaseAllocator for FakeDualStackLeases {
        fn acquire(&self, _request: LeaseRequest) -> BoxFuture<'static, Result<Lease, LeaseError>> {
            Box::pin(async {
                Ok(Lease {
                    address: "10.66.0.2".parse().unwrap(),
                    prefix_len: 24,
                    gateway: "10.66.0.1".parse().unwrap(),
                    opaque_id: 1,
                    ipv6: Some(crate::transport::session::Ipv6Lease {
                        address: "fd66::2".parse().unwrap(),
                        prefix_len: 64,
                        gateway: "fd66::1".parse().unwrap(),
                    }),
                })
            })
        }

        fn release(&self, _lease: &Lease) {}
    }

    struct CaptureRouter {
        injected: Arc<Mutex<Vec<Bytes>>>,
        downlink: Arc<PacketQueue>,
    }

    impl PacketRouter for CaptureRouter {
        fn register(
            &self,
            request: RouteRequest,
        ) -> BoxFuture<'static, Result<RouteSession, RouteError>> {
            let downlink = self.downlink.clone();
            Box::pin(async move {
                Ok(RouteSession {
                    downlink,
                    cancellation: request.parent.child_token(),
                    collapsed_backend: false,
                    cleanup: Arc::new(NoopCleanup),
                })
            })
        }

        fn inject_from_client(
            &self,
            _cancellation: CancellationToken,
            _lease: std::net::Ipv4Addr,
            packet: Bytes,
        ) -> BoxFuture<'static, Result<(), RouteError>> {
            let injected = self.injected.clone();
            Box::pin(async move {
                injected.lock().unwrap().push(packet);
                Ok(())
            })
        }

        fn inject_validated(
            &self,
            _cancellation: CancellationToken,
            packet: Bytes,
        ) -> BoxFuture<'static, Result<(), RouteError>> {
            let injected = self.injected.clone();
            Box::pin(async move {
                injected.lock().unwrap().push(packet);
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn downlink_preparation_handles_oversized_ipv6_ptb_and_ipv4_fragmentation() {
        let uploads = Arc::new(Mutex::new(Vec::new()));
        let downlink = PacketQueue::new(QueueConfig::HTTP2, 0, Arc::new(NoopMetrics));
        let services = Arc::new(Services {
            authenticator: Arc::new(FakeAuthenticator),
            leases: Arc::new(FakeDualStackLeases),
            router: Arc::new(CaptureRouter {
                injected: uploads.clone(),
                downlink: downlink.clone(),
            }),
            usage: Arc::new(NoopUsage),
            metrics: Arc::new(NoopMetrics),
            routing: Default::default(),
            capacity: Default::default(),
            shutdown: tokio_util::sync::CancellationToken::new(),
        });
        let session = services
            .open(OpenSessionRequest {
                authentication: AuthenticationRequest {
                    bearer_token: "0123456789abcdef".into(),
                    proof: DeviceProof {
                        device_id: "d-test".into(),
                        ..DeviceProof::default()
                    },
                    method: http::Method::POST,
                    path: TUNNEL_PATH.into(),
                    peer: "127.0.0.1:1234".parse().unwrap(),
                    standard: false,
                    client_version: None,
                },
                group_id: Some("session-ipv6-ptb".into()),
                route: RouteKind::Http2Lane {
                    session_id: "session-ipv6-ptb".into(),
                    lane: 0,
                    lanes: 1,
                    backend_connection: "peer".into(),
                },
                transport: "HTTP/2".into(),
            })
            .await
            .unwrap();

        // Oversized IPv6 packet (1400 bytes, tunnel MTU 1280) is not framed and triggers ICMPv6 PTB.
        let mut ipv6 = vec![0x55_u8; 1400];
        ipv6[..40].fill(0);
        ipv6[0] = 0x60;
        ipv6[4..6].copy_from_slice(&((1400 - 40) as u16).to_be_bytes());
        ipv6[6] = 17; // UDP
        ipv6[7] = 64;
        let peer_v6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let client_v6: std::net::Ipv6Addr = "fd66::2".parse().unwrap();
        let gw_v6: std::net::Ipv6Addr = "fd66::1".parse().unwrap();
        ipv6[8..24].copy_from_slice(&peer_v6.octets());
        ipv6[24..40].copy_from_slice(&client_v6.octets());
        let mut icmp_after = Instant::now();
        let batch = frame_downlink_batch(Bytes::from(ipv6), &session, 1280, &mut icmp_after)
            .await
            .unwrap();
        assert!(batch.is_empty());
        {
            let sent = uploads.lock().unwrap();
            assert_eq!(sent.len(), 1);
            let ptb = &sent[0];
            assert_eq!(ptb[0] >> 4, 6);
            assert_eq!(ptb[6], 58); // ICMPv6
            assert_eq!(&ptb[8..24], &gw_v6.octets());
            assert_eq!(&ptb[24..40], &peer_v6.octets());
            assert_eq!(ptb[40], 2); // Packet Too Big
            assert_eq!(ptb[41], 0);
            assert_eq!(
                u32::from_be_bytes([ptb[44], ptb[45], ptb[46], ptb[47]]),
                1280
            );
        }

        // Oversized non-DF IPv4 packet fragments cleanly to fit the tunnel MTU.
        let mut ipv4 = vec![0x33_u8; 1400];
        ipv4[..20].fill(0);
        ipv4[0] = 0x45;
        ipv4[2..4].copy_from_slice(&(1400_u16).to_be_bytes());
        ipv4[8] = 64;
        ipv4[9] = 17;
        ipv4[12..16].copy_from_slice(&[198, 51, 100, 1]);
        ipv4[16..20].copy_from_slice(&[10, 66, 0, 2]);
        crate::wire::ip::set_ipv4_header_checksum(&mut ipv4[..20]).unwrap();
        let fragments = prepare_downlink_packet(&session, Bytes::from(ipv4), 1200, &mut icmp_after)
            .await
            .unwrap();
        assert_eq!(fragments.len(), 2);
        assert!(fragments.iter().all(|f| f.len() <= 1200));
    }
}
