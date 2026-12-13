use anyhow::Result;
use bytes::{Buf, Bytes, BytesMut};
use h3::ext::Protocol;
use h3::ConnectionState;
use h3_datagram::datagram_handler::{HandleDatagramsExt, SendDatagramError};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use porta_wire::mtu::{ip_datagram_capacity, DatagramMtu, FeedbackPolicy};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, BufReader};
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::Instrument;

use crate::ops::admission::{AdmissionPermit, ConnectionAdmission, RetryController};
use crate::transport::session::{
    bearer_token, client_version, fragment_ipv4, icmp_fragmentation_needed, is_masque_path,
    is_standard_request, set_account_headers, AuthenticationRequest, DenialReason, DeviceProof,
    Lease, LeaseError, MtuError, OpenSessionError, OpenSessionRequest, RouteError, RouteKind,
    Services, Session, HEADER_MAX_VERSION, HEADER_MIN_VERSION, HEADER_VERSION, MASQUE_AUTH_PATH,
    PROTOCOL_VERSION, REASON_HEADER,
};
use crate::web::landing::LandingSite;
use crate::web::portal::Portal;
use crate::web::session::{normalized_headers, RequestContext, Response as WebResponse};
use crate::wire::ip::parse_ip;
#[cfg(test)]
use crate::wire::ip::parse_ipv4;
use crate::wire::masque::{
    decode_address_assign, decode_address_request, decode_mtu_probe, decode_mtu_selection,
    decode_route_advertisement, encode_address_assign, encode_mtu_selection,
    encode_route_advertisement, parse_varint, write_startup_grease_capsules, Address, Encoder,
    MasqueError, MtuProbe, MtuToken, CAPSULE_ADDRESS_ASSIGN, CAPSULE_ADDRESS_REQUEST,
    CAPSULE_DATAGRAM, CAPSULE_MTU_SELECT, CAPSULE_MTU_SELECTED, CAPSULE_ROUTE_ADVERTISEMENT,
    MAX_CAPSULE_SIZE, MAX_DISCOVERED_MTU, MTU_DISCOVERY_HEADER, SAFE_MTU,
    STARTUP_GREASE_ENTROPY_LEN,
};
use crate::wire::peer::{self, Peer, CAPSULE_PEERS, CAPSULE_PEER_OFFER, PEERS_HEADER};

const CAPSULE_PROTOCOL: &str = "Capsule-Protocol";
const MAX_WEB_BODY: usize = 16 << 10;
const MAX_MTU_PROBES: usize = 16;
const RELIABLE_CONTROL_COMMANDS: usize = 8;
const RELIABLE_DATA_COMMANDS: usize = 32;
const RELIABLE_CONTROL_BYTES: usize = 64 << 10;
const RELIABLE_DATA_BYTES: usize = 256 << 10;
const RELIABLE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_DATAGRAM_RETRIES: usize = 4;
static ICMP_IDENTIFICATION: AtomicU64 = AtomicU64::new(0);

#[derive(Clone)]
pub struct Http3Config {
    pub mtu: u16,
    pub dns: Option<Ipv4Addr>,
    pub auto_mtu: bool,
    pub enable_datagrams: bool,
    pub max_field_section_size: u64,
}

fn set_security_headers(headers: &mut http::HeaderMap) {
    headers.insert(
        "X-Content-Type-Options",
        http::HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        "Referrer-Policy",
        http::HeaderValue::from_static("no-referrer"),
    );
}

impl Default for Http3Config {
    fn default() -> Self {
        Self {
            mtu: 1400,
            dns: None,
            auto_mtu: true,
            enable_datagrams: true,
            max_field_section_size: 16 << 10,
        }
    }
}

pub struct Http3Server {
    services: Arc<Services>,
    portal: Arc<Portal>,
    landing: Arc<LandingSite>,
    config: Http3Config,
    trusted_proxies: crate::config::TrustedProxies,
    attestation: Option<Arc<crate::attestation::service::AttestationService>>,
}

impl Http3Server {
    pub fn new(
        services: Arc<Services>,
        portal: Arc<Portal>,
        landing: Arc<LandingSite>,
        config: Http3Config,
    ) -> Result<Self> {
        if !(576..=9000).contains(&config.mtu) {
            anyhow::bail!("MTU {} is outside 576..9000", config.mtu);
        }
        Ok(Self {
            services,
            portal,
            landing,
            config,
            trusted_proxies: crate::config::TrustedProxies::empty(),
            attestation: None,
        })
    }

    pub fn with_trusted_proxies(mut self, trusted_proxies: crate::config::TrustedProxies) -> Self {
        self.trusted_proxies = trusted_proxies;
        self
    }

    pub fn with_attestation(
        mut self,
        attestation: Arc<crate::attestation::service::AttestationService>,
    ) -> Self {
        self.attestation = Some(attestation);
        self
    }
}

pub async fn serve_quinn(
    endpoint: quinn::Endpoint,
    server: Arc<Http3Server>,
    admission: Arc<ConnectionAdmission>,
    retry: Arc<RetryController>,
    shutdown: CancellationToken,
) -> Result<()> {
    let connections = TaskTracker::new();
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => {
                let reason: &[u8] = if crate::ops::shutdown::restarting() {
                    b"gateway restarting"
                } else {
                    b"server shutting down"
                };
                endpoint.close(0_u32.into(), reason);
                connections.close();
                endpoint.wait_idle().await;
                connections.wait().await;
                return Ok(());
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {
                    connections.close();
                    connections.wait().await;
                    return Ok(());
                };
                let peer = incoming.remote_address();
                if retry.should_retry(peer) && incoming.may_retry() {
                    if incoming.retry().is_ok() {
                        continue;
                    }
                    continue;
                }
                let Ok(permit) = admission.admit_quic(peer, false) else {
                    continue;
                };
                let server = server.clone();
                connections.spawn(async move {
                    if let Err(error) = serve_connection(incoming, server, permit).await {
                        tracing::debug!(%error, "HTTP/3 connection stopped");
                    }
                });
            }
        }
    }
}

async fn serve_connection(
    incoming: quinn::Incoming,
    server: Arc<Http3Server>,
    mut permit: AdmissionPermit,
) -> Result<()> {
    let connection = incoming.await?;
    let peer = connection.remote_address();
    if permit.mark_verified(peer).is_err() {
        connection.close(0_u32.into(), b"connection limit reached");
        return Ok(());
    }
    serve_established_connection(connection, server).await
}

async fn serve_established_connection(
    connection: quinn::Connection,
    server: Arc<Http3Server>,
) -> Result<()> {
    let peer = connection.remote_address();
    let quic = h3_quinn::Connection::new(connection.clone());
    let mut builder = h3::server::builder();
    builder
        .enable_extended_connect(true)
        .enable_datagram(server.config.enable_datagrams)
        .max_field_section_size(server.config.max_field_section_size);
    let mut h3 = builder.build::<_, Bytes>(quic).await?;
    let requests = TaskTracker::new();
    let tunnel_active = Arc::new(AtomicBool::new(false));
    let (resolved_tx, mut resolved_rx) = mpsc::unbounded_channel();
    let (datagram_tx, mut datagram_rx) = mpsc::unbounded_channel::<(
        h3::quic::StreamId,
        tokio::sync::oneshot::Sender<Option<TunnelDatagramGrant>>,
    )>();
    loop {
        tokio::select! {
            Some((stream_id, reply)) = datagram_rx.recv() => {
                let grant = if tunnel_active.swap(true, Ordering::AcqRel) {
                    None
                } else {
                    Some((
                        h3.get_datagram_sender(stream_id),
                        h3.get_datagram_reader(),
                        TunnelSlot(tunnel_active.clone()),
                    ))
                };
                let _ = reply.send(grant);
            }
            accepted = h3.accept() => {
                match accepted {
                    Ok(Some(resolver)) => {
                        let resolved_tx = resolved_tx.clone();
                        requests.spawn(async move {
                            let _ = resolved_tx.send(resolver.resolve_request().await);
                        });
                    }
                    Ok(None) => {
                        drop(datagram_rx);
                        requests.close();
                        requests.wait().await;
                        return Ok(());
                    }
                    Err(error) => {
                        drop(h3);
                        drop(datagram_rx);
                        requests.close();
                        requests.wait().await;
                        return Err(error.into());
                    }
                }
            }
            resolved = resolved_rx.recv() => {
                let Some(resolved) = resolved else {
                    drop(datagram_rx);
                    requests.close();
                    requests.wait().await;
                    return Ok(());
                };
                let (request, stream) = match resolved {
                    Ok(resolved) => resolved,
                    Err(error @ h3::error::StreamError::ConnectionError(_)) => {
                        drop(h3);
                        drop(datagram_rx);
                        requests.close();
                        requests.wait().await;
                        return Err(error.into());
                    }
                    Err(h3::error::StreamError::RemoteClosing) => {
                        continue;
                    }
                    Err(error) => {
                        tracing::debug!(%error, "HTTP/3 request stream rejected");
                        continue;
                    }
                };
                if request.method() == http::Method::CONNECT
                    && is_masque_path(request.uri().path())
                {
                    let has_bearer = request
                        .headers()
                        .get(http::header::AUTHORIZATION)
                        .and_then(|value| value.to_str().ok())
                        .map(str::trim)
                        .and_then(|value| value.strip_prefix("Bearer "))
                        .is_some_and(|token| !token.trim().is_empty());
                    if server.landing.has_camouflage() && !has_bearer {
                        let stealth_server = server.clone();
                        requests.spawn(async move {
                            let mut stream = stream;
                            let _ = send_stealth_or_not_found(
                                &request,
                                &mut stream,
                                peer,
                                &stealth_server,
                            )
                            .await;
                        });
                        continue;
                    }
                    let tunnel_server = server.clone();
                    let tunnel_connection = connection.clone();
                    let datagram_tx = datagram_tx.clone();
                    requests.spawn(async move {
                        if let Err(error) = serve_tunnel(
                            request,
                            stream,
                            datagram_tx,
                            peer,
                            tunnel_server,
                            tunnel_connection,
                        )
                        .await
                        {
                            tracing::debug!(%error, "HTTP/3 tunnel stopped");
                        }
                    });
                    continue;
                }
                let server = server.clone();
                requests.spawn(async move {
                    if let Err(error) = serve_web_request(request, stream, peer, server).await {
                        tracing::debug!(%error, "HTTP/3 web request stopped");
                    }
                });
            }
        }
    }
}

type TunnelDatagramGrant = (
    h3_datagram::datagram_handler::DatagramSender<h3_quinn::datagram::SendDatagramHandler, Bytes>,
    h3_datagram::datagram_handler::DatagramReader<h3_quinn::datagram::RecvDatagramHandler>,
    TunnelSlot,
);

struct TunnelSlot(Arc<AtomicBool>);

impl Drop for TunnelSlot {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

async fn send_stealth_or_not_found<S, B>(
    request: &http::Request<()>,
    stream: &mut h3::server::RequestStream<S, B>,
    peer: SocketAddr,
    server: &Http3Server,
) -> Result<()>
where
    S: h3::quic::BidiStream<B>,
    B: Buf + From<Bytes>,
{
    let client_ip =
        crate::http_handler::client_address(peer.ip(), request.headers(), &server.trusted_proxies);
    let context = web_request_context(request, Bytes::new(), peer.ip(), client_ip);
    if let Some(decoy) = server.landing.handle_async(&context).await {
        return send_web_response(stream, decoy).await;
    }
    send_error(stream, http::StatusCode::NOT_FOUND, "", false).await
}

async fn serve_web_request<S, B>(
    request: http::Request<()>,
    mut stream: h3::server::RequestStream<S, B>,
    peer: SocketAddr,
    server: Arc<Http3Server>,
) -> Result<()>
where
    S: h3::quic::BidiStream<B> + Send + 'static,
    B: Buf + From<Bytes> + Send + 'static,
{
    if request.method() == http::Method::CONNECT {
        if server.landing.has_camouflage() {
            return send_stealth_or_not_found(&request, &mut stream, peer, &server).await;
        }
        return send_error(
            &mut stream,
            http::StatusCode::NOT_IMPLEMENTED,
            "HTTP/3 forward proxy is not supported\n",
            false,
        )
        .await;
    }
    let client_ip =
        crate::http_handler::client_address(peer.ip(), request.headers(), &server.trusted_proxies);
    let context = match collect_web_request(request, &mut stream, peer.ip(), client_ip).await {
        Ok(context) => context,
        Err((status, message)) => {
            return send_error(&mut stream, status, message, false).await;
        }
    };
    let camouflage_active = server.landing.has_camouflage();
    if let Some(attestation) = &server.attestation {
        let allow_attestation = !camouflage_active
            || context
                .header("authorization")
                .map(str::trim)
                .and_then(|value| value.strip_prefix("Bearer "))
                .is_some_and(|token| !token.trim().is_empty());
        if allow_attestation {
            if let Some(response) = attestation.handle(&context).await {
                return send_web_response(&mut stream, response).await;
            }
        }
    }
    let response = if let Some(response) = server.portal.handle(&context).await {
        response
    } else if let Some(response) = server.landing.handle_async(&context).await {
        response
    } else {
        WebResponse::not_found()
    };
    send_web_response(&mut stream, response).await
}

const WEB_BODY_TIMEOUT: Duration = Duration::from_secs(15);

async fn collect_web_request<S, B>(
    request: http::Request<()>,
    stream: &mut h3::server::RequestStream<S, B>,
    peer: IpAddr,
    client_ip: IpAddr,
) -> std::result::Result<RequestContext, (http::StatusCode, &'static str)>
where
    S: h3::quic::BidiStream<B>,
    B: Buf + From<Bytes>,
{
    let mut body = BytesMut::new();
    let deadline = tokio::time::Instant::now() + WEB_BODY_TIMEOUT;
    loop {
        let next = tokio::time::timeout_at(deadline, stream.recv_data()).await;
        let chunk = match next {
            Ok(Ok(Some(chunk))) => chunk,
            Ok(Ok(None)) => break,
            Ok(Err(_)) => {
                return Err((http::StatusCode::BAD_REQUEST, "invalid request body\n"));
            }
            Err(_) => {
                stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
                return Err((
                    http::StatusCode::REQUEST_TIMEOUT,
                    "request body timed out\n",
                ));
            }
        };
        let mut chunk = chunk;
        if body.len().saturating_add(chunk.remaining()) > MAX_WEB_BODY {
            stream.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
            return Err((
                http::StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large\n",
            ));
        }
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    Ok(web_request_context(
        &request,
        body.freeze(),
        peer,
        client_ip,
    ))
}

fn web_request_context(
    request: &http::Request<()>,
    body: Bytes,
    peer: IpAddr,
    client_ip: IpAddr,
) -> RequestContext {
    let host = request
        .uri()
        .authority()
        .map(http::uri::Authority::as_str)
        .or_else(|| {
            request
                .headers()
                .get(http::header::HOST)
                .and_then(|value| value.to_str().ok())
        })
        .unwrap_or_default()
        .to_owned();
    RequestContext {
        method: request.method().as_str().to_owned(),
        path: request.uri().path().to_owned(),
        query: request.uri().query().unwrap_or_default().to_owned(),
        host,
        headers: normalized_headers(request.headers()),
        body: body.to_vec(),
        peer_ip: Some(peer),
        client_ip: Some(client_ip),
    }
}

async fn send_web_response<S, B>(
    stream: &mut h3::server::RequestStream<S, B>,
    response: WebResponse,
) -> Result<()>
where
    S: h3::quic::BidiStream<B>,
    B: Buf + From<Bytes>,
{
    let mut h3_response = http::Response::new(());
    *h3_response.status_mut() = http::StatusCode::from_u16(response.status)?;
    for (name, value) in response.headers.iter().chain(
        response
            .extra_headers
            .iter()
            .map(|(name, value)| (name, value)),
    ) {
        h3_response.headers_mut().append(
            http::HeaderName::try_from(name)?,
            http::HeaderValue::try_from(value)?,
        );
    }
    stream.send_response(h3_response).await?;
    if !response.body.is_empty() {
        stream.send_data(Bytes::from(response.body).into()).await?;
    }
    if let Some(file) = response.file {
        let mut remaining = file.length;
        let mut reader = BufReader::new(tokio::fs::File::from_std(file.file));
        let mut buffer = vec![0_u8; 16 << 10];
        while remaining > 0 {
            let limit = usize::try_from(remaining.min(buffer.len() as u64))
                .expect("bounded read length fits usize");
            let read = reader.read(&mut buffer[..limit]).await?;
            if read == 0 {
                anyhow::bail!("download file ended before declared content length");
            }
            stream
                .send_data(Bytes::copy_from_slice(&buffer[..read]).into())
                .await?;
            remaining -= read as u64;
        }
    }
    stream.finish().await?;
    Ok(())
}

async fn serve_tunnel<S>(
    request: http::Request<()>,
    mut stream: h3::server::RequestStream<S, Bytes>,
    datagram_tx: mpsc::UnboundedSender<(
        h3::quic::StreamId,
        tokio::sync::oneshot::Sender<Option<TunnelDatagramGrant>>,
    )>,
    peer: SocketAddr,
    server: Arc<Http3Server>,
    connection: quinn::Connection,
) -> Result<()>
where
    S: h3::quic::BidiStream<Bytes> + Send + 'static,
{
    let stealth = server.landing.has_camouflage();
    if !is_masque_path(request.uri().path()) {
        if stealth {
            send_stealth_or_not_found(&request, &mut stream, peer, &server).await?;
        } else {
            send_error(
                &mut stream,
                http::StatusCode::NOT_FOUND,
                "not found\n",
                false,
            )
            .await?;
        }
        return Ok(());
    }
    if request.method() != http::Method::CONNECT {
        if stealth {
            send_stealth_or_not_found(&request, &mut stream, peer, &server).await?;
        } else {
            send_method_not_allowed(&mut stream).await?;
        }
        return Ok(());
    }
    if !is_connect_ip(&request) {
        if stealth {
            send_stealth_or_not_found(&request, &mut stream, peer, &server).await?;
        } else {
            send_error(
                &mut stream,
                http::StatusCode::BAD_REQUEST,
                "CONNECT-IP requires HTTP Extended CONNECT\n",
                false,
            )
            .await?;
        }
        return Ok(());
    }
    if request
        .headers()
        .get(CAPSULE_PROTOCOL)
        .and_then(|value| value.to_str().ok())
        != Some("?1")
    {
        if stealth {
            send_stealth_or_not_found(&request, &mut stream, peer, &server).await?;
        } else {
            send_error(
                &mut stream,
                http::StatusCode::BAD_REQUEST,
                "Capsule-Protocol: ?1 is required\n",
                false,
            )
            .await?;
        }
        return Ok(());
    }
    let standard = is_standard_request(request.headers());
    if !standard
        && request
            .headers()
            .get(HEADER_VERSION)
            .and_then(|value| value.to_str().ok())
            != Some(PROTOCOL_VERSION)
    {
        if stealth {
            send_stealth_or_not_found(&request, &mut stream, peer, &server).await?;
        } else {
            send_error(
                &mut stream,
                http::StatusCode::UPGRADE_REQUIRED,
                "unsupported Porta protocol version\n",
                true,
            )
            .await?;
        }
        return Ok(());
    }
    let peer_datagrams = if server.config.enable_datagrams {
        if tokio::time::timeout(Duration::from_secs(2), async {
            let mut backoff_ms = 1_u64;
            while !stream.settings_received() {
                tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                backoff_ms = (backoff_ms * 2).min(16);
            }
        })
        .await
        .is_err()
        {
            if stealth {
                send_stealth_or_not_found(&request, &mut stream, peer, &server).await?;
            } else {
                send_error(
                    &mut stream,
                    http::StatusCode::REQUEST_TIMEOUT,
                    "peer HTTP/3 SETTINGS were not received\n",
                    false,
                )
                .await?;
            }
            return Ok(());
        }
        stream.settings().enable_datagram()
    } else {
        false
    };
    let token = match bearer_token(request.headers()) {
        Ok(token) => token,
        Err(_) => {
            server.services.metrics.authentication_failed();
            if stealth {
                send_stealth_or_not_found(&request, &mut stream, peer, &server).await?;
            } else {
                send_unauthorized(&mut stream).await?;
            }
            return Ok(());
        }
    };
    let use_datagrams = server.config.enable_datagrams && peer_datagrams;
    let mtu = if server.config.auto_mtu
        && server.config.mtu > SAFE_MTU
        && use_datagrams
        && request
            .headers()
            .get(MTU_DISCOVERY_HEADER)
            .and_then(|value| value.to_str().ok())
            == Some("1")
    {
        Some(MtuResponder::new(server.config.mtu))
    } else {
        None
    };
    // Reserve the connection's single tunnel slot before opening/replacing the
    // device lease so a duplicate CONNECT stream on an active connection fails
    // with 409 without cancelling the live session.
    let (grant_tx, grant_rx) = tokio::sync::oneshot::channel();
    if datagram_tx.send((stream.id(), grant_tx)).is_err() {
        return Ok(());
    }
    let (datagram_sender, datagram_reader, _tunnel_slot) = match grant_rx.await {
        Ok(Some(granted)) => granted,
        Ok(None) => {
            send_error(
                &mut stream,
                http::StatusCode::CONFLICT,
                "one CONNECT-IP tunnel is allowed per HTTP/3 connection\n",
                false,
            )
            .await?;
            return Ok(());
        }
        Err(_) => return Ok(()),
    };
    let client_ip =
        crate::http_handler::client_address(peer.ip(), request.headers(), &server.trusted_proxies);
    let effective_peer = SocketAddr::new(client_ip, peer.port());
    let session = match server
        .services
        .open(OpenSessionRequest {
            authentication: AuthenticationRequest {
                bearer_token: token,
                proof: if standard {
                    DeviceProof::standard()
                } else {
                    DeviceProof::from_headers(request.headers())
                },
                method: request.method().clone(),
                path: MASQUE_AUTH_PATH.to_owned(),
                peer: effective_peer,
                standard,
                client_version: client_version(request.headers()),
            },
            group_id: None,
            route: RouteKind::ConnectIp,
            transport: if use_datagrams {
                "masque-h3-datagram".into()
            } else {
                "masque-h3-capsule".into()
            },
        })
        .await
    {
        Ok(session) => session,
        Err(error) => {
            drop(_tunnel_slot);
            if stealth && matches!(error, OpenSessionError::Unauthorized) {
                send_stealth_or_not_found(&request, &mut stream, peer, &server).await?;
            } else {
                send_open_error(&mut stream, error).await?;
            }
            return Ok(());
        }
    };
    let span = tracing::info_span!(
        "http3_tunnel",
        tunnel_id = session.tunnel_id,
        account_id = %session.identity.account_id,
        device_id = %session.proof.device_id,
        address = %session.lease.address,
        peer = %peer,
        stream_id = stream.id().into_inner(),
    );
    async {
        let mut diagnostics = Http3Diagnostics::new(
            connection,
            stream.id().into_inner(),
            use_datagrams,
            server.config.mtu,
        );
        let result = run_tunnel(
            stream,
            datagram_sender,
            datagram_reader,
            &session,
            &server.config,
            mtu,
            &mut diagnostics,
        )
        .await;
        let termination = tunnel_termination(
            &result,
            session.cancellation.is_cancelled(),
            diagnostics.connection.close_reason().as_ref(),
        );
        diagnostics.finish(termination, &session);
        session.close_with_reason(termination.reason);
        result.map(|_| ())
    }
    .instrument(span)
    .await
}

async fn run_tunnel<S, B, SendHandler, RecvHandler>(
    mut stream: h3::server::RequestStream<S, B>,
    mut datagram_sender: h3_datagram::datagram_handler::DatagramSender<SendHandler, B>,
    mut datagram_reader: h3_datagram::datagram_handler::DatagramReader<RecvHandler>,
    session: &Session,
    config: &Http3Config,
    mut mtu: Option<MtuResponder>,
    diagnostics: &mut Http3Diagnostics,
) -> Result<&'static str>
where
    S: h3::quic::BidiStream<B> + Send + 'static,
    B: Buf + From<Bytes> + Send + 'static,
    SendHandler: h3_datagram::quic_traits::SendDatagram<B> + Send,
    RecvHandler: h3_datagram::quic_traits::RecvDatagram + Send + 'static,
    RecvHandler::Buffer: Send + 'static,
{
    let mut response = success_response(config, mtu.as_ref(), &session.lease);
    set_account_headers(response.headers_mut(), &session.account);
    session.routing.set_headers(response.headers_mut());
    let offers_peers = !session.proof.is_standard() && session.services().router.offers_peers();
    if offers_peers {
        response
            .headers_mut()
            .insert(PEERS_HEADER, http::HeaderValue::from_static("?1"));
    }
    let response_sent = tokio::select! {
        biased;
        _ = session.cancellation.cancelled() => false,
        result = tokio::time::timeout(RELIABLE_TIMEOUT, stream.send_response(response)) => {
            result.map_err(|_| ReliableWriteError::Timeout)??;
            true
        }
    };
    if !response_sent {
        stream.stop_stream(h3::error::Code::H3_NO_ERROR);
        stream.stop_sending(h3::error::Code::H3_NO_ERROR);
        return Ok("cancelled");
    }
    let stream_id = stream.id();
    let (mut send_stream, mut receive_stream) = stream.split();
    let datagram_cancellation = CancellationToken::new();
    let datagram_stop = datagram_cancellation.clone();
    let (datagram_tx, mut datagram_rx) =
        mpsc::channel::<std::result::Result<Bytes, h3::error::StreamError>>(32);
    let datagram_task = diagnostics.datagrams_enabled.then(|| {
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = datagram_stop.cancelled() => return,
                    datagram = datagram_reader.read_datagram() => {
                        let payload = match datagram {
                            Ok(datagram) if datagram.stream_id() == stream_id => {
                                let mut payload = datagram.into_payload();
                                Ok(payload.copy_to_bytes(payload.remaining()))
                            }
                            Ok(_) => continue,
                            Err(error) => Err(error),
                        };
                        let failed = payload.is_err();
                        let sent = tokio::select! {
                            _ = datagram_stop.cancelled() => return,
                            sent = datagram_tx.send(payload) => sent,
                        };
                        if sent.is_err() || failed {
                            return;
                        }
                    }
                }
            }
        })
    });
    let mut capsules = BytesMut::with_capacity(256);
    let mut assigned = false;
    let mut downlink_ready = false;
    let mut assignment_ack: Option<oneshot::Receiver<()>> = None;
    let (writer, commands) = ReliableQueue::new();
    // Standard clients may wait for the proxy to assign addresses unasked.
    if session.proof.is_standard() {
        let (tx, rx) = oneshot::channel();
        assignment_ack = Some(rx);
        writer.control(
            unsolicited_assignment(&session.lease, &session.routing)?,
            Some(tx),
        )?;
        assigned = true;
    }
    let writer_cancellation = CancellationToken::new();
    let connection = diagnostics.connection.clone();
    let mut peer_updates: Option<tokio::sync::watch::Receiver<Vec<Peer>>> = None;

    let mut result: Result<&'static str> = {
        // Poll writes independently: receive handlers only try_enqueue, even while
        // this future is waiting for peer stream credit.
        let writing =
            run_reliable_writer(&mut send_stream, commands, session, &writer_cancellation);
        tokio::pin!(writing);
        let mut writer_finished = false;
        let mut upload_streak = 0_u8;
        let mut capsule_streak = 0_u8;
        let mut result = async {
        'tunnel: loop {
            if upload_streak >= 16 && downlink_ready {
                upload_streak = 0;
                if let Some(packet) = session.downlink.try_packet() {
                    send_downlink(
                        session,
                        packet,
                        selected_mtu(&mtu, config.mtu, session.lease.ipv6.is_some()),
                        &mut H3Datagrams {
                            sender: &mut datagram_sender,
                            connection: &connection,
                            stream_id: stream_id.into_inner(),
                        },
                        &writer,
                        diagnostics,
                        Instant::now(),
                    )
                    .await?;
                }
            }
            let allow_capsules =
                capsule_streak < 8 || !diagnostics.datagrams_enabled || datagram_rx.is_empty();
            tokio::select! {
            biased;
            _ = session.cancellation.cancelled() => break Ok("cancelled"),
            result = &mut writing => {
                writer_finished = true;
                result?;
                break Err(ReliableWriteError::Closed.into());
            }
            result = async { assignment_ack.as_mut().unwrap().await }, if assignment_ack.is_some() => {
                result.map_err(|_| ReliableWriteError::Closed)?;
                assignment_ack = None;
                downlink_ready = true;
            }
            incoming = receive_stream.recv_data(), if allow_capsules => {
                upload_streak = upload_streak.saturating_add(1);
                capsule_streak = capsule_streak.saturating_add(1);
                let Some(mut incoming) = incoming? else {
                    break Ok("client_eof");
                };
                capsules.extend_from_slice(&incoming.copy_to_bytes(incoming.remaining()));
                while let Some((capsule_type, value)) = take_capsule(&mut capsules)? {
                    match capsule_type {
                        CAPSULE_MTU_SELECT => {
                            let responder = mtu.as_mut().ok_or(MasqueError::InvalidMtuMessage)?;
                            let first_selection = !responder.committed;
                            let selected = responder.commit(&value)?;
                            diagnostics.select_mtu(responder.selected)?;
                            let mut control = BytesMut::with_capacity(selected.len() + 16);
                            append_capsule(&mut control, CAPSULE_MTU_SELECTED, &selected)?;
                            writer.control(control.freeze(), None)?;
                            if first_selection {
                                tracing::info!(
                                    account_id = %session.identity.account_id,
                                    device_id = %session.proof.device_id,
                                    address = %session.lease.address,
                                    mtu = responder.selected,
                                    ceiling = config.mtu,
                                    "tunnel MTU selected"
                                );
                            }
                        }
                        CAPSULE_ADDRESS_REQUEST => {
                            if mtu.as_ref().is_some_and(|responder| !responder.committed) {
                                break 'tunnel Err(MasqueError::InvalidMtuMessage.into());
                            }
                            let (control, becomes_assigned) =
                                address_response(&session.lease, &session.routing, assigned, &value)?;
                            let ack = if becomes_assigned && !assigned {
                                let (tx, rx) = oneshot::channel();
                                assignment_ack = Some(rx);
                                Some(tx)
                            } else {
                                None
                            };
                            writer.control(control, ack)?;
                            if becomes_assigned {
                                assigned = true;
                            }
                        }
                        CAPSULE_DATAGRAM => {
                            if assigned {
                                if let Ok(packet) = decode_ip_bytes(value) {
                                    inject_packet(
                                        session,
                                        packet,
                                        selected_mtu(&mtu, config.mtu, session.lease.ipv6.is_some()),
                                    )
                                    .await?;
                                } else {
                                    session.services().metrics.dropped_from_client();
                                }
                            } else {
                                session.services().metrics.dropped_from_client();
                            }
                        }
                        CAPSULE_ADDRESS_ASSIGN => {
                            decode_address_assign(&value)?;
                        }
                        CAPSULE_PEER_OFFER if offers_peers && assigned && peer_updates.is_none() => {
                            let Ok(fingerprint) = peer::decode_offer(&value) else {
                                continue;
                            };
                            peer_updates = session.services().router.announce_peer(
                                session.lease.address,
                                connection.remote_address(),
                                fingerprint,
                            );
                            if let Some(updates) = peer_updates.as_mut() {
                                tracing::info!(
                                    address = %session.lease.address,
                                    endpoint = %connection.remote_address(),
                                    "device published for direct paths"
                                );
                                let peers = updates.borrow_and_update().clone();
                                writer.control(peers_capsule(&peers)?, None)?;
                            }
                        }
                        CAPSULE_ROUTE_ADVERTISEMENT => {
                            decode_route_advertisement(&value)?;
                        }
                        _ => {}
                    }
                }
            }
            datagram = datagram_rx.recv(), if diagnostics.datagrams_enabled => {
                upload_streak = upload_streak.saturating_add(1);
                capsule_streak = 0;
                let Some(datagram) = datagram else {
                    diagnostics.disable_datagrams("reader_ended");
                    continue;
                };
                let value = datagram?;
                if let Some(responder) = mtu.as_mut() {
                    if responder.is_probe(&value) {
                        match responder.accept_probe(&value) {
                            Ok(true) => match datagram_sender.send_datagram(value.clone().into()) {
                                        Ok(()) => responder.probe_echoed(&value)?,
                                        Err(error) => match datagram_error_kind(&error) {
                                            DatagramErrorKind::TooLarge => {}
                                            DatagramErrorKind::NotAvailable => {
                                                diagnostics.disable_datagrams("not_available");
                                            }
                                            DatagramErrorKind::Connection => break Err(error.into()),
                                        },
                                    },
                            Ok(false) => {}
                            Err(_) => session.services().metrics.dropped_from_client(),
                        }
                        continue;
                    }
                }
                if !assigned {
                    session.services().metrics.dropped_from_client();
                    continue;
                }
                match decode_ip_bytes(value) {
                    Ok(packet) => {
                        inject_packet(
                            session,
                            packet,
                            selected_mtu(&mtu, config.mtu, session.lease.ipv6.is_some()),
                        )
                        .await?;
                    }
                    Err(_) => session.services().metrics.dropped_from_client(),
                }
            }
            changed = async { peer_updates.as_mut().expect("guarded").changed().await }, if peer_updates.is_some() => {
                if changed.is_err() {
                    peer_updates = None;
                    continue;
                }
                let peers = peer_updates.as_mut().expect("guarded").borrow_and_update().clone();
                writer.control(peers_capsule(&peers)?, None)?;
            }
            packet = session.downlink.next_packet(), if downlink_ready => {
                upload_streak = 0;
                let Some(packet) = packet else {
                    break Ok("downlink_closed");
                };
                send_downlink(
                    session,
                    packet,
                    selected_mtu(&mtu, config.mtu, session.lease.ipv6.is_some()),
                    &mut H3Datagrams {
                        sender: &mut datagram_sender,
                        connection: &connection,
                        stream_id: stream_id.into_inner(),
                    },
                    &writer,
                    diagnostics,
                    Instant::now(),
                ).await?;
            }
            }
        }
        }
        .await;
        drop(writer);
        if result.is_err() || session.cancellation.is_cancelled() {
            writer_cancellation.cancel();
        }
        if !writer_finished {
            let write_result = tokio::time::timeout(RELIABLE_TIMEOUT, &mut writing)
                .await
                .map_err(|_| ReliableWriteError::Timeout.into())
                .and_then(|result| result);
            if result.is_ok() {
                if session.cancellation.is_cancelled() {
                    result = Ok("cancelled");
                } else if let Err(error) = write_result {
                    result = Err(error);
                }
            }
        }
        result
    };
    datagram_cancellation.cancel();
    if let Some(datagram_task) = datagram_task {
        if let Err(error) = datagram_task.await {
            diagnostics.datagram_reader_failed = true;
            if result.is_ok() {
                result = Err(error.into());
            }
        }
    }
    receive_stream.stop_sending(h3::error::Code::H3_NO_ERROR);
    if result.is_err() || session.cancellation.is_cancelled() {
        send_stream.stop_stream(h3::error::Code::H3_NO_ERROR);
    }
    result
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TunnelTermination {
    reason: &'static str,
    unexpected: bool,
    code: Option<u64>,
}

impl TunnelTermination {
    fn normal(reason: &'static str) -> Self {
        Self {
            reason,
            unexpected: false,
            code: None,
        }
    }

    fn failure(reason: &'static str, code: Option<u64>) -> Self {
        Self {
            reason,
            unexpected: true,
            code,
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("session cancelled")]
struct SessionCancelled;

#[derive(Debug, thiserror::Error)]
enum ReliableWriteError {
    #[error("HTTP/3 reliable writer queue overloaded")]
    Overloaded,
    #[error("HTTP/3 reliable writer deadline exceeded")]
    Timeout,
    #[error("HTTP/3 reliable writer closed")]
    Closed,
}

struct ReliableCommand {
    data: Bytes,
    ip_bytes: usize,
    ip_packets: u64,
    deadline: tokio::time::Instant,
    acknowledgement: Option<oneshot::Sender<()>>,
    _bytes: OwnedSemaphorePermit,
}

struct ReliableQueue {
    control: mpsc::Sender<ReliableCommand>,
    data: mpsc::Sender<ReliableCommand>,
    control_bytes: Arc<Semaphore>,
    data_bytes: Arc<Semaphore>,
}

struct ReliableCommands {
    control: mpsc::Receiver<ReliableCommand>,
    data: mpsc::Receiver<ReliableCommand>,
}

impl ReliableQueue {
    fn new() -> (Self, ReliableCommands) {
        let (control, control_rx) = mpsc::channel(RELIABLE_CONTROL_COMMANDS);
        let (data, data_rx) = mpsc::channel(RELIABLE_DATA_COMMANDS);
        (
            Self {
                control,
                data,
                control_bytes: Arc::new(Semaphore::new(RELIABLE_CONTROL_BYTES)),
                data_bytes: Arc::new(Semaphore::new(RELIABLE_DATA_BYTES)),
            },
            ReliableCommands {
                control: control_rx,
                data: data_rx,
            },
        )
    }

    fn control(&self, data: Bytes, acknowledgement: Option<oneshot::Sender<()>>) -> Result<()> {
        Self::enqueue(
            &self.control,
            &self.control_bytes,
            data,
            0,
            0,
            acknowledgement,
        )
    }

    fn packet(&self, packet: &Bytes) -> Result<()> {
        let mut data = BytesMut::with_capacity(packet.len() + 16);
        append_ip_capsule(&mut data, packet)?;
        Self::enqueue(
            &self.data,
            &self.data_bytes,
            data.freeze(),
            packet.len(),
            1,
            None,
        )
    }

    fn enqueue(
        queue: &mpsc::Sender<ReliableCommand>,
        budget: &Arc<Semaphore>,
        data: Bytes,
        ip_bytes: usize,
        ip_packets: u64,
        acknowledgement: Option<oneshot::Sender<()>>,
    ) -> Result<()> {
        let size = u32::try_from(data.len()).map_err(|_| ReliableWriteError::Overloaded)?;
        let permit = budget
            .clone()
            .try_acquire_many_owned(size)
            .map_err(|_| ReliableWriteError::Overloaded)?;
        queue
            .try_send(ReliableCommand {
                data,
                ip_bytes,
                ip_packets,
                deadline: tokio::time::Instant::now() + RELIABLE_TIMEOUT,
                acknowledgement,
                _bytes: permit,
            })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => ReliableWriteError::Overloaded,
                mpsc::error::TrySendError::Closed(_) => ReliableWriteError::Closed,
            })?;
        Ok(())
    }
}

async fn run_reliable_writer<S, B>(
    stream: &mut h3::server::RequestStream<S, B>,
    mut commands: ReliableCommands,
    session: &Session,
    cancellation: &CancellationToken,
) -> Result<()>
where
    S: h3::quic::SendStream<B>,
    B: Buf + From<Bytes>,
{
    let mut control_open = true;
    let mut data_open = true;
    loop {
        if !control_open && !data_open {
            break;
        }
        let command = tokio::select! {
            biased;
            _ = cancellation.cancelled() => return Err(SessionCancelled.into()),
            _ = session.cancellation.cancelled() => return Err(SessionCancelled.into()),
            command = commands.control.recv(), if control_open => {
                control_open = command.is_some();
                command
            }
            command = commands.data.recv(), if data_open => {
                data_open = command.is_some();
                command
            }
        };
        let Some(command) = command else { continue };
        if tokio::time::Instant::now() >= command.deadline {
            return Err(ReliableWriteError::Timeout.into());
        }
        // Expiry includes queue residence and the in-flight write. A partially written
        // capsule cannot be preempted by control data without corrupting the stream.
        tokio::select! {
            biased;
            _ = cancellation.cancelled() => return Err(SessionCancelled.into()),
            _ = session.cancellation.cancelled() => return Err(SessionCancelled.into()),
            result = tokio::time::timeout_at(command.deadline, stream.send_data(command.data.into())) => {
                result.map_err(|_| ReliableWriteError::Timeout)??;
            }
        }
        if command.ip_packets != 0 {
            for _ in 0..command.ip_packets {
                session.services().metrics.sent_to_client();
            }
            session
                .usage
                .downloaded(command.ip_bytes as u64, command.ip_packets);
        }
        if let Some(acknowledgement) = command.acknowledgement {
            let _ = acknowledgement.send(());
        }
    }
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => Err(SessionCancelled.into()),
        _ = session.cancellation.cancelled() => Err(SessionCancelled.into()),
        result = tokio::time::timeout(RELIABLE_TIMEOUT, stream.finish()) => {
            result.map_err(|_| ReliableWriteError::Timeout)??;
            Ok(())
        }
    }
}

fn tunnel_termination(
    result: &Result<&'static str>,
    cancelled: bool,
    quic_close: Option<&quinn::ConnectionError>,
) -> TunnelTermination {
    use h3::error::{Code, StreamError};
    let error = match result {
        Ok(reason) => return TunnelTermination::normal(reason),
        Err(error) => error,
    };
    if error.is::<SessionCancelled>() || (cancelled && error.is::<RouteError>()) {
        return TunnelTermination::normal("cancelled");
    }
    if let Some(error) = error.downcast_ref::<ReliableWriteError>() {
        return TunnelTermination::failure(
            match error {
                ReliableWriteError::Overloaded => "capsule_writer_overloaded",
                ReliableWriteError::Timeout => "capsule_writer_timeout",
                ReliableWriteError::Closed => "capsule_writer_closed",
            },
            None,
        );
    }
    if let Some(error) = error.downcast_ref::<StreamError>() {
        if error.is_h3_no_error() {
            return TunnelTermination::normal("h3_no_error");
        }
        match error {
            StreamError::RemoteClosing => return TunnelTermination::normal("peer_closing"),
            StreamError::RemoteTerminate {
                code: Code::H3_REQUEST_CANCELLED,
                ..
            } => {
                return TunnelTermination::normal("client_cancelled");
            }
            StreamError::RemoteTerminate { code, .. } | StreamError::StreamError { code, .. } => {
                return TunnelTermination::failure("h3_stream_error", Some(code.value()));
            }
            StreamError::HeaderTooBig { .. } => {
                return TunnelTermination::failure("h3_headers_too_large", None);
            }
            StreamError::ConnectionError(error) => {
                return h3_connection_termination(error, quic_close);
            }
            _ => {}
        }
    }
    if let Some(error) = error.downcast_ref::<h3::error::ConnectionError>() {
        return h3_connection_termination(error, quic_close);
    }
    if error.is::<MasqueError>() {
        return TunnelTermination::failure("capsule_protocol_error", None);
    }
    if error.is::<MtuError>() {
        return TunnelTermination::failure("datagram_mtu_invalid", None);
    }
    if error.is::<RouteError>() {
        return TunnelTermination::failure("router_error", None);
    }
    if error.is::<tokio::task::JoinError>() {
        return TunnelTermination::failure("datagram_reader_failed", None);
    }
    quic_close
        .map(quic_termination)
        .unwrap_or_else(|| TunnelTermination::failure("tunnel_error", None))
}

fn h3_connection_termination(
    error: &h3::error::ConnectionError,
    quic_close: Option<&quinn::ConnectionError>,
) -> TunnelTermination {
    use h3::error::{ConnectionError, LocalError};
    if error.is_h3_no_error() {
        return TunnelTermination::normal("h3_no_error");
    }
    match error {
        ConnectionError::Timeout => TunnelTermination::failure("quic_timeout", None),
        ConnectionError::Local {
            error: LocalError::Application { code, .. },
            ..
        } => TunnelTermination::failure("h3_connection_error", Some(code.value())),
        ConnectionError::Remote(h3::quic::ConnectionErrorIncoming::ApplicationClose {
            error_code,
        }) => {
            if *error_code == 0 {
                TunnelTermination::normal("peer_closed")
            } else {
                TunnelTermination::failure("peer_application_error", Some(*error_code))
            }
        }
        _ => quic_close
            .map(quic_termination)
            .unwrap_or_else(|| TunnelTermination::failure("h3_connection_error", None)),
    }
}

fn quic_termination(error: &quinn::ConnectionError) -> TunnelTermination {
    use quinn::ConnectionError;
    match error {
        ConnectionError::LocallyClosed => TunnelTermination::normal("local_close"),
        ConnectionError::ApplicationClosed(close)
            if close.error_code.into_inner() == 0
                || close.error_code.into_inner() == h3::error::Code::H3_NO_ERROR.value() =>
        {
            TunnelTermination::normal("peer_closed")
        }
        ConnectionError::ConnectionClosed(close) if u64::from(close.error_code) == 0 => {
            TunnelTermination::normal("peer_closed")
        }
        ConnectionError::ApplicationClosed(close) => TunnelTermination::failure(
            "peer_application_error",
            Some(close.error_code.into_inner()),
        ),
        ConnectionError::TransportError(error) => {
            TunnelTermination::failure("quic_transport_error", Some(u64::from(error.code)))
        }
        ConnectionError::ConnectionClosed(close) => {
            TunnelTermination::failure("quic_transport_error", Some(u64::from(close.error_code)))
        }
        ConnectionError::TimedOut => TunnelTermination::failure("quic_timeout", None),
        ConnectionError::Reset => TunnelTermination::failure("quic_reset", None),
        _ => TunnelTermination::failure("quic_connection_error", None),
    }
}

#[derive(Default)]
struct Http3SendCounters {
    // DATAGRAM enqueue can be evicted; capsule submissions can still block or fail.
    datagram_queued_packets: u64,
    datagram_queued_ip_bytes: u64,
    capsule_submitted_packets: u64,
    capsule_submitted_ip_bytes: u64,
    oversize_fallback_packets: u64,
    oversize_fallback_ip_bytes: u64,
    max_oversize_ip_bytes: usize,
    unavailable_fallback_packets: u64,
}

impl Http3SendCounters {
    fn datagram_queued(&mut self, ip_bytes: usize) {
        self.datagram_queued_packets += 1;
        self.datagram_queued_ip_bytes += ip_bytes as u64;
    }

    fn capsule_submitted(&mut self, ip_bytes: usize, packets: u64) {
        self.capsule_submitted_packets += packets;
        self.capsule_submitted_ip_bytes += ip_bytes as u64;
    }

    fn fallback(&mut self, kind: DatagramErrorKind, ip_bytes: usize) -> bool {
        match kind {
            DatagramErrorKind::TooLarge => {
                self.oversize_fallback_packets += 1;
                self.oversize_fallback_ip_bytes += ip_bytes as u64;
                self.max_oversize_ip_bytes = self.max_oversize_ip_bytes.max(ip_bytes);
                self.oversize_fallback_packets == 1
            }
            DatagramErrorKind::NotAvailable => {
                self.unavailable_fallback_packets += 1;
                self.unavailable_fallback_packets == 1
            }
            DatagramErrorKind::Connection => false,
        }
    }
}

struct Http3Diagnostics {
    connection: quinn::Connection,
    stream_id: u64,
    selected_mtu: u16,
    datagrams_enabled: bool,
    datagrams_disabled_reason: &'static str,
    datagram_reader_failed: bool,
    min_oversize_ip_capacity: Option<usize>,
    packet_mtu: DatagramMtu,
    mtu_reductions: u64,
    too_large_retries: u64,
    feedback: FeedbackPolicy,
    sends: Http3SendCounters,
}

impl Http3Diagnostics {
    fn new(connection: quinn::Connection, stream_id: u64, datagrams: bool, mtu: u16) -> Self {
        let stats = connection.stats();
        tracing::info!(
            datagrams_enabled = datagrams,
            configured_mtu = mtu,
            quic_datagram_capacity = ?connection.max_datagram_size(),
            ip_datagram_capacity = ?ip_datagram_capacity(connection.max_datagram_size(), stream_id),
            quic_path_mtu = stats.path.current_mtu,
            quic_rtt_ms = stats.path.rtt.as_millis() as u64,
            quic_path_sent_packets = stats.path.sent_packets,
            quic_path_lost_packets = stats.path.lost_packets,
            quic_path_congestion_events = stats.path.congestion_events,
            quic_path_black_holes = stats.path.black_holes_detected,
            "HTTP/3 tunnel transport started"
        );
        Self {
            connection,
            stream_id,
            selected_mtu: mtu,
            datagrams_enabled: datagrams,
            datagrams_disabled_reason: if datagrams { "none" } else { "not_negotiated" },
            datagram_reader_failed: false,
            min_oversize_ip_capacity: None,
            packet_mtu: DatagramMtu::new(mtu),
            mtu_reductions: 0,
            too_large_retries: 0,
            feedback: FeedbackPolicy::default(),
            sends: Http3SendCounters::default(),
        }
    }

    fn fallback(&mut self, kind: DatagramErrorKind, ip_bytes: usize) {
        let capacity = self.connection.max_datagram_size();
        let ip_capacity = ip_datagram_capacity(capacity, self.stream_id);
        if kind == DatagramErrorKind::TooLarge {
            if let Some(capacity) = ip_capacity {
                self.min_oversize_ip_capacity = Some(
                    self.min_oversize_ip_capacity
                        .map_or(capacity, |previous| previous.min(capacity)),
                );
            }
        }
        if self.sends.fallback(kind, ip_bytes) {
            tracing::info!(
                reason = if kind == DatagramErrorKind::TooLarge { "nonconverging_df" } else { "not_available" },
                ip_bytes,
                packet_mtu = self.packet_mtu.limit(),
                quic_datagram_capacity = ?capacity,
                ip_datagram_capacity = ?ip_capacity,
                "HTTP/3 downlink capsule fallback started"
            );
        }
    }

    fn disable_datagrams(&mut self, reason: &'static str) {
        if self.datagrams_enabled {
            self.datagrams_enabled = false;
            self.datagrams_disabled_reason = reason;
            tracing::info!(reason, "HTTP/3 tunnel switched to capsules");
        }
    }

    fn select_mtu(&mut self, mtu: u16) -> Result<()> {
        // Selection is a ceiling, not a live path measurement. Idempotent
        // selections must not restore a limit reduced by subsequent sends.
        self.packet_mtu.update(usize::from(mtu))?;
        self.selected_mtu = mtu;
        Ok(())
    }

    fn refresh_packet_mtu(&mut self, capacity: Option<usize>, session: &Session) -> Result<()> {
        if let Some(capacity) = capacity {
            let previous = self.packet_mtu.limit();
            if self.packet_mtu.update(capacity)? {
                self.mtu_reductions += 1;
                session.services().metrics.datagram_mtu_reduced();
                // At most four events per authenticated tunnel, then the final summary.
                if self.mtu_reductions <= 4 {
                    tracing::info!(
                        previous_packet_mtu = previous,
                        packet_mtu = self.packet_mtu.limit(),
                        selected_mtu = self.selected_mtu,
                        "HTTP/3 downlink packet MTU reduced"
                    );
                }
            }
        } else {
            self.disable_datagrams("not_available");
        }
        Ok(())
    }

    fn finish(&self, termination: TunnelTermination, session: &Session) {
        let stats = self.connection.stats();
        if termination.unexpected || self.datagram_reader_failed {
            tracing::warn!(
                tunnel_id = session.tunnel_id,
                account_id = %session.identity.account_id,
                device_id = %session.proof.device_id,
                reason = termination.reason,
                error_code = ?termination.code,
                datagram_reader_failed = self.datagram_reader_failed,
                "authenticated HTTP/3 tunnel stopped unexpectedly"
            );
        }
        tracing::info!(
            reason = termination.reason,
            error_code = ?termination.code,
            selected_mtu = self.selected_mtu,
            packet_mtu = self.packet_mtu.limit(),
            packet_mtu_reductions = self.mtu_reductions,
            too_large_retries = self.too_large_retries,
            datagrams_enabled = self.datagrams_enabled,
            datagrams_disabled_reason = self.datagrams_disabled_reason,
            quic_datagram_capacity = ?self.connection.max_datagram_size(),
            ip_datagram_capacity = ?ip_datagram_capacity(self.connection.max_datagram_size(), self.stream_id),
            quic_path_mtu = stats.path.current_mtu,
            quic_rtt_ms = stats.path.rtt.as_millis() as u64,
            quic_path_sent_packets = stats.path.sent_packets,
            quic_path_lost_packets = stats.path.lost_packets,
            quic_path_congestion_events = stats.path.congestion_events,
            quic_path_black_holes = stats.path.black_holes_detected,
            datagram_queued_packets = self.sends.datagram_queued_packets,
            datagram_queued_ip_bytes = self.sends.datagram_queued_ip_bytes,
            capsule_submitted_packets = self.sends.capsule_submitted_packets,
            capsule_submitted_ip_bytes = self.sends.capsule_submitted_ip_bytes,
            oversize_fallback_packets = self.sends.oversize_fallback_packets,
            oversize_fallback_ip_bytes = self.sends.oversize_fallback_ip_bytes,
            max_oversize_ip_bytes = self.sends.max_oversize_ip_bytes,
            min_oversize_ip_capacity = ?self.min_oversize_ip_capacity,
            unavailable_fallback_packets = self.sends.unavailable_fallback_packets,
            "HTTP/3 tunnel transport summary"
        );
    }
}

fn is_connect_ip(request: &http::Request<()>) -> bool {
    request.method() == http::Method::CONNECT
        && is_masque_path(request.uri().path())
        && request.extensions().get::<Protocol>() == Some(&Protocol::CONNECT_IP)
}

fn success_response(
    config: &Http3Config,
    mtu: Option<&MtuResponder>,
    lease: &Lease,
) -> http::Response<()> {
    let mut response = http::Response::new(());
    *response.status_mut() = http::StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(CAPSULE_PROTOCOL, http::HeaderValue::from_static("?1"));
    headers.insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    set_security_headers(headers);
    set_version_headers(headers);
    headers.insert("X-Porta-MTU", config.mtu.to_string().parse().unwrap());
    headers.insert(
        "X-Porta-Gateway",
        lease.gateway.to_string().parse().unwrap(),
    );
    if let Some(dns) = config.dns {
        headers.insert("X-Porta-DNS", dns.to_string().parse().unwrap());
    }
    if let Some(mtu) = mtu {
        headers.insert(MTU_DISCOVERY_HEADER, mtu.offer().parse().unwrap());
    }
    response
}

/// A retryable refusal whose reason tells a multi-gateway client to try
/// another gateway.
async fn send_unavailable<S, B>(
    stream: &mut h3::server::RequestStream<S, B>,
    message: &'static str,
) -> Result<()>
where
    S: h3::quic::BidiStream<B>,
    B: Buf + From<Bytes>,
{
    let mut response = http::Response::new(());
    *response.status_mut() = http::StatusCode::SERVICE_UNAVAILABLE;
    for (name, value) in [
        (http::header::CONTENT_TYPE, "text/plain; charset=utf-8"),
        (http::header::CACHE_CONTROL, "no-store"),
        (http::header::RETRY_AFTER, "5"),
    ] {
        response
            .headers_mut()
            .insert(name, http::HeaderValue::from_static(value));
    }
    response
        .headers_mut()
        .insert(REASON_HEADER, http::HeaderValue::from_static(message));
    set_security_headers(response.headers_mut());
    stream.send_response(response).await?;
    stream
        .send_data(Bytes::from_static(message.as_bytes()).into())
        .await?;
    stream.finish().await?;
    Ok(())
}

async fn send_error<S, B>(
    stream: &mut h3::server::RequestStream<S, B>,
    status: http::StatusCode,
    message: &'static str,
    versions: bool,
) -> Result<()>
where
    S: h3::quic::BidiStream<B>,
    B: Buf + From<Bytes>,
{
    let mut response = http::Response::new(());
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    set_security_headers(response.headers_mut());
    if versions {
        set_version_headers(response.headers_mut());
    }
    stream.send_response(response).await?;
    stream
        .send_data(Bytes::from_static(message.as_bytes()).into())
        .await?;
    stream.finish().await?;
    Ok(())
}

async fn send_forbidden<S, B>(
    stream: &mut h3::server::RequestStream<S, B>,
    reason: DenialReason,
) -> Result<()>
where
    S: h3::quic::BidiStream<B>,
    B: Buf + From<Bytes>,
{
    let mut response = http::Response::new(());
    *response.status_mut() = http::StatusCode::FORBIDDEN;
    response.headers_mut().insert(
        REASON_HEADER,
        http::HeaderValue::from_static(reason.as_str()),
    );
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    set_security_headers(response.headers_mut());
    stream.send_response(response).await?;
    stream
        .send_data(Bytes::from(format!("{reason}\n")).into())
        .await?;
    stream.finish().await?;
    Ok(())
}

async fn send_unauthorized<S, B>(stream: &mut h3::server::RequestStream<S, B>) -> Result<()>
where
    S: h3::quic::BidiStream<B>,
    B: Buf + From<Bytes>,
{
    let mut response = http::Response::new(());
    *response.status_mut() = http::StatusCode::UNAUTHORIZED;
    response
        .headers_mut()
        .insert(http::header::WWW_AUTHENTICATE, porta_authenticate_header());
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    set_security_headers(response.headers_mut());
    stream.send_response(response).await?;
    stream
        .send_data(Bytes::from_static(b"unauthorized\n").into())
        .await?;
    stream.finish().await?;
    Ok(())
}

fn porta_authenticate_header() -> http::HeaderValue {
    http::HeaderValue::from_str(&["Bearer", " realm=\"porta\""].concat())
        .expect("static authentication challenge is valid")
}

async fn send_method_not_allowed<S, B>(stream: &mut h3::server::RequestStream<S, B>) -> Result<()>
where
    S: h3::quic::BidiStream<B>,
    B: Buf + From<Bytes>,
{
    let mut response = http::Response::new(());
    *response.status_mut() = http::StatusCode::METHOD_NOT_ALLOWED;
    response.headers_mut().insert(
        http::header::ALLOW,
        http::HeaderValue::from_static("CONNECT"),
    );
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    set_security_headers(response.headers_mut());
    stream.send_response(response).await?;
    stream
        .send_data(Bytes::from_static(b"Method Not Allowed\n").into())
        .await?;
    stream.finish().await?;
    Ok(())
}

async fn send_open_error<S, B>(
    stream: &mut h3::server::RequestStream<S, B>,
    error: OpenSessionError,
) -> Result<()>
where
    S: h3::quic::BidiStream<B>,
    B: Buf + From<Bytes>,
{
    match error {
        OpenSessionError::Unauthorized => send_unauthorized(stream).await,
        OpenSessionError::Forbidden(reason) => send_forbidden(stream, reason).await,
        OpenSessionError::RateLimited {
            retry_after_seconds,
        } => {
            let mut response = http::Response::new(());
            *response.status_mut() = http::StatusCode::TOO_MANY_REQUESTS;
            response.headers_mut().insert(
                http::header::RETRY_AFTER,
                retry_after_seconds.to_string().parse().unwrap(),
            );
            response.headers_mut().insert(
                http::header::CONTENT_TYPE,
                http::HeaderValue::from_static("text/plain; charset=utf-8"),
            );
            response.headers_mut().insert(
                http::header::CACHE_CONTROL,
                http::HeaderValue::from_static("no-store"),
            );
            set_security_headers(response.headers_mut());
            stream.send_response(response).await?;
            stream
                .send_data(Bytes::from_static(b"too many authentication attempts\n").into())
                .await?;
            stream.finish().await?;
            Ok(())
        }
        OpenSessionError::Unavailable(message) => send_unavailable(stream, message).await,
        OpenSessionError::Lease(LeaseError::Exhausted | LeaseError::Internal) => {
            send_error(
                stream,
                http::StatusCode::SERVICE_UNAVAILABLE,
                "no tunnel addresses available\n",
                false,
            )
            .await
        }
        OpenSessionError::Route(RouteError::Conflict) => {
            send_error(
                stream,
                http::StatusCode::CONFLICT,
                "tunnel lease superseded\n",
                false,
            )
            .await
        }
        OpenSessionError::Route(RouteError::Unavailable) => {
            send_error(
                stream,
                http::StatusCode::SERVICE_UNAVAILABLE,
                "packet router unavailable\n",
                false,
            )
            .await
        }
    }
}

fn set_version_headers(headers: &mut http::HeaderMap) {
    headers.insert(
        HEADER_VERSION,
        http::HeaderValue::from_static(PROTOCOL_VERSION),
    );
    headers.insert(
        HEADER_MIN_VERSION,
        http::HeaderValue::from_static(PROTOCOL_VERSION),
    );
    headers.insert(
        HEADER_MAX_VERSION,
        http::HeaderValue::from_static(PROTOCOL_VERSION),
    );
}

/// ADDRESS_ASSIGN with all of the client's addresses under request ID zero,
/// followed by the route advertisement.
pub(crate) fn unsolicited_assignment(
    lease: &Lease,
    routing: &crate::transport::session::TunnelRouting,
) -> Result<Bytes> {
    let mut addresses = vec![Address {
        request_id: 0,
        prefix: IpNet::V4(Ipv4Net::new(lease.address, 32).expect("IPv4 /32 is valid")),
    }];
    if let Some(ipv6) = lease.ipv6 {
        addresses.push(Address {
            request_id: 0,
            prefix: IpNet::V6(Ipv6Net::new(ipv6.address, 128).expect("IPv6 /128 is valid")),
        });
    }
    let assignment = encode_address_assign(&addresses)?;
    let routes = encode_route_advertisement(&routing.advertisement())?;
    let mut control = BytesMut::with_capacity(assignment.len() + routes.len() + 16);
    append_capsule(&mut control, CAPSULE_ADDRESS_ASSIGN, &assignment)?;
    append_capsule(&mut control, CAPSULE_ROUTE_ADVERTISEMENT, &routes)?;
    Ok(control.freeze())
}

fn peers_capsule(peers: &[Peer]) -> Result<Bytes> {
    let value = peer::encode_peers(peers)?;
    let mut control = BytesMut::with_capacity(value.len() + 16);
    append_capsule(&mut control, CAPSULE_PEERS, &value)?;
    Ok(control.freeze())
}

pub(crate) fn address_response(
    lease: &Lease,
    routing: &crate::transport::session::TunnelRouting,
    assigned: bool,
    value: &[u8],
) -> Result<(Bytes, bool)> {
    let requests = decode_address_request(value)?;
    let mut responses = Vec::with_capacity(requests.len() + 2);
    let mut requested_ipv4 = None;
    let mut requested_ipv6 = None;
    for request in requests {
        match request.prefix {
            IpNet::V4(_) if requested_ipv4.is_none() => requested_ipv4 = Some(request.request_id),
            IpNet::V6(_) if requested_ipv6.is_none() && lease.ipv6.is_some() => {
                requested_ipv6 = Some(request.request_id);
            }
            // Requests this gateway cannot satisfy get the unspecified address.
            IpNet::V4(_) => responses.push(Address {
                request_id: request.request_id,
                prefix: IpNet::V4(
                    Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 32).expect("IPv4 /32 is valid"),
                ),
            }),
            IpNet::V6(_) => responses.push(Address {
                request_id: request.request_id,
                prefix: IpNet::V6(
                    Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 128).expect("IPv6 /128 is valid"),
                ),
            }),
        }
    }
    let becomes_assigned = assigned || requested_ipv4.is_some() || requested_ipv6.is_some();
    // Every assignment lists all of the client's addresses (RFC 9484 4.7.2);
    // addresses it did not request carry request ID zero.
    if becomes_assigned {
        responses.push(Address {
            request_id: requested_ipv4.unwrap_or(0),
            prefix: IpNet::V4(Ipv4Net::new(lease.address, 32).expect("IPv4 /32 is valid")),
        });
        if let Some(ipv6) = lease.ipv6 {
            responses.push(Address {
                request_id: requested_ipv6.unwrap_or(0),
                prefix: IpNet::V6(Ipv6Net::new(ipv6.address, 128).expect("IPv6 /128 is valid")),
            });
        }
    }
    let assignment = encode_address_assign(&responses)?;
    let mut control = BytesMut::with_capacity(assignment.len() + 352);
    if becomes_assigned && !assigned {
        use bytes::BufMut as _;
        use rand::Rng as _;
        let mut entropy = [0_u8; STARTUP_GREASE_ENTROPY_LEN];
        rand::rng().fill_bytes(&mut entropy);
        let mut writer = (&mut control).writer();
        write_startup_grease_capsules(&mut Encoder::new(&mut writer), &entropy)?;
    }
    append_capsule(&mut control, CAPSULE_ADDRESS_ASSIGN, &assignment)?;
    if becomes_assigned {
        let routes = encode_route_advertisement(&routing.advertisement())?;
        append_capsule(&mut control, CAPSULE_ROUTE_ADVERTISEMENT, &routes)?;
    }
    Ok((control.freeze(), becomes_assigned))
}

pub(crate) fn clamp_packet_mss(packet: Bytes, mtu: usize) -> Bytes {
    match crate::wire::ip::clamped_tcp_mss(&packet, mtu) {
        Some(clamped) => Bytes::from(clamped),
        None => packet,
    }
}

pub(crate) async fn inject_packet(session: &Session, packet: Bytes, mtu: u16) -> Result<()> {
    if packet.len() > usize::from(mtu) {
        session.services().metrics.dropped_from_client();
        return Ok(());
    }
    let Ok(info) = parse_ip(&packet) else {
        session.services().metrics.dropped_from_client();
        return Ok(());
    };
    if !session.may_send_from(info.source) {
        session.services().metrics.dropped_from_client();
        return Ok(());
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
    Ok(())
}

trait DownlinkDatagrams {
    fn capacity(&self) -> Option<usize>;
    fn send(&mut self, packet: &Bytes) -> std::result::Result<(), DatagramFailure>;
}

struct DatagramFailure {
    kind: DatagramErrorKind,
    error: anyhow::Error,
}

struct H3Datagrams<'a, SendHandler, B>
where
    SendHandler: h3_datagram::quic_traits::SendDatagram<B>,
    B: Buf,
{
    sender: &'a mut h3_datagram::datagram_handler::DatagramSender<SendHandler, B>,
    connection: &'a quinn::Connection,
    stream_id: u64,
}

impl<SendHandler, B> DownlinkDatagrams for H3Datagrams<'_, SendHandler, B>
where
    SendHandler: h3_datagram::quic_traits::SendDatagram<B>,
    B: Buf + From<Bytes>,
{
    fn capacity(&self) -> Option<usize> {
        ip_datagram_capacity(self.connection.max_datagram_size(), self.stream_id)
    }

    fn send(&mut self, packet: &Bytes) -> std::result::Result<(), DatagramFailure> {
        let mut value = BytesMut::with_capacity(packet.len() + 1);
        value.extend_from_slice(&[0]);
        value.extend_from_slice(packet);
        self.sender
            .send_datagram(value.freeze().into())
            .map_err(|error| DatagramFailure {
                kind: datagram_error_kind(&error),
                error: error.into(),
            })
    }
}

async fn send_downlink(
    session: &Session,
    packet: Bytes,
    mtu: u16,
    datagrams: &mut impl DownlinkDatagrams,
    writer: &ReliableQueue,
    diagnostics: &mut Http3Diagnostics,
    now: Instant,
) -> Result<()> {
    let mut initial = Some(packet);
    let mut pending = VecDeque::new();
    let mut retries = 0;
    while let Some(packet) = initial.take().or_else(|| pending.pop_front()) {
        if session.cancellation.is_cancelled() {
            return Err(SessionCancelled.into());
        }
        if diagnostics.datagrams_enabled {
            diagnostics.refresh_packet_mtu(datagrams.capacity(), session)?;
        }
        let limit = if diagnostics.datagrams_enabled {
            diagnostics.packet_mtu.limit()
        } else {
            usize::from(mtu)
        };
        let is_ipv6 = crate::wire::ip::ip_version(&packet) == Some(6);
        let effective_limit = if is_ipv6
            && diagnostics.datagrams_enabled
            && limit < crate::wire::ip::IPV6_MIN_MTU
            && usize::from(mtu) >= crate::wire::ip::IPV6_MIN_MTU
        {
            crate::wire::ip::IPV6_MIN_MTU
        } else {
            limit
        };
        let packet = clamp_packet_mss(packet, effective_limit);
        if is_ipv6
            && diagnostics.datagrams_enabled
            && packet.len() > limit
            && packet.len() <= effective_limit
        {
            // IPv6 senders cannot go below 1280 bytes, so a smaller datagram
            // path carries packets up to 1280 bytes on the reliable stream.
            writer.packet(&packet)?;
            session.services().metrics.datagram_oversize();
            diagnostics.fallback(DatagramErrorKind::TooLarge, packet.len());
            diagnostics.sends.capsule_submitted(packet.len(), 1);
            continue;
        }
        if packet.len() > effective_limit {
            match fragment_ipv4(&packet, effective_limit) {
                Ok(fragments) => {
                    session.services().metrics.mtu_fragmented();
                    // Only unsent data is re-fragmented when the path shrinks mid-packet.
                    for fragment in fragments.into_iter().rev() {
                        pending.push_front(fragment);
                    }
                    continue;
                }
                Err(MtuError::FragmentationNeeded) => {
                    match icmp_fragmentation_needed(
                        &packet,
                        &session.lease,
                        effective_limit,
                        ICMP_IDENTIFICATION.fetch_add(1, Ordering::Relaxed) as u16,
                    ) {
                        Ok(reply) => {
                            let decision = diagnostics.feedback.on_oversized(
                                &packet,
                                effective_limit,
                                usize::from(mtu),
                                now,
                                diagnostics.connection.rtt(),
                            );
                            if decision.send_icmp {
                                session
                                    .services()
                                    .router
                                    .inject_validated(session.cancellation.clone(), reply)
                                    .await
                                    .map_err(anyhow::Error::new)?;
                                session.services().metrics.mtu_icmp_sent();
                            } else if !decision.use_capsule {
                                session.services().metrics.mtu_icmp_rate_limited();
                            }
                            if decision.use_capsule && diagnostics.datagrams_enabled {
                                writer.packet(&packet)?;
                                session.services().metrics.datagram_oversize();
                                diagnostics.fallback(DatagramErrorKind::TooLarge, packet.len());
                                diagnostics.sends.capsule_submitted(packet.len(), 1);
                            }
                        }
                        Err(MtuError::IcmpSuppressed) => {
                            session.services().metrics.mtu_icmp_suppressed()
                        }
                        Err(MtuError::InvalidMtu) => return Err(MtuError::InvalidMtu.into()),
                        Err(_) => session.services().metrics.invalid_tun_packet(),
                    }
                    continue;
                }
                Err(MtuError::InvalidMtu) => return Err(MtuError::InvalidMtu.into()),
                Err(_) => {
                    session.services().metrics.invalid_tun_packet();
                    continue;
                }
            }
        }
        if !diagnostics.datagrams_enabled {
            writer.packet(&packet)?;
            diagnostics.sends.capsule_submitted(packet.len(), 1);
            continue;
        }
        match datagrams.send(&packet) {
            Ok(()) => {
                diagnostics.sends.datagram_queued(packet.len());
                session.services().metrics.sent_to_client();
                session.usage.downloaded(packet.len() as u64, 1);
            }
            Err(failure) => match failure.kind {
                DatagramErrorKind::TooLarge => {
                    retries += 1;
                    let previous = diagnostics.packet_mtu.limit();
                    diagnostics.refresh_packet_mtu(datagrams.capacity(), session)?;
                    if retries > MAX_DATAGRAM_RETRIES
                        || (diagnostics.datagrams_enabled
                            && diagnostics.packet_mtu.limit() >= previous)
                    {
                        return Err(failure
                            .error
                            .context("HTTP/3 datagram capacity did not converge"));
                    }
                    diagnostics.too_large_retries += 1;
                    pending.push_front(packet);
                }
                DatagramErrorKind::NotAvailable => {
                    diagnostics.fallback(DatagramErrorKind::NotAvailable, packet.len());
                    diagnostics.disable_datagrams("not_available");
                    pending.push_front(packet);
                }
                DatagramErrorKind::Connection => return Err(failure.error),
            },
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DatagramErrorKind {
    TooLarge,
    NotAvailable,
    Connection,
}

fn datagram_error_kind(error: &SendDatagramError) -> DatagramErrorKind {
    match error.to_string().as_str() {
        "Datagram is too large" => DatagramErrorKind::TooLarge,
        "Datagrams are not available" => DatagramErrorKind::NotAvailable,
        _ => DatagramErrorKind::Connection,
    }
}

pub(crate) fn append_ip_capsule(output: &mut BytesMut, packet: &[u8]) -> Result<()> {
    append_varint(output, CAPSULE_DATAGRAM)?;
    append_varint(output, (packet.len() + 1) as u64)?;
    output.extend_from_slice(&[0]);
    output.extend_from_slice(packet);
    Ok(())
}

pub(crate) fn decode_ip_bytes(value: Bytes) -> std::result::Result<Bytes, MasqueError> {
    let (context_id, consumed) = parse_varint(&value)?;
    if context_id != 0 {
        return Err(MasqueError::UnknownContext(context_id));
    }
    if consumed == value.len() {
        return Err(MasqueError::EmptyIpDatagram);
    }
    Ok(value.slice(consumed..))
}

fn append_capsule(output: &mut BytesMut, capsule_type: u64, value: &[u8]) -> Result<()> {
    if value.len() > MAX_CAPSULE_SIZE {
        return Err(MasqueError::CapsuleTooLarge.into());
    }
    append_varint(output, capsule_type)?;
    append_varint(output, value.len() as u64)?;
    output.extend_from_slice(value);
    Ok(())
}

fn append_varint(output: &mut BytesMut, value: u64) -> Result<()> {
    match value {
        0..=63 => output.extend_from_slice(&[value as u8]),
        64..=16_383 => output.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes()),
        16_384..=1_073_741_823 => {
            output.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes())
        }
        1_073_741_824..=0x3fff_ffff_ffff_ffff => {
            output.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes())
        }
        _ => return Err(MasqueError::VarIntTooLarge.into()),
    }
    Ok(())
}

pub(crate) fn take_capsule(buffer: &mut BytesMut) -> Result<Option<(u64, Bytes)>> {
    let (capsule_type, type_length) = match parse_varint(buffer) {
        Ok(value) => value,
        Err(MasqueError::TruncatedVarInt) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let (length, length_length) = match parse_varint(&buffer[type_length..]) {
        Ok(value) => value,
        Err(MasqueError::TruncatedVarInt) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if length > MAX_CAPSULE_SIZE as u64 {
        return Err(MasqueError::CapsuleTooLarge.into());
    }
    let header = type_length + length_length;
    let length = length as usize;
    if buffer.len() < header + length {
        return Ok(None);
    }
    buffer.advance(header);
    Ok(Some((capsule_type, buffer.split_to(length).freeze())))
}

fn selected_mtu(responder: &Option<MtuResponder>, configured: u16, has_ipv6: bool) -> u16 {
    let selected = responder
        .as_ref()
        .map(|responder| responder.selected)
        .unwrap_or(configured);
    let min_ipv6 = crate::wire::ip::IPV6_MIN_MTU as u16;
    if has_ipv6 && selected < min_ipv6 && configured >= min_ipv6 {
        min_ipv6
    } else {
        selected
    }
}

struct MtuResponder {
    token: MtuToken,
    maximum: u16,
    selected: u16,
    offered: Instant,
    probes: usize,
    proven: [bool; (MAX_DISCOVERED_MTU - SAFE_MTU + 1) as usize],
    committed: bool,
}

impl MtuResponder {
    fn new(maximum: u16) -> Self {
        Self {
            token: rand::random(),
            maximum: maximum.min(MAX_DISCOVERED_MTU),
            selected: maximum,
            offered: Instant::now(),
            probes: 0,
            proven: [false; (MAX_DISCOVERED_MTU - SAFE_MTU + 1) as usize],
            committed: false,
        }
    }

    fn offer(&self) -> String {
        hex::encode(self.token)
    }

    fn is_probe(&self, value: &[u8]) -> bool {
        value.first() == Some(&1)
    }

    fn accept_probe(&mut self, value: &[u8]) -> Result<bool> {
        let probe = decode_mtu_probe(value)?;
        if self.committed
            || self.offered.elapsed() > Duration::from_secs(3)
            || self.probes >= MAX_MTU_PROBES
            || probe.token != self.token
            || probe.size > self.maximum
        {
            return Err(MasqueError::InvalidMtuMessage.into());
        }
        self.probes += 1;
        Ok(true)
    }

    fn probe_echoed(&mut self, value: &[u8]) -> Result<()> {
        let MtuProbe { size, .. } = decode_mtu_probe(value)?;
        self.proven[usize::from(size - SAFE_MTU)] = true;
        Ok(())
    }

    fn commit(&mut self, value: &[u8]) -> Result<[u8; 18]> {
        let selected = decode_mtu_selection(value, self.token)?;
        if selected < SAFE_MTU
            || selected > self.maximum
            || (selected > SAFE_MTU && !self.proven[usize::from(selected - SAFE_MTU)])
            || (self.committed && selected != self.selected)
        {
            return Err(MasqueError::InvalidMtuMessage.into());
        }
        self.selected = selected;
        self.committed = true;
        Ok(encode_mtu_selection(self.token, selected))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::session::MASQUE_PATH;
    use crate::transport::session::{
        Authenticated, AuthenticationError, Authenticator, ClientIdentity, LeaseAllocator,
        LeaseRequest, NoopCleanup, NoopMetrics, NoopUsage, PacketQueue, PacketRouter, QueueConfig,
        RouteRequest, RouteSession, TokenCancellation,
    };
    use futures_util::future::BoxFuture;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Mutex;

    #[derive(Default)]
    struct TestMetrics {
        sent: AtomicUsize,
        uploaded: AtomicUsize,
        reductions: AtomicUsize,
        fragmented: AtomicUsize,
        icmp: AtomicUsize,
        limited: AtomicUsize,
        suppressed: AtomicUsize,
        compatibility: AtomicUsize,
        closed: AtomicUsize,
    }

    impl crate::transport::session::Metrics for TestMetrics {
        fn sent_to_client(&self) {
            self.sent.fetch_add(1, Ordering::Relaxed);
        }
        fn received_from_client(&self) {
            self.uploaded.fetch_add(1, Ordering::Relaxed);
        }
        fn datagram_mtu_reduced(&self) {
            self.reductions.fetch_add(1, Ordering::Relaxed);
        }
        fn mtu_fragmented(&self) {
            self.fragmented.fetch_add(1, Ordering::Relaxed);
        }
        fn mtu_icmp_sent(&self) {
            self.icmp.fetch_add(1, Ordering::Relaxed);
        }
        fn mtu_icmp_rate_limited(&self) {
            self.limited.fetch_add(1, Ordering::Relaxed);
        }
        fn mtu_icmp_suppressed(&self) {
            self.suppressed.fetch_add(1, Ordering::Relaxed);
        }
        fn datagram_oversize(&self) {
            self.compatibility.fetch_add(1, Ordering::Relaxed);
        }
        fn disconnected(&self) {
            self.closed.fetch_add(1, Ordering::Relaxed);
        }
    }

    async fn test_session() -> (Arc<Session>, Arc<FakeRouter>, Arc<TestMetrics>) {
        let metrics = Arc::new(TestMetrics::default());
        let router = Arc::new(FakeRouter {
            packets: Arc::new(Mutex::new(Vec::new())),
            downlink: PacketQueue::new(QueueConfig::MASQUE, -1, metrics.clone()),
        });
        let services = Arc::new(Services {
            authenticator: Arc::new(FakeAuthenticator),
            leases: Arc::new(FakeLeases),
            router: router.clone(),
            usage: Arc::new(NoopUsage),
            metrics: metrics.clone(),
            routing: Default::default(),
            capacity: Default::default(),
            shutdown: tokio_util::sync::CancellationToken::new(),
        });
        let session = services
            .open(OpenSessionRequest {
                authentication: AuthenticationRequest {
                    bearer_token: "test-token".into(),
                    proof: DeviceProof::default(),
                    method: http::Method::CONNECT,
                    path: MASQUE_PATH.into(),
                    peer: "127.0.0.1:1234".parse().unwrap(),
                    standard: false,
                    client_version: None,
                },
                group_id: None,
                route: RouteKind::ConnectIp,
                transport: "masque-h3-test".into(),
            })
            .await
            .unwrap();
        (Arc::new(session), router, metrics)
    }

    struct QuicPair {
        server_endpoint: quinn::Endpoint,
        client_endpoint: quinn::Endpoint,
        server: quinn::Connection,
        client: quinn::Connection,
    }

    impl Drop for QuicPair {
        fn drop(&mut self) {
            self.client_endpoint.close(0_u32.into(), b"test complete");
            self.server_endpoint.close(0_u32.into(), b"test complete");
        }
    }

    async fn quic_pair(receive_window: u32) -> QuicPair {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let certificate = cert.der().clone();
        let mut tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
            )
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
        ));
        let mut transport = quinn::TransportConfig::default();
        transport
            .initial_mtu(1200)
            .min_mtu(1200)
            .mtu_discovery_config(None);
        server_config.transport_config(Arc::new(transport));
        let server_endpoint =
            quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate).unwrap();
        let mut tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut client_config = quinn::ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap(),
        ));
        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window(receive_window.into());
        client_config.transport_config(Arc::new(transport));
        let mut client_endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client_endpoint.set_default_client_config(client_config);
        let connecting = client_endpoint
            .connect(server_endpoint.local_addr().unwrap(), "localhost")
            .unwrap();
        let (client, server) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(connecting, async {
                server_endpoint.accept().await.unwrap().await
            })
        })
        .await
        .unwrap();
        QuicPair {
            server_endpoint,
            client_endpoint,
            server: server.unwrap(),
            client: client.unwrap(),
        }
    }

    fn ip_packet(length: usize, df: bool) -> Bytes {
        let mut packet: Vec<u8> = (0..length).map(|i| i as u8).collect();
        packet[..20].fill(0);
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(length as u16).to_be_bytes());
        packet[4..6].copy_from_slice(&123_u16.to_be_bytes());
        packet[6] = if df { 0x40 } else { 0 };
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&[192, 0, 2, 1]);
        packet[16..20].copy_from_slice(&lease().address.octets());
        crate::wire::ip::set_ipv4_header_checksum(&mut packet[..20]).unwrap();
        Bytes::from(packet)
    }

    fn assert_reassembled(packets: &[Bytes], original: &Bytes, limit: usize) {
        let mut body = Vec::new();
        for packet in packets {
            assert!(packet.len() <= limit);
            assert_eq!(crate::wire::ip::internet_checksum(&packet[..20]), 0);
            let flags = u16::from_be_bytes([packet[6], packet[7]]);
            assert_eq!(usize::from(flags & 0x1fff) * 8, body.len());
            body.extend_from_slice(&packet[20..]);
            assert_eq!(flags & 0x2000 != 0, body.len() < original.len() - 20);
        }
        assert_eq!(body, original[20..]);
    }

    struct FakeDatagrams {
        capacity: Option<usize>,
        packets: Vec<Bytes>,
        calls: usize,
        race: Option<(usize, usize)>,
        failure: Option<DatagramErrorKind>,
    }

    impl FakeDatagrams {
        fn new(capacity: Option<usize>) -> Self {
            Self {
                capacity,
                packets: Vec::new(),
                calls: 0,
                race: None,
                failure: None,
            }
        }
    }

    impl DownlinkDatagrams for FakeDatagrams {
        fn capacity(&self) -> Option<usize> {
            self.capacity
        }
        fn send(&mut self, packet: &Bytes) -> std::result::Result<(), DatagramFailure> {
            self.calls += 1;
            if let Some((call, limit)) = self.race {
                if call == self.calls {
                    self.capacity = Some(limit);
                }
            }
            let failure = self.failure.or_else(|| {
                (packet.len() > self.capacity.unwrap_or(0)).then_some(DatagramErrorKind::TooLarge)
            });
            if let Some(kind) = failure {
                return Err(DatagramFailure {
                    kind,
                    error: anyhow::anyhow!("injected datagram failure"),
                });
            }
            self.packets.push(packet.clone());
            Ok(())
        }
    }

    #[tokio::test]
    async fn live_packet_mtu_reduction_fragments_without_changing_inbound_ceiling() {
        let pair = quic_pair(64 << 10).await;
        let (session, router, metrics) = test_session().await;
        let mut diagnostics = Http3Diagnostics::new(pair.server.clone(), 0, true, 1400);
        let mut responder = MtuResponder::new(1400);
        let probe = crate::wire::masque::encode_mtu_probe(MtuProbe {
            token: responder.token,
            sequence: 1,
            size: 1400,
        })
        .unwrap();
        responder.accept_probe(&probe).unwrap();
        responder.probe_echoed(&probe).unwrap();
        let selection = encode_mtu_selection(responder.token, 1400);
        responder.commit(&selection).unwrap();
        diagnostics.select_mtu(responder.selected).unwrap();
        let (writer, mut commands) = ReliableQueue::new();
        let mut datagrams = FakeDatagrams::new(Some(1400));
        send_downlink(
            &session,
            ip_packet(100, false),
            1400,
            &mut datagrams,
            &writer,
            &mut diagnostics,
            Instant::now(),
        )
        .await
        .unwrap();
        assert_eq!(diagnostics.packet_mtu.limit(), 1400);
        datagrams.packets.clear();
        datagrams.capacity = Some(1160);
        let packet = ip_packet(1400, false);
        send_downlink(
            &session,
            packet.clone(),
            1400,
            &mut datagrams,
            &writer,
            &mut diagnostics,
            Instant::now(),
        )
        .await
        .unwrap();
        assert_reassembled(&datagrams.packets, &packet, 1160);
        assert_eq!(diagnostics.selected_mtu, 1400);
        assert_eq!(metrics.reductions.load(Ordering::Relaxed), 1);
        responder.commit(&selection).unwrap();
        diagnostics.select_mtu(responder.selected).unwrap();
        assert_eq!(diagnostics.packet_mtu.limit(), 1160);
        datagrams.capacity = Some(1400);
        datagrams.packets.clear();
        send_downlink(
            &session,
            packet.clone(),
            1400,
            &mut datagrams,
            &writer,
            &mut diagnostics,
            Instant::now(),
        )
        .await
        .unwrap();
        assert_reassembled(&datagrams.packets, &packet, 1160);
        assert_eq!(metrics.reductions.load(Ordering::Relaxed), 1);
        assert!(commands.data.try_recv().is_err());
        let mut inbound = packet.to_vec();
        inbound[12..16].copy_from_slice(&lease().address.octets());
        inject_packet(&session, Bytes::from(inbound), diagnostics.selected_mtu)
            .await
            .unwrap();
        assert_eq!(router.packets.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn too_large_races_retry_only_unsent_fragments_and_fail_without_progress() {
        let pair = quic_pair(64 << 10).await;
        let (session, _, _) = test_session().await;
        let mut diagnostics = Http3Diagnostics::new(pair.server.clone(), 0, true, 1400);
        let (writer, mut commands) = ReliableQueue::new();
        let mut datagrams = FakeDatagrams::new(Some(1400));
        datagrams.race = Some((2, 600));
        let packet = ip_packet(3000, false);
        send_downlink(
            &session,
            packet.clone(),
            1400,
            &mut datagrams,
            &writer,
            &mut diagnostics,
            Instant::now(),
        )
        .await
        .unwrap();
        assert_reassembled(&datagrams.packets, &packet, 1400);
        assert!(datagrams.packets[1..]
            .iter()
            .all(|fragment| fragment.len() <= 600));
        assert_eq!(diagnostics.too_large_retries, 1);
        assert!(commands.data.try_recv().is_err());
        datagrams.failure = Some(DatagramErrorKind::TooLarge);
        let before = datagrams.calls;
        let error = send_downlink(
            &session,
            ip_packet(100, false),
            1400,
            &mut datagrams,
            &writer,
            &mut diagnostics,
            Instant::now(),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("did not converge"));
        assert_eq!(datagrams.calls, before + 1);
        datagrams.failure = Some(DatagramErrorKind::Connection);
        assert!(send_downlink(
            &session,
            ip_packet(100, false),
            1400,
            &mut datagrams,
            &writer,
            &mut diagnostics,
            Instant::now()
        )
        .await
        .is_err());
        datagrams.capacity = Some(67);
        assert!(send_downlink(
            &session,
            ip_packet(100, false),
            1400,
            &mut datagrams,
            &writer,
            &mut diagnostics,
            Instant::now()
        )
        .await
        .unwrap_err()
        .is::<MtuError>());
    }

    #[tokio::test]
    async fn df_feedback_precedes_bounded_exceptional_compatibility() {
        let pair = quic_pair(64 << 10).await;
        let (session, router, metrics) = test_session().await;
        let mut diagnostics = Http3Diagnostics::new(pair.server.clone(), 0, true, 1400);
        let (writer, mut commands) = ReliableQueue::new();
        let mut datagrams = FakeDatagrams::new(Some(1160));
        let packet = ip_packet(1400, true);
        let now = Instant::now();
        for _ in 0..1000 {
            send_downlink(
                &session,
                packet.clone(),
                1400,
                &mut datagrams,
                &writer,
                &mut diagnostics,
                now,
            )
            .await
            .unwrap();
        }
        assert_eq!(metrics.sent.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.icmp.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.limited.load(Ordering::Relaxed), 999);
        assert!(commands.data.try_recv().is_err());
        let reply = router.packets.lock().unwrap()[0].clone();
        assert_eq!(
            parse_ipv4(&reply).unwrap().destination,
            parse_ipv4(&packet).unwrap().source
        );
        assert_eq!(&reply[26..28], &1160_u16.to_be_bytes());
        assert_eq!(&reply[28..], &packet[..28]);
        assert_eq!(crate::wire::ip::internet_checksum(&reply[20..]), 0);
        for millis in [100, 200, 2100] {
            send_downlink(
                &session,
                packet.clone(),
                1400,
                &mut datagrams,
                &writer,
                &mut diagnostics,
                now + Duration::from_millis(millis),
            )
            .await
            .unwrap();
        }
        assert_eq!(metrics.icmp.load(Ordering::Relaxed), 3);
        assert_eq!(metrics.compatibility.load(Ordering::Relaxed), 1);
        assert_eq!(
            metrics.sent.load(Ordering::Relaxed),
            0,
            "queue acceptance is not a write"
        );
        let command = commands.data.try_recv().unwrap();
        let mut capsule = BytesMut::from(command.data.as_ref());
        let (kind, value) = take_capsule(&mut capsule).unwrap().unwrap();
        assert_eq!(kind, CAPSULE_DATAGRAM);
        assert_eq!(decode_ip_bytes(value).unwrap(), packet);
        assert!(datagrams.packets.is_empty());
        let mut suppressed = packet.to_vec();
        suppressed[16] = 224;
        crate::wire::ip::set_ipv4_header_checksum(&mut suppressed[..20]).unwrap();
        send_downlink(
            &session,
            Bytes::from(suppressed),
            1400,
            &mut datagrams,
            &writer,
            &mut diagnostics,
            now + Duration::from_secs(3),
        )
        .await
        .unwrap();
        let mut error = packet.to_vec();
        error[9] = 1;
        error[20] = 3;
        crate::wire::ip::set_ipv4_header_checksum(&mut error[..20]).unwrap();
        send_downlink(
            &session,
            Bytes::from(error),
            1400,
            &mut datagrams,
            &writer,
            &mut diagnostics,
            now + Duration::from_secs(3),
        )
        .await
        .unwrap();
        assert_eq!(metrics.suppressed.load(Ordering::Relaxed), 2);
        assert!(commands.data.try_recv().is_err());
    }

    #[tokio::test]
    async fn datagram_unavailability_is_not_a_small_capacity_or_oversize_fallback() {
        let pair = quic_pair(64 << 10).await;
        let (session, _, metrics) = test_session().await;
        for (capacity, failure) in [
            (None, None),
            (Some(1160), Some(DatagramErrorKind::NotAvailable)),
        ] {
            let mut diagnostics = Http3Diagnostics::new(pair.server.clone(), 0, true, 1400);
            let (writer, mut commands) = ReliableQueue::new();
            let mut datagrams = FakeDatagrams::new(capacity);
            datagrams.failure = failure;
            let packet = ip_packet(100, true);
            send_downlink(
                &session,
                packet.clone(),
                1400,
                &mut datagrams,
                &writer,
                &mut diagnostics,
                Instant::now(),
            )
            .await
            .unwrap();
            assert!(!diagnostics.datagrams_enabled);
            assert_eq!(commands.data.try_recv().unwrap().ip_bytes, packet.len());
        }
        assert_eq!(metrics.reductions.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.compatibility.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.sent.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn nonconverging_df_above_final_1100_ceiling_keeps_feedback_without_capsules() {
        let pair = quic_pair(64 << 10).await;
        let (session, router, metrics) = test_session().await;
        let mut diagnostics = Http3Diagnostics::new(pair.server.clone(), 0, true, 1400);
        diagnostics.select_mtu(1100).unwrap();
        let (writer, mut commands) = ReliableQueue::new();
        let mut datagrams = FakeDatagrams::new(Some(1160));
        let now = Instant::now();
        for millis in [0, 100, 200, 2100, 2101, 2500] {
            send_downlink(
                &session,
                ip_packet(1380, true),
                1100,
                &mut datagrams,
                &writer,
                &mut diagnostics,
                now + Duration::from_millis(millis),
            )
            .await
            .unwrap();
        }
        assert_eq!(metrics.icmp.load(Ordering::Relaxed), 5);
        assert_eq!(metrics.limited.load(Ordering::Relaxed), 1);
        assert_eq!(metrics.reductions.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.compatibility.load(Ordering::Relaxed), 0);
        assert_eq!(metrics.sent.load(Ordering::Relaxed), 0);
        assert!(router
            .packets
            .lock()
            .unwrap()
            .iter()
            .all(|packet| packet[26..28] == 1100_u16.to_be_bytes()));
        assert!(datagrams.packets.is_empty());
        assert!(commands.data.try_recv().is_err());
    }

    #[test]
    fn reliable_queues_have_independent_byte_and_command_bounds() {
        let (writer, mut commands) = ReliableQueue::new();
        for _ in 0..RELIABLE_DATA_COMMANDS {
            writer.packet(&ip_packet(100, false)).unwrap();
        }
        assert!(writer
            .packet(&ip_packet(100, false))
            .unwrap_err()
            .is::<ReliableWriteError>());
        writer
            .control(Bytes::from_static(b"control"), None)
            .unwrap();
        assert_eq!(commands.control.try_recv().unwrap().data, "control");
        while commands.data.try_recv().is_ok() {}
        assert_eq!(writer.data_bytes.available_permits(), RELIABLE_DATA_BYTES);
        assert!(writer
            .packet(&Bytes::from(vec![0; RELIABLE_DATA_BYTES]))
            .is_err());
        assert!(writer
            .control(Bytes::from(vec![0; RELIABLE_CONTROL_BYTES + 1]), None)
            .is_err());
        for _ in 0..RELIABLE_CONTROL_COMMANDS {
            writer
                .control(Bytes::from_static(b"control"), None)
                .unwrap();
        }
        assert!(writer
            .control(Bytes::from_static(b"control"), None)
            .is_err());
    }

    struct LoopbackTunnel {
        _pair: QuicPair,
        stream: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
        response: http::Response<()>,
        driver: tokio::task::JoinHandle<()>,
        server: tokio::task::JoinHandle<Result<&'static str>>,
        session: Arc<Session>,
        router: Arc<FakeRouter>,
        metrics: Arc<TestMetrics>,
        capsules: BytesMut,
    }

    impl Drop for LoopbackTunnel {
        fn drop(&mut self) {
            self.session.close();
            self.server.abort();
            self.driver.abort();
        }
    }

    impl LoopbackTunnel {
        async fn new(datagrams: bool, receive_window: u32, discovery: bool) -> Self {
            let pair = quic_pair(receive_window).await;
            let (session, router, metrics) = test_session().await;
            let worker_session = session.clone();
            let remote = pair.server.clone();
            let server = tokio::spawn(async move {
                let mut server = h3::server::builder()
                    .enable_extended_connect(true)
                    .enable_datagram(datagrams)
                    .build::<_, Bytes>(h3_quinn::Connection::new(remote.clone()))
                    .await
                    .unwrap();
                let resolver = server.accept().await.unwrap().unwrap();
                let (_, stream) = resolver.resolve_request().await.unwrap();
                let id = stream.id();
                let sender = server.get_datagram_sender(id);
                let reader = server.get_datagram_reader();
                let config = Http3Config {
                    auto_mtu: discovery,
                    enable_datagrams: datagrams,
                    ..Http3Config::default()
                };
                let mut diagnostics =
                    Http3Diagnostics::new(remote, id.into_inner(), datagrams, config.mtu);
                let run = run_tunnel(
                    stream,
                    sender,
                    reader,
                    &worker_session,
                    &config,
                    discovery.then(|| MtuResponder::new(config.mtu)),
                    &mut diagnostics,
                );
                tokio::pin!(run);
                let result = loop {
                    tokio::select! {
                        result = &mut run => break result,
                        request = server.accept() => {
                            if request.is_err() || request.unwrap().is_none() {
                                worker_session.cancellation.cancel();
                            }
                        }
                    }
                };
                worker_session.close_with_reason("test_finished");
                result
            });
            let (mut driver, mut requests) = h3::client::builder()
                .enable_extended_connect(true)
                .enable_datagram(datagrams)
                .build::<_, _, Bytes>(h3_quinn::Connection::new(pair.client.clone()))
                .await
                .unwrap();
            let keepalive = requests.clone();
            let driver = tokio::spawn(async move {
                let _requests = keepalive;
                let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
            });
            tokio::time::timeout(Duration::from_secs(2), async {
                while !requests.settings_received() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            let mut request = http::Request::builder()
                .method(http::Method::CONNECT)
                .uri(format!("https://localhost{MASQUE_PATH}"))
                .body(())
                .unwrap();
            request.extensions_mut().insert(Protocol::CONNECT_IP);
            let mut stream = requests.send_request(request).await.unwrap();
            let response = tokio::time::timeout(Duration::from_secs(2), stream.recv_response())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                response.headers()["X-Porta-Gateway"],
                session.lease.gateway.to_string()
            );
            Self {
                _pair: pair,
                stream,
                response,
                driver,
                server,
                session,
                router,
                metrics,
                capsules: BytesMut::new(),
            }
        }

        async fn next_capsule(&mut self) -> (u64, Bytes) {
            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if let Some(capsule) = take_capsule(&mut self.capsules).unwrap() {
                        if crate::wire::masque::is_grease_capsule_type(capsule.0) {
                            assert!((16..=96).contains(&capsule.1.len()));
                            continue;
                        }
                        return capsule;
                    }
                    let mut data = self
                        .stream
                        .recv_data()
                        .await
                        .unwrap()
                        .expect("capsule stream ended");
                    self.capsules
                        .extend_from_slice(&data.copy_to_bytes(data.remaining()));
                }
            })
            .await
            .unwrap()
        }

        async fn request_address(&mut self, selection: bool) {
            let mut control = BytesMut::new();
            if selection {
                let offer = self.response.headers()[MTU_DISCOVERY_HEADER]
                    .to_str()
                    .unwrap();
                let token: MtuToken = hex::decode(offer).unwrap().try_into().unwrap();
                append_capsule(
                    &mut control,
                    CAPSULE_MTU_SELECT,
                    &encode_mtu_selection(token, SAFE_MTU),
                )
                .unwrap();
            }
            let request = crate::wire::masque::encode_address_request(&[Address {
                request_id: 1,
                prefix: "0.0.0.0/32".parse().unwrap(),
            }])
            .unwrap();
            append_capsule(&mut control, CAPSULE_ADDRESS_REQUEST, &request).unwrap();
            self.stream.send_data(control.freeze()).await.unwrap();
            if selection {
                assert_eq!(self.next_capsule().await.0, CAPSULE_MTU_SELECTED);
            }
            assert_eq!(self.next_capsule().await.0, CAPSULE_ADDRESS_ASSIGN);
            assert_eq!(self.next_capsule().await.0, CAPSULE_ROUTE_ADVERTISEMENT);
        }

        async fn stop(&mut self) -> Result<&'static str> {
            self.session.cancellation.cancel();
            let result = tokio::time::timeout(Duration::from_millis(500), &mut self.server)
                .await
                .expect("tunnel did not promptly cancel")
                .unwrap();
            self.session.close();
            assert_eq!(self.metrics.closed.load(Ordering::Relaxed), 1);
            result
        }
    }

    #[tokio::test]
    async fn loopback_datagrams_fragment_at_live_capacity_without_capsules() {
        let mut tunnel = LoopbackTunnel::new(true, 64 << 10, false).await;
        let original = ip_packet(1400, false);
        assert!(tunnel.router.downlink.enqueue(original.clone()));
        // Downlink is gated on a successfully written assignment.
        assert!(tokio::time::timeout(
            Duration::from_millis(30),
            tunnel._pair.client.read_datagram()
        )
        .await
        .is_err());
        tunnel.request_address(false).await;
        let mut packets = Vec::new();
        while packets.iter().map(|p: &Bytes| p.len() - 20).sum::<usize>() < original.len() - 20 {
            let datagram =
                tokio::time::timeout(Duration::from_secs(2), tunnel._pair.client.read_datagram())
                    .await
                    .unwrap()
                    .unwrap();
            let (quarter_stream, consumed) = parse_varint(&datagram).unwrap();
            assert_eq!(quarter_stream * 4, tunnel.stream.id().into_inner());
            packets.push(decode_ip_bytes(datagram.slice(consumed..)).unwrap());
        }
        let limit = ip_datagram_capacity(
            tunnel._pair.server.max_datagram_size(),
            tunnel.stream.id().into_inner(),
        )
        .unwrap();
        assert!(limit < 1400);
        assert_reassembled(&packets, &original, limit);
        assert_eq!(tunnel.metrics.reductions.load(Ordering::Relaxed), 1);
        assert_eq!(tunnel.metrics.compatibility.load(Ordering::Relaxed), 0);
        assert_eq!(tunnel.metrics.sent.load(Ordering::Relaxed), packets.len());
        assert!(
            tokio::time::timeout(Duration::from_millis(30), tunnel.stream.recv_data())
                .await
                .is_err()
        );
        assert_eq!(tunnel.stop().await.unwrap(), "cancelled");
    }

    #[tokio::test]
    async fn loopback_selection_and_capsule_only_preserve_control_order_and_account_writes() {
        let mut tunnel = LoopbackTunnel::new(false, 64 << 10, true).await;
        let packet = ip_packet(100, false);
        assert!(tunnel.router.downlink.enqueue(packet.clone()));
        tunnel.request_address(true).await;
        let (kind, value) = tunnel.next_capsule().await;
        assert_eq!(kind, CAPSULE_DATAGRAM);
        assert_eq!(decode_ip_bytes(value).unwrap(), packet);
        assert_eq!(tunnel.metrics.sent.load(Ordering::Relaxed), 1);
        assert_eq!(tunnel.metrics.reductions.load(Ordering::Relaxed), 0);
        tunnel.stream.finish().await.unwrap();
        let result = tokio::time::timeout(Duration::from_secs(2), &mut tunnel.server)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(result, "client_eof");
        assert_eq!(tunnel.metrics.closed.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn loopback_final_selected_ceiling_is_not_a_live_path_reduction() {
        let mut tunnel = LoopbackTunnel::new(true, 64 << 10, true).await;
        let original = ip_packet(1400, false);
        assert!(tunnel.router.downlink.enqueue(original.clone()));
        tunnel.request_address(true).await;
        let mut packets = Vec::new();
        while packets.iter().map(|p: &Bytes| p.len() - 20).sum::<usize>() < original.len() - 20 {
            let datagram =
                tokio::time::timeout(Duration::from_secs(2), tunnel._pair.client.read_datagram())
                    .await
                    .unwrap()
                    .unwrap();
            let (_, consumed) = parse_varint(&datagram).unwrap();
            packets.push(decode_ip_bytes(datagram.slice(consumed..)).unwrap());
        }
        assert_reassembled(&packets, &original, usize::from(SAFE_MTU));
        assert_eq!(tunnel.metrics.reductions.load(Ordering::Relaxed), 0);
        assert_eq!(tunnel.metrics.compatibility.load(Ordering::Relaxed), 0);
        assert_eq!(tunnel.metrics.sent.load(Ordering::Relaxed), packets.len());
        assert_eq!(tunnel.stop().await.unwrap(), "cancelled");
    }

    #[tokio::test]
    async fn loopback_blocked_capsule_writer_keeps_receiving_ip_and_control_and_cancels() {
        let mut tunnel = LoopbackTunnel::new(false, 256, false).await;
        tunnel.request_address(false).await;
        for _ in 0..12 {
            assert!(tunnel.router.downlink.enqueue(ip_packet(1400, false)));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            tunnel.metrics.sent.load(Ordering::Relaxed),
            0,
            "flow-control-blocked write is not accounted"
        );
        let mut packet = ip_packet(1400, false).to_vec();
        packet[12..16].copy_from_slice(&lease().address.octets());
        let packet = Bytes::from(packet);
        let mut incoming = BytesMut::new();
        append_ip_capsule(&mut incoming, &packet).unwrap();
        let request = crate::wire::masque::encode_address_request(&[Address {
            request_id: 2,
            prefix: "0.0.0.0/32".parse().unwrap(),
        }])
        .unwrap();
        append_capsule(&mut incoming, CAPSULE_ADDRESS_REQUEST, &request).unwrap();
        append_ip_capsule(&mut incoming, &packet).unwrap();
        tunnel.stream.send_data(incoming.freeze()).await.unwrap();
        tokio::time::timeout(Duration::from_millis(500), async {
            while tunnel.metrics.uploaded.load(Ordering::Relaxed) < 2 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("blocked writer stopped incoming capsule parsing");
        assert!(!tunnel.server.is_finished());
        assert_eq!(tunnel.stop().await.unwrap(), "cancelled");
        assert_eq!(tunnel.metrics.sent.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn loopback_control_overtakes_queued_bulk_but_not_a_partial_capsule() {
        let mut tunnel = LoopbackTunnel::new(false, 256, false).await;
        tunnel.request_address(false).await;
        for _ in 0..3 {
            tunnel.router.downlink.enqueue(ip_packet(1400, false));
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        let request = crate::wire::masque::encode_address_request(&[Address {
            request_id: 2,
            prefix: "0.0.0.0/32".parse().unwrap(),
        }])
        .unwrap();
        let mut incoming = BytesMut::new();
        append_capsule(&mut incoming, CAPSULE_ADDRESS_REQUEST, &request).unwrap();
        let mut upload = ip_packet(100, false).to_vec();
        upload[12..16].copy_from_slice(&lease().address.octets());
        append_ip_capsule(&mut incoming, &upload).unwrap();
        tunnel.stream.send_data(incoming.freeze()).await.unwrap();
        tokio::time::timeout(Duration::from_millis(500), async {
            while tunnel.metrics.uploaded.load(Ordering::Relaxed) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(tunnel.next_capsule().await.0, CAPSULE_DATAGRAM);
        let (kind, assignment) = tunnel.next_capsule().await;
        assert_eq!(kind, CAPSULE_ADDRESS_ASSIGN);
        assert_eq!(decode_address_assign(&assignment).unwrap()[0].request_id, 2);
        assert_eq!(tunnel.next_capsule().await.0, CAPSULE_ROUTE_ADVERTISEMENT);
        assert_eq!(tunnel.next_capsule().await.0, CAPSULE_DATAGRAM);
        assert_eq!(tunnel.next_capsule().await.0, CAPSULE_DATAGRAM);
        assert_eq!(tunnel.stop().await.unwrap(), "cancelled");
    }

    #[tokio::test]
    async fn loopback_blocked_writer_expires_and_overload_is_explicit() {
        let mut tunnel = LoopbackTunnel::new(false, 256, false).await;
        tunnel.request_address(false).await;
        tunnel.router.downlink.enqueue(ip_packet(1400, false));
        let result = tokio::time::timeout(Duration::from_secs(3), &mut tunnel.server)
            .await
            .expect("blocked writer never timed out")
            .unwrap();
        assert!(matches!(
            result.unwrap_err().downcast_ref::<ReliableWriteError>(),
            Some(ReliableWriteError::Timeout)
        ));
        assert_eq!(tunnel.metrics.sent.load(Ordering::Relaxed), 0);
        assert_eq!(tunnel.metrics.closed.load(Ordering::Relaxed), 1);

        let mut tunnel = LoopbackTunnel::new(false, 256, false).await;
        tunnel.request_address(false).await;
        for _ in 0..RELIABLE_DATA_COMMANDS + 2 {
            tunnel.router.downlink.enqueue(ip_packet(1400, false));
        }
        let result = tokio::time::timeout(Duration::from_secs(1), &mut tunnel.server)
            .await
            .expect("full writer queue blocked receive loop")
            .unwrap();
        assert!(matches!(
            result.unwrap_err().downcast_ref::<ReliableWriteError>(),
            Some(ReliableWriteError::Overloaded)
        ));
        assert_eq!(tunnel.metrics.closed.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn loopback_df_feedback_and_receive_protocol_errors_do_not_write_bulk_capsules() {
        let mut tunnel = LoopbackTunnel::new(true, 64 << 10, false).await;
        tunnel.request_address(false).await;
        tunnel.router.downlink.enqueue(ip_packet(1400, true));
        tokio::time::timeout(Duration::from_secs(1), async {
            while tunnel.metrics.icmp.load(Ordering::Relaxed) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(tunnel.metrics.sent.load(Ordering::Relaxed), 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(30), tunnel.stream.recv_data())
                .await
                .is_err()
        );
        assert_eq!(tunnel.stop().await.unwrap(), "cancelled");

        let mut tunnel = LoopbackTunnel::new(false, 256, false).await;
        tunnel.request_address(false).await;
        tunnel.router.downlink.enqueue(ip_packet(1400, false));
        tokio::time::sleep(Duration::from_millis(30)).await;
        let mut invalid = BytesMut::new();
        append_capsule(&mut invalid, CAPSULE_MTU_SELECT, &[0]).unwrap();
        tunnel.stream.send_data(invalid.freeze()).await.unwrap();
        let result = tokio::time::timeout(Duration::from_millis(500), &mut tunnel.server)
            .await
            .expect("writer blocked protocol error processing")
            .unwrap();
        assert!(result.unwrap_err().is::<MasqueError>());
        assert_eq!(tunnel.metrics.closed.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn loopback_nonconverging_df_uses_capsules_only_after_feedback_and_grace() {
        let mut tunnel = LoopbackTunnel::new(true, 256, false).await;
        tunnel.request_address(false).await;
        let original = ip_packet(1400, true);
        let started = Instant::now();
        for expected in 1..=3 {
            assert!(tunnel.router.downlink.enqueue(original.clone()));
            tokio::time::timeout(Duration::from_secs(1), async {
                while tunnel.metrics.icmp.load(Ordering::Relaxed) < expected {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("DF packet did not reach the router feedback path");
            let reply = tunnel.router.packets.lock().unwrap()[expected - 1].clone();
            let info = parse_ipv4(&reply).unwrap();
            assert_eq!(info.source, tunnel.session.lease.gateway);
            assert_eq!(info.destination, parse_ipv4(&original).unwrap().source);
            let limit = ip_datagram_capacity(
                tunnel._pair.server.max_datagram_size(),
                tunnel.stream.id().into_inner(),
            )
            .unwrap();
            assert_eq!(&reply[26..28], &(limit as u16).to_be_bytes());
            assert_eq!(&reply[28..], &original[..28]);
            if expected != 3 {
                tokio::time::sleep(Duration::from_millis(110)).await;
            }
        }
        assert_eq!(tunnel.metrics.sent.load(Ordering::Relaxed), 0);
        assert_eq!(tunnel.metrics.compatibility.load(Ordering::Relaxed), 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(30), tunnel.stream.recv_data())
                .await
                .is_err()
        );
        let grace = tunnel
            ._pair
            .server
            .rtt()
            .saturating_mul(4)
            .clamp(Duration::from_secs(2), Duration::from_secs(10));
        tokio::time::sleep((grace + Duration::from_millis(100)).saturating_sub(started.elapsed()))
            .await;
        assert!(tunnel.router.downlink.enqueue(original.clone()));
        tokio::time::timeout(Duration::from_secs(1), async {
            while tunnel.metrics.compatibility.load(Ordering::Relaxed) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(tunnel.metrics.sent.load(Ordering::Relaxed), 0);
        let mut upload = ip_packet(100, false).to_vec();
        upload[12..16].copy_from_slice(&tunnel.session.lease.address.octets());
        crate::wire::ip::set_ipv4_header_checksum(&mut upload[..20]).unwrap();
        let mut datagram = BytesMut::new();
        append_varint(&mut datagram, tunnel.stream.id().into_inner() / 4).unwrap();
        datagram.extend_from_slice(&[0]);
        datagram.extend_from_slice(&upload);
        tunnel
            ._pair
            .client
            .send_datagram(datagram.freeze())
            .unwrap();
        tokio::time::timeout(Duration::from_millis(500), async {
            while tunnel.metrics.uploaded.load(Ordering::Relaxed) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("blocked compatibility writer stopped incoming datagrams");
        assert_eq!(tunnel.metrics.sent.load(Ordering::Relaxed), 0);
        let (kind, value) = tunnel.next_capsule().await;
        assert_eq!(kind, CAPSULE_DATAGRAM);
        assert_eq!(decode_ip_bytes(value).unwrap(), original);
        assert_eq!(tunnel.metrics.icmp.load(Ordering::Relaxed), 3);
        assert_eq!(tunnel.metrics.compatibility.load(Ordering::Relaxed), 1);
        assert_eq!(tunnel.metrics.sent.load(Ordering::Relaxed), 1);
        assert_eq!(tunnel.stop().await.unwrap(), "cancelled");
    }

    #[tokio::test]
    async fn loopback_negotiated_1100_never_capsules_df_1380_after_grace() {
        let mut tunnel = LoopbackTunnel::new(true, 64 << 10, true).await;
        tunnel.request_address(true).await;
        assert_eq!(SAFE_MTU, 1100);
        let packet = ip_packet(1380, true);
        let started = Instant::now();
        for expected in 1..=5 {
            if expected == 4 {
                tokio::time::sleep(Duration::from_millis(2200).saturating_sub(started.elapsed()))
                    .await;
            } else if expected != 1 {
                tokio::time::sleep(Duration::from_millis(110)).await;
            }
            assert!(tunnel.router.downlink.enqueue(packet.clone()));
            tokio::time::timeout(Duration::from_secs(1), async {
                while tunnel.metrics.icmp.load(Ordering::Relaxed) < expected {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("over-ceiling DF stopped requesting feedback after grace");
            let reply = tunnel.router.packets.lock().unwrap()[expected - 1].clone();
            assert_eq!(&reply[26..28], &1100_u16.to_be_bytes());
            assert_eq!(&reply[28..], &packet[..28]);
        }
        assert_eq!(tunnel.metrics.sent.load(Ordering::Relaxed), 0);
        assert_eq!(tunnel.metrics.compatibility.load(Ordering::Relaxed), 0);
        assert_eq!(tunnel.metrics.reductions.load(Ordering::Relaxed), 0);
        assert!(
            tokio::time::timeout(Duration::from_millis(30), tunnel.stream.recv_data())
                .await
                .is_err()
        );
        assert_eq!(tunnel.stop().await.unwrap(), "cancelled");
    }

    #[test]
    fn tunnel_termination_distinguishes_normal_closes_from_failures() {
        use h3::error::{Code, ConnectionError, StreamError};
        for (error, reason, unexpected) in [
            (
                StreamError::RemoteTerminate {
                    code: Code::H3_NO_ERROR,
                },
                "h3_no_error",
                false,
            ),
            (
                StreamError::RemoteTerminate {
                    code: Code::H3_REQUEST_CANCELLED,
                },
                "client_cancelled",
                false,
            ),
            (StreamError::RemoteClosing, "peer_closing", false),
            (
                StreamError::RemoteTerminate {
                    code: Code::H3_MESSAGE_ERROR,
                },
                "h3_stream_error",
                true,
            ),
            (
                StreamError::ConnectionError(ConnectionError::Timeout),
                "quic_timeout",
                true,
            ),
        ] {
            let result = Err(anyhow::Error::new(error).context("stream operation"));
            let termination = tunnel_termination(&result, false, None);
            assert_eq!(termination.reason, reason);
            assert_eq!(termination.unexpected, unexpected);
        }
        let result = Err(SessionCancelled.into());
        assert_eq!(
            tunnel_termination(&result, false, None),
            TunnelTermination::normal("cancelled")
        );
        let result = Err(RouteError::Unavailable.into());
        assert_eq!(
            tunnel_termination(&result, true, None),
            TunnelTermination::normal("cancelled")
        );
        assert_eq!(
            tunnel_termination(&result, false, None).reason,
            "router_error"
        );
        let result = Err(MasqueError::InvalidMtuMessage.into());
        let termination =
            tunnel_termination(&result, true, Some(&quinn::ConnectionError::LocallyClosed));
        assert_eq!(termination.reason, "capsule_protocol_error");
        assert!(termination.unexpected);
        for reason in ["client_eof", "cancelled", "downlink_closed"] {
            assert_eq!(
                tunnel_termination(&Ok(reason), false, None),
                TunnelTermination::normal(reason)
            );
        }
    }

    #[test]
    fn quic_termination_uses_codes_not_peer_reason_text() {
        for (code, unexpected) in [(0_u32, false), (0x100, false), (0x102, true)] {
            let close = quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
                error_code: code.into(),
                reason: Bytes::from_static(b"untrusted peer close reason"),
            });
            let termination = tunnel_termination(
                &Err(anyhow::anyhow!("datagram send failed")),
                false,
                Some(&close),
            );
            assert_eq!(termination.unexpected, unexpected);
            assert!(!format!("{termination:?}").contains("untrusted"));
            if unexpected {
                assert_eq!(termination.code, Some(u64::from(code)));
            }
        }
        assert_eq!(
            quic_termination(&quinn::ConnectionError::Reset).reason,
            "quic_reset"
        );
        assert_eq!(
            quic_termination(&quinn::ConnectionError::TimedOut).reason,
            "quic_timeout"
        );
        assert!(!quic_termination(&quinn::ConnectionError::LocallyClosed).unexpected);
    }

    #[test]
    fn capsule_fallback_counters_bound_first_event_and_count_submissions() {
        let mut sends = Http3SendCounters::default();
        sends.datagram_queued(100);
        assert!(sends.fallback(DatagramErrorKind::TooLarge, 1300));
        sends.capsule_submitted(1300, 1);
        for _ in 0..10_000 {
            assert!(!sends.fallback(DatagramErrorKind::TooLarge, 1400));
        }
        assert!(sends.fallback(DatagramErrorKind::NotAvailable, 800));
        assert!(!sends.fallback(DatagramErrorKind::NotAvailable, 800));
        assert!(!sends.fallback(DatagramErrorKind::Connection, 800));
        sends.capsule_submitted(900, 3);
        assert_eq!(sends.datagram_queued_packets, 1);
        assert_eq!(sends.datagram_queued_ip_bytes, 100);
        assert_eq!(sends.capsule_submitted_packets, 4);
        assert_eq!(sends.capsule_submitted_ip_bytes, 2200);
        assert_eq!(sends.oversize_fallback_packets, 10_001);
        assert_eq!(sends.oversize_fallback_ip_bytes, 14_001_300);
        assert_eq!(sends.max_oversize_ip_bytes, 1400);
        assert_eq!(sends.unavailable_fallback_packets, 2);
    }

    #[test]
    fn ip_datagram_capacity_accounts_for_both_context_headers() {
        assert_eq!(ip_datagram_capacity(None, 0), None);
        assert_eq!(ip_datagram_capacity(Some(1), 0), Some(0));
        for stream_id in [0, 252, 256, 65_532, 65_536, 4_294_967_292, 4_294_967_296] {
            let overhead = crate::wire::masque::encode_varint(stream_id / 4)
                .unwrap()
                .len()
                + 1;
            assert_eq!(
                ip_datagram_capacity(Some(1400), stream_id),
                Some(1400 - overhead)
            );
        }
    }

    #[derive(Clone, Default)]
    struct LogCapture(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for LogCapture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn lease() -> Lease {
        Lease {
            address: "10.66.0.2".parse().unwrap(),
            prefix_len: 24,
            gateway: "10.66.0.1".parse().unwrap(),
            opaque_id: 1,
            ipv6: None,
        }
    }

    #[test]
    fn accepts_only_canonical_percent_encoded_connect_ip_path() {
        let mut valid = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("/.well-known/masque/ip/%2a/%2A/")
            .body(())
            .unwrap();
        valid.extensions_mut().insert(Protocol::CONNECT_IP);
        assert!(is_connect_ip(&valid));

        let mut decoded = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("/.well-known/masque/ip/*/*/")
            .body(())
            .unwrap();
        decoded.extensions_mut().insert(Protocol::CONNECT_IP);
        assert!(!is_connect_ip(&decoded));
    }

    #[test]
    fn web_requests_preserve_http3_authority_and_body() {
        let request = http::Request::builder()
            .method(http::Method::POST)
            .uri("https://porta.example/portal/login?next=%2Fportal")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(())
            .unwrap();
        let peer = "192.0.2.10".parse().unwrap();
        let client_ip = "198.51.100.77".parse().unwrap();
        let context = web_request_context(
            &request,
            Bytes::from_static(b"token=value"),
            peer,
            client_ip,
        );
        assert_eq!(context.host, "porta.example");
        assert_eq!(context.path, "/portal/login");
        assert_eq!(context.query, "next=%2Fportal");
        assert_eq!(context.body, b"token=value");
        assert_eq!(context.peer_ip, Some(peer));
        assert_eq!(context.client_ip, Some(client_ip));
    }

    #[test]
    fn address_assignment_precedes_route_and_uses_context_zero() {
        let request = crate::wire::masque::encode_address_request(&[Address {
            request_id: 7,
            prefix: IpNet::V4(Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 32).unwrap()),
        }])
        .unwrap();
        let (control, assigned) =
            address_response(&lease(), &Default::default(), false, &request).unwrap();
        assert!(assigned);
        let mut buffered = BytesMut::from(control.as_ref());
        let mut grease_capsules = 0_usize;
        let (first, assignment) = loop {
            let (kind, payload) = take_capsule(&mut buffered).unwrap().unwrap();
            if crate::wire::masque::is_grease_capsule_type(kind) {
                assert!((16..=96).contains(&payload.len()));
                grease_capsules += 1;
                continue;
            }
            break (kind, payload);
        };
        assert!((1..=3).contains(&grease_capsules));
        assert_eq!(first, CAPSULE_ADDRESS_ASSIGN);
        let assigned = decode_address_assign(&assignment).unwrap();
        assert_eq!(assigned[0].request_id, 7);
        assert_eq!(assigned[0].prefix.addr(), IpAddr::V4(lease().address));
        let (second, route) = take_capsule(&mut buffered).unwrap().unwrap();
        assert_eq!(second, CAPSULE_ROUTE_ADVERTISEMENT);
        assert_eq!(
            decode_route_advertisement(&route).unwrap()[0].end,
            IpAddr::V4(Ipv4Addr::BROADCAST)
        );
        assert!(take_capsule(&mut buffered).unwrap().is_none());

        let mut datagram = BytesMut::new();
        append_ip_capsule(&mut datagram, &[0x45; 20]).unwrap();
        let (kind, value) = take_capsule(&mut datagram).unwrap().unwrap();
        assert_eq!(kind, CAPSULE_DATAGRAM);
        assert_eq!(value[0], 0);
    }

    #[test]
    fn dual_stack_assignment_lists_both_addresses_and_routes() {
        let mut lease = lease();
        lease.ipv6 = Some(crate::transport::session::Ipv6Lease {
            address: "fd66::2".parse().unwrap(),
            prefix_len: 64,
            gateway: "fd66::1".parse().unwrap(),
        });
        let routing = crate::transport::session::TunnelRouting {
            ipv6: true,
            ..Default::default()
        };
        let request = crate::wire::masque::encode_address_request(&[
            Address {
                request_id: 1,
                prefix: IpNet::V4(Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 32).unwrap()),
            },
            Address {
                request_id: 2,
                prefix: IpNet::V6(Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 128).unwrap()),
            },
        ])
        .unwrap();
        let skip_grease = |buf: &mut BytesMut| loop {
            let (kind, payload) = take_capsule(buf).unwrap().unwrap();
            if !crate::wire::masque::is_grease_capsule_type(kind) {
                return (kind, payload);
            }
        };
        let (control, assigned) = address_response(&lease, &routing, false, &request).unwrap();
        assert!(assigned);
        let mut buffered = BytesMut::from(control.as_ref());
        let (_, assignment) = skip_grease(&mut buffered);
        let assignment = decode_address_assign(&assignment).unwrap();
        assert_eq!(
            assignment
                .iter()
                .map(|address| (address.request_id, address.prefix.to_string()))
                .collect::<Vec<_>>(),
            vec![(1, "10.66.0.2/32".into()), (2, "fd66::2/128".into())]
        );
        let (_, routes) = take_capsule(&mut buffered).unwrap().unwrap();
        let routes = decode_route_advertisement(&routes).unwrap();
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[1].end, IpAddr::V6(Ipv6Addr::from(u128::MAX)));

        // A later IPv4-only request still lists the IPv6 address.
        let again = crate::wire::masque::encode_address_request(&[Address {
            request_id: 3,
            prefix: IpNet::V4(Ipv4Net::new(Ipv4Addr::UNSPECIFIED, 32).unwrap()),
        }])
        .unwrap();
        let (control, _) = address_response(&lease, &routing, true, &again).unwrap();
        let mut buffered = BytesMut::from(control.as_ref());
        let (_, assignment) = take_capsule(&mut buffered).unwrap().unwrap();
        let assignment = decode_address_assign(&assignment).unwrap();
        assert_eq!(assignment[1].request_id, 0);
        assert_eq!(assignment[1].prefix.to_string(), "fd66::2/128");

        // Without an IPv6 lease the request gets the unspecified address.
        let (control, _) =
            address_response(&super::tests::lease(), &Default::default(), false, &request).unwrap();
        let mut buffered = BytesMut::from(control.as_ref());
        let (_, assignment) = skip_grease(&mut buffered);
        let assignment = decode_address_assign(&assignment).unwrap();
        assert_eq!(
            assignment
                .iter()
                .map(|address| (address.request_id, address.prefix.to_string()))
                .collect::<Vec<_>>(),
            vec![(2, "::/128".into()), (1, "10.66.0.2/32".into())]
        );
    }

    #[test]
    fn mtu_selection_requires_an_echoed_candidate() {
        let mut responder = MtuResponder::new(1400);
        let token = responder.token;
        assert!(responder
            .commit(&encode_mtu_selection(token, 1200))
            .is_err());
        let probe = crate::wire::masque::encode_mtu_probe(MtuProbe {
            token,
            sequence: 1,
            size: 1200,
        })
        .unwrap();
        assert!(responder.accept_probe(&probe).unwrap());
        responder.probe_echoed(&probe).unwrap();
        assert_eq!(
            responder
                .commit(&encode_mtu_selection(token, 1200))
                .unwrap(),
            encode_mtu_selection(token, 1200)
        );
    }

    #[test]
    fn selected_mtu_enforces_ipv6_minimum_only_for_dual_stack_sessions() {
        let mut responder = MtuResponder::new(1400);
        responder.selected = 1152;
        assert_eq!(selected_mtu(&Some(responder), 1400, true), 1280);

        let mut responder = MtuResponder::new(1400);
        responder.selected = 1152;
        assert_eq!(selected_mtu(&Some(responder), 1400, false), 1152);

        let mut responder = MtuResponder::new(1400);
        responder.selected = 1360;
        assert_eq!(selected_mtu(&Some(responder), 1400, true), 1360);

        let mut responder = MtuResponder::new(1200);
        responder.selected = 1152;
        assert_eq!(selected_mtu(&Some(responder), 1200, true), 1152);
    }

    struct FakeDualStackLeases;

    impl LeaseAllocator for FakeDualStackLeases {
        fn acquire(&self, _request: LeaseRequest) -> BoxFuture<'static, Result<Lease, LeaseError>> {
            Box::pin(async {
                let mut l = lease();
                l.ipv6 = Some(crate::transport::session::Ipv6Lease {
                    address: "fd66::2".parse().unwrap(),
                    prefix_len: 64,
                    gateway: "fd66::1".parse().unwrap(),
                });
                Ok(l)
            })
        }
        fn release(&self, _lease: &Lease) {}
    }

    fn ipv6_packet(length: usize) -> Bytes {
        let mut packet = vec![0x5a_u8; length];
        packet[..40].fill(0);
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&((length - 40) as u16).to_be_bytes());
        packet[6] = 17;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        packet[24..40].copy_from_slice(&"fd66::2".parse::<Ipv6Addr>().unwrap().octets());
        Bytes::from(packet)
    }

    #[tokio::test]
    async fn send_downlink_capsules_ipv6_up_to_1280_and_ptbs_above_1280() {
        let pair = quic_pair(64 << 10).await;
        let metrics = Arc::new(TestMetrics::default());
        let router = Arc::new(FakeRouter {
            packets: Arc::new(Mutex::new(Vec::new())),
            downlink: PacketQueue::new(QueueConfig::MASQUE, -1, metrics.clone()),
        });
        let services = Arc::new(Services {
            authenticator: Arc::new(FakeAuthenticator),
            leases: Arc::new(FakeDualStackLeases),
            router: router.clone(),
            usage: Arc::new(NoopUsage),
            metrics: metrics.clone(),
            routing: Default::default(),
            capacity: Default::default(),
            shutdown: tokio_util::sync::CancellationToken::new(),
        });
        let session = Arc::new(
            services
                .open(OpenSessionRequest {
                    authentication: AuthenticationRequest {
                        bearer_token: "test-token".into(),
                        proof: DeviceProof::default(),
                        method: http::Method::CONNECT,
                        path: MASQUE_PATH.into(),
                        peer: "127.0.0.1:1234".parse().unwrap(),
                        standard: false,
                        client_version: None,
                    },
                    group_id: None,
                    route: RouteKind::ConnectIp,
                    transport: "masque-h3-test".into(),
                })
                .await
                .unwrap(),
        );

        let mut diagnostics = Http3Diagnostics::new(pair.server.clone(), 0, true, 1280);
        let (writer, mut commands) = ReliableQueue::new();
        let mut datagrams = FakeDatagrams::new(Some(1152));

        // 1280-byte IPv6 packet must take the reliable capsule stream, never emit an invalid PTB < 1280.
        let packet_1280 = ipv6_packet(1280);
        send_downlink(
            &session,
            packet_1280.clone(),
            1280,
            &mut datagrams,
            &writer,
            &mut diagnostics,
            Instant::now(),
        )
        .await
        .unwrap();
        let capsule = commands
            .data
            .try_recv()
            .expect("expected reliable capsule for 1280B IPv6");
        let mut buf = BytesMut::from(capsule.data.as_ref());
        let (kind, value) = take_capsule(&mut buf).unwrap().unwrap();
        assert_eq!(kind, CAPSULE_DATAGRAM);
        assert_eq!(decode_ip_bytes(value).unwrap(), packet_1280);
        assert!(router.packets.lock().unwrap().is_empty());

        // 1320-byte IPv6 packet must emit ICMPv6 Packet Too Big with MTU = 1280.
        let packet_1320 = ipv6_packet(1320);
        send_downlink(
            &session,
            packet_1320,
            1280,
            &mut datagrams,
            &writer,
            &mut diagnostics,
            Instant::now(),
        )
        .await
        .unwrap();
        assert!(commands.data.try_recv().is_err());
        let replies = router.packets.lock().unwrap();
        assert_eq!(replies.len(), 1);
        let ptb = &replies[0];
        assert_eq!(ptb[0] >> 4, 6);
        assert_eq!(ptb[6], 58);
        assert_eq!(ptb[40], 2);
        assert_eq!(ptb[41], 0);
        assert_eq!(
            u32::from_be_bytes([ptb[44], ptb[45], ptb[46], ptb[47]]),
            1280
        );
    }

    struct FakeAuthenticator;

    impl Authenticator for FakeAuthenticator {
        fn authenticate(
            &self,
            _request: AuthenticationRequest,
        ) -> BoxFuture<'static, Result<Authenticated, AuthenticationError>> {
            Box::pin(async {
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

    struct FakeLeases;

    impl LeaseAllocator for FakeLeases {
        fn acquire(&self, _request: LeaseRequest) -> BoxFuture<'static, Result<Lease, LeaseError>> {
            Box::pin(async { Ok(lease()) })
        }
        fn release(&self, _lease: &Lease) {}
    }

    struct FakeRouter {
        packets: Arc<Mutex<Vec<Bytes>>>,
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
            _lease: Ipv4Addr,
            packet: Bytes,
        ) -> BoxFuture<'static, Result<(), RouteError>> {
            let packets = self.packets.clone();
            Box::pin(async move {
                packets.lock().unwrap().push(packet);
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
    async fn fake_router_accepts_only_assigned_source_and_close_logs_accounting_once() {
        let logs = LogCapture::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let packets = Arc::new(Mutex::new(Vec::new()));
        let services = Arc::new(Services {
            authenticator: Arc::new(FakeAuthenticator),
            leases: Arc::new(FakeLeases),
            router: Arc::new(FakeRouter {
                packets: packets.clone(),
                downlink: PacketQueue::new(QueueConfig::MASQUE, -1, Arc::new(NoopMetrics)),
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
                    proof: DeviceProof::default(),
                    method: http::Method::CONNECT,
                    path: MASQUE_PATH.into(),
                    peer: "127.0.0.1:1234".parse().unwrap(),
                    standard: false,
                    client_version: None,
                },
                group_id: None,
                route: RouteKind::ConnectIp,
                transport: "masque-h3-datagram".into(),
            })
            .await
            .unwrap();
        let mut packet = vec![0; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&20_u16.to_be_bytes());
        packet[12..16].copy_from_slice(&[10, 66, 0, 2]);
        packet[16..20].copy_from_slice(&[1, 1, 1, 1]);
        inject_packet(&session, Bytes::from(packet.clone()), 1400)
            .await
            .unwrap();
        packet[12] = 192;
        inject_packet(&session, Bytes::from(packet), 1400)
            .await
            .unwrap();
        assert_eq!(packets.lock().unwrap().len(), 1);
        session.usage.downloaded(1000, 2);
        session.close_with_reason("client_eof");
        session.close();
        drop(session);
        let output = logs.0.lock().unwrap();
        let events: Vec<serde_json::Value> = std::str::from_utf8(&output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let closes: Vec<_> = events
            .iter()
            .filter(|event| event["fields"]["message"] == "tunnel disconnected")
            .collect();
        assert_eq!(closes.len(), 1);
        let fields = &closes[0]["fields"];
        assert_eq!(fields["reason"], "client_eof");
        assert_eq!(fields["uploaded_ip_bytes"], 20);
        assert_eq!(fields["uploaded_ip_packets"], 1);
        assert_eq!(fields["downlink_accounted_ip_bytes"], 1000);
        assert_eq!(fields["downlink_accounted_ip_packets"], 2);
        assert_eq!(fields["account_id"], "account");
        let opened = events
            .iter()
            .find(|event| event["fields"]["message"] == "tunnel connected")
            .unwrap();
        assert_eq!(opened["fields"]["tunnel_id"], fields["tunnel_id"]);
    }

    struct StrictTokenAuthenticator(&'static str);

    impl Authenticator for StrictTokenAuthenticator {
        fn authenticate(
            &self,
            request: AuthenticationRequest,
        ) -> BoxFuture<'static, Result<Authenticated, AuthenticationError>> {
            let expected = self.0;
            Box::pin(async move {
                if request.bearer_token != expected {
                    return Err(AuthenticationError::Unauthorized);
                }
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

    #[tokio::test]
    async fn http3_camouflage_cloaks_active_probes_and_keeps_connection_usable_after_failed_connects(
    ) {
        use crate::integration::WebRegistryAdapter;
        use crate::state::{registry::ClientRegistry, usage::Store};
        use crate::web::{
            landing::{CamouflageProxy, LandingSite},
            portal::Portal,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let decoy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let decoy_addr = decoy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = decoy_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 1024];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first = req.lines().next().unwrap_or_default();
                    let body = format!("decoy-h3:{first}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let registry = Arc::new(
            ClientRegistry::open(dir.path().join("clients.json"), "valid-h3-secret-token")
                .await
                .unwrap(),
        );
        let usage = Arc::new(Store::in_memory());
        let mut portal_inner = Portal::new(
            WebRegistryAdapter::new(registry.clone(), usage),
            "admin-secret-0123456789",
            "",
            false,
        )
        .unwrap();
        portal_inner.set_camouflage(true);
        portal_inner.set_public_portal_disabled(true);
        let landing = Arc::new(
            LandingSite::new(true)
                .with_camouflage(Some(
                    CamouflageProxy::new(format!("http://{decoy_addr}")).unwrap(),
                ))
                .with_public_portal_disabled(true),
        );
        let services = Arc::new(Services {
            authenticator: Arc::new(StrictTokenAuthenticator("valid-h3-secret-token")),
            leases: Arc::new(FakeLeases),
            router: Arc::new(FakeRouter {
                packets: Arc::new(Mutex::new(Vec::new())),
                downlink: PacketQueue::new(QueueConfig::MASQUE, -1, Arc::new(NoopMetrics)),
            }),
            usage: Arc::new(NoopUsage),
            metrics: Arc::new(NoopMetrics),
            routing: Default::default(),
            capacity: Default::default(),
            shutdown: CancellationToken::new(),
        });
        let h3_server = Arc::new(
            Http3Server::new(
                services,
                Arc::new(portal_inner),
                landing,
                Http3Config::default(),
            )
            .unwrap(),
        );

        let pair = quic_pair(64 << 10).await;
        let server_conn = pair.server.clone();
        let server_for_task = h3_server.clone();
        let server_task = tokio::spawn(async move {
            let _ = serve_established_connection(server_conn, server_for_task).await;
        });

        let (mut driver, mut requests) = h3::client::builder()
            .enable_extended_connect(true)
            .enable_datagram(true)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(pair.client.clone()))
            .await
            .unwrap();
        let keepalive = requests.clone();
        let driver_task = tokio::spawn(async move {
            let _keepalive = keepalive;
            let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await;
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            while !requests.settings_received() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

        // 1. GET on MASQUE path over HTTP/3 forwards to decoy upstream (no 405 / Allow: CONNECT).
        let get_req = http::Request::builder()
            .method(http::Method::GET)
            .uri(format!("https://localhost{MASQUE_PATH}"))
            .body(())
            .unwrap();
        let mut get_stream = requests.send_request(get_req).await.unwrap();
        get_stream.finish().await.unwrap();
        let get_resp = get_stream.recv_response().await.unwrap();
        assert_eq!(get_resp.status(), http::StatusCode::OK);
        assert!(!get_resp.headers().contains_key(http::header::ALLOW));
        let mut get_body = Vec::new();
        while let Some(mut chunk) = get_stream.recv_data().await.unwrap() {
            get_body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
        }
        assert!(
            String::from_utf8_lossy(&get_body).starts_with("decoy-h3:GET /.well-known/masque/ip/"),
            "{:?}",
            String::from_utf8_lossy(&get_body)
        );

        // 2. Multiple unauthenticated / bogus-Bearer Extended CONNECT probes on the SAME QUIC
        //    connection return generic empty 404 (never 401, never 409 Conflict, never claiming tunnel_active).
        for maybe_auth in [None, Some("Bearer wrong-probe-token")] {
            let mut probe = http::Request::builder()
                .method(http::Method::CONNECT)
                .uri(format!("https://localhost{MASQUE_PATH}"))
                .header(CAPSULE_PROTOCOL, "?1")
                .body(())
                .unwrap();
            probe.extensions_mut().insert(Protocol::CONNECT_IP);
            if let Some(auth) = maybe_auth {
                probe
                    .headers_mut()
                    .insert(http::header::AUTHORIZATION, auth.parse().unwrap());
            }
            let mut probe_stream = requests.send_request(probe).await.unwrap();
            let probe_resp = probe_stream.recv_response().await.unwrap();
            assert_eq!(probe_resp.status(), http::StatusCode::NOT_FOUND);
            assert!(!probe_resp
                .headers()
                .contains_key(http::header::WWW_AUTHENTICATE));
            assert!(!probe_resp.headers().contains_key(CAPSULE_PROTOCOL));
            assert!(probe_stream.recv_data().await.unwrap().is_none());
        }

        // 3. Legitimate authenticated Extended CONNECT on the SAME QUIC connection still succeeds!
        let mut auth_req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(format!("https://localhost{MASQUE_PATH}"))
            .header(CAPSULE_PROTOCOL, "?1")
            .header(http::header::AUTHORIZATION, "Bearer valid-h3-secret-token")
            .body(())
            .unwrap();
        auth_req.extensions_mut().insert(Protocol::CONNECT_IP);
        let mut auth_stream = requests.send_request(auth_req).await.unwrap();
        let auth_resp = auth_stream.recv_response().await.unwrap();
        assert_eq!(auth_resp.status(), http::StatusCode::OK);
        assert_eq!(
            auth_resp
                .headers()
                .get(CAPSULE_PROTOCOL)
                .and_then(|v| v.to_str().ok()),
            Some("?1")
        );

        let _ = auth_stream.finish().await;
        driver_task.abort();
        server_task.abort();
        registry.close().await.unwrap();
    }
}
