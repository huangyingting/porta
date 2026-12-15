use crate::ops::metrics::Metrics;
use crate::proxy::service::{ForwardProxy, ProxyAction, ProxyRequest, ProxyResponse};
use crate::server::{
    plain_response, BoxError, ConnectionMetadata, Handler, RequestLifetime, ResponseBody,
};
use crate::transport::session::{is_masque_path, TUNNEL_PATH};
use crate::web::admin::AdminService;
use crate::web::landing::LandingSite;
use crate::web::portal::Portal;
use crate::web::session::{normalized_headers, RequestContext, Response as WebResponse};
use anyhow::{Context, Result};
use bytes::{Bytes, BytesMut};
use futures_util::{future::BoxFuture, TryStreamExt};
use http::{Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Body, Frame, Incoming};
use hyper_util::rt::TokioIo;
use rand::Rng as _;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio_util::io::ReaderStream;
use tokio_util::sync::CancellationToken;
use tracing::Instrument as _;

const MAX_WEB_BODY: usize = 16 << 10;
const MAX_FEDERATION_BODY: usize = 2 << 20;
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(15);
const SLOW_HTTP_LOG_THRESHOLD: Duration = Duration::from_secs(1);

fn new_request_id() -> String {
    let mut raw = [0u8; 6];
    rand::rng().fill_bytes(&mut raw);
    hex::encode(raw)
}

fn sanitize_route_bucket(path: &str) -> &'static str {
    if path == "/" {
        "/"
    } else if path.starts_with("/api/clients/") {
        "/api/clients/:id"
    } else if path.starts_with("/api/admins/") {
        "/api/admins/:id"
    } else if path.starts_with("/api/") {
        "/api/*"
    } else if path.starts_with("/portal/api/devices/") {
        "/portal/api/devices/:id"
    } else if path.starts_with("/portal/") {
        "/portal/*"
    } else if path.starts_with("/download/") {
        "/download/:file"
    } else if path.starts_with("/federation/") {
        "/federation/*"
    } else if path.starts_with("/auth/") {
        "/auth/*"
    } else if path.starts_with("/v1/") {
        "/v1/*"
    } else if path == "/access" || path == "/join" || path == "/join/redeem" {
        "/access-flow"
    } else if path == "/healthz" || path == "/readyz" || path == "/metrics" {
        "/ops"
    } else {
        "/other"
    }
}

fn attach_request_id(response: &mut Response<ResponseBody>, req_id: &str) {
    if let Ok(val) = http::HeaderValue::from_str(req_id) {
        response.headers_mut().insert("x-request-id", val);
    }
}

struct HttpObservation<'a> {
    surface: &'static str,
    status: StatusCode,
    elapsed: Duration,
    req_id: &'a str,
    method: &'a http::Method,
    route: &'static str,
    client_ip: IpAddr,
}

fn record_http_observation(metrics: Option<&Arc<Metrics>>, obs: HttpObservation<'_>) {
    if let Some(m) = metrics {
        m.http_request(obs.surface, obs.status.as_u16(), obs.elapsed);
    }
    let duration_ms = u64::try_from(obs.elapsed.as_millis()).unwrap_or(u64::MAX);
    if obs.status.is_server_error() || obs.elapsed >= SLOW_HTTP_LOG_THRESHOLD {
        tracing::warn!(
            req_id = obs.req_id,
            surface = obs.surface,
            method = %obs.method,
            route = obs.route,
            status = obs.status.as_u16(),
            duration_ms,
            client_ip = %obs.client_ip,
            "http request slow or failed"
        );
    } else if obs.status.is_client_error() {
        tracing::debug!(
            req_id = obs.req_id,
            surface = obs.surface,
            method = %obs.method,
            route = obs.route,
            status = obs.status.as_u16(),
            duration_ms,
            client_ip = %obs.client_ip,
            "http request rejected"
        );
    }
}

#[derive(Clone, Copy)]
pub struct EffectiveClientAddress(pub IpAddr);

pub struct PublicHttpHandler {
    proxy: Option<Arc<ForwardProxy>>,
    attestation: Option<Arc<crate::attestation::service::AttestationService>>,
    portal: Arc<Portal>,
    landing: Arc<LandingSite>,
    transport: Arc<dyn Handler>,
    metrics: Option<Arc<Metrics>>,
    ws_path: String,
    trusted_proxies: crate::config::TrustedProxies,
    shutdown: CancellationToken,
}

impl PublicHttpHandler {
    pub fn new(
        proxy: Option<Arc<ForwardProxy>>,
        portal: Arc<Portal>,
        landing: Arc<LandingSite>,
        transport: Arc<dyn Handler>,
        trust_proxy_headers: bool,
        shutdown: CancellationToken,
    ) -> Self {
        Self {
            proxy,
            attestation: None,
            portal,
            landing,
            transport,
            metrics: None,
            ws_path: porta_wire::ws::WS_TUNNEL_PATH.to_owned(),
            trusted_proxies: if trust_proxy_headers {
                crate::config::TrustedProxies::loopback()
            } else {
                crate::config::TrustedProxies::empty()
            },
            shutdown,
        }
    }

    pub fn with_metrics(mut self, metrics: Arc<Metrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    pub fn with_ws_path(mut self, ws_path: impl Into<String>) -> Self {
        self.ws_path = ws_path.into();
        self
    }

    pub fn with_trusted_proxies(mut self, trusted_proxies: crate::config::TrustedProxies) -> Self {
        self.trusted_proxies = trusted_proxies;
        self
    }

    /// Serves the endpoints devices prove their hardware key at.
    pub fn with_attestation(
        mut self,
        attestation: Arc<crate::attestation::service::AttestationService>,
    ) -> Self {
        self.attestation = Some(attestation);
        self
    }

    async fn handle(
        self: Arc<Self>,
        mut request: Request<Incoming>,
        peer: SocketAddr,
        req_id: String,
        route: &'static str,
    ) -> Result<Response<ResponseBody>> {
        let started = Instant::now();
        let method = request.method().clone();
        let client_ip = client_address(peer.ip(), request.headers(), &self.trusted_proxies);
        let camouflage_active = self.landing.has_camouflage();
        if request.method() == http::Method::CONNECT && is_masque_path(request.uri().path()) {
            if camouflage_active && !has_bearer_authorization(request.headers()) {
                let ctx = request_context(&request, peer.ip(), client_ip, Bytes::new());
                if let Some(decoy) = self.landing.handle_async(&ctx).await {
                    return web_response(decoy).await;
                }
                return Ok(plain_response(StatusCode::NOT_FOUND, "not found\n"));
            }
            let fallback_ctx = camouflage_active
                .then(|| request_context(&request, peer.ip(), client_ip, Bytes::new()));
            request
                .extensions_mut()
                .insert(EffectiveClientAddress(client_ip));
            let response = self.transport.clone().call(request, peer).await?;
            if let Some(ctx) = fallback_ctx.filter(|_| response.status() == StatusCode::NOT_FOUND) {
                if let Some(decoy) = self.landing.handle_async(&ctx).await {
                    return web_response(decoy).await;
                }
            }
            return Ok(response);
        }
        if let Some(proxy) = &self.proxy {
            let protocol = request
                .extensions()
                .get::<hyper::ext::Protocol>()
                .map(hyper::ext::Protocol::as_str);
            let server_name = request
                .extensions()
                .get::<ConnectionMetadata>()
                .and_then(|metadata| metadata.tls_server_name.as_deref());
            let action = proxy
                .prepare(ProxyRequest {
                    method: request.method(),
                    authority: request.uri().authority().map(http::uri::Authority::as_str),
                    uri_is_absolute: is_http1_absolute_form(&request),
                    extended_protocol: protocol,
                    tls_server_name: server_name,
                    headers: request.headers(),
                    client_ip,
                    cancellation: self.shutdown.child_token(),
                })
                .await;
            match action {
                ProxyAction::Fallthrough(_) => {}
                ProxyAction::Respond(response) => return Ok(proxy_response(response)),
                ProxyAction::Connect(plan) => {
                    let tunnel = match proxy.establish(plan).await {
                        Ok(tunnel) => tunnel,
                        Err(response) => return Ok(proxy_response(response)),
                    };
                    return Ok(start_proxy(proxy.clone(), &mut request, tunnel));
                }
            }
        }

        if request.uri().path() == self.ws_path
            && is_websocket_upgrade_request(&request)
            && (!self.landing.enabled
                || (camouflage_active
                    && has_bearer_authorization(request.headers())
                    && request
                        .headers()
                        .contains_key(porta_wire::frame::HEADER_VERSION))
                || (!camouflage_active
                    && (request.headers().contains_key(http::header::AUTHORIZATION)
                        || request
                            .headers()
                            .contains_key(porta_wire::frame::HEADER_VERSION))))
        {
            let fallback_ctx = camouflage_active
                .then(|| request_context(&request, peer.ip(), client_ip, Bytes::new()));
            request
                .extensions_mut()
                .insert(EffectiveClientAddress(client_ip));
            let response = self.transport.clone().call(request, peer).await?;
            if let Some(ctx) = fallback_ctx.filter(|_| response.status() == StatusCode::NOT_FOUND) {
                if let Some(decoy) = self.landing.handle_async(&ctx).await {
                    return web_response(decoy).await;
                }
            }
            return Ok(response);
        }

        if request.uri().path() == TUNNEL_PATH {
            let eligible_tunnel_post = !camouflage_active
                || (request.method() == http::Method::POST
                    && has_bearer_authorization(request.headers())
                    && request
                        .headers()
                        .contains_key(porta_wire::frame::HEADER_VERSION));
            if eligible_tunnel_post {
                let fallback_ctx = camouflage_active
                    .then(|| request_context(&request, peer.ip(), client_ip, Bytes::new()));
                request
                    .extensions_mut()
                    .insert(EffectiveClientAddress(client_ip));
                let response = self.transport.clone().call(request, peer).await?;
                if let Some(ctx) =
                    fallback_ctx.filter(|_| response.status() == StatusCode::NOT_FOUND)
                {
                    if let Some(decoy) = self.landing.handle_async(&ctx).await {
                        return web_response(decoy).await;
                    }
                }
                return Ok(response);
            }
            let context = request_context(&request, peer.ip(), client_ip, Bytes::new());
            if let Some(response) = self.landing.handle_async(&context).await {
                return web_response(response).await;
            }
            return Ok(plain_response(StatusCode::NOT_FOUND, "not found\n"));
        }

        let max_body = if request
            .uri()
            .path()
            .starts_with(crate::ops::federation::FEDERATION_PREFIX)
            && self.portal.is_federation_authorized(
                request
                    .headers()
                    .get(http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok()),
            ) {
            MAX_FEDERATION_BODY
        } else {
            MAX_WEB_BODY
        };
        let context =
            match collect_request_with_limit(request, peer.ip(), client_ip, max_body).await {
                Ok(context) => context,
                Err(response) => return Ok(*response),
            };
        if let Some(attestation) = &self.attestation {
            let allow_attestation = !camouflage_active
                || context
                    .header("authorization")
                    .map(str::trim)
                    .and_then(|value| value.strip_prefix("Bearer "))
                    .is_some_and(|token| !token.trim().is_empty());
            if allow_attestation {
                if let Some(response) = attestation.handle(&context).await {
                    let mut resp = web_response(response).await?;
                    if !camouflage_active {
                        attach_request_id(&mut resp, &req_id);
                    }
                    record_http_observation(
                        self.metrics.as_ref(),
                        HttpObservation {
                            surface: "attestation",
                            status: resp.status(),
                            elapsed: started.elapsed(),
                            req_id: &req_id,
                            method: &method,
                            route,
                            client_ip,
                        },
                    );
                    return Ok(resp);
                }
            }
        }
        if let Some(response) = self.portal.handle(&context).await {
            let surface = if context
                .path
                .starts_with(crate::ops::federation::FEDERATION_PREFIX)
            {
                "federation"
            } else if context.path.starts_with("/api/") || context.path == "/portal/admin" {
                "admin"
            } else {
                "portal"
            };
            let mut resp = web_response(response).await?;
            // Preserve camouflage stealth and keep CDN-cacheable public manifest
            // responses free of per-request Porta headers.
            let is_public_cacheable = resp
                .headers()
                .get(http::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.contains("public"));
            if !camouflage_active && !is_public_cacheable {
                attach_request_id(&mut resp, &req_id);
            }
            record_http_observation(
                self.metrics.as_ref(),
                HttpObservation {
                    surface,
                    status: resp.status(),
                    elapsed: started.elapsed(),
                    req_id: &req_id,
                    method: &method,
                    route,
                    client_ip,
                },
            );
            return Ok(resp);
        }
        if let Some(response) = self.landing.handle_async(&context).await {
            // Never attach X-Request-Id to landing/camouflage decoy responses so
            // active probers see zero Porta-specific header fingerprints.
            let resp = web_response(response).await?;
            record_http_observation(
                self.metrics.as_ref(),
                HttpObservation {
                    surface: "landing",
                    status: resp.status(),
                    elapsed: started.elapsed(),
                    req_id: &req_id,
                    method: &method,
                    route,
                    client_ip,
                },
            );
            return Ok(resp);
        }
        let resp = plain_response(StatusCode::NOT_FOUND, "not found\n");
        record_http_observation(
            self.metrics.as_ref(),
            HttpObservation {
                surface: "landing",
                status: resp.status(),
                elapsed: started.elapsed(),
                req_id: &req_id,
                method: &method,
                route,
                client_ip,
            },
        );
        Ok(resp)
    }
}

impl Handler for PublicHttpHandler {
    fn call(
        self: Arc<Self>,
        request: Request<Incoming>,
        peer: SocketAddr,
    ) -> BoxFuture<'static, Result<Response<ResponseBody>>> {
        Box::pin(async move {
            let req_id = new_request_id();
            let route = sanitize_route_bucket(request.uri().path());
            let method = request.method().clone();
            let span = tracing::info_span!(
                "http_request",
                req_id = %req_id,
                method = %method,
                route,
            );
            self.handle(request, peer, req_id, route)
                .instrument(span)
                .await
        })
    }
}

pub struct AdminHttpHandler {
    admin: Arc<AdminService>,
    operations: Arc<dyn Handler>,
    metrics: Option<Arc<Metrics>>,
}

impl AdminHttpHandler {
    pub fn new(admin: Arc<AdminService>, operations: Arc<dyn Handler>) -> Self {
        Self {
            admin,
            operations,
            metrics: None,
        }
    }

    pub fn with_metrics(mut self, metrics: Arc<Metrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    async fn handle(
        &self,
        request: Request<Incoming>,
        peer: SocketAddr,
        req_id: String,
        route: &'static str,
    ) -> Result<Response<ResponseBody>> {
        let started = Instant::now();
        let method = request.method().clone();
        if matches!(request.uri().path(), "/healthz" | "/readyz" | "/metrics") {
            let mut resp = self.operations.clone().call(request, peer).await?;
            attach_request_id(&mut resp, &req_id);
            record_http_observation(
                self.metrics.as_ref(),
                HttpObservation {
                    surface: "admin",
                    status: resp.status(),
                    elapsed: started.elapsed(),
                    req_id: &req_id,
                    method: &method,
                    route,
                    client_ip: peer.ip(),
                },
            );
            return Ok(resp);
        }
        let context = match collect_request(request, peer.ip(), peer.ip()).await {
            Ok(context) => context,
            Err(response) => return Ok(*response),
        };
        let mut resp = web_response(
            self.admin
                .handle(&context, None)
                .await
                .unwrap_or_else(WebResponse::not_found),
        )
        .await?;
        attach_request_id(&mut resp, &req_id);
        record_http_observation(
            self.metrics.as_ref(),
            HttpObservation {
                surface: "admin",
                status: resp.status(),
                elapsed: started.elapsed(),
                req_id: &req_id,
                method: &method,
                route,
                client_ip: peer.ip(),
            },
        );
        Ok(resp)
    }
}

impl Handler for AdminHttpHandler {
    fn call(
        self: Arc<Self>,
        request: Request<Incoming>,
        peer: SocketAddr,
    ) -> BoxFuture<'static, Result<Response<ResponseBody>>> {
        Box::pin(async move {
            let req_id = new_request_id();
            let route = sanitize_route_bucket(request.uri().path());
            let method = request.method().clone();
            let span = tracing::info_span!(
                "admin_http_request",
                req_id = %req_id,
                method = %method,
                route,
            );
            self.handle(request, peer, req_id, route)
                .instrument(span)
                .await
        })
    }
}

fn start_proxy(
    proxy: Arc<ForwardProxy>,
    request: &mut Request<Incoming>,
    tunnel: crate::proxy::service::EstablishedTunnel,
) -> Response<ResponseBody> {
    let upgrade = hyper::upgrade::on(&mut *request);
    let lifetime = request.extensions_mut().remove::<RequestLifetime>();
    tokio::spawn(async move {
        let _lifetime = lifetime;
        match upgrade.await {
            Ok(stream) => {
                if let Err(error) = proxy.relay(tunnel, TokioIo::new(stream)).await {
                    tracing::debug!(%error, "HTTP proxy relay stopped");
                }
            }
            Err(error) => tracing::debug!(%error, "HTTP proxy upgrade failed"),
        }
    });
    successful_connect_response(empty_body())
}

fn successful_connect_response(body: ResponseBody) -> Response<ResponseBody> {
    Response::builder()
        .status(StatusCode::OK)
        .header(http::header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .header("referrer-policy", "no-referrer")
        .body(body)
        .expect("CONNECT response is valid")
}

fn proxy_response(response: ProxyResponse) -> Response<ResponseBody> {
    let mut output = plain_response(response.status, response.body);
    output.headers_mut().extend(response.headers);
    output
}

async fn collect_request(
    request: Request<Incoming>,
    peer_ip: IpAddr,
    client_ip: IpAddr,
) -> std::result::Result<RequestContext, Box<Response<ResponseBody>>> {
    collect_request_with_limit(request, peer_ip, client_ip, MAX_WEB_BODY).await
}

async fn collect_request_with_limit(
    request: Request<Incoming>,
    peer_ip: IpAddr,
    client_ip: IpAddr,
    max_body: usize,
) -> std::result::Result<RequestContext, Box<Response<ResponseBody>>> {
    if request
        .body()
        .size_hint()
        .upper()
        .is_some_and(|size| size > max_body as u64)
    {
        return Err(Box::new(plain_response(
            StatusCode::BAD_REQUEST,
            "invalid request body\n",
        )));
    }
    let mut context = request_context(&request, peer_ip, client_ip, Bytes::new());
    let mut body = request.into_body();
    let mut collected = BytesMut::new();
    let read_result = tokio::time::timeout(BODY_READ_TIMEOUT, async {
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| {
                Box::new(plain_response(
                    StatusCode::BAD_REQUEST,
                    "invalid request body\n",
                ))
            })?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            if collected.len().saturating_add(data.len()) > max_body {
                return Err(Box::new(plain_response(
                    StatusCode::BAD_REQUEST,
                    "invalid request body\n",
                )));
            }
            collected.extend_from_slice(&data);
        }
        Ok(())
    })
    .await;
    match read_result {
        Ok(Ok(())) => {
            context.body = collected.to_vec();
            Ok(context)
        }
        Ok(Err(response)) => Err(response),
        Err(_) => Err(Box::new(plain_response(
            StatusCode::REQUEST_TIMEOUT,
            "request body timed out\n",
        ))),
    }
}

fn request_context(
    request: &Request<Incoming>,
    peer_ip: IpAddr,
    client_ip: IpAddr,
    body: Bytes,
) -> RequestContext {
    let target = request
        .uri()
        .path_and_query()
        .map(http::uri::PathAndQuery::as_str)
        .unwrap_or_else(|| request.uri().path());
    let mut context = RequestContext::new(request.method().as_str(), target)
        .with_host(request_host(request))
        .with_body(body.to_vec());
    context.headers = normalized_headers(request.headers());
    context.peer_ip = Some(peer_ip);
    context.client_ip = Some(client_ip);
    context
}

pub(crate) fn client_address(
    peer: IpAddr,
    headers: &http::HeaderMap,
    trusted_proxies: &crate::config::TrustedProxies,
) -> IpAddr {
    let peer = normalize_address(peer);
    if !trusted_proxies.contains(peer) {
        return peer;
    }
    if trusted_proxies.is_cloudflare(peer) {
        if let Some(cf_ip) = headers
            .get("cf-connecting-ip")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<IpAddr>().ok())
        {
            return normalize_address(cf_ip);
        }
    }
    if let Some(forwarded) = headers
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
    {
        let mut leftmost_valid = None;
        for value in forwarded.split(',').rev() {
            if let Ok(address) = value.trim().parse::<IpAddr>() {
                let normalized = normalize_address(address);
                if !trusted_proxies.contains(normalized) {
                    return normalized;
                }
                leftmost_valid = Some(normalized);
            }
        }
        if let Some(fallback) = leftmost_valid {
            return fallback;
        }
    }
    headers
        .get("x-real-ip")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<IpAddr>().ok())
        .map(normalize_address)
        .unwrap_or(peer)
}

fn normalize_address(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(address)),
        address => address,
    }
}

async fn web_response(response: WebResponse) -> Result<Response<ResponseBody>> {
    let status = StatusCode::from_u16(response.status).context("invalid web response status")?;
    let mut output = Response::builder().status(status);
    for (name, value) in response.headers.into_iter().chain(response.extra_headers) {
        output = output.header(name, value);
    }
    let body = if let Some(file) = response.file {
        let stream = ReaderStream::new(tokio::io::AsyncReadExt::take(
            tokio::fs::File::from_std(file.file),
            file.length,
        ))
        .map_ok(Frame::data)
        .map_err(|error| -> BoxError { Box::new(error) });
        StreamBody::new(stream).boxed()
    } else {
        full_body(Bytes::from(response.body))
    };
    Ok(output.body(body)?)
}

fn request_host<B>(request: &Request<B>) -> &str {
    request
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
}

fn is_websocket_upgrade_request<B>(request: &Request<B>) -> bool {
    request.method() == http::Method::GET
        && request
            .headers()
            .get(http::header::UPGRADE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("websocket"))
}

fn has_bearer_authorization(headers: &http::HeaderMap) -> bool {
    headers
        .get(http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .and_then(|value| value.strip_prefix("Bearer "))
        .is_some_and(|token| !token.trim().is_empty())
}

fn is_http1_absolute_form<B>(request: &Request<B>) -> bool {
    request.version() <= Version::HTTP_11 && request.uri().scheme().is_some()
}

fn empty_body() -> ResponseBody {
    full_body(Bytes::new())
}

fn full_body(body: Bytes) -> ResponseBody {
    Full::new(body)
        .map_err(|never: Infallible| match never {})
        .boxed()
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn admin_request(handler: Arc<AdminHttpHandler>, request: String) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut client, server) = tokio::io::duplex(64 << 10);
        let connection = tokio::spawn(async move {
            hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(server),
                    hyper::service::service_fn(move |request| {
                        handler
                            .clone()
                            .call(request, "127.0.0.1:1234".parse().unwrap())
                    }),
                )
                .await
                .unwrap();
        });
        client.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.read_to_end(&mut response),
        )
        .await
        .unwrap()
        .unwrap();
        connection.await.unwrap();
        String::from_utf8(response).unwrap()
    }

    #[tokio::test]
    async fn admin_routes_operations_methods() {
        use crate::app::OperationsHandler;
        use crate::integration::WebRegistryAdapter;
        use crate::ops::metrics::Metrics;
        use crate::ops::readiness::Readiness;
        use crate::state::{registry::ClientRegistry, usage::Store};
        use std::time::Duration;

        let directory = tempfile::tempdir_in(".").unwrap();
        let registry = Arc::new(
            ClientRegistry::open(
                directory.path().join("clients.json"),
                "test-bootstrap-token",
            )
            .await
            .unwrap(),
        );
        for metrics_token in ["", "test-metrics-token"] {
            let handler = Arc::new(AdminHttpHandler::new(
                Arc::new(AdminService::new(
                    WebRegistryAdapter::new(registry.clone(), Arc::new(Store::in_memory())),
                    b"test-admin-token".to_vec(),
                )),
                Arc::new(OperationsHandler::new(
                    Readiness::new(Vec::new(), Duration::from_secs(1)),
                    Arc::new(Metrics::default()),
                    metrics_token.as_bytes().to_vec(),
                    None,
                )),
            ));
            for (path, status) in [("/healthz", 200), ("/readyz", 503), ("/metrics", 200)] {
                for method in ["GET", "HEAD", "POST"] {
                    let response = admin_request(
                        handler.clone(),
                        format!(
                            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAuthorization: Bearer test-metrics-token\r\nContent-Length: 0\r\n\r\n"
                        ),
                    )
                    .await;
                    let expected = if path == "/metrics" && metrics_token.is_empty() {
                        404
                    } else if method == "POST" {
                        405
                    } else {
                        status
                    };
                    assert!(
                        response.starts_with(&format!("HTTP/1.1 {expected} ")),
                        "{method} {path}: {response}"
                    );
                    if expected == 405 {
                        assert!(response.contains("\r\nallow: GET, HEAD\r\n"));
                    }
                    if method == "HEAD" {
                        assert!(response.ends_with("\r\n\r\n"));
                    }
                }
            }
            if !metrics_token.is_empty() {
                let response = admin_request(
                    handler,
                    "HEAD /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".into(),
                )
                .await;
                assert!(response.starts_with("HTTP/1.1 401 "));
            }
        }
        registry.close().await.unwrap();
    }

    #[test]
    fn forwarded_addresses_are_trusted_only_from_loopback() {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            "198.51.100.1, 203.0.113.2".parse().unwrap(),
        );
        let loopback = crate::config::TrustedProxies::loopback();
        let none = crate::config::TrustedProxies::empty();
        assert_eq!(
            client_address("127.0.0.1".parse().unwrap(), &headers, &loopback),
            "203.0.113.2".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            client_address("192.0.2.10".parse().unwrap(), &headers, &loopback),
            "192.0.2.10".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            client_address("127.0.0.1".parse().unwrap(), &headers, &none),
            "127.0.0.1".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn http2_authority_is_used_as_the_public_host() {
        let request = Request::builder()
            .version(Version::HTTP_2)
            .uri("https://porta.example/portal")
            .body(())
            .unwrap();
        assert_eq!(request_host(&request), "porta.example");
    }

    #[test]
    fn ordinary_http2_requests_are_not_absolute_form_proxy_requests() {
        let request = Request::builder()
            .version(Version::HTTP_2)
            .uri("https://porta.example/portal")
            .body(())
            .unwrap();
        assert!(!is_http1_absolute_form(&request));

        let request = Request::builder()
            .version(Version::HTTP_11)
            .uri("https://example.com/")
            .body(())
            .unwrap();
        assert!(is_http1_absolute_form(&request));
    }

    #[tokio::test]
    async fn websocket_client_connects_over_tls_while_plain_get_returns_camouflage() {
        use crate::attestation::{android::AndroidVerifier, service::AttestationService};
        use crate::integration::{NativeAuthenticator, WebRegistryAdapter};
        use crate::ops::{
            abuse::{AbuseGuard, Policy},
            metrics::Metrics,
            shutdown::Drain,
            tls::StaticCertificateResolver,
        };
        use crate::server::{serve_tcp, ServeOptions};
        use crate::state::{
            registry::{ClientRegistry, EnrollmentPolicy},
            usage::Store,
        };
        use crate::transport::{
            http2::{Http2Config, Http2Handler},
            session::{
                Lease, LeaseAllocator, LeaseError, LeaseRequest, NoopCleanup, NoopMetrics,
                NoopUsage, PacketQueue, PacketRouter, QueueConfig, RouteError, RouteRequest,
                RouteSession, Services,
            },
        };
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::TlsAcceptor;
        use tokio_util::{sync::CancellationToken, task::TaskTracker};

        struct SimpleLeases;
        impl LeaseAllocator for SimpleLeases {
            fn acquire(
                &self,
                _request: LeaseRequest,
            ) -> BoxFuture<'static, Result<Lease, LeaseError>> {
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

        struct EchoRouter {
            downlink: Arc<PacketQueue>,
        }
        impl PacketRouter for EchoRouter {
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
                let downlink = self.downlink.clone();
                Box::pin(async move {
                    let mut reply = packet.to_vec();
                    if reply.len() >= 20 {
                        let (src, dst) = (
                            [reply[12], reply[13], reply[14], reply[15]],
                            [reply[16], reply[17], reply[18], reply[19]],
                        );
                        reply[12..16].copy_from_slice(&dst);
                        reply[16..20].copy_from_slice(&src);
                    }
                    downlink.enqueue(Bytes::from(reply));
                    Ok(())
                })
            }
            fn inject_validated(
                &self,
                _cancellation: CancellationToken,
                packet: Bytes,
            ) -> BoxFuture<'static, Result<(), RouteError>> {
                let downlink = self.downlink.clone();
                Box::pin(async move {
                    downlink.enqueue(packet);
                    Ok(())
                })
            }
        }

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = tempfile::tempdir_in(".").unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_pem = cert.cert.pem();
        let key_pem = cert.signing_key.serialize_pem();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, &cert_pem).unwrap();
        std::fs::write(&key_path, &key_pem).unwrap();
        let resolver = StaticCertificateResolver::open(&cert_path, &key_path).unwrap();
        let tls_acceptor = TlsAcceptor::from(Arc::new(
            resolver.server_config(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
        ));

        let client_token = "ws-test-client-token-0123456789";
        let registry = Arc::new(
            ClientRegistry::open(dir.path().join("clients.json"), client_token)
                .await
                .unwrap(),
        );
        let clients = registry.list();
        registry
            .set_enrollment(&clients[0].id, EnrollmentPolicy::Open, None)
            .await
            .unwrap();

        let metrics = Arc::new(Metrics::default());
        let abuse = Arc::new(AbuseGuard::new(
            [Policy {
                burst: 50,
                refill_interval: Duration::from_secs(1),
            }; 4],
            256,
            Duration::from_secs(60),
            metrics.clone(),
        ));
        let usage = Arc::new(Store::in_memory());
        let downlink = PacketQueue::new(QueueConfig::HTTP2, 0, Arc::new(NoopMetrics));
        let services = Arc::new(Services {
            shutdown: CancellationToken::new(),
            authenticator: NativeAuthenticator::with_usage(
                registry.clone(),
                abuse.clone(),
                usage.clone(),
                None,
            ),
            leases: Arc::new(SimpleLeases),
            router: Arc::new(EchoRouter {
                downlink: downlink.clone(),
            }),
            usage: Arc::new(NoopUsage),
            metrics: metrics.clone(),
            capacity: Default::default(),
            routing: Default::default(),
        });
        let transport = Arc::new(
            Http2Handler::new(
                services.clone(),
                Http2Config {
                    mtu: 1380,
                    dns: None,
                    keepalive_interval: Duration::from_secs(30),
                    response_queue_chunks: 8,
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let web_reg = WebRegistryAdapter::new(registry.clone(), usage);
        let portal =
            Arc::new(Portal::new(web_reg, "admin-secret-token-012345", "", false).unwrap());
        let landing = Arc::new(LandingSite::new(true));
        let attestation = Arc::new(AttestationService::new(
            registry.clone(),
            Arc::new(AndroidVerifier::new()),
        ));
        let drain = Drain::new();
        let public_handler: Arc<dyn Handler> = Arc::new(
            PublicHttpHandler::new(
                None,
                portal.clone(),
                landing.clone(),
                transport,
                false,
                drain.cancellation(),
            )
            .with_attestation(attestation.clone()),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = TaskTracker::new();
        let server_drain = drain.clone();
        let server_task = tokio::spawn(async move {
            serve_tcp(
                listener,
                Some(tls_acceptor),
                public_handler,
                ServeOptions {
                    admission: None,
                    drain: server_drain,
                    connections,
                    initial_timeout: Duration::from_secs(5),
                    idle_timeout: Duration::from_secs(30),
                },
            )
            .await
        });

        let tls_client = porta_client::tls::config(Some(&cert_path), None, false).unwrap();

        // 1. Active-probing camouflage check: plain GET /v1/ws without Upgrade returns HTML cover!
        {
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let connector = tokio_rustls::TlsConnector::from(tls_client.clone());
            let mut tls = connector
                .connect("localhost".try_into().unwrap(), tcp)
                .await
                .unwrap();
            tls.write_all(b"GET /v1/ws HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut raw = Vec::new();
            tls.read_to_end(&mut raw).await.unwrap();
            let text = String::from_utf8_lossy(&raw);
            assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
            assert!(
                text.to_ascii_lowercase()
                    .contains("content-type: text/html"),
                "{text}"
            );
        }

        // 2. End-to-end WebSocket client connect + packet roundtrip!
        let signing_key = p256::ecdsa::SigningKey::from_bytes((&[3_u8; 32]).into()).unwrap();
        let identity = Arc::new(
            porta_client::identity::Identity::from_signing_key(signing_key, "ws-test").unwrap(),
        );
        let proof_id = identity.clone();
        let token_owned = client_token.to_owned();
        let conn = porta_client::tunnel::connect(porta_client::tunnel::ClientConfig {
            url: format!("https://localhost:{}", addr.port()),
            token: client_token.to_owned(),
            transport: porta_client::tunnel::Transport::WebSocket,
            tls: tls_client.clone(),
            tls_sni: None,
            ws_path: None,
            doh_urls: Vec::new(),
            timeout: Duration::from_secs(5),
            dial_address: Some(addr),
            proof: Arc::new(move |method: &str, path: &str| {
                proof_id
                    .proof(&token_owned, method, path)
                    .map_err(porta_client::tunnel::ClientError::permanent)
            }),
            socket_protector: None,
            cancellation: CancellationToken::new(),
            browser: porta_client::fingerprint::Browser::Chrome,
            evasion: Default::default(),
            ech_config: None,
        })
        .await
        .unwrap();

        assert_eq!(conn.transport, porta_client::tunnel::Transport::WebSocket);
        assert_eq!(conn.lease.address.to_string(), "10.66.0.2/24");

        let mut pkt = vec![0_u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28_u16.to_be_bytes());
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[10, 66, 0, 2]);
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        conn.send(&pkt).await.unwrap();
        let echoed = tokio::time::timeout(Duration::from_secs(2), conn.receive())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&echoed[12..16], &[1, 1, 1, 1]);
        assert_eq!(&echoed[16..20], &[10, 66, 0, 2]);

        conn.close().await;
        drain.stop();
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;

        // 3. Custom --ws-path hides default /v1/ws behind the HTML cover site and binds DeviceProof to the custom path.
        let custom_transport = Arc::new(
            Http2Handler::new(
                services,
                Http2Config {
                    mtu: 1380,
                    dns: None,
                    keepalive_interval: Duration::from_secs(30),
                    response_queue_chunks: 8,
                    ws_path: "/api/v2/realtime".into(),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let custom_drain = Drain::new();
        let custom_tls_acceptor = TlsAcceptor::from(Arc::new(
            resolver.server_config(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
        ));
        let custom_handler: Arc<dyn Handler> = Arc::new(
            PublicHttpHandler::new(
                None,
                portal,
                landing,
                custom_transport,
                false,
                custom_drain.cancellation(),
            )
            .with_ws_path("/api/v2/realtime")
            .with_attestation(attestation),
        );
        let custom_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let custom_addr = custom_listener.local_addr().unwrap();
        let custom_server_drain = custom_drain.clone();
        let custom_task = tokio::spawn(async move {
            serve_tcp(
                custom_listener,
                Some(custom_tls_acceptor),
                custom_handler,
                ServeOptions {
                    admission: None,
                    drain: custom_server_drain,
                    connections: TaskTracker::new(),
                    initial_timeout: Duration::from_secs(5),
                    idle_timeout: Duration::from_secs(30),
                },
            )
            .await
        });

        // Probing /v1/ws EVEN WITH Upgrade: websocket falls through to the landing cover page!
        {
            let tcp = tokio::net::TcpStream::connect(custom_addr).await.unwrap();
            let connector = tokio_rustls::TlsConnector::from(tls_client.clone());
            let mut tls = connector
                .connect("localhost".try_into().unwrap(), tcp)
                .await
                .unwrap();
            tls.write_all(
                b"GET /v1/ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
            )
            .await
            .unwrap();
            let mut buf = [0_u8; 512];
            let n = tls.read(&mut buf).await.unwrap();
            let head = String::from_utf8_lossy(&buf[..n]);
            assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        }

        // Default /v1/ws client fails, while custom ws_path=/api/v2/realtime authenticates and echoes packets.
        let proof_default = identity.clone();
        let tok_default = client_token.to_owned();
        assert!(
            porta_client::tunnel::connect(porta_client::tunnel::ClientConfig {
                url: format!("https://localhost:{}", custom_addr.port()),
                token: client_token.to_owned(),
                transport: porta_client::tunnel::Transport::WebSocket,
                tls: tls_client.clone(),
                tls_sni: None,
                ws_path: None,
                doh_urls: Vec::new(),
                timeout: Duration::from_secs(3),
                dial_address: Some(custom_addr),
                proof: Arc::new(move |method: &str, path: &str| {
                    proof_default
                        .proof(&tok_default, method, path)
                        .map_err(porta_client::tunnel::ClientError::permanent)
                }),
                socket_protector: None,
                cancellation: CancellationToken::new(),
                browser: porta_client::fingerprint::Browser::Chrome,
                evasion: Default::default(),
                ech_config: None,
            })
            .await
            .is_err()
        );

        let proof_custom = identity.clone();
        let tok_custom = client_token.to_owned();
        let custom_conn = porta_client::tunnel::connect(porta_client::tunnel::ClientConfig {
            url: format!("https://localhost:{}", custom_addr.port()),
            token: client_token.to_owned(),
            transport: porta_client::tunnel::Transport::WebSocket,
            tls: tls_client,
            tls_sni: None,
            ws_path: Some("/api/v2/realtime".into()),
            doh_urls: Vec::new(),
            timeout: Duration::from_secs(5),
            dial_address: Some(custom_addr),
            proof: Arc::new(move |method: &str, path: &str| {
                proof_custom
                    .proof(&tok_custom, method, path)
                    .map_err(porta_client::tunnel::ClientError::permanent)
            }),
            socket_protector: None,
            cancellation: CancellationToken::new(),
            browser: porta_client::fingerprint::Browser::Chrome,
            evasion: Default::default(),
            ech_config: None,
        })
        .await
        .unwrap();
        custom_conn.send(&pkt).await.unwrap();
        let custom_echo = tokio::time::timeout(Duration::from_secs(2), custom_conn.receive())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&custom_echo[12..16], &[1, 1, 1, 1]);
        custom_conn.close().await;
        custom_drain.stop();
        let _ = tokio::time::timeout(Duration::from_secs(2), custom_task).await;
        registry.close().await.unwrap();
    }

    #[test]
    fn client_address_honors_trusted_proxy_cidrs_and_strips_spoofed_xff_hops() {
        let mut trusted = crate::config::TrustedProxies::loopback();
        trusted.add_spec("cloudflare").unwrap();

        let mut headers = http::HeaderMap::new();
        headers.insert("cf-connecting-ip", "203.0.113.42".parse().unwrap());
        headers.insert(
            "x-forwarded-for",
            "198.51.100.1, 203.0.113.42, 172.68.10.5".parse().unwrap(),
        );

        // Untrusted direct peer cannot spoof CF-Connecting-IP or X-Forwarded-For.
        assert_eq!(
            client_address("198.51.100.99".parse().unwrap(), &headers, &trusted),
            "198.51.100.99".parse::<IpAddr>().unwrap()
        );

        // Direct Cloudflare L4 TLS peer (`172.68.10.5`) trusts CF-Connecting-IP.
        assert_eq!(
            client_address("172.68.10.5".parse().unwrap(), &headers, &trusted),
            "203.0.113.42".parse::<IpAddr>().unwrap()
        );

        // Multi-tier proxy (Cloudflare -> local Caddy on 127.0.0.1): a spoofed
        // CF-Connecting-IP passed through non-Cloudflare loopback Caddy is ignored,
        // and X-Forwarded-For walks right-to-left past trusted Cloudflare `172.68.10.5`
        // to the real client `203.0.113.42`.
        headers.insert("cf-connecting-ip", "198.51.100.77".parse().unwrap());
        assert_eq!(
            client_address("127.0.0.1".parse().unwrap(), &headers, &trusted),
            "203.0.113.42".parse::<IpAddr>().unwrap()
        );
        headers.remove("cf-connecting-ip");
        assert_eq!(
            client_address("127.0.0.1".parse().unwrap(), &headers, &trusted),
            "203.0.113.42".parse::<IpAddr>().unwrap()
        );
    }

    #[tokio::test]
    async fn tls_sni_cloaking_verifies_origin_certificate_over_h2_and_ws() {
        use crate::attestation::{android::AndroidVerifier, service::AttestationService};
        use crate::integration::{NativeAuthenticator, WebRegistryAdapter};
        use crate::ops::{
            abuse::{AbuseGuard, Policy},
            metrics::Metrics,
            shutdown::Drain,
            tls::StaticCertificateResolver,
        };
        use crate::server::{serve_tcp, ServeOptions};
        use crate::state::{
            registry::{ClientRegistry, EnrollmentPolicy},
            usage::Store,
        };
        use crate::transport::{
            http2::{Http2Config, Http2Handler},
            session::{
                Lease, LeaseAllocator, LeaseError, LeaseRequest, NoopCleanup, NoopMetrics,
                NoopUsage, PacketQueue, PacketRouter, QueueConfig, RouteError, RouteRequest,
                RouteSession, Services,
            },
        };
        use bytes::Bytes;
        use futures_util::future::BoxFuture;
        use std::time::Duration;
        use tokio_rustls::TlsAcceptor;
        use tokio_util::{sync::CancellationToken, task::TaskTracker};

        struct SimpleLeases;
        impl LeaseAllocator for SimpleLeases {
            fn acquire(
                &self,
                _request: LeaseRequest,
            ) -> BoxFuture<'static, Result<Lease, LeaseError>> {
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
        struct NoopRouter {
            downlink: Arc<PacketQueue>,
        }
        impl PacketRouter for NoopRouter {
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
                _packet: Bytes,
            ) -> BoxFuture<'static, Result<(), RouteError>> {
                Box::pin(async { Ok(()) })
            }
            fn inject_validated(
                &self,
                _cancellation: CancellationToken,
                _packet: Bytes,
            ) -> BoxFuture<'static, Result<(), RouteError>> {
                Box::pin(async { Ok(()) })
            }
        }

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = tempfile::tempdir_in(".").unwrap();
        // Certificate SAN is ONLY `localhost`, NOT `decoy.example.com`.
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
        let resolver = StaticCertificateResolver::open_with_sni(
            &cert_path,
            &key_path,
            vec!["decoy.example.com".into()],
        )
        .unwrap();
        let tls_acceptor = TlsAcceptor::from(Arc::new(
            resolver.server_config(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
        ));

        let client_token = "sni-test-client-token-0123456789";
        let registry = Arc::new(
            ClientRegistry::open(dir.path().join("clients.json"), client_token)
                .await
                .unwrap(),
        );
        let clients = registry.list();
        registry
            .set_enrollment(&clients[0].id, EnrollmentPolicy::Open, None)
            .await
            .unwrap();

        let metrics = Arc::new(Metrics::default());
        let abuse = Arc::new(AbuseGuard::new(
            [Policy {
                burst: 50,
                refill_interval: Duration::from_secs(1),
            }; 4],
            256,
            Duration::from_secs(60),
            metrics.clone(),
        ));
        let usage = Arc::new(Store::in_memory());
        let downlink = PacketQueue::new(QueueConfig::HTTP2, 0, Arc::new(NoopMetrics));
        let services = Arc::new(Services {
            shutdown: CancellationToken::new(),
            authenticator: NativeAuthenticator::with_usage(
                registry.clone(),
                abuse,
                usage.clone(),
                None,
            ),
            leases: Arc::new(SimpleLeases),
            router: Arc::new(NoopRouter { downlink }),
            usage: Arc::new(NoopUsage),
            metrics,
            capacity: Default::default(),
            routing: Default::default(),
        });
        let transport = Arc::new(
            Http2Handler::new(
                services,
                Http2Config {
                    mtu: 1380,
                    dns: None,
                    keepalive_interval: Duration::from_secs(30),
                    response_queue_chunks: 8,
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let web_reg = WebRegistryAdapter::new(registry.clone(), usage);
        let portal =
            Arc::new(Portal::new(web_reg, "admin-secret-token-012345", "", false).unwrap());
        let landing = Arc::new(LandingSite::new(true));
        let attestation = Arc::new(AttestationService::new(
            registry.clone(),
            Arc::new(AndroidVerifier::new()),
        ));
        let drain = Drain::new();
        let public_handler: Arc<dyn Handler> = Arc::new(
            PublicHttpHandler::new(
                None,
                portal,
                landing,
                transport,
                false,
                drain.cancellation(),
            )
            .with_attestation(attestation),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connections = TaskTracker::new();
        let server_drain = drain.clone();
        let server_task = tokio::spawn(async move {
            serve_tcp(
                listener,
                Some(tls_acceptor),
                public_handler,
                ServeOptions {
                    admission: None,
                    drain: server_drain,
                    connections,
                    initial_timeout: Duration::from_secs(5),
                    idle_timeout: Duration::from_secs(30),
                },
            )
            .await
        });

        let tls_client = porta_client::tls::config(Some(&cert_path), None, false).unwrap();
        let signing_key = p256::ecdsa::SigningKey::from_bytes((&[7_u8; 32]).into()).unwrap();
        let identity = Arc::new(
            porta_client::identity::Identity::from_signing_key(signing_key, "sni-test").unwrap(),
        );
        let mk_config = |transport: porta_client::tunnel::Transport, tls_sni: Option<String>| {
            let proof_id = identity.clone();
            let token_owned = client_token.to_owned();
            porta_client::tunnel::ClientConfig {
                url: format!("https://localhost:{}", addr.port()),
                token: client_token.to_owned(),
                transport,
                tls: tls_client.clone(),
                tls_sni,
                ws_path: None,
                doh_urls: Vec::new(),
                timeout: Duration::from_secs(3),
                dial_address: Some(addr),
                proof: Arc::new(move |method: &str, path: &str| {
                    proof_id
                        .proof(&token_owned, method, path)
                        .map_err(porta_client::tunnel::ClientError::permanent)
                }),
                socket_protector: None,
                cancellation: CancellationToken::new(),
                browser: porta_client::fingerprint::Browser::Chrome,
                evasion: Default::default(),
                ech_config: None,
            }
        };

        // 1. Default SNI (`localhost`) is rejected by server's `--tls-sni decoy.example.com` gate.
        assert!(porta_client::tunnel::connect(mk_config(
            porta_client::tunnel::Transport::Http2,
            None,
        ))
        .await
        .is_err());

        // 2. Decoy SNI (`decoy.example.com`) passes server SNI gate AND verifies `localhost` X.509 SAN!
        for tr in [
            porta_client::tunnel::Transport::Http2,
            porta_client::tunnel::Transport::WebSocket,
        ] {
            let conn =
                porta_client::tunnel::connect(mk_config(tr, Some("decoy.example.com".into())))
                    .await
                    .unwrap();
            assert_eq!(conn.transport, tr);
            conn.close().await;
        }

        // 3. Latency probe with decoy SNI also succeeds against `localhost` cert.
        let url = reqwest::Url::parse(&format!("https://localhost:{}", addr.port())).unwrap();
        let rtt = porta_client::tunnel::measure_with_sni(
            &url,
            addr,
            &tls_client,
            Some("decoy.example.com"),
            porta_client::fingerprint::Browser::Chrome,
            None,
            Duration::from_secs(2),
            &CancellationToken::new(),
        )
        .await;
        assert!(rtt.is_some());

        drain.stop();
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
        registry.close().await.unwrap();
    }

    #[tokio::test]
    async fn camouflage_mode_cloaks_all_active_probing_vectors_while_allowing_authorized_traffic() {
        use crate::attestation::{android::AndroidVerifier, service::AttestationService};
        use crate::integration::{NativeAuthenticator, WebRegistryAdapter};
        use crate::ops::{
            abuse::{AbuseGuard, Policy},
            federation::FederationHub,
            metrics::Metrics,
            shutdown::Drain,
            tls::StaticCertificateResolver,
        };
        use crate::server::{serve_tcp, ServeOptions};
        use crate::state::{
            registry::{ClientRegistry, EnrollmentPolicy},
            usage::Store,
        };
        use crate::transport::{
            http2::{Http2Config, Http2Handler},
            session::{
                Lease, LeaseAllocator, LeaseError, LeaseRequest, NoopCleanup, NoopMetrics,
                NoopUsage, PacketQueue, PacketRouter, QueueConfig, RouteError, RouteRequest,
                RouteSession, Services,
            },
        };
        use crate::web::landing::CamouflageProxy;
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::TlsAcceptor;
        use tokio_util::{sync::CancellationToken, task::TaskTracker};

        struct SimpleLeases;
        impl LeaseAllocator for SimpleLeases {
            fn acquire(
                &self,
                _request: LeaseRequest,
            ) -> BoxFuture<'static, Result<Lease, LeaseError>> {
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

        struct NoopRouter {
            downlink: Arc<PacketQueue>,
        }
        impl PacketRouter for NoopRouter {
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
                _packet: Bytes,
            ) -> BoxFuture<'static, Result<(), RouteError>> {
                Box::pin(async { Ok(()) })
            }
            fn inject_validated(
                &self,
                _cancellation: CancellationToken,
                _packet: Bytes,
            ) -> BoxFuture<'static, Result<(), RouteError>> {
                Box::pin(async { Ok(()) })
            }
        }

        // Start a live decoy origin that answers GETs with realistic decoy text.
        let decoy_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let decoy_addr = decoy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = decoy_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 2048];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let method = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().next())
                        .unwrap_or_default();
                    let body = format!("decoy-upstream:{method} ");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let dir = tempfile::tempdir_in(".").unwrap();
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_path = dir.path().join("cert.pem");
        let key_path = dir.path().join("key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
        let resolver = StaticCertificateResolver::open(&cert_path, &key_path).unwrap();
        let tls_acceptor = TlsAcceptor::from(Arc::new(
            resolver.server_config(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
        ));

        let client_token = "camo-client-token-0123456789";
        let fed_token = "camo-federation-secret-token-012345";
        let registry = Arc::new(
            ClientRegistry::open(dir.path().join("clients.json"), client_token)
                .await
                .unwrap(),
        );
        let clients = registry.list();
        registry
            .set_enrollment(&clients[0].id, EnrollmentPolicy::Open, None)
            .await
            .unwrap();

        let metrics = Arc::new(Metrics::default());
        let abuse = Arc::new(AbuseGuard::new(
            [Policy {
                burst: 50,
                refill_interval: Duration::from_secs(1),
            }; 4],
            256,
            Duration::from_secs(60),
            metrics.clone(),
        ));
        let usage = Arc::new(Store::in_memory());
        let downlink = PacketQueue::new(QueueConfig::HTTP2, 0, Arc::new(NoopMetrics));
        let services = Arc::new(Services {
            shutdown: CancellationToken::new(),
            authenticator: NativeAuthenticator::with_usage(
                registry.clone(),
                abuse.clone(),
                usage.clone(),
                None,
            ),
            leases: Arc::new(SimpleLeases),
            router: Arc::new(NoopRouter { downlink }),
            usage: Arc::new(NoopUsage),
            metrics: metrics.clone(),
            capacity: Default::default(),
            routing: Default::default(),
        });
        let transport = Arc::new(
            Http2Handler::new(
                services,
                Http2Config {
                    mtu: 1380,
                    dns: None,
                    keepalive_interval: Duration::from_secs(30),
                    response_queue_chunks: 8,
                    camouflage_stealth: true,
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let web_reg = WebRegistryAdapter::new(registry.clone(), usage);
        let mut portal_inner = Portal::new(web_reg, "admin-secret-0123456789", "", false).unwrap();
        portal_inner.set_abuse_guard(Some(abuse));
        portal_inner.set_camouflage(true);
        portal_inner.set_public_portal_disabled(true);
        portal_inner.set_federation_hub(Some(Arc::new(FederationHub::new(
            zeroize::Zeroizing::new(fed_token.to_owned()),
            registry.clone(),
        ))));
        let portal = Arc::new(portal_inner);
        let landing = Arc::new(
            LandingSite::new(true)
                .with_camouflage(Some(
                    CamouflageProxy::new(format!("http://{decoy_addr}")).unwrap(),
                ))
                .with_public_portal_disabled(true),
        );
        let attestation = Arc::new(
            AttestationService::new(registry.clone(), Arc::new(AndroidVerifier::new()))
                .with_camouflage(true),
        );
        let drain = Drain::new();
        let public_handler: Arc<dyn Handler> = Arc::new(
            PublicHttpHandler::new(
                None,
                portal,
                landing,
                transport,
                false,
                drain.cancellation(),
            )
            .with_attestation(attestation),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_drain = drain.clone();
        let server_task = tokio::spawn(async move {
            serve_tcp(
                listener,
                Some(tls_acceptor),
                public_handler,
                ServeOptions {
                    admission: None,
                    drain: server_drain,
                    connections: TaskTracker::new(),
                    initial_timeout: Duration::from_secs(5),
                    idle_timeout: Duration::from_secs(30),
                },
            )
            .await
        });

        let tls_client = porta_client::tls::config(Some(&cert_path), None, false).unwrap();
        let raw_probe = |raw_req: String| {
            let tls_cfg = tls_client.clone();
            async move {
                let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
                let connector = tokio_rustls::TlsConnector::from(tls_cfg);
                let mut tls = connector
                    .connect("localhost".try_into().unwrap(), tcp)
                    .await
                    .unwrap();
                tls.write_all(raw_req.as_bytes()).await.unwrap();
                let mut raw = Vec::new();
                let mut chunk = [0_u8; 4096];
                loop {
                    let n = tokio::time::timeout(Duration::from_secs(2), tls.read(&mut chunk))
                        .await
                        .unwrap()
                        .unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                    if let Some(hdr_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        let body_start = hdr_end + 4;
                        let hdr_str = String::from_utf8_lossy(&raw[..hdr_end]);
                        let content_len = hdr_str
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if raw.len() >= body_start + content_len {
                            break;
                        }
                    }
                }
                String::from_utf8_lossy(&raw).into_owned()
            }
        };

        let assert_zero_porta_leak = |label: &str, response: &str| {
            let lower = response.to_ascii_lowercase();
            for forbidden in [
                "porta",
                "masque",
                "connect-ip",
                "capsule-protocol",
                "www-authenticate",
                "invalid federation token",
                "device proof",
            ] {
                assert!(
                    !lower.contains(forbidden),
                    "{label} leaked `{forbidden}` in response:\n{response}"
                );
            }
        };

        // 1. Unauthenticated and bogus-Bearer GET probes across all internal and portal endpoints see the live decoy upstream!
        for probe_req in [
            "GET /v1/tunnel HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
            "GET /v1/devices/attest HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                .to_owned(),
            "GET /v1/devices/attest HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer bogus-probe-token\r\nConnection: close\r\n\r\n"
                .to_owned(),
            "GET /join HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
            "GET /access HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
            "GET /admin/sign-in HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
            "GET /assets/porta-mark.svg HTTP/1.1\r\nHost: localhost\r\nCookie: porta_session=forged\r\nReferer: https://localhost/admin\r\nConnection: close\r\n\r\n".to_owned(),
            "GET /federation/v1/registry HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                .to_owned(),
            "GET /federation/v1/registry HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong-guessed-token\r\nConnection: close\r\n\r\n".to_owned(),
            "GET /v1/ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nX-Porta-Version: 1\r\n\r\n".to_owned(),
            "GET /v1/ws HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer bogus-probe-token\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n".to_owned(),
        ] {
            let resp = raw_probe(probe_req.clone()).await;
            assert_zero_porta_leak(&probe_req, &resp);
            assert!(
                resp.contains("decoy-upstream:GET "),
                "expected decoy body for:\n{probe_req}\ngot:\n{resp}"
            );
        }

        // 2. Unauthenticated AND bogus-Bearer POST / PUT / DELETE / WS-upgrade probes also see the live decoy upstream
        //    with zero differential against non-Porta paths, while HTTP CONNECT proxy probes return generic 404.
        for (expected_method, probe_req) in [
            (
                "POST",
                "POST /v1/tunnel HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
            ),
            (
                "POST",
                "POST /v1/tunnel HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer bogus-probe-token\r\nX-Porta-Version: 2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
            ),
            (
                "POST",
                "POST /v1/devices/attest HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_owned(),
            ),
            (
                "POST",
                "POST /v1/devices/attest HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer bogus-probe-token\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_owned(),
            ),
            (
                "PUT",
                "PUT /v1/tunnel HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned(),
            ),
            (
                "DELETE",
                "DELETE /v1/devices/attest HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
            ),
            (
                "GET",
                "GET /v1/ws HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer bogus-probe-token\r\nX-Porta-Version: 2\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n".to_owned(),
            ),
        ] {
            let resp = raw_probe(probe_req.clone()).await;
            assert_zero_porta_leak(&probe_req, &resp);
            assert!(
                resp.contains(&format!("decoy-upstream:{expected_method} ")),
                "expected decoy {expected_method} body for:\n{probe_req}\ngot:\n{resp}"
            );
        }
        for connect_probe in [
            "CONNECT /.well-known/masque/ip/%2A/%2A/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_owned(),
            "CONNECT /.well-known/masque/ip/%2A/%2A/ HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer bogus-probe-token\r\nConnection: close\r\n\r\n".to_owned(),
        ] {
            let resp = raw_probe(connect_probe.clone()).await;
            assert_zero_porta_leak(&connect_probe, &resp);
            assert!(resp.starts_with("HTTP/1.1 404 "), "{resp}");
        }

        // 3. TLS ALPN h2 unauthenticated and bogus-Bearer POST /v1/tunnel (with and without X-Porta-Version)
        //    also receive the live decoy upstream response without X-Porta-Version / WWW-Authenticate.
        let h2_probe = reqwest::Client::builder()
            .add_root_certificate(
                reqwest::Certificate::from_pem(cert.cert.pem().as_bytes()).unwrap(),
            )
            .build()
            .unwrap();
        for (bearer, with_version) in [
            (None, false),
            (Some("Bearer bogus-h2-probe-token"), false),
            (Some("Bearer bogus-h2-probe-token"), true),
        ] {
            let mut req = h2_probe.post(format!("https://localhost:{}/v1/tunnel", addr.port()));
            if let Some(auth) = bearer {
                req = req.header("authorization", auth);
            }
            if with_version {
                req = req
                    .header(
                        porta_wire::frame::HEADER_VERSION,
                        crate::transport::session::PROTOCOL_VERSION,
                    )
                    .header(
                        reqwest::header::CONTENT_TYPE,
                        porta_wire::frame::CONTENT_TYPE,
                    );
            }
            let h2_resp = req.send().await.unwrap();
            assert!(!h2_resp.headers().contains_key("www-authenticate"));
            assert!(!h2_resp.headers().contains_key("x-porta-version"));
            let h2_body = h2_resp.text().await.unwrap();
            assert!(h2_body.contains("decoy-upstream:POST "), "{h2_body}");
        }

        // 4. Legitimate replica with valid federation token STILL syncs `/federation/v1/registry`!
        let fed_ok = h2_probe
            .get(format!(
                "https://localhost:{}/federation/v1/registry",
                addr.port()
            ))
            .bearer_auth(fed_token)
            .send()
            .await
            .unwrap();
        assert_eq!(fed_ok.status(), reqwest::StatusCode::OK);

        // 5. Legitimate client with valid token STILL connects tunnel!
        let signing_key = p256::ecdsa::SigningKey::from_bytes((&[9_u8; 32]).into()).unwrap();
        let identity = Arc::new(
            porta_client::identity::Identity::from_signing_key(signing_key, "camo-ok").unwrap(),
        );
        let proof_id = identity.clone();
        let token_owned = client_token.to_owned();
        let conn = porta_client::tunnel::connect(porta_client::tunnel::ClientConfig {
            url: format!("https://localhost:{}", addr.port()),
            token: client_token.to_owned(),
            transport: porta_client::tunnel::Transport::Http2,
            tls: tls_client,
            tls_sni: None,
            ws_path: None,
            doh_urls: Vec::new(),
            timeout: Duration::from_secs(5),
            dial_address: Some(addr),
            proof: Arc::new(move |method: &str, path: &str| {
                proof_id
                    .proof(&token_owned, method, path)
                    .map_err(porta_client::tunnel::ClientError::permanent)
            }),
            socket_protector: None,
            cancellation: CancellationToken::new(),
            browser: porta_client::fingerprint::Browser::Chrome,
            evasion: Default::default(),
            ech_config: None,
        })
        .await
        .unwrap();
        conn.close().await;

        drain.stop();
        let _ = tokio::time::timeout(Duration::from_secs(2), server_task).await;
        registry.close().await.unwrap();
    }
}
