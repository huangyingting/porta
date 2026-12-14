//! Optional local HTTP `CONNECT` and SOCKS5 (RFC 1928) proxy listener.
//!
//! Exposed on loopback by default (e.g. `127.0.0.1:1080`) for CLI/developer
//! tools, or on a LAN interface (e.g. `0.0.0.0:1080`) when explicitly
//! configured for LAN sharing (consoles, Apple TV, etc.). Outbound sockets
//! automatically traverse the active Porta VPN tunnel once connected.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

const MAX_CONCURRENT_CONNS: usize = 256;
const MAX_HTTP_HEADER_BYTES: usize = 8 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

/// Parses a local proxy bind specification: `IP:PORT`, `[IPv6]:PORT`, or a bare
/// non-zero `PORT` (which binds `127.0.0.1:PORT` for loopback-only safety).
pub fn parse_bind_addr(raw: &str) -> Result<SocketAddr, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("local proxy address is empty".to_owned());
    }
    if let Ok(port) = trimmed.parse::<u16>() {
        if port == 0 {
            return Err("local proxy port must be between 1 and 65535".to_owned());
        }
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    let addr = trimmed.parse::<SocketAddr>().map_err(|_| {
        format!("invalid local proxy address {trimmed:?}; expected 127.0.0.1:1080, 0.0.0.0:1080, or a port number")
    })?;
    if addr.port() == 0 {
        return Err("local proxy port must be between 1 and 65535".to_owned());
    }
    Ok(addr)
}

/// Returns `true` when `ip` points at the host itself or a non-global
/// link/multicast/unspecified target that must never be reached through the
/// proxy (including IPv4-mapped IPv6 aliases like `::ffff:127.0.0.1`).
pub fn is_forbidden_proxy_target(ip: IpAddr) -> bool {
    let canonical = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        other => other,
    };
    match canonical {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
        }
    }
}

/// Running local HTTP/SOCKS5 proxy instance; cancels its listener and all
/// active client tasks on drop or explicit [`LocalProxy::shutdown`].
pub struct LocalProxy {
    local_addr: SocketAddr,
    cancel: CancellationToken,
    tasks: TaskTracker,
    task: Option<JoinHandle<()>>,
}

impl LocalProxy {
    pub async fn start(
        bind_addr: SocketAddr,
        tunnel_active: Arc<AtomicBool>,
        parent: CancellationToken,
    ) -> io::Result<Self> {
        Self::start_inner(bind_addr, tunnel_active, parent, false).await
    }

    async fn start_inner(
        bind_addr: SocketAddr,
        tunnel_active: Arc<AtomicBool>,
        parent: CancellationToken,
        allow_loopback_targets: bool,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let cancel = parent.child_token();
        let loop_cancel = cancel.clone();
        let tasks = TaskTracker::new();
        let loop_tasks = tasks.clone();
        let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));

        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = loop_cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let (stream, _peer) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => continue,
                };
                let Ok(permit) = Arc::clone(&semaphore).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let conn_cancel = loop_cancel.child_token();
                let active = Arc::clone(&tunnel_active);
                loop_tasks.spawn(async move {
                    let _permit = permit;
                    let _ = tokio::select! {
                        biased;
                        _ = conn_cancel.cancelled() => Ok(()),
                        res = handle_client(stream, active, conn_cancel.clone(), allow_loopback_targets) => res,
                    };
                });
            }
        });

        Ok(Self {
            local_addr,
            cancel,
            tasks,
            task: Some(task),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn shutdown(mut self) {
        self.cancel.cancel();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        self.tasks.close();
        let _ = tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, self.tasks.wait()).await;
    }
}

impl Drop for LocalProxy {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.tasks.close();
    }
}

async fn handle_client(
    mut client: TcpStream,
    tunnel_active: Arc<AtomicBool>,
    cancel: CancellationToken,
    allow_loopback_targets: bool,
) -> io::Result<()> {
    let _ = client.set_nodelay(true);
    let mut first = [0_u8; 1];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut first))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "proxy handshake timed out"))??;

    if first[0] == 0x05 {
        handle_socks5(client, tunnel_active, cancel, allow_loopback_targets).await
    } else {
        handle_http_connect(
            client,
            first[0],
            tunnel_active,
            cancel,
            allow_loopback_targets,
        )
        .await
    }
}

enum DialError {
    TunnelInactive,
    ForbiddenTarget,
    ConnectFailed,
}

async fn dial_validated_target(
    target: &str,
    tunnel_active: &AtomicBool,
    allow_loopback_targets: bool,
) -> Result<TcpStream, DialError> {
    if !tunnel_active.load(Ordering::Acquire) {
        return Err(DialError::TunnelInactive);
    }
    let resolved: Vec<SocketAddr> =
        match tokio::time::timeout(DIAL_TIMEOUT, tokio::net::lookup_host(target)).await {
            Ok(Ok(iter)) => iter.collect(),
            _ => return Err(DialError::ConnectFailed),
        };
    if resolved.is_empty() {
        return Err(DialError::ConnectFailed);
    }
    let mut allowed = Vec::with_capacity(resolved.len());
    for addr in resolved {
        if addr.port() == 0 {
            continue;
        }
        if !allow_loopback_targets && is_forbidden_proxy_target(addr.ip()) {
            return Err(DialError::ForbiddenTarget);
        }
        allowed.push(addr);
    }
    if allowed.is_empty() {
        return Err(DialError::ForbiddenTarget);
    }
    for addr in allowed {
        if !tunnel_active.load(Ordering::Acquire) {
            return Err(DialError::TunnelInactive);
        }
        if let Ok(Ok(stream)) = tokio::time::timeout(DIAL_TIMEOUT, TcpStream::connect(addr)).await {
            let _ = stream.set_nodelay(true);
            return Ok(stream);
        }
    }
    Err(DialError::ConnectFailed)
}

async fn finish_error_reply(client: &mut TcpStream, reply: &[u8]) {
    let _ = client.write_all(reply).await;
    let _ = client.flush().await;
    let _ = client.shutdown().await;
    // Drain any unread request bytes briefly so Windows Winsock closes with a
    // clean FIN instead of sending a TCP RST that discards the error reply.
    let mut discard = [0_u8; 512];
    let _ = tokio::time::timeout(Duration::from_millis(100), async {
        while matches!(client.read(&mut discard).await, Ok(n) if n > 0) {}
    })
    .await;
}

async fn handle_socks5(
    mut client: TcpStream,
    tunnel_active: Arc<AtomicBool>,
    cancel: CancellationToken,
    allow_loopback_targets: bool,
) -> io::Result<()> {
    let mut nmethods_buf = [0_u8; 1];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut nmethods_buf))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 methods timeout"))??;
    let nmethods = usize::from(nmethods_buf[0]);
    let mut methods = vec![0_u8; nmethods];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut methods))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 methods timeout"))??;
    if !methods.contains(&0x00) {
        finish_error_reply(&mut client, &[0x05, 0xFF]).await;
        return Ok(());
    }
    client.write_all(&[0x05, 0x00]).await?;

    let mut hdr = [0_u8; 4];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut hdr))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 request timeout"))??;
    if hdr[0] != 0x05 {
        return Ok(());
    }
    if hdr[1] != 0x01 {
        finish_error_reply(&mut client, &[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
        return Ok(());
    }

    let target: String = match hdr[3] {
        0x01 => {
            let mut buf = [0_u8; 6];
            tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut buf))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 ipv4 timeout"))??;
            let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
            let port = u16::from_be_bytes([buf[4], buf[5]]);
            if port == 0 {
                finish_error_reply(&mut client, &[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                return Ok(());
            }
            SocketAddr::new(IpAddr::V4(ip), port).to_string()
        }
        0x03 => {
            let mut len_buf = [0_u8; 1];
            tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut len_buf))
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "socks5 host len timeout")
                })??;
            let len = usize::from(len_buf[0]);
            if len == 0 {
                finish_error_reply(&mut client, &[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                return Ok(());
            }
            let mut buf = vec![0_u8; len + 2];
            tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut buf))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 host timeout"))??;
            let host = match std::str::from_utf8(&buf[..len]) {
                Ok(h) if !h.is_empty() && !h.chars().any(char::is_control) => h,
                _ => {
                    finish_error_reply(&mut client, &[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return Ok(());
                }
            };
            let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
            if port == 0 {
                finish_error_reply(&mut client, &[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                return Ok(());
            }
            format!("{host}:{port}")
        }
        0x04 => {
            let mut buf = [0_u8; 18];
            tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut buf))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "socks5 ipv6 timeout"))??;
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&buf[..16]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[16], buf[17]]);
            if port == 0 {
                finish_error_reply(&mut client, &[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                return Ok(());
            }
            SocketAddr::new(IpAddr::V6(ip), port).to_string()
        }
        _ => {
            finish_error_reply(&mut client, &[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            return Ok(());
        }
    };

    let upstream =
        match dial_validated_target(&target, &tunnel_active, allow_loopback_targets).await {
            Ok(stream) => stream,
            Err(DialError::TunnelInactive | DialError::ForbiddenTarget) => {
                finish_error_reply(&mut client, &[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                return Ok(());
            }
            Err(DialError::ConnectFailed) => {
                finish_error_reply(&mut client, &[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                return Ok(());
            }
        };
    if cancel.is_cancelled() || !tunnel_active.load(Ordering::Acquire) {
        return Ok(());
    }
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    relay_bidirectional(client, upstream, cancel).await
}

async fn handle_http_connect(
    mut client: TcpStream,
    first_byte: u8,
    tunnel_active: Arc<AtomicBool>,
    cancel: CancellationToken,
    allow_loopback_targets: bool,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(512);
    buf.push(first_byte);
    let mut chunk = [0_u8; 512];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            finish_error_reply(
                &mut client,
                b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\n\r\n",
            )
            .await;
            return Ok(());
        }
        let n = tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read(&mut chunk))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "http connect header timeout")
            })??;
        if n == 0 {
            return Ok(());
        }
        let take = n.min(MAX_HTTP_HEADER_BYTES.saturating_sub(buf.len()));
        buf.extend_from_slice(&chunk[..take]);
    };

    let header_text = match std::str::from_utf8(&buf[..header_end]) {
        Ok(text) => text,
        Err(_) => {
            finish_error_reply(
                &mut client,
                b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n",
            )
            .await;
            return Ok(());
        }
    };
    let request_line = header_text.lines().next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let authority = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    if method != "CONNECT" {
        finish_error_reply(
            &mut client,
            b"HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nConnection: close\r\n\r\n",
        )
        .await;
        return Ok(());
    }
    if !(version == "HTTP/1.1" || version == "HTTP/1.0") || !valid_connect_authority(authority) {
        finish_error_reply(
            &mut client,
            b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n",
        )
        .await;
        return Ok(());
    }

    let mut upstream =
        match dial_validated_target(authority, &tunnel_active, allow_loopback_targets).await {
            Ok(stream) => stream,
            Err(DialError::TunnelInactive) => {
                finish_error_reply(
                    &mut client,
                    b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n",
                )
                .await;
                return Ok(());
            }
            Err(DialError::ForbiddenTarget) => {
                finish_error_reply(
                    &mut client,
                    b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n",
                )
                .await;
                return Ok(());
            }
            Err(DialError::ConnectFailed) => {
                finish_error_reply(
                    &mut client,
                    b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n",
                )
                .await;
                return Ok(());
            }
        };
    if cancel.is_cancelled() || !tunnel_active.load(Ordering::Acquire) {
        return Ok(());
    }
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    if buf.len() > header_end {
        upstream.write_all(&buf[header_end..]).await?;
    }
    relay_bidirectional(client, upstream, cancel).await
}

fn valid_connect_authority(authority: &str) -> bool {
    if authority.is_empty()
        || authority.len() > 260
        || authority
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let Some((host, port_str)) = authority.rsplit_once(':') else {
        return false;
    };
    let Ok(port) = port_str.parse::<u16>() else {
        return false;
    };
    if port == 0 || host.is_empty() {
        return false;
    }
    if host.starts_with('[') && host.ends_with(']') {
        host[1..host.len() - 1].parse::<Ipv6Addr>().is_ok()
    } else {
        !host.contains('[') && !host.contains(']')
    }
}

async fn relay_bidirectional(
    mut client: TcpStream,
    mut upstream: TcpStream,
    cancel: CancellationToken,
) -> io::Result<()> {
    tokio::select! {
        _ = cancel.cancelled() => Ok(()),
        res = tokio::io::copy_bidirectional(&mut client, &mut upstream) => res.map(|_| ()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn spawn_echo_server() -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 1024];
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        addr
    }

    #[test]
    fn parse_bind_addr_validates_port_and_host() {
        assert_eq!(
            parse_bind_addr("1080").unwrap(),
            SocketAddr::from(([127, 0, 0, 1], 1080))
        );
        assert_eq!(
            parse_bind_addr("0.0.0.0:1080").unwrap(),
            SocketAddr::from(([0, 0, 0, 0], 1080))
        );
        assert!(parse_bind_addr("0").is_err());
        assert!(parse_bind_addr("127.0.0.1:0").is_err());
        assert!(parse_bind_addr("not-an-addr").is_err());

        assert!(is_forbidden_proxy_target("127.0.0.1".parse().unwrap()));
        assert!(is_forbidden_proxy_target(
            "169.254.169.254".parse().unwrap()
        ));
        assert!(is_forbidden_proxy_target("::1".parse().unwrap()));
        assert!(is_forbidden_proxy_target(
            "::ffff:127.0.0.1".parse().unwrap()
        ));
        assert!(is_forbidden_proxy_target("fe80::1".parse().unwrap()));
        assert!(!is_forbidden_proxy_target("1.1.1.1".parse().unwrap()));
    }

    #[tokio::test]
    async fn refuses_traffic_when_tunnel_inactive_and_blocks_host_local_ssrf() {
        let echo = spawn_echo_server().await;
        let active = Arc::new(AtomicBool::new(false));
        let cancel = CancellationToken::new();
        let proxy = LocalProxy::start(
            SocketAddr::from(([127, 0, 0, 1], 0)),
            Arc::clone(&active),
            cancel,
        )
        .await
        .unwrap();
        let proxy_addr = proxy.local_addr();

        let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
        c1.write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut resp = [0_u8; 64];
        let n = c1.read(&mut resp).await.unwrap();
        assert!(std::str::from_utf8(&resp[..n])
            .unwrap()
            .starts_with("HTTP/1.1 503"));
        drop(c1);

        active.store(true, Ordering::Release);
        let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
        c2.write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let n = c2.read(&mut resp).await.unwrap();
        assert!(std::str::from_utf8(&resp[..n])
            .unwrap()
            .starts_with("HTTP/1.1 403"));
        drop(c2);

        let mut c3 = TcpStream::connect(proxy_addr).await.unwrap();
        c3.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greeting = [0_u8; 2];
        c3.read_exact(&mut greeting).await.unwrap();
        let port_bytes = echo.port().to_be_bytes();
        c3.write_all(&[
            0x05,
            0x01,
            0x00,
            0x01,
            127,
            0,
            0,
            1,
            port_bytes[0],
            port_bytes[1],
        ])
        .await
        .unwrap();
        let mut reply = [0_u8; 10];
        c3.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x02);
        drop(c3);

        let _stalled = TcpStream::connect(proxy_addr).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), proxy.shutdown())
            .await
            .expect("shutdown cancels pending handshakes promptly");
    }

    #[tokio::test]
    async fn http_connect_and_socks5_tunnel_bidirectionally_and_reject_bad_requests() {
        let echo = spawn_echo_server().await;
        let active = Arc::new(AtomicBool::new(true));
        let cancel = CancellationToken::new();
        let proxy =
            LocalProxy::start_inner(SocketAddr::from(([127, 0, 0, 1], 0)), active, cancel, true)
                .await
                .unwrap();
        let proxy_addr = proxy.local_addr();

        // 1. HTTP CONNECT round-trip.
        let mut http_client = TcpStream::connect(proxy_addr).await.unwrap();
        http_client
            .write_all(format!("CONNECT {echo} HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut resp = [0_u8; 64];
        let n = http_client.read(&mut resp).await.unwrap();
        assert!(
            std::str::from_utf8(&resp[..n])
                .unwrap()
                .starts_with("HTTP/1.1 200"),
            "unexpected HTTP response: {:?}",
            &resp[..n]
        );
        http_client.write_all(b"hello-http-connect").await.unwrap();
        let mut echoed = [0_u8; 18];
        http_client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"hello-http-connect");
        drop(http_client);

        // 2. HTTP non-CONNECT method returns 405.
        let mut bad_http = TcpStream::connect(proxy_addr).await.unwrap();
        bad_http
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        let n = bad_http.read(&mut resp).await.unwrap();
        assert!(std::str::from_utf8(&resp[..n])
            .unwrap()
            .starts_with("HTTP/1.1 405"));
        drop(bad_http);

        // 3. SOCKS5 IPv4 CONNECT round-trip.
        let mut socks = TcpStream::connect(proxy_addr).await.unwrap();
        socks.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut greeting = [0_u8; 2];
        socks.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [0x05, 0x00]);

        let port_bytes = echo.port().to_be_bytes();
        socks
            .write_all(&[
                0x05,
                0x01,
                0x00,
                0x01,
                127,
                0,
                0,
                1,
                port_bytes[0],
                port_bytes[1],
            ])
            .await
            .unwrap();
        let mut reply = [0_u8; 10];
        socks.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[0..2], [0x05, 0x00]);
        socks.write_all(b"hello-socks5").await.unwrap();
        let mut s_echoed = [0_u8; 12];
        socks.read_exact(&mut s_echoed).await.unwrap();
        assert_eq!(&s_echoed, b"hello-socks5");
        drop(socks);

        // 4. SOCKS5 unsupported command returns 0x07.
        let mut bad_socks = TcpStream::connect(proxy_addr).await.unwrap();
        bad_socks.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        bad_socks.read_exact(&mut greeting).await.unwrap();
        bad_socks
            .write_all(&[0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        bad_socks.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 0x07);
        drop(bad_socks);

        proxy.shutdown().await;
    }
}
