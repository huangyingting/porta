use std::future::poll_fn;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use porta_client::tunnel::{self, ClientConfig, ProofProvider, Transport, TUNNEL_PATH};
use porta_wire::device_auth::Proof;
use porta_wire::evasion::{
    EvasionConfig, QuicEvasionMode, TlsEchMode, TlsFragmentMode, TlsSniMode,
};
use porta_wire::{frame, masque};
use quinn::crypto::rustls::QuicServerConfig;
use rcgen::{generate_simple_self_signed, CertifiedKey};
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

struct H2TestServer {
    address: SocketAddr,
    certificate: rustls::pki_types::CertificateDer<'static>,
    _lanes: mpsc::Receiver<usize>,
    cancellation: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl H2TestServer {
    async fn start() -> Self {
        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let certificate = cert.der().clone();
        let private_key = PrivatePkcs8KeyDer::from(signing_key.serialize_der());
        let mut server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], private_key.into())
            .unwrap();
        server_config.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (lanes_tx, lanes) = mpsc::channel(32);
        let cancellation = CancellationToken::new();
        let run_cancellation = cancellation.clone();
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    _ = run_cancellation.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        let acceptor = acceptor.clone();
                        let lanes = lanes_tx.clone();
                        connections.spawn(async move {
                            let Ok(stream) = acceptor.accept(stream).await else {
                                return;
                            };
                            serve_h2_connection(stream, lanes).await;
                        });
                    }
                }
            }
            connections.shutdown().await;
        });
        Self {
            address,
            certificate,
            _lanes: lanes,
            cancellation,
            task,
        }
    }

    fn client_config(&self, dial_address: SocketAddr, evasion: EvasionConfig) -> ClientConfig {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.certificate.clone()).unwrap();
        let tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let proof_calls = Arc::new(AtomicUsize::new(0));
        let proof: Arc<dyn ProofProvider> = Arc::new(move |method: &str, path: &str| {
            assert_eq!(method, "POST");
            assert_eq!(path, TUNNEL_PATH);
            let call = proof_calls.fetch_add(1, Ordering::Relaxed);
            Ok(Proof {
                device_id: "d-AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                name: "rust-evasion-test".to_owned(),
                public_key: "AA".to_owned(),
                timestamp: "1800000000".to_owned(),
                nonce: format!("proof-{call}"),
                signature: "AA".to_owned(),
            })
        });
        ClientConfig {
            url: format!("https://localhost:{}", dial_address.port()),
            token: "0123456789abcdef0123456789abcdef".to_owned(),
            transport: Transport::Http2,
            tls: Arc::new(tls),
            tls_sni: None,
            ws_path: None,
            doh_urls: Vec::new(),
            timeout: Duration::from_secs(5),
            dial_address: Some(dial_address),
            proof,
            socket_protector: None,
            cancellation: CancellationToken::new(),
            browser: porta_client::fingerprint::Browser::Chrome,
            evasion,
            ech_config: None,
        }
    }

    async fn close(self) {
        self.cancellation.cancel();
        let _ = timeout(Duration::from_secs(1), self.task).await;
    }
}

async fn serve_h2_connection(stream: TlsStream<TcpStream>, lanes: mpsc::Sender<usize>) {
    let Ok(mut connection) = ::h2::server::handshake(stream).await else {
        return;
    };
    while let Some(accepted) = connection.accept().await {
        let Ok((request, respond)) = accepted else {
            return;
        };
        tokio::spawn(serve_h2_tunnel(request, respond, lanes.clone()));
    }
}

async fn serve_h2_tunnel(
    request: http::Request<::h2::RecvStream>,
    mut respond: ::h2::server::SendResponse<Bytes>,
    lanes: mpsc::Sender<usize>,
) {
    let lane = request
        .headers()
        .get("x-porta-lane")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap();
    let session = request
        .headers()
        .get("x-porta-lane-session")
        .unwrap()
        .clone();
    let response = http::Response::builder()
        .status(http::StatusCode::OK)
        .header(http::header::CONTENT_TYPE, frame::CONTENT_TYPE)
        .header(frame::HEADER_VERSION, frame::VERSION)
        .header("x-porta-address", "10.66.0.2/29")
        .header("x-porta-gateway", "10.66.0.1")
        .header("x-porta-dns", "1.1.1.1")
        .header("x-porta-mtu", "1300")
        .header("x-porta-lane-session", session)
        .header("x-porta-lane", lane)
        .header("x-porta-lanes", 4)
        .body(())
        .unwrap();
    let Ok(mut sender) = respond.send_response(response, false) else {
        return;
    };
    if send_h2_data(&mut sender, Bytes::from_static(&[0, 0]))
        .await
        .is_err()
    {
        return;
    }
    let _ = lanes.send(lane).await;

    let mut receiver = request.into_body();
    let mut framed = BytesMut::new();
    while let Some(data) = receiver.data().await {
        let Ok(data) = data else {
            return;
        };
        let length = data.len();
        framed.extend_from_slice(&data);
        if receiver.flow_control().release_capacity(length).is_err() {
            return;
        }
        while framed.len() >= 2 {
            let size = usize::from(u16::from_be_bytes([framed[0], framed[1]]));
            if framed.len() < size + 2 {
                break;
            }
            framed.advance(2);
            let packet = framed.split_to(size).freeze();
            if packet.is_empty() {
                continue;
            }
            let mut reply = packet.to_vec();
            reply.copy_within(12..16, 16);
            reply[12..16].copy_from_slice(&packet[16..20]);
            let mut response = Vec::with_capacity(reply.len() + 2);
            response.extend_from_slice(&(reply.len() as u16).to_be_bytes());
            response.extend_from_slice(&reply);
            if send_h2_data(&mut sender, Bytes::from(response))
                .await
                .is_err()
            {
                return;
            }
        }
    }
}

async fn send_h2_data(
    sender: &mut ::h2::SendStream<Bytes>,
    mut data: Bytes,
) -> Result<(), ::h2::Error> {
    while data.has_remaining() {
        sender.reserve_capacity(data.remaining());
        let capacity = poll_fn(|cx| sender.poll_capacity(cx))
            .await
            .transpose()?
            .unwrap_or(0);
        if capacity == 0 {
            continue;
        }
        let chunk = data.split_to(capacity.min(data.remaining()));
        sender.send_data(chunk, false)?;
    }
    Ok(())
}

fn ipv4_packet() -> Bytes {
    let mut packet = vec![0u8; 28];
    let len = packet.len() as u16;
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&len.to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&[10, 66, 0, 2]);
    packet[16..20].copy_from_slice(&[1, 1, 1, 1]);
    Bytes::from(packet)
}

/// Checks whether the first TLS record in `buf` contains `needle` intact (simulating a
/// stateless single-record DPI inspector that only parses record 1).
fn first_tls_record_contains(buf: &[u8], needle: &[u8]) -> bool {
    if buf.len() < 5 || buf[0] != 0x16 {
        return false;
    }
    let rec_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    let end = (5 + rec_len).min(buf.len());
    buf[5..end].windows(needle.len()).any(|w| w == needle)
}

/// A mock DPI middlebox that tears down any TCP connection whose first TLS record carries
/// the blocked SNI string intact, while transparently forwarding connections where the SNI
/// is split across TLS records or omitted.
async fn start_mock_dpi_proxy(
    upstream: SocketAddr,
    blocked_sni: &'static [u8],
) -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    CancellationToken,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let blocked = Arc::new(AtomicUsize::new(0));
    let passed = Arc::new(AtomicUsize::new(0));
    let cancel = CancellationToken::new();

    let b = blocked.clone();
    let p = passed.clone();
    let c = cancel.clone();
    let task = tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                _ = c.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((mut client, _)) = accepted else {
                        break;
                    };
                    let b = b.clone();
                    let p = p.clone();
                    tasks.spawn(async move {
                        let mut initial = [0u8; 4096];
                        let Ok(n) = client.read(&mut initial).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        if first_tls_record_contains(&initial[..n], blocked_sni) {
                            b.fetch_add(1, Ordering::Relaxed);
                            drop(client);
                            return;
                        }
                        p.fetch_add(1, Ordering::Relaxed);
                        let Ok(mut server) = TcpStream::connect(upstream).await else {
                            return;
                        };
                        if server.write_all(&initial[..n]).await.is_err() {
                            return;
                        }
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                    });
                }
            }
        }
        tasks.shutdown().await;
    });

    (address, blocked, passed, cancel, task)
}

#[tokio::test]
async fn h2_tunnel_succeeds_with_all_tls_fragment_and_tier2_modes() {
    let server = H2TestServer::start().await;
    let modes = [
        EvasionConfig {
            tls_fragment: TlsFragmentMode::Sni,
            ..Default::default()
        },
        EvasionConfig {
            tls_fragment: TlsFragmentMode::Header,
            ..Default::default()
        },
        EvasionConfig {
            tls_fragment: TlsFragmentMode::VersionSplit,
            ..Default::default()
        },
        EvasionConfig {
            tls_fragment: TlsFragmentMode::Sni,
            tls_sni_mode: TlsSniMode::TrailingDot,
            tls_padding: 256,
            ..Default::default()
        },
        EvasionConfig {
            tls_sni_mode: TlsSniMode::Omit,
            tls_padding: 128,
            ..Default::default()
        },
    ];

    for evasion in modes {
        let client = tunnel::connect(server.client_config(server.address, evasion))
            .await
            .unwrap_or_else(|e| panic!("connect failed for {evasion:?}: {e}"));
        let packet = ipv4_packet();
        client.send(&packet).await.unwrap();
        let reply = timeout(Duration::from_secs(2), client.receive())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply[12..16], &[1, 1, 1, 1]);
        assert_eq!(&reply[16..20], &[10, 66, 0, 2]);
        client.close().await;
    }

    server.close().await;
}

#[tokio::test]
async fn auto_mode_detects_dpi_reset_and_bypasses_via_sni_fragmentation() {
    let server = H2TestServer::start().await;
    let (proxy_addr, blocked, passed, proxy_cancel, proxy_task) =
        start_mock_dpi_proxy(server.address, b"localhost").await;

    // 1. Clean connection (TlsFragmentMode::Off) is blocked by the mock DPI.
    let mut blocked_cfg = server.client_config(proxy_addr, EvasionConfig::default());
    blocked_cfg.timeout = Duration::from_secs(1);
    let err = tunnel::connect(blocked_cfg)
        .await
        .err()
        .expect("unfragmented connection should be blocked by mock DPI");
    assert!(
        err.is_transport_unavailable(),
        "expected TransportUnavailable DPI-blocked error, got: {err}"
    );
    assert!(blocked.load(Ordering::Relaxed) >= 1);
    assert_eq!(passed.load(Ordering::Relaxed), 0);

    // 2. Auto mode probes clean (blocked by DPI), escalates to SNI fragmentation, and succeeds!
    let blocked_before = blocked.load(Ordering::Relaxed);
    let client = tunnel::connect(server.client_config(proxy_addr, EvasionConfig::adaptive()))
        .await
        .expect("auto mode should escalate past DPI block");
    assert!(
        blocked.load(Ordering::Relaxed) > blocked_before,
        "auto mode should attempt clean connection first"
    );
    assert!(
        passed.load(Ordering::Relaxed) >= 1,
        "escalated fragmented connection should pass mock DPI"
    );

    let packet = ipv4_packet();
    client.send(&packet).await.unwrap();
    let reply = timeout(Duration::from_secs(2), client.receive())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply[12..16], &[1, 1, 1, 1]);
    client.close().await;

    proxy_cancel.cancel();
    let _ = timeout(Duration::from_secs(1), proxy_task).await;
    server.close().await;
}

#[tokio::test]
async fn h3_tunnel_completes_handshake_with_quic_decoy_crypto() {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let certificate = cert.der().clone();
    let mut server_tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.clone()],
            PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )
        .unwrap();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let socket = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    socket.set_nonblocking(true).unwrap();
    let server_config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls).unwrap()));
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    let address = endpoint.local_addr().unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).unwrap();
    let tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let config = ClientConfig {
        url: format!("https://localhost:{}", address.port()),
        token: "test-account-token".to_owned(),
        transport: Transport::Http3,
        tls: Arc::new(tls),
        tls_sni: None,
        ws_path: None,
        doh_urls: Vec::new(),
        timeout: Duration::from_secs(5),
        dial_address: Some(address),
        proof: Arc::new(move |method: &str, path: &str| {
            assert_eq!(method, "CONNECT");
            assert_eq!(path, tunnel::MASQUE_AUTH_PATH);
            Ok(Proof {
                device_id: "d-AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                name: "rust-evasion-h3-test".to_owned(),
                public_key: "AA".to_owned(),
                timestamp: "1800000000".to_owned(),
                nonce: "AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                signature: "AA".to_owned(),
            })
        }),
        socket_protector: None,
        cancellation: CancellationToken::new(),
        browser: porta_client::fingerprint::Browser::Chrome,
        evasion: EvasionConfig {
            quic_evasion: QuicEvasionMode::DecoyCrypto,
            ..Default::default()
        },
        ech_config: None,
    };

    let client = tokio::spawn(tunnel::connect(config));
    let remote = timeout(Duration::from_secs(3), async {
        endpoint.accept().await.unwrap().await.unwrap()
    })
    .await
    .unwrap();
    let mut server = h3::server::builder()
        .enable_extended_connect(true)
        .build::<_, Bytes>(h3_quinn::Connection::new(remote))
        .await
        .unwrap();
    let resolver = timeout(Duration::from_secs(3), server.accept())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let (_request, mut stream) = resolver.resolve_request().await.unwrap();
    let response = http::Response::builder()
        .status(200)
        .header("capsule-protocol", "?1")
        .header(frame::HEADER_VERSION, frame::VERSION)
        .header("x-porta-mtu", "1100")
        .header("x-porta-dns", "1.1.1.1")
        .body(())
        .unwrap();
    stream.send_response(response).await.unwrap();
    timeout(Duration::from_secs(3), stream.recv_data())
        .await
        .unwrap()
        .unwrap()
        .expect("client requested its tunnel address");
    let address_assign = masque::encode_address_assign(&[masque::Address {
        request_id: 1,
        prefix: "10.66.0.2/32".parse().unwrap(),
    }])
    .unwrap();
    let mut capsule = Vec::new();
    masque::Encoder::new(&mut capsule)
        .write(masque::CAPSULE_ADDRESS_ASSIGN, &address_assign)
        .unwrap();
    stream.send_data(Bytes::from(capsule)).await.unwrap();

    let connection = timeout(Duration::from_secs(3), client)
        .await
        .unwrap()
        .unwrap()
        .expect("H3 tunnel with QuicEvasionMode::DecoyCrypto should connect");
    connection.close().await;
    endpoint.close(0_u32.into(), b"");
}

#[tokio::test]
async fn ws_auto_mode_detects_dpi_reset_and_bypasses_via_fragmentation() {
    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let certificate = cert.der().clone();
    let mut server_tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.clone()],
            PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )
        .unwrap();
    server_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(server_tls));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let ws_addr = listener.local_addr().unwrap();
    let ws_cancel = CancellationToken::new();

    let accept_cancel = ws_cancel.clone();
    let ws_task = tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                _ = accept_cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let acceptor = acceptor.clone();
                    tasks.spawn(async move {
                        let Ok(mut tls) = acceptor.accept(stream).await else { return; };
                        let mut buf = [0u8; 4096];
                        let Ok(n) = tls.read(&mut buf).await else { return; };
                        let head = String::from_utf8_lossy(&buf[..n]);
                        let Some(ws_key) = head.lines().find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("sec-websocket-key").then(|| v.trim().to_owned())
                        }) else {
                            return;
                        };
                        let accept = porta_client::tunnel::ws::ws_accept_key(&ws_key);
                        let resp = format!(
                            "HTTP/1.1 101 Switching Protocols\r\n\
                             Upgrade: websocket\r\n\
                             Connection: Upgrade\r\n\
                             Sec-WebSocket-Accept: {accept}\r\n\
                             {}: {}\r\n\
                             x-porta-address: 10.66.0.9/24\r\n\
                             x-porta-gateway: 10.66.0.1\r\n\
                             x-porta-mtu: 1360\r\n\
                             x-porta-dns: 1.1.1.1\r\n\r\n",
                            frame::HEADER_VERSION,
                            frame::VERSION
                        );
                        if tls.write_all(resp.as_bytes()).await.is_err() {
                            return;
                        }
                        let _ = tls.flush().await;
                        // Keep connection open until client closes.
                        let mut drain = [0u8; 1024];
                        while matches!(tls.read(&mut drain).await, Ok(m) if m > 0) {}
                    });
                }
            }
        }
        tasks.shutdown().await;
    });

    let (proxy_addr, blocked, passed, proxy_cancel, proxy_task) =
        start_mock_dpi_proxy(ws_addr, b"localhost").await;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).unwrap();
    let tls = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let cfg = ClientConfig {
        url: format!("https://localhost:{}", proxy_addr.port()),
        token: "test-account-token".to_owned(),
        transport: Transport::WebSocket,
        tls,
        tls_sni: None,
        ws_path: None,
        doh_urls: Vec::new(),
        timeout: Duration::from_secs(5),
        dial_address: Some(proxy_addr),
        proof: Arc::new(move |_method: &str, _path: &str| {
            Ok(Proof {
                device_id: "d-AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                name: "rust-evasion-ws-test".to_owned(),
                public_key: "AA".to_owned(),
                timestamp: "1800000000".to_owned(),
                nonce: "AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                signature: "AA".to_owned(),
            })
        }),
        socket_protector: None,
        cancellation: CancellationToken::new(),
        browser: porta_client::fingerprint::Browser::Chrome,
        evasion: EvasionConfig::adaptive(),
        ech_config: None,
    };

    let conn = tunnel::connect(cfg)
        .await
        .expect("WS auto mode should detect DPI reset and succeed via TLS fragmentation");
    assert!(
        blocked.load(Ordering::Relaxed) >= 1,
        "WS auto mode should probe clean first"
    );
    assert!(
        passed.load(Ordering::Relaxed) >= 1,
        "WS auto mode escalated retry should pass mock DPI"
    );
    conn.close().await;

    proxy_cancel.cancel();
    ws_cancel.cancel();
    let _ = timeout(Duration::from_secs(1), proxy_task).await;
    let _ = timeout(Duration::from_secs(1), ws_task).await;
}

#[tokio::test]
async fn manifest_https_fetch_bypasses_dpi_proxy_with_evasion() {
    use p256::ecdsa::SigningKey;
    use porta_client::manifest::encode_manifest_document;
    use porta_wire::manifest::{
        encode_verifying_key, Manifest, ManifestGateway, ManifestTransport, MANIFEST_VERSION,
    };

    let signing = SigningKey::from_bytes((&[7u8; 32]).into()).unwrap();
    let pub_key = encode_verifying_key(signing.verifying_key()).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let manifest = Manifest {
        version: MANIFEST_VERSION,
        sequence: 42,
        issued_at: now - 60,
        expires_at: now + 3600,
        gateways: vec![ManifestGateway {
            url: "https://gw.example.com".to_owned(),
            region: "jp-tyo".to_owned(),
            weight: 100,
            dial: Vec::new(),
            transport: ManifestTransport::Auto,
            thumbprint: String::new(),
            sni: String::new(),
            ws_path: String::new(),
            evasion: EvasionConfig::adaptive(),
            ech_config: String::new(),
        }],
        bootstrap_urls: Vec::new(),
        doh_urls: Vec::new(),
    };
    let doc = encode_manifest_document(&manifest, &signing, None).unwrap();

    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let certificate = cert.der().clone();
    let mut server_tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.clone()],
            PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )
        .unwrap();
    server_tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(server_tls));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let srv_addr = listener.local_addr().unwrap();
    let srv_cancel = CancellationToken::new();

    let accept_cancel = srv_cancel.clone();
    let body = doc.clone();
    let srv_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = accept_cancel.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let acceptor = acceptor.clone();
                    let body = body.clone();
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(stream).await else { return; };
                        let mut buf = [0u8; 2048];
                        let _ = tls.read(&mut buf).await;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = tls.write_all(resp.as_bytes()).await;
                        let _ = tls.flush().await;
                        let _ = tls.shutdown().await;
                    });
                }
            }
        }
    });

    let (proxy_addr, blocked, passed, proxy_cancel, proxy_task) =
        start_mock_dpi_proxy(srv_addr, b"localhost").await;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate).unwrap();
    let tls = Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let sources = vec![format!(
        "https://localhost:{}/manifest.json",
        proxy_addr.port()
    )];
    let cancel = CancellationToken::new();

    // Without evasion, mock DPI blocks the HTTPS manifest fetch.
    let err = porta_client::manifest::resolve_manifest_with_protector_and_evasion(
        &sources,
        &pub_key,
        None,
        None,
        &[],
        &tls,
        porta_client::fingerprint::Browser::Chrome,
        EvasionConfig::default(),
        None,
        &cancel,
    )
    .await
    .unwrap_err();
    assert!(
        err.to_string().contains("manifest"),
        "expected manifest fetch error when blocked by DPI, got: {err}"
    );
    assert!(blocked.load(Ordering::Relaxed) >= 1);

    // With adaptive evasion, manifest fetch probes clean, escalates to fragmented TLS, and succeeds!
    let resolved = porta_client::manifest::resolve_manifest_with_protector_and_evasion(
        &sources,
        &pub_key,
        None,
        None,
        &[],
        &tls,
        porta_client::fingerprint::Browser::Chrome,
        EvasionConfig::adaptive(),
        None,
        &cancel,
    )
    .await
    .expect("manifest HTTPS fetch with adaptive evasion should bypass mock DPI");
    assert_eq!(resolved.sequence, 42);
    assert!(passed.load(Ordering::Relaxed) >= 1);

    proxy_cancel.cancel();
    srv_cancel.cancel();
    let _ = timeout(Duration::from_secs(1), proxy_task).await;
    let _ = timeout(Duration::from_secs(1), srv_task).await;
}

#[tokio::test]
async fn tls_ech_auto_falls_back_while_require_fails_without_ech_config() {
    let server = H2TestServer::start().await;

    // 1. TlsEchMode::Auto with no explicit ECH config and no DoH HTTPS RR falls back gracefully.
    let before = porta_client::evasion::telemetry_snapshot();
    let auto_cfg = server.client_config(
        server.address,
        EvasionConfig {
            tls_ech: TlsEchMode::Auto,
            ..Default::default()
        },
    );
    let client = tunnel::connect(auto_cfg)
        .await
        .expect("TlsEchMode::Auto should fall back when no ECH config is available");
    client.close().await;
    let after = porta_client::evasion::telemetry_snapshot();
    assert!(
        after.ech_fallbacks > before.ech_fallbacks,
        "expected ech_fallbacks counter to increment"
    );

    // 2. TlsEchMode::Require with no ECH config fails hard instead of falling back to plaintext SNI.
    let require_cfg = server.client_config(
        server.address,
        EvasionConfig {
            tls_ech: TlsEchMode::Require,
            ..Default::default()
        },
    );
    let err = tunnel::connect(require_cfg)
        .await
        .err()
        .expect("TlsEchMode::Require must fail when no ECH config is available");
    assert!(
        err.to_string().contains("ECH"),
        "expected ECH error, got: {err}"
    );

    // 3. Malformed explicit ECH config bytes are rejected cleanly when ECH is enabled.
    let mut bad_ech_cfg = server.client_config(
        server.address,
        EvasionConfig {
            tls_ech: TlsEchMode::Auto,
            ..Default::default()
        },
    );
    bad_ech_cfg.ech_config = Some(vec![0x00, 0x01, 0xff]);
    let bad_err = tunnel::connect(bad_ech_cfg)
        .await
        .err()
        .expect("malformed ECHConfigList bytes must be rejected when ECH is enabled");
    assert!(
        bad_err.to_string().contains("ECHConfigList"),
        "expected malformed ECHConfigList error, got: {bad_err}"
    );

    // 4. TlsEchMode::Off disables ECH even when explicit ECH bytes are attached.
    let mut off_ech_cfg = server.client_config(server.address, EvasionConfig::default());
    off_ech_cfg.ech_config = Some(vec![0x00, 0x01, 0xff]);
    let off_client = tunnel::connect(off_ech_cfg)
        .await
        .expect("TlsEchMode::Off should ignore explicit ECH config bytes");
    off_client.close().await;

    server.close().await;
}

#[tokio::test]
async fn hex_punycode_sni_evasion_bypasses_mock_dpi_sni_filter() {
    let server = H2TestServer::start().await;
    let (proxy_addr, blocked, passed, proxy_cancel, proxy_task) =
        start_mock_dpi_proxy(server.address, b"localhost").await;

    // 1. Plaintext SNI is blocked by the mock DPI proxy.
    let baseline_cfg = server.client_config(proxy_addr, EvasionConfig::default());
    assert!(tunnel::connect(baseline_cfg).await.is_err());
    assert!(blocked.load(Ordering::Relaxed) >= 1);

    // 2. Hex-Punycode SNI (`xn--6c6f63616c686f7374`) hides "localhost" from DPI
    //    while the server's single-cert TLS config accepts the connection and
    //    client verifies the certificate against the real hostname ("localhost").
    let hex_cfg = server.client_config(
        proxy_addr,
        EvasionConfig {
            tls_sni_mode: TlsSniMode::HexPunycode,
            ..Default::default()
        },
    );
    let conn = tunnel::connect(hex_cfg)
        .await
        .expect("HexPunycode SNI should bypass plaintext SNI DPI filter");
    assert!(passed.load(Ordering::Relaxed) >= 1);
    conn.close().await;

    proxy_cancel.cancel();
    let _ = timeout(Duration::from_secs(1), proxy_task).await;
    server.close().await;
}

/// Reassembling mock DPI proxy: collects TLS Handshake records until the full
/// ClientHello handshake message is present, reassembles the plaintext payload,
/// and drops any connection whose reassembled ClientHello contains `blocked_sni`.
/// This defeats both clean TLS (rung 0) and record-layer `Header` fragmentation
/// (rung 1), verifying that `TlsFragmentMode::Auto` climbs to rung 2
/// (`Header` + `HexPunycode` SNI).
async fn start_reassembling_dpi_proxy(
    upstream: SocketAddr,
    blocked_sni: &'static [u8],
) -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<AtomicUsize>,
    CancellationToken,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let blocked = Arc::new(AtomicUsize::new(0));
    let passed = Arc::new(AtomicUsize::new(0));
    let cancel = CancellationToken::new();

    let b = blocked.clone();
    let p = passed.clone();
    let c = cancel.clone();
    let task = tokio::spawn(async move {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                _ = c.cancelled() => break,
                accepted = listener.accept() => {
                    let Ok((mut client, _)) = accepted else {
                        break;
                    };
                    let b = b.clone();
                    let p = p.clone();
                    tasks.spawn(async move {
                        let mut raw = Vec::new();
                        let mut reassembled = Vec::new();
                        let mut cursor = 0usize;
                        let mut buf = [0u8; 4096];
                        let complete = loop {
                            // Parse complete TLS handshake records from `raw[cursor..]`.
                            while raw.len().saturating_sub(cursor) >= 5 {
                                if raw[cursor] != 0x16 {
                                    break;
                                }
                                let rec_len =
                                    u16::from_be_bytes([raw[cursor + 3], raw[cursor + 4]]) as usize;
                                if raw.len() < cursor + 5 + rec_len {
                                    break;
                                }
                                reassembled
                                    .extend_from_slice(&raw[cursor + 5..cursor + 5 + rec_len]);
                                cursor += 5 + rec_len;
                            }
                            if reassembled.len() >= 4 && reassembled[0] == 0x01 {
                                let hs_len = ((reassembled[1] as usize) << 16)
                                    | ((reassembled[2] as usize) << 8)
                                    | (reassembled[3] as usize);
                                if reassembled.len() >= 4 + hs_len {
                                    break true;
                                }
                            }
                            let Ok(Ok(n)) =
                                timeout(Duration::from_secs(2), client.read(&mut buf)).await
                            else {
                                break false;
                            };
                            if n == 0 {
                                break false;
                            }
                            raw.extend_from_slice(&buf[..n]);
                        };
                        if !complete {
                            drop(client);
                            return;
                        }
                        if reassembled
                            .windows(blocked_sni.len())
                            .any(|w| w == blocked_sni)
                        {
                            b.fetch_add(1, Ordering::Relaxed);
                            drop(client);
                            return;
                        }
                        p.fetch_add(1, Ordering::Relaxed);
                        let Ok(mut server) = TcpStream::connect(upstream).await else {
                            return;
                        };
                        if server.write_all(&raw).await.is_err() {
                            return;
                        }
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
                    });
                }
            }
        }
        tasks.shutdown().await;
    });

    (address, blocked, passed, cancel, task)
}

#[tokio::test]
async fn tls_fragment_auto_escalates_past_reassembling_dpi_to_hex_punycode() {
    let server = H2TestServer::start().await;
    let (proxy_addr, blocked, passed, proxy_cancel, proxy_task) =
        start_reassembling_dpi_proxy(server.address, b"localhost").await;

    let before = porta_client::evasion::telemetry_snapshot();
    assert_eq!(
        porta_client::failover::tls_evasion_escalation_level(proxy_addr),
        0
    );

    let auto_cfg = server.client_config(
        proxy_addr,
        EvasionConfig {
            tls_fragment: TlsFragmentMode::Auto,
            ..Default::default()
        },
    );
    let conn = tunnel::connect(auto_cfg)
        .await
        .expect("TlsFragmentMode::Auto should escalate from clean -> Header -> Header+HexPunycode");

    // Rung 0 (clean) and Rung 1 (Header fragmentation) were both blocked by
    // the reassembling DPI before Rung 2 (Header + HexPunycode) succeeded.
    assert!(
        blocked.load(Ordering::Relaxed) >= 2,
        "expected >= 2 DPI blocks (rung 0 + rung 1), got {}",
        blocked.load(Ordering::Relaxed)
    );
    assert!(passed.load(Ordering::Relaxed) >= 1);
    assert_eq!(
        porta_client::failover::tls_evasion_escalation_level(proxy_addr),
        2
    );
    let after = porta_client::evasion::telemetry_snapshot();
    assert!(
        after.tls_hex_punycode_handshakes > before.tls_hex_punycode_handshakes,
        "expected tls_hex_punycode_handshakes to increment"
    );
    conn.close().await;

    proxy_cancel.cancel();
    let _ = timeout(Duration::from_secs(1), proxy_task).await;
    server.close().await;
}

#[tokio::test]
async fn h3_tunnel_completes_handshake_with_quic_ack_prefix_and_decoy_and_ack() {
    use quinn::crypto::rustls::QuicServerConfig;

    let CertifiedKey { cert, signing_key } =
        generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let certificate = cert.der().clone();
    let key_der = signing_key.serialize_der();

    let make_endpoint = |tolerate_ack_prefix: bool| {
        let mut server_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![certificate.clone()],
                PrivatePkcs8KeyDer::from(key_der.clone()).into(),
            )
            .unwrap();
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(server_tls).unwrap(),
        ));
        if tolerate_ack_prefix {
            let mut transport = quinn::TransportConfig::default();
            transport.tolerate_initial_ack_prefix(true);
            server_config.transport_config(Arc::new(transport));
        }
        let socket = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
        socket.set_nonblocking(true).unwrap();
        quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            Some(server_config),
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap()
    };

    let make_client_cfg = |address: SocketAddr, quic_evasion: QuicEvasionMode| {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(certificate.clone()).unwrap();
        let tls = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        ClientConfig {
            url: format!("https://localhost:{}", address.port()),
            token: "test-account-token".to_owned(),
            transport: Transport::Http3,
            tls: Arc::new(tls),
            tls_sni: None,
            ws_path: None,
            doh_urls: Vec::new(),
            timeout: Duration::from_secs(3),
            dial_address: Some(address),
            proof: Arc::new(move |method: &str, path: &str| {
                assert_eq!(method, "CONNECT");
                assert_eq!(path, tunnel::MASQUE_AUTH_PATH);
                Ok(Proof {
                    device_id: "d-AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                    name: "rust-evasion-h3-ack-test".to_owned(),
                    public_key: "AA".to_owned(),
                    timestamp: "1800000000".to_owned(),
                    nonce: "AAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                    signature: "AA".to_owned(),
                })
            }),
            socket_protector: None,
            cancellation: CancellationToken::new(),
            browser: porta_client::fingerprint::Browser::Chrome,
            evasion: EvasionConfig {
                quic_evasion,
                ..Default::default()
            },
            ech_config: None,
        }
    };

    // 1. Both AckPrefix and DecoyAndAck succeed against a Porta-configured QUIC
    //    server with `tolerate_initial_ack_prefix(true)`.
    let tolerant_ep = make_endpoint(true);
    let tolerant_addr = tolerant_ep.local_addr().unwrap();

    for mode in [QuicEvasionMode::AckPrefix, QuicEvasionMode::DecoyAndAck] {
        let before = porta_client::evasion::telemetry_snapshot();
        let client = tokio::spawn(tunnel::connect(make_client_cfg(tolerant_addr, mode)));
        let remote = timeout(Duration::from_secs(3), async {
            tolerant_ep.accept().await.unwrap().await.unwrap()
        })
        .await
        .unwrap();
        let mut server = h3::server::builder()
            .enable_extended_connect(true)
            .build::<_, Bytes>(h3_quinn::Connection::new(remote))
            .await
            .unwrap();
        let resolver = timeout(Duration::from_secs(3), server.accept())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let (_request, mut stream) = resolver.resolve_request().await.unwrap();
        let response = http::Response::builder()
            .status(200)
            .header("capsule-protocol", "?1")
            .header(frame::HEADER_VERSION, frame::VERSION)
            .header("x-porta-mtu", "1100")
            .header("x-porta-dns", "1.1.1.1")
            .body(())
            .unwrap();
        stream.send_response(response).await.unwrap();
        timeout(Duration::from_secs(3), stream.recv_data())
            .await
            .unwrap()
            .unwrap()
            .expect("client requested its tunnel address");
        let address_assign = masque::encode_address_assign(&[masque::Address {
            request_id: 1,
            prefix: "10.66.0.3/32".parse().unwrap(),
        }])
        .unwrap();
        let mut capsule = Vec::new();
        masque::Encoder::new(&mut capsule)
            .write(masque::CAPSULE_ADDRESS_ASSIGN, &address_assign)
            .unwrap();
        stream.send_data(Bytes::from(capsule)).await.unwrap();

        let conn = timeout(Duration::from_secs(3), client)
            .await
            .unwrap()
            .unwrap()
            .expect("H3 tunnel with QUIC ACK(0) prefix should complete handshake");
        let after = porta_client::evasion::telemetry_snapshot();
        assert!(
            after.quic_ack_prefix_handshakes > before.quic_ack_prefix_handshakes,
            "expected quic_ack_prefix_handshakes to increment for {mode:?}"
        );
        conn.close().await;
    }

    // 2. A stock RFC 9000 server (tolerate_initial_ack_prefix=false) rejects the
    //    synthetic Initial ACK(0) prefix with PROTOCOL_VIOLATION.
    let strict_ep = make_endpoint(false);
    let strict_addr = strict_ep.local_addr().unwrap();
    let strict_accept = tokio::spawn(async move {
        if let Some(inc) = strict_ep.accept().await {
            let _ = inc.await;
        }
    });
    let strict_res = timeout(
        Duration::from_secs(4),
        tunnel::connect(make_client_cfg(strict_addr, QuicEvasionMode::AckPrefix)),
    )
    .await
    .unwrap();
    assert!(
        strict_res.is_err(),
        "stock QUIC server without tolerate_initial_ack_prefix must reject Initial ACK(0)"
    );
    let _ = timeout(Duration::from_secs(1), strict_accept).await;
}
