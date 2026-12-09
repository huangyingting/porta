use std::future::poll_fn;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use porta_client::tunnel::{self, ClientConfig, ProofProvider, Transport, TUNNEL_PATH};
use porta_wire::device_auth::Proof;
use porta_wire::evasion::{EvasionConfig, QuicEvasionMode, TlsFragmentMode, TlsSniMode};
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
