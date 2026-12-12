use std::collections::BTreeSet;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::quic::{self, Version};
use rustls::{ClientConnection, ServerConfig, ServerConnection};

use super::*;

struct Hello {
    record_version: u16,
    legacy_version: u16,
    session_id: Vec<u8>,
    cipher_suites: Vec<u16>,
    compression: Vec<u8>,
    extensions: Vec<(u16, Vec<u8>)>,
}

impl Hello {
    /// Parses a handshake message holding a ClientHello.
    fn parse(record_version: u16, message: &[u8]) -> Self {
        assert_eq!(message[0], 1, "not a ClientHello");
        let mut body = &message[4..];
        let mut take = |len: usize| {
            let (head, rest) = body.split_at(len);
            body = rest;
            head.to_vec()
        };
        let legacy_version = u16::from_be_bytes(take(2).try_into().unwrap());
        take(32);
        let len = take(1)[0];
        let session_id = take(usize::from(len));
        let len = u16::from_be_bytes(take(2).try_into().unwrap());
        let cipher_suites = u16s(&take(usize::from(len)));
        let len = take(1)[0];
        let compression = take(usize::from(len));
        let len = u16::from_be_bytes(take(2).try_into().unwrap());
        let mut list = take(usize::from(len));
        assert!(body.is_empty());
        let mut extensions = Vec::new();
        while !list.is_empty() {
            let typ = u16::from_be_bytes([list[0], list[1]]);
            let len = usize::from(u16::from_be_bytes([list[2], list[3]]));
            extensions.push((typ, list[4..4 + len].to_vec()));
            list.drain(..4 + len);
        }
        Self {
            record_version,
            legacy_version,
            session_id,
            cipher_suites,
            compression,
            extensions,
        }
    }

    fn extension(&self, typ: u16) -> &[u8] {
        &self
            .extensions
            .iter()
            .find(|(t, _)| *t == typ)
            .unwrap_or_else(|| panic!("no extension {typ:#06x}"))
            .1
    }

    fn has(&self, typ: u16) -> bool {
        self.extensions.iter().any(|(t, _)| *t == typ)
    }

    fn types(&self) -> Vec<u16> {
        self.extensions.iter().map(|(typ, _)| *typ).collect()
    }

    fn real_types(&self) -> BTreeSet<u16> {
        self.types()
            .into_iter()
            .filter(|typ| !is_grease(*typ))
            .collect()
    }

    fn ech_payload(&self) -> usize {
        let ech = self.extension(ENCRYPTED_CLIENT_HELLO);
        assert_eq!(ech[..5], [0, 0, 1, 0, 1]);
        assert_eq!(ech[6..8], [0, 32]);
        let payload = usize::from(u16::from_be_bytes([ech[40], ech[41]]));
        assert_eq!(ech.len(), 42 + payload);
        payload
    }
}

fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a && value >> 8 == value & 0xff
}

fn u16s(body: &[u8]) -> Vec<u16> {
    body.as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_be_bytes(*pair))
        .collect()
}

fn key_shares(body: &[u8]) -> Vec<(u16, usize)> {
    let mut shares = Vec::new();
    let mut rest = &body[2..];
    while !rest.is_empty() {
        let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        shares.push((u16::from_be_bytes([rest[0], rest[1]]), len));
        rest = &rest[4 + len..];
    }
    shares
}

fn client_config(browser: Browser, quic: bool) -> Arc<rustls::ClientConfig> {
    Arc::new(browser.tls(&crate::tls::config(None, None, true).unwrap(), quic))
}

fn server_name() -> ServerName<'static> {
    ServerName::try_from("gateway.example.com").unwrap()
}

/// Splits the first TLS record written by `client` off as a hello.
fn tcp_hello(client: &mut ClientConnection) -> Hello {
    let mut records = Vec::new();
    client.write_tls(&mut records).unwrap();
    let len = usize::from(u16::from_be_bytes([records[3], records[4]]));
    assert_eq!(records.len(), 5 + len, "the hello fits one record");
    Hello::parse(u16::from_be_bytes([records[1], records[2]]), &records[5..])
}

fn new_tcp_hello(browser: Browser) -> Hello {
    tcp_hello(&mut ClientConnection::new(client_config(browser, false), server_name()).unwrap())
}

fn quic_hello(browser: Browser) -> Hello {
    let mut client = quic::ClientConnection::new(
        client_config(browser, true),
        Version::V1,
        server_name(),
        vec![0x01, 0x02, 0x75, 0x30],
    )
    .unwrap();
    let mut message = Vec::new();
    client.write_hs(&mut message);
    Hello::parse(0, &message)
}

#[test]
fn browser_settings_parse() {
    assert_eq!(
        Browser::parse_setting("auto"),
        Ok(Browser::platform_default())
    );
    assert_eq!(Browser::parse_setting(""), Ok(Browser::platform_default()));
    assert_eq!(Browser::parse_setting(" Firefox "), Ok(Browser::Firefox));
    for browser in Browser::ALL {
        assert_eq!(browser.as_str().parse(), Ok(browser));
    }
    assert_eq!("safari".parse::<Browser>(), Err(ParseBrowserError));
}

fn assert_chromium_tcp_hello(hello: &Hello, trust_anchors: bool) {
    assert_eq!(hello.record_version, 0x0301);
    assert_eq!(hello.legacy_version, 0x0303);
    assert_eq!(hello.session_id.len(), 32);
    assert_eq!(hello.compression, [0]);
    assert!(is_grease(hello.cipher_suites[0]));
    assert_eq!(hello.cipher_suites[1..], chromium::TCP_CIPHER_SUITES);

    let types = hello.types();
    assert!(is_grease(types[0]) && is_grease(types[types.len() - 1]));
    assert_ne!(types[0], types[types.len() - 1]);
    assert_eq!(hello.extensions[0].1, b"");
    assert_eq!(hello.extensions[types.len() - 1].1, [0]);
    let expected: BTreeSet<_> = chromium::TCP_EXTENSIONS
        .into_iter()
        .filter(|typ| trust_anchors || *typ != TRUST_ANCHORS)
        .collect();
    assert_eq!(hello.real_types(), expected);
    assert_eq!(types.len(), expected.len() + 2);

    let groups = u16s(&hello.extension(SUPPORTED_GROUPS)[2..]);
    assert!(is_grease(groups[0]));
    assert_eq!(groups[1..], [0x11ec, 0x001d, 0x0017, 0x0018]);
    assert_eq!(
        key_shares(hello.extension(KEY_SHARE)),
        [(groups[0], 1), (0x11ec, 1216), (0x001d, 32)]
    );
    let versions = u16s(&hello.extension(SUPPORTED_VERSIONS)[1..]);
    assert!(is_grease(versions[0]));
    assert_eq!(versions[1..], [0x0304, 0x0303]);
    let algorithms = u16s(&hello.extension(SIGNATURE_ALGORITHMS)[2..]);
    assert!(is_grease(algorithms[0]));
    assert_eq!(algorithms[1..], chromium::TCP_SIGNATURE_ALGORITHMS);

    assert_eq!(hello.extension(ALPN), b"\x00\x0c\x02h2\x08http/1.1");
    assert_eq!(hello.extension(APPLICATION_SETTINGS), b"\x00\x03\x02h2");
    assert_eq!(hello.extension(COMPRESS_CERTIFICATE), [2, 0, 2]);
    assert_eq!(hello.extension(STATUS_REQUEST), [1, 0, 0, 0, 0]);
    assert_eq!(hello.extension(EC_POINT_FORMATS), [1, 0]);
    assert_eq!(hello.extension(PSK_KEY_EXCHANGE_MODES), [1, 1]);
    assert_eq!(hello.extension(RENEGOTIATION_INFO), [0]);
    assert_eq!(hello.extension(EXTENDED_MASTER_SECRET), b"");
    assert_eq!(hello.extension(SESSION_TICKET), b"");
    assert_eq!(hello.extension(SIGNED_CERTIFICATE_TIMESTAMP), b"");
    if trust_anchors {
        assert_eq!(
            hex::encode(hello.extension(TRUST_ANCHORS)),
            chromium::TRUST_ANCHOR_IDS
                .split_whitespace()
                .collect::<String>()
        );
    }
    assert!(
        !hello.cipher_suites.contains(&0x00ff),
        "no renegotiation SCSV"
    );
    assert!([144, 176, 208, 240].contains(&hello.ech_payload()));
}

#[test]
fn chrome_tcp_hellos_match_chrome() {
    assert_chromium_tcp_hello(&new_tcp_hello(Browser::Chrome), true);
}

#[test]
fn edge_tcp_hellos_match_edge() {
    assert_chromium_tcp_hello(&new_tcp_hello(Browser::Edge), false);
}

#[test]
fn firefox_tcp_hellos_match_firefox() {
    let hello = new_tcp_hello(Browser::Firefox);

    assert_eq!(hello.record_version, 0x0301);
    assert_eq!(hello.session_id.len(), 32);
    assert_eq!(hello.cipher_suites, firefox::TCP_CIPHER_SUITES);
    assert_eq!(
        hello.types(),
        firefox::TCP_EXTENSIONS,
        "Firefox keeps one order"
    );
    assert_eq!(
        u16s(&hello.extension(SUPPORTED_GROUPS)[2..]),
        [0x11ec, 0x001d, 0x0017, 0x0018, 0x0019]
    );
    assert_eq!(
        key_shares(hello.extension(KEY_SHARE)),
        [(0x11ec, 1216), (0x001d, 32), (0x0017, 65)]
    );
    assert_eq!(hello.extension(SUPPORTED_VERSIONS), [4, 3, 4, 3, 3]);
    assert_eq!(
        u16s(&hello.extension(SIGNATURE_ALGORITHMS)[2..]),
        firefox::TCP_SIGNATURE_ALGORITHMS
    );
    assert_eq!(
        hex::encode(hello.extension(DELEGATED_CREDENTIALS)),
        "00080403050306030203"
    );
    assert_eq!(hello.extension(RECORD_SIZE_LIMIT), [0x40, 0x01]);
    assert_eq!(hello.extension(COMPRESS_CERTIFICATE), [6, 0, 1, 0, 2, 0, 3]);
    assert_eq!(hello.extension(ALPN), b"\x00\x0c\x02h2\x08http/1.1");
    assert_eq!(hello.extension(STATUS_REQUEST), [1, 0, 0, 0, 0]);
    assert_eq!(hello.extension(RENEGOTIATION_INFO), [0]);
    assert_eq!(hello.extension(SESSION_TICKET), b"");
    assert_eq!(hello.extension(SIGNED_CERTIFICATE_TIMESTAMP), b"");
    assert_eq!(hello.ech_payload(), 240);
    assert!(!hello.types().into_iter().any(is_grease));
    // The P-256 share is a real uncompressed point.
    let shares = hello.extension(KEY_SHARE);
    let p256 = &shares[shares.len() - 65..];
    assert_eq!(p256[0], 4);
    assert!(
        aws_lc_rs::agreement::UnparsedPublicKey::new(&aws_lc_rs::agreement::ECDH_P256, p256)
            .bytes()
            .len()
            == 65
    );
}

#[test]
fn hellos_shuffle_per_connection_where_the_browser_does() {
    for browser in [Browser::Chrome, Browser::Edge] {
        let orders: BTreeSet<_> = (0..8)
            .map(|_| {
                new_tcp_hello(browser)
                    .types()
                    .into_iter()
                    .filter(|typ| !is_grease(*typ))
                    .collect::<Vec<_>>()
            })
            .collect();
        assert!(
            orders.len() > 1,
            "every {browser} hello used the same order"
        );
    }
    for browser in Browser::ALL {
        let orders: BTreeSet<_> = (0..8).map(|_| quic_hello(browser).types()).collect();
        assert!(
            orders.len() > 1,
            "every {browser} QUIC hello used the same order"
        );
    }
    let orders: BTreeSet<_> = (0..4)
        .map(|_| new_tcp_hello(Browser::Firefox).types())
        .collect();
    assert_eq!(orders.len(), 1, "Firefox never shuffles over TCP");
}

#[test]
fn chromium_quic_hellos_match_chromium() {
    for (browser, trust_anchors) in [(Browser::Chrome, true), (Browser::Edge, false)] {
        let hello = quic_hello(browser);
        let expected: BTreeSet<_> = chromium::QUIC_EXTENSIONS
            .into_iter()
            .filter(|typ| trust_anchors || *typ != TRUST_ANCHORS)
            .collect();

        assert!(hello.session_id.is_empty());
        assert_eq!(hello.cipher_suites, chromium::QUIC_CIPHER_SUITES);
        assert_eq!(hello.real_types(), expected);
        assert_eq!(hello.extensions.len(), expected.len());
        assert_eq!(
            u16s(&hello.extension(SUPPORTED_GROUPS)[2..]),
            [0x11ec, 0x001d, 0x0017, 0x0018]
        );
        assert_eq!(
            key_shares(hello.extension(KEY_SHARE)),
            [(0x11ec, 1216), (0x001d, 32)]
        );
        assert_eq!(hello.extension(SUPPORTED_VERSIONS), [2, 0x03, 0x04]);
        assert_eq!(
            u16s(&hello.extension(SIGNATURE_ALGORITHMS)[2..]),
            chromium::QUIC_SIGNATURE_ALGORITHMS
        );
        assert_eq!(hello.extension(ALPN), b"\x00\x03\x02h3");
        assert_eq!(hello.extension(APPLICATION_SETTINGS), b"\x00\x03\x02h3");
        assert_eq!(
            hello.extension(QUIC_TRANSPORT_PARAMETERS),
            [0x01, 0x02, 0x75, 0x30]
        );
        for omitted in chromium::QUIC_OMITTED {
            assert!(!hello.has(omitted), "{omitted:#06x} is not sent over QUIC");
        }
    }
}

#[test]
fn firefox_quic_hellos_match_firefox() {
    let hello = quic_hello(Browser::Firefox);

    assert!(hello.session_id.is_empty());
    assert_eq!(hello.cipher_suites, firefox::QUIC_CIPHER_SUITES);
    assert_eq!(
        hello.real_types(),
        firefox::QUIC_EXTENSIONS.into_iter().collect()
    );
    let types = hello.types();
    assert_eq!(types.len(), firefox::QUIC_EXTENSIONS.len());
    assert_eq!(
        types[types.len() - 2..],
        [QUIC_TRANSPORT_PARAMETERS, ENCRYPTED_CLIENT_HELLO]
    );
    assert_eq!(
        u16s(&hello.extension(SIGNATURE_ALGORITHMS)[2..]),
        firefox::QUIC_SIGNATURE_ALGORITHMS
    );
    assert_eq!(hello.extension(COMPRESS_CERTIFICATE), [6, 0, 1, 0, 3, 0, 2]);
    assert_eq!(hello.extension(SUPPORTED_VERSIONS), [2, 0x03, 0x04]);
    assert_eq!(
        key_shares(hello.extension(KEY_SHARE)),
        [(0x11ec, 1216), (0x001d, 32), (0x0017, 65)]
    );
    assert_eq!(hello.extension(ALPN), b"\x00\x03\x02h3");
    assert_eq!(hello.ech_payload(), 240);
    assert!(!hello.has(EC_POINT_FORMATS));
}

fn server_config(
    groups: Option<Vec<&'static dyn rustls::crypto::SupportedKxGroup>>,
) -> Arc<ServerConfig> {
    let generated =
        rcgen::generate_simple_self_signed(vec!["gateway.example.com".to_owned()]).unwrap();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if let Some(groups) = groups {
        provider.kx_groups = groups;
    }
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(generated.cert.der().to_vec())],
            PrivateKeyDer::try_from(generated.signing_key.serialize_der()).unwrap(),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(config)
}

/// Runs a handshake in memory and returns every hello the client sent.
fn handshake(client: &mut ClientConnection, server: &mut ServerConnection) -> Vec<Hello> {
    let mut hellos = Vec::new();
    for _ in 0..16 {
        let mut records = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut records).unwrap();
        }
        let mut pos = 0;
        while pos + 5 <= records.len() {
            let content_type = records[pos];
            let record_version = u16::from_be_bytes([records[pos + 1], records[pos + 2]]);
            let len = usize::from(u16::from_be_bytes([records[pos + 3], records[pos + 4]]));
            let Some(body) = records.get(pos + 5..pos + 5 + len) else {
                break;
            };
            // Parse only top-level plaintext Handshake ClientHello records (including
            // a retry hello following a 0x14 ChangeCipherSpec record), never random
            // ciphertext bytes inside encrypted 0x17 ApplicationData (Finished) records.
            if content_type == 0x16 && body.first() == Some(&1) {
                hellos.push(Hello::parse(record_version, body));
            }
            pos += 5 + len;
        }
        let mut slice = records.as_slice();
        while !slice.is_empty() {
            server.read_tls(&mut slice).unwrap();
        }
        server.process_new_packets().unwrap();
        let mut records = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut records).unwrap();
        }
        let mut slice = records.as_slice();
        while !slice.is_empty() {
            client.read_tls(&mut slice).unwrap();
        }
        client.process_new_packets().unwrap();
        if !client.is_handshaking() && !server.is_handshaking() {
            return hellos;
        }
    }
    panic!("handshake did not finish");
}

#[test]
fn every_browsers_hellos_complete_handshakes() {
    for browser in Browser::ALL {
        let mut client =
            ClientConnection::new(client_config(browser, false), server_name()).unwrap();
        let mut server = ServerConnection::new(server_config(None)).unwrap();
        let hellos = handshake(&mut client, &mut server);
        assert_eq!(hellos.len(), 1);
        assert_eq!(client.alpn_protocol(), Some(&b"h2"[..]), "{browser}");
        assert_eq!(
            client
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
    }
}

#[test]
fn firefox_completes_its_p256_share() {
    use rustls::crypto::aws_lc_rs::kx_group;

    let shared_client_cfg = client_config(Browser::Firefox, false);
    let shared_server_cfg = server_config(Some(vec![kx_group::SECP256R1]));
    for attempt in 1..=2 {
        let mut client = ClientConnection::new(shared_client_cfg.clone(), server_name()).unwrap();
        let mut server = ServerConnection::new(shared_server_cfg.clone()).unwrap();
        let hellos = handshake(&mut client, &mut server);
        assert_eq!(
            hellos.len(),
            1,
            "no HelloRetryRequest or duplicate P-256 share on attempt {attempt}"
        );
        assert_eq!(
            client
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(rustls::NamedGroup::secp256r1)
        );
    }
}

#[test]
fn retried_hellos_keep_the_first_hellos_choices() {
    use rustls::crypto::aws_lc_rs::kx_group;

    for browser in Browser::ALL {
        let mut client =
            ClientConnection::new(client_config(browser, false), server_name()).unwrap();
        let mut server =
            ServerConnection::new(server_config(Some(vec![kx_group::SECP384R1]))).unwrap();
        let hellos = handshake(&mut client, &mut server);
        let [first, retry] = hellos.as_slice() else {
            panic!("expected a HelloRetryRequest, got {} hellos", hellos.len());
        };
        assert_eq!(first.cipher_suites, retry.cipher_suites);
        let without_retry_changes = |hello: &Hello| -> Vec<(u16, Vec<u8>)> {
            hello
                .extensions
                .iter()
                .filter(|(typ, _)| ![KEY_SHARE, 0x002c].contains(typ))
                .cloned()
                .collect()
        };
        assert_eq!(
            without_retry_changes(first),
            without_retry_changes(retry),
            "{browser}"
        );
        assert_eq!(key_shares(retry.extension(KEY_SHARE)), [(0x0018, 97)]);
        assert_eq!(
            client
                .negotiated_key_exchange_group()
                .map(|group| group.name()),
            Some(rustls::NamedGroup::secp384r1)
        );
    }
}

/// Reads one HTTP/2 frame as type, flags, stream and payload.
async fn read_frame(io: &mut (impl tokio::io::AsyncRead + Unpin)) -> (u8, u8, u32, Vec<u8>) {
    use tokio::io::AsyncReadExt as _;
    let mut head = [0; 9];
    io.read_exact(&mut head).await.unwrap();
    let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
    let mut payload = vec![0; len];
    io.read_exact(&mut payload).await.unwrap();
    let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
    (head[3], head[4], stream, payload)
}

/// Opens an HTTP/2 connection as `browser` and sends one request, returning
/// the SETTINGS, the connection WINDOW_UPDATE, the request's HEADERS frame
/// and the frame after it, if any.
async fn h2_opening(
    browser: Browser,
) -> (
    Vec<(u16, u32)>,
    u32,
    (u8, u32, Vec<u8>),
    Option<(u8, u32, Vec<u8>)>,
) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let (client, mut server) = tokio::io::duplex(1 << 20);
    let (requests, connection) = browser
        .h2_client()
        .handshake::<_, bytes::Bytes>(client)
        .await
        .unwrap();
    tokio::spawn(connection);

    let mut preface = [0; 24];
    server.read_exact(&mut preface).await.unwrap();
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    let (kind, _, _, settings) = read_frame(&mut server).await;
    assert_eq!(kind, 4);
    let settings = settings
        .as_chunks::<6>()
        .0
        .iter()
        .map(|setting| {
            (
                u16::from_be_bytes([setting[0], setting[1]]),
                u32::from_be_bytes([setting[2], setting[3], setting[4], setting[5]]),
            )
        })
        .collect();
    let (kind, _, stream, increment) = read_frame(&mut server).await;
    assert_eq!((kind, stream), (8, 0));
    let increment = u32::from_be_bytes(increment.try_into().unwrap());

    // Answer with empty SETTINGS so the client may send its request.
    server
        .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut requests = requests.ready().await.unwrap();
    let mut request = http::Request::post("https://gateway.example.com/tunnel")
        .body(())
        .unwrap();
    browser.h2_headers(&mut request);
    let (_response, _body) = requests.send_request(request, false).unwrap();

    let (_, flags, stream, payload) = loop {
        let frame = read_frame(&mut server).await;
        if frame.0 == 1 {
            break frame;
        }
    };
    let next = tokio::time::timeout(Duration::from_millis(200), async {
        loop {
            let frame = read_frame(&mut server).await;
            // Skip the client's SETTINGS acknowledgement.
            if frame.0 != 4 {
                break (frame.0, frame.2, frame.3);
            }
        }
    })
    .await
    .ok();
    (settings, increment, (flags, stream, payload), next)
}

#[tokio::test]
async fn h2_connections_open_like_chromium() {
    for browser in [Browser::Chrome, Browser::Edge] {
        let (settings, increment, (flags, stream, payload), next) = h2_opening(browser).await;
        assert!(next.is_none(), "nothing follows HEADERS");
        assert_eq!(settings, [(1, 65536), (2, 0), (4, 6291456), (6, 262144)]);
        assert_eq!(increment, 15663105);
        assert_eq!(stream, 1);
        assert_eq!(flags & 0x20, 0x20, "HEADERS carries a priority block");
        assert_eq!(
            payload[..5],
            [0x80, 0, 0, 0, 255],
            "exclusive on the root, weight 256"
        );
        // :method POST, then :authority as a literal, then :scheme https.
        assert_eq!(payload[5], 0x83);
        assert_eq!(payload[6] & 0xc0, 0x40);
        let authority = usize::from(payload[7] & 0x7f);
        assert_eq!(payload[8 + authority], 0x87);
    }
}

#[tokio::test]
async fn h2_connections_open_like_firefox() {
    let (settings, increment, (flags, stream, payload), next) = h2_opening(Browser::Firefox).await;
    let (kind, next_stream, next) = next.expect("a frame follows HEADERS");
    assert_eq!(settings, [(1, 65536), (2, 0), (4, 131072), (5, 16384)]);
    assert_eq!(increment, 12517377);
    assert_eq!(stream, 3, "Firefox starts at stream 3");
    assert_eq!(flags & 0x20, 0x20, "HEADERS carries a priority block");
    assert_eq!(payload[..5], [0, 0, 0, 0, 41], "the root with weight 42");
    // :method POST, then :path as a literal with its static name.
    assert_eq!(payload[5], 0x83);
    assert_eq!(hpack_name_index(payload[6]), 4, ":path follows :method");
    assert_eq!(
        (kind, next_stream),
        (8, 3),
        "a stream WINDOW_UPDATE follows HEADERS"
    );
    assert_eq!(u32::from_be_bytes(next.try_into().unwrap()), 12451840);
}

/// The static table index of the name a HPACK field representation starts with.
fn hpack_name_index(first: u8) -> u8 {
    if first & 0x80 != 0 {
        first & 0x7f
    } else if first & 0x40 != 0 {
        first & 0x3f
    } else {
        first & 0x0f
    }
}

fn varint(bytes: &mut &[u8]) -> u64 {
    let len = 1 << (bytes[0] >> 6);
    let mut value = u64::from(bytes[0] & 0x3f);
    for byte in &bytes[1..len] {
        value = value << 8 | u64::from(*byte);
    }
    *bytes = &bytes[len..];
    value
}

/// A decrypted client Initial packet.
struct Initial {
    datagram_len: usize,
    /// What follows the packet in its datagram.
    trailer: Vec<u8>,
    dst_cid: Vec<u8>,
    src_cid_len: usize,
    token_len: u64,
    number: u64,
    number_len: usize,
    payload: Vec<u8>,
}

/// Decrypts the Initial packet that opens `datagram`.
fn open_initial(datagram: &[u8]) -> Initial {
    use rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256;

    let mut packet = datagram.to_vec();
    assert_eq!(packet[0] & 0xf0, 0xc0, "a long header Initial packet");
    assert_eq!(packet[1..5], [0, 0, 0, 1]);
    let mut rest = &datagram[5..];
    let dst_cid = rest[1..1 + usize::from(rest[0])].to_vec();
    rest = &rest[1 + dst_cid.len()..];
    let src_cid_len = usize::from(rest[0]);
    rest = &rest[1 + src_cid_len..];
    let token_len = varint(&mut rest);
    rest = &rest[token_len as usize..];
    let len = varint(&mut rest) as usize;
    let number_at = datagram.len() - rest.len();
    let end = number_at + len;

    let suite = TLS13_AES_128_GCM_SHA256.tls13().unwrap();
    let keys = quic::Keys::initial(
        Version::V1,
        suite,
        suite.quic.unwrap(),
        &dst_cid,
        rustls::Side::Server,
    );
    let sample = packet[number_at + 4..number_at + 4 + keys.remote.header.sample_len()].to_vec();
    let (first, after) = packet.split_at_mut(1);
    keys.remote
        .header
        .decrypt_in_place(
            &sample,
            &mut first[0],
            &mut after[number_at - 1..number_at + 3],
        )
        .unwrap();
    let number_len = usize::from(packet[0] & 3) + 1;
    let number = packet[number_at..number_at + number_len]
        .iter()
        .fold(0, |number, byte| number << 8 | u64::from(*byte));
    let trailer = packet.split_off(end);
    let (header, payload) = packet.split_at_mut(number_at + number_len);
    let payload = keys
        .remote
        .packet
        .decrypt_in_place(number, header, payload)
        .unwrap()
        .to_vec();
    Initial {
        datagram_len: datagram.len(),
        trailer,
        dst_cid,
        src_cid_len,
        token_len,
        number,
        number_len,
        payload,
    }
}

enum Frame {
    Padding,
    Ping,
    Crypto(u64, Vec<u8>),
}

fn frames(mut payload: &[u8]) -> Vec<Frame> {
    let mut frames = Vec::new();
    while !payload.is_empty() {
        match payload[0] {
            0 => {
                let run = payload.iter().take_while(|byte| **byte == 0).count();
                payload = &payload[run..];
                frames.push(Frame::Padding);
            }
            1 => {
                payload = &payload[1..];
                frames.push(Frame::Ping);
            }
            6 => {
                payload = &payload[1..];
                let offset = varint(&mut payload);
                let len = varint(&mut payload) as usize;
                frames.push(Frame::Crypto(offset, payload[..len].to_vec()));
                payload = &payload[len..];
            }
            other => panic!("unexpected frame type {other:#x}"),
        }
    }
    frames
}

fn crypto_frames(initial: &Initial) -> Vec<(u64, Vec<u8>)> {
    frames(&initial.payload)
        .into_iter()
        .filter_map(|frame| match frame {
            Frame::Crypto(offset, data) => Some((offset, data)),
            _ => None,
        })
        .collect()
}

fn quic_client_config(browser: Browser) -> quinn::ClientConfig {
    let tls = browser.tls(&crate::tls::config(None, None, true).unwrap(), true);
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(1 << 20));
    browser.quic_client(&mut config, &mut transport);
    config.transport_config(Arc::new(transport));
    config
}

/// Sends one QUIC handshake as `browser` to a socket that never answers and
/// returns the first datagrams.
async fn quic_initials(browser: Browser, count: usize) -> Vec<Vec<u8>> {
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let endpoint = quinn::Endpoint::new(
        browser.quic_endpoint(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    let connecting = endpoint
        .connect_with(
            quic_client_config(browser),
            server.local_addr().unwrap(),
            "gateway.example.com",
        )
        .unwrap();
    let mut datagrams = Vec::new();
    let mut buffer = [0; 2048];
    while datagrams.len() < count {
        let len = server.recv(&mut buffer).await.unwrap();
        datagrams.push(buffer[..len].to_vec());
    }
    drop(connecting);
    endpoint.close(0_u32.into(), b"");
    datagrams
}

fn transport_parameters(mut body: &[u8]) -> Vec<(u64, Vec<u8>)> {
    let mut parameters = Vec::new();
    while !body.is_empty() {
        let id = varint(&mut body);
        let len = varint(&mut body) as usize;
        parameters.push((id, body[..len].to_vec()));
        body = &body[len..];
    }
    parameters
}

fn parameter(parameters: &[(u64, Vec<u8>)], id: u64) -> &[u8] {
    &parameters
        .iter()
        .find(|(i, _)| *i == id)
        .unwrap_or_else(|| panic!("no transport parameter {id:#x}"))
        .1
}

fn parameter_value(parameters: &[(u64, Vec<u8>)], id: u64) -> u64 {
    let mut body = parameter(parameters, id);
    varint(&mut body)
}

/// Reassembles the ClientHello spread over `initials`.
fn reassemble(initials: &[Initial]) -> Vec<u8> {
    let mut pieces: Vec<_> = initials.iter().flat_map(crypto_frames).collect();
    pieces.sort_by_key(|(offset, _)| *offset);
    let mut hello = Vec::new();
    for (offset, data) in pieces {
        assert_eq!(
            offset as usize,
            hello.len(),
            "the pieces cover the hello once"
        );
        hello.extend_from_slice(&data);
    }
    hello
}

#[tokio::test]
async fn chromium_quic_initials_look_like_chromiums() {
    for browser in [Browser::Chrome, Browser::Edge] {
        let datagrams = quic_initials(browser, 2).await;
        let initials: Vec<_> = datagrams
            .iter()
            .map(|datagram| open_initial(datagram))
            .collect();

        for (initial, (number, number_len)) in initials.iter().zip([(1, 1), (2, 2)]) {
            assert_eq!(
                initial.datagram_len,
                usize::from(chromium::QUIC_PACKET_SIZE)
            );
            assert!(initial.trailer.is_empty(), "one packet fills the datagram");
            assert_eq!(initial.dst_cid.len(), 8);
            assert_eq!(initial.src_cid_len, 0);
            assert_eq!(initial.token_len, 0);
            assert_eq!((initial.number, initial.number_len), (number, number_len));
        }
        assert_eq!(initials[0].dst_cid, initials[1].dst_cid);

        for initial in &initials {
            let frames = frames(&initial.payload);
            let pings = frames
                .iter()
                .filter(|frame| matches!(frame, Frame::Ping))
                .count();
            assert!((2..=10).contains(&pings), "{pings} PING frames");
            assert!(frames.iter().any(|frame| matches!(frame, Frame::Padding)));
            assert!(crypto_frames(initial).len() >= 2, "CRYPTO data is cut up");
        }
        // The first packet carries the hello's start and end, the second its middle.
        let mut first = crypto_frames(&initials[0]);
        first.sort_by_key(|(offset, _)| *offset);
        let start: usize = first
            .iter()
            .scan(0, |end, (offset, data)| {
                (*offset as usize == *end).then(|| {
                    *end += data.len();
                    data.len()
                })
            })
            .sum();
        assert!(
            (55..=86).contains(&start),
            "first packet starts with {start} bytes"
        );
        let hello = reassemble(&initials);
        let last = first.last().unwrap();
        assert_eq!(last.0 as usize + last.1.len(), hello.len());

        let hello = Hello::parse(0, &hello);
        assert_eq!(hello.cipher_suites, chromium::QUIC_CIPHER_SUITES);
        let parameters = transport_parameters(hello.extension(QUIC_TRANSPORT_PARAMETERS));
        let ids: BTreeSet<_> = parameters
            .iter()
            .map(|(id, _)| *id)
            .filter(|id| id % 31 != 27)
            .collect();
        assert_eq!(
            ids,
            [0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0f, 0x11, 0x20, 0x3128]
                .into_iter()
                .collect()
        );
        assert_eq!(parameters.len(), ids.len() + 1, "one GREASE parameter");
        for (id, expected) in [
            (0x01, 30_000),
            (0x03, 1472),
            (0x04, 15 << 20),
            (0x05, 6 << 20),
            (0x06, 6 << 20),
            (0x07, 6 << 20),
            (0x08, 100),
            (0x09, 103),
            (0x20, 65536),
        ] {
            assert_eq!(
                parameter_value(&parameters, id),
                expected,
                "transport parameter {id:#x}"
            );
        }
        assert!(parameter(&parameters, 0x0f).is_empty());
        assert_eq!(parameter(&parameters, 0x3128), b"ORIG");
        let versions = parameter(&parameters, 0x11);
        assert_eq!(versions[..4], [0, 0, 0, 1]);
        let available: BTreeSet<_> = versions[4..]
            .as_chunks::<4>()
            .0
            .iter()
            .map(|version| u32::from_be_bytes(*version))
            .collect();
        assert!(available.contains(&1));
        assert!(available
            .iter()
            .any(|version| version & 0x0f0f_0f0f == 0x0a0a_0a0a));
    }
}

#[tokio::test]
async fn firefox_quic_initials_look_like_firefoxs() {
    let datagrams = quic_initials(Browser::Firefox, 2).await;
    let initials: Vec<_> = datagrams
        .iter()
        .map(|datagram| open_initial(datagram))
        .collect();

    let first_number = initials[0].number;
    assert!((1..=1024).contains(&first_number));
    for (index, initial) in initials.iter().enumerate() {
        assert_eq!(initial.datagram_len, usize::from(firefox::QUIC_PACKET_SIZE));
        assert!(
            !initial.trailer.is_empty(),
            "the datagram is padded after the packet"
        );
        assert!(initial.trailer.iter().all(|byte| *byte == 0));
        assert!((8..=20).contains(&initial.dst_cid.len()));
        assert_eq!(initial.src_cid_len, firefox::SOURCE_CID_LEN);
        assert_eq!(initial.number, first_number + index as u64);
        assert!(
            frames(&initial.payload)
                .iter()
                .all(|frame| matches!(frame, Frame::Crypto(..))),
            "no PING or PADDING frames"
        );
    }

    // The first packet carries the hello cut at its server name's middle:
    // the part after the cut, then the part before it, trimmed as neqo's
    // `limit_chunks` does so that the two packets carry half each.
    let hello = reassemble(&initials);
    let name = b"gateway.example.com";
    let start = hello
        .windows(name.len())
        .position(|window| window == name)
        .unwrap();
    let (total, mid) = (hello.len(), start + name.len() / 2);
    let limit = total / 2;
    let (left, right) = if mid <= limit {
        ((0, mid), (total - (limit - mid), total))
    } else if total - mid <= limit {
        ((0, limit - (total - mid)), (mid, total))
    } else {
        ((0, limit / 2), (mid, mid + limit / 2))
    };
    let first: Vec<_> = crypto_frames(&initials[0])
        .into_iter()
        .map(|(offset, data)| (offset as usize, offset as usize + data.len()))
        .collect();
    assert_eq!(first, [right, left], "the first packet slices the hello");
    let second = crypto_frames(&initials[1]);
    assert_eq!(second[0].0 as usize, left.1, "the rest follows in order");

    let hello = Hello::parse(0, &hello);
    let parameters = transport_parameters(hello.extension(QUIC_TRANSPORT_PARAMETERS));
    let ids: Vec<_> = parameters.iter().map(|(id, _)| *id).collect();
    assert_eq!(
        ids,
        [
            0x01,
            0x04,
            0x05,
            0x06,
            0x07,
            0x08,
            0x09,
            0x0b,
            0x0e,
            0x0f,
            0x11,
            0x1d,
            0x20,
            0xff02_de1a
        ],
        "ascending, without GREASE"
    );
    for (id, expected) in [
        (0x01, 30_000),
        (0x04, 24 << 20),
        (0x05, 12 << 20),
        (0x06, 1 << 20),
        (0x07, 1 << 20),
        (0x08, 100),
        (0x09, 100),
        (0x0b, 20),
        (0x0e, 8),
        (0x20, 65535),
        (0xff02_de1a, 1000),
    ] {
        assert_eq!(
            parameter_value(&parameters, id),
            expected,
            "transport parameter {id:#x}"
        );
    }
    assert_eq!(parameter(&parameters, 0x0f).len(), firefox::SOURCE_CID_LEN);
    assert!(parameter(&parameters, 0x1d).is_empty());
    // Firefox's GREASE version and version 1, without the version 2 quinn
    // cannot speak.
    let versions = parameter(&parameters, 0x11);
    assert_eq!(versions.len(), 12);
    assert_eq!(versions[..4], [0, 0, 0, 1]);
    assert_eq!(
        u32::from_be_bytes(versions[4..8].try_into().unwrap()) & 0x0f0f_0f0f,
        0x0a0a_0a0a
    );
    assert_eq!(versions[8..], [0, 0, 0, 1]);
}

#[test]
fn neqo_connection_id_lengths_and_packet_numbers() {
    let lengths: BTreeSet<_> = (0..=255).map(firefox::initial_cid_len).collect();
    assert_eq!(lengths, (8..=20).collect());
    let eights = (0..=255)
        .filter(|random| firefox::initial_cid_len(*random) == 8)
        .count();
    assert!(eights > 128, "8 bytes more than half the time");
    assert_eq!(firefox::first_packet_number([0, 0]), 1);
    assert_eq!(firefox::first_packet_number([0x1f, 224]), 32);
    assert_eq!(firefox::first_packet_number([0x1f, 255]), 32 + (31 << 5));
}

#[tokio::test]
async fn unanswered_initials_are_probed_like_chromes() {
    let started = tokio::time::Instant::now();
    let datagrams = quic_initials(Browser::Chrome, 4).await;
    let initials: Vec<_> = datagrams
        .iter()
        .map(|datagram| open_initial(datagram))
        .collect();
    let numbers: Vec<_> = initials.iter().map(|initial| initial.number).collect();
    assert_eq!(
        numbers,
        [1, 2, 4, 6],
        "one probe per timeout, after a skipped number"
    );
    // The probes resend the first packet's data, then the second's.
    let covered = |initial: &Initial| -> BTreeSet<u64> {
        crypto_frames(initial)
            .into_iter()
            .flat_map(|(offset, data)| offset..offset + data.len() as u64)
            .collect()
    };
    assert_eq!(covered(&initials[2]), covered(&initials[0]));
    assert_eq!(covered(&initials[3]), covered(&initials[1]));
    // Probes follow a 100 ms initial RTT: 300 ms, then 600 ms later.
    assert!(started.elapsed() >= Duration::from_millis(850));
}

#[tokio::test]
async fn unanswered_initials_are_probed_like_firefoxs() {
    let datagrams = quic_initials(Browser::Firefox, 4).await;
    let initials: Vec<_> = datagrams
        .iter()
        .map(|datagram| open_initial(datagram))
        .collect();
    let first = initials[0].number;
    let numbers: Vec<_> = initials
        .iter()
        .map(|initial| initial.number - first)
        .collect();
    assert_eq!(
        numbers,
        [0, 1, 2, 3],
        "both packets are resent on a timeout"
    );
    assert_eq!(crypto_frames(&initials[2]), crypto_frames(&initials[0]));
    assert_eq!(crypto_frames(&initials[3]), crypto_frames(&initials[1]));
}

/// Opens an HTTP/3 connection as `browser` to a raw QUIC server and returns
/// the server's connection, the first two frames of the client's control
/// stream, its stream type, and the client's endpoint and request sender,
/// which keep the connection open.
async fn h3_control(
    browser: Browser,
) -> (
    quinn::Connection,
    Vec<(u64, Vec<u8>)>,
    u8,
    Box<dyn std::any::Any + Send>,
) {
    let mut tls = (*server_config(None)).clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let server = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(crypto)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let address = server.local_addr().unwrap();
    let accepted = tokio::spawn(async move { server.accept().await.unwrap().await.unwrap() });

    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let endpoint = quinn::Endpoint::new(
        browser.quic_endpoint(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    let quic = endpoint
        .connect_with(quic_client_config(browser), address, "gateway.example.com")
        .unwrap()
        .await
        .unwrap();
    let mut builder = h3::client::builder();
    browser.h3_client(&mut builder);
    let (mut driver, requests) = builder
        .build::<_, _, bytes::Bytes>(h3_quinn::Connection::new(quic))
        .await
        .unwrap();
    tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let connection = accepted.await.unwrap();
    let mut control = connection.accept_uni().await.unwrap();
    let mut bytes = Vec::new();
    let mut chunk = [0; 256];
    let mut frames = Vec::new();
    while frames.len() < 2 {
        let len = control.read(&mut chunk).await.unwrap().unwrap();
        bytes.extend_from_slice(&chunk[..len]);
        let mut rest = &bytes[1..];
        frames.clear();
        while !rest.is_empty() {
            let mut probe = rest;
            let kind = varint(&mut probe);
            let len = varint(&mut probe) as usize;
            if probe.len() < len {
                break;
            }
            frames.push((kind, probe[..len].to_vec()));
            rest = &probe[len..];
        }
    }
    (connection, frames, bytes[0], Box::new((endpoint, requests)))
}

fn settings_pairs(mut settings: &[u8]) -> Vec<(u64, u64)> {
    let mut pairs = Vec::new();
    while !settings.is_empty() {
        pairs.push((varint(&mut settings), varint(&mut settings)));
    }
    pairs
}

#[tokio::test]
async fn h3_control_streams_open_like_chromiums() {
    for browser in [Browser::Chrome, Browser::Edge] {
        let (connection, frames, stream_type, _client) = h3_control(browser).await;
        assert_eq!(stream_type, 0, "a control stream");
        let (kind, settings) = &frames[0];
        assert_eq!(*kind, 4);
        let pairs = settings_pairs(settings);
        assert_eq!(pairs[..4], [(1, 65536), (6, 262144), (7, 100), (0x33, 1)]);
        assert_eq!(pairs.len(), 5);
        let (grease, value) = pairs[4];
        assert_eq!((grease - 0x21) % 0x1f, 0);
        assert!((grease - 0x21) / 0x1f <= u64::from(u32::MAX));
        assert!(value <= u64::from(u32::MAX));
        let (kind, payload) = &frames[1];
        assert_eq!((kind - 0x21) % 0x1f, 0, "a GREASE frame follows SETTINGS");
        assert!(payload.len() <= 3);

        let more = tokio::time::timeout(Duration::from_millis(200), connection.accept_uni()).await;
        assert!(more.is_err(), "no QPACK or GREASE streams are opened");
    }
}

#[tokio::test]
async fn h3_control_streams_open_like_firefoxs() {
    use tokio::io::AsyncReadExt as _;

    let (connection, frames, stream_type, _client) = h3_control(Browser::Firefox).await;
    assert_eq!(stream_type, 0, "a control stream");
    let (kind, settings) = &frames[0];
    assert_eq!(*kind, 4);
    assert_eq!(
        settings_pairs(settings),
        [
            (1, 65536),
            (7, 20),
            (0x2b60_3742, 0),
            (0xff_d277, 1),
            (0x33, 1),
            (8, 1)
        ]
    );
    let (kind, payload) = &frames[1];
    assert_eq!((kind - 0x21) % 0x1f, 0, "a GREASE frame follows SETTINGS");
    assert!(payload.is_empty());

    let mut types = BTreeSet::new();
    for _ in 0..2 {
        let mut stream = tokio::time::timeout(Duration::from_secs(2), connection.accept_uni())
            .await
            .expect("Firefox opens its QPACK streams at once")
            .unwrap();
        types.insert(stream.read_u8().await.unwrap());
    }
    assert_eq!(
        types,
        [2, 3].into_iter().collect(),
        "QPACK encoder and decoder"
    );
}

/// The extension types and transport parameters of the ClientHello carried
/// by the Initial packets in `datagrams`, for other modules' tests.
pub(crate) fn sent_quic_hello(datagrams: &[Vec<u8>]) -> (Vec<u16>, Vec<(u64, u64)>) {
    let initials: Vec<_> = datagrams
        .iter()
        .map(|datagram| open_initial(datagram))
        .collect();
    let hello = Hello::parse(0, &reassemble(&initials));
    let parameters = transport_parameters(hello.extension(QUIC_TRANSPORT_PARAMETERS))
        .into_iter()
        .map(|(id, body)| {
            let mut value = body.as_slice();
            let number = if value.is_empty() || body.len() != 1 << (body[0] >> 6) {
                0
            } else {
                varint(&mut value)
            };
            (id, number)
        })
        .collect();
    (hello.types(), parameters)
}

/// The extension types every QUIC hello of `browser` sends.
pub(crate) fn quic_extensions(browser: Browser) -> BTreeSet<u16> {
    match browser {
        Browser::Chrome => chromium::QUIC_EXTENSIONS.into_iter().collect(),
        Browser::Edge => chromium::QUIC_EXTENSIONS
            .into_iter()
            .filter(|typ| *typ != TRUST_ANCHORS)
            .collect(),
        Browser::Firefox => firefox::QUIC_EXTENSIONS.into_iter().collect(),
    }
}

fn client_config_with_evasion(
    browser: Browser,
    quic: bool,
    evasion: porta_wire::evasion::EvasionConfig,
) -> Arc<rustls::ClientConfig> {
    Arc::new(browser.tls_with_evasion(
        &crate::tls::config(None, None, true).unwrap(),
        quic,
        evasion,
    ))
}

#[test]
fn evasion_default_preserves_browser_hello_and_tier2_modifies_sni_and_padding() {
    use porta_wire::evasion::{EvasionConfig, TlsSniMode};

    const SERVER_NAME: u16 = 0x0000;
    const PADDING: u16 = 0x0015;

    for browser in Browser::ALL {
        // Default evasion must preserve the browser's exact extension set and SNI.
        let baseline = new_tcp_hello(browser);
        let default_evasion = tcp_hello(
            &mut ClientConnection::new(
                client_config_with_evasion(browser, false, EvasionConfig::default()),
                server_name(),
            )
            .unwrap(),
        );
        assert_eq!(baseline.real_types(), default_evasion.real_types());
        assert_eq!(
            baseline.extension(SERVER_NAME),
            default_evasion.extension(SERVER_NAME)
        );
        assert!(!default_evasion.has(PADDING));

        // TlsSniMode::Omit strips extension 0x0000 and still completes a TLS handshake.
        let omit_cfg = EvasionConfig {
            tls_sni_mode: TlsSniMode::Omit,
            ..Default::default()
        };
        let mut client = ClientConnection::new(
            client_config_with_evasion(browser, false, omit_cfg),
            server_name(),
        )
        .unwrap();
        let mut server = ServerConnection::new(server_config(None)).unwrap();
        let hellos = handshake(&mut client, &mut server);
        assert_eq!(hellos.len(), 1);
        assert!(!hellos[0].has(SERVER_NAME), "{browser} should omit SNI");

        // TlsSniMode::TrailingDot appends '.' to the SNI hostname.
        let dot_cfg = EvasionConfig {
            tls_sni_mode: TlsSniMode::TrailingDot,
            ..Default::default()
        };
        let dot_hello = tcp_hello(
            &mut ClientConnection::new(
                client_config_with_evasion(browser, false, dot_cfg),
                server_name(),
            )
            .unwrap(),
        );
        let sni_ext = dot_hello.extension(SERVER_NAME);
        let name_len = usize::from(u16::from_be_bytes([sni_ext[3], sni_ext[4]]));
        assert_eq!(&sni_ext[5..5 + name_len], b"gateway.example.com.");

        // RFC 7685 tls_padding inserts an exact zero-filled 0x0015 extension and completes handshake.
        let pad_cfg = EvasionConfig {
            tls_padding: 256,
            ..Default::default()
        };
        let mut client = ClientConnection::new(
            client_config_with_evasion(browser, false, pad_cfg),
            server_name(),
        )
        .unwrap();
        let mut server = ServerConnection::new(server_config(None)).unwrap();
        let hellos = handshake(&mut client, &mut server);
        assert_eq!(hellos.len(), 1);
        assert_eq!(hellos[0].extension(PADDING), vec![0u8; 256].as_slice());
    }
}

#[tokio::test]
async fn quic_decoy_crypto_emits_bounded_leading_decoy_for_all_browsers() {
    use porta_wire::evasion::{EvasionConfig, QuicEvasionMode};

    for browser in Browser::ALL {
        let evasion = EvasionConfig {
            quic_evasion: QuicEvasionMode::DecoyCrypto,
            ..Default::default()
        };
        let tls = browser.tls_with_evasion(
            &crate::tls::config(None, None, true).unwrap(),
            true,
            evasion,
        );
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(1 << 20));
        browser.quic_client_with_idle_and_decoy(
            &mut config,
            &mut transport,
            quinn::VarInt::from_u32(30_000).into(),
            true,
        );
        config.transport_config(Arc::new(transport));

        let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let endpoint = quinn::Endpoint::new(
            browser.quic_endpoint(),
            None,
            socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        let connecting = endpoint
            .connect_with(config, server.local_addr().unwrap(), "gateway.example.com")
            .unwrap();
        let mut datagrams = Vec::new();
        let mut buffer = [0; 2048];
        while datagrams.len() < 2 {
            let len = server.recv(&mut buffer).await.unwrap();
            datagrams.push(buffer[..len].to_vec());
        }
        drop(connecting);
        endpoint.close(0_u32.into(), b"");

        let initials: Vec<_> = datagrams.iter().map(|d| open_initial(d)).collect();
        let first_frames = crypto_frames(&initials[0]);
        assert!(
            first_frames.len() >= 2,
            "{browser}: expected decoy plus real CRYPTO frames in packet 1"
        );
        // The first CRYPTO frame in packet 1 must be the decoy at an out-of-order offset.
        let (decoy_offset, decoy_data) = &first_frames[0];
        assert!(
            (24..=48).contains(&decoy_data.len()),
            "{browser}: decoy length {} out of 24..=48",
            decoy_data.len()
        );
        assert!(
            *decoy_offset as usize + decoy_data.len() <= 12_288,
            "{browser}: decoy end exceeds 12 KiB safe margin"
        );
        // Reassembling all remaining CRYPTO frames (excluding the decoy) must yield a valid ClientHello.
        let mut real_pieces: Vec<(u64, Vec<u8>)> = initials
            .iter()
            .flat_map(crypto_frames)
            .filter(|(offset, _)| *offset != *decoy_offset)
            .collect();
        real_pieces.sort_by_key(|(offset, _)| *offset);
        let mut real_hello = Vec::new();
        for (offset, data) in real_pieces {
            assert_eq!(
                offset as usize,
                real_hello.len(),
                "{browser}: real CRYPTO gap"
            );
            real_hello.extend_from_slice(&data);
        }
        assert!(
            *decoy_offset as usize >= real_hello.len() * 2 + 1024,
            "{browser}: decoy offset {} too close to ClientHello length {}",
            decoy_offset,
            real_hello.len()
        );
        let parsed = Hello::parse(0, &real_hello);
        assert_eq!(parsed.extension(ALPN), b"\x00\x03\x02h3");
    }
}
