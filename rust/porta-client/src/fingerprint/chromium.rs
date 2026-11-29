//! Chrome 158 and Edge 158, whose handshakes differ only in that Edge sends
//! no Trust Anchor IDs.

use std::sync::Arc;
use std::time::Duration;

use rand::rngs::StdRng;
use rand::seq::SliceRandom as _;
use rand::{Rng as _, RngExt as _};
use rustls::client::ClientHelloParts;

use super::*;

/// Cipher suites over TCP, after a leading GREASE value.
pub(super) const TCP_CIPHER_SUITES: [u16; 15] = [
    0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035,
];
pub(super) const QUIC_CIPHER_SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];

/// Signature algorithms over TCP, after a leading GREASE value: ML-DSA,
/// then ECDSA, RSA-PSS and PKCS#1 by strength.
pub(super) const TCP_SIGNATURE_ALGORITHMS: [u16; 11] = [
    0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];
/// Chrome's QUIC stack has its own list, without ML-DSA but with
/// `rsa_pkcs1_sha1`, which rustls never accepts in TLS 1.3.
pub(super) const QUIC_SIGNATURE_ALGORITHMS: [u16; 9] = [
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
];

/// Extensions of a TCP hello, shuffled between two GREASE extensions.
pub(super) const TCP_EXTENSIONS: [u16; 17] = [
    SERVER_NAME,
    EXTENDED_MASTER_SECRET,
    RENEGOTIATION_INFO,
    SUPPORTED_GROUPS,
    EC_POINT_FORMATS,
    SESSION_TICKET,
    ALPN,
    STATUS_REQUEST,
    SIGNATURE_ALGORITHMS,
    SIGNED_CERTIFICATE_TIMESTAMP,
    KEY_SHARE,
    PSK_KEY_EXCHANGE_MODES,
    SUPPORTED_VERSIONS,
    COMPRESS_CERTIFICATE,
    APPLICATION_SETTINGS,
    ENCRYPTED_CLIENT_HELLO,
    TRUST_ANCHORS,
];
/// Extensions of a QUIC hello, shuffled, with no GREASE.
pub(super) const QUIC_EXTENSIONS: [u16; 12] = [
    SERVER_NAME,
    SUPPORTED_GROUPS,
    ALPN,
    SIGNATURE_ALGORITHMS,
    KEY_SHARE,
    PSK_KEY_EXCHANGE_MODES,
    SUPPORTED_VERSIONS,
    COMPRESS_CERTIFICATE,
    APPLICATION_SETTINGS,
    QUIC_TRANSPORT_PARAMETERS,
    ENCRYPTED_CLIENT_HELLO,
    TRUST_ANCHORS,
];
/// Extensions rustls offers over TCP that Chrome's QUIC stack does not.
pub(super) const QUIC_OMITTED: [u16; 3] =
    [EXTENDED_MASTER_SECRET, STATUS_REQUEST, EC_POINT_FORMATS];

/// Chrome's Trust Anchor IDs (draft-ietf-tls-trust-anchor-ids) for its root
/// store, sent unchanged on every connection.
pub(super) const TRUST_ANCHOR_IDS: &str =
    "00b80582df1302010582df1302060582df13020d0582df13020e0582df13020f\
    0582df1302120582df1302130582df13021408839a648c9b2d010708839a648c9b2d010808839a648c9b2d0109\
    08839a648c9b2d010a08839a648c9b2d010b08839a648c9b2d010c08839a648c9b2d010d08839a648c9b2d0112\
    08839a648c9b2d011304d679090104d679090404d679090504d679090604d679090704d679090804d679090a04\
    d679090b04d679090c04d679090d04d679090f";

/// Chrome's `google_connection_options` transport parameter.
const GOOGLE_CONNECTION_OPTIONS: u32 = 0x3128;
/// The RFC 9368 `version_information` transport parameter.
pub(super) const VERSION_INFORMATION: u32 = 0x11;
/// The size of Chrome's QUIC packets before path MTU discovery.
pub(super) const QUIC_PACKET_SIZE: u16 = 1250;

/// SETTINGS `1:65536;2:0;4:6291456;6:262144`, then a connection
/// WINDOW_UPDATE of 15663105 for a 15 MiB connection window.
pub(super) fn h2_client() -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder
        .header_table_size(64 << 10)
        .enable_push(false)
        .initial_window_size(6 << 20)
        .max_header_list_size(256 << 10)
        .initial_connection_window_size(15 << 20);
    builder
}

/// Pseudo-headers in the order `:method`, `:authority`, `:scheme`, `:path`,
/// and an exclusive dependency on the root with weight 256.
pub(super) const H2_HEADERS: h2::ext::HeadersLayout = {
    use h2::ext::PseudoHeader::*;
    h2::ext::HeadersLayout {
        pseudo_order: [Method, Authority, Scheme, Path],
        priority: Some(h2::ext::HeadersPriority {
            dependency: 0,
            weight: 256,
            exclusive: true,
        }),
        stream_window_increment: None,
    }
};

/// SETTINGS `1:65536;6:262144;7:100;51:1` and a GREASE setting, then a
/// GREASE frame, with the QPACK streams left unopened. Extended CONNECT
/// needs only the gateway's setting, so like Chrome the client does not send
/// its own.
pub(super) fn h3_client(builder: &mut h3::client::Builder) {
    let layout = h3::ControlLayout::new(&[(1, 64 << 10), (6, 256 << 10), (7, 100), (0x33, 1)])
        .expect("Chrome's SETTINGS fit")
        .grease_setting(true)
        .grease_frame(Some(h3::GreaseFrame::Short));
    builder.control_layout(layout);
}

/// Empty source connection IDs, as Chrome's, and no greased QUIC bit.
pub(super) fn quic_endpoint() -> quinn::EndpointConfig {
    let mut endpoint = quinn::EndpointConfig::default();
    endpoint
        .cid_generator(|| Box::new(quinn_proto::RandomConnectionIdGenerator::new(0)))
        .grease_quic_bit(false);
    endpoint
}

/// An 8-byte initial destination connection ID and Chrome's transport
/// parameters and Initial packets.
pub(super) fn quic_client(
    config: &mut quinn::ClientConfig,
    transport: &mut quinn::TransportConfig,
) -> quinn_proto::HandshakeShape {
    config.initial_dst_cid_provider(Arc::new(|| {
        let mut id = [0; 8];
        rand::rng().fill_bytes(&mut id);
        quinn_proto::ConnectionId::new(&id)
    }));
    transport
        .max_idle_timeout(Some(
            quinn::VarInt::from_u32(super::BROWSER_IDLE_TIMEOUT_MS).into(),
        ))
        .receive_window(quinn::VarInt::from_u32(15 << 20))
        .stream_receive_window(quinn::VarInt::from_u32(6 << 20))
        .max_concurrent_bidi_streams(quinn::VarInt::from_u32(100))
        .max_concurrent_uni_streams(quinn::VarInt::from_u32(103))
        .initial_rtt(Duration::from_millis(100))
        .initial_mtu(QUIC_PACKET_SIZE)
        .min_mtu(QUIC_PACKET_SIZE);
    quic_handshake(&mut rand::rng())
}

/// Chrome's extra transport parameters and Initial packets: numbered from 1
/// with the second encoded in two bytes, chaos protection, and one probe per
/// probe timeout after a skipped packet number.
fn quic_handshake(rng: &mut impl rand::Rng) -> quinn_proto::HandshakeShape {
    // Version 1 chosen, with version 1 and a GREASE version available in
    // either order.
    let grease = (rng.next_u32() & 0xf0f0_f0f0) | 0x0a0a_0a0a;
    let mut available = [1, grease];
    available.shuffle(rng);
    let versions: Vec<u8> = std::iter::once(1)
        .chain(available)
        .flat_map(u32::to_be_bytes)
        .collect();
    let mut shape = quinn_proto::HandshakeShape::default();
    shape
        .extra_transport_parameter(quinn::VarInt::from_u32(VERSION_INFORMATION), versions)
        .and_then(|shape| {
            shape.extra_transport_parameter(
                quinn::VarInt::from_u32(GOOGLE_CONNECTION_OPTIONS),
                b"ORIG".to_vec(),
            )
        })
        .and_then(|shape| shape.initial_packet_numbers(1, vec![1, 2]))
        .expect("Chrome's handshake shape is within bounds")
        .omit_min_ack_delay(true)
        .max_datagram_frame_size(Some(quinn::VarInt::from_u32(65536)))
        .chaos_protection(true)
        .single_initial_probe(true);
    shape
}

/// A GREASE value of the form `0x?a?a` (RFC 8701).
fn grease(rng: &mut StdRng) -> u16 {
    u16::from(rng.random::<u8>() & 0xf0 | 0x0a) * 0x0101
}

/// A GREASE Encrypted Client Hello as BoringSSL builds it, with a payload of
/// 128 to 224 bytes in steps of 32, plus the AEAD tag.
fn chromium_ech(rng: &mut StdRng) -> Vec<u8> {
    let payload = 32 * rng.random_range(4..=7) + 16;
    ech_grease(rng, payload)
}

pub(super) fn customize_tcp(hello: &mut ClientHelloParts, rng: &mut StdRng, trust_anchors: bool) {
    // Each GREASE position draws its own value, and the key share's GREASE
    // group repeats the supported groups' one.
    let suite = grease(rng);
    let group = grease(rng);
    let first = grease(rng);
    let mut last = grease(rng);
    if last == first {
        last ^= 0x1010;
    }
    let version = grease(rng);
    let algorithm = grease(rng);

    hello.cipher_suites = std::iter::once(suite).chain(TCP_CIPHER_SUITES).collect();
    let retry = hello.is_retry();
    let mut extensions =
        shape(
            hello,
            rng,
            &TCP_EXTENSIONS,
            true,
            0,
            &[],
            |typ, rustls, rng| match typ {
                SUPPORTED_GROUPS => rustls
                    .map(|body| u16_list(2, std::iter::once(group).chain(u16_values(body, 2)))),
                KEY_SHARE if retry => rustls.map(<[u8]>::to_vec),
                // BoringSSL's GREASE key share holds a single zero byte.
                KEY_SHARE => rustls.map(|body| add_key_share(body, group, &[0], true)),
                SUPPORTED_VERSIONS => rustls
                    .map(|body| u16_list(1, std::iter::once(version).chain(u16_values(body, 1)))),
                SIGNATURE_ALGORITHMS => Some(u16_list(
                    2,
                    std::iter::once(algorithm).chain(TCP_SIGNATURE_ALGORITHMS),
                )),
                RENEGOTIATION_INFO => Some(vec![0]),
                SIGNED_CERTIFICATE_TIMESTAMP => Some(Vec::new()),
                EXTENDED_MASTER_SECRET | SESSION_TICKET => {
                    Some(rustls.map(<[u8]>::to_vec).unwrap_or_default())
                }
                // OCSP with no responder IDs or request extensions.
                STATUS_REQUEST => Some(
                    rustls
                        .map(<[u8]>::to_vec)
                        .unwrap_or_else(|| vec![1, 0, 0, 0, 0]),
                ),
                EC_POINT_FORMATS => Some(rustls.map(<[u8]>::to_vec).unwrap_or_else(|| vec![1, 0])),
                _ => shared(typ, rustls, rng, trust_anchors),
            },
        );
    extensions.insert(0, (first, Vec::new()));
    extensions.push((last, vec![0]));
    hello.extensions = extensions;
}

pub(super) fn customize_quic(hello: &mut ClientHelloParts, rng: &mut StdRng, trust_anchors: bool) {
    hello.cipher_suites = QUIC_CIPHER_SUITES.to_vec();
    hello.extensions = shape(
        hello,
        rng,
        &QUIC_EXTENSIONS,
        true,
        0,
        &QUIC_OMITTED,
        |typ, rustls, rng| match typ {
            SIGNATURE_ALGORITHMS => Some(u16_list(2, QUIC_SIGNATURE_ALGORITHMS)),
            _ => shared(typ, rustls, rng, trust_anchors),
        },
    );
}

/// Bodies built the same way over TCP and QUIC.
fn shared(
    typ: u16,
    rustls: Option<&[u8]>,
    rng: &mut StdRng,
    trust_anchors: bool,
) -> Option<Vec<u8>> {
    match typ {
        APPLICATION_SETTINGS => alps(rustls?),
        ENCRYPTED_CLIENT_HELLO => Some(chromium_ech(rng)),
        TRUST_ANCHORS => trust_anchors
            .then(|| hex::decode(TRUST_ANCHOR_IDS).expect("the trust anchor IDs are hex")),
        _ => rustls.map(<[u8]>::to_vec),
    }
}
