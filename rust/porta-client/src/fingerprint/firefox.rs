//! Firefox 161, with NSS for TLS and neqo for QUIC.

use std::sync::Arc;
use std::time::Duration;

use rand::rngs::StdRng;
use rand::RngExt as _;
use rustls::client::ClientHelloParts;

use super::*;

pub(super) const TCP_CIPHER_SUITES: [u16; 15] = [
    0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc013, 0xc014, 0x009c,
    0x009d, 0x002f, 0x0035,
];
pub(super) const QUIC_CIPHER_SUITES: [u16; 3] = [0x1301, 0x1303, 0x1302];

/// Groups after the ones rustls offers: Firefox also lists P-521.
const SECP521R1: u16 = 0x0019;
/// Firefox's third key share, for P-256.
const SECP256R1: u16 = 0x0017;

pub(super) const TCP_SIGNATURE_ALGORITHMS: [u16; 11] = [
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
];
pub(super) const QUIC_SIGNATURE_ALGORITHMS: [u16; 11] = [
    0x0403, 0x0503, 0x0603, 0x0203, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0201,
];
/// Delegated credentials for ECDSA P-256, P-384, P-521 and SHA-1.
const DELEGATED_CREDENTIAL_ALGORITHMS: [u16; 4] = [0x0403, 0x0503, 0x0603, 0x0203];
/// Records up to 2^14 bytes plus the content type.
const RECORD_SIZE: u16 = 0x4001;
/// NSS's GREASE Encrypted Client Hello payload, the same for any server name.
const ECH_PAYLOAD: usize = 240;

/// Extensions of a TCP hello, in Firefox's fixed order.
pub(super) const TCP_EXTENSIONS: [u16; 17] = [
    SERVER_NAME,
    EXTENDED_MASTER_SECRET,
    RENEGOTIATION_INFO,
    SUPPORTED_GROUPS,
    EC_POINT_FORMATS,
    SESSION_TICKET,
    ALPN,
    STATUS_REQUEST,
    DELEGATED_CREDENTIALS,
    SIGNED_CERTIFICATE_TIMESTAMP,
    KEY_SHARE,
    SUPPORTED_VERSIONS,
    SIGNATURE_ALGORITHMS,
    PSK_KEY_EXCHANGE_MODES,
    RECORD_SIZE_LIMIT,
    COMPRESS_CERTIFICATE,
    ENCRYPTED_CLIENT_HELLO,
];
/// Extensions of a QUIC hello: shuffled, then the transport parameters and
/// Encrypted Client Hello.
pub(super) const QUIC_EXTENSIONS: [u16; 15] = [
    SERVER_NAME,
    EXTENDED_MASTER_SECRET,
    RENEGOTIATION_INFO,
    SUPPORTED_GROUPS,
    ALPN,
    STATUS_REQUEST,
    DELEGATED_CREDENTIALS,
    KEY_SHARE,
    SUPPORTED_VERSIONS,
    SIGNATURE_ALGORITHMS,
    PSK_KEY_EXCHANGE_MODES,
    RECORD_SIZE_LIMIT,
    COMPRESS_CERTIFICATE,
    QUIC_TRANSPORT_PARAMETERS,
    ENCRYPTED_CLIENT_HELLO,
];
/// Extensions rustls offers over QUIC that Firefox's QUIC hello does not.
const QUIC_OMITTED: [u16; 1] = [EC_POINT_FORMATS];

/// neqo's transport parameter for reliable stream resets.
const RESET_STREAM_AT: u32 = 0x1d;
/// The ACK frequency draft's `min_ack_delay`, at its current codepoint.
const MIN_ACK_DELAY: u32 = 0xff02_de1a;
/// neqo's QUIC packets, sized for any path.
pub(super) const QUIC_PACKET_SIZE: u16 = 1252;
/// Firefox's source connection IDs.
pub(super) const SOURCE_CID_LEN: usize = 3;

/// SETTINGS `1:65536;2:0;4:131072;5:16384`, a connection WINDOW_UPDATE of
/// 12517377 for a 12 MiB connection window, and requests from stream 3.
pub(super) fn h2_client() -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder
        .header_table_size(64 << 10)
        .enable_push(false)
        .initial_window_size(128 << 10)
        .max_frame_size(16 << 10)
        .initial_connection_window_size(12 << 20)
        .initial_stream_id(3);
    builder
}

/// Pseudo-headers in the order `:method`, `:path`, `:authority`, `:scheme`,
/// a dependency on the root with weight 42, and the stream's announced
/// 128 KiB window grown to 12 MiB once the request is sent.
pub(super) const H2_HEADERS: h2::ext::HeadersLayout = {
    use h2::ext::PseudoHeader::*;
    h2::ext::HeadersLayout {
        pseudo_order: [Method, Path, Authority, Scheme],
        priority: Some(h2::ext::HeadersPriority {
            dependency: 0,
            weight: 42,
            exclusive: false,
        }),
        stream_window_increment: Some((12 << 20) - (128 << 10)),
    }
};

/// SETTINGS `1:65536;7:20`, draft WebTransport off, both HTTP/3 Datagram
/// codepoints and Extended CONNECT, then a GREASE frame, with the QPACK
/// streams opened at once.
pub(super) fn h3_client(builder: &mut h3::client::Builder) {
    let layout = h3::ControlLayout::new(&[
        (1, 64 << 10),
        (7, 20),
        (0x2b60_3742, 0),
        (0xff_d277, 1),
        (0x33, 1),
        (8, 1),
    ])
    .expect("Firefox's SETTINGS fit")
    .grease_frame(Some(h3::GreaseFrame::Wide))
    .qpack_streams(true);
    builder.control_layout(layout);
}

/// Three-byte source connection IDs, no greased QUIC bit and no advertised
/// UDP payload limit.
pub(super) fn quic_endpoint() -> quinn::EndpointConfig {
    let mut endpoint = quinn::EndpointConfig::default();
    endpoint
        .cid_generator(|| {
            Box::new(quinn_proto::RandomConnectionIdGenerator::new(
                SOURCE_CID_LEN,
            ))
        })
        .grease_quic_bit(false);
    endpoint
        .max_udp_payload_size(65527)
        .expect("the QUIC maximum is a valid UDP payload size");
    endpoint
}

/// neqo's initial destination connection ID, transport parameters and
/// Initial packets.
pub(super) fn quic_client(
    config: &mut quinn::ClientConfig,
    transport: &mut quinn::TransportConfig,
) -> quinn_proto::HandshakeShape {
    config.initial_dst_cid_provider(Arc::new(|| {
        let mut rng = rand::rng();
        let id: [u8; 20] = rng.random();
        quinn_proto::ConnectionId::new(&id[..initial_cid_len(rng.random())])
    }));
    transport
        .max_idle_timeout(Some(
            quinn::VarInt::from_u32(super::BROWSER_IDLE_TIMEOUT_MS).into(),
        ))
        .receive_window(quinn::VarInt::from_u32(24 << 20))
        .stream_receive_window(quinn::VarInt::from_u32(12 << 20))
        .remote_stream_receive_window(Some(quinn::VarInt::from_u32(1 << 20)))
        .max_concurrent_bidi_streams(quinn::VarInt::from_u32(100))
        .max_concurrent_uni_streams(quinn::VarInt::from_u32(100))
        .initial_rtt(Duration::from_millis(100))
        .initial_mtu(QUIC_PACKET_SIZE)
        .min_mtu(QUIC_PACKET_SIZE);
    quic_handshake(&mut rand::rng())
}

/// neqo's initial destination connection ID length: 8 more than half the
/// time, otherwise up to 20.
pub(super) fn initial_cid_len(random: u8) -> usize {
    usize::from(8.max(5 + (random & (random >> 4))))
}

/// neqo's first packet number: mostly below 32 but one time in eight up to
/// about 1000, and never 0.
pub(super) fn first_packet_number(random: [u8; 2]) -> u64 {
    u64::from(random[0] & 0x1f) + (u64::from(random[1].saturating_sub(224)) << 5) + 1
}

/// Firefox's transport parameters, in ascending order and without GREASE,
/// and its Initial packets: SNI slicing and padding after the packets.
fn quic_handshake(rng: &mut impl rand::Rng) -> quinn_proto::HandshakeShape {
    // Version 1 chosen; a GREASE version and version 1 available. Firefox
    // also lists version 2, but a server that negotiates compatible versions
    // would then switch to it, which quinn does not speak.
    let grease = (rng.next_u32() & 0xf0f0_f0f0) | 0x0a0a_0a0a;
    let versions: Vec<u8> = [1, grease, 1]
        .into_iter()
        .flat_map(u32::to_be_bytes)
        .collect();
    let mut min_ack_delay = Vec::new();
    // One millisecond, as a two-byte QUIC varint.
    min_ack_delay.extend_from_slice(&(0x4000_u16 | 1000).to_be_bytes());
    let mut shape = quinn_proto::HandshakeShape::default();
    shape
        .extra_transport_parameter(
            quinn::VarInt::from_u32(super::chromium::VERSION_INFORMATION),
            versions,
        )
        .and_then(|shape| {
            shape.extra_transport_parameter(quinn::VarInt::from_u32(RESET_STREAM_AT), Vec::new())
        })
        .and_then(|shape| {
            shape.extra_transport_parameter(quinn::VarInt::from_u32(MIN_ACK_DELAY), min_ack_delay)
        })
        .and_then(|shape| shape.initial_packet_numbers(first_packet_number(rng.random()), vec![]))
        .and_then(|shape| shape.max_ack_delay(Some(quinn::VarInt::from_u32(20))))
        .and_then(|shape| shape.active_connection_id_limit(Some(quinn::VarInt::from_u32(8))))
        .expect("Firefox's handshake shape is within bounds")
        .omit_min_ack_delay(true)
        .omit_grease_transport_parameter(true)
        .sorted_transport_parameters(true)
        .sni_slicing(true)
        .pad_initial_datagrams_after_packets(true);
    shape
}

/// Bodies built the same way over TCP and QUIC; `p256` is the third key
/// share, absent from a retry.
fn shared(
    typ: u16,
    rustls: Option<&[u8]>,
    rng: &mut StdRng,
    p256: Option<&[u8]>,
) -> Option<Vec<u8>> {
    match typ {
        SUPPORTED_GROUPS => {
            rustls.map(|body| u16_list(2, u16_values(body, 2).chain(std::iter::once(SECP521R1))))
        }
        KEY_SHARE => rustls.map(|body| match p256 {
            Some(share) => add_key_share(body, SECP256R1, share, false),
            None => body.to_vec(),
        }),
        DELEGATED_CREDENTIALS => Some(u16_list(2, DELEGATED_CREDENTIAL_ALGORITHMS)),
        RECORD_SIZE_LIMIT => Some(RECORD_SIZE.to_be_bytes().to_vec()),
        RENEGOTIATION_INFO => Some(vec![0]),
        EXTENDED_MASTER_SECRET => Some(Vec::new()),
        // OCSP with no responder IDs or request extensions.
        STATUS_REQUEST => Some(
            rustls
                .map(<[u8]>::to_vec)
                .unwrap_or_else(|| vec![1, 0, 0, 0, 0]),
        ),
        ENCRYPTED_CLIENT_HELLO => Some(ech_grease(rng, ECH_PAYLOAD)),
        _ => rustls.map(<[u8]>::to_vec),
    }
}

pub(super) fn customize_tcp(hello: &mut ClientHelloParts, rng: &mut StdRng) {
    hello.cipher_suites = TCP_CIPHER_SUITES.to_vec();
    let p256 = p256_share(hello);
    hello.extensions = shape(
        hello,
        rng,
        &TCP_EXTENSIONS,
        false,
        1,
        &[],
        |typ, rustls, rng| match typ {
            SIGNATURE_ALGORITHMS => Some(u16_list(2, TCP_SIGNATURE_ALGORITHMS)),
            // zlib and Brotli (matching the cert decompressors installed in rustls).
            COMPRESS_CERTIFICATE => Some(vec![4, 0, 1, 0, 2]),
            SIGNED_CERTIFICATE_TIMESTAMP | SESSION_TICKET => {
                Some(rustls.map(<[u8]>::to_vec).unwrap_or_default())
            }
            EC_POINT_FORMATS => Some(rustls.map(<[u8]>::to_vec).unwrap_or_else(|| vec![1, 0])),
            _ => shared(typ, rustls, rng, p256.as_deref()),
        },
    );
}

pub(super) fn customize_quic(hello: &mut ClientHelloParts, rng: &mut StdRng) {
    hello.cipher_suites = QUIC_CIPHER_SUITES.to_vec();
    let p256 = p256_share(hello);
    hello.extensions = shape(
        hello,
        rng,
        &QUIC_EXTENSIONS,
        true,
        2,
        &QUIC_OMITTED,
        |typ, rustls, rng| match typ {
            SIGNATURE_ALGORITHMS => Some(u16_list(2, QUIC_SIGNATURE_ALGORITHMS)),
            // zlib and Brotli (matching the cert decompressors installed in rustls).
            COMPRESS_CERTIFICATE => Some(vec![4, 0, 1, 0, 2]),
            _ => shared(typ, rustls, rng, p256.as_deref()),
        },
    );
}

/// Firefox's third key share, a P-256 key exchange that rustls completes if
/// the server picks it; a retry or resumed-group prediction that already
/// placed P-256 in `KEY_SHARE` must not emit a duplicate P-256 entry.
fn p256_share(hello: &mut ClientHelloParts) -> Option<Vec<u8>> {
    if hello.is_retry()
        || hello
            .extension(KEY_SHARE)
            .is_some_and(|body| super::key_share_has_group(body, SECP256R1))
    {
        return None;
    }
    hello
        .start_key_exchange(rustls::crypto::aws_lc_rs::kx_group::SECP256R1)
        .ok()
}
