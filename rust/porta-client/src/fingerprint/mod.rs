//! Browser-like client handshakes.
//!
//! Porta's gateway connections open as a browser's do, from values captured
//! from the browsers' own connections on Linux: Chrome 158, Edge 158 and
//! Firefox 161. Each profile covers the TLS client hello over TCP and over
//! QUIC, the QUIC transport parameters and Initial packets, and the HTTP/2
//! and HTTP/3 connection openings; the transports apply them.
//!
//! Every random choice for a hello is drawn from a generator keyed by a
//! process secret and the hello's client random. A second hello after a
//! HelloRetryRequest reuses the client random, so it repeats the first
//! hello's choices, while observers cannot predict them from the random.

mod chromium;
mod firefox;
#[cfg(test)]
pub(crate) mod tests;

use std::fmt;
use std::str::FromStr;
use std::sync::{Arc, OnceLock};

use rand::rngs::StdRng;
use rand::seq::SliceRandom as _;
use rand::{Rng as _, RngExt as _, SeedableRng as _};
use rustls::client::{ClientHelloCustomizer, ClientHelloParts};
use sha2::{Digest as _, Sha256};

const SERVER_NAME: u16 = 0x0000;
const STATUS_REQUEST: u16 = 0x0005;
const SUPPORTED_GROUPS: u16 = 0x000a;
const EC_POINT_FORMATS: u16 = 0x000b;
const SIGNATURE_ALGORITHMS: u16 = 0x000d;
const ALPN: u16 = 0x0010;
const SIGNED_CERTIFICATE_TIMESTAMP: u16 = 0x0012;
const EXTENDED_MASTER_SECRET: u16 = 0x0017;
const COMPRESS_CERTIFICATE: u16 = 0x001b;
const RECORD_SIZE_LIMIT: u16 = 0x001c;
const DELEGATED_CREDENTIALS: u16 = 0x0022;
const SESSION_TICKET: u16 = 0x0023;
const SUPPORTED_VERSIONS: u16 = 0x002b;
const PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
const KEY_SHARE: u16 = 0x0033;
const QUIC_TRANSPORT_PARAMETERS: u16 = 0x0039;
const APPLICATION_SETTINGS: u16 = 0x44cd;
const TRUST_ANCHORS: u16 = 0xca34;
const ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
const RENEGOTIATION_INFO: u16 = 0xff01;

/// The QUIC idle timeout every browser advertises, in milliseconds.
const BROWSER_IDLE_TIMEOUT_MS: u32 = 30_000;

/// The browser whose handshakes a client copies.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Browser {
    #[default]
    Chrome,
    Edge,
    Firefox,
}

impl Browser {
    pub const ALL: [Self; 3] = [Self::Chrome, Self::Edge, Self::Firefox];

    /// The browser most common on this platform: Edge on Windows, Firefox
    /// on Linux desktops and servers, Chrome elsewhere.
    pub fn platform_default() -> Self {
        if cfg!(windows) {
            Self::Edge
        } else if cfg!(all(target_os = "linux", not(target_os = "android"))) {
            Self::Firefox
        } else {
            Self::Chrome
        }
    }

    /// Parses `auto`, or empty, as the platform default, or a browser name.
    pub fn parse_setting(value: &str) -> Result<Self, ParseBrowserError> {
        match value.trim() {
            "" | "auto" => Ok(Self::platform_default()),
            other => other.parse(),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Edge => "edge",
            Self::Firefox => "firefox",
        }
    }

    /// Prepares `base` for one TLS connection of this browser, over QUIC or
    /// over TCP, with optional ClientHello evasion mutations (SNI omit /
    /// trailing-dot / RFC 7685 padding). When `evasion.is_hello_default()` is
    /// true, the produced ClientHello is byte-for-byte identical to
    /// [`Self::tls`].
    pub(crate) fn tls_with_evasion(
        self,
        base: &rustls::ClientConfig,
        quic: bool,
        evasion: porta_wire::evasion::EvasionConfig,
    ) -> rustls::ClientConfig {
        let mut config = base.clone();
        config.alpn_protocols = if quic {
            vec![b"h3".to_vec()]
        } else {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        };
        config.cert_decompressors = match self {
            Self::Chrome | Self::Edge => vec![rustls::compress::BROTLI_DECOMPRESSOR],
            // Firefox also offers zstd, which no gateway uses.
            Self::Firefox => vec![
                rustls::compress::ZLIB_DECOMPRESSOR,
                rustls::compress::BROTLI_DECOMPRESSOR,
            ],
        };
        config.client_hello_customizer = Some(Arc::new(Hello(self, evasion)));
        config
    }

    /// Prepares `base` for one TLS connection of this browser, over QUIC or
    /// over TCP.
    pub(crate) fn tls(self, base: &rustls::ClientConfig, quic: bool) -> rustls::ClientConfig {
        self.tls_with_evasion(base, quic, porta_wire::evasion::EvasionConfig::default())
    }

    /// Prepares `base` for an HTTP/1.1 TLS connection (such as a `wss://`
    /// WebSocket upgrade) with optional ClientHello evasion mutations,
    /// advertising only `http/1.1` ALPN so `Hello` omits `application_settings`
    /// (ALPS) just as browsers do for WebSockets.
    pub(crate) fn tls_http1_with_evasion(
        self,
        base: &rustls::ClientConfig,
        evasion: porta_wire::evasion::EvasionConfig,
    ) -> rustls::ClientConfig {
        let mut config = self.tls_with_evasion(base, false, evasion);
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config
    }

    /// Representative `User-Agent` matching this browser profile.
    pub(crate) fn user_agent(self) -> &'static str {
        match self {
            Self::Chrome => {
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
            }
            Self::Edge => {
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36 Edg/134.0.0.0"
            }
            Self::Firefox => {
                "Mozilla/5.0 (X11; Linux x86_64; rv:136.0) Gecko/20100101 Firefox/136.0"
            }
        }
    }

    /// An HTTP/2 client that opens connections as this browser does.
    pub(crate) fn h2_client(self) -> h2::client::Builder {
        match self {
            Self::Chrome | Self::Edge => chromium::h2_client(),
            Self::Firefox => firefox::h2_client(),
        }
    }

    /// Lays out a request's HEADERS frame as this browser does.
    pub(crate) fn h2_headers<T>(self, request: &mut http::Request<T>) {
        request.extensions_mut().insert(match self {
            Self::Chrome | Self::Edge => chromium::H2_HEADERS,
            Self::Firefox => firefox::H2_HEADERS,
        });
    }

    /// An HTTP/3 client that opens its control stream as this browser does.
    pub(crate) fn h3_client(self, builder: &mut h3::client::Builder) {
        builder
            .enable_datagram(true)
            .max_field_section_size(256 << 10);
        match self {
            Self::Chrome | Self::Edge => chromium::h3_client(builder),
            Self::Firefox => firefox::h3_client(builder),
        };
    }

    /// Lays out an HTTP/3 request's pseudo-headers as this browser does.
    pub(crate) fn h3_headers<T>(self, request: &mut http::Request<T>) {
        if matches!(self, Self::Chrome | Self::Edge) {
            request
                .extensions_mut()
                .insert(h3::ext::AuthorityBeforeScheme);
        }
    }

    /// A QUIC endpoint whose connection IDs and QUIC bit match this browser.
    pub(crate) fn quic_endpoint(self) -> quinn::EndpointConfig {
        match self {
            Self::Chrome | Self::Edge => chromium::quic_endpoint(),
            Self::Firefox => firefox::quic_endpoint(),
        }
    }

    /// Shapes a QUIC client's initial destination connection ID, transport
    /// parameters and Initial packets as this browser does.
    pub(crate) fn quic_client(
        self,
        config: &mut quinn::ClientConfig,
        transport: &mut quinn::TransportConfig,
    ) {
        let shape = self.quic_shape(config, transport);
        transport.handshake_shape(shape);
    }

    /// Shapes a QUIC client as [`Self::quic_client`] does, but times the
    /// connection out after `idle` while advertising the browser's idle
    /// timeout.
    pub(crate) fn quic_client_with_idle(
        self,
        config: &mut quinn::ClientConfig,
        transport: &mut quinn::TransportConfig,
        idle: quinn::IdleTimeout,
    ) {
        self.quic_client_with_idle_and_decoy(config, transport, idle, false);
    }

    /// Like [`Self::quic_client_with_idle`], optionally enabling a bounded
    /// non-retransmitted decoy CRYPTO frame on the client's first Initial
    /// flight.
    pub(crate) fn quic_client_with_idle_and_decoy(
        self,
        config: &mut quinn::ClientConfig,
        transport: &mut quinn::TransportConfig,
        idle: quinn::IdleTimeout,
        decoy_crypto_frame: bool,
    ) {
        self.quic_client_with_idle_and_evasion(config, transport, idle, decoy_crypto_frame, false);
    }

    /// Like [`Self::quic_client_with_idle`], optionally enabling CircumVolve
    /// QUIC Initial evasion frames (`decoy_crypto_frame` and/or leading
    /// `ack_prefix_frame`) on the client's first Initial flight.
    pub(crate) fn quic_client_with_idle_and_evasion(
        self,
        config: &mut quinn::ClientConfig,
        transport: &mut quinn::TransportConfig,
        idle: quinn::IdleTimeout,
        decoy_crypto_frame: bool,
        ack_prefix_frame: bool,
    ) {
        let mut shape = self.quic_shape(config, transport);
        shape.advertised_max_idle_timeout(Some(quinn::VarInt::from_u32(BROWSER_IDLE_TIMEOUT_MS)));
        if decoy_crypto_frame {
            shape.decoy_crypto_frame(true);
        }
        if ack_prefix_frame {
            shape.ack_prefix_frame(true);
        }
        transport
            .max_idle_timeout(Some(idle))
            .handshake_shape(shape);
    }

    fn quic_shape(
        self,
        config: &mut quinn::ClientConfig,
        transport: &mut quinn::TransportConfig,
    ) -> quinn_proto::HandshakeShape {
        match self {
            Self::Chrome | Self::Edge => chromium::quic_client(config, transport),
            Self::Firefox => firefox::quic_client(config, transport),
        }
    }
}

impl fmt::Display for Browser {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for Browser {
    type Err = ParseBrowserError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|browser| browser.as_str().eq_ignore_ascii_case(value.trim()))
            .ok_or(ParseBrowserError)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("browser must be auto, chrome, edge, or firefox")]
pub struct ParseBrowserError;

/// The key exchange groups the browsers offer that rustls can complete, in
/// their order; Firefox also lists P-521.
pub(crate) fn key_exchange_groups() -> Vec<&'static dyn rustls::crypto::SupportedKxGroup> {
    use rustls::crypto::aws_lc_rs::kx_group;
    vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ]
}

/// The ClientHello customizer that makes rustls hellos look like a browser's,
/// optionally applying opt-in circumvention tweaks (SNI omit / trailing dot /
/// RFC 7685 padding) without changing default browser JA4 parity.
#[derive(Debug)]
struct Hello(Browser, porta_wire::evasion::EvasionConfig);

impl ClientHelloCustomizer for Hello {
    fn customize(&self, hello: &mut ClientHelloParts) {
        let mut rng = hello_rng(hello.random());
        match (self.0, hello.is_quic()) {
            (Browser::Chrome, false) => chromium::customize_tcp(hello, &mut rng, true),
            (Browser::Chrome, true) => chromium::customize_quic(hello, &mut rng, true),
            (Browser::Edge, false) => chromium::customize_tcp(hello, &mut rng, false),
            (Browser::Edge, true) => chromium::customize_quic(hello, &mut rng, false),
            (Browser::Firefox, false) => firefox::customize_tcp(hello, &mut rng),
            (Browser::Firefox, true) => firefox::customize_quic(hello, &mut rng),
        }
        if !self.1.is_hello_default() {
            crate::evasion::apply_client_hello_evasion(
                &mut hello.extensions,
                self.1.tls_sni_mode,
                self.1.tls_padding,
            );
        }
    }
}

/// A generator keyed by a process secret and `random`.
fn hello_rng(random: &[u8; 32]) -> StdRng {
    static SECRET: OnceLock<[u8; 32]> = OnceLock::new();
    let secret = SECRET.get_or_init(|| {
        let mut secret = [0; 32];
        rand::rng().fill_bytes(&mut secret);
        secret
    });
    StdRng::from_seed(
        Sha256::new()
            .chain_update(secret)
            .chain_update(random)
            .finalize()
            .into(),
    )
}

/// Builds the extension list in `order`, shuffled first if `shuffle`.
///
/// `body` returns the body for each listed type from rustls' own body, or
/// `None` to leave it out. Unlisted rustls extensions other than `omitted`
/// ones, such as a retry's cookie, go before the last `fixed_tail` listed
/// types, which stay in place, so that a retry keeps the first hello's order.
fn shape(
    hello: &ClientHelloParts,
    rng: &mut StdRng,
    order: &[u16],
    shuffle: bool,
    fixed_tail: usize,
    omitted: &[u16],
    mut body: impl FnMut(u16, Option<&[u8]>, &mut StdRng) -> Option<Vec<u8>>,
) -> Vec<(u16, Vec<u8>)> {
    let (head, tail) = order.split_at(order.len() - fixed_tail);
    let mut head = head.to_vec();
    if shuffle {
        head.shuffle(rng);
    }
    // ALPS repeats the offered ALPN protocols.
    let alpn = hello.extension(ALPN);
    let mut build = |types: &[u16], rng: &mut StdRng| -> Vec<(u16, Vec<u8>)> {
        types
            .iter()
            .copied()
            .filter_map(|typ| {
                let rustls = match typ {
                    APPLICATION_SETTINGS => alpn,
                    _ => hello.extension(typ),
                };
                Some((typ, body(typ, rustls, rng)?))
            })
            .collect()
    };
    let mut extensions = build(&head, rng);
    extensions.extend(
        hello
            .extensions
            .iter()
            .filter(|(typ, _)| !order.contains(typ) && !omitted.contains(typ))
            .cloned(),
    );
    extensions.extend(build(tail, rng));
    extensions
}

/// The ALPS body for the first protocol in the ALPN body `alpn` that Chrome
/// negotiates application settings for.
fn alps(alpn: &[u8]) -> Option<Vec<u8>> {
    let mut protocols = alpn.get(2..)?;
    while let Some((&len, rest)) = protocols.split_first() {
        let (name, rest) = rest.split_at_checked(usize::from(len))?;
        if matches!(name, b"h2" | b"h3") {
            let mut body = Vec::with_capacity(name.len() + 3);
            body.extend_from_slice(&(name.len() as u16 + 1).to_be_bytes());
            body.push(len);
            body.extend_from_slice(name);
            return Some(body);
        }
        protocols = rest;
    }
    None
}

/// A GREASE Encrypted Client Hello extension: an outer hello with
/// HKDF-SHA256 and AES-128-GCM, a random configuration ID, a real X25519
/// public key and `payload` random bytes.
fn ech_grease(rng: &mut StdRng, payload: usize) -> Vec<u8> {
    use aws_lc_rs::agreement::{PrivateKey, X25519};

    let mut secret = [0; 32];
    rng.fill_bytes(&mut secret);
    let public = PrivateKey::from_private_key(&X25519, &secret)
        .expect("any 32 bytes are an X25519 private key")
        .compute_public_key()
        .expect("an X25519 private key has a public key");
    let mut body = Vec::with_capacity(10 + 32 + payload);
    body.extend_from_slice(&[0, 0, 1, 0, 1, rng.random()]);
    body.extend_from_slice(&32_u16.to_be_bytes());
    body.extend_from_slice(public.as_ref());
    body.extend_from_slice(&(payload as u16).to_be_bytes());
    body.extend((0..payload).map(|_| rng.random::<u8>()));
    body
}

/// Encodes `values` as a list with a `prefix`-byte length.
fn u16_list(prefix: usize, values: impl IntoIterator<Item = u16>) -> Vec<u8> {
    let mut body = vec![0; prefix];
    for value in values {
        body.extend_from_slice(&value.to_be_bytes());
    }
    let len = (body.len() - prefix).to_be_bytes();
    body[..prefix].copy_from_slice(&len[len.len() - prefix..]);
    body
}

/// The 16-bit values of a list with a `prefix`-byte length.
fn u16_values(body: &[u8], prefix: usize) -> impl Iterator<Item = u16> + '_ {
    body.get(prefix..)
        .unwrap_or_default()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_be_bytes(*pair))
}

/// Returns `true` when `body` (`KeyShareClientHello`) already carries a share
/// for `target_group`.
fn key_share_has_group(body: &[u8], target_group: u16) -> bool {
    let Some(mut rest) = body.get(2..) else {
        return false;
    };
    while rest.len() >= 4 {
        let group = u16::from_be_bytes([rest[0], rest[1]]);
        let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        if group == target_group {
            return true;
        }
        let Some(next) = rest.get(4 + len..) else {
            break;
        };
        rest = next;
    }
    false
}

/// Adds `share` to a key share list before or after rustls' shares.
fn add_key_share(body: &[u8], group: u16, share: &[u8], first: bool) -> Vec<u8> {
    let shares = body.get(2..).unwrap_or_default();
    let mut entry = Vec::with_capacity(share.len() + 4);
    entry.extend_from_slice(&group.to_be_bytes());
    entry.extend_from_slice(&(share.len() as u16).to_be_bytes());
    entry.extend_from_slice(share);
    let mut out = Vec::with_capacity(body.len() + entry.len());
    out.extend_from_slice(&((shares.len() + entry.len()) as u16).to_be_bytes());
    if first {
        out.extend_from_slice(&entry);
        out.extend_from_slice(shares);
    } else {
        out.extend_from_slice(shares);
        out.extend_from_slice(&entry);
    }
    out
}
