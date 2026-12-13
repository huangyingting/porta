//! Wire-level TLS & QUIC censorship-evasion helpers inspired by CircumVolve
//! (ACM CCS 2026).
//!
//! All evasions default to off/normal so standard connections keep Porta's
//! exact browser mimicry (Chrome / Edge / Firefox JA4, HTTP/2, HTTP/3, QUIC).
//! When enabled explicitly or via adaptive clean-first fallback (`Auto`), this
//! module performs:
//! - Tier 1: TLS `ClientHello` record-layer fragmentation (`TlsFragmentStream<S>`)
//!   splitting across the 4-byte TLS handshake header and/or the SNI hostname,
//!   with optional TLS outer record-version alternation (`VersionSplit`).
//! - Tier 2: `ClientHello` SNI shaping (`Omit`, `TrailingDot`) and RFC 7685
//!   (`0x0015`) zero-padding applied inside `rustls::client::ClientHelloCustomizer`.
//! - Tier 3: Bounded, non-retransmitted QUIC Initial decoy `CRYPTO` frame
//!   control (executed inside vendored `quinn-proto`).

use std::collections::VecDeque;
use std::io;
use std::ops::Range;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub use porta_wire::evasion::{
    EvasionConfig, EvasionParseError, QuicEvasionMode, TlsEchMode, TlsFragmentMode, TlsSniMode,
    MAX_TLS_PADDING,
};

/// Process-wide counters tracking client-side wire-level DPI evasion activity
/// for `porta status` / mobile diagnostics.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvasionTelemetry {
    pub tls_fragmented_handshakes: u64,
    #[serde(default)]
    pub tls_hex_punycode_handshakes: u64,
    pub tls_auto_escalations: u64,
    pub quic_decoy_handshakes: u64,
    pub quic_ack_prefix_handshakes: u64,
    pub quic_auto_escalations: u64,
    pub ech_handshakes: u64,
    pub ech_fallbacks: u64,
    pub doh_fragment_retries: u64,
    pub active_tls_escalations: usize,
    pub active_quic_escalations: usize,
}

static TLS_FRAGMENTED_HANDSHAKES: AtomicU64 = AtomicU64::new(0);
static TLS_HEX_PUNYCODE_HANDSHAKES: AtomicU64 = AtomicU64::new(0);
static TLS_AUTO_ESCALATIONS: AtomicU64 = AtomicU64::new(0);
static QUIC_DECOY_HANDSHAKES: AtomicU64 = AtomicU64::new(0);
static QUIC_ACK_PREFIX_HANDSHAKES: AtomicU64 = AtomicU64::new(0);
static QUIC_AUTO_ESCALATIONS: AtomicU64 = AtomicU64::new(0);
static ECH_HANDSHAKES: AtomicU64 = AtomicU64::new(0);
static ECH_FALLBACKS: AtomicU64 = AtomicU64::new(0);
static DOH_FRAGMENT_RETRIES: AtomicU64 = AtomicU64::new(0);

pub(crate) fn record_tls_fragmented_handshake() {
    TLS_FRAGMENTED_HANDSHAKES.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn record_tls_hex_punycode_handshake() {
    TLS_HEX_PUNYCODE_HANDSHAKES.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn record_tls_auto_escalation_event() {
    TLS_AUTO_ESCALATIONS.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn record_quic_decoy_handshake() {
    QUIC_DECOY_HANDSHAKES.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn record_quic_ack_prefix_handshake() {
    QUIC_ACK_PREFIX_HANDSHAKES.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn record_quic_auto_escalation_event() {
    QUIC_AUTO_ESCALATIONS.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn record_ech_handshake() {
    ECH_HANDSHAKES.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn record_ech_fallback() {
    ECH_FALLBACKS.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn record_doh_fragment_retry() {
    DOH_FRAGMENT_RETRIES.fetch_add(1, Ordering::Relaxed);
}

/// Returns a point-in-time snapshot of client DPI evasion counters and active
/// adaptive per-endpoint escalations.
pub fn telemetry_snapshot() -> EvasionTelemetry {
    EvasionTelemetry {
        tls_fragmented_handshakes: TLS_FRAGMENTED_HANDSHAKES.load(Ordering::Relaxed),
        tls_hex_punycode_handshakes: TLS_HEX_PUNYCODE_HANDSHAKES.load(Ordering::Relaxed),
        tls_auto_escalations: TLS_AUTO_ESCALATIONS.load(Ordering::Relaxed),
        quic_decoy_handshakes: QUIC_DECOY_HANDSHAKES.load(Ordering::Relaxed),
        quic_ack_prefix_handshakes: QUIC_ACK_PREFIX_HANDSHAKES.load(Ordering::Relaxed),
        quic_auto_escalations: QUIC_AUTO_ESCALATIONS.load(Ordering::Relaxed),
        ech_handshakes: ECH_HANDSHAKES.load(Ordering::Relaxed),
        ech_fallbacks: ECH_FALLBACKS.load(Ordering::Relaxed),
        doh_fragment_retries: DOH_FRAGMENT_RETRIES.load(Ordering::Relaxed),
        active_tls_escalations: crate::failover::active_tls_evasion_escalation_count(),
        active_quic_escalations: crate::failover::active_quic_evasion_escalation_count(),
    }
}

/// Default inter-fragment TCP pacing delay inserted between consecutive
/// fragmented TLS `ClientHello` records so `TCP_NODELAY` + flush reliably emits
/// distinct TCP segments on the wire rather than allowing the kernel to coalesce
/// adjacent `write()` calls in a busy send buffer.
pub const DEFAULT_INTER_FRAGMENT_DELAY: Duration = Duration::from_millis(2);

/// Timeout bound applied to the initial clean TLS handshake probe under
/// [`TlsFragmentMode::Auto`] so silent DPI blackhole drops trigger an immediate
/// adaptive retry with TLS record fragmentation instead of stalling.
pub const ADAPTIVE_CLEAN_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);

/// Timeout bound applied to the initial clean QUIC handshake probe under
/// [`QuicEvasionMode::Auto`] before escalating to bounded decoy CRYPTO framing.
pub const ADAPTIVE_CLEAN_QUIC_TIMEOUT: Duration = Duration::from_secs(3);

/// Concrete TLS handshake evasion settings resolved for one connection attempt,
/// honoring per-endpoint adaptive escalation level (`0` = clean, `1` = `Header`
/// fragmentation, `2` = `Header` fragmentation + `HexPunycode` SNI rewrite when
/// `tls_sni_mode == Normal` and ECH is inactive) under [`TlsFragmentMode::Auto`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EffectiveTlsEvasion {
    pub tls_fragment: TlsFragmentMode,
    pub tls_sni_mode: TlsSniMode,
}

/// Resolves the concrete TLS fragmentation and SNI mode for one handshake
/// attempt.
pub fn effective_tls_evasion(
    configured: EvasionConfig,
    escalation_level: u8,
    ech_active: bool,
) -> EffectiveTlsEvasion {
    match configured.tls_fragment {
        TlsFragmentMode::Auto => match escalation_level {
            0 => EffectiveTlsEvasion {
                tls_fragment: TlsFragmentMode::Off,
                tls_sni_mode: configured.tls_sni_mode,
            },
            1 => EffectiveTlsEvasion {
                tls_fragment: TlsFragmentMode::Header,
                tls_sni_mode: configured.tls_sni_mode,
            },
            _ => EffectiveTlsEvasion {
                tls_fragment: TlsFragmentMode::Header,
                tls_sni_mode: if !ech_active && configured.tls_sni_mode == TlsSniMode::Normal {
                    TlsSniMode::HexPunycode
                } else {
                    configured.tls_sni_mode
                },
            },
        },
        other => EffectiveTlsEvasion {
            tls_fragment: other,
            tls_sni_mode: configured.tls_sni_mode,
        },
    }
}

/// Resolves the concrete TLS record fragmentation mode for one connection
/// attempt, honoring per-endpoint adaptive escalation state when configured in
/// [`TlsFragmentMode::Auto`].
pub fn effective_tls_fragment_mode(
    configured: TlsFragmentMode,
    escalated: bool,
) -> TlsFragmentMode {
    match configured {
        TlsFragmentMode::Auto => {
            if escalated {
                TlsFragmentMode::Header
            } else {
                TlsFragmentMode::Off
            }
        }
        other => other,
    }
}

/// Concrete QUIC Initial evasion flags resolved for a single handshake attempt.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QuicEvasionFlags {
    /// Prepend a bounded non-retransmitted decoy CRYPTO frame at a high offset.
    pub decoy_crypto: bool,
    /// Prepend a minimal 5-byte `ACK(0)` frame before the first Initial CRYPTO
    /// frame (CircumVolve QUIC Initial ACK-prefix evasion).
    pub ack_prefix: bool,
}

/// Resolves the concrete QUIC Initial evasion flags for one handshake attempt,
/// honoring per-endpoint adaptive escalation level (`0` = clean, `1` = decoy
/// CRYPTO, `2` = decoy CRYPTO + leading ACK(0)) under [`QuicEvasionMode::Auto`].
pub fn effective_quic_evasion_flags(
    configured: QuicEvasionMode,
    escalation_level: u8,
) -> QuicEvasionFlags {
    match configured {
        QuicEvasionMode::Off => QuicEvasionFlags::default(),
        QuicEvasionMode::DecoyCrypto => QuicEvasionFlags {
            decoy_crypto: true,
            ack_prefix: false,
        },
        QuicEvasionMode::AckPrefix => QuicEvasionFlags {
            decoy_crypto: false,
            ack_prefix: true,
        },
        QuicEvasionMode::DecoyAndAck => QuicEvasionFlags {
            decoy_crypto: true,
            ack_prefix: true,
        },
        QuicEvasionMode::Auto => match escalation_level {
            0 => QuicEvasionFlags::default(),
            1 => QuicEvasionFlags {
                decoy_crypto: true,
                ack_prefix: false,
            },
            _ => QuicEvasionFlags {
                decoy_crypto: true,
                ack_prefix: true,
            },
        },
    }
}

/// Resolves whether a QUIC handshake attempt should prepend a bounded
/// non-retransmitted decoy CRYPTO frame, honoring per-endpoint adaptive
/// escalation state when configured in [`QuicEvasionMode::Auto`].
pub fn effective_quic_decoy(configured: QuicEvasionMode, escalated: bool) -> bool {
    effective_quic_evasion_flags(configured, u8::from(escalated)).decoy_crypto
}

const TLS_RECORD_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const TLS_MAX_RECORD_PAYLOAD: usize = 16_384;
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const TLS_EXT_PADDING: u16 = 0x0015;
const TLS_EXT_PRE_SHARED_KEY: u16 = 0x0029;
const TLS_SERVER_NAME_HOST_NAME: u8 = 0x00;

/// Locates the byte range of the first `host_name` inside the `server_name`
/// (`0x0000`) extension of a raw TLS Handshake `ClientHello` message (starting
/// at the 1-byte `msg_type = 0x01` + 3-byte `length` header).
pub fn find_sni_hostname_range(client_hello: &[u8]) -> Option<Range<usize>> {
    if client_hello.len() < 4 || client_hello[0] != TLS_HANDSHAKE_CLIENT_HELLO {
        return None;
    }
    let body_len =
        u32::from_be_bytes([0, client_hello[1], client_hello[2], client_hello[3]]) as usize;
    let msg_end = 4usize.checked_add(body_len)?;
    if msg_end > client_hello.len() {
        return None;
    }

    // legacy_version (2) + random (32)
    let mut pos = 4 + 2 + 32;
    if pos >= msg_end {
        return None;
    }
    // session_id
    let sid_len = client_hello[pos] as usize;
    pos = pos.checked_add(1 + sid_len)?;
    if pos + 2 > msg_end {
        return None;
    }
    // cipher_suites
    let cs_len = u16::from_be_bytes([client_hello[pos], client_hello[pos + 1]]) as usize;
    pos = pos.checked_add(2 + cs_len)?;
    if pos + 1 > msg_end {
        return None;
    }
    // compression_methods
    let comp_len = client_hello[pos] as usize;
    pos = pos.checked_add(1 + comp_len)?;
    if pos + 2 > msg_end {
        return None;
    }
    // extensions
    let ext_total_len = u16::from_be_bytes([client_hello[pos], client_hello[pos + 1]]) as usize;
    pos += 2;
    let ext_end = pos.checked_add(ext_total_len)?;
    if ext_end > msg_end {
        return None;
    }

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([client_hello[pos], client_hello[pos + 1]]);
        let ext_len = u16::from_be_bytes([client_hello[pos + 2], client_hello[pos + 3]]) as usize;
        pos += 4;
        let data_end = pos.checked_add(ext_len)?;
        if data_end > ext_end {
            return None;
        }
        if ext_type == TLS_EXT_SERVER_NAME {
            if pos + 2 > data_end {
                return None;
            }
            let list_len = u16::from_be_bytes([client_hello[pos], client_hello[pos + 1]]) as usize;
            let mut cursor = pos + 2;
            let list_end = cursor.checked_add(list_len)?;
            if list_end > data_end {
                return None;
            }
            while cursor + 3 <= list_end {
                let name_type = client_hello[cursor];
                let name_len =
                    u16::from_be_bytes([client_hello[cursor + 1], client_hello[cursor + 2]])
                        as usize;
                let name_start = cursor + 3;
                let name_end = name_start.checked_add(name_len)?;
                if name_end > list_end {
                    return None;
                }
                if name_type == TLS_SERVER_NAME_HOST_NAME && name_len > 0 {
                    return Some(name_start..name_end);
                }
                cursor = name_end;
            }
            return None;
        }
        pos = data_end;
    }
    None
}

fn encode_tls_record(version: [u8; 2], payload: &[u8]) -> Vec<u8> {
    let mut record = Vec::with_capacity(5 + payload.len());
    record.push(TLS_RECORD_HANDSHAKE);
    record.extend_from_slice(&version);
    record.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    record.extend_from_slice(payload);
    record
}

/// Splits a single raw TLS Handshake `ClientHello` record into multiple valid
/// TLS Handshake records according to `mode`.
///
/// Returns `None` if `mode` is `Off`/`Auto` or if `record` is not a valid
/// single-record TLS `ClientHello`.
pub fn fragment_client_hello_record(record: &[u8], mode: TlsFragmentMode) -> Option<Vec<Vec<u8>>> {
    if matches!(mode, TlsFragmentMode::Off | TlsFragmentMode::Auto) {
        return None;
    }
    if record.len() < 9 || record[0] != TLS_RECORD_HANDSHAKE {
        return None;
    }
    let version = [record[1], record[2]];
    let record_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if !(4..=TLS_MAX_RECORD_PAYLOAD).contains(&record_len) || record.len() != 5 + record_len {
        return None;
    }
    let payload = &record[5..];
    if payload[0] != TLS_HANDSHAKE_CLIENT_HELLO {
        return None;
    }

    let sni_mid = find_sni_hostname_range(payload)
        .filter(|range| range.len() >= 2)
        .map(|range| range.start + range.len() / 2);

    let splits: Vec<&[u8]> = match mode {
        TlsFragmentMode::Off | TlsFragmentMode::Auto => return None,
        TlsFragmentMode::Sni => {
            let cut = sni_mid
                .filter(|&c| c > 0 && c < payload.len())
                .unwrap_or(payload.len() / 2);
            vec![&payload[..cut], &payload[cut..]]
        }
        TlsFragmentMode::Header | TlsFragmentMode::VersionSplit => {
            // Fragment 0: 2 bytes splitting the 4-byte TLS Handshake header
            // (`msg_type` + first byte of 24-bit length), defeating state-machine
            // DPI parsers that require a complete handshake header in record 0.
            let first_cut = 2usize.min(payload.len() - 1);
            let second_cut = sni_mid
                .filter(|&c| c > first_cut && c < payload.len())
                .unwrap_or_else(|| first_cut + (payload.len() - first_cut) / 2);
            if second_cut > first_cut && second_cut < payload.len() {
                vec![
                    &payload[..first_cut],
                    &payload[first_cut..second_cut],
                    &payload[second_cut..],
                ]
            } else {
                vec![&payload[..first_cut], &payload[first_cut..]]
            }
        }
    };

    let mut records = Vec::with_capacity(splits.len());
    for (idx, chunk) in splits.into_iter().enumerate() {
        let rec_ver = match mode {
            TlsFragmentMode::VersionSplit => {
                if idx == 0 {
                    [0x03, 0x03]
                } else {
                    [0x03, 0x01]
                }
            }
            _ => version,
        };
        records.push(encode_tls_record(rec_ver, chunk));
    }
    Some(records)
}

/// Applies Tier 2 `ClientHello` SNI shaping and RFC 7685 zero-padding to
/// `hello.extensions` inside `rustls::client::ClientHelloCustomizer`.
///
/// No-op when `sni_mode == TlsSniMode::Normal && padding == 0`.
pub fn apply_client_hello_evasion(
    extensions: &mut Vec<(u16, Vec<u8>)>,
    sni_mode: TlsSniMode,
    padding: u16,
) {
    match sni_mode {
        TlsSniMode::Normal => {}
        TlsSniMode::Omit => {
            extensions.retain(|(ext_type, _)| *ext_type != TLS_EXT_SERVER_NAME);
        }
        TlsSniMode::TrailingDot => {
            if let Some((_, payload)) = extensions
                .iter_mut()
                .find(|(ext_type, _)| *ext_type == TLS_EXT_SERVER_NAME)
            {
                append_sni_trailing_dot(payload);
            }
        }
        TlsSniMode::HexPunycode => {
            if let Some((_, payload)) = extensions
                .iter_mut()
                .find(|(ext_type, _)| *ext_type == TLS_EXT_SERVER_NAME)
            {
                rewrite_sni_hex_punycode(payload);
            }
        }
    }

    let pad_len = padding.min(MAX_TLS_PADDING) as usize;
    if pad_len > 0 {
        extensions.retain(|(ext_type, _)| *ext_type != TLS_EXT_PADDING);
        let pad_ext = (TLS_EXT_PADDING, vec![0u8; pad_len]);
        // RFC 8446 §4.2.11 mandates that `pre_shared_key` (0x0029), when
        // present, MUST be the final extension in `ClientHello`.
        if let Some(psk_idx) = extensions
            .iter()
            .position(|(ext_type, _)| *ext_type == TLS_EXT_PRE_SHARED_KEY)
        {
            extensions.insert(psk_idx, pad_ext);
        } else {
            extensions.push(pad_ext);
        }
    }
}

/// Appends a trailing DNS root dot (`.`) to the first `host_name` inside a
/// raw `server_name` (`0x0000`) extension payload, updating both the 2-byte
/// `ServerNameList` length and the 2-byte `host_name` length.
fn append_sni_trailing_dot(payload: &mut Vec<u8>) {
    if payload.len() < 5 {
        return;
    }
    let list_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    if 2 + list_len > payload.len() {
        return;
    }
    let mut pos = 2;
    let list_end = 2 + list_len;
    while pos + 3 <= list_end {
        let name_type = payload[pos];
        let name_len = u16::from_be_bytes([payload[pos + 1], payload[pos + 2]]) as usize;
        let name_start = pos + 3;
        let Some(name_end) = name_start.checked_add(name_len) else {
            return;
        };
        if name_end > list_end {
            return;
        }
        if name_type == TLS_SERVER_NAME_HOST_NAME && name_len > 0 && name_len < 255 {
            if payload[name_end - 1] == b'.' {
                return;
            }
            let Some(new_list_len) = u16::try_from(list_len + 1).ok() else {
                return;
            };
            let Some(new_name_len) = u16::try_from(name_len + 1).ok() else {
                return;
            };
            payload.insert(name_end, b'.');
            payload[0..2].copy_from_slice(&new_list_len.to_be_bytes());
            payload[pos + 1..pos + 3].copy_from_slice(&new_name_len.to_be_bytes());
            return;
        }
        pos = name_end;
    }
}

/// Rewrites the first `host_name` inside a raw `server_name` (`0x0000`)
/// extension payload using CircumVolve Hex-Punycode (`xn--<hex>`) encoding,
/// updating both the 2-byte `ServerNameList` length and the 2-byte `host_name`
/// length. No-op if the hostname cannot be encoded within RFC 1035 limits.
fn rewrite_sni_hex_punycode(payload: &mut Vec<u8>) {
    if payload.len() < 5 {
        return;
    }
    let list_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
    if 2 + list_len > payload.len() {
        return;
    }
    let mut pos = 2;
    let list_end = 2 + list_len;
    while pos + 3 <= list_end {
        let name_type = payload[pos];
        let name_len = u16::from_be_bytes([payload[pos + 1], payload[pos + 2]]) as usize;
        let name_start = pos + 3;
        let Some(name_end) = name_start.checked_add(name_len) else {
            return;
        };
        if name_end > list_end {
            return;
        }
        if name_type == TLS_SERVER_NAME_HOST_NAME && name_len > 0 {
            let Ok(original) = std::str::from_utf8(&payload[name_start..name_end]) else {
                return;
            };
            let Some(encoded) = porta_wire::evasion::encode_hex_punycode_sni(original) else {
                return;
            };
            let encoded_bytes = encoded.as_bytes();
            let Some(new_list_len) = list_len
                .checked_sub(name_len)
                .and_then(|base| base.checked_add(encoded_bytes.len()))
                .and_then(|v| u16::try_from(v).ok())
            else {
                return;
            };
            let Ok(new_name_len) = u16::try_from(encoded_bytes.len()) else {
                return;
            };
            payload.splice(name_start..name_end, encoded_bytes.iter().copied());
            payload[0..2].copy_from_slice(&new_list_len.to_be_bytes());
            payload[pos + 1..pos + 3].copy_from_slice(&new_name_len.to_be_bytes());
            return;
        }
        pos = name_end;
    }
}

/// Returns true when a raw `io::Error` returned by a TLS handshake is
/// indicative of middlebox / DPI interference (TCP RST, unexpected EOF, broken
/// pipe, or handshake timeout) rather than a certificate validation or TLS
/// alert failure.
pub fn is_dpi_indicative_io_error(io_err: &io::Error) -> bool {
    if let Some(inner) = io_err.get_ref() {
        if let Some(tls_err) = inner.downcast_ref::<rustls::Error>() {
            if matches!(
                tls_err,
                rustls::Error::InvalidCertificate(_)
                    | rustls::Error::InvalidCertRevocationList(_)
                    | rustls::Error::AlertReceived(_)
            ) {
                return false;
            }
        }
    }
    matches!(
        io_err.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::TimedOut
    )
}

/// Returns true when a TLS/TCP handshake error is indicative of middlebox / DPI
/// interference (connection reset, unexpected EOF, broken pipe, or handshake
/// timeout) rather than a certificate verification or authentication failure.
pub fn is_dpi_indicative_tls_error(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(cause) = current {
        if let Some(io_err) = cause.downcast_ref::<io::Error>() {
            if is_dpi_indicative_io_error(io_err) {
                return true;
            }
        }
        if let Some(tls_err) = cause.downcast_ref::<rustls::Error>() {
            // Never mask certificate validation, signature, or handshake alert
            // failures as DPI interference.
            if matches!(
                tls_err,
                rustls::Error::InvalidCertificate(_)
                    | rustls::Error::InvalidCertRevocationList(_)
                    | rustls::Error::AlertReceived(_)
            ) {
                return false;
            }
        }
        current = cause.source();
    }
    let text = err.to_string().to_ascii_lowercase();
    if text.contains("certificate")
        || text.contains("unknown issuer")
        || text.contains("not valid for name")
        || text.contains("alert")
        || text.contains("unauthorized")
    {
        return false;
    }
    text.contains("timed out")
        || text.contains("timeout")
        || text.contains("unexpected eof")
        || text.contains("connection reset")
        || text.contains("broken pipe")
}

/// `AsyncRead + AsyncWrite` wrapper that fragments only the initial outgoing
/// TLS Handshake `ClientHello` record into multiple valid TLS records (sent in
/// separate `poll_write` syscalls with flush + bounded inter-segment pacing)
/// and then switches to zero-overhead pass-through for the lifetime of the
/// connection.
pub struct TlsFragmentStream<S> {
    inner: S,
    state: FragmentState,
    inter_fragment_delay: Duration,
}

enum FragmentState {
    Inspecting {
        mode: TlsFragmentMode,
        buf: Vec<u8>,
    },
    Flushing {
        queue: VecDeque<Vec<u8>>,
        offset: usize,
        /// Number of bytes accepted from the caller's `poll_write` slice when
        /// transitioning out of `Inspecting`; returned once all fragments have
        /// been written to the inner stream.
        pending_return: usize,
        /// Whether we need to flush `self.inner` before emitting the next
        /// queued fragment.
        flushing_boundary: bool,
        /// Optional inter-fragment pacing timer separating consecutive TLS
        /// records into distinct TCP segments on the wire.
        delay: Option<Pin<Box<tokio::time::Sleep>>>,
    },
    Passthrough,
}

impl<S> TlsFragmentStream<S> {
    pub fn new(inner: S, mode: TlsFragmentMode) -> Self {
        let state = if matches!(mode, TlsFragmentMode::Off | TlsFragmentMode::Auto) {
            FragmentState::Passthrough
        } else {
            FragmentState::Inspecting {
                mode,
                buf: Vec::new(),
            }
        };
        Self {
            inner,
            state,
            inter_fragment_delay: DEFAULT_INTER_FRAGMENT_DELAY,
        }
    }

    /// Overrides the inter-fragment pacing delay inserted between consecutive
    /// TLS `ClientHello` records (set to `Duration::ZERO` to disable sleep).
    pub fn with_inter_fragment_delay(mut self, delay: Duration) -> Self {
        self.inter_fragment_delay = delay;
        self
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TlsFragmentStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> TlsFragmentStream<S> {
    /// Writes queued fragments to `self.inner`, one fragment per `poll_write`
    /// call followed by a flush and bounded inter-fragment delay so
    /// `TCP_NODELAY` transmits each TLS record in its own TCP segment.
    fn poll_drain_queue(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        use std::future::Future as _;

        let inter_delay = self.inter_fragment_delay;
        loop {
            let (front_done, pending_ret) = match &mut self.state {
                FragmentState::Flushing {
                    queue,
                    offset,
                    pending_return,
                    flushing_boundary,
                    delay,
                } => {
                    if *flushing_boundary {
                        match Pin::new(&mut self.inner).poll_flush(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Ready(Ok(())) => {
                                *flushing_boundary = false;
                                if !inter_delay.is_zero() {
                                    *delay = Some(Box::pin(tokio::time::sleep(inter_delay)));
                                }
                            }
                        }
                    }
                    if let Some(sleep) = delay.as_mut() {
                        match sleep.as_mut().poll(cx) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(()) => {
                                *delay = None;
                            }
                        }
                    }
                    let Some(front) = queue.front() else {
                        let ret = *pending_return;
                        self.state = FragmentState::Passthrough;
                        return Poll::Ready(Ok(ret));
                    };
                    match Pin::new(&mut self.inner).poll_write(cx, &front[*offset..]) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "failed to write fragmented TLS ClientHello record",
                            )));
                        }
                        Poll::Ready(Ok(n)) => {
                            *offset += n;
                            if *offset >= front.len() {
                                queue.pop_front();
                                *offset = 0;
                                if !queue.is_empty() {
                                    *flushing_boundary = true;
                                }
                                (true, *pending_return)
                            } else {
                                (false, *pending_return)
                            }
                        }
                    }
                }
                _ => return Poll::Ready(Ok(0)),
            };

            if front_done {
                if let FragmentState::Flushing { queue, .. } = &self.state {
                    if queue.is_empty() {
                        self.state = FragmentState::Passthrough;
                        return Poll::Ready(Ok(pending_ret));
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TlsFragmentStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        loop {
            match &mut self.state {
                FragmentState::Passthrough => {
                    return Pin::new(&mut self.inner).poll_write(cx, buf);
                }
                FragmentState::Flushing { .. } => match self.poll_drain_queue(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(0)) => continue,
                    Poll::Ready(Ok(n)) => return Poll::Ready(Ok(n.min(buf.len()))),
                },
                FragmentState::Inspecting { mode, buf: acc } => {
                    let mode = *mode;
                    if acc.is_empty() && buf[0] != TLS_RECORD_HANDSHAKE {
                        self.state = FragmentState::Passthrough;
                        continue;
                    }

                    let mut taken = 0usize;
                    if acc.len() < 5 {
                        let need = (5 - acc.len()).min(buf.len());
                        acc.extend_from_slice(&buf[..need]);
                        taken += need;
                        if acc.len() < 5 {
                            return Poll::Ready(Ok(taken));
                        }
                    }

                    let record_len = u16::from_be_bytes([acc[3], acc[4]]) as usize;
                    if acc[0] != TLS_RECORD_HANDSHAKE
                        || !(4..=TLS_MAX_RECORD_PAYLOAD).contains(&record_len)
                    {
                        let raw = std::mem::take(acc);
                        let mut queue = VecDeque::with_capacity(1);
                        queue.push_back(raw);
                        self.state = FragmentState::Flushing {
                            queue,
                            offset: 0,
                            pending_return: taken,
                            flushing_boundary: false,
                            delay: None,
                        };
                        continue;
                    }

                    let target_len = 5 + record_len;
                    let remaining_needed = target_len.saturating_sub(acc.len());
                    let take_more = remaining_needed.min(buf.len() - taken);
                    acc.extend_from_slice(&buf[taken..taken + take_more]);
                    taken += take_more;

                    // Early bailout if we already saw the handshake type byte and
                    // it is not a ClientHello (0x01).
                    if acc.len() >= 6 && acc[5] != TLS_HANDSHAKE_CLIENT_HELLO {
                        let raw = std::mem::take(acc);
                        let mut queue = VecDeque::with_capacity(1);
                        queue.push_back(raw);
                        self.state = FragmentState::Flushing {
                            queue,
                            offset: 0,
                            pending_return: taken,
                            flushing_boundary: false,
                            delay: None,
                        };
                        continue;
                    }

                    if acc.len() < target_len {
                        return Poll::Ready(Ok(taken));
                    }

                    let raw = std::mem::take(acc);
                    let fragments =
                        fragment_client_hello_record(&raw, mode).unwrap_or_else(|| vec![raw]);
                    self.state = FragmentState::Flushing {
                        queue: VecDeque::from(fragments),
                        offset: 0,
                        pending_return: taken,
                        flushing_boundary: false,
                        delay: None,
                    };
                    continue;
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let FragmentState::Inspecting { buf: acc, .. } = &mut self.state {
            if !acc.is_empty() {
                let raw = std::mem::take(acc);
                let mut queue = VecDeque::with_capacity(1);
                queue.push_back(raw);
                self.state = FragmentState::Flushing {
                    queue,
                    offset: 0,
                    pending_return: 0,
                    flushing_boundary: false,
                    delay: None,
                };
            }
        }
        if let FragmentState::Flushing { pending_return, .. } = &mut self.state {
            *pending_return = 0;
            match self.poll_drain_queue(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Ready(Ok(_)) => {}
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    fn sample_client_hello_record(sni: &str) -> Vec<u8> {
        let mut sni_ext = Vec::new();
        let list_len = (3 + sni.len()) as u16;
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni.as_bytes());

        let mut exts = Vec::new();
        exts.extend_from_slice(&TLS_EXT_SERVER_NAME.to_be_bytes());
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // legacy_version
        body.extend_from_slice(&[0xaa; 32]); // random
        body.push(0); // session_id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher_suites
        body.extend_from_slice(&[0x01, 0x00]); // compression
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(TLS_HANDSHAKE_CLIENT_HELLO);
        let len_bytes = (body.len() as u32).to_be_bytes();
        hs.extend_from_slice(&len_bytes[1..4]);
        hs.extend_from_slice(&body);

        encode_tls_record([0x03, 0x01], &hs)
    }

    fn reassemble_tls_records(records: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for rec in records {
            assert!(rec.len() >= 5);
            assert_eq!(rec[0], TLS_RECORD_HANDSHAKE);
            let len = u16::from_be_bytes([rec[3], rec[4]]) as usize;
            assert_eq!(rec.len(), 5 + len);
            out.extend_from_slice(&rec[5..]);
        }
        out
    }

    #[test]
    fn locates_sni_and_fragments_header_sni_and_version_split() {
        let raw = sample_client_hello_record("gateway.example.com");
        let range = find_sni_hostname_range(&raw[5..]).expect("sni range");
        assert_eq!(&raw[5..][range], b"gateway.example.com");

        // Sni mode: 2 records, neither contains full hostname
        let sni_frags = fragment_client_hello_record(&raw, TlsFragmentMode::Sni).unwrap();
        assert_eq!(sni_frags.len(), 2);
        assert_eq!(reassemble_tls_records(&sni_frags), &raw[5..]);
        for frag in &sni_frags {
            assert!(!frag.windows(19).any(|w| w == b"gateway.example.com"));
        }

        // Header mode: 3 records, first payload is exactly 2 bytes (splitting 4-byte HS header)
        let hdr_frags = fragment_client_hello_record(&raw, TlsFragmentMode::Header).unwrap();
        assert_eq!(hdr_frags.len(), 3);
        assert_eq!(hdr_frags[0].len(), 5 + 2);
        assert_eq!(reassemble_tls_records(&hdr_frags), &raw[5..]);
        for frag in &hdr_frags {
            assert!(!frag.windows(19).any(|w| w == b"gateway.example.com"));
        }

        // VersionSplit mode: record 0 uses 0x0303, subsequent records use 0x0301
        let ver_frags = fragment_client_hello_record(&raw, TlsFragmentMode::VersionSplit).unwrap();
        assert_eq!(ver_frags.len(), 3);
        assert_eq!(&ver_frags[0][1..3], &[0x03, 0x03]);
        assert_eq!(&ver_frags[1][1..3], &[0x03, 0x01]);
        assert_eq!(&ver_frags[2][1..3], &[0x03, 0x01]);
        assert_eq!(reassemble_tls_records(&ver_frags), &raw[5..]);
    }

    #[test]
    fn client_hello_evasion_omit_trailing_dot_and_padding_before_psk() {
        let host = b"gw.example.com";
        let mut sni_payload = Vec::new();
        sni_payload.extend_from_slice(&((3 + host.len()) as u16).to_be_bytes());
        sni_payload.push(0);
        sni_payload.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_payload.extend_from_slice(host);

        let mut exts = vec![
            (TLS_EXT_SERVER_NAME, sni_payload.clone()),
            (0x0010, vec![0, 2, 1, b'x']),
            (TLS_EXT_PRE_SHARED_KEY, vec![1, 2, 3]),
        ];
        apply_client_hello_evasion(&mut exts, TlsSniMode::TrailingDot, 128);
        assert_eq!(exts[0].0, TLS_EXT_SERVER_NAME);
        assert!(exts[0].1.ends_with(b"gw.example.com."));
        let list_len = u16::from_be_bytes([exts[0].1[0], exts[0].1[1]]) as usize;
        let name_len = u16::from_be_bytes([exts[0].1[3], exts[0].1[4]]) as usize;
        assert_eq!(list_len, 3 + host.len() + 1);
        assert_eq!(name_len, host.len() + 1);
        // Padding inserted before PSK (0x0029 must remain last).
        assert_eq!(exts[2].0, TLS_EXT_PADDING);
        assert_eq!(exts[2].1.len(), 128);
        assert_eq!(exts[3].0, TLS_EXT_PRE_SHARED_KEY);

        let mut omit_exts = vec![(TLS_EXT_SERVER_NAME, sni_payload), (0x0010, vec![1])];
        apply_client_hello_evasion(&mut omit_exts, TlsSniMode::Omit, 0);
        assert_eq!(omit_exts.len(), 1);
        assert_eq!(omit_exts[0].0, 0x0010);
    }

    struct RecordingWriter {
        writes: Vec<Vec<u8>>,
        flushes: usize,
    }

    impl AsyncWrite for RecordingWriter {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes.push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes += 1;
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn fragment_stream_emits_separate_writes_then_passthrough() {
        let raw = sample_client_hello_record("edge.example.org");
        let writer = RecordingWriter {
            writes: Vec::new(),
            flushes: 0,
        };
        let mut stream = TlsFragmentStream::new(writer, TlsFragmentMode::Header)
            .with_inter_fragment_delay(Duration::ZERO);

        // Write ClientHello + trailing application data in one chunk to verify
        // only the first record is fragmented and subsequent data passes through.
        let mut combined = raw.clone();
        combined.extend_from_slice(b"after-hello");
        stream.write_all(&combined).await.unwrap();
        stream.flush().await.unwrap();

        let inner = stream.into_inner();
        assert_eq!(inner.writes.len(), 4);
        assert_eq!(inner.writes[0].len(), 7); // 5-byte TLS header + 2-byte HS prefix
                                              // 3 fragments => 2 boundary flushes + 1 explicit flush.
        assert_eq!(inner.flushes, 3);
        assert_eq!(reassemble_tls_records(&inner.writes[..3]), &raw[5..]);
        assert_eq!(inner.writes[3], b"after-hello");
    }

    #[tokio::test]
    async fn fragment_stream_paces_segments_with_inter_fragment_delay() {
        let raw = sample_client_hello_record("paced.example.org");
        let writer = RecordingWriter {
            writes: Vec::new(),
            flushes: 0,
        };
        let pacing = Duration::from_millis(5);
        let mut stream = TlsFragmentStream::new(writer, TlsFragmentMode::Header)
            .with_inter_fragment_delay(pacing);

        let started = tokio::time::Instant::now();
        stream.write_all(&raw).await.unwrap();
        let elapsed = started.elapsed();

        let inner = stream.into_inner();
        assert_eq!(inner.writes.len(), 3);
        assert_eq!(inner.flushes, 2);
        assert!(
            elapsed >= pacing * 2,
            "expected >= 10ms virtual pacing delay, got {elapsed:?}"
        );
        assert_eq!(reassemble_tls_records(&inner.writes), &raw[5..]);
    }

    #[test]
    fn dpi_error_classifier_excludes_certificate_failures() {
        let reset = io::Error::new(io::ErrorKind::ConnectionReset, "connection reset by peer");
        assert!(is_dpi_indicative_tls_error(&reset));

        let eof = io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "unexpected eof during handshake",
        );
        assert!(is_dpi_indicative_tls_error(&eof));

        let cert = rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer);
        assert!(!is_dpi_indicative_tls_error(&cert));
    }

    #[test]
    fn hex_punycode_sni_rewrites_server_name_extension_and_decodes_cleanly() {
        let hostname = "gw.example.com";
        let mut sni_ext = Vec::new();
        let list_len = (3 + hostname.len()) as u16;
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(hostname.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(hostname.as_bytes());

        let mut exts = vec![(TLS_EXT_SERVER_NAME, sni_ext)];
        apply_client_hello_evasion(&mut exts, TlsSniMode::HexPunycode, 0);

        assert_eq!(exts.len(), 1);
        let payload = &exts[0].1;
        let name_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
        let wire_sni = std::str::from_utf8(&payload[5..5 + name_len]).unwrap();
        assert!(wire_sni.starts_with("xn--"));
        assert!(!wire_sni.contains("example"));
        assert_eq!(
            porta_wire::evasion::decode_hex_punycode_sni(wire_sni).as_deref(),
            Some(hostname)
        );
    }

    #[test]
    fn effective_quic_evasion_flags_covers_all_modes_and_auto_levels() {
        assert_eq!(
            effective_quic_evasion_flags(QuicEvasionMode::Off, 2),
            QuicEvasionFlags::default()
        );
        assert_eq!(
            effective_quic_evasion_flags(QuicEvasionMode::Auto, 0),
            QuicEvasionFlags::default()
        );
        assert_eq!(
            effective_quic_evasion_flags(QuicEvasionMode::Auto, 1),
            QuicEvasionFlags {
                decoy_crypto: true,
                ack_prefix: false,
            }
        );
        assert_eq!(
            effective_quic_evasion_flags(QuicEvasionMode::Auto, 2),
            QuicEvasionFlags {
                decoy_crypto: true,
                ack_prefix: true,
            }
        );
        assert_eq!(
            effective_quic_evasion_flags(QuicEvasionMode::DecoyCrypto, 0),
            QuicEvasionFlags {
                decoy_crypto: true,
                ack_prefix: false,
            }
        );
        assert_eq!(
            effective_quic_evasion_flags(QuicEvasionMode::AckPrefix, 0),
            QuicEvasionFlags {
                decoy_crypto: false,
                ack_prefix: true,
            }
        );
        assert_eq!(
            effective_quic_evasion_flags(QuicEvasionMode::DecoyAndAck, 0),
            QuicEvasionFlags {
                decoy_crypto: true,
                ack_prefix: true,
            }
        );
    }

    #[test]
    fn effective_tls_evasion_covers_all_auto_levels_and_ech_guard() {
        let auto_cfg = EvasionConfig {
            tls_fragment: TlsFragmentMode::Auto,
            tls_sni_mode: TlsSniMode::Normal,
            ..Default::default()
        };
        assert_eq!(
            effective_tls_evasion(auto_cfg, 0, false),
            EffectiveTlsEvasion {
                tls_fragment: TlsFragmentMode::Off,
                tls_sni_mode: TlsSniMode::Normal,
            }
        );
        assert_eq!(
            effective_tls_evasion(auto_cfg, 1, false),
            EffectiveTlsEvasion {
                tls_fragment: TlsFragmentMode::Header,
                tls_sni_mode: TlsSniMode::Normal,
            }
        );
        assert_eq!(
            effective_tls_evasion(auto_cfg, 2, false),
            EffectiveTlsEvasion {
                tls_fragment: TlsFragmentMode::Header,
                tls_sni_mode: TlsSniMode::HexPunycode,
            }
        );
        // Active ECH already encrypts the real SNI inside ClientHelloInner, so
        // level-2 Auto must not rewrite the outer SNI to HexPunycode.
        assert_eq!(
            effective_tls_evasion(auto_cfg, 2, true),
            EffectiveTlsEvasion {
                tls_fragment: TlsFragmentMode::Header,
                tls_sni_mode: TlsSniMode::Normal,
            }
        );
        // Explicit non-Normal SNI mode is never overwritten by level-2 Auto.
        let omit_cfg = EvasionConfig {
            tls_fragment: TlsFragmentMode::Auto,
            tls_sni_mode: TlsSniMode::Omit,
            ..Default::default()
        };
        assert_eq!(
            effective_tls_evasion(omit_cfg, 2, false),
            EffectiveTlsEvasion {
                tls_fragment: TlsFragmentMode::Header,
                tls_sni_mode: TlsSniMode::Omit,
            }
        );
        // Explicit non-Auto fragmentation preserves configured settings.
        let fixed_cfg = EvasionConfig {
            tls_fragment: TlsFragmentMode::Header,
            tls_sni_mode: TlsSniMode::Normal,
            ..Default::default()
        };
        assert_eq!(
            effective_tls_evasion(fixed_cfg, 2, false),
            EffectiveTlsEvasion {
                tls_fragment: TlsFragmentMode::Header,
                tls_sni_mode: TlsSniMode::Normal,
            }
        );
    }
}
