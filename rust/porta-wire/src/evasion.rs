//! Wire-level DPI / censorship-evasion configuration shared across manifests,
//! `porta://profile?...` URIs, and clients.
//!
//! All strategies default to `Off` / `Normal` / `0` so standard connections
//! preserve exact browser mimicry (Chrome / Edge / Firefox JA4, HTTP/2, HTTP/3,
//! and QUIC Initial parity). Evasions are strictly opt-in or adaptive-fallback
//! (clean browser mimicry first, escalating only on DPI-indicative transport
//! failure).

use std::fmt;
use std::str::FromStr;

use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Upper bound on RFC 7685 TLS `ClientHello` padding bytes so the handshake
/// message stays safely inside a single 16 KiB TLS record.
pub const MAX_TLS_PADDING: u16 = 4096;
/// Upper bound on decoded RFC 9849 `ECHConfigList` wire bytes.
pub const MAX_ECH_CONFIG_BYTES: usize = 8192;
/// Prefix used by CircumVolve Hex-Punycode SNI labels (`xn--<lowercase-hex>`).
pub const HEX_PUNYCODE_PREFIX: &str = "xn--";
/// Maximum raw hostname bytes encoded per DNS label so `"xn--" + 2 * N <= 63`
/// (4 + 58 = 62 bytes), respecting RFC 1035 §2.3.4.
pub const HEX_PUNYCODE_MAX_BYTES_PER_LABEL: usize = 29;
/// Maximum RFC 1035 DNS hostname length (excluding optional trailing root dot).
const MAX_DNS_HOSTNAME_BYTES: usize = 253;

/// TLS `ClientHello` record-layer fragmentation strategy (CircumVolve Tier 1).
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsFragmentMode {
    /// Disabled: emit the standard unfragmented browser `ClientHello` record.
    #[default]
    Off,
    /// Clean-first adaptive fallback: attempt a normal browser handshake first
    /// and escalate to `Header` fragmentation per endpoint on DPI-indicative
    /// transport failure (reset / EOF / timeout).
    Auto,
    /// Split the `ClientHello` across two TLS Handshake records midway through
    /// the `server_name` (SNI) hostname.
    Sni,
    /// Emit a 2-byte first TLS Handshake record splitting the 4-byte handshake
    /// header (`type + uint24 length`), followed by an SNI-split remainder.
    Header,
    /// Like `Header`, additionally alternating the TLS outer record version
    /// (`0x0303` on the first fragment, `0x0301` on subsequent fragments).
    VersionSplit,
}

impl TlsFragmentMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Auto => "auto",
            Self::Sni => "sni",
            Self::Header => "header",
            Self::VersionSplit => "version_split",
        }
    }

    pub const fn is_default(&self) -> bool {
        matches!(self, Self::Off)
    }
}

impl fmt::Display for TlsFragmentMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for TlsFragmentMode {
    type Err = EvasionParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "off" | "none" => Ok(Self::Off),
            "auto" | "adaptive" => Ok(Self::Auto),
            "sni" => Ok(Self::Sni),
            "header" | "hdr" => Ok(Self::Header),
            "version_split" | "version-split" | "version" => Ok(Self::VersionSplit),
            _ => Err(EvasionParseError::InvalidTlsFragmentMode),
        }
    }
}

/// TLS `ClientHello` SNI (`server_name`, `0x0000`) shaping strategy (CircumVolve Tier 2).
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsSniMode {
    /// Standard browser SNI extension (unchanged).
    #[default]
    Normal,
    /// Omit the `server_name` (`0x0000`) extension entirely (works with
    /// non-SNI-cloaked or thumbprint-pinned gateways while keeping certificate
    /// verification pinned to the gateway hostname).
    Omit,
    /// Append a trailing DNS root dot (`.`) to the `server_name` hostname
    /// (e.g. `gw.example.com.`). Accepted by `porta-server` SNI cloaking while
    /// bypassing strict exact-string SNI matchers.
    TrailingDot,
    /// Encode the `server_name` hostname as lowercase hexadecimal DNS labels
    /// prefixed with `xn--` (CircumVolve Hex-Punycode SNI, e.g.
    /// `xn--67772e6578616d706c652e636f6d`). Hostnames longer than 29 bytes are
    /// split across dot-separated `xn--<hex>` labels within RFC 1035's 63-byte
    /// label limit. Accepted by `porta-server` SNI cloaking while keeping
    /// certificate verification pinned to the real gateway hostname.
    HexPunycode,
}

impl TlsSniMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Omit => "omit",
            Self::TrailingDot => "trailing_dot",
            Self::HexPunycode => "hex_punycode",
        }
    }

    pub const fn is_default(&self) -> bool {
        matches!(self, Self::Normal)
    }
}

impl fmt::Display for TlsSniMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for TlsSniMode {
    type Err = EvasionParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "normal" | "default" => Ok(Self::Normal),
            "omit" | "none" | "strip" => Ok(Self::Omit),
            "trailing_dot" | "trailing-dot" | "dot" => Ok(Self::TrailingDot),
            "hex_punycode" | "hex-punycode" | "punycode" => Ok(Self::HexPunycode),
            _ => Err(EvasionParseError::InvalidTlsSniMode),
        }
    }
}

fn is_valid_ascii_dns_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > MAX_DNS_HOSTNAME_BYTES || !host.is_ascii() {
        return false;
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
    }
    true
}

/// Encodes an ASCII DNS hostname into CircumVolve Hex-Punycode SNI form
/// (`xn--<lowercase-hex>`), splitting hostnames longer than
/// [`HEX_PUNYCODE_MAX_BYTES_PER_LABEL`] across dot-separated `xn--<hex>` labels
/// so every label stays valid under RFC 1035 (<= 63 bytes) and total hostname
/// length remains <= 253 bytes.
///
/// Returns `None` if `host` is not a valid ASCII DNS hostname, is already an
/// IP literal, or if the encoded form exceeds 253 bytes (raw hostnames > 110
/// bytes).
pub fn encode_hex_punycode_sni(host: &str) -> Option<String> {
    let trimmed = host.trim().trim_end_matches('.');
    if !is_valid_ascii_dns_hostname(trimmed) {
        return None;
    }
    let normalized = trimmed.to_ascii_lowercase();
    let bytes = normalized.as_bytes();
    let mut encoded = String::with_capacity(
        bytes.len() * 2 + (bytes.len() / HEX_PUNYCODE_MAX_BYTES_PER_LABEL + 1) * 5,
    );
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (idx, chunk) in bytes.chunks(HEX_PUNYCODE_MAX_BYTES_PER_LABEL).enumerate() {
        if idx > 0 {
            encoded.push('.');
        }
        encoded.push_str(HEX_PUNYCODE_PREFIX);
        for &byte in chunk {
            encoded.push(HEX[(byte >> 4) as usize] as char);
            encoded.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    if encoded.len() > MAX_DNS_HOSTNAME_BYTES {
        return None;
    }
    Some(encoded)
}

/// Decodes a CircumVolve Hex-Punycode SNI hostname (`xn--<hex>[.xn--<hex>...]`)
/// back to its normalized lowercase ASCII DNS hostname.
///
/// Returns `None` for normal hostnames, real IDN Punycode hostnames (which use
/// non-hex characters or non-`xn--` TLD labels), malformed hex, or payloads
/// that do not decode to a valid ASCII DNS hostname.
pub fn decode_hex_punycode_sni(sni: &str) -> Option<String> {
    let trimmed = sni.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > MAX_DNS_HOSTNAME_BYTES || !trimmed.is_ascii() {
        return None;
    }
    let mut decoded_bytes = Vec::with_capacity(trimmed.len() / 2);
    for label in trimmed.split('.') {
        if label.len() > 63 || label.len() < HEX_PUNYCODE_PREFIX.len() + 2 {
            return None;
        }
        let prefix = &label[..HEX_PUNYCODE_PREFIX.len()];
        if !prefix.eq_ignore_ascii_case(HEX_PUNYCODE_PREFIX) {
            return None;
        }
        let hex_part = &label[HEX_PUNYCODE_PREFIX.len()..];
        if !hex_part.len().is_multiple_of(2)
            || hex_part.len() > HEX_PUNYCODE_MAX_BYTES_PER_LABEL * 2
        {
            return None;
        }
        for &[hi_b, lo_b] in hex_part.as_bytes().as_chunks::<2>().0 {
            let hi = decode_hex_nibble(hi_b)?;
            let lo = decode_hex_nibble(lo_b)?;
            decoded_bytes.push((hi << 4) | lo);
        }
    }
    let decoded = String::from_utf8(decoded_bytes).ok()?;
    let normalized = decoded.to_ascii_lowercase();
    if !is_valid_ascii_dns_hostname(&normalized) {
        return None;
    }
    Some(normalized)
}

#[inline]
fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// QUIC Initial packet DPI evasion strategy (CircumVolve Tier 3).
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuicEvasionMode {
    /// Disabled: emit the standard browser QUIC Initial packet shape.
    #[default]
    Off,
    /// Clean-first adaptive fallback: attempt a normal browser QUIC handshake
    /// first, then escalate per endpoint to `DecoyCrypto`, and if still blocked
    /// escalate further to `DecoyAndAck`.
    Auto,
    /// Inject one bounded, non-retransmitted high-offset decoy `CRYPTO` frame
    /// into the first QUIC Initial flight to defeat stateless QUIC SNI
    /// extractors while staying RFC 9000 compliant.
    DecoyCrypto,
    /// Prepend one benign `ACK(largest=0, delay=0, first_ack_range=0)` frame
    /// before `CRYPTO` frames in the client's first QUIC Initial packet
    /// (CircumVolve QUIC leading-ACK strategy; requires a gateway with
    /// Initial ACK prefix tolerance).
    AckPrefix,
    /// Combine both a leading `ACK(0)` prefix frame and a bounded high-offset
    /// decoy `CRYPTO` frame in the client's first QUIC Initial flight.
    DecoyAndAck,
}

impl QuicEvasionMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Auto => "auto",
            Self::DecoyCrypto => "decoy_crypto",
            Self::AckPrefix => "ack_prefix",
            Self::DecoyAndAck => "decoy_and_ack",
        }
    }

    pub const fn is_default(&self) -> bool {
        matches!(self, Self::Off)
    }
}

impl fmt::Display for QuicEvasionMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for QuicEvasionMode {
    type Err = EvasionParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "off" | "none" => Ok(Self::Off),
            "auto" | "adaptive" => Ok(Self::Auto),
            "decoy_crypto" | "decoy-crypto" | "decoy" => Ok(Self::DecoyCrypto),
            "ack_prefix" | "ack-prefix" | "ack" => Ok(Self::AckPrefix),
            "decoy_and_ack" | "decoy-and-ack" | "both" => Ok(Self::DecoyAndAck),
            _ => Err(EvasionParseError::InvalidQuicEvasionMode),
        }
    }
}

/// RFC 9849 TLS Encrypted Client Hello (ECH) mode.
///
/// When `Off`, browser-native GREASE ECH (`0xfe0d`) remains active in the
/// Chrome/Firefox `ClientHello` customizer. When `Auto`, the client uses an
/// explicit `ech_config` or queries DoH `HTTPS` (`QTYPE=65`, SvcParamKey `5`)
/// and enables real ECH when published, falling back cleanly otherwise. When
/// `Require`, the handshake fails closed if no valid `ECHConfigList` is
/// available.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsEchMode {
    #[default]
    Off,
    Auto,
    Require,
}

impl TlsEchMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Auto => "auto",
            Self::Require => "require",
        }
    }

    pub const fn is_default(&self) -> bool {
        matches!(self, Self::Off)
    }
}

impl fmt::Display for TlsEchMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for TlsEchMode {
    type Err = EvasionParseError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "off" | "none" | "false" | "0" => Ok(Self::Off),
            "auto" | "adaptive" | "prefer" | "true" | "1" => Ok(Self::Auto),
            "require" | "required" | "strict" | "force" => Ok(Self::Require),
            _ => Err(EvasionParseError::InvalidTlsEchMode),
        }
    }
}

/// Decodes a base64 or base64url encoded RFC 9849 `ECHConfigList` wire payload
/// and verifies its outer 2-byte big-endian length prefix.
pub fn decode_ech_config_base64(value: &str) -> Result<Vec<u8>, EvasionParseError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ECH_CONFIG_BYTES * 4 / 3 + 8 {
        return Err(EvasionParseError::InvalidEchConfig);
    }
    let decoded = STANDARD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
        .map_err(|_| EvasionParseError::InvalidEchConfig)?;
    if !valid_ech_config_list_bytes(&decoded) {
        return Err(EvasionParseError::InvalidEchConfig);
    }
    Ok(decoded)
}

/// Validates raw RFC 9849 `ECHConfigList` bytes (outer 2-byte length prefix
/// matching payload length and complete inner `ECHConfig` entries with non-zero
/// contents length, bounded to [`MAX_ECH_CONFIG_BYTES`]).
pub fn valid_ech_config_list_bytes(bytes: &[u8]) -> bool {
    if bytes.len() < 6 || bytes.len() > MAX_ECH_CONFIG_BYTES {
        return false;
    }
    let declared = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
    if declared + 2 != bytes.len() {
        return false;
    }
    let mut offset = 2;
    let mut entries = 0_usize;
    while offset < bytes.len() {
        if offset + 4 > bytes.len() {
            return false;
        }
        let version = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        if version == 0 {
            return false;
        }
        let contents_len = u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]) as usize;
        offset += 4;
        if offset
            .checked_add(contents_len)
            .is_none_or(|end| end > bytes.len())
        {
            return false;
        }
        offset += contents_len;
        entries += 1;
    }
    entries > 0
}

/// Returns true when `value` is a structurally valid base64/base64url
/// `ECHConfigList`.
pub fn valid_ech_config_base64(value: &str) -> bool {
    decode_ech_config_base64(value).is_ok()
}

const fn is_zero_u16(value: &u16) -> bool {
    *value == 0
}

/// Combined DPI / censorship-evasion configuration.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct EvasionConfig {
    #[serde(default, skip_serializing_if = "TlsFragmentMode::is_default")]
    pub tls_fragment: TlsFragmentMode,
    #[serde(default, skip_serializing_if = "TlsSniMode::is_default")]
    pub tls_sni_mode: TlsSniMode,
    /// Optional RFC 7685 (`0x0015`) zero-padding length added to `ClientHello`
    /// (`0..=4096`).
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub tls_padding: u16,
    #[serde(default, skip_serializing_if = "QuicEvasionMode::is_default")]
    pub quic_evasion: QuicEvasionMode,
    #[serde(default, skip_serializing_if = "TlsEchMode::is_default")]
    pub tls_ech: TlsEchMode,
}

impl EvasionConfig {
    /// Clean-first adaptive profile: tries exact browser mimicry first and
    /// escalates automatically per endpoint when DPI interference is detected.
    pub const fn adaptive() -> Self {
        Self {
            tls_fragment: TlsFragmentMode::Auto,
            tls_sni_mode: TlsSniMode::Normal,
            tls_padding: 0,
            quic_evasion: QuicEvasionMode::Auto,
            tls_ech: TlsEchMode::Off,
        }
    }

    /// Always-on preset combining CircumVolve's strongest RFC-compatible TLS
    /// and QUIC evasions (`Header` + `TrailingDot` + `DecoyCrypto`).
    pub const fn aggressive() -> Self {
        Self {
            tls_fragment: TlsFragmentMode::Header,
            tls_sni_mode: TlsSniMode::TrailingDot,
            tls_padding: 0,
            quic_evasion: QuicEvasionMode::DecoyCrypto,
            tls_ech: TlsEchMode::Off,
        }
    }

    /// Returns the preset label matching the non-ECH DPI evasion fields
    /// (`"off"`, `"auto"`, `"aggressive"`, or `"custom"`).
    pub const fn preset_label(&self) -> &'static str {
        let base = Self {
            tls_fragment: self.tls_fragment,
            tls_sni_mode: self.tls_sni_mode,
            tls_padding: self.tls_padding,
            quic_evasion: self.quic_evasion,
            tls_ech: TlsEchMode::Off,
        };
        if matches!(
            (
                base.tls_fragment,
                base.tls_sni_mode,
                base.tls_padding,
                base.quic_evasion
            ),
            (
                TlsFragmentMode::Off,
                TlsSniMode::Normal,
                0,
                QuicEvasionMode::Off
            )
        ) {
            "off"
        } else if matches!(
            (
                base.tls_fragment,
                base.tls_sni_mode,
                base.tls_padding,
                base.quic_evasion
            ),
            (
                TlsFragmentMode::Auto,
                TlsSniMode::Normal,
                0,
                QuicEvasionMode::Auto
            )
        ) {
            "auto"
        } else if matches!(
            (
                base.tls_fragment,
                base.tls_sni_mode,
                base.tls_padding,
                base.quic_evasion
            ),
            (
                TlsFragmentMode::Header,
                TlsSniMode::TrailingDot,
                0,
                QuicEvasionMode::DecoyCrypto
            )
        ) {
            "aggressive"
        } else {
            "custom"
        }
    }

    /// Parses a named evasion preset (`off`, `auto`, `aggressive`).
    pub fn from_preset(value: &str) -> Result<Self, EvasionParseError> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "off" | "none" | "default" => Ok(Self::default()),
            "auto" | "adaptive" => Ok(Self::adaptive()),
            "aggressive" | "max" => Ok(Self::aggressive()),
            _ => Err(EvasionParseError::InvalidPreset),
        }
    }

    pub const fn is_default(&self) -> bool {
        self.tls_fragment.is_default()
            && self.tls_sni_mode.is_default()
            && self.tls_padding == 0
            && self.quic_evasion.is_default()
            && self.tls_ech.is_default()
    }

    /// Alias for [`Self::is_default`].
    pub const fn is_off(&self) -> bool {
        self.is_default()
    }

    /// Returns true when neither `ClientHello` SNI rewriting nor RFC 7685
    /// padding is active.
    pub const fn is_hello_default(&self) -> bool {
        self.tls_sni_mode.is_default() && self.tls_padding == 0
    }

    pub fn validate(&self) -> Result<(), EvasionParseError> {
        if self.tls_padding > MAX_TLS_PADDING {
            return Err(EvasionParseError::InvalidTlsPadding);
        }
        Ok(())
    }

    /// Overlays fields from `override_cfg` on top of `self` with specificity
    /// precedence: an explicit concrete mode in `override_cfg` overrides `self`,
    /// an adaptive (`Auto`) mode in `override_cfg` preserves a more specific
    /// concrete mode in `self` (for example, per-gateway manifest settings), and
    /// `Off` / `Normal` / `0` falls back to `self`.
    pub const fn merge(self, override_cfg: Self) -> Self {
        Self {
            tls_fragment: match (self.tls_fragment, override_cfg.tls_fragment) {
                (_, TlsFragmentMode::Off) => self.tls_fragment,
                (
                    TlsFragmentMode::Sni | TlsFragmentMode::Header | TlsFragmentMode::VersionSplit,
                    TlsFragmentMode::Auto,
                ) => self.tls_fragment,
                (_, ov) => ov,
            },
            tls_sni_mode: if override_cfg.tls_sni_mode.is_default() {
                self.tls_sni_mode
            } else {
                override_cfg.tls_sni_mode
            },
            tls_padding: if override_cfg.tls_padding == 0 {
                self.tls_padding
            } else {
                override_cfg.tls_padding
            },
            quic_evasion: match (self.quic_evasion, override_cfg.quic_evasion) {
                (_, QuicEvasionMode::Off) => self.quic_evasion,
                (
                    QuicEvasionMode::DecoyCrypto
                    | QuicEvasionMode::AckPrefix
                    | QuicEvasionMode::DecoyAndAck,
                    QuicEvasionMode::Auto,
                ) => self.quic_evasion,
                (_, ov) => ov,
            },
            tls_ech: match (self.tls_ech, override_cfg.tls_ech) {
                (_, TlsEchMode::Off) => self.tls_ech,
                (TlsEchMode::Require, TlsEchMode::Auto) => self.tls_ech,
                (_, ov) => ov,
            },
        }
    }
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum EvasionParseError {
    #[error("invalid evasion preset (expected off, auto, or aggressive)")]
    InvalidPreset,
    #[error("invalid tls_fragment mode (expected off, auto, sni, header, or version_split)")]
    InvalidTlsFragmentMode,
    #[error("invalid tls_sni_mode (expected normal, omit, trailing_dot, or hex_punycode)")]
    InvalidTlsSniMode,
    #[error("invalid tls_padding (must be 0..=4096)")]
    InvalidTlsPadding,
    #[error(
        "invalid quic_evasion mode (expected off, auto, decoy_crypto, ack_prefix, or decoy_and_ack)"
    )]
    InvalidQuicEvasionMode,
    #[error("invalid tls_ech mode (expected off, auto, or require)")]
    InvalidTlsEchMode,
    #[error("invalid RFC 9849 ECHConfigList base64 payload")]
    InvalidEchConfig,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_clean_and_serializes_empty() {
        let cfg = EvasionConfig::default();
        assert!(cfg.is_default());
        assert!(cfg.is_hello_default());
        assert_eq!(serde_json::to_string(&cfg).unwrap(), "{}");
        assert_eq!(serde_json::from_str::<EvasionConfig>("{}").unwrap(), cfg);
    }

    #[test]
    fn roundtrips_all_modes_and_presets() {
        assert_eq!(
            EvasionConfig::from_preset("auto").unwrap(),
            EvasionConfig::adaptive()
        );
        assert_eq!(
            EvasionConfig::from_preset("aggressive").unwrap(),
            EvasionConfig::aggressive()
        );
        assert_eq!(
            "version-split".parse::<TlsFragmentMode>().unwrap(),
            TlsFragmentMode::VersionSplit
        );
        assert_eq!(
            "trailing-dot".parse::<TlsSniMode>().unwrap(),
            TlsSniMode::TrailingDot
        );
        assert_eq!(
            "hex-punycode".parse::<TlsSniMode>().unwrap(),
            TlsSniMode::HexPunycode
        );
        assert_eq!(
            "punycode".parse::<TlsSniMode>().unwrap(),
            TlsSniMode::HexPunycode
        );
        assert_eq!(
            "decoy-crypto".parse::<QuicEvasionMode>().unwrap(),
            QuicEvasionMode::DecoyCrypto
        );
        assert_eq!(
            "ack-prefix".parse::<QuicEvasionMode>().unwrap(),
            QuicEvasionMode::AckPrefix
        );
        assert_eq!(
            "decoy-and-ack".parse::<QuicEvasionMode>().unwrap(),
            QuicEvasionMode::DecoyAndAck
        );
        assert_eq!(
            "require".parse::<TlsEchMode>().unwrap(),
            TlsEchMode::Require
        );
        let cfg = EvasionConfig {
            tls_fragment: TlsFragmentMode::Header,
            tls_sni_mode: TlsSniMode::TrailingDot,
            tls_padding: 512,
            quic_evasion: QuicEvasionMode::DecoyCrypto,
            tls_ech: TlsEchMode::Auto,
        };
        assert!(cfg.validate().is_ok());
        let json = serde_json::to_string(&cfg).unwrap();
        assert_eq!(serde_json::from_str::<EvasionConfig>(&json).unwrap(), cfg);
    }

    #[test]
    fn validates_ech_config_list_base64() {
        let valid = STANDARD.encode([0x00, 0x04, 0xfe, 0x0d, 0x00, 0x00]);
        assert_eq!(
            decode_ech_config_base64(&valid).unwrap(),
            vec![0x00, 0x04, 0xfe, 0x0d, 0x00, 0x00]
        );
        let valid_url = URL_SAFE_NO_PAD.encode([0x00, 0x04, 0xfe, 0x0d, 0x00, 0x00]);
        assert!(valid_ech_config_base64(&valid_url));
        // Wrong length prefix and truncated/zero-version inner ECHConfig entry
        let bad_len = STANDARD.encode([0x00, 0x08, 0xfe, 0x0d, 0x00, 0x00]);
        assert_eq!(
            decode_ech_config_base64(&bad_len),
            Err(EvasionParseError::InvalidEchConfig)
        );
        assert!(!valid_ech_config_list_bytes(&[0x00, 0x02, 0x00, 0x00]));
        assert!(!valid_ech_config_list_bytes(&[
            0x00, 0x04, 0xfe, 0x0d, 0x00, 0x02
        ]));
        assert!(!valid_ech_config_base64("not-valid-base64!!!"));
    }

    #[test]
    fn rejects_excessive_padding() {
        let cfg = EvasionConfig {
            tls_padding: MAX_TLS_PADDING + 1,
            ..EvasionConfig::default()
        };
        assert_eq!(cfg.validate(), Err(EvasionParseError::InvalidTlsPadding));
    }

    #[test]
    fn merge_preserves_concrete_gateway_settings_under_auto_profile() {
        let gateway = EvasionConfig {
            tls_fragment: TlsFragmentMode::Header,
            tls_sni_mode: TlsSniMode::Omit,
            tls_padding: 256,
            quic_evasion: QuicEvasionMode::DecoyCrypto,
            tls_ech: TlsEchMode::Require,
        };
        let merged = gateway.merge(EvasionConfig::adaptive());
        assert_eq!(merged, gateway);

        let user_override = EvasionConfig {
            tls_fragment: TlsFragmentMode::VersionSplit,
            tls_sni_mode: TlsSniMode::TrailingDot,
            tls_padding: 512,
            quic_evasion: QuicEvasionMode::DecoyCrypto,
            tls_ech: TlsEchMode::Require,
        };
        assert_eq!(gateway.merge(user_override), user_override);

        assert_eq!(
            EvasionConfig::default().merge(EvasionConfig::adaptive()),
            EvasionConfig::adaptive()
        );
        assert_eq!(gateway.merge(EvasionConfig::default()), gateway);
    }

    #[test]
    fn hex_punycode_sni_roundtrips_short_and_long_hostnames() {
        let short = "porta-hk.i-csu.org";
        let encoded = encode_hex_punycode_sni(short).expect("encode short host");
        assert!(encoded.starts_with("xn--"));
        assert!(!encoded.contains('.'));
        assert!(encoded.len() <= 63);
        assert_eq!(decode_hex_punycode_sni(&encoded).as_deref(), Some(short));
        // Case-insensitive & trailing-dot tolerant on decode.
        assert_eq!(
            decode_hex_punycode_sni(&format!("{}.", encoded.to_ascii_uppercase())).as_deref(),
            Some(short)
        );

        // Long hostname (> 29 bytes) splits across multiple RFC 1035 compliant labels.
        let long = "very-long-gateway-subdomain.eu-central.example.org";
        assert!(long.len() > HEX_PUNYCODE_MAX_BYTES_PER_LABEL);
        let encoded_long = encode_hex_punycode_sni(long).expect("encode long host");
        let labels: Vec<&str> = encoded_long.split('.').collect();
        assert_eq!(labels.len(), 2);
        assert!(labels
            .iter()
            .all(|l| l.starts_with("xn--") && l.len() <= 63));
        assert_eq!(
            decode_hex_punycode_sni(&encoded_long).as_deref(),
            Some(long)
        );
    }

    #[test]
    fn hex_punycode_sni_rejects_invalid_and_real_idn_inputs() {
        // IP literals and invalid hostnames cannot be encoded.
        assert_eq!(encode_hex_punycode_sni("1.2.3.4"), None);
        assert_eq!(encode_hex_punycode_sni("::1"), None);
        assert_eq!(encode_hex_punycode_sni(""), None);
        assert_eq!(encode_hex_punycode_sni("bad host"), None);

        // Normal hostnames and real IDN punycode must NOT falsely decode.
        assert_eq!(decode_hex_punycode_sni("porta-hk.i-csu.org"), None);
        assert_eq!(decode_hex_punycode_sni("xn--bcher-kva.example"), None);
        assert_eq!(decode_hex_punycode_sni("xn--123"), None); // odd hex length
        assert_eq!(decode_hex_punycode_sni("xn--0000"), None); // NUL bytes != hostname
        assert_eq!(decode_hex_punycode_sni("xn--2020"), None); // spaces != hostname
    }

    #[test]
    fn merge_preserves_ack_prefix_modes_under_auto_profile() {
        let ack = EvasionConfig {
            quic_evasion: QuicEvasionMode::AckPrefix,
            ..EvasionConfig::default()
        };
        assert_eq!(
            ack.merge(EvasionConfig::adaptive()).quic_evasion,
            QuicEvasionMode::AckPrefix
        );
        let both = EvasionConfig {
            quic_evasion: QuicEvasionMode::DecoyAndAck,
            ..EvasionConfig::default()
        };
        assert_eq!(
            both.merge(EvasionConfig::adaptive()).quic_evasion,
            QuicEvasionMode::DecoyAndAck
        );
    }
}
