//! `porta://profile?...` setup URI parser and generator.
//!
//! Supports both classic single-server profiles (`v=1`) and decentralized /
//! multi-gateway profiles carrying backup gateways, per-gateway relays,
//! signed manifest bootstrap URLs (`https://...` or `dns:...`), pinned
//! `manifest_key`, optional `manifest_secret`, and DoH resolvers.

use crate::evasion::EvasionConfig;
use crate::manifest::{
    normalize_sha256_thumbprint, parse_verifying_keys, valid_bootstrap_source, valid_https_origin,
    valid_https_url, valid_tls_sni_host, valid_ws_path, ManifestTransport,
};
use std::str::FromStr;
use thiserror::Error;

pub const PROFILE_URI_PREFIX: &str = "porta://profile?";
pub const MAX_PROFILE_URI_LEN: usize = 12_288;
pub const MAX_PROFILE_BACKUPS: usize = 16;
pub const MAX_PROFILE_EXCLUDES: usize = 64;
pub const MAX_PROFILE_EXCLUDE_DOMAINS: usize = 64;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ProfileUri {
    pub name: String,
    /// Primary gateway HTTPS origin (optional when `manifest_urls` + `manifest_key` are set).
    pub server: String,
    pub backup_servers: Vec<String>,
    pub token: String,
    pub transport: ManifestTransport,
    /// Relay specifications: either `<IP[:PORT]>` (single gateway) or
    /// `<GATEWAY_URL>=<IP[:PORT]>` (per-gateway relay).
    pub relays: Vec<String>,
    /// Bootstrap URLs or `dns:<domain>` TXT records for dynamic manifests.
    pub manifest_urls: Vec<String>,
    /// Base64url P-256 SPKI public key verifying dynamic manifests.
    pub manifest_key: String,
    /// Optional shared secret decrypting `EncryptedManifest` envelopes.
    pub manifest_secret: String,
    /// Optional DoH endpoint URLs (e.g. `https://1.1.1.1/dns-query`).
    pub doh_urls: Vec<String>,
    /// Bypass Mainland China domestic ISP/ICP routes outside a full tunnel.
    pub bypass_china: bool,
    /// Optional non-default unicast IPv4/IPv6 CIDRs bypassed outside a full tunnel.
    pub exclude_routes: Vec<String>,
    /// Optional DNS domain names resolved and bypassed outside a full tunnel.
    pub exclude_domains: Vec<String>,
    /// Optional custom WebSocket upgrade path (e.g. `/api/v2/realtime`).
    pub ws_path: String,
    /// Optional benign TLS ClientHello SNI hostname while still verifying X.509 against `server`.
    pub sni: String,
    /// Optional 64-hex SHA-256 certificate thumbprint pin for zero-domain / private-CA gateways.
    pub thumbprint: String,
    /// Optional wire-level DPI evasion settings (all off/normal by default).
    pub evasion: EvasionConfig,
    /// Optional base64/base64url-encoded RFC 9849 `ECHConfigList`.
    pub ech_config: String,
}

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum ProfileUriError {
    #[error("profile URI must start with porta://profile?")]
    InvalidScheme,
    #[error("profile URI is too long")]
    TooLong,
    #[error("unsupported profile URI version")]
    UnsupportedVersion,
    #[error("profile URI requires a server origin or a signed manifest source")]
    MissingServerOrManifest,
    #[error("invalid HTTPS server origin in profile URI")]
    InvalidServer,
    #[error("invalid client token in profile URI")]
    InvalidToken,
    #[error("invalid profile name")]
    InvalidName,
    #[error("invalid transport in profile URI")]
    InvalidTransport,
    #[error("invalid relay entry in profile URI")]
    InvalidRelay,
    #[error("invalid manifest source or key in profile URI")]
    InvalidManifest,
    #[error("invalid DoH URL in profile URI")]
    InvalidDohUrl,
    #[error("invalid bypass_china or exclude CIDR in profile URI")]
    InvalidExcludeRoute,
    #[error("invalid exclude_domain hostname in profile URI")]
    InvalidExcludeDomain,
    #[error("invalid WebSocket path in profile URI")]
    InvalidWsPath,
    #[error("invalid TLS SNI hostname in profile URI")]
    InvalidSni,
    #[error("invalid certificate SHA-256 thumbprint in profile URI")]
    InvalidThumbprint,
    #[error("invalid evasion setting in profile URI")]
    InvalidEvasion,
    #[error("malformed percent-encoding in profile URI")]
    InvalidEncoding,
}

impl ProfileUri {
    pub fn validate(&self) -> Result<(), ProfileUriError> {
        if self.name.len() > 80
            || self.name.trim() != self.name
            || self.name.chars().any(char::is_control)
        {
            return Err(ProfileUriError::InvalidName);
        }
        if self.token.is_empty()
            || self.token.len() > 512
            || self.token.trim() != self.token
            || !self.token.bytes().all(|b| (b' '..=b'~').contains(&b))
        {
            return Err(ProfileUriError::InvalidToken);
        }
        let has_server = !self.server.is_empty();
        let has_manifest = !self.manifest_urls.is_empty() && !self.manifest_key.is_empty();
        if !has_server && !has_manifest {
            return Err(ProfileUriError::MissingServerOrManifest);
        }
        if has_server && !valid_https_origin(&self.server) {
            return Err(ProfileUriError::InvalidServer);
        }
        if self.backup_servers.len() > MAX_PROFILE_BACKUPS
            || self
                .backup_servers
                .iter()
                .any(|server| !valid_https_origin(server))
        {
            return Err(ProfileUriError::InvalidServer);
        }
        if self.relays.len() > 16
            || self.relays.iter().any(|relay| {
                relay.is_empty()
                    || relay.len() > 560
                    || relay.chars().any(|c| c.is_control() || c.is_whitespace())
            })
        {
            return Err(ProfileUriError::InvalidRelay);
        }
        if !self.manifest_urls.is_empty() || !self.manifest_key.is_empty() {
            if self.manifest_urls.len() > 16
                || self
                    .manifest_urls
                    .iter()
                    .any(|source| !valid_bootstrap_source(source))
            {
                return Err(ProfileUriError::InvalidManifest);
            }
            if !self.manifest_key.is_empty() && parse_verifying_keys(&self.manifest_key).is_err() {
                return Err(ProfileUriError::InvalidManifest);
            }
            if !self.manifest_urls.is_empty() && self.manifest_key.is_empty() {
                return Err(ProfileUriError::InvalidManifest);
            }
        }
        if self.manifest_secret.len() > 256 || self.manifest_secret.chars().any(char::is_control) {
            return Err(ProfileUriError::InvalidManifest);
        }
        if self.doh_urls.len() > 8
            || self
                .doh_urls
                .iter()
                .any(|url| !url.eq_ignore_ascii_case("auto") && !valid_https_url(url))
        {
            return Err(ProfileUriError::InvalidDohUrl);
        }
        if self.exclude_routes.len() > MAX_PROFILE_EXCLUDES
            || self
                .exclude_routes
                .iter()
                .any(|cidr| !valid_exclude_cidr(cidr))
        {
            return Err(ProfileUriError::InvalidExcludeRoute);
        }
        if self.exclude_domains.len() > MAX_PROFILE_EXCLUDE_DOMAINS
            || self
                .exclude_domains
                .iter()
                .any(|domain| !valid_exclude_domain(domain))
        {
            return Err(ProfileUriError::InvalidExcludeDomain);
        }
        if !self.ws_path.is_empty() && !valid_ws_path(&self.ws_path) {
            return Err(ProfileUriError::InvalidWsPath);
        }
        if !self.sni.is_empty() && !valid_tls_sni_host(&self.sni) {
            return Err(ProfileUriError::InvalidSni);
        }
        if !self.thumbprint.is_empty() && normalize_sha256_thumbprint(&self.thumbprint).is_none() {
            return Err(ProfileUriError::InvalidThumbprint);
        }
        self.evasion
            .validate()
            .map_err(|_| ProfileUriError::InvalidEvasion)?;
        if !self.ech_config.is_empty() && !crate::evasion::valid_ech_config_base64(&self.ech_config)
        {
            return Err(ProfileUriError::InvalidEvasion);
        }
        Ok(())
    }

    pub fn to_uri(&self) -> Result<String, ProfileUriError> {
        self.validate()?;
        let mut params = Vec::new();
        if !self.name.is_empty() {
            params.push(format!("name={}", urlencode(&self.name)));
        }
        if !self.server.is_empty() {
            params.push(format!("server={}", urlencode(&self.server)));
        }
        for backup in &self.backup_servers {
            params.push(format!("backup={}", urlencode(backup)));
        }
        params.push(format!("token={}", urlencode(&self.token)));
        if self.transport != ManifestTransport::Auto {
            params.push(format!("transport={}", self.transport.as_str()));
        }
        for relay in &self.relays {
            params.push(format!("relay={}", urlencode(relay)));
        }
        for manifest_url in &self.manifest_urls {
            params.push(format!("manifest={}", urlencode(manifest_url)));
        }
        if !self.manifest_key.is_empty() {
            params.push(format!("manifest_key={}", urlencode(&self.manifest_key)));
        }
        if !self.manifest_secret.is_empty() {
            params.push(format!(
                "manifest_secret={}",
                urlencode(&self.manifest_secret)
            ));
        }
        for doh_url in &self.doh_urls {
            params.push(format!("doh={}", urlencode(doh_url)));
        }
        if self.bypass_china {
            params.push("bypass_china=1".to_owned());
        }
        for cidr in &self.exclude_routes {
            params.push(format!("exclude={}", urlencode(cidr.trim())));
        }
        for domain in &self.exclude_domains {
            if let Some(norm) = normalize_exclude_domain(domain) {
                params.push(format!("exclude_domain={}", urlencode(&norm)));
            }
        }
        if !self.ws_path.is_empty() {
            params.push(format!("ws_path={}", urlencode(&self.ws_path)));
        }
        if !self.sni.is_empty() {
            params.push(format!("sni={}", urlencode(&self.sni)));
        }
        if !self.thumbprint.is_empty() {
            let norm = normalize_sha256_thumbprint(&self.thumbprint)
                .ok_or(ProfileUriError::InvalidThumbprint)?;
            params.push(format!("thumbprint={}", urlencode(&norm)));
        }
        if !self.evasion.tls_fragment.is_default() {
            params.push(format!(
                "tls_fragment={}",
                self.evasion.tls_fragment.as_str()
            ));
        }
        if !self.evasion.tls_sni_mode.is_default() {
            params.push(format!(
                "tls_sni_mode={}",
                self.evasion.tls_sni_mode.as_str()
            ));
        }
        if self.evasion.tls_padding > 0 {
            params.push(format!("tls_padding={}", self.evasion.tls_padding));
        }
        if !self.evasion.quic_evasion.is_default() {
            params.push(format!(
                "quic_evasion={}",
                self.evasion.quic_evasion.as_str()
            ));
        }
        if !self.evasion.tls_ech.is_default() || !self.ech_config.is_empty() {
            params.push(format!("tls_ech={}", self.evasion.tls_ech.as_str()));
        }
        if !self.ech_config.is_empty() {
            params.push(format!("ech_config={}", urlencode(self.ech_config.trim())));
        }
        params.push("v=1".to_owned());
        let uri = format!("{PROFILE_URI_PREFIX}{}", params.join("&"));
        if uri.len() > MAX_PROFILE_URI_LEN {
            return Err(ProfileUriError::TooLong);
        }
        Ok(uri)
    }

    pub fn parse(input: &str) -> Result<Self, ProfileUriError> {
        let trimmed = input.trim();
        if trimmed.len() > MAX_PROFILE_URI_LEN {
            return Err(ProfileUriError::TooLong);
        }
        let Some(query) = trimmed.strip_prefix(PROFILE_URI_PREFIX) else {
            return Err(ProfileUriError::InvalidScheme);
        };
        let mut profile = Self::default();
        let mut version = None;
        let mut explicit_tls_ech = false;
        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (raw_key, raw_val) = pair.split_once('=').unwrap_or((pair, ""));
            let key = urldecode(raw_key)?;
            let value = urldecode(raw_val)?;
            match key.as_str() {
                "v" => version = Some(value),
                "name" => profile.name = value,
                "server" => profile.server = value,
                "backup" => {
                    if !value.is_empty() && !profile.backup_servers.contains(&value) {
                        profile.backup_servers.push(value);
                    }
                }
                "token" => profile.token = value,
                "transport" => {
                    profile.transport = ManifestTransport::from_str(&value)
                        .map_err(|_| ProfileUriError::InvalidTransport)?;
                }
                "relay" => {
                    if !value.is_empty() {
                        profile.relays.push(value);
                    }
                }
                "manifest" => {
                    if !value.is_empty() && !profile.manifest_urls.contains(&value) {
                        profile.manifest_urls.push(value);
                    }
                }
                "manifest_key" => {
                    for item in value.split(',') {
                        let trimmed = item.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        if profile.manifest_key.is_empty() {
                            profile.manifest_key = trimmed.to_owned();
                        } else if !profile.manifest_key.split(',').any(|k| k == trimmed) {
                            profile.manifest_key.push(',');
                            profile.manifest_key.push_str(trimmed);
                        }
                    }
                }
                "manifest_secret" => profile.manifest_secret = value,
                "doh" if !value.is_empty() && !profile.doh_urls.contains(&value) => {
                    profile.doh_urls.push(value);
                }
                "bypass_china" => match value.trim().to_ascii_lowercase().as_str() {
                    "1" | "true" => profile.bypass_china = true,
                    "0" | "false" | "" => profile.bypass_china = false,
                    _ => return Err(ProfileUriError::InvalidExcludeRoute),
                },
                "exclude" => {
                    let trimmed_cidr = value.trim();
                    if !trimmed_cidr.is_empty() {
                        let parsed = trimmed_cidr
                            .parse::<ipnet::IpNet>()
                            .map_err(|_| ProfileUriError::InvalidExcludeRoute)?
                            .trunc()
                            .to_string();
                        if !profile.exclude_routes.contains(&parsed) {
                            profile.exclude_routes.push(parsed);
                        }
                    }
                }
                "exclude_domain" | "exclude_domains" => {
                    for part in value.split(',') {
                        let trimmed_domain = part.trim();
                        if trimmed_domain.is_empty() {
                            continue;
                        }
                        let normalized = normalize_exclude_domain(trimmed_domain)
                            .ok_or(ProfileUriError::InvalidExcludeDomain)?;
                        if !profile.exclude_domains.contains(&normalized) {
                            profile.exclude_domains.push(normalized);
                        }
                    }
                }
                "ws_path" => profile.ws_path = value,
                "sni" => {
                    let trimmed_sni = value.trim().trim_end_matches('.').to_ascii_lowercase();
                    if !trimmed_sni.is_empty() {
                        if !valid_tls_sni_host(&trimmed_sni) {
                            return Err(ProfileUriError::InvalidSni);
                        }
                        profile.sni = trimmed_sni;
                    }
                }
                "thumbprint" => {
                    let trimmed_tp = value.trim();
                    if !trimmed_tp.is_empty() {
                        profile.thumbprint = normalize_sha256_thumbprint(trimmed_tp)
                            .ok_or(ProfileUriError::InvalidThumbprint)?;
                    }
                }
                "evasion" => {
                    let preset = EvasionConfig::from_preset(&value)
                        .map_err(|_| ProfileUriError::InvalidEvasion)?;
                    if value.trim().eq_ignore_ascii_case("off") {
                        explicit_tls_ech = true;
                    }
                    profile.evasion = preset.merge(profile.evasion);
                }
                "tls_fragment" => {
                    profile.evasion.tls_fragment =
                        value.parse().map_err(|_| ProfileUriError::InvalidEvasion)?;
                }
                "tls_sni_mode" => {
                    profile.evasion.tls_sni_mode =
                        value.parse().map_err(|_| ProfileUriError::InvalidEvasion)?;
                }
                "tls_padding" => {
                    let trimmed_pad = value.trim();
                    if !trimmed_pad.is_empty() {
                        profile.evasion.tls_padding = trimmed_pad
                            .parse::<u16>()
                            .map_err(|_| ProfileUriError::InvalidEvasion)?;
                    }
                }
                "quic_evasion" => {
                    profile.evasion.quic_evasion =
                        value.parse().map_err(|_| ProfileUriError::InvalidEvasion)?;
                }
                "tls_ech" | "ech" => {
                    profile.evasion.tls_ech =
                        value.parse().map_err(|_| ProfileUriError::InvalidEvasion)?;
                    explicit_tls_ech = true;
                }
                "ech_config" => {
                    let trimmed_ech = value.trim();
                    if !trimmed_ech.is_empty() {
                        if !crate::evasion::valid_ech_config_base64(trimmed_ech) {
                            return Err(ProfileUriError::InvalidEvasion);
                        }
                        profile.ech_config = trimmed_ech.to_owned();
                    }
                }
                _ => {}
            }
        }
        if !profile.ech_config.is_empty()
            && !explicit_tls_ech
            && profile.evasion.tls_ech == crate::evasion::TlsEchMode::Off
        {
            profile.evasion.tls_ech = crate::evasion::TlsEchMode::Auto;
        }
        if let Some(v) = version.as_deref() {
            if v != "1" {
                return Err(ProfileUriError::UnsupportedVersion);
            }
        }
        profile.validate()?;
        Ok(profile)
    }
}

fn urlencode(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                output.push(byte as char);
            }
            b' ' => output.push('+'),
            _ => {
                output.push('%');
                output.push(char::from(HEX[(byte >> 4) as usize]));
                output.push(char::from(HEX[(byte & 0x0f) as usize]));
            }
        }
    }
    output
}

fn valid_exclude_cidr(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed != value {
        return false;
    }
    let Ok(net) = trimmed.parse::<ipnet::IpNet>() else {
        return false;
    };
    let normalized = net.trunc();
    if normalized.prefix_len() == 0
        || normalized.addr().is_unspecified()
        || normalized.addr().is_loopback()
        || normalized.addr().is_multicast()
    {
        return false;
    }
    if let ipnet::IpNet::V6(v6) = normalized {
        if v6.addr().is_unicast_link_local() {
            return false;
        }
    }
    true
}

/// Normalizes and validates an excluded DNS domain (optional leading `*.` or `.`
/// and trailing `.` stripped, lowercase ASCII RFC 1035 hostname with at least two
/// labels, excluding IP literals).
pub fn normalize_exclude_domain(value: &str) -> Option<String> {
    let mut trimmed = value.trim();
    if let Some(rest) = trimmed.strip_prefix("*.") {
        trimmed = rest;
    }
    trimmed = trimmed.trim_start_matches('.').trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 || !trimmed.is_ascii() {
        return None;
    }
    if trimmed.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    let normalized = trimmed.to_ascii_lowercase();
    let labels: Vec<&str> = normalized.split('.').collect();
    if labels.len() < 2 {
        return None;
    }
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return None;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return None;
        }
    }
    Some(normalized)
}

pub fn valid_exclude_domain(value: &str) -> bool {
    normalize_exclude_domain(value).as_deref() == Some(value)
}

const HEX: &[u8; 16] = b"0123456789ABCDEF";

fn urldecode(input: &str) -> Result<String, ProfileUriError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(ProfileUriError::InvalidEncoding);
                }
                let hi = hex_nibble(bytes[i + 1]).ok_or(ProfileUriError::InvalidEncoding)?;
                let lo = hex_nibble(bytes[i + 2]).ok_or(ProfileUriError::InvalidEncoding)?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| ProfileUriError::InvalidEncoding)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::encode_verifying_key;
    use p256::ecdsa::SigningKey;

    #[test]
    fn classic_and_decentralized_profile_uris_round_trip() {
        let classic = ProfileUri {
            name: "Alice".into(),
            server: "https://vpn.example.com".into(),
            token: "0123456789abcdef0123456789abcdef".into(),
            ..ProfileUri::default()
        };
        let encoded = classic.to_uri().unwrap();
        assert_eq!(
            encoded,
            "porta://profile?name=Alice&server=https%3A%2F%2Fvpn.example.com&token=0123456789abcdef0123456789abcdef&v=1"
        );
        assert_eq!(ProfileUri::parse(&encoded).unwrap(), classic);

        let key = SigningKey::from_bytes((&[0x11_u8; 32]).into()).unwrap();
        let pub_key = encode_verifying_key(key.verifying_key()).unwrap();
        let decentralized = ProfileUri {
            name: "Global China Profile".into(),
            server: "https://hk.example.com".into(),
            backup_servers: vec![
                "https://jp.example.com".into(),
                "https://cdn.example.com".into(),
            ],
            token: "0123456789abcdef0123456789abcdef".into(),
            transport: ManifestTransport::PreferH2,
            relays: vec!["https://hk.example.com=203.0.113.8:443".into()],
            manifest_urls: vec![
                "https://pub.r2.dev/manifest.enc".into(),
                "dns:_porta.example.com".into(),
            ],
            manifest_key: pub_key,
            manifest_secret: "shared-manifest-secret-123".into(),
            doh_urls: vec!["https://1.1.1.1/dns-query".into()],
            bypass_china: true,
            exclude_routes: vec!["36.0.0.0/10".into(), "240e::/18".into()],
            exclude_domains: vec!["intranet.example.com".into()],
            ws_path: "/api/v2/realtime".into(),
            sni: "cdn.cloudflare.com".into(),
            thumbprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            evasion: crate::evasion::EvasionConfig {
                tls_ech: crate::evasion::TlsEchMode::Auto,
                ..crate::evasion::EvasionConfig::from_preset("auto").unwrap()
            },
            ech_config: "AAj-DQAEAQIDBA".into(),
        };
        let uri = decentralized.to_uri().unwrap();
        assert_eq!(ProfileUri::parse(&uri).unwrap(), decentralized);
        let colon_tp_uri = "porta://profile?server=https%3A%2F%2F203.0.113.10&token=0123456789abcdef0123456789abcdef&sni=CDN.Cloudflare.com.&thumbprint=SHA256%3A01%3A23%3A45%3A67%3A89%3AAB%3ACD%3AEF%3A01%3A23%3A45%3A67%3A89%3AAB%3ACD%3AEF%3A01%3A23%3A45%3A67%3A89%3AAB%3ACD%3AEF%3A01%3A23%3A45%3A67%3A89%3AAB%3ACD%3AEF&v=1";
        let parsed_colon = ProfileUri::parse(colon_tp_uri).unwrap();
        assert_eq!(parsed_colon.sni, "cdn.cloudflare.com");
        assert_eq!(
            parsed_colon.thumbprint,
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        );

        let rotated_key = SigningKey::from_bytes((&[0x22_u8; 32]).into()).unwrap();
        let rotated_pub = encode_verifying_key(rotated_key.verifying_key()).unwrap();
        let mut manifest_only = ProfileUri {
            name: "Manifest Only".into(),
            token: "0123456789abcdef0123456789abcdef".into(),
            manifest_urls: vec!["dns:_porta.example.com".into()],
            manifest_key: format!("{},{}", decentralized.manifest_key, rotated_pub),
            ..ProfileUri::default()
        };
        let rotated_uri = manifest_only.to_uri().unwrap();
        assert_eq!(ProfileUri::parse(&rotated_uri).unwrap(), manifest_only);
        manifest_only.manifest_key.push_str(",not-a-valid-key");
        assert_eq!(
            manifest_only.validate(),
            Err(ProfileUriError::InvalidManifest)
        );

        let mut max_fleet = classic.clone();
        max_fleet.backup_servers = (0..MAX_PROFILE_BACKUPS)
            .map(|i| format!("https://gw{i}.example.com"))
            .collect();
        max_fleet.exclude_routes = (0..MAX_PROFILE_EXCLUDES)
            .map(|i| format!("198.18.{i}.0/24"))
            .collect();
        assert!(max_fleet.validate().is_ok());
        max_fleet
            .backup_servers
            .push("https://extra.example.com".into());
        assert_eq!(max_fleet.validate(), Err(ProfileUriError::InvalidServer));
        max_fleet.backup_servers.pop();
        max_fleet.exclude_routes.push("198.19.0.0/24".into());
        assert_eq!(
            max_fleet.validate(),
            Err(ProfileUriError::InvalidExcludeRoute)
        );
    }

    #[test]
    fn ech_config_promotes_tls_ech_to_auto_unless_disabled() {
        let valid_ech = "AAj-DQAEAQIDBA";
        let promoted = ProfileUri::parse(&format!(
            "porta://profile?v=1&server=https%3A%2F%2Fgw.example.com&token=secret&ech_config={valid_ech}"
        ))
        .unwrap();
        assert_eq!(promoted.evasion.tls_ech, crate::evasion::TlsEchMode::Auto);
        assert_eq!(promoted.ech_config, valid_ech);

        let explicit_off = ProfileUri::parse(&format!(
            "porta://profile?v=1&server=https%3A%2F%2Fgw.example.com&token=secret&tls_ech=off&ech_config={valid_ech}"
        ))
        .unwrap();
        assert_eq!(
            explicit_off.evasion.tls_ech,
            crate::evasion::TlsEchMode::Off
        );
        let roundtripped_off = ProfileUri::parse(&explicit_off.to_uri().unwrap()).unwrap();
        assert_eq!(
            roundtripped_off.evasion.tls_ech,
            crate::evasion::TlsEchMode::Off
        );
        assert_eq!(roundtripped_off.ech_config, valid_ech);

        let evasion_off = ProfileUri::parse(&format!(
            "porta://profile?v=1&server=https%3A%2F%2Fgw.example.com&token=secret&evasion=off&ech_config={valid_ech}"
        ))
        .unwrap();
        assert_eq!(evasion_off.evasion.tls_ech, crate::evasion::TlsEchMode::Off);
    }

    #[test]
    fn exclude_domains_round_trip_and_reject_invalid_values() {
        let parsed = ProfileUri::parse(
            "porta://profile?v=1&server=https%3A%2F%2Fgw.example.com&token=secret&exclude_domain=*.Corp.Example.COM.&exclude_domain=bank.cn",
        )
        .unwrap();
        assert_eq!(
            parsed.exclude_domains,
            vec!["corp.example.com".to_owned(), "bank.cn".to_owned()]
        );
        let roundtripped = ProfileUri::parse(&parsed.to_uri().unwrap()).unwrap();
        assert_eq!(roundtripped.exclude_domains, parsed.exclude_domains);

        for invalid in ["localhost", "198.51.100.1", "https://a.example", "-bad.com"] {
            assert_eq!(
                ProfileUri::parse(&format!(
                    "porta://profile?v=1&server=https%3A%2F%2Fgw.example.com&token=secret&exclude_domain={invalid}"
                )),
                Err(ProfileUriError::InvalidExcludeDomain),
                "expected {invalid} to be rejected"
            );
        }
    }
}
