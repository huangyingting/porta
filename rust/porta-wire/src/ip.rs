//! IPv4 and IPv6 validation, classification, and checksum helpers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use thiserror::Error;

pub const IPV6_HEADER_LENGTH: usize = 40;
/// The smallest MTU every IPv6 link supports (RFC 8200).
pub const IPV6_MIN_MTU: usize = 1280;
const PROTOCOL_ICMPV6: u8 = 58;
const PROTOCOL_FRAGMENT: u8 = 44;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ipv4Info {
    pub source: Ipv4Addr,
    pub destination: Ipv4Addr,
    pub total_length: usize,
    pub header_length: usize,
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum Ipv4Error {
    #[error("only IPv4 packets are supported")]
    NotIpv4,
    #[error("IPv4 packet is shorter than its header")]
    ShortHeader,
    #[error("invalid IPv4 total length: header={declared} packet={actual}")]
    InvalidLength { declared: usize, actual: usize },
}

/// Addresses of a validated IPv4 or IPv6 packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpInfo {
    pub source: IpAddr,
    pub destination: IpAddr,
}

impl IpInfo {
    pub fn is_ipv6(&self) -> bool {
        self.source.is_ipv6()
    }
}

#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum IpError {
    #[error("only IPv4 and IPv6 packets are supported")]
    Unsupported,
    #[error("IP packet is shorter than its header")]
    ShortHeader,
    #[error("invalid IP packet length: header={declared} packet={actual}")]
    InvalidLength { declared: usize, actual: usize },
}

impl From<Ipv4Error> for IpError {
    fn from(error: Ipv4Error) -> Self {
        match error {
            Ipv4Error::NotIpv4 => Self::Unsupported,
            Ipv4Error::ShortHeader => Self::ShortHeader,
            Ipv4Error::InvalidLength { declared, actual } => {
                Self::InvalidLength { declared, actual }
            }
        }
    }
}

/// The IP version of `packet`, if it is 4 or 6.
pub fn ip_version(packet: &[u8]) -> Option<u8> {
    packet
        .first()
        .map(|first| first >> 4)
        .filter(|version| matches!(version, 4 | 6))
}

/// Validates the fixed header and length of an IPv4 or IPv6 packet.
pub fn parse_ip(packet: &[u8]) -> Result<IpInfo, IpError> {
    match packet.first().map(|first| first >> 4) {
        None => Err(IpError::ShortHeader),
        Some(4) => {
            let info = parse_ipv4(packet)?;
            Ok(IpInfo {
                source: IpAddr::V4(info.source),
                destination: IpAddr::V4(info.destination),
            })
        }
        Some(6) => {
            let (source, destination) = parse_ipv6(packet)?;
            Ok(IpInfo {
                source: IpAddr::V6(source),
                destination: IpAddr::V6(destination),
            })
        }
        Some(_) => Err(IpError::Unsupported),
    }
}

/// Validates an IPv6 header and payload length; jumbograms are rejected.
pub fn parse_ipv6(packet: &[u8]) -> Result<(Ipv6Addr, Ipv6Addr), IpError> {
    if packet.len() < IPV6_HEADER_LENGTH {
        return Err(IpError::ShortHeader);
    }
    if packet[0] >> 4 != 6 {
        return Err(IpError::Unsupported);
    }
    let payload_length = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
    if payload_length + IPV6_HEADER_LENGTH != packet.len() {
        return Err(IpError::InvalidLength {
            declared: payload_length + IPV6_HEADER_LENGTH,
            actual: packet.len(),
        });
    }
    Ok((ipv6_at(packet, 8), ipv6_at(packet, 24)))
}

fn ipv6_at(packet: &[u8], offset: usize) -> Ipv6Addr {
    let mut octets = [0; 16];
    octets.copy_from_slice(&packet[offset..offset + 16]);
    Ipv6Addr::from(octets)
}

pub fn parse_ipv4(packet: &[u8]) -> Result<Ipv4Info, Ipv4Error> {
    if packet.len() < 20 {
        return Err(Ipv4Error::ShortHeader);
    }
    if packet[0] >> 4 != 4 {
        return Err(Ipv4Error::NotIpv4);
    }
    let header_length = usize::from(packet[0] & 0x0f) * 4;
    if header_length < 20 || header_length > packet.len() {
        return Err(Ipv4Error::ShortHeader);
    }
    let total_length = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
    if total_length < header_length || total_length != packet.len() {
        return Err(Ipv4Error::InvalidLength {
            declared: total_length,
            actual: packet.len(),
        });
    }

    Ok(Ipv4Info {
        source: Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]),
        destination: Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]),
        total_length,
        header_length,
    })
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum PacketClass {
    Tcp,
    #[default]
    Datagram,
    Control,
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct FlowKey {
    /// IPv4 addresses use the first four bytes.
    pub source: [u8; 16],
    pub destination: [u8; 16],
    pub source_port: u16,
    pub destination_port: u16,
    pub fragment_id: u16,
    pub protocol: u8,
    pub fragmented: bool,
    /// 6 for IPv6 flows; IPv4 flows leave it 0.
    pub family: u8,
}

impl FlowKey {
    fn address_length(&self) -> usize {
        if self.family == 6 {
            16
        } else {
            4
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct PacketMetadata {
    pub class: PacketClass,
    pub flow: FlowKey,
    pub hash: u32,
}

/// Maximum number of IPv6 extension headers walked before marking the
/// transport header obscured for fail-closed policy enforcement.
const MAX_IPV6_EXTENSION_HEADERS: usize = 16;

fn is_ipv6_extension_header(protocol: u8) -> bool {
    matches!(
        protocol,
        0 | 43 | PROTOCOL_FRAGMENT | 51 | 60 | 135 | 139 | 140
    )
}

/// The transport-layer fields access rules match on.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Transport {
    /// IP protocol number (6 TCP, 17 UDP, 1 ICMP, 58 ICMPv6).
    pub protocol: u8,
    /// TCP or UDP source and destination ports, when the header is present.
    pub ports: Option<(u16, u16)>,
    /// TCP flags, when the whole fixed TCP header is present.
    pub tcp_flags: Option<u8>,
    /// ICMP or ICMPv6 message type.
    pub icmp_type: Option<u8>,
    /// A fragment after the first, which carries no transport header.
    pub later_fragment: bool,
    /// Set when the transport header could not be completely inspected (e.g.
    /// malformed IP header, excessive/truncated IPv6 extension-header chain, or
    /// truncated TCP/UDP/ICMP header in a non-later fragment).
    pub obscured: bool,
}

impl Transport {
    pub const TCP_SYN: u8 = 0x02;
    pub const TCP_ACK: u8 = 0x10;

    /// Whether the packet opens a TCP connection (SYN without ACK).
    pub fn opens_tcp_connection(&self) -> bool {
        self.protocol == 6
            && self
                .tcp_flags
                .is_some_and(|flags| flags & Self::TCP_SYN != 0 && flags & Self::TCP_ACK == 0)
    }

    /// Whether the packet is an ICMP or ICMPv6 error about another packet.
    pub fn is_icmp_error(&self) -> bool {
        match (self.protocol, self.icmp_type) {
            (1, Some(kind)) => matches!(kind, 3 | 11 | 12),
            (58, Some(kind)) => matches!(kind, 1..=4),
            _ => false,
        }
    }
}

/// The transport header fields of an IPv4 or IPv6 packet; malformed or
/// truncated headers leave fields unset and mark `obscured`.
pub fn transport(packet: &[u8]) -> Transport {
    let Some((protocol, offset, fragmented, first_fragment, mut obscured)) =
        transport_header(packet)
    else {
        return Transport {
            obscured: true,
            ..Transport::default()
        };
    };
    let mut transport = Transport {
        protocol,
        later_fragment: fragmented && !first_fragment,
        obscured,
        ..Transport::default()
    };
    if transport.later_fragment || transport.obscured {
        return transport;
    }
    let header = packet.get(offset..).unwrap_or_default();
    match protocol {
        6 => {
            if header.len() >= 4 {
                transport.ports = Some((
                    u16::from_be_bytes([header[0], header[1]]),
                    u16::from_be_bytes([header[2], header[3]]),
                ));
            }
            if header.len() >= 20 {
                transport.tcp_flags = Some(header[13]);
            } else {
                obscured = true;
            }
        }
        17 => {
            if header.len() >= 4 {
                transport.ports = Some((
                    u16::from_be_bytes([header[0], header[1]]),
                    u16::from_be_bytes([header[2], header[3]]),
                ));
            } else {
                obscured = true;
            }
        }
        1 | PROTOCOL_ICMPV6 => {
            if let Some(&kind) = header.first() {
                transport.icmp_type = Some(kind);
            } else {
                obscured = true;
            }
        }
        _ => {}
    }
    transport.obscured = obscured;
    transport
}

/// The protocol and offset of a packet's transport header, whether it is
/// fragmented, whether this is the first fragment, and whether the transport
/// header was obscured by excessive or truncated extension headers.
fn transport_header(packet: &[u8]) -> Option<(u8, usize, bool, bool, bool)> {
    match ip_version(packet)? {
        4 => {
            let info = parse_ipv4(packet).ok()?;
            let flags_and_offset = u16::from_be_bytes([packet[6], packet[7]]);
            let fragmented = flags_and_offset & 0x3fff != 0;
            let first = flags_and_offset & 0x1fff == 0;
            Some((packet[9], info.header_length, fragmented, first, false))
        }
        _ => {
            parse_ipv6(packet).ok()?;
            let mut next = packet[6];
            let mut offset = IPV6_HEADER_LENGTH;
            let mut fragmented = false;
            let mut obscured = false;
            for _ in 0..MAX_IPV6_EXTENSION_HEADERS {
                match next {
                    // Hop-by-Hop (0), Routing (43), Destination Options (60),
                    // Mobility (135), HIP (139), Shim6 (140): length = (Hdr Ext Len + 1) * 8.
                    0 | 43 | 60 | 135 | 139 | 140 => {
                        let Some(&hdr_ext_len) = packet.get(offset + 1) else {
                            obscured = true;
                            break;
                        };
                        let len = (usize::from(hdr_ext_len) + 1) * 8;
                        let Some(next_offset) = offset.checked_add(len) else {
                            obscured = true;
                            break;
                        };
                        if next_offset > packet.len() {
                            obscured = true;
                            break;
                        }
                        next = packet[offset];
                        offset = next_offset;
                    }
                    // Authentication Header (51, RFC 4302): length = (Payload Len + 2) * 4.
                    51 => {
                        let Some(&payload_len) = packet.get(offset + 1) else {
                            obscured = true;
                            break;
                        };
                        let len = (usize::from(payload_len) + 2) * 4;
                        let Some(next_offset) = offset.checked_add(len) else {
                            obscured = true;
                            break;
                        };
                        if next_offset > packet.len() {
                            obscured = true;
                            break;
                        }
                        next = packet[offset];
                        offset = next_offset;
                    }
                    // Fragment Header (44): fixed 8 bytes. Non-zero offset
                    // carries no transport header; offset 0 (first or atomic
                    // fragment) continues walking so following headers are inspected.
                    PROTOCOL_FRAGMENT => {
                        if packet.len() < offset + 8 {
                            obscured = true;
                            break;
                        }
                        let first = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]])
                            & 0xfff8
                            == 0;
                        next = packet[offset];
                        offset += 8;
                        fragmented = true;
                        if !first {
                            return Some((next, offset, true, false, false));
                        }
                    }
                    _ => break,
                }
            }
            if is_ipv6_extension_header(next) {
                obscured = true;
            }
            Some((next, offset, fragmented, true, obscured))
        }
    }
}

/// Classifies an IPv4 or IPv6 packet for queueing and lane selection.
pub fn classify_packet(packet: &[u8]) -> PacketMetadata {
    match packet.first().map(|first| first >> 4) {
        Some(6) => classify_ipv6(packet),
        _ => classify_ipv4(packet),
    }
}

fn classify_ipv4(packet: &[u8]) -> PacketMetadata {
    let mut metadata = PacketMetadata::default();
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return metadata;
    }
    let header_length = usize::from(packet[0] & 0x0f) * 4;
    if header_length < 20 || header_length > packet.len() {
        return metadata;
    }

    metadata.flow.source[..4].copy_from_slice(&packet[12..16]);
    metadata.flow.destination[..4].copy_from_slice(&packet[16..20]);
    metadata.flow.protocol = packet[9];
    let flags_and_offset = u16::from_be_bytes([packet[6], packet[7]]);
    metadata.flow.fragmented = flags_and_offset & 0x3fff != 0;
    if metadata.flow.fragmented {
        metadata.flow.fragment_id = u16::from_be_bytes([packet[4], packet[5]]);
    }
    classify_transport(packet, header_length, 1, metadata)
}

fn classify_ipv6(packet: &[u8]) -> PacketMetadata {
    let mut metadata = PacketMetadata::default();
    if packet.len() < IPV6_HEADER_LENGTH {
        return metadata;
    }
    metadata.flow.family = 6;
    metadata.flow.source.copy_from_slice(&packet[8..24]);
    metadata.flow.destination.copy_from_slice(&packet[24..40]);
    let mut next = packet[6];
    let mut offset = IPV6_HEADER_LENGTH;
    // Walk the same bounded extension-header set as `transport_header`.
    for _ in 0..MAX_IPV6_EXTENSION_HEADERS {
        match next {
            0 | 43 | 60 | 135 | 139 | 140 if packet.len() >= offset + 8 => {
                let len = (usize::from(packet[offset + 1]) + 1) * 8;
                let Some(next_offset) = offset.checked_add(len) else {
                    break;
                };
                if next_offset > packet.len() {
                    break;
                }
                next = packet[offset];
                offset = next_offset;
            }
            51 if packet.len() >= offset + 8 => {
                let len = (usize::from(packet[offset + 1]) + 2) * 4;
                let Some(next_offset) = offset.checked_add(len) else {
                    break;
                };
                if next_offset > packet.len() {
                    break;
                }
                next = packet[offset];
                offset = next_offset;
            }
            PROTOCOL_FRAGMENT if packet.len() >= offset + 8 => {
                let identification = u32::from_be_bytes([
                    packet[offset + 4],
                    packet[offset + 5],
                    packet[offset + 6],
                    packet[offset + 7],
                ]);
                metadata.flow.fragmented = true;
                metadata.flow.fragment_id = (identification ^ (identification >> 16)) as u16;
                let first =
                    u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) & 0xfff8 == 0;
                next = packet[offset];
                offset += 8;
                if !first {
                    break;
                }
            }
            _ => break,
        }
    }
    metadata.flow.protocol = next;
    if offset > packet.len() {
        metadata.hash = hash_flow(metadata.flow);
        return metadata;
    }
    classify_transport(packet, offset, PROTOCOL_ICMPV6, metadata)
}

/// Fills in ports and the queueing class from the transport header at
/// `header_length`; `icmp` is the protocol number of the family's ICMP.
fn classify_transport(
    packet: &[u8],
    header_length: usize,
    icmp: u8,
    mut metadata: PacketMetadata,
) -> PacketMetadata {
    let has_ports = !metadata.flow.fragmented
        && matches!(metadata.flow.protocol, 6 | 17)
        && packet.len() >= header_length + 4;
    if has_ports {
        metadata.flow.source_port =
            u16::from_be_bytes([packet[header_length], packet[header_length + 1]]);
        metadata.flow.destination_port =
            u16::from_be_bytes([packet[header_length + 2], packet[header_length + 3]]);
    }

    metadata.class = match metadata.flow.protocol {
        protocol if protocol == icmp => PacketClass::Control,
        6 => {
            if has_ports
                && (metadata.flow.source_port == 53 || metadata.flow.destination_port == 53)
                || has_ports && tcp_ack_only(packet, header_length)
            {
                PacketClass::Control
            } else {
                PacketClass::Tcp
            }
        }
        17 if has_ports
            && (metadata.flow.source_port == 53
                || metadata.flow.destination_port == 53
                || packet.len() <= 256) =>
        {
            PacketClass::Control
        }
        _ => PacketClass::Datagram,
    };
    metadata.hash = hash_flow(metadata.flow);
    metadata
}

fn tcp_ack_only(packet: &[u8], ip_header_length: usize) -> bool {
    if packet.len() < ip_header_length + 20 {
        return false;
    }
    let tcp_header_length = usize::from(packet[ip_header_length + 12] >> 4) * 4;
    if tcp_header_length < 20 || packet.len() < ip_header_length + tcp_header_length {
        return false;
    }
    let flags = packet[ip_header_length + 13];
    const FIN: u8 = 0x01;
    const SYN: u8 = 0x02;
    const RST: u8 = 0x04;
    const ACK: u8 = 0x10;
    flags & ACK != 0
        && flags & (FIN | SYN | RST) == 0
        && packet.len() == ip_header_length + tcp_header_length
}

pub fn hash_flow(flow: FlowKey) -> u32 {
    let mut hash = 2_166_136_261_u32;
    let length = flow.address_length();
    for value in flow.source[..length]
        .iter()
        .copied()
        .chain(flow.destination[..length].iter().copied())
        .chain(flow.source_port.to_be_bytes())
        .chain(flow.destination_port.to_be_bytes())
        .chain(flow.fragment_id.to_be_bytes())
        .chain([flow.protocol, u8::from(flow.fragmented)])
    {
        hash ^= u32::from(value);
        hash = hash.wrapping_mul(16_777_619);
    }
    hash
}

pub fn internet_checksum(data: &[u8]) -> u16 {
    let (chunks, remainder) = data.as_chunks::<2>();
    let mut sum = chunks.iter().fold(0_u64, |sum, word| {
        sum + u64::from(u16::from_be_bytes([word[0], word[1]]))
    });
    if let Some(&last) = remainder.first() {
        sum += u64::from(last) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn ipv4_header_checksum(packet: &[u8]) -> Result<u16, Ipv4Error> {
    let header_length = ipv4_header_length(packet)?;
    Ok(internet_checksum(&packet[..header_length]))
}

pub fn set_ipv4_header_checksum(packet: &mut [u8]) -> Result<(), Ipv4Error> {
    let header_length = ipv4_header_length(packet)?;
    packet[10] = 0;
    packet[11] = 0;
    let checksum = internet_checksum(&packet[..header_length]).to_be_bytes();
    packet[10..12].copy_from_slice(&checksum);
    Ok(())
}

fn ipv4_header_length(packet: &[u8]) -> Result<usize, Ipv4Error> {
    if packet.len() < 20 {
        return Err(Ipv4Error::ShortHeader);
    }
    if packet[0] >> 4 != 4 {
        return Err(Ipv4Error::NotIpv4);
    }
    let header_length = usize::from(packet[0] & 0x0f) * 4;
    if header_length < 20 || header_length > packet.len() {
        return Err(Ipv4Error::ShortHeader);
    }
    Ok(header_length)
}

/// Decrements the IPv4 TTL or IPv6 hop limit as a router forwarding the
/// packet does, keeping the IPv4 header checksum valid. Returns false, and
/// leaves the packet unchanged, once the limit is exhausted or when the
/// packet is malformed.
pub fn decrement_hop_limit(packet: &mut [u8]) -> bool {
    if parse_ip(packet).is_err() {
        return false;
    }
    match ip_version(packet) {
        Some(4) if packet[8] > 1 => {
            packet[8] -= 1;
            set_ipv4_header_checksum(packet).is_ok()
        }
        Some(6) if packet[7] > 1 => {
            packet[7] -= 1;
            true
        }
        _ => false,
    }
}

pub(crate) fn rfc1624_update(old_check: u16, old_word: u16, new_word: u16) -> u16 {
    let mut sum = u32::from(!old_check) + u32::from(!old_word) + u32::from(new_word);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv6_has_auth_header(packet: &[u8]) -> bool {
    if packet.len() < IPV6_HEADER_LENGTH {
        return false;
    }
    let mut next = packet[6];
    let mut offset = IPV6_HEADER_LENGTH;
    for _ in 0..MAX_IPV6_EXTENSION_HEADERS {
        if next == 51 {
            return true;
        }
        match next {
            0 | 43 | 60 | 135 | 139 | 140 if packet.len() >= offset + 8 => {
                let len = (usize::from(packet[offset + 1]) + 1) * 8;
                let Some(next_offset) = offset.checked_add(len) else {
                    break;
                };
                if next_offset > packet.len() {
                    break;
                }
                next = packet[offset];
                offset = next_offset;
            }
            PROTOCOL_FRAGMENT if packet.len() >= offset + 8 => {
                let first =
                    u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]) & 0xfff8 == 0;
                next = packet[offset];
                offset += 8;
                if !first {
                    break;
                }
            }
            _ => break,
        }
    }
    next == 51
}

/// Locates the TCP MSS option value offset (`idx + 2`) and returns
/// `(value_offset, tcp_offset, current_mss, max_mss)` when `packet` is an
/// unfragmented IPv4 or IPv6 TCP `SYN` (without `RST` or IPsec `AH`) whose
/// advertised MSS exceeds `mtu - tcp_offset - 20`.
fn locate_oversized_tcp_mss(packet: &[u8], mtu: usize) -> Option<(usize, usize, u16, u16)> {
    // Fast-path reject for 99.9%+ non-SYN packets before full validation.
    let first = *packet.first()?;
    match first >> 4 {
        4 => {
            if packet.len() < 44 || packet[9] != 6 {
                return None;
            }
            let ihl = usize::from(first & 0x0f) * 4;
            if ihl < 20 || packet.len() < ihl + 24 || packet[ihl + 13] & 0x06 != 0x02 {
                return None;
            }
        }
        6 => {
            if packet.len() < IPV6_HEADER_LENGTH + 24 || ipv6_has_auth_header(packet) {
                return None;
            }
        }
        _ => return None,
    }

    let (protocol, tcp_offset, fragmented, _, obscured) = transport_header(packet)?;
    if protocol != 6 || fragmented || obscured {
        return None;
    }
    let tcp = packet.get(tcp_offset..)?;
    if tcp.len() < 24 || tcp[13] & 0x06 != 0x02 {
        return None;
    }
    let tcp_hdr_len = usize::from(tcp[12] >> 4) * 4;
    if tcp_hdr_len < 24 || tcp_offset + tcp_hdr_len > packet.len() {
        return None;
    }
    let overhead = tcp_offset.checked_add(20)?;
    if mtu < overhead.saturating_add(68) {
        return None;
    }
    let max_mss = u16::try_from(mtu - overhead).unwrap_or(u16::MAX);
    let opts_end = tcp_offset + tcp_hdr_len;
    let mut idx = overhead;
    let mut candidate = None;
    while idx < opts_end {
        match packet[idx] {
            0 => break,
            1 => idx += 1,
            2 => {
                if idx + 4 > opts_end || packet[idx + 1] != 4 {
                    return None;
                }
                if candidate.is_none() {
                    let current_mss = u16::from_be_bytes([packet[idx + 2], packet[idx + 3]]);
                    if current_mss > max_mss {
                        candidate = Some((idx + 2, tcp_offset, current_mss, max_mss));
                    }
                }
                idx += 4;
            }
            // TCP MD5 Signature (RFC 2385, kind 19) and TCP-AO (RFC 5925, kind 29)
            // authenticate TCP header + options; mutating MSS would break the MAC.
            kind => {
                if idx + 2 > opts_end {
                    return None;
                }
                let opt_len = usize::from(packet[idx + 1]);
                if opt_len < 2 || idx + opt_len > opts_end || matches!(kind, 19 | 29) {
                    return None;
                }
                idx += opt_len;
            }
        }
    }
    candidate
}

/// Clamps the TCP Maximum Segment Size (MSS) option in-place on IPv4 and IPv6
/// `SYN` / `SYN+ACK` packets to `mtu - sizeof(IP) - 20` (RFC 6691) and updates
/// the TCP checksum incrementally per RFC 1624. Returns `true` if modified.
///
/// This prevents PMTU blackholes over GFW-filtered paths, PPPoE (`1492`), mobile
/// LTE/5G (`1280`–`1380`), and multi-hop `--upstream` cascades where middleboxes
/// drop ICMP Fragmentation Needed / ICMPv6 Packet Too Big messages.
pub fn clamp_tcp_mss(packet: &mut [u8], mtu: usize) -> bool {
    let Some((val_offset, tcp_offset, old_mss, new_mss)) = locate_oversized_tcp_mss(packet, mtu)
    else {
        return false;
    };
    let [old_hi, old_lo] = old_mss.to_be_bytes();
    let [new_hi, new_lo] = new_mss.to_be_bytes();
    let old_check = u16::from_be_bytes([packet[tcp_offset + 16], packet[tcp_offset + 17]]);
    let new_check = if (val_offset - tcp_offset).is_multiple_of(2) {
        rfc1624_update(old_check, old_mss, new_mss)
    } else {
        let prev = packet[val_offset - 1];
        let next = packet.get(val_offset + 2).copied().unwrap_or(0);
        let step1 = rfc1624_update(
            old_check,
            u16::from_be_bytes([prev, old_hi]),
            u16::from_be_bytes([prev, new_hi]),
        );
        rfc1624_update(
            step1,
            u16::from_be_bytes([old_lo, next]),
            u16::from_be_bytes([new_lo, next]),
        )
    };
    packet[val_offset..val_offset + 2].copy_from_slice(&[new_hi, new_lo]);
    packet[tcp_offset + 16..tcp_offset + 18].copy_from_slice(&new_check.to_be_bytes());
    true
}

/// Zero-allocation fast-path wrapper around [`clamp_tcp_mss`]: returns `None`
/// without copying for all data/UDP/control packets or already-clamped SYNs,
/// allocating a modified packet buffer only when the TCP MSS option exceeds
/// `mtu`.
pub fn clamped_tcp_mss(packet: &[u8], mtu: usize) -> Option<Vec<u8>> {
    locate_oversized_tcp_mss(packet, mtu)?;
    let mut copy = packet.to_vec();
    clamp_tcp_mss(&mut copy, mtu).then_some(copy)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn transport_fields_follow_the_headers_rules_match_on() {
        let mut syn = ipv4_packet([10, 66, 0, 2], [10, 1, 2, 3], 20);
        syn[9] = 6;
        syn[20..22].copy_from_slice(&40_000_u16.to_be_bytes());
        syn[22..24].copy_from_slice(&443_u16.to_be_bytes());
        syn[33] = Transport::TCP_SYN;
        let info = transport(&syn);
        assert_eq!(info.ports, Some((40_000, 443)));
        assert!(info.opens_tcp_connection());
        syn[33] = Transport::TCP_SYN | Transport::TCP_ACK;
        assert!(!transport(&syn).opens_tcp_connection());

        let mut later = syn.clone();
        later[6] = 0x00;
        later[7] = 0x10;
        let info = transport(&later);
        assert!(info.later_fragment);
        assert_eq!(info.ports, None);

        let mut icmp = ipv4_packet([10, 66, 0, 2], [10, 1, 2, 3], 8);
        icmp[9] = 1;
        icmp[20] = 3;
        assert!(transport(&icmp).is_icmp_error());
        icmp[20] = 8;
        assert!(!transport(&icmp).is_icmp_error());
        assert_eq!(
            transport(&[0x45, 0, 0]),
            Transport {
                obscured: true,
                ..Transport::default()
            }
        );
    }

    #[test]
    fn malformed_packets_keep_their_hop_limit() {
        // Found by fuzzing: a header whose total length exceeds the packet.
        let mut packet = [
            0x46, 0x26, 0xa9, 0xbc, 0xbc, 0xbc, 0x26, 0x26, 0x26, 0x26, 0x26, 0x26, 0x26, 0x26,
            0x26, 0x26, 0x26, 0x26, 0x26, 0x26, 0x26, 0x26, 0x26, 0x40,
        ];
        let original = packet;
        assert!(!decrement_hop_limit(&mut packet));
        assert_eq!(packet, original);
    }

    fn ipv4_packet(source: [u8; 4], destination: [u8; 4], payload_len: usize) -> Vec<u8> {
        let mut packet = vec![0; 20 + payload_len];
        packet[0] = 0x45;
        let length = packet.len() as u16;
        packet[2..4].copy_from_slice(&length.to_be_bytes());
        packet[8] = 64;
        packet[12..16].copy_from_slice(&source);
        packet[16..20].copy_from_slice(&destination);
        packet
    }

    #[test]
    fn parses_the_go_ipv4_vector() {
        let packet = ipv4_packet([10, 66, 0, 2], [1, 1, 1, 1], 0);
        let info = parse_ipv4(&packet).unwrap();
        assert_eq!(info.source, Ipv4Addr::new(10, 66, 0, 2));
        assert_eq!(info.destination, Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(info.total_length, 20);
        assert_eq!(info.header_length, 20);
    }

    #[test]
    fn rejects_malformed_ipv4_lengths_and_versions() {
        assert_eq!(parse_ipv4(&[0; 19]), Err(Ipv4Error::ShortHeader));

        let mut packet = ipv4_packet([0; 4], [0; 4], 0);
        packet[0] = 0x65;
        assert_eq!(parse_ipv4(&packet), Err(Ipv4Error::NotIpv4));

        packet[0] = 0x44;
        assert_eq!(parse_ipv4(&packet), Err(Ipv4Error::ShortHeader));

        packet[0] = 0x4f;
        assert_eq!(parse_ipv4(&packet), Err(Ipv4Error::ShortHeader));

        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&19_u16.to_be_bytes());
        assert_eq!(
            parse_ipv4(&packet),
            Err(Ipv4Error::InvalidLength {
                declared: 19,
                actual: 20
            })
        );

        packet[2..4].copy_from_slice(&21_u16.to_be_bytes());
        let error = parse_ipv4(&packet).unwrap_err();
        assert_eq!(
            error.to_string(),
            "invalid IPv4 total length: header=21 packet=20"
        );
    }

    #[test]
    fn classification_matches_go_control_and_flow_rules() {
        let mut udp = ipv4_packet([10, 0, 0, 1], [1, 1, 1, 1], 8);
        udp[9] = 17;
        udp[20..24].copy_from_slice(&[0x30, 0x39, 0, 53]);
        let dns = classify_packet(&udp);
        assert_eq!(dns.class, PacketClass::Control);
        assert_eq!(dns.flow.source_port, 12_345);
        assert_eq!(dns.flow.destination_port, 53);
        assert_eq!(dns.hash, 0x4b5b_0ddd);

        udp.resize(300, 0);
        let length = udp.len() as u16;
        udp[2..4].copy_from_slice(&length.to_be_bytes());
        udp[22..24].copy_from_slice(&443_u16.to_be_bytes());
        assert_eq!(classify_packet(&udp).class, PacketClass::Datagram);

        let mut tcp = ipv4_packet([10, 0, 0, 1], [1, 1, 1, 1], 20);
        tcp[9] = 6;
        tcp[20..24].copy_from_slice(&[0x30, 0x39, 0x01, 0xbb]);
        tcp[32] = 5 << 4;
        tcp[33] = 0x10;
        assert_eq!(classify_packet(&tcp).class, PacketClass::Control);
        tcp.push(1);
        assert_eq!(classify_packet(&tcp).class, PacketClass::Tcp);

        let mut icmp = ipv4_packet([10, 0, 0, 1], [1, 1, 1, 1], 8);
        icmp[9] = 1;
        assert_eq!(classify_packet(&icmp).class, PacketClass::Control);
    }

    #[test]
    fn fragments_do_not_parse_ports_and_hash_by_fragment_id() {
        let mut packet = ipv4_packet([10, 0, 0, 1], [1, 1, 1, 1], 8);
        packet[4..6].copy_from_slice(&0x1234_u16.to_be_bytes());
        packet[6..8].copy_from_slice(&0x2000_u16.to_be_bytes());
        packet[9] = 17;
        packet[20..24].copy_from_slice(&[0, 53, 0, 53]);
        let metadata = classify_packet(&packet);
        assert!(metadata.flow.fragmented);
        assert_eq!(metadata.flow.fragment_id, 0x1234);
        assert_eq!(metadata.flow.source_port, 0);
        assert_eq!(metadata.class, PacketClass::Datagram);
    }

    #[test]
    fn checksum_matches_go_golden_vectors() {
        assert_eq!(internet_checksum(&[]), 0xffff);
        assert_eq!(internet_checksum(&[0]), 0xffff);
        assert_eq!(internet_checksum(&[1]), 0xfeff);
        assert_eq!(internet_checksum(&[1, 2, 3]), 0xfbfd);
        assert_eq!(internet_checksum(&[0xff; 65_535]), 0x00ff);

        let mut packet = ipv4_packet([10, 66, 0, 2], [1, 1, 1, 1], 0);
        set_ipv4_header_checksum(&mut packet).unwrap();
        assert_eq!(&packet[10..12], &[0x6e, 0xa5]);
        assert_eq!(ipv4_header_checksum(&packet).unwrap(), 0);
    }

    #[test]
    fn checksum_helpers_reject_short_or_non_ipv4_headers() {
        assert_eq!(
            set_ipv4_header_checksum(&mut [0; 19]),
            Err(Ipv4Error::ShortHeader)
        );
        let mut packet = [0; 20];
        packet[0] = 0x65;
        assert_eq!(
            set_ipv4_header_checksum(&mut packet),
            Err(Ipv4Error::NotIpv4)
        );
    }

    pub(crate) fn ipv6_packet(
        source: Ipv6Addr,
        destination: Ipv6Addr,
        next_header: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut packet = vec![0; IPV6_HEADER_LENGTH + payload.len()];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        packet[6] = next_header;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&source.octets());
        packet[24..40].copy_from_slice(&destination.octets());
        packet[IPV6_HEADER_LENGTH..].copy_from_slice(payload);
        packet
    }

    #[test]
    fn parses_ipv6_and_rejects_bad_lengths() {
        let source: Ipv6Addr = "fd66::2".parse().unwrap();
        let destination: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let packet = ipv6_packet(source, destination, 17, &[0; 8]);
        assert_eq!(
            parse_ip(&packet).unwrap(),
            IpInfo {
                source: IpAddr::V6(source),
                destination: IpAddr::V6(destination),
            }
        );
        assert!(parse_ip(&packet).unwrap().is_ipv6());
        assert_eq!(parse_ip(&packet[..39]), Err(IpError::ShortHeader));
        assert!(matches!(
            parse_ip(&packet[..47]),
            Err(IpError::InvalidLength { .. })
        ));
        assert_eq!(parse_ip(&[0x50; 40]), Err(IpError::Unsupported));
        assert_eq!(parse_ip(&[]), Err(IpError::ShortHeader));
        let ipv4 = ipv4_packet([10, 66, 0, 2], [1, 1, 1, 1], 0);
        assert_eq!(
            parse_ip(&ipv4).unwrap().destination,
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))
        );
        assert_eq!(ip_version(&packet), Some(6));
        assert_eq!(ip_version(&ipv4), Some(4));
        assert_eq!(ip_version(&[0x50]), None);
    }

    #[test]
    fn classifies_ipv6_transports_extension_headers_and_fragments() {
        let source: Ipv6Addr = "fd66::2".parse().unwrap();
        let destination: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let mut udp = [0_u8; 8];
        udp[..4].copy_from_slice(&[0x30, 0x39, 0, 53]);
        let dns = classify_packet(&ipv6_packet(source, destination, 17, &udp));
        assert_eq!(dns.class, PacketClass::Control);
        assert_eq!(dns.flow.family, 6);
        assert_eq!(dns.flow.destination_port, 53);
        assert_eq!(&dns.flow.source, &source.octets());

        let icmp = classify_packet(&ipv6_packet(source, destination, 58, &[128, 0, 0, 0]));
        assert_eq!(icmp.class, PacketClass::Control);

        let mut tcp = vec![0_u8; 21];
        tcp[..4].copy_from_slice(&[0x30, 0x39, 0x01, 0xbb]);
        tcp[12] = 5 << 4;
        tcp[13] = 0x18;
        let data = classify_packet(&ipv6_packet(source, destination, 6, &tcp));
        assert_eq!(data.class, PacketClass::Tcp);
        assert_eq!(data.flow.destination_port, 443);

        // A hop-by-hop header in front of TCP.
        let mut extended = vec![6, 0, 0, 0, 0, 0, 0, 0];
        extended.extend_from_slice(&tcp);
        let behind = classify_packet(&ipv6_packet(source, destination, 0, &extended));
        assert_eq!(behind.flow.protocol, 6);
        assert_eq!(behind.flow.destination_port, 443);
        assert_eq!(behind.hash, data.hash);

        // Fragments hash by identification, not ports.
        let mut fragment = vec![17, 0, 0, 1, 0x12, 0x34, 0x56, 0x78];
        fragment.extend_from_slice(&udp);
        let first = classify_packet(&ipv6_packet(source, destination, 44, &fragment));
        assert!(first.flow.fragmented);
        assert_eq!(first.flow.source_port, 0);
        fragment[2..4].copy_from_slice(&[0, 0x80]);
        fragment[8] ^= 0xff;
        let later = classify_packet(&ipv6_packet(source, destination, 44, &fragment));
        assert_eq!(first.hash, later.hash);
        assert_ne!(first.hash, dns.hash);
    }

    #[test]
    fn hop_limits_decrement_for_both_families() {
        let mut ipv4 = ipv4_packet([10, 66, 0, 2], [10, 66, 0, 3], 0);
        set_ipv4_header_checksum(&mut ipv4).unwrap();
        assert!(decrement_hop_limit(&mut ipv4));
        assert_eq!(ipv4[8], 63);
        assert_eq!(ipv4_header_checksum(&ipv4).unwrap(), 0);
        ipv4[8] = 1;
        assert!(!decrement_hop_limit(&mut ipv4));

        let mut ipv6 = ipv6_packet(
            "fd66::2".parse().unwrap(),
            "fd66::3".parse().unwrap(),
            59,
            &[],
        );
        assert!(decrement_hop_limit(&mut ipv6));
        assert_eq!(ipv6[7], 63);
        ipv6[7] = 1;
        assert!(!decrement_hop_limit(&mut ipv6));
        assert!(!decrement_hop_limit(&mut [0x50; 40]));
    }

    fn tcp_checksum_ipv4(src: [u8; 4], dst: [u8; 4], tcp: &[u8]) -> u16 {
        let mut buf = Vec::with_capacity(12 + tcp.len());
        buf.extend_from_slice(&src);
        buf.extend_from_slice(&dst);
        buf.extend_from_slice(&[0, 6]);
        buf.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
        buf.extend_from_slice(tcp);
        internet_checksum(&buf)
    }

    fn tcp_checksum_ipv6(src: Ipv6Addr, dst: Ipv6Addr, tcp: &[u8]) -> u16 {
        let mut buf = Vec::with_capacity(40 + tcp.len());
        buf.extend_from_slice(&src.octets());
        buf.extend_from_slice(&dst.octets());
        buf.extend_from_slice(&(tcp.len() as u32).to_be_bytes());
        buf.extend_from_slice(&[0, 0, 0, 6]);
        buf.extend_from_slice(tcp);
        internet_checksum(&buf)
    }

    #[test]
    fn clamps_ipv4_and_ipv6_tcp_mss_with_valid_rfc1624_checksum() {
        let src4 = [10, 66, 0, 2];
        let dst4 = [93, 184, 216, 34];
        // Even-aligned MSS (offset 20 in TCP header): [0x02, 0x04, 1460_be]
        let mut syn4 = ipv4_packet(src4, dst4, 24);
        syn4[9] = 6;
        syn4[20..24].copy_from_slice(&[0xc0, 0x01, 0x01, 0xbb]);
        syn4[32] = 6 << 4;
        syn4[33] = Transport::TCP_SYN;
        syn4[40..44].copy_from_slice(&[2, 4, 0x05, 0xb4]); // 1460
        set_ipv4_header_checksum(&mut syn4).unwrap();
        let csum = tcp_checksum_ipv4(src4, dst4, &syn4[20..]);
        syn4[36..38].copy_from_slice(&csum.to_be_bytes());
        assert_eq!(tcp_checksum_ipv4(src4, dst4, &syn4[20..]), 0);

        let clamped = clamped_tcp_mss(&syn4, 1280).expect("1460 > 1240 should clamp");
        assert_eq!(u16::from_be_bytes([clamped[42], clamped[43]]), 1240);
        assert_eq!(ipv4_header_checksum(&clamped).unwrap(), 0);
        assert_eq!(tcp_checksum_ipv4(src4, dst4, &clamped[20..]), 0);
        // Idempotent once <= max_mss
        assert!(clamped_tcp_mss(&clamped, 1280).is_none());

        // Odd-aligned MSS (1-byte NOP before MSS, padded with 3 NOPs -> 28-byte TCP header) on SYN+ACK
        let mut synack4 = ipv4_packet(dst4, src4, 28);
        synack4[9] = 6;
        synack4[20..24].copy_from_slice(&[0x01, 0xbb, 0xc0, 0x01]);
        synack4[32] = 7 << 4;
        synack4[33] = Transport::TCP_SYN | Transport::TCP_ACK;
        synack4[40..48].copy_from_slice(&[1, 2, 4, 0x05, 0xb4, 1, 1, 0]);
        set_ipv4_header_checksum(&mut synack4).unwrap();
        let csum_odd = tcp_checksum_ipv4(dst4, src4, &synack4[20..]);
        synack4[36..38].copy_from_slice(&csum_odd.to_be_bytes());

        let clamped_odd = clamped_tcp_mss(&synack4, 1360).expect("1460 > 1320 should clamp");
        assert_eq!(u16::from_be_bytes([clamped_odd[43], clamped_odd[44]]), 1320);
        assert_eq!(tcp_checksum_ipv4(dst4, src4, &clamped_odd[20..]), 0);

        // IPv6 SYN with 8-byte Hop-by-Hop extension header: overhead = 40 + 8 + 20 = 68 -> max_mss = 1280 - 68 = 1212
        let src6: Ipv6Addr = "fd66::2".parse().unwrap();
        let dst6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let mut tcp6 = vec![0_u8; 24];
        tcp6[0..4].copy_from_slice(&[0xc0, 0x02, 0x01, 0xbb]);
        tcp6[12] = 6 << 4;
        tcp6[13] = Transport::TCP_SYN;
        tcp6[20..24].copy_from_slice(&[2, 4, 0x05, 0xa0]); // 1440
        let csum6 = tcp_checksum_ipv6(src6, dst6, &tcp6);
        tcp6[16..18].copy_from_slice(&csum6.to_be_bytes());
        let mut ext_payload = vec![6, 0, 0, 0, 0, 0, 0, 0];
        ext_payload.extend_from_slice(&tcp6);
        let pkt6 = ipv6_packet(src6, dst6, 0, &ext_payload);

        let clamped6 = clamped_tcp_mss(&pkt6, 1280).expect("1440 > 1212 should clamp");
        assert_eq!(u16::from_be_bytes([clamped6[70], clamped6[71]]), 1212);
        assert_eq!(tcp_checksum_ipv6(src6, dst6, &clamped6[48..]), 0);

        // TCP-AO (option kind 29) following MSS must suppress MSS clamping per RFC 5925 §5.1.
        let mut syn_ao = ipv4_packet(src4, dst4, 40);
        syn_ao[9] = 6;
        syn_ao[20..24].copy_from_slice(&[0xc0, 0x01, 0x01, 0xbb]);
        syn_ao[32] = 10 << 4;
        syn_ao[33] = Transport::TCP_SYN;
        syn_ao[40..44].copy_from_slice(&[2, 4, 0x05, 0xb4]); // MSS 1460
        syn_ao[44..60].copy_from_slice(&[29, 16, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        set_ipv4_header_checksum(&mut syn_ao).unwrap();
        let csum_ao = tcp_checksum_ipv4(src4, dst4, &syn_ao[20..]);
        syn_ao[36..38].copy_from_slice(&csum_ao.to_be_bytes());
        assert!(clamped_tcp_mss(&syn_ao, 1280).is_none());
    }

    #[test]
    fn ipv6_obscured_extension_headers_and_truncation_are_flagged() {
        let src: Ipv6Addr = "fd66::2".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::1".parse().unwrap();

        let mut tcp = vec![0_u8; 24];
        tcp[0..4].copy_from_slice(&[0xc0, 0x02, 0x01, 0xbb]); // 49154 -> 443
        tcp[12] = 6 << 4;
        tcp[13] = Transport::TCP_SYN;
        tcp[20..24].copy_from_slice(&[2, 4, 0x05, 0xa0]); // MSS 1440

        // 1) Fragment header with offset 0 followed by Destination Options and
        // full TCP walks through to recover protocol/ports (preventing bypass),
        // while skipping MSS clamping on fragmented packets.
        let mut frag_then_dest = vec![60, 0, 0, 0, 0, 0, 0, 1]; // Fragment (offset 0, next = DestOpts)
        frag_then_dest.extend_from_slice(&[6, 0, 0, 0, 0, 0, 0, 0]); // DestOpts (next = TCP)
        frag_then_dest.extend_from_slice(&tcp);
        let frag_pkt = ipv6_packet(src, dst, 44, &frag_then_dest);
        let frag_transport = transport(&frag_pkt);
        assert!(!frag_transport.obscured);
        assert!(!frag_transport.later_fragment);
        assert_eq!(frag_transport.protocol, 6);
        assert_eq!(frag_transport.ports, Some((0xc002, 443)));
        assert!(clamped_tcp_mss(&frag_pkt, 1280).is_none());

        // 2) Fragment header with offset 0 and truncated TCP header is obscured.
        let mut frag_trunc_tcp = vec![6, 0, 0, 0, 0, 0, 0, 1];
        frag_trunc_tcp.extend_from_slice(&[0xc0, 0x02]);
        let frag_trunc_pkt = ipv6_packet(src, dst, 44, &frag_trunc_tcp);
        assert!(transport(&frag_trunc_pkt).obscured);

        // 3) Valid Authentication Header (51) walks through to TCP; truncated
        // Authentication Header sets obscured.
        let mut ah_payload = vec![6, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        ah_payload.extend_from_slice(&tcp);
        let ah_pkt = ipv6_packet(src, dst, 51, &ah_payload);
        let ah_transport = transport(&ah_pkt);
        assert!(!ah_transport.obscured);
        assert_eq!(ah_transport.protocol, 6);
        assert_eq!(ah_transport.ports, Some((0xc002, 443)));
        // MSS clamping must never mutate TCP options inside an IPsec AH-authenticated packet.
        assert!(clamped_tcp_mss(&ah_pkt, 1280).is_none());

        let trunc_ah_pkt = ipv6_packet(src, dst, 51, &[6, 4, 0, 0, 0, 0, 0, 0]);
        assert!(transport(&trunc_ah_pkt).obscured);

        // 4) Deep chain of >16 Hop-by-Hop headers sets obscured and suppresses MSS clamping.
        let mut deep_chain = Vec::new();
        for i in 0..17 {
            let next = if i == 16 { 6 } else { 0 };
            deep_chain.extend_from_slice(&[next, 0, 0, 0, 0, 0, 0, 0]);
        }
        deep_chain.extend_from_slice(&tcp);
        let deep_pkt = ipv6_packet(src, dst, 0, &deep_chain);
        assert!(transport(&deep_pkt).obscured);
        assert!(clamped_tcp_mss(&deep_pkt, 1280).is_none());

        // 5) Truncated TCP/UDP transport headers are flagged obscured.
        let trunc_tcp = ipv6_packet(src, dst, 6, &[0xc0, 0x02]);
        assert!(transport(&trunc_tcp).obscured);
        let trunc_udp = ipv6_packet(src, dst, 17, &[0xc0, 0x02]);
        assert!(transport(&trunc_udp).obscured);

        // 6) Single valid Hop-by-Hop + TCP is NOT obscured.
        let mut valid_ext = vec![6, 0, 0, 0, 0, 0, 0, 0];
        valid_ext.extend_from_slice(&tcp);
        let valid_pkt = ipv6_packet(src, dst, 0, &valid_ext);
        let valid_transport = transport(&valid_pkt);
        assert!(!valid_transport.obscured);
        assert_eq!(valid_transport.protocol, 6);
        assert_eq!(valid_transport.ports, Some((0xc002, 443)));
    }
}
