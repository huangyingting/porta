//! Optional pure-Rust Linux `NFQUEUE` + raw-socket TCP/IP DPI evasion
//! inspired by CircumVolve (ACM CCS 2026) and Geneva.
//!
//! When explicitly enabled (`--tcp-evasion`), Porta installs narrowly scoped
//! `nftables` (or `iptables`/`ip6tables` fallback) rules for only the active
//! gateway `(IP, port)` targets using `--queue-bypass` / `bypass` (so traffic
//! never blackholes if the client exits unexpectedly), and runs a pure-Rust
//! Netlink `NFNETLINK_SUBSYS_QUEUE` worker that:
//! 1. Intercepts outbound TCP packets carrying a TLS `ClientHello`, emits a
//!    bad-TCP-checksum decoy `ClientHello` (rewritten to a benign same-length
//!    SNI) over a `SO_MARK`-tagged raw socket, then emits the real
//!    `ClientHello` split into two valid TCP segments cut right through the
//!    middle of the SNI hostname before issuing `NF_DROP` on the original
//!    unsplit packet.
//! 2. Drops forged/injected inbound TCP `RST` packets arriving from protected
//!    gateway endpoints (`NF_DROP`) so stateless DPI RST injection cannot tear
//!    down the tunnel handshake or active TCP stream.
//! 3. Removes all firewall rules cleanly on shutdown via RAII `Drop`.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Default Linux NFQUEUE number chosen to avoid colliding with common firewall
/// defaults (0, 1, 100).
pub const DEFAULT_QUEUE_NUM: u16 = 17910;

/// Packet mark (`"PrtE"` in ASCII) applied via `SO_MARK` on raw-injected
/// packets so the `nft`/`iptables` output hook skips them and never loops.
pub const RAW_SOCKET_MARK: u32 = 0x5072_7445;

/// Dedicated `nftables` table name managed by [`TcpEvasionGuard`].
pub const NFT_TABLE_NAME: &str = "porta_tcp_evasion";

/// Dedicated `iptables`/`ip6tables` fallback chain names.
pub const IPTABLES_OUT_CHAIN: &str = "PORTA_EVASION_OUT";
pub const IPTABLES_IN_CHAIN: &str = "PORTA_EVASION_IN";

const IPPROTO_TCP: u8 = 6;
const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_PSH: u8 = 0x08;

const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_CLIENT_HELLO: u8 = 0x01;

/// Configuration for the optional Linux NFQUEUE + raw-socket TCP/IP evasion worker.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TcpEvasionConfig {
    /// Linux `NFQUEUE` queue number (`0..=65535`).
    pub queue_num: u16,
    /// Exact gateway `(IP, port)` targets to intercept. Must be non-empty.
    pub targets: Vec<SocketAddr>,
    /// Optional IPv4 TTL / IPv6 Hop Limit override for bad-checksum decoys.
    /// When `None`, the original TTL/Hop Limit is preserved and only the TCP
    /// checksum is corrupted (causes destination TCP stack to drop the decoy
    /// while intermediate DPI boxes still inspect it).
    pub decoy_ttl: Option<u8>,
    /// Emit a bad-TCP-checksum decoy `ClientHello` before the real segments.
    pub send_bad_checksum_decoy: bool,
    /// Split outbound TLS `ClientHello` TCP packets mid-SNI into two segments.
    pub segment_client_hello: bool,
    /// Drop inbound TCP `RST` packets from protected gateway endpoints.
    pub drop_inbound_rst: bool,
}

impl TcpEvasionConfig {
    /// Creates a standard configuration for the given gateway targets and queue number.
    pub fn new(queue_num: u16, targets: Vec<SocketAddr>) -> Self {
        Self {
            queue_num,
            targets,
            decoy_ttl: None,
            send_bad_checksum_decoy: true,
            segment_client_hello: true,
            drop_inbound_rst: true,
        }
    }
}

/// Runtime counters for the TCP/IP NFQUEUE evasion worker.
#[derive(Debug, Default)]
pub struct TcpEvasionStats {
    pub packets_inspected: AtomicU64,
    pub client_hellos_evaded: AtomicU64,
    pub decoy_packets_sent: AtomicU64,
    pub segmented_packets_sent: AtomicU64,
    pub rst_packets_dropped: AtomicU64,
    pub errors: AtomicU64,
}

/// Errors returned when starting or validating TCP/IP NFQUEUE evasion.
#[derive(Debug, thiserror::Error)]
pub enum TcpEvasionError {
    #[error("--tcp-evasion is only supported on Linux")]
    UnsupportedPlatform,
    #[error("invalid TCP evasion configuration: {0}")]
    InvalidConfig(String),
    #[error("TCP evasion requires root or CAP_NET_ADMIN + CAP_NET_RAW ({0})")]
    PermissionDenied(String),
    #[error("TCP evasion netlink/socket error: {0}")]
    Io(#[from] std::io::Error),
    #[error("TCP evasion firewall setup failed: {0}")]
    Firewall(String),
}

// ---------------------------------------------------------------------------
// Pure-Rust IPv4 / IPv6 + TCP packet parsing, checksums, and evasion crafting
// ---------------------------------------------------------------------------

/// Parsed header view over an IPv4 or IPv6 TCP packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpTcpView {
    pub is_ipv6: bool,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub ip_hdr_len: usize,
    pub tcp_hdr_len: usize,
    pub total_len: usize,
}

impl IpTcpView {
    #[inline]
    pub fn payload_offset(&self) -> usize {
        self.ip_hdr_len + self.tcp_hdr_len
    }

    #[inline]
    pub fn payload_len(&self) -> usize {
        self.total_len.saturating_sub(self.payload_offset())
    }
}

/// Parses an IPv4 or IPv6 packet carrying an unfragmented TCP segment.
pub fn parse_ip_tcp(packet: &[u8]) -> Option<IpTcpView> {
    if packet.len() < 20 {
        return None;
    }
    let version = packet[0] >> 4;
    let (is_ipv6, src_ip, dst_ip, ip_hdr_len, total_len) = match version {
        4 => {
            let ihl = ((packet[0] & 0x0f) as usize) * 4;
            if ihl < 20 || packet.len() < ihl {
                return None;
            }
            let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            if total_len < ihl || total_len > packet.len() {
                return None;
            }
            // Skip IP fragments (MF flag or non-zero fragment offset).
            let frag = u16::from_be_bytes([packet[6], packet[7]]);
            if (frag & 0x3fff) != 0 {
                return None;
            }
            if packet[9] != IPPROTO_TCP {
                return None;
            }
            let src = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
            let dst = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            (false, IpAddr::V4(src), IpAddr::V4(dst), ihl, total_len)
        }
        6 => {
            if packet.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            let total_len = 40usize.checked_add(payload_len)?;
            if total_len > packet.len() {
                return None;
            }
            if packet[6] != IPPROTO_TCP {
                return None;
            }
            let mut src_bytes = [0u8; 16];
            let mut dst_bytes = [0u8; 16];
            src_bytes.copy_from_slice(&packet[8..24]);
            dst_bytes.copy_from_slice(&packet[24..40]);
            (
                true,
                IpAddr::V6(Ipv6Addr::from(src_bytes)),
                IpAddr::V6(Ipv6Addr::from(dst_bytes)),
                40,
                total_len,
            )
        }
        _ => return None,
    };

    if total_len < ip_hdr_len + 20 {
        return None;
    }
    let tcp = &packet[ip_hdr_len..total_len];
    let tcp_hdr_len = ((tcp[12] >> 4) as usize) * 4;
    if tcp_hdr_len < 20 || ip_hdr_len + tcp_hdr_len > total_len {
        return None;
    }

    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
    let flags = tcp[13];

    Some(IpTcpView {
        is_ipv6,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        seq,
        ack,
        flags,
        ip_hdr_len,
        tcp_hdr_len,
        total_len,
    })
}

/// Computes an RFC 1071 16-bit one's complement checksum accumulator over `data`.
fn checksum_sum(mut sum: u32, data: &[u8]) -> u32 {
    let (chunks, remainder) = data.as_chunks::<2>();
    for &chunk in chunks {
        sum += u32::from(u16::from_be_bytes(chunk));
    }
    if let Some(&last) = remainder.first() {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    sum
}

/// Folds a 32-bit one's complement accumulator into a 16-bit Internet checksum.
fn checksum_finish(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Computes the IPv4 header checksum (treating bytes `10..12` as zero).
pub fn ipv4_header_checksum(header: &[u8]) -> u16 {
    let mut sum = checksum_sum(0, &header[..10]);
    sum = checksum_sum(sum, &header[12..]);
    checksum_finish(sum)
}

/// Computes the TCP checksum over an IPv4 pseudo-header and TCP segment
/// (treating TCP checksum bytes `16..18` as zero).
pub fn tcp_checksum_v4(src: Ipv4Addr, dst: Ipv4Addr, tcp_segment: &[u8]) -> u16 {
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src.octets());
    pseudo[4..8].copy_from_slice(&dst.octets());
    pseudo[8] = 0;
    pseudo[9] = IPPROTO_TCP;
    pseudo[10..12].copy_from_slice(&(tcp_segment.len() as u16).to_be_bytes());

    let mut sum = checksum_sum(0, &pseudo);
    sum = checksum_sum(sum, &tcp_segment[..16]);
    sum = checksum_sum(sum, &tcp_segment[18..]);
    checksum_finish(sum)
}

/// Computes the TCP checksum over an IPv6 pseudo-header and TCP segment
/// (treating TCP checksum bytes `16..18` as zero).
pub fn tcp_checksum_v6(src: Ipv6Addr, dst: Ipv6Addr, tcp_segment: &[u8]) -> u16 {
    let mut pseudo = [0u8; 40];
    pseudo[0..16].copy_from_slice(&src.octets());
    pseudo[16..32].copy_from_slice(&dst.octets());
    pseudo[32..36].copy_from_slice(&(tcp_segment.len() as u32).to_be_bytes());
    pseudo[39] = IPPROTO_TCP;

    let mut sum = checksum_sum(0, &pseudo);
    sum = checksum_sum(sum, &tcp_segment[..16]);
    sum = checksum_sum(sum, &tcp_segment[18..]);
    checksum_finish(sum)
}

/// Recomputes IPv4 header checksum (if IPv4) and TCP checksum in-place.
fn recompute_checksums(packet: &mut [u8], view: &IpTcpView) -> u16 {
    if !view.is_ipv6 {
        let ip_cksum = ipv4_header_checksum(&packet[..view.ip_hdr_len]);
        packet[10..12].copy_from_slice(&ip_cksum.to_be_bytes());
    }
    let tcp_slice = &packet[view.ip_hdr_len..view.total_len];
    let tcp_cksum = match (view.src_ip, view.dst_ip) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => tcp_checksum_v4(src, dst, tcp_slice),
        (IpAddr::V6(src), IpAddr::V6(dst)) => tcp_checksum_v6(src, dst, tcp_slice),
        _ => 0,
    };
    packet[view.ip_hdr_len + 16..view.ip_hdr_len + 18].copy_from_slice(&tcp_cksum.to_be_bytes());
    tcp_cksum
}

/// Returns `true` when `payload` begins with a TLS `ClientHello` record.
pub fn is_tls_client_hello(payload: &[u8]) -> bool {
    payload.len() >= 6
        && payload[0] == TLS_CONTENT_TYPE_HANDSHAKE
        && payload[1] == 0x03
        && payload[5] == TLS_HANDSHAKE_CLIENT_HELLO
}

/// Returns the SNI hostname byte range within `payload` (including the 5-byte
/// TLS record header offset) if `payload` contains a complete TLS `ClientHello`
/// record with an SNI extension.
pub fn find_payload_sni_range(payload: &[u8]) -> Option<std::ops::Range<usize>> {
    if !is_tls_client_hello(payload) {
        return None;
    }
    let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let rec_end = 5usize.checked_add(rec_len)?.min(payload.len());
    let hs = &payload[5..rec_end];
    let rel = crate::evasion::find_sni_hostname_range(hs)?;
    Some((5 + rel.start)..(5 + rel.end))
}

/// Computes the ideal byte offset within a TLS `ClientHello` TCP payload at
/// which to split the packet into two TCP segments: right in the middle of the
/// SNI hostname when present, or right after the 5-byte TLS record header
/// otherwise.
pub fn client_hello_sni_split_offset(payload: &[u8]) -> Option<usize> {
    if !is_tls_client_hello(payload) || payload.len() < 8 {
        return None;
    }
    if let Some(sni_range) = find_payload_sni_range(payload) {
        if sni_range.len() >= 2 {
            return Some(sni_range.start + sni_range.len() / 2);
        }
    }
    // Fallback when SNI is absent (e.g., ECH or omitted SNI): split after the
    // TLS record header + handshake type byte so DPI cannot parse a single
    // unfragmented ClientHello segment.
    Some(6.min(payload.len() - 1))
}

/// Builds a decoy hostname of exact byte length `len` using benign ASCII labels.
fn build_same_length_decoy_sni(len: usize) -> Vec<u8> {
    const BASE: &[u8] = b"www.example.com";
    if len == 0 {
        return Vec::new();
    }
    if len == BASE.len() {
        return BASE.to_vec();
    }
    if len < BASE.len() {
        // Fill with valid lowercase DNS label bytes (e.g., "a.com" or "aaa").
        let suffix = b".com";
        if len > suffix.len() {
            let mut out = vec![b'a'; len - suffix.len()];
            out.extend_from_slice(suffix);
            return out;
        }
        return vec![b'a'; len];
    }
    // len > BASE.len(): prepend valid DNS subdomain labels (<= 63 chars each)
    // followed by ".example.com" so total length matches `len` exactly.
    let suffix = b".example.com";
    let prefix_len = len - suffix.len();
    let mut out = Vec::with_capacity(len);
    let mut remaining = prefix_len;
    let mut label_idx = 0u8;
    while remaining > 0 {
        if !out.is_empty() {
            out.push(b'.');
            remaining -= 1;
            if remaining == 0 {
                // Replace trailing dot with a letter to stay syntactically valid.
                *out.last_mut().unwrap() = b'a';
                break;
            }
        }
        let chunk = remaining.min(32);
        let ch = b'a' + (label_idx % 26);
        label_idx = label_idx.wrapping_add(1);
        for _ in 0..chunk {
            out.push(ch);
        }
        remaining -= chunk;
    }
    out.extend_from_slice(suffix);
    debug_assert_eq!(out.len(), len);
    out
}

/// Crafts a bad-TCP-checksum decoy packet from an original outbound IPv4/IPv6
/// TCP packet carrying a TLS `ClientHello`.
///
/// The IP header checksum remains valid so routers forward the packet normally,
/// the SNI hostname (when present) is replaced with a same-length benign decoy
/// domain, and the TCP checksum is deliberately corrupted (`^ 0x5A5A`) so the
/// destination gateway's TCP stack silently discards it.
pub fn build_bad_checksum_decoy(orig_packet: &[u8], decoy_ttl: Option<u8>) -> Option<Vec<u8>> {
    let view = parse_ip_tcp(orig_packet)?;
    if view.payload_len() == 0 {
        return None;
    }
    let mut decoy = orig_packet[..view.total_len].to_vec();
    let payload_off = view.payload_offset();

    if let Some(sni_range) = find_payload_sni_range(&decoy[payload_off..view.total_len]) {
        let replacement = build_same_length_decoy_sni(sni_range.len());
        decoy[payload_off + sni_range.start..payload_off + sni_range.end]
            .copy_from_slice(&replacement);
    } else {
        // Flip non-header payload bytes so the decoy differs from the real payload.
        let flip_start = (payload_off + 6).min(view.total_len);
        for b in &mut decoy[flip_start..view.total_len] {
            *b ^= 0x55;
        }
    }

    if let Some(ttl) = decoy_ttl {
        if view.is_ipv6 {
            decoy[7] = ttl;
        } else {
            decoy[8] = ttl;
        }
    }

    // Recompute valid IPv4 header checksum and valid TCP checksum, then corrupt
    // only the TCP checksum so routers accept the IP packet while the target
    // kernel silently drops the TCP segment.
    let valid_tcp_cksum = recompute_checksums(&mut decoy, &view);
    let bad_tcp_cksum = valid_tcp_cksum ^ 0x5A5A;
    decoy[view.ip_hdr_len + 16..view.ip_hdr_len + 18].copy_from_slice(&bad_tcp_cksum.to_be_bytes());
    Some(decoy)
}

/// Splits an outbound IPv4/IPv6 TCP packet into two valid TCP segments at
/// payload byte offset `split_at` (`0 < split_at < payload_len`).
pub fn build_segmented_tcp_packets(
    orig_packet: &[u8],
    split_at: usize,
) -> Option<(Vec<u8>, Vec<u8>)> {
    let view = parse_ip_tcp(orig_packet)?;
    let payload_len = view.payload_len();
    if split_at == 0 || split_at >= payload_len {
        return None;
    }
    let payload_off = view.payload_offset();
    let headers = &orig_packet[..payload_off];
    let payload = &orig_packet[payload_off..view.total_len];

    // Segment 1: headers + payload[..split_at]
    let mut seg1 = Vec::with_capacity(payload_off + split_at);
    seg1.extend_from_slice(headers);
    seg1.extend_from_slice(&payload[..split_at]);
    let seg1_total = seg1.len();
    if view.is_ipv6 {
        let v6_payload_len = (seg1_total - 40) as u16;
        seg1[4..6].copy_from_slice(&v6_payload_len.to_be_bytes());
    } else {
        seg1[2..4].copy_from_slice(&(seg1_total as u16).to_be_bytes());
    }
    // Clear PSH and FIN on the first fragment; keep ACK and any other flags.
    seg1[view.ip_hdr_len + 13] &= !(TCP_FLAG_PSH | TCP_FLAG_FIN);
    let view1 = IpTcpView {
        total_len: seg1_total,
        flags: seg1[view.ip_hdr_len + 13],
        ..view
    };
    recompute_checksums(&mut seg1, &view1);

    // Segment 2: headers + payload[split_at..], seq += split_at, IPv4 ID += 1
    let mut seg2 = Vec::with_capacity(payload_off + (payload_len - split_at));
    seg2.extend_from_slice(headers);
    seg2.extend_from_slice(&payload[split_at..]);
    let seg2_total = seg2.len();
    if view.is_ipv6 {
        let v6_payload_len = (seg2_total - 40) as u16;
        seg2[4..6].copy_from_slice(&v6_payload_len.to_be_bytes());
    } else {
        seg2[2..4].copy_from_slice(&(seg2_total as u16).to_be_bytes());
        let orig_id = u16::from_be_bytes([seg2[4], seg2[5]]);
        seg2[4..6].copy_from_slice(&orig_id.wrapping_add(1).to_be_bytes());
    }
    let next_seq = view.seq.wrapping_add(split_at as u32);
    seg2[view.ip_hdr_len + 4..view.ip_hdr_len + 8].copy_from_slice(&next_seq.to_be_bytes());
    let view2 = IpTcpView {
        total_len: seg2_total,
        seq: next_seq,
        ..view
    };
    recompute_checksums(&mut seg2, &view2);

    Some((seg1, seg2))
}

/// Decision produced for an intercepted IP packet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PacketDecision {
    /// Forward the packet untouched (`NF_ACCEPT`).
    Accept,
    /// Drop a forged/injected inbound TCP `RST` packet (`NF_DROP`).
    DropRst,
    /// Transmit replacement packets via the marked raw socket and drop the
    /// original queued packet (`NF_DROP`).
    ReplaceWithRaw {
        packets: Vec<Vec<u8>>,
        decoy_sent: bool,
        segmented: bool,
    },
}

/// Pure decision engine mapping a queued IP packet + target set + config to
/// the exact NFQUEUE verdict and raw-socket packets to transmit.
pub fn decide_packet_action(packet: &[u8], config: &TcpEvasionConfig) -> PacketDecision {
    let Some(view) = parse_ip_tcp(packet) else {
        return PacketDecision::Accept;
    };
    let src_addr = SocketAddr::new(view.src_ip, view.src_port);
    let dst_addr = SocketAddr::new(view.dst_ip, view.dst_port);

    // Inbound TCP RST from a protected gateway target -> drop forged RSTs.
    if config.drop_inbound_rst
        && (view.flags & TCP_FLAG_RST) != 0
        && config.targets.contains(&src_addr)
    {
        return PacketDecision::DropRst;
    }

    // Outbound TLS ClientHello to a protected gateway target -> decoy + mid-SNI split.
    // Skip SYN-bearing packets (such as TCP Fast Open) so segmentation never emits
    // duplicate SYNs with mismatched initial sequence numbers.
    if config.targets.contains(&dst_addr)
        && (view.flags & TCP_FLAG_SYN) == 0
        && view.payload_len() > 0
    {
        let payload = &packet[view.payload_offset()..view.total_len];
        if is_tls_client_hello(payload) {
            let mut out = Vec::with_capacity(3);
            let mut decoy_sent = false;
            let mut segmented = false;

            if config.send_bad_checksum_decoy {
                if let Some(decoy) = build_bad_checksum_decoy(packet, config.decoy_ttl) {
                    out.push(decoy);
                    decoy_sent = true;
                }
            }
            if config.segment_client_hello {
                if let Some(split_at) = client_hello_sni_split_offset(payload) {
                    if let Some((seg1, seg2)) = build_segmented_tcp_packets(packet, split_at) {
                        out.push(seg1);
                        out.push(seg2);
                        segmented = true;
                    }
                }
            }
            if segmented {
                return PacketDecision::ReplaceWithRaw {
                    packets: out,
                    decoy_sent,
                    segmented,
                };
            }
            if decoy_sent {
                // If segmentation was disabled or payload was too short to split,
                // emit the decoy AND re-emit the original packet with complete
                // IP/TCP checksums (safe even when kernel checksum offload is on).
                let mut reinject = packet[..view.total_len].to_vec();
                recompute_checksums(&mut reinject, &view);
                out.push(reinject);
                return PacketDecision::ReplaceWithRaw {
                    packets: out,
                    decoy_sent,
                    segmented: false,
                };
            }
        }
    }

    PacketDecision::Accept
}

// ---------------------------------------------------------------------------
// Firewall rule script generation (pure functions, unit-tested cross-platform)
// ---------------------------------------------------------------------------

/// Generates the scoped `nftables` rule script for [`NFT_TABLE_NAME`].
///
/// Uses `queue num <queue_num> bypass` so packets pass through untouched if
/// the userspace queue consumer is absent, and exempts `RAW_SOCKET_MARK` so
/// raw-injected packets never re-enter the queue.
pub fn build_nft_rules(config: &TcpEvasionConfig) -> String {
    let mut script = String::new();
    script.push_str(&format!("table inet {NFT_TABLE_NAME}\n"));
    script.push_str(&format!("delete table inet {NFT_TABLE_NAME}\n"));
    script.push_str(&format!("table inet {NFT_TABLE_NAME} {{\n"));
    script.push_str("  chain output {\n");
    script.push_str("    type filter hook output priority mangle; policy accept;\n");
    script.push_str(&format!("    meta mark 0x{RAW_SOCKET_MARK:08x} accept\n"));
    for target in &config.targets {
        match target.ip() {
            IpAddr::V4(ip) => {
                script.push_str(&format!(
                    "    ip daddr {ip} tcp dport {} queue num {} bypass\n",
                    target.port(),
                    config.queue_num
                ));
            }
            IpAddr::V6(ip) => {
                script.push_str(&format!(
                    "    ip6 daddr {ip} tcp dport {} queue num {} bypass\n",
                    target.port(),
                    config.queue_num
                ));
            }
        }
    }
    script.push_str("  }\n");
    if config.drop_inbound_rst {
        script.push_str("  chain input {\n");
        script.push_str("    type filter hook input priority filter; policy accept;\n");
        for target in &config.targets {
            match target.ip() {
                IpAddr::V4(ip) => {
                    script.push_str(&format!(
                        "    ip saddr {ip} tcp sport {} tcp flags & rst == rst queue num {} bypass\n",
                        target.port(),
                        config.queue_num
                    ));
                }
                IpAddr::V6(ip) => {
                    script.push_str(&format!(
                        "    ip6 saddr {ip} tcp sport {} tcp flags & rst == rst queue num {} bypass\n",
                        target.port(),
                        config.queue_num
                    ));
                }
            }
        }
        script.push_str("  }\n");
    }
    script.push_str("}\n");
    script
}

// ---------------------------------------------------------------------------
// Pure-Rust Netlink NFQUEUE protocol codec (testable without root)
// ---------------------------------------------------------------------------

#[cfg(any(target_os = "linux", test))]
mod netlink {
    pub(super) const NLMSG_HDRLEN: usize = 16;
    pub(super) const NFGENMSG_LEN: usize = 4;
    pub(super) const NLA_HDRLEN: usize = 4;

    pub(super) const NLMSG_ERROR: u16 = 2;
    pub(super) const NLM_F_REQUEST: u16 = 0x0001;
    pub(super) const NLM_F_ACK: u16 = 0x0004;

    pub(super) const NFNL_SUBSYS_QUEUE: u16 = 3;
    pub(super) const NFQNL_MSG_PACKET: u16 = 0;
    pub(super) const NFQNL_MSG_VERDICT: u16 = 1;
    pub(super) const NFQNL_MSG_CONFIG: u16 = 2;

    pub(super) const NFNETLINK_V0: u8 = 0;

    pub(super) const NFQA_PACKET_HDR: u16 = 1;
    pub(super) const NFQA_VERDICT_HDR: u16 = 2;
    pub(super) const NFQA_MARK: u16 = 3;
    pub(super) const NFQA_PAYLOAD: u16 = 9;

    pub(super) const NFQA_CFG_CMD: u16 = 1;
    pub(super) const NFQA_CFG_PARAMS: u16 = 2;
    pub(super) const NFQA_CFG_FLAGS: u16 = 4;
    pub(super) const NFQA_CFG_MASK: u16 = 5;

    pub(super) const NFQNL_CFG_CMD_BIND: u8 = 1;
    pub(super) const NFQNL_CFG_CMD_UNBIND: u8 = 2;
    pub(super) const NFQNL_COPY_PACKET: u8 = 2;
    pub(super) const NFQA_CFG_F_FAIL_OPEN: u32 = 1 << 0;

    pub(super) const NF_DROP: u32 = 0;
    pub(super) const NF_ACCEPT: u32 = 1;

    #[inline]
    pub(super) fn nlmsg_type(subsys: u16, msg: u16) -> u16 {
        (subsys << 8) | msg
    }

    #[inline]
    pub(super) fn align4(n: usize) -> usize {
        (n + 3) & !3
    }

    pub(super) fn push_nla(buf: &mut Vec<u8>, nla_type: u16, payload: &[u8]) {
        let nla_len = (NLA_HDRLEN + payload.len()) as u16;
        buf.extend_from_slice(&nla_len.to_ne_bytes());
        buf.extend_from_slice(&nla_type.to_ne_bytes());
        buf.extend_from_slice(payload);
        let pad = align4(payload.len()) - payload.len();
        buf.resize(buf.len() + pad, 0);
    }

    pub(super) fn build_nfq_message(
        msg_type: u16,
        flags: u16,
        seq: u32,
        queue_num: u16,
        attrs: &[u8],
    ) -> Vec<u8> {
        let total_len = (NLMSG_HDRLEN + NFGENMSG_LEN + attrs.len()) as u32;
        let mut buf = Vec::with_capacity(total_len as usize);
        // nlmsghdr (native endian)
        buf.extend_from_slice(&total_len.to_ne_bytes());
        buf.extend_from_slice(&msg_type.to_ne_bytes());
        buf.extend_from_slice(&flags.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes()); // pid = 0 (kernel)
                                                    // nfgenmsg (res_id is big-endian u16)
        buf.push(0); // AF_UNSPEC
        buf.push(NFNETLINK_V0);
        buf.extend_from_slice(&queue_num.to_be_bytes());
        buf.extend_from_slice(attrs);
        buf
    }

    /// Builds a Netlink `NFQNL_MSG_CONFIG` message to bind or unbind `queue_num`.
    pub(crate) fn build_nfq_config_cmd(queue_num: u16, seq: u32, bind: bool) -> Vec<u8> {
        let mut attrs = Vec::with_capacity(12);
        // struct nfqnl_msg_config_cmd { u8 command; u8 _pad; __be16 pf; }
        let cmd = if bind {
            NFQNL_CFG_CMD_BIND
        } else {
            NFQNL_CFG_CMD_UNBIND
        };
        push_nla(&mut attrs, NFQA_CFG_CMD, &[cmd, 0, 0, 0]);
        build_nfq_message(
            nlmsg_type(NFNL_SUBSYS_QUEUE, NFQNL_MSG_CONFIG),
            NLM_F_REQUEST | NLM_F_ACK,
            seq,
            queue_num,
            &attrs,
        )
    }

    /// Builds a Netlink `NFQNL_MSG_CONFIG` message setting full-packet copy mode
    /// and `NFQA_CFG_F_FAIL_OPEN` so kernel queue overflow fails open safely.
    pub(crate) fn build_nfq_config_params(queue_num: u16, seq: u32, copy_range: u32) -> Vec<u8> {
        let mut attrs = Vec::with_capacity(32);
        // struct nfqnl_msg_config_params { __be32 copy_range; u8 copy_mode; }
        let mut params = [0u8; 5];
        params[0..4].copy_from_slice(&copy_range.to_be_bytes());
        params[4] = NFQNL_COPY_PACKET;
        push_nla(&mut attrs, NFQA_CFG_PARAMS, &params);
        push_nla(
            &mut attrs,
            NFQA_CFG_FLAGS,
            &NFQA_CFG_F_FAIL_OPEN.to_be_bytes(),
        );
        push_nla(
            &mut attrs,
            NFQA_CFG_MASK,
            &NFQA_CFG_F_FAIL_OPEN.to_be_bytes(),
        );
        build_nfq_message(
            nlmsg_type(NFNL_SUBSYS_QUEUE, NFQNL_MSG_CONFIG),
            NLM_F_REQUEST | NLM_F_ACK,
            seq,
            queue_num,
            &attrs,
        )
    }

    /// Builds a Netlink `NFQNL_MSG_VERDICT` message for `packet_id`.
    pub(crate) fn build_nfq_verdict(
        queue_num: u16,
        seq: u32,
        packet_id: u32,
        accept: bool,
    ) -> Vec<u8> {
        let mut attrs = Vec::with_capacity(16);
        // struct nfqnl_msg_verdict_hdr { __be32 verdict; __be32 id; }
        let mut hdr = [0u8; 8];
        let verdict = if accept { NF_ACCEPT } else { NF_DROP };
        hdr[0..4].copy_from_slice(&verdict.to_be_bytes());
        hdr[4..8].copy_from_slice(&packet_id.to_be_bytes());
        push_nla(&mut attrs, NFQA_VERDICT_HDR, &hdr);
        build_nfq_message(
            nlmsg_type(NFNL_SUBSYS_QUEUE, NFQNL_MSG_VERDICT),
            NLM_F_REQUEST,
            seq,
            queue_num,
            &attrs,
        )
    }

    /// Parsed fields from an incoming `NFQNL_MSG_PACKET` Netlink message.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) struct NfqPacket<'a> {
        pub packet_id: u32,
        pub hw_protocol: u16,
        pub hook: u8,
        pub mark: u32,
        pub payload: &'a [u8],
    }

    /// Parses a single `NFQNL_MSG_PACKET` body (starting immediately after `nlmsghdr`).
    pub(crate) fn parse_nfq_packet_body(body: &[u8]) -> Option<NfqPacket<'_>> {
        if body.len() < NFGENMSG_LEN {
            return None;
        }
        let mut pos = NFGENMSG_LEN;
        let mut packet_id: Option<u32> = None;
        let mut hw_protocol: u16 = 0;
        let mut hook: u8 = 0;
        let mut mark: u32 = 0;
        let mut payload: Option<&[u8]> = None;

        while pos + NLA_HDRLEN <= body.len() {
            let nla_len = u16::from_ne_bytes([body[pos], body[pos + 1]]) as usize;
            let nla_type = u16::from_ne_bytes([body[pos + 2], body[pos + 3]]) & 0x3fff;
            if nla_len < NLA_HDRLEN || pos + nla_len > body.len() {
                break;
            }
            let val = &body[pos + NLA_HDRLEN..pos + nla_len];
            match nla_type {
                NFQA_PACKET_HDR if val.len() >= 7 => {
                    // struct nfqnl_msg_packet_hdr { __be32 packet_id; __be16 hw_protocol; u8 hook; }
                    packet_id = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
                    hw_protocol = u16::from_be_bytes([val[4], val[5]]);
                    hook = val[6];
                }
                NFQA_MARK if val.len() >= 4 => {
                    mark = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                }
                NFQA_PAYLOAD => {
                    payload = Some(val);
                }
                _ => {}
            }
            let step = align4(nla_len);
            if step == 0 {
                break;
            }
            pos = pos.saturating_add(step);
        }

        Some(NfqPacket {
            packet_id: packet_id?,
            hw_protocol,
            hook,
            mark,
            payload: payload?,
        })
    }

    /// Parses an `NLMSG_ERROR` body and returns the signed kernel errno (0 = ACK).
    pub(crate) fn parse_nlmsg_error(body: &[u8]) -> Option<i32> {
        if body.len() < 4 {
            return None;
        }
        Some(i32::from_ne_bytes([body[0], body[1], body[2], body[3]]))
    }

    /// Iterates over complete Netlink messages in `buf`, yielding `(nlmsg_type, body)`.
    pub(crate) fn iter_nlmsgs(buf: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
        let mut pos = 0usize;
        std::iter::from_fn(move || {
            if pos + NLMSG_HDRLEN > buf.len() {
                return None;
            }
            let len =
                u32::from_ne_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]) as usize;
            let msg_type = u16::from_ne_bytes([buf[pos + 4], buf[pos + 5]]);
            if len < NLMSG_HDRLEN || pos + len > buf.len() {
                pos = buf.len();
                return None;
            }
            let body = &buf[pos + NLMSG_HDRLEN..pos + len];
            pos = pos.saturating_add(align4(len));
            Some((msg_type, body))
        })
    }
}

#[cfg(any(target_os = "linux", test))]
use netlink::*;

// ---------------------------------------------------------------------------
// Global telemetry counters (wired into `evasion_telemetry_summary`)
// ---------------------------------------------------------------------------

static GLOBAL_TCP_CLIENT_HELLOS_EVADED: AtomicU64 = AtomicU64::new(0);
static GLOBAL_TCP_DECOYS_SENT: AtomicU64 = AtomicU64::new(0);
static GLOBAL_TCP_RSTS_DROPPED: AtomicU64 = AtomicU64::new(0);

/// Point-in-time snapshot of process-wide TCP/IP NFQUEUE evasion counters.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TcpEvasionTelemetry {
    pub client_hellos_evaded: u64,
    pub decoy_packets_sent: u64,
    pub rst_packets_dropped: u64,
}

pub fn telemetry_snapshot() -> TcpEvasionTelemetry {
    TcpEvasionTelemetry {
        client_hellos_evaded: GLOBAL_TCP_CLIENT_HELLOS_EVADED.load(Ordering::Relaxed),
        decoy_packets_sent: GLOBAL_TCP_DECOYS_SENT.load(Ordering::Relaxed),
        rst_packets_dropped: GLOBAL_TCP_RSTS_DROPPED.load(Ordering::Relaxed),
    }
}

// ---------------------------------------------------------------------------
// Linux runtime: NFQUEUE Netlink socket + raw injector + nft/iptables RAII
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::process::{Command, Stdio};
    use std::sync::atomic::AtomicBool;
    use std::thread::JoinHandle;

    const SOL_NETLINK: libc::c_int = 270;
    const NETLINK_NO_ENOBUFS: libc::c_int = 5;
    const COPY_RANGE_FULL: u32 = 0xffff;

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum FirewallKind {
        Nftables,
        Iptables,
    }

    struct FirewallRules {
        kind: FirewallKind,
        has_v4: bool,
        has_v6: bool,
        drop_inbound_rst: bool,
    }

    impl FirewallRules {
        fn install(config: &TcpEvasionConfig) -> Result<Self, TcpEvasionError> {
            let has_v4 = config.targets.iter().any(|t| t.is_ipv4());
            let has_v6 = config.targets.iter().any(|t| t.is_ipv6());

            // Prefer nftables (atomic table install & clean single-command delete).
            let nft_script = build_nft_rules(config);
            if run_stdin_command("nft", &["-f", "-"], &nft_script).is_ok() {
                return Ok(Self {
                    kind: FirewallKind::Nftables,
                    has_v4,
                    has_v6,
                    drop_inbound_rst: config.drop_inbound_rst,
                });
            }

            // Fallback to iptables / ip6tables.
            let mut installed_v4 = false;
            let mut installed_v6 = false;
            if has_v4 {
                if let Err(err) = install_iptables_family("iptables", config, false) {
                    return Err(TcpEvasionError::Firewall(format!(
                        "both nft and iptables failed: {err}"
                    )));
                }
                installed_v4 = true;
            }
            if has_v6 {
                if let Err(err) = install_iptables_family("ip6tables", config, true) {
                    if installed_v4 {
                        cleanup_iptables_family("iptables", config.drop_inbound_rst);
                    }
                    return Err(TcpEvasionError::Firewall(format!(
                        "ip6tables setup failed: {err}"
                    )));
                }
                installed_v6 = true;
            }
            Ok(Self {
                kind: FirewallKind::Iptables,
                has_v4: installed_v4,
                has_v6: installed_v6,
                drop_inbound_rst: config.drop_inbound_rst,
            })
        }

        fn remove(&self) {
            match self.kind {
                FirewallKind::Nftables => {
                    let _ = run_stdin_command(
                        "nft",
                        &["-f", "-"],
                        &format!("delete table inet {NFT_TABLE_NAME}\n"),
                    );
                }
                FirewallKind::Iptables => {
                    if self.has_v4 {
                        cleanup_iptables_family("iptables", self.drop_inbound_rst);
                    }
                    if self.has_v6 {
                        cleanup_iptables_family("ip6tables", self.drop_inbound_rst);
                    }
                }
            }
        }
    }

    fn run_stdin_command(program: &str, args: &[&str], stdin_data: &str) -> Result<(), String> {
        use std::io::Write as _;
        let mut child = Command::new(program)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("{program}: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(stdin_data.as_bytes())
                .map_err(|e| format!("{program} stdin: {e}"))?;
        }
        let output = child
            .wait_with_output()
            .map_err(|e| format!("{program}: {e}"))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "{program}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    }

    fn run_cmd(program: &str, args: &[String]) -> Result<(), String> {
        let output = Command::new(program)
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| format!("{program}: {e}"))?;
        if output.status.success() {
            Ok(())
        } else {
            Err(format!(
                "{program} {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            ))
        }
    }

    fn install_iptables_family(
        bin: &str,
        config: &TcpEvasionConfig,
        is_v6: bool,
    ) -> Result<(), String> {
        cleanup_iptables_family(bin, config.drop_inbound_rst);
        let res = install_iptables_family_inner(bin, config, is_v6);
        if res.is_err() {
            cleanup_iptables_family(bin, config.drop_inbound_rst);
        }
        res
    }

    fn install_iptables_family_inner(
        bin: &str,
        config: &TcpEvasionConfig,
        is_v6: bool,
    ) -> Result<(), String> {
        let mark_hex = format!("0x{RAW_SOCKET_MARK:08x}");
        let queue_str = config.queue_num.to_string();

        run_cmd(
            bin,
            &[
                "-t".into(),
                "mangle".into(),
                "-N".into(),
                IPTABLES_OUT_CHAIN.into(),
            ],
        )?;
        run_cmd(
            bin,
            &[
                "-t".into(),
                "mangle".into(),
                "-A".into(),
                IPTABLES_OUT_CHAIN.into(),
                "-m".into(),
                "mark".into(),
                "--mark".into(),
                mark_hex,
                "-j".into(),
                "RETURN".into(),
            ],
        )?;
        for target in config.targets.iter().filter(|t| t.is_ipv6() == is_v6) {
            run_cmd(
                bin,
                &[
                    "-t".into(),
                    "mangle".into(),
                    "-A".into(),
                    IPTABLES_OUT_CHAIN.into(),
                    "-p".into(),
                    "tcp".into(),
                    "-d".into(),
                    target.ip().to_string(),
                    "--dport".into(),
                    target.port().to_string(),
                    "-j".into(),
                    "NFQUEUE".into(),
                    "--queue-num".into(),
                    queue_str.clone(),
                    "--queue-bypass".into(),
                ],
            )?;
        }
        run_cmd(
            bin,
            &[
                "-t".into(),
                "mangle".into(),
                "-I".into(),
                "OUTPUT".into(),
                "1".into(),
                "-j".into(),
                IPTABLES_OUT_CHAIN.into(),
            ],
        )?;

        if config.drop_inbound_rst {
            run_cmd(
                bin,
                &[
                    "-t".into(),
                    "filter".into(),
                    "-N".into(),
                    IPTABLES_IN_CHAIN.into(),
                ],
            )?;
            for target in config.targets.iter().filter(|t| t.is_ipv6() == is_v6) {
                run_cmd(
                    bin,
                    &[
                        "-t".into(),
                        "filter".into(),
                        "-A".into(),
                        IPTABLES_IN_CHAIN.into(),
                        "-p".into(),
                        "tcp".into(),
                        "-s".into(),
                        target.ip().to_string(),
                        "--sport".into(),
                        target.port().to_string(),
                        "--tcp-flags".into(),
                        "RST".into(),
                        "RST".into(),
                        "-j".into(),
                        "NFQUEUE".into(),
                        "--queue-num".into(),
                        queue_str.clone(),
                        "--queue-bypass".into(),
                    ],
                )?;
            }
            run_cmd(
                bin,
                &[
                    "-t".into(),
                    "filter".into(),
                    "-I".into(),
                    "INPUT".into(),
                    "1".into(),
                    "-j".into(),
                    IPTABLES_IN_CHAIN.into(),
                ],
            )?;
        }
        Ok(())
    }

    fn cleanup_iptables_family(bin: &str, include_input: bool) {
        let _ = run_cmd(
            bin,
            &[
                "-t".into(),
                "mangle".into(),
                "-D".into(),
                "OUTPUT".into(),
                "-j".into(),
                IPTABLES_OUT_CHAIN.into(),
            ],
        );
        let _ = run_cmd(
            bin,
            &[
                "-t".into(),
                "mangle".into(),
                "-F".into(),
                IPTABLES_OUT_CHAIN.into(),
            ],
        );
        let _ = run_cmd(
            bin,
            &[
                "-t".into(),
                "mangle".into(),
                "-X".into(),
                IPTABLES_OUT_CHAIN.into(),
            ],
        );
        if include_input {
            let _ = run_cmd(
                bin,
                &[
                    "-t".into(),
                    "filter".into(),
                    "-D".into(),
                    "INPUT".into(),
                    "-j".into(),
                    IPTABLES_IN_CHAIN.into(),
                ],
            );
            let _ = run_cmd(
                bin,
                &[
                    "-t".into(),
                    "filter".into(),
                    "-F".into(),
                    IPTABLES_IN_CHAIN.into(),
                ],
            );
            let _ = run_cmd(
                bin,
                &[
                    "-t".into(),
                    "filter".into(),
                    "-X".into(),
                    IPTABLES_IN_CHAIN.into(),
                ],
            );
        }
    }

    /// Best-effort cleanup of any stale `porta_tcp_evasion` firewall rules left
    /// behind after a hard crash (`SIGKILL`).
    pub fn cleanup_stale_rules() {
        let _ = run_stdin_command(
            "nft",
            &["-f", "-"],
            &format!("delete table inet {NFT_TABLE_NAME}\n"),
        );
        cleanup_iptables_family("iptables", true);
        cleanup_iptables_family("ip6tables", true);
    }

    struct RawPacketInjector {
        v4_fd: Option<OwnedFd>,
        v6_fd: Option<OwnedFd>,
    }

    impl RawPacketInjector {
        fn open(need_v4: bool, need_v6: bool) -> Result<Self, TcpEvasionError> {
            let v4_fd = if need_v4 {
                Some(open_raw_socket_v4()?)
            } else {
                None
            };
            let v6_fd = if need_v6 {
                Some(open_raw_socket_v6()?)
            } else {
                None
            };
            Ok(Self { v4_fd, v6_fd })
        }

        fn send_packet(&self, packet: &[u8]) -> io::Result<()> {
            if packet.is_empty() {
                return Ok(());
            }
            match packet[0] >> 4 {
                4 if packet.len() >= 20 => {
                    let fd = self
                        .v4_fd
                        .as_ref()
                        .ok_or_else(|| io::Error::other("IPv4 raw socket not open"))?;
                    let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
                    addr.sin_family = libc::AF_INET as libc::sa_family_t;
                    addr.sin_port = 0;
                    addr.sin_addr.s_addr =
                        u32::from_ne_bytes([packet[16], packet[17], packet[18], packet[19]]);
                    let sent = unsafe {
                        libc::sendto(
                            fd.as_raw_fd(),
                            packet.as_ptr().cast(),
                            packet.len(),
                            0,
                            (&raw const addr).cast(),
                            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                        )
                    };
                    if sent < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                }
                6 if packet.len() >= 40 => {
                    let fd = self
                        .v6_fd
                        .as_ref()
                        .ok_or_else(|| io::Error::other("IPv6 raw socket not open"))?;
                    let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
                    addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                    // Linux IPv6 raw socket requires sin6_port == 0 when IPPROTO_RAW.
                    addr.sin6_port = 0;
                    addr.sin6_addr.s6_addr.copy_from_slice(&packet[24..40]);
                    let sent = unsafe {
                        libc::sendto(
                            fd.as_raw_fd(),
                            packet.as_ptr().cast(),
                            packet.len(),
                            0,
                            (&raw const addr).cast(),
                            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                        )
                    };
                    if sent < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                }
                _ => Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unsupported IP version for raw send",
                )),
            }
        }
    }

    fn map_socket_err(err: io::Error, context: &str) -> TcpEvasionError {
        if err.kind() == io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(libc::EPERM)
        {
            TcpEvasionError::PermissionDenied(format!("{context}: {err}"))
        } else {
            TcpEvasionError::Io(io::Error::new(err.kind(), format!("{context}: {err}")))
        }
    }

    fn set_so_mark(fd: &OwnedFd, mark: u32) -> Result<(), TcpEvasionError> {
        let ret = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_MARK,
                (&raw const mark).cast(),
                std::mem::size_of::<u32>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(map_socket_err(io::Error::last_os_error(), "SO_MARK"));
        }
        Ok(())
    }

    fn open_raw_socket_v4() -> Result<OwnedFd, TcpEvasionError> {
        let raw = unsafe {
            libc::socket(
                libc::AF_INET,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::IPPROTO_RAW,
            )
        };
        if raw < 0 {
            return Err(map_socket_err(
                io::Error::last_os_error(),
                "open AF_INET SOCK_RAW",
            ));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let one: libc::c_int = 1;
        let ret = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_HDRINCL,
                (&raw const one).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(map_socket_err(io::Error::last_os_error(), "IP_HDRINCL"));
        }
        set_so_mark(&fd, RAW_SOCKET_MARK)?;
        Ok(fd)
    }

    fn open_raw_socket_v6() -> Result<OwnedFd, TcpEvasionError> {
        let raw = unsafe {
            libc::socket(
                libc::AF_INET6,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::IPPROTO_RAW,
            )
        };
        if raw < 0 {
            return Err(map_socket_err(
                io::Error::last_os_error(),
                "open AF_INET6 SOCK_RAW",
            ));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        set_so_mark(&fd, RAW_SOCKET_MARK)?;
        Ok(fd)
    }

    fn open_nfqueue_socket(queue_num: u16) -> Result<OwnedFd, TcpEvasionError> {
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_NETFILTER,
            )
        };
        if raw < 0 {
            return Err(map_socket_err(
                io::Error::last_os_error(),
                "open NETLINK_NETFILTER socket",
            ));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let ret = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&raw const addr).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            return Err(map_socket_err(
                io::Error::last_os_error(),
                "bind NETLINK_NETFILTER",
            ));
        }

        // Best-effort: suppress ENOBUFS errors on bursty links.
        let one: libc::c_int = 1;
        unsafe {
            let _ = libc::setsockopt(
                fd.as_raw_fd(),
                SOL_NETLINK,
                NETLINK_NO_ENOBUFS,
                (&raw const one).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }

        send_and_check_ack(
            &fd,
            &build_nfq_config_cmd(queue_num, 1, true),
            "NFQUEUE bind",
        )?;
        send_and_check_ack(
            &fd,
            &build_nfq_config_params(queue_num, 2, COPY_RANGE_FULL),
            "NFQUEUE copy params",
        )?;
        Ok(fd)
    }

    fn send_nlmsg(fd: &OwnedFd, msg: &[u8]) -> io::Result<()> {
        let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        let sent = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                msg.as_ptr().cast(),
                msg.len(),
                0,
                (&raw const addr).cast(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn send_and_check_ack(fd: &OwnedFd, msg: &[u8], context: &str) -> Result<(), TcpEvasionError> {
        send_nlmsg(fd, msg).map_err(|e| map_socket_err(e, context))?;
        let mut buf = [0u8; 4096];
        let mut pfd = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&raw mut pfd, 1, 2000) };
        if ready <= 0 {
            return Err(TcpEvasionError::Io(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("{context}: timed out waiting for Netlink ACK"),
            )));
        }
        let n = unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            return Err(map_socket_err(io::Error::last_os_error(), context));
        }
        for (msg_type, body) in iter_nlmsgs(&buf[..n as usize]) {
            if msg_type == NLMSG_ERROR {
                if let Some(code) = parse_nlmsg_error(body) {
                    if code == 0 {
                        return Ok(());
                    }
                    let os_err = io::Error::from_raw_os_error(-code);
                    return Err(map_socket_err(os_err, context));
                }
            }
        }
        Ok(())
    }

    /// Active Linux NFQUEUE + raw-socket TCP evasion session.
    ///
    /// Dropping the guard cleanly stops the background Netlink worker, unbinds
    /// the queue, and removes all scoped `nft`/`iptables` rules.
    pub struct TcpEvasionGuard {
        targets: Vec<SocketAddr>,
        queue_num: u16,
        firewall: Option<FirewallRules>,
        shutdown: Arc<AtomicBool>,
        worker: Option<JoinHandle<()>>,
        stats: Arc<TcpEvasionStats>,
    }

    impl TcpEvasionGuard {
        pub fn start(mut config: TcpEvasionConfig) -> Result<Self, TcpEvasionError> {
            config.targets.sort();
            config.targets.dedup();
            if config.targets.is_empty() {
                return Err(TcpEvasionError::InvalidConfig(
                    "at least one gateway SocketAddr target is required".to_owned(),
                ));
            }
            let need_v4 = config.targets.iter().any(|t| t.is_ipv4());
            let need_v6 = config.targets.iter().any(|t| t.is_ipv6());

            // Open raw sockets & NFQUEUE before installing firewall rules so
            // permission/kernel failures leave zero firewall state behind.
            let injector = RawPacketInjector::open(need_v4, need_v6)?;
            let nfq_fd = open_nfqueue_socket(config.queue_num)?;
            let firewall = FirewallRules::install(&config)?;

            let shutdown = Arc::new(AtomicBool::new(false));
            let stats = Arc::new(TcpEvasionStats::default());
            let targets = config.targets.clone();
            let queue_num = config.queue_num;

            let worker_shutdown = Arc::clone(&shutdown);
            let worker_stats = Arc::clone(&stats);
            let worker = std::thread::Builder::new()
                .name(format!("porta-nfqueue-{queue_num}"))
                .spawn(move || {
                    nfqueue_worker_loop(nfq_fd, injector, config, worker_shutdown, worker_stats);
                })
                .map_err(|err| {
                    firewall.remove();
                    TcpEvasionError::Io(err)
                })?;

            Ok(Self {
                targets,
                queue_num,
                firewall: Some(firewall),
                shutdown,
                worker: Some(worker),
                stats,
            })
        }

        pub fn targets(&self) -> &[SocketAddr] {
            &self.targets
        }

        pub fn queue_num(&self) -> u16 {
            self.queue_num
        }

        pub fn stats(&self) -> Arc<TcpEvasionStats> {
            Arc::clone(&self.stats)
        }

        pub fn stop(&mut self) {
            self.shutdown.store(true, Ordering::Release);
            // Remove firewall rules first so no new packets enter the queue.
            if let Some(fw) = self.firewall.take() {
                fw.remove();
            }
            if let Some(handle) = self.worker.take() {
                let _ = handle.join();
            }
        }
    }

    impl Drop for TcpEvasionGuard {
        fn drop(&mut self) {
            self.stop();
        }
    }

    fn nfqueue_worker_loop(
        nfq_fd: OwnedFd,
        injector: RawPacketInjector,
        config: TcpEvasionConfig,
        shutdown: Arc<AtomicBool>,
        stats: Arc<TcpEvasionStats>,
    ) {
        let mut buf = vec![0u8; 65536 + 4096];
        let mut seq: u32 = 10;
        let expected_packet_type = nlmsg_type(NFNL_SUBSYS_QUEUE, NFQNL_MSG_PACKET);

        while !shutdown.load(Ordering::Acquire) {
            let mut pfd = libc::pollfd {
                fd: nfq_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&raw mut pfd, 1, 100) };
            if ready <= 0 {
                continue;
            }
            let n =
                unsafe { libc::recv(nfq_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n <= 0 {
                continue;
            }
            for (msg_type, body) in iter_nlmsgs(&buf[..n as usize]) {
                if msg_type != expected_packet_type {
                    continue;
                }
                let Some(pkt) = parse_nfq_packet_body(body) else {
                    continue;
                };
                stats.packets_inspected.fetch_add(1, Ordering::Relaxed);
                // Defensive loop guard even if firewall mark rule was bypassed.
                if pkt.mark == RAW_SOCKET_MARK {
                    seq = seq.wrapping_add(1);
                    let verdict = build_nfq_verdict(config.queue_num, seq, pkt.packet_id, true);
                    let _ = send_nlmsg(&nfq_fd, &verdict);
                    continue;
                }

                let accept = match decide_packet_action(pkt.payload, &config) {
                    PacketDecision::Accept => true,
                    PacketDecision::DropRst => {
                        stats.rst_packets_dropped.fetch_add(1, Ordering::Relaxed);
                        GLOBAL_TCP_RSTS_DROPPED.fetch_add(1, Ordering::Relaxed);
                        false
                    }
                    PacketDecision::ReplaceWithRaw {
                        packets,
                        decoy_sent,
                        segmented,
                    } => {
                        let mut all_ok = true;
                        for raw_pkt in &packets {
                            if injector.send_packet(raw_pkt).is_err() {
                                stats.errors.fetch_add(1, Ordering::Relaxed);
                                all_ok = false;
                                break;
                            }
                        }
                        if all_ok {
                            stats.client_hellos_evaded.fetch_add(1, Ordering::Relaxed);
                            GLOBAL_TCP_CLIENT_HELLOS_EVADED.fetch_add(1, Ordering::Relaxed);
                            if decoy_sent {
                                stats.decoy_packets_sent.fetch_add(1, Ordering::Relaxed);
                                GLOBAL_TCP_DECOYS_SENT.fetch_add(1, Ordering::Relaxed);
                            }
                            if segmented {
                                stats.segmented_packets_sent.fetch_add(2, Ordering::Relaxed);
                            }
                            false // drop original unsplit packet
                        } else {
                            // Fail open: accept original packet if raw send failed.
                            true
                        }
                    }
                };
                seq = seq.wrapping_add(1);
                let verdict = build_nfq_verdict(config.queue_num, seq, pkt.packet_id, accept);
                if send_nlmsg(&nfq_fd, &verdict).is_err() {
                    stats.errors.fetch_add(1, Ordering::Relaxed);
                }
            }
        }

        // Best-effort unbind before closing socket.
        seq = seq.wrapping_add(1);
        let _ = send_nlmsg(&nfq_fd, &build_nfq_config_cmd(config.queue_num, seq, false));
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::*;

    pub fn cleanup_stale_rules() {}

    pub struct TcpEvasionGuard {
        targets: Vec<SocketAddr>,
        queue_num: u16,
        stats: Arc<TcpEvasionStats>,
    }

    impl TcpEvasionGuard {
        pub fn start(_config: TcpEvasionConfig) -> Result<Self, TcpEvasionError> {
            Err(TcpEvasionError::UnsupportedPlatform)
        }

        pub fn targets(&self) -> &[SocketAddr] {
            &self.targets
        }

        pub fn queue_num(&self) -> u16 {
            self.queue_num
        }

        pub fn stats(&self) -> Arc<TcpEvasionStats> {
            Arc::clone(&self.stats)
        }

        pub fn stop(&mut self) {}
    }
}

pub use platform::{cleanup_stale_rules, TcpEvasionGuard};

impl fmt::Debug for TcpEvasionGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpEvasionGuard")
            .field("queue_num", &self.queue_num())
            .field("targets", &self.targets())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a minimal valid TLS 1.2/1.3 ClientHello record containing the
    /// requested SNI hostname.
    fn sample_tls_client_hello(sni: &str) -> Vec<u8> {
        let name = sni.as_bytes();
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + name.len()) as u16;
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes()); // ext type: server_name
        sni_ext.extend_from_slice(&(2 + list_len).to_be_bytes());
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(name);

        let mut hs_body = Vec::new();
        hs_body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
        hs_body.extend_from_slice(&[0x11; 32]); // random
        hs_body.push(0); // session_id len
        hs_body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        hs_body.extend_from_slice(&[0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        hs_body.push(1); // compression methods len
        hs_body.push(0); // null compression
        hs_body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        hs_body.extend_from_slice(&sni_ext);

        let mut hs = Vec::new();
        hs.push(TLS_HANDSHAKE_CLIENT_HELLO);
        let len = hs_body.len() as u32;
        hs.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8]);
        hs.extend_from_slice(&hs_body);

        let mut rec = Vec::new();
        rec.push(TLS_CONTENT_TYPE_HANDSHAKE);
        rec.extend_from_slice(&[0x03, 0x01]); // record version TLS 1.0
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    fn build_ipv4_tcp_packet(
        src: Ipv4Addr,
        src_port: u16,
        dst: Ipv4Addr,
        dst_port: u16,
        seq: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_len = (20 + 20 + payload.len()) as u16;
        let mut pkt = vec![0u8; total_len as usize];
        // IPv4 header
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes()); // ID
        pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
        pkt[8] = 64; // TTL
        pkt[9] = IPPROTO_TCP;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        // TCP header
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[28..32].copy_from_slice(&1u32.to_be_bytes());
        pkt[32] = 0x50; // data offset = 20 bytes
        pkt[33] = flags;
        pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
        pkt[40..].copy_from_slice(payload);

        let view = parse_ip_tcp(&pkt).unwrap();
        recompute_checksums(&mut pkt, &view);
        pkt
    }

    fn build_ipv6_tcp_packet(
        src: Ipv6Addr,
        src_port: u16,
        dst: Ipv6Addr,
        dst_port: u16,
        seq: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let payload_len = (20 + payload.len()) as u16;
        let mut pkt = vec![0u8; 40 + payload_len as usize];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&payload_len.to_be_bytes());
        pkt[6] = IPPROTO_TCP;
        pkt[7] = 64; // Hop Limit
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
        pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
        pkt[44..48].copy_from_slice(&seq.to_be_bytes());
        pkt[48..52].copy_from_slice(&1u32.to_be_bytes());
        pkt[52] = 0x50;
        pkt[53] = flags;
        pkt[54..56].copy_from_slice(&65535u16.to_be_bytes());
        pkt[60..].copy_from_slice(payload);

        let view = parse_ip_tcp(&pkt).unwrap();
        recompute_checksums(&mut pkt, &view);
        pkt
    }

    #[test]
    fn ipv4_bad_checksum_decoy_rewrites_sni_and_corrupts_only_tcp_checksum() {
        let ch = sample_tls_client_hello("porta-hk.i-csu.org");
        let src = Ipv4Addr::new(10, 0, 0, 2);
        let dst = Ipv4Addr::new(203, 0, 113, 10);
        let pkt = build_ipv4_tcp_packet(src, 51234, dst, 443, 1000, 0x18, &ch);

        let decoy = build_bad_checksum_decoy(&pkt, Some(16)).unwrap();
        assert_eq!(decoy.len(), pkt.len());
        assert_eq!(decoy[8], 16, "decoy TTL override applied");

        // IPv4 header checksum MUST remain valid so routers forward it.
        assert_eq!(
            u16::from_be_bytes([decoy[10], decoy[11]]),
            ipv4_header_checksum(&decoy[..20])
        );

        // TCP checksum MUST be corrupted so target host TCP stack drops it.
        let expected_valid_tcp = tcp_checksum_v4(src, dst, &decoy[20..]);
        let actual_tcp = u16::from_be_bytes([decoy[36], decoy[37]]);
        assert_ne!(actual_tcp, expected_valid_tcp);

        // Decoy SNI must differ from real SNI and have exact same length.
        let sni_range = find_payload_sni_range(&decoy[40..]).unwrap();
        let decoy_sni =
            std::str::from_utf8(&decoy[40 + sni_range.start..40 + sni_range.end]).unwrap();
        assert_eq!(decoy_sni.len(), "porta-hk.i-csu.org".len());
        assert_ne!(decoy_sni, "porta-hk.i-csu.org");
        assert!(decoy_sni.ends_with(".example.com"));
    }

    #[test]
    fn ipv4_mid_sni_segmentation_reassembles_identically_with_valid_checksums() {
        let ch = sample_tls_client_hello("porta-sg.i-csu.org");
        let src = Ipv4Addr::new(10, 0, 0, 2);
        let dst = Ipv4Addr::new(203, 0, 113, 20);
        let pkt = build_ipv4_tcp_packet(src, 52000, dst, 443, 0xffff_fff0, 0x18, &ch);

        let split_at = client_hello_sni_split_offset(&ch).unwrap();
        let sni_range = find_payload_sni_range(&ch).unwrap();
        assert!(split_at > sni_range.start && split_at < sni_range.end);

        let (seg1, seg2) = build_segmented_tcp_packets(&pkt, split_at).unwrap();
        let v1 = parse_ip_tcp(&seg1).unwrap();
        let v2 = parse_ip_tcp(&seg2).unwrap();

        // Neither segment contains the full SNI hostname on its own.
        assert!(!seg1[v1.payload_offset()..]
            .windows(b"porta-sg.i-csu.org".len())
            .any(|w| w == b"porta-sg.i-csu.org"));
        assert!(!seg2[v2.payload_offset()..]
            .windows(b"porta-sg.i-csu.org".len())
            .any(|w| w == b"porta-sg.i-csu.org"));

        // Concatenated payloads match the original ClientHello byte-for-byte.
        let mut reassembled = Vec::new();
        reassembled.extend_from_slice(&seg1[v1.payload_offset()..v1.total_len]);
        reassembled.extend_from_slice(&seg2[v2.payload_offset()..v2.total_len]);
        assert_eq!(reassembled, ch);

        // Sequence numbers wrap cleanly and PSH is only on segment 2.
        assert_eq!(v1.seq, 0xffff_fff0);
        assert_eq!(v2.seq, 0xffff_fff0u32.wrapping_add(split_at as u32));
        assert_eq!(v1.flags & TCP_FLAG_PSH, 0);
        assert_ne!(v2.flags & TCP_FLAG_PSH, 0);

        // Both segments have valid IPv4 & TCP checksums.
        assert_eq!(
            u16::from_be_bytes([seg1[10], seg1[11]]),
            ipv4_header_checksum(&seg1[..20])
        );
        assert_eq!(
            u16::from_be_bytes([seg2[10], seg2[11]]),
            ipv4_header_checksum(&seg2[..20])
        );
        assert_eq!(
            u16::from_be_bytes([seg1[36], seg1[37]]),
            tcp_checksum_v4(src, dst, &seg1[20..])
        );
        assert_eq!(
            u16::from_be_bytes([seg2[36], seg2[37]]),
            tcp_checksum_v4(src, dst, &seg2[20..])
        );
    }

    #[test]
    fn ipv6_client_hello_decision_emits_decoy_and_two_valid_segments() {
        let ch = sample_tls_client_hello("porta-jp.i-csu.org");
        let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let dst: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let target = SocketAddr::new(IpAddr::V6(dst), 443);
        let config = TcpEvasionConfig::new(DEFAULT_QUEUE_NUM, vec![target]);

        let pkt = build_ipv6_tcp_packet(src, 44444, dst, 443, 500, 0x18, &ch);
        let decision = decide_packet_action(&pkt, &config);
        match decision {
            PacketDecision::ReplaceWithRaw {
                packets,
                decoy_sent,
                segmented,
            } => {
                assert!(decoy_sent);
                assert!(segmented);
                assert_eq!(packets.len(), 3);
                // Decoy has bad TCP checksum.
                let decoy = &packets[0];
                assert_ne!(
                    u16::from_be_bytes([decoy[56], decoy[57]]),
                    tcp_checksum_v6(src, dst, &decoy[40..])
                );
                // Seg1 & Seg2 have valid TCP checksums and reassemble identically.
                let (seg1, seg2) = (&packets[1], &packets[2]);
                assert_eq!(
                    u16::from_be_bytes([seg1[56], seg1[57]]),
                    tcp_checksum_v6(src, dst, &seg1[40..])
                );
                assert_eq!(
                    u16::from_be_bytes([seg2[56], seg2[57]]),
                    tcp_checksum_v6(src, dst, &seg2[40..])
                );
                let mut joined = Vec::new();
                joined.extend_from_slice(&seg1[60..]);
                joined.extend_from_slice(&seg2[60..]);
                assert_eq!(joined, ch);
            }
            other => panic!("expected ReplaceWithRaw, got {other:?}"),
        }
    }

    #[test]
    fn inbound_rst_from_target_is_dropped_while_unrelated_and_fin_pass() {
        let gw = Ipv4Addr::new(203, 0, 113, 30);
        let client = Ipv4Addr::new(10, 0, 0, 2);
        let other = Ipv4Addr::new(198, 51, 100, 99);
        let config = TcpEvasionConfig::new(
            DEFAULT_QUEUE_NUM,
            vec![SocketAddr::new(IpAddr::V4(gw), 443)],
        );

        let forged_rst = build_ipv4_tcp_packet(gw, 443, client, 50000, 1, TCP_FLAG_RST, &[]);
        assert_eq!(
            decide_packet_action(&forged_rst, &config),
            PacketDecision::DropRst
        );

        let normal_fin = build_ipv4_tcp_packet(gw, 443, client, 50000, 1, TCP_FLAG_FIN | 0x10, &[]);
        assert_eq!(
            decide_packet_action(&normal_fin, &config),
            PacketDecision::Accept
        );

        let unrelated_rst = build_ipv4_tcp_packet(other, 443, client, 50000, 1, TCP_FLAG_RST, &[]);
        assert_eq!(
            decide_packet_action(&unrelated_rst, &config),
            PacketDecision::Accept
        );
    }

    #[test]
    fn netlink_nfqueue_codec_round_trips_packet_and_verdict() {
        // Construct a synthetic NFQNL_MSG_PACKET Netlink frame.
        let mut attrs = Vec::new();
        let mut pkt_hdr = [0u8; 7];
        pkt_hdr[0..4].copy_from_slice(&42u32.to_be_bytes());
        pkt_hdr[4..6].copy_from_slice(&0x0800u16.to_be_bytes());
        pkt_hdr[6] = 3; // NF_INET_LOCAL_OUT
        push_nla(&mut attrs, NFQA_PACKET_HDR, &pkt_hdr);
        push_nla(&mut attrs, NFQA_MARK, &0x1234u32.to_be_bytes());
        push_nla(&mut attrs, NFQA_PAYLOAD, b"hello-ip-packet");

        let msg = build_nfq_message(
            nlmsg_type(NFNL_SUBSYS_QUEUE, NFQNL_MSG_PACKET),
            0,
            7,
            DEFAULT_QUEUE_NUM,
            &attrs,
        );
        let parsed_msgs: Vec<_> = iter_nlmsgs(&msg).collect();
        assert_eq!(parsed_msgs.len(), 1);
        assert_eq!(
            parsed_msgs[0].0,
            nlmsg_type(NFNL_SUBSYS_QUEUE, NFQNL_MSG_PACKET)
        );
        let pkt = parse_nfq_packet_body(parsed_msgs[0].1).unwrap();
        assert_eq!(pkt.packet_id, 42);
        assert_eq!(pkt.hw_protocol, 0x0800);
        assert_eq!(pkt.hook, 3);
        assert_eq!(pkt.mark, 0x1234);
        assert_eq!(pkt.payload, b"hello-ip-packet");

        // Verify verdict message framing.
        let verdict = build_nfq_verdict(DEFAULT_QUEUE_NUM, 8, 42, false);
        let parsed_verdict: Vec<_> = iter_nlmsgs(&verdict).collect();
        assert_eq!(parsed_verdict.len(), 1);
        assert_eq!(
            parsed_verdict[0].0,
            nlmsg_type(NFNL_SUBSYS_QUEUE, NFQNL_MSG_VERDICT)
        );

        // Verify config bind/unbind, copy-params, and NLMSG_ERROR decoding.
        let bind_msg = build_nfq_config_cmd(DEFAULT_QUEUE_NUM, 1, true);
        let unbind_msg = build_nfq_config_cmd(DEFAULT_QUEUE_NUM, 2, false);
        let params_msg = build_nfq_config_params(DEFAULT_QUEUE_NUM, 3, 0xffff);
        for cfg_msg in [&bind_msg, &unbind_msg, &params_msg] {
            let frames: Vec<_> = iter_nlmsgs(cfg_msg).collect();
            assert_eq!(frames.len(), 1);
            assert_eq!(frames[0].0, nlmsg_type(NFNL_SUBSYS_QUEUE, NFQNL_MSG_CONFIG));
        }

        let mut err_frame = Vec::with_capacity(NLMSG_HDRLEN + 4);
        err_frame.extend_from_slice(&((NLMSG_HDRLEN + 4) as u32).to_ne_bytes());
        err_frame.extend_from_slice(&NLMSG_ERROR.to_ne_bytes());
        err_frame.extend_from_slice(&0u16.to_ne_bytes());
        err_frame.extend_from_slice(&1u32.to_ne_bytes());
        err_frame.extend_from_slice(&0u32.to_ne_bytes());
        err_frame.extend_from_slice(&(-1i32).to_ne_bytes());
        let parsed_err: Vec<_> = iter_nlmsgs(&err_frame).collect();
        assert_eq!(parsed_err.len(), 1);
        assert_eq!(parsed_err[0].0, NLMSG_ERROR);
        assert_eq!(parse_nlmsg_error(parsed_err[0].1), Some(-1));
    }

    #[test]
    fn nft_rule_script_scopes_targets_mark_exemption_and_bypass() {
        let cfg = TcpEvasionConfig::new(
            17910,
            vec![
                "203.0.113.10:443".parse().unwrap(),
                "[2001:db8::5]:8443".parse().unwrap(),
            ],
        );
        let script = build_nft_rules(&cfg);
        assert!(script.contains("table inet porta_tcp_evasion"));
        assert!(script.contains("meta mark 0x50727445 accept"));
        assert!(script.contains("ip daddr 203.0.113.10 tcp dport 443 queue num 17910 bypass"));
        assert!(script.contains("ip6 daddr 2001:db8::5 tcp dport 8443 queue num 17910 bypass"));
        assert!(script.contains(
            "ip saddr 203.0.113.10 tcp sport 443 tcp flags & rst == rst queue num 17910 bypass"
        ));
        assert!(script.contains(
            "ip6 saddr 2001:db8::5 tcp sport 8443 tcp flags & rst == rst queue num 17910 bypass"
        ));
    }

    #[test]
    fn syn_with_client_hello_payload_is_not_segmented_into_duplicate_syns() {
        let dst: SocketAddr = "203.0.113.10:443".parse().unwrap();
        let cfg = TcpEvasionConfig::new(DEFAULT_QUEUE_NUM, vec![dst]);
        let ch = sample_tls_client_hello("porta-edge.example.com");
        let mut syn_pkt = build_ipv4_tcp_packet(
            Ipv4Addr::new(192, 0, 2, 5),
            50000,
            Ipv4Addr::new(203, 0, 113, 10),
            443,
            1000,
            TCP_FLAG_SYN,
            &ch,
        );
        let view = parse_ip_tcp(&syn_pkt).unwrap();
        recompute_checksums(&mut syn_pkt, &view);
        assert_eq!(decide_packet_action(&syn_pkt, &cfg), PacketDecision::Accept);
    }
}
