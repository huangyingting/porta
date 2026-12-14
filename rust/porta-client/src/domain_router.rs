//! Dynamic wildcard & DNS-aware domain split-routing engine.
//!
//! Supplements pre-connect `excludeDomains` resolution by matching both apex
//! domains and arbitrary subdomains (`*.corp.example.com` / `corp.example.com`)
//! against live tunnel UDP/53 DNS responses (`A` and `AAAA` answers), returning
//! newly discovered routable unicast `/32` and `/128` host bypass routes with
//! bounded TTL-aware caching.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

const MIN_DYNAMIC_TTL_SECS: u32 = 60;
const MAX_DYNAMIC_TTL_SECS: u32 = 3600;
const MAX_DYNAMIC_HOST_ROUTES: usize = 128;
const MAX_DNS_COMPRESSION_JUMPS: usize = 16;

/// Compiled suffix/exact domain matcher for `excludeDomains`.
///
/// Every normalized rule `example.com` (whether originally entered as
/// `example.com` or `*.example.com`) matches both `example.com` and any
/// subdomain `sub.example.com` at a strict DNS label boundary.
#[derive(Clone, Debug, Default)]
pub struct DomainRuleMatcher {
    rules: Vec<String>,
}

impl DomainRuleMatcher {
    pub fn from_domains<I, S>(domains: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut rules = Vec::new();
        for raw in domains {
            if let Some(norm) = porta_wire::profile::normalize_exclude_domain(raw.as_ref()) {
                if !rules.contains(&norm) {
                    rules.push(norm);
                }
            }
        }
        Self { rules }
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn matches(&self, hostname: &str) -> bool {
        if self.rules.is_empty() {
            return false;
        }
        let clean = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return false;
        }
        self.rules.iter().any(|rule| {
            clean == *rule
                || (clean.len() > rule.len()
                    && clean.ends_with(rule.as_str())
                    && clean.as_bytes()[clean.len() - rule.len() - 1] == b'.')
        })
    }
}

/// Bounded TTL-aware cache of dynamically discovered bypass host routes.
#[derive(Clone, Debug, Default)]
pub struct DynamicDomainCache {
    entries: HashMap<IpAddr, Instant>,
}

impl DynamicDomainCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records newly resolved `(ip, ttl_secs)` pairs, skipping any IP in
    /// `protected_ips` (such as the active gateway endpoint or tunnel DNS
    /// server) and non-routable addresses. Returns ONLY newly added prefixes
    /// that require route/firewall installation.
    pub fn record(
        &mut self,
        resolved: &[(IpAddr, u32)],
        protected_ips: &[IpAddr],
        now: Instant,
    ) -> Vec<IpNet> {
        self.prune_expired(now);
        let mut added = Vec::new();
        for &(ip, ttl_secs) in resolved {
            if !is_routable_bypass_ip(ip) || protected_ips.contains(&ip) {
                continue;
            }
            let clamped = ttl_secs.clamp(MIN_DYNAMIC_TTL_SECS, MAX_DYNAMIC_TTL_SECS);
            let expires_at = now + Duration::from_secs(u64::from(clamped));
            if let Some(existing) = self.entries.get_mut(&ip) {
                if expires_at > *existing {
                    *existing = expires_at;
                }
                continue;
            }
            if self.entries.len() >= MAX_DYNAMIC_HOST_ROUTES {
                continue;
            }
            self.entries.insert(ip, expires_at);
            added.push(host_prefix(ip));
        }
        added
    }

    pub fn active_prefixes(&mut self, now: Instant) -> Vec<IpNet> {
        self.prune_expired(now);
        self.entries.keys().copied().map(host_prefix).collect()
    }

    pub fn prune_expired(&mut self, now: Instant) {
        self.entries.retain(|_, expires_at| *expires_at > now);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn host_prefix(ip: IpAddr) -> IpNet {
    match ip {
        IpAddr::V4(v4) => IpNet::V4(Ipv4Net::new(v4, 32).expect("valid /32")),
        IpAddr::V6(v6) => IpNet::V6(Ipv6Net::new(v6, 128).expect("valid /128")),
    }
}

/// Returns `true` only for global/unicast routable IPs safe to bypass outside a
/// full tunnel (never loopback, unspecified, link-local, multicast, broadcast,
/// or IPv4-mapped non-routable aliases).
pub fn is_routable_bypass_ip(ip: IpAddr) -> bool {
    let canonical = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        other => other,
    };
    match canonical {
        IpAddr::V4(v4) => {
            !v4.is_loopback()
                && !v4.is_unspecified()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_unicast_link_local()
                && !v6.is_multicast()
        }
    }
}

/// Inspects an incoming IPv4/IPv6 packet from the tunnel; if it is a UDP/53
/// DNS `NOERROR` response **sourced from `trusted_dns`** whose queried name
/// matches `matcher`, extracts all routable `A` and `AAAA` answer IPs bound to
/// the matched question / CNAME chain along with their TTLs.
pub fn extract_dns_bypass_ips(
    ip_packet: &[u8],
    trusted_dns: IpAddr,
    matcher: &DomainRuleMatcher,
) -> Option<(String, Vec<(IpAddr, u32)>)> {
    if matcher.is_empty() || ip_packet.len() < 28 {
        return None;
    }
    let version = ip_packet[0] >> 4;
    let (src_ip, udp) = match version {
        4 => {
            let ihl = usize::from(ip_packet[0] & 0x0f) * 4;
            if ihl < 20 || ip_packet.len() < ihl + 8 {
                return None;
            }
            // Ignore fragmented IPv4 packets (MF flag or non-zero fragment offset).
            let frag = u16::from_be_bytes([ip_packet[6], ip_packet[7]]);
            if (frag & 0x3fff) != 0 {
                return None;
            }
            if ip_packet[9] != 17 {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(
                ip_packet[12],
                ip_packet[13],
                ip_packet[14],
                ip_packet[15],
            ));
            (src, &ip_packet[ihl..])
        }
        6 => {
            if ip_packet.len() < 48 || ip_packet[6] != 17 {
                return None;
            }
            let mut octets = [0_u8; 16];
            octets.copy_from_slice(&ip_packet[8..24]);
            (IpAddr::V6(Ipv6Addr::from(octets)), &ip_packet[40..])
        }
        _ => return None,
    };
    if src_ip != trusted_dns {
        return None;
    }
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    if src_port != 53 {
        return None;
    }
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < 20 || udp_len > udp.len() {
        return None;
    }
    parse_dns_response(&udp[8..udp_len], matcher)
}

fn parse_dns_response(
    dns: &[u8],
    matcher: &DomainRuleMatcher,
) -> Option<(String, Vec<(IpAddr, u32)>)> {
    if dns.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([dns[2], dns[3]]);
    let is_response = (flags & 0x8000) != 0;
    let rcode = flags & 0x000f;
    if !is_response || rcode != 0 {
        return None;
    }
    let qdcount = usize::from(u16::from_be_bytes([dns[4], dns[5]]));
    let ancount = usize::from(u16::from_be_bytes([dns[6], dns[7]]));
    if qdcount == 0 || ancount == 0 || qdcount > 16 || ancount > 128 {
        return None;
    }

    let mut offset = 12;
    let mut matched_domain: Option<String> = None;
    for _ in 0..qdcount {
        let (name, next) = read_dns_name(dns, offset)?;
        if next + 4 > dns.len() {
            return None;
        }
        if matched_domain.is_none() && matcher.matches(&name) {
            matched_domain = Some(name);
        }
        offset = next + 4;
    }
    let domain = matched_domain?;
    let mut allowed_owners = HashSet::new();
    allowed_owners.insert(domain.clone());

    let mut results = Vec::new();
    for _ in 0..ancount {
        let (owner, next) = read_dns_name(dns, offset)?;
        if next + 10 > dns.len() {
            break;
        }
        let rtype = u16::from_be_bytes([dns[next], dns[next + 1]]);
        let rclass = u16::from_be_bytes([dns[next + 2], dns[next + 3]]);
        let ttl = u32::from_be_bytes([dns[next + 4], dns[next + 5], dns[next + 6], dns[next + 7]]);
        let rdlength = usize::from(u16::from_be_bytes([dns[next + 8], dns[next + 9]]));
        let rdata_start = next + 10;
        let rdata_end = rdata_start.checked_add(rdlength)?;
        if rdata_end > dns.len() {
            break;
        }
        let owner_authorized = allowed_owners.contains(&owner) || matcher.matches(&owner);
        if rclass == 1 && owner_authorized {
            if rtype == 5 {
                // Follow CNAME chain so A/AAAA records for the canonical alias are bound to `domain`.
                if let Some((cname_target, _)) = read_dns_name(dns, rdata_start) {
                    if !cname_target.is_empty() {
                        allowed_owners.insert(cname_target);
                    }
                }
            } else if rtype == 1 && rdlength == 4 {
                let ip = IpAddr::V4(Ipv4Addr::new(
                    dns[rdata_start],
                    dns[rdata_start + 1],
                    dns[rdata_start + 2],
                    dns[rdata_start + 3],
                ));
                if is_routable_bypass_ip(ip) {
                    results.push((ip, ttl));
                }
            } else if rtype == 28 && rdlength == 16 {
                let mut octets = [0_u8; 16];
                octets.copy_from_slice(&dns[rdata_start..rdata_end]);
                let ip = IpAddr::V6(Ipv6Addr::from(octets));
                if is_routable_bypass_ip(ip) {
                    results.push((ip, ttl));
                }
            }
        }
        offset = rdata_end;
    }
    if results.is_empty() {
        None
    } else {
        Some((domain, results))
    }
}

fn read_dns_name(msg: &[u8], start: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut pos = start;
    let mut jumped = false;
    let mut after_jump = start;
    let mut jumps = 0;

    loop {
        if pos >= msg.len() {
            return None;
        }
        let len = msg[pos];
        if len == 0 {
            let next = if jumped { after_jump } else { pos + 1 };
            return Some((name, next));
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= msg.len() {
                return None;
            }
            jumps += 1;
            if jumps > MAX_DNS_COMPRESSION_JUMPS {
                return None;
            }
            let ptr = usize::from(u16::from_be_bytes([len & 0x3f, msg[pos + 1]]));
            if ptr >= msg.len() {
                return None;
            }
            if !jumped {
                after_jump = pos + 2;
                jumped = true;
            }
            pos = ptr;
            continue;
        }
        if (len & 0xc0) != 0 {
            return None;
        }
        let label_len = usize::from(len);
        let label_start = pos + 1;
        let label_end = label_start.checked_add(label_len)?;
        if label_end > msg.len() || name.len() + label_len + 1 > 255 {
            return None;
        }
        let label = std::str::from_utf8(&msg[label_start..label_end]).ok()?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&label.to_ascii_lowercase());
        pos = label_end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ipv4_udp_dns_response(qname: &str, answers: &[IpAddr], ttl: u32) -> Vec<u8> {
        let mut dns = Vec::new();
        dns.extend_from_slice(&[0x12, 0x34]); // ID
        dns.extend_from_slice(&[0x81, 0x80]); // QR=1, NOERROR
        dns.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT
        dns.extend_from_slice(&(answers.len() as u16).to_be_bytes()); // ANCOUNT
        dns.extend_from_slice(&[0, 0, 0, 0]); // NSCOUNT, ARCOUNT
        let qname_offset = dns.len();
        for label in qname.split('.') {
            dns.push(label.len() as u8);
            dns.extend_from_slice(label.as_bytes());
        }
        dns.push(0);
        dns.extend_from_slice(&1_u16.to_be_bytes()); // QTYPE=A
        dns.extend_from_slice(&1_u16.to_be_bytes()); // QCLASS=IN

        for ip in answers {
            // Compressed pointer back to qname_offset
            let ptr = 0xc000_u16 | (qname_offset as u16);
            dns.extend_from_slice(&ptr.to_be_bytes());
            match ip {
                IpAddr::V4(v4) => {
                    dns.extend_from_slice(&1_u16.to_be_bytes());
                    dns.extend_from_slice(&1_u16.to_be_bytes());
                    dns.extend_from_slice(&ttl.to_be_bytes());
                    dns.extend_from_slice(&4_u16.to_be_bytes());
                    dns.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    dns.extend_from_slice(&28_u16.to_be_bytes());
                    dns.extend_from_slice(&1_u16.to_be_bytes());
                    dns.extend_from_slice(&ttl.to_be_bytes());
                    dns.extend_from_slice(&16_u16.to_be_bytes());
                    dns.extend_from_slice(&v6.octets());
                }
            }
        }

        let udp_len = (8 + dns.len()) as u16;
        let total_len = (20 + usize::from(udp_len)) as u16;
        let mut pkt = Vec::with_capacity(usize::from(total_len));
        pkt.extend_from_slice(&[
            0x45,
            0x00,
            (total_len >> 8) as u8,
            total_len as u8,
            0,
            0,
            0x40,
            0,
            64,
            17,
            0,
            0,
            1,
            1,
            1,
            1,
            10,
            66,
            0,
            2,
        ]);
        pkt.extend_from_slice(&53_u16.to_be_bytes());
        pkt.extend_from_slice(&54321_u16.to_be_bytes());
        pkt.extend_from_slice(&udp_len.to_be_bytes());
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(&dns);
        pkt
    }

    #[test]
    fn wildcard_and_suffix_matching_respects_label_boundaries() {
        let matcher = DomainRuleMatcher::from_domains(["*.Corp.Example.com", "bank.cn"]);
        assert!(matcher.matches("corp.example.com"));
        assert!(matcher.matches("api.corp.example.com"));
        assert!(matcher.matches("a.b.corp.example.com."));
        assert!(matcher.matches("m.bank.cn"));
        assert!(!matcher.matches("evilcorp.example.com"));
        assert!(!matcher.matches("example.com"));
    }

    #[test]
    fn snoops_a_and_aaaa_records_and_skips_protected_or_non_routable_ips() {
        let matcher = DomainRuleMatcher::from_domains(["*.corp.example.com"]);
        let trusted_dns: IpAddr = "1.1.1.1".parse().unwrap();
        let untrusted_src: IpAddr = "198.51.100.200".parse().unwrap();
        let pkt = build_ipv4_udp_dns_response(
            "api.corp.example.com",
            &[
                "198.51.100.42".parse().unwrap(),
                "127.0.0.1".parse().unwrap(),
                "2001:db8::42".parse().unwrap(),
                "fe80::1".parse().unwrap(),
            ],
            120,
        );
        // Forged UDP/53 packets not from the trusted tunnel DNS IP must be ignored.
        assert!(extract_dns_bypass_ips(&pkt, untrusted_src, &matcher).is_none());

        let (domain, ips) = extract_dns_bypass_ips(&pkt, trusted_dns, &matcher).expect("matched");
        assert_eq!(domain, "api.corp.example.com");
        assert_eq!(
            ips,
            vec![
                ("198.51.100.42".parse().unwrap(), 120),
                ("2001:db8::42".parse().unwrap(), 120),
            ]
        );

        let unrelated = build_ipv4_udp_dns_response(
            "other.example.org",
            &["198.51.100.99".parse().unwrap()],
            120,
        );
        assert!(extract_dns_bypass_ips(&unrelated, trusted_dns, &matcher).is_none());

        let mut cache = DynamicDomainCache::new();
        let now = Instant::now();
        let protected = vec!["198.51.100.42".parse().unwrap()];
        let added = cache.record(&ips, &protected, now);
        assert_eq!(added, vec!["2001:db8::42/128".parse::<IpNet>().unwrap()]);
        assert!(cache.record(&ips, &protected, now).is_empty());
        assert_eq!(
            cache.active_prefixes(now + Duration::from_secs(121)).len(),
            0
        );
    }

    #[test]
    fn malformed_compression_loop_never_panics() {
        let matcher = DomainRuleMatcher::from_domains(["example.com"]);
        let trusted_dns: IpAddr = "1.1.1.1".parse().unwrap();
        let mut pkt =
            build_ipv4_udp_dns_response("a.example.com", &["1.1.1.1".parse().unwrap()], 60);
        // Corrupt the QNAME into a self-referential compression pointer at DNS offset 12.
        pkt[28 + 12] = 0xc0;
        pkt[28 + 13] = 0x0c;
        assert!(extract_dns_bypass_ips(&pkt, trusted_dns, &matcher).is_none());
    }
}
