//! Full-tunnel route exclusions, CIDR subtraction, and curated Mainland China
//! domestic prefix sets for split-by-exclusion routing (`--exclude-route`,
//! `--bypass-china`).

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

/// HTTP response header advertising prefixes excluded from a full tunnel.
pub const HEADER_EXCLUDE_ROUTES: &str = "x-porta-exclude-routes";

/// Maximum number of excluded CIDR prefixes accepted in headers or CLI config.
pub const MAX_EXCLUDE_ROUTES: usize = 512;

/// Aggregated APNIC Mainland China (`CN`) domestic ISP and ICP supernets
/// (China Telecom, China Unicom, China Mobile, CERNET, Alibaba Cloud CN,
/// Tencent/DNSPod CN, Baidu). Excludes Hong Kong, Macao, Taiwan, global Anycast
/// resolvers (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `9.9.9.9`), RFC 1918, and CGNAT.
const CHINA_DOMESTIC_CIDR_STRS: &[&str] = &[
    // 1.x APNIC CN (Chinanet, Unicom, Tencent Cloud CN)
    "1.0.1.0/24",
    "1.0.2.0/23",
    "1.0.8.0/21",
    "1.0.32.0/19",
    "1.2.0.0/22",
    "1.4.4.0/22",
    "1.4.8.0/21",
    "1.4.32.0/19",
    "1.4.64.0/18",
    "1.8.0.0/16",
    "1.12.0.0/14",
    "1.24.0.0/13",
    "1.48.0.0/14",
    "1.56.0.0/13",
    "1.68.0.0/14",
    "1.80.0.0/13",
    "1.92.0.0/14",
    "1.116.0.0/14",
    "1.180.0.0/14",
    "1.188.0.0/14",
    "1.192.0.0/13",
    "1.202.0.0/15",
    "1.204.0.0/14",
    // 14.x / 27.x / 36.x / 39.x / 42.x / 49.x Chinanet, Unicom, CMNET, Alibaba CN
    "14.16.0.0/12",
    "14.104.0.0/13",
    "14.112.0.0/12",
    "14.144.0.0/12",
    "14.196.0.0/14",
    "14.204.0.0/14",
    "14.208.0.0/12",
    "27.8.0.0/13",
    "27.16.0.0/12",
    "27.36.0.0/14",
    "27.40.0.0/13",
    "27.148.0.0/14",
    "27.152.0.0/13",
    "27.184.0.0/13",
    "27.192.0.0/11",
    "36.0.0.0/10",
    "36.96.0.0/11",
    "36.128.0.0/10",
    "36.248.0.0/14",
    "39.64.0.0/10",
    "39.128.0.0/10",
    "42.48.0.0/12",
    "42.80.0.0/12",
    "42.120.0.0/14",
    "42.176.0.0/13",
    "42.184.0.0/14",
    "42.192.0.0/14",
    "42.224.0.0/12",
    "42.240.0.0/13",
    "49.64.0.0/11",
    "49.220.0.0/14",
    "49.232.0.0/14",
    // 58.x - 61.x Chinanet, Unicom, CERNET
    "58.16.0.0/12",
    "58.32.0.0/11",
    "58.208.0.0/12",
    "58.240.0.0/12",
    "59.32.0.0/11",
    "59.64.0.0/12",
    "59.108.0.0/14",
    "59.172.0.0/14",
    "60.0.0.0/11",
    "60.160.0.0/11",
    "60.208.0.0/12",
    "61.128.0.0/10",
    // 101.x - 125.x Major CN broadband, mobile, and cloud allocations
    "101.64.0.0/11",
    "101.96.0.0/13",
    "101.200.0.0/14",
    "101.224.0.0/12",
    "106.0.0.0/11",
    "106.32.0.0/12",
    "106.80.0.0/12",
    "106.112.0.0/12",
    "110.80.0.0/12",
    "110.176.0.0/12",
    "110.240.0.0/12",
    "111.0.0.0/10",
    "111.128.0.0/11",
    "111.160.0.0/12",
    "111.192.0.0/11",
    "112.0.0.0/10",
    "112.64.0.0/11",
    "112.96.0.0/12",
    "112.224.0.0/11",
    "113.0.0.0/12",
    "113.64.0.0/10",
    "113.128.0.0/12",
    "113.200.0.0/13",
    "113.240.0.0/12",
    "114.80.0.0/12",
    "114.96.0.0/12",
    "114.112.0.0/13",
    "114.216.0.0/13",
    "114.224.0.0/11",
    "115.24.0.0/13",
    "115.48.0.0/12",
    "115.192.0.0/11",
    "115.224.0.0/12",
    "116.16.0.0/12",
    "116.62.0.0/15",
    "116.128.0.0/10",
    "116.208.0.0/11",
    "117.8.0.0/13",
    "117.24.0.0/13",
    "117.60.0.0/14",
    "117.64.0.0/11",
    "117.128.0.0/10",
    "118.72.0.0/13",
    "118.112.0.0/13",
    "118.178.0.0/15",
    "118.180.0.0/14",
    "119.29.29.0/24",
    "119.32.0.0/13",
    "119.96.0.0/13",
    "119.112.0.0/12",
    "119.128.0.0/11",
    "119.176.0.0/12",
    "120.24.0.0/14",
    "120.32.0.0/13",
    "120.40.0.0/14",
    "120.76.0.0/14",
    "120.192.0.0/10",
    "121.8.0.0/13",
    "121.16.0.0/12",
    "121.32.0.0/13",
    "121.40.0.0/14",
    "121.224.0.0/12",
    "122.64.0.0/11",
    "122.96.0.0/13",
    "122.188.0.0/14",
    "122.224.0.0/12",
    "123.56.0.0/14",
    "123.112.0.0/12",
    "123.128.0.0/11",
    "123.160.0.0/11",
    "124.64.0.0/14",
    "124.88.0.0/13",
    "124.112.0.0/13",
    "124.126.0.0/15",
    "124.160.0.0/13",
    "124.220.0.0/14",
    "124.224.0.0/12",
    "125.32.0.0/13",
    "125.64.0.0/11",
    "125.112.0.0/12",
    // 139.x - 223.x CN ISPs, ICPs, and domestic public resolvers
    "139.196.0.0/14",
    "139.224.0.0/14",
    "140.206.0.0/15",
    "171.8.0.0/13",
    "171.34.0.0/15",
    "171.36.0.0/14",
    "171.40.0.0/13",
    "171.80.0.0/12",
    "171.104.0.0/13",
    "171.208.0.0/12",
    "175.0.0.0/11",
    "175.42.0.0/15",
    "175.44.0.0/14",
    "175.148.0.0/14",
    "175.152.0.0/13",
    "175.160.0.0/12",
    "180.76.0.0/16",
    "180.96.0.0/11",
    "180.136.0.0/13",
    "180.152.0.0/13",
    "180.160.0.0/12",
    "182.32.0.0/12",
    "182.88.0.0/13",
    "182.96.0.0/11",
    "182.128.0.0/11",
    "182.240.0.0/13",
    "183.0.0.0/10",
    "183.128.0.0/11",
    "183.160.0.0/12",
    "183.184.0.0/13",
    "183.192.0.0/10",
    "202.96.0.0/12",
    "202.112.0.0/13",
    "211.136.0.0/13",
    "218.0.0.0/11",
    "218.56.0.0/13",
    "218.64.0.0/11",
    "218.192.0.0/14",
    "219.128.0.0/12",
    "219.144.0.0/13",
    "220.160.0.0/11",
    "221.0.0.0/12",
    "221.176.0.0/13",
    "221.192.0.0/10",
    "222.32.0.0/11",
    "222.64.0.0/11",
    "222.128.0.0/12",
    "222.168.0.0/13",
    "222.176.0.0/12",
    "222.208.0.0/12",
    "222.240.0.0/13",
    "223.5.5.0/24",
    "223.6.6.0/24",
    "223.64.0.0/11",
    "223.96.0.0/12",
    "223.112.0.0/14",
    // Mainland China IPv6 ISP, cloud, CDN, and academic backbone allocations
    "2001:250::/31",  // CERNET / China Education and Research Network
    "2001:252::/32",  // CERNET2 IPv6 backbone
    "2001:da8::/32",  // CERNET2 / CNGI
    "2400:3200::/32", // Alibaba Cloud CN / AliDNS IPv6
    "2400:da00::/32", // Baidu CN IPv6
    "2400:dd00::/32", // CSTNET / Chinese Academy of Sciences
    "2402:4e00::/32", // Tencent Cloud CN / WeChat / QQ / DNSPod IPv6
    "2403:d400::/32", // JD Cloud CN IPv6
    "2406:d440::/32", // ByteDance / Volcengine CN IPv6
    "2407:c080::/32", // Huawei Cloud CN IPv6
    "2408:8000::/20", // China Unicom IPv6 backbone
    "2409:8000::/20", // China Mobile IPv6 backbone
    "240b:4000::/22", // Dr. Peng / Great Wall Broadband CN IPv6
    "240c::/28",      // BII / CFIEC IPv6
    "240e::/18",      // China Telecom IPv6 backbone
];

/// Curated Mainland China domestic TLD and high-traffic ICP / CDN / video /
/// cloud / payment / social / gaming suffixes whose authoritative DNS returns
/// Mainland China carrier CDN nodes inside [`china_domestic_cidrs`] when
/// queried with a Mainland China EDNS Client Subnet (`--bypass-china`).
const CHINA_DOMESTIC_DOMAIN_SUFFIXES: &[&str] = &[
    "cn",
    "xn--fiqs8s",
    "xn--fiqz9s",
    "126.com",
    "126.net",
    "127.net",
    "163.com",
    "1688.com",
    "360.com",
    "360buyimg.com",
    "alicdn.com",
    "alipay.com",
    "alipayobjects.com",
    "aliyun.com",
    "aliyuncs.com",
    "amap.com",
    "autonavi.com",
    "baidu.com",
    "baidupcs.com",
    "bdimg.com",
    "bdstatic.com",
    "bcebos.com",
    "biliapi.com",
    "biliapi.net",
    "bilibili.com",
    "bilivideo.com",
    "bytedance.com",
    "byteimg.com",
    "bytetos.com",
    "c-ctrip.com",
    "csdn.net",
    "ctrip.com",
    "dbankcdn.com",
    "dianping.com",
    "didiglobal.com",
    "dingtalk.com",
    "douyin.com",
    "douyincdn.com",
    "dpfile.com",
    "ele.me",
    "feishu.cn",
    "gitee.com",
    "gtimg.com",
    "hdslb.com",
    "hicloud.com",
    "huawei.com",
    "iqiyi.com",
    "ixigua.com",
    "jd.com",
    "jdcloud.com",
    "kuaishou.com",
    "kwimgs.com",
    "meituan.com",
    "meituan.net",
    "mi.com",
    "miui.com",
    "myqcloud.com",
    "netease.com",
    "pddpic.com",
    "pinduoduo.com",
    "pstatp.com",
    "qcloud.com",
    "qiyi.com",
    "qq.com",
    "sina.com",
    "snssdk.com",
    "sohu.com",
    "sogou.com",
    "taobao.com",
    "tencent.com",
    "tencent-cloud.net",
    "tmall.com",
    "toutiao.com",
    "vmall.com",
    "wechat.com",
    "weibo.com",
    "weiyun.com",
    "xiaohongshu.com",
    "xiaomi.com",
    "xhscdn.com",
    "ximalaya.com",
    "yangkeduo.com",
    "youku.com",
    "yximgs.com",
    "zhihu.com",
    "zhimg.com",
];

/// Curated Mainland China domestic domain suffixes for split-horizon DNS.
pub fn china_domestic_domains() -> &'static [&'static str] {
    CHINA_DOMESTIC_DOMAIN_SUFFIXES
}

/// Returns `true` when `domain` matches [`china_domestic_domains`] (exact or
/// subdomain match, case-insensitive, ignoring trailing dot).
pub fn is_china_domestic_domain(domain: &str) -> bool {
    static SUFFIX_SET: OnceLock<std::collections::HashSet<&'static str>> = OnceLock::new();
    let set = SUFFIX_SET.get_or_init(|| CHINA_DOMESTIC_DOMAIN_SUFFIXES.iter().copied().collect());
    let normalized = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return false;
    }
    let mut cursor = normalized.as_str();
    loop {
        if set.contains(cursor) {
            return true;
        }
        match cursor.split_once('.') {
            Some((_, parent)) => cursor = parent,
            None => return false,
        }
    }
}

/// Returns `true` when `address` belongs to [`china_domestic_cidrs`].
pub fn is_china_domestic_ip(address: IpAddr) -> bool {
    struct IndexedCidrs {
        v4: Vec<(u32, u32)>,
        v6: Vec<(u128, u128)>,
    }
    static INDEX: OnceLock<IndexedCidrs> = OnceLock::new();
    let index = INDEX.get_or_init(|| {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for net in china_domestic_cidrs() {
            match net {
                IpNet::V4(n) => v4.push((u32::from(n.network()), u32::from(n.broadcast()))),
                IpNet::V6(n) => v6.push((u128::from(n.network()), u128::from(n.broadcast()))),
            }
        }
        v4.sort_unstable_by_key(|&(start, _)| start);
        v6.sort_unstable_by_key(|&(start, _)| start);
        IndexedCidrs { v4, v6 }
    });
    let normalized = match address {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        other => other,
    };
    match normalized {
        IpAddr::V4(v4) => {
            let key = u32::from(v4);
            let pos = index.v4.partition_point(|&(start, _)| start <= key);
            pos > 0 && key <= index.v4[pos - 1].1
        }
        IpAddr::V6(v6) => {
            let key = u128::from(v6);
            let pos = index.v6.partition_point(|&(start, _)| start <= key);
            pos > 0 && key <= index.v6[pos - 1].1
        }
    }
}

/// Returns normalized, non-overlapping Mainland China domestic IPv4 and IPv6
/// prefixes suitable for full-tunnel bypass (`--bypass-china`).
pub fn china_domestic_cidrs() -> Vec<IpNet> {
    let raw: Vec<IpNet> = CHINA_DOMESTIC_CIDR_STRS
        .iter()
        .map(|entry| {
            entry
                .parse::<IpNet>()
                .expect("static China CIDR must parse")
        })
        .collect();
    normalize_ip_nets(&raw)
}

/// Truncates, sorts, deduplicates, and collapses covered or sibling prefixes.
pub fn normalize_ip_nets(prefixes: &[IpNet]) -> Vec<IpNet> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for prefix in prefixes {
        match prefix.trunc() {
            IpNet::V4(net) => v4.push(net),
            IpNet::V6(net) => v6.push(net),
        }
    }
    IpNet::aggregate(&v4.into_iter().map(IpNet::V4).collect::<Vec<_>>())
        .into_iter()
        .chain(IpNet::aggregate(
            &v6.into_iter().map(IpNet::V6).collect::<Vec<_>>(),
        ))
        .collect()
}

/// Normalizes and aggregates IPv4 prefixes.
pub fn normalize_ipv4_nets(prefixes: &[Ipv4Net]) -> Vec<Ipv4Net> {
    let wrapped: Vec<IpNet> = prefixes.iter().map(|net| IpNet::V4(net.trunc())).collect();
    IpNet::aggregate(&wrapped)
        .into_iter()
        .filter_map(|net| match net {
            IpNet::V4(v4) => Some(v4),
            IpNet::V6(_) => None,
        })
        .collect()
}

/// Normalizes and aggregates IPv6 prefixes.
pub fn normalize_ipv6_nets(prefixes: &[Ipv6Net]) -> Vec<Ipv6Net> {
    let wrapped: Vec<IpNet> = prefixes.iter().map(|net| IpNet::V6(net.trunc())).collect();
    IpNet::aggregate(&wrapped)
        .into_iter()
        .filter_map(|net| match net {
            IpNet::V6(v6) => Some(v6),
            IpNet::V4(_) => None,
        })
        .collect()
}

/// Computes minimal non-overlapping IPv4 prefixes covering every address in
/// `bases` except addresses contained in `excluded`.
pub fn subtract_ipv4_prefixes(bases: &[Ipv4Net], excluded: &[Ipv4Net]) -> Vec<Ipv4Net> {
    if bases.is_empty() {
        return Vec::new();
    }
    let holes: Vec<(u128, u128)> = normalize_ipv4_nets(excluded)
        .into_iter()
        .map(|net| {
            (
                u128::from(u32::from(net.network())),
                u128::from(u32::from(net.broadcast())),
            )
        })
        .collect();
    if holes.is_empty() {
        return normalize_ipv4_nets(bases);
    }
    let mut out = Vec::new();
    for base in normalize_ipv4_nets(bases) {
        let start = u128::from(u32::from(base.network()));
        let len = base.prefix_len();
        cover_bits(32, start, len, &holes, &mut |addr, prefix_len| {
            if let Ok(net) = Ipv4Net::new(Ipv4Addr::from(addr as u32), prefix_len) {
                out.push(net);
            }
        });
    }
    normalize_ipv4_nets(&out)
}

/// Computes minimal non-overlapping IPv6 prefixes covering every address in
/// `bases` except addresses contained in `excluded`.
pub fn subtract_ipv6_prefixes(bases: &[Ipv6Net], excluded: &[Ipv6Net]) -> Vec<Ipv6Net> {
    if bases.is_empty() {
        return Vec::new();
    }
    let holes: Vec<(u128, u128)> = normalize_ipv6_nets(excluded)
        .into_iter()
        .map(|net| (u128::from(net.network()), u128::from(net.broadcast())))
        .collect();
    if holes.is_empty() {
        return normalize_ipv6_nets(bases);
    }
    let mut out = Vec::new();
    for base in normalize_ipv6_nets(bases) {
        let start = u128::from(base.network());
        let len = base.prefix_len();
        cover_bits(128, start, len, &holes, &mut |addr, prefix_len| {
            if let Ok(net) = Ipv6Net::new(Ipv6Addr::from(addr), prefix_len) {
                out.push(net);
            }
        });
    }
    normalize_ipv6_nets(&out)
}

/// Full-tunnel IPv4 prefixes (`0.0.0.0/0` minus `excluded`), falling back to
/// `0.0.0.0/1` + `128.0.0.0/1` when `excluded` is empty so existing platform
/// split-default routing behavior is preserved unchanged.
pub fn full_tunnel_ipv4_prefixes(excluded: &[Ipv4Net]) -> Vec<Ipv4Net> {
    if excluded.is_empty() {
        return vec![
            "0.0.0.0/1".parse().expect("static v4 half"),
            "128.0.0.0/1".parse().expect("static v4 half"),
        ];
    }
    let world = ["0.0.0.0/0".parse().expect("static v4 default")];
    subtract_ipv4_prefixes(&world, excluded)
}

/// Full-tunnel IPv6 prefixes (`::/0` minus `excluded`), falling back to
/// `::/1` + `8000::/1` when `excluded` is empty.
pub fn full_tunnel_ipv6_prefixes(excluded: &[Ipv6Net]) -> Vec<Ipv6Net> {
    if excluded.is_empty() {
        return vec![
            "::/1".parse().expect("static v6 half"),
            "8000::/1".parse().expect("static v6 half"),
        ];
    }
    let world = ["::/0".parse().expect("static v6 default")];
    subtract_ipv6_prefixes(&world, excluded)
}

fn cover_bits<F>(bits: u8, start: u128, prefix_len: u8, holes: &[(u128, u128)], emit: &mut F)
where
    F: FnMut(u128, u8),
{
    let host_bits = bits - prefix_len;
    let end = if host_bits == 128 {
        u128::MAX
    } else {
        start | ((1_u128 << host_bits) - 1)
    };

    let mut any_overlap = false;
    for &(hole_start, hole_end) in holes {
        if hole_start <= start && end <= hole_end {
            // Entire candidate block is excluded.
            return;
        }
        if hole_start <= end && start <= hole_end {
            any_overlap = true;
        }
    }

    if !any_overlap {
        emit(start, prefix_len);
        return;
    }

    if prefix_len == bits {
        return;
    }

    let next_len = prefix_len + 1;
    let half_span = 1_u128 << (bits - next_len);
    cover_bits(bits, start, next_len, holes, emit);
    cover_bits(bits, start + half_span, next_len, holes, emit);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subtract_ipv4_carves_exact_hole_without_leaking_or_overblocking() {
        let excluded: Vec<Ipv4Net> = vec!["36.0.0.0/8".parse().unwrap()];
        let remaining = full_tunnel_ipv4_prefixes(&excluded);
        assert!(!remaining.is_empty());
        assert!(remaining.iter().all(|net| net.prefix_len() >= 1));

        let in_china: Ipv4Addr = "36.152.44.95".parse().unwrap();
        let cloudflare: Ipv4Addr = "1.1.1.1".parse().unwrap();
        let adjacent_low: Ipv4Addr = "35.255.255.255".parse().unwrap();
        let adjacent_high: Ipv4Addr = "37.0.0.0".parse().unwrap();

        assert!(!remaining.iter().any(|net| net.contains(&in_china)));
        assert!(remaining.iter().any(|net| net.contains(&cloudflare)));
        assert!(remaining.iter().any(|net| net.contains(&adjacent_low)));
        assert!(remaining.iter().any(|net| net.contains(&adjacent_high)));
    }

    #[test]
    fn subtract_ipv6_carves_china_telecom_backbone_cleanly() {
        let excluded: Vec<Ipv6Net> = vec!["240e::/18".parse().unwrap()];
        let remaining = full_tunnel_ipv6_prefixes(&excluded);
        let china_telecom: Ipv6Addr = "240e:390:1::1".parse().unwrap();
        let cloudflare_v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();

        assert!(!remaining.iter().any(|net| net.contains(&china_telecom)));
        assert!(remaining.iter().any(|net| net.contains(&cloudflare_v6)));
    }

    #[test]
    fn china_domestic_cidrs_match_domestic_isps_and_preserve_global_destinations() {
        let cidrs = china_domestic_cidrs();
        assert!(cidrs.len() <= MAX_EXCLUDE_ROUTES);

        let contains = |ip: &str| {
            let addr: std::net::IpAddr = ip.parse().unwrap();
            cidrs.iter().any(|net| net.contains(&addr))
        };

        // Mainland China domestic resolvers / ISPs / ICPs must bypass the tunnel.
        assert!(contains("114.114.114.114"));
        assert!(contains("223.5.5.5"));
        assert!(contains("119.29.29.29"));
        assert!(contains("39.156.66.10"));
        assert!(contains("202.96.128.86"));
        assert!(contains("2001:250:200::1"));
        assert!(contains("2001:252::1"));
        assert!(contains("2400:3200::1"));
        assert!(contains("2400:da00:2::29"));
        assert!(contains("2400:dd00::1"));
        assert!(contains("2402:4e00::"));
        assert!(contains("2403:d400::1"));
        assert!(contains("2406:d440::1"));
        assert!(contains("2407:c080::1"));
        assert!(contains("240b:4000::1"));
        assert!(contains("240c::6666"));
        assert!(contains("240e::1"));
        assert!(contains("2408:8000::1"));
        assert!(contains("2409:8000::1"));

        // Global resolvers, overseas regions, and private/CGNAT tunnel space must NOT match.
        assert!(!contains("1.1.1.1"));
        assert!(!contains("1.0.0.1"));
        assert!(!contains("8.8.8.8"));
        assert!(!contains("9.9.9.9"));
        assert!(!contains("140.82.112.4"));
        assert!(!contains("149.154.167.50"));
        assert!(!contains("100.64.0.1"));
        assert!(!contains("10.66.0.1"));
        assert!(!contains("2606:4700:4700::1111"));
        assert!(!contains("2001:4860:4860::8888"));
        assert!(!contains("2620:fe::fe"));
    }
}
