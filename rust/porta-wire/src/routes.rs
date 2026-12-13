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
    // APNIC delegated Mainland China (CN) IPv4 allocations (canonical, zero non-CN overlap)
    "1.12.0.0/14",
    "1.24.0.0/13",
    "1.48.0.0/14",
    "1.56.0.0/13",
    "1.68.0.0/14",
    "1.80.0.0/12",
    "1.116.0.0/14",
    "1.192.0.0/13",
    "14.16.0.0/12",
    "14.104.0.0/13",
    "14.112.0.0/12",
    "14.144.0.0/12",
    "14.208.0.0/12",
    "27.8.0.0/13",
    "27.16.0.0/12",
    "27.40.0.0/13",
    "27.152.0.0/13",
    "27.184.0.0/13",
    "27.192.0.0/11",
    "36.16.0.0/12",
    "36.40.0.0/13",
    "36.56.0.0/13",
    "36.96.0.0/11",
    "36.128.0.0/10",
    "36.192.0.0/11",
    "39.64.0.0/11",
    "39.96.0.0/13",
    "39.128.0.0/10",
    "42.48.0.0/13",
    "42.88.0.0/13",
    "42.128.0.0/12",
    "42.160.0.0/12",
    "42.176.0.0/13",
    "42.192.0.0/13",
    "42.208.0.0/12",
    "42.224.0.0/12",
    "42.248.0.0/13",
    "43.136.0.0/13",
    "43.176.0.0/12",
    "47.96.0.0/11",
    "49.64.0.0/11",
    "49.112.0.0/13",
    "58.16.0.0/13",
    "58.32.0.0/11",
    "58.128.0.0/13",
    "58.192.0.0/11",
    "58.240.0.0/12",
    "59.32.0.0/11",
    "59.64.0.0/12",
    "59.192.0.0/10",
    "60.0.0.0/11",
    "60.160.0.0/11",
    "60.200.0.0/13",
    "60.208.0.0/12",
    "61.48.0.0/13",
    "61.128.0.0/10",
    "101.16.0.0/12",
    "101.64.0.0/13",
    "101.80.0.0/12",
    "101.144.0.0/12",
    "101.192.0.0/13",
    "101.224.0.0/13",
    "101.240.0.0/13",
    "106.16.0.0/12",
    "106.32.0.0/12",
    "106.56.0.0/13",
    "106.80.0.0/12",
    "106.112.0.0/12",
    "106.224.0.0/12",
    "110.56.0.0/13",
    "110.80.0.0/13",
    "110.96.0.0/11",
    "110.176.0.0/12",
    "110.192.0.0/11",
    "110.240.0.0/12",
    "111.0.0.0/10",
    "111.72.0.0/13",
    "111.128.0.0/11",
    "111.160.0.0/13",
    "111.176.0.0/13",
    "111.192.0.0/12",
    "111.208.0.0/13",
    "111.224.0.0/13",
    "112.0.0.0/10",
    "112.80.0.0/12",
    "112.96.0.0/13",
    "112.224.0.0/11",
    "113.0.0.0/13",
    "113.64.0.0/10",
    "113.136.0.0/13",
    "113.224.0.0/12",
    "113.240.0.0/13",
    "114.80.0.0/12",
    "114.96.0.0/13",
    "114.112.0.0/14",
    "114.208.0.0/12",
    "114.224.0.0/11",
    "115.48.0.0/12",
    "115.152.0.0/13",
    "115.168.0.0/13",
    "115.192.0.0/11",
    "115.224.0.0/12",
    "116.16.0.0/12",
    "116.128.0.0/10",
    "116.224.0.0/12",
    "117.8.0.0/13",
    "117.24.0.0/13",
    "117.32.0.0/13",
    "117.64.0.0/13",
    "117.80.0.0/12",
    "117.112.0.0/13",
    "117.136.0.0/13",
    "117.144.0.0/12",
    "117.160.0.0/11",
    "118.72.0.0/13",
    "118.112.0.0/13",
    "118.248.0.0/13",
    "119.28.0.0/15",
    "119.32.0.0/13",
    "119.48.0.0/13",
    "119.96.0.0/13",
    "119.112.0.0/12",
    "119.128.0.0/12",
    "119.176.0.0/12",
    "120.0.0.0/12",
    "120.32.0.0/12",
    "120.64.0.0/13",
    "120.80.0.0/13",
    "120.128.0.0/13",
    "120.192.0.0/10",
    "121.8.0.0/13",
    "121.16.0.0/12",
    "121.32.0.0/13",
    "121.192.0.0/13",
    "121.224.0.0/12",
    "122.64.0.0/11",
    "122.136.0.0/13",
    "122.224.0.0/12",
    "122.240.0.0/13",
    "123.8.0.0/13",
    "123.64.0.0/11",
    "123.112.0.0/12",
    "123.128.0.0/13",
    "123.144.0.0/12",
    "123.160.0.0/12",
    "123.184.0.0/13",
    "124.72.0.0/13",
    "124.88.0.0/13",
    "124.112.0.0/13",
    "124.128.0.0/13",
    "124.160.0.0/13",
    "124.200.0.0/13",
    "124.224.0.0/12",
    "125.32.0.0/12",
    "125.64.0.0/11",
    "125.104.0.0/13",
    "125.112.0.0/12",
    "125.216.0.0/13",
    "139.200.0.0/13",
    "139.208.0.0/13",
    "171.8.0.0/13",
    "171.40.0.0/13",
    "171.80.0.0/12",
    "171.104.0.0/13",
    "171.112.0.0/12",
    "171.208.0.0/12",
    "175.0.0.0/12",
    "175.16.0.0/13",
    "175.48.0.0/12",
    "175.64.0.0/11",
    "175.160.0.0/12",
    "180.96.0.0/11",
    "180.136.0.0/13",
    "180.152.0.0/13",
    "180.160.0.0/12",
    "182.32.0.0/12",
    "182.80.0.0/13",
    "182.96.0.0/11",
    "182.128.0.0/12",
    "182.144.0.0/13",
    "182.200.0.0/13",
    "182.240.0.0/13",
    "183.0.0.0/10",
    "183.64.0.0/13",
    "183.128.0.0/11",
    "183.160.0.0/13",
    "183.184.0.0/13",
    "183.192.0.0/10",
    "202.96.0.0/12",
    "202.112.0.0/13",
    "202.192.0.0/12",
    "210.32.0.0/12",
    "211.64.0.0/13",
    "211.80.0.0/12",
    "211.96.0.0/13",
    "211.136.0.0/13",
    "211.144.0.0/12",
    "211.160.0.0/13",
    "218.0.0.0/11",
    "218.56.0.0/13",
    "218.64.0.0/11",
    "218.192.0.0/12",
    "218.240.0.0/13",
    "219.128.0.0/11",
    "219.216.0.0/13",
    "219.224.0.0/12",
    "220.160.0.0/11",
    "220.192.0.0/12",
    "221.0.0.0/13",
    "221.176.0.0/13",
    "221.200.0.0/13",
    "221.208.0.0/12",
    "221.224.0.0/12",
    "222.16.0.0/12",
    "222.32.0.0/11",
    "222.64.0.0/11",
    "222.128.0.0/12",
    "222.168.0.0/13",
    "222.176.0.0/12",
    "222.192.0.0/11",
    "222.240.0.0/13",
    "223.0.0.0/12",
    "223.64.0.0/11",
    "223.96.0.0/12",
    "223.144.0.0/12",
    "223.208.0.0/13",
    "223.240.0.0/13",
    // APNIC delegated Mainland China (CN) IPv6 allocations (canonical, zero non-CN overlap)
    "2001:250::/30",
    "2001:da8::/31",
    "2400:3200::/32",
    "2400:da00::/32",
    "2400:dd00::/28",
    "2402:4e00::/32",
    "2403:d400::/32",
    "2406:d440::/32",
    "2407:c080::/32",
    "2408:8000::/20",
    "2409:1000::/20",
    "2409:2000::/21",
    "2409:6000::/20",
    "2409:8000::/20",
    "240a:4000::/21",
    "240a:8000::/21",
    "240a:a000::/20",
    "240a:c000::/20",
    "240b:6000::/20",
    "240b:8000::/21",
    "240c::/32",
    "240c:8000::/21",
    "240c:c000::/20",
    "240d:4000::/21",
    "240e::/18",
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
        assert!(contains("240c::6666"));
        assert!(contains("240e::1"));
        assert!(contains("2408:8000::1"));
        assert!(contains("2409:8000::1"));

        // Every built-in CIDR must be strictly canonical (no host bits set).
        for raw in CHINA_DOMESTIC_CIDR_STRS {
            let parsed: IpNet = raw.parse().unwrap();
            assert_eq!(parsed.trunc().to_string(), *raw, "non-canonical CIDR {raw}");
        }

        // Global resolvers, overseas APNIC regions (JP/TW/HK/SG), and private/CGNAT space must NOT match.
        assert!(!contains("36.8.0.1")); // JP
        assert!(!contains("106.1.0.1")); // TW
        assert!(!contains("14.198.0.1")); // HK
        assert!(!contains("116.193.0.1")); // SG
        assert!(!contains("240b:4000::1")); // SG IPv6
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
