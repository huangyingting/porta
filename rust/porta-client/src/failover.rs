//! Multi-gateway profiles: a profile may list several gateways that share an
//! account registry. Clients measure how quickly each gateway's endpoints
//! accept a TCP connection, which they then use for a browser's TLS
//! handshake, try the fastest first, and fail over to the next on errors.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rand::RngExt as _;
use rustls::ClientConfig as RustlsClientConfig;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::fingerprint::Browser;

/// How long a latency probe waits for one endpoint.
pub const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);

/// One endpoint of one gateway in a profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Candidate {
    /// Index of the gateway in the profile.
    pub gateway: usize,
    pub address: SocketAddr,
}

/// The one candidate of a profile that dials `relay`, a host forwarding TCP
/// and UDP unchanged to its only gateway. Every attempt and reconnect goes
/// through the relay, never directly to the gateway.
pub fn relay_candidate(
    gateways: &[url::Url],
    relay: Option<&str>,
) -> Result<Option<Candidate>, String> {
    let Some(relay) = relay.map(str::trim).filter(|relay| !relay.is_empty()) else {
        return Ok(None);
    };
    if gateways.len() != 1 {
        return Err(
            "a relay forwards to one gateway; remove the backup gateways or the relay".to_owned(),
        );
    }
    let port = gateways[0].port_or_known_default().unwrap_or(443);
    let address = crate::tunnel::parse_dial_address(relay, port)
        .map_err(|error| format!("invalid relay address: {error}"))?;
    Ok(Some(Candidate {
        gateway: 0,
        address,
    }))
}

/// Measures the TCP connect time of every candidate of `gateways`
/// concurrently, completing a TLS handshake as `browser` on each connection
/// before closing it; `None` marks an endpoint that did not answer in time.
pub async fn probe(
    gateways: &[Url],
    candidates: &[Candidate],
    tls: &Arc<RustlsClientConfig>,
    browser: Browser,
    timeout: Duration,
    cancellation: &CancellationToken,
) -> Vec<Option<Duration>> {
    let probes = candidates.iter().map(|candidate| async move {
        let url = gateways.get(candidate.gateway)?;
        crate::tunnel::measure(
            url,
            candidate.address,
            tls,
            browser,
            None,
            timeout,
            cancellation,
        )
        .await
    });
    futures_util::future::join_all(probes).await
}

/// Width of a latency tier within which gateway weights distribute connections
/// probabilistically to prevent thundering herds onto a single lowest-RTT VPS.
pub const LATENCY_BAND: Duration = Duration::from_millis(20);

/// Parses repeatable `GATEWAY_URL=IP[:PORT]` entries (such as China BGP transit
/// relays forwarding to specific overseas gateways) and returns a `Vec` aligned
/// with `gateways` holding pinned dial addresses per gateway.
pub fn relay_map(gateways: &[url::Url], relays: &[String]) -> Result<Vec<Vec<SocketAddr>>, String> {
    let mut mapped = vec![Vec::new(); gateways.len()];
    for entry in relays {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let Some((raw_origin, raw_dial)) = entry.split_once('=') else {
            return Err(format!(
                "invalid --relay {entry:?}: expected GATEWAY_URL=IP[:PORT] (use --relay-address for a single-gateway relay)"
            ));
        };
        let target = Url::parse(raw_origin.trim())
            .map_err(|error| format!("invalid relay gateway URL {raw_origin:?}: {error}"))?;
        let Some(index) = gateways.iter().position(|gw| gw == &target) else {
            return Err(format!(
                "relay gateway {target} is not in the configured server list"
            ));
        };
        let default_port = gateways[index].port_or_known_default().unwrap_or(443);
        let addr = crate::tunnel::parse_dial_address(raw_dial, default_port)
            .map_err(|error| format!("invalid relay address for {target}: {error}"))?;
        if !mapped[index].contains(&addr) {
            mapped[index].push(addr);
        }
    }
    Ok(mapped)
}

/// Orders candidates fastest first. Unreachable endpoints follow in their
/// listed order, so failover still reaches them.
pub fn order(candidates: &[Candidate], latencies: &[Option<Duration>]) -> Vec<Candidate> {
    let mut indexed = candidates.iter().copied().enumerate().collect::<Vec<_>>();
    indexed.sort_by_key(|(index, _)| {
        (
            latencies.get(*index).copied().flatten().is_none(),
            latencies.get(*index).copied().flatten(),
            *index,
        )
    });
    indexed
        .into_iter()
        .map(|(_, candidate)| candidate)
        .collect()
}

/// Orders candidates using 25 ms latency bands and per-gateway `weights`
/// (default weight `100`; `0` = drain/standby):
/// - Healthy gateways within 25 ms of each tier's fastest candidate are sampled
///   without replacement proportional to their `weight`, spreading load across
///   nearby countries/nodes without sending users to distant continents.
/// - `weight == 0` reachable gateways follow positive-weight reachable gateways.
/// - Unreachable (`None`) endpoints follow last in profile order for failover.
pub fn order_weighted(
    candidates: &[Candidate],
    latencies: &[Option<Duration>],
    weights: &[u16],
) -> Vec<Candidate> {
    let mut rng = rand::rng();
    order_weighted_with_rng(candidates, latencies, weights, &mut rng)
}

pub fn order_weighted_with_rng<R: rand::Rng + ?Sized>(
    candidates: &[Candidate],
    latencies: &[Option<Duration>],
    weights: &[u16],
    rng: &mut R,
) -> Vec<Candidate> {
    let mut active: Vec<(usize, Candidate, Duration, u64)> = Vec::new();
    let mut drain: Vec<(usize, Candidate, Duration)> = Vec::new();
    let mut unreachable: Vec<(usize, Candidate)> = Vec::new();

    for (idx, &cand) in candidates.iter().enumerate() {
        let weight = weights.get(cand.gateway).copied().unwrap_or(100);
        match latencies.get(idx).copied().flatten() {
            Some(rtt) if weight > 0 => active.push((idx, cand, rtt, u64::from(weight))),
            Some(rtt) => drain.push((idx, cand, rtt)),
            None => unreachable.push((idx, cand)),
        }
    }

    active.sort_by_key(|(idx, _, rtt, _)| (*rtt, *idx));
    drain.sort_by_key(|(idx, _, rtt)| (*rtt, *idx));

    let mut result = Vec::with_capacity(candidates.len());
    let mut cursor = 0;
    while cursor < active.len() {
        let floor = active[cursor].2;
        let ceiling = floor.saturating_add(LATENCY_BAND);
        let mut band_end = cursor + 1;
        while band_end < active.len() && active[band_end].2 <= ceiling {
            band_end += 1;
        }
        let mut band = active[cursor..band_end].to_vec();
        while !band.is_empty() {
            if band.len() == 1 {
                result.push(band.remove(0).1);
                break;
            }
            let total_weight: u64 = band.iter().map(|item| item.3).sum();
            let ticket = rng.random_range(0..total_weight.max(1));
            let mut acc = 0_u64;
            let mut chosen = band.len() - 1;
            for (pos, item) in band.iter().enumerate() {
                acc += item.3;
                if ticket < acc {
                    chosen = pos;
                    break;
                }
            }
            result.push(band.remove(chosen).1);
        }
        cursor = band_end;
    }

    result.extend(drain.into_iter().map(|(_, cand, _)| cand));
    result.extend(unreachable.into_iter().map(|(_, cand)| cand));
    result
}

/// A human-readable summary of a probe, fastest first.
pub fn describe(
    candidates: &[Candidate],
    latencies: &[Option<Duration>],
    gateway_name: impl Fn(usize) -> String,
) -> String {
    let ordered = order(candidates, latencies);
    describe_ordered(&ordered, candidates, latencies, gateway_name)
}

/// Formats an already-ordered candidate slice with measured latencies.
pub fn describe_ordered(
    ordered: &[Candidate],
    candidates: &[Candidate],
    latencies: &[Option<Duration>],
    gateway_name: impl Fn(usize) -> String,
) -> String {
    ordered
        .iter()
        .map(|candidate| {
            let index = candidates
                .iter()
                .position(|known| known == candidate)
                .expect("ordered candidates come from the input");
            match latencies.get(index).copied().flatten() {
                Some(latency) => format!(
                    "{} {} ({} ms)",
                    gateway_name(candidate.gateway),
                    candidate.address,
                    latency.as_millis()
                ),
                None => format!(
                    "{} {} (no answer)",
                    gateway_name(candidate.gateway),
                    candidate.address
                ),
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(gateway: usize, port: u16) -> Candidate {
        Candidate {
            gateway,
            address: SocketAddr::from(([127, 0, 0, 1], port)),
        }
    }

    #[test]
    fn faster_endpoints_come_first_and_silent_ones_last() {
        let candidates = [
            candidate(0, 1),
            candidate(1, 2),
            candidate(2, 3),
            candidate(3, 4),
        ];
        let latencies = [
            Some(Duration::from_millis(80)),
            None,
            Some(Duration::from_millis(5)),
            None,
        ];
        assert_eq!(
            order(&candidates, &latencies),
            vec![candidates[2], candidates[0], candidates[1], candidates[3]]
        );
        let summary = describe(&candidates, &latencies, |gateway| format!("g{gateway}"));
        assert!(
            summary.starts_with("g2 127.0.0.1:3 (5 ms), g0"),
            "{summary}"
        );
        assert!(summary.ends_with("g3 127.0.0.1:4 (no answer)"), "{summary}");
    }

    #[test]
    fn weighted_ordering_balances_within_band_and_keeps_distant_and_drain_nodes_behind() {
        use rand::SeedableRng as _;

        let candidates = [
            candidate(0, 1001), // HK: 38ms, weight 50
            candidate(1, 1002), // JP: 44ms, weight 150 (within 25ms band of 38ms!)
            candidate(2, 1003), // US: 165ms, weight 200 (different latency band)
            candidate(3, 1004), // Drain node: 30ms, weight 0
            candidate(4, 1005), // Unreachable
        ];
        let latencies = [
            Some(Duration::from_millis(38)),
            Some(Duration::from_millis(44)),
            Some(Duration::from_millis(165)),
            Some(Duration::from_millis(30)),
            None,
        ];
        let weights = [50_u16, 150, 200, 0, 100];
        let mut rng = rand::rngs::StdRng::seed_from_u64(0x5eed_cafe);
        let mut jp_first = 0_usize;
        for _ in 0..400 {
            let ordered = order_weighted_with_rng(&candidates, &latencies, &weights, &mut rng);
            // First two must always be HK and JP (the 38-63ms band), followed by US, Drain, Unreachable
            assert!(ordered[0] == candidates[0] || ordered[0] == candidates[1]);
            assert!(ordered[1] == candidates[0] || ordered[1] == candidates[1]);
            assert_eq!(ordered[2], candidates[2]);
            assert_eq!(ordered[3], candidates[3]);
            assert_eq!(ordered[4], candidates[4]);
            if ordered[0] == candidates[1] {
                jp_first += 1;
            }
        }
        // Weight 150 / (50 + 150) = 75% expected (~300 of 400)
        assert!(
            (250..=350).contains(&jp_first),
            "expected ~75% JP selection, got {jp_first}/400"
        );
    }

    #[test]
    fn relay_map_assigns_per_gateway_dial_addresses() {
        let gateways = vec![
            Url::parse("https://jp1.example.com").unwrap(),
            Url::parse("https://sg1.example.com:8443").unwrap(),
        ];
        let mapped = relay_map(
            &gateways,
            &[
                "https://jp1.example.com=203.0.113.10".to_owned(),
                "https://sg1.example.com:8443=198.51.100.20:9443".to_owned(),
            ],
        )
        .unwrap();
        assert_eq!(mapped[0], vec!["203.0.113.10:443".parse().unwrap()]);
        assert_eq!(mapped[1], vec!["198.51.100.20:9443".parse().unwrap()]);
        assert!(relay_map(
            &gateways,
            &["https://unknown.example.com=1.2.3.4".to_owned()]
        )
        .is_err());
    }

    #[tokio::test]
    async fn probes_measure_listening_endpoints_and_time_out_others() {
        use tokio::io::AsyncReadExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let open = listener.local_addr().unwrap();
        // The endpoint accepts TCP and reads the client's first record, but
        // never answers TLS, so the probe still measures it.
        let first_record = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = [0; 6];
            stream.read_exact(&mut head).await.unwrap();
            head
        });
        // A bound but never accepting socket still completes the handshake,
        // so use a closed port for the unreachable case.
        let closed = {
            let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            socket.local_addr().unwrap()
        };
        let gateways = [Url::parse("https://gateway.example.com").unwrap()];
        let candidates = [
            Candidate {
                gateway: 0,
                address: open,
            },
            Candidate {
                gateway: 0,
                address: closed,
            },
        ];
        let tls = crate::tls::config(None, None, true).unwrap();
        let latencies = probe(
            &gateways,
            &candidates,
            &tls,
            Browser::Firefox,
            Duration::from_millis(500),
            &CancellationToken::new(),
        )
        .await;
        assert!(latencies[0].is_some());
        assert!(latencies[1].is_none());
        let head = first_record.await.unwrap();
        assert_eq!(head[0], 0x16, "a TLS handshake record");
        assert_eq!(head[5], 1, "carrying a ClientHello");
    }
}
