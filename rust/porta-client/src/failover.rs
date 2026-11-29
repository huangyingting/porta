//! Multi-gateway profiles: a profile may list several gateways that share an
//! account registry. Clients measure how quickly each gateway's endpoints
//! accept a TCP connection, which they then use for a browser's TLS
//! handshake, try the fastest first, and fail over to the next on errors.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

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

/// A human-readable summary of a probe, fastest first.
pub fn describe(
    candidates: &[Candidate],
    latencies: &[Option<Duration>],
    gateway_name: impl Fn(usize) -> String,
) -> String {
    order(candidates, latencies)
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
