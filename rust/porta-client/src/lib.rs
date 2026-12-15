pub mod backup;
pub mod captive;
pub mod device;
pub mod doh;
pub mod domain_router;
pub mod evasion;
pub mod failover;
pub mod fingerprint;
pub mod identity;
#[cfg(all(target_os = "linux", not(target_os = "android")))]
pub mod linux;
pub mod local_proxy;
pub mod manifest;
pub mod portal_account;
pub mod sleep_watch;
pub mod tcp_evasion;
pub mod tls;
pub mod tpm;
pub mod tunnel;
pub mod updater;
#[cfg(target_os = "windows")]
pub mod windows;

pub const VERSION: &str = include_str!("../../../VERSION");

/// Clears transient per-network DNS, NAT64, QUIC blackhole, and gateway
/// circuit-breaker caches after a physical network handoff (such as Wi-Fi <->
/// cellular roaming) while preserving persistent Last-Known-Good endpoints.
pub fn notify_network_change() {
    doh::clear_doh_runtime_state();
    failover::clear_runtime_endpoint_state();
}

#[cfg(test)]
pub(crate) fn test_global_state_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn cargo_and_application_versions_match() {
        assert_eq!(super::VERSION.trim(), env!("CARGO_PKG_VERSION"));
    }

    #[tokio::test]
    async fn notify_network_change_clears_quic_blackhole_and_endpoint_penalties() {
        let _guard = super::test_global_state_lock().lock().await;
        let origin = "https://roam-test.porta.example:443";
        let addr: std::net::SocketAddr = "198.51.100.77:443".parse().unwrap();
        super::failover::record_quic_blackhole(origin, Some(addr));
        super::failover::record_endpoint_failure(origin, Some(addr));
        assert!(super::failover::is_quic_demoted(origin, Some(addr)));
        assert!(!super::failover::endpoint_penalty(origin, addr).is_zero());

        super::notify_network_change();

        assert!(!super::failover::is_quic_demoted(origin, Some(addr)));
        assert!(super::failover::endpoint_penalty(origin, addr).is_zero());
    }
}
