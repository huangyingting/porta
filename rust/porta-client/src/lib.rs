pub mod captive;
pub mod device;
pub mod doh;
pub mod failover;
pub mod fingerprint;
pub mod identity;
#[cfg(all(target_os = "linux", not(target_os = "android")))]
pub mod linux;
pub mod manifest;
pub mod tls;
pub mod tpm;
pub mod tunnel;
#[cfg(target_os = "windows")]
pub mod windows;

pub const VERSION: &str = include_str!("../../../internal/buildinfo/VERSION");

#[cfg(test)]
mod tests {
    #[test]
    fn cargo_and_application_versions_match() {
        assert_eq!(super::VERSION.trim(), env!("CARGO_PKG_VERSION"));
    }
}
