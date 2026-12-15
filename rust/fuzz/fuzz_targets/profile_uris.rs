//! Fuzz target for `porta://profile` URIs, DPI evasion presets, and ECH config validation.
#![no_main]

use libfuzzer_sys::fuzz_target;
use porta_wire::evasion::{decode_ech_config_base64, EvasionConfig};
use porta_wire::profile::ProfileUri;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(parsed) = ProfileUri::parse(text) {
        if let Ok(encoded) = parsed.to_uri() {
            let _ = ProfileUri::parse(&encoded);
        }
    }
    let _ = EvasionConfig::from_preset(text);
    let _ = decode_ech_config_base64(text);
});
