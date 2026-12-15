//! Passphrase-encrypted `.porta-backup` v1 encoder implemented in pure Rust
//! (using `aws-lc-rs` PBKDF2-HMAC-SHA256 + HMAC-SHA256 CTR + Encrypt-then-MAC)
//! so privileged desktop daemons/services can produce encrypted backups
//! without ever returning plaintext access tokens over local IPC.

use std::num::NonZeroU32;

use aws_lc_rs::{hmac, pbkdf2};
use base64::engine::general_purpose::URL_SAFE;
use base64::Engine as _;
use rand::Rng as _;
use serde_json::{json, Value};

pub const FORMAT_VERSION: u32 = 1;
pub const DEFAULT_ITERATIONS: u32 = 100_000;
const SALT_BYTES: usize = 16;
const NONCE_BYTES: usize = 16;

fn derive_keys(passphrase: &str, salt: &[u8], iterations: u32) -> ([u8; 32], [u8; 32]) {
    let mut master = [0_u8; 32];
    let iter_nz = NonZeroU32::new(iterations.max(1000)).expect("iterations >= 1000");
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iter_nz,
        salt,
        passphrase.as_bytes(),
        &mut master,
    );
    let expander = hmac::Key::new(hmac::HMAC_SHA256, &master);
    let enc_tag = hmac::sign(&expander, b"porta-backup-enc-v1");
    let mac_tag = hmac::sign(&expander, b"porta-backup-mac-v1");
    let mut enc_key = [0_u8; 32];
    let mut mac_key = [0_u8; 32];
    enc_key.copy_from_slice(enc_tag.as_ref());
    mac_key.copy_from_slice(mac_tag.as_ref());
    (enc_key, mac_key)
}

fn xor_ctr_stream(enc_key: &[u8; 32], nonce: &[u8; NONCE_BYTES], input: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, enc_key);
    let mut out = vec![0_u8; input.len()];
    let mut counter_input = [0_u8; NONCE_BYTES + 4];
    counter_input[..NONCE_BYTES].copy_from_slice(nonce);
    let mut offset = 0usize;
    let mut counter = 0u32;
    while offset < input.len() {
        counter_input[NONCE_BYTES..].copy_from_slice(&counter.to_be_bytes());
        let block = hmac::sign(&key, &counter_input);
        let block_bytes = block.as_ref();
        let take = block_bytes.len().min(input.len() - offset);
        for i in 0..take {
            out[offset + i] = input[offset + i] ^ block_bytes[i];
        }
        offset += take;
        counter = counter.wrapping_add(1);
    }
    out
}

fn compute_mac(
    mac_key: &[u8; 32],
    version: u32,
    iterations: u32,
    salt: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, mac_key);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(format!("porta-backup-v{version}:{iterations}:").as_bytes());
    ctx.update(salt);
    ctx.update(nonce);
    ctx.update(ciphertext);
    ctx.sign().as_ref().to_vec()
}

/// Encrypts `raw_profiles` into a `.porta-backup` v1 JSON envelope compatible
/// with Flutter's `ProfileBackupCodec.decryptProfiles`.
pub fn encrypt_profiles_backup(
    raw_profiles: &[Value],
    passphrase: &str,
    iterations: u32,
) -> Result<String, String> {
    if passphrase.len() < 6 {
        return Err("Passphrase must be at least 6 characters long.".to_owned());
    }
    if raw_profiles.is_empty() {
        return Err("There are no profiles to export.".to_owned());
    }
    let exported_at = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default();
    let payload = json!({
        "exportedAt": exported_at,
        "profiles": raw_profiles,
    });
    let plaintext = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let mut salt = [0_u8; SALT_BYTES];
    let mut nonce = [0_u8; NONCE_BYTES];
    rand::rng().fill_bytes(&mut salt);
    rand::rng().fill_bytes(&mut nonce);

    let (enc_key, mac_key) = derive_keys(passphrase, &salt, iterations);
    let ciphertext = xor_ctr_stream(&enc_key, &nonce, &plaintext);
    let mac = compute_mac(
        &mac_key,
        FORMAT_VERSION,
        iterations,
        &salt,
        &nonce,
        &ciphertext,
    );

    let envelope = json!({
        "format": "porta-backup",
        "version": FORMAT_VERSION,
        "kdf": "pbkdf2-hmac-sha256",
        "iterations": iterations,
        "salt": URL_SAFE.encode(salt),
        "nonce": URL_SAFE.encode(nonce),
        "ciphertext": URL_SAFE.encode(&ciphertext),
        "mac": URL_SAFE.encode(&mac),
    });
    serde_json::to_string_pretty(&envelope).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_profiles_backup_produces_authenticated_v1_envelope() {
        let profiles = vec![json!({
            "id": "p1",
            "name": "SG",
            "serverUrl": "https://porta-sg.i-csu.org:443",
            "token": "tok_secret_value"
        })];
        let encoded = encrypt_profiles_backup(&profiles, "strong-passphrase", 2000).unwrap();
        assert!(!encoded.contains("tok_secret_value"));
        let parsed: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(parsed["format"], "porta-backup");
        assert_eq!(parsed["version"], 1);
        assert_eq!(parsed["iterations"], 2000);
        assert_eq!(
            URL_SAFE
                .decode(parsed["mac"].as_str().unwrap())
                .unwrap()
                .len(),
            32
        );
    }
}
