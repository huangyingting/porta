//! Verifies Android Keystore key attestation: a certificate chain from the
//! device key up to Google's attestation roots, whose leaf describes the key
//! in an extension. A key counts as hardware-backed when both the
//! attestation and the key live in the TEE or StrongBox, the key was
//! generated there (not imported), and it belongs to the Porta app.

use std::collections::HashSet;
use std::sync::Arc;

use parking_lot::RwLock;
use time::OffsetDateTime;

use super::der::{self, Tlv, CONTEXT, ENUMERATED, OCTET_STRING, SEQUENCE, SET, UNIVERSAL};
use super::x509;
use super::AttestationError;
use porta_wire::attestation::AttestationResult;

/// Google's hardware attestation roots, as published at
/// <https://android.googleapis.com/attestation/root>.
const GOOGLE_ROOTS: &str = include_str!("../../assets/android-attestation-roots.pem");
/// SHA-256 of Porta's Android APK signing certificate (hex-encoded).
const SIGNING_CERTIFICATE_SHA256: &str =
    include_str!("../../../../app/android/signing-certificate.sha256");
/// The Android Keystore key description extension.
const KEY_DESCRIPTION: &str = "1.3.6.1.4.1.11129.2.1.17";
/// Google's list of revoked attestation certificates.
pub const STATUS_URL: &str = "https://android.googleapis.com/attestation/status";
/// The Porta Android app.
pub const PACKAGE: &str = "dev.porta.android";

const TRUSTED_ENVIRONMENT: u64 = 1;
const STRONGBOX: u64 = 2;
const TAG_ORIGIN: u32 = 702;
const TAG_ROOT_OF_TRUST: u32 = 704;
const TAG_APPLICATION_ID: u32 = 709;
const TAG_BRAND: u32 = 710;
const ORIGIN_GENERATED: u64 = 0;
const VERIFIED_BOOT_VERIFIED: u64 = 0;

fn default_signature_digests() -> Vec<Vec<u8>> {
    let digest = hex::decode(SIGNING_CERTIFICATE_SHA256.trim())
        .expect("bundled Android signing certificate SHA-256 is valid hex");
    assert_eq!(
        digest.len(),
        32,
        "Android signing certificate SHA-256 must be 32 bytes"
    );
    vec![digest]
}

pub struct AndroidVerifier {
    anchors: Vec<Vec<u8>>,
    packages: Vec<String>,
    signature_digests: Vec<Vec<u8>>,
    challenge: Vec<u8>,
    require_verified_boot: bool,
    /// Serial numbers (lowercase hex) of revoked attestation certificates.
    revoked: Arc<RwLock<HashSet<String>>>,
    revocations_loaded: std::sync::atomic::AtomicBool,
    require_loaded_revocations: std::sync::atomic::AtomicBool,
}

impl AndroidVerifier {
    pub fn new() -> Self {
        Self::with_policy(
            x509::anchors_from_pem(GOOGLE_ROOTS),
            vec![PACKAGE.to_owned()],
            default_signature_digests(),
            porta_wire::attestation::ANDROID_ATTESTATION_CHALLENGE.to_vec(),
            true,
        )
    }

    pub fn with_policy(
        anchors: Vec<Vec<u8>>,
        packages: Vec<String>,
        signature_digests: Vec<Vec<u8>>,
        challenge: Vec<u8>,
        require_verified_boot: bool,
    ) -> Self {
        Self {
            anchors,
            packages,
            signature_digests,
            challenge,
            require_verified_boot,
            revoked: Arc::default(),
            revocations_loaded: std::sync::atomic::AtomicBool::new(false),
            require_loaded_revocations: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Requires at least one successful revocation snapshot load (from disk
    /// cache or live HTTPS refresh) before accepting Android attestations.
    pub fn require_revocation_list(&self) {
        self.require_loaded_revocations
            .store(true, std::sync::atomic::Ordering::Release);
    }

    pub fn has_loaded_revocations(&self) -> bool {
        self.revocations_loaded
            .load(std::sync::atomic::Ordering::Acquire)
    }

    /// Returns a snapshot of currently loaded revoked certificate serial numbers.
    pub fn revoked_serials_snapshot(&self) -> HashSet<String> {
        self.revoked.read().clone()
    }

    /// Returns `true` if any certificate serial in `serials` is currently revoked.
    pub fn is_any_revoked(&self, serials: &[String]) -> bool {
        if serials.is_empty() {
            return false;
        }
        let revoked = self.revoked.read();
        serials.iter().any(|serial| revoked.contains(serial))
    }

    pub fn set_revoked(&self, revoked: HashSet<String>) {
        *self.revoked.write() = revoked;
        self.revocations_loaded
            .store(true, std::sync::atomic::Ordering::Release);
    }

    pub fn load_cached_revocations(&self, path: &std::path::Path) -> bool {
        let Ok(bytes) = std::fs::read(path) else {
            return false;
        };
        let Ok(entries) = serde_json::from_slice::<Vec<String>>(&bytes) else {
            return false;
        };
        self.set_revoked(entries.into_iter().collect());
        true
    }

    pub fn save_cached_revocations(&self, path: &std::path::Path) -> std::io::Result<()> {
        use std::io::Write as _;
        let mut sorted: Vec<String> = self.revoked.read().iter().cloned().collect();
        sorted.sort();
        let encoded = serde_json::to_vec(&sorted).map_err(std::io::Error::other)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        let temp = path.with_extension(format!("tmp-{}", std::process::id()));
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&temp)?;
        file.write_all(&encoded)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)?;
        let _ = std::fs::File::open(parent).and_then(|d| d.sync_all());
        Ok(())
    }

    /// Replaces the revocation list with Google's current one. The previous
    /// list stays in use when the fetch fails.
    pub async fn refresh_revocations(&self, http: &reqwest::Client) -> Result<usize, String> {
        #[derive(serde::Deserialize)]
        struct Status {
            entries: std::collections::HashMap<String, serde_json::Value>,
        }
        const MAX_CRL_BYTES: usize = 16 << 20;
        let mut response = http
            .get(STATUS_URL)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|error| error.to_string())?;
        if response
            .content_length()
            .is_some_and(|len| len > MAX_CRL_BYTES as u64)
        {
            return Err("the attestation status list is too large".to_owned());
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|error| error.to_string())? {
            if body.len() + chunk.len() > MAX_CRL_BYTES {
                return Err("the attestation status list is too large".to_owned());
            }
            body.extend_from_slice(&chunk);
        }
        let status: Status = serde_json::from_slice(&body).map_err(|error| error.to_string())?;
        let revoked = status
            .entries
            .into_keys()
            .map(|serial| serial.trim_start_matches('0').to_ascii_lowercase())
            .collect::<HashSet<_>>();
        let count = revoked.len();
        self.set_revoked(revoked);
        Ok(count)
    }

    /// Verifies `chain` (DER, leaf first) for the device key `device_key`
    /// (DER `SubjectPublicKeyInfo`).
    pub fn verify(
        &self,
        chain: &[Vec<u8>],
        device_key: &[u8],
        now: OffsetDateTime,
    ) -> Result<AttestationResult, AttestationError> {
        self.verify_with_serials(chain, device_key, now)
            .map(|(result, _)| result)
    }

    /// Verifies an Android Keystore attestation chain and also returns the
    /// lowercase hex serial numbers of every certificate in the verified chain.
    pub fn verify_with_serials(
        &self,
        chain: &[Vec<u8>],
        device_key: &[u8],
        now: OffsetDateTime,
    ) -> Result<(AttestationResult, Vec<String>), AttestationError> {
        if chain.len() < 2 {
            return Err(AttestationError::invalid(
                "the key has no attestation certificate chain",
            ));
        }
        if self
            .require_loaded_revocations
            .load(std::sync::atomic::Ordering::Acquire)
            && !self
                .revocations_loaded
                .load(std::sync::atomic::Ordering::Acquire)
        {
            return Err(AttestationError::unavailable(
                "the Android attestation revocation list is still loading; retry shortly",
            ));
        }
        let certificates = chain
            .iter()
            .map(|der| x509::parse(der))
            .collect::<Result<Vec<_>, _>>()?;
        let leaf = &certificates[0];
        if leaf.public_key().raw != device_key {
            return Err(AttestationError::invalid(
                "the attestation certificate is for another key",
            ));
        }
        x509::verify_chain(&certificates, &self.anchors, now)?;
        {
            let revoked = self.revoked.read();
            if certificates
                .iter()
                .any(|certificate| revoked.contains(&x509::serial_hex(certificate)))
            {
                return Err(AttestationError::untrusted(
                    "an attestation certificate has been revoked",
                ));
            }
        }
        let extension = leaf
            .extensions()
            .iter()
            .find(|extension| extension.oid.to_id_string() == KEY_DESCRIPTION)
            .ok_or_else(|| {
                AttestationError::invalid("the leaf certificate has no key description")
            })?;
        let description = KeyDescription::parse(extension.value)
            .ok_or_else(|| AttestationError::invalid("the key description is malformed"))?;
        if description.attestation_level != description.key_level
            || !matches!(description.key_level, TRUSTED_ENVIRONMENT | STRONGBOX)
        {
            return Err(AttestationError::untrusted(
                "the key is not protected by the device's secure hardware",
            ));
        }
        if description.challenge != self.challenge {
            return Err(AttestationError::invalid(
                "the attestation challenge is not Porta's",
            ));
        }
        if description.origin != Some(ORIGIN_GENERATED) {
            return Err(AttestationError::untrusted(
                "the key was not generated in secure hardware",
            ));
        }
        if self.require_verified_boot {
            let Some(root_of_trust) = &description.root_of_trust else {
                return Err(AttestationError::untrusted(
                    "the attestation has no hardware root of trust",
                ));
            };
            if !root_of_trust.device_locked
                || root_of_trust.verified_boot_state != VERIFIED_BOOT_VERIFIED
                || root_of_trust.verified_boot_key.is_empty()
            {
                return Err(AttestationError::untrusted(
                    "the device bootloader is unlocked or verified boot failed",
                ));
            }
        }
        if !self.packages.is_empty()
            && !description
                .packages
                .iter()
                .any(|package| self.packages.contains(package))
        {
            return Err(AttestationError::untrusted(
                "the key does not belong to the Porta app",
            ));
        }
        if !self.signature_digests.is_empty()
            && !description
                .signature_digests
                .iter()
                .any(|digest| self.signature_digests.contains(digest))
        {
            return Err(AttestationError::untrusted(
                "the app signing certificate does not match Porta",
            ));
        }
        let cert_serials = certificates.iter().map(x509::serial_hex).collect();
        Ok((
            AttestationResult {
                platform: "android".to_owned(),
                level: if description.key_level == STRONGBOX {
                    "strongbox"
                } else {
                    "tee"
                }
                .to_owned(),
                vendor: description.brand.unwrap_or_default(),
            },
            cert_serials,
        ))
    }
}

impl Default for AndroidVerifier {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RootOfTrust {
    verified_boot_key: Vec<u8>,
    device_locked: bool,
    verified_boot_state: u64,
}

#[derive(Debug, Default)]
struct KeyDescription {
    attestation_level: u64,
    key_level: u64,
    challenge: Vec<u8>,
    /// From the hardware-enforced list.
    origin: Option<u64>,
    root_of_trust: Option<RootOfTrust>,
    packages: Vec<String>,
    signature_digests: Vec<Vec<u8>>,
    brand: Option<String>,
}

impl KeyDescription {
    fn parse(extension: &[u8]) -> Option<Self> {
        let (sequence, rest) = der::read(extension)?;
        if !rest.is_empty() || !sequence.is(UNIVERSAL, SEQUENCE) {
            return None;
        }
        let fields = sequence.children()?;
        if fields.len() < 8 || !fields[4].is(UNIVERSAL, OCTET_STRING) {
            return None;
        }
        let software = authorizations(&fields[6])?;
        let hardware = authorizations(&fields[7])?;
        let mut description = Self {
            attestation_level: fields[1].small_unsigned()?,
            key_level: fields[3].small_unsigned()?,
            challenge: fields[4].value.to_vec(),
            ..Self::default()
        };
        for (tag, value) in &hardware {
            match *tag {
                TAG_ORIGIN => description.origin = Some(value.small_unsigned()?),
                TAG_ROOT_OF_TRUST => {
                    description.root_of_trust = Some(parse_root_of_trust(value)?);
                }
                TAG_BRAND if value.is(UNIVERSAL, OCTET_STRING) => {
                    description.brand = std::str::from_utf8(value.value)
                        .ok()
                        .map(|brand| brand.chars().take(64).collect());
                }
                _ => {}
            }
        }
        // The application identity is usually software-enforced; hardware
        // RootOfTrust enforces that the OS providing it is locked and verified.
        for (tag, value) in software.iter().chain(&hardware) {
            if *tag == TAG_APPLICATION_ID && value.is(UNIVERSAL, OCTET_STRING) {
                let (packages, digests) = application_identity(value.value)?;
                description.packages.extend(packages);
                description.signature_digests.extend(digests);
            }
        }
        Some(description)
    }
}

/// The `[tag] EXPLICIT value` entries of an AuthorizationList.
fn authorizations<'a>(list: &Tlv<'a>) -> Option<Vec<(u32, Tlv<'a>)>> {
    if !list.is(UNIVERSAL, SEQUENCE) {
        return None;
    }
    list.children()?
        .into_iter()
        .map(|entry| {
            if entry.class != CONTEXT || !entry.constructed {
                return None;
            }
            let (value, rest) = der::read(entry.value)?;
            rest.is_empty().then_some((entry.tag, value))
        })
        .collect()
}

/// Hardware-enforced RootOfTrust sequence:
/// `SEQUENCE { verifiedBootKey OCTET STRING, deviceLocked BOOLEAN, verifiedBootState ENUMERATED, ... }`
fn parse_root_of_trust(tlv: &Tlv<'_>) -> Option<RootOfTrust> {
    if !tlv.is(UNIVERSAL, SEQUENCE) {
        return None;
    }
    let fields = tlv.children()?;
    if fields.len() < 3
        || !fields[0].is(UNIVERSAL, OCTET_STRING)
        || !fields[2].is(UNIVERSAL, ENUMERATED)
    {
        return None;
    }
    Some(RootOfTrust {
        verified_boot_key: fields[0].value.to_vec(),
        device_locked: fields[1].boolean()?,
        verified_boot_state: fields[2].small_unsigned()?,
    })
}

/// Package names and APK signing certificate SHA-256 digests in an
/// AttestationApplicationId.
fn application_identity(encoded: &[u8]) -> Option<(Vec<String>, Vec<Vec<u8>>)> {
    let (sequence, rest) = der::read(encoded)?;
    if !rest.is_empty() || !sequence.is(UNIVERSAL, SEQUENCE) {
        return None;
    }
    let fields = sequence.children()?;
    if fields.len() < 2 {
        return None;
    }
    let infos = fields.first().filter(|infos| infos.is(UNIVERSAL, SET))?;
    let packages = infos
        .children()?
        .iter()
        .map(|info| {
            let parts = info.children()?;
            let name = parts
                .first()
                .filter(|name| name.is(UNIVERSAL, OCTET_STRING))?;
            String::from_utf8(name.value.to_vec()).ok()
        })
        .collect::<Option<Vec<_>>>()?;
    let digests_set = fields.get(1).filter(|digests| digests.is(UNIVERSAL, SET))?;
    let signature_digests = digests_set
        .children()?
        .iter()
        .map(|entry| {
            entry
                .is(UNIVERSAL, OCTET_STRING)
                .then(|| entry.value.to_vec())
        })
        .collect::<Option<Vec<_>>>()?;
    Some((packages, signature_digests))
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::{TAG_APPLICATION_ID, TAG_ORIGIN, TAG_ROOT_OF_TRUST};
    use rcgen::{
        BasicConstraints, CertificateParams, CustomExtension, IsCa, Issuer, KeyPair,
        PublicKeyData as _, PKCS_ECDSA_P256_SHA256,
    };

    pub(crate) const TEST_SIGNATURE_DIGEST: [u8; 32] = [0xAB; 32];

    fn tlv(tag: &[u8], content: &[u8]) -> Vec<u8> {
        let mut out = tag.to_vec();
        match content.len() {
            length @ 0..=0x7F => out.push(length as u8),
            length @ 0x80..=0xFF => out.extend([0x81, length as u8]),
            length => out.extend([0x82, (length >> 8) as u8, length as u8]),
        }
        out.extend(content);
        out
    }

    /// `[tag] EXPLICIT` in the high-tag-number form Android uses.
    fn explicit(tag: u32, content: &[u8]) -> Vec<u8> {
        if tag < 31 {
            return tlv(&[0xA0 | tag as u8], content);
        }
        let mut identifier = vec![0xBF];
        let mut groups = vec![(tag & 0x7F) as u8];
        let mut rest = tag >> 7;
        while rest > 0 {
            groups.push(0x80 | (rest & 0x7F) as u8);
            rest >>= 7;
        }
        identifier.extend(groups.iter().rev());
        tlv(&identifier, content)
    }

    pub(crate) struct Key {
        pub level: u8,
        pub origin: u8,
        pub package: &'static str,
        pub signature_digest: &'static [u8],
        pub challenge: &'static [u8],
        pub include_root_of_trust: bool,
        pub device_locked: bool,
        pub verified_boot_state: u8,
        pub root_of_trust_in_software: bool,
    }

    fn key_description(key: &Key) -> Vec<u8> {
        let integer = |value: u8| tlv(&[0x02], &[value]);
        let boolean = |value: bool| tlv(&[0x01], &[if value { 0xFF } else { 0x00 }]);
        let enumerated = |value: u8| tlv(&[0x0A], &[value]);
        let application = tlv(
            &[0x30],
            &[
                tlv(
                    &[0x31],
                    &tlv(
                        &[0x30],
                        &[tlv(&[0x04], key.package.as_bytes()), integer(1)].concat(),
                    ),
                ),
                tlv(&[0x31], &tlv(&[0x04], key.signature_digest)),
            ]
            .concat(),
        );
        let root_of_trust = tlv(
            &[0x30],
            &[
                tlv(&[0x04], &[0x42; 32]),
                boolean(key.device_locked),
                enumerated(key.verified_boot_state),
                tlv(&[0x04], &[0x24; 32]),
            ]
            .concat(),
        );
        let mut software_fields = explicit(TAG_APPLICATION_ID, &tlv(&[0x04], &application));
        if key.include_root_of_trust && key.root_of_trust_in_software {
            software_fields.extend(explicit(TAG_ROOT_OF_TRUST, &root_of_trust));
        }
        let software = tlv(&[0x30], &software_fields);
        let mut hardware_fields = [
            explicit(1, &tlv(&[0x31], &integer(2))),
            explicit(2, &integer(3)),
            explicit(TAG_ORIGIN, &integer(key.origin)),
        ]
        .concat();
        if key.include_root_of_trust && !key.root_of_trust_in_software {
            hardware_fields.extend(explicit(TAG_ROOT_OF_TRUST, &root_of_trust));
        }
        let hardware = tlv(&[0x30], &hardware_fields);
        tlv(
            &[0x30],
            &[
                integer(100),
                enumerated(key.level),
                integer(100),
                enumerated(key.level),
                tlv(&[0x04], key.challenge),
                tlv(&[0x04], &[]),
                software,
                hardware,
            ]
            .concat(),
        )
    }

    /// A root, an intermediate and a certificate for `device` describing
    /// `key`: the chain, the device key and the root key, as DER.
    pub(crate) fn synthetic_for(key: &Key, device: &KeyPair) -> (Vec<Vec<u8>>, Vec<u8>, Vec<u8>) {
        let root_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut root = CertificateParams::new(Vec::<String>::new()).unwrap();
        root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let intermediate_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut intermediate = CertificateParams::new(Vec::<String>::new()).unwrap();
        intermediate.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let intermediate_certificate = intermediate
            .signed_by(&intermediate_key, &Issuer::from_params(&root, &root_key))
            .unwrap();
        let mut leaf = CertificateParams::new(Vec::<String>::new()).unwrap();
        leaf.custom_extensions = vec![CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17],
            key_description(key),
        )];
        let leaf_certificate = leaf
            .signed_by(
                device,
                &Issuer::from_params(&intermediate, &intermediate_key),
            )
            .unwrap();
        (
            vec![
                leaf_certificate.der().to_vec(),
                intermediate_certificate.der().to_vec(),
            ],
            device.subject_public_key_info(),
            root_key.subject_public_key_info(),
        )
    }

    pub(crate) const PORTA_STRONGBOX: Key = Key {
        level: 2,
        origin: 0,
        package: super::PACKAGE,
        signature_digest: &TEST_SIGNATURE_DIGEST,
        challenge: porta_wire::attestation::ANDROID_ATTESTATION_CHALLENGE,
        include_root_of_trust: true,
        device_locked: true,
        verified_boot_state: 0,
        root_of_trust_in_software: false,
    };
}

#[cfg(test)]
mod tests {
    use super::test_support::{synthetic_for, Key, PORTA_STRONGBOX, TEST_SIGNATURE_DIGEST};
    use super::*;
    use rcgen::{KeyPair, PublicKeyData as _, PKCS_ECDSA_P256_SHA256};

    /// A real production chain: an EC key in a TEE, under Google's RSA root.
    fn real_chain() -> Vec<Vec<u8>> {
        (0..4)
            .map(|index| {
                std::fs::read(format!(
                    "{}/tests/fixtures/android-attestation/ec-tee/cert{index}.der",
                    env!("CARGO_MANIFEST_DIR")
                ))
                .unwrap()
            })
            .collect()
    }

    fn description(chain: &[Vec<u8>]) -> KeyDescription {
        let leaf = x509::parse(&chain[0]).unwrap();
        let extension = leaf
            .extensions()
            .iter()
            .find(|extension| extension.oid.to_id_string() == KEY_DESCRIPTION)
            .unwrap();
        KeyDescription::parse(extension.value).unwrap()
    }

    /// A time when the real chain's intermediates are valid.
    fn when() -> OffsetDateTime {
        time::macros::datetime!(2026-11-24 00:00 UTC)
    }

    fn device_key(chain: &[Vec<u8>]) -> Vec<u8> {
        x509::parse(&chain[0]).unwrap().public_key().raw.to_vec()
    }

    #[test]
    fn a_real_device_chain_verifies_under_googles_roots() {
        let chain = real_chain();
        let parsed = description(&chain);
        assert_eq!(parsed.origin, Some(ORIGIN_GENERATED));
        assert!(!parsed.packages.is_empty());
        assert!(!parsed.signature_digests.is_empty());
        // This captured fixture comes from an unlocked test device
        // (deviceLocked = false, verifiedBootState = Unverified), so verified
        // boot enforcement must reject it.
        let rot = parsed.root_of_trust.as_ref().expect("hardware RootOfTrust");
        assert!(!rot.device_locked);
        assert_ne!(rot.verified_boot_state, VERIFIED_BOOT_VERIFIED);

        let strict_verifier = AndroidVerifier::with_policy(
            x509::anchors_from_pem(GOOGLE_ROOTS),
            parsed.packages.clone(),
            parsed.signature_digests.clone(),
            parsed.challenge.clone(),
            true,
        );
        assert!(strict_verifier
            .verify(&chain, &device_key(&chain), when())
            .is_err());

        // With verified boot check disabled for the unlocked fixture, the real
        // chain verifies when package + signing digest match, and fails if the
        // signing certificate digest differs.
        let verifier = AndroidVerifier::with_policy(
            x509::anchors_from_pem(GOOGLE_ROOTS),
            parsed.packages.clone(),
            parsed.signature_digests.clone(),
            parsed.challenge.clone(),
            false,
        );
        let result = verifier
            .verify(&chain, &device_key(&chain), when())
            .unwrap();
        assert_eq!(
            (result.platform.as_str(), result.level.as_str()),
            ("android", "tee")
        );
        // Without its copy of the root, the chain still anchors at the key.
        verifier
            .verify(&chain[..3], &device_key(&chain), when())
            .unwrap();

        let wrong_signer = AndroidVerifier::with_policy(
            x509::anchors_from_pem(GOOGLE_ROOTS),
            parsed.packages.clone(),
            vec![vec![0xFF; 32]],
            parsed.challenge.clone(),
            false,
        );
        assert!(wrong_signer
            .verify(&chain, &device_key(&chain), when())
            .is_err());

        // The evidence must describe this key, under Google's roots, now.
        let stranger = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        assert!(verifier
            .verify(&chain, &stranger.subject_public_key_info(), when())
            .is_err());
        let later = time::macros::datetime!(2030-01-01 00:00 UTC);
        assert!(verifier.verify(&chain, &device_key(&chain), later).is_err());
        let shuffled = vec![chain[0].clone(), chain[2].clone(), chain[1].clone()];
        assert!(verifier
            .verify(&shuffled, &device_key(&chain), when())
            .is_err());
        let elsewhere = AndroidVerifier::with_policy(
            vec![stranger.subject_public_key_info()],
            parsed.packages.clone(),
            parsed.signature_digests.clone(),
            parsed.challenge.clone(),
            false,
        );
        assert!(elsewhere
            .verify(&chain[..3], &device_key(&chain), when())
            .is_err());
        // Porta's own app, signing certificate, challenge, and verified boot are required by default.
        assert!(AndroidVerifier::new()
            .verify(&chain, &device_key(&chain), when())
            .is_err());

        let intermediate = x509::serial_hex(&x509::parse(&chain[1]).unwrap());
        verifier.set_revoked(HashSet::from([intermediate]));
        assert!(verifier
            .verify(&chain, &device_key(&chain), when())
            .is_err());
    }

    fn check(key: &Key) -> Result<AttestationResult, AttestationError> {
        let device = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let (chain, device, root) = synthetic_for(key, &device);
        AndroidVerifier::with_policy(
            vec![root],
            vec![PACKAGE.to_owned()],
            vec![TEST_SIGNATURE_DIGEST.to_vec()],
            porta_wire::attestation::ANDROID_ATTESTATION_CHALLENGE.to_vec(),
            true,
        )
        .verify(&chain, &device, OffsetDateTime::now_utc())
    }

    #[test]
    fn only_generated_hardware_keys_of_the_porta_app_count() {
        let result = check(&PORTA_STRONGBOX).unwrap();
        assert_eq!(result.level, "strongbox");
        assert_eq!(
            check(&Key {
                level: 1,
                ..PORTA_STRONGBOX
            })
            .unwrap()
            .level,
            "tee"
        );
        for (key, why) in [
            (
                Key {
                    level: 0,
                    ..PORTA_STRONGBOX
                },
                "a software key",
            ),
            (
                Key {
                    origin: 2,
                    ..PORTA_STRONGBOX
                },
                "an imported key",
            ),
            (
                Key {
                    package: "com.example.other",
                    ..PORTA_STRONGBOX
                },
                "another app's key",
            ),
            (
                Key {
                    signature_digest: &[0x11; 32],
                    ..PORTA_STRONGBOX
                },
                "a sideloaded app with a different signing certificate",
            ),
            (
                Key {
                    include_root_of_trust: false,
                    ..PORTA_STRONGBOX
                },
                "an attestation missing hardware RootOfTrust",
            ),
            (
                Key {
                    root_of_trust_in_software: true,
                    ..PORTA_STRONGBOX
                },
                "a software-only RootOfTrust outside hardwareEnforced",
            ),
            (
                Key {
                    device_locked: false,
                    ..PORTA_STRONGBOX
                },
                "an unlocked bootloader",
            ),
            (
                Key {
                    verified_boot_state: 2,
                    ..PORTA_STRONGBOX
                },
                "an unverified boot state",
            ),
            (
                Key {
                    challenge: b"replayed",
                    ..PORTA_STRONGBOX
                },
                "another challenge",
            ),
        ] {
            assert!(check(&key).is_err(), "{why} was accepted");
        }
    }

    #[test]
    fn both_published_google_roots_are_trusted() {
        assert_eq!(x509::anchors_from_pem(GOOGLE_ROOTS).len(), 2);
        assert_eq!(default_signature_digests().len(), 1);
    }
}
