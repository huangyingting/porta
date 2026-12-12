//! Certificate chain checks shared by the Android and TPM verifiers. The
//! chains are not TLS chains (no names, no extended key usage), so they are
//! verified directly: each certificate's signature against the next one's
//! key, ending at a configured trust anchor.

use aws_lc_rs::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use time::OffsetDateTime;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer as _;
use x509_parser::x509::SubjectPublicKeyInfo;

use super::AttestationError;

pub fn parse(der: &[u8]) -> Result<X509Certificate<'_>, AttestationError> {
    match X509Certificate::from_der(der) {
        Ok(([], certificate)) => Ok(certificate),
        _ => Err(AttestationError::invalid("a certificate is not valid DER")),
    }
}

/// Whether `certificate` carries a valid signature by `issuer`.
pub fn signed_by(certificate: &X509Certificate<'_>, issuer: &SubjectPublicKeyInfo<'_>) -> bool {
    let Some(algorithm) = algorithm(
        &certificate.signature_algorithm.algorithm.to_id_string(),
        issuer,
    ) else {
        return false;
    };
    UnparsedPublicKey::new(algorithm, issuer.subject_public_key.data.as_ref())
        .verify(
            certificate.tbs_certificate.as_ref(),
            certificate.signature_value.data.as_ref(),
        )
        .is_ok()
}

fn algorithm(
    signature: &str,
    issuer: &SubjectPublicKeyInfo<'_>,
) -> Option<&'static dyn VerificationAlgorithm> {
    let curve = issuer
        .algorithm
        .parameters
        .as_ref()
        .and_then(|parameters| parameters.as_oid().ok())
        .map(|oid| oid.to_id_string());
    let key = issuer.algorithm.algorithm.to_id_string();
    Some(match (key.as_str(), curve.as_deref(), signature) {
        ("1.2.840.10045.2.1", Some("1.2.840.10045.3.1.7"), "1.2.840.10045.4.3.2") => {
            &signature::ECDSA_P256_SHA256_ASN1
        }
        ("1.2.840.10045.2.1", Some("1.2.840.10045.3.1.7"), "1.2.840.10045.4.3.3") => {
            &signature::ECDSA_P256_SHA384_ASN1
        }
        ("1.2.840.10045.2.1", Some("1.3.132.0.34"), "1.2.840.10045.4.3.2") => {
            &signature::ECDSA_P384_SHA256_ASN1
        }
        ("1.2.840.10045.2.1", Some("1.3.132.0.34"), "1.2.840.10045.4.3.3") => {
            &signature::ECDSA_P384_SHA384_ASN1
        }
        ("1.2.840.113549.1.1.1", _, "1.2.840.113549.1.1.11") => {
            &signature::RSA_PKCS1_2048_8192_SHA256
        }
        ("1.2.840.113549.1.1.1", _, "1.2.840.113549.1.1.12") => {
            &signature::RSA_PKCS1_2048_8192_SHA384
        }
        ("1.2.840.113549.1.1.1", _, "1.2.840.113549.1.1.13") => {
            &signature::RSA_PKCS1_2048_8192_SHA512
        }
        _ => return None,
    })
}

pub fn valid_at(certificate: &X509Certificate<'_>, now: OffsetDateTime) -> bool {
    let validity = certificate.validity();
    validity.not_before.to_datetime() <= now && now <= validity.not_after.to_datetime()
}

/// The serial number as lowercase hex without leading zeros, as Google's
/// attestation status list writes it.
pub fn serial_hex(certificate: &X509Certificate<'_>) -> String {
    let encoded = hex::encode(certificate.raw_serial());
    let trimmed = encoded.trim_start_matches('0');
    if trimmed.is_empty() {
        "0".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Whether a certificate may sign others: a CA in basic constraints.
pub fn is_ca(certificate: &X509Certificate<'_>) -> bool {
    matches!(certificate.basic_constraints(), Ok(Some(constraints)) if constraints.value.ca)
}

/// Recognized extensions on issuing CA certificates. Any critical extension
/// outside this set (including `NameConstraints`, which we do not evaluate)
/// must cause path validation to fail per RFC 5280 §4.2.
fn supported_ca_extension_oid(oid: &str) -> bool {
    matches!(
        oid,
        "2.5.29.14" // SubjectKeyIdentifier
            | "2.5.29.15" // KeyUsage
            | "2.5.29.17" // SubjectAlternativeName
            | "2.5.29.19" // BasicConstraints
            | "2.5.29.31" // CRLDistributionPoints
            | "2.5.29.32" // CertificatePolicies
            | "2.5.29.35" // AuthorityKeyIdentifier
            | "2.5.29.37" // ExtendedKeyUsage
            | "1.3.6.1.5.5.7.1.1" // AuthorityInfoAccess
    )
}

/// Checks that `chain` (leaf first) links up to one of `anchors`, given as
/// DER `SubjectPublicKeyInfo`, and that every certificate after the leaf
/// is a valid CA at `now`. The chain may end with the anchor's own
/// certificate, whose dates are not checked: the key is what is trusted.
pub fn verify_chain(
    chain: &[X509Certificate<'_>],
    anchors: &[Vec<u8>],
    now: OffsetDateTime,
) -> Result<(), AttestationError> {
    let Some(last) = chain.last() else {
        return Err(AttestationError::invalid("the certificate chain is empty"));
    };
    for pair in chain.windows(2) {
        // The signature binds each link; names may differ in encoding.
        let (certificate, issuer) = (&pair[0], &pair[1]);
        if !signed_by(certificate, issuer.public_key()) {
            return Err(AttestationError::invalid(
                "a certificate is not signed by the next one in the chain",
            ));
        }
    }
    let anchored_by_last = anchors
        .iter()
        .any(|anchor| anchor.as_slice() == last.public_key().raw);
    if anchored_by_last && chain.len() == 1 {
        return Err(AttestationError::invalid(
            "the certificate chain has no leaf certificate",
        ));
    }
    if !valid_at(&chain[0], now) {
        return Err(AttestationError::invalid(
            "the attestation certificate is expired or not yet valid",
        ));
    }
    let issuers = if anchored_by_last {
        &chain[1..chain.len() - 1]
    } else {
        let anchor_signed = anchors.iter().any(|anchor| {
            SubjectPublicKeyInfo::from_der(anchor)
                .ok()
                .is_some_and(|(_, key)| signed_by(last, &key))
        });
        if !anchor_signed {
            return Err(AttestationError::untrusted(
                "the certificate chain does not end at a trusted root",
            ));
        }
        &chain[1..]
    };
    for (offset, issuer) in issuers.iter().enumerate() {
        let issuer_index = offset + 1;
        let Ok(Some(constraints)) = issuer.basic_constraints() else {
            return Err(AttestationError::invalid(
                "an issuing certificate is not a certificate authority",
            ));
        };
        if !constraints.value.ca {
            return Err(AttestationError::invalid(
                "an issuing certificate is not a certificate authority",
            ));
        }
        if let Some(max_path_len) = constraints.value.path_len_constraint {
            let subordinate_cas = chain[1..issuer_index]
                .iter()
                .filter(|sub| sub.subject() != sub.issuer())
                .count();
            if subordinate_cas > usize::try_from(max_path_len).unwrap_or(usize::MAX) {
                return Err(AttestationError::invalid(
                    "an issuing certificate exceeds its path length constraint",
                ));
            }
        }
        match issuer.key_usage() {
            Ok(Some(ku)) if !ku.value.key_cert_sign() => {
                return Err(AttestationError::invalid(
                    "an issuing certificate is not permitted to sign certificates",
                ));
            }
            Err(_) => {
                return Err(AttestationError::invalid(
                    "an issuing certificate has a malformed key usage extension",
                ));
            }
            Ok(_) => {}
        }
        if issuer
            .extensions()
            .iter()
            .any(|ext| ext.critical && !supported_ca_extension_oid(&ext.oid.to_id_string()))
        {
            return Err(AttestationError::invalid(
                "an issuing certificate has an unsupported critical extension",
            ));
        }
        if !valid_at(issuer, now) {
            return Err(AttestationError::invalid(
                "an issuing certificate is expired or not yet valid",
            ));
        }
    }
    Ok(())
}

/// The DER `SubjectPublicKeyInfo` of each PEM certificate in `pem`.
pub fn anchors_from_pem(pem: &str) -> Vec<Vec<u8>> {
    x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes())
        .filter_map(Result::ok)
        .filter_map(|pem| {
            parse(&pem.contents)
                .ok()
                .map(|certificate| certificate.public_key().raw.to_vec())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PublicKeyData,
        PKCS_ECDSA_P256_SHA256,
    };

    #[test]
    fn verify_chain_rejects_root_only_single_cert_and_expired_leaf() {
        let root_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut root_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root_cert = root_params.self_signed(&root_key).unwrap();
        let root_der = root_cert.der().to_vec();
        let anchor = root_key.subject_public_key_info();
        let now = OffsetDateTime::now_utc();

        let parsed_root = parse(&root_der).unwrap();
        assert!(verify_chain(&[parsed_root], std::slice::from_ref(&anchor), now).is_err());

        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut leaf_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        leaf_params.not_before = now - time::Duration::days(10);
        leaf_params.not_after = now - time::Duration::days(1);
        let expired_leaf = leaf_params
            .signed_by(&leaf_key, &Issuer::from_params(&root_params, &root_key))
            .unwrap();
        let expired_der = expired_leaf.der().to_vec();
        let chain = [parse(&expired_der).unwrap(), parse(&root_der).unwrap()];
        assert!(verify_chain(&chain, std::slice::from_ref(&anchor), now).is_err());

        // Intermediate with pathLenConstraint=0 cannot sign a sub-CA that signs a leaf.
        let ca1_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca1_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca1_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "CA1");
        ca1_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let ca1_cert = ca1_params
            .signed_by(&ca1_key, &Issuer::from_params(&root_params, &root_key))
            .unwrap();
        let ca2_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca2_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca2_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "CA2");
        ca2_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        let ca2_cert = ca2_params
            .signed_by(&ca2_key, &Issuer::from_params(&ca1_params, &ca1_key))
            .unwrap();
        let valid_leaf_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        let leaf_via_ca2 = valid_leaf_params
            .signed_by(&leaf_key, &Issuer::from_params(&ca2_params, &ca2_key))
            .unwrap();
        let deep_chain = [
            parse(leaf_via_ca2.der()).unwrap(),
            parse(ca2_cert.der()).unwrap(),
            parse(ca1_cert.der()).unwrap(),
            parse(&root_der).unwrap(),
        ];
        assert!(verify_chain(&deep_chain, std::slice::from_ref(&anchor), now).is_err());

        // Intermediate CA with KeyUsage omitting keyCertSign is rejected.
        let bad_ku_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut bad_ku_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        bad_ku_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        bad_ku_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        let bad_ku_cert = bad_ku_params
            .signed_by(&bad_ku_key, &Issuer::from_params(&root_params, &root_key))
            .unwrap();
        let leaf_via_bad_ku = CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .signed_by(&leaf_key, &Issuer::from_params(&bad_ku_params, &bad_ku_key))
            .unwrap();
        let bad_ku_chain = [
            parse(leaf_via_bad_ku.der()).unwrap(),
            parse(bad_ku_cert.der()).unwrap(),
            parse(&root_der).unwrap(),
        ];
        assert!(verify_chain(&bad_ku_chain, &[anchor], now).is_err());
    }
}
