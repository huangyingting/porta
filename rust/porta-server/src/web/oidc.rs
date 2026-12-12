//! OpenID Connect sign-in for administrators and users: the authorization
//! code flow with PKCE (S256) and a nonce. The ID token's signature (RS256,
//! RS384, ES256, or ES384 from the issuer's JWKS), issuer, audience, expiry and
//! nonce are verified before its verified email is mapped to an administrator
//! or, for users, to the account provisioned for it.

use aws_lc_rs::digest;
use aws_lc_rs::rand::SecureRandom;
use aws_lc_rs::signature::{self, UnparsedPublicKey};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use parking_lot::Mutex;
use serde::Deserialize;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use thiserror::Error;
use zeroize::Zeroizing;

const PENDING_LIFETIME: Duration = Duration::from_secs(600);
const MAX_PENDING: usize = 256;
const KEYS_REFRESH_INTERVAL: Duration = Duration::from_secs(60);
const KEYS_CACHE_MAX_AGE: Duration = Duration::from_secs(3600);
const CLOCK_SKEW: i64 = 60;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: Option<Zeroizing<String>>,
    pub redirect_url: String,
    /// Extra trusted CA for the issuer, for private identity providers.
    pub ca: Option<PathBuf>,
}

#[derive(Debug, Error)]
#[error("{0}")]
pub struct OidcError(String);

fn error(message: impl Into<String>) -> OidcError {
    OidcError(message.into())
}

#[derive(Clone, Debug, Deserialize)]
struct Metadata {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    token_endpoint_auth_methods_supported: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct Jwk {
    kty: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
}

#[derive(Deserialize)]
struct JwkSet {
    keys: Vec<Jwk>,
}

/// What a sign-in is for; both share the one registered redirect URL.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignInPurpose {
    Admin,
    User,
}

/// Output of starting an OIDC sign-in: the authorization URL and a random
/// browser-binding token stored in an HttpOnly cookie to prevent Login CSRF.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OidcStart {
    pub url: String,
    pub binding_token: String,
}

struct Pending {
    nonce: String,
    verifier: String,
    binding_token: String,
    purpose: SignInPurpose,
    created: Instant,
}

/// What a verified ID token says about the user.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OidcIdentity {
    pub subject: String,
    pub email: String,
    pub email_verified: bool,
}

pub struct OidcClient {
    config: OidcConfig,
    http: reqwest::Client,
    metadata: tokio::sync::Mutex<Option<Metadata>>,
    keys: tokio::sync::Mutex<Option<(Vec<Jwk>, Instant)>>,
    pending: Mutex<HashMap<String, Pending>>,
}

impl OidcClient {
    pub fn new(config: OidcConfig) -> Result<Self, OidcError> {
        let mut builder = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none());
        if let Some(path) = &config.ca {
            let pem = std::fs::read(path)
                .map_err(|failure| error(format!("read {}: {failure}", path.display())))?;
            let certificate = reqwest::Certificate::from_pem(&pem)
                .map_err(|failure| error(format!("parse {}: {failure}", path.display())))?;
            builder = builder.add_root_certificate(certificate);
        }
        let http = builder
            .build()
            .map_err(|failure| error(format!("create the OIDC HTTP client: {failure}")))?;
        Ok(Self {
            config,
            http,
            metadata: tokio::sync::Mutex::new(None),
            keys: tokio::sync::Mutex::new(None),
            pending: Mutex::new(HashMap::new()),
        })
    }

    /// The identity provider URL and browser-binding token that start a sign-in.
    pub async fn start(&self, purpose: SignInPurpose) -> Result<OidcStart, OidcError> {
        let metadata = self.metadata().await?;
        let state = random_token(16)?;
        let nonce = random_token(16)?;
        let verifier = random_token(32)?;
        let binding_token = random_token(16)?;
        let challenge =
            URL_SAFE_NO_PAD.encode(digest::digest(&digest::SHA256, verifier.as_bytes()));
        {
            let mut pending = self.pending.lock();
            pending.retain(|_, entry| entry.created.elapsed() < PENDING_LIFETIME);
            if pending.len() >= MAX_PENDING {
                return Err(error("too many sign-ins in progress; try again shortly"));
            }
            pending.insert(
                state.clone(),
                Pending {
                    nonce: nonce.clone(),
                    verifier,
                    binding_token: binding_token.clone(),
                    purpose,
                    created: Instant::now(),
                },
            );
        }
        let mut url = reqwest::Url::parse(&metadata.authorization_endpoint)
            .map_err(|failure| error(format!("invalid authorization endpoint: {failure}")))?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.config.client_id)
            .append_pair("redirect_uri", &self.config.redirect_url)
            .append_pair("scope", "openid email profile")
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256");
        Ok(OidcStart {
            url: url.into(),
            binding_token,
        })
    }

    /// Redeems the authorization `code` of the sign-in started with `state`,
    /// requiring the matching browser-binding cookie token to prevent Login CSRF.
    pub async fn finish(
        &self,
        code: &str,
        state: &str,
        binding_token: Option<&str>,
    ) -> Result<(OidcIdentity, SignInPurpose), OidcError> {
        use subtle::ConstantTimeEq as _;

        let pending = {
            let mut pending = self.pending.lock();
            match pending.get(state) {
                Some(entry) if entry.created.elapsed() < PENDING_LIFETIME => {
                    let provided = binding_token.unwrap_or_default().as_bytes();
                    let expected = entry.binding_token.as_bytes();
                    if provided.len() != expected.len() || !bool::from(provided.ct_eq(expected)) {
                        return Err(error(
                            "the sign-in session did not match this browser; start again",
                        ));
                    }
                    pending.remove(state)
                }
                Some(_) => {
                    pending.remove(state);
                    None
                }
                None => None,
            }
        }
        .ok_or_else(|| error("the sign-in expired or was already used; start again"))?;
        let metadata = self.metadata().await?;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.config.redirect_url.as_str()),
            ("code_verifier", pending.verifier.as_str()),
        ];
        let secret = self
            .config
            .client_secret
            .as_ref()
            .map(|secret| secret.to_string());
        let use_basic_auth = secret.is_some()
            && (metadata.token_endpoint_auth_methods_supported.is_empty()
                || metadata
                    .token_endpoint_auth_methods_supported
                    .iter()
                    .any(|m| m == "client_secret_basic"));
        if !use_basic_auth {
            form.push(("client_id", self.config.client_id.as_str()));
            if let Some(secret) = &secret {
                form.push(("client_secret", secret.as_str()));
            }
        }
        let body = form
            .iter()
            .map(|(name, value)| format!("{name}={}", form_component(value)))
            .collect::<Vec<_>>()
            .join("&");
        let mut req_builder = self
            .http
            .post(&metadata.token_endpoint)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Accept", "application/json");
        if use_basic_auth {
            if let Some(secret) = &secret {
                let encoded_creds = base64::engine::general_purpose::STANDARD.encode(format!(
                    "{}:{}",
                    form_component(&self.config.client_id),
                    form_component(secret)
                ));
                req_builder = req_builder.header("Authorization", format!("Basic {encoded_creds}"));
            }
        }
        let response = req_builder
            .body(body)
            .send()
            .await
            .map_err(|failure| error(format!("token request failed: {failure}")))?;
        if !response.status().is_success() {
            return Err(error(format!(
                "token endpoint returned {}",
                response.status()
            )));
        }
        #[derive(Deserialize)]
        struct TokenResponse {
            id_token: String,
        }
        let token: TokenResponse = json(response)
            .await
            .map_err(|failure| error(format!("invalid token response: {failure}")))?;
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let keys = self.keys(false).await?;
        let identity =
            match verify_id_token(&token.id_token, &keys, &self.config, &pending.nonce, now) {
                Err(KeyLookup::UnknownKey | KeyLookup::SignatureMismatch) => {
                    // The provider may have rotated its signing keys (including
                    // single-key issuers without `kid` or reusing `kid`). `keys(true)`
                    // rate-limits upstream JWKS refetches by KEYS_REFRESH_INTERVAL.
                    let keys = self.keys(true).await?;
                    verify_id_token(&token.id_token, &keys, &self.config, &pending.nonce, now)
                        .map_err(KeyLookup::into_error)
                }
                result => result.map_err(KeyLookup::into_error),
            }?;
        Ok((identity, pending.purpose))
    }

    async fn metadata(&self) -> Result<Metadata, OidcError> {
        let mut cached = self.metadata.lock().await;
        if let Some(metadata) = cached.as_ref() {
            return Ok(metadata.clone());
        }
        let url = format!(
            "{}/.well-known/openid-configuration",
            self.config.issuer.trim_end_matches('/')
        );
        let response = self
            .http
            .get(&url)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|failure| error(format!("discovery failed: {failure}")))?;
        let metadata: Metadata = json(response)
            .await
            .map_err(|failure| error(format!("invalid discovery document: {failure}")))?;
        if metadata.issuer.trim_end_matches('/') != self.config.issuer.trim_end_matches('/') {
            return Err(error("the discovery document names a different issuer"));
        }
        *cached = Some(metadata.clone());
        Ok(metadata)
    }

    async fn keys(&self, refresh: bool) -> Result<Vec<Jwk>, OidcError> {
        let mut cached = self.keys.lock().await;
        if let Some((keys, fetched)) = cached.as_ref() {
            let elapsed = fetched.elapsed();
            if (!refresh && elapsed < KEYS_CACHE_MAX_AGE)
                || (refresh && elapsed < KEYS_REFRESH_INTERVAL)
            {
                return Ok(keys.clone());
            }
        }
        let metadata = self.metadata().await?;
        let response = self
            .http
            .get(&metadata.jwks_uri)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(|failure| error(format!("could not fetch signing keys: {failure}")))?;
        let set: JwkSet = json(response)
            .await
            .map_err(|failure| error(format!("invalid signing keys: {failure}")))?;
        *cached = Some((set.keys.clone(), Instant::now()));
        Ok(set.keys)
    }
}

enum KeyLookup {
    UnknownKey,
    SignatureMismatch,
    Invalid(String),
}

impl KeyLookup {
    fn into_error(self) -> OidcError {
        match self {
            Self::UnknownKey => error("the ID token is signed with an unknown key"),
            Self::SignatureMismatch => error("the ID token signature is invalid"),
            Self::Invalid(message) => error(message),
        }
    }
}

fn invalid(message: impl Into<String>) -> KeyLookup {
    KeyLookup::Invalid(message.into())
}

fn verify_id_token(
    token: &str,
    keys: &[Jwk],
    config: &OidcConfig,
    nonce: &str,
    now: i64,
) -> Result<OidcIdentity, KeyLookup> {
    let parts = token.split('.').collect::<Vec<_>>();
    let [header, payload, signature] = parts.as_slice() else {
        return Err(invalid("the ID token is not a signed JWT"));
    };
    let decode = |part: &str| {
        URL_SAFE_NO_PAD
            .decode(part)
            .map_err(|_| invalid("invalid JWT encoding"))
    };
    #[derive(Deserialize)]
    struct Header {
        alg: String,
        #[serde(default)]
        kid: Option<String>,
    }
    let header: Header =
        serde_json::from_slice(&decode(header)?).map_err(|_| invalid("invalid JWT header"))?;
    enum JwtAlgorithm {
        Rsa(&'static signature::RsaParameters),
        Ec {
            curve: &'static str,
            coord_len: usize,
            algorithm: &'static signature::EcdsaVerificationAlgorithm,
        },
    }
    let jwt_alg = match header.alg.as_str() {
        "RS256" => JwtAlgorithm::Rsa(&signature::RSA_PKCS1_2048_8192_SHA256),
        "RS384" => JwtAlgorithm::Rsa(&signature::RSA_PKCS1_2048_8192_SHA384),
        "ES256" => JwtAlgorithm::Ec {
            curve: "P-256",
            coord_len: 32,
            algorithm: &signature::ECDSA_P256_SHA256_FIXED,
        },
        "ES384" => JwtAlgorithm::Ec {
            curve: "P-384",
            coord_len: 48,
            algorithm: &signature::ECDSA_P384_SHA384_FIXED,
        },
        other => return Err(invalid(format!("unsupported ID token algorithm {other}"))),
    };
    let kty = match jwt_alg {
        JwtAlgorithm::Rsa(_) => "RSA",
        JwtAlgorithm::Ec { .. } => "EC",
    };
    let candidates = keys
        .iter()
        .filter(|key| key.kty == kty)
        .filter(|key| header.kid.is_none() || key.kid == header.kid)
        .collect::<Vec<_>>();
    let key = match candidates.as_slice() {
        [key] => *key,
        [] => return Err(KeyLookup::UnknownKey),
        _ => return Err(invalid("the ID token's signing key is ambiguous")),
    };
    let message = format!("{}.{}", parts[0], parts[1]);
    let signature = decode(signature)?;
    let verified = match jwt_alg {
        JwtAlgorithm::Rsa(algorithm) => {
            let (Some(n), Some(e)) = (&key.n, &key.e) else {
                return Err(invalid("incomplete RSA signing key"));
            };
            signature::RsaPublicKeyComponents {
                n: decode(n)?,
                e: decode(e)?,
            }
            .verify(algorithm, message.as_bytes(), &signature)
            .is_ok()
        }
        JwtAlgorithm::Ec {
            curve,
            coord_len,
            algorithm,
        } => {
            let (Some(crv), Some(x), Some(y)) = (key.crv.as_deref(), &key.x, &key.y) else {
                return Err(invalid("unsupported EC signing key"));
            };
            if crv != curve {
                return Err(invalid(
                    "EC signing key curve does not match token algorithm",
                ));
            }
            let x = decode(x)?;
            let y = decode(y)?;
            if x.len() != coord_len || y.len() != coord_len {
                return Err(invalid("invalid EC signing key coordinates"));
            }
            let mut point = Vec::with_capacity(1 + coord_len * 2);
            point.push(0x04);
            point.extend(x);
            point.extend(y);
            UnparsedPublicKey::new(algorithm, point)
                .verify(message.as_bytes(), &signature)
                .is_ok()
        }
    };
    if !verified {
        return Err(KeyLookup::SignatureMismatch);
    }
    #[derive(Deserialize)]
    struct Claims {
        iss: String,
        sub: String,
        aud: serde_json::Value,
        #[serde(default)]
        azp: Option<String>,
        exp: i64,
        #[serde(default)]
        iat: Option<i64>,
        #[serde(default)]
        nonce: Option<String>,
        #[serde(default)]
        email: Option<String>,
        #[serde(default)]
        email_verified: Option<serde_json::Value>,
    }
    let claims: Claims = serde_json::from_slice(&decode(payload)?)
        .map_err(|_| invalid("invalid ID token claims"))?;
    if claims.iss.trim_end_matches('/') != config.issuer.trim_end_matches('/') {
        return Err(invalid("the ID token comes from another issuer"));
    }
    let audiences = match &claims.aud {
        serde_json::Value::String(audience) => vec![audience.as_str()],
        serde_json::Value::Array(values) => values
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect(),
        _ => Vec::new(),
    };
    if !audiences.contains(&config.client_id.as_str())
        || (audiences.len() > 1 && claims.azp.as_deref() != Some(config.client_id.as_str()))
    {
        return Err(invalid("the ID token is for another client"));
    }
    if claims.exp + CLOCK_SKEW < now || claims.iat.is_some_and(|issued| issued - CLOCK_SKEW > now) {
        return Err(invalid("the ID token has expired"));
    }
    if claims.nonce.as_deref() != Some(nonce) {
        return Err(invalid("the ID token does not belong to this sign-in"));
    }
    Ok(OidcIdentity {
        subject: claims.sub,
        email: claims.email.unwrap_or_default().to_ascii_lowercase(),
        email_verified: matches!(claims.email_verified, Some(serde_json::Value::Bool(true)))
            || matches!(&claims.email_verified, Some(serde_json::Value::String(value)) if value == "true"),
    })
}

async fn json<T: serde::de::DeserializeOwned>(
    mut response: reqwest::Response,
) -> Result<T, String> {
    const MAX_OIDC_RESPONSE_BYTES: usize = 1 << 20;
    if response
        .content_length()
        .is_some_and(|len| len > MAX_OIDC_RESPONSE_BYTES as u64)
    {
        return Err("OIDC response exceeds 1 MiB limit".to_owned());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| err.to_string())? {
        if body.len() + chunk.len() > MAX_OIDC_RESPONSE_BYTES {
            return Err("OIDC response exceeds 1 MiB limit".to_owned());
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|failure| failure.to_string())
}

fn form_component(value: &str) -> String {
    let mut output = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            output.push(char::from(byte));
        } else {
            output.push_str(&format!("%{byte:02X}"));
        }
    }
    output
}

fn random_token(bytes: usize) -> Result<String, OidcError> {
    let mut value = vec![0_u8; bytes];
    aws_lc_rs::rand::SystemRandom::new()
        .fill(&mut value)
        .map_err(|_| error("could not generate a random value"))?;
    Ok(URL_SAFE_NO_PAD.encode(value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

    fn config() -> OidcConfig {
        OidcConfig {
            issuer: "https://id.example".into(),
            client_id: "porta".into(),
            client_secret: None,
            redirect_url: "https://vpn.example/auth/oidc/callback".into(),
            ca: None,
        }
    }

    fn sign(key: &EcdsaKeyPair, kid: &str, claims: serde_json::Value) -> String {
        let header =
            URL_SAFE_NO_PAD.encode(serde_json::json!({"alg": "ES256", "kid": kid}).to_string());
        let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
        let message = format!("{header}.{payload}");
        let signature = key
            .sign(&aws_lc_rs::rand::SystemRandom::new(), message.as_bytes())
            .unwrap();
        format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
    }

    #[test]
    fn id_tokens_are_checked_for_signature_issuer_audience_expiry_and_nonce() {
        let document = EcdsaKeyPair::generate_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &aws_lc_rs::rand::SystemRandom::new(),
        )
        .unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, document.as_ref()).unwrap();
        let point = key.public_key().as_ref();
        let jwk = Jwk {
            kty: "EC".into(),
            kid: Some("k1".into()),
            n: None,
            e: None,
            crv: Some("P-256".into()),
            x: Some(URL_SAFE_NO_PAD.encode(&point[1..33])),
            y: Some(URL_SAFE_NO_PAD.encode(&point[33..65])),
        };
        let now = 1_900_000_000;
        let claims = serde_json::json!({
            "iss": "https://id.example", "sub": "user-1", "aud": "porta", "exp": now + 300,
            "iat": now, "nonce": "n1", "email": "Alice@Example.com", "email_verified": true,
        });
        let identity = verify_id_token(
            &sign(&key, "k1", claims.clone()),
            std::slice::from_ref(&jwk),
            &config(),
            "n1",
            now,
        )
        .ok()
        .unwrap();
        assert_eq!(identity.email, "alice@example.com");
        assert!(identity.email_verified);

        let mutate = |field: &str, value: serde_json::Value| {
            let mut claims = claims.clone();
            claims[field] = value;
            claims
        };
        for (claims, nonce) in [
            (mutate("iss", "https://evil.example".into()), "n1"),
            (mutate("aud", "other".into()), "n1"),
            (mutate("aud", serde_json::json!(["porta", "other"])), "n1"),
            (mutate("exp", (now - 120).into()), "n1"),
            (claims.clone(), "n2"),
        ] {
            assert!(verify_id_token(
                &sign(&key, "k1", claims),
                std::slice::from_ref(&jwk),
                &config(),
                nonce,
                now
            )
            .is_err());
        }
        // An unknown key ID asks for a key refresh; a tampered token fails.
        assert!(matches!(
            verify_id_token(
                &sign(&key, "k2", claims.clone()),
                std::slice::from_ref(&jwk),
                &config(),
                "n1",
                now
            ),
            Err(KeyLookup::UnknownKey)
        ));
        let token = sign(&key, "k1", claims);
        let mut parts = token.split('.').map(str::to_owned).collect::<Vec<_>>();
        parts[1] = URL_SAFE_NO_PAD.encode(
            serde_json::json!({"iss": "https://id.example", "sub": "admin", "aud": "porta", "exp": now + 300, "nonce": "n1"})
                .to_string(),
        );
        assert!(matches!(
            verify_id_token(&parts.join("."), &[jwk], &config(), "n1", now),
            Err(KeyLookup::SignatureMismatch)
        ));
    }

    #[test]
    fn verifies_es384_p384_id_tokens_and_rejects_curve_mismatches() {
        use aws_lc_rs::signature::ECDSA_P384_SHA384_FIXED_SIGNING;

        let rng = aws_lc_rs::rand::SystemRandom::new();
        let p384_doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng).unwrap();
        let p384_key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, p384_doc.as_ref()).unwrap();
        let point = p384_key.public_key().as_ref();
        assert_eq!(point.len(), 1 + 48 * 2);
        let p384_jwk = Jwk {
            kty: "EC".into(),
            kid: Some("k-p384".into()),
            n: None,
            e: None,
            crv: Some("P-384".into()),
            x: Some(URL_SAFE_NO_PAD.encode(&point[1..49])),
            y: Some(URL_SAFE_NO_PAD.encode(&point[49..97])),
        };
        let now = 1_900_000_000;
        let claims = serde_json::json!({
            "iss": "https://id.example",
            "sub": "user-384",
            "aud": "porta",
            "exp": now + 300,
            "iat": now,
            "nonce": "n384",
            "email": "Bob@Example.com",
            "email_verified": true,
        });
        let header = URL_SAFE_NO_PAD
            .encode(serde_json::json!({"alg": "ES384", "kid": "k-p384"}).to_string());
        let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
        let message = format!("{header}.{payload}");
        let sig = p384_key.sign(&rng, message.as_bytes()).unwrap();
        let token = format!("{message}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()));

        let identity = verify_id_token(
            &token,
            std::slice::from_ref(&p384_jwk),
            &config(),
            "n384",
            now,
        )
        .ok()
        .unwrap();
        assert_eq!(identity.subject, "user-384");
        assert_eq!(identity.email, "bob@example.com");

        // Reject ES256 header paired with a P-384 JWK.
        let wrong_alg_token = sign(&p384_key, "k-p384", claims);
        assert!(matches!(
            verify_id_token(&wrong_alg_token, &[p384_jwk], &config(), "n384", now),
            Err(KeyLookup::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn oidc_binding_token_blocks_login_csrf_without_consuming_state() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let rng = aws_lc_rs::rand::SystemRandom::new();
        let document =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, document.as_ref()).unwrap();
        let point = key.public_key().as_ref();
        let jwk = Jwk {
            kty: "EC".into(),
            kid: Some("k1".into()),
            n: None,
            e: None,
            crv: Some("P-256".into()),
            x: Some(URL_SAFE_NO_PAD.encode(&point[1..33])),
            y: Some(URL_SAFE_NO_PAD.encode(&point[33..65])),
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let token_addr = listener.local_addr().unwrap();

        let client = OidcClient::new(config()).unwrap();
        *client.metadata.lock().await = Some(Metadata {
            issuer: "https://id.example".into(),
            authorization_endpoint: "https://id.example/authorize".into(),
            token_endpoint: format!("http://{token_addr}/token"),
            jwks_uri: "https://id.example/jwks".into(),
            token_endpoint_auth_methods_supported: Vec::new(),
        });
        *client.keys.lock().await = Some((vec![jwk], Instant::now()));

        let start = client.start(SignInPurpose::Admin).await.unwrap();
        assert!(!start.binding_token.is_empty());
        let parsed = reqwest::Url::parse(&start.url).unwrap();
        let state = parsed
            .query_pairs()
            .find_map(|(k, v)| (k == "state").then(|| v.into_owned()))
            .unwrap();
        let nonce = parsed
            .query_pairs()
            .find_map(|(k, v)| (k == "nonce").then(|| v.into_owned()))
            .unwrap();

        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let id_token = sign(
            &key,
            "k1",
            serde_json::json!({
                "iss": "https://id.example",
                "sub": "admin-1",
                "aud": "porta",
                "exp": now + 300,
                "iat": now,
                "nonce": nonce,
                "email": "Admin@Example.com",
                "email_verified": true,
            }),
        );
        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0_u8; 2048];
                let _ = stream.read(&mut buf).await;
                let body = serde_json::json!({ "id_token": id_token }).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        // Missing or mismatched browser-binding cookie is rejected without burning pending state.
        let missing = client.finish("code-1", &state, None).await.unwrap_err();
        assert!(missing.to_string().contains("did not match this browser"));
        assert!(client.pending.lock().contains_key(&state));

        let mismatched = client
            .finish("code-1", &state, Some("attacker-cookie"))
            .await
            .unwrap_err();
        assert!(mismatched
            .to_string()
            .contains("did not match this browser"));
        assert!(client.pending.lock().contains_key(&state));

        // Matching cookie redeems and consumes the pending state once.
        let (identity, purpose) = client
            .finish("code-1", &state, Some(&start.binding_token))
            .await
            .unwrap();
        assert_eq!(purpose, SignInPurpose::Admin);
        assert_eq!(identity.email, "admin@example.com");
        assert!(!client.pending.lock().contains_key(&state));
        let _ = server.await;

        // Replay with the same state fails.
        let replay = client
            .finish("code-1", &state, Some(&start.binding_token))
            .await
            .unwrap_err();
        assert!(replay.to_string().contains("expired or was already used"));
    }
}
