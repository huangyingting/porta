//! Privileged in-process Porta self-service portal client (`POST /access`,
//! `GET /portal/api/account`, `DELETE /portal/api/devices/{id}`, and cleanup
//! `POST /portal/logout`).
//!
//! Allows Linux `porta-clientd` and Windows `PortaClient` Service to serve
//! in-app Account & Devices management without ever returning plaintext access
//! tokens over local IPC.

use std::time::Duration;

use rustls::pki_types::ServerName;
use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

const PORTAL_TIMEOUT: Duration = Duration::from_secs(12);
const MAX_RESPONSE_BYTES: usize = 512 * 1024;
const PORTAL_COOKIE_PREFIX: &str = "porta_session=";

#[derive(Debug)]
struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

#[derive(Debug)]
struct PortalEndpoint<'a> {
    origin: String,
    host: String,
    port: u16,
    thumbprint: Option<&'a str>,
}

fn normalize_https_origin<'a>(
    raw: &str,
    thumbprint: Option<&'a str>,
) -> Result<PortalEndpoint<'a>, String> {
    let parsed = Url::parse(raw.trim()).map_err(|_| "Gateway URL is invalid.".to_owned())?;
    if parsed.scheme() != "https" {
        return Err("Portal requests require an HTTPS gateway URL.".to_owned());
    }
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "Gateway URL is missing a host.".to_owned())?
        .to_owned();
    let port = parsed.port().unwrap_or(443);
    let authority = if port == 443 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    Ok(PortalEndpoint {
        origin: format!("https://{authority}"),
        host,
        port,
        thumbprint,
    })
}

async fn send_https_request(
    endpoint: &PortalEndpoint<'_>,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Result<HttpResponse, String> {
    let tls_cfg = crate::tls::config(
        None,
        endpoint.thumbprint.filter(|s| !s.trim().is_empty()),
        false,
    )
    .map_err(|e| format!("TLS setup failed: {e}"))?;
    let host_header = if endpoint.port == 443 {
        endpoint.host.clone()
    } else {
        format!("{}:{}", endpoint.host, endpoint.port)
    };
    let server_name = ServerName::try_from(endpoint.host.trim_matches(['[', ']']).to_owned())
        .map_err(|_| format!("Invalid gateway hostname: {}", endpoint.host))?;

    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nOrigin: {}\r\nConnection: close\r\nAccept: application/json\r\n",
        endpoint.origin
    );
    for (k, v) in extra_headers {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("\r\n");

    let work = async {
        let tcp = TcpStream::connect((endpoint.host.trim_matches(['[', ']']), endpoint.port))
            .await
            .map_err(|e| format!("Could not connect to gateway: {e}"))?;
        let mut tls = TlsConnector::from(tls_cfg)
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("TLS handshake failed: {e}"))?;
        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("Failed to write request headers: {e}"))?;
        if !body.is_empty() {
            tls.write_all(body)
                .await
                .map_err(|e| format!("Failed to write request body: {e}"))?;
        }
        tls.flush()
            .await
            .map_err(|e| format!("Failed to flush request: {e}"))?;

        let mut raw = Vec::new();
        let mut limited = tls.take((MAX_RESPONSE_BYTES + 1) as u64);
        limited
            .read_to_end(&mut raw)
            .await
            .map_err(|e| format!("Failed to read portal response: {e}"))?;
        if raw.len() > MAX_RESPONSE_BYTES {
            return Err("Portal response exceeded maximum allowed size.".to_owned());
        }
        parse_http_response(&raw)
    };

    tokio::time::timeout(PORTAL_TIMEOUT, work)
        .await
        .map_err(|_| "Gateway portal request timed out.".to_owned())?
}

fn parse_http_response(raw: &[u8]) -> Result<HttpResponse, String> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "Malformed HTTP response from gateway.".to_owned())?;
    let header_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| "Non-UTF-8 HTTP response headers.".to_owned())?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "Empty HTTP status line.".to_owned())?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| "Malformed HTTP status code.".to_owned())?;

    let mut headers = Vec::new();
    let mut is_chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            let val = value.trim().to_owned();
            if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            headers.push((key, val));
        }
    }

    let raw_body = &raw[header_end + 4..];
    let body = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn decode_chunked_body(mut data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
            return Err("Truncated chunked HTTP response.".to_owned());
        };
        let size_line = std::str::from_utf8(&data[..pos])
            .map_err(|_| "Invalid chunk header.".to_owned())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len =
            usize::from_str_radix(size_line, 16).map_err(|_| "Invalid chunk size.".to_owned())?;
        data = &data[pos + 2..];
        if chunk_len == 0 {
            break;
        }
        if data.len() < chunk_len + 2 || out.len() + chunk_len > MAX_RESPONSE_BYTES {
            return Err("Malformed or oversized chunked HTTP response.".to_owned());
        }
        out.extend_from_slice(&data[..chunk_len]);
        data = &data[chunk_len + 2..];
    }
    Ok(out)
}

fn extract_portal_cookie(headers: &[(String, String)]) -> Option<String> {
    for (name, value) in headers {
        if name == "set-cookie" {
            let pair = value.split(';').next().unwrap_or("").trim();
            if pair.starts_with(PORTAL_COOKIE_PREFIX) {
                return Some(pair.to_owned());
            }
        }
    }
    None
}

fn url_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char);
            }
            other => {
                out.push_str(&format!("%{other:02X}"));
            }
        }
    }
    out
}

async fn sign_in_cookie(endpoint: &PortalEndpoint<'_>, token: &str) -> Result<String, String> {
    let trimmed_token = token.trim();
    if trimmed_token.is_empty() {
        return Err("Profile has no stored access token.".to_owned());
    }
    let form = format!("token={}", url_encode_component(trimmed_token));
    let res = send_https_request(
        endpoint,
        "POST",
        "/access",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        form.as_bytes(),
    )
    .await?;
    if !(200..400).contains(&res.status) {
        return Err(format!("Portal sign-in failed (HTTP {}).", res.status));
    }
    extract_portal_cookie(&res.headers)
        .ok_or_else(|| "Gateway rejected the access token or did not set porta_session.".to_owned())
}

async fn sign_out_cookie(endpoint: &PortalEndpoint<'_>, cookie: &str) {
    let _ = send_https_request(
        endpoint,
        "POST",
        "/portal/logout",
        &[("Cookie", cookie)],
        &[],
    )
    .await;
}

/// Fetches the signed-in client's self-service account & enrolled devices JSON
/// (`GET /portal/api/account`), then immediately logs out the temporary portal
/// session so browser sessions are never evicted.
pub async fn fetch_account(
    raw_origin: &str,
    token: &str,
    thumbprint: Option<&str>,
) -> Result<Value, String> {
    let endpoint = normalize_https_origin(raw_origin, thumbprint)?;
    let cookie = sign_in_cookie(&endpoint, token).await?;
    let result = send_https_request(
        &endpoint,
        "GET",
        "/portal/api/account",
        &[("Cookie", cookie.as_str())],
        &[],
    )
    .await;
    sign_out_cookie(&endpoint, &cookie).await;

    let res = result?;
    if res.status != 200 {
        return Err(format!("Account lookup failed (HTTP {}).", res.status));
    }
    let parsed: Value = serde_json::from_slice(&res.body)
        .map_err(|_| "Gateway returned invalid account JSON.".to_owned())?;
    if !parsed.is_object() {
        return Err("Gateway returned unexpected account response.".to_owned());
    }
    Ok(parsed)
}

/// Removes an enrolled device (`DELETE /portal/api/devices/{id}`) using a
/// short-lived portal session, then logs out the temporary session.
pub async fn forget_device(
    raw_origin: &str,
    token: &str,
    device_id: &str,
    thumbprint: Option<&str>,
) -> Result<(), String> {
    let trimmed_id = device_id.trim();
    if trimmed_id.is_empty() {
        return Err("Device ID is required.".to_owned());
    }
    let endpoint = normalize_https_origin(raw_origin, thumbprint)?;
    let cookie = sign_in_cookie(&endpoint, token).await?;
    let path = format!("/portal/api/devices/{}", url_encode_component(trimmed_id));
    let result = send_https_request(
        &endpoint,
        "DELETE",
        &path,
        &[("Cookie", cookie.as_str())],
        &[],
    )
    .await;
    sign_out_cookie(&endpoint, &cookie).await;

    let res = result?;
    if res.status >= 400 {
        let msg = serde_json::from_slice::<Value>(&res.body)
            .ok()
            .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_owned))
            .unwrap_or_else(|| format!("Could not remove device (HTTP {}).", res.status));
        return Err(msg);
    }
    Ok(())
}

/// Parses and validates a `POST /v1/portal-ticket` JSON response body.
///
/// Requires `"scope": "downloads"` so privileged desktop daemons/services
/// never return a legacy over-scoped full-access invitation link over
/// unprivileged local IPC.
fn parse_portal_ticket_response(raw: &[u8], expected_origin: &str) -> Result<String, String> {
    let parsed: Value = serde_json::from_slice(raw)
        .map_err(|_| "Gateway returned invalid portal ticket JSON.".to_owned())?;
    if parsed.get("scope").and_then(Value::as_str) != Some("downloads") {
        return Err("unsupported".to_owned());
    }
    let url = parsed
        .get("url")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or_default();
    let expected_prefix = format!("{expected_origin}/join#invite=");
    if !url.starts_with(&expected_prefix) || url.len() <= expected_prefix.len() {
        return Err("Gateway returned an unexpected portal download URL.".to_owned());
    }
    Ok(url.to_owned())
}

/// Requests a short-lived, strictly download-only `/join#invite=<ticket>`
/// portal URL (`POST /v1/portal-ticket`) using the profile's stored Bearer
/// token.
pub async fn request_portal_ticket(
    raw_origin: &str,
    token: &str,
    thumbprint: Option<&str>,
) -> Result<String, String> {
    let trimmed_token = token.trim();
    if trimmed_token.is_empty() {
        return Err("Profile has no stored access token.".to_owned());
    }
    let endpoint = normalize_https_origin(raw_origin, thumbprint)?;
    let auth = format!("Bearer {trimmed_token}");
    let res = send_https_request(
        &endpoint,
        "POST",
        "/v1/portal-ticket",
        &[("Authorization", auth.as_str())],
        &[],
    )
    .await?;
    if res.status == 404 {
        return Err("unsupported".to_owned());
    }
    if res.status != 200 {
        return Err(format!(
            "Authenticated download link request failed (HTTP {}).",
            res.status
        ));
    }
    parse_portal_ticket_response(&res.body, &endpoint.origin)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_portal_cookie_matches_only_porta_session() {
        let headers = vec![
            (
                "set-cookie".to_owned(),
                "__cf_bm=abc123; Path=/; HttpOnly".to_owned(),
            ),
            (
                "set-cookie".to_owned(),
                "porta_session=real_sess_tok; Path=/; HttpOnly; Secure".to_owned(),
            ),
        ];
        assert_eq!(
            extract_portal_cookie(&headers).as_deref(),
            Some("porta_session=real_sess_tok")
        );
        let unrelated = vec![("set-cookie".to_owned(), "__cf_bm=abc; Path=/".to_owned())];
        assert_eq!(extract_portal_cookie(&unrelated), None);
    }

    #[test]
    fn decode_chunked_body_parses_valid_chunks() {
        let raw = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_body(raw).unwrap(), b"Wikipedia");
    }

    #[test]
    fn portal_ticket_response_requires_downloads_scope() {
        let ok = br#"{"url":"https://gw.example/join#invite=abc123","expires_in":900,"scope":"downloads"}"#;
        assert_eq!(
            parse_portal_ticket_response(ok, "https://gw.example").unwrap(),
            "https://gw.example/join#invite=abc123"
        );
        let legacy_unscoped =
            br#"{"url":"https://gw.example/join#invite=abc123","expires_in":900}"#;
        assert_eq!(
            parse_portal_ticket_response(legacy_unscoped, "https://gw.example").unwrap_err(),
            "unsupported"
        );
        let wrong_scope = br#"{"url":"https://gw.example/join#invite=abc123","scope":"client"}"#;
        assert_eq!(
            parse_portal_ticket_response(wrong_scope, "https://gw.example").unwrap_err(),
            "unsupported"
        );
        let wrong_origin =
            br#"{"url":"https://evil.example/join#invite=abc123","scope":"downloads"}"#;
        assert!(parse_portal_ticket_response(wrong_origin, "https://gw.example").is_err());
    }
}
