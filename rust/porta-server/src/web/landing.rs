use super::session::{RequestContext, Response};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

pub const ROBOTS_TEXT: &str = "User-agent: *\nDisallow: /\n";
pub const ROBOTS_DIRECTIVES: &str = "noindex, nofollow, noarchive, nosnippet, noimageindex";
pub const MAX_LANDING_TEMPLATE_SIZE: u64 = 1 << 20;
pub const MAX_CAMOUFLAGE_RESPONSE_BYTES: usize = 4 << 20;
pub const WEB_FONT_PATH: &str = "/assets/mona-sans.woff2";
pub const PORTA_MARK_PATH: &str = "/assets/porta-mark.svg";
pub const FAVICON_PATH: &str = "/favicon.ico";

const LANDING_HTML: &str = include_str!("../../assets/landing.html");
const LANDING_ACCESS_HTML: &str = include_str!("../../assets/landing-access.html");
const LANDING_EDITORIAL_HTML: &str = include_str!("../../assets/landing-editorial.html");
const LANDING_GRID_HTML: &str = include_str!("../../assets/landing-grid.html");
const LANDING_GALLERY_HTML: &str = include_str!("../../assets/landing-gallery.html");
const LANDING_MINIMAL_HTML: &str = include_str!("../../assets/landing-minimal.html");
const MONA_SANS: &[u8] = include_bytes!("../../assets/MonaSans.woff2");
const PORTA_MARK: &[u8] = include_bytes!("../../assets/porta-mark.svg");

type IndexSelector = Arc<dyn Fn(usize) -> usize + Send + Sync>;

#[derive(Clone)]
pub struct LandingTemplateSet {
    pages: Arc<Vec<String>>,
    selector: Option<IndexSelector>,
    uses_bundled_font: bool,
    uses_bundled_mark: bool,
}

impl LandingTemplateSet {
    pub fn new(pages: Vec<String>) -> Self {
        let uses_bundled_font = pages.iter().any(|p| p.contains(WEB_FONT_PATH));
        let uses_bundled_mark = pages.iter().any(|p| p.contains(PORTA_MARK_PATH));
        Self {
            pages: Arc::new(pages),
            selector: None,
            uses_bundled_font,
            uses_bundled_mark,
        }
    }

    #[cfg(test)]
    fn with_selector(pages: Vec<String>, selector: IndexSelector) -> Self {
        let uses_bundled_font = pages.iter().any(|p| p.contains(WEB_FONT_PATH));
        let uses_bundled_mark = pages.iter().any(|p| p.contains(PORTA_MARK_PATH));
        Self {
            pages: Arc::new(pages),
            selector: Some(selector),
            uses_bundled_font,
            uses_bundled_mark,
        }
    }

    pub fn pages(&self) -> &[String] {
        &self.pages
    }

    pub fn select_page(&self) -> &str {
        assert!(!self.pages.is_empty(), "landing template set is empty");
        if self.pages.len() == 1 {
            return &self.pages[0];
        }
        let index = self.selector.as_ref().map_or_else(
            || rand::random_range(0..self.pages.len()),
            |select| select(self.pages.len()) % self.pages.len(),
        );
        &self.pages[index]
    }
}

/// Live HTTP(S) reverse-proxy decoy (`--camouflage-upstream`) that makes
/// unauthenticated HTTP/1.1, HTTP/2, and HTTP/3 active probes (GFW, Censys,
/// Shodan) receive authentic content, status codes, and assets from a real
/// website instead of static bundled templates.
#[derive(Clone)]
pub struct CamouflageProxy {
    base_origin: String,
    upstream_bare_host: String,
    client: reqwest::Client,
}

fn normalize_bare_host(host: &str) -> String {
    let trimmed = host.trim().trim_end_matches('.').to_ascii_lowercase();
    trimmed
        .strip_prefix("www.")
        .map(str::to_owned)
        .unwrap_or(trimmed)
}

/// Rewrites absolute `Location` / `Content-Location` URLs pointing back at the
/// decoy upstream (including scheme `http`/`https`, default/explicit port, or
/// `www.` host aliases) into relative `/path?query#fragment` targets so active
/// censors never observe the upstream origin domain in redirect headers.
pub fn rewrite_camouflage_redirect(
    raw_location: &str,
    base_origin: &str,
    upstream_bare_host: &str,
) -> String {
    if let Some(rel) = raw_location.strip_prefix(base_origin) {
        if rel.is_empty() {
            return "/".to_owned();
        }
        if rel.starts_with('/') {
            return rel.to_owned();
        }
    }
    let candidate = if raw_location.starts_with("//") {
        format!("https:{raw_location}")
    } else if raw_location.starts_with("http://") || raw_location.starts_with("https://") {
        raw_location.to_owned()
    } else {
        return raw_location.to_owned();
    };
    if let Ok(parsed) = reqwest::Url::parse(&candidate) {
        if let Some(host) = parsed.host_str() {
            if !upstream_bare_host.is_empty() && normalize_bare_host(host) == upstream_bare_host {
                let mut rel = parsed.path().to_owned();
                if rel.is_empty() {
                    rel.push('/');
                }
                if let Some(q) = parsed.query() {
                    rel.push('?');
                    rel.push_str(q);
                }
                if let Some(frag) = parsed.fragment() {
                    rel.push('#');
                    rel.push_str(frag);
                }
                return rel;
            }
        }
    }
    raw_location.to_owned()
}

impl CamouflageProxy {
    pub fn new(origin: impl Into<String>) -> Result<Self, String> {
        let trimmed = origin.into().trim().trim_end_matches('/').to_owned();
        let parsed = reqwest::Url::parse(&trimmed)
            .map_err(|err| format!("invalid camouflage upstream URL: {err}"))?;
        let Some(host) = parsed.host_str() else {
            return Err("camouflage upstream must be an HTTP(S) origin".to_owned());
        };
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err("camouflage upstream must be an HTTP(S) origin".to_owned());
        }
        let upstream_bare_host = normalize_bare_host(host);
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(6))
            .pool_max_idle_per_host(8)
            .build()
            .map_err(|err| format!("build camouflage HTTP client: {err}"))?;
        Ok(Self {
            base_origin: trimmed,
            upstream_bare_host,
            client,
        })
    }

    async fn forward(&self, request: &RequestContext) -> Option<Response> {
        let method = match request.method.as_str() {
            "GET" => reqwest::Method::GET,
            "HEAD" => reqwest::Method::HEAD,
            "OPTIONS" => reqwest::Method::OPTIONS,
            _ => return None,
        };
        let clean_path = if request.path.starts_with('/') && !request.path.starts_with("//") {
            request.path.as_str()
        } else {
            "/"
        };
        let mut target = format!("{}{}", self.base_origin, clean_path);
        if !request.query.is_empty() {
            target.push('?');
            target.push_str(&request.query);
        }
        let mut builder = self.client.request(method, &target);
        builder = builder.header(reqwest::header::ACCEPT_ENCODING, "identity");
        for forwarded_header in [
            "accept",
            "accept-language",
            "user-agent",
            "if-none-match",
            "if-modified-since",
            "range",
        ] {
            if let Some(value) = request.header(forwarded_header) {
                builder = builder.header(forwarded_header, value);
            }
        }
        let mut upstream = match builder.send().await {
            Ok(res) => res,
            Err(error) => {
                tracing::debug!(%error, %target, "camouflage upstream unreachable; falling back to local template");
                return None;
            }
        };
        let status = upstream.status().as_u16();
        let mut body = Vec::new();
        if request.method != "HEAD" {
            while let Ok(Some(chunk)) = upstream.chunk().await {
                if body.len().saturating_add(chunk.len()) > MAX_CAMOUFLAGE_RESPONSE_BYTES {
                    tracing::debug!(%target, "camouflage upstream response exceeded 4 MiB cap");
                    return None;
                }
                body.extend_from_slice(&chunk);
            }
        }
        let mut response = Response::new(status);
        for (name, value) in upstream.headers() {
            let Ok(val_str) = value.to_str() else {
                continue;
            };
            match name.as_str() {
                "content-type" | "cache-control" | "etag" | "last-modified" | "expires"
                | "vary" | "content-language" | "accept-ranges" | "content-range" | "allow" => {
                    response.set_header(name.as_str(), val_str);
                }
                "location" | "content-location" => {
                    let rewritten = rewrite_camouflage_redirect(
                        val_str,
                        &self.base_origin,
                        &self.upstream_bare_host,
                    );
                    let header_name = if name.as_str() == "location" {
                        "Location"
                    } else {
                        "Content-Location"
                    };
                    response.set_header(header_name, rewritten);
                }
                _ => {}
            }
        }
        if request.method == "HEAD" {
            if let Some(len) = upstream
                .headers()
                .get(reqwest::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
            {
                response.set_header("Content-Length", len);
            }
        } else {
            response.set_header("Content-Length", body.len().to_string());
            response.body = body;
        }
        Some(response)
    }
}

pub fn bundled_landing_templates() -> LandingTemplateSet {
    LandingTemplateSet::new(vec![
        LANDING_HTML.to_owned(),
        LANDING_ACCESS_HTML.to_owned(),
        LANDING_EDITORIAL_HTML.to_owned(),
        LANDING_GRID_HTML.to_owned(),
        LANDING_GALLERY_HTML.to_owned(),
        LANDING_MINIMAL_HTML.to_owned(),
    ])
}

pub fn load_landing_template_set(
    directory: impl AsRef<Path>,
) -> Result<LandingTemplateSet, String> {
    let directory = directory.as_ref();
    if directory.as_os_str().is_empty() {
        return Ok(bundled_landing_templates());
    }
    let mut entries = fs::read_dir(directory)
        .map_err(|error| format!("read landing template directory: {error}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("read landing template directory: {error}"))?;
    entries.sort_by_key(|entry| entry.file_name());
    let mut pages = Vec::new();
    for entry in entries {
        let file_type = entry.file_type().map_err(|error| {
            format!("inspect landing template {:?}: {error}", entry.file_name())
        })?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !file_type.is_file()
            || !name
                .rsplit_once('.')
                .is_some_and(|(_, extension)| extension.eq_ignore_ascii_case("html"))
        {
            continue;
        }
        let metadata = entry
            .metadata()
            .map_err(|error| format!("inspect landing template \"{name}\": {error}"))?;
        if metadata.len() > MAX_LANDING_TEMPLATE_SIZE {
            return Err(format!(
                "landing template \"{name}\" exceeds the 1 MiB limit"
            ));
        }
        let content = fs::read(entry.path())
            .map_err(|error| format!("read landing template \"{name}\": {error}"))?;
        if content.len() as u64 > MAX_LANDING_TEMPLATE_SIZE {
            return Err(format!(
                "landing template \"{name}\" exceeds the 1 MiB limit"
            ));
        }
        let content = String::from_utf8(content)
            .map_err(|_| format!("landing template \"{name}\" is not valid UTF-8"))?;
        if content.trim().is_empty() {
            return Err(format!("landing template \"{name}\" is empty"));
        }
        pages.push(content);
    }
    if pages.is_empty() {
        Ok(bundled_landing_templates())
    } else {
        Ok(LandingTemplateSet::new(pages))
    }
}

pub struct LandingSite {
    pub enabled: bool,
    pub templates: LandingTemplateSet,
    pub camouflage: Option<CamouflageProxy>,
    pub public_portal_disabled: bool,
}

impl LandingSite {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            templates: bundled_landing_templates(),
            camouflage: None,
            public_portal_disabled: false,
        }
    }

    pub fn with_templates(enabled: bool, templates: LandingTemplateSet) -> Self {
        Self {
            enabled,
            templates,
            camouflage: None,
            public_portal_disabled: false,
        }
    }

    pub fn with_camouflage(mut self, camouflage: Option<CamouflageProxy>) -> Self {
        self.camouflage = camouflage;
        self
    }

    pub fn with_public_portal_disabled(mut self, disabled: bool) -> Self {
        self.public_portal_disabled = disabled;
        self
    }

    /// Returns `true` when an active-probing decoy (`--camouflage-upstream`) is
    /// enabled on the public listener.
    pub fn has_camouflage(&self) -> bool {
        self.enabled && self.camouflage.is_some()
    }

    fn allows_bundled_asset(&self, request: &RequestContext) -> bool {
        if self.public_portal_disabled {
            return false;
        }
        if self.camouflage.is_some() {
            return false;
        }
        if has_portal_context(request) {
            return true;
        }
        match request.path.as_str() {
            WEB_FONT_PATH => self.templates.uses_bundled_font,
            PORTA_MARK_PATH | FAVICON_PATH => self.templates.uses_bundled_mark,
            _ => false,
        }
    }

    pub async fn handle_async(&self, request: &RequestContext) -> Option<Response> {
        if self.allows_bundled_asset(request) {
            if let Some(response) = serve_asset(request) {
                return Some(response);
            }
        }
        if is_operational_path(&request.path) && !self.enabled {
            return Some(Response::not_found());
        }
        if self.enabled {
            if let Some(proxy) = &self.camouflage {
                let tunnel_post = request.path == crate::transport::session::TUNNEL_PATH
                    && !request.is_get_or_head();
                if !tunnel_post {
                    if let Some(response) = proxy.forward(request).await {
                        return Some(response);
                    }
                }
            }
        }
        self.handle(request)
    }

    pub fn handle(&self, request: &RequestContext) -> Option<Response> {
        if request.path == "/robots.txt" && request.is_get_or_head() {
            let mut response = Response::text(
                200,
                "text/plain; charset=utf-8",
                ROBOTS_TEXT.as_bytes().to_vec(),
            );
            set_crawler_policy(&mut response);
            response.set_header("Cache-Control", "public, max-age=300");
            return Some(response.without_body_for_head(request));
        }
        if self.allows_bundled_asset(request) {
            if let Some(response) = serve_asset(request) {
                return Some(response);
            }
        }
        if is_operational_path(&request.path) {
            if self.enabled && request.is_get_or_head() {
                return Some(landing_response(request, self.templates.select_page()));
            }
            return Some(Response::not_found());
        }
        if !self.enabled || !request.is_get_or_head() {
            return None;
        }
        Some(landing_response(request, self.templates.select_page()))
    }
}

fn has_portal_context(request: &RequestContext) -> bool {
    if request.header("cookie").is_some_and(|cookie| {
        cookie.contains("porta_session=") || cookie.contains("porta_admin_session=")
    }) {
        return true;
    }
    request.header("referer").is_some_and(|referer| {
        ["/portal", "/access", "/join", "/admin"]
            .iter()
            .any(|path| referer.contains(path))
    })
}

pub fn is_operational_path(path: &str) -> bool {
    matches!(path, "/healthz" | "/readyz" | "/metrics")
}

pub fn serve_asset(request: &RequestContext) -> Option<Response> {
    let (content_type, content) = match request.path.as_str() {
        WEB_FONT_PATH => ("font/woff2", MONA_SANS),
        PORTA_MARK_PATH | FAVICON_PATH => ("image/svg+xml", PORTA_MARK),
        _ => return None,
    };
    if !request.is_get_or_head() {
        return Some(Response::not_found());
    }
    let mut response = Response::text(200, content_type, content.to_vec());
    response.set_header("Cache-Control", "public, max-age=31536000, immutable");
    response.set_header("X-Content-Type-Options", "nosniff");
    response.set_header("Content-Length", content.len().to_string());
    Some(response.without_body_for_head(request))
}

pub fn set_crawler_policy(response: &mut Response) {
    response.set_header("X-Robots-Tag", ROBOTS_DIRECTIVES);
}

fn landing_response(request: &RequestContext, content: &str) -> Response {
    let mut response = Response::html(200, content.as_bytes().to_vec());
    set_crawler_policy(&mut response);
    response.set_header(
        "Content-Security-Policy",
        "default-src 'none'; style-src 'unsafe-inline'; font-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    );
    response.set_header("Referrer-Policy", "no-referrer");
    response.set_header("X-Content-Type-Options", "nosniff");
    response.set_header("Cache-Control", "no-store");
    response.without_body_for_head(request)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn bundled_pool_has_six_distinct_responsive_pages() {
        let templates = bundled_landing_templates();
        assert_eq!(templates.pages().len(), 6);
        let mut seen = std::collections::HashSet::new();
        for page in templates.pages() {
            for required in [
                "<title>Porta",
                "<h1>",
                "src=\"/assets/porta-mark.svg\"",
                "href=\"/access\"",
                "font-family:\"Mona Sans\"",
                "@media",
                ROBOTS_DIRECTIVES,
            ] {
                assert!(page.contains(required), "missing {required}");
            }
            for forbidden in [
                "network",
                "vpn",
                "gateway",
                "tunnel",
                "http/3",
                "self-hosted",
            ] {
                assert!(!page.to_ascii_lowercase().contains(forbidden));
            }
            assert!(seen.insert(page));
        }
    }

    #[test]
    fn selection_and_public_headers_match_go_behavior() {
        let call = Arc::new(AtomicUsize::new(0));
        let selection = Arc::clone(&call);
        let templates = LandingTemplateSet::with_selector(
            vec!["first".into(), "second".into()],
            Arc::new(move |limit| selection.fetch_add(1, Ordering::Relaxed) % limit),
        );
        let site = LandingSite::with_templates(true, templates);
        for expected in ["first", "second", "first"] {
            let response = site.handle(&RequestContext::new("GET", "/")).unwrap();
            assert_eq!(response.status, 200);
            assert_eq!(response.body, expected.as_bytes());
            assert_eq!(response.header("Cache-Control"), Some("no-store"));
            assert_eq!(response.header("X-Robots-Tag"), Some(ROBOTS_DIRECTIVES));
        }
    }

    #[test]
    fn custom_templates_are_sorted_limited_and_validated() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("b.html"), "<h1>second</h1>").unwrap();
        fs::write(directory.path().join("a.HTML"), "<h1>first</h1>").unwrap();
        fs::write(directory.path().join("notes.txt"), "ignored").unwrap();
        let templates = load_landing_template_set(directory.path()).unwrap();
        assert!(templates.pages()[0].contains("first"));
        assert!(templates.pages()[1].contains("second"));

        let empty = tempfile::tempdir().unwrap();
        fs::write(empty.path().join("empty.html"), " \n").unwrap();
        assert!(load_landing_template_set(empty.path())
            .err()
            .unwrap()
            .contains("is empty"));

        let oversized = tempfile::tempdir().unwrap();
        fs::write(
            oversized.path().join("large.html"),
            vec![0_u8; MAX_LANDING_TEMPLATE_SIZE as usize + 1],
        )
        .unwrap();
        assert!(load_landing_template_set(oversized.path())
            .err()
            .unwrap()
            .contains("exceeds the 1 MiB limit"));
    }

    #[test]
    fn robots_assets_and_operational_concealment_are_always_handled() {
        let disabled = LandingSite::new(false);
        assert_eq!(
            disabled
                .handle(&RequestContext::new("GET", "/robots.txt"))
                .unwrap()
                .body,
            ROBOTS_TEXT.as_bytes()
        );
        assert_eq!(
            disabled
                .handle(&RequestContext::new("GET", "/healthz"))
                .unwrap()
                .status,
            404
        );
        assert!(disabled.handle(&RequestContext::new("GET", "/")).is_none());
        let font = disabled
            .handle(&RequestContext::new("HEAD", WEB_FONT_PATH))
            .unwrap();
        assert_eq!(font.status, 200);
        assert!(font.body.is_empty());
        let expected_length = MONA_SANS.len().to_string();
        assert_eq!(
            font.header("Content-Length"),
            Some(expected_length.as_str())
        );
    }

    #[test]
    fn custom_templates_suppress_unauthenticated_porta_asset_fingerprints() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(
            directory.path().join("index.html"),
            "<!doctype html><title>Studio</title><h1>Notes</h1>",
        )
        .unwrap();
        let templates = load_landing_template_set(directory.path()).unwrap();
        let site = LandingSite::with_templates(true, templates);

        for asset_path in [PORTA_MARK_PATH, FAVICON_PATH, WEB_FONT_PATH] {
            let probe = site
                .handle(&RequestContext::new("GET", asset_path))
                .unwrap();
            assert_eq!(probe.status, 200);
            assert!(
                probe
                    .header("Content-Type")
                    .unwrap_or_default()
                    .starts_with("text/html"),
                "unauthenticated probe of {asset_path} must not leak Porta SVG/font"
            );
            assert_ne!(probe.body, PORTA_MARK);
            assert_ne!(probe.body, MONA_SANS);
        }

        let mut authed = RequestContext::new("GET", PORTA_MARK_PATH);
        authed
            .headers
            .insert("cookie".to_owned(), "porta_session=tok123".to_owned());
        let icon = site.handle(&authed).unwrap();
        assert_eq!(icon.status, 200);
        assert_eq!(icon.body, PORTA_MARK);
    }

    #[tokio::test]
    async fn camouflage_proxy_forwards_probes_rewrites_redirects_and_preserves_tunnel_post() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let decoy_addr = listener.local_addr().unwrap();
        let decoy_origin = format!("http://{decoy_addr}");
        let origin_for_server = decoy_origin.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let origin = origin_for_server.clone();
                tokio::spawn(async move {
                    let mut buf = [0_u8; 2048];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or_default();
                    let response = if first_line.starts_with("GET /old ") {
                        format!(
                            "HTTP/1.1 302 Found\r\nLocation: {origin}/welcome\r\nSet-Cookie: leak=1\r\nAlt-Svc: h3=\":443\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        )
                    } else {
                        let body = format!("decoy:{first_line}");
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nETag: \"decoy-v1\"\r\nSet-Cookie: tracking=1\r\nAlt-Svc: h3=\":9999\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                    };
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        });

        let proxy = CamouflageProxy::new(&decoy_origin).unwrap();
        let site = LandingSite::new(true).with_camouflage(Some(proxy));

        // Unauthenticated probes to /, /assets/porta-mark.svg, and /healthz all see the live decoy.
        for path in ["/", PORTA_MARK_PATH, "/healthz", "/blog/post"] {
            let res = site
                .handle_async(&RequestContext::new("GET", path))
                .await
                .unwrap();
            assert_eq!(res.status, 200);
            assert!(
                String::from_utf8_lossy(&res.body).starts_with(&format!("decoy:GET {path} ")),
                "unexpected body for {path}: {:?}",
                String::from_utf8_lossy(&res.body)
            );
            assert_eq!(res.header("etag"), Some("\"decoy-v1\""));
            assert!(res.header("set-cookie").is_none());
            assert!(res.header("alt-svc").is_none());
        }

        // Redirects to the decoy origin are rewritten to relative paths on the gateway domain.
        let redirect = site
            .handle_async(&RequestContext::new("GET", "/old"))
            .await
            .unwrap();
        assert_eq!(redirect.status, 302);
        assert_eq!(redirect.header("location"), Some("/welcome"));

        // Native HTTP/2 POST /v1/tunnel is never hijacked by the camouflage proxy.
        assert!(site
            .handle_async(&RequestContext::new(
                "POST",
                crate::transport::session::TUNNEL_PATH
            ))
            .await
            .is_none());

        // Closed decoy falls back gracefully to local landing templates.
        let dead_port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let fallback_site = LandingSite::new(true).with_camouflage(Some(
            CamouflageProxy::new(format!("http://127.0.0.1:{dead_port}")).unwrap(),
        ));
        let fallback = fallback_site
            .handle_async(&RequestContext::new("GET", "/"))
            .await
            .unwrap();
        assert_eq!(fallback.status, 200);
        assert!(String::from_utf8_lossy(&fallback.body).contains("<title>Porta"));

        // Spoofed Cookie / Referer headers cannot leak bundled Porta SVG/font assets under camouflage or --disable-public-portal.
        let mut spoofed_asset = RequestContext::new("GET", PORTA_MARK_PATH);
        spoofed_asset
            .headers
            .insert("cookie".to_owned(), "porta_session=forged".to_owned());
        spoofed_asset
            .headers
            .insert("referer".to_owned(), "https://localhost/admin".to_owned());
        let camo_asset = site.handle_async(&spoofed_asset).await.unwrap();
        assert_ne!(camo_asset.body, PORTA_MARK);
        assert!(String::from_utf8_lossy(&camo_asset.body).starts_with("decoy:GET "));

        let portal_disabled_site = LandingSite::new(true).with_public_portal_disabled(true);
        let portal_disabled_asset = portal_disabled_site.handle(&spoofed_asset).unwrap();
        assert_ne!(portal_disabled_asset.body, PORTA_MARK);

        // Redirect rewriting sanitizes scheme, default port, and www. host aliases of the decoy origin.
        assert_eq!(
            rewrite_camouflage_redirect(
                "https://www.example.org/docs/guide?lang=zh#top",
                "http://example.org",
                "example.org"
            ),
            "/docs/guide?lang=zh#top"
        );
        assert_eq!(
            rewrite_camouflage_redirect(
                "//example.org/blog/",
                "https://www.example.org",
                "example.org"
            ),
            "/blog/"
        );
        assert_eq!(
            rewrite_camouflage_redirect(
                "https://cdn.other-domain.net/file.zip",
                "https://www.example.org",
                "example.org"
            ),
            "https://cdn.other-domain.net/file.zip"
        );
    }
}
