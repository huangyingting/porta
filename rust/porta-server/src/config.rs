use anyhow::{bail, Context, Result};
use clap::{ArgAction, Parser, ValueEnum};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Clone, Parser)]
#[command(name = "porta-server", disable_version_flag = true)]
pub struct Config {
    #[arg(long, default_value = ":8443")]
    pub listen: String,
    #[arg(long)]
    pub acme_domain: Option<String>,
    #[arg(long, default_value = "")]
    pub acme_email: String,
    #[arg(long, default_value = "acme-cache")]
    pub acme_cache: PathBuf,
    #[arg(long, default_value = ":80")]
    pub acme_http_listen: String,
    #[arg(long, num_args = 0..=1, default_missing_value = "", value_parser = parse_path)]
    pub tls_cert: Option<PathBuf>,
    #[arg(long, num_args = 0..=1, default_missing_value = "", value_parser = parse_path)]
    pub tls_key: Option<PathBuf>,
    /// Require incoming TLS/QUIC ClientHello SNI to match one of these DNS
    /// names or single-label wildcards (`*.example.com`), aborting bare-IP or
    /// mismatched-SNI scans before sending any certificate (repeatable).
    #[arg(long = "tls-sni", value_name = "DOMAIN_OR_WILDCARD")]
    pub tls_sni: Vec<String>,
    /// Disable automatic X.509 DNS SAN SNI cloaking on `--tls-cert` gateways
    /// (`PORTA_ALLOW_ANY_SNI=1`) so bare-IP or arbitrary-SNI TLS handshakes
    /// still receive the certificate.
    #[arg(long, default_value_t = false, num_args = 0..=1, default_missing_value = "true", action = ArgAction::Set)]
    pub allow_any_sni: bool,
    #[arg(long, action = ArgAction::SetTrue)]
    pub behind_proxy: bool,
    #[arg(long, action = ArgAction::SetTrue)]
    pub trust_proxy_headers: bool,
    /// Trusted reverse-proxy / CDN peer CIDR, IP, `loopback`, or `cloudflare`
    /// allowed to supply `CF-Connecting-IP`, `X-Forwarded-For`, `X-Real-IP`,
    /// and `X-Forwarded-Host` headers (repeatable).
    #[arg(long = "trusted-proxy", value_name = "CIDR_OR_CLOUDFLARE")]
    pub trusted_proxies: Vec<String>,
    #[arg(skip)]
    pub parsed_trusted_proxies: TrustedProxies,
    #[arg(long, default_value_t = true, action = ArgAction::Set)]
    pub landing_page: bool,
    #[arg(long, num_args = 0..=1, default_missing_value = "", value_parser = parse_path)]
    pub landing_template_dir: Option<PathBuf>,
    /// Live HTTP(S) decoy origin (e.g. `https://www.example.org` or
    /// `http://127.0.0.1:8080`, or `PORTA_CAMOUFLAGE_UPSTREAM`) to reverse-proxy
    /// unauthenticated HTTP/1.1, HTTP/2, and HTTP/3 probe requests to, falling
    /// back to static landing templates if unreachable.
    #[arg(long, value_name = "HTTP_OR_HTTPS_URL")]
    pub camouflage_upstream: Option<String>,
    /// Hide `/join`, `/access`, `/admin/sign-in`, `/portal/*`, `/api/*`, and
    /// bundled portal assets on the public listener (`PORTA_DISABLE_PUBLIC_PORTAL=1`)
    /// so edge/replica gateways expose only decoy content, tunnel transports,
    /// signed manifests, and authenticated federation sync while keeping
    /// `--admin-listen` active locally.
    #[arg(long, default_value_t = false, num_args = 0..=1, default_missing_value = "true", action = ArgAction::Set)]
    pub disable_public_portal: bool,
    /// Custom HTTP/1.1 WebSocket tunnel upgrade path (e.g. `/api/v2/realtime`,
    /// or `PORTA_WS_PATH`) so CDN WAFs and active censors probing `/v1/ws` see
    /// only decoy/camouflage content.
    #[arg(long, default_value = porta_wire::ws::WS_TUNNEL_PATH, value_name = "PATH")]
    pub ws_path: String,
    #[arg(long, action = ArgAction::SetTrue)]
    pub disable_forward_proxy: bool,
    #[arg(long, num_args = 0..=1, default_missing_value = "", value_parser = parse_path)]
    pub client_downloads: Option<PathBuf>,
    /// Public HTTPS base URL (e.g. Cloudflare R2 / S3 CDN) to redirect
    /// verified `/download/<artifact>` requests to with `302 Found`, avoiding
    /// VPS egress charges for large client installers.
    #[arg(long)]
    pub download_base_url: Option<String>,
    /// Canonical public HTTPS origin (e.g. `https://jp1.example.com`) advertised
    /// by this gateway when matching `--manifest-gateway` entries and reporting
    /// replica load telemetry to `--federation-primary`.
    #[arg(long, value_name = "HTTPS_ORIGIN")]
    pub public_origin: Option<String>,
    /// Maximum concurrent logical native tunnels on this gateway; additional
    /// distinct devices receive `503 Service Unavailable` (`server-overloaded`)
    /// so multi-gateway clients fail over cleanly.
    #[arg(long, value_name = "COUNT")]
    pub max_tunnels: Option<usize>,
    /// Node-wide monthly transfer budget (upload + download bytes, e.g.
    /// `1800GB` or `2TiB`) reset at each UTC calendar month; drains manifest
    /// weight above 80% and sheds new tunnels with `503 server-overloaded` at
    /// 100% to prevent cloud bandwidth overage charges.
    #[arg(long, value_name = "BYTES", value_parser = parse_byte_limit)]
    pub max_monthly_bytes: Option<u64>,
    /// Node-wide peak egress bandwidth cap in megabits per second (`>= 1`,
    /// env `PORTA_MAX_EGRESS_MBPS`) shared across all tunneled traffic to
    /// prevent cloud provider port-saturation throttling or 95th-percentile
    /// peak-bandwidth overages.
    #[arg(long, value_name = "MBPS")]
    pub max_egress_mbps: Option<u32>,
    /// ECDSA P-256 PKCS#8 private key file used to sign dynamic gateway
    /// manifests at `GET /v1/manifest` (or `--manifest-path`) and embed
    /// `manifest_key` in portal setup profiles.
    #[arg(long, value_parser = parse_path)]
    pub manifest_signing_key: Option<PathBuf>,
    /// Custom URL path where signed gateway manifests are served (default
    /// `/v1/manifest`, or `PORTA_MANIFEST_PATH`), so active censors probing
    /// `/v1/manifest` see only decoy/camouflage content.
    #[arg(long, default_value = porta_wire::manifest::MANIFEST_PATH, value_name = "PATH")]
    pub manifest_path: String,
    /// Additional ECDSA P-256 PKCS#8 private key files attached to
    /// `GET /v1/manifest` and embedded in portal `manifest_key` for
    /// zero-downtime key rotation (repeatable).
    #[arg(long = "manifest-extra-signing-key", value_parser = parse_path)]
    pub manifest_extra_signing_keys: Vec<PathBuf>,
    /// Optional secret file used to encrypt `GET /v1/manifest` with
    /// AES-256-GCM (can also be supplied via `PORTA_MANIFEST_SECRET`).
    #[arg(long, value_parser = parse_path)]
    pub manifest_secret_file: Option<PathBuf>,
    #[arg(skip)]
    pub manifest_secret: String,
    /// Gateway entry published in `GET /v1/manifest` (repeatable), formatted
    /// as `HTTPS_ORIGIN[;region=TAG;weight=1..1000;transport=MODE;dial=IP:PORT;thumbprint=HEX]`.
    #[arg(long = "manifest-gateway", value_name = "SPEC")]
    pub manifest_gateways: Vec<String>,
    /// Bootstrap mirror URL (`https://...`) or DNS TXT source (`dns:...`)
    /// advertised in manifests and portal setup URIs (repeatable).
    #[arg(long = "manifest-bootstrap-url", value_name = "SOURCE")]
    pub manifest_bootstrap_urls: Vec<String>,
    /// Numeric-IP DoH endpoint advertised in signed manifests (repeatable).
    #[arg(long = "manifest-doh-url", value_name = "HTTPS_URL")]
    pub manifest_doh_urls: Vec<String>,
    /// Validity window of each signed manifest served at `GET /v1/manifest`.
    #[arg(long, default_value = "6h", value_parser = parse_duration)]
    pub manifest_ttl: Duration,
    /// Optional local file path where freshly signed/encrypted manifests (and a
    /// companion `.gz` file) are atomically exported (`PORTA_MANIFEST_EXPORT_PATH`)
    /// for zero-egress R2/S3/CDN/Nginx static hosting.
    #[arg(long, value_parser = parse_path)]
    pub manifest_export_path: Option<PathBuf>,
    /// Backup gateway HTTPS origin embedded in portal `porta://profile` URIs
    /// (repeatable).
    #[arg(long = "profile-backup-server", value_name = "HTTPS_ORIGIN")]
    pub profile_backup_servers: Vec<String>,
    /// Recommended transport mode embedded in portal `porta://profile` URIs
    /// (`auto`, `prefer_h2`, `h3`, `h2`, or `ws`).
    #[arg(long, value_name = "MODE")]
    pub profile_transport: Option<String>,
    /// DoH resolver (`auto` or `https://...`) embedded in portal
    /// `porta://profile` URIs (repeatable).
    #[arg(long = "profile-doh", value_name = "URL_OR_AUTO")]
    pub profile_doh: Vec<String>,
    /// Omit a static primary `server` from portal `porta://profile` setup URIs
    /// so clients bootstrap exclusively via signed manifests (requires
    /// `--manifest-signing-key` or `--federation-primary`).
    #[arg(long, default_value_t = false, num_args = 0..=1, default_missing_value = "true", action = ArgAction::Set)]
    pub profile_manifest_only: bool,
    /// Embed a gzipped, cryptographically signed `inline:<base64url>` seed
    /// manifest directly inside portal `porta://profile` setup URIs
    /// (`PORTA_PROFILE_INLINE_MANIFEST=1`) so first-time connections succeed
    /// with zero bootstrap network dependency when CDN/DNS mirrors are blocked.
    #[arg(long, default_value_t = false, num_args = 0..=1, default_missing_value = "true", action = ArgAction::Set)]
    pub profile_inline_manifest: bool,
    /// Dial relay (`HTTPS_ORIGIN=IP:PORT` or `IP:PORT`) embedded in portal
    /// `porta://profile` setup URIs (repeatable).
    #[arg(long = "profile-relay", value_name = "[ORIGIN=]IP:PORT")]
    pub profile_relays: Vec<String>,
    /// Embed `bypass_china=1` in portal `porta://profile` setup URIs so full-
    /// tunnel clients keep Mainland China domestic traffic local across all
    /// manifest gateways (automatically enabled when `--bypass-china` is set).
    #[arg(long, default_value_t = false, num_args = 0..=1, default_missing_value = "true", action = ArgAction::Set)]
    pub profile_bypass_china: bool,
    /// Embed non-default unicast `exclude=<CIDR>` routes in portal
    /// `porta://profile` setup URIs (repeatable).
    #[arg(long = "profile-exclude-route", value_name = "CIDR")]
    pub profile_exclude_routes: Vec<ipnet::IpNet>,
    /// Custom WebSocket upgrade path (`ws_path=/...`) embedded in portal
    /// `porta://profile` setup URIs (automatically inherited when `--ws-path`
    /// is customized).
    #[arg(long = "profile-ws-path", value_name = "PATH")]
    pub profile_ws_path: Option<String>,
    /// Benign TLS ClientHello SNI hostname (`sni=HOST`, or
    /// `PORTA_PROFILE_TLS_SNI`) embedded in portal `porta://profile` setup
    /// URIs so clients send an unblocked SNI while still verifying X.509
    /// against the gateway origin.
    #[arg(long = "profile-tls-sni", value_name = "HOSTNAME")]
    pub profile_tls_sni: Option<String>,
    /// Certificate SHA-256 thumbprint (`thumbprint=HEX`, or
    /// `PORTA_PROFILE_THUMBPRINT`) embedded in portal `porta://profile` setup
    /// URIs so zero-domain bare-IP or private-CA gateways connect from a
    /// single setup URI / QR code.
    #[arg(long = "profile-thumbprint", value_name = "HEX64")]
    pub profile_thumbprint: Option<String>,
    /// Optional DPI evasion preset (`off`, `auto`, or `aggressive`, or
    /// `PORTA_PROFILE_EVASION`) embedded in portal `porta://profile` setup URIs.
    /// Defaults to `off` (byte-identical clean browser mimicry).
    #[arg(long = "profile-evasion", value_name = "PRESET")]
    pub profile_evasion: Option<String>,
    /// Optional TLS ECH mode (`off`, `auto`, or `require`, or
    /// `PORTA_PROFILE_TLS_ECH`) embedded in portal `porta://profile` setup URIs.
    #[arg(long = "profile-tls-ech", value_name = "MODE")]
    pub profile_tls_ech: Option<String>,
    /// Optional base64-encoded RFC 9849 ECHConfigList (or `PORTA_PROFILE_ECH_CONFIG`)
    /// embedded in portal `porta://profile` setup URIs.
    #[arg(long = "profile-ech-config", value_name = "BASE64")]
    pub profile_ech_config: Option<String>,
    #[arg(long, default_value = "127.0.0.1:9090")]
    pub admin_listen: Option<String>,
    #[arg(long, default_value = "clients.json")]
    pub client_registry: PathBuf,
    #[arg(long, num_args = 0..=1, default_missing_value = "", value_parser = parse_path)]
    pub usage_state: Option<PathBuf>,
    /// Named administrators. Defaults to admins.json beside the client registry.
    #[arg(long, value_parser = parse_path)]
    pub admin_store: Option<PathBuf>,
    /// Audit log of administrative changes, sign-ins and tunnel connections.
    /// Defaults to audit.log beside the client registry.
    #[arg(long, value_parser = parse_path)]
    pub audit_log: Option<PathBuf>,
    /// OpenID Connect issuer for administrator single sign-on.
    #[arg(long, default_value = "")]
    pub oidc_issuer: String,
    #[arg(long, default_value = "")]
    pub oidc_client_id: String,
    /// Redirect URL registered with the issuer, such as
    /// https://vpn.example.com/auth/oidc/callback.
    #[arg(long, default_value = "")]
    pub oidc_redirect_url: String,
    /// Extra CA certificate for a privately signed issuer.
    #[arg(long, value_parser = parse_path)]
    pub oidc_ca: Option<PathBuf>,
    #[arg(skip)]
    pub oidc_client_secret: String,
    /// Let users whose verified email is in these domains sign in on the
    /// portal with the OpenID Connect provider; their accounts are created
    /// on first sign-in.
    #[arg(long, value_delimiter = ',')]
    pub sso_user_domains: Vec<String>,
    /// Devices each account created by single sign-on may enroll.
    #[arg(long, default_value_t = 5)]
    pub sso_max_devices: usize,
    /// Accounts created by single sign-on. Defaults to sso-users.json
    /// beside the client registry.
    #[arg(long, value_parser = parse_path)]
    pub sso_users: Option<PathBuf>,
    /// TPM vendor CA certificates (such as Microsoft's TrustedTpm.cab,
    /// extracted) for verifying that device keys live in a TPM.
    #[arg(long, value_parser = parse_path)]
    pub tpm_ca_dir: Option<PathBuf>,
    /// Mirror accounts from this primary gateway (HTTPS origin) instead of
    /// managing them here. Needs PORTA_FEDERATION_TOKEN.
    #[arg(long)]
    pub federation_primary: Option<String>,
    /// Backup HTTPS origin(s) for `--federation-primary` (repeatable), used
    /// automatically when the primary route is unreachable or returns 5xx.
    #[arg(long = "federation-backup", value_name = "HTTPS_ORIGIN")]
    pub federation_backups: Vec<String>,
    /// Static DNS override (`[HOST=]IP[:PORT]`, repeatable) for federation
    /// HTTPS requests so Mainland entry relays can reach the primary via a
    /// clean IP or private tunnel without DNS poisoning.
    #[arg(long = "federation-dial", value_name = "[HOST=]IP[:PORT]")]
    pub federation_dials: Vec<String>,
    #[arg(skip)]
    pub parsed_federation_dials: Vec<(String, SocketAddr)>,
    /// Extra CA certificate for a privately signed primary.
    #[arg(long, value_parser = parse_path)]
    pub federation_ca: Option<PathBuf>,
    /// On a replica (`--federation-primary`), proxy first-time device
    /// enrollments and hardware attestation to the primary gateway instead of
    /// redirecting clients, allowing the primary to stay off public profiles.
    #[arg(long, default_value_t = false, num_args = 0..=1, default_missing_value = "true", action = ArgAction::Set)]
    pub federation_proxy_enrollment: bool,
    /// Shared secret between a primary and its replicas; on a primary it
    /// enables serving accounts to replicas.
    #[arg(skip)]
    pub federation_token: String,
    #[arg(long, default_value = "porta0")]
    pub interface: String,
    #[arg(long, default_value = "10.66.0.0/24")]
    pub pool: ipnet::Ipv4Net,
    /// IPv6 prefix for dual-stack clients, such as a unique local /64. Each
    /// device's IPv6 address mirrors its IPv4 lease (10.66.0.5 becomes
    /// PREFIX::5); scripts/server-up.sh forwards and masquerades it.
    #[arg(long, value_name = "CIDR")]
    pub ipv6_pool: Option<ipnet::Ipv6Net>,
    /// The IPv6 pool is globally routed by the host's provider rather than
    /// masqueraded in nftables (`server-up.sh --ipv6-routed`).
    #[arg(
        long,
        default_value_t = false,
        num_args = 0..=1,
        default_missing_value = "true",
        action = ArgAction::Set
    )]
    pub ipv6_routed: bool,
    #[arg(long, num_args = 0..=1, default_missing_value = "", value_parser = parse_path)]
    pub lease_state: Option<PathBuf>,
    #[arg(long, default_value = "1.1.1.1")]
    pub dns: String,
    #[arg(long, default_value_t = 1400)]
    pub mtu: u16,
    /// Number of Linux `IFF_MULTI_QUEUE` TUN queues (`1..=16`, env
    /// `PORTA_TUN_QUEUES`). Values above 1 spread packet I/O across CPU cores
    /// and fall back gracefully to single-queue on unsupported kernels.
    #[arg(long, default_value_t = 1)]
    pub tun_queues: usize,
    /// IPv4 or IPv6 prefix routed through the tunnel (repeatable). Without
    /// any, clients use a full tunnel. IPv6 prefixes need --ipv6-pool.
    #[arg(long = "route", value_name = "CIDR")]
    pub routes: Vec<ipnet::IpNet>,
    /// IPv4 or IPv6 prefix bypassed outside a full tunnel (repeatable), so
    /// domestic destinations stay on the client's local ISP.
    #[arg(long = "exclude-route", value_name = "CIDR")]
    pub exclude_routes: Vec<ipnet::IpNet>,
    /// Advertise curated Mainland China domestic IPv4/IPv6 supernets in
    /// x-porta-exclude-routes so full-tunnel clients keep domestic traffic
    /// direct and save overseas gateway bandwidth.
    #[arg(long, default_value_t = false, num_args = 0..=1, default_missing_value = "true", action = ArgAction::Set)]
    pub bypass_china: bool,
    /// With --route: DNS domain resolved through the tunnel's DNS server
    /// (repeatable). Other names keep using the device's resolver.
    #[arg(long = "dns-domain", value_name = "DOMAIN")]
    pub dns_domains: Vec<String>,
    /// Serve DNS on the gateway's tunnel address and advertise it instead of
    /// --dns: device names under porta.internal, optional blocklists, and
    /// forwarding to --dns-upstream.
    #[arg(long, default_value_t = false, num_args = 0..=1, default_missing_value = "true", action = ArgAction::Set)]
    pub dns_resolver: bool,
    /// Resolver the built-in resolver forwards to, as IP or IP:PORT
    /// (repeatable). Defaults to the host's /etc/resolv.conf servers.
    #[arg(long = "dns-upstream", value_name = "ADDRESS")]
    pub dns_upstreams: Vec<String>,
    /// Sends queries for DOMAIN and its subdomains to another resolver, as
    /// DOMAIN=IP or DOMAIN=IP:PORT (repeatable), for example an internal
    /// zone behind the gateway.
    #[arg(long = "dns-forward", value_name = "DOMAIN=ADDRESS")]
    pub dns_forwards: Vec<String>,
    /// File of domains the built-in resolver refuses (NXDOMAIN), one per line
    /// or in hosts-file format; subdomains are refused too.
    #[arg(long, value_parser = parse_path)]
    pub dns_blocklist: Option<PathBuf>,
    /// Mainland China DNS upstream (`auto` for `223.5.5.5,119.29.29.29` or
    /// `IP[:PORT]`, repeatable) used by `--dns-resolver` only for curated
    /// domestic Chinese domains (`porta_wire::routes::china_domestic_domains`)
    /// with privacy-preserving `/24` or `/56` RFC 7871 EDNS Client Subnet so
    /// `--bypass-china` clients resolve domestic CDNs directly without local
    /// port-53 leaks or GFW poisoning of international domains.
    #[arg(long = "dns-china-upstream", value_name = "AUTO_OR_ADDRESS")]
    pub dns_china_upstreams: Vec<String>,
    /// Let every client reach every other client's devices and subnets.
    /// Without it, only devices of one account or of accounts that share an
    /// access group reach each other.
    #[arg(long, default_value_t = false, num_args = 0..=1, default_missing_value = "true", action = ArgAction::Set)]
    pub client_to_client: bool,
    /// Let devices that may reach each other connect directly over UDP,
    /// with this gateway exchanging their addresses; traffic falls back
    /// through the gateway when no direct path works. HTTP/3 clients on
    /// split tunnels only.
    #[arg(long, default_value_t = false, num_args = 0..=1, default_missing_value = "true", action = ArgAction::Set)]
    pub peer_to_peer: bool,
    /// Refuse native clients older than this version (MAJOR.MINOR.PATCH);
    /// they are told to update. Standard CONNECT-IP clients are unaffected.
    #[arg(long, value_name = "VERSION", value_parser = parse_min_client_version)]
    pub min_client_version: Option<String>,
    #[arg(long, default_value_t = true, action = ArgAction::Set)]
    pub auto_mtu: bool,
    #[arg(long, default_value = "")]
    pub token: String,
    #[arg(long, default_value = "")]
    pub metrics_token: String,
    #[arg(long, action = ArgAction::SetTrue)]
    pub json_logs: bool,
    /// Optional HTTPS webhook URL for real-time operational & security alerts
    /// (break-glass login, abuse spikes, cert expiry, replica sync loss, quota).
    #[arg(long, default_value = "")]
    pub alert_webhook_url: String,
    /// Optional HMAC-SHA256 signing secret sent as `X-Porta-Signature: sha256=<hex>`.
    #[arg(skip)]
    pub alert_webhook_secret: String,
    #[arg(long, default_value = "")]
    pub egress_interface: String,
    #[arg(long, default_value = "3s", value_parser = parse_duration)]
    pub readiness_timeout: Duration,
    #[arg(long, default_value_t = true, action = ArgAction::Set)]
    pub readiness_require_nat: bool,
    #[arg(long, default_value = "")]
    pub readiness_egress_url: String,
    #[arg(long, default_value = "")]
    pub readiness_dns_name: String,
    /// HTTPS origin of the next-hop Porta gateway. Client traffic leaves
    /// through that gateway instead of this host (cascade relay).
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    pub upstream: Option<String>,
    #[arg(long, default_value = "porta-up0")]
    pub upstream_interface: String,
    /// Fixed address of the upstream interface. Relayed client traffic is
    /// masqueraded to it, then translated to the next hop's lease.
    #[arg(long, default_value = "169.254.66.1")]
    pub upstream_address: Ipv4Addr,
    #[arg(long, value_enum, default_value_t = UpstreamTransport::Auto)]
    pub upstream_transport: UpstreamTransport,
    /// Dial this IP[:PORT] endpoint directly instead of resolving --upstream
    /// via DNS (for example a CDN Anycast or BGP relay IP while keeping TLS SNI
    /// and Host set to --upstream).
    #[arg(long, value_name = "IP[:PORT]")]
    pub upstream_dial: Option<String>,
    #[arg(skip)]
    pub upstream_dial_address: Option<SocketAddr>,
    /// Private device key used to enroll with the next hop. Defaults to
    /// upstream-identity.json beside the client registry.
    #[arg(long, num_args = 0..=1, default_missing_value = "", value_parser = parse_path)]
    pub upstream_identity: Option<PathBuf>,
    #[arg(long, num_args = 0..=1, default_missing_value = "", value_parser = parse_path)]
    pub upstream_ca: Option<PathBuf>,
    #[arg(long, default_value = "")]
    pub upstream_thumbprint: String,
    /// Benign TLS ClientHello SNI hostname sent when dialing `--upstream`
    /// across censored cross-border links while still verifying the X.509
    /// certificate against the true `--upstream` origin host
    /// (`PORTA_UPSTREAM_TLS_SNI`).
    #[arg(long, value_name = "HOSTNAME")]
    pub upstream_tls_sni: Option<String>,
    /// Custom WebSocket upgrade path (e.g. `/api/v2/realtime`, or
    /// `PORTA_UPSTREAM_WS_PATH`) dialed when `--upstream` uses WebSocket
    /// transport.
    #[arg(long = "upstream-ws-path", value_name = "PATH")]
    pub upstream_ws_path: Option<String>,
    /// Ordered backup next-hop Porta gateways for automatic cascade failover,
    /// formatted as `HTTPS_ORIGIN[;transport=MODE;dial=IP:PORT;sni=HOST;ws_path=PATH;thumbprint=HEX]`
    /// (repeatable; shares `PORTA_UPSTREAM_TOKEN` and `--upstream-identity`).
    #[arg(long = "upstream-backup", value_name = "URL[;ATTR=VAL...]")]
    pub upstream_backups: Vec<String>,
    #[arg(skip)]
    pub parsed_upstream_backups: Vec<UpstreamTargetSpec>,
    /// Signed (and optionally encrypted) dynamic manifest URL (`https://...` or
    /// `dns:<domain>`, repeatable; or `PORTA_UPSTREAM_MANIFEST`) advertising the
    /// next-hop Exit Gateway fleet so cascade Entry Relays auto-discover and
    /// weight-balance across global exit servers without manual restarts.
    #[arg(long = "upstream-manifest", value_name = "HTTPS_OR_DNS_TXT")]
    pub upstream_manifests: Vec<String>,
    /// Base64url P-256 SPKI public key verifying `--upstream-manifest`
    /// (`PORTA_UPSTREAM_MANIFEST_KEY`).
    #[arg(long = "upstream-manifest-key", value_name = "BASE64URL_SPKI")]
    pub upstream_manifest_key: Option<String>,
    /// File containing the shared secret (`>= 12` chars) decrypting an
    /// AES-256-GCM encrypted `--upstream-manifest` (alternative to
    /// `PORTA_UPSTREAM_MANIFEST_SECRET`).
    #[arg(long = "upstream-manifest-secret-file", value_name = "PATH", value_parser = parse_path)]
    pub upstream_manifest_secret_file: Option<PathBuf>,
    #[arg(skip)]
    pub upstream_manifest_secret: String,
    /// Encrypted DNS-over-HTTPS resolver (`auto` or `https://...`) used when
    /// resolving `--upstream`, `--upstream-backup`, and `--exit` hostnames
    /// without a fixed `dial` IP (repeatable).
    #[arg(long = "upstream-doh", value_name = "URL_OR_AUTO")]
    pub upstream_doh: Vec<String>,
    #[arg(skip)]
    pub parsed_upstream_doh: Vec<reqwest::Url>,
    /// Named next-hop gateway that access policies can select as an
    /// account's exit, as `NAME=URL[;transport=MODE;dial=IP:PORT;sni=HOST;thumbprint=HEX]`
    /// (repeatable). Its client token is read from `PORTA_EXIT_TOKEN_<NAME>`.
    #[arg(long = "exit", value_name = "NAME=URL[;ATTR=VAL...]")]
    pub exit_specs: Vec<String>,
    /// With --upstream: also offer this host's own egress as the "local" exit.
    #[arg(long, default_value_t = false, num_args = 0..=1, default_missing_value = "true", action = ArgAction::Set)]
    pub local_exit: bool,
    #[arg(skip)]
    pub exits: Vec<NamedExit>,
    /// Exit client tokens from PORTA_EXIT_TOKEN_<NAME>, by variable suffix.
    #[arg(skip)]
    pub exit_tokens: std::collections::HashMap<String, String>,
    #[arg(skip)]
    pub admin_token: String,
    #[arg(skip)]
    pub upstream_token: String,
}

/// Published Cloudflare IPv4 and IPv6 edge CIDRs (`https://www.cloudflare.com/ips/`).
pub const CLOUDFLARE_PROXY_CIDRS: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// Peer networks trusted to supply reverse-proxy / CDN client IP and host headers.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TrustedProxies {
    networks: Vec<ipnet::IpNet>,
}

impl TrustedProxies {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn loopback() -> Self {
        let mut set = Self::empty();
        set.add_spec("loopback").expect("static loopback CIDRs");
        set
    }

    pub fn is_empty(&self) -> bool {
        self.networks.is_empty()
    }

    pub fn add_spec(&mut self, raw: &str) -> Result<()> {
        for token in raw.split(',') {
            let spec = token.trim();
            if spec.is_empty() {
                continue;
            }
            if spec.eq_ignore_ascii_case("cloudflare") {
                for cidr in CLOUDFLARE_PROXY_CIDRS {
                    let net: ipnet::IpNet = cidr.parse().expect("valid static Cloudflare CIDR");
                    self.insert_net(net);
                }
                continue;
            }
            if spec.eq_ignore_ascii_case("loopback") {
                self.insert_net("127.0.0.0/8".parse().expect("valid IPv4 loopback CIDR"));
                self.insert_net("::1/128".parse().expect("valid IPv6 loopback CIDR"));
                continue;
            }
            if let Ok(ip) = spec.parse::<IpAddr>() {
                let normalized = Self::normalize_ip(ip);
                let net = match normalized {
                    IpAddr::V4(v4) => ipnet::IpNet::V4(ipnet::Ipv4Net::from(v4)),
                    IpAddr::V6(v6) => ipnet::IpNet::V6(ipnet::Ipv6Net::from(v6)),
                };
                self.insert_net(net);
                continue;
            }
            let net = spec.parse::<ipnet::IpNet>().with_context(|| {
                format!(
                    "--trusted-proxy {spec:?} must be an IP address, CIDR prefix, 'loopback', or 'cloudflare'"
                )
            })?;
            if net.prefix_len() == 0 {
                bail!("--trusted-proxy {spec:?} cannot trust 0.0.0.0/0 or ::/0");
            }
            self.insert_net(net.trunc());
        }
        Ok(())
    }

    fn insert_net(&mut self, net: ipnet::IpNet) {
        if !self.networks.contains(&net) {
            self.networks.push(net);
        }
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        if self.networks.is_empty() {
            return false;
        }
        let normalized = Self::normalize_ip(address);
        self.networks.iter().any(|net| net.contains(&normalized))
    }

    /// Returns `true` only when `address` is both configured as trusted AND
    /// falls within Cloudflare's published edge CIDRs (the only peers allowed
    /// to supply `CF-Connecting-IP` directly).
    pub fn is_cloudflare(&self, address: IpAddr) -> bool {
        if !self.contains(address) {
            return false;
        }
        let normalized = Self::normalize_ip(address);
        CLOUDFLARE_PROXY_CIDRS.iter().any(|cidr| {
            cidr.parse::<ipnet::IpNet>()
                .is_ok_and(|net| net.contains(&normalized))
        })
    }

    pub fn normalize_ip(address: IpAddr) -> IpAddr {
        match address {
            IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(v6)),
            other => other,
        }
    }
}

/// Validated target specification for `--upstream-backup` (and `--exit`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpstreamTargetSpec {
    pub url: String,
    pub transport: Option<UpstreamTransport>,
    pub dial_address: Option<SocketAddr>,
    pub tls_sni: Option<String>,
    pub ws_path: Option<String>,
    pub thumbprint: Option<String>,
}

/// A next-hop gateway an account can select as its exit.
#[derive(Clone)]
pub struct NamedExit {
    pub name: String,
    pub url: String,
    pub interface: String,
    /// Fixed address of the exit's TUN; see `upstream_address`.
    pub address: Ipv4Addr,
    pub token: String,
    /// Policy routing table holding the exit's default route.
    pub table: u32,
    pub transport: Option<UpstreamTransport>,
    pub dial_address: Option<SocketAddr>,
    pub tls_sni: Option<String>,
    pub ws_path: Option<String>,
    pub thumbprint: Option<String>,
}

impl std::fmt::Debug for NamedExit {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NamedExit")
            .field("name", &self.name)
            .field("url", &self.url)
            .field("interface", &self.interface)
            .field("address", &self.address)
            .field("token", &redacted(&self.token))
            .field("table", &self.table)
            .field("transport", &self.transport)
            .field("dial_address", &self.dial_address)
            .field("tls_sni", &self.tls_sni)
            .field("ws_path", &self.ws_path)
            .field("thumbprint", &self.thumbprint)
            .finish()
    }
}

/// Name of the exit through this host's own egress.
pub const LOCAL_EXIT: &str = "local";
/// Routing table of the main (local egress) routes.
pub const MAIN_TABLE: u32 = 254;
/// First policy routing table used by named exits; `server-up.sh` uses the
/// same numbering for its `--exit-interface` options.
pub const FIRST_EXIT_TABLE: u32 = 10067;
const MAX_EXITS: usize = 8;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum UpstreamTransport {
    #[default]
    Auto,
    #[value(name = "prefer-h2", alias = "prefer_h2")]
    PreferH2,
    H3,
    H2,
    Ws,
}

impl fmt::Debug for Config {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Config")
            .field("listen", &self.listen)
            .field("acme_domain", &self.acme_domain)
            .field("acme_email", &redacted(&self.acme_email))
            .field("acme_cache", &self.acme_cache)
            .field("acme_http_listen", &self.acme_http_listen)
            .field("tls_cert", &self.tls_cert)
            .field("tls_key", &self.tls_key)
            .field("tls_sni", &self.tls_sni)
            .field("allow_any_sni", &self.allow_any_sni)
            .field("behind_proxy", &self.behind_proxy)
            .field("trust_proxy_headers", &self.trust_proxy_headers)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("landing_page", &self.landing_page)
            .field("landing_template_dir", &self.landing_template_dir)
            .field("camouflage_upstream", &self.camouflage_upstream)
            .field("disable_public_portal", &self.disable_public_portal)
            .field("ws_path", &self.ws_path)
            .field("disable_forward_proxy", &self.disable_forward_proxy)
            .field("client_downloads", &self.client_downloads)
            .field("download_base_url", &self.download_base_url)
            .field("public_origin", &self.public_origin)
            .field("max_tunnels", &self.max_tunnels)
            .field("max_monthly_bytes", &self.max_monthly_bytes)
            .field("max_egress_mbps", &self.max_egress_mbps)
            .field("manifest_signing_key", &self.manifest_signing_key)
            .field("manifest_path", &self.manifest_path)
            .field(
                "manifest_extra_signing_keys",
                &self.manifest_extra_signing_keys,
            )
            .field("manifest_secret_file", &self.manifest_secret_file)
            .field("manifest_secret", &redacted(&self.manifest_secret))
            .field("manifest_gateways", &self.manifest_gateways)
            .field("manifest_bootstrap_urls", &self.manifest_bootstrap_urls)
            .field("manifest_doh_urls", &self.manifest_doh_urls)
            .field("manifest_ttl", &self.manifest_ttl)
            .field("manifest_export_path", &self.manifest_export_path)
            .field("profile_backup_servers", &self.profile_backup_servers)
            .field("profile_transport", &self.profile_transport)
            .field("profile_doh", &self.profile_doh)
            .field("profile_manifest_only", &self.profile_manifest_only)
            .field("profile_inline_manifest", &self.profile_inline_manifest)
            .field("profile_relays", &self.profile_relays)
            .field("profile_bypass_china", &self.profile_bypass_china)
            .field("profile_exclude_routes", &self.profile_exclude_routes)
            .field("profile_ws_path", &self.profile_ws_path)
            .field("profile_tls_sni", &self.profile_tls_sni)
            .field("profile_thumbprint", &self.profile_thumbprint)
            .field("profile_evasion", &self.profile_evasion)
            .field("profile_tls_ech", &self.profile_tls_ech)
            .field("profile_ech_config", &self.profile_ech_config)
            .field("admin_listen", &self.admin_listen)
            .field("client_registry", &self.client_registry)
            .field("usage_state", &self.usage_state)
            .field("interface", &self.interface)
            .field("pool", &self.pool)
            .field("ipv6_pool", &self.ipv6_pool)
            .field("ipv6_routed", &self.ipv6_routed)
            .field("lease_state", &self.lease_state)
            .field("dns", &self.dns)
            .field("mtu", &self.mtu)
            .field("routes", &self.routes)
            .field("exclude_routes", &self.exclude_routes)
            .field("bypass_china", &self.bypass_china)
            .field("dns_domains", &self.dns_domains)
            .field("auto_mtu", &self.auto_mtu)
            .field("token", &redacted(&self.token))
            .field("metrics_token", &redacted(&self.metrics_token))
            .field("json_logs", &self.json_logs)
            .field("alert_webhook_url", &redacted(&self.alert_webhook_url))
            .field(
                "alert_webhook_secret",
                &redacted(&self.alert_webhook_secret),
            )
            .field("egress_interface", &self.egress_interface)
            .field("readiness_timeout", &self.readiness_timeout)
            .field("readiness_require_nat", &self.readiness_require_nat)
            .field("readiness_egress_url", &self.readiness_egress_url)
            .field("readiness_dns_name", &self.readiness_dns_name)
            .field("upstream", &self.upstream)
            .field("upstream_interface", &self.upstream_interface)
            .field("upstream_address", &self.upstream_address)
            .field("upstream_transport", &self.upstream_transport)
            .field("upstream_dial", &self.upstream_dial)
            .field("upstream_dial_address", &self.upstream_dial_address)
            .field("upstream_identity", &self.upstream_identity)
            .field("upstream_ca", &self.upstream_ca)
            .field("upstream_thumbprint", &self.upstream_thumbprint)
            .field("upstream_tls_sni", &self.upstream_tls_sni)
            .field("upstream_ws_path", &self.upstream_ws_path)
            .field("upstream_backups", &self.upstream_backups)
            .field("upstream_doh", &self.upstream_doh)
            .field("upstream_manifests", &self.upstream_manifests)
            .field("upstream_manifest_key", &self.upstream_manifest_key)
            .field(
                "upstream_manifest_secret_file",
                &self.upstream_manifest_secret_file,
            )
            .field(
                "upstream_manifest_secret",
                &redacted(&self.upstream_manifest_secret),
            )
            .field("exits", &self.exits)
            .field("exit_tokens", &self.exit_tokens.keys().collect::<Vec<_>>())
            .field("local_exit", &self.local_exit)
            .field("admin_store", &self.admin_store)
            .field("audit_log", &self.audit_log)
            .field("oidc_issuer", &self.oidc_issuer)
            .field("oidc_client_id", &self.oidc_client_id)
            .field("oidc_redirect_url", &self.oidc_redirect_url)
            .field("oidc_ca", &self.oidc_ca)
            .field("oidc_client_secret", &redacted(&self.oidc_client_secret))
            .field("sso_user_domains", &self.sso_user_domains)
            .field("sso_max_devices", &self.sso_max_devices)
            .field("sso_users", &self.sso_users)
            .field("tpm_ca_dir", &self.tpm_ca_dir)
            .field("federation_primary", &self.federation_primary)
            .field("federation_backups", &self.federation_backups)
            .field("federation_dials", &self.federation_dials)
            .field("federation_ca", &self.federation_ca)
            .field(
                "federation_proxy_enrollment",
                &self.federation_proxy_enrollment,
            )
            .field("federation_token", &redacted(&self.federation_token))
            .field("admin_token", &redacted(&self.admin_token))
            .field("upstream_token", &redacted(&self.upstream_token))
            .finish()
    }
}

fn redacted(value: &str) -> Option<&'static str> {
    (!value.is_empty()).then_some("[REDACTED]")
}

impl Config {
    pub fn parse_and_validate() -> Result<Self> {
        let mut config = Self::parse();
        config.apply_environment();
        config.validate()?;
        Ok(config)
    }

    pub fn try_parse_and_validate_from<I, T>(arguments: I) -> Result<Self>
    where
        I: IntoIterator<Item = T>,
        T: Into<std::ffi::OsString> + Clone,
    {
        let mut config = Self::try_parse_from(arguments)?;
        config.apply_environment();
        config.validate()?;
        Ok(config)
    }

    fn apply_environment(&mut self) {
        Self::normalize_optional_path(&mut self.tls_cert);
        Self::normalize_optional_path(&mut self.tls_key);
        Self::normalize_optional_path(&mut self.landing_template_dir);
        Self::normalize_optional_path(&mut self.client_downloads);
        Self::normalize_optional_path(&mut self.usage_state);
        Self::normalize_optional_path(&mut self.lease_state);
        if let Ok(value) = std::env::var("PORTA_TOKEN") {
            if !value.is_empty() {
                self.token = value;
            }
        }
        if let Ok(value) = std::env::var("PORTA_METRICS_TOKEN") {
            if !value.is_empty() {
                self.metrics_token = value;
            }
        }
        if self.alert_webhook_url.trim().is_empty() {
            if let Ok(value) = std::env::var("PORTA_ALERT_WEBHOOK_URL") {
                if !value.trim().is_empty() {
                    self.alert_webhook_url = value.trim().to_owned();
                }
            }
        }
        self.alert_webhook_secret = std::env::var("PORTA_ALERT_WEBHOOK_SECRET").unwrap_or_default();
        if self.tun_queues == 1 {
            if let Ok(value) = std::env::var("PORTA_TUN_QUEUES") {
                if let Ok(parsed) = value.trim().parse::<usize>() {
                    self.tun_queues = parsed;
                }
            }
        }
        self.admin_token = std::env::var("PORTA_ADMIN_TOKEN").unwrap_or_default();
        self.upstream_token = std::env::var("PORTA_UPSTREAM_TOKEN").unwrap_or_default();
        self.oidc_client_secret = std::env::var("PORTA_OIDC_CLIENT_SECRET").unwrap_or_default();
        self.federation_token = std::env::var("PORTA_FEDERATION_TOKEN").unwrap_or_default();
        self.manifest_secret = std::env::var("PORTA_MANIFEST_SECRET").unwrap_or_default();
        self.upstream_manifest_secret =
            std::env::var("PORTA_UPSTREAM_MANIFEST_SECRET").unwrap_or_default();
        if self.upstream_manifests.is_empty() {
            if let Ok(value) = std::env::var("PORTA_UPSTREAM_MANIFEST") {
                self.upstream_manifests = value
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect();
            }
        }
        if self
            .upstream_manifest_key
            .as_deref()
            .is_none_or(|v| v.trim().is_empty())
        {
            if let Ok(value) = std::env::var("PORTA_UPSTREAM_MANIFEST_KEY") {
                if !value.trim().is_empty() {
                    self.upstream_manifest_key = Some(value);
                }
            }
        }
        if self
            .camouflage_upstream
            .as_deref()
            .is_none_or(|v| v.trim().is_empty())
        {
            if let Ok(value) = std::env::var("PORTA_CAMOUFLAGE_UPSTREAM") {
                if !value.trim().is_empty() {
                    self.camouflage_upstream = Some(value);
                }
            }
        }
        if !self.disable_public_portal {
            if let Ok(value) = std::env::var("PORTA_DISABLE_PUBLIC_PORTAL") {
                let trimmed = value.trim();
                if matches!(
                    trimmed.to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                ) {
                    self.disable_public_portal = true;
                }
            }
        }
        if !self.allow_any_sni {
            if let Ok(value) = std::env::var("PORTA_ALLOW_ANY_SNI") {
                let trimmed = value.trim();
                if matches!(
                    trimmed.to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                ) {
                    self.allow_any_sni = true;
                }
            }
        }
        if !self.profile_inline_manifest {
            if let Ok(value) = std::env::var("PORTA_PROFILE_INLINE_MANIFEST") {
                let trimmed = value.trim();
                if matches!(
                    trimmed.to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                ) {
                    self.profile_inline_manifest = true;
                }
            }
        }
        if self
            .upstream_tls_sni
            .as_deref()
            .is_none_or(|v| v.trim().is_empty())
        {
            if let Ok(value) = std::env::var("PORTA_UPSTREAM_TLS_SNI") {
                if !value.trim().is_empty() {
                    self.upstream_tls_sni = Some(value);
                }
            }
        }
        if self.ws_path == porta_wire::ws::WS_TUNNEL_PATH {
            if let Ok(value) = std::env::var("PORTA_WS_PATH") {
                if !value.trim().is_empty() {
                    self.ws_path = value;
                }
            }
        }
        if self.manifest_path == porta_wire::manifest::MANIFEST_PATH {
            if let Ok(value) = std::env::var("PORTA_MANIFEST_PATH") {
                if !value.trim().is_empty() {
                    self.manifest_path = value;
                }
            }
        }
        if self.manifest_export_path.is_none() {
            if let Ok(value) = std::env::var("PORTA_MANIFEST_EXPORT_PATH") {
                let trimmed = value.trim();
                if !trimmed.is_empty() {
                    self.manifest_export_path = Some(PathBuf::from(trimmed));
                }
            }
        }
        if self
            .upstream_ws_path
            .as_deref()
            .is_none_or(|v| v.trim().is_empty())
        {
            if let Ok(value) = std::env::var("PORTA_UPSTREAM_WS_PATH") {
                if !value.trim().is_empty() {
                    self.upstream_ws_path = Some(value);
                }
            }
        }
        if self
            .profile_tls_sni
            .as_deref()
            .is_none_or(|v| v.trim().is_empty())
        {
            if let Ok(value) = std::env::var("PORTA_PROFILE_TLS_SNI") {
                if !value.trim().is_empty() {
                    self.profile_tls_sni = Some(value);
                }
            }
        }
        if self
            .profile_thumbprint
            .as_deref()
            .is_none_or(|v| v.trim().is_empty())
        {
            if let Ok(value) = std::env::var("PORTA_PROFILE_THUMBPRINT") {
                if !value.trim().is_empty() {
                    self.profile_thumbprint = Some(value);
                }
            }
        }
        if self
            .profile_evasion
            .as_deref()
            .is_none_or(|v| v.trim().is_empty())
        {
            if let Ok(value) = std::env::var("PORTA_PROFILE_EVASION") {
                if !value.trim().is_empty() {
                    self.profile_evasion = Some(value);
                }
            }
        }
        if self
            .profile_tls_ech
            .as_deref()
            .is_none_or(|v| v.trim().is_empty())
        {
            if let Ok(value) = std::env::var("PORTA_PROFILE_TLS_ECH") {
                if !value.trim().is_empty() {
                    self.profile_tls_ech = Some(value);
                }
            }
        }
        if self
            .profile_ech_config
            .as_deref()
            .is_none_or(|v| v.trim().is_empty())
        {
            if let Ok(value) = std::env::var("PORTA_PROFILE_ECH_CONFIG") {
                if !value.trim().is_empty() {
                    self.profile_ech_config = Some(value);
                }
            }
        }
        if self.max_egress_mbps.is_none() {
            if let Ok(value) = std::env::var("PORTA_MAX_EGRESS_MBPS") {
                let trimmed = value.trim();
                if !trimmed.is_empty() {
                    if let Ok(parsed) = trimmed.parse::<u32>() {
                        self.max_egress_mbps = Some(parsed);
                    } else {
                        // Set to 0 so `validate()` returns a descriptive error.
                        self.max_egress_mbps = Some(0);
                    }
                }
            }
        }
        self.exit_tokens = std::env::vars()
            .filter_map(|(name, value)| {
                name.strip_prefix("PORTA_EXIT_TOKEN_")
                    .map(|suffix| (suffix.to_owned(), value))
            })
            .collect();
        Self::normalize_optional_path(&mut self.upstream_identity);
        Self::normalize_optional_path(&mut self.upstream_ca);
        Self::normalize_optional_path(&mut self.upstream_manifest_secret_file);
        if self
            .upstream
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
        {
            self.upstream = None;
        }
        if self
            .upstream_dial
            .as_deref()
            .is_some_and(|value| value.trim().is_empty())
        {
            self.upstream_dial = None;
        }
        if self.usage_state.is_none() {
            self.usage_state = Some(
                self.client_registry
                    .parent()
                    .unwrap_or_else(|| std::path::Path::new(""))
                    .join("usage.json"),
            );
        }
    }

    fn validate(&mut self) -> Result<()> {
        if !self.token.is_empty() && self.token.len() < 16 {
            bail!("PORTA_TOKEN must contain at least 16 characters");
        }
        if !self.metrics_token.is_empty() && self.metrics_token.len() < 16 {
            bail!("PORTA_METRICS_TOKEN must contain at least 16 characters");
        }
        if !self.alert_webhook_url.trim().is_empty() {
            self.alert_webhook_url =
                crate::ops::alerts::validate_webhook_url(&self.alert_webhook_url)
                    .map_err(anyhow::Error::msg)?;
        }
        if !self.admin_token.is_empty() && self.admin_token.len() < 24 {
            bail!("PORTA_ADMIN_TOKEN must contain at least 24 characters");
        }
        if self
            .admin_listen
            .as_deref()
            .is_some_and(|value| !value.is_empty())
        {
            if self.admin_token.is_empty() {
                bail!("PORTA_ADMIN_TOKEN is required when the admin listener is enabled");
            }
            validate_loopback_address(self.admin_listen.as_deref().unwrap(), "--admin-listen")?;
        } else {
            self.admin_listen = None;
        }
        if let Some(path) = &self.client_downloads {
            if !path.is_absolute() {
                bail!("--client-downloads must be an absolute path");
            }
            if !path
                .metadata()
                .with_context(|| format!("open client downloads directory {}", path.display()))?
                .is_dir()
            {
                bail!("--client-downloads must name a directory");
            }
        }
        if self.mtu < 576 || self.mtu > 9000 {
            bail!("MTU {} is outside 576..9000", self.mtu);
        }
        if !(1..=crate::data::tun::MAX_TUN_QUEUES).contains(&self.tun_queues) {
            bail!(
                "--tun-queues {} must be between 1 and {}",
                self.tun_queues,
                crate::data::tun::MAX_TUN_QUEUES
            );
        }
        if self.max_egress_mbps == Some(0) {
            bail!("--max-egress-mbps must be at least 1");
        }
        self.ws_path = self.ws_path.trim().to_owned();
        if !porta_wire::manifest::valid_ws_path(&self.ws_path) {
            bail!(
                "--ws-path {:?} must start with '/' and contain only URL-safe path segments (2..=128 chars, no trailing '/' or '..')",
                self.ws_path
            );
        }
        self.manifest_path = self.manifest_path.trim().to_owned();
        if !porta_wire::manifest::valid_ws_path(&self.manifest_path) {
            bail!(
                "--manifest-path {:?} must start with '/' and contain only URL-safe path segments (2..=128 chars, no trailing '/' or '..')",
                self.manifest_path
            );
        }
        if reserved_server_path(&self.manifest_path) {
            bail!(
                "--manifest-path {:?} collides with a built-in Porta server endpoint",
                self.manifest_path
            );
        }
        if reserved_server_path(&self.ws_path) || self.ws_path == self.manifest_path {
            bail!(
                "--ws-path {:?} collides with a built-in Porta server endpoint",
                self.ws_path
            );
        }
        self.validate_ipv6()?;
        if self.readiness_timeout.is_zero() {
            bail!("--readiness-timeout must be positive");
        }
        self.validate_resolver()?;
        self.validate_identity()?;
        self.validate_federation()?;
        self.validate_tpm_ca_dir()?;
        self.validate_distribution()?;
        if !self.dns.is_empty() {
            let dns = self.dns.parse::<Ipv4Addr>().context(
                "advertised DNS must be a unicast IPv4 address, not loopback or link-local",
            )?;
            if dns.is_loopback()
                || dns.is_link_local()
                || dns.is_broadcast()
                || dns.is_unspecified()
                || dns.is_multicast()
            {
                bail!("advertised DNS must be a unicast IPv4 address, not loopback or link-local");
            }
        }
        let has_static_cert = self.tls_cert.is_some() || self.tls_key.is_some();
        if self.tls_cert.is_some() != self.tls_key.is_some() {
            bail!("--tls-cert and --tls-key must be provided together");
        }
        let domain = self
            .acme_domain
            .as_deref()
            .map(normalize_domain)
            .unwrap_or_default();
        self.acme_domain = (!domain.is_empty()).then_some(domain.clone());
        let mut normalized_sni = Vec::new();
        for raw_sni in &self.tls_sni {
            for item in raw_sni.split(',') {
                let normalized = normalize_domain(item);
                if normalized.is_empty() {
                    continue;
                }
                let valid = if let Some(rest) = normalized.strip_prefix("*.") {
                    valid_dns_name(rest)
                } else {
                    valid_dns_name(&normalized)
                };
                if !valid {
                    bail!(
                        "--tls-sni {item:?} must be a fully qualified DNS name or single-label wildcard (*.example.com)"
                    );
                }
                if !normalized_sni.contains(&normalized) {
                    normalized_sni.push(normalized);
                }
            }
        }
        self.tls_sni = normalized_sni;

        let mut trusted = TrustedProxies::empty();
        if self.behind_proxy || self.trust_proxy_headers {
            trusted.add_spec("loopback")?;
        }
        for spec in &self.trusted_proxies {
            trusted.add_spec(spec)?;
        }
        self.parsed_trusted_proxies = trusted;

        if self.behind_proxy {
            if self.acme_domain.is_some()
                || !self.acme_email.trim().is_empty()
                || has_static_cert
                || !self.tls_sni.is_empty()
            {
                bail!("--behind-proxy cannot be combined with ACME or static TLS options");
            }
            validate_loopback_address(&self.listen, "--listen for --behind-proxy")?;
        } else if has_static_cert {
            if self.acme_domain.is_some() || !self.acme_email.trim().is_empty() {
                bail!("static TLS cannot be combined with --acme-domain or --acme-email");
            }
        } else {
            if !valid_dns_name(&domain) {
                bail!("--acme-domain is required and must be a fully qualified DNS name without a scheme or port");
            }
            if self.acme_cache.as_os_str().is_empty() {
                bail!("--acme-cache must not be empty when --acme-domain is set");
            }
            if self.tls_sni.iter().any(|sni| sni != &domain) {
                bail!(
                    "--tls-sni requires --tls-cert and --tls-key (ACME mode already restricts SNI to --acme-domain)"
                );
            }
        }
        if !self.behind_proxy {
            parse_listen_address(&self.listen)
                .with_context(|| "public listen address must use a fixed port from 1 to 65535")?;
        }
        if !self.readiness_egress_url.is_empty() {
            let uri = self
                .readiness_egress_url
                .parse::<http::Uri>()
                .context("--readiness-egress-url must be an HTTP(S) URL without credentials")?;
            let valid_scheme = matches!(uri.scheme_str(), Some("http" | "https"));
            let valid_authority = uri
                .authority()
                .is_some_and(|authority| !authority.as_str().contains('@'));
            if !valid_scheme || !valid_authority {
                bail!("--readiness-egress-url must be an HTTP(S) URL without credentials");
            }
        }
        if !self.readiness_dns_name.is_empty() && self.dns.is_empty() {
            bail!("--dns must be an IP address when --readiness-dns-name is configured");
        }
        self.validate_upstream()?;
        self.validate_routing()?;
        Ok(())
    }

    /// Path beside the client registry.
    fn beside_registry(&self, name: &str) -> PathBuf {
        self.client_registry
            .parent()
            .unwrap_or_else(|| std::path::Path::new(""))
            .join(name)
    }

    fn validate_tpm_ca_dir(&self) -> Result<()> {
        if let Some(directory) = &self.tpm_ca_dir {
            if !directory.is_absolute() || !directory.is_dir() {
                bail!("--tpm-ca-dir must be an absolute path to a directory of TPM vendor CA certificates");
            }
        }
        Ok(())
    }

    fn validate_user_sign_in(&mut self, oidc: bool) -> Result<()> {
        self.sso_user_domains = self
            .sso_user_domains
            .iter()
            .map(|domain| domain.trim().trim_start_matches('@').to_ascii_lowercase())
            .filter(|domain| !domain.is_empty())
            .collect();
        if self.sso_user_domains.is_empty() {
            if self.sso_users.is_some() {
                bail!("--sso-users requires --sso-user-domains");
            }
            return Ok(());
        }
        for domain in &self.sso_user_domains {
            let valid = domain.len() <= 253
                && domain.contains('.')
                && domain.split('.').all(|label| {
                    !label.is_empty()
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                });
            if !valid {
                bail!("--sso-user-domains: {domain:?} is not a domain name");
            }
        }
        if !oidc {
            bail!("--sso-user-domains requires --oidc-issuer, --oidc-client-id and --oidc-redirect-url");
        }
        if self.admin_token.is_empty() {
            bail!("--sso-user-domains requires PORTA_ADMIN_TOKEN, which seals the tokens of the accounts it creates");
        }
        if self.federation_primary.is_some() {
            bail!("--sso-user-domains belongs on the primary gateway, not on a replica");
        }
        if !(1..=100).contains(&self.sso_max_devices) {
            bail!("--sso-max-devices must be between 1 and 100");
        }
        if self.sso_users.is_none() {
            self.sso_users = Some(self.beside_registry("sso-users.json"));
        }
        Ok(())
    }

    fn validate_federation(&mut self) -> Result<()> {
        if !self.federation_token.is_empty()
            && self.federation_token.len() < crate::ops::federation::MIN_TOKEN_LENGTH
        {
            bail!(
                "PORTA_FEDERATION_TOKEN must contain at least {} characters",
                crate::ops::federation::MIN_TOKEN_LENGTH
            );
        }
        if let Some(primary) = &self.federation_primary {
            let normalized_primary = normalize_https_origin(primary)
                .context("--federation-primary must be the HTTPS origin of the primary gateway")?;
            if self.federation_token.is_empty() {
                bail!("PORTA_FEDERATION_TOKEN is required with --federation-primary");
            }
            let mut normalized_backups = Vec::with_capacity(self.federation_backups.len());
            for raw_backup in &self.federation_backups {
                let backup = normalize_https_origin(raw_backup).context(
                    "--federation-backup must be an HTTPS origin, for example https://hub2.example.com",
                )?;
                if backup != normalized_primary && !normalized_backups.contains(&backup) {
                    normalized_backups.push(backup);
                }
            }
            let mut all_origins = Vec::with_capacity(1 + normalized_backups.len());
            all_origins.push(normalized_primary.clone());
            all_origins.extend(normalized_backups.iter().cloned());
            let mut parsed_dials = Vec::with_capacity(self.federation_dials.len());
            for spec in &self.federation_dials {
                let entry = parse_federation_dial_spec(spec, &all_origins)?;
                if !parsed_dials.contains(&entry) {
                    parsed_dials.push(entry);
                }
            }
            self.federation_primary = Some(normalized_primary);
            self.federation_backups = normalized_backups;
            self.parsed_federation_dials = parsed_dials;
        } else {
            if !self.federation_backups.is_empty() {
                bail!("--federation-backup requires --federation-primary");
            }
            if !self.federation_dials.is_empty() {
                bail!("--federation-dial requires --federation-primary");
            }
            if self.federation_ca.is_some() {
                bail!("--federation-ca requires --federation-primary");
            }
            if self.federation_proxy_enrollment {
                bail!("--federation-proxy-enrollment requires --federation-primary");
            }
        }
        Ok(())
    }

    fn validate_distribution(&mut self) -> Result<()> {
        if self.max_tunnels == Some(0) {
            bail!("--max-tunnels must be at least 1");
        }
        if self.max_monthly_bytes == Some(0) {
            bail!("--max-monthly-bytes must be greater than zero");
        }
        if let Some(raw_camo) = self.camouflage_upstream.clone() {
            let trimmed = raw_camo.trim().trim_end_matches('/').to_owned();
            if trimmed.is_empty() {
                self.camouflage_upstream = None;
            } else {
                let parsed = reqwest::Url::parse(&trimmed)
                    .context("--camouflage-upstream must be a valid HTTP or HTTPS origin")?;
                let valid_scheme = matches!(parsed.scheme(), "http" | "https");
                if !valid_scheme
                    || parsed.host_str().is_none()
                    || !parsed.username().is_empty()
                    || parsed.password().is_some()
                    || !matches!(parsed.path(), "" | "/")
                    || parsed.query().is_some()
                    || parsed.fragment().is_some()
                {
                    bail!("--camouflage-upstream must be an HTTP(S) origin URL without path, query, fragment, or credentials");
                }
                let raw_host = parsed
                    .host_str()
                    .unwrap_or_default()
                    .trim_matches(['[', ']']);
                if let Ok(ip) = raw_host.parse::<IpAddr>() {
                    let is_link_local = match ip {
                        IpAddr::V4(v4) => {
                            v4.is_link_local()
                                || v4.is_unspecified()
                                || v4.is_broadcast()
                                || v4.is_multicast()
                        }
                        IpAddr::V6(v6) => {
                            v6.is_unicast_link_local() || v6.is_unspecified() || v6.is_multicast()
                        }
                    };
                    if is_link_local {
                        bail!("--camouflage-upstream cannot target link-local, metadata, unspecified, or multicast addresses");
                    }
                    let target_port = parsed.port_or_known_default().unwrap_or(80);
                    if let Ok(Some(admin_addr)) = self.admin_address() {
                        if ip.is_loopback() && target_port == admin_addr.port() {
                            bail!("--camouflage-upstream cannot point to --admin-listen ({admin_addr})");
                        }
                    }
                }
                if !self.disable_public_portal {
                    bail!(
                        "--camouflage-upstream requires --disable-public-portal to prevent decoy content from sharing an origin with authenticated portal and admin endpoints"
                    );
                }
                self.camouflage_upstream = Some(trimmed);
            }
        }
        if let Some(raw_origin) = self.public_origin.clone() {
            let trimmed = raw_origin.trim();
            if trimmed.is_empty() {
                self.public_origin = None;
            } else {
                let normalized = normalize_https_origin(trimmed).context(
                    "--public-origin must be an HTTPS origin such as https://jp1.example.com",
                )?;
                self.public_origin = Some(normalized);
            }
        }
        if let Some(raw_url) = self.download_base_url.clone() {
            let trimmed = raw_url.trim().trim_end_matches('/').to_owned();
            if trimmed.is_empty() {
                self.download_base_url = None;
            } else {
                let parsed = reqwest::Url::parse(&trimmed)
                    .context("--download-base-url must be a valid HTTPS URL")?;
                if parsed.scheme() != "https"
                    || parsed.host_str().is_none()
                    || !parsed.username().is_empty()
                    || parsed.password().is_some()
                    || parsed.query().is_some()
                    || parsed.fragment().is_some()
                {
                    bail!("--download-base-url must be an HTTPS URL without credentials, query, or fragment");
                }
                self.download_base_url = Some(trimmed);
            }
        }
        if let Some(secret_path) = &self.manifest_secret_file {
            let content = std::fs::read_to_string(secret_path).with_context(|| {
                format!("read --manifest-secret-file {}", secret_path.display())
            })?;
            let secret = content.trim();
            if secret.len() < 12 {
                bail!("--manifest-secret-file must contain at least 12 characters");
            }
            self.manifest_secret = secret.to_owned();
        } else if !self.manifest_secret.is_empty() {
            let secret = self.manifest_secret.trim().to_owned();
            if secret.len() < 12 {
                bail!("PORTA_MANIFEST_SECRET must contain at least 12 characters");
            }
            self.manifest_secret = secret;
        }
        if self.manifest_signing_key.is_none()
            && (!self.manifest_extra_signing_keys.is_empty()
                || !self.manifest_gateways.is_empty()
                || !self.manifest_bootstrap_urls.is_empty()
                || !self.manifest_doh_urls.is_empty()
                || !self.manifest_secret.is_empty()
                || (self.manifest_export_path.is_some() && self.federation_primary.is_none()))
        {
            bail!("--manifest-extra-signing-key, --manifest-gateway, --manifest-bootstrap-url, --manifest-doh-url, and manifest secrets require --manifest-signing-key (--manifest-export-path requires --manifest-signing-key or --federation-primary)");
        }
        if let Some(key_path) = &self.manifest_signing_key {
            let raw = std::fs::read_to_string(key_path)
                .with_context(|| format!("read --manifest-signing-key {}", key_path.display()))?;
            porta_wire::manifest::parse_signing_key(&raw)
                .context("--manifest-signing-key is not a valid P-256 PKCS#8 private key")?;
            if self.manifest_extra_signing_keys.len()
                > porta_wire::manifest::MAX_MANIFEST_SIGNATURES
            {
                bail!(
                    "at most {} --manifest-extra-signing-key values are supported",
                    porta_wire::manifest::MAX_MANIFEST_SIGNATURES
                );
            }
            for extra_path in &self.manifest_extra_signing_keys {
                let extra_raw = std::fs::read_to_string(extra_path).with_context(|| {
                    format!("read --manifest-extra-signing-key {}", extra_path.display())
                })?;
                porta_wire::manifest::parse_signing_key(&extra_raw).context(
                    "--manifest-extra-signing-key is not a valid P-256 PKCS#8 private key",
                )?;
            }
            if self.manifest_ttl < Duration::from_secs(60)
                || self.manifest_ttl > Duration::from_secs(30 * 24 * 3600)
            {
                bail!("--manifest-ttl must be between 60s and 30d");
            }
            for spec in &self.manifest_gateways {
                parse_manifest_gateway_spec(spec)
                    .map_err(|err| anyhow::anyhow!("--manifest-gateway {spec:?}: {err}"))?;
            }
            for source in &self.manifest_bootstrap_urls {
                if !porta_wire::manifest::valid_bootstrap_source(source) {
                    bail!("--manifest-bootstrap-url {source:?} must be an https:// URL or dns:<domain>");
                }
            }
            for doh in &self.manifest_doh_urls {
                if !porta_wire::manifest::valid_https_url(doh) {
                    bail!("--manifest-doh-url {doh:?} must be an https:// URL");
                }
            }
        }
        let mut normalized_backups = Vec::with_capacity(self.profile_backup_servers.len());
        for server in &self.profile_backup_servers {
            let normalized = normalize_https_origin(server).with_context(|| {
                format!("--profile-backup-server {server:?} must be an HTTPS origin")
            })?;
            if !normalized_backups.contains(&normalized) {
                normalized_backups.push(normalized);
            }
        }
        self.profile_backup_servers = normalized_backups;
        if let Some(transport) = &self.profile_transport {
            let parsed: porta_wire::manifest::ManifestTransport =
                transport.parse().map_err(|_| {
                    anyhow::anyhow!("--profile-transport must be auto, prefer_h2, h3, h2, or ws")
                })?;
            self.profile_transport = Some(parsed.as_str().to_owned());
        }
        for doh in &self.profile_doh {
            if !doh.eq_ignore_ascii_case("auto") && !porta_wire::manifest::valid_https_url(doh) {
                bail!("--profile-doh {doh:?} must be 'auto' or an https:// URL");
            }
        }
        if self.profile_manifest_only
            && self.manifest_signing_key.is_none()
            && self.federation_primary.is_none()
        {
            bail!(
                "--profile-manifest-only requires --manifest-signing-key or --federation-primary"
            );
        }
        if self.profile_inline_manifest
            && self.manifest_signing_key.is_none()
            && self.federation_primary.is_none()
        {
            bail!(
                "--profile-inline-manifest requires --manifest-signing-key or --federation-primary"
            );
        }
        let mut normalized_relays = Vec::with_capacity(self.profile_relays.len());
        for relay in &self.profile_relays {
            let trimmed = relay.trim();
            if trimmed.is_empty() {
                bail!("--profile-relay cannot be empty");
            }
            let normalized = if let Some((origin, addr)) = trimmed.split_once('=') {
                let origin = normalize_https_origin(origin).with_context(|| {
                    format!("--profile-relay {relay:?}: origin before '=' must be an HTTPS origin")
                })?;
                let parsed_origin = reqwest::Url::parse(&origin).expect("validated HTTPS origin");
                let default_port = parsed_origin.port_or_known_default().unwrap_or(443);
                let sock = porta_client::tunnel::parse_dial_address(addr.trim(), default_port)
                    .map_err(|err| anyhow::anyhow!("--profile-relay {relay:?}: {err}"))?;
                format!("{origin}={sock}")
            } else {
                let sock = porta_client::tunnel::parse_dial_address(trimmed, 443)
                    .map_err(|err| anyhow::anyhow!("--profile-relay {relay:?}: {err}"))?;
                sock.to_string()
            };
            if !normalized_relays.contains(&normalized) {
                normalized_relays.push(normalized);
            }
        }
        self.profile_relays = normalized_relays;
        if self.profile_exclude_routes.len() > 32 {
            bail!("at most 32 --profile-exclude-route prefixes are allowed");
        }
        let mut normalized_profile_excludes = Vec::with_capacity(self.profile_exclude_routes.len());
        for route in &self.profile_exclude_routes {
            let normalized = route.trunc();
            if normalized.prefix_len() == 0
                || normalized.addr().is_unspecified()
                || normalized.addr().is_loopback()
                || normalized.addr().is_multicast()
                || matches!(normalized, ipnet::IpNet::V6(v6) if v6.addr().is_unicast_link_local())
            {
                bail!("--profile-exclude-route {normalized} must be a non-default routable unicast CIDR");
            }
            if !normalized_profile_excludes.contains(&normalized) {
                normalized_profile_excludes.push(normalized);
            }
        }
        self.profile_exclude_routes = normalized_profile_excludes;
        if let Some(raw_ws_path) = self.profile_ws_path.take() {
            let trimmed = raw_ws_path.trim();
            if !trimmed.is_empty() {
                if !porta_wire::manifest::valid_ws_path(trimmed) {
                    bail!(
                        "--profile-ws-path {raw_ws_path:?} must start with '/' and contain only URL-safe path segments"
                    );
                }
                if reserved_server_path(trimmed) || trimmed == self.manifest_path {
                    bail!(
                        "--profile-ws-path {raw_ws_path:?} collides with a built-in Porta server endpoint"
                    );
                }
                self.profile_ws_path = Some(trimmed.to_owned());
            }
        }
        if let Some(raw_sni) = self.profile_tls_sni.take() {
            let normalized = raw_sni.trim().trim_end_matches('.').to_ascii_lowercase();
            if !normalized.is_empty() {
                if !porta_wire::manifest::valid_tls_sni_host(&normalized) {
                    bail!(
                        "--profile-tls-sni {raw_sni:?} must be a valid DNS hostname (not an IP address)"
                    );
                }
                self.profile_tls_sni = Some(normalized);
            }
        }
        if let Some(raw_tp) = self.profile_thumbprint.take() {
            let trimmed = raw_tp.trim();
            if !trimmed.is_empty() {
                let normalized = porta_wire::manifest::normalize_sha256_thumbprint(trimmed)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "--profile-thumbprint {raw_tp:?} must be a 64-character hexadecimal SHA-256 certificate digest"
                        )
                    })?;
                self.profile_thumbprint = Some(normalized);
            }
        }
        if let Some(raw_evasion) = self.profile_evasion.take() {
            let trimmed = raw_evasion.trim();
            if !trimmed.is_empty() {
                porta_wire::evasion::EvasionConfig::from_preset(trimmed)
                    .map_err(|err| anyhow::anyhow!("--profile-evasion {raw_evasion:?}: {err}"))?;
                self.profile_evasion = Some(trimmed.to_ascii_lowercase());
            }
        }
        if let Some(raw_tls_ech) = self.profile_tls_ech.take() {
            let trimmed = raw_tls_ech.trim();
            if !trimmed.is_empty() {
                let parsed: porta_wire::evasion::TlsEchMode = trimmed
                    .parse()
                    .map_err(|err| anyhow::anyhow!("--profile-tls-ech {raw_tls_ech:?}: {err}"))?;
                self.profile_tls_ech = Some(parsed.as_str().to_owned());
            }
        }
        if let Some(raw_ech_config) = self.profile_ech_config.take() {
            let trimmed = raw_ech_config.trim();
            if !trimmed.is_empty() {
                if !porta_wire::evasion::valid_ech_config_base64(trimmed) {
                    anyhow::bail!(
                        "--profile-ech-config {raw_ech_config:?} must be a valid base64-encoded RFC 9849 ECHConfigList"
                    );
                }
                self.profile_ech_config = Some(trimmed.to_owned());
            }
        }
        Ok(())
    }

    fn validate_identity(&mut self) -> Result<()> {
        if self.admin_store.is_none() {
            self.admin_store = Some(self.beside_registry("admins.json"));
        }
        if self.audit_log.is_none() {
            self.audit_log = Some(self.beside_registry("audit.log"));
        }
        let configured = [
            &self.oidc_issuer,
            &self.oidc_client_id,
            &self.oidc_redirect_url,
        ]
        .iter()
        .filter(|value| !value.is_empty())
        .count();
        self.validate_user_sign_in(configured == 3)?;
        if configured == 0 {
            if self.oidc_ca.is_some() || !self.oidc_client_secret.is_empty() {
                bail!("--oidc-ca and PORTA_OIDC_CLIENT_SECRET require --oidc-issuer");
            }
            return Ok(());
        }
        if configured != 3 {
            bail!("--oidc-issuer, --oidc-client-id and --oidc-redirect-url are required together");
        }
        let issuer = normalize_https_origin(&self.oidc_issuer)
            .or_else(|_| {
                reqwest::Url::parse(&self.oidc_issuer)
                    .ok()
                    .filter(|url| url.scheme() == "https" && url.host_str().is_some())
                    .map(|url| url.as_str().trim_end_matches('/').to_owned())
                    .context("invalid issuer")
            })
            .context("--oidc-issuer must be an HTTPS URL")?;
        self.oidc_issuer = issuer;
        let redirect = reqwest::Url::parse(&self.oidc_redirect_url)
            .ok()
            .filter(|url| url.scheme() == "https" && url.path() == "/auth/oidc/callback")
            .context("--oidc-redirect-url must be https://<this gateway>/auth/oidc/callback")?;
        self.oidc_redirect_url = redirect.into();
        Ok(())
    }

    fn validate_ipv6(&mut self) -> Result<()> {
        let Some(prefix) = self.ipv6_pool else {
            if self.ipv6_routed {
                bail!("--ipv6-routed requires --ipv6-pool");
            }
            return Ok(());
        };
        crate::state::pool::Ipv6Pool::new(self.pool, prefix)
            .map_err(|error| anyhow::anyhow!("--ipv6-pool: {error}"))?;
        if usize::from(self.mtu) < porta_wire::ip::IPV6_MIN_MTU {
            bail!("--ipv6-pool needs --mtu of at least 1280, the IPv6 minimum");
        }
        if self.has_default_upstream() {
            bail!("--ipv6-pool is not supported on a cascade relay (--upstream or --upstream-manifest) yet; its next hop carries IPv4 only");
        }
        Ok(())
    }

    /// IPv6 addresses for dual-stack leases.
    pub fn ipv6(&self) -> Option<crate::state::pool::Ipv6Pool> {
        self.ipv6_pool
            .and_then(|prefix| crate::state::pool::Ipv6Pool::new(self.pool, prefix).ok())
    }

    /// The gateway's address on the client pool.
    pub fn gateway_address(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.pool.network()) + 1)
    }

    /// Upstream resolvers of the built-in resolver.
    pub fn resolver_upstreams(&self) -> Result<Vec<SocketAddr>> {
        let mut upstreams = Vec::new();
        for value in &self.dns_upstreams {
            let address = value
                .parse::<SocketAddr>()
                .or_else(|_| value.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
                .with_context(|| {
                    format!("--dns-upstream {value:?} must be an IP address or IP:PORT")
                })?;
            upstreams.push(address);
        }
        if upstreams.is_empty() {
            upstreams = std::fs::read_to_string("/etc/resolv.conf")
                .map(|text| system_nameservers(&text))
                .unwrap_or_default();
        }
        let gateway = IpAddr::V4(self.gateway_address());
        upstreams.retain(|address| address.ip() != gateway);
        if upstreams.is_empty() {
            upstreams.push(SocketAddr::from(([1, 1, 1, 1], 53)));
        }
        Ok(upstreams)
    }

    /// Domestic China DNS upstreams configured via `--dns-china-upstream`.
    pub fn resolver_china_upstreams(&self) -> Result<Vec<SocketAddr>> {
        let gateway = IpAddr::V4(self.gateway_address());
        let mut upstreams = Vec::new();
        for raw in &self.dns_china_upstreams {
            for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if part.eq_ignore_ascii_case("auto") {
                    for preset in [
                        SocketAddr::from(([223, 5, 5, 5], 53)),
                        SocketAddr::from(([119, 29, 29, 29], 53)),
                    ] {
                        if !upstreams.contains(&preset) {
                            upstreams.push(preset);
                        }
                    }
                    continue;
                }
                let address = part
                    .parse::<SocketAddr>()
                    .or_else(|_| part.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
                    .with_context(|| {
                        format!(
                            "--dns-china-upstream {part:?} must be 'auto', an IP address, or IP:PORT"
                        )
                    })?;
                if address.ip() != gateway && !upstreams.contains(&address) {
                    upstreams.push(address);
                }
            }
        }
        Ok(upstreams)
    }

    /// Conditional forwarding of the built-in resolver, by domain.
    pub fn resolver_forwards(&self) -> Result<Vec<(String, SocketAddr)>> {
        self.dns_forwards
            .iter()
            .map(|spec| {
                let (domain, address) = spec
                    .split_once('=')
                    .context("--dns-forward must be DOMAIN=ADDRESS")?;
                let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
                let valid = !domain.is_empty()
                    && domain.len() <= 253
                    && domain.split('.').all(|label| {
                        !label.is_empty()
                            && label.len() <= 63
                            && label.bytes().all(|byte| {
                                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
                            })
                    });
                if !valid {
                    bail!("--dns-forward domain {domain:?} is invalid");
                }
                let address = address
                    .parse::<SocketAddr>()
                    .or_else(|_| address.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
                    .with_context(|| {
                        format!("--dns-forward {spec:?} needs an IP address or IP:PORT")
                    })?;
                Ok((domain, address))
            })
            .collect()
    }

    fn validate_resolver(&mut self) -> Result<()> {
        if !self.dns_resolver {
            if !self.dns_upstreams.is_empty()
                || self.dns_blocklist.is_some()
                || !self.dns_forwards.is_empty()
                || !self.dns_china_upstreams.is_empty()
            {
                bail!("--dns-upstream, --dns-china-upstream, --dns-forward and --dns-blocklist require --dns-resolver");
            }
            return Ok(());
        }
        self.resolver_upstreams()?;
        self.resolver_china_upstreams()?;
        self.resolver_forwards()?;
        if let Some(path) = &self.dns_blocklist {
            if path.to_str() != Some(crate::dns::BUILTIN_SAFE_BLOCKLIST) && !path.is_absolute() {
                bail!("--dns-blocklist must be an absolute path or 'builtin:safe'");
            }
        }
        // Clients use the built-in resolver; split tunnels resolve device
        // names through it too.
        self.dns = self.gateway_address().to_string();
        if !self.routes.is_empty()
            && !self
                .dns_domains
                .iter()
                .any(|domain| domain == crate::dns::ZONE)
        {
            self.dns_domains.push(crate::dns::ZONE.to_owned());
        }
        Ok(())
    }

    fn validate_routing(&mut self) -> Result<()> {
        const MAX_ROUTES: usize = 64;
        const MAX_DNS_DOMAINS: usize = 16;
        if self.routes.len() > MAX_ROUTES {
            bail!("at most {MAX_ROUTES} --route prefixes are supported");
        }
        for route in &mut self.routes {
            *route = route.trunc();
            if route.prefix_len() == 0 {
                bail!("--route {route} is a full tunnel; omit --route instead");
            }
            if route.addr().is_loopback() || route.addr().is_multicast() {
                bail!("--route {route} is not a routable unicast prefix");
            }
            if let ipnet::IpNet::V6(route) = route {
                if self.ipv6_pool.is_none() {
                    bail!("--route {route} is IPv6 and needs --ipv6-pool");
                }
                if route.addr().is_unicast_link_local() {
                    bail!("--route {route} is not a routable unicast prefix");
                }
            }
        }
        self.routes.sort();
        self.routes.dedup();
        if self.dns_domains.len() > MAX_DNS_DOMAINS {
            bail!("at most {MAX_DNS_DOMAINS} --dns-domain values are supported");
        }
        if !self.dns_domains.is_empty() {
            if self.routes.is_empty() {
                bail!("--dns-domain requires --route; a full tunnel resolves every name through the tunnel");
            }
            if self.dns.is_empty() {
                bail!("--dns-domain requires --dns");
            }
        }
        for domain in &mut self.dns_domains {
            *domain = normalize_domain(domain);
            let single_label = !domain.contains('.')
                && !domain.is_empty()
                && domain
                    .bytes()
                    .all(|value| value.is_ascii_alphanumeric() || value == b'-');
            if !(valid_dns_name(domain) || single_label) {
                bail!("--dns-domain {domain:?} is not a DNS name");
            }
        }
        self.dns_domains.sort();
        self.dns_domains.dedup();
        if !self.routes.is_empty() && (!self.exclude_routes.is_empty() || self.bypass_china) {
            bail!(
                "--exclude-route and --bypass-china apply to full tunnels and cannot be combined with --route"
            );
        }
        for route in &mut self.exclude_routes {
            *route = route.trunc();
            if route.prefix_len() == 0 {
                bail!("--exclude-route {route} excludes the entire address family");
            }
            if route.addr().is_unspecified()
                || route.addr().is_loopback()
                || route.addr().is_multicast()
            {
                bail!("--exclude-route {route} is not a routable unicast prefix");
            }
            if let ipnet::IpNet::V6(v6) = route {
                if v6.addr().is_unicast_link_local() {
                    bail!("--exclude-route {route} is not a routable unicast prefix");
                }
            }
        }
        if self.bypass_china {
            self.exclude_routes
                .extend(porta_wire::routes::china_domestic_cidrs());
        }
        if !self.exclude_routes.is_empty() {
            self.exclude_routes = porta_wire::routes::normalize_ip_nets(&self.exclude_routes);
        }
        if self.exclude_routes.len() > porta_wire::routes::MAX_EXCLUDE_ROUTES {
            bail!(
                "at most {} excluded prefixes are supported",
                porta_wire::routes::MAX_EXCLUDE_ROUTES
            );
        }
        Ok(())
    }

    /// Whether this server forwards client traffic to a default next-hop
    /// gateway (`--upstream` or `--upstream-manifest`).
    pub fn has_default_upstream(&self) -> bool {
        self.upstream.is_some() || !self.upstream_manifests.is_empty()
    }

    /// Exits an access policy may select, with their routing tables.
    pub fn exit_tables(&self) -> Vec<(String, u32)> {
        let mut tables = Vec::new();
        // Without --upstream / --upstream-manifest the local exit is the
        // default; offering it lets a policy name it explicitly next to the
        // named exits.
        if self.local_exit || (!self.has_default_upstream() && !self.exits.is_empty()) {
            tables.push((LOCAL_EXIT.to_owned(), MAIN_TABLE));
        }
        tables.extend(
            self.exits
                .iter()
                .map(|exit| (exit.name.clone(), exit.table)),
        );
        tables
    }

    pub fn exit_names(&self) -> Vec<String> {
        self.exit_tables()
            .into_iter()
            .map(|(name, _)| name)
            .collect()
    }

    fn validate_exits(&mut self) -> Result<()> {
        if self.local_exit && !self.has_default_upstream() {
            bail!("--local-exit only applies with --upstream or --upstream-manifest; without it traffic already exits locally");
        }
        if self.exit_specs.len() > MAX_EXITS {
            bail!("at most {MAX_EXITS} --exit next hops are supported");
        }
        let mut exits = Vec::new();
        for (index, spec) in self.exit_specs.iter().enumerate() {
            let (name, rest) = spec
                .split_once('=')
                .context("--exit must be NAME=URL, for example --exit us=https://us.example.com")?;
            let name = name.trim().to_ascii_lowercase();
            if name.is_empty()
                || name.len() > 16
                || name == LOCAL_EXIT
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            {
                bail!("--exit names use 1-16 letters, digits or '-' and cannot be {LOCAL_EXIT:?}");
            }
            if exits.iter().any(|exit: &NamedExit| exit.name == name) {
                bail!("--exit {name} is given twice");
            }
            let target = parse_upstream_target_spec(rest, &format!("--exit {name}"))?;
            let suffix = name.to_ascii_uppercase().replace('-', "_");
            let token = self.exit_tokens.remove(&suffix).unwrap_or_default();
            if token.is_empty() {
                bail!("PORTA_EXIT_TOKEN_{suffix} is required with --exit {name}");
            }
            let offset = u32::try_from(index).expect("bounded exit count") + 1;
            let address = Ipv4Addr::from(u32::from(self.upstream_address) + offset);
            if self.pool.contains(&address) || address.is_broadcast() {
                bail!("--exit {name} needs {address} outside --pool; move --upstream-address");
            }
            let interface = format!("porta-up{offset}");
            if [
                self.interface.as_str(),
                self.egress_interface.as_str(),
                self.upstream_interface.as_str(),
            ]
            .contains(&interface.as_str())
            {
                bail!("--exit {name} needs interface {interface}, which is already in use");
            }
            exits.push(NamedExit {
                name,
                url: target.url,
                interface,
                address,
                token,
                table: FIRST_EXIT_TABLE + offset - 1,
                transport: target.transport,
                dial_address: target.dial_address,
                tls_sni: target.tls_sni,
                ws_path: target.ws_path,
                thumbprint: target.thumbprint,
            });
        }
        self.exits = exits;
        Ok(())
    }

    fn validate_upstream(&mut self) -> Result<()> {
        self.validate_exits()?;
        if !self.upstream_thumbprint.trim().is_empty() {
            let trimmed = self.upstream_thumbprint.trim().to_owned();
            porta_client::tls::config(None, Some(&trimmed), false)
                .map_err(|err| anyhow::anyhow!("--upstream-thumbprint: {err}"))?;
            self.upstream_thumbprint = trimmed;
        } else {
            self.upstream_thumbprint.clear();
        }
        if let Some(raw_sni) = self.upstream_tls_sni.take() {
            let normalized = raw_sni.trim().trim_end_matches('.').to_ascii_lowercase();
            if !normalized.is_empty() {
                if !porta_wire::manifest::valid_tls_sni_host(&normalized) {
                    bail!(
                        "--upstream-tls-sni {raw_sni:?} must be a valid DNS hostname (not an IP literal)"
                    );
                }
                self.upstream_tls_sni = Some(normalized);
            }
        }
        if let Some(raw_ws_path) = self.upstream_ws_path.take() {
            let trimmed = raw_ws_path.trim();
            if !trimmed.is_empty() {
                if !porta_wire::manifest::valid_ws_path(trimmed) {
                    bail!(
                        "--upstream-ws-path {raw_ws_path:?} must start with '/' and contain only URL-safe path segments"
                    );
                }
                self.upstream_ws_path = Some(trimmed.to_owned());
            }
        }
        self.parsed_upstream_doh = porta_client::doh::parse_doh_urls(&self.upstream_doh)
            .map_err(|err| anyhow::anyhow!("invalid --upstream-doh: {err}"))?;

        let mut normalized_manifests = Vec::new();
        for raw in &self.upstream_manifests {
            for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if !porta_wire::manifest::valid_bootstrap_source(part) {
                    bail!("--upstream-manifest {part:?} must be an https:// URL or dns:<domain>");
                }
                if !normalized_manifests.iter().any(|existing| existing == part) {
                    normalized_manifests.push(part.to_owned());
                }
            }
        }
        self.upstream_manifests = normalized_manifests;

        if let Some(secret_path) = &self.upstream_manifest_secret_file {
            if !secret_path.is_absolute() {
                bail!("--upstream-manifest-secret-file must be an absolute path");
            }
            let file_secret = std::fs::read_to_string(secret_path)
                .with_context(|| {
                    format!(
                        "could not read --upstream-manifest-secret-file {}",
                        secret_path.display()
                    )
                })?
                .trim_end_matches(['\r', '\n'])
                .to_owned();
            if !file_secret.is_empty() {
                self.upstream_manifest_secret = file_secret;
            }
        }

        if self.upstream_manifests.is_empty() {
            if self
                .upstream_manifest_key
                .as_deref()
                .is_some_and(|v| !v.trim().is_empty())
            {
                bail!("--upstream-manifest-key requires --upstream-manifest");
            }
            if self.upstream_manifest_secret_file.is_some()
                || !self.upstream_manifest_secret.trim().is_empty()
            {
                bail!("--upstream-manifest-secret-file / PORTA_UPSTREAM_MANIFEST_SECRET requires --upstream-manifest");
            }
        } else {
            let key = self
                .upstream_manifest_key
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .context("--upstream-manifest requires --upstream-manifest-key (or PORTA_UPSTREAM_MANIFEST_KEY)")?
                .to_owned();
            porta_wire::manifest::parse_verifying_keys(&key)
                .map_err(|err| anyhow::anyhow!("--upstream-manifest-key: {err}"))?;
            self.upstream_manifest_key = Some(key);
            if !self.upstream_manifest_secret.is_empty() && self.upstream_manifest_secret.len() < 12
            {
                bail!(
                    "PORTA_UPSTREAM_MANIFEST_SECRET / --upstream-manifest-secret-file must be at least 12 characters"
                );
            }
        }

        let has_manifest = !self.upstream_manifests.is_empty();
        if self.upstream.is_none() && !has_manifest {
            if self.upstream_dial.is_some() {
                bail!("--upstream-dial requires --upstream");
            }
            if self.upstream_tls_sni.is_some() {
                bail!("--upstream-tls-sni requires --upstream or --upstream-manifest");
            }
            if self.upstream_ws_path.is_some() {
                bail!("--upstream-ws-path requires --upstream or --upstream-manifest");
            }
            if !self.upstream_backups.is_empty() {
                bail!("--upstream-backup requires --upstream or --upstream-manifest");
            }
            if !self.upstream_doh.is_empty() && self.exits.is_empty() {
                bail!("--upstream-doh requires --upstream, --upstream-manifest, or --exit");
            }
            if !self.exits.is_empty() {
                self.resolve_upstream_identity()?;
            }
            return Ok(());
        }

        if let Some(upstream) = self.upstream.as_deref() {
            let normalized_upstream = normalize_https_origin(upstream).context(
                "--upstream must be the HTTPS origin of the next-hop gateway, for example https://exit.example.com",
            )?;
            let default_port = reqwest::Url::parse(&normalized_upstream)
                .ok()
                .and_then(|u| u.port_or_known_default())
                .unwrap_or(443);
            if let Some(raw_dial) = &self.upstream_dial {
                let parsed =
                    porta_client::tunnel::parse_dial_address(raw_dial.trim(), default_port)
                        .map_err(|err| anyhow::anyhow!("--upstream-dial {raw_dial:?}: {err}"))?;
                self.upstream_dial_address = Some(parsed);
            }
            self.upstream = Some(normalized_upstream);
        } else if self.upstream_dial.is_some() {
            bail!("--upstream-dial requires --upstream (for manifest gateways, advertise dial IPs in the manifest)");
        }
        let mut backups = Vec::with_capacity(self.upstream_backups.len());
        for spec in &self.upstream_backups {
            let target = parse_upstream_target_spec(spec, "--upstream-backup")?;
            if !backups.contains(&target) {
                backups.push(target);
            }
        }
        self.parsed_upstream_backups = backups;
        if self.upstream_token.is_empty() {
            bail!("PORTA_UPSTREAM_TOKEN is required with --upstream or --upstream-manifest");
        }
        if !valid_interface_name(&self.upstream_interface) {
            bail!("--upstream-interface must be a valid interface name");
        }
        if self.upstream_interface == self.interface
            || (!self.egress_interface.is_empty()
                && self.upstream_interface == self.egress_interface)
        {
            bail!("--upstream-interface must differ from --interface and --egress-interface");
        }
        let address = self.upstream_address;
        if address.is_unspecified()
            || address.is_loopback()
            || address.is_multicast()
            || address.is_broadcast()
            || self.pool.contains(&address)
        {
            bail!("--upstream-address must be a unicast address outside --pool");
        }
        self.resolve_upstream_identity()
    }

    /// Next hops share one device key; it defaults to
    /// upstream-identity.json beside the client registry.
    fn resolve_upstream_identity(&mut self) -> Result<()> {
        if let Some(path) = &self.upstream_ca {
            if !path.is_absolute() {
                bail!("--upstream-ca must be an absolute path");
            }
        }
        let identity = match self.upstream_identity.take() {
            Some(path) => path,
            None => self
                .client_registry
                .parent()
                .unwrap_or_else(|| std::path::Path::new(""))
                .join("upstream-identity.json"),
        };
        self.upstream_identity = Some(if identity.is_absolute() {
            identity
        } else {
            std::env::current_dir()
                .context("resolve --upstream-identity")?
                .join(identity)
        });
        Ok(())
    }

    fn normalize_optional_path(path: &mut Option<PathBuf>) {
        if path
            .as_ref()
            .is_some_and(|path| path.as_os_str().is_empty())
        {
            *path = None;
        }
    }

    pub fn dns_address(&self) -> Result<Option<Ipv4Addr>> {
        if self.dns.is_empty() {
            Ok(None)
        } else {
            Ok(Some(self.dns.parse()?))
        }
    }

    pub fn listen_address(&self) -> Result<SocketAddr> {
        parse_listen_address(&self.listen)
    }

    pub fn admin_address(&self) -> Result<Option<SocketAddr>> {
        self.admin_listen
            .as_deref()
            .map(parse_listen_address)
            .transpose()
    }
}

fn parse_duration(value: &str) -> Result<Duration, String> {
    crate::wire::duration::parse_duration(value).map_err(|error| error.to_string())
}

pub fn parse_byte_limit(value: &str) -> std::result::Result<u64, String> {
    let cleaned = value.trim().replace('_', "");
    if cleaned.is_empty() {
        return Err("byte size is required".to_owned());
    }
    let split = cleaned
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(cleaned.len());
    let (digits, unit) = cleaned.split_at(split);
    if digits.is_empty() {
        return Err(format!("invalid byte size {value:?}"));
    }
    let number: u64 = digits
        .parse()
        .map_err(|_| format!("invalid byte count in {value:?}"))?;
    let multiplier: u64 = match unit.trim().to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" => 1_000,
        "m" | "mb" => 1_000_000,
        "g" | "gb" => 1_000_000_000,
        "t" | "tb" => 1_000_000_000_000,
        "p" | "pb" => 1_000_000_000_000_000,
        "kib" => 1_024,
        "mib" => 1_024 * 1_024,
        "gib" => 1_024 * 1_024 * 1_024,
        "tib" => 1_024_u64.pow(4),
        "pib" => 1_024_u64.pow(5),
        _ => return Err(format!("unsupported byte unit in {value:?}")),
    };
    let total = number
        .checked_mul(multiplier)
        .ok_or_else(|| format!("byte size {value:?} overflows u64"))?;
    if total == 0 {
        return Err("byte limit must be greater than zero".to_owned());
    }
    Ok(total)
}

fn parse_min_client_version(value: &str) -> Result<String, String> {
    crate::transport::session::parse_version(value)
        .map(|_| value.trim().to_owned())
        .ok_or_else(|| format!("{value:?} is not a MAJOR.MINOR.PATCH version"))
}

fn parse_path(value: &str) -> Result<PathBuf, String> {
    if value.contains('\0') {
        Err("path contains a NUL byte".into())
    } else {
        Ok(PathBuf::from(value))
    }
}

pub fn version_requested<I, T>(arguments: I) -> bool
where
    I: IntoIterator<Item = T>,
    T: AsRef<std::ffi::OsStr>,
{
    let arguments = arguments.into_iter().collect::<Vec<_>>();
    arguments.len() == 1
        && matches!(
            arguments[0].as_ref().to_str(),
            Some("--version" | "-version")
        )
}

pub(crate) fn parse_listen_address(value: &str) -> Result<SocketAddr> {
    let address = if let Some(port) = value.strip_prefix(':') {
        let port = port.parse::<u16>()?;
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)
    } else {
        value.parse()?
    };
    if address.port() == 0 {
        bail!("listen port must be between 1 and 65535");
    }
    Ok(address)
}

fn validate_loopback_address(value: &str, option: &str) -> Result<()> {
    let address = parse_listen_address(value).with_context(|| format!("parse {option}"))?;
    if !address.ip().is_loopback() {
        bail!("{option} requires a loopback address");
    }
    Ok(())
}

fn normalize_domain(value: &str) -> String {
    value.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// IPv4 and IPv6 `nameserver` entries of a resolv.conf.
fn system_nameservers(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .filter_map(|value| value.trim().split('%').next()?.parse::<IpAddr>().ok())
        .map(|ip| SocketAddr::new(ip, 53))
        .collect()
}

/// Returns `true` when `path` collides with a built-in Porta portal, admin,
/// health, attestation, MASQUE, or HTTP/2 tunnel endpoint.
pub fn reserved_server_path(path: &str) -> bool {
    matches!(
        path,
        "/" | "/join"
            | "/join/redeem"
            | "/access"
            | "/admin"
            | "/admin/sign-in"
            | "/healthz"
            | "/readyz"
            | "/metrics"
            | "/api/gateway"
            | "/api/client-access"
            | "/v1/version"
            | crate::transport::session::TUNNEL_PATH
            | porta_wire::attestation::ATTESTATION_PATH
            | porta_wire::attestation::ATTESTATION_CHALLENGE_PATH
    ) || [
        "/admin/",
        "/join/",
        "/assets/",
        "/portal/",
        "/auth/",
        "/federation/",
        "/download/",
        "/.well-known/",
        "/api/me",
        "/api/admins",
        "/api/audit",
        "/api/clients",
    ]
    .iter()
    .any(|prefix| path.starts_with(prefix))
}

fn is_known_manifest_gateway_attr_key(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "region"
            | "weight"
            | "transport"
            | "dial"
            | "thumbprint"
            | "sni"
            | "tls_sni"
            | "tls-sni"
            | "ws_path"
            | "ws-path"
            | "evasion"
            | "tls_fragment"
            | "tls-fragment"
            | "tls_sni_evasion"
            | "tls-sni-evasion"
            | "tls_padding"
            | "tls-padding"
            | "quic_evasion"
            | "quic-evasion"
            | "tls_ech"
            | "tls-ech"
            | "ech"
            | "ech_config"
            | "ech-config"
    )
}

fn split_manifest_gateway_spec(spec: &str) -> Vec<String> {
    let mut out = Vec::new();
    for chunk in spec.split([';', '|']) {
        let mut current = String::new();
        let mut in_ech_config = false;
        for sub in chunk.split('+') {
            if current.is_empty() {
                current.push_str(sub);
                let key = sub
                    .split_once('=')
                    .map(|(k, _)| k.trim().to_ascii_lowercase());
                in_ech_config = matches!(key.as_deref(), Some("ech_config" | "ech-config"));
                continue;
            }
            let starts_known_attr = sub
                .split_once('=')
                .is_some_and(|(k, _)| is_known_manifest_gateway_attr_key(k));
            if in_ech_config && !starts_known_attr {
                current.push('+');
                current.push_str(sub);
            } else {
                out.push(std::mem::take(&mut current));
                current.push_str(sub);
                let key = sub
                    .split_once('=')
                    .map(|(k, _)| k.trim().to_ascii_lowercase());
                in_ech_config = matches!(key.as_deref(), Some("ech_config" | "ech-config"));
            }
        }
        if !current.is_empty() {
            out.push(current);
        }
    }
    out
}

pub fn parse_manifest_gateway_spec(
    spec: &str,
) -> std::result::Result<porta_wire::manifest::ManifestGateway, String> {
    let split_parts = split_manifest_gateway_spec(spec);
    let mut parts = split_parts.iter().map(String::as_str);
    let raw_url = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "gateway HTTPS origin is required".to_owned())?;
    let url = normalize_https_origin(raw_url).map_err(|err| err.to_string())?;
    if !porta_wire::manifest::valid_https_origin(&url) {
        return Err(format!("invalid HTTPS origin {url:?}"));
    }
    let mut region = String::new();
    let mut weight = 100_u16;
    let mut transport = porta_wire::manifest::ManifestTransport::Auto;
    let mut dial = Vec::new();
    let mut thumbprint = String::new();
    let mut sni = String::new();
    let mut ws_path = String::new();
    let mut evasion = porta_wire::evasion::EvasionConfig::default();
    let mut ech_config = String::new();
    for item in parts {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let Some((key, val)) = item.split_once('=') else {
            return Err(format!("expected key=value in {item:?}"));
        };
        let key = key.trim().to_ascii_lowercase();
        let val = val.trim();
        match key.as_str() {
            "region" => {
                if val.len() > 32 || val.chars().any(char::is_control) {
                    return Err("region must be at most 32 printable characters".into());
                }
                region = val.to_owned();
            }
            "weight" => {
                let parsed: u16 = val.parse().map_err(|_| format!("invalid weight {val:?}"))?;
                if parsed > 1000 {
                    return Err("weight must be between 0 and 1000".into());
                }
                weight = parsed;
            }
            "transport" => {
                transport = val
                    .parse()
                    .map_err(|_| format!("invalid transport {val:?}"))?;
            }
            "dial" => {
                for addr_str in val.split([',', '/']) {
                    let addr_str = addr_str.trim();
                    if addr_str.is_empty() {
                        continue;
                    }
                    let addr: SocketAddr = addr_str
                        .parse()
                        .map_err(|_| format!("invalid dial SocketAddr {addr_str:?}"))?;
                    if !dial.contains(&addr) {
                        dial.push(addr);
                    }
                }
            }
            "thumbprint" => {
                let normalized = val.to_ascii_lowercase();
                if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err("thumbprint must be 64 hexadecimal characters".into());
                }
                thumbprint = normalized;
            }
            "sni" => {
                let normalized = val.to_ascii_lowercase();
                if !porta_wire::manifest::valid_tls_sni_host(&normalized) {
                    return Err(format!(
                        "sni {val:?} must be a valid DNS hostname (RFC 6066)"
                    ));
                }
                sni = normalized;
            }
            "ws_path" | "ws-path" => {
                if !porta_wire::manifest::valid_ws_path(val) {
                    return Err(format!(
                        "ws_path {val:?} must start with '/' and contain only URL-safe path segments"
                    ));
                }
                ws_path = val.to_owned();
            }
            "evasion" => {
                evasion = porta_wire::evasion::EvasionConfig::from_preset(val)
                    .map_err(|err| err.to_string())?;
            }
            "tls_fragment" | "tls-fragment" => {
                evasion.tls_fragment = val
                    .parse()
                    .map_err(|err: porta_wire::evasion::EvasionParseError| err.to_string())?;
            }
            "tls_sni_mode" | "tls-sni-mode" => {
                evasion.tls_sni_mode = val
                    .parse()
                    .map_err(|err: porta_wire::evasion::EvasionParseError| err.to_string())?;
            }
            "tls_padding" | "tls-padding" => {
                let pad: u16 = val
                    .parse()
                    .map_err(|_| format!("invalid tls_padding {val:?}"))?;
                evasion.tls_padding = pad;
                evasion.validate().map_err(|err| err.to_string())?;
            }
            "quic_evasion" | "quic-evasion" => {
                evasion.quic_evasion = val
                    .parse()
                    .map_err(|err: porta_wire::evasion::EvasionParseError| err.to_string())?;
            }
            "tls_ech" | "tls-ech" | "ech" => {
                evasion.tls_ech = val
                    .parse()
                    .map_err(|err: porta_wire::evasion::EvasionParseError| err.to_string())?;
            }
            "ech_config" | "ech-config" => {
                if !porta_wire::evasion::valid_ech_config_base64(val) {
                    return Err(format!(
                        "ech_config {val:?} must be a valid base64-encoded RFC 9849 ECHConfigList"
                    ));
                }
                ech_config = val.to_owned();
            }
            other => return Err(format!("unknown gateway attribute {other:?}")),
        }
    }
    Ok(porta_wire::manifest::ManifestGateway {
        url,
        region,
        weight,
        transport,
        dial,
        thumbprint,
        sni,
        ws_path,
        evasion,
        ech_config,
    })
}

fn parse_upstream_target_spec(spec: &str, flag_label: &str) -> Result<UpstreamTargetSpec> {
    let mut parts = spec.split([';', '|', '+']);
    let raw_url = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .with_context(|| format!("{flag_label} requires an HTTPS origin"))?;
    let url = normalize_https_origin(raw_url)
        .with_context(|| format!("{flag_label} must name the HTTPS origin of a Porta gateway"))?;
    let default_port = reqwest::Url::parse(&url)
        .ok()
        .and_then(|u| u.port_or_known_default())
        .unwrap_or(443);
    let mut transport = None;
    let mut dial_address = None;
    let mut tls_sni = None;
    let mut ws_path = None;
    let mut thumbprint = None;
    for attr in parts {
        let attr = attr.trim();
        if attr.is_empty() {
            continue;
        }
        let Some((key, val)) = attr.split_once('=') else {
            bail!("{flag_label}: expected key=value in attribute {attr:?}");
        };
        let key = key.trim().to_ascii_lowercase();
        let val = val.trim();
        match key.as_str() {
            "transport" => {
                let parsed = match val.to_ascii_lowercase().as_str() {
                    "auto" => UpstreamTransport::Auto,
                    "prefer-h2" | "prefer_h2" => UpstreamTransport::PreferH2,
                    "h3" | "http3" => UpstreamTransport::H3,
                    "h2" | "http2" => UpstreamTransport::H2,
                    "ws" | "websocket" => UpstreamTransport::Ws,
                    _ => bail!("{flag_label}: transport must be auto, prefer-h2, h3, h2, or ws"),
                };
                transport = Some(parsed);
            }
            "dial" => {
                let parsed = porta_client::tunnel::parse_dial_address(val, default_port)
                    .map_err(|err| anyhow::anyhow!("{flag_label} dial {val:?}: {err}"))?;
                dial_address = Some(parsed);
            }
            "sni" | "tls_sni" | "tls-sni" => {
                let normalized = val.trim().trim_end_matches('.').to_ascii_lowercase();
                if !porta_wire::manifest::valid_tls_sni_host(&normalized) {
                    bail!(
                        "{flag_label} sni {val:?}: must be a valid DNS hostname (not an IP literal)"
                    );
                }
                tls_sni = Some(normalized);
            }
            "ws_path" | "ws-path" => {
                if !porta_wire::manifest::valid_ws_path(val) {
                    bail!(
                        "{flag_label} ws_path {val:?}: must start with '/' and contain only URL-safe path segments"
                    );
                }
                ws_path = Some(val.to_owned());
            }
            "thumbprint" => {
                porta_client::tls::config(None, Some(val), false)
                    .map_err(|err| anyhow::anyhow!("{flag_label} thumbprint {val:?}: {err}"))?;
                thumbprint = Some(val.to_owned());
            }
            other => bail!("{flag_label}: unknown attribute {other:?}"),
        }
    }
    Ok(UpstreamTargetSpec {
        url,
        transport,
        dial_address,
        tls_sni,
        ws_path,
        thumbprint,
    })
}

pub fn parse_federation_dial_spec(spec: &str, origins: &[String]) -> Result<(String, SocketAddr)> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        bail!("--federation-dial cannot be empty");
    }
    let (host, addr_raw) = if let Some((raw_host, raw_addr)) = trimmed.split_once('=') {
        let host = raw_host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty()
            || host.contains('/')
            || host.chars().any(|ch| ch.is_whitespace() || ch.is_control())
        {
            bail!("--federation-dial host {raw_host:?} is invalid");
        }
        (host, raw_addr.trim())
    } else {
        let primary = origins
            .first()
            .context("--federation-dial requires --federation-primary")?;
        let parsed = reqwest::Url::parse(primary)?;
        let host = parsed
            .host_str()
            .context("--federation-primary is missing a hostname")?
            .trim_matches(['[', ']'])
            .to_ascii_lowercase();
        (host, trimmed)
    };
    let default_port = origins
        .iter()
        .filter_map(|origin| reqwest::Url::parse(origin).ok())
        .find(|url| {
            url.host_str()
                .map(|h| h.trim_matches(['[', ']']).eq_ignore_ascii_case(&host))
                .unwrap_or(false)
        })
        .and_then(|url| url.port_or_known_default())
        .unwrap_or(443);
    let addr: SocketAddr = if let Ok(sock) = addr_raw.parse::<SocketAddr>() {
        sock
    } else if let Ok(ip) = addr_raw.trim_matches(['[', ']']).parse::<IpAddr>() {
        SocketAddr::new(ip, default_port)
    } else {
        bail!("--federation-dial {spec:?}: target must be IP:PORT or IP");
    };
    let ip = match addr.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        other => other,
    };
    if addr.port() == 0
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip == IpAddr::V4(Ipv4Addr::BROADCAST)
    {
        bail!("--federation-dial {spec:?}: target must be a routable unicast or loopback IP with port 1..=65535");
    }
    Ok((host, SocketAddr::new(ip, addr.port())))
}

fn normalize_https_origin(value: &str) -> Result<String> {
    let uri = value.trim().parse::<http::Uri>()?;
    let authority = uri
        .authority()
        .filter(|authority| !authority.as_str().contains('@') && !authority.host().is_empty())
        .context("missing host")?;
    if uri.scheme_str() != Some("https")
        || !matches!(uri.path(), "" | "/")
        || uri.query().is_some()
        || (authority.port().is_some() && authority.port_u16().is_none())
        || authority.port_u16() == Some(0)
    {
        bail!("not an HTTPS origin");
    }
    let normalized = format!("https://{}", authority.as_str().to_ascii_lowercase());
    let parsed =
        reqwest::Url::parse(&normalized).map_err(|_| anyhow::anyhow!("not an HTTPS origin"))?;
    if parsed.host_str().is_none() {
        bail!("not an HTTPS origin");
    }
    Ok(normalized)
}

fn valid_interface_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() < 16
        && value
            .bytes()
            .all(|value| value.is_ascii_alphanumeric() || matches!(value, b'_' | b'-' | b'.'))
}

fn valid_dns_name(value: &str) -> bool {
    if value.is_empty()
        || value.len() > 253
        || !value.contains('.')
        || value.parse::<IpAddr>().is_ok()
    {
        return false;
    }
    value.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && label
                .as_bytes()
                .last()
                .is_some_and(u8::is_ascii_alphanumeric)
            && label
                .bytes()
                .all(|value| value.is_ascii_alphanumeric() || value == b'-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_dns_names_like_go_server() {
        assert!(valid_dns_name("vpn.example.com"));
        assert!(!valid_dns_name("localhost"));
        assert!(!valid_dns_name("127.0.0.1"));
        assert!(!valid_dns_name("-vpn.example.com"));
        assert!(!valid_dns_name("vpn-.example.com"));
    }

    #[test]
    fn accepts_go_style_wildcard_as_dual_stack_address() {
        assert_eq!(
            parse_listen_address(":8443").unwrap(),
            SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 0], 8443))
        );
        assert_eq!(
            parse_listen_address("0.0.0.0:8443").unwrap(),
            SocketAddr::from(([0, 0, 0, 0], 8443))
        );
    }

    #[test]
    fn rejects_zero_listen_ports() {
        assert!(parse_listen_address(":0").is_err());
        assert!(parse_listen_address("127.0.0.1:0").is_err());
        assert!(parse_listen_address("[::1]:0").is_err());
    }

    #[test]
    fn version_flags_match_the_go_server() {
        assert!(version_requested(["--version"]));
        assert!(version_requested(["-version"]));
        assert!(!version_requested(["-V"]));
        assert!(!version_requested(["--version", "extra"]));
    }

    #[test]
    fn accepts_static_tls_mode_without_acme() {
        let directory = tempfile::tempdir().unwrap();
        let downloads = directory.path().join("downloads");
        std::fs::create_dir(&downloads).unwrap();
        let config = Config::try_parse_and_validate_from([
            "porta-server",
            "--listen=:8443",
            "--admin-listen=",
            "--tls-cert=/etc/porta/server.crt",
            "--tls-key=/etc/porta/server.key",
            &format!("--client-downloads={}", downloads.display()),
        ])
        .unwrap();
        assert_eq!(config.admin_listen, None);
        assert_eq!(config.usage_state.unwrap(), PathBuf::from("usage.json"));
    }

    #[test]
    fn user_sign_in_needs_the_provider_the_admin_token_and_domain_names() {
        let parse = |extra: &[&str]| {
            let mut arguments = vec![
                "porta-server",
                "--listen=:8443",
                "--client-registry=/var/lib/porta/clients.json",
            ];
            arguments.extend_from_slice(extra);
            Config::try_parse_from(arguments).unwrap()
        };
        let failure = |config: &mut Config, oidc: bool| {
            config.validate_user_sign_in(oidc).unwrap_err().to_string()
        };
        let mut config = parse(&["--sso-user-domains", "Example.ORG, @corp.example"]);
        config.admin_token = "admin-token-0123456789abcdef".into();
        config.validate_user_sign_in(true).unwrap();
        assert_eq!(config.sso_user_domains, ["example.org", "corp.example"]);
        assert_eq!(
            config.sso_users.unwrap(),
            PathBuf::from("/var/lib/porta/sso-users.json")
        );

        let mut config = parse(&["--sso-user-domains=example.org"]);
        assert!(failure(&mut config, false).contains("--oidc-issuer"));
        assert!(failure(&mut config, true).contains("PORTA_ADMIN_TOKEN"));
        for domain in ["localhost", "exa mple.org", "-bad.example", "a..example"] {
            let mut config = parse(&[&format!("--sso-user-domains={domain}")]);
            assert!(
                failure(&mut config, true).contains("not a domain name"),
                "{domain}"
            );
        }
        let mut config = parse(&["--sso-users=/var/lib/porta/users.json"]);
        assert!(failure(&mut config, true).contains("requires --sso-user-domains"));
        let mut config = parse(&["--sso-user-domains=example.org", "--sso-max-devices=0"]);
        config.admin_token = "admin-token-0123456789abcdef".into();
        assert!(failure(&mut config, true).contains("--sso-max-devices"));
    }

    #[test]
    fn rejects_public_behind_proxy_listener() {
        let error = Config::try_parse_and_validate_from([
            "porta-server",
            "--behind-proxy",
            "--listen=0.0.0.0:8443",
            "--admin-listen=",
        ])
        .unwrap_err();
        assert!(error.to_string().contains("requires a loopback address"));
    }

    #[test]
    fn empty_optional_paths_match_go_flag_behavior() {
        let config = Config::try_parse_and_validate_from([
            "porta-server",
            "--behind-proxy",
            "--listen=127.0.0.1:8443",
            "--admin-listen=",
            "--client-downloads=",
            "--lease-state=",
        ])
        .unwrap();
        assert_eq!(config.client_downloads, None);
        assert_eq!(config.lease_state, None);
        assert_eq!(config.usage_state, Some(PathBuf::from("usage.json")));
    }

    #[test]
    fn rejects_zero_readiness_timeout() {
        let error = Config::try_parse_and_validate_from([
            "porta-server",
            "--behind-proxy",
            "--listen=127.0.0.1:8443",
            "--admin-listen=",
            "--readiness-timeout=0s",
        ])
        .unwrap_err();
        assert!(error
            .to_string()
            .contains("--readiness-timeout must be positive"));
    }

    #[test]
    fn debug_output_redacts_credentials() {
        let mut config = Config::try_parse_from(["porta-server"]).unwrap();
        config.token = "token-secret-value".to_string();
        config.metrics_token = "metrics-secret-value".to_string();
        config.admin_token = "admin-secret-value".to_string();
        config.upstream_token = "upstream-secret-value".to_string();
        let output = format!("{config:?}");
        assert!(!output.contains("secret-value"));
        assert!(output.contains("[REDACTED]"));
    }

    fn relay_config(arguments: &[&str], token: &str) -> Result<Config> {
        let mut config = Config::try_parse_from(
            [
                "porta-server",
                "--behind-proxy",
                "--listen=127.0.0.1:8443",
                "--admin-listen=",
                "--client-registry=/var/lib/porta/clients.json",
            ]
            .into_iter()
            .chain(arguments.iter().copied()),
        )?;
        config.upstream_token = token.to_owned();
        config.validate()?;
        Ok(config)
    }

    #[test]
    fn split_routes_and_dns_domains_are_validated_and_normalized() {
        let config = relay_config(&[], "").unwrap();
        assert!(config.routes.is_empty());
        let config = relay_config(
            &[
                "--route",
                "10.20.30.40/16",
                "--route",
                "10.20.0.0/16",
                "--route",
                "192.168.5.0/24",
                "--dns-domain",
                "Corp.Example.",
                "--dns-domain",
                "internal",
            ],
            "",
        )
        .unwrap();
        assert_eq!(
            config.routes,
            vec![
                "10.20.0.0/16".parse().unwrap(),
                "192.168.5.0/24".parse().unwrap()
            ]
        );
        assert_eq!(config.dns_domains, vec!["corp.example", "internal"]);
        let dual_stack = relay_config(
            &[
                "--ipv6-pool",
                "fd66:0:0:1::/64",
                "--route",
                "2001:db8:1::5/48",
            ],
            "",
        )
        .unwrap();
        assert_eq!(dual_stack.routes, vec!["2001:db8:1::/48".parse().unwrap()]);
        assert_eq!(
            dual_stack.ipv6().unwrap().gateway(),
            "fd66:0:0:1::1".parse::<std::net::Ipv6Addr>().unwrap()
        );
        for (arguments, message) in [
            (vec!["--route", "0.0.0.0/0"], "full tunnel"),
            (vec!["--route", "127.0.0.0/8"], "routable"),
            (vec!["--route", "2001:db8::/32"], "needs --ipv6-pool"),
            (
                vec!["--ipv6-pool", "fd66::/64", "--route", "::/0"],
                "full tunnel",
            ),
            (vec!["--ipv6-pool", "fd66::/121"], "mirror the IPv4 pool"),
            (
                vec![
                    "--ipv6-pool",
                    "fd66::/64",
                    "--upstream",
                    "https://next.example",
                ],
                "cascade relay",
            ),
            (
                vec!["--ipv6-pool", "fd66::/64", "--mtu", "1200"],
                "at least 1280",
            ),
            (vec!["--dns-domain", "corp.example"], "requires --route"),
            (
                vec!["--route", "10.0.0.0/8", "--dns-domain", "bad_domain"],
                "not a DNS name",
            ),
        ] {
            let error = relay_config(&arguments, "").unwrap_err();
            assert!(
                format!("{error:#}").contains(message),
                "{arguments:?}: {error:#}"
            );
        }
    }

    #[test]
    fn upstream_is_optional_and_normalized_to_an_origin() {
        let config = relay_config(&[], "").unwrap();
        assert_eq!(config.upstream, None);
        assert_eq!(config.upstream_identity, None);

        let config = relay_config(
            &[
                "--upstream",
                "https://Exit.Example.com:8443/",
                "--upstream-tls-sni",
                "CDN-Front.Example.com.",
                "--upstream-backup",
                "https://sg.example.com;transport=ws;sni=Front-SG.Example.net.",
                "--max-egress-mbps",
                "200",
            ],
            "upstream-account-token",
        )
        .unwrap();
        assert_eq!(
            config.upstream.as_deref(),
            Some("https://exit.example.com:8443")
        );
        assert_eq!(
            config.upstream_tls_sni.as_deref(),
            Some("cdn-front.example.com")
        );
        assert_eq!(
            config.parsed_upstream_backups[0].tls_sni.as_deref(),
            Some("front-sg.example.net")
        );
        assert_eq!(config.max_egress_mbps, Some(200));
        assert!(relay_config(&["--max-egress-mbps", "0"], "").is_err());
        assert!(relay_config(&["--upstream-tls-sni", "cdn.example.com"], "").is_err());
        assert!(relay_config(
            &[
                "--upstream",
                "https://exit.example.com",
                "--upstream-tls-sni",
                "1.1.1.1"
            ],
            "upstream-account-token",
        )
        .is_err());
        assert_eq!(config.upstream_interface, "porta-up0");
        assert_eq!(config.upstream_transport, UpstreamTransport::Auto);
        assert_eq!(
            config.upstream_identity,
            Some(PathBuf::from("/var/lib/porta/upstream-identity.json"))
        );
    }

    #[test]
    fn the_resolver_replaces_the_advertised_dns_and_joins_split_domains() {
        let config = relay_config(
            &[
                "--dns-resolver",
                "--dns-upstream",
                "9.9.9.9",
                "--dns-forward",
                "Corp.Example.=10.20.0.53:5353",
                "--route",
                "10.20.0.0/16",
            ],
            "",
        )
        .unwrap();
        assert_eq!(config.dns, "10.66.0.1");
        assert_eq!(config.dns_domains, vec!["porta.internal"]);
        assert_eq!(
            config.resolver_upstreams().unwrap(),
            vec!["9.9.9.9:53".parse().unwrap()]
        );
        assert_eq!(
            config.resolver_forwards().unwrap(),
            vec![(
                "corp.example".to_owned(),
                "10.20.0.53:5353".parse().unwrap()
            )]
        );
        for arguments in [
            vec!["--dns-upstream", "9.9.9.9"],
            vec!["--dns-resolver", "--dns-upstream", "resolver"],
            vec!["--dns-resolver", "--dns-forward", "corp.example"],
            vec!["--dns-resolver", "--dns-blocklist", "relative.txt"],
        ] {
            assert!(relay_config(&arguments, "").is_err(), "{arguments:?}");
        }
        assert_eq!(
            system_nameservers("nameserver 127.0.0.53\n# x\nnameserver fe80::1%eth0\n"),
            vec![
                "127.0.0.53:53".parse::<SocketAddr>().unwrap(),
                "[fe80::1]:53".parse().unwrap()
            ]
        );
    }

    #[test]
    fn named_exits_get_tables_interfaces_and_addresses_in_order() {
        let parse = |arguments: &[&str], tokens: &[(&str, &str)]| {
            let mut config = Config::try_parse_from(
                [
                    "porta-server",
                    "--behind-proxy",
                    "--listen=127.0.0.1:8443",
                    "--admin-listen=",
                    "--client-registry=/var/lib/porta/clients.json",
                ]
                .into_iter()
                .chain(arguments.iter().copied()),
            )
            .unwrap();
            config.upstream_token = "token".into();
            config.exit_tokens = tokens
                .iter()
                .map(|(name, token)| ((*name).to_owned(), (*token).to_owned()))
                .collect();
            config.validate().map(|()| config)
        };
        let config = parse(
            &[
                "--upstream",
                "https://eu.example.com",
                "--exit",
                "US=https://us.example.com",
                "--exit",
                "ap-1=https://ap.example.com",
                "--local-exit",
            ],
            &[("US", "us-token"), ("AP_1", "ap-token")],
        )
        .unwrap();
        assert_eq!(
            config.exit_tables(),
            vec![
                ("local".to_owned(), MAIN_TABLE),
                ("us".to_owned(), 10067),
                ("ap-1".to_owned(), 10068)
            ]
        );
        assert_eq!(config.exits[1].interface, "porta-up2");
        assert_eq!(config.exits[1].address, Ipv4Addr::new(169, 254, 66, 3));
        assert!(!format!("{config:?}").contains("ap-token"));

        // Without --upstream, local is the default and also selectable.
        let config = parse(&["--exit", "us=https://us.example.com"], &[("US", "t")]).unwrap();
        assert_eq!(config.exit_names(), vec!["local", "us"]);
        assert!(config.upstream_identity.is_some());
        assert!(parse(&[], &[]).unwrap().exit_names().is_empty());

        for (arguments, tokens, message) in [
            (
                vec!["--exit", "us=https://us.example.com"],
                vec![],
                "PORTA_EXIT_TOKEN_US",
            ),
            (
                vec!["--exit", "local=https://us.example.com"],
                vec![("LOCAL", "t")],
                "cannot be",
            ),
            (vec!["--exit", "us"], vec![], "NAME=URL"),
            (
                vec!["--exit", "us=http://us.example.com"],
                vec![("US", "t")],
                "HTTPS origin",
            ),
            (vec!["--local-exit"], vec![], "only applies with --upstream"),
        ] {
            let error = parse(&arguments, &tokens).unwrap_err();
            assert!(
                format!("{error:#}").contains(message),
                "{arguments:?}: {error:#}"
            );
        }
    }

    #[test]
    fn upstream_requires_a_token_https_origin_and_distinct_interface() {
        for (arguments, token, message) in [
            (
                vec!["--upstream-dial", "198.51.100.10:443"],
                "",
                "requires --upstream",
            ),
            (
                vec![
                    "--upstream",
                    "https://exit.example.com",
                    "--upstream-dial",
                    "not-an-ip",
                ],
                "token",
                "--upstream-dial",
            ),
            (
                vec!["--profile-manifest-only"],
                "",
                "requires --manifest-signing-key",
            ),
            (
                vec!["--profile-relay", "http://bad.example=198.51.100.10:443"],
                "",
                "HTTPS origin",
            ),
            (
                vec!["--upstream", "https://exit.example.com"],
                "",
                "PORTA_UPSTREAM_TOKEN",
            ),
            (
                vec!["--upstream", "http://exit.example.com"],
                "token",
                "HTTPS origin",
            ),
            (
                vec!["--upstream", "https://exit.example.com/path"],
                "token",
                "HTTPS origin",
            ),
            (
                vec!["--upstream", "https://user@exit.example.com"],
                "token",
                "HTTPS origin",
            ),
            (
                vec![
                    "--upstream",
                    "https://exit.example.com",
                    "--upstream-interface",
                    "porta0",
                ],
                "token",
                "must differ",
            ),
            (
                vec![
                    "--upstream",
                    "https://exit.example.com",
                    "--upstream-interface",
                    "bad/name",
                ],
                "token",
                "valid interface name",
            ),
            (
                vec![
                    "--upstream",
                    "https://exit.example.com",
                    "--upstream-ca",
                    "ca.pem",
                ],
                "token",
                "absolute path",
            ),
            (
                vec![
                    "--upstream",
                    "https://exit.example.com",
                    "--upstream-address",
                    "10.66.0.9",
                ],
                "token",
                "outside --pool",
            ),
        ] {
            let error = relay_config(&arguments, token).unwrap_err();
            assert!(
                format!("{error:#}").contains(message),
                "{arguments:?}: {error:#}"
            );
        }

        let dial_cfg = relay_config(
            &[
                "--upstream",
                "https://exit.example.com:8443",
                "--upstream-transport",
                "ws",
                "--upstream-dial",
                "198.51.100.25",
                "--profile-relay",
                "https://Exit.Example.com:8443/=198.51.100.25",
            ],
            "upstream-token-value",
        )
        .unwrap();
        assert_eq!(dial_cfg.upstream_transport, UpstreamTransport::Ws);
        assert_eq!(
            dial_cfg.upstream_dial_address,
            Some("198.51.100.25:8443".parse().unwrap())
        );
        assert_eq!(
            dial_cfg.profile_relays,
            vec!["https://exit.example.com:8443=198.51.100.25:8443"]
        );

        let mut exit_cfg = Config::try_parse_from([
            "porta-server",
            "--behind-proxy",
            "--listen=127.0.0.1:8443",
            "--admin-listen=",
            "--client-registry=/var/lib/porta/clients.json",
            "--exit",
            "us=https://us-cdn.example.com+transport=ws+dial=198.51.100.77:443+thumbprint=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        ])
        .unwrap();
        exit_cfg
            .exit_tokens
            .insert("US".to_owned(), "us-exit-token-1234".to_owned());
        exit_cfg.validate().unwrap();
        assert_eq!(exit_cfg.exits[0].transport, Some(UpstreamTransport::Ws));
        assert_eq!(
            exit_cfg.exits[0].dial_address,
            Some("198.51.100.77:443".parse().unwrap())
        );
        assert_eq!(
            exit_cfg.exits[0].thumbprint.as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );

        let signing_key = p256::ecdsa::SigningKey::from_slice(&[7_u8; 32]).unwrap();
        let pub_b64 =
            porta_wire::manifest::encode_verifying_key(signing_key.verifying_key()).unwrap();
        let secret_dir = tempfile::tempdir().unwrap();
        let secret_file = secret_dir.path().join("upstream-manifest.secret");
        std::fs::write(&secret_file, "manifest-secret-987654\n").unwrap();
        let manifest_only = relay_config(
            &[
                "--upstream-manifest",
                "https://r2.exit-net.org/manifest.json,dns:_porta.exit-net.org",
                "--upstream-manifest-key",
                &pub_b64,
                "--upstream-manifest-secret-file",
                secret_file.to_str().unwrap(),
                "--upstream-backup",
                "https://sg-emergency.exit-net.org;transport=ws",
                "--local-exit",
            ],
            "upstream-token-value",
        )
        .unwrap();
        assert!(manifest_only.has_default_upstream());
        assert!(manifest_only.upstream.is_none());
        assert_eq!(
            manifest_only.upstream_manifests,
            vec![
                "https://r2.exit-net.org/manifest.json",
                "dns:_porta.exit-net.org"
            ]
        );
        assert_eq!(
            manifest_only.upstream_manifest_secret,
            "manifest-secret-987654"
        );
        assert!(relay_config(
            &[
                "--upstream-manifest",
                "https://r2.exit-net.org/manifest.json"
            ],
            "upstream-token-value",
        )
        .is_err());
    }

    #[test]
    fn trusted_proxies_tls_sni_and_upstream_backups_validate_cleanly() {
        let cfg = Config::try_parse_and_validate_from([
            "porta-server",
            "--listen=:8443",
            "--admin-listen=",
            "--tls-cert=/etc/porta/server.crt",
            "--tls-key=/etc/porta/server.key",
            "--tls-sni=GW1.Example.com.,*.edge.example.com",
            "--trusted-proxy=cloudflare",
            "--trusted-proxy=10.10.0.0/16",
        ])
        .unwrap();
        assert_eq!(cfg.tls_sni, vec!["gw1.example.com", "*.edge.example.com"]);
        assert!(cfg
            .parsed_trusted_proxies
            .contains("172.68.10.20".parse().unwrap()));
        assert!(cfg
            .parsed_trusted_proxies
            .contains("::ffff:10.10.5.6".parse().unwrap()));
        assert!(!cfg
            .parsed_trusted_proxies
            .contains("198.51.100.9".parse().unwrap()));

        let zero_cidr = Config::try_parse_and_validate_from([
            "porta-server",
            "--behind-proxy",
            "--listen=127.0.0.1:8443",
            "--admin-listen=",
            "--trusted-proxy=0.0.0.0/0",
        ]);
        assert!(zero_cidr.is_err());

        let mut cascade = Config::try_parse_from([
            "porta-server",
            "--behind-proxy",
            "--listen=127.0.0.1:8443",
            "--admin-listen=",
            "--ws-path=/api/v2/realtime",
            "--upstream=https://hk1.example.com",
            "--upstream-ws-path=/cdn/live",
            "--upstream-backup=https://sg1.example.com;transport=ws;dial=198.51.100.40:443;ws_path=/edge/ws",
            "--upstream-doh=auto",
        ])
        .unwrap();
        cascade.upstream_token = "upstream-token-value".into();
        cascade.validate().unwrap();
        assert_eq!(cascade.ws_path, "/api/v2/realtime");
        assert_eq!(cascade.upstream_ws_path.as_deref(), Some("/cdn/live"));
        assert_eq!(cascade.parsed_upstream_backups.len(), 1);
        assert_eq!(
            cascade.parsed_upstream_backups[0].url,
            "https://sg1.example.com"
        );
        assert_eq!(
            cascade.parsed_upstream_backups[0].transport,
            Some(UpstreamTransport::Ws)
        );
        assert_eq!(
            cascade.parsed_upstream_backups[0].ws_path.as_deref(),
            Some("/edge/ws")
        );
        assert!(!cascade.parsed_upstream_doh.is_empty());

        let reserved_ws = Config::try_parse_and_validate_from([
            "porta-server",
            "--behind-proxy",
            "--listen=127.0.0.1:8443",
            "--admin-listen=",
            "--ws-path=/admin/dashboard",
        ]);
        assert!(reserved_ws.is_err());

        let stealth_manifest = Config::try_parse_and_validate_from([
            "porta-server",
            "--behind-proxy",
            "--listen=127.0.0.1:8443",
            "--admin-listen=",
            "--manifest-path=/feeds/v1/catalog.json",
            "--ws-path=/v1/manifest",
        ])
        .unwrap();
        assert_eq!(stealth_manifest.manifest_path, "/feeds/v1/catalog.json");
        assert_eq!(stealth_manifest.ws_path, "/v1/manifest");

        let colliding_manifest = Config::try_parse_and_validate_from([
            "porta-server",
            "--behind-proxy",
            "--listen=127.0.0.1:8443",
            "--admin-listen=",
            "--manifest-path=/feeds/v1/catalog.json",
            "--ws-path=/feeds/v1/catalog.json",
        ]);
        assert!(colliding_manifest.is_err());
    }

    #[test]
    fn manifest_gateway_and_profile_evasion_attributes_validate() {
        use porta_wire::evasion::{QuicEvasionMode, TlsFragmentMode, TlsSniMode};

        let cfg = Config::try_parse_and_validate_from([
            "porta-server",
            "--behind-proxy",
            "--listen=127.0.0.1:8443",
            "--admin-listen=",
            "--profile-evasion=auto",
            "--profile-tls-ech=auto",
            "--profile-ech-config=AAQ+DQAA",
        ])
        .unwrap();
        assert_eq!(cfg.profile_evasion.as_deref(), Some("auto"));
        assert_eq!(cfg.profile_tls_ech.as_deref(), Some("auto"));
        assert_eq!(cfg.profile_ech_config.as_deref(), Some("AAQ+DQAA"));

        let gw = parse_manifest_gateway_spec(
            "https://jp1.example.com;region=jp;evasion=aggressive;tls_fragment=header;tls_sni_mode=trailing-dot;tls_padding=320;quic_evasion=decoy",
        )
        .unwrap();
        assert_eq!(gw.evasion.tls_fragment, TlsFragmentMode::Header);
        assert_eq!(gw.evasion.tls_sni_mode, TlsSniMode::TrailingDot);
        assert_eq!(gw.evasion.tls_padding, 320);
        assert_eq!(gw.evasion.quic_evasion, QuicEvasionMode::DecoyCrypto);

        // Standard Base64 ech_config containing '+' and '=' survives deploy.sh '+' joining.
        let valid_ech_b64 = {
            let mut raw = vec![0x00, 0x00, 0xfe, 0x0d, 0x00, 0x06];
            raw.extend_from_slice(&[0xfb, 0xff, 0xbf, 0x00, 0x01, 0x02]);
            let len = (raw.len() - 2) as u16;
            raw[0..2].copy_from_slice(&len.to_be_bytes());
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &raw)
        };
        assert!(valid_ech_b64.contains('+'));
        let plus_gw = parse_manifest_gateway_spec(&format!(
            "https://hk1.example.com+ech_config={valid_ech_b64}+region=hk"
        ))
        .unwrap();
        assert_eq!(plus_gw.ech_config, valid_ech_b64);
        assert_eq!(plus_gw.region, "hk");

        // Out-of-range origin ports return an error instead of panicking.
        assert!(Config::try_parse_and_validate_from([
            "porta-server",
            "--behind-proxy",
            "--listen=127.0.0.1:8443",
            "--admin-listen=",
            "--public-origin=https://gw.example.com:65536",
        ])
        .is_err());

        assert!(Config::try_parse_and_validate_from([
            "porta-server",
            "--behind-proxy",
            "--listen=127.0.0.1:8443",
            "--admin-listen=",
            "--profile-evasion=bogus",
        ])
        .is_err());
        assert!(Config::try_parse_and_validate_from([
            "porta-server",
            "--behind-proxy",
            "--listen=127.0.0.1:8443",
            "--admin-listen=",
            "--profile-tls-ech=bogus",
        ])
        .is_err());
        assert!(Config::try_parse_and_validate_from([
            "porta-server",
            "--behind-proxy",
            "--listen=127.0.0.1:8443",
            "--admin-listen=",
            "--profile-ech-config=not-base64!!!",
        ])
        .is_err());
        assert!(parse_manifest_gateway_spec("https://jp1.example.com;tls_padding=9999").is_err());
    }

    #[test]
    fn ipv6_routed_requires_ipv6_pool() {
        let error = Config::try_parse_and_validate_from([
            "porta-server",
            "--behind-proxy",
            "--listen=127.0.0.1:8443",
            "--admin-listen=",
            "--ipv6-routed",
        ])
        .unwrap_err()
        .to_string();
        assert!(error.contains("--ipv6-routed"));

        let cfg = Config::try_parse_and_validate_from([
            "porta-server",
            "--behind-proxy",
            "--listen=127.0.0.1:8443",
            "--admin-listen=",
            "--ipv6-pool=fd00:1::/64",
            "--ipv6-routed",
        ])
        .unwrap();
        assert!(cfg.ipv6_routed);
        assert_eq!(cfg.ipv6_pool, Some("fd00:1::/64".parse().unwrap()));
    }

    #[test]
    fn camouflage_upstream_requires_disable_public_portal() {
        let error = Config::try_parse_and_validate_from([
            "porta-server",
            "--behind-proxy",
            "--listen=127.0.0.1:8443",
            "--admin-listen=",
            "--camouflage-upstream=https://decoy.example.org",
        ])
        .unwrap_err()
        .to_string();
        assert!(error.contains("--disable-public-portal"));

        let cfg = Config::try_parse_and_validate_from([
            "porta-server",
            "--behind-proxy",
            "--listen=127.0.0.1:8443",
            "--admin-listen=",
            "--disable-public-portal",
            "--camouflage-upstream=https://decoy.example.org",
        ])
        .unwrap();
        assert!(cfg.disable_public_portal);
        assert_eq!(
            cfg.camouflage_upstream.as_deref(),
            Some("https://decoy.example.org")
        );
    }
}
