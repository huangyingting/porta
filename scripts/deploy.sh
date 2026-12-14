#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Deploy or upgrade a direct Porta HTTP/2 + HTTP/3 gateway managed by systemd.

Usage:
  sudo ./scripts/deploy.sh --domain DOMAIN [--cert CERTIFICATE --key PRIVATE_KEY] [options]
  sudo ./scripts/deploy.sh [options]     # upgrade, reusing the saved options

Required on the first deployment:
  --domain DOMAIN           TLS hostname used by clients

Options:
  --cert PATH               Certificate managed by an external issuer
  --key PATH                Matching private key; required with --cert
  --tls-sni NAME[,NAME...]  With --cert/--key, abort TLS/QUIC handshakes whose
                            SNI does not match these DNS names or *.domain
                            wildcards; --tls-sni= falls back to certificate SANs
  --allow-any-sni[=BOOL]    With --cert/--key, disable automatic X.509 SAN SNI
                            rejection so thumbprint-pinned / SNI-cloaked clients
                            may send decoy SNI hostnames
  --acme                    Forget a saved --cert/--key and use Let's Encrypt
  --acme-email EMAIL        Optional Let's Encrypt account contact
  --port PORT               Direct TCP and UDP port (default: 443)
  --admin-port PORT         Loopback admin UI and operations port (default: 9090)
  --external-interface IF   Internet-facing interface (auto-detected)
  --tun-interface IF        TUN interface (default: porta0)
  --pool CIDR               Client pool (default: 10.66.0.0/24)
  --gateway-cidr CIDR       Gateway address and prefix (default: 10.66.0.1/24)
  --dns ADDRESS             DNS server advertised to clients (default: 1.1.1.1)
  --dns-resolver[=BOOL]     Serve DNS on the gateway address instead, with
                            device names under porta.internal
  --dns-upstreams IP[,IP]   Resolvers the built-in resolver forwards to
                            (default: the host's resolvers)
  --dns-china-upstreams S[,S]
                            Domestic China DNS resolvers (auto or IP[:PORT])
                            with /24 & /56 ECS for Mainland CDN routing
                            (--dns-china-upstream S appends; = clears)
  --dns-forwards D=IP[,...] Send a domain's queries to another resolver, such
                            as an internal zone (DOMAIN=IP or DOMAIN=IP:PORT)
  --dns-blocklist FILE      Domains the built-in resolver refuses; installed as
                            /etc/porta/dns-blocklist.txt. --dns-blocklist= removes it
  --mtu MTU                 Tunnel MTU ceiling (default: 1400)
  --auto-mtu[=BOOL]         Automatic HTTP/3 MTU selection (default: true)
  --trust-proxy-headers[=BOOL]
                            Trust client IP headers from a loopback reverse proxy
  --trusted-proxies S[,...] Trust CF-Connecting-IP and X-Forwarded-For from
                            these reverse-proxy CIDRs, IPs, loopback, or
                            cloudflare (--trusted-proxy S appends; = clears)
  --forward-proxy=BOOL      Authenticated HTTPS CONNECT proxying (default: true);
                            --disable-forward-proxy is the same as =false
  --reset-leases            Archive leases incompatible with a changed pool
  --upstream URL            Relay client traffic through another Porta gateway
                            (cascade relay) instead of exiting from this host
  --upstream-token-file F   File holding the next hop's client token; defaults
                            to $PORTA_UPSTREAM_TOKEN, the saved token, or a prompt
  --upstream-ca PATH        PEM CA for a next hop with a private certificate
  --upstream-interface IF   Upstream TUN interface (default: porta-up0)
  --upstream-transport MODE Next-hop transport: auto, prefer-h2, h3, h2, or ws
  --upstream-dial IP[:PORT] Dial this IP[:PORT] directly for --upstream while
                            preserving TLS SNI and Host
  --upstream-tls-sni HOST   Send benign TLS SNI HOST when dialing --upstream
                            while verifying --upstream's X.509 certificate
  --upstream-ws-path PATH   Custom WebSocket upgrade path on --upstream; = clears
  --upstream-thumbprint HEX Pin --upstream to a 64-hex SHA-256 certificate digest
  --upstream-backups S[,..] Fail-over next-hop gateways for --upstream
                            (HTTPS_ORIGIN[+transport=MODE+dial=IP:PORT+sni=HOST+ws_path=PATH+thumbprint=HEX];
                            --upstream-backup S appends; = clears)
  --upstream-doh U[,U...]   Encrypted DNS-over-HTTPS resolvers (auto or https://
                            URLs) for next-hop hostnames; = clears
  --upstream-manifest S[,S] HTTPS manifest URLs, dns:DOMAIN TXT sources, or
                            inline:<base64url> seeds dynamically advertising
                            next-hop exit gateways; = clears
  --upstream-manifest-key K Base64URL P-256 SPKI public key verifying
                            --upstream-manifest (optional $PORTA_UPSTREAM_MANIFEST_SECRET
                            or --upstream-manifest-secret-file decrypts AES-256-GCM manifests)
  --upstream-manifest-secret-file F
                            File holding the AES-256-GCM decryption secret for
                            an encrypted --upstream-manifest; defaults to
                            $PORTA_UPSTREAM_MANIFEST_SECRET or the saved secret
  --no-upstream             Stop relaying and exit traffic from this host again
  --exits NAME=URL[,...]    Named next-hop gateways that access policies can
                            select as an account's exit (supports optional
                            +transport=MODE+dial=IP:PORT+thumbprint=HEX); each
                            token comes from $PORTA_EXIT_TOKEN_<NAME> or the
                            saved one. --exits= removes them
  --local-exit[=BOOL]       With --upstream, also offer this host's egress as
                            the "local" exit
  --client-to-client[=BOOL] Let connected clients reach each other's addresses
  --peer-to-peer[=BOOL]     Let devices that may reach each other connect
                            directly over UDP (HTTP/3 split-tunnel clients)
  --min-client-version V    Refuse Porta apps older than V (such as 0.1.40) and
                            tell users to update; --min-client-version= removes it
  --client-host-access[=BOOL]
                            Let clients reach all services on this host; by
                            default they may only ping it and use DNS port 53
  --allow-smtp[=BOOL]       Let clients reach outbound TCP ports 25, 465, and
                            587; blocked by default to prevent abuse suspensions
  --max-tunnels COUNT       Refuse new distinct device tunnels with HTTP 503
                            after COUNT active sessions so clients fail over;
                            --max-tunnels= removes the cap
  --max-monthly-bytes BYTES Cap node-wide monthly transfer (e.g. 1TB, 2000GiB):
                            drains manifest weight above 80% and sheds new
                            sessions with HTTP 503 at 100%; = removes the cap
  --max-egress-mbps MBPS    Cap node-wide peak egress bandwidth in Mbps to
                            prevent provider port throttling; = removes the cap
  --public-origin URL       Canonical public HTTPS origin reported by this
                            node in federated load-balancing telemetry; = clears
  --camouflage-upstream URL Reverse-proxy unauthenticated web/probe requests
                            to this decoy HTTP(S) origin; = clears
  --disable-public-portal[=BOOL]
                            Hide public landing, portal, and admin HTML on the
                            external TLS port while keeping loopback --admin-port
  --ws-path PATH            Custom HTTP/1.1 WebSocket tunnel upgrade path
                            (default: /v1/ws); --ws-path= restores /v1/ws
  --download-base-url URL   Redirect signed-in /download/<artifact> requests to
                            an external HTTPS CDN/bucket URL; --download-base-url=
                            serves local files again
  --verify-tpm[=BOOL]       Verify TPM device keys against Microsoft's list of
                            TPM vendor CAs, refreshed on every deployment
                            (needs cabextract)
  --routes CIDR[,CIDR...]   Split tunnel: clients route only these prefixes
                            through Porta (IPv6 ones need IPv6); --routes=
                            restores a full tunnel
  --exclude-routes C[,C...] Full-tunnel exclusions: clients keep these CIDRs on
                            their local ISP instead of tunneling them
                            (--exclude-route C appends; = clears)
  --bypass-china[=BOOL]     In full-tunnel mode, advertise domestic Mainland
                            China supernets for direct local routing
  --ipv6                    Give clients IPv6 too, from a random unique local
                            /64 masqueraded through the external interface
  --ipv6-pool CIDR          Use this IPv6 prefix instead, such as one routed to
                            this host; --no-ipv6 turns IPv6 off again
  --ipv6-routed[=BOOL]      The IPv6 prefix is routed to this host: forward it
                            without NAT
  --dns-domains D[,D...]    Split DNS: clients resolve only these domains with
                            --dns; requires --routes
  --oidc-issuer URL         OpenID Connect issuer for administrator single
                            sign-on; --oidc-issuer= turns it off
  --oidc-client-id ID       Client ID registered with the issuer; the secret, if
                            any, comes from $PORTA_OIDC_CLIENT_SECRET or the
                            saved one. Register https://DOMAIN[:PORT]/auth/oidc/callback
  --sso-user-domains D[,D...]
                            Let users with a verified email in these domains sign
                            in on the portal with the issuer and get an account;
                            --sso-user-domains= turns user sign-in off
  --sso-max-devices N       Devices each account created by user sign-in may
                            enroll (default 5)
  --federation-primary URL  Mirror accounts from this primary gateway, so one
                            profile can fail over between them; --federation-primary=
                            makes this gateway manage its own accounts again
  --federation-backups U[..] Backup HTTPS origins for --federation-primary
                            (--federation-backup U appends; = clears)
  --federation-dials S[,..] Direct [HOST=]IP[:PORT] dial overrides for
                            federation control-plane origins (--federation-dial
                            S appends; = clears)
  --federation-proxy-enrollment[=BOOL]
                            On a replica (--federation-primary), proxy device
                            enrollment and hardware attestation to the primary
                            instead of redirecting clients
  --disable-federation      Stop serving accounts to replicas and forget
                            $PORTA_FEDERATION_TOKEN
                            (Set $PORTA_FEDERATION_TOKEN, at least 32 characters, on the
                            primary and every replica; it is saved.)
  --manifest-signing-key F  Sign dynamic gateway manifests at GET /v1/manifest
                            (or --manifest-path) with this P-256 PKCS#8 private
                            key (installed as /etc/porta/manifest-signing.key;
                            set optional $PORTA_MANIFEST_SECRET to AES-256-GCM
                            encrypt it). --manifest-signing-key= turns it off
  --generate-manifest-key[=BOOL]
                            Auto-generate /etc/porta/manifest-signing.key on
                            first deployment if missing so manifest profiles
                            work without external key tooling
  --encrypt-manifest[=BOOL] Auto-generate and persist a random 24-byte
                            PORTA_MANIFEST_SECRET in /etc/porta/porta.env if
                            unset so manifests are AES-256-GCM encrypted
  --manifest-path PATH      Custom URL path for signed gateway manifests
                            (default: /v1/manifest); = restores /v1/manifest
  --manifest-export-path P  Atomically export signed .json + .json.gz manifest
                            snapshots to path P for R2/S3/CDN sync; = disables
  --manifest-extra-signing-key F
                            Secondary P-256 PKCS#8 key attached during
                            zero-downtime manifest key rotation (installed as
                            /etc/porta/manifest-extra-signing.key; = retires it)
  --manifest-gateways SPECS Comma-separated gateway specs for GET /v1/manifest
                            (HTTPS_ORIGIN[+region=TAG+weight=N+transport=MODE+dial=IP:PORT]);
                            --manifest-gateway SPEC appends one; = clears them
  --manifest-bootstrap-urls S[,S...]
                            HTTPS manifest mirrors or dns:DOMAIN TXT sources
                            advertised in manifests and portal profiles
  --manifest-doh-urls U[,U...]
                            HTTPS DoH resolvers advertised in signed manifests
  --profile-backup-servers U[,U...]
                            Backup gateway HTTPS origins embedded in portal
                            porta://profile setup URIs
  --profile-transport MODE  Transport mode (auto, prefer_h2, h3, h2, ws)
                            embedded in portal porta://profile setup URIs
  --profile-doh U[,U...]    DoH resolvers (auto or https://...) embedded in
                            portal porta://profile setup URIs
  --profile-manifest-only[=BOOL]
                            Omit this server's static origin from portal
                            porta://profile URIs so clients bootstrap solely
                            from signed manifests (needs --manifest-signing-key
                            or --federation-primary)
  --profile-inline-manifest[=BOOL]
                            Embed a signed inline:<base64url> seed manifest in
                            portal porta://profile URIs for zero-network first
                            connects (needs --manifest-signing-key or
                            --federation-primary)
  --profile-relays R[,R...] Dial relays ([HTTPS_ORIGIN=]IP:PORT) embedded in
                            portal porta://profile setup URIs; = clears them
  --profile-bypass-china[=BOOL]
                            Embed bypass_china=1 in portal porta://profile URIs
  --profile-exclude-routes C[,C...]
                            Embed excluded CIDRs in portal porta://profile URIs
                            (--profile-exclude-route C appends; = clears)
  --profile-ws-path PATH    Custom WebSocket upgrade path embedded in portal
                            porta://profile setup URIs; = clears
  --profile-tls-sni HOST    Benign TLS ClientHello SNI hostname embedded in
                            portal porta://profile setup URIs; = clears
  --profile-thumbprint HEX  64-hex SHA-256 certificate thumbprint embedded in
                            portal porta://profile setup URIs for zero-domain
                            or private-CA gateways; = clears
  --profile-evasion PRESET  DPI evasion preset (off, auto, or aggressive)
                            embedded in portal porta://profile setup URIs; = clears
  --profile-tls-ech MODE    TLS ECH mode (off, auto, or require) embedded in
                            portal porta://profile setup URIs; = clears
  --profile-ech-config B64  Base64 RFC 9849 ECHConfigList embedded in portal
                            porta://profile setup URIs; = clears
  --release VERSION         GitHub release to deploy (default: latest)
  --build-local             Build the server from the current checkout instead
  --help                    Show this help

The script preserves existing /etc/porta credentials. On a new installation it
creates random client, admin, and metrics tokens.

Options are saved in /etc/porta/deploy.conf. Later runs start from the saved
options, so an upgrade needs no options; any option given overrides its saved
value and is saved in turn.

When --cert and --key are omitted, Porta obtains and renews a Let's Encrypt
certificate using HTTP-01. Public TCP port 80 must reach this server and must
not already be owned by another process.

Cascade relays chain gateways like multi-hop WireGuard: deploy the exit
gateway normally, create a client token for the relay on it, then deploy the
relay with --upstream https://EXIT-DOMAIN[:PORT]. Repeat for longer chains.
EOF
}

die() {
  echo "deploy: $*" >&2
  exit 1
}

require_value() {
  [[ $# -ge 2 && -n "$2" ]] || die "$1 requires a value"
}

domain=
certificate=
private_key=
acme_email=
port=443
admin_port=9090
external_interface=
tun_interface=porta0
pool=10.66.0.0/24
gateway_cidr=
dns=1.1.1.1
mtu=1400
auto_mtu=true
tls_sni=
allow_any_sni=false
trust_proxy_headers=false
trusted_proxies=
forward_proxy=true
release=latest
build_local=false
reset_leases=false
client_version=
upstream=
upstream_token_file=
upstream_ca=
upstream_interface=porta-up0
upstream_transport=
upstream_dial=
upstream_tls_sni=
upstream_ws_path=
upstream_thumbprint=
upstream_backups=
upstream_doh=
upstream_manifest=
upstream_manifest_key=
upstream_manifest_secret_file=
client_to_client=false
peer_to_peer=false
client_host_access=false
allow_smtp=false
max_tunnels=
max_monthly_bytes=
max_egress_mbps=
public_origin=
camouflage_upstream=
disable_public_portal=false
ws_path=
download_base_url=
verify_tpm=false
routes=
exclude_routes=
bypass_china=false
dns_domains=
exits=
local_exit=false
dns_resolver=false
oidc_issuer=
min_client_version=
oidc_client_id=
sso_user_domains=
sso_max_devices=5
federation_primary=
federation_backups=
federation_dials=
federation_proxy_enrollment=false
disable_federation=false
manifest_signing_key=
generate_manifest_key=false
encrypt_manifest=false
manifest_path=
manifest_export_path=
manifest_extra_signing_key=
manifest_gateways=
manifest_bootstrap_urls=
manifest_doh_urls=
profile_backup_servers=
profile_transport=
profile_doh=
profile_manifest_only=false
profile_inline_manifest=false
profile_relays=
profile_bypass_china=false
profile_exclude_routes=
profile_ws_path=
profile_tls_sni=
profile_thumbprint=
profile_evasion=
profile_tls_ech=
profile_ech_config=
dns_upstreams=
dns_china_upstreams=
dns_forwards=
dns_blocklist=
ipv6_pool=
ipv6_routed=false
generate_ipv6=false

# Options persisted across upgrades. Values are parsed, never sourced, and
# validated below exactly like command-line input.
deploy_config=/etc/porta/deploy.conf
saved_option_names=(
  domain certificate private_key tls_sni allow_any_sni acme_email port admin_port external_interface
  tun_interface pool dns mtu auto_mtu trust_proxy_headers trusted_proxies forward_proxy upstream
  upstream_ca upstream_interface upstream_transport upstream_dial upstream_tls_sni upstream_ws_path upstream_thumbprint
  upstream_backups upstream_doh upstream_manifest upstream_manifest_key
  client_to_client peer_to_peer client_host_access
  allow_smtp max_tunnels max_monthly_bytes max_egress_mbps public_origin camouflage_upstream disable_public_portal ws_path download_base_url verify_tpm routes
  exclude_routes bypass_china
  dns_domains exits local_exit dns_resolver dns_upstreams dns_china_upstreams dns_forwards dns_blocklist oidc_issuer
  min_client_version sso_user_domains sso_max_devices
  oidc_client_id federation_primary federation_backups federation_dials federation_proxy_enrollment
  manifest_signing_key manifest_path manifest_export_path manifest_extra_signing_key manifest_gateways manifest_bootstrap_urls manifest_doh_urls
  profile_backup_servers profile_transport profile_doh profile_manifest_only profile_inline_manifest profile_relays
  profile_bypass_china profile_exclude_routes profile_ws_path profile_tls_sni profile_thumbprint
  profile_evasion profile_tls_ech profile_ech_config
  ipv6_pool ipv6_routed
)
declare -A saved_options=()
if [[ -e $deploy_config || -L $deploy_config ]]; then
  [[ -f $deploy_config && ! -L $deploy_config ]] ||
    die "$deploy_config must be a regular file"
  line_number=0
  while IFS= read -r line || [[ -n $line ]]; do
    line_number=$((line_number + 1))
    [[ -z $line || $line == \#* ]] && continue
    [[ $line =~ ^([a-z][a-z0-9_]*)=([][A-Za-z0-9_./:@+,=*~?&%-]*)$ ]] ||
      die "invalid line $line_number in $deploy_config"
    key=${BASH_REMATCH[1]}
    value=${BASH_REMATCH[2]}
    [[ " ${saved_option_names[*]} " == *" $key "* ]] ||
      die "unknown option '$key' on line $line_number of $deploy_config"
    saved_options[$key]=$value
    printf -v "$key" '%s' "$value"
  done <"$deploy_config"
fi

parse_bool() {
  case "$2" in
    true|false) printf '%s' "$2" ;;
    *) die "$1 must be true or false" ;;
  esac
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) require_value "$@"; domain=$2; shift 2 ;;
    --cert) require_value "$@"; certificate=$2; shift 2 ;;
    --key) require_value "$@"; private_key=$2; shift 2 ;;
    --tls-sni) require_value "$@"; tls_sni=$2; shift 2 ;;
    --tls-sni=*) tls_sni=${1#*=}; shift ;;
    --allow-any-sni) allow_any_sni=true; shift ;;
    --allow-any-sni=*) allow_any_sni=$(parse_bool --allow-any-sni "${1#*=}"); shift ;;
    --acme-email) require_value "$@"; acme_email=$2; shift 2 ;;
    --port) require_value "$@"; port=$2; shift 2 ;;
    --admin-port) require_value "$@"; admin_port=$2; shift 2 ;;
    --external-interface) require_value "$@"; external_interface=$2; shift 2 ;;
    --tun-interface) require_value "$@"; tun_interface=$2; shift 2 ;;
    --pool) require_value "$@"; pool=$2; shift 2 ;;
    --gateway-cidr) require_value "$@"; gateway_cidr=$2; shift 2 ;;
    --dns) require_value "$@"; dns=$2; shift 2 ;;
    --mtu) require_value "$@"; mtu=$2; shift 2 ;;
    --auto-mtu|--auto-mtu=true) auto_mtu=true; shift ;;
    --auto-mtu=false) auto_mtu=false; shift ;;
    --acme) certificate=; private_key=; tls_sni=; allow_any_sni=false; shift ;;
    --trust-proxy-headers) trust_proxy_headers=true; shift ;;
    --trust-proxy-headers=*) trust_proxy_headers=$(parse_bool --trust-proxy-headers "${1#*=}"); shift ;;
    --trusted-proxies) require_value "$@"; trusted_proxies=$2; shift 2 ;;
    --trusted-proxies=*) trusted_proxies=${1#*=}; shift ;;
    --trusted-proxy)
      require_value "$@"
      trusted_proxies="${trusted_proxies:+$trusted_proxies,}$2"
      shift 2
      ;;
    --trusted-proxy=*)
      if [[ -z ${1#*=} ]]; then
        trusted_proxies=
      else
        trusted_proxies="${trusted_proxies:+$trusted_proxies,}${1#*=}"
      fi
      shift
      ;;
    --disable-forward-proxy) forward_proxy=false; shift ;;
    --forward-proxy=*) forward_proxy=$(parse_bool --forward-proxy "${1#*=}"); shift ;;
    --reset-leases) reset_leases=true; shift ;;
    --upstream) require_value "$@"; upstream=$2; shift 2 ;;
    --upstream-token-file) require_value "$@"; upstream_token_file=$2; shift 2 ;;
    --upstream-ca) require_value "$@"; upstream_ca=$2; shift 2 ;;
    --upstream-interface) require_value "$@"; upstream_interface=$2; shift 2 ;;
    --upstream-transport) require_value "$@"; upstream_transport=$2; shift 2 ;;
    --upstream-transport=*) upstream_transport=${1#*=}; shift ;;
    --upstream-dial) require_value "$@"; upstream_dial=$2; shift 2 ;;
    --upstream-dial=*) upstream_dial=${1#*=}; shift ;;
    --upstream-tls-sni) require_value "$@"; upstream_tls_sni=$2; shift 2 ;;
    --upstream-tls-sni=*) upstream_tls_sni=${1#*=}; shift ;;
    --upstream-ws-path) require_value "$@"; upstream_ws_path=$2; shift 2 ;;
    --upstream-ws-path=*) upstream_ws_path=${1#*=}; shift ;;
    --upstream-thumbprint) require_value "$@"; upstream_thumbprint=$2; shift 2 ;;
    --upstream-thumbprint=*) upstream_thumbprint=${1#*=}; shift ;;
    --upstream-backups) require_value "$@"; upstream_backups=${2//[;|]/+}; shift 2 ;;
    --upstream-backups=*) upstream_backups=${1#*=}; upstream_backups=${upstream_backups//[;|]/+}; shift ;;
    --upstream-backup)
      require_value "$@"
      normalized_ub=${2//[;|]/+}
      upstream_backups="${upstream_backups:+$upstream_backups,}$normalized_ub"
      shift 2
      ;;
    --upstream-backup=*)
      if [[ -z ${1#*=} ]]; then
        upstream_backups=
      else
        normalized_ub=${1#*=}
        normalized_ub=${normalized_ub//[;|]/+}
        upstream_backups="${upstream_backups:+$upstream_backups,}$normalized_ub"
      fi
      shift
      ;;
    --upstream-doh) require_value "$@"; upstream_doh=$2; shift 2 ;;
    --upstream-doh=*) upstream_doh=${1#*=}; shift ;;
    --upstream-manifest) require_value "$@"; upstream_manifest=$2; shift 2 ;;
    --upstream-manifest=*)
      upstream_manifest=${1#*=}
      if [[ -z $upstream_manifest ]]; then
        upstream_manifest_key=
      fi
      shift
      ;;
    --upstream-manifest-key) require_value "$@"; upstream_manifest_key=$2; shift 2 ;;
    --upstream-manifest-key=*) upstream_manifest_key=${1#*=}; shift ;;
    --upstream-manifest-secret-file) require_value "$@"; upstream_manifest_secret_file=$2; shift 2 ;;
    --upstream-manifest-secret-file=*) upstream_manifest_secret_file=${1#*=}; shift ;;
    --no-upstream) upstream=; upstream_ca=; upstream_transport=; upstream_dial=; upstream_tls_sni=; upstream_ws_path=; upstream_thumbprint=; upstream_backups=; upstream_doh=; upstream_manifest=; upstream_manifest_key=; upstream_manifest_secret_file=; shift ;;
    --client-to-client) client_to_client=true; shift ;;
    --client-to-client=*) client_to_client=$(parse_bool --client-to-client "${1#*=}"); shift ;;
    --peer-to-peer) peer_to_peer=true; shift ;;
    --peer-to-peer=*) peer_to_peer=$(parse_bool --peer-to-peer "${1#*=}"); shift ;;
    --client-host-access) client_host_access=true; shift ;;
    --client-host-access=*) client_host_access=$(parse_bool --client-host-access "${1#*=}"); shift ;;
    --allow-smtp) allow_smtp=true; shift ;;
    --allow-smtp=*) allow_smtp=$(parse_bool --allow-smtp "${1#*=}"); shift ;;
    --max-tunnels) require_value "$@"; max_tunnels=$2; shift 2 ;;
    --max-tunnels=*) max_tunnels=${1#*=}; shift ;;
    --max-monthly-bytes) require_value "$@"; max_monthly_bytes=$2; shift 2 ;;
    --max-monthly-bytes=*) max_monthly_bytes=${1#*=}; shift ;;
    --max-egress-mbps) require_value "$@"; max_egress_mbps=$2; shift 2 ;;
    --max-egress-mbps=*) max_egress_mbps=${1#*=}; shift ;;
    --public-origin) require_value "$@"; public_origin=$2; shift 2 ;;
    --public-origin=*) public_origin=${1#*=}; shift ;;
    --camouflage-upstream) require_value "$@"; camouflage_upstream=$2; shift 2 ;;
    --camouflage-upstream=*) camouflage_upstream=${1#*=}; shift ;;
    --disable-public-portal) disable_public_portal=true; shift ;;
    --disable-public-portal=*) disable_public_portal=$(parse_bool --disable-public-portal "${1#*=}"); shift ;;
    --ws-path) require_value "$@"; ws_path=$2; shift 2 ;;
    --ws-path=*) ws_path=${1#*=}; shift ;;
    --download-base-url) require_value "$@"; download_base_url=$2; shift 2 ;;
    --download-base-url=*) download_base_url=${1#*=}; shift ;;
    --verify-tpm) verify_tpm=true; shift ;;
    --verify-tpm=*) verify_tpm=$(parse_bool --verify-tpm "${1#*=}"); shift ;;
    --federation-primary) require_value "$@"; federation_primary=$2; shift 2 ;;
    --federation-primary=*)
      federation_primary=${1#*=}
      if [[ -z $federation_primary ]]; then
        federation_backups=
        federation_dials=
        federation_proxy_enrollment=false
        if [[ -z $manifest_signing_key ]]; then
          manifest_path=
          manifest_export_path=
          profile_manifest_only=false
          profile_inline_manifest=false
        fi
      fi
      shift
      ;;
    --federation-backups) require_value "$@"; federation_backups=$2; shift 2 ;;
    --federation-backups=*) federation_backups=${1#*=}; shift ;;
    --federation-backup)
      require_value "$@"
      federation_backups="${federation_backups:+$federation_backups,}$2"
      shift 2
      ;;
    --federation-backup=*)
      if [[ -z ${1#*=} ]]; then
        federation_backups=
      else
        federation_backups="${federation_backups:+$federation_backups,}${1#*=}"
      fi
      shift
      ;;
    --federation-dials) require_value "$@"; federation_dials=$2; shift 2 ;;
    --federation-dials=*) federation_dials=${1#*=}; shift ;;
    --federation-dial)
      require_value "$@"
      federation_dials="${federation_dials:+$federation_dials,}$2"
      shift 2
      ;;
    --federation-dial=*)
      if [[ -z ${1#*=} ]]; then
        federation_dials=
      else
        federation_dials="${federation_dials:+$federation_dials,}${1#*=}"
      fi
      shift
      ;;
    --federation-proxy-enrollment) federation_proxy_enrollment=true; shift ;;
    --federation-proxy-enrollment=*)
      federation_proxy_enrollment=$(parse_bool --federation-proxy-enrollment "${1#*=}")
      shift
      ;;
    --disable-federation) disable_federation=true; shift ;;
    --manifest-signing-key) require_value "$@"; manifest_signing_key=$2; shift 2 ;;
    --manifest-signing-key=*)
      manifest_signing_key=${1#*=}
      if [[ -z $manifest_signing_key ]]; then
        generate_manifest_key=false
        encrypt_manifest=false
        manifest_extra_signing_key=
        manifest_gateways=
        manifest_bootstrap_urls=
        manifest_doh_urls=
        if [[ -z $federation_primary ]]; then
          manifest_path=
          manifest_export_path=
          profile_manifest_only=false
          profile_inline_manifest=false
        fi
      fi
      shift
      ;;
    --generate-manifest-key) generate_manifest_key=true; shift ;;
    --generate-manifest-key=*) generate_manifest_key=$(parse_bool --generate-manifest-key "${1#*=}"); shift ;;
    --encrypt-manifest) encrypt_manifest=true; shift ;;
    --encrypt-manifest=*) encrypt_manifest=$(parse_bool --encrypt-manifest "${1#*=}"); shift ;;
    --manifest-path) require_value "$@"; manifest_path=$2; shift 2 ;;
    --manifest-path=*) manifest_path=${1#*=}; shift ;;
    --manifest-export-path) require_value "$@"; manifest_export_path=$2; shift 2 ;;
    --manifest-export-path=*) manifest_export_path=${1#*=}; shift ;;
    --manifest-extra-signing-key) require_value "$@"; manifest_extra_signing_key=$2; shift 2 ;;
    --manifest-extra-signing-key=*) manifest_extra_signing_key=${1#*=}; shift ;;
    --manifest-gateways) require_value "$@"; manifest_gateways=$2; shift 2 ;;
    --manifest-gateways=*) manifest_gateways=${1#*=}; shift ;;
    --manifest-gateway)
      require_value "$@"
      normalized_gw=${2//[;|]/+}
      manifest_gateways="${manifest_gateways:+$manifest_gateways,}$normalized_gw"
      shift 2
      ;;
    --manifest-bootstrap-urls) require_value "$@"; manifest_bootstrap_urls=$2; shift 2 ;;
    --manifest-bootstrap-urls=*) manifest_bootstrap_urls=${1#*=}; shift ;;
    --manifest-doh-urls) require_value "$@"; manifest_doh_urls=$2; shift 2 ;;
    --manifest-doh-urls=*) manifest_doh_urls=${1#*=}; shift ;;
    --profile-backup-servers) require_value "$@"; profile_backup_servers=$2; shift 2 ;;
    --profile-backup-servers=*) profile_backup_servers=${1#*=}; shift ;;
    --profile-transport) require_value "$@"; profile_transport=$2; shift 2 ;;
    --profile-transport=*) profile_transport=${1#*=}; shift ;;
    --profile-doh) require_value "$@"; profile_doh=$2; shift 2 ;;
    --profile-doh=*) profile_doh=${1#*=}; shift ;;
    --profile-manifest-only) profile_manifest_only=true; shift ;;
    --profile-manifest-only=*) profile_manifest_only=$(parse_bool --profile-manifest-only "${1#*=}"); shift ;;
    --profile-inline-manifest) profile_inline_manifest=true; shift ;;
    --profile-inline-manifest=*) profile_inline_manifest=$(parse_bool --profile-inline-manifest "${1#*=}"); shift ;;
    --profile-relays) require_value "$@"; profile_relays=$2; shift 2 ;;
    --profile-relays=*) profile_relays=${1#*=}; shift ;;
    --profile-bypass-china) profile_bypass_china=true; shift ;;
    --profile-bypass-china=*) profile_bypass_china=$(parse_bool --profile-bypass-china "${1#*=}"); shift ;;
    --profile-exclude-routes) require_value "$@"; profile_exclude_routes=$2; shift 2 ;;
    --profile-exclude-routes=*) profile_exclude_routes=${1#*=}; shift ;;
    --profile-exclude-route)
      require_value "$@"
      profile_exclude_routes="${profile_exclude_routes:+$profile_exclude_routes,}$2"
      shift 2
      ;;
    --profile-exclude-route=*)
      if [[ -z ${1#*=} ]]; then
        profile_exclude_routes=
      else
        profile_exclude_routes="${profile_exclude_routes:+$profile_exclude_routes,}${1#*=}"
      fi
      shift
      ;;
    --profile-ws-path) require_value "$@"; profile_ws_path=$2; shift 2 ;;
    --profile-ws-path=*) profile_ws_path=${1#*=}; shift ;;
    --profile-tls-sni) require_value "$@"; profile_tls_sni=$2; shift 2 ;;
    --profile-tls-sni=*) profile_tls_sni=${1#*=}; shift ;;
    --profile-thumbprint) require_value "$@"; profile_thumbprint=$2; shift 2 ;;
    --profile-thumbprint=*) profile_thumbprint=${1#*=}; shift ;;
    --profile-evasion) require_value "$@"; profile_evasion=$2; shift 2 ;;
    --profile-evasion=*) profile_evasion=${1#*=}; shift ;;
    --profile-tls-ech) require_value "$@"; profile_tls_ech=$2; shift 2 ;;
    --profile-tls-ech=*) profile_tls_ech=${1#*=}; shift ;;
    --profile-ech-config) require_value "$@"; profile_ech_config=$2; shift 2 ;;
    --profile-ech-config=*) profile_ech_config=${1#*=}; shift ;;
    --oidc-issuer) require_value "$@"; oidc_issuer=$2; shift 2 ;;
    --min-client-version) require_value "$@"; min_client_version=$2; shift 2 ;;
    --min-client-version=*) min_client_version=${1#*=}; shift ;;
    --oidc-issuer=*) oidc_issuer=${1#*=}; shift ;;
    --oidc-client-id) require_value "$@"; oidc_client_id=$2; shift 2 ;;
    --sso-user-domains) require_value "$@"; sso_user_domains=$2; shift 2 ;;
    --sso-user-domains=*) sso_user_domains=${1#*=}; shift ;;
    --sso-max-devices) require_value "$@"; sso_max_devices=$2; shift 2 ;;
    --sso-max-devices=*) sso_max_devices=${1#*=}; shift ;;
    --oidc-client-id=*) oidc_client_id=${1#*=}; shift ;;
    --dns-resolver) dns_resolver=true; shift ;;
    --dns-resolver=*) dns_resolver=$(parse_bool --dns-resolver "${1#*=}"); shift ;;
    --dns-upstreams) require_value "$@"; dns_upstreams=$2; shift 2 ;;
    --dns-upstreams=*) dns_upstreams=${1#*=}; shift ;;
    --dns-china-upstreams) require_value "$@"; dns_china_upstreams=$2; shift 2 ;;
    --dns-china-upstreams=*) dns_china_upstreams=${1#*=}; shift ;;
    --dns-china-upstream)
      require_value "$@"
      dns_china_upstreams="${dns_china_upstreams:+$dns_china_upstreams,}$2"
      shift 2
      ;;
    --dns-china-upstream=*)
      if [[ -z ${1#*=} ]]; then
        dns_china_upstreams=
      else
        dns_china_upstreams="${dns_china_upstreams:+$dns_china_upstreams,}${1#*=}"
      fi
      shift
      ;;
    --dns-forwards) require_value "$@"; dns_forwards=$2; shift 2 ;;
    --dns-forwards=*) dns_forwards=${1#*=}; shift ;;
    --dns-blocklist) require_value "$@"; dns_blocklist=$2; shift 2 ;;
    --dns-blocklist=*) dns_blocklist=${1#*=}; shift ;;
    --exits) require_value "$@"; exits=$2; shift 2 ;;
    --exits=*) exits=${1#*=}; shift ;;
    --local-exit) local_exit=true; shift ;;
    --local-exit=*) local_exit=$(parse_bool --local-exit "${1#*=}"); shift ;;
    --ipv6) generate_ipv6=true; shift ;;
    --ipv6-pool) require_value "$@"; ipv6_pool=$2; shift 2 ;;
    --no-ipv6) ipv6_pool=; ipv6_routed=false; generate_ipv6=false; shift ;;
    --ipv6-routed) ipv6_routed=true; shift ;;
    --ipv6-routed=*) ipv6_routed=$(parse_bool --ipv6-routed "${1#*=}"); shift ;;
    --routes) require_value "$@"; routes=$2; shift 2 ;;
    --routes=*) routes=${1#*=}; shift ;;
    --exclude-routes) require_value "$@"; exclude_routes=$2; shift 2 ;;
    --exclude-routes=*) exclude_routes=${1#*=}; shift ;;
    --exclude-route)
      require_value "$@"
      exclude_routes="${exclude_routes:+$exclude_routes,}$2"
      shift 2
      ;;
    --exclude-route=*)
      if [[ -z ${1#*=} ]]; then
        exclude_routes=
      else
        exclude_routes="${exclude_routes:+$exclude_routes,}${1#*=}"
      fi
      shift
      ;;
    --bypass-china) bypass_china=true; shift ;;
    --bypass-china=*) bypass_china=$(parse_bool --bypass-china "${1#*=}"); shift ;;
    --dns-domains) require_value "$@"; dns_domains=$2; shift 2 ;;
    --dns-domains=*) dns_domains=${1#*=}; shift ;;
    --release) require_value "$@"; release=$2; shift 2 ;;
    --build-local) build_local=true; shift ;;
    --help|-h) usage; exit 0 ;;
    *) die "unknown option: $1" ;;
  esac
done

[[ $EUID -eq 0 ]] || die "run this script with sudo"
for option in auto_mtu allow_any_sni trust_proxy_headers forward_proxy client_to_client peer_to_peer client_host_access allow_smtp disable_public_portal verify_tpm local_exit dns_resolver federation_proxy_enrollment ipv6_routed profile_manifest_only profile_inline_manifest bypass_china profile_bypass_china; do
  [[ ${!option} == true || ${!option} == false ]] || die "invalid saved value for $option"
done
[[ -n $domain ]] || die "--domain is required on the first deployment"
# Only an explicit interface is saved; otherwise it is detected on each run.
configured_external_interface=$external_interface
[[ ${#domain} -le 253 &&
   ! $domain =~ ^[0-9.]+$ &&
   $domain =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$ ]] ||
  die "--domain must be a DNS hostname"
if [[ -n $certificate || -n $private_key ]]; then
  [[ $certificate == /* && -f $certificate ]] || die "--cert must name an existing absolute path"
  [[ $private_key == /* && -f $private_key ]] || die "--key must name an existing absolute path"
  [[ $certificate != *[$'\n\r\t ']* && $private_key != *[$'\n\r\t ']* ]] ||
    die "certificate paths containing whitespace are not supported"
  [[ $certificate =~ ^/[A-Za-z0-9_./:@+-]+$ && $private_key =~ ^/[A-Za-z0-9_./:@+-]+$ ]] ||
    die "certificate paths contain unsupported characters"
  tls_mode=static
  if $allow_any_sni && [[ -n $tls_sni ]]; then
    die "--allow-any-sni cannot be combined with --tls-sni"
  fi
else
  tls_mode=acme
  [[ -z $tls_sni ]] ||
    die "--tls-sni requires --cert and --key; ACME already restricts SNI to $domain"
  ! $allow_any_sni ||
    die "--allow-any-sni requires --cert and --key; ACME restricts SNI to $domain"
fi
tls_sni_list=()
if [[ -n $tls_sni ]]; then
  tls_sni=${tls_sni,,}
  IFS=, read -ra raw_tls_snis <<<"$tls_sni"
  domain_lower=${domain,,}
  domain_covered=false
  normalized_tls_snis=()
  for sni_entry in "${raw_tls_snis[@]}"; do
    sni_entry=${sni_entry%.}
    [[ -n $sni_entry ]] || continue
    sni_host=${sni_entry#\*.}
    [[ ${#sni_entry} -le 253 &&
       ! $sni_host =~ ^[0-9.]+$ &&
       $sni_host =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]] ||
      die "invalid --tls-sni entry: $sni_entry"
    if [[ $sni_entry == "$domain_lower" ]]; then
      domain_covered=true
    elif [[ $sni_entry == \*.* ]]; then
      sni_suffix=${sni_entry#\*}
      if [[ $domain_lower == *"$sni_suffix" ]]; then
        sni_prefix=${domain_lower%"$sni_suffix"}
        if [[ -n $sni_prefix && $sni_prefix != *.* ]]; then
          domain_covered=true
        fi
      fi
    fi
    tls_sni_list+=("$sni_entry")
    normalized_tls_snis+=("$sni_entry")
  done
  (( ${#tls_sni_list[@]} > 0 )) || die "--tls-sni must name at least one DNS hostname or *.domain wildcard"
  $domain_covered || die "--tls-sni must cover --domain ($domain) so readiness checks succeed"
  IFS=, eval 'tls_sni="${normalized_tls_snis[*]}"'
fi
trusted_proxy_list=()
if [[ -n $trusted_proxies ]]; then
  trusted_proxies=$(python3 - "$trusted_proxies" <<'PY'
import ipaddress
import sys

normalized = []
for raw in sys.argv[1].split(","):
    item = raw.strip().lower()
    if not item:
        continue
    if item in ("cloudflare", "loopback"):
        if item not in normalized:
            normalized.append(item)
        continue
    try:
        if "/" in item:
            net = ipaddress.ip_network(item, strict=False)
            if net.prefixlen == 0:
                raise SystemExit("--trusted-proxies must not use a /0 wildcard CIDR")
            text = str(net)
        else:
            addr = ipaddress.ip_address(item)
            text = str(addr)
    except ValueError as error:
        raise SystemExit(f"invalid --trusted-proxies entry {raw!r}: {error}")
    if text not in normalized:
        normalized.append(text)
if not normalized:
    raise SystemExit("--trusted-proxies must name at least one CIDR, IP, loopback, or cloudflare")
print(",".join(normalized))
PY
) || die "invalid --trusted-proxies"
  IFS=, read -ra trusted_proxy_list <<<"$trusted_proxies"
fi
email_pattern='^[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$'
[[ -z $acme_email || $acme_email =~ $email_pattern ]] ||
  die "invalid --acme-email"
[[ $port =~ ^[0-9]{1,5}$ ]] || die "invalid --port"
[[ $admin_port =~ ^[0-9]{1,5}$ ]] || die "invalid --admin-port"
port=$((10#$port))
admin_port=$((10#$admin_port))
(( port >= 1 && port <= 65535 )) || die "invalid --port"
(( admin_port >= 1 && admin_port <= 65535 )) || die "invalid --admin-port"
(( admin_port != port )) || die "--admin-port must differ from --port"
[[ $mtu =~ ^[0-9]{1,4}$ ]] || die "invalid --mtu"
mtu=$((10#$mtu))
(( mtu >= 576 && mtu <= 1400 )) || die "invalid --mtu"
[[ $tun_interface =~ ^[A-Za-z0-9_.:-]{1,15}$ ]] || die "invalid --tun-interface"
[[ $pool =~ ^[0-9.]+/[0-9]+$ ]] || die "invalid --pool"
[[ $dns =~ ^[0-9.]+$ ]] || die "invalid --dns"
[[ -z $min_client_version || $min_client_version =~ ^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$ ]] ||
  die "invalid --min-client-version; use MAJOR.MINOR.PATCH"
[[ -z $max_tunnels || $max_tunnels =~ ^[1-9][0-9]{0,5}$ ]] ||
  die "invalid --max-tunnels"
[[ -z $max_monthly_bytes || $max_monthly_bytes =~ ^[1-9][0-9]{0,18}([KkMmGgTt][Ii]?[Bb]?)?$ ]] ||
  die "invalid --max-monthly-bytes; use a positive byte count or KB/MB/GB/TB/KiB/MiB/GiB/TiB suffix"
[[ -z $max_egress_mbps || $max_egress_mbps =~ ^[1-9][0-9]{0,5}$ ]] ||
  die "invalid --max-egress-mbps"
if [[ -n $public_origin ]]; then
  [[ $public_origin =~ ^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?/?$ ]] ||
    die "--public-origin must be an HTTPS origin such as https://gw.example.com"
  public_origin=${public_origin%/}
fi
if [[ -n $camouflage_upstream ]]; then
  [[ $camouflage_upstream =~ ^https?://[][A-Za-z0-9.:-]+(/[A-Za-z0-9._~/-]*)?$ ]] ||
    die "--camouflage-upstream must be an HTTP or HTTPS URL without credentials"
  $disable_public_portal ||
    die "--camouflage-upstream requires --disable-public-portal to prevent same-origin session exposure"
  camouflage_upstream=${camouflage_upstream%/}
fi
if [[ -n $download_base_url ]]; then
  [[ $download_base_url =~ ^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$ ]] ||
    die "--download-base-url must be an HTTPS URL"
  download_base_url=${download_base_url%/}
fi
[[ ( -z $upstream_manifest && -z $upstream_manifest_key ) || ( -n $upstream_manifest && -n $upstream_manifest_key ) ]] ||
  die "--upstream-manifest and --upstream-manifest-key must be used together"
upstream_manifest_list=()
if [[ -n $upstream_manifest ]]; then
  [[ $upstream_manifest_key =~ ^[A-Za-z0-9+/=_-]{40,200}(,[A-Za-z0-9+/=_-]{40,200}){0,7}$ ]] ||
    die "invalid --upstream-manifest-key; expected Base64URL P-256 SPKI public key(s)"
  IFS=, read -ra raw_upstream_manifests <<<"$upstream_manifest"
  for um_source in "${raw_upstream_manifests[@]}"; do
    [[ -n $um_source ]] || continue
    [[ $um_source =~ ^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?(/[A-Za-z0-9._~:/?@+,=*&%-]*)?$ ||
       $um_source =~ ^dns:[A-Za-z0-9_.-]+$ ||
       $um_source =~ ^inline:[A-Za-z0-9+/=_-]{32,12288}$ ]] ||
      die "invalid --upstream-manifest entry: $um_source"
    upstream_manifest_list+=("$um_source")
  done
  (( ${#upstream_manifest_list[@]} > 0 )) || die "--upstream-manifest must not be blank"
  IFS=, eval 'upstream_manifest="${upstream_manifest_list[*]}"'
fi
has_upstream=false
if [[ -n $upstream || -n $upstream_manifest ]]; then
  has_upstream=true
fi
if $generate_ipv6 && [[ -z $ipv6_pool ]]; then
  # A random unique local prefix (RFC 4193), kept across upgrades.
  ipv6_pool=$(python3 -c 'import ipaddress, secrets; print(ipaddress.IPv6Network((b"\xfd" + secrets.token_bytes(5) + bytes(10), 64)))')
fi
ipv6_arguments=
ipv6_gateway_cidr=
if [[ -n $ipv6_pool ]]; then
  ! $has_upstream || die "IPv6 is not supported on a cascade relay (--upstream / --upstream-manifest) yet"
  (( mtu >= 1280 )) || die "IPv6 needs --mtu of at least 1280"
  ipv6_layout=$(python3 - "$ipv6_pool" "$pool" <<'PY'
import ipaddress
import sys

try:
    prefix = ipaddress.IPv6Network(sys.argv[1], strict=True)
    pool = ipaddress.IPv4Network(sys.argv[2], strict=False)
except ValueError as error:
    raise SystemExit(str(error))
if prefix.prefixlen > 128 - (32 - pool.prefixlen) or prefix.prefixlen < 8:
    raise SystemExit("the IPv6 pool is too small to mirror the IPv4 pool")
if prefix.is_multicast or prefix.is_link_local or prefix.is_loopback:
    raise SystemExit("the IPv6 pool must be unicast")
print(f"{prefix.network_address + 1}/{prefix.prefixlen} {prefix}")
PY
) || die "invalid --ipv6-pool $ipv6_pool"
  read -r ipv6_gateway_cidr ipv6_pool <<<"$ipv6_layout"
  ipv6_arguments=" --ipv6-pool $ipv6_pool"
  if $ipv6_routed; then
    ipv6_arguments+=" --ipv6-routed"
  fi
elif $ipv6_routed; then
  die "--ipv6-routed requires --ipv6 or --ipv6-pool"
fi
route_arguments=
if [[ -n $routes ]]; then
  if [[ -n $exclude_routes ]] || $bypass_china; then
    die "--exclude-routes and --bypass-china cannot be combined with split-tunnel --routes"
  fi
  IFS=, read -ra route_list <<<"$routes"
  for route in "${route_list[@]}"; do
    if [[ $route =~ ^[0-9A-Fa-f:]+/[0-9]{1,3}$ && $route == *:* ]]; then
      [[ -n $ipv6_pool ]] || die "IPv6 --routes entry $route needs --ipv6 or --ipv6-pool"
    else
      [[ $route =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$ ]] || die "invalid --routes entry: $route"
    fi
    route_arguments+=" --route $route"
  done
fi
if [[ -n $exclude_routes ]]; then
  exclude_routes=$(python3 - "$exclude_routes" <<'PY'
import ipaddress
import sys

normalized = []
for raw in sys.argv[1].split(","):
    item = raw.strip()
    if not item:
        continue
    try:
        net = ipaddress.ip_network(item, strict=False)
    except ValueError as error:
        raise SystemExit(f"invalid --exclude-routes entry {raw!r}: {error}")
    if net.prefixlen == 0 or net.is_unspecified or net.is_loopback or net.is_multicast or net.is_link_local:
        raise SystemExit(f"invalid --exclude-routes entry {raw!r}: must be a routable unicast prefix")
    text = str(net)
    if text not in normalized:
        normalized.append(text)
if not normalized:
    raise SystemExit("--exclude-routes must name at least one CIDR")
print(",".join(normalized))
PY
) || die "invalid --exclude-routes"
  IFS=, read -ra exclude_route_list <<<"$exclude_routes"
  (( ${#exclude_route_list[@]} <= 64 )) || die "--exclude-routes supports at most 64 prefixes"
  for ex_route in "${exclude_route_list[@]}"; do
    route_arguments+=" --exclude-route $ex_route"
  done
fi
if $bypass_china; then
  route_arguments+=" --bypass-china"
fi
if [[ -n $dns_domains ]]; then
  [[ -n $routes ]] || die "--dns-domains requires --routes"
  IFS=, read -ra domain_list <<<"$dns_domains"
  for split_domain in "${domain_list[@]}"; do
    [[ ${#split_domain} -le 253 &&
       $split_domain =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$ ]] ||
      die "invalid --dns-domains entry: $split_domain"
    route_arguments+=" --dns-domain $split_domain"
  done
fi
[[ $release == latest || $release =~ ^v[0-9][A-Za-z0-9._-]*$ ]] ||
  die "--release must be latest or a tag beginning with v"
federation_arguments=
if [[ -n $federation_primary ]]; then
  [[ $federation_primary =~ ^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?/?$ ]] ||
    die "--federation-primary must be an HTTPS origin such as https://primary.example.com"
  federation_primary=${federation_primary%/}
  federation_arguments=" --federation-primary $federation_primary"
  if [[ -n $federation_backups ]]; then
    normalized_fed_backups=
    IFS=, read -ra raw_fed_backups <<<"$federation_backups"
    for fed_backup in "${raw_fed_backups[@]}"; do
      [[ -n $fed_backup ]] || continue
      fed_backup=${fed_backup%/}
      [[ $fed_backup =~ ^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?$ ]] ||
        die "invalid --federation-backups entry: $fed_backup"
      normalized_fed_backups="${normalized_fed_backups:+$normalized_fed_backups,}$fed_backup"
      federation_arguments+=" --federation-backup $fed_backup"
    done
    [[ -n $normalized_fed_backups ]] || die "--federation-backups must not be blank"
    federation_backups=$normalized_fed_backups
  fi
  if [[ -n $federation_dials ]]; then
    normalized_fed_dials=
    IFS=, read -ra raw_fed_dials <<<"$federation_dials"
    for fed_dial in "${raw_fed_dials[@]}"; do
      [[ -n $fed_dial ]] || continue
      [[ $fed_dial =~ ^([A-Za-z0-9.-]+=)?([0-9]{1,3}(\.[0-9]{1,3}){3}|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?$ ]] ||
        die "invalid --federation-dials entry: $fed_dial"
      normalized_fed_dials="${normalized_fed_dials:+$normalized_fed_dials,}$fed_dial"
      federation_arguments+=" --federation-dial $fed_dial"
    done
    [[ -n $normalized_fed_dials ]] || die "--federation-dials must not be blank"
    federation_dials=$normalized_fed_dials
  fi
  if [[ -n $upstream_ca ]]; then
    federation_arguments+=" --federation-ca /etc/porta/upstream-ca.pem"
  fi
  if $federation_proxy_enrollment; then
    federation_arguments+=" --federation-proxy-enrollment"
  fi
elif $federation_proxy_enrollment || [[ -n $federation_backups || -n $federation_dials ]]; then
  die "--federation-proxy-enrollment, --federation-backups, and --federation-dials require --federation-primary"
fi
oidc_arguments=
if [[ -n $oidc_issuer || -n $oidc_client_id ]]; then
  [[ $oidc_issuer =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$ ]] ||
    die "--oidc-issuer must be an HTTPS URL"
  [[ $oidc_client_id =~ ^[A-Za-z0-9._:@-]{1,200}$ ]] || die "--oidc-client-id is required with --oidc-issuer"
  oidc_redirect="https://$domain$([[ $port == 443 ]] || printf ':%s' "$port")/auth/oidc/callback"
  oidc_arguments=" --oidc-issuer ${oidc_issuer%/} --oidc-client-id $oidc_client_id --oidc-redirect-url $oidc_redirect"
fi
if [[ ! $sso_max_devices =~ ^[1-9][0-9]{0,2}$ ]] || ((sso_max_devices > 100)); then
  die "--sso-max-devices must be between 1 and 100"
fi
if [[ -n $sso_user_domains ]]; then
  [[ $sso_user_domains =~ ^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+(,[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+)*$ ]] ||
    die "invalid --sso-user-domains; use comma-separated domain names"
  [[ -n $oidc_arguments ]] || die "--sso-user-domains requires --oidc-issuer and --oidc-client-id"
  [[ -z $federation_primary ]] || die "--sso-user-domains belongs on the primary gateway"
  oidc_arguments+=" --sso-user-domains $sso_user_domains --sso-max-devices $sso_max_devices"
fi
resolver_arguments=
if $dns_resolver; then
  resolver_arguments=" --dns-resolver"
  if [[ -n $dns_upstreams ]]; then
    IFS=, read -ra upstream_resolvers <<<"$dns_upstreams"
    for upstream_resolver in "${upstream_resolvers[@]}"; do
      [[ $upstream_resolver =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(:[0-9]{1,5})?$ ||
         $upstream_resolver =~ ^\[[0-9A-Fa-f:]+\](:[0-9]{1,5})?$ ]] ||
        die "invalid --dns-upstreams entry: $upstream_resolver"
      resolver_arguments+=" --dns-upstream $upstream_resolver"
    done
  fi
  if [[ -n $dns_china_upstreams ]]; then
    normalized_china_dns=
    IFS=, read -ra china_resolvers <<<"$dns_china_upstreams"
    for china_resolver in "${china_resolvers[@]}"; do
      [[ -n $china_resolver ]] || continue
      if [[ ${china_resolver,,} == auto ]]; then
        china_resolver=auto
      else
        [[ $china_resolver =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(:[0-9]{1,5})?$ ||
           $china_resolver =~ ^\[[0-9A-Fa-f:]+\](:[0-9]{1,5})?$ ]] ||
          die "invalid --dns-china-upstreams entry: $china_resolver"
      fi
      normalized_china_dns="${normalized_china_dns:+$normalized_china_dns,}$china_resolver"
      resolver_arguments+=" --dns-china-upstream $china_resolver"
    done
    [[ -n $normalized_china_dns ]] || die "--dns-china-upstreams must not be blank"
    dns_china_upstreams=$normalized_china_dns
  fi
  if [[ -n $dns_forwards ]]; then
    IFS=, read -ra forward_specs <<<"$dns_forwards"
    for forward_spec in "${forward_specs[@]}"; do
      [[ $forward_spec =~ ^[A-Za-z0-9_.-]+=[0-9]{1,3}(\.[0-9]{1,3}){3}(:[0-9]{1,5})?$ ]] ||
        die "invalid --dns-forwards entry: $forward_spec"
      resolver_arguments+=" --dns-forward $forward_spec"
    done
  fi
  if [[ -n $dns_blocklist ]]; then
    [[ $dns_blocklist == /* && -f $dns_blocklist && $dns_blocklist =~ ^/[A-Za-z0-9_./:@+-]+$ ]] ||
      die "--dns-blocklist must name an existing absolute path"
    resolver_arguments+=" --dns-blocklist /etc/porta/dns-blocklist.txt"
  fi
else
  [[ -z $dns_upstreams && -z $dns_china_upstreams && -z $dns_forwards && -z $dns_blocklist ]] ||
    die "--dns-upstreams, --dns-china-upstreams, --dns-forwards and --dns-blocklist require --dns-resolver"
fi
exit_names=()
exit_urls=()
exits=${exits//[;|]/+}
if [[ -n $exits ]]; then
  IFS=, read -ra exit_specs <<<"$exits"
  for exit_spec in "${exit_specs[@]}"; do
    exit_name=${exit_spec%%=*}
    exit_rest=${exit_spec#*=}
    [[ $exit_spec == *=* && $exit_name =~ ^[a-z0-9-]{1,16}$ && $exit_name != local ]] ||
      die "--exits entries must be NAME=URL with a lower-case name other than local: $exit_spec"
    [[ $exit_rest =~ ^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?(\+[A-Za-z0-9_.-]+=[][A-Za-z0-9_.:/-]+)*$ ]] ||
      die "--exits $exit_name must be an HTTPS origin (with optional +transport/dial/thumbprint attributes): $exit_spec"
    [[ " ${exit_names[*]} " != *" $exit_name "* ]] || die "--exits names $exit_name twice"
    exit_names+=("$exit_name")
    exit_urls+=("$exit_rest")
  done
  (( ${#exit_names[@]} <= 8 )) || die "--exits supports at most 8 exits"
fi
if [[ -n $upstream_transport ]]; then
  case "$upstream_transport" in
    auto|prefer-h2|prefer_h2|h3|h2|ws)
      upstream_transport=${upstream_transport/_/-}
      ;;
    *) die "--upstream-transport must be auto, prefer-h2, h3, h2, or ws" ;;
  esac
fi
if [[ -n $upstream_thumbprint ]]; then
  upstream_thumbprint=$(tr 'A-F' 'a-f' <<<"$upstream_thumbprint")
  [[ $upstream_thumbprint =~ ^[0-9a-f]{64}$ ]] ||
    die "--upstream-thumbprint must be 64 hexadecimal characters"
fi
upstream_backups=${upstream_backups//[;|]/+}
upstream_backup_list=()
if [[ -n $upstream_backups ]]; then
  [[ -n $upstream ]] || die "--upstream-backups requires --upstream"
  IFS=, read -ra raw_upstream_backups <<<"$upstream_backups"
  for backup_spec in "${raw_upstream_backups[@]}"; do
    [[ -n $backup_spec ]] || continue
    [[ $backup_spec =~ ^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?(\+[A-Za-z0-9_.-]+=[][A-Za-z0-9_.:/-]+)*$ ]] ||
      die "invalid --upstream-backups entry: $backup_spec"
    backup_origin=${backup_spec%%+*}
    backup_origin=${backup_origin%/}
    [[ ${backup_origin#https://} != "$domain" && ${backup_origin#https://} != "$domain:$port" ]] ||
      die "--upstream-backups must name another gateway, not this one"
    upstream_backup_list+=("$backup_spec")
  done
  (( ${#upstream_backup_list[@]} > 0 )) || die "--upstream-backups must not be blank"
  IFS=, eval 'upstream_backups="${upstream_backup_list[*]}"'
fi
upstream_doh_list=()
if [[ -n $upstream_doh ]]; then
  [[ $has_upstream == true || ${#exit_names[@]} -gt 0 ]] ||
    die "--upstream-doh requires --upstream, --upstream-manifest, or --exits"
  IFS=, read -ra raw_upstream_doh <<<"$upstream_doh"
  for doh_entry in "${raw_upstream_doh[@]}"; do
    [[ -n $doh_entry ]] || continue
    if [[ ${doh_entry,,} == auto ]]; then
      upstream_doh_list+=("auto")
    elif [[ $doh_entry =~ ^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$ ]]; then
      upstream_doh_list+=("$doh_entry")
    else
      die "invalid --upstream-doh entry: $doh_entry"
    fi
  done
  (( ${#upstream_doh_list[@]} > 0 )) || die "--upstream-doh must not be blank"
  IFS=, eval 'upstream_doh="${upstream_doh_list[*]}"'
fi
if $local_exit && ! $has_upstream; then
  die "--local-exit requires --upstream or --upstream-manifest; without it traffic already exits from this host"
fi
if [[ -n $upstream_manifest_secret_file ]]; then
  [[ -n $upstream_manifest ]] || die "--upstream-manifest-secret-file requires --upstream-manifest"
  [[ -f $upstream_manifest_secret_file && -r $upstream_manifest_secret_file ]] ||
    die "--upstream-manifest-secret-file must name a readable file"
fi
if ! $has_upstream; then
  [[ -z $upstream_token_file ]] || die "--upstream-token-file requires --upstream or --upstream-manifest"
  [[ -z $upstream_dial ]] || die "--upstream-dial requires --upstream"
  [[ -z $upstream_tls_sni ]] || die "--upstream-tls-sni requires --upstream"
  [[ -z $upstream_ws_path ]] || die "--upstream-ws-path requires --upstream"
  [[ -z $upstream_ca || ${#exit_names[@]} -gt 0 || -n $federation_primary ]] ||
    die "--upstream-ca requires --upstream, --upstream-manifest, --exits, or --federation-primary"
  [[ -z $upstream_transport || ${#exit_names[@]} -gt 0 ]] || die "--upstream-transport requires --upstream, --upstream-manifest, or --exits"
  [[ -z $upstream_thumbprint || ${#exit_names[@]} -gt 0 ]] || die "--upstream-thumbprint requires --upstream, --upstream-manifest, or --exits"
  if [[ -n $upstream_ca ]]; then
    [[ $upstream_ca == /* && -f $upstream_ca ]] || die "--upstream-ca must name an existing absolute path"
  fi
else
  [[ $upstream_interface =~ ^[A-Za-z0-9_.-]{1,15}$ && $upstream_interface != "$tun_interface" ]] ||
    die "invalid --upstream-interface"
  if [[ -n $upstream ]]; then
    [[ $upstream =~ ^https://([A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?/?$ ]] ||
      die "--upstream must be an HTTPS origin such as https://exit.example.com:8443"
    upstream=${upstream%/}
    [[ ${upstream#https://} != "$domain" && ${upstream#https://} != "$domain:$port" ]] ||
      die "--upstream must name another gateway, not this one"
    if [[ -n $upstream_dial ]]; then
      [[ $upstream_dial =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(:[0-9]{1,5})?$ ||
         $upstream_dial =~ ^\[[0-9A-Fa-f:]+\](:[0-9]{1,5})?$ ]] ||
        die "--upstream-dial must be an IP[:PORT] address"
    fi
    if [[ -n $upstream_tls_sni ]]; then
      upstream_tls_sni=${upstream_tls_sni%.}
      upstream_tls_sni=${upstream_tls_sni,,}
      [[ ${#upstream_tls_sni} -le 253 &&
         ! $upstream_tls_sni =~ ^[0-9.]+$ &&
         $upstream_tls_sni =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]] ||
        die "--upstream-tls-sni must be a DNS hostname"
    fi
    if [[ -n $upstream_ws_path ]]; then
      [[ ${#upstream_ws_path} -ge 2 && ${#upstream_ws_path} -le 128 &&
         $upstream_ws_path =~ ^/[A-Za-z0-9._~/-]*[A-Za-z0-9._~-]$ &&
         $upstream_ws_path != *//* && $upstream_ws_path != *..* ]] ||
        die "--upstream-ws-path must start with '/' and contain URL-safe path segments"
    fi
  else
    [[ -z $upstream_dial ]] || die "--upstream-dial requires --upstream"
    [[ -z $upstream_tls_sni ]] || die "--upstream-tls-sni requires --upstream"
    [[ -z $upstream_ws_path ]] || die "--upstream-ws-path requires --upstream"
  fi
  if [[ -n $upstream_token_file ]]; then
    [[ -f $upstream_token_file && -r $upstream_token_file ]] ||
      die "--upstream-token-file must name a readable file"
  fi
  if [[ -n $upstream_ca ]]; then
    [[ $upstream_ca == /* && -f $upstream_ca ]] || die "--upstream-ca must name an existing absolute path"
  fi
fi

for command in install systemctl ip nft openssl curl sed awk sysctl python3 ss grep sha256sum uname flock; do
  command -v "$command" >/dev/null || die "required command not found: $command"
done
if $verify_tpm; then
  command -v cabextract >/dev/null || die "--verify-tpm needs cabextract (sudo apt-get install cabextract)"
fi
if $build_local; then
  for command in make getent; do
    command -v "$command" >/dev/null || die "required command not found: $command"
  done
  if [[ -n ${SUDO_USER:-} && $SUDO_USER != root ]]; then
    command -v sudo >/dev/null || die "required command not found: sudo"
  fi
fi
if [[ $tls_mode == static ]]; then
  resolved_certificate=$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$certificate")
  resolved_private_key=$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$private_key")
  [[ $resolved_certificate != *[$'\n\r\t ']* && $resolved_private_key != *[$'\n\r\t ']* &&
     $resolved_certificate =~ ^/[A-Za-z0-9_./:@+-]+$ && $resolved_private_key =~ ^/[A-Za-z0-9_./:@+-]+$ ]] ||
    die "resolved certificate paths contain unsupported characters"
  # Keep the issuer's live symlink paths so renewal can replace their targets.
  for path in "$certificate" "$private_key" "$resolved_certificate" "$resolved_private_key"; do
    case "$path" in
      /tmp/*|/var/tmp/*) die "certificate paths must not reside or resolve inside a temporary directory" ;;
    esac
  done
fi

# Escape values for systemd EnvironmentFile= only when needed (backslash,
# quotes, or whitespace) so ordinary tokens remain plain KEY=VALUE lines.
write_env_var() {
  local key=$1 value=$2 escaped
  if [[ $value == *[\'\"\\$'\t ']* ]]; then
    escaped=${value//\\/\\\\}
    escaped=${escaped//\"/\\\"}
    printf '%s="%s"\n' "$key" "$escaped"
  else
    printf '%s=%s\n' "$key" "$value"
  fi
}

read_env_var() {
  local key=$1 file=$2 raw
  raw=$(sed -n "s/^${key}=//p" "$file" | tail -n 1)
  if [[ $raw == \"*\" && ${#raw} -ge 2 ]]; then
    raw=${raw:1:${#raw}-2}
    raw=${raw//\\\"/\"}
    raw=${raw//\\\\/\\}
  fi
  printf '%s' "$raw"
}

upstream_token=
upstream_manifest_secret=${PORTA_UPSTREAM_MANIFEST_SECRET:-}
if $has_upstream; then
  upstream_token=${PORTA_UPSTREAM_TOKEN:-}
  if [[ -n $upstream_token_file ]]; then
    upstream_token=$(<"$upstream_token_file")
  fi
  if [[ -z $upstream_token && -f /etc/porta/porta.env ]]; then
    upstream_token=$(read_env_var PORTA_UPSTREAM_TOKEN /etc/porta/porta.env)
  fi
  if [[ -z $upstream_token && -t 0 ]]; then
    read -rsp "Client token issued by ${upstream:-$upstream_manifest}: " upstream_token
    echo
  fi
  upstream_token=${upstream_token//[$'\r\n\t ']/}
  [[ ${#upstream_token} -ge 16 && $upstream_token =~ ^[[:graph:]]+$ ]] ||
    die "--upstream / --upstream-manifest requires a client token issued by the next hop: set PORTA_UPSTREAM_TOKEN or use --upstream-token-file"
  if [[ -n $upstream_manifest_secret_file ]]; then
    upstream_manifest_secret=$(<"$upstream_manifest_secret_file")
    upstream_manifest_secret=${upstream_manifest_secret//[$'\r\n\t ']/}
  fi
  if [[ -z $upstream_manifest_secret && -n $upstream_manifest && -f /etc/porta/porta.env ]]; then
    upstream_manifest_secret=$(read_env_var PORTA_UPSTREAM_MANIFEST_SECRET /etc/porta/porta.env)
  fi
elif [[ -n $upstream_manifest_secret ]]; then
  die "PORTA_UPSTREAM_MANIFEST_SECRET requires --upstream-manifest"
fi
if [[ -n $upstream_manifest_secret && ( ${#upstream_manifest_secret} -lt 12 || ! $upstream_manifest_secret =~ ^[[:graph:]]+$ ) ]]; then
  die "PORTA_UPSTREAM_MANIFEST_SECRET must contain at least 12 printable characters"
fi
federation_token=${PORTA_FEDERATION_TOKEN:-}
if [[ -z $federation_token ]] && ! $disable_federation && [[ -f /etc/porta/porta.env ]]; then
  federation_token=$(read_env_var PORTA_FEDERATION_TOKEN /etc/porta/porta.env)
fi
if $disable_federation; then
  [[ -z $federation_primary ]] || die "--disable-federation cannot be combined with --federation-primary"
  federation_token=
fi
if [[ -n $federation_token && ( ${#federation_token} -lt 32 || ! $federation_token =~ ^[[:graph:]]+$ ) ]]; then
  die "PORTA_FEDERATION_TOKEN must contain at least 32 printable characters"
fi
[[ -z $federation_primary || -n $federation_token ]] ||
  die "--federation-primary needs PORTA_FEDERATION_TOKEN, the token the primary uses"
generated_manifest_key=false
if $generate_manifest_key && [[ -z $manifest_signing_key ]]; then
  manifest_signing_key=/etc/porta/manifest-signing.key
  if [[ ! -s $manifest_signing_key ]]; then
    generated_manifest_key=true
  fi
fi
manifest_secret=${PORTA_MANIFEST_SECRET:-}
if [[ -z $manifest_secret && -n $manifest_signing_key && -f /etc/porta/porta.env ]]; then
  manifest_secret=$(read_env_var PORTA_MANIFEST_SECRET /etc/porta/porta.env)
fi
if $encrypt_manifest; then
  [[ -n $manifest_signing_key ]] ||
    die "--encrypt-manifest requires --manifest-signing-key or --generate-manifest-key"
  if [[ -z $manifest_secret ]]; then
    manifest_secret=$(openssl rand -base64 24 | tr '+/' '-_' | tr -d '=\r\n')
  fi
fi
if [[ -n $manifest_secret && ( ${#manifest_secret} -lt 12 || ! $manifest_secret =~ ^[[:graph:]]+$ ) ]]; then
  die "PORTA_MANIFEST_SECRET must contain at least 12 printable characters"
fi
distribution_arguments=
if [[ -n $max_tunnels ]]; then
  distribution_arguments+=" --max-tunnels $max_tunnels"
fi
if [[ -n $max_monthly_bytes ]]; then
  distribution_arguments+=" --max-monthly-bytes $max_monthly_bytes"
fi
if [[ -n $max_egress_mbps ]]; then
  distribution_arguments+=" --max-egress-mbps $max_egress_mbps"
fi
if [[ -n $public_origin ]]; then
  distribution_arguments+=" --public-origin $public_origin"
fi
if [[ -n $camouflage_upstream ]]; then
  distribution_arguments+=" --camouflage-upstream $camouflage_upstream"
fi
if $disable_public_portal; then
  distribution_arguments+=" --disable-public-portal"
fi
if [[ -n $ws_path ]]; then
  [[ ${#ws_path} -ge 2 && ${#ws_path} -le 128 &&
     $ws_path =~ ^/[A-Za-z0-9._~/-]*[A-Za-z0-9._~-]$ &&
     $ws_path != *//* && $ws_path != *..* ]] ||
    die "--ws-path must start with '/' and contain URL-safe path segments"
  distribution_arguments+=" --ws-path $ws_path"
fi
if [[ -n $download_base_url ]]; then
  distribution_arguments+=" --download-base-url $download_base_url"
fi
manifest_gateways=${manifest_gateways//[;|]/+}
if [[ -n $manifest_signing_key ]]; then
  if ! $generated_manifest_key; then
    [[ $manifest_signing_key == /* && -f $manifest_signing_key && $manifest_signing_key =~ ^/[A-Za-z0-9_./:@+-]+$ ]] ||
      die "--manifest-signing-key must name an existing absolute path"
  fi
  distribution_arguments+=" --manifest-signing-key /etc/porta/manifest-signing.key"
  if [[ -n $manifest_extra_signing_key ]]; then
    [[ $manifest_extra_signing_key == /* && -f $manifest_extra_signing_key && $manifest_extra_signing_key =~ ^/[A-Za-z0-9_./:@+-]+$ ]] ||
      die "--manifest-extra-signing-key must name an existing absolute path"
    distribution_arguments+=" --manifest-extra-signing-key /etc/porta/manifest-extra-signing.key"
  fi
  if [[ -n $manifest_gateways ]]; then
    IFS=, read -ra manifest_gateway_list <<<"$manifest_gateways"
    for gw_spec in "${manifest_gateway_list[@]}"; do
      [[ $gw_spec =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(\+[A-Za-z0-9_.-]+=[][A-Za-z0-9_.:/+=-]+)*$ ]] ||
        die "invalid --manifest-gateways entry: $gw_spec"
      distribution_arguments+=" --manifest-gateway $gw_spec"
    done
  fi
  if [[ -n $manifest_bootstrap_urls ]]; then
    IFS=, read -ra bootstrap_list <<<"$manifest_bootstrap_urls"
    for bootstrap_source in "${bootstrap_list[@]}"; do
      [[ $bootstrap_source =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~:/?@&%+=-]*)?$ ||
         $bootstrap_source =~ ^dns:[A-Za-z0-9_.-]+$ ]] ||
        die "invalid --manifest-bootstrap-urls entry: $bootstrap_source"
      distribution_arguments+=" --manifest-bootstrap-url $bootstrap_source"
    done
  fi
  if [[ -n $manifest_doh_urls ]]; then
    IFS=, read -ra manifest_doh_list <<<"$manifest_doh_urls"
    for doh_url in "${manifest_doh_list[@]}"; do
      [[ $doh_url =~ ^https://[A-Za-z0-9.:-]+(/[A-Za-z0-9._~/-]*)?$ ]] ||
        die "invalid --manifest-doh-urls entry: $doh_url"
      distribution_arguments+=" --manifest-doh-url $doh_url"
    done
  fi
elif [[ -n $manifest_extra_signing_key || -n $manifest_gateways || -n $manifest_bootstrap_urls || -n $manifest_doh_urls || -n $manifest_secret ]]; then
  die "--manifest-extra-signing-key, --manifest-gateways, --manifest-bootstrap-urls, --manifest-doh-urls, and PORTA_MANIFEST_SECRET require --manifest-signing-key"
fi
if [[ -n $manifest_path || -n $manifest_export_path ]] && [[ -z $manifest_signing_key && -z $federation_primary ]]; then
  die "--manifest-path and --manifest-export-path require --manifest-signing-key or --federation-primary"
fi
if [[ -n $manifest_path ]]; then
  [[ ${#manifest_path} -ge 2 && ${#manifest_path} -le 128 &&
     $manifest_path =~ ^/[A-Za-z0-9._~/-]*[A-Za-z0-9._~-]$ &&
     $manifest_path != *//* && $manifest_path != *..* ]] ||
    die "--manifest-path must start with '/' and contain URL-safe path segments"
  distribution_arguments+=" --manifest-path $manifest_path"
fi
if [[ -n $manifest_export_path ]]; then
  [[ $manifest_export_path == /* &&
     $manifest_export_path =~ ^/[A-Za-z0-9_./:@+-]+$ &&
     $manifest_export_path != *//* &&
     $manifest_export_path != *..* &&
     $manifest_export_path != */ ]] ||
    die "--manifest-export-path must be a normalized absolute file path"
  case "$manifest_export_path" in
    /etc/porta/*|/tmp/*|/var/tmp/*)
      die "--manifest-export-path must not reside inside /etc/porta or a temporary directory"
      ;;
  esac
  distribution_arguments+=" --manifest-export-path $manifest_export_path"
fi
if ($profile_manifest_only || $profile_inline_manifest) && [[ -z $manifest_signing_key && -z $federation_primary ]]; then
  die "--profile-manifest-only and --profile-inline-manifest require --manifest-signing-key or --federation-primary"
fi
if $profile_manifest_only; then
  distribution_arguments+=" --profile-manifest-only"
fi
if $profile_inline_manifest; then
  distribution_arguments+=" --profile-inline-manifest"
fi
if [[ -n $profile_relays ]]; then
  IFS=, read -ra profile_relay_list <<<"$profile_relays"
  for relay_spec in "${profile_relay_list[@]}"; do
    [[ $relay_spec =~ ^(https://[A-Za-z0-9.-]+(:[0-9]{1,5})?=)?([0-9]{1,3}(\.[0-9]{1,3}){3}|\[[0-9A-Fa-f:]+\])(:[0-9]{1,5})?$ ]] ||
      die "invalid --profile-relays entry: $relay_spec"
    distribution_arguments+=" --profile-relay $relay_spec"
  done
fi
if [[ -n $profile_backup_servers ]]; then
  normalized_backups=
  IFS=, read -ra backup_server_list <<<"$profile_backup_servers"
  for backup_origin in "${backup_server_list[@]}"; do
    backup_origin=${backup_origin%/}
    [[ $backup_origin =~ ^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?$ ]] ||
      die "invalid --profile-backup-servers entry: $backup_origin"
    normalized_backups="${normalized_backups:+$normalized_backups,}$backup_origin"
    distribution_arguments+=" --profile-backup-server $backup_origin"
  done
  profile_backup_servers=$normalized_backups
fi
if [[ -n $profile_transport ]]; then
  case "$profile_transport" in
    prefer-h2) profile_transport=prefer_h2 ;;
  esac
  case "$profile_transport" in
    auto|prefer_h2|h3|h2|ws) distribution_arguments+=" --profile-transport $profile_transport" ;;
    *) die "--profile-transport must be auto, prefer_h2, h3, h2, or ws" ;;
  esac
fi
if [[ -n $profile_doh ]]; then
  IFS=, read -ra profile_doh_list <<<"$profile_doh"
  for doh_entry in "${profile_doh_list[@]}"; do
    [[ $doh_entry == auto || $doh_entry =~ ^https://[A-Za-z0-9.:-]+(/[A-Za-z0-9._~/-]*)?$ ]] ||
      die "invalid --profile-doh entry: $doh_entry"
    distribution_arguments+=" --profile-doh $doh_entry"
  done
fi
if $profile_bypass_china; then
  distribution_arguments+=" --profile-bypass-china"
fi
if [[ -n $profile_ws_path ]]; then
  [[ ${#profile_ws_path} -ge 2 && ${#profile_ws_path} -le 128 &&
     $profile_ws_path =~ ^/[A-Za-z0-9._~/-]*[A-Za-z0-9._~-]$ &&
     $profile_ws_path != *//* && $profile_ws_path != *..* ]] ||
    die "--profile-ws-path must start with '/' and contain URL-safe path segments"
  distribution_arguments+=" --profile-ws-path $profile_ws_path"
fi
if [[ -n $profile_tls_sni ]]; then
  profile_tls_sni=${profile_tls_sni%.}
  profile_tls_sni=${profile_tls_sni,,}
  [[ ${#profile_tls_sni} -le 253 &&
     ! $profile_tls_sni =~ ^[0-9.]+$ &&
     $profile_tls_sni =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$ ]] ||
    die "--profile-tls-sni must be a DNS hostname"
  distribution_arguments+=" --profile-tls-sni $profile_tls_sni"
fi
if [[ -n $profile_thumbprint ]]; then
  profile_thumbprint=${profile_thumbprint#sha256:}
  profile_thumbprint=${profile_thumbprint#SHA256:}
  profile_thumbprint=${profile_thumbprint//:/}
  profile_thumbprint=${profile_thumbprint,,}
  [[ $profile_thumbprint =~ ^[0-9a-f]{64}$ ]] ||
    die "--profile-thumbprint must be a 64-character hexadecimal SHA-256 digest"
  distribution_arguments+=" --profile-thumbprint $profile_thumbprint"
fi
if [[ -n $profile_evasion ]]; then
  profile_evasion=${profile_evasion,,}
  case "$profile_evasion" in
    off|auto|aggressive) distribution_arguments+=" --profile-evasion $profile_evasion" ;;
    *) die "--profile-evasion must be off, auto, or aggressive" ;;
  esac
fi
if [[ -n $profile_tls_ech ]]; then
  profile_tls_ech=${profile_tls_ech,,}
  case "$profile_tls_ech" in
    off|auto|require) distribution_arguments+=" --profile-tls-ech $profile_tls_ech" ;;
    *) die "--profile-tls-ech must be off, auto, or require" ;;
  esac
fi
if [[ -n $profile_ech_config ]]; then
  python3 - "$profile_ech_config" <<'PY' || die "--profile-ech-config must be a valid base64-encoded RFC 9849 ECHConfigList"
import base64
import sys

raw = sys.argv[1].strip()
if not raw or len(raw) > 4096 * 4 // 3 + 8:
    sys.exit(1)
decoded = None
for alt in (None, b"-_"):
    padded = raw + "=" * ((4 - len(raw) % 4) % 4)
    try:
        decoded = base64.b64decode(padded, altchars=alt, validate=True)
        break
    except Exception:
        pass
if decoded is None or len(decoded) < 4 or len(decoded) > 4096:
    sys.exit(1)
declared = int.from_bytes(decoded[:2], "big")
if declared < 2 or declared + 2 != len(decoded):
    sys.exit(1)
PY
  distribution_arguments+=" --profile-ech-config $profile_ech_config"
fi
if [[ -n $profile_exclude_routes ]]; then
  profile_exclude_routes=$(python3 - "$profile_exclude_routes" <<'PY'
import ipaddress
import sys

normalized = []
for raw in sys.argv[1].split(","):
    item = raw.strip()
    if not item:
        continue
    try:
        net = ipaddress.ip_network(item, strict=False)
    except ValueError as error:
        raise SystemExit(f"invalid --profile-exclude-routes entry {raw!r}: {error}")
    if net.prefixlen == 0 or net.is_unspecified or net.is_loopback or net.is_multicast or net.is_link_local:
        raise SystemExit(f"invalid --profile-exclude-routes entry {raw!r}: must be a routable unicast prefix")
    text = str(net)
    if text not in normalized:
        normalized.append(text)
if not normalized:
    raise SystemExit("--profile-exclude-routes must name at least one CIDR")
print(",".join(normalized))
PY
) || die "invalid --profile-exclude-routes"
  IFS=, read -ra profile_exclude_list <<<"$profile_exclude_routes"
  (( ${#profile_exclude_list[@]} <= 32 )) || die "--profile-exclude-routes supports at most 32 prefixes"
  for p_ex in "${profile_exclude_list[@]}"; do
    distribution_arguments+=" --profile-exclude-route $p_ex"
  done
fi
exit_tokens=()
for exit_name in "${exit_names[@]}"; do
  exit_variable=PORTA_EXIT_TOKEN_$(tr 'a-z-' 'A-Z_' <<<"$exit_name")
  exit_token=${!exit_variable:-}
  if [[ -z $exit_token && -f /etc/porta/porta.env ]]; then
    exit_token=$(sed -n "s/^$exit_variable=//p" /etc/porta/porta.env | tail -n 1)
  fi
  exit_token=${exit_token//[$'\r\n\t ']/}
  [[ ${#exit_token} -ge 16 && $exit_token =~ ^[[:graph:]]+$ ]] ||
    die "exit $exit_name needs a client token issued by its gateway: set $exit_variable"
  exit_tokens+=("$exit_variable=$exit_token")
done

if [[ -z $external_interface ]]; then
  external_interface=$(ip -4 route show default | awk 'NR == 1 { for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit } }')
fi
[[ $external_interface =~ ^[A-Za-z0-9_.:-]{1,15}$ ]] || die "could not determine a valid external interface"
[[ $external_interface != "$tun_interface" ]] || die "TUN and external interfaces must differ"
[[ $has_upstream == false || $external_interface != "$upstream_interface" ]] ||
  die "upstream and external interfaces must differ"
ip link show dev "$external_interface" >/dev/null 2>&1 ||
  die "external interface does not exist: $external_interface"

derived_gateway_cidr=$(python3 - "$pool" <<'PY'
import ipaddress
import sys

network = ipaddress.IPv4Network(sys.argv[1], strict=True)
if network.num_addresses < 4:
    raise SystemExit("client pool must contain at least four addresses")
print(f"{network.network_address + 1}/{network.prefixlen}")
PY
) || die "invalid --pool"
python3 - "$dns" <<'PY' || die "invalid --dns"
import ipaddress
import sys

address = ipaddress.ip_address(sys.argv[1])
if not isinstance(address, ipaddress.IPv4Address) or address.is_unspecified:
    raise SystemExit(1)
PY
if [[ -z $gateway_cidr ]]; then
  gateway_cidr=$derived_gateway_cidr
elif [[ $gateway_cidr != "$derived_gateway_cidr" ]]; then
  die "--gateway-cidr must be $derived_gateway_cidr for pool $pool"
fi

repository_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repository_root"

exec 9>/run/lock/porta-deploy.lock
flock -n 9 || die "another deployment is already running"

if [[ $tls_mode == static ]]; then
  certificate_public_key=$(openssl x509 -in "$certificate" -pubkey -noout) ||
    die "could not read certificate"
  private_public_key=$(openssl pkey -in "$private_key" -pubout) ||
    die "could not read private key"
  [[ $certificate_public_key == "$private_public_key" ]] ||
    die "certificate and private key do not match"
  openssl x509 -in "$certificate" -checkhost "$domain" -noout >/dev/null ||
    die "certificate does not cover $domain"
else
  (( port != 80 && admin_port != 80 )) ||
    die "public and admin ports must differ from Let's Encrypt HTTP-01 port 80"
  port80_listeners=$(ss -H -ltnp 'sport = :80')
  if [[ -n $port80_listeners ]] &&
    { grep -qv '"porta-server"' <<<"$port80_listeners" ||
      ! systemctl cat porta.service 2>/dev/null | grep -q -- '--acme-domain'; }; then
    die "TCP port 80 is already in use; provide --cert and --key or free port 80 for Let's Encrypt HTTP-01"
  fi
fi

tcp_listeners=$(ss -H -ltnp "sport = :$port")
udp_listeners=$(ss -H -lunp "sport = :$port")
if { [[ -n $tcp_listeners ]] && grep -qv '"porta-server"' <<<"$tcp_listeners"; } ||
  { [[ -n $udp_listeners ]] && grep -qv '"porta-server"' <<<"$udp_listeners"; }; then
  die "TCP or UDP port $port is already used by another service"
fi
admin_listeners=$(ss -H -ltnp "sport = :$admin_port")
if [[ -n $admin_listeners ]] && grep -qv '"porta-server"' <<<"$admin_listeners"; then
  die "TCP admin port $admin_port is already used by another service"
fi

server_binary=
release_download_directory=
client_release_assets=(
  porta-client-linux-amd64
  porta-client-linux-arm64
  porta-client-windows-amd64.zip
  porta-android-arm64-v8a.apk
  porta-android-armeabi-v7a.apk
  porta-android-x86_64.apk
)
if $build_local; then
  build_user=${SUDO_USER:-$(id -un)}
  build_home=$(getent passwd "$build_user" | cut -d: -f6)
  cargo_binary=$(command -v cargo || true)
  if [[ -x $build_home/.cargo/bin/cargo ]]; then
    cargo_binary=$build_home/.cargo/bin/cargo
  elif [[ -z $cargo_binary ]]; then
    for candidate in /usr/local/bin/cargo /usr/bin/cargo; do
      if [[ -x $candidate ]]; then
        cargo_binary=$candidate
        break
      fi
    done
  fi
  [[ -n $cargo_binary ]] || die "Cargo with a stable Rust toolchain is required to build Porta"
  if [[ -n ${SUDO_USER:-} && $SUDO_USER != root ]]; then
    sudo -u "$SUDO_USER" env "HOME=$build_home" \
      make CARGO="$cargo_binary" build-rust-server
  else
    make CARGO="$cargo_binary" build-rust-server
  fi
  server_binary=bin/porta-server
else
  case "$(uname -m)" in
    x86_64|amd64) release_arch=amd64 ;;
    aarch64|arm64) release_arch=arm64 ;;
    *) die "GitHub releases do not provide a server binary for $(uname -m)" ;;
  esac
  release_asset=porta-server-linux-$release_arch
  release_artifacts=(
    "$release_asset"
    SHA256SUMS
    SHA256SUMS.sig
    release-signing-cert.der
    "${client_release_assets[@]}"
  )
  release_download_directory=$(mktemp -d)
  cleanup_release_download() {
    local artifact
    for artifact in "${release_artifacts[@]}" release.json github-auth-header release-public-key.pem; do
      rm -f "$release_download_directory/$artifact"
    done
    rmdir "$release_download_directory"
  }
  trap cleanup_release_download EXIT

  github_api_headers=(
    --header "Accept: application/vnd.github+json"
    --header "X-GitHub-Api-Version: 2022-11-28"
  )
  github_token=${GH_TOKEN:-${GITHUB_TOKEN:-}}
  if [[ -n $github_token ]]; then
    [[ $github_token != *[$'\r\n']* ]] || die "GitHub token contains invalid characters"
    github_auth_header="$release_download_directory/github-auth-header"
    printf 'Authorization: Bearer %s\n' "$github_token" >"$github_auth_header"
    chmod 0600 "$github_auth_header"
    github_api_headers+=(--header "@$github_auth_header")
  fi
  if [[ $release == latest ]]; then
    release_api_url=https://api.github.com/repos/huangyingting/porta/releases/latest
  else
    release_api_url=https://api.github.com/repos/huangyingting/porta/releases/tags/$release
  fi
  curl --fail --location --silent --show-error "${github_api_headers[@]}" \
    "$release_api_url" \
    --output "$release_download_directory/release.json" ||
    die "could not read GitHub release metadata; private repositories require GH_TOKEN"
  client_version=$(python3 - "$release_download_directory/release.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as release_file:
    value = json.load(release_file).get("tag_name", "")
if not isinstance(value, str) or not value or len(value) > 128 or any(c.isspace() for c in value):
    raise SystemExit("release metadata has an invalid tag name")
print(value)
PY
  ) || die "release metadata does not contain a valid version"
  # Packages added in later releases are served when the release has them.
  mapfile -t optional_client_assets < <(python3 - \
    "$release_download_directory/release.json" \
    porta-desktop-linux-amd64.tar.gz \
    porta-client-windows-arm64.zip <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as release_file:
    names = {asset.get("name") for asset in json.load(release_file).get("assets", [])}
for name in sys.argv[2:]:
    if name in names:
        print(name)
PY
  ) || die "could not read the release's assets"
  client_release_assets+=("${optional_client_assets[@]}")
  release_artifacts+=("${optional_client_assets[@]}")
  mapfile -t release_asset_urls < <(python3 - \
    "$release_download_directory/release.json" "${release_artifacts[@]}" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as release_file:
    release = json.load(release_file)
assets = {asset["name"]: asset["url"] for asset in release.get("assets", [])}
for name in sys.argv[2:]:
    url = assets.get(name)
    if not url:
        raise SystemExit(f"release asset not found: {name}")
    print(url)
PY
  ) || die "release metadata is missing required assets"
  [[ ${#release_asset_urls[@]} -eq ${#release_artifacts[@]} ]] ||
    die "release metadata is missing required assets"
  github_api_headers[1]="Accept: application/octet-stream"
  for index in "${!release_artifacts[@]}"; do
    curl --fail --location --silent --show-error "${github_api_headers[@]}" \
      "${release_asset_urls[$index]}" \
      --output "$release_download_directory/${release_artifacts[$index]}"
  done
  release_signing_fingerprint=763e9e1dd32d2f6538149d7b86809af698d1f96c9e29b4e30ec35fc1a8969bd8
  actual_signing_fingerprint=$(openssl x509 \
    -inform DER \
    -in "$release_download_directory/release-signing-cert.der" \
    -noout -fingerprint -sha256 |
    sed -n 's/^sha256 Fingerprint=//Ip' |
    tr -d ':' |
    tr '[:upper:]' '[:lower:]')
  [[ $actual_signing_fingerprint == "$release_signing_fingerprint" ]] ||
    die "release manifest signer does not match Porta's pinned release certificate"
  release_public_key="$release_download_directory/release-public-key.pem"
  openssl x509 \
    -inform DER \
    -in "$release_download_directory/release-signing-cert.der" \
    -pubkey -noout >"$release_public_key" ||
    die "could not read the release manifest signing key"
  openssl dgst -sha256 \
    -verify "$release_public_key" \
    -signature "$release_download_directory/SHA256SUMS.sig" \
    "$release_download_directory/SHA256SUMS" >/dev/null ||
    die "release manifest signature verification failed"
  for artifact in "$release_asset" "${client_release_assets[@]}"; do
    expected_checksum=$(awk -v asset="$artifact" '$2 == asset { print $1; exit }' \
      "$release_download_directory/SHA256SUMS")
    [[ $expected_checksum =~ ^[0-9a-f]{64}$ ]] ||
      die "release checksum does not contain $artifact"
    actual_checksum=$(sha256sum "$release_download_directory/$artifact" | awk '{ print $1 }')
    [[ $actual_checksum == "$expected_checksum" ]] ||
      die "checksum verification failed for $artifact"
  done
  server_binary="$release_download_directory/$release_asset"
fi
[[ -f $server_binary ]] || die "Porta server binary is missing"
chmod 0755 "$server_binary"
server_help=$("$server_binary" --help 2>&1)
grep -q -- 'client-downloads' <<<"$server_help" ||
  die "selected server release does not support the required client download portal"
grep -q -- 'landing-template-dir' <<<"$server_help" ||
  die "selected server release does not support custom landing templates"
if $trust_proxy_headers && ! grep -q -- 'trust-proxy-headers' <<<"$server_help"; then
  die "selected server release does not support trusted reverse-proxy client addresses"
fi
if [[ -n $trusted_proxies ]] && ! grep -q -- '--trusted-proxy' <<<"$server_help"; then
  die "selected server release does not support --trusted-proxy"
fi
if [[ -n $tls_sni ]] && ! grep -q -- '--tls-sni' <<<"$server_help"; then
  die "selected server release does not support --tls-sni"
fi
if [[ -n $upstream ]] && ! grep -q -- '--upstream ' <<<"$server_help"; then
  die "selected server release does not support cascade relays (--upstream)"
fi
if [[ -n $upstream_backups ]] && ! grep -q -- '--upstream-backup' <<<"$server_help"; then
  die "selected server release does not support --upstream-backup"
fi
if [[ -n $upstream_doh ]] && ! grep -q -- '--upstream-doh' <<<"$server_help"; then
  die "selected server release does not support --upstream-doh"
fi
if [[ -n $upstream_manifest ]] && ! grep -q -- '--upstream-manifest' <<<"$server_help"; then
  die "selected server release does not support --upstream-manifest"
fi
if [[ -n $max_monthly_bytes ]] && ! grep -q -- '--max-monthly-bytes' <<<"$server_help"; then
  die "selected server release does not support --max-monthly-bytes"
fi
if [[ -n $exclude_routes ]] && ! grep -q -- '--exclude-route' <<<"$server_help"; then
  die "selected server release does not support --exclude-route"
fi
if $bypass_china && ! grep -q -- '--bypass-china' <<<"$server_help"; then
  die "selected server release does not support --bypass-china"
fi
if [[ -n $federation_backups ]] && ! grep -q -- '--federation-backup' <<<"$server_help"; then
  die "selected server release does not support --federation-backup"
fi
if [[ -n $federation_dials ]] && ! grep -q -- '--federation-dial' <<<"$server_help"; then
  die "selected server release does not support --federation-dial"
fi
if [[ -n $max_egress_mbps ]] && ! grep -q -- '--max-egress-mbps' <<<"$server_help"; then
  die "selected server release does not support --max-egress-mbps"
fi
if [[ -n $public_origin ]] && ! grep -q -- '--public-origin' <<<"$server_help"; then
  die "selected server release does not support --public-origin"
fi
if [[ -n $camouflage_upstream ]] && ! grep -q -- '--camouflage-upstream' <<<"$server_help"; then
  die "selected server release does not support --camouflage-upstream"
fi
if $disable_public_portal && ! grep -q -- '--disable-public-portal' <<<"$server_help"; then
  die "selected server release does not support --disable-public-portal"
fi
if $allow_any_sni && ! grep -q -- '--allow-any-sni' <<<"$server_help"; then
  die "selected server release does not support --allow-any-sni"
fi
if $profile_inline_manifest && ! grep -q -- '--profile-inline-manifest' <<<"$server_help"; then
  die "selected server release does not support --profile-inline-manifest"
fi
if [[ -n $upstream_tls_sni ]] && ! grep -q -- '--upstream-tls-sni' <<<"$server_help"; then
  die "selected server release does not support --upstream-tls-sni"
fi
if [[ -n $dns_china_upstreams ]] && ! grep -q -- '--dns-china-upstream' <<<"$server_help"; then
  die "selected server release does not support --dns-china-upstream"
fi
if $profile_bypass_china && ! grep -q -- '--profile-bypass-china' <<<"$server_help"; then
  die "selected server release does not support --profile-bypass-china"
fi
if [[ -n $profile_exclude_routes ]] && ! grep -q -- '--profile-exclude-route' <<<"$server_help"; then
  die "selected server release does not support --profile-exclude-route"
fi
if [[ -n $ws_path ]] && ! grep -q -- '--ws-path' <<<"$server_help"; then
  die "selected server release does not support --ws-path"
fi
if [[ -n $upstream_ws_path ]] && ! grep -q -- '--upstream-ws-path' <<<"$server_help"; then
  die "selected server release does not support --upstream-ws-path"
fi
if [[ -n $manifest_path ]] && ! grep -q -- '--manifest-path' <<<"$server_help"; then
  die "selected server release does not support --manifest-path"
fi
if [[ -n $manifest_export_path ]] && ! grep -q -- '--manifest-export-path' <<<"$server_help"; then
  die "selected server release does not support --manifest-export-path"
fi
if [[ -n $profile_ws_path ]] && ! grep -q -- '--profile-ws-path' <<<"$server_help"; then
  die "selected server release does not support --profile-ws-path"
fi
if [[ -n $profile_tls_sni ]] && ! grep -q -- '--profile-tls-sni' <<<"$server_help"; then
  die "selected server release does not support --profile-tls-sni"
fi
if [[ -n $profile_thumbprint ]] && ! grep -q -- '--profile-thumbprint' <<<"$server_help"; then
  die "selected server release does not support --profile-thumbprint"
fi
if [[ -n $profile_evasion ]] && ! grep -q -- '--profile-evasion' <<<"$server_help"; then
  die "selected server release does not support --profile-evasion"
fi
if [[ -n $profile_tls_ech ]] && ! grep -q -- '--profile-tls-ech' <<<"$server_help"; then
  die "selected server release does not support --profile-tls-ech"
fi
if [[ -n $profile_ech_config ]] && ! grep -q -- '--profile-ech-config' <<<"$server_help"; then
  die "selected server release does not support --profile-ech-config"
fi

lease_state=/var/lib/porta/leases.json
if [[ -s $lease_state ]] && ! python3 - "$pool" "$lease_state" <<'PY'
import ipaddress
import json
import sys

network = ipaddress.IPv4Network(sys.argv[1], strict=True)
gateway = network.network_address + 1
with open(sys.argv[2], encoding="utf-8") as stream:
    state = json.load(stream)
for value in state.get("leases", {}).values():
    address = value if isinstance(value, str) else value.get("address")
    if address is None:
        raise SystemExit(1)
    parsed = ipaddress.IPv4Address(address)
    if not gateway < parsed < network.broadcast_address:
        raise SystemExit(1)
PY
then
  if ! $reset_leases; then
    die "existing leases are outside $pool; rerun with --reset-leases to archive them"
  fi
fi

downloads_stage=
deployment_complete=false
had_active_service=false
had_active_timer=false
services_paused=false
deployment_started=false
leases_archive=
pre_upgrade_backup=
service_enabled=$(systemctl is-enabled porta.service 2>/dev/null || true)
timer_enabled=$(systemctl is-enabled porta-cert-sync.timer 2>/dev/null || true)
backup_timer_enabled=$(systemctl is-enabled porta-backup.timer 2>/dev/null || true)
[[ $service_enabled != masked* && $timer_enabled != masked* ]] ||
  die "unmask Porta services before deploying"
if systemctl is-active --quiet porta.service; then
  had_active_service=true
fi
if systemctl is-active --quiet porta-cert-sync.timer; then
  had_active_timer=true
fi
available_cc=$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || true)
if [[ -n $available_cc && " $available_cc " != *" bbr "* ]] && command -v modprobe >/dev/null 2>&1; then
  modprobe tcp_bbr >/dev/null 2>&1 || true
  available_cc=$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || true)
fi
enable_bbr=false
if [[ " $available_cc " == *" bbr "* ]] &&
   sysctl -n net.core.default_qdisc >/dev/null 2>&1 &&
   sysctl -n net.ipv4.tcp_congestion_control >/dev/null 2>&1; then
  enable_bbr=true
fi
enable_tcp_tuning=false
if sysctl -n net.ipv4.tcp_mtu_probing >/dev/null 2>&1 &&
   sysctl -n net.ipv4.tcp_slow_start_after_idle >/dev/null 2>&1; then
  enable_tcp_tuning=true
fi
sysctl_keys=(net.core.rmem_max net.core.wmem_max net.ipv4.ip_forward)
if $enable_bbr; then
  sysctl_keys+=(net.core.default_qdisc net.ipv4.tcp_congestion_control)
fi
if $enable_tcp_tuning; then
  sysctl_keys+=(net.ipv4.tcp_mtu_probing net.ipv4.tcp_slow_start_after_idle)
fi
sysctl_values=()
for key in "${sysctl_keys[@]}"; do
  sysctl_values+=("$(sysctl -n "$key")")
done
backup_file() {
  local source=$1
  local name=$2
  if [[ -f $source ]]; then
    cp -a "$source" "$rollback_directory/$name"
  fi
}
backup_directory() {
  local source=$1
  local name=$2
  if [[ -d $source ]]; then
    cp -a "$source" "$rollback_directory/$name"
  fi
}
restore_file() {
  local name=$1
  local destination=$2
  if [[ -f $rollback_directory/$name ]]; then
    cp -a "$rollback_directory/$name" "$destination"
  else
    rm -f "$destination"
  fi
}
restore_directory() {
  local name=$1
  local destination=$2
  rm -rf "$destination" || return
  if [[ -d $rollback_directory/$name ]]; then
    cp -a "$rollback_directory/$name" "$destination"
  fi
}
restore_enablement() {
  local unit=$1
  local state=$2
  case "$state" in
    enabled) systemctl enable "$unit" >/dev/null ;;
    enabled-runtime) systemctl enable --runtime "$unit" >/dev/null ;;
  esac
}
rollback_run() {
  if ! "$@"; then
    echo "deploy: rollback step failed: $*" >&2
    rollback_failed=true
  fi
}
rollback() {
  local status=$?
  local rollback_failed=false
  set +e
  if [[ $status -ne 0 && $deployment_complete == false ]]; then
    if $deployment_started; then
      rollback_run systemctl stop porta.service
      systemctl stop porta-cert-sync.timer porta-cert-sync.service >/dev/null 2>&1
      systemctl disable porta.service porta-cert-sync.timer >/dev/null 2>&1
      systemctl disable --now porta-backup.timer >/dev/null 2>&1
      rollback_run restore_file porta-server /usr/local/bin/porta-server
      rollback_run restore_file server-up.sh /usr/local/libexec/porta/server-up.sh
      rollback_run restore_file server-down.sh /usr/local/libexec/porta/server-down.sh
      rollback_run restore_file sync-cert.sh /usr/local/libexec/porta/sync-cert.sh
      rollback_run restore_file 99-porta-quic.conf /etc/sysctl.d/99-porta-quic.conf
      rollback_run restore_file 99-porta-bbr.conf /etc/sysctl.d/99-porta-bbr.conf
      rollback_run restore_file 99-porta-tcp.conf /etc/sysctl.d/99-porta-tcp.conf
      rollback_run restore_file porta-tmpfiles.conf /etc/tmpfiles.d/porta.conf
      rollback_run restore_directory configuration /etc/porta
      rollback_run restore_directory downloads /var/lib/porta/downloads
      if ! $in_place; then
        for state in leases clients usage federation-usage; do
          rollback_run restore_file "$state.json" "/var/lib/porta/$state.json"
        done
        rollback_run restore_file replica.id /var/lib/porta/replica.id
      fi
      if [[ -n $leases_archive ]]; then
        rollback_run rm -f "$leases_archive"
      fi
      # Pre-upgrade backup was created with --no-prune, so removing it on
      # rollback leaves all older retained backups intact.
      if [[ -n $pre_upgrade_backup ]]; then
        rollback_run rm -f "$pre_upgrade_backup"
      fi
      rollback_run restore_file porta-backup /usr/local/sbin/porta-backup
      rollback_run restore_file porta-tpm-cas /usr/local/sbin/porta-tpm-cas
      for unit in porta.service porta-cert-sync.service porta-cert-sync.timer \
        porta-backup.service porta-backup.timer; do
        rollback_run restore_file "$unit" "/etc/systemd/system/$unit"
      done
      rollback_run systemctl daemon-reload
      rollback_run restore_enablement porta.service "$service_enabled"
      rollback_run restore_enablement porta-cert-sync.timer "$timer_enabled"
      rollback_run restore_enablement porta-backup.timer "$backup_timer_enabled"
      for index in "${!sysctl_keys[@]}"; do
        rollback_run sysctl -w "${sysctl_keys[$index]}=${sysctl_values[$index]}"
      done
    fi
    if $services_paused; then
      if $had_active_service; then
        rollback_run systemctl restart porta.service
      fi
      if $had_active_timer; then
        rollback_run systemctl start porta-cert-sync.timer
      fi
    fi
    if $rollback_failed; then
      echo "deploy: rollback incomplete; recovery files retained in $rollback_directory" >&2
    else
      echo "deploy: restored the previous Porta installation after deployment failure" >&2
    fi
  fi
  if [[ -n $release_download_directory ]]; then
    cleanup_release_download
  fi
  if [[ -n $downloads_stage ]]; then
    rm -rf "$downloads_stage"
  fi
  if ! $rollback_failed; then
    rm -rf "$rollback_directory"
  fi
  exit "$status"
}
rollback_directory=$(mktemp -d)
trap rollback EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# TPM vendor CAs, fetched before anything changes; the set is replaced in
# one step and needs no rollback.
tpm_arguments=
if $verify_tpm; then
  install -d -m 0755 /var/lib/porta
  scripts/porta-tpm-cas.sh /var/lib/porta/tpm-ca || die "could not install the TPM vendor CAs"
  tpm_arguments=" --tpm-ca-dir /var/lib/porta/tpm-ca"
fi

# Report how this run differs from the saved configuration before any
# service is stopped.
declare -A effective_options=()
for name in "${saved_option_names[@]}"; do
  effective_options[$name]=${!name}
done
effective_options[external_interface]=$configured_external_interface
if [[ -n $upstream_ca ]]; then
  effective_options[upstream_ca]=/etc/porta/upstream-ca.pem
fi
if [[ -n $dns_blocklist ]]; then
  effective_options[dns_blocklist]=/etc/porta/dns-blocklist.txt
fi
if [[ -n $manifest_signing_key ]]; then
  effective_options[manifest_signing_key]=/etc/porta/manifest-signing.key
fi
if [[ -n $manifest_extra_signing_key ]]; then
  effective_options[manifest_extra_signing_key]=/etc/porta/manifest-extra-signing.key
fi
options_changed=true
if [[ ${#saved_options[@]} -gt 0 ]]; then
  options_changed=false
  for name in "${saved_option_names[@]}"; do
    previous=${saved_options[$name]-}
    current=${effective_options[$name]}
    if [[ $previous != "$current" ]]; then
      echo "deploy: changing $name: ${previous:-(unset)} -> ${current:-(unset)}"
      options_changed=true
    fi
  done
fi
# An upgrade that changes neither options nor network helpers restarts the
# running gateway in place (systemctl reload): it keeps its sockets and
# interfaces, and clients resume within about a second.
in_place=false
if $had_active_service && ! $options_changed && ! $reset_leases && ! $disable_federation &&
   grep -q '^ExecReload=' /etc/systemd/system/porta.service 2>/dev/null; then
  in_place=true
  for helper in server-up.sh server-down.sh; do
    cmp -s "scripts/$helper" "/usr/local/libexec/porta/$helper" || in_place=false
  done
fi
previous_unit=$(cat /etc/systemd/system/porta.service 2>/dev/null || true)
previous_env_sorted=$(LC_ALL=C sort /etc/porta/porta.env 2>/dev/null || true)

services_paused=true
# Quiesce writers and run the old unit's cleanup with its original helpers.
systemctl stop porta-cert-sync.timer porta-cert-sync.service >/dev/null 2>&1 || {
  if $had_active_timer || systemctl is-active --quiet porta-cert-sync.service; then
    die "could not stop certificate synchronization"
  fi
}
if $had_active_service && ! $in_place; then
  systemctl stop porta.service
fi
# A complete backup to restore when rolling back to an older release later
# (docs/operations.md); defer pruning until the upgrade succeeds so repeated
# failed upgrades never erode older backups.
if [[ -f /var/lib/porta/clients.json ]]; then
  pre_upgrade_backup=$(PORTA_CONFIG_DIR=/etc/porta PORTA_STATE_DIR=/var/lib/porta \
    PORTA_BACKUP_DIR=/var/backups/porta bash scripts/porta-backup.sh create --no-prune --keep 14) ||
    die "could not back up the gateway before upgrading it"
  echo "deploy: backed up the current gateway to $pre_upgrade_backup"
fi
backup_file /usr/local/bin/porta-server porta-server
backup_file /usr/local/sbin/porta-backup porta-backup
backup_file /usr/local/sbin/porta-tpm-cas porta-tpm-cas
backup_file /usr/local/libexec/porta/server-up.sh server-up.sh
backup_file /usr/local/libexec/porta/server-down.sh server-down.sh
backup_file /usr/local/libexec/porta/sync-cert.sh sync-cert.sh
backup_file /etc/sysctl.d/99-porta-quic.conf 99-porta-quic.conf
backup_file /etc/sysctl.d/99-porta-bbr.conf 99-porta-bbr.conf
backup_file /etc/sysctl.d/99-porta-tcp.conf 99-porta-tcp.conf
backup_file /etc/tmpfiles.d/porta.conf porta-tmpfiles.conf
backup_directory /etc/porta configuration
backup_directory /var/lib/porta/downloads downloads
for state in leases clients usage federation-usage; do
  backup_file "/var/lib/porta/$state.json" "$state.json"
done
backup_file /var/lib/porta/replica.id replica.id
for unit in porta.service porta-cert-sync.service porta-cert-sync.timer \
  porta-backup.service porta-backup.timer; do
  backup_file "/etc/systemd/system/$unit" "$unit"
done
deployment_started=true
install -d -m 0755 /usr/local/libexec/porta /etc/porta /etc/porta/landing /var/lib/porta/downloads
# The daemon runs as this unprivileged user with only its ambient network
# capabilities. The "!"-prefixed network helpers run as root within the same
# sandbox and keep their state in the root-only /run/porta.
service_user=porta
if ! getent passwd "$service_user" >/dev/null; then
  useradd --system --user-group --home-dir /var/lib/porta --no-create-home \
    --shell /usr/sbin/nologin "$service_user"
fi
install -m 0755 "$server_binary" /usr/local/bin/porta-server
install -m 0755 scripts/server-up.sh scripts/server-down.sh scripts/sync-cert.sh \
  /usr/local/libexec/porta/
install -d -m 0755 /usr/local/sbin
install -m 0755 scripts/porta-backup.sh /usr/local/sbin/porta-backup
install -m 0755 scripts/porta-tpm-cas.sh /usr/local/sbin/porta-tpm-cas
install -d -m 0700 /var/backups/porta
install -m 0644 deploy/porta-backup.service deploy/porta-backup.timer /etc/systemd/system/
install -m 0644 deploy/99-porta-quic.conf /etc/sysctl.d/99-porta-quic.conf
if $enable_bbr; then
  install -m 0644 deploy/99-porta-bbr.conf /etc/sysctl.d/99-porta-bbr.conf
else
  rm -f /etc/sysctl.d/99-porta-bbr.conf
fi
if $enable_tcp_tuning; then
  cat >/etc/sysctl.d/99-porta-tcp.conf <<'EOF'
# Enable RFC 4821 blackhole PMTU probing and keep TCP congestion windows warm
# across short idle intervals on HTTP/2 and WebSocket tunnels.
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_slow_start_after_idle = 0
EOF
  chmod 0644 /etc/sysctl.d/99-porta-tcp.conf
else
  rm -f /etc/sysctl.d/99-porta-tcp.conf
fi
install -m 0644 deploy/porta-tmpfiles.conf /etc/tmpfiles.d/porta.conf
systemd-tmpfiles --create /etc/tmpfiles.d/porta.conf
if ! $build_local; then
  downloads_stage=$(mktemp -d "${TMPDIR:-/tmp}/porta-downloads-stage.XXXXXX")
  chmod 0700 "$downloads_stage"
  for artifact in "${client_release_assets[@]}" \
    SHA256SUMS SHA256SUMS.sig release-signing-cert.der; do
    install -m 0644 "$release_download_directory/$artifact" \
      "$downloads_stage/$artifact"
  done
  printf '%s\n' "$client_version" >"$downloads_stage/CLIENT_VERSION"
  chmod 0644 "$downloads_stage/CLIENT_VERSION"
  cleanup_release_download
  release_download_directory=
fi

environment_file=/etc/porta/porta.env
umask 077
if [[ ! -f $environment_file ]]; then
  {
    printf 'PORTA_TOKEN=%s\n' "$(openssl rand -hex 32)"
    printf 'PORTA_ADMIN_TOKEN=%s\n' "$(openssl rand -hex 32)"
    printf 'PORTA_METRICS_TOKEN=%s\n' "$(openssl rand -hex 32)"
  } >"$environment_file"
fi
if ! grep -q '^PORTA_TOKEN=' "$environment_file"; then
  printf 'PORTA_TOKEN=%s\n' "$(openssl rand -hex 32)" >>"$environment_file"
fi
if ! grep -q '^PORTA_ADMIN_TOKEN=' "$environment_file"; then
  printf 'PORTA_ADMIN_TOKEN=%s\n' "$(openssl rand -hex 32)" >>"$environment_file"
fi
if $has_upstream; then
  grep -v '^PORTA_UPSTREAM_TOKEN=' "$environment_file" >"$environment_file.new" || true
  write_env_var PORTA_UPSTREAM_TOKEN "$upstream_token" >>"$environment_file.new"
  chmod 0600 "$environment_file.new"
  mv "$environment_file.new" "$environment_file"
  unset upstream_token
fi
oidc_client_secret=${PORTA_OIDC_CLIENT_SECRET:-}
if [[ -z $oidc_client_secret && -n $oidc_arguments ]]; then
  oidc_client_secret=$(read_env_var PORTA_OIDC_CLIENT_SECRET "$environment_file")
fi
grep -v '^PORTA_EXIT_TOKEN_\|^PORTA_OIDC_CLIENT_SECRET=\|^PORTA_FEDERATION_TOKEN=\|^PORTA_MANIFEST_SECRET=\|^PORTA_UPSTREAM_MANIFEST_SECRET=' "$environment_file" >"$environment_file.new" || true
if [[ -n $federation_token ]]; then
  write_env_var PORTA_FEDERATION_TOKEN "$federation_token" >>"$environment_file.new"
fi
unset federation_token
if [[ -n $manifest_signing_key && -n $manifest_secret ]]; then
  write_env_var PORTA_MANIFEST_SECRET "$manifest_secret" >>"$environment_file.new"
fi
unset manifest_secret
if [[ -n $upstream_manifest && -n $upstream_manifest_secret ]]; then
  write_env_var PORTA_UPSTREAM_MANIFEST_SECRET "$upstream_manifest_secret" >>"$environment_file.new"
fi
unset upstream_manifest_secret
if [[ -n $oidc_arguments && -n $oidc_client_secret ]]; then
  write_env_var PORTA_OIDC_CLIENT_SECRET "$oidc_client_secret" >>"$environment_file.new"
fi
unset oidc_client_secret
for exit_token in "${exit_tokens[@]}"; do
  printf '%s\n' "$exit_token" >>"$environment_file.new"
done
chmod 0600 "$environment_file.new"
mv "$environment_file.new" "$environment_file"
unset exit_tokens
if [[ $has_upstream == true || ${#exit_names[@]} -gt 0 || -n $federation_primary ]]; then
  if [[ -n $upstream_ca ]]; then
    if [[ $(realpath "$upstream_ca") != "$(realpath -m /etc/porta/upstream-ca.pem)" ]]; then
      install -m 0644 "$upstream_ca" /etc/porta/upstream-ca.pem
    fi
    upstream_ca=/etc/porta/upstream-ca.pem
  else
    rm -f /etc/porta/upstream-ca.pem
  fi
fi
if [[ -n $dns_blocklist ]]; then
  if [[ $(realpath "$dns_blocklist") != "$(realpath -m /etc/porta/dns-blocklist.txt)" ]]; then
    install -m 0644 "$dns_blocklist" /etc/porta/dns-blocklist.txt
  fi
else
  rm -f /etc/porta/dns-blocklist.txt
fi
if [[ -n $manifest_signing_key ]]; then
  if $generated_manifest_key && [[ ! -s /etc/porta/manifest-signing.key ]]; then
    (umask 077 && openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
      -out /etc/porta/manifest-signing.key >/dev/null 2>&1) ||
      die "could not generate /etc/porta/manifest-signing.key with openssl"
  elif [[ $(realpath "$manifest_signing_key") != "$(realpath -m /etc/porta/manifest-signing.key)" ]]; then
    install -m 0640 "$manifest_signing_key" /etc/porta/manifest-signing.key
  fi
  chmod 0640 /etc/porta/manifest-signing.key
  chgrp "$service_user" /etc/porta/manifest-signing.key
else
  rm -f /etc/porta/manifest-signing.key
fi
if [[ -n $manifest_extra_signing_key ]]; then
  if [[ $(realpath "$manifest_extra_signing_key") != "$(realpath -m /etc/porta/manifest-extra-signing.key)" ]]; then
    install -m 0640 "$manifest_extra_signing_key" /etc/porta/manifest-extra-signing.key
  else
    chmod 0640 /etc/porta/manifest-extra-signing.key
  fi
  chgrp "$service_user" /etc/porta/manifest-extra-signing.key
else
  rm -f /etc/porta/manifest-extra-signing.key
fi
chmod 0600 "$environment_file"
chown root:root "$environment_file"
{
  echo "# Written by deploy.sh; later runs reuse these options. Edit with care."
  for name in "${saved_option_names[@]}"; do
    printf '%s=%s\n' "$name" "${effective_options[$name]}"
  done
} >"$deploy_config.new"
chmod 0600 "$deploy_config.new"
mv "$deploy_config.new" "$deploy_config"

if [[ -n $downloads_stage ]]; then
  local_downloads_stage=$(mktemp -d /var/lib/porta/downloads.new.XXXXXX)
  cp -a "$downloads_stage/." "$local_downloads_stage/"
  chmod 0755 "$local_downloads_stage"
  rm -rf "$downloads_stage"
  downloads_stage=
  rm -rf /var/lib/porta/downloads
  mv "$local_downloads_stage" /var/lib/porta/downloads
fi
if $reset_leases && [[ -s $lease_state ]]; then
  leases_archive=$(mktemp "$lease_state.$(date -u +%Y%m%dT%H%M%SZ).XXXXXX.bak")
  mv "$lease_state" "$leases_archive"
fi
# State written by earlier root-run releases or restored by this script must
# stay writable by the service user; landing templates must stay readable.
chown -R "$service_user:$service_user" /var/lib/porta
chgrp -R "$service_user" /etc/porta/landing
chmod -R g+rX /etc/porta/landing
read_write_paths="/run/porta"
if [[ -n $manifest_export_path ]]; then
  manifest_export_dir=$(dirname "$manifest_export_path")
  if [[ ! -d $manifest_export_dir ]]; then
    install -d -m 0755 "$manifest_export_dir"
    chown "$service_user:$service_user" "$manifest_export_dir"
  elif [[ $manifest_export_dir == /var/lib/porta/* ]]; then
    chown "$service_user:$service_user" "$manifest_export_dir"
  elif (( EUID == 0 )) && command -v runuser >/dev/null 2>&1 && id "$service_user" >/dev/null 2>&1; then
    runuser -u "$service_user" -- test -w "$manifest_export_dir" ||
      die "--manifest-export-path directory $manifest_export_dir is not writable by user '$service_user'"
  fi
  if [[ $manifest_export_dir != /var/lib/porta && $manifest_export_dir != /var/lib/porta/* &&
        $manifest_export_dir != /run/porta && $manifest_export_dir != /run/porta/* ]]; then
    read_write_paths+=" $manifest_export_dir"
  fi
fi

if [[ $tls_mode == static ]]; then
  unit_after="After=network-online.target porta-cert-sync.service docker.service"
  unit_wants="Wants=network-online.target porta-cert-sync.service"
  tls_arguments="--tls-cert /etc/porta/tls/server.crt --tls-key /etc/porta/tls/server.key"
  if $allow_any_sni; then
    tls_arguments+=" --allow-any-sni"
  fi
  for sni_entry in "${tls_sni_list[@]}"; do
    tls_arguments+=" --tls-sni $sni_entry"
  done
  tls_preflight="ExecStartPre=/bin/sh -c 'test -s /etc/porta/tls/server.crt && test -r /etc/porta/tls/server.key'"
  capabilities=CAP_NET_ADMIN
else
  unit_after="After=network-online.target docker.service"
  unit_wants="Wants=network-online.target"
  tls_arguments="--acme-domain $domain --acme-cache /var/lib/porta/acme --acme-http-listen :80"
  if [[ -n $acme_email ]]; then
    tls_arguments+=" --acme-email $acme_email"
  fi
  tls_preflight=
  capabilities="CAP_NET_ADMIN CAP_NET_BIND_SERVICE"
fi
if { (( port < 1024 || admin_port < 1024 )) || $dns_resolver; } && [[ $capabilities != *CAP_NET_BIND_SERVICE* ]]; then
  capabilities+=" CAP_NET_BIND_SERVICE"
fi
forward_proxy_argument=
if ! $forward_proxy; then
  forward_proxy_argument="--disable-forward-proxy"
fi
trust_proxy_argument=
if $trust_proxy_headers; then
  trust_proxy_argument="--trust-proxy-headers"
fi
for proxy_entry in "${trusted_proxy_list[@]}"; do
  trust_proxy_argument+="${trust_proxy_argument:+ }--trusted-proxy $proxy_entry"
done
auto_mtu_argument="--auto-mtu=$auto_mtu"
upstream_arguments=
network_up_options=
if $has_upstream; then
  if [[ -n $upstream ]]; then
    upstream_arguments="--upstream $upstream"
  fi
  for um_source in "${upstream_manifest_list[@]}"; do
    upstream_arguments+="${upstream_arguments:+ }--upstream-manifest $um_source"
  done
  if [[ -n $upstream_manifest_key ]]; then
    upstream_arguments+=" --upstream-manifest-key $upstream_manifest_key"
  fi
  upstream_arguments+=" --upstream-interface $upstream_interface"
  if [[ -n $upstream_dial ]]; then
    upstream_arguments+=" --upstream-dial $upstream_dial"
  fi
  if [[ -n $upstream_tls_sni ]]; then
    upstream_arguments+=" --upstream-tls-sni $upstream_tls_sni"
  fi
  if [[ -n $upstream_ws_path ]]; then
    upstream_arguments+=" --upstream-ws-path $upstream_ws_path"
  fi
  for backup_spec in "${upstream_backup_list[@]}"; do
    upstream_arguments+=" --upstream-backup $backup_spec"
  done
  network_up_options=" --upstream-interface $upstream_interface"
fi
if [[ $has_upstream == true || ${#exit_names[@]} -gt 0 ]]; then
  # Every next hop enrolls this gateway with the same device key.
  upstream_arguments+="${upstream_arguments:+ }--upstream-identity /var/lib/porta/upstream-identity.json"
  if [[ -n $upstream_transport ]]; then
    upstream_arguments+=" --upstream-transport $upstream_transport"
  fi
  if [[ -n $upstream_thumbprint ]]; then
    upstream_arguments+=" --upstream-thumbprint $upstream_thumbprint"
  fi
  for doh_entry in "${upstream_doh_list[@]}"; do
    upstream_arguments+=" --upstream-doh $doh_entry"
  done
  if [[ -n $upstream_ca ]]; then
    upstream_arguments+=" --upstream-ca /etc/porta/upstream-ca.pem"
  fi
fi
for index in "${!exit_names[@]}"; do
  upstream_arguments+=" --exit ${exit_names[$index]}=${exit_urls[$index]}"
  network_up_options+=" --exit-interface porta-up$((index + 1))"
done
if $local_exit; then
  upstream_arguments+=" --local-exit"
  network_up_options+=" --local-exit"
fi
client_to_client_argument=
if $client_to_client; then
  client_to_client_argument=" --client-to-client"
fi
if $peer_to_peer; then
  client_to_client_argument+=" --peer-to-peer"
fi
if [[ -n $min_client_version ]]; then
  client_to_client_argument+=" --min-client-version $min_client_version"
fi
if $client_host_access; then
  network_up_options+=" --client-host-access"
fi
if $allow_smtp; then
  network_up_options+=" --allow-smtp"
fi
if [[ -n $ipv6_pool ]]; then
  network_up_options+=" --ipv6 $ipv6_gateway_cidr $ipv6_pool"
  if $ipv6_routed; then
    network_up_options+=" --ipv6-routed"
  fi
fi

if systemctl cat docker.service >/dev/null 2>&1; then
  unit_wants+=" docker.service"
fi

systemd_distribution_arguments=${distribution_arguments//%/%%}
cat >/etc/systemd/system/porta.service <<EOF
[Unit]
Description=Porta VPN gateway
$unit_after
$unit_wants

[Service]
Type=simple
User=$service_user
Group=$service_user
EnvironmentFile=/etc/porta/porta.env
$tls_preflight
ExecStart=/usr/local/bin/porta-server --listen :$port --admin-listen 127.0.0.1:$admin_port $tls_arguments $forward_proxy_argument $trust_proxy_argument $auto_mtu_argument $upstream_arguments --landing-template-dir /etc/porta/landing --client-downloads /var/lib/porta/downloads --client-registry /var/lib/porta/clients.json --interface $tun_interface --egress-interface $external_interface --pool $pool --lease-state /var/lib/porta/leases.json --dns $dns$route_arguments$resolver_arguments$client_to_client_argument$oidc_arguments$federation_arguments$ipv6_arguments$tpm_arguments$systemd_distribution_arguments --mtu $mtu --json-logs
ExecStartPost=!/bin/bash -c 'for i in \$(seq 1 50); do /usr/sbin/ip link show dev $tun_interface >/dev/null 2>&1 && exec /usr/local/libexec/porta/server-up.sh $tun_interface $gateway_cidr $pool $external_interface $port$network_up_options; sleep 0.1; done; exit 1'
ExecStopPost=!/usr/local/libexec/porta/server-down.sh $tun_interface $external_interface
# Restarts in place for upgrades, keeping sockets, interfaces and leases.
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=2
TimeoutStopSec=15
LimitNOFILE=65536
UMask=0077
StateDirectory=porta
ReadWritePaths=$read_write_paths
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ProtectControlGroups=true
ProtectKernelLogs=true
ProtectKernelModules=true
ProtectClock=true
ProtectHostname=true
RestrictSUIDSGID=true
LockPersonality=true
RestrictRealtime=true
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
CapabilityBoundingSet=$capabilities
AmbientCapabilities=$capabilities
DevicePolicy=closed
DeviceAllow=/dev/net/tun rw

[Install]
WantedBy=multi-user.target
EOF

if [[ $tls_mode == static ]]; then
  cat >/etc/systemd/system/porta-cert-sync.service <<EOF
[Unit]
Description=Synchronize the Porta TLS certificate

[Service]
Type=oneshot
ExecStart=/usr/local/libexec/porta/sync-cert.sh $certificate $private_key /etc/porta/tls $service_user
UMask=0077
NoNewPrivileges=true
PrivateTmp=true
EOF

  install -m 0644 deploy/porta-cert-sync.timer /etc/systemd/system/porta-cert-sync.timer
else
  systemctl disable --now porta-cert-sync.timer >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/porta-cert-sync.service /etc/systemd/system/porta-cert-sync.timer
fi
sysctl -p /etc/sysctl.d/99-porta-quic.conf >/dev/null
if $enable_bbr; then
  sysctl -p /etc/sysctl.d/99-porta-bbr.conf >/dev/null
fi
if $enable_tcp_tuning; then
  sysctl -p /etc/sysctl.d/99-porta-tcp.conf >/dev/null
fi
systemctl daemon-reload
systemctl enable porta.service >/dev/null
systemctl enable --now porta-backup.timer >/dev/null
if [[ $tls_mode == static ]]; then
  systemctl enable porta-cert-sync.timer >/dev/null
  systemctl start porta-cert-sync.service
fi
current_env_sorted=$(LC_ALL=C sort /etc/porta/porta.env 2>/dev/null || true)
if $in_place && [[ $(cat /etc/systemd/system/porta.service) == "$previous_unit" ]] &&
   [[ $current_env_sorted == "$previous_env_sorted" ]]; then
  echo "deploy: restarting the running gateway in place"
  systemctl reload porta.service
  for _ in $(seq 1 15); do
    reload_pid=$(systemctl show --property=MainPID --value porta.service 2>/dev/null || true)
    if [[ -z $reload_pid || $reload_pid == "0" || ! -e /proc/$reload_pid/exe ]]; then
      break
    fi
    if [[ $(readlink "/proc/$reload_pid/exe" 2>/dev/null || true) != *" (deleted)" ]]; then
      break
    fi
    sleep 1
  done
else
  systemctl restart porta.service
fi
if [[ $tls_mode == static ]]; then
  systemctl start porta-cert-sync.timer
fi

for _ in $(seq 1 30); do
  if curl --silent --show-error --fail --noproxy '*' --connect-timeout 5 --max-time 10 "http://127.0.0.1:$admin_port/readyz" >/dev/null; then
    break
  fi
  sleep 1
done
if ! curl --silent --show-error --fail --noproxy '*' --connect-timeout 5 --max-time 10 "http://127.0.0.1:$admin_port/readyz" >/dev/null; then
  readiness_report=$(curl --silent --noproxy '*' --connect-timeout 5 --max-time 10 \
    "http://127.0.0.1:$admin_port/readyz" 2>/dev/null || true)
  if [[ -n $readiness_report ]]; then
    echo "deploy: readiness report: $readiness_report" >&2
  fi
  if $has_upstream; then
    echo "deploy: a relay is ready only after ${upstream:-$upstream_manifest} accepts its token and device" >&2
  fi
  die "gateway started but did not become ready; see: sudo journalctl -u porta -n 50"
fi
landing_tls_arguments=()
landing_probe_attempts=1
if [[ $tls_mode == static ]]; then
  landing_tls_arguments+=(--cacert /etc/porta/tls/server.crt)
else
  # Fresh ACME deployments can take several seconds to complete TLS-ALPN-01 /
  # HTTP-01 issuance after /readyz reports ready; retry before rolling back.
  landing_probe_attempts=30
fi
landing_probe=
for attempt in $(seq 1 "$landing_probe_attempts"); do
  if $disable_public_portal || [[ -n $camouflage_upstream ]]; then
    if landing_probe=$(curl --silent --show-error --noproxy '*' --head --output /dev/null \
      --write-out '%{http_code}|%{content_type}' --connect-timeout 5 --max-time 30 \
      "${landing_tls_arguments[@]}" \
      --resolve "$domain:$port:127.0.0.1" "https://$domain:$port/"); then
      break
    fi
  else
    if landing_probe=$(curl --silent --show-error --fail --noproxy '*' --head --output /dev/null \
      --write-out '%{http_code}|%{content_type}' --connect-timeout 5 --max-time 30 \
      "${landing_tls_arguments[@]}" \
      --resolve "$domain:$port:127.0.0.1" "https://$domain:$port/"); then
      break
    fi
  fi
  landing_probe=
  if (( attempt < landing_probe_attempts )); then
    sleep 2
  fi
done
[[ -n $landing_probe ]] ||
  die "gateway admin endpoint is ready but public TLS is unavailable"
landing_status=${landing_probe%%|*}
if $disable_public_portal || [[ -n $camouflage_upstream ]]; then
  if $disable_public_portal && [[ -z $camouflage_upstream ]]; then
    [[ $landing_status == 404 || $landing_status == 200 ]] ||
      die "public endpoint returned unexpected HTTP $landing_status with --disable-public-portal"
  else
    [[ $landing_status =~ ^[234][0-9][0-9]$ ]] ||
      die "public camouflage endpoint returned unexpected HTTP $landing_status"
  fi
else
  landing_content_type=${landing_probe#*|}
  [[ $landing_status == 200 ]] ||
    die "public endpoint returned HTTP $landing_status instead of the landing page"
  [[ $landing_content_type == text/html* ]] ||
    die "public endpoint did not return an HTML landing page"
fi
systemctl is-active --quiet porta.service ||
  die "gateway exited after its readiness check"
ss -H -ltnp "sport = :$port" | grep -q '"porta-server"' ||
  die "gateway is not listening on public TCP port $port"
ss -H -lunp "sport = :$port" | grep -q '"porta-server"' ||
  die "gateway is not listening on public UDP port $port"
deployment_complete=true
if [[ -n $pre_upgrade_backup ]]; then
  PORTA_BACKUP_DIR=/var/backups/porta bash scripts/porta-backup.sh prune --keep 14 || true
fi

if [[ -n $download_base_url ]]; then
  client_download_summary="Client downloads: redirected after portal sign-in to $download_base_url"
elif [[ -f /var/lib/porta/downloads/porta-android-arm64-v8a.apk ]]; then
  public_origin=https://$domain
  if (( port != 443 )); then
    public_origin+=:$port
  fi
  desktop_download_line=
  if [[ -f /var/lib/porta/downloads/porta-desktop-linux-amd64.tar.gz ]]; then
    desktop_download_line="  Linux app:   $public_origin/download/porta-desktop-linux-amd64.tar.gz"$'\n'
  fi
  client_download_summary="Client downloads after portal sign-in:
  Linux AMD64: $public_origin/download/porta-client-linux-amd64
${desktop_download_line}  Linux ARM64: $public_origin/download/porta-client-linux-arm64
  Windows:     $public_origin/download/porta-client-windows-amd64.zip
  Android:     $public_origin/download/porta-android-arm64-v8a.apk
  Checksums:   $public_origin/download/SHA256SUMS"
else
  client_download_summary="Client downloads: unavailable until a release deployment publishes artifacts"
fi

selectable_exits=
if $local_exit || [[ $has_upstream == false && ${#exit_names[@]} -gt 0 ]]; then
  selectable_exits=local
fi
for exit_name in "${exit_names[@]}"; do
  selectable_exits+="${selectable_exits:+, }$exit_name"
done

cat <<EOF
Porta is ready.

Direct endpoint: https://$domain:$port
Transports:      HTTP/2 over TCP $port and HTTP/3 MASQUE over UDP $port
Forward proxy:   $([[ $forward_proxy == true ]] && echo "enabled (HTTPS CONNECT on port 443 only)" || echo "disabled")
TLS mode:        $tls_mode
Server source:   $([[ $build_local == true ]] && echo "local checkout" || echo "GitHub release $release")
Exit traffic:    $(if [[ -n $upstream ]]; then echo "relayed through $upstream${upstream_manifest:+ (manifest: $upstream_manifest)} via $upstream_interface"; elif [[ -n $upstream_manifest ]]; then echo "relayed through manifest $upstream_manifest via $upstream_interface"; else echo "this host via $external_interface"; fi)
Selectable exits: ${selectable_exits:-none}
Client-to-client: $([[ $client_to_client == true ]] && echo "allowed within $pool" || echo "blocked")
Backups:         daily to /var/backups/porta (porta-backup.timer); restore with sudo porta-backup restore
Direct paths:    $([[ $peer_to_peer == true ]] && echo "offered to HTTP/3 split-tunnel clients" || echo "off (client traffic goes through this gateway)")
Client versions: $([[ -n $min_client_version ]] && echo "$min_client_version or newer" || echo "any")
Client IPv6:     $([[ -n $ipv6_pool ]] && echo "$ipv6_pool, $([[ $ipv6_routed == true ]] && echo "routed" || echo "masqueraded") through $external_interface" || echo "off (clients keep IPv6 off the tunnel)")
Host services:   $([[ $client_host_access == true ]] && echo "reachable from clients" || echo "ping and DNS only from clients")
Client DNS:      $([[ $dns_resolver == true ]] && echo "built-in resolver on ${gateway_cidr%/*} with names under porta.internal" || echo "$dns")
Client routing:  $([[ -n $routes ]] && echo "split tunnel: ${routes//,/, }${dns_domains:+ (DNS for ${dns_domains//,/, })}" || echo "full tunnel")
Outbound SMTP:   $([[ $allow_smtp == true ]] && echo "allowed from clients" || echo "blocked on TCP 25, 465, 587")
Tunnel cap:      ${max_tunnels:-unlimited}
Monthly cap:     ${max_monthly_bytes:-unlimited}
Manifest feed:   $([[ -n $manifest_signing_key ]] && echo "https://$domain$([[ $port == 443 ]] || printf ':%s' "$port")/v1/manifest" || echo "disabled")
Accounts:        $([[ -n $federation_primary ]] && echo "mirrored from $federation_primary ($([[ $federation_proxy_enrollment == true ]] && echo "proxying enrollment" || echo "read-only here"))" || echo "managed here")
Admin endpoint:  http://127.0.0.1:$admin_port
Admin sign-in:   https://$domain$([[ $port == 443 ]] || printf ':%s' "$port")/admin/sign-in$([[ -n $oidc_arguments ]] && echo " (single sign-on through $oidc_issuer)")
TPM device keys: $([[ $verify_tpm == true ]] && echo "verified against Microsoft's TPM vendor CAs in /var/lib/porta/tpm-ca" || echo "not verified (--verify-tpm)")
User sign-in:    $([[ -n $sso_user_domains ]] && echo "single sign-on for ${sso_user_domains//,/, } (up to $sso_max_devices devices each)" || echo "access tokens from an administrator")
Browser portal:  https://$domain:$port
Admin token:     sudo sed -n 's/^PORTA_ADMIN_TOKEN=//p' /etc/porta/porta.env
Initial client:  sudo sed -n 's/^PORTA_TOKEN=//p' /etc/porta/porta.env
$client_download_summary
Ensure both TCP and UDP $port are allowed by the host and cloud firewalls.
EOF
