# Porta architecture

**English** | [简体中文](zh-CN/architecture.md) · [Documentation Hub](README.md)

Porta is an authenticated dual-stack (IPv4 and IPv6) VPN tunnel and HTTPS
forward proxy implementing MASQUE `CONNECT-IP` from RFC 9484, the Capsule
Protocol and HTTP Datagram conventions from RFC 9297, multi-lane HTTP/2
streaming, and CDN-compatible RFC 6455 WebSocket rescue. It is built for
high-throughput remote access, global multi-region load balancing from a single
client profile, low cloud egress cost, and reliable operation across censored
or QoS-throttled networks (including Mainland China). Native clients open
connections with captured browser handshakes (see
[Client handshakes](#client-handshakes)); network-level observability boundaries
are detailed in the [threat model](threat-model.md#observable-properties).

![Porta global production architecture across clients, censorship-bypass edge, keyless regional exit fleet, and federated control plane](images/architecture-global-topology.png)

## Data path

```mermaid
flowchart TB
    Dev["Linux TUN / Windows Wintun / Android VpnService / Apple NEPacketTunnelProvider"]
    Tunnel["Dual-Stack IP Tunnel (IPv4 + IPv6)"]
    Dev --> Tunnel

    subgraph Transports["Adaptive Single-Port Transports"]
        H3["HTTP/3 MASQUE Datagrams<br/>(/.well-known/masque/ip/*/*/)"]
        H2["Multi-Lane HTTP/2<br/>(POST /v1/tunnel)"]
        WS["RFC 6455 WebSocket Rescue<br/>(GET /v1/ws CDN/WAF)"]
    end

    Tunnel --> H3
    Tunnel --> H2
    Tunnel --> WS

    Relay["Optional Transport or Cascade Relay"]
    H3 --> Relay
    H2 --> Relay
    WS --> Relay

    subgraph Server["Porta Gateway (Camouflaged Public Port)"]
        GW["Authentication + Active-Probe Camouflage"]
        DNS["Built-in Split-Horizon DNS + Peer Router"]
        TUN["Linux TUN (porta0)"]
        Kernel["Kernel BBR + MSS Clamping + NAT44/NAT66"]
        GW --> DNS --> TUN --> Kernel
    end

    Relay --> GW
```

The standard MASQUE endpoint is the RFC 9484 default URI template expanded for an
unrestricted tunnel: `/.well-known/masque/ip/*/*/`. HTTP/2 and HTTP/3 requests
use Extended CONNECT with `:protocol=connect-ip` and
`Capsule-Protocol: ?1`.

Native clients support five transport selection modes:
- `auto` (default): prefers HTTP/3 MASQUE with a bounded QUIC startup budget,
  falling back to multi-lane HTTP/2 when UDP is blocked, and finally to RFC 6455
  WebSocket (`GET /v1/ws` or custom `--ws-path`) when HTTP/3 and HTTP/2 are
  blocked, throttled, or terminated by an intermediary CDN/WAF. If an
  established HTTP/3 session goes silent within its first 45 seconds (a common
  carrier/GFW post-handshake UDP blackhole), the client automatically demotes
  HTTP/3 for 10 minutes and reconnects over TCP.
- `prefer-h2`: opens multi-lane HTTP/2 first without sending initial UDP QUIC
  packets (avoiding ISP/GFW QoS UDP throttling and port correlation), falling
  back to WebSocket rescue or HTTP/3 if needed.
- `h3`, `h2`, and `ws`: pin the connection to HTTP/3 MASQUE, multi-lane HTTP/2,
  or HTTP/1.1 `Upgrade: websocket` respectively.

Native HTTP/3 clients wait for the server's
`SETTINGS_ENABLE_CONNECT_PROTOCOL` permission before sending Extended CONNECT
or generating its device proof, send randomized RFC 9297 GREASE startup padding
capsules to decorrelate inner handshake sizes, run QUIC BBR congestion control
with 16 MiB windows and 4 MiB datagram buffers (or a 4 MiB / 512 KiB constrained
memory profile on iOS to stay well below the 50 MiB NetworkExtension jetsam
ceiling) plus enlarged high-BDP UDP socket buffers (`SO_RCVBUF`/`SO_SNDBUF`),
support live QUIC connection migration (`quinn::Endpoint::rebind` + RFC 9297
GREASE path validation) for seamless Wi-Fi ↔ 5G handoffs, share verified
TLS 1.3 session ticket resumption caches across reconnects, and race
family-interleaved IPv6/IPv4 QUIC candidates with bounded per-IP handshake
budgets and adaptive keepalives (`9..=15s` active, `45s` low-power floor during
mobile screen-off / Android Doze / iOS `sleep`). On Linux servers and clients,
TUN packet reads reuse zero-copy `BytesMut` slabs without per-packet heap
allocations, and Linux servers optionally support multi-queue `IFF_MULTI_QUEUE`
TUN concurrency (`--tun-queues`). On Android, `libporta_android.so` pumps
packets directly between a `dup()`'d non-blocking TUN `AsyncFd` and the native
transport without per-packet JNI `ByteArray` copies or JVM GC churn; on Apple
platforms, `PortaKit` uses batched C-ABI calls (`porta_send_batch` /
`porta_receive_batch`) with a single reused scratch buffer. Built-in Safe-DNS
(`--dns-blocklist`) supports plain domains, wildcards, hosts files, AdGuard/OISD
rules (`||domain^`), allowlist exceptions (`@@||safe^`), and the zero-config
`builtin:safe` preset alongside the `porta_dns_blocklist_domains` gauge. Their HTTP/2 fallback uses
two-byte length-prefixed packets over independent `POST /v1/tunnel` streams
with 16 MiB stream/connection flow-control windows, randomized startup padding
frames, and bidirectional idle watchdogs instead of one ordered MASQUE stream,
limiting a lost outer TCP segment to the flows assigned to one lane. Their
WebSocket rescue mode negotiates TLS with ALPN `http/1.1` only (preventing CDN
HTTP/2 upgrade stripping), sends browser-shaped `Upgrade: websocket` headers to
`/v1/ws` (or a stealth `--ws-path`), and carries one raw IPv4/IPv6 packet per
binary WebSocket frame. Active probes without valid credentials receive the
gateway's neutral HTML landing page (`200 OK`) or transparent reverse proxy to
`--camouflage-upstream` across HTTP/1.1, HTTP/2, and HTTP/3 without leaking
protocol banners or `Bearer` challenges.

The client sends an `ADDRESS_REQUEST` capsule for IPv4 (and IPv6 when dual-stack
is configured on the gateway). The gateway responds with `ADDRESS_ASSIGN` (`/32`
IPv4 and `/128` IPv6 leases) and a `ROUTE_ADVERTISEMENT` covering IPv4 and IPv6
prefixes. HTTP/3 IP packets use HTTP Datagrams whose first field is Context ID 0.
HTTP/2 (`POST /v1/tunnel`), WebSocket (`GET /v1/ws`), and HTTP/3 peers that do
not negotiate Datagrams carry IPv4 and IPv6 packets over reliable framed streams.

The gateway enables assigned-source uplink processing before writing
ADDRESS_ASSIGN: a QUIC peer can receive the lease and send its first datagram
before the control write returns. Failed control writes restore the prior
assignment state. Downlink delivery remains gated until the assignment and
route response have been written and flushed.

RFC 9484 does not define DNS or link-MTU negotiation, so the gateway provides
optional `X-Porta-DNS` and `X-Porta-MTU` response extensions. Authentication uses
`Authorization: Bearer <token>`, and `X-Porta-Client-ID` provides stable lease
selection and reconnect replacement. The token identifies a client account,
while the client ID identifies one enrolled device. Their combined identity
prevents device-name collisions between accounts.

## Global single-profile discovery and signed manifests

To let users connect globally from a single static `porta://profile?...` setup
link while operators add, drain, or re-IP regional servers without touching
client devices, Porta implements decentralized signed gateway manifests
(`porta_wire::manifest`):

1. **Cryptographic envelope**: Each manifest lists regional gateway origins,
   supported transports, optional clean-IP `dial_addresses`, per-gateway TLS
   `sni`, SHA-256 X.509 leaf `thumbprint` pins, custom `ws_path`, custom
   `doh_urls`, dynamic `weight` (`0..=1000`), and an `expires_at` timestamp.
   Payloads are signed with an offline or primary-held ECDSA P-256 private key
   and verified by clients against one or more comma-separated Base64URL SPKI
   public keys (`manifest_key`, enabling zero-downtime key rotation). When
   `manifest_secret` is configured, the signed manifest JSON is encrypted inside
   an AES-256-GCM envelope (`v=1`) so intermediary CDNs, object stores, and DNS
   resolvers cannot inspect gateway IPs or SNI targets.
2. **Multi-channel bootstrap & blackout survival**: Clients accept any mix of:
   - `https://...` URLs hosted on zero-egress static storage (Cloudflare R2,
     S3, Pages, GitHub) or any gateway's `/v1/manifest` (or custom
     `--manifest-path`), raced with a staggered Happy-Eyeballs delay (`250 ms`)
     and conditional `ETag` / `gzip` support;
   - `dns:<domain>` TXT records queried over encrypted RFC 8484 DoH, where
     `porta-keygen` splits large fleet manifests into RFC 1035 `<=255`-byte
     `porta-manifest-part=i/N:...` chunks that clients reassemble out of order;
   - `inline:<base64|base64url>` signed/encrypted seed manifests embedded
     directly inside the `porta://profile` URI (`--profile-inline-manifest`),
     enabling zero-network-fetch day-1 connection even when all external
     bootstrap domains are blocked;
   - **In-tunnel gossip & 7-day `stale-if-error`**: Once connected, all 5 client
     platforms refresh the manifest inside the encrypted tunnel (falling back to
     `<active-gateway>/v1/manifest` gossip if external mirrors are unreachable)
     and retain cryptographically verified manifests on disk for up to 7 days
     during prolonged bootstrap blackouts.
3. **Congestion-aware weighted load balancing & proactive drain**: Gateways
   dynamically scale each node's advertised `weight` downward from its live
   active-tunnel ratio (`--max-tunnels`), UTC calendar-month transfer ratio
   (`--max-monthly-bytes`), and replica health. Clients probe bounded concurrent
   regional candidates and rank reachable gateways by
   `effective_rtt_ms = rtt_ms * 100 / weight` (with small random jitter to avoid
   herd synchronization). When an operator sets a gateway's weight to `0` (or a
   budget VPS hits 100% of `--max-monthly-bytes`), the node advertises
   `weight = 0` and connected clients across Linux, Windows, Android, macOS, and
   iOS proactively migrate to a positive-weight gateway in the background.

## Anti-poisoning DNS-over-HTTPS, Happy Eyeballs v2, and NAT64

Standard UDP/53 DNS in censored regions frequently suffers forged A/AAAA
injection (returning bogon addresses, sinkholes, or unroutable public unicast
IPs). `porta-client`'s resolver (`doh.rs`) hardens bootstrap and gateway dialing
across all platforms:

- **Multiplexed multi-ASN DoH racing**: Clients pool HTTP/2 connections across
  multiple numeric-IP RFC 8484 DoH resolvers (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`,
  IPv6 equivalents, plus profile/manifest `doh_urls`), racing two resolvers with
  a short stagger and placing timed-out endpoints into a 60-second cooldown.
- **Anti-poisoning validation & fake-unicast rescue**: Answers containing
  loopback, private, link-local, documentation, multicast, CGNAT, benchmark
  (`198.18.0.0/15`), unspecified, or NAT64-embedded non-global IPv4 addresses
  are discarded immediately. Even when system DNS is tried first and returns
  plausible-looking forged global unicast IPs, if every resolved socket fails
  TCP/TLS setup, the client automatically triggers a fresh DoH rescue pass and
  redials verified DoH IPs before failing the gateway attempt.
- **Happy Eyeballs v2 & NAT64 synthesis**: Clients interleave IPv6 and IPv4
  candidates (`[v6, v4, v6, v4, ...]`) with a 250 ms RFC 8305 connection-attempt
  delay. On IPv6-only mobile networks (such as 5G carriers), when an endpoint or
  literal relay only has IPv4 addresses, the client discovers the carrier's
  NAT64 prefix via RFC 7050 (`ipv4only.arpa`) or falls back to well-known
  `64:ff9b::/96` (RFC 6052) to synthesize reachable IPv6 socket addresses.
  Last-Known-Good (LKG) endpoint caches evict only the failed `(ip, port)` (and
  its underlying NAT64 IPv4 pair) so alternate fallback ports on the same host
  remain intact.

## Active-probe stealth and TLS/SNI hardening

Censorship firewalls follow suspicious cross-border TLS or QUIC flows with
active probes across HTTP/1.1, HTTP/2, HTTP/3, WebSocket upgrades, and HTTP
`CONNECT` from distributed scanner IPs. Porta hardens the public listener
against both passive fingerprinting and active probing:

- **Camouflage reverse proxy (`--camouflage-upstream`)**: Unauthenticated and
  invalid-`Bearer` requests across HTTP/1.1, HTTP/2, and HTTP/3—including
  unauthenticated `POST /v1/tunnel`, WebSocket upgrades without valid proof,
  MASQUE Extended `CONNECT` without valid credentials, `/v1/device/attestation*`,
  and `/federation/v1/*`—are reverse-proxied to a benign upstream website
  without emitting `WWW-Authenticate: Bearer`, `405 Method Not Allowed`,
  `409 Conflict`, or `X-Porta-*` headers. Upstream `Location` and
  `Content-Location` redirects are rewritten to the gateway's host, `CDN-Loop`
  prevents self-proxy recursion, concurrency is bounded to 16 upstream probes,
  and public `GET`/`HEAD` decoy pages are micro-cached for 30 seconds.
  Unauthenticated forward-proxy `CONNECT` requests return an empty RFC 9110
  §9.3.6 `404 Not Found` (never `200`) so scanners never classify the gateway
  as an open proxy.
- **Post-authentication HTTP/3 resource acquisition**: In `transport/http3.rs`,
  the server validates the client's `Bearer` token, protocol version, and ECDSA
  device proof *before* claiming the connection's `tunnel_active` flag or H3
  datagram reader, ensuring unauthenticated multi-stream probes on a single QUIC
  connection receive uniform decoy responses with zero state-oracle leakage.
- **SNI cloaking and leaf thumbprint pinning**: ACME and static-certificate
  gateways automatically abort TLS/QUIC handshakes whose `ClientHello` SNI does
  not match the configured certificate SANs (defeating bare-IP certificate
  enumeration). Conversely, when an entry node or CDN relay uses SNI cloaking
  (`--allow-any-sni` on the server, `sni=` + `thumbprint=` on the client), the
  client places an innocuous hostname in `ClientHello` while cryptographically
  pinning the gateway's SHA-256 X.509 leaf certificate SPKI/DER digest.
- **Stealth URI relocation & portal hiding**: `--ws-path` and `--manifest-path`
  relocate `/v1/ws` and `/v1/manifest` behind arbitrary CDN-cacheable paths, and
  `--disable-public-portal` removes all bundled portal/admin HTML from the
  public port while keeping administration on loopback `--admin-listen`.
- **Opt-in RFC-compatible TLS/QUIC DPI evasion (`EvasionConfig`)**: Inspired by
  the RFC-compliant findings of *Circumvolve* (ACM CCS 2026), Porta provides an
  explicitly opt-in 4-tier DPI evasion layer configured per client, profile URI,
  or signed gateway manifest (`--evasion off|auto|aggressive` or fine-grained
  `--tls-fragment`, `--tls-sni-mode`, `--tls-padding`, `--tls-ech`,
  `--ech-config`, and `--quic-evasion`).
  The default is `off`, keeping the exact Chrome/Edge/Firefox JA4, HTTP/2,
  HTTP/3, and QUIC handshakes untouched when no SNI-blocking middlebox is
  present:
  - **Tier 1 (TCP/TLS record, ClientHello shaping & ECH):**
    - `tls_fragment`: splits the initial TLS `ClientHello` across RFC 8446
      valid TLS records with `TCP_NODELAY` and micro-paced TCP segment flushes
      so middleboxes see separate TCP segments—`sni` splits directly across
      the SNI extension payload, `header` splits across the TLS/handshake
      header boundary, and `version_split` writes the first record with a
      1-byte/2-byte header split (`TLS 1.0` legacy record version on the outer
      record header).
    - `tls_sni_mode`: `normal` (default), `trailing_dot` (RFC 1034 FQDN trailing
      `.` accepted by `rustls`/OpenSSL servers and normalized by Porta's SNI
      matcher), or `omit` (omits the `server_name` extension; requires server
      `--allow-any-sni` and client leaf `thumbprint` pinning or IP-SAN certs).
    - `tls_padding` (`0..=4096`): appends an RFC 7685 (`0x0015`) zero-padding
      extension to the `ClientHello` to shift SNI offsets past fixed-window DPI
      scanners.
    - `tls_ech` (`off|auto|require`) & `ech_config` (base64 RFC 9849
      `ECHConfigList`): encrypts the inner `ClientHello` SNI over TLS 1.3 using
      either an explicit `ech_config` or an `ECHConfigList` discovered from
      RFC 9460 DNS `HTTPS` (`QTYPE=65`, SvcParamKey `5`) records over DoH
      (`auto` falls back cleanly when no ECH config is published; `require`
      fails closed).
  - **Tier 2 (Adaptive per-endpoint escalation & telemetry):** `evasion=auto`
    (or `tls_fragment=auto` / `quic_evasion=auto`) dials with a clean browser
    handshake first across HTTP/2, WebSocket rescue, QUIC, and pre-tunnel
    DoH/manifest HTTPS bootstrap requests, escalating on a per-`(host, port)`
    TTL cache only when the handshake encounters a DPI-indicative failure
    (unexpected EOF, TCP reset, or handshake timeout). TLS escalates `off ->
    sni -> header -> version_split`, while QUIC escalates `off -> decoy_crypto`,
    and cached entries expire automatically after 30 minutes (or on network
    change). Clients expose live per-session evasion counters across CLI,
    desktop, Android, iOS, and macOS (`evasionTelemetry`), while gateways export
    `porta_tls_evasion_sni_total` to Prometheus.
  - **Tier 3 (QUIC Initial decoy `CRYPTO` framing):** `quic_evasion=decoy_crypto`
    extends Porta's vendored `quinn-proto` Initial packet shaper to emit
    RFC 9000 valid fragmented/reordered `CRYPTO` frames interleaved with decoy
    offset/padding frames so stateless QUIC Initial SNI parsers fail to
    reassemble the `ClientHello` while compliant QUIC stacks (including
    `quinn`/OpenSSL/BoringSSL) reassemble the stream cleanly.
  - **Tier 4 (OpenGFW regression harness):** `scripts/test-opengfw.sh`
    (`make test-opengfw`, also enforced in CI by the required `opengfw` job)
    boots an isolated 3-container Docker topology
    (`porta-client` <-> `OpenGFW` NFQUEUE router <-> `porta-server`) to verify
    that baseline handshakes are actively blocked and each evasion tier bypasses
    TLS and QUIC SNI rules end to end.
  - Portable cross-platform presets (`auto`, `aggressive`) avoid raw-socket /
    RFC-violating tricks so unprivileged mobile and desktop sandboxes remain
    compliant with enterprise firewalls and CDN edges, while Linux optionally
    supports privileged NFQUEUE TCP segment splitting, out-of-order delivery,
    and bad-checksum decoys via `--tcp-evasion`.

### Stable per-connection MTU selection

Automatic MTU selection is enabled by default for HTTP/3 Datagram connections,
using an optional Porta protocol extension. The default ceiling is 1400;
`--mtu` bounds the selected value, and 1100 is the conservative discovery
baseline. Clients require no extra setting. The shared gateway TUN keeps the
configured ceiling. Use `--auto-mtu=false --mtu 1100` to select a fixed MTU
instead; the daemon and deployment script support the same boolean MTU-mode
override. The network helper always enables scoped ICMP feedback, since a fixed
interface MTU does not prevent the QUIC packet budget from shrinking.

An eligible client sends `X-Porta-MTU-Discovery: 1`. When enabled, the server
responds with the same header containing a random, session-specific
16-byte nonce encoded as 32 hexadecimal characters. Discovery is offered only
when both peers support HTTP Datagrams and the configured ceiling exceeds
1100. Without an offer, `X-Porta-MTU` remains the fixed MTU. With an offer, it
is the ceiling until reliable selection completes.

Discovery happens before ADDRESS_REQUEST and before client TUN creation:

1. Start at 1100. Send a warm-up probe, then try increasing candidates of 1152,
   1200, 1280, 1360, and 1400, including the exact configured ceiling if lower.
2. Each probe is an HTTP Datagram with Context ID 1, the 16-byte nonce, a
   big-endian 16-bit sequence, a big-endian 16-bit candidate MTU, and zero
   padding. Its total length is exactly the candidate MTU plus one byte, just
   like a Context ID 0 IP datagram of that size.
3. The server echoes valid probes unchanged, only as unreliable datagrams.
   A matching echo demonstrates current delivery in both directions. Capsule
   delivery and successfully queueing a send are never sufficient proof.
4. Probing has a 750 ms budget, at most two 150 ms attempts per candidate,
   and stops increasing on loss or a local QUIC payload-limit error. Keep the
   last confirmed value, or 1100 if discovery is inconclusive. The server
   accepts at most 16 valid probes within three seconds of its offer.
5. The client sends Porta-specific `MTU_SELECT` capsule type `0xff7000`;
   the server validates and acknowledges with `MTU_SELECTED` type
   `0xff7001`. Both contain the nonce followed by a big-endian 16-bit MTU.
   Values above 1100 must match an echoed candidate. A committed selection
   cannot change during that connection.

The entire exchange remains inside the normal startup timeout. Lost probes
do not fail the tunnel, but a missing/malformed reliable agreement does not
permit returning a partially configured connection or downgrading transports.
IP downlink delivery is withheld until address assignment completes. The final
lease MTU reaches Linux, Windows, and the Android native bridge before network
configuration.

Each MASQUE session enforces its negotiated MTU as the interface ceiling.
Datagram sends additionally use the smaller of that ceiling and Quinn's current
datagram capacity, minus the HTTP/3 quarter-stream-ID and CONNECT-IP context
headers. Quinn has already subtracted its own packet overhead. Reductions are
retained for that connection; only reconnecting reruns the upward probe.

Client and server share IPv4 fragmentation and ICMP handling. Oversized packets
are fragmented when DF is clear, including correct copied options, existing
fragment offsets and checksums. With DF set, ICMP Destination Unreachable /
Fragmentation Needed is returned toward the original sender, quoting its header
and advertising the effective packet budget. The server injects feedback through
its TUN toward the remote sender; the client returns feedback through its normal
receive/TUN path toward the local application. No live interface resize or
additional fragmentation protocol is needed. A capacity race refreshes the
budget and retries only unsent data with a bounded attempt count.

Forbidden ICMP replies are suppressed; permitted replies are limited to
one per 100 ms per connection. The `porta_mtu_packets_total` metric reports
`fragmented`, `icmp_sent`, `icmp_suppressed`, and `icmp_rate_limited` actions;
selected MTUs appear in server logs.

Linux ordinarily rejects TUN ingress sourced from its own gateway address.
Automatic deployment therefore enables `accept_local=1` and loose
`rp_filter=2` on the owned TUN only. The `mtu_feedback` readiness component
requires local-source acceptance and rejects effective strict reverse-path
filtering. Global and physical-interface source-validation settings remain
unchanged; no production raw-socket capability is added.

Startup probing is not a measurement of the absolute maximum path MTU or a
promise of future delivery. QUIC manages its own outer path MTU independently;
the per-direction IP packet budget follows decreases without changing the
interface ceiling. Selection runs again on reconnect; a changed lease MTU can
recreate the client TUN. HTTP/2,
native private HTTP/2 lanes, and HTTP/3 without Datagrams keep the configured
MTU because their streams can segment data without UDP-sized inner packets.

## Protocol compatibility

Porta application releases and the Porta wire protocol are versioned
independently. Every MASQUE and HTTP/2 fallback tunnel request sends
`X-Porta-Version`. The gateway accepts only a supported wire version and
returns `X-Porta-Version`, `X-Porta-Min-Version`, and `X-Porta-Max-Version` on
successful tunnel responses. An incompatible or missing version receives
`426 Upgrade Required` with the same supported-range headers.

The current development protocol is version `2`, and the gateway currently
supports only that version. Client and server release numbers do not need to
match when their supported protocol ranges overlap. A breaking framing,
authentication, lease, or routing change increments the protocol version;
additive behavior should use negotiated capabilities where possible rather
than forcing an application release lockstep.

The persistent client registry stores only SHA-256 token hashes and maintains
an in-memory hash index, keeping authentication lookup independent of account
count. Each account has an enabled state and a device limit. The loopback-only
admin API manages accounts, token rotation, and device enrollment without
restarting the tunnel service. Throttled forward-proxy LastSeen changes are
coalesced and written outside the authentication lock, with a final durable
flush during shutdown. Worker retirement is synchronized with producers so an
update arriving during task exit schedules another persistence pass.

Traffic accounting uses connection-local atomic counters, so relay reads and
writes do not contend on the usage store lock. Completed sessions request a
short debounced persistence pass, active sessions are checkpointed
periodically, and shutdown performs a final crash-safe flush before returning.

## Gateway routing, split-horizon DNS, and cost controls

The gateway owns one TUN interface for all connected clients. It validates that
the source address of every received IPv4 or IPv6 packet matches the
authenticated lease (or a subnet assigned to that device) before writing that
packet to TUN, and clamps inner IPv4/IPv6 TCP `SYN` and `SYN+ACK` Maximum
Segment Size (MSS) options to `session_mtu - 40` (IPv4) or `session_mtu - 60`
(IPv6) both in user-space (`porta_wire::mss`) and in the host `nftables` forward
chain so cross-border paths that drop ICMP/ICMPv6 PMTU feedback never stall TLS
handshakes. Packets read from TUN are dispatched by destination address.
Duplicate client IDs replace the older session so that reconnects converge
quickly.

Lease reservations remain identity-specific even when inactive. Persistence
failures before file replacement roll back the tentative allocation. A
directory-sync failure after replacement instead retains the committed
reservation and rejects the attempted lease, leaving it inactive until a
successful retry rather than making its address available to another identity.

Linux forwarding, NAT, and TCP BBR + `fq` + 16 MiB socket buffer tuning are
managed by the supplied setup script (`scripts/setup-tun.sh` /
`scripts/deploy.sh`), making host changes explicit and reversible. The daemon
itself can run with only access to `/dev/net/tun` plus the configured TCP/UDP
port, and supports zero-downtime `SIGHUP` `execve` upgrades by passing active
listener sockets across the restart (`FD_CLOEXEC` cleared). Traffic between
clients never reaches the kernel: the router delivers a packet whose destination
is another live lease, or a subnet routed to another device, directly to that
session's queue, decrementing its TTL/hop limit. Before that, it checks the
source (the sender's lease or one of its subnets), whether the two devices are
peers (same account, shared access group, or `--client-to-client`), and both
accounts' allow and deny lists, whose rules may name protocols and ports for
what the sender opens (`porta-server`'s `policy` module). Packets toward the
exit are checked against the sender's lists; packets sourced from a subnet may
only reach other clients. The kernel forward chain therefore drops all
`porta0`-to-`porta0` traffic.

### Built-in split-horizon DNS and Mainland China bypass

When `--dns-resolver` is enabled, the gateway answers DNS queries addressed to
its tunnel gateway IPs:
- Peer device names under `porta.internal` resolve locally only for authorized
  peers (`AAAA` alongside `A` on dual-stack gateways, `NODATA` when authorized
  without that address family).
- With `--dns-china-upstream IP[:PORT][,...]`, queries matching Mainland China
  domains (`.cn`, `.xn--fiqs8s`, `.xn--fiqz9s`, and high-traffic domestic CDN /
  platform suffixes) are forwarded to domestic resolvers with a privacy-truncated
  RFC 7871 EDNS Client Subnet (`/24` IPv4, `/56` IPv6) derived from the client's
  outer connection IP (`tunnel_peer_ip`), returning geographically optimal
  domestic CDN edge IPs while global domains go to clean international upstreams
  with zero ECS leakage.
- Cache entries are partitioned by truncated ECS scope, bounded in memory, and
  retained up to 1 hour past TTL for RFC 8767 `stale-if-error` fallback when all
  upstreams time out or return `SERVFAIL` / `NOTIMP` / `REFUSED`. Truncated UDP
  answers (`TC=1`) automatically retry over TCP, and oversized cached responses
  are truncated cleanly per RFC 1035 / RFC 6891 (`fit_udp_or_truncate`) to fit
  the client's advertised UDP payload size.
- Full-tunnel clients configured with `--bypass-china` / `bypass_china=1` (or
  gateway-pushed `X-Porta-Exclude-Routes` via `--bypass-china` /
  `--exclude-route`) subtract 64 aggregated Mainland China IPv4 supernets (or
  custom CIDRs) into exact non-overlapping routing prefixes and leak-guard allow
  rules so domestic video and cloud traffic stay on the local ISP at zero VPN
  bandwidth cost, while DNS itself remains fail-closed inside the encrypted
  tunnel to prevent local ISP DNS poisoning.

### Node capacity and cloud egress guardrails

To let operators run predictable low-cost VPS fleets (or mix unmetered gateways
with metered regional bursts) without surprise cloud bandwidth overage bills:
- `--max-tunnels COUNT` caps distinct active client tunnel leases per node,
  returning `503 Service Unavailable` + `Retry-After: 5` +
  `X-Porta-Reason: server-overloaded` before device slot allocation so
  single-profile clients fail over immediately while existing leases reconnecting
  or opening additional HTTP/2 lanes keep their slot.
- `--max-monthly-bytes BYTES` persists node-wide UTC calendar-month transfer
  counters (`node-bandwidth.json`), tapers advertised manifest `weight` downward
  above 70% utilization, and drains to `weight = 0` + `503` overload rejection
  at 100% until the next UTC month boundary.
- `--max-egress-mbps MBPS` shapes aggregate node downlink throughput with an
  atomic lock-free token bucket (`porta_node_egress_shaped_packets_total`).

With `--peer-to-peer`, the gateway also introduces peers so that they can
skip it (`porta_wire::peer`). It sets `x-porta-peers: ?1` on HTTP/3
CONNECT-IP responses. A split-tunnel client then generates a self-signed
certificate for the tunnel and sends its SHA-256 fingerprint in a
`PEER_OFFER` capsule (`0xff7010`). The gateway records it with the UDP
address it sees for the QUIC connection and answers with a `PEERS` capsule
(`0xff7011`): every published device the two may both reach under the
switching rules above, with its tunnel addresses, public address and
fingerprint, resent whenever the list changes. Clients share the tunnel's
UDP socket with their peer connections, so NATs map both to the address the
gateway saw. Of each pair the lower tunnel address dials, over QUIC with
mutual certificate pinning and its tunnel's browser QUIC hello: ALPN `h3`, no
server name, and the browser's transport parameters, while keeping its own
eight-second idle timeout. A peer running an older client accepts only ALPN
`porta-peer/1`, so a dialer refused HTTP/3 retries with it. The other side sends
throwaway connection attempts of its own to open its NAT, accepts only from
the address the gateway listed, and confirms the handshake by opening a
stream, because a TLS client finishes before the server has checked its
certificate. IP packets travel as QUIC datagrams; anything that does not
fit or has no live path goes through the gateway.

Packet-device reads transfer ownership of their buffers to the caller. The
router and client receive queues pass those buffers onward without another
payload copy. Reusable decoder buffers are used only where TUN writes finish
before the next read; they must never be queued for asynchronous consumers.
Stream encoders reuse header storage and serialize capsule writes and flushes.
HTTP/2 uploads flush bounded batches of packets already in the queue, without
waiting to fill a batch. Queues are bounded by both bytes and packet count,
expire stale traffic, preserve queued TCP prefixes with tail drop, and prefer
new control traffic over replaceable datagrams. New flows choose the
least-loaded healthy data lane and remain pinned until idle expiry. Fragmented
IPv4 datagrams include their fragment identifier in the flow key so all
fragments remain on one lane.

The HTTPS forward proxy keeps each CONNECT tunnel as one ordered TCP stream.
It races interleaved IPv4 and IPv6 destination attempts with a short stagger,
caches only fully validated public DNS answers for 30 seconds, and rejects the
whole answer set if any address is private or reserved. Downstream response
writes are coalesced up to 128 KiB or two milliseconds before a protocol flush;
the final partial buffer is flushed when the copy direction completes.

## Multi-region federation and keyless edge replicas

Multi-country deployments use a **primary + keyless replica** topology so a
single client profile works seamlessly across every region without running or
paying for a shared external database (such as PostgreSQL or etcd). Crucially,
**"replica" applies only to the control plane** (accounts, devices, policies,
and signed manifests) — **never the VPN data plane**:

- **VPN data traffic is 100% local on every replica:** When a client connects to
  a regional replica (for example, Tokyo or Hong Kong), the replica terminates
  TLS/QUIC locally, allocates a tunnel IP from its own IPv4/IPv6 pool, and
  routes internet traffic directly out of that region. User traffic is never
  hairpinned through the primary.
- **Control-plane state is centralized on the primary:** Only one node holds
  writable account state, admin/SSO controls, audit logs, and the manifest
  signing key (`--manifest-signing-key`). Replicas stay stateless with respect
  to signing secrets and maintain only a persisted read-only mirror on disk.

```mermaid
flowchart TB
    subgraph Control["Primary Control Plane (Can Also Serve Local Tunnels)"]
        P["Primary Gateway<br/>Accounts · SSO · Audit · Manifest Signing Key"]
    end

    subgraph Mirrors["Signed & Encrypted Manifest Distribution"]
        M1["HTTPS Mirrors<br/>(R2 / S3 / Pages / CDN)"]
        M2["DNS TXT over DoH<br/>(dns:domain chunks)"]
        M3["Inline Cold-Boot Seed<br/>(inline:base64url)"]
    end

    subgraph Replicas["Keyless Regional Edge Replicas (Direct Local Internet Exit)"]
        R1["Hong Kong / Tokyo Edge"]
        R2["Singapore Edge"]
        R3["Frankfurt / US West Edge"]
    end

    C["Single-Profile Client<br/>(porta://profile)"]

    P -->|"Signed + AES-256-GCM Manifest"| Mirrors
    P <-->|"/federation/v1/* (ETag + gzip + usage & health telemetry)"| R1
    P <-->|"/federation/v1/*"| R2
    P <-->|"/federation/v1/*"| R3

    C -->|"1. Bootstrap & Verify SPKI"| Mirrors
    C -->|"2. Probe & Connect Lowest effective_rtt_ms"| R1
    C -.->|"3. Failover / Drain / In-Tunnel Gossip"| R2
    C -.->|"3. Failover / Drain / In-Tunnel Gossip"| R3
```

### Primary vs. replica responsibilities

| Function | Primary gateway | Replica gateway |
| --- | --- | --- |
| **VPN data plane & internet exit** | Full gateway (optional if hidden control-plane-only) | Full independent gateway; traffic exits directly from the replica's region |
| **Tunnel IPv4/IPv6 leases** | Local pool (`leases.json`) | Independent local pool (`leases.json`) |
| **Account, device & policy writes** | Authoritative read/write (`clients.json`, admin UI/API, SSO, audit log) | Read-only mirror (admin mutations refused) |
| **Account & policy sync** | Serves `GET /federation/v1/state` & `/registry` (`ETag` + `gzip`) | Polls primary every 15s and persists the last copy on disk |
| **First-time device enrollment & attestation** | Processes locally and records device key | Transparently proxies `/federation/v1/enroll` & `/attestation` to primary (`--federation-proxy-enrollment`) to prevent split-brain writes |
| **Global monthly account quotas** | Aggregates per-replica snapshots (`federation-usage.json`) | Pushes local usage deltas every 15s (`POST /federation/v1/usage`) and enforces `global + unsynced_local` locally every 5s |
| **Signed fleet manifest (`/v1/manifest`)** | Signs with ECDSA P-256 (`--manifest-signing-key`) and dynamically weights every node | Keyless mirror (`GET /federation/v1/manifest` -> `mirrored-manifest.json`); never holds signing private keys |
| **Health & capacity telemetry** | Tracks live replica health (`porta_federation_replicas_total` / `stale`) and drains stale replicas (`>90s` -> `weight = 0`) | Pushes `active_tunnels`, `monthly_bytes`, and `healthy` every 15s (`porta_federation_connected` / `clients`) |

*(Standalone gateways — such as a development or isolated staging host — run
without `PORTA_FEDERATION_TOKEN` / `--federation-primary` and maintain their own
independent registry outside the production cluster.)*

### Synchronization, telemetry, and outage behavior

- **Primary control plane**: The primary holds account management, SSO, audit
  logs, and the manifest ECDSA signing key (`--manifest-signing-key`), and
  exposes `/federation/v1/*` authenticated by `PORTA_FEDERATION_TOKEN`.
- **Keyless regional replicas**: Public edge gateways in Hong Kong, Tokyo,
  Singapore, Frankfurt, or US West run with `--federation-primary` (plus
  optional `--federation-backups` and `--federation-dials` clean-IP overrides).
  Replicas sync account token hashes, device keys, policies, global quota usage,
  and pre-signed manifests (`GET /federation/v1/state`, `/registry`, and
  `/manifest`) using conditional `If-None-Match` (`304 Not Modified`) and `gzip`
  compression, persisting mirrored state and `mirrored-manifest.json` on disk.
- **Global quota convergence & enrollment proxying**: Replicas push local usage
  deltas and live node telemetry (`active_tunnels`, `monthly_bytes`, `healthy`)
  every 15 seconds via `POST /federation/v1/usage`, and enforce
  `global_quota_used_bytes + local_unsynced_delta >= monthly_quota_bytes` in
  real time across active sessions. With `--federation-proxy-enrollment`,
  replicas proxy first-time device enrollment (`POST /federation/v1/enroll`) and
  Android / TPM hardware attestation (`POST /federation/v1/attestation`) to the
  primary so client profiles never need the primary's address.
- **Primary outage resilience**: Because each warmed replica persists its last
  synced registry and `mirrored-manifest.json` on disk, **existing enrolled
  devices continue connecting to and routing traffic through every healthy
  replica even if the primary goes offline or restarts**. Only new device
  enrollments, admin changes/revocations, and freshly signed manifest updates
  wait for the primary to return. Cold-booting replicas with no cached registry
  hold `/readyz` (`federation_sync`) and return retryable `503` until their
  first sync succeeds.
- **Replica outage auto-draining**: If a replica stops pushing telemetry for
  more than 90 seconds (6 missed 15-second ticks), the primary increments
  `porta_federation_replicas_stale` and advertises `weight = 0` for that
  replica in `/v1/manifest`, causing clients to automatically shift traffic to
  healthy regions.

## Device identity and attestation

Each native client holds one ECDSA P-256 key and signs every tunnel request
with it, alongside the account token. The device ID is the key's public-key
fingerprint, so an account's device limit and enrollment policy count keys,
and a copied token alone cannot become a new device on an account that
requires approval. See [automatic device identity](clients.md#automatic-device-identity).

A gateway cannot tell from a signature whether the key lives in secure
hardware, so devices can prove it once enrolled
([endpoints](endpoints.md#device-attestation)):

- **Android** generates the key with key attestation and sends the
  certificate chain. The gateway verifies it to Google's attestation roots
  and checks Google's revocation list, fetched at startup and daily. It then
  reads the leaf's key description and requires that the attestation and the
  key both live in the TEE or StrongBox, that the key was generated there
  rather than imported, and that it belongs to the Porta app.
- **TPM** devices (Windows, and Linux with `--hardware-key`) send the
  TPM's endorsement key, its certificate and the device key's public area.
  The gateway checks the certificate chain to a TPM vendor root, then
  encrypts a random secret to the endorsement key with `TPM2_MakeCredential`,
  bound to the device key's name. Only that TPM, with that exact key loaded,
  recovers it with `TPM2_ActivateCredential`. The name covers the key's
  attributes, which say it was generated in the TPM and cannot leave it.
  Challenges expire after five minutes and are answered once.

The verdict (platform, level, vendor and time) is stored with the device. An
account with **Require hardware-protected devices** refuses enrolled devices
without one, with a reason the client shows, so a client proves its key and
connects again. Federated replicas show the primary's verdicts. Neither chain
is a TLS chain, so the gateway verifies each signature to a configured
anchor directly instead of using the TLS verifier.

## Cascade relays

With `--upstream`, a gateway is a relay: it joins the next-hop gateway as an
ordinary native device, using the shared client tunnel implementation, its own
persistent P-256 identity (`--upstream-identity`), and a client token from the
next hop (`PORTA_UPSTREAM_TOKEN`). No protocol extension is involved, so any
Porta gateway can serve as a next hop, and relays chain to any depth.

```mermaid
flowchart LR
    C["Client"] -->|"MASQUE / H2 / WS"| P0["Relay TUN<br/>(porta0)"]
    subgraph Relay["Cascade Relay Host"]
        P0 --> PR["Policy Route<br/>(table 10066)"]
        PR --> PU["Upstream TUN<br/>(porta-up0)"]
    end
    PU -->|"MASQUE / H2 / WS"| NH["Next-Hop Gateway"]
    NH --> Net(("Internet"))
```

The relay owns a second TUN, `porta-up0`, addressed with a fixed relay address
(`--upstream-address`, default `169.254.66.1/32`). The kernel still does the
forwarding work:

- an `iif porta0` rule (priority `10066`) selects table `10066`, whose default
  route is `porta-up0`, whose `unreachable` fallback covers a missing
  interface, and whose `throw` route for the pool keeps client-to-client
  traffic in the main table;
- named exits get their own TUN (`porta-up1`, ...) and table (`10067`, ...);
  the daemon adds a priority-`10065` rule `from <lease> iif porta0` for each
  lease whose account selects an exit (`lookup main` for the local exit),
  reconciles those rules every 30 seconds, and removes them on shutdown;
- the Porta forward chain accepts client traffic only toward `porta-up0`, and
  masquerades it to the relay address; a mangle chain clamps TCP MSS to the
  route MTU; unsolicited input from `porta-up0` is dropped.

The daemon reads `porta-up0`, accepts only packets sourced from the relay
address, translates that source to its current upstream lease, and sends the
packets through the upstream tunnel. Received packets are translated back
before being written to `porta-up0`, where conntrack restores each client
address. Translation is stateless and one-to-one; it updates IPv4, TCP and UDP
checksums incrementally and rewrites the packet quoted by ICMP errors so that
conntrack can match PMTU and unreachable feedback. Because the upstream lease
is never a local address, a relay and its next hop may use overlapping or
identical pools. `accept_local=1` on `porta-up0` admits MTU feedback from a
next-hop gateway whose address equals the relay's own gateway address.

Hops decapsulate and re-encapsulate, so encapsulation overhead does not
accumulate. The upstream interface MTU follows the upstream lease, including
automatic HTTP/3 MTU selection. Larger downstream packets receive the normal
kernel fragmentation or ICMP Fragmentation Needed treatment.

The upstream connection reconnects with exponential backoff up to 30 seconds;
authentication and protocol rejections retry every 30 seconds so that fixing
the token or enrollment on the next hop recovers without a restart. Relays
additionally accept static failover lists (`--upstream-backups`) and signed
exit-fleet manifests (`--upstream-manifest` + `--upstream-manifest-key` +
optional `--upstream-manifest-secret`), plus per-exit transport, clean-IP dial,
SNI, and thumbprint pins on `--exit NAME=URL[+transport=...+dial=...+sni=...]`.
When an exit gateway advertises `weight = 0` in the upstream manifest, the
cascade relay proactively drains `porta-up0` onto a healthy positive-weight exit
without dropping downstream client sessions. While the upstream is down, policy
routing still selects `porta-up0` and the daemon drops what it reads, so traffic
never falls back to the relay's physical route. The relay's own traffic,
including its tunnel to the next hop, is not policy-routed.

## Transport relays

A [transport relay](deployment.md#transport-relays) is not a gateway: it is
an nftables DNAT and masquerade rule set on another host
(`scripts/relay.sh`) that forwards the tunnel port's TCP and UDP flows to the
gateway unchanged. It holds no tokens or keys and sees only TLS and QUIC.

```mermaid
flowchart LR
    C["Client"] -->|"TLS / QUIC (gateway SNI + cert pin)"| R["Transport Relay<br/>(nftables DNAT + Masquerade)"]
    R -->|"Forwarded TCP / UDP"| G["Porta Gateway"]
```

A profile with relay overrides keeps the gateway URLs: either a single `relay`
(`IP:PORT`) for one gateway or repeatable `ORIGIN=IP:PORT` mappings (`relays`)
for multi-gateway and manifest-driven profiles. The client dials the mapped
relay address for every attempt and reconnect across HTTP/3, HTTP/2, and
WebSocket while still sending the gateway's TLS SNI (or configured cloaked SNI)
and verifying the gateway's certificate or pinned leaf thumbprint. A relay can
therefore pass traffic along cleanly (for example, a domestic BGP/CN2 entry host
forwarding to a low-cost overseas exit) but cannot impersonate the gateway. The
client never falls back to dialing a relay-mapped gateway directly, and its leak
guard exempts only the active dial endpoints. The gateway sees relayed clients
at the relay's address, so per-address limits apply to the relay as a whole.

## Transport behavior

HTTP/3 enables both the HTTP/3 Datagram setting and QUIC Datagram transport.
IP packets are therefore unreliable, independently delivered Datagrams, as
required for the efficient RFC 9484 mode. Control capsules remain on the
reliable Extended CONNECT request stream.

An oversized datagram first uses the adaptive fragmentation/ICMP handling above,
not immediate reliable fallback. DF flows that continue sending oversized packets
after at least three feedback attempts and a grace period of four RTTs (bounded
to 2-10 seconds) may use an explicitly reported capsule compatibility path,
but only for packets within the negotiated interface ceiling. Larger packets
continue to receive rate-limited feedback; capsules cannot bypass the receiver's
packet-size validation.
Feedback tracking is limited to 128 flows per connection and expires after
60 seconds without oversized packets; a further budget reduction starts a new
feedback grace period. This is a bounded convergence heuristic, not proof that
the peer blocks ICMP. Fitting packets remain datagrams.

Reliable writing has bounded queues and write waits, separate from active receive
processing. Queue exhaustion, writer errors and deadlines are surfaced rather
than silently hanging. Initial MTU and address-assignment ordering is preserved.
Compatibility capsules still have reliable-stream head-of-line blocking: this
escape helps non-adapting peers within the interface ceiling, but cannot promise
connectivity or datagram performance on every network. Peers that negotiate
capsule-only HTTP/3 remain supported. A native client whose authenticated peer
omits the optional gateway address uses an explicitly logged, bounded capsule
exception for affected DF packets rather than fabricating an ICMP source.

HTTP/2 has no unreliable Datagram frame. It carries the Context ID 0 payload in
DATAGRAM capsules on the reliable CONNECT stream. This is interoperable but
inherits TCP head-of-line blocking.

Client establishment has one timeout covering transport setup, request headers,
optional MTU discovery/agreement, ADDRESS_REQUEST writes and ADDRESS_ASSIGN
receipt. Completing establishment
removes that startup deadline; it does not limit the lifetime of a working
tunnel.

Every awaited client transport close drains its workers, including concurrent
calls and retries after an earlier close future was cancelled.

## Client handshakes

Every native client opens its gateway connections the way a browser does, from
values captured from the browsers' own connections on Linux: Chrome 158,
Edge 158 or Firefox 161. The profiles live in `rust/porta-client/src/fingerprint`
and drive opt-in hooks in the vendored `rustls`, `quinn-proto`, `h2` and `h3`
crates.

The gateway connections, the latency probes that order a profile's gateways,
captive-network checks, and the dialing side of direct peer paths all use the
profile. A client copies the browser most common on its platform: Edge on Windows,
Firefox on Linux, and Chrome on Android, macOS and iOS. `--browser chrome`,
`edge` or `firefox` overrides it for the command-line clients, and a saved
profile's `browser` setting overrides it for the Linux and Windows desktop
apps; desktop apps that do not know the setting keep the saved value when they
save a profile. A cascade relay dials its upstream gateway with its platform's
browser.

**Chrome and Edge** share Chromium's handshakes; Edge leaves out Chrome's Trust
Anchor IDs.

- **TLS over TCP:** 16 cipher suites, groups (X25519MLKEM768, X25519, P-256,
  P-384) and key shares, ML-DSA-first signature algorithms, Brotli
  certificate compression, ALPS, signed certificate timestamps, renegotiation
  info, Trust Anchor IDs (Chrome) and a GREASE Encrypted Client Hello, with
  GREASE in every list. The extensions are shuffled for each connection
  between a leading and a trailing GREASE extension, and ALPN offers `h2` and
  `http/1.1`.
- **TLS over QUIC:** a smaller hello: three TLS 1.3 suites, no GREASE, its own
  signature algorithms, shuffled extensions.
- **QUIC:** 1250-byte Initial datagrams, an 8-byte destination connection ID
  and empty source connection IDs, Chromium's transport parameters (windows,
  stream limits, a 30-second idle timeout, `version_information` with a
  GREASE version, `google_connection_options`, a GREASE parameter) in
  shuffled order, Initial packet numbers from 1, and chaos protection: the
  ClientHello's start and end in the first packet and its middle in the
  second, each cut into CRYPTO frames mixed with PING frames and padding.
  Unanswered Initials are probed after 300 ms, then 600 ms and 1200 ms later,
  one packet at a time after a skipped packet number.
- **HTTP/2:** SETTINGS `1:65536;2:0;4:6291456;6:262144`, a connection
  WINDOW_UPDATE of 15663105, and HEADERS frames with pseudo-headers in the
  order `:method`, `:authority`, `:scheme`, `:path` and an exclusive
  dependency on the root with weight 256.
- **HTTP/3:** a control stream with SETTINGS
  `1:65536;6:262144;7:100;51:1` and a GREASE setting, followed by a GREASE
  frame, with the QPACK streams left unopened; requests send `:authority`
  before `:scheme`. That request order follows curl-impersonate's Chrome
  profile; the rest was confirmed against Chrome's and Edge's own
  connections.

**Firefox** uses NSS for TLS and neqo for QUIC.

- **TLS over TCP:** 15 cipher suites in Firefox's order, no GREASE, and one
  fixed extension order. Its groups add P-521, its three key shares add
  P-256, and it offers delegated credentials, a record size limit, zlib,
  Brotli and zstd certificate compression, and a GREASE Encrypted Client
  Hello with a 240-byte payload.
- **TLS over QUIC:** three TLS 1.3 suites and shuffled extensions, with the
  transport parameters and Encrypted Client Hello last.
- **QUIC:** 1252-byte datagrams in which a single Initial packet is followed
  by zero padding, a destination connection ID of 8 to 20 bytes (8 more than
  half the time), 3-byte source connection IDs, a random first packet number
  that is mostly below 32, and SNI slicing: the first packet carries the
  ClientHello cut at the middle of its server name, the part after the cut
  first, and the second packet carries the rest. Transport parameters go in
  ascending order without GREASE, and include separate windows for the
  streams each side opens, `reset_stream_at` and the current `min_ack_delay`
  codepoint. Both Initial packets are resent on each probe timeout.
- **HTTP/2:** SETTINGS `1:65536;2:0;4:131072;5:16384`, a connection
  WINDOW_UPDATE of 12517377, and requests from stream 3 with pseudo-headers in
  the order `:method`, `:path`, `:authority`, `:scheme`, a weight of 42, and a
  stream WINDOW_UPDATE that grows the window to 12 MiB.
- **HTTP/3:** SETTINGS `1:65536;7:20` with draft WebTransport off, both HTTP/3
  Datagram codepoints and Extended CONNECT, then a GREASE frame with an empty
  payload, and the QPACK encoder and decoder streams opened at once.

Firefox's P-256 key share is a real key exchange that rustls completes if a
server prefers P-256. One deviation is deliberate: Firefox also lists QUIC
version 2 in `version_information`, and a server that negotiates compatible
versions then switches to it, which quinn does not speak. Porta's Firefox
profile lists only version 1 and a GREASE version.

The clients advertise QPACK tables they never use, as the browsers do, which is
safe with Porta gateways because their encoder never references one. Every
random choice for a hello, including GREASE values, the extension order and the
GREASE Encrypted Client Hello, comes from a generator keyed by a process secret
and the hello's client random, so a second hello after a HelloRetryRequest
repeats the first one's choices.

Tests in `fingerprint/tests.rs` check each browser's wire output against its
captured profile, including real handshakes, HelloRetryRequests, decrypted
QUIC Initials and their probes, and the HTTP/2 and HTTP/3 connection
openings. [Development](development.md#browser-profiles) explains how to
capture newer browsers and compare Porta with them.

## Platform clients

All five graphical clients (Linux desktop, Windows desktop, Android, iOS, and
macOS) share a single unified **Flutter** UI codebase in [`app/`](../app/README.md)
(zero third-party native Flutter UI plugins, bilingual EN/zh-CN, Dark/Light
themes, 60-second live cubic-Bézier traffic chart, one-step `porta://profile`
import, and filterable Connection Log). Each platform wires the shared UI
directly to its native Rust/OS tunnel engine over one of three thin JSON
bridges:

| Platform | Shared UI Bridge (`app/lib/services/`) | Native Engine & Transport | Secret & Identity Store |
| --- | --- | --- | --- |
| **Linux desktop** | `LinuxSocketBackend` (`dart:io` Unix socket) | `porta-client --daemon` (`/run/porta-client/control.sock`) | Root-only `/var/lib/porta-client/profiles.json` + `/var/lib/porta/client-identity.json` (or TPM) |
| **Windows desktop** | `WindowsFfiBackend` (`dart:ffi`) | `porta_windows.dll` (`rust/porta-windows`, `catch_unwind` C ABI + bounded `shutdown_timeout` teardown) | Windows DPAPI + TPM 2.0 (`%ProgramData%\Porta\`) |
| **Android** | `MethodChannelBackend` (`dev.porta/tunnel`, `dev.porta/events`) | `MainActivity.kt` + `TunnelService` + `libporta_android.so` (JNI) | Android Keystore (`porta-device-auth-v2`, TEE/StrongBox) |
| **iOS & macOS** | `MethodChannelBackend` (`dev.porta/tunnel`, `dev.porta/events`) | `AppDelegate.swift` / `MainFlutterWindow.swift` → `NETunnelProviderManager` + `PortaKit` (`libporta.a`) | Shared App Group Keychain (`dev.porta.token`, `dev.porta.manifest-secret`, Secure Enclave) |

Platform-specific networking and leak-protection behavior:

- **Linux** (`app/` Flutter desktop + `porta-client --daemon` over Unix socket
  + `porta-client` CLI) configures the TUN, endpoint escape, full- or
  split-tunnel routes (including subtracted `--bypass-china` /
  `--exclude-route` prefixes), and `systemd-resolved` per-link DNS through an
  exclusively locked recovery journal. A split tunnel's guard blocks only the
  advertised prefixes outside the tunnel. An owned `nftables` `OUTPUT` guard
  remains installed during reconnect and cleanup removes it last. This covers
  host traffic, not containers or forwarded traffic.
- **Windows** (`app/` Flutter desktop + headless `porta_windows.dll` C-ABI FFI
  + `porta-client.exe` CLI) calls the official Wintun
  API through a pinned DLL whose SHA-256 is verified before loading. The desktop
  client configures addresses, DNS, and routes through an embedded PowerShell
  helper delivered over standard input, not a user-writable script file.
  Persistent native WFP filters provide atomic fail-closed protection in an
  owned sublayer (including explicit bypass filters for local-network or
  Mainland China excluded prefixes while keeping UDP/TCP 53 inside the tunnel)
  without overriding unrelated firewall blocks. The CLI retains the same
  automatic lifecycle by default; `--manual-network` delegates all network
  configuration and leak protection to the operator. The helper explicitly sets
  the Windows IP-interface MTU: Wintun's buffer MTU does not configure the OS
  network stack. MTU/DNS/routes are journaled for retryable recovery under
  administrator-only, high-integrity ProgramData storage that rejects reparse
  points and hard links. A strict directory probe excludes preexisting writers
  until ownership, ACLs and integrity are secured. Lifetime guards permit
  child-file updates but deny renaming the protected directories. Rust journal
  updates use same-directory atomic renames; a failed rename leaves the prior
  recovery journal intact. Guarded reconnects revalidate the adapter before
  restoring its exemption.
- **Android** (`app/android` Flutter host + `VpnService` + JNI `porta-android`
  over `MethodChannel`/`EventChannel`) binds its outer UDP and TCP
  sockets to Android's active underlying network to prevent routing loops,
  supports HTTP/3 MASQUE, multi-lane HTTP/2, and RFC 6455 WebSocket rescue,
  evaluates signed/encrypted gateway manifests and DoH anti-poisoning in native
  Rust, and applies per-app split tunneling plus Mainland China / custom CIDR
  route subtraction inside `VpnService.Builder`. Distribution uses stripped
  per-ABI APKs so each device downloads only one Rust library. Profile tokens
  and non-exportable `d-...` ECDSA P-256 keys live in Android Keystore (with
  automatic TEE/StrongBox Key Attestation when required by the gateway).
- **macOS and iOS (`app/ios`, `app/macos` Flutter host + `PortaKit` +
  `porta-apple` C FFI)** run inside an Apple
  `NEPacketTunnelProvider` system/app extension (`apple/`). `PortaTunnelAdapter`
  bridges `NEPacketTunnelFlow` packet batches to the shared Rust transport over
  a zero-copy C ABI (`porta_tunnel_*`), storing account tokens and `d-...`
  device identities in the shared App Group Keychain (with Secure Enclave
  protection where supported). Full tunnels enable `includeAllNetworks` for
  OS-enforced fail-closed leak protection, install an explicit IPv6 blackhole
  shield when connected to an IPv4-only full-tunnel gateway so dual-stack apps
  never leak over physical IPv6, subtract LAN or Mainland China
  `excludedRoutes` while pinning `NEDNSSettings` (`matchDomains = [""]`) inside
  the tunnel, and converge cleanly between full-tunnel and split-tunnel gateway
  reconfigurations across reconnects and VPN On-Demand transitions.

All five native client platforms default to automatic HTTP/3 selection with
multi-lane HTTP/2 and WebSocket (`GET /v1/ws`) fallback only for transport
unavailability or mid-session UDP blackholes, never authentication, certificate,
or protocol rejection. Protected reconnects prepare a cached numeric endpoint
before dialing while preserving URL authority and TLS identity. Lease, address,
route, or MTU changes reconfigure networking under the guard; native TUN
replacement joins workers and discards stale queued packets when replacement is
required. Initial DNS and authenticated bootstrap are outside the guard.
Recovery journals allow crash restart without physical DNS, while background
in-tunnel manifest refreshes keep regional endpoint caches fresh across IP
rotations.

## Client design & operational considerations

Recent desktop and mobile ergonomics follow explicit security and reliability
trade-offs:

- **Adaptive phone, tablet & desktop UI:** The unified Flutter app classifies
  viewports into Material 3 `compact` (`<720px`), `medium` (`720–1079px`), and
  `expanded` (`>=1080px`) classes. Compact phones keep a bottom `NavigationBar`
  and modal sheet editor; tablets and desktop windows switch to a
  `NavigationRail`, two-pane Overview dashboard, multi-column Profiles grid,
  and centered `Dialog` profile editor.
- **Native system trays, Quick Settings Tile & automatic connect:**
  - **macOS** exposes an `NSStatusItem` menu bar icon and hides to the menu bar
    on window close.
  - **Windows** exposes a Win32 `Shell_NotifyIconW` tray icon, explicitly
    allows `TaskbarCreated` and the tray callback through UIPI
    (`ChangeWindowMessageFilterEx`) so unelevated Explorer interacts reliably
    with elevated `porta.exe`, falls back to `NIM_MODIFY` on DPI broadcasts,
    and triggers tray Quit via `WM_CLOSE` so Flutter runs graceful WFP/route
    teardown.
  - **Linux** registers a GIO D-Bus `org.kde.StatusNotifierItem` watched via
    `org.kde.StatusNotifierWatcher` (surviving panel restarts, cancelled via
    `GCancellable` on shutdown) and renders a GTK `ContextMenu` anchored via
    `gtk_menu_popup_at_rect`.
  - **Android** provides `PortaTileService` (treating connected, connecting,
    and retrying sessions as active so one tap stops the tunnel) and Always-On
    VPN (`SUPPORTS_ALWAYS_ON=true`), persisting `lastActiveProfileId`
    separately from `selectedProfileId` so `START_STICKY` restarts after OS
    process death resume the previously active profile rather than a newly
    browsed profile.
  - **Apple (iOS/iPadOS/macOS)** pairs VPN On-Demand with **Trusted Wi-Fi
    SSIDs** (`NEOnDemandRuleDisconnect` with `ssidMatch`, split strictly on
    newlines so valid commas in SSIDs are preserved).
- **`porta://` deep links & native QR onboarding:** All five platforms register
  the `porta://` URI scheme (including iOS `SceneDelegate` cold/warm URL
  forwarding, Windows single-instance `WM_COPYDATA` forwarding with startup
  buffering and `SecureZeroMemory`, and Linux in-place `argv` scrubbing in
  `main.cc` before handing off over `consumeInitialLink`). Both Android and iOS
  embed native camera QR scanners (`PortaQrScannerViewController` serializes
  `AVCaptureSession` start/stop on a dedicated queue). Every imported URI opens
  a pre-filled confirmation editor with **Advanced options** automatically
  expanded whenever bypass, relay, or evasion rules are present—never
  auto-saving credentials without explicit user approval.
- **Custom CIDR (`excludeRoutes`) & dynamic wildcard domain (`excludeDomains`) bypass:**
  Explicit IPv4/IPv6 CIDRs are validated strictly (including RFC 4291 IPv6
  syntax via `Uri.parseIPv6Address`) and subtracted from full-tunnel routes.
  Domain bypasses resolve concurrently with a bounded 2-second deadline before
  tunnel DNS activates, and on Linux and Windows `domain_router.rs` also snoops
  live tunnel UDP/53 `A`/`AAAA` replies against exact & `*.suffix` wildcard
  rules to inject TTL-bounded `/32` and `/128` host bypass routes for arbitrary
  subdomains without reconnecting (skipping gateway and DNS IPs). Destinations
  sharing CDN anycast IPs with co-hosted sites may still cause co-hosted sites
  to bypass.
- **Region badges, active-exit visibility, Auto-Best & preferred-exit switching:**
  All five engines report the real connected gateway origin (including
  `TunnelReport.server` on Apple across manifest failovers) paired with
  inferred region badges (`SG`, `JP`, `HK`, etc.). `GatewayProber` measures TCP
  handshake RTT across up to 64 gateways in concurrent batches of 8, and
  **Auto fastest** (`selectFastestGateway`) probes all exits and promotes the
  lowest-RTT reachable gateway; on Linux and Windows daemons, `PortaController`
  disconnects, waits for full teardown (`_waitUntilTunnelStopped`), saves, and
  reconnects seamlessly.
- **Local HTTP `CONNECT` & SOCKS5 proxy (`--local-proxy` / `localProxy`):**
  Linux, Windows, and **macOS** clients optionally start a local dual-protocol
  proxy (HTTP `CONNECT` + RFC 1928 SOCKS5, bounded to 256 concurrent streams,
  default loopback `127.0.0.1:PORT`, optional `0.0.0.0:PORT` for LAN sharing
  with `allow_lan`). `LocalProxyGate` (and `PortaMacLocalProxy` on macOS)
  refuses dials (`503` / SOCKS5 `0x02`) unless the VPN is `Connected`,
  immediately cancels all live relayed streams upon disconnect or reconnect,
  enforces a single total handshake deadline, preserves early `CONNECT`
  payloads across 8 KiB, and blocks loopback, link-local, multicast, broadcast,
  IPv4-mapped IPv6, and host-assigned interface IPs (`getifaddrs` on
  Unix/macOS, adapter bind check on Windows).
- **Windows Service Named Pipe daemon, verified updates & router gateway mode:**
  On Windows, `porta-cli.exe --service` runs the privileged `PortaClient`
  Windows Service over `\\.\pipe\porta-client-control` (SDDL-hardened to
  `SYSTEM`/`Administrators`/`INTERACTIVE` with `reject_remote_clients`),
  allowing `porta.exe` to operate without UAC prompts while keeping portable
  in-process FFI fallback. `updater.rs` verifies the pinned release signing
  certificate (`763e9e1d...`), `SHA256SUMS.sig` (RSA/ECDSA), and artifact
  SHA-256 digests with atomic `.bak` replacement, alongside `.deb`/`.rpm`,
  Windows Inno Setup (`deploy/windows/porta.iss`), and optional Developer ID
  notarized macOS DMG packaging. `scripts/router-gateway.sh` and
  `deploy/openwrt/porta-gateway.init` provide whole-home transparent LAN
  gateway routing with MSS clamping and fail-closed LAN→WAN kill-switch.
- **Portal self-service, replica proxying & proactive notifications:**
  `GET /portal/api/account` lets signed-in users inspect their quota, transfer,
  expiry, `can_forget_devices`, and devices—even after hitting a monthly quota
  or expiry (while disabled or rotated tokens are still revoked with `401`).
  `DELETE /portal/api/devices/{device_id}` enforces same-origin CSRF
  protection, per-account ownership, and audit logging; on federated replicas
  with `--federation-proxy-enrollment`, it transparently proxies via
  `POST /federation/v1/forget-device` to the primary and mirrors the updated
  registry immediately (replicas without proxy-enrollment return `403`).
  `PortaNotificationTracker` emits deduplicated native alerts and in-app
  banners for 80%/100% quota, <7-day expiry, automatic UDP→TCP fallback, and
  seamless exit migrations, paired with an Overview quick profile switcher and
  iOS `AppIntents` Shortcuts + shared App Group widget snapshots.

## Captive network sign-in

Captive networks hold every connection until the user signs in on a web
page, which the leak guard blocks. The desktop clients (`captive.rs`) detect
this when the gateway's TLS handshake fails while protection is active: the
network is answering in the gateway's place with its own certificate. They
then report **Network sign-in required** and keep retrying instead of
treating the failure as terminal.

On request, a sign-in pause removes the guard, routes and DNS for up to five
minutes (`SIGN_IN_PAUSE`). Every five seconds the client probes each
gateway endpoint with a TLS handshake verified like the tunnel's. It
reconnects as soon as one presents the gateway's own certificate, or when
the pause ends. The pause can also end early with a reconnect, or with a
disconnect that does not reconnect. On Linux the desktop app asks the root
service for the pause with the `sign_in_network` control command. Traffic
during the pause is not protected by the tunnel. Android and Apple platforms
detect captive networks themselves and show the sign-in page outside the VPN.

## Native HTTP/2 and WebSocket fallbacks

When UDP/QUIC is blocked or throttled, native clients use two TCP-based
transports:

1. **Multi-lane HTTP/2 (`POST /v1/tunnel`)**: Uses the private media type
   `application/x-porta-packets` and two-byte length-prefixed IPv4/IPv6 packets.
   Clients declare two through four lanes and open independent TCP+TLS HTTP/2
   connections (16 MiB stream/connection flow-control windows, randomized
   startup padding frames, and bidirectional idle watchdogs) so each lane has
   its own TCP congestion and loss domain. Lane zero prioritizes DNS, ICMP, TCP
   acknowledgements, and small control datagrams. Other flows are pinned across
   the healthy data lanes. Startup requires the control lane and one data lane;
   remaining lanes can join later, and an interrupted lane reconnects without
   tearing down healthy siblings. A reverse proxy that multiplexes logical lanes
   onto one backend HTTP/2 connection restores a shared loss domain; the gateway
   detects and reports that condition.
2. **RFC 6455 WebSocket rescue (`GET /v1/ws` or `--ws-path`)**: Negotiates TLS
   with ALPN `http/1.1` only so CDNs and L7 proxies preserve `Connection:
   Upgrade` / `Upgrade: websocket` semantics end-to-end, authenticates with the
   same `Bearer` token + ECDSA P-256 device proof headers (receiving interface
   configuration in the `101 Switching Protocols` `X-Porta-*` headers), and
   transmits one raw IPv4 or IPv6 packet per binary WebSocket frame with bounded
   client-masked framing and clean RFC 6455 §5.5.1 `Close` handshakes.

## Roadmap

The following changes require coordinated protocol and operational design, not
isolated transport patches:

1. **IPv6 across relays:** carry IPv6 through cascade next hops and named
   exits, which today stay IPv4-only. Gateways otherwise lease IPv6 addresses
   that mirror the IPv4 leases (see [IPv6](deployment.md#ipv6-dual-stack)).
2. **Clustered high availability:** gateways restart in place without
   dropping their sockets or interfaces, and federated gateways with
   multi-gateway profiles give active/standby redundancy. Keeping a device's
   address across hosts needs a shared lease control plane, coordinated
   session ownership, and a packet-routing layer that delivers return traffic
   to the instance holding each live tunnel. Sharing the JSON lease file
   between independent servers is not sufficient.
QUIC connection migration and a control-plane API remain future work.
