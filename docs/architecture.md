# Porta architecture

Porta is an authenticated IPv4 tunnel implementing MASQUE `CONNECT-IP` from
RFC 9484 and the Capsule Protocol/HTTP Datagram conventions from RFC 9297. It
is intended for remote access to networks that the operator owns or is
authorized to administer. Its clients open connections with a browser's
handshakes (see [Client handshakes](#client-handshakes)); the tunnel itself
remains observable as described in the [threat model](threat-model.md#observable-properties).

## Data path

```text
Linux TUN / Windows Wintun / Android VpnService
                       |
                  IP tunnel
                       |
   +-------------------+-------------------+
   |                   |                   |
HTTP/3 MASQUE     multi-lane HTTP/2   RFC 6455 WebSocket
  Datagrams       (POST /v1/tunnel)    (GET /v1/ws CDN rescue)
   |                   |                   |
   +-------------------+-------------------+
                       |
                 Porta gateway
                       |
                   Linux TUN
                       |
            kernel routing + operator NAT
```

The standard MASQUE endpoint is the RFC 9484 default URI template expanded for an
unrestricted tunnel: `/.well-known/masque/ip/*/*/`. HTTP/2 and HTTP/3 requests
use Extended CONNECT with `:protocol=connect-ip` and
`Capsule-Protocol: ?1`.

Native clients support five transport selection modes:
- `auto` (default): prefers HTTP/3 MASQUE, falling back to multi-lane HTTP/2,
  and finally to RFC 6455 WebSocket (`GET /v1/ws`) when HTTP/3 and HTTP/2 are
  blocked or terminated by an intermediary CDN.
- `prefer-h2`: opens multi-lane HTTP/2 first without sending initial UDP QUIC
  packets (avoiding ISP/GFW QoS UDP throttling and port correlation), falling
  back to HTTP/3 or WebSocket if needed.
- `h3`, `h2`, and `ws`: pin the connection to HTTP/3 MASQUE, multi-lane HTTP/2,
  or HTTP/1.1 `Upgrade: websocket` (`GET /v1/ws`) respectively.

Native HTTP/3 clients wait for the server's
`SETTINGS_ENABLE_CONNECT_PROTOCOL` permission before sending Extended CONNECT
or generating its device proof, run QUIC BBR congestion control with 16 MiB
windows and 4 MiB datagram buffers on both client and server while preserving
exact browser `max_idle_timeout` (`30s`) wire parity, and race family-interleaved
IPv6/IPv4 QUIC candidates with bounded per-IP handshake budgets and anti-DPI
jittered (`9..=15s`) keepalives. Their HTTP/2 fallback uses
two-byte length-prefixed packets over independent `POST /v1/tunnel` streams
instead of one ordered MASQUE stream, limiting a lost outer TCP segment to the
flows assigned to one lane. Their WebSocket rescue mode negotiates TLS with
ALPN `http/1.1` only (preventing CDN HTTP/2 upgrade stripping), performs an
authenticated `GET /v1/ws` handshake, and carries one raw IPv4/IPv6 packet per
binary WebSocket frame. Active probes without valid credentials receive the
gateway's neutral HTML landing page (`200 OK`) or transparent reverse proxy to
`--camouflage-upstream` across HTTP/1.1, HTTP/2, and HTTP/3 without leaking
protocol banners or `Bearer` challenges.

The client sends an ADDRESS_REQUEST capsule for IPv4. The gateway responds with
an ADDRESS_ASSIGN `/32` lease and a ROUTE_ADVERTISEMENT covering IPv4. HTTP/3
IP packets use HTTP Datagrams whose first field is Context ID 0. HTTP/2, and
HTTP/3 peers that do not negotiate Datagrams, carry the same Context-ID-plus-IP
payload in RFC 9297 DATAGRAM capsules.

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

## Gateway routing

The gateway owns one TUN interface for all connected clients. It validates that
the source address of every received IPv4 packet matches the authenticated
lease before writing that packet to TUN. Packets read from TUN are dispatched
by destination address. Duplicate client IDs replace the older session so that
reconnects converge quickly.

Lease reservations remain identity-specific even when inactive. Persistence
failures before file replacement roll back the tentative allocation. A
directory-sync failure after replacement instead retains the committed
reservation and rejects the attempted lease, leaving it inactive until a
successful retry rather than making its address available to another identity.

Linux forwarding and NAT are deliberately outside the daemon. The supplied
setup script makes these changes explicit and reversible. The daemon itself can
run with only access to `/dev/net/tun` plus the configured TCP/UDP port.
Traffic between clients never reaches the kernel: the router delivers a
packet whose destination is another live lease, or a subnet routed to another
device, directly to that session's queue, decrementing its TTL. Before that,
it checks the source (the sender's lease or one of its subnets), whether the
two devices are peers (same account, shared access group, or
`--client-to-client`), and both accounts' allow and deny lists, whose rules
may name protocols and ports for what the sender opens (`porta-server`'s
`policy` module). Packets toward the exit are checked against the sender's
lists; packets sourced from a
subnet may only reach other clients. The kernel forward chain therefore drops
all `porta0`-to-`porta0` traffic.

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

```text
client --MASQUE--> relay: porta0 -> policy route -> porta-up0 --MASQUE--> next hop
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
the token or enrollment on the next hop recovers without a restart. While it
is down, policy routing still selects `porta-up0` and the daemon drops what it
reads, so traffic never falls back to the relay's physical route. The relay's
own traffic, including its tunnel to the next hop, is not policy-routed.

## Transport relays

A [transport relay](deployment.md#transport-relays) is not a gateway: it is
an nftables DNAT and masquerade rule set on another host
(`scripts/relay.sh`) that forwards the tunnel port's TCP and UDP flows to the
gateway unchanged. It holds no tokens or keys and sees only TLS and QUIC.

```text
client --TLS/QUIC to the gateway's name--> relay IP:port --NAT--> gateway
```

A profile with a relay address keeps the gateway's URL. The client dials the
relay for every attempt and reconnect, over HTTP/3 and HTTP/2, while still
sending the gateway's name and verifying its certificate. A relay can
therefore pass traffic along but cannot impersonate the gateway. The client
never falls back to dialing the gateway directly, and its leak guard exempts
only the relay endpoint. A relay reaches one gateway, so a relayed profile
has no backup gateways. The gateway sees every relayed client at the relay's
address, so per-address limits apply to the relay as a whole.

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

- Linux configures the TUN, endpoint escape and full- or split-tunnel routes,
  and systemd-resolved per-link DNS through an exclusively locked recovery
  journal. A split tunnel's guard blocks only the advertised prefixes outside
  the tunnel.
  An owned nftables OUTPUT guard remains installed during reconnect and cleanup
  removes it last. This covers host traffic, not containers or forwarded traffic.
- Windows calls the official Wintun API through a pinned DLL whose SHA-256 is
  verified before loading. The desktop client configures addresses, DNS and
  routes through an embedded PowerShell helper delivered over standard input,
  not a user-writable script file.
  Persistent native WFP filters provide atomic fail-closed protection in an
  owned sublayer without overriding unrelated firewall blocks. The CLI retains
  the same automatic lifecycle by default; `--manual-network` delegates all
  network configuration and leak protection to the operator. The helper
  explicitly sets the Windows IP-interface MTU: Wintun's buffer MTU does not
  configure the OS network stack. MTU/DNS/routes are journaled for retryable
  recovery under administrator-only, high-integrity ProgramData storage that
  rejects reparse points and hard links. A strict directory probe excludes
  preexisting writers until ownership, ACLs and integrity are secured. Lifetime
  guards permit child-file updates but deny renaming the protected directories.
  Rust journal updates use same-directory atomic renames; a failed rename
  leaves the prior recovery journal intact. Guarded reconnects revalidate the
  adapter before restoring its exemption.
- Android uses `VpnService` with the shared native Rust transport. The UDP
  socket is protected from the VPN routing loop and bound to Android's selected
  underlying network. Four-lane HTTP/2 remains an automatic fallback.
  Distribution uses stripped per-ABI APKs so each device downloads only one
  Rust library while retaining the complete HTTP/3 implementation.
  Named server profiles and their tokens are stored locally, with tokens
  encrypted by Android Keystore.

Desktop clients default to automatic HTTP/3 selection with HTTP/2 fallback only
for transport unavailability, never authentication, certificate, or protocol
rejection. Protected reconnects prepare a cached numeric endpoint before dialing
while preserving URL authority and TLS identity. Lease/address/MTU changes
reconfigure networking under the guard; native TUN replacement joins workers
and discards stale queued packets when replacement is required. Initial DNS and authenticated bootstrap are
outside the guard. Recovery journals allow crash restart without physical DNS,
but cannot discover previously unknown hostname addresses while protected.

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

## Native HTTP/2 fallback

The native fallback uses the private media type
`application/x-porta-packets` and two-byte length-prefixed IPv4 packets over
`POST /v1/tunnel`. Clients declare two through four lanes and use independent
HTTP/2 transports so each lane has its own TCP congestion and loss domain.
Lane zero prioritizes DNS, ICMP, TCP acknowledgements, and small control
datagrams. Other flows are pinned across the healthy data lanes. Startup
requires the control lane and one data lane; remaining lanes can join later,
and an interrupted lane reconnects without tearing down healthy siblings.

This reduces, but cannot eliminate, TCP head-of-line blocking or TCP-over-TCP
congestion effects. A reverse proxy that multiplexes logical lanes onto one
backend HTTP/2 connection restores a shared loss domain; the gateway detects
and reports that condition.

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
