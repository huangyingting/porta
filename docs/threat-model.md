# Threat model and operating boundaries

**English** | [简体中文](zh-CN/threat-model.md) · [Documentation Hub](README.md)

## Protected properties

- TLS 1.3 protects HTTP/3 traffic; the TLS configuration also permits the TLS
  version required by HTTP/2 implementations.
- A bearer token hash is checked in constant time before a lease is allocated.
- Native tunnel clients also prove possession of an ECDSA P-256 private key on
  every request. The signature binds the account-token hash, HTTP method and
  path, fingerprint ID, readable name, timestamp, and random nonce. The server
  rejects timestamps outside five minutes and duplicate nonces seen by the
  running process.
- The client registry persists SHA-256 token hashes only; newly generated
  tokens are displayed once to the administrator. Bounded eight-hour client
  browser sessions retain encrypted token material in server memory so the
  authenticated download page can display profile setup. The session key is
  process-local, with client identity and token hash authenticated as binding
  data. A separate admin token protects the loopback management API.
- Shared download invitations encrypt the client token and ID using
  AES-256-GCM, a purpose-separated administrator-derived key, and HTTPS-origin
  binding. They survive restart with the same admin token and remain valid
  until revoked, but are reusable bearer credentials, not public or single-use
  links.
  Client rotation, disable, and deletion are checked on redemption and on
  subsequent authenticated page access. Changing the admin token invalidates
  outstanding invitations.
- The gateway rejects packets whose IPv4 or IPv6 source does not equal the
  session's lease (or one of the device's explicitly assigned subnets),
  preventing one client from spoofing another client address.
- Packet lengths, IP versions, header lengths, total lengths, and destinations
  are validated before packets cross trust boundaries.
- Dynamic gateway manifests (`porta_wire::manifest`) are verified against one or
  more pinned ECDSA P-256 SPKI public keys (`manifest_key`) before any advertised
  gateway origin, dial IP, SNI, thumbprint, or DoH resolver is trusted; optional
  AES-256-GCM encryption (`manifest_secret`) hides gateway fleet topology from
  intermediary CDNs, object storage, and DNS resolvers. Cached manifests on disk
  re-verify their cryptographic signature on load and expire hard after the
  7-day `stale-if-error` blackout window.
- With `--camouflage-upstream` (which requires `--disable-public-portal` so
  proxied decoy content cannot share an origin with authenticated portal/admin
  routes, and stamps `Content-Security-Policy: sandbox`,
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and
  `Referrer-Policy: no-referrer` on every decoy response),
  unauthenticated or invalid-credential requests across HTTP/1.1, HTTP/2,
  HTTP/3, WebSocket upgrades, MASQUE Extended `CONNECT`, attestation routes, and
  federation routes receive decoy upstream responses without leaking `Bearer`
  challenges, method-mismatch status codes, or `X-Porta-*` headers, and
  unauthenticated HTTP `CONNECT` requests receive an empty `404 Not Found` so
  the listener never behaves like an open proxy.
- The direct listener caps accepted TCP and QUIC connections before expensive
  application work. Both transports have per-source connection caps, HTTP/2
  and QUIC stream/window bounds are explicit, and QUIC address validation becomes
  mandatory only when the bounded unvalidated-handshake budget is exhausted.
- Authentication failures and abuse limiters bucket IPv4 sources by `/32` and
  IPv6 sources by `/64` subnet prefix so an attacker rotating addresses within a
  single `/64` allocation cannot evade rate limits. Successful authentication
  refunds its reservation, so established sessions do not consume failure budget.
  Overflow uses fixed shards rather than allocating unbounded attacker-controlled
  state.
- Tokens are accepted through environment variables or the admin UI, never
  through client process arguments, and are never intentionally logged.
- Release hashes are covered by a detached signature. Deployment first verifies
  the signing certificate against the repository pin, then verifies the
  manifest signature, and only then trusts artifact hashes. The same pinned
  certificate identifies official Android release APKs.
- Windows verifies the exact Wintun DLL hash while retaining a non-writable
  handle through library loading. Its privileged recovery state lives in
  administrator-only, high-integrity ProgramData storage that rejects reparse
  points and hard links. The embedded PowerShell helper is delivered over
  standard input instead of a replaceable user-writable script and runs with a
  reconstructed system-only environment.
- The access invitation travels in a URL fragment, which is removed before
  same-origin POST redemption. Pages use no-store, restrictive CSP, and secure
  HttpOnly session cookies. OpenID Connect sign-in flows bind the callback
  `state` to a short-lived `HttpOnly; Secure; SameSite=Lax` browser cookie
  (`porta_oidc_state`) scoped to `/auth/oidc/callback`, verified in constant
  time before consuming the pending state to prevent OIDC Login CSRF. The join
  page uses `Referrer-Policy: same-origin`
  so browsers preserve the POST's Origin for validation; other portal pages use
  `no-referrer`. Neither sends cross-origin referrers. Profile QR payloads contain the
  client token; protect screenshots, downloaded access QR images, copied
  setup text, clipboard history, and messages as credentials. These controls
  do not protect a compromised browser, server process, or recipient device.
- Hardware attestation for Android verifies the key attestation certificate
  chain against Google's attestation roots and revocation list, confirms the
  key was generated in TEE or StrongBox, checks the pinned Porta APK signing
  certificate digest alongside the application package name, and requires a
  hardware-enforced locked bootloader with Verified Boot
  (`deviceLocked == true`, `verifiedBootState == Verified`).

## Operator responsibilities

- Keep the admin listener bound to loopback and access it through an SSH tunnel.
  Use independent random admin and client tokens. Keep `PORTA_ADMIN_TOKEN` as
  a break-glass credential and give each administrator a named account with
  the least role they need, two-factor authentication or single sign-on.
- Protect `/var/lib/porta/admins.json` (password hashes and TOTP secrets) and
  `/var/lib/porta/audit.log`; both are written `0600` for the service user.
- User single sign-on trusts the identity provider to verify emails: anyone
  it signs in with a verified address in an allowed domain gets an account.
  Allow only domains the provider controls. Account tokens in
  `/var/lib/porta/sso-users.json` are encrypted with a key derived from
  `PORTA_ADMIN_TOKEN`, so reading the file alone does not reveal them, but
  anyone with both can.
  Ship the audit log off the host if it must survive a host compromise. The server can obtain its
  certificate from Let's Encrypt or load an externally managed certificate;
  clients validate either through their system trust store.
- When using automatic Let's Encrypt certificates, protect and persist the ACME
  cache directory and expose the challenge listener only as required.
- Keep the daemon unprivileged. It runs as the `porta` user with only network
  capabilities; a compromise can read the TLS key, tokens held in memory, and
  `/var/lib/porta`, and can change network configuration, but cannot write
  configuration, binaries, or the root-only network helper journals.
- Restrict gateway egress, rate-limit the public endpoint, rotate credentials,
  and retain only privacy-appropriate operational logs.
- Apply cloud-edge allow rules and managed DDoS protection where available.
  Deployment owns only Porta's narrowly scoped host nftables tables and does
  not configure the provider firewall.
- Review the NAT script for the host's real external interface. Running a VPN
  gateway can turn a compromised credential into an egress relay.
- Ensure use is permitted by the network owner and applicable law.

## Observable properties

Porta is not undetectable. Native clients open their connections with the
TLS, QUIC, HTTP/2 and HTTP/3 handshakes of Chrome, Edge or Firefox (see
[Client handshakes](architecture.md#client-handshakes)), so the client's
half of a handshake matches a captured browser release. Network operators can
still observe endpoint IPs, the gateway's own handshake and certificate,
connection duration, packet sizes, timing, and traffic volume, and a tunnel's
traffic does not look like browsing: one long-lived connection, or four
parallel HTTP/2 connections, carrying steady two-way packet traffic. Each
profile follows one browser release and drifts as the browser changes until
it is refreshed. Endpoint security software can observe the VPN API, TUN interface,
routes, and process. The project does not include domain fronting,
traffic-shape forgery, or mechanisms intended to defeat an explicit security
policy. Bundled and operator-provided browser landing templates do not
conceal the tunnel from network inspection.

## Operational boundaries

- Client accounts identify administrative access groups, not human users.
  Devices sharing one token have equal network privileges.
- Native clients generate their signing keys locally. The public-key
  fingerprint is the immutable enrollment ID; the normalized Android
  device/model name or Windows/Linux machine name is mutable metadata and may
  reveal a user-chosen label. Duplicate names coexist and renaming does not
  create another enrollment.
- Android Keystore keys are non-exportable through normal APIs and, when an
  account enables `require_hardware`, prove TEE or StrongBox hardware residency
  through verified Google Key Attestation chains checked against Google's
  revocation list. Windows uses machine-bound DPAPI by default and, together
  with Linux `--hardware-key`, proves TPM 2.0 hardware residency via
  `TPM2_MakeCredential` / `TPM2_ActivateCredential` against configured TPM
  vendor roots (`--verify-tpm`). macOS and iOS store profile tokens and `d-...`
  device keys in the shared App Group Keychain (with Secure Enclave isolation
  where available), though Apple does not expose a third-party remote key
  attestation chain for Network Extensions. Linux without `--hardware-key`
  stores a mode-0600 software key, which a privileged local attacker can copy.
  Clearing app data, uninstalling, or deleting an identity file creates a new
  enrollment. Modified clients, compromised endpoints, local privilege, and
  server compromise remain outside the guarantee. Device quotas count enrolled
  keys, not physical chassis.
- TLS SNI overrides (`sni=`) and opt-in DPI evasion (`--evasion auto|aggressive`,
  `--tls-fragment`, `--tls-sni-mode`, `--tls-padding`, `--tls-ech`,
  `--ech-config`, `--quic-evasion`) carry
  explicit operational trade-offs:
  - Leaving evasion at its default (`off`) preserves exact browser JA4, TLS
    record framing, and QUIC Initial framing parity with Chrome/Edge/Firefox.
  - Enabling non-default TLS record fragmentation, RFC 7685 ClientHello padding,
    SNI omission/trailing-dot, or QUIC decoy `CRYPTO` framing intentionally
    alters handshake wire shapes to defeat stateless SNI/DPI matchers, which
    makes the handshake distinguishable from an unmodified stock browser to a
    stateful traffic classifier. Prefer `--evasion auto` so clean paths keep
    unmodified browser handshakes and only blocked endpoints escalate.
  - Enabling RFC 9849 TLS ECH (`--tls-ech auto|require`) encrypts the inner SNI
    behind the ECH public-name outer SNI when an `ECHConfigList` is provided or
    discovered via DoH `HTTPS` RR (`QTYPE=65`). Use `auto` when gradual rollout
    or fallback is acceptable, and `require` when you want strict fail-closed
    protection against ECH stripping or missing DNS `HTTPS` records.
  - `sni=` overrides and `--tls-sni-mode omit` / `trailing_dot` still require
    strict certificate authentication against the system trust store (when the
    certificate covers the verified identity) or an explicit SHA-256 X.509 leaf
    `thumbprint` pin (`thumbprint=`). Never enable `--allow-any-sni` on a
    gateway unless clients authenticate its certificate via matching SANs or a
    pinned leaf `thumbprint`.
  - Portable cross-platform modes (desktop/mobile/unprivileged CLI) exclude
    RFC-violating and raw-socket techniques to avoid fragile middlebox breakage
    and preserve sandbox safety; on Linux, privileged kernel-level TCP packet
    splitting, out-of-order segments, and bad-checksum decoy injection remain
    strictly opt-in via NFQUEUE (`--tcp-evasion`).
- Mainland China direct bypass (`--bypass-china` / `bypass_china=1`), custom
  excluded prefixes (`--exclude-route` / `exclude=`), and custom excluded
  domains (`exclude_domain=` / `exclude_domains=` / `excludeDomains`)
  intentionally route matching destinations directly over the local ISP
  interface outside the VPN tunnel to reduce latency and cloud egress cost.
  Traffic to those excluded IPs is visible to the local network just like
  **Allow local network**, whereas DNS queries continue to travel fail-closed
  inside the encrypted tunnel (and with `--dns-china-upstream`, only a
  privacy-truncated `/24` IPv4 or `/56` IPv6 EDNS Client Subnet prefix is
  shared with the configured domestic resolver). Because domain exclusions are
  resolved via DNS to `/32` and `/128` host bypass routes at connect time,
  domains hosted behind shared CDN anycast IPs may also cause unrelated sites
  sharing the same IP to bypass the tunnel, and DNS rotations take effect on
  the next connection.
- Optional local HTTP `CONNECT` / SOCKS5 proxy listeners (`--local-proxy` /
  `localProxy` on Linux and Windows) enforce explicit defense-in-depth
  boundaries:
  - By default a bare port binds loopback (`127.0.0.1:PORT`) only. Binding a
    non-loopback address (such as `0.0.0.0:1080` for LAN sharing with game
    consoles or Apple TV) exposes an unauthenticated proxy to the attached LAN
    and is rejected fail-closed unless **Allow local network** (`allow_lan`) is
    enabled; desktop IPC (`porta-clientd` / `PortaClient` Service) additionally
    rejects privileged ports below `1024`. Do not bind non-loopback addresses on
    untrusted or public Wi-Fi networks.
  - `LocalProxyGate` refuses new proxy requests (`503` / SOCKS5 `0x02`) while
    disconnected or reconnecting and immediately cancels all live relayed
    streams when the tunnel drops. Proxy sockets follow host OS routing, so
    excluded routes (`--bypass-china`, custom CIDRs/domains) or
    `--manual-network` without routes will follow those OS routes rather than
    forcing traffic into the tunnel.
  - Single-lookup validated dialing blocks loopback (`127.0.0.0/8`, `::1`,
    `::ffff:127.0.0.0/104`), link-local (`169.254.0.0/16`, `fe80::/10`),
    unspecified, multicast, broadcast, and host-assigned interface IPs
    (`getifaddrs` on Unix, adapter bind check on Windows) to prevent LAN-to-host
    SSRF and DNS rebinding, and a single total handshake deadline bounds
    Slowloris slot exhaustion (256 concurrent streams max).
- `porta://profile` deep links embed an account access token (and optional
  `manifest_secret`). All five graphical apps open a confirmation editor
  (auto-expanding **Advanced options** when bypass/relay/evasion flags are
  present) and redact tokens in visible inputs rather than auto-saving. Linux
  scrubs `porta://` arguments from `argv` in `main.cc` before entering GLib so
  tokens do not persist in `/proc/<pid>/cmdline`, and Windows zeros buffered
  `WM_COPYDATA` URIs with `SecureZeroMemory`; however, launching a `porta://`
  URL from a browser on Windows still passes the URI through OS process
  creation, where local process-creation auditing (if enabled) can record it.
- Browser Portal self-service (`GET /portal/api/account` and
  `DELETE /portal/api/devices/{device_id}`) strictly isolates each client
  session to its own `client_id`, enforces same-origin CSRF checks on `DELETE`,
  records `portal.device.forget` audit events, and refuses mutations (`403`) on
  read-only federated replicas. Quota-exhausted or expired accounts with a
  valid enabled token may still read `/portal/api/account` so users can inspect
  why their tunnel stopped, while disabled or rotated tokens are immediately
  revoked (`401`). Under the default `open` enrollment policy, forgetting an
  active device revokes its current session immediately, but if that device
  still holds the account token and auto-reconnects, it can re-enroll a new
  slot unless the administrator rotates the token or switches enrollment to
  `approval` or `closed`.
- Keyless federated replicas mirror account token hashes, public device keys,
  and pre-signed manifests (`mirrored-manifest.json`) without holding the
  manifest ECDSA signing private key or admin credentials. With
  `--federation-proxy-enrollment`, a compromised replica can forward enrollment
  and attestation requests for valid bearer tokens it sees, but still cannot
  forge manifest signatures or extract plaintext account tokens from stored
  SHA-256 hashes.
- Replay nonces are cached only in server memory. After a restart, a captured
  request proof could be replayed until its five-minute timestamp window
  expires. TLS normally prevents network capture; a reverse proxy terminating
  TLS can observe both the bearer token and proof and must be fully trusted.
- With the default `open` enrollment policy, anyone holding an account token
  can enroll new devices up to the device limit. The `approval` and `closed`
  policies make enrollment an administrator decision; approval is keyed by the
  device's public key, not by attested hardware.
- Forward-proxy Basic usernames are ignored, so every proxy client using an
  account token shares one token-only `forward-proxy` enrollment and cannot be
  managed or attributed individually.
- The host input guard limits excessive new packets on Porta's configured
  interface and port. It is not volumetric DDoS protection: traffic still
  reaches the VM, distributed sources can stay below each source limit, and
  cloud-edge filtering remains an operator responsibility.
- The HTTP/2 DATAGRAM-capsule transport inherits TCP head-of-line blocking.
  HTTP/3 uses QUIC Datagrams and therefore does not serialize packet delivery
  on the CONNECT stream, but Datagrams may be lost or reordered.
- Default automatic MTU selection is bounded and authenticated, not continuous
  path-MTU discovery or a guarantee that a path will never change. Lost probes
  cannot raise the interface MTU. A later QUIC payload-limit reduction lowers
  the send budget and uses IPv4 fragmentation or rate-limited DF feedback.
  Non-adapting DF flows have a bounded-state, explicitly reported reliable
  compatibility escape; it retains stream head-of-line blocking. Independent
  bounded writers prevent that backpressure from monopolizing active receive
  processing. None of this repairs a path unable to carry QUIC's minimum UDP
  packet size. Fragmented packets can still be lost or reordered.
- MTU ICMP feedback, in fixed and automatic modes, permits locally sourced
  ingress only on the owned server TUN, using `accept_local=1` and loose
  `rp_filter=2`. Incoming
  client packet sources must still match their authenticated lease. Physical
  interfaces and global reverse-path filtering are not weakened.
- Hardware attestation proves that a device key cannot leave the phone's
  secure hardware or the computer's TPM, not that the device is
  uncompromised: malware on a verified device can still use the key while it
  runs there. It trusts Google's attestation roots and revocation list and
  the TPM vendors' CAs; a vendor's compromised key would let software keys
  pass. Requiring hardware does not stop a stolen account token from
  enrolling another genuine device; combine it with approval of new devices.
- A transport relay forwards the encrypted connection without terminating
  it: it cannot read or change tunnel traffic, and clients still verify the
  gateway's certificate. It does see client addresses, timing and traffic
  volume, and can drop or delay traffic. The gateway sees the relay's
  address instead of the clients'.
- A cascade relay is not an anonymity network. Every hop terminates TLS and
  sees the inner IPv4 packets it forwards, and each relay authenticates to its
  next hop as one device with a stored token and software key. The exit sees
  all relayed clients as that one device. Relay hops limit which public address
  the Internet observes and where traffic exits, not which operators can
  observe it. The upstream interface accepts only replies to relayed flows;
  the next hop cannot use it to reach the relay's host or networks.
- Gateways drop client traffic to link-local addresses, including cloud
  instance metadata, and to gateway host services other than ICMP and DNS
  unless `--client-host-access` is set. Other private networks routed from the
  gateway, such as its cloud VPC, remain reachable by design for remote access;
  restrict them with additional operator firewall rules when not intended.
- Devices of one account reach each other, and accounts that share an access
  group reach each other's devices and subnets. `--client-to-client` makes
  every client of a gateway, across all accounts, a peer. Leave it off unless
  all clients are mutually trusted; client hosts must protect their own
  services from their peers.
- **Allow local network** sends traffic for the attached private networks,
  and their multicast and broadcast, outside the tunnel. On an untrusted
  network, such as public Wi-Fi, that traffic is visible to the network and
  local hosts can reach the device, as without a VPN. Leave the option off
  on profiles used on networks you do not trust.
- On Android, apps a profile keeps outside the tunnel use the device's
  network directly, unprotected and visible to that network.
- **Sign in to network** removes leak protection for up to five minutes, so
  traffic in that time uses the local network directly. Porta reconnects as
  soon as the gateway answers with a certificate the profile trusts; a
  network that fakes the gateway cannot end the pause early or capture the
  tunnel, because the probe verifies the certificate as the tunnel does.
- With `--peer-to-peer`, peers learn each other's public IP addresses and
  traffic between them bypasses the gateway: it is not logged, counted
  toward usage or quotas, or rate limited there. Peers authenticate each
  other only through fingerprints the gateway vouches for, so a compromised
  gateway can impersonate peers either way. Each client drops direct
  packets that are not from the peer's tunnel addresses to its own.
- Backup archives (`porta-backup`, `/var/backups/porta`) hold every gateway
  secret: tokens, TLS and ACME keys, administrator TOTP secrets and a relay's
  device key. They are root-only on the host; encrypt them before they leave
  it, and treat a leaked archive like a leaked admin token.
- `PORTA_FEDERATION_TOKEN` lets its holder download every account's token
  hash, devices and policies from a primary; token hashes are SHA-256 of
  random tokens and cannot be reversed, but treat the federation token like
  the admin token. Replicas trust what the primary serves.
- The built-in resolver reveals device names and addresses only to a
  device's peers, but every name a client looks up is visible to the gateway
  and to the resolvers it forwards to.
- A subnet router exposes its LAN to its peers. Its LAN hosts can initiate
  connections to peers, as with WireGuard `AllowedIPs`; restrict them with
  deny lists or host firewalls. Source validation is relaxed only for the
  router's own assigned subnets.
- Native clients mitigate fallback head-of-line blocking with independent
  HTTP/2 connections, a prioritized control lane, bounded queues, and
  flow-pinned data lanes. Loss can still stall every flow assigned to the
  affected lane, and a reverse proxy can accidentally collapse the lanes onto
  one backend TCP connection.
- Android prefers native HTTP/3 Extended CONNECT through the bundled Rust
  transport. It falls back to the private adaptive multi-lane HTTP/2
  transport when UDP or HTTP/3 is unavailable.
- Android relies on the system trust store and does not offer an insecure TLS
  switch.
- Linux automatic networking uses an owned nftables OUTPUT guard. Windows
  desktop and CLI automatic networking use persistent native WFP filters.
  Protection starts after the initial DNS/authenticated handshake, before route
  installation.
- Guards remain active on reconnect, process crash, and terminal failure.
  Android retains an established VPN in a packet-dropping blocked state after
  a terminal reconnect failure.
  Intentional disconnect/cleanup restores owned networking and removes the
  guard last. A recovery journal is essential; deleting it is not cleanup.
- Linux protection covers the host's network namespace, not forwarded/container
  traffic. Its exact endpoint TCP/UDP exceptions are not process-specific.
  Windows endpoint exceptions are application scoped and forwarding is blocked.
  Neither implementation overrides unrelated firewall blocks.
- Standard CONNECT-IP clients, allowed per account and off by default,
  authenticate with the token alone. For those accounts a stolen token is
  sufficient to connect (as for the forward proxy); device enrollment,
  approval and per-device revocation do not apply to them.
- IPv6 payload is tunneled only with an IPv6 lease and otherwise blocked in
  full tunnels; split tunnels leave untunneled IPv6 on the device's network.
  On the gateway IPv6 leaves only through the physical interface, never a
  named exit or cascade next hop: those devices get no IPv6 address and a
  cascade relay refuses an IPv6 pool. Loopback and narrowly required
  transport/control exceptions remain. Protected retries use cached literal
  endpoints and retain TLS hostname verification; arbitrary DNS changes,
  physical DHCP renewal, and unrestricted network handover are not guaranteed.
- Process-crash persistence is not a blanket boot-time protection guarantee.
  Linux reboot/external nftables removal and Windows early boot/BFE shutdown
  are outside the guarantee, as is administrator tampering. Mocked policy and
  cross-platform builds are not native packet-level leak certification.
- The release signing private key is an offline-sensitive trust root shared
  with Android release signing. Compromise requires rotating the pinned
  certificate and deliberately migrating installed Android applications;
  ordinary release assets and checksums cannot authorize that rotation.
