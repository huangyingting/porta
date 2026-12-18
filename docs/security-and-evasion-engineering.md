# Security Hardening & DPI Evasion Engineering

**English** | [简体中文](zh-CN/security-and-evasion-engineering.md) · [Documentation Hub](README.md)

This playbook records the security invariants, active-probe stealth design,
CircumVolve-inspired DPI evasion architecture, and real-world vulnerability
classes caught and permanently eliminated during Porta's multi-round audits.

---

## 1. Multi-Tier Adaptive DPI Evasion (Validated Against Live OpenGFW)

Censorship systems inspect handshakes across both TCP/TLS and UDP/QUIC while
also actively probing suspected servers. Porta separates evasion into **four
composable tiers**, validated end-to-end against an isolated OpenGFW Docker
router in CI (`make test-opengfw`):

```mermaid
flowchart LR
    T0["Tier 0: Browser-Native Baseline<br/>Chrome / Firefox / Edge TLS & QUIC fingerprints"]
    T1["Tier 1: Automatic Escalation<br/>ClientHello SNI fragmentation + inter-fragment pacing<br/>FQDN trailing-dot SNI -> Hex-Punycode SNI"]
    T2["Tier 2: QUIC Initial & ECH<br/>Bounded leading decoy CRYPTO frame + ACK(0) tolerance<br/>TLS ECH via HTTPS RR (DoH) or manifest ech_config"]
    T3["Tier 3: Kernel NFQUEUE TCP Evasion (Linux)<br/>Pure-Rust Netlink NFQUEUE mid-SNI segmentation<br/>+ bad-checksum decoy packet injection"]

    T0 -->|DPI reset / timeout| T1
    T1 -->|Still blocked| T2
    T2 -->|Aggressive / Linux daemon| T3
```

### Non-Obvious DPI Lessons Learned the Hard Way

1. **Preserve browser fingerprints by default; escalate *only* on DPI signals.**
   Applying exotic framing unconditionally creates a distinct meta-fingerprint.
   Porta's `auto` mode starts with authentic browser handshakes and climbs an
   escalation ladder (`evasion.rs`, `failover.rs`) only when the classifier
   detects non-certificate DPI interference (TCP RST mid-handshake, silent
   stall), *never* downgrading on TLS certificate verification failures (which
   could indicate MITM interception!).
2. **ECH (`tls_ech`) and SNI mutation are mutually exclusive.**
   When Encrypted ClientHello (ECH) is active, the outer SNI must remain the
   authentic public cover name. Our `effective_tls_evasion()` guard explicitly
   disables trailing-dot / Hex-Punycode SNI rewriting whenever ECH is active.
3. **Vendored `rustls` trailing-dot SNI observation:**
   Upstream `rustls` normalizes trailing dots out of `server_name()` before the
   application sees it. Observing trailing-dot SNI evasion telemetry on
   `porta-server` required an explicit hook in vendored `rustls` so Prometheus
   metrics accurately count evasion usage without loosening certificate hostname
   validation.
4. **QUIC PQ multi-packet Initials & OpenGFW:**
   Post-quantum hybrid key exchange (`X25519MLKEM768`) pushes a browser-like
   QUIC `Initial` across two UDP datagrams. In live OpenGFW testing,
   decoy/padding framing must respect the minimum 1200-byte RFC 9000 Initial
   padding invariant *and* stay under IPv6's 1280-byte MTU ceiling so neither
   middleboxes nor peer links drop the handshake.
5. **Pure-Rust Linux NFQUEUE without C `libnetfilter_queue`:**
   Implementing the Netlink NFQUEUE codec in pure Rust (`tcp_evasion.rs`)
   eliminated native C shared-library link dependencies across Linux distros,
   strictly guards against segmenting a `SYN` packet carrying payload into
   duplicate `SYN`s, and drops only targeted inbound RST injections without
   touching unrelated flows or legitimate `FIN` packets.

---

## 2. Active-Probe Stealth & Camouflage Invariants

A censor probing `https://<gateway>` without a valid credential must observe an
indistinguishable HTTPS service:

- **Zero unauthenticated protocol tells:** Tunnel endpoints (`CONNECT-IP`, H2
  lanes, WS upgrades) return decoy/camouflaged responses or generic errors to
  unauthenticated probes.
- **Anti-poisoning DoH & LKG resilience:**
  - Queries uncensored global DoH resolvers first with staggered racing
    (defeating blackholed primaries without penalizing cancelled peers).
  - Evicts fake unicast / sinkhole (`127.0.0.1`, bogons) system DNS answers so
    poisoned entries are never resurrected from stale cache.
  - Persists a **Last-Known-Good (LKG)** endpoint cache and inline signed
    manifest seed so cold boots survive total DNS blackouts while enforcing
    monotonic manifest sequence floors against rollback attacks.
- **Strict external URL & proxy sanitization:**
  - `PortaBackend.parseSafeExternalHttpUri` rejects authority-less URIs
    (`http:calc.exe`), embedded `user:pass@` credentials, and CRLF injection.
  - `PortaController.formatProxyEnvCommand` validates `--local-proxy` bind
    specs before generating shell/PowerShell export snippets (blocking command
    injection) and refuses host-local SSRF targets inside `local_proxy.rs`.

---

## 3. Authenticated Update Downloads (`POST /v1/portal-ticket`): Zero-Leak UX

Users clicking **Download Update** or **Copy Download Link** inside the client
should land directly inside `/portal/downloads` without typing a token — **without**
ever leaking a long-lived Bearer token into browser history, server access logs,
or the clipboard.

### Security Design (`rust/porta-server/src/web/portal.rs`, `app/lib/services/update_checker.dart`)

1. **Short-lived, download-only ticket minting:** Authenticated clients call
   `POST /v1/portal-ticket` with `Authorization: Bearer <client-token>` and
   explicit `Content-Length: 0` (avoiding `Transfer-Encoding: chunked` on empty
   POST bodies behind reverse proxies). The server seals a domain-separated
   `DownloadAccessClaim` (`"portal-downloads-v1"`, containing only `client_id`,
   `client_name`, `token_hash`, and expiry — never the plaintext token) and
   returns `"scope": "downloads"`. Redeeming it creates a `DownloadsOnly`
   session allowed strictly on `/portal/downloads` (without QR/setup secrets)
   and `/download/*`, returning `403` on `/portal/api/setup`,
   `/portal/api/account`, and `/portal/api/devices/*`. Desktop daemons and
   clients refuse responses missing `"scope": "downloads"` so legacy servers
   cannot break desktop credential isolation.
2. **Fragment-only delivery (`/join#invite=<ticket>`):**
   - Tickets expire in **15 minutes** (`PORTAL_TICKET_TTL_SECS = 900`), are
     rate-limited by `AbuseGuard`, and are redeemed exclusively via the URL
     **fragment** (`#invite=...`), which browsers never transmit in HTTP
     request lines or `Referer` headers.
   - `UpdateChecker.requestPortalDownloadUrl()` strictly validates that the
     returned URL matches the exact same `https` scheme, host, port, path
     `/join`, zero query params, and `#invite=...` fragment before opening or
     copying it.
3. **Cross-gateway token isolation:** `_resolvePortalCredentials(profile)`
   always binds a profile's token to **its own** gateway origin (never sending
   Profile A's token to Profile B's active connected server).
4. **Safe fallback on Copy Link:** If an older gateway lacks
   `/v1/portal-ticket`, **Download Update** opens `/access` and copies the token
   for immediate paste, whereas **Copy Download Link** copies **only** the
   `/access` URL (never silently substituting a persistent raw Bearer token into
   the user's clipboard!).

---

## 4. Fail-Closed Security Invariants Across Server, Fleet & Client

Every critical security boundary in Porta is designed **fail-closed** and backed
by regression tests:

| Boundary | Fail-Closed Invariant | What Would Break Without It |
| --- | --- | --- |
| **App Lock startup (`PortaController`)** | `appLockedNotifier.value` is initialized in the constructor and synced immediately after `_appLock.load()` — *before* `await backend.initialize()`. | If the desktop daemon is stopped/restarting when the app launches, a thrown `PortaBackendException` would skip post-init sync and render `HomeScreen` unlocked. |
| **Linux/Windows route recovery journals** | Empty, corrupt, or unowned recovery journals refuse to mutate host routing/firewall tables (`recovery_tests`). | A tampered or truncated journal could delete unrelated host routes or drop nftables/WFP protection. |
| **Keyless multi-region federation** | Regional edge replicas (`porta-jp`, `porta-hk`) mirror signed account state from primary (`porta-sg`) without holding admin or manifest-signing private keys, and proxy device enrollment/forget mutations back to primary. | Compromising one regional VPS cannot mint accounts, forge fleet manifests, or hijack the global control plane. |
| **Chained SHA-256 audit log** | Admin & auth mutations append to a hash-chained JSONL audit log verified by `porta-doctor.sh` (with write-failure counters exposed to Prometheus). | Silent audit truncation or tampering would go undetected during incident response. |
| **Strict-CSP Admin & User Portal** | Zero inline `<script>` / `unsafe-inline`, HttpOnly/SameSite session cookies, `bfcache` cleanup on logout, and client-side QR/URL strict scheme validation (15 invalid vectors tested in `profile_qr_ui.cjs`). | Reflected XSS or crafted `javascript:`/`data:` QR payloads could steal admin or portal sessions. |
| **Hardware-backed device identity** | TPM 2.0 (Linux/Windows TBS) and Android StrongBox/TEE key attestation bind device proofs cryptographically to `(token, method, path)` (`device::tests::proof_binds_token_method_and_path`). | Stolen bearer tokens alone cannot enroll unauthorized devices on attestation-enforced accounts. |
| **Offline-signed releases (`SHA256SUMS.sig`)** | Every release manifest and APK signer is verified against Porta's pinned certificate fingerprint before `deploy.sh` or `updater.rs` touches live binaries; failed signature/checksum checks leave the running service untouched. | Compromised mirror or transient download corruption could replace gateway or client binaries. |
