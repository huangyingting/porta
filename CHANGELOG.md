# Changelog

All notable production milestones of **Porta** are documented here.
Every release is signed with Porta's pinned offline signing certificate and
verified via `SHA256SUMS.sig`.

## [0.1.95] — Android TLS Revocation False-Positive Fix, Error Display Polish, Dated Client Logs & Optional Apple Release

- **Android TLS Verification (`portamobile.AndroidCertVerifier`):** Replaced
  `rustls-platform-verifier-android`'s blocking cleartext HTTP CRL fallback
  (which mapped any `CertPathValidatorException` on CRL-only Let's Encrypt
  certificates to a false `invalid peer certificate: revoked`, stalled Tokio
  workers during VPN reconnects, and leaked gateway CRL shard URLs in
  cleartext) with a dedicated Android system `X509TrustManagerExtensions`
  verifier (`AndroidCAStore` + `rustls` RFC 6125 hostname verification) that
  validates server-stapled OCSP locally with `NO_FALLBACK` and classifies only
  explicit `BasicReason.REVOKED` / `CertificateRevokedException` as revoked.
- **Error Headline & Overflow Fix Across Clients:** Split Android's raw
  `TunnelService` error strings into concise headlines (`status`) and secondary
  explanations (`detail`) in `MainActivity.kt` / `ConnectionDiagnostics.kt` so
  long connection errors no longer render at 20pt bold or overflow
  `ProfileCard` status pills; added defensive headline/detail splitting, styled
  `12.5pt` alert detail boxes, constrained status pills, and bounded banner
  wrapping across shared Flutter widgets (`StatusHeroCard`, `ProfileCard`,
  `HomeScreen`).
- **Date + Time in Client Tracing Logs:** Updated client activity log
  timestamps from `HH:mm:ss` to `yyyy-MM-dd HH:mm:ss` across Android, iOS,
  macOS, Linux, and Windows for easier multi-day troubleshooting.
- **Optional Non-Blocking Apple CI/Release Builds:** Made `apple` CI and
  Release workflow jobs opt-in (`APPLE_RELEASE_ENABLED=true` /
  `APPLE_CI_ENABLED=true`) and non-blocking for `release.yml`, so GitHub hosted
  macOS arm64 runner capacity timeouts never stall signed Linux, Windows, and
  Android releases.

## [0.1.93] — Security Hardening: Scoped Portal Tickets, Windows Service ACLs & Local Proxy Gates

- **Download-Only `/v1/portal-ticket` & Credential Isolation:** Separated
  `POST /v1/portal-ticket` onto a dedicated `DownloadAccessClaim`
  (`portal-downloads-v1`, containing only `client_id`, `client_name`,
  `token_hash`, and expiry — never the plaintext client token) returning
  `"scope": "downloads"` and redeeming into a 1-hour `PortalRole::DownloadsOnly`
  session restricted to `/portal/downloads` (without setup/QR secrets) and
  `/download/*`, while denying `/portal/api/setup`, `/portal/api/account`, and
  `/portal/api/devices/*` with `403`. Desktop clients (`portal_account.rs`,
  `UpdateChecker`) require `"scope": "downloads"` so unprivileged local IPC
  never leaks legacy full-access links, and `porta-windows/src/service.rs`
  executes `portal_ticket` on `spawn_blocking` to prevent nested `block_on`
  service aborts.
- **Windows Service Install Directory & DLL Hardening:** Hardened
  `scripts/install-windows-service.ps1` to validate non-reparse ancestors,
  privileged owner SIDs, and NTFS write/modify ACLs across the install
  directory and every `.exe`/`.dll` (including Hidden/System binaries) before
  registering `PortaClient` as `LocalSystem`, and hardened
  `porta-client`'s Windows service launcher to validate the install directory
  and pin `porta_windows.dll` (`FILE_READ_DATA` + `FILE_SHARE_READ`) across
  `LoadLibraryExW(..., LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)`.
- **Fail-Closed `localProxy` `allow_lan` Gate & Unprivileged Ports:** Enforced
  `allow_lan` fail-closed on non-loopback `localProxy` binds and rejected
  privileged ports (`< 1024`) over desktop IPC across Linux `porta-clientd`,
  Windows `PortaClient` Service, macOS `MainFlutterWindow.swift`, CLI, Flutter
  `ProfileEditorSheet`, and encrypted `.porta-backup` import.

## [0.1.92] — Platform-Native Selectors, Full Slate Theme Overhaul & Engineering Playbooks

- **Platform-Native Selectors (`PortaSelectField`) (#197):** Replaced all 6 raw
  Material 2 `DropdownButtonFormField` controls in `ProfileEditorSheet`
  (transport, browser fingerprint, DPI evasion, TLS ECH, per-app split mode,
  and On-Demand auto-connect) with a unified `PortaSelectField<T>` that opens a
  native `CupertinoActionSheet` on iOS, a themed draggable Material 3 bottom
  sheet with emerald checkmark highlight on Android/mobile, and a themed rounded
  popup menu on desktop (unfocusing active text inputs cleanly before opening).
- **Complete Porta Slate Theme Overhaul (#197):** Explicitly mapped all
  Material 3 `ColorScheme` `surfaceContainer*` roles to Porta's slate palette
  with `surfaceTint: Colors.transparent` and opaque WCAG-AA emerald containers,
  eliminating M3's muddy sage-green seed tints across dialogs, bottom sheets,
  menus, chips, switches, checkboxes, buttons, inputs (including stateful
  error/focused floating labels), and progress indicators in both light and dark
  modes.
- **Bilingual Engineering Playbooks (#195):** Added three comprehensive English
  & `zh-CN` engineering guides linked from `docs/README.md`:
  `mobile-performance-and-battery.md`, `security-and-evasion-engineering.md`,
  and `engineering-lessons.md`.

## [0.1.91] — Restore Quick Bottom Sheets & Deduplicate China Direct Badge

- **Restore Native Mobile Bottom Sheets (#193):** Restored draggable bottom
  sheets (`showModalBottomSheet`) on compact mobile for the two quick-access
  sheets (**Switch Node** on Connect and **Add / Edit Profile**), while keeping
  secondary Settings and detail screens (**Account & Devices**, **Security &
  Backup**, **Network Diagnostics**, **Share Profile**, **Gateway Exit Nodes**,
  **Per-App Split-Tunnel Picker**, and **Connection Log**) as native full-screen
  pushed pages.
- **Deduplicate China Direct Indicator (#193):** Removed the redundant read-only
  `China Direct` (`大陆直连`) status pill on `StatusHeroCard` whenever the
  interactive one-tap `China Direct` / `Global Mode` toggle chip is present.

## [0.1.90] — Full-Screen Mobile Push Pages, Render/Data-Plane/Standby Fast-Wake & Authenticated Copy-Link

- **Full-Screen Mobile Push Pages (#191):** Replaced all 8 compact-mobile popup
  dialogs and bottom sheets (**Profile Editor**, **Per-App Split-Tunnel Picker**,
  **Account & Devices**, **Security & Backup**, **Network Diagnostics**, **Share
  Profile**, **Gateway Exit Nodes**, and **Active Node Switcher**) with native
  full-screen pushed pages (`CupertinoPageRoute` + opaque `CupertinoNavigationBar`
  on iOS; `MaterialPageRoute` + M3 `AppBar` on Android), matching Connection Log.
  Desktop viewports keep centered dialogs, and destructive actions keep brief
  native confirmation alerts.
- **Flutter UI Rendering & Cold-Start Optimizations (#191):** Decoupled
  `MaterialApp` rebuilds onto dedicated `themeModeNotifier` and
  `appLockedNotifier` listenables (with fail-closed startup sync before daemon
  init), lazy-mounted `IndexedStack` tabs on first visit, wrapped `ProfileCard`
  in `RepaintBoundary`, and replaced colored `Container` wrappers around
  `SwitchListTile` with `Material`.
- **Android Downlink Batching & Smart Idle Standby Fast-Wake (#191):** Added
  32-packet downlink `try_receive()` batch TUN writes in `porta-android` and
  removed redundant uplink `parse_ip()` validation; added zero-probe fast-path
  reconnect (`lastConnectedEndpoint`) when waking from Android Smart Idle Standby
  (leveraging TLS 1.3 session resumption with seamless fallback to full endpoint
  resolution on stale manifest parameters, network change, drain migration, or
  `ACTION_SWITCH_FASTEST`); throttled automatic `/v1/version` checks to 6 hours
  per origin while keeping manual checks and origin switches immediate.
- **Hardened Authenticated Update Copy-Link (#191):** Added explicit
  `Content-Length: 0` on Dart `POST /v1/portal-ticket` calls and added a dedicated
  **Copy Download Link** action on the update banner and Settings view that mints
  and copies the `/join#invite=<ticket>` auto-login URL directly (never copying
  raw persistent tokens on fallback).

## [0.1.89] — Platform-Native Zero-Duplication Client UI, Deep Mobile Battery/Perf & Authenticated Updates

- **Zero-Duplication Platform-Native Client UI (#186):** Eliminated the
  duplicated profile list between Overview and Profiles tabs and cleared mobile
  AppBar clutter. Mobile apps now use clean 3-tab navigation (**Connect** /
  **Profiles** / **Settings**) with native **iOS Cupertino** chrome
  (`CupertinoNavigationBar`, `CupertinoTabBar`, `CupertinoListSection.insetGrouped`,
  `CupertinoSwitch`, `CupertinoAlertDialog`, `CupertinoPageRoute`) and **Android
  Material 3** (Edge-to-Edge system bars, `NavigationBar`, `FloatingActionButton`,
  draggable `ModalBottomSheet`). Desktop uses a unified **Home** / **Activity**
  / **Settings** rail workspace.
- **Android & iOS Deep Battery + Data-Plane Performance (#187):** Disabled
  unconditional server-side 20s QUIC PINGs (`keep_alive_interval(None)`,
  `max_idle_timeout=180s`, H2 keepalive `120s`), coordinated mobile keepalives
  (25–35s active, 120s power-save floor, 3-lane mobile H2), added **Smart Idle
  Standby** on both Android (`Os.pipe` + `Os.poll(-1)`) and iOS (`sleep()`/`wake()`
  + `packetFlow.readPackets` unicast wake), eliminated background 1s stats IPC &
  iOS 1s `receiveBatch` polling, paused Android 30-min manifest fetches while
  screen-off, added in-memory caches for `VpnProfileStore` (avoiding repeated
  AndroidKeyStore TEE decryption) and `ClientLogStore`, introduced zero-`oneshot`
  pipelined `send_bytes_pipelined` + 32-packet Android TUN batching + single-alloc
  iOS `porta_send_batch`, isolated Flutter 1s updates to `ValueNotifier` +
  `RepaintBoundary`, and added `scripts/profile-android-battery.sh`.
- **One-Tap Authenticated In-App Update Downloads (#188):** Added `POST /v1/portal-ticket`
  on `porta-server` (Bearer client-token authenticated, AbuseGuard-protected,
  15-minute expiring `/join#invite=<ticket>` URL) and wired all 5 platforms
  (including privileged Linux/Windows daemon IPC) to open `/portal/downloads`
  already signed in on tap.

## [0.1.88] — `dev → main` Promotion Flow & Unified 4-Workflow Release Pipeline

- **Branch & Workflow Consolidation:** Renamed the development branch from
  `rust` to `dev` (keeping only `main`, `dev`, and archived `golang`) and
  retargeted `.github/dependabot.yml` to `dev` while keeping `main` strictly
  protected (`PR required`).
- **Smart-Layer CI & Rolling Release PR:** Added path-based layer detection on
  `dev` pushes/PRs (always running the full 9-job matrix on `dev → main` PRs
  and `main` pushes) plus `sync-dev-release-pr` to automatically create and
  update the rolling `dev → main` Release PR.
- **Unified Apple Release & Reusable Deploy:** Merged `apple-release.yml` into
  `.github/workflows/release.yml` so every signed Release includes
  `porta-macos-arm64.dmg` and `porta-ios-arm64-unsigned.ipa` (plus opt-in
  post-publish App Store Connect upload via `APPLE_APP_STORE_UPLOAD=true` and
  reusable `deploy.yml` rolling rollout via `FLEET_DEPLOY_ENABLED=true`).
- **Workflow Hygiene Guardrail:** Fixed YAML block-scalar heredoc indentation
  in `.github/workflows/deploy.yml` and added `test_all_workflows_have_valid_yaml_and_bash_syntax`
  to `scripts/test_automation.py`.

## [0.1.87] — CI/CD, Testing & Documentation Governance

- **CI Hardening (#179):** Deduplicated PR vs `main` push CI runs (cutting PR
  runner usage in half while keeping `Rust PR required`), added explicit
  `timeout-minutes` across all jobs, added `install-windows-service.ps1`
  PowerShell syntax checks, added Android NDK `porta-android` `clippy -D warnings`,
  and wired Node VM Web UI test suites directly into `make test-server-web`.
- **CD & Release Pipeline (#180):** Bundled `scripts/porta-doctor.sh` and
  `deploy/grafana/porta-dashboard.json` into `porta-deploy.tar.gz`, streamlined
  release re-verification, and added manual protected rolling deployment
  workflow `.github/workflows/deploy.yml` with pinned signature verification
  and per-node `porta-doctor.sh` gating.
- **Test Coverage (#181):** Added `scripts/tests/admin_web_ui.cjs` (testing
  `web-prefs.js` and `admin.js`), extended `scripts/test-admin-identity.sh` for
  Wave-6 ops endpoints and `porta-doctor.sh`, added cross-rotation audit chain
  and alert-webhook cooldown unit tests, added `ws` to `.github/workflows/live.yml`,
  and added the `profile_uris` libFuzzer target in `rust/fuzz`.
- **Documentation Governance (#182):** Synchronized EN and `zh-CN` reference
  docs (`endpoints`, `admin-guide`, `deployment`, `development`, `README`) with
  Waves 3–6 and added root `SECURITY.md` and `CHANGELOG.md`.

## [0.1.86] — Production Observability, Analytics, Chained Audit & Alert Webhooks

- **Tracing & Process Gauges (#173):** Per-request `req_id` / `X-Request-Id`
  (suppressed under camouflage and CDN-cacheable responses), structured slow/5xx
  WARN logs, HTTP request latency histograms, and Linux process RSS/FD/uptime
  gauges.
- **Zero-Knowledge Analytics (#174):** Lock-free hot-path byte accounting folded
  into 24h/30d `AnalyticsStore`, accurate per-transport metrics (`h3`/`h2`/`ws`/
  `proxy`), disconnect reasons, session duration histograms, granular auth denial
  reasons, `GET /api/analytics`, and built-in SVG **Analytics** tab in Porta
  Control.
- **Tamper-Evident Audit & Security Posture (#175):** Continuous SHA-256
  hash-chained `AuditLog`, non-blocking `GET /api/audit/verify` &
  `GET /api/security`, Admin Security Posture scorecard, and HSTS on HTTPS web
  responses.
- **Real-Time Alert Webhooks (#176):** `--alert-webhook-url` /
  `PORTA_ALERT_WEBHOOK_URL` with pinned single-resolution SSRF protection,
  `error.without_url()` log hygiene, HMAC-SHA256 signing, cooldown dedup,
  break-glass/abuse hooks, and a 5-minute ops watchdog.
- **Production Ops Suite (#177):** `deploy/grafana/porta-dashboard.json`,
  expanded `deploy/prometheus/porta-alerts.yml` (including
  `PortaTransportFallbackSpike`), `scripts/porta-doctor.sh`, and operations docs.

## [0.1.85] — Strict-CSP Bilingual Admin & User Portal UX Overhaul

- **Web Security (#167):** Extracted `/assets/admin.js` (authenticated on public
  portal), enforced strict `script-src 'self'` CSP and `Permissions-Policy`,
  moved portal setup secrets to on-demand `POST /portal/api/setup` with 30s
  auto-re-mask, added expired-session detection & idle modal clearing, and
  enforced backend replica read-only on `usage/reset`.
- **Localization & Theme (#168):** Shared `/assets/web-prefs.js` with auto
  Simplified Chinese detection, `EN / 中文` switcher, and Light/Dark mode across
  all web pages.
- **User Portal & Admin Ops (#169–#171):** One-tap `Open in Porta`, smart OS
  download recommendations, Safari-safe `ClipboardItem` copy & `PORTA_PROFILE`
  CLI snippets, Admin multi-select bulk actions, Audit Log filters, Pending
  Approvals queue, Replica read-only + Open Primary Console link, row overflow
  menus, inline quota bars, keyboard shortcuts, and Fleet replica health card.

## [0.1.84] — High-Frequency Daily UX, Desktop Tray Switchers & Sleep/Wake

- Rich macOS/Windows/Linux system tray quick switchers with App Lock redaction
  (#158), Admin batch provisioning & CSV export (#159), privileged in-app
  Account & Devices self-service (#160), privileged encrypted `.porta-backup` &
  profile sharing (#161), cross-platform `CLOCK_BOOTTIME` sleep/wake tunnel
  recovery (#162), profile duplicate/search & Captive Portal launch (#163), and
  persistent UI preferences + Overview quick controls (#164).

## [0.1.83] — Mobile & Data-Plane Performance Wave

- Zero-alloc `BytesMut` TUN read pools, Linux `IFF_MULTI_QUEUE`, high-BDP UDP
  tuning (#155), zero-copy Android direct Rust `AsyncFd` TUN pump & Apple
  batched C-ABI (#151), adaptive mobile power-save keepalives (#150), live
  Wi-Fi ↔ 5G QUIC connection migration (#154), wildcard DNS-snooped split
  routing & AdGuard Safe-DNS blocklist (#153), Android widget/per-app China
  preset (#148), Apple `strictLeakGuard`/On-Demand/WidgetKit (#149), and
  Diagnostics + Biometric/PIN App Lock + `.porta-backup` (#152).
