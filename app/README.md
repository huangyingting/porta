# Porta App (Unified Flutter Client)

`app/` is the single cross-platform **Flutter** graphical client for Porta
across **Linux, Windows, Android, iOS, and macOS**. It renders one shared
bilingual (`en` / `zh-CN`), Dark/Light UI with zero third-party Flutter UI
plugins and communicates with each platform's native Rust/OS tunnel engine over
a thin, strongly-typed backend contract (`app/lib/services/porta_backend.dart`).

## Platform Bridges

```mermaid
flowchart LR
    UI["Flutter UI & PortaController<br/>(app/lib/)"]
    UI --> L["LinuxSocketBackend"] --> LD["porta-client --daemon<br/>(/run/porta-client/control.sock)"]
    UI --> W["WindowsFfiBackend"] --> WD["porta_windows.dll<br/>(Wintun + WFP + DPAPI/TPM)"]
    UI --> M["MethodChannelBackend"] --> AD["Android MainActivity +<br/>TunnelService + libporta_android.so"]
    M --> IOS["iOS AppDelegate +<br/>NETunnelProviderManager + PortaKit"]
    M --> MAC["macOS MainFlutterWindow +<br/>NETunnelProviderManager + PortaKit"]
```

| Platform | Dart Backend | Native Host & Tunnel Engine | Secret / Profile Storage | Setup Import |
| --- | --- | --- | --- | --- |
| **Linux** | `app/lib/services/linux_backend.dart` | Unix socket (`/run/porta-client/control.sock`) → `porta-client --daemon` + GIO D-Bus SNI tray | Root-only `/var/lib/porta-client/profiles.json` | `porta://` deep link (`argv` scrubbed), Paste `porta://profile`, manual |
| **Windows** | `app/lib/services/windows_backend.dart` | `dart:ffi` → `porta_windows.dll` (`rust/porta-windows`, Wintun + WFP) + Win32 tray | Windows DPAPI + TPM 2.0 (`%ProgramData%\Porta\`) | `porta://` deep link (`WM_COPYDATA`), Paste `porta://profile`, manual |
| **Android** | `app/lib/services/method_channel_backend.dart` | `MethodChannel`/`EventChannel` (`dev.porta/tunnel`, `dev.porta/events`) → `MainActivity.kt` + `TunnelService` + `PortaTileService` + `libporta_android.so` | Android Keystore (`porta-device-auth-v2`) | Camera QR scan, `porta://` deep link, Paste `porta://profile`, manual |
| **iOS** | `app/lib/services/method_channel_backend.dart` | `MethodChannel`/`EventChannel` → `AppDelegate.swift` / `SceneDelegate.swift` → `NETunnelProviderManager` + `PortaKit` | Shared App Group Keychain (`dev.porta.token`, `dev.porta.manifest-secret`) | Native camera QR scan, `porta://` deep link, Paste `porta://profile`, manual |
| **macOS** | `app/lib/services/method_channel_backend.dart` | `MethodChannel`/`EventChannel` → `MainFlutterWindow.swift` (`NSStatusItem` tray) → `NETunnelProviderManager` + `PortaKit` | Shared App Group Keychain (`dev.porta.token`, `dev.porta.manifest-secret`) | `porta://` deep link, Paste `porta://profile`, manual |

## Runtime Invariants & Safety

- **Adaptive phone, tablet & desktop layout (`app/lib/theme/responsive.dart`, `app/lib/screens/home_screen.dart`):**
  Uses Material 3 size classes (`compact` `<720px`, `medium` `720–1079px`,
  `expanded` `>=1080px`). Phones use a bottom `NavigationBar` and modal bottom
  sheet editor; tablets and wide desktop windows switch to a `NavigationRail`
  (extended at `>=1080px`), centered `Dialog` profile editor, two-pane Overview
  dashboard (`StatusHeroCard` + `TrafficCard` alongside Profiles), 2–3 column
  responsive Profiles grid, and a single-row Activity toolbar.
- **Controller lifecycle (`app/lib/services/porta_controller.dart`):** Tracks
  concurrent operations with a reference-counted busy counter so overlapping
  actions never prematurely clear busy state, guards asynchronous updates and
  `notifyListeners()` against post-`dispose` emissions, guards
  `checkForUpdates()` against stale in-flight gateway origins, and orchestrates
  async disconnect → wait-for-stopped → save → reconnect during desktop
  `preferGateway()` switches.
- **Services (`app/lib/services/`):**
  - `desktop_tray.dart`: syncs Windows/Linux native trays and receives tray
    toggle actions plus scrubbed desktop deep links (`consumeInitialLink` /
    `deepLink`).
  - `gateway_prober.dart`: probes up to 64 HTTPS gateway origins in concurrent
    batches of 8 (prioritizing the active/selected profile) for the Exits
    picker and diagnostics.
  - `update_checker.dart`: queries the user's own gateway `GET /v1/version`
    with redirects disabled (`followRedirects = false`) and compares semver.
  - `diagnostics.dart`: runs one-tap profile, gateway reachability (with region
    badges), DNS resolution & sinkhole/poisoning checks, and copies or exports
    secret-redacted diagnostic reports.
  - `profile_backup.dart` & `app_lock_service.dart`: passphrase-encrypted
    (PBKDF2-HMAC-SHA256 + Encrypt-then-MAC) `.porta-backup` export/restore
    across all 5 platforms (including Linux daemon & Windows FFI/Service token
    + fleet metadata export) and optional Biometric (`BiometricPrompt` /
    `LAContext`) + salted-PIN App Lock rendered above the root `Navigator`.
  - `app_preferences.dart` & `account_service.dart`: persistent theme/language
    preferences (auto-detecting Simplified Chinese on first launch) and in-app
    self-service Account & Devices management (quota, expiry & one-tap forget
    device via `/portal/api/account` & `DELETE /portal/api/devices/{id}`).
- **Profile editor (`app/lib/widgets/profile_editor_sheet.dart`):** Parses and
  previews `porta://profile?...` links (including manifest/fleet, `allow_lan`,
  `bypass_china`, `exclude`, and `exclude_domain` / `exclude_domains` flags),
  auto-expands **Advanced options** whenever imported bypass/relay/evasion
  settings are present, redacts secrets in visible fields, validates IPv4/IPv6
  CIDRs strictly (`Uri.parseIPv6Address`), splits Apple Trusted Wi-Fi SSIDs on
  newlines only (preserving commas), normalizes dropdown values, and surfaces
  save failures inline inside the modal sheet/dialog.
- **Windows FFI & runner safety (`rust/porta-windows/src/desktop.rs`, `app/windows/runner/`):**
  Every `extern "C"` entry point is wrapped in `std::panic::catch_unwind` to
  prevent UB across the FFI boundary. `porta_win_destroy` triggers graceful
  disconnect/cleanup and bounds runtime teardown with `shutdown_timeout`. The
  Win32 runner allows `TaskbarCreated` and the tray callback through UIPI for
  elevated `porta.exe`, uses `WM_CLOSE` on tray Quit so Flutter runs clean
  teardown, and forwards single-instance `porta://` links via `WM_COPYDATA`
  with startup buffering and `SecureZeroMemory` cleanup.
- **Linux daemon & runner bridge (`linux_backend.dart`, `app/linux/runner/`):**
  Emits traffic chart samples only while connected or when bytes transfer,
  scrubs `porta://` credentials from process `argv` in `main.cc` before
  delivering them over `consumeInitialLink`, watches
  `org.kde.StatusNotifierWatcher` with a `GCancellable`, and serves a GTK SNI
  `ContextMenu` via `gtk_menu_popup_at_rect`.
- **Mobile & Apple bridges (`MainActivity.kt`, `AppDelegate.swift`, `SceneDelegate.swift`, `MainFlutterWindow.swift`):**
  - Native camera QR scanning (`supportsQrScan`) is enabled on both Android
    and iOS/iPadOS (`PortaQrScannerViewController` with serialized
    `AVCaptureSession` start/stop); Paste setup and `porta://` deep links work
    across all 5 platforms without ever auto-saving.
  - Android provides `PortaTileService` (Quick Settings Tile), Always-On VPN
    with `lastActiveProfileId` persistence for `START_STICKY` restarts, per-app
    split tunneling (`listInstalledApps`), and bounded concurrent DNS domain
    bypass resolution.
  - iOS and macOS parse full `porta://profile?...` URIs (including
    `exclude_domain`/`exclude_domains`), forward `UIScene` deep links in
    `SceneDelegate`, store secrets in Keychain (`dev.porta.token`,
    `dev.porta.manifest-secret`), support Trusted Wi-Fi SSIDs
    (`NEOnDemandRuleDisconnect`), report live active gateway origins via
    `TunnelReport.server`, and stop any other active Porta tunnel before
    activating a different profile.

## Directory Layout

```text
app/
├── lib/
│   ├── l10n/         English & Simplified Chinese strings
│   ├── models/       Profile, Snapshot, Diagnostics, AccountLimits, URI parser models
│   ├── screens/      Adaptive HomeScreen (phone / tablet / desktop NavigationRail)
│   ├── services/     PortaController, PortaBackend + Linux/Windows/MethodChannel, Tray, Prober, UpdateChecker, Diagnostics
│   ├── theme/        Material 3 Dark/Light design tokens & responsive layout breakpoints
│   └── widgets/      StatusHeroCard, ProfileCard, ProfileEditorSheet, TrafficCard, ActivityView, DiagnosticsDialog
├── test/             Widget, controller, and backend regression tests
├── android/          Android runner, TunnelService, PortaTileService, Keystore, QR scanner, Gradle build
├── ios/              iOS runner, SceneDelegate & AppDelegate bridge + native QR scanner
├── macos/            macOS runner, NSStatusItem tray & MainFlutterWindow bridge
├── linux/            Linux GTK 3 runner (argv scrubbing + GIO D-Bus SNI tray)
└── windows/          Windows Win32 runner (UIPI-aware tray + WM_COPYDATA single-instance deep links)
```

## Build & Test

```sh
make test-flutter         # flutter pub get, flutter analyze, and flutter test
make build-linux-desktop  # builds bin/porta-desktop release bundle
make android-debug        # builds and tests Android APK + Rust JNI libs
make android              # builds signed per-ABI Android release APKs
make build-apple-apps     # builds iOS and macOS apps on macOS with Xcode
```

See also: [Documentation Hub](../docs/README.md) ·
[Client Guide](../docs/clients.md) ·
[Development & Releases](../docs/development.md) ·
[`PortaKit` (`apple/`)](../apple/README.md)
