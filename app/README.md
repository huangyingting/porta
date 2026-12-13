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
| **Linux** | `app/lib/services/linux_backend.dart` | Unix socket (`/run/porta-client/control.sock`) → `porta-client --daemon` | Root-only `/var/lib/porta-client/profiles.json` | Paste `porta://profile`, manual |
| **Windows** | `app/lib/services/windows_backend.dart` | `dart:ffi` → `porta_windows.dll` (`rust/porta-windows`, Wintun + WFP) | Windows DPAPI + TPM 2.0 (`%ProgramData%\Porta\`) | Paste `porta://profile`, manual |
| **Android** | `app/lib/services/method_channel_backend.dart` | `MethodChannel`/`EventChannel` (`dev.porta/tunnel`, `dev.porta/events`) → `MainActivity.kt` + `TunnelService` + `libporta_android.so` | Android Keystore (`porta-device-auth-v2`) | Camera QR scan, Paste `porta://profile`, manual |
| **iOS** | `app/lib/services/method_channel_backend.dart` | `MethodChannel`/`EventChannel` → `AppDelegate.swift` → `NETunnelProviderManager` + `PortaKit` | Shared App Group Keychain (`dev.porta.token`, `dev.porta.manifest-secret`) | Paste `porta://profile`, URL open, manual |
| **macOS** | `app/lib/services/method_channel_backend.dart` | `MethodChannel`/`EventChannel` → `MainFlutterWindow.swift` → `NETunnelProviderManager` + `PortaKit` | Shared App Group Keychain (`dev.porta.token`, `dev.porta.manifest-secret`) | Paste `porta://profile`, URL open, manual |

## Runtime Invariants & Safety

- **Adaptive phone, tablet & desktop layout (`app/lib/theme/responsive.dart`, `app/lib/screens/home_screen.dart`):**
  Uses Material 3 size classes (`compact` `<720px`, `medium` `720–1079px`,
  `expanded` `>=1080px`). Phones use a bottom `NavigationBar` and modal bottom
  sheet editor; tablets and wide desktop windows switch to a `NavigationRail`
  (extended at `>=1080px`), centered `Dialog` profile editor, two-pane Overview
  dashboard (`StatusHeroCard` + `TrafficCard` alongside Profiles), 2–3 column
  responsive Profiles grid, and a single-row Activity toolbar.
- **Controller lifecycle (`app/lib/state/porta_controller.dart`):** Tracks
  concurrent operations with a reference-counted busy counter so overlapping
  actions never prematurely clear busy state, and guards asynchronous updates
  and `notifyListeners()` against post-`dispose` emissions.
- **Profile editor (`app/lib/widgets/profile_editor_sheet.dart`):** Parses and
  previews `porta://profile?...` links (including manifest/fleet and China
  direct flags), normalizes transport/browser values to prevent dropdown
  crashes on unknown values, validates edits before closing, and surfaces save
  failures inline inside the modal sheet.
- **Windows FFI safety (`rust/porta-windows/src/desktop.rs`, `windows_backend.dart`):**
  Every `extern "C"` entry point is wrapped in `std::panic::catch_unwind` to
  prevent UB across the FFI boundary. `porta_win_destroy` triggers graceful
  disconnect/cleanup and bounds runtime teardown with `shutdown_timeout`. FFI
  symbol loading retries cleanly if initial lookup fails.
- **Linux daemon bridge (`linux_backend.dart`):** Emits traffic chart samples
  only while connected or when bytes transfer (preventing flatline zero-traffic
  samples while disconnected) and wraps log-export I/O failures into structured
  UI errors.
- **Mobile & Apple bridges (`MainActivity.kt`, `AppDelegate.swift`, `MainFlutterWindow.swift`):**
  - Camera QR scanning (`supportsQrScan`) is enabled on Android only; Paste
    setup works identically on all 5 platforms.
  - Android completes or cleans up pending `MethodChannel.Result` callbacks on
    duplicate VPN/QR requests and `onDestroy`, normalizes URI transport values,
    validates tokens, and serializes `EventChannel` emissions on the main thread.
  - iOS and macOS parse full `porta://profile?...` URIs (never leaking tokens
    into `serverAddress` / `serverOrigin`), store optional `manifest_secret`
    values in Keychain (`manifestSecretReference`), preserve fleet/censorship
    fields across edits, report `connectedAt` in ISO-8601 format, and stop any
    other active Porta tunnel before activating a different profile.

## Directory Layout

```text
app/
├── lib/
│   ├── l10n/         English & Simplified Chinese strings
│   ├── models/       Profile, Snapshot, LogEntry, AccountLimits models
│   ├── services/     PortaBackend interface + Linux, Windows, MethodChannel implementations
│   ├── state/        PortaController (ChangeNotifier)
│   ├── theme/        Material 3 Dark/Light design tokens
│   └── widgets/      Status card, Profile cards, ProfileEditorSheet, TrafficChart, Activity view
├── test/             Widget, controller, and backend regression tests
├── android/          Android runner, TunnelService, Keystore, QR scanner, Gradle build
├── ios/              iOS runner & AppDelegate MethodChannel/EventChannel bridge
├── macos/            macOS runner & MainFlutterWindow MethodChannel/EventChannel bridge
├── linux/            Linux GTK 3 runner
└── windows/          Windows Win32 runner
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
