# Porta Documentation

Welcome to the Porta documentation hub. Guides are organized by role so end
users, server operators, security reviewers, and contributors can jump straight
to the reference they need.

## Documentation Map

### End Users

| Guide | What it covers |
| --- | --- |
| [User manual](user-manual.md) | Step-by-step onboarding, `porta://profile` single-profile setup, screenshots, troubleshooting, and Mainland China / captive Wi-Fi tips across all 5 platforms. |
| [Client guide](clients.md) | Deep reference for Linux CLI, Linux desktop, Windows desktop/CLI, Android, iOS, macOS, device identity, hardware attestation, split tunnels, IPv6, and forward proxy usage. |

### Operators & Administrators

| Guide | What it covers |
| --- | --- |
| [Production deployment](deployment.md) | One-command installation, Let's Encrypt, federation & keyless regional replicas, signed manifests, cascade & transport relays, split-horizon DNS, egress cost guardrails, and firewall rules. |
| [Administrator guide](admin-guide.md) | Managing accounts, tokens, device enrollment/approval, quotas, speed limits, roles, 2FA/SSO, and audit logs in Porta Control. |
| [Operations](operations.md) | File locations, Prometheus metrics and alerts, automated backups/restores, zero-downtime `SIGHUP` upgrades, and routine maintenance. |

### Architecture, Protocol & Security

| Guide | What it covers |
| --- | --- |
| [Architecture](architecture.md) | MASQUE `CONNECT-IP` (HTTP/3), multi-lane HTTP/2, WebSocket CDN rescue, automatic MTU selection, browser handshake profiles, unified Flutter client bridges, and global fleet topology. |
| [Endpoint reference](endpoints.md) | Public browser routes, tunnel/proxy/manifest/federation endpoints, loopback operations API, and device attestation contracts. |
| [Threat model](threat-model.md) | Protected properties, operator responsibilities, network observability boundaries, and operational limits. |

### Developers & Release Engineering

| Guide | What it covers |
| --- | --- |
| [Development and releases](development.md) | Repository layout, toolchain requirements, local test/validation matrix, Android signing, browser fingerprinting, fuzzing, and unified CI/CD release workflows. |
| [Unified Flutter app (`app/`)](../app/README.md) | Cross-platform Flutter UI architecture, native platform bridges (`LinuxSocketBackend`, `WindowsFfiBackend`, `MethodChannelBackend`), and build/test commands. |
| [Apple `PortaKit` (`apple/`)](../apple/README.md) | `NEPacketTunnelProvider` extension, Secure Enclave/Keychain identity, `Porta.xcframework`, and App Store / TestFlight distribution. |

## Client Platform Matrix

All five graphical clients share one unified **Flutter** codebase in `app/`,
wired to platform-native Rust/OS tunnel engines without duplicating UI logic:

| Platform | Interface | Native Bridge & Engine | Secret / Key Storage | Setup Import | Hardware Attestation |
| --- | --- | --- | --- | --- | --- |
| **Linux Desktop** | Flutter (`app/`) | Unix socket (`/run/porta-client/control.sock`) → `porta-client --daemon` | Root-only `/var/lib/porta-client/profiles.json` + `/var/lib/porta/client-identity.json` (or TPM) | Paste `porta://profile` or manual | TPM 2.0 (`--hardware-key`) |
| **Linux CLI** | Terminal (`porta-client`) | Native Rust (`tun`, `nftables`, `systemd-resolved`) | `--token-file` / `PORTA_TOKEN` + `0600` identity (or TPM) | `--profile-file` or CLI flags | TPM 2.0 (`--hardware-key`) |
| **Windows** | Flutter (`app/`) + `porta-cli.exe` | `dart:ffi` (`catch_unwind`) → `porta_windows.dll` (Wintun + WFP) | Windows DPAPI + TPM 2.0 (`%ProgramData%\Porta\`) | Paste `porta://profile` or manual | TPM 2.0 (TBS) |
| **Android** | Flutter (`app/android/`) | `MethodChannel`/`EventChannel` → `MainActivity` + `TunnelService` + `libporta_android.so` | Android Keystore (`porta-device-auth-v2`, StrongBox preferred) | Camera QR scan, Paste `porta://profile`, or manual | TEE / StrongBox Key Attestation |
| **iOS & iPadOS** | Flutter (`app/ios/`) | `MethodChannel`/`EventChannel` → `AppDelegate` → `NETunnelProviderManager` + `PortaKit` | Shared App Group Keychain (Secure Enclave where available) | Paste `porta://profile`, URL open, or manual | Not supported by Apple |
| **macOS** | Flutter (`app/macos/`) | `MethodChannel`/`EventChannel` → `MainFlutterWindow` → `NETunnelProviderManager` + `PortaKit` | Shared App Group Keychain (Secure Enclave where available) | Paste `porta://profile`, URL open, or manual | Not supported by Apple |

## Repository Structure

```text
porta/
├── app/                   Unified Flutter client (Linux, Windows, Android, iOS, macOS)
│   ├── lib/               Shared Dart UI, controller, models, localization (EN / zh-CN), backends
│   ├── test/              Flutter widget, controller, and backend unit tests
│   ├── android/           Android Flutter host, VpnService, Keystore, QR scanner, Gradle signing
│   ├── ios/               iOS Flutter host + NETunnelProviderManager / Keychain bridge
│   ├── macos/             macOS Flutter host + NETunnelProviderManager / Keychain bridge
│   ├── linux/             Linux GTK 3 Flutter desktop runner
│   └── windows/           Windows Win32 Flutter desktop runner
├── apple/                 PortaKit Swift package & NEPacketTunnelProvider extension
├── rust/                  Rust workspace (single source of truth for server & tunnel engines)
│   ├── porta-server/      Gateway daemon, MASQUE/H2/WS server, admin UI, federation, DNS, policy
│   ├── porta-client/      Core tunnel client, Linux CLI/daemon, DoH, manifests, browser profiles
│   ├── porta-wire/        Shared wire protocol, capsules, manifests, IPv4/IPv6 MTU & MSS helpers
│   ├── porta-windows/     Windows C-ABI FFI engine (porta_windows.dll: Wintun, WFP, DPAPI, TPM)
│   ├── porta-windows-package/ Windows ZIP packager & Wintun verifier
│   ├── porta-android/     Android JNI native library (libporta_android.so)
│   ├── porta-apple/       Apple C-ABI static library (libporta.a / Porta.xcframework)
│   ├── porta-keygen/      Offline manifest signing, encryption, DNS chunking & key tools
│   ├── porta-loadgen/     Benchmark traffic generator
│   └── fuzz/              Nightly libFuzzer targets for network parsers
├── deploy/                systemd units, nftables/network helpers, Prometheus alert rules
├── scripts/               Deployment, backup, relay, integration tests, and automation test suite
├── docs/                  Documentation guides and screenshots (this directory)
└── .github/               Unified CI, Release, Apple Release, Live diagnostics & composite actions
```
