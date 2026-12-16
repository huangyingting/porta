# Porta Documentation

**English** | [简体中文](zh-CN/README.md) · [Quick Start](../README.md)

Welcome to the Porta documentation hub. Guides are organized into four tracks so
end users, server operators, security reviewers, and contributors can jump
straight to the reference they need.

## Documentation Map

### Track 1 — End Users

| Guide | Chinese | What it covers |
| --- | --- | --- |
| [User manual](user-manual.md) | [用户手册](zh-CN/user-manual.md) | Step-by-step onboarding, `porta://profile` single-profile setup, screenshots, troubleshooting, and Mainland China / captive Wi-Fi tips across all 5 platforms. |
| [Client guide](clients.md) | [客户端指南](zh-CN/clients.md) | Deep reference for Linux CLI, Linux desktop, Windows desktop/CLI, Android, iOS, macOS, device identity, hardware attestation, split tunnels, IPv6, and forward proxy usage. |

### Track 2 — Operators & Administrators

| Guide | Chinese | What it covers |
| --- | --- | --- |
| [Production deployment](deployment.md) | [生产部署指南](zh-CN/deployment.md) | One-command installation, Let's Encrypt, federation & keyless regional replicas, signed manifests, cascade & transport relays, split-horizon DNS, egress cost guardrails, and firewall rules. |
| [Administrator guide](admin-guide.md) | [管理员指南](zh-CN/admin-guide.md) | Managing accounts, tokens, device enrollment/approval, quotas, speed limits, roles, 2FA/SSO, and audit logs in Porta Control. |
| [Operations](operations.md) | [运维手册](zh-CN/operations.md) | File locations, Prometheus metrics and alerts, automated backups/restores, zero-downtime `SIGHUP` upgrades, and routine maintenance. |

### Track 3 — Architecture, Protocol & Security

| Guide | Chinese | What it covers |
| --- | --- | --- |
| [Architecture](architecture.md) | [系统架构](zh-CN/architecture.md) | MASQUE `CONNECT-IP` (HTTP/3), multi-lane HTTP/2, WebSocket CDN rescue, automatic MTU selection, browser handshake profiles, unified Flutter client bridges, and global fleet topology. |
| [Endpoint reference](endpoints.md) | [接口参考](zh-CN/endpoints.md) | Public browser routes, tunnel/proxy/manifest/federation endpoints, loopback operations API, and device attestation contracts. |
| [Threat model](threat-model.md) | [威胁模型](zh-CN/threat-model.md) | Protected properties, operator responsibilities, network observability boundaries, and operational limits. |
| [Mobile performance & battery engineering](mobile-performance-and-battery.md) | [移动端省电与性能工程手册](zh-CN/mobile-performance-and-battery.md) | Coordinated keepalives, Android/iOS Smart Idle Standby, zero-probe TLS 1.3 fast wake, 32-packet TUN batching, kernel/wire profiling methodology, and Flutter UI rendering rules. |
| [Security hardening & DPI evasion engineering](security-and-evasion-engineering.md) | [安全加固与 DPI 抗审查工程复盘](zh-CN/security-and-evasion-engineering.md) | Live OpenGFW-verified DPI evasion tiers, ECH, active-probe stealth, `/v1/portal-ticket` fragment auth, keyless federation, and fail-closed security invariants. |

### Track 4 — Developers & Release Engineering

| Guide | Chinese | What it covers |
| --- | --- | --- |
| [Development and releases](development.md) | [开发与发布](zh-CN/development.md) | Repository layout, toolchain requirements, local test/validation matrix, Android signing, browser fingerprinting, fuzzing, and unified CI/CD release workflows. |
| [Cross-platform & CI/CD lessons](engineering-lessons.md) | [跨平台与 CI/CD 踩坑录](zh-CN/engineering-lessons.md) | Real-world Linux/nftables/GLIBC/IPv6 quirks, Windows/Android/Apple bridge fixes, mobile bottom-sheet vs push-page UX guidelines, and GitHub Actions release patterns. |
| [Unified Flutter app (`app/`)](../app/README.md) | — | Cross-platform Flutter UI architecture, native platform bridges (`LinuxSocketBackend`, `WindowsFfiBackend`, `MethodChannelBackend`), and build/test commands. |
| [Apple `PortaKit` (`apple/`)](../apple/README.md) | — | `NEPacketTunnelProvider` extension, Secure Enclave/Keychain identity, `Porta.xcframework`, and App Store / TestFlight distribution. |

## System & Client Architecture

```mermaid
flowchart TB
    UI["Unified Flutter UI (app/lib/)<br/>EN & 简体中文 · Dark/Light · Live Traffic · Quick Setup"]

    subgraph Bridges["Thin Native Platform Bridges (app/lib/services/)"]
        LB["LinuxSocketBackend<br/>dart:io Unix Socket"]
        WB["WindowsFfiBackend<br/>dart:ffi (catch_unwind)"]
        MB["MethodChannelBackend<br/>dev.porta/tunnel & events"]
    end

    subgraph Engines["Native Rust & OS Tunnel Engines"]
        LD["porta-client --daemon<br/>Linux TUN + nftables"]
        WD["porta_windows.dll<br/>Wintun + WFP + DPAPI/TPM"]
        AD["TunnelService + libporta_android.so<br/>Android VpnService + Keystore"]
        AP["PortaKit + libporta.a<br/>NEPacketTunnelProvider + Keychain"]
    end

    UI --> LB --> LD
    UI --> WB --> WD
    UI --> MB --> AD
    UI --> MB --> AP

    GW["Porta Gateway Fleet (rust/porta-server)<br/>HTTP/3 MASQUE · Multi-lane HTTP/2 · WebSocket Rescue"]

    LD --> GW
    WD --> GW
    AD --> GW
    AP --> GW
```

## Client Platform Matrix

All five graphical clients share one unified **Flutter** codebase in `app/`,
wired to platform-native Rust/OS tunnel engines without duplicating UI logic:

| Platform | Interface | Native Bridge & Engine | Secret / Key Storage | Setup Import | Hardware Attestation |
| --- | --- | --- | --- | --- | --- |
| **Linux Desktop** | Flutter (`app/`, responsive + SNI tray) | Unix socket (`/run/porta-client/control.sock`) → `porta-client --daemon` | Root-only `/var/lib/porta-client/profiles.json` + `/var/lib/porta/client-identity.json` (or TPM) | `porta://` deep link (`argv` scrubbed), Paste `porta://profile`, or manual | TPM 2.0 (`--hardware-key`) |
| **Linux CLI** | Terminal (`porta-client`, optional `--local-proxy`) | Native Rust (`tun`, `nftables`, `systemd-resolved`) | `--token-file` / `PORTA_TOKEN` + `0600` identity (or TPM) | `--profile-file` or CLI flags | TPM 2.0 (`--hardware-key`) |
| **Windows (x64 & ARM64)** | Flutter (`app/`, x64 + Win32 tray) + `porta-cli.exe` (x64 & ARM64) | `dart:ffi` (`catch_unwind`) → `porta_windows.dll` (Wintun + WFP) | Windows DPAPI + TPM 2.0 (`%ProgramData%\Porta\`) | `porta://` deep link (`WM_COPYDATA`), Paste `porta://profile`, or manual | TPM 2.0 (TBS) |
| **Android** | Flutter (`app/android/`, phone/tablet + Quick Tile + Always-On) | `MethodChannel`/`EventChannel` → `MainActivity` + `TunnelService` + `libporta_android.so` | Android Keystore (`porta-device-auth-v2`, StrongBox preferred) | Camera QR scan, `porta://` deep link, Paste `porta://profile`, or manual | TEE / StrongBox Key Attestation |
| **iOS & iPadOS** | Flutter (`app/ios/`, phone/tablet + Trusted Wi-Fi) | `MethodChannel`/`EventChannel` → `AppDelegate` / `SceneDelegate` → `NETunnelProviderManager` + `PortaKit` | Shared App Group Keychain (Secure Enclave where available) | Native camera QR scan, `porta://` deep link, Paste `porta://profile`, or manual | Not supported by Apple (no server attestation API) |
| **macOS** | Flutter (`app/macos/`, menu bar tray + Trusted Wi-Fi) | `MethodChannel`/`EventChannel` → `MainFlutterWindow` → `NETunnelProviderManager` + `PortaKit` | Shared App Group Keychain (Secure Enclave where available) | `porta://` deep link, Paste `porta://profile`, or manual | Not supported by Apple (no server attestation API) |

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
├── deploy/                systemd units, nftables/network helpers, Prometheus alerts & Grafana dashboard
├── scripts/               Deployment, backup, porta-doctor.sh self-check, relay, integration & Web VM tests
├── docs/                  Documentation guides and screenshots (this directory)
├── SECURITY.md            Security disclosure policy, invariants & emergency key rotation runbook
├── CHANGELOG.md           Signed release milestone changelog
└── .github/               Unified CI, Release (all 5 platforms), Rolling Deploy, Live diagnostics & actions
```
