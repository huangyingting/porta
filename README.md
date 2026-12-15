# Porta

**English** | [简体中文](README.zh-CN.md)

Porta is a dual-stack (IPv4 + IPv6) VPN and authenticated HTTPS forward proxy
built on MASQUE `CONNECT-IP`. One gateway serves **HTTP/3 over QUIC/UDP**,
**multi-lane HTTP/2 over TCP**, and **CDN-compatible RFC 6455 WebSocket rescue**
on the same port—paired with a unified **Flutter** client ([`app/`](app/README.md))
and native Rust/OS tunnel engines across **Windows, Linux, Android, macOS, and
iOS** ([`PortaKit`](apple/README.md)).

<p>
<img src="docs/images/desktop-connected.png" alt="Porta for Windows and Linux Desktop, connected" height="340">
<img src="docs/images/android-connected.png" alt="Porta for Android, connected" height="340">
<img src="docs/images/ios-connected.png" alt="Porta for iOS, connected" height="340">
</p>

## Architecture at a Glance

```mermaid
flowchart LR
    subgraph Clients["Unified Clients (Flutter + CLI)"]
        direction TB
        Desktop["Windows / Linux Desktop & CLI"]
        Mobile["Android / iOS / macOS"]
        Proxy["HTTPS Forward Proxy"]
    end

    subgraph Transports["Single-Port Multi-Transport"]
        H3["HTTP/3 MASQUE (UDP/QUIC)"]
        H2["Multi-Lane HTTP/2 (TCP)"]
        WS["WebSocket Rescue (CDN/WAF)"]
    end

    Relay["Optional Transport / Cascade Relay"]

    subgraph Gateway["Porta Gateway (Rust)"]
        Listener["Camouflaged Listener + Auth"]
        Router["Split-Horizon DNS + Peer Router"]
        Tun["Linux TUN (BBR + MSS + NAT)"]
        Listener --> Router --> Tun
    end

    Net(("Internet / Private Subnets"))

    Clients --> Transports
    Transports --> Relay --> Listener
    Transports --> Listener
    Tun --> Net
```

## Key Capabilities

- **Resilient multi-transport tunnels:** automatic HTTP/3 MASQUE → multi-lane
  HTTP/2 → WebSocket rescue, browser-captured TLS/QUIC/H2/H3 handshakes
  (Chrome, Edge, Firefox), automatic MTU selection, inner TCP MSS clamping, and
  HTTPS forward proxy.
- **Single-profile global routing & censorship resistance:** signed &
  AES-256-GCM encrypted gateway manifests (`https://`, `dns:` TXT over DoH,
  `inline:` cold-boot seeds, in-tunnel gossip), anti-poisoning DoH + Happy
  Eyeballs v2 + NAT64, active-probe camouflage (`--camouflage-upstream`), TLS
  SNI cloaking + leaf thumbprint pinning, opt-in RFC-compatible DPI evasion
  (`--evasion off|auto|aggressive` with paced TLS `ClientHello` record
  fragmentation, SNI modes, RFC 7685 padding, RFC 9849 TLS ECH with DoH `HTTPS`
  RR discovery, QUIC decoy `CRYPTO` frames, and live evasion telemetry), and
  Mainland China direct bypass (`--bypass-china`).
- **Unified clients across 5 platforms (phones, tablets & desktops):** shared
  adaptive Material 3 Flutter UI in `app/` wired to native engines (Wintun/WFP
  on Windows x64 + ARM64 CLI/FFI, `porta-client --daemon` on Linux,
  `VpnService`/JNI with zero-copy Rust `AsyncFd` TUN pump on Android,
  `PortaKit`/`NEPacketTunnelProvider` with batched C-ABI & 50 MiB iOS memory
  profile on iOS, iPadOS & macOS) with rich system trays (macOS menu bar,
  Windows tray, Linux SNI tray with App Lock redaction), live Wi-Fi ↔ 5G QUIC
  connection migration, cross-platform laptop sleep/wake instant recovery,
  adaptive mobile power-saving keepalives, Biometric/PIN App Lock, encrypted
  `.porta-backup` export/restore, in-app self-service Account & Devices center,
  Android Quick Settings Tile, home widget & Always-On VPN, Apple Trusted Wi-Fi
  SSIDs & WidgetKit, `porta://` deep links & sharing, native camera QR scanning,
  custom CIDR/wildcard domain bypass & Android per-app split tunneling,
  one-tap Global / China Direct toggle, active-exit RTT probing & Fastest Exit
  switching, optional local HTTP `CONNECT`/SOCKS5 proxy + proxy-env copy,
  one-tap Network Diagnostics & Captive Portal browser launch, in-app update
  notices, fail-closed leak protection, and persistent English / Simplified
  Chinese & Light/Dark preferences.
- **Fleet governance, observability, self-service & operations:** per-device
  ECDSA P-256 keys, TPM 2.0 & Android Key Attestation, OIDC SSO, strict-CSP
  bilingual Light/Dark **Porta Control** & user portal (on-demand credential
  loading, one-tap `Open in Porta`, OS auto-detection, batch provisioning, bulk
  actions, pending-approvals bar, Fleet replica health, built-in zero-knowledge
  SVG **Analytics** dashboard, and **Security Posture** scorecard), RBAC + 2FA
  + tamper-evident SHA-256 hash-chained audit log, per-request `X-Request-Id`
  tracing & HSTS, built-in HMAC-signed HTTPS alert webhooks, AdGuard Safe-DNS
  blocklist (`builtin:safe`), keyless federated replicas, multi-hop cascade
  relays, egress/bandwidth cost guardrails, zero-downtime `SIGHUP` upgrades,
  `scripts/porta-doctor.sh`, Prometheus alerts & Grafana dashboard.

## Quick Start

### 1. Download & Verify the Deployment Bundle

> The repository is private, so `gh` must be authenticated with read access.
> Alternatively, clone the repository (`git clone https://github.com/huangyingting/porta.git && cd porta && export GH_TOKEN=$(gh auth token)`).

```bash
set -o pipefail
gh release download --repo huangyingting/porta \
  --pattern porta-deploy.tar.gz --pattern SHA256SUMS \
  --pattern SHA256SUMS.sig --pattern release-signing-cert.der &&
expected=763e9e1dd32d2f6538149d7b86809af698d1f96c9e29b4e30ec35fc1a8969bd8 &&
actual=$(openssl x509 -inform DER -in release-signing-cert.der \
  -noout -fingerprint -sha256 | tr -d ':' | cut -d= -f2 | tr '[:upper:]' '[:lower:]') &&
test "$actual" = "$expected" &&
openssl x509 -inform DER -in release-signing-cert.der -pubkey -noout \
  > release-public-key.pem &&
openssl dgst -sha256 -verify release-public-key.pem \
  -signature SHA256SUMS.sig SHA256SUMS &&
grep ' porta-deploy.tar.gz$' SHA256SUMS | sha256sum -c - &&
tar -xzf porta-deploy.tar.gz &&
cd porta &&
GH_TOKEN=$(gh auth token) &&
export GH_TOKEN
```

### 2. Deploy a Gateway

**Standalone server on TCP/UDP 443 with automatic Let's Encrypt:**

```sh
sudo --preserve-env=GH_TOKEN ./scripts/deploy.sh \
  --domain vpn.example.com \
  --acme-email admin@example.com
```

**With an existing certificate on a custom port (for example 8443):**

```sh
sudo --preserve-env=GH_TOKEN ./scripts/deploy.sh \
  --domain vpn.example.com \
  --cert /absolute/path/fullchain.pem \
  --key /absolute/path/privkey.pem \
  --port 8443
```

Allow both **TCP and UDP** on the chosen port (plus TCP 80 for Let's Encrypt
HTTP-01). Retrieve initial credentials after install:

```sh
sudo sed -n 's/^PORTA_ADMIN_TOKEN=//p' /etc/porta/porta.env
sudo sed -n 's/^PORTA_TOKEN=//p' /etc/porta/porta.env
```

**Optional multi-hop cascade relay** (see [cascade relays](docs/deployment.md#cascade-relays-multi-hop)):

```mermaid
flowchart LR
    C["Clients"] -->|"MASQUE / H2 / WS"| R["relay.example.com"]
    R -->|"MASQUE Upstream"| E["exit.example.com"]
    E --> I(("Internet"))
```

```bash
read -rsp "Exit client token: " PORTA_UPSTREAM_TOKEN && echo
export PORTA_UPSTREAM_TOKEN
sudo --preserve-env=GH_TOKEN,PORTA_UPSTREAM_TOKEN ./scripts/deploy.sh \
  --domain relay.example.com \
  --upstream https://exit.example.com
unset PORTA_UPSTREAM_TOKEN
```

### 3. Connect a Client

1. **Browser Portal & Graphical Apps (Windows, Linux, Android, iOS, macOS):**
   Open `https://vpn.example.com` (or your custom port), sign in with your
   client token or organisation SSO, view your quota and devices, download the
   matching package (including Windows x64/ARM64), and open a `porta://profile`
   deep link, click **Copy setup**, or scan the profile QR on Android / iOS to
   import your profile in one step. See the [User manual](docs/user-manual.md)
   for screenshots.
2. **Linux CLI:**
   ```bash
   chmod +x porta-client-linux-amd64
   read -rsp "Client token: " PORTA_TOKEN && echo
   export PORTA_TOKEN
   sudo --preserve-env=PORTA_TOKEN ./porta-client-linux-amd64 \
     --server https://vpn.example.com:8443
   unset PORTA_TOKEN
   ```
3. **HTTPS Forward Proxy (no VPN install required):**
   ```sh
   curl --proxy https://vpn.example.com:8443 \
     --proxy-basic --proxy-user 'laptop:CLIENT_TOKEN' \
     https://example.com/
   ```

### 4. Operate & Upgrade

```sh
sudo systemctl status porta
sudo ./scripts/porta-doctor.sh
sudo --preserve-env=GH_TOKEN ./scripts/deploy.sh   # backs up & upgrades in place
```

## Documentation Index

Browse the [English Documentation Hub](docs/README.md) or
[简体中文文档总览](docs/zh-CN/README.md), or jump directly to a guide by track:

| Track | English | 简体中文 | Scope |
| --- | --- | --- | --- |
| **Overview** | [Documentation Hub](docs/README.md) | [文档总览](docs/zh-CN/README.md) | Role-based map, platform matrix, repository layout |
| **End Users** | [User manual](docs/user-manual.md) | [用户手册](docs/zh-CN/user-manual.md) | Step-by-step setup with screenshots, `porta://profile`, troubleshooting |
| **End Users** | [Client guide](docs/clients.md) | [客户端指南](docs/zh-CN/clients.md) | Linux, Windows, Android, macOS, iOS, CLIs, hardware keys, forward proxy |
| **Operators** | [Production deployment](docs/deployment.md) | [生产部署指南](docs/zh-CN/deployment.md) | Installation, federation, manifests, relays, split-horizon DNS, alert webhooks, cost caps |
| **Operators** | [Administrator guide](docs/admin-guide.md) | [管理员指南](docs/zh-CN/admin-guide.md) | Porta Control console, accounts, devices, quotas, roles, Analytics, Security Posture, audit |
| **Operators** | [Operations](docs/operations.md) | [运维手册](docs/zh-CN/operations.md) | `porta-doctor.sh`, Grafana/Prometheus alerts, alert webhooks, backups, zero-downtime upgrades |
| **Architecture** | [Architecture](docs/architecture.md) | [系统架构](docs/zh-CN/architecture.md) | Protocol design, global fleet topology, browser profiles, Flutter bridges |
| **Architecture** | [Endpoint reference](docs/endpoints.md) | [接口参考](docs/zh-CN/endpoints.md) | HTTP, MASQUE, manifest, federation, attestation, analytics, security, and loopback routes |
| **Security** | [Threat model](docs/threat-model.md) · [Security policy](SECURITY.md) | [威胁模型](docs/zh-CN/threat-model.md) · [Security policy](SECURITY.md) | Protected properties, vulnerability reporting, emergency key rotation runbook |
| **Developers** | [Development & releases](docs/development.md) · [Changelog](CHANGELOG.md) | [开发与发布](docs/zh-CN/development.md) · [Changelog](CHANGELOG.md) | Validation matrix, Web VM tests, Android signing, fuzzing, CI/CD & rolling deploy |
| **Platforms** | [Flutter app (`app/`)](app/README.md) · [`PortaKit` (`apple/`)](apple/README.md) | [文档总览 · 平台矩阵](docs/zh-CN/README.md#客户端平台矩阵) | Unified Flutter UI codebase, native bridges, Apple Network Extension |
