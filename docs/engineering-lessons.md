# Cross-Platform, Production Operations & CI/CD Lessons

**English** | [简体中文](zh-CN/engineering-lessons.md) · [Documentation Hub](README.md)

This guide distills the non-obvious OS quirks, production deployment pitfalls,
mobile UX lessons, and GitHub Actions CI/CD patterns discovered while shipping
Porta across 5 client platforms and a 4-region global gateway fleet.

---

## 1. Linux Kernel, Firewall & Binary Compatibility Lessons

### Ubuntu 22.04 `nftables v1.0.2` Inline Meter Fallback
- **Symptom:** Modern `nftables` set-based rate-limiting syntax succeeded on
  Ubuntu 24.04 (`nftables >= 1.0.9`) but failed atomically when deploying to
  Ubuntu 22.04 (`nftables v1.0.2`) production VPS hosts.
- **Fix & Invariant:** Detect legacy `nftables` syntax support and fall back to
  inline `meter` input guards (`deploy/porta-net-up.sh`), guarded permanently by
  `test_legacy_nftables_uses_inline_meters_for_input_guard` in
  `scripts/test_automation.py`.
- **Takeaway:** Always replace firewall tables in a **single atomic transaction**
  so a syntax or inventory error never leaves a production gateway half-configured.

### Linux `GLIBC` Baseline Guard
- **Symptom:** Compiling release binaries on a bleeding-edge runner (`ubuntu-24.04`
  with GLIBC 2.39) produced executables that failed to launch on older Ubuntu
  22.04 (`GLIBC 2.35`) production gateways.
- **Fix & Invariant:** Build Linux release artifacts on a pinned compatible
  GLIBC baseline (`ubuntu-22.04`) and enforce maximum `GLIBC_*` symbol versions
  in CI (`test_rust_release_uses_compatible_glibc_baseline_and_guard`).

### Dual-Stack IPv6 Production Edge Cases
- **Minimum 1280-byte MTU is non-negotiable:** IPv6 leases must enforce the
  RFC 8200 1280-byte MTU floor (`effective_lease_mtu_enforces_ipv6_minimum`),
  routing IPv6 packets between the QUIC datagram limit and 1280 bytes via
  reliable MASQUE capsules rather than silently dropping them.
- **Never block scoped NDP on IPv6 bypass:** When running an IPv4 gateway with
  IPv6 bypass routes, permit scoped Neighbor Discovery Protocol (NDP) so the
  physical LAN stays reachable while blocking IPv6 DNS leaks.
- **Dotted interface names in `sysctl`:** Linux interface names containing dots
  (e.g., VLAN `eth0.100`) must preserve slash-escaped `sysctl` keys
  (`net/ipv6/conf/eth0.100/...`), not naive dot replacement.

---

## 2. Platform-Specific Client Bridge Lessons

| Platform | Subtle Bug Encountered | Permanent Architectural Fix |
| --- | --- | --- |
| **Windows (Wintun + Winsock)** | Closing a local proxy socket immediately after writing an HTTP error reply truncated the reply on Windows Winsock before the browser read it; Wintun reader shutdown deadlocked under saturated load. | Explicitly flush, half-close (`shutdown(Write)`), and drain before dropping sockets (`local_proxy.rs`), and bind Wintun session teardown to a non-blocking shutdown token. |
| **Android (Keystore + JNI + Gradle)** | Reading `VpnProfileStore` repeatedly caused AndroidKeyStore TEE stalls; a naive boolean/timestamp cache had TOCTOU races if another process/service updated storage; `rustls-platform-verifier > 0.7.0` stopped bundling its Android AAR inside the crate. | Key the RAM cache directly on the encrypted payload bytes (`VpnProfileStore.kt`), pin `rustls-platform-verifier = "=0.7.0"` in `rust/Cargo.toml`, and guard JNI entrypoints against R8 obfuscation (`test_android_jni_entrypoints_are_not_obfuscated`). |
| **iOS & macOS (`PortaKit` + `NetworkExtension`)** | `NEPacketTunnelProvider` is hard-killed by iOS Jetsam at ~50 MB RSS; `import Network` + `import NetworkExtension` created an ambiguous `NWEndpoint` symbol on macOS; desktop `AlertDialog` loading spinners stretched to full viewport height when wrapped in `Center(heightFactor: null)`. | Enforce a compact iOS memory profile (3 H2 lanes, bounded queues, zero-alloc batch FFI), qualify `Network.NWEndpoint`, and pass `heightFactor: widget.asPage ? null : 1.0` to `Center`. |
| **Linux Desktop (`porta-client --daemon`)** | Switching preferred exit gateways asynchronously raced with `saveProfile` before the daemon finished disconnecting. | Wait explicitly on `_waitUntilTunnelStopped()` (listening to snapshot streams with polled fallback) before mutating and reconnecting the active desktop profile. |

---

## 3. Mobile UX Design Boundary: Bottom Sheets vs. Full-Screen Push Pages

A practical UX lesson refined directly through daily dogfooding on mobile:

- **Quick-access, transient pickers & single-task forms belong in draggable
  Bottom Sheets (`showModalBottomSheet`):**
  - Home **Switch Node** picker (thumb-reachable, one-handed node switch)
  - **Add / Edit Profile** sheet (with drag handle and keyboard inset handling)
- **Rich, multi-section configuration & diagnostic screens belong in native
  Full-Screen Push Pages (`CupertinoPageRoute` / `MaterialPageRoute`):**
  - **Account & Devices**, **Security & Backup**, **Network Diagnostics**,
    **Share Profile**, **Gateway Exit Nodes**, **Per-App Split-Tunnel Picker**,
    and **Connection Log**.
- **Short destructive confirmations belong in native Alerts
  (`CupertinoAlertDialog` / `AlertDialog`):**
  - *Delete profile?* and *Forget device?*
- **Eliminate status/action duplication:** If an interactive toggle chip
  (e.g., **China Direct** / **Global Mode**) already displays current state on
  the hero card, remove the read-only status pill right above it.

---

## 4. Production CI/CD & Release Engineering Patterns

Porta consolidated five overlapping workflows into **four strict workflows**
(`ci.yml`, `release.yml`, `deploy.yml`, `live.yml`):

1. **Protected `main` with `dev → PR → main → auto Release`:**
   - All development lands on `dev`; `main` requires `PR required` + `strict: true`
     + `enforce_admins: true` (zero direct pushes).
   - Merging into `main` triggers full 9-job CI, which automatically triggers
     `release.yml` to build, sign (`SHA256SUMS.sig`), and publish all **18
     platform assets** (Linux, Windows x64/ARM64, Android 3-ABI APKs, macOS DMG,
     unsigned iOS IPA, and `porta-deploy.tar.gz`) in one atomic release.
2. **Watch out for GitHub's `GITHUB_TOKEN` anti-recursion rule:**
   - A rolling PR created by `Sync dev -> main Release PR` using `GITHUB_TOKEN`
     intentionally does **not** trigger `pull_request` workflows (so `PR required`
     never runs on that bot-opened PR!).
   - *Fix:* Either open the promotion PR directly with a user token immediately
     after pushing `dev`, or close & reopen the bot-created PR as a user so the
     `pull_request` event fires cleanly.
3. **Treat CI workflows as tested production code:**
   - Every third-party GitHub Action is pinned to a 40-character commit SHA
     (`test_workflows_pin_actions_and_gradle_distribution`).
   - `test_all_workflows_have_valid_yaml_and_bash_syntax` parses every
     `.github/workflows/*.yml` and runs `bash -n` over every inline `run:` block
     — catching YAML heredoc indentation bugs *locally* before pushing.
4. **Zero-surprise fleet upgrades (`deploy.sh` + `porta-doctor.sh`):**
   - `deploy.sh --release vX.Y.Z` automatically backs up `/etc/porta` &
     `/var/lib/porta`, verifies `SHA256SUMS.sig` against the pinned signing
     certificate, restarts `porta.service`, and rolls back cleanly on any
     health-check failure.
   - Always finish every rollout by running `sudo porta-doctor.sh` on every
     gateway (`porta-dev`, `porta-sg` primary, `porta-jp`, `porta-hk`) to verify
     `/healthz`, `/readyz`, version match, TLS expiry, federation replica lag,
     audit hash-chain integrity, disk headroom, and fresh backups.
