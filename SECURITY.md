# Security Policy

## Supported Versions

Security fixes are delivered on the `main` branch and published as signed GitHub
Releases (`v0.1.x`). Only the latest signed release is actively supported for
production gateways and clients.

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security
vulnerabilities, credential leaks, or censorship-bypass regressions.

1. Use **GitHub Security Advisories** (**Security → Advisories → Report a
   vulnerability**) on `huangyingting/porta`.
2. Include the affected component (`porta-server`, `porta-client`, `app/`,
   `PortaKit`, or deployment scripts), version (`VERSION`), reproduction steps,
   and impact assessment.
3. Expect an initial acknowledgement within **72 hours** and coordinated fix +
   signed release disclosure once verified.

## Cryptographic & Operational Invariants

- **Pinned Release Signing:** every official release manifest (`SHA256SUMS`) is
  signed with Porta's persistent signing key whose X.509 DER SHA-256 fingerprint
  is pinned in `app/android/signing-certificate.sha256` and
  `rust/porta-client/src/updater.rs`
  (`763e9e1dd32d2f6538149d7b86809af698d1f96c9e29b4e30ec35fc1a8969bd8`).
- **Desktop Credential Isolation:** Linux `porta-clientd` (`0600` root-only
  storage) and Windows `PortaClient` Service (`LocalSystem` DPAPI storage) never
  return plaintext access tokens or manifest secrets over local IPC.
- **Strict Web Isolation:** Admin and User Portal responses enforce
  `Content-Security-Policy: script-src 'self'`, `Permissions-Policy`,
  `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and HSTS on public
  HTTPS listeners; initial portal HTML never embeds plaintext client tokens.
- **Tamper-Evident Auditing:** `/var/lib/porta/audit.log` uses a continuous
  SHA-256 hash chain (`seq`, `prev_hash`, `entry_hash`) verifiable via
  `GET /api/audit/verify` and `scripts/porta-doctor.sh`.

## Emergency Key Rotation Runbook

- **Break-glass Admin Token:** rotate `PORTA_ADMIN_TOKEN` in
  `/etc/porta/porta.env` and run `sudo systemctl restart porta` (immediately
  invalidates all admin/portal sessions and outstanding `/join` invitations).
- **Client Token:** rotate in **Porta Control → Access → Rotate token** (ends
  all live VPN/proxy sessions for that client immediately).
- **Federation Token:** rotate `PORTA_FEDERATION_TOKEN` on the primary and all
  replicas, then restart each `porta.service`.
- **Manifest Signing Key:** generate a replacement ECDSA P-256 key with
  `porta-keygen`, publish dual-signed manifests during transition using
  `--manifest-extra-signing-key`, then remove the retired key once clients sync.
