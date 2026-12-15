# Operations

**English** | [简体中文](zh-CN/operations.md) · [Documentation Hub](README.md)

This guide covers running a Porta gateway in production: what to monitor,
what to back up, and how to upgrade, roll back and recover. Deployment itself
is in [deployment.md](deployment.md).

## Where the gateway keeps things

| Path | Contents | In backups |
|---|---|---|
| `/etc/porta/porta.env` | Admin, client, metrics, federation and manifest secrets | yes |
| `/etc/porta/tls/` | Certificate and key from `--cert`/`--key` | yes |
| `/etc/porta/manifest-signing.key` | P-256 private key for `GET /v1/manifest` | yes |
| `/etc/porta/deploy.conf` | Options `deploy.sh` reuses on upgrades | yes |
| `/etc/porta/landing/` | Landing page templates | yes |
| `/var/lib/porta/clients.json` | Accounts, devices, limits and access policies | yes |
| `/var/lib/porta/leases.json` | Stable tunnel addresses per device | yes |
| `/var/lib/porta/usage.json` | Monthly data usage per account | yes |
| `/var/lib/porta/federation-usage.json` | Replica usage snapshots aggregated on a primary | yes |
| `/var/lib/porta/replica.id` | Persistent replica identifier reported to a primary | yes |
| `/var/lib/porta/admins.json` | Named administrators, roles and TOTP secrets | yes |
| `/var/lib/porta/sso-users.json` | Accounts of users who sign in with single sign-on | yes |
| `/var/lib/porta/audit.log*` | Administrative changes, sign-ins and connections | yes |
| `/var/lib/porta/acme/` | Let's Encrypt account and certificates | yes |
| `/var/lib/porta/upstream-identity.json` | A relay's device key at its next hop | yes |
| `/var/lib/porta/downloads/` | Client packages served to users | no; `deploy.sh` fetches them |
| `/var/lib/porta/tpm-ca/` | TPM vendor CAs for `--verify-tpm` | no; `porta-tpm-cas` fetches them |

The gateway replaces each JSON file atomically, so a copy is always one
complete version of that file.

## Monitoring

Set `PORTA_METRICS_TOKEN` in `/etc/porta/porta.env` and scrape
`http://127.0.0.1:9090/metrics` with that bearer token (see
[endpoints.md](endpoints.md#loopback-operations-routes) for the metrics).
Load [`deploy/prometheus/porta-alerts.yml`](../deploy/prometheus/porta-alerts.yml),
which ships in the deploy bundle. `GET /readyz` on the same listener returns
503 with the failing component when the gateway cannot forward traffic; use it
for load-balancer health checks.

What to do when an alert fires:

- **PortaGatewayDown**
  - Check `systemctl status porta` and `journalctl -u porta -n 200`.
  - A failed start names the bad option or file.
  - `curl -s 127.0.0.1:9090/readyz` names the component that is not ready.
- **PortaCertificateExpiresSoon / Imminently**
  - With ACME, check `journalctl -u porta | grep ACME` for order failures.
    Port 80 (or TLS-ALPN on the public port) must be reachable from the
    Internet.
  - With `--cert`, renew the file; the gateway reloads it within a second,
    and `porta-cert-sync.timer` copies renewed certificates from their
    source.
- **PortaCertificateChainDeprecatedCa**
  - The served TLS certificate chain (`porta_tls_chain_deprecated_ca == 1`)
    includes a CA certificate using ECDSA P-256, which Chrome intends to
    distrust starting March 15, 2027.
  - Switch `--cert` to a certificate issued by a CA with P-384 or RSA keys
    (such as Let's Encrypt's default P-384 intermediates); built-in ACME is
    unaffected.
- **PortaUpstreamDisconnected**
  - The relay's next hop is unreachable or refused it. Relayed clients lose
    service; they do not leak.
  - Check the next hop's status, and the relay's token and device approval
    there.
- **PortaFederationStale**
  - The replica cannot reach its primary or is refused.
  - Warmed replicas keep working with the last mirrored accounts (and continue
    enforcing combined global + unsynced local monthly account quotas in real
    time); a cold-booted replica without an initial snapshot holds `/readyz`
    (`federation_sync`) and returns retryable `503` until its first sync
    succeeds.
  - Check `GET /api/gateway` for the federation `error`, then the
    `PORTA_FEDERATION_TOKEN` on both sides. If the primary sits across a
    censored border, configure `--federation-backups` and `--federation-dials`
    so replicas fail over or dial clean IPs directly.
- **PortaAuthenticationFailures**
  - Usually a revoked token still in use, or a scan.
  - The audit log and `journalctl -u porta | grep "authentication"` show
    the sources.
  - Repeat offenders are already throttled (`porta_abuse_rejections_total`).
- **PortaAdmissionRejections**
  - The gateway is at its connection limits, globally or for one source.
  - A sustained rate from many sources means the host needs more capacity;
    from one source, it is being throttled as intended.
- **PortaQueueDrops**
  - Clients send faster than their path or rate limits allow, or the host is
    CPU-bound.
  - Compare CPU use, `porta_router_queue_bytes` and per-account rate limits.
- **PortaDnsUpstreamFailing**
  - The built-in resolver's upstreams time out (`failed / (failed + forwarded)`,
    computed independent of `outcome="cached"` hits so high cache hit rates
    never mask dead upstream resolvers; individual timed-out resolvers cool down
    for 30s automatically).
  - Check `--dns-upstreams` and `--dns-china-upstreams` reachability from the host.
- **PortaTunnelCapacityHigh** / **PortaTunnelCapacityRejections**
  - The gateway is above 85% of `--max-tunnels` (`porta_active_tunnels /
    porta_max_tunnels`) or shedding new sessions (`porta_tunnel_capacity_rejections_total`).
  - Add replica capacity or raise `--manifest-gateways` weights on sibling
    regions; check `porta_websocket_tunnels_active` and
    `porta_manifest_requests_total` to see whether regional UDP/TCP blocking
    concentrated rescue traffic onto one edge.
- **PortaMonthlyBandwidthHigh** / **PortaMonthlyBandwidthExhausted**
  - The node has consumed over 85% (warning) or 100% (critical) of its
    configured `--max-monthly-bytes` allowance (`porta_node_monthly_transfer_bytes`
    vs `porta_node_monthly_limit_bytes`, reset automatically each UTC calendar
    month).
  - Above 80% the gateway progressively lowers its advertised manifest `weight`
    to `0`, and at 100% it sheds new distinct sessions with HTTP `503`
    (`server-overloaded`) so clients fail over to sibling regions before cloud
    egress overage charges accrue. Shift traffic to unmetered/flat-rate nodes or
    raise `--max-monthly-bytes` if the allowance increased.
- **PortaFederationReplicaStale**
  - The primary gateway has not received live load/health telemetry from one or
    more federated replicas within the freshness window (`porta_federation_replicas_stale > 0`),
    so `GET /v1/manifest` marks those replicas unhealthy/drained until they sync
    again.
  - Check replica connectivity to the primary (`--federation-backups` and
    `--federation-dials`) and verify `--public-origin` matches the replica's
    published manifest URL when behind a CDN or shared certificate.
- **PortaNodeEgressShapingActive**
  - Aggregate gateway traffic is hitting the configured `--max-egress-mbps`
    ceiling (`porta_node_egress_shaped_packets_total`), policing burst packets
    so tunneled TCP slows down smoothly instead of triggering provider port
    throttling or peak-bandwidth overages.
  - Lower manifest weight or add another low-cost regional replica if sustained
    shaping degrades user throughput.

## Backups

`deploy.sh` installs `porta-backup` and a daily `porta-backup.timer` that
keeps the newest 14 archives in `/var/backups/porta`. It also takes a backup
before every upgrade of an existing gateway.

```sh
sudo porta-backup create             # now
sudo porta-backup list               # newest first
sudo porta-backup verify /var/backups/porta/porta-20261124T030000Z.tar.gz
```

Archives contain every secret the gateway has: tokens, TLS and ACME keys,
administrator TOTP secrets and the relay's device key. They are root-only;
encrypt before copying them off the host, for example with
[age](https://age-encryption.org):

```sh
sudo porta-backup create | xargs sudo cat | age -r age1... > porta-$(date +%F).tar.gz.age
```

Test a restore on a spare host periodically.

### Restore

```sh
sudo porta-backup restore /var/backups/porta/porta-20261124T030000Z.tar.gz
```

The restore:
1. checks the archive's checksums;
2. stops Porta;
3. moves the current state to `/var/lib/porta/restore-replaced-<time>`;
4. puts the archive's configuration and state in place;
5. starts Porta and waits until it is ready.

Undo it by restoring from the `restore-replaced-*` copy.

To move a gateway to a new host:
1. Deploy the same release there with `deploy.sh` (same `--domain`).
2. Restore the archive.
3. Point DNS at the new host.

Clients keep their device approval, and devices keep their addresses.

## Upgrades

```sh
sudo ./scripts/deploy.sh                 # latest release, saved options
sudo ./scripts/deploy.sh --release v0.1.80   # illustrative release tag
```

`deploy.sh` reuses the options in `/etc/porta/deploy.conf` and stages all
verified release packages (including `porta-client-windows-arm64.zip` and
`CLIENT_VERSION`, which drives client `/v1/version` update banners).
- **Restart:** when only the server binary changes, it reloads Porta in
  place. Sockets, tunnels and leases survive, and clients do not reconnect.
  Option or helper changes restart the service; clients reconnect within
  seconds.
- **Automatic rollback:** if any step fails, `deploy.sh` restores the
  previous binary, configuration, state and units, and restarts the old
  version.

### Rolling back a release

An older release reads newer state files but drops settings it does not
know about (such as a newer access-policy field) the next time it saves
them. To go back without losing anything:

```sh
sudo porta-backup list                      # the "pre-upgrade" archive
sudo ./scripts/deploy.sh --release v0.1.79   # target prior release tag
sudo porta-backup restore /var/backups/porta/porta-<time before the upgrade>.tar.gz
```

Changes made between the upgrade and the rollback are lost; they are still
in the `restore-replaced-*` copy.

## Routine tasks

- **Rotate the admin token:** edit `PORTA_ADMIN_TOKEN` in
  `/etc/porta/porta.env` and run `sudo systemctl restart porta`. Browser
  sessions and download invitations signed with the old token end.
- **Rotate a client token:** use **Rotate** on the account's token in the
  admin page. Its devices reconnect after their users import the new
  profile.
- **Require an app update:** redeploy with `--min-client-version` set to the
  fixed release; older apps tell their users to update, and non-stealth
  gateways also advertise the staged `CLIENT_VERSION` via `GET /v1/version`
  for in-app update banners.
- **Revoke or self-service forget a device:** administrators use **Forget** or
  **Deny** in Porta Control, and users can also self-service **Forget** their
  own unused devices on the primary gateway's Downloads page (`DELETE
  /portal/api/devices/{id}`; read-only replicas return `403`). Its live tunnel
  ends at once, and with `--peer-to-peer` its peers drop their direct paths to
  it.
- **Read the audit log:** `sudo tail -f /var/lib/porta/audit.log`. Each line
  is a tamper-evident SHA-256 hash-chained JSON event (`seq`, `prev_hash`,
  `entry_hash`, including client self-service `portal.device.forget` entries),
  and rotated files are `audit.log.1` and onward. Verify full chain integrity
  anytime via **Security & Audit → Verify chain** in Porta Control or
  `GET /api/audit/verify`.

## Production observability, tracing & real-time alerts

- **Request tracing (`X-Request-Id`):** every portal, admin, federation, and
  attestation HTTP request is traced under a structured `http_request` span
  carrying a unique `req_id` echoed as `X-Request-Id` (never added to decoy /
  camouflage landing pages). Slow requests (`>= 1s`) and `5xx` errors are
  logged at `WARN` with redacted route buckets (never logging tokens or query
  strings).
- **Zero-knowledge Analytics & Security Posture:** inspect live 24-hour
  traffic trends, transport mix (`h3` / `h2` / `ws` / `proxy`), disconnect
  reasons, auth denial breakdowns, Top 10 clients, and process RAM/FD health in
  **Porta Control → Analytics** (`GET /api/analytics`), and review AbuseGuard
  throttles, admin 2FA coverage, TLS expiry, and audit hash-chain status under
  **Security & Audit** (`GET /api/security`).
- **Prometheus & Grafana:** import `deploy/grafana/porta-dashboard.json` and
  load `deploy/prometheus/porta-alerts.yml` (includes GFW UDP-to-TCP fallback
  detection `PortaTransportFallbackSpike`, HTTP `5xx`, AbuseGuard spikes,
  open FDs, resident memory, and audit write failures).
- **Real-time HTTPS Alert Webhooks:** configure `--alert-webhook-url` (or
  `PORTA_ALERT_WEBHOOK_URL` in `/etc/porta/porta.env`) and optionally
  `PORTA_ALERT_WEBHOOK_SECRET` (HMAC-SHA256 `X-Porta-Signature: sha256=...`)
  to receive deduplicated real-time alerts (Slack / Discord / Feishu / generic
  JSON) for break-glass logins, brute-force spikes, TLS expiry (`<= 7d`),
  stale replicas, upstream disconnects, and monthly bandwidth (`>= 85%`).
- **One-command node self-check:** run `sudo ./scripts/porta-doctor.sh` on any
  gateway to verify `systemd`, `/healthz`, `/readyz`, TLS expiry, federation
  metrics, process RSS/FDs, SHA-256 audit chain integrity, disk space, and
  backup freshness.

