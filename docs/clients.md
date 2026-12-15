# Client guide

**English** | [简体中文](zh-CN/clients.md) · [Documentation Hub](README.md)

Porta releases provide Linux CLI clients, a Linux desktop app, a Windows
desktop and CLI package, per-architecture Android APKs, and macOS and iOS apps
built on [`PortaKit`](../apple/README.md). All five graphical clients share the
unified **Flutter** application in [`app/`](../app/README.md), wired directly
to each platform's native Rust/OS tunnel engine. The deployed browser portal
mirrors the matching release artifacts so end users do not need GitHub access.
See the [documentation index](README.md#client-platform-matrix) for a side-by-side
platform comparison.

## Get a client

Open the deployed Porta URL and enter an active client token, or choose
**Sign in with your organisation** when the gateway offers single sign-on
(see [Letting users sign in with single sign-on](deployment.md#letting-users-sign-in-with-single-sign-on)).
The protected downloads page shows the server address, client release version, package sizes,
and SHA-256 checksums.

Available packages:

- `porta-client-linux-amd64`
- `porta-client-linux-arm64`
- `porta-client-windows-amd64.zip` (desktop app, CLI, FFI library, and amd64 Wintun)
- `porta-client-windows-arm64.zip` (Windows ARM64 CLI, FFI library, and arm64 Wintun)
- `porta-desktop-linux-amd64.tar.gz` (the Linux desktop app and its service)
- `porta-android-arm64-v8a.apk`
- `porta-android-armeabi-v7a.apk`
- `porta-android-x86_64.apk`

## Automatic device identity

Native clients manage one signing identity independently of profiles. They
generate an ECDSA P-256 key locally, derive an immutable `d-...` ID from the
public-key fingerprint, and sign every tunnel request. Porta stores the public
key, fingerprint ID, and readable name; the private key is never uploaded.

| Client | Private-key storage | Readable name |
| --- | --- | --- |
| Linux | `/var/lib/porta/client-identity.json` for root, or the user's config directory; mode `0600`. With `--hardware-key`, the key is in the TPM and the file holds only its TPM-wrapped blob | System hostname |
| Windows desktop and CLI | In the TPM for new installs, with `%ProgramData%\Porta\client-identity.json` holding its TPM-wrapped blob; otherwise in that file, protected with machine-bound Windows DPAPI | Windows computer name |
| Android | Non-exportable Android Keystore alias `porta-device-auth-v2`, generated with key attestation; StrongBox is preferred when available. Installs from before attestation keep `porta-device-auth-v1` until an account requires a hardware-protected key | `Settings.Global.DEVICE_NAME`, falling back to `Build.MODEL` |
| macOS and iOS (`PortaKit`) | Shared App Group Keychain item (`d-...` ECDSA P-256 key, Secure Enclave protected where available) shared with the `NEPacketTunnelProvider` extension | Mac host name or iOS device model name |

Names keep their case and ASCII letters, digits, dots, underscores, and hyphens.
Each run of other characters, including spaces, becomes one hyphen. Leading and
trailing dots, underscores, and hyphens are removed, then the name is limited to
64 characters. For example, `My Tablet` becomes `My-Tablet`. This normalization
affects only the readable name, not the fingerprint ID.

An unavailable desktop hostname, or one containing no usable ASCII letters or
digits, stops connection with an explicit error; network cleanup remains
available. Android falls back to its model name if its device name cannot be
read or normalized, then to `android` if neither name is usable. Fallbacks are
reported in the app log. Reading the Android device name requires no special
permission on standard Android; its availability varies by manufacturer.

There is no editable native device-ID field or `--client-id` override. The
Windows GUI and CLI, different profiles, reconnects, and HTTP/3-to-HTTP/2
fallbacks reuse the locally stored key. The name is read when a connection
starts and retained throughout that connection. Renaming the device changes
only the server-displayed name on the next connection. Different devices may
have identical names because enrollment and limits are keyed by fingerprint.

Deleting the Linux/Windows identity file or clearing/uninstalling the Android
app creates a new key and therefore a new enrollment. Copying the Linux
software-key file also clones that identity. Windows DPAPI prevents an exported
file from decrypting on another machine. Android Keystore keys are normally
non-exportable and may be hardware-backed; with key attestation, and with
TPM-backed keys on Windows and Linux, devices can prove that to the gateway
(see [Hardware-protected devices](deployment.md#hardware-protected-devices)). Rooted/modified clients and privileged local attackers remain
outside this identity guarantee. Device limits count enrolled keys, not
provably distinct physical hardware. Forward proxy is the token-only exception
described below.

## Account limits in clients

When an administrator sets an expiry date, a monthly data quota or a speed
limit, every native client shows it while connected: the Linux CLI appends
`expires=`, `quota=used/total` and `rate-limit=` to its connected line, the
Windows desktop shows a line under the connection status, and Android adds it
to the connection details. The line is highlighted when access ends within a
week or 90% of the quota is used. Quota usage is a snapshot from the moment
the tunnel was established.

When an account expires or exhausts its quota, the gateway ends the tunnel and
refuses reconnection. Clients show the reason in English or Simplified Chinese
instead of a generic error, and the client portal's downloads page shows the
same limits under **Your access**. Fail-closed protection behaves as for any
other permanent rejection: disconnect, or run `--cleanup-network` on Linux, to
use the network without the tunnel.

## Multi-gateway and decentralized profiles

A single profile (`porta://profile?...`, including decentralized manifest-only
URIs that omit `server=`) can list backup gateways directly or subscribe to a
signed, optionally AES-256-GCM encrypted gateway manifest (`GET /v1/manifest`,
a static mirror on R2/GitHub/Pages, a `dns:<domain>` TXT record resolved over
RFC 8484 DNS-over-HTTPS, or an embedded zero-network `inline:<base64url>` seed
manifest that rescues cold-boot first connections even if all bootstrap mirrors
are blocked and then refreshes in-tunnel once connected) so endpoints, weights,
per-gateway `thumbprint` pins, dial IPs, and transports can rotate centrally
without re-importing profiles (see
[federation and global load balancing](deployment.md#several-gateways-for-one-account-federation)).

Both Linux and Windows CLIs accept `--profile-file` (`PORTA_PROFILE`),
repeatable `--server`, `--transport` (`auto`, `prefer-h2`, `h3`, `h2`, `ws`),
`--ws-path PATH` (`PORTA_WS_PATH`, default `/v1/ws`), repeatable `--manifest`,
`--manifest-key`, `--manifest-secret-file` (`PORTA_MANIFEST_SECRET`), repeatable
`--doh` (`auto` races staggered multi-ASN IPv4 and IPv6 numeric-IP resolvers
including `1.0.0.1`, `9.9.9.9`, `223.5.5.5`, `119.29.29.29`, and `1.1.1.1` with
`250ms` Happy-Eyeballs delay, pools and multiplexes `A` + `AAAA` queries over
shared HTTP/2 sessions across lookups, retries alternate IPs on TLS resets, cools down
unreachable/poisoned resolvers for 90s without penalizing slower peers, and filters sinkholed/bogon responses,
including NAT64-embedded bogons), `--tls-sni HOST` (`PORTA_TLS_SNI`),
`--thumbprint SHA256_HEX` (`PORTA_THUMBPRINT`), `--evasion off|auto|aggressive`
(`PORTA_EVASION`, default `off`, plus fine-grained `--tls-fragment
off|auto|sni|header|version_split`, `--tls-sni-mode normal|omit|trailing_dot|hex_punycode`,
`--tls-padding 0..=4096`, `--tls-ech off|auto|require`, `--ech-config BASE64`,
`--quic-evasion off|auto|decoy_crypto|ack_prefix|decoy_and_ack`, and Linux
optional `--tcp-evasion` / `--tcp-evasion-queue` pure-Rust NFQUEUE + raw-socket
TCP/IP evasion), repeatable
`--relay ORIGIN=IP:PORT` mappings,
repeatable `--exclude-route CIDR`, and `--bypass-china` (to bypass Mainland
China domestic prefixes locally in full-tunnel mode while keeping DNS protected
inside the tunnel—including IPv6 leak-shielding on IPv4-only gateways across
macOS and iOS). Linux and Windows desktop apps, Android, and Apple clients
support the same fields in saved profiles, QR/profile imports (`sni=HOST`,
`thumbprint=SHA256_HEX`, `evasion=`, `tls_fragment=`, `tls_sni_mode=`,
`tls_padding=`, `tls_ech=`, `ech_config=`, and `quic_evasion=`), and live
connection diagnostics (showing active evasion mode and handshake counters).

Before connecting, clients resolve hostnames via DoH when configured (caching
positive answers in memory, serving 24-hour RFC 8767 `stale-if-error` DNS records
and a persistent 7-day Last-Known-Good (`porta-lkg-endpoints.json`) verified
endpoint cache during total DNS/DoH blackouts, rejecting private, CGNAT,
`198.18.0.0/15` fake-IP, ULA, NAT64-embedded bogons, and other sinkhole answers
for public hosts, automatically rescuing over built-in encrypted DoH resolvers
whenever local UDP/53 DNS is dropped, returns bogons, or returns GFW-forged
routable unicast IPs whose TLS certificate or TCP handshake fails, racing dual-stack TCP
targets via RFC 8305 Happy Eyeballs v2 (`250ms` family-interleaved stagger) while
synthesizing RFC 7050 / RFC 6052 NAT64 IPv6 targets on IPv6-only mobile networks
such as China Mobile/Unicom/Telecom 5G when a gateway or `dial=` IP is IPv4-only,
or using manifest-supplied clean dial IPs directly without DNS),
probe candidates with a browser-impersonated TLS preconnect, and score healthy
gateways by RTT and manifest weight (`effective_rtt_ms = rtt_ms * 100 / weight`,
plus jitter within near-ties) to spread load across regions while preferring
nearby nodes (`weight=0` keeps a gateway in standby/drain behind positive-weight
nodes, `manifest_key` accepts comma-separated SPKI keys during key rotation,
bounded concurrent DoH lookups + jittered TLS latency probes avoid burst
fingerprints across large fleets, and congestion-cushioned RTT scoring smoothly
steers new sessions away from heavily loaded nodes before `503` shedding).
Manifest entries and `porta://profile` imports are forward-compatible with newer
gateway releases and support per-gateway and profile-level `tls_sni` (`sni=HOST`),
`thumbprint` (`thumbprint=SHA256_HEX`), and `ws_path`
(`ws_path=/custom/path`), `bypass_china`, and `exclude_routes` across Linux,
Windows, macOS, iOS, and Android, while TPM / Android Keystore hardware
attestation automatically falls back to HTTP/1.1 when behind WebSocket-only CDN
edges. In `auto` and `prefer-h2` modes, QUIC
handshakes cap at 2.5 seconds and CDN/reverse-proxy HTTP/2 body-streaming or
ALPN rejections (`RST_STREAM`, `411`/`415`, or TLS `no_application_protocol`)
automatically rescue to HTTP/1.1 WebSocket (`ws`); if a QUIC session establishes
and is then throttled or dropped mid-session (<45s) by an ISP QoS policer, the
client automatically demotes that endpoint to TCP HTTP/2 for 10 minutes (while
ignoring clean `SIGHUP` zero-downtime server restarts), mobile Wi-Fi <-> 5G
roaming invalidates stale NAT64/QUIC/cooldown state immediately, startup
inner-TLS bursts are padded with randomized chaff frames up to 512 bytes, and
endpoints that reject or rapidly drop sessions (<15s) enter an automatic
cooldown penalty so a low-RTT broken CDN edge or post-handshake GFW reset never
traps reconnects on one gateway. If the original manifest URLs are later blocked
after a cached manifest expires, clients race up to 4 HTTPS/`dns:` manifest
mirrors in staggered parallel (`350ms` delay, retrying alternate Anycast/IPv6
IPs on TLS `ClientHello` resets, falling back to verified LKG manifest IPs during
DNS blackouts, and negotiating `Accept-Encoding: gzip`),
fall back to a verified 7-day `stale-if-error` cached manifest if every live
mirror is blackholed (never downgrading to unverified plaintext endpoints), use
verified manifest gateways (including SNI-cloaked targets over built-in DoH)
during captive-portal sign-in recovery even on manifest-only profiles, and once
connected on Linux, Windows, Android, or Apple they periodically refresh and
weight-order the manifest inside the encrypted tunnel—including authenticated
`<active-gateway>/v1/manifest` gossip fallback—with zero external TLS
probing (`skip_probes`) so rotated gateways, clean IPs, `weight=0` drains, and
pins take effect silently before the next reconnect. Bidirectional
jittered keepalive frames (`9..=15s` on QUIC BBR, plus HTTP/2 & WebSocket), OS TCP keepalive + `TCP_USER_TIMEOUT`, high-BDP
HTTP/2 adaptive receive windows, and idle-read watchdogs on HTTP/3 (~24s),
HTTP/2, and WebSocket tunnels detect silent cross-border blackholes or NAT drops
and fail over cleanly. When a gateway returns `503` (`server-overloaded` from
`--max-tunnels` or `--max-monthly-bytes`, or an unknown device on a non-proxying
replica), clients immediately fail over to the next candidate without waiting
for backoff, keeping fail-closed leak protection on throughout.

## Hardware-protected keys

Accounts can require device keys that are verified to live in secure
hardware ([Hardware-protected devices](deployment.md#hardware-protected-devices)).
Clients prove their key on their own:

- Android generates its key with key attestation and sends the attestation
  certificate chain when it first connects to a gateway.
- Windows keeps its key in the TPM 2.0 and answers the gateway's credential
  challenge with it. Windows reads the TPM through the TPM Base Services,
  which the desktop app can use because it runs as administrator.
- On Linux, pass `--hardware-key` to the CLI or to `porta-client --daemon`
  (`/dev/tpmrm0`). The key moves to the TPM, so the device enrolls again.

When an account refuses a device for lacking a hardware-protected key, the
client proves its key and connects again at once. An Android or Windows
install whose key predates this support first creates a hardware-protected
key; this changes its device ID, so the device enrolls as a new one. A device
without usable secure hardware, or a TPM without an endorsement key
certificate, shows why it was refused. macOS and iOS cannot prove their key
yet.

## Relays

When a [transport relay](deployment.md#transport-relays) forwards to the
gateway, keep the gateway's URL in the profile and set the relay as the
**Relay address** (Linux and Windows apps, Android), `--relay-address
IP:PORT` (Linux and Windows CLIs) or the `relayAddress` provider option
(macOS and iOS). The address is an IP with an optional port, such as
`203.0.113.7:8443` or `[2001:db8::7]:443`; without a port, the gateway's
port is used.

The client then dials the relay for every connection and reconnect, over
HTTP/3 and HTTP/2, and never falls back to dialing the gateway directly. It
still checks the gateway's name and certificate and authenticates to the
gateway, so a relay cannot impersonate it. Leak protection lets only the
relay through outside the tunnel. A relay forwards to one gateway, so a
profile with a relay has no backup gateways.

## Connecting automatically

Mark one profile **Connect automatically** to connect it without opening the
app:
- **Linux desktop:** the `porta-client.service` connects it whenever the
  service starts, which is at boot.
- **Windows:** the app registers a **Porta** scheduled task that starts it
  hidden in the tray at sign-in, with the elevation it needs, and connects
  the profile. Turning the option off removes the task, as does deleting
  the profile.
- **Android:** **Reconnect after device restart** does the same after a
  reboot, with the profile's backup gateways and options.

A connection that fails at startup, for example with no network yet, is
retried like any other and shows its error in the app.

## Local network access

A full tunnel sends everything through the gateway, so printers, file
shares, casting and other devices on the network you are attached to become
unreachable. Enable **Allow local network** on a profile (the Linux and
Windows apps' profile editor, the Android profile dialog, or `--allow-lan`
for the Linux and Windows CLIs). The option then lets through, outside the
tunnel:
- the private networks the device is directly attached to (RFC 1918,
  link-local and IPv6 unique-local), except any that contain the tunnel's
  own addresses or DNS server;
- the multicast and broadcast that discovery protocols such as mDNS and
  SSDP use.

Everything else, including DNS, still uses the tunnel and stays fail-closed.
Linux and Windows let only that local traffic past leak protection, and keep
DNS (ports 53 and 853) to local hosts blocked. Android routes
around those networks, and on macOS and iOS the app sets the system's
`excludeLocalNetworks` option. Split tunnels never route the local network
through the tunnel, so the option only matters for full tunnels. Devices on
the local network can reach this device, as they could before connecting.

## Signing in to captive networks

Hotel, airport and café networks often hold every connection until you sign
in on a web page. Leak protection blocks that page while the tunnel
reconnects, so the desktop clients detect such networks and let you lift
protection briefly:
- When the gateway's TLS handshake fails while protection is active (the
  network answers in the gateway's place with its own certificate), the
  Linux and Windows apps show **Network sign-in required** and keep retrying
  instead of giving up.
- While the tunnel is connecting or reconnecting, or protection is retained
  after an error, the status card offers **Sign in to network**. It removes
  leak protection, routes and DNS for up to five minutes. Open any web page
  to reach the network's sign-in page.
- Porta checks the gateway every five seconds and reconnects as soon as it
  answers with its own certificate, or when the five minutes end.
  **Reconnect now** ends the pause early, and **Disconnect** ends it without
  reconnecting.

Traffic during the pause is not protected by the tunnel, as without a VPN.
On Linux the desktop app sends the service's `sign_in_network` control
command. The command-line clients log the failure and keep retrying; stop them with
Ctrl+C, which removes protection, sign in, and start them again. Android and
Apple devices detect captive networks themselves and show the sign-in page
outside the tunnel.

## Choosing which apps use the tunnel

On Android, the profile dialog's **Apps** setting chooses which apps the
tunnel carries:
- **All apps use the tunnel** (the default);
- **Only chosen apps use the tunnel**: every other app keeps using the
  device's network directly;
- **Chosen apps bypass the tunnel**: those apps use the device's network
  directly, for example a banking app that refuses VPN addresses.

The picker lists launchable apps; up to 256 can be chosen. The choice stays on
the device: imported profiles start with all apps. Apps chosen but since
uninstalled are skipped, and a profile limited to chosen apps refuses to
connect when none of them is installed rather than tunnelling every app.
Traffic from apps outside the tunnel is not protected by it. Android's
**Block connections without VPN** setting also blocks the apps kept outside
the tunnel, so leave it off to use this option. Porta's own control traffic
always stays outside the tunnel. Desktop clients tunnel the whole device.

## Split tunnels

When the gateway advertises split-tunnel routes, clients route only those
prefixes (and the tunnel resolver) through Porta and leave all other traffic
on the local network. Leak protection covers only the advertised prefixes, so
they fail closed while the tunnel reconnects. The Linux CLI logs
`split tunnel routes=... dns_domains=...`, the Windows desktop shows a line
such as *Split tunnel · 2 networks via the gateway*, and Android adds the same
line to the connection details. See
[Split tunneling](deployment.md#split-tunneling) for per-platform DNS
behavior.

## IPv6

When the gateway offers IPv6 (see
[IPv6](deployment.md#ipv6-dual-stack)), every client configures the IPv6
address alongside the IPv4 one: Linux adds it to the TUN and routes `::/1` and
`8000::/1` (or the advertised IPv6 split prefixes) through it, Windows adds it
to the Wintun adapter and sets the adapter's IPv6 MTU and filters, and Android
adds it to the VPN with a `::/0` route. The Linux CLI logs `ipv6=ADDRESS` on
the connected line, and the Windows app and Android show both addresses.
Clients use IPv6 only when the tunnel MTU is at least 1280 bytes.

Without IPv6 from the gateway, full tunnels keep blocking IPv6 on every
platform so it cannot leave through the physical network. Split tunnels leave
IPv6 on the device's own network unless the gateway routes IPv6 prefixes; on
Android this now also applies to split tunnels, which previously blocked IPv6
for all apps.

## Subnet routers

The Linux CLI can publish the network behind its device. After an
administrator assigns subnets to the device, run it with `--subnet-router`:

```sh
sudo ./porta-client-linux-amd64 --server https://vpn.example.com --subnet-router
```

The client enables IPv4 forwarding, masquerades tunnel traffic toward the
assigned subnets, and restores forwarding when it disconnects. It logs the
subnets on connection. See [Subnet routing](deployment.md#subnet-routing-site-to-site).

## Direct paths

When the gateway runs with `--peer-to-peer`, HTTP/3 clients on split
tunnels connect directly to the other devices they may reach, through NATs
where possible, and fall back to the gateway otherwise. Nothing needs to be
configured on the device. The Linux CLI and Windows CLI log
`direct paths: 10.66.0.3 via 203.0.113.7:51820` when paths come and go,
the Linux and Windows desktop apps show the number of directly reached
devices next to the routing summary, and Android lists them in **Log**. See
[Direct paths between devices](deployment.md#direct-paths-between-devices).

## Linux CLI

Automatic Linux networking requires root, `iproute2`, `nftables`, and a running
`systemd-resolved`. `/etc/resolv.conf` must point to resolved's local stub file
and contain only its loopback nameservers. Other resolver managers and custom
policy-routing rules are rejected rather than silently left unprotected.

Make the downloaded binary executable, then run:

```bash
chmod +x porta-client-linux-amd64
read -rsp "Client token: " PORTA_TOKEN && echo
export PORTA_TOKEN
sudo --preserve-env=PORTA_TOKEN ./porta-client-linux-amd64 \
  --server https://vpn.example.com:8443
unset PORTA_TOKEN
```

Do not place the token assignment after `sudo`; `sudo` treats it as a process
argument that other local users can read.

Alternatively, keep the token in a file readable only by its owner and pass
`--token-file`; the client refuses group- or world-accessible files. This also
suits a systemd service:

```bash
sudo install -d -m 0700 /etc/porta
read -rsp "Client token: " token && echo
printf '%s\n' "$token" | sudo install -m 0600 /dev/stdin /etc/porta/client.token
unset token
sudo install -m 0755 porta-client-linux-amd64 /usr/local/bin/porta-client
sudo tee /etc/systemd/system/porta-client.service >/dev/null <<'EOF'
[Unit]
Description=Porta VPN client
Wants=network-online.target
After=network-online.target systemd-resolved.service

[Service]
ExecStart=/usr/local/bin/porta-client --server https://vpn.example.com:8443 --token-file /etc/porta/client.token
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now porta-client
```

Stopping the service restores networking. After a crash, the restarted client
reuses the recovery journal and keeps the fail-closed guard in place; run
`--cleanup-network` only when intentionally giving up the tunnel.
The Windows CLI accepts the same `--token-file` option.

The CLI configures the assigned IPv4 address, MTU, endpoint escape route,
full-tunnel routes, and per-link DNS automatically. Its owned nftables OUTPUT
guard blocks physical IPv4, IPv6, and DNS bypass while connected or reconnecting.
For a [split tunnel](#split-tunnels) it routes and guards only the advertised
prefixes.
Use `--manual-network` only when managing all routing, DNS, and protection
yourself.

The private recovery journal defaults to `/var/lib/porta/network-state.json`.
After a crash or terminal error, either reconnect using the same journal or
explicitly restore connectivity:

```sh
sudo ./porta-client-linux-amd64 --cleanup-network
```

Use the same `--network-state /private/path/network-state.json` for connection
and cleanup if overriding the default. Keep the journal until cleanup succeeds.
Cleanup removes only Porta-owned changes and removes the guard last; failed
restoration can be retried.

Automatic Linux networking supports a stable physical connection and the
standard local/main/default routing policy. It does not manage DHCP renewal,
arbitrary gateway migration, containers, forwarded traffic, or other network
namespaces. More-specific physical routes remain intact, but their non-exempt
traffic is blocked rather than leaked.

Use `--ca` for a private CA or `--thumbprint` for an exact certificate pin;
do not disable verification in production.

## Linux desktop app

The Linux desktop app runs the unified **Flutter** interface (`app/`) backed by
a privileged background service. Because networking needs root, the window runs
as your user and controls `porta-client --daemon` through the Unix socket
`/run/porta-client/control.sock` (`app/lib/services/linux_backend.dart`). The
service keeps profiles and tokens in the root-only
`/var/lib/porta-client/profiles.json` and owns the tunnel, so closing or
quitting the window leaves the connection up; only root and members of the
`porta-client` group may use the socket.

Download `porta-desktop-linux-amd64.tar.gz` from the gateway's downloads
page or the GitHub release, check it against `SHA256SUMS`, and install it.
It needs GTK 3, which Ubuntu 22.04 and later and Debian 12 and later provide:

```sh
sudo apt-get install -y libgtk-3-0
tar -xzf porta-desktop-linux-amd64.tar.gz
sudo ./porta-desktop/scripts/install-linux-desktop.sh
```

On other architectures, build and install it from a checkout (requires Flutter
and GTK 3 development files, such as `clang`, `cmake`, `ninja-build`, and
`libgtk-3-dev` on Debian and Ubuntu):

```sh
make build build-linux-desktop
sudo ./scripts/install-linux-desktop.sh
```

The installer copies `porta-client` and the Flutter bundle (`porta-desktop`) to
`/usr/local/bin`, creates the `porta-client` group and adds the invoking
user (sign out and in again for it to apply), enables `porta-client.service`,
and adds **Porta** to the applications menu. The app adds, edits, and
deletes profiles (including one-step `porta://profile?...` paste import),
connects and disconnects, plots live throughput while connected, shows the
assigned address, account limits, and split routes, and restores the network
after a failure. For a gateway with a private certificate, add `--ca PATH` or
`--thumbprint SHA256` to the service's `ExecStart` line.

## Windows

Extract `porta-client-windows-amd64.zip`. It contains:

- `porta.exe`: the unified Flutter desktop client (plus its bundled Flutter runtime
  and `porta_windows.dll` Rust FFI tunnel engine)
- `porta-cli.exe`: the command-line client
- `wintun.dll`: the pinned official Wintun driver library, verified by SHA-256
  before loading

Launch `porta.exe` for normal use. It requests administrator access, stores
multiple profiles under the current Windows account, protects tokens with
DPAPI, configures routes, DNS, and the negotiated Windows IP-interface MTU,
and restores Porta-owned network state on intentional disconnect or clean
window exit (bounded by a graceful shutdown timeout in `porta_windows.dll`).
Every exported C-FFI entry point in `porta_windows.dll` is guarded with
`std::panic::catch_unwind` so Rust panics cannot cross the FFI boundary. An
interrupted run keeps the WFP guard active; a reconnect resumes the protected
tunnel, while explicit cleanup removes the guard.

The desktop uses the same unified Flutter interface across all platforms:
connection summary, live throughput chart, VPN profile cards with one-step
`porta://profile?...` paste import, and an inline profile editor modal that
surfaces validation and save errors in place. The **Log** view supports
searching, copying, clearing, exporting to `%APPDATA%\Porta\exports`, and
**Restore network** whenever retained recovery state needs attention. The
interface supports English and Simplified Chinese, follows the system locale
initially, and provides a persistent language and theme toggle in the header.
No external browser or WebView runtime is required.

Porta snapshots, applies, and restores the Wintun IPv4 MTU through the native
Windows IP Helper API. This avoids depending on PowerShell's `NlMtuBytes`
projection, which can be empty for otherwise usable Wintun adapters.

For terminal automation with the same automatic networking and protection:

```powershell
$env:PORTA_TOKEN = "CLIENT_TOKEN"
./porta-cli.exe `
  --server https://vpn.example.com:8443 `
  --interface Porta
```

The desktop and automatic CLI journal is
`%ProgramData%\Porta\network-state.json`. The directory and journal reject
reparse points and hard links and are restricted to Administrators and SYSTEM
at high integrity. The embedded networking helper is sent directly to the
system PowerShell process instead of being written to a user-writable script.
After a terminal failure, use **Restore network** in the desktop client.
**Quit** also restores this client's owned settings and stays open if
restoration fails. Alternatively, cleanup can be run from an elevated terminal:

```powershell
./porta-cli.exe --cleanup-network
# The desktop executable also accepts --cleanup-network.
```

Only one process can own a journal. If the GUI still owns it after an error,
use its Restore network action instead of a competing CLI command. A second
GUI can quit without disrupting another process's active connection.
Disconnect with the
previous client before upgrading an existing connection; old journals that lack
exact ownership information must be restored by the client that created them.
The Rust client refuses to adopt an AppData journal because it is writable by
the desktop user and therefore cannot safely drive elevated recovery.

The Windows CLI uses the same automatic networking and fail-closed protection
as the desktop by default. `--manual-network` disables all Porta route, DNS,
MTU, and WFP changes and is intended only for operators who provide the entire
network configuration and leak protection themselves.

The advertised DNS resolver gets its own TUN host route, so a more-specific
physical network prefix cannot divert private DNS. Reconnect preserves that
route, and a DNS change installs its replacement before retiring the old route.

Windows uses persistent Windows Filtering Platform filters in Porta's own
sublayer, not changes to global Windows Firewall defaults. The physical endpoint
exception is executable/IP/port scoped; IPv4 TUN traffic (and IPv6 TUN traffic
with an IPv6 lease) and loopback are allowed, while other IPv4/IPv6 payload and
forwarding are blocked. Required IPv6 neighbor
discovery is permitted when using an IPv6 transport endpoint. Other firewall
blocks remain effective.

Physical DNS and DHCP are not exempted. A physical network change or restrictive
resolver policy may therefore require explicit cleanup and reconnection.
Persistence does not guarantee protection before the Base Filtering Engine
starts, while it is stopped, or against administrator changes. Native Windows
packet-level acceptance remains necessary before treating this as leak
certification.

For a private certificate, prefer `--ca` or an exact SHA-256 `--thumbprint`.
Do not pin an automatically renewed Let's Encrypt leaf certificate because its
thumbprint changes at renewal.

## Desktop transport and protection lifecycle

The default `--transport auto` tries HTTP/3 MASQUE and falls back to HTTP/2
packet streams when the transport is unavailable. Explicit `--transport h3` and
`--transport h2` disable automatic selection. Connections copy the handshakes
of the platform's most common browser, Edge on Windows and Firefox on Linux;
`--browser chrome`, `edge` or `firefox` picks another (see
[Client handshakes](architecture.md#client-handshakes)). Authentication, certificate,
wire-version, malformed-control, and invalid-lease failures never justify
downgrading. A lease-assignment timeout is retryable without downgrading.

Transient startup failures and interrupted sessions use bounded retry delays.
Reconnects update endpoint escape routes, address, MTU, and DNS while retaining
protection and the persistent Wintun session. Windows removes the cached
adapter exemption during a guarded dial and
revalidates/reapplies networking even when the new lease is unchanged. The
selected transport is reported rather than simply displaying
"automatic".

On a fresh connection, initial hostname resolution and the authenticated
handshake occur **before protection starts**. Protection activates before
tunnel routes are installed. Subsequent retries use cached numeric endpoints
while retaining the original hostname for TLS verification. Crash recovery uses
journaled endpoints without physical DNS. DNS changes introducing entirely new
addresses are not discovered under the guard; an explicit cleanup and fresh
connection may be needed.

Once active, the guard stays across process crashes and terminal failures.
With automatic networking, an explicit Disconnect, normal cancellation, or
`--cleanup-network` restores connectivity. In manual mode, the operator owns
all setup and restoration. Do not delete the automatic-networking journal to
bypass failed cleanup.
Linux guard persistence covers a process crash, not a reboot or external
firewall removal.
IPv6 payload is tunneled only when the gateway assigns an IPv6 address;
otherwise the necessary endpoint/control exceptions do not provide general
IPv6 connectivity.

Advertised DNS must be a numeric unicast IPv4 resolver reachable through the
tunnel; private addresses are supported, but loopback and link-local resolvers
are not.

## Tunnel MTU

Native HTTP/3 clients automatically select an MTU by default, from a
conservative 1100 baseline up to the server ceiling (1400 by default).
Only a successful, same-size bidirectional datagram probe permits an increase.
Inconclusive probing keeps the last confirmed value or 1100. Operators can
change the ceiling with `--mtu`, or use `--auto-mtu=false --mtu 1100` for
fixed behavior; clients require no extra option.

Client and server agree before the interface is configured. Linux applies the
final lease MTU, Windows applies it to the Windows IP interface as well as
Wintun, and Android passes it to `VpnService.Builder.setMtu`. Manual Windows
setup must use the MTU printed by the connected CLI, not the server ceiling.
No client-facing MTU toggle is necessary.

The interface value stays fixed for the connection. A separate per-direction
packet budget follows reductions in QUIC's live datagram capacity. Both native
client and server fragment DF-clear IPv4 packets or return rate-limited
fragmentation-needed feedback for DF-set packets; the client delivers feedback
to its local IP stack through the existing TUN receive path. These changes do
not rebuild Android's VPN interface or alter desktop routes mid-session.
Non-adapting DF flows can use a bounded, reported reliable compatibility path,
which can still incur head-of-line blocking and never exceeds the negotiated
interface ceiling. Peers omitting the optional authenticated gateway metadata
use a reported capsule exception for affected DF packets, without inventing
an ICMP source address.

Reconnects can choose another interface MTU; a change can recreate the desktop
TUN and interrupt existing flows. HTTP/2, the native multi-lane fallback, and
HTTP/3 without Datagrams retain the configured server MTU. This setting does
not apply to the HTTPS forward proxy, which has no VPN TUN interface.

The 1100 baseline is not a universal VPN-over-VPN guarantee. QUIC still needs
the outer VPN to carry at least a 1200-byte UDP payload (at least 1228 bytes
with IPv4 or 1248 with IPv6, before IP options/extension headers). A smaller
outer path needs the HTTP/2/TCP transport instead; lowering the inner MTU
cannot repair QUIC's outer minimum. Nested VPNs also require compatible
routing and firewall/kill-switch rules.

## Android

Use `porta-android-arm64-v8a.apk` for most current physical devices,
`armeabi-v7a` for older 32-bit ARM devices, or `x86_64` for an emulator.
The interface and VPN notification support English and Simplified Chinese.
Android 13 and newer expose Porta in the system per-app language settings;
older releases follow the device language.

QR onboarding has two steps:

1. In **Porta Control**, create a client or rotate its token. The compact
   token dialog provides **Copy access link** and **Save access QR**, without
   displaying a profile QR. Share the link or downloaded image privately.
   The user scans this first QR with their phone's ordinary camera or opens
   the link; Porta automatically opens the authenticated client download page,
   with no access-key entry. Install the appropriate client from that page.
2. The download page displays a separate profile QR. In the Android app, tap
   **Add profile** (the **+** button), then **Scan QR code**. Allow camera access,
   scan this second code, review the HTTPS server address and profile name,
   and tap **Save**. On the same phone, select **Copy setup** on the download
   page, then **Add profile > Paste setup** in Porta instead.

Scanning and parsing run entirely on-device without Google Play Services or a
network lookup. Clipboard text is read only when **Paste setup** is selected.
Both import methods create a new local profile; they do not
overwrite existing profiles, change TLS verification, enable auto-connect, or
start a tunnel without your approval. Manual server/token copy controls on the
download page and **Enter manually** in the app remain available.

**Treat both QR codes and their copied links like credentials.** The first
access link is encrypted and reusable until the client token is rotated or the
account is disabled or deleted; encryption does not make public sharing safe.
It works only on the HTTPS origin for which it was issued and survives a server
restart if the administrator token is unchanged. Redemption creates an
eight-hour client browser session. The second profile QR contains the actual
client token and has no independent expiry. Anyone who obtains either can
access the account, subject to its device limit.

Rotating the client token, disabling the account, or deleting it revokes access
through existing invitations and browser sessions. Changing the administrator
token invalidates invitations. Already imported profiles follow the account's
current token and enabled state. The registry persists token hashes only;
bounded client browser sessions retain encrypted token material in server
memory to render setup. Administrator browser sessions never display a client
profile QR. If you already have the client token, sign in with it to view the
setup page again instead of rotating solely to redisplay a profile QR.

For manual setup, tap **Add profile**, then **Enter manually**, and enter:

- a recognizable profile name;
- the direct gateway URL, including the port when it is not 443;
- the client token.

Android generates one ECDSA P-256 key under the Android Keystore alias
`porta-device-auth-v2`, with key attestation. It requests StrongBox where
Android reports it as available, then falls back to the ordinary Android
Keystore if StrongBox key generation is unavailable. The same key is shared by
all profiles. Clearing app data or uninstalling normally deletes it, so the
next installation creates a new enrollment.

Android reads `Settings.Global.DEVICE_NAME` when starting a connection. If it
is missing, denied, or unusable after normalization, the app uses `Build.MODEL`,
then `android`. The fallback reason and Android API version are logged without
exception contents. The name is not the device ID: changing it updates metadata
for the existing key. No `ANDROID_ID`, IMEI, serial number, or profile-provided
device ID is used.

There is no device identity in QR/paste configuration. The app sends the key's
attestation certificate chain when it first connects to a gateway, so the
gateway can verify that the key is hardware-backed (see
[Hardware-protected keys](#hardware-protected-keys)).

Approve Android's VPN prompt and enable the profile. Android prefers native
HTTP/3 MASQUE. If UDP or HTTP/3 is unavailable, it automatically falls back to
independent encrypted HTTP/2 lanes on the same port. Authentication,
certificate, and invalid-configuration failures do not trigger a fallback.

Profiles are stored locally, tokens are encrypted with Android Keystore, and
only one profile can be active. The app supports bounded reconnects, optional
reconnect after device restart, live traffic statistics, and a local diagnostic
log that excludes tokens and authorization headers.

If saved profiles cannot be read, healthy profiles remain available while saves
and deletions are paused. Use **Retry reading profiles** first. Explicit,
inline consent is required to **Archive and repair storage**: readable profiles
are retained, and the original ciphertext and encryption-key references are
archived locally rather than deleted. **Retry archived profiles** can recover
additional profiles after a temporary device-security failure without
overwriting later edits or enabling auto-connect on restored profiles.

Swipe an inactive profile at least halfway across its card, **right to edit**
or **left to delete**. The action stays armed through a small retreat, gives
haptic feedback, and then animates through; shorter swipes return to their
starting position. Profile cards have no visible Edit/Delete buttons;
equivalent accessibility actions are available on the profile name.
Deletion requires confirmation and is no longer part of the editor. Disconnect
an active or reconnecting profile before editing or deleting it. Deleting a
local profile does not revoke its token or free its server-side device slot;
an administrator must forget the enrollment separately when needed.

The connection summary shows the negotiated interface MTU. **Log** updates while
open and includes connection setup details, MTU selection, assigned address,
DNS, transport, and fallback/retry information. Automatic selection is
distinguished from a server-configured MTU; the interface value stays fixed until
the next connection. A lower live datagram packet budget is reported separately
in transport diagnostics. When an HTTP/2 fallback attempt ends, per-lane diagnostics
record drop totals, queue high-water marks, oldest queued-packet age, and
reconnect counts. The log retains the latest 200 events, includes millisecond
timestamps, and offers **Copy log** and **Clear**. Tokens are excluded, but
logs can contain server/network addresses and the device name, so
share them privately.

## macOS and iOS

The macOS and iOS apps share the unified **Flutter** client (`app/ios/`,
`app/macos/`) backed by [`PortaKit`](../apple/README.md) (`apple/`) and the
Rust `porta-apple` C-ABI static library (`Porta.xcframework`):

- **System VPN integration:** Each profile is stored as a native
  `NETunnelProviderManager` configuration (also visible in **Settings → VPN** /
  **System Settings → VPN**). Switching profiles automatically stops any other
  active Porta tunnel first.
- **Keychain & Secure Enclave storage:** Access tokens (`dev.porta.token`),
  optional manifest decryption secrets (`dev.porta.manifest-secret`), and the
  device's ECDSA P-256 `d-...` identity (Secure Enclave where available) live
  in the App Group Keychain shared only between the app and its
  `NEPacketTunnelProvider` extension.
- **Full `porta://profile?...` & native QR onboarding:** Scan a profile QR
  code with the built-in iOS/iPadOS camera scanner (`AVCaptureSession`), open a
  `porta://profile?...` deep link directly (`SceneDelegate` on iOS,
  `application(_:open:)` on macOS), or use **Paste setup** to import
  single-profile global discovery (`manifests`, `manifest_key`,
  `manifest_secret`, `doh`, `sni`, `thumbprint`, `ws_path`, `allow_lan`,
  `bypass_china`, `exclude`, `exclude_domain` / `exclude_domains`, `relays`,
  and `browser`). Editing an existing profile preserves all saved manifest and
  censorship-resistance fields.
- **Trusted Wi-Fi SSIDs, active-exit status & macOS menu bar:** Configure
  **Trusted Wi-Fi SSIDs** (one per line) to auto-pause Apple VPN On-Demand via
  `NEOnDemandRuleDisconnect`; `TunnelReport.server` reports the live connected
  gateway origin across failovers; macOS adds an `NSStatusItem` menu bar icon
  with hide-on-close.
- **Fail-closed protection:** Full tunnels enable `includeAllNetworks` when no
  bypass routes are configured and add an IPv6 blackhole shield when connected
  to IPv4-only gateways; split tunnels or profiles with bypass routes switch to
  `enforceRoutes` so excluded prefixes keep using the local network.
- **Distribution:** CI validates `Porta.xcframework`, Swift tests, and unsigned
  Flutter iOS/macOS builds; the unified **Release** workflow publishes signed
  `porta-macos-arm64.dmg` (ad-hoc signed unless Developer ID secrets are set)
  and `porta-ios-arm64-unsigned.ipa` alongside Linux/Windows/Android artifacts,
  and optionally archives, signs, and uploads both apps to App Store Connect /
  TestFlight when `APPLE_APP_STORE_UPLOAD=true`
  (see [`apple/README.md`](../apple/README.md#releasing)). Apple does not
  expose device-key hardware attestation to servers, so accounts requiring
  hardware-protected devices refuse Apple clients.

## Local HTTP CONNECT / SOCKS5 proxy (Linux & Windows)

Linux (`porta-client` CLI and `porta-client --daemon`) and Windows
(`porta-cli.exe` and `porta.exe`) include an optional pure-Rust local
**HTTP `CONNECT` + SOCKS5 (RFC 1928)** listener (`--local-proxy` or the
**Local HTTP/SOCKS5 proxy** profile field):

- Accepts `127.0.0.1:PORT`, `[::1]:PORT`, a bare non-zero port (bound to
  `127.0.0.1:PORT`), or a LAN address such as `0.0.0.0:1080` for trusted LAN
  sharing (enable **Allow local network** / `--allow-lan` when binding
  non-loopback addresses).
- Gated by `LocalProxyGate`: refuses new dials (`503` / SOCKS5 `0x02`) while
  disconnected or reconnecting and cancels all active relayed streams
  immediately upon tunnel drop.
- Enforces a single total handshake deadline (Slowloris defense), caps
  concurrency at 256 streams, preserves early `CONNECT` payloads across the
  8 KiB header boundary, and blocks loopback, link-local, multicast, broadcast,
  IPv4-mapped IPv6, and host-assigned interface IPs (`getifaddrs` on Unix,
  adapter bind check on Windows) to prevent LAN-to-host SSRF.

## Forward proxy clients

The HTTPS forward proxy ignores the Basic-auth username and authenticates only
the client token supplied as the password. All proxy clients using one account
share one logical `forward-proxy` enrollment and one combined usage record:

```sh
curl --proxy https://vpn.example.com:8443 \
  --proxy-basic --proxy-user 'laptop:CLIENT_TOKEN' \
  https://example.com/
```

For ZeroOmega, select an **HTTPS proxy**, enter the Porta hostname and port,
put any value in the required username field, and use the client token as the
password. The username cannot distinguish, limit, disconnect, or report
individual proxy installations. Porta supports only HTTPS `CONNECT` to public
destinations on port 443; it does not provide a PAC file or cache responses.
