# Porta user manual

**English** | [简体中文](zh-CN/user-manual.md) · [Documentation Hub](README.md)

Porta connects your computer, phone, or tablet to your organisation's private
network and global internet exits through an encrypted tunnel, and protects
your traffic on untrusted or restricted networks—from hotel and airport Wi-Fi
to carrier networks with strict firewalls.

This manual is for everyone who uses Porta day to day. If you run or manage a
gateway, see the [administrator guide](admin-guide.md),
[production deployment](deployment.md), and [architecture](architecture.md).

- [What you need](#what-you-need)
- [1. Get your access](#1-get-your-access)
  - [With an access link or QR code](#with-an-access-link-or-qr-code)
  - [With an access token or your organisation's account](#with-an-access-token-or-your-organisations-account)
  - [The Downloads page](#the-downloads-page)
  - [Single-profile setup links and QR codes](#single-profile-setup-links-and-qr-codes)
- [2. Install and connect](#2-install-and-connect)
  - [Windows](#windows)
  - [Linux desktop app](#linux-desktop-app)
  - [Linux and Windows command line](#linux-and-windows-command-line)
  - [Android](#android)
  - [iPhone and iPad (iOS and iPadOS)](#iphone-and-ipad-ios-and-ipados)
  - [Mac (macOS)](#mac-macos)
  - [Browser and app proxy without VPN](#browser-and-app-proxy-without-vpn)
- [3. Profile options](#3-profile-options)
  - [Choosing which apps use the tunnel (Android)](#choosing-which-apps-use-the-tunnel-android)
- [4. Reading the connection screen](#4-reading-the-connection-screen)
- [5. Travelling, restricted networks, and Mainland China](#5-travelling-restricted-networks-and-mainland-china)
- [6. Hotel, airport and café Wi-Fi](#6-hotel-airport-and-café-wi-fi)
- [7. Messages and what to do](#7-messages-and-what-to-do)
- [8. Troubleshooting](#8-troubleshooting)
- [9. Privacy and security](#9-privacy-and-security)

## What you need

Your administrator gives you one of these:

- an **access link** or **access QR code** that opens your personal Downloads
  page directly;
- a **`porta://profile?...` setup link** or **profile QR code** that configures
  the app in one step;
- an **access token** (a long secret string) together with a gateway address
  such as `https://vpn.example.com`;
- permission to **sign in with your organisation's account** (SSO), such as
  your work email.

Treat all of these like a password. Anyone who has them can enroll devices on
your account up to your device limit.

## 1. Get your access

### With an access link or QR code

Open the access link in your browser, or scan the access QR code with your
phone's ordinary camera app. It signs you straight into your personal
**Downloads** page with nothing to type.

### With an access token or your organisation's account

Open the gateway address in a web browser. On the landing page choose **Get
access**, then either paste your access token and choose **Continue**, or
choose **Sign in with your organisation** and sign in with your work account.

<img src="images/portal-access.png" alt="The Get access page with an access token field and a Sign in with your organisation button" width="720">

Signing in with your organisation creates your Porta account automatically the
first time. Future sign-ins open the same account, so devices you have already
set up keep working without changes.

### The Downloads page

The Downloads page provides installers for your platform, displays your
account's status, monthly quota/transfer usage, expiry, speed limit, and
enrolled devices under **Your access**, and gives you everything needed to set
up Porta under **Set up your profile**:

- a **profile QR code** to scan directly from the **Android** or **iOS /
  iPadOS** app's built-in camera scanner;
- one-tap **`porta://profile?...` deep links** and **Copy setup**, which copy
  or open a complete setup link in **Porta on Windows, Linux, Android,
  iPhone/iPad, or Mac** (always opening a confirmation dialog before saving);
- **self-service quota & device management**: view your live monthly data
  usage, expiry date, and enrolled devices (even if your monthly quota is
  exhausted or your account expired, an existing session can still view why the
  tunnel stopped), and click **Forget** (confirmed via an in-page custom
  dialog) to remove an old unused device slot on the primary gateway. On
  read-only federated regional replicas, your devices are visible read-only and
  forgetting must be done on the primary portal;
- the **Server** address and your **Token** (under **Reveal token** and **Copy
  token**) if you prefer typing fields manually.

![The Downloads page with packages for Windows, Android and Linux and the profile setup section](images/portal-downloads.png)

<img src="images/portal-downloads-phone.png" alt="The Downloads page on a phone" width="300" align="right">

On a phone the page adapts to a single column. Choose the package matching your
device:

| Device | Package |
| --- | --- |
| Windows PC (10 / 11, x64) | **Windows (x64)**, `porta-client-windows-amd64.zip` (includes desktop app `porta.exe` and CLI `porta-cli.exe`) |
| Windows 11 ARM64 device | **Windows (ARM64)**, `porta-client-windows-arm64.zip` (includes `porta-cli.exe`, `porta_windows.dll`, and ARM64 `wintun.dll`) |
| Most Android phones and tablets | **Android ARM64**, `porta-android-arm64-v8a.apk` |
| Older 32-bit Android devices | **Android ARMv7**, `porta-android-armeabi-v7a.apk` |
| Android emulators and x86-64 Chromebooks | **Android x86-64**, `porta-android-x86_64.apk` |
| Linux PC with a desktop (x86-64) | **Linux desktop app**, `porta-desktop-linux-amd64.tar.gz` |
| Linux server or terminal (x86-64 / ARM64) | **Linux command line client**, `porta-client-linux-amd64` or `porta-client-linux-arm64` |
| iPhone, iPad, or Mac | Install **Porta** via your organisation's TestFlight / MDM / signed `.ipa` or `.app` distribution, then use **Copy setup** → **Paste setup** (or open a `porta://profile?...` link directly) |

At the bottom of the Downloads page, **SHA256SUMS** lets you verify that your
downloaded installer has not been modified in transit.

<br clear="right">

### Single-profile setup links and QR codes

When your administrator deploys Porta across multiple countries or restricted
regions, **Copy setup** and the **profile QR code** give you a **single
profile** (`porta://profile?...`) that works everywhere without maintaining
separate country profiles:

- **Automatic best-gateway selection**: Porta fetches a cryptographically
  signed gateway list in the background, measures connection latency and server
  load across regions, and connects to the fastest healthy gateway.
- **Automatic failover and maintenance drain**: If a server becomes busy,
  unreachable, or enters maintenance, Porta moves to the next healthy gateway
  automatically without dropping your protection.
- **Built-in network settings**: If your administrator enabled encrypted
  DNS-over-HTTPS, CDN WebSocket rescue, TLS hostname cloaking, or domestic
  China split routing, the setup link carries all of those settings
  automatically—no advanced checkboxes to configure by hand.

## 2. Install and connect

### Windows

1. Extract `porta-client-windows-amd64.zip` into a permanent folder such as
   `C:\Program Files\Porta`. Keep it in that folder if you plan to turn on
   **Connect automatically** at sign-in.
2. Open `porta.exe` and choose **Yes** when Windows asks for administrator
   permission (required to configure the Wintun virtual adapter and Windows
   Filtering Platform leak protection). The unified Flutter desktop app is
   self-contained and requires no external WebView runtime.
3. Click **+** (**Add profile**).

<p>
<img src="images/desktop-first-run.png" alt="Porta for Windows on first start, asking you to add your first profile" width="320">
<img src="images/desktop-paste-setup.png" alt="One-step Quick setup on Windows: clicking Paste setup fills the porta://profile link and previews Fleet Auto and China Direct badges" width="320">
</p>

4. Configure your profile using either **Quick setup (one-step paste)** or
   **manual entry**:
   - **Recommended — One-step paste**: Click **Copy setup** on your Downloads
     page, then click **Paste setup** in the **Quick setup** card (or paste the
     `porta://profile?...` link directly into **Gateway URL**). Porta
     automatically extracts the profile name, previews detected capabilities
     such as **Fleet Auto** and **China Direct**, and carries your token and
     routing settings. Click **Save**.
   - **Manual entry**: Enter a **Profile name**, type the **Gateway URL**
     (`https://vpn.example.com`), and paste your **Access token** into **Access
     token** (click the eye icon to verify the token while typing). Open
     **Advanced routing & backups** only if your administrator gave you backup
     gateways or a relay address (see [Profile options](#3-profile-options)).
     Click **Save**.

<p>
<img src="images/desktop-profile-editor.png" alt="The profile editor with Quick setup, manual gateway URL, access token visibility toggle, expanded Advanced routing & backups, and options" width="320">
<img src="images/desktop-profiles.png" alt="Saved profiles with FLEET and CN capability tags, edit icon, and switches" width="320">
</p>

5. Click the **Connect** button in the status card—or flip a profile's switch
   on—to connect, and click **Disconnect** (or flip the switch off) to
   disconnect. Porta automatically negotiates the fastest protocol the network
   supports: **HTTP/3 MASQUE** first, **4-lane HTTP/2** when UDP is blocked, or
   **WebSocket rescue** through CDNs and restrictive firewalls.

<p>
<img src="images/desktop-connected.png" alt="Porta connected over HTTP/3 in Dark mode with status pills, Disconnect button, live traffic chart, and copyable tunnel IP" width="260">
<img src="images/desktop-connected-light.png" alt="Porta connected over HTTP/3 in Light mode" width="260">
<img src="images/desktop-connected-chinese.png" alt="Porta connected, shown in Simplified Chinese" width="260">
</p>

Good to know on Windows:

- **Clean shutdown & recovery:** Closing `porta.exe` gracefully disconnects any
  active tunnel and restores your Windows routes, DNS, and WFP firewall rules.
  If a crash or error ever leaves leak protection active, reopen Porta, open
  **Log**, and click **Restore network** (or run
  `porta-cli.exe --cleanup-network` in an Administrator terminal).
- **Click your assigned tunnel IP** in the connection footer to copy it to the
  clipboard.
- To edit or delete a profile, disconnect first and click the **pencil** icon
  on the profile card. When editing an existing profile, leave **Access token**
  blank to keep your saved token.
- Your access token is encrypted for your Windows user account with Windows
  DPAPI, and your device identity key is protected by your PC's **TPM 2.0**
  security chip when available.
- Click the **sun / moon** button in the top bar to switch between Dark and
  Light themes, and click **中** / **EN** at any time to switch between English
  and Simplified Chinese.

### Linux desktop app

The Linux desktop app uses the exact same unified Flutter interface and
one-step `porta://profile?...` import as Windows, Android, iOS, and macOS. It
runs on Ubuntu 22.04+, Debian 12+, and other x86-64 distributions with GTK 3:

```sh
sudo apt-get install -y libgtk-3-0
tar -xzf porta-desktop-linux-amd64.tar.gz
sudo ./porta-desktop/scripts/install-linux-desktop.sh
```

The installer registers the `porta-clientd` background service, adds **Porta**
to your desktop launcher, and adds your user to the `porta-client` group.
**Sign out of your desktop session and sign back in once** so the group
membership takes effect, then open **Porta**, click **+**, paste your
`porta://profile?...` setup link into **Gateway URL** (or enter the gateway and
token manually), and toggle the switch on.

Because the tunnel runs inside the `porta-clientd` system service, closing or
quitting the window leaves your tunnel active. Profiles and tokens are stored
by the service in a root-only file (`/var/lib/porta-client`).

### Linux and Windows command line

For headless Linux servers, containers, SSH sessions, or scripted Windows
workstations, you can connect from a terminal.

On **Linux**, connect with a single-profile setup file (`chmod 0600`) or with a
server URL and token:

```bash
chmod +x porta-client-linux-amd64

# Option A: Using a saved single-profile link from "Copy setup"
install -m 0600 /dev/null ~/.porta-profile
nano ~/.porta-profile   # paste your porta://profile?... link on one line
sudo ./porta-client-linux-amd64 --profile-file ~/.porta-profile

# Option B: Entering your token interactively for a gateway URL
read -rsp "Client token: " PORTA_TOKEN && echo
export PORTA_TOKEN
sudo --preserve-env=PORTA_TOKEN ./porta-client-linux-amd64 \
  --server https://vpn.example.com
unset PORTA_TOKEN
```

On **Windows** (in an Administrator PowerShell or Command Prompt, using
`porta-cli.exe` from the Windows zip):

```powershell
.\porta-cli.exe --profile-file C:\Porta\my-profile.txt
```

The CLI prints `connected address=...` when the tunnel is live and keeps leak
protection active until you press **Ctrl+C** to disconnect cleanly. Linux
requires `iproute2`, `nftables`, and `systemd-resolved`. To run Linux as an
unattended boot service, see the [client guide](clients.md#linux-cli).

### Android

1. **Install the app**: Open your access link on your phone (or scan the access
   QR code with your camera), download **Android ARM64** (`.apk`) from the
   Downloads page, open the downloaded file, and allow installation if Android
   prompts. Requires Android 8.0 or newer.
2. **Add your profile**: Open **Porta** and tap **+** (or **Add profile**),
   then choose how to import your settings:
   - **Scan QR code**: Point the camera at the **profile QR code** shown on
     your Downloads page on another screen.
   - **Paste setup**: On the same phone, tap **Copy setup** on your Downloads
     page first, then tap **Paste setup** in Porta.
   - **Enter manually**: Type a profile name, gateway URL, and access token.

<p>
<img src="images/android-add-profile.png" alt="The Add profile menu: Scan QR code, Paste setup, Enter manually" width="270">
<img src="images/android-profile-editor.png" alt="The Android profile dialog with name, gateway, token, apps and options" width="270">
</p>

3. Review the imported profile (if your setup uses automatic multi-region
   discovery, the gateway field shows that gateways are managed by your
   manifest) and tap **Save**. Importing never starts a connection until you
   ask it to.
4. **Connect**: Turn on the profile's switch. On your first connection, Android
   shows its standard **Connection request** prompt—tap **OK**. While
   connected, Android displays a **VPN key icon** in the top status bar.

<p>
<img src="images/android-profiles.png" alt="The saved Office profile with its switch" width="270">
<img src="images/android-vpn-consent.png" alt="Android's VPN connection request" width="270">
<img src="images/android-connected.png" alt="Porta on Android, connected over HTTP/3 with live traffic" width="270">
</p>

Good to know on Android:

- Tap the **pencil** icon on any profile card—or **swipe** the card halfway
  **right to edit** or **left to delete** (disconnect first). You can also tap
  the **Connect** / **Disconnect** button directly inside the status card.
- Profile cards show compact **FLEET** and **CN** badges when multi-region
  auto-discovery or China direct bypass is active.
- Tap the **Log** icon in the top bar to inspect connection events, active
  transport, and assigned IP addresses, or tap **Copy log** to share
  diagnostics with your administrator.
- For continuous protection, open Android **Settings → Network & internet →
  VPN → Porta** and turn on **Always-on VPN**. Only enable **Block connections
  without VPN** if every app on your phone uses the tunnel (do not enable it if
  you set certain apps to bypass the VPN or use domestic direct routing).
- On Android 13+, you can switch Porta between English and Simplified Chinese
  independently in Android's per-app language settings.

<img src="images/android-log.png" alt="The Android connection log" width="270">

### iPhone and iPad (iOS and iPadOS)

Porta for iPhone and iPad uses Apple's native Network Extension (`PortaKit`) to
protect your device across Wi-Fi and 5G/LTE cellular networks, including
IPv6-only mobile carriers.

1. **Add your profile**: Open **Porta** and tap **+** in the top-right corner,
   or open a `porta://profile?...` setup link directly:
   - **Paste setup (recommended)**: Tap **Copy setup** on your Downloads page
     in Safari, then choose **Paste setup** in Porta.
   - **Enter manually**: Enter a **Profile name**, **Gateway** URL, and
     **Access token**.

<p>
<img src="images/ios-add-profile.png" alt="Adding a profile on iPhone with inline Paste setup button, Fleet Auto and China Direct badges, token reveal toggle, and collapsible Advanced routing & backups" width="270">
<img src="images/ios-connected.png" alt="Porta on iPhone connected over HTTP/3 MASQUE with status pills, copyable IP, Disconnect button, smooth traffic chart, and Fleet/CN badges" width="270">
</p>

2. When you import a single-profile setup link (using the inline **Paste setup
   link from clipboard** button or the **+** menu), **Gateway** automatically
   shows **Managed by manifest (optional)** and previews **Fleet Auto** /
   **China Direct** badges so your iPhone or iPad discovers the lowest-latency
   regional server on its own. Expand **Advanced routing & backups** only if
   needed, choose **Allow local network** or **Connect automatically** (Apple
   VPN On-Demand), then tap **Save**.
3. **Connect**: Tap **Connect** in the status card or turn on the switch next
   to your profile. The first time you connect, iOS asks *"Porta Would Like to
   Add VPN Configurations"*—tap **Allow** and confirm with Face ID, Touch ID,
   or your passcode. While connected, **VPN** appears in the iOS status bar and
   you can tap your tunnel IP to copy it.

Good to know on iPhone and iPad:

- **Swipe right** on a profile to **Edit**, or **swipe left** to **Delete**
  (disconnect first).
- Tap **Log** in the top-left corner to view, **search**, **Copy log**, or
  **Clear** combined app and tunnel events and inspect your Device ID.
- Your access token is stored in the iOS **Keychain** shared only between Porta
  and its packet-tunnel extension, and your device key is stored in the
  **Secure Enclave** when supported by your device.
- Porta follows your iPhone or iPad language (English and Simplified Chinese),
  which you can also set per-app under **Settings → Apps → Porta → Language**.

### Mac (macOS)

Porta for Mac runs natively on Apple silicon and Intel Macs using macOS's
system `NEPacketTunnelProvider` framework.

1. Open **Porta** and click **+** in the window toolbar (or open a
   `porta://profile?...` link).
2. Click **Paste setup link from clipboard** after clicking **Copy setup** on
   your Downloads page, or fill in **Profile name**, **Gateway**, and **Access
   token** manually, then click **Save**.
3. Click **Connect** in the status card or turn on the profile's switch. On
   first use, macOS asks permission to add a VPN configuration—click **Allow**.

<img src="images/macos-connected.png" alt="Porta for Mac connected over HTTP/3 MASQUE with live throughput chart, Fleet/CN tags, edit icon, and native macOS Menu Bar quick controls" width="640">

Good to know on Mac:

- **Background VPN service:** Because macOS runs the tunnel inside Apple's
  `NEPacketTunnelProvider` network extension, your VPN stays connected even if
  you close or minimize the Porta window; reopen Porta (or use **System
  Settings → VPN**) to inspect traffic or disconnect.
- Click the **pencil** icon on any disconnected profile in the **VPN profiles**
  list to **Edit** or **Delete** it.
- Once saved, your Porta profile also appears in **System Settings → VPN**.
- Click **Log** in the toolbar to search, inspect, or copy tunnel diagnostics
  for your administrator.

### Local HTTP `CONNECT` / SOCKS5 proxy & LAN sharing (Linux & Windows)

When you want specific CLI tools (`git`, `curl`, package managers) or devices
on your trusted home LAN (game consoles, Apple TV, smart TVs) to route through
your active Porta VPN tunnel, configure a **Local HTTP/SOCKS5 proxy** on Linux
or Windows:

- **Desktop app:** Open a profile's **Advanced options** and set **Local
  HTTP/SOCKS5 proxy** to `127.0.0.1:1080` (or a bare port like `1080` for
  loopback-only access) or `0.0.0.0:1080` (with **Allow local network** enabled
  for trusted LAN devices).
- **CLI:** Pass `--local-proxy 127.0.0.1:1080` (or `--local-proxy 0.0.0.0:1080
  --allow-lan`) to `porta-client` / `porta-cli.exe`.

The listener speaks both HTTP `CONNECT` and SOCKS5 (RFC 1928) on the same port.
For leak safety, it refuses connections (`503` / SOCKS5 `0x02`) whenever the
tunnel is not **Connected**, immediately drops active proxy streams on
disconnect/reconnect, and blocks loopback, link-local, and host-assigned local
interface IPs to prevent LAN-to-host SSRF. Do not bind `0.0.0.0` on public or
untrusted Wi-Fi.

### Browser and app proxy without VPN

If you are on a locked-down work computer, remote desktop, or container where
you do not have administrator permission to install a system-wide VPN, every
Porta gateway also acts as an authenticated **HTTPS forward proxy** over
standard port 443 using your exact same access token:

- **Browser extension (such as ZeroOmega / SwitchyOmega)**:
  1. Create a new proxy profile with protocol **HTTPS**.
  2. Set **Server** to your gateway hostname (for example `vpn.example.com`)
     and **Port** to `443` (or your gateway's custom port).
  3. Enter any label (such as `browser`) as **Username**, and paste your
     **Access token** as **Password**.
- **Command-line tools (`curl`, Git, package managers)**:
  ```sh
  curl --proxy https://vpn.example.com:443 \
    --proxy-basic --proxy-user "device:$PORTA_TOKEN" \
    https://ifconfig.me/
  ```

Note: Forward-proxy mode protects only apps configured to use that HTTPS proxy
(HTTPS port 443 traffic) and counts toward your account's monthly data
allowance under a single `forward-proxy` entry. For full-device UDP/TCP and DNS
protection, use the Porta app.

## 3. Profile options

All options below are optional. When you import a profile with **Scan QR code**
or **Paste setup**, Porta configures gateway discovery, DNS-over-HTTPS, and
regional routing automatically.

| Option | Platforms | What it does |
| --- | --- | --- |
| **Gateway URL** | All | Your gateway (`https://vpn.example.com`), a pasted `porta://profile?...` setup link on Desktop, or left blank when **Managed by manifest** (`Auto-discovered gateways`) is active. |
| **Backup gateways** | All | Additional gateways sharing your account (one per line or comma-separated). Porta probes reachable gateways and fails over automatically. |
| **Relay address** | All | Optional `IP:port` (or `[IPv6]:port`) clean entry address given by your administrator when networks block direct access to the gateway hostname. Leave **Backup gateways** empty if entering a single manual relay. |
| **Allow local network** | All | Keeps local printers, NAS file shares, AirPlay/Chromecast, and LAN devices reachable directly while internet traffic and all DNS queries still use the encrypted tunnel. |
| **Bypass IP/CIDR routes** | All | Explicit IPv4/IPv6 prefixes (one per line, e.g. `198.51.100.0/24` or `2001:db8::/32`) routed directly outside a full tunnel. Strictly validated at save time. |
| **Bypass domains** | All | Hostnames (one per line, e.g. `corp.example.com`) resolved at connect time into `/32` and `/128` direct bypass routes outside a full tunnel. Note: sites sharing the same CDN anycast IP as a bypassed domain may also bypass. |
| **Local HTTP/SOCKS5 proxy** | Windows, Linux, macOS | Optional local `IP:port` or bare port (e.g. `127.0.0.1:1080`, or `0.0.0.0:1080` with **Allow local network** for trusted LAN sharing) forwarding through the active VPN tunnel. |
| **Strict Leak Guard** | iOS, iPadOS, macOS | Enables `includeAllNetworks` on full tunnels without bypass routes while explicitly keeping VoLTE, Wi-Fi Calling (`excludeCellularServices`), and Apple Push Notifications (`excludeAPNs`) reachable. |
| **Auto-Connect Rule / On-Demand** | Windows, Linux, macOS, iOS | Starts automatically at Windows sign-in, Linux boot, or via rich Apple VPN On-Demand modes (**Always**, **Untrusted Wi-Fi**, **Wi-Fi only**, **Cellular only**, or **Off**). |
| **Trusted Wi-Fi SSIDs** | iOS, iPadOS, macOS | One Wi-Fi network name per line (commas inside an SSID are preserved). Automatically pauses Apple VPN On-Demand when connected to listed trusted Wi-Fi networks. |
| **Reconnect after device restart** | Android | Reconnects automatically at boot and supports Android **Always-On VPN**, API 33+ native `excludeRoute`, dynamic `setMetered`, Quick Settings tile, **Home Screen Widget**, notification quick actions (**Disconnect** / **Fastest**), and battery-optimization whitelist guidance in **Security & Backup**. |
| **Apps** | Android | Selects whether all apps, only chosen apps, or all apps except chosen ones use the tunnel, with live search, a **Show system apps** filter, and a one-tap **Exclude China apps** preset. |
| **Security & Backup (App Bar lock icon)** | All platforms | Configure **App Lock** (Face ID, Touch ID, Android BiometricPrompt, or PIN fallback) and export/restore passphrase-encrypted `.porta-backup` profiles across all desktop and mobile platforms. |
| **Overview Quick Controls** | All platforms | One-tap **Global / China Direct** routing toggle, live active exit **RTT badge**, one-tap **Fastest Exit**, **Copy Proxy Env** shell command, **Account & Devices** self-service (view quota & forget unused devices in-app), and one-tap **Open Wi-Fi Login** for captive portals. |
| **Profile Productivity & Desktop Tray** | All platforms | Duplicate/clone profiles, search when managing 4+ profiles, share `porta://profile` links to your other devices, instant laptop sleep/wake recovery, and switch profiles or trigger **Fastest Exit** directly from the macOS, Windows, and Linux tray / menu bar. |

### Choosing which apps use the tunnel (Android)

By default every app on your phone uses the tunnel. Tap **Apps** inside the
profile editor to customize per-app routing:

- **Only chosen apps use the tunnel**: Ideal when you only want specific work
  or international apps routed through Porta while everything else uses your
  normal mobile/Wi-Fi connection.
- **Chosen apps bypass the tunnel**: Ideal for local banking, transit, or
  delivery apps that require your local domestic IP address.

<p>
<img src="images/android-app-mode.png" alt="The Apps choice: all apps, only chosen apps, or chosen apps bypass the tunnel" width="270">
<img src="images/android-choose-apps.png" alt="Choosing Chrome and Gmail from the list of apps" width="270">
</p>

Apps excluded from the tunnel use your regular network directly. Leave
Android's system **Block connections without VPN** toggle off whenever you
exclude apps.

## 4. Reading the connection screen

<img src="images/desktop-manifest-ws.png" alt="Porta connected via WebSocket CDN rescue with Auto-discovered gateways, account allowance, and direct peer count" width="320" align="right">

The **Connection** / **Status** card summarizes everything active on your
session:

- **Transport & MTU**:
  - **HTTP/3 MASQUE** (`H3` badge): Fastest UDP/QUIC tunnel with zero
    head-of-line blocking and instant Wi-Fi ↔ cellular roaming.
  - **4-lane HTTP/2 fallback** (`H2` badge): Parallel encrypted TCP lanes used
    automatically when a network blocks or throttles UDP.
  - **WebSocket rescue · CDN-compatible** (`WS` badge): Standard HTTPS/CDN
    WebSocket tunnel used automatically on strict firewalls or CDN-fronted
    gateways when both UDP and direct HTTP/2 streaming are blocked.
- **Gateway discovery**: Profiles backed by a signed global manifest show
  **Auto-discovered gateways** (`自动发现网关` in Simplified Chinese). If the
  gateway you are on drains for maintenance, Porta seamlessly migrates your
  tunnel to another healthy server in the background.
- **Routing & direct devices**:
  - *All traffic goes through the gateway* (full tunnel), *Split tunnel · N
    networks via the gateway* (organisation networks only), or *Domestic China
    direct* when Mainland China local bypass is active on your profile.
  - *N devices reached directly* appears when Porta establishes an encrypted
    peer-to-peer shortcut directly to other authorised devices on your network
    (also reachable by name under `<device>.porta.internal`).
- **Account limits**: Shows your expiration date (*Access until …*), monthly
  data usage (*88.0 GB of 500.0 GB used this month*), or speed cap (*Speed
  limited to … Mbit/s*). Porta highlights this line in amber when fewer than 7
  days remain or when 90% of your monthly allowance is used.

- **Active exit, region badges, Auto-fastest & quick profile switcher**: The
  status card shows the live connected gateway origin with its region badge
  (e.g., `SG · porta-sg.i-csu.org`). Tap **Exits** on a multi-gateway profile
  to measure live latency (RTT), tap **Auto fastest** to promote the lowest-RTT
  reachable exit automatically, or prefer a specific region. When you have two
  or more profiles, a horizontal quick-switcher strip appears at the top of the
  Overview tab for one-tap profile switching.
- **Proactive notices, iOS Shortcuts & whole-home router mode**: Porta surfaces
  deduplicated system notifications and dismissible banners when monthly quota
  reaches 80% / 100%, expiry is within 7 days, UDP automatically falls back to
  HTTP/2 or WebSocket, or a draining gateway migrates you to another exit. On
  iOS/iPadOS 16+, use the **Shortcuts** app or Siri (*Connect Porta*,
  *Disconnect Porta*, *Toggle Porta*, *Check Porta status*) to automate VPN
  rules. On Linux / Raspberry Pi / OpenWrt, use `scripts/router-gateway.sh` or
  `deploy/openwrt/porta-gateway.init` for whole-home transparent VPN routing;
  on Windows, install the optional `PortaClient` Windows Service
  (`scripts/install-windows-service.ps1`) to run `porta.exe` without UAC
  prompts. Local HTTP/SOCKS5 proxy is now supported on **Linux, Windows, and
  macOS**.
- **Adaptive phone, tablet & desktop layout + system trays**: Tablets and wide
  desktop windows automatically switch to a left `NavigationRail`, two-pane
  Overview dashboard, and multi-column Profiles grid. Use the **Android Quick
  Settings Tile** or the **macOS menu bar / Windows tray / Linux SNI tray**
  (with right-click menu) to check status and toggle the tunnel without
  reopening the full window.
- **One-tap Network Diagnostics & Update Banner**: Tap the shield/health icon
  in the top bar to run **Network Diagnostics** (profile config, gateway TCP
  reachability, and DNS resolution) and copy a **secret-redacted** report for
  support. When your gateway publishes a newer client version on `/v1/version`,
  Porta shows a dismissible **Update available** banner with a link back to
  your own Portal Downloads page—never contacting third-party update servers.

**Real-time traffic** plots live download (green) and upload (blue) rates,
alongside your assigned IPv4/IPv6 tunnel addresses, connected duration, and
session transfer totals. During **Connecting** and **Reconnecting**, Porta
holds traffic safely rather than allowing packets to leak outside the tunnel.

<br clear="right">

## 5. Travelling, restricted networks, and Mainland China

Porta is engineered to work reliably across international borders, hotel
firewalls, campus networks, and Mainland China ISPs without manual tweaking:

- **One profile across countries**: Keep using your single **Auto-discovered
  gateways** profile when travelling. Porta automatically probes available
  regional gateways, avoids overloaded or blocked endpoints, and switches
  between **HTTP/3 (`H3`)**, **HTTP/2 (`H2`)**, and **WebSocket (`WS`)** on its
  own. If a carrier silently drops UDP packets shortly after connecting, Porta
  detects the stall and switches to TCP automatically for the rest of your
  session.
- **Encrypted DNS and 5G IPv6-only networks**: Porta resolves gateway and
  manifest hostnames over encrypted **DNS-over-HTTPS (DoH)** to prevent DNS
  tampering, and automatically synthesizes IPv6 NAT64 addresses on IPv6-only
  mobile data networks.
- **Domestic China direct routing (`bypass_china`)**: When your administrator
  includes China split routing in your setup link, domestic Mainland China
  websites, banking, maps, ride-hailing, and streaming services connect
  directly through your local ISP for low latency and domestic IP
  compatibility—while international traffic and **all DNS queries** stay
  encrypted through the Porta gateway (which resolves `.cn` and major domestic
  services using privacy-truncated domestic DNS so local CDNs stay fast).
- **Updating a setup link when blocked**: If your administrator publishes new
  bootstrap mirrors or clean relay IPs, simply copy the updated
  `porta://profile?...` link and import it again, or enter an emergency
  `IP:port` **Relay address** provided by your administrator.

## 6. Hotel, airport and café Wi-Fi

Public Wi-Fi hotspots (hotels, airports, trains, cafés) often intercept
connections until you sign in on a captive web page. Because Porta blocks
unprotected traffic while connecting, the desktop app detects when a hotspot is
holding the connection and offers **Network sign-in required**:

<p>
<img src="images/desktop-network-sign-in-required.png" alt="Network sign-in required, with a Sign in to network button" width="320">
<img src="images/desktop-paused-for-sign-in.png" alt="Paused for network sign-in, with a countdown and a Reconnect now button" width="320">
</p>

1. Click **Sign in to network**. Porta pauses leak protection for up to five
   minutes.
2. Open any website in your browser, complete the hotel or airport Wi-Fi
   sign-in page, and accept its terms.
3. Porta reconnects automatically as soon as it can reach a gateway (or when
   the five-minute timer ends). Click **Reconnect now** to resume protection
   immediately.

Do not open sensitive work apps during the sign-in pause—wait until Porta shows
**Connected** again.

- **Android**: Tap Android's system *"Sign in to Wi-Fi network"* notification
  and complete sign-in; Porta finishes connecting automatically afterwards.
- **iPhone, iPad, and Mac**: If the hotspot sign-in sheet does not appear while
  a profile is connecting, turn the profile switch off briefly, complete the
  Wi-Fi sign-in sheet, and turn the profile switch back on.
- **Command line**: Press **Ctrl+C**, complete Wi-Fi sign-in, then start the
  CLI again.

## 7. Messages and what to do

| Message | What it means | What to do |
| --- | --- | --- |
| *This device is waiting for administrator approval.* | Your organisation approves new devices before their first connection. | Ask your administrator to approve your device (share your device name or Device ID from **Log** if asked), then toggle the switch on again. |
| *This account accepts no new devices.* | New device enrollment is turned off on your account. | Ask your administrator to re-open enrollment or approve a slot for your device. |
| Gateway returned *HTTP 401* / authentication failed | The access token was mistyped or rotated, your account was disabled, or your account's maximum device count is full. | Re-copy the setup link or token from your Downloads page (sign in with SSO if your organisation uses it), or ask your administrator to forget an old device you replaced. |
| *Your administrator has not allowed this device to connect.* | This specific device was denied in the admin console. | Contact your administrator. |
| *This account has expired.* | Your account's access end date has passed. | Ask your administrator to extend your account. |
| *This account has used its monthly data allowance.* | Your account reached its monthly transfer quota across all your devices. | Allowance resets automatically on the 1st of next month (00:00 UTC), or ask your administrator to raise your quota. |
| *This version of Porta is too old for the gateway.* | The gateway enforces a newer minimum client version. | Download and install the current Porta package from your Downloads page. |
| *This account accepts only devices whose key is protected by secure hardware…* | Your account requires cryptographic hardware attestation (Windows TPM 2.0 or Android hardware/StrongBox keystore), and this device could not provide it. | Use a supported Windows PC with TPM 2.0 enabled or an Android device with hardware keystore, or ask your administrator about a separate account for Linux, Mac, or iOS devices. |
| **Network sign-in required** | Local Wi-Fi is intercepting connections for a captive login page. | Follow [Hotel, airport and café Wi-Fi](#6-hotel-airport-and-café-wi-fi). |
| **Network recovery available** | Porta kept its firewall kill-switch engaged after an unexpected stop so no traffic leaked. | Toggle your profile on to reconnect, or click **Restore network** to return to normal unencrypted internet. |

<img src="images/desktop-hardware-required.png" alt="A connection error explaining that the account requires a hardware-protected device" width="320">

## 8. Troubleshooting

### I have no internet after an error or crash

On Windows and Linux, Porta installs host firewall rules that block traffic
outside the tunnel even if the tunnel drops unexpectedly, preventing accidental
IP leaks. When that happens, the app displays **Network recovery available**:

- **To resume protected access**: Turn your profile's switch back on.
- **To browse normally without Porta**: Open **Log** (the list icon in the top
  bar) and click **Restore network**.

<p>
<img src="images/desktop-recovery.png" alt="Network recovery available after an error" width="320">
<img src="images/desktop-restore-network.png" alt="The connection log with Restore network, Export and Clear" width="320">
</p>

From a terminal, you can clear recovery rules directly:

- **Linux**: `sudo ./porta-client-linux-amd64 --cleanup-network`
- **Windows (Administrator terminal)**: `porta-cli.exe --cleanup-network`

On **Android, iPhone, iPad, and Mac**, turning off the profile switch restores
normal networking immediately (unless you manually enabled the OS-level *Block
connections without VPN* setting in Android).

### It connects slowly, stalls, or keeps reconnecting

- **Check the active transport**: Look at the Connection card. If a network
  blocks UDP, Porta automatically switches from `H3` to `H2` or `WS` within a
  few seconds.
- **Disconnect other VPNs or proxy tools**: Running two VPNs or system proxy
  tools at the same time creates routing loops and MTU fragmentation. Turn off
  any other VPN client before connecting Porta.
- **Refresh your single-profile setup**: If you are on a heavily filtered
  network and an older static gateway URL is blocked, ask your administrator
  for a manifest-backed `porta://profile?...` setup link or a clean **Relay
  address** (`IP:port`).
- **Inspect the Log**: Open **Log** in the app header to see which gateway
  addresses and transports were tried and the exact reason an attempt failed.

### Local printers, AirPlay, Chromecast, or NAS shares stop working

Disconnect the profile, edit it, turn on **Allow local network**, save, and
reconnect. Your local subnet stays directly reachable while internet traffic
and DNS stay protected.

### A local banking or streaming app refuses to work over the VPN

- On **Android**, edit the profile → **Apps** → **Chosen apps bypass the
  tunnel**, and check that app.
- In **Mainland China**, ask your administrator for a setup link with
  `bypass_china=1` enabled so domestic Mainland services automatically use your
  local connection across Windows, Linux, Android, iPhone/iPad, and Mac.

### "Certificate" or "untrusted" errors

Verify that your **Gateway URL** matches your Downloads page character for
character. Never ignore an unexplained certificate error on public Wi-Fi—it
indicates that a middlebox or attacker is intercepting the TLS connection.

### Sending connection logs to your administrator

- **Windows & Linux desktop**: Click the **Log** button in the top bar to
  filter entries with the search box, click **Copy** to copy the log to your
  clipboard, or choose **Export** (saved on Windows under
  `%APPDATA%\Porta\exports`).
- **Android, iPhone, iPad, & Mac**: Tap or click **Log** to filter or inspect
  events and choose **Copy log**.

Logs stay strictly on your device until you export or copy them. They **never**
contain your secret access token, though they do include gateway addresses,
timestamps, and your device name—share them only with your administrator.

<img src="images/desktop-connection-log.png" alt="The desktop connection log with search filter, Copy, Export, Clear, and version badge" width="320">

## 9. Privacy and security

- **Hardware-backed per-device identity**: The first time Porta runs, it
  generates a unique cryptographic device key (`d-…`) that never leaves your
  device—protected by **TPM 2.0** on Windows, **Android Keystore / StrongBox**
  on Android, **Keychain / Secure Enclave** on iPhone, iPad, and Mac, and a
  root-only key file on Linux. Your access token only enrolls that device key;
  if an administrator revokes one lost laptop or phone, your other devices keep
  working.
- **Reinstalling creates a new device slot**: Uninstalling the mobile app,
  wiping app data, or deleting Porta's local state directory generates a fresh
  device key, which counts as a new device on your account. Deleting a profile
  inside Porta keeps your device key intact. Ask your administrator to forget
  old devices you have retired.
- **What your administrator can and cannot see**: Administrators can see your
  enrolled device names (such as PC hostname or phone model), connection times,
  client source IP, assigned tunnel IPs, active transport (`H3`, `H2`, `WS`),
  and total bytes transferred for quota accounting. Porta **does not** log
  browsing history, DNS query logs per user, or packet contents—though, as with
  any VPN, decrypted internet traffic exits through the gateway you connect to
  (end-to-end HTTPS websites remain TLS-encrypted all the way to the website).
- **Protect your setup credentials**: Keep your access token, QR codes, and
  copied `porta://profile?...` links private. If you suspect one was shared
  accidentally, ask your administrator to rotate your token—existing
  unauthorized sessions are disconnected immediately.

