# Porta for iOS and macOS

`apple/` holds `PortaKit` (the Swift package for Apple's `NEPacketTunnelProvider`)
and `Tunnel/PacketTunnelProvider.swift`. The iOS and macOS user interfaces live
in the unified Flutter application under `app/` (`app/ios/` and `app/macos/`).

```
apple/
  Package.swift                     PortaKit + the CPorta binary target
  Sources/PortaKit/
    DeviceIdentity.swift            Secure Enclave (or keychain) device key
    TunnelSession.swift             connect, send, receive, cancel
    TunnelSettings.swift            NEPacketTunnelNetworkSettings for a session
    TunnelReport.swift              what the extension tells the app
    Profile.swift                   porta://profile setup links
    PortaPacketTunnelProvider.swift the packet tunnel extension
  Tunnel/
    PacketTunnelProvider.swift      the packet tunnel extension principal class
  Widgets/
    PortaWidgets.swift              WidgetKit, iOS 18 ControlWidget & Live Activity sources
    README.md                       Xcode target setup guide for Widgets & Dynamic Island
app/
  ios/Runner/AppDelegate.swift      Flutter bridge & native QR scanner (iOS)
  ios/Runner/SceneDelegate.swift    UIScene porta:// deep-link forwarding (iOS)
  macos/Runner/MainFlutterWindow.swift Flutter bridge & NSStatusItem tray (macOS)
rust/porta-apple/                   the C interface (include/porta.h)
```

## The apps

The iOS, iPadOS, and macOS apps share the unified adaptive Flutter UI (`app/`)
with Linux, Windows, and Android (supporting iPhone, iPad split/rail tablet
layouts, and macOS menu bar tray), backed by native `NETunnelProviderManager` +
Keychain storage and `PortaKit`:

- **Profiles** are system VPN configurations, so they also appear under
  Settings → VPN. Each profile's access token (`dev.porta.token`) and optional
  manifest decryption secret (`dev.porta.manifest-secret`) are stored in the
  shared App Group Keychain, accessible only to Porta and its packet tunnel
  extension. Add a profile by scanning a QR code with the native iOS camera
  scanner (`AVCaptureSession`), opening a `porta://profile?...` deep link
  (forwarded through `SceneDelegate` on iOS and `application(_:open:)` on
  macOS into a confirmation sheet—never auto-saving), pasting a setup link, or
  entering fields manually. Full `porta://profile?...` parsing supports
  manifest mirrors, `manifest_key`, `manifest_secret`, `doh`, `sni`,
  `thumbprint`, `ws_path`, `bypass_china`, `exclude`, `exclude_domain` /
  `exclude_domains`, `allow_lan`, `relays`, and `browser` while preserving all
  fleet/censorship-resistance options across edits.
- **Options:** backup gateways, preferred-exit RTT picker, a relay address,
  custom IP/CIDR (`excludeRoutes`) and domain (`excludeDomains`, pre-resolved
  concurrently with a 2-second deadline before tunnel DNS activates and cached
  across reconnects), **Allow local network** (`excludeLocalNetworks`),
  **Connect automatically** (connect on demand on any network; one profile at
  most), and **Trusted Wi-Fi SSIDs** (`NEOnDemandRuleDisconnect` with
  `ssidMatch`, one SSID per line). Activating a profile automatically stops any
  other active Porta tunnel first.
- **Fail closed & safe Apple services:** full tunnels set `includeAllNetworks`
  when `strictLeakGuard` is enabled and no bypass rules are active, while
  explicitly enabling `excludeCellularServices = true` (iOS 16.4+) and
  `excludeAPNs = true` (iOS 16.4+ / macOS 13.3+) so VoLTE, Wi-Fi Calling, and
  Apple Push Notifications stay reliable (plus an explicit IPv6 blackhole
  shield on IPv4-only gateways). When bypass rules or a split tunnel are
  configured, `enforceRoutes` is enabled instead so excluded routes keep
  reaching the local network cleanly.
- **On-Demand automation, power saving & seamless handoff:** supports rich
  `NEOnDemandRule` modes (`off`, `always`, `untrusted_wifi`, `wifi_only`,
  `cellular_only`) alongside Trusted Wi-Fi SSIDs; overrides
  `NEPacketTunnelProvider.sleep`/`wake` for adaptive mobile keepalives;
  uses batched FFI (`porta_send_batch`/`porta_receive_batch`) with an iOS
  50 MiB constrained memory profile; attempts live HTTP/3 QUIC connection
  migration on `defaultPath` handoffs; and snoops lease-DNS responses for
  dynamic wildcard `excludeDomains`. See `apple/Widgets/README.md` to attach
  the included WidgetKit, iOS 18 Control Center `ControlWidget`, and Dynamic
  Island Live Activity extension target.
- **Status, diagnostics & updates:** connection state, live active exit origin
  (`TunnelReport.server`, even across failovers or manifest-only profiles),
  ISO-8601 `connectedAt` timestamp, transport, MTU, routing and account limits,
  live traffic, one-tap Network Diagnostics with redacted export, gateway
  `/v1/version` update notices, and a log combining the app's and the
  extension's events. The extension answers `TunnelReport.request` messages;
  why a tunnel stopped reaches the app through `fetchLastDisconnectError`, with
  the same denial messages as the other clients.
- English and Simplified Chinese.

The device key is a P-256 key in the Secure Enclave where available,
falling back to a keychain key, in the keychain group the app and extension
share, so both report the same `d-...` device ID. Apple offers no way for a
device to prove its key to a server, so accounts that require
hardware-protected devices refuse Apple devices.

The Mac app is built for the Mac App Store: there, a packet tunnel can be an
app extension. A Mac app distributed outside the store would need its tunnel
as a system extension instead.

## Build

On macOS with Xcode, rustup, and Flutter:

```sh
make build-apple       # apple/build/Porta.xcframework (macOS, iOS, iOS simulator)
make test-apple        # swift test, then an iOS build of PortaKit
make build-apple-apps  # builds the unified Flutter iOS and macOS apps unsigned
```

CI runs all three on every push. `make test-apple-ffi` runs on Linux: it
links a C program against `libporta.a` and checks the C interface end to end
against a real gateway in network namespaces.

To run the apps from Xcode on your own devices, open `app/ios/Runner.xcworkspace`
or `app/macos/Runner.xcworkspace` (or run `flutter run` inside `app/`). Network
extensions do not run in the iOS simulator, so use a real iPhone or iPad.

## Setting up the Apple Developer account

Do this once. None of it needs to be shared: the release workflow signs with
an App Store Connect API key kept in GitHub secrets.

1. **Join the Apple Developer Program** at
   <https://developer.apple.com/programs/enroll/> ($99 a year), as an
   individual or, to publish under a company name, as an organization (which
   needs a D-U-N-S number). Note the **Team ID** under **Membership details**
   at <https://developer.apple.com/account>.
2. **Register the two bundle IDs** under **Certificates, Identifiers &
   Profiles → Identifiers → +** → **App IDs** → **App**, each with the
   **Network Extensions** capability:
   - `dev.porta.app`, described as *Porta*;
   - `dev.porta.app.tunnel`, described as *Porta Tunnel*.

   If `dev.porta.app` is already taken, use your own, such as
   `com.example.porta` and `com.example.porta.tunnel`, and update the bundle
   identifiers in `app/macos/Runner/Configs/AppInfo.xcconfig` and
   `app/ios/Runner.xcodeproj/project.pbxproj`.
3. **Create the app record** in App Store Connect
   (<https://appstoreconnect.apple.com>) under **Apps → + → New App**: choose
   **iOS** and **macOS**, a name that is free on the App Store (such as
   *Porta Secure Access*; *Porta* alone may be taken), the bundle ID
   `dev.porta.app`, and any SKU, such as `porta`.
4. **Create an API key** under **Users and Access → Integrations → App Store
   Connect API → Team Keys → +**, with **Admin** access, which automatic
   signing needs to create certificates. Download `AuthKey_KEYID.p8`: Apple
   offers it only once. Note the **Key ID** and the **Issuer ID** shown above
   the list.
5. **Add four repository secrets** under the repository's **Settings →
   Secrets and variables → Actions → New repository secret**, or with `gh`
   on the computer that has the key file:

   ```sh
   gh secret set APPLE_TEAM_ID --body ABCDE12345
   gh secret set ASC_KEY_ID --body KEYID12345
   gh secret set ASC_ISSUER_ID --body 00000000-0000-0000-0000-000000000000
   gh secret set ASC_KEY_P8 < AuthKey_KEYID12345.p8
   ```

   Then delete the downloaded `.p8` file, or keep it in a password manager.
   Revoking the key in App Store Connect withdraws the workflow's access.

## Releasing

1. Every signed GitHub Release produced by `.github/workflows/release.yml`
   automatically builds `Porta.xcframework` and attaches `porta-macos-arm64.dmg`
   (Developer ID signed & notarized when `APPLE_DEVELOPER_ID_APP` and
   App Store Connect secrets are configured, otherwise ad-hoc signed) and
   `porta-ios-arm64-unsigned.ipa` (signed into `SHA256SUMS.sig`). To also
   archive and upload both apps directly to App Store Connect / TestFlight
   after each release, set the repository variable
   `APPLE_APP_STORE_UPLOAD=true` and configure the four secrets in the
   `app-store` environment (`scripts/upload-apple.sh`). The version is `VERSION`
   and the build number is the workflow's run number.
2. In App Store Connect, answer the export compliance question for the build.
   Porta uses standard encryption (TLS 1.3 and QUIC).
3. **TestFlight:** add yourself and other testers under **TestFlight →
   Internal Testing**. Testers install the **TestFlight** app and accept the
   invitation; the Mac build installs through TestFlight for Mac.
4. **App Store:** add the description, screenshots, the support and privacy
   policy URLs, and the review notes. Review notes for a VPN should say what
   the app is for and give the reviewer a profile setup link or a token for
   a working gateway. Then submit each platform for review.

## Using PortaKit directly

An app imports a profile, stores the token in the keychain and saves a
`NETunnelProviderManager`:

```swift
let profile = try Profile(setupLink: scannedLink)
let tunnel = NETunnelProviderProtocol()
tunnel.providerBundleIdentifier = "com.example.porta.tunnel"
tunnel.serverAddress = profile.server
tunnel.passwordReference = tokenPersistentReference
tunnel.providerConfiguration = [
    "identityTag": "dev.porta.device-key",
    "accessGroup": "TEAMID.com.example.porta",
    "backupServers": [],
    "transport": "auto",
    // "relayAddress": "203.0.113.7:8443", // dial a relay that forwards to the gateway
]
tunnel.includeAllNetworks = true   // fail closed for a full tunnel
tunnel.excludeLocalNetworks = true // the "Allow local network" option
```

See also: [Documentation Hub](../docs/README.md) ·
[Unified Flutter App (`app/`)](../app/README.md) ·
[Client Guide: macOS and iOS](../docs/clients.md#macos-and-ios)

The extension's principal class is `PortaPacketTunnelProvider` (or a
subclass). It loads the device key, connects to the first gateway that
accepts the device, applies the assigned addresses, routes and DNS (IPv6
included when the gateway is dual-stack, split tunnels routing only their
prefixes), and reconnects with backoff when the tunnel drops. Keys and
tokens live in the data protection keychain, also on macOS.

## C interface

`rust/porta-apple/include/porta.h` is the contract. Calls block, so run them
off the main thread. Statuses are `PORTA_OK`, `PORTA_RETRYABLE` (try again
or another gateway), `PORTA_PERMANENT` and `PORTA_DENIED`, whose message
starts with `account-denied:<code>:` as on the other clients.
`porta_session_info` returns the session's settings as JSON, matching
`SessionInfo`.
