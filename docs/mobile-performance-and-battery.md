# Mobile Performance, Data-Plane & Battery Engineering

**English** | [简体中文](zh-CN/mobile-performance-and-battery.md) · [Documentation Hub](README.md)

This playbook documents the architectural principles, empirical profiling
measurements, and hard-won engineering lessons behind Porta's low-battery mobile
operation and high-throughput data plane across Android, iOS, and Flutter.

---

## 1. Keepalive Economics: Why Unconditional Server Heartbeats Destroy Mobile Battery

A mobile cellular modem does not consume power linearly with bytes sent. Sending
even a single 40-byte QUIC `PING` packet pulls the radio out of idle/RRC_IDLE
into high-power `RRC_CONNECTED`, where it stays for an **RRC tail** of 5–15
seconds before ramping down. A naive 20-second server keepalive therefore keeps
a phone's cellular radio awake for **25–75% of every idle hour**, even when the
screen is off and zero applications are sending traffic.

### Coordinated Client-Driven Keepalive Model

Porta enforces two core rules across server and client transports:

1. **Real traffic resets the keepalive timer.** When active flows are passing
   through the tunnel, neither QUIC nor HTTP/2 needs synthetic heartbeat packets;
   keepalives exist *solely* to keep intermediate CGNAT/firewall mappings alive
   during quiet gaps.
2. **The client owns keepalive cadence; the server only enforces an idle ceiling.**
   Only the mobile client knows whether the screen is on, whether Android Doze
   or iOS `sleep()` is active, and whether foreground apps are generating traffic.

| Layer / Transport | Active Cadence | Power-Save Cadence | Idle Ceiling / Timeout | Implementation |
| --- | --- | --- | --- | --- |
| **Server QUIC (HTTP/3)** | Disabled (`None`) | Disabled (`None`) | `max_idle_timeout = 180s` | `rust/porta-server/src/ops/tls.rs` |
| **Server HTTP/2** | `120s` safety ping | `120s` safety ping | Peer idle / GOAWAY | `rust/porta-server/src/server.rs` |
| **Client QUIC (HTTP/3)** | Jittered `25–35s` (only when quiet) | `120s` floor (`QUIC_POWER_SAVE_FLOOR_KEEPALIVE`) | Coordinated with `180s` server ceiling | `rust/porta-client/src/tunnel/h3.rs` |
| **Client HTTP/2** | `3` lanes on mobile (`1` control + `2` data); `4` on desktop | `110s` (`LANE_POWER_SAVE_KEEPALIVE_INTERVAL`) | Coordinated with `120s` server | `rust/porta-client/src/tunnel/h2.rs` |
| **Client WebSocket** | Randomized anti-blackhole ping | `75s` (`POWER_SAVE_PING_INTERVAL`) | CDN proxy idle safety | `rust/porta-client/src/tunnel/ws.rs` |

> **Why 3 HTTP/2 lanes on mobile instead of 4?**  
> Each HTTP/2 lane maintains its own TLS/TCP socket, kernel buffer pair, and
> keepalive/congestion state. Mobile uses 1 dedicated control lane + 2 data
> lanes (`LANE_COUNT = 3` under `cfg(any(target_os = "android", target_os = "ios"))`),
> cutting idle socket memory, TLS handshakes, and TCP keepalive wakeups by 25%
> while preserving head-of-line isolation between control traffic and bulk flows.

---

## 2. Smart Idle Standby: Zero Heartbeats, Zero IP Leak, Sub-200ms Wake

Long keepalive intervals still wake the modem every 2 minutes. To achieve true
**zero-radio idle** overnight without exposing a single plaintext packet, Porta
implements **Smart Idle Standby** on both Android and iOS.

```mermaid
stateDiagram-v2
    [*] --> ActiveTunnel: User connects
    ActiveTunnel --> ScreenOffGrace: Android screen-off (90s) / iOS sleep() (60s)
    ScreenOffGrace --> ActiveTunnel: Real unicast traffic or screen turns on
    ScreenOffGrace --> ZeroHeartbeatStandby: Zero tunnel traffic for full grace window
    ZeroHeartbeatStandby --> FastWake: Screen on / wake() / outbound unicast IP packet on TUN
    FastWake --> ActiveTunnel: Zero-probe dial (lastConnectedEndpoint + TLS 1.3 resumption)
    FastWake --> FullResolveFallback: Stale manifest / network change / dial error
    FullResolveFallback --> ActiveTunnel: resolveCandidates() + fresh dial
```

### Critical Security & Reliability Invariants

1. **The TUN interface stays open during standby (fail-closed, zero IP leak).**
   Because the OS VPN interface remains bound, any background app attempting to
   transmit while the transport is suspended writes directly into the TUN
   descriptor rather than leaking onto the physical Wi-Fi/cellular interface.
2. **True zero-CPU blocking wait:**
   - **Android (`TunnelService.kt`):** Creates an `Os.pipe()` wake pipe and
     blocks a single thread in `Os.poll([tunFd, readPipe], -1)` (infinite kernel
     timeout — **0 CPU wakeups, 0 timers**). It wakes instantly on either
     `ACTION_SCREEN_ON` / `ACTION_WAKE_STANDBY` (writes 1 byte to `writePipe`)
     or an outbound **unicast** IPv4/IPv6 packet arriving on `tunFd` (ignoring
     noisy multicast/broadcast chatter like mDNS/SSDP/IGMP so LAN noise never
     causes false wakeups).
   - **iOS (`PortaPacketTunnelProvider.swift`):** Uses Apple's native
     `NEPacketTunnelProvider.sleep(completionHandler:)` hook with a 60-second
     idle grace window, then tears down the idle transport while keeping
     `packetFlow.readPackets` armed so `wake()` or any real unicast packet
     resumes the tunnel immediately.
3. **Zero-probe fast-path wake (Android):**
   - When waking from `IdleStandbyRequested`, `TunnelService` caches
     `lastConnectedEndpoint` and dials it directly with **0 DNS lookups and 0
     multi-gateway TLS probes**, hitting Rust's `ClientSessionMemoryCache` TLS
     1.3 session ticket resumption (~100–200ms reconnect).
   - **Mandatory invalidation & fallback rules** (caught during code review):
     - Clear `lastConnectedEndpoint` on network change, `DrainMigrationRequested`,
       tunnel stop, and manual `ACTION_SWITCH_FASTEST` re-probing.
     - Key `attemptedEndpoints` on full endpoint identity (`server|remoteAddress|transport|thumbprint|sni|wsPath|echConfig|evasion`) so a gateway rotating manifest parameters on the same IP is never skipped.
     - If the cached fast-wake candidate fails with a non-retryable protocol
       error (e.g., rotated `wsPath` returning HTTP 404 or rotated `echConfig`)
       and is *not* an `accountDenialIn(...)` rejection, fall back to
       `resolveFullEndpoints()` before failing closed.
     - Preserve `combinedRelays` (both single `currentRelay` and `currentRelays`)
       in the fast-wake `manifestRefreshBuilder`.

---

## 3. Hidden Mobile Battery Drains We Found & Eliminated

Transport keepalives are only half the battery story. Profiling real Android and
iOS lifecycles uncovered six high-impact "silent drains" outside the wire
protocol:

| Hidden Drain | Root Cause | Fix & Measured Impact |
| --- | --- | --- |
| **Background 1-second stats IPC** | `TunnelService` polled Rust stats and sent Android `LocalBroadcast`/Binder IPC every 1s even when UI was backgrounded or screen off. | Event-driven stats worker: `0` background IPCs/hr when UI has no active listener; wakes immediately when Flutter attaches (`TunnelService.kt`). |
| **Repeated AndroidKeyStore TEE decryptions** | Every status refresh/intent read `VpnProfileStore`, invoking hardware-backed AES-GCM decryption in TrustZone/StrongBox. | Content-keyed in-memory RAM cache (`VpnProfileStore.kt`) validated against encrypted payload bytes (eliminating TOCTOU races and TEE calls). |
| **Screen-off 30-min manifest fetches** | Background manifest refresher ran periodic HTTPS fetches while the screen was off. | Pause manifest refresh timer during screen-off/standby; resume cleanly on screen-on with teardown race guard. |
| **Noisy `ConnectivityManager` callbacks** | `onCapabilitiesChanged` fires continuously on signal-strength RSSI fluctuations. | Denoise `physicalCallback` to act only on actual interface/link/DNS/validated-state transitions. |
| **iOS 1-second `receiveBatch` polling & Widget disk churn** | Tight 1s FFI polling timeout and unconditional App Group JSON rewrites woke the extension CPU and wrote flash repeatedly. | Blocking `receiveBatch(timeout: 0)` until packet/close; foreground-only `reportTimer`; signature-deduplicated Widget container writes. |
| **Frequent automatic `/v1/version` HTTPS handshakes** | Reconnecting or roaming repeatedly checked `/v1/version`. | 6-hour per-origin automatic update-check throttle (`_autoUpdateCheckInterval`); switching origin or tapping manual "Check for Updates" (`force: true`) still runs immediately. |

---

## 4. Empirical Profiling Methodology & Data-Plane Optimizations

Never guess performance bottlenecks — measure with kernel and wire tools first.

### Verification Toolkit

1. **Idle wire audit (`tcpdump` + `strace`):**
   Capture 60 seconds of idle H3/H2 traffic on the gateway and verify:
   - Zero unsolicited server-originated QUIC PINGs during 35s idle windows (only
     1 client keepalive + 1 server ACK).
   - Zero timer/futex wakeups in `strace -c` during Android/iOS standby.
2. **Hot-path CPU flamegraph (`perf record -F 999 -g`):**
   Under saturated H3/H2 `porta-loadgen` throughput on Linux, `perf report`
   proved **no single Porta userspace function exceeded 1% CPU** — over 90% of
   CPU time was spent inside the Linux kernel (`nf_conntrack`, spinlocks,
   `memmove`, TUN syscalls). That proved the highest ROI optimizations were
   **reducing syscall & channel-allocation frequency per packet**, not micro-optimizing Rust crypto.
3. **On-device Android power audit (`scripts/profile-android-battery.sh`):**
   Captures `dumpsys batterystats`, `dumpsys jobscheduler`, `dumpsys alarm`,
   wakelock counts, and per-UID mobile/Wi-Fi packet counts before and after
   screen-off soak windows.

### Data-Plane Engineering Wins

- **Zero-`oneshot` pipelined sends (`send_bytes_pipelined`):** Eliminated per-packet
  `tokio::sync::oneshot` allocation and await round-trips on the TUN → transport
  upload hot path.
- **32-packet Android uplink & downlink TUN batching (`rust/porta-android/src/android.rs`):**
  - *Uplink:* Drains up to 32 packets per `fd.readable()` epoll wake and removed
    the duplicate `porta_wire::ip::parse_ip()` call (since `send_bytes_pipelined`
    already validates lease/routing ownership).
  - *Downlink:* Awaits the first `down_conn.receive()`, greedily drains up to 31
    more queued packets via `down_conn.try_receive()`, and writes the burst
    inside a single `fd.writable()` loop (re-awaiting epoll readiness only on
    `EAGAIN`, deferring any `try_receive()` error until already-drained packets
    are flushed to TUN).
- **Single-allocation iOS FFI batch send (`porta_send_batch`):** Packs multiple
  `NEPacketTunnelFlow` packets into one contiguous length-prefixed buffer across
  the Swift → Rust C-ABI boundary instead of N FFI calls per burst.

---

## 5. Flutter UI Rendering & Cold-Start Optimization Checklist

Mobile UI jank and GPU battery drain come from avoidable full-tree rebuilds and
off-screen GPU passes. Porta enforces six Flutter rendering rules:

1. **Decouple `MaterialApp` from high-frequency state:** `PortaApp` listens *only*
   to `Listenable.merge([themeModeNotifier, appLockedNotifier])` (`app/lib/main.dart`).
   Profile refreshes, latency probes, traffic samples, and log appends never
   rebuild `MaterialApp`. (Always sync `appLockedNotifier` immediately after
   `_appLock.load()` *before* `backend.initialize()` so startup failures remain
   fail-closed.)
2. **Cache `ThemeData` statically:** `buildPortaTheme(Brightness.light/dark)` is
   constructed once as `static final` fields — never rebuilt inside `build()`.
3. **Isolate 1-second tickers & pause in background:** Session elapsed timers
   and live traffic sparklines subscribe to fine-grained `ValueNotifier<int>`
   (`clockTick`, `trafficTick`) inside local `ValueListenableBuilder`s; timers
   cancel completely when `AppLifecycleState != resumed` (`setAppForeground(false)`).
4. **Lazy-mount `IndexedStack` tabs & pause off-screen `CustomPaint`:** Only
   Tab 0 builds on cold start (`_mountedTabs = {0}`); Tabs 1 and 2 mount on
   first selection. Off-screen `TrafficCard` unsubscribes from `trafficTick` and
   skips sparkline rasterization while hidden.
5. **Isolate repaints & fix list item extents:** Wrap `TrafficCard` and
   `ProfileCard` in `RepaintBoundary`, set `itemExtent: 56` on the installed-app
   `ListView.builder`, and precompile log filter `RegExp` instances.
6. **Avoid accidental iOS GPU blurs & Flutter 3.50 `ListTile` assertions:**
   - Use **opaque** `backgroundColor: palette.surface` (never `alpha < 1.0`) on
     `CupertinoNavigationBar` so iOS does not allocate a full-width per-frame
     `BackdropFilter` GPU blur pass on every scroll frame.
   - Always wrap `ListTile` / `SwitchListTile` cards in `Material(color: ..., shape: ...)`
     rather than a colored `Container`/`DecoratedBox` so ink splashes render and
     Flutter 3.50's debug assertion passes cleanly.
