# 移动端省电、数据面与 UI 性能工程手册

[English](../mobile-performance-and-battery.md) | **简体中文** · [文档总览](README.md)

本手册系统沉淀 Porta 在 Android、iOS 与 Flutter 跨平台客户端上的省电原理、工具实测证据、高吞吐数据面优化与 UI 渲染避坑经验，重点解释「**为什么这样设计**」以及「**什么做法曾经导致耗电或卡顿**」。

---

## 1. 保活（Keepalive）的能耗真相与端云协同设计

手机蜂窝基带的功耗并非与字节数成正比：哪怕只发一个 40 字节的 QUIC `PING`，也会把基带从空闲态（`RRC_IDLE`）拉起到高功耗态（`RRC_CONNECTED`），并持续 **5–15 秒的射频尾耗（RRC Tail）** 才能重新休眠。因此，无条件的服务端 20 秒心跳会让手机在息屏完全无流量时，每小时仍有 **25–75% 的时间处于高功耗射频唤醒态**。

### 端云协同保活原则

1. **有业务流量时自动重置，绝不发多余心跳**：只要隧道里有正常数据包经过，NAT/防火墙会话映射会自动刷新，保活包**只在静默期**才发送。
2. **客户端主导频率，服务端只守上限**：只有手机端知道屏幕是否点亮、是否进入 Android Doze 或 iOS `sleep()`，因此服务端禁止主动下发高频 PING，改为设置合理的空闲超时上限。

| 层级 / 传输 | 活跃期心跳 | 省电期心跳 | 空闲超时 / 协同关系 | 源码位置 |
| --- | --- | --- | --- | --- |
| **服务端 QUIC (HTTP/3)** | 关闭（`None`） | 关闭（`None`） | `max_idle_timeout = 180s` | `rust/porta-server/src/ops/tls.rs` |
| **服务端 HTTP/2** | `120s` 兜底 | `120s` 兜底 | 对端空闲 / GOAWAY | `rust/porta-server/src/server.rs` |
| **客户端 QUIC (HTTP/3)** | `25–35s` 随机抖动（仅静默期） | `120s` 下限（`QUIC_POWER_SAVE_FLOOR_KEEPALIVE`） | 严格小于服务端 `180s` 上限 | `rust/porta-client/src/tunnel/h3.rs` |
| **客户端 HTTP/2** | 移动端 `3` 通道（1 控制 + 2 数据）；桌面 `4` 通道 | `110s`（`LANE_POWER_SAVE_KEEPALIVE_INTERVAL`） | 协同服务端 `120s` | `rust/porta-client/src/tunnel/h2.rs` |
| **客户端 WebSocket** | 随机负载防黑洞心跳 | `75s`（`POWER_SAVE_PING_INTERVAL`） | 兼顾 CDN 边缘代理超时 | `rust/porta-client/src/tunnel/ws.rs` |

> **为什么手机端 HTTP/2 采用 3 通道而不是 4 通道？**  
> 每多一条 H2 通道就多一套 TLS/TCP 套接字、内核收发缓冲和保活状态。移动端采用 `LANE_COUNT = 3`（1 条独立控制通道 + 2 条数据通道），既保留了控制面与大流量的队头阻塞隔离，又将空闲套接字内存、TLS 握手和 TCP 心跳唤醒直接降低 **25%**。

---

## 2. Smart Idle Standby：零心跳、零 IP 泄漏、200ms 秒连

即便将保活拉长到 120 秒，整夜待机仍会每两分钟唤醒一次基带。Porta 在 Android 和 iOS 上进一步实现了 **Smart Idle Standby（智能零耗电休眠）**：

```mermaid
stateDiagram-v2
    [*] --> ActiveTunnel: 用户点击连接
    ActiveTunnel --> ScreenOffGrace: Android 息屏静默 90s / iOS sleep() 静默 60s
    ScreenOffGrace --> ActiveTunnel: 出现真实单播流量或亮屏
    ScreenOffGrace --> ZeroHeartbeatStandby: 静默期满，挂起底层传输（0 心跳 / 0 射频唤醒）
    ZeroHeartbeatStandby --> FastWake: 亮屏 / wake() / TUN 收到出站单播 IP 包
    FastWake --> ActiveTunnel: 零探测快路径（复用 lastConnectedEndpoint + TLS 1.3 会话恢复）
    FastWake --> FullResolveFallback: 清单轮换 / 切网 / 建连失败
    FullResolveFallback --> ActiveTunnel: 回退完整 resolveCandidates() 重新建连
```

### 必须死守的三条安全与可靠性不变量

1. **休眠期间绝不关闭 TUN 接口（Fail-Closed，零 IP 泄漏）**：底层传输挂起时，操作系统 VPN 接口保持绑定状态，任何后台 App 发出的包都只会进入 TUN，不会绕过 VPN 泄漏到物理网卡。
2. **真正的零 CPU 空转阻塞等待**：
   - **Android（`TunnelService.kt`）**：建立 `Os.pipe()` 唤醒管道，单线程阻塞在 `Os.poll([tunFd, readPipe], -1)`（内核级无限超时，**0 定时器、0 CPU 轮询**）。一旦收到 `ACTION_SCREEN_ON` / `ACTION_WAKE_STANDBY`（往写端写 1 字节）或 TUN 出现真实**单播** IPv4/IPv6 包，立即唤醒；自动过滤 mDNS/SSDP/IGMP 等局域网组播广播噪音，防止误唤醒。
   - **iOS（`PortaPacketTunnelProvider.swift`）**：挂接系统 `sleep(completionHandler:)` 回调，静默 60 秒后暂停底层会话，同时保持 `packetFlow.readPackets` 就绪，亮屏 `wake()` 或任意单播流量到达时瞬间恢复。
3. **Android 零探测快路径唤醒（~100–200ms 秒连）**：
   - 休眠唤醒后直接复用上一次验证过的 `lastConnectedEndpoint` 建连，跳过 DNS 查询和多节点 TLS 测速探测，直接命中 Rust `ClientSessionMemoryCache` 的 TLS 1.3 Session Ticket 恢复。
   - **关键失效与兜底规则**（均经严格审查验证）：
     - 切换物理网络、触发 `DrainMigrationRequested`、停止隧道、或用户主动点击「最快节点（`ACTION_SWITCH_FASTEST`）」时，必须清空 `lastConnectedEndpoint`。
     - `attemptedEndpoints` 去重键必须包含完整端点属性（`server|remoteAddress|transport|thumbprint|sni|wsPath|echConfig|evasion`），避免节点 IP 未变但清单轮换了证书指纹或 `wsPath` 时被误跳过。
     - 若快路径遇到非账号拒绝类错误（如 `wsPath` 轮换导致 404、`echConfig` 轮换导致握手失败），必须先清空缓存并回退到 `resolveFullEndpoints()`，不可直接进入封锁态。
     - 快路径下的 `manifestRefreshBuilder` 必须同样携带 `combinedRelays`（含单中继 `currentRelay`）。

---

## 3. 实测揪出的 6 大「隐形耗电大户」

网络保活只是耗电的一半，我们在真实 Android / iOS 生命周期排查中揪出了 6 个极易被忽视的后台耗电元凶：

| 隐形耗电点 | 根因 | 优化方案与效果 |
| --- | --- | --- |
| **后台每秒 stats IPC** | 即使 App 退到后台或息屏，`TunnelService` 仍每秒查 Rust 统计并走 Binder/广播推送 UI。 | 改为事件驱动统计线程：无前台监听时后台 IPC 降为 **0 次/小时**，前台附着立即恢复推送。 |
| **AndroidKeyStore TEE 反复解密** | 每次状态查询都读 `VpnProfileStore`，频繁唤起硬件安全区（TrustZone / StrongBox）做 AES-GCM 解密。 | 引入按密文字节校验的内存缓存（消除 TOCTOU 竞态与重复 TEE 调用）。 |
| **息屏期 30 分钟清单刷新** | 锁屏期间定时任务仍周期发起 HTTPS 清单拉取。 | 息屏/休眠期间暂停清单刷新定时器，亮屏时安全恢复（加销毁竞态锁）。 |
| **高频 `ConnectivityManager` 回调** | Wi-Fi/蜂窝信号强度（RSSI）轻微抖动就会连续触发 `onCapabilitiesChanged`。 | 对 `physicalCallback` 去噪，仅在网卡/路由/DNS/网络验证态真正变化时触发重连。 |
| **iOS 每秒 `receiveBatch` 空转与 Widget 重复落盘** | FFI 短超时轮询与无差别重写 App Group 共享 JSON 文件频繁唤醒扩展进程。 | 改为阻塞式 `receiveBatch(timeout: 0)`、仅前台开启 `reportTimer`、基于签名去重后再写 Widget 磁盘。 |
| **高频自动更新检查** | 每次重连/漫游都重复发起 `/v1/version` HTTPS 握手。 | 同一来源自动更新检查增加 **6 小时节流**；切换不同网关或手动点击「检查更新」（`force: true`）仍立即执行。 |

---

## 4. 工具驱动的性能剖析方法与数据面优化

性能优化坚持「**先用工具量化，再精准动刀**」：

### 实测工具链

1. **空闲抓包与系统调用审计（`tcpdump` + `strace`）**：在网关抓取 60 秒空闲流量，实证 35 秒静默窗口内仅有 1 个客户端保活包 + 1 个服务端 ACK，0 个服务端 20 秒 PING；休眠态 `strace -c` 确认无定时器和 futex 空转。
2. **满载火焰图剖析（`perf record -F 999 -g`）**：在 `porta-loadgen` H3/H2 满载压测下，`perf report` 实证 **Porta 用户态没有任何单个函数 CPU 占比超过 1%**，90%+ CPU 开销全部在 Linux 内核态（`nf_conntrack`、自旋锁、`memmove`、TUN 系统调用）。结论明确：优化重点不是微调 Rust 加解密，而是**成倍减少每包的系统调用、epoll 唤醒和异步 channel 分配次数**。
3. **Android 真机功耗采样脚本（`scripts/profile-android-battery.sh`）**：自动采集息屏前后 `dumpsys batterystats`、`alarm`、`jobscheduler`、Wakelock 与按 UID 统计的移动/Wi-Fi 唤醒包数。

### 核心数据面优化落地

- **零 `oneshot` 流水线发送（`send_bytes_pipelined`）**：消除上行每包分配 `tokio::sync::oneshot` 与跨任务等待开销。
- **Android 上/下行 32 包批量 TUN I/O（`rust/porta-android/src/android.rs`）**：
  - *上行*：单次 `fd.readable()` 最多连读 32 包，并移除冗余的 `porta_wire::ip::parse_ip()`（`send_bytes_pipelined` 内部已做租约与路由归属校验）。
  - *下行*：等待首包 `down_conn.receive()` 后，用 `down_conn.try_receive()` 贪婪排空最多 31 个已就绪包，在单次 `fd.writable()` 循环内连续 `libc::write`（仅在 `EAGAIN` 时重新等待可写，且延迟抛出 `try_receive` 错误以确保已出队数据包全部落入 TUN）。
- **iOS 单次分配批量 FFI（`porta_send_batch`）**：将多包合并到一块连续长度前缀缓冲区一次性跨 Swift → Rust C-ABI 边界传递。

---

## 5. Flutter UI 渲染与冷启动优化规范

移动端掉帧与 GPU 耗电大多来自无意识的整树重建和离屏绘制，Porta 固化了 6 条 Flutter 渲染规范：

1. **`MaterialApp` 与高频业务状态彻底解耦**：`PortaApp` 只监听 `Listenable.merge([themeModeNotifier, appLockedNotifier])`（`app/lib/main.dart`），配置刷新、测速结果、流量采样和日志追加绝不再触发整棵 `MaterialApp` 重建。（且 `appLockedNotifier` 必须在 `_appLock.load()` 完成后、`backend.initialize()` **之前**同步，确保后台服务异常时应用锁依然 Fail-Closed。）
2. **静态缓存 `ThemeData`**：深/浅主题作为 `static final` 常量只构建一次。
3. **隔离 1 秒定时器并退后台自动停表**：连接时长与实时流量图通过细粒度 `ValueNotifier<int>`（`clockTick`、`trafficTick`）局部刷新；App 切后台时通过 `setAppForeground(false)` 彻底取消定时器。
4. **`IndexedStack` Tab 懒加载 + 离屏停画 `CustomPaint`**：冷启动仅构建首页 Tab 0（`_mountedTabs = {0}`），其余 Tab 首次点开才挂载；不在当前页的 `TrafficCard` 不订阅 `trafficTick`，避免后台空画折线图。
5. **局部重绘隔离与定高列表**：`TrafficCard`、`ProfileCard` 包裹 `RepaintBoundary`；分应用列表设 `itemExtent: 56`；日志过滤 `RegExp` 预编译为常量。
6. **避开 iOS GPU 模糊与 Flutter 3.50 断言坑**：
   - iOS `CupertinoNavigationBar` 必须设置**完全不透明**的 `backgroundColor: palette.surface`（不要用 `alpha < 1.0`），否则每次滚动都会触发全宽逐帧 `BackdropFilter` GPU 模糊。
   - 包裹 `ListTile` / `SwitchListTile` 的圆角卡片必须使用 `Material(color: ..., shape: ...)`，不能用带背景色的 `Container`/`DecoratedBox`，否则点击水波纹会被遮挡且触发 Flutter 3.50 调试断言。
