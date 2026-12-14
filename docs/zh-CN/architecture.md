# 系统架构与协议设计

[English](../architecture.md) | **简体中文** · [文档总览](README.md)

Porta 将双栈（IPv4 + IPv6）三层加密隧道与认证 HTTPS 正向代理融合在同一个 TLS 1.3 端口之上，针对跨国高丢包、UDP 限速、DNS 污染与主动探测环境做了深度协议与系统层优化。

## 数据路径

```mermaid
flowchart LR
    subgraph Client["客户端（Linux / Windows / Android / iOS / macOS）"]
        Apps["应用程序"] --> TunC["虚拟网卡（TUN / Wintun / VpnService / NEPacketTunnel）"]
        TunC --> Core["porta-client 核心引擎<br/>（浏览指纹 · DoH · 选路 · MTU/MSS）"]
    end

    subgraph Wire["单端口 TLS 1.3 自适应传输"]
        H3["HTTP/3 MASQUE CONNECT-IP<br/>（QUIC / UDP 数据报）"]
        H2["4 通道 HTTP/2 扩展 CONNECT<br/>（TCP 长度前缀帧）"]
        WS["RFC 6455 WebSocket 救援<br/>（兼容 CDN / 反代）"]
    end

    subgraph Server["Porta 网关（rust/porta-server）"]
        Auth["TLS 终止 + 伪装反代<br/>设备签名 / 硬件证明鉴权"]
        Policy["配额 · 限速 · ACL<br/>内网分流 DNS · P2P 信令"]
        TunS["Linux TUN + BBR + MSS 钳制<br/>IPv4/IPv6 NAT 与路由"]
        Auth --> Policy --> TunS
    end

    Internet(("公网 / 企业私有子网"))

    Core --> Wire --> Auth
    TunS --> Internet
```

## 单端口多传输自适应与自愈

所有传输协议共享同一监听端口（默认 443）与同一套设备签名鉴权状态：

1. **首选：HTTP/3 MASQUE `CONNECT-IP`（RFC 9484）：** 隧道内层 IP 报文直接承载在 QUIC 不可靠数据报（RFC 9221）之上，完全消除 TCP-over-TCP 队头阻塞；连接建立时通过 Capsule 协议动态协商隧道 IPv4/IPv6 地址、路由前缀、内网 DNS 与实时 MTU；内置 **QUIC 连接热迁移**（`Endpoint::rebind` + GREASE 路径探测，实现 Wi-Fi ↔ 5G 无缝切换）、**自适应省电心跳**（亮屏 `9–15s` / 息屏 Doze & iOS `sleep` 降频至 `45s`）、**iOS 50 MiB 低内存档位**、跨重连 TLS 1.3 会话票据恢复、高 BDP UDP 套接字缓冲调优、Linux 零分配 `BytesMut` TUN 缓冲池与可选多队列 `IFF_MULTI_QUEUE`（`--tun-queues`），以及移动端零拷贝数据面（Android Rust `AsyncFd` 直管 TUN fd、Apple 批量 FFI `porta_send_batch`/`porta_receive_batch`）和增强 Safe-DNS（支持 AdGuard `||domain^`、`@@||放行^` 与内置 `builtin:safe` 过滤清单）。
2. **高速回退：多通道 HTTP/2 扩展 `CONNECT`：** 当运营商阻断或限速 UDP 时自动切换，客户端并发维护 **4 条独立 TCP/TLS HTTP/2 流**，按五元组哈希分片转发内层 IP 流，既避免单 TCP 流队头阻塞又维持高吞吐。
3. **穿透救援：RFC 6455 WebSocket（默认 `/v1/ws` 或自定义 `--ws-path`）：** 严格遵循标准 HTTP/1.1 Upgrade 语义，可直接挂载在 Cloudflare、Fastly 等商业 CDN 或常规 Nginx/Caddy 反向代理之后，在极端审查或严格企业代理环境下保持连通。
4. **运行期 QUIC QoS 静默丢包自愈：** 若客户端成功建立 HTTP/3 隧道但在 45 秒内出现持续单向无回包（典型运营商 UDP 限速/丢弃），自动将该网关标记为 TCP 优先并无感重连至多通道 HTTP/2 保持 10 分钟，避免反复卡顿。

## 真实浏览器握手指纹模拟与可选 DPI 规避

常规加密客户端容易因标准 TLS 库（如 Go/Rust 默认配置）的 JA3/JA4 与 HTTP/2 `SETTINGS` 特征被精准识别。Porta 客户端内置基于真实抓取样本（Chrome、Edge、Firefox）构建的传输指纹配置，可在 TLS ClientHello（密码套件顺序、扩展顺序、GREASE、ALPN）、QUIC 传输参数与 HTTP/2/HTTP/3 帧特征上贴合主流浏览器行为，并与服务端主动探测反代伪装（`--camouflage-upstream`）形成双向隐蔽。

在面对基于 SNI 关键词阻断的深度包检测（DPI / OpenGFW）链路时，Porta 额外提供参考 *Circumvolve*（ACM CCS 2026）研究实现的 **4 层纯 RFC 兼容、默认关闭（`--evasion off`）的可选规避策略**（支持 CLI 参数、`porta://profile` 配置参数与签名清单按节点下发）：

- **第 1 层（TCP/TLS 记录、ClientHello 整形与 TLS ECH）：**
  - `--tls-fragment`：`off`（默认）、`sni`（在 SNI 扩展中间切分 TLS 记录）、`header`（在 TLS/握手头部边界切分）与 `version_split`（首条记录极短切分），并启用 `TCP_NODELAY` 与微步距 TCP 分段刷新避免被内核重新粘包；
  - `--tls-sni-mode`：`normal`（默认）、`trailing_dot`（追加 RFC 1034 末尾点 `.`，网关 SNI 校验自动归一化）与 `omit`（省略 `server_name` 扩展，需配合服务端 `--allow-any-sni` 与客户端 `thumbprint` 指纹锁定）；
  - `--tls-padding 0..=4096`：注入 RFC 7685（`0x0015`）零填充扩展，将 SNI 偏移推移至固定窗口解析器之外；
  - `--tls-ech off|auto|require` 与 `--ech-config BASE64`：支持 RFC 9849 TLS Encrypted Client Hello（加密内层 SNI），可直接使用显式 `ECHConfigList` 或经 DoH 自动发现 RFC 9460 DNS `HTTPS` 记录（`QTYPE=65`，SvcParamKey `5`）；`auto` 在无 ECH 配置时平滑回退，`require` 严格 fail-closed。
- **第 2 层（按节点自适应升级 `auto` 与实时遥测）：** `evasion=auto` 覆盖 HTTP/2、WebSocket 救援、QUIC 以及隧道建立前的 DoH/清单 HTTPS 引导请求，优先尝试完全干净的浏览器握手，仅在单个 `(host, port)` 遭遇典型 DPI 阻断（握手期 EOF、TCP RST 或超时）时在内存 TTL 缓存内逐级升级（TLS：`off -> sni -> header -> version_split`；QUIC：`off -> decoy_crypto`），在畅通网络下保持零指纹变动。客户端全平台暴露实时规避计数（`evasionTelemetry`），网关同步向 Prometheus 导出 `porta_tls_evasion_sni_total`。
- **第 3 层（QUIC Initial 诱饵 `CRYPTO` 分片）：** `--quic-evasion decoy_crypto` 在内置 `quinn-proto` 中对 Initial 数据报的 `CRYPTO` 帧执行 RFC 9000 合法乱序切分与诱饵/填充混排，破坏无状态 QUIC SNI 解析器而不影响标准 QUIC 协议栈重组。
- **第 4 层（OpenGFW 容器化 DPI 回归测试）：** `scripts/test-opengfw.sh`（`make test-opengfw`，并已纳入 `.github/workflows/ci.yml` 必需 `opengfw` CI 任务）通过三容器 Docker 拓扑（`porta-client` ↔ `OpenGFW` NFQUEUE 路由 ↔ `porta-server`）端到端验证基线被阻断及各规避层级成功穿透。Porta 有意排除依赖 root 原始套接字或违反 RFC 的假包/校验和破坏手法，以保证移动端/桌面端无特权沙箱与商业 CDN 的兼容性。

## 全球多区域联邦与签名加密清单

多地区部署采用 **主网关（Primary）+ 无密钥边缘副本（Replica）** 架构，使单个客户端配置（`porta://profile`）可以无缝接入所有区域节点，且**无需部署或维护外部共享数据库（如 PostgreSQL / etcd）**，大幅降低多区域 VPS 运维与资金成本。

最核心的设计原则是**控制面与数据面分离**——“副本”仅指账户、策略与清单的**控制面镜像**，而绝非数据面中转：

- **VPN 数据流量 100% 本地直出：** 每台边缘副本都是完整的独立 VPN 网关。用户连接到东京或香港副本时，TLS/QUIC 隧道在当地直接终结，使用本机独立的 IPv4/IPv6 地址池与 TUN 网卡直接访问公网，**流量绝不绕回主网关**。
- **控制面单一事实来源：** 只有主网关持有可写账户库（`clients.json`）、管理后台/SSO、审计日志与清单签名私钥（`--manifest-signing-key`）；副本节点不保存签名私钥，仅在磁盘保留只读镜像缓存。

```mermaid
flowchart TB
    Ops["离线运维工具<br/>（porta-keygen）"] -->|"ECDSA P-256 签名<br/>+ 可选 AES-256-GCM 加密"| Manifest["manifest.json"]

    subgraph Mirrors["多通道抗封锁清单分发"]
        R2["HTTPS 对象存储 / CDN<br/>（R2 / Pages / Releases）"]
        DNS["DoH TXT 分片记录<br/>（dns:m.example.com）"]
        Inline["配置内联种子<br/>（inline:...）"]
        Gossip["隧道内静默 Gossip 刷新<br/>（/v1/manifest）"]
    end

    Manifest --> R2
    Manifest --> DNS
    Manifest --> Inline

    Primary["主网关控制台<br/>（原子状态存储 + 管理后台 + 审计 + 签名密钥）"]
    Edge1["边缘副本 · 香港/新加坡<br/>（本地直出公网 · 无签名私钥 · 只读缓存）"]
    Edge2["边缘副本 · 东京/法兰克福<br/>（本地直出公网 · 无签名私钥 · 只读缓存）"]

    Primary <-->|"每 15s 联邦同步与遥测<br/>（散列令牌 + 公钥 + 配额 + 吊销表 + 节点负载）"| Edge1
    Primary <-->|"每 15s 联邦同步与遥测"| Edge2

    Client["统一客户端（单 porta://profile）"]
    Mirrors --> Client
    Client -->|"有效延迟评分 RTT × 100 / weight"| Edge1
    Client -.->|"过载 503 / 排空 weight=0 自动切换"| Edge2
    Edge1 -.-> Gossip
```

### 主网关与边缘副本职责对比

| 维度 | 主网关（Primary） | 边缘副本（Replica） |
| --- | --- | --- |
| **VPN 数据面与公网出口** | 完整网关（若仅作隐藏控制面可不对外提供隧道） | 完整独立网关，流量从本区域直接出网，绝不回源主网关 |
| **隧道 IPv4/IPv6 租约** | 本地独立地址池（`leases.json`） | 本地独立地址池（`leases.json`） |
| **账户 / 设备 / 策略写入** | 唯一可写事实来源（`clients.json`、管理后台、SSO、审计日志） | 只读镜像（拒绝管理端写操作，避免脑裂冲突） |
| **账户与吊销同步** | 通过 `GET /federation/v1/state` 与 `/registry` 下发（`ETag` + `gzip`） | 每 15 秒轮询主网关并将最新快照持久化至本地磁盘 |
| **首次设备注册与硬件证明** | 本地签发并落盘设备公钥 | 开启 `--federation-proxy-enrollment` 时透明代理 `/federation/v1/enroll` 与 `/attestation` 至主网关 |
| **全局月流量配额收敛** | 汇总各副本上报增量（`federation-usage.json`） | 每 15 秒上报增量（`POST /federation/v1/usage`），每 5 秒本地按 `全局已用 + 本地未同步增量` 实时强执 |
| **签名清单（`/v1/manifest`）** | 持有 ECDSA P-256 私钥签名并动态计算各节点权重 | 无私钥镜像 `mirrored-manifest.json` 并对外提供 `/v1/manifest` |
| **健康遥测与自动排空** | 追踪 `porta_federation_replicas_total` / `stale`，副本失联超 90 秒自动置 `weight = 0` | 每 15 秒上报活跃隧道数、月流量与健康状态（`porta_federation_connected` / `clients`） |

> 独立部署的网关（例如开发或测试节点）不加入生产联邦集群，完全独立维护自身账户与配置。

### 容灾、离线根信任与拥塞调度

- **主节点离线容灾：** 已预热的边缘副本在本地磁盘持久化保存最近一次同步的账户镜像与 `mirrored-manifest.json`。**即使主网关宕机或重启，既有已注册设备仍可无感知连接并使用所有健康副本**；仅新增注册、撤销权限、后台修改与新版本清单签名需等待主节点恢复。冷启动且无本地缓存的副本会通过 `/readyz` 的 `federation_sync` 检查暂停接入并返回可重试 `503`，直至首次同步完成。
- **副本离线自动摘除：** 副本每 15 秒向主网关汇报一次实时负载与健康状态；若连续 6 个周期（超过 90 秒）未上报，主网关自动将该副本计入 `porta_federation_replicas_stale` 并在 `/v1/manifest` 中将其权重降为 `0`，客户端随之自动切换至其他健康区域。
- **离线根信任：** 签名私钥可离线保存，清单内置单调递增 `version` / 过期时间，防回滚且客户端自带 7 天 `stale-if-error` 持久化缓存。
- **抗污染解析与 IPv6 NAT64：** 客户端并发向多个不同 ASN 的数值 IP DoH 端点查询，自动剔除私网、CGNAT 与虚假抢答结果，通过 Happy Eyeballs v2 择优建连；在纯 IPv6 移动蜂窝网上自动探测本地 NAT64 前缀（RFC 7050）合成 IPv6 目标地址。
- **成本与拥塞感知调度：** 每个节点根据实时会话负载与月度出口预算动态调整对外回报权重（`0–100`）；当节点达到预算或维护排空时权重归零，新连接平滑迁往其他区域而既有会话不断线。

## 多跳级联中继与 L4 传输中继

### 级联中继（多跳）

```mermaid
flowchart LR
    C["客户端"] -->|"MASQUE / H2 / WS"| R["中继网关（relay.example.com）"]
    R -->|"内层 MASQUE 上游隧道"| E["出口网关（exit.example.com）"]
    E --> I(("公网 / 落地出口"))
```

级联中继本身是一台标准 Porta 网关，将其 TUN 出站流量封装进一条连往上游出口网关的 MASQUE 隧道，实现国内优化线路入口 + 海外纯净落地出口的解耦，并自动逐跳扣减外层封装开销避免 Path MTU 黑洞。

### 传输层中继（L4 零解密转发）

```mermaid
flowchart LR
    C["客户端（端到端校验主网关 TLS 证书）"] -->|"TCP + UDP 443"| TR["无状态 L4 传输中继"]
    TR -->|"原始字节流 / 数据报转发"| G["主网关（vpn.example.com）"]
```

传输层中继仅做 TCP/UDP 转发，不持有 TLS 私钥或任何用户凭据，适合以极低成本快速替换或扩展清洁公网入口 IP。

## MTU 协商与内层 TCP MSS 钳制

跨国链路与双重隧道极易因外层路径 MTU 较小导致大包静默丢弃（网页半载、SSH 卡死）。Porta 在隧道两端协同实现：

- 建连期探测有效外层 Path MTU 并动态下调内层接口 MTU（始终保证 IPv6 下限 ≥ 1280 字节，无法满足时优雅降级为 IPv4-only 并开启防泄漏盾牌）；
- 在服务端与客户端双侧对内层 TCP `SYN` / `SYN-ACK` 报文自动执行 MSS 钳制，消除分片与 PMTU 黑洞。

## 统一 Flutter 客户端与原生桥接架构

五大桌面与移动图形客户端全部共享 [`app/`](../../app/README.md) 中的统一 Dart/Flutter UI 层（中英双语、深浅主题、单配置解析、实时吞吐图与诊断日志），通过三种零冗余原生桥接直接驱动底层 Rust 引擎与系统网络栈：

- **Linux 桌面（`LinuxSocketBackend`）：** 通过 `/run/porta-client/control.sock` Unix Domain Socket 与 root 权限 `porta-client --daemon` 异步通信，GUI 进程完全无特权。
- **Windows 桌面（`WindowsFfiBackend`）：** 通过 `dart:ffi` 直接调用 `porta_windows.dll` C-ABI 导出（每个入口均包裹 `catch_unwind` 并支持超时优雅关闭），底层操作 Wintun、WFP 防泄漏子层、DPAPI 与 TPM 2.0。
- **Android / iOS / macOS（`MethodChannelBackend`）：** 通过 Flutter `MethodChannel` 与 `EventChannel` 对接平台宿主——Android 驱动 `TunnelService`（`VpnService` + JNI `libporta_android.so` + Keystore）；iOS & macOS 驱动 `NETunnelProviderManager` + [`PortaKit`](../../apple/README.md)（`NEPacketTunnelProvider` + `libporta.a` + 共享 Keychain）。

## 客户端关键设计与工程权衡

- **自适应手机 / 平板 / 桌面布局：** 统一 Flutter UI 按 Material 3 断点分为 `compact`（`<720px`）、`medium`（`720–1079px`）与 `expanded`（`>=1080px`）。手机使用底部 `NavigationBar` 与抽屉编辑器；平板与宽屏桌面切换为左侧 `NavigationRail`、双栏总览仪表盘、多列配置网格及居中弹窗编辑器。
- **原生托盘、快捷磁贴与自动重连策略：**
  - **macOS** 提供 `NSStatusItem` 菜单栏图标且关闭窗口隐藏到托盘；
  - **Windows** 提供 Win32 托盘，通过 `ChangeWindowMessageFilterEx` 跨 UIPI 放行 `TaskbarCreated` 与托盘回调（确保非提权 Explorer 能与提权 `porta.exe` 正常交互），并以 `WM_CLOSE` 触发优雅退出；
  - **Linux** 通过 GIO D-Bus 暴露 `StatusNotifierItem`（监听 `StatusNotifierWatcher` 重启并经 `gtk_menu_popup_at_rect` 弹出右键菜单）；
  - **Android** 提供快捷设置磁贴（连接中/重试中均显示活跃以便一键停止）与 Always-On VPN，并将 `lastActiveProfileId` 与 `selectedProfileId` 分离持久化，确保系统 `START_STICKY` 重启时恢复原先活跃的配置而非误切至新浏览的配置；
  - **Apple** 在按需连接中叠加**受信任 Wi-Fi SSID**（`NEOnDemandRuleDisconnect`，仅按换行分割以保留合法 SSID 中的逗号）。
- **`porta://` 深度链接与原生扫码：** 五大平台均注册 `porta://` 协议（含 iOS `SceneDelegate` 冷/热启动转发、Windows `WM_COPYDATA` 单实例转发及启动缓冲与 `SecureZeroMemory` 清零、Linux `main.cc` 就地擦除进程 `argv` 避免 `/proc/<pid>/cmdline` 残留令牌）；Android 与 iOS 均内置原生相机扫码器。导入链接一律进入确认表单（含绕过/中继/规避规则时自动展开高级选项），绝不静默保存。
- **自定义 CIDR 与动态域名直连分流：** `excludeRoutes` 经严格 IPv4/IPv6 语法校验后扣除；`excludeDomains` 在建连前经有界 2 秒并发解析，并在 Linux 与 Windows 上通过 `domain_router.rs` 实时监听隧道内 UDP/53 `A`/`AAAA` 应答，对任意子域名（`*.corp.example.com` / `corp.example.com`）按 TTL 动态注入 `/32`、`/128` 绕过路由（自动跳过网关与 DNS 地址）。共享 CDN IP 的站点仍可能连带直连。
- **地域标签、自动选最快与实时出口切换：** 全平台回报实际出口并显示地域标签（`SG` / `JP` / `HK` 等）；出口选择器支持**自动选最快（Auto fastest）**并发测速并一键切换首选节点；Linux/Windows 桌面端在已连接状态切换时自动等待停稳后保存并重连。
- **本地 HTTP `CONNECT` / SOCKS5 代理（Linux、Windows 与 macOS）：** 三大桌面平台均可开启可选本地双协议代理（默认 `127.0.0.1:PORT`，可配 `0.0.0.0:PORT` + `allow_lan` 共享局域网）；未连接拒绝转发，断线立即终止活跃流，并经 `getifaddrs`/适配器校验拦截本机网卡与回环 SSRF。
- **Windows 服务分离、验签自更新与透明路由网关：** Windows 支持 `porta-cli.exe --service`（`PortaClient` 服务 + SDDL 加固 Named Pipe `\\.\pipe\porta-client-control`）实现 `porta.exe` 免 UAC 运行与便携回退；`updater.rs` 以内置固定证书指纹（`763e9e1d...`）校验 `SHA256SUMS.sig` 与原子回滚替换，并配套 `.deb`/`.rpm`/Windows Inno Setup（`deploy/windows/porta.iss`）及可选 Developer ID 公证 DMG；`scripts/router-gateway.sh` 与 `deploy/openwrt/porta-gateway.init` 提供全屋透明网关与 Fail-closed 断流防泄漏。
- **门户自助副本代理、iOS 快捷指令与主动通知：** 开启 `--federation-proxy-enrollment` 的边缘副本通过 `POST /federation/v1/forget-device` 安全代理用户的自助删除设备请求并即时刷新镜像；iOS 集成 `AppIntents`（Siri / 快捷指令 / 控制中心）与 App Group 状态快照；客户端内置去重系统通知与提示条（80%/100% 配额、7 天到期、UDP→TCP 自动降级、节点无缝迁移）以及总览页多配置快捷切换栏。
