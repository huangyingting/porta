# Porta 文档总览

[English](../README.md) | **简体中文** · [快速开始](../../README.zh-CN.md)

欢迎来到 Porta 文档中心。所有文档按使用角色划分为四个专题轨道，帮助终端用户、服务器运维与管理员、安全架构评审人员以及项目贡献者快速定位所需参考。

## 文档导航地图

### 轨道一：终端用户

| 简体中文 | English | 覆盖内容 |
| --- | --- | --- |
| [用户手册](user-manual.md) | [User manual](../user-manual.md) | 面向日常用户的全平台图文安装指南、`porta://profile` 单配置一键导入、中国大陆/酒店 Wi-Fi 使用技巧与排错。 |
| [客户端指南](clients.md) | [Client guide](../clients.md) | Linux CLI/桌面端、Windows 桌面/命令行、Android、iOS、macOS 完整技术说明，涵盖设备身份、硬件密钥、分流隧道、IPv6 与正向代理。 |

### 轨道二：部署、管理与运维

| 简体中文 | English | 覆盖内容 |
| --- | --- | --- |
| [生产部署指南](deployment.md) | [Production deployment](../deployment.md) | 一键安装、Let's Encrypt 证书、多区域无密钥联邦副本、签名加密清单、级联与传输中继、分流 DNS、带宽成本护栏与防火墙规则。 |
| [管理员指南](admin-guide.md) | [Administrator guide](../admin-guide.md) | 使用 Porta Control 控制台管理客户账户、令牌轮换、设备审批、月流量配额、限速、管理员角色、2FA/SSO 与审计日志。 |
| [运维手册](operations.md) | [Operations](../operations.md) | 网关数据目录清单、Prometheus 指标与告警处置手册、每日备份与恢复、零停机 `SIGHUP` 热升级与版本回滚。 |

### 轨道三：架构、协议与安全

| 简体中文 | English | 覆盖内容 |
| --- | --- | --- |
| [系统架构](architecture.md) | [Architecture](../architecture.md) | MASQUE `CONNECT-IP`（HTTP/3）、多通道 HTTP/2、CDN WebSocket 救援、自动 MTU 协商、浏览器握手指纹、统一 Flutter 客户端桥接与全球集群拓扑。 |
| [接口参考](endpoints.md) | [Endpoint reference](../endpoints.md) | 公开浏览器路由、隧道/代理/清单/联邦端点、回环运维接口、`porta://profile` 格式与硬件证明接口规范。 |
| [威胁模型](threat-model.md) | [Threat model](../threat-model.md) | 密码学与系统受保护属性、运维方职责、网络层可观测属性及明确的安全与运行边界。 |
| [移动端省电与性能工程手册](mobile-performance-and-battery.md) | [Mobile performance & battery engineering](../mobile-performance-and-battery.md) | 端云协同保活、Android/iOS 智能零耗电休眠与零探测快路径唤醒、32 包 TUN 批量读写、工具剖析实证与 Flutter UI 渲染规范。 |
| [安全加固与 DPI 抗审查工程复盘](security-and-evasion-engineering.md) | [Security hardening & DPI evasion engineering](../security-and-evasion-engineering.md) | OpenGFW 实测分层 DPI 规避、ECH、主动探测隐蔽性、`/v1/portal-ticket` 免密票据、无密钥联邦与全栈 Fail-Closed 安全不变量。 |

### 轨道四：研发、客户端源码与发布

| 简体中文 | English | 覆盖内容 |
| --- | --- | --- |
| [开发与发布](development.md) | [Development and releases](../development.md) | 仓库结构、工具链矩阵、本地验证命令矩阵、Android 签名策略、浏览器指纹抓取、模糊测试与统一 CI/CD 发布流水线。 |
| [跨平台与 CI/CD 踩坑录](engineering-lessons.md) | [Cross-platform & CI/CD lessons](../engineering-lessons.md) | Linux `nftables`/`GLIBC`/IPv6 实战坑、Windows/Android/Apple 原生桥接修复、移动端抽屉与推入页设计边界、统一发布流水线避坑指南。 |
| — | [统一 Flutter 应用（`app/`）](../../app/README.md) | 跨平台 Flutter UI 架构、三大原生桥接（`LinuxSocketBackend`、`WindowsFfiBackend`、`MethodChannelBackend`）与运行时安全不变量。 |
| — | [Apple `PortaKit`（`apple/`）](../../apple/README.md) | `NEPacketTunnelProvider` 扩展、安全隔区/钥匙串设备身份、`Porta.xcframework` 及 App Store / TestFlight 分发流程。 |

## 系统与客户端桥接架构

```mermaid
flowchart TB
    UI["统一 Flutter UI（app/lib/）<br/>中英双语 · 深浅主题 · 实时流量图 · 快速导入"]

    subgraph Bridges["轻量原生平台桥接层（app/lib/services/）"]
        LB["LinuxSocketBackend<br/>dart:io Unix Socket"]
        WB["WindowsFfiBackend<br/>dart:ffi（catch_unwind）"]
        MB["MethodChannelBackend<br/>dev.porta/tunnel & events"]
    end

    subgraph Engines["原生 Rust 与操作系统隧道引擎"]
        LD["porta-client --daemon<br/>Linux TUN + nftables"]
        WD["porta_windows.dll<br/>Wintun + WFP + DPAPI/TPM"]
        AD["TunnelService + libporta_android.so<br/>Android VpnService + Keystore"]
        AP["PortaKit + libporta.a<br/>NEPacketTunnelProvider + Keychain"]
    end

    UI --> LB --> LD
    UI --> WB --> WD
    UI --> MB --> AD
    UI --> MB --> AP

    GW["Porta 网关集群（rust/porta-server）<br/>HTTP/3 MASQUE · 多通道 HTTP/2 · WebSocket 救援"]

    LD --> GW
    WD --> GW
    AD --> GW
    AP --> GW
```

## 客户端平台矩阵

五大图形客户端均基于 `app/` 下的统一 **Flutter** 代码库构建，并与各平台原生 Rust / 系统隧道引擎直接对接：

| 平台 | 界面层 | 原生桥接与隧道引擎 | 密钥与配置存储 | 配置导入方式 | 硬件密钥证明 |
| --- | --- | --- | --- | --- | --- |
| **Linux 桌面** | Flutter（`app/`，自适应布局 + SNI 托盘） | Unix Socket（`/run/porta-client/control.sock`）→ `porta-client --daemon` | 仅 root 可读 `/var/lib/porta-client/profiles.json` + `/var/lib/porta/client-identity.json`（或 TPM） | `porta://` 深度链接（`argv` 擦除）、粘贴 `porta://profile` 或手动填写 | TPM 2.0（`--hardware-key`） |
| **Linux CLI** | 终端（`porta-client`，可选 `--local-proxy`） | 原生 Rust（`tun`、`nftables`、`systemd-resolved`） | `--token-file` / `PORTA_TOKEN` + `0600` 身份文件（或 TPM） | `--profile-file` 或命令行参数 | TPM 2.0（`--hardware-key`） |
| **Windows（x64 与 ARM64）** | Flutter（`app/`，x64 + Win32 托盘）+ `porta-cli.exe`（x64 / ARM64） | `dart:ffi`（`catch_unwind`）→ `porta_windows.dll`（Wintun + WFP） | Windows DPAPI + TPM 2.0（`%ProgramData%\Porta\`） | `porta://` 深度链接（`WM_COPYDATA`）、粘贴 `porta://profile` 或手动填写 | TPM 2.0（TBS） |
| **Android** | Flutter（`app/android/`，手机/平板 + 快捷磁贴 + Always-On） | `MethodChannel`/`EventChannel` → `MainActivity` + `TunnelService` + `libporta_android.so` | Android Keystore（`porta-device-auth-v2`，优先 StrongBox） | 相机扫二维码、`porta://` 深度链接、粘贴 `porta://profile` 或手动填写 | TEE / StrongBox Key Attestation |
| **iOS & iPadOS** | Flutter（`app/ios/`，手机/平板 + 受信任 Wi-Fi） | `MethodChannel`/`EventChannel` → `AppDelegate` / `SceneDelegate` → `NETunnelProviderManager` + `PortaKit` | 共享 App Group Keychain（支持时使用安全隔区） | 原生相机扫二维码、`porta://` 深度链接、粘贴 `porta://profile` 或手动填写 | Apple 平台暂不提供服务端远程证明 |
| **macOS** | Flutter（`app/macos/`，菜单栏托盘 + 受信任 Wi-Fi） | `MethodChannel`/`EventChannel` → `MainFlutterWindow` → `NETunnelProviderManager` + `PortaKit` | 共享 App Group Keychain（支持时使用安全隔区） | `porta://` 深度链接、粘贴 `porta://profile` 或手动填写 | Apple 平台暂不提供服务端远程证明 |

## 仓库目录结构

```text
porta/
├── app/                   统一 Flutter 客户端（Linux、Windows、Android、iOS、macOS）
│   ├── lib/               共享 Dart UI、控制器、数据模型、中英双语本地化、后端桥接
│   ├── test/              Flutter 组件、控制器与桥接回归测试
│   ├── android/           Android 宿主、VpnService、Keystore、二维码扫描器、Gradle 签名
│   ├── ios/               iOS 宿主与 NETunnelProviderManager / Keychain 桥接
│   ├── macos/             macOS 宿主与 NETunnelProviderManager / Keychain 桥接
│   ├── linux/             Linux GTK 3 桌面端宿主
│   └── windows/           Windows Win32 桌面端宿主
├── apple/                 PortaKit Swift 包与 NEPacketTunnelProvider 隧道扩展
├── rust/                  Rust 工作区（服务端与全部隧道引擎唯一源码）
│   ├── porta-server/      网关服务、MASQUE/H2/WS 服务端、管理后台、联邦、DNS、策略引擎
│   ├── porta-client/      核心客户端、Linux CLI/守护进程、DoH、清单发现、浏览器指纹
│   ├── porta-wire/        共享线缆协议、Capsule、清单加解密、IPv4/IPv6 MTU 与 MSS 辅助
│   ├── porta-windows/     Windows C-ABI FFI 引擎（porta_windows.dll：Wintun/WFP/DPAPI/TPM）
│   ├── porta-windows-package/ Windows ZIP 打包与 Wintun 校验器
│   ├── porta-android/     Android JNI 原生库（libporta_android.so）
│   ├── porta-apple/       Apple C-ABI 静态库（libporta.a / Porta.xcframework）
│   ├── porta-keygen/      离线清单签名、加密、DNS TXT 分片与密钥工具
│   ├── porta-loadgen/     性能基准测试压测器
│   └── fuzz/              Nightly libFuzzer 网络解析器模糊测试目标
├── deploy/                systemd 服务单元、nftables/网络辅助、Prometheus 告警与 Grafana 仪表盘
├── scripts/               一键部署、备份、porta-doctor.sh 体检、中继、集成测试与 Web VM 回归套件
├── docs/                  中英文文档中心（英文位于 docs/，简体中文位于 docs/zh-CN/）
├── SECURITY.md            安全漏洞披露政策、核心安全不变量与应急密钥轮换手册
├── CHANGELOG.md           签名发布版本里程碑更新日志
└── .github/               统一 CI、全平台 Release（含 Apple）、滚动部署 Deploy、Live 诊断与复合 Action
```
