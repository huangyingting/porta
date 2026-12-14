# 客户端指南

[English](../clients.md) | **简体中文** · [文档总览](README.md)

Porta 发布版本提供 Linux 命令行客户端、Linux 桌面应用、Windows 桌面与命令行打包、分架构 Android APK 以及基于 [`PortaKit`](../../apple/README.md) 的 macOS 与 iOS 应用。五大图形客户端全部共享 [`app/`](../../app/README.md) 中的统一 **Flutter** 界面，并直连各平台原生 Rust / 系统隧道引擎。部署后的浏览器门户会自动镜像对应版本的安装包，终端用户无需访问 GitHub。各平台对比详见[文档总览 · 客户端平台矩阵](README.md#客户端平台矩阵)。

## 获取客户端

打开已部署的 Porta 门户地址，输入有效客户端令牌或点击**使用组织账号登录**（若已配置 SSO，参见[生产部署指南](deployment.md)）。受保护下载页会展示网关地址、客户端版本号、安装包大小与 `SHA256SUMS` 校验和：

- `porta-client-linux-amd64` / `porta-client-linux-arm64`
- `porta-client-windows-amd64.zip`（桌面端、命令行、FFI 动态库与 amd64 Wintun）
- `porta-client-windows-arm64.zip`（Windows ARM64 命令行、FFI 动态库与 arm64 Wintun）
- `porta-desktop-linux-amd64.tar.gz`
- `porta-android-arm64-v8a.apk` / `porta-android-armeabi-v7a.apk` / `porta-android-x86_64.apk`

## 自动设备身份

所有原生客户端均独立于配置文件管理一份设备签名身份：在本地生成 ECDSA P-256 密钥，由公钥指纹派生不可变的 `d-...` 设备 ID，并对每次隧道请求签名；私钥永不上传。

| 客户端 | 私钥存储位置 | 可读设备名称 |
| --- | --- | --- |
| **Linux** | root 为 `/var/lib/porta/client-identity.json`（普通用户位于配置目录），权限 `0600`；启用 `--hardware-key` 时密钥驻留 TPM，文件仅保存 TPM 封装块 | 系统主机名 |
| **Windows** | 新安装默认保存于 TPM 2.0（封装块存于 `%ProgramData%\Porta\client-identity.json`）；无 TPM 时经本机 Windows DPAPI 加密保存 | Windows 计算机名 |
| **Android** | 不可导出的 Android Keystore 别名 `porta-device-auth-v2`（附带密钥证明，优先使用 StrongBox） | `Settings.Global.DEVICE_NAME`，回退 `Build.MODEL` |
| **macOS & iOS** | App 与 `NEPacketTunnelProvider` 扩展共享的 App Group Keychain（支持设备上使用安全隔区） | Mac 主机名或 iOS 设备型号 |

设备名仅作展示元数据，修改设备名不会消耗新的设备槽位；删除身份文件、清除应用数据或卸载重装会生成新密钥并重新注册。

## 多网关与去中心化单配置

一条 `porta://profile?...` 链接（含省略 `server=` 的去中心化纯清单配置）即可支持静态备用网关列表，或订阅经 ECDSA P-256 签名且可选 AES-256-GCM 加密的网关清单：

- **多通道引导源：** `https://...`（R2/GitHub/Pages/网关 `/v1/manifest`）、经 RFC 8484 DoH 解析的 `dns:<domain>` TXT 分片记录，以及零网络冷启动 `inline:<base64url>` 内联种子。
- **抗污染解析与选路：** 内置多 ASN 数值 IP DoH 并发竞速、剔除私网/CGNAT/伪造 IP（含 NAT64 嵌套伪地址）、RFC 8305 Happy Eyeballs v2、纯 IPv6 移动网 RFC 7050/6052 NAT64 合成、7 天 `stale-if-error` 签名清单与 LKG 端点缓存。
- **拥塞感知加权评分与平滑排空：** 按 `effective_rtt_ms = rtt_ms * 100 / weight` 择优建连；当节点 `weight=0`（维护排空或触及月流量上限）或返回 `503 server-overloaded` 时自动切换至健康节点。
- **传输自愈：** `auto` / `prefer-h2` 模式下自动在 HTTP/3（QUIC BBR）、多通道 HTTP/2 与 HTTP/1.1 WebSocket（`/v1/ws` 或自定义 `--ws-path`）间切换；若 QUIC 建连后 45 秒内被运营商 QoS 丢弃，自动将该节点降级至 TCP HTTP/2 十分钟；全平台建连后在加密隧道内静默刷新清单。

Linux 与 Windows CLI 均支持 `--profile-file`、`--server`、`--transport`（`auto`、`prefer-h2`、`h3`、`h2`、`ws`）、`--ws-path`、`--manifest`、`--manifest-key`、`--manifest-secret-file`、`--doh`、`--tls-sni`、`--thumbprint`、`--evasion`（`off`、`auto`、`aggressive`，默认 `off`，并支持细粒度 `--tls-fragment`、`--tls-sni-mode`（含 `hex_punycode`）、`--tls-padding`、`--tls-ech`、`--ech-config`、`--quic-evasion`（含 `ack_prefix` / `decoy_and_ack`），以及 Linux 可选 `--tcp-evasion` / `--tcp-evasion-queue` 纯 Rust NFQUEUE + 原始套接字 TCP/IP 规避）、`--relay`、`--exclude-route` 与 `--bypass-china`；Linux/Windows 桌面端、Android 与 Apple 客户端均已完整支持相同字段的本地持久化、`porta://profile` 二维码/链接导入（`evasion=`、`tls_fragment=`、`tls_sni_mode=`、`tls_padding=`、`tls_ech=`、`ech_config=`、`quic_evasion=`）、签名清单下发以及实时规避遥测面板展示。

## 硬件保护密钥

当账户启用**要求受安全硬件保护的设备**时：

- **Android：** 自动附带 TEE / StrongBox Key Attestation 证书链，由网关校验 Google 根证书与吊销列表。
- **Windows：** 通过 TPM Base Services 完成 `TPM2_MakeCredential` / `TPM2_ActivateCredential` 挑战应答。
- **Linux：** 传入 `--hardware-key`（使用 `/dev/tpmrm0`）将密钥迁入 TPM 并重新注册。
- **macOS / iOS：** Apple 暂未向第三方网络扩展开放远程密钥证明，因此需要硬件证明的账户会拒绝 Apple 设备。

## 中继、自动连接、局域网与公共 Wi-Fi

- **传输中继：** 保持配置中的网关域名不变，填入管理员提供的 `IP:端口` 中继地址（或 CLI `--relay-address` / 多网关 `--relay ORIGIN=IP:PORT`）。客户端始终校验网关证书或锁定指纹，绝不绕过中继直连网关。
- **自动连接：** Linux 桌面端随 `porta-client.service` 开机启动；Windows 注册计划任务于登录时启动；Android 支持重启后自动重连；macOS / iOS 使用系统 VPN On-Demand。
- **允许局域网（`--allow-lan`）：** 放行直连私有子网及 mDNS/SSDP 组播广播，同时所有外网与 DNS 依然锁在隧道内防泄漏。
- **公共 Wi-Fi 认证暂停：** 桌面端检测到强制门户拦截 TLS 时，提供最多 5 分钟的**登录网络**暂停窗口，每 5 秒探测网关证书恢复后自动重连。

## 分流隧道、IPv6、子网路由与点对点直连

- **分流隧道：** 当网关下发分流路由时，客户端仅对声明前缀启用路由与防泄漏规则，其他流量直连本地网络。
- **IPv6：** 网关下发 IPv6 地址且 MTU ≥ 1280 时全平台同步配置 IPv6 隧道；IPv4-only 全隧道模式下，所有平台均主动阻断物理 IPv6 防止双栈泄漏。
- **子网路由（Linux CLI）：** 管理员为设备分配内网子网后，运行 `--subnet-router` 自动开启转发与伪装，并在断开时恢复。
- **点对点直连（`--peer-to-peer`）：** HTTP/3 分流客户端在 NAT 允许时自动与同权限同伴建立双向证书锁定的 QUIC 直连通道，路径中断时无缝回退经网关转发。

## Linux CLI

自动网络模式需要 root、`iproute2`、`nftables` 与 `systemd-resolved`（`/etc/resolv.conf` 指向本地 stub）。安全传递令牌示例：

```bash
chmod +x porta-client-linux-amd64
read -rsp "Client token: " PORTA_TOKEN && echo
export PORTA_TOKEN
sudo --preserve-env=PORTA_TOKEN ./porta-client-linux-amd64 \
  --server https://vpn.example.com:8443
unset PORTA_TOKEN
```

> 切勿将 `PORTA_TOKEN=...` 写在 `sudo` 之后，否则会暴露在进程参数列表中。长期无人值守运行推荐使用 `0600` 权限的 `--token-file /etc/porta/client.token` 配合 systemd 托管。异常退出后可通过 `sudo ./porta-client-linux-amd64 --cleanup-network` 按恢复日志（`/var/lib/porta/network-state.json`）清理防火墙与路由。

## Linux 桌面端

Linux 桌面端运行统一 **Flutter** 界面（`app/`），通过 Unix Socket（`/run/porta-client/control.sock`）驱动 root 守护进程 `porta-client --daemon`：

```sh
sudo apt-get install -y libgtk-3-0
tar -xzf porta-desktop-linux-amd64.tar.gz
sudo ./porta-desktop/scripts/install-linux-desktop.sh
```

从源码构建可执行 `make build build-linux-desktop && sudo ./scripts/install-linux-desktop.sh`。关闭窗口不会中断后台隧道，配置与令牌存储在仅 root 可读的 `/var/lib/porta-client/profiles.json`。

## Windows

解压 `porta-client-windows-amd64.zip` 包含 `porta.exe`（统一 Flutter 桌面端与 `porta_windows.dll` Rust FFI 引擎）、`porta-cli.exe` 与经 SHA-256 校验的 `wintun.dll`：

- 所有 `porta_windows.dll` C-ABI 导出函数均以 `std::panic::catch_unwind` 隔离，正常退出时等待连接清理与 `shutdown_timeout` 优雅回收，绝不向 FFI 边界传播 panic。
- 通过独立 WFP 子层实现原子化 Fail-closed 防泄漏，并通过原生 Windows IP Helper API 精确设置与恢复 Wintun MTU；恢复日志存于高完整性仅管理员可写的 `%ProgramData%\Porta\network-state.json`。
- 命令行清理：`.\porta-cli.exe --cleanup-network`（管理员终端）。

## Android

根据设备架构安装 `arm64-v8a`、`armeabi-v7a` 或 `x86_64` APK：

- 支持本地相机扫描配置二维码（无需 Google Play Services）及剪贴板**粘贴配置**，也支持按应用白名单/黑名单分流（最多 256 个应用）。
- 令牌与 `porta-device-auth-v2` 身份密钥受 Android Keystore 保护；若本地加密存储临时读取异常，提供只读保留与显式归档修复机制，不丢失原始密文。

## macOS 与 iOS

macOS 与 iOS 共用统一 **Flutter** 界面（`app/ios/`、`app/macos/`），底层调用 [`PortaKit`](../../apple/README.md) 与 `porta-apple`（`Porta.xcframework`）：

- **系统 VPN 集成：** 每个配置保存为原生 `NETunnelProviderManager`（同步显示在系统 VPN 设置中），切换配置前自动停止其他活跃 Porta 隧道。
- **钥匙串与安全隔区：** 访问令牌（`dev.porta.token`）、可选清单密钥（`dev.porta.manifest-secret`）及设备 `d-...` 密钥均存于 App 与扩展共享的 App Group Keychain。
- **完整 `porta://profile?...` 解析：** 支持清单镜像、`manifest_key`、`manifest_secret`、`doh`、`sni`、`thumbprint`、`ws_path`、`bypass_china`、`exclude`、`relay` 与 `backup`，并在编辑已有配置时完整保留所有高级字段。
- **Fail-closed 与 IPv6 盾牌：** 全隧道启用 `includeAllNetworks`，连接 IPv4-only 网关时自动安装 IPv6 黑洞防泄漏盾牌；分流隧道自动取消 `includeAllNetworks` 保持本地直连。

## 本地 HTTP `CONNECT` / SOCKS5 代理（Linux 与 Windows）

Linux（`porta-client` 命令行及 `--daemon`）与 Windows（`porta-cli.exe`、`porta.exe`）提供可选纯 Rust 本地双协议代理（`--local-proxy` 或配置高级选项中的**本地 HTTP/SOCKS5 代理**）：

- 支持 `127.0.0.1:PORT`、`[::1]:PORT`、纯端口号（自动绑定 `127.0.0.1:PORT`）或局域网共享地址 `0.0.0.0:1080`（非回环共享需同时开启**允许局域网** / `--allow-lan`，且仅限可信内网）。
- 受 `LocalProxyGate` 门控：未连接或重连期间返回 `503` / SOCKS5 `0x02`，断线瞬间立即取消所有活跃转发流；单一总握手超时防御慢速连接耗尽（上限 256 并发），并拦截回环、链路本地、组播、广播、IPv4 映射 IPv6 及本机各网卡 IP 防止 SSRF。

## HTTPS 正向代理客户端

正向代理忽略 Basic 认证用户名，仅验证密码字段中的客户端令牌，并将该账户所有代理请求统一计入 `forward-proxy` 设备：

```sh
curl --proxy https://vpn.example.com:8443 \
  --proxy-basic --proxy-user 'laptop:CLIENT_TOKEN' \
  https://example.com/
```

仅允许向公网 443 端口发起 HTTPS `CONNECT`，不提供 PAC 文件或缓存。
