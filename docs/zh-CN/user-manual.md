# Porta 用户手册

[English](../user-manual.md) | **简体中文** · [文档总览](README.md)

Porta 通过加密隧道将您的电脑、手机或平板连接到组织内部网络与全球出口节点，在酒店、机场公共 Wi-Fi 及高限制运营商网络下保护您的全部流量。

本手册面向日常使用 Porta 的所有用户。如果您负责部署或管理网关，请阅读[管理员指南](admin-guide.md)、[生产部署指南](deployment.md)与[系统架构](architecture.md)。

- [准备工作](#准备工作)
- [1. 获取访问权限](#1-获取访问权限)
- [2. 各平台安装与连接](#2-各平台安装与连接)
  - [Windows](#windows)
  - [Linux 桌面端](#linux-桌面端)
  - [Linux 与 Windows 命令行](#linux-与-windows-命令行)
  - [Android](#android)
  - [iPhone 与 iPad（iOS / iPadOS）](#iphone-与-ipadios--ipados)
  - [Mac（macOS）](#macmacos)
  - [免安装 VPN 的浏览器与应用代理](#免安装-vpn-的浏览器与应用代理)
- [3. 配置选项与分应用代理](#3-配置选项与分应用代理)
- [4. 读懂连接界面](#4-读懂连接界面)
- [5. 跨境差旅、受限网络与中国大陆直连](#5-跨境差旅受限网络与中国大陆直连)
- [6. 酒店、机场与咖啡馆 Wi-Fi 登录](#6-酒店机场与咖啡馆-wi-fi-登录)
- [7. 常见提示与处理方法](#7-常见提示与处理方法)
- [8. 故障排查](#8-故障排查)
- [9. 隐私与安全说明](#9-隐私与安全说明)

## 准备工作

管理员通常会向您提供以下任意一种凭证：

- 一条**访问链接**或一张**访问二维码**（打开后直接进入您的个人下载页）；
- 一条 **`porta://profile?...` 配置链接**或**配置二维码**（在应用内一步完成配置）；
- 一个**访问令牌（Token）**与网关地址（例如 `https://vpn.example.com`）；
- **组织账号单点登录（SSO）**权限（例如使用工作邮箱直接登录）。

请像妥善保管密码一样保护上述链接、二维码和令牌。持有它们的人可以在您的设备额度内注册新设备。

## 1. 获取访问权限

### 通过访问链接或二维码

在浏览器打开访问链接，或使用手机系统自带相机扫描访问二维码，无需手动输入令牌即可直接进入您的个人**下载页**。

### 通过访问令牌或组织账号

在浏览器打开网关地址，点击 **Get access（获取访问）**，粘贴访问令牌后点击继续，或点击 **Sign in with your organisation（使用组织账号登录）**。首次通过组织账号登录会自动为您创建个人 Porta 账户，之后登录都会进入同一账户，已配置设备不受影响。

<img src="../images/portal-access.png" alt="访问令牌与组织单点登录页面" width="720">

### 下载页与单配置导入

下载页提供对应平台的安装包、您的账户状态与限额（有效期、月流量配额、限速），以及配置区域：

- **配置二维码**：供 **Android 与 iPhone/iPad** 客户端内置相机直接扫码导入；
- **一键深度链接与复制配置（Copy setup）**：直接点击 `porta://profile?...` 链接或复制后粘贴到 **Windows、Linux、Android、iPhone/iPad 与 Mac** 的 Porta 客户端（均会弹出确认表单，绝不静默保存）；
- **自助配额与设备管理**：实时查看本月已用/总流量配额、到期时间、限速与已注册设备列表（即使配额用尽或到期，已登录会话仍可查看状态以确认断连原因），在主网关下载页可通过自定义确认弹窗自助**忘记（移除）**闲置旧设备释放槽位（边缘只读副本仅展示状态，需在主网关执行移除）；
- **服务器地址与令牌**：如需手动填写，可展开查看并复制。

![Porta 下载页展示各平台安装包与配置导入方式](../images/portal-downloads.png)

| 设备 | 推荐安装包 |
| --- | --- |
| Windows 10 / 11（x64 桌面与命令行） | `porta-client-windows-amd64.zip`（含桌面端 `porta.exe` 与命令行 `porta-cli.exe`） |
| Windows 11（ARM64 设备命令行 / FFI） | `porta-client-windows-arm64.zip`（含 `porta-cli.exe`、`porta_windows.dll` 与 ARM64 `wintun.dll`） |
| 主流 Android 手机和平板 | `porta-android-arm64-v8a.apk` |
| 较老的 32 位 Android 设备 | `porta-android-armeabi-v7a.apk` |
| Android 模拟器 / x86-64 Chromebook | `porta-android-x86_64.apk` |
| Linux 桌面（x86-64） | `porta-desktop-linux-amd64.tar.gz` |
| Linux 服务器 / 终端（x86-64 / ARM64） | `porta-client-linux-amd64` 或 `porta-client-linux-arm64` |
| iPhone、iPad 或 Mac | 通过组织 TestFlight / MDM / 已签名的 `.ipa` 或 `.app` 安装，再使用**复制配置** → **粘贴配置**（或直接打开 `porta://profile?...` 链接） |

当管理员部署了全球多区域节点时，单一 `porta://profile?...` 配置链接会自动拉取签名节点清单、按延迟与负载选择最优网关、在节点维护或故障时无感切换，并自动携带 DoH、CDN WebSocket 救援与国内直连分流设置，无需手动维护多份配置。

## 2. 各平台安装与连接

### Windows

1. 将 `porta-client-windows-amd64.zip` 解压到固定目录（例如 `C:\Program Files\Porta`）。
2. 运行 `porta.exe` 并在 UAC 提示中允许管理员权限（用于配置 Wintun 虚拟网卡与 WFP 防泄漏规则）。统一 Flutter 桌面端完全自包含，无需外部 WebView 运行时。
3. 点击 **+**（添加配置），点击**粘贴配置**导入来自下载页的 `porta://profile?...` 链接（会自动预览 **Fleet Auto** / **China Direct** 标签），或手动填写名称、网关地址与访问令牌后点击**保存**。
4. 点击状态卡上的**连接**按钮或开启配置开关即可连接。Porta 会自动协商最快传输方式：**HTTP/3 MASQUE** → **4 通道 HTTP/2** → **WebSocket 救援**。

<p>
<img src="../images/desktop-paste-setup.png" alt="Windows 一键粘贴配置预览 Fleet Auto 与 China Direct 标签" width="320">
<img src="../images/desktop-connected-chinese.png" alt="Windows 桌面端简体中文已连接界面" width="320">
</p>

实用提示：

- **优雅退出与网络恢复：** 正常关闭 `porta.exe` 会自动断开隧道并恢复路由、DNS 与 WFP 防火墙规则。若因异常中断触发防泄漏锁定，重新打开 Porta 进入**日志（Log）**点击**恢复网络（Restore network）**（或在管理员终端执行 `porta-cli.exe --cleanup-network`）。
- **点击隧道 IP** 可一键复制到剪贴板；顶部栏可随时切换深/浅主题以及 **中 / EN** 界面语言。
- 您的令牌通过 Windows DPAPI 为当前用户加密存储，设备身份密钥优先保存在 **TPM 2.0** 芯片中。

### Linux 桌面端

Linux 桌面端与 Windows、Android、iOS 和 macOS 共用同一套统一 Flutter 界面，支持 Ubuntu 22.04+、Debian 12+ 及具备 GTK 3 的 x86-64 发行版：

```sh
sudo apt-get install -y libgtk-3-0
tar -xzf porta-desktop-linux-amd64.tar.gz
sudo ./porta-desktop/scripts/install-linux-desktop.sh
```

安装脚本会注册 `porta-client` 后台服务、添加桌面启动器并将当前用户加入 `porta-client` 用户组。**请注销并重新登录桌面会话一次**让用户组生效，然后打开 **Porta**，点击 **+** 粘贴 `porta://profile?...` 链接保存并开启开关。由于隧道由后台系统服务承载，关闭窗口后 VPN 仍会保持连接。

### Linux 与 Windows 命令行

适用于无图形界面的服务器、容器或脚本化工作站。

**Linux：**

```bash
chmod +x porta-client-linux-amd64

# 方式 A：使用下载页“复制配置”保存的单配置文件（0600 权限）
install -m 0600 /dev/null ~/.porta-profile
nano ~/.porta-profile   # 粘贴整行 porta://profile?...
sudo ./porta-client-linux-amd64 --profile-file ~/.porta-profile

# 方式 B：交互式输入令牌连接指定网关
read -rsp "Client token: " PORTA_TOKEN && echo
export PORTA_TOKEN
sudo --preserve-env=PORTA_TOKEN ./porta-client-linux-amd64 \
  --server https://vpn.example.com
unset PORTA_TOKEN
```

**Windows（管理员 PowerShell）：**

```powershell
.\porta-cli.exe --profile-file C:\Porta\my-profile.txt
```

终端输出 `connected address=...` 即表示隧道建立完成，按 **Ctrl+C** 可安全断开并清理网络配置。

### Android

1. **安装应用：** 在手机上打开访问链接，下载 **Android ARM64**（`.apk`）并安装（需 Android 8.0 及以上）。
2. **添加配置：** 打开 **Porta** 点击 **+**，选择：
   - **扫描二维码**：扫描另一台屏幕下载页上的**配置二维码**；
   - **粘贴配置**：在同一台手机下载页点击**复制配置**后，在应用内点击**粘贴配置**；
   - **手动输入**：填写名称、网关地址与访问令牌。
3. **连接：** 打开配置开关，首次连接时在 Android 系统 **连接请求** 对话框中点击**确定**，顶部状态栏出现 VPN 钥匙图标即已受保护。

<p>
<img src="../images/android-add-profile.png" alt="Android 添加配置菜单" width="260">
<img src="../images/android-vpn-consent.png" alt="Android VPN 系统授权提示" width="260">
<img src="../images/android-connected.png" alt="Android 已连接实时流量界面" width="260">
</p>

提示：如需持续防护，可在 **系统设置 → 网络和互联网 → VPN → Porta** 开启**始终开启的 VPN**；也可在 Porta 顶部锁形图标的 **安全与备份** 中将 Porta 加入**电池优化白名单**（防国产 ROM 杀后台）、启用**生物识别/PIN 应用锁**、或使用口令导出/恢复加密 `.porta-backup` 配置；主屏支持添加 **Porta 桌面小组件**，常驻通知栏支持一键**断开**或切换**最快节点**，分应用选择器支持搜索、过滤系统应用以及**一键排除国内应用**；概览卡片支持一键切换**全局 / 大陆直连**、查看实时出口延迟、打开**账户与设备**自助管理（含忘记旧设备）、复制代理环境变量以及一键唤起公共 Wi-Fi 登录页；配置卡片支持**分享**、**复制副本**与多配置搜索；桌面端支持合盖休眠唤醒秒级恢复与三端托盘右键一键切配置，且自动记住主题与语言偏好。若启用了分应用绕过或国内直连，请勿开启系统级**拦截未使用 VPN 的连接**。

### iPhone 与 iPad（iOS / iPadOS）

Porta 通过 Apple 原生 `NEPacketTunnelProvider`（`PortaKit`）在 Wi-Fi 与 5G/LTE（含纯 IPv6 蜂窝网）上稳定运行。

1. 打开 **Porta** 点击右上角 **+**（或直接点击打开 `porta://profile?...` 深度链接）：
   - **扫描二维码**：直接使用 iPhone/iPad 内置原生相机扫描下载页上的配置二维码；
   - **粘贴配置**：在 Safari 打开下载页点击**复制配置**，回到 Porta 点击**粘贴配置**；
   - **手动输入**：填写配置名称、网关地址和访问令牌。
2. 若导入的是清单驱动配置，网关栏会自动显示**由清单托管（可选）**并展示 **Fleet Auto** / **China Direct** 标签。按需勾选**允许局域网**、**自动连接（VPN On-Demand）**及**受信任 Wi-Fi 名称（每行一个）**后保存。
3. 点击**连接**或开启开关，首次使用按系统提示通过面容 ID / 触控 ID / 密码允许添加 VPN 配置。

<p>
<img src="../images/ios-add-profile.png" alt="iPhone 添加配置界面" width="270">
<img src="../images/ios-connected.png" alt="iPhone 已连接界面" width="270">
</p>

访问令牌与可选清单密钥均保存在 App 与隧道扩展共享的 iOS **钥匙串（Keychain）**中，设备密钥在支持设备上受**安全隔区（Secure Enclave）**保护。

### Mac（macOS）

Porta 原生支持 Apple 芯片与 Intel Mac，底层同样基于系统 `NEPacketTunnelProvider`。

1. 打开 **Porta** 点击 **+**，使用**粘贴配置**导入来自下载页的 `porta://profile?...` 链接或手动填写后保存。
2. 点击**连接**或开启开关，首次使用点击**允许**添加系统 VPN 配置。
3. 因为隧道运行在系统网络扩展中，关闭或最小化窗口后连接仍会保持活跃；配置同时会出现在**系统设置 → VPN** 中。

<img src="../images/macos-connected.png" alt="macOS 已连接界面" width="640">

### 本地 HTTP `CONNECT` / SOCKS5 代理与局域网共享（Linux 与 Windows）

如需让特定命令行工具（`git`、`curl`）或可信家庭局域网设备（游戏主机、Apple TV 等）经由当前已连接的 Porta 隧道上网，可启用可选本地双协议代理：

- **桌面端：** 在配置编辑页展开**高级选项**，于**本地 HTTP/SOCKS5 代理**填写 `127.0.0.1:1080`（或仅填端口号 `1080`，默认仅本机回环可达），或在可信家庭局域网中填写 `0.0.0.0:1080` 并同时勾选**允许局域网**。
- **命令行：** 为 `porta-client` / `porta-cli.exe` 传入 `--local-proxy 127.0.0.1:1080`（局域网共享：`--local-proxy 0.0.0.0:1080 --allow-lan`）。

本地代理仅在隧道处于**已连接**状态时放行流量，断线或重连会立即终止所有存量代理流，并拦截回环、链路本地与本机各网卡 IP 防止 SSRF；请勿在公共 Wi-Fi 上监听 `0.0.0.0`。

### 免安装 VPN 的浏览器与应用代理

在没有管理员权限的办公电脑、远程桌面或容器中，可直接将网关作为认证 **HTTPS 正向代理**使用（端口默认 443 或自定义端口，用户名任意填写，密码填您的访问令牌）：

- **浏览器扩展（ZeroOmega / SwitchyOmega）：** 新建 **HTTPS** 代理，填网关主机名与端口，用户名任意（如 `browser`），密码填访问令牌。
- **命令行工具（`curl` / Git）：**
  ```sh
  curl --proxy https://vpn.example.com:443 \
    --proxy-basic --proxy-user "device:$PORTA_TOKEN" \
    https://ifconfig.me/
  ```

## 3. 配置选项与分应用代理

通过扫码或**粘贴配置**导入时，网关发现、DoH 与区域分流均会自动配置，以下选项按需调整：

| 选项 | 适用平台 | 说明 |
| --- | --- | --- |
| **网关地址（Gateway URL）** | 全平台 | 网关 HTTPS 地址；使用签名清单自动发现时可留空（由清单托管）。 |
| **备用网关（Backup gateways）** | 全平台 | 同一账户下的备用网关列表，故障时自动探测切换。 |
| **中继地址（Relay address）** | 全平台 | 管理员提供的 `IP:端口` 或 `[IPv6]:端口` 清洁入口，在直连受阻时使用。 |
| **允许局域网（Allow local network）** | 全平台 | 保持打印机、NAS、AirPlay/Chromecast 等本地局域网设备直连可达，同时外网与所有 DNS 仍经隧道加密。 |
| **直连绕过 IP/网段（Bypass IP/CIDR routes）** | 全平台 | 全隧道下直连本地网络的自定义 IPv4/IPv6 CIDR（每行一条，保存时严格校验 IPv4/IPv6 语法）。 |
| **直连绕过域名（Bypass domains）** | 全平台 | 建连时解析为 `/32`、`/128` 主机直连路由的域名列表（每行一个；注意同享 CDN IP 的站点也会直连）。 |
| **本地 HTTP/SOCKS5 代理** | Windows / Linux | 可选本地代理地址（如 `127.0.0.1:1080` 或局域网共享 `0.0.0.0:1080`），随隧道连接自动启用。 |
| **自动连接（Connect automatically）** | Windows / Linux / macOS / iOS | 开机/登录自动连接，或启用 Apple VPN On-Demand（同一时间仅一个配置开启）。 |
| **受信任 Wi-Fi 名称（Trusted Wi-Fi SSIDs）** | iOS / iPadOS / macOS | 每行填写一个 Wi-Fi 名称（保留 SSID 内逗号），连入列出的受信任 Wi-Fi 时自动暂停 Apple 按需连接。 |
| **重启后自动重连 / Always-On VPN** | Android | 手机/平板重启后自动恢复连接；系统设置支持 Android **始终开启的 VPN**，系统异常重启时优先恢复此前活跃配置。 |
| **应用筛选（Apps）** | Android | 选择全部应用走隧道、仅选定应用走隧道，或选定应用绕过隧道（例如本地银行/政务 App）。 |

## 4. 读懂连接界面

- **传输协议标签：** `H3`（HTTP/3 MASQUE，UDP/QUIC 低延迟无队头阻塞）、`H2`（4 通道并行 HTTP/2，UDP 被阻断时自动启用）、`WS`（兼容 CDN 的 WebSocket 救援，严格防火墙或 CDN 场景下自动启用）。
- **实时出口地域标签、自动选最快与多配置快捷切换：** 状态卡直接显示带地域标识的当前实际出口（如 `SG · porta-sg.i-csu.org`）；在多节点配置中点击**出口节点**可并发探测延迟并点击**自动选最快**自动切换至最低延迟节点；拥有 2 个及以上配置时，总览页顶部提供横向快捷切换栏一键切换账号/场景。
- **主动通知、iOS 快捷指令、Windows 免 UAC 服务与全屋透明路由：** 月流量达到 80%/100%、账户 7 天内到期、UDP 自动降级至 HTTP/2/WebSocket 或节点排空迁移时，客户端自动发出系统通知与顶部提示条；iOS/iPadOS 16+ 支持原生 Siri 与**快捷指令**自动化；Linux、Windows 与 **macOS** 均支持可选本地 HTTP/SOCKS5 代理；Windows 可通过 `scripts/install-windows-service.ps1` 安装 `PortaClient` 服务实现免 UAC 启动；Linux / 树莓派 / OpenWrt 可使用 `scripts/router-gateway.sh` 与 `deploy/openwrt/porta-gateway.init` 部署全屋透明网关。
- **自适应平板/桌面布局与系统托盘：** 平板与宽屏桌面自动切换为左侧导航栏、双栏总览与多列配置卡片；可通过 **Android 快捷设置磁贴**、**macOS 菜单栏**、**Windows 托盘**或 **Linux SNI 托盘（含右键菜单）**一键切换连接。
- **一键网络诊断与更新提醒：** 点击顶栏诊断图标运行**网络诊断**（配置、网关可达性与 DNS 检测）并一键复制**脱敏报告**；当自有网关 `/v1/version` 发布新版客户端时，顶部会展示可关闭的更新提醒条（绝不请求第三方更新服务器）。
- **节点发现与分流：** 启用全球清单时显示**自动发现网关**；启用中国大陆直连时显示**国内直连**；存在点对点直连同伴时显示直连设备数量。
- **账户限额：** 展示到期日、本月已用流量或限速；剩余不足 7 天或配额超过 90% 时高亮提醒。
- **实时流量图：** 动态绘制下载与上传速率、分配的 IPv4/IPv6 地址、连接时长与会话总流量。

## 5. 跨境差旅、受限网络与中国大陆直连

- **一套配置走全球：** 跨境出行无需反复切换配置，客户端自动探测低延迟且未过载的区域节点，若运营商在建连后静默丢弃 UDP，客户端会自动降级至 TCP 并保持连接稳定。
- **抗 DNS 污染与 5G 纯 IPv6：** 内置多节点加密 DNS-over-HTTPS（DoH）过滤虚假解析，在纯 IPv6 移动蜂窝网络上自动合成 NAT64 IPv6 地址。
- **中国大陆直连分流（`bypass_china`）：** 启用后国内网站、银行、地图、视频等流量直接走本地宽带/蜂窝网以获得最低延迟与国内 IP 体验，国际流量及**全部 DNS 查询**依然通过加密隧道保护。

## 6. 酒店、机场与咖啡馆 Wi-Fi 登录

公共 Wi-Fi 通常会拦截所有连接直到您在网页完成登录。桌面端在检测到中间门户证书时会提示 **需要网络登录（Network sign-in required）**：

1. 点击**登录网络（Sign in to network）**，Porta 会临时暂停防泄漏保护最多 5 分钟。
2. 打开浏览器任意网页完成酒店/机场 Wi-Fi 认证。
3. Porta 每 5 秒自动检测网关，一旦恢复可达立即自动重连（也可点击**立即重连**）。

Android 与 Apple 设备会通过系统自带的 Captive Portal 流程弹出登录页；若 iOS/macOS 未弹出，可先短暂关闭开关完成登录再重新开启。

## 7. 常见提示与处理方法

| 提示信息 | 含义 | 处理方式 |
| --- | --- | --- |
| *此设备正在等待管理员批准* | 账户开启了新设备审批策略 | 联系管理员在控制台批准（可从**日志**提供设备名或设备 ID）。 |
| *HTTP 401 / 身份验证失败* | 令牌错误或已轮换、账户被禁用，或已达设备数量上限 | 从下载页重新复制配置，或请管理员清理已淘汰的旧设备槽位。 |
| *此账户已过期 / 已用完本月流量配额* | 账户到期或本月总流量耗尽 | 联系管理员延期或调整配额（月配额于次月 1 日 00:00 UTC 自动清零）。 |
| *此版本过旧* | 网关设置了最低客户端版本要求 | 前往下载页更新至最新版客户端。 |
| *此账户仅接受受安全硬件保护的设备* | 账户要求 TPM 2.0 或 Android 硬件密钥证明 | 使用支持 TPM 2.0 的 Windows 或支持硬件 Keystore 的 Android，或联系管理员。 |
| **可恢复网络（Network recovery available）** | 上次异常退出后防泄漏防火墙仍处于保护状态 | 开启配置重连，或在**日志**中点击**恢复网络**恢复普通联网。 |

## 8. 故障排查

- **异常后无法上网：** 在 Windows/Linux 桌面端打开**日志**点击**恢复网络**；命令行执行 `sudo ./porta-client-linux-amd64 --cleanup-network`（Linux）或管理员终端 `porta-cli.exe --cleanup-network`（Windows）。Android/iOS/macOS 关闭开关即可立即恢复。
- **连接缓慢或反复重连：** 关闭设备上同时运行的其他 VPN 或系统代理工具避免路由环路；若旧地址受阻，向管理员索取清单驱动的 `porta://profile?...` 链接或清洁中继地址；打开**日志**查看具体尝试的节点与失败原因。
- **导出诊断日志：** 打开顶部**日志**可搜索、复制或导出日志（Windows 导出目录为 `%APPDATA%\Porta\exports`）。日志仅保存在本地，且**绝不包含**您的访问令牌或私钥。

## 9. 隐私与安全说明

- 您的访问令牌在本地使用系统安全机制加密（Windows DPAPI、Android Keystore、Apple Keychain、Linux 仅 root 文件）。
- 每个设备在本地生成独立 ECDSA P-256 身份密钥，私钥永不上传，服务器仅保存公钥指纹（`d-...`）与可读设备名。
- 详细安全模型与网络边界请参见[威胁模型](threat-model.md)。
