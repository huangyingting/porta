# Porta

[English](README.md) | **简体中文**

Porta 是基于 MASQUE `CONNECT-IP` 构建的双栈（IPv4 + IPv6）VPN 与认证 HTTPS 正向代理。单个网关在同一端口上同时提供 **HTTP/3（QUIC/UDP）**、**多通道 HTTP/2（TCP）** 与 **兼容 CDN 的 RFC 6455 WebSocket 救援传输**，并配备覆盖 **Windows、Linux、Android、macOS 与 iOS** 五大平台的统一 **Flutter** 客户端（[`app/`](app/README.md)）及原生 Rust / 系统隧道引擎（[`PortaKit`](apple/README.md)）。

<p>
<img src="docs/images/desktop-connected-chinese.png" alt="Porta 桌面端已连接界面（简体中文）" height="340">
<img src="docs/images/android-connected.png" alt="Porta Android 客户端已连接界面" height="340">
<img src="docs/images/ios-connected.png" alt="Porta iOS 客户端已连接界面" height="340">
</p>

## 架构总览

```mermaid
flowchart LR
    subgraph Clients["统一客户端（Flutter + CLI）"]
        direction TB
        Desktop["Windows / Linux 桌面与命令行"]
        Mobile["Android / iOS / macOS"]
        Proxy["HTTPS 正向代理"]
    end

    subgraph Transports["单端口多传输自适应"]
        H3["HTTP/3 MASQUE（UDP/QUIC）"]
        H2["多通道 HTTP/2（TCP）"]
        WS["WebSocket 救援（CDN/WAF）"]
    end

    Relay["可选：传输中继 / 级联中继"]

    subgraph Gateway["Porta 网关（Rust）"]
        Listener["伪装监听 + 鉴权"]
        Router["分流 DNS + 节点路由"]
        Tun["Linux TUN（BBR + MSS + NAT）"]
        Listener --> Router --> Tun
    end

    Net(("互联网 / 私有内网"))

    Clients --> Transports
    Transports --> Relay --> Listener
    Transports --> Listener
    Tun --> Net
```

## 核心特性

- **高韧性多传输隧道：** 自动按 HTTP/3 MASQUE → 多通道 HTTP/2 → WebSocket 救援切换；内置 Chrome、Edge、Firefox 真实抓包级 TLS/QUIC/H2/H3 握手指纹；自动 MTU 探测、内层 TCP MSS 钳制与认证 HTTPS 正向代理。
- **单配置全球负载均衡与抗审查：** 支持 ECDSA P-256 签名及 AES-256-GCM 加密网关清单（`https://` R2/CDN、`dns:` DoH TXT 分片、`inline:` 冷启动种子与隧道内 Gossip 刷新）、抗污染多 ASN DoH + Happy Eyeballs v2 + NAT64 合成、主动探测伪装反代（`--camouflage-upstream`）、TLS SNI 伪装 + 证书指纹锁定、可选 RFC 兼容 DPI 规避（`--evasion off|auto|aggressive`，含微步距 TCP/TLS `ClientHello` 记录分片、SNI 变体、RFC 7685 填充、RFC 9849 TLS ECH 与 DoH `HTTPS` 记录发现、QUIC 诱饵 `CRYPTO` 帧及实时规避遥测），以及中国大陆直连分流（`--bypass-china`）。
- **五大平台统一客户端（手机、平板与桌面）：** `app/` 提供自适应 Material 3 跨平台共享 Flutter UI，底层直连原生隧道引擎（Windows x64 桌面与 ARM64 CLI/FFI `porta_windows.dll` Wintun/WFP、Linux `porta-client --daemon` Unix Socket、Android 零拷贝 Rust `AsyncFd` 直驱 `VpnService`/JNI、iOS/iPadOS & macOS `PortaKit` 批量 C-ABI 与 50 MiB 低内存档位）；内置带应用锁脱敏的三端托盘/菜单栏快捷切节点、Wi-Fi ↔ 5G QUIC 无感热迁移、合盖休眠唤醒秒级恢复、移动端自适应省电心跳、生物识别/PIN 应用锁、口令加密 `.porta-backup` 备份恢复、应用内自助账户与设备管理、Android 快捷磁贴/桌面小组件/Always-On、Apple 受信任 Wi-Fi/WidgetKit、全平台 `porta://` 深度链接与分享、Android & iOS 原生相机扫码、自定义网段/通配符域名直连与 Android 分应用（含一键排除国内应用）、一键全局/大陆直连切换、实时出口延迟探测与最快节点切换、本地 HTTP/SOCKS5 代理与环境变量复制、一键网络诊断与公共 Wi-Fi 登录页唤起、更新提醒，以及持久化中英双语和深浅主题偏好。
- **集群治理、可观测性、用户自助与低成本运维：** 每设备独立 ECDSA P-256 密钥、TPM 2.0 与 Android Key Attestation 硬件证明、OIDC 单点登录、严格 `script-src 'self'` CSP 的中英双语深浅主题 **Porta Control** 与用户自助门户（按需加载令牌、`Open in Porta` 一键导入、OS 智能推荐、批量建号与多选批量操作、待审批直达、多节点 Fleet 卡片、零隐私泄露内置 SVG **数据看板**与**安全态势**）、多角色 RBAC + 2FA + SHA-256 防篡改哈希链审计日志、全链路 `X-Request-Id` Tracing 与 HSTS、内置防 SSRF 签名告警 Webhook、AdGuard Safe-DNS 过滤（`builtin:safe`）、无密钥多区域联邦副本、多跳级联中继、节点容量/月流量/出口带宽护栏、零停机 `SIGHUP` 热升级、`scripts/porta-doctor.sh` 一键体检、Prometheus 告警与 Grafana 仪表盘。

## 快速开始

### 1. 下载并校验部署包

> 仓库为私有仓库，需先通过 `gh auth login` 登录。也可以直接克隆源码仓库（`git clone https://github.com/huangyingting/porta.git && cd porta && export GH_TOKEN=$(gh auth token)`）。

```bash
set -o pipefail
gh release download --repo huangyingting/porta \
  --pattern porta-deploy.tar.gz --pattern SHA256SUMS \
  --pattern SHA256SUMS.sig --pattern release-signing-cert.der &&
expected=763e9e1dd32d2f6538149d7b86809af698d1f96c9e29b4e30ec35fc1a8969bd8 &&
actual=$(openssl x509 -inform DER -in release-signing-cert.der \
  -noout -fingerprint -sha256 | tr -d ':' | cut -d= -f2 | tr '[:upper:]' '[:lower:]') &&
test "$actual" = "$expected" &&
openssl x509 -inform DER -in release-signing-cert.der -pubkey -noout \
  > release-public-key.pem &&
openssl dgst -sha256 -verify release-public-key.pem \
  -signature SHA256SUMS.sig SHA256SUMS &&
grep ' porta-deploy.tar.gz$' SHA256SUMS | sha256sum -c - &&
tar -xzf porta-deploy.tar.gz &&
cd porta &&
GH_TOKEN=$(gh auth token) &&
export GH_TOKEN
```

### 2. 部署网关

**独立部署（监听 TCP/UDP 443，自动申请 Let's Encrypt 证书）：**

```sh
sudo --preserve-env=GH_TOKEN ./scripts/deploy.sh \
  --domain vpn.example.com \
  --acme-email admin@example.com
```

**复用已有证书并监听自定义端口（例如 8443）：**

```sh
sudo --preserve-env=GH_TOKEN ./scripts/deploy.sh \
  --domain vpn.example.com \
  --cert /absolute/path/fullchain.pem \
  --key /absolute/path/privkey.pem \
  --port 8443
```

请确保主机和云防火墙同时放行所选端口的 **TCP 与 UDP**（使用 Let's Encrypt HTTP-01 时还需放行 TCP 80）。安装完成后查看初始令牌：

```sh
sudo sed -n 's/^PORTA_ADMIN_TOKEN=//p' /etc/porta/porta.env
sudo sed -n 's/^PORTA_TOKEN=//p' /etc/porta/porta.env
```

**可选：多跳级联中继**（详见 [级联中继部署](docs/zh-CN/deployment.md#级联中继多跳)）：

```mermaid
flowchart LR
    C["客户端"] -->|"MASQUE / H2 / WS"| R["relay.example.com"]
    R -->|"MASQUE 上游隧道"| E["exit.example.com"]
    E --> I(("互联网"))
```

```bash
read -rsp "出口网关客户端令牌: " PORTA_UPSTREAM_TOKEN && echo
export PORTA_UPSTREAM_TOKEN
sudo --preserve-env=GH_TOKEN,PORTA_UPSTREAM_TOKEN ./scripts/deploy.sh \
  --domain relay.example.com \
  --upstream https://exit.example.com
unset PORTA_UPSTREAM_TOKEN
```

### 3. 连接客户端

1. **下载门户与图形客户端（Windows、Linux、Android、iOS、macOS）：**
   浏览器打开 `https://vpn.example.com`（或自定义端口），输入客户端令牌或通过组织 SSO 登录，可自助查看月流量配额与设备列表、下载对应安装包（含 Windows x64 / ARM64），再通过 `porta://profile` 深度链接、**复制配置**，或在 Android / iOS 上直接扫配置二维码一步导入。图文步骤请参见[用户手册](docs/zh-CN/user-manual.md)。
2. **Linux 命令行客户端：**
   ```bash
   chmod +x porta-client-linux-amd64
   read -rsp "Client token: " PORTA_TOKEN && echo
   export PORTA_TOKEN
   sudo --preserve-env=PORTA_TOKEN ./porta-client-linux-amd64 \
     --server https://vpn.example.com:8443
   unset PORTA_TOKEN
   ```
3. **HTTPS 正向代理（无需管理员权限安装 VPN）：**
   ```sh
   curl --proxy https://vpn.example.com:8443 \
     --proxy-basic --proxy-user 'laptop:CLIENT_TOKEN' \
     https://example.com/
   ```

### 4. 运维与零停机升级

```sh
sudo systemctl status porta
sudo ./scripts/porta-doctor.sh
sudo --preserve-env=GH_TOKEN ./scripts/deploy.sh   # 自动备份并原地升级
```

## 文档导航

浏览完整的[简体中文文档总览](docs/zh-CN/README.md)或 [English Documentation Hub](docs/README.md)，或按角色直达对应指南：

| 分类 | 简体中文 | English | 内容概要 |
| --- | --- | --- | --- |
| **总览** | [文档总览](docs/zh-CN/README.md) | [Documentation Hub](docs/README.md) | 按角色文档地图、五大平台矩阵与仓库目录结构 |
| **终端用户** | [用户手册](docs/zh-CN/user-manual.md) | [User manual](docs/user-manual.md) | 全平台图文安装、`porta://profile` 单配置导入、常见排错 |
| **终端用户** | [客户端指南](docs/zh-CN/clients.md) | [Client guide](docs/clients.md) | Linux/Windows/Android/iOS/macOS 细节、硬件密钥、分流、正向代理 |
| **运维部署** | [生产部署指南](docs/zh-CN/deployment.md) | [Production deployment](docs/deployment.md) | 一键安装、多区域联邦、签名清单、级联/传输中继、告警 Webhook 与成本护栏 |
| **运维部署** | [管理员指南](docs/zh-CN/admin-guide.md) | [Administrator guide](docs/admin-guide.md) | Porta Control 控制台、账户/设备管理、批量操作、数据看板、安全态势与哈希链审计 |
| **运维部署** | [运维手册](docs/zh-CN/operations.md) | [Operations](docs/operations.md) | `porta-doctor.sh` 体检、Grafana/Prometheus 告警、备份恢复、零停机升级与回滚 |
| **架构协议** | [系统架构](docs/zh-CN/architecture.md) | [Architecture](docs/architecture.md) | 协议设计、全球拓扑、浏览器握手指纹与统一 Flutter 桥接架构 |
| **架构协议** | [接口参考](docs/zh-CN/endpoints.md) | [Endpoint reference](docs/endpoints.md) | HTTP、MASQUE、清单、联邦、硬件证明、数据看板/安全态势与回环运维接口 |
| **安全模型** | [威胁模型](docs/zh-CN/threat-model.md) · [安全政策](SECURITY.md) | [Threat model](docs/threat-model.md) · [Security policy](SECURITY.md) | 安全保证、漏洞私密披露流程与应急密钥轮换手册 |
| **开发发布** | [开发与发布](docs/zh-CN/development.md) · [更新日志](CHANGELOG.md) | [Development & releases](docs/development.md) · [Changelog](CHANGELOG.md) | 本地验证矩阵、Web VM 回归、Android 签名、模糊测试与统一 CI/CD 流水线 |
| **客户端源码** | [文档总览 · 平台矩阵](docs/zh-CN/README.md#客户端平台矩阵) | [`app/README.md`](app/README.md) · [`apple/README.md`](apple/README.md) | 统一 Flutter 界面代码、原生平台桥接与 Apple 扩展打包 |
