# 生产部署指南

[English](../deployment.md) | **简体中文** · [文档总览](README.md)

Porta 网关面向单台 Linux 虚机开箱即用，同时也支持无缝扩展为多区域无密钥联邦集群、级联多跳中继、传输层中继与全球签名加密清单。

## 系统要求

- 一台具备公网 IPv4（建议同时具备公网 IPv6）的 Linux（`amd64` 或 `arm64`）主机，运行 `systemd`，支持 `/dev/net/tun` 与 `nftables`（NAT 转发与宿主防探测规则均由 `nftables` 原子托管）。
- 指向该主机公网 IP 的域名。
- 防火墙策略：放行监听端口（默认 **443**）的 **TCP 与 UDP**；若使用内置 Let's Encrypt HTTP-01 自动签发证书，同时放行 **TCP 80**。
- `gh`（GitHub CLI，已登录私有仓库访问权限）或具备下载发布产物权限的 `GH_TOKEN`。

## 下载并校验发布包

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

## 单机部署

### 自动 Let's Encrypt TLS（默认 443）

```sh
sudo --preserve-env=GH_TOKEN ./scripts/deploy.sh \
  --domain vpn.example.com \
  --acme-email admin@example.com
```

### 复用已有证书与自定义端口（例如 8443）

```sh
sudo --preserve-env=GH_TOKEN ./scripts/deploy.sh \
  --domain vpn.example.com \
  --cert /absolute/path/fullchain.pem \
  --key /absolute/path/privkey.pem \
  --port 8443
```

`scripts/deploy.sh` 会自动完成：下载并校验服务端二进制与全平台客户端镜像（供浏览器门户直接分发）、生成初始管理员/客户端令牌、配置 `systemd` 沙箱与 `porta` 服务、开启 IP 转发与 NAT 伪装、部署每日定时备份，并等待回环 `/readyz` 就绪检查通过。

部署完成后查看初始令牌：

```sh
sudo sed -n 's/^PORTA_ADMIN_TOKEN=//p' /etc/porta/porta.env
sudo sed -n 's/^PORTA_TOKEN=//p' /etc/porta/porta.env
```

如需在无客户端直连 GitHub 的环境启用浏览器下载门户一键分发，默认已由 `deploy.sh` 将当前版本客户端镜像（含 Linux AMD64/ARM64 CLI、Linux 桌面端、Windows AMD64 与 ARM64 ZIP 及分架构 Android APK）及 `CLIENT_VERSION` 下载并校验至 `/var/lib/porta/downloads/`；同时公开端口上的 `GET /v1/version` 会依据 `CLIENT_VERSION` 为客户端应用提供更新提醒（启用 `--disable-public-portal` 时自动隐藏）。

## 主动探测伪装与自选 SNI

面对主动审查探测或端口扫描，可通过 `deploy.sh` 配置反向代理伪装站点，未携带合法 Porta 凭据的常规 HTTPS 浏览器或爬虫流量将被原样反向代理到真实网站，而合法客户端则正常建立 MASQUE / HTTP/2 / WebSocket 隧道：

```sh
sudo ./scripts/deploy.sh --domain vpn.example.com \
  --camouflage-upstream https://example.org \
  --disable-public-portal \
  --ws-path /cdn-cgi/ws
```

- `--camouflage-upstream`：未认证请求透明代理到真实上游站并剔除内部指纹头（必须配合 `--disable-public-portal` 以避免伪装页面与门户/管理接口同源，且响应会自动附加 `Content-Security-Policy: sandbox` 等隔离头）。
- `--ws-path`：自定义 WebSocket 救援路径（默认 `/v1/ws`），便于隐藏在 Cloudflare/Fastly 等 CDN 与反向代理之后。
- **TLS SNI 伪装、指纹锁定与按节点 DPI 规避：** 客户端侧可通过 `--tls-sni` 与 `--thumbprint`（或配置链接参数 `sni` / `thumbprint`）对外呈现自定义 SNI 并以 SHA-256 指纹强锁定网关证书；服务端与 `scripts/deploy.sh` 均支持 `--profile-evasion off|auto|aggressive`、`--profile-tls-ech off|auto|require` 及 `--profile-ech-config BASE64` 在下发 `porta://profile` 链接中内嵌默认规避与 ECH 策略，并可在 `--manifest-gateways` 中按节点附加 `+evasion=`、`+tls_fragment=`、`+tls_sni_mode=`、`+tls_padding=`、`+tls_ech=`、`+ech_config=` 与 `+quic_evasion=` 属性（服务端 SNI 校验自动归一化 `trailing_dot` 末尾点；使用 `omit` 模式时需配合服务端 `--allow-any-sni` 与客户端 `thumbprint` 锁定）。

## 多区域低成本全球集群（无密钥联邦 + 签名清单）

当需要在香港、新加坡、东京、法兰克福、美西等多地部署多个廉价 VPS 实现跨境加速、容灾和负载均衡时，推荐使用 **主网关（Primary）+ 无密钥边缘副本（Replica）+ 签名清单** 架构：

> **控制面与数据面分离：** “副本”仅表示账户、设备公钥、策略与签名清单的只读同步（无需外部数据库）；**所有 VPN 数据流量均在用户所连的副本节点本地直接出网，绝不绕回主网关**。详细职责对比与主/备离线容灾机制见 [全球多区域联邦与签名加密清单](architecture.md#全球多区域联邦与签名加密清单)。

1. **边缘节点零数据库、无明文私钥：**
   - 在主节点部署时指定 `PORTA_FEDERATION_TOKEN`；在各边缘副本上通过 `--federation-primary` 连接主节点（可选搭配 `--federation-backups`、`--federation-dials` 与 `--federation-proxy-enrollment`）：
     ```sh
     read -rsp "Federation token (>=32 chars): " PORTA_FEDERATION_TOKEN && echo
     export PORTA_FEDERATION_TOKEN
     # 主节点
     sudo --preserve-env=PORTA_FEDERATION_TOKEN ./scripts/deploy.sh --domain eu.example.com

     # 无密钥边缘副本
     sudo --preserve-env=PORTA_FEDERATION_TOKEN ./scripts/deploy.sh \
       --domain hk.example.com \
       --federation-primary https://eu.example.com
     ```
   - 边缘节点每 15 秒周期性拉取非敏感的账户散列、设备公钥、全局配额汇总与已签名清单，并向主网关上报活跃隧道数、月流量与健康状态（连续 90 秒失联时主网关自动将其清单权重置为 `0` 实现无感摘除）；本地持久化的只读缓存确保即使主节点暂时不可达，已预热的边缘副本仍可继续服务既有设备。
2. **使用 `porta-keygen` 生成离线签名清单：**
   ```sh
   # 1. 生成一次离线 ECDSA P-256 签名私钥与 Base64URL SPKI 公钥
   porta-keygen --manifest-signing-key ./manifest.key --manifest-public-key ./manifest.pub

   # 2. 对节点清单（manifest.unsigned.json）签名、可选加密并导出 DNS TXT 记录
   porta-keygen \
     --manifest-signing-key ./manifest.key \
     --sign-manifest ./manifest.unsigned.json \
     --manifest-secret-file ./manifest.secret \
     --manifest-output ./manifest.signed.json \
     --manifest-dns-txt _porta.example.com
   ```
   如需在网关上动态生成并签名清单，可搭配 `--manifest-signing-key`、`--manifest-gateways`、`--manifest-bootstrap-urls` 与 `--manifest-export-path`；密钥轮换时使用 `--manifest-extra-signing-key` 双签平滑过渡。
3. **多通道零成本分发清单：**
   - 将签名后的 `manifest.signed.json` 托管到 Cloudflare R2 / Workers / GitHub Releases / Pages（免费额度极高），同时通过主/边缘网关的 `/v1/manifest`（可由 `--manifest-path` 自定义）与 `dns:_porta.example.com` TXT 记录冗余分发，还可在配置中启用 `--profile-inline-manifest` 内联种子实现零外部依赖冷启动。
   - 节点权重（`weight`）支持按地区成本或出口带宽灵活调节；维护某节点前将 `weight` 设为 `0`，客户端会在下一次静默刷新时平滑排空流量，零掉线切至其他健康节点。

## 出口成本与负载护栏

为防止廉价按量计费 VPS 产生意外高额流量费，每台网关均内置独立成本与容量护栏（通过 `deploy.sh` 或 `porta-server` 命令行标志配置）：

- `--max-tunnels COUNT`：活跃隧道数达到上限后对新设备返回 `503 Service Unavailable`（`Retry-After: 5`、`X-Porta-Reason: server-overloaded`）触发客户端自动切换至其他区域节点，同时保持已有活跃会话不断线。
- `--max-monthly-bytes BYTES`：按 UTC 自然月统计本机总流量，超过 80% 时在 `/v1/manifest` 逐步调低对外权重直至 `0`，达到 100% 时拒绝新会话防止云厂商出口超额计费。
- `--max-egress-mbps MBPS`（`PORTA_MAX_EGRESS_MBPS`）：限制网关整体总出口速率，避免突发流量打满 VPS 带宽触发运营商限速或峰值超额计费。
- **每账户月流量配额与限速：** 在 Porta Control 控制台按客户设置月总流量上限与单账户带宽上限。

## 级联中继（多跳）

当直连海外出口机房丢包严重或跨境链路质量不佳时，可在优质线路节点（如香港/新加坡/日本 CN2/BGP 机房）部署 Porta 级联中继，将客户端流量经内层 MASQUE 隧道中转至目标出口网关，出口侧呈现干净的落地 IP：

```mermaid
flowchart LR
    C["客户端"] -->|"MASQUE / H2 / WS"| R["级联中继（relay.example.com）"]
    R -->|"MASQUE 上游隧道"| E["出口网关（exit.example.com）"]
    E --> I(("互联网 / 落地出口"))
```

在出口网关为中继创建一个普通客户端账户，然后在中继节点运行：

```bash
read -rsp "出口网关客户端令牌: " PORTA_UPSTREAM_TOKEN && echo
export PORTA_UPSTREAM_TOKEN
sudo --preserve-env=GH_TOKEN,PORTA_UPSTREAM_TOKEN ./scripts/deploy.sh \
  --domain relay.example.com \
  --acme-email admin@example.com \
  --upstream https://exit.example.com
unset PORTA_UPSTREAM_TOKEN
```

级联中继仅透传加密隧道分组，支持多跳链式部署与自动 MTU 扣减，确保内层 TCP 分片不会在双重封装后超限。

## 传输层中继（L4 零解密转发）

若只想为单台网关额外提供一块“干净”的公网入口 IP（例如被误封 IP 的备用入口），可在任意极小内存（512MB）主机上运行无状态 L4 传输中继脚本，它同时转发 TCP 与 UDP 且**完全不持有 TLS 私钥或客户令牌**：

```mermaid
flowchart LR
    C["客户端（校验主网关 TLS 证书）"] -->|"TCP + UDP 443"| TR["传输中继（清洁入口 IP）"]
    TR -->|"零解密 L4 转发"| G["主网关（vpn.example.com）"]
```

```sh
sudo ./scripts/relay.sh up 203.0.113.10:8443 --port 8443 --allow 198.51.100.0/24 --persist
```

客户端只需在配置中填入中继 `IP:端口`（或 CLI `--relay-address`），TLS 握手和证书校验依然直达主网关。

## 组织 SSO（OIDC）、分流隧道与内网 DNS

- **OIDC 单点登录：** 配置 `--oidc-issuer`、`--oidc-client-id`、环境变量 `PORTA_OIDC_CLIENT_SECRET` 与可选 `--sso-user-domains`（以及 `--sso-max-devices`）后，终端用户可在门户页直接通过 Google / Microsoft Entra / Okta / Authentik 登录并自动获得个人 Porta 账户与下载页。
- **企业分流与内网 DNS：** 在 `deploy.sh` 中配置 `--routes 10.20.0.0/16,192.168.5.0/24 --dns 10.20.0.53 --dns-domains corp.example`（服务端参数为可重复的 `--route` 与 `--dns-domain`）即可切换为企业分流模式；配合 `--dns-resolver`、`--dns-upstreams`（服务端 `--dns-upstream`）与 `--dns-forward corp.example=10.20.0.53` 可按域名将企业内部解析路由至内网 DNS，外网解析继续走上游解析器（并可用 `--dns-china-upstreams auto` 与 `--bypass-china` 优化国内直连体验）。
- **子网路由器：** 在管理后台为某台运行 Linux CLI `--subnet-router` 的内网机器授权宣告特定 CIDR（如办公室局域网 `192.168.50.0/24`），网关即可将授权用户的流量精准转发至该内网子网。

## 防火墙、内核调优与升级

- **防火墙清单：**
  - 入站：TCP + UDP `443`（或自定义 `--port`）；如用 HTTP-01 ACME，入站 TCP `80`。
  - 回环管理接口 `127.0.0.1:9090` **严禁** 暴露到公网网卡。
- **内核优化：** `deploy.sh` 自动启用 `net.ipv4.ip_forward=1`、`net.ipv6.conf.all.forwarding=1`、TCP BBR 拥塞控制以及较大的 UDP socket 缓冲区，显著提升高丢包跨国链路下的 QUIC 与 HTTP/2 吞吐。
- **防篡改告警 Webhook 与体检：** 可在 `/etc/porta/porta.env` 中配置 `PORTA_ALERT_WEBHOOK_URL` 与 `PORTA_ALERT_WEBHOOK_SECRET`（或直接向 `porta-server` 传入 `--alert-webhook-url`）启用内置 HTTPS 告警推送（支持 HMAC-SHA256 签名、单次解析公网 IP SSRF 防护、5 分钟周期巡检 TLS 到期/月流量/联邦副本/级联上游状态，以及应急令牌与 AbuseGuard 实时告警），并配合打包在 `porta-deploy.tar.gz` 中的 `scripts/porta-doctor.sh`（含磁盘水位与 SHA-256 审计哈希链验真）与 `deploy/grafana/porta-dashboard.json` 完成部署后一键体检与监控接入。
- **零停机升级与编排：** 在主机上重新执行 `sudo --preserve-env=GH_TOKEN ./scripts/deploy.sh` 即可自动完成升级前备份、校验下载、二进制替换与 `SIGHUP` / 重载验证；亦可按需在 GitHub Actions 中使用手动触发的 `.github/workflows/deploy.yml` 滚动部署（`dev` → 主网关 → 边缘副本，并由 `porta-doctor.sh` 逐台门禁验收）。回滚步骤参见[运维手册](operations.md)。
