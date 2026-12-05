# 生产部署指南

[English](../deployment.md) | **简体中文** · [文档总览](README.md)

Porta 网关面向单台 Linux 虚机开箱即用，同时也支持无缝扩展为多区域无密钥联邦集群、级联多跳中继、传输层中继与全球签名加密清单。

## 系统要求

- 一台具备公网 IPv4（建议同时具备公网 IPv6）的 Linux（`amd64` 或 `arm64`）主机，运行 `systemd`，支持 `/dev/net/tun`、`iptables` 与可选 `nftables`。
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

如需在无客户端直连 GitHub 的环境启用浏览器门户一键分发，默认已由 `deploy.sh` 将当前版本客户端镜像下载至 `/var/lib/porta/downloads/`。

## 主动探测伪装与自选 SNI

面对主动审查探测或端口扫描，可在 `/etc/porta/porta.env` 中配置反向代理伪装站点，未携带合法 Porta 凭据的常规 HTTPS 浏览器或爬虫流量将被原样反向代理到真实网站，而合法客户端则正常建立 MASQUE / HTTP/2 / WebSocket 隧道：

```sh
PORTA_SERVER_ARGS="--camouflage-upstream https://example.org --ws-path /cdn-cgi/ws"
```

- `--camouflage-upstream`：未认证请求透明代理到真实上游站并剔除内部指纹头。
- `--ws-path`：自定义 WebSocket 救援路径（默认 `/v1/ws`），便于隐藏在 Cloudflare/Fastly 等 CDN 与反向代理之后。
- **TLS SNI 伪装 + 指纹锁定：** 客户端侧可通过 `--tls-sni` 与 `--thumbprint`（或配置链接参数 `sni` / `thumbprint`）对外呈现自定义 SNI，同时以 SPKI SHA-256 指纹强锁定网关真实证书。

## 多区域低成本全球集群（无密钥联邦 + 签名清单）

当需要在香港、新加坡、东京、法兰克福、美西等多地部署多个廉价 VPS 实现跨境加速、容灾和负载均衡时，推荐使用 **主控制台 + 无密钥边缘副本 + 签名清单** 架构：

1. **边缘节点零数据库、无明文私钥：**
   - 在主节点上打开管理后台签发联邦拉取密钥，在各边缘副本上配置 `--federation-upstream https://primary.example.com --federation-token-file /etc/porta/federation.token`。
   - 边缘节点周期性拉取非敏感的账户散列、设备公钥、配额状态与吊销表，并在本地维护只读缓存；即使主节点暂时不可达，边缘副本仍可凭最后已知状态继续为现有用户提供隧道服务。
2. **使用 `porta-keygen` 生成离线签名清单：**
   ```sh
   # 1. 生成一次离线 ECDSA P-256 签名密钥与可选 AES-256-GCM 加密密钥
   porta-keygen init --out-dir ./manifest-keys

   # 2. 对多区域节点列表（nodes.json）签名并可选加密生成 manifest.json
   porta-keygen sign \
     --key ./manifest-keys/signing.key \
     --secret-file ./manifest-keys/manifest.secret \
     --input nodes.json \
     --output manifest.json

   # 3. 导出多段 DNS TXT 记录，防止 HTTPS 镜像域名被阻断
   porta-keygen dns-txt --input manifest.json --domain m.example.com
   ```
3. **多通道零成本分发清单：**
   - 将 `manifest.json` 托管到 Cloudflare R2 / Workers / GitHub Releases / Pages（免费额度极高），同时通过主/边缘网关的 `/v1/manifest` 与 `dns:m.example.com` TXT 记录冗余分发，还可在配置链接中嵌入 `inline:` 初始种子实现零外部依赖冷启动。
   - 节点权重（`weight`）支持按地区成本或出口带宽灵活调节；维护某节点前将 `weight` 设为 `0`，客户端会在下一次静默刷新时平滑排空流量，零掉线切至其他健康节点。

## 出口成本与负载护栏

为防止廉价按量计费 VPS 产生意外高额流量费，每台网关均内置独立成本与容量护栏（通过 `PORTA_SERVER_ARGS` 配置）：

- `--max-sessions N`：活跃隧道数达到上限后对新建连接返回 `503`（`Retry-After`）触发客户端自动切换至其他区域节点，同时保持已有活跃会话不断线。
- `--monthly-egress-budget-gb G`：按月统计本机出口总流量，接近预算时在 `/v1/manifest` 汇报低权重，达到预算后自动将本节点权重降至 `0` 排空新流量。
- `--egress-rate-limit-mbps M`：限制网关整体总出口速率，避免突发流量打满 VPS 带宽触发运营商限速或超额计费。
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
sudo ./scripts/deploy-relay.sh \
  --listen 0.0.0.0:443 \
  --upstream vpn.example.com:443
```

客户端只需在配置中填入中继 `IP:443`（或 CLI `--relay-address`），TLS 握手和证书校验依然直达主网关。

## 组织 SSO（OIDC）、分流隧道与内网 DNS

- **OIDC 单点登录：** 配置 `--oidc-issuer`、`--oidc-client-id`、`--oidc-client-secret-file` 与可选 `--oidc-allowed-domain` 后，终端用户可在门户页直接通过 Google / Microsoft Entra / Okta / Authentik 登录并自动获得个人 Porta 账户与下载页。
- **企业分流与内网 DNS：** 配置 `--split-route 10.0.0.0/8`（可重复指定多条 IPv4/IPv6 CIDR）即可将网关切换为分流模式；配合 `--dns-upstream`、`--dns-domain corp.internal=10.0.0.53` 可在网关内置 DNS 转发器中按域名将企业内部解析路由至内网 DNS，外网解析继续走上游加密/公共 DNS。
- **子网路由器：** 在管理后台为某台运行 Linux CLI `--subnet-router` 的内网机器授权宣告特定 CIDR（如办公室局域网 `192.168.50.0/24`），网关即可将授权用户的流量精准转发至该内网子网。

## 防火墙、内核调优与升级

- **防火墙清单：**
  - 入站：TCP + UDP `443`（或自定义 `--port`）；如用 HTTP-01 ACME，入站 TCP `80`。
  - 回环管理接口 `127.0.0.1:9090` **严禁** 暴露到公网网卡。
- **内核优化：** `deploy.sh` 自动启用 `net.ipv4.ip_forward=1`、`net.ipv6.conf.all.forwarding=1`、TCP BBR 拥塞控制以及较大的 UDP socket 缓冲区，显著提升高丢包跨国链路下的 QUIC 与 HTTP/2 吞吐。
- **零停机升级：** 在主机上重新执行 `sudo --preserve-env=GH_TOKEN ./scripts/deploy.sh` 即可自动完成升级前备份、校验下载、二进制替换与 `SIGHUP` / 重载验证。回滚步骤参见[运维手册](operations.md)。
