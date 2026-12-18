# 接口参考

[English](../endpoints.md) | **简体中文** · [文档总览](README.md)

本文档列举 Porta 网关公开 TLS 端口与本地回环运维端口上的核心 HTTP/MASQUE 接口、`porta://profile` 配置 URI 规范、联邦拉取协议及硬件证明流程。

## 公开浏览器与门户路由

监听在公网 TLS 端口（默认 `443` 或 `--port`）：

| 路径 | 方法 | 说明 |
| --- | --- | --- |
| `/` | `GET` | 门户落地页（启用 `--camouflage-upstream` 时对未认证请求透明反代伪装站点）。 |
| `/access` | `POST` | 使用管理员或有效客户端令牌换取短期角色限定浏览器会话 Cookie。 |
| `/join#invite=...` · `/join/redeem` | `GET` · `POST` | 二维码/访问链接自助引导落地页（仅在浏览器本地处理 URL fragment 后提交换取会话并 303 跳转 `/portal/downloads`）。 |
| `/portal/downloads` · `/download/<artifact>` | `GET` | 个人下载与单配置页（含二维码、**复制配置**与客户端安装包镜像，含 Windows x64/ARM64；需活跃客户端或管理员会话）。 |
| `/v1/version` | `GET` | 客户端版本检查接口（返回 `{"version","portal_path"}`，优先报告下载目录 `CLIENT_VERSION`，否则回退服务端版本；启用 `--disable-public-portal` 时隐藏）。 |
| `/v1/portal-ticket` | `POST` | 客户端免密更新下载票据接口（携带 `Authorization: Bearer <client_token>`，受 AbuseGuard 限流，仅公网门户开启时生效，使用独立 `portal-downloads-v1` 域分离封装且不包含明文令牌，返回 `scope: "downloads"` 与 15 分钟有效的 `https://<host>/join#invite=<ticket>`；兑换后仅授予 `DownloadsOnly` 下载会话，允许访问 `/portal/downloads`（不渲染配置二维码）与 `/download/*`，对 `/portal/api/setup`、`/portal/api/account` 与 `/portal/api/devices/*` 严格返回 `403`，主网关与联邦副本通用）。 |
| `/portal/api/setup` | `POST` | 按需凭据获取接口（活跃客户端会话 + 同源 CSRF 校验，返回 `{"server","token","setup_uri"}` 与 `Cache-Control: private, no-store`，确保 `/portal/downloads` 初始 HTML 绝不内嵌明文令牌）。 |
| `/portal/api/account` | `GET` | 终端用户自助账户状态接口（返回当前客户端配额、已用流量、到期时间、限速、设备列表、`read_only` 与 `can_forget_devices` 标志；配额耗尽或到期但令牌有效的启用账户仍可读，停用或轮换令牌返回 `401`）。 |
| `/portal/api/devices/{device_id}` | `DELETE` | 终端用户自助移除本人账户下的单个设备（强制同源 CSRF 校验、按账户隔离并记入 `portal.device.forget` 审计日志；开启 `--federation-proxy-enrollment` 的边缘副本会自动经 `POST /federation/v1/forget-device` 代理到主网关并立即刷新本地镜像，未开启代理的只读副本返回 `403`）。 |
| `/auth/oidc/start` · `/auth/oidc/callback` · `/auth/sso/start` | `GET` | OIDC 单点登录授权跳转与回调（管理员及 `--sso-user-domains` 用户）。 |
| `/portal/admin` · `/admin/sign-in` | `GET` · `POST` | **Porta Control** 管理员控制台单页应用（严格 `script-src 'self'` CSP，公网 `/assets/admin.js` 需管理员会话鉴权）与命名管理员登录（支持 2FA）。 |
| `/api/analytics` · `/api/security` · `/api/audit/verify` | `GET` | 生产可观测性与安全态势接口：`/api/analytics`（Viewer+，零隐私泄露 24h/30d 趋势、协议占比、断连/拒因与进程健康）、`/api/security`（Operator+，安全态势总览）与 `/api/audit/verify`（Operator+，非阻塞 SHA-256 审计哈希链验真）。 |
| `/api/*` | `GET` / `POST` / `PUT` / `DELETE` | 管理 API（客户端账户、配额、审批、ACL、子网路由、网关与联邦副本状态、管理员、2FA 与审计导出；公网需管理员会话，回环支持 `PORTA_ADMIN_TOKEN`）。公网门户与管理响应统一附带 `Strict-Transport-Security`、`Permissions-Policy` 与 `X-Request-Id`（落地伪装页与公网 CDN 清单绝不附带 `X-Request-Id`）。 |

## 隧道、代理、联邦与硬件证明接口

均在同一公网 TLS 端口提供：

| 接口 | 协议 / 方法 | 说明 |
| --- | --- | --- |
| `/.well-known/masque/ip/*/*/` | HTTP/3 扩展 `CONNECT`（`:protocol=connect-ip`） | 主传输：RFC 9484 MASQUE `CONNECT-IP` 三层双栈隧道（QUIC 数据报 + Capsule 协商与自动 MTU 探测；开启 `standard_clients` 时亦接受标准 RFC 9484 请求）。 |
| `/v1/tunnel` | HTTP/2 `POST`（2–4 条并行流） | 多通道并行 TCP HTTP/2 回退隧道（UDP 受阻时自动切换，每条通道独立携带设备签名）。 |
| `/v1/ws`（或自定义 `--ws-path`） | HTTP/1.1 `GET` + `Upgrade: websocket` | 兼容 CDN / 反向代理的 RFC 6455 WebSocket 救援隧道（普通 HTTPS 请求返回伪装落地页）。 |
| HTTP `CONNECT host:443` | HTTP/1.1 / HTTP/2 `CONNECT` | 认证 HTTPS 正向代理（Basic 认证密码字段为客户端令牌，计入逻辑设备 `forward-proxy`）。 |
| `/v1/manifest`（或自定义 `--manifest-path`） | `GET` | 返回已签名（及可选加密）的多区域节点清单与容量权重，支持 `gzip` 与 `ETag` / `304 Not Modified`。 |
| `/v1/device/attestation` · `/v1/device/attestation/challenge` | `POST` | Android Keystore 证书链证明与 Windows/Linux TPM 2.0 两步挑战证明（`TPM2_ActivateCredential`）。 |
| `/federation/v1/state` · `/manifest` · `/usage` · `/enroll` · `/attestation` | `GET` / `POST` | 主网关与无密钥边缘副本之间的同步、清单镜像、全局配额聚合及代理注册/证明接口（需 `PORTA_FEDERATION_TOKEN`）。 |

> 原生隧道与硬件证明请求通过 `Authorization: Bearer <TOKEN>` 及签名头（`X-Porta-Client-ID`、`X-Porta-Device-Name`、`X-Porta-Device-Key`、`X-Porta-Device-Time`、`X-Porta-Device-Nonce`、`X-Porta-Device-Signature`）完成无状态防重放鉴权；受限账户在隧道响应头中返回 `X-Porta-Account-Expires`、`X-Porta-Quota-Bytes`、`X-Porta-Quota-Used-Bytes` 与 `X-Porta-Rate-Limit-Kbps`。

## 回环运维接口（仅本机 `127.0.0.1:9090`）

| 路径 | 方法 | 说明 |
| --- | --- | --- |
| `/healthz` | `GET` | 进程存活探针。 |
| `/readyz` | `GET` | 完整就绪探针（验证转发组件、级联上游或联邦初始快照就绪；异常返回 `503`）。 |
| `/metrics` | `GET` | Prometheus 文本指标（仅在配置 `PORTA_METRICS_TOKEN` 后启用并要求 Bearer 鉴权，涵盖 `porta_active_tunnels`、`porta_traffic_bytes_total`、`porta_node_monthly_transfer_bytes`、`porta_tls_certificate_expiry_timestamp_seconds`、`porta_tls_chain_deprecated_ca`、`porta_federation_*` 等）。 |
| `/api/*` | `GET` / `POST` / `PUT` / `DELETE` | 面向本机自动化脚本的管理 API（使用 `Authorization: Bearer PORTA_ADMIN_TOKEN`）。 |

> 回环端口绝不应暴露在公网网卡上。

## `porta://profile` 单配置 URI 规范

门户下载页生成的单配置链接（及二维码载荷）使用统一 URI 格式，可在 Windows、Linux（桌面与 CLI `--profile-file`）、Android、iOS 与 macOS 全平台互认：

```text
porta://profile?v=1&server=https%3A%2F%2Fporta.example.com%3A8443&token=example-not-a-secret&name=Phone
```

必需与可选参数约定（UTF-8 表单百分号编码，常规上限 4096 字节，携带 `inline:` 清单种子时上限 12288 字节）：

- **必需参数：** `v=1` 与 `token`；当同时提供 `manifest` 与 `manifest_key`（去中心化纯清单模式）时可省略 `server`。
- **可选单配置与抗审查参数：** `name`（展示名）、`backup`（可重复，备用网关 Origin）、`relay`（可重复，`IP:PORT` 或 `ORIGIN=IP:PORT` 传输中继映射）、`manifest`（可重复，`https://`、`dns:<domain>`、`inline:<base64url>`）、`manifest_key`（逗号分隔 Base64URL ECDSA P-256 SPKI 公钥）、`manifest_secret`（可选 AES-256-GCM 密钥）、`doh`（可重复，`auto` 或数值 IP DoH URL）、`transport`（`auto` / `prefer-h2` / `h3` / `h2` / `ws`）、`sni`（伪装 TLS SNI）、`thumbprint`（64 位十六进制叶证书 SHA-256 指纹）、`ws_path`（自定义 WebSocket 路径，默认 `/v1/ws`）、`evasion` / `tls_fragment` / `tls_sni_mode` / `tls_padding` / `quic_evasion` / `tls_ech` / `ech_config`（可选 DPI 规避与 ECH 配置）、`allow_lan`（`1`/`true`，全隧道保留局域网直连）、`bypass_china`（`1`/`true`，中国大陆直连分流）、`exclude`（可重复，全隧道排除直连 IPv4/IPv6 CIDR）、`exclude_domain` / `exclude_domains`（可重复或逗号分隔，最多 64 个，建连前并发解析为 `/32`/`/128` 主机绕过路由；注意共享 CDN IP 的站点也会一并直连）。
- **安全校验与导入交互：** 拒绝未知参数、非 `v=1` 版本、非 HTTPS 地址及畸形编码；全平台支持 `porta://` 深度链接、粘贴导入与 Android/iOS 原生扫码，但一律进入预填确认表单（包含绕过/中继/规避规则时自动展开高级选项），绝不静默保存。保存后 `token` 与 `manifest_secret` 存入平台加密存储（Windows DPAPI、Android Keystore、Apple Keychain、Linux 仅 root 文件）。

## 账户限额、设备注册、策略与管理员接口摘要

完整字段样例参见 [English Endpoint Reference](../endpoints.md#account-limits)：

- **账户限额与配额重置：** `PUT /api/clients/{id}/limits` 设置 `expires_at`（RFC 3339）、`monthly_quota_bytes` 与 `rate_limit_kbps`（传 `null` 清除）；`POST /api/clients/{id}/usage/reset` 立即开启新计费周期；超额或到期隧道请求在验证令牌后返回 `403` 与 `X-Porta-Reason: quota-exceeded` / `account-expired`。
- **设备注册与审批：** `PUT /api/clients/{id}/enrollment` 设置 `open` / `approval` / `closed`；`POST /api/clients/{id}/devices/{device_id}/approve` 批准待审设备；`DELETE /api/clients/{id}/devices/{device_id}` 管理员吊销设备；`PUT /api/clients/{id}/hardware` 与 `PUT /api/clients/{id}/standard-clients` 控制硬件证明与标准 RFC 9484 客户端开关。
- **访问策略、子网与网关状态：** `PUT /api/clients/{id}/access` 配置分组、允许/拒绝网段与指定出口；`PUT /api/clients/{id}/devices/{device_id}/subnets` 配置子网路由；`GET /api/gateway` 返回当前版本、级联上游状态、路由/IPv6 池、月度节点传输量与联邦同步状态。
- **管理员、2FA 与审计：** `GET/POST/DELETE /api/admins` 管理 `owner` / `operator` / `viewer` 角色（需所有者权限）；`/api/admin/totp/*` 管理 TOTP 2FA；`GET /api/audit` 导出结构化审计日志。
