# 接口参考

[English](../endpoints.md) | **简体中文** · [文档总览](README.md)

本文档列举 Porta 网关公开 TLS 端口与本地回环运维端口上的核心 HTTP/MASQUE 接口、`porta://profile` 配置 URI 规范、联邦拉取协议及硬件证明流程。

## 公开浏览器与门户路由

监听在公网 TLS 端口（默认 `443` 或 `--port`）：

| 路径 | 方法 | 说明 |
| --- | --- | --- |
| `/` | `GET` | 门户首页（启用 `--camouflage-upstream` 时对未认证请求透明反代伪装站点）。 |
| `/access` | `GET` / `POST` | 用户输入访问令牌或点击 OIDC 组织账号登录换取受保护会话 Cookie。 |
| `/invite/<token>` | `GET` | 一次性/账户邀请落地页，自动写入受保护会话并跳转个人下载页。 |
| `/downloads` | `GET` | 个人下载与配置页，展示配额状态、`porta://profile` 一键复制、二维码及各平台客户端安装包。 |
| `/downloads/<artifact>` | `GET` | 受认证保护的本地镜像安装包与 `SHA256SUMS` 下载。 |
| `/oidc/start` · `/oidc/callback` | `GET` | OIDC 单点登录授权跳转与回调换取 Porta 账户会话。 |
| `/admin/` | `GET` | **Porta Control** 管理员控制台单页应用（需管理员令牌/会话及可选 2FA）。 |
| `/admin/api/...` | `GET` / `POST` / `PATCH` / `DELETE` | 控制台后端 JSON API（账户、设备、审批、会话强踢、配额、ACL、RBAC 管理员、2FA、联邦密钥与审计日志）。 |

## 隧道、代理与发现接口

均在同一公网 TLS 端口提供：

| 接口 | 协议 / 方法 | 说明 |
| --- | --- | --- |
| `/.well-known/masque/ip/*/*/` | HTTP/3 扩展 `CONNECT`（`:protocol = connect-ip`） | 主传输：RFC 9484 MASQUE `CONNECT-IP` 三层双栈隧道（QUIC 数据报 + Capsule 协商）。 |
| `/v1/tunnel` | HTTP/2 扩展 `CONNECT` | 4 通道并行 TCP HTTP/2 隧道（UDP 受阻时自动切换）。 |
| `/v1/ws`（或自定义 `--ws-path`） | HTTP/1.1 `GET` + `Upgrade: websocket` | 兼容 CDN / 反向代理的 RFC 6455 WebSocket 救援隧道。 |
| HTTP `CONNECT host:443` | HTTP/1.1 / HTTP/2 `CONNECT` | 认证 HTTPS 正向代理（Basic 认证密码字段为客户端令牌，计入 `forward-proxy` 设备，仅限公网 443）。 |
| `/v1/manifest` | `GET` | 返回当前已签名（及可选加密）的多区域节点清单与本节点实时容量权重（支持条件缓存与隧道内 Gossip 刷新）。 |
| `/v1/account/status` | `GET` | 认证后返回当前账户到期时间、本月流量已用/上限、限速与最低版本状态。 |
| `/v1/devices/register` | `POST` | 客户端提交 ECDSA P-256 公钥（派生不可变 `d-...` ID）与设备名完成首次注册。 |
| `/v1/devices/attest/challenge` · `/verify` | `POST` | Windows TPM 2.0（`MakeCredential` / `ActivateCredential`）与 Android Key Attestation 硬件根信任证明握手。 |
| `/v1/p2p/signal` | `POST` | 分流 HTTP/3 授权客户端间的点对点 QUIC 候选地址交换信令。 |
| `/v1/federation/snapshot` | `GET` | 供无密钥边缘副本持独立联邦令牌拉取账户散列、设备公钥、配额与吊销表增量快照。 |

## 回环运维接口（仅本机 `127.0.0.1:9090`）

| 路径 | 方法 | 说明 |
| --- | --- | --- |
| `/healthz` | `GET` | 进程存活探针（返回 `200 ok`）。 |
| `/readyz` | `GET` | 完整就绪探针（验证 TLS 证书、TUN 设备、SQLite 状态库或联邦缓存就绪后返回 `200 ready`）。 |
| `/metrics` | `GET` | Prometheus 文本格式指标（会话分布、流量统计、预算消耗、证书到期、联邦同步延迟等）。 |

> 回环端口绝不应暴露在公网网卡上。

## `porta://profile` 单配置 URI 规范

门户与控制台生成的单配置链接（及二维码载荷）使用统一 URI 格式，可在 Windows、Linux（桌面与 CLI `--profile-file`）、Android、iOS 与 macOS 全平台互认：

```text
porta://profile?name=<展示名>&server=<网关URL>&token=<访问令牌>&manifest=<清单URL>&manifest_key=<Base64URL公钥>&manifest_secret=<可选AES密钥>&doh=<DoH地址>&sni=<伪装SNI>&thumbprint=<SPKI指纹>&ws_path=<自定义WS路径>&bypass_china=1&exclude_routes=<CIDR列表>&relays=<中继映射>&browser=<指纹模式>
```

关键字段约定：

- **去中心化纯清单模式：** 当提供 `manifest` 与 `manifest_key` 时，`server` 参数可完全省略，客户端完全通过签名清单（支持 `https://`、`dns:`、`inline:` 多种来源，可重复传参）动态发现并择优连接全球节点。
- **敏感字段隔离：** 所有桌面与移动客户端在解析导入后，会将 `token` 与 `manifest_secret` 存入平台加密存储（Windows DPAPI、Android Keystore、Apple Keychain、Linux 仅 root 文件），绝不写入明文日志。
- **兼容性：** 未知扩展查询参数在编辑保存时由各端安全保留，确保向前兼容。
