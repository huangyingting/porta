# 运维手册

[English](../operations.md) | **简体中文** · [文档总览](README.md)

本手册汇总 Porta 网关日常巡检、Prometheus 监控与告警响应、自动备份与灾难恢复、零停机升级以及故障回滚的标准操作流程（SOP）。

## 主机目录与文件清单

通过 `scripts/deploy.sh` 部署的标准 Linux 网关使用以下路径：

| 路径 | 用途与权限 |
| --- | --- |
| `/usr/local/bin/porta-server` | 网关可执行二进制文件 |
| `/etc/porta/porta.env` | 服务环境变量（`0600`，含管理员、客户端、指标、联邦与清单密钥） |
| `/etc/porta/deploy.conf` · `/etc/porta/tls/` · `/etc/porta/manifest-signing.key` | 升级复用部署配置、静态证书与清单签名私钥 |
| `/etc/systemd/system/porta.service` | 带最小权限沙箱加固的 systemd 服务单元 |
| `/var/lib/porta/clients.json` · `leases.json` · `usage.json` · `admins.json` · `sso-users.json` · `audit.log*` | 原子写入的状态文件（账户、设备、租约、月度流量、管理员、SSO 与审计日志） |
| `/var/lib/porta/federation-usage.json` · `replica.id` · `upstream-identity.json` | 联邦副本用量汇总、副本 ID 与级联中继身份密钥 |
| `/var/lib/porta/acme/` | 内置 Let's Encrypt 账户密钥与自动续期证书缓存 |
| `/var/lib/porta/downloads/` · `/var/lib/porta/tpm-ca/` | 客户端安装包镜像（升级时自动拉取）与 TPM 厂商 CA 缓存 |
| `/var/backups/porta/` | `porta-backup` 每日定时与升级前自动创建的归档快照（默认保留最新 14 份） |

## 健康检查与基础运维命令

```sh
# 查看服务状态与近期日志
sudo systemctl status porta
sudo journalctl -u porta -n 100 --no-pager

# 回环就绪与存活探针（默认监听 127.0.0.1:9090）
curl -sf http://127.0.0.1:9090/healthz
curl -sf http://127.0.0.1:9090/readyz

# 查看网关当前版本
/usr/local/bin/porta-server --version
```

> 切勿将 `127.0.0.1:9090` 暴露到公网网卡；`/metrics` 仅在配置 `PORTA_METRICS_TOKEN` 后启用并要求 Bearer 令牌鉴权。

## Prometheus 指标与告警处置

配置 `PORTA_METRICS_TOKEN` 后，网关在 `http://127.0.0.1:9090/metrics` 暴露标准 Prometheus 文本指标，开箱即用的告警规则位于仓库 [`deploy/prometheus/porta-alerts.yml`](../../deploy/prometheus/porta-alerts.yml)。核心观测维度包括：

- **活跃会话与容量：** `porta_active_tunnels`、`porta_max_tunnels`、`porta_websocket_tunnels_active`、`porta_tunnel_capacity_rejections_total`、`porta_public_connection_rejections_total`、`porta_auth_failures_total`。
- **流量与成本：** `porta_traffic_bytes_total{direction}`、`porta_node_monthly_transfer_bytes`、`porta_node_monthly_limit_bytes`、`porta_node_egress_shaped_packets_total`。
- **延迟与错误：** 上游 DNS 失败率（`porta_dns_answers_total`）、队列丢包（`porta_router_dropped_packets_total`）、证书到期时间（`porta_tls_certificate_expiry_timestamp_seconds`）、弃用 CA 链检测（`porta_tls_chain_deprecated_ca`）与 TLS SNI 规避握手计数（`porta_tls_evasion_sni_total{kind}`）。
- **联邦同步：** 边缘副本上次同步时间戳（`porta_federation_last_sync_timestamp_seconds`）与主节点陈旧副本计数（`porta_federation_replicas_stale`）。

**高频告警排查：**

| 告警场景 | 首选排查与处理 |
| --- | --- |
| **证书剩余有效期 < 14 天（`PortaCertificateExpiresSoon`）** | 检查 TCP 80 是否可达及 `journalctl -u porta` 中的 ACME 续期日志；若使用 `--cert`，更新证书文件后网关会在 1 秒内自动热重载。 |
| **证书链包含弃用 P-256 CA（`PortaCertificateChainDeprecatedCa`）** | 外部 `--cert` 链中包含 Chrome 将于 2027-03-15 起不再信任的 ECDSA P-256 中间/根 CA；更换为 P-384 或 RSA 签发链（内置 Let's Encrypt ACME 默认已使用 P-384 CA，不受影响）。 |
| **节点月流量预算接近/耗尽（`PortaMonthlyBandwidthHigh` / `Exhausted`）** | 超过 80% 时 `/v1/manifest` 会自动调低权重并在 100% 排空新连接（返回 `503`）；核实高流量账户或上调 `--max-monthly-bytes`。 |
| **联邦同步陈旧（`PortaFederationStale` / `PortaFederationReplicaStale`）** | 检查 `GET /api/gateway` 错误详情、`PORTA_FEDERATION_TOKEN` 及 `--federation-backups` / `--federation-dials` 连通性；已预热副本缓存期内既有设备不受影响。 |
| **UDP/H3 比例骤降** | 检查云安全组 UDP 端口规则或上游运营商 UDP 限速；客户端会自动无感回退至多通道 HTTP/2 或 WebSocket。 |

## 备份与恢复

### 自动与手动备份

`deploy.sh` 默认安装 `porta-backup` 与每日执行的 `porta-backup.timer`（自动保留最新 14 份归档），并在每次原地升级前自动创建完整备份：

```sh
sudo porta-backup create             # 立即创建备份
sudo porta-backup list               # 按时间倒序列出备份
sudo porta-backup verify /var/backups/porta/porta-20261124T030000Z.tar.gz
```

建议先使用 `age` 等工具加密后再同步至异地对象存储（如 S3/R2），并单独离线保管清单签名私钥。

### 从快照恢复

```sh
sudo porta-backup restore /var/backups/porta/porta-20261124T030000Z.tar.gz
```

`porta-backup restore` 会自动校验归档摘要、停止服务、将旧状态保留至 `/var/lib/porta/restore-replaced-<time>`、还原配置与状态文件并启动服务等待 `/readyz` 就绪。

## 零停机升级与回滚

### 标准原地升级

在网关目录中（或下载最新 `porta-deploy.tar.gz` 解压后）运行：

```sh
# 升级至最新正式发布版
sudo --preserve-env=GH_TOKEN ./scripts/deploy.sh

# 或升级至指定版本（示例标签 v0.1.80）
sudo --preserve-env=GH_TOKEN ./scripts/deploy.sh --release v0.1.80
```

升级流程会自动：

1. 调用 `porta-backup` 将当前配置与状态完整备份至 `/var/backups/porta/`；
2. 下载并校验新版本发布包签名与全平台客户端门户镜像（含 `porta-client-windows-arm64.zip` 与驱动 `/v1/version` 更新提醒的 `CLIENT_VERSION`）；
3. 替换二进制并重启验证，等待 `/readyz` 返回就绪后确认升级成功。

> 在主从联邦集群中，请始终先升级主网关再依次升级边缘副本；账户/设备写操作（含用户自助移除设备）仅在主网关允许，边缘副本保持只读镜像。

如果仅更新外部 `--cert` / `--key` TLS 证书文件，无需重启服务，网关会自动检测文件变更并在约 1 秒内无感热重载。

### 版本回滚

若新版本出现非预期行为，可用目标版本号运行 `deploy.sh --release vX.Y.Z` 回退二进制；如需连同状态一并回滚，使用 `sudo porta-backup restore /var/backups/porta/porta-*.tar.gz` 即可。

## 日常巡检清单

- **每周：** 巡检 Porta Control **Overview** 与 **Audit** 日志，核对异常鉴权失败峰值与出口流量趋势。
- **每月：** 抽检一次异地备份可恢复性；核对过期临时访客账户与闲置已淘汰设备；关注最新 Release 更新安全补丁与客户端最低版本基线。
