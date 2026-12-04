# 运维手册

[English](../operations.md) | **简体中文** · [文档总览](README.md)

本手册汇总 Porta 网关日常巡检、Prometheus 监控与告警响应、自动备份与灾难恢复、零停机升级以及故障回滚的标准操作流程（SOP）。

## 主机目录与文件清单

通过 `scripts/deploy.sh` 部署的标准 Linux 网关使用以下路径：

| 路径 | 用途与权限 |
| --- | --- |
| `/usr/local/bin/porta-server` | 网关可执行二进制文件 |
| `/etc/porta/porta.env` | 服务环境变量（`0600`，含初始管理员/客户端令牌、证书路径、`PORTA_SERVER_ARGS`） |
| `/etc/systemd/system/porta.service` | 带最小权限沙箱加固的 systemd 服务单元 |
| `/var/lib/porta/state.db`（及 `-wal` / `-shm`） | SQLite 主状态库（账户、设备、配额、审计、管理员与 2FA） |
| `/var/lib/porta/acme/` | 内置 Let's Encrypt 账户密钥与自动续期证书缓存 |
| `/var/lib/porta/downloads/` | 供浏览器门户直接分发的客户端安装包镜像与 `SHA256SUMS` |
| `/var/backups/porta/` | 每日定时与升级前自动创建的完整加密/归档快照（`porta-*.tar.gz`） |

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

> 切勿将 `127.0.0.1:9090` 暴露到公网网卡；如需由外部 Prometheus 抓取，请通过内网管理 VPN、SSH 隧道或带 mTLS 的本机反向代理转发 `/metrics`。

## Prometheus 指标与告警处置

网关在 `http://127.0.0.1:9090/metrics` 暴露标准 Prometheus 文本指标，开箱即用的告警规则位于仓库 [`deploy/prometheus/porta-alerts.yml`](../../deploy/prometheus/porta-alerts.yml)。核心观测维度包括：

- **活跃会话与容量：** `porta_active_sessions`（按 `h3` / `h2` / `ws` / `proxy` 维度）、`porta_sessions_rejected_total`（超载、配额耗尽、鉴权失败）。
- **流量与成本：** `porta_bytes_rx_total`、`porta_bytes_tx_total`、`porta_monthly_egress_bytes`、`porta_monthly_egress_budget_bytes`。
- **延迟与错误：** 隧道握手失败率、上游 DNS 解析错误率、证书到期时间（`porta_tls_certificate_expiry_timestamp_seconds`）与弃用 CA 链检测（`porta_tls_chain_deprecated_ca`）。
- **联邦同步：** 边缘副本距上次成功同步主节点的时长（`porta_federation_last_sync_age_seconds`）。

**高频告警排查：**

| 告警场景 | 首选排查与处理 |
| --- | --- |
| **证书剩余有效期 < 14 天** | 检查 TCP 80 是否可达及 `journalctl -u porta` 中的 ACME 续期日志；若使用外部证书，更新文件后向进程发送 `SIGHUP` 热加载。 |
| **证书链包含弃用 P-256 CA（`PortaCertificateChainDeprecatedCa`）** | 外部 `--cert` 链中包含 Chrome 将于 2027-03-15 起不再信任的 ECDSA P-256 中间/根 CA；更换为 P-384 或 RSA 签发链（内置 Let's Encrypt ACME 默认已使用 P-384 CA，不受影响）。 |
| **节点出口预算接近 100%** | 确认 `/v1/manifest` 权重已自动降为 `0` 排空新流量；核实异常高流量账户并在控制台调低限速或配额。 |
| **联邦同步陈旧（边缘副本）** | 验证边缘节点到主网关网络连通性及 `/etc/porta/federation.token` 未被吊销；缓存期内既有设备不受影响。 |
| **UDP/H3 比例骤降** | 检查云安全组 UDP 443 规则或上游运营商 UDP 限速；客户端会自动无感回退至多通道 HTTP/2 或 WebSocket。 |

## 备份与恢复

### 自动与手动备份

`deploy.sh` 默认安装 `porta-backup.timer`（每日执行）并在每次原地升级前自动创建一致性快照（使用 SQLite 在线备份 API，无需停服）：

```sh
# 手动触发一次立即备份
sudo /usr/local/sbin/porta-backup.sh
ls -lh /var/backups/porta/
```

建议配合定时任务将 `/var/backups/porta/` 同步至加密异地对象存储（如 S3/R2），并妥善备份离线清单签名密钥（单独保管，切勿留在网关服务器上）。

### 从快照恢复

```sh
sudo systemctl stop porta
sudo tar -xzf /var/backups/porta/porta-YYYYMMDDTHHMMSSZ.tar.gz -C /
sudo systemctl start porta
curl -sf http://127.0.0.1:9090/readyz
```

恢复后请检查 `/etc/porta/porta.env` 权限为 `0600`、数据目录属主为 `porta:porta`，并核对概览页面账户与设备数量。

## 零停机升级与回滚

### 标准原地升级

在网关目录中（或下载最新 `porta-deploy.tar.gz` 解压后）运行：

```sh
# 升级至最新正式发布版
sudo --preserve-env=GH_TOKEN ./scripts/deploy.sh

# 或升级至指定版本（例如 v0.1.49）
sudo --preserve-env=GH_TOKEN ./scripts/deploy.sh --release v0.1.49
```

升级流程会自动：

1. 将当前配置、SQLite 状态库与二进制完整备份至 `/var/backups/porta/`；
2. 下载并校验新版本发布包签名与客户端门户镜像；
3. 替换二进制并重载服务，等待 `/readyz` 返回 `ready` 后确认升级成功。

如果仅更新了 TLS 证书文件（外部 certbot/CA 签发），无需重启服务，执行 `sudo systemctl reload porta`（向主进程发送 `SIGHUP`）即可零中断热加载新证书。

### 版本回滚

若新版本出现非预期行为，可用目标版本号直接重新运行 `deploy.sh --release vX.Y.Z` 降级二进制；若涉及数据库结构回退，则按“从快照恢复”步骤还原升级前自动生成的 `/var/backups/porta/porta-*.tar.gz` 备份包再启动对应版本二进制。

## 日常巡检清单

- **每周：** 巡检 Porta Control **Overview** 与 **Audit** 日志，核对异常鉴权失败峰值与出口流量趋势。
- **每月：** 抽检一次异地备份可恢复性；核对过期临时访客账户与闲置已淘汰设备；关注最新 Release 更新安全补丁与客户端最低版本基线。
