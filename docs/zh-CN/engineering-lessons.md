# 跨平台桥接、生产运维与 CI/CD 踩坑录

[English](../engineering-lessons.md) | **简体中文** · [文档总览](README.md)

本手册浓缩了 Porta 在五大客户端平台与四区域全球生产集群演进过程中踩过的真实内核、系统、跨端桥接、移动端交互与 GitHub Actions 流水线深坑及永久化工程解法。

---

## 1. Linux 内核、防火墙与二进制兼容性深坑

### Ubuntu 22.04 `nftables v1.0.2` 内联限速回退
- **现象**：在 Ubuntu 24.04（`nftables >= 1.0.9`）上运行正常的动态集合限速语法，部署到 Ubuntu 22.04（`nftables v1.0.2`）生产节点时整表加载失败。
- **解法与守卫**：自动检测 `nftables` 版本并回退到内联 `meter` 规则（`deploy/porta-net-up.sh`），同时用 `test_legacy_nftables_uses_inline_meters_for_input_guard` 永久锁入自动化测试。
- **原则**：防火墙规则替换必须在**单次原子事务**内完成，语法或网卡探查失败时绝不破坏原有运行表。

### Linux `GLIBC` 版本基线守卫
- **现象**：在最新 `ubuntu-24.04`（GLIBC 2.39）构建的发布二进制无法在 Ubuntu 22.04（GLIBC 2.35）网关上启动。
- **解法与守卫**：统一在兼容基线（`ubuntu-22.04`）构建 Linux 发行件，并在 CI 中检查二进制最高 `GLIBC_*` 符号版本（`test_rust_release_uses_compatible_glibc_baseline_and_guard`）。

### 双栈 IPv6 生产边界
- **1280 字节最小 MTU 是硬红线**：IPv6 租约强制遵守 RFC 8200 的 1280 字节下限；介于 QUIC Datagram 载荷上限与 1280 字节之间的 IPv6 包自动走可靠 MASQUE Capsule，绝不静默丢包。
- **IPv6 直连绕过时必须放行作用域 NDP**：在 IPv4 网关 + IPv6 绕过场景下，放行受限邻居发现协议（NDP）保障物理局域网连通，同时堵死 IPv6 DNS 泄漏。
- **带点号网卡名的 `sysctl` 键**：如 VLAN 网卡 `eth0.100` 必须保留斜杠转义格式（`net/ipv6/conf/eth0.100/...`），避免把点号误转为路径分隔符。

---

## 2. 各平台客户端桥接真实踩坑表

| 平台 | 真实遇到的隐蔽问题 | 永久化架构方案 |
| --- | --- | --- |
| **Windows（Wintun + Winsock）** | 本地代理写完 HTTP 错误响应立即关闭套接字，在 Winsock 上会导致浏览器读到截断响应；满载下关闭 Wintun 读取线程出现死锁。 | 显式 `flush` → 半关闭 `shutdown(Write)` → 排空后再释放套接字（`local_proxy.rs`）；Wintun 退出绑定非阻塞关闭令牌。 |
| **Android（Keystore + JNI + Gradle）** | 频繁读取 `VpnProfileStore` 触发 TEE 卡顿；仅靠布尔标记缓存存在 TOCTOU 竞态；`rustls-platform-verifier > 0.7.0` 不再内置 Android AAR。 | 用密文字节本身做 RAM 缓存键；`rust/Cargo.toml` 锁定 `rustls-platform-verifier = "=0.7.0"`；自动化守护 JNI 入口不被 R8 混淆。 |
| **iOS / macOS（`PortaKit` + `NetworkExtension`）** | iOS Jetsam 约在 50 MB 内存处强杀隧道扩展；macOS 上同时引入 `Network` 与 `NetworkExtension` 导致 `NWEndpoint` 命名冲突；桌面 `AlertDialog` 内 `Center(heightFactor: null)` 会把加载弹窗拉满全屏高度。 | 启用移动端精简内存配置（3 H2 通道、有界队列、单次分配批量 FFI）；显式限定 `Network.NWEndpoint`；`Center` 传入 `heightFactor: widget.asPage ? null : 1.0`。 |
| **Linux 桌面（`porta-client --daemon`）** | 切换首选节点时，异步断开未完成就触发 `saveProfile` 导致竞争失败。 | 新增 `_waitUntilTunnelStopped()`（事件流监听 + 轮询兜底）确保隧道完全停稳后再保存并重连。 |

---

## 3. 移动端交互设计边界：底部抽屉 vs 全屏推入页

在真机高频使用中沉淀出的清晰 UX 分界线：

- **单手高频快捷切换与快速表单 → 保留可拖拽底部抽屉（`showModalBottomSheet`）**：
  - 首页**「切换节点」**（半屏单手即点即切）
  - **「新建 / 编辑配置」**（带顶部拖拽把手与键盘避让）
- **多区块配置、列表排查与详情页 → 使用原生全屏推入页（`CupertinoPageRoute` / `MaterialPageRoute`）**：
  - **账户与设备**、**安全与备份**、**网络诊断**、**分享配置**、**出口节点测速**、**分应用代理选择器**与**连接日志**。
- **高危不可逆操作 → 原生短确认框（`CupertinoAlertDialog` / `AlertDialog`）**：
  - 删除配置、移除已注册设备。
- **消除状态/操作重复**：当主卡片已有可一键切换的快捷按钮（如**「大陆直连 ↔ 全局代理」**）时，删掉上方重复的只读文字标签，避免同屏双提示。

---

## 4. 生产级 CI/CD 与发布流水线经验

Porta 将原先分散的 5 套工作流收敛为 **4 套高内聚工作流**（`ci.yml`、`release.yml`、`deploy.yml`、`live.yml`）：

1. **`dev → PR → 受保护 main → 自动 5 平台 18 产物签名 Release`**：
   - 日常提交全部进入 `dev`；`main` 开启 `PR required` + `strict: true` + `enforce_admins: true`（禁止直推）。
   - 合入 `main` 后自动跑全量 9 路 CI，全绿后自动触发 `release.yml` 一次性产出并离线签名（`SHA256SUMS.sig`）Linux、Windows x64/ARM64、Android 三 ABI APK、macOS DMG、iOS IPA 与 `porta-deploy.tar.gz` 共 **18 项资产**。
2. **警惕 GitHub 的 `GITHUB_TOKEN` 防递归陷阱**：
   - 由 `Sync dev -> main Release PR` 使用 `GITHUB_TOKEN` 自动创建的 PR，GitHub 按防递归策略**不会**触发 `pull_request` 工作流（会导致 `PR required` 始终缺失、PR 无法合入）。
   - *避坑做法*：推送 `dev` 后立即由用户身份 `gh pr create`（抢在自动化任务前），或由用户关闭并重新打开机器人 PR 以触发 `pull_request` 流水线。
3. **把 CI 工作流当生产代码一样做自动化测试**：
   - 全部第三方 Action 锁定 40 位 Commit SHA（`test_workflows_pin_actions_and_gradle_distribution`）。
   - `test_all_workflows_have_valid_yaml_and_bash_syntax` 在本地解析全部 `.github/workflows/*.yml` 并用 `bash -n` 校验每一段内联 `run:` 脚本，彻底在推送前拦截 YAML heredoc 缩进等低级事故。
4. **零意外滚动升级闭环（`deploy.sh` + `porta-doctor.sh`）**：
   - `deploy.sh --release vX.Y.Z` 升级前自动备份 `/etc/porta` 与 `/var/lib/porta`、用内置证书验签 `SHA256SUMS.sig`、原地平滑重启，健康检查不通过则自动回滚。
   - 每次发版后在全部 4 台网关（`porta-dev`、`porta-sg` 主控、`porta-jp`、`porta-hk`）执行 `sudo porta-doctor.sh`，逐项核验 `/healthz`、`/readyz`、运行版本、证书余期、联邦延迟、审计哈希链、磁盘空间与最新备份。
