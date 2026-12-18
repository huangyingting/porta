# 安全加固与 DPI 抗审查工程复盘

[English](../security-and-evasion-engineering.md) | **简体中文** · [文档总览](README.md)

本手册汇总 Porta 在多轮深度安全审计、CircumVolve 抗审查实践、OpenGFW 真机回归以及客户端免密下载链路中沉淀下来的核心安全不变量与反直觉避坑经验。

---

## 1. 分层自适应 DPI 对抗体系（经 OpenGFW 实时回归验证）

现代审查设备会同时检测 TCP/TLS 与 UDP/QUIC 握手特征，并配合主动探测识别代理网关。Porta 将抗审查能力拆分为 **四层可组合体系**，并由 CI 中的隔离 OpenGFW Docker 路由器端到端回归守护（`make test-opengfw`）：

```mermaid
flowchart LR
    T0["Tier 0：浏览器原生基线<br/>Chrome / Firefox / Edge 真实 TLS 与 QUIC 指纹"]
    T1["Tier 1：自动梯度升级<br/>ClientHello SNI 分片与包间节奏<br/>FQDN 尾随点 SNI -> Hex-Punycode SNI"]
    T2["Tier 2：QUIC Initial 与 ECH<br/>有界前置诱饵 CRYPTO 帧 + ACK(0) 容错<br/>基于 DoH HTTPS RR 或清单的 TLS ECH"]
    T3["Tier 3：Linux 内核 NFQUEUE TCP 规避<br/>纯 Rust Netlink NFQUEUE SNI 中段分片<br/>+ 坏校验和诱饵包注入"]

    T0 -->|DPI 阻断 / 超时| T1
    T1 -->|仍受干扰| T2
    T2 -->|激进模式 / Linux 守护进程| T3
```

### 实战中最关键的 5 条 DPI 经验

1. **默认保持真实浏览器指纹，仅在检测到 DPI 干扰时自动升级**：无差别开启奇特分片本身就会成为新的元指纹。Porta `auto` 模式以真实浏览器握手起步，仅在分类器识别到非证书类的握手阻断/重置时才逐级爬升（`evasion.rs`、`failover.rs`），**绝不在 TLS 证书校验失败时降级或误判**（防止把中间人攻击当成普通干扰）。
2. **ECH 与 SNI 改写互斥**：启用加密 ClientHello（ECH）时，外层 SNI 必须保持真实的公开伪装域名，`effective_tls_evasion()` 在 ECH 生效时会自动关闭尾随点与 Hex-Punycode 改写。
3. **Vendored `rustls` 尾随点 SNI 观测点**：上游 `rustls` 会在应用层读取 `server_name()` 前自动剥离尾随点；为让服务端 Prometheus 指标准确观测客户端尾随点规避触发次数（且不放宽证书主机名校验），我们在 vendored `rustls` 中保留了显式观测钩子。
4. **后量子 QUIC 多包 Initial 与 IPv6 MTU 红线**：后量子混合密钥交换（`X25519MLKEM768`）会使真实浏览器的 QUIC `Initial` 跨越两个 UDP 报文。OpenGFW 实测表明，诱饵帧与填充必须同时满足 RFC 9000 ≥ 1200 字节下限与 IPv6 ≤ 1280 字节 MTU 上限。
5. **纯 Rust Linux NFQUEUE 零 C 依赖**：手写 Netlink NFQUEUE 编解码（`tcp_evasion.rs`）彻底摆脱各 Linux 发行版 `libnetfilter_queue` 共享库差异；明确禁止把带负载的 `SYN` 拆成重复 `SYN`，且仅丢弃命中的伪造入站 `RST`，绝不误伤正常 `FIN` 或无关连接。

---

## 2. 主动探测隐蔽性与抗 DNS 污染

未携带合法凭证的探测请求访问 `https://<gateway>` 时，只能看到常规 HTTPS 服务形态：

- **无未认证协议特征泄露**：隧道接口（`CONNECT-IP`、H2 多通道、WebSocket 升级）对未认证探测统一伪装/拒绝，不暴露 VPN 指纹。
- **抗投毒 DoH + 最后可用缓存（LKG）**：
  - 优先对海外无污染 DoH 解析器进行错峰竞速（击败黑洞主解析器，且不惩罚被取消的正常同伴）。
  - 主动驱逐系统 DNS 返回的伪造单播/黑洞地址（`127.0.0.1`、私有/保留段），且绝不让过期缓存复活投毒记录。
  - 持久化 LKG 端点缓存与内联签名清单种子，在彻底断网/全 DNS 屏蔽冷启动时仍可自救，同时用单调递增序列号地板拦截回滚攻击。
- **严格外部链接与本地代理净化**：
  - `PortaBackend.parseSafeExternalHttpUri` 拒绝无 authority 的 URI（如 `http:calc.exe`）、`user:pass@` 内嵌凭证与 CRLF 注入。
  - `PortaController.formatProxyEnvCommand` 在生成终端代理命令前严格校验绑定地址（拦截 Shell/PowerShell 注入），`local_proxy.rs` 默认拦截宿主机回环 SSRF。

---

## 3. 免密更新下载（`POST /v1/portal-ticket`）的安全边界

客户端点击「下载更新」或「复制免密下载链接」时，必须做到**一键直达 `/portal/downloads` 免输令牌**，同时**绝不把长效 Bearer 令牌暴露在浏览器历史、服务端日志或用户误粘的剪贴板中**：

1. **短效且仅限下载的票据签发**：客户端携带 `Authorization: Bearer <client-token>` 与显式 `Content-Length: 0` 调用 `POST /v1/portal-ticket`（防止空请求体触发 `Transfer-Encoding: chunked` 被反代拒绝）。服务端使用独立 `portal-downloads-v1` 域分离封装仅含 `client_id`、`client_name`、`token_hash` 与过期时间的 `DownloadAccessClaim`（绝不内嵌明文令牌）并返回 `"scope": "downloads"`；兑换后仅生成 `DownloadsOnly` 下载会话（不渲染配置二维码，对 `/portal/api/setup`、`/portal/api/account` 与 `/portal/api/devices/*` 返回 `403`），桌面守护进程与客户端均严格校验 `"scope": "downloads"` 以守住本地凭据隔离不变量。
2. **仅通过 URL Fragment 传递（`/join#invite=<ticket>`）**：
   - 票据有效期 **15 分钟**（`PORTAL_TICKET_TTL_SECS = 900`），受 `AbuseGuard` 限流保护；Fragment（`#...`）在浏览器规范中永不随 HTTP 请求行或 `Referer` 发往服务器。
   - `UpdateChecker.requestPortalDownloadUrl()` 严格校验证书来源一致（同 `https`、同主机端口、固定路径 `/join`、无 Query 参数且仅含 `#invite=...`）。
3. **跨网关令牌严格隔离**：`_resolvePortalCredentials(profile)` 只会把配置 A 的令牌发往配置 A 自己的网关源站，绝不会发给当前恰好连接着的配置 B 网关。
4. **复制链接的安全降级**：当老版本网关尚不支持 `/v1/portal-ticket` 时，「下载更新」会打开 `/access` 并复制令牌便于粘贴；而**「复制免密下载链接」只复制 `/access` 登录页 URL**，绝不悄悄把用户的永久访问令牌塞进剪贴板导致误粘贴泄密。

---

## 4. 全栈 Fail-Closed（失效即封闭）安全不变量清单

| 安全边界 | Fail-Closed 不变量 | 若违背会引发什么风险 |
| --- | --- | --- |
| **应用锁启动时序（`PortaController`）** | `appLockedNotifier.value` 在构造函数初始化，并在 `await _appLock.load()` 完成后、`await backend.initialize()` **之前**立即同步。 | 若后台守护进程停止或重启导致 `initialize()` 抛异常，原逻辑会跳过同步，直接绕过锁屏界面展示主界面。 |
| **Linux / Windows 路由恢复日志** | 遇到空文件、损坏或非本服务拥有的恢复日志时，拒绝修改宿主机路由与防火墙规则。 | 篡改或截断的日志可能误删宿主机正常路由或卸掉防泄漏规则。 |
| **多区域无密钥联邦架构** | 区域边缘副本（`porta-jp`、`porta-hk`）仅镜像主控（`porta-sg`）的签名账户状态，**不存放管理员私钥和清单签名私钥**，设备注册/注销写操作全部代理回主控。 | 单台边缘 VPS 失陷无法伪造账户、篡改全网清单或接管控制面。 |
| **SHA-256 哈希链审计日志** | 所有管理与认证变更写入哈希链 JSONL 审计日志，由 `porta-doctor.sh` 校验完整性，写入失败指标暴露给 Prometheus。 | 审计日志被静默截断或篡改时可在第一时间被发现。 |
| **严格 CSP 管理与用户门户** | 零内联脚本（无 `unsafe-inline`）、`HttpOnly/SameSite` Cookie、登出清理 `bfcache`，前端二维码/链接经 15 类恶意向量回归测试（`profile_qr_ui.cjs`）。 | 拦截 XSS 以及 `javascript:` / `data:` 恶意二维码窃取会话。 |
| **硬件级设备身份证明** | TPM 2.0（Linux/Windows TBS）与 Android StrongBox/TEE 将设备证明与 `(token, method, path)` 密码学绑定。 | 即使访问令牌泄露，攻击者也无法在开启硬件校验的账号上注册未授权设备。 |
| **离线证书签名发布（`SHA256SUMS.sig`）** | `deploy.sh` 与 `updater.rs` 在替换任何文件前，先用内置固定证书指纹校验签名与校验和；失败时原运行服务毫发无损。 | 镜像被劫持或下载残缺时绝不破坏在线网关与客户端。 |
