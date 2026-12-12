# 威胁模型与安全边界

[English](../threat-model.md) | **简体中文** · [文档总览](README.md)

本文档清晰界定 Porta 在密码学、操作系统网络栈与运维体系上所提供的安全保证、需要管理员与终端用户共同承担的职责，以及网络观察者仍然可见的元数据边界。

## 受保护的安全属性

1. **传输机密性与完整性：**
   - 客户端与网关之间的全部隧道流量与控制面请求均强制运行在 TLS 1.3（HTTP/3 QUIC、HTTP/2、WebSocket）之上；客户端默认严格校验系统信任链与域名，启用 `--thumbprint` 时按完整 DER 叶证书 SHA-256 指纹锁定网关（未同时指定 `--ca` 时以证书指纹锁定替代系统 CA 链校验，适用于自签或裸 IP 网关；若同时指定 `--ca` 则双重校验）。
   - 节点清单经离线 ECDSA P-256 私钥签名并支持可选 AES-256-GCM 密文加密；清单私钥绝不部署在在线网关上，即便单台边缘 VPS 被完全攻陷，攻击者也无法伪造全局清单劫持其他节点用户。
2. **默认防泄漏（Fail-Closed）：**
   - 全隧道模式下，Linux（`nftables` 原子规则表）、Windows（独立 WFP 子层）、Android（`VpnService` 路由锁定）与 Apple（`includeAllNetworks` + IPv4-only 时的 IPv6 黑洞盾牌）均阻止物理网卡明文外泄与明文 DNS 泄漏。
   - 桌面端在异常断电或进程崩溃后保留持久化恢复状态文件，下一次启动时显式提示用户重连或执行原子恢复，避免静默明文裸奔。
3. **每设备非对称身份与硬件根信任：**
   - 客户端在本地生成独立 ECDSA P-256 身份密钥，私钥绝不离开本机（Windows TPM 2.0 / DPAPI、Android StrongBox/TEE Keystore、Apple Secure Enclave/Keychain、Linux TPM 2.0 或 `0600` 文件）。
   - 开启**硬件证明要求**后，网关通过密码学挑战验证 Windows TPM EK/AK 或 Android Google 根证书链，有效防止凭据被复制到非授权主机批量盗用。
4. **最小权限边缘副本（无密钥联邦）：**
   - 多区域边缘网关仅同步经散列的鉴权校验信息与设备公钥，**不持有**主控制台管理员密钥、OIDC Client Secret 或离线清单签名私钥，将单区域 VPS 入侵的影响面严格限制在单节点范围。
5. **主动探测与防重放：**
   - 支持将未认证请求透明反代至真实伪装站点（`--camouflage-upstream`），抵抗主动扫描与探测指纹识别；签名时间戳与随机 Nonce 防止请求重放攻击。

## 运维方与用户职责

Porta 无法替代基础主机与账户卫生，以下环节需由运维与用户共同维护：

- **保护高敏感密钥：** 妥善离线保管清单签名私钥、`PORTA_ADMIN_TOKEN`、OIDC 密钥与备份归档；为所有管理员开启 2FA 并按最小权限分配 RBAC 角色。
- **主机隔离与更新：** 保持 Linux 主机内核与安全补丁及时更新，严禁将回环运维接口 `127.0.0.1:9090` 暴露到公网。
- **终端可信度：** 如果终端设备本身已被恶意软件获取 root/SYSTEM 权限，恶意进程可在流量进入虚拟网卡之前截获明文，任何 VPN 协议都无法防御已被完全控制的本机操作系统。
- **正确传递令牌：** 命令行使用 `--token-file` 或 `sudo --preserve-env=PORTA_TOKEN`，避免将令牌写入命令行参数或共享 Shell 历史记录。

## 网络观察者的可观测属性

在本地 ISP、企业防火墙或国家级审查边界上，被动或主动网络观察者仍然可以观测到：

- **通信端点与时序：** 客户端出口 IP、所连接网关或中继/CDN 的 IP 与端口、连接建立/断开时间以及报文到达时间与包长统计。
- **TLS 握手明文元信息与可选 DPI 规避权衡：** 若未使用 CDN、ECH 或自选 SNI，TLS ClientHello 中的 SNI 与证书链主体可见（可通过 `--camouflage-upstream`、自定义 `--tls-sni` + `--thumbprint`、RFC 9849 `--tls-ech auto|require`、CDN WebSocket 救援及可选 `--evasion auto|aggressive` 降低特征暴露或绕过 SNI DPI）。需注意默认 `off` 可完整保留与 Chrome/Edge/Firefox 一致的 JA4 与 QUIC 握手特征，而启用非默认分片、填充、省略 SNI 或 QUIC 诱饵 `CRYPTO` 帧会在有状态流量分类器眼中偏离标准浏览器帧形态；因此推荐优先使用 `auto` 仅对被阻断节点按需升级，并在启用 `--tls-sni-mode omit` 与服务端 `--allow-any-sni` 时始终配合客户端证书指纹锁定（`thumbprint=`）；若希望严格防御 ECH 降级剥离，请使用 `--tls-ech require` 而非允许回退的 `auto`。
- **DNS 与分流直连流量：** 若启用 `--bypass-china`、企业分流或 `--allow-lan`，绕过隧道直连本地网卡的流量按正常明文/HTTPS 访问目标站，不经 Porta 加密封装（但所有 DNS 查询仍优先走隧道或 DoH 保护）。

## 明确的非目标与运行边界

- **非匿名洋葱路由网络：** Porta 是点对点/集群 VPN 与加密隧道，不是 Tor 匿名网络；网关运维方在技术上可以看到所属设备通过该网关访问的目标主机与流量统计（若需解耦入口 IP 与出口 IP，可结合多跳级联中继使用）。
- **不拦截端点恶意内容：** 网关提供网络层路由、ACL、配额与限速控制，不执行 TLS 中间人解密（MITM）或应用层防病毒扫描。
- **Apple 平台远程硬件证明边界：** 受 Apple 操作系统接口限制，iOS 与 macOS 虽在本地使用安全隔区/钥匙串保护密钥，但目前无法向第三方服务端提交平台远程密钥证明；启用强制硬件证明的账户仅适用于 Windows 与 Android/Linux TPM 设备。
