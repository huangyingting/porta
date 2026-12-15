# 开发、测试与发布指南

[English](../development.md) | **简体中文** · [文档总览](README.md)

本指南面向 Porta 贡献者与维护者，说明开发环境工具链、本地验证矩阵、Android 发布签名、浏览器指纹抓取、模糊测试、版本号同步规范以及统一 CI/CD 发布流水线。

## 工具链矩阵

| 组件 | 目录 | 所需工具链 |
| --- | --- | --- |
| 网关与全部 Rust 隧道引擎 | `rust/` | Rust 稳定版（见 `rust-toolchain.toml`）、`cargo`、`pkg-config`；交叉编译按目标安装 `rustup target` / Android NDK / `mingw-w64` |
| 统一 Flutter 客户端（五端） | `app/` | Flutter 3.x 稳定版 + Dart SDK；Linux 桌面需 GTK 3 开发包；Android 需 Android SDK + JDK 17 |
| Apple `PortaKit` 与隧道扩展 | `apple/` | macOS + Xcode 16+ + `xcodegen` + Rust Apple 目标（`aarch64-apple-ios`、`aarch64-apple-darwin`、`x86_64-apple-darwin`） |
| 自动化测试与发布脚本 | `scripts/` | Python 3.10+、Bash、`openssl`、`gh` |

## 本地快速验证矩阵

| 验证范围 | 命令 | 覆盖内容 |
| --- | --- | --- |
| Rust 工作区编译与测试 | `cd rust && cargo test --locked --workspace` | 网关、核心客户端、线缆协议、清单签名、联邦、DNS、策略与安全单元测试 |
| Rust 代码格式与静态检查 | `cd rust && cargo fmt --check && cargo clippy --locked --workspace --all-targets -- -D warnings` | 严格零告警 Lint 检查 |
| 统一 Flutter 客户端测试 | `make test-flutter`（含 `flutter analyze` + `flutter test`） | Dart 静态分析、模型/解析器、控制器、三大桥接与 UI 组件回归测试 |
| Linux 桌面打包构建 | `make build build-linux-desktop` | 构建 `porta-client` 守护进程 + Flutter Linux GTK 3 发行包 |
| 自动化与文档完整性测试 | `python3 -m unittest discover -s scripts -p 'test_*.py'` | 文档链接与中英文锚点校验、脚本契约、发布校验命令回归测试 |
| OpenGFW DPI 规避回归测试 | `make test-opengfw`（需 Docker；CI 必需 `opengfw` 任务） | 三容器 OpenGFW NFQUEUE 拓扑端到端验证基线阻断与 TLS/QUIC 各规避层级穿透 |
| 版本号全仓库一致性检查 | `./scripts/check-version.sh origin/main` | 校验所有 19 处版本声明一致且相对 `origin/main` 单调递增 |

> 在开发机上如果 Flutter 未加入默认 `PATH`，可在执行 `make test-flutter` 前设置 `export PATH="$HOME/flutter/bin:$PATH"`。

## 版本号规范与升级规则

Porta 在整个仓库内保持严格单一版本号（例如 `0.1.49`），涵盖根目录 `VERSION`、`app/pubspec.yaml`、Dart 客户端默认版本与测试断言、Android/iOS/macOS 宿主版本字段、全部 Rust crate `Cargo.toml` 与 `Cargo.lock`。

```mermaid
flowchart LR
    V1["0.1.48<br/>（上一正式发布版）"] -->|"合入改动并同步 19 处版本号"| V2["0.1.49<br/>（新版本 PR · check-version.sh 通过）"]
    V2 -->|"合并至 main 并触发 Release"| T2["GitHub Release v0.1.49<br/>（签名产物 + 全平台安装包）"]
```

每次准备发布新版本时：

1. 递增 `VERSION` 及所有受检版本文件，并运行 `cd rust && cargo check --locked --workspace` 确保锁文件同步；
2. 运行 `./scripts/check-version.sh origin/main` 确认全部 19 个位置完全一致且版本严格高于当前 `origin/main`。

## Android 发布签名策略

- Android 正式发布 APK（`arm64-v8a`、`armeabi-v7a`、`x86_64`）由 GitHub Release 工作流使用组织保管的发布 Keystore 自动签名，并在 `SHA256SUMS` 与 `SHA256SUMS.sig` 中一并签章。
- 本地调试构建使用默认 debug keystore；若需本地验证正式签名，可通过环境变量传入签名路径与口令，切勿将 `.jks` 或口令提交到 Git 仓库。

## 浏览器握手指纹抓取与模糊测试

- **浏览器指纹回归：** `rust/porta-client` 维护真实浏览器 TLS/QUIC/H2/H3 握手参数表；更新主流浏览器版本样本后需重新运行客户端指纹与协商集成测试，确保与服务端伪装行为完全兼容。
- **模糊测试（`rust/fuzz/`）：** 针对 `porta-wire` Capsule 解析器、清单解码器、HTTP/代理头部解析、DNS 报文解析器以及 `porta://` 配置文件 URI / 深度链接解析器（`profile_uris`）配置了 `cargo-fuzz` / `libFuzzer` 目标，每晚在 CI 定时执行。
- **前端与安全回归：** `make test-server-web` 在 Node VM 中执行 `/assets/web-prefs.js`、`/assets/admin.js` 与用户门户按需凭据流程的自动化行为测试；`make test-admin-identity` 端到端覆盖 OIDC、2FA、RBAC、`/api/analytics`、`/api/security`、`/api/audit/verify`、HSTS、`X-Request-Id` 伪装边界与 `scripts/porta-doctor.sh`。
- **统一 CI / CD、分层加速与滚动部署（4 个核心工作流）：**
  - `.github/workflows/ci.yml`：统一在 `dev` 与 `main` 的 push/PR 触发；在 `dev` 开发阶段按改动路径智能运行受影响层，并自动维护 `dev → main` 滚动 Release PR（`sync-dev-release-pr`）；发向受保护 `main` 的 PR 及 `main` push 强制执行全量 9 平台矩阵与 **PR required** / **CI required** 门禁（仅允许 `dev` 分支合入 `main`）；全量任务均设 `timeout-minutes`，含 Android NDK `porta-android` `clippy -D warnings` 与 Windows PowerShell 服务安装脚本语法门禁；
  - `.github/workflows/release.yml`：在 `main` CI 成功后自动并行构建 Linux、Windows（x64 & ARM64）、Android（分架构签名 APK）、Apple（`porta-macos-arm64.dmg` 与 `porta-ios-arm64-unsigned.ipa`）及含 `porta-doctor.sh` / Grafana 仪表盘的 `porta-deploy.tar.gz` 全部 18 项签名产物；发布完成后按需通过仓库变量 `APPLE_APP_STORE_UPLOAD=true` 自动推送 TestFlight/App Store Connect，以及通过 `FLEET_DEPLOY_ENABLED=true` 自动调用 `deploy.yml` 滚动部署；
  - `.github/workflows/deploy.yml`：同时支持 `workflow_call` 与手动 `workflow_dispatch` 滚动发布（`dev` → 主网关 → 边缘副本），强制校固定发布证书指纹、`SHA256SUMS.sig`、远端包 SHA-256 与固定 SSH `known_hosts`，逐台通过 `porta-doctor.sh` 验收后推进；
  - `.github/workflows/live.yml`：端到端覆盖 `h3`、`h2` 与 `ws` 三种传输协议。

## 统一 CI / CD 与发布流水线

仓库已将所有平台的检查与构建收敛为 4 个统一工作流（位于 `.github/workflows/`）：

```mermaid
flowchart TB
    Dev["dev 分支开发（含 Dependabot）"] -->|"自动维护滚动 PR"| PR["Release PR: dev -> main<br/>（PR required 全量 9 平台门禁）"]
    PR -->|"通过后合并至受保护 main"| Main["main 分支（永久保护）"]

    Main -->|"main CI 成功后经 workflow_run 自动触发"| Rel["统一 Release 工作流（release.yml）"]

    subgraph RelBuild["全平台签名构建矩阵（18 项产物）"]
        direction LR
        LinuxRel["Linux 服务端 / CLI / 桌面端<br/>（amd64 + arm64）"]
        WinRel["Windows x64 桌面/CLI + ARM64 CLI/FFI<br/>（amd64 & arm64 ZIP）"]
        AndroidRel["Android 分架构签名 APK<br/>（arm64 / armv7 / x86_64）"]
        AppleRel["macOS ARM64 DMG +<br/>iOS ARM64 未签名 IPA"]
        Sign["生成 SHA256SUMS + OpenSSL 签名<br/>打包 porta-deploy.tar.gz"]
    end

    Rel --> RelBuild --> GHRel["GitHub Release vX.Y.Z"]
    GHRel -.->|"APPLE_APP_STORE_UPLOAD=true"| ASC["App Store Connect / TestFlight"]
    GHRel -.->|"FLEET_DEPLOY_ENABLED=true 或手动"| Deploy["滚动集群部署（deploy.yml + porta-doctor.sh）"]
```

- **统一复用的复合安装 Action（`.github/actions/`）：** Rust 工具链、Flutter SDK 与 Android NDK 安装缓存已抽离为共享复合 Action，确保 PR CI 与 Release 构建环境完全一致。
- **发布产物校验链：** 每次发布都会使用仓库签名证书对全部 18 项产物（含 `porta-client-windows-arm64.zip`、`porta-macos-arm64.dmg` 与 `porta-ios-arm64-unsigned.ipa`）生成 `SHA256SUMS` 与 `SHA256SUMS.sig`，所有 `scripts/deploy.sh` 部署与文档中的下载脚本均强制验证证书 SHA-256 指纹与签名后才允许解压执行。
