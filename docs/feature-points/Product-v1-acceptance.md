# Product V1 验收与接口基线

对应 [R119–R121](../../FEATURES.md) 和 [Issue #62](https://github.com/medivhc/nexus-next/issues/62)。基线是 `main@3b7f469`，需求来自 [PR #64](https://github.com/medivhc/nexus-next/pull/64) 的 `13ed344`。实体设备不在本期验收范围，VPS 是可选补充。

## P0 接口盘点

| 用户要看的数据 | 现有控制入口 | 数据来源与权限 | 界面缺少的证据 |
| --- | --- | --- | --- |
| 本机与授权设备 | `status [设备] --json`、`ls --json` | 本机 daemon 的名册和连接状态，远程查询遵循已有身份与授权 | 设备离线、更新时间不可得时的表现 |
| 到设备的链路 | `path [设备] --json`、`status <设备> --json` | 当前传输连接的 direct/relay、采样 RTT 和字节数。浏览器 WebNode 的观测单独标注 | 采样来源以及未测字段 |
| 已发布的服务 | `ls <设备> --json`、WebNode 服务查询 | 已获授权的服务名、协议和描述，本机地址对外隐藏 | R119 经 Nexus 的探测耗时、失败种类与时效 |
| 规则预测 | `route explain`、`route paths`、`route audit` | 当前策略对指定目标的决策、自适应候选采样及审计，保留原有控制权限 | R120 某次真实连接执行时的规则版本和结果 |
| 已观察的流量 | `flow ls --json` | 本机已有脱敏和有界连接记录，远程权限独立于本机管理 | R120 单流标识、实际出口及可归因路径 |
| VPN 或远程门户 | Android VPN 前台服务、WebAuthn/WASM WebNode、本机 daemon IPC | Android 系统批准 VPN，浏览器使用受限设备身份，桌面经本机 IPC | R121 统一可操作界面和角色对应的用户流程 |

## 可复现运行

```sh
python3 tools/product_v1_acceptance.py --case sanity --case core \
    --report target/product-v1-baseline.json
python3 tools/product_v1_acceptance.py --case cli-network --case netns \
    --bin target/release/nexus --report target/product-v1-netns.json
```

Android 远程服务用独立的测试实例。先构建 `target/release/nexus`、`nexus-fabric-iroh` 的 `local_relay` 示例和 x86_64 APK，再执行下列命令。`--relay-host` 使用来宾能访问的宿主私网地址，例如 redroid 的 Docker 网桥网关。

```sh
python3 tools/android_management_e2e.py --serial "$TEST_DEVICE" \
    --relay-host "$TEST_RELAY_HOST" --sdk "$ANDROID_HOME"
```

| 用例 | 环境与准备 | 现有入口 |
| --- | --- | --- |
| `sanity`、`core`、`cli-network` | Rust 和 Python。在目标提交检出后运行 | 仓库检查、协议和核心单测、CLI 仿真及本机多进程 |
| `netns` | Linux、iproute2、veth/netem、root 或免密 sudo、同提交的 CLI 和 `local_relay` 示例二进制 | `adaptive_netem.py`、`multipath_check.py` |
| `redroid` | 专用容器、ADB、构建 APK 和 Android CLI。传 `--serial`、`--container` 及主机 CLI `--bin` | 加入、N1/N2、双路径、审批 |
| `aosp` | 专用 AOSP 模拟器和 APK，传 `--serial`、`--sdk` | 已有双 UID、TCP/UDP/DNS、分流与切网回归 |
| `browser` | 已构建 `web/dist`，已安装浏览器测试依赖，传 `--bin` 和 `--chrome` | 现有 Chromium 测试 |
| `platform` | Linux、Windows 或 macOS runner 和同提交 CLI，传 `--bin` | `platform_check.py` |
| 跨 runner、VPS | 使用现有 GitHub workflow 或经过授权的自建 VPS | [跨网络验收说明](../real-network-check.md) |

报告每跑完一个用例即更新，含检出提交、工作树是否干净、环境、完整命令、退出码和筛选后的断言日志。选中的用例缺少前置条件时记录 `NOT_RUN` 并返回非零。Android 用例会在指定测试设备上重新安装测试应用。编译与各环境的准备命令沿用 [Android 构建说明](../android.md)、[现有 CI](../../.github/workflows/ci.yml) 和 [Product V1 方案](Product-v1-diagnostics.md)。请在同一提交构建所有传给验收脚本的二进制和 APK。

## 用户流程验收

| 需求 | 从用户入口执行 | 需观察的结果 |
| --- | --- | --- |
| R119 | 从设备的已发布服务列表查看状态，按需检查 TCP/HTTP 服务 | 链路 RTT 与连接、HTTP 首字节、总耗时各有标签。端口停止后设备仍可在线，服务失败准确。无测量、未配置或超时有可辨别的状态。 |
| R120 | 从连接列表打开一条记录，再检查出口和命中规则 | 原始决策有时间、规则和策略版本。受控目标观察与出口记录一致。固定出口停止后 TCP 和 UDP 不改走未授权直连。 |
| R121 本机 | 在 Android 和桌面从设备打开路径、服务或流量详情 | 状态值与结构化控制接口一致。离线、未知和无权限有说明。关闭窗口或 Activity 后，daemon 和 VPN 保持各自生命周期。 |
| R121 浏览器 | 经 Passkey 授权后打开设备、查看来源、使用发布服务 | 显示 WebNode 观测来源和授权范围。保留终端、Workspace、HTTP/WS/SSE、VNC、审批和分享的入口及回归。 |

## 基线证据

- 本地在集成基线 `7723794` 通过结构、需求追溯、许可证和检查脚本自检。核心测试 `cargo test --locked -p nexus-net-core -p nexus-wire -p nexus-web-core` 通过 72 项，含协议兼容性断言。该运行早于 R119–R121 的实现。
- [Product V1 验收 workflow](../../.github/workflows/product-v1.yml) 提供 Linux netns 与专用 AOSP emulator 的执行环境，发布独立 JSON 证据。原浏览器和本机 CLI 测试仍由现有 CI 执行。
- [PR #64 的文档检查](https://github.com/medivhc/nexus-next/actions/runs/46432582460) 通过。该运行跳过了实现和平台测试。
- [已有跨 runner 网络检查](https://github.com/medivhc/nexus-next/actions/runs/46426337524) 在 `d30c4c6` 通过，作为已有能力的历史基线。
- `3b7f469` 的 InstaBox 历史运行证实 CLI 与 APK 构建、40 秒直连及命名空间清理。该主机内核没有 netem。redroid 完整回归在设备入网阶段失败。新功能的 P4 结论以实现后的对应报告为准。

## 集成交付证据

[PR #65](https://github.com/medivhc/nexus-next/pull/65) 集成 R119–R121。桌面使用 Tauri 2、React 和本机 IPC。Android 使用随 APK 打包的同一 React 页面，通过原生 WebView 与 JNI 接入已有 VpnService。现有 iroh 路径接口提供 RTT 和收发计数，页面分别显示读取时间及采样时间的未知状态。

| 环境 | 代码与实测结果 | 证据 |
| --- | --- | --- |
| 本机 Rust 仿真及真实套接字 | `2b6decb` 服务健康、流归因、Web 服务可见性通过。通过真实套接字验证 TCP 拒绝、HTTP 慢响应、权限和缓存，以及固定出口故障。`7358f46` 管理 CLI 的 27 项单测和真实 IPC 集成测试通过，核对授权服务、指标、流结果及规则预览、并发与回滚。 | `cargo test --locked -p nexus-cli --lib --test management --test service_health --test flow_diagnostics --test web_service` |
| Linux netns | `7358f46` 通过。受控 HTTP 健康端点增加 120 ms 首字节延迟，指标单独记录。目标端观察和实际连接记录一致，路径在 43.1 秒切到 `via:vps`，172.4 秒恢复直连。固定出口关闭后目标不可达，记录保留指定出口。多路径故障恢复、冗余及 Relay 也通过。 | [netns 运行](https://github.com/medivhc/nexus-next/actions/runs/46540841862/job/142278777668) |
| Linux / Windows 桌面 | `7d72380` 在两个平台关闭实际窗口后，独立 daemon 仍在线。共享 React 的受控浏览器测试检查设备、链路、服务详情、未测状态和规则确认。 | [Linux / Windows 运行](https://github.com/medivhc/nexus-next/actions/runs/46543471576) |
| Chromium | `7d72380` 通过实际 Passkey 登录和单次放行、WASM、已授权服务的诊断来源和健康样本、打开服务，以及终端、Workspace、HTTP/WS/SSE、VNC 和分享回归。 | [浏览器运行](https://github.com/medivhc/nexus-next/actions/runs/46543471843/job/142288148809) |
| Android AOSP | `f3a8292` 在 Android 14 验证界面后台、恢复、退出和 Wi-Fi → 蜂窝 → Wi-Fi 全程保持同一 VPN 会话。双 UID、IPv4/IPv6、域名、绕过、TCP/UDP 实际归因、UDP 被上游拒绝后无直连回退均通过。上一轮虚拟蜂窝未就绪，已在切换前启用并等待备用蜂窝网络。 | [PASS(AOSP)](https://github.com/medivhc/nexus-next/actions/runs/46545946112/job/142296575967) |
| redroid 服务流程 | `7358f46` Android 核心与 `ce8cb19` React 界面在独立 Android 14 容器内运行。Android 点选 `home`、核对与 CLI 一致的直连类型、按需检查 `home/web`，再由系统查看器经 VPN 取得并显示服务正文。连接耗时 1 ms，HTTP 首字节及总耗时均为 152 ms。 | `PASS(redroid)`，`tools/android_management_e2e.py` |
| redroid 双链路 | `7358f46` Android 核心和最新 React RTT 修正运行在独立 Android 14 容器。两条 veth 都显示直连。丢弃活跃链路后已有会话继续，观察到最长停顿 0.039 秒。 | `PASS(redroid)`，`tools/android_multipath.py` |
| Linux / macOS 独立 runner | `7358f46` 通过已有跨网络加入、远程连接和线路回归。 | [异网运行](https://github.com/medivhc/nexus-next/actions/runs/46541440562) |
| 完整 CI | `7d72380` 的必需门禁和完整回归通过，涵盖 Clippy、Rust 单测、仿真与真实网络、多路径、用户手册和新旧版本互通。此提交后的改动集中在验收脚本、runner 配置和证据文档。 | [Full CI](https://github.com/medivhc/nexus-next/actions/runs/46543471843) |
| 公网 VPS | 本期可选补充。 | `NOT_RUN` |
