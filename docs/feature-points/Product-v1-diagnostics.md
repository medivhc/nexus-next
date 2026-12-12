# Product V1：跨平台服务网络的诊断与产品化开发方案

> 2026-11-30；状态：**已实现**（R119–R121 已由 [PR #65](https://github.com/medivhc/nexus-next/pull/65) 合入 `main`；本文件保留原规划，环境结果见 [验收记录](Product-v1-acceptance.md)）。需求定义和状态以 [FEATURES.md](../../FEATURES.md) 的 R119–R121 为准；本文件给出问题、技术方案、可执行的仿真/模拟器/VPS 验收与交付顺序。关联 [#62](https://github.com/medivhc/nexus-next/issues/62)（产品化）及 [#47](https://github.com/medivhc/nexus-next/issues/47)（出口/选路）。**本 PR 不要求、也不安排实体手机或用户设备测试，完成门槛仅由现有可用环境承担；文档规划不是代码实现或测试通过的证明。**

## 1. 产品目标及非目标

用户希望不必理解虚拟 IP 或端口映射，就能通过设备身份使用家中/办公室/云端的终端、已发布 HTTP/TCP/UDP 服务、文件、桌面及受限 Agent 能力，并且能看懂“连得上吗、现在走哪条链路、为什么、究竟是网络慢还是服务慢”。

保留现有 iroh + QUIC Overlay、Nexus 身份/权限、按需服务访问、Android VpnService，以及 CLI。控制授权可以集中，设备流量优先 P2P，必要时 Relay；**不引入 EasyTier 的实现**。本阶段不把稳定虚拟 IP、完整 L3 Mesh、多跳动态路由、完整 Mihomo 协议订阅兼容当作上线阻塞项，也不重写已有的 NAT/QUIC 核心。

边界：提供网络连接与已发布服务的可达性，不等于服务本身高可用；例如发布 JupyterLab 不意味着 Nexus 负责启动或修复 Jupyter 服务。VNC/RDP 仍依赖目标上的服务端。

## 2. 当前能力（源码、文档已登记）与主要问题

| 用户要做的事 | 当前入口/已实现基线 | 主要短板与证据状态 |
| --- | --- | --- |
| 加入/管理个人设备网络 | `nexus init/join/device approve/ls/status`；Android 加入码与 VPN UI | 跨 runner 异网 Relay 的加入和 exec 已测；下一步复用 AOSP/redroid、CI 双 runner 与 VPS 验证失败场景和状态一致性 |
| 看网络路径和延迟 | `nexus status <设备> --json`（online/path/rtt_ms），`nexus path <设备> --json`（路径、收发字节、RTT） | 是**节点/链路级 RTT**，不是服务连接耗时或 HTTP 响应；用 netns/veth/netem 和 VPS 双节点建立有证据的路径/故障模型 |
| 使用远程服务/能力 | `publish`、`open`、`connect`、`run --use`、`ssh`、`desktop`、`drive`、`agent` | 缺面向**每个服务**的持续/按需可用性和延迟检查；Android 缺顺手的“设备 → 服务 → 打开”体验 |
| 分流与诊断 | `route explain/paths/audit`、`flow`、`dns`、`doctor`；Android 规则/应用分流/诊断四标签 | 入口零散，尚缺一次连接的**实际流量 → 匹配规则 → 出口身份 → 真实路径 → 结果**的一致关联；不能把静态 explain 当作实测发包证据 |
| 使用多网络与切换 | Android 电源模式、系统网络回调、底层多路径 | redroid 双 veth 与 AOSP 模拟器可验证逻辑、断链恢复和 VPN 生命周期；模拟环境不能证明运营商蜂窝/硬件功耗，故本期只考核可模拟的状态机与连接恢复 |
| 端到端网络正确性 | R107 固定出口、R108 自适应选路已有实现与部分 netem 测试 | 出口 `region` 可手工标记，不能视为公网 IP/地域已验证；Android 全量按 App 接管的 AAAA/加密 DNS 语义仍有限；固定出口失败必须 fail-closed |
| 跨平台统一管理 | Android Java `MainActivity` 四标签，Web 能做远程终端/文件/服务；桌面以 CLI 为主 | 现有 Android UI 全部堆在约 1,500 行 Activity，缺设备/链路/服务层级；Windows/Linux 缺可复用的常驻产品界面 |

**证据基线**：[需求矩阵](../requirements-matrix.md)、[已有跨 runner 网络测试](../real-network-check.md)、[Android 现状](../android.md)、[手册](../manual.md)。矩阵 118 条旧需求标为已实现，只代表需求层面的代码状态；本期执行证据限定为 sim、netns、redroid、AOSP emulator、CI runner 或 VPS，每项均注明环境与范围。

## 3. 诊断数据模型（新增功能，非现状）

统一由核心的**结构化控制 API**输出，CLI 的 `--json` 和各平台 UI 共享语义；Android 原生层只提供系统网络、VPN、应用归属及界面。禁止 UI 解析 CLI 人类可读文本来反推业务状态。

| 数据层 | 建议模型/字段 | 指标含义 / 不可混淆 |
| --- | --- | --- |
| 设备 `DeviceStatus` | `device_id`、`name`、`online`、`last_seen_at`、`selected_path_id` | 是否在线与上次更新，不意味着目标服务健康 |
| 路径 `PathStatus` | `path_id`、`device_id`、`type=direct/relay`、`interface`、`metered`、`rtt_ms`、`tx_bytes/rx_bytes`、`sampled_at` | RTT 是节点间/路径往返观测；不可标成 HTTP 的 TTFB；无样本时 `unknown`，不可造 0 |
| 服务 `ServiceHealth` | `service_id`、`protocol`、`probe_type`、`reachable`、`connect_ms`、`ttfb_ms?`、`total_ms?`、`error`、`observed_at` | `connect_ms` 代表经 Nexus 建立服务连接的耗时；HTTP `ttfb_ms` 是从请求发出到首字节的用户视角时间，包含网络+服务处理；非 HTTP 不假装有 TTFB |
| 连接 `FlowDecision` | `flow_id`、`target`（脱敏）、`protocol`、`app_id?`、`matched_rule_id?`、`policy_version`、`exit_identity?`、`path_id?`、`decision_reason`、`outcome`、`observed_at` | 区分“策略允许的出口”（必须遵守）与“通向出口的实际路径”；`route explain` 是预测，`flow`/转发审计才可声明真实结果 |

所有可展示指标带单位、样本时间、数据来源与采集状态 `observed/estimated/unknown`；只有确实测到才显示 RTT、丢包、抖动、带宽。聚合统计保留样本数量和采样窗口，不从偶然一次成功计算“100% 可用”。

安全约束：默认不持久保存明文域名完整历史、请求正文、Cookie、Vault/Agent 凭据；UI/JSON 必须权限过滤与脱敏；跨设备服务探测按现有 `svc.connect` 授权。**未获授权的直连不是后备路径**：固定出口/地域约束、拒绝策略、未知 Android UID 均不得因网络故障被跳过。

## 4. 下一阶段开发顺序、涉及模块与交付

### P0（先做：在可用环境中建立自动化基线，不新增网络协议）

**唯一可执行验收环境**：Linux `ip netns`/`veth`/`tc netem`、redroid（Android 容器）、AOSP Android 模拟器（ADB）、GitHub Actions Linux/Windows/macOS runner、headless Chromium，以及可访问的自建 Linux VPS（可选，公网真实部署与 Relay/Exit 测试）；不要求采购设备、手机蜂窝网或人工协助。

| 环境 | 复用入口（已有文件，命令需满足脚本前置条件） | 首先验证什么 | 结果标签 |
| --- | --- | --- | --- |
| 本机 Rust sim / 本机多进程 | 已有 crate 单测、CLI 集成测试、`tools/check.py --no-license` | 控制接口、权限、服务分层指标与路径决策 | `PASS(sim)`、`FAIL` |
| Linux netns + `tc netem` | `sudo tools/adaptive_netem.py --bin target/release/nexus`；`tools/multipath_check.py` | 直连与出口比较、故障注入、路径迁移、丢包/延迟样本与实际出口抓包 | `PASS(netns)`、`FAIL` |
| redroid + ADB | `tools/android_join_e2e.py`、`tools/android_n1_n2_e2e.py`、`tools/android_multipath.py`、`tools/android_approval_e2e.py` | VPN 与设备加入、双 veth、按应用策略、审批通知、断链和 Activity 生命周期 | `PASS(redroid)`、`FAIL` |
| Android 14 AOSP emulator | `tools/android_proxy_e2e.py`（两个独立包/UID） | 指定出口/绕过、TCP/UDP/DNS、拒绝路径、模拟切网与 fail-closed | `PASS(AOSP)`、`FAIL` |
| GitHub Actions 跨独立 runner | `.github/workflows/real-network.yml`、`tools/real_network_check.py` | Linux ↔ macOS 跨网络加入、Relay、状态/RTT、服务访问与中断注入 | `PASS(runner-cross-network)`、`FAIL` |
| Windows/macOS CI runner | `tools/platform_check.py --bin <编译产物>` | daemon、IPC、CLI 与桌面适配的基本功能回归 | `PASS(CI-platform)`、`FAIL` |
| headless Chromium | `tools/build-web.sh`、`tools/web-e2e/run.mjs` | WebAuthn、远程终端、Workspace、HTTP/WebSocket/SSE、VNC、审批、分享 | `PASS(browser-e2e)`、`FAIL` |
| 自建 VPS（可选） | `docs/anchor.md` 及 `nexus exit on` | 公网 Anchor/Relay/Exit 双端与访问控制，故障后 fail-closed；缺 VPS 时用 Linux netns 替代 | `PASS(VPS)`、`NOT_RUN(optional)` |

**前置条件与防误用**：redroid 多路径需要 Linux root、`adb`、`docker`、`ip`、`nsenter`；AOSP 的双 UID 回归依赖 Android SDK/构建工具、已启动的模拟器；跨 runner 测试使用现有 workflow 的手动触发；VPS 需自行持有的公网服务器和已授权部署。所有脚本复用其已声明的参数和数据目录，避免把测试描述成“一行无条件可跑”。若具体脚本在当前 CI 环境不可用，必须补 runner/容器配置或标 `NOT_RUN`，不能将它默认为通过。

**输出证据**：提交 SHA、脚本命令及参数、OS/容器镜像与模拟器版本、网络拓扑、退出码、关键 JSON 观察值、服务端/出口端日志、脱敏抓包摘要、失败原因、结果标签。先复用 `tools/android_proxy_e2e.py` 等现有用例，再仅针对新增 R119–R121 补接口/页面断言；不重复建设第二套双 UID 探针。明确 `PASS(AOSP)` 仅支持模拟器内的行为，不外推运营商网络质量或设备耗电。

### P1（R119：服务级可达性与延迟）
- 为已发布的服务实现**按需探测**，协议感知：TCP 建连、HTTP GET/HEAD（仅明确约定的健康 URL，默认不访问可能有副作用的业务路径），UDP 只在显式配置了可验证请求/响应的协议上做检查；无合适探测则显示“未知”，不能仅靠发包猜存活。
- 采集 `connect_ms`、HTTP `ttfb_ms` / `total_ms`、错误种类与时间；区分节点离线、Nexus 授权失败、Relay 不可达、服务端口拒绝、服务响应超时。
- 探测限频、超时、取消、计费网络和省电约束；不主动在手机后台密集探测。建议优先人工触发 + 最近一次结果，持续采样必须显式开启与设预算。
- CLI 和结构化接口能对同一服务给出相同结果；回归使用可控的 HTTP/TCP 测试服务、延迟注入、断连和权限拒绝。避免在文档里预设“已支持 service ping 命令”，命名待实现时确定。

### P2（R120：实际连接、策略、出口与路径归因）
- 在运行时转发决策处记录 `FlowDecision`，将策略版本、匹配规则（明确无匹配时的默认 DIRECT）、指定出口、实际 `path_id`、异常/回退原因与 `flow_id` 对齐，不依赖诊断时重新演算。
- 以 `route explain` 和 `route paths` 作为辅助解释，**必须能对照实际目标端/出口端观测**；统一入口、Android 按 App TUN、TCP/UDP 至少覆盖基本组合；不认识 App 时如实标记或按当前安全语义拒绝。
- 验收固定 JP 出口不可用时 TCP/UDP 没有偷跑 Direct/US；Relay/直连变化不改变策略指定的出口；采集界限和身份脱敏可审计。

### P3（R121：统一 UI 的最小可用闭环）
- 信息架构：**设备列表 → 设备详情 → 链路详情 / 服务列表 → 服务健康详情 → 打开服务**；另一路 **连接列表 → 命中规则 → 实际出口/路径 → 错误原因**。两种路径不能误认为同一概念。
- **UI 首选技术路线**：Tauri 2 + React + TypeScript；现有 Rust Runtime、CLI、Android `NexusVpnService` 继续复用。Tauri 通过受控命令/插件与本机核心通信，Android 的系统权限、UID 归属、网络回调、前台服务交由原生 Java/Kotlin 层负责；UI 只做呈现与用户交互。此项为**首选设计而非已验收的最终选型**，须先通过下面的 PoC 门禁。
- **备选路线**：Slint（Rust 原生 UI）；Flutter + Rust FFI 可作对照但不优先。以同一个“设备列表 → 路径与延迟 → 服务打开”场景对比，不以语言偏好或纸面性能决定框架。Android 原有 `MainActivity` 的业务状态和界面控件逐步拆分，不先删除成熟的 VPN 生命周期逻辑。
- Windows/Linux 提供可发现的桌面入口（托盘/面板/常驻进程管理），但运行时仍可独立作为 daemon/CLI 存在；展示状态需与 CLI 同源，避免前后端两套规则逻辑。
- 首个端到端 UI 场景：**AOSP 模拟器或 redroid 的 Android 节点**点击 Linux netns/VPS 中的 `home` → 查看节点 RTT 与 direct/relay → 进入 `home/web` 看**单独的服务连接时间/HTTP 响应时间** → 打开服务；点击单条流可追溯具体策略/实际路径，未知指标不显示成 0。

### P3a（UI 框架 PoC：Tauri 2 优先，Slint 备选；先于全量迁移）

**推荐的模块边界**

- `nexus-runtime` / `nexus-cli`：唯一的身份、连接、服务、策略和诊断逻辑，独立于窗口与 WebView 生命周期运行；UI 关闭不终止网络常驻程序。
- 共享只读控制接口：复用/适度扩展现有 Rust `CtlRequest/CtlResponse` 及 DTO；`status/path/flow/route explain` 和新增服务健康数据与 CLI 同源。UI 不直接重实现路由算法，写操作必须权限校验并审计。
- Android 原生适配：保留现有 `NexusVpnService`、JNI、通知、`ConnectivityManager`、按 App 路由、VPN 授权与恢复。Tauri 原生插件负责**调用**系统能力，不把 VPN 驱动或长生命周期连接放到 WebView/Javascript 中；确保 Activity 被销毁/旋转/切后台时 VPN 不丢。
- Windows/Linux 桌面适配：Tauri UI 使用本机受保护 IPC 与独立 daemon 交互；窗口关闭/托盘/自动启动与 daemon 生命周期分离；TUN 提权仅在必要时明确申请，不因开启 UI 获得全局管理员权限。
- React + TypeScript：设备、链路、规则、流量、服务页面及可视化；采取事件推送或可控频率轮询，避免 UI 查询驱动连续打洞、网络探测或耗电。

**同一原型的最低验收（完全使用可复现环境）**

1. 在 AOSP emulator 或 redroid 安装 Tauri 2 原型，经 ADB 自动操作系统 VPN 授权，加入 Linux netns 或测试 VPS 上的 Nexus 网络；通过真实控制接口展示设备名/在线状态、direct/relay、路径 RTT 和采样时间，禁止硬编码值。
2. 用 `adb shell am`、`uiautomator`、`dumpsys activity`、服务/进程检查及日志，模拟 Activity 销毁、后台、旋转、进程重建和重新打开 UI；验证 VPN 前台服务与独立 daemon 不被 UI 窗口关闭错误终止，不重复创建 TUN 或重复要求授权。锁屏/Doze 可进行模拟触发，不预设它等同硬件实际耗电。
3. 在 redroid 两条 veth 上通过 `tc netem`、`ip link` 或隔离命名空间模拟“Wi-Fi/蜂窝型两条候选链路”的断开和恢复；`nexus path`、服务访问和 UI 呈现一致，记录实际迁移时间与失效原因；对 Android 系统层网络回调另用模拟器可控网络状态覆盖。
4. GitHub Windows/Linux runner（Linux 可用虚拟显示 Xvfb）运行同一 React/Tauri 页面和受限 IPC，验证设备/服务/路径数据与 CLI 同源、关闭窗口后 daemon 继续运行、错误重连、无提权错误。GUI 环境缺失时先补可复用 CI 配置，不能写成“待用户手动完成”。
5. 在上述固定环境采集 APK 包体、冷启动时间、前台内存、界面刷新/帧率以及模拟器 CPU/资源开销；功耗仅做唤醒/网络请求数量等**可模拟代理指标**，不声称实际 mAh。对照 Slint 用相同数据集/拓扑，若 Tauri 未通过稳定性/资源门槛再引入 Slint 原型。

**验收结果及迁移策略**：PoC 通过后，先迁移“设备与链路详情”，再迁移规则/诊断，随后整合终端、文件与远程桌面；原 Java 界面和 CLI 在过渡期保持可用，直到 redroid/AOSP、桌面 CI 及 Web E2E 覆盖对应功能。PoC 失败记录原始日志、资源指标与阻塞原因，再用相同自动化条件对照 Slint；不应重写 Rust 网络核心来迁就 UI 框架。

## 4a. Web 端现状、角色与统一接口方案（2026-11-30 复核源码）

### 现有 Web 已实现什么

现有代码并非“待开发的 Web UI”，而是一个**浏览器网页节点/远程访问门户**：

- `web/index.html`、`web/app.js`、`web/app.css` 是目前的单页 UI，使用原生 JS + xterm.js；`crates/nexus-web`（wasm-bindgen）和 `crates/nexus-web-core` 把浏览器变成可登录的 WebNode，通过浏览器支持的 iroh/Relay 通道访问设备，不是管理本机的 daemon。
- 已有 **WebAuthn / Passkey** 的设备登记与网页登录；入口由 `nexus web enroll` 及已部署的 **Anchor** 提供，登录凭据/临时会话仅在内存，页面关闭即结束。锚点同时服务网页与中继（`docs/anchor.md`）。
- 登录后列出已授权的设备、打开**远程终端**（xterm.js，断线重连）、浏览远程存储设备上已提交的 **Workspace**（目录、文本/图片预览、下载）、打开已发布 **HTTP 网页服务**（包括网页中的 WebSocket 和流式回应/EventSource）；HTTP 服务依靠 `web/sw.js` / `web/svc-ws.js` / 页面内存令牌完成请求代理；网页服务打开期间登录页需保持开启。
- 已有**浏览器内 VNC 远程桌面**（Canvas、键盘鼠标、密码与断线恢复；**不支持网页 RDP**），**限权限的 Agent 请求审批**（轮询、放行一次或十分钟、拒绝）、**临时只读分享链接**（文件/网页服务/只读终端），以及需用户明确许可的浏览器本机**摄像头、麦克风、位置**能力供远端设备调用。
- 已有 WebAssembly 核心、网页单测与 Chromium Web E2E；JupyterLab 4（WebSocket/流式 HTTP）在 Chromium 验证，code-server、Home Assistant、Grafana 尚未验收。**不能把已有 Web 权限视为管理员权限**。

### Web 目前不具备什么

- 当前页面 `session.devices()` 主要返回**设备名数组**，不是设备状态/RTT/物理路径拓扑，也没有可钻取的路由命中/单流归因/服务级延迟仪表盘。
- 当前浏览器页面**没有**统一的本机 VPN 开关、Android 按应用分流、出口和路由规则的全量管理 UI；没有等价于 `nexus status/path/route explain/flow` 的管理体验。浏览器的 OS 权限、IP/UDP 访问和路由能力与原生 App 不同。
- WebNode 是远程客户端，文档约定其流量经 **Anchor/Relay**：**浏览器→锚点→目标设备** 的观察不可冒充 **原生节点间直连** 的延迟/路径。若将来查看目标设备自报链路质量，明确标记数据来自哪台设备、何时采样、采样目标是谁。
- 现有 `web/` 是原生 JS/WASM 页面，不是可直接原样嵌入 Tauri 的 React 本地管理 App。服务转发的 Service Worker、内存令牌、Cookie 隔离和 WebAuthn 的 origin/RP-ID 绑定，都不应在迁移时破坏。

### 推荐统一架构：共用 React 表现层，不强制三端使用同一种后端

```text
             React + TypeScript 页面/组件（设备、链路、服务、连接、诊断）
                                  │
                  类型化 Use-Case / Capability API
                         ┌────────┴────────┐
                         │                 │
              LocalControlAdapter   BrowserWebNodeAdapter
                Tauri 2 + IPC        WASM + WebAuthn
                         │                 │
                   本机 Rust daemon   浏览器 WebNode 核心
                         │                 │
                 Rust runtime / Nexus 身份与授权 / iroh QUIC
                         │                 │
              Android VpnService       Anchor / Relay
                  (原生插件)           (浏览器远程接入)
```

- **本机管理端**（Android/Windows/Linux）：本地已授权控制接口可配置 VPN/系统网络、规则、出口、设备，操作和 CLI 一致。保留 `NexusVpnService` 与 daemon 的独立生命周期，UI 不能自行维护另一份核心状态。
- **浏览器远程门户**（现有 Web）：继续用现有 `WebNode` / WebAuthn / Relay、`svc.connect` 和其他细粒度授权完成远程终端、文件、服务、VNC 与审批；后续按需新增**只读**设备在线、链路来源/时效、服务健康与连接诊断。每项新查询必须走可审计的协议授权；不从网页暴露拥有机器管理权限的通用 RPC。
- **可选本地浏览器管理页面**（未来另议，不是现状）：若要在桌面用浏览器管理本机 daemon，可复用相同 React UI 及 `LocalControlAdapter`，但必须设计 loopback 限制、身份验证、Origin/CSRF 和敏感操作授权；不能把本地管理套在公开 Anchor 上或以裸 HTTP 管理 API 暴露公网。
- 前端 API 建议按 `Devices` / `Paths` / `Services` / `Flows` / `Policies` / `SystemNetwork` 分能力，浏览器不支持的写操作/本机 VPN 控制应在 capability 协商中缺席，而非静默失败；数据结构通过共享 Rust DTO/版本化 JSON schema（或类型生成）对齐，不能由 UI 反向解析 CLI 输出。
- 渐进迁移：先把 Web 的 Passkey、远程终端、工作区、Service Worker、VNC、审批与分享作为回归基线；先抽出共同的设备/服务列表 UI，再逐步引入 React，不要求在首个 Tauri PoC 中重写 Web/WASM/Service Worker。

### Web 专项验收（纳入 R121）

1. 现有 WebAuthn 注册/登录、remote terminal、Workspace 只读、HTTP（含 WebSocket/SSE）、VNC、审批、临时分享和浏览器硬件权限回归通过；保持登录后无持久敏感存储，关闭页能释放会话。
2. 使用同一 React 展示层在 Tauri 显示**本地控制数据**，在浏览器显示**被授权 WebNode 数据**；对一台设备的名称、服务与只读状态使用统一 DTO，但如实保留数据来源、权限和网络路径差异。
3. 从浏览器远程门户看到新增的节点/服务健康时，区分浏览器经 Anchor 的访问路径、被访设备观测到的 P2P 路径，以及具体服务的连接/HTTP 响应时间；没有测量时明确“未测”。
4. 浏览器不能未授权修改本机 VPN、路由或出口；权限撤销后远程读写访问失败并留审计证据。跨域服务 Cookie/Worker/Passkey 回归无越权和数据持久化。
5. 本期优先用 `--anchor-dev`、本地 Web 服务和 headless Chromium 执行授权、转发、登出与隔离测试；可选公网 VPS Anchor 另作跨网补充。缺少特定浏览器能力时补可重复 CI 环境或标记对应用例 `NOT_RUN`，不能推断已通过。

### P4（自动化独立验收与 CI 发布门禁）

- **必跑（可复现）**：Rust sim/CLI 的 R119–R121 DTO 与授权测试；Linux netns/veth/netem 的服务探测、策略/实际出口一致性及故障恢复；Android emulator 的双 UID + VPN/规则回归；redroid 的设备加入/多路径/Activity 生命周期回归；headless Chromium 的 WebAuthn/WASM/HTTP/WS/SSE/VNC/分享/审批回归；Windows/Linux runner 的 IPC 与桌面启动测试。
- **可选加深**：可访问的 VPS 上执行 Anchor/Relay/Exit 跨主机测试（双节点、公网实际流量与故障注入），取得 `PASS(VPS)`；未提供 VPS 时不阻塞 CI，可使用 netns 拓扑验证授权与出口，标明未覆盖公网部署。
- **安全负向**：权限撤销/审批拒绝时服务探测和真实访问都应被阻断；固定出口关闭时 TCP/UDP 不得直连泄漏；DNS、未知 UID、VPN 关闭与重启应有准确失败原因；日志不得包含 Cookie、正文、凭据。
- **门禁与报告**：每条需求明确关联测试脚本、结果标签（`PASS(sim/netns/redroid/AOSP/runner/browser/VPS)`、`FAIL`、`NOT_RUN`）、提交 SHA、退出码、脱敏日志与可回放命令；不能以源码存在、PR 合并或模拟器单次成功代替测试证据。**该 PR 不以实体设备验证为任务、前置条件或合并阻塞。**

## 5. 典型可复现验收场景（预期，不代表已通过）

| 用例 | 操作 | 必须观察到的结果 |
| --- | --- | --- |
| A. 网络 RTT 与服务延迟区分 | `nexus path home --json` 后访问 `home/web` 的受控慢响应 HTTP 服务 | 分别出现节点/路径 RTT 与服务 `connect_ms`、`ttfb_ms`；服务侧延迟增加不被误报成“设备 RTT 上升” |
| B. 服务进程停止 | 设备保持在线但关闭 `home/web` 监听进程 | 设备仍 online；服务健康失败且明确为连接/服务错误，不误判成全部网络中断 |
| C. Relay 回退 | 断开直连 UDP，保留 Relay 并持续访问服务 | `path` 显示 Relay；服务成功或产生准确超时/失败状态，提供恢复耗时与观测时间 |
| D. 策略 vs 实际连接 | 指定某域名固定 `vps` 出口，抓取出口流量；再断开 `vps` | 每条流有规则 ID、出口身份和路径；断开时 fail-closed，禁止绕过规则直连 |
| E. Android 虚拟多网络 | redroid 双 veth 或 AOSP 模拟器中注入链路断开/恢复、UI 后台与重启 | `nexus path`、VPN 状态与服务请求一致，记录切换耗时、恢复和资源释放；标注 `PASS(redroid/AOSP)` 而非物理网络性能 |
| F. UI/CLI 一致性 | 对同一设备、路径、服务和目标，CLI 输出与 UI 展示对照 | 状态/指标来源一致；权限或数据不可用时显示 unavailable/unknown，不造数 |

## 6. 研发拆分与 DoD

建议分成独立 PR：**PR-A** 本规划及 R119–R121 需求登记（只改文档）；**PR-B** 诊断 DTO/服务探针与 sim/netns 测试；**PR-C** Flow/Path/Policy 关联、出口抓包与故障注入；**PR-D** Tauri 2/React PoC（必要时 Slint 对照）、redroid/AOSP 与 Windows/Linux runner 回归；**PR-E** Web 共用组件与浏览器 E2E、可选 VPS 验证、CI 证据回填。每个实现 PR 都保留独立自动化验收与环境标签，避免重复测试。

“完成”是指：需求行为在上述自动化环境可复现、CLI/UI 两端状态一致、日志脱敏、负向授权与出口测试通过；本次仅撰写文档，不等于实现了 P1–P4 的代码或已经执行脚本。
