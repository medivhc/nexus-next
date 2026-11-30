# Product V1：跨平台服务网络的诊断与产品化开发方案

> 2026-11-30；状态：**规划 / 待实现**。需求定义和状态以 [FEATURES.md](../../FEATURES.md) 的 R119–R121 为准；本文件给出技术方案、问题边界、顺序和验收。关联 [#62](https://github.com/medivhc/nexus-next/issues/62)（产品化）、[#43](https://github.com/medivhc/nexus-next/issues/43)（Android/真机）、[#47](https://github.com/medivhc/nexus-next/issues/47)（出口与自适应选路）。**不要把文档规划当成代码已实现或设备验收通过。**

## 1. 产品目标及非目标

用户希望不必理解虚拟 IP 或端口映射，就能通过设备身份使用家中/办公室/云端的终端、已发布 HTTP/TCP/UDP 服务、文件、桌面及受限 Agent 能力，并且能看懂“连得上吗、现在走哪条链路、为什么、究竟是网络慢还是服务慢”。

保留现有 iroh + QUIC Overlay、Nexus 身份/权限、按需服务访问、Android VpnService，以及 CLI。控制授权可以集中，设备流量优先 P2P，必要时 Relay；**不引入 EasyTier 的实现**。本阶段不把稳定虚拟 IP、完整 L3 Mesh、多跳动态路由、完整 Mihomo 协议订阅兼容当作上线阻塞项，也不重写已有的 NAT/QUIC 核心。

边界：提供网络连接与已发布服务的可达性，不等于服务本身高可用；例如发布 JupyterLab 不意味着 Nexus 负责启动或修复 Jupyter 服务。VNC/RDP 仍依赖目标上的服务端。

## 2. 当前能力（源码、文档已登记）与主要问题

| 用户要做的事 | 当前入口/已实现基线 | 主要短板与证据状态 |
| --- | --- | --- |
| 加入/管理个人设备网络 | `nexus init/join/device approve/ls/status`；Android 加入码与 VPN UI | Linux/macOS GitHub **runner 异网**经公共 Relay 加入和 exec 有实测；家庭 Windows ↔ Android 5G 真机仍 `NOT_RUN` |
| 看网络路径和延迟 | `nexus status <设备> --json`（online/path/rtt_ms），`nexus path <设备> --json`（路径、收发字节、RTT） | 是**节点/链路级 RTT**，不是 `home/web` 服务的连接耗时或 HTTP 响应；真实家庭链路直连打洞尚未证明 |
| 使用远程服务/能力 | `publish`、`open`、`connect`、`run --use`、`ssh`、`desktop`、`drive`、`agent` | 缺面向**每个服务**的持续/按需可用性和延迟检查；Android 缺顺手的“设备 → 服务 → 打开”体验 |
| 分流与诊断 | `route explain/paths/audit`、`flow`、`dns`、`doctor`；Android 规则/应用分流/诊断四标签 | 入口零散，尚缺一次连接的**实际流量 → 匹配规则 → 出口身份 → 真实路径 → 结果**的一致关联；不能把静态 explain 当作实测发包证据 |
| 使用 Wi-Fi + 5G | Android 电源模式、系统网络回调、底层多路径 | redroid/veth 或 AOSP 模拟器回归不等于蜂窝真机成功；还缺切网、息屏、Doze/OEM、空闲功耗 A/B 证据 |
| 端到端网络正确性 | R107 固定出口、R108 自适应选路已有实现与部分 netem 测试 | 出口 `region` 可手工标记，不能视为公网 IP/地域已验证；Android 全量按 App 接管的 AAAA/加密 DNS 语义仍有限；固定出口失败必须 fail-closed |
| 跨平台统一管理 | Android Java `MainActivity` 四标签，Web 能做远程终端/文件/服务；桌面以 CLI 为主 | 现有 Android UI 全部堆在约 1,500 行 Activity，缺设备/链路/服务层级；Windows/Linux 缺可复用的常驻产品界面 |

**证据基线**：[需求矩阵](../requirements-matrix.md)、[真机与异网记录](../real-network-check.md)、[Android 现状](../android.md)、[手册](../manual.md)。矩阵 118 条旧需求标为已实现，只表示需求层面的代码状态；不能替代上述缺口的验收。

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

### P0（先做，测试与基线，不新增网络协议）
1. 按 [real-network-check](../real-network-check.md) 在 Windows 家庭节点 + Android 蜂窝、可选 VPS 运行；捕获版本/SHA、网络环境、`status/path`、服务 HTTP/TCP/UDP 成功与失败、direct/relay、断网/切网恢复、后台异常。标签仅能是 `PASS(real-device)` / `FAIL` / `NOT_RUN`。
2. 复用 `tools/android_e2e.py`、`android_proxy_e2e.py`、`android_multipath.py`、现有 GitHub runner 异网脚本、`tools/adaptive_netem.py`；先发现证据缺口，不从零重复写双 UID 或切网探针。
3. 盘点 CLI / `CtlRequest` / Rust runtime / Android JNI 的可复用字段，完成字段来源和权限矩阵。只读 API 优先，不能因 UI 重构破坏 CLI、VPN 或已有自动化。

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
- 首个端到端 UI 场景：Android 5G 点击家庭电脑 → 查看节点 RTT 与 direct/relay → 进入 `home/web` 看**单独的服务连接时间/HTTP 响应时间** → 打开服务；点击单条流可追溯具体策略/实际路径，未知指标不显示成 0。

### P3a（UI 框架 PoC：Tauri 2 优先，Slint 备选；先于全量迁移）

**推荐的模块边界**

- `nexus-runtime` / `nexus-cli`：唯一的身份、连接、服务、策略和诊断逻辑，独立于窗口与 WebView 生命周期运行；UI 关闭不终止网络常驻程序。
- 共享只读控制接口：复用/适度扩展现有 Rust `CtlRequest/CtlResponse` 及 DTO；`status/path/flow/route explain` 和新增服务健康数据与 CLI 同源。UI 不直接重实现路由算法，写操作必须权限校验并审计。
- Android 原生适配：保留现有 `NexusVpnService`、JNI、通知、`ConnectivityManager`、按 App 路由、VPN 授权与恢复。Tauri 原生插件负责**调用**系统能力，不把 VPN 驱动或长生命周期连接放到 WebView/Javascript 中；确保 Activity 被销毁/旋转/切后台时 VPN 不丢。
- Windows/Linux 桌面适配：Tauri UI 使用本机受保护 IPC 与独立 daemon 交互；窗口关闭/托盘/自动启动与 daemon 生命周期分离；TUN 提权仅在必要时明确申请，不因开启 UI 获得全局管理员权限。
- React + TypeScript：设备、链路、规则、流量、服务页面及可视化；采取事件推送或可控频率轮询，避免 UI 查询驱动连续打洞、网络探测或耗电。

**同一原型的最低验收（仅演示成功才确认框架）**

1. Android 安装 Tauri 2 原型、正常发起已有系统 VPN 授权，加入已有 Nexus 网络，调用真实控制接口展示设备名/在线状态、`direct/relay`、当前路径 RTT 和采样时间。无 RTT 时显示“未测”，不能使用硬编码数据。
2. Android 在关闭 UI、切后台、锁屏/旋转、重新打开 UI 后，VPN 的前台服务与网络连接按平台预期保留；UI 重建能够重新连接控制端，日志不出现重复 daemon/重复 VPN/TUN/权限弹窗风暴。
3. 在实际网络条件允许时验证 Wi-Fi ↔ 蜂窝切换后可恢复；不具备物理 5G 或 Wi-Fi 测试环境则记 `NOT_RUN`，不能用模拟器当成真机。
4. Windows 和 Linux 上使用同一套 React 页面，通过受限 IPC 查看相同设备/路径数据；关闭窗口后 daemon 保持运行。测试托盘、最小权限、异常退出和重连。无桌面环境则 `NOT_RUN`。
5. 记录 Android 冷启动、前台/后台内存、包体、交互性能、空闲功耗和稳定性；建立可复现对照。**不要预设 Tauri 比 Flutter/Slint 性能更好**；若出现无法消除的 VPN 生命周期、WebView 驻留或性能问题，再用 Slint 对照实现同一场景。

**验收结果及迁移策略**：PoC 通过后，先迁移“设备与链路详情”，接着迁移规则/诊断，再接入终端、文件和远程桌面；原 Java 界面与 CLI 在过渡期保持可用，直到自动化回归与真实设备验收覆盖对应功能。PoC 失败则记录失败点和限制，比较 Slint，不应修改或重写 Rust 网络核心来迁就 UI 框架。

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
- WebNode 是远程客户端，文档约定其流量经 **Anchor/Relay**：**浏览器→锚点→目标设备** 的观察不可冒充 **Android→家庭设备** 或 **设备间原生 P2P** 的延迟/路径。若将来查看目标设备自报链路质量，明确标记数据来自哪台设备、在哪个时刻采样、采样目标是谁。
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
5. 若没有可接入的正式 Anchor / 支持 WebAuthn 的环境，相关真实浏览器/真实设备项目 `NOT_RUN`，不从单元测试推断全部通过。

### P4（独立验收与发布门禁）
- CI：验证 DTO 契约/JSON 向后兼容、纯逻辑决策、模拟/netns 故障注入、Android redroid/AOSP UI 自动化、桌面基本启动和状态一致性；可复现记录 commit SHA/平台/原始失败原因。
- 真机：Windows↔Android 5G/Wi-Fi/后台息屏和 VPN 启停、Direct↔Relay、丢包/恢复、耗电 A/B（详见 #43）；缺真机标 `NOT_RUN`。
- 安全：权限撤销或审批拒绝时服务探测与真实访问均被阻断；固定出口失效时流量无直连泄露；日志无隐私敏感内容。

## 5. 典型可复现验收场景（预期，不代表已通过）

| 用例 | 操作 | 必须观察到的结果 |
| --- | --- | --- |
| A. 网络 RTT 与服务延迟区分 | `nexus path home --json` 后访问 `home/web` 的受控慢响应 HTTP 服务 | 分别出现节点/路径 RTT 与服务 `connect_ms`、`ttfb_ms`；服务侧延迟增加不被误报成“设备 RTT 上升” |
| B. 服务进程停止 | 设备保持在线但关闭 `home/web` 监听进程 | 设备仍 online；服务健康失败且明确为连接/服务错误，不误判成全部网络中断 |
| C. Relay 回退 | 断开直连 UDP，保留 Relay 并持续访问服务 | `path` 显示 Relay；服务成功或产生准确超时/失败状态，提供恢复耗时与观测时间 |
| D. 策略 vs 实际连接 | 指定某域名固定 `vps` 出口，抓取出口流量；再断开 `vps` | 每条流有规则 ID、出口身份和路径；断开时 fail-closed，禁止绕过规则直连 |
| E. Android 5G 真机 | 真实手机 Wi-Fi→5G→Wi-Fi 与息屏恢复 | 记录网络切换、耗时、路径、服务是否可用；未跑即 `NOT_RUN`，不引用模拟器通过充数 |
| F. UI/CLI 一致性 | 对同一设备、路径、服务和目标，CLI 输出与 UI 展示对照 | 状态/指标来源一致；权限或数据不可用时显示 unavailable/unknown，不造数 |

## 6. 研发拆分与 DoD

建议分成独立 PR：**PR-A** 本规划及 R119–R121 需求登记（只改文档）；**PR-B** 诊断 DTO/服务探针；**PR-C** Flow/Path/Policy 关联与安全测试；**PR-D** Tauri 2/React PoC（与 Slint 对照）、Android 逐页迁移及桌面 MVP；**PR-E** 真实异网与功耗证据回填。只在有证据时更新实现状态，且每个实现 PR 应有独立验收。

“完成”是指：需求行为可复现、CLI/UI 两端状态一致、日志脱敏、负向授权与出口测试通过；本次仅撰写文档，不等于实现了 P1–P4 的代码，也不声称真机已验收。
