# Nexus Next 全平台 UI 与交互需求规格蓝图（V0.3 → V2）

> **定位与基线说明**
> - 本文档基于 `main@8c2889d`（`v0.3.0`）与开放中的 [PR #72](https://github.com/medivhc/nexus-next/pull/72)，系统性提取仓库**全部既有 UI 能力**（`R00`–`R125` 覆盖的桌面管理端、Android 原生与内嵌页、浏览器 WebNode 门户，以及待图形化的既有 CLI 能力）与 **全部规划/远期交互需求**（[requirements-from-field-testing.md](../requirements-from-field-testing.md) 的 `A1`–`E10` 与 [design-relay-mesh.md](../design-relay-mesh.md)）。
> - **权威边界**：本文档是 UX/UI 蓝图与设计规格，**不直接改变** [FEATURES.md](../../FEATURES.md) 的权威实现状态；任何尚未立项的未来能力（如 `A4`、`B5/B6`、`C5`–`C8`、`D8/D9`、`E10`）在开发前仍须按 [AGENTS.md](../../AGENTS.md) §2 先注册正式 `R126+` 行为与验收标准。
> - **视觉设计系统**：见配套规范 [DESIGN.md](DESIGN.md)（浅色苹果毛玻璃极简风为主，同步定义深色模式 Token）。


### 这三类资料怎么用

| 要确认什么 | 先看哪里 |
| --- | --- |
| 功能实现后，界面和交互应是什么样 | 本文第 4 节的 19 屏蓝图和 Stitch 原稿；通用视觉规范见 [DESIGN.md](DESIGN.md) |
| 哪些能力现在已实现、哪些仍在规划 | [FEATURES.md](../../FEATURES.md) 的 R 编号及「状态」字段是唯一权威；[需求追踪矩阵](../requirements-matrix.md) 用于查对应 Issue、PR 和验收限制 |
| 已交付的功能实际怎么用、测到了什么 | [用户手册](../manual.md) 查使用入口和配置；[功能点与验收](../feature-points/) 查已实现行为、测试环境和证据 |

**交付时的记录规则：** 功能完成后，更新对应 R 条目和功能点验收说明，写清默认开关、必要配置、已验证的平台及仍未验证的边界。如果最终界面与蓝图不同，再同步更新对应设计稿或注明差异。设计稿存在、代码合入或某项 CI 通过，都不能单独当成真机验收通过。


---

## 1. 全量 UI 需求盘点（既有 + 未来）

### 1.1 已有图形界面能力（截至 `v0.3.0`）

| 端形态 | 源码位置 | 已有功能与对应 R 编号 | 现存 UX 痛点 |
| --- | --- | --- | --- |
| **桌面/共享 React 管理 UI** | `apps/nexus-management/` | 5 标签页：设备与服务（R119/R121）、跨节点管理（R124/R125）、入网审批与发现迁移（R122/R123）、实际连接归因（R120）、规则诊断与新增/审计/回滚（R41/R100/R101） | 缺少规则删改、服务发布/撤销、Vault 管理、中继/锚点/出口配置、JIT 审批卡片、DNS/HTTP 调试规则；无头 Linux 无本地 Web 入口 |
| **Android 原生 + WebView 双界面** | `android/src/link/bewith/nexus/` | 原生 4 Tab（VPN 启停/电源模式 R104/入网码 R79–R80、应用绕过 R103 与按应用出口 R112、Clash 导入与回滚 R101、explain/audit/流/日志）+ 通知审批（R96）+ 二级跳 `ManagementActivity` WebView | 原生 4 Tab 与 WebView 5 Tab **双套导航割裂**；缺终端 UI（C7）、缺电池白名单引导、通知栏写死“已连接”（D9）、缺远程策略到达提示（A2）、缺设备能力插件管理（C8） |
| **浏览器 WebNode 与访客门户** | `web/` | Passkey 登记/零痕迹登录（R28/R29/R31/R32）、网页终端（R30）、Drive 浏览预览下载（R70）、网页服务与 WS/SSE（R71/R114/R115）、网页硬件同意（R72）、网页 VNC WASM RFB（R78）、审批卡片（R96）、只读诊断（R121）、临时分享只读页（R73/R93） | 视觉与 `apps/nexus-management` 不统一；临时分享不支持 SSH/VNC/原始 TCP·UDP 访客引导（C5）；缺少统一的错误与会话倒计时提示 |

### 1.2 既有 CLI-Only 能力（需收编进图形界面）

- **服务发布与撤销**（R37，`publish` / `unpublish` 含 `--proto` 与 `--env`）
- **Vault 密钥库管理**（R74 / R118，`vault put/ls/rm/rotate-needed`、授权矩阵与审计）
- **本机出口与策略配置**（R42 / R107，`exit on/off`、地域/稳定标签、`exit policy`）
- **DNS 改写过滤**（R105，`dns add/ls/rm/explain`）与 **显式 HTTP 代理调试改写**（R109，`http add/ls/rm`）
- **一键体检**（R94，`nexus doctor`）与 **计费网卡标记**（R60 / R88，`nexus iface`）
- **根密钥恢复与轮换**（R64 `recover` / R75 `rotate-root`）

### 1.3 未来实测与路线图新增 UI 需求（`A1`–`E10` + PR #72）

| 编号 | 功能域 | 关键 UI 与交互需求 |
| --- | --- | --- |
| **A1** | 管理 UI 补齐 + 无头 `nexus ui` | 路由删改、服务发布/撤销、Vault 面板、网络与出口设置（L2 变更标注“待重启生效”）；无头本地 HTTP 界面强制令牌登录 + Origin/Host 校验 + 明确与 `--agent-socket` 隔离 |
| **A2** | 远程配置体验增强 | 表单化增量规则编辑（底层仍走 `PreviewPolicy` → `ApplyPolicy`）、Android 策略到达通知与 `active_revision` 统一展示、L2 启动参数只读与待重启提示 |
| **A3** | 管理身份高可用与恢复改进 | `init` / `rotate-root` 恢复码抄写回显校验向导、**显式禁止完整恢复码存 Vault 的高危警示**、2-of-3 Shamir 分片分布状态与 `status` 恢复就绪卡片 |
| **A4** | App × 域名交叉分流 | 四层锁定优先级规则表（置顶锁定 `.internal` 与全局硬约束）、规则行新增“应用”列、遮蔽冲突审计、浏览器内置 DoH 绕过系统 DNS 的边界提醒 |
| **B3** | 物理主机归属与能力标签 | 同机多节点折叠/分组徽章（`同机 · N 节点`）、区分信任角色（Admin/Member）与运行时能力标签（`锚点`/`中继`/`网关`/`存储`/`出口`）、本机网段与端口自检说明 |
| **B5** | 动态中继池与 LAN 网关 | 独立 Signed Connectivity Config 管理 Relay 池与 Rendezvous 池（实测探活准入、`insecure` 明文提示）、`--gateway` 局域网气闸开关与 `join --via` 引导 |
| **B6** | Peer Transit（同伴转接） | 显式启用开关 + 管理授权状态（默认拒绝、Agent 禁止）、并发/带宽/总流量限额配置、可达性通告观测（普通成员最小视图 vs 管理员完整矩阵）、转接审计日志 |
| **B4** | 连通性与中继健康诊断 | 扩展 R94 `nexus doctor [--node]`：Relay/Rendezvous/Transit/Peer/DNS 分项探测、结构化 `manage events` 时间线、证据化归因（证据不足显示“原因未知/证据不足”） |
| **C5** | 分享链接支持 TCP/UDP | 分享创建向导支持 HTTP/Drive/终端/VNC/SSH/TCP·UDP；访客落地页三档体验——浏览器端到端 WASM SSH/VNC（**严禁锚点明文桥**）、桌面 CLI/`nexus://` 唤起、移动端 App 接管 |
| **C6** | Android DNS 诊断与设备级解析 | C6a：App 内 DNS 实测探针（FakeIP/上游透传/Android Private DNS DoT 853 干扰提示）；C6b：设备级 `<设备>.internal` 与多端口服务组映射视图 |
| **C7** | Android 终端会话 UI | 内嵌 `xterm.js` 常驻终端页（对接 `CtlRequest::Attach`）、移动端快捷键辅助栏（Ctrl/Alt/Tab/Esc/方向键）、多会话切换与断线自动恢复提示 |
| **C8** | Android 设备能力插件 + MCP | “我的设备能力”页：`sensors`/`camera`/`mic`/`clipboard` 插件开关、四层安全状态（Android 14+ 前台服务权限 + 名册 grant + 逐次/会话/永久同意 + 实时隐私访问指示条与 MCP 审计） |
| **D8** | daemon 系统级保活 | `nexus daemon install/uninstall/status` 守护方式展示（systemd/计划任务/launchd）、异常重启次数与自愈状态 |
| **D9** | Android 后台保活与状态准确 | 电池优化白名单检测与一键引导横幅、修复通知栏写死“已连接”为真实连接/重连/断连态、断连告警与 Always-on 恢复提示 |
| **E10** | 多出口分流与手机蜂窝出口 | 明确标注实验/计费状态；手机端蜂窝出口开关（声明流量余量、发热耗电、与平衡省电模式冲突提示）；桌面端多出口候选池与 R108 实测指标（吞吐/计费/延迟） |

---

## 2. 三端统一信息架构（IA）

### 2.1 桌面管理端（Tauri + 无头 `nexus ui`，左侧 7 大分区）

1. **总览与拓扑**：本机状态/守护方式（D8）/A3 恢复副本与分片就绪、同机归属拓扑与角色标签（B3）、Relay 池 / Rendezvous / LAN 网关 / Peer Transit 概览（B5/B6）。
2. **设备与服务**：设备详情与路径列表（R121）、已发布服务四维延迟与按需探测（R119）、一键发布/撤销服务（A1）、分享链接创建与四态管理（R73/R93/C5）、打开终端/VNC/Web。
3. **路由与分流**：A4 四层锁定优先级规则表（规则增删改/冲突审计 R100/Clash 导入与 LKG 回滚 R101）、R107 出口策略与地域约束、R108 自适应与 E10 多出口、R105 DNS 改写 + C6b 设备级多端口、R109 HTTP 调试。
4. **连接与诊断**：R106/R120 脱敏流列表与单流归因、R94 + B4 `nexus doctor [--node]` 分项体检与归因、结构化增量事件日志。
5. **跨节点管理**：R124 能力协商与 8 类观测视图、R125 + A2 版本化策略编辑/预检/离线排队/回执/回滚/L2 启动参数只读。
6. **安全与凭据**：R122 入网审批五态队列与 8 位 SAS + R123 发现迁移、R95–R99/R116–R117 Agent JIT 审批与记住裁决、R74/R118 Vault 密钥/授权矩阵/轮换清单/审计、A3 恢复校验与 2-of-3 分片。
7. **网络与系统设置**：B5 Relay 池与 Rendezvous 池配置、LAN 网关模式、B6 Peer Transit 策略与限额、本机出口与 R60 计费接口、D8 守护状态、A1 无头 Web 令牌与安全边界。

### 2.2 Android 移动端（5 底部 Tab + 右上角设置；2026-12-25 IA 重构）

> 2026-12-25 起按 `docs/design/android-primary-navigation.md` 与 `docs/feature-points/android-ia-theme-redesign.md` 落地：底栏为 **连接 / 设备 / 路由 / 安全 / 诊断** 五个一级页 + 右上角 ⚙ 设置；下文为现行归属，旧「总览 / 设备终端 / 分流规则 / 诊断 / 安全设置」双套界面描述已作废。

1. **连接**：真实 VPN 状态切换（D9）、当前网络/已保存网络/网络管理（R79/R80）、测速、快捷开关、三档电源模式（R104）、待处理提醒入口。
2. **设备**：设备与服务（R119/R121）、拓扑、内嵌终端（C7）、跨节点管理、Workspace 文件交付。
3. **路由**：应用分流（R103/R112）、规则与 DNS（R100/R101、C6a DNS 探测）、代理订阅、SOCKS5 上游、规则静态审计与路由去向解释。
4. **安全**：收件箱（审批/提问/策略变更/本机确认）、入网审批（R122）、签名审批、Vault（R74/R118）、恢复分片、手机传感器与授权（R141）。
5. **诊断**：一键体检（B4）、诊断报告、实际连接（R120）、网络连通性、DNS 解析探测、核心/连接日志。
6. **设置（右上角 ⚙）**：外观（跟随系统/日间/夜间）、后台与权限（电池保活、通知权限、系统 VPN、应用权限）、通知与唤醒（推送唤醒 R136）、工具（分享链接 R166）、帮助与关于（使用说明、版本）。

### 2.3 浏览器 WebNode 远程门户与访客分享端

1. **Passkey 零痕迹认证（W1）**：通行密钥登记/登录，明确告知 12 小时期限与关闭页面即清除所有凭据（R28/R29/R31/R32）。
2. **浏览器工作台（W2）**：顶栏常驻 `经锚点 WebNode 路径` 徽章（不冒充直连 RTT，R121），集中呈现待审批 JIT 卡片、设备与只读服务诊断、已发布 Web 服务入口（含 WS/SSE）、本机浏览器硬件三项同意开关（R72）与 Drive 工作区列表。
3. **浏览器远控与工作区（W3）**：常驻终端（R30）、浏览器原生 WASM RFB 远程桌面（R78，无锚点明文桥）、Drive 只读目录树/文本图片预览/下载（R70）。
4. **访客临时分享落地页（W4）**：展示分享范围、有效期、剩余次数与端到端加密标识；零下载浏览器直连 WASM SSH/VNC/HTTP/Drive；原始 TCP/UDP 服务展示桌面 CLI/`nexus://` 与移动端 App 接管引导（C5）。

---

## 3. 强制交互与安全真实性契约（设计红线）

所有三端页面设计与后续前端实现必须严格遵守以下 7 条不可妥协的契约：

1. **禁止伪造零值指标（R119–R121）**：未测量的 RTT、丢包、抖动、带宽或吞吐必须显示 `未测` / `未知`（虚线中性徽章）并附带 `observed_at` 采样时间；节点在线不得冒充服务健康。
2. **四维延迟严格分离（R119 / R124）**：同屏明确区分 `节点 RPC 往返`、`传输路径 RTT`、`服务建连耗时`、`HTTP 首字节（TTFB）`，并在路径切换或探测失败时分别归因。
3. **预测与实证分离（R120）**：`route explain` 的规则预测结果与已发生连接的真实流量记录必须使用不同视觉容器与明确标签区分，并标明各自生效的策略版本 `active_revision`。
4. **路由安全优先级锁定（A4 / R107）**：`.internal` 服务名解析与全局硬约束（`Reject`、R107 固定出口与地域约束）在 UI 中置于顶部锁定区块，不允许被应用级规则覆盖；失败、样本过期或未知/共享 UID 冲突时明确展示 fail-closed 阻断原因。
5. **高危变更必须本机显式确认（R125 / R95–R99 / C8 / A3）**：
   - Android 扩大 VPN 接管范围必须校验并逐项勾选显示系统 `始终开启 VPN` 与 `无 VPN 阻断` 前置条件，用户批准前保持旧版本与旧 VPN；
   - Agent JIT 审批必须展示完整 `reason`、实时倒计时、单次/限时放行与拒绝记住时长，超时只落拒绝态；
   - `init` / `rotate-root` 恢复码须经回显校验并弹出禁止存入 Vault 的风险警告；
   - C8 设备能力须直观体现四层安全状态（Android 14+ FGS 权限、名册 grant、同意级别、实时隐私访问指示条）。
6. **浏览器 WebNode 边界显式化（R121 / R78 / C5）**：浏览器页面永久标明 `经锚点 WebNode`，只读诊断不伪装成原生本机直连；VNC/SSH 临时分享强调浏览器端到端加密，严禁出现“锚点中转明文 TCP/WebSocket 桥”的误导文案。
7. **计费与实验状态透明（R60 / R104 / E10 / B5）**：计费蜂窝出口、明文 `insecure` 自建中继、L2 待重启参数、以及未部署的官方托管发现服务均须用明确的琥珀色警示标签标出。

---

## 4. 19 屏三端设计蓝图与 Stitch 项目索引

- **浅色版 Stitch 项目（主关联，已迁移 V2）**：`MIGRATED COPY of Nexus Next — Cross-Platform UI Blueprint (V0.3 → V2)`（`DESIGN_V2`）
  - 链接：https://stitch.withgoogle.com/projects/117699935736961151
  - Project ID：`projects/117699935736961151`
  - Design System Asset：`assets/canvas_node_node_assets_30acc5bf2f6a4185925ae17eb0d79852`（画布实例 `node_assets_30acc5bf2f6a4185925ae17eb0d79852`）
- **暗夜版 Stitch 项目（配套暗色毛玻璃版）**：`Nexus Next — Cross-Platform UI Blueprint (Dark Mode · V0.3 → V2)`
  - 链接：https://stitch.withgoogle.com/projects/7605134486142763498
  - Project ID：`projects/7605134486142763498`
  - Design System Asset：`assets/f27259b55a4e49aa9f91732a09ab7378`（严格对齐 [DESIGN.md](DESIGN.md) §2.2 暗色 Token，画布规范节点 `4405524006424132410`）

### 4.1 桌面管理端（Desktop，8 屏）

| 编号 | 屏幕名称 | 覆盖需求（既有 + 未来） | 核心交互与状态验证点 | 浅色 V2 Screen ID | 暗夜版 Screen ID |
| --- | --- | --- | --- | --- | --- |
| **D1** | 总览与网络拓扑 | R00/R03/R56、A3、B3、B5、B6、D8 | 同机分组徽章、能力角色标签、Relay/Transit 拓扑图、守护方式、A3 2-of-3 分片状态、L2 待重启提示 | `node_9458da187d2c49b688b84f05a849fafc` | `13847270cba14db68e13c1c964083a01` |
| **D2** | 设备、服务与分享中心 | R37/R69/R73/R93/R119/R121、A1、C5 | 四维诚实延迟（含 `未测` 态）、按需探测按钮、一键发布/撤销服务抽屉、分享四态列表与新建 TCP/SSH/VNC 分享 | `node_6dcbe69491d548cebb1827e75feedec0` | `354a7714dafb46cb9225b7e7c1bff29b` |
| **D3** | 路由、App×域名交叉分流与智能出口 | R41/R100/R101/R107/R108、A1、A4、E10 | 顶部锁定 `.internal`/全局硬约束区、App×域名交叉表（增删改+审计）、Clash 导入/LKG 回滚、R108/E10 计费标识、`route explain` 与 DoH 边界提示 | `node_04ddefcfc7194a129cc22164b26f2dd1` | `fb152a1b783a45f582fbfbe020d3fcc8` |
| **D4** | DNS 改写、设备级 `.internal` 与 HTTP 调试 | R105、R109、C6b | DNS 改写/拦截/放行规则与 `dns explain`、`<设备>.internal` 多端口映射、HTTP Map Local/故障注入规则 | `node_9b15a613987946909da0239a456e55bc` | `bfe655bb294b4de68cea1acaa5d58ff1` |
| **D5** | 实时连接归因与连通性体检（Doctor） | R94/R106/R120、B4 | 脱敏流列表+单流归因详情、R94+B4 `doctor [--node]` 分项探测（含 `原因未知/证据不足` 态）、`manage events` 增量日志 | `node_6e9cff6ea5db47f0b91718f38a07230b` | `dd965c3960c543c4bb9dcc0c15c9de4a` |
| **D6** | 跨节点管理与版本化策略下发 | R124/R125、A2 | 目标能力矩阵、8 视图遥测、`active_revision` 对比、表单化增量编辑、预检 `PreviewPolicy`、离线排队、回执与回滚、L2 参数只读 | `node_41634e71aa7b4351959de10f0dab6df7` | `1f29a40c778e4605b668cb44067e9e20` |
| **D7** | 安全、审批、Vault 与恢复中心 | R64/R74/R75/R95–R99/R116–R118/R122–R123、A1、A3 | 入网五态队列+8位 SAS+发现迁移、JIT 审批倒计时/理由/记住拒绝、Vault 授权矩阵与轮换清单、A3 恢复码回显校验与禁止入 Vault 警示 | `node_84ecb468fcc346ee884fa859e3cc049b` | `8fd837fea4924089b2a9ae50a3398b1f` |
| **D8** | 网络基建与系统设置 | R60、A1、B5、B6、D8 | Relay 池与 Rendezvous 池（探活准入/`insecure` 警示）、LAN 网关、Peer Transit 显式开关与限额审计、本机出口与计费接口、守护安装、无头 `nexus ui` 令牌安全区 | `node_53a5d8d0cf184dde91d89ce2628f116b` | `fad576537dac47f4b9dca12054755dd8` |

### 4.2 Android 移动端（Mobile，7 屏）

| 编号 | 屏幕名称 | 覆盖需求（既有 + 未来） | 核心交互与状态验证点 | 浅色 V2 Screen ID | 暗夜版 Screen ID |
| --- | --- | --- | --- | --- | --- |
| **M1** | 移动首页总览与 VPN 管控 | R46/R79/R80/R104、B3、D9 | 真实 VPN 连接/重连态（修写死“已连接”）、电池优化白名单引导横幅、三档电源模式、应用内入网短码/二维码、待处理审批与策略角标 | `node_632d055323f64fb6835aa327f14f7d97` | `254277264c2b4459aca478ec168155bf` |
| **M2** | 设备、服务与移动常驻终端 | R04–R08/R66/R119/R121、C7 | 设备路径与服务检查卡片、C7 内嵌 `xterm.js` 常驻终端会话、移动端快捷键栏（Ctrl/Tab/Esc/方向键）、多会话切换与断线接回状态 | `node_163ce856187d4c1787cd7c9ae40bac41` | `18e31b827c544429b827c137a07aac45` |
| **M3** | 应用分流、App×域名规则与 DNS | R101/R103/R112、A4、C6a、E10 | 应用绕过（锁定 Nexus 自身）、按应用出口 + A4 应用内域名规则（含 DoH 提示）、Clash 导入/LKG 回滚、C6a DNS 解析探针（含 DoT 853 提示）、E10 蜂窝出口计费/功耗警示 | `node_6ca00133a92f4e5092e98e3aff47c2cf` | `2dbcd45ff9324fe1bfeb14db93b6e426` |
| **M4** | 移动连接归因、体检与日志 | R94/R106/R120、B4 | 脱敏连接流归因卡片、B4 链路/中继/DNS 体检归因、策略应用事件与核心日志跟随（`390px` 竖屏版） | `node_0552a65f093c423bb78f8e10df7c25e1` | `e0dd5ddfdb404ba882859c1ce1221810` |
| **M5** | 远程策略状态与 VPN 重建本机确认 | R125、A2 | 当前生效 `active_revision` 与发布来源卡片、底部弹出的高危 VPN 重建确认抽屉（校验 `始终开启 VPN` + `无 VPN 阻断`、变更摘要、批准/拒绝回执） | `node_05951e9fc0a54c8097372744d9c5a5fd` | `deb66cf9eb384114bed7316d12266e14` |
| **M6** | 我的设备能力插件与 MCP 暴露 | R72/R76、C8 | `sensors`/`camera`/`mic`/`clipboard` 插件列表与开关、Android 14+ 前台服务权限状态、名册 `cap.*` 授权、逐次/会话/永久三档同意、实时隐私访问指示条与 MCP 审计 | `node_73a6fc1606554dbfb13ce7788cf51854` | `c108c5e49bcd42d190c1d9777f7772d9` |
| **M7** | 移动安全审批与系统设置 | R74/R96/R122–R123、D9 | R122 入网审批、R96 Agent JIT 审批卡片（同步展示系统通知栏快捷裁决态）、Vault 只读查看、电池保活/Always-on VPN/自建发现服务设置 | `node_f0dd8647a1a24096b967173afc085678` | `9d64fcc0c56547eea3021fa172afc595` |

### 4.3 浏览器 WebNode 远程门户与访客分享端（Web & Guest，4 屏）

| 编号 | 屏幕名称 | 覆盖需求（既有 + 未来） | 核心交互与状态验证点 | 浅色 V2 Screen ID | 暗夜版 Screen ID |
| --- | --- | --- | --- | --- | --- |
| **W1** | Passkey 零痕迹登录与登记 | R28/R29/R31/R32 | 通行密钥登录与登记双态、12 小时会话期限、关闭即清除凭据提示、浏览器授权边界说明 | `node_5440e6cd00a74d5d91f225f1839ea181` | `24965f90b9f74b7db993cba49340ae2c` |
| **W2** | 浏览器 WebNode 工作台 | R70/R71/R72/R96/R114–R115/R121 | 顶部醒目 `经锚点 WebNode 路径` 标识、待审批 Agent 卡片倒计时、设备与只读服务诊断、Web 服务列表、浏览器三项硬件同意开关与实时占用提示、Drive 入口 | `node_80b830202fe34e988991d7c3f82efbe3` | `db8a074f2c6b46f0a48bd7c5fdbe41a4` |
| **W3** | 浏览器远控与 Drive 工作区 | R30/R70/R78 | 浏览器常驻终端 / 原生 WASM RFB 远程桌面画布（标明端到端加密、无锚点桥、密码认证栏）/ Drive 只读目录树与文本图片预览下载 | `node_45b713b65f08442fa92ab4e72d005669` | `98491f0e3dfc4ac3b3b4545c78c9494f` |
| **W4** | 临时分享访客落地页（三档体验） | R73/R93、C5 | 只读分享有效期/剩余次数/端到端加密标识；零下载 WASM SSH/VNC/HTTP/Drive 入口；原始 TCP/UDP 服务展示桌面 CLI/`nexus://` 唤起与移动端 App 接管卡片 | `node_399bd6101f1d4088afbd3a646308f125` | `d42d9b8ace9448bf8b83e0fa3265226a` |
