# nexus-next 实测需求收集与现状对照（2026-11/12）

> **定位与基线说明**
> - 本文档整理自多节点真实网络（云端沙箱、国内 VPS、海外 VPS、Windows 主机、Android 手机、锚点机）在 `v0.2.0` → `v0.3.0` 期间的端到端实测反馈，**仅作需求收集与差距对照记录，不作为权威需求定义**。
> - 权威需求定义、稳定 `Rxx` 编号与实现状态以 [FEATURES.md](../FEATURES.md) 为准，验收快照见 [docs/requirements-matrix.md](requirements-matrix.md)。按 [AGENTS.md](../AGENTS.md) 规约，**任何条目在进入开发前，须先并入既有 `Rxx` 或在 `FEATURES.md` 新增 `R126+` 行为定义与 `docs/feature-points/` 验收标准**。
> - 现状核对基线：`main@06ed89e`（`v0.3.0` 已合入 PR #65 / #67 / #69 / #70 / #71；开放中 [PR #72](https://github.com/medivhc/nexus-next/pull/72) 正在定稿 `docs/design-relay-mesh.md`）。个人测试环境中的公网 IP、域名与设备名均已脱敏为占位符；与本仓库无关的第三方运维记录（原 E12）已移除。

---

## 现状与 R 编号映射总览

保留原讨论编号（`A1`–`E11`）以便与既有设计稿及讨论记录对应；部分条目在 `v0.3.0` 中已实现或进入设计评审，下文只保留真实剩余缺口。

| 原编号 | 主题 | 关联 R / Issue / PR | 当前状态（`main@06ed89e`） | 真实剩余缺口 / 下一步 |
| --- | --- | --- | --- | --- |
| A1 | 本地管理 UI 补齐与无头入口 | R121、R124–R125、R157、R158 / [#62](https://github.com/medivhc/nexus-next/issues/62) / PR #65、#71 | **已实现**（规则删改、服务发布/撤销、DNS、Vault、网络参数页；带一次性令牌的 `nexus ui`） | Tauri / Android 外壳与 `ssh -L` 远程访问验收；发布工作流在 runner 上实跑（第四批已改为发布包附带页面、Vault 可新增授权、Stitch 稿已补登记） |
| A2 | 远程配置查看与下发增强 | R124–R125 / [#43](https://github.com/medivhc/nexus-next/issues/43)、[#62](https://github.com/medivhc/nexus-next/issues/62) / PR #71 | **已实现**（R124–R125、R152–R154） | Android 外壳 redroid 回归与真机通知验收 |
| A3 | 管理身份高可用与 `init` 恢复改进 | R64、R75、R144、R145、R162 | **已实现**（R144–R145；R162 门限分片，协议 19.19；R165 管理界面恢复分片页） | 不做备用管理员（见 R162 设计取舍）；用分片接管只在命令行 |
| A4 | 规则引擎交叉匹配（App × 域名） | R41、R107、R112、R125、R150–R151 | **已实现**（R150–R151，协议 19.13） | Linux netns 受管服务真实接管、Android 真机验收 |
| B3 | 物理主机归属与运行时能力标签 | R03、R124、R148、R149 | **已实现**（R148–R149，观测出口待后续） | 动态 IP/同机信息/能力标签放节点自述或 R124 诊断观测，不塞入签名名册 |
| B5 | 动态中继池与内网网关模式 | [design-relay-mesh.md](design-relay-mesh.md)、[PR #72](https://github.com/medivhc/nexus-next/pull/72) | **设计评审中** | 以 PR #72 规范为准（独立 Signed Connectivity Config + Relay 准入认证 + mDNS 新 crate） |
| B6 | Peer Transit（同伴转接） | [design-relay-mesh.md](design-relay-mesh.md)、[PR #72](https://github.com/medivhc/nexus-next/pull/72) | **设计评审中** | 以 PR #72 规范为准（显式启用 + 授权、≤2 跳、端到端加密、审计与资源限额） |
| B4 | 连通性与中继健康诊断 | R94、R124 / [PR #72](https://github.com/medivhc/nexus-next/pull/72) | **基础已实现**（R94），增强项评审中 | 在 `nexus doctor`（R94）基础上增量扩展中继/rendezvous 探测、远端诊断与归因 |
| C5 | 分享链接支持 TCP/UDP 服务 | R73、R78、R160、R161、R164、R166 | **TCP 已实现**（R160 浏览器 VNC 只读/可操作、R161 `nexus connect --share` 与三档落地页，协议 19.18；R164 浏览器内端到端 SSH 终端，未改协议） | Android App 承接分享链接由 R166 实现（单独进程的访客 WebView，未改协议）；UDP 服务分享为后续需求 |
| C6 | Android DNS 诊断与设备级解析 | R43、R46、R105、R155 / [#43](https://github.com/medivhc/nexus-next/issues/43) | C6a **已实现**（R155）；C6b **已实现**（R159，多端口服务组；真机待验） | C6b：`<设备>.internal` 稳定地址与多端口服务；C6a 真机验收 |
| C7 | Android App 终端会话 UI | R04–R08、R30、R66、R156 | **已实现**（R156，管理界面终端标签） | Android 外壳 redroid 回归与真机验收 |
| C8 | Android 设备能力发布（插件化 + MCP） | R72、R76、R141 | **部分已实现**：R141 拍照、短录音、单次定位按次借给 agent（MCP 工具、`sensor.*` 授权、手机本地逐项开放、每次单次放行、camera/microphone/location 前台服务类型）；AOSP 用例交 CI、真机 `NOT_RUN` | 剪贴板、其他传感器与插件化接口仍待立项 |
| D8 | daemon 系统级保活安装 | R146 | **已实现**（真机待验） | 避开已占用的 `nexus service`（R119），采用 `nexus daemon install/uninstall/status` |
| D9 | Android 后台保活与 VPN 状态准确展示 | R104、R143、R147 / [#43](https://github.com/medivhc/nexus-next/issues/43) | **已实现**（R143 电池引导、R147 状态/重连/自启；真机待验） | 电池优化白名单引导、自动重连、修复通知栏写死“已连接”、真机 OEM 验收 |
| E10 | 多出口分流与手机蜂窝出口 | R104、R107、R108 / [#47](https://github.com/medivhc/nexus-next/issues/47) | 暂缓 | 明确需 `Network.bindSocket` + 扩展 R108 吞吐/计费/UDP 维度 |
| E11 | 大陆访客侧分享链接可达性 | — | 运维部署待办 | 更换可达的锚点域名/入口节点后部署验证 |

---

## A. 配置与管控类

### A1. 本地管理 UI 补齐与无头入口
**现状核对（`v0.3.0`）**：
- 跨平台 React 管理界面已落地于 `apps/nexus-management/`（R121、R124–R125，PR #65 / #67 / #71），以 **Tauri 桌面窗口**（Linux/Windows）与 **Android `ManagementActivity` 内嵌 WebView** 两种形态运行，通过白名单管理接口 `crates/nexus-cli/src/management.rs`（`management::Request`）访问本机 daemon（而非复用 `web/` 锚点门户，也不直接暴露原始 `CtlRequest` 全集）。
- 当前已提供 5 个标签页：**设备与服务**、**跨节点管理**、**入网审批**、**实际连接**、**规则诊断**（含 `RouteEditor` 规则预览/新增/冲突检查/LKG 回滚）；Android 原生 `MainActivity` 另有 4 个 Tab（首页含 VPN/电源模式/入网/进入管理页按钮、应用分流、规则导入与回滚、诊断与日志）。

**剩余真实缺口**：
1. **管理面板功能补齐**（基于现有 `apps/nexus-management/` 与白名单 `management::Request` 增量扩展）：
   - 路由页：补齐已有规则的**删除与编辑**（当前 `RouteEditor.tsx` 仅支持新增、审计与回滚，尚未接入 `RouteRm`）；
   - 服务页：支持本机服务一键发布/撤销（含 `--proto` 与 `--env`）；
   - Vault 页：条目列表、授权矩阵、轮换清单与取用审计；
   - 网络页：relay / rendezvous / 锚点 / 本机出口开关配置；涉及 daemon 启动参数的 L2 变更标注“需重启生效”。
**进展（R157、R158，分支 `b3-a1`）**：规则编辑（预览差异 → 比较并替换 → LKG 回滚）、Vault 页（元数据/授权矩阵/需轮换/取用审计，只能收窄授权，删除与撤销需输入条目名）、网络参数页（锚点、本机出口、启动参数标“需重启生效”）与无头 `nexus ui` 已实现，验收见 [功能点](feature-points/management-ui-completion.md)。服务发布/撤销与 DNS 面板此前已在 `main`。

**进展（第四批收尾，分支 `b4-d`）**：Vault 页去掉“只能收窄”——管理设备可给已有条目新增授权设备（确认框列出将获得访问权的设备、再输入条目名，本机解开后重新加密推送，审计记录授权变更；成员设备只读、agent 拒绝）；Linux/macOS/Windows 发布包附带 `nexus ui` 的页面目录 `management/`，`tools/check_release_layout.py` 检查布局与 `nexus ui` 查找；D3/D7/D8 Stitch 稿已在统一设计系统下补登记。

2. **无头主机本地 Web 入口（`nexus ui` / `daemon --ui`）**：
   - 解决无桌面环境或未安装 Tauri 运行时的主机无法通过图形界面配置的问题。
   - **安全红线**：监听 `127.0.0.1:<port>` 的本地 HTTP 界面**绝不可裸奔免鉴权**——必须强制启用每次启动生成的随机访问令牌（或登录凭据）、严格的 `Host`/`Origin` 校验（防范 DNS Rebinding 与 CSRF），并保持与 `--agent-socket` 的权限隔离（R16），防止同机低权限进程或 agent 越权调用管理接口。

### A2. 远程配置查看与下发增强（管理节点 ↔ Linux / Android）
**现状核对（`v0.3.0`）**：
- **读写双向的远程管理闭环已由 R124/R125（PR #71）实现**，具体包括：
  - 类型化 RPC（`crates/nexus-wire/src/management.rs::ManagedRequest`）：`GetCapabilities`、`GetState`、`GetEvents`、`RunProbe`、`GetPolicy`、`PreviewPolicy`、`ApplyPolicy`、`GetPolicyOperation`、`PullPolicy`、`ReportPolicyOperation`；
  - CLI 入口（`crates/nexus-cli/src/managed_cli.rs`）：`nexus manage capabilities/state/events/probe/policy/preview/apply/operation/pending/confirm/grant/revoke/grants`；
  - UI 入口：`apps/nexus-management/src/ManagedNode.tsx`（含离线排队补发、版本对比回执、回滚与 Android 本机 VPN 重建确认）；
  - 验收覆盖：`PASS(sim)`、`PASS(real)`、`PASS(netns)`、`PASS(redroid)`、`PASS(chromium)`（见 [remote-node-management.md](feature-points/remote-node-management.md)；Android 真机切网与 OEM 后台仍为 `NOT_RUN(real-device)`）。
- **架构收敛说明**：R124/R125 采用**目标设备主权 + 独立管理 RPC + 细粒度 scope 授权（`nexus manage grant`）+ 单一版本化快照 `active_revision`**，不再把路由配置塞入全网广播的 `Roster`，也不引入 `config-pushed.bin` 与 `config-local.toml` 双层覆盖，避免策略权威分裂与越权下发。

**剩余真实缺口**：
1. **CLI 增量快捷语法糖**：当前 `nexus manage preview/apply` 需手工编辑完整策略 JSON 并分步提交；后续可提供面向单条规则的快捷子命令（内部仍走读取当前快照 → 合并候选 → `PreviewPolicy` → `ApplyPolicy` 事务流，不绕过预检、版本并发检查与本机确认）。
2. **Android 端感知体验**：远程策略到达或需本机确认重建 VPN 时提供系统通知栏轻提示（可关闭），并在原生首页/应用分流页统一呈现当前生效的 `active_revision` 与管理来源。
3. **L2 启动参数可观测**：在 R124 只读状态中补充 daemon 启动参数（relay/rendezvous/tun/proxy 等）及“待重启生效”标记（仅观测或按单独需求授权，不混入 `PolicyConfig` 热更新事务）。

### A3. 管理身份高可用 + `init` 恢复流程改进
**背景与现状**：管理设备持有 `root_key`（全网唯一），失联时管理平面冻结（现有成员数据面不受影响，但无法批准/撤销设备、签发凭据或修改 Vault 授权）。现有相关能力：**R64**（`nexus recover` 使用建网恢复码接管管理身份）与 **R75**（`nexus rotate-root` 双重签名平滑轮换根密钥并生成新恢复码）。但当前 `nexus init` 仍为一次性打印恢复码（`crates/nexus-cli/src/lib.rs`），缺少防误丢校验；且若把完整恢复码存入 Vault，会导致“单台被授权设备失陷”升级为“全网失陷”。

**改进方向**：
1. **`init` / `rotate-root` 恢复流程改进**（小改，优先）：交互式生成恢复码后增加**抄写回显校验**（支持非交互自动化模式显式 opt-out，守住 R20），强制引导带外离线保存（打印/密码管理器）。**默认禁止将完整恢复码存入 Vault**，维持根信任锚与数据面的故障域隔离。
2. **管理身份高可用**（中长期，涉及信任模型变更）：`root_key` 门限分片恢复（如 2-of-3 Shamir 分片，分布于不同故障域设备）或备用管理员机制。硬约束：任何单台设备失陷不得独自重建管理身份。
3. **恢复就绪可观测**（随 1 顺手落地）：`nexus status` 在管理设备上显示恢复副本确认状态 / 分片就位数量。

> **进展**：第 1、3 项由 R144–R145 实现；第 2 项由 R162 实现（见 [需求与验收](feature-points/recovery-shares.md)）：管理设备 `nexus recovery shares create` 把根密钥种子做 k-of-n（默认 2-of-3）Shamir 分片（审过的 `blahaj` 库），每片只对接收设备加密、不进 Vault；管理设备失联时任一设备 `nexus recover --from-shares` 收集，每片要持片设备主人本机 `release`（带审计），收齐后接管并同一步轮换根作废全部旧分片；agent 与网页登录不能读取或放出分片；`nexus status` 显示“已确认放置 p/n 片（还原需要 k 片）”。没有采用备用管理员（单台失陷即全网失陷，且要改名册签名格式）。管理界面卡片由 R165 实现（见 [需求与验收](feature-points/recovery-shares-ui.md)）：「安全与凭据 → 恢复分片」页显示就位与在线情况、确认后分发、持片设备主人核对后放片或拒绝；用分片接管仍只在命令行。

### A4. 规则引擎交叉匹配：App × 域名（按应用内的域名分流）
**背景与现状（`v0.3.0`）**：
实测典型诉求是“手机浏览器访问特定域名走指定出口，该浏览器其他流量直连，同时不影响其他 App 访问该域名”。核对现有实现（`crates/nexus-wire/src/management.rs::PolicyConfig`、`crates/nexus-net-core/src/lib.rs` 的 `route` 模块与 `crates/nexus-runtime/src/managed_policy.rs::managed_route_decision`）：
- `routes` 仅支持全局 `Matcher::{Domain, Cidr, DomainExact}`，无法限定应用；
- `app_routes` 仅支持整应用粒度的 `AppSelector::{AndroidPackage, LinuxService}` → `AppAction::{Route, BypassCapture}`，无法在应用内再按域名/CIDR 细分。

**设计约束与实施要点**：
1. **严格维持安全优先级（红线）**：现行 `managed_route_decision` 明确要求 **`.internal` 与全局硬约束（`Reject`、R107 `Policy` 固定出口/地域约束）优先于应用级规则**。扩展交叉匹配时必须保持四层清晰优先级且写进文档：
   1. `.internal` 服务解析与全局硬约束（`Reject` / R107 固定出口与地域约束，不得被应用规则绕过）；
   2. App × 域名/CIDR 交叉规则（同一维度内第一条匹配生效）；
   3. 该 App 的 `app_routes` 默认动作（整应用兜底）；
   4. 其余全局 `routes` → 默认 `Direct`。
2. **存盘与线协议向后兼容**：`crates/nexus-net-core/src/lib.rs` 中的 `route::Rule` 与 `route::Matcher` 使用无自描述字段名的 `postcard` 位置编码存盘与传输，**不得直接向 `route::Rule` 结构体追加字段**（会破坏旧存盘与相邻版本互通 R65）。应在 `PolicyConfig` 中新增独立可选字段（或扩展 `AppAction` 的向后兼容版本化表示），并接入 R125 能力声明与 `PreviewPolicy` 预检。
3. **平台与 DNS 前提（需写入验收边界）**：
   - Android 依赖 Android 10+ 的 `ConnectivityManager.getConnectionOwnerUid`（R112 已有）与 `fullCapture` 接管；未知/共享 UID 冲突仍 fail-closed 拒绝；
   - 域名匹配依赖系统 DNS 经 `198.18.0.2` 分配 FakeIP（当前 AAAA 返回空，仅 A 分配 FakeIP）；`crates/nexus-cli/src/tun.rs` 已阻断 853 端口 DoT，但**若目标浏览器自身启用了内置 DoH（HTTPS/443），域名不会经过 `198.18.0.2`**，客户端只能看到目标 IP 而无法按域名命中。验收与手册须明确该边界。
4. **CLI / UI**：补充规则预览、冲突审计（扩展 R100 `route audit` 覆盖交叉规则遮蔽）与管理页规则列表的“应用”列。

**验收目标**：受控环境下，指定 App（Android 包名或 Linux 受管服务）访问目标域名走指定出口，访问其他域名直连，其他 App 访问同一域名不受影响，且无法绕过全局 `Reject` 与 R107 出口约束。

---

## B. 节点与拓扑透明化、连通性自愈

### B3. 节点物理主机归属与运行时能力标签
**背景**：实测中多次误判源于运行时元数据不透明——例如 `198.18.x.x` 误判为 Clash fake-ip（实为 Nexus TUN 默认网段）；同一台物理主机运行多个 daemon（锚点、自建发现服务、普通成员）时无法从 `nexus ls` 分辨同机关系。

**架构修正与说明**：
- **不将动态信息写入签名名册**：`crates/nexus-core-proto/src/roster.rs` 中的 `Roster` 由根密钥签名，适合保存低频信任身份与授权角色（`DeviceRole::{Admin, Member}`）。公网出口 IP 随网络切换高频变动，硬件指纹在 Android 非 root 与容器环境下亦不可稳定采集（Android 10+ 无法读 `/etc/machine-id` 或序列号）。
- **改由节点自述与 R124 诊断状态上报**：
  - 节点上报可选的同机归属标识（Linux 哈希化 `machine-id` / 手工 `--host-group` 标签；不可得时标明未知，不伪造）及带 `observed_at` 采样时间的观测出口信息；
  - 区分“信任角色（Admin / Member）”与“运行时能力标签（`anchor` / `relay` / `gateway` / `storage` / `exit`）”，`nexus ls` 与管理页据此展示同机提示与角色徽章；
  - `nexus status` 增加本机网段（如 TUN `198.18.0.0/16` 与 DNS `198.18.0.2`）与监听端口自检说明，减少排查歧义。

### B5. 动态中继池 + 内网网关模式
> **权威设计稿**：见 [docs/design-relay-mesh.md](design-relay-mesh.md) 及评审中的 [PR #72](https://github.com/medivhc/nexus-next/pull/72)（本节仅作索引与事实对齐，不另起一套平行规格）。

**核心方向与已核实的技术边界**：
1. **配置载体分离**：Relay Pool 与 Rendezvous Pool 分离，由管理员签发独立的 **Signed Connectivity Config** 分发，不与 `Roster` 身份签名耦合；候选须经管理节点通过 R124 通道实测（TCP/TLS 握手、分配检查与真实转发探测）通过后方可入池。
2. **中继选路分层**：`RelayMap` 内部 home-relay 选择与故障重选交由 iroh 管理；R108 滞回（改善 ≥15% 且驻留 ≥30s，当前路径失效立即切换）仅负责 Direct / Relay / Transit 跨路径类型选择，避免双层选择器冲突。
3. **两项工程前置（修正早期“开箱即用”误判）**：
   - **中继准入认证（Relay Admission）**：仓库虽已启用 `iroh-relay` `server` 特性（`Cargo.toml`），但当前 `crates/nexus-cli/src/anchor.rs` 的中继仅限速、无成员身份校验；实现“仅允许名册内成员使用转发、防公网白嫖”需要自建认证/准入控制层。
   - **局域网发现（LAN Gateway）**：仓库 vendored `iroh 1.4.1`（`vendor/iroh/Cargo.toml`）**并无** `discovery-local-network` feature；mDNS 已拆为独立外部 crate `iroh-mdns-address-lookup`（尚未引入，引入须通过 `tools/check.py` 的依赖与许可证门禁）。且 LAN Gateway 仅提供局域网发现与受控 LAN Relay，不自动等同于公网出口（Exit Gateway），不得把私有 LAN 地址发布为全网公网候选。

### B6. Peer Transit（同伴转接）
> **权威设计稿**：见 [docs/design-relay-mesh.md](design-relay-mesh.md) 及评审中的 [PR #72](https://github.com/medivhc/nexus-next/pull/72)。

**核心要点与待收敛点**：
- 当 A 无法直连 C 且 Relay 池不可用时，经同一网络中获准的共同在线邻居 B 发起 `TransitDial`（最多 1 个中间节点、≤2 跳，禁止多跳链）。
- **端到端加密与审计**：A↔C 在转接管道内以各自 `NodeId` 密钥端到端握手加密，B 仅见密文与必要元数据并记入本机 audit；连接绑定短期 `Transit Capability` 与并发/带宽/流量上限。
- **权限与默认策略（注意当前分支差异）**：`main` 上旧版 `design-relay-mesh.md` §8.3 曾记录“名册成员默认允许”，而 **PR #72 §6.3 已收敛为“节点成为 Transit 服务须本机明确启用 + 管理策略授权（默认拒绝），Agent 凭据一律禁止发起或承担转接”**；实施前以 PR #72 合入定稿为准。
- **可达性通告（Reachability Advertisement）**：仅通告由实际活跃连接背书的可达路径（签名 + 有效期 + ≥30s 周期）；成员只接收最小相关候选集，完整可达性矩阵仅向具备管理诊断权限的设备开放。
- **性能预算（诚实基线）**：A 加密 → B 解密/用户态拷贝/重加密 → C 解密，比单跳直连多一次 AEAD 与用户态拷贝（~µs/包量级），作为兜底路径在 SSH/常规串流场景可接受，代价集中在转接节点 CPU 与带宽。

### B4. 连通性与中继健康诊断（扩展 R94 `nexus doctor`）
> **权威设计稿**：见 [PR #72](https://github.com/medivhc/nexus-next/pull/72) §8。

**现状核对**：`crates/nexus-cli/src/doctor.rs` 已实现 **R94 一键体检**（覆盖本机 daemon、已知设备在线状态、直连/中继多路径、版本兼容与 `.internal` 路由检查）。

**增量扩展范围**：
- 在现有 `nexus doctor` 上增加 `--node <device>`（经 R124 诊断通道读取远端，遵守 Management Scope 授权），并新增 `nexus relay probe` / `nexus rendezvous probe`；
- 扩展探测维度：逐候选 Relay（TCP/TLS 握手、分配、真实转发探测、home 状态）、Rendezvous/pkarr 可达与记录有效期、Peer 近期丢包/成功率、Peer Transit 授权与限额、`.internal` 与 pkarr DNS；
- 扩展 `manage events` 结构化事件（`relay.home.changed`、`relay.candidate.unhealthy`、`rendezvous.unreachable`、`transit.*`、`path.changed` 等）；
- 归因原则：给出有证据支持的归因（本机网络 / Rendezvous / Relay / 直连 / Transit 未授权 / 对端无响应），证据不足时明确显示“原因未知 / 证据不足”，**不得仅凭单次失败断言远端宕机**。

---

## C. 服务与访问类

### C5. 分享链接支持 TCP/UDP 服务（SSH、VNC、串流、数据库）
> **进展**：TCP 部分由 R160、R161 实现（见 [需求与验收](feature-points/share-tcp-services.md)）：VNC 浏览器直连（默认只读，分享设备拦下输入）、桌面 `nexus connect --share` 以分享链接为唯一凭据、三档落地页、管理界面新建服务分享（第四批起点“创建分享”后先确认范围、只读与否、有效期、次数上限与“链接即凭据”，确认后才创建）。选择复制 CLI 命令而不注册 `nexus://`。网页 SSH 终端由 R164 实现（见 [需求与验收](feature-points/share-ssh-terminal.md)）：SSH 客户端（russh 编到 WebAssembly，按需加载）在访客浏览器里运行，经端到端加密连接直达分享设备的 SSH 服务，显示主机密钥指纹供核对，凭据只在浏览器内存。Android App 承接分享由 R166 实现（见 [需求与验收](feature-points/share-android-app.md)）：`nexus://share`、系统分享与应用内粘贴进入，确认“链接即凭据”后在单独 `:guest` 进程的 WebView 里打开同一个访客页（不加载核心库、不用本机身份）；未另做原生访客客户端与进程内转发。UDP 分享仍待做。

**背景**：`nexus share create`（R73）目前仅支持 Drive 文件/目录、`--proto http` 服务与只读终端观看；而登录后的网页节点已实现 **R78 浏览器看 VNC**（`web/desktop.mjs`：由浏览器 WASM WebNode 直接走端到端加密 iroh QUIC 说 RFB，**不依赖 noVNC，也不经锚点做 WebSocket→TCP 桥接**）。

**三档访客体验（严格保持端到端加密，不引入锚点明文桥）**：
1. **纯浏览器档（零下载）**：延续 **R78** 的浏览器 WASM WebNode 端到端加密架构——将现有网页 VNC 扩展支持临时分享凭证（只读或按分享授权），并按同一模式在浏览器 WASM/JS 侧支持 SSH 网页终端（如 `xterm.js` + WASM SSH 客户端）与网页服务。**禁止在锚点提供明文 WebSocket→TCP 桥**，避免破坏端到端加密与最小信任边界。
2. **agent 凭据档（桌面原始 TCP/UDP）**：复用现有 `nexus agent issue --grant 'svc.connect@...'` + `NEXUS_AGENT=... nexus connect <设备>/<服务> --listen`（最小权限 + TTL + 可 revoke）。补齐分享落地页引导：通过自定义协议（如 `nexus://`）或明确复制命令引导本机 CLI 连接（避免依赖易受浏览器 PNA/混合内容拦截的 localhost 无鉴权探活），未安装时引导下载同一份标准安装包。
3. **手机档（App 统一客户端）**：受 Android W^X 与 iOS 限制，不另做独立 helper 二进制，由 Nexus App 统一承接分享链接确认、凭证隔离存储与进程内 VPN/转发。

### C6. Android VPN 的 DNS 诊断闭环与设备级 `.internal` 解析
**实测根因澄清**：
- 原实测中 Moonlight 解析 `<win-host>.internal`（两段式域名）报 no address，**并非仅仅因为节点离线**——核对 `crates/nexus-net-core/src/lib.rs::route::decide` 与 `crates/nexus-runtime/src/lib.rs::answer_dns`，当前仅支持三段式 `<服务>.<设备>.internal`，两段式 `<设备>.internal` 无论节点在线与否都会被判定为 `BadInternalName` 并直接返回 `NXDOMAIN`（[FEATURES.md](../FEATURES.md) R43 也注明“设备的稳定地址待按设备访问时再做”）。
- 此外，`answer_dns` 已实现非接管域名调用 `self.system.resolve` 透传上游（解析失败返回 `NXDOMAIN`/`SERVFAIL`，并非静默丢弃）；但 Android 若启用系统 Private DNS（DoT 853）可能在非全接管模式下绕过 `198.18.0.2`，且 `.internal` 的 AAAA 查询目前返回空记录。

**拆分为两项清晰需求**：
1. **C6a — Android VPN DNS 闭环与诊断**：在现有 Android 诊断页补充真实的 DNS 解析探测入口（区分 `.internal` FakeIP 分配、上游透传结果、Private DNS 干扰提示），并在红蓝/模拟器及真机上端到端验证普通 App 访问 `<服务>.<设备>.internal`。
2. **C6b — 设备级稳定虚拟地址 / 多端口服务（已实现：R159，见 [需求与验收](feature-points/device-port-groups.md)；Android 真机与真实 Moonlight 串流待验）**：支持类似 Sunshine/Moonlight 这类单主机多端口（TCP+UDP）协议的访问模型——明确是否引入 `<设备>.internal` 设备级虚拟地址映射，或支持多端口服务组发布，同时守住服务级授权与审计边界（不得退化为无授权全端口裸放行）。

### C7. Android App 终端会话 UI
**背景**：核心网络层完整支持常驻终端会话（R04–R08、R66），但 Android App 目前无交互终端界面，手机端管理设备需额外安装 Termux。
*(注：原稿标注“补 M3.6”不准确，M3.6 仅定义 R46 单 VPN 内网+出口共存。)*

**说明**：在现有 `ManagementActivity` 的严格 CSP WebView 架构下新增终端标签页，复用仓库 `web/` 已用于 R30 的 `xterm.js` 终端渲染层，经本机桥接调用 daemon 的 `CtlRequest::Attach` / `SessionList` / `SessionKill`（无需 Android 本地 PTY/JNI PTY，终端 PTY 位于远端目标设备），并与 A1 的管理界面统一维护。

### C8. Android 设备能力发布——插件化 + MCP 暴露（摄像头/麦克风/传感器/剪贴板）
**背景**：网页节点已实现基础硬件能力发布（R72：摄像头/麦克风/位置，逐项同意）；Android App 作为原生设备持有者，可将传感器/摄像头/麦克风/剪贴板以统一授权模型同时暴露为 Nexus 服务与 MCP 工具（复用 R76 `nexus mcp` 与 agent 凭据/即时审批）。

**状态**：第一阶段已立为 R141 并实现（拍照、短录音、单次定位；见 [agent-phone.md「R141 实现」](feature-points/agent-phone.md#r141-实现手机传感器协议-1924)）。
逐次同意只保留“每次弹窗”一档（R141 不允许会话记住或永久放行）；剪贴板与插件化接口未做。

**架构要点（大需求，实施前须拆分为阶段性 R 编号）**：
- **① 设备端插件接口**：`CapabilityProvider`（Rust trait + JNI 注册），内置 `sensors` / `camera` / `mic` / `clipboard`，核心仅持接口与授权框架，能力按需启用。
- **② 同一授权两种出口**：
  - Nexus 服务形态（端到端加密 RPC 流，不经锚点）；
  - MCP 工具形态（如 `device_sensors_read` / `device_camera_snap` / `device_clipboard_get`），直接复用 `nexus mcp` + agent grant + R95–R99 即时审批与审计。
- **③ 四层安全模型（核心内置，不可插件化绕过）**：
  1. Android 运行时权限 + Android 14+ 对应前台服务类型声明（`camera` / `microphone` / `location` 等须在 `AndroidManifest.xml` 显式声明并在运行时满足系统前台条件）；
  2. Nexus 能力授权（签名 grant，如 `cap.camera@<设备>`）；
  3. 逐次同意三档（敏感能力默认每次弹窗 / 会话记住 / 永久）+ 系统隐私指示器与 App 内实时状态；
  4. 同 Vault 级别的访问审计日志。
- **④ Android agent 宿主演进**：遵循 Android W^X 限制，App 内嵌组件以受限 agent 凭据（Android Keystore 保护）复用同一 RPC 与 grant 模型；远期再评估本地受控 broker 形态。
- **建议顺序**：`sensors` 插件 → MCP 闭环验证 → `camera` 快照 → `mic` → `clipboard` → 第三方插件扩展。

---

## D. 稳定性与运维

### D8. daemon 系统级保活安装
**背景**：无守护管理时，沙箱或服务器上的管理设备 daemon 一旦收到 `SIGTERM` 退出会导致管理平面中断。

**说明**：
- 提供跨平台守护安装命令（Linux `systemd` user/system unit、Windows 计划任务/服务、macOS `launchd`），默认配置异常自动重启，并在 `nexus status` 中展示当前守护方式。
- **命令命名约束**：`nexus service` 已被 R119 服务健康检查占用（`crates/nexus-cli/src/service_health.rs`：`nexus service health` / `health-check`）。为避免与“已发布服务”概念混淆，守护管理子命令应命名为 **`nexus daemon install / uninstall / status`**（或独立子命令如 `nexus autostart`）。

### D9. Android 后台保活与 VPN 状态准确性
**现状核对**：`android/src/link/bewith/nexus/NexusVpnService.java` 已使用 `START_STICKY`、前台服务（`FOREGROUND_SERVICE_TYPE_SPECIAL_USE`）与 `VPN_ENABLED` 持久化标记，但实测手机节点仍易被 OEM 省电策略杀死，且存在以下具体缺口：
1. 缺少电池优化白名单检测与首次启动引导（`PowerManager.isIgnoringBatteryOptimizations`）；
2. 前台常驻通知文案写死为 `"已连接"`（`NexusVpnService.java`），实际在断连、重连中或未入网状态下仍显示“已连接”，需改为反映真实连接状态并在异常断连时给出提示；
3. 补齐开机/Always-on VPN 恢复自拉起与断线自动重连；
4. 归入 [#43](https://github.com/medivhc/nexus-next/issues/43) 的真机 OEM/Doze 独立验收（不可用 redroid/AOSP 结果替代）。

---

## E. 暂缓 / 待决策项

### E10. 多出口分流与手机蜂窝出口（暂缓）
**背景**：海外 VPS 出口功能（R42、R107）本身已可用，出于合规考量暂不在日常默认启用；另讨论过“家用 Wi-Fi 慢时，将 PC 部分多连接流量经手机蜂窝出口分流”的场景。

**技术可行性与真实工作量澄清**：
- **只做多连接分流，不做单连接汇聚**：不做 MPTCP / QUIC Multipath 带宽叠加（Android 内核普遍无 MPTCP）。分流只对多连接/多标签/并发下载有收益，单连接测速与单流大文件下载不会提速。
- **Android 蜂窝出口的真实实现机制（修正原 API 误判）**：
  - `VpnService.setUnderlyingNetworks()` 仅用于向系统声明整个 VPN 接口关联的底层网络，**无法**单独把“替他人转发的出口流量”导向蜂窝同时保持“手机自身流量走 Wi-Fi”。
  - 实际需要：通过 `ConnectivityManager.requestNetwork(TRANSPORT_CELLULAR)` 获取蜂窝 `Network` 句柄（注意这与 R104 默认平衡模式“有 Wi-Fi 时不保持蜂窝”存在功耗冲突，需显式开启），并在 Rust/JNI 出口转发侧对**每一条替远端转发的 TCP/UDP 出站 socket** 调用 `cellularNetwork.bindSocket(fd)` 与 `VpnService.protect(fd)`。
- **R108 自适应选路的真实前置缺口**：
  - 当前 `crates/nexus-runtime/src/adaptive.rs`（R108）**仅测量 TCP 建连耗时**，且代码中 `goodput_kbps: 0` 与 `metered: false` 均为硬编码、UDP 尚未接入。要支撑多出口带宽分流并避免误把大流量切到计费蜂窝，必须先扩展 R108 的吞吐/计费感知与 UDP 选路，同时始终服从 R107 硬约束（先合法出口、再选路径）。

### E11. 大陆访客侧分享链接可达性（运维部署待办）
**背景**：原测试锚点域名 `<anchor-domain>` 在大陆直连受阻，导致分享链接与网页节点访客侧不可达；海外节点 `<overseas-vps>` 上已验证自建 relay + pkarr 可运行，待准备可达的新锚点域名与入口部署后再行验证。

---

## 附：实测验证过的能力基线（无需重做）

- **截至 `v0.2.0` 实测确认**：多节点组网（直连与中继）、`exec`、`nexus ssh --session` 常驻会话、`publish`（`tcp`/`http`/`udp`）、统一入口 `<服务>.<设备>.internal`、`share`（`http`）、Drive 版本化同步、Vault 按条目授权与审计、agent 凭据 + MCP（20 个工具）、Android 文件同步、Windows 部署运行。
- **截至 `v0.3.0`（`main@06ed89e`）新增已合入能力**：服务级可达性与延迟诊断（R119）、单连接路由/出口/路径归因（R120）、跨平台管理 UI 框架（R121）、审批入网与自建发现服务（R122–R123，官方生产托管发现尚未部署）、跨平台节点远程诊断与版本化联网策略下发/回滚（R124–R125）。
- *注：上述“实测确认”仅记录个人网络验证经验；各环境正式自动化与真机验收状态一律以 [docs/requirements-matrix.md](requirements-matrix.md) 及 `docs/feature-points/` 中的验收记录为准。*
