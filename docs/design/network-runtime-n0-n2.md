# Nexus Next 网络运行时设计文档（N0 / N1 / N2）

- **文档版本**：v1.0
- **日期**：2026-11-27
- **基线仓库**：`medivhc/nexus-next`
- **基线 Commit SHA**：`d85380dcf137a3a1550569e291dbb77454943231`（`Cargo.toml` 0.2.0 / Rust 1.85 / Apache-2.0）
- **上游依据**：`nexus-next-network-runtime-design-v0.1.md`（RFC v0.1）

---

## 1. 目标与边界

本设计文档将 RFC v0.1 落地为可直接编码、验收与测试的工程设计，聚焦首轮高优先级阶段 **N0（基线核实）→ N1（Android 日常替代最小集）→ N2（省电与稳定）**：

- **保留既有能力**：不重写设备身份、名册、授权、服务发布、终端、Workspace 与 QUIC Fabric；保持 `nexus-net-core` 纯逻辑、无系统 I/O、`#![forbid(unsafe_code)]` 约束（受 `tools/check.py` L0 门禁强校验）。
- **解决真实痛点**：
  1. 补齐通用公网 UDP 出口（解决 R91 仅支持已发布 UDP 服务的限制）。
  2. 支持 Clash / Mihomo 常用规则子集的可审计导入、冲突/遮蔽编译检查与 Last-Known-Good（LKG）一键回滚。
  3. 支持 Android 按应用绕过 VPN（防环路自排除）与 UI 内一键停止/回退。
  4. 修复 Android 默认强制维持蜂窝链路（`multipath = true`）导致的后台耗电问题，引入 `Balanced / PowerSave / Realtime` 电源策略。
- **明确非目标（本阶段不做）**：不引入第二套协议栈、不默认开启 HTTPS MITM、不在数据转发热路径调用 LLM、不提前扩展至 N3–N7。

---

## 2. N0 现状核实与差距矩阵

依据基线 `d85380d` 源码与测试逐项核实（非臆测）：

| 需求/能力 | 现有实现证据（文件路径） | 当前状态 | 与 N1/N2 目标的差距 | 本阶段改造策略 |
|---|---|---|---|---|
| **R41 路由规则** | `crates/nexus-net-core/src/lib.rs` (`route::Matcher`, `decide`)、`crates/nexus-runtime/src/lib.rs` (`route_add/rm/explain`) | 仅支持 `Domain`（后缀匹配）和 `Cidr`；顺序首条命中；无导入、无冲突检查、无回滚 | 缺精确域名匹配（`DOMAIN`）、缺 Clash/Mihomo 规则子集导入、缺规则遮蔽/重复静态审计、缺 LKG 快照回滚 | 扩展 `Matcher::DomainExact`，新增 `import` 模块与 `audit_rules`，runtime 增加原子导入与 LKG 回滚 |
| **R42 出口** | `crates/nexus-runtime/src/lib.rs` (`open_exit`, `serve_exit`, `open_upstream`) | 仅支持 TCP（`Request::ExitConnect`、SOCKS5 CONNECT）；出口侧已通过 `is_own_address` 拦截回环地址 | 出口不支持通用公网 UDP；上游 SOCKS5 不支持 UDP 时无明确语义保护 | 新增 `Request::ExitDatagram`，复用 `net.exit` 权限与 `is_own_address` 保护；不支持 UDP 的出口明确拒绝，不偷偷直连 |
| **R43 完整节点** | `crates/nexus-net-core/src/lib.rs` (`dns`, `fakeip::FakePool`)、`crates/nexus-runtime/src/lib.rs` (`answer_dns`, `serve_tun`) | 198.18.0.0/16 FakeIP 池，`.internal` 与非直连规则域名分配临时 IP | 规则命中 `DomainExact` 时同样应被 FakeIP 捕获；规则导入/回滚需与现有运行态一致 | `answer_dns` 复用 `route::decide`，自动继承新规则类型与热更新 |
| **R46 Android 单 VPN 共存** | `android/.../NexusVpnService.java`、`MainActivity.java`、`crates/nexus-android/src/lib.rs` | 单 `VpnService` 仅接管 `198.18.0.0/16` 与 DNS `198.18.0.2`，自身已 `addDisallowedApplication`；仅 redroid 实测，真机待验 | 无法按应用配置绕过 VPN；UI 仅支持加入码与设备列表，无停止/回退按钮和电源模式控制 | 增加持久化应用绕过列表（强制含自身防环路）、电源模式切换与 UI 一键停止/状态面板 |
| **R87 / R88 Android 多路径与计费识别** | `NexusVpnService.java` (`watchNetworks`, `keepCellular`)、`crates/nexus-android/src/lib.rs` (`nativeSetNetworks`) | 默认 `multipath = true`，启动即调用 `cm.requestNetwork(TRANSPORT_CELLULAR)` 强制拉起蜂窝 | 有 Wi-Fi 时持续维持蜂窝电台，导致高待机功耗 | 引入 `PowerMode`（默认 `balanced`，`keep_cellular_with_wifi = false`），仅 `realtime` 或显式 `--ez multipath true` 时请求蜂窝 |
| **R91 完整节点 UDP** | `crates/nexus-runtime/src/lib.rs` (`serve_tun_udp`, `serve_datagram`)、`crates/nexus-runtime/src/datagrams.rs` | `serve_tun_udp` 仅处理 `Decision::Service`，对 `Outbound::Exit` 直接 `return` 丢弃 | 无法经出口节点转发公网 UDP（DNS/游戏/QUIC/实时通信） | 扩展 `serve_tun_udp` 支持 `Outbound::Exit(device)` 走 `Request::ExitDatagram`；`Reject`/`Socks5` 明确丢弃不降级直连 |

---

## 3. 架构设计

### 3.1 四平面边界与模块落点

```mermaid
flowchart TB
  subgraph Control["控制平面（CLI / Android UI / MCP）"]
    UI[MainActivity / nexus CLI]
    CTL[CtlRequest: RouteImport / RouteAudit / RouteRollback]
  end

  subgraph Pure["纯逻辑层（nexus-net-core，无 I/O、无 unsafe）"]
    IMP[import: Clash YAML 子集解析 + 审计报告]
    POL[route: DomainExact / Domain / Cidr + audit_rules]
    PWR[power: PowerMode -> keep_cellular / probe_budget]
    APP[app_policy: disallowed_packages + 防环路归一化]
  end

  subgraph Data["数据平面（nexus-runtime + nexus-android + NexusVpnService）"]
    VPN[Android VpnService: 198.18.0.0/16 + App Bypass + PowerMode]
    DNS[answer_dns + FakePool]
    TCP[serve_tun / serve_proxy -> open_outbound]
    UDP[serve_tun_udp -> SvcDatagram / ExitDatagram]
  end

  UI --> CTL --> POL
  UI --> IMP --> CTL
  UI --> PWR --> VPN
  UI --> APP --> VPN
  VPN --> DNS --> TCP
  VPN --> UDP
```

### 3.2 纯逻辑层设计（`crates/nexus-net-core`）

严格满足 `tools/check.py` 约束：仅依赖 `serde`，禁用 `std::net`/`std::fs`/`tokio`/`SystemTime`/`Instant`/`unsafe`。

#### 3.2.1 路由匹配与静态审计（`nexus_net_core::route`）
- 扩展 `Matcher`：
  - `DomainExact(String)`：仅精确匹配归一化后的域名（如 `api.example.com` 不匹配 `sub.api.example.com`），与 `Domain(String)`（域名及所有子域名）清晰区分。
  - 保留原有 `Domain(String)` 与 `Cidr { net, prefix }`，完全向后兼容已有序列化的路由表。
- 新增 `audit_rules(rules: &[Rule]) -> RuleAudit`：
  - 检测 **重复规则**（`Duplicate`：与前序规则 matcher 完全一致）。
  - 检测 **被遮蔽的不可达规则**（`Shadowed`：例如前序存在 `Domain("example.com")`，后续 `DomainExact("a.example.com")` 或 `Domain("sub.example.com")` 永远无法命中；或前序宽 CIDR 覆盖后续窄 CIDR）。
  - 检测 **无效上游地址**（`InvalidUpstream`：`Outbound::Socks5(addr)` 无法通过 `Target::parse` 解析，或 `Outbound::Exit("")` 为空）。

#### 3.2.2 Clash / Mihomo 规则子集导入（`nexus_net_core::import`）
- 输入：Clash/Mihomo YAML 文本（含 `rules:` 段落或纯 `- RULE-TYPE,ARG,ACTION` 列表）以及 `ImportOptions { default_exit: Option<String>, default_socks5: Option<String>, fallback_action: Outbound }`。
- 支持的规则类型（可审计子集）：
  - `DOMAIN,<host>,<policy>` → `Matcher::DomainExact`
  - `DOMAIN-SUFFIX,<host>,<policy>` → `Matcher::Domain`
  - `IP-CIDR,<cidr>,<policy>[,no-resolve]` / `IP-CIDR6,<cidr>,<policy>[,no-resolve]` → `Matcher::Cidr`
  - `MATCH,<policy>` → 记录为默认出口提示（不静默覆盖安全底线）
- 策略映射：
  - `DIRECT` → `Outbound::Direct`
  - `REJECT` / `REJECT-DROP` → `Outbound::Reject`
  - `PROXY` / 其他节点组名 → 若配置了 `default_exit` 则映射为 `Outbound::Exit(device)`，否则若配置了 `default_socks5` 则映射为 `Outbound::Socks5(addr)`，否则记为未映射并跳过（绝不静默降级为直连）。
- 安全红线：
  - 明确忽略并报告 `SCRIPT`、`MITM`、`RULE-SET`、`GEOIP`、`PROCESS-NAME` 等不支持项，输出 `ImportReport { imported: Vec<Rule>, skipped: Vec<SkippedRule>, notes: Vec<String> }`。
  - 不自动启用脚本、MITM、新权限或导出私钥。

#### 3.2.3 电源模式模型（`nexus_net_core::power`）
- `PowerMode`: `Balanced`（默认） | `PowerSave` | `Realtime`
- `PowerPolicy`:
  - `Balanced`: `keep_cellular_with_wifi = false`, `idle_probe_interval_secs = 60`, `allow_multipath_redundancy = false`
  - `PowerSave`: `keep_cellular_with_wifi = false`, `idle_probe_interval_secs = 180`, `allow_multipath_redundancy = false`
  - `Realtime`: `keep_cellular_with_wifi = true`, `idle_probe_interval_secs = 15`, `allow_multipath_redundancy = true`
- 解决 RFC 第 2/9/14 节的核心问题：移动端在 `Balanced` 与 `PowerSave` 下**不主动调用 `requestNetwork(TRANSPORT_CELLULAR)` 维持蜂窝电台**。

#### 3.2.4 Android 应用绕过策略（`nexus_net_core::app_policy`）
- `AppPolicy { bypass_packages: Vec<String> }`
- `effective_disallowed_packages(&self, self_package: &str) -> Vec<String>`：
  - 去重、去空白、校验合法包名字符（`[a-zA-Z0-9._]`）。
  - **强制包含 `self_package`（`link.bewith.nexus`）**，即使配置清空也永不移除自身，杜绝 VPN 递归环路。

---

### 3.3 协议与运行时设计（`crates/nexus-wire`, `crates/nexus-runtime`）

#### 3.3.1 通用公网 UDP 出口（`Request::ExitDatagram`）
- 协议扩展（`nexus-wire`）：
  - `Request::ExitDatagram { target: String }`
  - `TrafficClass`：归类为 `TrafficClass::Interactive`。
  - 授权检查：与 `Request::ExitConnect` 完全一致——要求 `net.exit@<device>/exit` 能力，且目标节点 `exit_enabled == true`，所有连接写入审计日志。
- 出口端处理（`nexus-runtime::serve_exit_datagram`）：
  1. 解析 `target`（`Host::Ip` 或经出口侧 `system.resolve` 解析 `Host::Name`）。
  2. **安全过滤**：剔除所有 `is_own_address(&ip)`（回环、未指定地址、链路本地地址〔含 `169.254.169.254` 云元数据〕、IPv4 映射的 IPv6 地址按 IPv4 判断，以及出口机网卡上的本机地址）；若过滤后为空，返回 `ErrorCode::Denied`（「出口不连本机地址」）。
  3. 调用 `system.udp_connect(SocketAddr::new(ip, target.port))` 建立 UDP 套接字。
  4. 回复 `Response::Ok`，通过既有 `datagrams::relay` 进行 2 字节长度前缀的双向数据报转发（带 60 秒空闲回收，复用 R91 帧格式）。
- 客户端处理（`nexus-runtime::serve_tun_udp`）：
  - `Decision::Service { device, service }` → 维持 R91 既有逻辑（`SvcDatagram`）。
  - `Decision::Rule { outbound: Outbound::Exit(device), .. }` 或 `Decision::Default(Outbound::Exit(device))` → 调用 `open_stream(device, Request::ExitDatagram { target })` + `datagrams::relay`。
  - `Decision::Rule { outbound: Outbound::Reject | Outbound::Socks5(_), .. }` → **直接关闭/丢弃，绝不偷偷直连**（严格满足 RFC 4.1「代理不支持时明确报错/阻断，不偷偷直连」）。

#### 3.3.2 规则原子导入、审计与 LKG 回滚
- 存储键：
  - `KEY_ROUTES = "routes"`（当前生效规则）
  - `KEY_ROUTES_LKG = "routes_lkg"`（上一份已验证规则快照）
- 控制通道（`CtlRequest` / `CtlResponse`）：
  - `RouteImport { rules: Vec<Rule>, replace: bool }` → 先将当前 `routes` 持久化为 `routes_lkg`，再写入新规则；返回导入后总数与静态审计结果 `RuleAudit`。
  - `RouteRollback` → 若存在 `routes_lkg`，将其恢复为 `routes` 并持久化；否则返回明确错误。
  - `RouteAudit` → 对当前 `routes` 执行 `route::audit_rules` 并返回诊断列表。

---

### 3.4 CLI 与 Android 端设计（`crates/nexus-cli`, `crates/nexus-android`, `android/`）

- **CLI (`nexus-cli`)**：
  - `nexus route import <file> [--via <exit>] [--socks5 <addr>] [--replace] [--dry-run]`：解析 Clash/Mihomo 规则文件，打印导入/跳过审计报告；非 `--dry-run` 时通过 `CtlRequest::RouteImport` 下发并保存 LKG 快照。
  - `nexus route audit`：展示重复、被遮蔽、无效上游规则。
  - `nexus route rollback`：回滚到上一份 LKG 规则快照。
- **Android Core (`crates/nexus-android`)**：
  - 新增 JNI 桥接 `nativePowerPolicy(mode)`、`nativeEffectiveBypass(selfPkg, rawList)`（复用纯逻辑，Java 侧不重复写策略规则）。
- **Android 原生外壳 (`NexusVpnService.java`, `MainActivity.java`)**：
  - `NexusVpnService`：
    - 默认 `power_mode = "balanced"`（不请求蜂窝网络）；仅当 `power_mode = "realtime"` 或显式 `--ez multipath true` 时请求 `TRANSPORT_CELLULAR`。
    - 启动时读取 `getFilesDir()/app_bypass.txt` 并经 `NexusCore.nativeEffectiveBypass` 生成最终 `disallowed_packages`（强制包含 `link.bewith.nexus`）逐一调用 `addDisallowedApplication`。
    - 支持 `ACTION_RECONFIGURE`（切换电源模式或更新绕过应用后安全重启 VPN 并释放旧 callback）。
  - `MainActivity`：
    - 保留全部已有视图和 `contentDescription`（确保 `android_join_e2e.py` / `android_e2e.py` 完全兼容）。
    - 在「已加入网络」状态展示当前模式（平衡省电 / 实时多路径）、模式切换按钮、一键停止 VPN 按钮（保障 60 秒内快速回退既有方案）。

---

## 4. 安全与回退设计

1. **防 VPN 环路**：无论用户如何编辑应用绕过列表，`link.bewith.nexus` 始终位于 `disallowed_packages` 中。
2. **防出口 SSRF / 本机访问**：`serve_exit_datagram` 与 `serve_exit` 共享 `is_own_address` 校验，禁止任何远程节点借出口访问出口机的回环、未指定、链路本地（含云元数据地址）和本机网卡地址（IPv4 映射地址按 IPv4 判断）。
3. **防非授权直连泄露**：`serve_tun_udp` 对 `Reject` 直接丢弃，不降级直连；`Socks5` 上游的 UDP 自 R111 起经代理的 `UDP ASSOCIATE` 转发（`crates/nexus-runtime/src/proxy_udp.rs`），代理不支持或失败时同样丢弃、不改直连；Clash 导入对未映射节点组跳过而非改写为 `DIRECT`。
4. **快速回退**：
   - 规则层面：`nexus route rollback` 原子恢复 LKG 快照。
   - 手机网络层面：应用内点击「停止 VPN」或 `am start ... --es action stop` 立即释放 TUN 与全部 `NetworkCallback`，恢复手机原有网络或原 Clash/EasyTier VPN（无需卸载原软件）。

## Clash RS 出站边界与统一分流的两种接法

### 设计目标：一个系统管 DNS、组网路由和公网代理

- **组网和公网代理是平级的网络能力。** 同一个应用的连接，可以按策略走 Nexus 私有设备或服务、指定公网代理、直连，或拒绝；不是「先用 Nexus 处理内网，余下全部交给 Clash 再黑箱分配」。
- **DNS 参与同一次连接决策。** 私有名称、域名规则、必要的 IP 判断和解析路径依据同一份生效策略；决定规则与执行流量之间不互相覆盖，也不能让两套 DNS 得出冲突的地址和路径。
- **一个可解释的计划，一个可核验的结果。** 用户点开一条连接，要能看到网络与规则版本、命中条件、DNS 去向、预期出口到实际出口。并发连接不互相切组；下游失败不能突破拒绝、固定出口或禁止直连等约束。
- **目标不锁定实现。** 「统一」说的是规则、DNS、组网和出口执行的职责与可观察性，不等于必须新写一套代理协议，也不等于必须把所有逻辑放在同一个进程。复用 Clash RS、保留它的匹配器、还是逐步实现自己的能力，需根据接口原型与上述验收结果选择。


**当前实现（不是最终方案）**：Nexus 自己管理 TUN、DNS、私有服务和显式路由；可将未命中显式规则的公网连接交给本机 Clash RS SOCKS5。Clash RS 的 TUN 和 DNS 服务关闭，订阅规则可以继续决定该出口内的处理。SOCKS5 负责传目标域名/IP 与端口，不接受逐连接的代理组或节点名；控制 API 的 `GET /proxies` 查组和节点，`PUT /proxies/<group>` 切换的是整个组，另外支持延迟探测和配置重载。**不能为每条流先 PUT 切组再拨号**，否则并发连接会共享这个被修改的状态。参见 [R142 本地代理引擎](../feature-points/local-proxy-engine.md) 和 [实际的控制接口代码](../../crates/nexus-cli/src/proxy_engine.rs)。

| 方案 | 边界与取舍 |
| --- | --- |
| 支持的 Clash 规则导入 Nexus | 把支持的规则编译到 Nexus；以 Nexus 为唯一逐流决策者，统一 DNS、组网、拒绝、直连和公网出口。导入必须显式报告不支持或无法等价转换的项；要精确指定公网节点，仍需独立出口入口或新的逐流拨号接口，不能复用全局切组。 |
| 保留 Clash 规则匹配器，扩展路由到出站的接口 | 尽量保留 Clash 规则语义，在同一次决策里增加 Nexus 内网目标和明确的 DNS 行为。由分发层消费「走组网、指定公网出站、直连、拒绝」和命中理由；需要核对 Clash RS 匹配器或出站分发的可扩展接口，现有 SOCKS5+REST 不提供这个能力。 |

**共同验收**：同一条流只产生一个最终去向，可以解释命中规则、DNS 路径和实际出站；不同出口的并发连接互不串组；私有地址不交给公网代理，策略或代理失效不能静默回落直连。本文记录备选方案，不代表选型或实现完成。

### 同一条流的接口约定（两种方案共用）

1. **入口提供上下文**：协议、目标域名（如果知道）、目标端口、已知目标 IP、本机应用归属、当前网络配置 ID 和规则修订。域名和 App 归属未知时标记未知，不拿任意解析记录冒充该应用的原始目标。
2. **DNS 与策略一起计划**：私有域名、明确拒绝和域名规则能直接下结论的，先处理；需要 IP/CIDR 才能判断时，由同一策略选择解析器和发起解析的路径，再把结果交回本次匹配。私有域名不交给公网解析；仅用 IP 匹配时仍保留原目标域名（供需要域名的出站使用）。
3. **一次产出最终动作**：Nexus 内部服务、指定公网出站/组、直连、拒绝，四选一。连同命中的规则、所用解析器、策略修订和候选出口原因一起记录。组内自动测速或从已授权候选切换，可以作为这个出口的执行策略，但不能把请求重新分流到未授权的出口。
4. **执行层回报事实**：最终连接到哪个出站、经过什么路径、是否超时或失败。把「计划走某组」与「实际经某节点」分开显示；缺少遥测就写「未确认」，不要把计划当事实。策略要求代理或拒绝时，执行失败不能静默回落直连。

### 两条路线各自需要先验证什么

- **导入规则路线**：抽取带应用、域名、IP、规则集和默认动作的真实样例，逐条对照 Clash 和 Nexus 的匹配结果。输出「等价 / 近似 / 不支持」审计；不支持项不得隐式变成 DIRECT。公网执行至少需要稳定的出站 ID；若只能用 SOCKS5，先验证能否为每个固定出口提供独立的入口且不改其他流的选择。没有这一点，就不能宣传成逐流出口可控。
- **保留 Clash 匹配器路线**：找出 Clash RS 里流量上下文已齐全、最终出口尚未拨号的位置，验证能否把 Nexus 私有服务和拒绝作为类型明确的分发动作，把 DNS 解析请求与结果显式传出，并回报实际出口。先做两个公网出口加一个私有服务的最小原型；在证实稳定接口、线程/生命周期和部署代价前，不承诺要内嵌库、长期维护 fork 或一定能直接加回调。
- **兼容模式的边界**：现有「交给 Clash RS 二次判断」可作为明确选择的兼容出口。它与统一决策模式在界面和诊断中分开标识；只看到交接时只能说明「已交给 Clash RS」，不能展示伪造的精确命中理由。

### 用用户看得见的例子验收

| 用例 | 什么算对 |
| --- | --- |
| 打开 `nas.internal` | 只用 Nexus 私有解析/路由，Clash 公网出口无该目标连接 |
| 两个 App 同时访问同一公网域名，分别指定两个出口 | 每条流按各自的规则和出口执行；测速、控制 API 切组或其他流不能改写另一条流的决策 |
| 规则要求出站代理，代理进程故障 | 连接明确失败，审计可追溯，不绕开规则直接访问公网 |
| 一个域名需要解析后才能匹配 CIDR，另一个域名已命中拒绝 | 前者只走选定解析路径再继续匹配，后者不为尝试匹配而先发公网 DNS |
| 用户点击连接详情 | 能看到当前网络/规则修订、命中条件、DNS 决定、最终动作及实际出口；证据缺失时明确标注 |

以上是设计与原型验收，不要求混改现有发布版、也不把尚未验证的任一路径标成已立项实施。
