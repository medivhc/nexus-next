# Nexus Mesh v2 代码实现评审

**生产验收不合格。建议 #355、#356、#357 均 Request changes，继续隔离 v2 实验入口。** 最高优先级是保证策略指定的出口和拒绝规则能约束最终拨号。三个 PR 的阻塞项均已通过本地测试复现。

评审标准取自 [AGENTS §5](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/AGENTS.md#L58-L59)、[R401–R413](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/FEATURES.md#L1425-L1482) 和[功能验收条件](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/docs/feature-points/nexus-mesh-v2.md#L30-L86)。下文把 PR 新增行为、已合入主线的问题和仍缺证据的能力分开。本文给出合并建议，具体结论以表内提交为准。

| 代码快照 | 已有测试 | 本次追加用例 | 结论 |
| --- | --- | --- | --- |
| [main · 546be1a6](https://github.com/medivhc/nexus-next/commit/546be1a646fd645447222c46d49ce8648a6a99ee) | 相关 6 个 crate，60 项通过 | 5 通过，7 失败 | 固定出口、全局拒绝和代理链都有反例 |
| [#355 · 022601c8](https://github.com/medivhc/nexus-next/pull/355) | 规划器接线测试 1 项通过 | 1 通过，2 失败 | 指定代理可被替换成直连 |
| [#356 · 3db40a09](https://github.com/medivhc/nexus-next/pull/356) | 守护进程集成测试 4 项通过 | 1 通过，1 失败 | 仅有骨干地址时没有建立首次直连 |
| [#357 · b96c18c7](https://github.com/medivhc/nexus-next/pull/357) | 实验数据面 9 项通过 | 1 通过，3 失败 | 不同节点能占用同一地址，部分有效包投递到错误实例并被丢弃 |

追加了 17 个 Rust 用例，含 4 个在 main 与 #357 重复运行的 UDP 对照。按提交计共 21 次，8 次通过、13 次失败。失败数包含同一原因的多个用例。已有测试与追加测试分开统计，各 PR 独立运行，未假设三个 PR 已同时合入。

## 合并前必须修复

### P1 · #355 重新选路丢掉了指定代理

[listener.rs 264–313](https://github.com/medivhc/nexus-next/blob/022601c8abeb09beb77e0925085e73134260de8d/crates/nexus-proxy/src/listener.rs#L264-L313) 将 `Direct` 和 `ProxyOutbound(_)` 合并。只要开启规划器，原代理名和代理链就不再参与过滤。函数把全局候选、默认硬约束和同一个 `active` 交给规划器，选中后直接返回。[实际拨号分支](https://github.com/medivhc/nexus-next/blob/022601c8abeb09beb77e0925085e73134260de8d/crates/nexus-proxy/src/listener.rs#L400-L411) 允许 `SelfDirect` 连接原目标。

用真实 HTTP CONNECT 入口、本机目标和本机代理分别返回不同标识。只切换规划器，规则及目标保持不变。

| 策略 | 关闭规划器 | 开启规划器 |
| --- | --- | --- |
| 指定可用的 required-proxy | 收到 REQUIRED_PROXY | 收到 SELF_DIRECT，指定代理的请求计数未增加 |
| 指定缺失的 required-proxy | 无业务数据 | 收到 SELF_DIRECT |
| 显式 REJECT | 主线对照无业务数据 | 仍无业务数据 |

**修复条件**　把策略允许的出口、代理链和直连权限传到规划器。指定代理默认仅能使用通向该代理的路径。候选为空时拒绝。按策略或出口隔离驻留状态。回归用例见 `review_policy.rs`。显式 `MeshExit`、`MeshInternal` 走独立分支，本次未观察到它们改走直连。

### P1 · #356 端点通知依赖尚未建立的会话

[基准的启动方式](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/tools/mesh_v2_nat_idle_bench.py#L328-L348) 让 A 与 C 仅知道骨干 B 的地址，并登记对方为 `relay`。[参数解析](https://github.com/medivhc/nexus-next/blob/3db40a09b918a4d1baeda582cc8a7f5a3e39042d/crates/nexus-mesh/src/bin/nexus_mesh.rs#L150-L162) 得到 `direct_addr=None`。此时没有另配 UDP/WSS relay，[维护循环](https://github.com/medivhc/nexus-next/blob/3db40a09b918a4d1baeda582cc8a7f5a3e39042d/crates/nexus-mesh/src/node.rs#L642-L653) 无法主动建连。B 虽然[发送端点通知](https://github.com/medivhc/nexus-next/blob/3db40a09b918a4d1baeda582cc8a7f5a3e39042d/crates/nexus-mesh/src/node.rs#L873-L916)，[接收方](https://github.com/medivhc/nexus-next/blob/3db40a09b918a4d1baeda582cc8a7f5a3e39042d/crates/nexus-mesh/src/node.rs#L1141-L1170) 仅在已有 `session` 时发送探测。没有会话时，新地址也未保留给首次建连。

本地启动三个真实 MeshDaemon，使用回环 UDP 和虚拟 TUN。先验证双栈收发成功，再等 4 秒并发送 5 个 IPv4 包。

| 唯一变化 | A 与 C 的会话 | 交付 | B 的转发计数增量 |
| --- | --- | --- | --- |
| 仅知道 B 地址 | 两端都只连接 B | 5/5 | 5 |
| 额外告诉 C 如何联系 A | A、C 相互建立会话 | 5/5 | 0 |

**修复条件**　允许授权端点作为首次建连候选，保留现有中转路径，确认新路径可用后切换。把 `review_bootstrap.rs` 两种拓扑纳入 CI，同时断言会话、交付及 B 的转发增量。再测 netns NAT 和直连失败时的中转连续性。回环结果不能用于估算公网直连率。

### P1 · #357 多 worker 复用端口时允许另一个节点加入

[udp_server.rs 43–60](https://github.com/medivhc/nexus-next/blob/b96c18c783f3544fbf9aae1edfe924fa9be56cfe/crates/nexus-dataplane/src/udp_server.rs#L43-L60) 给 Unix 的首个 socket 也启用地址和端口复用。[创建 worker 时](https://github.com/medivhc/nexus-next/blob/b96c18c783f3544fbf9aae1edfe924fa9be56cfe/crates/nexus-dataplane/src/udp_server.rs#L84-L109) 没有限定复用范围。两个独立服务有各自的 [FIB 和状态](https://github.com/medivhc/nexus-next/blob/b96c18c783f3544fbf9aae1edfe924fa9be56cfe/crates/nexus-dataplane/src/udp_server.rs#L129-L149)，内核却可以将同一目标的不同流分给二者。

Linux 同进程下创建两个节点，第二个节点使用独立空 FIB。1 和 4 个 worker 均复现重复绑定。主线返回 `AddrInUse`，第一次服务关闭后地址可重新使用。#357 的两个节点都能启动。用仓库现有数据报夹具从 64 个本地源端口各发一个属于首个节点的有效包，结果如下。

| 4 worker 场景 | 首节点本地交付 | 第二节点丢弃 |
| --- | --- | --- |
| main，尝试重复绑定 | 64/64 | 被拒绝启动 |
| #357，单节点对照 | 64/64 | 无第二节点 |
| #357，重复绑定后第一次 | 32/64 | 32 |
| #357，独立复跑 | 36/64 | 28 |

**修复条件**　默认保留独占绑定。若需要多 worker 复用，确保只有同一服务实例的 worker 共享端口，无法保证时退回同一 socket 的克隆。为部分 worker 创建失败补一个全组回退测试。用例见 `review_bind.rs`、`review_delivery.rs`。分流数量由内核决定。以上结果针对显式开启的回环实验服务。

## 主线必须修复的功能问题

| 优先级 | 代码和实测结果 | 修复与验收 |
| --- | --- | --- |
| P1 · #344 固定出口 | [path_planner.rs 240–247](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy-core/src/path_planner.rs#L240-L247) 允许候选路径 ID 单独满足 fixed_exit。要求 east 时，路径 east-fast 指向 east 正常入选，名为 east 却指向 west 的路径也入选 | 按实际出口身份比对。路径 ID 仅用于路径统计。保留[现有 R107 对稳定出口的过滤](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy-core/src/pipeline.rs#L40-L58)。回归见 `review_identity.rs`。本例证明规划器 API 有误，未证明产品流量已经跨区 |
| P1 · 全局拒绝与内部域名冲突 | [pipeline.rs 138–150](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy-core/src/pipeline.rs#L138-L150) 先返回 MeshInternal，[监听器随后拨桥](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy/src/listener.rs#L240-L249)。配置全局拒绝 blocked.internal 后，允许和被拒的两个名称均到达模拟桥，被拒的请求也收到了 MESH | 按[文件声明的全局拒绝语义](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy-core/src/pipeline.rs#L4-L9) 先应用全局拒绝，再将允许的内部域名限定在 Mesh。被拒域名拨桥次数应为 0。本例没有外网访问 |
| P1 · 多跳代理链被截断 | [规则层返回全链](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy-core/src/rules.rs#L1026-L1030)，[拨号只取第一个成员](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy/src/listener.rs#L217-L237)。配置 A → B 后，A 直接收到最终目标，B 的调用次数为 0 | 应由第一跳连接第二跳，再由末跳连接目标。尚不支持的组合应在装载或拨号前拒绝，不可默默缩成单跳 |
| P2 · 轮询组只选第一个成员 | [入口把 flow_hash 固定为 0](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy/src/listener.rs#L184-L209)，[规则层把轮询和哈希一起取模](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy-core/src/rules.rs#L1014-L1028)。两个可用的本机代理，4 次独立连接全为 A | 接入已有的[轮询游标](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy/src/policy_groups.rs#L82-L99) 或统一两套选择器。轮询应各收到两次，一致性哈希使用真实流标识 |
| P2 · 拒绝请求仍回成功 | [HTTP CONNECT 在解析阶段返回 200](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy/src/listener.rs#L358-L368)，[策略在其后执行](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy/src/listener.rs#L157-L161)。blocked.test 返回 200 后结束，业务字节数为 0 | 策略拒绝返回 403，拨号失败返回相应失败状态，成功拨号后再报告 200。[SOCKS5 也提前回成功](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy/src/listener.rs#L326-L330)，需单独处理首包嗅探。以上四项见 `review_listener.rs` |
| P2 · #346 DoH 响应解析 | [dns_server.rs 415–446](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy/src/dns_server.rs#L415-L446) 将 HTTP body 直接交给 DNS 解析。相同 45 字节答案使用 Content-Length 成功，合法 chunked 响应报 tx_id mismatch | 先按 HTTP 消息格式解码并限制解码后的长度，再验证 DNS。见 `review_doh.rs` |
| P2 · FakeIP 淘汰语义 | [dns.rs 143–172](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy-core/src/dns.rs#L143-L172) 命中后直接返回，未更新最近使用顺序。64 项池中重新访问第一项，加入第 65 项时仍会淘汰刚访问的映射 | 命中后维护最近使用顺序，验证 IPv4、IPv6 的正反向映射同步。见 `review_fakeip.rs` |

## 可以保留的实现和未验收边界

- **#345 可接受为内存状态机。** [策略同步](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy-core/src/policy_sync.rs#L216-L282) 的两项现有测试通过，覆盖本地合并及拒绝旧版本。重建时从空状态开始。跨设备分发、重启后保持版本、将生效策略装载到真实流量路径仍需验证。
- **#346 的桥接接口及基础 DNS 传输有测试支撑。** [模拟桥测试](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy/tests/mesh_bridge_e2e.rs#L70-L143) 覆盖缺桥和拨号失败。检索本次主线的 Rust 实现只找到测试桥。入口仍未提供应用身份，尚不能据此验收 Android UID 分流。
- **基础转发有有效对照。** #356 的既有守护进程用例验证了双栈多跳、弱网和中继回退。#357 单节点回环收包正常。两者都应保留这些用例，并增加上文反例。4 核 5 Gbps、真机功耗和公网 NAT 均为本轮 NOT_RUN。
- **CI 判定仍需补一项约束。** [迁移 KPI 代码](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/tools/bench_vs_easytier_mihomo.py#L253-L260) 在字段存在时才检查零断流。此前用 240 ms 的合成数据省略 tcp_drops 仍得到 PASS(netns)。应将缺字段标为缺证据。该检查不计入上述 Rust 用例。

## 建议修复顺序

1. 锁定策略允许的出口，补全局拒绝、固定出口、指定代理及多跳链的运行时断言。
2. 独立修复 #356 的首次建连和 #357 的节点端口隔离。两者各自在原失败场景和正对照均通过后再考虑合并。
3. 修复 CONNECT 应答、轮询、DoH 与 FakeIP 行为。把真实桥、App/UID、切网与性能验收列为 v2 转默认前的独立条件。

[公开测试包](./Nexus-Mesh-v2-Review-Tests-public.zip)包含测试源码、逐提交复跑脚本与结果摘要。原始运行日志未公开。实验环境为 Linux x86_64、Rust 1.100.1。所有网络用例仅用本机回环或内存夹具。本次未更改仓库产品代码。
