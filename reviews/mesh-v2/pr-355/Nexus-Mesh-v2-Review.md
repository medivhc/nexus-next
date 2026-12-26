# Nexus Mesh v2 设计与实现评审

**建议保持 v1 默认，继续隔离 v2 实验入口。** 下一个里程碑应让一条真实业务流按授权策略选定出口，经过可观察的 Mesh 路径到达目标，在链路切换后继续使用同一出口，并能证明拒绝时没有出站。先在桌面实验入口完成这条链，再接 Android 单 VPN。

评审基于 [main@546be1a6](https://github.com/medivhc/nexus-next/commit/546be1a646fd645447222c46d49ce8648a6a99ee)。设计基线为 [#291](https://github.com/medivhc/nexus-next/pull/291)、[RFC](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/docs/design/nexus-mesh-v2-architecture.md)、[R400–R413](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/FEATURES.md#L1418-L1482) 和[验收用例](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/docs/feature-points/nexus-mesh-v2.md)。近期实现重点看 #336–#356 范围内的组网、代理、移动端、数据面与测量工作。PR 状态和结论均对应文中列明的提交。

## 一、设计评审

### 1. 让策略决定出口，让路径规划器决定怎么到达

将纯逻辑与 I/O 分离、控制面发布不可变快照、v1/v2 双轨回滚，都是值得保留的设计。[RFC §4.2.1](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/docs/design/nexus-mesh-v2-architecture.md#L178-L197) 有一处需要先改。第 2 步命中虚拟 IP 或子网就进入 Mesh 快路径，但第 4、5 步才处理全局拒绝与出口约束。[F408-1/2](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/docs/feature-points/nexus-mesh-v2.md#L62-L64) 要求这些约束覆盖所有入口。

建议把网内地址命中作为分类结果。先汇总 UID、原始目标、FakeIP、域名与网段，再决定拒绝、限定网内、固定出口或明确允许的一组出口。网内名称永不发给外部解析器，全局拒绝与网内名称同时命中时拒绝。将每次决策绑定策略版本、出口身份、是否允许直连以及合格路径。只有通过授权的候选才参与评分。固定出口不可达时可以换中继，不能换出口。

### 2. 把首次建连、路径切换、原流连续性分开验收

[RFC §4.1.2–4.1.4](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/docs/design/nexus-mesh-v2-architecture.md#L136-L172) 以会话独立于链路为基础。实现还需区分「知道地址」「目标已建会话」「路径已验证」「正在承载数据」。首次发现与既有会话迁移应各有状态转换和超时。A、C 仅认识 B 时，必须允许通过 B 发现彼此，并在首次建连阶段取得可用路径。

切换时保留原会话和旧路径排空窗口。分别记录故障注入确认、首个备用路径有效载荷、同一 TCP 连接恢复、UDP 丢失与乱序、新请求成功。将全网路由收敛与单流恢复分开计时。没有确认原路径、故障生效和切换后的路径时，不能报迁移达标。

### 3. 生产身份和权限要早于骨干自动加入

[R401、R405](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/docs/feature-points/nexus-mesh-v2.md#L23-L46) 要求实际成员授权。可达性只能决定候选资格，承担中转、发布子网、作为出口、分享端点各自需要权限。隔离实验可以使用测试身份，产品入口需要消费真实名册、授权与吊销状态，并验证权限变更后缓存路由与既有会话的处理结果。保留浏览器适配层与 v1 回滚能力，直到跨版本验收完成。

### 4. 同一套验收规则应区分实验成绩与切换资格

[RFC KPI 表](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/docs/design/nexus-mesh-v2-architecture.md#L237-L269) 对多项能力要求多种环境的证据，[JSON 配置](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/docs/measurements/mesh-v2-gates.json) 的 allowed_envs 只能说明单次结果来源可接受。建议分别保留每个环境的分数，再按需求检查所需环境、有效样本、对照组和版本是否齐全。研发阶段可以积累部分成绩，R413 的默认切换应要求完整证据。特别要覆盖以下三类误判。

- NAT 需要已知可以直连的正对照和只能中继的负对照。双方均为零时应报告基准无区分力，保留差值，暂不判定直连能力。
- 移动端要联合看每分钟唤醒、空闲包量、策略推送可用性、TLS 重连与真机电量。只统计握手次数无法说明省电。
- 服务端与代理对照必须运行相同职责。规则匹配微基准、单 worker 内存循环、完整进程的网络转发分别报告。


## 二、实现评审

### P1 · #355 启用规划器后，指定代理的流量会改为直连

[PR #355](https://github.com/medivhc/nexus-next/pull/355) · `022601c8` · **建议修改后再合并** · R407/R408

[listener.rs:270–313](https://github.com/medivhc/nexus-next/blob/022601c8abeb09beb77e0925085e73134260de8d/crates/nexus-proxy/src/listener.rs#L270-L313) 把 `Direct` 与 `ProxyOutbound(chain)` 放进同一分支。启用规划器后，它用空的 `PathHardConstraints` 对整组候选打分，未将命中的代理或代理链作为限定条件。[拨号代码](https://github.com/medivhc/nexus-next/blob/022601c8abeb09beb77e0925085e73134260de8d/crates/nexus-proxy/src/listener.rs#L400-L413) 可以选择本机直连。这里的结论针对具名代理，显式 `MeshExit`、`MeshInternal` 和顶层拒绝各有独立分支。

**回环复现。** 将现有测试夹具的默认动作改为必须使用的具名代理，保持该代理不可用。未启用规划器时客户端收到 0 字节。仅启用规划器后，同一请求收到本地目标返回的 `SELF_DIRECT`。PR 原有测试以 `DIRECT` 为默认动作，能够通过，但没有覆盖这条边界。影响限于启用规划器的实验代理，未对线上流量做推断。

**合并条件。** 决策输出明确的允许列表。代理不可用且未经许可时，必须拒绝，禁止拨号到本机直连或另一出口。将策略组选择、显式直连授权、候选全失效和策略热更新纳入回归。将驻留状态按策略及出口隔离，避免所有连接共用一个 `active`。

### P1 · #344 的路径标识和固定出口身份可混淆

[已合并 #344](https://github.com/medivhc/nexus-next/pull/344) · [path_planner.rs:225–248](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy-core/src/path_planner.rs#L225-L248) · R107/R108

`fixed_exit` 的匹配条件允许候选路径的 `id` 与真实出口节点二者之一相等。补充的纯函数测试将固定出口设为 `east`。路径 `east-fast` 指向 `east` 时正确入选，路径 `east` 指向 `west` 时也入选。这里确认的是规划器 API 的错误选择，未观察到生产跨区流量。

建议让路径标识只承担索引、评分与审计职责。以实际最终出口身份、地域和稳定出口属性做授权。当前 [统一策略](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy-core/src/pipeline.rs#L32-L59) 已有 `require_stable_egress`，而[规划器约束](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy-core/src/path_planner.rs#L109-L118) 尚无此字段。[#355 多跳拨号](https://github.com/medivhc/nexus-next/blob/022601c8abeb09beb77e0925085e73134260de8d/crates/nexus-proxy/src/listener.rs#L427-L442) 还把中继和出口拼成一个字符串，应保留两个独立字段。

### P1 · #356 没有解决仅通过骨干发现对端时的首次建连

[PR #356](https://github.com/medivhc/nexus-next/pull/356) · `3db40a09` · **建议修改后再合并** · R403

[#347 的拓扑](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/tools/mesh_v2_nat_idle_bench.py#L324-L348) 只给 A、C 提供 B 的地址，对方标记为 `relay`。[参数解析](https://github.com/medivhc/nexus-next/blob/3db40a09b918a4d1baeda582cc8a7f5a3e39042d/crates/nexus-mesh/src/bin/nexus_mesh.rs#L143-L163) 将它记为无直连地址，且此拓扑没有配置独立 Relay 服务。[首次握手](https://github.com/medivhc/nexus-next/blob/3db40a09b918a4d1baeda582cc8a7f5a3e39042d/crates/nexus-mesh/src/node.rs#L640-L653) 要求已有地址或独立中继。[新端点处理](https://github.com/medivhc/nexus-next/blob/3db40a09b918a4d1baeda582cc8a7f5a3e39042d/crates/nexus-mesh/src/node.rs#L1141-L1173) 又要求与目标已有 session 才发 Keepalive。B 能转发 A、C 的 L3 流量，并不表示 A、C 已直接建立会话。

**三节点对照复现。** 在 #356 的守护进程测试夹具中使用回环 UDP 和虚拟 TUN。两组都先确认 IPv4、IPv6 和回程传输成功，再等 4 秒后发送 5 个包，读取会话列表和 B 的转发计数增量。

| 初始信息 | A 已建会话 | C 已建会话 | B 转发 | 结果 |
| --- | --- | --- | --- | --- |
| A、C 仅有 B 的地址，互相已列名 | B | B | 5/5 | 业务可达，未直连。两次复现 |
| 只额外给 C 配置 A 的地址 | B、C | A、B | 0/5 | 对照组直连成功 |

这里验证首次会话的建立顺序。环境没有 NAT，不能用这两组数字估计公网成功率。

建议把端点登记为有时效的候选，允许尚未建立会话的已授权对端进入首次建连流程。在路径验证、直连业务载荷和回退路径均可观察前，保留原中继。当前 [B 对所有邻居两两广播](https://github.com/medivhc/nexus-next/blob/3db40a09b918a4d1baeda582cc8a7f5a3e39042d/crates/nexus-mesh/src/node.rs#L873-L918)，路由器 50 ms 一轮，每 5 轮即 250 ms 广播一次。若所有 N 个邻居已建连且有地址，每秒约有 4N(N−1) 条通知。应按授权、业务需求和端点变化发送，并限制 Leaf 空闲开销。

### P1 · #347 的直连验收没有有效正对照，主线迁移门禁允许缺证据

[已合并 #347](https://github.com/medivhc/nexus-next/pull/347) · `5919d098` · **可保留诊断数据，建议修正判定后再作为验收依据** · R400/R402/R403/R405/R409

- [#347 的实际运行](https://github.com/medivhc/nexus-next/actions/runs/51919856767/job/160524307085) 中，4 组拓扑下两边直连率均为 **0%**。差值 0 个百分点满足 [现行公式](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/tools/mesh_v2_nat_idle_bench.py#L51-L67)，所以 CI 为绿。这个数字只说明两边打平。还需证明正对照能跑通、直连与中继能区分，再记录同一拓扑多轮试验，分列传输失败和中继成功。
- [迁移门禁](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/tools/bench_vs_easytier_mihomo.py#L251-L258) 仅当字段存在时检查 `require_zero_fields`。本地输入 netns 下的 240 ms 并省略 `tcp_drops` 得到 `PASS(netns)`，补上 `tcp_drops=1` 才失败。缺字段应返回缺证据并阻止放行。该发现来自合成输入，已归档的 #356 运行实际提供了零断流字段。
- [#340 的迁移探针](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/tools/mesh_v2_netns_bench.py#L118-L159) 使用同一 TCP socket，值得保留。它记录的是观察窗口内相邻成功回显的最大间隔。[父进程](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/tools/mesh_v2_netns_bench.py#L384-L399) 未强制确认切链生效、切前下一跳与切后下一跳，且未同时检查 UDP。另一个 [OSPF 计时点](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-mesh/src/node.rs#L775-L787) 记录首次达到路由数量的启动耗时，不能用于判定故障后收敛。
- [#347 的 Leaf 实验](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/tools/mesh_v2_nat_idle_bench.py#L240-L260) 在 60 秒内记录 0 次 TCP ClientHello 和 1,714 个接口包。它没有启动完整移动端，包数也不能换算成手机唤醒次数。应另采 Android 进程唤醒、Push 到达率、8 小时真机耗电。

### P2 · #345 已合入策略状态机，跨设备生效尚未验证

[已合并 #345](https://github.com/medivhc/nexus-next/pull/345) · `72ac99af` · R408/R409

[PolicySyncState](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy-core/src/policy_sync.rs#L216-L282) 在内存里接收完整快照并计算本地差异，重建状态后版本从 0 开始。[快照字段](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy-core/src/policy_sync.rs#L25-L35) 支持地域和固定出口，但尚不能表达稳定出口约束。PR 已明确将运行时接入留给后续。当前交付应标明只保证单实例存续期内的版本单调性。产品接入前补齐持久化、重启恢复、旧版拒绝、完整策略编译及双设备断线重连测试。

## 三、哪些证据可以采用

| 领域 | 已有证据 | 仍不能推断的结论 |
| --- | --- | --- |
| 身份、路由与 ACL | [#299 讨论](https://github.com/medivhc/nexus-next/pull/299#issuecomment-8060062566) 后加入签名 LSA、序号检查和默认拒绝。[守护进程](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-mesh/src/node.rs#L753-L772) 发布的子网来源白名单为空 | 白名单为空时可以拒绝。仍需要一条真实授权来源成功、权限撤销后失败的守护进程用例。当前启动路径仍有[实验隔离](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-mesh/src/node.rs#L225-L258) |
| 弱网与迁移 | [#356 netns 运行](https://github.com/medivhc/nexus-next/actions/runs/51921258584/job/160528775428) 报告吞吐比 6.3158、交互 p99 比 0.1244、TCP 最大回显间隔 91.06 ms、断流 0、初始路由就绪 601 ms | 支持该仿真拓扑的局部结果。此工作流没有运行 #347 的 NAT 基准。尚未证明公网打洞、故障后收敛、真实蜂窝切网下 TCP 和 UDP 同时连续 |
| 代理与 DNS | [#346](https://github.com/medivhc/nexus-next/pull/346) 合入 TCP、DoT、DoH 和可注入 MeshBridge。[测试使用 MockMeshBridge](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy/tests/mesh_bridge_e2e.rs#L21) | 代理入口[仍未填充 App/UID，flow_hash 为 0](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy/src/listener.rs#L184-L210)，[独立入口已隔离](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy/src/bin/nexus_proxy.rs#L1-L11)。没有产品级 TUN、DNS、出口一体化验收 |
| RSS 和规则性能 | [#355 host 运行](https://github.com/medivhc/nexus-next/actions/runs/51920954072/job/160527814471) 为 0.161 µs 和 36.71% | [Nexus 一侧](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-proxy/src/bin/proxy_bench.rs#L58-L94) 是四种固定输入的规则引擎微基准，[对照侧](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/tools/proxy_rss_vs_combined_bench.py#L143-L179) 统计两个进程。Nexus 未同时承担组网、DNS、代理转发，不能据此宣布单进程 RSS 达标 |
| 移动端 | [移动策略](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-mobile-core/src/power.rs#L37-L53) 定义 Leaf 节电档位。[Mesh 守护进程](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-mesh/src/node.rs#L429-L465) 仍有 200 ms 维护和 10 ms FEC 定时器 | 不能从策略单测推断 Android 实际功耗。应在空闲时停止周期性工作，并验证必要推送仍可达 |
| 多核转发 | #336、#338 已更新共享状态。[UDP 实验服务](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-dataplane/src/udp_server.rs#L55-L96) 使用共享 socket 和同步状态 | [吞吐基准](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/crates/nexus-dataplane/src/bin/dataplane_bench.rs#L107-L128) 使用独立 worker。两条路径的争用与 I/O 成本不同。未测到 4 核真实转发 5 Gbps 或完整链路的 3.5 倍扩展 |

### 建议的合并与验收顺序

1. **先处理出口选择与首次直连。** 修正 #344 的身份匹配，给 #355 补上指定代理、固定出口、授权直连的正反用例。#356 必须在仅有 B 地址的拓扑上同时证明端到端交付和直连承载。再验证直连不可用时经 B 继续传输。
2. **同步修正测量。** 给 #347 加正负对照和多轮原始记录，让 [NAT 工作流](https://github.com/medivhc/nexus-next/blob/546be1a646fd645447222c46d49ce8648a6a99ee/.github/workflows/mesh-v2-nat-idle-bench.yml#L9-L14) 在 Mesh 代码变更时也能触发。迁移指标拒绝缺失字段，记录真实故障事件和原流身份。
3. **然后完成一条产品路径。** 接通真实授权、代理决策与 Mesh 桥，选择一条被固定出口约束的长连接进行切换和撤权验证。再走 Android 单 VPN、真机省电与多核负载测试。R413 继续保持待验收。

## 四、复核范围

- 以 [#291](https://github.com/medivhc/nexus-next/pull/291) 的设计为起点，核对了 [#299 原始评审与修复回复](https://github.com/medivhc/nexus-next/pull/299#issuecomment-8059923721)、#303、#318、#322、#336–#338 相关隔离和修补记录，重点查看 #340、#343–#347、#355、#356。评审期间 #347 和 #345 先后合入。#355 与 #356 仍按各自独立提交评审。
- 对 `main@546be1a6` 运行 6 个相关 crate 的 Rust 测试，60 项通过，0 项失败，0 项忽略。运行命令为 `cargo test --locked -p nexus-mesh-core -p nexus-mesh -p nexus-proxy-core -p nexus-proxy -p nexus-mobile-core -p nexus-dataplane --features nexus-proxy/insecure-dns-lab,nexus-dataplane/insecure-dataplane-lab`。实验特性仅用于隔离测试。
- 对 `732a9cda` 运行 KPI、netns 脚本、NAT/Leaf 和 RSS 的 16 项 Python 单测，全部通过。15 项 KPI 配置校验、评估器自检、`tools/check.py` 与 `--self-test` 通过。后续 #345 只新增策略同步 Rust 代码和测试。
- PR 现有定向测试中，#345 策略同步 2 项、#355 规划器接入 1 项、#356 守护进程 4 项均通过。补充的固定出口、指定代理、仅骨干发现 3 项断言失败，已知地址对照通过。另用合成输入验证了迁移字段缺失和 NAT 双方为零的判定。
- 公网 VPS、手机真机、独立 4 核服务器和全量 Required CI 均未在本地运行。本文引用的 netns 与 RSS 数字来自链接中的 GitHub Actions。首轮评审结束时未更改产品代码或提交 GitHub 评论。后续扩展测试（含 #357）见[代码实现评审](./Nexus-Mesh-v2-Code-Review.md)。

