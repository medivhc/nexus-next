# R288–R292 共享中继池、健康迟滞、自动转接兜底、公共后备与出口/RTT 验收

本文件是 R288–R292 的可判定验收条目（Given/When/Then）与功能点映射；实现与测试证据在对应提交中。真机/公网/AOSP 场景按环境标 `NOT_RUN`，不得以回环/仿真结果冒充。

## R288 共享中继池与去除 home 单点

- **F288-1 池内中继常连与共同已连接中继保证**
  - Given 多个节点共享候选池，直连被禁，各节点优先级偏好不同；When 全部上线；Then 每节点对所有可拨号池内中继保持活跃连接，任意两节点存在共同已连接中继即可真实通信（不依赖 transit）；单台真实回环中继退出/黑洞后，池内其他已连接中继 10 秒内接管，已有连接/流不被关闭，不出现零已连接中继。
  - Given 一个候选 DNS 失败；Then 其他候选照常连接，失败候选记录 DNS 原因并按退避重试。
- **F288-2 用户面去除 home 措辞与 JSON 兼容**
  - Given 任意中继状态；When 输出 `relay ls`/`doctor`/`doctor --node` 人类文本；Then 不含不区分大小写的 `home`/`主中继`，逐条显示状态与原因；JSON 保留 `home`/既有字段兼容并标为弃用。
- **F288-3 每端点 16 条上限、确定性选择与成本边界**
  - Given 20 个自有候选和两个同配置节点；When 构建池；Then 每端点最多连接 16 条（公共后备开启时预留 4 条给公共，自有最多 12；关闭时 16 条全给自有），两端选择集合确定一致，超限候选带“超出每端点 16 条上限未连接”原因列出；不复制业务数据面。

## R289 RTT 自适应探测与隔离/恢复迟滞

- **F289-1 RTT 自适应探测超时**
  - Given EWMA 样本（无样本/100ms/1s/2s/5s；代理 6.4s/20s）；When 计算探测超时；Then 直连 `clamp(4×EWMA, 5s, 20s)`、经代理 `clamp(4×EWMA, 15s, 40s)`；探测间隔不小于 `max(5s, timeout)` 且同轮不重叠。
- **F289-2 已连接探测失败不单独隔离 + 隔离门槛**
  - Given 已连接且无连接级错误/黑洞证据；连续 `/ping` 失败只进入降级，不隔离、不推 `unhealthy`；Given 连接失败需连续 ≥3 次且持续 ≥`max(15s, 2×timeout)` 且有可用备选；黑洞需 ≥5 次且 ≥`max(30s, 3×timeout)`；无备选时永不隔离/不移出。
- **F289-3 恢复连续成功迟滞/退避/flap 与稳定窗口**
  - Given 隔离候选；恢复需连续 2 次成功且间隔 ≥2s，退避 2s 起翻倍封顶 30s；单次成功不恢复，迁移各记一次 `unhealthy/recovered`；稳定满 30s 清累计；120s 内 3 次短断开且持续 ≥15s 才计 flap；主动降级不计 flap/清累计；`relay.home.changed` 本 run 不从池/故障路径发出。
- **F289-4 DNS 失败单候选隔离、保留已有连接、代理不绕过**
  - Given 候选 A 已连接而 DNS/探测持续失败、B 正常；推进 60 秒；Then A 连接不拆除、不因 ping 隔离，B 不受影响；A 未连接且 DNS 持续失败时满阈值后隔离、原因显示 DNS 并 2s→30s 退避；配置 `--egress-proxy` 时绝不绕过代理。

## R290 无共同中继时自动转接兜底与拒绝原因可观测

- **F290-1 无活跃路径 peer 的自动 transit 兜底与可用性恢复**
  - Given 名册内目标当前无任何活跃路径且持续超过 missing grace（默认 15s，受电源模式 tick 约束）；When 自动转接 tick；Then 仅向当前活跃成员查询目标可达性，有候选即按 UDP 优先/预测 RTT/NodeId 拨号建立一经转接（最多 1 跳跃点，make-before-break），不套用 R252 活跃慢路径的收益门；失败退避 30s 起翻倍至 300s。
- **F290-2 发起方/承担方拒绝原因可观测**
  - Given 候选为空/无活跃连接/服务端拒绝/等待退避；When 自动转接失败；Then 发起方记录原因和 `transit.denied` 事件（不递增承担方 `TransitReport.denied`），`doctor --node` 与 `transit status` 展示 `transit_denied`/`no_transit_candidate`/`no_active_peer` 中文原因与时间/退避；承担方拒绝保留 `TransitReport.denied/last_denial` 且 `transit_unauthorized` 仅承担方视角触发。
- **F290-3 有界扇出/上限/退避/策略边界与旧 R132/R252 回归**
  - 每次 tick 最多处理 2 个缺失目标，单成员查询超时 3s，无候选冷却 60s，同一退避窗口最多一条事件；`requests_allowed=false`/`NEXUS_TRANSIT_AUTO=0`/无活跃连接时不空转、不拨号，记录原因；活跃慢路径仍受 R252 收益门约束，R132 手动转接与 R188 默认策略不变。

## R291 公共中继默认作为共享池后备（可配置关闭）

- **F291-1 公共后备默认入池与故障自动接管**
  - Given 未关闭公共后备；When 未给中继、只给 `default`、只给自建、混写、显式公共 URL、配置候选+CLI+锚点等组合；Then 公共后备按上文矩阵默认入池且规范化去重，属于严格低于自有候选的最低档（预留 4/16 名额）；自有全部不可用时公共后备自动接管且无零中继窗口，自有恢复后新路径回自有档且不拆已有流。
- **F291-2 关闭开关一致性与兼容**
  - CLI `--public-relay-fallback on|off` > 环境 `NEXUS_PUBLIC_RELAY_FALLBACK` > 默认 `on`，非法值报 `invalid_input` 并退出 107（仓库 `EXIT_INVALID_INPUT`；订正 spec 中“退出 2”的旧口径）；关闭只停止自动注入，不抹掉显式 `default`/公共 URL；`disabled` 永不复活；Android R285 `ConnectionSettings.relay_public_fallback` 默认 true 且 false 必须显式传给核心（本 run 只做核心侧解析契约，不触碰 Android Java/UI/持久化）；公共后备关闭且无自有候选时如实显示中继禁用。
- **F291-3 告知文案、诊断与隐私/可用性边界**
  - Given 开关 on/off × 有/无自有 × 接管/全部不可用；When `relay ls`/`relay ls --json`/`doctor`/`doctor --node`；Then 展示对应中文告知（公共后备开启/关闭、元数据告知、关闭方式、接管原因），不含 home/主中继；Android 文案指向 R285 公共中继后备开关不引用 CLI 旗标；不泄露凭据；真实公网/蜂窝可达性与移动耗电 `NOT_RUN`。

## R292 中继出口绕过 VPN、DNS 修复与 RTT 分解/优化

- **F292-1 出口验证、自身排除不变量与 socket 保护 fail-closed**
  - 核心自身 UID 在所有 capture/受管策略/代理引擎模式下保持 disallowed；出口契约按 socket 创建点分类：A Nexus 平台层 `EgressProtector`/`NetworkBinder` 接口（fake provider 可返回 `Protected`/`ProtectFailed`/`NoUnderlyingNetwork`），B vendored iroh/iroh-relay 拨号 socket 经 `RelayDialSocketHook` 在创建后 connect 前注入保护/绑定（中继真实拨号路径已接入，失败不 connect），C 外部 DNS 解析器改走物理 DNS/禁假 DNS/IP literal/300s 缓存且 endpoint 传入自定义 `dns_resolver`；保护失败或物理 DNS 不可达且无兜底时 fail-closed：不拨号/不发送、记录 `relay_egress_blocked` 并切换候选。真机 JNI 读取非 VPN network 物理 DNS 的 `AndroidJniDnsResolver` 随 protector 在 `nativeStart` 安装；真机/AOSP 行为 `NOT_RUN`。
- **F292-2 中继 DNS 解析来源修复与单候选失败切换**
  - 拒绝 `198.18.0.0/16` 与 VPN 自身假 DNS，优先非 VPN 物理网络 DNS、IP literal、非 VPN 缓存（TTL≤300s，网络/代理变更失效）；Android 生产解析器经 JNI 读 `NET_CAPABILITY_NOT_VPN` network 的 `LinkProperties.getDnsServers()`，`nativeStart` 随 protector 一起 `set_global_dns_resolver`；endpoint 自定义 `dns_resolver` 使中继 dial 不查询假 DNS；单候选 DNS 失败不拖累其他候选、不拆已连接候选；配置 `--egress-proxy` 时目标域名经代理 CONNECT，绝不回退直连；解析 socket 仅依赖 self disallowed，不向假 DNS 查询。
- **F292-3 分段 RTT 可观测与数值预算**
  - Given 本机 loopback 真实中继与延迟/失败注入；When `relay probe`/端到端 echo；Then wire 三步 `tcp/relay_handshake/relay_forward` 名称和顺序不变、`ProbeReport` 不新增必需字段，`detail` 带稳定 `key=value` 分段（`dns_ms/resolver_source/tls_ms/upgrade_ms/register_ms/forward_connect_ms/path_rtt_ms/overhead_ms` 等，缺项标 `-` 不造数），本地 diag 事件 `relay.egress`/`relay.probe.breakdown`/`path.rtt`（采样有界）；loopback ≥20 样本硬门：握手 p95≤1s、echo p95≤100ms、overhead p95≤50ms；现场预算仅以真机同条件实测为准，`NOT_RUN`。
- **F292-4 复用/预连接、探测与数据面分离、就近优选与弱网联动**
  - 已连接且 30s 内有选中路径活动的候选跳过新建 `/ping`，空闲按 R289 间隔复查；连接复用稳定期无重复握手；同档按实测 RTT 就近优选并保持滞回、不跨自有/公共档；活跃/空闲序列与 R289 隔离恢复联动测试保持；真机/AOSP 出口脚本与现网/蜂窝/Caddy 实测 `NOT_RUN`。
