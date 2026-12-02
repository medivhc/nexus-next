# 设计文档：动态中继池、网关模式与 Peer Transit（B5 / B6 / B4）

> 状态：待审核（draft，未实施）
> 来源：需求清单 `docs/requirements-from-field-testing.md` B5/B6/B4，2026-12-02 v0.3.0 全网升级与手机分流实测中暴露的连通性短板。
> 一句话目标：让 Nexus 拥有 EasyTier 式的"节点天生即中继、拓扑自愈、零配置容错"，同时保持端到端加密与身份授权模型不变。

---

## 0. 实测暴露的问题（为什么现在做）

2026-12-02 v0.3.0 升级 + 手机入网排障，单中继架构的四个故障形态全部实测命中：

| # | 故障 | 现象 | 根因 |
|---|------|------|------|
| 1 | 中继链路抖动 | 大陆↔racknerd(192.3.53.155) 反复断，全网部分节点"离线"，误判过"服务器宕机" | relay/rendezvous 单点写死，无候选、无切换 |
| 2 | 碰头服务不可达 | 手机 join 短码批准 6 连败（"连接碰头服务超时"），短码过期作废 | approve 依赖单 rendezvous |
| 3 | 手工应急 | 手工起 VPS 备胎锚点（socat 3341）+ 跳板桥接（VPS:3342→racknerd:3342），手机中继延迟 600ms→20ms | 无自动切换，全靠人肉 |
| 4 | 故障不可归因 | `nexus ls` 只显示"离线"，无法区分"对端死"vs"中继死"vs"链路死" | 无中继健康度观测 |

经验证的原型事实：VPS 备胎锚点（`nexus daemon --anchor-dev 127.0.0.1:3340` + socat 公网转发）与 racknerd 锚点双活期间，手机与两端均保持连接——**多中继拓扑有效，缺的只是自动化**。

---

## 1. 现状代码事实（v0.3.0）

- `crates/nexus-fabric-iroh/src/lib.rs`：`Relay::Custom(url)` → `RelayMode::Custom(RelayMap::from(RelayConfig::new(url)))`——**单 URL 构造 RelayMap**。iroh 的 `RelayMap` 本身支持多 `RelayConfig`（RTT 选 home relay、断线重选），CLI/名册层只透传了一个。
- `daemon --relay <url> --rendezvous <url> --anchor <域名> --anchor-dev <addr>`：中继与发现是两个独立手工配置项。
- `iroh-relay` server 特性已在编译产物中（`--anchor-dev` 即用它），普通节点开中继**不需要新依赖**。
- 连接拨号：`Transport::connect(to)` 直连失败仅回退配置的单 relay；邻居间无转接（B6 缺口）。
- 名册（roster v2 schema）：广播在线/服务/版本，无 relay 能力、无可达性信息。
- R108 自适应选路已实现（实测 15% 阈值 + 30s 驻留），目前只比较直连候选。

## 2. 设计总览

```
                 ┌──────────── 名册（roster v3）────────────┐
                 │  relay_candidates: [{url, region, rtt}]  │
                 │  reachable_via: A→[B,C], C→[B] (可达性通告) │
                 └──────────────────────────────────────────┘
   节点 A 连 C：
   ① 直连（毫秒级快速失败，零探测成本）
   ② relay 池：RelayMap 全体候选，RTT 选家，故障自动重选   ← B5
   ③ peer transit：向共同邻居 TransitDial，≤2 跳          ← B6
   稳态：R108 扩展，把 relay/transit 候选纳入实测竞争      ← 两阶段选路
   观测：doctor 输出中继健康度、可达性矩阵                 ← B4
```

## 3. B5：动态中继池 + 内网网关模式

### 3.1 中继池（自动选家与故障切换）

**名册 schema v3**：新增字段（管理设备签名，随名册同步分发）：
```toml
relay_candidates = [
  { url = "https://signal.bewith.link",  role = "anchor",  region = "US" },
  { url = "http://124.221.50.187:3341",  role = "relay",   region = "CN" },
]
```
- 谁能进池：名册内节点自申报 `relay-capable`（`daemon --serve-relay`），管理设备签发确认；防公网白嫖：relay 服务仅对名册内节点做身份认证后转发
- 客户端行为：`Endpoint` 构造时 `RelayMap` 填**全体候选**（替换现在的单 `RelayConfig`），iroh 原生按 RTT 选 home relay、断线自动重选
- 滞回策略移植 R108：新 relay 实测 RTT 比当前 home 好 ≥15% 且驻留 30s 才迁移；当前 home 失效立即切换
- **锚点降级**：锚点仍是"网页访客/passkey 入口"专用角色，不再是连通性单点（`--anchor` 语义不变）

**CLI 变更**：
- `daemon --relay` 改为可重复参数（池）；`--serve-relay [--relay-bind <addr>]` 开放本机中继
- 管理设备 `nexus relay add/remove <url>` 维护名册池；成员自动跟随，无需逐台配置
- 兼容：roster v2 客户端忽略新字段；单 relay 场景行为不变

### 3.2 内网网关模式（LAN 气闸）

```
nexus daemon --gateway            # = --serve-relay + 内嵌 pkarr + LAN 发现 + 名册标记 gateway
nexus join --via <网关节点名>      # 未经锚点，直接向 LAN 内网关申请入网
```
- 场景："局域网里只要有一台能连公网，其他设备把它作为 peer 就都联网了（不要求 peer 有公网 IP）"
- 实现：内嵌 `iroh-relay` server + `discovery-local-network`（均 iroh 现成特性）；网关把自己登记为 relay 候选（经管理设备同步）；LAN 内设备 mDNS 发现网关后经其中继/发现入网
- 网关不开公网端口时（纯 LAN），relay URL 用 LAN 地址，仅本网段可达——名册候选带 `scope = lan` 标记，出网段的节点自动忽略

### 3.3 验收

- [ ] 名册含 ≥2 relay 候选时，手工 kill 主 relay 进程，成员连接 ≤10s 自动切到备用（无手工干预）
- [ ] 手机仅配置 VPS 锚点 URL 即可入网（不再依赖 racknerd 可达）
- [ ] `--gateway` 节点在无公网 IP 的 LAN 内，LAN 中其他设备经它入网成功
- [ ] relay 服务拒绝名册外节点的转发请求（认证测试）

## 4. B6：Peer Transit（同伴转接）

### 4.1 协议

- 新 RPC：`TransitDial(target: NodeId)`。A 直连+relay 均失败后，向名册内与 C 均在线的共同邻居 B 请求转接；B `connect(C)` 后把 A-B、B-C 两条流逐包对接
- **端到端加密保持**：管道内 A↔C 用各自 NodeId 密钥重新握手，B 只见密文、只见元数据（两端的节点名/时长/字节数），转接入 B 的 audit
- **跳数 ≤2**：不做 relay 链（延迟倍增、审计断链、故障域耦合）
- 滥用防护：B 默认拒绝转接（opt-in `--allow-transit`，或管理策略授权 `transit.allow@<设备>`）；单 B 同时转接流数上限

### 4.2 可达性通告（冷启动优化）

- 名册/邻居连接周期性宣告"我能直达哪些节点"（学习 EasyTier 的路由传播）：A 在拨号前就知道"C 可经 B"
- 建立连接时**并行**发起直连 + transit，首包延迟从"串行穷举失败后转接"的秒级压到 ~1 RTT
- 通告由实际活跃连接背书（不是猜测转发），防通告风暴：每节点通告表 ≤ 名册大小，发布周期 ≥30s

### 4.3 两阶段选路（与 R108 的关系）

- **建立时**：固定顺序 直连 → relay 池 → transit。直连毫秒级快速失败，零探测成本拿到默认可用路径
- **稳态**：R108 自适应扩展——候选集从{直连}扩为{直连, 各 relay, 各 transit 路径}，后台实测 RTT/丢包，≥15% 改善且驻留 30s 才迁移主路径；当前路径失效立即切换
- 即 transit 不永久垫底：进入候选池后靠实测竞争，但"劣化到需要转接"本身是常态兜底而非目标路径

### 4.4 性能预算（诚实版）

单包路径：A 加密 → B 解密 → B 用户态拷贝 → B 加密 → C 解密。比 EasyTier 单进程 TUN 转发多一层 AEAD + 1-2 次用户态拷贝，**两者都不是零拷贝**（EasyTier TUN 同样走用户态且每跳加密）。现代 CPU 上 ~µs 级/包，SSH/串流（几十 Mbps）无感知瓶颈；代价集中在转接节点 CPU/带宽。这是"身份与授权"的常数值安全税，仅兜底路径支付。

### 4.5 验收

- [ ] A↔C 无直连路径、relay 池全断时，经共同邻居 B 自动转接连通（端到端 curl 通）
- [ ] B 侧 audit 记录转接元数据；B 上无法还原 A↔C 明文
- [ ] B 拒绝未授权转接（默认 opt-in 测试）
- [ ] 可达性通告使 A 首次连 C（经 transit）的首包 RTT ≤ 2×直连 RTT
- [ ] 稳态下 transit 路径与直连实测竞争，直连恢复后主路径迁回

## 5. B4：中继健康度与链路诊断（doctor）

`nexus doctor [--node <远端>]` 输出（远端经 R124 诊断通道读取）：
- relay 候选逐一探测：TCP/TLS 握手时间、当前是否 home、最近失败时刻
- rendezvous 可达性、pkarr 发布/查询最近成功时间
- 对每 peer：当前路径、候选路径数、最近 5 分钟丢包率、连接成功率
- DNS：`.internal` 解析测试、pkarr 域名解析测试
- 结论行：把"节点离线"归因为 中继不可达 / 链路抖动 / 对端宕机 / 本机 VPN 未激活 四类
- 事件源：`manage events` 增加中继连接/断开/切换事件类型（`relay.home.changed` 等）

## 6. 实施拆分（PR 粒度，按依赖排序）

| PR | 内容 | 依赖 | 规模预估 |
|----|------|------|----------|
| P1 | 名册 v3 relay_candidates 字段 + 管理端 `nexus relay add/ls/rm` | 无 | 小（wire + roster + CLI） |
| P2 | fabric-iroh：RelayMap 多候选构造 + home 切换事件 + R108 滞回复用 | P1 | 中 |
| P3 | `daemon --serve-relay` + relay 节点认证（名册内成员才能转发） | P1 | 小（iroh-relay 特性已编译） |
| P4 | `--gateway` 模式 + LAN 发现 + `join --via` | P3 | 中 |
| P5 | TransitDial RPC + 管道对接 + opt-in 授权 + audit | P2 | 中大（协议新增） |
| P6 | 可达性通告（名册 + 邻居连接信令） | P5 | 中 |
| P7 | `nexus doctor` + manage events 事件类型扩展 | P2 | 小 |

里程碑：P1-P3 落地即可消除"单中继单点"（今天的三个故障形态 1/2/3 全部闭环）；P5-P6 完成 EasyTier 式拓扑自愈；P7 让一切可归因。

## 7. 明确不做（Non-Goals）

- 不做 relay 链（>2 跳）——延迟、审计、故障域都不可接受
- 不做带宽汇聚（MPTCP）——E10 已论证，Android 内核无 MPTCP
- 不做 L3 mesh（全局 TUN 组网）——维持"L7 身份 overlay 默认 + `--tun` 兼容层可选"的既有架构决策
- relay 不替名册外设备转发（防公网白嫖），不做匿名中继

## 8. 决策记录（2026-12-02 定稿）

1. **relay 进池条件：要求健康实测。** 流程 = 节点自申报 `--serve-relay` → 管理设备经 R124 探测通道实测（TCP 握手 + 一次真实转发探测）→ 通过后签发入池。实测结果进名册（region/rtt/healthy），失败退回候选池外。理由：中继是可用性关键路径，"能连上"必须是验证过的事实而非声明；探测是管理设备已有能力（P1 顺手实现），成本可忽略。
2. **明文 HTTP relay：允许为低安全档。** 端到端加密（NodeId 握手 + AEAD）保证中继只见密文，明文 relay 不泄露内容，仅暴露"你在用它"的元数据。名册候选带 `insecure = true` 标记，CLI/管理 UI 首次使用提示一次；有域名的 relay 应上 TLS。正式发布版建议 TLS 化，但接受 IP 直连作为自建过渡档（今天 VPS 备胎即此形态）。
3. **TransitDial 默认策略：名册成员默认允许，agent 凭据禁止，可全局关闭。** 理由：转接只见密文+元数据、入 audit，风险可控；默认允许才换来 EasyTier 式零配置体验（否则每个新节点都要手动 opt-in，体验倒退）。`--allow-transit false` 一键关闭；agent 凭据一律不可发起或承担转接（凭据授权最小化原则）。
4. **roster v3 兼容：接受 optional 字段渐进升级。** 全部新字段 optional，0.2.0/0.3.0 忽略未知字段（实测混跑互通已验证）；管理设备签发 v3 名册时不要求全员升级，字段随成员版本灰度生效。
5. **可达性通告隐私：分权可见。** 完整可达性矩阵仅管理设备可见（归因诊断用）；成员只接收"与自己相关的最小候选集"（自己要连谁，才推谁的可经路径），不广播全网拓扑给每个成员。通告仍由实际活跃连接背书，发布周期 ≥30s 不变。
