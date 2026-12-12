# Nexus Connectivity Resilience：Relay Pool、Rendezvous HA、LAN Gateway 与 Peer Transit

> 设计状态：定稿
> 适用范围：B5 Dynamic Relay Pool、B6 Peer Transit、B4 Connectivity Diagnostics
> 本文定义目标架构、协议约束和验收标准；功能是否交付以代码和自动化验收结果为准。

## 1. 目标与架构原则

Nexus 提供稳定、可诊断、可自愈的跨设备连接能力，在保持设备身份、端到端加密和最小权限授权模型不变的前提下，消除单一 Relay 和单一 Rendezvous 服务带来的可用性单点，并在直连和基础设施中继均不可用时，允许经过受信任设备转接。

架构由四个相互独立的部分组成：

~~~text
Identity & Policy
  ├── Signed Roster
  └── Signed Connectivity Config
          │
          ├── Discovery Plane
          │     └── Rendezvous Pool
          │
          ├── Data Plane
          │     ├── Direct P2P
          │     ├── Relay Pool
          │     └── Peer Transit（单中间节点）
          │
          └── Diagnostics
                ├── Relay / Rendezvous Health
                ├── Peer Reachability
                └── Path Events
~~~

必须遵守以下原则：

1. 设备身份和授权以网络根密钥及签名配置为准；发现结果、在线状态和链路测量不能替代身份认证。
2. Rendezvous 负责发现和引导，不承载设备间业务数据；Relay 负责转发，不解密端到端业务内容。
3. 直连优先，Relay Pool 提供基础设施级容灾，Peer Transit 作为最后一级可达性兜底。
4. Relay、Rendezvous、LAN Gateway 和 Internet Exit 是不同能力，不得混为一个开关或一种节点角色。
5. 动态 RTT、健康状态和可达性属于运行时数据，不写入长期有效的身份名册签名内容。
6. 所有自动切换都必须有可观测事件、明确的失败原因和可重复的验收测试。

## 2. 身份、配置与兼容性

### 2.1 Signed Roster

Signed Roster 继续负责网络身份和成员关系，包括根公钥、设备 NodeId、设备名称、角色、撤销信息、网页登录凭证以及现有 Anchor 配置。

现有 Roster 的规范化签名内容和历史格式兼容规则必须保持有效。不得通过直接向旧签名结构追加字段的方式引入 Relay Pool、Rendezvous Pool 或动态链路状态。

### 2.2 Signed Connectivity Config

新增独立的根密钥签名配置，用于分发网络连接策略。配置至少包含：

~~~text
ConnectivityConfig {
  schema_version
  revision
  network_root
  roster_version
  relay_candidates[]
  rendezvous_candidates[]
  transit_policy
}
~~~

Relay Candidate 的稳定配置字段：

| 字段 | 含义 |
|---|---|
| id | 网络内唯一标识 |
| url | Relay 服务地址 |
| region | 管理侧声明的区域标签 |
| scope | wan 或 lan |
| insecure | 是否显式允许非 TLS 传输 |
| priority | 管理侧配置的优先级 |
| capabilities | Relay 支持的能力 |

Rendezvous Candidate 至少包含唯一标识、服务地址、区域、优先级和安全传输属性。

Connectivity Config 必须由网络根密钥签名，并绑定 network_root、roster_version 和单调递增的 revision。客户端验证签名、网络归属和 revision（必须严格大于本机已接受的版本；同一 revision 内容不同按冲突处理、保留现有配置）后才能应用配置。roster_version 只随签名记录签发时的名册版本、供诊断与审计，客户端**不**拿它和本机名册比对（配置与名册各自独立分发，根签名已证明配置的权威性）；旧客户端忽略独立配置对象并继续使用其支持的连接配置，不要求旧客户端解析新字段。

### 2.3 配置与运行时状态分离

以下信息不得作为管理侧静态配置写入 Signed Roster 或长期有效的 Connectivity Config：

- 当前 RTT、丢包率、抖动和带宽测量值；
- 当前 home relay、当前活跃路径；
- Relay 健康状态和最近一次探测结果；
- 临时 Peer Reachability；
- 临时在线状态和连接计数。

这些信息由节点本地测量，或由经过身份验证的管理诊断通道汇总。运行时报告必须带有报告者、测量时间和有效期，过期数据不得继续作为可达性事实使用。

## 3. B5：Dynamic Relay Pool

### 3.1 Relay 候选管理

每个节点从已验证的 Signed Connectivity Config 获取 Relay 候选集合。候选集合允许包含公网 Relay 和受限于特定 LAN 的 Relay。

Relay 进入网络候选池必须满足：

1. 节点以设备身份申报 Relay 能力，例如启用 --serve-relay。
2. 管理设备确认该设备具有相应的 Relay 服务权限。
3. 管理设备通过 R124 探测通道完成 TCP/TLS 握手、Relay 分配检查和一次真实端到端转发探测。
4. 探测通过后，管理设备签发新的 Connectivity Config，将该 Relay 加入候选池。
5. 探测失败的节点不得进入可用候选池；已经入池的节点在持续健康检查失败后标记为不可用。

自申报只代表候选意愿，不代表服务已经可用，也不自动获得转发授权。

### 3.2 客户端选择与故障切换

客户端将所有当前有效且本地可达的候选配置到 iroh RelayMap，由 iroh 的 home-relay 机制选择和管理具体 Relay。Nexus 不重复实现一套与 iroh 冲突的单 Relay RTT 选择器。

路径层计划复用 R108 自适应策略（**尚未实现**：当前 R108 只用于代理 TCP 在直连与所列出口之间的选择，见 FEATURES R108 与 [#47](https://github.com/medivhc/nexus-next/issues/47)）。R108 现有的滞回规则是：

- 候选路径比当前路径的实测 RTT 改善至少 15%，且当前路径已驻留满 30 秒（不要求候选的优势连续保持 30 秒），才允许主动迁移。
- 当前路径明确失效时立即启动故障切换，不等待滞回窗口。
- Relay 不可用时对该候选执行退避探测；恢复并通过健康检查后重新进入候选集合。
- 对同一网络中的不同对端，允许选择不同的 home relay，不要求全网固定使用同一台 Relay。
- LAN scope 候选只允许在其声明的可达范围内参与选择。

Relay 故障不承诺底层 QUIC 连接一定无缝迁移。故障后必须自动重新拨号和恢复控制连接；SSH 会话、文件传输等上层业务是否能够无感恢复，取决于对应应用的会话保持或断点续传能力，必须单独验收，不能把 Relay 切换等同于应用会话迁移。

### 3.3 Relay 接入授权与安全

Relay 转发权限必须受网络身份和资源策略约束，不允许成为匿名公共代理。

Relay Admission Capability 至少绑定：

- network_root 和 relay_id；
- 发起设备 NodeId；
- 允许的操作范围；
- 有效期、唯一 nonce 和撤销状态；
- 连接数、速率或流量等资源限制。

Relay 入口必须实际验证 Admission Capability，或使用等效的受控接入机制。不能仅因为 iroh RelayMap 已配置候选，便声称 Relay Server 已完成名册成员认证。未实现入口授权前，不得将该 Relay 作为面向公网的受控成员 Relay 发布。

**当前实现（R129）采用的等效机制**：成员中继（`nexus daemon --serve-relay`）在 iroh-relay 的接入回调里按连接方的设备身份（NodeId）放行，`crates/nexus-fabric-iroh/src/pool.rs` 的 `Admission`：

- 只准入当前签名名册里的设备，名册变化时随之更新；管理设备探测中继时临时准入的探测端点，最多 60 秒有效；
- 每台设备最多 8 条中继连接；超出或不在名册里的连接被拒绝并计入拒绝次数（`nexus relay ls` 可见）；
- 没有单独签发、带 relay_id 和 nonce 的 Admission Capability 对象，撤销即“从名册移除”。速率与流量限制沿用 iroh-relay 的默认配置。

**锚点自带的中继（`nexus anchor serve`）不是受控成员 Relay**：它要服务浏览器网页节点的临时身份（不在名册里），所以不做名册准入，只按客户端限速（`crates/nexus-cli/src/anchor.rs`）。它只转发端到端加密数据；设备默认优先使用网络自有的成员中继作 home（R182），锚点中继作为兜底。

端到端加密保护设备间业务内容，但 Relay 仍可能观察到连接双方标识、源地址、连接时间、流量大小和持续时间等元数据。Relay 不得获得设备间业务明文。

生产环境默认要求 TLS。非 TLS Relay 仅允许通过 insecure = true 显式配置（签名连接配置里的候选用 `insecure` 字段；`nexus daemon` 的 `--relay` / `--rendezvous` 用 `--insecure-relay` 开关）；CLI 和管理 UI 必须明确提示其元数据暴露风险，不能静默降级。唯一例外是回环地址（127.0.0.0/8、::1、localhost）上的 `http://`：流量不出本机，允许不带开关，但仍打印风险提示。已知缺口：Android 应用内选择的中继由 `nexus-android` 直接组装传输配置、不经命令行，目前没有这项检查。Anchor 网页和 Passkey 入口继续要求 HTTPS；浏览器临时访客权限与设备 Relay 权限相互隔离。

### 3.4 CLI 与管理接口

~~~text
nexus relay add <url>
nexus relay ls
nexus relay rm <id>
nexus relay probe <id>
nexus daemon --serve-relay [--relay-bind <addr>]
~~~

daemon --relay 支持配置多个候选，管理侧的 Relay 变更通过 Signed Connectivity Config 分发。成员不需要逐台手工修改 Relay 地址。

## 4. Rendezvous Pool：发现服务高可用

Rendezvous Pool 与 Relay Pool 独立配置、独立探测和独立故障切换。一个服务可以同时部署 Relay 和 Rendezvous，但二者在协议、健康状态和故障归因上必须分开。

客户端支持多个 Rendezvous Candidate：

- 发布设备地址记录时，向所有当前健康的 Rendezvous 服务发布同一份经过设备签名的记录。
- 查询时优先并行查询可用服务，验证记录签名、网络归属、版本和有效期后使用结果。
- 任意一个返回有效且未过期记录的服务即可完成发现，不要求所有服务达成 quorum。
- 单个 Rendezvous 故障不得阻断其他服务上的发布和查询。
- 服务恢复后自动重新参与发布和查询。
- Rendezvous 不可用不得导致已有直连或 Relay 数据通道被主动关闭。

短加入码流程不得依赖单一 Rendezvous 地址。加入码记录必须具备明确有效期，并支持服务故障后的重试和备用服务查询。二维码或长加入码保留为不依赖短码服务的引导方式；Rendezvous 故障不得绕过管理设备审批、设备身份验证或名册签发。

~~~text
nexus daemon --rendezvous <url>   # 可重复指定多个服务
nexus rendezvous ls
nexus rendezvous probe <id>
~~~

## 5. LAN Gateway

### 5.1 能力边界

LAN Gateway 是局域网发现和局域网 Relay 能力的组合，不自动代表 Internet Exit Gateway。

~~~text
LAN
  ├── Gateway
  │     ├── Local Discovery
  │     └── LAN Relay
  ├── Device A
  └── Device B

WAN
  └── 其他 Nexus 节点
~~~

LAN Gateway 可以帮助同一 LAN 内的设备发现彼此，并通过 Gateway 建立受控连接。它不能仅凭拥有 LAN 地址，就让公网节点访问该私有地址。

如果需要让外部设备访问 Gateway 后方的 LAN 设备，Gateway 必须另外拥有可从外部到达的 Overlay 连接或可用的公网 Relay 路径；不得把私有 LAN 地址作为全网可用地址发布。

### 5.2 发现与入网

~~~text
nexus daemon --gateway
nexus join --via <gateway-node>
~~~

Gateway 通过 LAN Discovery 发布自身身份和 LAN scope 的连接能力。成员根据当前网络环境判断 LAN 候选是否可达；LAN 候选不得泄露给不在相应 LAN 范围内的成员作为可用路径。

join --via 只指定入网请求的传递路径，不绕过根密钥信任、管理员审批、设备身份创建和 Signed Roster 验证。

Internet Exit Gateway、默认路由接管和全局 TUN 出口属于独立功能，不包含在本设计的 LAN Gateway 中。

## 6. B6：Peer Transit

### 6.1 转接模型

当 A 无法直接连接 C，且 A 当前可用的 Relay 路径也不可用时，A 可以请求共同在线的受信任设备 B 作为一个中间转接节点。

~~~text
A  ─────── B  ─────── C
       A-B       B-C

A 与 C 建立端到端加密会话；
B 只转发加密后的数据，不终止 A-C 的身份握手和业务加密。
~~~

每条 Peer Transit 路径最多包含一个中间节点，即 A-B-C 两段连接。禁止递归转接和多级 Transit 链。

B 必须是同一网络中已登记、当前在线且被授权承担转接的设备，并且能够分别连接 A 和 C。目标设备不在当前网络名册中时，Transit 必须拒绝。

### 6.2 TransitDial 与端到端安全

新增 TransitDial 请求，至少包含目标 NodeId、请求方身份、有效期和授权上下文。

- A 向候选 B 发起 TransitDial，B 验证请求方、目标设备、网络归属和本机转接策略。
- B 与 C 建立第二段连接后，建立 A 到 C 的端到端加密通道。
- A 与 C 使用各自 NodeId 完成端到端身份验证；B 不持有 A-C 会话密钥，不解密业务内容。
- B 的审计记录只包含必要的元数据：请求方、目标方、转接节点、时间、持续时间、字节数、策略结果和失败原因。
- 转接连接必须绑定短期 Transit Capability，限制目标、转接节点、有效期和资源使用范围。

### 6.3 授权与资源控制

Transit 发起权限与 Transit 服务权限分开管理：

- 已登记的普通成员可以按网络策略发起 Transit 请求。
- 节点成为 Transit 服务节点，必须同时满足本机明确启用和管理策略授权；未启用时默认拒绝承担转发。
- Agent 凭据不得发起 Transit，也不得使其宿主设备在 Agent 权限下承担 Transit。
- 设备可按连接数、并发流数、带宽、总流量和运行时长设置上限。
- 节点达到资源上限时拒绝新请求，不影响已有直连和 Relay 连接。
- 管理员可按设备或设备组撤销 Transit 服务权限；本机可以随时关闭服务。

建议 CLI：

~~~text
nexus transit status
nexus transit enable [--max-connections <n>（默认 8，0 不限）] [--max-bandwidth <rate>] [--max-bytes <量>] [--max-duration <时长>]
nexus transit disable
nexus transit policy [--requests allow|deny] [--servers disabled|any|<设备,...>] [--deny <设备>] [--undeny <设备>]   # 管理设备
nexus transit connect <目标> [--via <转接设备>]
nexus transit reachability   # 全网可达性矩阵，仅管理设备
~~~

参数名以 `nexus transit <子命令> --help` 为准。

### 6.4 Reachability Advertisement

节点只发布由实际活跃连接背书的可达性信息，不发布推测出来的路由。

- 通告由发布节点身份签名，并包含目标 NodeId、可经路径、观测时间和有效期。
- 通告周期不得短于 30 秒；过期通告立即从候选路径中移除。
- 成员只接收与自身连接需求相关的最小候选集，不接收全网拓扑。
- 完整可达性矩阵仅对具备管理诊断权限的设备开放。
- 通告不得改变设备身份、名册成员关系或 Transit 授权结果。
- 通告不可用时，连接仍可通过实际拨号和健康探测完成，不得将通告作为唯一连通性依据。

## 7. 统一路径选择策略

单个对端的连接路径按以下优先级建立：

1. **Direct P2P**：优先尝试直连，快速判定失败，不等待长超时。
2. **Relay Pool**：直连未能在短窗口内建立时，使用当前有效的 Relay 候选；可利用 iroh RelayMap 的多候选选择和故障重选。
3. **Peer Transit**：直连与 Relay 均不可用时，查询有效 Reachability Advertisement，向获准的共同邻居发起 TransitDial。

已知可达路径时，可以采用带短暂启动间隔的并发拨号，减少串行失败带来的建连等待。无论采用串行还是并发，最终都必须经过身份验证和策略授权。

稳态路径选择计划复用 R108（**尚未实现**，见 FEATURES R108 与 [#47](https://github.com/medivhc/nexus-next/issues/47)；当前直连/Relay 之间由 iroh 自身切换，Transit 由 R184 的自动转接规则建立）：

- 对直连、Relay 和 Transit 路径测量 RTT、丢包和抖动。
- 候选路径相对当前路径至少改善 15%，且当前路径已驻留满 30 秒，才触发主动迁移。
- 当前路径失效时立即切换，不等待 30 秒。
- Relay Pool 内部的 home-relay 选择由 iroh RelayMap 管理；R108 负责不同路径类型之间的选择，避免重复实现同一层的 Relay 选择器。
- 直连恢复后，经过滞回确认再迁回直连，避免路径频繁抖动。

路径状态必须明确区分：已配置、已探测、可拨号、当前活跃和最近失败。不能把配置存在、发现到地址或曾经连接成功视为当前可达。

## 8. B4：Connectivity Diagnostics

提供统一诊断入口：

~~~text
nexus doctor
nexus doctor --node <device>
nexus relay probe <id>
nexus rendezvous probe <id>
~~~

诊断输出至少包含：

| 维度 | 诊断信息 |
|---|---|
| 本机网络 | 网络接口、默认路由、DNS、VPN/TUN 状态 |
| Direct | 对端地址候选、直连探测结果、RTT、丢包和最近失败时间 |
| Relay | 每个候选的 TCP/TLS 握手、Relay 分配和真实转发探测、RTT、当前 home 状态 |
| Rendezvous | 服务可达性、发布和查询结果、最近成功时间、记录有效期 |
| Peer Transit | 候选转接节点、授权结果、资源限制、当前路径和拒绝原因 |
| Peer | 当前活跃路径、候选路径数、连接成功率、最近路径切换事件 |
| 事件 | Relay/Rendezvous 上下线、home relay 变化、Transit 建立/拒绝、路径迁移 |

管理设备可以通过 R124 诊断通道读取远端节点的诊断数据，但必须遵守现有 Management Scope 授权。

诊断结果应给出有证据支持的归因，例如本机网络异常、Rendezvous 不可达、Relay 不可达、直连失败、Transit 未授权或对端无响应。无法确定时必须显示“原因未知”或“证据不足”，不得仅凭单次连接失败断言远端设备宕机。

manage events 增加结构化事件类型，包括但不限于：

- relay.candidate.unhealthy
- relay.home.changed
- rendezvous.unreachable
- rendezvous.recovered
- transit.requested
- transit.established
- transit.denied
- path.changed

事件包含节点、时间、路径类型、候选标识、结果和可用的测量摘要，不记录业务明文或不必要的敏感数据。

## 9. 安全与隐私约束

1. 网络成员身份以根密钥签名的名册为准，任何发现服务、Relay 或 Transit 节点都不能自行扩展成员资格。
2. Relay 和 Transit 只转发端到端加密数据，不终止其他设备之间的业务会话。
3. Relay Admission Capability 和 Transit Capability 均须短期有效、目标绑定、可撤销，并具有资源约束。
4. Agent 凭据不能获得设备级 Relay 或 Transit 服务权限。
5. Relay 和 Transit 仅服务于授权网络成员，不提供匿名中继或任意公网转发。
6. 完整拓扑仅向管理诊断权限开放；普通成员只获得完成自身连接所需的最小可达性信息。
7. 非 TLS Relay 必须显式配置并展示风险；生产环境优先使用 TLS。
8. 诊断和审计只保留连接元数据与必要的策略信息，不收集端到端业务明文。

## 10. 验收标准

### 10.1 Relay Pool

- [ ] 至少两个独立故障域的 Relay 同时进入候选池，客户端能够建立 Relay 连接。
- [ ] 主 Relay 进程退出、端口不可达和网络黑洞三种故障下，客户端均能自动切换到备用 Relay。
- [ ] 故障检测到备用路径可用的时间不超过 10 秒。
- [ ] Relay 恢复后重新通过健康检查并回到候选池，不发生持续来回切换。
- [ ] 非 TLS Relay 未显式标记 insecure 时被拒绝；显式启用时 UI/CLI 给出风险提示。
- [ ] 未授权设备不能使用受控 Relay；Relay 不读取端到端业务明文。

### 10.2 Rendezvous Pool

- [ ] 至少两个 Rendezvous 服务配置相同网络的签名记录。
- [ ] 任意一个服务不可用时，设备仍能通过其他服务完成发布和查询。
- [ ] 单个服务恢复后自动重新参与服务。
- [ ] 短加入码在单服务故障时仍可完成加入；所有服务不可用时，长加入码或二维码流程仍可使用。
- [ ] 过期、签名错误或网络归属不匹配的记录均被拒绝。

### 10.3 Roster 与配置兼容

- [ ] 现有 Roster 签名和历史存储格式仍能正确读取、验证和同步。
- [ ] 新 Connectivity Config 可独立验证根签名、网络归属和 revision。
- [ ] 旧客户端不因未知 Connectivity Config 而拒绝原有名册或连接流程。
- [ ] 新客户端能够在旧节点未升级的情况下按能力协商使用兼容路径。

### 10.4 LAN Gateway

- [ ] 同一 LAN 内的设备能够发现 Gateway，并通过它完成受管理员控制的入网。
- [ ] LAN scope 地址不会被错误地作为公网可达地址分发。
- [ ] 没有公网可达路径的 LAN Gateway 不会被误判为公网 Relay。
- [ ] join --via 不绕过设备审批和名册签名验证。
- [ ] LAN Gateway 不会未经独立配置就接管 Internet 默认路由。

### 10.5 Peer Transit

- [ ] A 与 C 无直连、Relay 全部不可用时，可以经共同授权节点 B 建立 A-C 端到端加密连接。
- [ ] B 无法解密 A-C 的业务内容，审计中能记录必要的转接元数据。
- [ ] 未启用本机服务权限或未获得管理策略授权的 B 必须拒绝转接。
- [ ] Agent 凭据不能发起 Transit 或授权宿主设备承担 Transit。
- [ ] 超出连接数、带宽或流量限制时拒绝新请求。
- [ ] 目标不在名册内、Capability 过期或被撤销时必须拒绝。
- [ ] 直连恢复后，R108 能在滞回策略下迁回直连。

### 10.6 Reachability 与 Diagnostics

- [ ] 通告只基于真实活跃连接，过期信息不会继续参与选路。
- [ ] 普通成员无法读取完整网络可达性矩阵。
- [ ] 管理设备能够查看完整诊断信息和结构化路径事件。
- [ ] 故障注入可以区分本机网络、Rendezvous、Relay、Direct 和 Transit 授权问题；证据不足时不输出确定性归因。

## 11. Non-Goals

- 不实现多级 Peer Transit；最多一个中间转接节点。
- 不实现任意 Relay 链或匿名公共中继。
- 不实现 L3 Mesh 或默认全局 TUN 组网；维持 L7 身份 Overlay 为默认架构，TUN 作为独立兼容能力。
- 不实现 MPTCP 或多 Relay 带宽汇聚。
- 不把 LAN Gateway 等同于 Internet Exit Gateway；互联网出口能力另行定义和授权。
- 不承诺 Relay 故障时底层 QUIC 连接无损迁移；由传输重连和上层会话恢复共同保证业务连续性。
