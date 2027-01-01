# RFC-R415：Mesh v2 节点发现、冷启动引导与凭证续期

- **状态**：正式设计草案（Draft for Review）
- **关联追踪**：Issue #400（补齐 R400–R413 发现与引导缺口）
- **基线代码**：`main@ba738a44`（已合入 #414 Drive R414、#421 Dataplane R411/R412）+ PR #423（Track A1 `feat/mesh-v2-a1-optin-daemon`）
- **编号说明**：原 Issue #400 讨论的 `R414` 已被 `feat(drive): owner network Workspace inventory (#414)` 占用，本规范正式编号为 **`R415`**，同步补入 `docs/feature-points/nexus-mesh-v2.md` 与 `docs/measurements/mesh-v2-gates.json`。

---

## 1. 边界声明：已有基线 vs. R415 增量

为避免与 PR #423（Track A1）及现有主干重复建设，本 RFC 严格以既有原语为底座，仅设计缺失的发现、冷启动与自动续期闭环：

| 能力域 | 已在 `main@ba738a44` / PR #423 实现（直接复用，不重做） | R415 本次新增增量 |
| :--- | :--- | :--- |
| **身份与密钥** | `StaticKeypair::from_ed25519_seed_rfc7748`、`x25519_public_from_ed25519_pubkey`、`network_id_from_root_pubkey`（`nexus-mesh-core/src/noise.rs`） | `SignedNodeRecord` 与 `ObservedEndpointAttestation` 数据模型及验签状态机（`nexus-mesh-core/src/discovery.rs`） |
| **凭证签发与落盘** | `nexus mesh issue-proof`（拒绝 `--agent`、校验 `SignedRoster`、`zeroize` 清理、Unix `0o600` 原子写入 `MemberProofFile`）与 `MeshDaemon::update_local_proof()` 热更新 | 成员到期前自动续期协议、Admin 离线时的 Anchor 代存防搁浅（anti-stranding）路径、`nexus mesh inspect-proof` |
| **实时撤销与纪元** | `MeshDaemon::update_min_epoch_and_revoke(new_min_epoch, revoked_peers)`、`MeshV2Handle::update_min_epoch_and_revoke()`、LSDB 授权集清理与防 TOCTOU 重连拦截 | `SignedRoster` 变更监听与自动联动：驱动发现缓存驱逐、候选地址清理，并调用既有 `update_min_epoch_and_revoke` |
| **建连后扩散与中继** | `trusted_endpoint_introducers`（PR #378 瞬态端点与探测预算）、R403 UDP 打洞、R405 OSPF 路由、`relay.rs` 签名注册/每源限速（#392）/有界转发（#402） | L0–L3 四层冷启动编排器（`nexus-mesh/src/bootstrap.rs`）、Relay 按 `network_id` 在线视图查询、`MeshDaemon` 运行时动态注入候选端点，消除对 `--mesh-v2-peer` 的强依赖 |
| **移动端电源与门禁** | PR #419 `nexus-mobile-core` 四级电源模式与 PushHub；PR #412 2-vCPU VPS + AOSP 门禁拆分 | `Leaf` 节点 60 天 TTL / 20 天被动续期、pkarr 发布节流零额外唤醒预算，以及 `mesh-v2-gates.json` 冷启动/降级门禁 |

---

## 2. 安全原则与信任边界

- **不新建中心注册表，二进制零内置官方默认值**：复用现有 `SignedRoster`、`pkarr`、`Relay` 池与 `trusted_endpoint_introducers` 分层协同；编译产物不硬编码任何官方发现/中继默认地址（与已关闭的 #260/#262 保持一致），仅在 `nexus init` / `nexus join` 阶段由用户显式配置或邀请码写入数据目录，并在 `nexus doctor` 中对空配置给出明确指引。
- **发现层仅提供不可信提示**：任何通过 L0–L3 获得的地址均只作为拨号候选；身份归属、纪元有效性与网络准入严格收口在 `Noise_IKpsk2` 握手及 PR #423 的 `PreIssuedMeshAuth` / `revoked_peers` 校验中。
- **签名防污染、防重放、防反射**：`NodeRecord` 由设备自身 `device_key` 签名并携带跨重启单调递增 `seq`；第三方观测到的反射地址必须以独立的 `ObservedEndpointAttestation` 携带观测者签名，严禁混签进 `NodeRecord`。
- **公私网地址隔离**：写入 `pkarr`（公开可读且有载荷上限）的记录在序列化前强制剔除私网、链路本地、回环、CGNAT 与 FakeIP 网段（RFC 1918 / RFC 4193 / `169.254.0.0/16` / `fe80::/10` / `100.64.0.0/10` / `198.18.0.0/15` / loopback）；LAN 候选地址仅在已加密的 Gossip / Introducer 通道内流转。
- **出站代理收口**：所有 L1（pkarr）与外部探测流量统一复用 R197 `--egress-proxy` 配置，严禁绕过代理静默直连。

---

## 3. 核心数据模型（`crates/nexus-mesh-core/src/discovery.rs`）

纯逻辑、无 I/O、零 `std::net` 依赖（严格遵守 `tools/check.py` `PURE` 约束），使用 `postcard` 紧凑序列化以满足 `pkarr` 载荷上限（单条编码 ≤ 512 字节）。

### 3.1 `SignedNodeRecord` 与 `ObservedEndpointAttestation`

- `EndpointIp`（`V4([u8; 4])` / `V6([u8; 16])`）与 `EndpointAddr { ip, port }`；
- `RelayHint { relay_id: [u8; 8], addr: EndpointAddr }`；
- `NodeRecord`：`version(1)`、`network_id`、`node_id`、`roster_version`、`min_epoch`、`seq`、`issued_at_ms`、`expires_at_ms`、`role`、`caps`、`public_endpoints`（上限 4 条）、`relay_hints`（pkarr 上限 2 条 / gossip 上限 4 条）；
- `SignedNodeRecord`：Ed25519 域分离签名 `nexus/mesh-v2/node-record/v1`，拆分为 `sig_lo`/`sig_hi`（与 `MembershipProof` 保持一致）；
- `ObservedEndpointAttestation`：独立域分离签名 `nexus/mesh-v2/observed-endpoint/v1`，限定授权观察者与短生命周期（`ttl_ms <= 60_000`）。

### 3.2 接收端五步准入校验（Fail-Closed）

1. **网络隔离**：`record.network_id == local_network_id`；
2. **成员与撤销校验**：`record.node_id` 必须在当前已验签 `SignedRoster` 中，且不在 `revoked_peers` 集合中；
3. **边界与时钟校验**：端点/中继数量不超限；拒绝 `wall_now >= expires_at_ms` 或 `issued_at_ms > wall_now + 5min`；
4. **Ed25519 验签**：使用名册中该设备公钥验签并拒绝弱公钥（`vk.is_weak()`）；
5. **单调防重放**：`record.seq` 严格大于本地缓存最新 `seq`（与 #385 LSA 序号同目录跨重启持久化）。

---

## 4. 四层发现与冷启动引导协议

| 层级 | 来源通道 | 承载内容 | 关键约束与历史教训防线 |
| :--- | :--- | :--- | :--- |
| **L0 种子与本地缓存** | `Roster.anchor`、邀请码/`join` 种子、`<data_dir>/mesh_v2_peers_cache.json` | 首批可直连公网锚点与历史握手成功地址 | 缓存带 7 天 TTL 与每节点 4 条上限，防陈旧 NAT 映射占满探测预算 |
| **L1 PKARR 广域碰头** | 复用现有 pkarr 发布/查询源（`signal`、自建 `3341`、`dns.iroh.link`） | 紧凑编码的 `SignedNodeRecord`（仅公网地址 + ≤ 2 条 `relay_hints`，总长 ≤ 512B） | **强制发布集与查询集重叠校验**（`validate_pkarr_overlap`），启动与 `doctor` 显式校验，根治 2026-12-23 端点错位失明；统一走 `--egress-proxy` |
| **L2 多中继在线视图** | `crates/nexus-mesh/src/relay.rs` Relay 池 | 签名注册时上报 `network_id`，返回同网有界在线 peer 视图 | **多中继互补**：节点同时维持 ≥ 2 个健康 Relay 注册，消除单层 pairwise 失明；受 #392 每源限速与 #402 有界转发保护 |
| **L3 Gossip / Introducer** | 已建连 peer 间加密控制帧、`trusted_endpoint_introducers`、双轨期 legacy 通道 | 完整 `SignedNodeRecord`（可含 LAN 地址）、`ObservedEndpointAttestation`、最新 `SignedRoster` 摘要 | 仅接受名册内显式授权（`--mesh-v2-introducer` 或 `Roster.anchor`）的推荐，保持瞬态标记与 `IntroducedProbeBudget` |

### 冷启动状态机

1. **T+0ms**：通过 PR #423 `load_real_mesh_v2_context` 完成 fail-closed 本地鉴权，读取 L0（`Roster.anchor` + 邀请码种子 + `mesh_v2_peers_cache.json`，合并可选 `--mesh-v2-peer` 静态覆写）。
2. **T+0ms 并行扇出**：L0 直连握手 + L2 Relay 池并发注册与在线视图拉取 + L1 pkarr 异步查询。
3. **T+1~3s 扩散收敛**：首个 peer 握手成功后立即交换 `SignedRoster` 版本与 `SignedNodeRecord` 摘要（L3），后续打洞与多跳路由交由 R403 / R405 接管。
4. **降级兜底**：L1 全挂或 `--no-discovery` 时，仅凭 L0 缓存/种子 + L2 多 Relay 在线视图即可完成入网。

---

## 5. `MembershipProof` 自动续期、撤销联动与省电预算

- **分级 TTL 与续期窗口（已拍板）**：
  - **`Router` / `Anchor`**（桌面 / VPS）：默认 TTL **30 天**，剩余 **≤ 10 天** 触发续期（每日最多重试 1 次）；公网地址变更立即发 pkarr，稳态每 30 分钟续发。
  - **`Leaf`**（Android / 移动端）：默认 TTL **60 天**，剩余 **≤ 20 天** 触发被动续期；**零独立后台唤醒**，仅在已有前台连接、UnifiedPush 唤醒或常规心跳窗口内顺带续期，息屏待机不主动刷 pkarr（对齐 PR #419）。
- **防搁浅（Anti-Stranding）**：
  - Admin 在线时通过加密会话或双轨期 legacy 通道直接签发新 `MembershipProof`；
  - Admin 离线时将续期请求投递给常驻 `Anchor` 代存（复用 `management_inbox`），Admin 上线签发后写回 Anchor，Member 下次连入领回并原子落盘（`0o600`）+ 调用 `MeshDaemon::update_local_proof()` 热更新。
- **撤销契约**：日常单设备移除通过 `SignedRoster` 同步触发 `DiscoveryStore::apply_roster_update` + PR #423 `update_min_epoch_and_revoke`，无需递增 `min_epoch`；仅全局应急轮换时递增 `min_epoch`。

---

## 6. 功能点拆分与验收门禁（对齐 PR #412）

- **`F415-1`**：签名发现记录、观测端点独立签名、单调 `seq` 与 pkarr 公私网隔离（≤ 512B）。
- **`F415-2`**：零 `--mesh-v2-peer` 的 L0–L3 四层冷启动引导。
- **`F415-3`**：pkarr 发布/查询集重叠校验、`--egress-proxy` 收口与 L1 全挂降级入网。
- **`F415-4`**：`SignedRoster` 撤销联动发现缓存清理与重放拒连。
- **`F415-5`**：`Router`（30d/10d）与 `Leaf`（60d/20d 零独立唤醒）自动续期与 Anchor 防搁浅。

门禁项（后续合入 `docs/measurements/mesh-v2-gates.json`，按 `PASS(sim/loopback)` / `PASS(2vcpu-vps)` / `PASS(aosp)` / `NOT_RUN` / `BLOCKED` 诚实登记）：
- `G-R415-1_cold_start_zero_manual_peer`（冷启动建连 P95 ≤ 3s sim / ≤ 5s 2vcpu-vps）
- `G-R415-2_discovery_outage_degradation`（pkarr 全挂下 L0+L2 入网成功率 100%）
- `G-R415-3_revoked_record_replay_rejected`（撤销节点重放记录接受数 = 0）
- `G-R415-4_pkarr_overlap_and_lan_leak_guard`（无交集必报、pkarr 私网泄漏数 = 0）
- `G-R415-5_proof_auto_renew_and_anchor_anti_stranding`（续期会话中断数 = 0，Leaf 独立唤醒 = 0）

---

## 7. 分阶段落地路线（叠在 PR #423 之上）

1. **Phase A（当前分支）**：`crates/nexus-mesh-core/src/discovery.rs` 纯逻辑内核与单测 + 本 RFC 文档。
2. **Phase B**：`relay.rs` L2 在线视图、`node.rs` 动态候选注入与 `bootstrap.rs` L0+L2+L3 编排、`nexus mesh inspect-proof` 与名册撤销联动。
3. **Phase C**：L1 pkarr（重叠校验 + `--egress-proxy`）与 `Router`/`Leaf` 自动续期及 Anchor 代存，补齐 `mesh-v2-gates.json` 实测证据。
