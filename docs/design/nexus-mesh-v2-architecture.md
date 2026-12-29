# Nexus Mesh v2 统一组网与代理数据面架构设计（RFC）

- **文档版本**：v1.0（Phase 0 冻结基线）
- **日期**：2026-12-25
- **基线仓库**：`medivhc/nexus-next`
- **基线 Commit SHA**：`c35bf98bf1d7d10b53ca2aa1eaade40a248d4fca`（`main@c35bf98`）
- **关联需求**：`R400`–`R413`（见 [FEATURES.md](../../FEATURES.md) 与 [功能点与验收标准](../feature-points/nexus-mesh-v2.md)）
- **KPI 红线配置**：[docs/measurements/mesh-v2-gates.json](../measurements/mesh-v2-gates.json)

---

## 1. 背景、目标与现状代码级审计

### 1.1 目标定位

Nexus Next 的下一代网络核心（**Nexus Mesh v2**）旨在用**单一原生 Rust 进程**同时超越 **EasyTier**（组网、多协议穿透、多跳路由与 L3 虚拟网段）和 **Clash / Mihomo**（规则分流、Sniffing、加密 DNS 与现代代理协议栈），并在**移动端功耗**与**Linux 多核服务端转发性能**上取得结构性代差优势。

### 1.2 基线 `main@c35bf98` 源码审计结论

通过源码级审计确认，当前实现存在四类无法通过微调参数绕过的结构性天花板，因此决定**跳过旧 iroh 热路径修补**，直接建设全新分层的 `v2` 数据面与事件驱动架构：

| 维度 | 基线源码证据（`main@c35bf98`） | 结构性瓶颈 |
| --- | --- | --- |
| **组网与传输** | `crates/nexus-fabric-iroh/src/transit.rs:11`、`crates/nexus-cli/src/tun.rs:161`、`vendor/iroh` | 仅 QUIC/UDP + HTTP/WS DERP 中继；Peer Transit 写死单跳 via，无多跳 OSPF/距离矢量路由；TUN 仅为 `198.18.0.0/16` FakeIP L4 代理，无 L3 虚拟网段、无 CIDR 子网代理、无 ICMP/原始 IP 转发、无 TCP/WSS 直连隧道、无 RS-FEC/压缩。 |
| **规则与代理** | `crates/nexus-net-core/src/lib.rs:366-688`、`proxy_engine.rs:13-61`、`crates/nexus-runtime/src/adaptive.rs:194` | 原生仅 3 种匹配器（`Domain`/`DomainExact`/`Cidr`），无 TLS/HTTP/QUIC Sniffing、无 GeoIP/GeoSite/RULE-SET、无 DoH/DoT/DoQ、无 FakeIPv6、丢弃非 A/AAAA DNS 记录；机场协议靠外部 `clash-rs` 子进程回环 SOCKS5 双重拷贝（且禁用 `proxy-providers` 与 `sniffer`）；`adaptive.rs` 在探测过期时阻塞真实 TCP 连接最高 1s。 |
| **移动端功耗** | `crates/nexus-fabric-iroh/src/pool.rs:531`、`android/.../ApprovalNotifier.java:36`、`crates/nexus-runtime/src/connectivity.rs:29-30`、`crates/nexus-cli/src/daemon.rs:385-386` | 即使有 R281，仍有 9 个未节流后台循环：`monitor_relays` 每 500ms 唤醒且每 1.5s 新建完整 TCP+TLS 握手 `GET /ping`（2,400 次/小时）；`ApprovalNotifier` 每 3s 经 JNI 建 3 个 Tokio runtime 并向全名册（含离线节点）发 RPC；`follow_connectivity_sync` 每 10s 扇出 4 节点；iroh `RemoteStateActor` 每 5s 打洞；`daemon.rs` 漏加 Android 判断导致手机默认承担流式 Peer Transit；全接管下每流无缓存 JNI 查 UID。 |
| **服务端数据面** | `crates/nexus-cli/src/main.rs:58`、`crates/nexus-runtime/src/lib.rs:1158-1215`、`datagrams.rs:1-78`、`transit.rs:618-759` | 服务端运行在 `tokio::runtime::Builder::new_current_thread()` 单线程上，核心 `Node<T, S>` 与 `IrohTransport` 遍布 `!Send` `RefCell`；Exit UDP 走可靠有序 QUIC 流（队头阻塞 + 每包 `Vec` 分配 + 每包 `flush` + 每流 128 KiB 缓冲 + `BiLock` 锁竞争）；UDP Transit 单协程 `recv_from`，每包抢两次全局 `Mutex` + 两次 BLAKE3 + 一次堆分配；TUN 单包拷贝 + 无界队列 + 20ms 忙等关闭。 |

---

## 2. 架构原则与不可逾越的安全红线

1. **安全红线不变（继承 `AGENTS.md` §5）**：
   - **先选合法出口，再选到该出口的路径**：R107 硬约束（`region`、`fixed_exit`、`stable_egress`）绝对优先于 R108 与任何机场测速/负载均衡。
   - **Fail-Closed 边界**：`.internal`、`Reject`、未知/冲突 UID、上游失败、DNS 失败绝不因路径优化或故障回退而跨出口/跨地域漂移或未经授权降级 `Direct`。
   - **零信任身份根**：保留 Nexus Ed25519 设备身份与根签发 `MembershipGrant`/审批机制，去中心化路由广播仅在已授权成员间生效，不引入静态明文共享口令接管整网。
2. **严格分层与静态门禁（兼容 `tools/check.py`）**：
   - 纯逻辑状态机 crate（`nexus-mesh-core`、`nexus-proxy-core`）强制 `#![forbid(unsafe_code)]`，禁用 `SystemTime`/`Instant`/`std::net`/`std::fs`/`tokio`/`rand`，可 100% 在确定性仿真下复现与模糊测试。
   - `v2` 通过新建干净 crate 与可切换后端接入，双轨并跑直至所有量化 KPI 与端到端验收超越 EasyTier + Clash 后再翻转默认并退役旧热路径。
3. **诚实验证分级**：
   - 任何验收严格标注 `PASS(sim)` / `PASS(netns)` / `PASS(real-vps)` / `PASS(real-device)` / `FAIL` / `NOT_RUN` / `BLOCKED(...)`；禁止用仿真结果宣称真机耗电或公网穿透通过。

---

## 3. Crate 分层与双平面演进架构

```mermaid
flowchart TB
  subgraph Shells["应用外壳与平台入口"]
    CLI["nexus-cli (Linux/macOS/Windows)"]
    AND["nexus-android (Single VpnService)"]
    IOS["iOS NEPacketTunnelProvider (Phase 2.5/3 预留)"]
    REL["nexus-relay (单二进制 443 复用中继)"]
  end

  subgraph Mobile["移动端公共内核 (<25 MiB RSS 约束)"]
    MCORE["nexus-mobile-core (电源档位/Push订阅/懒打洞/UID缓存/FFI)"]
  end

  subgraph Planes["控制面与数据面解耦"]
    CTRL["Control Plane (Async): Roster / Approval / Vault / RPC / Push Hub"]
    EDGE["WebNode Edge Adapter (精简 iroh/WS，仅浏览器与旧版过渡)"]
    DP["nexus-dataplane (Multi-Core Send+Sync: SO_REUSEPORT / Slab / ArcSwap FIB / GSO-GRO / io_uring)"]
  end

  subgraph Proxy["原生单进程代理与规则引擎"]
    PCORE["nexus-proxy-core (PURE: Trie/Geo/MRS/Sniff/DNS/FakeIP/R107-R108)"]
    PIMPL["nexus-proxy (VLESS/Reality/Trojan/SS/Hy2/TUIC/VMess/WG/DoH)"]
  end

  subgraph Mesh["原生多传输 L3/L4 组网引擎"]
    MESHCORE["nexus-mesh-core (PURE: Noise/OSPF FIB/NAT状态机/RS-FEC/SessionMobility)"]
    MESH["nexus-mesh (Raw UDP / QUIC RFC9221 Datagram / TCP+TLS / WSS / STUN-Punch)"]
  end

  CLI --> CTRL
  CLI --> DP
  AND --> MCORE
  IOS --> MCORE
  MCORE --> CTRL
  MCORE --> DP
  REL --> DP
  REL --> MESH
  CTRL --> EDGE
  DP --> PCORE
  DP --> PIMPL
  DP --> MESHCORE
  DP --> MESH
  PIMPL --> PCORE
  MESH --> MESHCORE
```

### 3.1 新 Crate 职责与 `tools/check.py` 边界（规划）

| Crate | 分层属性 | 核心职责 | 依赖禁令 |
| --- | --- | --- | --- |
| `nexus-mesh-core` | **PURE**（无 `unsafe`、无 I/O、无时钟） | Noise_IKpsk2 握手帧与密钥派生规格、L3/L4 统一包头、64-bit 重放窗口、确定性 IPv4/IPv6 分配、OSPF-like LSA/FIB/ECMP/滞回、NAT 穿透状态机、自适应 RS-FEC/熵检测压缩策略、会话路径切换策略 | 禁 `tokio`/`std::net`/`std::fs`/`SystemTime`/`Instant`/`iroh`/`unsafe` |
| `nexus-mesh` | Transport I/O | Raw UDP、QUIC (RFC 9221 Datagram)、TCP+TLS、WSS(443)、STUN/UDP/对称NAT/TCP 打洞执行器、单二进制 `nexus-relay` 复用监听 | 禁 `turmoil`/`iroh`/`nexus-runtime` |
| `nexus-proxy-core` | **PURE**（无 `unsafe`、无 I/O、无时钟） | Radix CIDR Trie、反序域名 Trie、Aho-Corasick Keyword、GeoIP/GeoSite/MRS 零拷贝只读解析、Clash/Mihomo YAML 与 providers 清洗审计、TLS/HTTP/QUIC SNI 嗅探解析、DNS 分流与 FakeIPv4/v6 状态机、统一单次路由决策 | 禁 `tokio`/`std::net`/`std::fs`/`SystemTime`/`Instant`/`iroh`/`unsafe` |
| `nexus-proxy` | Proxy I/O | VLESS(Reality/Vision)、Trojan、SS(AEAD+2022)、Hysteria2、TUIC v5、VMess、WG Outbound、SOCKS5(TCP+UDP+Auth)、HTTP(S)、DoH/DoT/DoQ、策略组与后台无阻塞 `url-test`/R108 探测 | 禁 `turmoil`/`iroh`/`clash-rs` 子进程 |
| `nexus-mobile-core` | Mobile FFI Core | 4 档可配置电源模式（`UltraSave/Leaf`、`Balanced/Smart`、`AlwaysOn/Mesh`、`OnDemand/Extreme`）、息屏/充电/网络状态机、单一长连 Push 通知消费、懒打洞触发器、UID→Package LRU 缓存、`<25 MiB` 内存硬预算 | 禁轮询型全局后台线程、`turmoil` |
| `nexus-dataplane` | Multi-Core Data Plane | `Send + Sync` per-core `SO_REUSEPORT` worker、零分配 Slab 池、`ArcSwap` 无锁 FIB/会话表、`recvmmsg`/`sendmmsg`、`UDP_SEGMENT`(GSO)/`UDP_GRO`、TUN `IFF_VNET_HDR`、Linux >=5.10 可选 `io_uring`、机房零加密快路径 | 禁 `!Send` `RefCell`、热路径阻塞锁与堆分配 |

---

## 4. 核心子系统详细设计

### 4.1 支柱一：原生多传输 L3/L4 组网引擎（R401–R405）

#### 4.1.1 统一线缆包格式与 Noise_IKpsk2 会话层（R401）

- **握手与身份绑定**：采用 `Noise_IKpsk2`（静态密钥直接绑定节点 Ed25519 → X25519 派生密钥，PSK 绑定 `network_id` 域分隔哈希），1-RTT 建立会话并校验双端有效 `MembershipGrant`。
- **硬件自适应加密协商**：握手能力位携带硬件特性，双方均支持 AES-NI / ARMv8-CE 时协商 **`AES-256-GCM`**，否则回退 **`ChaCha20-Poly1305`**；高信任同机房/VPC 节点支持管理员显式策略开启 `PLAINTEXT_INTRA_VPC`（仍保留 64-bit SessionID 与可选认证标签，默认严格关闭）。
- **传输无关的统一数据帧（24 字节定长头 + 负载 + 16 字节 AEAD Tag）**：

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| Ver(4)|Type(4)|     Flags     |          PayloadLen           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        SessionID (64-bit)                     |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                   Monotonic Counter / Nonce (64-bit)          |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  [Optional: HopTTL(8) | DstNodeShort(24) | FecShardMeta...]   |
|  Encrypted Payload (L3 IPv4/IPv6 / L4 Stream / Control / FEC) |
|  AEAD Tag (128-bit)                                           |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

- **防重放与压缩**：接收端维护 2048-bit 滑动重放窗口（O(1) 位运算，无锁原子更新）；发送端对 `>256B` 载荷执行快速首段字节熵评估（阈值 `< 7.2 bits/byte`），跳过已加密 TLS/QUIC/音视频流，仅对明文 RPC/HTTP/终端/SMB 启用 LZ4（实时优先）或 Zstd（带宽受限）。

#### 4.1.2 混合多协议传输矩阵与无感迁移（R401、R402）

同一 `SessionID` 下挂载多条底层 `TransportLink`，路径管理器按实时健康度无缝切换：

| 传输通道 | 适用场景 | 核心机制 |
| --- | --- | --- |
| **Raw UDP（主路径）** | 常规公网/内网/P2P 直连 | 零协议栈开销、支持 `UDP_SEGMENT`(GSO)/`UDP_GRO` 与 `recvmmsg`/`sendmmsg` |
| **QUIC (RFC 9221 Datagram)** | 高丢包/运营商 UDP 轻度限速/多路径 | L3/UDP 流量走不可靠 `DATAGRAM`（零队头阻塞），控制与大块文件走可靠流 + BBRv3 |
| **TCP + TLS 1.3** | 企业防火墙禁 UDP / 严重 UDP 限速 | 长连接复用 + 长度前缀封装，保持会话级加密端到端不降级 |
| **WSS (443 伪装)** | 严苛 DPI / 仅放行 443 HTTPS 代理环境 | 标准 TLS 1.3 ALPN `http/1.1` WebSocket 帧封装，与 `nexus-relay` 443 端口复用 |

- **迁移保证（<300ms 不断流）**：新链路完成单包 `PATH_CHALLENGE/RESPONSE` 校验后，立即通过 `ArcSwap` 切换活跃发送路径，旧路径保留 2s 排空窗口吸收在途乱序包；由于 `SessionID` 与上层 L3 IP / L4 流状态独立于底层五元组，Wi-Fi↔5G 切换或单跳断开时活跃 TCP/UDP 零中断。

#### 4.1.3 复杂 NAT 穿透、弱网加速与单二进制中继（R403、R404）

- **NAT 探测与打洞状态机**：
  1. 双端口 STUN 探测判定 NAT 类型（Open / Full Cone / Restricted / Port-Restricted / Symmetric）。
  2. 锥形 NAT 走双向并发 UDP 打洞。
  3. **对称 NAT 增强**：单侧对称时固定端扫描/响应，双侧对称时根据样本探测端口分配步长（增量/随机）执行**生日悖论批量并发打洞**（受限于发送速率预算与时间窗，移动端 `UltraSave` 下仅在有真实流量且预算允许时触发）。
  4. UDP 全部失败时自动尝试 **TCP 同时打开（Simultaneous Open）打洞**，再失败则无缝回退至最优公网骨干节点或 `nexus-relay`（443 端口 UDP/QUIC/WSS 复用）。
- **弱网抗丢包（R404）**：
  - `<= 300B` 控制包、DNS、TCP SYN/ACK 与交互流支持轻量 2x 双发（可按丢包率自动启停）。
  - 单跳丢包率持续超过阈值（默认 `>3%`）时，仅在该丢包跳点上开启**自适应 Reed-Solomon FEC**（冗余率随实时丢包动态调整 10%–35%，最大延迟窗口 <= 15ms），恢复后自动关闭以节省带宽和电耗。

#### 4.1.4 真 L3 虚拟网段、去中心化 OSPF 多跳路由与子网代理（R405）

- **虚拟地址与 MagicDNS**：
  - 按 `BLAKE3("nexus-v2-ip" || network_id || node_id)` 确定性派生 IPv4（默认 `100.64.0.0/10` 子段，支持管理员静态覆写与冲突确定性探测）与 IPv6 ULA（`fd00::<net48>:<node64>`）。
  - MagicDNS 同时解析 `<device>.internal` / `<service>.<device>.internal` 的 `A` 和 `AAAA` 记录，TUN 原生承载 ICMP/TCP/UDP/任意 IP 协议。
- **零信任链路状态多跳路由（OSPF-like）**：
  - **角色分离**：全功能节点（`Router`）参与 LSA 泛洪并可作为多跳转发跳点；移动/计费节点默认为 `Leaf`，不发 LSA 泛洪、不承担中转，仅从 1 个选定锚点接收增量压缩路由摘要。
  - **合成链路代价**：
    $$\text{cost}(e) = \text{RTT}_{\text{ewma}}(e) + W_{\text{loss}} \cdot \text{loss}(e)^2 + P_{\text{hop}} + P_{\text{metered}}(e)$$
  - Dijkstra 计算全网最短路径与等价多路径（ECMP），变更带滞回门限（新路径需优于当前路径 `max(15ms, 15%)` 且稳定 3s，故障切换无滞回即时生效），目标多跳收敛 `< 1s`。
- **CIDR 子网代理与公网骨干**：
  - 节点可通过策略宣告 `--proxy-subnet <CIDR>`（附带源节点/角色访问控制策略），其余节点自动学习路由并在 L3 透明转发至对应内网网段。
  - 任何检测到具备可达公网 IPv4/IPv6 且非移动/非计费的成员节点，默认自动加入网内多跳骨干池（支持 `--no-transit` 显式关闭）。

---

### 4.2 支柱二：单进程原生代理与规则引擎（R406–R408）

#### 4.2.1 单次决策流水线（Single-Pass Unified Pipeline）

彻底消除 `clash-rs` 子进程与本地回环 SOCKS5 二次转发，所有入站（TUN L3/L4、Mixed SOCKS5 TCP+UDP+Auth、HTTP(S)、Linux TProxy）汇入同一条单进程管线：

```text
Packet / Stream In
  ├─► [1] UID / Process 识别（Android/Linux 带 LRU 缓存，未知/冲突 fail-closed）
  ├─► [2] L3 虚拟网段判断：命中网内虚拟 IP / 子网代理 CIDR → 直接走 nexus-mesh L3/L4 快路径
  ├─► [3] 域名恢复：FakeIPv4/v6 反查 → 未命中则执行 TLS SNI / HTTP Host / QUIC SNI 嗅探
  ├─► [4] 极速规则引擎 (<20 µs)：
  │        Layer 0: .internal & 全局 Reject & 全局 R107 Policy（最高优，不可被订阅覆盖）
  │        Layer 1: App × 域名/SNI/CIDR/Geo/Port 交叉规则
  │        Layer 2: App 整应用策略
  │        Layer 3: Clash/Mihomo 规则集（DOMAIN/SUFFIX/KEYWORD/REGEX/GEOIP/GEOSITE/RULE-SET/MRS/DST-PORT/SRC-IP/AND-OR-NOT）
  ├─► [5] R107 硬约束过滤（region / fixed_exit / stable_egress）→ 候选为空直接拒绝（零直连泄露）
  └─► [6] 策略组 / R108 无阻塞自适应选路（后台异步探测，绝不阻塞真实连接）
           ├─► Direct
           ├─► Nexus Mesh Exit（原生 L4 流 / 不可靠 Datagram，支持多跳）
           └─► 原生代理出站（VLESS-Reality/Vision / Trojan / SS-2022 / Hysteria2 / TUIC / VMess / WG / SOCKS5 / HTTP）
```

#### 4.2.2 规则引擎与 DNS 关键优化
- **匹配数据结构**：IP CIDR 用 256-way Radix Trie；域名后缀用反序压缩 Trie；Keyword 用 Aho-Corasick 自动机；GeoIP/GeoSite/MRS 文件编译为紧凑只读镜像并支持 `mmap`（移动端零堆拷贝，大幅降低 RSS）。
- **原生加密 DNS**：内置 DoH / DoT / DoQ / UDP / TCP 上游池，完整支持 `nameserver` / `fallback` / `nameserver-policy`、`fake-ip-filter`、FakeIPv4 + FakeIPv6、以及 `HTTPS`/`SVCB`/`SRV`/`TXT`/`MX` 全记录转发与 TTL 缓存。

---

### 4.3 支柱三：移动端极速省电架构（R409–R410）

#### 4.3.1 四档可配置电源模型（默认 `UltraSave / Leaf`）

| 档位 | 节点角色 | 后台轮询定时器 | 推送与同步 | P2P 打洞策略 | 典型待机功耗目标 |
| --- | --- | --- | --- | --- | --- |
| **`UltraSave / Leaf`（默认）** | 纯叶子（禁 Transit/Gossip） | **0 个高频定时器** | 单一长连服务端 Push（自适应心跳 45s–180s） | **按需懒打洞**（仅对有真实流量的对端触发）；息屏暂停测速与闲置隧道 | **≤ 0.5%/h**（唤醒 ≤ 1 次/分，空闲 TLS 握手 = 0） |
| **`Balanced / Smart`** | 纯叶子 | 仅极低频必要维护 | 单一长连 Push | 对收藏/最近活跃对端保活，其余按需懒打洞 | ≤ 1.0%/h |
| **`AlwaysOn / Mesh`** | 叶子或可选成员 | 低频多路径健康检查 | 长连 Push + 直连热备 | 保持活跃对端直连热备，支持入站零延迟直连唤醒 | 充电/强网极客场景 |
| **`OnDemand / Extreme`** | 休眠叶子 | **完全休眠** | 仅靠 FCM/UnifiedPush 唤醒入站 | 仅前台出站触发唤醒隧道，空闲即彻底释放 Socket | **< 0.3%/h** |

- **场景自动切换策略**：支持配置条件触发（如“充电且 Wi-Fi → `Balanced`/`AlwaysOn`；拔电息屏 3 分钟 → `UltraSave`；电量 <20% → `OnDemand`”）。
- **消灭历史 9 大耗电源**：彻底移除 1.5s TLS `/ping`、3s 全名册 JNI `ApprovalNotifier`、10s 4 节点 `ConfigSync`、5s 周期打洞、1s `clash-rs` 轮询与 Android 误开 Transit；Android `VpnService` 增加 `UID → PackageName` LRU 缓存（TTL 60s + 包安装广播失效）。
- **iOS 50 MiB 硬红线前置**：`nexus-mobile-core` 统一管理 Android JNI 与未来 iOS `NEPacketTunnelProvider` FFI；全静态池化内存 + `mmap` 规则/Geo 库，将移动端常驻 RSS 压在 **< 25 MiB**。

---

### 4.4 支柱四：服务端多核零拷贝高性能数据面（R411–R412）

1. **控制面 / 数据面彻底分离**：
   - 控制面（Roster/Approval/RPC/API/路由计算）产出不可变快照 `Arc<RoutingSnapshot>`，通过 `ArcSwap::store` 原子发布给数据面；数据面永不持有控制面锁，彻底消除 `new_current_thread()` 与 `!Send` `RefCell`。
2. **Per-Core 无锁转发引擎**：
   - 启动 `N` 个（默认等于物理核数）绑核 worker，通过 **`SO_REUSEPORT`** 由内核 RSS 哈希直接分发 UDP 流至各核，减少跨核缓存行乒乓。
   - 每个 worker 独占预分配 **Fixed Slab Packet Pool**（每槽 2048B / 65536B 供 GSO/GRO 聚合），转发热路径实现 **0 次堆分配、0 次 `Mutex` 锁**。
3. **批量系统调用与内核卸载**：
   - UDP 收发全线使用 `recvmmsg` / `sendmmsg`（单次批处理 up to 64 包）并开启 Linux `UDP_SEGMENT` (GSO) 与 `UDP_GRO`。
   - Linux TUN 启用 **`IFF_VNET_HDR`**（virtio-net GSO/checksum offload），将 TCP/UDP 分段卸载至内核/网卡。
   - Linux 内核 `>= 5.10` 提供特性开关与运行时探测启用 **`io_uring`** 异步收发环，旧内核/macOS/Windows 自动回退至 `recvmmsg`/标准多核事件循环。
   - Exit 节点转发 UDP 直接映射至原生不可靠 Datagram 通道，彻底消灭可靠 QUIC 流的队头阻塞与每流 128 KiB 内存浪费。

---

## 5. KPI 量化验收门禁（机器可判定）

所有阈值版本化存放在 [docs/measurements/mesh-v2-gates.json](../measurements/mesh-v2-gates.json)，由 [`tools/bench_vs_easytier_mihomo.py`](../../tools/bench_vs_easytier_mihomo.py) 统一评测与落盘。

门禁按实际可用硬件拆分为两层：
- **`required`（13 项，发布必过，`--require-required`）**：适配 **2 vCPU（AMD EPYC 7K83）/ 1.9 GiB 内存 / 50 GiB 盘**公网 VPS + Linux `netns` + CI `AOSP` 模拟器，不依赖 4 核 VPS 或物理 Android 真机。
- **`optional`（4 项，扩展/硬件参考，不阻塞发布）**：4 核 VPS 扩展项与实体 Android 真机物理电池耗电；无对应硬件时允许为 `NOT_RUN`，但严禁使用 `sim`/`netns` 冒充 `PASS(real-device)` 或 `PASS(real-vps)`。

| 层级 | 支柱 | 门禁 ID | 硬红线 | 最低证据环境 |
| --- | --- | --- | --- | --- |
| `required` | **组网 vs EasyTier** | `mesh_loss_throughput_ratio` | 5%–15% 丢包吞吐 **≥ 1.2×** EasyTier | `netns` + `real-vps` |
| `required` | **组网 vs EasyTier** | `mesh_loss_p99_ratio` | 5%–15% 丢包 echo p99 **≤ 0.8×** EasyTier | `netns` + `real-vps` |
| `required` | **组网 vs EasyTier** | `mesh_nat_punch_rate_delta` | 复杂 NAT（含对称 NAT）打洞率 **≥** EasyTier（差值 `≥ 0`） | `netns` + `real-vps` |
| `required` | **组网 vs EasyTier** | `mesh_migration_recovery_ms` | 切网/单跳故障迁移 **≤ 300 ms** 且活跃 TCP 断流数 `= 0` | `netns` + `real-vps` |
| `required` | **组网 vs EasyTier** | `mesh_ospf_convergence_ms` | 多跳 OSPF 拓扑变更收敛 **≤ 1000 ms** | `sim` + `netns` |
| `required` | **代理 vs Clash** | `proxy_rule_match_us` | 规则引擎匹配 p99 **≤ 20 µs/req** | `host` bench |
| `required` | **代理 vs Clash** | `proxy_rss_ratio_vs_combined` | 单进程 RSS **≤ 0.60×** (`Mihomo + EasyTier` RSS 之和) | `host` / `aosp` |
| `required` | **移动端轻量化** | `mobile_rss_mib` | 移动端常驻 RSS **≤ 25 MiB**（满足 iOS 50 MiB 上限） | `aosp`（或 `real-device`） |
| `required` | **移动端省电** | `mobile_idle_wakeups_per_min` | `UltraSave/Leaf` 后台唤醒 **≤ 1.0 次/分钟** | `aosp`（或 `real-device`） |
| `required` | **移动端省电** | `mobile_idle_tls_handshakes_per_hour` | `UltraSave/Leaf` 空闲新建 TLS 握手 **= 0 次/小时** | `netns` / `aosp` |
| `required` | **服务端性能（2 vCPU）** | `server_2core_gbps` | 2 vCPU Linux VPS（EPYC 7K83 / 1.9 GiB）加密 UDP/L3 转发 **≥ 2.5 Gbps** | `real-vps` / `baremetal` |
| `required` | **服务端性能（2 vCPU）** | `server_2core_scaling_ratio` | 2 核吞吐 **≥ 1.75×** 单核吞吐（87.5% 并行效率） | `host` / `real-vps` |
| `required` | **服务端性能** | `server_hotpath_heap_allocs_per_pkt` | 数据面热路径每包堆分配 **= 0** | `host` bench (alloc counter) |
| `optional` | **移动端省电（真机参考）** | `mobile_idle_drain_pct_per_hour` | `UltraSave/Leaf` 8h 真机静置掉电 **≤ 0.5%/h**（非阻塞） | `real-device` |
| `optional` | **移动端省电（真机参考）** | `mobile_active_drain_ratio` | 真机日常混合浏览耗电 **≤ 0.70×** (`Clash + EasyTier`)（非阻塞） | `real-device` |
| `optional` | **服务端性能（4 核扩展）** | `server_4core_gbps` | 4 核 Linux 加密 UDP/L3 转发 **≥ 5.0 Gbps**（非阻塞） | `real-vps` / `baremetal` |
| `optional` | **服务端性能（4 核扩展）** | `server_4core_scaling_ratio` | 4 核吞吐 **≥ 3.5×** 单核吞吐（非阻塞） | `host` / `real-vps` |

---

## 6. 分阶段垂直闭环实施计划

| 阶段 | 涵盖需求 | 核心交付物 | 退出条件（Exit Criteria） |
| --- | --- | --- | --- |
| **Phase 0（已完成）** | `R400` | 本 RFC、`FEATURES.md` & `docs/feature-points/nexus-mesh-v2.md`、`mesh-v2-gates.json`、`tools/bench_vs_easytier_mihomo.py` + 单测 | `tools/check.py` + `--self-test` + `bench` 自检与单测全绿 |
| **Phase 1：组网底座** | `R401`–`R405` | `nexus-mesh-core`、`nexus-mesh`、`nexus-relay`（443 复用）、L3 虚拟网段 + OSPF 多跳 + CIDR 子网 + 全套 NAT 打洞 + RS-FEC | `sim` + `netns` + 2 vCPU 公网 VPS 实测满足全部组网 `required` KPI |
| **Phase 2：原生代理 + 移动端内核** | `R406`–`R410` | `nexus-proxy-core`、`nexus-proxy`（淘汰 `clash-rs`）、`nexus-mobile-core`（4 档电源 + 零轮询 Push + `<25 MiB`）、Android `v2` 单 VPN 接线 | 代理全协议/规则/Sniffing/DoH 通过；CI `AOSP` + `netns` 达成 RSS/唤醒/零空闲握手 `required` 红线（真机物理掉电为 `optional`） |
| **Phase 3：服务端数据面** | `R411`–`R412` | `nexus-dataplane`（控制/数据分离、`SO_REUSEPORT` per-core、Slab、ArcSwap、GSO/GRO、`IFF_VNET_HDR`、可选 `io_uring`） | 2 vCPU VPS（EPYC 7K83 / 1.9 GiB）达成 `≥ 2.5 Gbps`、`≥ 1.75×` 2 核扩展、热路径 0 堆分配（4 核 `≥ 5.0 Gbps` / `≥ 3.5×` 为 `optional`） |
| **Phase 4：切换默认与退役** | `R413` | SSH/Drive/Vault/Approval 切入 `v2` 流复用、精简 WebNode 边缘桥接、`v2` 翻转为默认并移除 `clash-rs` 与旧热路径 | 全量 13 项 `required` KPI（`--require-required`）+ Required CI + 2 vCPU 公网跨网 + 独立安全审查全绿 |

---

## 7. 关键风险与缓解措施

1. **对称 NAT 端口预测误触发导致流量/电量浪费**：严格在 `nexus-mesh-core` 设定单次打洞发包上限、冷却退避与移动端电源档位门控（`UltraSave` 仅在真实流量触发且有限预算内执行）。
2. **原生代理协议栈实现复杂与兼容差异**：按“纯逻辑解析/状态机 (`nexus-proxy-core`) + 协议 I/O (`nexus-proxy`)”拆分，复用成熟安全加密原语（`ring`/`rustls`），以真实 Clash/Mihomo 配置与官方协议测试向量做回归门禁。
3. **双轨迁移期破坏已有能力**：Phase 1–3 通过 `--transport-backend v2` 特性开关与新 crate 隔离，确保现有 `R01–R300` CI 零退化；仅在全量门禁达标后进入 Phase 4 切换默认。
4. **仿真成绩冒充真机成绩**：[`tools/bench_vs_easytier_mihomo.py`](../../tools/bench_vs_easytier_mihomo.py) 强制在 JSON 门禁中声明 `min_env`，`sim` 数据无法点亮需要 `real-device` 的功耗门禁，只能给出 `NOT_RUN` 或 `BLOCKED(real-device)`。
