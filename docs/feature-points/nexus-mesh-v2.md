# Nexus Mesh v2 功能点与验收标准（R400–R413）

- **上游架构设计**：[docs/design/nexus-mesh-v2-architecture.md](../design/nexus-mesh-v2-architecture.md)
- **KPI 门禁定义**：[docs/measurements/mesh-v2-gates.json](../measurements/mesh-v2-gates.json)
- **基线提交**：`main@c35bf98bf1d7d10b53ca2aa1eaade40a248d4fca`

> 所有新功能点均纳入 `tools/check.py` 功能点级追溯检查；凡需真机/公网 VPS 的项目在未完成对应环境实测前如实标注 `NOT_RUN` / `BLOCKED(real-device)`，禁止用仿真成绩冒充真机通过。

---

## Phase 0：自动化对比基准与 KPI 门禁（R400）

### R400 Mesh v2 跨方案对比基准与 KPI 门禁套件
- **F400-1**：Given 版本化门禁配置 `docs/measurements/mesh-v2-gates.json`，When 执行 `python3 tools/bench_vs_easytier_mihomo.py --validate-gates`，Then 校验全部 4 大支柱的门禁 ID 唯一性、运算符、阈值有限性与最低证据环境声明；发现非法配置返回非零退出码。
- **F400-2**：Given 包含 Nexus 与 EasyTier/Mihomo 实测数值的 JSON 测量包，When 执行 `--evaluate`，Then 自动计算相对比率（如 5%–15% 丢包吞吐比 `≥ 1.2`、p99 比 `≤ 0.8`、单进程 RSS 占 `Clash+EasyTier` 之和 `≤ 0.6`、4 核扩展率 `≥ 3.5`）并逐项给出 `PASS(<env>)` 或 `FAIL(<env>)`。
- **F400-3**：Given 某项 KPI 缺少实测数据时，When 执行 `--evaluate`，Then 该项必须标注为 `NOT_RUN`（而非静默跳过或伪装 `PASS`），且在传入 `--require-all` 时以非零退出码失败。
- **F400-4**：Given 某项 KPI 要求 `min_env = "real-device"`（例如手机 8h 待机掉电 `≤ 0.5%/h`），When 输入数据仅标明 `env = "sim"` 或 `"netns"`，Then 即使数值低于阈值也必须拒绝判定为 `PASS(real-device)`，而是输出 `BLOCKED(env:sim<real-device)`。
- **F400-5**：Given 任意 Linux 主机环境，When 执行 `--probe-env` 与 `--self-test`，Then 诚实报告 `easytier-core`/`mihomo`/`ip`/`tc`/`/dev/net/tun`/`iperf3`/root/CPU 核数/内核 `io_uring` 与硬件 AES 能力，且自检完整验证正负向用例（越界失败、缺数 `NOT_RUN`、环境降级拦截）。

---

## Phase 1：原生多传输 L3/L4 组网底座（R401–R405）

### R401 Noise_IKpsk2 硬件自适应加密会话与多传输底座
- **F401-1**：Given 两台持有有效 `MembershipGrant` 的节点，When 执行 `Noise_IKpsk2` 握手，Then 1-RTT 内完成身份双向验证、按硬件能力自动协商 `AES-256-GCM` 或 `ChaCha20-Poly1305`，非名册/吊销节点被 fail-closed 拒绝。
- **F401-2**：Given 已建立会话并收到重放或篡改报文，When 经 2048-bit 防重放窗口与 AEAD 校验，Then 重放/篡改包被无锁丢弃且不更新有效状态。
- **F401-3**：Given 同一 `SessionID` 配置 Raw UDP、QUIC (RFC 9221 Datagram)、TCP+TLS、WSS(443) 传输，When 阻断 UDP 端口模拟企业防火墙，Then 会话自动经 TCP+TLS 或 WSS(443) 建立传输并维持端到端加密。
- **F401-4**：Given 发送高熵加密流（如 HTTPS）与低熵明文流（如 JSON/终端），When 启用智能压缩，Then 高熵流被熵检测跳过（零无效压缩消耗），低熵流按 LZ4/Zstd 压缩并在对端无损还原。

### R402 会话与物理链路解耦及切网无感迁移
- **F402-1**：Given A↔B 之间维持活跃长连接 TCP 流与 UDP 流，When 在 netns 中切换 A 的出口网卡（模拟 Wi-Fi↔5G）或切断当前主链路，Then 新链路校验完成后 `< 300 ms` 内接管转发且活跃 TCP/UDP 零断流。
- **F402-2**：Given 主备链路切换瞬间存在在途乱序包，When 旧链路排空窗口（2s）内收到迟到合法帧，Then 正确解密投递且不触发误断流。

### R403 全套复杂 NAT 穿透与单二进制 443 复用中继 `nexus-relay`
- **F403-1**：Given 锥形 NAT、受限锥形 NAT 与对称 NAT 仿真拓扑，When 启动自动打洞状态机，Then 准确识别 NAT 类型并执行对应 UDP/对称端口预测/TCP 同时打开打洞，整体直连打洞率不低于同条件 EasyTier。
- **F403-2**：Given 移动端处于 `UltraSave/Leaf` 档位，When 尝试对称 NAT 端口预测，Then 严格遵守发包上限与冷却预算，空闲无流量时不触发打洞。
- **F403-3**：Given 启动单二进制 `nexus-relay` 监听 443 端口，When 客户端分别经 UDP、QUIC、WSS 接入中转，Then 同端口正确复用转发且中继节点无法解密业务载荷。

### R404 弱网按跳自适应 RS-FEC 与小包冗余加速
- **F404-1**：Given 3 节点弱网拓扑（5% / 10% / 15% 随机丢包），When 传输交互 echo 与大块下载，Then 小包冗余与按跳自适应 RS-FEC 自动生效，吞吐 `≥ 1.2×` EasyTier 且 echo p99 `≤ 0.8×` EasyTier。
- **F404-2**：Given 丢包恢复至 0% 持续稳定窗口，When 路径评估周期到达，Then 按跳 FEC 自动关闭，带宽开销回落至无冗余基线。

### R405 真 L3 虚拟网段、去中心化 OSPF 多跳路由与 CIDR 子网代理
- **F405-1**：Given 多个授权节点加入同一网络，When 启动 L3 虚拟网卡，Then 节点获得确定性无冲突虚拟 IPv4/IPv6，MagicDNS 同时返回 `A`/`AAAA`，节点间可直接 ICMP Ping 及任意 L3/L4 互通。
- **F405-2**：Given 4+ 节点链式/网状拓扑（A↔B↔C↔D，直连被封），When 运行零信任 OSPF 链路状态路由并注入单跳故障，Then 自动计算多跳最优路径，拓扑故障收敛 `< 1s`；移动 `Leaf` 节点不参与 LSA 泛洪与中转。
- **F405-3**：Given 节点 C 宣告 `--proxy-subnet 192.168.50.0/24` 并配置角色 ACL，When 授权节点 A 访问该网段内设备，Then L3 流量透明路由至 C 并到达目标主机；未授权节点被 fail-closed 拒绝。

---

## Phase 2：单进程原生代理与手机极速省电（R406–R410）

### R406 单进程原生极速规则引擎、Sniffing 与加密分流 DNS
- **F406-1**：Given 含 10 万条规则的 Clash/Mihomo YAML、`rule-providers`（含 `mrs`）与 GeoIP/GeoSite 数据库，When 执行批量路由匹配压测，Then 匹配延迟 p99 `< 20 µs/req` 且支持完整规则类型（含 `KEYWORD`/`REGEX`/`PORT`/`PROCESS`/`AND-OR-NOT`）。
- **F406-2**：Given 客户端使用 DoH 或直连目标 IP 发起 TLS / HTTP / QUIC 请求，When 经单进程 Sniffing 模块，Then 正确提取 SNI/Host 并命中对应域名规则。
- **F406-3**：Given 配置 DoH/DoT/DoQ 上游、`nameserver-policy` 与 `fake-ip-filter`，When 发起 `A`/`AAAA`/`HTTPS`/`SVCB`/`SRV`/`TXT` 查询，Then FakeIPv4/v6 与全记录类型按策略正确响应，不再丢弃非 A/AAAA 记录。

### R407 原生现代代理协议栈与策略组（淘汰外部 `clash-rs`）
- **F407-1**：Given 配置 `VLESS (Reality/Vision)`、`Trojan`、`Shadowsocks (AEAD/2022)`、`Hysteria2`、`TUIC v5`、`VMess`、`WireGuard`、`SOCKS5(TCP+UDP+Auth)` 与 `HTTP(S)` 出站，When 在本地/仿真服务端回环执行 TCP 与 UDP 转发，Then 全部单进程原生互通且不拉起任何 `clash-rs` 子进程。
- **F407-2**：Given `select` / `url-test` / `fallback` / `load-balance` / `relay` 策略组与 R108 自适应出站，When 后台探测过期时发起新 TCP 连接，Then 真实用户连接零阻塞（不等待探针超时）并由后台异步更新健康度。
- **F407-3**：Given 同等订阅与规则集，When 对比 Nexus 单进程与同时运行 `Mihomo + EasyTier` 的常驻 RSS，Then Nexus RSS `≤ 60%` 对照组之和。

### R408 统一单次决策安全管线
- **F408-1**：Given 第三方机场订阅规则试图接管 `.internal`、全局 `Reject` 或 R107 `fixed_exit`/`region` 规则，When 流量进入统一单次决策管线，Then `.internal`/全局 `Reject`/R107 硬约束绝对优先；R107 候选全失效时 fail-closed 拒绝，零直连泄露。
- **F408-2**：Given 配置 App × 域名/SNI × 网内子网交叉规则，When 不同 App 访问同一域名/IP，Then 按 UID/进程精准分流且未知/冲突 UID 严格 fail-closed。

### R409 移动端多档位事件驱动省电架构
- **F409-1**：Given 移动端支持 `UltraSave/Leaf`（默认）、`Balanced/Smart`、`AlwaysOn/Mesh`、`OnDemand/Extreme` 四档及充电/息屏/网络自动切换规则，When 状态变化触发切换，Then 运行时无断网平滑应用新电源策略。
- **F409-2**：Given `UltraSave/Leaf` 模式空闲静置 1 小时，When 统计后台事件与网络抓包，Then 后台唤醒 `≤ 1 次/分钟`、新建 TLS 握手 `= 0`、全名册轮询 RPC `= 0`、手机绝不对外提供 Transit/Gossip 中转；审批与策略更新经单一长连 Push 实时送达。
- **F409-3**：【可选真机参考，不作为发布阻塞门禁】Given 实体 Android 真机执行 8 小时静置与日常混合浏览对比测试，Then `UltraSave/Leaf` 待机掉电 `≤ 0.5%/h`，日常混合耗电 `≤ 70%`（同时运行 Clash + EasyTier）；无真机时允许为 `NOT_RUN`（不阻塞 `--require-required`），但禁止用仿真/模拟器冒充 `PASS(real-device)`。发布必过省电门禁以 `F409-2` 的 `mobile_idle_wakeups_per_min <= 1.0`（AOSP）与 `mobile_idle_tls_handshakes_per_hour == 0`（netns/AOSP）为准。

### R410 跨平台轻量化移动端内核 `nexus-mobile-core`
- **F410-1**：Given 加载典型机场订阅 + GeoSite/GeoIP + 20 节点名册的 `nexus-mobile-core`，When 在 AOSP 模拟器（或真机）运行稳态负载，Then 常驻内存 RSS `< 25 MiB`（满足 iOS `NEPacketTunnelProvider` 50 MiB 硬上限）且 UID→Package 命中 LRU 缓存避免逐流 JNI 阻塞。

---

## Phase 3：服务端多核零拷贝高性能数据面（R411–R412）

### R411 服务端控制面/数据面分离与多核 `Send+Sync` 无锁数据面
- **F411-1**：Given 2 vCPU 及以上 Linux 主机（必过基准环境：2 vCPU EPYC 7K83 / 1.9 GiB 内存）运行 `nexus-dataplane`，When 执行 1 核 vs 2 核并发转发压测，Then 2 核吞吐 `≥ 1.75×` 单核吞吐（87.5% 并行效率），控制面路由/会话更新通过 `ArcSwap` 原子生效不阻塞数据面；在 4 核及以上主机上另保留可选扩展门禁 `4 核 ≥ 3.5×`（无 4 核主机时不阻塞发布）。
- **F411-2**：Given 数据面稳态包转发压测并接入分配计数探针，When 转发 10 万个加密 L3/UDP 报文，Then 热路径每包堆分配次数 `= 0`。

### R412 服务端内核批量卸载与原生不可靠 UDP 转发
- **F412-1**：Given 2 vCPU Linux VPS（基准配置：EPYC 7K83 / 1.9 GiB 内存 / 50 GiB 盘）启用 `SO_REUSEPORT`、`recvmmsg`/`sendmmsg`、`UDP_SEGMENT`(GSO)/`UDP_GRO` 与 TUN `IFF_VNET_HDR`（及内核 `>= 5.10` 可选 `io_uring`），When 压测加密 UDP/L3 转发，Then 2 vCPU 必过吞吐达到 `≥ 2.5 Gbps`（等比对应 1.25 Gbps/vCPU）；在 4 核主机上另保留可选扩展门禁 `≥ 5.0 Gbps`（无 4 核 VPS 时不阻塞发布）。
- **F412-2**：Given 5% 丢包下经 Exit 节点转发公网 UDP（QUIC/HTTP3/游戏包），When 走原生不可靠 Datagram 通道，Then 彻底消除可靠流队头阻塞且单流缓冲内存显著低于旧实现 128 KiB。

---

## Phase 4：全端切换默认与旧热路径退役（R413）

### R413 `v2` 双轨切换默认、WebNode 边缘桥接与旧热路径退役
- **F413-1**：Given 启用 `v2` 默认后端，When 执行既有 `SSH`、`Drive`、`Vault`、`Approval`、`Desktop`、`MCP` 与浏览器 `WebNode` 全量回归测试，Then 功能全部通过且与上一主版本保持约定互通或清晰提示。
- **F413-2**：Given 全量 `required` 必过 KPI 门禁（`--require-required`，适配 2 vCPU VPS + Linux netns + CI AOSP 模拟器）与 Required CI 绿灯，When 清理外部 `clash-rs` 子进程托管与旧 iroh 热路径补丁，Then 仓库零死代码、`tools/check.py` 与 `--self-test` 全绿。

---

## 历史实验验收状态（不是生产验收）

实验入口默认隔离：Mesh CLI 及非回环 daemon、原生代理/DNS 独立程序、数据面加密 worker 均不得用于真实流量。Mesh 隔离 netns 使用非默认实验特性；DNS/数据面仅供显式实验构建及回环测试。外层 TLS 未可信验证，名称派生身份及自签成员证明不足；UDP 静默黑洞回退未证明，OSPF 指标为启动收敛而非故障收敛。原生代理缺完整 UID/策略、FakeIP 路由集成；Trojan 严格 TLS 已在 PR #410 完成加固与 31/31 真实节点互操作（`allow_insecure_tls=true` 与 Shadowsocks 仍保持 fail-closed 隔离），独立 DNS 仍在实验特性门后。数据面每 worker nonce 计数与重放窗口独立，跨 worker/重启不安全；多核合成吞吐不能证明安全生产路径。

门禁现拆分为 **13 项 `required`（发布必过：2 vCPU EPYC 7K83 / 1.9 GiB VPS + Linux netns + CI AOSP）** 与 **4 项 `optional`（4 核 VPS 扩展 + Android 真机物理掉电，不阻塞发布）**；无对应环境时如实写 `NOT_RUN` / `BLOCKED(...)`，禁止用仿真冒充。

| 需求 | 实现状态 | 自动化验证（sim / host / netns / AOSP） | 2 vCPU 公网 VPS / 可选真机验收 |
| --- | --- | --- | --- |
| `R400` | 已实现（PR #291，门禁已按 2 vCPU + AOSP 拆分） | `PASS(host)`：`--validate-gates`（17 项：13 `required` + 4 `optional`）、`--self-test`、`check.py` 通过 | `NOT_RUN`：2 vCPU VPS 实网基线待采集 |
| `R401`–`R403` | 实验原型，待生产验证（PR #295 / #299 / #304 / #356） | `PASS(netns)`：`nexus-mesh-core` 9/9 + `nexus-mesh` E2E PASS；`mesh_nat_punch_rate_delta = +50.0 pct_pt` PASS | `NOT_RUN`：2 vCPU VPS 公网 443 中继与实网迁移待验 |
| `R404` | 实验原型，待生产验证（PR #295 / #299 / #304） | `PASS(netns)`（[run #51802043205](https://github.com/medivhc/nexus-next/actions/runs/51802043205)）：`mesh_loss_throughput_ratio = 7.0244×`（`>= 1.2×`）、`mesh_loss_p99_ratio = 0.4083×`（`<= 0.8×`） | `NOT_RUN`：公网异网弱网待验 |
| `R405` | 实验原型，待生产验证（PR #295 / #299 / #304） | `PASS(netns)`（[run #51759818498](https://github.com/medivhc/nexus-next/actions/runs/51759818498)）：`mesh_ospf_convergence_ms = 601.0 ms`（`<= 1000 ms`）；`SignedLsa` / fail-closed ACL E2E PASS | `NOT_RUN`：公网多跳骨干待验 |
| `R406` / `R408` | 实验原型，待生产验证（PR #307 / #316 / #371 / #374） | `PASS(host)`：10 万规则 `proxy_rule_match_us = 0.430 µs` p99（`<= 20 µs`）；`SplitDnsServer`、Fail-closed 安全管线 E2E PASS | `NOT_RUN`：AOSP / 主程序闭环待验 |
| `R407` | 待实现（核心已合入 PR #307 / #316 / #371 / #410） | `PASS(host)`：`F407-1`/`F407-2` 原生协议栈、Trojan 严格 TLS 与非阻塞策略组 E2E PASS；31/31 真实 Trojan 节点 `PASS(public-net)` | `NOT_RUN`：`proxy_rss_ratio_vs_combined` 对比 `Mihomo + EasyTier` 与其余协议待补 |
| `R409` | 待实现（核心已合入 PR #307 / #356） | `PASS(netns)`：`F409-1`/`F409-2` 4 档功耗与单长连 Push 单测 PASS；`mobile_idle_tls_handshakes_per_hour = 0.0` PASS | `NOT_RUN`：AOSP `mobile_idle_wakeups_per_min`（必过）待验；`F409-3` 真机掉电为 `optional`（非阻塞） |
| `R410` | 实验原型，待生产验证（PR #307） | `PASS(host)`：`F410-1` UID LRU 与 25 MiB 预算守卫单测 PASS | `NOT_RUN`：AOSP `mobile_rss_mib <= 25 MiB`（必过）待验 |
| `R411` | 实验原型，待生产验证（PR #309 / #317 / #373） | `PASS(host)`：`server_hotpath_heap_allocs_per_pkt = 0.000000`；支持 2 核（必过 `>= 1.75×`）与 4 核（可选 `>= 3.5×`）扩展压测 | `NOT_RUN`：2 vCPU VPS（EPYC 7K83 / 1.9 GiB）实测待验 |
| `R412` | 待实现（`F412-2` + `recvmmsg`/`sendmmsg` 已合入 PR #317 / #373） | `PASS(host)`：`f412_2_udp_server_forwards_unreliable_encrypted_datagrams` PASS | `NOT_RUN`：`UDP_SEGMENT` GSO 发送 / `IFF_VNET_HDR` 与 2 vCPU VPS `server_2core_gbps >= 2.5 Gbps` 待验（4 核 `>= 5.0 Gbps` 为可选扩展） |
| `R413` | 待实现（Phase 4） | `NOT_RUN` | `NOT_RUN`（满足全部 13 项 `required` 门禁 + Required CI + 安全评审即可推进默认切换） |
