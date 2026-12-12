# 设备级地址与多端口服务组（R159）

来源：[实测需求](../requirements-from-field-testing.md) C6 的第 2 项（C6b）。实现基线 `origin/main@c50bb25`（v0.6.4）。协议次版本 19.17（编号由主线合并时统一调整）。

## 现状与问题

- 名字只有三段式 `<服务>.<设备>.internal`：`route::decide` 把两段式 `<设备>.internal` 判为 `BadInternalName`，名字服务一律回 `NXDOMAIN`（R43 注明“设备的稳定地址待做”，R155 的探测只能解释写法）。
- 一个服务只有一个本机地址（`addr`）：完整节点上发往 `<服务>.<设备>.internal` 的**任何端口**都转到这一个端口（R43、R91）。
- Sunshine/Moonlight 这类协议在一台主机上同时用多个 TCP 与 UDP 端口（47984/tcp、47989/tcp、48010/tcp、47998–48000/udp 等），客户端只填一个主机名，按协议规定的端口分别连接。三段式名字做不到“一个名字、多个不同的目标端口”，所以用户在 Moonlight 里填 `<设备>.internal` 只能看到 “no address”。

## 设计取舍

| 方案 | 做法 | 结论 |
| --- | --- | --- |
| A. 设备地址全端口放行 | `<设备>.internal` 解析到设备，任何端口都转到设备本机 | **否决**：等于把设备的所有监听端口裸露给网络，退化为无授权全端口放行，违反服务级授权与审计边界 |
| B. 每个端口发布一个服务，再按端口号拼名字 | 例如 `p47984.<设备>.internal` | **否决**：客户端只填一个主机名，按协议决定端口，拼名字不可用 |
| C. **多端口服务组（采用）** | 设备主人显式发布一组端口（TCP/UDP），`<设备>.internal` 解析到设备的虚拟地址，**只放行已发布组内的端口**，按“组”做服务级授权与审计 | 满足单主机多端口协议；授权粒度与现有服务一致（`svc.connect@<设备>/svc/<组>`）；未发布端口拒绝且原因可查 |

C 的关键约束：

1. **显式发布、有限端口**：组由设备本机 `nexus publish <组> --ports …` 发布，每组最多 128 个端口；端口号 1–65535；同一设备上同一协议的端口不能同时属于两个组（端口 → 组唯一，判定无歧义）。不提供“全部端口”的写法。
2. **授权按组**：每条连接（TCP 连接、UDP 流）都是一次 `svc.connect@<设备>/svc/<组>` 判定并写审计；名册里的设备（本人的设备）默认允许（同 R39），agent 与网页登录需要显式授权该组。组名与服务名共用 `<设备>/svc/` 下的名字空间，不能重名。
3. **目标端口保留**：组的连接到达发布设备后，连到 `<组的本机地址>:<原目标端口>`，协议（TCP/UDP）与端口都必须在组内，否则拒绝。
4. **判定在发布方**：使用方向发布方要可见的组（与 `nexus ls` 同样按授权过滤），本机短暂缓存（10 秒）用来选组和解释；真正放行由发布方按请求里的组与端口再判定一次，缓存过期或被篡改都不会扩大放行范围。

### 名字与地址

- `<设备>.internal`：设备在名册里时，名字服务回答一个 Nexus 临时地址（与服务名同一个 `198.18.0.0/16` 地址池；同一个名字在常驻程序运行期间总是同一个地址，重启后可能变化，客户端按名字重新解析即可）；设备不在名册里时回 `NXDOMAIN`，诊断原因 `dns_unknown_internal_device`。
  解析成功不代表有端口开放：解析不向对方发请求（与三段式服务名一致），端口是否放行在连接时判定。
- **AAAA 保持为空**（`NOERROR`、无记录）：临时地址池只有 IPv4，Moonlight 等客户端在没有 AAAA 时用 A 记录连接；不分配假 IPv6，避免引入未定义的 IPv6 FakeIP（AGENTS.md 中完整 IPv6 FakeIP 属未确定扩展）。
- 三段式 `<服务>.<设备>.internal` 行为不变；`<组>.<设备>.internal`（三段式写组名）不按端口转发：连接被拒并说明“这是多端口服务组，请用 `<设备>.internal`”。四段及以上、单独的 `internal` 仍是写法错误。

### 各入口

| 入口 | 行为 |
| --- | --- |
| Linux/桌面完整节点（TUN） | `<设备>.internal` 解析到临时地址；TCP 连接与 UDP 数据报按目标端口选组，经 `SvcGroupConnect` / `SvcGroupDatagram` 到发布方 |
| Android VPN | 与 TUN 共用核心（`TunInbound` 送入同一个运行时），行为相同；**Java 外壳不改**。R155 的 DNS 探测结论改为说明设备地址已解析、端口需由对方以端口组发布 |
| 本机统一入口 SOCKS5 / HTTP 代理 | TCP 同上（`<设备>.internal:<端口>`）；未发布端口 SOCKS5 回 “not allowed”、HTTP 回 403；本入口不提供 UDP（与现状一致） |
| `nexus connect <设备>/<组> --port <端口> [--listen …]` | 不经 TUN 访问组内的一个 TCP 端口（也是 agent 使用组的方式，按 agent 凭据授权） |

### 诊断

- `nexus route explain <设备>.internal:<端口>`：向对方问一次可见的组，说明这个端口的 TCP / UDP 分别属于哪个组（放行）或不在任何对本机开放的组里（拒绝），并列出对本机开放的组和端口；对方离线或版本较旧时如实说明，不猜测。`--json` 给 `outbound`（`nexus` / `reject` / `unknown`）、`device`、`port`、`tcp_group`、`udp_group`、`groups`、`error`。
- 连接记录（`nexus flow ls` / R106）：组外端口记 `device_port_not_published`；授权被拒记 `authorization_denied`；对方版本旧记失败原因。发布方的审计（`nexus audit`）每条连接一条 `svc.connect <设备>/svc/<组>`。
- DNS 探测（R155）：`<设备>.internal` 的路由判定为 `device`，A 为临时地址；Android 诊断页的结论为 `device_address_ok`，并提示“端口由对方用 `nexus publish <组> --ports` 发布，未发布的端口会被拒绝”。

### 协议（19.17）

- 请求（追加在末尾，网页节点不编译）：`SvcGroups`（授权 `node.info`，回应 `SvcGroups(Vec<ServiceGroupInfo>)`，只含调用者有权连接的组，不含发布方本机地址）、`SvcGroupConnect { name, port }`、`SvcGroupDatagram { name, port }`（授权 `svc.connect@<设备>/svc/<组>`，之后的流与 `SvcConnect` / `SvcDatagram` 相同）。
- 旧设备回应 `UnsupportedVersion`：使用方说明“<设备> 版本较旧，不支持多端口服务组，请升级 <设备>”，不退回任何放行方式。
- 本机控制通道追加 `PublishGroup`、`ServiceGroups`、`ConnectGroup` 与回应 `ServiceGroups`；`RouteExplanation` 追加 `Device`。

### 界面

本需求不新增界面：只做 CLI、Android DNS 探测结论文字与 Android 规则诊断里 route explain 的一行说明（都由核心 Rust 合成，Java 不改）。管理界面 D4 屏的“`<设备>.internal` 多端口映射”展示没有做，因此没有出 Stitch 稿；以后要做时先按 [Stitch 流程](../design/stitch-workflow.md) 出稿。

## 功能点（Given / When / Then）

- **FP-R159-01 发布与校验**
  - Given 设备 `home`。
  - When `nexus publish moonlight --ports 47984/tcp,47989/tcp,48010/tcp,47998-48000/udp`。
  - Then 成功，`nexus ls home` 列出组 `moonlight` 与端口（不含本机地址）。
  - And 端口写法错误（`0/tcp`、`48000-47998/udp`、`80/icmp`、空）、超过 128 个端口、与本机另一个组的同协议端口重叠、与已有服务或组重名、和 `--port`/`--proto`/`--env` 同用时以 107 拒绝；`nexus unpublish moonlight` 撤销。
- **FP-R159-02 两段式名字解析**
  - Given `home` 在名册里。
  - When 完整节点解析 `home.internal`、`HOME.internal`、`nosuch.internal` 的 A 与 AAAA。
  - Then 前两者得到同一个临时地址，AAAA 为没有记录的 NOERROR；`nosuch.internal` 为 NXDOMAIN；`a.b.c.internal` 仍为 NXDOMAIN。
- **FP-R159-03 组内 TCP 与 UDP 端口可达**
  - Given `home` 发布了组（TCP 端口 A、UDP 端口 B）。
  - When `laptop` 经完整节点（或运行时 TUN 内存传输）连 `home.internal:A`（TCP），向 `home.internal:B` 发 UDP；经 SOCKS5 连 `home.internal:A`。
  - Then 分别到达 `home` 本机的 A（TCP）与 B（UDP）上的程序，回应原路返回；`home` 的审计各有一条 `svc.connect home/svc/<组>` allow。
- **FP-R159-04 组外端口被拒且原因可见**
  - When 连 `home.internal:C`（C 不在组内），或向组内 TCP 端口发 UDP。
  - Then 连接被拒绝（SOCKS5 “not allowed”，TUN 上连接被关闭/数据报丢弃）；`nexus route explain home.internal:C` 说明 C 不在对本机开放的组里并列出开放的组；连接记录的原因是 `device_port_not_published`。
- **FP-R159-05 无授权者被拒**
  - Given agent 凭据只有 `svc.connect@home/svc/other`。
  - When 用它 `nexus connect home/moonlight --port A`。
  - Then 以 105 拒绝，`home` 审计记 deny；授权 `svc.connect@home/svc/moonlight` 的 agent 能连组内端口，连组外端口以 109 失败。
- **FP-R159-06 三段式不受影响**
  - Then `web.home.internal` 照旧任意端口到服务 `web`；`moonlight.home.internal` 的连接被拒并说明要用 `home.internal`。
- **FP-R159-07 旧版本**
  - 对方回应 `UnsupportedVersion` 时，连接失败并说明升级哪台设备；route explain 写明对方版本较旧。（单元测试）

## 测试方式与验证环境

| 功能点 | 测试 | 环境与结果 |
| --- | --- | --- |
| FP-R159-01 | `nexus-net-core` `port_group` 单测；`nexus-runtime` `tests::port_groups::publishing_validates_names_ports_and_overlaps`；`nexus-cli --test device_port_groups` `port_groups_are_published_validated_and_listed` | `PASS(sim)`、`PASS(real)` |
| FP-R159-02 | `nexus-runtime` `tests::dns_probe`；`nexus-cli --test fullnode` `device_address_reaches_group_tcp_and_udp_ports_through_the_full_node`、`names_resolve_to_local_addresses_that_reach_services`；`nexus-android` `dns_probe` 单测 | 运行时 `PASS(sim)`；Linux TUN `PASS(real)`（虚拟网卡没有仿真后端，sim 为 pending） |
| FP-R159-03 | `tests::port_groups::device_address_reaches_only_published_tcp_and_udp_ports`（运行时 TUN 内存传输，TCP+UDP）；`fullnode` 同上（真实 TUN，TCP+UDP）；`device_port_groups` `device_address_reaches_only_group_ports_through_the_local_entry`（SOCKS5/HTTP） | `PASS(sim)`、`PASS(real)` |
| FP-R159-04 | 同上三处的组外端口、UDP 发到 TCP 端口、`route explain` 与 `flow decisions` 断言；`tests::port_groups::route_explain_names_the_group_or_why_a_port_is_refused` | `PASS(sim)`、`PASS(real)` |
| FP-R159-05 | `tests::port_groups::the_publisher_authorizes_each_connection_by_group`；`device_port_groups` `port_groups_need_a_grant_for_agents_and_only_open_group_ports` | `PASS(sim)`、`PASS(real)` |
| FP-R159-06 | `device_port_groups` 与 `fullnode` 中三段式断言；`nexus-cli --test proxy`（`http://home.internal/` 由 502 改为 403、四段式仍 502） | `PASS(sim)`、`PASS(real)` |
| FP-R159-07 | `tests::port_groups::an_old_publisher_is_named_and_nothing_is_opened`；`nexus-wire --test compat`（19.17 编码固定在 `fixtures/19.17.txt`） | `PASS(sim)` |

## 验收记录（2026-12-07，基线 `c50bb25`）

- 自动化：`cargo test -p nexus-net-core`、`-p nexus-wire`（含 `compat`）、`-p nexus-runtime --lib`、`-p nexus-android --lib`、`-p nexus-cli --test device_port_groups / fullnode / proxy / services / n3_dns_diag / flow_diagnostics / app_domain_rules / open / desktop / management / default_outbound / exit / exit_policy / share / mcp / remote_node_management / service_health / web_service` 全部通过；`cargo clippy`（上述五个包，`--all-targets`）无警告；`wasm32` 下 `cargo check --profile wasm -p nexus-web` 通过；`python3 tools/check.py` 与 `--self-test` 通过。
- 产品路径（真实二进制，单机 `daemon --local-only --proxy`）：`publish --ports` 成功、超过 128 个端口与 `80/icmp` 以 107 拒绝、跨组同协议端口重叠以 107 拒绝；`ls` 列出组；`route explain` 对组内 TCP、组内 UDP、组外端口、不在名册的设备分别给出放行/拒绝/无法判断的说明；HTTP 代理组内 200、组外 403，SOCKS5 组外被拒；`flow decisions` 记 `device_port_not_published`；`connect <设备>/<组> --port <组外端口>` 以 109 失败。
- 验收中发现并修复：
  1. `nexus-android` 的规则诊断（`route_explain_json`）没有处理新的 `RouteExplanation::Device`，Android 核心编译失败——已补上，沿用 `explain_text` 的说明。
  2. `publish --ports` 成功后的提示照搬服务的 “nexus connect <路径>”，对端口组不可用——改为说明按 `<设备>.internal:<端口>` 或 `connect … --port` 访问。
  3. 本机上用三段式写组名（`moonlight.<本机>.internal`）时记成 `unreachable`、说明是“没有发布服务”——改为拒绝并说明用 `<设备>.internal:<端口>`，连接记录原因 `invalid_internal_target`。
  4. 设备不在名册时 `route explain` 说成“<设备> 的设备地址”——改为“无法判断……（连接会失败）”。
  5. 已有测试 `proxy.rs` 断言 `http://home.internal/` 为 502（写法错误）；两段式现在是设备地址，没有发布端口组时为 403，测试按新行为更新，并保留四段式 502。
- 未验证：Android VPN 外壳（redroid/AOSP）`NOT_RUN`，真机 `BLOCKED(real-device)`；真实 Sunshine/Moonlight 串流（含 UDP 吞吐、ENet 控制流）`NOT_RUN`；macOS/Windows 完整节点 `NOT_RUN`；管理界面没有新增端口组展示（规则预览把 `Device` 说明按原样显示 JSON），以后要做时先出 Stitch 稿。
