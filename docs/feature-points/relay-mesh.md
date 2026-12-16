# 连通性韧性：中继网格、Peer Transit 与诊断（R126–R135）

设计见 [design-relay-mesh.md](../design-relay-mesh.md)。需求定义见 [FEATURES.md](../../FEATURES.md) 的 R126–R135。协议次版本 19.11。

## 组成

| 阶段 | 内容 | 需求 | 代码 |
| --- | --- | --- | --- |
| P1 | 根签名的连接配置；中继候选池、home relay 健康检查与切换；中继探测 | R126–R128 | `nexus-core-proto/src/connectivity.rs`、`nexus-fabric-iroh/src/pool.rs`、`nexus-runtime/src/connectivity.rs` |
| P2 | 成员中继（`daemon --serve-relay`）准入；碰头服务池 | R129、R130 | `pool.rs` 的 `Admission`、`MemberRelay`、`RendezvousPool` |
| P3 | 局域网候选只在所在网段拨号 | R131 | `nexus-runtime/src/connectivity.rs` 的 `relay_dialable` |
| P4 | LAN Gateway、局域网广播、`join --via` | R135 | `nexus-cli/src/gateway_beacon.rs`、runtime 的 `gateway_accept`/`gateway_forward` |
| P5 | Peer Transit（`TransitDial`、端到端、授权、上限、审计）；可达性通告 | R132、R133 | `nexus-fabric-iroh/src/transit.rs`、vendored iroh 的路径选择（transit 为备用层，+50ms） |
| P6/P7 | `nexus doctor --node`、`--events` 结构化事件 | R134 | runtime 的 `local_diagnostics`、`observe_connectivity` |

## 关键行为

- **iroh 不会自己换 home relay。** Nexus 的健康检查每 1.5 秒对每个中继做一次 `/ping`，连续 2 次失败或断开超过 1.5 秒就把它移出 RelayMap，iroh 随即选下一个；故障中继按指数退避（最长 30 秒）探测，恢复后放回。存活的 QUIC 连接优先在同一连接内补路或切到已验证的备用路径，故障中继不自动触发关闭整个仍存活的 RPC 连接。home relay 变化后 runtime 重新通告名册和地址；已建立连接的故障检测不依赖全网故障通知。
- **优先级分档选 home（R191）**：候选优先级随连接配置下发到传输层，启动参数与锚点中继为 0。home 只在未被隔离的最低优先级数值档里选（同档按测得延迟，复用 R182 优先集合）；最优档全部隔离落到下一档，全部隔离回退全部中继（含公共）。纯分档不做延迟阈值：优先中继可达但慢仍是 home，黑洞靠 `/ping` 隔离兜底。`relay.preferred` 诊断记录当前档、全部候选的优先级与隔离状态和选择理由（同一地址双来源保留两条、靠优先级区分）；`relay ls` 已有优先级列，同一地址双来源时合并显示实际档（两来源最小值）与 cli/anchor 来源，未改 wire 协议。
- **配置补拉（R126）**：管理设备探测成功后签发新修订并推送；在线成员可以提供已签名配置。设备有界轮询已知成员，验签、校验根和版本，首个候选不可达、返回空配置或旧版本时不会停止寻找其他候选。成员仍不能替管理端签发。
- **已入网设备重新发现（R123/R130）**：原生端点通过显式配置的 PKARR 候选发布和解析带签名、有效期的中继地址，不发布局域网直连地址；与短码查找区分。没有共同可达入口时，不承诺两端同时换网后仍能找到彼此。
- **按需与热备（R127）**：默认故障后按需在仍存活的 QUIC 上补路径；原生端点设置 `NEXUS_RELAY_HOT_STANDBY=1` 可在活跃连接上提前验证额外中继路径。两种模式均以原连接与原流保留为通过标准；单纯重新拨号只算新请求恢复。热备不承诺零丢包、零停顿或在无备路时不断线。
- **成员中继准入**：名册成员加上管理设备为探测临时登记的端点（60 秒），每台设备最多 8 条连接。
- **Peer Transit**：A 和 B、B 和 C 之间各有一条 `nexus/transit/1` 连接；A 的 QUIC 数据包装进 FORWARD 帧交给 B，B 只把 FORWARD 改成 DELIVER 转给 C，不会再次转发，所以路径最多一个中间节点。A–C 的 TLS 握手在两端完成。B 承担转接需要本机打开且管理策略授权；B 签发的短期凭证（最长 15 分钟）限定请求方、目标和上限。
- **经网关入网**：新设备把自己的长加入码和短码密文交给网关（加入协议上的 `GatewayJoin`），网关代发短码、用 `JoinPending` 告诉管理设备；管理设备批准时用 `JoinForward` 请网关转交邀请。网关验证邀请由本网络根签名且包含新设备和网关自己，新设备只接受包含该网关的名册。

## 验收

标签：`PASS(sim)` 仿真；`PASS(real)` 本机真实后端（`--local-only` 的多个常驻程序）；`PASS(real-iroh-loopback)` 真实 iroh、本机回环上的真实中继服务；`NOT_RUN` 尚未在对应环境执行。

| 用例 | 需求 | 测试 | 结果 |
| --- | --- | --- | --- |
| 管理设备增删中继候选，成员拿到同一份根签名配置；探测失败不入池；成员不能修改；http 需 `--insecure`；LAN 候选需网段且不在网段时不可拨号 | R126–R128、R131 | `crates/nexus-cli/tests/relay_mesh.rs::relay_pool_is_managed_by_the_admin_and_synced_to_members` | `PASS(sim)`；真实后端需要可达的中继，`NOT_RUN` |
| 连接配置签名、篡改、版本回退 | R126 | `nexus-core-proto` 单元测试 | `PASS(unit)` |
| home relay 进程退出后 10 秒内恢复 | R127 | `crates/nexus-fabric-iroh/tests/connectivity.rs::relay_pool_fails_over_when_the_home_relay_exits` | `PASS(real-iroh-loopback)`，约 3.2 秒 |
| home relay 黑洞（TCP 不断、数据不通）后 10 秒内恢复 | R127 | `...::relay_pool_fails_over_when_the_home_relay_is_blackholed` | `PASS(real-iroh-loopback)`，约 6.4 秒 |
| 管理设备离线，普通在线成员提供有效签名的新修订 | R126 | `relay_mesh.rs::member_recovers_relay_config_when_the_admin_is_offline` | 仿真回归；真实 daemon 环境另验 |
| 两端分别换中继并重启，旧提示失效，首选目录返回 503；通过备用目录完成请求 | R123、R130 | `peer_lookup.rs::existing_peers_reconnect_after_both_change_relay_and_primary_lookup_fails` | 使用独立回环目录和中继的真实 QUIC RPC；公网与跨物理网络 `NOT_RUN` |
| 独立回环中继发生退出或黑洞，按需/热备保持同一 QUIC 和同一原流，另测新请求 | R127 | `connectivity.rs::relay_stream_continuity_*`（四用例） | 回环回归；公网、非对称故障域和 Peer Transit 接管原流 `NOT_RUN` |
| 中继探测分步报告 TCP、中继握手、真实转发 | R128 | `...::relay_probe_reports_each_step` | `PASS(real-iroh-loopback)` |
| 成员中继只准入名册成员和探测端点 | R129 | `...::member_relay_only_admits_roster_members_and_probe_keys` | `PASS(real-iroh-loopback)` |
| 碰头服务候选增删与同步、离线服务探测失败 | R130 | `relay_mesh.rs::rendezvous_pool_is_managed_by_the_admin` | `PASS(sim)` |
| A 经 B 转接到 C，端到端 echo，路径为 transit，B 计字节、上限生效 | R132 | `connectivity.rs::peer_transit_carries_an_end_to_end_connection_through_one_member` | `PASS(real-iroh-loopback)` |
| 转接默认开启（R188）；管理员/本机可关；撤销；agent 拒绝 | R132、R188 | `relay_mesh.rs::transit_service_is_on_by_default_and_admin_or_device_can_turn_it_off` | `PASS(sim)`、`PASS(real)` |
| 完整可达性矩阵只对管理设备；远端诊断需诊断权限；归因有证据 | R133、R134 | `relay_mesh.rs::reachability_matrix_and_remote_diagnostics_need_admin` | `PASS(sim)`、`PASS(real)` |
| 新设备与管理设备断网、只连得上网关时经网关入网；网关未开被拒；已入网设备不能再入网 | R135 | `relay_mesh.rs::new_device_joins_through_a_lan_gateway_with_admin_approval` | `PASS(sim)`（断网隔离）、`PASS(real)`（流程） |
| 局域网广播的票据解析 | R135 | `nexus-cli/src/gateway_beacon.rs` 单元测试 | `PASS(unit)` |
| 优先档可达时 home 只在该档选：启动参数中继（优先级 0）压过配置备份（100），两者都测到延迟时备份不允许当 home；优先档未测到时备份可暂当 home | R191 | `pool::preferred_tests::cli_priority_zero_beats_config_priority_100` | `PASS(unit)` |
| 最优档被隔离后故障转移到下一档，逐档落完后优先集合为空、回退全部中继 | R191 | `pool::preferred_tests::quarantined_best_tier_fails_over_to_next_tier` | `PASS(unit)` |
| 同档多个全部进入优先集合且都允许当 home，备份档不允许；同档一个被隔离不落到备份档（档内延迟选择复用 R182 vendor 机制，本用例只验全部允许、不验延迟选择本身） | R191 | `pool::preferred_tests::same_tier_relays_are_all_allowed_as_home` | `PASS(unit)` |
| 同一地址双来源（启动参数/锚点 0 + 配置池 100）优先集合只含一条且档位为 0，隔离后优先集合为空；`relay ls` 同址合并显示实际档 0 与 cli/anchor 来源 | R191 | `pool::preferred_tests::dual_source_same_url_counts_once_at_best_tier`、`nexus-runtime` `relay_status_merges_dual_source_by_actual_tier` | `PASS(unit)` |
| 公网形态下优先中继延迟输给备份时 home 仍选优先中继、隔离后切换与恢复 | R191 | — | `NOT_RUN`（需真实双中继环境） |
| 公网多地域中继切换、真实 NAT 下的转接、多主机局域网广播 | R127、R132、R135 | — | `NOT_RUN`（需要第二台物理设备或多台 VPS） |

## 已知限制

- 局域网广播只是方便：票据里的节点标识由 QUIC 握手验证，但局域网里的恶意广播者可以冒充网关拿到加入码；在不可信的局域网里请用 `nexus gateway` 输出的票据明确指定网关。
- 自动选择转接节点依赖可达性通告；通告不可用时用 `nexus transit connect <目标> --via <设备>` 明确指定。
- 转接的带宽上限按一秒的窗口计量，突发可能短暂超出。

R127 的字段、回环入口及真实网络的故障隔离要求见 [公网原流连续性验收](relay-field-acceptance.md)。
