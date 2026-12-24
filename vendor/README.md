# 传输层的分支

阶段 5（多路径）要改传输层：iroh 1.4.1、noq 1.4.0、noq-proto 1.4.0、noq-udp 1.4.0 从 crates.io 原样复制到这里，
通过根目录 `Cargo.toml` 的 `[patch.crates-io]` 替换。许可证都是 MIT OR Apache-2.0（见各目录的 LICENSE 文件）。

M11.5 起完整节点和 Android 的用户态协议栈 ipstack 1.0.1 也在这里（许可证 Apache-2.0），同样经 `[patch.crates-io]` 替换。

每一处改动都标注 `NEXUS:`，可以用 `grep -rn "NEXUS:" vendor/` 找到。升级上游时，先把上游新版本复制进来，
再把这些改动重新加上。

| 改动 | 位置 | 原因 |
| --- | --- | --- |
| NEXUS: R281 电源模式路径心跳/空闲超时放宽：仅显式调用 `default_path_keep_alive_interval_relaxed` / `default_path_max_idle_timeout_relaxed` 时绕过 5s/15s 上限 | iroh `src/endpoint/quic.rs` | 移动端平衡/省电心跳 25s/60s、空闲超时按比例放宽；桌面默认仍 1s/5s |
| 发出的接口跟源地址走（`IP_PKTINFO` 的接口编号） | noq-udp `src/unix.rs`、`src/nexus_ifindex.rs` | 一个套接字上的多条路径分别从各自的网络接口出去（有线、5G） |
| 直连路径都保留、都是 Available；任一连接上的直连路径在到同一设备的所有连接上打开 | iroh `src/socket/remote_map/remote_state.rs`（`NEXUS_SINGLE_IP_PATH`） | 原来只保留一条直连路径，其余关掉 |
| 多路径时每 5 秒检查，本机地址没有路径就重新打洞 | 同上（`check_connections`） | 断过又恢复的接口重新用上 |
| 第一次超时从最早一个未确认的包算起 | noq-proto `src/connection/mod.rs`（`pto_time_and_space`） | 一直在发数据的路径断了，原来要等拥塞窗口塞满才超时（秒级） |
| 超时的路径在有别的健康路径时：在途的包立刻算丢、不再发新数据，只发探测 | 同上（`nexus_fail_over`、`scheduling_info`） | 数据马上在别的路径上重发 |
| 多路径时确认走它所确认的路径；可疑路径照样发自己的确认 | noq-proto `src/connection/mod.rs`、`src/connection/spaces.rs` | 确认都走一条路径时，发送方会把另一条好路径误判为断了 |
| 交互冗余：优先级 ≥ 8 的流的数据在另一条健康路径上再发一次 | noq-proto `src/connection/streams/state.rs`（`nexus_dups`）、`src/connection/mod.rs`、`src/connection/spaces.rs` | 交互流量两条路同时发，取先到的 |
| 只减新确认的字节 | noq-proto `src/connection/send_buffer.rs`、`streams/send.rs`、`streams/state.rs` | 同一段数据被确认两次时原来会下溢 |
| 任何一端标为 Backup 就按 Backup 调度；Available 路径可疑时 Backup 立刻接管 | noq-proto `src/connection/paths.rs`（`nexus_status`）、`mod.rs` | 计费网络（对端的接口计费时本端也不发批量） |
| 计费的本机地址：从它们出去的直连路径是 Backup | iroh `src/lib.rs`（`nexus_set_metered_ips`）、`remote_state.rs` | 计费网络只承担交互和故障接管 |
| 直连都可疑时 Backup 路径（中继、计费的接口）也算健康路径：在途的数据马上转过去 | noq-proto `src/connection/mod.rs`（`nexus_has_healthy_path_besides`） | 直连都断时原来要等直连被放弃（5 秒）才在中继上重发（M11.4） |
| BBR 的应用受限标记：上一段受限的数据送达时，现在仍受限就重新标记（原来是 `else if`） | noq-proto `src/congestion/bbr3/mod.rs`（`on_end_acks`） | 零星的交互流量被当成带宽到顶，起步阶段过早结束，批量传输开头几秒只有一半速度（M11.4） |
| 收到对方的 FIN 只结束读方向、不替本端发 FIN；本端 shutdown 且在途数据都被确认后才发；FIN 可以带数据；去掉 CLOSE_WAIT 超时强行发 FIN；本端先关时对方的 FIN 立刻结束读方向；没 shutdown 就丢掉的连接发 RST | ipstack `src/stream/tcp.rs`（`HalfClose`） | TCP 半关闭：`echo ... \| nc` 收不到回应（M11.5，R89） |
| Peer Transit 的自定义传输（`NEXUS_TRANSIT_TRANSPORT_ID`）按 backup 选择，再加 50ms 劣势；`with_rtt_disadvantage` 去掉测试限定 | iroh `src/lib.rs`、`src/socket/biased_rtt_path_selector.rs` | 经另一台设备转接是最后一级兜底：中继可用时优先中继，直连恢复后立刻回到直连（R132） |
| 原 QUIC 的备用中继路径：有限额的额外注册显式使用实际 URL，验证后才接管；不把备路宣布成 home，接管后立即重排失效路径上的在途包 | iroh `src/endpoint.rs`、`src/socket/remote_map/`、`src/socket/transports/relay/`、noq `src/path.rs`、noq-proto `src/connection/mod.rs` | 单中继故障时保留已打开的 QUIC 流（R127）；默认按需，`NEXUS_RELAY_HOT_STANDBY=1` 预验证 |
| home 中继优先在网络自有中继（`nexus_set_preferred_relays`）里按延迟选；有自有中继测到延迟时公共中继不当 home，原 home 不在优先集合里时不粘 | iroh `src/net_report.rs`（`NEXUS_PREFERRED_RELAYS`）、`src/lib.rs` | 国内网络到 n0 公共中继常常静默卡住，自有中继都不通时照原样（R182） |
| NEXUS: R292 中继拨号 socket 注入钩子 `DialSocketHook`（`vendor/iroh-relay` 新 vendored crate，root `[patch.crates-io]`） | iroh-relay `src/client.rs`、`src/client/tls.rs`；iroh `endpoint.rs`、`socket.rs`、`socket/transports/relay{,/actor}.rs` | 拨号 TCP socket 创建后、connect 前调用保护/绑定钩子；失败不连接（fail-closed）；`endpoint` 传入自定义 `dns_resolver` 时中继拨号走注入解析器 |
| NEXUS: R289/R290 恢复/重新入池时重启 `ActiveRelayActor`；地址提示刷新保留自定义转接路径；`connect` singleflight 取消清理 | iroh `socket/transports/relay/actor.rs`、`crates/nexus-fabric-iroh/src/lib.rs` | 消除隔离恢复后旧退避/卡住拨号导致的 peer 路径重建延迟，避免 roster hint 刷新抹掉自动转接路径或超时取消留下永久 `dialing` 条目 |
| 中继预探测预算：直连 3 秒→5 秒（整体报告 5→8 秒）；HTTPS 探测经显式代理时 15 秒（整体 20 秒，socket 等报告 10→25 秒） | iroh `src/net_report/defaults.rs`、`src/net_report/reportgen.rs`、`src/defaults.rs`、`src/socket.rs` | 代理 CONNECT+TLS 实测 6.41 秒，3 秒预算必然超时、`preferred_relay` 永远选不出；直连慢链路同样需要余量（R180） |
