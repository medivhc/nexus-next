# Peer 横跳自激振荡修复（R253）

## 背景

2026-12-18 现场：手机与 hermes-wb 无直连、共用 home 中继，约 5 小时内
online/offline 各 184/185 次，conn.rejected 265 次（227 次 authentication
failed，两个中继分布均匀）。探针往返中位 2.1s、p90 4.2s，路径 RTT 仅
20–96ms；在线 8–40s 后「5 秒内没有回应」标离线，随后空闲超时断开重拨，
重拨再撞双边同时拨号，形成自激振荡。换新身份走另一 home 中继后暂时稳定，
触发条件绕开、根因未除。

代码层根因：

1. 探针 = NodeInfo RPC，超时 5s；QUIC 路径 idle timeout 同为 5s，同阈值竞态。
2. `connect()` 复用 `close_reason` 为空的缓存连接，不查路径健康；探针/RPC
   在僵尸连接（路径黑洞但未被空闲超时关闭）上超时后不淘汰缓存、不重拨，
   后续探针反复复用同一条僵尸连接。
3. 双边同时拨号无 singleflight/平局裁决，输家 handshake aborted 循环，
   污染缓存替换判断。
4. 中继健康只测 /ping，测不到端点间转发延迟（本轮不修）。

## 行为

- 探针超时先淘汰到该 peer 的缓存连接，再重探一次；RPC 发送/读取失败时
  若缓存仍是失败的那条，淘汰后重新拨号重试一次。新拨连接再失败如实报错，
  不无限重试。淘汰只影响后续取连接，不主动关闭连接本身，其他并发请求
  在它上面的在途流不受影响。
- 同一 peer 并发 connect 只拨一条（singleflight），其余等待后复用同一条
  连接；拨号失败时等待方拿到同一个错误，不各自重拨。拨号方被取消时
  等待方在拨号上限后清掉残留并重新竞争。
- 双边同时拨号按 node id 大小确定性裁决：较小方的出站连接胜出，两边
  结论一致；落败连接只服务、不进缓存，不再互相取代。同方向先到先得。
- 不改线上协议；路径 idle timeout 数值、中继健康信号、transit 选路不变。

## 验收

- Given 同一 peer 的 8 个并发 connect，When 拨号完成，Then 全部复用
  同一条连接（stable_id 相同）。`concurrent_connect_to_same_peer_dials_once`
- Given 已缓存的连接被淘汰，When 再次 connect，Then 重新拨号得到新连接；
  重复淘汰同一条返回 false。`evicting_cached_connection_forces_a_fresh_dial`
- Given 双边同时拨号，When 两边各自裁决，Then 保留方向一致（较小方出站），
  同方向不无谓切换。`simultaneous_dial_tie_break_is_deterministic`
- 真机横跳复现与长时间稳定性：`NOT_RUN`（待部署后观察 recent_drops）。
