# R254 探针不隔离已连接的 home relay

## 背景（2026-12-19 实测）

沙盒节点 htch-m33 孤岛：中继健康探针（应用层 `/ping`）每次新建
CONNECT+TLS，代理慢或探针路径本身不通时 ping 连续失败，monitor
据此把**已经连通、正在转发**的 home relay 隔离，home 在候选间
横跳，peer 连接永远等不到稳定窗口。ping 失败与已建立的中继连接
是否在转发无关——拿相关性信号推翻 connected 状态是误判。

## 行为

- 经出站代理时，`home_relay_status` 为 connected 的中继不因 ping
  连续失败被隔离，且不再对它发 ping（结果会被丢弃，还白阻塞
  monitor 一个探针预算）；ping 失败累计清掉（连接刚断开时旧计数
  不立刻触发隔离）。failing 计时在 connected 未稳定满 10 秒时保留，
  稳定满 10 秒后清掉（陈旧计时不误伤日后一次瞬时断开）。
  established flap（连上未满 10 秒就断、立即重连）单独累计：
  Connecting 状态不清计时，60 秒窗口内不稳定断开满 2 次且距首次
  满 grace（1.5 秒）即隔离切换；单次瞬时断开不触发，重连稳定满
  10 秒清累计，窗口外旧累计过期。home 被主动降级（status 消失）
  不计 flap。
- 直连时 ping 失败仍是可信黑洞信号，已连接也照常隔离，R127 的
  10 秒故障切换验收不变。
- 连接本身断开/报错后，持续失败满 grace（1.5 秒）且有未隔离
  备选时，照常隔离并故障切换（原 R127 行为不变）。
- 判定抽为纯函数 `should_quarantine`，connected 累计更新抽为
  `on_connected_tick`（monitor 实际调用），单测覆盖已连接/未连接/
  未满 grace/无备选/无失败信号，以及 flap 保留计时、稳定清计时、
  直连不豁免。

## 验收

- 单测 `connected_home_is_never_quarantined_by_ping_alone` PASS。
- htch-m33 部署含 R197+R254 构建后：home 连上 10 分钟无隔离
  横跳、名册同步、anchor 侧可达、重启复验（真机验收记录在
  PR 描述）。
- 边界：经代理时 home 连接真黑洞（连着但什么都过不去）不再靠
  ping 隔离，要等连接本身报错/断开或 peer 探针淘汰僵尸连接
  （R253）触发恢复；ping 在代理环境不可信，这是用黑洞恢复速度
  换误判率的取舍。直连黑洞仍靠 ping 隔离。
