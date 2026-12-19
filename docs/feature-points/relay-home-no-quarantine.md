# R254 探针不隔离已连接的 home relay

## 背景（2026-12-19 实测）

沙盒节点 htch-m33 孤岛：中继健康探针（应用层 `/ping`）每次新建
CONNECT+TLS，代理慢或探针路径本身不通时 ping 连续失败，monitor
据此把**已经连通、正在转发**的 home relay 隔离，home 在候选间
横跳，peer 连接永远等不到稳定窗口。ping 失败与已建立的中继连接
是否在转发无关——拿相关性信号推翻 connected 状态是误判。

## 行为

- `home_relay_status` 为 connected 的中继，不因 ping 连续失败被
  隔离；ping 失败累计与 failing 计时一并清掉，连接刚断开时旧
  计数不立刻触发隔离。
- 连接本身断开/报错后，持续失败满 grace（1.5 秒）且有未隔离
  备选时，照常隔离并故障切换（原 R127 行为不变）。
- 判定抽为纯函数 `should_quarantine`，单测覆盖已连接/未连接/
  未满 grace/无备选/无失败信号五种形态。

## 验收

- 单测 `connected_home_is_never_quarantined_by_ping_alone` PASS。
- htch-m33 部署含 R197+R254 构建后：home 连上 10 分钟无隔离
  横跳、名册同步、anchor 侧可达、重启复验（真机验收记录在
  PR 描述）。
- 边界：home 连接真黑洞（连着但什么都过不去）时不再靠 ping
  隔离，要等连接本身报错/断开或 peer 探针淘汰僵尸连接（R253）
  触发恢复；这是用误判率换的取舍，ping 信号本身在代理环境
  不可信时尤其如此。
