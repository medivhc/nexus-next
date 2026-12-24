# R293–R296 全节点取证缺口根治（G1/G2/G3/G5a）

本文件是 ROOT-CURE §5 缺口（G1/G2/G3/G5a）的可判定验收条目；G4 丢包治理与 G5b 配置签名/升级断言不在本 run 范围。真机/现网场景按环境标 `NOT_RUN`，不得以回环/仿真结果冒充。

## R293 路径选择驻留与切换预算（G1）

- **F293-1 相对迟滞、驻留与切换预算**
  - Given 同档（含 relay↔relay）候选 RTT 变化；When 候选收益 <max(20ms, 当前 RTT 的 20%) 或未连续持续 3 个样本；Then 不切换；收益达标且持续 3 样本后仍须满足 60s 驻留，`switched_at` 无记录按刚切换（阻挡同档切换）。
  - Given 同一 peer 双中继 300↔900ms 交替 10 分钟；When 路径选择器持续评估；Then 同 peer 切换 ≤6 次（滚动 10 分钟预算兜底）。
- **F293-2 严重劣化/路径消失逃逸与接管**
  - Given 当前路径相对最优 gap ≥max(200ms, 当前 RTT 的 50%) 且连续两个选择周期；Then 可逃逸驻留切换；Given 当前路径从候选消失/黑洞；Then 立即回退，不受驻留/预算阻挡；真实双中继杀/黑洞当前路径 10s 内接管原流不断。
- **F293-3 切换诊断**
  - Given 任一实际切换（初始、严重劣化、层级提升、同档迟滞、转接数据面升级、路径消失）；When 写 `path.selected` diag；Then 事件带 `rtt_ms` 与非空 `reason`。

## R294 online 判定一致性（G2）

- **F294-1 自适应探针超时**
  - Given 历史 RTT EWMA 为 None/100ms/1s/2s/5s/20s；When 计算 peer 探针超时；Then 为 `clamp(4×EWMA,5s,20s)`（5s/5s/5s/8s/20s/20s），成功样本更新 EWMA。
- **F294-2 degraded 状态与 doctor/ls 区分**
  - Given 有选中路径且近 X（30s）秒 rx 字节增长；When 探针超时；Then 进入 degraded（`online=true, degraded=true`）不翻离线，连续 ≥3 次失败才 offline；`ls`/`status`/`doctor` 与 JSON 分别显示「在线」「在线但慢」「离线」。
- **F294-3 6s RTT 不横跳与真死有界离线**
  - Given 6s RTT peer 在自适应超时内响应或探针超时但选中路径仍有 rx 增长；Then 不横跳判离线；Given 连续 3 次失败或路径无增长；Then 有界判离线；「selected 活跃而 online 恒 0」在状态机与运行时列表断言不可复现。

## R295 地址通告双侧过滤（G3）

- **F295-1 通告侧过滤与 EasyTier 虚拟网卡覆盖**
  - Given 候选含 `127.0.0.1:3341`/unspecified relay URL，或本机虚拟网卡（含 EasyTier tun `10.144.144.x`）；When `current_addr()`/`local_hint()` 生成通告；Then 通告不含 loopback/unspecified relay URL，也不含虚拟网卡 IP；`allow_loopback_relays=true`（显式 local-only/测试）保留 loopback relay；R189 EasyTier tun 被判为虚拟并剥离。
- **F295-2 接收侧毒 hint 过滤与 virtual_direct=true 回归**
  - Given 对端 hint 含 loopback relay 与虚拟网段 IP；When `add_hint()`/`hint_addr()` 接收并拨号；Then loopback relay 与 `virtual_direct=false` 时虚拟网段 IP 被剥离，真实连接不产生 loopback relay/虚拟 IP 的 `path.opened`；Given `virtual_direct=true`；Then 虚拟地址保留行为不变；复用 `relay_url_is_loopback` 与虚拟网段判定，不写第二份。
