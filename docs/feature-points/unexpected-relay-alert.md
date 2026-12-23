# R268 成员走非预期中继显式告警（现场问题 F5）

## 来源

`docs/field-issues-and-product-directions.md` F5：中继故障感知滞后（v0.5.0 及以前）。B5/B6 已覆盖多候选 + 健康探测 + 自动 failover + doctor 归因；**补充项是「管理端对成员走了非预期中继应有显式事件」**（如 win 用上 EU 公共中继时告警）。

> 编号说明：R263–R267 由 PR #233–#237 占用（均已合并 main），本需求编号 R268。

## 现状与根因

- 传输层用 `fallback` 标记区分「公共后备中继」（`--relay default` 展开的 iroh 官方 EU/NA/AP）与自有中继（`RelayRuntime.fallback` / `classify_pool`）。
- 连通性事件已有 `relay.home.changed`、`relay.candidate.unhealthy/recovered`、`relay.admission.denied`，但**没有「成员用了公共中继」这一事件**——win 走 EU 公共中继（693ms）时管理端无感，只能靠翻 peers 路径倒推。
- `record_connectivity_event` 同时写入 `ConnectivityEvent` 队列（`doctor`/远程诊断可见）与管理端 events（kind 白名单映射），是现成的告警通道。

## 改动（仅 nexus-runtime，未改 wire / 设备间协议）

- `ConnectivityState` 新增去重字段 `unexpected_relay: BTreeSet<String>`（`derive(Default)` 自动初始化）。
- 纯函数 `unexpected_home_relays(&[RelayRuntime]) -> BTreeSet<String>`：
  - 「存在自有候选」（`!fallback && (fixed || priority.is_some())`）且「home 落在公共后备中继」（`home && fallback`）时，判定为走错中继；
  - 纯公共模式（无自有候选）返回空集，不误报；
  - 只依赖传输层 `fallback` 标记，不解析 URL、不改探测流程。
- `observe_connectivity()`：对新增的非预期 home 记 `relay.unexpected`（Warning，detail 提示检查私有中继健康或连接配置下发）；对消失的记 `relay.unexpected.recovered`（Info）；更新去重集合，只在状态变化时记一次。
- 事件 kind 白名单加 `relay.unexpected` / `relay.unexpected.recovered`，进入管理端 events 用专用 kind（不落入笼统的 `connectivity`）。
- 文档：`FEATURES.md` R268、`docs/manual.md` 中继章节补充说明。

## 验收

- `cargo test -p nexus-runtime --lib unexpected_relay`：`unexpected_relay_detection` PASS（覆盖：自有池+公共 home→告警、自有 home→无、纯公共→不误报、公共非 home→无）。
- `cargo check -p nexus-cli` / `cargo check --workspace`：PASS。
- `python3 tools/check.py --self-test` / `--no-license`：结构约束、需求追溯 **216/216**、许可证 PASS。

## 输出示例

```text
$ nexus doctor --events
[Warning] connectivity/relay.unexpected  当前 home 是公共后备中继 https://euw1.relay.iroh.network/，不在下发的自有中继池里；请检查私有中继健康或连接配置下发
[Info]    connectivity/relay.unexpected.recovered  已切回自有中继 https://relay.home.example/
```

## 诚实边界

- 判定基于传输层 `fallback` 标记，只识别 iroh 官方 EU/NA/AP 公共中继；第三方公共中继若未被标为 fallback 不会被识别。
- `relay.home.changed` 仍照常记录（本次是叠加的「非预期」告警，不替换既有事件）。
- 只在 `observe_connectivity()` 轮询到状态变化时记事件，不做主动探测；管理端远程诊断读成员事件需管理设备或 manage-diagnostics 权限。
- 不新增 wire 字段；`ConnectivityDiagnostics.events` 已含 `ConnectivityEvent`，远程诊断天然可见。
