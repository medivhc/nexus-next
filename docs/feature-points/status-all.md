# R257 `nexus status --all`：全网健康一屏

> 关联现场问题 [F17](../../field-issues-and-product-directions.md)（管理端缺少"全网健康一屏"）。
> 状态：已实现（纯 CLI 聚合；未改 wire 协议、未改 runtime、未改规则执行；单测与 `cargo check` `PASS`；真机多节点 `NOT_RUN`）。

## 问题

排障要在 `ls` / `state --view` / `relay ls` / `manage events` 之间来回切换，信息散落。F17 原文要求 `nexus status --all`：每节点一行（版本 / 在线 / 路径 / 中继 / 策略 revision / 告警）。

## 方案

`nexus status --all`（与 `--node` 互斥）在 CLI 层发一次 `CtlRequest::List`，把返回的 `Vec<ListEntry>` 聚合成一屏表。复用 `StatusReport` 已有的字段：

| 列 | 数据源 |
|:---|:---|
| 设备 | `r.name` |
| 状态 | `online` / `rtt_ms` / `last_seen` |
| 路径 | `path_str`（direct / relay） |
| RTT | `r.rtt_ms` |
| 版本 | `r.info.version` + `version_differs` |
| 角色 | `role_str` |
| **告警** | 从现有字段派生（见下） |

### 告警信号（诚实派生，不伪造）

- `version`：版本与本机不同（`version_differs`，复用 M7.1 逻辑）
- `offline`：离线且 `last_seen` 超过 24 小时（或从没联系上）
- `relay`：在线且路径为 Relay —— 这正是 F5 关心的"成员走了中继（可能是非预期公共中继）"信号

无异常时告警列为空。排序复用 `sort_list_entries`（本机第一、在线其次、离线最后，R194）。

### 纯函数

- `health_row(entry, own_version, now_ms) -> HealthRow`：从单个 `ListEntry` 派生一行 + 告警
- `health_rows(entries, now_ms) -> Vec<HealthRow>`：排序 + 派生
- `render_table` / `render_json`：两种渲染

6 项单测 `covers: R257`，覆盖 relay/version/offline 告警、健康节点无告警、排序、JSON 输出。

## 用法

```bash
nexus status --all          # 一屏表
nexus status --all --json   # 结构化输出
```

## 诚实边界

- **零 wire 改动**：不新增 `CtlRequest`，复用 `List`。因此 F17 原文中的"具体中继名"和"策略 revision"两列**不在此实现**——`StatusReport` 只带 `PathKind::{Direct,Relay}` 枚举，没有中继节点名；策略 revision 也没有批量查询接口。这两列需要 wire 扩展（runtime 侧聚合下发的 `ListEntry` 增加字段），属后续需求。本实现以"路径=relay"的告警信号间接覆盖 F5 的异常中继提醒意图。
- 告警是**派生信号**，不是设备主动上报的告警事件；不替代 `manage events` 的正式告警。
- `--all` 只在本机管理通道可读（与 `List` 同权限）；远端全网状态需管理员在管理设备上执行。

## 验收

| 项 | 结果 |
|:---|:---|
| `cargo check -p nexus-cli` | Finished (exit 0) |
| `cargo test -p nexus-cli --lib status_all` | 6 passed / 0 failed |
| `tools/check.py --self-test` | 7 类违规全拦住 |
| `tools/check.py --no-license` | 需求追溯通过（R257 已注册） |
| CLI `--all` 参数解析与降级路径 | 实测正确 |
| 真机多节点一屏输出 | `NOT_RUN`（本地单节点降级路径已验证） |
