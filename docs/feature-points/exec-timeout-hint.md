# R262 exec 超时提示救援通道（F11③）

> 关联现场问题 [F11](../../field-issues-and-product-directions.md)③：exec 超时时提示"可试 nexus ssh 进常驻会话"。
> 状态：已实现（纯 CLI 渲染改动；未改 wire/runtime/规则执行；单测与 cargo check PASS）。

## 问题

`nexus exec` 命令超时后只输出"命令在 X 毫秒后因超时被终止"，用户/agent 不知道下一步怎么办。而 `nexus ssh` 是 daemon 全灭时唯一可用的救援通道（常驻会话，网络中断自动重连），但发现性差——很多人不知道超时后还能用它排查。F11③ 要求：exec 超时时显式提示这条救援通道。

## 改动

- **文本模式**：`exec_exit_code` 的超时提示追加"可试 nexus ssh <节点> 进入常驻会话排查（长任务建议用 sandbox_exec_async / --script）"。
- **JSON 模式**：`exec` 的输出对象在 `timed_out` 时新增 `hint` 字段（同样内容）；JSON 模式不在 stderr 重复输出（沿用既有约定）。
- 纯渲染层改动，零 wire / runtime / 规则执行改动。
- 2 项单测 `covers: R262`：验证文本提示含 `nexus ssh` 与 `sandbox_exec_async`、JSON 模式不污染 stderr。

## 验收

| 项 | 结果 |
|:---|:---|
| `cargo check -p nexus-cli` | Finished (exit 0) |
| `cargo test -p nexus-cli --lib exec_timeout_hint` | 2 passed / 0 failed |
| `tools/check.py --self-test` | 7 类违规全拦住 |
| `tools/check.py --no-license` | 203/203 需求追溯（R262 已注册） |

## 诚实边界

- 提示文案是引导性的，不保证 `nexus ssh` 一定能连上（若 daemon 全灭且无 ssh 隧道，仍需其他救援手段）——但 F11 的核心就是提高这条通道的可见性。
- 不改超时判定逻辑本身（F12② 的"区分连接超时/命令未返回"属另一需求）。
