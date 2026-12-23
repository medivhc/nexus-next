# R265 `device approve` 失败按阶段归因（F1③）

> 关联现场问题 [F1](../../field-issues-and-product-directions.md)③：短码 join 失败文案按阶段归因（码过期 / 碰头服务不可达 / 设备不在线）。
> 状态：已实现（纯 CLI 文案归因；未改 wire/runtime；单测 5 项 PASS，cargo check PASS）。
> 编号说明：R263/R264 已由在途 PR #233/#234 占用，本需求编号 R265。

## 问题

短码加入失败时，CLI 只原样转述 daemon 的 `WireError`（如「找不到这个短加入码：已过期、已经用过，或者输错了」「连不上这台设备：…」「连接碰头服务超时」）。用户分不清卡在哪一阶段，也不知道下一步——该让对方重新生成码、改用长加入码，还是检查碰头服务或网络。

## 改动

- 新增 `crates/nexus-cli/src/join_diagnose.rs`
  - `explain_approve_error(&WireError) -> ApproveFailure { stage, label, message, hint }`：纯函数按阶段归类
  - `fail_approve`：只拦截 `Cmd::Device::Approve` 的 `CtlResponse::Error`
    - 文本模式（无 `--json`）：stderr 输出 `错误：<阶段>：<原始说明>` + `提示：<下一步>`
    - `--json`：保持 `error`（由错误码映射）与 `message`（原始文案），新增 `stage` 与 `hint`
    - 退出码不变（105/106/107/108/109 等由 runtime 错误码映射）
- 阶段分类：

  | stage | 含义 | 触发示例 |
  | :--- | :--- | :--- |
  | `code_format` | 加入码格式不对 | `加入码格式不对` |
  | `code_expired` | 短码过期/已用/输错；或对方拒绝：加入码已过期 | `找不到这个短加入码…`、`对方拒绝加入：加入码已过期` |
  | `rendezvous_unavailable` | 本机没有配置碰头服务 | `本机没有碰头服务，只能用长加入码…` |
  | `rendezvous_unreachable` | 碰头服务不可达/超时 | `连接碰头服务超时`、`连不上碰头服务：…` |
  | `rendezvous_record_invalid` | 碰头服务上的短码记录无效 | `碰头服务上的短加入码记录无法解密` |
  | `device_offline` | 加入设备不在线或连不上 | `连不上这台设备：…`、`连接这台设备超时` |
  | `code_mismatch` / `device_not_waiting` / `device_already_joined` / `device_rejected` | 对方拒绝加入的其他原因 | `对方拒绝加入：加入码不匹配` 等 |
  | `already_member` / `name_conflict` / `name_invalid` / `local_state` | 本地前置条件 | `只有管理设备…`、`设备名…被占用` |
  | `unknown` | 未分类（保留原文案，无提示） | — |
- 文档：`FEATURES.md` R265、`docs/manual.md` 补充批准失败阶段说明

## 示例

文本模式（无 `--json`）：

```text
错误：碰头服务不可达：连接碰头服务超时
提示：检查本机到碰头服务的网络与 --rendezvous 配置；短码取不到时请改用长加入码（nxj2- 开头），它不依赖碰头服务
```

`--json`（stderr）：

```json
{"error":"unreachable","message":"连接碰头服务超时","stage":"rendezvous_unreachable","hint":"检查本机到碰头服务的网络与 --rendezvous 配置；短码取不到时请改用长加入码（nxj2- 开头），它不依赖碰头服务"}
```

## 诚实边界

- 阶段依据 daemon 返回的错误码/文案归类；不改 runtime 的错误生成，不主动探测碰头服务或设备做二次确认。
- 短码「已过期 / 已用过 / 输错」在碰头服务上同为记录不存在，CLI 合并为 `code_expired`（阶段名与提示同时说明这三种可能），无法进一步区分。
- 只覆盖 `nexus device approve` 的失败；`nexus join` 输出里的 `short_code_error` 原本已分别说明（无碰头 / 连不上 / 超时），保持原样。
