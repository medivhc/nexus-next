# R267 连接配置 revision 到位回执（F18）

> 关联现场问题 [F18](../../field-issues-and-product-directions.md)：`relay add` 显示「已下发 N 台」但哪台真正收到未知；管理端要聚合各设备的 config revision 到位表，滞后设备标黄。
> 状态：已实现（纯 CLI 聚合，复用已有远程诊断，不改 wire/runtime；单测 1 项 PASS，cargo test/check PASS）。
> 编号说明：R263–R266 已由在途 PR #233–#236 占用，本需求编号 R267。

## 问题

连接配置（`relay add` / `rendezvous add` / `transit policy` 等）修改后，管理端只报告「已下发 N 台」，没有「哪些设备已真正应用哪个 revision」的回执；F4 的中继死循环正因此难排查。

## 改动

- `nexus status --all --revisions`（必须和 `--all` 一起用）
  - 以本机 `ConnectivityCtl::Doctor { node: None }` 的 `config_revision` 为基准
  - 并行读取每台在线设备的 `Doctor { node: Some(name) }` 的 `config_revision`（已有远程诊断，需要管理诊断权限）
  - 每设备一行增加 `revision` 列：与基准相同为到位，小于基准标 `⚠ revision`；离线或读不到诊断显示 `-`，不误判为滞后
  - `--json` 输出顶层加 `baseline_revision`，每行加 `revision`，告警数组仍含 `revision`
  - 不加 `--revisions` 时 `status --all` 的输出与行为完全不变（不额外请求远程诊断）
- 纯函数 `apply_revisions` / `render_table_with_revisions` / `render_json_with_revisions`：单测覆盖到位、滞后、未知三种状态
- 文档：`FEATURES.md` R267、`docs/manual.md` 补充用法说明

## 示例

```text
$ nexus status --all --revisions
连接配置 revision：基准 5（滞后设备标 ⚠ revision）
设备             状态            路径     RTT     版本     角色      revision 告警
laptop           在线            直连     12ms    0.6.11   管理设备  5
home             在线            中继     88ms    0.6.11   成员      4         ⚠ revision
nas              离线            -        -       -        成员      -
```

`--json` 关键字段：

```json
{
  "schema": 3,
  "baseline_revision": 5,
  "rows": [
    { "name": "home", "revision": 4, "warnings": ["relay", "revision"] }
  ]
}
```

## 诚实边界

- revision 来自各设备自述的 `ConnectivityDiagnostics.config_revision`（即它已经应用的签名配置版本），不是逐条确认某次 `relay add` 的回执；两次修改如果相隔很快，仍只显示最终版本。
- 远程诊断需要管理设备或 read-diagnostics 权限：读不到时该设备 revision 显示 `-`，**不**据此判为滞后。
- 设备离线时无法读取它的 revision，显示 `-` 并保留原有 `offline` 告警。
- 不新增 wire/runtime 字段，也不改 `relay add` 的「已下发」语义。
