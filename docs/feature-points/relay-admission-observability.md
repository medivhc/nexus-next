# R266 成员中继准入拒绝可见：`last_denied` 透出（F6③）

> 关联现场问题 [F6](../../field-issues-and-product-directions.md)③：把 `last_denied`（`pool.rs` Admission 已记录）暴露到 `relay ls` / 管理端 events，拒绝原因可见。
> 状态：已实现（wire 仅新增本机控制通道请求/回应；未改设备间协议；单测 3 项 PASS，cargo check PASS）。
> 编号说明：R263–R265 已由在途 PR #233/#234/#235 占用，本需求编号 R266。

## 问题

成员中继（`daemon --serve-relay`）只准入名册成员和临时准入的探测端点；被拒连接（名册外设备、超过每台设备连接上限、或 admit RPC 丢失导致探测端点未准入）在 `pool.rs` 的 `Admission` 里记了 `denied` 计数与 `last_denied` 原因（如 `abcd1234：不是本网络名册里的设备：成员中继不提供匿名转发`），但没有任何出口：
- `nexus relay ls` 只看得到中继候选状态，看不到本机成员中继拒了谁、为什么；
- 管理端事件流里也没有准入拒绝记录。

## 改动

- `nexus-wire`（本机控制通道，设备间协议不变）
  - 新增 `MemberRelayAdmission { serving, denied, last_denied }`
  - `ConnectivityCtl` 末尾追加 `MemberRelayStatus`；`ConnectivityCtlResponse` 末尾追加 `MemberRelay(MemberRelayAdmission)`
- `nexus-fabric`
  - `Transport::member_relay_admission()`（默认零值；仿真等不提供成员中继）
- `nexus-fabric-iroh`
  - `Admission` 记录 `serving`（`MemberRelay::spawn` 置位、`shutdown` 清除）；`IrohTransport` 透出 `Admission::denials()`
- `nexus-runtime`
  - `ConnectivityCtl::MemberRelayStatus` 回应本机准入统计
  - `observe_connectivity()` 检测 `denied` 新增，记连通性事件 `relay.admission.denied`（同时进入管理端 events；含新增次数与最近拒绝原因）
- `nexus-cli`
  - `nexus relay ls` 文本末尾追加：`本机成员中继：运行中，已拒绝 N 次，最近拒绝：<端点>：<原因>`
  - `--json` 在 `Relays` 顶层追加 `member_relay: { serving, denied, last_denied }`

## 示例

```text
$ nexus relay ls
home https://relay.example.com Wan 优先级=0 来源=config 状态=当前活跃
本机成员中继：运行中，已拒绝 2 次，最近拒绝：abcd1234：不是本网络名册里的设备：成员中继不提供匿名转发
```

```json
{
  "Relays": [ ... ],
  "member_relay": { "serving": true, "denied": 2, "last_denied": "abcd1234：不是本网络名册里的设备：成员中继不提供匿名转发" },
  "schema": 3
}
```

管理端事件（`nexus doctor --events` / `nexus manage events` 可见）：

```text
relay.admission.denied denied relay 成员中继拒绝 2 次，最近：abcd1234：不是本网络名册里的设备：成员中继不提供匿名转发
```

## 诚实边界

- 不改探测与准入流程本身（F6①② 已修）；只把服务端已有的拒绝统计透出。
- 设备间 `ConnectivityResponse::Diagnostics` 结构未改，因此 `nexus doctor --node <成员中继>` 暂时看不到远端成员中继的准入统计；需要在提供成员中继的设备本机运行 `nexus relay ls`，或查看其管理端 events。
- 被拒原因文本沿用 `Admission` 现有记录（端点短标识 + 原因），不额外记录时间戳与累计明细。
- 模仿真传输不运行成员中继，`member_relay` 为零值。
