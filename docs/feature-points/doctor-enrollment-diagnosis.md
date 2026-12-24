# R277 doctor 入网分阶段诊断（P0-3）

## 来源及当前范围

现有 `nexus doctor`、R265 审批归因与管理端审批队列；本需求先将本机已有申请记录与入网确认信息呈现为唯一阶段、证据和下一步。没有结构化的特定端点失败记录时，不推测网络层根因。

## 行为合同

新增纯 serde 类型模块 `nexus-wire/enrollment_diagnosis.rs`，不新增 Ctl 请求/回应变体，不改数据面协议，不升 WIRE_MINOR。

| 阶段 | 级别 | 依据与下一步 |
| --- | --- | --- |
| `expired` | warn | 记录过期，或按本机时钟超过有效期；核对最新状态、重新申请 |
| `pending_approval` | info | 实际待审批记录；管理员核对 SAS/指纹后批准 |
| `rejected` | fail | 管理员拒绝记录；核对原因后重新申请 |
| `revoked` | fail | 实际撤销记录；联系管理员 |
| `roster_not_synced` | warn | 已批准但仍未确认成员授权入册；重查状态 |
| `idle` | info | 无申请且未加入 |
| `unavailable` | info | 记录查询失败（含权限拒绝、旧程序不支持、通信错误），不推断网络失败 |
| `ok` | ok | 本机已确认入网，不保证当前链路正常 |
| `discovery_unreachable` / `tls_invalid` / `bad_short_code` / `relay_unreachable` | 预留，本期不产出 | 需实际请求、特定端点、结构化错误或连接证据；不能用配置状态查询、无关发布错误、关键词或中继候选替代 |

- `EnrollmentDiagnosis` 结构 `stage/status/label/detail/suggestion/reason`，CLI 与管理端共用，前端缺字段按 null 降级。
- `doctor --json` 新增顶层 enrollment，checks 追加 enrollment；实际拒绝/撤销为 fail，unknown/idle 为 info。既有其他检查逻辑不改。
- Pending 只依赖申请记录，不能用不相关的发现发布失败覆盖审批状态，也不能因无中继候选否定直连。因此不新增 DiscoveryStatus 查询，既有 R269 中继检查独立保留。
- 不实现实际邀请码解析错误归因或 TLS 主动探测；不把尚未验证的端点状态视为失败。

## 验收

- 单元测试覆盖正常/未知/等待/过期/拒绝/撤销/已批未入册，以及权限拒绝、旧 daemon、通用握手错误与直接路径无中继不误报申请失败。
- CLI doctor 文本、JSON 和退出码；管理端共享摘要，旧响应兼容。
- 完整 CI、Product V1、真实入网申请/审批与管理端实际浏览器验证均须对当前修正版本复测；当前 NOT_RUN。

### 历史证据（不同提交，不代表本次修正通过）

原 PR #261 `389abe1480ad7f9852af4de31783907dbc6dfe02` 的 fast Rust 51500140965、fast feature 51500140955、Product V1 51500141047 通过，完整 CI 51500141012 在 L0 Clippy 失败（job 159158924025；日志仅给出失败阶段，具体 lint 未确认）。原 VM 记录有 cargo check、CLI/wire 单测和 check.py 通过；真实二进制 E2E 与浏览器测试在该 VM 未完成。此次收窄结论及当前主线整合后需要重新验证。

## 合并注意

保留现有 R281 电源协议变体，新增模块声明及独立 JSON 类型。不修改运行时、节点间协议或生产配置。
