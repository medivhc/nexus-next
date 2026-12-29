# 全网工作区视图（R414）

## 产品行为

- `nexus drive ls` 无路径时，本机所有者获得本机及本次已回应的当前名册设备的工作区元数据：工作区名、每台设备自己知道的提交头、是否本机和设备是否开启存储服务。该结果不证明完整 CAS 副本或实际可下载性，不等同于 `drive replica ls <ws>` 的副本配置和状态。
- 每个工作区按名字排序，本机观察排首，其余设备按名字排序。分别显示各设备的头，若不同则注明不同、不判定最新或祖先关系。无提交和无响应是两种不同的状态。
- JSON 保留原有 `workspaces` 本机列表（name/head/changes/agents）及 schema，不把远端结果伪装成本机已同步的工作区；所有者新增 `network_workspaces` 与 `network_view`：
  - network_workspaces 每项为 name/holders，holder 包含 device/local/serving/head；serving 是设备级存储服务开启的标志，不证明持有全内容。
  - network_view 包含 state、roster_version、peers、omitted_peers、omitted_local。state 为 complete/partial/not_joined/roster_changed，complete 只代表该次受限名册探测完成，不是全网实时全量状态。每个列出的 peer 的 state 为 observed/unreachable/error/budget_exceeded/inventory_limit；只有有效 observed 回应有 serving 状态。
- Agent 的无路径查询始终走旧 `DriveRequest::List` 语义（仅获准本机），即使直接请求新本机 ListNet 也不发任何远端 RPC、没有网络字段；Agent 看不到远端工作区名称、头、同行设备信息。拥有者才复用已有 `Request::DriveInfo`；旧名册回应只记为查询失败，不触发名册、地址提示或连接配置推送。节点间授权规则、旧 discover、带路径 ls 不变。MCP 复用 CLI；无专门新接口或 UI。
- 查询整体最多 3 秒的探测预算、并发最多 8、每次最多 64 个同行设备、每台最多 512 个工作区、聚合最多 2048 个 holder；超出或未完成明确标为未知/部分。非法或重复名称拒绝整台设备回应。若权限名册在等待 RPC 时变更，取消剩余探测、丢弃全部旧名册远端结果（不保留旧设备名和提交头）；即使最终名册值相同，只要观察到名册代次变化也保守丢弃。帧上限不得造成看似完整的空结果；若网络数据无法装入则显式省略，保留旧本机列表。

## 兼容性

`DriveRequest::ListNet` 和 `DriveResponse::NetWorkspaces` 仅追加在本机控制枚举末尾，没有修改节点间协议、已有 DriveInfo、原 List、Discover 或路径操作。CLI 和 daemon 同版本使用新视图；旧控制端保持旧 List。不会同步、注册、提交、修改文件或复制任何内容。

## 验收（候选，待完整 CI）

新增本机 wire 编码、CLI JSON/文本渲染、设备元数据聚合/无效清单/名册改变/未知状态单测；runtime 测试在实际模拟 RPC 已发出后替换名册并返回旧同行的工作区元数据，要求全部丢弃；Agent 直接 ListNet 测试要求不打开远程请求；drive_sync 场景验证所有者能发现远端仅有工作区，Agent 没有未授权名称/头/设备字段，存储端掉线结果为部分，查询不隐式同步。现有 R284 discover 场景保持原断言。新增旧名册回应不得触发额外 RPC、名册代次更改取消等待的回归测试。修正候选尚未完成正式 CI，真实跨机验收尚未运行。
