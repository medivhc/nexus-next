# 远端 Workspace 只读发现

本机所有者刚加入网络时可以执行 `nexus drive discover --json`；返回按设备名称排序的 nodes 数组，每项含 device、state、workspaces（每个条目 name、head）。节点状态 serving、not_serving、unreachable、error 含义为已取得存储目录（可能为空）、已知未开启存储服务、没有取得回答、对端回答错误或无效。后两种为空不代表内容不存在。相同名称在多个存储设备上的不同提交分别列出，不做选择或合并。没有名册时明确拒绝，仅本机的名册返回空 nodes。

查询每批不超过 8 台设备，每台 3 秒预算，仅当前名册中的其他节点。不自动创建工作区/取文件/同步/提交；已发现工作区仍需显式 sync。线上 DriveInfo 已存在，线上协议不变；本机控制枚举在尾部追加，CLI 与 daemon 要同版本。设备身份具有现有名册信任边界，故拒绝 agent 所有此类查询，原 scoped drive ls/MCP 不变。若未来接 MCP，必须以 agent 身份逐目标重新授权，不可借本机设备身份发现远端名字。

| 功能点 | Given / When / Then | 证据 |
|---|---|---|
| FP-R284-01 | 已入网而本机无工作区；线上空存储设备、非存储设备、随后出现提交和节点离线；运行 discover 返回准确元数据、未知区别，不创建本机登记，合法 agent 也无法通过此命令提升身份 | drive_sync::workspace_discovery_is_read_only_and_distinguishes_unknown，真实/仿真候选用例 NOT_RUN |

无生产网络访问、真实 Android/UI、跨版本和 Rust 编译证据（待 CI）。
