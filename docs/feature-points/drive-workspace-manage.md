# Drive 工作区的发现与管理（R220–R223）

来源：2026-12-16 Drive 问题清单第 1 条「工作区不可发现、不可管理」。基线 `main@3e9ef95`，分支 `claude/drive-workspace-manage`。
协议 19.31（append-only）。

## 现象

- `nexus drive ls` 与 MCP 的 `drive_ls` 只列本机知道的工作区（`DriveState.workspaces`）；网页门户已经能经 `DriveInfo` 列出存储设备上的，
  命令行和常驻程序没有。新设备必须先知道准确的名字才能 `nexus drive sync <名字>`。
- `DriveRequest` 没有删除、改名、归档：建错名字、不再用的工作区只能留着。

## 设计决定

| 问题 | 决定 | 理由 |
| --- | --- | --- |
| 发现问谁 | 名册里除本机外的所有设备并行问，没开 serve 的回 `serving: false` 不列 | 存储设备没有中心登记，名册是唯一的设备全集；并行加单台超时，离线设备不拖慢结果 |
| 发现的授权 | 存储设备按对方 `drive.read` 过滤；本机再按 agent 授权过滤 | 与网页门户的 `DriveInfo` 一致；agent 看不到没授权的工作区名字 |
| 旧存储设备 | `DriveCatalog` 回 `UnsupportedVersion` 时回落到 `DriveInfo` | 发现不需要对方升级，只是看不到归档状态 |
| 删除的确认 | `--confirm <名字>` 必须等于名字，没有交互提示 | 脚本与 agent 都能用，同时不可能误打一个参数就删掉；与 `--force` 分开：确认是「我知道删哪个」，强制是「丢掉未提交的改动也行」 |
| 删除的范围 | 本机 + 本机记录的存储设备；`--local` 只删本机 | 存储设备是数据的另一份；只删一边会让下次同步把它拉回来 |
| 部分失败 | 先确认所有存储设备都在线、开着 serve、认识新请求，再逐台执行；中途失败列出已完成的设备 | 能在改动前发现的问题都在改动前拒绝（「什么都没改」） |
| 只在本机的数据 | `--local` 删除要求所有提交都在存储设备上；只在本机的不能 `--local` 删 | `--local` 语义是「这台设备不再要副本」，不能变成真正丢数据 |
| CAS 对象 | 不回收 | 对象跨工作区共享，回收要做可达性分析，属于存储空间回收（副本与存储可靠性一组） |
| 别的设备上的副本 | 不自动删除或改名，消息里给出要在那台设备上跑的命令 | 其它设备可能离线；静默改它们的本地状态容易丢未提交的改动 |
| 改名的冲突 | 新名字在本机或任何一台存储设备上已存在就拒绝 | 不合并、不覆盖 |
| 归档的存放 | 单独的键 `drive-archived-v1` | `WsState` 是 postcard 编码，加字段会让旧数据读不出来 |
| 归档的语义 | 本机拒绝写入、提交、合并；存储设备拒收推送；读、同步、列出照常 | 「冻结但可查」；同步仍能把别处已有的提交取回来 |
| 谁能管理 | 只有名册里的设备身份；agent、网页登录拒绝 | 不可逆操作；agent 授权模型目前只有读写，没有管理 |
| 编号 | R220–R223，协议 19.31 | 开放 PR 已占用 R196–R198、R210–R214 与协议 19.30（2026-12-16 查）；并行中的另外两组可能用 R199–R209。合并时若撞号由主线统一调整 |

## 功能点

### R220 发现存储设备上的工作区

| 编号 | Given | When | Then | 证据 |
| --- | --- | --- | --- | --- |
| FP-R220-01 | laptop 建了 `work` 并推到存储设备 anchor；desktop 本机没有 | desktop `nexus drive ls --remote` | 列出 `work`，`local: false`，副本 anchor 及其头；文本给出 `nexus drive sync work` | sim `new_device_discovers_workspaces_on_storage` |
| FP-R220-02 | 同上 | desktop `sync work` 后再 `ls --remote` | `local: true` | 同上 |
| FP-R220-03 | anchor 离线 | laptop `ls --remote` | 本机的照常列出，`unreachable` 含 anchor | 同上 |
| FP-R220-04 | agent 只有 `drive.read@*/drive/work` | agent `ls --remote` | 只看到 `work`，看不到 `secret` | sim `agents_cannot_manage_workspaces` |

### R221 删除工作区

| 编号 | Given | When | Then | 证据 |
| --- | --- | --- | --- | --- |
| FP-R221-01 | `old` 在 laptop 与 anchor | `delete old` 不带 `--confirm` / 名字不符 | 退出码 102 / 107，什么都不删 | sim `delete_needs_confirmation_and_removes_everywhere` |
| FP-R221-02 | `old` 有未提交的改动 | `delete old --confirm old` | 退出码 106；加 `--force` 后删除，`devices: [anchor]` | 同上 |
| FP-R221-03 | 已删除 | laptop、anchor `ls`，desktop `ls --remote` | 都没有 `old`；再删退出码 109 | 同上 |
| FP-R221-04 | anchor 离线 | `delete keep --confirm keep` | 退出码 108，本机仍有 `keep` | 同上 |
| FP-R221-05 | desktop 取回了 `work` | desktop `delete work --confirm work --local` | 只 desktop 删掉，anchor、laptop 仍在 | sim `delete_local_copy_only` |
| FP-R221-06 | `solo` 只在本机（没有存储设备） | `delete solo --confirm solo --local` | 退出码 106，不删 | 同上 |
| FP-R221-07 | agent | `delete` | 退出码 105 | sim `agents_cannot_manage_workspaces` |

### R222 工作区改名

| 编号 | Given | When | Then | 证据 |
| --- | --- | --- | --- | --- |
| FP-R222-01 | `draft`、`taken` 都在 laptop 与 anchor | `rename draft taken` | 退出码 107（与 `create` 重名一致），两边不动 | sim `rename_on_this_device_and_storage` |
| FP-R222-02 | 同上 | `rename draft final` | laptop、anchor 都变成 `final`；内容、历史不变；desktop 用新名字取回；改名后提交照常推送 | 同上 |
| FP-R222-03 | desktop 有 `final` | desktop `rename final mine --local` | 只 desktop 改名 | 同上 |
| FP-R222-04 | — | 新名字含 `:` | 退出码 107 | 同上 |

### R223 工作区归档

| 编号 | Given | When | Then | 证据 |
| --- | --- | --- | --- | --- |
| FP-R223-01 | `2025` 在 laptop、anchor、desktop | laptop `archive 2025` | `devices: [anchor]`；`ls --remote` 两处都标已归档；文本 `ls` 显示「已归档」 | sim `archived_workspace_is_read_only` |
| FP-R223-02 | 已归档 | laptop `cat` / `put` | 能读；写入退出码 106 | 同上 |
| FP-R223-03 | desktop 的副本没归档 | desktop 改动并提交 | 提交留在本机，anchor 拒收（同步状态不是 pushed） | 同上 |
| FP-R223-04 | 已归档 | `archive 2025 --off` 后写入并提交 | 推送成功 | 同上 |

## 未做与后续

- MCP 工具（`drive_ls` 的 remote、删除、改名、归档）留给 MCP 补齐一组接入；常驻程序的 `DriveRequest::Catalog` 已可直接调用。
- 删除后，别的设备上还留着副本时再 `sync`，提示不会说明它已在存储设备上被删除（同步的提示属于自动同步一组）。
- 分享、授权、预读记录里的旧名字不随改名迁移。
