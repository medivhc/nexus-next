# 删除工作区（R255）

## 背景

2026-12-20 实测（见 [实测问题清单](../notes-drive-20261220.md) 的 D1/D2/D4）：
`nexus drive` 能建工作区、能同步、能按需取内容，但没有任何作用于「工作区
本身」的删除入口。`nexus drive rm` 是路径级的，删到根一律报
`{"error":"invalid_input","message":"不能删除工作区的根"}`，而这条拒绝是
对的——问题是没有替代品。结果是测试残留（`bench`、`bench2`、`bench3`、
`m33test`）只能靠直接改存储设备上的 `drive-v2.bin` 二进制注册表并重启常驻
程序来清，重启期间 relay / exit / storage 全部中断。

同时暴露出一个诊断问题：在存储设备上把工作区删掉（当时靠手改注册表）之后，
其它设备的 `nexus drive sync` 返回 `state=offline`「存储设备都连不上」，而
存储设备其实在线。`remote_head` 把「设备可达但没有这个工作区」和「一台都
连不上」压成了同一个 `None`，调用方只能猜，且猜错方向——用户会去查网络和
中继，真正该做的是决定本机副本要不要一起删。

## 行为

- 新增 `nexus drive delete <工作区> [--force] [--json]`：删掉本机 `drive-v2`
  里这条工作区登记和它的预读清单，随后 `nexus drive ls` 不再列出它，
  `ls <工作区>:/`、`cat`、`status`、`commit` 等一律按「没有工作区」报
  （退出码 109），名字可以被 `nexus drive create` 重新使用。
- 有未提交的改动时默认拒绝（退出码 107），提示先 `commit` 或者加
  `--force` 一起丢掉；拒绝时不动任何登记。
- 在存储设备上执行即从网络名册消失：该设备的 `DriveInfo` 不再列出它，别的
  设备 `drive sync` 报 `state=missing`，消息为「存储设备上已经没有工作区
  X：本机的副本还在，可以 nexus drive delete X 删掉本机登记」，同时把本机
  记录的 `remote` 清空，避免 `where` 继续显示「已同步」。
- `drive sync` 的打字机输出新增一行「存储设备上已经没有这个工作区」；JSON
  的 `state` 取值集合从 `local/same/pulled/pushed/diverged/offline` 扩到
  再加一个 `missing`（新增取值，不改旧取值）。
- 删除是管理操作：agent 凭据调用返回 `denied`「agent 不能执行管理操作」，
  与 `create` / `serve` 一致。
- 边界：内容对象（`cas`）不回收。删除只解决登记，`drive where` 不再能查到
  这个工作区；回收需要独立的 `drive gc`（本轮不做，见「遗留」）。

## 实现要点

- `nexus-wire`：`DriveRequest::Delete { ws, force }` 加在枚举末尾，
  `DriveResponse::Deleted { ws }` 加在末尾。控制通道是 postcard 顺序编码，
  末尾追加只要求 `nexus-cli` 与常驻程序同版本；节点间协议不变，存储设备
  不需要升级也能被旧设备正常使用（旧设备只是没有这个命令）。
- `nexus-runtime/src/drive.rs`：`drive_delete` 复用 `ws()` / `changes()` /
  `save(KEY_DRIVE)`；先校验再落盘，`profiles` 变了才写 `KEY_PROFILES`。
  `drive_allowed` 的「管理操作」分支加上 `Delete`。
- `remote_head` 返回值从 `Option<Option<Hash>>` 改为内部枚举
  `RemoteHead { Unreachable, Missing, Head(Option<Hash>) }`，`drive_sync`
  按三态分别处理；`drive_sync` 里「本机还没有这个工作区，问存储设备」这一路
  同步改为匹配 `RemoteHead::Head(_)`。
- `nexus-cli/src/drive.rs`：`DriveCmd::Delete`、分发、`render` 的
  `Deleted` 分支（文案「已删除工作区 X（内容对象还在对象存储里，暂不回收）」）、
  `sync_text` 的 `missing` 分支。刻意不加 MCP 工具：删除工作区是管理操作，
  agent 通道本来就拒绝。

## 验收

- Given 有未提交改动的工作区，When `drive delete`，Then 退出码 107、消息含
  「未提交」、`cat` 仍能读到内容、`ls` 仍列出它。
  `deleting_a_workspace_drops_the_local_registration`
- Given 已提交的工作区，When `drive delete`，Then `deleted` 为工作区名，
  `drive ls` 不再列出，`ls work:/`、`cat work:/a.txt`、`status work` 均为
  109，再删一次也是 109，同名 `create` 成功（同一场景）。
- Given 有未提交改动的工作区，When `drive delete --force`，Then 删除成功且
  名册为空（同一场景）。
- Given 命令行不带 `--json`，When 删除成功，Then 输出含「已删除工作区 …」
  （同一场景）。
- Given 工作区 `shared` 已推到存储设备 anchor，When 在 anchor 上
  `drive delete shared`，Then anchor 上 `ls shared:/` 为 109、laptop 的登记
  还在，laptop `drive sync shared` 的 `state` 为 `missing`、`message` 含
  「已经没有工作区」、打字机输出含「存储设备上已经没有这个工作区」，
  laptop 本机仍能 `cat` 到内容（`deleting_on_the_storage_device_is_visible_to_everyone`）。
- 本地状态（2026-12-20）：`cargo check -p nexus-wire -p nexus-runtime -p nexus-cli
  --tests` `PASS`；`cargo test -p nexus-cli --test drive_delete` 与
  `tools/check.py --no-license` `NOT_RUN`，验证环境被 rustc OOM 与磁盘写满
  先后打断，结果以 CI 为准。

## 遗留

- `cas` 回收：删除后对象永久留在存储设备上（实测删掉 4 个工作区后
  `/var/lib/nexus-anchor5/cas` 仍为 87M）。建议独立的 `nexus drive gc
  [--dry-run]`，报告可回收字节数再执行，不放进删除的隐式路径。
- 网页管理界面与 MCP 没有删除入口：前者等这个命令稳定后再接，后者按管理
  操作处理，保持不开放。
- 多存储设备时的删除：当前只在执行删除的那台设备上生效，其它副本设备仍
  保留该工作区，需要逐台删除（与 `create` 的登记方式是镜像的）。
