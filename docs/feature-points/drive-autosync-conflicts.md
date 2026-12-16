# Drive 自动同步与冲突处理（R210–R214）

来源：2026-12-16 Drive 问题清单第 2 条「同步是手动的」、第 3 条「冲突处理粗糙」。

## 设计取舍

- **轮询，不加节点间消息**：自动同步用已有的 `DriveInfo`/`DriveGet`/`DriveHave`/`DrivePush`，每 10 秒一次，节点间协议和兼容样本不动。
  存储设备主动通知（推送新头）可以以后再加，届时把间隔放长。
- **只改本机控制协议**：`DriveRequest` 末尾追加 `Conflicts`、`Resolve`、`Diff`、`Restore`、`AutoSync`，`DriveResponse` 末尾追加对应回应，
  `DriveCommitInfo` 增加 `parents`。命令行和常驻程序同一版本发布（与既有约定一致）。
- **持久化格式不变**：冲突记录存在新键 `drive-conflicts-v1`，自动同步开关存在 `drive-autosync-off-v1`，`drive-v2` 的结构不变。
- **不自动提交**：挂载里的写入仍要 `nexus drive commit`。自动提交涉及「什么时候算写完」，留给以后决定。
- **自动合并只在干净时做**：本机有未提交的改动时分叉不合并，等提交后下一轮再合并，免得合并时要同时处理三份内容。
- **并发**：同步期间（等存储设备回应时）本机又有新提交，快进会丢掉那次提交，所以快进前确认头没变，变了就这次放弃、下一轮再来。

## 命令（MCP 可直接包装，参数和 `--json` 输出如下）

| 命令 | 请求 | `--json` 输出 |
|---|---|---|
| `nexus drive autosync [on\|off\|status]` | `AutoSync { on: Option<bool> }` | `{on, every_secs, workspaces: [{ws, state, message, conflicts, at_ms}]}`；state 为同步结果（same/pulled/pushed/diverged/offline/local）或 merged、error |
| `nexus drive conflicts <ws>` | `Conflicts { ws }` | `{conflicts: [{path, copy, from, commit, kind, time_ms}]}`；copy 为空表示对方删除了；kind 为 merge、sync 或 found（按副本名字认出） |
| `nexus drive resolve <路径> --keep mine\|theirs` | `Resolve { path, keep }` | `{path, kept}` |
| `nexus drive diff <路径> [--from 提交] [--to 提交] [--with 路径]` | `Diff { path, from, to, with }` | `{from, to, files: [{path, kind, note, hunks: [{old_start, old_lines, new_start, new_lines, lines}]}]}`；lines 每行第一个字符是 ` `、`-`、`+`；note 为 binary、too_large、too_many_changes、too_many_files |
| `nexus drive restore <路径> --at <提交>` | `Restore { path, at }` | `{path, commit, changes}` |
| `nexus drive log <ws>` | `Log { ws }` | 每个提交增加 `parents` |
| `nexus drive sync <ws>` | 不变 | 取回时本机未提交的改动有冲突：state 仍为 pulled，message 说明冲突副本 |

权限：`conflicts`、`diff` 按 `drive.read`；`resolve`、`restore` 按 `drive.write`；`autosync` 是本机管理操作，agent 凭据不能用。

## 功能点（Given / When / Then）

- R210-1 Given 两台设备打开了同一个工作区、自动同步开着，When 一台提交，Then 另一台 10 秒内的下一轮取回，挂载里随之可见，本机未提交的改动保留。
- R210-2 Given 两边分叉且本机没有未提交的改动，When 自动同步，Then 自动合并并推送，另一台随后跟上。
- R210-3 Given `autosync off`，When 别处提交，Then 本机不再自动取回；手动 `sync` 照常；开关重启后保持。
- R211-1 默认比较最近一次提交和工作树；`--from`/`--to` 比较两次提交；`--with` 比较两个文件；目录列出其下每个改动的文件；行块和 `diff -u` 一致。
- R212-1 `restore` 把文件、目录或整个工作区恢复成某次提交里的样子，那次提交里没有就删掉；两边都没有时报不存在；结果是未提交的改动。
- R213-1 Given 本机未提交地改了文件 X，When 同步取回的提交也改了 X，Then 同步成功，X 保留本机版本，取回的版本在 `X.conflict-<设备>`，冲突列表里有它。
- R213-2 `resolve --keep theirs` 用副本替换原文件并删掉副本；`--keep mine` 只删副本；之后冲突列表为空；没有冲突时报不存在。
- R213-3 别的设备同步来的冲突副本按名字列出（kind found）；副本删掉后不再列出。
- R214-1 合并后 `log` 同时列出两边的提交，合并提交带两个父提交，子提交总在父提交之前。

## 验收记录

2026-12-16，云端 Linux x86_64 容器，分支 `claude/drive-autosync-conflicts`（基线 `main@3e9ef95`）：

| 项 | 命令 | 结果 |
|---|---|---|
| 新场景 | `cargo test -p nexus-cli --test drive_autosync` | 3 个场景 `PASS(sim)`、`PASS(real)` |
| 核心单测 | `cargo test -p nexus-drive-core` | `PASS`（行比较、合并历史顺序、冲突副本位置） |
| 手册 | `python3 tools/manual_check.py --bin target/debug/nexus` | `PASS`（34 个可执行块） |
| 真机多设备、挂载里实际看到自动同步 | — | `NOT_RUN` |
