# Drive 的 MCP 工具补齐（R198）

来源：2026-12-16「Nexus Drive 问题清单核实」第 7 条：v1 里 agent 通过 MCP 使用 Drive，但 MCP 只有读写和提交，看不到历史、不能参与同步和冲突处理、不能建目录和移动。基线 `main@3e9ef95`，分支 `claude/drive-mcp-tools`。

## 设计决定

| 问题 | 决定 | 理由 |
| --- | --- | --- |
| 改哪一层 | 只改 `nexus mcp` 和命令行，复用已有的 `DriveRequest`（`Log`、`Sync`、`Merge`、`Mkdir`、`Rename`、`Ls`、`Cat`） | 不改线上协议和常驻程序；授权、审批、审计都沿用常驻程序里 `drive_allowed` 的判定 |
| 改动对比放哪 | MCP 层用已有的读文件请求取两边内容，在命令行进程里按行比较（Myers，`crates/nexus-cli/src/drive_diff.rs`） | 不新增底层命令。同步与冲突处理那组会新增底层的改动对比 / 冲突列表 / 回退命令；它们合入后再把 `nexus_drive_diff` 接上，参数保持兼容 |
| 对比的默认两边 | 旧：工作区当前的提交；新：工作树 | 最常见的问题是「我还没提交的改动是什么」；`base`、`at` 各自指定提交；`base_path` 换成另一个文件（这时旧的一边默认看工作树），用来比较合并留下的冲突副本 |
| 大文件与二进制 | 每边最多读 1 MiB，超过时 `status: too_large`、给两边大小、不逐行比较；含 NUL 或不是 UTF-8 时 `binary: true` 只说是否相同；输出文本超过 256 KiB 按区段截断（`truncated`） | 和网页预览的 1 MiB 一致；避免一次工具调用把大文件整个搬进 agent 上下文 |
| 移动的目标已存在 | 默认拒绝，`overwrite: true`（命令行 `--force`）才替换 | 底层 `Rename` 是挂载用的 POSIX 语义，会悄悄替换目标；agent 调用时先列一下目标，存在就拒绝 |
| 授权 | 历史、对比是读（`drive.read`）；建目录、移动、同步、合并是写（`drive.write`） | 常驻程序已有的判定，MCP 层不另做；命中 `ask` 时照常挂起审批，新工具都加进 `MCP_REASON_TOOLS` 接受 `reason` |
| 编号 | R198 | `main@3e9ef95` 登记到 R195；开放 PR 里 #195 用了 R195（与主线撞号）、#197 用了 R197；同时还有其他并行改动，R196 留给它们。合并时若撞号由主线统一调整 |

## 功能点

| 编号 | Given | When | Then | 证据 |
| --- | --- | --- | --- | --- |
| FP-R198-01 | `nexus mcp` | `tools/list` | 含 `nexus_drive_log`、`nexus_drive_diff`、`nexus_drive_sync`、`nexus_drive_merge`、`nexus_drive_mkdir`、`nexus_drive_mv`，都有可选 `reason` | `tests/mcp.rs::mcp_lists_all_full_tools` |
| FP-R198-02 | 工作区有两次提交 | `nexus_drive_log` | 新的在前，带提交号、说明、设备、时间 | `mcp_drive_history_diff_mkdir_mv_and_sync` |
| FP-R198-03 | 文件改了还没提交 | `nexus_drive_diff`（不给 `base`、`at`） | `status: modified`、统一格式文本、增删行数；`base.at` 是当前提交 | 同上 |
| FP-R198-04 | 两次提交 | `nexus_drive_diff` 给 `base` 和 `at`（可以是前缀） | 比较两次提交；方向随参数 | 同上 |
| FP-R198-05 | 还没有提交 / 二进制文件 / 同一个文件 / 两边都没有 / 提交不存在 | `nexus_drive_diff` | `added` / `binary: true` 无文本 / `same` / `not_found` / `not_found` | 同上 |
| FP-R198-06 | 目录已存在 | `nexus_drive_mkdir` | `invalid_input`；新目录可带多级 | 同上 |
| FP-R198-07 | 目标已存在 | `nexus_drive_mv` 不带 / 带 `overwrite` | 拒绝且文件不动 / 替换；跨工作区拒绝 | 同上 |
| FP-R198-08 | 新设备、分叉 | `nexus_drive_sync`、`nexus_drive_merge`，再用 `base_path` 对比冲突副本 | `pulled`、`diverged`、合并列出冲突并推送；对比显示两边各自的内容；没有分叉时合并 `invalid_state` | `mcp_drive_sync_merge_and_compare_conflict_copy` |
| FP-R198-09 | 只有 `drive.read` 的 agent | 调用新工具 | 历史、对比成功；建目录、移动、同步、合并 `denied`，工作区不变 | `mcp_drive_new_tools_follow_agent_grants` |
| FP-R198-10 | 真实设备上的 agent（Claude / Codex 等） | 经 MCP 看历史、对比、同步、合并 | 与仿真一致 | `NOT_RUN` |

## 没有做的

- 提交之间的整棵树对比（哪些文件变了）：要么逐个列目录，要么等底层的改动对比命令；现在用 `nexus_drive_status` 看未提交的改动。
- 冲突列表、回退：属于同步与冲突处理那组的新命令，合入后再补对应的 MCP 工具。
- `nexus_drive_log` 只沿第一个父提交走（底层现状），合并进来的另一条分支看不到；随底层修复一起变。
