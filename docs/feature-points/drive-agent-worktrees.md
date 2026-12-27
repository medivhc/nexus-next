# 同一台设备上的 agent 各有自己的工作树（R199）

来源：Drive 问题清单核实（2026-12-16，Notion「Nexus Drive 问题清单核实（草稿）」）发现的遗漏问题：
同一台设备上的多个 agent 共用一棵未提交的工作树，一个 agent 提交时会把另一个 agent 写了一半的文件一起交上去；
提交只记设备，不记是哪个 agent。基线 `main@3e9ef95`，分支 `claude/drive-agent-worktrees`。
方向与 Notion「Nexus 实现方案：Agent 接入网关与权限（草稿）」一致：一次接入就是一个 agent 身份，
决定在目标设备上做，所以按调用方的 agent 凭据（签发的 agent 公钥）在本机分开。

## 设计决定

| 问题 | 决定 | 理由 |
| --- | --- | --- |
| 怎么分开 | 每个 agent 一份自己的工作树：第一次写时从设备共用的工作树分出来，记下起点（`fork`）和当时的头（`base_head`） | 读写都只看到自己的改动，`status` 自然只列自己的；没有改动的 agent 不占地方，直接看共用工作树，和以前一样能读到人刚写的东西 |
| 提交交什么 | 只交相对 `fork` 改过的路径，搬到现在的头上（`tree::rebase`） | 人的草稿和别的 agent 的半成品都在 `fork` 里或不在它的树里，不会被带上 |
| 别人先提交了同一路径 | 这次不提交（退出码 106），把它的工作树搬到新头上，对方版本另存为 `<路径>.conflict-<对方>` | 不静默覆盖（R50 的原则）；agent 看过、改好后直接再提交即可。对方名字取新头提交的 agent 名或设备名 |
| agent 提交后人的工作树 | 跟上新头，保留人未提交的改动；人和 agent 改了同一路径时保留人的版本、提交的另存。例外：agent 是在人的草稿上接着改、草稿之后没再动过时直接采用提交的版本（`superseded`） | 人在设备上看到的就是最新提交加自己的草稿；不会因为 agent 改了人的草稿而凭空多出冲突 |
| 作者记在哪 | `Commit` 末尾追加可选的 `CommitAgent { label, key }` | 人提交时编码和以前逐字节相同（哈希不变）；旧版本用 `postcard::from_bytes` 读新提交会忽略末尾，照常可读；不需要提升设备间协议版本 |
| agent 工作树存哪 | 单独的 `drive-agent-work-v1`（工作区 → agent 公钥 → 工作树） | 不改 `drive-v2` 的结构，旧数据照常加载 |
| 按什么区分 agent | agent 证书里的公钥 | 名字可以重复；重新签发换了密钥就是新的一份工作树 |
| 没选的方案 | 共用一棵树，提交时只交本 agent 碰过的路径 | 读和 `status` 仍会看到别人的半成品，读到一半写的文件仍可能出错；改动跟踪要挂在每个写入口上，更容易漏 |

本机控制通道追加了字段（`WorkspaceInfo.agents`、`DriveCommitInfo.agent`、`agent_key`），和 R193 的先例一样，
命令行与常驻程序版本不一致时解码会明确失败，须同版本。

## 功能点

| 编号 | Given | When | Then | 证据 |
| --- | --- | --- | --- | --- |
| FP-R199-01 | 两个 agent 在同一台设备上各写一个文件 | 各自 `drive status`、互相 `cat` | 只看到自己的改动；看不到对方没提交的文件 | 场景 `drive_sync::agents_on_one_device_keep_their_changes_apart` `PASS(sim)` |
| FP-R199-02 | 同上，人还有未提交的草稿 | agent A 提交 | 提交里只有 A 的文件，没有 B 的半成品和人的草稿；人的草稿还在；设备工作树里看得到 A 的文件 | 同上场景；drive-core `each_agent_commits_only_its_own_changes`、`uncommitted_work_the_agent_started_from_is_not_committed_by_it` |
| FP-R199-03 | 有 agent 提交 | `drive log`（文本和 `--json`） | 文本显示 `设备/agent`，JSON 有 `agent`、`agent_key`；人的提交 `agent` 为空 | 同上场景 |
| FP-R199-04 | 两个 agent 改了同一个文件，A 先提交 | B 提交 | 退出码 106，提示冲突路径；B 的版本留在它的工作树，A 的版本在 `plan.txt.conflict-writer-a`；B 改好后再提交成功 | 场景 `two_agents_changing_one_file_get_a_conflict_not_a_lost_update` `PASS(sim)`；drive-core `same_file_changed_by_two_agents_is_a_conflict_not_a_silent_overwrite`（含删改冲突） |
| FP-R199-05 | agent 在人的草稿上接着改 | agent 提交 | 人的工作树直接采用提交的版本，不产生冲突副本 | drive-core `agent_edit_on_top_of_a_draft_replaces_the_draft_in_the_shared_tree` |
| FP-R199-06 | 空目录、文件和目录互换 | 搬到新头上 | 空目录保留；被换掉的一侧另存，不丢 | drive-core `empty_directories_and_file_dir_swaps_survive_a_rebase` |
| FP-R199-07 | 人提交（没有 agent） | 编码提交对象；旧版本读带 agent 的新提交 | 编码与以前逐字节相同；旧版本照常解出 | drive-core `commits_without_an_agent_keep_their_old_encoding_and_old_readers_still_decode_new_ones` |
| FP-R199-08 | 人 `drive ls`；agent `drive ls` | — | 人看到每个工作区里哪些 agent 有多少未提交改动；agent 看不到别的 agent | 场景 `agents_on_one_device_keep_their_changes_apart` |
| FP-R199-09 | 真机：两个 Claude Code 会话用不同 agent 凭据写同一工作区 | 各自提交 | 同上 | `NOT_RUN` |

## 还没做

- 人没有命令丢弃或代为提交某个 agent 留下的改动（例如 agent 已经不用了）；现在只能用那个 agent 的凭据操作。
- 删除工作区时应同时删掉各 agent 的工作树（工作区删除由另一项改动加入，合并时一起接上）。
- 挂载（`drive mount`）不带 agent 身份，挂载里的写入仍进设备共用的工作树。
- 提交还没关联网关审计的请求编号。
