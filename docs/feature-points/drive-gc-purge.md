# 回收空间与清除误提交的内容（R231）

## 背景

Drive 的内容按哈希保存，提交不可变。原来没有任何回收：`nexus drive rm` 只把文件从当前目录里拿掉，
旧内容一直留在本机和存储设备上；写了又删、从没提交过的内容也永远留着。误提交了密钥或大文件，没有办法彻底删掉。

## 行为

见 [FEATURES.md R231](../../FEATURES.md)。

- `nexus drive gc [--yes] [--json]`：
  - 要留下的：全部工作区全部历史的目录结构（提交、目录、清单）；内容方面，已经同步到存储设备的工作区
    （有副本、本机的头就是存储设备上的头）只留当前的（头和工作树）；其他工作区（存储设备自己登记的、还有没推上去的提交的）留全部历史。
  - 其余对象中，写入超过一小时的可以回收；`cached` 是其中「存储设备上还有的旧版本内容」，之后看旧版本时会重新取。
  - 不加 `--yes` 只报告；加了才删。本机缺目录结构时拒绝删除（避免误删），先同步。
- `nexus drive purge <ws>:/<路径> [--yes] [--json]`：
  - 路径还在工作树或头里时拒绝：先 `nexus drive rm` 并提交。
  - 找出这个路径在全部历史（含存储设备上的头）里出现过的每个文件清单，和只被它们用到的块（别的文件还在用的块不删）。
  - 不加 `--yes` 只报告版本数、对象数、字节数；加了：本机删掉并记为已清除（`drive-purged-v1`），再请每个副本删掉
    （本机是存储设备时请网络里所有存储设备删）。没清除成功的副本列出来，下次 `nexus drive sync` 时补发。
  - 提交和目录结构不变，所以提交号不变、其他设备不需要合并。读到已清除的版本时说明「这个版本的内容已经清除」。
  - 其他设备 `nexus drive sync` 时跟着删掉；之后取对象、推送、`verify` 都跳过已清除的对象，存储设备也不再收下它们。
- gc、purge 都是管理操作，agent 不能执行。
- 设备间协议 19.30 新增 `DrivePurge`、`DrivePurgedList`（见 docs/protocol.md）。

## 验收（Given / When / Then）

| 编号 | 场景 | 期望 | 证据 |
| --- | --- | --- | --- |
| FP-R231-01 | 刚写入的对象 | gc 不回收，计入 recent | `drive_gc::gc_reclaims_unused_content` |
| FP-R231-02 | 已同步的工作区，一小时后 gc | 报告旧版本缓存和没用的内容；不加 `--yes` 什么都不删，提示怎么确认 | 同上 |
| FP-R231-03 | `gc --yes` | 删掉；当前内容还在本机；旧版本从存储设备重新取回，内容正确 | 同上 |
| FP-R231-04 | 存储设备上 gc | 保留全部历史，没有可以回收的 | 同上 |
| FP-R231-05 | purge 还在当前内容里的文件 | 拒绝，提示先 rm 并提交 | `drive_gc::purge_removes_a_file_from_history_everywhere` |
| FP-R231-06 | purge 不加 `--yes` | 报告版本数，说明不能恢复；什么都不删 | 同上 |
| FP-R231-07 | `purge --yes` | 本机和副本上读旧版本都说明已清除；同一提交里其他文件、提交历史都在；存储设备 verify 不报不完整 | 同上 |
| FP-R231-08 | 另一台设备之后同步 | 跟着删掉；两边照常提交、同步；真实后端里三台设备的数据目录都找不到这段内容 | 同上 |
| FP-R231-09 | 清除时副本离线 | 列为没清除成功；不能再清除一次；副本回来后下次同步时补发 | `drive_gc::purge_reaches_a_replica_that_was_offline` |

## 边界

- 清除只删内容，不改写历史：文件名和目录结构仍在提交里。要连文件名一起去掉，需要改写历史，没有做。
- 清除前已经被别人复制走（例如 `cat` 到了本地文件、挂载里打开过）的内容，没法收回。
- 没有配额和自动保留策略：gc 要手动执行；存储设备上的历史不会自动变少。是否要「保留最近 N 天」由产品决定。
- 存储设备之间的对齐（R232，另一个 PR）合并后，也要跳过已清除的对象并交换已清除列表；两个 PR 谁后合并谁补上。

## 测试结果

- `PASS(sim)`、`PASS(real)`：`cargo test -p nexus-cli --test drive_gc`（6 个，含真实后端里检查数据目录）。
- 回归：`cargo test -p nexus-cli --test drive --test drive_sync --test drive_durable`、`cargo test -p nexus-wire`（含 19.30 fixtures）、`cargo test -p nexus-runtime --lib` 都通过；`python3 tools/check.py` 与 `--self-test` 通过；`clippy --all-targets -D warnings` 无警告。
- `NOT_RUN`：wasm32 编译检查（本机没装目标，等 CI）。
