# Drive 落盘与损坏检测（R233）

## 背景

2026-12-16 核实 Drive 问题清单时发现：真实后端的 `cas_put` 和 `store_put` 只是 `write` + `rename`，没有 `fsync`，断电后可能留下内容不完整的对象文件或状态文件；读对象时也不核对哈希，坏文件会被当成好的读出来、甚至推给存储设备。

## 行为

见 [FEATURES.md R233](../../FEATURES.md)。

- 写：对象和状态都先写同目录下的临时文件，`sync_all` 后改名，再对目录 `sync_all`（Unix）。新建分桶目录时也同步父目录。状态文件仍是 0600。
- 读：运行时读对象（目录、清单、提交、块，推送和存储设备回应取对象时）都按内容重算 BLAKE3；不符时删掉这个对象，当作本机没有。`drive cat` 遇到坏块会从存储设备重新取一次。
- `nexus drive verify [--json]`：逐个检查本机对象，删掉损坏的；本机开着 serve 时，再检查登记在这里的工作区从最新提交出发的全部对象（含块）是否都在，缺的报告出来。只有本机用户能执行，agent 不能执行（管理操作）。
- 系统接口新增 `cas_list`、`cas_delete`（默认不支持），真实后端和仿真后端都实现了；空间回收（R231）也会用到。

## 验收（Given / When / Then）

| 编号 | 场景 | 期望 | 证据 |
| --- | --- | --- | --- |
| FP-R233-01 | 写对象、写状态 | 不留下 `.tmp.` 文件；坏的 key 报错 | `nexus-sys-real` `durable_writes_leave_no_temporary_files` |
| FP-R233-02 | 列出、删除对象 | 按哈希排序、带大小和修改时间；删两次不报错；删后读不到；可以再写；残留的临时文件不列出 | `nexus-sys-real`、`nexus-sys-sim` `cas_objects_can_be_listed_and_deleted` |
| FP-R233-03 | 提交推到存储设备后在两台设备上 verify | 没有损坏、没有不完整的工作区 | `drive_durable::verify_reports_a_healthy_store` |
| FP-R233-04 | desktop 本机的块被改坏后 cat | 读出正确内容，坏块被换成从存储设备取回的好块 | `drive_durable::corrupt_objects_are_detected_and_fetched_again`（只在真实后端） |
| FP-R233-05 | 块被改坏后 verify | 报告 1 个损坏、已删除；之后 cat 仍然正确 | 同上 |
| FP-R233-06 | 存储设备上的块被改坏后 verify | 报告损坏，并报告工作区 work 缺 1 个对象 | 同上 |

## 边界

- 只检测、不修复存储设备上缺的对象：从其他副本补回属于 R230/R232（副本与存储设备互相对齐）。
- 断电的真实效果（掉电时 `fsync` 的保证）依赖文件系统，自动化测试只验证写入路径和读时的核对。
- 仿真后端不能直接改坏数据目录里的文件，FP-R233-04～06 只在真实后端运行。

## 测试结果

- `PASS(sim)`、`PASS(real)`：`cargo test -p nexus-cli --test drive_durable`（FP-R233-03 两个后端都跑；FP-R233-04～06 只有 real，sim 标为 pending）。
- `PASS`：`cargo test -p nexus-sys -p nexus-sys-real -p nexus-sys-sim`（FP-R233-01、02）。
- 回归：`cargo test -p nexus-cli --test drive --test drive_sync` 在 sim、real 都通过；`python3 tools/check.py` 通过；`cargo clippy --all-targets -- -D warnings`（涉及的 6 个 crate）无警告。
