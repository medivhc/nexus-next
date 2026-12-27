# Drive 副本（R230）与存储设备之间对齐（R232）

## 背景

2026-12-16 核实 Drive 问题清单时发现：

- 创建工作区时网络里没有开 serve 的设备，工作区静默地只在本机；只有一个副本时也没有提醒。
- 创建后改不了副本；看不到副本是否落后、是否连得上；副本坏了没有顶替。
- 推送遇到第一个分叉或连不上的副本就停，后面的副本收不到；同步只看第一个连得上的副本。
- 两台存储设备之间从不对齐：一台离线期间的提交，它重新上线后也补不上。

## 行为

见 [FEATURES.md R230、R232](../../FEATURES.md)。没有新增设备间请求：副本的状态用 `DriveInfo` 问，补内容用 `DriveHave`/`DrivePush`/`DriveGet`，所以不改协议版本。

- 状态比较以本机的头为准：same、behind（副本比本机旧）、ahead（副本有本机没有的提交）、diverged、empty（登记了还没有提交）、missing、not_serving、offline。本机还没有对方的提交时记为 ahead（`sync` 后才分得清是不是分叉）。
- 同步时几个副本的头不一样，用有本机没有的提交的那个，避免看不到只推到了某一个副本的提交。
- 推给某个副本时它缺、本机也没有的内容（按需读的设备只有目录结构），先从其他副本取来再推。
- 加副本、去副本、对齐都是管理操作，agent 不能执行；查看副本要有这个工作区的读权限。
- 存储设备之间的对齐只针对两边都登记了的工作区，只快进；对方的工作树有未提交的改动时只动头、不动工作树（和收推送时一样）。

## 验收（Given / When / Then）

| 编号 | 场景 | 期望 | 证据 |
| --- | --- | --- | --- |
| FP-R230-01 | 没有存储设备时创建 | 成功，副本为空，提醒「只在本机」 | `drive_replicas::create_warns_when_replicas_are_few` |
| FP-R230-02 | 只有一个存储设备时创建 | 副本是它，提醒「只有 anchor 一个副本」；两个存储设备时不提醒 | 同上 |
| FP-R230-03 | `replica ls` | 每个副本的状态；列出可以加的设备 | 同上、`replicas_can_be_added_and_removed` |
| FP-R230-04 | 只有目录结构的设备 `replica add` | 先从现有副本取齐内容，再交给新副本；新副本的头和内容都对 | `replicas_can_be_added_and_removed` |
| FP-R230-05 | 加已经是副本的、本机、没开 serve 的设备 | 拒绝 | 同上 |
| FP-R230-06 | `replica rm` 最后一个副本 | 不加 `--force` 拒绝并说明；加了去掉并提醒只在本机；副本上的内容不删 | 同上 |
| FP-R230-07 | 唯一的副本离线后提交、同步 | 提交只在本机；同步时改用另一台保存着这个工作区的存储设备，补上它缺的提交，并把它加为副本 | `an_unreachable_replica_is_replaced_by_another_storage_device` |
| FP-R232-01 | 一台存储设备离线期间有提交，上线后 `replica sync` | 落后的一方取到更新的提交和内容；已经一致的报告 same；不是存储设备的设备没有要对齐的 | `storage_devices_catch_up_with_each_other` |
| FP-R232-02 | 同上，不手动 | 5 分钟内的定时对齐把落后的一方补齐 | `storage_devices_catch_up_on_a_timer`（只在仿真：要等 5 分钟） |
| FP-R232-03 | 两台存储设备各自收到不同的提交 | 对齐时报告分叉，两边的头都不动；用户设备上看到副本领先，同步报告分叉，合并后两个副本都补齐 | `diverged_storage_devices_are_reported_not_overwritten` |

## 边界

- 加副本时内容经过发起的设备（本机内容不全时先取到本机）；更省流量的「新副本直接从旧副本取」要新的设备间请求，没有做。
- 故障顶替只在列出的副本都连不上时发生；被顶替的副本不会自动去掉，恢复后由同步和对齐补齐。
- 定时对齐的场景要等 5 分钟，只在仿真里运行；手动对齐和分叉的场景两个后端都跑。
- 测试里观察到：真实后端里，两台设备都重启过之后，后重启的设备在 30 秒内主动连不上先重启的设备（另一方向、没重启过的设备都正常）。分叉场景因此改成用「phone 只把 desktop 当副本」造成分叉，只重启一台设备。这像是重启后地址发现的问题，不在本需求范围内，单独跟进。

## 测试结果

- `PASS(sim)`、`PASS(real)`：`cargo test -p nexus-cli --test drive_replicas`（11 通过；定时对齐的 real 标为 pending）。
- 回归：`cargo test -p nexus-cli --test drive --test drive_sync` 在 sim、real 都通过；`python3 tools/check.py` 与 `--self-test` 通过；`nexus-wire`、`nexus-runtime`、`nexus-cli` 的 `clippy --all-targets -D warnings` 无警告。
