# R279 本机控制入口 marker 竞态与单实例自愈（S 级 bugfix）

## 背景

Linux 上 `NEXUS_LOCAL_CONTROL_TCP=1` 时，常驻程序与 CLI 通过 `<data-dir>/ctl.sock.tcp` 约定回环控制端口和认证密钥。现场出现过两类问题：

- 容器/脚本重启时，旧守护脚本每次启动前无条件 `rm -f ctl.sock ctl.sock.tcp`，可能删掉仍在运行的 daemon 的活 marker；第二个实例绑定新端口写入 marker 后退出，最终 marker 指向死端口，CLI 报 `Connection refused`。
- 活 daemon 的 marker 被删除或被其他残留内容覆盖后不会自愈，只能人工重启。

根因：旧实现只靠 marker 文件的 `create_new` + 探测防止双开；marker 被外部删除后保护失效，且没有进程级实例锁。

## 功能点（Given / When / Then）

### R279 控制入口单实例与 marker 自愈

- F279-1 Given 同一数据目录已有一个活 daemon（持有实例锁），When 启动第二个 daemon，即使 marker 已被外部删除，Then 第二个实例在写入任何 marker 前被拒绝（`AddrInUse`），不覆盖活实例的访问入口。
- F279-2 Given 强杀留下的残留 marker（端口无人监听、格式损坏且已过 grace 期、端口被无关进程占用但认证不符），When 启动新 daemon，Then 确认旧实例已死/残留后清理并正常启动；若端口有人监听但不完成认证握手，则保守拒绝且保留 marker。
- F279-3 Given 活 daemon 正在 accept 控制连接，When 它的 marker 被外部删除，Then accept 循环在 500ms 内重新写回 marker，CLI 可继续连接。
- F279-4 Given 活 daemon 正在运行，When marker 被其他内容覆盖（端口/密钥与活 daemon 不一致），Then accept 循环用临时文件原子替换回自己的 marker，不产生半截文件，CLI 可继续连接。
- F279-5 Given daemon 正常退出或崩溃，When 进程结束，Then 只删除属于自己的 marker（按 (dev, ino) 校验），实例锁随进程释放，同一数据目录可重新启动。

## 实现

- `crates/nexus-cli/src/ctl_tcp.rs`：
  - `bind` 首先获取 `<data-dir>/ctl.sock.lock` 上的非阻塞 `flock(LOCK_EX | LOCK_NB)`；锁由 `Listener` 生命周期持有，进程退出/崩溃自动释放。第二个实例在探测/写 marker 前直接返回 `AddrInUse`。
  - 抽出 `create_marker` 统一创建 0600 的 34 字节 marker（2 字节大端端口 + 32 字节随机 HMAC key），失败清理半截文件。
  - `Listener` 记录 marker 的 `(dev, ino)` 身份，`Drop` 只删除属于自己的 marker。
  - `accept` 的 `tokio::select!` 增加 500ms 定时器，调用 `repair_marker_if_needed`：仅当 marker 缺失或内容不是当前实例的端口/key 时，写临时文件后 `rename` 原子替换并更新身份；日志记录重建/覆盖修复。
- 守护脚本（本机运维，不入库）不再在每次启动前盲目删除活 marker。

## 验收

| 项 | 命令 | 结果 |
| --- | --- | --- |
| ctl_tcp 单测（含 F279-1～F279-5） | `cargo test -p nexus-cli --lib ctl_endpoint::tcp::tests` | PASS：9 passed / 0 failed |
| 仓库检查 | `python3 tools/check.py`、`--self-test` | PASS（含新版 F 点追溯） |
| 现场复现 | 本机 `sandbox-vm-boxd` daemon marker 被覆盖后按 PID 重启恢复；新实现由单测覆盖自愈 | 仿真 PASS；真机/容器重启 `NOT_RUN` |

## 诚实边界

- 仅覆盖 Linux 的 `NEXUS_LOCAL_CONTROL_TCP=1` 路径；Unix domain socket 与 Windows 命名管道不走 `ctl_tcp.rs`。
- 实例锁是同一数据目录内 advisory `flock`；同一数据目录挂载在不同内核命名空间或不同机器上不保证互斥（数据目录本就应本机独占）。
- 不改变 wire/设备间协议，不改变控制通道 HMAC 认证格式。
