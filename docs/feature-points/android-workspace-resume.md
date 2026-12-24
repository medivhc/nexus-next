# R282 Android Workspace 下载：断线与跨进程显式续接

## 需求与范围
- R282 在 R272 已发布的固定提交私有存储基础上扩展；同一网络配置、路径、提交哈希、UUID 持久化，手动继续原任务；进程重启不能自动执行。损坏/不支持的记录提示用户重新提交，不删除既有下载。
- Native 任务锁使用私有目录中的无跟随 flock；目录和文件权限仍为 0700/0600。任务绑定不可变路径和提交，冲突拒绝；无 marker 的旧 job 不恢复。保留未发布的已校验完整文件、重新校验后复用，损坏文件重取；拒绝 symlink/未知条目。全树重新验证后 rename 到 content。已发布且相同任务重复调用验证后返回原回执。
- 仅短期可明确归类的 transport / Unreachable / ConnectTimeout 进行最多两次退避重试；授权/审批/完整性和未知错误不重试。300 秒 JNI 总超时、单文件 128 MiB、每任务 512 MiB / 10000 条目限制仍适用。
- 不改线上协议，不接 HTTP 或多网卡。不是单文件字节/分块级继续下载，不保证断电恢复（文件 fsync + native owner dir sync；Java 私有记录原子 rename 并尽力同步目录），不自动启动后台任务。每次新提交替换本网络最近任务记录，但不删除旧内容；旧未完成 job 的清理/总存储预算另行设计，不把单任务上限当成整个设备配额。

- 候选回执增加 `reused_payload_bytes`（本次调用复用的已校验文件逻辑字节）与 `materialized_payload_bytes`（本次新写入的已校验文件逻辑字节）。两者之和等于原 `bytes`，只在成功返回时报告；重复校验已发布内容记为全部复用。不是网络字节统计，不能表达本地 CAS 命中、重试、传输协议开销、元数据请求或实际 Wi-Fi/蜂窝传输量；不提供流量预算保证。

## 验收
| 场景 | 检查 | 当前状态 |
|---|---|---|
| Java 控制器重启、同 UUID、异网络拒绝、无自动执行、坏记录允许新建 | WorkspaceDownloadJobTest | PASS（JDK 21 host；非 APK） |
| Native 短暂传输失败、拒绝/完整性终止、有界预算 | cargo test --locked -p nexus-cli --lib drive::delivery::tests | 完整 CI PASS |
| 真实 daemon 控制边界注入尾文件断线，首文件保留；同任务重新开始只取缺失，损坏检查点重取；错误路径拒绝，原成功任务幂等 | cargo test --locked -p nexus-cli --test drive_delivery | 完整 CI PASS |
| AOSP 固定提交原验收 + force-stop 已完成任务，重开后需显式 Resume 同 UUID；VPN 停止时实际提交正常路径，未发布；force-stop 后以同身份联网，显式恢复成功 | tools/android_workspace_download_e2e.py / Product V1 | AOSP PASS（实际 UI/断网重启） |
| 真机实际进程被杀时正在传输的文件、路径切换与断点字节级传输 | 另行验收 | NOT_RUN |

AOSP 的离线提交发生在下载数据前；不得把它表述为 AOSP 实际传到一半时的中断复用。Native 集成故障用例覆盖真实 daemon 控制边界上的中断与完整文件复用。

2026-12-24：在提交 `6c1e44ee` 上 [完整 CI 8/8](https://github.com/medivhc/nexus-next/actions/runs/51470923649) 与 [Product V1 4/4](https://github.com/medivhc/nexus-next/actions/runs/51470923603) 通过。实际 AOSP 验证记录包含离线时 VPN 和控制 socket 已关闭、未发布内容、恢复同 UUID、哈希正确；未验证真机、传输中途断网或断电。
