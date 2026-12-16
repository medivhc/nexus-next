# R250 常驻程序上次怎么结束，重启后恢复了什么

用户要求（2026-12-16）：想知道 Nexus 是怎么被杀死的，重启时能恢复一些东西，至少知道上次是什么情况；输出对 agent 也要有用。
本需求是第一步（本机，不改协议）；跨设备查询另一台设备上次怎么结束、设备重启后向网内通告，是第二步（要升协议版本，另立编号）。

## 设计

- 运行记录 `<数据目录>/run.json`：`pid`、`version`、`started_ms`、`boot_id`、`heartbeat_ms`、`exit`。写临时文件再改名，进程中途被结束也不留半个文件。
  开机号：Linux/Android 读 `/proc/sys/kernel/random/boot_id`；macOS `kern.boottime`、Windows `GetTickCount64` 换算开机时间（`t:<秒>`，比较容许 2 分钟误差）。
- 存活时间由独立线程每 30 秒刷新（不依赖主循环）。
- 有序结束时记原因（只记第一次）：`nexus` 停止请求 → `clean_stop`；SIGTERM → `terminated`；Ctrl-C → `interrupted`；升级重启 → `upgrade`；出错 → `error`；卡死看门狗（#174）→ `stall_watchdog`。
- 下次启动对账（`last_exit::classify`，纯函数）：
  1. 有记下的原因：照报；`terminated` 且开机号变了 → `reboot`。`confidence=recorded`。
  2. 诊断日志里本次运行期间有 `panic` → `panic`（带消息与位置）。
  3. Android 外壳交来的 `process-exit.json` 与上次进程号一致 → 系统原因（`low_memory`、`system_killed`、`user_force_stop`、`crash`、`anr`、`upgrade`）。`confidence=system`。
  4. 开机号变了 → `power_loss`；没变 → `killed`；取不到 → `unknown`。`confidence=inferred`，时间取最后存活时间。
- 结论追加到 `exits.jsonl`（留 20 条），诊断日志记 `daemon.last_exit`。
- 崩溃循环：10 分钟内（含这次）异常结束 ≥3 次。桌面先等 30 秒再启动；手机不等（核心与界面同进程）。
  没有做“安全模式跳过部件”：代理引擎是独立子进程，不会拖垮常驻程序；跳过统一路由部件还可能违反 fail-closed 红线。
- 恢复清单：终端会话持有进程还活着（`/proc` 里不是僵尸、确实是 `session-hold`）的原样接管；只剩 `.state` 的重新启动 shell，
  记 `terminal:<名>`（已恢复）与 `terminal:<名>:programs`（没能恢复）。

## 给 agent

- `reason` / `hint` 是固定英文枚举，不用解析中文。`hint`：`none`、`retry`、`check_memory`、`report_bug`、`wait_user:battery_whitelist`。
- `nexus last-exit --json`、`nexus status --json`（本机）与 `nexus doctor --json` 的 `last_exit`；MCP `nexus_last_exit`（`all` 列出最近 20 次）。
- 读取直接走数据目录的文件，文件权限决定谁能看：与常驻程序同账号的 agent 能读，别的账号不能。证据包含诊断日志，只给本人入口。

## 验收

| 场景 | 期望 | 结果 |
| --- | --- | --- |
| 首次运行 | `last-exit` 说没有记录 | `PASS(sim)` |
| `kill -9` 常驻程序 | `killed`，`confidence=inferred`，`hint=check_memory` | `PASS(sim)` |
| SIGTERM / Ctrl-C | `terminated` / `interrupted`，`expected=true` | `PASS(sim)` |
| SIGTERM 后开机号变化 | `reboot` | 单测 |
| 无记录且开机号变化 | `power_loss` | 单测 |
| 诊断日志有 panic | `panic`，带位置 | 单测 |
| 看门狗退出 | `stall_watchdog`，带“N 秒没有应答” | 单测（`SIGSTOP` 会连看门狗线程一起停，无法真实触发） |
| 会话持有进程活着 / 被杀 | 已恢复 `terminal:work`；被杀的 `build` 另记 `terminal:build:programs` | `PASS(sim)` |
| 10 分钟内 3 次异常 | `crash_loop=true`，doctor 失败，启动等 30 秒 | `PASS(sim)` |
| MCP `nexus_last_exit` | 结构化结果、`isError=false` | `PASS(sim)` |
| `doctor --bundle` | `nexus.exit-bundle/1`，每次结束附前后诊断日志 | `PASS(sim)` |
| Android 低内存/厂商清理/强行停止 | 对应 `low_memory`/`system_killed`/`user_force_stop` | 映射单测；真机 `NOT_RUN` |
