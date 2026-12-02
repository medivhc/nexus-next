# daemon 系统级保活安装（R146）

来源：[实测需求 D8](../requirements-from-field-testing.md#d8-daemon-系统级保活安装)。管理设备上的常驻程序被 `SIGTERM`
或崩溃结束后没有任何东西把它拉起，管理平面就断了。本项让用户一条命令把 `nexus daemon` 交给系统的服务管理器托管。

## 命令与命名取舍

- `nexus service` 已被 R119（服务健康检查）占用，不用。
- 采用 `nexus daemon install / uninstall / status` 作为 `nexus daemon` 的子命令。现有 `nexus daemon [选项]`
  （无子命令）继续表示“在前台运行常驻程序”，两者互斥（clap `args_conflicts_with_subcommands`）：`nexus daemon`
  没有位置参数，`install`/`uninstall`/`status` 不会被误认成参数值，旧用法不受影响。不另起 `nexus autostart`。
- `install` 之后不认识的参数原样当作“常驻程序的启动参数”，安装前先按 `nexus daemon` 的语法校验一遍；
  也可以写成 `nexus daemon install --user -- --name home`。

## 模型

| 守护方式（`manager`） | 平台 | 定义文件（默认位置） | 自启时机 | 异常重启 |
| --- | --- | --- | --- | --- |
| `systemd-user` | Linux，默认 | `$XDG_CONFIG_HOME/systemd/user/nexus.service`（缺省 `~/.config/systemd/user/`） | 用户会话（配合 `loginctl enable-linger` 开机） | `Restart=always`、`RestartSec=5` |
| `systemd-system` | Linux，`--system`，需 root | `/etc/systemd/system/nexus.service` | 开机（`multi-user.target`） | 同上 |
| `launchd` | macOS（`--user` → LaunchAgent，`--system` → LaunchDaemon，需 root） | `~/Library/LaunchAgents/link.bewith.nexus.plist` / `/Library/LaunchDaemons/link.bewith.nexus.plist` | `RunAtLoad` | `KeepAlive`（任何退出都重启）、`ThrottleInterval=5` |
| `schtasks` | Windows（`--user` 登录触发，`--system` 开机触发、以 SYSTEM 运行，需管理员） | `%APPDATA%\nexus\autostart\nexus-task.xml`，任务名 `Nexus` | 登录 / 开机 | 每 5 分钟的看门狗触发器（`IgnoreNew`：在跑时忽略，没在跑就启动）+ `RestartOnFailure`（启动失败时 1 分钟重试）、不限执行时长 |
| `none` | — | — | — | — |

- 重启策略选 `Restart=always` 而非 `on-failure`：实测场景是常驻程序被外部 `SIGTERM` 后正常退出（退出码 0），
  `on-failure` 不会拉起。经服务管理器主动停止（`systemctl stop`、`nexus daemon uninstall`）不会被重启。
- 定义文件记录**安装时当前 nexus 可执行文件的绝对路径**（`current_exe` 规范化）、解析后的数据目录
  （`--data-dir <绝对路径>`，启动参数里已给出时不重复加）以及传入的常驻程序参数；systemd 单元保留 `KillMode=process`
  （终端会话的持有进程在重启时留下，同 R66），并设置 `NEXUS_SUPERVISOR=<manager>` 环境变量。
- 安装记录另存一份到数据目录的 `autostart.json`（守护方式、定义文件、可执行文件、参数），`status` 读它展示。
- **前台常驻程序冲突**：安装前探测数据目录的控制通道（`ctl.sock`）。有常驻程序在应答、且它不是这个服务的主进程
  （Unix 上用控制套接字的对端进程号对比 `systemctl show -p MainPID` / `launchctl print` 的 pid；Windows 看计划任务是否在运行）时，
  拒绝安装（`daemon_running`，退出码 106），提示先结束它或加 `--replace`；`--replace` 向它发 `SIGTERM`（Windows 拿不到进程号，不支持）
  并等它在 15 秒内退出，再交给服务。dry-run 下只列出 `kill` 命令，不真的结束。
- **失败回滚**：服务管理器命令失败时，把定义文件与 `autostart.json` 恢复成安装前的样子（新装则删除），尽力让服务管理器重新读取，
  错误信息里写明“已回滚”。
- **linger**：用户级 systemd 安装时检查 `/var/lib/systemd/linger/<账号>`；没开时 `install`、`daemon status`、`nexus status`
  都给出可复制的 `loginctl enable-linger <账号>`（不自动执行），`nexus doctor`（R94）的 `supervisor` 检查项为提示（`info`，
  不影响总体结论与退出码）；没有安装守护时同样是提示。
- 判定“已安装”只看定义文件是否存在；运行状态由服务管理器查询（`systemctl is-active/is-enabled`、
  `launchctl print`、`schtasks /Query`），查询失败记 `unknown`，不臆造。
- 生成文本（纯函数）与调用服务管理器（命令执行器）分离：
  - `NEXUS_SERVICE_MANAGER_DRY_RUN=1`：不执行任何服务管理器命令，只在输出的 `commands` 里列出将执行的命令；
    定义文件照常写到目标目录。
  - `NEXUS_AUTOSTART_DIR=<目录>`：定义文件写到 `<目录>/user` 或 `<目录>/system`（测试用，不碰系统目录）。
  - `NEXUS_AUTOSTART_PLATFORM=linux|macos|windows`：只在 dry-run 下生效，用来在 Linux 上验证其他平台的生成内容与命令序列。

## 功能点（Given / When / Then）

- **FP-R146-01 Linux 用户级安装**
  - Given Linux，`NEXUS_SERVICE_MANAGER_DRY_RUN=1`、`NEXUS_AUTOSTART_DIR=<tmp>`
  - When `nexus --data-dir D daemon install --json --name home --relay-only`
  - Then 退出码 0，`manager=systemd-user`、`action=installed`；`<tmp>/user/nexus.service` 的 `ExecStart` 是当前
    nexus 的绝对路径 + `--data-dir <D 的绝对路径> daemon --name home --relay-only`，含 `Restart=always`、
    `KillMode=process`、`WantedBy=default.target`；`commands` 依次为 `systemctl --user daemon-reload`、
    `systemctl --user enable nexus.service`、`systemctl --user restart nexus.service`；`D/autostart.json` 记录同样的参数。
- **FP-R146-02 幂等更新**
  - Given FP-R146-01 已安装
  - When 用相同参数再安装一次；再换参数（`--name office`）安装一次
  - Then 第一次 `action=unchanged`，文件不变，命令为 `daemon-reload`、`enable`、`start`（不重启运行中的常驻程序）；
    第二次 `action=updated`，文件只有一份且换成新参数，命令以 `restart` 结束。
- **FP-R146-03 卸载**
  - Given 已安装
  - When `nexus daemon uninstall --json`
  - Then `action=removed`，命令为 `systemctl --user disable --now nexus.service`、`systemctl --user daemon-reload`；
    定义文件与 `autostart.json` 被删除。再卸载一次 `action=not_installed`、退出码 0、不执行任何命令。
- **FP-R146-04 状态**
  - Given 未安装 / 已安装
  - When `nexus daemon status --json`
  - Then 未安装：`manager=none`、`installed=false`；已安装：`manager=systemd-user`、`installed=true`、给出定义文件、
    记录的可执行文件和参数；dry-run 下运行状态为 `unknown`（不执行查询命令）。
- **FP-R146-05 `nexus status` 展示守护方式**
  - Given 常驻程序在运行，autostart 目录里已安装 / 未安装
  - When `nexus status --json` / `nexus status`
  - Then JSON 有 `supervisor` 字段（`systemd-user`/`systemd-system`/`launchd`/`schtasks`/`none`），文本有一行“守护方式：…”。
- **FP-R146-06 系统级与权限**
  - Given Linux
  - When `nexus daemon install --system`
  - Then 非 root 时以用法错误退出（退出码 102，`usage`）并说明需要 root，不写文件；root（或 dry-run 下的 root）时 `manager=systemd-system`、
    `WantedBy=multi-user.target`、命令不带 `--user`。`--user` 与 `--system` 同时给出是用法错误。
- **FP-R146-07 参数校验**
  - When `nexus daemon install --json --no-such-flag` / `nexus daemon install --json --preflight`
  - Then 用法错误（退出码 102），不写任何文件；不允许把 `install`/`--preflight` 这类非运行参数写进服务定义。
- **FP-R146-08 macOS launchd 生成与命令序列**（dry-run + `NEXUS_AUTOSTART_PLATFORM=macos`）
  - Then 写出 `link.bewith.nexus.plist`：`ProgramArguments` 为绝对路径 + 参数（XML 转义）、`RunAtLoad`、`KeepAlive`；
    命令为 `launchctl bootout gui/<uid>/link.bewith.nexus`（失败忽略）后 `launchctl bootstrap gui/<uid> <plist>`；
    卸载为 `bootout` 后删文件。
- **FP-R146-09 Windows 计划任务生成与命令序列**（dry-run + `NEXUS_AUTOSTART_PLATFORM=windows`）
  - Then 写出 UTF-16LE（带 BOM）的任务 XML：`LogonTrigger`（`--system` 为 `BootTrigger` + `S-1-5-18`）、
    `RestartOnFailure`、`ExecutionTimeLimit=PT0S`、`Command`/`Arguments` 按 Windows 命令行规则加引号；
    命令为 `schtasks /Create /TN Nexus /XML <文件> /F`、`schtasks /Run /TN Nexus`；卸载为 `/End`、`/Delete /F`。
- **FP-R146-10 前台运行不受影响**：`nexus daemon --name x`（无子命令）仍按原样解析为前台运行；`nexus daemon --name x install`
  是用法错误。
- **FP-R146-11 前台常驻程序冲突**
  - Given 前台 `nexus daemon` 正在运行，未安装服务
  - When `nexus daemon install`；再 `nexus daemon install --replace`
  - Then 第一次退出码 106、错误 `daemon_running`，信息里有“Ctrl+C / kill <pid>”与 `--replace`，不写任何文件，前台进程照常；
    第二次请前台进程退出（`kill -TERM <pid>`）后安装，输出 `replaced_pid`；前台进程 15 秒内不退出则不安装。
    已由服务运行的常驻程序（对端进程号等于服务主进程）不算冲突。
- **FP-R146-12 失败回滚**
  - Given 服务管理器命令失败（例如没有用户总线）
  - When 新装 / 更新
  - Then 退出码 104，信息含“已回滚”；新装时定义与 `autostart.json` 被删除，更新时恢复为原内容。
- **FP-R146-13 无头服务器的 linger 与 doctor**
  - Given 用户级 systemd 安装，账号没开 linger
  - When `nexus daemon install` / `nexus daemon status` / `nexus status` / `nexus doctor`
  - Then 都给出 `loginctl enable-linger <账号>`；doctor 的 `supervisor` 为 `info`、总体结论不变；开了 linger 后为 `ok`；
    没有安装守护时 doctor 为 `info` 并建议 `nexus daemon install`。
- **FP-R146-14 真实服务管理器**（`tools/autostart_check.py`，GitHub CI `.github/workflows/autostart.yml`）
  - Linux（ubuntu runner，`sudo … --system`）、macOS（用户级 launchd）：前台冲突被拒 → `--replace` 接管 → 服务启动、`supervisor` 正确
    → 向服务主进程发 `SIGTERM` 后在 90 秒内以新进程号重新拉起 → 卸载后停止。
  - Windows（`--system`）：先手动结束前台进程，注册并启动计划任务、查询状态、卸载；5 分钟看门狗重启不在 CI 里等待。

## 测试方式

- 纯函数单元测试（`crates/nexus-cli/src/autostart.rs`，`covers: R146`）：systemd/launchd/计划任务文本、各平台引号与转义、
  命令序列、权限判定。
- 端到端（`crates/nexus-cli/tests/autostart.rs`，`covers: R146`）：启动真实 `nexus` 二进制，dry-run + 临时目录，
  覆盖 FP-R146-01 ~ 10；FP-R146-05、11、13 用 testkit 起真实常驻程序后查 `nexus status`/`doctor` 与冲突检测。
  回滚（FP-R146-12）与“服务自己的进程不算冲突”用可注入执行器的单元测试覆盖。
- 以上测试不调用真实的 `systemctl`/`launchctl`/`schtasks`，不修改系统服务；真实服务管理器只在 CI runner 上由
  `tools/autostart_check.py` 验证（FP-R146-14）。

## 实现边界与验证环境

| 平台 | 本期验证 | 说明 |
| --- | --- | --- |
| Linux systemd system | dry-run `PASS(sim)`；GitHub ubuntu runner 的真实 systemd 由 `autostart.yml` 验证 | 开发容器没有 systemd（PID 1 不是 systemd）：本地只验证了前台冲突拒绝、`--replace` 真实结束前台进程与 systemctl 失败后的回滚 |
| Linux systemd user | dry-run `PASS(sim)` | 真实用户总线 `NOT_RUN`（CI 用系统级） |
| macOS launchd（用户级） | 生成内容与命令序列在 Linux dry-run 验证；GitHub macOS runner 由 `autostart.yml` 验证 | 实体 Mac `NOT_RUN` |
| Windows 计划任务 | 同上；GitHub Windows runner 验证注册/启动/查询/卸载 | 实体机 `NOT_RUN`；看门狗 5 分钟重启未在 CI 等待 |

- **Windows 的重启边界**：`RestartOnFailure` 只在任务启动失败时重试，常驻程序被结束（退出码是否为 0 都一样）不触发它。
  因此计划任务另带每 5 分钟的看门狗触发器，常驻程序退出后最迟约 5 分钟被重新启动；不改常驻程序的退出码。
  Linux / macOS 用 `Restart=always` / `KeepAlive`，与退出码无关。

- 不涉及协议变化（无 `WIRE_MINOR` 变动）；`nexus status` 的守护方式由命令行在本机读取，不经常驻程序。
- 用户级 systemd 单元在用户没有登录会话时不运行；只提示 `loginctl enable-linger <账号>`，不自动执行。
- 一个系统账号只安装一份（单元名 `nexus.service` / 标签 `link.bewith.nexus` / 任务名 `Nexus`），多个数据目录的多实例不在本期范围。
