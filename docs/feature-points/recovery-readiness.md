# 恢复码抄写校验与恢复就绪（R144 / R145）

来源：[实测需求](../requirements-from-field-testing.md) A3.1（`init` / `rotate-root` 恢复流程改进）与 A3.3（恢复就绪可观测）。
A3.2（门限分片 / 备用管理员）涉及信任模型变更，不在本规格内。

## 背景

`nexus init`（R01、R64）与 `nexus rotate-root`（R75）生成的恢复码就是网络根密钥（64 个十六进制字符），只显示一次。
实测发现两个风险：用户没抄对或没保存就关掉了终端（管理设备再丢就无法恢复）；把完整恢复码存进 Vault，
让“一台被授权设备失陷”升级为“整个网络失陷”（根信任锚与数据面落在同一个故障域）。

## 模型

- **恢复就绪记录**（只在管理设备上，键 `recovery-readiness-v1`）：`{ root, generated_at, state, checked_at }`。
  - `root`：记录对应的网络根**公钥**（用来判断记录是否属于当前根）；**绝不保存恢复码本身或它的任何片段/摘要**。
  - `state`：`unconfirmed`（生成后尚未确认）、`skipped`（显式跳过校验）、`confirmed`（已回填并校验一致）。
  - `generated_at`：本机最近一次生成恢复码的时间（`init`、`rotate-root`）；经 `nexus recover` 成为管理设备时不知道生成时间，为空。
  - 记录里的 `root` 与当前根不一致或没有记录（旧版本建的网络）时，对外显示为 `unknown`。
- **校验**：常驻程序用本机持有的根密钥比较用户回填的恢复码（与 `nexus recover` 相同的规范化：忽略空白和 `-`，不区分大小写），一致才记为 `confirmed`。
  回填内容只在内存里比较，不落盘、不写审计正文、不出现在错误信息里。
- **交互式判定**：命令行在标准输入和标准输出都是终端、且没有 `--json` 时为交互式；否则为非交互/自动化。
  `--json` 永远不提示输入，保持可脚本化（R19、R20）。

## R144 建网与轮换根密钥后的抄写校验

### 行为

1. 交互式 `nexus init` / `nexus rotate-root`：显示恢复码与带外离线保存引导（打印或写在纸上、存进离线的密码管理器；不要截图同步到云、不要发聊天、不要存进 Vault），
   用户抄好后按回车，屏幕和回滚区被清除，然后要求**照着副本回填完整恢复码**确认；不一致时说明原因并允许重试（最多 5 次错误回填）。
   副本可能抄错时，在回填提示处输入 `show` **重新显示恢复码**订正副本（不计入尝试次数，仍须回填正确才算确认），避免清屏后的死路。
   直接回车或输入结束表示放弃，此时网络/新根**已经生效**，命令以退出码 107、错误 `recovery_unconfirmed` 结束，并给出后路：
   手里有副本就 `nexus recovery confirm < 副本文件`，没有可靠副本就立即 `nexus rotate-root` 生成新的恢复码。
2. 非交互/自动化（无终端、或带 `--json`）：必须显式带 `--skip-recovery-check`，否则**在生成任何东西之前**拒绝（退出码 102，结构化错误 `recovery_check_required`，说明要么在终端里运行，要么显式加 `--skip-recovery-check` 并自行离线保存；
   错误里的 `fix` 字段和 `message` 直接给出可复制的修复命令，例如 `nexus init --skip-recovery-check --name laptop --json`）；
   本机状态不变（不建网、不轮换）。带 `--skip-recovery-check` 时照常输出，并记为 `skipped`。
3. `nexus recovery confirm`：从标准输入读恢复码（不放在命令行参数里，避免进入 shell 历史），校验一致则记为 `confirmed`；
   不一致、格式不对时失败（107）并不改变记录；本机不是管理设备时失败（106）。不需要交互式输入（R20）。
4. `--json` 输出里增加 `recovery_check` 字段（`skipped`），其余字段不变。

### 验收（Given / When / Then）

- **FP-R144-01 非交互必须显式 opt-out**
  - **Given** 一台未加入网络的设备。
  - **When** 以非终端方式运行 `nexus init --json`（不带 `--skip-recovery-check`）。
  - **Then** 退出码 102，stderr 是一行 JSON：`error` 为 `recovery_check_required`，`fix` 为可复制的 `nexus init --skip-recovery-check --name laptop --json`，`message` 里也有它；之后 `nexus status` 显示本机仍未加入网络。
  - **And** `nexus init --skip-recovery-check --json` 成功，输出 `recovery_code` 与 `"recovery_check": "skipped"`。
- **FP-R144-02 rotate-root 同样需要 opt-out**
  - **Given** 已建网的管理设备。
  - **When** 非终端运行 `nexus rotate-root --json`。
  - **Then** 退出码 102、错误 `recovery_check_required`，名册版本不变、旧恢复码仍可用；带 `--skip-recovery-check` 时轮换成功。
- **FP-R144-03 交互式回填与重试**
  - **Given** 交互式终端里运行 `nexus init`。
  - **When** 第一次回填错误的恢复码，然后输入 `show` 重新显示、按回车，再回填分组、大写的正确恢复码。
  - **Then** 第一次提示不一致并提示可以 `show`；`show` 后恢复码再显示一次；最后通过，退出码 0；输出包含带外离线保存引导；`nexus status --json` 的 `recovery.state` 为 `confirmed`。
  - **Negative** 全部尝试失败或直接回车放弃：退出码 107，错误信息给出 `nexus recovery confirm` 与 `nexus rotate-root` 两条后路，状态为 `unconfirmed`，网络已建立。
- **FP-R144-04 事后确认**
  - **Given** 用 `--skip-recovery-check` 建网。
  - **When** `nexus recovery confirm` 的标准输入给错误恢复码，再给正确恢复码。
  - **Then** 错误时 107 且状态仍为 `skipped`；正确时状态变为 `confirmed`；成员设备上运行时 106。
  - **And** 之后 `nexus rotate-root --skip-recovery-check` 使状态回到 `skipped`、`generated_at` 更新，旧恢复码确认无效（107）。

## R145 恢复码不进 Vault，管理设备显示恢复就绪

### 行为

1. `nexus vault put`（以及任何经 `VaultPut` 的写入）在加密前检查内容：去掉空白和 `-`、不区分大小写后**包含本网络当前**恢复码的十六进制文本，
   或原样包含 32 字节根密钥时拒绝（退出码 107，结构化错误，说明恢复码不能存进 Vault 以及原因与正确做法），不写入、不同步、版本不变。
   本版本不提供绕过开关。已经失效的旧恢复码（轮换前的）不在此列。
2. 管理设备上的 `nexus status` 与 `nexus status --json`（以及 MCP 的 `nexus_status`）显示恢复就绪：
   `recovery.state`（`confirmed` / `skipped` / `unconfirmed` / `unknown`）、`recovery.generated_at_ms`、`recovery.checked_at_ms`、`recovery.next_step`；
   未确认（`skipped` / `unconfirmed` / `unknown`）时文字输出另起一行“下一步：”，写出具体命令（有副本 `nexus recovery confirm < 副本文件`，没有可靠副本 `nexus rotate-root`）。
   `nexus doctor`（R94）在管理设备上增加 `recovery` 检查：`confirmed` 为 ok，其余为 warn（不改变退出码），建议与 `next_step` 相同；成员设备没有这一项。
   成员设备上没有 `recovery` 字段；查看其他设备的状态（`nexus status <设备>`）也不带这个字段。agent 凭据不能读取或修改恢复就绪记录。
3. 恢复就绪记录只含状态、时间和根公钥，数据目录里不出现恢复码明文。
4. 识别范围的边界：base64 等其他编码、拆到多个条目里的恢复码不在识别范围内；这只是防误操作，不是对抗恶意管理员的控制。

### 验收（Given / When / Then）

- **FP-R145-01 Vault 拒绝恢复码**
  - **Given** 已建网的管理设备与它的恢复码。
  - **When** `nexus vault put k --value <恢复码>`、`--value <大写并分组的恢复码>`、`--value "root=<恢复码>"`、以及从标准输入给恢复码。
  - **Then** 全部退出码 107，错误信息提到“恢复码”；`nexus vault ls` 没有这个条目。
  - **And** 存另一个网络的恢复码、普通秘密照常成功；轮换根之后旧恢复码可以存（它已经失效），新恢复码被拒。
- **FP-R145-02 status 显示恢复就绪**
  - **Given** `init --skip-recovery-check` 后的管理设备与一台成员设备。
  - **When** 两边运行 `nexus status --json` 与 `nexus status`。
  - **Then** 管理设备 `recovery.state == "skipped"`、`generated_at_ms` 不为空且不晚于现在；文字输出包含“恢复码”“下一步”和两条命令；成员没有 `recovery` 字段。
  - **And** 管理设备 `nexus doctor --json` 有 `recovery` 检查，状态 warn、建议等于 `next_step`；成员的 doctor 没有这一项。
  - **And** 成员经 `nexus recover` 成为管理设备后显示 `confirmed`、`generated_at_ms` 为空。
- **FP-R145-03 不落盘**
  - **Given** 真实后端的管理设备完成 init 与 `recovery confirm`。
  - **When** 扫描数据目录里除根密钥文件 `root_key` 之外的所有文件。
  - **Then** 找不到恢复码的十六进制文本。（根密钥文件本身是 R01 起就有的管理设备凭据，不属于本需求新增的落盘。）

## 升级注意

本版本起，**脚本化的 `nexus init` / `nexus rotate-root`（没有终端，或带 `--json`）必须加 `--skip-recovery-check`**，否则以 102 拒绝且不做任何改动。
升级前请检查部署脚本、CI、容器入口里的这两条命令；旧版本不认识这个参数，同时支持新旧版本的脚本可先看 `nexus init --help` 里有没有它（见 `tools/compat_check.py`）。
脚本化建网后可以在人工确认副本后运行 `nexus recovery confirm` 把状态改为已确认。

## 测试方式

- `crates/nexus-cli/tests/recovery_readiness.rs`：`scenario!` 宏，`covers: "R144"` / `"R145"`，sim 与 real 双跑；
  交互式回填（FP-R144-03）通过 `World::cli_interactive` 调用与真实终端相同的交互流程在 sim 跑；scenario 的 real 版本标 pending（testkit 的子进程没有伪终端），真实终端由下面的 `tools/recovery_pty_check.py` 覆盖。
- `tools/recovery_pty_check.py`：用 Python `pty` 在**真实伪终端**里驱动真实二进制，跑正确回填、交互 rotate-root、抄错后 `show` 重显再回填、放弃四条路径（`PASS(real-pty)`，结果见下）。
- `crates/nexus-cli/src/doctor.rs` 单元测试：恢复就绪检查的 ok / warn 与建议文本。
- `crates/nexus-runtime` 单元测试：恢复码片段识别（整段、分组、大写、嵌入文本、长度不符、其他网络）。
- 现有调用 `init` / `rotate-root` 的测试与 `tools/*.py` 脚本加 `--skip-recovery-check`（它们都是非交互的自动化）。

## 实现边界

- 只改本机控制通道（`CtlRequest` 末尾追加 `RecoveryStatus`、`RecoveryAck`，`CtlResponse` 末尾追加 `RecoveryReadiness`），不改设备之间的协议，不改 `WIRE_MINOR`。
- 拒绝与交互发生在命令行；直接经控制通道调用 `Init` / `RootRotate` 的客户端（Android 应用、管理界面、测试夹具）行为不变，记录为 `unconfirmed`。
- 回填校验需要完整恢复码，不做“随机若干段”抽查（抽查只能证明抄对了一部分）。
- 不提供把恢复码存进 Vault 的绕过开关；门限分片与备用管理员（A3.2）另立需求。

## 执行记录

- 2026-12-02，Linux 容器，`python3 tools/recovery_pty_check.py /home/user/cargo-target/debug/nexus`：`PASS(real-pty)` 4/4——正确回填（退出码 0，confirmed）；交互 rotate-root 新恢复码回填确认；抄错后 `show` 重显再回填（恢复码显示两次，退出码 0，confirmed）；放弃（退出码 107，给出 recovery confirm / rotate-root 后路，网络已建立，unconfirmed）。同时验证回车后输出了清屏与清回滚区序列。
