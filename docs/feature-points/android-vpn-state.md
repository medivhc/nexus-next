# Android VPN 真实连接状态与自动恢复（R147）

来源：[实测需求 D9](../requirements-from-field-testing.md#d9-android-后台保活与-vpn-状态准确性) 的第 2、3 项。
第 1 项（电池优化白名单引导）已由 R143 实现，第 4 项（真机 OEM/Doze）归入 [#43](https://github.com/medivhc/nexus-next/issues/43)，都不在本需求内。

## 现状（基线 `main@640fe25`）

- `NexusVpnService.foreground()` 只在启动时发一次前台通知，文字写死为“已连接”（启用本地代理引擎时为“已连接 · 本地代理引擎托管中”），
  之后不再更新：未入网、核心还没起来、网络断开、核心运行时异常退出时通知仍显示“已连接”。
- 核心运行时（`nexus-android` 里的 `nexus` 线程）异常退出后，Java 侧的 `sRunning` 仍为 `true`，没有任何恢复动作；
  VPN 网卡保持建立，流量被黑洞（fail-closed），但用户看不到原因，也不会自动恢复。
- `VPN_ENABLED` 只被读取（`START_STICKY` 无 intent 重启时），从来没有被写入，默认值 `true`；没有开机自启，应用升级（会结束原进程和 VPN）后 VPN 也不会回来。
- 系统 Always-on VPN 以 `android.net.VpnService` 动作拉起服务时走普通启动路径，可以工作，但与粘性重启没有区分。

## 模型

状态由两部分事实合成，映射逻辑全部在 Rust 纯函数（`crates/nexus-android/src/vpn_state.rs`）里：

1. **外壳事实**（Java 提供，JSON）：用户是否开启 VPN（`user_enabled`）、VPN 网卡是否已建立（`service_active`）、
   系统是否有可用的非 VPN 网络（`has_network`）、本地代理引擎是否启用、已经连续重启运行时的次数（`attempt`）、
   上一次显示的状态（`prev_state`）、本次刷新的原因（`trigger`）、电源模式（`power_mode`）。
2. **核心事实**（Rust 只读查询）：
   - 运行时：`running`（在跑）/ `stopping`（已要求停止）/ `exited`（未被要求停止就退出，带错误）/ `idle`（没有运行）；
   - 控制套接字上的 `List`（只读，3 秒超时；**不**调用会生成加入码的 `JoinStart`）：连不上 / 未入网 / 已入网（其他设备数、在线数、在线设备里直连与中继各几台）/ 核心报错。

合成后的状态（`state`）：

| state | 条件（按优先级） | 通知文字（示例） | level |
| --- | --- | --- | --- |
| `stopped` | 网卡没建立 | `VPN 已停止` | info |
| `reconnecting` | 网卡已建立，但运行时 `exited`/`idle`，或没有可用网络 | `连接已断开，正在重连（第 2 次，4 秒后）` / `没有可用网络，等待网络恢复` | warn |
| `connecting` | 运行时 `stopping`（重建中），或控制套接字还连不上，或核心报错 | `正在连接…` | info |
| `not_joined` | 核心在跑，本机还没加入网络 | `未入网 · 打开 Nexus 用加入码加入网络` | warn |
| `connected` | 已入网 | `已连接 · 约 2/3 台设备在线（直连 1 · 中继 1）`；没有其他设备时 `已连接 · 网络里暂无其他设备`；暂未看到其他设备在线时 `已入网 · 暂未看到其他设备在线`（正文 `暂未看到 3 台设备在线`） | ok（暂未看到在线时 info） |

启用本地代理引擎时，文字末尾附 ` · 本地代理引擎托管中`（R142/R143 原有提示保留）。

**断连提示（alert）**：上一次状态为 `connected`、这一次为 `reconnecting` 时 `alert = true`，外壳另发一条会提醒的通知
（标题“Nexus 连接已断开”）；回到 `connected` 时撤掉。其他转换不提醒，避免刷屏。提醒文字从用户角度写：

- 第一行说清楚发生了什么、Nexus 在做什么：
  - 有网络、运行时退出：`与个人网络的连接中断了，Nexus 正在自动重连（N 秒后 / 马上重试）。重连期间流量暂停，不会绕过 VPN。`
  - 没有网络：`手机现在没有可用网络，Nexus 会在网络恢复后自动重新连接。`
- 第二行（只在运行时报了错时有）：`详情：<错误的第一行，最多 60 字，超出以 … 结尾>`。不把多行错误或内部日志原样堆进通知。
  通知折叠时只显示第一行。

**自动重连动作（action）**：

| 条件 | action |
| --- | --- |
| 用户未开启，或网卡没建立 | `none` |
| 运行时 `running`/`stopping` | `none`（运行时内部自己处理路径迁移、直连/中继切换，见 R57/R86，不因切网拆掉现有会话） |
| 运行时 `exited`/`idle`，但没有可用网络 | `wait_network`（不消耗退避次数） |
| 运行时 `exited`/`idle`，刷新原因是 `network_available`（网络刚恢复/切换） | `restart`，延迟 500 ms（退避清零） |
| 运行时 `exited`/`idle`，其他原因 | `restart`，延迟 = 退避(`attempt`) |

退避：`1s, 2s, 4s, 8s, 16s, 32s, 60s, 60s, …`（以 1 秒为底翻倍，上限 60 秒），不设次数上限（VPN 是常驻能力）；
状态回到 `connected` 或 `not_joined`（核心健康）时外壳把 `attempt` 清零。
重启只重启核心运行时，**不**拆 VPN 网卡：重启窗口内流量保持被 VPN 接住而不转发（fail-closed），不会漏到系统网络。

**刷新周期**（`next_poll_ms`，R281）：`reconnecting`/`connecting` 从 5 秒起按轮次翻倍并封顶（平衡/实时 60/30 秒、省电 120 秒）；其余只读本地缓存，按电源模式：实时 10 秒、平衡 60 秒、省电 180 秒。
外壳另外在网络回调（`onLost`/`onCapabilitiesChanged`/`onLinkPropertiesChanged`）时立即刷新一次。
刷新用 `Handler.postDelayed`（不持有唤醒锁），设备进入 Doze 时自然暂停。

**自动启动（auto_start）**：

| 触发 | `VPN_ENABLED` 偏好 | 是否启动 |
| --- | --- | --- |
| `user`（应用里点启动 / `.Automation`） | 任意 | 启动，并写入 `VPN_ENABLED=true` |
| `always_on`（系统以 `android.net.VpnService` 拉起） | 任意 | 启动，并写入 `VPN_ENABLED=true`（系统设置里的 Always-on 是用户的明确选择） |
| `sticky`（`START_STICKY`，进程被杀后系统重建，intent 为空） | 未写过 / `true` | 启动（保持原有行为） |
| `sticky` | `false` | 不启动 |
| `boot`（`BOOT_COMPLETED`） | 只有 `true` | 启动；未写过（从没启动过）或 `false` 不启动 |
| `upgrade`（`MY_PACKAGE_REPLACED`，应用升级后） | 只有 `true` | 同开机 |

用户在应用里停用 VPN（`ACTION_STOP`）或 VPN 被系统撤销（另一个 VPN 接管，`onRevoke`）时写入 `VPN_ENABLED=false`。
开机与升级后还要求 `VpnService.prepare()` 返回空（已经授权过），否则不启动（广播里不能弹授权框）。两者都是受保护的系统广播，属于 Android 12+ 允许后台启动前台服务的例外。

## 功能点（Given / When / Then）

- **FP-R147-01 通知文字反映真实状态**
  - Given 外壳事实与核心事实的各种组合（网卡未建立、运行时退出、无网络、核心未起、未入网、已入网且有/无其他设备、直连/中继）。
  - When 计算状态。
  - Then 得到上表的 `state`/`text`/`level`；任何非 `connected` 的组合文字里都不含“已连接”；本地代理引擎提示保留。
  - 验证：`cargo test -p nexus-android --lib vpn_state`（单元，`PASS(sim)` 级别的纯逻辑）。

- **FP-R147-02 核心只读状态查询**
  - Given 数据目录里没有运行中的核心（控制套接字不存在）。
  - When 调用 `NexusCore.nativeVpnStatus(dataDir, facts)` 背后的 `vpn_status_json`。
  - Then 返回合法 JSON，`ok=true`，状态为 `connecting`（网卡已建立、运行时在跑但核心连不上）或 `reconnecting`（运行时没在跑），
    不创建加入码、不写数据目录；外壳事实 JSON 不合法时返回 `ok=false` 与原因，不崩溃。

- **FP-R147-03 异常断连提示**
  - Given 上一次状态 `connected`。
  - When 这一次为 `reconnecting`。
  - Then `alert=true`；`connected→connected`、`connecting→reconnecting`、`reconnecting→reconnecting`、`connected→stopped` 都为 `false`。
  - And 提醒第一行是上面的用户文案（含“正在自动重连（N 秒后/马上重试）”或“等待网络恢复”的意思）；错误原因只在第二行，取第一行并截断到 60 字。

- **FP-R147-04 退避重连计划**
  - Given 运行时异常退出、网卡仍在、用户开启 VPN。
  - When 依次以 `attempt = 0,1,2,…` 刷新。
  - Then `restart` 延迟依次为 1、2、4、8、16、32、60、60 秒；网络刚恢复时延迟 500 ms；没有网络时 `wait_network`；
    用户已停用、网卡未建立、运行时仍在跑时 `none`。

- **FP-R147-05 开机 / 应用升级 / Always-on / 粘性重启的自动恢复决策**
  - Given 上表的触发与偏好组合。
  - When 计算是否自动启动。
  - Then 与上表一致：开机和应用升级后只在用户上次开着 VPN 时启动；Always-on 总是启动；粘性重启只在用户明确停用后不启动。

- **FP-R147-06 Android 外壳接线（redroid / AOSP）**
  - Given 安装含本改动的 APK 并已入网的 Android 容器。
  - When ① 启动 VPN 后查看通知；② 人为让核心运行时以错误退出（核心线程不能单独被杀；例如 root 下让数据目录暂时不可写，
    使运行时报错退出，再恢复权限）；③ 切换容器网络（断开/恢复默认路由）；④ `am broadcast -a android.intent.action.BOOT_COMPLETED -p link.bewith.nexus`（需 root/adb）；
    ⑤ 在应用里停用 VPN 后再发开机广播；⑥ 开着 VPN 时 `adb install -r` 升级应用。
  - Then ① `dumpsys notification` 里 Nexus 前台通知文字依次从“正在连接…”变为“已连接 · …”或“未入网 · …”；
    ② 通知变为“连接已断开，正在重连”并另发提醒，退避后恢复；③ 断网时显示“没有可用网络”，恢复后 15 秒内回到已连接；
    ④ VPN 自动启动；⑤ 不启动；⑥ 升级后 VPN 自动启动。
  - 自动化：`tools/android_n1_n2_e2e.py` 覆盖 ①（logcat 里“通知：正在连接…”先于“通知：已连接 · 约 x/y 台设备在线”，
    且 `dumpsys notification` 的常驻通知文字是真实状态而不是“已连接”）、④（先 `force-stop` 再发开机广播）、⑤、⑥（未加 `--skip-install` 时）；
    ②③ 仍需手动。
  - 状态：`NOT_RUN`（本次只在 Linux 容器内做了 Rust 单测和 Java 类型检查，没有 Android SDK / redroid）。

- **FP-R147-07 真机 OEM / Doze**
  - 实体手机上 Always-on VPN、开机自启、蜂窝/Wi-Fi 切换、OEM 省电策略下的恢复。
  - 状态：`BLOCKED(real-device)`，归入 [#43](https://github.com/medivhc/nexus-next/issues/43)，不以容器结果替代。

## 验证环境

| 编号 | 环境 | 命令 | 结果 |
| --- | --- | --- | --- |
| FP-R147-01～05 | Linux 单元测试 | `cargo test -p nexus-android --lib`（2026-12-02，基线 `main@640fe25`） | `PASS(sim)`：18/18（其中 R147 新增 12 项：`vpn_state::tests::*` 11 项与 `tests::vpn_status_without_a_core`） |
| Java 外壳类型检查 | Linux javac + Robolectric `android-all-14` 作为 bootclasspath | `javac -source 8 -target 8 -classpath android-all-14.jar $(find android/src -name '*.java')` | 通过（仅类型检查；没有跑 d8/aapt2，没有打 APK） |
| FP-R147-06 | redroid / AOSP 模拟器 | `tools/build-android.sh x86_64 && cargo build -p nexus-cli && python3 tools/android_n1_n2_e2e.py --serial <设备>`（②③ 手动） | `NOT_RUN` |
| FP-R147-07 | 实体手机 | — | `BLOCKED(real-device)` |

## 边界与不做的事

- 网络切换时**不**主动重建 VPN 或重启健康的运行时：现有会话的路径迁移由运行时负责（R57/R86），这里只在运行时已经退出时恢复。
  不能声称任意 TCP 流可无损迁移。
- 状态判断分两步（2026-12-10 真机日志修正）：先用本机 `Status`（3 秒）判断是否入网；已入网再用 `List`（8 秒）数在线设备。
  R281 起通知状态读 `CachedList` 本地缓存（不探测名册，在线数写“约”，零在线/逐台离线写“暂未看到/暂未在线”，不对陈旧或空缓存断言全部离线）；
  缓存只在探测时写入，没有自动后台探测源；无活跃连接时正向缓存 5 分钟过期；明确拒绝优先于活跃连接。缓存查询失败或核心未就绪时显示「已连接 · 正在检查其他设备…」，
  不再判成「控制套接字连不上 / 正在连接」。只有本机 `Status` 也不通时才是 `connecting`，且不触发重启
  （避免与正在执行的受管 VPN 重建冲突）。测试：`vpn_state::tests::joined_phone_is_connected_even_when_the_device_list_times_out`。
- 前台服务类型保持 `specialUse`（`PROPERTY_SPECIAL_USE_FGS_SUBTYPE=vpn`）。Android 15 起 `BOOT_COMPLETED` 不能启动
  `dataSync`/`camera`/`mediaPlayback`/`phoneCall`/`mediaProjection`/`microphone` 类型的前台服务，`specialUse` 不在限制内；
  目标 SDK 仍为 34。是否改用 `systemExempted` 留给真机验收后决定。
- 通知文字只含设备数量与路径种类，不含设备名、地址或密钥。
- 不修改 R104 电源模式、R143 电池优化引导的行为。
