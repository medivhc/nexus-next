# Android 下拉快捷开关（R251）

来源：2026-12-16 用户要求「Android 增加一个应用开关，可以在下拉的快捷开关中添加，具体细节你来定，要求是方便易用」。基线 `main@3e9ef95`，分支 `claude/project-thread-dn8q1f`。未改线上协议，未改常驻程序。

设计稿：Stitch 项目 `10588054358127838992`，屏幕 `a60e017006e147199923d8fefe6df905`（2026-12-16，统一设计系统 `assets/13467485382575854519`）：图块四态、首页「添加到下拉快捷开关」、Android 13+ 系统确认框、Android 12 及以下手动添加三步。

## 设计决定

| 问题 | 决定 | 理由 |
| --- | --- | --- |
| 开关控制什么 | 连接 / 断开 VPN（与首页「启动 VPN / 停止 VPN」同一动作，同样写 `VPN_ENABLED`） | 手机上最常做的就是开关 VPN；别的操作（换网络、换中继）需要看页面，不适合一键 |
| 图块上显示什么 | 标题固定「Nexus」，第二行是状态：未连接 / 连接中… / 约 N 台在线 / 暂未看到其他设备在线 / 正在重连 / 未入网 · 长按打开 / 点按授权并连接 | 与常驻通知（R147、R176）同源，只说状态与台数、不含设备名，锁屏上显示也不泄露设备信息；R281 起通知读本地缓存，零在线不对陈旧/空缓存断言“全部离线” |
| 文字与动作谁决定 | 核心纯函数 `nexus-android::quick_tile::tile_view`（JNI `NexusCore.nativeQuickTile`） | 与 R147 一致：外壳只收集事实、画、执行；逻辑可在 Rust 单测里覆盖 |
| 没有 VPN 授权 | 点按打开不导出的透明页 `QuickTileActivity`：弹系统授权框，同意后启动 VPN 并自行关闭 | 第一次也能从下拉直接完成，不必先进应用；页面不导出，第三方应用无法借它启停 VPN |
| 锁屏 | 连接可以直接点；**断开**与**授权**要先解锁（`unlockAndRun`） | 不让拿到锁屏手机的人随手断开 VPN；授权页需要解锁后才能看 |
| 长按 | 打开 Nexus 首页（MainActivity 声明 `QS_TILE_PREFERENCES`） | 系统标准行为，需要换网络、看设备时一步进入 |
| 怎么加到下拉 | 首页 VPN 卡片下「添加到下拉快捷开关」：Android 13+ 调 `StatusBarManager.requestAddTileService` 由系统弹框一键添加；更早系统或系统拒绝时弹三步手动说明。已添加（`onTileAdded` 或系统返回已添加）后按钮隐藏，移除图块后再次出现 | 用户不知道有这个图块就等于没有；一键添加最省事 |
| 后台拉起前台服务被拒 | 退回 `QuickTileActivity` 在前台启动 | 个别系统限制后台启动前台服务，退路保证点按总有结果 |
| 图块模式 | 普通图块（下拉展开时 `onStartListening` 刷新），展开期间监听 VPN 状态与通知状态变化实时更新 | 不需要常驻；声明 `TOGGLEABLE_TILE` 让无障碍把它读成开关 |
| 编号 | R251 | 与出站代理、升级改进等开放 PR 的需求编号分开。 |

## 功能点

### R251 Android 下拉快捷开关

| 编号 | R251 | 与出站代理、升级改进等开放 PR 的需求编号分开。 |
| --- | --- | --- | --- | --- |
| FP-R251-01 | VPN 已授权、未连接 | 看图块 / 点按（锁屏或解锁均可） | 灰色「未连接」；点按直接启动 VPN，不需解锁 | `quick_tile` 单测 `disconnected_with_permission_starts_directly_even_when_locked` |
| FP-R251-02 | 从未授权 VPN | 点按 | 「点按授权并连接」；打开系统授权框，同意后启动；锁屏时先解锁 | 单测 `missing_permission_opens_consent_and_needs_unlock_on_lock_screen`；`PASS(redroid)`：点图块弹出系统「Connection request」，点 OK 后服务启动 |
| FP-R251-03 | VPN 连接中或已连接 | 点按 | 高亮；点按停止（连接中则取消）；锁屏时先解锁 | 单测 `running_tile_is_active_and_stops_but_needs_unlock_when_locked`；`PASS(redroid)`：设 PIN 锁屏后点图块弹「Enter your PIN」、VPN 未停，输入 PIN 后才停止 |
| FP-R251-04 | 已连接，通知状态为已连接 / 暂未看到在线 / 未入网 / 重连 | 看图块第二行 | 「约 3 台在线」「暂未看到其他设备在线」「未入网 · 长按打开」「正在重连」，不含设备名 | 单测 `connected_subtitle_follows_notification_state_without_device_names` |
| FP-R251-05 | 任意状态 | 无障碍朗读 | 「Nexus 个人网络，<状态>，<点按会做什么>」 | 单测 `description_says_state_and_action` |
| FP-R251-06 | 外壳给出不合法的事实 | 计算图块 | 退回最保守的「灰色、点按打开授权页」 | 单测 `json_roundtrip_and_bad_input_falls_back_to_consent` |
| FP-R251-07 | Android 13+，图块未添加 | 首页点「添加到下拉快捷开关」 | 系统弹框；添加后按钮隐藏；拒绝时保持；系统报错时显示手动三步 | `PASS(redroid)`：移除图块后按钮出现，点按弹「Nexus wants to add the following tile」，ADD TILE 后结果码 2、按钮隐藏；拒绝与手动三步 `NOT_RUN` |
| FP-R251-08 | 下拉展开、图块可见 | 在应用里启停 VPN | 图块随之变化 | `PASS(redroid)`：点按启动后同一次展开内由「未连接」变为「未入网 · 长按打开」 |
| FP-R251-09 | 长按图块 | — | 打开 Nexus 首页 | `PASS(redroid)`：长按后前台为 `link.bewith.nexus/.MainActivity` |

## 验证

- `cargo test -p nexus-android --lib quick_tile`：见 PR。
- 本地 `javac`（android-34、source 8）与 `aapt2 link` 通过；本机 d8 在任何类上内部错误（环境问题，非本改动），APK 打包以 CI 为准。
- 2026-12-16 在 box 的 redroid（Android 14，x86_64，CI 打的 APK `f223bda`）上手动走查，`PASS(redroid)`：`cmd statusbar add-tile` 后图块显示「Nexus, 点按授权并连接」；点按→系统 VPN 授权→服务启动；已授权后点按直接启动、点按停止；长按开首页；首页一键添加走系统弹框；设 PIN 锁屏时点按先要求解锁。redroid 默认没有 `/dev/tun` 时 `establish()` 报 Cannot create interface，需宿主 `modprobe tun` 并在容器里 `mknod /dev/tun c 10 200`。
- 未验：真机（含国产系统后台限制）、Android 12 及以下的手动三步、拒绝添加。redroid 不是真机。
