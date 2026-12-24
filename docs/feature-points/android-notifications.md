# Android 通知栏内容（R176）

来源：2026-12-09 用户反馈“通知栏显示的内容需要优化一下”。基线 `main@2a9c9d8`。
设计稿：Stitch 工作项目 `10588054358127838992`，屏幕 `b5cca5dea7594685b8e8db3f7ac38fa9`「Android 通知栏与锁屏通知（R176）」，统一设计系统 `assets/13467485382575854519`。

## 现状的问题

- 常驻状态通知的标题固定写「Nexus」，而系统已在通知头部显示应用名：真正的状态挤在正文里，
  `已连接 · 约 2/3 台设备在线（直连 1 · 中继 1） · 本地代理引擎托管中` 在折叠时被截断。
- 只给数字，看不出是哪几台在线、各走直连还是中继。
- 小图标全是系统默认图（上传箭头、警告三角、信息、相机），和 Nexus 无关，在状态栏里认不出。
- 锁屏上与解锁后显示同样的内容。
- 系统设置里的通知类别名叫「Nexus」，看不出是什么。

## 行为（R176）

常驻状态通知（R147 的状态，不改状态判断与重连逻辑）：

| 状态 | 标题 | 第二行（折叠） | 展开 |
| --- | --- | --- | --- |
| 已连接、有设备在线 | `已连接 · 约 2/3 台在线` | 在线设备名 + 路径，直连、中继、连接中依次，最多点名 3 台：`macbook 直连 · nas 中继 · 等 2 台` | 逐台 `名字 · 直连/中继/连接中/暂未在线`，最多 8 行，余下 `…另有 N 台` |
| 已连接、网络里没有其他设备 | `已连接` | `网络里暂无其他设备` | — |
| 已入网、暂未看到其他设备在线 | `已入网 · 暂未看到其他设备在线` | `暂未看到 3 台设备在线` | 逐台列表 |
| 连接中 | `正在连接…` | `连上你的个人网络后显示在线设备` | — |
| 未入网 | `未入网` | `打开 Nexus 用加入码加入网络` | — |
| 没有网络 | `等待网络` | `手机没有可用网络，恢复后自动重连` | — |
| 断开重连中 | `连接已断开 · 正在重连` | `第 2 次，2 秒后 · 期间流量暂停，不会绕过 VPN` | — |
| 已停止 | `VPN 已停止` | `打开 Nexus 重新连接` | — |

- 设备名最多 16 字，超出以 `…` 结尾。
- R281 起通知状态读本地缓存（在线数带“约”）；“暂未看到/暂未在线”是对陈旧或空缓存的对冲，不断言其他设备一定离线。
- 启用本地代理引擎（R142）时，通知头部应用名之后附 `本地代理引擎`，不再拼进正文。
- 锁屏版本（`VISIBILITY_PRIVATE` + public version）只显示标题；已连接时不显示设备名，其他状态显示同样的第二行（不含设备信息）。
- 不显示时间戳；类别为 service；通知类别在系统设置里叫「连接状态」。
- 断连提醒标题由「Nexus 连接已断开」改为「连接已断开」（头部已有应用名），文字不变。
- 推送唤醒提醒标题去掉「Nexus：」前缀。传感器采集通知标题在 agent 名为空时不再出现多余空格（`正在拍照（一张）`）。
- 所有 Nexus 通知（状态、断连、审批、审批失败、策略、入网提醒、推送唤醒、传感器）用同一套单色小图标：
  正常为三台设备连成网，需要注意（断开、重连、未入网、待审批）为缺边加感叹号，并带强调色（蓝 `#0071E3` / 琥珀 `#D97706`）。
- PR #153 的「诊断」按钮保留（合并后加在同一个构建器上）。

文字全部由核心纯函数 `crates/nexus-android/src/vpn_state.rs::view` 给出（`title`、`text`、`big_text`、`sub_text`、`public_title`、`public_text`），外壳只排版。

## 功能点与验收

- FP-R176-01 标题是状态，第二行点名在线设备与路径：`connected_notification_names_online_devices`、`connected_text_counts_devices_and_paths`、`notification_text_never_claims_connected_otherwise` `PASS(sim)`。
- FP-R176-02 锁屏版本不含设备名：`lock_screen_version_hides_device_names` `PASS(sim)`。
- FP-R176-03 外壳接线：本地 `javac`（android-34）与 `aapt2 compile/link`（矢量图标）通过；AOSP 回归 `tools/android_n1_n2_e2e.py` 改为核对日志 `通知：<标题>｜<正文>` 与 dumpsys 的 `android.title`，由 CI 的模拟器跑。
- 真机（HyperOS 等 OEM 通知样式、锁屏）`BLOCKED(real-device)`：请用户在手机上看一眼。

## R187：代理引擎当前节点

来源：2026-12-11 用户「Android 的通知栏显示 clash 连的节点」。基线 `main@946b8a2`。设计稿：Stitch 工作项目 `10588054358127838992`，屏幕 `9b20be89642f43358c9525c99d412595`「Android 通知栏与锁屏通知 Mockup (R187)」，统一设计系统 `assets/13467485382575854519`。

| 情形 | 通知头部（应用名之后） | 展开后最后一行 |
| --- | --- | --- |
| 引擎在跑、找到当前节点 | `代理 · 香港 01` | `代理节点：节点选择 → 自动选择 → 香港 01 · 86 ms` |
| 当前选的是直连 / 拒绝 | `代理 · 直连` / `代理 · 拒绝` | `代理节点：节点选择 → 直连` |
| 引擎启动中、查询失败、解析不出 | `本地代理引擎`（同 R176） | — |
| 没启用引擎、VPN 已停止 | 不显示 | — |
| 锁屏 | 不显示节点名（public version 不设 sub text） | — |

- 当前节点：主策略组 = 兜底规则 `MATCH` 指向的策略组（`GET /rules`，按引擎进程 pid + 启动时间缓存，请求失败不缓存）；它不是策略组时取 `GLOBAL.all` 顺序里第一个策略组（clash-rs 的顺序是 DIRECT、REJECT、节点、再按订阅顺序列策略组）；两者都没有时不猜。顺着 `now` 走，最多 8 级：下一跳不在 `/proxies` 里（proxy-provider 的节点）当作节点；没有 `now` 的组（clash-rs 的 LoadBalance、Relay）停在该组；成环不猜。延迟取该节点 `history` 最后一次大于 0 的值，没有就不写。
- 实现：`crates/nexus-cli/src/proxy_engine.rs::current_route_from_proxies`（纯函数）/ `current_route`；`crates/nexus-android/src/vpn_state.rs::view_with_proxy`；`vpn_status_json` 在启用引擎且网卡已建立时查询，最多等 0.8 秒。外壳 Java 不变。
- 与设计稿的差异：稿里「本地代理引擎」与「直连」画在同一张卡里作变体说明；实现中二者是不同情形。

验收：

- FP-R187-01 解析当前节点：`proxy_engine::tests::current_route_follows_the_main_group_to_a_node` `PASS`（订阅里第一个组、MATCH 指向的组、直连、未测延迟、provider 节点、负载均衡组、无 GLOBAL、只有节点、成环）。
- FP-R187-02 通知文案与锁屏：`vpn_state::tests::notification_names_the_proxy_node` `PASS(sim)`。
- FP-R187-03 产品路径：真实 `clash-rs` 控制接口 + `vpn_status_json`（见 PR 说明）；真机 `NOT_RUN`。
