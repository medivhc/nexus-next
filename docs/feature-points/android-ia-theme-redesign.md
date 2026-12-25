# Android 信息架构重构、日夜主题与 UI 美化（阶段 0–4）

来源：`boxd-docs:/nexus-android-ia-theme-redesign-plan.md`；代码基线 `677a827`；范围 Android 原生界面（`android/src/...`）+ 内嵌管理 WebView（`apps/nexus-management`）。

## 阶段 0：回归基线与标识冻结

盘点自动化依赖（保留标识，不破坏兼容）：

| 类别 | 标识 |
| --- | --- |
| 底栏 | `tab_0..tab_4`（0=连接、1=设备、2=路由、3=安全、4=诊断） |
| 首页/VPN | `selected_network`、`vpn_toggle`、`m1_vpn_state`、`m1_latency`、`m1_speedtest`、`m1_throughput`、`m1_pending_enrollment`、`m1_pending_policy`、`switch_network`、`m1_join_existing` |
| 路由 | `route_apps`、`route_rules`、`route_proxy`、`dns_probe_title`、`dns_probe_input` |
| 安全/诊断 | `m7_agent_vault_open`、`local_sensor_pilot`、`phone_sensors_entry`、`health_check_btn`、`copy_diag_btn`、`r136_entry`、`r166_entry`、`r174_*` |
| 设置（新增） | `settings_button`、`theme_system`、`theme_light`、`theme_dark`、`settings_appearance_heading`、`settings_background_heading`、`settings_tools_heading`、`settings_version` |

`tools/android_*.py` 同步新底栏标签与「诊断/安全」位置对调：`android_proxy_e2e.py`、`android_enrollment_e2e.py`、`android_security_overview_e2e.py`、`android_sensor_pilot_e2e.py`。

## 阶段 1：主题基础设施

- 新增 `android/src/link/bewith/nexus/NexusTheme.java`：
  - `Mode { SYSTEM, LIGHT, DARK }`，持久化到 `nexus_theme` SharedPreferences，默认 SYSTEM；
  - `Palette` 对齐 `docs/design/DESIGN.md` §2.1/§2.2（canvas `#F4F6FA`/`#0B0F17`、primary `#0071E3`/`#3B9EFF`、text `#0F172A`/`#F1F5F9`、secondary `#475569`/`#94A3B8`，含 card/surfaceSubtle/border/success/warn/danger/navSelected/navInk）；
  - `apply(Activity)` 在 `super.onCreate` 之前设置主题、状态栏/导航栏颜色与明暗图标；
  - `webThemeJavascript(Context)` 提供原生模式、解析主题快照及 `nexus-native-theme` 事件，由每个 ManagementPane 页面就绪/激活时重放。
- `MainActivity` 移除局部 `applyNightPalette()`，颜色字段改由 `Palette` 赋值；新增 `onConfigurationChanged` / `onResume` 检测系统深浅色（仅 SYSTEM 模式跟随）、`switchTheme()`（recreate 保留 onSaveInstanceState）。
- 其余 9 个 Activity 全部接入 `NexusTheme.apply(this)`；`RelayPickerActivity`、`GuestShareActivity`、`PushWakeActivity` 的写死浅色常量改为从 Palette 取色。
- `apps/nexus-management/src/theme.ts` 监听 `nexus-native-theme` 事件，原生主题变化时同步 WebView。

## 阶段 2：信息架构重构

- 底栏改为 **连接 / 设备 / 路由 / 安全 / 诊断**；`SECURITY=3`、`DIAGNOSTICS=4` 常量语义名不变、相对位置对调。
- 右上角 ⚙ 设置页（`buildSettingsPage` / `showSettingsPage` / `applyTabSelection`）：外观（跟随系统/日间/夜间）、后台与权限（电池保活、通知权限、系统 VPN、应用权限）、通知与唤醒（推送唤醒）、工具（打开分享链接）、帮助与关于（使用说明、版本）；打开设置页时底栏 5 个标签统一刷新为未选中样式。
- 首页移出电池/通知/应用权限设置、Workspace 下载、拓扑详情、使用说明；安全页移出电池/系统 VPN/应用权限/推送唤醒/分享链接，只保留审批/Vault/传感器/恢复分片与 WebView 内容面板。
- `App.tsx` `mobileSections` 对应新底栏：跨节点管理归设备、规则/DNS/代理归路由、连通性归诊断、收件箱/审批/Vault/恢复归安全；移动端 WebView 不再绘制第二套底栏。
- 更新 `docs/design/android-primary-navigation.md`、`docs/design/ui-ux-requirements.md`、`docs/android.md`。

## 阶段 3：UI 美化

- 顶栏：品牌 + 当前页面标题 + 右侧 ⚙ 设置按钮；状态栏/导航栏随主题。
- 底部导航：约 64dp 浮动圆角底栏（`rounded(..., 20)` + 容器留白），5 个标签等宽、矢量字符图标 + 文本，选中态 accent-soft 胶囊，48dp 最小触控高度；320dp 宽度单行不换行。
- 卡片：16dp 圆角、16dp 内边距、1px hairline 边框。
- 按钮：统一 `RippleDrawable` 按压态、48dp 最小高度；输入框统一 `styleInput`（圆角、边框、内边距、14sp、主题色/hint 色，含搜索/导入/代理/DNS 探测/explain/对话框输入）。
- 深色对比度：primary 改用 `#3B9EFF`；安全页传感器入口按钮套用统一卡片按钮样式；设置页按钮行修正为横向容器（避免竖向权重导致宽 0 不可见）。

## 阶段 4：测试与验收（2026-12-25，InstaBox Android 14 容器）

### 构建与安装

- WebView：`npm ci && npm run build`（`apps/nexus-management/dist`）。
- 原生库：`cargo build --release --target x86_64-linux-android -p nexus-android --lib`（NDK r27c，2m15s）。
- 打包：`javac -source 8 -target 8`（JDK 21 + `android-34/android.jar`）→ `d8` → `aapt2 compile/link` → 合并 dex/so/WebView assets → `zipalign` → `apksigner`（调试密钥），产物 `nexus.apk` 15,049,995 B（versionCode 18 / 0.6.12，含合入最新 main `c713e79` 与 `#mobile-proxy` 修复）。
- 安装到 InstaBox `android-761q`（Android 14 redroid 容器，x86_64，720×1280 @320dpi）并通过 adb 驱动。

### 自动化用例（`tools/android_ia_theme_e2e.py`，9 组 / ALL PASS）

| 用例 | 覆盖 | 断言要点 |
| --- | --- | --- |
| C1 底栏 5 标签布局与比例 | 标签文案/顺序/布局 | `tab_0..tab_4`=连接/设备/路由/安全/诊断，同排不重叠；左右留白 38px/38px 对称；宽度 125–126px 一致；触控高 96px（48dp @2x） |
| C2 新 IA 五页内容与旧入口迁移 | 各页内容标识 + 代理订阅定位 | 连接含 `selected_network`/`vpn_toggle`/`m1_speedtest`；路由含 `route_apps`/`route_rules`/`route_proxy`/`apps_title`；安全含 `m7_agent_vault_open`/`local_sensor_pilot`/`phone_sensors_entry`；诊断含 `health_check_btn`/`copy_diag_btn`/`dns_probe_title`/`dns_probe_input`；首页不再有电池/使用说明，安全页不再有推送唤醒/分享链接；点 `route_proxy` 后展示「统一分流预检」（非应用分流） |
| C3 右上角设置页入口 | 设置页控件 | `theme_system/light/dark`、`battery_exemption_button`，滚动后 `r136_entry`/`r166_entry`/`help_button`；打开设置页 5 个底栏标签像素均为白底未选中 |
| C4 夜间主题与 WebView 同步 | 深色 token 与 WebView | 画布 `#0B0F17`、主按钮 `#3B9EFF`；路由页 WebView 内容区平均亮度 44（<95）；深色 5 页 + 设置页内容区均非黑屏过渡帧 |
| C5 主题偏好跨进程持久化 | 重启保持 | 深色杀进程重启仍深色；切日间画布 `#F4F6FA`、主按钮 `#0071E3`；杀进程重启仍日间 |
| C6 SYSTEM 跟随系统 | 系统深浅切换 | `cmd uimode night yes/no` 下自动切换深/浅 |
| C7 旋转重建保留当前 tab | 重建状态 | 横屏 1280×720 重建后标题仍「路由」，转回竖屏 720×1280 仍「路由」 |
| C8 320dp 窄屏不换行不溢出 | `wm density 360`（720px 物理宽不变，逻辑宽 320dp） | 5 标签同排、不重叠、右边界 72/130/188/245/303dp（≤320.5dp）；设置按钮/主题按钮不溢出 |
| C9 截图比例与覆盖 | 产物一致性 | 单轮 16 张截图均为 720×1280、9:16，且每张内容区平均亮度 > 5（排除黑屏未绘制过渡帧） |

### 截图回归（`target/android-ia-shots` / 本次同步 16 张）

| 分类 | 截图 |
| --- | --- |
| 浅色 | `01-连接-light`、`02-设备-light`、`03-路由-light`、`04-安全-light`、`05-诊断-light`、`06-settings-light`、`07-settings-tools-light` |
| 深色 | `11-连接-dark`、`12-设备-dark`、`13-路由-dark`、`14-安全-dark`、`15-诊断-dark`、`16-settings-dark` |
| 320dp（逻辑宽，`wm density 360`） | `21-连接-320dp-light`、`22-settings-320dp-light`、`23-连接-320dp-dark`（截图分辨率同为 720×1280） |

截图核对：浅/深色文本与卡片可读；浮动底栏 5 标签单行等宽；320dp 逻辑宽下无横向溢出且比例协调；WebView 随原生转深色；设置页按钮/主题分段/输入框样式统一。本轮验证中发现并修复 3 个真实缺陷：
1. 设置页「推送唤醒/打开分享链接」放进竖向卡片时 `makeActionBtn` 权重导致宽度 0 不可见（改横向按钮行）；
2. 打开设置页时底栏残留高亮胶囊（统一重刷 `applyTabSelection(-1)`）；
3. **点原生「路由 → 代理订阅」（`route_proxy`）打开的是应用分流而不是代理订阅**：因 `routePane` 加载的 `mobile-routes` 起始页被改为 `apps`。改为独立加载 `mobile-proxy`（`pages:["proxy"], start:"proxy"`），单页 WebView 不绘制二级导航；WebView 单测新增对应断言（`shell.test.mjs` 共 46 项 PASS），E2E C2 新增「点 `route_proxy` 后展示统一分流预检」断言，并且 GitHub CI 的 **Product V1 Android AOSP network fixtures**（AOSP 模拟器跑 `tools/android_proxy_e2e.py`）在该修复后通过（commit `855c06b7`）。
- 测试脚本本身针对 redroid 抖动做了加固：`uiautomator` 输出写到 `/data/local/tmp`（避开 `/sdcard` FUSE 偶发 `Invalid argument`），`dump` 内置对 `null root node` 的短重试，点击前确保前台焦点，320dp 用改密度而非 `wm size`（避免 InputReader 重配置导致 `input tap` 失焦）；最终单轮 **9/9 ALL PASS**（零重试日志）。

### 仓库门禁

- 本地 `python3 tools/check.py --self-test`：9 类自检通过；`--no-license`：检查通过、许可证 PASS（合入最新 main 后 main 上自带 R286 标注待实现，其余需求全追溯）。

### 未执行 / 诚实边界

- `PASS(android-container)`：InstaBox Android 14 redroid 容器（`android-761q`，x86_64），**非实体手机**。
- `tools/android_proxy_e2e.py`（需 AOSP userdebug 模拟器 Wi-Fi/蜂窝切换）、`android_join_e2e.py`、`android_management_e2e.py`（需宿主 Nexus 节点与中继）已同步新底栏标签/索引断言，但未在本轮容器内重跑；本轮以专用 IA/主题/截图套件覆盖。
- 系统弹窗类交互（VPN 授权、电池优化豁免、系统 VPN 设置、通知权限授予）未在容器内逐项点击；传感器/相机等硬件页面未在容器实测。
- 真机功耗/性能、厂商 ROM 差异未测；WebView 单测 `apps/nexus-management` 46/46 PASS（合入最新 main 后重跑）。

<!-- Follow-up candidate: verification pending exact integration CI. -->
首页拓扑快捷入口必须落到设备栏的「总览与拓扑」内容，冷加载和已加载页面都可达。原生主题由 Android 偏好解析，页面就绪及再次激活时同步；WebView 不将原生解析结果写成桌面管理页的强制偏好。新增浏览器与 Android 测试待本次整合 CI 验证。
