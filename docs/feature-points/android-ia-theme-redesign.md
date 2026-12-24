# Android 信息架构重构、日夜主题与 UI 美化（阶段 0–4）

来源：`boxd-docs:/nexus-android-ia-theme-redesign-plan.md`；代码基线 `677a827`；范围 Android 原生界面 + 内嵌管理 WebView。

## 阶段 0：回归基线与标识冻结

盘点自动化依赖（保留标识，不破坏兼容）：

| 类别 | 标识 |
| --- | --- |
| 底栏 | `tab_0..tab_4`（0=连接、1=设备、2=路由、3=安全、4=诊断） |
| 首页/VPN | `selected_network`、`vpn_toggle`、`m1_vpn_state`、`m1_latency`、`m1_speedtest`、`m1_throughput`、`m1_pending_enrollment`、`m1_pending_policy`、`switch_network`、`m1_join_existing` |
| 路由 | `route_apps`、`route_rules`、`route_proxy`、`dns_probe_title` |
| 安全/诊断 | `m7_agent_vault_open`、`r136_entry`、`r166_entry`、`r174_*` |
| 设置（新增） | `settings_button`、`theme_system`、`theme_light`、`theme_dark` |

`tools/android_*.py` 同步新底栏标签与「诊断/安全」位置对调：`android_proxy_e2e.py`、`android_enrollment_e2e.py`、`android_security_overview_e2e.py`、`android_sensor_pilot_e2e.py`。

## 阶段 1：主题基础设施

- 新增 `android/src/link/bewith/nexus/NexusTheme.java`：
  - `Mode { SYSTEM, LIGHT, DARK }`，持久化到 `nexus_theme` SharedPreferences，默认 SYSTEM；
  - `Palette` 对齐 `docs/design/DESIGN.md` §2.1/§2.2（canvas `#F4F6FA`/`#0B0F17`、primary `#0071E3`/`#3B9EFF`、text `#0F172A`/`#F1F5F9`、secondary `#475569`/`#94A3B8`，含 card/surfaceSubtle/border/success/warn/danger/navSelected/navInk）；
  - `apply(Activity)` 在 `super.onCreate` 之前设置主题、状态栏/导航栏颜色与明暗图标；
  - `syncWebView(Activity, event)` 派发 `nexus-native-theme` 事件。
- `MainActivity` 移除局部 `applyNightPalette()`，颜色字段改由 `Palette` 赋值；新增 `onConfigurationChanged` / `onResume` 检测系统深浅色（仅 SYSTEM 模式跟随）、`switchTheme()`（recreate 保留 onSaveInstanceState）、`evaluateManagementJavascript()`。
- 其余 9 个 Activity 全部接入 `NexusTheme.apply(this)`；`RelayPickerActivity`、`GuestShareActivity`、`PushWakeActivity` 的写死浅色常量改为从 Palette 取色。
- `apps/nexus-management/src/theme.ts` 监听 `nexus-native-theme` 事件，原生主题变化时同步 WebView。

## 阶段 2：信息架构重构

- 底栏改为 **连接 / 设备 / 路由 / 安全 / 诊断**；`SECURITY=3`、`DIAGNOSTICS=4` 常量语义名不变、相对位置对调。
- 右上角 ⚙ 设置页（`buildSettingsPage` / `showSettingsPage`）：外观（跟随系统/日间/夜间）、后台与权限（电池保活、通知权限、系统 VPN、应用权限）、通知与唤醒（推送唤醒）、工具（打开分享链接）、帮助与关于（使用说明、版本）。
- 首页移出电池/通知/应用权限设置、Workspace 下载、拓扑详情、使用说明；安全页移出电池/系统 VPN/应用权限/推送唤醒/分享链接，只保留审批/Vault/传感器/恢复分片与 WebView 内容面板。
- `App.tsx` `mobileSections` 对应新底栏：跨节点管理归设备、规则/DNS/代理归路由、连通性归诊断、收件箱/审批/Vault/恢复归安全；移动端 WebView 不再绘制第二套底栏。
- 更新 `docs/design/android-primary-navigation.md`。

## 阶段 3：UI 美化

- 顶栏：品牌 + 当前页面标题 + 右侧设置按钮；状态栏/导航栏随主题。
- 底部导航：约 64dp 浮动圆角底栏（`rounded(..., 20)` + 容器留白），矢量字符图标 + 文本，选中态用 accent-soft 胶囊，48dp 最小触控高度。
- 卡片：16dp 圆角、16dp 内边距、1px hairline 边框。
- 按钮：统一 `RippleDrawable` 按压态、48dp 最小高度、主/次/危险层级由 Palette 固定。
- 深色对比度：primary 改用 `#3B9EFF`，移除写死浅底深字。

## 阶段 4：测试与验收

已执行（boxd / sandbox-vm-boxd 环境）：
- `javac -source 8 -target 8 -bootclasspath android.jar $(find android/src -name '*.java')`：**PASS**（全部 Java 源文件编译通过，含新增 `NexusTheme.java`）。
- Android Java 单元测试（`android/tests`）编译通过。
- E2E 脚本语法检查（`python3 -m py_compile tools/android_*.py`）：PASS。

诚实边界（当前环境无 Android SDK/NDK/Gradle/模拟器）：
- **未构建 APK**（`tools/build-android.sh` 需 `ANDROID_HOME`、`JDK 17`、NDK、rustup Android 目标）；
- **未跑真机/AOSP 模拟器 E2E**（`tools/android_proxy_e2e.py` 等需 adb + redroid/AOSP 环境）；
- **未做浅色/深色截图回归与 320dp 溢出检查**；
- **未跑 WebView 单测**（`apps/nexus-management` 的 `ui.test.mjs` 等需 `npm ci` 与浏览器环境）；
- 上述真机/构建/截图验收留给具备 Android SDK 与模拟器的环境执行。
