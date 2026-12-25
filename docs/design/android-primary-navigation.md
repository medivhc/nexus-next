# Android 五栏导航与主题工作稿（阶段 2 重构后）

- 需求：按用户任务而非实现块组织 Android 原生界面；低频系统配置收敛到右上角设置，首页不再是设置页。
- 设计：`docs/design/DESIGN.md`（统一 light/dark token、64dp 浮动圆角底栏）；实现基线：`677a827`，重构见 `docs/feature-points/android-ia-theme-redesign.md`。
- 主题：`android/src/link/bewith/nexus/NexusTheme.java` 统一 `ThemeMode`（SYSTEM / LIGHT / DARK，默认 SYSTEM，持久化到 `nexus_theme` SharedPreferences）与 `NexusPalette`（对齐 DESIGN.md）；所有 Activity 在 `onCreate` 之前经 `NexusTheme.apply(this)` 解析主题，仅在 SYSTEM 模式跟随系统深浅色；原生主题变化时经 `nexus-native-theme` 事件同步内嵌 WebView。

| 原生底栏 | 功能归属 | 明确不放入 |
| --- | --- | --- |
| 连接 | VPN 状态与启停、当前网络、网络管理（切换/加入/离开）、测速、快捷开关、电源与多路径、待处理提醒入口 | 电池/通知/应用权限设置、Workspace 下载、拓扑详情、使用说明 |
| 设备 | 设备与服务、拓扑、终端、跨节点管理、Workspace 文件交付 | 安全审批、规则、诊断 |
| 路由 | 应用分流、本机规则与 DNS、代理订阅、SOCKS5 上游、规则静态审计、路由去向解释 | DNS/规则藏在「代理订阅」内部 |
| 安全 | 收件箱（审批/提问/策略变更/本机确认）、入网审批、签名审批、Vault、恢复分片、手机传感器与授权 | 电池优化、系统 VPN 设置、应用权限、推送唤醒、分享链接 |
| 诊断 | 一键体检、诊断报告、实际连接（flows）、网络连通性、DNS 探测、核心日志、连接诊断日志 | 规则 CRUD、应用分流 |

**右上角 ⚙ 设置**：外观（跟随系统 / 日间 / 夜间）、后台与权限（电池保活、通知权限、系统 VPN 设置 / 始终开启、应用权限）、通知与唤醒（推送唤醒）、工具（打开分享链接）、帮助与关于（使用说明、版本信息）。

只有一条主底栏；内嵌管理 WebView 只渲染内容面板，不再绘制第二套底栏/分区导航（`App.tsx` `mobileSections` 对应新底栏归属）。主栏目切换不触碰 VPN 启停或管理权限，不提交任何审批。保留通知的现有深链接路径及网络身份隔离。

自动化标识：`tab_0..tab_4` contentDescription 保持稳定（索引 0=连接、1=设备、2=路由、3=安全、4=诊断），`selected_network`、`vpn_toggle`、`m1_*`、`route_*`、`r174_open` 等沿用；`tools/android_*.py` 已同步新标签与诊断/安全位置对调。

验收：320px 管理页面核对每个嵌入栏目和次级落点；Android AOSP 逐一点击五栏，检查返回连接与 VPN 会话保持，独立检查选中样式、文字换行及深浅色显示；主题行为默认跟随系统，强制浅/深色后杀进程重启仍保持，旋转/重建后当前底栏不丢。

<!-- Follow-up candidate: verification pending exact integration CI. -->
首页拓扑快捷入口必须落到设备栏的「总览与拓扑」内容，冷加载和已加载页面都可达。原生主题由 Android 偏好解析，页面就绪及再次激活时同步；WebView 不将原生解析结果写成桌面管理页的强制偏好。新增浏览器与 Android 测试待本次整合 CI 验证。
