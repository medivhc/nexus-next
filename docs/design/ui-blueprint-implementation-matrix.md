# Nexus Next 三端蓝图交付核对

以 [19 屏交互蓝图](ui-ux-requirements.md#4-19-屏三端设计蓝图与-stitch-项目索引) 和 `main@0b94c3c` 为基线。下表列已找到的入口与下一项验收，不代表整屏完成。“已接”只指已有代码入口；“待核”不等于未实现。已通过授权的 Stitch MCP 核对历史原稿索引：浅色 19 份 HTML 与深色 19 张截图可读，逐屏与产品比对仍未完成。原稿只作参考，以已确认的最新需求及[当前工作稿](https://stitch.withgoogle.com/projects/10588054358127838992)为准。仓库 [DESIGN.md](DESIGN.md) 可独立用于核查样式与状态。

| 屏幕 | 已接入口或可复用能力 | 缺口 / 下一项验收 |
| --- | --- | --- |
| D1 总览拓扑 | 桌面 `Overview.tsx` 有设备、代理和连通性概况 | [#118](https://github.com/medivhc/nexus-next/pull/118) 已合入：本机已观测对端路径、中继连接、本机承载的转接与本机恢复状态。不代表全网拓扑，仍需对照跨节点拓扑图与守护角色。 |
| D2 设备、服务与分享 | 桌面设备列表、路径详情、显式服务探测及服务打开 | [#119](https://github.com/medivhc/nexus-next/pull/119) 已合入本机服务登记/撤销及分享四态/撤销；各协议的分享创建交互、四维延迟及未知状态仍分开验。 |
| D3 路由与应用分流 | 桌面 `RouteEditor.tsx` 有硬约束、App×域名、默认出站及预览回滚 | 已选出口与真实出口分开；统一代理决策见 [#114](https://github.com/medivhc/nexus-next/pull/114)，再核对导入与 DoH 提示。 |
| D4 DNS 与 HTTP 调试 | CLI 有 DNS 列表、增删、解释及 HTTP 改写命令；桌面与 Android 可共用管理页面 | [#117](https://github.com/medivhc/nexus-next/pull/117) 已合入 DNS 列表、静态解释和桌面手动 A/AAAA 实测（无虚拟网卡则标明未查询）；新增或删除本机精确域名 DNS 规则须先预览再确认（放行、NXDOMAIN、NODATA 和字面 IPv4/IPv6 改写），拒绝覆盖、过期预览和 `.internal`；新增 HTTP 调试摘要与静态预览，不含模拟响应体等敏感设置；已接 .test 精确域名 HTTP 故障规则预览、确认及增删；其他 HTTP 编辑和设备级端口映射待补。Linux 实际 NXDOMAIN/NODATA 应答已验证，AAAA 改写待跑。 |
| D5 实时连接与体检 | 现有流记录、单条归因、连通性与事件；[#115](https://github.com/medivhc/nexus-next/pull/115) 补前台刷新、暂停与跳转 | Chromium 页面用例和合并门禁通过；原图布局没有逐项比对。体检的事件范围与全量管理日志不是同一件事。 |
| D6 跨节点策略 | `ManagedNode.tsx` 有远端能力、诊断、版本化策略预检与确认 | 独立核对离线排队、回执与回滚的整链路及八类视图。 |
| D7 安全与恢复 | `EnrollmentPanel.tsx` 有入网、邀请、发现迁移与审计 | Vault 授权/轮换、恢复和 JIT 是否完整覆盖桌面需逐项核对；不得在界面暴露根密钥。 |
| D8 网络基建 | `ConnectivityPanel.tsx` 有中继/发现候选、同伴转接、LAN 网关 | 守护设置、限额审计和无头令牌流程逐项验收。 |
| M1 移动首页 | 原生 VPN 状态、电源模式、电池/通知引导、旧入网路径 | [#111](https://github.com/medivhc/nexus-next/pull/111) 已合入并用模拟器验收切换；原生底部现有四项，设计是五项，设备、审批状态与入口层级仍待对齐。 |
| M2 设备与终端 | Android 管理 WebView 复用设备详情和终端入口 | 在 390px 布局与 AOSP 验证快捷键、切会话及恢复显示。 |
| M3 App 分流与 DNS | Android 原生应用绕过与出站，诊断页主动 DNS 探针（R155，`MainActivity.runDnsProbe` → `NexusCore.nativeDnsProbe`），管理页规则与 Clash 订阅 | 不重复实现 R155，补 AOSP 验证；D4 分支的 DNS 解释不是实际查询，DoH/DoT 和计费提示另核。 |
| M4 移动连接与日志 | Android 管理 WebView 复用流诊断与体检 | [#115](https://github.com/medivhc/nexus-next/pull/115) 窄屏浏览器交互已验；新增流交互仍需 AOSP 证据。 |
| M5 策略状态/VPN 重建 | Android 策略状态与本地确认，管理页已有确认入口 | 查Always-on/Lockdown 提示与旧连接保留、拒绝回执的端到端证据。 |
| M6 设备能力插件 | WebNode 有硬件同意界面，不能据此视作 Android 原生插件已接 | 单独核对 Android `cap.*` 授权、前台权限、三档同意、隐私提示与审计；不默认启用。 |
| M7 安全审批与设置 | 现有通知入口、维护设置、共享管理入网页 | [#109](https://github.com/medivhc/nexus-next/pull/109) 已合入手机委托审批；模拟器验证了实际入网和隐私通知，通知打开审批页而非锁屏直接批准。仍核对 Vault 只读与授权显示。 |
| W1 Passkey | `web/index.html` 与 `app.js` 有注册/登录、会话到期提示 | 续验关闭清理和无授权进不去，不以文案代替验证。 |
| W2 WebNode 工作台 | Web 入口有设备、审批、硬件同意和工作区 | 补齐实际接入路径标识与占用状态；和 D5 实际出口不是同一指标。 |
| W3 远控与 Drive | Web 工作区、文件预览与远程桌面代码入口 | 核对每个能力的权限、连接/断开反馈和实测路径，未知不显示为直连。 |
| W4 访客分享 | 访客有 Drive、HTTP、只读终端；[#116](https://github.com/medivhc/nexus-next/pull/116) 对齐传输保护范围和剩余次数 | 尚未证明访客 VNC 或原始 TCP/UDP 接管可用；在协议和权限验证前不加可点击假入口。 |

验收按独立任务保存对应环境和证据（窄屏 Chromium、桌面原生、AOSP 等），不把功能清单或原型截图算作交付。

### 仓库设计规范核查：三端共用视觉语言

- **桌面**：管理界面已有浅/深主题、设计色板和毛玻璃变量。D1/D2/D4/D5 的功能入主线不等于原图布局相同；先以 1280px 桌面窗口核各屏入口、未测标记、焦点与溢出，再用原稿核颜色、间距与层级。
- **Android**：当前原生首页与 M1 工作稿均保留四个底部页签，设备与服务在页头独立入口；历史蓝图的第五项不再作对齐目标。不为对齐原图而新增空入口。以 390px 窄屏及 Android 14 模拟器分别核 WebView 与原生页。
- **WebNode/访客**：旧门户使用独立灰色色板。本批先对齐 [DESIGN.md](DESIGN.md) 的浅/深画布、表面及键盘焦点；测试真实壳子在 390px 的颜色、按钮对比和无横向溢出。没有改变 Passkey、权限或分享协议，也没有把 W2 路径与 W4 加密范围未核项标成完成。

拿到可读的浅色和深色导出后，以原 Screen ID 为索引依次保存 19 屏的基线、实测画面和偏差。仅当每一屏都有原稿与实测画面对照，才标「逐屏视觉对照完成」。
