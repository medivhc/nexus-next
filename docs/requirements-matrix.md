# Nexus Next 需求追踪矩阵

> **需求定义和实现状态唯一来源：[FEATURES.md](../FEATURES.md)**。本页快照同步截至 2026-12-02，基于 [main@`77c288c`](https://github.com/medivhc/nexus-next/commit/77c288c) 及特性分支 `feat/local-proxy-engine-clash-rs`。Issue 与 PR 后续有变动时应同步更新本表。**“已实现/已合入”不等于所有平台的真实设备验收通过。**

当前登记 **211 条需求**，其中 **211 条已实现**（R136–R141 已实现，R136 推送通道为 UnifiedPush、官方推送中继未部署。见 [功能点与验收](feature-points/agent-phone.md)；R113 未使用）。R163（管理端七大分区导航与总览）见 [规格与验收](feature-points/management-ui-shell.md)。R164（临时分享 SSH 服务的浏览器内终端）见 [需求与验收](feature-points/share-ssh-terminal.md)。R165（管理界面的恢复码门限分片卡片）见 [需求与验收](feature-points/recovery-shares-ui.md)。R166（Android 应用以访客身份打开临时分享链接）见 [需求与验收](feature-points/share-android-app.md)。R169–R173、R178–R179（网页节点：通行密钥签名审批、Web Push 与 PWA、手机终端辅助键、会话选择、网页收件箱、上传到工作区、门户美化与载入进度）见 [需求与验收](feature-points/web-node-iteration.md)。R174（连接诊断日志与手机日志导出）见 [需求与验收](feature-points/connection-diagnostics.md)。R180（Android 入网可选中继并现场测延迟）、R181（手机离开当前网络并换名字重新加入）、R182（自动优先网络自有中继作 home）见 [需求与验收](feature-points/relay-picker.md)。R183–R186（转接 UDP 数据面、自动转接、抗随机丢包、与 EasyTier 对照测量）见 [需求与验收](feature-points/relay-beyond-easytier.md)。R196（Android 首页实测延迟与一键测吞吐，协议 19.30）见 [需求与验收](feature-points/home-speedtest.md)。R192（管理界面发布本机端口入口在设备页直接可达）见 [需求与验收](feature-points/local-service-publish-entry.md)。R251（Android 下拉快捷开关）见 [需求与验收](feature-points/android-quick-tile.md)。R209（Android 打开 HTTP 服务映射到本机回环端口）见 [需求与验收](feature-points/android-localhost-forward.md)。R252（路径层自动最低延迟选路）见 [需求与验收](feature-points/auto-route-transit.md)。R253（peer 横跳自激振荡修复）见 [需求与验收](feature-points/flap-zombie-conn.md)。R259（删除工作区、区分「存储设备上已经没有这个工作区」）见 [需求与验收](feature-points/drive-delete.md)。R414（全网工作区发现：`drive ls` 无参数列出全网工作区与副本位置）见 [需求与验收](feature-points/drive-ls-net.md)。R260（深度路由解释：nexus 决策与本地代理引擎命中的统一视图）见 [需求与验收](feature-points/deep-route-explain.md)。R167–R168（Android 应用分流：读取应用列表受限修复、一个应用一种走法）与 R175、R177（桌面应用分流、本机 SOCKS5 上游先测试再选用）见 [需求与验收](feature-points/android-app-routing-list.md)。R142–R143（本地代理引擎 `clash-rs` 托管与 Android 后台保活引导）验收记录见 [本地代理引擎规格与验收](feature-points/local-proxy-engine.md)。R126–R135（连通性韧性）见 [PR #72 设计](design-relay-mesh.md)、[PR #75 实现](https://github.com/medivhc/nexus-next/pull/75)（[#76](https://github.com/medivhc/nexus-next/pull/76) 修网页体积）与 [功能点与验收](feature-points/relay-mesh.md)。R124–R125 的实现与验证见 [PR #71](https://github.com/medivhc/nexus-next/pull/71)。Product V1 的 R119–R121 已在 [PR #65](https://github.com/medivhc/nexus-next/pull/65) 合入，设备审批入网与发现服务 R122–R123 设计见 [PR #66](https://github.com/medivhc/nexus-next/pull/66)、实现与端到端验收已在 [PR #67](https://github.com/medivhc/nexus-next/pull/67) 合入 `main@c150f07`（官方生产托管发现服务尚未部署）。各环境的状态见 [Product V1 验收记录](feature-points/Product-v1-acceptance.md) 与 [设备审批入网规格与验收](feature-points/device-enrollment-discovery.md)。R95–R99（M12.1 命令行与 MCP、M12.2 网页、M12.3 Android）已实现，见 [#51](https://github.com/medivhc/nexus-next/issues/51)；R116–R118（M12.4 审批补齐与 Vault 注入进程）见 [#57](https://github.com/medivhc/nexus-next/pull/57)；R114、R115（M13.1 网页服务的 WebSocket 和流式回应）见 [#58](https://github.com/medivhc/nexus-next/pull/58)；跨平台/真机验收仍见 [#43](https://github.com/medivhc/nexus-next/issues/43)。当前登记 **211 条需求**，其中 **211 条已实现**（R136–R141 已实现，R136 推送通道为 UnifiedPush、官方推送中继未部署。

[PR #46](https://github.com/medivhc/nexus-next/pull/46) 报告在 Android 14 AOSP 模拟器完成双应用分流与切网 E2E，已于 2026-11-29 合入 `main`（`tools/android_proxy_e2e.py`）；这是模拟器结果，真机仍待验。代码完成、PR 合并、测试执行、实机通过是四件不同的事；不能互相替代。

## 完整 R 编号映射

| 需求 | 功能 | 实现状态 | 相关 Issue | 相关 PR | 验收边界与备注 |
| --- | --- | --- | --- | --- | --- |
| R00 | 节点自述 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R01 | 第一台设备初始化 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R02 | 新设备加入 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R62 | 短加入码 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R63 | 紧凑的长加入码 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R64 | 恢复管理设备 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R75 | 根密钥轮换 | 已实现 | — | [#13](https://github.com/medivhc/nexus-next/pull/13) | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R65 | 新旧版本互通 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R66 | 终端会话在常驻程序重启后保留 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R90 | 终端会话在设备重启后恢复 | 已实现 | — | [#32](https://github.com/medivhc/nexus-next/pull/32) | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R67 | 升级与回滚 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R68 | 从一台设备升级其他设备 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R69 | 在浏览器里打开网页服务 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R70 | 网页里浏览工作区 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R71 | 网页里打开已发布的网页服务 | 已实现 | — | [#28](https://github.com/medivhc/nexus-next/pull/28) | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R114 | 网页服务里的 WebSocket | 已实现 | — | [#58](https://github.com/medivhc/nexus-next/pull/58) | 仿真和真实后端验收场景、真实 Chromium（tools/web-e2e）；JupyterLab 实测见 PR；code-server、Home Assistant、Grafana NOT_RUN |
| R115 | 网页服务的流式回应 | 已实现 | — | [#58](https://github.com/medivhc/nexus-next/pull/58) | 同上；临时分享打开的服务仍是读完再显示 |
| R72 | 网页节点发布硬件能力 | 已实现 | — | [#8](https://github.com/medivhc/nexus-next/pull/8)、[#28](https://github.com/medivhc/nexus-next/pull/28) | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R73 | 临时分享 | 已实现 | — | [#10](https://github.com/medivhc/nexus-next/pull/10)、[#26](https://github.com/medivhc/nexus-next/pull/26) | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R93 | 临时分享列表显示到期与失效状态 | 已实现 | — | [#34](https://github.com/medivhc/nexus-next/pull/34) | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R74 | Vault 凭据管理 | 已实现 | [#27](https://github.com/medivhc/nexus-next/issues/27) | [#12](https://github.com/medivhc/nexus-next/pull/12)、[#28](https://github.com/medivhc/nexus-next/pull/28) | 根轮换时重新加密全部条目（M10.1），[#27](https://github.com/medivhc/nexus-next/issues/27) 已关闭 |
| R77 | 远程桌面（用现成方案） | 已实现 | — | [#29](https://github.com/medivhc/nexus-next/pull/29) | 本地 VNC/RDP 方式；真实 macOS/Windows 使用待验 |
| R78 | 网页里看远程桌面 | 已实现 | [#50](https://github.com/medivhc/nexus-next/issues/50) | [#53](https://github.com/medivhc/nexus-next/pull/53) | M11.6：页面里的网页节点直接说 RFB（不经 WebSocket）；PASS(sim)、PASS(real)、浏览器 E2E 见 CI web 任务；真实 VNC 服务端兼容性：x11vnc 0.9.16、TigerVNC 1.13.1 PASS(real)（不认证、VNC 密码；tools/vnc_compat.sh），macOS 屏幕共享、wayvnc NOT_RUN |
| R79 | Android 应用内加入网络 | 已实现 | [#43](https://github.com/medivhc/nexus-next/issues/43) | [#30](https://github.com/medivhc/nexus-next/pull/30) | 加入码竞态修复 main@a74c7ce，提交报告 AOSP 模拟器 29 项断言通过；真机待验 |
| R80 | 扫码批准 | 已实现 | [#43](https://github.com/medivhc/nexus-next/issues/43) | [#30](https://github.com/medivhc/nexus-next/pull/30) | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R03 | 列出设备 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R18 | 吊销设备 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R22 | 解释连接 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R94 | 一键体检 | 已实现 | — | [#39](https://github.com/medivhc/nexus-next/pull/39) | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R04 | 免密进入终端 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R05 | 会话常驻 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R06 | 屏幕恢复 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R07 | 多客户端 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R08 | 慢客户端隔离 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R09 | 结构化执行 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R10 | 执行的边界如实标记 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R23 | 网络中断后恢复 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R24 | 对本机程序表现为 SSH | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R11 | agent 身份 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R12 | 按授权访问 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R13 | 授权到期 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R14 | 撤销 agent | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R15 | 未授权即不可见 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R16 | 权限只来自授权 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R17 | 审计 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R19 | 结构化输出 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R20 | 非交互认证 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R21 | 只凭帮助信息可用 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R76 | 完整能力 MCP 服务 | 已实现 | — | [#14](https://github.com/medivhc/nexus-next/pull/14) | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R95 | `ask` 授权与审批单 | 已实现 | [#51](https://github.com/medivhc/nexus-next/issues/51) | [#35](https://github.com/medivhc/nexus-next/pull/35)（规格）、M12.1 PR | `approval.rs` 单元测试；`tests/approval.rs` PASS(sim)、PASS(real，本机多进程)；非真机 |
| R96 | 在任一审批设备上裁决 | 已实现（命令行、网页、Android） | [#51](https://github.com/medivhc/nexus-next/issues/51) | [#35](https://github.com/medivhc/nexus-next/pull/35)（规格）、M12.1 PR | 命令行与网页节点核心（`tests/web_approval.rs`）PASS(sim)、PASS(real)；网页页面无浏览器自动化 NOT_RUN；Android 通知 `tools/android_approval_e2e.py` PASS(redroid)，真机 NOT_RUN |
| R97 | 限时放行与撤销联动 | 已实现 | [#51](https://github.com/medivhc/nexus-next/issues/51) | [#35](https://github.com/medivhc/nexus-next/pull/35)（规格）、M12.1 PR | PASS(sim)、PASS(real)；限时放行只在内存里，重启即失效 |
| R98 | MCP 传递理由与区分拒绝原因 | 已实现 | [#51](https://github.com/medivhc/nexus-next/issues/51) | [#35](https://github.com/medivhc/nexus-next/pull/35)（规格）、M12.1 PR | 理由目前只有 `exec`/`nexus_exec` 能传；PASS(sim)、PASS(real) |
| R99 | 审批的安全边界 | 已实现 | [#51](https://github.com/medivhc/nexus-next/issues/51) | [#35](https://github.com/medivhc/nexus-next/pull/35)（规格）、M12.1 PR | agent 调用审批接口 105 并审计；超时从不放行；PASS(sim)、PASS(real) |
| R116 | 所有可能触发审批的操作都能带理由 | 已实现 | — | [#57](https://github.com/medivhc/nexus-next/pull/57) | `tests/approval_reason.rs` PASS(sim)、PASS(real，本机多进程)；19.7 旧设备回退只有代码路径，未跨版本实测 |
| R117 | 记住裁决一段时间 | 已实现 | — | [#57](https://github.com/medivhc/nexus-next/pull/57) | `approval.rs` 单元测试；`tests/approval_reason.rs` PASS(sim)、PASS(real)；网页/Android 卡片没有「记住拒绝」 |
| R118 | 把 Vault 秘密注入进程 | 已实现 | — | [#57](https://github.com/medivhc/nexus-next/pull/57) | `tests/approval_reason.rs`：错误与拒绝路径 PASS(sim)、PASS(real)；启动程序的路径只在 real 后端跑 |
| R28 | 浏览器临时加入 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R29 | 登记通行密钥 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R30 | 网页终端 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R31 | 网页登录有期限 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R32 | 关闭即离开 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R33 | 网页登录只看到被授权的东西 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R34 | 网页自动重连 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R35 | 锚点 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R36 | 网页上手成本有记录 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R37 | 发布本机服务 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R38 | 按路径连接服务 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R39 | 服务及其用法可以查询 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R40 | 本机统一入口 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R41 | 路由规则 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R42 | 出口 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R111 | 经上游 SOCKS5 转发 UDP | 已实现 | [#43](https://github.com/medivhc/nexus-next/issues/43) | [#45](https://github.com/medivhc/nexus-next/pull/45)、[#46](https://github.com/medivhc/nexus-next/pull/46) | SOCKS5 UDP 代码已合入；AOSP 端到端回归（PR #46）已合入；真机待验 |
| R43 | 完整节点 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R44 | 流量调度 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R45 | nexus run | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R46 | 手机上组网与出口共存 | 已实现 | [#43](https://github.com/medivhc/nexus-next/issues/43) | [#38](https://github.com/medivhc/nexus-next/pull/38) | redroid 已测；真机/异网待验 |
| R89 | 完整节点的半关闭 | 已实现 | — | [#32](https://github.com/medivhc/nexus-next/pull/32) | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R91 | 经完整节点转发 UDP | 已实现 | — | [#32](https://github.com/medivhc/nexus-next/pull/32) | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R100 | 精确域名规则与规则审计 | 已实现 | — | [#38](https://github.com/medivhc/nexus-next/pull/38) | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R101 | 导入 Clash / Mihomo 规则与回滚 | 已实现 | — | [#38](https://github.com/medivhc/nexus-next/pull/38) | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R102 | 经出口转发公网 UDP | 已实现 | — | [#38](https://github.com/medivhc/nexus-next/pull/38) | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R103 | Android 按应用绕过 | 已实现 | [#43](https://github.com/medivhc/nexus-next/issues/43) | [#38](https://github.com/medivhc/nexus-next/pull/38)、[#46](https://github.com/medivhc/nexus-next/pull/46) | redroid 已有脚本；双独立 UID AOSP 回归（PR #46）已合入；真机待验 |
| R105 | DNS 改写与过滤 | 已实现 | — | [#42](https://github.com/medivhc/nexus-next/pull/42) | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R106 | 脱敏的连接记录 | 已实现 | — | [#42](https://github.com/medivhc/nexus-next/pull/42) | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R107 | 出口的地域与固定约束 | 已实现（N3.1） | [#47](https://github.com/medivhc/nexus-next/issues/47) | [#42](https://github.com/medivhc/nexus-next/pull/42)（纯逻辑）、N3.1 PR | `tests/exit_policy.rs` PASS(sim)、PASS(real，本机多进程)；UDP 阻断单测 PASS；真实 VPS 出口 PASS(real VPS，2026-11-30，腾讯云上海)：经出口的 SOCKS5、HTTP 代理和完整节点 UDP 都显示 VPS 公网地址，停掉 VPS 上的 nexus 后全部阻断、不退回直连（客户端自己的上游仍可用），重启后约 12 秒自动回到该出口；两端经 VPS 上只监听本机的中继（`--anchor-dev`）和 SSH 隧道互连，公网 UDP 打洞 NOT_RUN；地域为手工声明，无公网地域实测；Android TUN 真机 NOT_RUN |
| R108 | 按实测自适应选路 | 已实现 | [#47](https://github.com/medivhc/nexus-next/issues/47) | [#42](https://github.com/medivhc/nexus-next/pull/42)、[#53](https://github.com/medivhc/nexus-next/pull/53) | N5.1 接入统一入口与完整节点的 TCP：只测建立连接耗时；PASS(sim)，real 场景只跑配置校验；tc netem 弱网实测 PASS(real)（网络命名空间，直连加 300 毫秒后切到 via:vps、恢复后切回，tools/adaptive_netem.py） |
| R109 | 显式 HTTP 代理的调试改写 | 已实现 | — | [#42](https://github.com/medivhc/nexus-next/pull/42) | 实现显式明文 HTTP 规则及只读 MCP 范围；不代表完整脚本/MITM |
| R110 | agent 只读的网络诊断与策略模拟 | 已实现 | — | [#42](https://github.com/medivhc/nexus-next/pull/42) | 实现显式明文 HTTP 规则及只读 MCP 范围；不代表完整脚本/MITM |
| R47 | 工作区 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R48 | 按范围读 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R49 | 提交与历史 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R50 | 同步 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R51 | 文件的授权 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R52 | 数据在哪里可解释 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R53 | 挂载 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R92 | 合并保留空目录 | 已实现 | — | [#32](https://github.com/medivhc/nexus-next/pull/32) | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R54 | 预读 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R55 | 文件的衡量 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R56 | 多条网络 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R57 | 故障转移 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R58 | 交互冗余 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R59 | 批量分摊 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R60 | 计费网络 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R61 | 多路径的衡量 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R85 | 批量接近两倍 | 已实现 | — | [#33](https://github.com/medivhc/nexus-next/pull/33) | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R86 | 经中继的路径 | 已实现 | — | [#33](https://github.com/medivhc/nexus-next/pull/33) | 跨网络 runner 经公共中继 PASS(real)（RTT 28–60 ms）；直连打洞在 runner 上做不到（纯 UDP 对照也不通），NOT_RUN |
| R87 | Android 的多条网络 | 已实现 | [#43](https://github.com/medivhc/nexus-next/issues/43) | [#33](https://github.com/medivhc/nexus-next/pull/33) | 虚拟多路径已测；真实 Wi-Fi/蜂窝未验 |
| R88 | Android 的计费网络识别 | 已实现 | [#43](https://github.com/medivhc/nexus-next/issues/43) | [#33](https://github.com/medivhc/nexus-next/pull/33) | 虚拟多路径已测；真实 Wi-Fi/蜂窝未验 |
| R104 | Android 电源模式与一键停止 | 已实现 | [#43](https://github.com/medivhc/nexus-next/issues/43) | [#38](https://github.com/medivhc/nexus-next/pull/38) | 电源模式有测试，真实 8h 功耗 A/B 尚未验证 |
| R112 | Android 按应用选择出口 | 已实现 | [#43](https://github.com/medivhc/nexus-next/issues/43)、[#47](https://github.com/medivhc/nexus-next/issues/47) | [#45](https://github.com/medivhc/nexus-next/pull/45)、[#46](https://github.com/medivhc/nexus-next/pull/46) | 代码已合入；PR #46 的 AOSP 双 App 回归已合入；真机、AAAA 语义仍待验 |
| R81 | macOS 版本 | 已实现 | — | [#31](https://github.com/medivhc/nexus-next/pull/31) | 历史 GitHub runner 验证；当前暂停 macOS 支持、CI 与新包发布 |
| R82 | Windows 版本 | 已实现 | — | [#31](https://github.com/medivhc/nexus-next/pull/31) | GitHub 平台 runner 验证，不等于真实用户设备验收 |
| R83 | Windows 的虚拟网卡 | 已实现 | — | [#31](https://github.com/medivhc/nexus-next/pull/31) | GitHub 平台 runner 验证，不等于真实用户设备验收 |
| R84 | Windows 的升级与会话保持 | 已实现 | — | [#31](https://github.com/medivhc/nexus-next/pull/31) | GitHub 平台 runner 验证，不等于真实用户设备验收 |
| R25 | 核心与系统解耦 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R26 | 可复现的测试 | 已实现 | — | — | 依据 FEATURES 状态及既有 covers 标记；本次未重跑测试 |
| R27 | 上手成本有记录 | 已实现 | [#43](https://github.com/medivhc/nexus-next/issues/43) | — | 跨网络 runner 实测 PASS(real)（短码加入约 1 秒，见 docs/real-network-check.md）；家庭网络、蜂窝真机待验 |

## Product V1 新需求（2026-11-30）

| R119 | 已发布服务的可达性与响应延迟 | 已实现 | [#62](https://github.com/medivhc/nexus-next/issues/62) | [#65](https://github.com/medivhc/nexus-next/pull/65) | Rust 单测与真实套接字测试、Linux netns 的独立 HTTP 首字节延迟均已通过。 |
| R120 | 单条连接的规则、出口与实际路径追溯 | 已实现 | [#62](https://github.com/medivhc/nexus-next/issues/62)、[#47](https://github.com/medivhc/nexus-next/issues/47) | [#65](https://github.com/medivhc/nexus-next/pull/65) | Rust 仿真与真实 CLI、Linux netns 的目标观测与固定出口故障已通过。Android 验收见 [记录](feature-points/Product-v1-acceptance.md)。 |
| R121 | 跨平台设备到服务的统一 UI | 已实现 | [#62](https://github.com/medivhc/nexus-next/issues/62) | [#65](https://github.com/medivhc/nexus-next/pull/65) | Windows/Linux 原生窗口、实际 WebAuthn/WASM 浏览器用例已通过。Android 使用同一 React 界面与现有 VpnService，见 [验收记录](feature-points/Product-v1-acceptance.md)。 |
| R122 | 设备主动申请与管理员审批入网 | 已实现 | — | [#66](https://github.com/medivhc/nexus-next/pull/66)（设计）、[#67](https://github.com/medivhc/nexus-next/pull/67)（已合入） | 已合入 `main@c150f07`（Full CI [#46589579653](https://github.com/medivhc/nexus-next/actions/runs/46589579653) 绿灯）；已获 `PASS(sim)`、`PASS(real)`、`PASS(netns)`、`PASS(container)`、`PASS(chromium)`、`PASS(android-container)`，R62/R63 长短码回归通过；官方生产发现服务与真机 `NOT_RUN`（见 [验收记录](feature-points/device-enrollment-discovery.md)）。 |
| R123 | 官方兼容与用户自建发现服务及迁移 | 已实现 | — | [#66](https://github.com/medivhc/nexus-next/pull/66)（设计）、[#67](https://github.com/medivhc/nexus-next/pull/67)（已合入） | 已合入 `main@c150f07`（Full CI [#46589579653](https://github.com/medivhc/nexus-next/actions/runs/46589579653) 绿灯）；`hosted` 兼容模式与 `self-hosted` 共用同一服务端与 `/pkarr/*`；已获 `PASS(sim)`、`PASS(real)`、`PASS(netns)`、`PASS(container)`、`PASS(chromium)`、`PASS(android-container)`；**官方生产托管发现服务尚未部署（`NOT_RUN`），不宣称线上默认可用**。 |

## 跨平台节点管理

| 编号 | 需求 | 状态 | Issue | PR | 验收与限制 |
| --- | --- | --- | --- | --- | --- |
| R124 | 跨平台节点能力与远程诊断 | 已实现 | [#62](https://github.com/medivhc/nexus-next/issues/62) | [#71](https://github.com/medivhc/nexus-next/pull/71) | `PASS(real)`、`PASS(sim)`、`PASS(netns)`、`PASS(redroid)`、`PASS(chromium)`。Android 真机网络切换待验。[验收记录](feature-points/remote-node-management.md) |
| R125 | 跨平台联网策略的下发、生效与回滚 | 已实现 | [#43](https://github.com/medivhc/nexus-next/issues/43) | [#71](https://github.com/medivhc/nexus-next/pull/71) | 真套接字和仿真已验证权限、预检、回滚和双端重启后的离线补发。Linux netns 与 Android redroid 已实测按应用 TCP/UDP、热更新及本机 VPN 确认。[验收记录](feature-points/remote-node-management.md) |

## 连通性韧性（R126–R135）

| 编号 | 需求 | 状态 | Issue | PR | 验收与限制 |
| --- | --- | --- | --- | --- | --- |
| R126 | 根签名的连接配置 | 已实现 | - | [#72](https://github.com/medivhc/nexus-next/pull/72)（设计）、[#75](https://github.com/medivhc/nexus-next/pull/75)（实现） | `PASS(sim)`、`PASS(unit)`；覆盖首选管理员离线、其他成员提供新修订。[验收记录](feature-points/relay-mesh.md) |
| R127 | 中继候选池与故障切换 | 已实现 | - | [#72](https://github.com/medivhc/nexus-next/pull/72)（设计）、[#75](https://github.com/medivhc/nexus-next/pull/75)（实现） | `PASS(real-iroh-loopback)`：已有新流恢复基线，另见按需/热备的原流连续性测试。公网多地域中继 `NOT_RUN`。 |
| R128 | 中继探测 | 已实现 | - | [#72](https://github.com/medivhc/nexus-next/pull/72)（设计）、[#75](https://github.com/medivhc/nexus-next/pull/75)（实现） | `PASS(real-iroh-loopback)`、`PASS(sim)`。 |
| R129 | 成员中继只准入名册成员 | 已实现 | - | [#72](https://github.com/medivhc/nexus-next/pull/72)（设计）、[#75](https://github.com/medivhc/nexus-next/pull/75)（实现） | `PASS(real-iroh-loopback)`。跨主机 `NOT_RUN`。 |
| R130 | 碰头服务候选池 | 已实现 | - | [#72](https://github.com/medivhc/nexus-next/pull/72)（设计）、[#75](https://github.com/medivhc/nexus-next/pull/75)（实现） | `PASS(sim)`（短码候选）；原生已入网设备另有备用 PKARR 重新发现的真实回环测试。公网多服务 `NOT_RUN`。 |
| R131 | 局域网候选不外泄 | 已实现 | - | [#72](https://github.com/medivhc/nexus-next/pull/72)（设计）、[#75](https://github.com/medivhc/nexus-next/pull/75)（实现） | `PASS(unit)`、`PASS(sim)`。 |
| R132 | Peer Transit | 已实现 | - | [#72](https://github.com/medivhc/nexus-next/pull/72)（设计）、[#75](https://github.com/medivhc/nexus-next/pull/75)（实现） | `PASS(real-iroh-loopback)` 端到端转发与上限；`PASS(sim)`、`PASS(real)` 授权与 agent 拒绝。真实 NAT 环境 `NOT_RUN`。 |
| R133 | 可达性通告 | 已实现 | - | [#72](https://github.com/medivhc/nexus-next/pull/72)（设计）、[#75](https://github.com/medivhc/nexus-next/pull/75)（实现） | `PASS(sim)`、`PASS(real)`。 |
| R134 | 连通性诊断与结构化事件 | 已实现 | - | [#72](https://github.com/medivhc/nexus-next/pull/72)（设计）、[#75](https://github.com/medivhc/nexus-next/pull/75)（实现） | `PASS(sim)`、`PASS(real)`。 |
| R135 | LAN Gateway 与经网关入网 | 已实现 | - | [#72](https://github.com/medivhc/nexus-next/pull/72)（设计）、[#75](https://github.com/medivhc/nexus-next/pull/75)（实现） | `PASS(sim)`（断网隔离）、`PASS(real)`（流程）。多主机局域网广播 `NOT_RUN`。 |

## Agent 增强：手机作为信任根、感官与遥控台（R136–R141）

| 需求 | 功能 | 实现状态 | 相关 Issue | 相关 PR | 验收边界与备注 |
| --- | --- | --- | --- | --- | --- |
| R136 | 审批与询问的推送唤醒 | 已实现 | [#77](https://github.com/medivhc/nexus-next/issues/77) | `b7-l` | 协议 19.25，推送通道 UnifiedPush（可自建，例如 ntfy；可替换，FCM 未做）。`PASS(sim)`、`PASS(real)`（`crates/nexus-cli/tests/push_wake.rs`，回环上的假推送中继）；Android Java 本地 javac 编译通过；AOSP `tools/android_management_e2e.py --check-push` `NOT_RUN`（交 CI）；真实 ntfy 送达、App 被回收后后台拉起 `NOT_RUN`（真机）；**官方推送中继未部署，线上默认不可用**。[功能点与验收](feature-points/agent-phone.md) |
| R137 | 生物识别确认的硬件签名审批 | 已实现 | [#77](https://github.com/medivhc/nexus-next/issues/77) | `b5-h` | 协议 19.23。`PASS(sim)`、`PASS(real)`（`crates/nexus-cli/tests/signed_approval.rs`，软件密钥扮演手机）、管理页 `PASS(chromium)`（`apps/nexus-management/tests/signed-approval.test.mjs`）；Android Keystore/BiometricPrompt 仅 CI AOSP 编译，“不支持强生物识别不能登记”AOSP 用例待 CI；真实指纹、StrongBox、生物识别变化后失效 `NOT_RUN`（真机）。[功能点与验收](feature-points/agent-phone.md) |
| R138 | Vault 秘密按本人签名释放 | 已实现 | [#77](https://github.com/medivhc/nexus-next/issues/77) | `b5-h` | 协议 19.23。`PASS(sim)`、`PASS(real)`（`vault get`、`run --secret`，`crates/nexus-cli/tests/signed_approval.rs`）、管理页开关 `PASS(chromium)`；Android 真机 `NOT_RUN`。[功能点与验收](feature-points/agent-phone.md) |
| R139 | `ask_human` 结构化询问 | 已实现 | [#77](https://github.com/medivhc/nexus-next/issues/77) | `b4-e` | 协议 19.21。`PASS(sim)`、`PASS(real)`（`crates/nexus-cli/tests/ask_human.rs`）、管理页 `PASS(chromium)`（`apps/nexus-management/tests/questions.test.mjs`）、网页卡片逻辑单测（`web/questions.test.mjs`）；网页真实浏览器端到端与 Android 通知点击 `NOT_RUN`。[功能点与验收](feature-points/agent-phone.md) |
| R140 | Android 上的 agent 收件箱 | 已实现 | [#77](https://github.com/medivhc/nexus-next/issues/77) | `b5-g` | 协议 19.22。`PASS(sim)`、`PASS(real)`（`crates/nexus-cli/tests/agent_inbox.rs`）、管理页 `PASS(chromium)`（`apps/nexus-management/tests/inbox.test.mjs`）；Android AOSP `tools/android_management_e2e.py --check-inbox` `NOT_RUN`（交 CI）；推送唤醒见 R136。[功能点与验收](feature-points/agent-phone.md) |
| R141 | Android 按次调用的手机传感器 | 已实现 | [#77](https://github.com/medivhc/nexus-next/issues/77) | `b6-j` | 协议 19.24。`PASS(sim)`、`PASS(real)`（`crates/nexus-cli/tests/phone_sensors.rs`，命令行假传感器扮演 App）、管理页 `PASS(chromium)`（`apps/nexus-management/tests/phone-sensors.test.mjs`）；Android 采集页/前台服务仅 CI 编译，AOSP `tools/android_management_e2e.py --check-sensors`（默认关闭立即失败、打开定位经单次放行得到一次定位）`NOT_RUN`（交 CI）；真实摄像头、麦克风 `NOT_RUN`（真机）。[功能点与验收](feature-points/agent-phone.md) |

## 本地代理引擎与 Android 后台保活（R142–R143）

| 编号 | 需求 | 状态 | Issue | PR | 验收与限制 |
| --- | --- | --- | --- | --- | --- |
| R142 | 本地代理引擎与默认公网分流 | 已实现 | [#43](https://github.com/medivhc/nexus-next/issues/43) | [#80](https://github.com/medivhc/nexus-next/pull/80) | `PASS(sim)`、`PASS(real)`、`PASS(chromium)`、`PASS(linux-real)`（真实 `clash-rs v0.10.12`）、`PASS(android-container)`（InstaBox Android 14 单 VPN 全量接管 + 同 UID `libclashrs.so` 无环路）。实体手机与公网机场节点实测待验（`BLOCKED(real-device)`）。[验收记录](feature-points/local-proxy-engine.md) |
| R143 | Android 后台保活与电池优化引导 | 已实现 | [#43](https://github.com/medivhc/nexus-next/issues/43) | [#80](https://github.com/medivhc/nexus-next/pull/80) | `PASS(android-container)`（首页电池优化状态检测、白名单切换刷新、SIGKILL 自动拉起恢复与停用干净释放）。实体手机 8h Doze 与 OEM ROM 后台保活仍为 `BLOCKED(real-device)`。[验收记录](feature-points/local-proxy-engine.md) |

## 管理端统一信息架构（R163）

| 编号 | 需求 | 状态 | Issue | 分支 | 验收 |
| --- | --- | --- | --- | --- | --- |
| R163 | 桌面管理端七大分区导航与总览页 | 已实现 | — | `claude/project-thread-y661zy` | `PASS(chromium)`（分区映射、默认总览、跨页跳转、单卡失败隔离、390px 暗夜可达）；Android WebView 真机 `NOT_RUN`。[规格与验收](feature-points/management-ui-shell.md) |

## 临时分享 SSH 服务：浏览器内终端（R164）

| 编号 | 需求 | 状态 | 来源 | 分支 | 验证 |
| --- | --- | --- | --- | --- | --- |
| R164 | 临时分享 SSH 服务：浏览器内 SSH 客户端（独立按需加载的 wasm 模块）经端到端加密连到分享设备的 SSH 服务，显示主机密钥指纹核对 | 已实现 | 实测 C5 | `b4-f` | `PASS(real)`（`crates/nexus-cli/tests/share_ssh.rs`：指纹一致、只到目标服务、撤销/过期断开、次数用尽）；`nexus-web-ssh`、`nexus-net-core` 单测；`web/ssh.test.mjs`；访客页 `PASS(chromium)`（tools/web-e2e 第 6 步）；管理界面 `PASS(chromium)`；真实 OpenSSH、公网锚点中继、手机浏览器 `NOT_RUN`；未改线上协议。[验收](feature-points/share-ssh-terminal.md) |

## 需求追踪规则

1. 先在 [FEATURES.md](../FEATURES.md) 新增稳定的 R 编号、可观察行为及“已实现/待实现”；随后按需要创建开发 Issue，并在此表关联。
2. Issue 管待办及验收缺口，PR 管代码变更；**已合入 PR 也不自动意味着目标环境已验收**。有真实结果才标记 `PASS(sim)`、`PASS(redroid)`、`PASS(AOSP)`、`PASS(real-device)`，保留运行 SHA/日志/断言/测试环境。
3. 本表是需求状态与 GitHub 关联的快照，不创建第二份独立需求定义。修改 FEATURES 状态、Issue/PR 链接时在同一提交维护本表；无法确认的证据明确标注 `NOT_RUN` 或 `BLOCKED(real-device)`。
4. 完整 IPv6 AAAA/FakeIPv6、DNS TCP fallback、DoH/DoQ、跨设备版本化策略等超出现有 R 定义范围的工作，应在明确可验收行为后新建 R 编号，不因相邻代码存在就写成已完成。

## 实测需求补齐（R144–R149，第一批）

来源：[实测需求清单](requirements-from-field-testing.md) 的 A3、D8、D9、B3。

| R | 需求 | 状态 | 来源 | 分支 | 验收 |
| --- | --- | --- | --- | --- | --- |
| R144 | 建网/轮换根密钥后的恢复码抄写校验 | 已实现 | 实测 A3.1 | `claude/project-thread-n80jyi` | `PASS(sim)`、`PASS(real)`、`PASS(real-pty)`（`tools/recovery_pty_check.py`：正确回填、rotate-root、抄错重显、放弃四条路径）。[验收](feature-points/recovery-readiness.md) |
| R145 | 恢复码不进 Vault；管理设备恢复就绪显示与 doctor 检查 | 已实现 | 实测 A3.1/A3.3 | 同上 | `PASS(sim)`、`PASS(real)`。[验收](feature-points/recovery-readiness.md) |
| R146 | `nexus daemon install/uninstall/status` 系统级保活 | 已实现 | 实测 D8 | 同上 | dry-run 生成/调用序列、前台冲突与回滚 `PASS(sim)`；真实 systemd/launchd/计划任务由 `.github/workflows/autostart.yml` 验证（以 CI 结果为准）；实体 Mac/Windows `NOT_RUN`。[验收](feature-points/daemon-autostart.md) |
| R147 | Android VPN 真实连接状态通知、断线自动重连、开机/升级/Always-on 自启 | 已实现 | 实测 D9、[#43](https://github.com/medivhc/nexus-next/issues/43) | 同上 | 纯逻辑 `PASS(sim)`；Java 外壳 redroid/AOSP `NOT_RUN`（`tools/android_n1_n2_e2e.py` 已加断言）；真机 `BLOCKED(real-device)`。[验收](feature-points/android-vpn-state.md) |
| R148 | 节点同机归属与运行时能力标签（协议 19.12） | 已实现 | 实测 B3 | 同上 | `PASS(sim)`、`PASS(real)`（同机三进程实测）、管理页 `PASS(chromium)`；观测出口未做。[验收](feature-points/node-host-labels.md) |
| R149 | 本机网段与监听端口自检、doctor 网段重叠检查 | 已实现 | 实测 B3 | 同上 | `PASS(sim)`、`PASS(real)`；真实 TUN 与 Clash TUN 共存 `NOT_RUN`。[验收](feature-points/node-host-labels.md) |

## 实测需求补齐（R150–R156，第二批）

来源：[实测需求清单](requirements-from-field-testing.md) 的 A4、A2、C6a、C7。

| R | 需求 | 状态 | 来源 | 分支 | 验收 |
| --- | --- | --- | --- | --- | --- |
| R150 | 应用 × 域名/地址段交叉规则与四层优先级（协议 19.13） | 已实现 | 实测 A4 | `claude/project-thread-n80jyi` | `PASS(sim)`、`PASS(real)`；`route rollback` 连同交叉规则恢复；Linux netns 受管服务真实接管 `NOT_RUN`，Android 真机 `BLOCKED(real-device)`。[验收](feature-points/app-domain-rules.md) |
| R151 | 交叉规则遮蔽审计与管理页应用内规则 | 已实现 | 实测 A4 | 同上 | `PASS(sim)`、`PASS(real)`、管理页 `PASS(chromium)`。[验收](feature-points/app-domain-rules.md) |
| R152 | 远程单条规则快捷命令 `manage rule` / `manage rollback` | 已实现 | 实测 A2 | 同上 | `PASS(sim)`、`PASS(real)`。[验收](feature-points/managed-node-enhancements.md) |
| R153 | Android 策略到达提示与生效版本/来源显示 | 已实现 | 实测 A2 | 同上 | 来源判定与 `manage status` `PASS(sim)`、`PASS(real)`；管理页确认区 `PASS(chromium)`；Android 外壳 `NOT_RUN`（redroid 断言已加），真机 `BLOCKED(real-device)`。[验收](feature-points/managed-node-enhancements.md) |
| R154 | 常驻程序启动参数与待重启状态远程只读（协议 19.14） | 已实现 | 实测 A2 | 同上 | `PASS(sim)`、`PASS(real)`；真实 systemd 下替换二进制判定 `NOT_RUN`。[验收](feature-points/managed-node-enhancements.md) |
| R155 | Android VPN DNS 解析探测（含私人 DNS 警告） | 已实现 | 实测 C6a | 同上 | 核心探测 `PASS(sim)`；Android 外壳 `NOT_RUN`，真机 `BLOCKED(real-device)`。[验收](feature-points/android-dns-terminal.md) |
| R156 | 管理界面终端标签（Android 与桌面共用） | 已实现 | 实测 C7 | 同上 | 终端桥单测、管理页严格 CSP `PASS(chromium)`；Android 外壳 `NOT_RUN`，真机 `BLOCKED(real-device)`。[验收](feature-points/android-dns-terminal.md) |

## 实测需求补齐（R157–R162，第三批）

| R | 需求 | 状态 | 来源 | 分支 | 验收 |
| --- | --- | --- | --- | --- | --- |
| R157 | 管理界面补齐：规则编辑、Vault 页、网络参数页 | 已实现 | 实测 A1 | `b3-a1` | 管理 IPC `PASS(real)`、管理页 `PASS(chromium)`、`tools/nexus_ui_check.py` 产品路径 `PASS(real)`；第四批（`b4-d`）Vault 新增授权 `PASS(real)`/`PASS(chromium)`；Tauri / Android 外壳 `NOT_RUN`；Stitch D3/D7/D8 已登记（统一设计系统）。[验收](feature-points/management-ui-completion.md) |
| R158 | 无头主机本机网页入口 `nexus ui`（一次性令牌、Host/Origin 校验、agent 隔离） | 已实现 | 实测 A1 | 同上 | 安全红线真实二进制 `PASS(real)`；`ssh -L` 远程访问 `NOT_RUN`；第四批发布包附带页面（`tools/check_release_layout.py` 本地 `PASS(real)`，发布工作流 `NOT_RUN`）。[验收](feature-points/management-ui-completion.md) |
| R159 | 设备级 `<设备>.internal` 地址与多端口服务组（协议 19.17） | 已实现 | 实测 C6b | `b3-c6b` | 发布/校验/列出、SOCKS5/HTTP 入口组内放行与组外拒绝、按组授权与审计、`route explain` `PASS(sim)`、`PASS(real)`；Linux 完整节点 TUN 组内 TCP/UDP 与组外拒绝 `PASS(real)`；旧版本对方单测 `PASS(sim)`；Android VPN 外壳与真实 Sunshine/Moonlight 串流 `NOT_RUN`，真机 `BLOCKED(real-device)`。[验收](feature-points/device-port-groups.md) |
| R160 | 临时分享原始 TCP 服务：浏览器直连 VNC（默认只读，分享设备拦输入；协议 19.18） | 已实现 | 实测 C5 | `b3-c5` | `PASS(sim)`、`PASS(real)`（`crates/nexus-cli/tests/share_tcp.rs`）；访客页 `PASS(chromium)`（tools/web-e2e）；网页 SSH 终端见 R164；真实 VNC 服务端经只读过滤 `NOT_RUN`。[验收](feature-points/share-tcp-services.md) |
| R161 | 原始 TCP 服务分享的访客引导：`nexus connect --share`、三档落地页、管理界面新建服务分享 | 已实现 | 实测 C5 | `b3-c5` | 真实二进制访客 `PASS(real)`（`--local-only`）；落地页、管理界面 `PASS(chromium)`（第四批：创建前确认）；公网锚点中继与 Windows/macOS `NOT_RUN`；手机 App 承接见 R166。[验收](feature-points/share-tcp-services.md) |
| R162 | 管理身份高可用：恢复码 k-of-n 门限分片（默认 2-of-3）、持片主人本机确认放片、收集后接管并轮换根（协议 19.19） | 已实现 | 实测 A3.2 | `b3-a32` | `PASS(sim)`、`PASS(real)`（`crates/nexus-cli/tests/recovery_shares.rs`）；真实二进制伪终端旅程 `PASS(real)`（`tools/recovery_shares_pty_check.py`，`--local-only`）；跨公网放片 `NOT_RUN`；管理界面卡片见 R165。[验收](feature-points/recovery-shares.md) |
| R165 | 管理界面恢复分片卡片：就位状态与在线情况、确认后分发、持片设备核对后放片/拒绝、用分片恢复的命令行说明（未改协议） | 已实现 | 实测 A3 后续 | `b5-i` | 白名单 IPC `PASS(real)`（`crates/nexus-cli/tests/recovery_shares_ui.rs`）；管理页 `PASS(chromium)`（`recovery-shares.test.mjs`）；真实 `nexus ui` 产品路径 `PASS(real)`（`tools/recovery_shares_ui_check.py`）；Tauri / Android 外壳 `NOT_RUN`；Stitch D7 `b6053c99…`。[验收](feature-points/recovery-shares-ui.md) |
| R166 | Android 应用以访客身份打开临时分享链接：`nexus://share`、系统分享、应用内粘贴、bewith.link 未验证 https 过滤器；打开前确认链接即凭据；单独 `:guest` 进程的 WebView 打开同一访客页（未改协议） | 已实现 | 实测 C5 第 3 档 | `b6-k` | 链接解析 `GuestShareLinkTest` `PASS`；外壳本地 `javac`（android-34）编译通过；访客页手机卡 `web/share.test.mjs` `PASS`；真实开发锚点 + 构建的访客页在无头 Chrome（Android UA）`PASS(chromium)`；AOSP `tools/android_share_link_e2e.py` 本地 `NOT_RUN`（CI 条件步骤）；真机 `NOT_RUN`；Stitch `632a5e79…`。[验收](feature-points/share-android-app.md) |
| R167 | Android 读取应用列表受限（国产系统「读取应用列表」权限）时说明并可授权；默认显示可从桌面打开的应用；独立线程读取（未改协议） | 已实现 | 实测反馈 | 本 PR | `AppRoutingTest` `PASS`（本地 JDK）；外壳本地 `javac`（android-34）编译通过；AOSP `tools/android_app_routing_e2e.py`（CI 条件步骤）；国产 ROM 真机 `NOT_RUN`；Stitch `6616198b…`。[验收](feature-points/android-app-routing-list.md) |
| R168 | Android 应用分流合并为一个列表、每个应用一种走法（按规则/直连/设备出口/SOCKS5），点选即生效，出口从设备列表选（未改协议） | 已实现 | 实测反馈 | 本 PR | `AppRoutingTest` `PASS`；AOSP `tools/android_app_routing_e2e.py` 直连→出口（下拉）→按规则落盘、SOCKS5 先测试再选用；真机 `NOT_RUN`；Stitch `6616198b…`。[验收](feature-points/android-app-routing-list.md) |
| R174 | 连接诊断日志：核心 `diag.jsonl`（连接建立/路径/断开原因、在线离线、授权拒绝、崩溃）、`nexus doctor` 最近断开摘要、Android 外壳事件与诊断页（分享/保存/复制，未改协议） | 已实现 | 实测（手机连上立刻断开） | `claude/project-thread-1599wo` | 核心与 doctor 单测 `PASS`；`DiagReportTest` `PASS`；外壳本地 `javac` 编译通过；真机 `NOT_RUN`；Stitch `6585d245…`。[验收](feature-points/connection-diagnostics.md) |
| R180 | Android 入网可选中继：公共中继各地区与自建中继现场 `GET /ping` 测延迟，选好后 VPN 用新中继重连（未改协议） | 已实现 | 实测（手机经海外默认中继卡住） | `claude/project-thread-1599wo` | `RelayChoiceTest` `PASS`；外壳本地 `javac` 编译通过；真机 `NOT_RUN`；Stitch `56599fbf…`。[验收](feature-points/relay-picker.md) |
| R181 | 手机离开当前网络并换名字重新加入（新空身份、自动重启 VPN 出新加入码）；其他设备说本机不在名册里时提示「已不在网络里」（未改协议） | 已实现 | 实测（名册里同名被别的节点占用，手机看到全部离线） | `claude/project-thread-1599wo` | `vpn_state` 单测 `PASS`；`NetworkProfilesTest` `PASS`；外壳本地 `javac` 编译通过；真机 `NOT_RUN`；Stitch `ed54d1ca…`。[验收](feature-points/relay-picker.md) |
| R182 | 自动优先用网络自有的中继（启动参数 + 网络下发的中继池）作 home，公共中继只作后备；自有中继都不通时照原样（未改协议） | 已实现 | 实测（手机默认中继时 home 停在海外公共中继，10–20 秒后对端全部无回应） | `claude/project-thread-1599wo` | `pool::preferred_tests` 2 条 `PASS`；真机 `NOT_RUN`。[验收](feature-points/relay-picker.md#r182-自动优先网络自有中继) |
| R183 | 转接 UDP 数据面：转接节点 `--transit-udp` 后，端到端 QUIC 包作为 UDP 包经它转发（19 字节头 + 会话密钥校验，无队头阻塞、无外层拥塞控制），小包双发；转接控制连接加 `UDP_OFFER` 帧（未改 `nexus-wire`） | 已实现 | 实测（经中继明显不如 EasyTier） | `claude/project-thread-q0ten9` | `transit_udp` 单测、`connectivity.rs` UDP 转接集成测试 `PASS`；`tools/relay_bench.py --check` `PASS(sim)`；上海 VPS / 真机 `NOT_RUN`。[验收](feature-points/relay-beyond-easytier.md) |
| R184 | 转接自动建立：只经中继满 5 秒时自动向连着目标的转接节点申请，按两段往返之和选，失败退避，授权 70% 时续期（未改协议） | 已实现 | 同上 | `claude/project-thread-q0ten9` | `transit_auto` 单测 8 条 `PASS`；`relay_bench.py --check` `PASS(sim)`；真机 `NOT_RUN`。[验收](feature-points/relay-beyond-easytier.md) |
| R185 | 抗随机丢包：BBRv3 丢包门限 2%→10%（可调），本轮丢包率不超门限不下调速率下限（未改协议） | 已实现 | 同上 | `claude/project-thread-q0ten9` | `loss_thresh_tests` `PASS`；noq 单测 `NOT_RUN`；5% 丢包对照 `PASS(sim)`。[测量](measurements/relay-vs-easytier.md) |
| R186 | 经中继连接的对照测量：三命名空间 + 用户态链路仿真，同拓扑跑 EasyTier 与 Nexus | 已实现 | 同上 | `claude/project-thread-q0ten9` | 仿真记录 `PASS(sim)`。[测量](measurements/relay-vs-easytier.md) |
| R188 | 所有节点默认开启转接：转接策略默认任何成员可承担，旧网络由管理设备升级一次；电脑/服务器 daemon 默认打开转接服务并开 UDP 34342（`--transit-udp off` 关）；手机、网页默认不承担；自动转接优先 UDP 打通的转接节点（未改 `nexus-wire`） | 已实现 | 用户要求（2026-12-12） | `claude/project-thread-q0ten9` | `transit_auto::r188_tests`、策略默认值单测 `PASS`；`relay_mesh.rs` 两个真实场景 `PASS(real)`；`relay_bench.py --check` `PASS(sim)`；真机 `NOT_RUN`。[验收](feature-points/relay-beyond-easytier.md#r188-所有节点默认开启转接) |
| R191 | 中继优先级分档决定 home relay：未隔离候选中最低优先级数值档优先、同档按延迟、最优档隔离落下一档、全隔离回退全部中继；启动参数/锚点为 0；`relay.preferred` 诊断带当前档与候选优先级（未改 wire 协议） | 已实现 | 实测（启动参数 signal 优先级 0 输给配置 100 的备份中继，home 选不回来） | 本 PR | `pool::preferred_tests` R191 用例；真机 `NOT_RUN`。[验收](feature-points/relay-mesh.md) |
| R189 | 虚拟网卡（TUN/TAP、WireGuard 等）地址默认不作直连候选：不通告本机虚拟地址、不尝试落在本机虚拟网段的对端地址；按接口类型判定，物理局域网直连保留；`--allow-virtual-direct` 可打开（未改协议） | 已实现 | 用户要求（2026-12-16，EasyTier 虚拟地址与中继路径抖动实测） | `feat/exclude-virtual-direct` | `metered::tests` 分类与网段判定 `PASS`；hermes-wb/anchor 真机 `NOT_RUN` |
| R193 | 离线设备显示最后在线：常驻程序记录与名册设备上次成功通信并持久化，`nexus ls`/`status` 离线行带相对时间，`--json` 带 `last_seen_ms`；只在本机记录、不传播（未改节点间协议） | 已实现 | 用户要求（2026-12-15） | 本 PR | `nexus-cli`/`nexus-runtime` 单测 `PASS`；真机 `NOT_RUN`。[验收](feature-points/last-seen.md) |
| R175 | 本机 SOCKS5 上游名单：本机握手并经它连接公网目标，通过才加入；可重测、删除（本机管理白名单新增三项，未改协议） | 已实现 | 用户要求（与 Android 一致） | 本 PR | `management_socks5` 单元测试 `PASS`（假 SOCKS5）；界面 `app-routing.test.mjs` `PASS(chromium)`；真实上游 `NOT_RUN`；Stitch `cb40c755…`。[验收](feature-points/android-app-routing-list.md) |
| R177 | 桌面「路由与分流 → 应用分流」：一个应用一种走法，出口与 SOCKS5 下拉，选中即发布到本机策略；跨节点管理的出口设备改下拉（未改协议） | 已实现 | 用户要求（与 Android 一致） | 本 PR | `app-routing.test.mjs`、`remote-management.test.mjs` `PASS(chromium)`；真实 Linux 受管服务流量 `NOT_RUN`；Stitch `cb40c755…`。[验收](feature-points/android-app-routing-list.md) |
| R169 | 网页终端手机辅助键（一次性 Ctrl/Alt）与软键盘视口适配 | 已实现 | 网页节点迭代 | `web-1` | `terminal-ui.test.mjs` `PASS`；`tools/web-e2e/mobile-terminal.mjs` `PASS(chromium)`；真机软键盘 `NOT_RUN`。[验收](feature-points/web-node-iteration.md) |
| R170 | 网页终端进入前选择或新建会话 | 已实现 | 网页节点迭代 | `web-1` | `mobile-terminal.mjs`、`run.mjs` `PASS(chromium)`；agent 标注 `NOT_RUN`（协议无建立者字段）。[验收](feature-points/web-node-iteration.md) |
| R171 | 网页节点 agent 收件箱（协议 19.26：常驻设备接受网页登录读收件箱） | 已实现 | 网页节点迭代 | `web-1` | `web_inbox.rs` `PASS(sim)`/`PASS(real)`；`inbox.mjs` 手机视口 `PASS(chromium)`；旧二进制混跑、真机 `NOT_RUN`。[验收](feature-points/web-node-iteration.md) |
| R172 | 网页通行密钥作为签名审批设备（协议 19.27） | 已实现 | 网页节点迭代 | `web-4` | `web_signed_approval.rs` `PASS(sim)`/`PASS(real)`；`signed.mjs` `PASS(chromium)`；真机 `NOT_RUN`。[验收](feature-points/web-node-iteration.md) |
| R173 | 网页推送通知（Web Push，RFC 8291/8292）与可安装网页应用（协议 19.28） | 已实现 | 网页节点迭代 | `web-4` | `web_push.rs` `PASS(sim)`/`PASS(real)`；`webpush.mjs` `PASS(chromium)`（订阅与点击为模拟）；真实推送服务与 iPhone `NOT_RUN`。[验收](feature-points/web-node-iteration.md) |
| R178 | 从网页往工作区上传文件（经已有 DrivePush，未改协议） | 已实现 | 网页节点迭代 | `web-3` | `web_upload.rs` `PASS(sim)`/`PASS(real)`；`upload.mjs` `PASS(chromium)`；真机 `NOT_RUN`。[验收](feature-points/web-node-iteration.md) |
| R179 | 网页门户美化（分区导航、设备卡片、退出并清理）与六步载入进度 | 已实现 | 网页节点迭代 | `web-3` | `portal.mjs` 手机/桌面 `PASS(chromium)`；真机 `NOT_RUN`。[验收](feature-points/web-node-iteration.md) |
| R176 | Android 通知栏内容：标题即状态、点名在线设备与直连/中继、锁屏隐藏设备名、统一单色图标（未改协议） | 已实现 | 用户反馈 2026-12-09 | `r176` | 文案纯函数 `PASS(sim)`；外壳本地 `javac`/`aapt2` 通过；AOSP 回归 `android_n1_n2_e2e.py` 由 CI 跑；真机 `BLOCKED(real-device)`。见 [功能点](feature-points/android-notifications.md) |
| R187 | Android 常驻通知头部显示本地代理引擎当前走的节点（`代理 · 节点`），展开看选择链与延迟，锁屏不显示（未改协议） | 已实现 | 用户要求 2026-12-11 | `claude/project-thread-glsj99` | 解析纯函数与通知文案单测 `PASS(sim)`；真机 `NOT_RUN`；Stitch `9b20be89…`。见 [功能点](feature-points/android-notifications.md#r187代理引擎当前节点) |
| R190 | 订阅命中可观测性：supervisor 每秒采样 clash-rs `/connections` 差分记录规则命中归因（host/规则/策略组链/节点/流量），环形缓冲 2000 + 聚合落盘 hits.json；CLI `proxy-engine hits/stats/test/hits-clear/hits-record`、doctor 摘要、远程 `manage hits`（协议 19.29，read-diagnostics）、管理页命中区与域名测试（近似标注） | 已实现（待真机验收） | 用户要求（2026-12-16） | `feat/subscription-observability` | 差分/聚合/落盘/从未命中/域名匹配器单测（`proxy_engine` 15/15、doctor/managed_cli 18/18、wire lib 12/12+compat 2/2、check.py 189/189，沙盒 2026-12-16 PASS）、管理页 `proxy-engine.test.mjs` PASS；真实订阅与真机 `NOT_RUN` / `BLOCKED(real-device)`。[设计与验收](feature-points/subscription-observability.md) |
| R192 | 管理界面发布本机端口入口在设备页直接可达：有本机设备即显示「发布本机服务」面板（不依赖选中本机、只显示一处、跨节点管理页不显示），面板含无线调试 ADB 引导（`nexus connect <本机名>/adb --listen …` 后 `adb connect`）；复用 R37 管理请求，未改协议 | 已实现 | 用户要求 2026-12-16（k60 无线调试 ADB 经 Nexus 转发） | `feat/android-publish-local-port` | 管理页 `ui.test.mjs` 未选中本机发布/取消断言 `PASS(chromium)`（3/3）；k60 真机 `NOT_RUN` / `BLOCKED(real-device)`。[验收](feature-points/local-service-publish-entry.md) |
| R194 | 设备列表排序：本机第一、在线其次、离线最后，组内保持名册序（`ls` 与管理页共用 `nexus-wire::sort_list_entries`，未改协议） | 已实现 | 用户要求 2026-12-16 | `feat/ls-device-order` | wire + CLI 单测 `PASS`；真机 `NOT_RUN`。[验收](feature-points/device-list-order.md) |
| R195 | 转接凭证时钟容差：`SignedTransitCapability::verify` 对 `issued_at` 给 30 秒容差（与 agent 凭据 `CERT_NOT_BEFORE_SKEW_MS` 一致），签发节点时钟偏快不误拒「尚未生效」；`not_after` 严格无容差，空窗口拒绝（未改协议） | 已实现（待真机验收） | 实测 2026-12-16（远端比发起方快约 0.85 秒，transit connect 必拒） | `fix/transit-clock-leeway` | `nexus-core-proto` 单测 `transit_capability_tolerates_issuer_clock_ahead_within_leeway`（虚拟时间：850ms/1s/30s 边界通过、30s+1ms 拒绝、过期边界严格），沙盒 crate 测试 96/96、clippy 无警告、check.py 195/195 `PASS`；真机 `NOT_RUN`。[验收](feature-points/transit-clock-leeway.md) |
| R250 | 常驻程序上次怎么结束：`run.json` 存活时间 + 开机号对账，固定英文 `reason`/`hint`，恢复与没恢复的终端会话，崩溃循环检测与退避，`nexus last-exit`、status/doctor `--json` 的 `last_exit`、MCP `nexus_last_exit`、`doctor --bundle`；Android 交接 `ApplicationExitInfo`（未改协议） | 已实现（待真机验收） | 用户要求 2026-12-16 | `claude/project-thread-b76zmx` | `last_exit` 单测 9 项与真实进程验收 `PASS(sim)`；Android `NOT_RUN`。[验收](feature-points/last-exit.md) |
| R196 | Android 首页「当前网络」实测延迟（在线、往返最小的设备）与一键测吞吐；`nexus speedtest`（协议 19.30：`SpeedTest`，接收方计时） | 已实现 | 用户要求 2026-12-16 | `claude/project-thread-fux738` | `speedtest.rs` `PASS(sim)`/`PASS(real)`；`speed_test`、`vpn_state`、命令行输出单测与 `SpeedPanelTest` `PASS`；外壳 `javac` 通过；AOSP 由 CI 跑；连着对端的手机首页、真机、旧二进制混跑 `NOT_RUN`。见 [功能点](feature-points/home-speedtest.md) |
| R251 | Android 下拉快捷开关：快捷设置「Nexus」图块点按连接/断开、长按开首页，第二行显示状态与台数（不含设备名），无授权时弹授权后连接，锁屏断开需解锁；首页一键添加（Android 13+ 系统弹框，旧系统手动三步）（未改协议） | 已实现（待真机验收） | 用户要求 2026-12-16 | `claude/project-thread-dn8q1f` | `nexus-android` 单测 `quick_tile::tests`；redroid 走查 `PASS(redroid)`；真机 `NOT_RUN`。[验收](feature-points/android-quick-tile.md) |
| R209 | Android 打开已发布的 HTTP 服务映射到本机回环端口：`127.0.0.1:<端口>` 是安全上下文，每连接仍走 `svc.connect@<设备>/svc/<服务>` 授权；点开前先预检（复用端口时同样预检，撤销后立即报错）、复用端口并刷新 30 分钟、最多 4 个、停止 VPN/切网/到期/手动停止即关端口、被拒原因显示在管理页；非 http 协议仍返回 `.internal`（未改协议） | 已实现 | 用户要求 2026-12-17 | `feat/android-localhost-forward` | `local_forward.rs` 两场景 `PASS(real)`；`nexus-android` 单测 `PASS`；管理页 `tsc` + `vite build` `PASS`；Android 外壳 `javac`、AOSP 与真机 `NOT_RUN`。[设计与验收](feature-points/android-localhost-forward.md) |
| R252 | 路径层自动最低延迟选路：慢中继/慢直连持续满 grace 后按通告预测往返评估转接，收益 ≥max(20ms,20%) 才拨号；转接与直连同层按实测 biased RTT 竞争（UDP +10ms/可靠流 +50ms 惩罚），中继后备；滞回+驻留防抖，via 掉线/严重劣化立即回退保留路径，路由未被选用回收并驻留（未改协议） | 已实现 | 用户要求（2026-12-16，三轮可达性矩阵） | `feat/auto-route-transit` | `transit_auto::r252_tests` 虚拟时间单测、vendor iroh `biased_rtt_path_selector` 单测 `PASS`；真机 `NOT_RUN`。[验收](feature-points/auto-route-transit.md) |
| R253 | Peer 横跳自激振荡修复：探针超时/RPC 失败淘汰僵尸缓存连接并重拨一次（不关连接、在途流不受影响）；同一 peer 拨号 singleflight；双边同时拨号按 node id 裁决保留方向（未改协议） | 已实现 | 实测 2026-12-18（k60↔hermes-wb 5 小时横跳 184/185 次） | `fix/flap-zombie-conn` | `nexus-fabric-iroh` 集成测试（并发拨号复用、淘汰后重拨）与平局裁决单测；真机 `NOT_RUN`。[验收](feature-points/flap-zombie-conn.md) |
| R197 | 出站代理参数：`daemon --egress-proxy <env\|off\|http://…>` 一个配置收拢中继/PKARR/发现服务/推送/中继探测与健康检查，解析/认证/CONNECT/超时一份实现；旧开关 `NEXUS_RELAY_PROXY_FROM_ENV=1` 等价 env；给了代理不静默回退直连（未改协议） | 已实现（待真机验收） | 实测 2026-12-16（沙箱 enroll 申请直连发现服务被墙、approve not_found） | `fix/discovery-proxy` | egress_proxy 单测 + discovery 经代理提交回归（旧代码必失败）；真机沙箱 enroll `NOT_RUN`。[验收](feature-points/egress-proxy.md) |
| R254 | 探针不隔离已连接的 home relay：connected 时 ping 连续失败不触发隔离/切换且累计清零；连接断开/报错满 grace 且有备选才隔离（未改协议） | 已实现（待真机验收） | 实测 2026-12-19（htch-m33 探针误判隔离 home 横跳孤岛） | `fix/relay-home-no-quarantine` | `should_quarantine` 单测 `connected_home_is_never_quarantined_by_ping_alone`；真机部署验收见 PR。[验收](feature-points/relay-home-no-quarantine.md) |
| R258 | 工作区改名、复制、建目录与可执行位：`drive mv`/`cp` 同工作区内改名移动复制文件或整棵树（按对象共享不搬字节），`mkdir`/`chmod --exec\|--off` 补命令行入口；跨工作区与非空目录目标拒绝（未改协议） | 已实现 | 实测 2026-12-20（`drive` 只有 17 个子命令，`Rename`/`Mkdir`/`Chmod` 已存在但无 CLI） | `feat/drive-file-ops` | `drive_file_ops` 两场景 × 仿真/真实（mv/cp 边界、mkdir、chmod、副本提交后跨设备同步）4/4 `PASS`。[验收](feature-points/drive-file-ops.md) |

| R261 | 统一异步任务：提交、查询、结果、取消、列表与本地 worker | 已实现（MVP，待跨节点/真机验收） | 用户要求 2026-12-17 | `feat/async-jobs` | 沙盒 submit → work → status/result 闭环 PASS；跨节点与真机 NOT_RUN。见 `feature-points/jobs.md` |
| R269 | loopback 中继不作 home relay：存在未隔离的非 loopback 候选时排除 loopback（localhost / 127.0.0.0/8 / ::1，含 `--anchor-dev` 与 `--relay` 回环）；仅 loopback 候选或非 loopback 全隔离时保留作最后手段；`relay ls` 文本/JSON 与 `doctor` `relay_home` 明示外部设备无法经此 home 到达本机（未改 wire 协议） | 已实现 | 实测 2026-12-23（tencent-vps home=localhost 导致手机视角长期离线） | `fix/loopback-home-relay` | `pool::preferred_tests`、`connectivity_cli::loopback_home_tests`、`doctor::tests`、`anchor::tests` 单测 PASS；真机/公网 `NOT_RUN`。[验收](feature-points/loopback-home-relay.md) |
| R279 | 本机控制入口 marker 单实例自愈：实例锁拒绝双开，marker 被删/覆盖后 accept 循环重建，Drop 只删自己的 marker（未改 wire 协议） | 已实现 | 现场 2026-12-23（sandbox-vm-boxd marker 端口不一致） | `fix/ctl-tcp-marker-race` | `ctl_tcp` 单测（实例锁/重建/覆盖/残留回收）PASS；容器重启后真机 `NOT_RUN`。[验收](feature-points/ctl-tcp-marker-self-heal.md) |
| R281 | 移动端省电四件套：状态缓存轮询、心跳接线电源模式、离线探测退避、转接 tick 降频 | 已实现（待真机耗电验收） | 用户要求（2026-12-23 实测 k60 6 peer 耗电） | `fix/android-power-save` | 纯逻辑/单测与编译证据见 [验收](feature-points/android-power-save.md)；真机耗电 `NOT_RUN`。 |
| R282 | Android Workspace 固定版本下载断线与跨进程显式续接 | 已实现（待真机验收） | 用户需求 | [#255](https://github.com/medivhc/nexus-next/pull/255) | 完整 CI 8/8、真实 AOSP 离线重启恢复 PASS；断电、真机和字节级续传未验。 |
| R284 | Workspace 远端只读发现 | 已实现（待验证） | 用户需求：入网后列出工作区 | `feat/drive-discovery` | CLI 场景已编写，仿真与真实 `NOT_RUN`。[验收](feature-points/drive-discovery.md) |
| R286 | Drive 完整提交祖先历史（只读，容量有界，无协议改动） | 候选实现 | 从 #199 R214 独立拆分 | `fix/drive-full-history-r286` | 纯逻辑及既有真实/仿真场景新增断言，待 CI。[验收](feature-points/drive-full-history.md) |
| R293 | 路径选择驻留与切换预算（G1）：同档相对迟滞 max(20ms,20%) 持续样本、驻留 60s、切换预算 ≤6/10min、严重劣化 max(200ms,50%) 两周期、消失立即回退、path.selected 带 rtt_ms/原因 | 已实现（真机/现网 NOT_RUN） | 全节点取证 G1 | 本 run gap-fix | vendor iroh selector 单测（含 300↔900 交替 10 分钟 ≤6 次）与双中继原流接管回归 PASS；真机 `NOT_RUN`。[验收](feature-points/relay-rootfix-gaps.md#r293-路径选择驻留与切换预算g1) |
| R294 | online 判定一致性（G2）：peer 探针超时 clamp(4×EWMA,5s,20s)，选中路径+rx 增长时超时记 degraded≤2 次、≥3 次离线，doctor/ls/JSON 区分在线/在线但慢/离线 | 已实现（真机 NOT_RUN） | 全节点取证 G2 | 本 run gap-fix | peer_health 状态机单测、runtime 缓存断言与 CLI/doctor 渲染测试 PASS；真机 `NOT_RUN`。[验收](feature-points/relay-rootfix-gaps.md#r294-online-判定一致性g2) |
| R295 | 地址通告双侧过滤（G3）：current_addr 排除 loopback/unspecified relay URL 与虚拟网卡 IP（EasyTier tun）、add_hint/hint_addr 剥离 loopback relay 与 virtual_direct=false 虚拟网段 IP，复用既有判定 | 已实现（真机 NOT_RUN） | 全节点取证 G3 | 本 run gap-fix | 过滤单测、EasyTier 分类单测、毒 hint path.opened 回环集成测试 PASS；真机 `NOT_RUN`。[验收](feature-points/relay-rootfix-gaps.md#r295-地址通告双侧过滤g3) |
| R296 | transit 扇出节流与软上限排队（G5a）：自动 transit 每分钟新建上限/同对端冷却/共享拒绝退避、承担方软上限排队可观测、路径恢复主动回收 | 已实现（真机 NOT_RUN） | 全节点取证 G5a | 本 run gap-fix | transit_auto 虚拟时间状态机单测与 transit 排队/释放单测 PASS；真机 `NOT_RUN`。[验收](feature-points/relay-rootfix-gaps.md#r296-transit-扇出节流与软上限排队g5a) |
| R199 | 同一台设备上的 agent 各有自己的工作树：读写看到共用工作树加自己的改动，提交只交自己改过的路径（他人之后改过同一路径时不覆盖，另存 `.conflict-<对方>`），提交记下 agent 名字与公钥（提交对象末尾可选字段，旧版可读；本机控制通道追加字段） | 已实现 | Drive 问题清单核实 2026-12-16（多个 agent 共用一棵工作树，提交不记作者） | `claude/drive-agent-worktrees` | drive-core `agent_worktree` 6/6、L2 仿真 `drive_sync` 2 个新场景 `PASS(sim)`；真机 `NOT_RUN`。[验收](feature-points/drive-agent-worktrees.md) |

| R414 | 全网工作区发现：`drive ls` 无参数列出全网所有 drive 工作区与副本位置（本机/存储设备）、最新提交哈希；复用 `Request::DriveInfo` 探测名册设备，离线跳过（未改协议） | 已实现 | 实测 2026-12-20（boxd 沙箱真实网络，远端工作区与副本位置正确显示） | `feat/drive-ls-net` | `merge_net_workspaces` 聚合单测 + CLI 渲染单测共 6 个 `covers: R414`；端到端见 PR。[验收](feature-points/drive-ls-net.md) |
