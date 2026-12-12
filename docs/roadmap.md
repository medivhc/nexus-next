# 路线：阶段 6 之后

依据：产品文档 v0.4（第 11 节可靠性、第 15 节路线「之后」）、手册第 19 节「已知限制」。2026-11-21 整理，2026-11-25 更新现状。

## 需求与开发验收追踪（2026-12-01）

以 [FEATURES.md](../FEATURES.md) 的 R 编号作为权威需求身份；[需求追踪矩阵](requirements-matrix.md) 同步各 R 编号的 Issue、PR 与环境证据（2026-12-12 校正时共 190 条需求，其中 4 条部分实现；以 FEATURES.md 为准）。Product V1 的 R119–R121 已在 [PR #65](https://github.com/medivhc/nexus-next/pull/65) 合入 `main`，环境验证见 [验收记录](feature-points/Product-v1-acceptance.md)。设备审批入网与发现服务 R122–R123（设计见 [PR #66](https://github.com/medivhc/nexus-next/pull/66)）已在 [PR #67](https://github.com/medivhc/nexus-next/pull/67) 合入 `main` 且全量 CI 绿灯，环境验证见 [规格与验收](feature-points/device-enrollment-discovery.md)（**官方生产托管发现服务尚未部署**）。现阶段以 Linux netns/veth/tc、Docker 容器、redroid、AOSP emulator、GitHub runner、headless Chromium 与可选 VPS 做自动化验收，**真机硬件与生产托管发现服务仍为独立待验项**。R95–R99 的审批能力已实现，见 [#51](https://github.com/medivhc/nexus-next/issues/51)；[PR #46](https://github.com/medivhc/nexus-next/pull/46) 的 AOSP 双应用模拟器回归已合入，复用而非重复构建测试工具。

## 审批入网与发现服务（R122–R123，已合入）

| 编号 | 交付 |
| --- | --- |
| R122 ✅ | 设备主动提交 PoP 入网申请、8 位 SAS 短认证串、管理员待审批队列（CLI 与 `apps/nexus-management` “入网审批”标签页复用同一后端）、设备绑定 `MembershipGrant`、五态生命周期与审计、防重放与过期/撤销 fail-closed（[PR #67](https://github.com/medivhc/nexus-next/pull/67)，保留 R62/R63 长短码） |
| R123 ✅ | 官方兼容 `hosted` 模拟模式与用户自建 `self-hosted` 发现服务共用同一协议与代码库（`nexus discovery serve`、同端口兼容 `/pkarr/*`、`deploy/discovery/` Docker 部署）、发现服务宕机缓存续连、发现迁移不改变 `network_id`；**官方生产托管发现服务尚未部署（`NOT_RUN`）** |

## 跨平台节点管理（R124–R125）

R124 的目标能力、网络、应用、连接、日志、流量与延迟均可通过授权 RPC 查询。R125 支持目标预检、版本化策略、离线补发、回执、回滚，以及 Linux 受管服务和 Android 包级分流。Linux netns 与 Android redroid 已通过实际 TCP/UDP 验收。Android 实体机器的网络切换与 OEM 后台条件仍待验。 [PR #71](https://github.com/medivhc/nexus-next/pull/71) · [验收记录](feature-points/remote-node-management.md)

## 连通性韧性（R126–R135）

[设计](design-relay-mesh.md) 的 P1–P7 一起实现：签名连接配置、中继池与故障切换、中继探测、成员中继、碰头服务池、
LAN Gateway 与 `join --via`、Peer Transit、可达性通告和 `nexus doctor --node`。功能点与验收见
[feature-points/relay-mesh.md](feature-points/relay-mesh.md)。公网多地域中继、真实 NAT 下的转接和多主机局域网广播尚未实测。

## Agent 增强：手机作为信任根、感官与遥控台（R136–R141，已实现；R136 推送通道为 UnifiedPush，官方推送中继未部署）

建议顺序：R139（`ask_human`，纯协议，可先在 sim 验收）→ R136（推送唤醒与推送中继）→ R137 → R138（签名审批与 Vault 释放）→ R140（收件箱）→ R141（传感器）。
真实 FCM、StrongBox 与真实传感器需真机，未测前记 `NOT_RUN` / `BLOCKED(real-device)`。[功能点与验收](feature-points/agent-phone.md)

## 本地代理引擎与 Android 后台保活（R142–R143）

R142 在统一路由决策链引入默认公网出站与独立精简 `clash-rs`（Apache-2.0、无 TUN）子进程托管，支持机场 Clash/Mihomo 订阅安全清洗、策略组切换与测速、`.internal`/`Reject`/R107 绝对优先以及崩溃窗口零直连泄露（fail-closed）；Android 启用时自动切换为单 VPN 全量接管并通过同 UID 避免环路。R143 提供 Android 电池优化豁免检测与一键引导、前景通知状态及停用干净回收。Linux 真实 `clash-rs`、Chromium 管理 UI 与 InstaBox Android 14 容器 6 步 E2E 均已通过；实体手机公网机场节点与 8h Doze/OEM 保活仍为 `BLOCKED(real-device)`。[验收记录](feature-points/local-proxy-engine.md)

## 实测需求补齐（R144 起）

按 [实测需求清单](requirements-from-field-testing.md) 分批补齐缺口。第一批 R144–R149：恢复码抄写校验与恢复就绪（A3.1/A3.3）、`nexus daemon install` 保活（D8）、Android VPN 真实状态与自动恢复（D9）、同机归属/能力标签与本机网段自检（B3）。第二批 R150–R156（已实现）：A4 App×域名交叉规则与遮蔽审计（R150–R151，协议 19.13）、A2 远程单条规则命令/Android 策略到达提示/启动参数可观测（R152–R154，协议 19.14）、C6a Android DNS 解析探测（R155）、C7 管理界面终端标签（R156）；Android 外壳待 redroid 回归与真机验收。第三批：A1 管理页补齐与无头 `nexus ui`、C6b 设备级地址、C5 分享 TCP/UDP、A3.2 管理身份高可用。E10 暂缓，E11 为运维部署。

## 现状

阶段 0–5 完成（R01–R61），阶段 6 完成两项易用性改进：短加入码（R62、R63）、恢复管理设备（R64）。
2026-11-25：阶段 7 除 M7.0 外完成（R65–R69），阶段 8、9 完成（R70–R74），下面的差距表里只剩第一行和最后一行的远程桌面。
所有测试都在同一台机器上（回环地址、网络命名空间、仿真）。

和产品文档对照，差距按影响排序（2026-11-21 的快照；“现状”列已于 2026-12-12 按当时代码更新，保留作历史）：

| 差距 | 产品文档 | 现状 |
| --- | --- | --- |
| 没有在真实的跨网络设备上用过 | 第 13 节「上手」「连接」指标 | 部分解决：跨网络 runner 实测见 `docs/real-network-check.md`（R27）；家庭网络、蜂窝真机仍待验 |
| 升级要所有设备一起换 | 11：「不同时升级所有节点，相邻版本必须能互通」 | 已解决（M7.1，R65：主版本内只加不改，次版本互通） |
| 常驻程序重启，终端会话就没了 | 7.1：会话由独立的持有进程管理；11：「升级不中断终端会话」 | 已解决（R66） |
| 没有升级和回滚 | 11：「升级失败自动回滚」 | 已解决（R67、R68） |
| 网页节点只有终端 | 7.3：文件浏览、打开已发布的网页服务 | 已解决（M8：浏览工作区、打开网页服务） |
| 没有 `nexus open` | 4.1：`nexus open home/web` | 已解决（`nexus open`，R69） |
| 临时分享、凭据、硬件能力、远程桌面 | 7.4、7.5、9 | 已解决（M8 硬件能力、M9 临时分享与 Vault、M11.1 远程桌面） |

## 阶段 7：日常可用（先做）

目标：能把自己的几台设备长期跑在上面，升级不打断工作。产品文档的保留意见第 1 条：「靠每天自己使用来决定后面做什么」，
这一阶段是每天使用的前提。

| 编号 | 交付 | 完成时能演示的 |
| --- | --- | --- |
| M7.0（部分） | 真实网络验证：2026-11-30 在 GitHub 的 Linux、macOS runner 之间完成（经中继，见 docs/real-network-check.md）；直连打洞、家庭网络与蜂窝待真实设备 | 按清单在家里和公司/手机热点之间走一遍，记录直连/中继、上手时间、断网恢复；发现的问题进 M7.x |
| M7.1（完成） | 相邻版本互通 | 一台设备升级到新版本，另一台还是旧版本，`ls`、`ssh`、`exec`、`drive sync` 照常；旧版本遇到不认识的请求明确报「对方版本较新，这项功能要升级」而不是断开 |
| M7.2（完成） | 终端会话在常驻程序重启后保留 | 会话由独立的持有进程管理；`nexus ssh home` 里跑着 `top`，home 上重启常驻程序，客户端几秒内自动接回，屏幕内容还在 |
| M7.3（完成） | 升级与回滚 | `nexus upgrade --file` 校验、替换、重启（下载交给浏览器或 curl：仓库是私有的）；新版本限定时间内连不上网络就退回上一版；会话不断（依赖 M7.2） |
| M7.3b（完成） | 推给其他设备 | `nexus upgrade --to home`（或 `--all`）：本机把新版本经 Nexus 推给同平台的设备，各自检查、替换、确认；不需要每台设备都能下载 |
| M7.4（完成） | `nexus open` | `nexus open home/web` 在本机浏览器里打开发布的网页服务（自动开端口、按服务说明拼地址） |

M7.1 要先定下兼容规则：请求和回应带能力列表或可忽略的扩展字段，加新请求不改 wire 版本；
只有改变已有消息含义时才升主版本，并且新版本仍能和上一个主版本通信。之后每个里程碑都要过「新旧版本混跑」的场景。

## 阶段 8：网页节点补齐

| 编号 | 交付 |
| --- | --- |
| M8.1（完成） | 网页里浏览工作区（Drive）：目录、预览文本和图片、下载 |
| M8.2（完成） | 网页里打开已发布的网页服务（浏览器内拦截请求，经连接转到目标设备；只承诺验证过的服务） |
| M8.3（完成） | 网页节点发布硬件能力：摄像头、麦克风、位置（每项要在浏览器里明确同意，页面显示谁在用） |

## 阶段 9：分享与凭据

| 编号 | 交付 |
| --- | --- |
| M9.1（完成） | 临时分享：文件或目录、已发布的网页服务、终端的只读观看；带到期时间、次数、只读，访客用链接在网页上使用，随时撤销，有记录 |
| M9.2（完成） | Vault：用户自己的秘密加密后同步到被授权的设备，按条目授权，每次取用有记录；吊销设备时列出要轮换的条目 |

## 更后面

- ~~根密钥轮换（恢复码或管理设备泄露时不用重建网络）~~（M10.1 完成，R75，[PR #13](https://github.com/medivhc/nexus-next/pull/13)）。
- ~~Android：应用内加入、多路径和计费识别~~（M11.2、M11.4 完成）。
- ~~macOS / Windows 的二进制；Windows 的虚拟网卡~~（M11.3 完成，R81–R84，`docs/feature-points/M11.3.md`；CI runner 验证，真机待验）。
- ~~多路径批量吞吐接近两倍的调优；经中继的路径~~（M11.4 完成，`docs/feature-points/M11.4.md`）。

## 远程桌面（M11.1、M11.6、M11.7）

先让现成方案跑在 Nexus 的网络上，不自己编码画面。

| 编号 | 交付 |
| --- | --- |
| M11.1（完成） | `nexus desktop share/open/ls`：发布本机的 VNC / RDP 服务端，在看的设备上开端口、启动现成的查看器（R77） |
| M11.6（完成） | 网页里看远程桌面：页面里的网页节点直接连发布的 VNC 服务，画在画布上（R78，`docs/feature-points/M11.6.md`） |
| M11.7 | 远程桌面的流量按交互调度（多路径冗余、批量让路），有延迟和帧率的测量；在用户的设备上验证 macOS 屏幕共享、Windows 远程桌面 |

## 跨设备随需审批（M12）

需求和设计见 `docs/prd-m12-jit-approval.md`：在允许、拒绝之外加「需本人即时批准」，agent 对高危能力不再需要常驻权限。

| 编号 | 交付 |
| --- | --- |
| M12.1 ✅ | 审批状态机、协议 19.7、目标设备挂起与审计、`nexus approval` 命令、`nexus mcp` 的 `reason` 和结构化错误（R95–R99，`docs/feature-points/M12.1.md`，`crates/nexus-cli/tests/approval.rs`） |
| M12.2 ✅ | 网页节点上的审批卡片和倒计时，通行密钥按 `approval.*` 授权审批（R96，`docs/feature-points/M12.2.md`，`crates/nexus-cli/tests/web_approval.rs`） |
| M12.3 ✅ | Android 上的通知和一键放行、拒绝（R96，`docs/feature-points/M12.3.md`，`tools/android_approval_e2e.py` 在 redroid 上通过） |
| M12.4 ✅ | 所有可能触发审批的操作都能带理由（全局 `--reason`、MCP 工具的 `reason`、本机工作区与 Vault 读取也能等审批）、记住裁决一段时间（`deny --remember`、`approval rules`）、`nexus run --secret` 把 Vault 秘密注入进程，协议 19.8（R116–R118，`docs/feature-points/M12.4.md`，`crates/nexus-cli/tests/approval_reason.rs`） |

## 网页服务补齐（M13.1）

| 编号 | 交付 |
| --- | --- |
| M13.1 ✅ | 网页里打开的服务支持 WebSocket（R114）和流式回应（R115），Jupyter 一类的服务能在浏览器里用；协议不变（`docs/feature-points/M13.1.md`，`crates/nexus-cli/tests/web_live.rs`，`tools/web-e2e`） |

## 网络运行时：日常替代、省电与调试（N0–N6）

设计见 `docs/design/network-runtime-n0-n2.md`，功能点见 `docs/feature-points/N1.md`、`N2.md`，测试用例见 `docs/test-cases/network-runtime-n0-n2-test-cases.md`。
目标是让 Android 上的 Nexus 能替代日常用的 Clash / EasyTier，并且不再因为一直保持蜂窝网络而耗电。

| 编号 | 交付 |
| --- | --- |
| N0（完成） | 对照现有代码核实差距（路由、出口、完整节点、Android 单 VPN、多路径） |
| N1（完成） | 精确域名规则与规则审计（R100）、Clash / Mihomo 规则导入与回滚（R101）、经出口转发公网 UDP（R102，协议 19.6）、Android 按应用绕过（R103） |
| N2（完成） | Android 电源模式，默认不保持蜂窝网络，一键停止（R104）；耗电对比待真机实测 |
| N3（完成；R107 的运行时闭环与无真机安全 E2E 仍在 [#47](https://github.com/medivhc/nexus-next/issues/47)） | DNS 改写与过滤（R105）、脱敏连接记录（R106）（`docs/feature-points/N3.md`）；N3.1 出口的地域与固定约束接入运行时（R107，`docs/feature-points/N3.1.md`，`crates/nexus-cli/tests/exit_policy.rs`） |
| N5（部分完成） | 按实测自适应选路（R108）：N5 纯逻辑，N5.1 接入运行时，只在直连与所列出口之间选；在 R107 出口约束之内只换路径的选路未实现（[#47](https://github.com/medivhc/nexus-next/issues/47)）（`docs/feature-points/N5.md`、`N5.1.md`、`tools/adaptive_netem.py` 弱网实测通过） |
| N6（完成） | 显式 HTTP 代理的调试改写（R109）、agent 只读的网络诊断与策略模拟（R110）（`docs/feature-points/N6.md`） |

## 建议的顺序

M7.0 和 M7.1 并行：M7.0 要用户的设备和时间，M7.1 不需要。M7.1 之后的每次升级都不用再「所有设备一起换」，
所以它应当在发布 0.1.0 之后、任何人开始长期使用之前完成。
