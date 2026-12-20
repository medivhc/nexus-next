# 实测问题与产品改进方向（Field Issues & Product Directions）

> 来源：2026-11-25 ~ 12-04 真实网络运维（6 节点混合环境：大陆 Windows/Android、美国 VPS×2、大陆云沙箱）。
> 每条标注：**现象 → 根因 → 改进方向 / 当前进展**。与 `requirements-from-field-testing.md` 的 NX 编号交叉引用。
> 状态口径遵循 `AGENTS.md`：明确区分「代码已合入 `main`」「PR 待合入」「待真机验收」与「待实现」。

## 一、入网与身份

### F1. 短码 join 强依赖碰头服务，故障期间设备彻底入不了网
- **现象**：短码批准六连败（"连接碰头服务超时"/"找不到申请"）；码 10 分钟过期作废三次。
- **根因**：短码发布在碰头服务（pkarr），碰头服务不可达 → 申请收不到；单锚点=单故障域。
- **改进**：①长码（nxj2-，自带端点）优先引导——App join 页把长码放首位/默认展开；②join 申请支持管理端主动拉取（不依赖碰头推送）；③失败文案按阶段归因（"码过期"/"碰头服务不可达"/"设备不在线"）。〔关联 A5〕

### F2. App 重装后管理授权清空，策略推送卡死
- **现象**：手机两度重装，apply 均报"未授予管理权限"；策略推送停滞数日。
- **根因**：授权与设备身份绑定，身份变了授权即失效，且 App 无"待授权"提示。
- **改进**：①批准时可预授权权限集（管理员侧一键沿用旧设备的授权）；②App 首页显示"待管理员批准/授权"状态卡片；③管理端 events 里高亮"授权缺失"类阻塞。〔关联 A2/R124〕

### F3. join/批准无重试反馈，双方都在"盲等"
- **现象**：批准重试 3-5 次才成功；用户侧无任何进度提示。
- **改进**：批准页显示申请方的实时连接状态（"正在打洞…""碰头服务已收到申请"）；CLI approve 输出每步结果。〔关联 A5〕

## 二、连通性与中继

### F4. 内置默认锚点无容错，且池同步依赖"先连上"（死循环）
- **现象**：手机 fresh join 后用内置锚点（signal/racknerd），大陆链路抖动 → 反复掉线；管理端中继池（含 VPS 锚点）需在线几十秒才能同步到手机 → 同步永远完不成。
- **根因**：自举路径与容错路径重叠——默认锚点既是"第一次见面"又是唯一可用连接。
- **改进**：①内置锚点只管自举，join 成功立刻下发中继池（已做，需验证弱网下的同步耗时）；②**App 增加锚点/中继手动配置入口**（join 高级选项 + 设置页），手动配置优先于内置默认；③池同步加速：join 握手响应内联携带池（不等下轮 roster 推送）。〔B5 核心〕
- **进展（2026-12-04）**：[PR #102](https://github.com/medivhc/nexus-next/pull/102) 已合入 `main@a1c6512`，补齐 R126 成员间配置补拉（不依赖原管理端在线）、R123/R130 独立 PKARR 目录重新发现与 R127 原流连续性；App 手动锚点配置入口与 join 握手内联池仍待实现。

### F5. 中继故障感知滞后，无告警无自动切换（v0.5.0 及以前）
- **现象**：中继停更只能从 peers 路径表"倒推"；win 曾默认用 EU 公共中继（693ms）无人察觉。
- **改进**：B5/B6 已覆盖（RelayMap 多候选 + 健康探测 + 自动 failover + doctor 归因）。补充：**管理端对"成员走了非预期中继"应有显式事件**（如 win 用上 EU 公共中继时告警）。〔R126-R135〕

### F6. 成员中继探测准入 RPC 静默失败 → 探测必然被拒（实测 bug）
- **现象**：racknerd 成员中继（`--serve-relay`，3344）拒绝一切探测，包括它自己所在网络的管理设备、甚至本机成员身份。
- **根因**：`probe_relay_candidate` 先向中继提供方发 `RelayProbeAdmit` RPC 临时准入探测端点，但该 RPC **静默失败**（`let _ =`，nexus-runtime/src/connectivity.rs:1018），RPC 未送达时探测端点不在准入名单 → 握手被拒（nexus-fabric-iroh/src/pool.rs:212）。
- **改进**：①admit RPC 失败时探测结果标注"准入失败"而非笼统"被拒"；②重试 admit；③把 `last_denied`（pool.rs Admission 已记录）暴露到 `relay ls`/管理端 events，拒绝原因可见；④回归测试：弱网（RPC 丢失）下成员中继探测仍可用。
- **进展（2026-12-04）**：①② 经 [PR #104](https://github.com/medivhc/nexus-next/pull/104) 已合入 `main@be28052`（传输/超时失败重试 1 次，失败时返回独立 `admit` 步骤并写入 `relay.candidate.unhealthy` 事件）；③ `last_denied` 透出与 ④ 弱网回归测试仍待补齐，真机/公网验收 `NOT_RUN`。

### F7. `--serve-relay` 默认端口 3340 与同机锚点冲突
- **现象**：同机跑锚点（`--anchor-dev 127.0.0.1:3340`）+ 成员中继时 daemon 起不来（Address in use），且报错后进程退出无提示。
- **改进**：端口冲突时自动换空闲端口并打印实际地址；或启动预检报冲突提示 `--relay-bind`。文档补"多角色同机"示例（锚点+成员+中继三合一）。

### F8. win 默认走 EU 公共中继（无 --relay 启动时）
- **现象**：手机→win 中继 693ms，实际走 iroh 官方 EU 中继。
- **改进**：①无 --relay 时**禁用公共中继**（fail-closed，宁可不连通）；或首次连接时管理端自动下发池。已修：显式双 --relay。〔与 B5 池统一〕

## 三、运维与救援

### F9. 升级脚本远程执行半途而废，daemon 全灭无自愈
- **现象**：升级脚本 URL 笔误（v0.5.0 未改 v0.6.0）→ 下载失败，但 pkill 已把 4 个 daemon 杀掉 → cp 未执行 → 机器上 nexus 全灭，bewith.link 502 数小时。
- **根因**：脚本"先杀后装"无原子性；无 daemon 进程保活。
- **改进**：①**下载校验通过后才 pkill**（顺序反转）；②`nexus upgrade` 子命令（下载→校验→替换→重启→健康检查→失败回滚）；③systemd/服务化保活（见 F10）。〔关联 D8〕

### F10. daemon 无进程保活，机级故障只能人工救
- **现象**：racknerd 4 daemon 全灭后无人拉起；nexus 通道（exec/ssh）随 daemon 死亡而失效，救援通道=0。
- **改进**：①官方 systemd unit / Windows 服务模板（`nexus service install`）；②**管理通道不应只有 nexus 一条**：文档引导部署时保留 SSH；③daemon 崩溃退出码/日志落盘规范。

### F11. `nexus ssh` 是杀手级救援通道，但发现性差
- **现象**：nexus daemon 全灭前唯一可用救援=ssh 隧道（ssh-config + ProxyCommand，原生 ssh/scp 可用）。此前用户与助手都误以为"没有 SSH 凭据就没救"。
- **改进**：①manual 显著位置写明；②`nexus ssh-config --install` 一键写入 ~/.ssh/config；③exec 超时时提示"可试 nexus ssh 进常驻会话"。

### F12. exec 大命令/复杂引号间歇超时
- **现象**：带引号嵌套的命令 50% 超时；base64 编码后下发才稳定。
- **改进**：①exec 支持 stdin 传脚本（`nexus exec <node> --script file.sh`）或自动 base64；②超时区分"连接超时"与"命令未返回"。

## 四、策略与配额

### F13. policy JSON 字段大小写/结构易错，报错不指路
- **现象**：`{"domain":…}` 被拒（需 PascalCase `{"Domain":…}`）；action 结构 `{"route":{"Exit":…}}` 靠翻源码猜。
- **改进**：①schema 校验错误直接给修正建议（"domain 应为 Domain"）；②提供 `nexus policy validate`；③JSON Schema 发布到文档。〔关联 A2〕

### F14. Android policy 预检的 VPN 系统开关依赖，报错文案不解释
- **现象**："VPN 重建需要系统始终开启 VPN 并阻止未使用 VPN 的连接"——用户不知道去哪开。
- **改进**：App 内检测到该错误时跳转系统设置对应页（Android 可深链）。

### F15. App×域名交叉匹配缺失（Edge 内 Google 走出口）
- **现象**：真实需求（浏览器分应用分流）无法表达。
- **改进**：A4 已立项（Rule 加 app 维度、App 先于域名评估、CLI `route add --app --domain --via`）。

## 五、观测

### F16. 角色标签（[anchor]/[storage]/[exit]/[relay]）0.6.0 落地，体验好
- **正向反馈**：machine-id 同机标注直接避免"同机多身份"误判；继续扩展：`relay ls` 显示每候选的 served-by 与最近探测时间。

### F17. 管理端缺少"全网健康一屏"（已由 `nexus ls` 覆盖，不再立项 `nexus status --all`）
- **现象**：排障要在 ls / state --view / relay ls / manage events 间来回切。
- **改进**：~~`nexus status --all`~~ 已由 `nexus ls` 覆盖：它逐设备给出在线、中继/直连、RTT、角色、版本差异、能力标签与同机归属；策略 revision 与告警等诊断信息归 `nexus doctor` / `nexus diag`，不再新增重复命令（见 `crates/nexus-cli/src/lib.rs` 的 `list_text`）。

### F18. 连接配置 revision 推送无"哪些设备已收到"回执
- **现象**：relay add 显示"已下发 5 台"，但哪台真正收到未知（F4 死循环即因此难排查）。
- **改进**：管理端聚合各设备的 config revision 到位表；滞后设备标黄。

### F19. FakeIp 模式拒绝裸 IP 直连，写死 IP 的 App 全断
- **现象**：Muse 等直连固定 IP（等距端口段，如 x3861×6）的 App 在 clash 全局模式、订阅正常的情况下仍连不上；flows 显示 `unavailable_tun_target`（在进 clash 之前被 tun 层拒绝）。
- **根因**：`tun_target`（nexus-runtime/src/lib.rs）只在 `Application`/`FullCapture` 路由下接受 `Host::Ip`，`FakeIp` 路由（无 app_routes 时 Android 默认）一律拒绝裸 IP。
- **修法**：FakeIp 模式放宽 `Host::Ip` 条件，裸 IP 流量交给默认出口（clash/直连），与 0.5.0 行为对齐。**改动一行，建议 P0。**
- **进展（2026-12-04）**：经 [PR #104](https://github.com/medivhc/nexus-next/pull/104) 已合入 `main@be28052`——`tun_target` 放行非 FakeIP 池的合法裸 IP（未分配 FakeIP 仍拒绝），UDP 侧对 `Host::Ip(_)` 放行直连并保留缓存 FakeIP 的 `fake_ip_direct_forbidden` 边界，单测已更新；待 CI 与真机验收。

### F20. app_routes 无兜底动作，"列一个 App = 杀掉其余全部"
- **现象**：推送仅含 Edge（com.microsoft.emmx）的 app_routes 后，其余 App 流量（含 Google 推送 5228、MIUI 后台）被 `android_application_policy` 兜底 Reject，实测 21 条 blocked。
- **根因**：①Android 侧开启本地代理引擎后处于 `capture.full = true, capture.strictApps = false`，`NexusVpnService.validateManagedApp` 未检查 `!current.strictApps`，导致推送受管 `app_routes` 时未触发 `vpn_rebuild`，全部连接持续以无 `app_id` 的 `TunRouting::FullCapture` 进入 `managed_route_layer` 触发全量 `Reject`（`nexus-runtime/src/managed_policy.rs:1249`）；②`managed_route_layer` 对共享 UID 等无 `app_id` 连接保持 fail-closed 拒绝，且 `selector` 尚无通配符兜底。
- **修法**：①修复 Android `validateManagedApp` 在 `!current.strictApps` 时触发 `vpn_rebuild`；②selector 支持 `"*"` 兜底或 `PolicyConfig` 加 `default_app_action`；③文档明示"app_routes 非空且归属不明时 fail-closed"。**P0。**
- **进展（2026-12-04）**：① Android `strictApps` 重建触发修复经 [PR #104](https://github.com/medivhc/nexus-next/pull/104) 已合入 `main@be28052`（保留未知/冲突 UID 的 fail-closed 红线）；② 通配符 `"*"` / `default_app_action` 策略扩展与真机验收仍待后续跟进。

### F21. flows 不记录 application_id，管理端无法验证分流
- **现象**：flow trace 的 `application_id` 恒为 null，推了 Edge 策略后管理端无法确认"Edge 是否真走了 Exit"。
- **根因**：`crates/nexus-android/src/lib.rs` 在 `full_capture = true && strict_app_mode = false` 时直接返回固定 `TunRouting::FullCapture`，未调用 `routeForConnection` 获取包名。
- **修法**：flow trace 带 App 包名（隐私：管理端可见即可，成员/分享前端不可见）。**P1。**
- **进展（2026-12-04）**：经 [PR #104](https://github.com/medivhc/nexus-next/pull/104) 已合入 `main@be28052`——Android `full_capture` 下始终调用 `app_router` 尽力归属 `app_id`（非严格模式下归属失败回退 `FullCapture` 不阻断流量）；待 CI 与真机验收。

### F22. 订阅无 rules 时 clash 引擎以 rule 模式运行，全部流量被丢
- **现象**：手机 clash 引擎 running、订阅 52 节点正常、App 里选了节点，但所有连接失败——GLOBAL 选择器只作用于全局模式，而 runtime.yaml 是 `mode: rule` 且 rules 段为空 → 无任何流量匹配出去。
- **根因**：R142 清洗订阅时（`crates/nexus-net-core/src/proxy_engine.rs`）未统计 `rules:` 下的实际规则条数，无规则或 `rules: []` 时仍以 `mode: rule` 启动。
- **修法**：①导入时 rules 为空 → 自动 `mode: global`（或注入 `MATCH,GLOBAL` 兜底规则）；②App 代理页显示当前模式与规则数；③引擎状态（运行/模式/选中节点/最近错误）进 `manage state --view proxy`，管理端可远程诊断。**P0。** 实测救急：经控制器 `PATCH /configs {"mode":"global"}` 热切换成功（管理端经 `nexus exec` + 手机沙箱内 nc 完成——诊断链路过于黑客，见 F21/F17）。
- **进展（2026-12-04）**：① 已合入 `main@8da4ee3`（[PR #103](https://github.com/medivhc/nexus-next/pull/103)，精确统计规则条数并在无有效规则时自动回退 `mode: global`，含 4 组单测；真机验收 `NOT_RUN`）；② App 代理页展示模式/规则数与 ③ `manage state --view proxy` 仍待实现。

### F23. 0.6.1 daemon 在 0.6.0 旧数据目录上静默退出（升级迁移缺陷）
- **现象**（2026-12-04，racknerd 实测）：0.6.0→0.6.1 升级后，`nexus daemon` 用旧数据目录启动时打印一行"成员中继在 http://0.0.0.0:3344"后**无任何错误、退出码 0**地结束；同一二进制用全新数据目录则正常运行。anchor 类 daemon（`--anchor`/`--anchor-dev`）不受影响。
- **危害**：升级脚本按"启动即成功"判断会误报成功，实际成员掉线；叠加 nexus exec/ssh 通道依赖成员 daemon，管理端会完全失联（本次靠 root SSH 兜底恢复）。
- **修法**：数据目录版本迁移失败时打印明确错误并以非零码退出；升级前自动备份 device_key 与名册缓存；`nexus upgrade`/升级脚本校验 daemon 存活（`nexus ls` 出现本机且在线）才算完成。**P0。**
- **附带发现**：成员 daemon 曾以 `NEXUS_DATA_DIR=/root/.local/share` 运行而升级脚本按默认目录启动 → 身份漂移生成孤儿设备。数据目录路径必须由脚本显式固定并在升级时保持一致。

## 优先级建议（P0→P2）

| 级别 | 条目 | 当前状态（2026-12-04） |
|---|---|---|
| P0 | F4（池同步死循环+App 锚点入口）、F6（成员中继探测 bug）、F9/F10（升级原子性+服务化保活）、F19（FakeIp 裸 IP）、F20（app_routes 兜底/strictApps）、F22（空规则回退 global） | F22 核心已合入 `main`（#103）；F4 补拉/续流已合入 `main`（#102）；F6/F19/F20(Android)/F21 核心修复已合入 `main`（#104）；F9/F10 与剩余增强项待实现 |
| P1 | F1（长码优先）、F2（授权预授予+状态卡）、F5（异常中继告警）、F11（ssh 发现性）、F17（全网一屏）、F21（flows 记录 app_id） | F21 已合入 `main`（#104）；其余待实现 |
| P2 | F3、F7、F8、F12、F13、F14、F18 | F8 已通过显式双 `--relay` 缓解；其余待实现 |

## 正向确认（实测通过的能力）

- 长码直批一次过（ vs 短码六连败）——可靠路径
- `--serve-relay` 准入门禁对"非名册设备"正确拒绝（R129 生效）
- 0.6.0：machine-id 同机标注、角色标签、`nexus ssh` 常驻会话、内置 clash-rs 引擎
- 中继池签名下发（连接配置 v2 → 5 台）
- VPS 备胎锚点（--anchor-dev 127.0.0.1:3340 + socat 公网）架构可行
