# nexus-next 功能需求清单（来自 2026-11/12 实测讨论）

> 背景：基于 v0.2.0 在 7 节点真实网络（沙箱×2、腾讯 VPS、racknerd 海外 VPS、Windows .3、Redmi 手机、锚点机）上的端到端实测，发现的能力缺口与改进点。按优先级排序。

---

## A. 配置与管控类

### A1. 本地管理 UI（"Nexus Verge"）—— 最高优先级
**背景**：目前所有配置只能敲 CLI（`nexus route/publish/exit/vault`）。普通用户门槛高；Android 端连 CLI 都没有（W^X 禁止执行二进制），App 里只有 Tab1 的只读路由显示。用户明确表示"需要一个代替 CLI 的本地配置 UI"。

**说明**：daemon 内置本地管理面板，`nexus ui` 或 `daemon --ui` 启动，监听 `127.0.0.1:<port>`。
- 总览页：节点状态、连接路径（直连/中继/延迟）、版本
- 路由页：规则列表增删改（替代 `route add/rm`）
- 服务页：已发布服务卡片、一键发布/撤销（含 --proto 选择）
- Vault 页：条目列表、授权矩阵、取用审计
- 网络页：relay/rendezvous/锚点/出口（exit）设置；L2 变更标注"需重启生效"
- 技术：复用 `web/` 现有 React 栈；后端走现成 ctl.sock 协议（CtlRequest 全集）；Android App 用 WebView 嵌入同一页面——**同时解决 Android 无配置入口的 M3.6 缺口**
- 安全：只绑 127.0.0.1，本机用户=管理员，不出网不需密钥

### A2. 远程配置查看与推送（管理设备 ↔ 任意设备，含 Android）
**背景**：用户需求"所有设备都可以热更新配置 包括 linux Android 等等"。代码核对结论：**本机热应用已实现**——`route add/rm` 经 ctl.sock 内存热替换（`CtlRequest::RouteAdd`），含 LKG 快照回滚（N1）、冲突审计、Clash YAML 导入、自适应选路（R108 弱网实测 PASS）。**缺的是远程层**：`route add` 只作用于本机（无 `--device` 参数），其他设备（尤其 Android，无 CLI）无法由管理设备推送规则。名册/Vault 的签名推送机制已验证可到 Android，配置走同一条通道即可。

**说明**（读+写双向的远程配置面；热应用复用现有代码）：
- **读（查看，前置能力）**：跨节点查询任意设备的完整配置与状态（route 规则、bypass、exit、daemon 参数、已应用版本）。现状完全没有——远端配置是纯本机 ctl 状态，名册只广播在线/服务。实现：已有 RPC 通道上加 `ConfigGet`（远端 ctl 只读查询）；默认仅管理设备可读，其他身份需显式 grant（`config.read@<设备>`），入审计。价值：排障免截图（本次 198.18/Clash 排查全靠日志猜）、push 前预检、漂移比对
- **写（推送）**：名册报文扩展 `ConfigPush`：管理设备签名推送 route 规则/出口设置到指定设备；设备收到后**直接调用已有的 ctl 热应用逻辑**（无需新引擎）
- CLI：`nexus config ls --device X`（读，看远端配置与已应用版本）、`nexus route add --device <设备> --set ...`（写，远端变体）
- 存储：`config-pushed.bin`（签名，只读）+ `config-local.toml`（本机覆盖）+ 合并优先级 local > pushed；`config-state.bin` 记应用版本/来源（审计与漂移检测）；`rollback` 复用 N1 LKG
- 分层生效：route 规则 = L0 即时（已有）；VPN bypass/TUN 路由 = L1 重建 VpnService（~1s）；daemon 启动参数 = L2 pending 标注"待重启"
- 安全：仅管理设备可签发；agent 凭据不可触配置；危险变更需设备回执；diff 入审计
- Android（完整支撑，不只是被动接收）：
  - **接收**：daemon 收到 `ConfigPush` 即调用本机已有 ctl 热应用（VPN bypass/route 生效，无需 App 新逻辑）
  - **可见**：App Tab1 展示当前生效的推送配置（来源/版本/时间），与已有的分应用路由显示（R103/R112）合并
  - **提示**：推送到达时通知栏轻提示（可关）；L1 类变更（重建 VPN）前给用户确认选项
  - **离线补拉**：手机离线期间错过的推送，上线（名册同步）后自动补齐，并按 config-state 版本去重
  - **边界**：App 不提供本机覆盖编辑（local overlay），手机侧配置权威始终在管理设备——避免双入口冲突

### A3. 管理身份高可用 + init 恢复流程改进
**背景**：管理设备持有 root_key（全网唯一），挂掉时管理平面冻结（现有成员不受影响，但无法批准/撤销设备、签发凭据、改 Vault 授权）。现有恢复手段：init 时一次性显示恢复码 + `nexus recover`。两个问题：① 一次性闪显是真实 UX 陷阱（没抄下来就永久丢失）；② 把恢复码存进 Vault 的直觉方案**会削弱信任模型**——Vault 是 root_key 保护的系统的一部分，恢复码作为带外根锚放进去后，"单设备失陷"可升级为"全网失陷"（攻陷任一被授权设备 → 读出码 → 成为管理设备）。管理设备现状风险实测：hermes-wb 是租用沙箱，root_key 只在其本地。

**说明**（三部分）：
1. **init 恢复流程改进**：生成恢复码 → 强制抄写校验（用户输入回显确认）→ 提供**可选**"存入 Vault"并明示风险（"单设备失陷可升级为全网失陷"）→ 强制引导带外副本（打印/密码管理器）。替代一次性闪显，不牺牲安全默认
2. **管理身份高可用（正解）**：root_key 分片恢复（2-of-3 Shamir：管理设备 + 两台异地设备各持一分）或名册签名密钥轮换（备用管理设备可签发名册）。设计约束：任何单台设备失陷不能独自重建管理身份；分片不落同一故障域
3. **运行时提醒**：`nexus status` 在管理设备上显示"恢复副本状态"（带外副本确认时间、分片就位数量），把恢复能力纳入可观测
- 优先级：1 是 UX 小改可立即做；2 涉及信任模型是路线图项；3 随 1 顺手
- 参考：本清单 B3 的角色标签落地后，`nexus ls` 应能看出哪台是管理设备、其恢复副本是否就绪

### A4. 规则引擎交叉匹配：App × 域名（按应用内的域名分流）
**背景**：实测场景——"手机 Edge 浏览器里访问 Google 走 racknerd 出口，Edge 其他流量走本地"。检查 v0.3.0 策略结构（`nexus-wire/management.rs` 的 `PolicyConfig`）发现规则是两个**互不交叉的独立维度**：
- `routes`：匹配器只有 `Domain / Cidr / DomainExact`（`nexus-net-core/route.rs::Matcher`），动作 Direct/Reject/Exit/Socks5/Policy/Adaptive——**全局生效，无法限定 App**
- `app_routes`：选择器 `android_package / linux_service`，动作整包路由或 BypassCapture——**整 App 生效，无法限定域名**

实际只能二选一：要么全局域名规则（影响所有 App），要么整 App 规则（Edge 全部流量出口）。"仅 Edge 内的 Google 走出口"无法表达。参考 Clash.Meta 的 `PROCESS-NAME`/包名维度规则与 Surge 的分应用+域名组合。

**说明**：
1. **Matcher 扩展**：`route::Rule` 增加可选的 `app: Option<AppRef>` 字段（`android_package(...)` / `linux_service(...)`），app 维度与域名维度同时匹配才命中——保持"第一条匹配生效"语义不变
2. **评估顺序**：App 维度先于域名维度（先判包名，再判域名），TUN 层在 VpnService 拿到的是 socket 归属 App（Android `ConnectivityManager.getConnectionOwner` / eBPF / `/proc/net` 归属查询，R103/R112 的分应用展示已有同源实现可复用）
3. **推送面**：`app_routes` 动作扩展为可带域名集合的"包内分流"（或在 `routes` 里直接支持 app 限定，二选一，前者对现有热应用引擎改动更小）
4. **UI/CLI**：`nexus route add --app com.microsoft.emmx --domain google.com --via racknerd-1e8245e`；管理 UI 路由页规则行增加"应用"列
5. **兜底规则**：App 内未命中任何交叉规则的流量走该 App 的 `app_routes` 默认动作（整包规则），再兜底全局 routes——三层优先级要写进文档防止歧义

**关联**：E10 多出口分流的选路表达力基础；A2 远程推送的规则 schema 变更需同步预检/回执链路
**验收**：手机上 Edge 访问 google.com 走指定出口，Edge 访问其他域名直连，其他 App 访问 google.com 不受影响

---

## B. 节点与元信息透明化

### B3. 名册增加"物理机器"维度与角色标签
**背景**：实测三次误判均源于元数据不透明——① 198.18.x.x 误判为 Clash fake-ip（实为 Nexus TUN 网段）；② 误判 racknerd 服务器宕机（实为大陆链路抖动）；③ `anchor` 与 `racknerd-1e8245e` 实为同一台机器跑三个 daemon（锚点基建 + 自建 rendezvous + 普通成员），名册上完全看不出。

**说明**：
- 入网登记时采集硬件指纹（machine-id）+ 公网出口 IP，名册携带；`nexus ls` 对同机多节点合并显示或标注"同机"
- 节点角色标签：`管理` / `锚点` / `中继` / `存储设备` / `出口` / `成员`——现有仅 admin/member 两级，不够
- `nexus status` 增加对自身网段/端口占用等自检信息说明（避免 198.18 这类"看起来像别的软件"的困惑）

### B5. 动态中继池 + 内网网关模式
**背景**：中继角色被锁死在锚点（公网+域名+443），普通节点只能"被中继"（`RelayMode::Custom(RelayMap::from(单个url))`，无候选集、无故障切换）。导致：① 批准设备 `unreachable`（两边必须连上同一中继）；② 受限内网里没有出口的设备永远无法入网；③ 公共中继被墙时全网自举失败。用户需求："节点天生可以做中继"+"局域网里只要有一台能连公网，其他设备把它作为 peer 就都联网了（不要求 peer 有公网 IP）"。

**说明**（两半互补）：
1. **公网中继池**：名册广播 `relay-capable` 能力；`RelayMap` 填入全体候选（iroh 原生按 RTT 选 home relay + 故障重选）；选路滞回移植 R108 策略（15% 改善才切换、30s 驻留）。锚点降级为"面向浏览器访客"专用角色，不再是连通性单点
2. **内网网关模式**：`nexus daemon --gateway` = 内嵌 relay+pkarr（`iroh-relay` server 特性已编译）+ 局域网发现（iroh `discovery-local-network`）+ 名册标记"网关"角色；`nexus join --via <网关>` 入网。有出口的 LAN 设备成为气闸，全网流量经它自举
- 安全：relay 服务仅对名册内节点开放（节点身份认证），防公网白嫖；不做 relay 链（只一跳）
- 工作量小：server 能力与本地发现均为 iroh 现成特性

### B6. Peer Transit（同伴转接，mesh 精髓）
**背景**：EasyTier 拓扑自愈：A↔B p2p、B↔C p2p ⇒ A↔C 自动连通（B 自动转发），无需任何显式中继。Nexus/iroh 连接是成对的：`Transport::connect(to)` 端到端拨号，直连失败只找配置里的单 relay；邻居 B 即使与 A、C 都有活连接也不会转发。用户原话："这个对我很有吸引力，目前可以做到吗？"

**说明**：传输层 peer transit——A 连 C 失败（直连+relay 池穷尽）后，向名册内与 C 在线的共同邻居请求转接：
- 新 RPC `TransitDial(target)`：B 收到后 `connect(C)`，把 A-B、B-C 两条流对接
- **端到端加密保持**：A↔C 在管道内用各自 NodeId 密钥重新握手，B 全程只见密文（安全模型与 relay 一致）
- 拨号策略（两阶段）：**建立连接**用固定顺序直连→relay 池→transit（直连毫秒级快速失败，零探测成本拿到默认最优）；**稳态**扩展 R108 自适应算法——后台实测各候选（含 transit）RTT/丢包，明显更优（≥15%）且驻留满 30s 才迁移主路径，当前路径失效立即切换。即 transit 不是永久垫底，进候选池后靠实测竞争
- 跳数限制 ≤2（不做 relay 链，避免延迟倍增、审计断链、故障域耦合）
- 可达性通告（抹平冷启动差距）：名册/邻居连接周期性宣告"我能直达哪些节点"（学 EasyTier 路由传播）；A 提前得知"C 可经 B"后建立连接即并行发起直连+transit，首字节延迟从秒级压到 ~1 RTT
- 审计：转接行为入 B 的 audit（可见元数据不可见内容）
- 选路优先级：直连 → relay 池 → peer transit

**性能对比备注（B6 决策依据）**：peer transit 单包路径 = A 加密→B 解密→B 用户态拷贝→B 加密→C 解密，比 EasyTier 的单进程 TUN 转发多一层 AEAD 加解密 + 一到两次用户态拷贝；**两者都不是零拷贝**（EasyTier TUN 同样走用户态且每跳加密，iroh QUIC 流对接无法零拷贝）。实测量级：多一跳约为额外一次 memcpy + 一次 AEAD（现代 CPU 上 ~µs 级/包），对 SSH/串流（几十 Mbps）无感知瓶颈；代价集中在转接节点的 CPU 与带宽。结论：可接受，收益（拓扑自愈免配置）远大于代价。

### B4. 锚点/中继健康度与链路诊断
**背景**：大陆 ↔ racknerd(192.3.53.155) 链路时通时断（66% 丢包），用户侧只能靠"连不上"猜原因。

**说明**：`nexus doctor`（或 status 增强）输出：各 peer 的最近连接成功率/丢包、当前 rendezvous 可达性、锚点 relay 可达性、DNS 解析（.internal 与 pkarr）测试结果。让"掉线"能定位是链路、中心还是本机问题。

---

## C. 服务与访问类

### C5. 分享链接支持 TCP/UDP 服务（SSH、串流端口）
**背景**：`share create` 仅支持 http 服务 / drive 文件 / 终端只读观看。实测想分享 SSH（`win-xiangcui/ssh`）和 Sunshine 串流端口，无路可走。浏览器天生只说 HTTP/WebSocket：SSH/VNC 有成熟网页客户端（xterm.js+WASM / noVNC），Sunshine/数据库/自定义协议则必须有本地进程递原始 TCP/UDP 包。

**说明**（三档访客体验，统一在"同一份 nexus 二进制 + agent 凭据"上，不新增软件形态）：
1. **纯浏览器档（零下载）**：网页节点扩展——SSH 网页终端（xterm.js+WASM ssh 客户端）、VNC（noVNC）、网页服务；锚点提供 WebSocket→TCP 桥，按分享凭证授权
2. **agent 凭据档（桌面）**：核心能力已存在——`nexus agent issue --grant 'svc.connect@*/sunshine-*'` + `NEXUS_AGENT=<凭证> nexus connect <设备>/<服务> --listen`，访客不入网、最小权限（白名单 grant + TTL + 可 revoke）。剩余工作是**链接页引导**：打开分享链接 → 检测本机有无 nexus → 有则直接显示复制即用的命令（零新增下载）；无则下载同一个安装包（装完即完整 CLI，无重复软件）。可选演进：常驻托盘壳（与 A1 本地 UI 收编）
3. **手机档 = Link 客户端统一架构**：helper 式"下载单文件执行"在 Android 被 W^X 封死、iOS 不可能，手机上不另做 helper——**App 本身就是手机的常驻客户端**（VPN/TUN + 内置转发，进程内完成，不需要 exec）。三平台打包同源：桌面单文件（helper/托盘）、Android App、iOS App，一份核心（中继连接 + 凭证验证 + 端口转发），体验统一为"点链接 → 确认连接该服务 → 凭证进平台隔离存储"
- 安全：分享凭证最小权限（单服务 + TTL + 限次 + revoke），访客只见被分享服务；转接/桥接流量全程端到端加密
- 收益：SSH/VNC/串流/数据库全场景可分享；"临时给外人用"不再需要邀请入网

### C6. Android VPN 的 DNS 劫持与 .internal 全局解析
**背景**：Android App VPN 已 `addDnsServer("198.18.0.2")`，但实测 Moonlight 解析 `win-xiangcui.internal` 报 no address（当时手机节点离线所致，但 DNS 链路未验证过完整闭环）。`.internal` 解析目前只保证跑 nexus CLI 的设备可用。

**说明**：确保 VPN 模式下系统级 DNS 全部走 198.18.0.2，兜底：解析失败时透传上游而非丢弃；App 内增加"解析测试"诊断入口。验收标准：手机任意 App（Moonlight/Termius/浏览器）能直连 `<服务>.<设备>.internal`。

### C8. Android 设备能力发布——插件化 + MCP 暴露（摄像头/麦克风/传感器/剪贴板）
**背景**：手册已有雏形（网页节点可经逐项同意开放浏览器设备的摄像头/麦克风/位置），但 Android App 应作为能力的原生持有者做得更深。用户需求："Android 端支持网页网关的功能，比如共享摄像头、传感器、麦克风"，并提议做成**插件**（对照 GitHub 的 Android MCP 项目——把设备能力包成 MCP tools 给 AI agent 用；但那些项目靠裸 ADB/无鉴权局域网，我们的身份/授权/隧道全是内建优势）。

**说明**（双层插件架构，同一能力两种出口、一份授权）：
- **① 设备端插件（App 内）**：`CapabilityProvider` 接口（Rust trait + JNI 注册）。内置插件：sensors / camera / mic / clipboard；后续可社区扩展：通知读取、OCR、通讯录、短信（验证码自动取回）等。每插件自带权限声明与 UI 描述；App 核心只含接口+授权框架，能力按需启用（学 Termux:API 插件模型）
- **② 网络暴露层（一份授权两种出口）**：
  - a. nexus 服务形态：`cam.<手机>.internal`（程序/浏览器消费），传输走 RPC 流（端到端加密，不经锚点）
  - b. **MCP 工具形态**：`device_camera_snap` / `device_sensors_read` / `device_clipboard_get` —— 走现成 nexus mcp + agent 凭据 grant，**能力直接成为 AI agent 可调用的工具**（如 Hermes"看一眼冰箱"→ agent 拍照返回）。授权零新增：cap grant + TTL + 审计
- **四层安全模型**（授权框架核心内置，不可插件化）：
  1. Android 系统权限；App 须前台服务运行（Android 14 强制 = 能力在线开关）
  2. Nexus 授权：写入名册签名（`cap.camera@<设备>` grant 模型）
  3. 逐次同意三档：每次弹窗（敏感默认）/会话记住/永久；访问实时显示（Android 隐私指示器 + App 内日志）
  4. 审计：谁/何时/什么能力/哪条连接，与 Vault 审计同级
- **生命周期**：能力随前台服务启停；App 被杀自动下线；名册显示"能力离线"
- **UI**：并入 A1 WebView 架构——"我的设备能力"页：插件列表、授权矩阵、实时指示、审计入口
- **实施顺序**：sensors 插件 → MCP 暴露（先打通"agent 调用设备能力"闭环）→ camera 快照 → mic → clipboard → 第三方插件接口开放
- **Android agent 宿主形态**（统一架构）：Android 上"起 agent 程序"的合法路径是**App 内嵌**——agent 代码打进 APK（W^X 只禁运行时下载执行，不禁 APK 自带代码），App = daemon（设备身份）+ agent 宿主（agent 凭据，Android Keystore 加密存储）。App 内组件/插件以凭据连接其他设备，与 PC 的 agent 程序（库内嵌 nexus-runtime）、CLI 三者共用同一 RPC 通道与 grant 模型。Termux 是当前跑第三方 agent 的替代路径。远期：App 作为本地 broker（localhost 接口/intent）让第三方 App 间接用网——即"Nexus 做成 Android 平台服务"

### C7. Android App 终端会话 UI（补 M3.6）
**背景**：Android 网络层支持终端会话（libnexus 核心完整），但 App 无 UI，用户原话"发布服务里面只有 http 没看到终端"。手机想看/管设备必须装 Termux。

**说明**：App 增加终端标签页（Xterm.js WebView 或 JNI pty + 终端视图），连接 `nexus ssh` 同款会话；配合 A1 的本地 UI 一起做。

---

## D. 稳定性与运维

### D8. daemon 保活（管理设备自愈）
**背景**：沙箱管理设备 daemon 曾被 SIGTERM 回收（exit 143）导致全网"群龙无首"片刻；用户多次感知"总是掉线"。

**说明**：提供 `nexus service install`（Linux systemd unit / Windows 计划任务或服务 / Android 前台服务保活），默认安装即自愈重启；`nexus status` 显示守护方式。

### D9. 掉线根因：手机 VPN 被系统杀死
**背景**：手机节点多次从名册消失（online:false），掉线主因是 Android 省电杀后台 + VPN 进程被回收。

**说明**：App 检测自身被电池优化命中时，引导用户加白名单（首启弹一次说明）；VPN 断线自动重连 + 断连通知（通知栏常驻为 foreground service 已有，确认保活策略）。

---

## E. 已讨论暂缓/待决策

### E10. 多出口分流（升级原"出口节点实战"）
**背景**：racknerd 可访问外网（google 200 已验证），`nexus exit on` + 路由 `--via` 可让全网设备经它出网。用户拍板"先不动"（大陆合规风险）。同时用户提出新场景：**家里 WiFi 慢时，把 PC 的一部分流量分给手机的蜂窝**——引出"多出口分流"的完整形态。

**方案澄清（两种"提速"的本质区别）**：
- **分流（可行 ✅）**：按规则把 PC 部分流量走手机蜂窝、其余走 WiFi——路由问题，Nexus 架构可承载
- **汇聚（不现实 ❌）**：单连接叠加双路径带宽——需 MPTCP/QUIC multipath 两端支持，Android 内核基本无 MPTCP，协议层硬约束，不做

**实现基础（三块，两块已存在）**：
1. 手机已是完整节点；Android `VpnService.setUnderlyingNetworks()` 可指定"转发的流量走蜂窝"，手机自身流量继续走 WiFi——关键技术点，系统原生支持。**唯一的新代码**：App 的 exit 模式区分"自己的流量"与"替别人转发的流量"的底层网络选择
2. PC 侧已有 exit/route 框架：`nexus route add --via 23078rkd5c`（R108 自适应选路自动在"WiFi 直连"与"经手机蜂窝"间实测择优）
3. 出口节点声明：手机在名册里标记"cellular-exit 可用 + 流量套餐余量"，管理设备推送路由时可视情况选择

**实际效果预期（诚实版）**：
- ✅ 有效：多连接应用（BT/下载器/视频分段/多标签）分流后总体验明显提升
- ❌ 无效：单连接大文件下载、单线程测速——不会变快
- ⚠️ 代价：蜂窝流量消耗、手机发热耗电；蜂窝延迟高于宽带，交互式应用（游戏/会议）不分给蜂窝（R108 自适应会自动避开慢路径）

**实施顺序**：racknerd 海外出口（E10 原内容，等合规时机）→ 手机蜂窝出口（App exit 模式 + underlying networks）→ 多出口自适应统一到 R108
**关联**：R108 自适应选路（已实现）是分流体验的核心——多出口只是给它增加候选池

### E11. 大陆访客侧分享链接可达性
**背景**：bewith.link（锚点）被 GFW SNI 阻断，分享链接/网页节点大陆直连不可用；但 racknerd 上已有自建 relay+pkarr（127.0.0.1:3340），存在"换锚点域名/换 IP"解法。待用户提供新域名后部署。

### E12. EasyTier 中心冗余（已实施）
**背景**：原中心 192.3.53.155:11010 大陆链路不稳曾致全网离线。
**现状**：已改为双中心（腾讯 VPS :18080 + racknerd :11010），全网 12 台恢复。此条关闭。

---

## 附：实测验证过的能力基线（不需要再做）
组网 7 节点（直连 2ms～中继 1.9s）、exec、`nexus ssh --session` 常驻会话、publish（tcp/http/udp）、统一入口 `<svc>.<node>.internal`、share（http）、drive 版本化、Vault 按条目授权+审计、agent 凭据+MCP 20 工具、Android 推文件、Windows 一键部署（计划任务）。
