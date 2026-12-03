# 远程管理增强：单条规则快捷命令、Android 策略到达提示、启动参数可观测（R152 / R153 / R154）

来源：[实测需求收集](../requirements-from-field-testing.md) A2 的三项剩余缺口。基础是 R124（远程诊断）与 R125（版本化策略下发），
见 [跨平台节点管理需求](remote-node-management.md)。三项都**不改变** R125 的权威模型：目标设备主权、细粒度 scope 授权、
单一版本化快照 `active_revision`、预检 → 签名发布 → 目标复检的事务。

## 模型

### R152 单条规则快捷命令（只在管理端 CLI，不改协议）

`nexus manage rule …` / `nexus manage rollback` 是对 R125 事务的**客户端组合**，不新增节点间请求：

```
读取快照  GetPolicy{previous:false}            → active_revision = N, config
合并候选  candidate = config，只改 routes（加一条 / 删一条）；rollback 取 GetPolicy{previous:true}.config
预检      PreviewPolicy{expected_revision: N, candidate}   （目标检查版本、出口引用、接管范围，返回 activation / 警告）
显示差异  人看的差异 + 预检结论；没有 --yes 时到此为止，什么都不提交
提交      --yes：ManagedApply（本机签名发布，操作 ID 由「目标 + 预检 + 候选」派生，重试幂等）
```

- 语法沿用 `nexus route add/rm/ls`：
  - `nexus manage rule ls <设备>`：目标当前生效版本与路由规则（序号从 1 开始，与 `route ls` 相同）。
  - `nexus manage rule add <设备> (--domain D | --domain-exact D | --cidr C) (--reject | --direct | --via 设备 [--adaptive] | --socks5 主机:端口 | --policy 名字) [--at 序号] [--yes] [--expect-revision N]`
  - `nexus manage rule rm <设备> <序号 | 匹配> [--yes] [--expect-revision N]`：匹配写法与 `rule ls` 显示的一致（`example.com`、`exact:example.com`、`10.0.0.0/8`）。
  - `nexus manage rollback <设备> [--yes] [--expect-revision N]`：把上一版快照作为一次新的发布（版本号继续增加），与 R125 的回滚语义相同。
  - 都支持 `nexus manage --json …`（或末尾 `--json`）给脚本用；文本输出给人看。
- **只改 routes**：`dns_rules`、`exit_policies`、`app_routes` 原样带回，`app_routes: null`（保留平台原有分配）不会被改写成 `[]`。
- **并发**：预检带读取时的版本 N；目标版本已变化时目标拒绝预检/提交，CLI 以退出码 106、错误 `stale_revision` 说明“目标配置在你读取后被改过，什么都没提交，请重新运行”。
  两步操作（先看预览再提交）用 `--expect-revision N`：读取到的版本不是 N 就拒绝，避免第二次运行时在**别人改过的**新快照上提交一份没看过的差异。
  预览输出直接给出带 `--yes --expect-revision N` 的下一步。
- **不绕过检查**：`--yes` 只是“预检通过后继续提交”；预检失败（出口不存在、规则过多、版本过期、未授权）照样失败，什么都不提交。
  需要扩大 Android VPN 接管范围时（`activation = vpn_rebuild`），提交结果是 `awaiting_local_confirmation`，CLI 提示要在目标本机确认。
- **规则遮蔽提示**：路由规则第一条命中生效。新规则会被前面更宽或相同的规则遮蔽时，预览给出警告并提示用 `--at <序号>` 放到前面；
  不自动改顺序。
- **离线目标**：快捷命令需要目标在线（要预检）。离线排队沿用 `manage preview/apply --queue`。
- **找不到 / 有歧义**：`rule rm` 的序号越界、匹配不到或匹配到多条时以 107 失败并列出候选序号，什么都不读写。
- 授权：读取需要 `read-policy`，预检/提交需要 `write-policy`（沿用 R125 scope，没有新的权限）。

### R153 Android 策略到达轻提示与生效版本显示（本机控制请求，不改协议）

新增本机控制请求 `CtlRequest::ManagedPolicyStatus` → `CtlResponse::ManagedPolicyStatus(PolicyStatus)`（本机控制通道，不进节点间协议）：

- `PolicyStatus { active_revision, source, pending }`
  - `source`：`default`（版本 0，从未下发或修改过）、`local`（本机修改，例如 `route add`、本机规则导入）、
    `remote { publisher, name, operation_id }`（由已授权的管理设备发布并已生效；名字取本机名册，查不到时为空）。
    判定：当前版本恰好等于某条“已生效”回执的 `active_revision` 时是那台管理设备，否则是本机修改。不改持久化格式。
  - `pending`：等待本机确认的 VPN 接管变更（同 `ManagedPolicyPending`）。
- CLI：`nexus manage status`（本机）显示上面三项，Linux 目标也能看到“谁在什么版本改了我”。
- Android 纯逻辑（`crates/nexus-android/src/policy_notice.rs`，单测）：输入 `PolicyStatus`、上次的提示记忆、开关，输出
  - `banner`：首页与应用分流页统一显示的一行“联网策略：版本 N · 来源 …”，有待确认时附加提示；
  - `notify`：要发的通知（`key`、标题、正文、点开去哪：`confirm` 进管理页的本机确认区，`home` 回首页）；
  - `cancel`：要撤掉的通知；`memory`：Java 原样保存、下次带回。
  - 规则：第一次轮询只记基线不提示（不为旧版本补发通知）；远程发布生效且版本变化 → 一条“策略已更新”（低打扰，自动消失）；
    出现待确认 → 一条“需要你确认”（常驻到处理完）；待确认消失 → 撤掉；本机修改不提示；开关关掉时不发新通知并撤掉已有通知，但横幅照常显示。
- Java 外壳保持薄：`PolicyNotifier` 在 VPN 运行时每 5 秒调 `nativePolicyNotice`，按结果发/撤通知；首页卡片和应用分流页显示 `banner`；
  首页有“策略到达提醒”开关（写数据目录里的小文件，默认开）；“需要你确认”通知点开 `ManagementActivity`（`#confirm`），管理页直接打开本机确认区。

### R154 L2 启动参数可观测（改协议 19.14）

R124 只读状态新增视图 `StateView::Runtime` → `ManagedState::Runtime { observed_at, launch, unavailable }`：

- `launch: Option<DaemonLaunch>`：
  - `started_at`、`version`（运行中的软件版本）、`supervisor`（`systemd-user` / `systemd-system` / `launchd` / `schtasks` / `none`，R146）；
  - `params: Vec<LaunchParam{key, value}>`：启动参数摘要，键固定为 `name`、`local_only`、`relay`、`relay_only`、`discovery`、`rendezvous`、
    `serve_relay`、`gateway`、`proxy`、`tun`、`tun_net`、`anchor`、`host_group`、`agent_socket`、`managed_services`（没给的显示默认值/“关闭”）。
    用字符串键值而不是固定结构：以后加参数不需要再改协议。
  - **脱敏**：URL 去掉用户名密码（`***@`）、查询串与片段（`?…`）；`acme_contact` 只显示“已设置”；证书私钥路径只显示“已设置”。
  - `pending_restart: Vec<PendingRestart{kind, detail, next_step}>`：“待重启生效”标记：
    - `supervisor_args`：R146 安装记录（`autostart.json`）里的常驻程序参数与运行中的不同（按同一摘要比较，列出不同的键），下一步给出重启服务的命令；
    - `binary_replaced`：运行中的可执行文件已被替换（Linux `/proc/self/exe` 显示 `(deleted)`，例如升级后没重启）。
- `unavailable`：没有启动参数时的原因（例如 Android 应用内运行、嵌入式运行时），不伪造。
- 授权：`read-diagnostics`（参数里有监听地址、自建服务地址），与连接、日志同级；`read-state` 不够。
- 只观测：不提供远程改启动参数，也不混入 `PolicyConfig` 热更新事务；要改仍在目标本机 `nexus daemon install … <新参数>`（R146，参数变了会更新定义并重启）。
- 本机也能看：`nexus manage state . --view runtime`。

**协议取舍**：远端读取启动参数必须经节点间编码，现有 R124 结构里没有可承载的字段（postcard 不能给已有结构加字段），
所以在 `StateView` 与 `ManagedState` **末尾**各加一个变体，`WIRE_MINOR` 升到 14（19.13 留给并行的 A4）。它们是嵌套在 `Request::Managed` /
`Response::Managed` 里的枚举，网页节点同样编译（`StateView`/`ManagedState` 前面没有被 cfg 掉的变体，序号不错位）。
旧目标解不出新视图，回应 `UnsupportedVersion`，CLI 显示“对方版本较旧”。R152 与 R153 都没有改协议。

## 功能点

| 编号 | Given | When | Then |
| --- | --- | --- | --- |
| FP-R152-01 | 管理设备有目标的 read/write-policy 授权 | `manage rule add <目标> --domain x --reject`（不带 `--yes`） | 显示目标版本 N、差异（`+ 序号 匹配 动作`）与预检结论；目标版本不变 |
| FP-R152-02 | 同上 | 加 `--yes` | 目标版本 N+1，规则在末尾（或 `--at` 位置）；其他字段（DNS、出口策略、`app_routes`）原样 |
| FP-R152-03 | 同上 | 相同命令重试 | 已有完全相同的规则时不提交（“没有改动”），版本不再增加 |
| FP-R152-04 | 读取后目标被本机改过 | `--yes --expect-revision N` | 106 `stale_revision`，目标配置不变 |
| FP-R152-05 | 目标有规则 | `rule rm <目标> <序号或匹配> --yes`；不存在 / 有歧义的匹配 | 删掉那条；不存在或歧义时 107 并列出候选，什么都不提交 |
| FP-R152-06 | 已有一次快捷提交 | `manage rollback <目标> --yes` | 新版本 = 上一版配置，版本号继续增加 |
| FP-R152-07 | 没有 write-policy | `rule add … --yes` | 105 拒绝，目标配置不变；只读 `rule ls` 需要 read-policy |
| FP-R152-08 | 新规则被前面的规则遮蔽 | `rule add`（预览） | 预览给出遮蔽警告与 `--at` 提示 |
| FP-R153-01 | 目标从未修改 / 本机修改 / 远程发布生效 | `manage status`（目标本机） | `source` 分别为 `default` / `local` / `remote`（带管理设备名与操作 ID） |
| FP-R153-02 | 提示记忆为空 | 第一次轮询 | 只记基线，不发通知 |
| FP-R153-03 | 远程发布生效、版本变化 | 轮询 | 一条“策略已更新”通知（点开回首页）；本机修改不提示 |
| FP-R153-04 | 出现 / 消失待确认 | 轮询 | 发“需要你确认”（点开管理页确认区）/ 撤掉 |
| FP-R153-05 | 开关关闭 | 轮询 | 不发新通知、撤掉已有的；横幅照常 |
| FP-R154-01 | 真实常驻程序 | `manage state <目标> --view runtime` | 参数摘要含 relay/rendezvous/tun/proxy/anchor/discovery 等键；URL 里的口令、查询串被脱敏 |
| FP-R154-02 | `autostart.json` 的参数与运行中的不同 | 同上 | `pending_restart` 含 `supervisor_args`，列出不同的键与重启命令 |
| FP-R154-03 | 只有 read-state | 同上 | 105 拒绝 |
| FP-R154-04 | 仿真/嵌入式运行时没有启动参数 | 同上 | `launch` 为空，`unavailable` 写明原因 |

## 测试方式

- `crates/nexus-cli/tests/managed_node_enhancements.rs`（`scenario!`，sim + real）：FP-R152-01..08、FP-R153-01、FP-R154-01..04。
- `crates/nexus-cli/src/launch.rs` 单测：参数摘要、脱敏、待重启比较（含 `autostart.json` 的完整参数格式）。
- `crates/nexus-cli/src/managed_cli.rs` 单测：差异计算、序号/匹配解析。
- `apps/nexus-management/tests/policy-confirm.test.mjs`（Chromium）：`#confirm` 直达本机确认区、发布者名字、批准后来源更新。
- `crates/nexus-android/src/policy_notice.rs` 单测：FP-R153-02..05 与文案。
- `crates/nexus-wire/tests/compat.rs`：新增 19.14 样例（`NEXUS_BLESS=1` 生成 `fixtures/19.14.txt`）。
- Android 外壳（通知、开关、横幅、`#confirm` 跳转）：`NOT_RUN`，redroid 回归命令见下文“产品验收”。

## 边界

- 快捷命令只编辑 `routes`；DNS 规则、出口策略、按应用分流仍用 `manage preview/apply` 的完整 JSON 或管理页。
- `--at` 只决定新规则的位置，不会自动重排或合并已有规则。
- R153 的通知只在 VPN（即核心）运行时轮询；VPN 停止时远程策略本来也到不了。来源判定只认“当前版本恰是某条已生效回执”，
  回执超过 128 条被淘汰后会显示为本机修改（保守，不会冒充远程）。
- R154 只读：远程不能改启动参数；Android 没有命令行参数，显示 `unavailable`。`binary_replaced` 只在 Linux 判定。

## 产品验收

2026-12-03，同一台 Linux 主机上两个真实常驻程序（`daemon --local-only`，数据目录 laptop / home），laptop 建网、home 入网，
以用户身份走：未授权尝试 → home 授权 → `rule ls` → `rule add` 预览 → `--yes --expect-revision` 提交 → 重复提交 → 目标本机 `manage status`
→ 目标本机 `route add` 后用旧版本提交 → `rule rm` → `rollback` 预览/提交 → `manage state home --view runtime`（再伪造一份参数不同的 `autostart.json`）。

### 第一轮意见与修复

| # | 现象（第一轮实测） | 修复 |
| --- | --- | --- |
| 1 | 未授权时只有 `本机未向该设备授予管理权限`，在 laptop 上看像是说 laptop 自己，不知道去哪授权 | `denied` 时补一句在 home 上要运行的完整命令：`nexus manage grant laptop --scope read-policy --scope write-policy`（本机名取自本机状态） |
| 2 | `--via nosuch` 只报 `不认识节点 nosuch`（103），容易误以为目标 home 不存在 | 预检失败统一加前缀 `home 预检没通过，什么都没提交：…` |
| 3 | 遮蔽警告出现两遍（本机审计 + 目标预检各一条） | 目标的警告与本机已有的同一句重复时只留一份 |
| 4 | 回滚成功后没说明回滚本身也是新版本，用户可能以为再回滚会回到更早 | 回滚结果加“再运行一次 rollback 会撤销这次回滚” |
| 5 | `--view runtime` 文本里启动时间是 Unix 毫秒；中文标签对不齐；`disabled` 没翻译 | 改为“已运行 N 分钟/小时”；按显示宽度对齐；`disabled` 显示“关闭” |
| 6 | `--local-only` 的节点显示“中继 默认 / 地址发现 默认”，与实际（都不用）不符 | `local_only` 时 `relay`、`discovery` 如实为 `off` |
| 7 | 守护方式 `none` 用户看不懂 | 显示“无（不受系统服务管理，见 nexus daemon install）” |
| 8 | 同一条规则重复运行 `--yes` 会再追加一条被遮蔽的重复规则（易误用：重试/脚本重跑） | 已有完全相同的规则时不提交，显示“已有相同的规则（第 K 条），没有改动”，幂等 |

已确认无需改动：预览不改目标版本；`--expect-revision` 过期时 106 `stale_revision`，说明“读取（版本 1）之后被改过，现在是 2，什么都没有提交”；
`rule rm` 找不到时列出现有规则；目标本机 `manage status` 显示“版本 N · 管理设备 laptop 远程发布”与操作 ID，本机 `route add` 后变为“本机修改”；
待重启列出不同的键（`tun: 运行中 off → 服务定义 nx0`）与 `systemctl --user restart nexus.service`。

### 第二轮（修复后重走同一路径）

```
$ nexus manage rule add home --domain x.example --reject --yes        # 未授权
{"error":"denied","message":"home 拒绝了（本机未向该设备授予管理权限）。要让这台设备读取和修改 home 的规则，请在 home 上运行：nexus manage grant laptop --scope read-policy --scope write-policy"}
$ nexus manage rule add home --domain jp.example --via nosuch
{"error":"unknown_node","message":"home 预检没通过，什么都没提交：不认识节点 nosuch"}
$ nexus manage rule add home --domain www.ads.example --direct
目标 home · 基础版本 1
变更（路由规则）：
  +  2  www.ads.example                  直连
预检：热更新，不需要重建 VPN；生效时会断开违反新规则的已有连接
警告：第 2 条规则（www.ads.example）被第 1 条（ads.example）完全遮蔽，永不可达；新规则不会生效，可加 --at 1 放到它前面，或先删掉第 1 条
未提交。确认无误后加上 --yes --expect-revision 1 重新运行这条命令
$ nexus manage rollback home --yes
…
已生效：home 现在是版本 2（操作 6b72e959…）
回滚本身也是一个新版本：再运行一次 rollback 会撤销这次回滚
$ nexus manage state home --view runtime
home 的常驻程序：版本 0.5.0 · 守护方式 无（不受系统服务管理，见 nexus daemon install） · 已运行 不到 1 分钟
启动参数（敏感值已脱敏）：
  名字             home
  只用本机回环     是
  中继             关闭
  地址发现         关闭
  碰头服务         关闭
  …
待重启生效：系统级保活（systemd-user）定义的参数与运行中的不同，下次由服务启动时生效：rendezvous: 运行中 disabled → 服务定义 default；tun: 运行中 off → 服务定义 nx0；tun_net: 运行中 off → 服务定义 198.18.0.0/16
  下一步（在 home 上）：systemctl --user restart nexus.service
```

### Android 走查（代码与文案层面，外壳 `NOT_RUN`）

- 远程发布生效：通知“联网策略已更新到版本 N / 由管理设备 laptop 下发，已经生效，不需要你操作。点开可在首页查看。”可划掉，点开回首页；首页 VPN 卡片与应用分流页第一行同一句横幅。
- 需要确认：通知“需要你确认：扩大 VPN 接管范围 / laptop 想让 Nexus VPN 接管更多应用。批准后 VPN 会重建，正在进行的连接可能短暂中断；不批准则保持现状。点开查看并确认。”常驻，
  点开进入管理页 `#confirm`：直接显示“本机 VPN 确认”（当前生效版本与来源、发布节点名字、批准/拒绝），处理后通知撤掉、横幅更新。管理页 Chromium 用例覆盖。
- 意见与处理：(a) 发布节点原来只显示 64 位十六进制标识 → 改为名册名字加短标识；(b) 第一次启动不应把旧版本当新消息 → 第一次轮询只记基线（待确认除外，它确实在等人处理）；
  (c) 关闭提醒后仍要能发现待确认 → 横幅照常显示“laptop 请求扩大 VPN 接管范围，等你确认”；(d) VPN 停止后待确认通知撤掉（停了也无法在本机执行），横幅改为“VPN 未启动时不接收远程下发”。
- 剩余易误用点：关掉“策略到达提醒”也关掉了“需要你确认”的通知（只剩横幅）；`manage status --json` 之外的其他 `manage` 视图仍以 JSON 输出。
- redroid 回归（未运行）：
  `python3 tools/android_remote_management_e2e.py --confirm-capture …`（参数同 R125 的 redroid 用例；本次新增断言：待确认时 `manage status` 带发布者名字、`dumpsys notification` 里出现 `policy-confirm`，批准后来源为 `remote` 且通知撤掉）。
