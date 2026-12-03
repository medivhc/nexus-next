# 应用 × 域名交叉规则与四层优先级（R150 / R151）

来源：[实测需求收集](../requirements-from-field-testing.md) A4。典型诉求：**手机浏览器访问特定域名走指定出口，浏览器的其他流量直连，
其他 App 访问同一域名不受影响，且全局拒绝 / R107 出口约束仍然生效。** 以前 `routes` 只能全局按域名/地址段分流，
`app_routes` 只能整应用指定动作（R112/R125），两者不能交叉。

## 模型

### 交叉规则 `AppDomainRule`

```text
AppDomainRule { selector: AppSelector, matcher: Matcher, outbound: Outbound }
```

- `selector`：Android 包名（`AndroidPackage`）或 Linux 受管服务（`LinuxService`，systemd 单元名，`*.service`）。
- `matcher`：与全局规则相同（`Domain` 域名及子域、`DomainExact` 精确域名、`Cidr` 地址段）。
- `outbound`：与全局规则相同（直连、拒绝、经出口设备、上游 SOCKS5、出口策略、自适应）。
- 存放在 `PolicyConfig.app_domain_routes`（按顺序，第一条匹配的生效）；**不给 `route::Rule` / `route::Matcher` 加字段**。

### 四层优先级（从高到低）

| 层 | 内容 | 说明 |
| --- | --- | --- |
| 1 | `.internal` 服务名字；全局规则里**第一条匹配**的是「拒绝」或「出口策略」（R107 固定出口/地域） | 硬约束，应用规则不能绕过 |
| 2 | 该应用的交叉规则 | 同一应用内第一条匹配的生效 |
| 3 | 该应用的整应用动作 | 受管 `app_routes`；没有受管配置时是 Android 本机按应用出口（R112） |
| 4 | 其余全局规则 → 默认公网出站（R142） | 与没有应用归属时完全相同 |

纯逻辑在 `nexus_net_core::app_route::decide_layered`；运行时 `managed_route_layer` 在识别出应用后调用它，
TCP、UDP、已建立连接的策略复核（`policy_flow_permitted`）与 `route explain --app` 共用这一个判定。

fail-closed 边界不变：被接管（Android 全量 VPN、Linux 受管服务的独立网络命名空间）但**认不出归属**的连接，
只要配置了 `app_routes` 或交叉规则，一律拒绝；`FullCapture`（未按应用分类的全量接管）同样拒绝。
没有接管的流量（Linux 本机的 FakeIP 网卡、显式 SOCKS5/HTTP 代理）没有应用归属，只走第 1、4 层——交叉规则不会改变“其他应用”的行为。

### 平台与 DNS 前提（验收边界）

- **Android**：依赖 Android 10+ `ConnectivityManager.getConnectionOwnerUid`（R112）。有交叉规则的包和整应用出口一样要按应用接管（全量 VPN、不绕过），
  首次下发需要 VPN 重建与设备所有者确认（R125）。未知 UID、共享 UID 冲突仍拒绝。
- **Linux**：应用 = `daemon --managed-service UNIT.service=/run/netns/<名字>` 登记的受管服务（独占网络命名空间），本机其他进程不受影响。
- **域名匹配依赖系统 DNS 经 `198.18.0.2` 拿到 FakeIP**（只对 A 记录分配，AAAA 返回空）；接管模式下 853 端口（DoT）被阻断。
  **浏览器自己开启内置 DoH（HTTPS/443）时，域名不会经过 `198.18.0.2`，Nexus 只能看到目标 IP，域名交叉规则命中不了**，
  只能退回地址段规则或在浏览器里关闭“安全 DNS”。这一条写进手册与验收结论。

### 编码与兼容（协议 19.13）

- `PolicyConfig` 是 postcard 位置编码且后面还跟着签名等字段，不能追加第五个字段。节点间编码把 `app_routes` 的位置换成三选一：
  `0`（无，同 `Option::None`）/ `1`（有整应用规则，同 `Some`）/ `2`（同时带整应用规则与交叉规则）。
  没有交叉规则时编码与 19.12 **逐字节相同**；有交叉规则时旧版本解码失败，回应「X 的版本较旧……请升级 X」，**不会悄悄丢掉规则**。
  JSON（`nexus manage policy`、管理界面）里是普通的第五个字段 `app_domain_routes`，缺省为空。
- 能力声明（R125）：`PolicyField::AppDomainRoutes`。目标有按应用接管能力，且**请求方协议 ≥ 19.13** 时才声明
  （19.12 及更早的管理节点解不了新变体，否则连整份能力都读不出来）。
- 管理节点预检（`PreviewPolicy`）带交叉规则时先读目标能力；没有声明时拒绝并说明是哪台设备、要升级还是要先启用按应用接管。
- `WIRE_MINOR = 13`，compat 样例 `request.managed_preview_app_domain`、`response.managed_capabilities_app_domain`（`fixtures/19.13.txt`）。

### 本机入口

- `nexus route app add <应用> (--domain|--domain-exact|--cidr) <值> (--direct|--reject|--via 设备|--socks5 主机:端口|--policy 策略)`
- `nexus route app ls`（`captured` 表示本机此刻是否接管该应用）、`nexus route app rm <编号>`
- `nexus route explain <主机:端口> [--app <应用>]`：文本给出「第 N 层：…」，`--json` 增加 `layer`（1–4）、`layer_name`、`app`、`app_rule`。
- `nexus route audit`：全局审计之后接上交叉规则审计（R151，种类 `app_duplicate` / `app_shadowed` / `app_masked_by_global` / `app_partially_masked`，
  编号是 `route app ls` 的编号）。
- MCP `nexus_route_explain` 增加可选参数 `app`。
- 本机 CLI 只接受本平台的选择器（Linux 上只认 `*.service`）；Android 手机上的应用用管理设备远程下发 `app_domain_routes`。
- 管理界面：本机规则列表改为表格并加“应用”列（全局规则显示“所有应用”，未接管的应用标注“暂不生效”），可添加/删除应用规则；
  远程联网策略的“应用或受管服务”编辑器增加“只对这些目标”，目标声明了能力时才可用。
- 连接记录（R106/R120）：命中交叉规则时 `decision_reason = app_domain_rule`、`matched_rule_kind = app_domain`，`matched_rule_id` 是 `route app ls` 的编号。

## 功能点

### R150 交叉规则与四层优先级

- **FP-R150-01** Given 浏览器 B 有交叉规则 `example.com → 经 home`，When B 访问 `www.example.com:443`，Then 经 home 出去（第 2 层）。
- **FP-R150-02** Given 同上且 B 的整应用动作是直连，When B 访问 `other.test`，Then 直连（第 3 层），不受全局 `other.test → office` 影响。
- **FP-R150-03** Given 同上，When 另一个应用 C（或没有归属的本机流量）访问 `www.example.com`，Then 按全局规则/默认出站（第 4 层），不经 home。
- **FP-R150-04** Given 全局 `blocked.example.com → 拒绝`、`jp.example.com → 出口策略 jp-only`，When B 访问它们，Then 拒绝 / 按策略（第 1 层），交叉规则不能绕过；`.internal` 同样是第 1 层。
- **FP-R150-05** Given 配置了交叉规则，When 被接管的连接认不出应用（`app_id` 为空）或是未分类的全量接管，Then 拒绝。
- **FP-R150-06** Given 本机 CLI，When `route app add/ls/rm`，Then 规则按编号增删、`ls --json` 带 `captured`；未接管的应用给出“暂不生效”提示；非本平台选择器、不合法的应用名、不存在的出口策略报错并给下一步；没有 `--json` 时错误是一行“错误：说明”，`--json` 时是结构化 JSON。
- **FP-R150-07** When `route explain <目标> --app <应用>`，Then 说明命中的规则与第几层（文本与 JSON 的 `layer`），与实际转发判定一致。
- **FP-R150-08** Given 不带交叉规则的策略，Then 编码与 19.12 逐字节相同；带交叉规则时旧版本解码失败；JSON 缺省字段兼容旧文件。
- **FP-R150-09** Given 目标没有声明 `app_domain_routes` 能力（旧版本或未启用按应用接管），When 管理节点预检带交叉规则的策略，Then 拒绝并说明升级哪台设备 / 先启用接管；19.12 的管理节点读能力时不会收到新变体。
- **FP-R150-10** Given 远程下发交叉规则，Then 目标按整应用规则同样的方式校验接管能力（Linux 受管服务入口在运行；Android 包要全量接管，否则 VPN 重建需确认），Android 包进入接管名单。
- **FP-R150-11** Given 本机改动过交叉规则（`route app add/rm`）或导入过全局规则，When `route rollback`，Then 全局规则与交叉规则一起回到改动前的快照；旧版本存下的快照按“没有交叉规则”读取。

### R151 交叉规则的审计与管理界面

- **FP-R151-01** 同一应用内与前序交叉规则重复 / 被更宽的前序规则遮蔽 → `app_duplicate` / `app_shadowed`；不同应用的同一域名不算。
- **FP-R151-02** 第一条与它相交的全局规则完全覆盖它且是拒绝/出口策略 → `app_masked_by_global`（永不生效）；
  相交的硬约束只挡住一部分，或前面有普通规则先接住一部分 → `app_partially_masked`。全局普通规则完全覆盖时不报。
- **FP-R151-03** `route audit`、`route app add` 的提示、`PreviewPolicy` 的 warnings 都带这些问题。
- **FP-R151-04** 管理页本机规则列表有“应用”列，可添加（预览→确认）、删除（核对显示的那条，变化时拒绝）应用规则；远程策略编辑器能加交叉规则。

## 测试方式

| 层 | 位置 | 内容 |
| --- | --- | --- |
| 纯逻辑 | `crates/nexus-net-core/src/app_route.rs` | 四层顺序、第一条匹配、审计的各种遮蔽 |
| 编码 | `crates/nexus-wire/src/management.rs` 单测、`tests/compat.rs` + `fixtures/19.13.txt` | 与 19.12 逐字节相同、旧解码器拒绝、选择器解析 |
| 运行时 | `crates/nexus-runtime/src/tests/app_domain.rs` | 决策链（含 fail-closed）、TUN 上实际 TCP 连接经出口/直连/拒绝及连接记录、远程预检的接管校验与告警、能力声明按请求方次版本 |
| 管理节点 | `crates/nexus-runtime/src/node_management.rs` 单测 | 能力缺失时的拒绝文案 |
| 端到端 | `crates/nexus-cli/tests/app_domain_rules.rs`（`scenario!`，sim/real 双跑） | CLI add/ls/rm/explain --app/audit 与 JSON 字段，错误与提示 |
| 界面 | `apps/nexus-management/tests/ui.test.mjs` | 规则表格的“应用”列、添加与删除应用规则 |

## 边界

- 真实 Linux netns 受管服务（需要 `ip` 与 CAP_NET_ADMIN）与 Android 真机/模拟器上的按 UID 实际连接没有在本次跑（`NOT_RUN` / `BLOCKED(real-device)`）；
  实际连接由运行时测试在内存传输上验证（TUN 入口 → 出口节点 / 直连 / 拒绝）。
- 浏览器内置 DoH 时域名规则命不中（见上）；IPv6 只有字面地址的地址段规则可以命中（AAAA 不分配 FakeIP）。
- 本机 CLI 不支持 `--adaptive`；交叉规则至多 256 条。
- `nexus route rollback` 是一步撤销：快照在 `route import` 与 `route app add/rm` 之前保存（`route add/rm` 不保存，沿用 R101）。
  远程策略的回滚由 R125 的 `--previous`（完整 `PolicyConfig`，含 `app_domain_routes`）覆盖。

## 产品验收

按用户路径走了两遍（真实二进制，两台本机设备 `phone`、`home`，`home` 开出口；`phone` 上 `browser.service` 为浏览器）：
目标是“手机浏览器访问 `example.com` 经家里出去，浏览器其他流量直连，其他应用不受影响，全局拒绝照样生效”。

步骤：`nexus route add blocked.example.com --reject` → `nexus route app add browser.service --domain example.com --via home`
→ `nexus route app ls` → `nexus route explain example.com --app browser.service`（以及不带 `--app`、换成其他应用、`blocked.example.com`、`.internal` 名字）
→ `nexus route audit` → 实际连接（运行时测试 `tun_connections_follow_the_layers`：浏览器的 `example.com` 连接从 `home` 出去，浏览器访问其他目标直连，
其他应用访问 `example.com` 走全局，`blocked.example.com` 被拒绝，连接记录的 `decision_reason` 为 `app_domain_rule` 并带应用规则编号）→ 管理页规则表格。

第一遍发现的问题与修复：

1. **审计顺序误导**：一条被全局拒绝完全挡住的应用规则，提示成“被本应用第 1 条遮蔽”，用户会去改错地方。改为先报全局完全遮蔽：“永不生效：全局第 N 条规则……是全局硬约束”。
2. **`route explain --app` 对未接管的应用也报“第 2 层命中”**：本机此刻没接管该应用时，它的真实连接不会按应用判定，说明会让人以为已经生效。
   回答增加 `captured`，文本加“注意：本机此刻没有接管 X，它现在的连接不会按应用判定（规则在接管后生效）”。
3. **添加域名规则时没有 DNS 前提提示**：浏览器开着“安全 DNS”（DoH）时规则静默不生效，是实测里最常见的坑。`route app add --domain*` 现在提示要经 `198.18.0.2` 解析，否则关闭 DoH 或改用 `--cidr`。
4. **未接管提示含糊**：原文只说“放进网络命名空间”，改为给出可直接照抄的 `nexus daemon --managed-service browser.service=/run/netns/<名字>`。

第二遍：以上提示与说明都按预期出现；`ls` 的序号与 `rm` 一致；`.internal` 与全局拒绝始终显示第 1 层；其他应用显示第 4 层；管理页表格“应用”列显示“所有应用”与“browser.service（未接管，暂不生效）”，预览后添加、核对后删除都可用。

观察到但保持现状（与已有命令一致）：

- `--via 不存在的节点` 报“不认识节点”，与 `route add` 一致。
- 完全被遮蔽的规则仍允许添加并给出警告（与 `route add` 一致，不阻断）。

评审追加（第三轮）：

5. **`route rollback` 不含交叉规则**：用户改坏应用规则后自然会去 rollback，原来只恢复全局规则。现在本机 LKG 快照同时保存全局规则与交叉规则，
   `route app add/rm` 前也自动保存，回滚一起恢复（运行时测试 `rollback_restores_cross_rules_with_global_rules`、CLI 场景末尾）。
   存盘编码沿用旧 `Option<RouteTable>` 的 0/1，新增第三态 2 带交叉规则；旧快照按“没有交叉规则”读取，没有交叉规则时与旧文件逐字节相同
   （`managed_policy::tests::route_lkg_reads_old_snapshots_and_keeps_cross_rules`）。
6. **没有 `--json` 时错误仍是 JSON**：`nexus route app add/ls/rm` 改为一行“错误：说明”（退出码不变），`--json` 保持结构化。

结论：本机与远程两条路径满足需求；真实 netns 接管与 Android 真机按 UID 的实际连接仍需在具备条件的环境补验。
