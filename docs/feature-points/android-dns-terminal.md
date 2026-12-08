# Android DNS 诊断闭环与终端标签页（R155、R156）

来源：[实测需求](../requirements-from-field-testing.md) C6 的第 1 项（C6a）与 C7。C6b（`<设备>.internal` 设备级地址、多端口服务组）**不在本需求内**，留到下一批另行立项。

## 现状（基线 `claude/project-thread-n80jyi@a22f802`）

- **DNS**：Android VPN 把 `198.18.0.2` 设为名字服务，核心的 `answer_dns` 对 `<服务>.<设备>.internal` 分配 `198.18.x.x` 临时地址（FakeIP），
  `.internal` 的 AAAA 回空结果；两段式 `<设备>.internal` 被 `route::decide` 判为 `BadInternalName`，无论设备在不在线都回 `NXDOMAIN`；
  非接管的公网域名调用系统解析透传（失败回 `NXDOMAIN`/`SERVFAIL`）。
  诊断页（`MainActivity` 的“诊断”标签）只有路由去向解释、规则审计、脱敏流事件和日志，**没有**按域名做一次真实解析的入口；
  用户在 Moonlight 里填 `<win-host>.internal` 失败后，只能看到 App 自己的“no address”，无从知道是名字写法问题、
  设备不在网络里，还是系统 Private DNS（DoT）绕过了 `198.18.0.2`。
- **终端**：核心完整支持常驻终端会话（R04–R08），CLI 用 `nexus ssh`，网页节点有 R30 的 xterm.js 终端；
  Android App 的管理界面（`ManagementActivity`，严格 CSP 的 WebView，经 `management::Request` 白名单访问本机常驻程序）没有终端，
  手机上管理设备要另装 Termux。桌面 Tauri 管理窗口与 Android 共用同一份前端（`apps/nexus-management`），有 6 个标签。

## R155 模型：DNS 解析探测

1. **核心只读探测**（`CtlRequest::DnsProbe { name, full_capture }` → `CtlResponse::DnsProbed(DnsProbeReport)`，仅本机控制者，agent 拒绝）：
   - 名字归一化（去空白、末尾的点，小写），长度 1–253、只允许字母数字 `-` `_` `.`，否则 `InvalidInput`。
   - 名字分类（与 `route::decide` 同源）：`service`（`<服务>.<设备>.internal`，附设备是否在名册中）、
     `device_only`（两段式 `<设备>.internal`，附设备是否在名册中）、`bad_internal`（其他 `.internal` 写法）、`public`。
   - DNS 规则（R105）命中情况：`evaluate_dns` 的结果（拦截 / 改写 / 放行 / 默认）。
   - 路由判定：服务、`.internal` 写法错误、命中第 N 条规则的出站、默认出站。
   - 对 A 与 AAAA 各构造一个真实 DNS 查询，交给运行时**同一个** `answer_dns`（与手机上 App 发往 `198.18.0.2` 的查询走同一段代码），
     5 秒超时；解析回应得到 `rcode`（`ok` / `nxdomain` / `servfail` / `timeout` / 其他）与地址列表，标出地址是否落在 Nexus 网段（FakeIP）。
   - 附本机完整节点是否启用、网段与名字服务地址。`full_capture` 由外壳给出（Android 当前接管范围），与网卡上 DNS 的处理一致。
   - 副作用与真实查询相同：接管的名字会分配（或复用）一个 FakeIP，并记一条脱敏 DNS 流事件；不改任何配置。
2. **结论与下一步**（`crates/nexus-android/src/dns_probe.rs`，纯函数）：输入核心报告 + 外壳事实
   （VPN 是否运行、系统 Private DNS 模式 `Settings.Global.private_dns_mode`：`off` / `opportunistic` / `hostname` / 未知，及 `private_dns_specifier`），
   输出 `verdict`、`level`（ok / warn / fail）、一句话标题、逐项事实与下一步：

| 情况 | verdict | 用户看到的结论（要点） |
| --- | --- | --- |
| 两段式 `<设备>.internal` | `device_name_only` | 不是因为设备离线：Nexus 只按服务提供名字，需写成 `<服务>.<设备>.internal`；设备在名册里时提示到“设备与服务”看它发布的服务；多端口协议（如 Moonlight/Sunshine）按设备访问尚未支持（C6b） |
| 其他错误的 `.internal` 写法 | `bad_internal_name` | 格式应为 `<服务>.<设备>.internal` |
| 服务名、设备不在名册 | `unknown_device` | 网络里没有这台设备（检查拼写或设备是否已入网） |
| 服务名、已分配 FakeIP | `internal_ok` | 已分配 `198.18.x.x`；AAAA 为空是预期（`.internal` 只有 IPv4 临时地址）；能否连通取决于设备在线与服务授权 |
| DNS 规则拦截 | `blocked_by_rule` | 被第几条 DNS 规则拦截（NXDOMAIN / 空结果） |
| 公网名字被接管 | `captured` | 按规则经 Nexus 出站，返回 FakeIP |
| 公网名字透传成功 | `upstream_ok` | 系统上游解析到的地址 |
| 上游 NXDOMAIN / SERVFAIL / 超时 | `upstream_nxdomain` / `upstream_servfail` / `upstream_timeout` | 各自的原因与下一步（拼写、换网络、稍后重试） |
| 完整节点未启用 / 核心连不上 | `vpn_off` / `core_unreachable` | 先启动 VPN |

   Private DNS 干扰提示（叠加在上面任一结论上）：`hostname`（指定 DoT 服务器）→ **警告**：系统会把查询直接发给该 DoT 服务器，
   绕过 `198.18.0.2`，`.internal` 名字会解析失败；下一步“系统设置 → 网络 → 私人 DNS 改为‘自动’或‘关闭’”。
   `opportunistic`（自动）→ 提示：通常会回退到 VPN 的名字服务，若仍失败再关闭试试。`off` / 未知 → 不提示（未知时说明读不到）。
3. **Android 外壳**：诊断标签新增“DNS 解析探测”卡：输入框（提示 `web.home.internal`）、示例按钮、探测按钮；
   读 `Settings.Global` 的 `private_dns_mode` / `private_dns_specifier`（读不到时为未知），经只读 JNI
   `NexusCore.nativeDnsProbe(dataDir, name, factsJson)` 取结论 JSON 后渲染。

## R156 模型：终端标签页

1. **桥接（白名单）**：`management::Request` 只新增会话相关的三类操作，不接受 agent 凭据（`deny_unknown_fields`），
   走本人控制入口（`ctl.sock`），远端授权仍由目标设备按 R04/R30 的终端能力判定：
   - 列出：`session_list { device }` → `CtlRequest::SessionList`；
   - 附着：`terminal_open { device, session, cols, rows, create }` → `CtlRequest::Attach`，返回不可猜的句柄；
     之后 `terminal_read { handle, wait_ms }`（长轮询，取输出并确认 `Ack`）、`terminal_input { handle, data }`、
     `terminal_resize { handle, cols, rows }`、`terminal_close { handle }`（`Detach`，会话继续运行）——它们只作用于本界面附着出的句柄；
   - 结束：`session_kill { device, session }` → `CtlRequest::SessionKill`。
2. **句柄管理**（`crates/nexus-cli/src/terminal_bridge.rs`，桌面 Tauri 与 Android 共用）：后台运行时持有附着连接，
   输出进有界缓冲（1 MiB，满了断开并说明，不撑爆内存；慢客户端由会话一侧按 R08 跳过），读出后才 `Ack`；
   最多同时 4 个句柄；60 秒没有读取的句柄自动 `Detach`（界面被系统回收时不泄漏，会话照常运行，R05）。
   会话结束（`Exit`）、会话不存在（`NotFound`）、连接中断（`Unreachable`）都以结构化结束原因返回。
3. **前端**（`apps/nexus-management`，第 7 个标签“终端”）：设备列表（离线设备标明离线、不可附着），
   选中设备后列出会话（名字、客户端数、尺寸、创建时间），可附着已有会话或新建（默认 `main`），可结束会话（二次确认）。
   终端用 xterm.js 5.5.0 + addon-fit + addon-canvas，作为 npm 依赖由 Vite 打进应用自己的 JS/CSS（不从 CDN 加载）；
   用画布渲染器避免 DOM 渲染器动态注入 `<style>`，在 `style-src 'self'` 的严格 CSP 下工作。
   移动端：附加按键栏（Esc、Tab、Ctrl-C、Ctrl-D、方向键）与“键盘”按钮，软键盘弹出时随可视区域重新适配尺寸并通知会话。
   错误按代码给出可执行的说明：离线/不可达、无权限、会话已结束、本机核心未启动。
4. **Android 外壳**：`ManagementActivity` 把 `terminal_read` 放到独立的单线程执行器，不占用普通请求的两个工作线程；
   清单里给它加 `windowSoftInputMode="adjustResize"` 与 `configChanges`（旋转/键盘变化不重建 WebView，不丢终端）。

## 功能点（Given / When / Then）

- **FP-R155-01 名字分类与两段式说明**
  - Given 名册里有设备 `home`、`win-host`，完整节点已启用。
  - When 探测 `win-host.internal`、`a.b.c.internal`、`web.nosuch.internal`、`web.home.internal`。
  - Then 分类依次为 `device_only`（设备在名册中）、`bad_internal`、`service`（设备不在名册）、`service`（设备在名册）；
    前三者 A 查询 `nxdomain`，最后一个 A 得到 `198.18.x.x` 且标为 FakeIP、AAAA 为 `ok` 且无地址。
  - And 结论：`win-host.internal` 为 `device_name_only`，标题与下一步含“<服务>.win-host.internal”，并明确“不是因为设备离线”，
    不只显示 NXDOMAIN；`web.nosuch.internal` 为 `unknown_device`。
  - 验证：`cargo test -p nexus-runtime --lib dns_probe`、`cargo test -p nexus-android --lib dns_probe`。
- **FP-R155-02 上游透传结果**
  - Given 公网名字不被接管（非全量接管、规则直连）。
  - When 探测系统解析成功 / NotFound / 其他错误的名字。
  - Then A 结果分别为 `ok`（地址非 FakeIP）/ `nxdomain` / `servfail`，结论 `upstream_ok` / `upstream_nxdomain` / `upstream_servfail`；
    全量接管时同一名字返回 FakeIP，结论 `captured`；超时结论 `upstream_timeout`。
- **FP-R155-03 DNS 规则与完整节点状态**
  - Given 一条拦截规则；或完整节点未启用。
  - When 探测。
  - Then 拦截时结论 `blocked_by_rule` 并给出规则编号；完整节点未启用时为 `vpn_off`；核心连不上时 `core_unreachable`。
- **FP-R155-04 Private DNS 干扰提示**
  - Given 外壳事实 `private_dns_mode` 为 `hostname`（附服务器名）/ `opportunistic` / `off` / 读不到。
  - When 合成结论。
  - Then `hostname` 时 level 至少为 `warn` 并给出改设置的下一步与服务器名；`opportunistic` 只给提示；`off` 不提示；读不到时说明未知。
- **FP-R155-05 只读与权限**
  - agent 凭据发 `DnsProbe` 被拒绝；名字不合法（空、超长、含空格/控制字符）返回 `invalid_input`；探测不改规则与配置。
- **FP-R155-06 Android 外壳（redroid / AOSP）**
  - When 在诊断页依次探测 `home.internal` 与 `web.home.internal`。
  - Then 第一项显示“需要写成 <服务>.home.internal”，第二项显示 `198.18.` 开头的地址；粘贴 `home.internal:47989` 与只输主机名结论相同。
  - 自动化：`tools/android_management_e2e.py --check-dns-probe`。状态：`NOT_RUN`。

- **FP-R156-01 白名单只开放三类会话操作**
  - `session_list`、`session_kill`、`terminal_open/read/input/resize/close` 能解析；带 `agent` 等多余字段、`exec`、
    不合法的设备/会话名、超大输入（> 64 KiB）、越界尺寸被拒绝；它们映射到 `SessionList` / `Attach` / `SessionKill`，不产生其他控制请求。
  - 验证：`cargo test -p nexus-cli --lib management`。
- **FP-R156-02 附着、输入、输出确认与结束原因**
  - Given 一个假的本机控制通道。
  - When 打开终端句柄、读输出、写输入、改尺寸、断开。
  - Then 首次读到 `Restore` 内容；读出多少字节就 `Ack` 多少；输入原样作为 `Stdin`；尺寸变为 `Resize`；关闭发 `Detach`；
    远端返回 `Exit(0)` 时读到结束原因 `exited` 与退出码；附着时远端拒绝（`Denied`）/ 不可达 / 会话不存在时 `terminal_open` 直接返回对应错误码，不留下句柄。
  - And 句柄数上限 4；60 秒未读取的句柄被回收并 `Detach`；未知句柄返回 `not_found`。
  - 验证：`cargo test -p nexus-cli --lib terminal_bridge`。
- **FP-R156-03 终端标签（无头 Chromium，严格 CSP）**
  - Given 打包后的管理页在 `default-src 'none'; script-src 'self'; style-src 'self'` 下打开，模拟本机桥接。
  - When 进入“终端”→ 选 `home` → 看到会话 `main` → 附着 → 终端显示远端输出 → 键入命令 → 用附加按键栏发 Ctrl-C → 断开 → 结束会话（确认）。
  - Then 请求序列为 `session_list` → `terminal_open` → `terminal_read`… → `terminal_input`（含 `\u0003`）→ `terminal_close` → `session_kill`；
    页面无 CSP 违规；离线设备的附着按钮不可用并写明“离线”；无权限、会话已结束、核心未启动时有对应的中文说明；
    手机宽度（385×740）下没有横向滚动，终端与按键栏都在视口内。
  - And 原有 6 个标签与测试不变（`npm test` 全部通过）。
  - 验证：`cd apps/nexus-management && npm ci && npm test`。
- **FP-R156-04 Android 外壳（redroid / AOSP）**
  - When 从“设备与服务”进入“终端”，附着 home 的 `main`，输入一条命令，断开，再结束会话。
  - Then 宿主上看到命令效果，`nexus session ls home` 先有 `main` 后没有。
  - 自动化：`tools/android_management_e2e.py --check-terminal`。状态：`NOT_RUN`。

## 测试方式与验证环境

基线 `claude/project-thread-n80jyi@a22f802`，2026-12-03，Linux 容器（4 核）。构建目录 `CARGO_TARGET_DIR=/home/user/cargo-target-android`。

| 编号 | 环境 | 命令 | 结果 |
| --- | --- | --- | --- |
| FP-R155-01～03 构造/解析 | Linux 单元测试 | `cargo test -p nexus-net-core --test names` | `PASS(sim)`：8/8（新增 `probe_queries_round_trip_through_the_answer_builder`） |
| FP-R155-01～03、05 核心探测 | Linux 单元测试（运行时测试夹具，假系统解析） | `cargo test -p nexus-runtime --lib dns_probe` | `PASS(sim)`：4/4 |
| FP-R155-01～04 结论合成、无核心时 | Linux 单元测试 | `cargo test -p nexus-android --lib` | `PASS(sim)`：全部通过（新增 `dns_probe::tests::*` 6 项与 `tests::dns_probe_without_a_core`） |
| FP-R156-01、02 | Linux 单元测试 | `cargo test -p nexus-cli --lib -- management terminal_bridge` | `PASS(sim)`：12/12（新增 `terminal_bridge::tests::*` 6 项、`management::tests` 2 项） |
| FP-R156-03 | 无头 Chrome（`CHROMIUM=/usr/bin/google-chrome`），严格 CSP 响应头，385×740 触屏视口 | `cd apps/nexus-management && npm ci && npm test` | `PASS(sim)`：5/5（新增 `tests/terminal.test.mjs`；原有 4 项不变） |
| Java 外壳类型检查 | javac + Robolectric `android-all` 作 classpath | `javac -source 8 -target 8 -classpath android-all.jar android/src/link/bewith/nexus/*.java` | 通过（仅类型检查；没有 d8/aapt2/APK） |
| Clippy | Linux | `cargo clippy -p nexus-net-core -p nexus-wire -p nexus-runtime -p nexus-cli -p nexus-android --all-targets -- -D warnings` | 通过（顺带修复基线 `nexus-runtime/src/recovery.rs` 测试里一处 `sliced_string_as_bytes`） |
| 仓库检查 | Linux | `python3 tools/check.py`、`python3 tools/check.py --self-test` | 通过（145/145） |
| FP-R155-06、FP-R156-04 | redroid / AOSP 模拟器 | `tools/build-android.sh x86_64 && cargo build --release -p nexus-cli --examples && python3 tools/android_management_e2e.py --serial <设备> --relay-host <宿主地址> --check-dns-probe --check-terminal` | `NOT_RUN`（本环境没有 Android SDK / redroid） |
| 真机 | 实体手机（Moonlight、系统私人 DNS 指定服务器、软键盘/输入法） | — | `BLOCKED(real-device)` |

桌面 Tauri：前端与 Android 共用，新标签经同一个 `management_query` 命令走 `query_in_dir`，`src-tauri` 代码未改；
本环境没有编译 Tauri 外壳（`NOT_RUN`），前端构建与 5 项 UI 测试覆盖了原有 6 个标签不受影响。

## 产品验收

以手机用户身份按产品路径走查（依据：单测输出的结论文本、无头 Chrome 385×740 触屏视口下的管理页，以及 Android 外壳代码；没有真机/模拟器）。

### 路径 a：Moonlight 解析 `<win-host>.internal` 失败 → 诊断

第一遍走查发现的问题：

1. 结论给的例子是 `ssh.win-host.internal`，对 Moonlight 用户是误导：他会以为随便加个 `ssh.` 就行；而且没说服务名从哪来。
2. Moonlight 多端口的限制排在最后一条，又是在“照着写成服务名”之后，容易让人改完地址仍然失败而不知原因。
3. 用户常把 App 里的完整地址（`win-host.internal:47989`、`http://web.home.internal:8080/`）直接粘进来，核心按名字校验会拒绝，只得到“请输入一个域名”。
4. 没改过私人 DNS 的手机，`private_dns_mode` 读出来为空，原文案“读不到（部分系统不开放）”像是出错。
5. 输入框是普通文本，软键盘会自动大写首字母并给联想。

修复：

1. 下一步改为“把地址写成 `<服务>.<设备>.internal`：服务名是该设备用 `nexus publish` 发布的名字，这个地址只转发该服务的端口”，
   并引导到“设备与服务”查看/先发布服务；不再给 `ssh.` 示例。
2. Moonlight/Sunshine 一条以“注意：”开头，明确是“目前还不能经 Nexus 按设备访问（设备级地址尚未支持）”。
   （R159 之后两段式名字已是设备地址，结论改为 `device_address_ok` 并提示端口组，见 [device-port-groups.md](device-port-groups.md)。）
3. 新增 `host_of`：去掉协议、用户信息、端口、路径后再探测，结果里附“已按主机名 … 探测”；输入框提示“可直接粘贴 App 里的地址”。
4. 空值显示“系统默认（未改过，通常为‘自动’）”，不报警；只有 `hostname`（指定 DoT 服务器）才警告并把“改私人 DNS 设置”放在下一步第一条。
5. 输入框用 URI 输入类型并关联想，软键盘回车直接探测。

第二遍走查：输入 `win-host.internal:47989` → 标题“win-host.internal 只写了设备名：需要写成 <服务>.win-host.internal（这不是因为设备离线）”，
附“已按主机名探测”，事实列出 A/AAAA 为 NXDOMAIN 与 Nexus 网段，下一步依次是写法与服务名来源、去“设备与服务”看服务、多端口限制；
开了指定服务器的私人 DNS 时，第一条下一步是改设置。用户能看懂原因和下一步。

### 路径 b：手机上打开终端 → 附着 home 的 main → 输入 → 退出/结束

第一遍走查发现的问题：

1. 软键盘收起后没有办法再叫出来（终端区域之外没有入口），Esc/Tab/Ctrl/方向键在手机输入法上没有。
2. `ManagementActivity` 没有 `adjustResize`，软键盘会盖住终端下半部；旋转屏幕会重建 WebView、丢掉已附着的终端。
3. 终端输出长轮询和普通请求共用两个工作线程，长轮询占住一个后，列会话/结束会话这类请求排队变慢。
4. 默认渲染器在严格 CSP 下被拦掉内联样式（UI 测试首次运行即捕获 CSP 违规），字符尺寸与颜色错乱。
5. “断开”与“结束会话”容易混淆，误结束会话会杀掉远端程序。

修复：

1. 附加按键栏（Esc、Tab、Ctrl-C、Ctrl-D、↑↓←→，触控目标 ≥ 44×40）和“键盘”按钮（重新聚焦终端弹出软键盘）；xterm 的输入框已关闭自动大写与纠错。
2. 清单加 `windowSoftInputMode="adjustResize"` 与 `configChanges`；终端随 `visualViewport` 与容器尺寸变化重新适配并通知会话。
3. `terminal_read` 改走独立单线程执行器。
4. 画布渲染器在 `term.open()` 之前装上，默认 DOM 渲染器不再创建；UI 测试在 CSP 响应头下断言没有违规。
5. 终端页只有“断开（会话继续运行）”；结束会话只在会话列表里，需二次确认并说明“会终止会话里正在运行的程序，不能恢复”。

异常路径（UI 测试覆盖）：离线设备不请求会话、附着按钮不可用并说明“设备上线后点刷新”；没有权限时说明需在管理设备上授予终端访问；
附着已结束的会话时说明“已经结束或不存在，可以用‘附着或新建’重新开一个”；会话在远端退出时显示退出码，按键栏变为不可用；
本机核心未启动时提示先在首页启动 VPN。第二遍走查：385×740 视口无横向滚动，按键栏在视口内，输入与按键按顺序送达，断开后会话仍在列表中。

仍需真机确认：中文输入法组合输入、TalkBack 下的朗读量（开启了 xterm 的屏幕阅读器模式）、弱网下长轮询的延迟体验。

## 边界与不做的事

- 不做 C6b：不引入 `<设备>.internal` 设备级地址，不发布多端口服务组；探测只如实说明现状。
- `.internal` 的 AAAA 仍为空结果（不做 FakeIPv6）；探测只说明这是预期行为。
- 探测给出的是“此刻核心会怎样回答”，不能替代 App 自己的解析路径：Private DNS 只读取系统设置给出提示，不替用户修改；
  系统或 App 自带 DoH 的情况无法从设置里看出，只在说明里提到。
- 终端不在 Android 本地开 PTY，只附着远端设备的会话；附着本机（Android）时由核心如实返回不支持的错误。
- 终端桥只作用于本界面附着出的句柄，不提供执行任意命令（`exec`）的入口；agent 凭据不能经管理界面使用终端。
- 网页节点（R30）的终端不变；本需求不改协议次版本（`CtlRequest`/`CtlResponse` 是本机控制通道，不在节点间兼容样例中）。
