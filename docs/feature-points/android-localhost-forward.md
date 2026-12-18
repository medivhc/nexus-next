# Android 手机把已发布 HTTP 服务映射到本机回环端口（R209）

来源：手机上访问 `http://<服务>.<设备>.internal` 是**非安全上下文**（Secure Contexts 只认 `https://` 与 `localhost` / `127.0.0.1` / `::1`），导致需要一个安全上下文的 Web 能力全部不可用。本文档决定用「手机侧本机回环转发」解决，并记录边界与验收。基线 `main@27ff56c`（v0.6.10）。

## 现状与问题

- **浏览器的判定**：`http://web.home.internal` 的 scheme 是 `http`、host 既不是 `localhost` 也不是回环 IP，因此 `window.isSecureContext === false`。不可用的能力包括：Service Worker / PWA 安装、`crypto.subtle`、WebAuthn、`getUserMedia` / `getDisplayMedia`、Geolocation、异步 Clipboard、Notifications、Web Bluetooth / USB / Serial 等；普通 DOM、fetch、WebSocket 仍可用。
- **手机管理页「打开服务」只拼 URL**：
  - `crates/nexus-android/src/management.rs:43` `nativeManagementService` 校验协议后直接返回 `format!("{proto}://{service}.{device}.internal")`，不开任何本机端口；
  - `android/src/link/bewith/nexus/ManagementPane.java:223` `launchService` 只接受 `http` / `vnc` / `rdp` 的 Intent（`tcp` / `ssh` 被静默忽略）；
  - 前端入口 `apps/nexus-management/src/api.ts:976` `openService`：Android 走 `{kind:"open"}`，桌面走 Tauri 的 `management_open_service`。
- **桌面早就有回环转发，手机没接上**：`crates/nexus-cli/src/management.rs:1815` `open_desktop_service` 已被 Tauri 管理窗口使用（`apps/nexus-management/src-tauri/src/main.rs:22-45`，`Semaphore::new(12)`）：
  1. `authorized_service`（`management.rs:1786`）按本机可见服务列表做一次预检；
  2. `open_connect`（`crates/nexus-cli/src/lib.rs:4995`）先建一条连接探活（授权 + 发布端在线）；
  3. `TcpListener::bind((127.0.0.1, 0))` 起本地监听，返回 `http://127.0.0.1:<port>`；
  4. `forward_forever`（`lib.rs:5172`）为每个进入的连接各自开流经 `CtlRequest::Connect`；
  5. 30 分钟超时、并发受 permit 约束。
  桌面浏览器因此拿到 `http://127.0.0.1:<port>`，是安全上下文；手机拿到 `http://web.home.internal`，不是。
- **其它入口**：`nexus open`（`lib.rs:5118`）、`nexus connect --listen`（`lib.rs:5066`）都只在桌面；Android App 的 JNI 导出（`NexusCore.java`）没有等价能力。
- **Android 现有条件**：`android/res/xml/network_security_config.xml` 已对 `localhost` / `127.0.0.1` 放行明文（供 WebView / 访客页用）；`android/src/link/bewith/nexus/NexusVpnService.java:1058` 用 `addDisallowedApplication(self)` 把 Nexus 自己排除出 VPN，App 内起的回环监听不受 VPN 接管；VPN 路由（`addRoute("198.18.0.0",16)` 等）不接管本机回环。

## 方案比较

| 方案 | 做法 | 手机浏览器 | 结论 |
|---|---|---|---|
| A. 网页节点 | `nexus web` + 锚点 HTTPS，打开 `https://<锚点>/svc/<token>/` | 是，但受网页节点既有边界（通行密钥登录、页面写死 `localhost:<端口>` 不通、SW 局限） | 保留为「无 App 也能用」的入口，不用于手机 App 内打开服务 |
| B. 后端自己 HTTPS | 后端改 HTTPS，`--proto tcp` 发布，手机手输 `https://web.home.internal` | 需手机装私有 CA 且 SAN 含 `.internal` 名；App 打不开（`tcp://` 不在 `launchService` 允许列表） | 否决为通用方案 |
| C. **手机侧回环转发（采用）** | 复用桌面 `open_desktop_service` 那套：手机 App 起 `127.0.0.1:<port>` 监听，每连接经本机 daemon `Connect` 走原有服务授权与审计，返回 `http://127.0.0.1:<port>` 给浏览器 | 是；改动小、不改线上协议、不改授权模型 | 采用 |
| D. 调试开关 | Chrome `unsafely-treat-insecure-origin-as-secure` 白名单 | 仅调试 | 不采用 |

C 与 R159 遵循同一条原则：**不放宽授权边界，只换承载**。回环端口只是把同一套 `SvcConnect` 通道换一个本机入口，每一种访问仍是一次 `svc.connect@<设备>/svc/<服务>` 判定与审计。

## 设计

### 1. 数据流

```
手机浏览器 ── HTTP ──▶ 127.0.0.1:<本地端口>（App 起的监听，只在回环）
                             │ 每连接一次
                             ▼
                  本机 daemon（CtlRequest::Connect）
                             │ 判定 svc.connect@<设备>/svc/<服务> + 审计
                             ▼
                      （QUIC，P2P 或中继）
                             ▼
                    发布方 daemon ──▶ 后端 127.0.0.1:8080
```

### 2. 触发与返回

| proto | 手机「打开」的行为 |
|---|---|
| `http` | 起回环监听，返回 `http://127.0.0.1:<port>/`，App 用现有 `Intent.ACTION_VIEW` 打开（**默认**） |
| `vnc` / `rdp` | 保持原样：`vnc://<服务>.<设备>.internal` / `rdp://…`，交给系统里的查看器；不做回环映射，理由是其客户端不按 HTTP 入口使用 |
| `tcp` / `ssh` / `udp` | 保持现状：不映射到 HTTP；仍返回 `.internal` 说明或走 `nexus connect`；`launchService` 本来就不处理 |
| 端口组（R159） | 不在首版：一个端口组对应多个端口，要逐端口映射与地址选择，见「未决问题 O4」 |

返回结构与现在一致（`OpenedService { address, launched, note }`），`address` 换成回环地址；`launched` 由 Java 外壳填（Rust 不打开浏览器）。**`.internal` 直连入口保持不变**，只是把「打开服务」按钮的行为换掉；旧版 App 继续拿到 `.internal` 地址，无兼容性问题。

### 3. 监听器的去重、上限与生命周期

- 只绑 `127.0.0.1`（不绑 `0.0.0.0`、不绑 IPv6 通配）；端口由内核分配（`bind(..., 0)`）。
- 去重键：`(设备, 服务)`；再次点开同一服务时复用既有端口并刷新到期时间（避免每点一次多一个端口）。
- 并发上限建议 4（手机内存/耗电），超出回 `too_many_services`（与桌面用同一错误码）。
- 有效期 **30 分钟**（与 `open_desktop_service` 一致）：重复点开同一服务复用端口并把到期时间刷新为「再 30 分钟」，浏览本身不续期；到期自动关闭，界面显示剩余时间。
- 立即关闭的触发（任一满足）：
  - VPN 停止 / 断线 / `nativeStop`；
  - 切换网络或退出网络（复用 `ManagementPane.stillOnSameNetwork` 的判定，换网络即清空）；
  - 用户点「停止」；
  - 授权被撤销：**已有端口不必立刻断开，新连接会被常驻程序拒绝**（见下节）；界面显示最近一次被拒的原因，用户可点「停止本机转发」。
- 监听器存活在 VPN 前台服务进程内，与入网提醒、审批通知同样的保活假设；App 进程被系统杀掉监听器自然消失，浏览器显示连接被拒。

### 4. 授权与审计（不变）

- **不改 `nexus-wire` / `nexus-runtime`**：不新增 `Request` 变体，不动 `WIRE_MINOR`，没有旧端兼容问题。
- 打开前：`authorized_service` + `open_connect` 两次预检，没授权 / 服务不存在 / 发布端离线在点开时就报错，不起监听。
- 每次进入连接：`forward_forever` → `CtlRequest::Connect { node, name }` → 与本机 CLI 使用同一条 `svc.connect@<设备>/svc/<服务>` 授权判定和审计记录，主体是本机身份（与手机 App 直接打开服务相同）。
- 被拒的连接：本地监听侧直接关闭该 TCP 连接（不回伪造的网页），并让管理页那一行状态显示原因；不新增任何授权动作，也不放宽任何判定。

### 5. 转发语义与已知限制

- 透明字节流（与 `nexus open` 同）：HTTP/1.1 keep-alive、chunked、SSE、WebSocket Upgrade 都能过（参考 R114/R115 已有结论）。
- **Host 头不改写**：浏览器发 `Host: 127.0.0.1:<port>`；后端若校验 Host 或返回绝对地址重定向到自己的域名，页面会跳回 `http://<服务>.<设备>.internal` 而丢失安全上下文。与桌面 `nexus open` 行为一致；界面提示「若应用生成了带原域名的链接/重定向，可能离开安全上下文」。不改写 Host（避免破坏带签名的 Host 绑定类应用）。
- **不做 TLS**：只处理 `proto == "http"` 的后端。`proto == "tcp"` 的 TLS 后端经回环会变成 `http://127.0.0.1` 对 TLS 握手失败，且证书 SAN 不含 `127.0.0.1`，故不做映射（保持原说明）。
- 回环是安全上下文，因此 `ws://127.0.0.1:<port>` 也被浏览器当作可信，不存在混合内容阻断。
- 浏览器地址栏会显示 `127.0.0.1:<port>` 与真实端口，历史记录、书签都会保存本机端口；端口随监听器关闭而失效。

### 6. 安全边界与已知风险

- **回环端口没有按调用方鉴权**：Android 上任何本机 App 都能连接 `127.0.0.1:<port>`。这可被用来绕过「按应用分流 / 被排除出 VPN 的应用不能访问网络服务」的预期（虽然远端授权仍是本机身份，不会越权到别的设备/服务）。
- 首版取舍：与桌面 `nexus open` / `open_desktop_service` 相同信任模型（回环监听 = 本机用户），并用随机端口、短有效期、并发上限、可见的「停止」来控制暴露窗口；不引入 token，以免破坏绝对路径与重定向（见未决问题 O1）。界面在映射行标注「仅本机可访问，其他应用也能连」，避免用户误解为对远端开放。
- 不改变远端授权模型：不新增服务级放行、不暴露任何发布方地址或端口。

### 7. 代码落点（实现清单）

| 位置 | 改动 |
|---|---|
| `crates/nexus-cli/src/management.rs` | 把 `open_desktop_service` 的「预检 → 回环监听 → 后台转发」拆成可复用函数（例如 `open_loopback_service(ctl, device, service, permit) -> OpenedService`，`OpenedService.addr` 带 `SocketAddr`）；桌面入口在其上继续 `launch_browser` / `launch_viewer`；`forward_forever`（`lib.rs:5172`）改为可被 `nexus-android` 调用（`pub(crate)` 或公开封装） |
| `crates/nexus-android/src/management.rs` | `nativeManagementService` 对 `proto == "http"` 走回环转发；新增 JNI：`nativeLocalForwardStop(data_dir)`、`nativeLocalForwardState(data_dir)`（给界面显示端口与剩余时间）；Rust 侧维护一张 `(设备, 服务) → (port, deadline, task)` 表，并在 `nativeStop` / 切网时清理 |
| `android/src/link/bewith/nexus/NexusVpnService.java` | VPN 停止、连接切换时调用清理；不需要改网络栈与 VPN 路由 |
| `android/src/link/bewith/nexus/ManagementPane.java` | 允许回环 `http` 地址；服务打开后把「端口 + 剩余时间 + 停止」交给页面展示；切网时关掉旧映射 |
| `apps/nexus-management/src/api.ts`、服务列表面板 | 打开后显示本机端口与倒计时，提供「停止本机转发」；桌面行为不变（`address` 仍是回环地址） |
| 测试 | 见下节；不新增 `covers` 以外的既有测试改造 |

> 说明：Rust 侧不需要新的线上报文；新增的只有本机 JNI 导出与前端展示，不改 `nexus-wire` / `nexus-runtime`。

## 验收（Given / When / Then）

- **FP-R209-01 安全上下文成立**：在 Android 模拟器（redroid/AOSP）Chrome 打开某个 `proto=http` 服务，页面 `window.isSecureContext === true`；`navigator.serviceWorker.register()` 成功；`crypto.subtle.digest()` 返回结果；同一服务用 `http://<服务>.<设备>.internal` 打开时上述能力不可用（对照组）。
- **FP-R209-02 透明转发**：GET/POST 内容与 `.internal` 一致；chunked 流式响应在客户端逐步到达；WebSocket 升级返回 `101` 并可收发；重定向（同源相对/根路径）保持在 `127.0.0.1:<port>`。
- **FP-R209-03 Host 与绝对重定向的行为如实可见**：后端返回绝对地址指向原 `*.internal` 域名的重定向时，浏览器确实跳离 localhost，界面给出提示（不做隐藏改写）。
- **FP-R209-04 授权先行**：对未授权/不存在的服务点开时立即失败且不产生监听端口（`ss`/连接测试无端口）；授权被撤销后已有端口的新连接被拒且管理页显示原因。
- **FP-R209-05 生命周期**：VPN 停止、切换网络、到期（可注入短超时用于测试）、点「停止」之后端口立即不可连；重复点同一服务复用同一端口；并发超限返回 `too_many_services`。
- **FP-R209-06 与 `.internal` 不冲突**：完整节点/Android VPN 下 `.internal` 访问、网页节点、临时分享、`nexus connect`/`nexus open` 行为不变（回归既有测试）。
- **FP-R209-07 协议与旧端**：不新增线上报文；旧版 Android 仍显示 `.internal` 地址并可正常打开（仅无安全上下文）。
- **FP-R209-08 分流/出口的边界**：开启按应用分流、把浏览器导到出口或 SOCKS5 时，访问 `http://127.0.0.1:<port>` 仍直达本机监听（不经 TUN/出口）；若观察到被代理接管，按缺陷修。

测试环境：Linux 桌面跑 `open_desktop_service`/`forward_forever` 侧的单元与集成（可注入有效期与监听端口）；Android 走 redroid/AOSP 模拟器 + 壳内 `curl`/Chromium 断言 `isSecureContext`；实体机 Doze/OEM 后台、真实指纹/摄像头类能力标 `BLOCKED(real-device)`，与既有 Android 需求一致。

## 未决问题

- **O1 是否需要令牌防本机其它 App**：可选方案是一次性路径令牌（`?__nexus=<32 hex>` 首次访问 302 设 cookie）或 `<token>.localhost:<port>`。前者 Cookie 在 `127.0.0.1` 上按 host 共享、跨端口可见，且与依赖绝对路径的应用冲突；后者 Host 名不同会触发后端 Host 校验并依赖各浏览器对 `*.localhost` 的信任判定。首版按桌面同款模型不做，若之后要「按应用隔离」再单独立项。
- **O2 端口组**：端口组（R159）一个名字对应多个端口，是否按 `(服务, 端口)` 自动各开一个回环端口、以及浏览器地址怎么选（多标签？）需要单独设计。
- **O3 管理页「打开」是否要记忆用户选过的模式**：若有人既要 `.internal` 直连又要回环，可在服务项里给两个按钮（「用 127.0.0.1 打开（安全上下文）」/「用 .internal 打开」），首版默认前一个。
- **O4 长时间任务**：30 分钟到期对持续运行的 Web 控制台（Jupyter 等）是否够用；可考虑改为「直到 VPN 断开或用户停止」且把 30 分钟作为桌面既有行为保留。

## 实现与验收（2026-12-17）

### 代码落点（实际）

| 文件 | 内容 |
|---|---|
| `crates/nexus-cli/src/local_forward.rs` | `LocalForwards`：表与转发都在这里。`open`（自己预检后转 `open_checked`）、`open_checked`（调用方已预检过协议时用，省掉一次最长 20 秒的服务列表查询；**预检在复用之前**，复用已有端口也要先确认服务存在、有授权、发布方在线）、`state`、`stop`；只接受 `UnixCtl`（与 `open_desktop_service` 一致，`Ctl::open` 的 future 没有 `Send` 约束，`tokio::spawn` 需要具体类型）；并发上限 4、有效期 30 分钟、重复打开复用端口并刷新到期、每个连接各走 `svc.connect@<设备>/svc/<服务>`，被拒原因记在 `last_error`（成功连上清空） |
| `crates/nexus-android/src/local_forward.rs` | 应用进程里的常驻运行时（1 个 worker 线程，`OnceLock`）+ 单例表；`open_service`（查一次服务列表后把协议传给 `open_checked`，`http` 走回环，其它协议保持 `.internal`；最坏耗时由三段串行 60 秒降到两段 40 秒）、`state_json`、`stop_json`、`stop_all` |
| `crates/nexus-android/src/management.rs` | `nativeManagementService` 改为调 `local_forward::open_service`（回复多带 `port`、`expires_at_ms`）；新增 `nativeLocalForwardState`、`nativeLocalForwardStop` |
| `crates/nexus-android/src/lib.rs` | `stop()` 先 `local_forward::stop_all()`：停止 VPN 即关本机端口 |
| `android/src/link/bewith/nexus/NexusCore.java` | 两个新 native 声明 |
| `android/src/link/bewith/nexus/ManagementPane.java` | 查询路由 `android_local_forward_state` / `android_local_forward_stop`；`!stillOnSameNetwork()`（切网/退网）时清空全部映射 |
| `apps/nexus-management/src/api.ts`、`App.tsx` | `LocalForward` 类型与两条命令；服务详情在 Android 上显示本机端口、剩余时间、「停止本机转发」、最近一次被拒原因与 Host/重定向提示 |
| `docs/manual.md`、`FEATURES.md`、`docs/requirements-matrix.md` | 第 8 节新增小节；登记 R209 |

不改 `nexus-wire` / `nexus-runtime`，没有新增线上报文，也没有改 `open_desktop_service`。

### 未决问题的处理

- **O1**：首版不做令牌，与桌面 `nexus open` 同信任模型（回环 = 本机），界面明确写「其他应用也能连」。
- **O2**：端口组仍未映射（一个名字对应多个端口，另行设计）。
- **O3**：只有一个「打开服务」按钮（`http` 映射到回环）；`.internal` 直连仍可在浏览器手输地址。
- **O4**：30 分钟到期，再点一次「打开服务」复用端口并重新计时；不因浏览续期。

### 验收结果

| 功能点 | 结果 | 依据 |
|---|---|---|
| FP-R209-01 安全上下文 | `NOT_RUN` | 需要 Android 模拟器（redroid/AOSP）+ 浏览器；本环境没有 Android SDK / 模拟器。`tools/android_management_e2e.py` 已更新查看器 intent-filter 接受 `127.0.0.1`，由 CI 跑 |
| FP-R209-02 透明转发 | `PASS(real)`（GET 内容） | `crates/nexus-cli/tests/local_forward.rs`：`http_get(port, "/") == "hello from home"`；chunked / WebSocket / 重定向沿用既有 `nexus open` 同一套 `pipe`/转发实现，未在本轮重跑 |
| FP-R209-03 Host 与绝对重定向提示 | 实现（界面文案）；行为 `NOT_RUN` | 管理页转发块提示「Host 头不改写…绝对地址重定向到原域名会离开安全上下文」；真实跳转行为需模拟器 |
| FP-R209-04 授权先行 | `PASS(real)`（未授权/不存在/非 http 预检失败不开端口；撤销发布后新连接被拒且 `last_error` 非空；复用路径也预检） | `local_forward.rs` 断言 `unsupported_protocol` / `not_found` 后 `state()` 条数不变；第二个场景 `unpublish` 后断言端口不可连、`last_error` 有值、再 `open` 报 `not_found` |
| FP-R209-05 生命周期 | `PASS(real)`（复用、刷新到期、到期关闭、停止、并发上限）；VPN 停止/切网未自动化 | `local_forwards.rs` 两个场景；`stop()` 与 `ManagementPane` 的切网清理由实现与外壳调用保证 |
| FP-R209-06 与 `.internal` 不冲突 | 既有测试回归 | `cargo test -p nexus-cli --test open --test management`（`open_desktop_service` 未改）、`python3 tools/check.py`（199/199）、`python3 tools/manual_check.py` |
| FP-R209-07 协议与旧端 | `PASS` | 未改 `nexus-wire` / `nexus-runtime`；`FEATURES.md` 199 条与 covers 对齐（`tools/check.py`）；管理页 `tsc --noEmit` + `vite build` 通过 |
| FP-R209-08 分流/出口边界 | `NOT_RUN` | 需要模拟器/真机开按应用分流验证回环不经 TUN |
| Android 外壳编译（`javac`）与真机 | `NOT_RUN` / `BLOCKED(real-device)` | 本环境没有 Android SDK（`android.jar`），只做了代码走查与 Rust 侧单测 |

### 已知限制（合入前记录，未在本轮修）

| 位置 | 限制 | 影响 |
|---|---|---|
| `local_forward.rs` `remove(key, port)` | 用端口相等做代际守卫：`stop()` 返回后旧任务才被调度，若此时新 `open` 恰好绑到刚释放的同一端口，旧任务的 `remove` 会误删新条目 | 窗口极窄（`select` 结束与 `remove` 之间没有 await）；改成递增 generation id 更稳 |
| `local_forward.rs` `now_ms()` | TTL 判定与 `wait_until_expired` 依赖墙钟（`SystemTime`） | 手机改时间或 NTP 跳变会让映射提前失效或超期存活；前端 `Date.now()` 用同一时钟，显示仍一致 |
| `local_forward.rs` `open` 上限判断 | 已到期但任务未收尾的条目仍计入 `limit`（`state()` 会过滤掉它们） | 极端情况下界面显示 2 个却返回 `too_many_services`，窗口约等于任务唤醒延迟 |
| `local_forward.rs` `serve` | 每个转发端口的并发连接数无上限（与桌面 `forward_forever` 一致；桌面 Tauri 侧有 `Semaphore::new(12)`，Android 侧没有） | 本机其他应用可以打满 |
| `management.rs` `nativeLocalForwardState` / `Stop` | 接收 `dataDir` 但 Rust 侧忽略（进程级单例） | 切网靠 `ManagementPane.stillOnSameNetwork()` 清空，语义正确但签名有误导性 |
| `open_service` 整体耗时 | 查服务列表（20 秒上限）+ 探活（20 秒上限）仍串行 | 管理页 `worker` 只有 2 个线程、16 队列，两次「打开服务」并发仍会占住查询；本轮只去掉了重复的那一次预检（60 秒 → 40 秒） |

本机已执行：`cargo test -p nexus-cli --test local_forward`（2 个 real 场景通过）、`cargo test -p nexus-android`（55 项通过，含 `local_forward::tests`）、`cargo check -p nexus-android --all-targets`、`npm run build`、`python3 tools/check.py`、`python3 tools/manual_check.py`。
