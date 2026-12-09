# 临时分享原始 TCP 服务：浏览器直连与访客引导（R160、R161）

来源：[实测需求](../requirements-from-field-testing.md) C5「分享链接支持 TCP/UDP 服务」。实现基线 `main@c50bb25`（v0.6.4），分支 `b3-c5`，协议 19.18（编号由主线合并时统一调整）。

## 现状（基线 c50bb25）

- `nexus share create`（R73/R93）只能分享工作区、`--proto http` 的网页服务和只读终端；`--service` 指向其他协议的服务时报错。
- 登录后的网页节点已有 R78 浏览器 VNC：浏览器里的 WASM WebNode 经端到端加密的 iroh QUIC 直接说 RFB，锚点只做中继，看不到明文。
- #116（W4）在访客页显示“传输保护：浏览器至分享设备端到端加密”、剩余次数和过期时间。
- 访客分享的服务连接 `ShareServiceConnect { token }` 在设备上就是到服务端口的字节管道（`Dispatch::Pipe`），没有撤销/到期的断开。

## 设计决定

| 问题 | 决定 | 理由 |
| --- | --- | --- |
| 分享目标怎么表示 | 协议 19.18 在 `ShareTarget` 末尾追加 `Tcp { name, proto, view_only }`；`--proto http` 仍是 `Service` | 访客要知道协议才能选浏览器直连或桌面引导；只追加嵌套枚举变体，旧编码不变（`tests/fixtures/19.18.txt`） |
| 访客连服务的请求 | 复用 `ShareServiceConnect { token }`，不加新的 `Request` 变体 | 网页节点（wasm32）上 `Request` 末尾的变体被 cfg 掉，新增变体会让序号错位；令牌只对应一个服务，授权面不变 |
| VNC 只读 | 默认只读；分享设备在转发时用 `rfb::ViewOnlyFilter` 解析访客发来的字节：握手放行、ClientInit 的共享标志强制为 1、只放行 SetPixelFormat/SetEncodings/FramebufferUpdateRequest，丢掉键盘/鼠标/剪贴板；不支持的认证方式（VeNCrypt、TLS 等之后无法解析）或认不出的消息直接断开 | 访客页面不可信，只读必须由分享设备执行；失败即关闭。`--allow-input` 显式放开 |
| 撤销/到期 | 新的 `serve_share_pipe`：订阅名册纪元（撤销时递增），重新校验令牌；到期计时；任一成立即断开 | 与只读终端分享（R73）同一机制；长连接（VNC/SSH）不能在撤销后继续 |
| 协议变化 | 访客连接时若服务已改成别的协议，拒绝（`Denied`，“协议已经改变，这项分享已失效”）；网页服务分享同样要求仍是 http | 分享只授权到创建时那一个服务、那一种协议 |
| SSH 网页终端 | **本次不做**，拆为后续需求（待编号） | 需要 WASM SSH 客户端（`russh` 依赖 tokio net / 原生加密后端，wasm32 下要单独移植，且网页 wasm 有 1.25 MB gzip 预算）；SSH 分享先走桌面命令行（含 `ProxyCommand` 用法） |
| 桌面引导用 CLI 还是 `nexus://` | 只做 CLI：`nexus connect --share '<链接>' [--listen 地址:端口]`，落地页给出可复制命令 | 自定义协议要安装器注册系统 URL 处理程序，CLI 发行包没有安装器；复制命令跨平台、可审计、不需要浏览器探活本机端口（避免 PNA/混合内容与无鉴权 localhost） |
| 临时凭据 | 分享链接本身：只授权那一个服务，`--ttl`、`--max-uses`、撤销沿用 R73/R93 四态；命令用只在内存里的临时身份，打开时扣一次次数，之后的本机连接只认这个身份 | 不再签发 agent 凭据，避免扩大授权面（agent 证书授权的是成员网络里的能力） |
| 手机 App | 落地页给出“手机 Nexus App”卡片，说明当前 App 还不能直接打开分享（后续需求），给出 Android 安装包下载；**不放可点的“在 App 中打开”** | App 承接分享需要访客会话、凭据隔离与转发，不是改 intent 的小改动；用户另有 Android 草稿 PR，本次不改 Android 代码，避免冲突 |
| UDP 服务 | 创建时拒绝并说明（“临时分享暂不支持 UDP”） | 访客没有数据报转发通道（`SvcDatagram` 只给成员）；后续需求 |

## 功能点

### R160 纯浏览器档

- FP-160-01 `nexus share create --service <vnc 服务>` 得到 `ShareTarget::Tcp { proto: "vnc", view_only: true }`；`--allow-input` 得到 `view_only: false`；`--allow-input` 用于非 VNC 服务时拒绝。
- FP-160-02 访客页面（W4）识别 TCP 分享：标题“远程桌面分享：<名字>”，元信息多一项“权限”（只读观看 / 允许操作 / 仅限这一个服务），三档卡片：浏览器直接打开、桌面命令行、手机 Nexus App。
- FP-160-03 浏览器档只对 VNC 可用：可填 VNC 密码，在页内画布显示画面；只读分享不挂键盘鼠标监听，分享设备也拦下输入；SSH/RDP/其他协议此卡置灰并说明原因（SSH：网页 SSH 终端尚未提供）。
- FP-160-04 撤销、过期后，正在看的访客被断开，重连被拒，页面显示“分享已失效或过期”；次数用尽后新访客打不开。
- FP-160-05 网页节点核心 `GuestShare::run_desktop` 与登录后的 `WebNode::run_desktop` 共用 `run_rfb`（重连、心跳、输入换算不变）。

### R161 访客引导

- FP-161-01 `nexus connect --share '<链接>' --listen 127.0.0.1:<端口>`：不需要入网和常驻程序；打开分享（扣一次次数）、先试连一次再监听，输出“分享 <编号>：<设备>/<服务>（<协议>[，只读观看]）→ <地址>”和客户端用法（SSH 给 `ssh -p`）。
- FP-161-01a `--listen` 只接受回环地址；`0.0.0.0` 等对外地址以 107 拒绝（否则等于把分享转借给局域网里的其他机器）。
- FP-161-02 不给 `--listen` 时标准输入输出接到服务（可作 `ssh -o ProxyCommand="nexus connect --share '<链接>'" 用户@任意名`）。
- FP-161-03 撤销后：已有连接被分享设备断开；新连接被拒，命令以拒绝的退出码 105 结束并说明原因；次数用尽的链接再次使用被拒（105）；链接格式不对 107；文件/终端分享说明“在浏览器里打开”。
- FP-161-04 落地页桌面卡给出可复制命令（链接用单引号转义）、按协议建议的本机端口（ssh 2222、vnc 5901、rdp 13389、其他 15000）和下一步；未安装时链接到 Releases 标准安装包。
- FP-161-05 手机卡如实说明 App 尚不能承接，给出 Android 安装包下载；没有可操作的假入口。

### D2 本机管理界面：新建服务分享

- FP-D2-01 本机临时分享面板内“新建服务分享”：服务下拉（本机发布的服务及协议，UDP 置灰）、有效期 30 分钟/1 小时/24 小时、最多打开次数（留空不限）、仅 VNC 出现“允许访客操作键盘鼠标（默认只读观看）”。
- FP-D2-02 经白名单 `management::Request::LocalShareServices {}`、`LocalShareCreate { service, ttl_minutes, max_uses, allow_input, confirmed }`；须 `confirmed`，有效期 1 分钟–7 天，服务名须是标识符。
- FP-D2-03 链接只在创建结果里显示一次（可复制），列表仍不显示链接或令牌；列表显示“远程桌面 VNC · 只读 / 可操作”、SSH 等协议。

## 自然语言用例与验收

| 用例 | 期望 | 自动化 |
| --- | --- | --- |
| 访客打开默认 VNC 分享并按键、点击 | 画面出现；按键与点击后画面不变 | `share_tcp::shared_vnc_is_view_only_in_the_browser_by_default`（sim + real）；`tools/web-e2e` 第 5 步（Chromium） |
| `--allow-input` 的 VNC 分享 | 按键改变颜色、点击画出白点 | 同上 |
| 正在看时分享被撤销 | 访客结束，原因含“撤销”，错误码 Denied | `shared_tcp_service_is_cut_off_when_revoked_expired_or_used_up`；web-e2e 显示失效态 |
| `--ttl 3s`，看着到期 | 到期断开；之后打不开 | 同上 |
| `--max-uses 1` 第二个访客 | 打不开（Denied） | 同上；CLI 访客 105 |
| SSH 分享在浏览器里当桌面看 | InvalidInput；页面浏览器卡置灰 | `shared_service_scope_and_unsupported_cases`；`web/share.test.mjs` |
| UDP 服务分享、非 VNC 加 `--allow-input` | 拒绝并说明 | 同上 |
| 分享后把服务改成别的协议 | 访客被拒 | 同上 |
| 不在网络里的电脑用链接连 SSH 服务 | 本机端口回声正常；同一进程第二个连接不扣次数；撤销后连接关闭、命令以 105 结束；`--listen 0.0.0.0:…` 被拒（107） | `desktop_guest_connects_with_the_share_link_only`（real，真实二进制） |
| 管理界面创建 VNC 分享 | 须确认、UDP 拒绝、默认只读、列表不含链接；撤销后访客被拒 | `management_creates_a_service_share_with_scope_and_states`（real）；`apps/nexus-management/tests/ui.test.mjs`（Chromium） |
| 管理界面点「创建分享」（第四批） | 先弹确认：分享的服务与范围（只此一个服务）、只读观看或允许操作、有效期、次数上限、「链接即凭据」提示；确认前与取消都不发 `local_share_create`，确认框打开时表单与「创建分享」锁定；点「确认创建」才发一次请求 | `apps/nexus-management/tests/ui.test.mjs`（Chromium）`PASS(chromium)`；真实 `nexus ui` + 无头 Chrome 产品路径 `tools/nexus_ui_check.py`（取消后 `share ls` 为空、确认后只多一个）`PASS(real)`（2026-12-08，`b4-d`） |
| 只读过滤器面对恶意字节 | VeNCrypt、未知消息、超长剪贴板、非 RFB 断开；3.3 等到服务端认证方式；逐字节一致 | `nexus-net-core` `rfb::tests::view_only_filter_*` |

## 验收记录（2026-12-07，分支 `b3-c5`）

- `cargo test -p nexus-cli --test share_tcp`：8 通过（sim + real），2 项 sim 按设计跳过；`--test share`/`web_desktop`/`management`/`terminal` 回归通过。
- `cargo test -p nexus-net-core --lib rfb`、`-p nexus-wire --test compat`、`-p nexus-web-core` 通过；wasm `cargo check --profile wasm --target wasm32-unknown-unknown -p nexus-web` 通过（wasm gzip 约 1.21 MB，未超 1.25 MB 预算）。
- `web/share.test.mjs`、`web/desktop.test.mjs`、`apps/nexus-management` `npm test`（Chromium）通过。
- `tools/web-e2e`（真实二进制 + Chromium）通过，含第 5 步远程桌面分享：三档、只读按键不改画面、撤销后显示失效。
- 产品路径自审发现并修复：`nexus connect --share --listen` 原先接受 `0.0.0.0` 等对外地址，会把分享转借给局域网，改为只接受回环地址（FP-161-01a）。

## 设计稿登记（Stitch）

| 项 | 值 |
| --- | --- |
| 项目 | `10588054358127838992`（Nexus Next · 当前需求工作稿），设计系统 `assets/978bbc71391f43749aff2eca250d0199` |
| W4 访客分享落地页 · 原始 TCP 服务（三档） | 屏幕 `e6a663d040294eaa90f540da6efd1936`（2026-12-07，R160/R161，对应历史屏 W4） |
| D2 设备与服务 · 本机临时分享（新建服务分享） | 屏幕 `0d72bf9cf4b341b98e56c015d020cb0f`（2026-12-07，R160/R161，对应历史屏 D2） |
| D2 设备与服务 · 本机临时分享 · 新建分享确认 | 屏幕 `dde8a50e12244550b16237646f615f8c`（2026-12-08，R160/R161，统一设计系统 `assets/13467485382575854519`，实现基线 `2ec2452`） |
| 实现基线 | `c50bb25` |
| 备注 | 第一次生成 W4 时 MCP 超时（结果未知，`list_screens` 返回空，无法定位），重新生成得到上面的屏幕；若项目里另有一张同名早期 W4 稿，以上面的 ID 为准 |

与设计稿的差异：

- W4：实现里三档卡片之后才出现远程桌面画布（点“在此页打开远程桌面”后），失效态显示在画布区域里，与稿一致；稿里“SSH 时此卡变灰”的说明在实现里只在 SSH 分享时出现。顶部“无需登录 · 访客模式”徽章沿用现有页头的“访客（只读）”。
- D2：实现放在现有“本机临时分享”面板里（不改 App.tsx 导航），有效期用单选按钮代替分段按钮；稿中的“空态/错误态示例区”是说明用，实现按实际状态显示。
- D2 新建分享确认：稿里是页面中央的模态对话框、写出具体到期时刻；实现用现有 `ConfirmSurface` 出现在“新建服务分享”表单下方（不加遮罩），有效期写时长“（从创建时起算）”而不是预先算出的到期时刻（到期时刻以创建结果与列表为准）。其余内容一致：服务与范围、只读/允许操作、次数上限、黄色「链接即凭据」提示、「确认创建」「取消」。

## 未验证的边界

- 真实 VNC 服务端（x11vnc、TigerVNC、macOS 屏幕共享）经只读过滤：`NOT_RUN`（R78 的 `tools/vnc_compat.sh` 未加只读分享的场景）。macOS 屏幕共享用 Apple 认证（类型 30）时只读分享会断开（不支持的认证方式，失败即关闭）。
- 公网锚点 + 中继下的 CLI 访客：`NOT_RUN`（测试只覆盖 `--local-only` 直连）；链接里的中继来自分享设备的地址提示。
- Windows/macOS 上的 `nexus connect --share`：`NOT_RUN`。
- 后续需求：网页 SSH 终端（已由 R164 实现）、UDP 服务分享、Android App 承接分享链接（已由 R166 实现，见 [Android 打开分享链接](share-android-app.md)）。
