# 网页节点迭代（R169–R171 第一批）

浏览器网页节点门户（`web/` + `crates/nexus-web` + `crates/nexus-web-core`）在手机浏览器、借用电脑、iOS（没有原生应用）上的补齐。实现基线 `2a9c9d8`。

## 设计稿（Stitch，统一设计系统 `assets/13467485382575854519`）

| 屏幕 ID | 内容 | R |
| --- | --- | --- |
| `80efa73c73c842df9368cb0c05b69ec6` | 手机：选择终端会话（列表/新建/空态/读取失败）+ 全屏终端与辅助键栏 | R169、R170 |
| `ab542ad5ebe14f9d9b73794fc7f4fff8` | 手机：收件箱（待审批、需签名单、问题、agent 会话与只读查看、最近结局、不可达/无授权说明） | R171 |

与设计稿的已知差异：收件箱稿画了 Android 底部五个标签，网页门户没有底部导航，只取页面内容；稿里的“每 5 秒刷新”按现有审批轮询（3 秒）实现。

## 功能点（Given / When / Then）

### R169 辅助键与视口
- F169-1 Given 触屏或窄屏打开终端，Then 显示辅助键栏；桌面宽屏无触屏不显示。
- F169-2 Given 点 Ctrl 后在软键盘输入 `c`，Then 对端收到 `0x03`，Ctrl 自动解除；再次点 Ctrl 取消锁定不发字节。
- F169-3 Given 点 ↑ / Esc / Tab / Home / PgUp，Then 发出与 xterm 桌面键盘相同的序列。
- F169-4 Given 软键盘弹出使可见高度变小，Then 终端行数减少并向对端发送新尺寸；收起后恢复。
- F169-5 Given 剪贴板读取被拒，Then 提示且不发送任何字节。
- F169-6 只读终端（访客、收件箱只读查看）不显示辅助键。

### R170 会话选择
- F170-1 Given 设备上有会话 main、build（agent 建立），When 点「终端」，Then 列出两项、build 标出 agent，点 build 进入 `设备 / build`。
- F170-2 输入新名称 `work` 打开，Then 新建并进入；非法名称在本地提示，不发请求。
- F170-3 没有会话时显示空态文案；列出失败时显示原因，仍可打开 main。
- F170-4 能列出但无终端授权时，进入失败并说明（权限不因列表放宽）。

### R171 网页收件箱
- F171-1 Given 通行密钥有 `approval.*@**`，When agent 命中 ask，Then 收件箱出现该单子，可放行一次/10 分钟/拒绝，结局出现在“最近的裁决”。
- F171-2 Given 通行密钥没有审批授权但有终端授权，Then 只看到 agent 会话并显示“没有审批授权”说明；看不到单子、问题、结局。
- F171-3 Given agent 会话 deploy，When 只读查看，Then 收到输出但不发送按键、不改尺寸；When 结束并确认，Then 会话结束且目标设备审计有记录。
- F171-4 需签名单只显示、无放行按钮；按次传感器单不出现。
- F171-5 agent 凭据请求 Inbox 仍被拒（105）并记审计。
- F171-6 目标设备不接受网页登录的 Inbox（旧版本），Then 退回显示待审批与问题，标“版本较旧”。

## 验收记录

### R169、R170（分支 `r169-r170`，基线 `8959f24`，2026-12-09，云端机器 Linux x86_64，Chromium 1243 无头）

| 项 | 命令 | 结果 |
| --- | --- | --- |
| 页面逻辑单测（键→字节、一次性修饰、显示条件、视口留白、会话名规则、选择视图与 DOM） | `node --test web/*.test.mjs`（新增 `web/terminal-ui.test.mjs` 26 例） | PASS（55/55） |
| 仓库检查 | `python3 tools/check.py`；`python3 tools/check.py --self-test` | PASS |
| WebAssembly 目标检查 | `bash tools/build-web.sh --check` | PASS |
| 页面完整构建 | `bash tools/build-web.sh`（wasm-bindgen 0.2.130、binaryen 123） | PASS；wasm gzip 1243 KB（本次未改 Rust） |
| 手机视口产品路径 F169-1～6、F170-1～4 | `node tools/web-e2e/mobile-terminal.mjs`（真实 `nexus` 常驻程序 laptop 锚点 + home，390×844 触屏，虚拟认证器） | PASS(chromium)：空态文案；非法名 `my session` 本地提示且设备上无此会话；新建并进入 `home / build`；辅助键 17 个、在可见区域底部；对端 `read` 收到 Ctrl→a `01`、↑ `1b 5b 41`、Esc Tab Home PgUp ~ `1b 09 1b 5b 48 1b 5b 35 7e 7e`、Ctrl+← `1b 5b 31 3b 35 44`、取消 Ctrl 后 a `61`；Ctrl+C 打断 `sleep`；剪贴板被拒提示且终端无变化，允许后粘贴执行；软键盘模拟：对端 44 行 → 布局视口缩小（Android）21 行、只缩 visualViewport（iOS）23 行且键栏底边贴可见区域底部 → 收起后 44 行；再次进入列出 build 与客户端数；只有 `term.session.list` 的通行密钥进入失败并说明“访问被拒绝”；只有 `term.session.attach` 的读不到列表并说明“无权列出会话”，仍可打开 main；访客只读终端与桌面宽屏无触屏不显示辅助键 |
| 既有浏览器 E2E（改为经会话选择进入） | `node tools/web-e2e/run.mjs`（未给 `--sshd`，第 6 步跳过） | PASS(chromium)；上手 3 步，从点登录到提示符 751 毫秒 |

未覆盖与差异：

- agent 建立的会话标“agent”：线上 `SessionInfo` 只有 name、clients、created_at、size，没有建立者；按约定不改协议，页面与视图模型已支持可选 `agent` 字段，当前不会出现标签。F170-1 的 agent 标注未实现（FEATURES 中 R170 因此标为部分实现），需另立协议改动。
- 真实手机软键盘（iOS Safari、Android Chrome）、输入法组合输入与长按粘贴 `NOT_RUN`；上面的键盘为无头浏览器里的视口模拟。
- 收件箱只读查看在本节写成时尚未实现，后来随 R171 实现（见下节）；只读终端不挂辅助键的约定：调用方不调用 `mountKeyBar`，或以 `shouldShowKeyBar({ readOnly: true })` 判定。

### R171（基线 `8959f24`，云端 Linux 容器，2026-12-09）

实现：常驻设备 `Request::Inbox` 接受网页登录（协议 19.26，见 [protocol.md](../protocol.md#1926网页收件箱r171)）；网页节点核心 `WebNode::inbox`、
`watch_session`（附着不新建、丢弃按键与尺寸）、`session_kill`；页面逻辑在 `web/inbox.mjs`，`app.js` 只挂接。

| 项 | 命令 | 结果 |
| --- | --- | --- |
| F171-1…5 场景 | `cargo test -p nexus-cli --test web_inbox`（仿真 + 真实后端各 3 个场景；仿真另跑种子 2–5） | PASS(sim)、PASS(real，本机回环常驻程序) |
| F171-6 旧版本退回 | `cargo test -p nexus-web-core`（`inbox::tests`：次版本 < 26 的 `Denied` 与 `UnsupportedVersion` 退回、≥ 26 的拒绝不算旧版本） | PASS（单元）；与真实旧版本二进制混跑 NOT_RUN |
| 页面逻辑 | `node --test web/*.test.mjs`（`inbox.test.mjs` 5 项） | PASS |
| 回归 | `agent_inbox`、`web_approval`、`ask_human`、`signed_approval`、`phone_sensors`、`nexus-wire --test compat`、`nexus-runtime --lib` | PASS |
| 门禁 | `python3 tools/check.py`、`--self-test`；clippy（wire、web-core、runtime、testkit、nexus-web 原生与 wasm32、nexus-cli 相关测试）；`bash tools/build-web.sh --check` | PASS |
| 产品路径 | `node tools/web-e2e/inbox.mjs --nexus <debug nexus> --dist web/dist --chrome /opt/pw-browsers/chromium-1243/chrome-linux64/chrome`：无头 Chromium、390×844 触屏视口、虚拟认证器、laptop（开发锚点）+ home 两个真实常驻程序。通行密钥登录 → 收件箱出现 agent 会话 → agent 命中 ask、放行一次、命令输出、结局进“最近的裁决” → 只读查看看到会话已有输出、键入不送达、改视口后会话尺寸不变、页面不被撑宽 → 结束（确认文案“结束会话 home/deploy？此操作记入审计”）→ 会话结束、home 审计有 `term.session.kill` 主体 phone | PASS（连续 3 次）；“页面不被撑宽”断言在去掉对应 CSS 时失败（负向验证） |
| 既有 L4 | `node tools/web-e2e/run.mjs …`（无 `--sshd`） | 审批步骤（`#approval-list` 放行一次）及其余步骤通过；末尾 WebAssembly 体积预算失败：本机没有 binaryen，`wasm-opt` 用空操作代替，体积未优化，与本改动无关，CI 上以真实 `wasm-opt` 为准 |

未覆盖：真实手机浏览器与真实通行密钥（BLOCKED(real-device)）；与 19.22–19.25 旧二进制混跑（NOT_RUN）；需签名单在页面上的显示只有单元测试与场景（`signature_required`）覆盖，浏览器里未构造签名单。

# 第三批：R178 上传、R179 美化与载入进度

## 设计稿（Stitch，统一设计系统）

| 屏幕 ID | 内容 | R |
| --- | --- | --- |
| `7b06037cd508489a8af45926f8e1775e` | 手机：载入进度（六步、字节进度、失败与重试）、登录、首页（分段标签、设备卡片、本机硬件） | R179 |
| `98d8da959dd34c14ad58cf01f012365c` | 桌面：顶部条与左侧窄导航、设备卡片网格、收件箱摘要、文件与拖拽上传（进度、已提交版本） | R178、R179 |

差异：稿里设备卡片有 RTT 等测量字段，网页节点没有实测时只显示“未测”，不编造；登录有效期按 R31 实际值显示。

## 功能点

### R178
- F178-1 Given 通行密钥有 `drive.write@<存储>/drive/notes`，When 在 notes/ 上传 a.txt，Then 页面显示进度并“已提交 · 版本 xxxxxxxx”，另一台设备 `drive sync notes` 后读到相同内容，`drive log` 有“网页上传：a.txt”。
- F178-2 没有写授权：不显示上传入口并说明；直接调用被拒（denied）且存储设备审计有记录。
- F178-3 同名文件：提示覆盖；覆盖后历史保留旧版本。
- F178-4 存储设备上有更新提交：自动取回重试一次成功；人为制造持续冲突时失败并说明，不覆盖。
- F178-5 超过 100 MB 在本地拒绝，不发请求；中途断线提交不生效。

### R179
- F179-1 打开页面显示六步载入进度，核心下载显示字节和百分比，完成后进入登录/首页。
- F179-2 中继连不上时停在“连接中继”并显示原因与「重试」，重试成功后继续。
- F179-3 手机视口为分段标签、桌面为左侧导航，所有既有功能入口仍可达（现有浏览器 E2E 全部通过）。
- F179-4 「退出并清理」后回到登录页，页面存储为空、转发程序已注销。
- F179-5 访客分享页显示载入进度。

### R179 验收记录（分支 `r175`，基线 `434bf8e`，2026-12-09，云端 Linux x86_64 容器，Chromium 1243 无头）

实现：页面逻辑在 `web/portal.mjs`（进度状态机、分区、有效期、设备卡片模型、按块下载），`app.js` 挂接；`index.html`/`app.css` 按统一设计系统重做。
网页节点核心只加了可选回调：`Browser.login(..., on_stage)`、`Browser.open_share(link, on_stage)` 在连接中继（带中继地址）和连上之后各通知一次；
连中继改为等到中继真正连上（`IrohTransport::relay_online`，15 秒为限，超时报“连接中继超时（15 秒）：<最近一次错误>”），以前连不上时要到登录那一步才报错。线上协议与权限不变。

| 项 | 命令 | 结果 |
| --- | --- | --- |
| 页面逻辑单测（进度各状态、字节/百分比、压缩传输不算百分比、已用时间不计等待、重试只重做失败及之后的步骤、失败原因、分区与角标、有效期提示、设备卡片不编数字、进度与导航的 DOM） | `node --test web/*.test.mjs`（新增 `web/portal.test.mjs` 15 例；`inbox.test.mjs` 增加 onView 断言） | PASS（75/75） |
| 仓库检查 | `python3 tools/check.py`；`--self-test` | PASS |
| Rust | `cargo clippy --locked -p nexus-web -p nexus-fabric-iroh -- -D warnings`；wasm32 目标 `cargo clippy -p nexus-web`；`cargo test -p nexus-web`；`bash tools/build-web.sh --check` | PASS |
| 页面完整构建 | `bash tools/build-web.sh`（wasm-bindgen 0.2.130、binaryen 123） | PASS；wasm gzip 1254 KB（R169 记录为 1243 KB，+11 KB 来自等中继连上）；`run.mjs` 的预算检查 1 297 535 字节 ≤ 1.25 MB，余量约 13 KB |
| F179-1～5 产品路径 | `node tools/web-e2e/portal.mjs`（真实常驻程序 laptop 锚点 + home；390×844 触屏与 1440×900 两个视口；虚拟认证器） | PASS(chromium)，最终代码连续 2 次：限速 1.5 MB/s 下核心下载出现中间百分比与“x MB / 2.86 MB”，六步依次进行中→完成，连接中继显示“经 localhost:8100”，已用 2.5–2.9 秒；手机为顶部分段标签、卡片“在线 / 经中继 / RTT 未测”、页面不被撑宽、四个分区可达；agent 命中 ask 时收件箱角标 1 与摘要卡出现，拒绝后消失；访客分享四步完成且没有通行密钥步骤；退出并清理 122–128 毫秒内设备上的终端客户端离开、localStorage/sessionStorage/cookie/IndexedDB/Cache/转发程序全空、顶部条清空、可再次登录；把页面时钟拨到到期前 4 分钟后出现“登录还有 5 分钟到期”提示；拦截中继 WebSocket 后停在“连接中继”（“连接中继超时（15 秒）：Failed to connect to relay server”），之后两步仍为等待，放开后「重试」登录成功；桌面为左侧导航（宽 ≤ 260、在设备列表左边）且顶部条显示经锚点路径 |
| 负向验证 | 退出时立即释放登录对象（`session.free()`）的版本 | `portal.mjs` 失败：“退出 13890 毫秒后才离开会话：不是主动离开”（设备靠 15 秒无心跳才判定）；改为离开后 3 秒再释放后通过 |
| 既有浏览器 E2E（按分区导航更新了选择器：收件箱、文件、本机硬件需先点分区） | `node tools/web-e2e/run.mjs --sshd …test_sshd`（1280×720 桌面布局）；`mobile-terminal.mjs`；`inbox.mjs` | PASS(chromium)：run.mjs 全部步骤含 SSH 分享与体积预算，登录 355 毫秒、点登录到提示符 728 毫秒；mobile-terminal 与 inbox 全部通过 |

截图（deviceScaleFactor 2）：手机载入中、登录、首页、收件箱角标、本机硬件、到期提示；桌面首页、本机硬件、中继失败。本机路径 `/home/user/r175-shots/`，不提交到仓库。

与设计稿的差异：

- 设备卡片：稿里的 RTT 数值、“最后在线 3 小时前”网页节点拿不到，RTT 一律显示虚线“RTT 未测”；状态只分在线 / 连不上 / 状态未知（无授权或其他错误），连不上不写成“离线”（查询失败不等于设备离线）；路径为直连 / 经中继 / 路径未知。
- 服务入口按现有实现：HTTP 服务是“名称 ↗”链接、VNC 是“名称（远程桌面）”按钮，放在卡片中部；稿里“无可用服务”的空态没有单独文案（没有服务时不显示这一行）。
- 手机顶部条：稿里把标签、有效期、退出放在一张卡片里，实现放在顶部条（窄屏隐藏“Nexus”字样）；稿里底部的 Android 五标签不属于网页门户，未实现。
- 桌面：稿里“文件与工作区笔记”与收件箱摘要并排在设备页；实现里设备页下方只有收件箱摘要（有待办或会话时出现），文件在“文件”分区（R178 的上传在那里接入）。
- 载入进度：通行密钥验证需要用户点按钮，所以前两步完成后先显示登录卡片，点了再回到进度；重试连接中继或登录设备时要重新验证通行密钥（每个临时身份只能登录一次）。已用时间不计等用户点按钮的时间。
- 失败时“查看原因”按钮没有做：原因直接写在失败的那一步里。

未覆盖：真实手机浏览器、真实通行密钥与真实网络（BLOCKED(real-device)）；12 小时到期本身没有等待（只拨了页面时钟）；“浏览器不支持通行密钥”的失败文案只有单测；中继失败以浏览器内拦截 WebSocket 模拟，未用真实断网；深色主题未截图核对。

## 验收记录（第三批）

### R178（分支 `r174`，基线 `434bf8e`，2026-12-09，云端 Linux x86_64 容器，Chromium 1243 无头）

实现：网页节点核心 `WebNode::drive_upload`（`crates/nexus-web-core/src/upload.rs`）在浏览器里切块、生成文件清单、目录和提交
（说明“网页上传：<文件名>”，设备名为通行密钥标签，父提交为存储设备的头），用已有的 `DriveHave` + `DrivePush` 推送，
**协议不变（仍为 19.26，未升 WIRE_MINOR）**；存储设备原有的 `drive.write@<存储设备>/drive/<工作区>` 判定已覆盖网页登录（`check_web`），运行时未改。
被拒（别处有更新提交）时取回新头、在其上重新生成，重试一次；仍被拒返回 `InvalidState`“刚被别处修改…没有覆盖”。
同名且未要求覆盖返回 `Exists`，不提交；目录不能被文件覆盖。100 MB 上限在任何请求之前检查。
上传入口的判定：打开目录时发一个空的 `DriveHave`（与推送同一项授权、不传内容），被拒（Denied）就不显示入口并说明需要的 `--grant`；存储设备对每次判定记审计（允许/拒绝各一条）。
中途断开/离开页面：存储设备只在收齐对象且新头是当前头的后代时移动头，不留半个提交（已收到的对象成为无引用对象，不可见）。
页面逻辑在 `web/upload.mjs`，`app.js`/`index.html`/`app.css` 只加了文件分区里的挂接与上传行样式。

| 项 | 命令 | 结果 |
| --- | --- | --- |
| F178-1…5 场景（仿真 + 真实后端各 4 个） | `cargo test -p nexus-cli --test web_upload` | PASS(sim)、PASS(real，本机回环常驻程序)；负向验证：把重试次数改成 0 时 `web_upload_retries_once_and_never_overwrites_newer_commits` 的 sim/real 均失败 |
| 回归 | `cargo test -p nexus-cli --test web_drive --test web_inbox`；`cargo test -p nexus-web-core` | PASS |
| 页面逻辑 | `node --test web/*.test.mjs`（新增 `web/upload.test.mjs` 7 项：本地上限与文件名、超限不读不发、覆盖/取消、失败说明不生效、无授权隐藏入口、进度行/版本/串行/拖拽、触屏拍照入口） | PASS（67/67） |
| 门禁 | `python3 tools/check.py`、`--self-test`；clippy `-D warnings`（nexus-web-core、nexus-testkit、nexus-web 原生 `--all-targets`，nexus-web wasm32，nexus-cli `--test web_upload`）；`bash tools/build-web.sh --check` | PASS（wasm32 clippy 只有 vendored noq-udp 既有警告） |
| 页面完整构建 | `bash tools/build-web.sh`（wasm-bindgen 0.2.130、binaryen 123） | PASS；wasm gzip 1276 KB |
| 产品路径 | `node tools/web-e2e/upload.mjs --nexus <debug nexus> --dist web/dist --chrome /opt/pw-browsers/chromium-1243/chrome-linux64/chrome`：真实 laptop（开发锚点）+ home（存储设备）常驻程序，无头 Chromium、虚拟认证器。登录 → 文件 → 浏览 notes → 「上传」选 a.txt → 行显示“已提交 · 版本 xxxxxxxx”、进度 100%、列表刷新、home 的头与页面版本一致 → laptop `drive sync` 后内容逐字节相同、`drive log` 顶部“网页上传：a.txt”、设备 phone → 同名：行内“覆盖 / 取消”，取消不提交，覆盖后新内容、`--at <旧版本>` 读到旧内容 → 拖拽到目录区上传 → 100 MB + 1 字节本地拒绝、home 无新的 drive.write 审计且头不变 → 只读通行密钥（手机视口）不显示上传入口、说明 `drive.write@home/drive/notes`、home 审计有 reader 的拒绝 | PASS(chromium)，连续 3 次；首次运行发现 `.upload-bar` 的 `display:flex` 盖过 `hidden`（无授权仍显示入口），已加 `#files-upload [hidden]` 修复后通过 |
| 既有 L4 收件箱 | `node tools/web-e2e/inbox.mjs …` | PASS(chromium) |

未覆盖：

- 真实手机浏览器的拍照/相册选择与真实通行密钥 `BLOCKED(real-device)`；触屏「拍照」入口（`accept="image/*" capture="environment"`）只有单元测试。
- 浏览器里的中途断线/离开页面 `NOT_RUN`：由场景 `web_upload_rejects_big_files_locally_and_leaves_no_partial_commit`（上传到 1 MB 时丢弃，头不变、无半个文件、之后重传成功）覆盖到网页节点核心。
- 持续冲突（F178-4）只在场景里制造；浏览器产品路径没有构造并发提交。
- 浏览器内 100 MB 上传的耗时与内存（wasm 里文件内容约一份拷贝）未测量。
- `drive_can_write` 每次打开目录都在存储设备上记一条审计（允许或拒绝）；如需减少，需另立协议改动（例如登录时下发授权摘要）。

### R178 + R179 合并后（分支 `web-b2`，基线 `5414a87`，2026-12-10，云端 Linux x86_64 容器，Chromium 1243 无头）

合并后两处失败，已修：

- `upload.mjs` 等不到 `#ws-list` 的「浏览」：R179 把工作区移进「文件」分区，用例先点 `[data-nav='files']`（与 `inbox.mjs` 点收件箱分区相同），断言不变。
- `run.mjs` 体积预算（FP-2.5-04，gzip ≤ 1 310 720 字节）超出：合并后 1 321 443 字节（合并前基线 `79285eb` 为 1 295 421；R178 上传约 +16 KB，R179 约 +3 KB）。
  预算不变、功能不减，降到 **1 302 564 字节（余量约 8 KB）**：
  - 网页节点核心的“回应无法理解”不再用 `{:?}` 打印整个回应，改为 `unexpected()` 只给回应的种类序号（“回应无法理解：第 N 种回应”）：
    去掉了所有线上消息类型的 `Debug` 实现，约 −10.6 KB；页面按“无法理解”判断“对方版本较旧”的逻辑不受影响。
  - `upload.rs` 的对象集合从按哈希的 `BTreeMap`/`BTreeSet`（带排序、去重的整套泛型实例）改为列表线性查找（对象只有路径上的目录、清单和提交，块最多约 1600 个）；
    `connect()` 等中继的 `tokio::select!` 改为 `poll_fn`，`nexus-web` 去掉 tokio 的 `macros`：合计约 −7 KB。
  - `chunk::chunk_all` 直接调用 `fastcdc::v2020::cut`（掩码取常量），不在运行时算对数、不复制两张齿轮表，约 −1 KB；
    单测 `chunk_all_matches_fastcdc` 核对与 `FastCDC::new` 逐块相同（切法不变，已有文件去重不受影响）。

| 项 | 命令 | 结果 |
| --- | --- | --- |
| 浏览器端到端 | `node tools/web-e2e/{run,mobile-terminal,inbox,upload,portal}.mjs --nexus target/release/nexus --dist web/dist --chrome …` | 全部 PASS(chromium)；`run.mjs` 报 `wasm_gzip_bytes` 1 302 564（未给 `--sshd`，跳过 SSH 分享一步）；`mobile-terminal.mjs` 紧接 `run.mjs` 运行时有一次等待超时，单独重跑 4 次均通过 |
| 场景与单测 | `cargo test -p nexus-cli --test web_upload`；`cargo test -p nexus-web-core`；`cargo test -p nexus-drive-core` | PASS |
| 门禁 | clippy `-D warnings`（nexus-web、nexus-web-core、nexus-drive-core 原生 `--all-targets`，nexus-web/nexus-web-core wasm32）；`node --test web/*.test.mjs`（82/82）；`python3 tools/check.py` | PASS（wasm32 clippy 只有 vendored noq-udp 既有警告） |

# 第四批：R172 通行密钥签名审批、R173 Web Push 与 PWA

## 设计稿

| 屏幕 ID | 内容 | R |
| --- | --- | --- |
| `45c139a6b1724dbe851228f67ec2a719` | iPhone：通行密钥登记为签名审批设备（已登记/未登记/不支持 UV）、需签名审批卡与 Face ID、验签结果、推送通知开关（主屏幕提示、各设备登记结果、权限被拒、锁屏通知） | R172、R173 |

## 功能点

### R172
- F172-1 Given 通行密钥有 `approval.*`，When 登记为 home 的签名审批设备（UV 断言），Then home 的签名设备列表出现它；移除后消失。
- F172-2 Given 需签名的审批单，When 网页用已登记通行密钥签名放行，Then 目标设备验签通过放行，审计记录签名者为该通行密钥。
- F172-3 断言 UV 位为 0、挑战不是本裁决摘要、签名不符、签名计数回退、未登记的通行密钥：一律拒绝并记审计，单子保持等待。
- F172-4 无签名的网页裁决仍被拒（R137 不变）；拒绝不需签名。
- F172-5 agent 凭据登记或裁决被拒（105）。

#### R172 验收记录（分支 `r172`，基线 `19872d7`，2026-12-10，云端 Linux x86_64 容器，Chromium 1243 无头）

实现要点：协议 19.27（`WebSignerStatus`、`WebSignPrepare`、`WebSignerEnroll`、`WebSignerRemove`、`ApprovalDecideWebSigned`，见 docs/protocol.md）。
挑战由目标设备给出：登记挑战绑定目标设备、浏览器临时身份、凭据编号与时间窗；裁决挑战 = SHA-256(规范 `VerdictStatement`)。
验签（`webauthn.get`、挑战、站点/依赖方、UP+UV、ES256、签名计数不回退）全在常驻程序（`signed_approval::verify_web`），
网页节点只转发字节（`web/signer.mjs` 调 `navigator.credentials.get`，只允许本次登录的凭据、`userVerification: "required"`）。
页面：收件箱「签名审批设备」一节（各设备状态徽标 已登记/未登记/不支持用户验证/需升级该设备，登记/移除）、需签名卡片上
「签名放行一次 / 签名放行 10 分钟 / 拒绝」、结果横幅三态（等待验证 / 验签通过 / 验签未通过或已取消）。

| 项 | 命令 | 结果 |
| --- | --- | --- |
| 场景 F172-1…5 | `cargo test -p nexus-cli --test web_signed_approval`（软件 P-256 WebAuthn 认证器，`SoftAuthenticator` 可单独改 UV、计数、密钥） | PASS(sim)、PASS(real) |
| 单测 | `cargo test -p nexus-core-proto --lib web_signature`（UV=0、挑战不符、冒用凭据编号、计数回退/恒为 0、过期、登记挑战绑定）；`cargo test -p nexus-web-core signer`（旧设备“需升级该设备”）；`cargo test -p nexus-wire --test compat`（19.27 fixtures） | PASS |
| 回归 | `cargo test -p nexus-cli --test signed_approval --test web_inbox`；`cargo test -p nexus-runtime --lib`；`cargo test -p nexus-core-proto -p nexus-web-core -p nexus-wire` | PASS |
| 浏览器产品路径 | `node tools/web-e2e/signed.mjs --nexus target/debug/nexus --dist web/dist --chrome …`：真实 laptop+home 常驻程序、手机视口、CDP 虚拟认证器。登录 → 收件箱 home「未登记」→ `setResponseOverrideBits(isBadUV)` 下点登记：home 拒绝、徽标「不支持用户验证」并说明、home 无登记 → 正常登记：「已登记」、`approval signer ls` 列出 phone/passkey → agent（`--sign term.exec@home`）命中 → UV=0 签名放行：横幅“验签未通过…用户验证”、单子仍在、agent 仍等待、home 审计 `bad_approval_signature` → 签名放行一次：agent 输出正确、横幅“验签通过”、审计签名者 phone → 签名放行 10 分钟 → 另一凭据的单子直接拒绝（不签名）→ 移除：「未登记」、home 列表为空 | PASS(chromium)，1 次 |
| 既有浏览器端到端 | `node tools/web-e2e/{run,mobile-terminal,inbox,upload,portal}.mjs --nexus target/debug/nexus …` | 全部 PASS(chromium)；`run.mjs` 报 `wasm_gzip_bytes` **1 308 795**（预算 1 310 720，余量约 1.9 KB；R178+R179 后为 1 302 564，本项约 +6.2 KB）；未给 `--sshd` |
| 门禁 | clippy `-D warnings`：nexus-web、nexus-web-core、nexus-core-proto、nexus-wire、nexus-runtime、nexus-testkit 原生 `--all-targets`，`nexus-cli --test web_signed_approval`，nexus-web/nexus-web-core wasm32；`node --test web/*.test.mjs`（88/88，含 `web/signer.test.mjs` 6 项）；`python3 tools/check.py`；`bash tools/build-web.sh` | PASS（wasm32 clippy 只有 vendored noq-udp 既有警告） |

说明与未覆盖：

- 拒绝不需签名只对**已登记**为该设备签名审批设备的通行密钥成立；没登记的通行密钥拒绝需签名的单子仍回“需要本人签名确认”（R137 不变）。
- F172-5：agent 凭据经 CLI 裁决（`approval approve`）与查看签名设备被拒（105、记审计）；五个网页签名请求只接受网页登录主体，agent 没有发出它们的入口，由 `web_signer_of` 拒绝（未单独构造 agent 发这些请求的用例）。
- 真实 iPhone / Android 浏览器与平台认证器（Face ID、指纹）`BLOCKED(real-device)`；只有虚拟认证器和软件认证器。多数同步通行密钥签名计数恒为 0，按“恒为 0 允许保持 0”处理，计数回退检测对它们无效。
- 旧版本目标设备：只有单测（`signer::tests`），场景与浏览器里没有旧版本常驻程序 `NOT_RUN`。
- Stitch 稿 `45c139a6…` 的 HTML/截图下载需要授权（401），本次按登记的屏幕说明实现状态 1–3，未逐像素对照：标「设计待复核」。
- wasm 体积余量只剩约 1.9 KB；与 R173 合并时很可能超出预算，需要再省（例如合并签名相关绑定、去掉 `format!`）。
- 与 R173 同用次版本 27，由 Lead 合并时改号。

### R173
- F173-1 门户提供 manifest 与图标，Chromium 判定可安装。
- F173-2 Given 打开推送，When agent 命中 ask，Then 目标设备向（测试用本地）推送服务发出 RFC 8291 加密、带 VAPID 的请求，解密后只有句柄；Service Worker 显示通知，点开进入收件箱。
- F173-3 关闭推送 / 吊销通行密钥 / 撤销审批授权 / 推送服务回 410 后登记删除、旧句柄失效。
- F173-4 推送服务不可用时，审批照常超时拒绝；页面说明登记结果与权限被拒。

### R173 验收记录（分支 `r173`，基线 `19872d7`，2026-12-10，云端 Linux x86_64 容器，Chromium 1243 无头，`nexus` 为 dev 档（opt-level 1）构建）

设计：订阅的 VAPID 密钥对由浏览器在每次打开推送时生成（WebCrypto，ECDSA P-256），私钥经 Nexus 端到端通道随登记交给各设备、页面不保存；
设备一侧做 RFC 8291 加密与 RFC 8292 签名（`crates/nexus-runtime/src/web_push_crypto.rs`，用依赖树里已有的 RustCrypto `p256`/`hkdf`/`sha2`/`aes-gcm`），
网页节点核心（wasm）不带任何密码学代码。协议见 [protocol.md 19.28](../protocol.md)（分支上为 19.27，与 R172 合并时改为 19.28）。

| 项 | 结果 | 证据 |
| --- | --- | --- |
| RFC 8291 附录 A 样例逐字节一致、VAPID JWT 验签、base64url | `PASS` | `cargo test -p nexus-runtime --lib web_push`（5 个） |
| 订阅校验、授权核对（撤销审批授权、同名重新登记、吊销） | `PASS` | 同上（`still_allowed` 单元测试） |
| F173-2 场景：home 发出 aes128gcm + VAPID，假推送服务用订阅私钥解密只得到句柄、验 ES256 签名与 `aud`/`exp`；请求行、头、密文里没有 agent、命令、理由、能力、设备名、通行密钥名、网络 ID；每次推送密文不同；R139 的问题同样推送；网页从收件箱取回单子并放行 | `PASS(sim)` `PASS(real)` | `cargo test -p nexus-cli --test web_push`（`real` 后端为本机回环上的真实 HTTP） |
| F173-3 场景：网页关闭推送、推送服务回 410、吊销通行密钥后登记删除且不再推送；重新打开只发新句柄；无审批授权的通行密钥登记被拒并记审计；agent 不能看推送状态 | `PASS(sim)` `PASS(real)` | 同上 |
| F173-4 场景：推送服务不可用时审批照常超时拒绝（不变成放行），`nexus doctor` 的 `push:web:phone` 为警告“推送不可用…超时拒绝” | `PASS(sim)` `PASS(real)` | 同上 |
| 撤销审批授权（不吊销）的端到端 | `NOT_RUN` | CLI 没有单独修改通行密钥授权的命令（只能吊销后重新登记，凭据 ID 不同，已覆盖）；判定由单元测试覆盖 |
| 页面逻辑（支持判定、iPhone 主屏幕提示、权限被拒、订阅/登记/退订、清理时保留有订阅的转发程序、通知文字、卡片） | `PASS` | `node --test web/push.test.mjs`（13 个） |
| F173-1 manifest、图标（192/512/maskable/apple-touch，`tools/web-icons.py` 只用标准库生成）、theme-color；Chromium `Page.getInstallabilityErrors` 为空 | `PASS(chromium)` | `tools/web-e2e/webpush.mjs` |
| F173-2 浏览器：打开推送 → 两台设备“已登记 2 台”、home 的 `push status` 与 doctor 列出 `web:phone`；agent 命中 ask → 假推送服务（Node 实现）解密只得到句柄、验签通过；推送交给转发程序 → 通知“Nexus · 有新的待办，点开查看”；点开 → 门户切到收件箱、取回单子并放行 | `PASS(chromium)`（订阅与点击是替身，见下） | 同上 |
| F173-3 浏览器：关闭推送 → home 删除登记、页面退订、之后不再推送；「退出并清理」→ 各设备删除登记、转发程序注销；只关页面不退出 → 转发程序留下，推送仍显示通知 | `PASS(chromium)` | 同上 |
| F173-4 浏览器：通知权限被拒时说明去系统设置、开关保持关；iPhone 未添加到主屏幕时提示且开关不可用 | `PASS(chromium)` | 同上（截图手机 390×844） |
| 既有 `run.mjs`、`mobile-terminal.mjs`、`inbox.mjs`、`upload.mjs`、`portal.mjs` | `PASS(chromium)` | `mobile-terminal.mjs` 第一次运行出现一次 `TimeoutError`，重跑通过（与本改动无关的偶发） |
| wasm 体积 | `PASS` | `run.mjs` 测得 gzip 1 304 352 字节（预算 1 310 720） |
| 真实推送服务（FCM / Mozilla autopush / Apple）送达、真机 iPhone 主屏幕应用与锁屏通知 | `NOT_RUN` / `BLOCKED(real-device)` | 见下 |

真实与替身（如实）：

- 真的：manifest 可安装判定、页面卡片与 `push.mjs`、网页节点核心经 Nexus 登记、设备的加密/签名/HTTP 发送、转发程序 `sw.js` 的 `push` 处理
  （推送事件由 CDP `ServiceWorker.deliverPushMessage` 交给浏览器的推送派发路径）与 `showNotification`、`getNotifications` 读到的通知内容。
- 替身：页面里的 `PushManager.subscribe/getSubscription`。无头 Chromium 在本环境**能**向 FCM 订阅（脚本先试一次，记为
  `real_push_service: available (jmt17.google.com)`），但推送只能经 FCM 送达，测试截不到，设备也不经本机代理出网；所以订阅换成替身：用 WebCrypto
  生成真实的 P-256 订阅密钥与 auth，推送地址指向本机假推送服务。浏览器自己解密 aes128gcm 这一步因此没有走到（解密由假推送服务按 RFC 8291 做）。
- 替身：通知的点击。浏览器没有点击系统通知的接口，脚本在转发程序里派发合成的 `notificationclick`；页面开着时它让页面切到收件箱。
  页面关着时 `clients.openWindow` 需要真实点击，未验证。权限被拒用 `Notification.requestPermission` 返回 `denied` 模拟（无头没有提示框）。

已知差异与限制：

- 推送卡片放在「收件箱」分区顶部（只在这把通行密钥至少有一台设备的审批授权时出现），稿里在“本地硬件与安全”段落；锁屏通知示意不在页面里。
- 「退出并清理」会先关闭推送（各设备删除登记、退订），因为它要注销转发程序；只关页面不退出时推送保留。再次登录时卡片按浏览器里是否还有订阅显示开关，
  要把推送登记到新加的设备需关闭再打开（页面不保存 VAPID 私钥）。
- 网页推送没有“只推给某台设备”：`ask-human --to <设备>` 的问题不推给网页。

### R172 + R173 合并后（分支 `b4-merge`，基线 `e88b0b3`（main `9996bd7` + `r172`）合并 `r173`，2026-12-10，云端 Linux x86_64 容器，Chromium 1243 无头）

协议：R172 保持 19.27（`19.27.txt` 不变）；R173 改为 19.28（`WIRE_MINOR = 28`），`WebPushRegister`、`WebPushUnregister` 排在 R172 的
`ApprovalDecideWebSigned` 之后（请求种类编号 68、69），新增 `19.28.txt`。19.27 的设备收到网页推送登记回应 `UnsupportedVersion`，页面显示“版本较旧”。

| 项 | 结果 | 证据 |
| --- | --- | --- |
| 协议兼容（19.27、19.28 fixtures） | `PASS` | `cargo test -p nexus-wire --test compat` |
| 设备一侧与 CLI 场景 | `PASS(sim)` `PASS(real)` | `cargo test -p nexus-cli --test web_signed_approval --test web_push --test push_wake --test signed_approval --test web_inbox`；`cargo test -p nexus-runtime --lib` |
| 页面逻辑 | `PASS` | `node --test web/*.test.mjs`（101 个） |
| 浏览器端到端 `run`、`mobile-terminal`、`inbox`、`upload`、`portal`、`signed`、`webpush` | `PASS(chromium)` | `tools/web-e2e/*.mjs`（收件箱里签名审批设备一节与推送卡片同时存在） |
| wasm 体积 | `PASS` | 直接合并为 gzip 1 310 613 字节（预算 1 310 720，只剩 107 字节）；两个推送绑定共用一个异步状态机、通行密钥登记与签名裁决两个绑定共用一个异步状态机后，`run.mjs` 测得 1 309 636 字节 |
