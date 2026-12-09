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

- agent 建立的会话标“agent”：线上 `SessionInfo` 只有 name、clients、created_at、size，没有建立者；按约定不改协议，页面与视图模型已支持可选 `agent` 字段，当前不会出现标签。F170-1 的 agent 标注 `NOT_RUN`，需另立协议改动。
- 真实手机软键盘（iOS Safari、Android Chrome）、输入法组合输入与长按粘贴 `NOT_RUN`；上面的键盘为无头浏览器里的视口模拟。
- 收件箱只读查看（R171）尚未实现；只读终端不挂辅助键的约定：调用方不调用 `mountKeyBar`，或以 `shouldShowKeyBar({ readOnly: true })` 判定。
