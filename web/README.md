# 网页节点的页面

- `index.html`、`app.js`、`share.mjs`、`desktop.mjs`（M11.6 远程桌面的键码换算与绘制）、`app.css`：页面本身（含 M9.1 临时分享访客视图 `#share=...`）。`sw.js`：打开网页服务时的转发程序（Service Worker，M8.2 & M9.1；M13.1 起回应流式交回）。`svc-ws.js`：注入到服务页面里的 WebSocket（M13.1）。通行密钥用浏览器的 WebAuthn 接口；协议、会话、重连都在
  WebAssembly 里的网页节点核心（`crates/nexus-web`，包装 `crates/nexus-web-core`）。
- 构建：`tools/build-web.sh`，产物在 `web/dist`。
- 前端单元测试：`node --test web/*.test.mjs`（收件箱 R171 的逻辑在 `inbox.mjs`，上传 R174 在 `upload.mjs`，手机终端与会话选择 R169/R170 在 `terminal-ui.mjs`）。
- 本机试用：管理设备以开发用的锚点运行
  `nexus daemon --anchor-dev 127.0.0.1:8080 --page-dir web/dist`（同一个端口上是页面和中继），
  `nexus anchor set http://localhost:8080`，然后 `nexus web enroll --label dev`，在浏览器里打开输出的链接；或用 `nexus share create` 生成 `#share=...` 临时分享链接在浏览器里免登录打开。
  只要页面不要中继时也可以 `nexus web serve --dir web/dist`。
  中继来自登记链接、分享链接或通行密钥里的入口信息，都没有时用页面所在的站点。
- 正式部署：见 docs/anchor.md。
- 页面不使用任何浏览器存储：临时身份、登录凭证与访客分享会话只在内存里。
- 登录后点设备的「设备详情」，可查询本次网页节点连接的路径、查看已获授权的服务并打开 HTTP 或 VNC 服务。路径栏标明网页节点经锚点访问，原生设备 RTT 无样本时显示「未测」。
- 设备的「终端」先打开会话选择（R170）：列出设备上的会话（名称、已连接的客户端数），点一项进入，或输入新会话名打开（规则同 `nexus ssh <设备> --session`：字母、数字、- 和 _，至多 64 个）；读不到列表时说明原因，仍可打开 `main`。触屏或窄屏上，可交互终端底部有辅助键栏（R169：Esc、Tab、一次性 Ctrl/Alt、方向键、常用符号、Home/End/翻页、粘贴），按可见视口（软键盘）重新适配行列并发给对端；只读终端不显示。逻辑在 `terminal-ui.mjs`。
- 「文件」里浏览工作区时可以上传到当前目录（R174，逻辑在 `upload.mjs`）：「上传」选文件（手机上可拍照或从相册选，触屏另有「拍照」），桌面可把文件拖进目录区；每个文件一行进度，完成后显示“已提交 · 版本 <8 位>”并刷新列表。提交在网页节点核心里生成（提交说明“网页上传：<文件名>”，设备名为通行密钥的标签），经已有的 `DriveHave` / `DrivePush` 推到存储设备，协议不变；别处刚提交时取回重试一次，仍冲突就失败，不覆盖。同名文件先问「覆盖 / 取消」；单个文件上限 100 MB，在本地拒绝。是否显示上传入口：打开目录时向存储设备发一个空的 `DriveHave`（与推送要同一项 `drive.write@<存储设备>/drive/<工作区>` 授权，不传内容），被拒就不显示并说明怎么授权；存储设备每次都记审计。
- 选中服务时，只读查询发布设备最近一次健康观测。网页查询不启动探测；可以从有权的本机 CLI 执行 `nexus service health home/web --probe`，再在网页刷新。观测来源与网页节点路径各自标注，无样本和被撤回的样本显示「未测」。

## 浏览器端到端测试（L4）

收件箱（R171）另有一个手机视口的专项：`node tools/web-e2e/inbox.mjs --nexus <nexus> --dist web/dist [--shots <目录>]`。
上传（R174）另有一个专项：`node tools/web-e2e/upload.mjs --nexus <nexus> --dist web/dist [--shots <目录>]`。

GitHub 的 CI 里有同样的一步（`web` 任务：构建页面，在无头 Chrome 里跑一遍）。

```sh
tools/build-web.sh
cargo build --release -p nexus-cli
cd tools/web-e2e && npm install
node run.mjs --nexus ../../target/release/nexus --dist ../../web/dist
```

手机视口的终端（R169 辅助键与视口、R170 会话选择）单独一个脚本：
`node mobile-terminal.mjs --nexus ../../target/release/nexus --dist ../../web/dist`（同样的拓扑，390×844 触屏；软键盘用缩小布局视口或只缩小 visualViewport 模拟）。

laptop 以开发用的锚点运行，浏览器经它取页面、经它的中继连 laptop 和 home。
覆盖：登记、登录、进会话、离开后会话还在、浏览工作区（目录、文本和图片预览、下载）、打开网页服务（新标签页、图片、绝对路径的脚本和链接、不认得的令牌、服务页面里的 WebSocket 和事件流）、页面冻结 20 秒后自动恢复、关闭后不留存储且设备上的客户端离开、临时分享（免登录打开 `#share=...` 浏览目录与预览文件、页内打开网页服务、只读观看终端、撤销后失效提示）、
WebAssembly 体积预算（gzip ≤ 1.25 MB）、上手步骤和耗时。

| 日期 | 结果（云端机器 Ubuntu 24.04，Chrome 无头模式，每次连续 3 次） |
| --- | --- |
| 2026-11-15（M2.3） | 登录 126–189 毫秒，从点登录到出现提示符约 3.3 秒；WebAssembly gzip 1.45 MB |
| 2026-11-16（M2.4，经锚点） | 登录 120–192 毫秒，从点登录到出现提示符约 3.3 秒 |
| 2026-11-16（M2.5） | 3 步：打开页面 59–81 毫秒，登录 99–120 毫秒，进终端 262–300 毫秒；从点登录到出现提示符 379–399 毫秒；WebAssembly gzip 1.04 MB |

那 3 秒来自中继：自建中继不提供 QUIC 地址探测，设备启动后要等探测超时才选定它，期间经它连不上（M2.5 修正）。
