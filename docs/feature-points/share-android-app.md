# R166 Android 应用打开临时分享链接

实测需求 C5 第 3 档（手机档）的落地：Android 上用 Nexus 应用以访客身份打开临时分享链接（M9.1 R73、R160/R161、R164）。
实现基线 `6563a6f`，**未改线上协议**。

## 背景与取舍

分享链接是 `https://<锚点>/#share=<令牌>&node=<设备>&hint=<地址提示>`（SSH 另有 `&hk=<主机密钥指纹>`），凭据全在 `#` 后面。

| 方案 | 结论 |
| --- | --- |
| App Links（`autoVerify` 的 https 链接） | 只对锚点域名生效，且要锚点在 `/.well-known/assetlinks.json` 里声明本应用的签名证书。锚点可以自建、域名由用户决定，应用里不能预先列出；intent-filter 也匹配不到 `#` 后面的内容，不能只接“分享链接”。**不采用**自动验证；只对默认页面 `https://bewith.link` 声明一个**未验证**的 https 过滤器：Android 12 起未验证的网页链接默认仍由浏览器打开，用户可在系统「应用信息 → 默认打开」里允许 Nexus 打开 bewith.link 的链接。 |
| 认领所有 https 链接 | 会把 Nexus 变成所有网页链接的候选浏览器，**拒绝**。 |
| 自定义 `nexus://share` | 访客页的「手机 Nexus App」卡给出 `nexus://share?page=<页面地址>#share=…` 按钮（用户点按才跳转，浏览器不会自动跳），由应用接住。`nexus connect --share` 本来就接受 `nexus://share#share=…`（只看 `#` 后面），加上 `?page=` 不影响命令行。 |
| 系统分享（ACTION_SEND 文本） | 在浏览器或聊天里长按链接 → 分享 → Nexus：对任何锚点的 https 分享链接都可用，不需要认领域名。 |
| 应用内「打开分享链接」 | 「安全设置」标签的「打开分享链接」：粘贴或从剪贴板读入链接后打开。 |

承接后**不另写一套 Android 原生访客客户端**：在应用内的 WebView 里打开同一个访客页（`web/` 的 `#share=` 视图），网页服务、文件、只读终端、VNC、SSH 终端都由同一个页面完成，行为与浏览器一致。

## 访客页能否在 Android WebView 里运行

| 能力 | 访客页用途 | Android System WebView（Chromium，API 26+） |
| --- | --- | --- |
| WebAssembly | 网页节点核心、按需加载的 SSH 模块 | 支持 |
| `crypto.getRandomValues` | 临时身份、令牌 | 支持；访客页不用 `crypto.subtle`（密码学都在 wasm 里） |
| WebSocket | 经锚点中继的端到端加密连接（iroh 在浏览器里只走中继的 WebSocket） | 支持；访客页不用 WebTransport |
| Service Worker | 页内打开分享的网页服务（`sw.js` 转发） | 支持（安全上下文：https 或本机回环）；`ServiceWorkerController` 默认开启 |
| Canvas、xterm.js | VNC 画面、只读终端、SSH 终端 | 支持；软键盘输入 `NOT_RUN` |
| 剪贴板写入 | 复制桌面命令 | 页内复制在 WebView 里 `NOT_RUN`；不影响主要路径 |
| 文件下载（blob: 链接） | 文件分享的「下载」 | WebView 不处理 blob 下载：应用拦下并提示改用顶部「在浏览器打开」（同一链接、会再用掉一次次数）；预览不受影响 |
| 新窗口 | 无（网页服务在页内 iframe 打开） | 关闭多窗口 |

明文 http 只接受本机回环地址（`127.0.0.1`、`localhost`、`[::1]`，开发锚点经 `adb reverse`），因为别的明文地址不是安全上下文，Service Worker 不可用，且令牌会以明文经过网络。

## 授权面

- 访客页运行在单独的进程（`:guest`）与单独的 WebView 数据目录里，这个进程**不加载 Nexus 核心库**，没有 JavaScript 桥，不接触本机网络身份、Vault、VPN 与管理接口；访客不是网络成员，权限只有链接本身授予的那一项分享。
- 只放行同源导航；别的 http(s) 链接交给系统浏览器，其他协议忽略；不允许文件/内容访问、混合内容，拒绝摄像头/麦克风/定位授权请求。
- 离开页面时销毁 WebView 并清空这个进程的网页存储、Cookie 与缓存；访客页自己也在打开和关闭时清空（R32）。应用不保存链接。
- 打开前先确认：显示链接来自哪个站点，“链接即凭据：持有链接的人都能打开，不要转发；打开会用掉一次次数”，“不使用本机 Nexus 身份，不加入网络”。取消则什么都不请求。旋转屏幕不重新打开（不多扣次数）。

## 功能点

| 编号 | 功能点 | 验收（Given / When / Then） |
| --- | --- | --- |
| FP-166-01 | 解析分享链接 | 给定 https 分享链接、`nexus://share?page=…#…`、混在文字里的链接，得到同一个访客页地址；缺字段、令牌/设备标识格式不对、带账号密码、带查询、未知字段、非回环明文 http、`javascript:` 等一律拒绝并说明“不是 Nexus 分享链接” |
| FP-166-02 | 承接入口 | `am start -a android.intent.action.VIEW -d 'nexus://share?page=…#share=…'` 进入访客确认页；ACTION_SEND 文本与应用内粘贴入口同样进入确认页；bewith.link 的 https 链接可由用户设为默认用 Nexus 打开 |
| FP-166-03 | 打开前确认 | 确认页显示来源站点、链接即凭据、会用掉一次次数、不使用本机身份；点「取消」不发请求 |
| FP-166-04 | 访客页 | 点「以访客身份打开」后，应用内 WebView 打开访客页，顶部横幅“访客 · <站点> · 链接即凭据”，页面显示分享的服务名（如“网页服务分享：web”）、有效期与剩余次数 |
| FP-166-05 | 失败说明 | 撤销、过期、次数用尽的链接显示访客页的“分享已失效或过期”与原因；锚点连不上时显示应用自己的失败卡（原因与“请向分享者确认链接”） |
| FP-166-06 | 不扩大授权面 | 访客进程不加载核心库、无 JS 桥、只同源导航、离开清空存储；访客页的手机卡在应用里显示“你正在 Nexus App 里”，在浏览器里给出“用 Nexus App 打开”按钮 |

## 自然语言用例

1. 分享者 `nexus share create --service web --ttl 1h`，把链接发到手机。手机上点访客页的「用 Nexus App 打开」（或用 adb 发同样的 `nexus://share` 意图），Nexus 弹出确认页，点「以访客身份打开」，看到“网页服务分享：web”和有效期。
2. 分享者撤销后，再打开同一链接，访客页显示“分享已失效或过期”及“已被撤销”的原因。
3. 有效期 2 秒的分享过 3 秒再打开，显示“分享已失效或过期”及“已过期”。
4. 粘贴一段不是分享链接的文字，「打开」后显示“这不是 Nexus 分享链接”，不发任何请求。

## 测试

- `android/tests/link/bewith/nexus/GuestShareLinkTest.java`：FP-166-01 正反例（纯 Java，CI `android-network-profiles.yml` 里单独一步）。
- `web/share.test.mjs`：手机卡的 `nexus://share` 链接与“在 App 里”的说明（FP-166-06）。
- `tools/android_share_link_e2e.py`（AOSP 模拟器，`product-v1.yml` 条件步骤）：真实 `nexus` 开发锚点 + 构建好的 `web/dist` + `adb reverse`，用例 1–3（FP-166-02～05）。

## 验收记录（2026-12-09，基线 `6563a6f`，分支 `b6-k`）

| 项 | 环境 | 结果 |
| --- | --- | --- |
| `GuestShareLinkTest`（FP-166-01 正反例 30 余条） | 本地 JDK 21 | `PASS` |
| Android 外壳编译（含 `GuestShareActivity`、清单、`MainActivity` 入口） | 本地 `javac -source 8` + android-34 `android.jar`（未用 d8/aapt2 打包） | `PASS`（只证明能编译） |
| 访客页手机卡（`appShareLink`、`inNexusApp`、三档） | `node --test web/share.test.mjs` 等 | `PASS` |
| 产品路径：真实 `nexus` 开发锚点（`--anchor-dev`）+ 本地 `tools/build-web.sh` 构建的访客页；无头 Chrome，Android UA | 带 `NexusGuest/1`：网页服务分享显示“网页服务分享：web”、有效期与剩余次数（打开一次扣一次）；VNC 分享手机卡显示“你正在 Nexus App 里”，无跳转按钮；撤销链接显示“分享已失效或过期 / 这项分享已被撤销”。不带标记：手机卡给出 `nexus://share?page=…#…`，交给 `GuestShareLink.parse` 还原成原链接 | `PASS(chromium)`（不是 WebView） |
| AOSP 模拟器 `tools/android_share_link_e2e.py` 用例 1–5 | 本地没有模拟器 | `NOT_RUN`（product-v1.yml 条件步骤） |
| 真机、bewith.link 设为默认打开、WebView 内 VNC/SSH 软键盘、剪贴板、下载 | — | `NOT_RUN` |

产品路径中的发现：`nexus anchor set` 只接受 `https://` 或 `http://localhost`，`http://127.0.0.1` 会被拒绝，所以 AOSP 用例改用 `http://localhost:<端口>` 加 `adb reverse`（应用端对明文 http 只接受 `localhost`、`127.0.0.1`、`[::1]`）。

## Stitch 设计登记

| 项 | 值 |
| --- | --- |
| Stitch 项目 | `10588054358127838992`（Nexus Next · 当前需求工作稿） |
| 设计系统 | `assets/13467485382575854519`（Nexus Next Unified） |
| 屏幕 | `632a5e7970664aecaa50d0a916c94d14`「Nexus - 打开分享链接 (R166)」：入口（粘贴）、打开前确认、打开中/成功（访客横幅 + 访客页）、过期/撤销失败 |
| 日期 / 基线 | 2026-12-09 / `6563a6f` |
| 历史屏 | W4（访客落地页，由同一网页呈现）、M7（安全设置标签里的入口） |

与稿的差异：

- 稿里的四个状态在实现中是同一个页面的四步（入口 → 确认 → WebView），不同时出现；“打开中 / 成功 / 失败”的内容区是访客网页本身（与浏览器一致），应用只画顶部访客横幅和确认页。
- 稿的失败卡里“本机没有保存任何访客数据”在实现中写在顶部横幅的关闭说明里；失效原因直接用访客页的说明。
- 原生控件沿用应用现有样式（`SignedApprovalActivity` 等的系统按钮与文字），没有照搬稿里的毛玻璃卡片。
