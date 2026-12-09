# 临时分享 SSH 服务：浏览器内终端（R164）

来源：[实测需求](../requirements-from-field-testing.md) C5「分享链接支持 TCP/UDP 服务」中拆出的后续需求（R160 设计表“SSH 网页终端：本次不做”）。
实现基线 `main@2ec2452`，分支 `b4-f`。**没有改线上协议**（`WIRE_MINOR` 不变；分配的 22 未使用）。

## 调研结论（可行性、许可证、体积）

| 问题 | 结论 |
| --- | --- |
| 有没有能编到 `wasm32-unknown-unknown` 的纯 Rust SSH 客户端 | 有：仓库已在用的 `russh 0.65`（Apache-2.0）。它自带 wasm32 适配（`russh-util` 在浏览器里用 `wasm_bindgen_futures` 起任务、`cfg(target_arch = "wasm32")` 去掉网络和自动重新协商），`default-features = false, features = ["ring", "rsa"]` 下用 ring 做加密（与网页节点相同，`ring` 打开 `wasm32_unknown_unknown_js`）。`connect_stream` 接受任意 `AsyncRead + AsyncWrite`，所以字节流可以由网页节点搬运 |
| 许可证 | 新增的依赖只有 `rsa 0.10.0-rc`、`pkcs1`、`crypto-primes`（均 MIT OR Apache-2.0），`python3 tools/check.py` 通过 |
| 体积 | 网页节点主模块不变（压缩后 1,262,593 字节，预算 1.25 MB = 1,310,720 字节）。SSH 客户端**单独编译成按需加载的模块** `web/dist/ssh-pkg/`（`crates/nexus-web-ssh`）：wasm-opt 后约 1.1 MB，gzip 约 480 KB（不含 RSA 时约 434 KB）。只有访客点“在浏览器里打开 SSH 终端”时才下载，打开文件、网页服务、VNC 的访客和登录用户都不加载它 |
| 为什么包含 RSA | 访客最常见的私钥仍是 `id_rsa`，老服务器也可能只有 RSA 主机密钥；多约 45 KB（gzip）。`rsa` crate 有公开的计时侧信道公告（RUSTSEC-2023-0071，Marvin），影响的是被大量观测的签名/解密；这里每次登录只在访客自己的浏览器里签一次名，风险可接受，记录在此 |
| 红线 | 没有任何明文桥：锚点只中继 iroh QUIC，分享设备只把 SSH **密文**在加密连接和本机 SSH 服务之间搬运（与 R160/R161 同一个 `serve_share_pipe`）；SSH 握手、加密、认证都在访客浏览器里。用户名、密码、私钥只作为参数经过页面内存，提交后清空输入框，不写任何浏览器存储（页面本来就在打开和离开时清空存储，R32），不发给锚点或分享设备的 Nexus |

## 设计决定

| 问题 | 决定 | 理由 |
| --- | --- | --- |
| 什么算 SSH 服务 | 服务协议新增 `ssh`（`nexus publish <名> --port 22 --proto ssh`）。分享得到 `ShareTarget::Tcp { proto: "ssh", view_only: false }`（R160 已有的变体，线上格式不变） | 只有分享者明确声明是 SSH 的服务才在浏览器里跑 SSH；发布成 `tcp` 的 SSH 服务仍按 R161 只给桌面命令行，并提示改用 `--proto ssh` |
| 只读 | SSH 天然是交互的，**没有只读模式**；`--allow-input` 只用于 VNC，用于 SSH 时拒绝。访客能做的等于分享者告诉他的那个 SSH 账户的权限。CLI、管理界面、访客页都写明 | SSH 协议里没有可靠的“只看”语义；只读终端观看已有 R73 的 `--terminal` |
| 主机密钥指纹怎么让双方一致 | 创建 SSH 分享时，分享设备的常驻程序连一次本机 SSH 服务，只做到服务端在 `KEX_ECDH_REPLY` 里亮出主机密钥（`nexus_net_core::ssh_hostkey::Probe`，纯逻辑，不需要 russh），算出 OpenSSH 格式的 `SHA256:…`，输出给分享者并追加到链接 `&hk=…`。浏览器里的客户端用**同一个主机密钥算法顺序**（`HOST_KEY_ALGORITHMS`：ed25519、ECDSA P-256/384/521、rsa-sha2-512/256），服务端因此选同一把密钥 | 指纹随链接（分享者交给访客的同一个渠道）到达，访客页面自动比对；不改协议、不在分享设备上多存状态 |
| 首次连接提示 | 每次连接都先显示密钥类型与指纹：与链接一致 → 标明“与分享者看到的一致”，点“继续”；链接里没有（创建时 SSH 服务没在运行）→ 提示先向分享者核对，点“指纹一致，继续”；不一致 → 红色说明，**没有继续按钮**，客户端拒绝这把密钥（不发送任何凭据） | 页面不留任何存储（R32），所以每次都是“首次”；不一致时失败即关闭 |
| 撤销/过期/次数 | 沿用 R73/R93 四态与 R160 的 `serve_share_pipe`：撤销（名册纪元递增）或到期时分享设备断开正在进行的会话；访客页随后调用 `GuestSession.check_service()`（再连一次服务立即关闭）取得原因，显示“分享已失效或过期”。次数只在打开链接时扣，同一访客重连不扣 | 与 VNC 分享同一机制；结束原因来自分享设备，不由页面猜 |
| 浏览器内结构 | 网页节点（`nexus-web`）新增 `GuestSession.tcp_stream(on_data, on_end)` → `TcpStream { write, close }` 与 `check_service()`；SSH 模块（`nexus-web-ssh`）导出 `SshTerminal`（`feed`/`feed_end`/`start`/`decide`/`login_password`/`login_key`/`open_shell`/`write`/`resize`/`close`），两者在页面 JS（`web/ssh.mjs`）里对接 | 两个 wasm 模块各自独立；SSH 客户端核心 `nexus_web_ssh::client` 在原生环境下由场景测试跑同一份代码 |
| 管理界面 | “本机临时分享 · 新建服务分享”选到 SSH 服务时显示“没有只读模式”的说明；创建结果显示主机密钥指纹（读不到时琥珀色提示）。白名单 `management::Request::LocalShareCreate` 不变，结果多一个 `host_key_fingerprint` | 不改 App.tsx |

## 功能点

- FP-164-01 `nexus publish <名> --proto ssh`；`nexus share create --service <ssh 服务>` 得到 `kind: tcp, proto: ssh, view_only: false`，文字输出说明访客可在浏览器打开 SSH 终端并给出 `SSH 主机密钥指纹：SHA256:…`，`--json` 有 `host_key_fingerprint`；链接带 `&hk=`。`--allow-input` 用于 SSH 拒绝。
- FP-164-02 SSH 服务没在运行（读不到主机密钥）时照常创建，`host_key_fingerprint` 为 null、链接里没有 `hk`，文字输出提示访客页面会让对方先核对。
- FP-164-03 访客落地页（W4）三档：浏览器档可用（“在浏览器里打开 SSH 终端”，说明凭据只在本页内存），桌面命令行档仍是 `nexus connect --share … --listen 127.0.0.1:2222`，手机档如实说明。元信息“权限：仅限这一个服务（交互终端，按 SSH 账户权限）”。
- FP-164-04 点开后按需加载 SSH 模块 → 经 `tcp_stream` 连到服务 → 显示主机密钥核对（一致/未知/不一致三态）→ 登录表单（用户名，密码或私钥文件+口令；失败可重试，提交后清空）→ xterm.js 交互终端（键入、窗口大小变化）。
- FP-164-05 会话结束：远端 shell 退出显示“会话已结束（退出码 N）”；连接被断（撤销、过期）后查询分享设备，显示“分享已失效或过期”及原因；按钮变“重新连接”。
- FP-164-06 本机管理界面（D2）新建 SSH 分享：说明没有只读模式；结果显示指纹或读不到的提示；链接只显示一次。
- FP-164-07 SSH 客户端只接受裸主机密钥（不请求证书算法），拒绝主机密钥时不发送任何认证请求。

## 自然语言用例与验收

| 用例 | 期望 | 自动化 |
| --- | --- | --- |
| 分享 SSH 服务，访客在“浏览器”里登录、`whoami`、改窗口大小、`exit` | 访客看到的指纹 = 分享者看到的 = 服务端真实主机密钥；错误密码被拒可重试；输出正确；退出码 0；分享仍有效；同一访客再开会话不扣次数 | `share_ssh::guest_runs_ssh_in_the_browser_and_sees_the_sharers_host_key`（real） |
| 访客拒绝主机密钥 | 连接取消，不发凭据 | 同上；`nexus-web-ssh` `refusing_the_host_key_cancels_before_any_credential_is_sent`；`web/ssh.test.mjs` 不一致用例 |
| 分享只到目标服务 | 读文件、当远程桌面都被拒（InvalidInput）；服务改成别的协议后访客被拒（Denied）；`--allow-input` 拒绝 | `share_ssh::ssh_share_reaches_only_its_service`（real） |
| SSH 服务没在运行时创建 | 照常创建，没有指纹 | 同上 |
| 会话中撤销 / 到期 | 会话被断开（`Lost`），查询得到“已被撤销”/“已过期”，重连被拒 | `share_ssh::ssh_session_is_cut_off_when_revoked_expired_or_used_up`（real）；`web/ssh.test.mjs`；`tools/web-e2e` 第 6 步 |
| `--max-uses 1` 第二个访客 | 打不开（Denied，“次数已用完”） | 同上 |
| 读主机密钥的探测 | 与 russh 客户端看到的指纹一致；半包、非 SSH、过长、越界的回应安全失败 | `nexus-net-core` `ssh_hostkey::tests`；`nexus-web-ssh` `probe_reads_the_same_fingerprint_the_browser_client_sees` |
| 私钥登录 | OpenSSH ed25519 私钥登录成功；别的私钥被拒；不是私钥给出说明 | `nexus-web-ssh` `private_key_login_and_bad_keys` |
| 真实浏览器 | Chromium 打开 SSH 分享 → 三档 → 打开终端 → 指纹一致 → 登录 → `whoami` → 撤销后显示失效；页面不留存储 | `tools/web-e2e` 第 6 步（真实二进制 + `nexus-web-ssh` 的 `test_sshd` 示例程序） |
| 管理界面 | 选 SSH 出现说明、创建后显示指纹 | `apps/nexus-management/tests/ui.test.mjs`（Chromium） |

## 设计稿登记（Stitch）

| 项 | 值 |
| --- | --- |
| 项目 | `10588054358127838992`（Nexus Next · 当前需求工作稿） |
| W4 访客分享落地页 · SSH 服务浏览器内终端（三档 + 核对指纹/登录/终端中/已结束四态） | 屏幕 `8c78b6c96b2e4c38a1df6179b4bdff54`（2026-12-08，R164，对应历史屏 W4；设计系统 `assets/13467485382575854519` v2） |
| D2 设备与服务 · 本机临时分享 · 新建 SSH 服务分享 | 屏幕 `a3972104e3b04898bce2def99d1dc2f7`（2026-12-08，R164，对应历史屏 D2）。请求时指定了统一设计系统，但 Stitch 返回的屏幕标注为旧的 `assets/978bbc71391f43749aff2eca250d0199`，**设计系统待更新**（布局与文案可用） |
| 实现基线 | `2ec2452` |
| 备注 | 第一次生成 W4 时 MCP 超时（结果未知，`list_screens` 返回空无法定位），改用较快的模型重新生成得到上面的屏幕；若项目里另有一张同名早期 W4 稿，以上面的 ID 为准 |

与设计稿的差异：

- W4：实现里四个状态是同一块区域依次切换（不是同时排列）；指纹不一致时只显示“取消”（稿里也给了“继续”按钮的通用样式，实现按失败即关闭去掉）；登录方式用下拉选择代替分段按钮；“重新连接”是浏览器档卡片里的按钮（打开按钮结束后改名）。
- D2：沿用 R161 已有的面板结构（单选有效期、不改 App.tsx）；稿中“读不到指纹”的琥珀色示例按实际创建结果显示。

## 产品路径验收（2026-12-08）

按访客的真实旅程在 Chromium 里走了一遍（`tools/web-e2e/run.mjs --sshd <test_sshd>`：两台真实常驻程序，laptop 兼开发锚点，home 发布 `--proto ssh` 的测试 SSH 服务）：
分享者 `nexus share create --service ssh --json` 拿到指纹 → 访客打开链接看到三档、浏览器档按钮 → 点开后才请求 `ssh-pkg/` → 指纹与服务端一致 → 错误密码提示并清空密码框 → 正确密码登录 → `whoami` 输出 `guest` → 分享者撤销 → 页面显示“分享已失效或过期” → 页面没有任何存储。

发现并修复：

- 浏览器里点开终端后 SSH 模块直接 panic（`time not implemented on this platform`）：russh 的客户端心跳计时器用 `tokio::time`，在 `wasm32-unknown-unknown` 上调用 `std::time::Instant::now()`。原生场景测试覆盖不到。修复：浏览器里不开心跳（`keepalive_interval: None`，russh 在 wasm 上本来也不做定时重新协商）；撤销、过期仍由分享设备关闭连接，页面照样察觉（e2e 第 6 步验证）。
- 自审：客户端在服务端发起的重新协商密钥时一律拒绝主机密钥（会把长会话断掉）。改为只接受访客第一次接受的那把密钥。
- 分享页没有 SSH 区块的样式：补了指纹框、三态核对颜色（一致/待核对/不一致）、登录表单的 `web/app.css` 规则。
- CI：`tools/ci.sh` 增加 `share_ssh` 场景与 `nexus-web-ssh` 测试；`ci.yml` 的网页任务编译 `test_sshd` 示例并传给 e2e，前端单测加 `web/ssh.test.mjs`；`tools/ci_plan.py` 把 `nexus-web-ssh` 的改动归到网页任务。

体积（本次构建）：网页节点主模块 gzip 1,273,787 字节（预算 1,310,720），SSH 模块 gzip 479,645 字节（按需加载）。

## 未验证的边界

- 真实 OpenSSH 服务端（`sshd`）：`NOT_RUN`（场景与浏览器测试用 russh 实现的测试服务端 `crates/nexus-web-ssh/src/test_server.rs`；探测与客户端都按 RFC 4253/5656/8731 实现，OpenSSH 支持 curve25519 与 ed25519，预期一致）。只支持 DH/非 curve25519 密钥交换的老服务端读不到指纹（照常创建，访客页提示核对）。
- 公网锚点中继下的浏览器 SSH：`NOT_RUN`（web-e2e 用本机开发锚点）。
- 移动端浏览器的屏幕键盘与 xterm.js 交互：`NOT_RUN`。
- 键盘交互式认证（keyboard-interactive，如 2FA）、SSH 证书、代理转发、端口转发、SFTP：不支持（本期范围外）。
