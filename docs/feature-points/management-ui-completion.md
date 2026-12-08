# 管理界面补齐与无头入口（R157、R158）

来源：[实测需求 A1](../requirements-from-field-testing.md#a1-本地管理-ui-补齐与无头入口)。实现基线 `main@c50bb25`（v0.6.4）。
对应历史屏：D3（路由，规则删改）、D7（安全与凭据，Vault）、D8（网络基建与系统设置，含无头 `nexus ui` 令牌安全区），见 [UI/UX 需求 §4](../design/ui-ux-requirements.md)。

## 设计稿登记

| 项 | 内容 |
| --- | --- |
| Stitch 项目 | `10588054358127838992`（Nexus Next · 当前需求工作稿） |
| 设计系统 | 统一版 `assets/13467485382575854519`（Nexus Next Unified，来自 [DESIGN.md](../design/DESIGN.md)） |
| 日期 / 实现基线 | 2026-12-08 补稿；实现基线 `2ec2452`（第四批收尾，分支 `b4-d`） |
| D3 路由与分流 · 规则诊断：编辑（预览差异、确认替换、LKG 回滚、过期与被遮蔽失败态） | 屏幕 `fd3edbf9077248eba448a6ff4bd49a32`（R157） |
| D7 安全与凭据 · Vault（授权矩阵、新增授权确认抽屉、需轮换空态、取用审计含授权变更） | 屏幕 `776d7e58a5e941f39e2b85edcb8ebf2b`（R157） |
| D8 网络设置 · 网络参数 + `nexus ui` 令牌安全区 | 屏幕 `30815f6bc6d54e8fb4876fc2a92ff0db`（R157、R158） |
| 提交的设计要点 | 只含虚构示例（`example.org`、`exit-a`、`api-token-demo`、`db-pass-demo`、`laptop-a`、`home-linux`、`pixel-9` 等），未发送真实设备、密钥或流量。 |
| 备注 | 2026-12-07 第一次提交的三张稿与 2026-12-08 第一次提交的 D7 稿都在客户端 60 秒处超时、`list_screens` 对该项目返回空，拿不到 ID；若项目里另有同名早期稿，以上表 ID 为准。 |

与设计稿的差异（实现已验收，不为贴合稿大改）：

- D3：稿里修改前后差异卡放在编辑表单旁边、「恢复上一版」在页头右上角；实现里差异卡在编辑表单下方，「恢复上一版」在规则列表上方的操作行。稿里的“状态分支示例区”只是说明，实现按实际状态出现（`preview_stale` 提示与「重新预览」、被遮蔽时不能保存）。
- D7：稿里确认是页面右侧浮起的抽屉；实现沿用现有 `ConfirmSurface`，出现在授权矩阵下方的页面流里（同一组件也用于撤销与删除），内容一致：将获得访问权的设备、保留授权、`nexus vault get` 说明、再输入条目名、未输对时按钮禁用。稿里单元格的“撤销/新增授权”按钮与实现一致；稿中左下角的节点地址不在实现里。
- D8：稿与实现一致；`nexus ui` 安全区在实现里只在页面由 `nexus ui` 提供时出现（区域名「无头网页入口」）。稿中顶部的“回滚/刷新”快捷操作不在实现里。

## 现状核对（实现前）

- 七大分区导航（R163，`App.tsx`）已存在；服务发布/撤销已在 `LocalServicePublish.tsx`，DNS 面板已在 `DnsPanel.tsx`（#117）。
- 规则页已能预览删除（`rule_remove_preview` / `rule_remove`，常驻程序 `RouteRemoveIfUnchanged`），缺的是**编辑**。
- 白名单 `management::Request` 没有任何 Vault 或锚点/出口/启动参数操作。

## 功能点拆分

| 编号 | 功能点 | 接口（白名单 `management::Request`） | 常驻程序 |
| --- | --- | --- | --- |
| FP-R157-01 | 规则编辑：预览差异 → 按预览替换 → LKG 回滚 | `rule_replace_preview`、`rule_replace` | 新增本机控制请求 `RouteReplaceIfUnchanged`（比较并替换，保存 LKG；agent 拒绝） |
| FP-R157-02 | Vault 总览：条目元数据、授权矩阵、agent 授权、需轮换清单 | `vault_overview` | 复用 `VaultList`、`VaultRotateNeeded`、`AgentList` |
| FP-R157-03 | Vault 取用审计 | `vault_audit` | 复用 `Audit`，筛 `vault.read` |
| FP-R157-04 | 新增或撤销设备授权与删除条目，均需输入条目名；授权变更写审计 | `vault_grant_set`、`vault_remove` | `VaultGrantSet { name, devices, version }`（第四批去掉“只能收窄”限制，形状不变）；复用 `VaultRm` |
| FP-R157-05 | 网络参数：锚点、本机出口、启动参数（需重启生效） | `network_settings`、`network_anchor_set`、`network_exit_set` | 复用 `AnchorShow/Set`、`ExitShow/Set`、`ManagedNode "." GetState Runtime`（R154） |
| FP-R158-01 | `nexus ui`：回环监听、一次性令牌、会话 Cookie | — | 独立进程，`crates/nexus-cli/src/ui_server.rs` |
| FP-R158-02 | Host / Origin 校验、严格 CSP | — | 同上 |
| FP-R158-03 | 权限隔离：只连本人控制入口，agent 身份拒绝启动 | — | 同上 |
| FP-R158-04 | 发布包附带管理页面，装好即可 `nexus ui`（第四批） | — | `release.yml` 打包 `management/`；`ui_server::find_assets_in` 查找顺序；`tools/check_release_layout.py` |

没有改节点间协议（`Request`/`Response`），`WIRE_MINOR` 不变；新增的两个变体在本机控制通道 `CtlRequest` 末尾。第四批的新增授权只放开了常驻程序里 `VaultGrantSet` 的“只能收窄”检查（推送沿用已有的 `VaultPush`），线上协议与本机控制请求形状都不变，`WIRE_MINOR` 仍是 19。

## 选型：`nexus ui` 而不是 `daemon --ui`

- 常驻程序常由 systemd 等长期托管；把网页入口放进去会让它多一个长期监听的端口，且令牌只能打印到服务日志里（日志常被收集，违背“只在终端打印一次”）。
- 独立命令按需启动、随终端结束，令牌只出现在运行它的终端；它和 CLI 一样经本人控制入口（`ctl.sock`）访问常驻程序，权限边界与现有 CLI / Tauri 完全相同，常驻程序无需改动。

## 用例（自然语言）

### R157

- **FP-R157-01 编辑规则**
  - Given 本机有规则 #1 `exact:a.example.org → 拒绝`、#2 `10.20.0.0/16 → 直连`、#3 `exact:b.example.org → 直连`。
  - When 在「规则诊断」点 #2 的「编辑」，把动作改为经 `home` 出去并「预览修改」。
  - Then 显示“修改前 #2 … 直连 / 修改后 #2 … 经 home 出去”，规则未改变；「确认替换」后 #2 被替换、顺序不变；「恢复上一版」恢复为直连。
  - 失败：预览后有人用命令行加了规则 → 替换被拒绝（`preview_stale`），界面给「重新预览」；直接发送过期的 `RouteReplaceIfUnchanged` 得到 `invalid_state`。序号不存在 → `not_found`；与原规则相同 → `invalid_input`；出口设备不存在 → `exit_not_found`。
  - 冲突：被编辑的规则自身被前面的规则遮蔽或重复 → `canApply=false`，提交也被拒绝；改宽后让后面的规则被遮蔽 → `introducedIssues` 列出、仍可保存。
  - 权限：agent 凭据发 `RouteReplaceIfUnchanged` 被拒（`denied`）。
- **FP-R157-02/03 Vault 只读视图**
  - Given 管理设备上有条目 `api_token`（授权 home）与 `db_pass`，有 agent 持 `vault.read@laptop/vault/api_token`，本机读过一次 `db_pass`。
  - Then `vault_overview` 列出条目名、版本、更新时间、授权设备与 agent 授权，回应全文不含秘密值；`vault_audit` 含 `db_pass` 的允许记录；页面上没有“查看/复制值”按钮。
  - 成员设备：`isAdmin=false`，没有撤销与删除按钮，agent 授权与需轮换清单显示“未接入”。
- **FP-R157-04a 新增授权**（第四批补齐）
  - Given 管理设备上 `db_pass` 只授权给本机，home 上 `vault get db_pass` 返回 109。
  - When 在授权矩阵 home 那一格点「新增授权」：确认框列出“将获得访问权的设备：home”和保留的授权，说明 home 之后能 `vault get`；取消不发请求；没输对条目名时按钮不可点、接口返回 `confirmation_required`。
  - Then 输对后管理设备本机解开当前秘密，按新授权集重新加密推送（版本 +1，不需要重新输入秘密），home 上 `vault get db_pass` 读到原值；取用审计里多一条“新增授权 · home”（`vault.grant`，资源 `<管理设备>/vault/<条目>/<设备>`）。
  - 失败：版本不是界面看到的版本（别处改过）→ `invalid_state`；授权集没变 → `invalid_input`；名册里没有的设备（含已吊销）→ 拒绝；成员设备 → 拒绝（不是管理设备）；agent 凭据发 `VaultGrantSet` → `denied`。成员设备界面上没有任何授权按钮。
- **FP-R157-04 撤销授权与删除**
  - When 撤销 home 对 `api_token` 的授权：没输入或输错条目名时按钮不可点、接口返回 `confirmation_required`；版本不是界面看到的版本 → `invalid_state`。撤销同样写审计（`vault.revoke`）。
  - Then 输对后 home 擦除本地密文（`vault get` 返回 109），管理设备上的值不变；之后吊销 home，`api_token` 出现在需轮换清单里（它见过当前版本）。
  - 删除条目同样需输入条目名，删除后列表不再出现。
- **FP-R157-05 网络参数**
  - Then 真实常驻程序的启动参数（relay、rendezvous、proxy、tun 等）逐项标「需重启生效」，有待重启的设置时显示下一步命令；锚点与本机出口标「即时生效」。
  - 切换本机出口、修改锚点都要先确认（未确认 → `confirmation_required`）；锚点只接受不带口令和查询串的 https 地址；成员设备改锚点被常驻程序拒绝。

### R158

- **FP-R158-01** Given 运行 `nexus ui`。Then 终端打印 `http://127.0.0.1:<端口>/login?token=<64 位十六进制>` 一次。未登录访问页面或接口 → 401；错误或空令牌 → 403；正确令牌 → 303 跳回 `/` 并设置 `HttpOnly; SameSite=Strict` 的会话 Cookie（Cookie 不含令牌）；同一链接再用 → 403。
- **FP-R158-02** `Host` 不是本入口的 `127.0.0.1/localhost/[::1]:<端口>`（例如 DNS 重绑定的 `rebind.example:<端口>`）→ 421，且不消耗令牌；接口的 `Origin` 错误、为 `null` 或缺失 → 403；伪造会话 → 401；`/../` 路径 → 404；页面带 `frame-ancestors 'none'` 的 CSP 与 `X-Frame-Options: DENY`。
- **FP-R158-03** `nexus --agent <凭据> ui` → 退出码 105、不监听；`--listen 0.0.0.0:0` → 107。白名单外的操作（如 `vault_get`）→ 400。经本人控制入口拿到的设备列表与 CLI 一致；结束进程后端口不再服务。
- **FP-R158-04 发布包附带页面** Given 解开某平台的发布包（`nexus` 与 `management/` 同目录），不给 `--dir`、不设 `NEXUS_UI_DIR`。Then `./nexus ui` 打印登录链接，登录后首页（注入 `nexus-transport`、严格 CSP）与 `index.html` 引用的每个 `/assets/*` 都是 200；按发布说明把 `nexus` 装进 `<前缀>/bin`、页面装进 `<前缀>/share/nexus/management` 后同样可用。查找顺序：`--dir`（指错了报错、不回退）→ `NEXUS_UI_DIR`（指错了继续往下找）→ `../share/nexus/management` → `management`；没有 `index.html` 的目录不算。都找不到时退出码 107，提示发布包里的目录与安装位置。
- **前端**：页面由 `nexus ui` 提供时（注入 `<meta name="nexus-transport" content="http">`）改走同源 `POST /api/query`（JSON）；会话失效时提示“在主机终端重新运行 nexus ui”；「打开服务」提示改用 `nexus open`。

## 测试与验收

| 用例 | 测试 | 环境 / 结果 |
| --- | --- | --- |
| FP-R157-01 | `crates/nexus-cli/tests/management_settings.rs::management_edits_rules_by_preview_and_cas_with_lkg_rollback` | `PASS(real)`（真实常驻程序） |
| FP-R157-02–04、04a | `…::management_vault_page_shows_metadata_only_and_changes_grants_with_confirmation`（新增授权后 home 能 `vault get`、成员设备与 agent 被拒、版本冲突被拒、审计有新增授权） | `PASS(real)`（2026-12-08，`b4-d`） |
| FP-R157-05 | `…::management_network_settings_reads_launch_params_and_confirms_hot_changes` | `PASS(real)` |
| FP-R158-01–03 | `…::nexus_ui_requires_one_time_token_same_origin_and_owner_identity`（启动真实 `nexus` 二进制，原始 HTTP 请求） | `PASS(real)` |
| 单元 | `ui_server::tests`（Host/Origin、令牌一次性、路径越界、页面目录查找顺序 `page_directory_lookup_order`）、`management_settings::tests` | `PASS(sim)` |
| 管理页 | `apps/nexus-management/tests/r157-settings.test.mjs`（受控假数据，Chromium；含新增授权确认、取消不发请求、版本冲突提示、成员设备只读） | `PASS(chromium)` |
| 发布包附带页面（FP-R158-04） | `tools/check_release_layout.py`：`tools/ci.sh` 用本地二进制 + 最小页面拼包检查查找与服务；`release.yml` 在每个平台打包后检查真实包（能在 runner 上运行的二进制再实测原地运行与安装布局两种 `nexus ui`） | 本地 `--bin target/debug/nexus --dist apps/nexus-management/dist` `PASS(real)`；发布工作流在 GitHub runner 上 `NOT_RUN`（下次打 tag 或手动 dry run 时验证） |
| 产品路径 | `python3 tools/nexus_ui_check.py --bin target/debug/nexus --chrome <chrome>`：真实常驻程序 + 真实 `nexus ui` + 无头 Chrome，登录 → 编辑规则 → 回滚 → Vault 页无秘密值 → 新建分享先确认（取消不创建、确认后只创建一个）→ 网络参数标需重启 → 链接复用被拒 | `PASS(real)`（2026-12-07；2026-12-08 `b4-d` 复跑并加分享确认） |
| Tauri 窗口 / Android WebView 外壳 | — | `NOT_RUN` |
| 经 `ssh -L` 从另一台电脑访问 | — | `NOT_RUN` |

## 边界与待决

- **发布包附带页面（FP-R158-04，第四批）**：Linux/macOS 的 `.tar.gz` 与 Windows 的 `.zip` 里 `nexus` 旁边带构建好的 `management/`。`nexus ui` 依次找 `--dir`（给了只用它，不回退）、`NEXUS_UI_DIR`、可执行文件旁的 `../share/nexus/management`（安装布局）、`management`（原地运行）。发布说明与手册给出安装第二行（复制到 `<前缀>/share/nexus/management`）。
  - 取舍：没有选编译期内嵌。内嵌要么让每次 `cargo build -p nexus-cli` 都依赖先跑 npm 构建（开发与 CI 的 Rust 任务都要装 Node），要么用可选特性 + 环境变量，发布物与开发构建的行为就不一样、更难验证；页面文件约 1 MB 级，放包里不改二进制，可单独替换。代价是只 `install` 二进制、漏装 `management` 时 `nexus ui` 报错，错误信息给出发布包里的目录与安装位置。Android APK 与 Tauri 桌面版本来就自带页面，不受影响。
- 会话只有一个、只在进程内；同一台主机上能读到该终端输出的人即可登录（与能读 `ctl.sock` 的本人等价）。
- 远程访问须端口相同的 `ssh -L`；端口不同时 `Host` 校验会拒绝（防重绑定的代价）。
- Vault 页可以新增与撤销设备授权（第四批去掉“只能收窄”）；新建条目与换新秘密仍用 `nexus vault put`。agent 的 `vault.read` 授权只展示，撤销用 `nexus agent revoke`。新增授权的设备在推送时离线时，它上线后用 `nexus vault sync` 取回（与 `vault put` 相同）。
- 启动参数只读；不提供远程或界面改常驻程序参数（与 R154 一致）。
