# 本地代理引擎集成与 Android 后台保活（R142 / R143）

本规格定义 Nexus 通过独立精简子进程（默认 `clash-rs`，Apache-2.0，无 TUN）托管机场 Clash/Mihomo 订阅并与 Nexus 统一网络/单 VPN 协同的行为边界与验收标准。

## 安全红线与架构不变量

1. **私有服务与硬策略绝对优先**：`.internal` 私有服务、`Reject`、显式路由规则与 R107 固定地域/固定出口策略始终高于默认公网出站，**绝不被本地代理引擎覆盖或绕过**。
2. **严格 fail-closed**：当默认公网出站设为本地代理引擎（或其它非 Direct 出站）时，若代理引擎未就绪、崩溃重启中或 SOCKS5/UDP 不可达，新连接必须明确失败并写入脱敏流审计，**绝不静默降级直连**。
3. **订阅零信任安全清洗**：来自外部 URL 或用户粘贴的 Clash/Mihomo YAML 属于不可信输入。生成运行配置前必须剥离 `tun`、`ebpf`、`script`、`mitm`、`listeners`、`allow-lan`、`bind-address`、`external-controller*`、`external-ui*`、`secret`、`port`/`mixed-port`/`socks-port`/`redir-port`/`tproxy-port`、`authentication`、`iptables`、`routing-mark`、`ipv6`、`dns` 等危险或冲突字段，强制写入 `allow-lan: false`、`bind-address: "127.0.0.1"`、仅回环的随机 `socks-port` 与随机 `external-controller` + 随机 `secret`、`tun: {enable: false}`、`dns: {enable: false}`。
4. **凭证隔离**：控制器 `secret` 仅由本机受控后端读取，**不得暴露给前端 UI、日志、审计记录或对等节点**；订阅 URL 在状态接口与日志中必须脱敏（隐藏 query 令牌与 userinfo）。
5. **Android 防环路与按 App 策略边界**：本地代理引擎作为 Nexus App 子进程运行于同 UID，天然受 `addDisallowedApplication(self)` 排除不回环；启用引擎后自动开启全量接管（`fullCapture`）；当存在 R112 按 App 出口或 R125 受管应用策略时，必须维持严格的 `Application` 归属校验，未知/冲突 UID 仍关闭连接。

---

## R142 本地代理引擎与默认公网分流

### Given / When / Then 验收标准

- **FP-R142-01 默认公网出站统一决策与优先级**
  - **Given** 本机配置了默认公网出站 `Socks5(127.0.0.1:<p>)`，同时存在显式 `Reject` 规则、`Exit`/`Policy`（R107）规则及已发布的 `.internal` 私有服务。
  - **When** 分别通过 `route explain`、显式 SOCKS5/HTTP 入口、TUN（TCP/UDP/DNS）访问 `.internal`、命中 `Reject`/R107 的目标、以及未命中显式规则的公网目标。
  - **Then** `.internal` 仍直达 Nexus 服务，`Reject`/R107 按显式规则执行，其余公网目标统一经默认出站转发；`route explain` 与实际连接归因一致。
  - **Negative** 停掉默认出站对应 SOCKS5 端口后，未命中显式规则的 TCP 与 UDP 均明确失败，目标直连端收到 0 流量（零静默直连泄露）；agent 凭据调用 `RouteDefaultSet` 被拒绝。

- **FP-R142-02 订阅安全清洗与负向校验**
  - **Given** 一份包含恶意/冲突字段（`tun: {enable: true}`、`allow-lan: true`、`bind-address: 0.0.0.0`、`external-controller: 0.0.0.0:9090`、`secret: weak`、`script:`、`mitm:`、`listeners:`、`dns: {enable: true, listen: 0.0.0.0:53}`）的 Clash YAML，以及一份 HTML 错误页 / 空文本。
  - **When** 执行订阅导入与清洗。
  - **Then** 有效 YAML 中上述顶层字段全部被剥离并替换为仅 `127.0.0.1` 的受控头，`proxies`/`proxy-groups`/`rules`/`rule-providers` 原样保留；HTML/无节点内容被拒绝且保留原有缓存配置不被覆盖；URL 脱敏隐藏 token 参数与 userinfo。

- **FP-R142-03 本地代理引擎子进程托管与热恢复（Linux 真实 `clash-rs`）**
  - **Given** 本地具备精简 `clash-rs` 二进制与包含至少 2 个可控代理节点（经本地可控上游）的 Clash 订阅。
  - **When** 导入订阅并启用本地代理引擎，再依次验证：① 正常经引擎访问目标服务与 `.internal` 服务；② 通过管理接口查询策略组、触发延迟测试与切换节点；③ 强制 `SIGKILL` 杀掉 `clash-rs` 子进程并在重启窗口内发起连接；④ 显式停用引擎。
  - **Then** ① 公网目标经 `clash-rs` 选中节点到达，`.internal` 不绕代理；② 切节点后新连接立即切到新节点；③ 子进程宕机窗口内严格 fail-closed 零直连泄露，退避自愈重启后恢复；④ 停用后子进程退出、默认出站恢复 `Direct`。

- **FP-R142-04 跨平台管理界面与 Android 容器集成**
  - **Given** 打包精简 `libclashrs.so` 的 Android APK 安装在 Android 14（InstaBox redroid）容器。
  - **When** 启动 Nexus VPN，打开「设备与服务」→「代理订阅」导入订阅并启用引擎。
  - **Then** VPN 自动重建为全量接管，`libclashrs.so` 子进程在 `nativeLibraryDir` 下成功拉起并监听 `127.0.0.1`，管理页可见策略组与状态、无 VPN 环路，停用后恢复并清理子进程。

---

## R143 Android 后台保活与电池优化引导

### Given / When / Then 验收标准

- **FP-R143-01 电池优化状态检测与引导**
  - **Given** Android 应用运行在未加入系统电池优化白名单的设备上。
  - **When** 打开主界面或检查后台保活状态。
  - **Then** 界面明确提示系统电池优化可能终止 VPN，提供一键跳转系统电池优化豁免入口（权限被拦截时回退系统电池优化列表）；加入白名单后状态更新为已豁免。
  - **Scope Note** 真实厂商 ROM（MIUI/ColorOS/OneUI）下的 8 小时 Doze 功耗与后台存活验收属于 `BLOCKED(real-device)`，不以容器结果替代。

- **FP-R143-02 VPN 与代理引擎运行态通知与恢复**
  - **Given** Android VPN 运行中且启用本地代理引擎。
  - **When** 查看前景通知栏、主界面状态，或在异常退出后观察自动恢复，以及点击「停用 VPN」。
  - **Then** 通知栏与界面如实展示 VPN 与引擎运行/重连状态；异常退出按退避策略尝试自愈并记录原因；主动停用 VPN 时 5 秒内释放网卡并停止全部子进程。

---

## 验收环境记录（2026-12-02，基线 `main@9fc612f` + 分支 `feat/local-proxy-engine-clash-rs`）

| 编号 | 场景 | 环境 | 结果 | 证据 |
| --- | --- | --- | --- | --- |
| FP-R142-01 | 默认出站决策、优先级、agent 拒绝与 fail-closed | sim / real / unit | `PASS(sim)` / `PASS(real)` | `cargo test -p nexus-cli --test default_outbound`（2/2 PASS，含 `.internal`/`Reject`/R107 优先级、不可达默认 SOCKS5 零直连泄露、agent 105 拒绝）；`cargo test -p nexus-wire -p nexus-runtime --lib`（9/9 + 33/33 PASS） |
| FP-R142-02 | Clash YAML 安全清洗、恶意字段剥离与 URL 脱敏 | unit | `PASS(sim)` | `cargo test -p nexus-net-core`（53/53 PASS，含 `tests/proxy_engine.rs`）；`cargo test -p nexus-cli --lib proxy_engine`（2/2 PASS） |
| FP-R142-03 | Linux 真实精简 `clash-rs v0.10.12`（15 MB stripped）全链路 + SIGKILL 自愈 | linux-real | `PASS(linux-real)` | `python3 tools/proxy_engine_e2e.py --nexus target/debug/nexus --clash-rs target/clash-rs/linux-x86_64/clash-rs`（6/6 PASS：订阅拉取清洗、拉起就绪、公网/`internal`/`Reject`/R107、策略组切节点、SIGKILL 零泄露自愈、停用清理） |
| FP-R142-04 (UI) | 跨平台管理界面「代理订阅」导入/脱敏/启停/切节点/测速 | headless Chromium | `PASS(chromium)` | `CHROMIUM=/opt/ms-playwright/chromium-1255/chrome-linux64/chrome npm --prefix apps/nexus-management test`（4/4 PASS，含 `tests/proxy-engine.test.mjs`） |
| FP-R142-04 (Android) | Android 14 容器单 VPN 全量接管 + 精简 `libclashrs.so`（19 MB stripped，APK 总计 17 MB） | android-container (InstaBox redroid 14) | `PASS(android-container)` | `python3 tools/android_proxy_engine_e2e.py --docker instabox-android`（6/6 PASS：解压 `libclashrs.so`、同 UID 零环路内核策略路由、`.internal` 直达、`blocked.test` 拒连、`node-a -> node-b` 实时切换、SIGKILL 自愈、停用 10s 内无残留）；`cargo test -p nexus-android --lib`（6/6 PASS） |
| FP-R143-01/02 | Android 电池优化状态检测、白名单切换刷新、崩溃重启与停用释放 | android-container (InstaBox redroid 14) | `PASS(android-container)` | 同上 `android_proxy_engine_e2e.py` 步骤 2/5/6（实证 `PowerManager.isIgnoringBatteryOptimizations` 随 `dumpsys deviceidle whitelist` 刷新，SIGKILL 自愈与停用释放） |
| R142/R143-real | 实体手机公网真实机场订阅（VLESS/REALITY/Hysteria2）与 8h Doze / OEM 后台保活 | real-device | `BLOCKED(real-device)` | 需实体 Android 手机与真实机场/蜂窝切换实测，不以容器结果替代 |
