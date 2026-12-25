# Nexus 安全边界与威胁模型

本文回答三个问题：**什么东西被信任、什么风险最值得防、什么明确不防**。它基于当前提交
`main@cbe4e60`（2026-12-24）的代码与仓库内文档实查写成，不是外部白皮书，也不复制已有文档：
产品工作方式以 [docs/manual.md](docs/manual.md) 为准，Drive 的静态存储/删除边界见
[docs/drive-security.md](docs/drive-security.md)，审批入网与发现服务见
[docs/feature-points/device-enrollment-discovery.md](docs/feature-points/device-enrollment-discovery.md)，
安全关键设计红线见 [AGENTS.md §5](AGENTS.md)。

> 约束：本文只描述仓库里已经存在并有代码/测试依据的机制。**未实现、未部署或明确不防的能力在文中直接标注**，
> 不把规划当成现状，也不把模拟器/自动化结果当成物理设备或生产部署的证明。

## 1. 资产与信任根

| 资产 | 位置与保护 | 谁掌握 | 失陷后果（实查） |
| --- | --- | --- | --- |
| **设备私钥**（`device_key.bin`） | 每台设备独立生成；数据目录 Unix `0700`、存储文件 `0600`（Windows 依赖用户 ACL），见 `crates/nexus-sys-real/src/lib.rs:43-54,252-268`、`crates/nexus-runtime/src/lib.rs:718-730` | 只在本机 | 冒充该设备接入网络、读取它本地保存的 Drive/Vault 密文/会话；名册内设备代表用户本人，见第 2.1 节 |
| **网络根密钥 / 恢复码**（`root_key.bin`） | **只在管理设备上**；`init` 生成的恢复码就是根密钥种子本身，终端交互要求抄写回填，非交互必须显式 `--skip-recovery-check`（`crates/nexus-cli/src/lib.rs:218-233`、`crates/nexus-runtime/src/lib.rs:4890-4924`） | 管理设备 + 用户离线保存的恢复码副本 | **整个网络被接管**：重签名名册、签发/撤销 agent、登记网页通行密钥、改锚点/转接策略、读取/重加密 Vault；旧恢复码在 `rotate-root` 后立即失效（`crates/nexus-runtime/src/lib.rs:5113-5170`） |
| **名册**（`roster.bin`、`root_pub.bin`） | 根密钥 Ed25519 签名；版本单调递增；校验根、严格签名和内容自洽后才采用（`crates/nexus-core-proto/src/roster.rs:147-244,299-312`） | 所有已入网设备持有签名副本 | 无法伪造/降级；**但名册内容对成员设备可见**：设备名、角色、撤销记录、网页通行密钥公钥与授权、锚点地址 |
| **加入码**（长码 `nxj2-…` / 短码 `XXXXX-XXXXX`） | 一次性随机数 + 设备地址提示，默认 10 分钟过期；短码 50 位随机，经 Argon2id 派生碰头服务位置与加密密钥，记录加密后放碰头服务（`crates/nexus-core-proto/src/joincode.rs:1-143`、`crates/nexus-runtime/src/lib.rs:392-397,4926-5009`） | 新设备展示、管理设备输入；短码内容在碰头服务上是密文 | 有效期内拿到加入码可让该新设备接受另一套名册；短码/长码都不应进公开渠道或日志。批准仍需管理设备根密钥 |
| **Agent 凭据**（`nxa1-…`） | 管理设备根密钥签发的 `SignedAgentCert` + agent 自己的私钥；含 `label`、`not_before/not_after`、能力/资源授权（`crates/nexus-core-proto/src/authz.rs:94-137`、`crates/nexus-wire/src/lib.rs:2474-2497`） | 用户/agent 持有凭据文本；管理设备记录签发与撤销 | 泄露后在有效期内可做凭据授权的事；可被 `nexus agent revoke` 撤销进名册，过期与撤销在每次请求复查。高危动作可用 `ask.` / `sign.` 授权改为本人即时/签名批准 |
| **网页通行密钥与网页会话** | 私钥在浏览器/认证器，公钥+授权登记进名册；网页会话由设备密钥签名、最长 12 小时，按 `credential_id`/浏览器/标签匹配（`crates/nexus-core-proto/src/authz.rs:18-46,385-409`、`crates/nexus-runtime/src/lib.rs:2511-2578`） | 用户浏览器/认证器；服务端/设备验证签名 | 拿到通行密钥或已登录浏览器可访问被授权的设备/终端/Drive；`nexus web revoke` 可撤销。网页默认授权含 `term.session.*@**` 与 `node.info@**`（`DEFAULT_WEB_GRANTS`），见 `crates/nexus-runtime/src/lib.rs:186` 与 `docs/drive-security.md` |
| **Vault 秘密** | `vault-v1.bin` 只存认证密文；密钥由「根私钥 × 设备公钥」X25519 共享秘密 + 条目名经 BLAKE3 派生，每台授权设备一份密文，带 16 字节随机盐和 16 字节认证标签（`crates/nexus-core-proto/src/vault.rs:29-82`、`crates/nexus-runtime/src/vault.rs:389-433`） | 管理设备写入；只有被列入 `devices` 的设备持有对应密文；管理设备根密钥可解；本机本人可读（记审计） | 任一获授权设备被攻陷，该设备上已授权的条目即泄露；发现设备失陷后需 `rotate-needed` 并重新 `vault put`。恢复码被禁止写入 Vault（`crates/nexus-runtime/src/vault.rs:248-260`） |
| **Drive 工作区内容** | 传输端到端加密；**磁盘明文**（CAS 对象 + `drive-v2.bin`），见 [docs/drive-security.md](docs/drive-security.md) | 存储设备持有全部内容；其他设备只持有同步/取回过的对象 | 存储设备磁盘、完整节点 TUN 或终端权限可读到内容；Drive 授权按工作区/设备计算，不能替代磁盘加密；已知对象隔离/无 GC 等限制以 `docs/drive-security.md` 为准 |
| **本地控制入口** | Unix 本人入口 `ctl.sock` 权限 `0600`；agent 入口 `agent.sock` `0666`但必须带凭据；Linux 沙盒 TCP 入口用 `0600` marker 内随机密钥做 HMAC 双向认证并持实例锁（`crates/nexus-cli/src/ctl_endpoint.rs:1-10,60-108`、`crates/nexus-cli/src/ctl_tcp.rs:30-67,137-154,202-228,367-425`） | 与数据目录同一 OS 用户的进程；agent 凭据持有者 | 同一 OS 用户或 root 可连本人入口，等价于控制该节点；agent 入口只凭凭据，不能做管理操作（`crates/nexus-runtime/src/lib.rs:2234-2384`） |
| **网页管理入口 `nexus ui`** | 只监听回环；每次启动随机一次性登录令牌，会话 Cookie HttpOnly/SameSite；每请求校验 Host（防 DNS 重绑定），写请求校验同源 Origin；严格 CSP（`crates/nexus-cli/src/ui_server.rs:1-9,107-127,174-209,267-269`） | 本机用户终端打印的登录链接 | 同机可访问回环端口者若拿到一次性令牌或会话 Cookie 可操作管理面；令牌只在终端打印一次 |
| **Android VPN/分流策略** | `VpnService` 不导出（`BIND_VPN_SERVICE` 权限）；`.Automation` 入口要求 `DUMP` 权限；管理 Activity 不导出；默认禁止明文 HTTP，仅放行本机回环开发页（`android/AndroidManifest.xml`、`android/res/xml/network_security_config.xml`） | 手机系统授予的 VPN 权限 + 本机核心 | 见第 2 节「Android VPN 与按应用分流的 fail-closed」：按应用归属未知/共享 UID 冲突/策略冲突时关闭连接（fail-closed）；停用/被其他 VPN 取代后不再自启 |

**不在仓库内的信任材料**：官方生产托管发现服务与官方推送中继均**未部署**（`crates/nexus-runtime/src/enrollment.rs:1301`、`crates/nexus-wire/src/lib.rs:2342`、`crates/nexus-runtime/src/push_wake.rs:40`）。当前审批入网需要用户自建或托管兼容发现实例；不存在可被当作既有线上根信任的官方托管端点。

## 2. 真正关注的风险（按优先级）

### P0 — 管理设备或根密钥/恢复码失陷

管理设备持有根私钥，是全网唯一能修改名册、签发 agent、登记网页通行密钥、签发邀请/成员授权、迁移发现、设置锚点和转接策略的地方。
根密钥和恢复码还会使管理设备能解开 Vault 密文。**这是不可用外围防护兜底的根风险**。

现有缓解（实查）：
- 根密钥只在管理设备，成员设备不持有；根密钥轮换（`rotate-root`）会生成新根/新恢复码并重签连接配置、按新根重新加密 Vault，旧恢复码和旧 agent 失效（`crates/nexus-runtime/src/lib.rs:5113-5170`）；设备在轮换后不再担任管理角色时删除本地 `root_key`（同文件 `1109-1137`）。
- `init`/`rotate-root` 交互终端要求回填恢复码；`vault put` 检测并拒绝写入本网络恢复码（`crates/nexus-runtime/src/vault.rs:248-260`）。
- 恢复码可分片（R162，2-of-3 等）：每片只给持片设备主人，放片需在持片设备本机确认并记审计，收齐后接管并自动轮换根密钥；但这是可选的第二恢复路径，不能防止管理设备本身被攻陷（见 `docs/manual.md` 第 2 节、`crates/nexus-runtime/src/recovery_shares.rs`）。
- **不防**：管理设备 OS/管理员账号被攻陷、恢复码被拍照/记录/泄漏、同一 OS 用户读取数据目录或进程内存。没有 HSM/TPM 托管根密钥，也没有双人审批才能改根。

### P1 — 已入网设备（成员设备或手机）失陷/被盗

名册内设备以 `Principal::Device` 请求时，`authz::decide` 在确认对端在名册内后直接放行设备级操作
（`crates/nexus-core-proto/src/authz.rs:354-364`）；设备间默认互相可用是产品模型，不是缺陷，但意味着**任何一台成员设备被盗，都没有按设备细分的权限墙**。它还能读取本机持有的 Drive 内容、被授权给它的 Vault 条目、已签发凭据/会话，以及本机数据目录里的名册与地址信息。

现有缓解与边界：
- 可在管理设备 `nexus device revoke <设备>` 将其移出名册并推进名册版本；它后续向其他设备发起请求会因不在名册/名册过旧被拒（`crates/nexus-runtime/src/lib.rs:5081-5110`、`crates/nexus-core-proto/src/authz.rs:359-364`）。
- Vault 会记录设备曾接触过的条目；吊销后 `nexus vault rotate-needed` 列出需要轮换的条目，重新 `vault put` 才轮换秘密（`crates/nexus-runtime/src/vault.rs:315-371,376-433`）。
- **不防且不可回滚**：已同步/已读出的文件、秘密、会话记录和日志副本不会被远程擦除；吊销不会自动结束已建立的本地进程或收回已泄露的 agent 凭据（agent 需另行 `agent revoke`）。离线设备只能下次通信/上线时收到新名册。
- 终端会话在独立持有进程中运行；拿到本机用户权限即可读会话/数据目录，不能把“撤销名册”当作主机级隔离。

### P1 — 入网与审批被滥用（邀请/发现服务/委托审批）

新增 R122/R123 把发现服务建模为**不可信的信令中继**，它不签发成员授权，也不能批准入网：
- 成员授权 `MembershipGrant` 必须由网络根密钥签名，并绑定网络、设备公钥、角色、有效期和名册版本（`crates/nexus-core-proto/src/enrollment.rs:339-398`）；入网申请 `EnrollmentRequest` 要设备私钥签名证明持钥（同文件 `280-337`）。
- 管理员邀请 `nxi1-…` 默认 24 小时、可设期限；短码/长码默认 10 分钟；入网申请默认 10 分钟；发现服务提交限流、按 IP 限速、重复请求幂等、无认证列表/写入返回 401、未知网络 404 防枚举（`crates/nexus-core-proto/src/enrollment.rs:15-22`、`crates/nexus-fabric-iroh/src/discovery.rs:141-199,242-288,321-366`）。
- 管理员核对 8 位 SAS 与公钥指纹（`crates/nexus-core-proto/src/enrollment.rs:114-137`）；手机委托审批只适用于**普通成员**、授权绑定设备与入网时间、最长 30 天且不能转授；手机签的是对**本次申请**的裁决，批准普通成员时必须输入完整 SAS（9 字符 `XXXX-XXXX` 格式校验），签发节点仍校验现行名册、有效授权、请求、重放和签名后才真正写名册（`crates/nexus-core-proto/src/enrollment_approver.rs:100-141`、`crates/nexus-runtime/src/enrollment_approver.rs:94-112,114-137,172-218`）。
- 审批通知只告知有待审项，不携带 SAS、邀请/中继提示或签名请求（`crates/nexus-runtime/src/enrollment_approver.rs:133`）。
- **未实现/不防**：
  - 已绑定邀请的“手机一键批准免输完整 SAS”仍是目标流程，当前拒绝普通成员表决缺少正确 SAS 的请求（`docs/feature-points/mobile-enrollment-approver.md`）。
  - 官方生产托管发现服务未部署；自建发现服务运维方仍能看到网络 ID、设备名/平台/公钥指纹、地址提示、申请/裁决元数据，并可拒绝服务或延迟投递；协议支持 HTTPS + 证书 SHA-256 pin（`#nexus-pin-sha256=`），但未配置 pin 的部署依赖常规 TLS/系统 CA。
  - 发现服务不可用期间的既有成员连接不自动失效（缓存名册/授权），新批准与撤销会延迟；需要高可用时由部署方自建并监控。
  - 无法阻止管理员本人批准错误设备（SAS/指纹核对是人工信任点）。

### P1 — Agent 凭据泄漏或授权过宽

Agent 模型默认只拥有管理设备签发时写明的 `能力@资源`，而不是“本机用户全权”：
- 每次请求验证根签名、生效/过期时间（生效侧 30 秒容差、过期严格）、agent 是否被撤销；再校验请求签名、目标节点、动作与签发动作一致、时钟偏差 ≤5 分钟、授权模式匹配；重放由 `ReplayGuard` 按 agent+nonce 拒绝（`crates/nexus-core-proto/src/authz.rs:12-16,119-137,272-303,354-383`）。
- `ask.` 授权可让高危操作挂起等待本人审批，超时按拒绝；`sign.` 授权要求签名审批设备每次确认；不认识 `ask.`/`sign.` 的旧版把它当作永不匹配的能力名而拒绝（fail-closed，`crates/nexus-core-proto/src/authz.rs:54-92,315-352`）。
- Agent 不能执行管理操作、审批接口、查看他人问题/收件箱、修改 Vault 授权/策略、读取本机流/DNS 探测记录；违规尝试会记审计并返回 105（`crates/nexus-runtime/src/lib.rs:2234-2384`）。
- **不防**：凭据文本一旦泄露，在有效期内即被持有者使用；`*@**` 或宽通配授权会放大后果。撤销依赖管理设备和名册同步。审批放行只解决“允许这一次/限时”，不能阻止被授权的命令在该设备上产生副作用。

### P2 — 中继、碰头、发现与转接的资源/元数据暴露

- **中继只转发**：设备间/网页与设备间连接是 iroh QUIC 端到端加密，中继看不到应用内容；但**公共中继、碰头服务、发现服务能看到连接/寻址/流量元数据**（端点标识、IP/端口、时间、流量大小、目标网络与设备注册信息）。不实现匿名路由或元数据隐藏。
- **成员中继准入**（`daemon --serve-relay`）：只允许当前名册成员，以及管理设备临时准入的探测端点（60 秒 TTL），每台设备最多 8 条并发连接；超限/名册外连接被拒并记录原因，`relay ls` 与 `relay.admission.denied` 可观测（`crates/nexus-fabric-iroh/src/pool.rs:19-20,179-273`、`crates/nexus-runtime/src/connectivity.rs:784-794`）。
- **Peer Transit（转接）**：默认策略允许成员发起且任何成员设备可承担（R188），但承担者还必须**本机显式打开**且管理策略授权；目标/发起方必须在名册；转接节点签发最长 15 分钟的短期 `TransitCapability`，绑定网络、请求方、目标、转接节点和有效期（30 秒签发时钟容差、过期严格），并受并发、带宽、总字节、时长上限约束；转接节点只搬运加密 QUIC 包，看不到 A–C 的会话密钥，但能看到转发元数据和流量大小；所有请求/拒绝写 `net.transit` 审计（`crates/nexus-core-proto/src/connectivity.rs:102-149,367-453`、`crates/nexus-runtime/src/connectivity.rs:990-1054,1158-1215`、`crates/nexus-fabric-iroh/src/transit.rs:293-354,416-447`）。
- **Agent 凭据不能使用连通性/转接接口**：连通性 RPC 只接受设备身份，agent 凭据发起 `TransitDial` 会被拒绝并记拒绝事件（`crates/nexus-runtime/src/connectivity.rs:774-780`）。
- **不防**：被授权/被盗的转接节点可以看到谁在何时经它连接、用了多少流量，并可选择拒绝服务；带宽上限按 1 秒窗口计，可能短暂超出（见 `docs/feature-points/relay-mesh.md`）；公共中继不可用或被打洞失败时只能按设计留在中继或报错，不保证匿名性和抗 DDoS。
- **受限（已实现）**：完整可达性矩阵只对管理设备/管理诊断权限开放（`crates/nexus-runtime/src/connectivity.rs:797-815,1730-1768`）。
- **未实现**：没有匿名化、混淆或隐藏元数据的中继协议。

### P2 — Vault 与 Drive 的隐私边界

- **Vault**：写入/修改/授权变更/策略变更只允许管理设备，且 agent 不能写、删、改策略/授权（`crates/nexus-runtime/src/vault.rs:232-370`）；只有被列入授权的设备能拉取/保存对应密文，未授权设备收不到；每次本人或 agent 读取（允许或拒绝）都写 `vault.read` 审计，吊销设备会进入轮换清单（同文件 `109-189,475-500`、`crates/nexus-core-proto/src/vault.rs`）。
- Vault 支持“需本人签名释放”策略：agent 每次读取都要走签名审批（上限最长 24h 或单次），旧设备不认识该策略时收不到更新后的条目（`crates/nexus-runtime/src/vault.rs:448-473`、`crates/nexus-wire/src/lib.rs:557-571`、`docs/feature-points/agent-phone.md` R138）。
- **边界/不防**：本机**本人**（非 agent）读取 Vault 不受审批阻塞，但会记审计；授权设备上的明文在内存与运行时可见，拿到该设备 OS/进程权限即可读取；审计日志是本机追加文件，不抗恶意主机篡改；Vault 不是密钥轮换的自动保险箱——吊销后必须重新 `vault put` 才会换新密文。
- **Drive**：明文落盘、删除不回收、同一存储设备上按工作区授权不隔离对象等已知限制以 [docs/drive-security.md](docs/drive-security.md) 为准，本文不重复复制；Drive 不是密钥保险箱，秘密放 Vault。

### P2 — 本地控制入口、网页管理面与沙盒边界

- **本人进程 vs agent**：`ctl.sock`/命名管道是本人控制入口；agent 入口虽可被本机任意账号连接，但必须携带有效凭据，且不能做管理动作；`nexus ui` 只连本人入口并拒绝以 agent 身份启动（`crates/nexus-cli/src/ctl_endpoint.rs:1-10`、`crates/nexus-cli/src/main.rs:437-445`）。
- **Linux TCP 沙盒入口**：必须显式 `NEXUS_LOCAL_CONTROL_TCP=1`；只监听 `127.0.0.1` 随机端口，marker 文件 `0600` 保存端口与随机密钥，连接需 HMAC-SHA256 双向挑战认证，实例锁拒绝双开；marker 被删/覆盖时只重建自己的（`crates/nexus-cli/src/ctl_tcp.rs`）。
- **`nexus ui`**：只绑定回环，拒绝非回环连接；一次性登录令牌用后作废；每请求校验 Host，写请求校验同源 Origin；CSP `default-src 'none'`、`frame-ancestors 'none'`、`X-Frame-Options: DENY`；管理接口走白名单 `management::Request`（`crates/nexus-cli/src/ui_server.rs`）。
- **不防**：同一 OS 用户或 root 可以读数据目录/控制 marker/进程内存并连本人入口；沙盒模式不隔离同一 OS 用户下的终端；`agent.sock` 的 `0666` 意味着本机其他账号能连，但无凭据/错误凭据被拒；不要与普通模式或另一个 daemon 共用同一数据目录。

### P2 — Android VPN 与按应用分流的 fail-closed

- **VPN 建立与权限**：`NexusVpnService` 不导出，受 `android.permission.BIND_VPN_SERVICE` 保护；`MainActivity` 的 `.Automation` 别名要求 `android.permission.DUMP`，第三方应用不能借此启停 VPN 或指定中继/碰头地址；管理页 `ManagementActivity`、签名审批页、快捷开关等按需不导出/受系统权限限制（`android/AndroidManifest.xml`）。默认仅接管 `198.18.0.0/16` 与 DNS `198.18.0.2`，按需全量接管；应用列表受限时按 R167 显示说明并引导授权。
- **应用归属未知/共享 UID 冲突**：`validateAppRoutes` 拒绝把共享 UID 的应用配置为不同出口或与绕过应用 UID 冲突；`routeForConnection` 对未知 UID、无法归属共享 UID、缺少包或策略冲突返回 `null`，核心关闭该流（`android/src/link/bewith/nexus/NexusVpnService.java:836-899`）。
- **四层路由与 fail-closed**：`.internal`/全局拒绝/固定出口策略最优先，其次应用×域名交叉规则，再整应用默认动作，最后全局规则/默认；当接管后识别不出应用（`app_id: None`）或全量接管且配置了按应用规则时默认返回 `Reject`（`crates/nexus-net-core/src/app_route.rs:1-11,62-102`、`crates/nexus-runtime/src/managed_policy.rs:1234-1293`；测试 `crates/nexus-runtime/src/tests/app_domain.rs:80-125`）。
- **出口失败不直连**：TCP/UDP 共用的出口策略按固定出口/地域/稳定出口约束选择；候选都失败/约束不满足返回阻断，不退化为 Direct；上游 SOCKS5 拒绝 `UDP ASSOCIATE` 或代理失败只返回错误，UDP 数据面没有直连后备；失效的 FakeIP 规则不会让旧缓存包直接外发（`crates/nexus-runtime/src/exit_policy.rs:167-274`、`crates/nexus-runtime/src/lib.rs:4610-4678`、`crates/nexus-runtime/src/proxy_udp.rs:65-157`、`crates/nexus-runtime/src/lib.rs:4326-4415`）。
- **VPN 生命周期**：`onRevoke` 记录并停用；核心运行时异常退出时保留 VPN 网卡并退避重启，避免流量外漏；停用/被其他 VPN 取代后不再自启（见 `docs/android.md`、`docs/feature-points/android-vpn-state.md`）。
- **不防**：拥有手机 root、调试/修补 ROM、系统签名或恶意输入法/辅助功能权限的攻击者；Android 系统 OEM 后台、Doze、省电策略对可用性的影响；Private DNS 指定 DoH/DoT 绕过 `198.18.0.2` 时对 `.internal` 解析的影响（R155 只检测并提示，不替用户改系统设置）；完整节点在 Linux/Android 上未实现完整 IPv6 AAAA（空应答）与所有加密 DNS 上游语义，见 `docs/manual.md` 第 19 节。

## 3. 明确不防什么（non-goals）

以下不是当前实现的防护目标，写在这里避免把“网络组网安全”误读成“终端/物理/匿名或生产 SLA 安全”：

1. **终端、手机、浏览器、操作系统被攻陷**：恶意软件、内核/root、物理解锁、调试权限、同 OS 用户或进程内存读取都能拿到会话、Vault 明文、Drive 内容与本地控制权。Nexus 不提供终端防护、EDR、设备锁、全盘加密或远程擦除；这些依赖用户设备的安全设置。
2. **管理设备失陷后的恢复/不可否认**：没有 HSM/TPM/StrongBox 托管根密钥，没有“至少两人才能轮换根”的强制门限，也没有防管理员伪造审计的能力；`rotate-root`、恢复分片和审计只是发现/事后响应工具。
3. **成员设备的最小权限隔离**：名册内设备以设备身份默认可互相访问，没有按成员设备的细粒度策略墙；不要拿一台已被攻陷的成员设备当低权限隔离设备。
4. **匿名性和元数据隐藏**：公共中继/碰头、发现服务、成员中继、转接节点能看到端到端加密之外的连接元数据（端点/网络/地址/时间/流量量级等）；没有 onion/mix、抗流量分析或隐藏网络成员名单的机制。发现服务选择“不公开枚举私有网络”，但不隐藏网络内已上报名单给运维方。
5. **不可信平台上的秘密隔离**：Vault 只保护“未授权设备/磁盘上的密文”，不防已授权设备本人、获授权的该设备进程或设备管理员读取明文；同一存储设备上的 Drive 内容与对象隔离限制见 [docs/drive-security.md](docs/drive-security.md)。
6. **网络可用性与 DDoS**：中继/碰头/发现服务故障时已建立会话可能继续但新请求/新入网会失败，Nexus 不保证高可用、SLA 或抗拒绝服务；`BLOCKED`/`NOT_RUN` 的环境结果也不会因代码合入而消失。
7. **未部署/未完成能力的信任承诺**：官方生产托管发现服务未部署；官方推送中继未部署；手机“已绑定邀请的一键批准”仍是目标流程（当前需完整 SAS）；完整 DoH/DoQ、完整 IPv6 AAAA/FakeIPv6、跨设备策略分发不在现有 R 定义内，不能当作既有安全保证。
8. **供应链与第三方审计**：仓库只做静态架构/许可证检查（`tools/check.py`），没有对全部依赖或 vendored iroh/noq 的独立安全审计证明；第三方依赖/分发渠道被投毒的风险由发布校验和用户环境承担。
9. **网页/锚点内容信任**：网页节点页面从锚点或 `https://bewith.link` 下载并在浏览器运行；锚点被攻陷可替换页面程序，浏览器内能看到/做到页面权限内的事（[docs/drive-security.md](docs/drive-security.md) 已把锚点列为信任点）。开发锚点的明文 HTTP 只用于 `localhost` 隔离测试，生产需要 HTTPS/域名证书。

## 4. 各边界的强制点与代码位置

| 边界 | 强制机制（实查） | 代码位置 |
| --- | --- | --- |
| 名册与根信任 | 根公钥 + Ed25519 严格验签、内容自洽/版本单调；根轮换校验旧根签名与新根签名且新版本必须更大；名册更新/根轮换落盘后才生效 | `crates/nexus-core-proto/src/roster.rs:147-244,268-312`；`crates/nexus-runtime/src/lib.rs:1108-1155`；`crates/nexus-core-proto/src/crypto.rs:120-152` |
| 根密钥保管与恢复 | 根私钥仅管理设备 `admin_key()`；`init` 交互回填/非交互显式跳过；`rotate-root` 换根、重签连接配置、重加密 Vault、清旧根；非 admin 轮换后删除本地 root key | `crates/nexus-runtime/src/lib.rs:4890-4924,5011-5016,5113-5170,1108-1137`；`crates/nexus-cli/src/lib.rs:2151-2163`；`tools/recovery_shares_pty_check.py`、`crates/nexus-cli/tests/recovery_shares.rs` |
| 加入码/短码/碰头 | 长短码格式与校验；短码 Argon2id(19 MiB, 2 轮, 1 并行) 派生位置/加密，Blake3 加密+标签，默认 10 分钟过期、换码旧短码删除、审批后立即失效 | `crates/nexus-core-proto/src/joincode.rs:7-143`；`crates/nexus-wire/src/lib.rs:2500-2577`；`crates/nexus-runtime/src/lib.rs:392-397,4926-5009,5064-5072` |
| 委托审批 | 根密钥签发的设备绑定授权（仅普通成员、最长 30 天、不可转授权）；手机签署绑定本次申请/授权/截止/动作的裁决；批准普通成员必须 SAS；签发节点校验现行名册/授权/待审请求/过期/签名 | `crates/nexus-core-proto/src/enrollment_approver.rs:1-141`；`crates/nexus-runtime/src/enrollment_approver.rs:34-112,114-137,172-218` |
| Agent 凭据 | 根签名证书、`not_before` 30s 容差/`not_after` 严格、撤销名单；断言绑定 target/action/时钟/重放；默认无匹配即拒；`ask`/`sign` 前缀 fail-closed；管理/审批/写 Vault 等入口显式拒绝 agent | `crates/nexus-core-proto/src/authz.rs:12-137,272-383`；`crates/nexus-runtime/src/lib.rs:2234-2384,2651-2723` |
| 中继/碰头/发现 | 成员中继只准入名册成员/60 秒探测端点、每设备 ≤8 连接并记拒绝；发现服务 PoP 鉴权（5 分钟窗口/签名路径方法）、未知网络 404、按 IP 限流、请求幂等/容量上限；发现服务签不出 `MembershipGrant` | `crates/nexus-fabric-iroh/src/pool.rs:16-20,179-273`；`crates/nexus-fabric-iroh/src/discovery.rs:129-366`；`crates/nexus-core-proto/src/enrollment.rs:339-398,467-527` |
| 成员中继准入观测 | `Admission` 记录 serving/denied/last_denied；`relay ls` 文本/JSON 与 `relay.admission.denied` 管理事件透出 | `crates/nexus-fabric-iroh/src/pool.rs:181-273`；`crates/nexus-cli/src/connectivity_cli.rs:258-301,404-426`；`docs/feature-points/relay-admission-observability.md` |
| Peer Transit 授权 | 管理策略 `requests_allowed`/`servers`/`denied_servers`（默认 AnyMember）；本机开关；名册请求方/目标；短期能力（最长 15 分钟、30s 生效容差、过期严格、空窗口拒绝）；转接服务对并发/带宽/总字节/时长限额；`net.transit` 审计；agent 拒绝 | `crates/nexus-core-proto/src/connectivity.rs:102-149,367-453`；`crates/nexus-runtime/src/connectivity.rs:749-815,990-1054,1158-1215`；`crates/nexus-fabric-iroh/src/transit.rs:293-354,416-447`；`crates/nexus-fabric-iroh/src/transit_udp.rs:1-94` |
| Vault | X25519+BLAKE3 认证加密，每设备一份密文；管理设备才可写/删/改授权/策略；agent 读受 `vault.read` 授权、审批/签名释放；每次读取审计；拒绝把恢复码写入；轮换根重加密全部条目；吊销生成 rotate-needed | `crates/nexus-core-proto/src/vault.rs:29-82`；`crates/nexus-runtime/src/vault.rs:175-189,232-370,376-433,448-500,773-838`；`crates/nexus-runtime/src/lib.rs:5135-5153` |
| 本地控制入口 | Unix `ctl.sock` 0600 / `agent.sock` 0666+凭据；Windows 本人命名管道拒绝远程客户端、agent 回环 TCP；Linux 沙盒 TCP 默认关，显式开启后 `127.0.0.1` + 0600 marker + HMAC 双向认证 + 实例锁 + 只重建自身 marker；`nexus ui` 仅回环 + 一次性令牌 + Host/Origin 校验 + CSP | `crates/nexus-cli/src/ctl_endpoint.rs:1-10,60-108,196-219`；`crates/nexus-cli/src/ctl_tcp.rs:30-67,137-154,202-228,367-425`；`crates/nexus-cli/src/ui_server.rs:1-9,107-127,174-209,267-269` |
| 数据目录权限 | Unix 目录 `0700`、状态文件 `0600` 写入临时文件后改名（Windows 依赖用户 ACL）；控制 marker `0600` | `crates/nexus-sys-real/src/lib.rs:43-54,252-268`；`crates/nexus-cli/src/ctl_tcp.rs:44-67,69-89,391-405` |
| Android VPN/分流 fail-closed | 不导出服务/受权限保护入口；未知 UID/共享 UID/策略冲突关闭流；四层决策 `.internal`/拒绝/出口策略优先于应用规则；整应用冲突拒绝；全量接管无应用归属按应用策略默认拒绝；出口失败阻断、SOCKS5 UDP 拒绝不直连 | `android/AndroidManifest.xml`；`android/src/link/bewith/nexus/NexusVpnService.java:627-680,836-899,1038-1058`；`crates/nexus-net-core/src/app_route.rs:1-102`；`crates/nexus-runtime/src/managed_policy.rs:1234-1293`；`crates/nexus-runtime/src/exit_policy.rs:167-274`；`crates/nexus-runtime/src/proxy_udp.rs:65-157`；`crates/nexus-runtime/src/tests/app_domain.rs:80-125` |

## 5. 给 agent 的决策指引

**必须 fail-closed（不得为可用性/性能放宽，见 AGENTS.md §5）**：

- 名册/根/签名/版本校验失败，对端不在名册、已被吊销、报名册版本落后且未更新；任何“先放行再补验证”都违反现有模型。
- 设备级/agent 级授权检查失败、证书过期/未生效/撤销、断言目标或动作不匹配、时钟偏斜超限、重放；审批超时、被拒、取消或缺少签名裁决；`ask`/`sign` 被旧代码当成永不匹配能力是**预期的拒绝**，不要改成放行。
- 固定出口/地域/稳定出口约束不满足、出口设备拒绝/不可达、SOCKS5 上游拒绝 `UDP ASSOCIATE`、FakeIP 缓存规则已删除、DNS 拦截规则命中：必须阻断，禁止回退 Direct 或换一条未授权出口。
- 入网: 发现服务不可达/签名/证书 pin 不符、邀请过期/网络不符、PoP 公钥不匹配、未核对 SAS、委托审批授权不属于该设备/已过期/已撤销，必须拒绝并记审计；发现服务本身不能当作放行依据。
- Android 未知 UID、共享 UID 冲突、按应用归属失败且配置了应用规则、全量接管但无法归因、VPN 授权失败：关闭或拒绝该流，不放到默认网络。
- Vault 写入恢复码、agent 写 Vault/改策略/改授权、未授权设备拉取或读取条目、`vault.read` 命中 `ask`/签名释放但未获批准：拒绝。
- 本地控制入口认证失败（marker 非 0600/内容不符/HMAC 失败/实例冲突）、`nexus ui` 非回环/错误 Host/Origin/无令牌、`nexus --agent ... ui`：拒绝启动或拒绝请求；不要临时放宽文件权限或关掉认证来“让它先跑”。

**不必过度设防（保持现有模型，不要宣称更强保证）**：

- 名册内设备以设备身份进行的正常互相访问，是产品既定信任模型；不要在每次设备间请求上再发明一层审批，除非需求明确要细分设备权限。
- 中继/碰头/发现服务看不到端到端加密内容，不要求它们“证明不记录 IP”；需要隐藏元数据就是新需求（当前不支持），不要用文档暗示已实现。
- Vault 在本机本人（非 agent）直接读取会记审计而非阻塞；不要擅自加“本地必须二次确认”，除非新需求明确；但 agent 和高危动作应使用 `ask`/`sign`/签名释放。
- 不要把 `PASS(sim)`、redroid/AOSP、netns、本地回环或 CI 绿色写成真机/生产部署通过；没有对应证据就写 `NOT_RUN`/`BLOCKED(real-device)`，并保留已验证范围。
- Drive 是“版本化明文工作区”而不是加密保险箱；不要把密码/私钥放进 Drive，也不要把 Drive 授权当 Vault 替代。

## 6. 漏洞报告方式

**正式渠道：GitHub Private Vulnerability Reporting**（2026-12-25 维护者拍板）。请通过仓库
Security 页的「Report a vulnerability」私下提交，不要用公开 Issue/PR 报告漏洞细节。
截至 2026-12-25 仓库设置尚未开启（实查 enabled=false），待维护者开启后入口可见；开启状态以仓库 Settings → Code security → Private vulnerability reporting 为准；入口暂不可见期间，
说明维护者尚未在仓库设置中开启该功能，此时先保留脱敏证据、暂缓公开技术细节，或只开一个
不含漏洞细节的公开 issue 请维护者开启。提交内容包含最小复现、影响版本/提交、环境与脱敏证据。

- 不要在公开 Issue、PR、Discussion 或聊天群贴出可利用细节、恢复码、设备私钥、agent 凭据、Vault 明文、加入码、原始日志或未脱敏抓包。
- 若怀疑根密钥、恢复码、agent 凭据或 Vault 条目已泄露：先在管理设备轮换/撤销（`nexus rotate-root`、`nexus agent revoke`、`nexus device revoke`，Vault 用 `nexus vault rotate-needed` 检查并重新 `nexus vault put`），再处理报告与证据保留；不要在修复前公开披露。
