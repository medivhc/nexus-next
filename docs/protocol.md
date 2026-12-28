# 协议与版本兼容（开发者）

M7.1 起，同一协议主版本内的任何两个版本互相连得上（R65）。这份文档是改协议时要守的规则。

## 版本

- **主版本** `WIRE_VERSION`（`crates/nexus-wire/src/lib.rs`，现在是 19）：变了就互不兼容。
  连接的协议名（ALPN，`crates/nexus-fabric/src/lib.rs` 的 `Proto::alpn`）也一起改，旧版本的设备根本连不上，
  而不是连上之后读到看不懂的数据。
- **次版本** `WIRE_MINOR`：同一主版本内单调增加，只能**增加**东西。
  19.1（M8.3）：加了 `HardwareList`、`HardwareCapture` 请求和回应。
  19.2（M9.1）：加了临时分享的 `Share*` 请求和回应。
  19.3（M9.2）：加了 `VaultPush`、`VaultPull` 请求和 `VaultEntries` 回应。
  19.4（M10.1）：加了 `RootRotate` 请求。
  19.5（M11.5）：加了 `SvcDatagram` 请求（转发 UDP 服务的数据报，之后的帧是 2 字节大端长度 + 数据报）。
  19.6（N1）：加了 `ExitDatagram` 请求（经出口转发公网 UDP，之后的帧和 `SvcDatagram` 相同）。
  19.7（M12.1）：加了随需审批的 `ApprovalList`、`ApprovalDecide`、`ApprovalRevokeGrants` 和带理由的 `ExecWithReason` 请求，
  `Approvals`、`ApprovalDecided`、`ApprovalGrantsRevoked` 回应，以及 `ApprovalDenied`（`message` 就是拒绝说明）、`ApprovalTimeout` 错误码。
  `ask` 授权写在 agent 证书的能力模式里（`ask.term.exec@home`），证书格式不变；19.6 及更早的设备把它当成匹配不上的能力，按不匹配拒绝。
  向 19.6 及更早的设备发 `ExecWithReason` 得到 `UnsupportedVersion` 时，调用方不带理由改发 `Exec`。
  19.8（M12.4）：加了通用的带理由请求 `WithReason { reason, body }`（判定、审计都按 `body` 算，不能嵌套）、
  列出记住的裁决的 `ApprovalRules` 请求和回应，以及裁决 `Decision::DenyFor`（拒绝并记住一段时间）。
  19.9（R119）：追加发布服务健康查询 `SvcHealth` 和相应的只读结果、连接已建立的回应，复用
  `svc.connect` 授权。旧节点会拒绝无法识别的请求，调用方不降级为访问业务网址。
  向 19.7 及更早的设备发 `WithReason` 得到 `UnsupportedVersion` 时，调用方不带理由改发 `body`。
  19.10（R124–R125）：加了跨平台节点管理请求 `Managed(ManagedRequest)` 和回应 `Managed(ManagedResponse)`
  （能力、状态、事件、服务探测、联网策略的预览/下发/拉取/回执），按 `ManagementScope` 分项授权；
  策略发布用新的签名用途标签 `nexus/v1/managed-policy`。
  19.11（R126–R135）：加了连通性请求 `Connectivity(ConnectivityRequest)` 和回应 `Connectivity(ConnectivityResponse)`
  （根签名连接配置的推送与同步、成员中继的探测准入、`TransitDial`、可达性通告、远端连通性诊断、
  经 LAN Gateway 入网的 `GatewayJoin`/`JoinPending`/`JoinForward`），以及本机控制通道的 `CtlRequest::Connectivity`。
  签名用新的用途标签 `nexus/v1/connectivity-config`、`transit-capability`、`reachability`。
  转接在 iroh 上是自定义传输（ALPN `nexus/transit/1`），A–C 之间仍是端到端的 QUIC 连接。
  R183 起（不改 `WIRE_MINOR`、不改 `nexus-wire`）：`nexus/transit/1` 的帧（2 字节长度 + 1 字节种类 + 32 字节对端 + 负载）加种类 3
  `UDP_OFFER`（转接节点 → 端点；负载 = 会话号 8 + 会话密钥 32 + 方向 1 + 地址个数 1 + 每个地址〔族 4/6、IP、端口 2〕），旧版本按未知种类忽略。
  端点随后经 UDP 与转接节点交换 `魔数 0xA7 | 种类(DATA 0/BIND 1/BIND_ACK 2) | 方向 | 会话号 8 | 校验 8 | 负载`，
  校验 = `BLAKE3-keyed(会话密钥, 魔数‖种类‖方向‖会话号‖负载)` 前 8 字节；UDP 转接路径是 iroh 自定义传输 `0x6e787475`。
  旧设备不认识这些请求，回应 `UnsupportedVersion`；连接配置推送失败的设备上线后会向管理设备补拉。
  19.12（R148）：加了节点自述的补充 `NodeProfile` 请求和回应（同机归属、运行时能力标签，授权同 `NodeInfo`），
  不进名册、不签名。`nexus ls` 在 `NodeInfo` 成功后再问它；旧设备回应 `UnsupportedVersion` 时同机与能力显示为未知。
  它和 `Connectivity` 一样 `#[cfg(not(target_arch = "wasm32"))]`：`Connectivity` 在网页节点上不存在，排在它后面的变体
  在网页节点上序号会少一。**之后在 `Request`/`Response` 末尾追加的变体都要同样 cfg 掉**（或给网页节点放占位变体）。
  19.13（R150）：联网策略 `PolicyConfig` 可以带应用 × 域名/地址段交叉规则 `app_domain_routes`，能力声明加了 `PolicyField::AppDomainRoutes`；
  没有加 `Request`/`Response` 变体。`PolicyConfig` 里 `app_routes` 的位置编码成三选一：0/1 与 `Option` 的 None/Some 逐字节相同，
  2 表示同时带交叉规则——没有交叉规则的配置与 19.12 编码相同，有交叉规则时旧设备解码失败、回应「版本较旧，请升级」。
  目标只对协议 ≥ 19.13 的管理节点声明 `AppDomainRoutes`（旧管理节点解不了这个变体）；管理节点预检带交叉规则的策略前先读能力，没有时说明升级哪台设备。
  19.14（R154）：远程管理只读状态 `ManagedRequest::GetState` 新增视图 `StateView::Runtime` 与回应 `ManagedState::Runtime`（常驻程序启动参数摘要、待重启标记，
  敏感值在目标上脱敏；授权 `read-diagnostics`），都追加在嵌套枚举末尾，网页节点同样编译。旧目标回应 `UnsupportedVersion`。
  19.18（R160、R161）：临时分享目标 `ShareTarget` 末尾追加 `Tcp { name, proto, view_only }`（非 HTTP 的 TCP 服务分享），
  访客仍用 `ShareServiceConnect { token }` 连接（不加 `Request` 变体，网页节点的序号不受影响）。19.17 及更早的访客/设备解不了
  这个变体：访客打开这类分享得到“对方版本较新，请升级本机”的说明。只读 VNC 分享由分享设备过滤访客的 RFB 输入，线上格式不变。
  19.19（R162）：恢复码门限分片。`Request` 末尾追加 `RecoveryShareStore`（管理设备把加密给接收设备的一片连同根签名清单交给持片设备）、
  `RecoveryShareDrop { set_id }`、`RecoveryShareRequest { request_id }`，`Response` 末尾追加 `RecoveryShare(RecoveryShareReply)`；
  都 `#[cfg(not(target_arch = "wasm32"))]`，网页节点不参与。只接受名册里的设备身份（agent、网页登录主体拒绝并记审计）。
  清单签名用新的用途标签 `nexus/v1/recovery-share-manifest`。旧设备回应 `UnsupportedVersion`：分发时报告需要升级，收集时当作没有分片。
  本机控制通道追加 `RecoverySharesCreate`/`Status`/`Requests`/`Decide`、`RecoverFromShares`，全部列入 agent 禁用清单。
  19.20（终端实例附着，#141）：`Request` 末尾追加 `SessionAttachVerified { name, create, size, expected }`，`Response` 末尾追加
  `SessionAttachedVerified(SessionIncarnation)`；仅原生端。原定 19.16，合并时顺延到 19.20，19.16 号空着不用。
  R164（临时分享 SSH 服务的浏览器内终端）**没有改线上格式**，不升版本：SSH 服务的分享仍是 19.18 的
  `ShareTarget::Tcp { proto: "ssh", view_only: false }`，访客经 `ShareServiceConnect { token }` 拿到的字节流里直接是 SSH 协议（SSH 客户端在浏览器里）。
  服务协议多了字符串值 `ssh`（`PublishedService.proto`，旧设备只当作不认识的协议名显示）。主机密钥指纹只在分享链接的片段里（`&hk=SHA256:…`），不上线。
  19.21（R139）：agent 的结构化询问。`Request` 末尾追加 `QuestionList`、`QuestionAnswer { id, reply }`，`Response` 末尾追加
  `Questions(Vec<QuestionInfo>)`、`QuestionAnswered { id, outcome }`（类型在 `nexus_core_proto::question`）。网页节点要用它们，
  所以**不** cfg 掉；为了让网页节点上的序号与常驻设备一致，在它们前面给 wasm32 放了占位变体（`Request::WasmPad0..10` 对应前面
  cfg 掉的 11 个变体，`Response::WasmPad0..6` 对应 7 个），占位变体从不发出。**之后再追加 cfg 掉的变体时，要在 wasm32 上补同样多的占位。**
  调用者资格与 `ApprovalList`/`ApprovalDecide` 相同（`approval.list`、`approval.answer`），agent 一律拒绝。旧设备回应 `UnsupportedVersion`，
  问遍时略过。本机控制通道追加 `AskHuman { spec, timeout_ms, to }`（只接受 agent 凭据，判定 `human.ask@<本机>`）、`QuestionList`、`QuestionAnswer`
  （后两者列入 agent 禁用），回应 `HumanAnswer`、`Questions`、`QuestionAnswered`。审计 `Outcome` 末尾追加 `Answered`。
  19.22（R140）：agent 收件箱。`Request` 末尾追加 `Inbox`，`Response` 末尾追加 `Inbox(InboxDigest)`（`InboxApproverView`、`InboxOutcome`、
  `AgentSessionInfo`）。追加在最后、不 cfg（后面没有别的变体，网页节点的序号不受影响，不需要占位；网页节点暂不发出）。
  待审批单、问题和最近结局只对这台设备的审批设备返回（不是时 `approver` 为 `None`），agent 建立的终端会话对名册内设备返回；
  agent 凭据拒绝并记审计，网页登录拒绝（19.26 起接受，见下文 19.26）。结局以字符串传（`approved_once`、`answered` 等），以后加结局旧界面照样能显示。
  19.21 及更早的设备回应 `UnsupportedVersion`，调用方退回到 `ApprovalList` + `QuestionList` 并把它列为“版本较旧”。
  本机控制通道追加 `CtlRequest::Inbox`（列入 agent 禁用）与 `CtlResponse::Inbox { devices, unreachable, outdated }`。
  19.23（R137、R138）：硬件签名审批与 Vault 签名释放。`Request` 末尾追加
  `ApprovalListV2`、`ApprovalDecideSigned { id, decision, signed_at, not_after, signature }`、`ApprovalSignerEnroll(SignerEnrollment)`、
  `ApprovalSignerRemove`、`VaultPushV2 { name, entry, policy }`、`VaultPullV2`，`Response` 末尾追加 `ApprovalsV2(Vec<ApprovalInfoV2>)`、
  `VaultEntriesV2(Vec<VaultCipherEntryV2>)`；全部 `#[cfg(not(target_arch = "wasm32"))]`（网页节点不参与签名审批），wasm32 上补了同样多的占位
  （`Request::WasmPad11..16`、`Response::WasmPad7..8`）。签名内容 `VerdictStatement`（审批单、目标设备、签名设备、agent、能力、资源、结局、
  签名时间、签名失效时间）用新的用途标签 `nexus/v1/signed-approval\0` 加规范编码，ECDSA P-256（SHA-256，DER 或 64 字节定长，高半区 s 规范化后验），
  签名最长有效 5 分钟、时钟允许差 2 分钟；目标设备按自己的审批单重建签名内容再验签，签名设备改不了其中任何一项。
  授权的能力前缀 `sign.`（如 `sign.term.exec@home`）**不改证书格式**：不认识它的旧版本把它当成名为 `sign.term.exec` 的能力，按不匹配拒绝。
  需签名的审批单只接受 `ApprovalDecideSigned`，旧的 `ApprovalDecide`（旧客户端、网页登录、命令行）一律拒绝（`Denied`）并记审计，单子保持等待。
  标了“需本人签名释放”的 Vault 条目只用 `VaultPushV2` 推送；旧设备回应 `UnsupportedVersion` 时**不退回** `VaultPush`，改推 `entry: None`
  擦除它手里的旧副本；旧的 `VaultPull` 回应不含这类条目。旧设备不认识 `ApprovalListV2` 时退回 `ApprovalList`（旧设备没有签名审批单）。
  审计 `DenyReason` 末尾追加 `SignatureRequired`、`SignerNotEnrolled`、`BadApprovalSignature`。本机控制通道追加 `ApprovalListV2`、
  `ApprovalDecideSigned`、`ApprovalSignPrepare`、`SignerEnroll`、`SignerUnenroll`、`SignerList`、`SignerRemove`、`SignerAllowSoftware`、
  `VaultPolicySet`、`VaultListV2`、`VaultPutV2`（除 `VaultListV2` 外列入 agent 禁用），回应 `ApprovalsV2`、`ApprovalSignPayload`、`SignerEnrolled`、
  `Signers`、`VaultListV2`。签名审批登记与 Vault 释放策略各自单独存放（`approval-signers-v1`、`vault-policy-v1`），旧的存储格式不变。
- 软件版本（`Cargo.toml` 的 `version`，`nexus --version`）和协议版本是两回事：
  不改协议的发布不动 `WIRE_MINOR`。

## 消息的形状

- 请求：`RequestHeader { version, minor, roster_version, principal, body }`，`body` 是单独编码的 `Request`。
  收到的一方先读请求头，再解请求体；解不出来（对方的请求比本机新）就回应 `ErrorCode::UnsupportedVersion`，
  说明里写着本机的名字、软件版本和双方的协议次版本，不断开。
- 回应：`ResponseEnvelope { minor, body }`，`body` 是单独编码的 `Response`。解不出来就当作
  「对方版本较新」的错误回应（`ResponseEnvelope::open`）。
- 错误码：`ErrorCode` 的最后一个是 `Unknown`（`#[serde(other)]`），不认识的错误码解成它；说明照常显示。
- 命令行把 `UnsupportedVersion` 映射为退出码 110。

## 可以做的（加次版本）

1. 在 `Request` 或 `Response` 的**末尾**加新的种类。
2. 在 `ErrorCode` 的 `Unknown` **之前**加新的错误码。
3. 要给已有的请求加字段：不要改它，加一个新的请求种类（例如 `ExecV2`），新版本对旧版本的设备仍发旧的。
4. 新的流帧（终端、exec、工作区推送这些请求之后在同一条流上来回的帧）：只有对方的次版本够新才发。
   服务端从请求头的 `minor` 知道对方的次版本，客户端从回应信封的 `minor` 知道。

然后：

- `WIRE_MINOR` 加一；
- 在 `crates/nexus-wire/tests/compat.rs` 的样例表里给新种类加样例（穷举匹配会提醒）；
- `NEXUS_BLESS=1 cargo test -p nexus-wire --test compat` 生成 `tests/fixtures/<主>.<次>.txt`，和代码一起提交；
- 新功能遇到旧版本的设备时，给用户的说明要写清楚哪台设备要升级。

## 不能做的（要升主版本）

- 改已有请求、回应、错误码的字段、顺序、类型或含义。
- 删掉已有的种类，或者在中间插入。
- 改请求头、回应信封、`Principal` 的结构。
- 改名册（`SignedRoster`）、agent 证书、网页会话的签名内容（签名内容变了，旧版本验证不过；
  名册加锚点时用的是「没有锚点时按旧格式签名」的办法，见 `roster.rs` 的 `signed_bytes`）。

`compat.rs` 会拦住前两类里的大部分：已有样例的编码和 fixtures 不一样就失败，这时不能 bless。
真要升主版本：`WIRE_VERSION` 加一、`WIRE_MINOR` 归零、改 ALPN、删掉 `tests/fixtures/` 里的旧文件再 bless，
发布说明里写明所有设备要一起升级。

## 检查

- `cargo test -p nexus-wire --test compat`：编码不变、不认识的消息不致命。
- `nexus-runtime` 的 `unknown_request_gets_a_version_answer`：常驻程序收到不认识的请求时回应版本错误。
- `tools/compat_check.py --old-bin <旧版本>`：真实的两个二进制混跑（组网、ls、status、exec、服务、工作区）。
  本地 CI 用同一个二进制自检脚本；GitHub 的 CI（`compat` 任务）找同一主版本里最新的发布标签，构建它来混跑。

## 常驻程序和终端持有进程之间（M7.2）

`crates/nexus-sys-real/src/holder.rs` 的 `Up`、`Down`：本机的套接字上，长度（4 字节）加 postcard。
升级后新的常驻程序接管旧的持有进程，规则和上面一样：只在末尾加新种类，已有的编码不变
（`crates/nexus-sys-real/tests/holder_compat.rs`）。连上时持有进程先发 `Hello { version }`；
`HOLDER_VERSION` 不同时常驻程序不接管这个会话（它照常运行，`session ls` 里看不到）。

### 19.15：普通入网审批员收件箱

原生端在请求/响应末尾追加 EnrollmentApproverInbox。签发方只允许当前名册中仍持有本机签发的有效设备授权的成员读取；不返回 SAS、邀请秘密、地址提示或完整历史。该请求没有批准或签发作用，旧端仍按原协议与不支持的请求处理。

### 19.24：手机传感器（R141）

请求末尾（`WasmPad16` 之后）追加 `SensorCapture { kind: HardwareKind, max_ms: u32 }`（`cfg(not(wasm32))`，网页节点多一个占位 `WasmPad17`），
回应复用 `Response::HardwareCapture`。只接受 agent 身份，签署的动作是 `sensor.<camera|microphone|location>@<手机>`；手机按证书授权判定后，
再看本地设置（该项打开且对这个 agent 开放）和采集方是否在线，任何一条不满足立即回 `Denied`/`InvalidState`，不排队；
满足时开一张只能本机单次放行的审批单（`ApprovalRequest::per_call`，内存里的结构，不上线），放行后由 App 采集，结果只回这一次。
`max_ms` 只对录音有意义（1–30 秒，0 为默认 10 秒）。旧设备回应 `UnsupportedVersion`：调用方说明“请升级手机”，不退回任何别的方式。
本机控制通道追加 `CtlRequest::SensorCapture`、`SensorStatus`、`SensorSet`、`SensorHostPoll`、`SensorHostFulfil` 与对应回应（后四个 agent 不能用）。

### 19.25：审批与询问的推送唤醒（R136）

请求末尾（`WasmPad17` 之后）追加 `PushWakeRegister { endpoint: String, handle: String }` 与 `PushWakeUnregister`
（都 `cfg(not(wasm32))`，网页节点多两个占位 `WasmPad18`、`WasmPad19`），回应 `Ok`。只接受设备身份，且发来的设备须是接收方的审批设备
（管理设备，或接收方 `set-approver` 打开的设备；判定与 `ApprovalList` 相同，被拒的登记记审计 `approval.push.register`）。
`endpoint` 是 UnifiedPush 推送地址：只接受 `https://`（明文 `http://` 只接受回环地址，且发送方只在测试开关 `NEXUS_PUSH_ALLOW_LOOPBACK_HTTP=1` 下真正发送），不带账号，最长 512 字符；
`handle` 是 32 字节随机数的十六进制（64 个小写字符）。同一设备再登记即替换；`PushWakeUnregister` 删除登记。
接收方之后有命中 `ask` 的审批单（按次审批单除外）或给本人的问题（`--to` 时只对那一台）时，向 `endpoint` POST `handle` 本身
（`Content-Type: application/octet-stream`、`TTL: 60`、`Urgency: high`，不带 User-Agent），不重试、不跟随重定向；
回应 404/410 时删除登记。发送前再核对审批资格，资格已撤销或设备不在名册里就删除登记。推送失败不影响审批单。
旧设备回应 `UnsupportedVersion`：手机一侧说明“版本较旧，不支持推送唤醒”，那台设备照常只在 App 运行时被轮询。
本机控制通道追加 `CtlRequest::PushStatus`、`PushSet { endpoint: Option<String> }`、`PushWake { message }` 与
`CtlResponse::PushStatus(PushStatus)`、`PushWoken { known, node }`（agent 都不能用）。

### 19.26：网页收件箱（R171）

不加新种类，只放宽一项已有请求的接受范围：`Request::Inbox` 起接受网页登录（`Principal::Web`）。19.25 及更早的设备对网页登录回应 `Denied`
（19.21 及更早不认识 `Inbox`，回应 `UnsupportedVersion`）；以前没有任何一方会以网页登录发出它，所以不改变已有调用方看到的结果，按次版本处理。
新设备对网页登录：有 `approval.list@<本机>` 授权（判定同 `ApprovalList`，轮询被拒不记审计）才带审批部分，其中**不含**按次审批单（R141）及其结局；
`term.session.list@<本机>` 判定为允许（与 `SessionList` 同一判定，不记审计）才带 agent 会话，并像 `SessionList` 一样按会话授权逐个过滤；
两样都没有时回应空的 `Inbox`。网页会话凭证本身无效（过期、撤销、签名不对）时回应 `Denied`。agent 凭据照旧拒绝并记审计。
网页节点据回应信封的次版本分辨：`Denied` 且对方次版本低于 26、或 `UnsupportedVersion`，就退回 `ApprovalList` + `QuestionList` 并标“版本较旧”；
次版本 ≥ 26 的 `Denied` 当作没有可看的内容。
另外 `Request::ApprovalListV2` 与 `Response::ApprovalsV2` 在 wasm32 上也编译（网页收件箱用它标出需本人签名的单子，只显示、不给放行按钮），
去掉原来在同一序号上的占位 `Request::WasmPad11`、`Response::WasmPad7`：网页节点上各变体的序号与编码不变，常驻设备一侧没有变化。
没有新的 fixtures（编码不变）。

### 19.27：网页通行密钥签名审批（R172）

请求末尾（`WasmPad19` 之后，网页节点也编译）追加 `WebSignerStatus`、`WebSignPrepare(WebSignPurpose)`、
`WebSignerEnroll { signed_at, not_after, assertion: WebAuthnAssertion }`、`WebSignerRemove` 与
`ApprovalDecideWebSigned { id, decision, signed_at, not_after, assertion }`；回应末尾（`WasmPad8` 之后）追加
`WebSigner { enrolled: bool }` 与 `WebSignChallenge { signed_at, not_after, challenge: Vec<u8> }`。`WebSignPurpose` 是 `Enroll` 或
`Verdict { id, decision }`。编码见 `crates/nexus-wire/tests/fixtures/19.27.txt`。
五个请求只接受网页登录（`Principal::Web`）；设备与 agent 凭据回应 `Denied`（agent 照旧记审计，CLI 退出码 105）。资格：`WebSignerStatus`、
`WebSignPrepare` 同 `ApprovalList`（`approval.list@<本机>`），其余同 `ApprovalDecide`（`approval.decide@<本机>`）。
签名器是这次登录的通行密钥（凭据编号），公钥与依赖方取自当前名册里管理设备签过名的登记（被撤销即失效，`approval signer ls` 也不再列出）。
目标设备按自己的时钟定 `signed_at`，有效期 2 分钟（`not_after`），时间窗规则与 R137 设备签名相同：
- 登记挑战 = SHA-256(`nexus/v1/web-signer-enroll\0` ‖ 规范编码 {目标设备, 浏览器临时身份, 凭据编号, signed_at, not_after})；
- 裁决挑战 = SHA-256(`VerdictStatement::message()`)，其中签名者是浏览器这次的临时身份，其余字段由目标设备按自己的待审批单重建。
浏览器对挑战做 `navigator.credentials.get`（只允许这次登录的凭据、`userVerification: "required"`），把断言原样交回。目标设备核对：
`clientDataJSON.type = webauthn.get`、挑战、站点与名册登记的依赖方一致、非跨站、UP 与 **UV** 标志、ES256 签名（authenticatorData ‖ SHA-256(clientDataJSON)），
以及签名计数严格大于上次接受的值（一直为 0 的认证器允许保持 0）。任何一项不过回应 `Denied`（原因写在说明里），审批单不变，记审计
（`approval.signer.enroll` 或 `approval.decide`，原因 `bad_approval_signature`；未登记的通行密钥为 `signer_not_enrolled`，取挑战时就拒绝）。
通过后签名裁决按 R137 的签名裁决执行（限时放行同样受上限约束），审计主体是这把通行密钥。只有生效的签名才推进计数。
登记存放在目标设备本机（`approval-web-signers-v1`），与设备签名审批的登记分开；`nexus approval signer ls` 列出时 `kind` 为 `passkey`，
`nexus approval signer rm <通行密钥名>` 可在本机移除。已登记的通行密钥用普通 `ApprovalDecide` 拒绝需签名的单子时不需签名（放行仍要）；
没登记的照旧回 `需要本人签名确认`。
旧设备（19.26 及更早）回应 `UnsupportedVersion`：网页说明“<设备> 的版本较旧，不支持网页签名审批：需升级该设备”，不退回任何不签名的放行方式。
网页节点只转发字节、不做密码学计算（WebAssembly 体积预算）。

### 19.28：网页推送通知（R173）

请求末尾（19.27 的 `ApprovalDecideWebSigned` 之后）追加 `WebPushRegister { endpoint, p256dh, auth, vapid_key, handle }` 与
`WebPushUnregister { endpoint }`，回应 `Ok`。两者在 wasm32 上也编译（网页节点是发出方），常驻设备与网页节点上序号相同。
（与 R172 并行开发时也申请了 19.27，合并时改为 19.28，排在 R172 的请求之后。）

- 只接受网页登录（`Principal::Web`）。`WebPushRegister` 要求这把通行密钥有接收方的审批授权（`approval.push.register@<本机>/approval`，
  `approval.*` 覆盖；判定同 `ApprovalList`，被拒记审计 `approval.push.register`）；`WebPushUnregister` 只要求网页会话本身有效
  （没有审批授权的会话也能关掉自己的推送）。设备身份回应 `Denied`（设备用 19.25 的推送唤醒），agent 凭据拒绝并记审计。
- 字段：`endpoint` 同 19.25 的规则（https，明文 http 只接受回环且发送方只在 `NEXUS_PUSH_ALLOW_LOOPBACK_HTTP=1` 下发送，≤512 字符）；
  `p256dh` 是订阅的 P-256 公钥（65 字节未压缩点）、`auth` 是 16 字节认证密钥、`vapid_key` 是 32 字节 P-256 私钥，三者都是 base64url；
  `handle` 同 19.25（64 个小写十六进制字符）。不合格回应 `InvalidInput`。
- 登记以（通行密钥凭据 ID，`endpoint`）为键，同键再登记即替换；一把通行密钥最多 8 个推送地址（超出替换最早的），本机最多 64 条。
- 之后有命中 `ask` 的审批单或给本人的问题（`--to` 某台设备的问题除外）时，接收方按 RFC 8291 用新的临时 P-256 密钥与 16 字节盐把 `handle`
  加密成一条 `aes128gcm` 记录（`rs` = 4096），按 RFC 8292 用 `vapid_key` 签一个 ES256 JWT（`aud` 为推送地址的源，`exp` 为 12 小时后，
  `sub` 固定为 `mailto:webpush@nexus.invalid`），POST 到 `endpoint`：`Content-Encoding: aes128gcm`、`Authorization: vapid t=<JWT>, k=<公钥>`、
  `TTL: 60`、`Urgency: high`，不带 User-Agent，不重试、不跟随重定向。
- 删除登记：`WebPushUnregister`；名册变化后与每次发送前核对，通行密钥被吊销、同名重新登记（凭据 ID 不同）或授权里不再有审批授权时删除；
  推送服务回应 404/410 时删除。推送失败只记下最近结果（`PushStatus.targets` 里设备名为 `web:<通行密钥>`，`nexus doctor` 的 `push:web:<通行密钥>`），
  不影响审批单本身。
- **VAPID 密钥放在哪里**：每个订阅一对，由浏览器（WebCrypto）在打开推送时生成；公钥作为订阅的 `applicationServerKey`，私钥只经 Nexus 端到端通道
  交给这把通行密钥有审批授权的设备，页面不保存。一个订阅只能绑定一个 `applicationServerKey` 而它要登记到多台设备，这样不需要网络级共享私钥，
  也不需要先向某台设备要公钥；拿到私钥的设备本来就能向这个订阅推送。推送服务只看到密文、这个订阅自己的 VAPID 公钥和推送地址的源。
- 旧设备回应 `UnsupportedVersion`：网页显示“版本较旧”。新增 fixtures `19.28.txt`。

### 19.29：订阅命中可观测性（R190）

`ManagedRequest` 末尾追加 `GetSubscriptionHits { limit }`，`ManagedResponse` 末尾追加
`SubscriptionHits(SubscriptionHits)`（聚合计数、规则/域名/策略组/节点 Top 与最近决策，
目标侧截断到帧上限内）。要求管理授权 `read-diagnostics`，无授权回应 `Denied`。
数据为目标本机代理引擎的采样记录，只含 host（域名/IP）、端口、规则归因与流量计数，
不含 URL、路径、源地址、订阅地址与控制器 secret。旧设备（19.28 及更早）解不出新请求，
回应 `UnsupportedVersion`（「版本较旧，请升级」），不误读。新增 fixtures `19.29.txt`。

### 19.30：设备间测速（R196）

请求末尾（19.28 的 `WebPushUnregister` 之后）追加 `SpeedTest { duration_ms: u32 }`，回应末尾（`WebSignChallenge` 之后）追加
`SpeedTestReceived { bytes: u64, elapsed_us: u64 }`；两者都 `#[cfg(not(target_arch = "wasm32"))]`（都是最后一个变体，网页节点不需要占位）。
授权与 `NodeInfo` 相同（`node.info@<对端>`）。对端把 `duration_ms` 限制在 1000–10000；同时只服务一次测速，正在测时回应
`InvalidState`（“<对端> 正在进行另一次测速，请稍后再试”）。否则回应 `Ok`，之后这条流：

1. 下载：对端连续发 `Vec<u8>` 帧（每帧 64 KiB 填充）满时长，再发一个空的 `Vec<u8>` 帧表示结束；
2. 上传：调用方同样发满时长，再发空帧；对端从收到第一帧起计时到空帧止，回应 `SpeedTestReceived`（字节数不含第一帧）。
   上传由接收方计时，发送方缓冲里的字节不会把速率算高；下载由调用方按同样方式计时。

任一方向超过时长加 15 秒没结束，对端放弃这次测速并释放占用。旧设备回应 `UnsupportedVersion`：调用方说明“对方版本太旧，不支持测速”。
本机控制通道追加 `CtlRequest::SpeedTest { device: Option<String>, seconds: u32 }` 与 `CtlResponse::SpeedTest(SpeedTestReport)`
（`device` 为空时选在线、往返最小的其他设备；`seconds` 为 0 时取 4）。新增 fixtures `19.30.txt`。

### 19.34：本机服务发布登记含目标主机（R300）

本机控制通道末尾追加 `CtlRequest::LocalServiceRegistrationsV2` 与 `CtlResponse::LocalServiceRegistrationsV2(Vec<LocalServiceRegistrationV2>)`（结构在 `LocalServiceRegistration` 之后，含 `name`、`protocol`、`host: core::net::IpAddr`、`port`、`revision`）。旧 `LocalServiceRegistrations` 变体序号/字段/语义不变（仍只列 `127.0.0.1` 的 http/tcp 服务），新旧列表共用 `local_service_revisions` 缓存，agent 凭据调用 V2 仍 `Denied`。`WIRE_MINOR` 33→34；未新增节点间 `Request`/`Response`，旧兼容 fixtures 不变。

### 19.17：多端口服务组（R159）

请求末尾追加 `SvcGroups`（授权同 `SvcList`，即 `node.info`；回应 `SvcGroups(Vec<ServiceGroupInfo>)`，只含调用者有 `svc.connect@<设备>/svc/<组>` 的组，不含发布方本机地址）、
`SvcGroupConnect { name, port }` 与 `SvcGroupDatagram { name, port }`（授权 `svc.connect@<设备>/svc/<组>`，与同名服务共用名字空间；端口或协议不在组里回 `NotFound`；
之后的流分别与 `SvcConnect`、`SvcDatagram` 相同）。三者与回应都 `#[cfg(not(target_arch = "wasm32"))]`。
旧设备回应 `UnsupportedVersion`：使用方说明“对方版本较旧，不支持多端口服务组，请升级对方”，不退回任何放行方式。
本机控制通道追加 `CtlRequest::PublishGroup`、`ServiceGroups`、`ConnectGroup`，`CtlResponse::ServiceGroups`，`RouteExplanation::Device`。
（19.16 未使用：原留给 #141，合并时改为 19.20。）



### 19.35：实验 Task Authority 所有者接口（R261）

Native-only `TaskAuthorityOwner` request/response and local control variants are appended; a 19.34 peer rejects the unknown request explicitly. Exact authority ID and target ID, Device identity only; no direct-job fallback. Owner receipt never includes a claim token. See `docs/design/task-authority-owner-daemon.md` for local opt-in and limits.

### 19.36: experimental Task Authority target RPC (R261)

Native target ClaimNext/Renew/Complete/Fail and local control append-only. Wire and control calls pin an exact enrolled root and authority ID before mutation and accept only native Device callers. Remote peer identity comes from authenticated transport, not request payload. No jobs-v1 fallback, shell command, or automatic worker. Claim tokens and result bytes are redacted from target Debug. An ambiguous claim/settlement response is not permission to execute or replay effects.

### 19.37: explicit root-pinned Task Authority Owner V2 (R261)

Append native-only Owner V2 request and response and local typed control variants; 19.35/19.36 variants and fixture bytes remain unchanged. Request and response carry exact root public key and authority device ID. The authority rejects pin mismatch or non-Device principal before admission, then uses the existing authenticated peer, signed roster, exact grant and same durable idempotency namespace. This initial V2 submit is echo-only. Native owner verifies current enrolled root and membership before the call and again after the response, rejects wrong reply identity or V1 response, and never falls back to V1/direct jobs. Existing transport may retry a replaced connection or stale roster using the exact same request/key; no new task or authority selection. Missing response is not an ACK and may represent uncertain admission. UI/worker/controller use of the private persist-before-send adapter is not wired here. The caller must retain the original profile activation generation and durable intent; root-only comparison cannot prove a same-root profile generation remained unchanged. No Agent/Web privilege change. No new claim or token surface.

Fixtures were constructed from prior 19.35/19.36 append-only indices and exact sample values; real Rust compatibility/runtime tests remain required before merge. See the isolated diagnostic workflow.
