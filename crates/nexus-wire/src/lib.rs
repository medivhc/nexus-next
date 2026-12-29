//! 纯逻辑层：线上消息与帧格式。
//!
//! 帧 = 4 字节小端长度 + postcard 编码的消息。本 crate 只做编解码，不做 IO。
#![forbid(unsafe_code)]

use nexus_core_proto::authz::{AuditEvent, Principal, SignedAgentCert};
use nexus_core_proto::roster::{DeviceRole, SignedRoster};
use nexus_core_proto::{NodeId, NodeInfo, PathKind, PublicKey, Timestamp};
pub use nexus_term_proto::{ClientMsg, Size};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub mod connectivity;
pub mod enrollment_diagnosis;
pub mod flow;
pub mod management;
pub mod recovery_shares;
mod service_health;
pub use service_health::{ServiceHealth, ServiceHealthCheck, ServiceHealthError, ServiceHealthEvent, ServiceHealthState, ServiceProbeType};

/// 节点间协议的主版本：变了才互不兼容（连接的协议名也跟着变，见 `nexus_fabric::Proto`）。
/// 规则见 docs/protocol.md。
pub const WIRE_VERSION: u16 = 19;
/// 次版本：同一主版本内只增加请求、回应和错误码，已有的编码不变（M7.1）。
/// 19.32（R273）：`StateView::Proxy` 与 `ManagedState::Proxy` 追加在末尾。
/// 19.33（R281）：本机控制新增缓存列表、后台列表、电源档位。
/// 19.34 (R261): append-only metadata task pagination.
/// 19.35: experimental Task Authority owner operations (native only).
/// 19.36: native typed Task Authority target operations.
/// 19.37: explicit root/authority-pinned native Task Authority owner V2.
pub const WIRE_MINOR: u16 = 37;
/// 单帧上限。超过即视为协议错误。
pub const MAX_FRAME: usize = 1 << 20;

/// 已知的节点地址提示：节点标识与传输层自己解释的一段文本。
pub type AddrHints = Vec<(NodeId, String)>;

/// 节点间请求。每条双向流承载一次调用。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestHeader {
    pub version: u16,
    /// 发送方的协议次版本（M7.1）。
    pub minor: u16,
    /// 发送方持有的名册版本，没有名册时为 0。双方据此发现谁的名册更旧。
    pub roster_version: u64,
    /// 以谁的身份请求：对端设备自己，或经由它的一个 agent。
    pub principal: Principal,
    /// 请求体单独编码：旧版本不认识新请求时仍能读出请求头，回应「版本较旧」而不是断开。
    body: Vec<u8>,
}

impl RequestHeader {
    pub fn new(roster_version: u64, principal: Principal, body: &Request) -> Self {
        Self {
            version: WIRE_VERSION,
            minor: WIRE_MINOR,
            roster_version,
            principal,
            body: postcard::to_allocvec(body).expect("内存中的值总能编码"),
        }
    }

    /// 解出请求体。本机不认识时返回说明版本的错误；`me` 是本机的名字和软件版本，写进说明里。
    pub fn request(&self, me: &str) -> Result<Request, WireError> {
        postcard::from_bytes(&self.body).map_err(|_| {
            WireError::new(
                ErrorCode::UnsupportedVersion,
                format!(
                    "{me} 的版本较旧（协议 {WIRE_VERSION}.{WIRE_MINOR}），不认识这个请求（请求方协议 {}.{}）：请升级 {me}",
                    self.version, self.minor
                ),
            )
        })
    }
}

/// 回应的信封（M7.1）：回应体单独编码，带回应方的次版本。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    pub minor: u16,
    body: Vec<u8>,
}

impl ResponseEnvelope {
    pub fn new(response: &Response) -> Self {
        Self { minor: WIRE_MINOR, body: postcard::to_allocvec(response).expect("内存中的值总能编码") }
    }

    /// 解出回应；本机不认识时是说明对方版本较新的错误。
    pub fn open(self) -> Response {
        postcard::from_bytes(&self.body).unwrap_or_else(|_| {
            Response::Error(WireError::new(
                ErrorCode::UnsupportedVersion,
                format!(
                    "对方的版本较新（协议 {WIRE_VERSION}.{}），本机（协议 {WIRE_VERSION}.{WIRE_MINOR}）不认识它的回应：请升级本机",
                    self.minor
                ),
            ))
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    NodeInfo,
    /// 请求对方在名册比我新时把名册发过来。
    RosterSync,
    /// 把一份名册推给对方。
    RosterPush { roster: SignedRoster, addrs: AddrHints },
    /// 管理设备向正在等待加入的设备发出的邀请（只在加入协议上使用）。
    JoinOffer { nonce: [u8; 16], roster: SignedRoster, addrs: AddrHints },
    /// 执行一条命令。对方先回 `Response::Ok` 或 `Response::Error`；之后调用方
    /// 发送 [`Input`]，对方发送 [`ExecEvent`]，直到 `ExecEvent::Exit`。
    Exec(ExecSpec),
    /// 网页节点（协议 nexus/web）：用一次性登记码登记一个新建的通行密钥。
    WebEnroll { token: [u8; 16], credential: NewCredential },
    /// 网页节点：用通行密钥登录。挑战是 `login_challenge(issued_at, 浏览器的临时节点标识)`。
    WebLogin { issued_at: Timestamp, assertion: nexus_core_proto::webauthn::WebAuthnAssertion },
    /// 连上一个终端会话，不存在且 `create` 时创建。对方先回 `Response::Ok` 或 `Response::Error`；
    /// 之后调用方发送 [`Input`]（`Stdin`、`Resize`、`Ack`、`Detach`），对方发送 [`ClientMsg`]。
    SessionAttach { name: String, create: bool, size: Size },
    /// 列出对方的终端会话。
    SessionList,
    /// 结束对方的一个终端会话。
    SessionKill { name: String },
    /// 连到对方发布的一个服务。对方先回 `Response::Ok` 或 `Response::Error`；
    /// 之后这条流就是到那个服务的字节流，任一方向结束发送即关闭那个方向。
    SvcConnect { name: String },
    /// 列出对方发布的、调用者能用的服务。
    SvcList,
    /// 经对方出去：对方连到 `target`（主机:端口），之后同 `SvcConnect`。对方要先开放出口。
    ExitConnect { target: String },
    /// Drive（M4.2）：对方是否是存储设备、它有哪些工作区和它们的头。
    DriveInfo,
    /// 请存储设备保存这个工作区。
    DriveRegister { ws: String },
    /// 对象：回应 `Ok`，然后按顺序每个哈希一帧 `Option<Vec<u8>>`（没有时为空）。
    DriveGet { ws: String, hashes: Vec<[u8; 32]> },
    /// 对方缺哪些对象：回应 `DriveMissing`。
    DriveHave { ws: String, hashes: Vec<[u8; 32]> },
    /// 推一个新头：回应 `Ok` 之后送 `count` 帧对象（`Vec<u8>`），最后对方回应 `DrivePushed`。
    DrivePush { ws: String, head: [u8; 32], count: u32 },
    /// 保存预读清单（同名替换）：回应 `Ok`。
    DriveProfilePut { ws: String, name: String, files: Vec<String> },
    /// 取预读清单：回应 `DriveProfile`。
    DriveProfileGet { ws: String, name: String },
    /// 网页节点硬件能力（M8.3）：列出浏览器当前已显式同意开放的硬件能力。
    HardwareList,
    /// 网页节点硬件能力（M8.3）：采集一项硬件能力（摄像头/麦克风/位置）。
    HardwareCapture { kind: HardwareKind },
    /// 临时分享（M9.1）：访客打开分享链接，校验令牌并扣减一次可用次数。
    ShareOpen { token: [u8; 16] },
    /// 临时分享（M9.1）：访客列出被分享目录下的相对子路径。
    ShareDriveList { token: [u8; 16], path: String },
    /// 临时分享（M9.1）：访客读取被分享文件（或被分享目录下的相对子路径）最多 `max` 字节。
    ShareDriveRead { token: [u8; 16], path: String, max: u64 },
    /// 临时分享（M9.1）：访客连接被分享的 HTTP 服务；19.18 起也连原始 TCP 服务（`ShareTarget::Tcp`，R160、R161）。
    ShareServiceConnect { token: [u8; 16] },
    /// 临时分享（M9.1）：访客只读观看被分享的终端会话。
    ShareSessionWatch { token: [u8; 16], size: Size },
    /// Vault（M9.2）：管理设备把一条加密后的秘密推送给被授权的设备（`entry: None` 表示擦除）。
    VaultPush { name: String, entry: Option<VaultCipherEntry> },
    /// Vault（M9.2）：成员设备向管理设备拉取自己被授权的所有密文条目。
    VaultPull,
    /// 根密钥轮换（M10.1）：带着旧根签署的轮换证书和新根签署的新名册推送给各设备。
    RootRotate {
        rotation: nexus_core_proto::roster::SignedRootRotation,
        roster: SignedRoster,
        addrs: AddrHints,
    },
    /// 连到对方发布的一个 UDP 服务（`--proto udp`，M11.5）。对方先回 `Response::Ok` 或 `Response::Error`；
    /// 之后两个方向都是一串数据报帧：2 字节大端长度 + 数据报。任一方向结束发送即结束这条转发。
    SvcDatagram { name: String },
    /// 经对方出口转发公网 UDP 数据报（N1）：对方先检验出口开放、授权与非本机地址，
    /// 回应 `Response::Ok` 后使用与 `SvcDatagram` 相同的 2 字节大端长度前缀数据报帧。
    ExitDatagram { target: String },
    /// 随需审批（M12.1，19.7）：列出这台设备上等待裁决的审批单。只有这台设备的审批设备能调用；
    /// agent 凭据一律拒绝（R99）。回应 `Approvals`。
    ApprovalList,
    /// 随需审批：裁决一张审批单。回应 `ApprovalDecided`；已有结局时为 `InvalidState`（R96）。
    ApprovalDecide { id: String, decision: nexus_core_proto::approval::Decision },
    /// 随需审批：清除这台设备内存里的限时放行，某个 agent 的或全部（R97）。回应 `ApprovalGrantsRevoked`。
    ApprovalRevokeGrants { agent: Option<nexus_core_proto::PublicKey> },
    /// 带理由的执行（R98）：与 `Exec` 相同，理由显示在审批单上。旧版本不认识时调用方退回 `Exec`。
    ExecWithReason { spec: ExecSpec, reason: String },
    /// 带理由的任意请求（M12.4，19.8，R116）：判定、审计和审批单的能力与资源都按 `body` 算，理由只显示在审批单上。
    /// `body` 不能再是 `WithReason`。旧版本不认识时调用方不带理由改发 `body`。
    WithReason { reason: String, body: Box<Request> },
    /// 随需审批（M12.4，R117）：列出这台设备内存里记住的裁决（限时放行和记住的拒绝）。回应 `ApprovalRules`。
    ApprovalRules,
    /// R119: query a publisher-local sample, or open an explicitly requested probe.
    SvcHealth { name: String, probe: bool },
    Managed(management::ManagedRequest),
    /// 连通性韧性（19.11，R126–R135）：连接配置、成员中继探测准入、转接、可达性、诊断和经网关入网。
    /// 网页节点（wasm32）不参与，也不编译它，省下页面体积（它是最后一个变体，编码不受影响）。
    #[cfg(not(target_arch = "wasm32"))]
    Connectivity(connectivity::ConnectivityRequest),
    /// 节点自述的补充（19.12，R148）：同机归属与运行时能力标签。授权与 `NodeInfo` 相同。回应 `NodeProfile`。
    /// 网页节点同样不编译：它前面的 `Connectivity` 在 wasm32 上不存在，放在后面的变体在网页节点上序号会少一，
    /// 所以之后追加的变体都要同样 cfg 掉（或给网页节点放占位变体）。
    #[cfg(not(target_arch = "wasm32"))]
    NodeProfile,
    /// Read only the ordinary-member enrollment inbox for the authenticated approver.
    #[cfg(not(target_arch = "wasm32"))]
    EnrollmentApproverInbox,
    #[cfg(not(target_arch = "wasm32"))]
    EnrollmentApproverDecide(Box<nexus_core_proto::enrollment_approver::SignedEnrollmentApproverVote>),
    /// 多端口服务组（19.17，R159）：列出对调用者开放的端口组（不含发布方本机地址）。授权与 `SvcList` 相同。回应 `SvcGroups`。
    #[cfg(not(target_arch = "wasm32"))]
    SvcGroups,
    /// 连到端口组 `name` 里的一个 TCP 端口。授权 `svc.connect@<设备>/svc/<组>`；端口不在组里时 `NotFound`。之后的流与 `SvcConnect` 相同。
    #[cfg(not(target_arch = "wasm32"))]
    SvcGroupConnect { name: String, port: u16 },
    /// 转发数据报到端口组 `name` 里的一个 UDP 端口。授权同上；之后的帧与 `SvcDatagram` 相同。
    #[cfg(not(target_arch = "wasm32"))]
    SvcGroupDatagram { name: String, port: u16 },
    /// 恢复码门限分片（19.19，R162）：管理设备把一片交给持片设备。只接受名册里的管理设备以设备身份发来。回应 `Ok`。
    #[cfg(not(target_arch = "wasm32"))]
    RecoveryShareStore(Box<recovery_shares::RecoveryShareParcel>),
    /// 管理设备请不再持片的设备删除旧集合 `set_id` 的分片（尽力而为）。回应 `Ok`。
    #[cfg(not(target_arch = "wasm32"))]
    RecoveryShareDrop { set_id: [u8; 16] },
    /// 请求设备向持片设备要片（等持片设备主人确认）。只接受名册里的设备身份。回应 `RecoveryShare`。
    #[cfg(not(target_arch = "wasm32"))]
    RecoveryShareRequest { request_id: [u8; 16] },
    /// 附着确切终端实例（19.20）。Explicit native peer attach; `expected` binds retries, not authorization.
    #[cfg(not(target_arch = "wasm32"))]
    SessionAttachVerified { name: String, create: bool, size: Size, expected: Option<SessionIncarnation> },

    // 网页节点的占位（19.21）：上面 cfg 掉的 11 个变体在 wasm32 上各占一个序号，让后面的变体在网页节点上
    // 与常驻设备编号一致。占位变体从不发出；之后再追加 cfg 掉的变体时这里也要补一个。
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad0,
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad1,
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad2,
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad3,
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad4,
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad5,
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad6,
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad7,
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad8,
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad9,
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad10,
    /// agent 的结构化询问（19.21，R139）：列出这台设备上等待本人回答的问题。调用者和 `ApprovalList` 一样
    /// 只能是这台设备的审批设备或有 `approval.*` 授权的网页登录；agent 凭据一律拒绝。回应 `Questions`。
    QuestionList,
    /// 回答或拒答这台设备上的一个问题。回应 `QuestionAnswered`；已有结局时为 `InvalidState`。
    QuestionAnswer { id: String, reply: nexus_core_proto::question::Reply },
    /// agent 收件箱（19.22，R140）：这台设备上调用者有权看到的 agent 待办与近况。agent 凭据一律拒绝；
    /// 待审批单、问题和最近结局只给这台设备的审批设备（资格同 `ApprovalList`），agent 建立的终端会话给名册内的设备。
    /// 回应 `Inbox`。追加在末尾、不 cfg。
    /// 19.26（R171）起也接受网页登录：有 `approval.list` 授权才带审批部分（不含按次审批单），能列出本机终端会话
    /// 才带 agent 会话（按授权逐个过滤）。19.22–19.25 的设备对网页登录回应 `Denied`，网页据回应的次版本退回
    /// `ApprovalList` + `QuestionList` 并标“版本较旧”。
    Inbox,
    /// 硬件签名审批（19.23，R137）：列出等待裁决的审批单，并标出哪些要本人签名确认。调用者资格同 `ApprovalList`。
    /// 回应 `ApprovalsV2`。旧设备回应 `UnsupportedVersion`，调用方退回 `ApprovalList`（旧设备没有签名审批单）。
    /// 网页节点不参与签名审批（下面几个不编译），但网页收件箱（R171）用它标出需签名的单子、不给放行按钮，
    /// 所以这一个在网页节点上也编译（占位 `WasmPad11` 原来就在这个序号上，编码不变）。
    ApprovalListV2,
    /// 用签名审批设备的硬件密钥签过名的裁决（R137）。目标设备按自己的审批单重建签名内容
    /// （[`nexus_core_proto::signed_approval::VerdictStatement`]）验签，通过才生效。只接受以设备身份发来、
    /// 登记为签名审批设备的审批设备。回应 `ApprovalDecided`。
    #[cfg(not(target_arch = "wasm32"))]
    ApprovalDecideSigned {
        id: String,
        decision: nexus_core_proto::approval::Decision,
        signed_at: Timestamp,
        not_after: Timestamp,
        /// DER 编码的 ECDSA P-256 签名。
        signature: Vec<u8>,
    },
    /// 把发来请求的设备登记为这台设备的签名审批设备（R137），已登记的换成新密钥。只接受以设备身份发来的审批设备。回应 `Ok`。
    #[cfg(not(target_arch = "wasm32"))]
    ApprovalSignerEnroll(nexus_core_proto::signed_approval::SignerEnrollment),
    /// 取消发来请求的设备在这台设备上的签名审批登记（R137）。回应 `Ok`。
    #[cfg(not(target_arch = "wasm32"))]
    ApprovalSignerRemove,
    /// 带释放策略的 Vault 推送（R138）：与 `VaultPush` 相同，另带“需本人签名释放”的策略。
    /// 标了签名释放的条目只用它推送；旧设备回应 `UnsupportedVersion` 时**不退回** `VaultPush`（旧设备不认识签名要求，
    /// 拿到秘密就会无签名释放），这台设备拿不到这条秘密。
    #[cfg(not(target_arch = "wasm32"))]
    VaultPushV2 { name: String, entry: Option<VaultCipherEntry>, policy: nexus_core_proto::vault::ReleasePolicy },
    /// 带释放策略的 Vault 同步（R138）。回应 `VaultEntriesV2`。旧的 `VaultPull` 的回应里不含标了签名释放的条目。
    #[cfg(not(target_arch = "wasm32"))]
    VaultPullV2,
    // 网页节点的占位（19.23）：上面 cfg 掉的 5 个变体，让之后追加的变体在网页节点上序号一致。
    // （原来的 `WasmPad11` 是 `ApprovalListV2` 的位置，R171 起它在网页节点上也编译。）
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad12,
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad13,
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad14,
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad15,
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad16,
    /// 手机传感器（19.24，R141）：以 agent 身份按次请这台手机拍一张照、录一段短音或定位一次。
    /// 只接受 agent；手机本地要对这个 agent 打开了这一项，每次都在手机上生成只能本机裁决、只能单次放行的审批单，
    /// 放行后由手机 App 采集，回应 `HardwareCapture`（只回传这一次，手机不留副本）。
    /// `max_ms` 只对录音有意义（上限见 `SENSOR_MAX_AUDIO_MS`）。能力关闭、agent 不在名单里或 App 不能采集时立即失败，不排队。
    /// 旧设备回应 `UnsupportedVersion`。网页节点不编译。
    #[cfg(not(target_arch = "wasm32"))]
    SensorCapture { kind: HardwareKind, max_ms: u32 },
    // 网页节点的占位（19.24）：上面 cfg 掉的 `SensorCapture`。
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad17,
    /// 推送唤醒（19.25，R136）：审批设备（只接受设备身份，且须是这台设备的审批设备）登记自己的推送地址
    /// （UnifiedPush 推送地址，https）和一个随机的不透明唤醒句柄。之后这台设备上有命中 `ask` 的审批单或给本人的问题时，
    /// 向推送地址 POST 这个句柄（不带任何业务内容）。同一设备再登记即替换。回应 `Ok`。旧设备回应 `UnsupportedVersion`。
    #[cfg(not(target_arch = "wasm32"))]
    PushWakeRegister { endpoint: String, handle: String },
    /// 推送唤醒（19.25，R136）：取消发来的设备在这台设备上的推送登记（没有登记也算成功）。回应 `Ok`。
    #[cfg(not(target_arch = "wasm32"))]
    PushWakeUnregister,
    // 网页节点的占位（19.25）：上面 cfg 掉的两个推送唤醒变体。
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad18,
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad19,
    /// 网页通行密钥签名审批（19.27，R172）：这把通行密钥是否已登记为这台设备的签名审批设备。只接受网页登录，
    /// 资格同 `ApprovalList`（`approval.list`，被拒不记审计）。回应 `WebSigner`。旧设备回应 `UnsupportedVersion`
    /// （网页说明“需升级该设备”）。网页节点也编译。
    WebSignerStatus,
    /// 取一个网页签名挑战（19.27，R172）：目标设备按自己的时钟定签名时间与有效期、按自己的审批单重建签名内容，
    /// 回应 `WebSignChallenge`（挑战交给 `navigator.credentials.get`）。只接受网页登录，资格同 `ApprovalList`。
    WebSignPrepare(WebSignPurpose),
    /// 把这次登录的通行密钥登记为这台设备的签名审批设备（19.27，R172），已登记的覆盖。`assertion` 是对
    /// `WebSignPrepare(Enroll)` 给出的挑战做的带用户验证（UV）的断言。只接受网页登录、资格同 `ApprovalDecide`。回应 `Ok`。
    WebSignerEnroll { signed_at: Timestamp, not_after: Timestamp, assertion: nexus_core_proto::webauthn::WebAuthnAssertion },
    /// 取消这次登录的通行密钥在这台设备上的签名审批登记（19.27，R172），没有登记也算成功。回应 `Ok`。
    WebSignerRemove,
    /// 用登记的通行密钥签名的裁决（19.27，R172）：`assertion` 的挑战是签名内容（`VerdictStatement`，签名者是浏览器这次的
    /// 临时身份）的 SHA-256。目标设备重建签名内容并验签（站点、UV、挑战、ES256、签名计数不回退）后才生效。回应 `ApprovalDecided`。
    ApprovalDecideWebSigned {
        id: String,
        decision: nexus_core_proto::approval::Decision,
        signed_at: Timestamp,
        not_after: Timestamp,
        assertion: nexus_core_proto::webauthn::WebAuthnAssertion,
    },
    /// 网页推送（19.28，R173）：有审批授权（`approval.push.register@<本机>`，`approval.*` 覆盖）的网页登录把浏览器的
    /// Web Push 订阅登记到这台设备，与这把通行密钥绑定。字段都是浏览器给出的 base64url（无填充）：`p256dh` 是订阅的
    /// P-256 公钥（65 字节），`auth` 是订阅的认证密钥（16 字节），`vapid_key` 是浏览器为这个订阅生成的 VAPID 私钥
    /// （32 字节，ES256；对应的公钥就是订阅时的 applicationServerKey），`handle` 是 64 个小写十六进制字符的随机句柄。
    /// 之后有命中 `ask` 的审批单或给本人的问题时，这台设备按 RFC 8291（aes128gcm）加密、RFC 8292（VAPID）签名，
    /// 向 `endpoint` 推送只含 `handle` 的内容。同一把通行密钥、同一个推送地址再登记即替换。回应 `Ok`。
    /// 只接受网页登录；旧设备回应 `UnsupportedVersion`（网页显示“版本较旧”）。网页节点也编译（它是发出方）。
    WebPushRegister { endpoint: String, p256dh: String, auth: String, vapid_key: String, handle: String },
    /// 网页推送（19.28，R173）：删除这把通行密钥在这台设备上、推送地址为 `endpoint` 的登记（没有也算成功）。回应 `Ok`。
    WebPushUnregister { endpoint: String },
    /// 设备间测速（19.30，R196）。授权与 `NodeInfo` 相同（`node.info`）。对端把时长限制在
    /// [`SPEED_TEST_MIN_MS`]–[`SPEED_TEST_MAX_MS`]，同时只服务一次（正在测时回应 `InvalidState`）。回应 `Ok` 之后：
    /// 对端连续发 `Vec<u8>` 帧（[`SPEED_TEST_CHUNK`] 字节）满时长，再发一个空帧（下载）；然后调用方同样发满时长再发空帧（上传），
    /// 对端按收到的第一帧到空帧计时，回应 `SpeedTestReceived`。旧设备回应 `UnsupportedVersion`。网页节点不编译。
    #[cfg(not(target_arch = "wasm32"))]
    SpeedTest { duration_ms: u32 },
    /// 统一异步任务（19.31，R261）：提交一个任务，立即返回 `Job`（202 语义，`status` 为 `queued`）。
    /// 权限复用 `svc.connect@<设备>/svc/<能力名>`；同一调用方、能力与幂等键重复提交返回原任务。网页节点不编译。
    #[cfg(not(target_arch = "wasm32"))]
    JobSubmit { capability: String, input: Vec<u8>, idempotency_key: Option<String>, ttl_ms: u64 },
    /// 查询任务状态（R261）。只有任务所有者能查；回应 `Job`。
    #[cfg(not(target_arch = "wasm32"))]
    JobStatus { job_id: String },
    /// 取任务结果（R261）。只有任务所有者能取；回应 `JobResult`（未完成时 `result` 为空）。
    #[cfg(not(target_arch = "wasm32"))]
    JobResult { job_id: String },
    /// 取消任务（R261）。只有任务所有者能取消；回应 `Job`。
    #[cfg(not(target_arch = "wasm32"))]
    JobCancel { job_id: String },
    /// 列出调用方自己的任务（R261），可按能力过滤；回应 `Jobs`。
    #[cfg(not(target_arch = "wasm32"))]
    JobList { capability: Option<String> },
    /// Metadata-only, bounded page; no payloads or idempotency key.
    #[cfg(not(target_arch = "wasm32"))]
    JobListPage { capability: Option<String>, limit: u16, cursor: Option<String> },
    #[cfg(not(target_arch = "wasm32"))]
    TaskAuthorityOwner(nexus_core_proto::task_authority::OwnerRequest),
    #[cfg(not(target_arch = "wasm32"))]
    TaskAuthorityTarget { root: PublicKey, authority: NodeId, request: nexus_core_proto::task_authority::TargetRequest },
    #[cfg(not(target_arch = "wasm32"))]
    TaskAuthorityOwnerV2 { root: PublicKey, authority: NodeId, request: nexus_core_proto::task_authority::OwnerRequest },
}

/// 测速（R196）：对端接受的时长范围（毫秒）。
pub const SPEED_TEST_MIN_MS: u32 = 1_000;
pub const SPEED_TEST_MAX_MS: u32 = 10_000;
/// 测速默认每个方向的秒数（省流量）。
pub const SPEED_TEST_DEFAULT_SECS: u32 = 4;
/// 测速每帧填充的字节数。
pub const SPEED_TEST_CHUNK: usize = 64 * 1024;

/// 推送唤醒（R136）：唤醒句柄是 32 字节随机数的十六进制（64 个字符）。
pub const PUSH_HANDLE_LEN: usize = 64;
/// 推送地址的长度上限。
pub const PUSH_MAX_ENDPOINT: usize = 512;

/// 推送唤醒（R136）：最近一次向某台审批设备发推送的结果。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushDelivery {
    pub at: Timestamp,
    pub ok: bool,
    /// 给人看的说明（HTTP 状态或连接错误），不含推送地址的路径。
    pub detail: String,
}

/// 推送唤醒（R136）：本机上一台审批设备的推送登记（目标设备一侧）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushTargetInfo {
    pub device: String,
    /// 推送地址的主机名（不显示路径：UnifiedPush 地址的路径本身就是投递凭据）。
    pub endpoint_host: String,
    pub registered_at: Timestamp,
    pub last: Option<PushDelivery>,
}

/// 推送唤醒（R136）：本机（手机）在一台设备上的登记结果。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushNodeState {
    pub node: String,
    pub registered: bool,
    /// 没登记上的原因（不是它的审批设备、连不上、版本较旧……）。
    pub error: Option<String>,
}

/// 推送唤醒（R136）的状态：本机作为手机的登记，以及本机作为目标设备收到的登记。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushStatus {
    /// 本机是否打开了推送唤醒（登记了推送地址）。
    pub enabled: bool,
    pub endpoint_host: Option<String>,
    /// 本机在各设备上的登记结果（只在内存里，常驻程序重启后重新登记）。
    pub nodes: Vec<PushNodeState>,
    /// 本机最近一次收到并认出的唤醒。
    pub last_wake: Option<Timestamp>,
    /// 在本机登记了推送的审批设备。
    pub targets: Vec<PushTargetInfo>,
    /// 在本机打开了审批资格（`set-approver`，不含管理设备）却没有登记推送的设备（它们只在 App 运行时收到审批单）。
    pub approvers_without_push: Vec<String>,
    /// 官方推送中继是否已部署：未部署，线上默认不可用。
    pub official_relay_deployed: bool,
}

/// 手机传感器（R141）：短录音的上限与默认时长。
pub const SENSOR_MAX_AUDIO_MS: u32 = 30_000;
pub const SENSOR_DEFAULT_AUDIO_MS: u32 = 10_000;
/// 一次采集结果的数据上限（照片、录音），留出帧头余量。
pub const SENSOR_MAX_DATA: usize = 900 * 1024;

/// 手机传感器的一项（R141）在手机上的设置与可采集状态。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorKindStatus {
    pub kind: HardwareKind,
    pub enabled: bool,
    /// 对哪些 agent 开放（agent 名）。
    pub agents: Vec<String>,
    /// 手机 App 最近报告这一项能采集（有硬件、App 在运行）。
    pub available: bool,
}

/// 手机传感器设置（R141）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorStatus {
    pub kinds: Vec<SensorKindStatus>,
    /// 手机 App（采集方）最近是否在线。
    pub host_online: bool,
    /// 正在等待采集或采集中的一次调用。
    pub active: Option<SensorJob>,
}

/// 一次放行后的采集任务（R141），交给手机 App 执行。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensorJob {
    pub id: String,
    pub kind: HardwareKind,
    pub max_ms: u32,
    pub agent_label: String,
    /// agent 所在的设备。
    pub via: String,
    /// 采集方已经取走（正在采集）。
    pub taken: bool,
}

/// 收件箱里一台设备的内容（19.22，R140）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxDigest {
    /// 调用者是这台设备的审批设备时才有；不是时为 `None`（界面据此说明为什么看不到）。
    pub approver: Option<InboxApproverView>,
    /// agent 建立、仍在运行的终端会话。
    pub sessions: Vec<AgentSessionInfo>,
}

/// 审批设备能看到的部分：待审批单、待回答的问题、最近的结局（新的在前）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxApproverView {
    pub approvals: Vec<ApprovalInfo>,
    pub questions: Vec<QuestionInfo>,
    pub recent: Vec<InboxOutcome>,
}

/// 一条最近的结局：审批单或问题。不含回答内容与拒绝说明（审计也不记）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxOutcome {
    /// `approval` 或 `question`。
    pub kind: String,
    pub id: String,
    pub node: String,
    pub agent_label: String,
    pub agent_id: nexus_core_proto::PublicKey,
    /// 审批单：能力与具体操作；问题：题目。
    pub summary: String,
    /// 审批单：`approved_once`、`approved_ttl`、`denied_by_user`、`approval_timeout`、`cancelled`；
    /// 问题：`answered`、`declined`、`timeout`、`cancelled`。以字符串传，以后加了新结局旧界面照样能显示。
    pub outcome: String,
    pub at: Timestamp,
}

/// agent 建立、仍在运行的一个终端会话（R140）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentSessionInfo {
    pub node: String,
    pub name: String,
    pub agent_label: String,
    pub agent_id: nexus_core_proto::PublicKey,
    pub clients: u32,
    pub created_at: Timestamp,
    pub size: Size,
}

/// 一张审批单和它是否要本人签名确认（19.23，R137）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalInfoV2 {
    pub info: ApprovalInfo,
    /// 有值时只接受登记的签名审批设备的签名裁决；`max_ttl_ms` 是限时放行的上限（0 为只能单次放行）。
    pub signature: Option<nexus_core_proto::approval::SignRequirement>,
}

/// 一条带释放策略的 Vault 密文条目（19.23，R138）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultCipherEntryV2 {
    pub entry: VaultCipherEntry,
    pub policy: nexus_core_proto::vault::ReleasePolicy,
}

/// 一个等待本人回答的问题，给审批设备看（R139）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuestionInfo {
    pub id: String,
    /// 问题所在的设备（提问的 agent 经由的设备）。
    pub node: String,
    pub agent_label: String,
    pub agent_id: nexus_core_proto::PublicKey,
    pub spec: nexus_core_proto::question::QuestionSpec,
    pub reason: Option<String>,
    pub created_at: Timestamp,
    pub deadline: Timestamp,
}

/// Server-selected terminal registration identity. Stable only in the same daemon lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionIncarnation {
    pub boot: [u8; 16],
    pub generation: u64,
}

/// 一个端口组，给使用方看的部分（R159）：不含发布方的本机地址。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceGroupInfo {
    pub name: String,
    pub ports: Vec<nexus_net_core::port_group::PortRange>,
}

/// 节点自述的补充（R148）：节点对自己的说法，不签名、不进名册。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeProfile {
    pub node_id: NodeId,
    /// 同机归属：手工标签、machine-id 的加盐摘要，或未知及原因。
    pub host: nexus_core_proto::host::HostAffinity,
    /// 按本机实际开启的功能推导的能力标签（`anchor`、`relay`、`gateway`、`storage`、`exit`）。
    pub capabilities: Vec<String>,
    /// 生成这份说法时节点自己的时钟。
    pub observed_at: Timestamp,
}

/// 常驻程序实际监听的一个入口（R149）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerInfo {
    /// `control`、`agent`、`unified_entry`、`member_relay`、`anchor`。
    pub kind: String,
    /// 地址或套接字路径。
    pub addr: String,
    /// 这个入口说的协议，例如 `socks5`、`http`。
    pub protocols: Vec<String>,
}

/// 本机网段与监听端口自检（R149）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalNetworkReport {
    /// 完整节点的虚拟网卡；没有启用时为 `None`。
    pub tun: Option<TunReport>,
    pub listeners: Vec<ListenerInfo>,
    pub notes: Vec<String>,
    /// 与 Nexus 网段（启用时是本机网段，未启用时是默认 198.18.0.0/16）重叠的其他接口地址或路由。
    pub conflicts: Vec<NetConflict>,
}

/// 与 Nexus 网段重叠的一个接口地址或路由（R149）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetConflict {
    /// `interface` 或 `route`。
    pub source: String,
    pub iface: String,
    /// 地址或网段。
    pub net: String,
}

/// 一条记住的裁决（M12.4，R117）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRuleInfo {
    /// `true` 为放行（限时放行），`false` 为记住的拒绝。
    pub allow: bool,
    pub agent_label: String,
    pub agent_id: nexus_core_proto::PublicKey,
    pub capability: String,
    pub resource: String,
    /// 记住的拒绝的说明；放行时为空。
    pub note: String,
    /// 失效时间（不含）。
    pub until: Timestamp,
}

/// 一张审批单，给审批设备看（M12.1）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalInfo {
    pub id: String,
    /// 审批单所在的目标设备。
    pub node: String,
    pub agent_label: String,
    pub agent_id: nexus_core_proto::PublicKey,
    /// 承载请求的设备（agent 所在的设备）的名字。
    pub via: String,
    pub capability: String,
    pub resource: String,
    /// 具体操作：命令行、会话名、工作区等。
    pub detail: String,
    pub reason: Option<String>,
    pub created_at: Timestamp,
    pub deadline: Timestamp,
}

/// 临时分享的目标（M9.1）：文件、网页服务、终端都是只读访问。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShareTarget {
    Drive { ws: String, path: String },
    Service { name: String },
    Terminal { session: String },
    /// 19.18（R160、R161）：原始 TCP 服务（`vnc`、`ssh`、`rdp`、`tcp` 等，`--proto http` 仍是 `Service`）。
    /// `proto` 是创建分享时服务说明里的协议，访客据此选择浏览器直连或桌面/手机引导；
    /// `view_only` 只对 `vnc` 有意义：分享设备在转发时拦下键盘、鼠标和剪贴板消息（R160）。
    /// 追加在末尾；19.17 及更早的设备解不了这个变体，访客会得到“请升级”的说明。
    Tcp { name: String, proto: String, view_only: bool },
}

impl ShareTarget {
    pub fn kind_str(&self) -> &'static str {
        match self {
            ShareTarget::Drive { .. } => "drive",
            ShareTarget::Service { .. } => "service",
            ShareTarget::Terminal { .. } => "terminal",
            ShareTarget::Tcp { .. } => "tcp",
        }
    }

    pub fn describe(&self, device: &str) -> String {
        match self {
            ShareTarget::Drive { ws, path } => format!("{device}/drive/{ws}:{path}"),
            ShareTarget::Service { name } => format!("{device}/svc/{name}"),
            ShareTarget::Terminal { session } => format!("{device}/session/{session}"),
            ShareTarget::Tcp { name, .. } => format!("{device}/svc/{name}"),
        }
    }
}

/// 网页节点可发布的硬件能力类别（M8.3）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum HardwareKind {
    Camera,
    Microphone,
    Location,
}

impl HardwareKind {
    pub fn as_str(self) -> &'static str {
        match self {
            HardwareKind::Camera => "camera",
            HardwareKind::Microphone => "microphone",
            HardwareKind::Location => "location",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "camera" => Some(HardwareKind::Camera),
            "microphone" => Some(HardwareKind::Microphone),
            "location" => Some(HardwareKind::Location),
            _ => None,
        }
    }
}

/// 访客打开临时分享后看到的元信息（M9.1）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareInfo {
    pub id: String,
    pub device: String,
    pub target: ShareTarget,
    pub expires_at: Timestamp,
    pub remaining_uses: Option<u32>,
}

/// 临时分享目录里的一项（M9.1）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareDriveEntry {
    pub name: String,
    pub kind: String,
    pub size: u64,
    pub target: Option<String>,
}

/// 本机创建的一条临时分享记录（M9.1）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareRecord {
    pub id: String,
    pub target: ShareTarget,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub max_uses: Option<u32>,
    pub uses: u32,
    pub revoked: bool,
}

/// 一条临时分享在指定时刻的状态（R93）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareStatus {
    Active,
    Expired,
    Exhausted,
    Revoked,
}

impl ShareStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ShareStatus::Active => "active",
            ShareStatus::Expired => "expired",
            ShareStatus::Exhausted => "exhausted",
            ShareStatus::Revoked => "revoked",
        }
    }
}

impl ShareRecord {
    pub fn is_expired(&self, now: Timestamp) -> bool {
        now >= self.expires_at
    }

    pub fn status_at(&self, now: Timestamp) -> ShareStatus {
        if self.revoked {
            ShareStatus::Revoked
        } else if self.is_expired(now) {
            ShareStatus::Expired
        } else if self.max_uses.is_some_and(|max| self.uses >= max) {
            ShareStatus::Exhausted
        } else {
            ShareStatus::Active
        }
    }
}

/// 创建临时分享的结果（M9.1）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareCreatedReport {
    pub id: String,
    pub url: String,
    pub target: ShareTarget,
    pub expires_at: Timestamp,
    pub max_uses: Option<u32>,
}

/// 网页节点返回的一次硬件采集结果（M8.3）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HardwareCapture {
    Camera { mime: String, data: Vec<u8> },
    Microphone { mime: String, duration_ms: u32, data: Vec<u8> },
    /// 经纬度采用 1e-7 度整数（精度约 1.1 cm），精度采用厘米整数，保持确定性与 Eq。
    Location { lat_e7: i64, lon_e7: i64, accuracy_cm: u32, timestamp_ms: u64 },
}


/// Vault 密文条目（M9.2）：落盘与跨网传输均只含认证密文 `sealed`。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultCipherEntry {
    pub name: String,
    pub version: u64,
    pub updated_at: Timestamp,
    pub devices: Vec<String>,
    pub sealed: Vec<u8>,
}

/// Vault 条目的摘要信息（M9.2，不含秘密明文与密文）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultEntryInfo {
    pub name: String,
    pub version: u64,
    pub updated_at: Timestamp,
    pub devices: Vec<String>,
}

/// 吊销设备后需要轮换的 Vault 条目清单项（M9.2）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRotateItem {
    pub revoked_device: String,
    pub entries: Vec<String>,
}

/// 根密钥轮换完成后的报告（M10.1）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootRotateReport {
    pub old_root: nexus_core_proto::PublicKey,
    pub new_root: nexus_core_proto::PublicKey,
    pub recovery_code: String,
    pub roster_version: u64,
    pub pushed: u32,
    pub unreachable: Vec<String>,
}

/// 恢复码的抄写校验状态（R144、R145）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryCheck {
    /// 没有与当前网络根对应的记录（例如旧版本建的网络）。
    Unknown,
    /// 生成后还没有确认也没有显式跳过。
    Unconfirmed,
    /// 生成时显式跳过了校验（`--skip-recovery-check`）。
    Skipped,
    /// 用户回填的恢复码与网络根一致。
    Confirmed,
}

impl RecoveryCheck {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Unconfirmed => "unconfirmed",
            Self::Skipped => "skipped",
            Self::Confirmed => "confirmed",
        }
    }
}

/// 管理设备的恢复就绪（R145）：只有状态和时间，从不包含恢复码。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryReadiness {
    pub state: RecoveryCheck,
    /// 本机最近一次生成恢复码（init、rotate-root）的时间；经 recover 成为管理设备时未知。
    pub generated_at: Option<Timestamp>,
    /// 确认或跳过校验的时间。
    pub checked_at: Option<Timestamp>,
}

/// 一条流承载的流量的类别。发送时交互优先：同一条连接上，批量流再满，终端和控制也先走。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TrafficClass {
    /// 终端、控制、查询。
    Interactive,
    /// UDP 数据报（出口转发、服务数据报、端口组数据报）：多是实时流量（DNS、语音、QUIC），
    /// 调度上紧随交互，但不进交互冗余——冗余会把每段流数据再多发一份副本（原发+1 副本，
    /// 共 2 份；vendor/noq-proto `nexus_write_dups` 每段只再发一次），对自带重传/FEC 的
    /// QUIC/WebRTC 是无谓的链路层多路放大。接收端按 offset 去重、出口本就只交付一遍；
    /// 真机出口重复的来源未明、仍 open，本类只消除链路层多发的这一份，不宣称出口不再重复。
    Datagram,
    /// 远端命令：输出可能很大，但通常短。
    Normal,
    /// 服务和出口的连接。
    Bulk,
}

impl TrafficClass {
    /// 发送优先级，越大越先发。
    /// 交互冗余的阈值是 8（常量 `NEXUS_REDUNDANT_PRIORITY`，在
    /// vendor/noq-proto/src/connection/streams/state.rs）：优先级达到 8 的流数据每段会再
    /// 多发一份副本。数据报类取 7，保留实时调度、不触发多发。改这里的数值或 vendor 阈值
    /// 时，须与 crates/nexus-wire/tests/class.rs 的阈值断言一起核对。
    pub fn priority(self) -> i32 {
        match self {
            TrafficClass::Interactive => 8,
            TrafficClass::Datagram => 7,
            TrafficClass::Normal => 0,
            TrafficClass::Bulk => -8,
        }
    }
}

impl Request {
    pub fn class(&self) -> TrafficClass {
        match self {
            Request::Exec(_) => TrafficClass::Normal,
            Request::SvcConnect { .. }
            | Request::ExitConnect { .. }
            | Request::DriveGet { .. }
            | Request::DrivePush { .. }
            | Request::ShareServiceConnect { .. } => {
                TrafficClass::Bulk
            }
            Request::DriveInfo
            | Request::DriveRegister { .. }
            | Request::DriveHave { .. }
            | Request::DriveProfilePut { .. }
            | Request::DriveProfileGet { .. }
            | Request::HardwareList
            | Request::HardwareCapture { .. }
            | Request::ShareOpen { .. }
            | Request::ShareDriveList { .. }
            | Request::ShareDriveRead { .. }
            | Request::ShareSessionWatch { .. }
            | Request::VaultPush { .. }
            | Request::VaultPull
            | Request::RootRotate { .. } => TrafficClass::Interactive,
            | Request::SvcDatagram { .. } | Request::ExitDatagram { .. } => TrafficClass::Datagram,
            #[cfg(not(target_arch = "wasm32"))]
            Request::SvcGroupDatagram { .. } => TrafficClass::Datagram,
            Request::NodeInfo
            | Request::RosterSync
            | Request::RosterPush { .. }
            | Request::JoinOffer { .. }
            | Request::WebEnroll { .. }
            | Request::WebLogin { .. }
            | Request::SessionAttach { .. }
            | Request::SessionList
            | Request::SessionKill { .. }
            | Request::SvcList
            | Request::ApprovalList
            | Request::ApprovalDecide { .. }
            | Request::ApprovalRevokeGrants { .. } => TrafficClass::Interactive,
            Request::ExecWithReason { .. } => TrafficClass::Normal,
            Request::WithReason { body, .. } => body.class(),
            Request::ApprovalRules | Request::SvcHealth { .. } | Request::Managed(_) => TrafficClass::Interactive,
            #[cfg(not(target_arch = "wasm32"))]
            Request::Connectivity(_) | Request::NodeProfile | Request::EnrollmentApproverInbox
            | Request::EnrollmentApproverDecide(_) | Request::SvcGroups
            | Request::SvcGroupConnect { .. }
            | Request::SessionAttachVerified { .. } => TrafficClass::Interactive,
            #[cfg(not(target_arch = "wasm32"))]
            Request::RecoveryShareStore(_) | Request::RecoveryShareDrop { .. } | Request::RecoveryShareRequest { .. } => {
                TrafficClass::Interactive
            }
            Request::QuestionList | Request::QuestionAnswer { .. } | Request::Inbox => TrafficClass::Interactive,
            #[cfg(not(target_arch = "wasm32"))]
            Request::ApprovalListV2
            | Request::ApprovalDecideSigned { .. }
            | Request::ApprovalSignerEnroll(_)
            | Request::ApprovalSignerRemove
            | Request::VaultPushV2 { .. }
            | Request::VaultPullV2 => TrafficClass::Interactive,
            #[cfg(not(target_arch = "wasm32"))]
            Request::SensorCapture { .. } => TrafficClass::Interactive,
            #[cfg(not(target_arch = "wasm32"))]
            Request::PushWakeRegister { .. } | Request::PushWakeUnregister => TrafficClass::Interactive,
            #[cfg(not(target_arch = "wasm32"))]
            Request::WebSignerStatus
            | Request::WebSignPrepare(_)
            | Request::WebSignerEnroll { .. }
            | Request::WebSignerRemove
            | Request::ApprovalDecideWebSigned { .. } => TrafficClass::Interactive,
            Request::WebPushRegister { .. } | Request::WebPushUnregister { .. } => TrafficClass::Interactive,
            #[cfg(not(target_arch = "wasm32"))]
            Request::SpeedTest { .. } => TrafficClass::Bulk,
            #[cfg(not(target_arch = "wasm32"))]
            Request::JobSubmit { .. }
            | Request::JobStatus { .. }
            | Request::JobCancel { .. }
            | Request::JobList { .. } | Request::JobListPage { .. } | Request::TaskAuthorityOwner(_) | Request::TaskAuthorityTarget { .. } | Request::TaskAuthorityOwnerV2 { .. } => TrafficClass::Interactive,
            #[cfg(not(target_arch = "wasm32"))]
            Request::JobResult { .. } => TrafficClass::Normal,
            #[cfg(target_arch = "wasm32")]
            _ => TrafficClass::Interactive,
        }
    }
}

/// Drive 的本机控制请求。路径写作 `<工作区>:/<路径>`；提交号是十六进制，可以是前缀。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DriveRequest {
    /// `replicas` 为空时用网络里开了 serve 的设备。
    Create { ws: String, replicas: Vec<String> },
    /// 本机是否作为存储设备；`on` 为空时只查询。
    Serve { on: Option<bool> },
    /// 和存储设备同步：取头和目录结构，快进、推送或报告分叉。
    Sync { ws: String },
    /// 把存储设备上的头合并进来（分叉时）。
    Merge { ws: String },
    /// 数据在哪里。
    Where { path: String },
    /// 本机知道的工作区。
    List,
    /// 列目录（对文件列出它自己）；`at` 为空时看工作树。
    Ls { path: String, at: Option<String> },
    /// 读文件：回应 `Ok`，然后 `PipeData`，最后 `PipeEnd`。
    Cat { path: String, at: Option<String>, offset: u64, length: Option<u64> },
    /// 写文件：内容随后以 `Input::Stdin` 送来，`Input::CloseStdin` 结束。
    Put { path: String, exec: bool },
    Symlink { path: String, target: String },
    /// 新建空目录。
    Mkdir { path: String },
    /// 改名或移动（同一个工作区里），目标是文件时被替换。
    Rename { from: String, to: String },
    /// 设或清文件的可执行位。
    Chmod { path: String, exec: bool },
    /// 工作树的根（变了说明内容变了）。挂载用它发现同步进来的修改。
    Stamp { ws: String },
    /// 开始（`name` 有值）或结束（`None`）记录读了哪些文件。结束时得到预读清单并交给存储设备。
    Record { ws: String, name: Option<String> },
    /// 按预读清单（`all` 时整个工作区）把文件内容提前取到本机。
    Prefetch { ws: String, profile: Option<String>, all: bool },
    Rm { path: String, recursive: bool },
    /// 未提交的改动。
    Status { ws: String },
    Commit { ws: String, message: String },
    Log { ws: String },
    /// 删掉本机的工作区登记。在存储设备上删掉后，网络里就查不到这个工作区了；内容对象不回收。
    Delete { ws: String, force: bool },
    /// 复制文件或目录（同一个工作区里），目标是已存在的文件时被替换，已存在的非空目录拒绝。
    Copy { from: String, to: String },
    /// 本机所有者主动查询其他存储设备；只复用已有的节点间 DriveInfo。
    Discover,
    /// 工作区的副本和它们的状态（R230）。
    Replicas { ws: String },
    /// 加一个保存完整副本的设备：在它上面登记，把完整的内容交给它（R230）。
    ReplicaAdd { ws: String, device: String },
    /// 不再把这个设备当副本；会只剩本机时要 `force`（R230）。
    ReplicaRemove { ws: String, device: String, force: bool },
    /// 本机作为存储设备时，马上和其他存储设备对齐登记在这里的工作区（R232；平时定时进行）。
    Reconcile,
    /// Owner network metadata plus legacy local listing; Agent stays local-only.
    ListNet,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DriveResponse {
    Created { ws: String },
    Workspaces(Vec<WorkspaceInfo>),
    Entries { path: String, entries: Vec<DriveEntryInfo> },
    Written { path: String, size: u64 },
    Removed { path: String },
    /// Mkdir、Rename、Chmod 完成。
    Done { path: String },
    Stamp { tree: [u8; 32] },
    Recording { name: String },
    /// 记录结束：清单（按第一次读到的顺序）和保存了它的存储设备。
    Profile { name: String, files: Vec<String>, saved_to: Vec<String> },
    Prefetched(DrivePrefetch),
    Changes(Vec<DriveChange>),
    /// 提交，以及随后推给存储设备的结果。
    Committed { commit: String, sync: DriveSyncReport },
    Log(Vec<DriveCommitInfo>),
    Serving { on: bool },
    Synced(DriveSyncReport),
    Merged { commit: String, conflicts: Vec<String>, sync: DriveSyncReport },
    Where(DriveWhere),
    Deleted { ws: String },
    Discovered(Vec<DriveDiscoveryNode>),
    /// 工作区的副本和它们的状态（R230）。
    Replicas(DriveReplicas),
    /// 存储设备之间对齐的结果（R232）。
    Reconciled(Vec<DriveReconcile>),
    /// Read-only observed network metadata; not an inventory or replica proof.
    NetWorkspaces(NetWorkspaceReport),
}

/// 一次只读的远端工作区发现。每台设备分别保留状态，绝不把未回应当成空目录。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveDiscoveryNode {
    pub device: String,
    pub state: DriveDiscoveryState,
    pub workspaces: Vec<DriveDiscoveryWorkspace>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriveDiscoveryState {
    Serving,
    NotServing,
    Unreachable,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveDiscoveryWorkspace {
    pub name: String,
    pub head: Option<String>,
}

/// R414 owner-only network metadata. Local rows retain the original List schema.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetWorkspaceReport {
    pub local: Vec<WorkspaceInfo>,
    pub workspaces: Vec<NetWorkspaceInfo>,
    pub peers: Vec<NetWorkspacePeer>,
    pub roster_version: Option<u64>,
    pub state: NetWorkspaceViewState,
    pub omitted_peers: u32,
    pub omitted_local: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetWorkspaceViewState { Complete, Partial, NotJoined, RosterChanged }

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetWorkspaceInfo {
    pub name: String,
    /// Per-device observations, never an inferred global latest commit.
    pub holders: Vec<NetWorkspaceHolder>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetWorkspaceHolder {
    pub device: String,
    pub local: bool,
    /// Device-wide storage enabled flag; not proof this workspace has all CAS data.
    pub serving: bool,
    pub head: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetWorkspacePeerState { Observed, Unreachable, Error, BudgetExceeded, InventoryLimit }

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetWorkspacePeer {
    pub device: String,
    pub state: NetWorkspacePeerState,
    /// Only present for an actually accepted DriveInfo response.
    pub serving: Option<bool>,
}

/// 一个工作区的副本（R230）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveReplicas {
    pub ws: String,
    pub head: Option<String>,
    pub replicas: Vec<DriveReplica>,
    pub candidates: Vec<String>,
    pub warning: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveReplica {
    pub device: String,
    pub state: String,
    pub head: Option<String>,
}

/// 存储设备之间对齐一个工作区的结果（R232）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveReconcile {
    pub ws: String,
    pub device: String,
    pub state: String,
    pub message: String,
}

/// 一次同步的结果。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveSyncReport {
    /// local（没有副本）、same、pulled（快进到存储设备的头）、pushed、diverged、offline（副本都连不上）。
    pub state: String,
    pub head: Option<String>,
    /// 存储设备上的头（最近一次知道的）。
    pub remote: Option<String>,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveWhere {
    pub path: String,
    pub replicas: Vec<String>,
    /// 本机的头是否已经在存储设备上。
    pub synced: bool,
    /// 未提交的改动数。
    pub uncommitted: u32,
    /// 这个路径下的内容一共多少字节，本机有多少。
    pub total_bytes: u64,
    pub local_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceInfo {
    pub name: String,
    pub head: Option<String>,
    /// 未提交的改动数。
    pub changes: u32,
    /// 本机哪些 agent 还有没提交的改动（R199；只给人看，agent 调用时为空）。
    pub agents: Vec<DriveAgentChanges>,
}

/// 一个 agent 在一个工作区里还没提交的改动数（R199）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveAgentChanges {
    /// 签发时的名字。
    pub agent: String,
    /// agent 公钥（十六进制）。
    pub agent_key: String,
    pub changes: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrivePrefetch {
    /// 清单里（或工作区里）现在存在的文件数。
    pub files: u64,
    /// 这次从别的设备取到的字节数。
    pub fetched_bytes: u64,
    /// 这些文件的内容总共多大、现在本机有多少。
    pub total_bytes: u64,
    pub local_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveEntryInfo {
    pub name: String,
    /// file、dir 或 symlink。
    pub kind: String,
    pub size: u64,
    pub exec: bool,
    pub target: Option<String>,
    /// 文件内容的标识（清单的哈希）：内容相同就相同。
    pub content: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveChange {
    /// added、modified 或 deleted。
    pub kind: String,
    pub path: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriveCommitInfo {
    pub commit: String,
    pub message: String,
    pub device: String,
    pub time_ms: u64,
    /// 哪个 agent 提交的（R199；人提交的是 `None`）。
    pub agent: Option<String>,
    /// 那个 agent 的公钥（十六进制）。
    pub agent_key: Option<String>,
}

/// 完整节点的虚拟网卡。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunReport {
    pub name: String,
    /// 网段，例如 198.18.0.0/16。
    pub net: String,
    /// 名字服务的地址。
    pub dns: String,
}

/// `nexus route explain` 的结果。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteExplanation {
    /// 网络里的服务。
    Service { device: String, service: String },
    /// 以 .internal 结尾但不是「服务.设备.internal」。
    BadInternalName,
    /// 命中第 `index` 条规则（从 1 开始）。
    Rule { index: u32, rule: nexus_net_core::route::Rule },
    /// 没有规则匹配。
    Default { outbound: nexus_net_core::route::Outbound },
    /// 命中应用 `app` 的第 `index` 条交叉规则（从 1 开始，R150 第 2 层）。`captured` 为假时本机此刻没有接管这个应用，
    /// 它的实际连接不会按应用判定。
    AppDomain { app: String, index: u32, rule: management::AppDomainRule, captured: bool },
    /// 按应用 `app` 的整应用动作（R150 第 3 层）。
    AppDefault { app: String, outbound: nexus_net_core::route::Outbound, captured: bool },
    Unified { index: Option<u32>, outbound: nexus_net_core::route::Outbound },
    /// 两段式 `<设备>.internal`（R159）：`port` 的 TCP / UDP 分别属于哪个对本机开放的端口组（`None` 为不在任何组里，连接会被拒绝）。
    /// `groups` 是对本机开放的全部组；`error` 是问不到对方时的原因（离线、版本较旧、设备不在名册），这时其余字段为空。
    Device {
        device: String,
        port: u16,
        tcp_group: Option<String>,
        udp_group: Option<String>,
        groups: Vec<ServiceGroupInfo>,
        error: Option<String>,
    },
}

impl RouteExplanation {
    /// 落在四层里的哪一层（R150）。
    pub fn layer(&self) -> nexus_net_core::app_route::Layer {
        use nexus_net_core::app_route::{is_hard, Layer};
        match self {
            Self::Service { .. } | Self::BadInternalName | Self::Device { .. } => Layer::Hard,
            Self::Rule { rule, .. } if is_hard(&rule.outbound) => Layer::Hard,
            Self::Rule { .. } | Self::Default { .. } | Self::Unified { .. } => Layer::Global,
            Self::AppDomain { .. } => Layer::AppDomain,
            Self::AppDefault { .. } => Layer::AppDefault,
        }
    }
}

/// 一个发布的服务，给使用方看的部分（不含发布方的本机地址）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceInfo {
    pub name: String,
    /// `tcp`、`http`，远程桌面是 `vnc` 或 `rdp`（M11.1）。
    pub proto: String,
    /// 使用方需要的环境变量，值里的 `{addr}` 由使用方换成它访问服务用的地址。
    pub env: Vec<(String, String)>,
}

/// 浏览器新建的通行密钥（`navigator.credentials.create` 的结果）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewCredential {
    pub credential_id: Vec<u8>,
    /// `getPublicKey()` 给出的 SubjectPublicKeyInfo（DER）。
    pub spki: Vec<u8>,
    /// 创建时页面所在的依赖方（域名）。
    pub rp_id: String,
}

/// 网页登录能看到的一台设备，带着连接它所需的地址提示。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebDevice {
    pub name: String,
    pub node_id: NodeId,
    pub hint: String,
}

/// 一个终端会话的概况。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub name: String,
    pub clients: u32,
    pub created_at: Timestamp,
    pub size: Size,
}

/// 要执行的命令。不经过 shell：`program` 直接作为可执行文件启动。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecSpec {
    pub program: String,
    pub args: Vec<String>,
    /// 工作目录；`None` 时使用常驻程序所在用户的主目录。
    pub cwd: Option<String>,
    /// 追加的环境变量。
    pub env: Vec<(String, String)>,
    /// 超过这个时长就终止命令；`None` 表示不限。
    pub timeout_ms: Option<u64>,
    /// 标准输出与标准错误合计的上限，超过就终止命令。
    pub max_output: u64,
}

/// 调用方在一次执行中发出的消息。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Input {
    Stdin(Vec<u8>),
    /// 标准输入结束。
    CloseStdin,
    /// 调用方不再需要结果，终止命令。
    Cancel,
    /// 终端会话：客户端的终端尺寸变了。
    Resize(Size),
    /// 终端会话：客户端已经处理完这么多字节的输出。
    Ack(u64),
    /// 终端会话：客户端离开，会话继续运行。
    Detach,
    /// 终端会话：客户端还在。长时间收不到任何消息，会话一侧就认为这个客户端已经失联。
    Ping,
}

/// 终端会话流上，会话一侧发给客户端的帧。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionFrame {
    Msg(ClientMsg),
    /// 会话还在。客户端长时间收不到任何帧，就认为连接已经失效，重新连接。
    Heartbeat,
}

/// 执行过程中产生的事件。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecEvent {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Exit(ExecResult),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecResult {
    /// 正常退出时的退出码；被信号终止时为 `None`。
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    /// 因超时被终止。
    pub timed_out: bool,
    /// 因输出超过上限被终止；已经送出的输出恰好是上限那么多。
    pub truncated: bool,
    pub duration_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    NodeInfo(NodeInfo),
    Roster { roster: Option<SignedRoster>, addrs: AddrHints },
    Ok,
    Sessions(Vec<SessionInfo>),
    Services(Vec<ServiceInfo>),
    /// 通行密钥登记成功，带上它的名字。
    WebEnrolled { label: String },
    /// 登录成功：网页会话凭证，以及这个通行密钥能看到的设备。
    WebLoggedIn { session: nexus_core_proto::authz::SignedWebSession, devices: Vec<WebDevice> },
    DriveInfo { serving: bool, workspaces: Vec<(String, Option<[u8; 32]>)> },
    DriveMissing(Vec<[u8; 32]>),
    /// 推送的结果：对方现在的头；`accepted` 为假时是分叉（或对方已经更新），要先同步。
    DrivePushed { accepted: bool, head: Option<[u8; 32]> },
    DriveProfile(Option<Vec<String>>),
    Error(WireError),
    HardwareList(Vec<HardwareKind>),
    HardwareCapture(HardwareCapture),
    ShareOpened(ShareInfo),
    ShareDriveEntries(Vec<ShareDriveEntry>),
    ShareDriveFile { size: u64, bytes: Vec<u8>, truncated: bool },
    VaultEntries(Vec<VaultCipherEntry>),
    /// 随需审批（M12.1）：等待裁决的审批单。
    Approvals(Vec<ApprovalInfo>),
    /// 随需审批：裁决生效后的结局。
    ApprovalDecided { id: String, outcome: nexus_core_proto::approval::Resolution },
    /// 随需审批：清除了多少条限时放行。
    ApprovalGrantsRevoked { count: u32 },
    /// 随需审批（M12.4）：记住的裁决。
    ApprovalRules(Vec<ApprovalRuleInfo>),
    /// R119: cached state, unsupported check, or completed UDP check.
    ServiceHealth(ServiceHealth),
    /// R119: the publisher opened the TCP connection; HTTP starts at its configured path.
    ServiceHealthStarted(ServiceHealth),
    Managed(management::ManagedResponse),
    /// 见 [`Request::Connectivity`]：网页节点不编译。
    #[cfg(not(target_arch = "wasm32"))]
    Connectivity(connectivity::ConnectivityResponse),
    /// 见 [`Request::NodeProfile`]（19.12，R148）：网页节点不编译。
    #[cfg(not(target_arch = "wasm32"))]
    NodeProfile(NodeProfile),
    #[cfg(not(target_arch = "wasm32"))]
    EnrollmentApproverInbox(EnrollmentApproverInbox),
    #[cfg(not(target_arch = "wasm32"))]
    EnrollmentApproverDecided {
        request_id: nexus_core_proto::enrollment::RequestId,
        roster_version: Option<u64>,
        delivered: bool,
    },
    /// 见 [`Request::SvcGroups`]（19.17，R159）。
    #[cfg(not(target_arch = "wasm32"))]
    SvcGroups(Vec<ServiceGroupInfo>),
    /// 见 [`Request::RecoveryShareRequest`]（19.19，R162）。
    #[cfg(not(target_arch = "wasm32"))]
    RecoveryShare(recovery_shares::RecoveryShareReply),
    /// 见 [`Request::SessionAttachVerified`]（19.20）。Precedes the usual session output; sent only for the explicit verified attach request.
    #[cfg(not(target_arch = "wasm32"))]
    SessionAttachedVerified(SessionIncarnation),
    // 网页节点的占位（19.21）：见 `Request::WasmPad0`。上面 cfg 掉的 7 个变体各占一个序号。
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad0,
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad1,
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad2,
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad3,
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad4,
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad5,
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad6,
    /// 见 [`Request::QuestionList`]（19.21，R139）。
    Questions(Vec<QuestionInfo>),
    /// 见 [`Request::QuestionAnswer`]：回答生效后的结局。
    QuestionAnswered { id: String, outcome: nexus_core_proto::question::QuestionOutcome },
    /// 见 [`Request::Inbox`]（19.22，R140）。
    Inbox(InboxDigest),
    /// 见 [`Request::ApprovalListV2`]（19.23，R137）。网页节点也编译（R171，原占位 `WasmPad7` 的序号）。
    ApprovalsV2(Vec<ApprovalInfoV2>),
    /// 见 [`Request::VaultPullV2`]（19.23，R138）。
    #[cfg(not(target_arch = "wasm32"))]
    VaultEntriesV2(Vec<VaultCipherEntryV2>),
    // 网页节点的占位（19.23）：上面 cfg 掉的 `VaultEntriesV2`。
    #[cfg(target_arch = "wasm32")]
    #[doc(hidden)]
    WasmPad8,
    /// 见 [`Request::WebSignerStatus`]（19.27，R172）。
    WebSigner { enrolled: bool },
    /// 见 [`Request::WebSignPrepare`]（19.27，R172）：`challenge` 是 32 字节。
    WebSignChallenge { signed_at: Timestamp, not_after: Timestamp, challenge: Vec<u8> },
    /// 见 [`Request::SpeedTest`]（19.30，R196）：对端收到的上传字节（不含第一帧）与从第一帧到结束帧的时长（微秒）。
    #[cfg(not(target_arch = "wasm32"))]
    SpeedTestReceived { bytes: u64, elapsed_us: u64 },
    /// 见 [`Request::JobSubmit`]、[`Request::JobStatus`]、[`Request::JobCancel`]（19.31，R261）。
    #[cfg(not(target_arch = "wasm32"))]
    Job(nexus_core_proto::job::Job),
    /// 见 [`Request::JobResult`]（R261）。
    #[cfg(not(target_arch = "wasm32"))]
    JobResult { job: nexus_core_proto::job::Job, result: Option<Vec<u8>> },
    /// 见 [`Request::JobList`]（R261）。
    #[cfg(not(target_arch = "wasm32"))]
    Jobs(Vec<nexus_core_proto::job::Job>),
    #[cfg(not(target_arch = "wasm32"))]
    JobListPage(JobPage),
    #[cfg(not(target_arch = "wasm32"))]
    TaskAuthorityOwner(nexus_core_proto::task_authority::OwnerReply),
    #[cfg(not(target_arch = "wasm32"))]
    TaskAuthorityTarget(nexus_core_proto::task_authority::TargetReply),
    #[cfg(not(target_arch = "wasm32"))]
    TaskAuthorityOwnerV2 { root: PublicKey, authority: NodeId, reply: nexus_core_proto::task_authority::OwnerReply },
}

/// Metadata only: obtain payload or detailed error through the authorized exact-ID API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobSummary {
    pub id: String,
    pub capability: String,
    pub status: nexus_core_proto::job::JobStatus,
    pub attempts: u32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub expires_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobPage {
    pub jobs: Vec<JobSummary>,
    pub next_cursor: Option<String>,
}
pub const JOB_PAGE_MAX_LIMIT: u16 = 128;
pub const JOB_PAGE_MAX_CURSOR: usize = 1024;

/// 网页签名挑战的用途（19.27，R172）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WebSignPurpose {
    /// 登记这把通行密钥。
    Enroll,
    /// 裁决一张需本人签名的审批单。
    Verdict { id: String, decision: nexus_core_proto::approval::Decision },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ErrorCode {
    UnsupportedVersion,
    UnknownNode,
    Unreachable,
    Internal,
    /// 对方拒绝了这次访问。
    Denied,
    /// 对方的名册比请求方旧；请求方应先把名册推过去再重试。
    StaleRoster,
    /// 当前状态不允许这个操作，例如尚未初始化、已经加入、不是管理设备。
    InvalidState,
    InvalidInput,
    /// 命令无法启动，例如可执行文件不存在。
    SpawnFailed,
    /// 要操作的对象不存在，例如没有这个名字的会话。
    NotFound,
    /// 审批人拒绝了这次请求（M12.1，R98）。`message` 就是拒绝时写的说明（可以为空），由调用方组织成给人看的文字。
    ApprovalDenied,
    /// 审批超时，按拒绝处理（M12.1，R95）。
    ApprovalTimeout,
    /// 连接目标节点超时（F12②/R270）：执行通道还没建立，命令尚未开始；与 ExecResult.timed_out（命令已启动但未返回）区分。
    ConnectTimeout,
    /// 对方给的错误码本机不认识（对方版本较新，M7.1）。永远是最后一个：新的错误码加在它前面，它从不发出去。
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireError {
    pub code: ErrorCode,
    pub message: String,
}

impl WireError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}

/// 到一台设备的连接上的一条路径（M5.1）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathInfo {
    /// 本机这一端：IP 地址，或者中继时为 `relay`。
    pub local: String,
    /// 对方：地址和端口，或者中继的地址。
    pub remote: String,
    pub kind: PathKind,
    /// 往返时间（微秒）。
    pub rtt_us: u64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub lost_packets: u64,
    /// 这条路径经过的本机网络接口按流量计费（M5.2）。
    pub metered: bool,
}

/// 本机的一个网络接口（M5.2）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IfaceInfo {
    pub name: String,
    pub addrs: Vec<String>,
    /// 现在是否按计费网络对待。
    pub metered: bool,
    /// 自动识别的结果。
    pub auto_metered: bool,
    /// 用户的设置；`None` 时按自动识别。
    pub setting: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevicePaths {
    pub device: String,
    /// 没有连接时为空。
    pub paths: Vec<PathInfo>,
}

/// 本机控制通道：命令行发给常驻程序的请求。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CtlRequest {
    /// 本机节点的状态。
    Status,
    /// 另一个节点的状态，按名字或标识指定。
    RemoteStatus { node: String },
    /// 到其他设备的路径（M5.1）；`device` 为空时列出所有设备。
    Paths { device: Option<String> },
    /// 换成新版本并重新启动（M7.3）。由常驻程序的外壳处理，不进节点。
    Upgrade { file: String, confirm_ms: u64, force: bool },
    UpgradeStatus,
    UpgradeRollback,
    /// 本机的网络接口和是否计费（M5.2）；`set` 时先改某个接口的设置（`None` 为自动识别）。
    Interfaces { set: Option<(String, Option<bool>)> },
    /// 在第一台设备上建立网络。
    Init { name: Option<String> },
    /// 用恢复码让本机成为管理设备（M6.2）。
    Recover { code: String },
    /// 准备加入一个网络，返回加入码。
    JoinStart,
    /// 批准一台设备加入。
    Approve { code: String, name: Option<String> },
    /// 把一台设备移出名册。
    Revoke { name: String },
    /// 列出名册里的所有设备。
    List,
    /// 在某个节点上执行命令。之后命令行发送 [`Input`]，常驻程序发送 `CtlResponse::Exec`。
    Exec { node: String, spec: ExecSpec },
    /// 签发一份 agent 凭据（只能在管理设备上）。授权条目写作 `能力@资源`。
    AgentIssue { label: String, grants: Vec<String>, ttl_ms: u64 },
    /// 撤销一个 agent，按名字或标识指定。
    AgentRevoke { agent: String },
    AgentList,
    /// 本机的审计记录，最新的在后。
    Audit { limit: Option<u32> },
    /// 本机 SSH 呈现层为某个设备使用的主机密钥（种子）。对同一台目标设备总是相同。
    SshHostKey { node: String },
    /// 发起通行密钥登记（只能在管理设备上）：`page` 是页面地址，它的主机名就是通行密钥的依赖方。
    /// `page` 为空时用名册里的锚点，没有锚点时用默认页面。
    WebEnroll { label: String, grants: Vec<String>, ttl_ms: u64, page: Option<String> },
    WebList,
    WebRevoke { label: String },
    /// 列出网页节点当前开放的硬件能力（M8.3）。
    HardwareList { node_id: NodeId, hint: String },
    /// 从网页节点采集一项硬件能力（M8.3）。
    HardwareCapture { node_id: NodeId, hint: String, kind: HardwareKind },
    ShareCreate { target: ShareTarget, ttl_ms: u64, max_uses: Option<u32>, page: Option<String> },
    ShareList,
    ShareRevoke { id: String },
    VaultPut { name: String, value: Vec<u8>, devices: Vec<String> },
    VaultGet { name: String },
    VaultList,
    VaultRm { name: String },
    VaultSync,
    VaultRotateNeeded { device: Option<String> },
    RootRotate,
    /// 设置（`None` 为清除）名册里的锚点。只能在管理设备上。
    AnchorSet { url: Option<String> },
    AnchorShow,
    /// 在本机发布一个服务：本机地址只留在本机。
    Publish { name: String, addr: core::net::SocketAddr, proto: String, env: Vec<(String, String)> },
    Unpublish { name: String },
    /// 列出一台设备上调用者能用的服务。
    Services { node: String },
    /// 连到一台设备上的服务。回应 `Ok` 之后，调用方发送 `Input::Stdin` / `Input::CloseStdin`，
    /// 常驻程序发送 `PipeData`，服务结束发送时发送 `PipeEnd`。
    Connect { node: String, name: String },
    /// 路由规则：加在最后。
    RouteAdd { rule: nexus_net_core::route::Rule },
    /// 删除第 `index` 条（从 1 开始）。
    RouteRm { index: u32 },
    RouteList,
    /// 说明 `target`（主机:端口）会走哪里。
    RouteExplain { target: String },
    /// 批量导入路由规则（N1）：导入前自动保存当前规则为 LKG 快照，并返回静态审计结果。
    RouteImport { rules: Vec<nexus_net_core::route::Rule>, replace: bool },
    /// 回滚路由规则到上一份 LKG 快照（N1）。
    RouteRollback,
    /// 对当前路由规则执行静态审计（N1）。
    RouteAudit,
    /// 新增或更新一条 DNS 改写/过滤/白名单规则（N3）。
    DnsRuleAdd { rule: nexus_net_core::dns_policy::DnsRule },
    /// 删除指定 ID 的 DNS 规则（N3）。
    DnsRuleRm { id: String },
    /// 列出全部 DNS 规则（N3）。
    DnsRuleList,
    /// 解释指定域名的 DNS 策略命中结果（N3）。
    DnsExplain { domain: String },
    /// 查询本地脱敏流事件日志（N3）。
    FlowRecent { limit: u32 },
    /// 新增或更新显式 HTTP 代理变换规则（N6）。
    HttpRuleAdd { rule: nexus_net_core::http_rewrite::HttpRule },
    /// 删除显式 HTTP 代理变换规则（N6）。
    HttpRuleRm { id: String },
    /// 列出全部显式 HTTP 代理变换规则（N6）。
    HttpRuleList,
    /// 开放或关闭本机的出口。
    ExitSet { enabled: bool },
    ExitShow,
    /// 完整节点的虚拟网卡（不是完整节点时为空）。
    TunShow,
    /// 文件（Drive）。
    Drive(DriveRequest),
    /// 连上某个节点上的终端会话。之后命令行发送 [`Input`]，常驻程序发送 `CtlResponse::Session`。
    /// `create`：会话不存在时新建。重新连上时为 false（M7.2：会话已经结束时不悄悄换成一个新的）。
    Attach { node: String, session: String, size: Size, create: bool },
    SessionList { node: String },
    SessionKill { node: String, session: String },
    /// 随需审批（M12.1）：列出审批单；`node` 为空时问遍所有在线设备。
    ApprovalList { node: Option<String> },
    /// 裁决一张审批单；`node` 为空时依次问各设备，直到找到这张单子。
    ApprovalDecide { node: Option<String>, id: String, decision: nexus_core_proto::approval::Decision },
    /// 清除某台设备（默认本机）上的限时放行：某个 agent 的（名字或标识）或全部。
    ApprovalRevokeGrants { node: Option<String>, agent: Option<String> },
    /// 查看（`None`）或设置本机的审批超时。
    ApprovalTimeout { ms: Option<u64> },
    /// 在本机打开或关闭另一台设备的审批资格；`device` 为空时只列出。
    Approver { device: Option<String>, on: bool },
    /// 带理由执行（R98）：同 `Exec`。
    ExecWithReason { node: String, spec: ExecSpec, reason: String },
    /// 带理由的任意请求（M12.4，R116）：理由带到这次命令发出的每个节点间请求上，以及本机的审批单上。
    WithReason { reason: String, request: Box<CtlRequest> },
    /// 列出一台设备（默认本机）内存里记住的裁决（R117）。
    ApprovalRules { node: Option<String> },
    /// 出口资料（R107）：手工声明一台设备的地域和稳定公网身份；`clear` 删除这台设备的资料。
    ExitTag { device: String, region: Option<String>, stable: bool, clear: bool },
    ExitTags,
    /// 出口策略（R107）：设置（同名覆盖）、删除、列出、说明当前会选哪台。
    ExitPolicySet { name: String, constraint: nexus_net_core::policy::PolicyConstraint },
    ExitPolicyRm { name: String },
    ExitPolicyList,
    ExitPolicyExplain { name: String },
    /// 自适应选路（R108）：各目标的当前路径与样本统计。
    RoutePaths,
    /// R119: retrieve a recent observation or start an explicit bounded probe.
    ServiceHealth { node: String, name: String, probe: bool },
    /// Install or remove the local publisher's HTTP/UDP health check.
    ServiceHealthConfigure { name: String, check: Option<ServiceHealthCheck> },
    /// R120: local forwarding observations. Agent credentials cannot query them.
    FlowDecisions { limit: u32 },
    FlowDecision { flow_id: u64 },
    /// Local UI acknowledgement of the exact rules which were shown during preview.
    RouteAppendIfUnchanged { rule: nexus_net_core::route::Rule, expected: Vec<nexus_net_core::route::Rule> },
    /// 设备审批入网与发现服务（R122、R123）：生成签名邀请。
    EnrollmentInvite { ttl_secs: Option<u64>, discovery_url: Option<String> },
    /// 设备提交 PoP 签名入网申请。
    EnrollmentRequest {
        invite: String,
        name: Option<String>,
        platform: Option<String>,
        discovery_url: Option<String>,
    },
    /// 申请设备查询自身入网状态并在获批后自动验证授权入网。
    EnrollmentStatus { request_id: Option<String> },
    /// 管理员拉取并列出待审批与历史入网记录及审计日志。
    EnrollmentList,
    /// 管理员批准一条入网申请。
    EnrollmentApprove { request_id: String, name: Option<String> },
    /// 管理员拒绝一条入网申请。
    EnrollmentReject { request_id: String, reason: Option<String> },
    /// 管理员撤销已入网设备并同步记录入网撤销状态与审计。
    EnrollmentRevoke { device: String, reason: Option<String> },
    /// 查看当前发现服务配置状态。
    DiscoveryStatus,
    /// 迁移发现服务地址（不改变 network_id，不作废现有成员授权）。
    DiscoveryMigrate { url: String, pinned_ca_sha256: Option<String> },
    ManagedNode { node: String, request: management::ManagedRequest },
    ManagedGrantSet { node: String, scopes: Vec<management::ManagementScope> },
    ManagedGrantList,
    ManagedApply {
        node: String,
        preview: management::PolicyPreview,
        operation_id: [u8; 16],
        candidate: management::PolicyConfig,
        queue: bool,
    },
    ManagedPolicyPending,
    ManagedPolicyConfirm {
        publisher: NodeId,
        operation_id: [u8; 16],
        approve: bool,
    },
    /// 连通性韧性（R126–R134）。
    Connectivity(connectivity::ConnectivityCtl),
    /// 查看本机未命中显式规则时的默认公网出站（R142）。
    RouteDefaultShow,
    /// 设置本机未命中显式规则时的默认公网出站（R142）；仅本机控制者可用。
    RouteDefaultSet { outbound: nexus_net_core::route::Outbound },
    /// Local UI acknowledgement of removing a 1-based rule index only if current rules still match `expected`.
    /// Saves an LKG snapshot before replacing the table so `RouteRollback` can restore it.
    RouteRemoveIfUnchanged { index: u32, expected: Vec<nexus_net_core::route::Rule> },
    /// 管理设备的恢复就绪（R145）：恢复码是否已确认抄写、最近一次生成时间。不是管理设备时为空。
    RecoveryStatus,
    /// 记录恢复码的抄写校验（R144）：`code` 为用户回填的恢复码，与本机根密钥一致才记为已确认；
    /// 为空表示显式跳过校验。只在管理设备上可用，agent 不能用。
    RecoveryAck { code: Option<String> },
    /// 查看本机的节点自述补充（R148）。回应 `NodeProfile`。
    NodeProfile,
    /// 设置（`Some`）或清除（`None`）本机的手工同机标签（R148）；仅本机控制者可用。回应 `NodeProfile`。
    HostGroupSet { label: Option<String> },
    /// 本机网段与监听端口自检（R149）。回应 `LocalNetwork`。
    LocalNetwork,
    /// DNS 解析探测（R155）：把名字的 A 与 AAAA 查询交给完整节点的名字服务处理一遍，报告分类、规则、路由和结果。
    /// `full_capture` 是外壳给出的当前接管范围（与网卡上 DNS 的处理一致）。回应 `DnsProbed`；仅本机控制者可用。
    DnsProbe { name: String, full_capture: bool },
    /// 本机当前生效的策略版本、管理来源与待确认变更（R153）。回应 `ManagedPolicyStatus`。
    ManagedPolicyStatus,
    /// 应用 × 域名/地址段交叉规则（R150）：加在最后。回应 `RouteAppAdded`。仅本机控制者可用。
    RouteAppAdd { rule: management::AppDomainRule },
    /// 删除第 `index` 条交叉规则（从 1 开始，与 `RouteAppList` 一致）。仅本机控制者可用。
    RouteAppRm { index: u32 },
    /// 列出交叉规则。回应 `RouteApps`。
    RouteAppList,
    /// 按某个应用说明 `target`（主机:端口）会走哪里、命中第几层（R150）。回应 `Explained`。
    RouteExplainApp { target: String, app: management::AppSelector },
    UnifiedRoutesStatus,
    UnifiedRoutesSet { input: Option<nexus_net_core::import::UnifiedClashInput> },
    UnifiedRouteRevision,
    UnifiedRoutesSetIfCurrent {
        epoch: [u8; 16],
        revision: u64,
        input: nexus_net_core::import::UnifiedClashInput,
    },
    EnrollmentApproverManage(EnrollmentApproverCommand),
    EnrollmentApproverReadInbox { signer: String },
    EnrollmentApproverSubmit {
        signer: String,
        request_id: String,
        decision: EnrollmentApproverInput,
    },
    DnsRulesChangeIfUnchanged {
        expected: Vec<nexus_net_core::dns_policy::DnsRule>,
        change: DnsRuleChange,
    },
    /// Append-only owner compare-and-swap for explicit local fault-test rules.
    HttpFaultRulesChangeIfUnchanged {
        expected: Vec<nexus_net_core::http_rewrite::HttpRule>,
        change: HttpFaultRuleChange,
    },
    /// Local owner: loopback services eligible for guarded removal.
    LocalServiceRegistrations,
    LocalServiceRemove { name: String, revision: NodeId },
    /// 管理界面编辑规则（R157）：当前规则仍等于 `expected` 时，把第 `index` 条（从 1 开始）替换为 `rule`。
    /// 替换前保存 LKG 快照，`RouteRollback` 可恢复。回应 `RouteImported`；仅本机控制者可用。
    RouteReplaceIfUnchanged { index: u32, rule: nexus_net_core::route::Rule, expected: Vec<nexus_net_core::route::Rule> },
    /// 管理设备改一条 Vault 条目的授权设备（R157），不需要重新输入秘密：本机解开后按新授权重新加密推送，
    /// 被移出的设备擦除本地密文。只能收窄授权（新设备要 `VaultPut`），`version` 必须是界面看到的版本。回应 `VaultPut`。
    VaultGrantSet { name: String, devices: Vec<String>, version: u64 },
    /// 在本机发布一个多端口服务组（R159）：`host` 只留在本机。
    PublishGroup { name: String, host: core::net::IpAddr, ports: Vec<nexus_net_core::port_group::PortRange> },
    /// 列出一台设备上对调用者开放的端口组（R159）。回应 `ServiceGroups`。
    ServiceGroups { node: String },
    /// 连到一台设备上端口组里的一个 TCP 端口（R159）；之后同 `Connect`。
    ConnectGroup { node: String, name: String, port: u16 },
    /// 管理设备把恢复秘密做 `threshold`-of-n 分片分给 `to` 里的设备（R162）。回应 `RecoverySharesCreated`。agent 不能用。
    RecoverySharesCreate { threshold: u8, to: Vec<String> },
    /// 本机的分片状态（R162）。回应 `RecoverySharesStatus`。agent 不能用。
    RecoverySharesStatus,
    /// 持片设备上的放片请求（R162）。回应 `RecoveryShareRequests`。agent 不能用。
    RecoverySharesRequests,
    /// 持片设备主人放片（`release`）或拒绝（R162）。`id` 是请求编号。回应 `RecoveryShareRequests`。agent 不能用。
    RecoverySharesDecide { id: String, release: bool },
    /// 从持片设备收集分片，收齐后接管并轮换根（R162）。回应 `RecoverFromShares`。agent 不能用。
    RecoverFromShares,
    /// agent 向本人提问（R139，`nexus ask-human`）：问题挂在本机，本机的审批设备回答；一直等到回答、拒答、
    /// 超时或取消，回应 `HumanAnswer`。只接受带凭据、有 `human.ask@<本机>` 授权的 agent。
    /// `timeout_ms` 为空时用默认的 2 分钟；`to` 给了时只让这台审批设备看到。
    AskHuman { spec: nexus_core_proto::question::QuestionSpec, timeout_ms: Option<u64>, to: Option<String> },
    /// 列出等待本人回答的问题（R139）；不给设备时问遍所有在线设备。回应 `Questions`。agent 不能用。
    QuestionList { node: Option<String> },
    /// 回答或拒答一个问题（R139）。回应 `QuestionAnswered`。agent 不能用。
    QuestionAnswer { node: Option<String>, id: String, reply: nexus_core_proto::question::Reply },
    /// agent 收件箱（R140）：问遍所有设备。回应 `Inbox`。agent 不能用。
    Inbox,
    /// 列出待审批单并标出要本人签名的（R137）；不给设备时问遍。回应 `ApprovalsV2`。agent 不能用。
    ApprovalListV2 { node: Option<String> },
    /// 提交一份签名裁决（R137）：签名在本机之外完成（手机 Keystore，或测试里的软件密钥），本机只转交。
    /// `node` 是审批单所在的设备。回应 `ApprovalDecided`。agent 不能用。
    ApprovalDecideSigned {
        node: String,
        id: String,
        decision: nexus_core_proto::approval::Decision,
        signed_at: Timestamp,
        not_after: Timestamp,
        signature: Vec<u8>,
    },
    /// 准备一份签名裁决（R137）：找到审批单（`node` 为空时问遍），按它和本机身份生成要签名的字节。
    /// 签名在本机之外完成，之后用 `ApprovalDecideSigned` 提交。回应 `ApprovalSignPayload`。agent 不能用。
    ApprovalSignPrepare { node: Option<String>, id: String, decision: nexus_core_proto::approval::Decision },
    /// 把本机登记为签名审批设备（R137）：发给 `nodes`（空为问遍名册里的设备；本机也算）。回应 `SignerEnrolled`。agent 不能用。
    SignerEnroll { enrollment: nexus_core_proto::signed_approval::SignerEnrollment, nodes: Vec<String> },
    /// 取消本机的签名审批登记（R137）：发给 `nodes`（空为问遍）。回应 `SignerEnrolled`。agent 不能用。
    SignerUnenroll { nodes: Vec<String> },
    /// 本机登记的签名审批设备（R137）。回应 `Signers`。agent 不能用。
    SignerList,
    /// 在本机移除一台设备的签名审批登记（R137）。回应 `Signers`。agent 不能用。
    SignerRemove { device: String },
    /// 本机是否接受软件密钥登记（仅测试，默认关）；`on` 为空时只查询。回应 `Signers`。agent 不能用。
    SignerAllowSoftware { on: Option<bool> },
    /// 管理设备设置 Vault 条目的释放策略（R138）：重新推送；`version` 必须是界面看到的版本。回应 `VaultPut`。agent 不能用。
    VaultPolicySet { name: String, policy: nexus_core_proto::vault::ReleasePolicy, version: u64 },
    /// 本机可见的 Vault 条目连同释放策略（R138）。回应 `VaultListV2`。
    VaultListV2,
    /// 同 `VaultPut`，可同时设置释放策略（R138）；`policy` 为空时沿用条目原来的策略。回应 `VaultPut`。agent 不能用。
    VaultPutV2 { name: String, value: Vec<u8>, devices: Vec<String>, policy: Option<nexus_core_proto::vault::ReleasePolicy> },
    /// 手机传感器（R141）：agent 按次请 `node`（手机）采集一项。只接受带凭据的 agent。回应 `SensorCaptured`。
    SensorCapture { node: String, kind: HardwareKind, max_ms: u32 },
    /// 本机的手机传感器设置与状态（R141）。回应 `SensorStatus`。agent 不能用。
    SensorStatus,
    /// 设置本机的一项手机传感器（R141）：打开/关闭、对哪些 agent 开放（整组替换）。回应 `SensorStatus`。agent 不能用。
    SensorSet { kind: HardwareKind, enabled: Option<bool>, agents: Option<Vec<String>> },
    /// 采集方（手机 App，测试里是假传感器）报到并取任务（R141）：`available` 是现在能采集的项。
    /// 回应 `SensorJobs`（取走的任务标为 `taken`）。agent 不能用。
    SensorHostPoll { available: Vec<HardwareKind> },
    /// 采集方交回一次采集的结果或失败原因（R141）。回应 `Ok`。agent 不能用。
    SensorHostFulfil { id: String, result: Result<HardwareCapture, String> },
    /// 推送唤醒（R136）的状态。回应 `PushStatus`。agent 不能用。
    PushStatus,
    /// 打开（给推送地址）或关闭（`None`）本机的推送唤醒：向名册里的设备登记或取消登记。
    /// 关闭时本机的唤醒句柄全部作废。回应 `PushStatus`。agent 不能用。
    PushSet { endpoint: Option<String> },
    /// 推送到达（手机 App 收到 UnifiedPush 消息，测试里由命令行扮演）：核对唤醒句柄。回应 `PushWoken`。agent 不能用。
    PushWake { message: String },
    /// 测速（R196）：对 `device`（为空时选在线、往返最小的其他设备，见 [`lowest_rtt_peer`]）各测下载、上传 `seconds` 秒
    /// （0 为默认 [`SPEED_TEST_DEFAULT_SECS`]）。回应 `SpeedTest`。
    #[cfg(not(target_arch = "wasm32"))]
    SpeedTest { device: Option<String>, seconds: u32 },
    /// 统一异步任务（R261）：提交任务。`node` 为空时提交到本机；回应 `Job`。
    JobSubmit { node: Option<String>, capability: String, input: Vec<u8>, idempotency_key: Option<String>, ttl_ms: u64 },
    /// 查询任务状态（R261）。回应 `Job`。
    JobStatus { node: Option<String>, job_id: String },
    /// 取任务结果（R261）。回应 `JobResult`。
    JobResult { node: Option<String>, job_id: String },
    /// 取消任务（R261）。回应 `Job`。
    JobCancel { node: Option<String>, job_id: String },
    /// 列出任务（R261）。回应 `Jobs`。
    JobList { node: Option<String>, capability: Option<String> },
    /// worker 领取一个任务（R261，仅本机）。回应 `Job`；没有任务时回应 `Ok`。
    JobClaim { capability: String, worker: String, lease_ms: u64 },
    /// worker 完成任务（R261，仅本机）。回应 `Job`。
    JobComplete { job_id: String, worker: String, result: Vec<u8> },
    /// worker 报告失败（R261，仅本机）。回应 `Job`。
    JobFail { job_id: String, worker: String, code: String, message: String, retryable: bool },
    /// 启动一次带进度快照的入网批准（R274）。立即回应 `EnrollmentApproveStart`，后台继续执行。
    EnrollmentApproveStart { request_id: String, name: Option<String> },
    /// 查询一次入网批准操作的当前阶段与结果（R274）。回应 `EnrollmentApproveStatus`。
    EnrollmentApproveProgress { operation_id: String },
    /// 只读缓存设备列表（19.33，R281）：不发起任何探测，返回最近一次探测结果、传输层活跃连接和最后在线时间。
    /// Android 通知/状态刷新据此显示在线数（无活跃连接时正向缓存 5 分钟过期，明确拒绝优先，在线数带“约”）；显式 `List` 仍实时探测。回应 `List`。
    CachedList,
    /// 后台主动探测设备列表（19.33，R281）：对处于失败退避期的 peer 跳过探测、返回最近结果+`last_seen`；
    /// 面向可接受退避期内陈旧结果的后台探测调用方（受 `ProbeMode::Background` 退避约束），不得用于有截止时间的
    /// 确认流程。当前无生产调用方：桌面升级确认走显式 `List` 以豁免退避。显式 `List` / `RemoteStatus`
    /// 强制探测、不受退避阻挡。回应 `List`。
    BackgroundList,
    /// 运行时更新电源模式档位（19.33，R281）：Android 外壳切换模式时调用，更新探测退避与自动转接
    /// tick 周期等动态策略（传输层心跳配置在下次运行时启动/重连生效）。回应 `Ok`。
    SetPowerMode { mode: String },
    /// Local-only fenced job worker requests. Legacy unfenced variants are rejected by the new daemon.
    JobClaimV2 { capability: String, worker: String, lease_ms: u64 },
    JobCompleteV2 { job_id: String, worker: String, attempt: u32, result: Vec<u8> },
    JobFailV2 { job_id: String, worker: String, attempt: u32, code: String, message: String, retryable: bool },
    /// Same claim semantics as V2; a V3 ACK also establishes daemon renewal support.
    JobClaimV3 { capability: String, worker: String, lease_ms: u64 },
    /// Local-only renewal of the exact running generation.
    JobRenewV2 { job_id: String, worker: String, attempt: u32, lease_ms: u64 },
    JobListPage { node: Option<String>, capability: Option<String>, limit: u16, cursor: Option<String> },
    /// 本机所有已发布 http/tcp 服务的登记（19.34，R300）：含非回环目标主机，供管理页显示与安全撤销。
    LocalServiceRegistrationsV2,
    TaskAuthorityOwner { authority: NodeId, request: nexus_core_proto::task_authority::OwnerRequest },
    TaskAuthorityTarget { root: PublicKey, authority: NodeId, request: nexus_core_proto::task_authority::TargetRequest },
    TaskAuthorityOwnerV2 { root: PublicKey, authority: NodeId, request: nexus_core_proto::task_authority::OwnerRequest },
    /// Local Device-only read; not a network/Agent request.
    TaskAuthorityOwnerContext,
    /// Owner-local activation adapter: exact daemon context, no legacy fallback.
    TaskAuthorityOwnerBoundV2 { root: PublicKey, owner: NodeId, boot: [u8; 16], roster_generation: u64, authority: NodeId, request: nexus_core_proto::task_authority::OwnerRequest },
}

/// 一台登记的签名审批设备（R137），给人看。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerInfo {
    pub device: String,
    pub kind: nexus_core_proto::signed_approval::SignerKind,
    pub label: String,
    pub enrolled_at: Timestamp,
}

/// 登记或取消登记的结果（R137）：每台设备一行。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerEnrollResult {
    pub node: String,
    /// `None` 为成功，否则是失败原因。
    pub error: Option<WireError>,
}

/// 带释放策略的 Vault 条目摘要（R138）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultEntryInfoV2 {
    pub info: VaultEntryInfo,
    pub policy: nexus_core_proto::vault::ReleasePolicy,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnrollmentApproverInput {
    Approve(EnrollmentSas),
    Reject,
}

/// Local control input only; never sent in the peer wire request or Debug output.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentSas(pub String);

impl core::fmt::Debug for EnrollmentSas {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("EnrollmentSas([redacted])")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnrollmentApproverCommand {
    Grant { device: String, ttl_secs: u64 },
    Revoke { device: String },
    List,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentApproverInfo {
    pub device: String,
    pub device_id: NodeId,
    pub expires_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpFaultRuleChange {
    Add(nexus_net_core::http_rewrite::HttpRule),
    Remove { id: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsRuleChange {
    Add(nexus_net_core::dns_policy::DnsRule),
    Remove { id: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalServiceRegistration {
    pub name: String,
    pub protocol: String,
    pub port: u16,
    pub revision: NodeId,
}

/// 本机已发布服务的登记（R300）：额外带规范化后的目标主机。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalServiceRegistrationV2 {
    pub name: String,
    pub protocol: String,
    pub host: core::net::IpAddr,
    pub port: u16,
    pub revision: NodeId,
}

/// 自适应选路里的一个目标（R108）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathTargetInfo {
    pub target: String,
    /// `direct` 或 `via:<设备>`。
    pub current: Option<String>,
    pub dwell_secs: u64,
    pub reason: String,
    pub switches: u32,
    pub candidates: Vec<PathCandidateInfo>,
}

/// 一条候选路径的样本统计（R108）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathCandidateInfo {
    pub path: String,
    pub p95_rtt_ms: u32,
    pub jitter_ms: u32,
    /// 失败率，万分比。
    pub loss_bps: u16,
    pub samples: u32,
    pub age_secs: u64,
}

/// 一台设备的出口资料（R107）。`source` 目前只有 `manual`（手工声明，未经实测）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitTagInfo {
    pub device: String,
    pub region: Option<String>,
    pub stable: bool,
    pub source: String,
    pub recorded_at: Timestamp,
}

/// 出口策略的决策（R107）。`nexus_net_core::policy::PolicyDecision` 是内部标记的枚举，
/// 控制通道的编码（postcard）不支持，这里换成平铺的结构。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitDecision {
    /// selected、blocked
    pub outcome: String,
    pub device: Option<String>,
    pub reason: String,
    pub rejected: Vec<nexus_net_core::policy::RejectedCandidate>,
}

impl From<nexus_net_core::policy::PolicyDecision> for ExitDecision {
    fn from(d: nexus_net_core::policy::PolicyDecision) -> Self {
        use nexus_net_core::policy::PolicyDecision::*;
        match d {
            Selected { device, reason, rejected } => Self { outcome: "selected".into(), device: Some(device), reason, rejected },
            Blocked { reason, rejected, .. } => Self { outcome: "blocked".into(), device: None, reason, rejected },
            FallbackDirect { reason, rejected } => Self { outcome: "direct".into(), device: None, reason, rejected },
        }
    }
}

/// 一条出口策略（R107）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitPolicyInfo {
    pub name: String,
    pub constraint: nexus_net_core::policy::PolicyConstraint,
}

/// 最近一次升级（M7.3）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeReport {
    /// pending、confirmed、rolled_back
    pub state: String,
    pub from: String,
    pub to: String,
    pub exe: String,
    pub message: String,
    /// 这次升级的编号（换上时的毫秒时间）；没有升级过为 0。用来区分前后两次升级（M7.3b）。
    pub id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CtlResponse {
    Status(StatusReport),
    Paths(Vec<DevicePaths>),
    Upgrade(UpgradeReport),
    Interfaces(Vec<IfaceInfo>),
    Init(InitReport),
    /// 长加入码；短加入码（M6.1）在没有碰头服务时为 None，原因在 `short_code_error`。
    JoinCode { code: String, short_code: Option<String>, short_code_error: Option<String>, expires_at: Timestamp },
    Membership(MembershipReport),
    List(Vec<ListEntry>),
    Exec(ExecEvent),
    Session(ClientMsg),
    Sessions(Vec<SessionInfo>),
    AgentIssued(AgentIssueReport),
    AgentRevoked(MembershipReport),
    Agents(Vec<AgentInfo>),
    Audit(Vec<AuditRecord>),
    SshHostKey([u8; 32]),
    WebEnroll(WebEnrollReport),
    HardwareList(Vec<HardwareKind>),
    HardwareCapture(HardwareCapture),
    ShareCreated(ShareCreatedReport),
    Shares(Vec<ShareRecord>),
    ShareRevoked(ShareRecord),
    VaultPut(VaultEntryInfo),
    VaultValue { name: String, value: Vec<u8> },
    VaultList(Vec<VaultEntryInfo>),
    VaultRotateNeeded(Vec<VaultRotateItem>),
    RootRotated(RootRotateReport),
    WebKeys(Vec<WebKeyInfo>),
    WebRevoked(MembershipReport),
    Anchor(AnchorReport),
    /// 发布成功，带上服务的路径（例如 `home/web`）。
    Published { path: String },
    Services { node: String, services: Vec<ServiceInfo> },
    PipeData(Vec<u8>),
    PipeEnd,
    RouteAdded { index: u32 },
    Routes(Vec<nexus_net_core::route::Rule>),
    Explained(RouteExplanation),
    RouteImported { total: u32, audit: nexus_net_core::route::RuleAudit },
    RouteAudit(nexus_net_core::route::RuleAudit),
    DnsRules(Vec<nexus_net_core::dns_policy::DnsRule>),
    DnsExplained(nexus_net_core::dns_policy::DnsDecision),
    Flows(Vec<nexus_net_core::diag::FlowEvent>),
    HttpRules(Vec<nexus_net_core::http_rewrite::HttpRule>),
    Exit { enabled: bool },
    Tun(Option<TunReport>),
    Drive(DriveResponse),
    Ok,
    Error(WireError),
    /// 随需审批（M12.1）：审批单，以及没能问到的设备名。
    Approvals { approvals: Vec<ApprovalInfo>, unreachable: Vec<String> },
    ApprovalDecided { node: String, id: String, outcome: nexus_core_proto::approval::Resolution },
    ApprovalGrantsRevoked { node: String, count: u32 },
    ApprovalRules { node: String, rules: Vec<ApprovalRuleInfo> },
    ApprovalTimeout { ms: u64 },
    /// 本机的审批设备：管理设备之外，显式打开的设备名。
    Approvers(Vec<String>),
    ExitTags(Vec<ExitTagInfo>),
    ExitPolicies(Vec<ExitPolicyInfo>),
    /// 出口策略现在会怎么选（R107）。
    ExitPolicyExplained { name: String, decision: ExitDecision },
    RoutePaths(Vec<PathTargetInfo>),
    ServiceHealth(ServiceHealth),
    FlowDecisions(Vec<flow::FlowDecision>),
    EnrollmentInvite(EnrollmentInviteReport),
    EnrollmentRequest(EnrollmentRequestReport),
    EnrollmentList(EnrollmentListReport),
    EnrollmentDecision(EnrollmentDecisionReport),
    DiscoveryConfig(DiscoveryConfigReport),
    Managed(management::ManagedResponse),
    ManagedGrants(Vec<management::ManagementGrant>),
    ManagedPolicyPending(Option<management::PendingPolicyConfirmation>),
    Connectivity(connectivity::ConnectivityCtlResponse),
    /// 当前生效的默认公网出站（R142）。
    DefaultOutbound(nexus_net_core::route::Outbound),
    /// 恢复就绪（R144、R145）；不是管理设备时为空。
    RecoveryReadiness(Option<RecoveryReadiness>),
    NodeProfile(NodeProfile),
    LocalNetwork(LocalNetworkReport),
    DnsProbed(DnsProbeReport),
    ManagedPolicyStatus(management::PolicyStatus),
    /// 交叉规则已加为第 `index` 条（R150）；`warnings` 是这条规则的审计问题与「暂未生效」之类的提示。
    RouteAppAdded { index: u32, warnings: Vec<String> },
    /// 全部交叉规则（R150），按编号顺序。
    RouteApps(Vec<AppRouteInfo>),
    UnifiedRoutes { active: bool, rules: u32 },
    UnifiedRouteRevision { epoch: [u8; 16], revision: u64 },
    EnrollmentApprovers(Vec<EnrollmentApproverInfo>),
    EnrollmentApproverInbox(EnrollmentApproverInbox),
    EnrollmentApproverDecision(EnrollmentApproverResult),
    LocalServiceRegistrations(Vec<LocalServiceRegistration>),
    /// 一台设备上对调用者开放的端口组（R159）。
    ServiceGroups { node: String, groups: Vec<ServiceGroupInfo> },
    /// 恢复码门限分片（R162）。
    RecoverySharesCreated(recovery_shares::RecoverySharesCreated),
    RecoverySharesStatus(recovery_shares::RecoverySharesStatus),
    RecoveryShareRequests(Vec<recovery_shares::ShareRequestInfo>),
    RecoverFromShares(recovery_shares::RecoverFromSharesReport),
    /// `AskHuman` 的结局（R139）：问题所在设备、编号、题目和结局。
    HumanAnswer {
        node: String,
        id: String,
        spec: nexus_core_proto::question::QuestionSpec,
        outcome: nexus_core_proto::question::QuestionOutcome,
    },
    Questions { questions: Vec<QuestionInfo>, unreachable: Vec<String> },
    QuestionAnswered { node: String, id: String, outcome: nexus_core_proto::question::QuestionOutcome },
    /// 收件箱（R140）：各设备的内容。`unreachable` 是没问到的设备；`outdated` 是协议早于 19.22 的设备，
    /// 只从它们取到了待审批单与问题（`InboxDevice::digest.sessions` 为空、`recent` 为空）。
    Inbox { devices: Vec<InboxDevice>, unreachable: Vec<String>, outdated: Vec<String> },
    /// 见 [`CtlRequest::ApprovalListV2`]（R137）。
    ApprovalsV2 { approvals: Vec<ApprovalInfoV2>, unreachable: Vec<String> },
    /// 见 [`CtlRequest::ApprovalSignPrepare`]（R137）：`message` 是要签名的字节（域前缀加规范编码）。
    ApprovalSignPayload {
        node: String,
        approval: ApprovalInfoV2,
        decision: nexus_core_proto::approval::Decision,
        signed_at: Timestamp,
        not_after: Timestamp,
        message: Vec<u8>,
    },
    /// 见 [`CtlRequest::SignerEnroll`]（R137）。
    SignerEnrolled(Vec<SignerEnrollResult>),
    /// 本机的签名审批设备与是否接受软件密钥（R137）。
    Signers { signers: Vec<SignerInfo>, allow_software: bool },
    /// 见 [`CtlRequest::VaultListV2`]（R138）。
    VaultListV2(Vec<VaultEntryInfoV2>),
    /// 见 [`CtlRequest::SensorCapture`]（R141）。
    SensorCaptured { node: String, capture: HardwareCapture },
    /// 见 [`CtlRequest::SensorStatus`]（R141）。
    SensorStatus(SensorStatus),
    /// 见 [`CtlRequest::SensorHostPoll`]（R141）。
    SensorJobs(Vec<SensorJob>),
    /// 见 [`CtlRequest::PushStatus`]（R136）。
    PushStatus(PushStatus),
    /// 见 [`CtlRequest::PushWake`]（R136）：`known` 为假时这条推送不是本机发出的句柄（旧句柄或伪造），应忽略。
    PushWoken { known: bool, node: Option<String> },
    /// 见 [`CtlRequest::SpeedTest`]（R196）。
    #[cfg(not(target_arch = "wasm32"))]
    SpeedTest(SpeedTestReport),
    /// 见 [`CtlRequest::JobSubmit`] 等（R261）。
    Job(nexus_core_proto::job::Job),
    /// 见 [`CtlRequest::JobResult`]（R261）。
    JobResult { job: nexus_core_proto::job::Job, result: Option<Vec<u8>> },
    /// 见 [`CtlRequest::JobList`]（R261）。
    Jobs(Vec<nexus_core_proto::job::Job>),
    /// 见 [`CtlRequest::EnrollmentApproveStart`]（R274）。
    EnrollmentApproveStart { operation_id: String },
    /// 见 [`CtlRequest::EnrollmentApproveProgress`]（R274）。
    EnrollmentApproveStatus(EnrollmentApproveStatus),
    JobListPage(JobPage),
    /// 见 [`CtlRequest::LocalServiceRegistrationsV2`]（R300）。
    LocalServiceRegistrationsV2(Vec<LocalServiceRegistrationV2>),
    TaskAuthorityOwner(nexus_core_proto::task_authority::OwnerReply),
    TaskAuthorityTarget(nexus_core_proto::task_authority::TargetReply),
    TaskAuthorityOwnerV2 { root: PublicKey, authority: NodeId, reply: nexus_core_proto::task_authority::OwnerReply },
    TaskAuthorityOwnerContext { root: PublicKey, owner: NodeId, boot: [u8; 16], roster_generation: u64 },
}

/// 一次测速的结果（R196）。字节数不含每个方向的第一帧，时长从第一帧到结束帧。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpeedTestReport {
    pub device: String,
    pub path: Option<PathKind>,
    /// 开始前探测到的往返时间。
    pub rtt_ms: Option<u64>,
    pub down_bytes: u64,
    pub down_ms: u64,
    pub up_bytes: u64,
    pub up_ms: u64,
}

impl SpeedTestReport {
    pub fn down_mbps(&self) -> Option<f64> {
        mbps(self.down_bytes, self.down_ms)
    }

    pub fn up_mbps(&self) -> Option<f64> {
        mbps(self.up_bytes, self.up_ms)
    }
}

/// 字节数和毫秒数算出 Mbit/s；时长为 0 时不知道。
pub fn mbps(bytes: u64, ms: u64) -> Option<f64> {
    if ms > 0 {
        Some(bytes as f64 * 8.0 / (ms as f64 * 1000.0))
    } else {
        None
    }
}

/// 延迟与测速选哪台设备（R196）：在线、不是本机、有往返时间的设备里往返最小的；相同时按名字。
pub fn lowest_rtt_peer(entries: &[ListEntry]) -> Option<&ListEntry> {
    entries
        .iter()
        .filter(|e| !e.is_self && e.report.online && e.report.rtt_ms.is_some())
        .min_by(|a, b| a.report.rtt_ms.cmp(&b.report.rtt_ms).then_with(|| a.report.name.cmp(&b.report.name)))
}

/// 收件箱里的一台设备（本机控制通道，R140）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxDevice {
    pub node: String,
    pub digest: InboxDigest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentApproverResult {
    pub request_id: nexus_core_proto::enrollment::RequestId,
    pub roster_version: Option<u64>,
    pub delivered: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentApproverInbox {
    pub grant_id: nexus_core_proto::enrollment::GrantId,
    pub grant_expires_at: Timestamp,
    pub pending: Vec<EnrollmentApproverPending>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentApproverPending {
    pub request_id: nexus_core_proto::enrollment::RequestId,
    pub applicant: NodeId,
    pub device: String,
    pub platform: String,
    pub fingerprint: String,
    pub expires_at: Timestamp,
}

/// 一条应用 × 域名/地址段交叉规则及其应用此刻是否被本机接管（R150）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRouteInfo {
    pub rule: management::AppDomainRule,
    /// 本机此刻能识别并接管这个应用的流量（Linux 受管服务的入口在运行，或 Android 上按应用接管）。
    /// `false` 时规则已保存但不会命中任何连接。
    pub captured: bool,
}

/// DNS 解析探测里名字的分类（R155），与路由判定同源。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
// 控制通道用 postcard 编码：不用 `#[serde(tag)]`（内部标签需要自描述格式）。
#[serde(rename_all = "snake_case")]
pub enum DnsProbeKind {
    /// `<服务>.<设备>.internal`；`device_known`：设备在名册中。
    Service { service: String, device: String, device_known: bool },
    /// 两段式 `<设备>.internal`：设备地址（R159），只放行设备发布的端口组。
    DeviceOnly { device: String, device_known: bool },
    /// 其他以 `.internal` 结尾的写法。
    BadInternal,
    /// 不以 `.internal` 结尾的名字。
    Public,
}

/// 一次查询的回应码（R155）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsProbeRcode {
    Ok,
    Nxdomain,
    Servfail,
    Timeout,
    /// 其他回应码，或回应无法解析。
    Other,
}

/// 一种记录类型（A / AAAA）的探测结果（R155）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsProbeAnswer {
    pub rcode: DnsProbeRcode,
    pub addrs: Vec<core::net::IpAddr>,
    /// 地址都在 Nexus 网段里（临时地址，FakeIP）。没有地址时为假。
    pub fake_ip: bool,
}

/// DNS 解析探测的报告（R155）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsProbeReport {
    /// 归一化后的名字（小写、无末尾的点）。
    pub name: String,
    pub kind: DnsProbeKind,
    /// 完整节点是否启用；没有时不探测（A/AAAA 为 `Servfail`）。
    pub tun_enabled: bool,
    /// Nexus 网段（如 `198.18.0.0/16`）与名字服务地址。
    pub tun_net: Option<String>,
    pub dns_server: Option<core::net::Ipv4Addr>,
    pub full_capture: bool,
    /// DNS 规则（R105）的判定：`default` / `private_internal` / `allow:<id>` / `block_nxdomain:<id>` / `block_nodata:<id>` / `override:<id>`。
    pub dns_rule: String,
    /// 路由判定：`service` / `device`（R159）/ `bad_internal_name` / `rule:<序号从 1 开始>:<出站>` / `default:<出站>`。
    pub route: String,
    pub a: DnsProbeAnswer,
    pub aaaa: DnsProbeAnswer,
}

/// 生成的私有网络入网邀请报告（R122、R123）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentInviteReport {
    pub invite: String,
    pub network_id: String,
    pub discovery_url: Option<String>,
    pub expires_at: Timestamp,
}

/// 设备侧提交入网申请或查询自身状态的结果（R122）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentRequestReport {
    pub record: nexus_core_proto::enrollment::EnrollmentRecord,
    pub joined: bool,
    pub roster_version: Option<u64>,
    pub note: Option<String>,
}

/// 管理员侧待审批/历史入网队列与审计日志报告（R122）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentListReport {
    pub records: Vec<nexus_core_proto::enrollment::EnrollmentRecord>,
    pub audit: Vec<nexus_core_proto::enrollment::EnrollmentAuditEntry>,
    pub discovery_url: Option<String>,
    pub sync_error: Option<String>,
}

/// 管理员批准或拒绝一条入网申请的裁决报告（R122）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentDecisionReport {
    pub record: nexus_core_proto::enrollment::EnrollmentRecord,
    pub roster_version: Option<u64>,
    pub delivered: bool,
    pub delivery_error: Option<String>,
}

/// 一次带进度快照的入网批准操作状态（R274）。
/// 轮询到 `done == true` 后，`result` 或 `error` 至少有一个非空。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentApproveStatus {
    pub operation_id: String,
    pub phase: String,
    pub message: String,
    pub history: Vec<String>,
    pub done: bool,
    pub result: Option<EnrollmentDecisionReport>,
    pub error: Option<WireError>,
}

/// 发现服务状态与迁移结果报告（R123）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryConfigReport {
    pub discovery_url: Option<String>,
    pub pinned_ca_sha256: Option<String>,
    pub official_default_deployed: bool,
    pub revision: u64,
    pub published: bool,
    pub publish_error: Option<String>,
    pub peers_notified: u32,
    pub peers_unreachable: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusReport {
    /// 在线时是对端的自述；离线时只有本机已知的名字和标识。
    pub name: String,
    pub node_id: NodeId,
    pub info: Option<NodeInfo>,
    pub online: bool,
    pub rtt_ms: Option<u64>,
    pub path: Option<PathKind>,
    /// 这台设备在本机名册中的角色；不在名册中时为 `None`。
    pub role: Option<DeviceRole>,
    /// 节点自述的补充（R148）；离线、对方版本较旧或没回应时为 `None`。
    pub profile: Option<NodeProfile>,
    /// 本机上次与这台设备成功通信的时间（R193）；从没联系上过、或本机时为 `None`。
    /// 只由本机常驻程序填写，不进节点间协议。注意本机控制通道是 postcard 顺序编码：
    /// 命令行与常驻程序版本不一致时这条回应可能解码失败，升级后需重启常驻程序
    /// （同 R148 `profile`；`nexus doctor` 会指出版本不一致）。
    #[serde(default)]
    pub last_seen: Option<Timestamp>,
    /// R294：在线但探针超时、仍有活跃选中路径与近期接收增长（降级在线，不判离线）。
    #[serde(default)]
    pub degraded: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListEntry {
    pub report: StatusReport,
    pub is_self: bool,
}

/// 设备列表排序（R194）：本机第一、在线其次、离线最后。
/// 组内保持输入的稳定序（名册序），在线状态变化时只跨组移动，组内不引入抖动。
/// `nexus ls`、管理页设备列表共用这一处逻辑：常驻程序在源头排，
/// CLI 渲染时再排一次，旧版常驻程序返回的列表也同样有序。
pub fn sort_list_entries(entries: &mut [ListEntry]) {
    fn rank(e: &ListEntry) -> u8 {
        if e.is_self {
            0
        } else if e.report.online {
            1
        } else {
            2
        }
    }
    entries.sort_by_key(rank);
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitReport {
    pub name: String,
    pub node_id: NodeId,
    pub root: nexus_core_proto::PublicKey,
    /// 根密钥本身：管理设备丢了时用 `nexus recover` 在另一台设备上恢复（M6.2）。只显示这一次。
    pub recovery_code: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipReport {
    pub name: String,
    pub node_id: NodeId,
    pub roster_version: u64,
    /// 新名册已经送达的其他设备数。
    pub pushed: u32,
    /// 暂时没能送达的设备名；它们会在下次与任一已更新的设备通信时得到新名册。
    pub unreachable: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorReport {
    pub anchor: Option<String>,
    pub roster_version: u64,
    /// 设置时：新名册已经送达的其他设备数和暂时没能送达的设备名。查看时为 0 和空。
    pub pushed: u32,
    pub unreachable: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebEnrollReport {
    pub label: String,
    /// 在要用的设备上打开这个链接完成登记。
    pub url: String,
    pub expires_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebKeyInfo {
    pub label: String,
    pub rp_id: String,
    pub grants: Vec<String>,
    pub added_at: Timestamp,
}

/// 命令行打开控制会话时发送的第一条消息。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtlHello {
    /// 以这个 agent 的身份发出请求；`None` 表示以本机设备（用户本人）的身份。
    pub agent: Option<AgentCredential>,
    pub request: CtlRequest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentIssueReport {
    pub agent_id: nexus_core_proto::PublicKey,
    pub label: String,
    pub not_after: Timestamp,
    /// 凭据文本（`nxa1-` 开头），含 agent 的私钥。
    pub credential: String,
}

/// 管理设备记录的一个已签发的 agent。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInfo {
    pub agent_id: nexus_core_proto::PublicKey,
    pub label: String,
    pub issued_at: Timestamp,
    pub not_after: Timestamp,
    pub grants: Vec<String>,
    pub revoked: bool,
}

/// 一条审计记录，附上经由的设备在记录时的名字。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub event: AuditEvent,
    pub peer_name: String,
}

/// agent 凭据：管理设备签发的证书，加上 agent 自己的私钥。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentCredential {
    pub cert: SignedAgentCert,
    pub secret: [u8; 32],
}

const CREDENTIAL_PREFIX: &str = "nxa1-";

impl AgentCredential {
    pub fn encode(&self) -> String {
        let bytes = postcard::to_allocvec(self).expect("内存中的值总能编码");
        format!("{CREDENTIAL_PREFIX}{}", hex_encode(&bytes))
    }

    pub fn decode(s: &str) -> Option<Self> {
        let body = s.trim().strip_prefix(CREDENTIAL_PREFIX)?;
        postcard::from_bytes(&hex_decode(body)?).ok()
    }

    /// 文本看起来是一份凭据（而不是凭据文件的路径）。
    pub fn looks_like(s: &str) -> bool {
        s.trim_start().starts_with(CREDENTIAL_PREFIX)
    }
}

/// 加入码：新设备显示，管理设备输入。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinCode {
    pub node_id: NodeId,
    /// 一次性随机数。只有看到加入码的人才能让这台设备接受邀请。
    pub nonce: [u8; 16],
    /// 新设备建议的名字。
    pub name: String,
    /// 新设备的地址提示。
    pub addr: String,
}

const JOIN_CODE_PREFIX: &str = "nxj2-";

/// 长加入码的二进制形式（R63）：地址提示是十六进制时按字节存，不再编两次。
#[derive(Serialize, Deserialize)]
struct JoinCodeBytes {
    node_id: NodeId,
    nonce: [u8; 16],
    name: String,
    addr: HintBytes,
}

#[derive(Serialize, Deserialize)]
enum HintBytes {
    Hex(Vec<u8>),
    Text(String),
}

/// 末尾的校验：抄错一个字符时直接报格式不对，而不是去连一台不存在的设备。
const JOIN_CODE_CHECK: usize = 3;

fn join_check(bytes: &[u8]) -> [u8; JOIN_CODE_CHECK] {
    let h = nexus_core_proto::joincode::checksum(bytes);
    [h[0], h[1], h[2]]
}

impl JoinCode {
    /// 二进制形式，也是短加入码在碰头服务上存放的内容。
    pub fn to_bytes(&self) -> Vec<u8> {
        let addr = match hex_decode(&self.addr) {
            Some(b) if !self.addr.is_empty() && hex_encode(&b) == self.addr => HintBytes::Hex(b),
            _ => HintBytes::Text(self.addr.clone()),
        };
        let body = JoinCodeBytes { node_id: self.node_id, nonce: self.nonce, name: self.name.clone(), addr };
        let mut bytes = postcard::to_allocvec(&body).expect("内存中的值总能编码");
        let check = join_check(&bytes);
        bytes.extend_from_slice(&check);
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let (body, check) = bytes.split_at(bytes.len().checked_sub(JOIN_CODE_CHECK)?);
        if join_check(body) != check {
            return None;
        }
        let (b, rest): (JoinCodeBytes, _) = postcard::take_from_bytes(body).ok()?;
        if !rest.is_empty() {
            return None;
        }
        let addr = match b.addr {
            HintBytes::Hex(bytes) => hex_encode(&bytes),
            HintBytes::Text(t) => t,
        };
        Some(JoinCode { node_id: b.node_id, nonce: b.nonce, name: b.name, addr })
    }

    pub fn encode(&self) -> String {
        format!("{JOIN_CODE_PREFIX}{}", nexus_core_proto::joincode::base32_encode(&self.to_bytes()))
    }

    pub fn decode(s: &str) -> Option<Self> {
        let s = s.trim();
        let body = s.get(..JOIN_CODE_PREFIX.len()).filter(|p| p.eq_ignore_ascii_case(JOIN_CODE_PREFIX)).map(|_| &s[JOIN_CODE_PREFIX.len()..])?;
        Self::from_bytes(&nexus_core_proto::joincode::base32_decode(body)?)
    }

    /// 文本看起来是长加入码（而不是短加入码）。
    pub fn looks_like(s: &str) -> bool {
        s.trim().get(..4).is_some_and(|p| p.eq_ignore_ascii_case("nxj2") || p.eq_ignore_ascii_case("nxj1"))
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

#[derive(Debug, PartialEq, Eq)]
pub enum FrameError {
    TooLarge(usize),
    Malformed,
}

impl core::fmt::Display for FrameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FrameError::TooLarge(n) => write!(f, "帧长度 {n} 超过上限 {MAX_FRAME}"),
            FrameError::Malformed => f.write_str("帧内容无法解码"),
        }
    }
}

impl std::error::Error for FrameError {}

/// 把一条消息编码成一帧。
pub fn encode<T: Serialize>(msg: &T) -> Result<Vec<u8>, FrameError> {
    let body = postcard::to_allocvec(msg).map_err(|_| FrameError::Malformed)?;
    if body.len() > MAX_FRAME {
        return Err(FrameError::TooLarge(body.len()));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// 解析帧头，返回帧体长度。
pub fn body_len(header: [u8; 4]) -> Result<usize, FrameError> {
    let n = u32::from_le_bytes(header) as usize;
    if n > MAX_FRAME {
        return Err(FrameError::TooLarge(n));
    }
    Ok(n)
}

/// 解码帧体。
pub fn decode_body<T: DeserializeOwned>(body: &[u8]) -> Result<T, FrameError> {
    postcard::from_bytes(body).map_err(|_| FrameError::Malformed)
}

/// 增量解码器：可以分多次喂入字节。
///
/// 性能：取出一帧后不再从头部 `drain`（那是 O(剩余字节) 的搬移，缓冲里
/// 积压多帧时逐帧取会退化成二次方），而是记一个读游标。全部消费完时直接
/// 清空复用容量；积压未读时，正常取帧只在已消费量达到阈值且不小于未读量时
/// 压缩到缓冲区头部。追加字节若需要扩容，可提前压缩，但仍要求已消费量不小于
/// 未读量且能避免扩容。每次压缩拷贝的字节数不超过此前已消费的字节数，摊还成本为每字节 O(1)。
#[derive(Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
    /// `buf[..pos]` 已消费，实际数据从 `pos` 开始。
    pos: usize,
}

/// 已消费前缀达到这个长度（且不小于剩余未读量）时才压缩缓冲区。
const DECODER_COMPACT_THRESHOLD: usize = 64 * 1024;

impl FrameDecoder {
    pub fn push(&mut self, bytes: &[u8]) {
        // 追加空间不足时，只有压缩能避免扩容、且拷贝未读数据的成本
        // 不超过已消费前缀时才压缩。否则交错消费小帧和补充输入会反复搬移
        // 大量未读数据，破坏读游标的摊还成本。先减尾部空间，避免长度相加溢出。
        let deficit = bytes.len().saturating_sub(self.buf.capacity() - self.buf.len());
        if deficit > 0 && self.pos >= deficit && self.pos >= self.buf.len() - self.pos {
            self.compact();
        }
        self.buf.extend_from_slice(bytes);
    }

    /// 缓冲里有完整的一帧时取出并解码，否则返回 `None`。
    pub fn next_frame<T: DeserializeOwned>(&mut self) -> Result<Option<T>, FrameError> {
        let rest = &self.buf[self.pos..];
        if rest.len() < 4 {
            return Ok(None);
        }
        let n = body_len([rest[0], rest[1], rest[2], rest[3]])?;
        if rest.len() < 4 + n {
            return Ok(None);
        }
        let msg = decode_body(&rest[4..4 + n])?;
        self.pos += 4 + n;
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= DECODER_COMPACT_THRESHOLD && self.pos >= self.buf.len() - self.pos {
            self.compact();
        }
        Ok(Some(msg))
    }

    /// 把未读部分移到缓冲区头部，保留已分配的容量供后续喂入复用。
    fn compact(&mut self) {
        if self.pos == 0 {
            return;
        }
        self.buf.copy_within(self.pos.., 0);
        self.buf.truncate(self.buf.len() - self.pos);
        self.pos = 0;
    }
}

#[cfg(test)]
mod tests {
    /// covers: R414
    #[test]
    fn drive_list_net_local_wire_append_only() {
        assert_eq!(postcard::to_allocvec(&super::DriveRequest::List).unwrap(),vec![5]);
        assert_eq!(postcard::to_allocvec(&super::DriveRequest::ListNet).unwrap(),vec![27]);
        assert_eq!(postcard::to_allocvec(&super::DriveResponse::Workspaces(vec![])).unwrap(),vec![1,0]);
        let report=super::NetWorkspaceReport {local:vec![],workspaces:vec![],peers:vec![],roster_version:None,
            state:super::NetWorkspaceViewState::NotJoined,omitted_peers:0,omitted_local:0};
        let r=super::DriveResponse::NetWorkspaces(report);
        let bytes=postcard::to_allocvec(&r).unwrap();
        assert_eq!(bytes[0],21);
        assert_eq!(postcard::from_bytes::<super::DriveResponse>(&bytes).unwrap(),r);
    }

    use super::*;
    use nexus_core_proto::{NodeId, Timestamp};

    fn sample() -> Response {
        Response::NodeInfo(NodeInfo {
            node_id: NodeId([7; 32]),
            name: "home".into(),
            version: "0.0.1".into(),
            started_at: Timestamp(1_700_000_000_000),
            now: Timestamp(1_700_000_000_500),
            roster_version: Some(3),
        })
    }

    // covers: R193
    #[test]
    fn status_report_last_seen_mixed_ctl_versions_fail_loudly() {
        // 本机控制通道是 postcard 顺序编码：StatusReport 末尾加 last_seen 后，
        // 新旧命令行/常驻程序混跑时 List 回应解码失败（而不是悄悄错位出垃圾数据），
        // 升级后重启常驻程序即恢复；节点间协议未动。钉住这个实际行为。
        #[derive(Serialize)]
        struct LegacyStatusReport {
            name: String,
            node_id: NodeId,
            info: Option<NodeInfo>,
            online: bool,
            rtt_ms: Option<u64>,
            path: Option<PathKind>,
            role: Option<nexus_core_proto::roster::DeviceRole>,
            profile: Option<NodeProfile>,
        }
        #[derive(Serialize)]
        struct LegacyListEntry {
            report: LegacyStatusReport,
            is_self: bool,
        }
        // CtlResponse::List 的变体序号是 7（Status=0、Paths=1、Upgrade=2、Interfaces=3、
        // Init=4、JoinCode=5、Membership=6、List=7）；旧格式字节 = 序号 + 条目列表。
        let legacy_entries = vec![LegacyListEntry {
            report: LegacyStatusReport {
                name: "home".into(),
                node_id: NodeId([1; 32]),
                info: None,
                online: false,
                rtt_ms: None,
                path: None,
                role: None,
                profile: None,
            },
            is_self: false,
        }];
        let mut bytes = vec![7u8];
        bytes.extend(postcard::to_allocvec(&legacy_entries).unwrap());
        assert!(decode_body::<CtlResponse>(&bytes).is_err(), "旧格式 List 不应被新代码静默接受");
        // 同版本往返正常，last_seen 原样保留。
        let current = CtlResponse::List(vec![ListEntry {
            report: StatusReport {
                name: "home".into(),
                node_id: NodeId([1; 32]),
                info: None,
                online: false,
                rtt_ms: None,
                path: None,
                role: None,
                profile: None,
                last_seen: Some(Timestamp(42)),
                degraded: false,
            },
            is_self: false,
        }]);
        let frame = encode(&current).unwrap();
        let mut dec = FrameDecoder::default();
        dec.push(&frame);
        assert_eq!(dec.next_frame::<CtlResponse>().unwrap(), Some(current));
    }

    // covers: R194
    #[test]
    fn list_entries_sort_self_then_online_then_offline_stably() {
        let entry = |name: &str, is_self: bool, online: bool| ListEntry {
            report: StatusReport {
                name: name.into(),
                node_id: NodeId([name.as_bytes()[0]; 32]),
                info: None,
                online,
                rtt_ms: None,
                path: None,
                role: None,
                profile: None,
                last_seen: None,
                degraded: false,
            },
            is_self,
        };
        // 名册序输入：离线、在线、本机、离线、在线。
        let mut entries = vec![
            entry("away-1", false, false),
            entry("home", false, true),
            entry("laptop", true, true),
            entry("away-2", false, false),
            entry("office", false, true),
        ];
        sort_list_entries(&mut entries);
        let names: Vec<&str> = entries.iter().map(|e| e.report.name.as_str()).collect();
        // 本机第一、在线其次、离线最后；组内保持名册序。
        assert_eq!(names, ["laptop", "home", "office", "away-1", "away-2"]);
        // 本机报告离线（未入网等）时仍排第一。
        let mut entries = vec![entry("home", false, true), entry("laptop", true, false)];
        sort_list_entries(&mut entries);
        assert_eq!(entries[0].report.name, "laptop");
        // 已有序输入不变；空列表与单元素不 panic。
        sort_list_entries(&mut entries);
        assert_eq!(entries[0].report.name, "laptop");
        sort_list_entries(&mut []);
        let mut single = vec![entry("only", false, false)];
        sort_list_entries(&mut single);
        assert_eq!(single[0].report.name, "only");
    }

    #[test]
    fn frame_round_trip() {
        let frame = encode(&sample()).unwrap();
        let mut dec = FrameDecoder::default();
        dec.push(&frame);
        assert_eq!(dec.next_frame::<Response>().unwrap(), Some(sample()));
        assert_eq!(dec.next_frame::<Response>().unwrap(), None);
    }

    #[test]
    fn decoder_handles_byte_at_a_time_and_back_to_back_frames() {
        let mut bytes = encode(&sample()).unwrap();
        bytes.extend(encode(&RequestHeader::new(0, nexus_core_proto::authz::Principal::Device, &Request::NodeInfo)).unwrap());
        let mut dec = FrameDecoder::default();
        let mut got_first = false;
        let mut got_second = false;
        for b in bytes {
            dec.push(&[b]);
            if !got_first {
                got_first = dec.next_frame::<Response>().unwrap().is_some();
            } else if !got_second {
                got_second = dec.next_frame::<RequestHeader>().unwrap().is_some();
            }
        }
        assert!(got_first && got_second);
    }

    #[test]
    fn join_code_round_trip_and_rejects_garbage() {
        let code = JoinCode { node_id: NodeId([5; 32]), nonce: [6; 16], name: "home".into(), addr: "x".into() };
        let text = code.encode();
        assert!(text.starts_with("nxj2-"));
        assert_eq!(JoinCode::decode(&text), Some(code.clone()));
        assert_eq!(JoinCode::decode(&format!("  {text}\n")), Some(code.clone()));
        assert_eq!(JoinCode::decode(&text.to_uppercase()), Some(code));
        for bad in ["", "nxj2-", "nxj2-zz", "nxj2-abc", "xxxx-00", "nxj1-00", &text[..text.len() - 2]] {
            assert_eq!(JoinCode::decode(bad), None, "{bad:?}");
        }
    }

    /// FP-6.1-06：只有小写字母和数字；不超过旧格式的 60%；改一个字符要么解不开、要么内容不同。
    #[test]
    fn join_code_is_compact() {
        // 地址提示的样子和 iroh 驱动给的一样：一段十六进制（端点地址：身份、中继、两个直连地址）。
        let hint = hex_encode(&(0..110u8).collect::<Vec<_>>());
        let code = JoinCode { node_id: NodeId([0xab; 32]), nonce: [7; 16], name: "office-pc".into(), addr: hint.clone() };
        let text = code.encode();
        assert!(text[5..].bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()), "{text}");
        let old = format!("nxj1-{}", hex_encode(&postcard::to_allocvec(&code).unwrap()));
        assert!(text.len() * 10 <= old.len() * 6, "新 {} 个字符，旧 {} 个", text.len(), old.len());
        assert_eq!(JoinCode::decode(&text).unwrap().addr, hint);
        // 不是十六进制的提示（仿真里的主机名）原样保留。
        let sim = JoinCode { addr: "home".into(), ..code.clone() };
        assert_eq!(JoinCode::decode(&sim.encode()), Some(sim));
        for i in 5..text.len() {
            let mut b = text.clone().into_bytes();
            b[i] = if b[i] == b'a' { b'b' } else { b'a' };
            let changed = String::from_utf8(b).unwrap();
            assert_ne!(JoinCode::decode(&changed), Some(code.clone()), "改第 {i} 个字符");
        }
    }

    #[test]
    fn hex_round_trip() {
        let data: Vec<u8> = (0..=255).collect();
        assert_eq!(hex_decode(&hex_encode(&data)), Some(data));
        assert_eq!(hex_decode("0"), None);
        assert_eq!(hex_decode("g0"), None);
    }

    #[test]
    fn oversized_and_garbage_frames_are_errors_not_panics() {
        let mut dec = FrameDecoder::default();
        dec.push(&u32::MAX.to_le_bytes());
        assert!(matches!(dec.next_frame::<Response>(), Err(FrameError::TooLarge(_))));

        let mut dec = FrameDecoder::default();
        dec.push(&3u32.to_le_bytes());
        dec.push(&[0xff, 0xff, 0xff]);
        assert_eq!(dec.next_frame::<Response>(), Err(FrameError::Malformed));
    }

    // covers: R93
    #[test]
    fn share_record_status_and_precedence() {
        let make = |expires_at: u64, max_uses: Option<u32>, uses: u32, revoked: bool| ShareRecord {
            id: "abcd1234".into(),
            target: ShareTarget::Service { name: "web".into() },
            created_at: Timestamp(1000),
            expires_at: Timestamp(expires_at),
            max_uses,
            uses,
            revoked,
        };

        let active = make(2000, Some(3), 1, false);
        assert!(!active.is_expired(Timestamp(1999)));
        assert_eq!(active.status_at(Timestamp(1999)), ShareStatus::Active);
        assert_eq!(ShareStatus::Active.as_str(), "active");

        assert!(active.is_expired(Timestamp(2000)));
        assert_eq!(active.status_at(Timestamp(2000)), ShareStatus::Expired);
        assert_eq!(ShareStatus::Expired.as_str(), "expired");

        let exhausted = make(2000, Some(2), 2, false);
        assert!(!exhausted.is_expired(Timestamp(1500)));
        assert_eq!(exhausted.status_at(Timestamp(1500)), ShareStatus::Exhausted);
        assert_eq!(ShareStatus::Exhausted.as_str(), "exhausted");

        let unlimited = make(2000, None, 999, false);
        assert_eq!(unlimited.status_at(Timestamp(1500)), ShareStatus::Active);

        let revoked_only = make(2000, Some(3), 0, true);
        assert!(!revoked_only.is_expired(Timestamp(1500)));
        assert_eq!(revoked_only.status_at(Timestamp(1500)), ShareStatus::Revoked);
        assert_eq!(ShareStatus::Revoked.as_str(), "revoked");

        let expired_and_exhausted = make(2000, Some(1), 1, false);
        assert!(expired_and_exhausted.is_expired(Timestamp(2000)));
        assert_eq!(expired_and_exhausted.status_at(Timestamp(2000)), ShareStatus::Expired);

        let revoked_and_expired = make(2000, Some(1), 0, true);
        assert!(revoked_and_expired.is_expired(Timestamp(2500)));
        assert_eq!(revoked_and_expired.status_at(Timestamp(2500)), ShareStatus::Revoked);

        let revoked_expired_exhausted = make(2000, Some(1), 1, true);
        assert!(revoked_expired_exhausted.is_expired(Timestamp(2500)));
        assert_eq!(revoked_expired_exhausted.status_at(Timestamp(2500)), ShareStatus::Revoked);
    }

    #[test]
    fn enrollment_ctl_messages_round_trip() {
        let requests = vec![
            CtlRequest::EnrollmentInvite { ttl_secs: Some(3600), discovery_url: Some("http://127.0.0.1:8080".into()) },
            CtlRequest::EnrollmentRequest {
                invite: "nxi1-test".into(),
                name: Some("pixel".into()),
                platform: Some("android".into()),
                discovery_url: None,
            },
            CtlRequest::EnrollmentStatus { request_id: Some("00112233445566778899aabbccddeeff".into()) },
            CtlRequest::EnrollmentList,
            CtlRequest::EnrollmentApprove { request_id: "00112233445566778899aabbccddeeff".into(), name: Some("phone".into()) },
            CtlRequest::EnrollmentApproveStart { request_id: "00112233445566778899aabbccddeeff".into(), name: Some("phone".into()) },
            CtlRequest::EnrollmentApproveProgress { operation_id: "a".repeat(32) },
            CtlRequest::EnrollmentReject { request_id: "00112233445566778899aabbccddeeff".into(), reason: Some("unknown".into()) },
            CtlRequest::EnrollmentRevoke { device: "phone".into(), reason: Some("lost".into()) },
            CtlRequest::DiscoveryStatus,
            CtlRequest::DiscoveryMigrate {
                url: "https://disc.example.com".into(),
                pinned_ca_sha256: Some("a".repeat(64)),
            },
        ];
        for req in requests {
            let frame = encode(&req).unwrap();
            let mut dec = FrameDecoder::default();
            dec.push(&frame);
            assert_eq!(dec.next_frame::<CtlRequest>().unwrap(), Some(req));
        }

        let resp = CtlResponse::DiscoveryConfig(DiscoveryConfigReport {
            discovery_url: Some("https://disc.example.com".into()),
            pinned_ca_sha256: Some("a".repeat(64)),
            official_default_deployed: false,
            revision: 2,
            published: true,
            publish_error: None,
            peers_notified: 1,
            peers_unreachable: vec!["offline-peer".into()],
        });
        let frame = encode(&resp).unwrap();
        let mut dec = FrameDecoder::default();
        dec.push(&frame);
        assert_eq!(dec.next_frame::<CtlResponse>().unwrap(), Some(resp));
    }

    #[test]
    fn frame_decoder_streams_many_frames_and_partial_reads() {
        // 一次喂入大量帧、逐帧取出（读游标路径），再按单字节喂入（部分帧续接），
        // 结果必须与整块输入一致。
        let msgs: Vec<CtlResponse> = (0..200u32)
            .map(|i| CtlResponse::PipeData(format!("tick-{i}").into_bytes()))
            .collect();
        let mut all = Vec::new();
        for m in &msgs {
            all.extend(encode(m).unwrap());
        }
        let mut dec = FrameDecoder::default();
        dec.push(&all);
        let mut got = Vec::new();
        while let Some(m) = dec.next_frame::<CtlResponse>().unwrap() {
            got.push(m);
        }
        assert_eq!(got, msgs);
        // 全部消费完后缓冲被清空（容量保留复用），不留已消费前缀。
        assert_eq!(dec.pos, 0);
        assert!(dec.buf.is_empty());

        // 逐字节喂入：不完整帧头/帧体跨多次 push 仍能正确续接。
        let mut dec = FrameDecoder::default();
        let mut got = Vec::new();
        for b in &all {
            dec.push(&[*b]);
            while let Some(m) = dec.next_frame::<CtlResponse>().unwrap() {
                got.push(m);
            }
        }
        assert_eq!(got, msgs);
        assert_eq!(dec.pos, 0);
        assert!(dec.buf.is_empty());
    }

    #[test]
    fn frame_decoder_refill_does_not_compact_large_unread_backlog() {
        let message = CtlResponse::PipeData(b"x".to_vec());
        let frame = encode(&message).unwrap();
        let mut dec = FrameDecoder {
            buf: Vec::with_capacity(4 * DECODER_COMPACT_THRESHOLD),
            pos: 0,
        };
        let capacity = dec.buf.capacity();
        let rounds = 16;
        // Use the actual allocator capacity, not an assumption about its rounding.
        // The last byte can end mid-frame; refills continue the same byte stream.
        let stream: Vec<u8> = frame
            .iter()
            .copied()
            .cycle()
            .take(capacity + rounds * frame.len())
            .collect();
        dec.push(&stream[..capacity]);
        assert_eq!(dec.buf.len(), dec.buf.capacity());
        for i in 0..rounds {
            assert_eq!(
                dec.next_frame::<CtlResponse>().unwrap(),
                Some(message.clone())
            );
            let cursor = (i + 1) * frame.len();
            assert!(cursor < DECODER_COMPACT_THRESHOLD);
            assert!(cursor < dec.buf.len() - cursor);
            dec.push(&stream[capacity + i * frame.len()..capacity + cursor]);
            // In particular the first refill has no tail room. Old push compacted
            // a nearly full buffer after consuming a single small frame.
            assert_eq!(
                dec.pos, cursor,
                "small refill must not copy a large backlog"
            );
        }
        // Full frames remain in order, and a final partial frame is still pending.
        let remaining = capacity / frame.len();
        for _ in 0..remaining {
            assert_eq!(
                dec.next_frame::<CtlResponse>().unwrap(),
                Some(message.clone())
            );
        }
        assert_eq!(dec.next_frame::<CtlResponse>().unwrap(), None);
        assert_eq!(dec.buf.len() - dec.pos, capacity % frame.len());
    }

    #[test]
    fn frame_decoder_compacts_across_threshold() {
        // 一次积压远超压缩阈值的多帧再逐帧取：已消费量达到阈值且不小于剩余
        // 未读量时应压缩，内部缓冲随之收缩到只剩未读部分，而不是保留陈旧前缀。
        let big: Vec<CtlResponse> = (0..40u32)
            .map(|i| CtlResponse::PipeData((format!("{:0<8}", i).as_str().repeat(512)).into_bytes()))
            .collect();
        let mut all = Vec::new();
        for m in &big {
            all.extend(encode(m).unwrap());
        }
        assert!(all.len() > 2 * DECODER_COMPACT_THRESHOLD);
        let mut dec = FrameDecoder::default();
        dec.push(&all);
        let mut got = Vec::new();
        // 取走一半（已消费 > 64KiB 且恰好等于剩余未读）时压缩必然已发生：
        // 游标归零，内部缓冲只剩未读的一半。
        for _ in 0..20 {
            got.push(dec.next_frame::<CtlResponse>().unwrap().unwrap());
        }
        assert_eq!(dec.pos, 0);
        assert_eq!(dec.buf.len(), all.len() / 2);
        while let Some(x) = dec.next_frame::<CtlResponse>().unwrap() {
            got.push(x);
        }
        assert_eq!(got, big);
        assert_eq!(dec.pos, 0);
        assert!(dec.buf.is_empty());

        // 交错喂取（隔几帧才取）同样正确，且不靠压缩也能保持缓冲有界。
        let mut dec = FrameDecoder::default();
        let mut got = Vec::new();
        for (i, m) in big.iter().enumerate() {
            dec.push(&encode(m).unwrap());
            if i % 7 != 6 {
                continue;
            }
            while let Some(x) = dec.next_frame::<CtlResponse>().unwrap() {
                got.push(x);
            }
        }
        while let Some(x) = dec.next_frame::<CtlResponse>().unwrap() {
            got.push(x);
        }
        assert_eq!(got, big);
        assert_eq!(dec.pos, 0);
        assert!(dec.buf.is_empty());
    }
}
