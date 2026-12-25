//! 连通性韧性（R126–R134）：连接配置的同步、中继与碰头服务候选池、Peer Transit、可达性通告和诊断。
//!
//! 节点间只新增一种请求 [`crate::Request::Connectivity`] 和一种回应 [`crate::Response::Connectivity`]（协议 19.11），
//! 本机控制通道新增 [`crate::CtlRequest::Connectivity`]。

use nexus_core_proto::connectivity::{
    RelayScope, SignedConnectivityConfig, SignedReachability, SignedTransitCapability, TransitLimits,
};
use nexus_core_proto::{NodeId, Timestamp};
use serde::{Deserialize, Serialize};

/// 节点间的连通性请求。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectivityRequest {
    /// 推送根签名的连接配置：只靠签名证明自己（R126）。
    ConfigPush { config: SignedConnectivityConfig },
    /// 拉取对方持有的连接配置（R126）。
    ConfigSync,
    /// 管理设备请求成员中继临时准入两个探测端点，做一次真实转发探测（R128、R129）。
    RelayProbeAdmit { relay_id: String, keys: Vec<NodeId>, ttl_ms: u64 },
    /// 请求对方作为转接节点，经它连到 `target`（R132）。
    TransitDial { target: NodeId, ttl_ms: u64 },
    /// 可达性通告（R133）：给出目标时只回与目标相关的条目；不给时是完整通告，只对管理诊断权限开放。
    Reachability { target: Option<NodeId> },
    /// 读取对方的连通性诊断（R134），只对管理诊断权限开放。
    Diagnostics,
    /// 新设备经 LAN Gateway 入网（R135）：在加入协议上交给网关。`code` 是长加入码；
    /// `short` 是短加入码在碰头服务上的位置和密文，由网关代为发布。
    GatewayJoin { code: String, short: Option<([u8; 32], Vec<u8>)> },
    /// 网关告诉管理设备：这台新设备的加入请求在本网关等着（R135）。
    JoinPending { node: NodeId },
    /// 管理设备批准后，请网关把邀请转交给经它入网的新设备（R135）。邀请本身照旧由新设备验证。
    JoinForward { target: NodeId, nonce: [u8; 16], roster: nexus_core_proto::roster::SignedRoster, addrs: Vec<(NodeId, String)> },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectivityResponse {
    Config(Option<SignedConnectivityConfig>),
    ProbeAdmitted { until: Timestamp },
    TransitGranted { capability: SignedTransitCapability },
    Reachability(Option<SignedReachability>),
    Diagnostics(Box<ConnectivityDiagnostics>),
    /// 网关收下了新设备的加入请求；`short_code_error` 是代发短码失败的原因。
    GatewayAccepted { short_code_error: Option<String> },
}

/// 本机控制通道的连通性命令。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectivityCtl {
    /// 探测并把中继加入候选池（管理设备，R126、R128）。
    RelayAdd(RelayAddSpec),
    RelayRm { id: String },
    RelayList,
    /// 探测一个候选（标识）或任意地址（R128）。
    RelayProbe { target: String },
    RendezvousAdd(RendezvousAddSpec),
    RendezvousRm { id: String },
    RendezvousList,
    RendezvousProbe { target: String },
    TransitStatus,
    /// 本机打开转接服务（R132）。
    TransitEnable { limits: TransitLimits },
    TransitDisable,
    /// 管理设备修改网络的转接策略（R132）。
    TransitPolicy { requests_allowed: Option<bool>, servers: Option<TransitServersSpec>, deny: Vec<String>, undeny: Vec<String> },
    /// 经某台设备转接到另一台设备（R132）；`via` 为空时自动选共同邻居。
    TransitConnect { target: String, via: Option<String> },
    /// 连通性诊断（R134）：`node` 为空时是本机，否则经管理通道读远端。
    Doctor { node: Option<String> },
    /// 最近的连通性事件（R134）。
    Events { limit: u32 },
    /// 可达性矩阵（R133）：只有管理设备可以读全部。
    Reachability,
    /// 本机的网关票据（R135）：新设备用 `nexus join --via <票据>` 经本机入网。
    GatewayTicket,
    /// 打开或关闭本机的 LAN Gateway（R135）。回应是 [`ConnectivityCtlResponse::GatewayTicket`]。
    GatewaySet { on: bool },
    /// 经网关入网（R135），`via` 是网关票据。回应是 [`crate::CtlResponse::JoinCode`]。
    JoinVia { via: String },
    /// 本机成员中继的准入统计（R266，F6③）：`relay ls` 的补充。
    MemberRelayStatus,
    /// R291：公共中继后备开关与当前参与情况的诊断补充（仅 CLI/doctor 使用）。
    PublicRelayFallbackStatus,
}

/// 命令行给出的转接服务授权：设备用名字。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransitServersSpec {
    Disabled,
    AnyMember,
    Listed(Vec<String>),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayAddSpec {
    pub url: String,
    pub id: Option<String>,
    pub region: Option<String>,
    pub scope: RelayScope,
    pub lan_prefix: Option<String>,
    pub insecure: bool,
    pub priority: u8,
    /// 提供它的设备（名字）；`--serve-relay` 的成员中继。
    pub served_by: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RendezvousAddSpec {
    pub url: String,
    pub id: Option<String>,
    pub region: Option<String>,
    pub insecure: bool,
    pub priority: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectivityCtlResponse {
    Relays(Vec<RelayStatusInfo>),
    Rendezvous(Vec<RendezvousStatusInfo>),
    Probe(ProbeReport),
    /// 连接配置变了：新的 revision 和下发结果。`probe` 是入池前的探测。
    Changed { revision: u64, pushed: u32, unreachable: Vec<String>, probe: Option<ProbeReport> },
    Transit(TransitReport),
    TransitConnected { target: String, via: String, path: String },
    Doctor(Box<ConnectivityDiagnostics>),
    Events(Vec<ConnectivityEvent>),
    Reachability(Vec<ReachabilityView>),
    GatewayTicket { ticket: String, enabled: bool, name: String },
    /// 本机成员中继准入统计（R266）。
    MemberRelay(MemberRelayAdmission),
    /// R291：公共中继后备状态与统一告知文案。
    PublicRelayFallback(PublicRelayFallbackStatus),
}

/// R291：公共后备中继诊断（开关、公共 URL 数与原因；文案与 Android/CLI 同源）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicRelayFallbackStatus {
    pub enabled: bool,
    pub public_urls: usize,
    pub configured_public_urls: Vec<String>,
    pub active_public_urls: Vec<String>,
    pub own_candidates: usize,
    pub own_all_failed: bool,
    pub public_took_over: bool,
    pub all_unavailable: bool,
    pub notice: String,
}

/// 一个探测步骤（TCP/TLS 握手、中继分配、真实转发、发布、查询）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeStep {
    pub name: String,
    pub ok: bool,
    pub elapsed_ms: Option<u32>,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeReport {
    /// `relay` 或 `rendezvous`。
    pub kind: String,
    pub target: String,
    pub url: String,
    pub ok: bool,
    pub steps: Vec<ProbeStep>,
    /// 真实转发的往返时间。
    pub rtt_ms: Option<u32>,
    pub at: Timestamp,
}

/// 一个中继候选的配置和运行时状态。状态严格区分：已配置、已探测、可拨号、当前活跃（home）和最近失败。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayStatusInfo {
    pub id: String,
    pub url: String,
    pub region: Option<String>,
    pub scope: RelayScope,
    pub insecure: bool,
    pub priority: u8,
    /// `config`（签名连接配置）、`cli`（daemon --relay）或 `anchor`（名册锚点）。
    pub source: String,
    pub served_by: Option<String>,
    /// 本机是否把它放进了 RelayMap（LAN 候选只在本机处于该网段时）。
    pub dialable: bool,
    /// 不可拨号的原因。
    pub excluded: Option<String>,
    pub home: bool,
    pub connected: bool,
    pub last_error: Option<String>,
    pub last_probe: Option<ProbeReport>,
}

/// 本机成员中继（`daemon --serve-relay`）的准入统计（R266 / 现场问题 F6③）。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRelayAdmission {
    /// 本机是否正在提供成员中继（`--serve-relay`）。
    pub serving: bool,
    /// 累计拒绝的连接次数（名册外设备或超过每台设备连接上限）。
    pub denied: u64,
    /// 最近一次被拒的端点与原因，例如 `abcd1234：不是本网络名册里的设备：成员中继不提供匿名转发`。
    pub last_denied: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RendezvousStatusInfo {
    pub id: String,
    pub url: String,
    pub region: Option<String>,
    pub priority: u8,
    pub insecure: bool,
    pub source: String,
    pub last_ok: Option<Timestamp>,
    pub last_error: Option<String>,
    pub last_error_at: Option<Timestamp>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitSessionInfo {
    pub requester: String,
    pub target: String,
    pub started_at: Timestamp,
    pub expires_at: Timestamp,
    pub bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitReport {
    /// 本机打开了转接服务。
    pub local_enabled: bool,
    pub limits: TransitLimits,
    /// 管理策略授权本机承担转接。
    pub admin_authorized: bool,
    /// 网络允许成员发起转接。
    pub requests_allowed: bool,
    pub active: Vec<TransitSessionInfo>,
    pub denied: u64,
    pub last_denial: Option<String>,
    /// R296：软上限满时排队等待的请求数（0 表示无排队）。
    #[serde(default)]
    pub queued: u32,
}

/// 到一台设备的连通性和有证据支持的归因。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerConnectivity {
    pub name: String,
    pub online: bool,
    /// `direct`、`relay`、`transit` 或空（没有活跃连接）。
    pub active_path: Option<String>,
    pub path_count: u32,
    pub rtt_ms: Option<u32>,
    /// 归因：ok、local_network、rendezvous_unreachable、relay_unreachable、direct_failed、
    /// transit_unauthorized、peer_unresponsive、unknown。
    pub verdict: String,
    pub evidence: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectivityDiagnostics {
    pub node: String,
    pub at: Timestamp,
    pub interfaces: Vec<String>,
    pub relays: Vec<RelayStatusInfo>,
    pub rendezvous: Vec<RendezvousStatusInfo>,
    pub transit: TransitReport,
    pub peers: Vec<PeerConnectivity>,
    pub events: Vec<ConnectivityEvent>,
    pub config_revision: Option<u64>,
}

/// 结构化的连通性事件（R134）：relay.candidate.unhealthy、relay.home.changed、rendezvous.unreachable、
/// rendezvous.recovered、transit.requested、transit.established、transit.denied、path.changed 等。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectivityEvent {
    pub at: Timestamp,
    pub kind: String,
    /// 相关的设备。
    pub node: Option<String>,
    /// direct、relay、transit。
    pub path: Option<String>,
    /// 候选标识或地址。
    pub candidate: Option<String>,
    pub result: String,
    pub detail: Option<String>,
}

/// 可达性矩阵的一行：`publisher` 当前到 `target` 有活跃连接。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReachabilityView {
    pub publisher: String,
    pub target: String,
    pub path: String,
    pub rtt_ms: Option<u32>,
    pub transit_available: bool,
    pub observed_at: Timestamp,
    pub expires_at: Timestamp,
}
