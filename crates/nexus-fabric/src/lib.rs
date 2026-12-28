//! 接缝：运行时接触网络的唯一入口。
//!
//! 对上层只暴露三样东西：互不阻塞的双向流、（以后的）数据报、已验证的对端身份。
//! 真实实现在 M1.2 的 `nexus-fabric-iroh`，仿真实现在 `nexus-fabric-sim`。
#![forbid(unsafe_code)]

pub mod diag;

use nexus_core_proto::{NodeId, PathKind};
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::future::Future;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// IP 是否是「只能在本机到达 / 外部 peer 不可达」的地址（R269）：
/// loopback（含 IPv4-mapped IPv6 `::ffff:127.0.0.1`）或 unspecified 监听地址
/// （`0.0.0.0`、`::` 及其 IPv4-mapped 形式）。
fn ip_is_local_only(ip: std::net::IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    match ip {
        std::net::IpAddr::V4(_) => false,
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified()),
    }
}

/// 判断中继地址是否是本机不可被外部设备到达的地址（R269）：host 为 `localhost`、
/// loopback（`127.0.0.0/8`、`::1`、IPv4-mapped IPv6 回环）或 unspecified 监听地址
/// （`0.0.0.0`、`::`，SUGGESTION-1：作为中继 host 对端同样不可达，与回环同等排除）。
///
/// 这类中继只能被本机到达：把它选为 home relay 后，外部设备无法经该地址连到本机。
/// 因此传输层在存在非本机候选时不把它放进 home 优先集合；判定集中在这里，
/// 由 `nexus-fabric-iroh` 选 home、`relay ls` 与 `nexus doctor` 展示共用。
/// 未加方括号的 IPv6 literal 不是合法 URL authority（`RelayUrl` 上游已拒绝），
/// 不会进入候选集，这里不为其做额外解析。
pub fn relay_url_is_loopback(url: &str) -> bool {
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    if scheme.is_empty() {
        return false;
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit_once('@').map(|(_, host)| host).unwrap_or(authority);
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let host = host.trim_end_matches('.');
    host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::IpAddr>().is_ok_and(ip_is_local_only)
}

/// 连接上承载的协议。真实传输里对应不同的 ALPN。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Proto {
    /// 名册内设备之间的调用。
    Rpc,
    /// 加入流程：管理设备向等待加入的设备发出邀请。
    Join,
    /// 网页节点：登记通行密钥、网页登录。对端是浏览器，不在名册里。
    Web,
}

impl Proto {
    pub const ALL: [Proto; 3] = [Proto::Rpc, Proto::Join, Proto::Web];

    pub fn alpn(self) -> &'static [u8] {
        match self {
            Proto::Rpc => b"nexus/rpc/5",
            Proto::Join => b"nexus/join/5",
            Proto::Web => b"nexus/web/4",
        }
    }

    pub fn from_alpn(alpn: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.alpn() == alpn)
    }
}

/// A transport-owned path sample for management diagnostics. Generation identifiers
/// are only for local rate computation; they do not enter the remote wire response.
#[derive(Clone, Debug)]
pub struct ManagedTransportPath {
    pub path: nexus_wire::PathInfo,
    pub generation: Option<(u64, String)>,
    /// Only the transport may tell us that this path is selected for application data.
    pub selected: Option<bool>,
}

/// 一个带优先级的中继候选（R191）：数值越小越优先。home relay 只在未被隔离的
/// 候选中数值最小的那一档里选；同档多个时按测得的延迟选（R182 的优先集合机制）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayChoice {
    pub url: String,
    pub priority: u8,
}

impl RelayChoice {
    pub fn new(url: impl Into<String>, priority: u8) -> Self {
        Self { url: url.into(), priority }
    }
}

/// 一个中继候选在本机的运行时状态（R127）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayRuntime {
    pub url: String,
    /// 当前 home relay。
    pub home: bool,
    pub connected: bool,
    pub last_error: Option<String>,
    /// 是否也是启动参数/锚点中继（`use_relay`，优先级 0，R191）。同一地址同时在
    /// 连接配置池里时，实际档位由这一来源决定，显示须以它为准，不能只看配置优先级。
    pub fixed: bool,
    /// 传输层实际生效的优先级（R191）：双来源时取数值最小的那条；不在自有候选
    /// 集合里（如只有 home 状态的公共中继）时为 `None`。
    pub priority: Option<u8>,
    /// 公共后备中继（`--relay default` 混用展开的）：只作后备，不进自有优先集。
    pub fallback: bool,
}

/// 一次探测的结果（R128、R130）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EndpointProbe {
    pub ok: bool,
    pub steps: Vec<nexus_wire::connectivity::ProbeStep>,
    pub rtt_ms: Option<u32>,
}

/// 一个碰头服务在本机的运行时状态（R130）：距上次成功/失败的毫秒数。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RendezvousRuntime {
    pub url: String,
    pub ok_ago_ms: Option<u64>,
    pub error: Option<(u64, String)>,
}

/// 本机作为转接节点的一条转接（R132）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitRuntime {
    pub requester: NodeId,
    pub target: NodeId,
    pub age_ms: u64,
    pub ttl_left_ms: u64,
    pub bytes: u64,
}

/// 传输层观察到的连通性事件（R134），由运行时取走、补上时间后记录。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FabricEvent {
    pub kind: &'static str,
    pub node: Option<NodeId>,
    pub path: Option<&'static str>,
    pub candidate: Option<String>,
    pub result: &'static str,
    pub detail: Option<String>,
}

pub trait Transport {
    type Conn: Connection;

    /// Budget for one short-code rendezvous operation on this transport.
    fn rendezvous_timeout(&self, default: std::time::Duration) -> std::time::Duration {
        self.egress_timeout(default)
    }

    /// Budget for one outbound HTTP operation (discovery, push, rendezvous).
    /// 经出站代理时 CONNECT+TLS 可能几秒，外层超时必须随之放大（R197），
    /// 否则内层预算再大也会被外层截断。
    fn egress_timeout(&self, default: std::time::Duration) -> std::time::Duration {
        default
    }

    fn node_id(&self) -> NodeId;
    /// 本节点当前的地址提示，别的节点拿到后可以用来拨号。内容只有同类传输能解释。
    fn local_hint(&self) -> String;
    /// 记住某个节点的地址提示。无法解释的提示被忽略。
    fn add_hint(&self, node: NodeId, hint: &str);
    /// 按节点标识拨号。
    fn connect(&self, to: NodeId, proto: Proto) -> impl Future<Output = io::Result<Self::Conn>>;
    /// 等待下一个进入的连接。
    fn accept(&self) -> impl Future<Output = io::Result<(Self::Conn, Proto)>>;
    /// 改用 `url` 这个中继（网络的锚点）：之后经它可达，地址提示里也带上它。
    /// 与启动参数指定的中继一样优先级为 0（R191）。不使用中继的传输（仿真）忽略。
    fn use_relay(&self, url: &str) -> impl Future<Output = io::Result<()>> {
        let _ = url;
        std::future::ready(Ok(()))
    }
    /// 对方在这条（它连过来的）连接上推来了名册：它多半刚启动（M7.2）。之后到它的请求都走这条连接，
    /// 本机原来缓存的、到它的连接关掉：那条连着对方已经不在的旧进程，上面的流要尽快报错、重新连。
    fn peer_announced(&self, conn: &Self::Conn) {
        let _ = conn;
    }
    /// `conn` 已经断开，且本机到 `peer` 的缓存连接已被更新的活跃连接取代（例如对方刚重启并连回来）。
    /// 只在这种情况下，尚未收到回应的请求可以安全地在新连接上重发一次。
    fn connection_replaced(&self, peer: NodeId, conn: &Self::Conn) -> bool {
        let _ = (peer, conn);
        false
    }
    /// 淘汰到 `peer` 的缓存连接，但只在缓存仍是 `conn` 这一条时（R253）。
    /// 请求在缓存连接上超时/失败后调用：这条连接可能已是僵尸（路径黑洞但
    /// 尚未被 QUIC 空闲超时关闭），继续复用会让后续探针反复离线。
    /// 只影响后续取连接，不主动关闭连接本身——其他并发请求在它上面的
    /// 在途流不受影响。返回是否真的淘汰了。
    fn evict_connection(&self, peer: NodeId, conn: &Self::Conn) -> bool {
        let _ = (peer, conn);
        false
    }
    /// 淘汰到 `peer` 的当前缓存连接（不指定是哪一条，R253）。
    /// 探针整体超时、拿不到具体连接时调用，让下一次探针重新拨号，
    /// 而不是继续复用可能已僵尸的缓存。返回是否真的淘汰了。
    fn evict_cached_connection(&self, peer: NodeId) -> bool {
        let _ = peer;
        false
    }
    /// R294：到 `node` 的当前选中路径已接收字节数（没有活跃选中路径时 None）。
    /// 运行时在 peer 探针超时时用它判断「选中路径仍活跃、rx 在增长」的 degraded 状态。
    fn peer_rx_bytes(&self, _node: NodeId) -> Option<u64> {
        None
    }
    /// R296：承担方软上限排队数（默认 0）。
    fn transit_queued(&self) -> u32 {
        0
    }
    /// R296：路径质量恢复/主动回收时撤下到 `target` 的转接候选地址与端点会话。
    fn transit_release(&self, _target: NodeId) {}
    /// 到 `node` 的连接现在的路径（M5.1）。没有连接时为空；不区分路径的传输（仿真）给出一条。
    fn paths(&self, node: NodeId) -> Vec<nexus_wire::PathInfo> {
        let _ = node;
        Vec::new()
    }
    fn managed_paths(&self, node: NodeId) -> Vec<ManagedTransportPath> {
        self.paths(node)
            .into_iter()
            .map(|path| ManagedTransportPath { path, generation: None, selected: None })
            .collect()
    }
    /// The only advertised addresses use relays whose exact URLs have a recorded failure.
    /// With incomplete observations, return false and let the caller report a generic connection failure.
    fn known_relay_unavailable(&self, _node: NodeId) -> bool {
        false
    }
    /// 是否知道本机的网络接口（M5.2）。仿真不知道。
    fn has_interfaces(&self) -> bool {
        false
    }
    /// 重新查看本机的网络接口，按 `overrides`（接口名 → 是否计费）和自动识别决定哪些计费，并让传输按此调度。
    fn interfaces(&self, overrides: &std::collections::BTreeMap<String, bool>) -> Vec<nexus_wire::IfaceInfo> {
        let _ = overrides;
        Vec::new()
    }
    /// 碰头服务（短加入码，M6.1）：把 `data` 放在 `seed` 对应的位置（用它派生的签名密钥签名）。
    /// 空的 `data` 让之前放的失效。没有碰头服务时返回 `Unsupported`，原因在错误信息里。
    fn rendezvous_put(&self, seed: [u8; 32], data: Vec<u8>) -> impl Future<Output = io::Result<()>> {
        let _ = (seed, data);
        std::future::ready(Err(io::Error::new(io::ErrorKind::Unsupported, "这个传输没有碰头服务")))
    }
    /// 取回 `seed` 对应位置上的数据；没有或已失效时为 None。
    fn rendezvous_get(&self, seed: [u8; 32]) -> impl Future<Output = io::Result<Option<Vec<u8>>>> {
        let _ = seed;
        std::future::ready(Err(io::Error::new(io::ErrorKind::Unsupported, "这个传输没有碰头服务")))
    }
    /// 发现服务（R122/R123）：发布已签名的私有网络碰头记录。
    fn discovery_publish_record(
        &self,
        provider_url: &str,
        record: &nexus_core_proto::enrollment::SignedNetworkRendezvousRecord,
        auth: &nexus_core_proto::enrollment::SignedDiscoveryAuth,
    ) -> impl Future<Output = io::Result<()>> {
        let _ = (provider_url, record, auth);
        std::future::ready(Err(io::Error::new(io::ErrorKind::Unsupported, "这个传输没有发现服务客户端")))
    }
    /// 发现服务（R122/R123）：按 network_id 解析私有网络碰头记录。
    fn discovery_resolve_record(
        &self,
        provider_url: &str,
        network_id: nexus_core_proto::PublicKey,
    ) -> impl Future<Output = io::Result<Option<nexus_core_proto::enrollment::SignedNetworkRendezvousRecord>>> {
        let _ = (provider_url, network_id);
        std::future::ready(Err(io::Error::new(io::ErrorKind::Unsupported, "这个传输没有发现服务客户端")))
    }
    /// 发现服务（R122/R123）：设备提交已签名的入网申请（返回 true 表示新建，false 表示幂等重复）。
    fn discovery_submit_request(
        &self,
        provider_url: &str,
        request: &nexus_core_proto::enrollment::SignedEnrollmentRequest,
    ) -> impl Future<Output = io::Result<bool>> {
        let _ = (provider_url, request);
        std::future::ready(Err(io::Error::new(io::ErrorKind::Unsupported, "这个传输没有发现服务客户端")))
    }
    /// 发现服务（R122/R123）：管理员拉取待审批入网申请。
    fn discovery_poll_requests(
        &self,
        provider_url: &str,
        network_id: nexus_core_proto::PublicKey,
        auth: &nexus_core_proto::enrollment::SignedDiscoveryAuth,
    ) -> impl Future<Output = io::Result<Vec<nexus_core_proto::enrollment::SignedEnrollmentRequest>>> {
        let _ = (provider_url, network_id, auth);
        std::future::ready(Err(io::Error::new(io::ErrorKind::Unsupported, "这个传输没有发现服务客户端")))
    }
    /// 发现服务（R122/R123）：管理员投递已签名的审批/拒绝裁决。
    fn discovery_deliver_decision(
        &self,
        provider_url: &str,
        decision: &nexus_core_proto::enrollment::SignedEnrollmentDecision,
        auth: &nexus_core_proto::enrollment::SignedDiscoveryAuth,
    ) -> impl Future<Output = io::Result<()>> {
        let _ = (provider_url, decision, auth);
        std::future::ready(Err(io::Error::new(io::ErrorKind::Unsupported, "这个传输没有发现服务客户端")))
    }
    /// 发现服务（R122/R123）：申请设备轮询自己的入网裁决。
    /// 已登记但未裁决返回 `Ok(None)`，服务丢失申请时返回 `io::ErrorKind::NotFound`，
    /// 申请设备可以重投同一份签名请求。
    fn discovery_poll_decision(
        &self,
        provider_url: &str,
        network_id: nexus_core_proto::PublicKey,
        request_id: nexus_core_proto::enrollment::RequestId,
        auth: &nexus_core_proto::enrollment::SignedDiscoveryAuth,
    ) -> impl Future<Output = io::Result<Option<nexus_core_proto::enrollment::SignedEnrollmentDecision>>> {
        let _ = (provider_url, network_id, request_id, auth);
        std::future::ready(Err(io::Error::new(io::ErrorKind::Unsupported, "这个传输没有发现服务客户端")))
    }
    /// 推送唤醒（R136）：向 UnifiedPush 推送地址 POST 一段不透明的唤醒内容，返回 HTTP 状态码。
    /// 只带 `TTL`、`Urgency: high` 和内容类型，不带 User-Agent 或任何本机信息。不支持的传输返回 `Unsupported`。
    /// `headers` 是另加的请求头（网页推送 R173 的 `Content-Encoding: aes128gcm` 与 `Authorization: vapid …`），
    /// UnifiedPush 唤醒时为空。
    fn push_post(&self, endpoint: &str, headers: Vec<(String, String)>, body: Vec<u8>) -> impl Future<Output = io::Result<u16>> {
        let _ = (endpoint, headers, body);
        std::future::ready(Err(io::Error::new(io::ErrorKind::Unsupported, "这个传输不能发推送")))
    }
    /// 中继候选池（R127、R191）：全部可拨号中继，各带优先级（数值越小越优先）。
    /// 之后本机在未被隔离的最低优先级数值档里选 home relay、故障时自动重选到下一档，
    /// 地址提示里带上全部候选。启动参数与锚点中继（`use_relay`）的优先级为 0。
    /// 不使用中继的传输（仿真）忽略。
    fn set_relays(&self, relays: &[RelayChoice]) -> impl Future<Output = io::Result<()>> {
        let _ = relays;
        std::future::ready(Ok(()))
    }
    /// 本机各中继的运行时状态。
    fn relay_runtime(&self) -> Vec<RelayRuntime> {
        Vec::new()
    }
    /// R291：公共中继后备开关当前是否开启（默认 on，可 CLI/env/Android 显式关闭）。
    fn public_relay_fallback_enabled(&self) -> bool {
        true
    }
    /// R291：生效的公共后备中继 URL 列表（规范化后的唯一来源）。
    fn public_relay_fallback_urls(&self) -> Vec<String> {
        Vec::new()
    }
    /// 本机成员中继（`--serve-relay`）的准入统计（R266，F6③）。不提供成员中继的传输为零值。
    fn member_relay_admission(&self) -> nexus_wire::connectivity::MemberRelayAdmission {
        nexus_wire::connectivity::MemberRelayAdmission::default()
    }
    /// 探测中继（R128）：TCP/TLS 握手、两个临时端点经它分配和一次真实转发往返。
    /// `probe_seeds` 是两个临时端点的私钥（成员中继要先准入它们）。
    fn probe_relay(&self, url: &str, probe_seeds: [[u8; 32]; 2]) -> impl Future<Output = EndpointProbe> {
        let _ = (url, probe_seeds);
        std::future::ready(EndpointProbe { ok: false, steps: Vec::new(), rtt_ms: None })
    }
    /// 碰头服务候选池（R130）：短加入码发布到全部，查询任意一个返回有效记录即可。
    fn set_rendezvous(&self, urls: &[String]) -> io::Result<()> {
        let _ = urls;
        Ok(())
    }
    fn rendezvous_runtime(&self) -> Vec<RendezvousRuntime> {
        Vec::new()
    }
    /// 探测碰头服务（R130）：发布一条临时记录再查回来。
    fn probe_rendezvous(&self, url: &str, seed: [u8; 32]) -> impl Future<Output = EndpointProbe> {
        let _ = (url, seed);
        std::future::ready(EndpointProbe { ok: false, steps: Vec::new(), rtt_ms: None })
    }
    /// 名册里的设备（R129、R132）：成员中继只准入它们，转接只在它们之间进行。
    fn set_members(&self, members: &[NodeId]) {
        let _ = members;
    }
    /// 成员中继临时准入探测端点（R128），`ttl_ms` 后失效。
    fn admit_probe(&self, keys: &[NodeId], ttl_ms: u64) {
        let _ = (keys, ttl_ms);
    }
    /// 本机转接服务的开关和资源上限（R132）。
    fn transit_serve(&self, on: bool, limits: nexus_core_proto::connectivity::TransitLimits) {
        let _ = (on, limits);
    }
    /// 授权 `requester` 经本机转接到 `target`，`ttl_ms` 后失效（R132）。超出资源上限时拒绝。
    fn transit_authorize(&self, requester: NodeId, target: NodeId, ttl_ms: u64) -> io::Result<()> {
        let _ = (requester, target, ttl_ms);
        Err(io::Error::new(io::ErrorKind::Unsupported, "这个传输不支持转接"))
    }
    fn transit_sessions(&self) -> Vec<TransitRuntime> {
        Vec::new()
    }
    /// 发起方：经 `via` 转接到 `target`（R132）。之后到 `target` 的连接多一条经 `via` 的路径。
    fn transit_route(&self, target: NodeId, via: NodeId) -> impl Future<Output = io::Result<()>> {
        let _ = (target, via);
        std::future::ready(Err(io::Error::new(io::ErrorKind::Unsupported, "这个传输不支持转接")))
    }
    /// 经 `via` 到 `target` 的转接 UDP 数据面已打通（R183/R188）：自动转接据此优先选能走 UDP 的转接节点。
    fn transit_udp_ready(&self, target: NodeId, via: NodeId) -> bool {
        let _ = (target, via);
        false
    }
    /// 当前有活跃连接的设备和它们的实际路径（R133）：(设备, direct/relay/transit, RTT 毫秒)。
    fn active_peers(&self) -> Vec<(NodeId, &'static str, Option<u32>)> {
        Vec::new()
    }
    /// 取走传输层记下的连通性事件（R134）。
    fn take_events(&self) -> Vec<FabricEvent> {
        Vec::new()
    }
}

pub trait Connection {
    type Stream: AsyncRead + AsyncWrite + Unpin;

    /// 对端的节点标识。实现必须保证它已经过传输层验证。
    fn remote(&self) -> NodeId;
    /// 这条连接当前使用的路径类型，未知时为 `None`。
    fn path_kind(&self) -> Option<PathKind>;
    /// Snapshot of the path selected by this connection. The ID is scoped to this
    /// connection and may be absent where the transport cannot attribute it.
    fn selected_path(&self) -> (Option<PathKind>, Option<String>) {
        (self.path_kind(), None)
    }
    /// Optional process-local diagnostics for an exec stream; no payload or protocol changes.
    fn trace_exec_connection(&self, _direction: &'static str) {}
    fn open_bi(&self) -> impl Future<Output = io::Result<Self::Stream>>;
    /// 对端关闭连接后返回 `Ok(None)`。
    fn accept_bi(&self) -> impl Future<Output = io::Result<Option<Self::Stream>>>;
    /// Explicit, per-stream abort support for dedicated Workspace HTTP tunnels; never used for generic EOF.
    fn supports_stream_abort() -> bool { false }
    /// Abort both directions. Only call when supports_stream_abort() is true.
    fn abort_stream(_stream: &mut Self::Stream) {}
    /// 设置流在这一端的发送优先级，越大越先发（同一条连接上）。不支持的传输忽略。
    fn set_priority(&self, stream: &mut Self::Stream, priority: i32) {
        let _ = (stream, priority);
    }
}

/// 在流上写一帧。
pub async fn write_msg<W: AsyncWrite + Unpin, T: Serialize>(w: &mut W, msg: &T) -> io::Result<()> {
    let frame = nexus_wire::encode(msg).map_err(invalid)?;
    w.write_all(&frame).await?;
    w.flush().await
}

/// 从流上读一帧。
pub async fn read_msg<R: AsyncRead + Unpin, T: DeserializeOwned>(r: &mut R) -> io::Result<T> {
    let mut header = [0u8; 4];
    r.read_exact(&mut header).await?;
    let n = nexus_wire::body_len(header).map_err(invalid)?;
    let mut body = vec![0u8; n];
    r.read_exact(&mut body).await?;
    nexus_wire::decode_body(&body).map_err(invalid)
}

/// 写一个回应（装进信封，M7.1）。
pub async fn write_response<W: AsyncWrite + Unpin>(w: &mut W, response: &nexus_wire::Response) -> io::Result<()> {
    write_msg(w, &nexus_wire::ResponseEnvelope::new(response)).await
}

/// 读一个回应：对方版本较新、本机不认识它的回应时，得到说明版本的错误回应。
pub async fn read_response<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<nexus_wire::Response> {
    Ok(read_msg::<_, nexus_wire::ResponseEnvelope>(r).await?.open())
}

fn invalid(e: nexus_wire::FrameError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

/// 可以安全地放进 `select!` 的帧读取器：被取消时不会丢掉已经读到一半的帧。
pub struct FrameReader<R> {
    inner: R,
    decoder: nexus_wire::FrameDecoder,
    buf: Vec<u8>,
    eof: bool,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub fn new(inner: R) -> Self {
        Self { inner, decoder: nexus_wire::FrameDecoder::default(), buf: vec![0; 64 * 1024], eof: false }
    }

    /// 下一帧。对方正常结束且没有残留数据时返回 `Ok(None)`。
    pub async fn next<T: DeserializeOwned>(&mut self) -> io::Result<Option<T>> {
        loop {
            if let Some(msg) = self.decoder.next_frame().map_err(invalid)? {
                return Ok(Some(msg));
            }
            if self.eof {
                return Ok(None);
            }
            let n = self.inner.read(&mut self.buf).await?;
            if n == 0 {
                self.eof = true;
            } else {
                self.decoder.push(&self.buf[..n]);
            }
        }
    }

    /// 读到对方的结束标记为止，最多等两秒。
    pub async fn drain(&mut self) {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while !self.eof {
                match self.inner.read(&mut self.buf).await {
                    Ok(0) | Err(_) => self.eof = true,
                    Ok(_) => {}
                }
            }
        })
        .await;
    }
}
