//! 运行时：把纯逻辑接到 `Transport` 和 `System` 两个接缝上。
//!
//! 本 crate 不直接引用任何具体的传输或系统实现，也不自行创建任务：
//! 所有并发都在 `Node::run` 这一个 future 里完成，因此同一份代码既能跑在
//! 真实的异步运行时上，也能跑在单线程的仿真里。
#![forbid(unsafe_code)]

use futures_util::future::join_all;
use futures_util::stream::{FuturesUnordered, StreamExt};
use nexus_core_proto::joincode::{self, ShortCode};
use nexus_core_proto::authz::{
    self, Action, AgentCert, Assertion, AuditEvent, Context, DenyReason, Grant, Outcome, Principal, ReplayGuard, WebSession,
};
use nexus_core_proto::path::{CapabilityPattern, ResourcePattern};
use nexus_core_proto::roster::{RevokedAgent, WebKey};
use nexus_core_proto::webauthn::{login_challenge, verify_assertion, P256Key, WebAuthnAssertion};
use nexus_core_proto::path::{valid_segment, Capability, ResourcePath};
use nexus_core_proto::roster::{accept_update, verify_root_rotation, Device, DeviceRole, RootRotation, Roster, SignedRootRotation, SignedRoster};
use nexus_core_proto::{NodeId, NodeInfo, PublicKey, SecretKey, Timestamp};
use nexus_fabric::{read_msg, read_response, write_msg, write_response, Connection, FrameReader, Proto, Transport};
use nexus_net_core::http::{self, BadRequest, ProxyRequest};
use nexus_net_core::diag::{FailureClass, FlowEvent, FlowRing};
use nexus_net_core::dns_policy::{self, DnsDecision, DnsRule, DnsRuleTable};
use nexus_net_core::http_rewrite::{self, HttpRewriteOutcome, HttpRule, HttpRuleTable};
use nexus_net_core::route::{self, Decision, Outbound, Rule};
use nexus_net_core::fakeip::FakePool;
use nexus_net_core::{dns, sniff, socks5, Entry, Host, RouteTable, Target, SERVICE_SUFFIX};
use nexus_sys::{Cmd, Proc, ProcEvent, Pty, PtyEvent, System};
use nexus_term_proto::{Action as TermAction, ClientId, Event as TermEvent, Session as TermSession, DEFAULT_WINDOW};
use nexus_wire::{
    hex_encode, AddrHints, AgentCredential, AnchorReport, NewCredential, WebDevice, WebEnrollReport, WebKeyInfo, AgentInfo, AgentIssueReport, AuditRecord, ClientMsg, CtlRequest, CtlResponse, ErrorCode, ExecEvent, ExecResult, ExecSpec, InitReport,
    Input, JoinCode, SessionFrame, ListEntry, MembershipReport, Request, RequestHeader, Response, ServiceInfo, SessionIncarnation, SessionInfo, Size, StatusReport,
    RouteExplanation, WireError, WIRE_VERSION,
};
mod approval;
mod connectivity;
mod datagrams;
mod drive;
mod enrollment;
mod enrollment_approver;
mod adaptive;
mod exit_policy;
mod managed_observations;
mod management_publications;
pub mod node_management;
mod flow_diagnostics;
mod host_labels;
mod jobs;
mod task_authority_store;
pub mod task_authority;
pub use host_labels::RouteSource;
mod managed_policy;
pub use managed_policy::{
    managed_android_capture, managed_android_capture_plan, reset_managed_android_capture,
};
use flow_diagnostics::{FlowObservations, FlowTrace, SelectedPath};
use nexus_wire::flow::{FlowOutcome, FlowProtocol};
mod proxy_udp;
mod question;
mod sensor;
mod peer_health;
mod push_wake;
mod web_push;
mod web_push_crypto;
mod inbox;
pub mod port_groups;
mod recovery;
mod recovery_shares;
mod service_health;
mod share;
mod speed_test;
mod transit_auto;
mod vault;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::rc::Rc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

/// 常驻程序一侧的控制会话：向命令行发送回应，接收命令行的输入。
pub struct CtlServer {
    pub tx: mpsc::Sender<CtlResponse>,
    pub rx: mpsc::Receiver<Input>,
}

/// 命令行一侧的控制会话。
pub struct CtlClient {
    pub tx: mpsc::Sender<Input>,
    pub rx: mpsc::Receiver<CtlResponse>,
}

/// 一次本机控制调用：请求、以谁的身份（`None` 为本机设备），以及这次会话常驻程序一侧的通道。
pub type CtlCall = (CtlRequest, Option<AgentCredential>, CtlServer);

/// 建立一对控制会话通道。通道有界：命令行读得慢时，输出会一路反压到远端进程。
pub fn ctl_session(req: CtlRequest, agent: Option<AgentCredential>) -> (CtlCall, CtlClient) {
    let (resp_tx, resp_rx) = mpsc::channel(16);
    let (in_tx, in_rx) = mpsc::channel(16);
    ((req, agent, CtlServer { tx: resp_tx, rx: in_rx }), CtlClient { tx: in_tx, rx: resp_rx })
}

/// 收到请求后怎么处理：直接回应，或者进入流式的执行或终端会话。
enum Dispatch {
    Reply(Response),
    Exec(ExecSpec),
    Session { name: String, create: bool, size: Size, binding: SessionBinding, guard: Option<Box<SessionGuard>> },
    Pipe { addr: std::net::SocketAddr, name: String },
    Datagram { addr: std::net::SocketAddr, name: String },
    ServiceHealth { peer: NodeId, name: String },
    /// `minor` 是请求方的协议次版本：能力声明里新的字段只发给认识它的管理节点（R150）。
    Managed { peer: NodeId, request: nexus_wire::management::ManagedRequest, minor: u16 },
    /// 要联网才能回答的连通性请求（经网关入网，R135）。
    ConnectivityAsync { peer: NodeId, request: nexus_wire::connectivity::ConnectivityRequest },
    EnrollmentApproverInbox { peer: NodeId },
    EnrollmentApproverDecide {
        peer: NodeId,
        vote: Box<nexus_core_proto::enrollment_approver::SignedEnrollmentApproverVote>,
    },
    Exit { target: Target },
    ExitDatagram { target: Target },
    DriveGet { hashes: Vec<[u8; 32]> },
    DrivePush { ws: String, head: [u8; 32], count: u32 },
    /// 测速（R196）：已拿到本机的测速占位。
    SpeedTest { duration: Duration, slot: speed_test::SpeedSlot },
    WebEnroll { token: [u8; 16], credential: NewCredential },
    ShareSession { name: String, size: Size, token: [u8; 16], expires_at: Timestamp },
    /// 访客经临时分享连原始 TCP 服务（R160、R161）：撤销或到期时断开，只读时过滤 VNC 输入。
    SharePipe { addr: std::net::SocketAddr, name: String, token: [u8; 16], expires_at: Timestamp, view_only: bool },
    /// 手机传感器（R141）：按本地设置与按次审批处理，可能要等本人裁决和 App 采集。
    Sensor { peer: NodeId, principal: Box<Principal>, kind: nexus_wire::HardwareKind, max_ms: u32 },
    /// 命中 `ask` 授权（M12.1）：等本人裁决之后再继续处理这个请求。
    Ask { peer: NodeId, header: Box<RequestHeader>, body: Box<Request>, action: Action },
}

/// 终端连接的主体：名册变化时重新判定，凭据到期时断开。
struct SessionGuard {
    peer: NodeId,
    principal: Principal,
    action: Action,
    not_after: Option<Timestamp>,
}

impl SessionGuard {
    fn new(peer: NodeId, principal: Principal, action: Action) -> Self {
        let not_after = match &principal {
            Principal::Device => None,
            Principal::Agent { cert, .. } => Some(cert.cert.not_after),
            Principal::Web { session } => Some(session.session.not_after),
        };
        Self { peer, principal, action, not_after }
    }

    fn allowed(&self, roster: &Roster, me: NodeId, now: Timestamp) -> bool {
        if roster.device(me).is_none() {
            return false;
        }
        if let Principal::Agent { cert, .. } = &self.principal {
            // 初始请求的签名、nonce 和时间已验证；长期连接复查证书和当前授权，
            // 不把原断言的五分钟签署容差误当成会话有效期。
            roster.device(self.peer).is_some()
                && cert.validate(roster, now).is_ok()
                && cert.cert.grants.iter().any(|g| g.allows(&self.action))
        } else {
            // 经审批连上的会话（M12.1）：凭据仍然有效、ask 授权仍在时保持连接；撤销或过期时断开。
            matches!(
                authz::decide(&Context { roster, me, now }, self.peer, &self.principal, &self.action).outcome,
                Outcome::Allow | Outcome::Ask
            )
        }
    }
}

/// 一次等待浏览器完成的通行密钥登记。
struct PendingWebEnroll {
    label: String,
    grants: Vec<Grant>,
    rp_id: String,
    expires_at: Timestamp,
}

/// 网页登录默认的权限：所有设备的终端会话和状态查看。
const DEFAULT_WEB_GRANTS: [&str; 2] = ["term.session.*@**", "node.info@**"];
/// 名册里没有锚点、也没有指定页面时，登记链接指向的页面。
pub const DEFAULT_WEB_PAGE: &str = "https://bewith.link";

/// 发给一个终端会话任务的命令。
enum SessCmd {
    Attach { client: ClientId, size: Size, tx: mpsc::UnboundedSender<ClientMsg> },
    Event(TermEvent),
    Kill,
}

#[derive(Clone, Copy)]
enum SessionBinding {
    Legacy,
    Verified(Option<SessionIncarnation>),
}

impl SessionBinding {
    fn expected(self) -> Option<SessionIncarnation> {
        match self {
            Self::Legacy => None,
            Self::Verified(expected) => expected,
        }
    }
}

/// 节点上一个终端会话的句柄。会话本身由一个独立的任务驱动。
struct SessionHandle {
    cmd: mpsc::UnboundedSender<SessCmd>,
    incarnation: SessionIncarnation,
    created_at: Timestamp,
    /// 建立这个会话的 agent（R140 收件箱）；本人、网页登录建立的或重启后接管的为 `None`。
    agent: Option<(nexus_core_proto::PublicKey, String)>,
    clients: Rc<Cell<u32>>,
    size: Rc<Cell<Size>>,
}

/// 请 `run` 启动的一个新会话任务。
struct NewSession<P> {
    name: String,
    incarnation: SessionIncarnation,
    pty: P,
    size: Size,
    cmds: mpsc::UnboundedReceiver<SessCmd>,
    clients: Rc<Cell<u32>>,
    current_size: Rc<Cell<Size>>,
}

/// 一个运行中的会话：状态机，以及连着它的客户端。
struct LiveSession {
    term: TermSession,
    clients: BTreeMap<ClientId, mpsc::UnboundedSender<ClientMsg>>,
    client_count: Rc<Cell<u32>>,
    current_size: Rc<Cell<Size>>,
}

impl LiveSession {
    /// 把事件交给状态机，执行它给出的动作。发不出去的客户端视为已经离开。
    fn apply<P: Pty>(&mut self, pty: &mut P, event: TermEvent) {
        let mut queue = vec![event];
        while let Some(event) = queue.pop() {
            for action in self.term.handle(event) {
                match action {
                    TermAction::Send { client, msg } => {
                        let gone = self.clients.get(&client).is_none_or(|tx| tx.send(msg).is_err());
                        if gone && self.clients.remove(&client).is_some() {
                            queue.push(TermEvent::Detach { client });
                        }
                    }
                    TermAction::WritePty(bytes) => pty.write(bytes),
                    TermAction::ResizePty(size) => pty.resize(size),
                }
            }
        }
        self.client_count.set(self.term.client_count() as u32);
        self.current_size.set(self.term.size());
    }

    fn command<P: Pty>(&mut self, pty: &mut P, cmd: SessCmd) {
        match cmd {
            SessCmd::Attach { client, size, tx } => {
                self.clients.insert(client, tx);
                self.apply(pty, TermEvent::Attach { client, size });
            }
            SessCmd::Event(event) => {
                if let TermEvent::Detach { client } = &event {
                    self.clients.remove(client);
                }
                self.apply(pty, event);
            }
            SessCmd::Kill => pty.kill(),
        }
    }
}

/// 终端会话流上两端发送心跳的间隔。
const HEARTBEAT: Duration = Duration::from_secs(5);
/// 这么久收不到对方的任何消息，就认为连接已经失效。写入卡住这么久也一样。
const PEER_SILENT: Duration = Duration::from_secs(15);

/// 会话里的程序结束后，等落后的客户端追上最终屏幕的最长时间。
const SESSION_LINGER: Duration = Duration::from_secs(10);

/// 入口接不到出口的原因。
enum ProxyFail {
    /// 路由规则不允许。
    Rejected,
    /// 出口或上游代理不允许。
    Denied(String),
    /// 服务或主机不可达。
    Unreachable(String),
    /// 本机无法解析目标或上游代理的地址。
    Dns(String),
    /// 直连时对方拒绝。
    Refused(String),
}

impl std::fmt::Display for ProxyFail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected => f.write_str("路由规则拒绝访问"),
            Self::Denied(why) | Self::Unreachable(why) | Self::Refused(why) | Self::Dns(why) => f.write_str(why),
        }
    }
}

/// 入口接到的出口。
enum Upstream<A, B> {
    Tcp(A),
    Remote(B),
}

impl<A: AsyncRead + AsyncWrite + Unpin, B: AsyncRead + AsyncWrite + Unpin> Upstream<A, B> {
    /// 先把已经读到的 `first` 送过去，然后双向转发，直到两个方向都结束。
    async fn splice(self, client: ProxyStream, first: Vec<u8>) -> io::Result<()> {
        async fn go<U: AsyncRead + AsyncWrite + Unpin>(mut client: ProxyStream, mut up: U, first: Vec<u8>) -> io::Result<()> {
            if !first.is_empty() {
                up.write_all(&first).await?;
            }
            tokio::io::copy_bidirectional(&mut client, &mut up).await.map(|_| ())
        }
        match self {
            Upstream::Tcp(a) => go(client, a, first).await,
            Upstream::Remote(b) => go(client, b, first).await,
        }
    }
}

/// 出口设备自己的本机地址：回环、未指定、链路本地（含云主机元数据地址 169.254.169.254），
/// 以及 `own`（本机网卡上的地址）。
fn is_own_address(ip: &std::net::IpAddr, own: &[std::net::IpAddr]) -> bool {
    let ip = match ip {
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map(std::net::IpAddr::V4).unwrap_or(*ip),
        v4 => *v4,
    };
    let link_local = match ip {
        std::net::IpAddr::V4(v4) => v4.is_link_local(),
        std::net::IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
    };
    ip.is_loopback() || ip.is_unspecified() || link_local || own.contains(&ip)
}

/// 再读一些到 `buf` 末尾；连接结束或出错时返回 false。
async fn fill<R: AsyncRead + Unpin + ?Sized>(r: &mut R, buf: &mut Vec<u8>) -> bool {
    let mut chunk = [0u8; 4096];
    match r.read(&mut chunk).await {
        Ok(0) | Err(_) => false,
        Ok(n) => {
            buf.extend_from_slice(&chunk[..n]);
            true
        }
    }
}

/// 打开远端执行失败的原因。
enum OpenError {
    StaleRoster,
    Remote(WireError),
    Io(io::Error),
}

// Only scoped hedged HTTP uses abort=true. Generic and serial opens preserve
// normal stream Drop/FIN semantics. A partially written request or pending
// response can otherwise outlive cancellation of the opening future.
struct OpeningServiceStream<C: Connection> {
    stream: Option<C::Stream>,
    abort: bool,
}
impl<C: Connection> OpeningServiceStream<C> {
    fn new(stream: C::Stream, abort: bool) -> Self { Self { stream: Some(stream), abort } }
    fn stream_mut(&mut self) -> &mut C::Stream { self.stream.as_mut().expect("opening stream") }
    fn finish(mut self) -> C::Stream { self.stream.take().expect("opening stream") }
}
impl<C: Connection> Drop for OpeningServiceStream<C> {
    fn drop(&mut self) {
        if self.abort {
            if let Some(stream) = self.stream.as_mut() { C::abort_stream(stream); }
        }
    }
}

// Typed HTTP clients send bytes only after CtlResponse::Ok. Any input
// (including Cancel) or channel EOF before ACK abandons the attempt.
// Biased selection avoids even polling the open for an abandoned request.
// This cannot undo a remote TCP dial already sent.
async fn before_workspace_http_ack<T>(
    server: &mut CtlServer, open: impl std::future::Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        _ = server.rx.recv() => None,
        result = open => Some(result),
    }
}

/// R270 / F12②: 把打开执行通道的失败归类成 wire 错误。
/// 连接超时（5 秒内没建立通道，命令尚未开始）单独标 `ConnectTimeout`，
/// 与命令启动后超过 `--timeout` 未返回的 `ExecResult.timed_out` 区分开。
fn exec_open_error(name: &str, e: OpenError) -> WireError {
    match e {
        OpenError::StaleRoster => internal("对方的名册始终比本机旧"),
        OpenError::Remote(e) => e,
        OpenError::Io(e) if e.kind() == io::ErrorKind::TimedOut => err(
            ErrorCode::ConnectTimeout,
            format!("连接 {name} 超时（{} 秒内未建立执行通道，命令尚未开始执行）；检查网络或中继、稍后重试", REQUEST_TIMEOUT.as_secs()),
        ),
        OpenError::Io(e) => err(ErrorCode::Unreachable, format!("连不上 {name}：{e}")),
    }
}

/// 等待对端响应的上限。
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// 发出请求之后等回应的时限：agent 的请求可能在对方挂起等待审批（M12.1），放宽到审批超时的上限。
fn reply_wait(agent: Option<&AgentCredential>) -> Duration {
    match agent {
        Some(_) => REQUEST_TIMEOUT + Duration::from_millis(nexus_core_proto::approval::MAX_TIMEOUT_MS),
        None => REQUEST_TIMEOUT,
    }
}
/// 加入码的有效期。
pub const JOIN_CODE_TTL_MS: u64 = 10 * 60 * 1000;
/// 换出新码后，上一个加入码仍被接受的宽限期。
/// 界面换码、命令行加入和应用重启都会发起加入，交错时管理设备手里拿着的可能正是刚被换下的码；
/// 没有宽限的话，批准会在途中被「加入码不匹配」拒绝（2026-11-29 实测：点「换一个加入码」后批准新码失败）。
pub const JOIN_CODE_GRACE_MS: u64 = 60 * 1000;

const KEY_DEVICE: &str = "device_key";
const KEY_ROOT_PUB: &str = "root_pub";
const KEY_ROOT_KEY: &str = "root_key";
const KEY_ROSTER: &str = "roster";
const KEY_ROTATIONS: &str = "root-rotations-v1";
const KEY_ADDRS: &str = "addrs";
const KEY_AGENTS: &str = "agents";
const KEY_SERVICES: &str = "services";
const KEY_ROUTES: &str = "routes";
const KEY_ROUTES_LKG: &str = "routes_lkg";
/// 未命中显式路由规则时的默认公网出站（R142）；缺省为直连。
const KEY_DEFAULT_OUTBOUND: &str = "default-outbound-v1";
const KEY_UNIFIED_ROUTES: &str = "unified-routes-v1";
const KEY_DNS_RULES: &str = "dns_rules";
const KEY_HTTP_RULES: &str = "http_rules";
const KEY_EXIT: &str = "exit";
/// 用户对网络接口是否计费的设置（M5.2）：接口名 → 是否计费。
const KEY_METERED: &str = "metered-v1";
/// 每台对端上次与本机成功通信的时间（R193）：`Vec<(NodeId, Timestamp)>`。
const KEY_LAST_SEEN: &str = "last-seen-v1";
/// 最后在线时间最多多久落盘一次：显示只到分钟粒度，不必每次通信都写盘。
const LAST_SEEN_PERSIST_EVERY_MS: u64 = 60_000;
/// 多长时间重新查看一次本机的网络接口（地址和计费的接口可能变了）。
const INTERFACES_EVERY: std::time::Duration = std::time::Duration::from_secs(5);

/// 统一入口上的一条连接（SOCKS5 或 HTTP 代理），由常驻程序从本机监听的端口交给节点。
pub type ProxyStream = Box<dyn ProxyIo + Send>;

/// 原有临时地址引流、无按应用限制的全量接管（R142），或 Android 按应用接管的连接（R112/R125）。
pub enum TunRouting {
    FakeIp,
    FullCapture,
    Application { outbound: Option<Outbound>, app_id: Option<String> },
}

impl TunRouting {
    fn application_id(&self) -> Option<String> {
        match self {
            Self::FakeIp | Self::FullCapture => None,
            Self::Application { app_id, .. } => app_id.clone(),
        }
    }
}

/// 完整节点的虚拟网卡上收到的东西，由常驻程序交给节点（M3.4）。
pub enum TunInbound {
    /// 一条 TCP 连接，`dst` 是程序连的地址。
    Tcp {
        stream: ProxyStream,
        dst: std::net::SocketAddr,
        routing: TunRouting,
    },
    /// 一个程序（源地址和端口）发往 `dst` 的 UDP 数据报（M11.5）：每次读出一个数据报，每次写入一个数据报。
    Udp {
        stream: ProxyStream,
        dst: std::net::SocketAddr,
        routing: TunRouting,
    },
    /// 捕获的流因系统策略或未知应用归属被阻断，未发送到任何目标。
    Denied { dst: std::net::SocketAddr, protocol: FlowProtocol, reason: &'static str },
    /// 一个发给名字服务的查询；回应从 `reply` 送回（为空时不回应）。
    Dns {
        query: Vec<u8>,
        full_capture: bool,
        reply: tokio::sync::oneshot::Sender<Vec<u8>>,
    },
}

/// 完整节点的虚拟网卡。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunInfo {
    pub name: String,
    pub net: (std::net::Ipv4Addr, u8),
    pub dns: std::net::Ipv4Addr,
}

/// 名字服务给出的回答的有效期（秒）。
const DNS_TTL: u32 = 30;
/// DNS 解析探测（R155）里每种记录最多等这么久（上游透传可能很慢）。
const DNS_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
pub trait ProxyIo: AsyncRead + AsyncWrite + Unpin {}
impl<X: AsyncRead + AsyncWrite + Unpin> ProxyIo for X {}

/// 入口握手（读出目标）的时间上限。
const PROXY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// HTTP 代理请求头的长度上限。
const PROXY_MAX_HEAD: usize = 64 * 1024;

/// 本机发布的一个服务。`addr` 只留在本机，不出现在任何发给别人的消息里。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PublishedService {
    name: String,
    addr: std::net::SocketAddr,
    proto: String,
    env: Vec<(String, String)>,
}

impl PublishedService {
    fn info(&self) -> ServiceInfo {
        ServiceInfo { name: self.name.clone(), proto: self.proto.clone(), env: self.env.clone() }
    }
}

/// 服务的协议：只用来告诉使用方怎么用。
const SERVICE_PROTOS: [&str; 6] = ["tcp", "http", "udp", "vnc", "rdp", "ssh"];
/// UDP 转发（M11.5）：这么久两个方向都没有数据报就结束。
const DATAGRAM_IDLE: std::time::Duration = std::time::Duration::from_secs(60);
const LOG_AUDIT: &str = "audit";
/// 审计日志的轮转上限：最近这么多字节（约 4 万条）的记录总在，总占用不超过约两倍。
const AUDIT_LOG_MAX: u64 = 8 << 20;

/// 一个请求需要的能力和资源。名册推送和加入邀请不走授权判定，返回 `None`。
/// 调用方和被调用方用同一个函数算，agent 签署的动作因此与被调用方判定的动作一致。
fn required_action(body: &Request, node: &str) -> Result<Option<Action>, WireError> {
    let (capability, session) = match body {
        Request::NodeInfo | Request::NodeProfile | Request::SpeedTest { .. } => ("node.info", None),
        Request::EnrollmentApproverInbox | Request::EnrollmentApproverDecide(_) => return Err(err(ErrorCode::Denied, "手机入网审批使用独立的设备授权")),
        Request::Managed(_) => return Err(err(ErrorCode::Denied, "设备管理只允许设备身份和本机专门授权")),
        Request::RosterSync => ("roster.sync", None),
        Request::Exec(_) | Request::ExecWithReason { .. } => ("term.exec", None),
        // 带理由的请求按里面的请求判定（M12.4）；嵌套的不接受。
        Request::WithReason { body, .. } => {
            if matches!(**body, Request::WithReason { .. }) {
                return Err(err(ErrorCode::InvalidInput, "带理由的请求不能嵌套"));
            }
            return required_action(body, node);
        }
        Request::SessionAttach { name, .. } | Request::SessionAttachVerified { name, .. } => ("term.session.attach", Some(name)),
        Request::SessionList => ("term.session.list", None),
        Request::SessionKill { name } => ("term.session.kill", Some(name)),
        Request::SvcList | Request::DriveInfo | Request::VaultPush { .. } | Request::VaultPull => ("node.info", None),
        Request::VaultPushV2 { .. } | Request::VaultPullV2 => ("node.info", None),
        Request::DriveRegister { ws }
        | Request::DriveHave { ws, .. }
        | Request::DrivePush { ws, .. }
        | Request::DriveGet { ws, .. }
        | Request::DriveProfilePut { ws, .. }
        | Request::DriveProfileGet { ws, .. } => {
            if !nexus_drive_core::path::valid_workspace(ws) {
                return Err(err(ErrorCode::InvalidInput, format!("工作区名不合法：{ws}")));
            }
            let read = matches!(body, Request::DriveGet { .. } | Request::DriveProfileGet { .. });
            let cap = if read { "drive.read" } else { "drive.write" };
            return Ok(Some(Action {
                capability: Capability::parse(cap).expect("内置能力名合法"),
                resource: ResourcePath::parse(&format!("{node}/drive/{ws}")).map_err(|_| internal("本机不在名册里"))?,
            }));
        }
        Request::HardwareList | Request::HardwareCapture { .. } => {
            return Err(err(ErrorCode::Denied, "常驻设备不提供网页硬件能力"));
        }
        Request::SensorCapture { kind, .. } => return sensor::sensor_action(node, *kind).map(Some),
        Request::SvcConnect { name } | Request::WorkspaceHttpConnect { name } | Request::SvcDatagram { name } | Request::SvcHealth { name, .. } => {
            if !valid_segment(name) {
                return Err(err(ErrorCode::InvalidInput, format!("服务名 {name:?} 不合法：只能用字母、数字、- 和 _")));
            }
            return Ok(Some(Action {
                capability: Capability::parse("svc.connect").expect("内置能力名合法"),
                resource: ResourcePath::parse(&format!("{node}/svc/{name}")).map_err(|_| internal("本机不在名册里"))?,
            }));
        }
        Request::SvcGroups => ("node.info", None),
        Request::JobSubmit { capability, .. } => {
            if !valid_segment(capability) {
                return Err(err(ErrorCode::InvalidInput, format!("能力名 {capability:?} 不合法：只能用字母、数字、- 和 _")));
            }
            return Ok(Some(Action {
                capability: Capability::parse("svc.connect").expect("内置能力名合法"),
                resource: ResourcePath::parse(&format!("{node}/svc/{capability}")).map_err(|_| internal("本机不在名册里"))?,
            }));
        }
        Request::JobStatus { .. } | Request::JobResult { .. } | Request::JobCancel { .. } | Request::JobList { .. } | Request::JobListPage { .. } => ("node.info", None),
        Request::SvcGroupConnect { name, .. } | Request::SvcGroupDatagram { name, .. } => {
            return port_groups::group_action(name, node).map(Some);
        }
        Request::ExitConnect { .. } | Request::ExitDatagram { .. } => {
            return Ok(Some(Action {
                capability: Capability::parse("net.exit").expect("内置能力名合法"),
                resource: ResourcePath::parse(&format!("{node}/exit")).map_err(|_| internal("本机不在名册里"))?,
            }));
        }
        Request::RosterPush { .. }
        | Request::Connectivity(_)
        | Request::TaskAuthorityOwner(_)
        | Request::TaskAuthorityTarget { .. }
        | Request::TaskAuthorityOwnerV2 { .. }
        | Request::RootRotate { .. }
        | Request::JoinOffer { .. }
        | Request::WebEnroll { .. }
        | Request::WebLogin { .. }
        | Request::ShareOpen { .. }
        | Request::ShareDriveList { .. }
        | Request::ShareDriveRead { .. }
        | Request::ShareServiceConnect { .. }
        | Request::ShareSessionWatch { .. }
        | Request::ApprovalList
        | Request::ApprovalDecide { .. }
        | Request::ApprovalRevokeGrants { .. }
        | Request::ApprovalRules
        | Request::RecoveryShareStore(_)
        | Request::RecoveryShareDrop { .. }
        | Request::RecoveryShareRequest { .. }
        | Request::QuestionList
        | Request::QuestionAnswer { .. }
        | Request::Inbox
        | Request::ApprovalListV2
        | Request::ApprovalDecideSigned { .. }
        | Request::ApprovalSignerEnroll(_)
        | Request::ApprovalSignerRemove
        | Request::PushWakeRegister { .. }
        | Request::PushWakeUnregister
        | Request::WebSignerStatus
        | Request::WebSignPrepare(_)
        | Request::WebSignerEnroll { .. }
        | Request::WebSignerRemove
        | Request::ApprovalDecideWebSigned { .. }
        | Request::WebPushRegister { .. }
        | Request::WebPushUnregister { .. } => {
            return Ok(None)
        }
    };
    if let Some(name) = session {
        if !valid_segment(name) {
            return Err(err(ErrorCode::InvalidInput, format!("会话名 {name:?} 不合法：只能用字母、数字、- 和 _")));
        }
    }
    let resource = match session {
        Some(name) => format!("{node}/session/{name}"),
        None => node.to_string(),
    };
    Ok(Some(Action {
        capability: Capability::parse(capability).expect("内置能力名合法"),
        resource: ResourcePath::parse(&resource).map_err(|_| internal("本机不在名册里"))?,
    }))
}

tokio::task_local! {
    /// 这次本机控制命令带的理由（M12.4，R116）：`CtlRequest::WithReason` 处理期间有效。
    static CTL_REASON: String;
}

/// 这次本机控制命令带的理由。
fn ctl_reason() -> Option<String> {
    CTL_REASON.try_with(|r| approval::clean_reason(r)).ok().flatten()
}

/// agent 的请求、这次命令带着理由、请求本身还没有理由时：包成带理由的请求（19.8）。
fn with_ctl_reason(body: &Request, agent: Option<&AgentCredential>) -> Option<Request> {
    agent?;
    if matches!(body, Request::ExecWithReason { .. } | Request::WithReason { .. }) {
        return None;
    }
    let reason = ctl_reason()?;
    Some(Request::WithReason { reason, body: Box::new(body.clone()) })
}

/// 执行请求：带理由时用 19.7 的 `ExecWithReason`（M12.1）。
fn exec_body(spec: &ExecSpec, reason: Option<&str>) -> Request {
    match reason {
        Some(r) => Request::ExecWithReason { spec: spec.clone(), reason: r.to_string() },
        None => Request::Exec(spec.clone()),
    }
}

/// 拒绝原因的说明，给人看。
fn deny_text(reason: &DenyReason) -> &'static str {
    match reason {
        DenyReason::PeerNotInRoster => "发出请求的设备不在名册里（可能已被移出）",
        DenyReason::CertBadSignature => "凭据的证书签名无效（凭据被改动过，或不属于这个网络）",
        DenyReason::CertNotYetValid => "凭据还没有生效",
        DenyReason::CertExpired => "凭据已过期",
        DenyReason::AgentRevoked => "这个 agent 已被撤销",
        DenyReason::AssertionBadSignature => "请求签名无效（私钥与证书不匹配）",
        DenyReason::WrongTarget => "请求是发给另一台设备的",
        DenyReason::ActionMismatch => "签署的操作与实际请求不一致",
        DenyReason::Stale => "请求的签署时间与当前时间相差太远（检查两台设备的时钟）",
        DenyReason::NoMatchingGrant => "没有授权做这件事",
        DenyReason::Replayed => "同一个请求被重复使用",
        DenyReason::IssuerNotInRoster => "网页登录凭证的签发设备不在名册里",
        DenyReason::SessionBadSignature => "网页登录凭证无效",
        DenyReason::SessionNotYetValid => "网页登录凭证还没有生效（检查时钟）",
        DenyReason::SessionExpired => "网页登录已过期，请重新登录",
        DenyReason::SessionTooLong => "网页登录凭证的有效期超过上限",
        DenyReason::WrongBrowser => "网页登录凭证属于另一个浏览器",
        DenyReason::WebKeyRevoked => "这个通行密钥已被撤销",
        DenyReason::ApprovalTimeout => "审批超时，按拒绝处理",
        DenyReason::DeniedByUser => "被本人拒绝",
        DenyReason::ApprovalCancelled => "审批单已取消",
        DenyReason::ApprovalForbidden => "agent 凭据不能使用审批接口",
        DenyReason::NotApprover => "这台设备不是审批设备",
        DenyReason::SignatureRequired => "需要本人签名确认",
        DenyReason::SignerNotEnrolled => "不是登记的签名审批设备",
        DenyReason::BadApprovalSignature => "签名裁决验签失败",
    }
}

pub(crate) fn denied(reason: &DenyReason) -> WireError {
    err(ErrorCode::Denied, format!("访问被拒绝：{}", deny_text(reason)))
}

/// 解析 `能力@资源` 形式的授权条目。
fn parse_grant(text: &str) -> Result<Grant, WireError> {
    let bad = |why: String| err(ErrorCode::InvalidInput, format!("授权条目 {text:?} 不合法：{why}。格式为 能力@资源，例如 term.exec@home"));
    let (cap, res) = text.split_once('@').ok_or_else(|| bad("缺少 @".into()))?;
    Ok(Grant {
        capability: CapabilityPattern::parse(cap).map_err(|e| bad(e.to_string()))?,
        resource: ResourcePattern::parse(res).map_err(|e| bad(e.to_string()))?,
    })
}

fn grant_text(g: &Grant) -> String {
    format!("{}@{}", g.capability.as_str(), g.resource.as_str())
}

/// 关闭一条流之前读到对方的结束标记。
///
/// 一次调用里双方都只发一帧，然后关闭自己的写方向。如果在对方的结束标记到达之前就丢弃流，
/// 底层会把它当成「还有没读的数据就关闭」，向对方发送重置，可能让对方丢掉还没读完的回应。
async fn drain<R: tokio::io::AsyncRead + Unpin>(stream: &mut R) {
    let _ = tokio::time::timeout(Duration::from_secs(2), tokio::io::copy(stream, &mut tokio::io::sink())).await;
}

/// 读取本设备的私钥；第一次调用时生成并保存。节点标识就是它的公钥。
pub fn load_or_create_device_key<S: System>(sys: &S) -> io::Result<SecretKey> {
    if let Some(bytes) = sys.store_get(KEY_DEVICE)? {
        let seed: [u8; 32] = bytes
            .try_into()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "设备密钥文件损坏"))?;
        return Ok(SecretKey::from_seed(seed));
    }
    let mut seed = [0u8; 32];
    sys.random(&mut seed);
    sys.store_put(KEY_DEVICE, &seed)?;
    Ok(SecretKey::from_seed(seed))
}

fn load<S: System, T: DeserializeOwned>(sys: &S, key: &str) -> io::Result<Option<T>> {
    match sys.store_get(key)? {
        None => Ok(None),
        Some(bytes) => postcard::from_bytes(&bytes)
            .map(Some)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("{key} 文件损坏"))),
    }
}

fn save<S: System, T: Serialize>(sys: &S, key: &str, value: &T) -> io::Result<()> {
    sys.store_put(key, &postcard::to_allocvec(value).map_err(io::Error::other)?)
}

fn err(code: ErrorCode, message: impl Into<String>) -> WireError {
    WireError::new(code, message)
}

fn internal(e: impl std::fmt::Display) -> WireError {
    err(ErrorCode::Internal, e.to_string())
}

/// 本机关于「属于哪个网络」的全部状态，都持久化。
#[derive(Default)]
struct Trust {
    root: Option<PublicKey>,
    roster: Option<SignedRoster>,
    /// 只有管理设备持有。
    root_key: Option<[u8; 32]>,
    addrs: BTreeMap<NodeId, String>,
    /// 历史根密钥轮换链（M10.1）：供离线设备重连时追赶信任根。
    rotations: Vec<(SignedRootRotation, SignedRoster)>,
}

struct PendingJoin {
    nonce: [u8; 16],
    expires_at: Timestamp,
    /// 短加入码在碰头服务上的位置（M6.1）。重新开始加入时让它失效。
    short_seed: Option<[u8; 32]>,
    /// 上一个加入码的随机数，宽限期内（[`JOIN_CODE_GRACE_MS`]）仍然接受：
    /// 界面换码、命令行加入和应用重启都会发起加入，管理设备可能正拿着刚被换下的码批准。
    previous: Option<([u8; 16], Timestamp)>,
    /// 经这个网关入网（R135）：邀请的名册里必须有它。
    via: Option<NodeId>,
}

type Task<'a> = Pin<Box<dyn Future<Output = ()> + 'a>>;
type OpenedProxy<'a, T, S> = managed_policy::OpenedPolicyStream<'a, Upstream<<S as System>::Tcp, <<T as Transport>::Conn as Connection>::Stream>>;

/// 探测调用面（R281）：显式用户命令强制探测；后台主动探测受连续失败退避约束。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeMode {
    Explicit,
    Background,
}

pub struct Node<T, S: System> {
    transport: T,
    system: S,
    roster_write: tokio::sync::Mutex<()>,
    /// 尚未加入网络时使用的名字，也是加入时建议的名字。
    configured_name: String,
    started_at: Timestamp,
    trust: RefCell<Trust>,
    pending_join: RefCell<Option<PendingJoin>>,
    /// 需要在后台把名册推过去的节点。
    push_tx: mpsc::UnboundedSender<NodeId>,
    push_rx: RefCell<Option<mpsc::UnboundedReceiver<NodeId>>>,
    sessions: RefCell<BTreeMap<String, SessionHandle>>,
    // Generated on first registration so session-free nodes do not consume randomness.
    session_epoch: Cell<Option<[u8; 16]>>,
    session_generation: Cell<u64>,
    next_client: Cell<ClientId>,
    spawn_tx: mpsc::UnboundedSender<NewSession<S::Pty>>,
    spawn_rx: RefCell<Option<mpsc::UnboundedReceiver<NewSession<S::Pty>>>>,
    replay: RefCell<ReplayGuard>,
    web_enrolls: RefCell<HashMap<[u8; 16], PendingWebEnroll>>,
    /// 本机发布的服务（M3.1）。
    services: RefCell<Vec<PublishedService>>,
    /// 本机发布的多端口服务组与看到的别的设备的组（R159）。
    port_groups: port_groups::GroupState,
    // Per-runtime revision tokens: a restarted daemon invalidates every stale preview.
    local_service_revisions: RefCell<BTreeMap<String, NodeId>>,
    service_health: service_health::HealthState,
    /// 本机是否开放出口（M3.3）。
    exit_enabled: Cell<bool>,
    /// 正在服务一次测速（R196）：同时只服务一次。
    speed_test_busy: Rc<Cell<bool>>,
    /// 本机的路由规则（M3.2）。
    routes: RefCell<RouteTable>,
    /// 未命中显式路由规则时的默认公网出站（R142）。
    default_outbound: RefCell<Outbound>,
    unified_routes: RefCell<Option<nexus_net_core::import::UnifiedClashPlan>>,
    dns_rules: RefCell<DnsRuleTable>,
    http_rules: RefCell<HttpRuleTable>,
    flows: RefCell<FlowRing>,
    flow_observations: RefCell<FlowObservations>,
    policy_revision: Cell<u64>,
    policy_epoch: [u8; 16],
    management_access: RefCell<node_management::ManagementAccess>,
    management_publications: RefCell<management_publications::ManagementPublications>,
    managed_observations: managed_observations::ManagedObservations,
    managed_platform: RefCell<Option<node_management::ManagedPlatform>>,
    managed_policy: RefCell<managed_policy::ManagedPolicyState>,
    managed_policy_flows: RefCell<BTreeMap<u64, managed_policy::ActiveFlow>>,
    proxy_tx: mpsc::UnboundedSender<ProxyStream>,
    proxy_rx: RefCell<Option<mpsc::UnboundedReceiver<ProxyStream>>>,
    /// 完整节点：虚拟网卡的名字和本机临时地址。
    tun: RefCell<Option<(String, FakePool)>>,
    tun_tx: mpsc::UnboundedSender<TunInbound>,
    tun_rx: RefCell<Option<mpsc::UnboundedReceiver<TunInbound>>>,
    /// 本机的工作区（M4.1）。
    drive_state: RefCell<drive::DriveState>,
    /// 本机的临时分享（M9.1）。
    shares: RefCell<share::ShareStore>,
    /// 本机的 Vault 加密秘密存储（M9.2）。
    vault: RefCell<vault::VaultStore>,
    /// 用户对网络接口是否计费的设置（M5.2）。
    metered: RefCell<BTreeMap<String, bool>>,
    /// 每台对端上一次探测是否在线：变化时记诊断事件（R174）。
    peer_online: RefCell<HashMap<NodeId, bool>>,
    /// R294：处于「在线但慢」degraded 状态的对端集合。
    peer_degraded: RefCell<HashSet<NodeId>>,
    /// R294：peer 探针历史 RTT EWMA、连续失败与 rx 活跃度（自适应超时/degraded）。
    probe_health: RefCell<HashMap<NodeId, peer_health::PeerProbeHealth>>,
    /// 每台对端最近一次探测结果（R281）：只读缓存查询使用，不发起高频任务。
    probe_cache: RefCell<HashMap<NodeId, StatusReport>>,
    /// Explicit auth denial dominates transport connectivity until a fresh successful probe.
    probe_denied: RefCell<HashSet<NodeId>>,
    /// 后台探测连续失败退避状态（R281）：(连续失败次数, 下次允许后台探测时刻)。
    probe_failures: RefCell<HashMap<NodeId, (u32, Timestamp)>>,
    /// 运行时电源模式档位（R281）：默认桌面行为；Android 外壳启动时注入，切换时更新。
    power_policy: RefCell<nexus_net_core::power::PowerPolicy>,
    /// 每台对端上次与本机成功通信的时间（R193），持久化在数据目录；
    /// `nexus ls` 据此给离线设备标「最后在线 …前」。只记名册内的设备。
    last_seen: RefCell<BTreeMap<NodeId, Timestamp>>,
    /// 上次把 `last_seen` 落盘的时间（R193）：节流的比较基准，必须与内存记录值解耦，
    /// 否则持续通信（间隔 <60 秒）时记录永远不落盘。
    last_seen_persisted_at: Cell<Option<Timestamp>>,
    /// 出口可以连本机网卡上的地址（只用于在一台机器上跑多个节点的测试，见 `nexus daemon` 的
    /// `NEXUS_EXIT_TO_OWN_ADDRESSES`）。回环和链路本地地址始终不连。
    exit_to_own_addresses: Cell<bool>,
    /// 名册每换一次加一：网页会话据此重新判定（例如通行密钥被撤销时立即断开）。
    roster_epoch: tokio::sync::watch::Sender<u64>,
    /// 随需审批（M12.1）：审批簿、挂起的请求和本机的审批设置。
    approvals: RefCell<approval::ApprovalState>,
    /// agent 的结构化询问（R139）：等待本人回答的问题，只在内存里。
    questions: RefCell<question::QuestionState>,
    /// 手机传感器（R141）：本机设置、采集方状态和正在处理的一次调用。
    sensors: RefCell<sensor::SensorState>,
    /// 审批与询问的推送唤醒（R136）：收到的登记、本机作为手机的推送设置与发送队列。
    push_wake: RefCell<push_wake::PushState>,
    /// 出口资料与出口策略（R107）。
    exit_policy: RefCell<exit_policy::ExitPolicyState>,
    /// 设备审批入网与发现服务状态（R122、R123）。
    enrollment: RefCell<enrollment::EnrollmentState>,
    /// 管理端入网批准操作的进度快照（R274），只在内存里，完成后保留 60 秒。
    enrollment_approvals: RefCell<enrollment::EnrollmentApprovalOps>,
    enrollment_request_lock: tokio::sync::Mutex<()>,
    discovery_config_lock: tokio::sync::Mutex<()>,
    enrollment_delivery_lock: tokio::sync::Mutex<()>,
    /// 自适应选路的测量和当前选择（R108，只在内存里）。
    paths: RefCell<adaptive::PathMonitor>,
    /// 连通性韧性（R126–R134）：连接配置、候选池状态、转接和事件。
    connectivity: RefCell<connectivity::ConnectivityState>,
    /// 同机归属、运行时能力标签与本机入口（R148、R149）。
    host_labels: RefCell<host_labels::HostLabels>,
    /// 恢复码门限分片（R162）：放片请求与收集会话，只在内存里。
    recovery_shares: RefCell<recovery_shares::SharesState>,
    /// 统一异步任务（R261）：任务簿，持久化在数据目录。
    jobs: RefCell<jobs::JobStore>,
    /// Explicit startup-only experimental budgeting; defaults to count-only admission.
    job_admission_budget: bool,
    task_authority: RefCell<Option<task_authority::AuthorityService>>,
}

impl<T: Transport, S: System> Node<T, S> {
    pub fn new(transport: T, system: S, name: &str) -> io::Result<Self> {
        Self::new_with_job_admission_budget(transport, system, name, false)
    }

    /// Startup-only opt-in for experiments; no persisted state or remote mutation.
    pub fn new_with_job_admission_budget(transport: T, system: S, name: &str, job_admission_budget: bool) -> io::Result<Self> {
        Self::new_with_task_authority(transport, system, name, job_admission_budget, None)
    }

    /// Explicit startup-only policy; default disabled with durable grant revocation.
    pub fn new_with_task_authority(transport: T, system: S, name: &str, job_admission_budget: bool,
        config: Option<task_authority::StartupConfig>) -> io::Result<Self> {
        let trust = Trust {
            root: load(&system, KEY_ROOT_PUB)?,
            roster: match system.store_get(KEY_ROSTER)? {
                None => None,
                Some(bytes) => Some(SignedRoster::decode_stored(&bytes).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, format!("{KEY_ROSTER} 文件损坏"))
                })?),
            },
            root_key: load(&system, KEY_ROOT_KEY)?,
            addrs: load::<_, Vec<(NodeId, String)>>(&system, KEY_ADDRS)?.unwrap_or_default().into_iter().collect(),
            rotations: load(&system, KEY_ROTATIONS)?.unwrap_or_default(),
        };
        let task_authority = task_authority::AuthorityService::startup(&system, config, trust.root,
            transport.node_id(), trust.roster.as_ref()).map_err(|e| io::Error::other(format!("Task Authority startup: {e:?}")))?;
        for (node, hint) in &trust.addrs {
            transport.add_hint(*node, hint);
        }
        let (push_tx, push_rx) = mpsc::unbounded_channel();
        let (spawn_tx, spawn_rx) = mpsc::unbounded_channel();
        let services = load::<_, Vec<PublishedService>>(&system, KEY_SERVICES)?.unwrap_or_default();
        let service_health = service_health::HealthState::load(&system)?;
        let port_groups = port_groups::GroupState::load(&system)?;
        let managed_policy = managed_policy::ManagedPolicyState::load(&system)?;
        let routes = managed_policy.routes();
        let default_outbound = load::<_, Outbound>(&system, KEY_DEFAULT_OUTBOUND)?
            .filter(|o| route::validate_default_outbound(o).is_ok())
            .unwrap_or(Outbound::Direct);
        let unified_routes = load::<_, nexus_net_core::import::UnifiedClashSnapshot>(&system, KEY_UNIFIED_ROUTES)?
            .map(|snapshot| snapshot.compile().map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.reason)))
            .transpose()?.flatten();
        let dns_rules = managed_policy.dns_rules();
        let policy_revision = managed_policy.revision;
        let http_rules = load::<_, HttpRuleTable>(&system, KEY_HTTP_RULES)?.unwrap_or_default();
        let exit_enabled = load::<_, bool>(&system, KEY_EXIT)?.unwrap_or(false);
        let (proxy_tx, proxy_rx) = mpsc::unbounded_channel();
        let (tun_tx, tun_rx) = mpsc::unbounded_channel();
        let drive_state = RefCell::new(drive::DriveState::load(&system)?);
        let shares = RefCell::new(share::ShareStore::load(&system)?);
        let vault = RefCell::new(vault::VaultStore::load(&system)?);
        let metered = RefCell::new(load(&system, KEY_METERED)?.unwrap_or_default());
        // 最后在线（R193）：文件损坏不该让常驻程序起不来，丢弃重记即可；
        // 已不在名册里的设备记录启动时就清掉，不等下一次通信。
        let last_seen = RefCell::new(
            load::<_, Vec<(NodeId, Timestamp)>>(&system, KEY_LAST_SEEN)
                .ok()
                .flatten()
                .unwrap_or_default()
                .into_iter()
                .filter(|(id, _)| trust.roster.as_ref().is_none_or(|s| s.roster.device(*id).is_some()))
                .collect(),
        );
        let approvals = RefCell::new(approval::ApprovalState::load(&system)?);
        let exit_policy = RefCell::new(exit_policy::ExitPolicyState::from_config(managed_policy.exit_config()));
        let enrollment = RefCell::new(enrollment::EnrollmentState::load(&system)?);
        let enrollment_approvals = RefCell::new(enrollment::EnrollmentApprovalOps::default());
        let management_access = RefCell::new(node_management::ManagementAccess::load(&system)?);
        let managed_observations = managed_observations::ManagedObservations::new(&system);
        let management_publications = RefCell::new(management_publications::ManagementPublications::load(&system)?);
        let jobs = RefCell::new(jobs::JobStore::load(&system)?);
        let mut flow_salt = [0; 32];
        system.random(&mut flow_salt);
        let mut policy_epoch = [0; 16];
        system.random(&mut policy_epoch);
        Ok(Self {
            approvals,
            questions: RefCell::new(question::QuestionState::default()),
            sensors: RefCell::new(sensor::SensorState::load(&system)?),
            push_wake: RefCell::new(push_wake::PushState::load(&system)?),
            exit_policy,
            enrollment,
            enrollment_approvals,
            enrollment_request_lock: tokio::sync::Mutex::new(()),
            discovery_config_lock: tokio::sync::Mutex::new(()),
            enrollment_delivery_lock: tokio::sync::Mutex::new(()),
            paths: RefCell::new(adaptive::PathMonitor::default()),
            connectivity: RefCell::new(connectivity::ConnectivityState::load(&system)?),
            host_labels: RefCell::new(host_labels::HostLabels::load(&system)?),
            routes: RefCell::new(routes),
            default_outbound: RefCell::new(default_outbound),
            unified_routes: RefCell::new(unified_routes),
            dns_rules: RefCell::new(dns_rules),
            http_rules: RefCell::new(http_rules),
            flows: RefCell::new(FlowRing::new(256)),
            flow_observations: RefCell::new(FlowObservations::new(flow_salt)),
            management_access,
            management_publications,
            managed_observations,
            managed_platform: RefCell::new(None),
            policy_revision: Cell::new(policy_revision),
            policy_epoch,
            managed_policy: RefCell::new(managed_policy),
            managed_policy_flows: RefCell::default(),
            exit_enabled: Cell::new(exit_enabled),
            speed_test_busy: Rc::default(),
            proxy_tx,
            proxy_rx: RefCell::new(Some(proxy_rx)),
            tun: RefCell::new(None),
            drive_state,
            shares,
            vault,
            metered,
            peer_online: RefCell::default(),
            peer_degraded: RefCell::default(),
            probe_health: RefCell::default(),
            probe_cache: RefCell::default(),
            probe_denied: RefCell::default(),
            probe_failures: RefCell::default(),
            power_policy: RefCell::new(nexus_net_core::power::PowerPolicy::desktop_default()),
            last_seen,
            last_seen_persisted_at: Cell::new(None),
            exit_to_own_addresses: Cell::new(false),
            tun_tx,
            tun_rx: RefCell::new(Some(tun_rx)),
            services: RefCell::new(services),
            port_groups,
            local_service_revisions: RefCell::new(BTreeMap::new()),
            service_health,
            sessions: RefCell::default(),
            session_epoch: Cell::new(None),
            session_generation: Cell::new(0),
            next_client: Cell::new(1),
            spawn_tx,
            spawn_rx: RefCell::new(Some(spawn_rx)),
            replay: RefCell::default(),
            web_enrolls: RefCell::default(),
            roster_epoch: tokio::sync::watch::Sender::new(0),
            started_at: system.now(),
            transport,
            system,
            roster_write: tokio::sync::Mutex::new(()),
            configured_name: name.to_string(),
            trust: RefCell::new(trust),
            pending_join: RefCell::new(None),
            push_tx,
            push_rx: RefCell::new(Some(push_rx)),
            recovery_shares: RefCell::default(),
            jobs,
            job_admission_budget,
            task_authority: RefCell::new(task_authority),
        })
    }

    fn ws_exists(&self, ws: &str) -> bool {
        self.drive_state.borrow().workspaces.contains_key(ws)
    }

    /// 统一入口：常驻程序把本机入口上接受的连接从这里交给节点。
    pub fn proxy_entry(&self) -> mpsc::UnboundedSender<ProxyStream> {
        self.proxy_tx.clone()
    }

    /// 成为完整节点：常驻程序建好虚拟网卡后调用，之后把网卡上收到的东西从返回的通道交给节点。
    pub fn enable_tun(&self, name: &str, pool: FakePool) -> mpsc::UnboundedSender<TunInbound> {
        *self.tun.borrow_mut() = Some((name.to_string(), pool));
        self.tun_tx.clone()
    }

    pub fn tun_info(&self) -> Option<TunInfo> {
        self.tun.borrow().as_ref().map(|(name, pool)| TunInfo { name: name.clone(), net: pool.network(), dns: pool.dns() })
    }

    fn me(&self) -> NodeId {
        self.transport.node_id()
    }

    fn roster(&self) -> Option<Roster> {
        self.trust.borrow().roster.as_ref().map(|s| s.roster.clone())
    }

    fn roster_version(&self) -> u64 {
        self.trust.borrow().roster.as_ref().map_or(0, |s| s.roster.version)
    }

    /// 本节点的名字：在名册里时用名册中的名字。
    fn name(&self) -> String {
        self.roster()
            .and_then(|r| r.device(self.me()).map(|d| d.name.clone()))
            .unwrap_or_else(|| self.configured_name.clone())
    }

    /// 本节点此刻的自述。
    pub fn info(&self) -> NodeInfo {
        NodeInfo {
            node_id: self.me(),
            name: self.name(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            started_at: self.started_at,
            now: self.system.now(),
            roster_version: self.trust.borrow().roster.as_ref().map(|s| s.roster.version),
        }
    }

    /// 已知的地址提示，加上本机自己的。随名册一起发给别的节点。
    fn addr_hints(&self) -> AddrHints {
        let mut hints: AddrHints = self.trust.borrow().addrs.iter().map(|(k, v)| (*k, v.clone())).collect();
        hints.retain(|(id, _)| *id != self.me());
        hints.push((self.me(), self.transport.local_hint()));
        hints
    }

    fn learn_hints(&self, hints: &AddrHints) -> io::Result<()> {
        let mut trust = self.trust.borrow_mut();
        for (node, hint) in hints {
            if *node != self.me() {
                self.transport.add_hint(*node, hint);
                trust.addrs.insert(*node, hint.clone());
            }
        }
        let list: Vec<_> = trust.addrs.iter().map(|(k, v)| (*k, v.clone())).collect();
        save(&self.system, KEY_ADDRS, &list)
    }

    /// 采用一次根密钥轮换（M10.1）：校验旧根与新根双重签名，切换本机信任根与名册并落盘。
    fn adopt_root_rotation(&self, rotation: &SignedRootRotation, candidate: &SignedRoster) -> Result<(), WireError> {
        let root = self.trust.borrow().root.ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        if root == rotation.rotation.new_root {
            // 已经处于新根之下：只按普通名册更新处理。
            return self.adopt_roster(candidate);
        }
        let current = self.trust.borrow().roster.clone();
        verify_root_rotation(&root, current.as_ref(), rotation, candidate)
            .map_err(|e| err(ErrorCode::InvalidInput, e.to_string()))?;
        let new_root = rotation.rotation.new_root;
        let still_admin = candidate.roster.device(self.me()).is_some_and(|d| d.role == DeviceRole::Admin);
        let mut rotations = self.trust.borrow().rotations.clone();
        rotations.push((rotation.clone(), candidate.clone()));
        save(&self.system, KEY_ROOT_PUB, &new_root).map_err(internal)?;
        save(&self.system, KEY_ROSTER, candidate).map_err(internal)?;
        save(&self.system, KEY_ROTATIONS, &rotations).map_err(internal)?;
        if !still_admin {
            self.system.store_delete(KEY_ROOT_KEY).map_err(internal)?;
        }
        let mut trust = self.trust.borrow_mut();
        trust.root = Some(new_root);
        trust.roster = Some(candidate.clone());
        trust.rotations = rotations;
        if !still_admin {
            trust.root_key = None;
        }
        drop(trust);
        self.roster_epoch.send_modify(|v| *v += 1);
        Ok(())
    }

    /// 采用一份新名册：校验根、签名和版本，然后落盘。
    fn adopt_roster(&self, candidate: &SignedRoster) -> Result<(), WireError> {
        let root = self.trust.borrow().root.ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let current = self.trust.borrow().roster.clone();
        accept_update(current.as_ref(), candidate, &root).map_err(|e| err(ErrorCode::InvalidInput, e.to_string()))?;
        save(&self.system, KEY_ROSTER, candidate).map_err(internal)?;
        self.trust.borrow_mut().roster = Some(candidate.clone());
        self.roster_epoch.send_modify(|v| *v += 1);
        let admin_of = |r: &SignedRoster| r.roster.devices.iter().find(|d| d.role == DeviceRole::Admin).map(|d| d.node_id);
        if let (Some(old), Some(new)) = (current.as_ref().and_then(admin_of), admin_of(candidate)) {
            if old != new {
                self.note_admin_changed_for_vault(old);
            }
        }
        Ok(())
    }

    /// 驱动整个节点：接受连接、处理请求、处理本机控制调用。正常情况下不返回。
    pub async fn run(&self, ctl: &mut mpsc::Receiver<CtlCall>) -> io::Result<()> {
        let mut pushes = self.push_rx.borrow_mut().take().expect("run 只能调用一次");
        let mut spawns = self.spawn_rx.borrow_mut().take().expect("run 只能调用一次");
        let mut proxied = self.proxy_rx.borrow_mut().take().expect("run 只能调用一次");
        let mut tunneled = self.tun_rx.borrow_mut().take().expect("run 只能调用一次");
        self.adopt_sessions().await;
        let mut tasks: FuturesUnordered<Task<'_>> = FuturesUnordered::new();
        tasks.push(Box::pin(self.follow_anchor()));
        tasks.push(Box::pin(self.follow_connectivity()));
        tasks.push(Box::pin(self.follow_managed_publications()));
        tasks.push(Box::pin(self.follow_enrollment()));
        tasks.push(Box::pin(self.retry_enrollment_deliveries()));
        tasks.push(Box::pin(self.follow_push_wakes()));
        tasks.push(Box::pin(self.follow_push_client()));
        // 存储设备之间定时对齐（R232）。
        tasks.push(Box::pin(self.follow_drive_reconcile()));
        // 启动时把名册和本机现在的地址推给其他设备：重启后地址变了，它们才连得回来（M7.2）。
        tasks.push(Box::pin(async {
            if self.roster().is_some() {
                let _ = self.broadcast_roster(None).await;
            }
        }));
        if self.transport.has_interfaces() {
            tasks.push(Box::pin(self.follow_interfaces()));
        }
        // accept 不保证可以安全取消，所以让同一个 future 跨循环存活。
        let mut accept = Box::pin(self.transport.accept());
        loop {
            tokio::select! {
                biased;
                Some(()) = tasks.next(), if !tasks.is_empty() => {}
                conn = &mut accept => {
                    let (conn, proto) = conn?;
                    accept = Box::pin(self.transport.accept());
                    tasks.push(Box::pin(self.serve_conn(conn, proto)));
                }
                Some((req, agent, server)) = ctl.recv() => {
                    tasks.push(Box::pin(self.handle_ctl(req, agent, server)));
                }
                Some(peer) = pushes.recv() => {
                    tasks.push(Box::pin(async move {
                        let _ = tokio::time::timeout(REQUEST_TIMEOUT, self.push_roster(peer)).await;
                    }));
                }
                Some(new) = spawns.recv() => {
                    tasks.push(Box::pin(self.run_session(new)));
                }
                Some(conn) = proxied.recv() => {
                    tasks.push(Box::pin(self.serve_proxy(conn)));
                }
                Some(inbound) = tunneled.recv() => match inbound {
                    TunInbound::Tcp { stream, dst, routing } => tasks.push(Box::pin(self.serve_tun(stream, dst, routing))),
                    TunInbound::Udp { stream, dst, routing } => tasks.push(Box::pin(self.serve_tun_udp(stream, dst, routing))),
                    TunInbound::Denied { dst, protocol, reason } => self.record_blocked_tun(dst, protocol, reason),
                    TunInbound::Dns { query, full_capture, reply } => tasks.push(Box::pin(async move {
                        let _ = reply.send(self.answer_dns(&query, full_capture).await);
                    })),
                },
            }
        }
    }

    /// 定期重新查看本机的网络接口，让传输知道哪些接口计费（M5.2）。
    async fn follow_interfaces(&self) {
        loop {
            let overrides = self.metered.borrow().clone();
            let interfaces = self.transport.interfaces(&overrides);
            self.observe_managed_interfaces(&interfaces);
            tokio::time::sleep(INTERFACES_EVERY).await;
        }
    }

    /// 本机的网络接口；`set` 时先改设置（并保存）。
    fn interfaces(&self, set: Option<(String, Option<bool>)>) -> Result<Vec<nexus_wire::IfaceInfo>, WireError> {
        if let Some((name, value)) = set {
            let mut m = self.metered.borrow_mut();
            match value {
                Some(v) => m.insert(name, v),
                None => m.remove(&name),
            };
            save(&self.system, KEY_METERED, &*m).map_err(internal)?;
        }
        let overrides = self.metered.borrow().clone();
        Ok(self.transport.interfaces(&overrides))
    }

    /// 名册里有锚点时把它用作中继；名册每次变化都检查一遍。清除锚点后，已经加入的中继保留到重启。
    async fn follow_anchor(&self) {
        let mut epoch = self.roster_epoch.subscribe();
        let mut applied: Option<String> = None;
        loop {
            let anchor = self.roster().and_then(|r| r.anchor);
            if let Some(url) = anchor.as_deref().filter(|_| anchor != applied) {
                if self.transport.use_relay(url).await.is_ok() {
                    applied = anchor.clone();
                }
            }
            if epoch.changed().await.is_err() {
                return;
            }
        }
    }

    /// 一个连接上的请求并发处理：终端会话这样的长流不会挡住同一连接上的其他请求。
    async fn serve_conn(&self, conn: T::Conn, proto: Proto) {
        let peer = conn.remote();
        let mut streams: FuturesUnordered<Task<'_>> = FuturesUnordered::new();
        let mut accept = Box::pin(conn.accept_bi());
        loop {
            tokio::select! {
                biased;
                Some(()) = streams.next(), if !streams.is_empty() => {}
                stream = &mut accept => match stream {
                    Ok(Some(stream)) => {
                        streams.push(Box::pin(self.serve_stream(&conn, peer, proto, stream)));
                        accept = Box::pin(conn.accept_bi());
                    }
                    _ => break,
                },
            }
        }
        while streams.next().await.is_some() {}
    }

    async fn serve_stream(&self, conn: &T::Conn, peer: NodeId, proto: Proto, mut stream: <T::Conn as Connection>::Stream) {
        let Ok(header) = read_msg::<_, RequestHeader>(&mut stream).await else { return };
        let body = if header.version != WIRE_VERSION {
            Err(err(ErrorCode::UnsupportedVersion, format!("协议版本不兼容：对方 {}，本机 {WIRE_VERSION}", header.version)))
        } else {
            header.request(&self.describe_self())
        };
        // 带理由的请求（M12.4）：拆开，理由只留给审批单。
        let body = body.and_then(|body| match body {
            Request::WithReason { body, .. } if matches!(*body, Request::WithReason { .. }) => {
                Err(err(ErrorCode::InvalidInput, "带理由的请求不能嵌套"))
            }
            Request::WithReason { reason, body } => Ok((*body, approval::clean_reason(&reason))),
            body => Ok((body, None)),
        });
        let (body, carried_reason) = match body {
            Ok(body) => body,
            Err(e) => {
                // 旧版本不认识新请求（M7.1）：回应说明，不断开。
                if write_response(&mut stream, &Response::Error(e)).await.is_ok() {
                    let _ = stream.shutdown().await;
                    drain(&mut stream).await;
                }
                return;
            }
        };
        // 回应方向的优先级由这一端定：和请求同一类。
        conn.set_priority(&mut stream, body.class().priority());
        if matches!(&body, Request::Exec(_) | Request::ExecWithReason { .. }) {
            conn.trace_exec_connection("in");
        }
        if matches!(body, Request::RosterPush { .. } | Request::RootRotate { .. })
            && self.roster().is_some_and(|r| r.device(peer).is_some())
        {
            self.transport.peer_announced(conn);
        }
        // 名册内对端发来请求即证明它活着（R193）；访客协议不算。
        if proto == Proto::Rpc {
            self.note_contact(peer);
        }
        let dispatch = match proto {
            Proto::Rpc => self.handle_rpc(peer, header, body),
            Proto::Join => match body {
                // 经 LAN Gateway 入网（R135）：新设备还没有名册，只能走加入协议。
                Request::Connectivity(request @ nexus_wire::connectivity::ConnectivityRequest::GatewayJoin { .. }) => {
                    Dispatch::ConnectivityAsync { peer, request }
                }
                body => Dispatch::Reply(self.handle_join(body)),
            },
            Proto::Web => match body {
                Request::WebEnroll { token, credential } => Dispatch::WebEnroll { token, credential },
                Request::WebLogin { issued_at, assertion } => Dispatch::Reply(self.web_login(peer, issued_at, &assertion)),
                Request::ShareOpen { token } => Dispatch::Reply(self.handle_share_open(peer, token)),
                Request::ShareDriveList { token, path } => Dispatch::Reply(self.handle_share_drive_list(peer, token, &path)),
                Request::ShareDriveRead { token, path, max } => Dispatch::Reply(self.handle_share_drive_read(peer, token, &path, max)),
                Request::ShareServiceConnect { token } => self.handle_share_service(peer, token),
                Request::ShareSessionWatch { token, size } => self.handle_share_terminal(peer, token, size),
                _ => Dispatch::Reply(Response::Error(err(ErrorCode::InvalidInput, "网页协议上不接受这个请求"))),
            },
        };
        let dispatch = match dispatch {
            Dispatch::Ask { peer, header, body, action } => {
                let detail = approval::approval_detail(&body, &action);
                let reason = approval::request_reason(&body).or(carried_reason.clone());
                match self.wait_approval(peer, &header.principal, &action, detail, reason).await {
                    Ok(()) => match self.roster() {
                        Some(roster) => self.dispatch_authorized(peer, *header, *body, &roster, action),
                        None => Dispatch::Reply(Response::Error(err(ErrorCode::Denied, "本机已不在任何网络里"))),
                    },
                    Err(e) => Dispatch::Reply(Response::Error(e)),
                }
            }
            d => d,
        };
        let response = match dispatch {
            Dispatch::Reply(r) => r,
            Dispatch::Ask { .. } => Response::Error(internal("审批之后不会再要求审批")),
            Dispatch::Sensor { peer, principal, kind, max_ms } => {
                match Box::pin(self.serve_sensor(peer, &principal, kind, max_ms, carried_reason)).await {
                    Ok(cap) => Response::HardwareCapture(cap),
                    Err(e) => Response::Error(e),
                }
            }
            Dispatch::Exec(spec) => return self.serve_exec(stream, spec).await,
            Dispatch::Session { name, create, size, binding, guard } => {
                return self.serve_session(stream, &name, create, size, binding, guard).await
            }
            Dispatch::ShareSession { name, size, token, expires_at } => {
                return self.serve_share_session(stream, &name, size, token, expires_at).await
            }
            Dispatch::Pipe { addr, name } => return self.serve_pipe(stream, addr, &name).await,
            Dispatch::SharePipe { addr, name, token, expires_at, view_only } => {
                return self.serve_share_pipe(stream, addr, &name, token, expires_at, view_only).await
            }
            Dispatch::Datagram { addr, name } => return self.serve_datagram(stream, addr, &name).await,
            Dispatch::ServiceHealth { peer, name } => return self.serve_health(stream, peer, &name).await,
            Dispatch::Managed { peer, request, minor } => self.handle_managed_request_from(peer, request, minor).await
                .map(Response::Managed).unwrap_or_else(Response::Error),
            Dispatch::ConnectivityAsync { peer, request } => self.handle_connectivity_async(peer, request).await,
            Dispatch::EnrollmentApproverInbox { peer } => self.enrollment_approver_inbox(peer).await
                .map(Response::EnrollmentApproverInbox).unwrap_or_else(Response::Error),
            Dispatch::EnrollmentApproverDecide { peer, vote } => self.enrollment_approver_decide(peer, &vote).await
                .unwrap_or_else(Response::Error),
            Dispatch::Exit { target } => return self.serve_exit(stream, target).await,
            Dispatch::ExitDatagram { target } => return self.serve_exit_datagram(stream, target).await,
            Dispatch::DriveGet { hashes } => return self.serve_drive_get(stream, hashes).await,
            Dispatch::DrivePush { ws, head, count } => return self.serve_drive_push(stream, ws, head, count).await,
            Dispatch::SpeedTest { duration, slot } => return self.serve_speed_test(stream, duration, slot).await,
            Dispatch::WebEnroll { token, credential } => match self.web_enroll_finish(token, credential).await {
                Ok(label) => Response::WebEnrolled { label },
                Err(e) => Response::Error(e),
            },
        };
        if write_response(&mut stream, &response).await.is_err() {
            return;
        }
        let _ = stream.shutdown().await;
        drain(&mut stream).await;
    }

    /// 写进版本说明里的本机：名字和软件版本。
    fn describe_self(&self) -> String {
        let name = self.roster().and_then(|r| r.device(self.me()).map(|d| d.name.clone())).unwrap_or_else(|| self.configured_name.clone());
        format!("{name}（Nexus {}）", env!("CARGO_PKG_VERSION"))
    }

    fn handle_rpc(&self, peer: NodeId, header: RequestHeader, body: Request) -> Dispatch {
        // 根密钥轮换推送：由旧根与新根双重签名自证（M10.1）。
        if let Request::RootRotate { rotation, roster, addrs } = &body {
            return Dispatch::Reply(match self.adopt_root_rotation(rotation, roster) {
                Ok(()) => {
                    let _ = self.learn_hints(addrs);
                    Response::Ok
                }
                Err(e) if matches!(e.code, ErrorCode::InvalidInput) && self.trust.borrow().root == Some(rotation.rotation.new_root) => {
                    if self.roster().is_some_and(|r| r.device(peer).is_some()) {
                        let _ = self.learn_hints(addrs);
                    }
                    Response::Ok
                }
                Err(e) => Response::Error(e),
            });
        }
        // 名册推送只靠签名证明自己，不要求发送方已经在本机的旧名册里。
        if let Request::RosterPush { roster, addrs } = &body {
            return Dispatch::Reply(match self.adopt_roster(roster) {
                Ok(()) => {
                    let _ = self.learn_hints(addrs);
                    Response::Ok
                }
                Err(e) if matches!(e.code, ErrorCode::InvalidInput) => {
                    // 不比本机新或仍持有轮换前的旧根：名册不用更新，但名册里的设备重启后地址可能变了（M7.2）。
                    if self.roster().is_some_and(|r| r.device(peer).is_some()) {
                        let same_root = self.trust.borrow().root == Some(roster.roster.root);
                        if same_root {
                            let _ = self.learn_hints(addrs);
                        } else {
                            let own: Vec<(NodeId, String)> = addrs.iter().filter(|(id, _)| *id == peer).cloned().collect();
                            let _ = self.learn_hints(&own);
                        }
                        if !same_root || roster.roster.version < self.roster_version() {
                            let _ = self.push_tx.send(peer);
                        }
                    }
                    Response::Ok
                }
                Err(e) => Response::Error(e),
            });
        }
        // 连通性请求（R126–R134）：配置推送只靠根签名，其余只接受名册里的设备身份。
        if let Request::Connectivity(req) = body {
            if matches!(req, nexus_wire::connectivity::ConnectivityRequest::JoinForward { .. })
                && matches!(header.principal, Principal::Device)
            {
                return Dispatch::ConnectivityAsync { peer, request: req };
            }
            return Dispatch::Reply(self.handle_connectivity_rpc(peer, &header.principal, req));
        }
        let mine = self.roster_version();
        // 浏览器没有名册：不交换版本。
        let web = matches!(header.principal, Principal::Web { .. });
        if !web && header.roster_version > mine {
            return Dispatch::Reply(Response::Error(err(ErrorCode::StaleRoster, format!("本机名册版本 {mine} 较旧"))));
        }
        let Some(roster) = self.roster() else {
            return Dispatch::Reply(Response::Error(err(ErrorCode::Denied, "本机还没有加入任何网络")));
        };
        if let Err(e) = self.verify_cached_grant_if_present() {
            return Dispatch::Reply(Response::Error(e));
        }
        if let Request::TaskAuthorityOwner(request) = body {
            return Dispatch::Reply(match self.authority_owner(peer, &header.principal, request) {
                Ok(reply) => Response::TaskAuthorityOwner(reply), Err(e) => Response::Error(e),
            });
        }
        if let Request::TaskAuthorityOwnerV2 { root, authority, request } = body {
            // Check the explicit network/device pin before touching durable state.
            // The authenticated transport peer, not a request field, is the owner.
            if self.trust.borrow().root != Some(root) || self.me() != authority
                || !matches!(header.principal, Principal::Device) {
                return Dispatch::Reply(Response::Error(err(ErrorCode::Denied, "Task Authority owner pin or principal mismatch")));
            }
            // Initial own-Device client slice supports only the safe echo capability.
            if matches!(&request, task_authority::OwnerRequest::Submit { capability, .. } if capability != "echo") {
                return Dispatch::Reply(Response::Error(err(ErrorCode::Denied, "Task Authority V2 capability denied")));
            }
            return Dispatch::Reply(match self.authority_owner(peer, &header.principal, request) {
                Ok(reply) => Response::TaskAuthorityOwnerV2 { root, authority, reply },
                Err(e) => Response::Error(e),
            });
        }
        if let Request::TaskAuthorityTarget { root, authority, request } = body {
            if self.trust.borrow().root != Some(root) || self.me() != authority {
                return Dispatch::Reply(Response::Error(err(ErrorCode::Denied, "Task Authority pin mismatch")));
            }
            return Dispatch::Reply(match self.authority_target(peer, &header.principal, request) {
                Ok(reply) => Response::TaskAuthorityTarget(reply), Err(e) => Response::Error(e),
            });
        }
        if matches!(&body, Request::EnrollmentApproverInbox) {
            if !matches!(header.principal, Principal::Device) || roster.device(peer).is_none() {
                return Dispatch::Reply(Response::Error(err(ErrorCode::Denied, "入网收件箱只接受已入网的授权设备")));
            }
            return Dispatch::EnrollmentApproverInbox { peer };
        }
        if let Request::EnrollmentApproverDecide(vote) = body {
            if !matches!(header.principal, Principal::Device) || roster.device(peer).is_none() {
                return Dispatch::Reply(Response::Error(err(ErrorCode::Denied, "手机入网审批只接受已入网的授权设备")));
            }
            return Dispatch::EnrollmentApproverDecide { peer, vote };
        }
        // 恢复码门限分片（R162）：只接受名册里的设备身份，自己判定并记审计。
        if matches!(
            body,
            Request::RecoveryShareStore(_) | Request::RecoveryShareDrop { .. } | Request::RecoveryShareRequest { .. }
        ) {
            return Dispatch::Reply(self.handle_recovery_share_rpc(&roster, peer, &header.principal, body));
        }
        if let Request::Managed(request) = body {
            if !matches!(header.principal, Principal::Device) {
                return Dispatch::Reply(Response::Error(err(ErrorCode::Denied, "设备管理要求设备身份")));
            }
            return Dispatch::Managed { peer, request, minor: header.minor };
        }
        let me = roster.device(self.me()).map(|d| d.name.clone()).unwrap_or_default();
        // 审批接口（M12.1、M12.2）：只认本机、管理设备、打开了审批资格的设备和有审批授权的网页登录，agent 一律拒绝。
        if let Some(resp) = self.handle_approval_rpc(&roster, peer, &header.principal, &body) {
            return Dispatch::Reply(resp);
        }
        if let Some(resp) = self.handle_question_rpc(&roster, peer, &header.principal, &body) {
            return Dispatch::Reply(resp);
        }
        if let Some(resp) = self.handle_inbox_rpc(&roster, peer, &header.principal, &body) {
            return Dispatch::Reply(resp);
        }
        if let Some(resp) = self.handle_push_rpc(&roster, peer, &header.principal, &body) {
            return Dispatch::Reply(resp);
        }
        if let Request::SensorCapture { kind, max_ms } = body {
            return Dispatch::Sensor { peer, principal: Box::new(header.principal), kind, max_ms };
        }
        let action = match required_action(&body, &me) {
            Ok(Some(action)) => action,
            Ok(None) => return Dispatch::Reply(Response::Error(err(ErrorCode::InvalidInput, "这个请求不能在此协议上使用"))),
            Err(e) => return Dispatch::Reply(Response::Error(e)),
        };
        // Scoped HTTP is a device-owner capability, not an Agent/Web raw transport.
        // Audit an explicit denial before approval or service lookup.
        if matches!(&body, Request::WorkspaceHttpConnect { .. }) && !matches!(&header.principal, Principal::Device) {
            let mut verdict = authz::decide(&Context { roster: &roster, me: self.me(), now: self.system.now() }, peer, &header.principal, &action);
            verdict.audit.outcome = Outcome::Deny(DenyReason::NoMatchingGrant);
            self.audit(&roster, &verdict.audit);
            return Dispatch::Reply(Response::Error(err(ErrorCode::Denied, "Workspace HTTP tunnel requires owner device identity")));
        }
        match self.gate(&roster, peer, &header.principal, &action) {
            Err(e) => return Dispatch::Reply(Response::Error(e)),
            Ok(approval::Gate::Ask) => return Dispatch::Ask { peer, header: Box::new(header), body: Box::new(body), action },
            Ok(approval::Gate::Allow) => {}
        }
        self.dispatch_authorized(peer, header, body, &roster, action)
    }

    /// 已经通过授权（或经本人批准）的请求：按种类处理。
    fn dispatch_authorized(&self, peer: NodeId, header: RequestHeader, body: Request, roster: &Roster, action: Action) -> Dispatch {
        let roster = roster.clone();
        let me = roster.device(self.me()).map(|d| d.name.clone()).unwrap_or_default();
        let mine = self.roster_version();
        let web = matches!(header.principal, Principal::Web { .. });
        if !web && mine > header.roster_version {
            // 对方的名册旧了，稍后在后台推过去。
            let _ = self.push_tx.send(peer);
        }
        Dispatch::Reply(match body {
            Request::NodeInfo => Response::NodeInfo(self.info()),
            Request::NodeProfile => Response::NodeProfile(self.node_profile()),
            Request::Exec(spec) | Request::ExecWithReason { spec, .. } => return Dispatch::Exec(spec),
            Request::SessionAttach { name, create, size } => {
                let guard = Some(Box::new(SessionGuard::new(peer, header.principal.clone(), action)));
                return Dispatch::Session { name, create, size, binding: SessionBinding::Legacy, guard };
            }
            Request::SessionAttachVerified { name, create, size, expected } => {
                // Same preflight, scoped approval and live revocation guard as manual attach.
                let guard = Some(Box::new(SessionGuard::new(peer, header.principal.clone(), action)));
                return Dispatch::Session { name, create, size, binding: SessionBinding::Verified(expected), guard };
            }
            Request::SessionList => Response::Sessions(self.session_list(|p| principal_sees(&roster, &header.principal, p))),
            Request::SvcList => Response::Services(self.service_list(&me, |a| principal_may(&roster, &header.principal, a))),
            Request::DriveInfo => self.drive_info(|ws| {
                let action = Action {
                    capability: Capability::parse("drive.read").expect("内置能力名合法"),
                    resource: match ResourcePath::parse(&format!("{me}/drive/{ws}")) {
                        Ok(r) => r,
                        Err(_) => return false,
                    },
                };
                principal_may(&roster, &header.principal, &action)
            }),
            Request::DriveRegister { ws } => self.drive_register(&ws),
            Request::DriveHave { ws, hashes } => self.drive_have(&ws, hashes),
            Request::DriveProfilePut { ws, name, files } => self.drive_profile_put(&ws, &name, files),
            Request::DriveProfileGet { ws, name } => self.drive_profile_get(&ws, &name),
            Request::HardwareList | Request::HardwareCapture { .. } => {
                Response::Error(err(ErrorCode::Denied, "常驻设备不提供网页硬件能力"))
            }
            Request::ShareOpen { .. }
            | Request::ShareDriveList { .. }
            | Request::ShareDriveRead { .. }
            | Request::ShareServiceConnect { .. }
            | Request::ShareSessionWatch { .. } => {
                Response::Error(err(ErrorCode::InvalidInput, "临时分享请求只能走网页协议"))
            }
            Request::VaultPush { name, entry } => self.handle_vault_push(peer, name, entry),
            Request::VaultPull => self.handle_vault_pull(peer),
            Request::VaultPushV2 { name, entry, policy } => self.handle_vault_push_v2(peer, name, entry, policy),
            Request::VaultPullV2 => self.handle_vault_pull_v2(peer),
            Request::DriveGet { ws, hashes } => match self.ws_exists(&ws) {
                true => return Dispatch::DriveGet { hashes },
                false => Response::Error(err(ErrorCode::NotFound, format!("{me} 上没有工作区 {ws}"))),
            },
            Request::DrivePush { ws, head, count } => match self.ws_exists(&ws) {
                true => return Dispatch::DrivePush { ws, head, count },
                false => Response::Error(err(ErrorCode::NotFound, format!("{me} 上没有工作区 {ws}"))),
            },
            Request::SvcHealth { name, probe } => {
                if probe {
                    if web {
                        return Dispatch::Reply(Response::Error(err(ErrorCode::Denied, "网页门户只查询已观测的健康结果")));
                    }
                    return Dispatch::ServiceHealth { peer, name };
                }
                match self.publisher_health(&name) {
                    Ok(report) => Response::ServiceHealth(report),
                    Err(e) => Response::Error(e),
                }
            }
            Request::SvcGroups | Request::SvcGroupConnect { .. } | Request::SvcGroupDatagram { .. } => {
                match self.dispatch_group(&me, &roster, &header.principal, &body) {
                    Some(Ok(port_groups::GroupDispatch::Pipe { addr, name })) => return Dispatch::Pipe { addr, name },
                    Some(Ok(port_groups::GroupDispatch::Datagram { addr, name })) => return Dispatch::Datagram { addr, name },
                    Some(Err(resp)) => resp,
                    None => Response::Error(internal("端口组请求没有被处理")),
                }
            }
            Request::WorkspaceHttpConnect { name } => {
                // One borrow: validate and capture the CURRENT registered address.
                // The stream opens only this captured HTTP endpoint, with no name re-lookup.
                if !matches!(&header.principal, Principal::Device) {
                    Response::Error(err(ErrorCode::Denied, "Workspace HTTP tunnel requires owner device identity"))
                } else {
                    match self.workspace_http_service_addr(&name) {
                        Ok(addr) => return Dispatch::Pipe { addr, name },
                        Err(e) => Response::Error(e),
                    }
                }
            }
            Request::SvcConnect { name } => match self.services.borrow().iter().find(|s| s.name == name).map(|s| (s.addr, s.proto == "udp")) {
                Some((_, true)) => Response::Error(err(
                    ErrorCode::InvalidInput,
                    format!("{me} 上的服务 {name} 是 UDP 服务：经完整节点按名字访问（{name}.{me}.internal）"),
                )),
                Some((addr, false)) => return Dispatch::Pipe { addr, name },
                None if self.port_groups.has(&name) => Response::Error(err(
                    ErrorCode::InvalidInput,
                    format!("{me} 上的 {name} 是多端口服务组：用 {me}.internal 按端口访问，或 nexus connect {me}/{name} --port <端口>"),
                )),
                None => Response::Error(err(ErrorCode::NotFound, format!("{me} 上没有发布服务 {name}"))),
            },
            Request::SvcDatagram { name } => match self.services.borrow().iter().find(|s| s.name == name) {
                Some(s) if s.proto == "udp" => return Dispatch::Datagram { addr: s.addr, name },
                None if self.port_groups.has(&name) => Response::Error(err(
                    ErrorCode::InvalidInput,
                    format!("{me} 上的 {name} 是多端口服务组：用 {me}.internal 按端口访问"),
                )),
                Some(s) => Response::Error(err(ErrorCode::InvalidInput, format!("{me} 上的服务 {name} 是 {}，不是 UDP 服务", s.proto))),
                None => Response::Error(err(ErrorCode::NotFound, format!("{me} 上没有发布服务 {name}"))),
            },
            Request::ExitConnect { ref target } | Request::ExitDatagram { ref target } => {
                if !self.exit_enabled.get() {
                    Response::Error(err(ErrorCode::Denied, format!("{me} 没有开放出口（在 {me} 上执行 nexus exit on）")))
                } else {
                    match Target::parse(target) {
                        Some(target) if matches!(body, Request::ExitDatagram { .. }) => {
                            return Dispatch::ExitDatagram { target };
                        }
                        Some(target) => return Dispatch::Exit { target },
                        None => Response::Error(err(ErrorCode::InvalidInput, format!("目标应当写成 主机:端口：{}", sanitize_error_echo(target)))),
                    }
                }
            }
            Request::SpeedTest { duration_ms } => match speed_test::SpeedSlot::take(&self.speed_test_busy) {
                Some(slot) => return Dispatch::SpeedTest { duration: speed_test::clamp_duration(duration_ms), slot },
                None => Response::Error(err(ErrorCode::InvalidState, format!("{me} 正在进行另一次测速，请稍后再试"))),
            },
            Request::SessionKill { name } => match self.session_kill(&name) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error(e),
            },
            Request::JobSubmit { capability, input, idempotency_key, ttl_ms } => {
                self.job_rpc_submit(peer, &header.principal, &roster, capability, input, idempotency_key, ttl_ms)
            }
            Request::JobStatus { job_id } => self.job_rpc_status(peer, &header.principal, &roster, &job_id),
            Request::JobResult { job_id } => self.job_rpc_result(peer, &header.principal, &roster, &job_id),
            Request::JobCancel { job_id } => self.job_rpc_cancel(peer, &header.principal, &roster, &job_id),
            Request::JobList { capability } => self.job_rpc_list(peer, &header.principal, &roster, capability),
            Request::JobListPage { capability, limit, cursor } => self.job_rpc_list_page(peer, &header.principal, &roster, capability, limit, cursor),
            _ => Response::Roster {
                roster: (mine > header.roster_version).then(|| self.trust.borrow().roster.clone()).flatten(),
                addrs: self.addr_hints(),
            },
        })
    }

    fn authority_owner(&self, peer: NodeId, principal: &Principal, request: task_authority::OwnerRequest)
        -> Result<task_authority::OwnerReply, WireError> {
        let trust = self.trust.borrow();
        let root = trust.root.ok_or_else(|| err(ErrorCode::Denied, "Authority requires enrollment"))?;
        let signed = trust.roster.as_ref().ok_or_else(|| err(ErrorCode::Denied, "Authority requires roster"))?;
        let mut service = self.task_authority.borrow_mut();
        let service = service.as_mut().ok_or_else(|| err(ErrorCode::InvalidState, "Task Authority disabled"))?;
        service.owner(&self.system, root, self.me(), signed, peer, principal, request)
            .map_err(|error| match error {
                task_authority::AuthorityError::Denied | task_authority::AuthorityError::Rejected =>
                    err(ErrorCode::Denied, "Task Authority request rejected"),
                _ => err(ErrorCode::InvalidState, "Task Authority storage unavailable or write uncertain"),
            })
    }

    async fn ctl_authority_owner(&self, authority: NodeId, request: task_authority::OwnerRequest)
        -> Result<CtlResponse, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::Denied, "Authority requires enrollment"))?;
        let device = roster.device(authority).ok_or_else(|| err(ErrorCode::Denied, "Authority not in roster"))?;
        if authority == self.me() {
            self.verify_cached_grant_if_present()?;
            return self.authority_owner(self.me(), &Principal::Device, request).map(CtlResponse::TaskAuthorityOwner);
        }
        match self.call_node(device, Request::TaskAuthorityOwner(request), None).await? {
            Response::TaskAuthorityOwner(reply) => Ok(CtlResponse::TaskAuthorityOwner(reply)),
            _ => Err(err(ErrorCode::UnsupportedVersion, "Task Authority response unsupported")),
        }
    }

    fn checked_owner_v2_response(root: PublicKey, authority: NodeId, owner: NodeId,
        request: &task_authority::OwnerRequest, response: Response)
        -> Result<CtlResponse, WireError> {
        match response {
            Response::TaskAuthorityOwnerV2 { root: actual_root, authority: actual_authority, reply }
                if actual_root == root && actual_authority == authority => {
                    use task_authority::{OwnerReply, OwnerRequest};
                    let valid = match (request, &reply) {
                        (OwnerRequest::Submit { target, capability, input, key, ttl_ms }, OwnerReply::Receipt(r)) => {
                            let ttl = if *ttl_ms == 0 { nexus_core_proto::job::DEFAULT_TTL_MS } else { *ttl_ms };
                            r.authority == authority && r.target == *target && r.job.owner == owner.to_string()
                                && r.job.id.len() == 64 && r.job.id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                                && r.job.capability == *capability && r.job.input == *input
                                && r.job.idempotency_key.as_deref() == Some(key.as_str())
                                && r.job.expires_at.0 == r.job.created_at.0.saturating_add(ttl)
                        }
                        (OwnerRequest::Status { id }, OwnerReply::Receipt(r)) =>
                            r.authority == authority && r.job.owner == owner.to_string() && r.job.id == *id,
                        (OwnerRequest::Cancel { .. }, OwnerReply::Canceled) => true,
                        _ => false,
                    };
                    if !valid { return Err(err(ErrorCode::Denied, "Task Authority owner reply does not match request")); }
                    Ok(CtlResponse::TaskAuthorityOwnerV2 { root, authority, reply })
                }
            Response::TaskAuthorityOwnerV2 { .. } => Err(err(ErrorCode::Denied, "Task Authority owner reply pin mismatch")),
            _ => Err(err(ErrorCode::UnsupportedVersion, "Task Authority Owner V2 response unsupported")),
        }
    }

    // Read-only native context. Boot and roster revision are generated by the
    // running daemon, not request input. This is not the caller's profile
    // activation token; the trusted profile manager must also guard that.
    fn ctl_authority_owner_context(&self) -> Result<CtlResponse, WireError> {
        self.verify_cached_grant_if_present()?;
        let trust = self.trust.borrow();
        let root = trust.root.ok_or_else(|| err(ErrorCode::Denied, "Task Authority requires enrollment"))?;
        let roster = trust.roster.as_ref().ok_or_else(|| err(ErrorCode::Denied, "Task Authority requires roster"))?;
        let checked = roster.verify(&root).map_err(|_| err(ErrorCode::Denied, "Task Authority roster identity mismatch"))?;
        let owner = self.me();
        if root.0 == [0; 32] || owner.0 == [0; 32] || self.policy_epoch == [0; 16]
            || checked.device(owner).is_none() {
            return Err(err(ErrorCode::Denied, "Task Authority owner context unavailable"));
        }
        Ok(CtlResponse::TaskAuthorityOwnerContext { root, owner, boot: self.policy_epoch,
            roster_generation: *self.roster_epoch.borrow() })
    }

    fn check_owner_bound_context(&self, root: PublicKey, owner: NodeId, boot: [u8; 16], roster_generation: u64)
        -> Result<(), WireError> {
        match self.ctl_authority_owner_context()? {
            CtlResponse::TaskAuthorityOwnerContext { root: r, owner: o, boot: b, roster_generation: g }
                if (r,o,b,g) == (root,owner,boot,roster_generation) => Ok(()),
            _ => Err(err(ErrorCode::Denied, "Task Authority owner context changed")),
        }
    }

    // Dedicated one-shot native path. Check after every connection await before
    // initiating the request, and again before accepting a response. No roster
    // push, connection-replace retry or V1 fallback under a retired context.
    // A send already initiated may have committed despite later invalidation.
    #[allow(clippy::too_many_arguments)]
    async fn ctl_authority_owner_bound_v2(&self, root: PublicKey, owner: NodeId,
        boot: [u8;16], roster_generation: u64, authority: NodeId,
        request: task_authority::OwnerRequest) -> Result<CtlResponse, WireError> {
        let current = || self.check_owner_bound_context(root, owner, boot, roster_generation);
        current()?;
        let roster = self.roster().ok_or_else(|| err(ErrorCode::Denied, "Authority requires enrollment"))?;
        let device = roster.device(authority).ok_or_else(|| err(ErrorCode::Denied, "Authority not in roster"))?;
        if matches!(&request, task_authority::OwnerRequest::Submit { capability, .. } if capability != "echo") {
            return Err(err(ErrorCode::Denied, "Task Authority V2 capability denied"));
        }
        if authority == self.me() {
            current()?;
            let reply = self.authority_owner(owner, &Principal::Device, request.clone())?;
            return Self::checked_owner_v2_response(root, authority, owner, &request,
                Response::TaskAuthorityOwnerV2 { root, authority, reply });
        }
        let unreachable = || err(ErrorCode::Unreachable, "Task Authority bound call uncertain");
        let conn = tokio::time::timeout(REQUEST_TIMEOUT, self.transport.connect(device.node_id, Proto::Rpc))
            .await.map_err(|_| unreachable())?.map_err(|_| unreachable())?;
        current()?;
        let mut stream = tokio::time::timeout(REQUEST_TIMEOUT, conn.open_bi())
            .await.map_err(|_| unreachable())?.map_err(|_| unreachable())?;
        let body = Request::TaskAuthorityOwnerV2 { root, authority, request: request.clone() };
        current()?;
        conn.set_priority(&mut stream, body.class().priority());
        let header = RequestHeader::new(self.roster_version(), Principal::Device, &body);
        let send = async {
            write_msg(&mut stream, &header).await?;
            stream.shutdown().await
        };
        tokio::time::timeout(REQUEST_TIMEOUT, send).await.map_err(|_| unreachable())?.map_err(|_| unreachable())?;
        let response = tokio::time::timeout(reply_wait(None), read_response(&mut stream))
            .await.map_err(|_| unreachable())?.map_err(|_| unreachable())?;
        current()?;
        match response {
            Response::Error(e) => Err(e),
            response => Self::checked_owner_v2_response(root, authority, owner, &request, response),
        }
    }

    async fn ctl_authority_owner_v2(&self, root: PublicKey, authority: NodeId, request: task_authority::OwnerRequest)
        -> Result<CtlResponse, WireError> {
        if self.trust.borrow().root != Some(root) {
            return Err(err(ErrorCode::Denied, "Task Authority owner root pin mismatch"));
        }
        let roster = self.roster().ok_or_else(|| err(ErrorCode::Denied, "Authority requires enrollment"))?;
        let device = roster.device(authority).ok_or_else(|| err(ErrorCode::Denied, "Authority not in roster"))?;
        if roster.device(self.me()).is_none() {
            return Err(err(ErrorCode::Denied, "Task Authority owner not in roster"));
        }
        if matches!(&request, task_authority::OwnerRequest::Submit { capability, .. } if capability != "echo") {
            return Err(err(ErrorCode::Denied, "Task Authority V2 capability denied"));
        }
        self.verify_cached_grant_if_present()?;
        if authority == self.me() {
            let reply = self.authority_owner(self.me(), &Principal::Device, request.clone())?;
            return Self::checked_owner_v2_response(root, authority, self.me(), &request,
                Response::TaskAuthorityOwnerV2 { root, authority, reply });
        }
        // Existing authenticated Device transport to exact roster ID. No fallback
        // to Owner V1 or direct jobs: an old peer returns UnsupportedVersion.
        let response = self.call_node(device, Request::TaskAuthorityOwnerV2 { root, authority, request: request.clone() }, None).await?;
        if self.trust.borrow().root != Some(root)
            || !self.roster().is_some_and(|r| r.device(authority).is_some() && r.device(self.me()).is_some()) {
            return Err(err(ErrorCode::Denied, "Task Authority owner pin changed during call"));
        }
        self.verify_cached_grant_if_present()?;
        Self::checked_owner_v2_response(root, authority, self.me(), &request, response)
    }

    fn authority_target(&self, peer: NodeId, principal: &Principal, request: task_authority::TargetRequest)
        -> Result<task_authority::TargetReply, WireError> {
        let trust = self.trust.borrow();
        let root = trust.root.ok_or_else(|| err(ErrorCode::Denied, "Authority requires enrollment"))?;
        let signed = trust.roster.as_ref().ok_or_else(|| err(ErrorCode::Denied, "Authority requires roster"))?;
        let mut service = self.task_authority.borrow_mut();
        let service = service.as_mut().ok_or_else(|| err(ErrorCode::InvalidState, "Task Authority disabled"))?;
        service.target(&self.system, root, self.me(), signed, peer, principal, request)
            .map_err(|error| match error {
                task_authority::AuthorityError::Denied | task_authority::AuthorityError::Rejected =>
                    err(ErrorCode::Denied, "Task Authority request rejected"),
                _ => err(ErrorCode::InvalidState, "Task Authority storage unavailable or write uncertain"),
            })
    }

    async fn ctl_authority_target(&self, root: PublicKey, authority: NodeId, request: task_authority::TargetRequest)
        -> Result<CtlResponse, WireError> {
        if self.trust.borrow().root != Some(root) { return Err(err(ErrorCode::Denied, "Task Authority root pin mismatch")); }
        let roster = self.roster().ok_or_else(|| err(ErrorCode::Denied, "Authority requires enrollment"))?;
        let device = roster.device(authority).ok_or_else(|| err(ErrorCode::Denied, "Authority not in roster"))?;
        if authority == self.me() {
            self.verify_cached_grant_if_present()?;
            return self.authority_target(self.me(), &Principal::Device, request).map(CtlResponse::TaskAuthorityTarget);
        }
        let response = self.call_node(device, Request::TaskAuthorityTarget { root, authority, request }, None).await?;
        if self.trust.borrow().root != Some(root) || !self.roster().is_some_and(|r| r.device(authority).is_some()) {
            return Err(err(ErrorCode::Denied, "Task Authority pin changed during call"));
        }
        match response {
            Response::TaskAuthorityTarget(reply) => Ok(CtlResponse::TaskAuthorityTarget(reply)),
            _ => Err(err(ErrorCode::UnsupportedVersion, "Task Authority response unsupported")),
        }
    }

    /// 处理加入协议上的邀请。邀请方不在本机名册里（本机还没有名册），
    /// 能证明它有权邀请的只有一次性随机数：只有看到加入码的人才知道它。
    fn handle_join(&self, body: Request) -> Response {
        let Request::JoinOffer { nonce, roster, addrs } = body else {
            return Response::Error(err(ErrorCode::InvalidInput, "加入协议上只接受邀请"));
        };
        let result = (|| {
            if self.trust.borrow().root.is_some() {
                return Err(err(ErrorCode::InvalidState, "本机已经属于一个网络"));
            }
            let pending = self.pending_join.borrow();
            let pending = pending.as_ref().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有在等待加入"))?;
            if self.system.now() >= pending.expires_at {
                return Err(err(ErrorCode::InvalidState, "加入码已过期"));
            }
            if pending.nonce != nonce {
                // 刚被换下的码在宽限期内仍然接受：界面换码、命令行加入和应用重启都会发起加入，
                // 管理设备可能正拿着刚被换下的码批准（JOIN_CODE_GRACE_MS）。
                let graced = pending
                    .previous
                    .as_ref()
                    .is_some_and(|(prev, exp)| *prev == nonce && self.system.now() < *exp);
                if !graced {
                    return Err(err(ErrorCode::Denied, "加入码不匹配"));
                }
            }
            let root = roster.roster.root;
            let verified = roster.verify(&root).map_err(|e| err(ErrorCode::InvalidInput, e.to_string()))?;
            if verified.device(self.me()).is_none() {
                return Err(err(ErrorCode::InvalidInput, "邀请的名册里没有本机"));
            }
            // 经网关入网（R135）：邀请必须来自网关所在的网络。
            if let Some(via) = pending.via {
                if verified.device(via).is_none() {
                    return Err(err(ErrorCode::Denied, "邀请的名册里没有本机经过的网关"));
                }
            }
            Ok(root)
        })();
        let root = match result {
            Ok(root) => root,
            Err(e) => return Response::Error(e),
        };
        let persist = || -> io::Result<()> {
            save(&self.system, KEY_ROOT_PUB, &root)?;
            save(&self.system, KEY_ROSTER, &roster)?;
            Ok(())
        };
        if let Err(e) = persist() {
            return Response::Error(internal(e));
        }
        {
            let mut trust = self.trust.borrow_mut();
            trust.root = Some(root);
            trust.roster = Some(roster);
            self.roster_epoch.send_modify(|v| *v += 1);
        }
        *self.pending_join.borrow_mut() = None;
        let _ = self.learn_hints(&addrs);
        Response::Ok
    }

    /// 向另一个节点发起一次调用。对方的名册比本机旧时，先把名册推过去再重试一次。
    async fn request(&self, to: &Device, body: Request, agent: Option<&AgentCredential>) -> io::Result<(Response, Option<nexus_core_proto::PathKind>)> {
        // 这次命令带着理由（M12.4）：先带理由发；对方版本较旧不认识时不带理由再发一次。
        if let Some(wrapped) = with_ctl_reason(&body, agent) {
            match Box::pin(self.request_plain(to, wrapped, agent)).await? {
                (Response::Error(e), _) if e.code == ErrorCode::UnsupportedVersion => {}
                done => return Ok(done),
            }
        }
        self.request_plain(to, body, agent).await
    }

    async fn request_plain(&self, to: &Device, body: Request, agent: Option<&AgentCredential>) -> io::Result<(Response, Option<nexus_core_proto::PathKind>)> {
        if let Err(e) = self.verify_cached_grant_if_present() {
            return Ok((Response::Error(e), None));
        }
        // 每次发送都重新签署：agent 的请求不能重复使用。
        let principal = self.principal_for(agent, to, &body).map_err(|e| io::Error::other(e.message))?;
        let (resp, path) = self.request_once(to.node_id, Proto::Rpc, principal, body.clone()).await?;
        if let Response::Error(WireError { code: ErrorCode::StaleRoster, .. }) = resp {
            self.push_roster(to.node_id).await?;
            let principal = self.principal_for(agent, to, &body).map_err(|e| io::Error::other(e.message))?;
            return self.request_once(to.node_id, Proto::Rpc, principal, body).await;
        }
        Ok((resp, path))
    }

    /// 本次请求的主体：本机设备，或代 agent 签署这一次具体的操作。
    fn principal_for(&self, agent: Option<&AgentCredential>, to: &Device, body: &Request) -> Result<Principal, WireError> {
        let Some(agent) = agent else { return Ok(Principal::Device) };
        let action = required_action(body, &to.name)?.ok_or_else(|| denied(&DenyReason::NoMatchingGrant))?;
        let mut nonce = [0u8; 16];
        self.system.random(&mut nonce);
        let assertion = Assertion { target: to.node_id, action, issued_at: self.system.now(), nonce };
        let signature = assertion.sign(&SecretKey::from_seed(agent.secret));
        Ok(Principal::Agent { cert: agent.cert.clone(), assertion, signature })
    }

    /// 判定一次访问并记入审计。agent 的请求还要通过重放检测。
    ///
    /// 不能等待的入口（本机的工作区操作）用它：命中 `ask` 时拒绝并说明，不会挂起（M12.1）。
    fn authorize(&self, roster: &Roster, peer: NodeId, principal: &Principal, action: &Action) -> Result<(), WireError> {
        match self.gate(roster, peer, principal, action)? {
            approval::Gate::Allow => Ok(()),
            approval::Gate::Ask => {
                self.audit_ask_unsupported(roster, peer, principal, action);
                Err(err(ErrorCode::Denied, "访问被拒绝：这个操作需要本人即时批准，但这个入口不支持等待审批（经另一台设备访问，或改用允许授权）"))
            }
        }
    }

    fn audit_ask_unsupported(&self, roster: &Roster, peer: NodeId, principal: &Principal, action: &Action) {
        let mut verdict = authz::decide(&Context { roster, me: self.me(), now: self.system.now() }, peer, principal, action);
        verdict.audit.outcome = Outcome::Deny(DenyReason::ApprovalCancelled);
        self.audit(roster, &verdict.audit);
    }

    fn audit(&self, roster: &Roster, event: &AuditEvent) {
        let peer_name = roster.device(event.peer).map(|d| d.name.clone()).unwrap_or_else(|| event.peer.short());
        if let Outcome::Deny(reason) = &event.outcome {
            nexus_fabric::diag::emit(
                "auth.deny",
                nexus_fabric::diag::json!({ "peer": event.peer.short(), "peer_name": peer_name, "reason": deny_text(reason) }),
            );
        }
        let record = AuditRecord { event: event.clone(), peer_name };
        if let Ok(frame) = nexus_wire::encode(&record) {
            let _ = self.system.append_log(LOG_AUDIT, &frame, AUDIT_LOG_MAX);
        }
    }

    fn read_audit(&self, limit: Option<u32>) -> Result<Vec<AuditRecord>, WireError> {
        let bytes = self.system.read_log(LOG_AUDIT).map_err(internal)?;
        let mut decoder = nexus_wire::FrameDecoder::default();
        decoder.push(&bytes);
        let mut records = Vec::new();
        while let Ok(Some(r)) = decoder.next_frame::<AuditRecord>() {
            records.push(r);
        }
        let keep = limit.map_or(records.len(), |n| n as usize);
        let skip = records.len().saturating_sub(keep);
        Ok(records.split_off(skip))
    }

    async fn request_once(
        &self,
        to: NodeId,
        proto: Proto,
        principal: Principal,
        body: Request,
    ) -> io::Result<(Response, Option<nexus_core_proto::PathKind>)> {
        // 建连和发送有自己的时限；等回应的时限由调用方定（agent 的请求可能要等审批，M12.1）。
        // R253：失败时若连接已被新连接取代，或淘汰掉这条（可能已僵尸的）缓存连接，
        // 就重新拨号重试一次；新拨连接再失败则如实报错，不无限重试。
        for retry_on_replace in [proto == Proto::Rpc, false] {
            let conn = tokio::time::timeout(REQUEST_TIMEOUT, self.transport.connect(to, proto))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "超时"))??;
            let send = async {
                let mut stream = conn.open_bi().await?;
                conn.set_priority(&mut stream, body.class().priority());
                let header = RequestHeader::new(self.roster_version(), principal.clone(), &body);
                write_msg(&mut stream, &header).await?;
                stream.shutdown().await?;
                Ok::<_, io::Error>(stream)
            };
            let mut stream = match tokio::time::timeout(REQUEST_TIMEOUT, send).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(_)) if retry_on_replace && (self.transport.connection_replaced(to, &conn) || self.transport.evict_connection(to, &conn)) => continue,
                Ok(Err(e)) => return Err(e),
                Err(_) if retry_on_replace && (self.transport.connection_replaced(to, &conn) || self.transport.evict_connection(to, &conn)) => continue,
                Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "超时")),
            };
            let resp = match read_response(&mut stream).await {
                Ok(resp) => resp,
                Err(_) if retry_on_replace && (self.transport.connection_replaced(to, &conn) || self.transport.evict_connection(to, &conn)) => continue,
                Err(e) => return Err(e),
            };
            drain(&mut stream).await;
            // 收到回应（哪怕是拒绝）就证明对端活着（R193）。例外是探测本身：
            // NodeInfo 被拒或对方自称是别的节点时这次不算，免得 ls 显示
            // 自相矛盾的「离线，最后在线 刚刚」。
            let identified = match &resp {
                Response::NodeInfo(info) => info.node_id == to,
                Response::Error(_) => !matches!(body, Request::NodeInfo),
                _ => true,
            };
            if identified {
                self.note_contact(to);
            }
            return Ok((resp, conn.path_kind()));
        }
        unreachable!()
    }

    async fn push_roster(&self, to: NodeId) -> io::Result<()> {
        let (rotations, roster) = {
            let t = self.trust.borrow();
            (t.rotations.clone(), t.roster.clone())
        };
        let addrs = self.addr_hints();
        // 若本机经历过根密钥轮换，先按顺序把轮换证书推过去，让错过轮换的离线设备能验证并切换到新根。
        for (rotation, step_roster) in rotations {
            let body = Request::RootRotate { rotation, roster: step_roster, addrs: addrs.clone() };
            let _ = self.request_once(to, Proto::Rpc, Principal::Device, body).await;
        }
        let Some(roster) = roster else { return Ok(()) };
        let body = Request::RosterPush { roster, addrs };
        match self.request_once(to, Proto::Rpc, Principal::Device, body).await?.0 {
            Response::Ok => {
                // 连接配置跟着名册走：新加入或错过推送的设备也拿到（旧版本不认识，忽略）。
                let _ = self.push_connectivity(to).await;
                Ok(())
            }
            other => Err(io::Error::other(format!("推送名册失败：{other:?}"))),
        }
    }

    /// 把当前名册推给除自己和 `except` 之外的所有设备，返回 (送达数, 未送达的设备名)。
    async fn broadcast_roster(&self, except: Option<NodeId>) -> (u32, Vec<String>) {
        let Some(roster) = self.roster() else { return (0, vec![]) };
        let targets: Vec<Device> = roster
            .devices
            .into_iter()
            .filter(|d| d.node_id != self.me() && Some(d.node_id) != except)
            .collect();
        let results = join_all(targets.iter().map(|d| async move {
            matches!(tokio::time::timeout(REQUEST_TIMEOUT, self.push_roster(d.node_id)).await, Ok(Ok(())))
        }))
        .await;
        let mut unreachable = Vec::new();
        let mut pushed = 0;
        for (d, ok) in targets.iter().zip(results) {
            if ok {
                pushed += 1;
            } else {
                unreachable.push(d.name.clone());
            }
        }
        (pushed, unreachable)
    }

    /// 处理一次本机控制调用。`agent` 不为空时，以该 agent 的身份执行，并且只能看到和做它被授权的事。
    pub async fn handle_ctl(&self, req: CtlRequest, agent: Option<AgentCredential>, server: CtlServer) {
        // 带理由的命令（M12.4，R116）：检查理由，然后在理由有效的范围内处理里面的命令。
        if let CtlRequest::WithReason { reason, request } = req {
            let bad = if reason.chars().count() > nexus_core_proto::approval::MAX_REASON_CHARS {
                Some("理由最长 256 个字符")
            } else if matches!(*request, CtlRequest::WithReason { .. } | CtlRequest::ExecWithReason { .. }) {
                Some("带理由的命令不能嵌套")
            } else {
                None
            };
            if let Some(why) = bad {
                let _ = server.tx.send(CtlResponse::Error(err(ErrorCode::InvalidInput, why))).await;
                return;
            }
            if let CtlRequest::Exec { node, spec } = *request {
                return Box::pin(self.handle_ctl(CtlRequest::ExecWithReason { node, spec, reason }, agent, server)).await;
            }
            return CTL_REASON.scope(reason, Box::pin(self.handle_ctl(*request, agent, server))).await;
        }
        if let Some(a) = &agent {
            if let Err(e) = self.check_credential(a, &req) {
                let _ = server.tx.send(CtlResponse::Error(e)).await;
                return;
            }
        }
        let agent_ref = agent.as_ref();
        let result = match req {
            CtlRequest::Exec { node, spec } => return self.exec(&node, spec, agent, server, None).await,
            CtlRequest::ExecWithReason { node, spec, reason } => return self.exec(&node, spec, agent, server, Some(reason)).await,
            CtlRequest::ApprovalList { node } => self.ctl_approval_list(node.as_deref()).await,
            CtlRequest::ApprovalListV2 { node } => self.ctl_approval_list_v2(node.as_deref()).await,
            CtlRequest::ApprovalDecideSigned { node, id, decision, signed_at, not_after, signature } => {
                self.ctl_approval_decide_signed(&node, &id, decision, signed_at, not_after, signature).await
            }
            CtlRequest::ApprovalSignPrepare { node, id, decision } => self.ctl_approval_sign_prepare(node.as_deref(), &id, decision).await,
            CtlRequest::SignerEnroll { enrollment, nodes } => self.ctl_signer_enroll(Some(enrollment), &nodes).await,
            CtlRequest::SignerUnenroll { nodes } => self.ctl_signer_enroll(None, &nodes).await,
            CtlRequest::SignerList => self.ctl_signer_list(),
            CtlRequest::SignerRemove { device } => self.ctl_signer_remove(&device),
            CtlRequest::SignerAllowSoftware { on } => self.ctl_signer_allow_software(on),
            CtlRequest::ApprovalDecide { node, id, decision } => self.ctl_approval_decide(node.as_deref(), &id, decision).await,
            CtlRequest::ApprovalRevokeGrants { node, agent: who } => self.ctl_approval_revoke(node.as_deref(), who.as_deref()).await,
            CtlRequest::ApprovalRules { node } => self.ctl_approval_rules(node.as_deref()).await,
            CtlRequest::AskHuman { spec, timeout_ms, to } => {
                self.ctl_ask_human(agent_ref, spec, timeout_ms, to, ctl_reason(), &server).await
            }
            CtlRequest::QuestionList { node } => self.ctl_question_list(node.as_deref()).await,
            CtlRequest::QuestionAnswer { node, id, reply } => self.ctl_question_answer(node.as_deref(), &id, reply).await,
            CtlRequest::Inbox => Box::pin(self.ctl_inbox()).await,
            CtlRequest::SensorCapture { node, kind, max_ms } => Box::pin(self.ctl_sensor_capture(agent_ref, &node, kind, max_ms)).await,
            CtlRequest::SensorStatus => Ok(CtlResponse::SensorStatus(self.sensor_status())),
            CtlRequest::SensorSet { kind, enabled, agents } => self.ctl_sensor_set(kind, enabled, agents),
            CtlRequest::SensorHostPoll { available } => Ok(self.ctl_sensor_host_poll(available)),
            CtlRequest::SensorHostFulfil { id, result } => self.ctl_sensor_host_fulfil(&id, result),
            CtlRequest::TaskAuthorityOwner { authority, request } => {
                if agent_ref.is_some() { Err(err(ErrorCode::Denied, "Task Authority requires Device")) }
                else { Box::pin(self.ctl_authority_owner(authority, request)).await }
            }
            CtlRequest::TaskAuthorityOwnerContext => {
                if agent_ref.is_some() { Err(err(ErrorCode::Denied, "Task Authority requires Device")) }
                else { self.ctl_authority_owner_context() }
            }
            CtlRequest::TaskAuthorityOwnerV2 { root, authority, request } => {
                if agent_ref.is_some() { Err(err(ErrorCode::Denied, "Task Authority requires Device")) }
                else { Box::pin(self.ctl_authority_owner_v2(root, authority, request)).await }
            }
            CtlRequest::TaskAuthorityOwnerBoundV2 { root, owner, boot, roster_generation, authority, request } => {
                if agent_ref.is_some() { Err(err(ErrorCode::Denied, "Task Authority requires Device")) }
                else { Box::pin(self.ctl_authority_owner_bound_v2(root, owner, boot, roster_generation, authority, request)).await }
            }
            CtlRequest::TaskAuthorityTarget { root, authority, request } => {
                if agent_ref.is_some() { Err(err(ErrorCode::Denied, "Task Authority requires Device")) }
                else { Box::pin(self.ctl_authority_target(root, authority, request)).await }
            }
            CtlRequest::JobSubmit { node, capability, input, idempotency_key, ttl_ms } => {
                Box::pin(self.ctl_job_submit(agent_ref, node, capability, input, idempotency_key, ttl_ms)).await
            }
            CtlRequest::JobStatus { node, job_id } => Box::pin(self.ctl_job_status(agent_ref, node, job_id)).await,
            CtlRequest::JobResult { node, job_id } => Box::pin(self.ctl_job_result(agent_ref, node, job_id)).await,
            CtlRequest::JobCancel { node, job_id } => Box::pin(self.ctl_job_cancel(agent_ref, node, job_id)).await,
            CtlRequest::JobList { node, capability } => Box::pin(self.ctl_job_list(agent_ref, node, capability)).await,
            CtlRequest::JobListPage { node, capability, limit, cursor } => Box::pin(self.ctl_job_list_page(agent_ref, node, capability, limit, cursor)).await,
            CtlRequest::JobClaim { .. } | CtlRequest::JobComplete { .. } | CtlRequest::JobFail { .. } => {
                Err(err(ErrorCode::UnsupportedVersion, "旧版 worker 不支持领取代次；请升级 CLI"))
            }
            CtlRequest::JobClaimV2 { capability, worker, lease_ms }
            | CtlRequest::JobClaimV3 { capability, worker, lease_ms } => self.ctl_job_claim(capability, worker, lease_ms),
            CtlRequest::JobRenewV2 { job_id, worker, attempt, lease_ms } => self.ctl_job_renew(job_id, worker, attempt, lease_ms),
            CtlRequest::JobCompleteV2 { job_id, worker, attempt, result } => self.ctl_job_complete(job_id, worker, attempt, result),
            CtlRequest::JobFailV2 { job_id, worker, attempt, code, message, retryable } => {
                self.ctl_job_fail(job_id, worker, attempt, code, message, retryable)
            }
            CtlRequest::PushStatus => Ok(CtlResponse::PushStatus(self.push_status())),
            CtlRequest::PushSet { endpoint } => Box::pin(self.ctl_push_set(endpoint)).await,
            CtlRequest::PushWake { message } => Ok(self.ctl_push_wake(&message)),
            CtlRequest::WithReason { .. } => Err(err(ErrorCode::InvalidInput, "带理由的命令不能嵌套")),
            CtlRequest::ApprovalTimeout { ms } => self.ctl_approval_timeout(ms),
            CtlRequest::Approver { device, on } => self.ctl_approver(device.as_deref(), on),
            CtlRequest::Drive(req) => return self.drive(req, agent, server).await,
            CtlRequest::Attach { node, session, size, create } => return self.attach(&node, session, size, create, agent, server).await,
            CtlRequest::Status => Ok(CtlResponse::Status(self.local_status())),
            CtlRequest::Paths { device } => self.paths(device.as_deref()).map(CtlResponse::Paths),
            CtlRequest::Upgrade { .. } | CtlRequest::UpgradeStatus | CtlRequest::UpgradeRollback => {
                Err(err(ErrorCode::InvalidState, "这个常驻程序不支持升级（只有命令行的 nexus daemon 支持）"))
            }
            CtlRequest::Interfaces { set } => self.interfaces(set).map(CtlResponse::Interfaces),
            CtlRequest::RemoteStatus { node } => self.remote_status(&node, agent_ref).await.map(CtlResponse::Status),
            CtlRequest::Init { name } => self.init(name).map(CtlResponse::Init),
            CtlRequest::JoinStart => self.join_start().await,
            CtlRequest::Approve { code, name } => self.approve(&code, name).await.map(CtlResponse::Membership),
            CtlRequest::Revoke { name } => self.revoke(&name).await.map(CtlResponse::Membership),
            CtlRequest::Recover { code } => self.recover(&code).await.map(CtlResponse::Membership),
            CtlRequest::RootRotate => self.rotate_root().await.map(CtlResponse::RootRotated),
            CtlRequest::List => Ok(CtlResponse::List(self.list(agent_ref, ProbeMode::Explicit).await)),
            CtlRequest::CachedList => Ok(CtlResponse::List(self.cached_list(agent_ref))),
            // R281：保留的后台主动探测面（受 `ProbeMode::Background` 失败退避约束，当前无生产调用方；
            // 桌面升级确认有 `confirm_ms` 截止，改走显式 `List` 豁免退避，避免退避窗口造成伪回滚）。
            CtlRequest::BackgroundList => Ok(CtlResponse::List(self.list(agent_ref, ProbeMode::Background).await)),
            CtlRequest::SetPowerMode { mode } => {
                let mode = nexus_net_core::power::PowerMode::parse(&mode);
                self.set_power_policy(nexus_net_core::power::PowerPolicy::for_mode(mode));
                Ok(CtlResponse::Ok)
            }
            CtlRequest::SessionList { node } => self.remote_session_list(&node, agent_ref).await.map(CtlResponse::Sessions),
            CtlRequest::SessionKill { node, session } => {
                self.remote_session_kill(&node, &session, agent_ref).await.map(|()| CtlResponse::Ok)
            }
            CtlRequest::AgentIssue { label, grants, ttl_ms } => self.agent_issue(label, &grants, ttl_ms).map(CtlResponse::AgentIssued),
            CtlRequest::AgentRevoke { agent } => self.agent_revoke(&agent).await.map(CtlResponse::AgentRevoked),
            CtlRequest::AgentList => self.agent_list().map(CtlResponse::Agents),
            CtlRequest::Audit { limit } => self.read_audit(limit).map(CtlResponse::Audit),
            CtlRequest::SshHostKey { node } => self.ssh_host_key(&node, agent_ref).map(CtlResponse::SshHostKey),
            CtlRequest::WebEnroll { label, grants, ttl_ms, page } => {
                let page = page
                    .or_else(|| self.roster().and_then(|r| r.anchor))
                    .unwrap_or_else(|| DEFAULT_WEB_PAGE.to_string());
                self.web_enroll_start(label, &grants, ttl_ms, page.trim_end_matches('/')).map(CtlResponse::WebEnroll)
            }
            CtlRequest::WebList => self.web_list().map(CtlResponse::WebKeys),
            CtlRequest::WebRevoke { label } => self.web_revoke(&label).await.map(CtlResponse::WebRevoked),
            CtlRequest::HardwareList { node_id, hint } => {
                self.hardware_rpc(node_id, &hint, Request::HardwareList).await.and_then(|r| match r {
                    Response::HardwareList(list) => Ok(CtlResponse::HardwareList(list)),
                    Response::Error(e) => Err(e),
                    other => Err(internal(format!("网页节点的回应无法理解：{other:?}"))),
                })
            }
            CtlRequest::HardwareCapture { node_id, hint, kind } => {
                self.hardware_rpc(node_id, &hint, Request::HardwareCapture { kind }).await.and_then(|r| match r {
                    Response::HardwareCapture(cap) => Ok(CtlResponse::HardwareCapture(cap)),
                    Response::Error(e) => Err(e),
                    other => Err(internal(format!("网页节点的回应无法理解：{other:?}"))),
                })
            }
            CtlRequest::ShareCreate { target, ttl_ms, max_uses, page } => {
                self.share_create_checked(target, ttl_ms, max_uses, page).await.map(CtlResponse::ShareCreated)
            }
            CtlRequest::ShareList => self.share_list().map(CtlResponse::Shares),
            CtlRequest::ShareRevoke { id } => self.share_revoke(&id).map(CtlResponse::ShareRevoked),
            CtlRequest::VaultPut { name, value, devices } => {
                self.vault_put(name, value, devices, None, agent_ref).await.map(CtlResponse::VaultPut)
            }
            CtlRequest::VaultGet { name } => {
                self.vault_get(&name, agent_ref).await.map(|value| CtlResponse::VaultValue { name, value })
            }
            CtlRequest::VaultGrantSet { name, devices, version } => {
                self.vault_grant_set(name, devices, version, agent_ref).await.map(CtlResponse::VaultPut)
            }
            CtlRequest::VaultList => self.vault_list(agent_ref).map(CtlResponse::VaultList),
            CtlRequest::VaultListV2 => self.vault_list_v2(agent_ref).map(CtlResponse::VaultListV2),
            CtlRequest::VaultPutV2 { name, value, devices, policy } => {
                self.vault_put(name, value, devices, policy, agent_ref).await.map(CtlResponse::VaultPut)
            }
            CtlRequest::VaultPolicySet { name, policy, version } => {
                self.vault_policy_set(name, policy, version, agent_ref).await.map(CtlResponse::VaultPut)
            }
            CtlRequest::VaultRm { name } => self.vault_rm(&name, agent_ref).await.map(|()| CtlResponse::Ok),
            CtlRequest::VaultSync => self.vault_sync().await.map(CtlResponse::VaultList),
            CtlRequest::VaultRotateNeeded { device } => {
                self.vault_rotate_needed(device.as_deref()).map(CtlResponse::VaultRotateNeeded)
            }
            CtlRequest::AnchorSet { url } => self.anchor_set(url).await.map(CtlResponse::Anchor),
            CtlRequest::Connectivity(req) => self.ctl_connectivity(req).await,
            CtlRequest::Connect { node, name } => return self.connect(&node, &name, None, agent, server, false, false).await,
            CtlRequest::ConnectGroup { node, name, port } => return self.connect(&node, &name, Some(port), agent, server, false, false).await,
            CtlRequest::WorkspaceHttpConnect { node, name, hedged } => return self.connect(&node, &name, None, agent, server, true, hedged).await,
            CtlRequest::PublishGroup { name, host, ports } => self.publish_group(name, host, ports).map(|path| CtlResponse::Published { path }),
            CtlRequest::ServiceGroups { node } => {
                self.remote_groups(&node, agent_ref).await.map(|(node, groups)| CtlResponse::ServiceGroups { node, groups })
            }
            CtlRequest::Publish { name, addr, proto, env } => self.publish(name, addr, proto, env).map(|path| CtlResponse::Published { path }),
            CtlRequest::Unpublish { name } => self.unpublish(&name).map(|()| CtlResponse::Ok),
            CtlRequest::LocalServiceRegistrations => Ok(CtlResponse::LocalServiceRegistrations(self.local_service_registrations())),
            CtlRequest::LocalServiceRegistrationsV2 => Ok(CtlResponse::LocalServiceRegistrationsV2(self.local_service_registrations_v2())),
            CtlRequest::LocalServiceRemove { name, revision } => self.local_service_remove(&name, revision).map(|()| CtlResponse::Ok),
            CtlRequest::ServiceHealth { node, name, probe } => {
                let cancelled = server.tx.clone();
                let result = tokio::select! {
                    _ = cancelled.closed() => return,
                    result = self.ctl_service_health(&node, &name, probe, agent_ref) => result,
                };
                result.map(CtlResponse::ServiceHealth)
            }
            CtlRequest::ServiceHealthConfigure { name, check } => self.health_configure(&name, check).map(|()| CtlResponse::Ok),
            CtlRequest::Services { node } => {
                self.remote_services(&node, agent_ref).await.map(|(node, services)| CtlResponse::Services { node, services })
            }
            CtlRequest::RouteAdd { rule } => self.route_add(rule).map(|index| CtlResponse::RouteAdded { index }),
            CtlRequest::RouteRm { index } => self.route_rm(index).map(|()| CtlResponse::Ok),
            CtlRequest::ExitTag { device, region, stable, clear } => self.ctl_exit_tag(device, region, stable, clear),
            CtlRequest::ExitTags => Ok(self.ctl_exit_tags()),
            CtlRequest::ExitPolicySet { name, constraint } => self.ctl_exit_policy_set(name, constraint),
            CtlRequest::ExitPolicyRm { name } => self.ctl_exit_policy_rm(&name),
            CtlRequest::ExitPolicyList => Ok(self.ctl_exit_policy_list()),
            CtlRequest::ExitPolicyExplain { name } => self.ctl_exit_policy_explain(&name),
            CtlRequest::RoutePaths => Ok(CtlResponse::RoutePaths(self.path_report())),
            CtlRequest::ExitSet { enabled } => {
                self.exit_enabled.set(enabled);
                save(&self.system, KEY_EXIT, &enabled).map_err(internal).map(|()| CtlResponse::Exit { enabled })
            }
            CtlRequest::TunShow => Ok(CtlResponse::Tun(self.tun_info().map(|t| nexus_wire::TunReport {
                name: t.name,
                net: format!("{}/{}", t.net.0, t.net.1),
                dns: t.dns.to_string(),
            }))),
            CtlRequest::ExitShow => Ok(CtlResponse::Exit { enabled: self.exit_enabled.get() }),
            CtlRequest::RouteList => Ok(CtlResponse::Routes(self.routes.borrow().rules.clone())),
            CtlRequest::RouteExplain { target } => match self.route_explain(&target) {
                Ok(RouteExplanation::Device { device, port, .. }) => Ok(CtlResponse::Explained(self.explain_device(&device, port).await)),
                other => other.map(CtlResponse::Explained),
            },
            CtlRequest::RouteImport { rules, replace } => {
                self.route_import(rules, replace).map(|(total, audit)| CtlResponse::RouteImported { total, audit })
            }
            CtlRequest::RouteAppendIfUnchanged { rule, expected } => {
                self.route_append_if_unchanged(rule, expected).map(|(total, audit)| CtlResponse::RouteImported { total, audit })
            }
            CtlRequest::RouteRemoveIfUnchanged { index, expected } => {
                self.route_remove_if_unchanged(index, expected).map(|(total, audit)| CtlResponse::RouteImported { total, audit })
            }
            CtlRequest::RouteReplaceIfUnchanged { index, rule, expected } => {
                self.route_replace_if_unchanged(index, rule, expected).map(|(total, audit)| CtlResponse::RouteImported { total, audit })
            }
            CtlRequest::RouteRollback => self.route_rollback().map(|()| CtlResponse::Ok),
            CtlRequest::RouteAudit => {
                // R151：全局规则的审计之后接上交叉规则的审计（编号是 nexus route app ls 的编号，种类以 app_ 开头）。
                let mut audit = route::audit_rules(&self.routes.borrow().rules);
                audit.issues.extend(managed_policy::audit_app_domain_routes(&self.managed_policy.borrow().current));
                Ok(CtlResponse::RouteAudit(audit))
            }
            CtlRequest::RouteAppAdd { rule } => self
                .route_app_add(rule)
                .map(|(index, warnings)| CtlResponse::RouteAppAdded { index, warnings }),
            CtlRequest::RouteAppRm { index } => self.route_app_rm(index).map(|()| CtlResponse::Ok),
            CtlRequest::RouteAppList => Ok(CtlResponse::RouteApps(self.app_domain_routes())),
            CtlRequest::RouteExplainApp { target, app } => match self.route_explain_app(&target, &app) {
                Ok(RouteExplanation::Device { device, port, .. }) => Ok(CtlResponse::Explained(self.explain_device(&device, port).await)),
                other => other.map(CtlResponse::Explained),
            },
            CtlRequest::DnsRuleAdd { rule } => self.dns_rule_add(rule).map(|()| CtlResponse::Ok),
            CtlRequest::DnsRuleRm { id } => self.dns_rule_rm(&id).map(|()| CtlResponse::Ok),
            CtlRequest::DnsRuleList => Ok(CtlResponse::DnsRules(self.dns_rules.borrow().rules.clone())),
            CtlRequest::DnsRulesChangeIfUnchanged { expected, change } => self.dns_change_if_unchanged(expected, change).map(|()| CtlResponse::Ok),
            CtlRequest::DnsExplain { domain } => Ok(CtlResponse::DnsExplained(dns_policy::evaluate_dns(&domain, &self.dns_rules.borrow().rules))),
            CtlRequest::FlowRecent { limit } => Ok(CtlResponse::Flows(self.flows.borrow().recent(limit as usize))),
            CtlRequest::FlowDecisions { limit } => Ok(CtlResponse::FlowDecisions(self.flow_records(limit))),
            CtlRequest::FlowDecision { flow_id } => self.flow_record(flow_id)
                .map(|flow| CtlResponse::FlowDecisions(vec![flow]))
                .ok_or_else(|| err(ErrorCode::NotFound, format!("没有本次启动内的流记录 #{flow_id}"))),
            CtlRequest::HttpRuleAdd { rule } => self.http_rule_add(rule).map(|()| CtlResponse::Ok),
            CtlRequest::HttpRuleRm { id } => self.http_rule_rm(&id).map(|()| CtlResponse::Ok),
            CtlRequest::HttpRuleList => Ok(CtlResponse::HttpRules(self.http_rules.borrow().rules.clone())),
            CtlRequest::HttpFaultRulesChangeIfUnchanged { expected, change } =>
                self.http_fault_rule_change(expected, change).map(|()| CtlResponse::Ok),
            CtlRequest::AnchorShow => Ok(CtlResponse::Anchor(AnchorReport {
                anchor: self.roster().and_then(|r| r.anchor),
                roster_version: self.roster_version(),
                pushed: 0,
                unreachable: vec![],
            })),
            CtlRequest::EnrollmentInvite { ttl_secs, discovery_url } => {
                self.enrollment_invite(ttl_secs, discovery_url).await
            }
            CtlRequest::EnrollmentRequest { invite, name, platform, discovery_url } => {
                self.enrollment_request(&invite, name, platform, discovery_url).await
            }
            CtlRequest::EnrollmentStatus { request_id } => self.enrollment_status(request_id).await,
            CtlRequest::EnrollmentList => self.enrollment_list().await,
            CtlRequest::EnrollmentApproverManage(command) => self.manage_enrollment_approvers(command).await,
            CtlRequest::EnrollmentApproverReadInbox { signer } => self.read_mobile_enrollment_inbox(&signer).await,
            CtlRequest::EnrollmentApproverSubmit { signer, request_id, decision } => {
                self.submit_mobile_enrollment_decision(&signer, &request_id, decision).await
            }
            CtlRequest::EnrollmentApprove { request_id, name } => self.enrollment_approve(&request_id, name).await,
            CtlRequest::EnrollmentApproveStart { request_id, name } => {
                self.enrollment_approve_start(request_id, name, server).await;
                return;
            }
            CtlRequest::EnrollmentApproveProgress { operation_id } => self.enrollment_approve_progress(&operation_id),
            CtlRequest::EnrollmentReject { request_id, reason } => self.enrollment_reject(&request_id, reason).await,
            CtlRequest::EnrollmentRevoke { device, reason } => {
                self.enrollment_revoke(&device, reason).await.map(CtlResponse::Membership)
            }
            CtlRequest::ManagedNode { node, request } => self.ctl_managed_node(&node, request).await,
            CtlRequest::ManagedGrantSet { node, scopes } => self.ctl_managed_grant_set(&node, scopes),
            CtlRequest::ManagedGrantList => Ok(self.ctl_managed_grants()),
            CtlRequest::ManagedPolicyPending => self.managed_policy_pending().map(CtlResponse::ManagedPolicyPending),
            CtlRequest::ManagedPolicyConfirm { publisher, operation_id, approve } => self
                .managed_policy_confirm(publisher, operation_id, approve)
                .map(|operation| CtlResponse::Managed(nexus_wire::management::ManagedResponse::Operation(operation))),
            CtlRequest::ManagedApply { node, preview, operation_id, candidate, queue } => {
                self.ctl_managed_apply(&node, preview, operation_id, candidate, queue).await
            }
            CtlRequest::DiscoveryStatus => Ok(self.discovery_status()),
            CtlRequest::DiscoveryMigrate { url, pinned_ca_sha256 } => {
                self.discovery_migrate(&url, pinned_ca_sha256).await
            }
            CtlRequest::UnifiedRoutesSet { input } => self.set_unified_routes(input),
            CtlRequest::UnifiedRoutesStatus => Ok(self.unified_routes_status()),
            CtlRequest::UnifiedRouteRevision =>
                Ok(CtlResponse::UnifiedRouteRevision { epoch: self.policy_epoch, revision: self.policy_revision.get() }),
            CtlRequest::UnifiedRoutesSetIfCurrent { epoch, revision, input } => {
                if epoch != self.policy_epoch || revision != self.policy_revision.get() {
                    Err(err(ErrorCode::InvalidState, "统一分流预览之后策略已变化，请重新预检"))
                } else {
                    self.set_unified_routes(Some(input))
                }
            }
            CtlRequest::RouteDefaultShow => Ok(CtlResponse::DefaultOutbound(self.default_outbound.borrow().clone())),
            CtlRequest::RouteDefaultSet { outbound } => self.route_default_set(outbound).map(CtlResponse::DefaultOutbound),
            CtlRequest::RecoveryStatus => self.recovery_status().map(CtlResponse::RecoveryReadiness),
            CtlRequest::RecoveryAck { code } => self.recovery_ack(code.as_deref()).map(CtlResponse::RecoveryReadiness),
            CtlRequest::RecoverySharesCreate { threshold, to } => {
                self.recovery_shares_create(threshold, &to).await.map(CtlResponse::RecoverySharesCreated)
            }
            CtlRequest::RecoverySharesStatus => self.recovery_shares_status().map(CtlResponse::RecoverySharesStatus),
            CtlRequest::RecoverySharesRequests => self.recovery_share_requests().map(CtlResponse::RecoveryShareRequests),
            CtlRequest::RecoverySharesDecide { id, release } => {
                self.recovery_share_decide(&id, release).map(CtlResponse::RecoveryShareRequests)
            }
            CtlRequest::RecoverFromShares => self.recover_from_shares().await.map(CtlResponse::RecoverFromShares),
            CtlRequest::NodeProfile => Ok(CtlResponse::NodeProfile(self.node_profile())),
            CtlRequest::HostGroupSet { label } => self.ctl_host_group_set(label),
            CtlRequest::LocalNetwork => Ok(CtlResponse::LocalNetwork(self.local_network())),
            CtlRequest::SpeedTest { device, seconds } => Box::pin(self.ctl_speed_test(device.as_deref(), seconds, agent_ref)).await,
            CtlRequest::DnsProbe { name, full_capture } => self
                .dns_probe(&name, full_capture, DNS_PROBE_TIMEOUT)
                .await
                .map(CtlResponse::DnsProbed),
            CtlRequest::ManagedPolicyStatus => self.managed_policy_status().map(CtlResponse::ManagedPolicyStatus),
        };
        let _ = server.tx.send(result.unwrap_or_else(CtlResponse::Error)).await;
    }

    /// 带凭据的控制调用：凭据必须属于本网络，而且 agent 不能做管理操作。
    fn check_credential(&self, agent: &AgentCredential, req: &CtlRequest) -> Result<(), WireError> {
        if matches!(req, CtlRequest::WorkspaceHttpConnect { .. }) {
            return Err(err(ErrorCode::Denied, "Workspace HTTP tunnel requires local owner"));
        }
        if matches!(req, CtlRequest::TaskAuthorityOwner { .. } | CtlRequest::TaskAuthorityTarget { .. } | CtlRequest::TaskAuthorityOwnerV2 { .. } | CtlRequest::TaskAuthorityOwnerContext | CtlRequest::TaskAuthorityOwnerBoundV2 { .. }) {
            return Err(err(ErrorCode::Denied, "Task Authority requires Device"));
        }
        if matches!(req, CtlRequest::FlowDecisions { .. } | CtlRequest::FlowDecision { .. }) {
            return Err(err(ErrorCode::Denied, "仅本机控制者可读取实际连接记录"));
        }
        if matches!(req, CtlRequest::DnsProbe { .. }) {
            return Err(err(ErrorCode::Denied, "仅本机控制者可做 DNS 解析探测"));
        }
        let admin = matches!(
            req,
            CtlRequest::Init { .. }
                | CtlRequest::Recover { .. }
                | CtlRequest::JoinStart
                | CtlRequest::Approve { .. }
                | CtlRequest::Revoke { .. }
                | CtlRequest::RootRotate
                | CtlRequest::AgentIssue { .. }
                | CtlRequest::AgentRevoke { .. }
                | CtlRequest::AgentList
                | CtlRequest::Audit { .. }
                | CtlRequest::WebEnroll { .. }
                | CtlRequest::WebList
                | CtlRequest::WebRevoke { .. }
                | CtlRequest::HardwareList { .. }
                | CtlRequest::HardwareCapture { .. }
                | CtlRequest::ShareCreate { .. }
                | CtlRequest::ShareList
                | CtlRequest::ShareRevoke { .. }
                | CtlRequest::VaultPut { .. }
                | CtlRequest::VaultRm { .. }
                | CtlRequest::VaultSync
                | CtlRequest::VaultRotateNeeded { .. }
                | CtlRequest::AnchorSet { .. }
                | CtlRequest::AnchorShow
                | CtlRequest::Connectivity(_)
                | CtlRequest::Publish { .. }
                | CtlRequest::PublishGroup { .. }
                | CtlRequest::Unpublish { .. }
                | CtlRequest::LocalServiceRegistrations
                | CtlRequest::LocalServiceRegistrationsV2
                | CtlRequest::LocalServiceRemove { .. }
                | CtlRequest::ServiceHealthConfigure { .. }
                | CtlRequest::RouteAdd { .. }
                | CtlRequest::RouteRm { .. }
                | CtlRequest::RouteAppAdd { .. }
                | CtlRequest::RouteAppRm { .. }
                | CtlRequest::RouteAppendIfUnchanged { .. }
                | CtlRequest::RouteRemoveIfUnchanged { .. }
                | CtlRequest::RouteReplaceIfUnchanged { .. }
                | CtlRequest::VaultGrantSet { .. }
                | CtlRequest::VaultPutV2 { .. }
                | CtlRequest::VaultPolicySet { .. }
                | CtlRequest::RouteDefaultSet { .. }
                | CtlRequest::UnifiedRoutesSet { .. }
                | CtlRequest::UnifiedRoutesStatus
                | CtlRequest::UnifiedRouteRevision
                | CtlRequest::UnifiedRoutesSetIfCurrent { .. }
                | CtlRequest::DnsRulesChangeIfUnchanged { .. }
                | CtlRequest::HttpFaultRulesChangeIfUnchanged { .. }
                | CtlRequest::HostGroupSet { .. }
                | CtlRequest::ExitSet { .. }
                | CtlRequest::ExitTag { .. }
                | CtlRequest::ExitPolicySet { .. }
                | CtlRequest::ExitPolicyRm { .. }
                | CtlRequest::Interfaces { set: Some(_) }
                | CtlRequest::EnrollmentInvite { .. }
                | CtlRequest::EnrollmentRequest { .. }
                | CtlRequest::EnrollmentStatus { .. }
                | CtlRequest::EnrollmentList
                | CtlRequest::EnrollmentApproverManage(_)
                | CtlRequest::EnrollmentApproverReadInbox { .. }
                | CtlRequest::EnrollmentApproverSubmit { .. }
                | CtlRequest::EnrollmentApprove { .. }
                | CtlRequest::EnrollmentApproveStart { .. }
                | CtlRequest::EnrollmentApproveProgress { .. }
                | CtlRequest::EnrollmentReject { .. }
                | CtlRequest::EnrollmentRevoke { .. }
                | CtlRequest::ManagedNode { .. }
                | CtlRequest::ManagedGrantSet { .. }
                | CtlRequest::ManagedGrantList
                | CtlRequest::ManagedApply { .. }
                | CtlRequest::ManagedPolicyPending
                | CtlRequest::ManagedPolicyStatus
                | CtlRequest::ManagedPolicyConfirm { .. }
                | CtlRequest::DiscoveryStatus
                | CtlRequest::DiscoveryMigrate { .. }
                | CtlRequest::RecoveryStatus
                | CtlRequest::RecoveryAck { .. }
                | CtlRequest::RecoverySharesCreate { .. }
                | CtlRequest::RecoverySharesStatus
                | CtlRequest::RecoverySharesRequests
                | CtlRequest::RecoverySharesDecide { .. }
                | CtlRequest::RecoverFromShares
                | CtlRequest::SensorStatus
                | CtlRequest::SensorSet { .. }
                | CtlRequest::SensorHostPoll { .. }
                | CtlRequest::SensorHostFulfil { .. }
                | CtlRequest::PushStatus
                | CtlRequest::PushSet { .. }
                | CtlRequest::PushWake { .. }
                | CtlRequest::JobClaim { .. }
                | CtlRequest::JobComplete { .. }
                | CtlRequest::JobFail { .. }
                | CtlRequest::JobClaimV2 { .. }
                | CtlRequest::JobCompleteV2 { .. }
                | CtlRequest::JobFailV2 { .. }
                | CtlRequest::JobClaimV3 { .. }
                | CtlRequest::JobRenewV2 { .. }
                | CtlRequest::SetPowerMode { .. }
        );
        if admin {
            return Err(err(ErrorCode::Denied, "agent 不能执行管理操作"));
        }
        // 审批接口（M12.1，R99）：agent 凭据无论持有什么授权都不能用，尝试记入本机审计。
        let approval_what = match req {
            CtlRequest::ApprovalList { .. } => Some("approval.list"),
            CtlRequest::ApprovalDecide { .. } => Some("approval.decide"),
            CtlRequest::ApprovalRevokeGrants { .. } => Some("approval.revoke"),
            CtlRequest::ApprovalRules { .. } => Some("approval.list"),
            CtlRequest::ApprovalTimeout { .. } | CtlRequest::Approver { .. } => Some("approval.config"),
            // agent 只能提问，不能看别人的问题、也不能代本人回答（R139）。
            CtlRequest::QuestionList { .. } => Some("approval.list"),
            CtlRequest::QuestionAnswer { .. } => Some("approval.answer"),
            // 收件箱（R140）只给本人看。
            CtlRequest::Inbox => Some("approval.list"),
            // 签名审批（R137）：agent 不能列出、裁决或登记。
            CtlRequest::ApprovalListV2 { .. } => Some("approval.list"),
            CtlRequest::ApprovalDecideSigned { .. } | CtlRequest::ApprovalSignPrepare { .. } | CtlRequest::SignerEnroll { .. } | CtlRequest::SignerUnenroll { .. } => {
                Some("approval.decide")
            }
            CtlRequest::SignerList | CtlRequest::SignerRemove { .. } | CtlRequest::SignerAllowSoftware { .. } => Some("approval.config"),
            _ => None,
        };
        if let Some(what) = approval_what {
            let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
            let me = roster.device(self.me()).cloned().ok_or_else(|| internal("本机不在名册里"))?;
            // 以 agent 自己签署的主体记审计：谁在尝试，一目了然。
            let principal = self.principal_for(Some(agent), &me, &Request::NodeInfo)?;
            return self.approval_gate(&roster, self.me(), &principal, what);
        }
        if matches!(req, CtlRequest::Drive(_)) {
            // 工作区按每个请求判定（见 drive.rs 的 drive_allowed），这里只验证凭据本身。
            let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
            return agent.cert.validate(&roster, self.system.now()).map_err(|reason| denied(&reason));
        }
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        // 发现接口以设备身份探测，不能把未经验证的 grants 当作可见性凭证。
        // 执行和会话请求仍交给目标设备完整判定并审计，包括无效凭据的拒绝。
        if matches!(req, CtlRequest::Status | CtlRequest::RemoteStatus { .. } | CtlRequest::Paths { .. } | CtlRequest::List | CtlRequest::CachedList | CtlRequest::BackgroundList | CtlRequest::SshHostKey { .. }) {
            agent.cert.validate(&roster, self.system.now()).map_err(|reason| denied(&reason))?;
        }
        if SecretKey::from_seed(agent.secret).public() != agent.cert.cert.agent {
            return Err(denied(&DenyReason::AssertionBadSignature));
        }
        Ok(())
    }

    /// 按名字找设备；agent 看不到的设备和不存在的设备得到同样的结果。
    fn resolve_for(&self, node: &str, agent: Option<&AgentCredential>) -> Result<Device, WireError> {
        let device = self.resolve(node)?;
        match agent {
            Some(a) if !visible(a, &device.name) => Err(err(ErrorCode::UnknownNode, format!("不认识节点 {node}"))),
            _ => Ok(device),
        }
    }

    /// agent 访问本机：和远端一样判定、审计、检测重放。
    /// 同 [`Self::authorize_local`]，命中 `ask` 时在本机挂起等待审批（M12.1）。
    async fn authorize_local_wait(&self, agent: Option<&AgentCredential>, body: &Request) -> Result<(), WireError> {
        let Some(agent) = agent else { return Ok(()) };
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let me = roster.device(self.me()).cloned().ok_or_else(|| internal("本机不在名册里"))?;
        let principal = self.principal_for(Some(agent), &me, body)?;
        let action = required_action(body, &me.name)?.ok_or_else(|| internal("这个请求不需要授权"))?;
        match self.gate(&roster, self.me(), &principal, &action)? {
            approval::Gate::Allow => Ok(()),
            approval::Gate::Ask => {
                let detail = approval::approval_detail(body, &action);
                let reason = approval::request_reason(body).or_else(ctl_reason);
                self.wait_approval(self.me(), &principal, &action, detail, reason).await
            }
        }
    }

    fn authorize_local(&self, agent: Option<&AgentCredential>, body: &Request) -> Result<(), WireError> {
        let Some(agent) = agent else { return Ok(()) };
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let me = roster.device(self.me()).cloned().ok_or_else(|| internal("本机不在名册里"))?;
        let principal = self.principal_for(Some(agent), &me, body)?;
        let action = required_action(body, &me.name)?.ok_or_else(|| internal("这个请求不需要授权"))?;
        self.authorize(&roster, self.me(), &principal, &action)
    }

    // ------------------------------------------------------------ agent 管理

    /// SSH 呈现层的主机密钥：由本机设备密钥对目标设备标识签名派生，因此稳定、不需要存储，
    /// 也不会和其他设备的密钥相同。SSH 只在本机两个进程之间运行，这把密钥只用来让 ssh 的主机校验稳定。
    fn ssh_host_key(&self, node: &str, agent: Option<&AgentCredential>) -> Result<[u8; 32], WireError> {
        let device = self.resolve_for(node, agent)?;
        let key = load_or_create_device_key(&self.system).map_err(internal)?;
        let msg = device.node_id.0;
        let sig = key.sign(nexus_core_proto::crypto::Purpose::SshHostKey, &msg).to_bytes();
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&sig[32..]);
        Ok(seed)
    }

    // ------------------------------------------------------------ 通行密钥

    /// 管理设备发起登记：记下一次性登记码，给出在浏览器里打开的链接。
    fn web_enroll_start(&self, label: String, grants: &[String], ttl_ms: u64, page: &str) -> Result<WebEnrollReport, WireError> {
        self.admin_key()?;
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        if !valid_segment(&label) {
            return Err(err(ErrorCode::InvalidInput, format!("名字 {label:?} 不合法：只能用字母、数字、- 和 _")));
        }
        if roster.device_by_name(&label).is_some() || roster.web_key(&label).is_some() {
            return Err(err(ErrorCode::InvalidInput, format!("名字 {label} 已被使用（设备和通行密钥不能重名）")));
        }
        let grants: Vec<Grant> = if grants.is_empty() {
            DEFAULT_WEB_GRANTS.iter().map(|g| parse_grant(g)).collect::<Result<_, _>>()?
        } else {
            grants.iter().map(|g| parse_grant(g)).collect::<Result<_, _>>()?
        };
        let page = page.trim_end_matches('/');
        let rp_id = page_rp_id(page).ok_or_else(|| {
            err(ErrorCode::InvalidInput, format!("页面地址 {page} 不合法：应当是 https://域名，开发时可以用 http://localhost:端口"))
        })?;
        let mut token = [0u8; 16];
        self.system.random(&mut token);
        let expires_at = Timestamp(self.system.now().0.saturating_add(ttl_ms));
        self.web_enrolls.borrow_mut().insert(token, PendingWebEnroll { label: label.clone(), grants, rp_id, expires_at });
        let url = format!(
            "{page}/#enroll={}&node={}&hint={}",
            hex_encode(&token),
            self.me(),
            self.transport.local_hint()
        );
        Ok(WebEnrollReport { label, url, expires_at })
    }

    /// 浏览器交来新建的通行密钥：核对登记码和依赖方，写进名册并推送。
    async fn web_enroll_finish(&self, token: [u8; 16], credential: NewCredential) -> Result<String, WireError> {
        let _write = self.roster_write.lock().await;
        let invalid = || err(ErrorCode::Denied, "登记码无效、已用过或已过期");
        let (label, grants, key) = {
            let mut pending = self.web_enrolls.borrow_mut();
            let p = pending.get(&token).ok_or_else(invalid)?;
            if self.system.now() >= p.expires_at {
                pending.remove(&token);
                return Err(invalid());
            }
            // 依赖方不符时登记码保留：用户可以回到正确的页面重试。
            if credential.rp_id != p.rp_id {
                return Err(err(
                    ErrorCode::InvalidInput,
                    format!("通行密钥是为 {} 创建的，登记链接要求 {}", credential.rp_id, p.rp_id),
                ));
            }
            let key = P256Key::from_spki(&credential.spki).map_err(|_| err(ErrorCode::InvalidInput, "公钥不是 P-256（ES256）"))?;
            let p = pending.remove(&token).expect("刚刚找到");
            (p.label, p.grants, key)
        };
        let root = self.admin_key()?;
        let mut roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        roster.version += 1;
        roster.web_keys.push(WebKey {
            label: label.clone(),
            credential_id: credential.credential_id,
            public_key: key,
            rp_id: credential.rp_id,
            grants,
            added_at: self.system.now(),
        });
        roster.validate().map_err(|e| err(ErrorCode::InvalidInput, e.to_string()))?;
        self.install_roster(roster.sign(&root))?;
        drop(_write);
        self.broadcast_roster(None).await;
        Ok(label)
    }

    /// 浏览器用通行密钥登录：校验签名，签发网页会话凭证，给出它能看到的设备。
    fn web_login(&self, peer: NodeId, issued_at: Timestamp, assertion: &WebAuthnAssertion) -> Response {
        let result = (|| {
            let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
            let key = roster
                .web_keys
                .iter()
                .find(|k| k.credential_id == assertion.credential_id)
                .ok_or_else(|| err(ErrorCode::Denied, "不认识这个通行密钥（可能已被撤销）"))?;
            let now = self.system.now();
            let me_name = roster.device(self.me()).map(|d| d.name.clone()).unwrap_or_default();
            let checked = if now.0.abs_diff(issued_at.0) > authz::MAX_CLOCK_SKEW_MS {
                Err(err(ErrorCode::Denied, "通行密钥的签名时间与设备时钟相差太远（检查两边的时钟）"))
            } else {
                let challenge = login_challenge(issued_at, peer);
                verify_assertion(&key.public_key, &key.rp_id, &challenge, assertion)
                    .map(|_| ())
                    .map_err(|e| err(ErrorCode::Denied, format!("通行密钥签名无效（{e:?}）")))
            };
            // 登录本身也记入审计。
            let outcome = match &checked {
                Ok(()) => Outcome::Allow,
                Err(_) => Outcome::Deny(DenyReason::NoMatchingGrant),
            };
            self.audit(
                &roster,
                &AuditEvent {
                    at: now,
                    peer,
                    principal: authz::PrincipalRef::Web { label: key.label.clone() },
                    capability: "web.login".into(),
                    resource: me_name,
                    outcome,
                },
            );
            checked?;
            let device_key = load_or_create_device_key(&self.system).map_err(internal)?;
            let session = WebSession {
                credential_id: key.credential_id.clone(),
                browser: peer,
                label: key.label.clone(),
                issuer: self.me(),
                issued_at: now,
                not_after: Timestamp(now.0 + authz::MAX_WEB_SESSION_MS),
            }
            .sign(&device_key);
            let hints: HashMap<NodeId, String> = self.addr_hints().into_iter().collect();
            let devices = roster
                .devices
                .iter()
                .filter(|d| ResourcePath::parse(&d.name).is_ok_and(|p| grants_see(&key.grants, &p)))
                .map(|d| WebDevice {
                    name: d.name.clone(),
                    node_id: d.node_id,
                    hint: if d.node_id == self.me() {
                        self.transport.local_hint()
                    } else {
                        hints.get(&d.node_id).cloned().unwrap_or_default()
                    },
                })
                .collect();
            Ok((session, devices))
        })();
        match result {
            Ok((session, devices)) => Response::WebLoggedIn { session, devices },
            Err(e) => Response::Error(e),
        }
    }

    fn web_list(&self) -> Result<Vec<WebKeyInfo>, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        Ok(roster
            .web_keys
            .iter()
            .map(|k| WebKeyInfo {
                label: k.label.clone(),
                rp_id: k.rp_id.clone(),
                grants: k.grants.iter().map(grant_text).collect(),
                added_at: k.added_at,
            })
            .collect())
    }

    /// 向网页节点发起一次硬件能力 RPC（M8.3）。
    async fn hardware_rpc(&self, node_id: NodeId, hint: &str, body: Request) -> Result<Response, WireError> {
        if !hint.is_empty() {
            self.transport.add_hint(node_id, hint);
        }
        let conn = self.transport.connect(node_id, Proto::Rpc).await.map_err(|e| err(ErrorCode::Unreachable, format!("连不上网页节点：{e}")))?;
        let mut stream = conn.open_bi().await.map_err(|e| err(ErrorCode::Unreachable, format!("连不上网页节点：{e}")))?;
        let header = RequestHeader::new(0, Principal::Device, &body);
        write_msg(&mut stream, &header).await.map_err(|e| err(ErrorCode::Unreachable, format!("发送请求失败：{e}")))?;
        let resp: Response = read_response(&mut stream).await.map_err(|e| err(ErrorCode::Unreachable, format!("读取回应失败：{e}")))?;
        let _ = stream.shutdown().await;
        Ok(resp)
    }

    async fn web_revoke(&self, label: &str) -> Result<MembershipReport, WireError> {
        let _write = self.roster_write.lock().await;
        let root = self.admin_key()?;
        let mut roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        let before = roster.web_keys.len();
        roster.web_keys.retain(|k| k.label != label);
        if roster.web_keys.len() == before {
            return Err(err(ErrorCode::NotFound, format!("没有名为 {label} 的通行密钥")));
        }
        roster.version += 1;
        self.install_roster(roster.sign(&root))?;
        drop(_write);
        let (pushed, unreachable) = self.broadcast_roster(None).await;
        Ok(MembershipReport { name: label.to_string(), node_id: self.me(), roster_version: self.roster_version(), pushed, unreachable })
    }

    /// 设置或清除名册里的锚点，推送到各设备。
    async fn anchor_set(&self, url: Option<String>) -> Result<AnchorReport, WireError> {
        let _write = self.roster_write.lock().await;
        let root = self.admin_key()?;
        let mut roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        let url = url.map(|u| u.trim_end_matches('/').to_string());
        roster.anchor = url;
        roster.version += 1;
        roster.validate().map_err(|e| err(ErrorCode::InvalidInput, e.to_string()))?;
        self.install_roster(roster.sign(&root))?;
        drop(_write);
        let (pushed, unreachable) = self.broadcast_roster(None).await;
        Ok(AnchorReport { anchor: self.roster().and_then(|r| r.anchor), roster_version: self.roster_version(), pushed, unreachable })
    }

    /// 本机签发的新名册：落盘并生效。
    fn install_roster(&self, signed: SignedRoster) -> Result<(), WireError> {
        save(&self.system, KEY_ROSTER, &signed).map_err(internal)?;
        self.trust.borrow_mut().roster = Some(signed);
        self.roster_epoch.send_modify(|v| *v += 1);
        Ok(())
    }

    fn load_agents(&self) -> Result<Vec<AgentInfo>, WireError> {
        load(&self.system, KEY_AGENTS).map(Option::unwrap_or_default).map_err(internal)
    }

    fn agent_issue(&self, label: String, grants: &[String], ttl_ms: u64) -> Result<AgentIssueReport, WireError> {
        let root = self.admin_key()?;
        if !valid_segment(&label) {
            return Err(err(ErrorCode::InvalidInput, format!("agent 名 {label:?} 不合法：只能用字母、数字、- 和 _")));
        }
        if ttl_ms == 0 {
            return Err(err(ErrorCode::InvalidInput, "有效期必须大于 0"));
        }
        if grants.is_empty() {
            return Err(err(ErrorCode::InvalidInput, "至少要有一条授权，例如 --grant term.exec@home"));
        }
        let grants = grants.iter().map(|g| parse_grant(g)).collect::<Result<Vec<_>, _>>()?;
        let mut agents = self.load_agents()?;
        if agents.iter().any(|a| a.label == label && !a.revoked) {
            return Err(err(ErrorCode::InvalidInput, format!("已经有一个叫 {label} 的 agent，请换个名字或先撤销它")));
        }
        let mut seed = [0u8; 32];
        self.system.random(&mut seed);
        let key = SecretKey::from_seed(seed);
        let now = self.system.now();
        let not_after = Timestamp(now.0.saturating_add(ttl_ms));
        let cert = AgentCert { agent: key.public(), label: label.clone(), not_before: now, not_after, grants: grants.clone() }.issue(&root);
        agents.push(AgentInfo {
            agent_id: key.public(),
            label: label.clone(),
            issued_at: now,
            not_after,
            grants: grants.iter().map(grant_text).collect(),
            revoked: false,
        });
        save(&self.system, KEY_AGENTS, &agents).map_err(internal)?;
        let credential = AgentCredential { cert, secret: seed }.encode();
        Ok(AgentIssueReport { agent_id: key.public(), label, not_after, credential })
    }

    async fn agent_revoke(&self, who: &str) -> Result<MembershipReport, WireError> {
        let _write = self.roster_write.lock().await;
        let root = self.admin_key()?;
        let mut agents = self.load_agents()?;
        let index = agents
            .iter()
            .position(|a| !a.revoked && (a.label == who || NodeId(a.agent_id.0).to_string() == who));
        // 不在本机列表里的 agent（恢复管理设备之后，M6.2）：用完整标识撤销。
        let (id, label) = match index {
            Some(i) => (agents[i].agent_id, agents[i].label.clone()),
            None => match who.parse::<NodeId>().ok().map(|n| PublicKey(n.0)) {
                Some(id) => (id, NodeId(id.0).short()),
                None => return Err(err(ErrorCode::NotFound, format!("没有名为 {who} 的有效 agent（不在本机列表里的 agent 用它的完整标识撤销）"))),
            },
        };
        let mut roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        if roster.is_agent_revoked(&id) {
            return Err(err(ErrorCode::InvalidState, format!("agent {label} 已经撤销过了")));
        }
        roster.version += 1;
        roster.revoked_agents.push(RevokedAgent { agent: id, revoked_at: self.system.now() });
        let signed = roster.sign(&root);
        save(&self.system, KEY_ROSTER, &signed).map_err(internal)?;
        self.trust.borrow_mut().roster = Some(signed);
        self.roster_epoch.send_modify(|v| *v += 1);
        if let Some(i) = index {
            agents[i].revoked = true;
            save(&self.system, KEY_AGENTS, &agents).map_err(internal)?;
        }
        drop(_write);
        let (pushed, unreachable) = self.broadcast_roster(None).await;
        Ok(MembershipReport {
            name: label,
            node_id: NodeId(id.0),
            roster_version: self.roster_version(),
            pushed,
            unreachable,
        })
    }

    fn agent_list(&self) -> Result<Vec<AgentInfo>, WireError> {
        self.admin_key()?;
        self.load_agents()
    }

    /// 命令行请求在某个节点上执行命令：打开执行，然后在命令行和执行之间转发。
    async fn exec(&self, node: &str, spec: ExecSpec, agent: Option<AgentCredential>, server: CtlServer, reason: Option<String>) {
        if reason.as_ref().is_some_and(|r| r.chars().count() > nexus_core_proto::approval::MAX_REASON_CHARS) {
            let _ = server.tx.send(CtlResponse::Error(err(ErrorCode::InvalidInput, "理由最长 256 个字符"))).await;
            return;
        }
        let device = match self.resolve_for(node, agent.as_ref()) {
            Ok(d) => d,
            Err(e) => {
                let _ = server.tx.send(CtlResponse::Error(e)).await;
                return;
            }
        };
        if device.node_id == self.me() {
            if let Err(e) = self.authorize_local_wait(agent.as_ref(), &exec_body(&spec, reason.as_deref())).await {
                let _ = server.tx.send(CtlResponse::Error(e)).await;
                return;
            }
            // 在本机执行：用内存管道连接两端，走和远端完全相同的代码。
            let (near, far) = tokio::io::duplex(256 * 1024);
            let client = async {
                let mut near = near;
                match read_response(&mut near).await {
                    Ok(Response::Ok) => self.pump_exec(near, server).await,
                    Ok(Response::Error(e)) => {
                        let _ = server.tx.send(CtlResponse::Error(e)).await;
                    }
                    other => {
                        let _ = server.tx.send(CtlResponse::Error(internal(format!("{other:?}")))).await;
                    }
                }
            };
            futures_util::future::join(self.serve_exec(far, spec), client).await;
            return;
        }
        let mut reason = reason;
        for attempt in 0..3 {
            let failure = match self.open_stream(&device, exec_body(&spec, reason.as_deref()), agent.as_ref()).await {
                Ok(stream) => return self.pump_exec(stream, server).await,
                Err(OpenError::StaleRoster) if attempt < 2 => {
                    let _ = self.push_roster(device.node_id).await;
                    continue;
                }
                // 对方版本较旧，不认识带理由的执行（19.7 之前）：不带理由再发一次（M12.1）。
                Err(OpenError::Remote(e)) if e.code == ErrorCode::UnsupportedVersion && reason.is_some() => {
                    reason = None;
                    continue;
                }
                Err(e) => exec_open_error(&device.name, e),
            };
            let _ = server.tx.send(CtlResponse::Error(failure)).await;
            return;
        }
    }

    /// 向远端发出一个流式请求（执行、终端会话），对方接受后返回这条流。
    async fn open_stream(
        &self,
        to: &Device,
        body: Request,
        agent: Option<&AgentCredential>,
    ) -> Result<<T::Conn as Connection>::Stream, OpenError> {
        self.open_stream_with_path(to, body, agent, false).await.map(|(stream, _)| stream)
    }

    async fn open_stream_with_path(
        &self,
        to: &Device,
        body: Request,
        agent: Option<&AgentCredential>,
        observe: bool,
    ) -> Result<(<T::Conn as Connection>::Stream, SelectedPath), OpenError> {
        // 这次命令带着理由（M12.4）：先带理由发；对方版本较旧不认识时不带理由再发一次。
        if let Some(wrapped) = with_ctl_reason(&body, agent) {
            match Box::pin(self.open_stream_plain(to, wrapped, agent, observe)).await {
                Err(OpenError::Remote(e)) if e.code == ErrorCode::UnsupportedVersion => {}
                done => return done,
            }
        }
        self.open_stream_plain(to, body, agent, observe).await
    }

    async fn open_stream_plain(
        &self,
        to: &Device,
        body: Request,
        agent: Option<&AgentCredential>,
        observe: bool,
    ) -> Result<(<T::Conn as Connection>::Stream, SelectedPath), OpenError> {
        let (resp, stream, path) = self.open_stream_reply(to, body, agent, observe).await?;
        match resp {
            Response::Ok => Ok((stream, path)),
            Response::Error(e) if e.code == ErrorCode::StaleRoster => Err(OpenError::StaleRoster),
            Response::Error(e) => Err(OpenError::Remote(e)),
            other => Err(OpenError::Remote(internal(format!("对方的回应无法理解：{other:?}")))),
        }
    }

    async fn open_stream_reply(
        &self,
        to: &Device,
        body: Request,
        agent: Option<&AgentCredential>,
        observe: bool,
    ) -> Result<(Response, <T::Conn as Connection>::Stream, SelectedPath), OpenError> {
        self.open_stream_reply_mode(to, body, agent, observe, false).await
    }

    async fn open_workspace_http_hedged_stream(
        &self, to: &Device, body: Request,
    ) -> Result<<T::Conn as Connection>::Stream, OpenError> {
        let (response,stream,_)=self.open_stream_reply_mode(to,body,None,false,true).await?;
        match response {
            Response::Ok => Ok(stream),
            Response::Error(e) if e.code==ErrorCode::StaleRoster => Err(OpenError::StaleRoster),
            Response::Error(e) => Err(OpenError::Remote(e)),
            other => Err(OpenError::Remote(internal(format!("对方的回应无法理解：{other:?}")))),
        }
    }

    async fn open_stream_reply_mode(
        &self,
        to: &Device,
        body: Request,
        agent: Option<&AgentCredential>,
        observe: bool,
        abort_open: bool,
    ) -> Result<(Response, <T::Conn as Connection>::Stream, SelectedPath), OpenError> {
        self.verify_cached_grant_if_present().map_err(OpenError::Remote)?;
        let timed_out = || OpenError::Io(io::Error::new(io::ErrorKind::TimedOut, "超时"));
        for retry_on_replace in [true, false] {
            let principal = self.principal_for(agent, to, &body).map_err(OpenError::Remote)?;
            let priority = body.class().priority();
            let conn = tokio::time::timeout(REQUEST_TIMEOUT, self.transport.connect(to.node_id, Proto::Rpc))
                .await
                .map_err(|_| timed_out())?
                .map_err(OpenError::Io)?;
            let open = async {
                let mut stream = OpeningServiceStream::<T::Conn>::new(conn.open_bi().await?,abort_open);
                conn.set_priority(stream.stream_mut(), priority);
                let header = RequestHeader::new(self.roster_version(), principal, &body);
                write_msg(stream.stream_mut(), &header).await?;
                Ok::<_, io::Error>(stream)
            };
            let mut stream = match tokio::time::timeout(REQUEST_TIMEOUT, open).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(_)) if retry_on_replace && self.transport.connection_replaced(to.node_id, &conn) => continue,
                Ok(Err(e)) => return Err(OpenError::Io(e)),
                Err(_) if retry_on_replace && self.transport.connection_replaced(to.node_id, &conn) => continue,
                Err(_) => return Err(timed_out()),
            };
            // agent 的请求可能在对方挂起等待审批（M12.1）：等回应的时限放宽到审批超时的上限。
            let resp: Response = match tokio::time::timeout(reply_wait(agent), read_response(stream.stream_mut())).await {
                Ok(Ok(resp)) => resp,
                Ok(Err(_)) if retry_on_replace && self.transport.connection_replaced(to.node_id, &conn) => continue,
                Ok(Err(e)) => return Err(OpenError::Io(e)),
                Err(_) if retry_on_replace && self.transport.connection_replaced(to.node_id, &conn) => continue,
                Err(_) => return Err(timed_out()),
            };
            // 长流（终端/执行/服务连接）收到回应同样证明对端活着（R193）；
            // 只记建立时刻，流持续期间不刷新。
            self.note_contact(to.node_id);
            if matches!(&resp, Response::Ok)
                && matches!(&body, Request::Exec(_) | Request::ExecWithReason { .. })
            {
                conn.trace_exec_connection("out");
            }
            let path = if observe && matches!(&resp, Response::Ok) { conn.selected_path() } else { (None, None) };
            return Ok((resp, stream.finish(), path));
        }
        unreachable!()
    }

    /// 调用方一侧：把命令行的输入送到执行端，把执行事件送回命令行，直到命令结束。
    async fn pump_exec<St: AsyncRead + AsyncWrite + Unpin>(&self, stream: St, mut server: CtlServer) {
        let (rd, mut wr) = tokio::io::split(stream);
        let mut reader = FrameReader::new(rd);
        let mut input_open = true;
        loop {
            // 先转发输出、再发送输入：两边都在等对方读的时候不会互相卡住。
            tokio::select! {
                biased;
                event = reader.next::<ExecEvent>() => match event {
                    Ok(Some(event)) => {
                        let done = matches!(event, ExecEvent::Exit(_));
                        if server.tx.send(CtlResponse::Exec(event)).await.is_err() && input_open {
                            input_open = false;
                            let _ = write_msg(&mut wr, &Input::Cancel).await;
                        }
                        if done {
                            break;
                        }
                    }
                    Ok(None) | Err(_) => {
                        let lost = err(ErrorCode::Unreachable, "执行过程中连接中断，命令可能仍在运行或已被终止");
                        let _ = server.tx.send(CtlResponse::Error(lost)).await;
                        break;
                    }
                },
                input = server.rx.recv(), if input_open => {
                    // 命令行已经离开时，请对方终止命令，然后继续等它结束。
                    let input = input.unwrap_or(Input::Cancel);
                    input_open = !matches!(input, Input::Cancel);
                    if write_msg(&mut wr, &input).await.is_err() {
                        input_open = false;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
        reader.drain().await;
    }

    /// 执行端：启动进程，转发输入和输出，执行超时与输出上限，最后报告结果。
    async fn serve_exec<St: AsyncRead + AsyncWrite + Unpin>(&self, stream: St, spec: ExecSpec) {
        let (rd, mut wr) = tokio::io::split(stream);
        let mut reader = FrameReader::new(rd);
        let cmd = Cmd { program: spec.program.clone(), args: spec.args.clone(), cwd: spec.cwd.clone(), env: spec.env.clone() };
        let mut proc = match self.system.spawn(cmd) {
            Ok(p) => p,
            Err(e) => {
                let failure = err(ErrorCode::SpawnFailed, format!("无法启动 {}：{e}", spec.program));
                let _ = write_response(&mut wr, &Response::Error(failure)).await;
                let _ = wr.shutdown().await;
                reader.drain().await;
                return;
            }
        };
        // 保留写入游标：select! 取消写入时，已经发出的半帧不会被重发。
        // 每次只缓存一帧，保留输出反压；计时和取消不依赖接收方继续读取。
        let mut pending = Some((nexus_wire::encode(&nexus_wire::ResponseEnvelope::new(&Response::Ok)).expect("固定回应可编码"), 0));
        let started = self.system.now();
        let limit = spec.timeout_ms.map(Duration::from_millis);
        let deadline = tokio::time::sleep(limit.unwrap_or(Duration::from_secs(100 * 365 * 24 * 3600)));
        tokio::pin!(deadline);
        let mut sent: u64 = 0;
        let (mut timed_out, mut truncated, mut input_open, mut caller_gone, mut exited) = (false, false, true, false, false);
        loop {
            if exited && pending.is_none() {
                break;
            }
            tokio::select! {
                biased;
                _ = &mut deadline, if limit.is_some() && !timed_out && !exited => {
                    timed_out = true;
                    proc.kill();
                }
                input = reader.next::<Input>(), if input_open && !exited => match input {
                    Ok(Some(Input::Stdin(bytes))) => proc.write_stdin(bytes),
                    Ok(Some(Input::CloseStdin)) => proc.close_stdin(),
                    Ok(None) => {
                        input_open = false;
                        proc.close_stdin();
                    }
                    Ok(Some(Input::Resize(_) | Input::Ack(_) | Input::Ping)) => {}
                    Ok(Some(Input::Cancel | Input::Detach)) | Err(_) => {
                        input_open = false;
                        caller_gone = true;
                        pending = None;
                        proc.kill();
                    }
                },
                result = async { write_pending(&mut wr, pending.as_mut().expect("有待发送帧")).await }, if pending.is_some() => {
                    pending = None;
                    if result.is_err() {
                        caller_gone = true;
                        proc.kill();
                    }
                }
                event = proc.next_event(), if pending.is_none() && !exited => match event {
                    ProcEvent::Exited(status) => {
                        exited = true;
                        let result = ExecResult {
                            exit_code: status.code,
                            signal: status.signal,
                            timed_out,
                            truncated,
                            duration_ms: self.system.now().millis_since(started),
                        };
                        if !caller_gone {
                            pending = Some((nexus_wire::encode(&ExecEvent::Exit(result)).expect("执行结果可编码"), 0));
                        }
                    }
                    ProcEvent::Stdout(bytes) | ProcEvent::Stderr(bytes) if truncated || caller_gone => drop(bytes),
                    event => {
                        let (is_err, mut bytes) = match event {
                            ProcEvent::Stdout(b) => (false, b),
                            ProcEvent::Stderr(b) => (true, b),
                            ProcEvent::Exited(_) => unreachable!(),
                        };
                        let room = spec.max_output.saturating_sub(sent);
                        if bytes.len() as u64 > room {
                            bytes.truncate(room as usize);
                            truncated = true;
                            proc.kill();
                        }
                        if !bytes.is_empty() {
                            sent += bytes.len() as u64;
                            let event = if is_err { ExecEvent::Stderr(bytes) } else { ExecEvent::Stdout(bytes) };
                            match nexus_wire::encode(&event) {
                                Ok(frame) => pending = Some((frame, 0)),
                                Err(_) => {
                                    caller_gone = true;
                                    proc.kill();
                                }
                            }
                        }
                    }
                },
            }
        }
        let _ = wr.shutdown().await;
        reader.drain().await;
    }

    // ------------------------------------------------------------ 终端会话

    /// 命令行请求连上某个节点上的会话：打开会话流，然后在命令行和会话之间转发。
    async fn attach(&self, node: &str, name: String, size: Size, create: bool, agent: Option<AgentCredential>, server: CtlServer) {
        let device = match self.resolve_for(node, agent.as_ref()) {
            Ok(d) => d,
            Err(e) => {
                let _ = server.tx.send(CtlResponse::Error(e)).await;
                return;
            }
        };
        if device.node_id == self.me() {
            let body = Request::SessionAttach { name: name.clone(), create, size };
            // agent 的会话要一直接受复查：授权通过后为它建立守卫。
            let check = async {
                let action = required_action(&body, &device.name)?;
                self.authorize_local_wait(agent.as_ref(), &body).await?;
                let Some(a) = agent.as_ref() else { return Ok(None) };
                let action = action.ok_or_else(|| internal("会话请求应当需要授权"))?;
                let principal = self.principal_for(Some(a), &device, &body)?;
                Ok::<_, WireError>(Some(Box::new(SessionGuard::new(self.me(), principal, action))))
            }
            .await;
            let guard = match check {
                Ok(guard) => guard,
                Err(e) => {
                    let _ = server.tx.send(CtlResponse::Error(e)).await;
                    return;
                }
            };
            let (near, far) = tokio::io::duplex(256 * 1024);
            let client = async {
                let mut near = near;
                match read_response(&mut near).await {
                    Ok(Response::Ok) => self.pump_session(near, server).await,
                    Ok(Response::Error(e)) => {
                        let _ = server.tx.send(CtlResponse::Error(e)).await;
                    }
                    other => {
                        let _ = server.tx.send(CtlResponse::Error(internal(format!("{other:?}")))).await;
                    }
                }
            };
            futures_util::future::join(self.serve_session(far, &name, create, size, SessionBinding::Legacy, guard), client).await;
            return;
        }
        let body = Request::SessionAttach { name, create, size };
        for attempt in 0..2 {
            let failure = match self.open_stream(&device, body.clone(), agent.as_ref()).await {
                Ok(stream) => return self.pump_session(stream, server).await,
                Err(OpenError::StaleRoster) if attempt == 0 => {
                    let _ = self.push_roster(device.node_id).await;
                    continue;
                }
                Err(OpenError::StaleRoster) => internal("对方的名册始终比本机旧"),
                Err(OpenError::Remote(e)) => e,
                Err(OpenError::Io(e)) => err(ErrorCode::Unreachable, format!("连不上 {}：{e}", device.name)),
            };
            let _ = server.tx.send(CtlResponse::Error(failure)).await;
            return;
        }
    }

    /// 客户端一侧：把命令行的输入、尺寸变化和确认送到会话，把会话的输出送回命令行。
    /// 连接中断时告诉命令行，由它决定是否重连；命令行离开时告诉会话。
    async fn pump_session<St: AsyncRead + AsyncWrite + Unpin>(&self, stream: St, mut server: CtlServer) {
        let (rd, mut wr) = tokio::io::split(stream);
        let mut reader = FrameReader::new(rd);
        let mut input_open = true;
        let mut last_heard = tokio::time::Instant::now();
        let mut next_ping = last_heard + HEARTBEAT;
        let lost = || err(ErrorCode::Unreachable, "与会话的连接中断");
        // 连接可能已经失效而传输层还没发现：写入卡住和长时间收不到心跳都当作中断。
        loop {
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(last_heard + PEER_SILENT) => {
                    let _ = server.tx.send(CtlResponse::Error(lost())).await;
                    break;
                }
                _ = tokio::time::sleep_until(next_ping), if input_open => {
                    next_ping = tokio::time::Instant::now() + HEARTBEAT;
                    if !send_within(&mut wr, &Input::Ping).await {
                        let _ = server.tx.send(CtlResponse::Error(lost())).await;
                        break;
                    }
                }
                frame = reader.next::<SessionFrame>() => match frame {
                    Ok(Some(frame)) => {
                        last_heard = tokio::time::Instant::now();
                        let SessionFrame::Msg(msg) = frame else { continue };
                        let done = matches!(msg, ClientMsg::Exit(_));
                        if server.tx.send(CtlResponse::Session(msg)).await.is_err() && input_open {
                            input_open = false;
                            let _ = send_within(&mut wr, &Input::Detach).await;
                        }
                        if done {
                            break;
                        }
                    }
                    Ok(None) | Err(_) => {
                        let _ = server.tx.send(CtlResponse::Error(lost())).await;
                        break;
                    }
                },
                input = server.rx.recv(), if input_open => {
                    let input = input.unwrap_or(Input::Detach);
                    let leaving = matches!(input, Input::Detach | Input::Cancel);
                    if !send_within(&mut wr, &input).await {
                        if !leaving {
                            let _ = server.tx.send(CtlResponse::Error(lost())).await;
                        }
                        break;
                    }
                    if leaving {
                        break;
                    }
                }
            }
        }
        let _ = tokio::time::timeout(PEER_SILENT, wr.shutdown()).await;
        let _ = tokio::time::timeout(PEER_SILENT, reader.drain()).await;
    }

    /// 会话一侧：连上（必要时创建）会话，转发这个客户端的输入和会话给它的输出，直到它离开或会话结束。
    /// 只读观看终端会话（M9.1）：访客只收输出并可发 Ack/Ping，所有按键与调整尺寸输入均被忽略；分享撤销或到期立即断开。
    async fn serve_share_session<St: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: St,
        name: &str,
        size: Size,
        token: [u8; 16],
        expires_at: Timestamp,
    ) {
        let mut epoch = self.roster_epoch.subscribe();
        let left = expires_at.0.saturating_sub(self.system.now().0);
        let expires = tokio::time::Instant::now() + Duration::from_millis(left);
        let (rd, mut wr) = tokio::io::split(stream);
        let mut reader = FrameReader::new(rd);
        let cmd = match self.open_session(name, false, size, None, None) {
            Ok((cmd, _)) => cmd,
            Err(e) => {
                let _ = write_response(&mut wr, &Response::Error(e)).await;
                let _ = wr.shutdown().await;
                reader.drain().await;
                return;
            }
        };
        let client = self.next_client.get();
        self.next_client.set(client + 1);
        let (tx, mut out) = mpsc::unbounded_channel();
        if cmd.send(SessCmd::Attach { client, size, tx }).is_err() || write_response(&mut wr, &Response::Ok).await.is_err() {
            let _ = cmd.send(SessCmd::Event(TermEvent::Detach { client }));
            return;
        }
        let mut last_heard = tokio::time::Instant::now();
        let mut next_beat = last_heard + HEARTBEAT;
        loop {
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(last_heard + PEER_SILENT) => break,
                _ = tokio::time::sleep_until(expires) => break,
                Ok(()) = epoch.changed() => {
                    if !self.share_is_active(&token) {
                        break;
                    }
                }
                _ = tokio::time::sleep_until(next_beat) => {
                    next_beat = tokio::time::Instant::now() + HEARTBEAT;
                    if !send_within(&mut wr, &SessionFrame::Heartbeat).await {
                        break;
                    }
                }
                msg = out.recv() => match msg {
                    Some(msg) => {
                        let done = matches!(msg, ClientMsg::Exit(_));
                        if !send_within(&mut wr, &SessionFrame::Msg(msg)).await || done {
                            break;
                        }
                    }
                    None => break,
                },
                input = reader.next::<Input>() => {
                    last_heard = tokio::time::Instant::now();
                    match input {
                        // 只读：忽略 Stdin 和 Resize！
                        Ok(Some(Input::Stdin(_) | Input::Resize(_) | Input::CloseStdin | Input::Ping)) => continue,
                        Ok(Some(Input::Ack(bytes))) => {
                            if cmd.send(SessCmd::Event(TermEvent::Ack { client, bytes })).is_err() {
                                break;
                            }
                        }
                        Ok(Some(Input::Detach | Input::Cancel)) | Ok(None) | Err(_) => break,
                    }
                }
            }
        }
        let _ = cmd.send(SessCmd::Event(TermEvent::Detach { client }));
        let _ = tokio::time::timeout(PEER_SILENT, wr.shutdown()).await;
        let _ = tokio::time::timeout(PEER_SILENT, reader.drain()).await;
    }

    async fn serve_session<St: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: St,
        name: &str,
        create: bool,
        size: Size,
        binding: SessionBinding,
        guard: Option<Box<SessionGuard>>,
    ) {
        let mut epoch = self.roster_epoch.subscribe();
        let expires = guard.as_ref().and_then(|g| g.not_after).map(|not_after| {
            let left = not_after.0.saturating_sub(self.system.now().0);
            tokio::time::Instant::now() + Duration::from_millis(left)
        });
        let (rd, mut wr) = tokio::io::split(stream);
        let mut reader = FrameReader::new(rd);
        // 新建时记下建立会话的 agent（R140）：只取已经通过授权的主体。
        let creator = guard.as_ref().and_then(|g| match &g.principal {
            Principal::Agent { cert, .. } => Some((cert.cert.agent, cert.cert.label.clone())),
            _ => None,
        });
        let (cmd, incarnation) = match self.open_session(name, create, size, binding.expected(), creator) {
            Ok(session) => session,
            Err(e) => {
                let _ = write_response(&mut wr, &Response::Error(e)).await;
                let _ = wr.shutdown().await;
                reader.drain().await;
                return;
            }
        };
        let client = self.next_client.get();
        self.next_client.set(client + 1);
        let (tx, mut out) = mpsc::unbounded_channel();
        let response = match binding {
            SessionBinding::Legacy => Response::Ok,
            SessionBinding::Verified(_) => Response::SessionAttachedVerified(incarnation),
        };
        if cmd.send(SessCmd::Attach { client, size, tx }).is_err() || write_response(&mut wr, &response).await.is_err() {
            let _ = cmd.send(SessCmd::Event(TermEvent::Detach { client }));
            return;
        }
        // 写入卡住和长时间收不到客户端的任何消息，都说明客户端已经失联：让它离开会话。
        let mut last_heard = tokio::time::Instant::now();
        let mut next_beat = last_heard + HEARTBEAT;
        loop {
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(last_heard + PEER_SILENT) => break,
                // 凭据到期：断开。
                _ = tokio::time::sleep_until(expires.unwrap_or(last_heard)), if expires.is_some() => break,
                // 名册变了：设备、agent 或通行密钥的权限可能已收回。
                Ok(()) = epoch.changed(), if guard.is_some() => {
                    let g = guard.as_ref().expect("有授权守卫");
                    let Some(roster) = self.roster() else { break };
                    if !g.allowed(&roster, self.me(), self.system.now()) {
                        break;
                    }
                }
                _ = tokio::time::sleep_until(next_beat) => {
                    next_beat = tokio::time::Instant::now() + HEARTBEAT;
                    if !send_within(&mut wr, &SessionFrame::Heartbeat).await {
                        break;
                    }
                }
                msg = out.recv() => match msg {
                    Some(msg) => {
                        let done = matches!(msg, ClientMsg::Exit(_));
                        if !send_within(&mut wr, &SessionFrame::Msg(msg)).await || done {
                            break;
                        }
                    }
                    None => break,
                },
                input = reader.next::<Input>() => {
                    last_heard = tokio::time::Instant::now();
                    let event = match input {
                        Ok(Some(Input::Stdin(bytes))) => TermEvent::Input { client, bytes },
                        Ok(Some(Input::Resize(size))) => TermEvent::Resize { client, size },
                        Ok(Some(Input::Ack(bytes))) => TermEvent::Ack { client, bytes },
                        Ok(Some(Input::CloseStdin | Input::Ping)) => continue,
                        Ok(Some(Input::Detach | Input::Cancel)) | Ok(None) | Err(_) => break,
                    };
                    if cmd.send(SessCmd::Event(event)).is_err() {
                        break;
                    }
                }
            }
        }
        let _ = cmd.send(SessCmd::Event(TermEvent::Detach { client }));
        let _ = tokio::time::timeout(PEER_SILENT, wr.shutdown()).await;
        let _ = tokio::time::timeout(PEER_SILENT, reader.drain()).await;
    }

    /// Select while the registration table is borrowed. Never resolve an expected
    /// incarnation via a separate list-then-open check or create a replacement.
    fn open_session(
        &self,
        name: &str,
        create: bool,
        size: Size,
        expected: Option<SessionIncarnation>,
        agent: Option<(nexus_core_proto::PublicKey, String)>,
    ) -> Result<(mpsc::UnboundedSender<SessCmd>, SessionIncarnation), WireError> {
        if let Some(h) = self.sessions.borrow().get(name) {
            if expected.is_some_and(|incarnation| incarnation != h.incarnation) {
                return Err(err(ErrorCode::NotFound, format!("原终端会话 {name} 已不再存在")));
            }
            return Ok((h.cmd.clone(), h.incarnation));
        }
        if expected.is_some() || !create {
            return Err(err(ErrorCode::NotFound, format!("没有会话 {name}")));
        }
        if !valid_segment(name) {
            return Err(err(ErrorCode::InvalidInput, format!("会话名 {name:?} 不合法：只能用字母、数字、- 和 _")));
        }
        let size = size.clamped();
        let created_at = self.system.now();
        let pty = self.system.spawn_pty(name, size, created_at).map_err(|e| err(ErrorCode::SpawnFailed, format!("无法启动终端：{e}")))?;
        self.start_session(name, pty, size, created_at, agent)
    }

    fn next_session_incarnation(&self) -> Result<SessionIncarnation, WireError> {
        let generation = self.session_generation.get().checked_add(1).ok_or_else(|| internal("终端会话编号耗尽"))?;
        self.session_generation.set(generation);
        let boot = self.session_epoch.get().unwrap_or_else(|| {
            let mut boot = [0; 16];
            self.system.random(&mut boot);
            self.session_epoch.set(Some(boot));
            boot
        });
        Ok(SessionIncarnation { boot, generation })
    }

    /// Remove exactly the registration belonging to the completed driver.
    fn remove_session(&self, name: &str, incarnation: SessionIncarnation) {
        let mut sessions = self.sessions.borrow_mut();
        if sessions.get(name).is_some_and(|h| h.incarnation == incarnation) {
            sessions.remove(name);
        }
    }

    /// 把一个终端交给会话任务，登记到会话列表里。
    fn start_session(
        &self,
        name: &str,
        pty: S::Pty,
        size: Size,
        created_at: Timestamp,
        agent: Option<(nexus_core_proto::PublicKey, String)>,
    ) -> Result<(mpsc::UnboundedSender<SessCmd>, SessionIncarnation), WireError> {
        let incarnation = self.next_session_incarnation()?;
        let (cmd, cmds) = mpsc::unbounded_channel();
        let clients = Rc::new(Cell::new(0));
        let current_size = Rc::new(Cell::new(size));
        self.sessions.borrow_mut().insert(
            name.to_string(),
            SessionHandle { cmd: cmd.clone(), incarnation, created_at, agent, clients: clients.clone(), size: current_size.clone() },
        );
        let new = NewSession { name: name.to_string(), incarnation, pty, size, cmds, clients, current_size };
        if self.spawn_tx.send(new).is_err() {
            self.remove_session(name, incarnation);
            return Err(internal("节点正在关闭"));
        }
        Ok((cmd, incarnation))
    }

    /// 常驻程序启动时接管上一次运行留下的终端会话（M7.2）。
    async fn adopt_sessions(&self) {
        // Re-discovered PTYs remain openable by name, but do not reuse a prior
        // daemon's identity. Exact reconnect fails closed across daemon restart.
        for a in self.system.adopt_ptys().await {
            if self.sessions.borrow().contains_key(&a.name) || !valid_segment(&a.name) {
                continue;
            }
            let _ = self.start_session(&a.name, a.pty, a.size.clamped(), a.created_at, None);
        }
    }

    /// 驱动一个会话：终端程序的输出交给状态机，状态机的动作发给客户端和终端。
    async fn run_session(&self, new: NewSession<S::Pty>) {
        let NewSession { name, incarnation, mut pty, size, mut cmds, clients, current_size } = new;
        let mut live = LiveSession {
            term: TermSession::new(size, DEFAULT_WINDOW),
            clients: BTreeMap::new(),
            client_count: clients,
            current_size,
        };
        loop {
            // 先处理客户端的命令（输入、确认都很小），再处理终端输出：
            // 终端不停输出时，确认也能及时生效。
            tokio::select! {
                biased;
                cmd = cmds.recv() => match cmd {
                    Some(cmd) => live.command(&mut pty, cmd),
                    None => pty.kill(),
                },
                event = pty.next_event() => match event {
                    PtyEvent::Output(bytes) => live.apply(&mut pty, TermEvent::PtyOutput(bytes)),
                    PtyEvent::Exited(status) => {
                        live.apply(&mut pty, TermEvent::PtyExited { code: status.code });
                        break;
                    }
                },
            }
        }
        // 程序已经结束：不再接受新的客户端，等落后的客户端拿到最终屏幕和退出码。
        self.remove_session(&name, incarnation);
        let linger = tokio::time::sleep(SESSION_LINGER);
        tokio::pin!(linger);
        while !live.clients.is_empty() {
            tokio::select! {
                biased;
                cmd = cmds.recv() => match cmd {
                    Some(cmd) => live.command(&mut pty, cmd),
                    None => break,
                },
                _ = &mut linger => break,
            }
        }
    }

    /// 会话列表；给 agent 和网页登录时只包含它能看到的会话。
    fn session_list(&self, sees: impl Fn(&ResourcePath) -> bool) -> Vec<SessionInfo> {
        let me = self.name();
        self.sessions
            .borrow()
            .iter()
            .filter(|(name, _)| ResourcePath::parse(&format!("{me}/session/{name}")).is_ok_and(|p| sees(&p)))
            .map(|(name, h)| SessionInfo { name: name.clone(), clients: h.clients.get(), created_at: h.created_at, size: h.size.get() })
            .collect()
    }

    fn session_kill(&self, name: &str) -> Result<(), WireError> {
        match self.sessions.borrow().get(name) {
            Some(h) => {
                let _ = h.cmd.send(SessCmd::Kill);
                Ok(())
            }
            None => Err(err(ErrorCode::NotFound, format!("没有会话 {name}"))),
        }
    }

    /// 对一个节点发出一次普通请求，限时完成。
    async fn call_node(&self, device: &Device, body: Request, agent: Option<&AgentCredential>) -> Result<Response, WireError> {
        match tokio::time::timeout(reply_wait(agent), self.request(device, body, agent)).await {
            Ok(Ok((Response::Error(e), _))) => Err(e),
            Ok(Ok((resp, _))) => Ok(resp),
            Ok(Err(e)) => Err(err(ErrorCode::Unreachable, format!("连不上 {}：{e}", device.name))),
            Err(_) => Err(err(ErrorCode::Unreachable, format!("连接 {} 超时", device.name))),
        }
    }

    async fn remote_session_list(&self, node: &str, agent: Option<&AgentCredential>) -> Result<Vec<SessionInfo>, WireError> {
        let device = self.resolve_for(node, agent)?;
        if device.node_id == self.me() {
            self.authorize_local_wait(agent, &Request::SessionList).await?;
            return Ok(self.session_list(|p| agent.is_none_or(|a| a.cert.can_see(p))));
        }
        match self.call_node(&device, Request::SessionList, agent).await? {
            Response::Sessions(list) => Ok(list),
            other => Err(internal(format!("对方的回应无法理解：{other:?}"))),
        }
    }

    // ------------------------------------------------------------ 发布服务（M3.1）

    fn publish(&self, name: String, addr: std::net::SocketAddr, proto: String, env: Vec<(String, String)>) -> Result<String, WireError> {
        let me = self.my_name()?;
        if !valid_segment(&name) {
            return Err(err(ErrorCode::InvalidInput, format!("服务名 {name:?} 不合法：只能用字母、数字、- 和 _")));
        }
        if !SERVICE_PROTOS.contains(&proto.as_str()) {
            return Err(err(ErrorCode::InvalidInput, format!("不认识的协议 {proto}：可用 {}", SERVICE_PROTOS.join("、"))));
        }
        for (k, _) in &env {
            let ok = !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') && !k.as_bytes()[0].is_ascii_digit();
            if !ok {
                return Err(err(ErrorCode::InvalidInput, format!("环境变量名 {k:?} 不合法")));
            }
        }
        if self.port_groups.has(&name) {
            return Err(err(ErrorCode::InvalidInput, format!("已经有叫 {name} 的端口组：服务和端口组不能重名")));
        }
        if addr.port() == 0 {
            return Err(err(ErrorCode::InvalidInput, "请确认服务名、TCP/HTTP 及 1–65535 的本机端口"));
        }
        nexus_net_core::publish_host::check_publish_ip(addr.ip())
            .map_err(|e| err(ErrorCode::InvalidInput, e.message()))?;
        let mut services = self.services.borrow_mut();
        if services.iter().any(|s| s.name == name) {
            return Err(err(ErrorCode::InvalidInput, format!("服务 {name} 已经发布了")));
        }
        let mut next = services.clone();
        next.push(PublishedService { name: name.clone(), addr, proto, env });
        save(&self.system, KEY_SERVICES, &next).map_err(internal)?;
        *services = next;
        self.local_service_revisions.borrow_mut().remove(&name);
        Ok(format!("{me}/{name}"))
    }

    fn unpublish(&self, name: &str) -> Result<(), WireError> {
        if self.unpublish_group(name)? {
            return Ok(());
        }
        // Clear the publisher's opt-in before the name can be published again.
        self.health_configure(name, None)?;
        let mut services = self.services.borrow_mut();
        let mut next = services.clone();
        next.retain(|s| s.name != name);
        save(&self.system, KEY_SERVICES, &next).map_err(internal)?;
        *services = next;
        self.local_service_revisions.borrow_mut().remove(name);
        Ok(())
    }

    fn local_service_registrations(&self) -> Vec<nexus_wire::LocalServiceRegistration> {
        let mut revisions = self.local_service_revisions.borrow_mut();
        self.services.borrow().iter()
            .filter(|service| service.addr.ip() == std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST) && matches!(service.proto.as_str(), "http" | "tcp"))
            .map(|service| {
                let revision = *revisions.entry(service.name.clone()).or_insert_with(|| {
                    let mut random = [0; 32];
                    self.system.random(&mut random);
                    NodeId(random)
                });
                nexus_wire::LocalServiceRegistration {
                    name: service.name.clone(), protocol: service.proto.clone(), port: service.addr.port(), revision,
                }
            }).collect()
    }

    fn local_service_registrations_v2(&self) -> Vec<nexus_wire::LocalServiceRegistrationV2> {
        let mut revisions = self.local_service_revisions.borrow_mut();
        self.services.borrow().iter()
            .filter(|service| matches!(service.proto.as_str(), "http" | "tcp"))
            .map(|service| {
                let revision = *revisions.entry(service.name.clone()).or_insert_with(|| {
                    let mut random = [0; 32];
                    self.system.random(&mut random);
                    NodeId(random)
                });
                nexus_wire::LocalServiceRegistrationV2 {
                    name: service.name.clone(), protocol: service.proto.clone(),
                    host: service.addr.ip(), port: service.addr.port(), revision,
                }
            }).collect()
    }

    fn local_service_remove(&self, name: &str, revision: NodeId) -> Result<(), WireError> {
        if self.local_service_revisions.borrow().get(name) != Some(&revision) {
            return Err(err(ErrorCode::InvalidState, "服务已变更，请刷新后重新确认"));
        }
        // The revision check and unregister run on the same runtime with no await.
        self.unpublish(name)
    }

    fn my_name(&self) -> Result<String, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        roster.device(self.me()).map(|d| d.name.clone()).ok_or_else(|| internal("本机不在名册里"))
    }

    /// 本机发布的服务中，`may` 允许连接的那些。
    fn service_list(&self, me: &str, may: impl Fn(&Action) -> bool) -> Vec<ServiceInfo> {
        self.services
            .borrow()
            .iter()
            .filter(|s| {
                required_action(&Request::SvcConnect { name: s.name.clone() }, me).ok().flatten().is_some_and(|a| may(&a))
            })
            .map(PublishedService::info)
            .collect()
    }

    fn service_addr(&self, name: &str) -> Option<std::net::SocketAddr> {
        self.services.borrow().iter().find(|s| s.name == name).map(|s| s.addr)
    }

    async fn remote_services(&self, node: &str, agent: Option<&AgentCredential>) -> Result<(String, Vec<ServiceInfo>), WireError> {
        let device = self.resolve_for(node, agent)?;
        if device.node_id == self.me() {
            self.authorize_local_wait(agent, &Request::SvcList).await?;
            let list = self.service_list(&device.name, |a| agent.is_none_or(|ag| ag.cert.cert.grants.iter().any(|g| g.allows(a))));
            return Ok((device.name, list));
        }
        match self.call_node(&device, Request::SvcList, agent).await? {
            Response::Services(list) => Ok((device.name, list)),
            other => Err(internal(format!("对方的回应无法理解：{other:?}"))),
        }
    }

    /// 服务一侧：接到本机服务，然后双向转发，直到两个方向都结束。
    async fn serve_pipe<St: AsyncRead + AsyncWrite + Unpin>(&self, mut stream: St, addr: std::net::SocketAddr, name: &str) {
        let mut local = match self.system.tcp_connect(addr).await {
            Ok(c) => c,
            Err(e) => {
                let failure = err(ErrorCode::Unreachable, format!("服务 {name} 的本机程序没有在运行（{e}）"));
                let _ = write_response(&mut stream, &Response::Error(failure)).await;
                let _ = stream.shutdown().await;
                drain(&mut stream).await;
                return;
            }
        };
        if write_response(&mut stream, &Response::Ok).await.is_err() {
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut local).await;
    }

    /// 访客经临时分享连原始 TCP 服务（R160、R161）。和 `serve_pipe` 一样双向转发，另外：
    /// 分享被撤销（名册纪元变化后重新检查）或到期时立即断开；`view_only` 时访客发来的字节经
    /// [`nexus_net_core::rfb::ViewOnlyFilter`]，键盘、鼠标、剪贴板到不了 VNC 服务端，解析不了就断开。
    async fn serve_share_pipe<St: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut stream: St,
        addr: std::net::SocketAddr,
        name: &str,
        token: [u8; 16],
        expires_at: Timestamp,
        view_only: bool,
    ) {
        let mut epoch = self.roster_epoch.subscribe();
        let left = expires_at.0.saturating_sub(self.system.now().0);
        let expires = tokio::time::Instant::now() + Duration::from_millis(left);
        let local = match self.system.tcp_connect(addr).await {
            Ok(c) => c,
            Err(e) => {
                let failure = err(ErrorCode::Unreachable, format!("服务 {name} 的本机程序没有在运行（{e}）"));
                let _ = write_response(&mut stream, &Response::Error(failure)).await;
                let _ = stream.shutdown().await;
                drain(&mut stream).await;
                return;
            }
        };
        if write_response(&mut stream, &Response::Ok).await.is_err() {
            return;
        }
        let mut filter = view_only.then(nexus_net_core::rfb::ViewOnlyFilter::new);
        let (mut guest_rd, mut guest_wr) = tokio::io::split(stream);
        let (mut svc_rd, mut svc_wr) = tokio::io::split(local);
        let mut from_guest = vec![0u8; 64 * 1024];
        let mut from_svc = vec![0u8; 64 * 1024];
        let (mut guest_open, mut svc_open) = (true, true);
        while guest_open || svc_open {
            tokio::select! {
                biased;
                _ = tokio::time::sleep_until(expires) => break,
                Ok(()) = epoch.changed() => {
                    if !self.share_is_active(&token) {
                        break;
                    }
                }
                n = guest_rd.read(&mut from_guest), if guest_open => match n {
                    Ok(0) | Err(_) => {
                        guest_open = false;
                        let _ = svc_wr.shutdown().await;
                    }
                    Ok(n) => {
                        let bytes = match filter.as_mut() {
                            Some(f) => match f.client(&from_guest[..n]) {
                                Ok(b) => b,
                                Err(_) => break,
                            },
                            None => from_guest[..n].to_vec(),
                        };
                        if !bytes.is_empty() && svc_wr.write_all(&bytes).await.is_err() {
                            break;
                        }
                    }
                },
                n = svc_rd.read(&mut from_svc), if svc_open => match n {
                    Ok(0) | Err(_) => {
                        svc_open = false;
                        let _ = guest_wr.shutdown().await;
                    }
                    Ok(n) => {
                        if let Some(f) = filter.as_mut() {
                            f.server(&from_svc[..n]);
                            // 3.3 的认证方式到了以后，之前暂存的访客字节可能可以放行了。
                            match f.client(&[]) {
                                Ok(b) if !b.is_empty() => {
                                    if svc_wr.write_all(&b).await.is_err() {
                                        break;
                                    }
                                }
                                Ok(_) => {}
                                Err(_) => break,
                            }
                        }
                        if guest_wr.write_all(&from_svc[..n]).await.is_err() {
                            break;
                        }
                    }
                },
            }
        }
        let _ = tokio::time::timeout(Duration::from_secs(1), guest_wr.shutdown()).await;
        let _ = tokio::time::timeout(Duration::from_secs(1), svc_wr.shutdown()).await;
    }

    /// 别的设备经完整节点发给本机 UDP 服务的数据报（M11.5）：流上的帧和本机的 UDP 套接字互相转发。
    async fn serve_datagram<St: AsyncRead + AsyncWrite + Unpin>(&self, mut stream: St, addr: std::net::SocketAddr, name: &str) {
        let udp = match self.system.udp_connect(addr).await {
            Ok(u) => u,
            Err(e) => {
                let failure = err(ErrorCode::Unreachable, format!("服务 {name} 的 UDP 套接字打不开（{e}）"));
                let _ = write_response(&mut stream, &Response::Error(failure)).await;
                let _ = stream.shutdown().await;
                drain(&mut stream).await;
                return;
            }
        };
        if write_response(&mut stream, &Response::Ok).await.is_err() {
            return;
        }
        let _ = datagrams::relay(
            stream,
            async |b: &[u8]| udp.send(b).await,
            async |b: &mut [u8]| udp.recv(b).await.map(Some),
        )
        .await;
    }

    /// 让出口可以连本机网卡上的地址（测试用：一台机器上的几个节点把本机地址当「外面」）。
    pub fn allow_exit_to_own_addresses(&self) {
        self.exit_to_own_addresses.set(true);
    }

    /// 本机网卡上的地址（仿真里没有）。
    fn own_addresses(&self) -> Vec<std::net::IpAddr> {
        if self.exit_to_own_addresses.get() {
            return Vec::new();
        }
        let overrides = self.metered.borrow().clone();
        self.transport
            .interfaces(&overrides)
            .iter()
            .flat_map(|i| i.addrs.iter().filter_map(|a| a.parse::<std::net::IpAddr>().ok()))
            .map(|ip| match ip {
                std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map(std::net::IpAddr::V4).unwrap_or(ip),
                v4 => v4,
            })
            .collect()
    }

    async fn exit_addresses(
        &self,
        target: &Target,
    ) -> Result<Vec<std::net::SocketAddr>, WireError> {
        let ips =
            match &target.host {
                Host::Ip(ip) => vec![*ip],
                Host::Name(name) => {
                    self.system.resolve(name).await.map_err(|e| err(ErrorCode::Unreachable, format!("出口解析不了 {name}：{e}")))?
                }
            };
        let own = self.own_addresses();
        let addrs: Vec<_> = ips
            .into_iter()
            .filter(|ip| !is_own_address(ip, &own))
            .map(|ip| std::net::SocketAddr::new(ip, target.port))
            .collect();
        if addrs.is_empty() {
            return Err(err(
                ErrorCode::Denied,
                format!("出口不连本机地址：{target}"),
            ));
        }
        Ok(addrs)
    }

    /// 出口：替别的设备连到目标。不连本机地址：本机上的程序要给别人用，应当发布成服务。
    async fn serve_exit<St: AsyncRead + AsyncWrite + Unpin>(&self, mut stream: St, target: Target) {
        let result = async {
            let mut last = String::new();
            for addr in self.exit_addresses(&target).await? {
                match self.system.tcp_connect(addr).await {
                    Ok(c) => return Ok(c),
                    Err(e) => last = format!("出口连不上 {target}：{e}"),
                }
            }
            Err(err(ErrorCode::Unreachable, last))
        };
        let mut out = match result.await {
            Ok(c) => c,
            Err(failure) => {
                let _ = write_response(&mut stream, &Response::Error(failure)).await;
                let _ = stream.shutdown().await;
                drain(&mut stream).await;
                return;
            }
        };
        if write_response(&mut stream, &Response::Ok).await.is_err() {
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut stream, &mut out).await;
    }

    fn workspace_http_service_addr(&self, name: &str) -> Result<std::net::SocketAddr, WireError> {
        self.services.borrow().iter().find(|s| s.name==name && s.proto=="http")
            .map(|s|s.addr).ok_or_else(|| err(ErrorCode::Denied,"Workspace HTTP tunnel requires a current published HTTP service"))
    }

    /// Remote support and protocol are checked atomically in the typed RPC.
    /// Abort support is needed only for an actively hedged attempt.
    async fn workspace_http_validate(&self, node: &str, name: &str, agent: Option<&AgentCredential>, hedged: bool) -> Result<(), WireError> {
        if agent.is_some() {
            return Err(err(ErrorCode::Denied, "Workspace HTTP tunnel requires local owner"));
        }
        let device = self.resolve_for(node, None)?;
        if hedged && device.node_id != self.me() && !<T::Conn as Connection>::supports_stream_abort() {
            return Err(err(ErrorCode::UnsupportedVersion, "Workspace HTTP tunnel requires explicit transport abort support"));
        }
        if !valid_segment(name) {
            return Err(err(ErrorCode::InvalidInput,"invalid HTTP service name"));
        }
        if device.node_id == self.me() { self.workspace_http_service_addr(name)?; }
        Ok(())
    }

    /// `nexus connect`：调用方一侧把命令行的输入送到服务，把服务的输出送回命令行。
    async fn connect(&self, node: &str, name: &str, port: Option<u16>, agent: Option<AgentCredential>, mut server: CtlServer, http_only: bool, abortable: bool) {
        if http_only {
            let validated = if port.is_some() {
                Err(err(ErrorCode::Denied, "Workspace HTTP tunnel requires one service"))
            } else {
                self.workspace_http_validate(node,name,agent.as_ref(),abortable).await
            };
            if let Err(e)=validated {
                let _ = server.tx.send(CtlResponse::Error(e)).await;
                return;
            }
        }
        let body = match port {
            None if http_only => Request::WorkspaceHttpConnect { name: name.to_string() },
            None => Request::SvcConnect { name: name.to_string() },
            Some(port) => Request::SvcGroupConnect { name: name.to_string(), port },
        };
        let device = match self.resolve_for(node, agent.as_ref()) {
            Ok(d) => d,
            Err(e) => {
                let _ = server.tx.send(CtlResponse::Error(e)).await;
                return;
            }
        };
        if device.node_id == self.me() {
            let check = match required_action(&body, &device.name) {
                Ok(_) => self.authorize_local_wait(agent.as_ref(), &body).await,
                Err(e) => Err(e),
            };
            let addr = check.and_then(|()| match port {
                None if http_only => self.workspace_http_service_addr(name),
                None => self.service_addr(name).ok_or_else(|| err(ErrorCode::NotFound, format!("本机没有发布服务 {name}"))),
                Some(port) => self.group_target(&device.name, name, nexus_net_core::port_group::PortProto::Tcp, port),
            });
            let addr = match addr {
                Ok(a) => a,
                Err(e) => {
                    let _ = server.tx.send(CtlResponse::Error(e)).await;
                    return;
                }
            };
            // 在本机：用内存管道连接两端，走和远端完全相同的代码。
            let (near, far) = tokio::io::duplex(256 * 1024);
            let client = async {
                let mut near = near;
                let response=if abortable {
                    match before_workspace_http_ack(&mut server,read_response(&mut near)).await {
                        Some(result)=>result,
                        None=>return true,
                    }
                } else {read_response(&mut near).await};
                match response {
                    Ok(Response::Ok) if abortable => self.pump_workspace_http(near, server, |_| {}).await,
                    Ok(Response::Ok) => { self.pump_pipe(near, server).await; false },
                    Ok(Response::Error(e)) => {
                        let _ = server.tx.send(CtlResponse::Error(e)).await;
                        false
                    }
                    other => {
                        let _ = server.tx.send(CtlResponse::Error(internal(format!("{other:?}")))).await;
                        false
                    }
                }
            };
            let service = self.serve_pipe(far, addr, name);
            if abortable {
                // Duplex has no reset. Drop exactly the paired local service
                // future on cancellation; a normal completion still drains.
                tokio::pin!(service, client);
                tokio::select! {
                    biased;
                    cancelled = &mut client => {
                        if !cancelled { service.await; }
                    }
                    _ = &mut service => { client.await; }
                }
            } else {
                futures_util::future::join(service, client).await;
            }
            return;
        }
        for attempt in 0..2 {
            let opened=if abortable {
                match before_workspace_http_ack(&mut server,self.open_workspace_http_hedged_stream(&device,body.clone())).await {
                    Some(result)=>result,
                    None=>return,
                }
            } else {self.open_stream(&device,body.clone(),agent.as_ref()).await};
            let failure = match opened {
                Ok(stream) => {
                    if abortable { self.pump_workspace_http(stream,server,<T::Conn as Connection>::abort_stream).await; }
                    else { self.pump_pipe(stream,server).await; }
                    return;
                }
                Err(OpenError::StaleRoster) if attempt == 0 => {
                    if abortable {
                        if before_workspace_http_ack(&mut server,self.push_roster(device.node_id)).await.is_none() {return;}
                    } else {let _ = self.push_roster(device.node_id).await;}
                    continue;
                }
                Err(OpenError::StaleRoster) => internal("对方的名册始终比本机旧"),
                Err(OpenError::Remote(e)) => e,
                Err(OpenError::Io(e)) => err(ErrorCode::Unreachable, format!("连不上 {}：{e}", device.name)),
            };
            let _ = server.tx.send(CtlResponse::Error(failure)).await;
            return;
        }
    }

    /// Dedicated download-only pipe. The generic pump_pipe below is byte-for-byte
    /// unchanged. Keep cancellation selectable while either direction is
    /// backpressured. The caller owns a bounded HTTP request, not a TCP upload.
    async fn pump_workspace_http<St: AsyncRead + AsyncWrite + Unpin>(
        &self, stream: St, mut server: CtlServer, abort: impl FnOnce(&mut St),
    ) -> bool {
        if server.tx.send(CtlResponse::Ok).await.is_err() {
            let mut stream=stream;
            abort(&mut stream);
            return true;
        }
        let (mut rd,mut wr)=tokio::io::split(stream);
        let mut request=Vec::<u8>::new();
        let mut total=0usize;
        const MAX_REQUEST:usize=256*1024;
        let mut buf=vec![0u8;64*1024];
        let mut pending:Option<CtlResponse>=None;
        let cancelled=loop {
            tokio::select! {
                biased;
                // Always poll control, even if pending request or body cannot move.
                input=server.rx.recv()=>match input {
                    Some(Input::Stdin(b)) if b.len()<=MAX_REQUEST.saturating_sub(total) => {
                        total+=b.len();
                        request.extend_from_slice(&b);
                    }
                    _=>break true,
                },
                n=wr.write(&request), if !request.is_empty()=>match n {
                    Ok(n) if n>0=>{ drop(request.drain(..n)); }
                    _=>break true,
                },
                permit=server.tx.reserve(), if pending.is_some()=>match permit {
                    Ok(permit)=>{
                        let value=pending.take().expect("guarded pending response");
                        let end=matches!(value,CtlResponse::PipeEnd);
                        permit.send(value);
                        if end { break false; }
                    }
                    Err(_)=>break true,
                },
                n=rd.read(&mut buf), if pending.is_none()=>match n {
                    Ok(n) if n>0=>pending=Some(CtlResponse::PipeData(buf[..n].to_vec())),
                    Ok(_)=>pending=Some(CtlResponse::PipeEnd),
                    Err(_)=>break true,
                }
            }
        };
        if cancelled {
            let mut stream=rd.unsplit(wr);
            abort(&mut stream);
        }
        cancelled
    }

    async fn pump_pipe<St: AsyncRead + AsyncWrite + Unpin>(&self, stream: St, mut server: CtlServer) {
        if server.tx.send(CtlResponse::Ok).await.is_err() {
            return;
        }
        let (mut rd, mut wr) = tokio::io::split(stream);
        let mut buf = vec![0u8; 64 * 1024];
        let (mut reading, mut writing) = (true, true);
        while reading || writing {
            tokio::select! {
                n = rd.read(&mut buf), if reading => match n {
                    Ok(0) | Err(_) => {
                        reading = false;
                        let _ = server.tx.send(CtlResponse::PipeEnd).await;
                    }
                    Ok(n) => {
                        if server.tx.send(CtlResponse::PipeData(buf[..n].to_vec())).await.is_err() {
                            break;
                        }
                    }
                },
                input = server.rx.recv(), if writing => match input {
                    Some(Input::Stdin(b)) => {
                        if wr.write_all(&b).await.is_err() {
                            writing = false;
                        }
                    }
                    Some(_) | None => {
                        writing = false;
                        let _ = wr.shutdown().await;
                    }
                },
            }
        }
    }

    // ------------------------------------------------------------ 统一入口与路由（M3.2）

    fn route_add(&self, rule: Rule) -> Result<u32, WireError> {
        self.route_add_many(vec![rule])
    }

    fn route_add_many(&self, rules: Vec<Rule>) -> Result<u32, WireError> {
        if rules.is_empty() || rules.len() > 256 {
            return Err(err(ErrorCode::InvalidInput, "一次可添加 1 到 256 条规则"));
        }
        for rule in &rules {
            self.validate_local_outbound(&rule.outbound)?;
        }
        let mut routes = self.routes.borrow().clone();
        routes.rules.extend(rules);
        let last = routes.rules.len() as u32;
        self.replace_local_routes(routes, false)?;
        Ok(last)
    }

    /// 本机规则（含 R150 交叉规则）的动作检查：出口不能是本机，出口策略要已建立，上游地址要合法。
    pub(crate) fn validate_local_outbound(&self, outbound: &Outbound) -> Result<(), WireError> {
        {
            match outbound {
                Outbound::Exit(device) if self.resolve(device)?.node_id == self.me() => {
                    return Err(err(
                        ErrorCode::InvalidInput,
                        format!("{device} 就是本机：本机出去用 --direct"),
                    ));
                }
                Outbound::Adaptive(exits) if exits.is_empty() => {
                    return Err(err(ErrorCode::InvalidInput, "--adaptive 至少要有一个 --via 设备"));
                }
                Outbound::Adaptive(exits) => {
                    for device in exits {
                        if self.resolve(device)?.node_id == self.me() {
                            return Err(err(ErrorCode::InvalidInput, format!("{device} 就是本机：直连已经是候选之一")));
                        }
                    }
                }
                Outbound::Policy(name) if !self.exit_policy.borrow().has_policy(name) => {
                    return Err(err(ErrorCode::InvalidInput, format!("没有出口策略 {name}：先用 nexus exit policy set 建立")));
                }
                Outbound::Socks5(upstream)
                    if Target::parse(upstream)
                        .filter(|target| target.port != 0)
                        .is_none() =>
                {
                    return Err(err(
                        ErrorCode::InvalidInput,
                        format!("上游代理应当写成 主机:端口：{upstream}"),
                    ));
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn route_rm(&self, index: u32) -> Result<(), WireError> {
        let mut routes = self.routes.borrow().clone();
        if index == 0 || index as usize > routes.rules.len() {
            return Err(err(ErrorCode::NotFound, format!("没有第 {index} 条规则")));
        }
        routes.rules.remove(index as usize - 1);
        self.replace_local_routes(routes, false).map(drop)
    }

    fn route_import(&self, incoming: Vec<Rule>, replace: bool) -> Result<(u32, route::RuleAudit), WireError> {
        let mut routes = self.routes.borrow().clone();
        if replace {
            routes.rules = incoming;
        } else {
            routes.rules.extend(incoming);
        }
        let len = routes.rules.len() as u32;
        let audit = self.replace_local_routes(routes, true)?;
        Ok((len, audit))
    }

    fn route_append_if_unchanged(&self, rule: Rule, mut expected: Vec<Rule>) -> Result<(u32, route::RuleAudit), WireError> {
        if self.routes.borrow().rules != expected {
            return Err(err(ErrorCode::InvalidState, "规则已变更，请重新预览"));
        }
        match &rule.outbound {
            Outbound::Exit(device) if self.resolve(device)?.node_id == self.me() => {
                return Err(err(ErrorCode::InvalidInput, "不能把本机设为出口，请选择直连"));
            }
            Outbound::Policy(name) if !self.exit_policy.borrow().has_policy(name) => {
                return Err(err(ErrorCode::InvalidInput, "所选出口策略不存在"));
            }
            Outbound::Direct | Outbound::Reject | Outbound::Exit(_) | Outbound::Policy(_) => {}
            _ => return Err(err(ErrorCode::InvalidInput, "管理界面不支持此类转发动作")),
        }
        expected.push(rule.clone());
        managed_policy::normalize_route_matchers(&mut expected)?;
        if route::audit_rules(&expected).issues.iter().any(|issue| issue.rule_index == expected.len()) {
            return Err(err(ErrorCode::InvalidInput, "新规则与现有规则冲突，请重新预览"));
        }
        self.route_import(vec![rule], false)
    }

    fn route_remove_if_unchanged(
        &self,
        index: u32,
        mut expected: Vec<Rule>,
    ) -> Result<(u32, route::RuleAudit), WireError> {
        if self.routes.borrow().rules != expected {
            return Err(err(ErrorCode::InvalidState, "规则已变更，请重新预览"));
        }
        if index == 0 || index as usize > expected.len() {
            return Err(err(ErrorCode::NotFound, format!("没有第 {index} 条规则")));
        }
        expected.remove(index as usize - 1);
        self.route_import(expected, true)
    }

    /// 管理界面编辑规则（R157）：与新增同样的出口校验和冲突检查，只是替换第 `index` 条而不是追加。
    fn route_replace_if_unchanged(
        &self,
        index: u32,
        rule: Rule,
        mut expected: Vec<Rule>,
    ) -> Result<(u32, route::RuleAudit), WireError> {
        if self.routes.borrow().rules != expected {
            return Err(err(ErrorCode::InvalidState, "规则已变更，请重新预览"));
        }
        if index == 0 || index as usize > expected.len() {
            return Err(err(ErrorCode::NotFound, format!("没有第 {index} 条规则")));
        }
        match &rule.outbound {
            Outbound::Exit(device) if self.resolve(device)?.node_id == self.me() => {
                return Err(err(ErrorCode::InvalidInput, "不能把本机设为出口，请选择直连"));
            }
            Outbound::Policy(name) if !self.exit_policy.borrow().has_policy(name) => {
                return Err(err(ErrorCode::InvalidInput, "所选出口策略不存在"));
            }
            Outbound::Direct | Outbound::Reject | Outbound::Exit(_) | Outbound::Policy(_) => {}
            _ => return Err(err(ErrorCode::InvalidInput, "管理界面不支持此类转发动作")),
        }
        expected[index as usize - 1] = rule;
        managed_policy::normalize_route_matchers(&mut expected)?;
        if route::audit_rules(&expected).issues.iter().any(|issue| issue.rule_index == index as usize) {
            return Err(err(ErrorCode::InvalidInput, "修改后的规则与现有规则冲突，请重新预览"));
        }
        self.route_import(expected, true)
    }

    fn route_rollback(&self) -> Result<(), WireError> {
        self.rollback_local_routes()
    }

    fn dns_change_if_unchanged(&self, expected: Vec<DnsRule>, change: nexus_wire::DnsRuleChange) -> Result<(), WireError> {
        if self.dns_rules.borrow().rules != expected {
            return Err(err(ErrorCode::InvalidState, "DNS 规则已改变，请重新预览"));
        }
        match change {
            nexus_wire::DnsRuleChange::Add(rule) => {
                if expected.iter().any(|old| old.id == rule.id) {
                    return Err(err(ErrorCode::InvalidInput, "已存在同名 DNS 规则，不能覆盖"));
                }
                self.dns_rule_add(rule)
            }
            nexus_wire::DnsRuleChange::Remove { id } => self.dns_rule_rm(&id),
        }
    }

    fn dns_rule_add(&self, rule: DnsRule) -> Result<(), WireError> {
        if rule.id.trim().is_empty() {
            return Err(err(ErrorCode::InvalidInput, "DNS 规则 ID 不能为空"));
        }
        let mut table = self.dns_rules.borrow().clone();
        if let Some(pos) = table.rules.iter().position(|r| r.id == rule.id) {
            table.rules[pos] = rule;
        } else {
            table.rules.push(rule);
        }
        self.replace_local_dns(table)
    }

    fn http_fault_rule_change(&self, expected: Vec<HttpRule>, change: nexus_wire::HttpFaultRuleChange) -> Result<(), WireError> {
        use nexus_net_core::http_rewrite::HttpAction;
        use nexus_wire::HttpFaultRuleChange;
        fn permitted(rule: &HttpRule) -> bool {
            let host = rule.host.to_string();
            host.starts_with("exact:") && host.ends_with(".test")
                && matches!(&rule.action, HttpAction::FaultInject { status: 400..=599, .. })
        }
        let mut table = self.http_rules.borrow().clone();
        if table.rules != expected {
            return Err(err(ErrorCode::InvalidState, "HTTP 规则已改变，请重新预览"));
        }
        match change {
            HttpFaultRuleChange::Add(rule) => {
                if !permitted(&rule) || table.rules.iter().any(|old| old.id == rule.id) {
                    return Err(err(ErrorCode::InvalidInput, "仅可新增非重复的 .test 精确域名故障规则"));
                }
                table.rules.push(rule);
            }
            HttpFaultRuleChange::Remove { id } => {
                let Some(index) = table.rules.iter().position(|rule| rule.id == id && permitted(rule)) else {
                    return Err(err(ErrorCode::InvalidInput, "只能在这里移除 .test 精确域名故障规则"));
                };
                table.rules.remove(index);
            }
        }
        save(&self.system, KEY_HTTP_RULES, &table).map_err(internal)?;
        *self.http_rules.borrow_mut() = table;
        Ok(())
    }

    fn http_rule_add(&self, rule: HttpRule) -> Result<(), WireError> {
        if rule.id.trim().is_empty() {
            return Err(err(ErrorCode::InvalidInput, "HTTP 规则 ID 不能为空"));
        }
        let mut table = self.http_rules.borrow_mut();
        if let Some(pos) = table.rules.iter().position(|r| r.id == rule.id) {
            table.rules[pos] = rule;
        } else {
            table.rules.push(rule);
        }
        save(&self.system, KEY_HTTP_RULES, &*table).map_err(internal)
    }

    fn http_rule_rm(&self, id: &str) -> Result<(), WireError> {
        let mut table = self.http_rules.borrow_mut();
        let before = table.rules.len();
        table.rules.retain(|r| r.id != id);
        if table.rules.len() == before {
            return Err(err(ErrorCode::NotFound, format!("没有找到 HTTP 规则：{id}")));
        }
        save(&self.system, KEY_HTTP_RULES, &*table).map_err(internal)
    }

    fn dns_rule_rm(&self, id: &str) -> Result<(), WireError> {
        let mut table = self.dns_rules.borrow().clone();
        let before = table.rules.len();
        table.rules.retain(|r| r.id != id);
        if table.rules.len() == before {
            return Err(err(ErrorCode::NotFound, format!("没有找到 DNS 规则：{id}")));
        }
        self.replace_local_dns(table)
    }

    fn record_flow(
        &self,
        ingress: &str,
        target: &str,
        decision: &str,
        exit_id: Option<String>,
        result: &str,
        error_class: Option<FailureClass>,
    ) {
        self.flows.borrow_mut().record(FlowEvent {
            flow_id: 0,
            ts_ms: self.system.now().0,
            ingress: ingress.into(),
            target: target.into(),
            decision: decision.into(),
            exit_id,
            result: result.into(),
            error_class,
        });
    }

    fn legacy_route(&self, target: &Target) -> Decision {
        route::decide_with_default(target, &self.routes.borrow().rules, &self.default_outbound.borrow())
    }

    /// The optional plan replaces only the legacy public fallback; it never
    /// changes an explicit rule, a hard default, or a private name.
    fn unified_decision(&self, target: &Target, legacy: &Decision) -> Option<(Option<u32>, Outbound)> {
        let Decision::Default(default) = legacy else { return None; };
        if nexus_net_core::app_route::is_hard(default) { return None; }
        let state = self.unified_routes.borrow();
        let plan = state.as_ref()?;
        match route::decide_with_default(target, &plan.rules, &plan.default) {
            Decision::Rule { index, outbound } => Some((Some(index as u32 + 1), outbound)),
            Decision::Default(outbound) => Some((None, outbound)),
            _ => None,
        }
    }

    pub(crate) fn unified_explanation(&self, target: &Target, outbound: &Outbound) -> Option<RouteExplanation> {
        let (index, selected) = self.unified_decision(target, &self.legacy_route(target))?;
        (&selected == outbound).then_some(RouteExplanation::Unified { index, outbound: selected })
    }

    pub(crate) fn decide_route(&self, target: &Target) -> Decision {
        let legacy = self.legacy_route(target);
        self.unified_decision(target, &legacy).map_or(legacy, |(_, outbound)| Decision::Default(outbound))
    }

    fn unified_routes_status(&self) -> CtlResponse {
        let state = self.unified_routes.borrow();
        CtlResponse::UnifiedRoutes { active: state.is_some(), rules: state.as_ref().map_or(0, |p| p.rules.len() as u32) }
    }

    fn set_unified_routes(&self, input: Option<nexus_net_core::import::UnifiedClashInput>) -> Result<CtlResponse, WireError> {
        use nexus_net_core::import::UnifiedClashSnapshot;
        let snapshot = UnifiedClashSnapshot { version: UnifiedClashSnapshot::VERSION, input };
        let next = snapshot.compile().map_err(|e| err(ErrorCode::InvalidInput, match e.rule {
            Some(index) => format!("第 {index} 条统一分流规则：{}", e.reason),
            None => e.reason.to_owned(),
        }))?;
        save(&self.system, KEY_UNIFIED_ROUTES, &snapshot)
            .map_err(|e| internal(format!("保存统一分流快照失败：{e}")))?;
        *self.unified_routes.borrow_mut() = next;
        self.policy_revision.set(self.policy_revision.get().saturating_add(1));
        self.close_changed_unified_flows();
        Ok(self.unified_routes_status())
    }

    fn route_default_set(&self, outbound: Outbound) -> Result<Outbound, WireError> {
        route::validate_default_outbound(&outbound)
            .map_err(|msg| err(ErrorCode::InvalidInput, msg))?;
        save(&self.system, KEY_DEFAULT_OUTBOUND, &outbound)
            .map_err(|e| internal(format!("保存默认出站失败：{e}")))?;
        *self.default_outbound.borrow_mut() = outbound.clone();
        self.policy_revision.set(self.policy_revision.get().saturating_add(1));
        Ok(outbound)
    }

    fn route_explain(&self, target: &str) -> Result<RouteExplanation, WireError> {
        let t = Target::parse(target).ok_or_else(|| err(ErrorCode::InvalidInput, format!("目标应当写成 主机:端口：{}", sanitize_error_echo(target))))?;
        let rules = self.routes.borrow().rules.clone();
        Ok(match self.decide_route(&t) {
            Decision::Service { device, service } => RouteExplanation::Service { device, service },
            // 端口组要问对方：控制通道里再补全（`explain_device`）。
            Decision::Device { device } => RouteExplanation::Device {
                device, port: t.port, tcp_group: None, udp_group: None, groups: Vec::new(), error: None,
            },
            Decision::BadInternalName => RouteExplanation::BadInternalName,
            Decision::Rule { index, .. } => RouteExplanation::Rule { index: index as u32 + 1, rule: rules[index].clone() },
            Decision::Default(outbound) => self.unified_explanation(&t, &outbound).unwrap_or(RouteExplanation::Default { outbound }),
        })
    }

    /// DNS 解析探测（R155）：把名字的 A 与 AAAA 查询交给同一个名字服务（[`Self::answer_dns`]）处理，
    /// 报告名字的分类、DNS 规则与路由判定、两种记录的回应码和地址。副作用与真实查询相同（分配临时地址、记一条脱敏 DNS 事件）。
    pub(crate) async fn dns_probe(&self, name: &str, full_capture: bool, timeout: Duration) -> Result<nexus_wire::DnsProbeReport, WireError> {
        use nexus_wire::{DnsProbeAnswer, DnsProbeKind, DnsProbeRcode, DnsProbeReport};
        let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
        let valid = !name.is_empty()
            && name.len() <= 253
            && name.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
        if !valid {
            return Err(err(ErrorCode::InvalidInput, "请输入一个域名，例如 web.home.internal（只能用字母、数字、-、_ 和点）"));
        }
        let target = Target { host: Host::Name(name.clone()), port: 0 };
        let decision = self.decide_route(&target);
        let known = |device: &str| self.resolve(device).is_ok();
        let kind = match &decision {
            Decision::Service { device, service } => {
                DnsProbeKind::Service { service: service.clone(), device: device.clone(), device_known: known(device) }
            }
            Decision::Device { device } => DnsProbeKind::DeviceOnly { device: device.clone(), device_known: known(device) },
            Decision::BadInternalName => DnsProbeKind::BadInternal,
            _ => DnsProbeKind::Public,
        };
        let outbound_key = |outbound: &Outbound| match outbound {
            Outbound::Direct => "direct".to_string(),
            Outbound::Reject => "reject".to_string(),
            Outbound::Exit(device) => format!("exit:{device}"),
            Outbound::Socks5(upstream) => format!("socks5:{upstream}"),
            Outbound::Policy(policy) => format!("policy:{policy}"),
            Outbound::Adaptive(exits) => format!("adaptive:{}", exits.join(",")),
        };
        let route = match &decision {
            Decision::Service { .. } => "service".to_string(),
            Decision::Device { .. } => "device".to_string(),
            Decision::BadInternalName => "bad_internal_name".to_string(),
            Decision::Rule { index, outbound } => format!("rule:{}:{}", index + 1, outbound_key(outbound)),
            Decision::Default(outbound) => {
                let dest = outbound_key(outbound);
                match self.unified_explanation(&target, outbound) {
                    Some(RouteExplanation::Unified { index: Some(i), .. }) => format!("unified_rule:{i}:{dest}"),
                    Some(RouteExplanation::Unified { index: None, .. }) => format!("unified_match:{dest}"),
                    _ => format!("default:{dest}"),
                }
            }
        };
        let dns_rule = match dns_policy::evaluate_dns(&name, &self.dns_rules.borrow().rules) {
            DnsDecision::PrivateInternal => "private_internal".to_string(),
            DnsDecision::Default => "default".to_string(),
            DnsDecision::Allowed { rule_id } => format!("allow:{rule_id}"),
            DnsDecision::BlockedNxdomain { rule_id } => format!("block_nxdomain:{rule_id}"),
            DnsDecision::BlockedNodata { rule_id } => format!("block_nodata:{rule_id}"),
            DnsDecision::Overridden { rule_id, .. } => format!("override:{rule_id}"),
        };
        let pool = self.tun.borrow().as_ref().map(|(_, pool)| pool.clone());
        let ask = |qtype: u16| {
            let name = name.clone();
            let pool = pool.clone();
            async move {
                let Some(query) = dns::query(0x4e58, &name, qtype) else {
                    return DnsProbeAnswer { rcode: DnsProbeRcode::Other, addrs: Vec::new(), fake_ip: false };
                };
                let Ok(reply) = tokio::time::timeout(timeout, self.answer_dns(&query, full_capture)).await else {
                    return DnsProbeAnswer { rcode: DnsProbeRcode::Timeout, addrs: Vec::new(), fake_ip: false };
                };
                let Some((rcode, addrs)) = dns::parse_answer(&reply) else {
                    return DnsProbeAnswer { rcode: DnsProbeRcode::Other, addrs: Vec::new(), fake_ip: false };
                };
                let rcode = match rcode {
                    0 => DnsProbeRcode::Ok,
                    dns::NXDOMAIN => DnsProbeRcode::Nxdomain,
                    dns::SERVFAIL => DnsProbeRcode::Servfail,
                    _ => DnsProbeRcode::Other,
                };
                let fake_ip = !addrs.is_empty()
                    && addrs.iter().all(|ip| matches!((ip, &pool), (std::net::IpAddr::V4(v4), Some(pool)) if pool.contains(*v4)));
                DnsProbeAnswer { rcode, addrs, fake_ip }
            }
        };
        let a = ask(dns::A).await;
        let aaaa = ask(dns::AAAA).await;
        Ok(DnsProbeReport {
            name,
            kind,
            tun_enabled: pool.is_some(),
            tun_net: pool.as_ref().map(|pool| {
                let (net, prefix) = pool.network();
                format!("{net}/{prefix}")
            }),
            dns_server: pool.as_ref().map(FakePool::dns),
            full_capture,
            dns_rule,
            route,
            a,
            aaaa,
        })
    }

    /// Apply the same name policy to known destinations before any outbound dial.
    /// A caller-provided IP has no trustworthy hostname and must not be reverse-guessed.
    fn enforce_dns_policy_on_dial(&self, target: &Target, trace: &mut FlowTrace) -> Result<(), ProxyFail> {
        let Host::Name(name) = &target.host else { return Ok(()) };
        let code = match dns_policy::evaluate_dns(name, &self.dns_rules.borrow().rules) {
            DnsDecision::BlockedNxdomain { .. } => "dns_block_nxdomain",
            DnsDecision::BlockedNodata { .. } => "dns_block_nodata",
            _ => return Ok(()),
        };
        trace.block_by_dns(code);
        Err(ProxyFail::Rejected)
    }

    /// 名字服务：服务的名字和规则里不直连的域名给本机临时地址，其余照常解析。
    async fn answer_dns(&self, raw: &[u8], full_capture: bool) -> Vec<u8> {
        let Some(q) = dns::parse_query(raw) else {
            return Vec::new();
        };
        if self.tun.borrow().is_none() {
            return dns::error(&q, dns::SERVFAIL);
        }
        match dns_policy::evaluate_dns(&q.name, &self.dns_rules.borrow().rules) {
            DnsDecision::BlockedNxdomain { rule_id } => {
                self.record_flow("dns", &q.name, &format!("dns_block_nxdomain:{rule_id}"), None, "nxdomain", Some(FailureClass::Dns));
                return dns::error(&q, dns::NXDOMAIN);
            }
            DnsDecision::BlockedNodata { rule_id } => {
                self.record_flow("dns", &q.name, &format!("dns_block_nodata:{rule_id}"), None, "nodata", Some(FailureClass::Dns));
                return dns::answer(&q, &[], DNS_TTL);
            }
            DnsDecision::Overridden { rule_id, ips, ttl } => {
                self.record_flow("dns", &q.name, &format!("dns_override:{rule_id}"), None, "ok", None);
                return dns::answer(&q, &ips, ttl);
            }
            DnsDecision::Allowed { rule_id } => {
                self.record_flow("dns", &q.name, &format!("dns_allow:{rule_id}"), None, "pass", None);
            }
            DnsDecision::PrivateInternal | DnsDecision::Default => {
                self.record_flow("dns", &q.name, "dns_default", None, "pass", None);
            }
        }
        let target = Target { host: Host::Name(q.name.clone()), port: 0 };
        let capture = match self.decide_route(&target) {
            Decision::Service { device, .. } | Decision::Device { device } => {
                if self.resolve(&device).is_err() {
                    // C-4：记录可区分的诊断决策原因，避免与非法 .internal 名称混淆。
                    self.record_flow(
                        "dns",
                        &q.name,
                        "dns_unknown_internal_device",
                        None,
                        "nxdomain",
                        Some(FailureClass::Dns),
                    );
                    return dns::error(&q, dns::NXDOMAIN);
                }
                true
            }
            Decision::BadInternalName => {
                // C-4：非法 .internal 格式（需为 服务.设备.internal 或 设备.internal）单独记录诊断原因。
                self.record_flow(
                    "dns",
                    &q.name,
                    "dns_bad_internal_name",
                    None,
                    "nxdomain",
                    Some(FailureClass::Dns),
                );
                return dns::error(&q, dns::NXDOMAIN);
            }
            Decision::Rule { outbound, .. } | Decision::Default(outbound) => {
                full_capture || outbound != Outbound::Direct
            }
        };
        if capture {
            if q.qtype != dns::A {
                return dns::answer(&q, &[], DNS_TTL);
            }
            let ip = match self.tun.borrow_mut().as_mut() {
                Some((_, pool)) => pool.assign(&q.name),
                None => return dns::error(&q, dns::SERVFAIL),
            };
            return dns::answer(&q, &[std::net::IpAddr::V4(ip)], DNS_TTL);
        }
        if q.qtype != dns::A && q.qtype != dns::AAAA {
            return dns::answer(&q, &[], DNS_TTL);
        }
        match self.system.resolve(&q.name).await {
            Ok(ips) => dns::answer(&q, &ips, DNS_TTL),
            Err(e) if e.kind() == io::ErrorKind::NotFound => dns::error(&q, dns::NXDOMAIN),
            Err(_) => dns::error(&q, dns::SERVFAIL),
        }
    }

    fn tun_target(&self, dst: std::net::SocketAddr, _routing: &TunRouting) -> Option<Target> {
        let tun = self.tun.borrow();
        let (_, pool) = tun.as_ref()?;
        let (network, prefix) = pool.network();
        let host = match dst.ip() {
            std::net::IpAddr::V4(ip)
                if u32::from(ip) >> (32 - prefix) == u32::from(network) >> (32 - prefix) =>
            {
                Host::Name(pool.lookup(ip)?.to_string())
            }
            ip if !ip.is_unspecified() && dst.port() != 0 => Host::Ip(ip),
            _ => return None,
        };
        Some(Target {
            host,
            port: dst.port(),
        })
    }

    /// Catch a literal IP or recover the original name from its temporary address.
    async fn serve_tun(
        &self,
        mut client: ProxyStream,
        dst: std::net::SocketAddr,
        routing: TunRouting,
    ) {
        let Some(target) = self.tun_target(dst, &routing) else {
            self.record_blocked_tun(dst, FlowProtocol::Tcp, "unavailable_tun_target");
            let _ = client.shutdown().await;
            return;
        };
        let layered = self.managed_route_layer(&target, &routing);
        let trace = self.flow_trace_layered("tun", FlowProtocol::Tcp, &target, routing.application_id(), &layered);
        let decision = layered.decision;
        match self.open_recorded_outbound(&target, decision, routing, trace).await {
            Ok(opened) => {
                let _ = self.record_splice(opened, client, Vec::new()).await;
            }
            Err(e) => {
                eprintln!("nexus daemon: TCP {target}：{e}");
                let _ = client.shutdown().await;
            }
        }
    }

    /// 入口上的一条连接：按第一个字节分辨 SOCKS5 和 HTTP 代理，读出目标，按路由接到出口，然后双向转发。
    async fn serve_proxy(&self, mut client: ProxyStream) {
        let mut buf = Vec::new();
        let entry = match tokio::time::timeout(PROXY_HANDSHAKE_TIMEOUT, fill(&mut client, &mut buf)).await {
            Ok(true) => sniff(buf[0]),
            _ => None,
        };
        let _ = match entry {
            Some(Entry::Socks5) => self.serve_socks5(client, buf).await,
            Some(Entry::Http) => self.serve_http_proxy(client, buf).await,
            None => {
                let _ = client.shutdown().await;
                Ok(())
            }
        };
    }

    async fn serve_socks5(&self, mut client: ProxyStream, mut buf: Vec<u8>) -> io::Result<()> {
        let handshake = async {
            let (used, no_auth) = loop {
                match socks5::parse_greeting(&buf) {
                    Ok(Some(g)) => break g,
                    Ok(None) if fill(&mut client, &mut buf).await => {}
                    _ => return Ok(None),
                }
            };
            buf.drain(..used);
            if !no_auth {
                client.write_all(&socks5::NO_ACCEPTABLE).await?;
                return Ok(None);
            }
            client.write_all(&socks5::NO_AUTH).await?;
            loop {
                match socks5::parse_request(&buf) {
                    Ok(Some((used, target))) => {
                        buf.drain(..used);
                        return Ok(Some(target));
                    }
                    Ok(None) if fill(&mut client, &mut buf).await => {}
                    Ok(None) => return Ok(None),
                    Err(reply) => {
                        client.write_all(&socks5::reply(reply)).await?;
                        return Ok(None);
                    }
                }
            }
        };
        let target = match tokio::time::timeout(PROXY_HANDSHAKE_TIMEOUT, handshake).await {
            Ok(Ok(Some(t))) => t,
            Ok(Err(e)) => return Err(e),
            _ => return client.shutdown().await,
        };
        match self.open_outbound(&target, "socks5").await {
            Err(fail) => {
                let reply = match fail {
                    ProxyFail::Rejected | ProxyFail::Denied(_) => socks5::Reply::NotAllowed,
                    ProxyFail::Unreachable(_) | ProxyFail::Dns(_) => socks5::Reply::HostUnreachable,
                    ProxyFail::Refused(_) => socks5::Reply::ConnectionRefused,
                };
                client.write_all(&socks5::reply(reply)).await?;
                client.shutdown().await
            }
            Ok(opened) => {
                client.write_all(&socks5::reply(socks5::Reply::Succeeded)).await?;
                self.record_splice(opened, client, buf).await
            }
        }
    }

    async fn serve_http_proxy(&self, mut client: ProxyStream, mut buf: Vec<u8>) -> io::Result<()> {
        let read_head = async {
            loop {
                if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    return Some(end + 4);
                }
                if buf.len() > PROXY_MAX_HEAD || !fill(&mut client, &mut buf).await {
                    return None;
                }
            }
        };
        let Ok(Some(end)) = tokio::time::timeout(PROXY_HANDSHAKE_TIMEOUT, read_head).await else {
            return client.shutdown().await;
        };
        let (target, first, connect) = match http::parse(&buf) {
            Err(BadRequest(why)) => {
                client.write_all(&http::response(400, "Bad Request", why)).await?;
                return client.shutdown().await;
            }
            Ok(ProxyRequest::Connect(t)) => (t, buf[end..].to_vec(), true),
            Ok(ProxyRequest::Forward { target, head }) => {
                let outcome = http_rewrite::apply_http_rules(&target, &head, &self.http_rules.borrow().rules);
                match outcome {
                    HttpRewriteOutcome::MockResponse { rule_id, bytes } => {
                        self.record_flow("http-proxy", &target.to_string(), &format!("http_mock:{rule_id}"), None, "mock", None);
                        client.write_all(&bytes).await?;
                        self.record_local_http(&target);
                        return client.shutdown().await;
                    }
                    HttpRewriteOutcome::RewrittenForward { rule_id, target: new_target, head: new_head } => {
                        self.record_flow("http-proxy", &target.to_string(), &format!("http_rewrite:{rule_id}"), None, "rewrite", None);
                        (new_target, new_head, false)
                    }
                    HttpRewriteOutcome::PassThrough => (target, head, false),
                }
            }
        };
        match self.open_outbound(&target, "http_proxy").await {
            Err(fail) => {
                let (status, reason, why) = match fail {
                    ProxyFail::Rejected => (403, "Forbidden", format!("路由规则不允许访问 {target}")),
                    ProxyFail::Denied(why) => (403, "Forbidden", why),
                    ProxyFail::Unreachable(why) | ProxyFail::Refused(why) | ProxyFail::Dns(why) => (502, "Bad Gateway", why),
                };
                client.write_all(&http::response(status, reason, &why)).await?;
                client.shutdown().await
            }
            Ok(opened) => {
                if connect {
                    client.write_all(http::CONNECT_OK).await?;
                }
                self.record_splice(opened, client, first).await
            }
        }
    }

    async fn record_splice(
        &self,
        mut opened: OpenedProxy<'_, T, S>,
        client: ProxyStream,
        first: Vec<u8>,
    ) -> io::Result<()> {
        let result = tokio::select! {
            biased;
            _ = &mut opened.policy.revoked => {
                self.update_flow(opened.id, FlowOutcome::Blocked, Some("policy_changed"));
                return Ok(());
            }
            result = opened.upstream.splice(client, first) => result,
        };
        if result.is_err() {
            self.update_flow(opened.id, FlowOutcome::Failed, Some("transfer_failed"));
        }
        result
    }

    /// 按路由接到出口。
    async fn open_outbound(&self, target: &Target, ingress: &str) -> Result<OpenedProxy<'_, T, S>, ProxyFail> {
        let decision = self.decide_route(target);
        let trace = self.flow_trace(ingress, FlowProtocol::Tcp, target, None, &decision, false);
        self.open_recorded_outbound(target, decision, TunRouting::FakeIp, trace).await
    }

    async fn open_recorded_outbound(
        &self,
        target: &Target,
        decision: Decision,
        routing: TunRouting,
        mut trace: FlowTrace,
    ) -> Result<OpenedProxy<'_, T, S>, ProxyFail> {
        match self.open_outbound_decision(target, decision.clone(), &mut trace).await {
            Ok(upstream) => {
                let actual_exit = trace.policy_exit_identity();
                let id = self.finish_flow(trace, Some(FlowOutcome::Established));
                let Some(policy) = self.guard_policy_flow(id, target, routing, actual_exit, decision) else {
                    self.update_flow(id, FlowOutcome::Blocked, Some("policy_changed"));
                    return Err(ProxyFail::Rejected);
                };
                Ok(managed_policy::OpenedPolicyStream { upstream, id, policy })
            }
            Err(error) => {
                trace.failure(&error);
                self.finish_flow(trace, None);
                Err(error)
            }
        }
    }

    async fn open_outbound_decision(
        &self,
        target: &Target,
        decision: Decision,
        trace: &mut FlowTrace,
    ) -> Result<Upstream<S::Tcp, <T::Conn as Connection>::Stream>, ProxyFail> {
        self.enforce_dns_policy_on_dial(target, trace)?;
        let outbound = match decision {
            Decision::Service { device, service } => return self.open_service(&device, &service, trace).await,
            Decision::Device { device } => return self.open_device_tcp(&device, target.port, trace).await,
            Decision::BadInternalName => {
                trace.blocked("invalid_internal_target");
                return Err(ProxyFail::Unreachable(format!("{target} 不是服务的名字：应当是 <服务>.<设备>.{SERVICE_SUFFIX} 或 <设备>.{SERVICE_SUFFIX}")))
            }
            Decision::Rule { outbound, .. } | Decision::Default(outbound) => outbound,
        };
        match outbound {
            Outbound::Reject => Err(ProxyFail::Rejected),
            Outbound::Direct => {
                let up = self.open_direct(target).await?;
                trace.direct(self.system.now().0);
                Ok(up)
            }
            Outbound::Exit(device) => {
                trace.select_exit(self.resolve(&device).ok().as_ref());
                let (up, path) = self.open_exit(&device, target).await?;
                trace.overlay(self.system.now().0, path);
                Ok(up)
            }
            Outbound::Adaptive(exits) => self.open_adaptive(&exits, target, trace).await,
            Outbound::Socks5(upstream) => {
                trace.note_upstream_boundary();
                self.open_upstream(&upstream, target).await
            }
            Outbound::Policy(name) => self.via_exit_policy(&name, trace, |device| async move { self.open_exit(&device, target).await }).await,
        }
    }

    /// 本机直连目标。
    async fn open_direct(&self, target: &Target) -> Result<Upstream<S::Tcp, <T::Conn as Connection>::Stream>, ProxyFail> {
        let ips = match &target.host {
            Host::Ip(ip) => vec![*ip],
            Host::Name(name) => self.system.resolve(name).await.map_err(|e| ProxyFail::Dns(format!("解析不了 {name}：{e}")))?,
        };
        let mut last = format!("{target} 没有地址");
        for ip in ips {
            match self.system.tcp_connect(std::net::SocketAddr::new(ip, target.port)).await {
                Ok(c) => return Ok(Upstream::Tcp(c)),
                Err(e) => last = format!("连不上 {target}：{e}"),
            }
        }
        Err(ProxyFail::Refused(last))
    }

    /// 经网络里的一台设备出去：对方判定授权、审计，再连到目标。
    async fn open_exit(
        &self,
        device: &str,
        target: &Target,
    ) -> Result<(Upstream<S::Tcp, <T::Conn as Connection>::Stream>, SelectedPath), ProxyFail> {
        let body = Request::ExitConnect {
            target: target.to_string(),
        };
        self.open_exit_stream(device, body)
            .await
            .map(|(stream, path)| (Upstream::Remote(stream), path))
    }

    async fn open_exit_stream(
        &self,
        device: &str,
        body: Request,
    ) -> Result<(<T::Conn as Connection>::Stream, SelectedPath), ProxyFail> {
        let device = self
            .resolve(device)
            .map_err(|e| ProxyFail::Unreachable(e.message))?;
        for attempt in 0..2 {
            match self.open_stream_with_path(&device, body.clone(), None, true).await {
                Ok(stream) => return Ok(stream),
                Err(OpenError::StaleRoster) if attempt == 0 => {
                    let _ = self.push_roster(device.node_id).await;
                }
                Err(OpenError::StaleRoster) => break,
                Err(OpenError::Remote(e)) if e.code == ErrorCode::Denied => return Err(ProxyFail::Denied(e.message)),
                Err(OpenError::Remote(e)) => return Err(ProxyFail::Unreachable(e.message)),
                Err(OpenError::Io(e)) => return Err(ProxyFail::Unreachable(format!("连不上出口 {}：{e}", device.name))),
            }
        }
        Err(ProxyFail::Unreachable("对方的名册始终比本机旧".into()))
    }

    async fn connect_socks_upstream(
        &self,
        upstream: &str,
    ) -> Result<(S::Tcp, std::net::IpAddr), ProxyFail> {
        let up = Target::parse(upstream)
            .ok_or_else(|| ProxyFail::Unreachable(format!("上游代理的地址不对：{upstream}")))?;
        let ips = match &up.host {
            Host::Ip(ip) => vec![*ip],
            Host::Name(name) => self.system.resolve(name).await.map_err(|e| ProxyFail::Dns(format!("解析不了上游代理 {name}：{e}")))?,
        };
        for ip in ips {
            if let Ok(c) = self
                .system
                .tcp_connect(std::net::SocketAddr::new(ip, up.port))
                .await
            {
                return Ok((c, ip));
            }
        }
        Err(ProxyFail::Unreachable(format!(
            "上游代理 {upstream} 没有在运行"
        )))
    }

    /// 交给上游 SOCKS5 代理：目标原样交过去，不在本机解析。
    async fn open_upstream(
        &self,
        upstream: &str,
        target: &Target,
    ) -> Result<Upstream<S::Tcp, <T::Conn as Connection>::Stream>, ProxyFail> {
        let (mut conn, _) = self.connect_socks_upstream(upstream).await?;
        let handshake = async {
            conn.write_all(&[5, 1, 0]).await?;
            let mut greet = [0u8; 2];
            conn.read_exact(&mut greet).await?;
            if greet != socks5::NO_AUTH {
                return Ok(Err(ProxyFail::Unreachable(format!("上游代理 {upstream} 要求认证（还不支持）"))));
            }
            conn.write_all(&socks5::request(target)).await?;
            let mut head = vec![0u8; 5];
            conn.read_exact(&mut head).await?;
            let total = match head[3] {
                1 => 10,
                4 => 22,
                3 => 7 + head[4] as usize,
                _ => 0,
            };
            if total < 5 {
                return Ok(Err(ProxyFail::Unreachable(format!("上游代理 {upstream} 的回应无法理解"))));
            }
            head.resize(total, 0);
            conn.read_exact(&mut head[5..]).await?;
            Ok::<_, io::Error>(match socks5::parse_reply(&head) {
                Ok(Some((_, 0))) => Ok(()),
                Ok(Some((_, 2))) => Err(ProxyFail::Denied(format!("上游代理 {upstream} 不允许访问 {target}"))),
                Ok(Some((_, code))) => Err(ProxyFail::Refused(format!("上游代理 {upstream} 连不上 {target}（回应码 {code}）"))),
                _ => Err(ProxyFail::Unreachable(format!("上游代理 {upstream} 的回应无法理解"))),
            })
        };
        match tokio::time::timeout(PROXY_HANDSHAKE_TIMEOUT, handshake).await {
            Ok(Ok(Ok(()))) => Ok(Upstream::Tcp(conn)),
            Ok(Ok(Err(fail))) => Err(fail),
            Ok(Err(e)) => Err(ProxyFail::Unreachable(format!("上游代理 {upstream} 断开了：{e}"))),
            Err(_) => Err(ProxyFail::Unreachable(format!("上游代理 {upstream} 没有回应"))),
        }
    }

    /// 网络里的服务：本机的直接连，别的设备的经 Nexus 连（对方判定授权并审计）。
    async fn open_service(&self, device: &str, name: &str, trace: &mut FlowTrace) -> Result<Upstream<S::Tcp, <T::Conn as Connection>::Stream>, ProxyFail> {
        let device = self.resolve(device).map_err(|e| ProxyFail::Unreachable(e.message))?;
        if device.node_id == self.me() {
            let addr = self.service_addr(name).ok_or_else(|| {
                if self.port_groups.has(name) {
                    trace.blocked("invalid_internal_target");
                    ProxyFail::Denied(format!("{name} 是多端口服务组：用 {}.internal:<端口> 访问", device.name))
                } else {
                    ProxyFail::Unreachable(format!("本机没有发布服务 {name}"))
                }
            })?;
            let stream = self.system.tcp_connect(addr).await.map_err(|e| {
                ProxyFail::Unreachable(format!("服务 {name} 的本机程序没有在运行（{e}）"))
            })?;
            trace.direct(self.system.now().0);
            return Ok(Upstream::Tcp(stream));
        }
        let body = Request::SvcConnect { name: name.to_string() };
        for attempt in 0..2 {
            match self.open_stream_with_path(&device, body.clone(), None, true).await {
                Ok((stream, path)) => {
                    trace.overlay(self.system.now().0, path);
                    return Ok(Upstream::Remote(stream));
                }
                Err(OpenError::StaleRoster) if attempt == 0 => {
                    let _ = self.push_roster(device.node_id).await;
                }
                Err(OpenError::StaleRoster) => break,
                Err(OpenError::Remote(e)) => {
                    if e.code == ErrorCode::Denied {
                        trace.blocked("authorization_denied");
                    }
                    return Err(ProxyFail::Unreachable(e.message));
                }
                Err(OpenError::Io(e)) => return Err(ProxyFail::Unreachable(format!("连不上 {}：{e}", device.name))),
            }
        }
        Err(ProxyFail::Unreachable("对方的名册始终比本机旧".into()))
    }

    async fn remote_session_kill(&self, node: &str, name: &str, agent: Option<&AgentCredential>) -> Result<(), WireError> {
        let device = self.resolve_for(node, agent)?;
        let body = Request::SessionKill { name: name.to_string() };
        if device.node_id == self.me() {
            let action = required_action(&body, &device.name)?;
            self.authorize_local_wait(agent, &body).await?;
            self.session_kill(name)?;
            // 本人在本机结束会话也记审计（R140：从收件箱结束会话要留下记录）；agent 的判定已经在上面记过。
            if let (None, Some(action), Some(roster)) = (agent, action, self.roster()) {
                self.audit_agent(&roster, self.me(), &Principal::Device, &action, Outcome::Allow);
            }
            return Ok(());
        }
        match self.call_node(&device, body, agent).await? {
            Response::Ok => Ok(()),
            other => Err(internal(format!("对方的回应无法理解：{other:?}"))),
        }
    }

    /// 到其他设备的路径（M5.1）。
    fn paths(&self, device: Option<&str>) -> Result<Vec<nexus_wire::DevicePaths>, WireError> {
        let devices = match device {
            Some(d) => vec![self.resolve(d)?],
            None => {
                let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
                roster.devices.into_iter().filter(|d| d.node_id != self.me()).collect()
            }
        };
        Ok(devices
            .into_iter()
            .map(|d| nexus_wire::DevicePaths { paths: self.transport.paths(d.node_id), device: d.name })
            .collect())
    }

    fn local_status(&self) -> StatusReport {
        let role = self.roster().and_then(|r| r.device(self.me()).map(|d| d.role));
        StatusReport {
            name: self.name(),
            node_id: self.me(),
            info: Some(self.info()),
            online: true,
            rtt_ms: None,
            path: None,
            role,
            profile: Some(self.node_profile()),
            last_seen: None,
            degraded: false,
        }
    }

    fn init(&self, name: Option<String>) -> Result<InitReport, WireError> {
        if self.trust.borrow().root.is_some() {
            return Err(err(ErrorCode::InvalidState, "本机已经属于一个网络"));
        }
        let name = name.unwrap_or_else(|| self.configured_name.clone());
        if !valid_segment(&name) {
            return Err(err(ErrorCode::InvalidInput, format!("设备名 {name:?} 不合法：只能用字母、数字、- 和 _")));
        }
        let mut seed = [0u8; 32];
        self.system.random(&mut seed);
        let root = SecretKey::from_seed(seed);
        let roster = Roster {
            root: root.public(),
            version: 1,
            devices: vec![Device { node_id: self.me(), name: name.clone(), role: DeviceRole::Admin, added_at: self.system.now() }],
            revoked_agents: vec![],
            web_keys: vec![],
            anchor: None,
        }
        .sign(&root);
        let persist = || -> io::Result<()> {
            save(&self.system, KEY_ROOT_KEY, &seed)?;
            save(&self.system, KEY_ROOT_PUB, &root.public())?;
            save(&self.system, KEY_ROSTER, &roster)?;
            self.recovery_record(root.public(), nexus_wire::RecoveryCheck::Unconfirmed, Some(self.system.now()))?;
            Ok(())
        };
        persist().map_err(internal)?;
        let mut trust = self.trust.borrow_mut();
        trust.root = Some(root.public());
        trust.root_key = Some(seed);
        trust.roster = Some(roster);
        self.roster_epoch.send_modify(|v| *v += 1);
        Ok(InitReport { name, node_id: self.me(), root: root.public(), recovery_code: hex_encode(&seed) })
    }

    async fn join_start(&self) -> Result<CtlResponse, WireError> {
        let (code, short, keys, sealed, expires_at) = self.prepare_join(None).await?;
        let nonce = code.nonce;
        let put = tokio::time::timeout(self.transport.rendezvous_timeout(REQUEST_TIMEOUT), self.transport.rendezvous_put(keys.seed, sealed)).await;
        let (short_code, short_code_error) = match put {
            Ok(Ok(())) => {
                if let Some(p) = self.pending_join.borrow_mut().as_mut().filter(|p| p.nonce == nonce) {
                    p.short_seed = Some(keys.seed);
                }
                (Some(short.display()), None)
            }
            Ok(Err(e)) if e.kind() == io::ErrorKind::Unsupported => (None, Some(format!("没有碰头服务（{e}）"))),
            Ok(Err(e)) => (None, Some(format!("连不上碰头服务：{e}"))),
            Err(_) => (None, Some("连接碰头服务超时".to_string())),
        };
        Ok(CtlResponse::JoinCode { code: code.encode(), short_code, short_code_error, expires_at })
    }

    /// 开始等待加入：新的加入码和短码的密文（还没发布）。
    async fn prepare_join(
        &self,
        via: Option<NodeId>,
    ) -> Result<(JoinCode, ShortCode, joincode::RendezvousKeys, Vec<u8>, Timestamp), WireError> {
        if self.trust.borrow().root.is_some() {
            return Err(err(ErrorCode::InvalidState, "本机已经属于一个网络"));
        }
        let mut nonce = [0u8; 16];
        self.system.random(&mut nonce);
        let expires_at = Timestamp(self.system.now().0 + JOIN_CODE_TTL_MS);
        let now = self.system.now();
        let previous = self.pending_join.borrow_mut().take();
        let grace = previous
            .as_ref()
            .map(|p| (p.nonce, Timestamp((now.0 + JOIN_CODE_GRACE_MS).min(p.expires_at.0))));
        self.pending_join.borrow_mut().replace(PendingJoin {
            nonce,
            expires_at,
            short_seed: None,
            previous: grace,
            via,
        });
        let code = JoinCode {
            node_id: self.me(),
            nonce,
            name: self.configured_name.clone(),
            addr: self.transport.local_hint(),
        };
        // 旧的短码立即失效（尽力而为：碰头服务连不上时它也会在 10 分钟后过期）。
        if let Some(seed) = previous.and_then(|p| p.short_seed) {
            let _ = tokio::time::timeout(self.transport.rendezvous_timeout(REQUEST_TIMEOUT), self.transport.rendezvous_put(seed, Vec::new())).await;
        }
        // 短加入码：加密后的长加入码放到碰头服务上，位置和密钥都从短码派生。
        let mut random = [0u8; 7];
        self.system.random(&mut random);
        let short = ShortCode::from_random(random);
        let keys = short.keys();
        let mut salt = [0u8; 16];
        self.system.random(&mut salt);
        let sealed = joincode::seal(&keys, salt, &code.to_bytes());
        Ok((code, short, keys, sealed, expires_at))
    }

    /// 管理设备拿到的加入码：长码直接解码；短码到碰头服务上取回、解密（M6.1）。
    /// 返回长加入码和短码的位置（用过之后让它失效）。
    async fn resolve_join_code(&self, text: &str) -> Result<(JoinCode, Option<[u8; 32]>), WireError> {
        if JoinCode::looks_like(text) {
            return JoinCode::decode(text).map(|c| (c, None)).ok_or_else(|| err(ErrorCode::InvalidInput, "加入码格式不对"));
        }
        let short = ShortCode::parse(text).ok_or_else(|| err(ErrorCode::InvalidInput, "加入码格式不对"))?;
        let keys = short.keys();
        let got = tokio::time::timeout(self.transport.rendezvous_timeout(REQUEST_TIMEOUT), self.transport.rendezvous_get(keys.seed)).await;
        let data = match got {
            Ok(Ok(Some(data))) if !data.is_empty() => data,
            Ok(Ok(_)) => return Err(err(ErrorCode::NotFound, "找不到这个短加入码：已过期、已经用过，或者输错了")),
            Ok(Err(e)) if e.kind() == io::ErrorKind::Unsupported => {
                return Err(err(ErrorCode::InvalidState, format!("本机没有碰头服务，只能用长加入码（{e}）")))
            }
            Ok(Err(e)) => return Err(err(ErrorCode::Unreachable, format!("连不上碰头服务：{e}"))),
            Err(_) => return Err(err(ErrorCode::Unreachable, "连接碰头服务超时")),
        };
        let plain = joincode::open(&keys, &data).ok_or_else(|| err(ErrorCode::InvalidInput, "碰头服务上的短加入码记录无法解密"))?;
        let code = JoinCode::from_bytes(&plain).ok_or_else(|| err(ErrorCode::InvalidInput, "碰头服务上的短加入码记录格式不对"))?;
        Ok((code, Some(keys.seed)))
    }

    fn admin_key(&self) -> Result<SecretKey, WireError> {
        self.trust
            .borrow()
            .root_key
            .map(SecretKey::from_seed)
            .ok_or_else(|| err(ErrorCode::InvalidState, "只有管理设备（执行过 nexus init 的设备）能修改名册"))
    }

    async fn approve(&self, code: &str, name: Option<String>) -> Result<MembershipReport, WireError> {
        // 名册的修改串行进行。等新设备确认期间（最长两倍请求超时）一直持有：
        // 发给它的名册必须是最新的，同时发生的撤销等它确认之后再写入下一个版本。
        let _write = self.roster_write.lock().await;
        let root = self.admin_key()?;
        let (code, short_seed) = self.resolve_join_code(code).await?;
        let name = name.unwrap_or_else(|| code.name.clone());
        if !valid_segment(&name) {
            return Err(err(ErrorCode::InvalidInput, format!("设备名 {name:?} 不合法：只能用字母、数字、- 和 _")));
        }
        let mut roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        if roster.device(code.node_id).is_some() {
            return Err(err(ErrorCode::InvalidState, "这台设备已经在名册里"));
        }
        if roster.device_by_name(&name).is_some() {
            return Err(err(ErrorCode::InvalidInput, format!("设备名 {name} 已被占用，请用 --name 换一个")));
        }
        roster.version += 1;
        roster.devices.push(Device { node_id: code.node_id, name: name.clone(), role: DeviceRole::Member, added_at: self.system.now() });
        let signed = roster.sign(&root);

        self.transport.add_hint(code.node_id, &code.addr);
        // 新设备经网关入网时（R135），邀请由网关转交：本机多半连不上它的局域网地址。
        let reply = match self.join_gateway_for(code.node_id) {
            Some(gateway) if gateway != self.me() => {
                let forward = Request::Connectivity(nexus_wire::connectivity::ConnectivityRequest::JoinForward {
                    target: code.node_id,
                    nonce: code.nonce,
                    roster: signed.clone(),
                    addrs: self.addr_hints(),
                });
                tokio::time::timeout(REQUEST_TIMEOUT * 3, self.request_once(gateway, Proto::Rpc, Principal::Device, forward)).await
            }
            _ => {
                let offer = Request::JoinOffer { nonce: code.nonce, roster: signed.clone(), addrs: self.addr_hints() };
                tokio::time::timeout(REQUEST_TIMEOUT * 2, self.request_once(code.node_id, Proto::Join, Principal::Device, offer)).await
            }
        };
        match reply {
            Ok(Ok((Response::Ok, _))) => {}
            Ok(Ok((Response::Error(e), _))) => return Err(err(e.code, format!("对方拒绝加入：{}", e.message))),
            Ok(Ok((other, _))) => return Err(internal(format!("对方的回应无法理解：{other:?}"))),
            Ok(Err(e)) => return Err(err(ErrorCode::Unreachable, format!("连不上这台设备：{e}"))),
            Err(_) => return Err(err(ErrorCode::Unreachable, "连接这台设备超时")),
        }
        // 只有对方确认之后才更新本机名册，避免出现半加入的状态。
        self.adopt_roster(&signed)?;
        self.join_via_done(code.node_id);
        let _ = self.learn_hints(&vec![(code.node_id, code.addr.clone())]);
        drop(_write);
        // 用过的短码立即失效。
        if let Some(seed) = short_seed {
            let _ = tokio::time::timeout(self.transport.rendezvous_timeout(REQUEST_TIMEOUT), self.transport.rendezvous_put(seed, Vec::new())).await;
        }
        let (pushed, unreachable) = self.broadcast_roster(Some(code.node_id)).await;
        Ok(MembershipReport { name, node_id: code.node_id, roster_version: self.roster_version(), pushed, unreachable })
    }

    async fn revoke(&self, name: &str) -> Result<MembershipReport, WireError> {
        self.revoke_with_reason(name, None).await
    }

    pub(crate) async fn revoke_with_reason(&self, name: &str, reason: Option<String>) -> Result<MembershipReport, WireError> {
        let _write = self.roster_write.lock().await;
        let root = self.admin_key()?;
        let mut roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        let device = roster
            .device_by_name(name)
            .cloned()
            .ok_or_else(|| err(ErrorCode::UnknownNode, format!("名册里没有设备 {name}")))?;
        if device.node_id == self.me() {
            return Err(err(ErrorCode::InvalidInput, "不能把管理设备自己移出名册"));
        }
        roster.version += 1;
        roster.devices.retain(|d| d.node_id != device.node_id);
        let _ = self.note_device_revoked_for_vault(name);
        let signed = roster.sign(&root);
        save(&self.system, KEY_ROSTER, &signed).map_err(internal)?;
        self.trust.borrow_mut().roster = Some(signed);
        self.roster_epoch.send_modify(|v| *v += 1);
        {
            let reason_text = reason
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "管理员撤销访问".into());
            let mut st = self.enrollment.borrow_mut();
            st.queue.mark_revoked(device.node_id, name, self.me(), &reason_text, self.system.now());
            st.save(&self.system)?;
        }
        drop(_write);
        let (pushed, unreachable) = self.broadcast_roster(None).await;
        let _ = self.push_tx.send(device.node_id);
        Ok(MembershipReport { name: name.to_string(), node_id: device.node_id, roster_version: self.roster_version(), pushed, unreachable })
    }

    /// 在管理设备上轮换网络的根密钥（M10.1，R75）：无需重建网络，旧恢复码与旧根签发的 agent 立即失效。
    async fn rotate_root(&self) -> Result<nexus_wire::RootRotateReport, WireError> {
        let _write = self.roster_write.lock().await;
        let old_root = self.admin_key()?;
        let mut roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        let mut new_seed = [0u8; 32];
        self.system.random(&mut new_seed);
        let new_root = SecretKey::from_seed(new_seed);
        let old_pub = old_root.public();
        let new_pub = new_root.public();
        roster.version += 1;
        roster.root = new_pub;
        let signed_roster = roster.sign(&new_root);
        let signed_rotation = RootRotation {
            old_root: old_pub,
            new_root: new_pub,
            version: signed_roster.roster.version,
        }
        .sign(&old_root);

        let mut rotations = self.trust.borrow().rotations.clone();
        rotations.push((signed_rotation.clone(), signed_roster.clone()));
        // Vault 条目按「根密钥 × 设备密钥」加密：先在内存里重新加密好，和新根一起落盘。
        let vault = self.vault_resealed(&old_root, &new_root)?;
        // 连接配置由根签名：内容原样以新根重签，和新根一起落盘（R126）。
        // 不重签的话换根后旧签名失效，全网静默回落默认策略，显式 disabled/deny 会被翻转。
        let connectivity = self.resign_connectivity_for_rotation(&old_root, &new_root, signed_roster.roster.version)?;
        let persist = || -> io::Result<()> {
            save(&self.system, KEY_ROOT_KEY, &new_seed)?;
            save(&self.system, KEY_ROOT_PUB, &new_pub)?;
            save(&self.system, KEY_ROSTER, &signed_roster)?;
            save(&self.system, KEY_ROTATIONS, &rotations)?;
            save(&self.system, vault::KEY_VAULT, &vault)?;
            if let Some(config) = &connectivity {
                save(&self.system, connectivity::KEY_CONNECTIVITY, config)?;
            }
            self.recovery_record(new_pub, nexus_wire::RecoveryCheck::Unconfirmed, Some(self.system.now()))?;
            Ok(())
        };
        persist().map_err(internal)?;
        *self.vault.borrow_mut() = vault;
        if let Some(config) = &connectivity {
            self.connectivity.borrow_mut().config = Some(config.clone());
        }
        {
            let mut t = self.trust.borrow_mut();
            t.root = Some(new_pub);
            t.root_key = Some(new_seed);
            t.roster = Some(signed_roster);
            t.rotations = rotations;
        }
        self.roster_epoch.send_modify(|v| *v += 1);
        drop(_write);
        if connectivity.is_some() {
            self.apply_connectivity().await;
        }
        // 先广播名册（节点先认新根），再广播新根重签的连接配置；
        // push_roster 本身也会在名册后跟推配置，这里再推一次补上那次的静默失败。
        // 离线节点上线时经名册补推与 ConfigSync 轮询拿到新配置。
        let (pushed, unreachable) = self.broadcast_roster(None).await;
        if connectivity.is_some() {
            let _ = self.broadcast_connectivity().await;
        }
        self.vault_repush_all(&unreachable).await;
        Ok(nexus_wire::RootRotateReport {
            old_root: old_pub,
            new_root: new_pub,
            recovery_code: hex_encode(&new_seed),
            roster_version: self.roster_version(),
            pushed,
            unreachable,
        })
    }

    /// 用恢复码（网络根密钥）让本机成为管理设备（M6.2）：名册里本机改为管理设备、原来的改为成员。
    async fn recover(&self, code: &str) -> Result<MembershipReport, WireError> {
        let (root_pub, has_key) = {
            let t = self.trust.borrow();
            (t.root, t.root_key.is_some())
        };
        if root_pub.is_none() {
            return Err(err(ErrorCode::InvalidState, "本机还不属于任何网络：恢复码只能在网络里的设备上用"));
        }
        if has_key {
            return Err(err(ErrorCode::InvalidState, "本机已经是管理设备"));
        }
        let seed: [u8; 32] = recovery::parse_code(code)
            .ok_or_else(|| err(ErrorCode::InvalidInput, "恢复码格式不对：应当是 64 个十六进制字符（nexus init 输出的）"))?;
        self.recover_with_seed(seed).await
    }

    /// 用网络根密钥种子接管管理身份（R64；R162 的分片还原后也走这里）。
    async fn recover_with_seed(&self, seed: [u8; 32]) -> Result<MembershipReport, WireError> {
        let _write = self.roster_write.lock().await;
        let (root_pub, has_key) = {
            let t = self.trust.borrow();
            (t.root, t.root_key.is_some())
        };
        let root_pub = root_pub.ok_or_else(|| err(ErrorCode::InvalidState, "本机还不属于任何网络：恢复码只能在网络里的设备上用"))?;
        if has_key {
            return Err(err(ErrorCode::InvalidState, "本机已经是管理设备"));
        }
        let root = SecretKey::from_seed(seed);
        if root.public() != root_pub {
            return Err(err(ErrorCode::InvalidInput, "恢复码不属于这个网络"));
        }
        let mut roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        let me = self.me();
        for d in &mut roster.devices {
            d.role = if d.node_id == me { DeviceRole::Admin } else { DeviceRole::Member };
        }
        roster.version += 1;
        let signed = roster.sign(&root);
        let persist = || -> io::Result<()> {
            save(&self.system, KEY_ROOT_KEY, &seed)?;
            save(&self.system, KEY_ROSTER, &signed)?;
            // 输入恢复码本身证明手里有一份正确的副本；生成时间不知道。
            self.recovery_record(root_pub, nexus_wire::RecoveryCheck::Confirmed, None)?;
            Ok(())
        };
        persist().map_err(internal)?;
        let name = signed.roster.device(me).map(|d| d.name.clone()).unwrap_or_default();
        {
            let mut t = self.trust.borrow_mut();
            t.root_key = Some(seed);
            t.roster = Some(signed);
        }
        self.roster_epoch.send_modify(|v| *v += 1);
        drop(_write);
        let (pushed, unreachable) = self.broadcast_roster(None).await;
        // 原来的 Vault 条目只在各台设备上：收回在线设备上的（离线的之后在这里 vault sync 再收）。
        let _ = self.vault_collect().await;
        Ok(MembershipReport { name, node_id: me, roster_version: self.roster_version(), pushed, unreachable })
    }

    /// 在名册里按名字或标识找设备。
    fn resolve(&self, name_or_id: &str) -> Result<Device, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let by_id = name_or_id.parse::<NodeId>().ok().and_then(|id| roster.device(id).cloned());
        roster
            .device_by_name(name_or_id)
            .cloned()
            .or(by_id)
            .ok_or_else(|| err(ErrorCode::UnknownNode, format!("不认识节点 {name_or_id}")))
    }

    /// 设置运行时电源模式策略（R281）：ProbeMode 的退避参数与后续转接 tick 档位使用。
    pub fn set_power_policy(&self, policy: nexus_net_core::power::PowerPolicy) {
        *self.power_policy.borrow_mut() = policy;
    }

    /// 当前电源策略（R281）。
    pub(crate) fn power_policy(&self) -> nexus_net_core::power::PowerPolicy {
        *self.power_policy.borrow()
    }

    /// 探测调用面（R281）：显式用户命令强制探测；后台主动探测受连续失败退避约束。
    /// R294：探针超时按 peer 历史 RTT EWMA 缩放 clamp(4×EWMA,5s,20s)；
    /// 有选中路径且近 X 秒 rx 增长时超时只记 degraded（在线但慢），连续 ≥3 次失败才离线。
    async fn probe(&self, device: &Device, mode: ProbeMode) -> Result<StatusReport, WireError> {
        let now = self.system.now();
        if mode == ProbeMode::Background {
            if let Some((_, next_at)) = self.probe_failures.borrow().get(&device.node_id).copied() {
                if now < next_at {
                    return Ok(self.cached_report(device));
                }
            }
        }
        let started = self.system.now();
        let timeout = self
            .probe_health
            .borrow()
            .get(&device.node_id)
            .map(peer_health::PeerProbeHealth::probe_timeout)
            .unwrap_or(REQUEST_TIMEOUT);
        let rx_before = self.transport.peer_rx_bytes(device.node_id);
        let grew_recent = {
            let health = self.probe_health.borrow();
            health
                .get(&device.node_id)
                .is_some_and(|h| h.rx_grew_recent(started.0, rx_before))
        };
        self.probe_health
            .borrow_mut()
            .entry(device.node_id)
            .or_default()
            .observe_rx(started.0, rx_before);
        // 探测总是以本机设备的身份进行；agent 能看到什么，由调用方按授权过滤。
        // R253：探针超时先淘汰缓存连接再重探一次——超时可能只是缓存连接已僵尸
        // （路径黑洞但未被空闲超时关闭），直接判离线会让后续探针反复复用它横跳。
        // 淘汰只影响后续取连接，不关闭连接本身，在途流不受影响。
        let mut reply = tokio::time::timeout(timeout, self.request(device, Request::NodeInfo, None)).await;
        if reply.is_err() && self.transport.evict_cached_connection(device.node_id) {
            reply = tokio::time::timeout(timeout, self.request(device, Request::NodeInfo, None)).await;
        }
        let rtt_ms = self.system.now().millis_since(started);
        let timed_out = reply.is_err()
            || matches!(&reply, Ok(Err(e)) if e.kind() == io::ErrorKind::TimedOut);
        // 节点自述的补充（R148）：在线时在已建好的连接上再问一次（不计入往返时间），只等一个按往返时间算的短超时：
        // 旧版本立即回应「不认识」，慢的对方最多拖 PROFILE_TIMEOUT_MAX，都当作没有上报。
        let profile = match &reply {
            Ok(Ok((Response::NodeInfo(info), _))) if info.node_id == device.node_id => {
                match tokio::time::timeout(profile_timeout(rtt_ms), self.request(device, Request::NodeProfile, None)).await {
                    Ok(Ok((Response::NodeProfile(p), _))) if p.node_id == device.node_id => Some(p),
                    _ => None,
                }
            }
            _ => None,
        };
        let offline = StatusReport {
            name: device.name.clone(),
            node_id: device.node_id,
            info: None,
            online: false,
            rtt_ms: None,
            path: None,
            role: Some(device.role),
            profile: None,
            // 探测成功时 request_once 已记过这次通信，这里读到的就是最新值（R193）。
            last_seen: self.last_seen_of(device.node_id),
            degraded: false,
        };
        let was_denied = matches!(
            &reply,
            Ok(Ok((Response::Error(e), _))) if e.code == ErrorCode::Denied
        );
        let mut degraded_report: Option<StatusReport> = None;
        let result = match &reply {
            Ok(Ok((Response::NodeInfo(info), path))) if info.node_id == device.node_id => {
                {
                    let mut all = self.probe_health.borrow_mut();
                    let h = all.entry(device.node_id).or_default();
                    h.on_success(rtt_ms);
                    h.observe_rx(self.system.now().0, self.transport.peer_rx_bytes(device.node_id));
                }
                Ok(StatusReport {
                    info: Some(info.clone()),
                    online: true,
                    rtt_ms: Some(rtt_ms),
                    path: *path,
                    profile,
                    ..offline
                })
            }
            Ok(Ok((Response::Error(e), _))) if e.code == ErrorCode::Denied => Err(err(
                ErrorCode::Denied,
                format!("{} 拒绝了访问（本机可能已被移出名册）：{}", device.name, e.message),
            )),
            _ if timed_out => {
                let now_ms = self.system.now().0;
                let rx_after = self.transport.peer_rx_bytes(device.node_id);
                let grew_during = rx_before.zip(rx_after).is_some_and(|(before, after)| after > before);
                let verdict = {
                    let mut all = self.probe_health.borrow_mut();
                    let h = all.entry(device.node_id).or_default();
                    let recent = grew_recent || h.rx_grew_recent(now_ms, rx_after);
                    let active = grew_during || recent;
                    h.observe_rx(now_ms, rx_after);
                    h.on_timeout(active)
                };
                if verdict == peer_health::ProbeVerdict::Degraded {
                    let active = self
                        .transport
                        .active_peers()
                        .into_iter()
                        .find(|(n, _, _)| *n == device.node_id);
                    let cached = self.probe_cache.borrow().get(&device.node_id).cloned();
                    degraded_report = Some(StatusReport {
                        name: device.name.clone(),
                        node_id: device.node_id,
                        info: cached.as_ref().and_then(|r| r.info.clone()),
                        online: true,
                        degraded: true,
                        rtt_ms: active
                            .as_ref()
                            .and_then(|(_, _, rtt)| *rtt)
                            .map(u64::from)
                            .or_else(|| cached.as_ref().and_then(|r| r.rtt_ms)),
                        path: active.as_ref().map(|(_, kind, _)| match *kind {
                            "direct" => nexus_core_proto::PathKind::Direct,
                            _ => nexus_core_proto::PathKind::Relay,
                        }).or_else(|| cached.as_ref().and_then(|r| r.path)),
                        role: Some(device.role),
                        profile: cached.as_ref().and_then(|r| r.profile.clone()),
                        last_seen: self.last_seen_of(device.node_id),
                    });
                    Ok(degraded_report.clone().unwrap())
                } else {
                    Ok(offline)
                }
            }
            // 连接失败、对端自称是别的节点等：硬失败一律离线。
            _ => {
                let mut all = self.probe_health.borrow_mut();
                let h = all.entry(device.node_id).or_default();
                let _ = h.on_hard_failure();
                Ok(offline)
            }
        };
        let degraded = degraded_report.is_some();
        let path_kind = match &result {
            Ok(report) if report.online => report.path,
            _ => None,
        };
        self.note_probe(device, &reply, rtt_ms, degraded, was_denied, path_kind);
        self.record_probe_result(device.node_id, &result);
        result
    }

    /// Only a successful application-level probe can clear a previous explicit denial.
    fn record_probe_result(&self, peer: NodeId, result: &Result<StatusReport, WireError>) {
        match result {
            Ok(report) => {
                self.probe_cache.borrow_mut().insert(peer, report.clone());
                if report.online {
                    self.probe_denied.borrow_mut().remove(&peer);
                    self.probe_failures.borrow_mut().remove(&peer);
                } else {
                    self.note_probe_failure(peer);
                }
            }
            Err(error) => {
                self.probe_cache.borrow_mut().remove(&peer);
                if error.code == ErrorCode::Denied {
                    self.probe_denied.borrow_mut().insert(peer);
                }
                self.note_probe_failure(peer);
            }
        }
    }

    fn note_probe_failure(&self, peer: NodeId) {
        let policy = self.power_policy();
        let now = self.system.now();
        let mut failures = self.probe_failures.borrow_mut();
        let consecutive = failures.get(&peer).map_or(1, |(n, _)| n.saturating_add(1));
        let delay_secs = nexus_net_core::power::probe_backoff_secs(
            consecutive,
            policy.probe_backoff_base_secs,
            policy.probe_backoff_max_secs,
        );
        failures.insert(peer, (consecutive, Timestamp(now.0.saturating_add(delay_secs * 1_000))));
    }

    /// 一台设备最近一次探测结果（没有缓存时为离线报告），总带上最新的 `last_seen`（R281）。
    fn cached_report(&self, device: &Device) -> StatusReport {
        let mut report = self.probe_cache.borrow().get(&device.node_id).cloned().unwrap_or_else(|| StatusReport {
            name: device.name.clone(),
            node_id: device.node_id,
            info: None,
            online: false,
            rtt_ms: None,
            path: None,
            role: Some(device.role),
            profile: None,
            last_seen: None,
            degraded: false,
        });
        report.name = device.name.clone();
        report.role = Some(device.role);
        // The timestamp on the stored probe report is the evidence time, not
        // the most recent arbitrary transport contact. Unknown/clock rollback
        // makes the positive cache stale; do not present stale peer metadata.
        let now = self.system.now();
        let fresh = report.last_seen.is_some_and(|at| now.0 >= at.0 && now.0 - at.0 < 300_000);
        if !fresh || self.probe_denied.borrow().contains(&device.node_id) {
            report.online = false;
            report.degraded = false;
            report.rtt_ms = None;
            report.path = None;
            report.info = None;
            report.profile = None;
        }
        report.last_seen = self.last_seen_of(device.node_id);
        report
    }

    /// 对端在线与否变化时记一条诊断事件，带上探测失败的原因（R174）。
    #[allow(clippy::too_many_arguments)]
    fn note_probe(
        &self,
        device: &Device,
        reply: &Result<io::Result<(Response, Option<nexus_core_proto::PathKind>)>, tokio::time::error::Elapsed>,
        rtt_ms: u64,
        degraded: bool,
        denied: bool,
        degraded_path: Option<nexus_core_proto::PathKind>,
    ) {
        let (online, reason, path) = if degraded {
            (true, "探针超时但选中路径仍有接收增长（在线但慢）".to_string(), degraded_path)
        } else {
            match reply {
                Ok(Ok((Response::NodeInfo(info), path))) if info.node_id == device.node_id => (true, String::new(), *path),
                Ok(Ok((Response::NodeInfo(_), _))) => (false, "对端自称是另一个节点".to_string(), None),
                Ok(Ok((Response::Error(e), _))) if denied || e.code == ErrorCode::Denied => {
                    (false, format!("对端回应错误（{:?}）：{}", e.code, e.message), None)
                }
                Ok(Ok((Response::Error(e), _))) => (false, format!("对端回应错误（{:?}）：{}", e.code, e.message), None),
                Ok(Ok(_)) => (false, "对端回应了意外的内容".to_string(), None),
                Ok(Err(e)) => (false, format!("连接失败：{e}"), None),
                Err(_) => (false, "探针超时且没有活跃选中路径增长证据".to_string(), None),
            }
        };
        let previous = self.peer_online.borrow_mut().insert(device.node_id, online);
        let was_degraded = self.peer_degraded.borrow().contains(&device.node_id);
        if degraded {
            self.peer_degraded.borrow_mut().insert(device.node_id);
            if was_degraded {
                return;
            }
            let path = path.map(|p| match p {
                nexus_core_proto::PathKind::Direct => "direct",
                nexus_core_proto::PathKind::Relay => "relay",
            });
            nexus_fabric::diag::emit(
                "peer.degraded",
                nexus_fabric::diag::json!({ "peer": device.node_id.short(), "peer_name": device.name, "rtt_ms": rtt_ms, "path": path, "reason": reason }),
            );
            return;
        }
        self.peer_degraded.borrow_mut().remove(&device.node_id);
        if previous == Some(online) && !was_degraded {
            return;
        }
        let path = path.map(|p| match p {
            nexus_core_proto::PathKind::Direct => "direct",
            nexus_core_proto::PathKind::Relay => "relay",
        });
        if online {
            nexus_fabric::diag::emit(
                "peer.online",
                nexus_fabric::diag::json!({ "peer": device.node_id.short(), "peer_name": device.name, "rtt_ms": rtt_ms, "path": path }),
            );
        } else {
            nexus_fabric::diag::emit(
                "peer.offline",
                nexus_fabric::diag::json!({ "peer": device.node_id.short(), "peer_name": device.name, "reason": reason, "first_probe": previous.is_none() }),
            );
        }
    }

    /// 记一次与对端的成功通信（R193）：出站请求收到回应、或名册内对端发来请求时调用。
    /// 只记名册内的设备（网页/加入访客不算）；落盘节流见 `LAST_SEEN_PERSIST_EVERY_MS`。
    fn note_contact(&self, peer: NodeId) {
        if peer == self.me() {
            return;
        }
        // R281：成功通信或入站联系立即清除后台探测退避。
        self.probe_failures.borrow_mut().remove(&peer);
        let Some(roster) = self.roster() else { return };
        if roster.device(peer).is_none() {
            return;
        }
        let now = self.system.now();
        {
            let mut map = self.last_seen.borrow_mut();
            let old = map.get(&peer).copied();
            // 时钟回拨时不让记录倒退。
            if old.is_none_or(|o| now >= o) {
                map.insert(peer, now);
            }
            // 顺手清掉已不在名册里的设备，免得记录无限长。
            map.retain(|id, _| roster.device(*id).is_some());
        }
        if last_seen_should_persist(self.last_seen_persisted_at.get(), now) {
            let entries: Vec<(NodeId, Timestamp)> = self.last_seen.borrow().iter().map(|(id, at)| (*id, *at)).collect();
            match save(&self.system, KEY_LAST_SEEN, &entries) {
                Ok(()) => self.last_seen_persisted_at.set(Some(now)),
                Err(e) => nexus_fabric::diag::emit(
                    "last_seen.persist_failed",
                    nexus_fabric::diag::json!({ "error": e.to_string() }),
                ),
            }
        }
    }

    fn last_seen_of(&self, peer: NodeId) -> Option<Timestamp> {
        self.last_seen.borrow().get(&peer).copied()
    }

    async fn remote_status(&self, name_or_id: &str, agent: Option<&AgentCredential>) -> Result<StatusReport, WireError> {
        let device = self.resolve_for(name_or_id, agent)?;
        if device.node_id == self.me() {
            return Ok(self.local_status());
        }
        self.probe(&device, ProbeMode::Explicit).await
    }

    /// 只读缓存设备列表（R281）：不探测任何对端。
    /// 合并最近一次 probe 结果、传输层当前活跃连接（`active_peers`，提供在线/路径/RTT）
    /// 和持久化的 `last_seen`；无活跃连接时正向证据 5 分钟过期，明确拒绝优先于活跃连接。
    fn cached_list(&self, agent: Option<&AgentCredential>) -> Vec<ListEntry> {
        let Some(roster) = self.roster() else {
            return vec![ListEntry { report: self.local_status(), is_self: true }];
        };
        let active: HashMap<NodeId, (&'static str, Option<u32>)> =
            self.transport.active_peers().into_iter().map(|(n, k, r)| (n, (k, r))).collect();
        let devices = roster.devices.iter().filter(|d| agent.is_none_or(|a| visible(a, &d.name)));
        let mut reports: Vec<ListEntry> = devices
            .map(|d| {
                if d.node_id == self.me() {
                    return ListEntry { report: self.local_status(), is_self: true };
                }
                let mut report = self.cached_report(d);
                // Transport connectivity is only an approximate positive; a
                // known application-level authorization denial takes precedence.
                if let Some((kind, rtt)) = active.get(&d.node_id).filter(|_| !self.probe_denied.borrow().contains(&d.node_id)) {
                    report.online = true;
                    report.rtt_ms = rtt.map(u64::from);
                    report.path = Some(match *kind {
                        "direct" => nexus_core_proto::PathKind::Direct,
                        _ => nexus_core_proto::PathKind::Relay,
                    });
                    // R294：活跃选中路径上已缓存的 degraded 状态保留（在线但慢）。
                    if self.probe_health.borrow().get(&d.node_id).is_some_and(|h| h.degraded()) {
                        report.degraded = true;
                    }
                }
                report.last_seen = self.last_seen_of(d.node_id);
                ListEntry { report, is_self: false }
            })
            .collect();
        nexus_wire::sort_list_entries(&mut reports);
        reports
    }

    async fn list(&self, agent: Option<&AgentCredential>, mode: ProbeMode) -> Vec<ListEntry> {
        let Some(roster) = self.roster() else {
            return vec![ListEntry { report: self.local_status(), is_self: true }];
        };
        let devices = roster.devices.iter().filter(|d| agent.is_none_or(|a| visible(a, &d.name)));
        let mut reports = join_all(devices.map(|d| async move {
            if d.node_id == self.me() {
                return ListEntry { report: self.local_status(), is_self: true };
            }
            let report = self.probe(d, mode).await.unwrap_or(StatusReport {
                name: d.name.clone(),
                node_id: d.node_id,
                info: None,
                online: false,
                rtt_ms: None,
                path: None,
                role: Some(d.role),
                profile: None,
                last_seen: self.last_seen_of(d.node_id),
                degraded: false,
            });
            ListEntry { report, is_self: false }
        }))
        .await;
        // R194：本机第一、在线其次、离线最后，组内保持名册序。
        // ls 与管理页设备列表都从这里取，排序一处实现、两处生效。
        nexus_wire::sort_list_entries(&mut reports);
        reports
    }
}

/// 问节点自述补充（R148）最多等多久：四倍往返时间加 300 毫秒，限在 0.5–1.5 秒。
/// `ls` 对各设备并发探测，所以整条命令最多比以前多 1.5 秒（对方慢或卡住时），通常只多一个往返。
const PROFILE_TIMEOUT_MIN: Duration = Duration::from_millis(500);
const PROFILE_TIMEOUT_MAX: Duration = Duration::from_millis(1500);
/// 最后在线时间（R193）这次要不要落盘：从没落过盘、或距上次落盘已够久才写。
/// 基准是上次落盘时间，不是内存里的记录值——后者每次通信都刷新，
/// 拿它作基准会让持续通信的记录永远不落盘。
fn last_seen_should_persist(last_persisted: Option<Timestamp>, now: Timestamp) -> bool {
    last_persisted.is_none_or(|o| now.millis_since(o) >= LAST_SEEN_PERSIST_EVERY_MS)
}

fn profile_timeout(rtt_ms: u64) -> Duration {
    Duration::from_millis(rtt_ms.saturating_mul(4).saturating_add(300)).clamp(PROFILE_TIMEOUT_MIN, PROFILE_TIMEOUT_MAX)
}

/// agent 的授权是否让它能看到这台设备（或设备之下的东西）。
fn visible(agent: &AgentCredential, device: &str) -> bool {
    ResourcePath::parse(device).is_ok_and(|p| agent.cert.can_see(&p))
}

/// 可取消的帧写入；部分写入的进度保存在调用方，不受 select! 取消影响。
async fn write_pending<W: AsyncWrite + Unpin>(wr: &mut W, frame: &mut (Vec<u8>, usize)) -> io::Result<()> {
    while frame.1 < frame.0.len() {
        let n = wr.write(&frame.0[frame.1..]).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "无法发送执行输出"));
        }
        frame.1 += n;
    }
    wr.flush().await
}

/// 限时写一帧：写入卡住 [`PEER_SILENT`] 也算失败（连接可能已经失效而传输层还没发现）。
async fn send_within<W: AsyncWrite + Unpin, M: serde::Serialize>(wr: &mut W, msg: &M) -> bool {
    matches!(tokio::time::timeout(PEER_SILENT, write_msg(wr, msg)).await, Ok(Ok(())))
}

/// 页面地址对应的依赖方（通行密钥绑定的域名）：`https://域名[:端口]`，或开发用的 `http://localhost[:端口]`。
fn page_rp_id(page: &str) -> Option<String> {
    let (_, rest) = page.split_once("://")?;
    let host = rest.split(':').next()?;
    (!host.is_empty() && nexus_core_proto::webauthn::origin_allowed(page, host)).then(|| host.to_string())
}

/// 一组授权能否看到 `path`（或它之下的东西）。
fn grants_see(grants: &[Grant], path: &ResourcePath) -> bool {
    grants.iter().any(|g| g.resource.may_match_within(path))
}

/// 一个主体是否被授权做这个动作（只看授权范围；身份和凭据已在请求入口校验过）。
fn principal_may(roster: &Roster, principal: &Principal, action: &Action) -> bool {
    match principal {
        Principal::Device => true,
        Principal::Agent { cert, .. } => cert.cert.grants.iter().any(|g| g.allows(action)),
        Principal::Web { session } => roster
            .web_key(&session.session.label)
            .filter(|k| k.credential_id == session.session.credential_id)
            .is_some_and(|k| k.grants.iter().any(|g| g.allows(action))),
    }
}

/// 一个主体能否看到 `path`：设备本人看到一切，agent 和网页登录按各自的授权。
fn principal_sees(roster: &Roster, principal: &Principal, path: &ResourcePath) -> bool {
    match principal {
        Principal::Device => true,
        Principal::Agent { cert, .. } => cert.can_see(path),
        Principal::Web { session } => roster
            .web_key(&session.session.label)
            .filter(|k| k.credential_id == session.session.credential_id)
            .is_some_and(|k| grants_see(&k.grants, path)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_sys::{ExitStatus, Size};
    use tokio::io::DuplexStream;
    use tokio::sync::Notify;
    mod dns_probe;
    mod unified_routes;
    mod app_domain;
    mod managed_capture;
    mod proxy_udp;
    mod port_groups;
    mod power_save;
    mod task_authority_store;

    #[derive(Default)]
    struct TestState {
        output_ready: Notify,
        killed: Notify,
        is_killed: Cell<bool>,
        udp_targets: RefCell<BTreeMap<std::net::SocketAddr, nexus_sys::UdpConn>>,
        tcp_targets: RefCell<BTreeMap<std::net::SocketAddr, DuplexStream>>,
        dns: RefCell<BTreeMap<String, Vec<std::net::IpAddr>>>,
        /// 解析时报其他错误（SERVFAIL）/ 一直不回应（超时）的名字（R155）。
        dns_fail: RefCell<std::collections::BTreeSet<String>>,
        dns_hang: RefCell<std::collections::BTreeSet<String>>,
        store: RefCell<BTreeMap<String, Vec<u8>>>,
        logs: RefCell<BTreeMap<String, Vec<u8>>>,
        fail_route_write: Cell<bool>,
        // 1: fail before writing; 2: write then report an error (unknown commit outcome).
        fail_job_write: Cell<u8>,
        fail_authority_write: Cell<u8>,
        /// 测试时钟（毫秒）；默认 0，需要推进时间的测试自己拨。
        now_ms: Cell<u64>,
    }

    #[derive(Clone)]
    struct TestSystem(Rc<TestState>);
    struct TestProc {
        state: Rc<TestState>,
        output_sent: bool,
    }
    struct TestPty;
    #[derive(Default)]
    struct TestTransport {
        id: u8,
        network: Option<(NodeId, mpsc::UnboundedSender<DuplexStream>)>,
    }

    #[derive(Default)]
    struct TestConnection(Option<mpsc::UnboundedSender<DuplexStream>>);

    impl Transport for TestTransport {
        type Conn = TestConnection;
        fn node_id(&self) -> NodeId {
            NodeId([self.id; 32])
        }
        fn local_hint(&self) -> String {
            String::new()
        }
        fn add_hint(&self, _: NodeId, _: &str) {}
        async fn connect(&self, to: NodeId, proto: Proto) -> io::Result<TestConnection> {
            let Some((peer, tx)) = &self.network else {
                unreachable!()
            };
            assert_eq!(to, *peer);
            assert!(matches!(proto, Proto::Rpc));
            Ok(TestConnection(Some(tx.clone())))
        }
        async fn accept(&self) -> io::Result<(TestConnection, Proto)> {
            unreachable!()
        }
    }
    impl Connection for TestConnection {
        type Stream = DuplexStream;
        fn remote(&self) -> NodeId {
            unreachable!()
        }
        fn path_kind(&self) -> Option<nexus_core_proto::PathKind> {
            None
        }
        async fn open_bi(&self) -> io::Result<DuplexStream> {
            let (local, remote) = tokio::io::duplex(8192);
            self.0.as_ref().unwrap().send(remote).unwrap();
            Ok(local)
        }
        async fn accept_bi(&self) -> io::Result<Option<DuplexStream>> {
            unreachable!()
        }
    }
    impl System for TestSystem {
        type Proc = TestProc;
        type Pty = TestPty;
        type Tcp = DuplexStream;
        async fn tcp_connect(&self, addr: std::net::SocketAddr) -> io::Result<DuplexStream> {
            self.0
                .tcp_targets
                .borrow_mut()
                .remove(&addr)
                .ok_or_else(|| io::ErrorKind::ConnectionRefused.into())
        }
        async fn udp_connect(&self, addr: std::net::SocketAddr) -> io::Result<nexus_sys::UdpConn> {
            self.0
                .udp_targets
                .borrow_mut()
                .remove(&addr)
                .ok_or_else(|| io::ErrorKind::ConnectionRefused.into())
        }
        async fn resolve(&self, host: &str) -> io::Result<Vec<std::net::IpAddr>> {
            if self.0.dns_hang.borrow().contains(host) {
                std::future::pending::<()>().await;
            }
            if self.0.dns_fail.borrow().contains(host) {
                return Err(io::ErrorKind::ConnectionRefused.into());
            }
            self.0
                .dns
                .borrow()
                .get(host)
                .cloned()
                .ok_or_else(|| io::ErrorKind::NotFound.into())
        }
        fn now(&self) -> Timestamp {
            Timestamp(self.0.now_ms.get())
        }
        fn random(&self, bytes: &mut [u8]) {
            bytes.fill(0x42);
        }
        fn store_get(&self, key: &str) -> io::Result<Option<Vec<u8>>> {
            Ok(self.0.store.borrow().get(key).cloned())
        }
        fn cas_get(&self, _: &[u8; 32]) -> io::Result<Option<Vec<u8>>> {
            Ok(None)
        }
        fn cas_put(&self, _: &[u8; 32], _: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn cas_has(&self, _: &[u8; 32]) -> io::Result<bool> {
            Ok(false)
        }
        fn store_put(&self, key: &str, value: &[u8]) -> io::Result<()> {
            if (key == managed_policy::KEY_MANAGED_POLICY || key == KEY_UNIFIED_ROUTES) && self.0.fail_route_write.get() {
                return Err(io::Error::other("写入失败"));
            }
            if key == "jobs-v1" && self.0.fail_job_write.get() == 1 {
                return Err(io::Error::other("job write failed before replacement"));
            }
            if key == "authority-jobs-v1" && self.0.fail_authority_write.get() == 1 {
                return Err(io::Error::other("authority write failed before replacement"));
            }
            self.0.store.borrow_mut().insert(key.to_owned(), value.to_vec());
            if key == "authority-jobs-v1" && self.0.fail_authority_write.get() == 2 {
                return Err(io::Error::other("authority write failed after replacement"));
            }
            if key == "jobs-v1" && self.0.fail_job_write.get() == 2 {
                return Err(io::Error::other("job write failed after replacement"));
            }
            Ok(())
        }
        fn append_log(&self, name: &str, frame: &[u8], _: u64) -> io::Result<()> {
            self.0.logs.borrow_mut().entry(name.to_owned()).or_default().extend_from_slice(frame);
            Ok(())
        }
        fn read_log(&self, name: &str) -> io::Result<Vec<u8>> {
            Ok(self.0.logs.borrow().get(name).cloned().unwrap_or_default())
        }
        fn spawn(&self, _: Cmd) -> io::Result<TestProc> {
            Ok(TestProc {
                state: self.0.clone(),
                output_sent: false,
            })
        }
        fn spawn_pty(&self, _: &str, _: Size, _: Timestamp) -> io::Result<TestPty> {
            unreachable!()
        }
    }


    #[tokio::test]
    async fn workspace_http_local_cancel_and_generic_half_close_are_distinct() {
        for abortable in [false,true] {
            let state=Rc::new(TestState::default());
            let node=Node::new(TestTransport::default(),TestSystem(state.clone()),"home").unwrap();
            node.init(None).unwrap();
            let addr="127.0.0.1:19191".parse().unwrap();
            node.publish("web".into(),addr,"http".into(),vec![]).unwrap();
            let (local,mut producer)=tokio::io::duplex(4096);
            state.tcp_targets.borrow_mut().insert(addr,local);
            node.workspace_http_validate("home","web",None,true).await.unwrap();
            assert!(state.tcp_targets.borrow().contains_key(&addr),"capability check opened upstream");
            let ((_,_,server),mut client)=ctl_session(CtlRequest::WorkspaceHttpConnect { node:"home".into(),name:"web".into(),hedged:abortable },None);
            let connect=node.connect("home","web",None,None,server,true,abortable);
            let producer_task=async {
                let mut request=[0u8;3];
                producer.read_exact(&mut request).await.unwrap();
                assert_eq!(&request,b"GET");
                if abortable {
                    producer.write_all(b"head").await.unwrap();
                    let mut trailing=[0u8;1];
                    assert_eq!(producer.read(&mut trailing).await.unwrap(),0);
                    // Duplex makes full close (unlike TCP half-close) observable.
                    assert!(producer.write_all(b"body").await.is_err());
                } else {
                    let mut trailing=[0u8;1];
                    assert_eq!(producer.read(&mut trailing).await.unwrap(),0);
                    producer.write_all(b"body").await.unwrap();
                    producer.shutdown().await.unwrap();
                }
            };
            let client_task=async {
                assert!(matches!(client.rx.recv().await,Some(CtlResponse::Ok)));
                client.tx.send(Input::Stdin(b"GET".to_vec())).await.unwrap();
                if !abortable { client.tx.send(Input::CloseStdin).await.unwrap(); }
                let mut bytes=Vec::new();
                while let Some(frame)=client.rx.recv().await {
                    match frame {
                        CtlResponse::PipeData(b) => {
                            bytes.extend(b);
                            if abortable && bytes.len()>=4 {
                                assert_eq!(&bytes,b"head");
                                client.tx.send(Input::Cancel).await.unwrap();
                                break;
                            }
                        }
                        CtlResponse::PipeEnd=>break,
                        _=>panic!("unexpected service frame"),
                    }
                }
                assert_eq!(&bytes,if abortable {b"head"} else {b"body"});
                drop(client);
            };
            tokio::time::timeout(Duration::from_secs(3),async { tokio::join!(connect,producer_task,client_task); }).await.unwrap();
        }
    }

    #[tokio::test]
    async fn workspace_http_capability_rejects_non_http_without_open() {
        let state=Rc::new(TestState::default());
        let node=Node::new(TestTransport::default(),TestSystem(state.clone()),"home").unwrap();
        node.init(None).unwrap();
        let addr="127.0.0.1:19192".parse().unwrap();
        node.publish("tcp".into(),addr,"tcp".into(),vec![]).unwrap();
        let (local,_peer)=tokio::io::duplex(128);
        state.tcp_targets.borrow_mut().insert(addr,local);
        assert!(node.workspace_http_validate("home","tcp",None,false).await.is_err());
        let ((_,_,server),mut client)=ctl_session(CtlRequest::WorkspaceHttpConnect {node:"home".into(),name:"tcp".into(),hedged:false},None);
        node.connect("home","tcp",None,None,server,true,false).await;
        assert!(matches!(client.rx.recv().await,Some(CtlResponse::Error(_))));
        assert!(state.tcp_targets.borrow().contains_key(&addr),"typed denial opened non-HTTP upstream");
    }

    #[tokio::test]
    async fn workspace_http_remote_rpc_valid_and_registration_change() {
        let state=Rc::new(TestState::default());
        let node=Node::new(TestTransport::default(),TestSystem(state.clone()),"home").unwrap();
        node.init(None).unwrap();
        let peer=NodeId([2;32]);
        let mut roster=node.roster().unwrap();
        let root=SecretKey::from_seed(node.trust.borrow().root_key.unwrap());
        roster.devices.push(Device {node_id:peer,name:"peer".into(),role:DeviceRole::Member,added_at:Timestamp(1)});
        roster.version+=1;
        node.trust.borrow_mut().roster=Some(roster.sign(&root));
        let addr="127.0.0.1:19193".parse().unwrap();
        let typed=Request::WorkspaceHttpConnect {name:"web".into()};
        let generic=Request::SvcConnect {name:"web".into()};
        assert_eq!(required_action(&typed,"home").unwrap(),required_action(&generic,"home").unwrap());
        for (proto,body) in [("http",typed.clone()),("tcp",generic.clone())] {
            node.publish("web".into(),addr,proto.into(),vec![]).unwrap();
            let (local,mut producer)=tokio::io::duplex(4096);
            state.tcp_targets.borrow_mut().insert(addr,local);
            if proto=="tcp" {
                let (mut client,server)=tokio::io::duplex(4096);
                let conn=TestConnection::default();
                let serve=node.serve_stream(&conn,peer,Proto::Rpc,server);
                let call=async {
                    write_msg(&mut client,&RequestHeader::new(node.roster_version(),Principal::Device,&typed)).await.unwrap();
                    assert!(matches!(read_response(&mut client).await.unwrap(),Response::Error(e) if e.code==ErrorCode::Denied));
                    client.shutdown().await.unwrap();
                };
                tokio::time::timeout(Duration::from_secs(3),async { tokio::join!(serve,call); }).await.unwrap();
                assert!(state.tcp_targets.borrow().contains_key(&addr),"typed connect dialed republished TCP service");
            }
            let (mut client,server)=tokio::io::duplex(4096);
            let conn=TestConnection::default();
            let serve=node.serve_stream(&conn,peer,Proto::Rpc,server);
            let call=async {
                write_msg(&mut client,&RequestHeader::new(node.roster_version(),Principal::Device,&body)).await.unwrap();
                assert!(matches!(read_response(&mut client).await.unwrap(),Response::Ok));
                client.write_all(b"GET").await.unwrap();
                client.shutdown().await.unwrap();
                let mut result=Vec::new();client.read_to_end(&mut result).await.unwrap();
                assert_eq!(&result,b"body");
            };
            let producer_task=async {
                let mut req=Vec::new();producer.read_to_end(&mut req).await.unwrap();
                assert_eq!(&req,b"GET");
                producer.write_all(b"body").await.unwrap();producer.shutdown().await.unwrap();
            };
            tokio::time::timeout(Duration::from_secs(3),async { tokio::join!(serve,call,producer_task); }).await.unwrap();
            node.unpublish("web").unwrap();
        }
    }

    #[tokio::test]
    async fn workspace_http_remote_non_device_and_unknown_peer_denied() {
        let state=Rc::new(TestState::default());
        let node=Node::new(TestTransport::default(),TestSystem(state.clone()),"home").unwrap();
        node.init(None).unwrap();
        let peer=NodeId([2;32]);
        let root=SecretKey::from_seed(node.trust.borrow().root_key.unwrap());
        let mut roster=node.roster().unwrap();
        roster.devices.push(Device {node_id:peer,name:"peer".into(),role:DeviceRole::Member,added_at:Timestamp(1)});
        roster.version+=1;node.trust.borrow_mut().roster=Some(roster.sign(&root));
        let addr="127.0.0.1:19194".parse().unwrap();
        node.publish("web".into(),addr,"http".into(),vec![]).unwrap();
        let (local,_producer)=tokio::io::duplex(4096);state.tcp_targets.borrow_mut().insert(addr,local);
        let typed=Request::WorkspaceHttpConnect {name:"web".into()};
        let secret=SecretKey::from_seed([9;32]);
        let cert=AgentCert {agent:secret.public(),label:"agent".into(),not_before:Timestamp(0),not_after:Timestamp(10000),grants:vec![parse_grant("svc.connect@home/svc/web").unwrap()]}.issue(&root);
        let assertion=Assertion {target:node.me(),action:required_action(&typed,"home").unwrap().unwrap(),issued_at:Timestamp(0),nonce:[1;16]};
        let signature=assertion.sign(&secret);
        let web=WebSession {credential_id:vec![9],browser:peer,label:"web".into(),issuer:node.me(),issued_at:Timestamp(0),not_after:Timestamp(10000)}.sign(&secret);
        for (remote,principal) in [(peer,Principal::Agent {cert,assertion,signature}),(peer,Principal::Web {session:web}),(NodeId([3;32]),Principal::Device)] {
            let (mut client,server)=tokio::io::duplex(4096);
            let conn=TestConnection::default();
            let serve=node.serve_stream(&conn,remote,Proto::Rpc,server);
            let call=async {
                write_msg(&mut client,&RequestHeader::new(node.roster_version(),principal,&typed)).await.unwrap();
                assert!(matches!(read_response(&mut client).await.unwrap(),Response::Error(e) if e.code==ErrorCode::Denied));
                client.shutdown().await.unwrap();
            };
            tokio::time::timeout(Duration::from_secs(3),async { tokio::join!(serve,call); }).await.unwrap();
            assert!(state.tcp_targets.borrow().contains_key(&addr),"denied principal connected to producer");
        }
    }

    #[tokio::test]
    async fn workspace_http_pre_ack_cancel_never_dials_already_abandoned_service() {
        let state=Rc::new(TestState::default());
        let node=Node::new(TestTransport::default(),TestSystem(state.clone()),"home").unwrap();
        node.init(None).unwrap();
        let addr="127.0.0.1:19195".parse().unwrap();
        node.publish("web".into(),addr,"http".into(),vec![]).unwrap();
        let (local,_producer)=tokio::io::duplex(4096);
        state.tcp_targets.borrow_mut().insert(addr,local);
        for explicit in [true,false] {
            let ((_,_,server),client)=ctl_session(CtlRequest::WorkspaceHttpConnect {node:"home".into(),name:"web".into(),hedged:true},None);
            if explicit {client.tx.send(Input::Cancel).await.unwrap();}
            drop(client);
            node.connect("home","web",None,None,server,true,true).await;
            assert!(state.tcp_targets.borrow().contains_key(&addr),"abandoned request dialed service");
        }
    }

    #[tokio::test]
    async fn workspace_http_pre_ack_cancel_drops_in_flight_open() {
        struct OnDrop<'a>(&'a Cell<bool>);
        impl Drop for OnDrop<'_> { fn drop(&mut self) {self.0.set(true);} }
        let ((_,_,mut server),client)=ctl_session(CtlRequest::WorkspaceHttpConnect {node:"home".into(),name:"web".into(),hedged:true},None);
        let started=Notify::new();
        let dropped=Cell::new(false);
        let open=async {
            let _guard=OnDrop(&dropped);
            started.notify_one();
            std::future::pending::<()>().await;
        };
        let cancel=async {started.notified().await;client.tx.send(Input::Cancel).await.unwrap();};
        let (answer,())=tokio::time::timeout(Duration::from_secs(3),async {
            tokio::join!(before_workspace_http_ack(&mut server,open),cancel)
        }).await.unwrap();
        assert_eq!(answer,None);
        assert!(dropped.get());
    }

    #[test]
    fn workspace_http_opening_stream_reset_only_when_scoped_and_unfinished() {
        std::thread_local! { static RESET_COUNT:Cell<u32> = const {Cell::new(0)}; }
        struct AbortConnection;
        impl Connection for AbortConnection {
            type Stream=DuplexStream;
            fn remote(&self)->NodeId {unreachable!()}
            fn path_kind(&self)->Option<nexus_core_proto::PathKind> {None}
            fn supports_stream_abort()->bool {true}
            fn abort_stream(_: &mut DuplexStream) {RESET_COUNT.with(|x|x.set(x.get()+1));}
            async fn open_bi(&self)->io::Result<DuplexStream> {unreachable!()}
            async fn accept_bi(&self)->io::Result<Option<DuplexStream>> {unreachable!()}
        }
        RESET_COUNT.with(|x|x.set(0));
        let (a,_b)=tokio::io::duplex(4096);
        drop(OpeningServiceStream::<AbortConnection>::new(a,false));
        assert_eq!(RESET_COUNT.with(Cell::get),0);
        let (a,_b)=tokio::io::duplex(4096);
        drop(OpeningServiceStream::<AbortConnection>::new(a,true).finish());
        assert_eq!(RESET_COUNT.with(Cell::get),0);
        let (a,_b)=tokio::io::duplex(4096);
        drop(OpeningServiceStream::<AbortConnection>::new(a,true));
        assert_eq!(RESET_COUNT.with(Cell::get),1);
    }

    #[tokio::test]
    async fn workspace_http_cancel_preempts_backpressured_response() {
        let node=Node::new(TestTransport::default(),TestSystem(Rc::default()),"home").unwrap();
        let (stream,mut producer)=tokio::io::duplex(64*1024);
        let ((_,_,server),mut client)=ctl_session(CtlRequest::WorkspaceHttpConnect {node:"home".into(),name:"web".into(),hedged:true},None);
        let aborted=Cell::new(false);
        let pump=node.pump_workspace_http(stream,server,|_|aborted.set(true));
        let writer=tokio::spawn(async move { producer.write_all(&vec![0u8;4*1024*1024]).await });
        let cancel=async {
            assert!(matches!(client.rx.recv().await,Some(CtlResponse::Ok)));
            // Never consume body frames. Fill the 16-frame response channel.
            while client.rx.len()<16 { tokio::task::yield_now().await; }
            client.tx.send(Input::Cancel).await.unwrap();
        };
        let (cancelled,())=tokio::time::timeout(Duration::from_secs(3),async { tokio::join!(pump,cancel) }).await.unwrap();
        assert!(cancelled && aborted.get());
        assert!(writer.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn workspace_http_remote_unsupported_transport_fails_before_open() {
        let node=Node::new(TestTransport::default(),TestSystem(Rc::default()),"home").unwrap();
        node.init(None).unwrap();
        let mut roster=node.roster().unwrap();
        let root=SecretKey::from_seed(node.trust.borrow().root_key.unwrap());
        roster.devices.push(Device {node_id:NodeId([2;32]),name:"peer".into(),role:DeviceRole::Member,added_at:Timestamp(1)});
        roster.version+=1;
        node.trust.borrow_mut().roster=Some(roster.sign(&root));
        // Serial typed connect does not require stream reset support; it still
        // validates HTTP on the publisher when the actual typed RPC is sent.
        node.workspace_http_validate("peer","web",None,false).await.unwrap();
        let ((_,_,server),mut client)=ctl_session(CtlRequest::WorkspaceHttpConnect {node:"peer".into(),name:"web".into(),hedged:true},None);
        node.connect("peer","web",None,None,server,true,true).await;
        assert!(matches!(client.rx.recv().await,Some(CtlResponse::Error(e)) if e.code==ErrorCode::UnsupportedVersion));
        // TestTransport connect/open is unreachable without a configured network.
        // Receiving this error proves the typed path did not try a generic fallback.
    }

    // covers: R261
    #[tokio::test]
    async fn old_owner_quarantine_never_claims_or_reexecutes_and_persists() {
        use nexus_core_proto::job::{Job, JobStatus, DEFAULT_TTL_MS};
        #[derive(Serialize)]
        struct LegacyStore { jobs: BTreeMap<String, Job> }
        for mode in [0, 1, 2] {
            let state = Rc::new(TestState::default());
            let node = Node::new(TestTransport::default(), TestSystem(state.clone()), "home").unwrap();
            node.init(None).unwrap();
            let roster = node.roster().unwrap();
            drop(node);

            let queued = Job::new("queued".into(), "echo".into(), "device:home".into(), vec![],
                Some("old".into()), Timestamp(0), DEFAULT_TTL_MS).unwrap();
            let mut running = Job::new("running".into(), "echo".into(), "agent:old".into(), vec![],
                None, Timestamp(0), DEFAULT_TTL_MS).unwrap();
            running.claim("worker".into(), Timestamp(1), 60_000).unwrap();
            let initial = postcard::to_allocvec(&LegacyStore {
                jobs: BTreeMap::from([(queued.id.clone(), queued), (running.id.clone(), running)]),
            }).unwrap();
            state.store.borrow_mut().insert("jobs-v1".into(), initial.clone());
            state.now_ms.set(2);
            let node = Node::new(TestTransport::default(), TestSystem(state.clone()), "home").unwrap();
            state.fail_job_write.set(mode);
            let claim = node.ctl_job_claim("echo".into(), "worker".into(), 60_000);
            if mode == 0 {
                assert!(matches!(claim, Ok(CtlResponse::Ok)));
            } else {
                assert!(matches!(claim, Err(e) if e.code == ErrorCode::Internal));
                state.fail_job_write.set(0);
                assert!(matches!(node.ctl_job_status(None, None, "queued".into()).await,
                    Err(e) if e.code == ErrorCode::Internal));
                assert_eq!(state.store.borrow().get("jobs-v1").unwrap() == &initial, mode == 1);
            }
            drop(node);
            let node = Node::new(TestTransport::default(), TestSystem(state.clone()), "home").unwrap();
            assert!(matches!(node.ctl_job_claim("echo".into(), "worker".into(), 60_000), Ok(CtlResponse::Ok)));
            for (id, error) in [("queued", "owner_unverified"), ("running", "outcome_unknown")] {
                let CtlResponse::Job(job) = node.ctl_job_status(None, None, id.into()).await.unwrap()
                    else { panic!("admin inspection") };
                assert_eq!(job.status, JobStatus::Failed);
                assert_eq!(job.error.unwrap().code, error);
                assert!(matches!(node.job_rpc_status(node.me(), &Principal::Device, &roster, id),
                    Response::Error(e) if e.code == ErrorCode::Denied));
            }
            assert!(matches!(node.job_rpc_submit(node.me(), &Principal::Device, &roster, "echo".into(),
                vec![], Some("old".into()), DEFAULT_TTL_MS), Response::Error(e) if e.code == ErrorCode::InvalidState));
            assert!(matches!(node.ctl_job_complete("running".into(), "worker".into(), 1, vec![]),
                Err(e) if e.code == ErrorCode::InvalidState));
        }
    }

    // covers: R261
    #[test]
    fn job_submit_store_error_never_acknowledges_or_exposes_unconfirmed_state() {
        for mode in [1, 2] {
            let state = Rc::new(TestState::default());
            let node = Node::new(TestTransport::default(), TestSystem(state.clone()), "home").unwrap();
            node.init(None).unwrap();
            let roster = node.roster().unwrap();
            let submit = |n: &Node<TestTransport, TestSystem>| {
                n.job_rpc_submit(n.me(), &Principal::Device, &roster, "echo".into(),
                    b"hello".to_vec(), Some("one".into()), 60_000)
            };

            state.fail_job_write.set(mode);
            assert!(matches!(submit(&node), Response::Error(e) if e.code == ErrorCode::Internal));
            let written = state.store.borrow().get("jobs-v1").cloned();
            assert_eq!(written.is_some(), mode == 2);
            // Even after the underlying fault clears, the daemon must not
            // answer from ambiguous memory or overwrite the actual disk state.
            state.fail_job_write.set(0);
            assert!(matches!(submit(&node), Response::Error(e) if e.code == ErrorCode::Internal));
            assert!(matches!(node.job_rpc_list(node.me(), &Principal::Device, &roster, None),
                Response::Error(e) if e.code == ErrorCode::Internal));
            assert!(matches!(node.ctl_job_claim("echo".into(), "worker".into(), 60_000),
                Err(e) if e.code == ErrorCode::Internal));
            assert_eq!(state.store.borrow().get("jobs-v1").cloned(), written);
            drop(node);

            let reopened = Node::new(TestTransport::default(), TestSystem(state.clone()), "home").unwrap();
            let Response::Jobs(before) = reopened.job_rpc_list(reopened.me(), &Principal::Device, &roster, None)
                else { panic!("reopened store must be readable") };
            assert_eq!(before.len(), if mode == 2 { 1 } else { 0 });
            let Response::Job(retry) = submit(&reopened) else { panic!("retry must succeed") };
            if let Some(original) = before.first() {
                assert_eq!(retry.id, original.id);
                assert_eq!(state.store.borrow().get("jobs-v1").cloned(), written);
            }
            let Response::Jobs(after) = reopened.job_rpc_list(reopened.me(), &Principal::Device, &roster, None)
                else { panic!("list after retry") };
            assert_eq!(after.len(), 1);
            assert_eq!(after[0].id, retry.id);
        }
    }

    // covers: R261
    #[tokio::test]
    async fn job_mutation_and_refresh_store_errors_fail_closed_until_restart() {
        use nexus_core_proto::job::JobStatus;
        for mode in [1, 2] {
            for op in ["claim", "complete", "fail", "cancel", "refresh"] {
                let state = Rc::new(TestState::default());
                let node = Node::new(TestTransport::default(), TestSystem(state.clone()), "home").unwrap();
                let CtlResponse::Job(job) = node.ctl_job_submit(None, None, "echo".into(),
                    b"hello".to_vec(), Some("one".into()), 60_000).await.unwrap()
                    else { panic!("expected queued task") };
                let id = job.id;
                let pre = if op == "claim" || op == "cancel" { JobStatus::Queued } else {
                    node.ctl_job_claim("echo".into(), "worker".into(), 1_000).unwrap();
                    JobStatus::Running
                };
                let original = state.store.borrow().get("jobs-v1").cloned().unwrap();
                state.fail_job_write.set(mode);
                let rejected = match op {
                    "claim" => node.ctl_job_claim("echo".into(), "worker".into(), 1_000),
                    "complete" => node.ctl_job_complete(id.clone(), "worker".into(), 1, b"done".to_vec()),
                    "fail" => node.ctl_job_fail(id.clone(), "worker".into(), 1, "err".into(), "failed".into(), false),
                    "cancel" => node.ctl_job_cancel(None, None, id.clone()).await,
                    "refresh" => {
                        state.now_ms.set(1_001);
                        node.ctl_job_status(None, None, id.clone()).await
                    }
                    _ => unreachable!(),
                };
                assert!(matches!(rejected, Err(e) if e.code == ErrorCode::Internal), "{op}/{mode}");
                let disk = state.store.borrow().get("jobs-v1").cloned().unwrap();
                assert_eq!(disk == original, mode == 1, "{op}/{mode}");
                state.fail_job_write.set(0);
                assert!(matches!(node.ctl_job_status(None, None, id.clone()).await,
                    Err(e) if e.code == ErrorCode::Internal));
                assert!(matches!(node.ctl_job_list(None, None, None).await,
                    Err(e) if e.code == ErrorCode::Internal));
                assert!(matches!(node.ctl_job_result(None, None, id.clone()).await,
                    Err(e) if e.code == ErrorCode::Internal));
                assert!(matches!(node.ctl_job_claim("echo".into(), "worker".into(), 1_000),
                    Err(e) if e.code == ErrorCode::Internal));
                assert_eq!(state.store.borrow().get("jobs-v1").cloned().unwrap(), disk);
                drop(node);

                let reopened = Node::new(TestTransport::default(), TestSystem(state.clone()), "home").unwrap();
                let CtlResponse::Job(observed) = reopened.ctl_job_status(None, None, id).await.unwrap()
                    else { panic!("expected reconciled task") };
                let expected = if op == "refresh" { JobStatus::Failed } else if mode == 1 { pre } else {
                    match op {
                        "claim" => JobStatus::Running,
                        "complete" => JobStatus::Succeeded,
                        "fail" => JobStatus::Failed,
                        "cancel" => JobStatus::Canceled,
                        _ => unreachable!(),
                    }
                };
                assert_eq!(observed.status, expected, "{op}/{mode}");
                if expected == JobStatus::Succeeded {
                    assert_eq!(observed.result.as_deref(), Some(b"done".as_slice()));
                }
            }
        }
    }

    // covers: R261
    #[tokio::test]
    async fn job_renewal_is_fenced_and_persisted() {
        let state = Rc::new(TestState::default());
        let node = Node::new(TestTransport::default(), TestSystem(state.clone()), "home").unwrap();
        let CtlResponse::Job(job) = node.ctl_job_submit(None, None, "echo".into(),
            vec![], Some("renew".into()), 60_000).await.unwrap()
            else { panic!("expected queued task") };
        let id = job.id;
        node.ctl_job_claim("echo".into(), "worker".into(), 1_000).unwrap();
        state.now_ms.set(800);
        let original = state.store.borrow().get("jobs-v1").cloned();
        for (worker, attempt) in [("wrong", 1), ("worker", 2)] {
            assert!(matches!(node.ctl_job_renew(id.clone(), worker.into(), attempt, 1_000),
                Err(e) if e.code == ErrorCode::InvalidState));
            assert_eq!(state.store.borrow().get("jobs-v1").cloned(), original);
        }
        let CtlResponse::Job(renewed) = node.ctl_job_renew(id.clone(), "worker".into(), 1, 1_000).unwrap()
            else { panic!("expected renewed task") };
        assert_eq!(renewed.lease_until, Some(Timestamp(1_800)));
        assert_eq!(renewed.attempts, 1);
        drop(node);
        state.now_ms.set(1_200);
        let node = Node::new(TestTransport::default(), TestSystem(state.clone()), "home").unwrap();
        let CtlResponse::Job(observed) = node.ctl_job_status(None, None, id.clone()).await.unwrap()
            else { panic!("expected recovered task") };
        assert_eq!(observed, renewed);
        node.ctl_job_complete(id, "worker".into(), 1, b"done".to_vec()).unwrap();
    }

    // covers: R261
    #[tokio::test]
    async fn job_renewal_storage_failure_never_acknowledges() {
        for mode in [1, 2] {
            let state = Rc::new(TestState::default());
            let node = Node::new(TestTransport::default(), TestSystem(state.clone()), "home").unwrap();
            let CtlResponse::Job(job) = node.ctl_job_submit(None, None, "echo".into(), vec![],
                Some("renew".into()), 60_000).await.unwrap()
                else { panic!("expected task") };
            let id = job.id;
            node.ctl_job_claim("echo".into(), "worker".into(), 1_000).unwrap();
            state.now_ms.set(800);
            state.fail_job_write.set(mode);
            assert!(matches!(node.ctl_job_renew(id.clone(), "worker".into(), 1, 1_000),
                Err(e) if e.code == ErrorCode::Internal));
            assert!(matches!(node.ctl_job_status(None, None, id.clone()).await,
                Err(e) if e.code == ErrorCode::Internal));
            state.fail_job_write.set(0);
            drop(node);
            let node = Node::new(TestTransport::default(), TestSystem(state.clone()), "home").unwrap();
            let CtlResponse::Job(observed) = node.ctl_job_status(None, None, id).await.unwrap()
                else { panic!("expected reconciled task") };
            assert_eq!(observed.lease_until, Some(Timestamp(if mode == 1 { 1_000 } else { 1_800 })));
        }
    }

    // covers: R261
    #[tokio::test]
    async fn job_idempotency_conflict_does_not_mutate_accepted_request() {
        use nexus_core_proto::job::DEFAULT_TTL_MS;
        let state = Rc::new(TestState::default());
        let node = Node::new(TestTransport::default(), TestSystem(state.clone()), "home").unwrap();
        let CtlResponse::Job(original) = node.ctl_job_submit(None, None, "echo".into(),
            b"hello".to_vec(), Some("key".into()), 0).await.unwrap()
            else { panic!("expected accepted task") };
        let disk = state.store.borrow().get("jobs-v1").cloned();
        for (input, ttl) in [(b"other".to_vec(), DEFAULT_TTL_MS), (b"hello".to_vec(), 60_000)] {
            assert!(matches!(node.ctl_job_submit(None, None, "echo".into(), input, Some("key".into()), ttl).await,
                Err(e) if e.code == ErrorCode::InvalidInput));
            assert_eq!(state.store.borrow().get("jobs-v1").cloned(), disk);
        }
        let CtlResponse::Job(retry) = node.ctl_job_submit(None, None, "echo".into(),
            b"hello".to_vec(), Some("key".into()), DEFAULT_TTL_MS).await.unwrap()
            else { panic!("expected original task") };
        assert_eq!(retry.id, original.id);
        assert_eq!(state.store.borrow().get("jobs-v1").cloned(), disk);
    }

    // covers: R261
    #[tokio::test]
    async fn full_job_store_rejects_new_but_keeps_retry_and_keyed_receipt() {
        use nexus_core_proto::job::{Job, DEFAULT_TTL_MS};
        #[derive(Serialize)]
        struct LegacyStore {
            jobs: BTreeMap<String, Job>,
        }
        let state = Rc::new(TestState::default());
        let mut rows = BTreeMap::new();
        for i in 0..1024 {
            let id = format!("fixture-{i}");
            let key = (i == 0).then(|| "original".to_string());
            let mut job = Job::new(id.clone(), "echo".into(), "local".into(),
                b"hello".to_vec(), key, Timestamp(0), DEFAULT_TTL_MS).unwrap();
            if i == 0 {
                job.cancel(Timestamp(0)).unwrap();
            }
            rows.insert(id, job);
        }
        let disk = postcard::to_allocvec(&LegacyStore { jobs: rows }).unwrap();
        state.store.borrow_mut().insert("jobs-v1".into(), disk.clone());
        let node = Node::new(TestTransport::default(), TestSystem(state.clone()), "home").unwrap();
        assert!(matches!(node.ctl_job_submit(None, None, "echo".into(), vec![], Some("new".into()), 0).await,
            Err(e) if e.code == ErrorCode::InvalidState));
        assert_eq!(state.store.borrow().get("jobs-v1"), Some(&disk));
        let CtlResponse::Job(retry) = node.ctl_job_submit(None, None, "echo".into(),
            b"hello".to_vec(), Some("original".into()), 0).await.unwrap()
            else { panic!("expected retained receipt") };
        assert_eq!(retry.id, "fixture-0");
        node.ctl_job_cancel(None, None, "fixture-1".into()).await.unwrap();
        let CtlResponse::Job(new) = node.ctl_job_submit(None, None, "echo".into(), vec![], Some("new".into()), 0).await.unwrap()
            else { panic!("expected newly freed room") };
        let CtlResponse::Jobs(list) = node.ctl_job_list(None, None, None).await.unwrap()
            else { panic!("expected job list") };
        assert_eq!(list.len(), 1024);
        assert!(list.iter().any(|j| j.id == retry.id));
        assert!(list.iter().any(|j| j.id == new.id));
        assert!(!list.iter().any(|j| j.id == "fixture-1"));
        drop(node);
        let reopened = Node::new(TestTransport::default(), TestSystem(state), "home").unwrap();
        let CtlResponse::Jobs(after) = reopened.ctl_job_list(None, None, None).await.unwrap()
            else { panic!("expected persisted job list") };
        assert_eq!(after, list);
    }

    // covers: R261
    #[tokio::test]
    async fn oversized_legacy_job_store_allows_completion_and_same_key_receipt() {
        use nexus_core_proto::job::{Job, DEFAULT_TTL_MS, DEFAULT_LEASE_MS, MAX_RESULT_BYTES};
        #[derive(Serialize)]
        struct LegacyStore {
            jobs: BTreeMap<String, Job>,
        }
        let state = Rc::new(TestState::default());
        let mut rows = BTreeMap::new();
        // 65 active reservations exceed the new per-owner limit even with
        // empty input; they predate this admission guard.
        for i in 0..65 {
            let id = format!("fixture-{i:03}");
            let job = Job::new(id.clone(), "echo".into(), "local".into(), vec![],
                Some(format!("key-{i}")), Timestamp(0), DEFAULT_TTL_MS).unwrap();
            rows.insert(id, job);
        }
        let disk = postcard::to_allocvec(&LegacyStore { jobs: rows }).unwrap();
        state.store.borrow_mut().insert("jobs-v1".into(), disk.clone());
        let node = Node::new_with_job_admission_budget(TestTransport::default(), TestSystem(state.clone()), "home", true).unwrap();
        assert!(matches!(node.ctl_job_submit(None, None, "echo".into(), vec![], Some("new".into()), 0).await,
            Err(e) if e.code == ErrorCode::InvalidState && e.message.contains("所有者字节")));
        assert_eq!(state.store.borrow().get("jobs-v1"), Some(&disk));
        let CtlResponse::Job(retry) = node.ctl_job_submit(None, None, "echo".into(), vec![],
            Some("key-0".into()), 0).await.unwrap() else { panic!("expected receipt") };
        assert_eq!(retry.id, "fixture-000");
        let CtlResponse::Job(claimed) = node.ctl_job_claim("echo".into(), "worker".into(), DEFAULT_LEASE_MS).unwrap()
            else { panic!("expected claim") };
        assert_eq!(claimed.id, retry.id);
        let result = vec![0; MAX_RESULT_BYTES];
        let CtlResponse::Job(done) = node.ctl_job_complete(claimed.id, "worker".into(), claimed.attempts, result.clone()).unwrap()
            else { panic!("expected completion") };
        assert_eq!(done.result, Some(result));
        drop(node);
        let reopened = Node::new_with_job_admission_budget(TestTransport::default(), TestSystem(state), "home", true).unwrap();
        let CtlResponse::Job(after) = reopened.ctl_job_submit(None, None, "echo".into(), vec![],
            Some("key-0".into()), 0).await.unwrap() else { panic!("expected retained receipt") };
        assert_eq!(after, done);
    }

    // covers: R261
    #[test]
    fn corrupt_jobs_store_does_not_reopen_as_empty() {
        let state = Rc::new(TestState::default());
        state.store.borrow_mut().insert("jobs-v1".into(), vec![0xff]);
        assert!(Node::new(TestTransport::default(), TestSystem(state), "home").is_err());
    }

    // covers: R193
    #[test]
    fn last_seen_records_roster_peers_and_survives_restart() {
        let state = Rc::new(TestState::default());
        let node = Node::new(TestTransport::default(), TestSystem(state.clone()), "home").unwrap();
        node.init(None).unwrap();
        let peer = NodeId([9; 32]);
        let stranger = NodeId([7; 32]);
        // 名册外的设备和本机都不记。
        node.note_contact(peer);
        node.note_contact(node.me());
        assert_eq!(node.last_seen_of(peer), None);
        let mut roster = node.roster().unwrap();
        let root = SecretKey::from_seed(node.trust.borrow().root_key.unwrap());
        roster.devices.push(Device { node_id: peer, name: "phone".into(), role: DeviceRole::Member, added_at: Timestamp(1) });
        roster.version += 1;
        let signed = roster.sign(&root);
        save(&node.system, KEY_ROSTER, &signed).unwrap();
        node.trust.borrow_mut().roster = Some(signed);
        node.note_contact(peer);
        node.note_contact(stranger);
        // TestSystem 的时钟恒为 0。
        assert_eq!(node.last_seen_of(peer), Some(Timestamp(0)));
        assert_eq!(node.last_seen_of(stranger), None);
        // 重启（同一数据目录新建 Node）后记录还在。
        let node2 = Node::new(TestTransport::default(), TestSystem(state), "home").unwrap();
        assert_eq!(node2.last_seen_of(peer), Some(Timestamp(0)));
    }

    // covers: R193
    #[test]
    fn last_seen_persist_throttle() {
        assert!(last_seen_should_persist(None, Timestamp(0)));
        assert!(!last_seen_should_persist(Some(Timestamp(1_000)), Timestamp(1_000 + LAST_SEEN_PERSIST_EVERY_MS - 1)));
        assert!(last_seen_should_persist(Some(Timestamp(1_000)), Timestamp(1_000 + LAST_SEEN_PERSIST_EVERY_MS)));
        // 时钟回拨不落盘。
        assert!(!last_seen_should_persist(Some(Timestamp(2_000)), Timestamp(1_000)));
    }

    // covers: R193
    #[test]
    fn last_seen_persists_under_continuous_contact() {
        // 每 30 秒通信一次：节流基准若错用内存记录值，第一次之后永远不落盘。
        let state = Rc::new(TestState::default());
        let node = Node::new(TestTransport::default(), TestSystem(state.clone()), "home").unwrap();
        node.init(None).unwrap();
        let peer = NodeId([9; 32]);
        let mut roster = node.roster().unwrap();
        let root = SecretKey::from_seed(node.trust.borrow().root_key.unwrap());
        roster.devices.push(Device { node_id: peer, name: "phone".into(), role: DeviceRole::Member, added_at: Timestamp(1) });
        roster.version += 1;
        let signed = roster.sign(&root);
        save(&node.system, KEY_ROSTER, &signed).unwrap();
        node.trust.borrow_mut().roster = Some(signed);
        for t in [0, 30_000, 60_000, 90_000, 120_000] {
            state.now_ms.set(t);
            node.note_contact(peer);
        }
        // 重启后读到的应是 120 秒那次（或至多旧一分钟），不是第一次的 0。
        let node2 = Node::new(TestTransport::default(), TestSystem(state.clone()), "home").unwrap();
        assert_eq!(node2.last_seen_of(peer), Some(Timestamp(120_000)));
        // 时钟回拨：记录不倒退。
        state.now_ms.set(10_000);
        node.note_contact(peer);
        assert_eq!(node.last_seen_of(peer), Some(Timestamp(120_000)));
    }

    // covers: R156
    #[test]
    fn exact_terminal_attach_never_selects_a_replacement_or_creates_a_missing_session() {
        let node = Node::new(TestTransport::default(), TestSystem(Rc::default()), "home").unwrap();
        let size = Size { cols: 80, rows: 24 };
        let stamp = Timestamp(1);
        node.start_session("main", TestPty, size, stamp, None).unwrap();
        let old = node.sessions.borrow().get("main").unwrap().incarnation;
        assert!(node.open_session("main", false, size, Some(old), None).is_ok());
        node.remove_session("main", old);
        // The TestSystem panics on spawn_pty: an exact attach must never create,
        // even if an erroneous caller also supplies create=true.
        assert!(matches!(
            node.open_session("main", true, size, Some(old), None),
            Err(WireError { code: ErrorCode::NotFound, .. })
        ));
        node.start_session("main", TestPty, size, stamp, None).unwrap();
        let new = node.sessions.borrow().get("main").unwrap().incarnation;
        assert_ne!(old, new, "wall-clock timestamps may be identical");
        node.remove_session("main", old);
        assert!(matches!(
            node.open_session("main", false, size, Some(old), None),
            Err(WireError { code: ErrorCode::NotFound, .. })
        ));
        assert!(node.open_session("main", false, size, Some(new), None).is_ok());
        assert!(node.open_session("main", false, size, None, None).is_ok(), "legacy explicit attach still works");
    }

    // covers: R156
    #[tokio::test]
    async fn verified_terminal_wire_binds_incarnation_and_rechecks_roster() {
        async fn attach(
            node: &Node<TestTransport, TestSystem>,
            peer: NodeId,
            request: Request,
        ) -> Response {
            let conn = TestConnection::default();
            let (mut client, server) = tokio::io::duplex(4096);
            let header = RequestHeader::new(node.roster_version(), Principal::Device, &request);
            let serve = node.serve_stream(&conn, peer, Proto::Rpc, server);
            let read = async move {
                write_msg(&mut client, &header).await.unwrap();
                read_response(&mut client).await.unwrap()
            };
            tokio::time::timeout(Duration::from_secs(2), futures_util::future::join(serve, read)).await.unwrap().1
        }

        let node = Node::new(TestTransport::default(), TestSystem(Rc::default()), "home").unwrap();
        node.init(None).unwrap();
        let peer = NodeId([9; 32]);
        let mut roster = node.roster().unwrap();
        let root = SecretKey::from_seed(node.trust.borrow().root_key.unwrap());
        roster.devices.push(Device {
            node_id: peer, name: "phone".into(), role: DeviceRole::Member, added_at: Timestamp(1),
        });
        roster.version += 1;
        node.trust.borrow_mut().roster = Some(roster.clone().sign(&root));
        let name = "main";
        let size = Size { cols: 80, rows: 24 };
        let request = |expected| Request::SessionAttachVerified { name: name.into(), create: false, size, expected };
        let (_, old) = node.start_session(name, TestPty, size, Timestamp(1), None).unwrap();
        assert_eq!(attach(&node, peer, request(None)).await, Response::SessionAttachedVerified(old));
        assert_eq!(attach(&node, peer, request(Some(old))).await, Response::SessionAttachedVerified(old));
        node.remove_session(name, old);
        let (_, replacement) = node.start_session(name, TestPty, size, Timestamp(1), None).unwrap();
        assert!(matches!(
            attach(&node, peer, request(Some(old))).await,
            Response::Error(WireError { code: ErrorCode::NotFound, .. }),
        ));
        assert_eq!(attach(&node, peer, Request::SessionAttach { name: name.into(), create: false, size }).await, Response::Ok);
        roster.version += 1;
        roster.devices.retain(|device| device.node_id != peer);
        node.trust.borrow_mut().roster = Some(roster.sign(&root));
        assert!(matches!(
            attach(&node, peer, request(Some(replacement))).await,
            Response::Error(WireError { code: ErrorCode::Denied, .. }),
        ));
    }

    // covers: R73
    /// 有 `--max-uses` 的分享：没打开过（没扣过次数）的访客不能跳过打开直接读取；打开过的可以。
    #[tokio::test]
    async fn limited_share_requires_open_before_use() {
        let node = Node::new(TestTransport::default(), TestSystem(Rc::default()), "home").unwrap();
        let token = [7u8; 16];
        node.shares.borrow_mut().entries.insert(
            "s1".into(),
            share::StoredShare {
                id: "s1".into(),
                token,
                target: nexus_wire::ShareTarget::Service { name: "web".into() },
                created_at: Timestamp(0),
                expires_at: Timestamp(u64::MAX),
                max_uses: Some(1),
                uses: 0,
                revoked: false,
                opened: Vec::new(),
            },
        );
        let guest = NodeId([1; 32]);
        let sneaky = NodeId([2; 32]);
        let code = |r: Response| match r {
            Response::Error(e) => Some(e.code),
            _ => None,
        };
        // 跳过打开：拒绝。
        assert_eq!(code(node.handle_share_drive_list(sneaky, token, "")), Some(ErrorCode::Denied));
        assert!(matches!(node.handle_share_open(guest, token), Response::ShareOpened(_)));
        // 打开过的访客通过校验（这项分享不是目录，所以是 InvalidInput 而不是 Denied）。
        assert_eq!(code(node.handle_share_drive_list(guest, token, "")), Some(ErrorCode::InvalidInput));
        // 次数用完后，没打开过的仍然被拒绝。
        assert_eq!(code(node.handle_share_open(sneaky, token)), Some(ErrorCode::Denied));
        assert_eq!(code(node.handle_share_drive_list(sneaky, token, "")), Some(ErrorCode::Denied));
    }

    // covers: R102
    #[test]
    fn exit_refuses_its_own_and_link_local_addresses() {
        let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
        let own = [ip("192.168.1.20"), ip("2001:db8::20")];
        for blocked in ["127.0.0.1", "::1", "0.0.0.0", "::", "169.254.169.254", "fe80::1", "192.168.1.20", "::ffff:192.168.1.20", "2001:db8::20"] {
            assert!(is_own_address(&ip(blocked), &own), "{blocked} 应当被拦下");
        }
        for allowed in ["192.168.1.21", "93.184.216.34", "2001:db8::21", "fec0::1"] {
            assert!(!is_own_address(&ip(allowed), &own), "{allowed} 不该被拦下");
        }
    }

    // covers: R148
    #[test]
    fn profile_request_waits_only_briefly() {
        assert_eq!(profile_timeout(0), PROFILE_TIMEOUT_MIN);
        assert_eq!(profile_timeout(100), Duration::from_millis(700));
        assert_eq!(profile_timeout(10_000), PROFILE_TIMEOUT_MAX);
        assert!(PROFILE_TIMEOUT_MAX < REQUEST_TIMEOUT);
    }

    // covers: R148, R149
    #[test]
    fn node_profile_and_local_network_self_check() {
        use nexus_core_proto::host::HostAffinity;
        let node = Node::new(TestTransport::default(), TestSystem(Rc::default()), "test").unwrap();
        // 没有 machine-id：未知且有原因。
        assert!(matches!(node.node_profile().host, HostAffinity::Unknown { ref reason } if !reason.is_empty()));
        // 有 machine-id 但还没加入网络：仍是未知（摘要要以网络根公钥加盐）。
        node.set_machine_id(Ok("0123456789abcdef\n".into()));
        assert!(matches!(node.node_profile().host, HostAffinity::Unknown { .. }));
        node.trust.borrow_mut().root = Some(PublicKey([7; 32]));
        let expected = nexus_core_proto::host::machine_host_id(&PublicKey([7; 32]), "0123456789abcdef");
        assert_eq!(node.node_profile().host, HostAffinity::Machine(expected));
        // 手工标签优先，不合法的拒绝且不改变。
        node.set_host_group("rack1").unwrap();
        assert_eq!(node.node_profile().host, HostAffinity::Manual("rack1".into()));
        assert_eq!(node.ctl_host_group_set(Some("bad label".into())).unwrap_err().code, ErrorCode::InvalidInput);
        assert_eq!(node.node_profile().host, HostAffinity::Manual("rack1".into()));
        // 能力标签按实际开启的功能推导。
        assert!(node.node_profile().capabilities.is_empty());
        node.exit_enabled.set(true);
        node.enable_gateway();
        node.mark_member_relay("0.0.0.0:3340");
        node.mark_anchor("http://localhost:3340");
        assert_eq!(node.node_profile().capabilities, ["anchor", "relay", "gateway", "exit"]);

        // R149：未启用 TUN 时说明 198.18 不是本机 Nexus 分配的。
        let report = node.local_network();
        assert!(report.tun.is_none());
        assert!(report.notes.iter().any(|n| n.contains("198.18")), "{:?}", report.notes);
        assert!(report.listeners.iter().any(|l| l.kind == "member_relay"));
        node.add_listener("unified_entry", "127.0.0.1:1080", &["socks5", "http"]);
        node.enable_tun("nexus0", FakePool::new("198.18.0.0".parse().unwrap(), 16).unwrap());
        let report = node.local_network();
        let tun = report.tun.as_ref().unwrap();
        assert_eq!((tun.net.as_str(), tun.dns.as_str()), ("198.18.0.0/16", "198.18.0.2"));
        assert!(report.notes.iter().any(|n| n.contains("198.18.0.0/16") && n.contains("不是 Clash")), "{:?}", report.notes);
        assert!(report.listeners.iter().any(|l| l.kind == "unified_entry" && l.addr == "127.0.0.1:1080"));
        assert!(report.conflicts.is_empty());
        // 系统里另有 Clash 的 TUN 路由 198.18.0.0/15：报告重叠；Nexus 自己网卡上的路由不算。
        node.set_route_source(Box::new(|| {
            vec![
                ("Meta".to_string(), "198.18.0.0".parse().unwrap(), 15),
                ("nexus0".to_string(), "198.18.0.0".parse().unwrap(), 16),
                ("eth0".to_string(), "10.0.0.0".parse().unwrap(), 8),
                ("eth0".to_string(), "0.0.0.0".parse().unwrap(), 0),
            ]
        }));
        let report = node.local_network();
        assert_eq!(report.conflicts.len(), 1, "{:?}", report.conflicts);
        assert_eq!((report.conflicts[0].iface.as_str(), report.conflicts[0].net.as_str()), ("Meta", "198.18.0.0/15"));
        assert!(report.notes.iter().any(|n| n.contains("Meta 198.18.0.0/15") && n.contains("--tun-net")), "{:?}", report.notes);
    }

    #[test]
    fn invalid_or_unsaved_batch_does_not_modify_routes() {
        let node = Node::new(TestTransport::default(), TestSystem(Rc::default()), "test").unwrap();
        let rule = |name: &str, outbound: Outbound| Rule {
            matcher: route::Matcher::parse_domain(name).unwrap(),
            outbound,
        };
        assert_eq!(
            node.route_add(rule("original.test", Outbound::Direct))
                .unwrap(),
            1
        );
        let original = node.routes.borrow().clone();
        let valid = rule("valid.test", Outbound::Socks5("127.0.0.1:7890".into()));
        let invalid = rule("invalid.test", Outbound::Socks5("invalid".into()));
        assert!(node.route_add_many(vec![valid.clone(), invalid]).is_err());
        assert_eq!(*node.routes.borrow(), original);

        node.system.0.fail_route_write.set(true);
        assert!(node.route_add_many(vec![valid.clone()]).is_err());
        assert_eq!(*node.routes.borrow(), original);
        assert_eq!(
            managed_policy::ManagedPolicyState::load(&node.system)
                .unwrap()
                .routes(),
            original
        );

        node.system.0.fail_route_write.set(false);
        assert_eq!(node.route_add_many(vec![valid.clone()]).unwrap(), 2);
        assert_eq!(node.routes.borrow().rules[1], valid);
    }
    impl Pty for TestPty {
        async fn next_event(&mut self) -> PtyEvent {
            unreachable!()
        }
        fn write(&mut self, _: Vec<u8>) {
            unreachable!()
        }
        fn resize(&mut self, _: Size) {
            unreachable!()
        }
        fn kill(&mut self) {
            unreachable!()
        }
    }
    impl Proc for TestProc {
        async fn next_event(&mut self) -> ProcEvent {
            if self.state.is_killed.get() {
                return ProcEvent::Exited(ExitStatus {
                    code: None,
                    signal: Some(9),
                });
            }
            if !self.output_sent {
                self.output_sent = true;
                self.state.output_ready.notify_one();
                return ProcEvent::Stdout(vec![b'x'; 65536]);
            }
            std::future::pending().await
        }
        fn write_stdin(&mut self, _: Vec<u8>) {}
        fn close_stdin(&mut self) {}
        fn kill(&mut self) {
            self.state.is_killed.set(true);
            self.state.killed.notify_one();
        }
    }

    /// FP-7.1-02：不认识的请求得到说明版本的回应，而不是连接被断开。
    #[tokio::test]
    async fn unknown_request_gets_a_version_answer() {
        let node = Node::new(TestTransport::default(), TestSystem(Rc::default()), "home").unwrap();
        let (mut client, server) = tokio::io::duplex(4096);
        let header = RequestHeader::new(0, Principal::Device, &Request::NodeInfo);
        let mut bytes = postcard::to_allocvec(&header).unwrap();
        // 请求体是最后一个字段（长度 1，内容是请求的种类编号）：换成一个以后才有的编号。
        let last = bytes.len() - 1;
        bytes[last] = 120;
        let future: RequestHeader = postcard::from_bytes(&bytes).unwrap();
        let connection = TestConnection::default();
        let serve = node.serve_stream(&connection, NodeId([2; 32]), Proto::Rpc, server);
        let ask = async {
            write_msg(&mut client, &future).await.unwrap();
            read_response(&mut client).await.unwrap()
        };
        let ((), answer) = tokio::time::timeout(Duration::from_secs(3), futures_util::future::join(serve, ask)).await.unwrap();
        match answer {
            Response::Error(e) => {
                assert_eq!(e.code, ErrorCode::UnsupportedVersion);
                assert!(e.message.contains("home") && e.message.contains(env!("CARGO_PKG_VERSION")) && e.message.contains("升级"), "{}", e.message);
            }
            other => panic!("应当回应版本错误：{other:?}"),
        }
    }

    async fn stalled_exec(cancel: bool) {
        let state = Rc::new(TestState::default());
        let node = Node::new(TestTransport::default(), TestSystem(state.clone()), "test").unwrap();
        // 比输出帧小得多，强制发生部分写入和反压。
        let (mut client, server) = tokio::io::duplex(16);
        let spec = ExecSpec {
            program: "test".into(),
            args: vec![],
            cwd: None,
            env: vec![],
            timeout_ms: (!cancel).then_some(200),
            max_output: 1 << 20,
        };
        let observer = async {
            assert!(matches!(
                read_response(&mut client).await.unwrap(),
                Response::Ok
            ));
            state.output_ready.notified().await;
            if cancel {
                write_msg(&mut client, &Input::Cancel).await.unwrap();
            }
            // 此时故意不读输出；超时和取消必须在窗口仍被堵住时杀掉进程。
            tokio::time::timeout(Duration::from_secs(1), state.killed.notified())
                .await
                .expect("反压不能阻止进程终止");
            if !cancel {
                // 超时打断部分写入之后，恢复读取，帧和结果仍完整。
                assert!(
                    matches!(read_msg::<_, ExecEvent>(&mut client).await.unwrap(), ExecEvent::Stdout(b) if b == vec![b'x'; 65536])
                );
                let ExecEvent::Exit(result) = read_msg(&mut client).await.unwrap() else {
                    panic!("应当收到退出结果")
                };
                assert!(result.timed_out);
            }
            drop(client);
        };
        tokio::time::timeout(
            Duration::from_secs(3),
            futures_util::future::join(node.serve_exec(server, spec), observer),
        )
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn timeout_kills_exec_while_output_is_blocked() {
        // covers: R10
        stalled_exec(false).await;
    }

    #[tokio::test]
    async fn cancel_kills_exec_while_output_is_blocked() {
        // covers: R10
        stalled_exec(true).await;
    }
}

#[cfg(test)]
mod root_rotation_tests;

/// 报错回显输入前转义控制字符并截断到 64 字节（B-4）。
fn sanitize_error_echo(raw: &str) -> String {
    let escaped: String = raw.chars().flat_map(char::escape_default).collect();
    if escaped.chars().count() > 64 {
        let prefix: String = escaped.chars().take(64).collect();
        format!("{prefix}…")
    } else {
        escaped
    }
}

#[cfg(test)]
mod exec_open_error_tests {
    // covers: R270
    use super::*;

    #[test]
    fn open_timeout_is_connect_timeout_not_unreachable() {
        let e = exec_open_error("home", OpenError::Io(io::Error::new(io::ErrorKind::TimedOut, "超时")));
        assert_eq!(e.code, ErrorCode::ConnectTimeout);
        assert!(e.message.contains("命令尚未开始执行"), "{}", e.message);

        let e = exec_open_error("home", OpenError::Io(io::Error::new(io::ErrorKind::ConnectionRefused, "拒绝")));
        assert_eq!(e.code, ErrorCode::Unreachable);

        let e = exec_open_error("home", OpenError::Remote(WireError::new(ErrorCode::Denied, "不行")));
        assert_eq!(e.code, ErrorCode::Denied);
    }
}
