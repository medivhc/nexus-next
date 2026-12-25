//! Peer Transit（R132）：A 连不上 C、中继也不可用时，经共同在线的受信任设备 B 转接。
//!
//! 转接是 iroh 的一种自定义传输：地址 `transit(经 B, 对端 C)`。A 到 C 的 QUIC 握手和加密仍然在 A、C 之间端到端完成，
//! B 只在 A–B、B–C 两条 `nexus/transit/1` 连接之间搬运加密后的 QUIC 包，不持有 A–C 的会话密钥。
//!
//! 帧（每条转接连接上一条双向流）：2 字节长度 + 1 字节种类 + 32 字节对端 + QUIC 包。
//! - `FORWARD`（发起方/目标 → 转接节点）：请转给「对端」；
//! - `DELIVER`（转接节点 → 发起方/目标）：来自「对端」；
//! - `HELLO`：建立流时的第一帧。
//!
//! 最多一个中间节点：转接节点只把 `FORWARD` 变成 `DELIVER`，收到的 `DELIVER` 只交给本机，从不再转发。

use iroh::endpoint::transports::{CustomEndpoint, CustomSender, CustomTransport, RecvInfo, Transmit};
use iroh::endpoint::Connection;
use iroh::{NEXUS_TRANSIT_TRANSPORT_ID, NEXUS_UDP_TRANSIT_TRANSPORT_ID};
use iroh_base::CustomAddr;
use nexus_core_proto::connectivity::TransitLimits;
use nexus_core_proto::NodeId;
use nexus_fabric::{FabricEvent, TransitRuntime};
use std::collections::{HashMap, HashSet, VecDeque};
use crate::transit_udp as tu;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

pub const TRANSIT_ALPN: &[u8] = b"nexus/transit/1";
const FORWARD: u8 = 0;
const DELIVER: u8 = 1;
const HELLO: u8 = 2;
/// 转接节点 → 端点：UDP 数据面的会话参数（R183），`peer` 是另一端。旧版本忽略未知种类。
const UDP_OFFER: u8 = 3;
/// UDP 会话：没收到确认时重发 BIND 的间隔、次数；确认后保活间隔（NAT 映射通常 30 秒以上才过期）。
const UDP_BIND_RETRY: Duration = Duration::from_millis(500);
const UDP_BIND_TRIES: u32 = 20;
/// 之后每个保活间隔再试这么多次（约 10 分钟）仍登记不上就放弃这个 UDP 会话。
const UDP_BIND_SLOW_TRIES: u32 = 40;
const UDP_KEEPALIVE: Duration = Duration::from_secs(15);
/// 不超过这么大（字节）的包经 UDP 转接时发两份；`NEXUS_TRANSIT_UDP_DUP_MAX=0` 关掉。
const UDP_DUP_MAX: usize = 300;

fn unix_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

fn udp_dup_max() -> usize {
    static V: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *V.get_or_init(|| std::env::var("NEXUS_TRANSIT_UDP_DUP_MAX").ok().and_then(|v| v.parse().ok()).unwrap_or(UDP_DUP_MAX))
}
/// 每条转接连接的发送队列：满了就丢包（与 UDP 相同，由 QUIC 自己重传）。
const LINK_QUEUE: usize = 512;
const INBOUND_QUEUE: usize = 1024;
const MAX_PACKET: usize = 65_535 - 33;
/// R296：承担方软上限满后的排队容量与排队有效期。
const TRANSIT_QUEUE_CAPACITY: usize = 4;
const TRANSIT_QUEUE_TTL: Duration = Duration::from_secs(30);

/// 转接地址：经 `via`，对端 `peer`。
pub fn transit_addr(via: NodeId, peer: NodeId) -> CustomAddr {
    let mut data = [0u8; 64];
    data[..32].copy_from_slice(&via.0);
    data[32..].copy_from_slice(&peer.0);
    CustomAddr::from_parts(NEXUS_TRANSIT_TRANSPORT_ID, &data)
}

/// UDP 转接地址（R183）：经 `via` 的 UDP 端口，对端 `peer`。
pub fn transit_udp_addr(via: NodeId, peer: NodeId) -> CustomAddr {
    let mut data = [0u8; 64];
    data[..32].copy_from_slice(&via.0);
    data[32..].copy_from_slice(&peer.0);
    CustomAddr::from_parts(NEXUS_UDP_TRANSIT_TRANSPORT_ID, &data)
}

/// 解出转接地址（可靠流或 UDP）里的 (经, 对端)。
pub fn parse_transit_addr(addr: &CustomAddr) -> Option<(NodeId, NodeId)> {
    if !matches!(addr.id(), NEXUS_TRANSIT_TRANSPORT_ID | NEXUS_UDP_TRANSIT_TRANSPORT_ID) || addr.data().len() != 64 {
        return None;
    }
    let mut via = [0u8; 32];
    let mut peer = [0u8; 32];
    via.copy_from_slice(&addr.data()[..32]);
    peer.copy_from_slice(&addr.data()[32..]);
    Some((NodeId(via), NodeId(peer)))
}

struct Frame {
    kind: u8,
    peer: NodeId,
    payload: Vec<u8>,
}

struct Grant {
    started: Instant,
    until: Instant,
    bytes: u64,
}

#[derive(Default)]
struct ServeState {
    on: bool,
    limits: TransitLimits,
    /// (发起方, 目标) → 授权。两个方向的包都按这一条计。
    grants: HashMap<(NodeId, NodeId), Grant>,
    /// 全局带宽令牌桶：(本秒开始, 本秒已用字节)。
    window: Option<(Instant, u64)>,
    dropped_rate: u64,
    /// R296：软上限满时的等待队列（(发起方, 目标, 入队时刻)）；不产生 denied 风暴。
    queued: VecDeque<(NodeId, NodeId, Instant)>,
}

/// 转接节点上排队满/软上限的可观测信息。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TransitQueueStatus {
    pub queued: usize,
    pub soft_limit_reached: bool,
}

/// 转接节点上的一个 UDP 会话：两侧端点登记的地址。
struct SrvSession {
    id: u64,
    /// 两个方向各一把（由主密钥派生）：按发送方的验，按接收方的重签。
    keys: [[u8; 32]; 2],
    requester: NodeId,
    target: NodeId,
    addr: [Option<SocketAddr>; 2],
    /// 每个方向最后接受的 `BIND` 计数：只认更大的，重放的旧 `BIND` 改不了地址。
    bind_ctr: [u64; 2],
}

/// 一对设备（不分先后）：A→C 和 C→A 两份授权共用一个 UDP 会话。
fn pair(a: NodeId, b: NodeId) -> (NodeId, NodeId) {
    if a.0 <= b.0 {
        (a, b)
    } else {
        (b, a)
    }
}

/// 端点上的一个 UDP 会话（经 `via` 到 `peer`）。
struct EpSession {
    key: tu::SessionKey,
    dir: u8,
    candidates: Vec<SocketAddr>,
    /// 转接节点确认过的地址；有了才能发数据。
    relay: Option<SocketAddr>,
    /// 最近一次收到确认的时刻；保活连续没有确认就当作断了（发送返回未连接，iroh 换路径）。
    last_ack: Option<Instant>,
}

#[derive(Default)]
struct State {
    me: Option<NodeId>,
    members: HashSet<NodeId>,
    links: HashMap<NodeId, mpsc::Sender<Frame>>,
    serve: ServeState,
    events: Vec<FabricEvent>,
    /// 转接节点：会话号 → 会话；一对设备（[`pair`]）→ 会话号。
    udp_srv: HashMap<u64, SrvSession>,
    udp_srv_pairs: HashMap<(NodeId, NodeId), u64>,
    /// 转接节点对外公布的 UDP 地址（`--transit-udp-public`，或本机已知的公网地址加端口）。
    udp_public: Vec<SocketAddr>,
    /// 端点：(经, 对端) → 会话；会话号 → (经, 对端)。
    udp_ep: HashMap<(NodeId, NodeId), EpSession>,
    udp_ep_ids: HashMap<u64, (NodeId, NodeId)>,
    /// UDP 会话就绪后要告诉 iroh 的新路径（经, 对端），由传输层取走。
    udp_ready: Vec<(NodeId, NodeId)>,
    /// 端点：本机请求过的转接 (经, 目标)。作为发起方只接受这些的 `UDP_OFFER`，其余先放着，请求时再用。
    udp_want: HashSet<(NodeId, NodeId)>,
    udp_parked: HashMap<(NodeId, NodeId), tu::Offer>,
}

type InboundRx = mpsc::Receiver<(CustomAddr, Vec<u8>)>;

/// 转接的共享状态，传输层和自定义传输共用（只有一个指针大小，复制很便宜）。
#[derive(Clone)]
pub struct Transit(Arc<TransitInner>);

pub struct TransitInner {
    state: Mutex<State>,
    inbound_tx: mpsc::Sender<(CustomAddr, Vec<u8>)>,
    inbound_rx: Mutex<Option<InboundRx>>,
    /// UDP 数据面的套接字（R183）：转接节点绑定配置的端口，端点在第一次收到 `UDP_OFFER` 时绑定临时端口。
    sock: std::sync::OnceLock<Arc<tokio::net::UdpSocket>>,
    /// 绑定套接字时的互斥（异步）。
    sock_init: tokio::sync::Mutex<()>,
    /// 本机是否作为转接节点开了 UDP 端口。
    udp_serving: std::sync::atomic::AtomicBool,
    /// 虚拟网卡地址可作转接候选（R189，默认关）：offer 里的虚拟网段地址不尝试。
    allow_virtual_direct: std::sync::atomic::AtomicBool,
    /// UDP 会话就绪时唤醒传输层。
    ready_notify: Arc<tokio::sync::Notify>,
    /// endpoint 关闭时触发，所有后台 spawn 任务（run_link、UDP BIND retry、recv_loop）
    /// 用它作为额外的退出条件。避免 endpoint 关闭后残留 spawn 继续消耗 tokio worker。
    shutdown_notify: Arc<tokio::sync::Notify>,
    /// 同步检查用的标志：tokio 1.x Notify 没有 is_notified() 同步方法，
    /// 所以搭配一个 AtomicBool 用于循环头部的非 await 快速检查。
    shutdown_flag: Arc<AtomicBool>,
}

impl std::ops::Deref for Transit {
    type Target = TransitInner;
    fn deref(&self) -> &TransitInner {
        &self.0
    }
}

impl std::fmt::Debug for Transit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Transit")
    }
}

impl Transit {
    pub fn new() -> Self {
        let (inbound_tx, inbound_rx) = mpsc::channel(INBOUND_QUEUE);
        Self(Arc::new(TransitInner {
            state: Mutex::default(),
            inbound_tx,
            inbound_rx: Mutex::new(Some(inbound_rx)),
            sock: std::sync::OnceLock::new(),
            sock_init: tokio::sync::Mutex::new(()),
            udp_serving: std::sync::atomic::AtomicBool::new(false),
            allow_virtual_direct: std::sync::atomic::AtomicBool::new(false),
            ready_notify: Arc::default(),
            shutdown_notify: Arc::default(),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
        }))
    }

    /// 通知所有后台 spawn 任务 endpoint 正在关闭。
    /// 之后所有 run_link、UDP BIND retry、recv_loop 都会在下一次循环检查时退出。
    pub fn shutdown(&self) {
        self.shutdown_flag.store(true, Ordering::SeqCst);
        self.shutdown_notify.notify_waiters();
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_me(&self, me: NodeId) {
        self.lock().me = Some(me);
    }

    pub fn set_allow_virtual_direct(&self, allow: bool) {
        self.allow_virtual_direct.store(allow, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn set_members(&self, members: &[NodeId]) {
        let mut s = self.lock();
        s.members = members.iter().copied().collect();
        // 不再是成员的设备：撤销它们的转接。
        let members = s.members.clone();
        s.serve.grants.retain(|(a, c), _| members.contains(a) && members.contains(c));
        Self::prune_srv_sessions(&mut s);
        s.udp_ep.retain(|(v, p), _| members.contains(v) && members.contains(p));
        let ep: HashSet<(NodeId, NodeId)> = s.udp_ep.keys().copied().collect();
        s.udp_ep_ids.retain(|_, k| ep.contains(k));
    }

    /// 授权没了（到期、撤销、成员变化）的 UDP 会话一并删除，后续包丢弃。
    fn prune_srv_sessions(s: &mut State) {
        let now = Instant::now();
        let live: HashSet<(NodeId, NodeId)> =
            s.serve.grants.iter().filter(|(_, g)| g.until > now).map(|((a, c), _)| pair(*a, *c)).collect();
        s.udp_srv.retain(|_, v| live.contains(&pair(v.requester, v.target)));
        s.udp_srv_pairs.retain(|k, _| live.contains(k));
    }

    /// 这对设备之间还有没到期的授权（任一方向）。
    fn grant_live(s: &State, a: NodeId, c: NodeId) -> bool {
        let now = Instant::now();
        s.serve.on && [(a, c), (c, a)].iter().any(|k| s.serve.grants.get(k).is_some_and(|g| g.until > now))
    }

    pub fn is_member(&self, node: NodeId) -> bool {
        self.lock().members.contains(&node)
    }

    pub fn serve(&self, on: bool, limits: TransitLimits) {
        let mut s = self.lock();
        s.serve.on = on;
        s.serve.limits = limits;
        if !on {
            s.serve.grants.clear();
            s.serve.queued.clear();
            s.udp_srv.clear();
            s.udp_srv_pairs.clear();
        }
    }

    fn event(&self, kind: &'static str, node: Option<NodeId>, result: &'static str, detail: Option<String>) {
        let mut s = self.lock();
        if s.events.len() < 256 {
            s.events.push(FabricEvent { kind, node, path: Some("transit"), candidate: None, result, detail });
        }
    }

    pub fn take_events(&self) -> Vec<FabricEvent> {
        std::mem::take(&mut self.lock().events)
    }

    /// 转接节点：授权 `requester` 经本机连到 `target`。
    pub fn authorize(&self, requester: NodeId, target: NodeId, ttl: Duration) -> io::Result<()> {
        let mut s = self.lock();
        let deny = |s: &mut State, why: String| {
            if s.events.len() < 256 {
                s.events.push(FabricEvent {
                    kind: "transit.denied",
                    node: Some(requester),
                    path: Some("transit"),
                    candidate: None,
                    result: "denied",
                    detail: Some(why.clone()),
                });
            }
            Err(io::Error::new(io::ErrorKind::PermissionDenied, why))
        };
        if !s.serve.on {
            return deny(&mut s, "本机没有打开转接服务或没有获得管理策略授权".into());
        }
        if !s.members.contains(&requester) || !s.members.contains(&target) {
            return deny(&mut s, "发起方或目标不在名册里".into());
        }
        if s.me == Some(target) || requester == target {
            return deny(&mut s, "目标无效".into());
        }
        let now = Instant::now();
        s.serve.grants.retain(|_, g| g.until > now);
        let limits = s.serve.limits;
        let key = (requester, target);
        s.serve
            .queued
            .retain(|(_, _, at)| now.duration_since(*at) < TRANSIT_QUEUE_TTL);
        if !s.serve.grants.contains_key(&key) && limits.max_connections > 0 && s.serve.grants.len() >= limits.max_connections as usize {
            if s.serve.queued.iter().any(|(a, c, _)| *a == requester && *c == target) {
                let pos = s.serve.queued.iter().position(|(a, c, _)| *a == requester && *c == target).unwrap_or(0) + 1;
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!("转接达到软上限 {}，已在排队（第 {} 位）", limits.max_connections, pos),
                ));
            }
            if s.serve.queued.len() < TRANSIT_QUEUE_CAPACITY {
                s.serve.queued.push_back((requester, target, now));
                let pos = s.serve.queued.len();
                if s.events.len() < 256 {
                    s.events.push(FabricEvent {
                        kind: "transit.queued",
                        node: Some(requester),
                        path: Some("transit"),
                        candidate: None,
                        result: "queued",
                        detail: Some(format!("转接达到软上限 {}，已排队（第 {} 位）", limits.max_connections, pos)),
                    });
                }
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!("转接达到软上限 {}，已排队等待（第 {} 位）", limits.max_connections, pos),
                ));
            }
            return deny(&mut s, format!("超过转接连接数软上限 {} 且排队已满", limits.max_connections));
        }
        s.serve.queued.retain(|(a, c, _)| !(*a == requester && *c == target));
        let mut ttl = ttl;
        if limits.max_duration_ms > 0 {
            ttl = ttl.min(Duration::from_millis(limits.max_duration_ms));
        }
        let entry = s.serve.grants.entry(key).or_insert(Grant { started: now, until: now, bytes: 0 });
        entry.until = now + ttl;
        // 单次转接的最长时长从第一次授权算起，续期不能绕过。
        if limits.max_duration_ms > 0 {
            entry.until = entry.until.min(entry.started + Duration::from_millis(limits.max_duration_ms));
        }
        Self::prune_srv_sessions(&mut s);
        // R183：本机开了 UDP 端口时，为这对授权建一个 UDP 会话（续期时沿用），把参数发给已连着的两端；
        // 还没连上的一端在转接连接建立时补发。
        if self.udp_serving.load(std::sync::atomic::Ordering::Relaxed) && !s.udp_srv_pairs.contains_key(&pair(requester, target)) {
            if let Ok(k) = tu::SessionKey::random() {
                s.udp_srv_pairs.insert(pair(requester, target), k.id);
                let keys = [tu::dir_key(&k.key, tu::DIR_REQUESTER), tu::dir_key(&k.key, tu::DIR_TARGET)];
                s.udp_srv.insert(k.id, SrvSession { id: k.id, keys, requester, target, addr: [None, None], bind_ctr: [0, 0] });
                for remote in [requester, target] {
                    let frames = Self::offers_for(&s, remote);
                    if let Some(link) = s.links.get(&remote) {
                        for f in frames {
                            let _ = link.try_send(f);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// 转接节点发给 `remote` 的全部 `UDP_OFFER`（它参与的每个 UDP 会话一份）。
    fn offers_for(s: &State, remote: NodeId) -> Vec<Frame> {
        if s.udp_public.is_empty() {
            return Vec::new();
        }
        s.udp_srv
            .values()
            .filter_map(|v| {
                let (dir, peer) = if v.requester == remote {
                    (tu::DIR_REQUESTER, v.target)
                } else if v.target == remote {
                    (tu::DIR_TARGET, v.requester)
                } else {
                    return None;
                };
                let session = tu::SessionKey { id: v.id, key: v.keys[dir as usize] };
                let offer = tu::Offer { session, dir, addrs: s.udp_public.clone() };
                Some(Frame { kind: UDP_OFFER, peer, payload: tu::encode_offer(&offer) })
            })
            .collect()
    }

    /// R296：当前排队数与是否触及软上限（可观测，供 transit status/诊断）。
    pub fn queue_status(&self) -> TransitQueueStatus {
        let mut s = self.lock();
        let now = Instant::now();
        s.serve
            .queued
            .retain(|(_, _, at)| now.duration_since(*at) < TRANSIT_QUEUE_TTL);
        let soft = s.serve.limits.max_connections > 0
            && s.serve.grants.len() >= s.serve.limits.max_connections as usize;
        TransitQueueStatus { queued: s.serve.queued.len(), soft_limit_reached: soft }
    }

    /// R296：路径质量恢复/回收时释放本端作为发起方经转接的会话与请求标记。
    pub fn release_peer(&self, target: NodeId) {
        let mut s = self.lock();
        s.udp_want.retain(|(_, p)| *p != target);
        s.udp_parked.retain(|(_, p), _| *p != target);
        s.udp_ep.retain(|(_, p), _| *p != target);
        let ep: HashSet<(NodeId, NodeId)> = s.udp_ep.keys().copied().collect();
        s.udp_ep_ids.retain(|_, k| ep.contains(k));
    }

    pub fn sessions(&self) -> Vec<TransitRuntime> {
        let s = self.lock();
        let now = Instant::now();
        s.serve
            .grants
            .iter()
            .filter(|(_, g)| g.until > now)
            .map(|((a, c), g)| TransitRuntime {
                requester: *a,
                target: *c,
                age_ms: g.started.elapsed().as_millis() as u64,
                ttl_left_ms: (g.until - now).as_millis() as u64,
                bytes: g.bytes,
            })
            .collect()
    }

    pub fn has_link(&self, node: NodeId) -> bool {
        self.lock().links.get(&node).is_some_and(|l| !l.is_closed())
    }

    /// 转接节点收到 `from` 发来、要转给 `to` 的包：检查授权和资源上限后转发。
    fn forward(&self, from: NodeId, to: NodeId, payload: Vec<u8>) {
        let mut s = self.lock();
        match Self::charge(&mut s, from, to, payload.len() as u64) {
            Ok(()) => {
                if let Some(link) = s.links.get(&to) {
                    let _ = link.try_send(Frame { kind: DELIVER, peer: from, payload });
                }
            }
            Err(Some((who, detail))) => {
                drop(s);
                self.event("transit.denied", Some(who), "limit", Some(detail));
            }
            Err(None) => {}
        }
    }

    /// 转接节点为 `from` → `to` 的 `len` 字节记账：检查授权、单次总量和带宽上限（可靠流和 UDP 两种数据面共用）。
    /// 超过总量上限时授权立即到期，返回要记的拒绝事件。
    fn charge(s: &mut State, from: NodeId, to: NodeId, len: u64) -> Result<(), Option<(NodeId, String)>> {
        if !s.serve.on {
            return Err(None);
        }
        let now = Instant::now();
        let limits = s.serve.limits;
        let key = if s.serve.grants.contains_key(&(from, to)) { (from, to) } else { (to, from) };
        let Some(grant) = s.serve.grants.get_mut(&key) else { return Err(None) };
        if grant.until <= now {
            return Err(None);
        }
        if limits.max_bytes > 0 && grant.bytes + len > limits.max_bytes {
            grant.until = now;
            return Err(Some((key.0, format!("超过单次转接流量上限 {} 字节", limits.max_bytes))));
        }
        grant.bytes += len;
        if limits.max_bandwidth > 0 {
            let (start, used) = s.serve.window.get_or_insert((now, 0));
            if now.duration_since(*start) >= Duration::from_secs(1) {
                *start = now;
                *used = 0;
            }
            if *used + len > limits.max_bandwidth {
                s.serve.dropped_rate += 1;
                return Err(None);
            }
            *used += len;
        }
        Ok(())
    }

    // ------------------------------------------------------------------ UDP 数据面（R183）

    /// 转接节点：在 `bind` 上开 UDP 端口。`public` 是对外公布的地址（空时由 [`Self::set_udp_public`] 后补）。
    pub async fn serve_udp(&self, bind: SocketAddr, public: Vec<SocketAddr>) -> io::Result<SocketAddr> {
        let _g = self.sock_init.lock().await;
        if self.sock.get().is_some() {
            return Err(io::Error::other("转接 UDP 端口已经打开"));
        }
        let sock = Arc::new(tokio::net::UdpSocket::bind(bind).await?);
        let local = sock.local_addr()?;
        let _ = self.sock.set(sock.clone());
        self.lock().udp_public = public;
        self.udp_serving.store(true, std::sync::atomic::Ordering::Relaxed);
        tokio::spawn(self.clone().recv_loop(sock));
        Ok(local)
    }

    /// 转接节点对外公布的 UDP 地址。
    pub fn set_udp_public(&self, public: Vec<SocketAddr>) {
        let mut s = self.lock();
        if s.udp_public == public {
            return;
        }
        s.udp_public = public;
        // 地址变了（或刚知道）：给连着的各端重发会话参数，端点按会话号更新候选地址。
        let links: Vec<(NodeId, mpsc::Sender<Frame>)> = s.links.iter().map(|(n, l)| (*n, l.clone())).collect();
        for (remote, link) in links {
            for f in Self::offers_for(&s, remote) {
                let _ = link.try_send(f);
            }
        }
    }

    pub fn udp_public(&self) -> Vec<SocketAddr> {
        self.lock().udp_public.clone()
    }

    pub fn udp_serving(&self) -> bool {
        self.udp_serving.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// 端点的套接字：没有时绑定一个临时端口（只用 IPv4，转接节点的公布地址是 IPv4 时可用）。
    async fn ensure_sock(&self) -> io::Result<Arc<tokio::net::UdpSocket>> {
        if let Some(s) = self.sock.get() {
            return Ok(s.clone());
        }
        let _g = self.sock_init.lock().await;
        if let Some(s) = self.sock.get() {
            return Ok(s.clone());
        }
        let sock = Arc::new(tokio::net::UdpSocket::bind(SocketAddr::from(([0, 0, 0, 0], 0))).await?);
        let _ = self.sock.set(sock.clone());
        tokio::spawn(self.clone().recv_loop(sock.clone()));
        Ok(sock)
    }

    /// 经 `via` 到 `peer` 的 UDP 会话已就绪（转接节点确认了登记）。
    pub fn udp_ready(&self, via: NodeId, peer: NodeId) -> bool {
        self.lock().udp_ep.get(&(via, peer)).is_some_and(|e| e.relay.is_some())
    }

    /// 取走新就绪的 UDP 转接路径 (经, 对端)，传输层把它们告诉 iroh。
    pub fn take_udp_ready(&self) -> Vec<(NodeId, NodeId)> {
        std::mem::take(&mut self.lock().udp_ready)
    }

    /// UDP 会话就绪时唤醒。
    pub fn ready_notified(&self) -> Arc<tokio::sync::Notify> {
        self.ready_notify.clone()
    }

    /// 端点：本机向 `via` 请求了到 `peer` 的转接，接受（或启用先前放着的）相应 `UDP_OFFER`。
    pub fn want_udp(&self, via: NodeId, peer: NodeId) {
        let parked = {
            let mut s = self.lock();
            s.udp_want.insert((via, peer));
            s.udp_parked.remove(&(via, peer))
        };
        if let Some(offer) = parked {
            self.on_offer(via, peer, offer);
        }
    }

    /// 端点收到转接节点 `via` 发来的 `UDP_OFFER`（会话的另一端是 `peer`）：登记会话，向转接节点登记本机地址并保活。
    fn on_offer(&self, via: NodeId, peer: NodeId, offer: tu::Offer) {
        {
            let mut s = self.lock();
            if !(s.members.contains(&via) && s.members.contains(&peer)) {
                return;
            }
            // 作为发起方，只接受自己请求过的转接；别的成员主动塞来的先放着（不让它把流量拉过去）。
            if offer.dir == tu::DIR_REQUESTER && !s.udp_want.contains(&(via, peer)) {
                if s.udp_parked.len() < 64 {
                    s.udp_parked.insert((via, peer), offer);
                }
                return;
            }
            // R189：旧版转接节点公布的虚拟网段地址不尝试（经隧道才够得着）。
            let nets = if self.allow_virtual_direct.load(std::sync::atomic::Ordering::Relaxed) {
                Vec::new()
            } else {
                crate::metered::virtual_nets(&crate::metered::scan())
            };
            let candidates: Vec<SocketAddr> = offer
                .addrs
                .iter()
                .copied()
                .filter(|a| a.is_ipv4() && !crate::metered::in_virtual_net(a.ip(), &nets))
                .collect();
            if let Some(old) = s.udp_ep.get_mut(&(via, peer)) {
                if old.key == offer.session && old.dir == offer.dir {
                    // 同一会话：只更新候选地址（转接节点的公布地址变了）。
                    old.candidates = candidates;
                    return;
                }
                let old_id = old.key.id;
                s.udp_ep_ids.remove(&old_id);
            }
            s.udp_ep_ids.insert(offer.session.id, (via, peer));
            s.udp_ep.insert((via, peer), EpSession { key: offer.session, dir: offer.dir, candidates, relay: None, last_ack: None });
        }
        let t = self.clone();
        let id = offer.session.id;
        let shutdown_notify = self.shutdown_notify.clone();
        let shutdown_flag = self.shutdown_flag.clone();
        tokio::spawn(async move {
            let Ok(sock) = t.ensure_sock().await else { return };
            let mut tries = 0u32;
            let mut ctr = 0u64;
            loop {
                // endpoint 已关闭：立即退出，不再重试。
                if shutdown_flag.load(Ordering::Acquire) {
                    return;
                }
                ctr = ctr.max(unix_ms()).max(ctr + 1);
                let (pkt, dests, ready) = {
                    let mut s = t.lock();
                    let Some(e) = s.udp_ep.get_mut(&(via, peer)).filter(|e| e.key.id == id) else { return };
                    // 保活连续三次没有确认：当作断了，发送返回未连接，iroh 换别的路径；确认恢复后重新加上。
                    if e.relay.is_some() && e.last_ack.is_some_and(|a| a.elapsed() > UDP_KEEPALIVE * 3 + Duration::from_secs(5)) {
                        e.relay = None;
                        tries = 0;
                    }
                    if e.relay.is_none() && tries >= UDP_BIND_TRIES + UDP_BIND_SLOW_TRIES {
                        // 一直登记不上（UDP 被封）：放弃这个会话，可靠流转接与中继照常。
                        s.udp_ep.remove(&(via, peer));
                        s.udp_ep_ids.remove(&id);
                        return;
                    }
                    let pkt = tu::encode(&e.key, tu::BIND, e.dir, &ctr.to_be_bytes());
                    let dests = match e.relay {
                        Some(r) => vec![r],
                        None => e.candidates.clone(),
                    };
                    (pkt, dests, e.relay.is_some())
                };
                for d in &dests {
                    let _ = sock.try_send_to(&pkt, *d);
                }
                tries += 1;
                let wait = if ready || tries >= UDP_BIND_TRIES { UDP_KEEPALIVE } else { UDP_BIND_RETRY };
                tokio::select! {
                    _ = tokio::time::sleep(wait) => {}
                    _ = shutdown_notify.notified() => return,
                }
            }
        });
    }

    async fn recv_loop(self, sock: Arc<tokio::net::UdpSocket>) {
        let weak = Arc::downgrade(&self.0);
        drop(self);
        let mut buf = vec![0u8; 65_536];
        loop {
            let (n, from) = match sock.recv_from(&mut buf).await {
                Ok(x) => x,
                // Windows 上对端端口不可达会让 recv 报错（WSAECONNRESET）：忽略，继续收。
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            // 端点关掉（转接状态没人用了）就停，释放端口。
            let Some(inner) = weak.upgrade() else { return };
            Transit(inner).on_udp(&sock, &buf[..n], from);
        }
    }

    /// 收到一个 UDP 包：转接节点转发，端点交给 iroh。校验不过、会话未知或授权已失效的包丢弃且不回应。
    /// 校验（哈希）在锁外做。
    fn on_udp(&self, sock: &tokio::net::UdpSocket, pkt: &[u8], from: SocketAddr) {
        let Some((kind, dir, id)) = tu::peek(pkt) else { return };
        let d = dir as usize;
        // 转接节点。
        if kind != tu::BIND_ACK {
            let srv = {
                let mut s = self.lock();
                match s.udp_srv.get(&id) {
                    Some(v) => {
                        let (req, tgt) = (v.requester, v.target);
                        if !Self::grant_live(&s, req, tgt) {
                            // 授权到期、用完或撤销：删掉会话，不回应。
                            s.udp_srv.remove(&id);
                            s.udp_srv_pairs.remove(&pair(req, tgt));
                            return;
                        }
                        Some((v.keys[d], v.keys[1 - d]))
                    }
                    None => None,
                }
            };
            if let Some((key_in, key_out)) = srv {
                let Some(payload) = tu::verify(&key_in, pkt) else { return };
                if kind == tu::BIND {
                    let Ok(ctr) = <[u8; 8]>::try_from(payload) else { return };
                    let ctr = u64::from_be_bytes(ctr);
                    {
                        let mut s = self.lock();
                        let Some(sess) = s.udp_srv.get_mut(&id) else { return };
                        if ctr <= sess.bind_ctr[d] {
                            return;
                        }
                        sess.bind_ctr[d] = ctr;
                        sess.addr[d] = Some(from);
                    }
                    // 确认原样带回计数，和登记一样大：不做放大器。
                    let ack = tu::encode(&tu::SessionKey { id, key: key_in }, tu::BIND_ACK, dir, payload);
                    let _ = sock.try_send_to(&ack, from);
                    return;
                }
                // 数据只认登记过的地址发来的；只有登记（带递增计数）能改地址。
                let to = {
                    let mut s = self.lock();
                    let Some(sess) = s.udp_srv.get(&id) else { return };
                    if sess.addr[d] != Some(from) {
                        return;
                    }
                    let Some(to) = sess.addr[1 - d] else { return };
                    let (src, dst) = if dir == tu::DIR_REQUESTER { (sess.requester, sess.target) } else { (sess.target, sess.requester) };
                    match Self::charge(&mut s, src, dst, payload.len() as u64) {
                        Ok(()) => to,
                        Err(Some((who, detail))) => {
                            drop(s);
                            self.event("transit.denied", Some(who), "limit", Some(detail));
                            return;
                        }
                        Err(None) => return,
                    }
                };
                // 用接收方那一侧的钥匙重签再转出。
                let out = tu::encode(&tu::SessionKey { id, key: key_out }, tu::DATA, dir, payload);
                let _ = sock.try_send_to(&out, to);
                return;
            }
        }
        // 端点。
        let ep = {
            let s = self.lock();
            s.udp_ep_ids.get(&id).and_then(|k| s.udp_ep.get(k).map(|e| (*k, e.key.key, e.dir, e.relay, e.candidates.contains(&from))))
        };
        let Some(((via, peer), key, my_dir, relay, from_candidate)) = ep else { return };
        let Some(payload) = tu::verify(&key, pkt) else { return };
        match kind {
            // 确认只认转接节点公布的地址发来的。
            tu::BIND_ACK if dir == my_dir && from_candidate => {
                let mut s = self.lock();
                let Some(e) = s.udp_ep.get_mut(&(via, peer)).filter(|e| e.key.id == id) else { return };
                let first = e.relay.is_none();
                e.relay = Some(from);
                e.last_ack = Some(Instant::now());
                if first {
                    s.udp_ready.push((via, peer));
                    drop(s);
                    self.ready_notify.notify_waiters();
                    self.event("transit.udp.ready", Some(peer), "established", Some(format!("经 {} 的 UDP {from}", via.short())));
                }
            }
            // 另一侧发来、经转接节点重签转出的数据：方向与本端相反。
            tu::DATA if dir != my_dir && relay == Some(from) => {
                let ok = {
                    let s = self.lock();
                    s.members.contains(&via) && s.members.contains(&peer)
                };
                if ok {
                    let _ = self.inbound_tx.try_send((transit_udp_addr(via, peer), payload.to_vec()));
                }
            }
            _ => {}
        }
    }

    /// 端点：经 `via` 的 UDP 数据面发给 `peer`。会话未就绪时返回 `false`。
    fn send_udp(&self, via: NodeId, peer: NodeId, payload: &[u8]) -> bool {
        let Some(sock) = self.sock.get() else { return false };
        let (key, dir, to) = {
            let s = self.lock();
            let Some(e) = s.udp_ep.get(&(via, peer)) else { return false };
            let Some(to) = e.relay else { return false };
            (e.key, e.dir, to)
        };
        let pkt = tu::encode(&key, tu::DATA, dir, payload);
        // 发送缓冲满时丢包（与 UDP 相同，由端到端 QUIC 重传）。
        let _ = sock.try_send_to(&pkt, to);
        // 小包双发：按键、终端输出、确认帧这类小包发两份，丢一份不用等重传（接收端 QUIC 按包号去重）。
        // 大包不重复，批量传输的带宽开销可以忽略。
        if payload.len() <= udp_dup_max() {
            let _ = sock.try_send_to(&pkt, to);
        }
        true
    }

    /// 本机是发起方/目标：经 `via` 发给 `peer`。
    fn send_via(&self, via: NodeId, peer: NodeId, payload: &[u8]) -> bool {
        let s = self.lock();
        match s.links.get(&via) {
            Some(link) => {
                let _ = link.try_send(Frame { kind: FORWARD, peer, payload: payload.to_vec() });
                true
            }
            None => false,
        }
    }

    /// 在一条转接连接上收发帧，直到连接断开。`initiator` 为真时先发 HELLO。
    pub async fn run_link(self, conn: Connection, remote: NodeId, initiator: bool) {
        let streams = if initiator { conn.open_bi().await } else { conn.accept_bi().await };
        let Ok((mut send, mut recv)) = streams else { return };
        let (tx, mut rx) = mpsc::channel::<Frame>(LINK_QUEUE);
        let offers = {
            let mut s = self.lock();
            s.links.insert(remote, tx.clone());
            // R183：本机是转接节点时，补发对方参与的 UDP 会话参数（授权时它可能还没连上来）。
            Self::offers_for(&s, remote)
        };
        if initiator {
            let _ = tx.try_send(Frame { kind: HELLO, peer: remote, payload: Vec::new() });
        }
        for f in offers {
            let _ = tx.try_send(f);
        }
        let writer = async {
            while let Some(f) = rx.recv().await {
                let mut buf = Vec::with_capacity(35 + f.payload.len());
                buf.extend_from_slice(&((33 + f.payload.len()) as u16).to_be_bytes());
                buf.push(f.kind);
                buf.extend_from_slice(&f.peer.0);
                buf.extend_from_slice(&f.payload);
                if send.write_all(&buf).await.is_err() {
                    break;
                }
            }
        };
        let reader = async {
            loop {
                let mut len = [0u8; 2];
                if recv.read_exact(&mut len).await.is_err() {
                    break;
                }
                let len = u16::from_be_bytes(len) as usize;
                if len < 33 {
                    break;
                }
                let mut buf = vec![0u8; len];
                if recv.read_exact(&mut buf).await.is_err() {
                    break;
                }
                let kind = buf[0];
                let mut peer = [0u8; 32];
                peer.copy_from_slice(&buf[1..33]);
                let peer = NodeId(peer);
                let payload = buf.split_off(33);
                match kind {
                    FORWARD => self.forward(remote, peer, payload),
                    DELIVER => {
                        // 只接受名册成员转来、源也是名册成员的包。
                        let ok = {
                            let s = self.lock();
                            s.members.contains(&remote) && s.members.contains(&peer)
                        };
                        if ok {
                            let _ = self.inbound_tx.try_send((transit_addr(remote, peer), payload));
                        }
                    }
                    UDP_OFFER => {
                        if let Some(offer) = tu::decode_offer(&payload) {
                            self.on_offer(remote, peer, offer);
                        }
                    }
                    _ => {}
                }
            }
        };
        tokio::select! {
            _ = writer => {}
            _ = reader => {}
        }
        let mut s = self.lock();
        if s.links.get(&remote).is_some_and(|l| l.same_channel(&tx)) {
            s.links.remove(&remote);
            // 经它的 UDP 会话随控制连接一起结束（重连后转接节点会重新下发）。
            s.udp_ep.retain(|(v, _), _| *v != remote);
            s.udp_parked.retain(|(v, _), _| *v != remote);
            let ep: HashSet<(NodeId, NodeId)> = s.udp_ep.keys().copied().collect();
            s.udp_ep_ids.retain(|_, k| ep.contains(k));
        }
        drop(s);
        conn.close(0u32.into(), b"transit link closed");
    }
}

impl Default for Transit {
    fn default() -> Self {
        Self::new()
    }
}

impl CustomTransport for Transit {
    fn bind(&self) -> io::Result<Box<dyn CustomEndpoint>> {
        let rx = self.inbound_rx.lock().unwrap_or_else(|e| e.into_inner()).take();
        let rx = rx.ok_or_else(|| io::Error::other("转接传输只能绑定一次"))?;
        Ok(Box::new(TransitEndpoint { transit: self.clone(), rx, addrs: n0_watcher::Watchable::new(Vec::new()) }))
    }
}

struct TransitEndpoint {
    transit: Transit,
    rx: mpsc::Receiver<(CustomAddr, Vec<u8>)>,
    addrs: n0_watcher::Watchable<Vec<CustomAddr>>,
}

impl std::fmt::Debug for TransitEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TransitEndpoint")
    }
}

impl CustomEndpoint for TransitEndpoint {
    fn watch_local_addrs(&self) -> n0_watcher::Direct<Vec<CustomAddr>> {
        self.addrs.watch()
    }

    fn create_sender(&self) -> Arc<dyn CustomSender> {
        Arc::new(TransitSender { transit: self.transit.clone() })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context,
        bufs: &mut [io::IoSliceMut<'_>],
        metas: &mut [noq_udp::RecvMeta],
        recv_infos: &mut [RecvInfo],
    ) -> Poll<io::Result<usize>> {
        let mut count = 0;
        while count < bufs.len() {
            let item = if count == 0 {
                match self.rx.poll_recv(cx) {
                    Poll::Ready(Some(item)) => item,
                    Poll::Ready(None) => return Poll::Ready(Err(io::Error::other("转接通道已关闭"))),
                    Poll::Pending => return Poll::Pending,
                }
            } else {
                match self.rx.try_recv() {
                    Ok(item) => item,
                    Err(_) => break,
                }
            };
            let (from, data) = item;
            if bufs[count].len() < data.len() {
                continue;
            }
            bufs[count][..data.len()].copy_from_slice(&data);
            metas[count].len = data.len();
            metas[count].stride = data.len();
            recv_infos[count] = RecvInfo::new(from, None);
            count += 1;
        }
        if count == 0 {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        Poll::Ready(Ok(count))
    }
}

#[derive(Debug)]
struct TransitSender {
    transit: Transit,
}

impl CustomSender for TransitSender {
    fn is_valid_send_addr(&self, addr: &CustomAddr) -> bool {
        matches!(addr.id(), NEXUS_TRANSIT_TRANSPORT_ID | NEXUS_UDP_TRANSIT_TRANSPORT_ID)
    }

    fn poll_send(&self, _cx: &mut Context, dst: &CustomAddr, _src: Option<&CustomAddr>, transmit: &Transmit<'_>) -> Poll<io::Result<()>> {
        let Some((via, peer)) = parse_transit_addr(dst) else {
            return Poll::Ready(Err(io::Error::other("不是转接地址")));
        };
        let seg = transmit.segment_size.unwrap_or(transmit.contents.len()).max(1);
        if dst.id() == NEXUS_UDP_TRANSIT_TRANSPORT_ID {
            for chunk in transmit.contents.chunks(seg) {
                if chunk.len() + tu::HEADER > 65_507 {
                    continue;
                }
                if !self.transit.send_udp(via, peer, chunk) {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "经转接节点的 UDP 会话还没就绪")));
                }
            }
            return Poll::Ready(Ok(()));
        }
        for chunk in transmit.contents.chunks(seg) {
            if chunk.len() > MAX_PACKET {
                continue;
            }
            if !self.transit.send_via(via, peer, chunk) {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::NotConnected, "没有到转接节点的连接")));
            }
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod r296_tests {
    // covers: R296 F296-2, F296-3
    use super::*;

    #[test]
    fn r296_soft_cap_queues_instead_of_denied_storm() {
        let t = Transit::new();
        let members = [NodeId([1; 32]), NodeId([2; 32]), NodeId([3; 32]), NodeId([4; 32]), NodeId([5; 32])];
        t.set_members(&members);
        t.serve(true, TransitLimits { max_connections: 1, max_bandwidth: 0, max_bytes: 0, max_duration_ms: 0 });
        // First grant consumes the single slot.
        t.authorize(members[0], members[1], Duration::from_secs(60)).unwrap();
        // Next request is queued (WouldBlock), not a denied event.
        let err = t.authorize(members[0], members[2], Duration::from_secs(60)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        let status = t.queue_status();
        assert_eq!(status.queued, 1);
        assert!(status.soft_limit_reached);
        let events = t.take_events();
        assert!(events.iter().any(|e| e.kind == "transit.queued"), "{events:?}");
        assert!(events.iter().all(|e| e.kind != "transit.denied"), "排队不得产生 denied 风暴：{events:?}");
        // Queue capacity is bounded: fill to 4 then next distinct request is a real denial.
        for target in [members[3], members[4]] {
            let _ = t.authorize(members[2], target, Duration::from_secs(60));
        }
        // Duplicate queued request keeps position and does not grow queue.
        let before = t.queue_status().queued;
        let _ = t.authorize(members[0], members[2], Duration::from_secs(60));
        assert_eq!(t.queue_status().queued, before);
        // Turning serving off clears queue and grants.
        t.serve(false, TransitLimits::default());
        assert_eq!(t.queue_status().queued, 0);
        assert!(!t.queue_status().soft_limit_reached);
    }

    #[test]
    fn r296_release_peer_clears_pending_udp_want() {
        let t = Transit::new();
        let via = NodeId([1; 32]);
        let peer = NodeId([2; 32]);
        t.want_udp(via, peer);
        assert!(t.lock().udp_want.contains(&(via, peer)));
        t.release_peer(peer);
        assert!(!t.lock().udp_want.contains(&(via, peer)));
        assert!(t.lock().udp_ep.is_empty());
    }
}

