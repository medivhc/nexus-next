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
use iroh::NEXUS_TRANSIT_TRANSPORT_ID;
use iroh_base::CustomAddr;
use nexus_core_proto::connectivity::TransitLimits;
use nexus_core_proto::NodeId;
use nexus_fabric::{FabricEvent, TransitRuntime};
use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

pub const TRANSIT_ALPN: &[u8] = b"nexus/transit/1";
const FORWARD: u8 = 0;
const DELIVER: u8 = 1;
const HELLO: u8 = 2;
/// 每条转接连接的发送队列：满了就丢包（与 UDP 相同，由 QUIC 自己重传）。
const LINK_QUEUE: usize = 512;
const INBOUND_QUEUE: usize = 1024;
const MAX_PACKET: usize = 65_535 - 33;

/// 转接地址：经 `via`，对端 `peer`。
pub fn transit_addr(via: NodeId, peer: NodeId) -> CustomAddr {
    let mut data = [0u8; 64];
    data[..32].copy_from_slice(&via.0);
    data[32..].copy_from_slice(&peer.0);
    CustomAddr::from_parts(NEXUS_TRANSIT_TRANSPORT_ID, &data)
}

/// 解出转接地址里的 (经, 对端)。
pub fn parse_transit_addr(addr: &CustomAddr) -> Option<(NodeId, NodeId)> {
    if addr.id() != NEXUS_TRANSIT_TRANSPORT_ID || addr.data().len() != 64 {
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
}

#[derive(Default)]
struct State {
    me: Option<NodeId>,
    members: HashSet<NodeId>,
    links: HashMap<NodeId, mpsc::Sender<Frame>>,
    serve: ServeState,
    events: Vec<FabricEvent>,
}

type InboundRx = mpsc::Receiver<(CustomAddr, Vec<u8>)>;

/// 转接的共享状态，传输层和自定义传输共用。
#[derive(Clone)]
pub struct Transit {
    state: Arc<Mutex<State>>,
    inbound_tx: mpsc::Sender<(CustomAddr, Vec<u8>)>,
    inbound_rx: Arc<Mutex<Option<InboundRx>>>,
}

impl std::fmt::Debug for Transit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Transit")
    }
}

impl Transit {
    pub fn new() -> Self {
        let (inbound_tx, inbound_rx) = mpsc::channel(INBOUND_QUEUE);
        Self { state: Arc::default(), inbound_tx, inbound_rx: Arc::new(Mutex::new(Some(inbound_rx))) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_me(&self, me: NodeId) {
        self.lock().me = Some(me);
    }

    pub fn set_members(&self, members: &[NodeId]) {
        let mut s = self.lock();
        s.members = members.iter().copied().collect();
        // 不再是成员的设备：撤销它们的转接。
        let members = s.members.clone();
        s.serve.grants.retain(|(a, c), _| members.contains(a) && members.contains(c));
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
        if !s.serve.grants.contains_key(&key) && limits.max_connections > 0 && s.serve.grants.len() >= limits.max_connections as usize {
            return deny(&mut s, format!("超过转接连接数上限 {}", limits.max_connections));
        }
        let mut ttl = ttl;
        if limits.max_duration_ms > 0 {
            ttl = ttl.min(Duration::from_millis(limits.max_duration_ms));
        }
        let entry = s.serve.grants.entry(key).or_insert(Grant { started: now, until: now, bytes: 0 });
        entry.until = now + ttl;
        Ok(())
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
        if !s.serve.on {
            return;
        }
        let now = Instant::now();
        let len = payload.len() as u64;
        let limits = s.serve.limits;
        let key = if s.serve.grants.contains_key(&(from, to)) { (from, to) } else { (to, from) };
        let Some(grant) = s.serve.grants.get_mut(&key) else { return };
        if grant.until <= now {
            return;
        }
        if limits.max_bytes > 0 && grant.bytes + len > limits.max_bytes {
            grant.until = now;
            let detail = Some(format!("超过单次转接流量上限 {} 字节", limits.max_bytes));
            drop(s);
            self.event("transit.denied", Some(key.0), "limit", detail);
            return;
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
                return;
            }
            *used += len;
        }
        if let Some(link) = s.links.get(&to) {
            let _ = link.try_send(Frame { kind: DELIVER, peer: from, payload });
        }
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
        self.lock().links.insert(remote, tx.clone());
        if initiator {
            let _ = tx.try_send(Frame { kind: HELLO, peer: remote, payload: Vec::new() });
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
        addr.id() == NEXUS_TRANSIT_TRANSPORT_ID
    }

    fn poll_send(&self, _cx: &mut Context, dst: &CustomAddr, _src: Option<&CustomAddr>, transmit: &Transmit<'_>) -> Poll<io::Result<()>> {
        let Some((via, peer)) = parse_transit_addr(dst) else {
            return Poll::Ready(Err(io::Error::other("不是转接地址")));
        };
        let seg = transmit.segment_size.unwrap_or(transmit.contents.len()).max(1);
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
