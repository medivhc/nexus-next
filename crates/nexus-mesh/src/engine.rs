//! 多传输会话引擎：统一链路抽象、`< 300 ms` 无感迁移与多跳转发（R401–R405）。

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use nexus_mesh_core::frame::{FrameHeader, FrameType, HopHeader};
use nexus_mesh_core::mobility::{LinkState, MigrationDecision, PathMobilityState};
use nexus_mesh_core::noise::{MeshSession, NoiseError};
use nexus_mesh_core::ospf::RoutingTable;
use nexus_mesh_core::types::{LinkId, NodeId, NodeShortId, TransportKind};
use tokio::sync::{mpsc, Mutex};

const SEND_TIMEOUT: Duration = Duration::from_millis(100);

/// 获取进程内严格单调递增的毫秒时间戳（不受系统墙上时钟跳变影响）。
pub fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}

/// 统一异步底层链路发送端（`Send + Sync`，屏蔽 UDP / QUIC / TCP+TLS / WSS / Relay 差异）。
#[derive(Clone)]
pub struct LinkHandle {
    pub id: LinkId,
    pub kind: TransportKind,
    pub metered: bool,
    tx: mpsc::Sender<Vec<u8>>,
}

impl LinkHandle {
    pub fn new(id: LinkId, kind: TransportKind, metered: bool, tx: mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            id,
            kind,
            metered,
            tx,
        }
    }

    pub async fn send_raw(&self, frame: Vec<u8>) -> io::Result<()> {
        tokio::time::timeout(SEND_TIMEOUT, self.tx.send(frame))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "transport link send timeout"))?
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "transport link closed"))
    }
}

/// 多传输对端会话桥：同一个 `MeshSession` 挂载多条物理链路，支持故障 `< 300ms` 无损迁移。
pub struct MultiTransportPeer {
    session: Mutex<MeshSession>,
    mobility: Mutex<PathMobilityState>,
    links: Mutex<HashMap<LinkId, LinkHandle>>,
}

impl MultiTransportPeer {
    pub fn new(session: MeshSession) -> Self {
        Self {
            session: Mutex::new(session),
            mobility: Mutex::new(PathMobilityState::new()),
            links: Mutex::new(HashMap::new()),
        }
    }

    /// 挂载一条已验证或待验证的底层传输链路（Raw UDP / QUIC / TCP+TLS / WSS / Relay443）。
    pub async fn attach_link(&self, handle: LinkHandle, initial_rtt_ms: f32, verified: bool) {
        let t = now_ms();
        let mut st = LinkState::new(handle.id, handle.kind, handle.metered, t);
        st.rtt_ms = initial_rtt_ms;
        st.verified = verified;
        self.links.lock().await.insert(handle.id, handle);
        let mut mob = self.mobility.lock().await;
        mob.upsert_link(st);
        let _ = mob.evaluate(t);
    }

    /// 标记指定链路断开（例如切网/UDP 被封）并立即触发无滞回故障转移，返回迁移决策。
    pub async fn mark_link_down(&self, id: LinkId) -> MigrationDecision {
        let t = now_ms();
        self.links.lock().await.remove(&id);
        let mut mob = self.mobility.lock().await;
        mob.mark_link_down(id, t);
        mob.evaluate(t)
    }

    pub async fn active_link(&self) -> Option<LinkId> {
        self.mobility.lock().await.active_link()
    }

    /// 通过当前最优活跃链路发送端到端加密帧；若发送失败则自动故障转移到下一条健康链路并重发。
    pub async fn send_encrypted(
        &self,
        frame_type: FrameType,
        extra_flags: u8,
        hop: Option<HopHeader>,
        plaintext: &[u8],
    ) -> io::Result<LinkId> {
        let packet = self
            .session
            .lock()
            .await
            .seal_packet(frame_type, extra_flags, hop, plaintext)
            .map_err(|e| io::Error::other(format!("noise seal: {e:?}")))?;

        for _attempt in 0..4 {
            let active_id = {
                let mut mob = self.mobility.lock().await;
                let t = now_ms();
                let _ = mob.evaluate(t);
                mob.active_link()
            }
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "no viable mesh link"))?;

            let handle = self.links.lock().await.get(&active_id).cloned();
            let Some(handle) = handle else {
                self.mark_link_down(active_id).await;
                continue;
            };

            match handle.send_raw(packet.clone()).await {
                Ok(()) => return Ok(active_id),
                Err(_) => {
                    self.mark_link_down(active_id).await;
                }
            }
        }
        Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "all mesh transport links failed",
        ))
    }

    /// 接收来自任意合法链路（含 2s 排空窗口旧链路）的端到端加密帧并解密验签。
    pub async fn recv_encrypted(
        &self,
        from_link: LinkId,
        packet: &[u8],
    ) -> Result<(FrameHeader, Vec<u8>), NoiseError> {
        let t = now_ms();
        let accepted = self.mobility.lock().await.accept_inbound_from(from_link, t);
        if !accepted {
            return Err(NoiseError::DecryptFailed);
        }
        self.session.lock().await.open_packet(packet)
    }
}

/// 多跳路由器转发器（结合 OSPF `RoutingTable` 与 `HopHeader` TTL 递减，R405）。
pub struct MultiHopForwarder {
    local_id: NodeId,
    short_to_node: HashMap<NodeShortId, NodeId>,
    routing: RoutingTable,
    peers: HashMap<NodeId, Arc<MultiTransportPeer>>,
}

impl MultiHopForwarder {
    pub fn new(local_id: NodeId, routing: RoutingTable) -> Self {
        Self {
            local_id,
            short_to_node: HashMap::new(),
            routing,
            peers: HashMap::new(),
        }
    }

    pub fn register_peer(&mut self, node_id: NodeId, peer: Arc<MultiTransportPeer>) {
        self.short_to_node.insert(node_id.short_id(), node_id);
        self.peers.insert(node_id, peer);
    }

    pub fn register_destination(&mut self, node_id: NodeId) {
        self.short_to_node.insert(node_id.short_id(), node_id);
    }

    /// 处理一条带 `HopHeader` 的入站帧：
    /// - 若目的就是本机，返回 `Ok(Some(payload))` 交付上层；
    /// - 否则 TTL 减 1，查 OSPF 路由表转发给下一跳 `Router`，返回 `Ok(None)`；
    /// - TTL 归零或无路由则返回错误（防环路）。
    pub async fn handle_or_forward(
        &self,
        header: FrameHeader,
        payload: Vec<u8>,
    ) -> io::Result<Option<Vec<u8>>> {
        let Some(hop) = header.hop else {
            return Ok(Some(payload));
        };
        if hop.dst == self.local_id.short_id() {
            return Ok(Some(payload));
        }
        if hop.ttl <= 1 {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "hop TTL expired (loop prevented)",
            ));
        }
        let dst_node = self
            .short_to_node
            .get(&hop.dst)
            .copied()
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "unknown dst short_id"))?;
        let route = self
            .routing
            .next_hop_for(&dst_node)
            .ok_or_else(|| io::Error::new(io::ErrorKind::HostUnreachable, "no OSPF route"))?;
        let next_peer = self
            .peers
            .get(&route.next_hop)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "next hop peer missing"))?;

        let next_hop_hdr = HopHeader {
            ttl: hop.ttl - 1,
            dst: hop.dst,
        };
        next_peer
            .send_encrypted(header.frame_type, 0, Some(next_hop_hdr), &payload)
            .await?;
        Ok(None)
    }
}
