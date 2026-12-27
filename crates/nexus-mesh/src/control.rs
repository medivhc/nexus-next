//! 零信任 OSPF LSA 控制面同步与拓扑收敛引擎（R405 / F405-1, F405-2, F405-3）。
//!
//! - 经由 `FrameType::Control` 承载 `postcard` 编码的 `ControlEnvelope`；
//! - 严格校验 `LinkStateDb` 授权成员表；`NodeRole::Leaf` 节点不对外泛洪 LSA、不承担中转；
//! - 每次拓扑变化即刻重算并原子发布最新 `Arc<RoutingTable>`，支持多跳秒级（`< 1s`）故障收敛。

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use nexus_mesh_core::frame::FrameType;
use nexus_mesh_core::ipam::{
    MagicDnsTable, NodeAddress, VirtualIpAllocator, VirtualIpv4, VirtualIpv6,
};
use nexus_mesh_core::ospf::{
    LinkStateAdvertisement, LinkStateDb, NeighborLink, RoutingTable, SubnetAnnouncement,
};
use nexus_mesh_core::types::{NetworkId, NodeId, NodeRole};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::engine::{now_ms, MultiTransportPeer};

const LSA_SIGN_DOMAIN: &[u8] = b"nexus/ospf-lsa/v1\0";
/// 防止恶意节点通过极大 `seq`（如 `u64::MAX`）永久毒化路由表。
pub const MAX_LSA_SEQ_JUMP: u64 = 1_024;

/// 快照重建去抖窗口（issue #389）：到达事件在窗口内合并为一次全量重算，
/// 避免每次 LSA 到达都触发 O(N·Dijkstra) 的 IPAM/DNS/路由全量重算导致控制面抖动。
pub const REBUILD_DEBOUNCE_MS: u64 = 150;

/// 计算待签名的规范化 LSA 字节串。
fn lsa_signable_bytes(lsa: &LinkStateAdvertisement) -> Option<Vec<u8>> {
    let encoded = postcard::to_allocvec(lsa).ok()?;
    let mut out = Vec::with_capacity(LSA_SIGN_DOMAIN.len() + encoded.len());
    out.extend_from_slice(LSA_SIGN_DOMAIN);
    out.extend_from_slice(&encoded);
    Some(out)
}

/// 用来源节点的 Ed25519 私钥种子签署 LSA。
pub fn sign_lsa(
    node_seed: &[u8; 32],
    lsa: &LinkStateAdvertisement,
) -> Option<([u8; 32], [u8; 32])> {
    let sk = SigningKey::from_bytes(node_seed);
    if NodeId(sk.verifying_key().to_bytes()) != lsa.origin {
        return None;
    }
    let msg = lsa_signable_bytes(lsa)?;
    let sig = sk.sign(&msg).to_bytes();
    let mut lo = [0u8; 32];
    let mut hi = [0u8; 32];
    lo.copy_from_slice(&sig[..32]);
    hi.copy_from_slice(&sig[32..]);
    Some((lo, hi))
}

/// 校验 LSA 的 Ed25519 签名（公钥即 `lsa.origin.0`）。
pub fn verify_lsa_signature(
    lsa: &LinkStateAdvertisement,
    sig_lo: &[u8; 32],
    sig_hi: &[u8; 32],
) -> bool {
    let Ok(vk) = VerifyingKey::from_bytes(&lsa.origin.0) else {
        return false;
    };
    let mut sig_bytes = [0u8; 64];
    sig_bytes[..32].copy_from_slice(sig_lo);
    sig_bytes[32..].copy_from_slice(sig_hi);
    let sig = Signature::from_bytes(&sig_bytes);
    let Some(msg) = lsa_signable_bytes(lsa) else {
        return false;
    };
    vk.verify(&msg, &sig).is_ok()
}

/// 校验 LSA 序号跳变是否安全（拒绝 `seq == 0` 或相对上次已接受序号跳变超过 `MAX_LSA_SEQ_JUMP`）。
pub fn check_lsa_seq_safe(last_seq: Option<u64>, incoming_seq: u64) -> bool {
    if incoming_seq == 0 {
        return false;
    }
    match last_seq {
        Some(prev) => incoming_seq > prev && incoming_seq.saturating_sub(prev) <= MAX_LSA_SEQ_JUMP,
        None => incoming_seq <= MAX_LSA_SEQ_JUMP,
    }
}

/// 控制面报文封装（走端到端加密 `FrameType::Control`）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ControlEnvelope {
    /// 链路状态通告（OSPF LSA；仅在 `from_peer == lsa.origin` 的单跳受信任场景下接受）。
    Lsa(LinkStateAdvertisement),
    /// 经来源节点 Ed25519 签名的零信任 OSPF LSA（可安全多跳泛洪并防伪造/防投毒）。
    SignedLsa {
        lsa: LinkStateAdvertisement,
        sig_lo: [u8; 32],
        sig_hi: [u8; 32],
    },
    /// 向新接入邻居请求其已知全量 LSA 摘要。
    SyncRequest,
    /// 由 `public_backbone` 节点在加密控制面内向已建连对等端通告观测到的公网反射 UDP 端点（R403 NAT 打洞）。
    PeerEndpoint {
        peer: NodeId,
        addr: std::net::SocketAddr,
    },
}

impl ControlEnvelope {
    pub fn encode(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    pub fn decode(raw: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(raw)
    }
}

/// 节点运行态拓扑快照（供 L3 路由器与多跳转发器无锁/低争用读取）。
#[derive(Debug, Clone)]
pub struct TopologySnapshot {
    pub routing: Arc<RoutingTable>,
    pub ipam: Arc<VirtualIpAllocator>,
    pub dns: Arc<MagicDnsTable>,
}

type StaticOverrideMap = BTreeMap<NodeId, (Option<VirtualIpv4>, Option<VirtualIpv6>)>;

/// 零信任 OSPF 拓扑控制面节点（`Send + Sync`）。
pub struct OspfControlPlane {
    local_id: NodeId,
    local_seed: Option<[u8; 32]>,
    role: NodeRole,
    public_backbone: bool,
    network_id: NetworkId,
    seq: RwLock<u64>,
    lsdb: RwLock<LinkStateDb>,
    last_lsa_seq: RwLock<HashMap<NodeId, u64>>,
    local_neighbors: RwLock<Vec<NeighborLink>>,
    local_subnets: RwLock<Vec<SubnetAnnouncement>>,
    peers: RwLock<HashMap<NodeId, Arc<MultiTransportPeer>>>,
    device_names: RwLock<BTreeMap<NodeId, String>>,
    static_overrides: RwLock<StaticOverrideMap>,
    snapshot: RwLock<TopologySnapshot>,
    // 快照重建去抖状态（issue #389）：dirty 标记 + 窗口截止时间 + 已重建次数（观测用）。
    rebuild_dirty: AtomicBool,
    rebuild_due_at_ms: AtomicU64,
    rebuild_count: AtomicU64,
}

impl OspfControlPlane {
    pub fn new(
        local_id: NodeId,
        role: NodeRole,
        public_backbone: bool,
        network_id: NetworkId,
        authorized_members: Vec<NodeId>,
    ) -> io::Result<Self> {
        let lsdb = LinkStateDb::new(local_id, authorized_members.iter().copied());
        let routing = Arc::new(lsdb.compute_routing_table());
        let ipam = Arc::new(
            VirtualIpAllocator::assign_all(network_id, &authorized_members, &BTreeMap::new())
                .map_err(|e| io::Error::other(format!("ipam init: {e:?}")))?,
        );
        let dns = Arc::new(MagicDnsTable::new());
        let snapshot = TopologySnapshot { routing, ipam, dns };
        Ok(Self {
            local_id,
            local_seed: None,
            role,
            public_backbone,
            network_id,
            seq: RwLock::new(0),
            lsdb: RwLock::new(lsdb),
            last_lsa_seq: RwLock::new(HashMap::new()),
            local_neighbors: RwLock::new(Vec::new()),
            local_subnets: RwLock::new(Vec::new()),
            peers: RwLock::new(HashMap::new()),
            device_names: RwLock::new(BTreeMap::new()),
            static_overrides: RwLock::new(BTreeMap::new()),
            snapshot: RwLock::new(snapshot),
            rebuild_dirty: AtomicBool::new(false),
            rebuild_due_at_ms: AtomicU64::new(0),
            rebuild_count: AtomicU64::new(0),
        })
    }

    /// 配置本机 Ed25519 私钥种子以签署外发 `SignedLsa`（支持零信任多跳泛洪）。
    pub fn with_signing_seed(mut self, seed: [u8; 32]) -> Self {
        self.local_seed = Some(seed);
        self
    }

    pub fn local_id(&self) -> NodeId {
        self.local_id
    }

    pub fn role(&self) -> NodeRole {
        self.role
    }

    pub async fn snapshot(&self) -> TopologySnapshot {
        // 读路径兜底：去抖窗口已到期且仍有待处理变更时，先重算再返回（issue #389）。
        if self.rebuild_dirty.load(Ordering::SeqCst)
            && now_ms() >= self.rebuild_due_at_ms.load(Ordering::SeqCst)
        {
            self.flush_rebuild().await;
        }
        self.snapshot.read().await.clone()
    }

    /// 已执行的全量快照重建次数（观测去抖效果用）。
    pub async fn rebuild_count(&self) -> u64 {
        self.rebuild_count.load(Ordering::SeqCst)
    }

    /// 标记快照待重建：150ms 窗口内的到达事件合并为一次重算（issue #389）。
    ///
    /// - 窗口由首个进入的到达事件设定，后续事件只合并、不推迟截止时间，保证延迟有界；
    /// - 窗口到期后的新到达事件触发立即重算兜底（无读者时也能最终收敛）；
    /// - 原子发布语义不变：重算完成后一次性写入 `snapshot`。
    async fn schedule_rebuild(&self) {
        let now = now_ms();
        let first = self
            .rebuild_dirty
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok();
        if first {
            self.rebuild_due_at_ms
                .store(now.saturating_add(REBUILD_DEBOUNCE_MS), Ordering::SeqCst);
        } else if now >= self.rebuild_due_at_ms.load(Ordering::SeqCst) {
            self.flush_rebuild().await;
        }
    }

    /// 立即重建（关闭 / flush / 窗口到期场景）：不丢尾，确保最终一致（issue #389）。
    pub async fn flush_rebuild(&self) {
        if self.rebuild_dirty.swap(false, Ordering::SeqCst) {
            self.rebuild_snapshot().await;
        }
    }

    pub async fn register_peer_transport(&self, peer_id: NodeId, peer: Arc<MultiTransportPeer>) {
        self.peers.write().await.insert(peer_id, peer);
    }

    pub async fn register_device_name(&self, node_id: NodeId, name: String) {
        self.device_names.write().await.insert(node_id, name);
        self.schedule_rebuild().await;
    }

    /// 更新本机邻接链路或子网宣告，递增 LSA 序号并广播给所有直连邻居。
    pub async fn publish_local_state(
        &self,
        neighbors: Vec<NeighborLink>,
        proxy_subnets: Vec<SubnetAnnouncement>,
    ) -> io::Result<LinkStateAdvertisement> {
        *self.local_neighbors.write().await = neighbors.clone();
        *self.local_subnets.write().await = proxy_subnets.clone();

        let next_seq = {
            let mut s = self.seq.write().await;
            *s += 1;
            *s
        };
        let lsa = LinkStateAdvertisement {
            origin: self.local_id,
            seq: next_seq,
            role: self.role,
            public_backbone: self.public_backbone,
            neighbors,
            proxy_subnets,
        };
        let _ = self.lsdb.write().await.apply_lsa(lsa.clone());
        self.last_lsa_seq.write().await.insert(lsa.origin, lsa.seq);
        self.schedule_rebuild().await;

        // 将本机 LSA 发给直连邻居（若配置签名种子则发送 SignedLsa，支持安全多跳泛洪）。
        if let Some(ref seed) = self.local_seed {
            if let Some((sig_lo, sig_hi)) = sign_lsa(seed, &lsa) {
                let env = ControlEnvelope::SignedLsa {
                    lsa: lsa.clone(),
                    sig_lo,
                    sig_hi,
                };
                self.flood_envelope(&env, lsa.origin, None).await;
                return Ok(lsa);
            }
        }
        self.flood_lsa(&lsa, None).await;
        Ok(lsa)
    }

    /// 吸收来自邻居 `from_peer` 的控制面报文；若为新 Router LSA 则继续向下游邻居泛洪并即时重算路由表。
    pub async fn on_control_payload(&self, from_peer: NodeId, raw: &[u8]) -> io::Result<bool> {
        let env = ControlEnvelope::decode(raw).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("control decode: {e}"))
        })?;
        match env {
            ControlEnvelope::SignedLsa {
                lsa,
                sig_lo,
                sig_hi,
            } => {
                if !verify_lsa_signature(&lsa, &sig_lo, &sig_hi) {
                    return Ok(false);
                }
                let last_seq = self.last_lsa_seq.read().await.get(&lsa.origin).copied();
                if !check_lsa_seq_safe(last_seq, lsa.seq) {
                    return Ok(false);
                }
                let should_flood = self.lsdb.write().await.apply_lsa(lsa.clone());
                if should_flood {
                    self.last_lsa_seq.write().await.insert(lsa.origin, lsa.seq);
                }
                self.schedule_rebuild().await;
                if should_flood && self.role == NodeRole::Router {
                    let env_bytes = ControlEnvelope::SignedLsa {
                        lsa: lsa.clone(),
                        sig_lo,
                        sig_hi,
                    };
                    self.flood_envelope(&env_bytes, lsa.origin, Some(from_peer))
                        .await;
                }
                Ok(should_flood)
            }
            ControlEnvelope::Lsa(lsa) => {
                // 未签名 LSA 仅允许单跳来源自报（lsa.origin == from_peer），防止任意 peer 伪造其他节点 origin。
                let last_seq = self.last_lsa_seq.read().await.get(&lsa.origin).copied();
                if lsa.origin != from_peer || !check_lsa_seq_safe(last_seq, lsa.seq) {
                    return Ok(false);
                }
                let should_flood = self.lsdb.write().await.apply_lsa(lsa.clone());
                if should_flood {
                    self.last_lsa_seq.write().await.insert(lsa.origin, lsa.seq);
                }
                self.schedule_rebuild().await;
                if should_flood && self.role == NodeRole::Router {
                    self.flood_lsa(&lsa, Some(from_peer)).await;
                }
                Ok(should_flood)
            }
            ControlEnvelope::SyncRequest => {
                let lsa = LinkStateAdvertisement {
                    origin: self.local_id,
                    seq: *self.seq.read().await,
                    role: self.role,
                    public_backbone: self.public_backbone,
                    neighbors: self.local_neighbors.read().await.clone(),
                    proxy_subnets: self.local_subnets.read().await.clone(),
                };
                if lsa.seq > 0 {
                    if let Some(peer) = self.peers.read().await.get(&from_peer).cloned() {
                        if let Ok(bytes) = ControlEnvelope::Lsa(lsa).encode() {
                            let _ = peer
                                .send_encrypted(FrameType::Control, 0, None, &bytes)
                                .await;
                        }
                    }
                }
                Ok(false)
            }
            ControlEnvelope::PeerEndpoint { .. } => Ok(false),
        }
    }

    async fn flood_lsa(&self, lsa: &LinkStateAdvertisement, exclude: Option<NodeId>) {
        self.flood_envelope(&ControlEnvelope::Lsa(lsa.clone()), lsa.origin, exclude)
            .await;
    }

    async fn flood_envelope(&self, env: &ControlEnvelope, origin: NodeId, exclude: Option<NodeId>) {
        let Ok(bytes) = env.encode() else {
            return;
        };
        let targets: Vec<(NodeId, Arc<MultiTransportPeer>)> = self
            .peers
            .read()
            .await
            .iter()
            .filter(|(&id, _)| Some(id) != exclude && id != origin)
            .map(|(&id, p)| (id, Arc::clone(p)))
            .collect();
        for (_id, peer) in targets {
            let _ = peer
                .send_encrypted(FrameType::Control, 0, None, &bytes)
                .await;
        }
    }

    async fn rebuild_snapshot(&self) {
        self.rebuild_count.fetch_add(1, Ordering::SeqCst);
        let routing = Arc::new(self.lsdb.read().await.compute_routing_table());
        let names = self.device_names.read().await.clone();
        let overrides = self.static_overrides.read().await.clone();
        let existing_ipam = Arc::clone(&self.snapshot.read().await.ipam);

        let mut all_nodes: Vec<NodeId> = names.keys().copied().collect();
        all_nodes.push(self.local_id);
        for &k in routing.routes.keys() {
            all_nodes.push(k);
        }
        all_nodes.sort();
        all_nodes.dedup();

        let ipam = VirtualIpAllocator::assign_all(self.network_id, &all_nodes, &overrides)
            .map(Arc::new)
            .unwrap_or(existing_ipam);

        let mut dns = MagicDnsTable::new();
        for (node_id, dev_name) in &names {
            if let Some(addr) = ipam.get(node_id) {
                dns.register_device(dev_name, addr);
            }
        }
        *self.snapshot.write().await = TopologySnapshot {
            routing,
            ipam,
            dns: Arc::new(dns),
        };
    }

    pub async fn local_address(&self) -> Option<NodeAddress> {
        self.snapshot.read().await.ipam.get(&self.local_id)
    }
}

#[cfg(test)]
mod rebuild_debounce_tests {
    use super::*;

    fn nid(b: u8) -> NodeId {
        let mut id = [0u8; 32];
        id[0] = b;
        NodeId(id)
    }

    fn net() -> NetworkId {
        NetworkId([9u8; 32])
    }

    fn up_neighbor(peer: NodeId) -> NeighborLink {
        NeighborLink {
            peer,
            rtt_ms: 5.0,
            loss_rate: 0.0,
            metered: false,
            up: true,
        }
    }

    async fn new_cp(local: u8, member: u8) -> OspfControlPlane {
        OspfControlPlane::new(
            nid(local),
            NodeRole::Router,
            false,
            net(),
            vec![nid(local), nid(member)],
        )
        .expect("cp")
    }

    /// 快速连续到达只合并为一次全量重建（issue #389）。
    #[tokio::test]
    async fn rapid_lsas_merge_into_single_rebuild() {
        let cp = new_cp(0x31, 0x32).await;
        assert_eq!(cp.rebuild_count().await, 0);

        // 窗口内连续 5 次发布：只标记，不重算
        for _ in 0..5 {
            cp.publish_local_state(vec![up_neighbor(nid(0x32))], Vec::new())
                .await
                .expect("publish");
        }
        assert_eq!(
            cp.rebuild_count().await,
            0,
            "去抖窗口内不应触发全量重算"
        );

        // flush 后收敛为一次重算，且快照反映最终状态
        cp.flush_rebuild().await;
        assert_eq!(cp.rebuild_count().await, 1, "窗口内 5 次到达只重建一次");

        let snap = cp.snapshot().await;
        assert!(snap.routing.routes.contains_key(&nid(0x32)), "flush 后快照最终一致");
        // 无待处理变更时 flush 不再追加重建
        cp.flush_rebuild().await;
        assert_eq!(cp.rebuild_count().await, 1);
    }

    /// 窗口到期后读路径兜底重建；flush 不丢尾（issue #389）。
    #[tokio::test]
    async fn overdue_window_flushes_on_snapshot_read() {
        let cp = new_cp(0x41, 0x42).await;
        cp.publish_local_state(vec![up_neighbor(nid(0x42))], Vec::new())
            .await
            .expect("publish");
        // 等待去抖窗口（150ms）+ 余量后，snapshot() 应触发兜底重算
        tokio::time::sleep(std::time::Duration::from_millis(
            REBUILD_DEBOUNCE_MS + 100,
        ))
        .await;
        let snap = cp.snapshot().await;
        assert!(snap.routing.routes.contains_key(&nid(0x42)));
        assert_eq!(cp.rebuild_count().await, 1, "到期后读路径触发一次兜底重建");
    }

    /// 窗口到期后的新到达事件触发立即重算兜底（无读者也能收敛）。
    #[tokio::test]
    async fn arrival_after_window_rebuilds_immediately() {
        let cp = new_cp(0x51, 0x52).await;
        cp.publish_local_state(vec![up_neighbor(nid(0x52))], Vec::new())
            .await
            .expect("publish");
        tokio::time::sleep(std::time::Duration::from_millis(
            REBUILD_DEBOUNCE_MS + 100,
        ))
        .await;
        cp.publish_local_state(vec![up_neighbor(nid(0x52))], Vec::new())
            .await
            .expect("publish");
        assert_eq!(
            cp.rebuild_count().await,
            1,
            "窗口到期后的到达事件应立即重算"
        );
    }

    /// 去抖不改变原子发布语义：flush 后快照整体替换（routing 与本地状态一致）。
    #[tokio::test]
    async fn flush_reflects_latest_local_state_atomically() {
        let cp = new_cp(0x61, 0x62).await;
        let lsa = cp
            .publish_local_state(vec![up_neighbor(nid(0x62))], Vec::new())
            .await
            .expect("publish");
        assert!(lsa.seq > 0);
        cp.flush_rebuild().await;
        let snap = cp.snapshot().await;
        assert!(snap.routing.routes.contains_key(&nid(0x62)));
        // 本机不在路由表 routes 中（本地节点本身），但 IPAM 应能解析本机地址
        assert!(snap.ipam.get(&cp.local_id()).is_some());
    }
}
