//! 零信任 OSPF LSA 控制面同步与拓扑收敛引擎（R405 / F405-1, F405-2, F405-3）。
//!
//! - 经由 `FrameType::Control` 承载 `postcard` 编码的 `ControlEnvelope`；
//! - 严格校验 `LinkStateDb` 授权成员表；`NodeRole::Leaf` 节点不对外泛洪 LSA、不承担中转；
//! - 每次拓扑变化即刻重算并原子发布最新 `Arc<RoutingTable>`，支持多跳秒级（`< 1s`）故障收敛。

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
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
use tokio::sync::{Mutex, RwLock};

use crate::engine::MultiTransportPeer;

const LSA_SIGN_DOMAIN: &[u8] = b"nexus/ospf-lsa/v1\0";
/// 防止恶意节点通过极大 `seq`（如 `u64::MAX`）永久毒化路由表。
pub const MAX_LSA_SEQ_JUMP: u64 = 1_024;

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

/// LSA 序号冷启动恢复步进：重启后从「持久化值 + 该步进」恢复，避免恰好复用上次尾号。
pub const LSA_SEQ_RESTART_STEP: u64 = 8;

#[derive(Debug, Serialize, Deserialize)]
struct LsaSeqPersist {
    last_seq: u64,
}

/// LSA 序号持久化存储（R413+ 冷启动，issue #385）。
///
/// 将本机最后发布的 LSA 序号写入数据目录；重启后从「持久化值 + `LSA_SEQ_RESTART_STEP`」
/// 恢复，避免序号从 1 重来而被全网 `check_lsa_seq_safe` 拒绝导致长时间不可达。
pub struct LsaSeqStore {
    path: PathBuf,
}

impl LsaSeqStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    /// 读取持久化的最后发布序号（无文件、损坏或为 0 时返回 `None`）。
    pub fn load(&self) -> Option<u64> {
        let raw = std::fs::read(&self.path).ok()?;
        let persist: LsaSeqPersist = serde_json::from_slice(&raw).ok()?;
        (persist.last_seq > 0).then_some(persist.last_seq)
    }

    /// 原子化保存（先写临时文件再 rename，避免崩溃留下半写文件）。
    pub fn save(&self, seq: u64) {
        let Ok(json) = serde_json::to_vec(&LsaSeqPersist { last_seq: seq }) else {
            return;
        };
        let tmp = self.path.with_extension("lsaseq.tmp");
        if std::fs::write(&tmp, &json).is_ok() {
            let _ = std::fs::rename(&tmp, &self.path);
        }
    }

    /// 重启恢复起点：持久化值 + 小步进（无持久化时返回 0，保持首次冷启动语义）。
    pub fn restore(&self) -> u64 {
        self.load()
            .map_or(0, |seq| seq.saturating_add(LSA_SEQ_RESTART_STEP))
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
    seq_store: Option<LsaSeqStore>,
    lsdb: RwLock<LinkStateDb>,
    last_lsa_seq: RwLock<HashMap<NodeId, u64>>,
    local_neighbors: RwLock<Vec<NeighborLink>>,
    local_subnets: RwLock<Vec<SubnetAnnouncement>>,
    peers: RwLock<HashMap<NodeId, Arc<MultiTransportPeer>>>,
    device_names: RwLock<BTreeMap<NodeId, String>>,
    static_overrides: RwLock<StaticOverrideMap>,
    snapshot: RwLock<TopologySnapshot>,
    topology_update: Mutex<()>,
    topology_dirty: AtomicBool,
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
            seq_store: None,
            lsdb: RwLock::new(lsdb),
            last_lsa_seq: RwLock::new(HashMap::new()),
            local_neighbors: RwLock::new(Vec::new()),
            local_subnets: RwLock::new(Vec::new()),
            peers: RwLock::new(HashMap::new()),
            device_names: RwLock::new(BTreeMap::new()),
            static_overrides: RwLock::new(BTreeMap::new()),
            snapshot: RwLock::new(snapshot),
            topology_update: Mutex::new(()),
            topology_dirty: AtomicBool::new(false),
        })
    }

    /// 配置本机 Ed25519 私钥种子以签署外发 `SignedLsa`（支持零信任多跳泛洪）。
    pub fn with_signing_seed(mut self, seed: [u8; 32]) -> Self {
        self.local_seed = Some(seed);
        self
    }

    /// 挂载 LSA 序号持久化文件并执行冷启动恢复（issue #385）：
    /// 存在持久化值时，本机序号从「持久化值 + `LSA_SEQ_RESTART_STEP`」起步，
    /// 保证重启后首个发布序号严格大于上次持久化值、不回退。
    pub async fn with_lsa_seq_store(mut self, path: PathBuf) -> Self {
        let store = LsaSeqStore::new(path);
        let restored = store.restore();
        if restored > 0 {
            *self.seq.write().await = restored;
        }
        self.seq_store = Some(store);
        self
    }

    /// 读取当前本机 LSA 序号（测试与诊断用）。
    pub async fn current_lsa_seq(&self) -> u64 {
        *self.seq.read().await
    }

    pub fn local_id(&self) -> NodeId {
        self.local_id
    }

    pub fn role(&self) -> NodeRole {
        self.role
    }

    pub async fn snapshot(&self) -> TopologySnapshot {
        if self.topology_dirty.load(Ordering::Acquire) {
            let _update = self.topology_update.lock().await;
            self.rebuild_if_dirty().await;
        }
        self.snapshot.read().await.clone()
    }

    pub async fn register_peer_transport(&self, peer_id: NodeId, peer: Arc<MultiTransportPeer>) {
        self.peers.write().await.insert(peer_id, peer);
    }

    pub async fn register_device_name(&self, node_id: NodeId, name: String) {
        let _update = self.topology_update.lock().await;
        let mut names = self.device_names.write().await;
        if names.get(&node_id) == Some(&name) {
            return;
        }
        self.topology_dirty.store(true, Ordering::Release);
        names.insert(node_id, name);
        drop(names);
        self.rebuild_if_dirty().await;
    }

    /// 更新本机邻接链路或子网宣告，递增 LSA 序号并广播给所有直连邻居。
    pub async fn publish_local_state(
        &self,
        neighbors: Vec<NeighborLink>,
        proxy_subnets: Vec<SubnetAnnouncement>,
    ) -> io::Result<LinkStateAdvertisement> {
        let update = self.topology_update.lock().await;
        let mut local_neighbors = self.local_neighbors.write().await;
        let mut local_subnets = self.local_subnets.write().await;
        let mut seq = self.seq.write().await;
        let mut last_lsa_seq = self.last_lsa_seq.write().await;
        let mut lsdb = self.lsdb.write().await;
        *local_neighbors = neighbors.clone();
        *local_subnets = proxy_subnets.clone();
        *seq += 1;
        let next_seq = *seq;
        if let Some(store) = &self.seq_store {
            store.save(next_seq);
        }
        let lsa = LinkStateAdvertisement {
            origin: self.local_id,
            seq: next_seq,
            role: self.role,
            public_backbone: self.public_backbone,
            neighbors,
            proxy_subnets,
        };
        let (accepted, _, changed) = lsdb.apply_lsa_update(lsa.clone());
        if changed {
            self.topology_dirty.store(true, Ordering::Release);
        }
        if accepted {
            last_lsa_seq.insert(lsa.origin, lsa.seq);
        }
        drop(lsdb);
        drop(last_lsa_seq);
        drop(seq);
        drop(local_subnets);
        drop(local_neighbors);
        self.rebuild_if_dirty().await;
        drop(update);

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
                let update = self.topology_update.lock().await;
                let mut last_lsa_seq = self.last_lsa_seq.write().await;
                let last_seq = last_lsa_seq.get(&lsa.origin).copied();
                if !check_lsa_seq_safe(last_seq, lsa.seq) {
                    return Ok(false);
                }
                let mut lsdb = self.lsdb.write().await;
                let (accepted, should_flood, changed) = lsdb.apply_lsa_update(lsa.clone());
                if changed {
                    self.topology_dirty.store(true, Ordering::Release);
                }
                if accepted {
                    last_lsa_seq.insert(lsa.origin, lsa.seq);
                }
                drop(lsdb);
                drop(last_lsa_seq);
                self.rebuild_if_dirty().await;
                drop(update);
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
                let update = self.topology_update.lock().await;
                let mut last_lsa_seq = self.last_lsa_seq.write().await;
                let last_seq = last_lsa_seq.get(&lsa.origin).copied();
                if lsa.origin != from_peer || !check_lsa_seq_safe(last_seq, lsa.seq) {
                    return Ok(false);
                }
                let mut lsdb = self.lsdb.write().await;
                let (accepted, should_flood, changed) = lsdb.apply_lsa_update(lsa.clone());
                if changed {
                    self.topology_dirty.store(true, Ordering::Release);
                }
                if accepted {
                    last_lsa_seq.insert(lsa.origin, lsa.seq);
                }
                drop(lsdb);
                drop(last_lsa_seq);
                self.rebuild_if_dirty().await;
                drop(update);
                if should_flood && self.role == NodeRole::Router {
                    self.flood_lsa(&lsa, Some(from_peer)).await;
                }
                Ok(should_flood)
            }
            ControlEnvelope::SyncRequest => {
                let update = self.topology_update.lock().await;
                let lsa = LinkStateAdvertisement {
                    origin: self.local_id,
                    seq: *self.seq.read().await,
                    role: self.role,
                    public_backbone: self.public_backbone,
                    neighbors: self.local_neighbors.read().await.clone(),
                    proxy_subnets: self.local_subnets.read().await.clone(),
                };
                drop(update);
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

    // Called only under topology_update; leave dirty set if the await is cancelled.
    async fn rebuild_if_dirty(&self) {
        if self.topology_dirty.load(Ordering::Acquire) {
            self.rebuild_snapshot().await;
            self.topology_dirty.store(false, Ordering::Release);
        }
    }

    async fn rebuild_snapshot(&self) {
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
        self.snapshot().await.ipam.get(&self.local_id)
    }
}

#[cfg(test)]
mod lsa_seq_restart_tests {
    use super::*;
    use std::path::PathBuf;

    fn nid(b: u8) -> NodeId {
        let mut id = [0u8; 32];
        id[0] = b;
        NodeId(id)
    }

    fn net() -> NetworkId {
        NetworkId([7u8; 32])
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

    #[tokio::test]
    async fn lsa_seq_store_roundtrip_and_restore_step() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lsa-seq.json");
        let store = LsaSeqStore::new(PathBuf::from(&path));
        assert_eq!(store.load(), None, "empty store loads None");
        assert_eq!(store.restore(), 0, "no persistence restores 0");

        store.save(41);
        assert_eq!(store.load(), Some(41));
        assert_eq!(store.restore(), 41 + LSA_SEQ_RESTART_STEP);
    }

    #[tokio::test]
    async fn corrupted_seq_file_falls_back_to_cold_start() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lsa-seq.json");
        std::fs::write(&path, b"not-json").expect("write garbage");
        let store = LsaSeqStore::new(PathBuf::from(&path));
        assert_eq!(
            store.load(),
            None,
            "corrupted file falls back to cold start"
        );
        assert_eq!(store.restore(), 0);
    }

    #[tokio::test]
    async fn control_plane_seq_restored_no_regression_after_restart() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("lsa-seq.json");
        let id = nid(0x11);
        let members = vec![id, nid(0x12), nid(0x13)];

        // 第一运行：发布多次 LSA，产生持久化序号
        let cp1 = OspfControlPlane::new(id, NodeRole::Router, false, net(), members.clone())
            .expect("cp1")
            .with_lsa_seq_store(path.clone())
            .await;
        let mut last_seq = 0u64;
        for _ in 0..3 {
            let lsa = cp1
                .publish_local_state(vec![up_neighbor(nid(0x12))], Vec::new())
                .await
                .expect("publish");
            last_seq = lsa.seq;
        }
        assert!(last_seq > 0);
        assert_eq!(
            LsaSeqStore::new(path.clone()).load(),
            Some(last_seq),
            "每次发布后应立即持久化"
        );

        // 重启：新实例应从「持久化值 + 步进」恢复，且首个发布序号严格递增不回退
        let cp2 = OspfControlPlane::new(id, NodeRole::Router, false, net(), members.clone())
            .expect("cp2")
            .with_lsa_seq_store(path.clone())
            .await;
        assert_eq!(
            cp2.current_lsa_seq().await,
            last_seq + LSA_SEQ_RESTART_STEP,
            "重启后序号应从持久化值 + 小步进恢复"
        );
        let lsa = cp2
            .publish_local_state(vec![up_neighbor(nid(0x12))], Vec::new())
            .await
            .expect("publish after restart");
        assert!(lsa.seq > last_seq, "重启后发布序号不得回退");
        assert_eq!(lsa.seq, last_seq + LSA_SEQ_RESTART_STEP + 1);

        // 恢复后的序号必须能通过全网 seq 安全校验
        assert!(check_lsa_seq_safe(Some(last_seq), lsa.seq));
    }

    #[tokio::test]
    async fn without_store_seq_starts_from_one() {
        let id = nid(0x21);
        let cp = OspfControlPlane::new(id, NodeRole::Router, false, net(), vec![id, nid(0x22)])
            .expect("cp");
        let lsa = cp
            .publish_local_state(vec![up_neighbor(nid(0x22))], Vec::new())
            .await
            .expect("publish");
        assert_eq!(lsa.seq, 1, "未挂载持久化时保持原有首次冷启动语义");
    }
}

#[cfg(test)]
mod topology_update_tests {
    use super::*;
    use nexus_mesh_core::ospf::{Ipv4Cidr, SubnetRouteDecision};
    use std::collections::BTreeSet;

    fn id(n: u8) -> NodeId {
        NodeId([n; 32])
    }

    fn plane() -> OspfControlPlane {
        OspfControlPlane::new(
            id(1),
            NodeRole::Router,
            false,
            NetworkId([9; 32]),
            vec![id(1), id(2)],
        )
        .unwrap()
    }

    #[tokio::test]
    async fn identical_new_sequence_does_not_rebuild_but_acl_is_immediate() {
        let cp = plane();
        let cidr = Ipv4Cidr::new([10, 21, 0, 0], 16).unwrap();
        let allowed = SubnetAnnouncement {
            cidr,
            allowed_sources: None,
        };
        let denied = SubnetAnnouncement {
            cidr,
            allowed_sources: Some(BTreeSet::new()),
        };
        cp.publish_local_state(vec![], vec![allowed.clone()])
            .await
            .unwrap();
        let first = cp.snapshot().await;
        for _ in 0..32 {
            cp.publish_local_state(vec![], vec![allowed.clone()])
                .await
                .unwrap();
            let same = cp.snapshot().await;
            assert!(Arc::ptr_eq(&first.routing, &same.routing));
            assert!(Arc::ptr_eq(&first.ipam, &same.ipam));
            assert!(Arc::ptr_eq(&first.dns, &same.dns));
        }
        assert_eq!(cp.current_lsa_seq().await, 33);
        assert!(matches!(
            first.routing.lookup_subnet([10, 21, 0, 1], &id(2)),
            SubnetRouteDecision::Forward { .. }
        ));
        cp.publish_local_state(vec![], vec![denied]).await.unwrap();
        let denied = cp.snapshot().await;
        assert!(!Arc::ptr_eq(&first.routing, &denied.routing));
        assert!(matches!(
            denied.routing.lookup_subnet([10, 21, 0, 1], &id(2)),
            SubnetRouteDecision::DeniedByAcl { .. }
        ));
    }

    async fn wait_for_dirty(cp: &OspfControlPlane) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !cp.topology_dirty.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn concurrent_newer_version_cannot_be_overwritten_by_old() {
        let cp = Arc::new(plane());
        let cidr = Ipv4Cidr::new([10, 21, 0, 0], 16).unwrap();
        let lsa = |seq, allowed_sources| {
            ControlEnvelope::Lsa(LinkStateAdvertisement {
                origin: id(2),
                seq,
                role: NodeRole::Router,
                public_backbone: false,
                neighbors: vec![],
                proxy_subnets: vec![SubnetAnnouncement {
                    cidr,
                    allowed_sources,
                }],
            })
            .encode()
            .unwrap()
        };
        let older = lsa(1, None);
        let newer = lsa(2, Some(BTreeSet::new()));
        // Stall the older rebuild before publication, then submit the newer
        // version concurrently. It must not publish before the older one.
        let blocked = cp.snapshot.write().await;
        let a = Arc::clone(&cp);
        let old_for_task = older.clone();
        let first =
            tokio::spawn(async move { a.on_control_payload(id(2), &old_for_task).await.unwrap() });
        wait_for_dirty(&cp).await;
        let b = Arc::clone(&cp);
        let second =
            tokio::spawn(async move { b.on_control_payload(id(2), &newer).await.unwrap() });
        tokio::task::yield_now().await;
        assert!(
            !second.is_finished(),
            "newer update must wait for older publication"
        );
        drop(blocked);
        assert!(first.await.unwrap());
        assert!(second.await.unwrap());
        assert!(!cp.on_control_payload(id(2), &older).await.unwrap());
        assert_eq!(cp.last_lsa_seq.read().await.get(&id(2)), Some(&2));
        let snapshot = cp.snapshot().await;
        assert_eq!(snapshot.routing.subnet_gateways.len(), 1);
        assert_eq!(
            snapshot.routing.subnet_gateways[0].1.allowed_sources,
            Some(BTreeSet::new())
        );
    }

    #[tokio::test]
    async fn cancelled_publication_rebuilds_before_next_read() {
        let cp = Arc::new(plane());
        let cidr = Ipv4Cidr::new([10, 21, 0, 0], 16).unwrap();
        cp.publish_local_state(
            vec![],
            vec![SubnetAnnouncement {
                cidr,
                allowed_sources: None,
            }],
        )
        .await
        .unwrap();
        let blocked = cp.snapshot.write().await;
        let worker = Arc::clone(&cp);
        let task = tokio::spawn(async move {
            worker
                .publish_local_state(
                    vec![],
                    vec![SubnetAnnouncement {
                        cidr,
                        allowed_sources: Some(BTreeSet::new()),
                    }],
                )
                .await
                .unwrap();
        });
        wait_for_dirty(&cp).await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        drop(blocked);
        assert!(matches!(
            cp.snapshot()
                .await
                .routing
                .lookup_subnet([10, 21, 0, 1], &id(2)),
            SubnetRouteDecision::DeniedByAcl { .. }
        ));
        assert!(!cp.topology_dirty.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn leaf_updates_advance_replay_protection_without_flooding() {
        let cp = plane();
        let raw = ControlEnvelope::Lsa(LinkStateAdvertisement {
            origin: id(2),
            seq: 1,
            role: NodeRole::Leaf,
            public_backbone: false,
            neighbors: vec![],
            proxy_subnets: vec![],
        })
        .encode()
        .unwrap();
        assert!(!cp.on_control_payload(id(2), &raw).await.unwrap());
        assert_eq!(cp.last_lsa_seq.read().await.get(&id(2)), Some(&1));
        let first = cp.snapshot().await;
        assert!(!cp.on_control_payload(id(2), &raw).await.unwrap());
        assert!(Arc::ptr_eq(&first.routing, &cp.snapshot().await.routing));
    }
}
