//! 零信任 OSPF LSA 控制面同步与拓扑收敛引擎（R405 / F405-1, F405-2, F405-3）。
//!
//! - 经由 `FrameType::Control` 承载 `postcard` 编码的 `ControlEnvelope`；
//! - 严格校验 `LinkStateDb` 授权成员表；`NodeRole::Leaf` 节点不对外泛洪 LSA、不承担中转；
//! - 每次拓扑变化即刻重算并原子发布最新 `Arc<RoutingTable>`，支持多跳秒级（`< 1s`）故障收敛。

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::sync::Arc;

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

use crate::engine::MultiTransportPeer;

/// 控制面报文封装（走端到端加密 `FrameType::Control`）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ControlEnvelope {
    /// 链路状态通告（OSPF LSA）。
    Lsa(LinkStateAdvertisement),
    /// 向新接入邻居请求其已知全量 LSA 摘要。
    SyncRequest,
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
    role: NodeRole,
    public_backbone: bool,
    network_id: NetworkId,
    seq: RwLock<u64>,
    lsdb: RwLock<LinkStateDb>,
    local_neighbors: RwLock<Vec<NeighborLink>>,
    local_subnets: RwLock<Vec<SubnetAnnouncement>>,
    peers: RwLock<HashMap<NodeId, Arc<MultiTransportPeer>>>,
    device_names: RwLock<BTreeMap<NodeId, String>>,
    static_overrides: RwLock<StaticOverrideMap>,
    snapshot: RwLock<TopologySnapshot>,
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
            role,
            public_backbone,
            network_id,
            seq: RwLock::new(0),
            lsdb: RwLock::new(lsdb),
            local_neighbors: RwLock::new(Vec::new()),
            local_subnets: RwLock::new(Vec::new()),
            peers: RwLock::new(HashMap::new()),
            device_names: RwLock::new(BTreeMap::new()),
            static_overrides: RwLock::new(BTreeMap::new()),
            snapshot: RwLock::new(snapshot),
        })
    }

    pub fn local_id(&self) -> NodeId {
        self.local_id
    }

    pub fn role(&self) -> NodeRole {
        self.role
    }

    pub async fn snapshot(&self) -> TopologySnapshot {
        self.snapshot.read().await.clone()
    }

    pub async fn register_peer_transport(&self, peer_id: NodeId, peer: Arc<MultiTransportPeer>) {
        self.peers.write().await.insert(peer_id, peer);
    }

    pub async fn register_device_name(&self, node_id: NodeId, name: String) {
        self.device_names.write().await.insert(node_id, name);
        self.rebuild_snapshot().await;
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
        self.rebuild_snapshot().await;

        // 将本机 LSA 发给直连邻居（Leaf 仅通知其锚点邻居，不参与下游泛洪）。
        self.flood_lsa(&lsa, None).await;
        Ok(lsa)
    }

    /// 吸收来自邻居 `from_peer` 的控制面报文；若为新 Router LSA 则继续向下游邻居泛洪并即时重算路由表。
    pub async fn on_control_payload(&self, from_peer: NodeId, raw: &[u8]) -> io::Result<bool> {
        let env = ControlEnvelope::decode(raw).map_err(|e| {
            io::Error::new(io::ErrorKind::InvalidData, format!("control decode: {e}"))
        })?;
        match env {
            ControlEnvelope::Lsa(lsa) => {
                let should_flood = self.lsdb.write().await.apply_lsa(lsa.clone());
                self.rebuild_snapshot().await;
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
        }
    }

    async fn flood_lsa(&self, lsa: &LinkStateAdvertisement, exclude: Option<NodeId>) {
        let Ok(bytes) = ControlEnvelope::Lsa(lsa.clone()).encode() else {
            return;
        };
        let targets: Vec<(NodeId, Arc<MultiTransportPeer>)> = self
            .peers
            .read()
            .await
            .iter()
            .filter(|(&id, _)| Some(id) != exclude && id != lsa.origin)
            .map(|(&id, p)| (id, Arc::clone(p)))
            .collect();
        for (_id, peer) in targets {
            let _ = peer
                .send_encrypted(FrameType::Control, 0, None, &bytes)
                .await;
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
        self.snapshot.read().await.ipam.get(&self.local_id)
    }
}
