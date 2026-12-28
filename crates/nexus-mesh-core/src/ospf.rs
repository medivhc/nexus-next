//! 零信任去中心化 OSPF 链路状态多跳路由与 CIDR 子网代理（R405 / F405-2, F405-3）。
//!
//! - 仅接受授权成员的 LSA；
//! - `NodeRole::Leaf` 节点（移动端默认）绝不作为多跳转发中间跳点，也不对外泛洪 LSA；
//! - 合成链路代价 `cost = rtt_ms + W_LOSS * loss^2 + HOP_PENALTY + metered_penalty`；
//! - Dijkstra 计算全网最短多跳路径与等价多路径（ECMP）；
//! - 常规优化带滞回防抖，故障断链无滞回立即收敛（`< 1s` 目标）；
//! - 支持 `--proxy-subnet <CIDR>` + 基于来源节点的 fail-closed 访问控制列表（ACL）。

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use serde::{Deserialize, Serialize};

use crate::types::{NodeId, NodeRole};

const W_LOSS: f32 = 3_000.0;
const HOP_PENALTY_MS: f32 = 8.0;
const METERED_PENALTY_MS: f32 = 40.0;
/// ECMP 容忍的代价差比例（次优路径在最优路径 5% 以内可做等价多路径）。
const ECMP_SLACK_RATIO: f32 = 0.05;

/// IPv4 CIDR 网段（纯逻辑，不依赖 `std::net`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Ipv4Cidr {
    pub network: [u8; 4],
    pub prefix_len: u8,
}

impl Ipv4Cidr {
    pub fn new(ip: [u8; 4], prefix_len: u8) -> Option<Self> {
        if prefix_len > 32 {
            return None;
        }
        let mask = if prefix_len == 0 {
            0u32
        } else {
            !0u32 << (32 - prefix_len)
        };
        let net = (u32::from_be_bytes(ip) & mask).to_be_bytes();
        Some(Self {
            network: net,
            prefix_len,
        })
    }

    pub fn contains(&self, ip: [u8; 4]) -> bool {
        let mask = if self.prefix_len == 0 {
            0u32
        } else {
            !0u32 << (32 - self.prefix_len)
        };
        (u32::from_be_bytes(ip) & mask) == u32::from_be_bytes(self.network)
    }
}

/// 邻接边链路指标。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NeighborLink {
    pub peer: NodeId,
    pub rtt_ms: f32,
    pub loss_rate: f32,
    pub metered: bool,
    pub up: bool,
}

impl NeighborLink {
    pub fn synthetic_cost(&self) -> f32 {
        let loss = self.loss_rate.clamp(0.0, 1.0);
        let metered = if self.metered {
            METERED_PENALTY_MS
        } else {
            0.0
        };
        self.rtt_ms.max(0.1) + W_LOSS * loss * loss + HOP_PENALTY_MS + metered
    }
}

/// 子网代理宣告与访问控制（`--proxy-subnet`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubnetAnnouncement {
    pub cidr: Ipv4Cidr,
    /// 允许访问此子网的源节点白名单；`None` 表示网内所有授权成员可访问，空集合表示全部拒绝（fail-closed）。
    pub allowed_sources: Option<BTreeSet<NodeId>>,
}

impl SubnetAnnouncement {
    pub fn allows(&self, src: &NodeId) -> bool {
        match &self.allowed_sources {
            None => true,
            Some(set) => set.contains(src),
        }
    }
}

/// 节点链路状态通告（LSA）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinkStateAdvertisement {
    pub origin: NodeId,
    pub seq: u64,
    pub role: NodeRole,
    pub public_backbone: bool,
    pub neighbors: Vec<NeighborLink>,
    pub proxy_subnets: Vec<SubnetAnnouncement>,
}

/// 路由表项（含首选下一跳、ECMP 候选下一跳、完整路径与总代价）。
#[derive(Debug, Clone, PartialEq)]
pub struct RouteEntry {
    pub dst: NodeId,
    pub next_hop: NodeId,
    pub ecmp_next_hops: Vec<NodeId>,
    pub total_cost: f32,
    pub hops: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubnetRouteDecision {
    Forward {
        gateway_node: NodeId,
        next_hop: NodeId,
        matched_cidr: Ipv4Cidr,
    },
    DeniedByAcl {
        gateway_node: NodeId,
        matched_cidr: Ipv4Cidr,
    },
    NoRoute,
}

#[derive(Debug, Clone)]
pub struct RoutingTable {
    pub local: NodeId,
    pub routes: BTreeMap<NodeId, RouteEntry>,
    pub subnet_gateways: Vec<(NodeId, SubnetAnnouncement)>,
}

impl RoutingTable {
    pub fn next_hop_for(&self, dst: &NodeId) -> Option<&RouteEntry> {
        self.routes.get(dst)
    }

    /// 最长前缀匹配（LPM）查找子网代理路由，并强制校验源节点 ACL（fail-closed）。
    pub fn lookup_subnet(&self, dst_ip: [u8; 4], src_node: &NodeId) -> SubnetRouteDecision {
        let mut best: Option<(u8, f32, NodeId, NodeId, &SubnetAnnouncement)> = None;
        for (gw, ann) in &self.subnet_gateways {
            if !ann.cidr.contains(dst_ip) {
                continue;
            }
            let (next_hop, cost) = if *gw == self.local {
                (*gw, 0.0)
            } else if let Some(r) = self.routes.get(gw) {
                (r.next_hop, r.total_cost)
            } else {
                continue;
            };
            let take = match best {
                None => true,
                Some((best_p, best_c, best_gw, _, _)) => {
                    ann.cidr.prefix_len > best_p
                        || (ann.cidr.prefix_len == best_p
                            && (cost < best_c || (cost == best_c && *gw < best_gw)))
                }
            };
            if take {
                best = Some((ann.cidr.prefix_len, cost, *gw, next_hop, ann));
            }
        }

        let Some((_, _, gw, next_hop, ann)) = best else {
            return SubnetRouteDecision::NoRoute;
        };
        if !ann.allows(src_node) {
            return SubnetRouteDecision::DeniedByAcl {
                gateway_node: gw,
                matched_cidr: ann.cidr,
            };
        }
        SubnetRouteDecision::Forward {
            gateway_node: gw,
            next_hop,
            matched_cidr: ann.cidr,
        }
    }
}

#[derive(Debug, Clone)]
struct HeapItem {
    cost: f32,
    hops: u8,
    node: NodeId,
}

impl PartialEq for HeapItem {
    fn eq(&self, other: &Self) -> bool {
        self.cost.to_bits() == other.cost.to_bits()
            && self.hops == other.hops
            && self.node == other.node
    }
}
impl Eq for HeapItem {}

impl Ord for HeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        // BinaryHeap 为大顶堆，这里反序实现最小堆。
        other
            .cost
            .total_cmp(&self.cost)
            .then_with(|| other.hops.cmp(&self.hops))
            .then_with(|| other.node.cmp(&self.node))
    }
}

impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// 零信任 OSPF 链路状态数据库（LSDB）。
#[derive(Debug, Clone)]
pub struct LinkStateDb {
    local: NodeId,
    authorized: BTreeSet<NodeId>,
    lsas: BTreeMap<NodeId, LinkStateAdvertisement>,
}

impl LinkStateDb {
    pub fn new(local: NodeId, authorized_members: impl IntoIterator<Item = NodeId>) -> Self {
        let mut authorized: BTreeSet<NodeId> = authorized_members.into_iter().collect();
        authorized.insert(local);
        Self {
            local,
            authorized,
            lsas: BTreeMap::new(),
        }
    }

    /// 更新已授权成员集（剔除被吊销节点的 LSA）。
    pub fn set_authorized(&mut self, members: impl IntoIterator<Item = NodeId>) {
        self.authorized = members.into_iter().collect();
        self.authorized.insert(self.local);
        self.lsas.retain(|id, _| self.authorized.contains(id));
    }

    /// 吸收单条 LSA：未授权节点直接拒绝；旧 seq 忽略；返回是否需要向下游泛洪。
    pub fn apply_lsa(&mut self, lsa: LinkStateAdvertisement) -> bool {
        self.apply_lsa_update(lsa).1
    }

    /// Returns (accepted, should_flood, topology_changed).
    /// New seq alone does not change the routing snapshot.
    pub fn apply_lsa_update(&mut self, lsa: LinkStateAdvertisement) -> (bool, bool, bool) {
        if !self.authorized.contains(&lsa.origin) {
            return (false, false, false);
        }
        let changed = if let Some(existing) = self.lsas.get(&lsa.origin) {
            if lsa.seq <= existing.seq {
                return (false, false, false);
            }
            existing.role != lsa.role
                || existing.public_backbone != lsa.public_backbone
                || existing.neighbors != lsa.neighbors
                || existing.proxy_subnets != lsa.proxy_subnets
        } else {
            true
        };
        let should_flood = lsa.role == NodeRole::Router;
        self.lsas.insert(lsa.origin, lsa);
        (true, should_flood, changed)
    }

    /// 返回当前网内具备公网骨干能力的 Router 候选列表。
    pub fn public_backbone_nodes(&self) -> Vec<NodeId> {
        self.lsas
            .values()
            .filter(|lsa| lsa.role == NodeRole::Router && lsa.public_backbone)
            .map(|lsa| lsa.origin)
            .collect()
    }

    /// 运行 Dijkstra 计算多跳最短路径与 ECMP，严格保证 `NodeRole::Leaf` 节点绝不作为中转跳点。
    pub fn compute_routing_table(&self) -> RoutingTable {
        let mut dist: BTreeMap<NodeId, (f32, u8)> = BTreeMap::new();
        let mut first_hop: BTreeMap<NodeId, NodeId> = BTreeMap::new();
        let mut heap = BinaryHeap::new();

        dist.insert(self.local, (0.0, 0));
        heap.push(HeapItem {
            cost: 0.0,
            hops: 0,
            node: self.local,
        });

        while let Some(HeapItem { cost, hops, node }) = heap.pop() {
            if let Some(&(best_c, best_h)) = dist.get(&node) {
                if cost > best_c || (cost == best_c && hops > best_h) {
                    continue;
                }
            }
            let Some(lsa) = self.lsas.get(&node) else {
                continue;
            };

            // 核心安全/省电不变量：非本机的 Leaf 节点绝不能展开为中转跳点！
            if node != self.local && lsa.role == NodeRole::Leaf {
                continue;
            }

            for edge in &lsa.neighbors {
                if !edge.up || !self.authorized.contains(&edge.peer) {
                    continue;
                }
                let next_cost = cost + edge.synthetic_cost();
                let next_hops = hops.saturating_add(1);
                let better = match dist.get(&edge.peer) {
                    None => true,
                    Some(&(old_c, old_h)) => {
                        next_cost < old_c || (next_cost == old_c && next_hops < old_h)
                    }
                };
                if better {
                    dist.insert(edge.peer, (next_cost, next_hops));
                    let nh = if node == self.local {
                        edge.peer
                    } else {
                        first_hop[&node]
                    };
                    first_hop.insert(edge.peer, nh);
                    heap.push(HeapItem {
                        cost: next_cost,
                        hops: next_hops,
                        node: edge.peer,
                    });
                }
            }
        }

        // 计算每个目标的 ECMP 等价多路径下一跳（从本机邻居出发的次优路径在 5% 以内）。
        let local_neighbors: Vec<NeighborLink> = self
            .lsas
            .get(&self.local)
            .map(|l| l.neighbors.clone())
            .unwrap_or_default();

        let mut routes = BTreeMap::new();
        for (&dst, &(total_cost, hops)) in &dist {
            if dst == self.local {
                continue;
            }
            let primary_nh = first_hop[&dst];
            let mut ecmp = vec![primary_nh];

            // 若有其他直连 Router 邻居到 dst 的总代价在 ECMP 容忍区间内，则加入 ECMP 集合。
            for edge in &local_neighbors {
                if !edge.up || edge.peer == primary_nh || !self.authorized.contains(&edge.peer) {
                    continue;
                }
                if edge.peer == dst {
                    if edge.synthetic_cost() <= total_cost * (1.0 + ECMP_SLACK_RATIO) {
                        ecmp.push(edge.peer);
                    }
                    continue;
                }
                let is_router = self
                    .lsas
                    .get(&edge.peer)
                    .is_some_and(|l| l.role == NodeRole::Router);
                if !is_router {
                    continue;
                }
                if let Some(sub_cost) = self.shortest_cost_between(edge.peer, dst) {
                    let cand_total = edge.synthetic_cost() + sub_cost;
                    if cand_total <= total_cost * (1.0 + ECMP_SLACK_RATIO) {
                        ecmp.push(edge.peer);
                    }
                }
            }
            ecmp.sort();
            ecmp.dedup();
            routes.insert(
                dst,
                RouteEntry {
                    dst,
                    next_hop: primary_nh,
                    ecmp_next_hops: ecmp,
                    total_cost,
                    hops,
                },
            );
        }

        let mut subnet_gateways = Vec::new();
        for lsa in self.lsas.values() {
            for sub in &lsa.proxy_subnets {
                subnet_gateways.push((lsa.origin, sub.clone()));
            }
        }

        RoutingTable {
            local: self.local,
            routes,
            subnet_gateways,
        }
    }

    fn shortest_cost_between(&self, src: NodeId, dst: NodeId) -> Option<f32> {
        let mut dist: BTreeMap<NodeId, f32> = BTreeMap::new();
        let mut heap = BinaryHeap::new();
        dist.insert(src, 0.0);
        heap.push(HeapItem {
            cost: 0.0,
            hops: 0,
            node: src,
        });
        while let Some(HeapItem { cost, hops, node }) = heap.pop() {
            if node == dst {
                return Some(cost);
            }
            if let Some(&best) = dist.get(&node) {
                if cost > best {
                    continue;
                }
            }
            let Some(lsa) = self.lsas.get(&node) else {
                continue;
            };
            if node != src && lsa.role == NodeRole::Leaf {
                continue;
            }
            for edge in &lsa.neighbors {
                if !edge.up || edge.peer == self.local || !self.authorized.contains(&edge.peer) {
                    continue;
                }
                let nc = cost + edge.synthetic_cost();
                if dist.get(&edge.peer).is_none_or(|&old| nc < old) {
                    dist.insert(edge.peer, nc);
                    heap.push(HeapItem {
                        cost: nc,
                        hops: hops.saturating_add(1),
                        node: edge.peer,
                    });
                }
            }
        }
        None
    }
}
