//! 真 L3 虚拟网段 IPv4/IPv6 包解析、多跳路由与子网代理转发器（R405 / F405-1, F405-3）。
//!
//! 关键能力：
//! - 纯安全 Rust 解析原始 IPv4（ICMP / TCP / UDP / 任意 IP 协议）与 IPv6 报文头；
//! - 按 `TopologySnapshot` 完成：
//!   1. 网内虚拟 IPv4 (`100.64.0.0/10`) / IPv6 ULA (`fd00::/8`) → 查 OSPF 多跳路由表封入 `DataL3`；
//!   2. 外部子网代理 CIDR（`--proxy-subnet`）→ 强制校验来源节点 ACL（fail-closed）后发往子网网关节点；
//!   3. 目的为本机虚拟地址 → 直接交付本地 L3/TUN 通道；
//! - 支持与可选 OS TUN（`tun-rs`）或无特权内存虚拟 L3 通道无缝对接。

use std::collections::HashMap;
use std::io;
use std::sync::Arc;

use nexus_mesh_core::frame::{FrameType, HopHeader};
use nexus_mesh_core::ipam::{VirtualIpv4, VirtualIpv6};
use nexus_mesh_core::ospf::SubnetRouteDecision;
use nexus_mesh_core::types::NodeId;

use crate::control::OspfControlPlane;
use crate::engine::MultiTransportPeer;

pub const DEFAULT_HOP_TTL: u8 = 16;

/// 解析后的 L3 原始 IP 包摘要（IPv4 或 IPv6）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L3PacketMeta {
    Ipv4 {
        src: VirtualIpv4,
        dst: VirtualIpv4,
        protocol: u8,
        ttl: u8,
    },
    Ipv6 {
        src: VirtualIpv6,
        dst: VirtualIpv6,
        next_header: u8,
        hop_limit: u8,
    },
}

/// 纯安全解析原始 IPv4/IPv6 报文头（不做任何拷贝）。
pub fn parse_l3_packet(raw: &[u8]) -> Option<L3PacketMeta> {
    if raw.is_empty() {
        return None;
    }
    match raw[0] >> 4 {
        4 => {
            if raw.len() < 20 {
                return None;
            }
            let ihl = ((raw[0] & 0x0f) as usize) * 4;
            if ihl < 20 || raw.len() < ihl {
                return None;
            }
            let mut src = [0u8; 4];
            let mut dst = [0u8; 4];
            src.copy_from_slice(&raw[12..16]);
            dst.copy_from_slice(&raw[16..20]);
            Some(L3PacketMeta::Ipv4 {
                src: VirtualIpv4(src),
                dst: VirtualIpv4(dst),
                protocol: raw[9],
                ttl: raw[8],
            })
        }
        6 => {
            if raw.len() < 40 {
                return None;
            }
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&raw[8..24]);
            dst.copy_from_slice(&raw[24..40]);
            Some(L3PacketMeta::Ipv6 {
                src: VirtualIpv6(src),
                dst: VirtualIpv6(dst),
                next_header: raw[6],
                hop_limit: raw[7],
            })
        }
        _ => None,
    }
}

/// 构造最小合法 IPv4 报文（含正确首部校验和，供 ICMP/UDP/测试发包）。
pub fn build_ipv4_packet(
    src: VirtualIpv4,
    dst: VirtualIpv4,
    protocol: u8,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut pkt = vec![0u8; 20 + payload.len()];
    pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = protocol;
    pkt[12..16].copy_from_slice(&src.0);
    pkt[16..20].copy_from_slice(&dst.0);
    let csum = ipv4_header_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt[20..].copy_from_slice(payload);
    pkt
}

/// 构造最小合法 IPv6 报文（供 ICMPv6/UDP/测试发包）。
pub fn build_ipv6_packet(
    src: VirtualIpv6,
    dst: VirtualIpv6,
    next_header: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut pkt = vec![0u8; 40 + payload.len()];
    pkt[0] = 0x60; // IPv6
    pkt[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    pkt[6] = next_header;
    pkt[7] = 64; // Hop Limit
    pkt[8..24].copy_from_slice(&src.0);
    pkt[24..40].copy_from_slice(&dst.0);
    pkt[40..].copy_from_slice(payload);
    pkt
}

fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in hdr.as_chunks::<2>().0 {
        sum += u16::from_be_bytes(*chunk) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// L3 路由判定结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L3Dispatch {
    /// 目的地为本机虚拟地址或本机代理的子网，交付本地 TUN / 子网出口。
    LocalDeliver,
    /// 经由 `next_hop` 发往最终目的节点 `dst_node`（直连或多跳）。
    Forwarded {
        dst_node: NodeId,
        next_hop: NodeId,
        hops: u8,
    },
    /// 命中子网代理但被 ACL 明确拒绝（fail-closed）。
    DeniedBySubnetAcl { gateway: NodeId },
    /// 无法解析或无可达路由（丢弃）。
    DroppedNoRoute,
}

/// 真 L3 虚拟网段路由器（绑定 `OspfControlPlane` 与直连 `MultiTransportPeer` 集合）。
pub struct L3Router {
    control: Arc<OspfControlPlane>,
    peers: HashMap<NodeId, Arc<MultiTransportPeer>>,
}

impl L3Router {
    pub fn new(control: Arc<OspfControlPlane>) -> Self {
        Self {
            control,
            peers: HashMap::new(),
        }
    }

    pub fn register_peer(&mut self, node_id: NodeId, peer: Arc<MultiTransportPeer>) {
        self.peers.insert(node_id, peer);
    }

    /// 路由来自本地 TUN 或远端节点的原始 IPv4/IPv6 报文。
    pub async fn route_l3_packet(
        &self,
        src_node: NodeId,
        raw_ip_pkt: &[u8],
    ) -> io::Result<L3Dispatch> {
        let Some(meta) = parse_l3_packet(raw_ip_pkt) else {
            return Ok(L3Dispatch::DroppedNoRoute);
        };
        let snap = self.control.snapshot().await;
        let local_id = self.control.local_id();

        // 1. 优先匹配网内节点虚拟 IPv4 / IPv6
        let mesh_dst_node = match meta {
            L3PacketMeta::Ipv4 { dst, .. } => snap.ipam.lookup_v4(dst),
            L3PacketMeta::Ipv6 { dst, .. } => snap.ipam.lookup_v6(dst),
        };
        if let Some(dst_node) = mesh_dst_node {
            if dst_node == local_id {
                return Ok(L3Dispatch::LocalDeliver);
            }
            let Some(route) = snap.routing.next_hop_for(&dst_node) else {
                return Ok(L3Dispatch::DroppedNoRoute);
            };
            let Some(peer) = self.peers.get(&route.next_hop) else {
                return Ok(L3Dispatch::DroppedNoRoute);
            };
            let hop = Some(HopHeader {
                ttl: DEFAULT_HOP_TTL,
                dst: dst_node.short_id(),
            });
            peer.send_encrypted(FrameType::DataL3, 0, hop, raw_ip_pkt)
                .await?;
            return Ok(L3Dispatch::Forwarded {
                dst_node,
                next_hop: route.next_hop,
                hops: route.hops,
            });
        }

        // 2. 未命中节点虚拟 IP 时，查询 IPv4 子网代理（--proxy-subnet）并强制执行 ACL
        if let L3PacketMeta::Ipv4 { dst, .. } = meta {
            match snap.routing.lookup_subnet(dst.0, &src_node) {
                SubnetRouteDecision::Forward {
                    gateway_node,
                    next_hop,
                    ..
                } => {
                    if gateway_node == local_id {
                        return Ok(L3Dispatch::LocalDeliver);
                    }
                    let Some(peer) = self.peers.get(&next_hop) else {
                        return Ok(L3Dispatch::DroppedNoRoute);
                    };
                    let hops = snap
                        .routing
                        .next_hop_for(&gateway_node)
                        .map(|r| r.hops)
                        .unwrap_or(1);
                    let hop = Some(HopHeader {
                        ttl: DEFAULT_HOP_TTL,
                        dst: gateway_node.short_id(),
                    });
                    peer.send_encrypted(FrameType::DataL3, 0, hop, raw_ip_pkt)
                        .await?;
                    return Ok(L3Dispatch::Forwarded {
                        dst_node: gateway_node,
                        next_hop,
                        hops,
                    });
                }
                SubnetRouteDecision::DeniedByAcl { gateway_node, .. } => {
                    return Ok(L3Dispatch::DeniedBySubnetAcl {
                        gateway: gateway_node,
                    });
                }
                SubnetRouteDecision::NoRoute => {}
            }
        }

        Ok(L3Dispatch::DroppedNoRoute)
    }
}

/// 统一 fail-closed 子网 ACL 校验（供 `L3Router` 与 `MeshDaemon` 共享同一套门禁逻辑）：
/// - 若目的地址是网内节点虚拟 IP，返回 `true`（不走子网 ACL）；
/// - 若目的地址是外部 IPv4（如 `--proxy-subnet`），要求数据包声明的源节点与实际上一跳 `from_peer` 均被路由表 ACL 明确放行；
/// - 非法报文或非 IPv4 外部目的地址一律 fail-closed 返回 `false`。
pub fn check_subnet_acl_fail_closed(
    ipam: &nexus_mesh_core::ipam::VirtualIpAllocator,
    routing: &nexus_mesh_core::ospf::RoutingTable,
    raw_ip: &[u8],
    from_peer: NodeId,
) -> bool {
    let Some(meta) = parse_l3_packet(raw_ip) else {
        return false;
    };
    match meta {
        L3PacketMeta::Ipv4 { src, dst, .. } => {
            if ipam.lookup_v4(dst).is_some() {
                return true;
            }
            let effective_src = ipam.lookup_v4(src).unwrap_or(from_peer);
            matches!(
                routing.lookup_subnet(dst.0, &effective_src),
                SubnetRouteDecision::Forward { .. }
            ) && matches!(
                routing.lookup_subnet(dst.0, &from_peer),
                SubnetRouteDecision::Forward { .. }
            )
        }
        L3PacketMeta::Ipv6 { dst, .. } => ipam.lookup_v6(dst).is_some(),
    }
}
