//! 确定性无冲突虚拟 IPv4/IPv6 分配器与 MagicDNS A/AAAA 解析表（R405 / F405-1）。
//!
//! - IPv4 默认从 `100.64.0.0/10`（RFC 6598 CGNAT 段）确定性派生，避开 `.0.0` / `.0.1` / 广播，
//!   哈希碰撞时确定性线性探测；支持管理员静态覆盖并拒绝冲突；
//! - IPv6 ULA 从 `fd00::/8` 派生：`fd` + 40-bit `network_id` 前缀 + 16-bit 子网 `0x0001` + 64-bit `node_id` 派生后缀；
//! - MagicDNS 同时返回 `<device>.internal` 与 `<service>.<device>.internal` 的 `A` + `AAAA` 记录。

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::types::{NetworkId, NodeId};

const IPAM_DOMAIN: &str = "nexus/mesh-v2/virtual-ipam";
/// 100.64.0.0/10 有效主机偏移范围：[2, 2^22 - 2]（跳过 .0.0 网络号、.0.1 保留网关与末尾广播）。
const CGNAT_BASE: u32 = 0x6440_0000; // 100.64.0.0
const CGNAT_HOST_MIN: u32 = 2;
const CGNAT_HOST_MAX: u32 = (1u32 << 22) - 2;
const CGNAT_HOST_SPAN: u32 = CGNAT_HOST_MAX - CGNAT_HOST_MIN + 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VirtualIpv4(pub [u8; 4]);

impl VirtualIpv4 {
    pub fn to_u32(self) -> u32 {
        u32::from_be_bytes(self.0)
    }

    pub fn from_u32(v: u32) -> Self {
        Self(v.to_be_bytes())
    }

    pub fn in_cgnat_pool(self) -> bool {
        let v = self.to_u32();
        let host = v.wrapping_sub(CGNAT_BASE);
        (v & 0xffc0_0000) == CGNAT_BASE && (CGNAT_HOST_MIN..=CGNAT_HOST_MAX).contains(&host)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct VirtualIpv6(pub [u8; 16]);

impl VirtualIpv6 {
    pub fn is_ula(self) -> bool {
        self.0[0] == 0xfd
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAddress {
    pub ipv4: VirtualIpv4,
    pub ipv6: VirtualIpv6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpamError {
    InvalidStaticIpv4,
    InvalidStaticIpv6,
    AddressConflict,
    PoolExhausted,
}

/// 确定性虚拟网段地址分配器（按 `NodeId` 排序处理保证所有节点算出的结果完全一致）。
#[derive(Debug, Clone)]
pub struct VirtualIpAllocator {
    network_id: NetworkId,
    assigned: BTreeMap<NodeId, NodeAddress>,
    used_v4: BTreeSet<VirtualIpv4>,
    used_v6: BTreeSet<VirtualIpv6>,
}

impl VirtualIpAllocator {
    pub fn new(network_id: NetworkId) -> Self {
        Self {
            network_id,
            assigned: BTreeMap::new(),
            used_v4: BTreeSet::new(),
            used_v6: BTreeSet::new(),
        }
    }

    /// 一次性为全网节点确定性分配虚拟 IPv4/IPv6（静态覆盖优先，再按 `NodeId` 字典序派生，全网零漂移）。
    pub fn assign_all(
        network_id: NetworkId,
        nodes: &[NodeId],
        static_overrides: &BTreeMap<NodeId, (Option<VirtualIpv4>, Option<VirtualIpv6>)>,
    ) -> Result<Self, IpamError> {
        let mut alloc = Self::new(network_id);

        // 先按排序固定所有管理员显式指定的静态覆盖，确保静态地址不被动态哈希抢占。
        let mut sorted_nodes: Vec<NodeId> = nodes.to_vec();
        sorted_nodes.sort();
        sorted_nodes.dedup();

        for &node in &sorted_nodes {
            if let Some((ov4, ov6)) = static_overrides.get(&node) {
                if let Some(v4) = ov4 {
                    if !v4.in_cgnat_pool() {
                        return Err(IpamError::InvalidStaticIpv4);
                    }
                    if !alloc.used_v4.insert(*v4) {
                        return Err(IpamError::AddressConflict);
                    }
                }
                if let Some(v6) = ov6 {
                    if !v6.is_ula() {
                        return Err(IpamError::InvalidStaticIpv6);
                    }
                    if !alloc.used_v6.insert(*v6) {
                        return Err(IpamError::AddressConflict);
                    }
                }
            }
        }

        for &node in &sorted_nodes {
            let (ov4, ov6) = static_overrides.get(&node).copied().unwrap_or((None, None));
            let ipv4 = match ov4 {
                Some(v4) => v4,
                None => alloc.allocate_derived_v4(node)?,
            };
            let ipv6 = match ov6 {
                Some(v6) => v6,
                None => alloc.allocate_derived_v6(node)?,
            };
            alloc.assigned.insert(node, NodeAddress { ipv4, ipv6 });
        }
        Ok(alloc)
    }

    fn derive_hash(&self, node_id: NodeId) -> [u8; 32] {
        let mut input = [0u8; 64];
        input[..32].copy_from_slice(&self.network_id.0);
        input[32..].copy_from_slice(&node_id.0);
        blake3::derive_key(IPAM_DOMAIN, &input)
    }

    fn allocate_derived_v4(&mut self, node_id: NodeId) -> Result<VirtualIpv4, IpamError> {
        let h = self.derive_hash(node_id);
        let raw = u32::from_be_bytes([h[0], h[1], h[2], h[3]]);
        let start = raw % CGNAT_HOST_SPAN;
        for probe in 0..CGNAT_HOST_SPAN.min(4096) {
            let host = CGNAT_HOST_MIN + ((start + probe) % CGNAT_HOST_SPAN);
            let candidate = VirtualIpv4::from_u32(CGNAT_BASE + host);
            if self.used_v4.insert(candidate) {
                return Ok(candidate);
            }
        }
        Err(IpamError::PoolExhausted)
    }

    fn allocate_derived_v6(&mut self, node_id: NodeId) -> Result<VirtualIpv6, IpamError> {
        let net_hash = blake3::hash(&self.network_id.0);
        let nb = net_hash.as_bytes();
        let node_hash = self.derive_hash(node_id);
        let mut iface = u64::from_be_bytes(node_hash[8..16].try_into().unwrap());
        for _ in 0..4096 {
            let mut b = [0u8; 16];
            b[0] = 0xfd;
            b[1..6].copy_from_slice(&nb[0..5]);
            b[6] = 0x00;
            b[7] = 0x01;
            b[8..16].copy_from_slice(&iface.to_be_bytes());
            let candidate = VirtualIpv6(b);
            if self.used_v6.insert(candidate) {
                return Ok(candidate);
            }
            iface = iface.wrapping_add(1);
        }
        Err(IpamError::PoolExhausted)
    }

    pub fn get(&self, node_id: &NodeId) -> Option<NodeAddress> {
        self.assigned.get(node_id).copied()
    }

    pub fn lookup_v4(&self, ip: VirtualIpv4) -> Option<NodeId> {
        self.assigned
            .iter()
            .find(|(_, addr)| addr.ipv4 == ip)
            .map(|(id, _)| *id)
    }

    pub fn lookup_v6(&self, ip: VirtualIpv6) -> Option<NodeId> {
        self.assigned
            .iter()
            .find(|(_, addr)| addr.ipv6 == ip)
            .map(|(id, _)| *id)
    }
}

/// MagicDNS 权威解析表（同时支持 `A` 与 `AAAA` 记录）。
#[derive(Debug, Clone, Default)]
pub struct MagicDnsTable {
    records: BTreeMap<String, NodeAddress>,
}

impl MagicDnsTable {
    pub fn new() -> Self {
        Self::default()
    }

    fn normalize(name: &str) -> String {
        name.trim().trim_end_matches('.').to_ascii_lowercase()
    }

    pub fn register_device(&mut self, device_name: &str, addr: NodeAddress) {
        let key = format!("{}.internal", Self::normalize(device_name));
        self.records.insert(key, addr);
    }

    pub fn register_service(&mut self, service_name: &str, device_name: &str, addr: NodeAddress) {
        let key = format!(
            "{}.{}.internal",
            Self::normalize(service_name),
            Self::normalize(device_name)
        );
        self.records.insert(key, addr);
    }

    pub fn resolve_a(&self, fqdn: &str) -> Option<VirtualIpv4> {
        self.records.get(&Self::normalize(fqdn)).map(|a| a.ipv4)
    }

    pub fn resolve_aaaa(&self, fqdn: &str) -> Option<VirtualIpv6> {
        self.records.get(&Self::normalize(fqdn)).map(|a| a.ipv6)
    }
}
