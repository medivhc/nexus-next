//! Mesh v2 节点发现记录、观测端点证明与无 I/O 状态机（R415 / Issue #400）。
//!
//! 设计约束：
//! - 严格遵守 `tools/check.py` `PURE` 约束：无 `unsafe`、无 `std::net`/文件 I/O、无系统时钟、无隐式 RNG；
//! - 发现层仅提供不可信拨号提示，真正准入与身份鉴权仍收口于 Noise_IKpsk2 与 `PreIssuedMeshAuth`；
//! - 写入 pkarr 的记录强制过滤私网/LAN/CGNAT/FakeIP 地址，且编码严格 <= 512 字节；
//! - 第三方观测到的反射地址通过独立的 `ObservedEndpointAttestation` 签名传递，绝不混入 `NodeRecord`。

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::types::{NetworkId, NodeId, NodeRole};

pub const NODE_RECORD_VERSION: u8 = 1;
pub const NODE_RECORD_DOMAIN: &[u8] = b"nexus/mesh-v2/node-record/v1";
pub const OBSERVED_ENDPOINT_DOMAIN: &[u8] = b"nexus/mesh-v2/observed-endpoint/v1";

/// 单条 pkarr 记录编码上限（满足 DNS/pkarr 载荷预算）。
pub const MAX_PKARR_RECORD_BYTES: usize = 512;
pub const MAX_PUBLIC_ENDPOINTS: usize = 4;
pub const MAX_PKARR_RELAY_HINTS: usize = 2;
pub const MAX_GOSSIP_RELAY_HINTS: usize = 4;

/// 墙钟偏移容忍上限（5 分钟）。
pub const MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;
/// 第三方观测反射地址的最大有效 TTL（60 秒）。
pub const MAX_ATTESTATION_TTL_MS: u32 = 60_000;

/// 分级凭证默认 TTL 与续期触发窗口（R415 拍板值）。
pub const ROUTER_PROOF_TTL_SECS: u64 = 30 * 24 * 3600;
pub const ROUTER_RENEW_WINDOW_MS: u64 = 10 * 24 * 3600 * 1000;
pub const LEAF_PROOF_TTL_SECS: u64 = 60 * 24 * 3600;
pub const LEAF_RENEW_WINDOW_MS: u64 = 20 * 24 * 3600 * 1000;

/// 节点发现能力位标志。
pub const CAP_ANCHOR: u32 = 1 << 0;
pub const CAP_RELAY: u32 = 1 << 1;
pub const CAP_INTRODUCER: u32 = 1 << 2;
pub const CAP_PUBLIC_BACKBONE: u32 = 1 << 3;

/// 纯逻辑 IP 地址表示（不依赖 `std::net`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EndpointIp {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl EndpointIp {
    pub fn is_loopback(self) -> bool {
        match self {
            Self::V4(v4) => v4[0] == 127,
            Self::V6(v6) => v6[..15] == [0u8; 15] && v6[15] == 1,
        }
    }

    pub fn is_globally_routable(self) -> bool {
        match self {
            Self::V4(v4) => is_globally_routable_v4(v4),
            Self::V6(v6) => is_globally_routable_v6(v6),
        }
    }
}

/// 纯逻辑端点地址（IP + 端口）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EndpointAddr {
    pub ip: EndpointIp,
    pub port: u16,
}

impl EndpointAddr {
    pub const fn v4(ip: [u8; 4], port: u16) -> Self {
        Self {
            ip: EndpointIp::V4(ip),
            port,
        }
    }

    pub const fn v6(ip: [u8; 16], port: u16) -> Self {
        Self {
            ip: EndpointIp::V6(ip),
            port,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoverySource {
    Seed,
    LocalCache,
    Pkarr,
    RelayView,
    Gossip,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryError {
    UnsupportedVersion(u8),
    WrongNetwork,
    UnauthorizedNode,
    RevokedNode,
    BadKey,
    BadSignature,
    Expired,
    FutureTimestamp,
    StaleSequence { incoming: u64, latest: u64 },
    TooManyEndpoints,
    TooManyRelayHints,
    NonPublicEndpointInPkarr(EndpointAddr),
    InvalidPort(EndpointAddr),
    PayloadTooLarge { size: usize, limit: usize },
    InvalidAttestationTtl(u32),
    SelfAttestation,
    UnauthorizedObserver,
    PkarrNoOverlap,
    EncodeError,
    DecodeError,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayHint {
    pub relay_id: [u8; 8],
    pub addr: EndpointAddr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRecord {
    pub version: u8,
    pub network_id: NetworkId,
    pub node_id: NodeId,
    pub roster_version: u64,
    pub min_epoch: u64,
    pub seq: u64,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
    pub role: NodeRole,
    pub caps: u32,
    pub public_endpoints: Vec<EndpointAddr>,
    pub relay_hints: Vec<RelayHint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedNodeRecord {
    pub record: NodeRecord,
    pub sig_lo: [u8; 32],
    pub sig_hi: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedEndpointBody {
    pub network_id: NetworkId,
    pub observer_id: NodeId,
    pub subject_id: NodeId,
    pub observed_addr: EndpointAddr,
    pub observed_at_ms: u64,
    pub ttl_ms: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedEndpointAttestation {
    pub body: ObservedEndpointBody,
    pub sig_lo: [u8; 32],
    pub sig_hi: [u8; 32],
}

fn is_globally_routable_v4(ip: [u8; 4]) -> bool {
    let [a, b, c, _] = ip;
    // 0.0.0.0/8 (本网/未指定), 10.0.0.0/8 (RFC 1918), 127.0.0.0/8 (回环), >= 224 (多播/保留/广播)
    if a == 0 || a == 10 || a == 127 || a >= 224 {
        return false;
    }
    // 100.64.0.0/10 (CGNAT / Mesh 虚拟段)
    if a == 100 && (64..=127).contains(&b) {
        return false;
    }
    // 169.254.0.0/16 (链路本地)
    if a == 169 && b == 254 {
        return false;
    }
    // 172.16.0.0/12 (RFC 1918)
    if a == 172 && (16..=31).contains(&b) {
        return false;
    }
    // 192.0.0.0/24 (IETF 协议保留), 192.0.2.0/24 (TEST-NET-1), 192.168.0.0/16 (RFC 1918)
    if a == 192 && ((b == 0 && (c == 0 || c == 2)) || b == 168) {
        return false;
    }
    // 198.18.0.0/15 (Benchmark / FakeIP 段)
    if a == 198 && (b == 18 || b == 19) {
        return false;
    }
    // 198.51.100.0/24 (TEST-NET-2), 203.0.113.0/24 (TEST-NET-3)
    if (a == 198 && b == 51 && c == 100) || (a == 203 && b == 0 && c == 113) {
        return false;
    }
    true
}

fn is_globally_routable_v6(ip: [u8; 16]) -> bool {
    // :: (未指定) 与 ::1 (回环)
    if ip[..15] == [0u8; 15] && (ip[15] == 0 || ip[15] == 1) {
        return false;
    }
    // ::ffff:a.b.c.d (IPv4 映射地址)
    if ip[..10] == [0u8; 10] && ip[10] == 0xff && ip[11] == 0xff {
        return is_globally_routable_v4([ip[12], ip[13], ip[14], ip[15]]);
    }
    // ff00::/8 (多播)
    if ip[0] == 0xff {
        return false;
    }
    // fc00::/7 (ULA，覆盖 FakeIP fc00::/18 与 Mesh fd00::/8)
    if (ip[0] & 0xfe) == 0xfc {
        return false;
    }
    // fe80::/10 (链路本地)
    if ip[0] == 0xfe && (ip[1] & 0xc0) == 0x80 {
        return false;
    }
    // 2001:db8::/32 (文档段)
    if ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x0d && ip[3] == 0xb8 {
        return false;
    }
    true
}

/// 过滤出可安全写入 pkarr 的公网端点（端口非 0 且 IP 为全局可路由）。
pub fn filter_public_endpoints(
    addrs: &[EndpointAddr],
    allow_loopback_lab: bool,
) -> Vec<EndpointAddr> {
    addrs
        .iter()
        .copied()
        .filter(|a| {
            a.port != 0
                && (a.ip.is_globally_routable() || (allow_loopback_lab && a.ip.is_loopback()))
        })
        .take(MAX_PUBLIC_ENDPOINTS)
        .collect()
}

fn sign_with_domain<T: Serialize>(
    ed_seed: &[u8; 32],
    domain: &[u8],
    payload: &T,
) -> Result<([u8; 32], [u8; 32]), DiscoveryError> {
    let body = postcard::to_allocvec(payload).map_err(|_| DiscoveryError::EncodeError)?;
    let mut msg = Vec::with_capacity(domain.len() + body.len());
    msg.extend_from_slice(domain);
    msg.extend_from_slice(&body);
    let sk = SigningKey::from_bytes(ed_seed);
    let sig = sk.sign(&msg).to_bytes();
    let mut lo = [0u8; 32];
    let mut hi = [0u8; 32];
    lo.copy_from_slice(&sig[..32]);
    hi.copy_from_slice(&sig[32..]);
    Ok((lo, hi))
}

fn verify_with_domain<T: Serialize>(
    pub_bytes: &[u8; 32],
    domain: &[u8],
    payload: &T,
    sig_lo: &[u8; 32],
    sig_hi: &[u8; 32],
) -> Result<(), DiscoveryError> {
    let vk = VerifyingKey::from_bytes(pub_bytes).map_err(|_| DiscoveryError::BadKey)?;
    if vk.is_weak() {
        return Err(DiscoveryError::BadKey);
    }
    let body = postcard::to_allocvec(payload).map_err(|_| DiscoveryError::EncodeError)?;
    let mut msg = Vec::with_capacity(domain.len() + body.len());
    msg.extend_from_slice(domain);
    msg.extend_from_slice(&body);
    let mut sig_bytes = [0u8; 64];
    sig_bytes[..32].copy_from_slice(sig_lo);
    sig_bytes[32..].copy_from_slice(sig_hi);
    let sig = Signature::from_bytes(&sig_bytes);
    vk.verify(&msg, &sig)
        .map_err(|_| DiscoveryError::BadSignature)
}

impl SignedNodeRecord {
    pub fn sign(ed_seed: &[u8; 32], record: NodeRecord) -> Result<Self, DiscoveryError> {
        if record.version != NODE_RECORD_VERSION {
            return Err(DiscoveryError::UnsupportedVersion(record.version));
        }
        let sk = SigningKey::from_bytes(ed_seed);
        if NodeId(sk.verifying_key().to_bytes()) != record.node_id {
            return Err(DiscoveryError::BadKey);
        }
        let (sig_lo, sig_hi) = sign_with_domain(ed_seed, NODE_RECORD_DOMAIN, &record)?;
        Ok(Self {
            record,
            sig_lo,
            sig_hi,
        })
    }

    /// 面向 pkarr 的紧凑编码：强制校验无私网地址泄漏、RelayHint <= 2 且总长 <= 512 字节。
    pub fn encode_for_pkarr(&self, allow_loopback_lab: bool) -> Result<Vec<u8>, DiscoveryError> {
        if self.record.public_endpoints.len() > MAX_PUBLIC_ENDPOINTS {
            return Err(DiscoveryError::TooManyEndpoints);
        }
        if self.record.relay_hints.len() > MAX_PKARR_RELAY_HINTS {
            return Err(DiscoveryError::TooManyRelayHints);
        }
        for &addr in &self.record.public_endpoints {
            if addr.port == 0 {
                return Err(DiscoveryError::InvalidPort(addr));
            }
            let allowed =
                addr.ip.is_globally_routable() || (allow_loopback_lab && addr.ip.is_loopback());
            if !allowed {
                return Err(DiscoveryError::NonPublicEndpointInPkarr(addr));
            }
        }
        let bytes = postcard::to_allocvec(self).map_err(|_| DiscoveryError::EncodeError)?;
        if bytes.len() > MAX_PKARR_RECORD_BYTES {
            return Err(DiscoveryError::PayloadTooLarge {
                size: bytes.len(),
                limit: MAX_PKARR_RECORD_BYTES,
            });
        }
        Ok(bytes)
    }

    pub fn decode_postcard(bytes: &[u8]) -> Result<Self, DiscoveryError> {
        postcard::from_bytes(bytes).map_err(|_| DiscoveryError::DecodeError)
    }
}

impl ObservedEndpointAttestation {
    pub fn sign(
        observer_seed: &[u8; 32],
        body: ObservedEndpointBody,
    ) -> Result<Self, DiscoveryError> {
        if body.observer_id == body.subject_id {
            return Err(DiscoveryError::SelfAttestation);
        }
        if body.ttl_ms == 0 || body.ttl_ms > MAX_ATTESTATION_TTL_MS {
            return Err(DiscoveryError::InvalidAttestationTtl(body.ttl_ms));
        }
        if body.observed_addr.port == 0 {
            return Err(DiscoveryError::InvalidPort(body.observed_addr));
        }
        let sk = SigningKey::from_bytes(observer_seed);
        if NodeId(sk.verifying_key().to_bytes()) != body.observer_id {
            return Err(DiscoveryError::BadKey);
        }
        let (sig_lo, sig_hi) = sign_with_domain(observer_seed, OBSERVED_ENDPOINT_DOMAIN, &body)?;
        Ok(Self {
            body,
            sig_lo,
            sig_hi,
        })
    }

    pub fn verify(
        &self,
        expected_network: NetworkId,
        authorized_observers: &BTreeSet<NodeId>,
        wall_now_ms: u64,
    ) -> Result<(), DiscoveryError> {
        if self.body.network_id != expected_network {
            return Err(DiscoveryError::WrongNetwork);
        }
        if self.body.observer_id == self.body.subject_id {
            return Err(DiscoveryError::SelfAttestation);
        }
        if !authorized_observers.contains(&self.body.observer_id) {
            return Err(DiscoveryError::UnauthorizedObserver);
        }
        if self.body.ttl_ms == 0 || self.body.ttl_ms > MAX_ATTESTATION_TTL_MS {
            return Err(DiscoveryError::InvalidAttestationTtl(self.body.ttl_ms));
        }
        if self.body.observed_addr.port == 0 {
            return Err(DiscoveryError::InvalidPort(self.body.observed_addr));
        }
        if self.body.observed_at_ms > wall_now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
            return Err(DiscoveryError::FutureTimestamp);
        }
        let expires_at = self
            .body
            .observed_at_ms
            .saturating_add(u64::from(self.body.ttl_ms));
        if wall_now_ms >= expires_at {
            return Err(DiscoveryError::Expired);
        }
        verify_with_domain(
            &self.body.observer_id.0,
            OBSERVED_ENDPOINT_DOMAIN,
            &self.body,
            &self.sig_lo,
            &self.sig_hi,
        )
    }
}

/// 校验 pkarr 发布集与查询集是否存在交集（根治 2026-12-23 端点错位失明）。
pub fn validate_pkarr_overlap(
    publish_urls: &[String],
    query_urls: &[String],
) -> Result<(), DiscoveryError> {
    let norm = |s: &str| s.trim().trim_end_matches('/').to_ascii_lowercase();
    let pub_set: BTreeSet<String> = publish_urls
        .iter()
        .map(|s| norm(s))
        .filter(|s| !s.is_empty())
        .collect();
    let qry_set: BTreeSet<String> = query_urls
        .iter()
        .map(|s| norm(s))
        .filter(|s| !s.is_empty())
        .collect();
    if pub_set.is_empty() || qry_set.is_empty() || pub_set.is_disjoint(&qry_set) {
        return Err(DiscoveryError::PkarrNoOverlap);
    }
    Ok(())
}

/// 判断本机凭证是否进入自动续期窗口（对齐 R415 分级策略与 `min_epoch` 轮换）。
pub fn should_renew_proof(
    role: NodeRole,
    proof_epoch: u64,
    proof_expires_at_ms: u64,
    network_min_epoch: u64,
    wall_now_ms: u64,
) -> bool {
    if proof_epoch < network_min_epoch {
        return true;
    }
    let window_ms = match role {
        NodeRole::Router => ROUTER_RENEW_WINDOW_MS,
        NodeRole::Leaf => LEAF_RENEW_WINDOW_MS,
    };
    proof_expires_at_ms.saturating_sub(wall_now_ms) <= window_ms
}

/// 节点发现纯逻辑状态机：负责五步准入校验、单调 `seq` 防重放与名册撤销驱逐。
#[derive(Debug, Clone)]
pub struct DiscoveryStore {
    network_id: NetworkId,
    authorized_members: BTreeSet<NodeId>,
    revoked_peers: BTreeSet<NodeId>,
    records: BTreeMap<NodeId, SignedNodeRecord>,
    last_seen_seq: BTreeMap<NodeId, u64>,
    attestations: BTreeMap<(NodeId, NodeId), ObservedEndpointAttestation>,
}

impl DiscoveryStore {
    pub fn new(network_id: NetworkId, authorized_members: BTreeSet<NodeId>) -> Self {
        Self {
            network_id,
            authorized_members,
            revoked_peers: BTreeSet::new(),
            records: BTreeMap::new(),
            last_seen_seq: BTreeMap::new(),
            attestations: BTreeMap::new(),
        }
    }

    /// 五步 fail-closed 准入校验并写入发现缓存；返回 `Ok(true)` 表示记录已更新。
    pub fn ingest_record(
        &mut self,
        mut signed: SignedNodeRecord,
        source: DiscoverySource,
        wall_now_ms: u64,
        allow_loopback_lab: bool,
    ) -> Result<bool, DiscoveryError> {
        let rec = &signed.record;
        if rec.version != NODE_RECORD_VERSION {
            return Err(DiscoveryError::UnsupportedVersion(rec.version));
        }
        // 1. 网络隔离
        if rec.network_id != self.network_id {
            return Err(DiscoveryError::WrongNetwork);
        }
        // 2. 成员与撤销校验
        if self.revoked_peers.contains(&rec.node_id) {
            return Err(DiscoveryError::RevokedNode);
        }
        if !self.authorized_members.contains(&rec.node_id) {
            return Err(DiscoveryError::UnauthorizedNode);
        }
        // 3. 边界与时钟校验
        if rec.public_endpoints.len() > MAX_PUBLIC_ENDPOINTS {
            return Err(DiscoveryError::TooManyEndpoints);
        }
        let max_relays = if source == DiscoverySource::Pkarr {
            MAX_PKARR_RELAY_HINTS
        } else {
            MAX_GOSSIP_RELAY_HINTS
        };
        if rec.relay_hints.len() > max_relays {
            return Err(DiscoveryError::TooManyRelayHints);
        }
        if rec.issued_at_ms > wall_now_ms.saturating_add(MAX_CLOCK_SKEW_MS) {
            return Err(DiscoveryError::FutureTimestamp);
        }
        if wall_now_ms >= rec.expires_at_ms {
            return Err(DiscoveryError::Expired);
        }
        // 4. Ed25519 验签（含弱公钥拒绝）
        verify_with_domain(
            &rec.node_id.0,
            NODE_RECORD_DOMAIN,
            rec,
            &signed.sig_lo,
            &signed.sig_hi,
        )?;
        // 5. 单调 seq 防重放
        if let Some(&latest) = self.last_seen_seq.get(&rec.node_id) {
            if rec.seq <= latest {
                return Err(DiscoveryError::StaleSequence {
                    incoming: rec.seq,
                    latest,
                });
            }
        }
        // pkarr 来源强制剔除任何非公网地址，防私网污染
        if source == DiscoverySource::Pkarr {
            signed.record.public_endpoints =
                filter_public_endpoints(&signed.record.public_endpoints, allow_loopback_lab);
        } else {
            signed.record.public_endpoints.retain(|a| a.port != 0);
        }

        let nid = signed.record.node_id;
        let seq = signed.record.seq;
        self.last_seen_seq.insert(nid, seq);
        self.records.insert(nid, signed);
        Ok(true)
    }

    pub fn ingest_attestation(
        &mut self,
        att: ObservedEndpointAttestation,
        authorized_observers: &BTreeSet<NodeId>,
        wall_now_ms: u64,
    ) -> Result<(), DiscoveryError> {
        if self.revoked_peers.contains(&att.body.subject_id)
            || !self.authorized_members.contains(&att.body.subject_id)
        {
            return Err(DiscoveryError::UnauthorizedNode);
        }
        att.verify(self.network_id, authorized_observers, wall_now_ms)?;
        self.attestations
            .insert((att.body.subject_id, att.body.observer_id), att);
        Ok(())
    }

    /// 响应 `SignedRoster` 更新：同步成员集、永久拉黑被撤销节点，并返回需传递给
    /// `MeshDaemon::update_min_epoch_and_revoke` 的驱逐列表。
    pub fn apply_roster_update(
        &mut self,
        new_members: BTreeSet<NodeId>,
        explicitly_revoked: &[NodeId],
    ) -> Vec<NodeId> {
        let mut evicted: BTreeSet<NodeId> = self
            .authorized_members
            .difference(&new_members)
            .copied()
            .collect();
        for &id in explicitly_revoked {
            evicted.insert(id);
        }
        for &id in &evicted {
            self.revoked_peers.insert(id);
            self.records.remove(&id);
            self.attestations
                .retain(|(subj, obs), _| *subj != id && *obs != id);
        }
        self.authorized_members = new_members;
        evicted.into_iter().collect()
    }

    pub fn get_record(&self, node_id: &NodeId) -> Option<&SignedNodeRecord> {
        self.records.get(node_id)
    }

    pub fn candidate_endpoints(&self, node_id: &NodeId, wall_now_ms: u64) -> Vec<EndpointAddr> {
        let mut out = Vec::new();
        if let Some(sr) = self.records.get(node_id) {
            if wall_now_ms < sr.record.expires_at_ms {
                out.extend(sr.record.public_endpoints.iter().copied());
            }
        }
        for ((subj, _), att) in &self.attestations {
            if subj == node_id {
                let exp = att
                    .body
                    .observed_at_ms
                    .saturating_add(u64::from(att.body.ttl_ms));
                if wall_now_ms < exp && !out.contains(&att.body.observed_addr) {
                    out.push(att.body.observed_addr);
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    // R415 Phase A (Issue #400): discovery record, attestation, overlap & revocation unit tests.
    use super::*;

    fn mk_node(seed_byte: u8) -> ([u8; 32], NodeId) {
        let seed = [seed_byte; 32];
        let pubkey = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        (seed, NodeId(pubkey))
    }

    fn mk_record(net: NetworkId, node_id: NodeId, seq: u64, now_ms: u64) -> NodeRecord {
        NodeRecord {
            version: NODE_RECORD_VERSION,
            network_id: net,
            node_id,
            roster_version: 5,
            min_epoch: 1,
            seq,
            issued_at_ms: now_ms,
            expires_at_ms: now_ms + 3_600_000,
            role: NodeRole::Router,
            caps: CAP_ANCHOR | CAP_INTRODUCER,
            public_endpoints: vec![EndpointAddr::v4([203, 0, 114, 10], 34500)],
            relay_hints: vec![RelayHint {
                relay_id: [0xAB; 8],
                addr: EndpointAddr::v4([198, 51, 101, 20], 443),
            }],
        }
    }

    #[test]
    fn pkarr_encoding_stays_under_512b_and_blocks_private_ips() {
        let net = NetworkId([0x11; 32]);
        let (seed, nid) = mk_node(0x22);
        let now = 1_700_000_000_000;

        let ok_rec = SignedNodeRecord::sign(&seed, mk_record(net, nid, 1, now)).unwrap();
        let encoded = ok_rec.encode_for_pkarr(false).unwrap();
        assert!(encoded.len() <= MAX_PKARR_RECORD_BYTES);
        assert_eq!(SignedNodeRecord::decode_postcard(&encoded).unwrap(), ok_rec);

        let bad_addrs = [
            EndpointAddr::v4([192, 168, 1, 10], 34500),
            EndpointAddr::v4([10, 0, 0, 5], 34500),
            EndpointAddr::v4([100, 64, 0, 2], 34500),
            EndpointAddr::v4([198, 18, 0, 5], 34500),
            EndpointAddr::v4([127, 0, 0, 1], 34500),
            EndpointAddr::v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2], 34500),
            EndpointAddr::v6(
                [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                34500,
            ),
        ];
        for bad in bad_addrs {
            let mut rec = mk_record(net, nid, 2, now);
            rec.public_endpoints = vec![bad];
            let signed = SignedNodeRecord::sign(&seed, rec).unwrap();
            assert!(
                matches!(
                    signed.encode_for_pkarr(false),
                    Err(DiscoveryError::NonPublicEndpointInPkarr(_))
                ),
                "expected rejection for {bad:?}"
            );
        }
    }

    #[test]
    fn store_enforces_five_step_validation_replay_and_roster_revocation() {
        let net = NetworkId([0x11; 32]);
        let (seed_a, id_a) = mk_node(0x22);
        let (_, id_b) = mk_node(0x33);
        let now = 1_700_000_000_000;

        let members = BTreeSet::from([id_a, id_b]);
        let mut store = DiscoveryStore::new(net, members);

        let rec10 = SignedNodeRecord::sign(&seed_a, mk_record(net, id_a, 10, now)).unwrap();
        assert_eq!(
            store.ingest_record(rec10.clone(), DiscoverySource::Pkarr, now + 1000, false),
            Ok(true)
        );

        assert!(matches!(
            store.ingest_record(rec10, DiscoverySource::Gossip, now + 2000, false),
            Err(DiscoveryError::StaleSequence {
                incoming: 10,
                latest: 10
            })
        ));

        let mut tampered = SignedNodeRecord::sign(&seed_a, mk_record(net, id_a, 11, now)).unwrap();
        tampered.record.caps = 0;
        assert_eq!(
            store.ingest_record(tampered, DiscoverySource::Gossip, now + 2000, false),
            Err(DiscoveryError::BadSignature)
        );

        let evicted = store.apply_roster_update(BTreeSet::from([id_b]), &[]);
        assert_eq!(evicted, vec![id_a]);
        assert!(store.get_record(&id_a).is_none());

        let rec99 = SignedNodeRecord::sign(&seed_a, mk_record(net, id_a, 99, now)).unwrap();
        assert_eq!(
            store.ingest_record(rec99, DiscoverySource::Pkarr, now + 3000, false),
            Err(DiscoveryError::RevokedNode)
        );
    }

    #[test]
    fn observed_attestation_requires_authorized_observer_and_short_ttl() {
        let net = NetworkId([0x11; 32]);
        let (obs_seed, obs_id) = mk_node(0x44);
        let (_, subj_id) = mk_node(0x55);
        let now = 1_700_000_000_000;

        let addr = EndpointAddr::v4([198, 51, 101, 99], 51820);
        let body = ObservedEndpointBody {
            network_id: net,
            observer_id: obs_id,
            subject_id: subj_id,
            observed_addr: addr,
            observed_at_ms: now,
            ttl_ms: 30_000,
        };
        let att = ObservedEndpointAttestation::sign(&obs_seed, body).unwrap();

        let mut store = DiscoveryStore::new(net, BTreeSet::from([obs_id, subj_id]));
        assert_eq!(
            store.ingest_attestation(att.clone(), &BTreeSet::new(), now + 1000),
            Err(DiscoveryError::UnauthorizedObserver)
        );

        let auth_obs = BTreeSet::from([obs_id]);
        assert_eq!(
            store.ingest_attestation(att, &auth_obs, now + 1000),
            Ok(())
        );
        assert_eq!(store.candidate_endpoints(&subj_id, now + 1000), vec![addr]);
        assert!(store.candidate_endpoints(&subj_id, now + 35_000).is_empty());
    }

    #[test]
    fn pkarr_overlap_and_proof_renewal_window_guards() {
        assert!(validate_pkarr_overlap(
            &["https://signal.example.com/".into()],
            &[
                "https://signal.example.com".into(),
                "https://dns.iroh.link".into()
            ],
        )
        .is_ok());
        assert_eq!(
            validate_pkarr_overlap(
                &["http://tencent-vps:3341".into()],
                &["https://dns.iroh.link".into()],
            ),
            Err(DiscoveryError::PkarrNoOverlap)
        );

        let now = 1_700_000_000_000;
        assert!(!should_renew_proof(
            NodeRole::Router,
            1,
            now + 11 * 86_400_000,
            1,
            now
        ));
        assert!(should_renew_proof(
            NodeRole::Router,
            1,
            now + 9 * 86_400_000,
            1,
            now
        ));
        assert!(!should_renew_proof(
            NodeRole::Leaf,
            1,
            now + 25 * 86_400_000,
            1,
            now
        ));
        assert!(should_renew_proof(
            NodeRole::Leaf,
            1,
            now + 19 * 86_400_000,
            1,
            now
        ));
        assert!(should_renew_proof(
            NodeRole::Leaf,
            1,
            now + 50 * 86_400_000,
            2,
            now
        ));
    }
}
