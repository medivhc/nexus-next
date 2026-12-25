//! 连接配置（R126–R133）：根密钥签名、独立于名册的网络连接策略，以及转接与可达性通告。
//!
//! - [`ConnectivityConfig`]：中继候选池、碰头服务候选池和 Peer Transit 策略。由网络根密钥签名，
//!   绑定 `network_root`、签发时的名册版本和单调递增的 `revision`。旧设备不认识它，照样使用名册。
//! - [`TransitCapability`]：转接节点签给发起方的短期凭证，绑定发起方、目标、转接节点、有效期和资源上限。
//! - [`ReachabilityAdvertisement`]：节点签名的可达性通告，只包含实际活跃连接背书的条目，带观测时间和有效期。
//!
//! 运行时数据（RTT、健康状态、当前 home relay）不进这些签名对象（设计 §2.3）。

use crate::crypto::{canonical, PublicKey, Purpose, SecretKey, Signature};
use crate::path::valid_segment;
use crate::{NodeId, Timestamp};
use core::fmt;
use serde::{Deserialize, Serialize};

/// 本实现支持的连接配置格式版本。
pub const SCHEMA_VERSION: u16 = 1;
/// 可达性通告的最短发布周期（设计 §6.4）。
pub const REACHABILITY_MIN_PERIOD_MS: u64 = 30_000;
/// 可达性通告的有效期：过期立即从候选路径中移除。
pub const REACHABILITY_TTL_MS: u64 = 90_000;
/// 转接凭证的最长有效期。
pub const TRANSIT_CAPABILITY_MAX_TTL_MS: u64 = 15 * 60_000;
/// 转接凭证 `issued_at` 的时钟容差（R195）：签发节点（转接节点）与校验方（发起方）
/// 是两台机器，时钟可以差一点。实测远端节点比发起方快约 0.85 秒时，零容差校验会把
/// 刚签发的凭证判为「尚未生效」，发起方永远连不上。30 秒与 agent 凭据
/// `authz::CERT_NOT_BEFORE_SKEW_MS` 的既有取值一致，足够覆盖 NTP 校准范围内的偏移，
/// 又只占凭证最长有效期（15 分钟）的 1/30。只放宽生效侧，过期侧不放宽（见 `verify`）。
pub const TRANSIT_CAPABILITY_CLOCK_LEEWAY_MS: u64 = 30_000;
/// 每类候选的上限：防止一份配置撑爆 RelayMap 和探测预算。
pub const MAX_CANDIDATES: usize = 32;

/// 中继候选的可达范围。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RelayScope {
    /// 公网可达。
    Wan,
    /// 只在声明的局域网内可达（LAN Gateway 的中继），不得作为公网地址分发。
    Lan,
}

impl RelayScope {
    pub fn as_str(self) -> &'static str {
        match self {
            RelayScope::Wan => "wan",
            RelayScope::Lan => "lan",
        }
    }
}

/// 中继具备的能力。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RelayCapability {
    /// 转发端到端加密的数据包。
    Forward,
    /// 提供 QUIC 地址探测（iroh QAD）。
    QuicAddrDiscovery,
    /// 入口按名册成员准入（`--serve-relay` 的成员中继），不是匿名公共中继。
    MemberAdmission,
}

impl RelayCapability {
    pub fn as_str(self) -> &'static str {
        match self {
            RelayCapability::Forward => "forward",
            RelayCapability::QuicAddrDiscovery => "quic-addr-discovery",
            RelayCapability::MemberAdmission => "member-admission",
        }
    }
}

/// 一个中继候选的稳定配置（设计 §2.2）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayCandidate {
    /// 网络内唯一标识，合法的路径段。
    pub id: String,
    pub url: String,
    /// 管理侧声明的区域标签。
    pub region: Option<String>,
    pub scope: RelayScope,
    /// 显式允许非 TLS（http://）传输。
    pub insecure: bool,
    /// 越小越优先。
    pub priority: u8,
    pub capabilities: Vec<RelayCapability>,
    /// 由网络里哪台设备提供（`--serve-relay` / `--gateway`）；外部中继为空。
    pub served_by: Option<NodeId>,
    /// LAN 范围：中继所在的网段（例如 `192.168.1.0/24`）。只有本机地址在这个网段里的成员才用它。
    pub lan_prefix: Option<String>,
}

/// 一个碰头服务候选。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RendezvousCandidate {
    pub id: String,
    pub url: String,
    pub region: Option<String>,
    pub priority: u8,
    pub insecure: bool,
}

/// 哪些设备可以承担转接（管理侧授权）。本机还必须自己打开服务（`nexus transit enable`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransitServers {
    /// 不授权任何设备承担转接。
    Disabled,
    /// 任何名册成员设备（仍需本机打开）。
    AnyMember,
    /// 只授权这些设备。
    Listed(Vec<NodeId>),
}

/// Peer Transit 的网络策略（设计 §6.3）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitPolicy {
    /// 名册成员设备是否可以发起转接。
    pub requests_allowed: bool,
    pub servers: TransitServers,
    /// 被撤销转接服务权限的设备：优先于 `servers`。
    pub denied_servers: Vec<NodeId>,
}

impl Default for TransitPolicy {
    /// 默认：成员可以发起，任何成员设备都可以承担（R188：所有节点默认开启转接；本机仍可 `nexus transit disable`，
    /// 管理员仍可 `nexus transit policy --servers disabled` 或 `--deny` 收回）。
    fn default() -> Self {
        Self { requests_allowed: true, servers: TransitServers::AnyMember, denied_servers: Vec::new() }
    }
}

impl TransitPolicy {
    /// R188 之前的默认策略（没有设备被授权承担）。管理设备据此把旧网络升级到新默认值，只做一次。
    pub fn is_legacy_default(&self) -> bool {
        self.requests_allowed && self.servers == TransitServers::Disabled && self.denied_servers.is_empty()
    }
}

impl TransitPolicy {
    /// 管理策略是否授权 `node` 承担转接。
    pub fn server_authorized(&self, node: NodeId) -> bool {
        if self.denied_servers.contains(&node) {
            return false;
        }
        match &self.servers {
            TransitServers::Disabled => false,
            TransitServers::AnyMember => true,
            TransitServers::Listed(list) => list.contains(&node),
        }
    }
}

/// 网络的连接配置（设计 §2.2）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectivityConfig {
    pub schema_version: u16,
    /// 单调递增。新配置必须严格大于旧的。
    pub revision: u64,
    pub network_root: PublicKey,
    /// 签发时的名册版本。
    pub roster_version: u64,
    pub issued_at: Timestamp,
    pub relay_candidates: Vec<RelayCandidate>,
    pub rendezvous_candidates: Vec<RendezvousCandidate>,
    pub transit_policy: TransitPolicy,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedConnectivityConfig {
    pub config: ConnectivityConfig,
    pub signature: Signature,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectivityError {
    WrongNetwork,
    BadSignature,
    /// 格式版本较新：本机不认识，忽略这份配置，继续用已有的。
    UnsupportedSchema(u16),
    NotNewer { current: u64, candidate: u64 },
    InvalidId(String),
    DuplicateId(String),
    InvalidUrl(String),
    /// 非 TLS 地址没有显式标记 insecure。
    InsecureNotAllowed(String),
    InvalidLanPrefix(String),
    TooMany,
}

impl fmt::Display for ConnectivityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConnectivityError::WrongNetwork => f.write_str("连接配置不属于本网络"),
            ConnectivityError::BadSignature => f.write_str("连接配置签名无效"),
            ConnectivityError::UnsupportedSchema(v) => write!(f, "连接配置格式版本 {v} 较新，本机不认识：请升级"),
            ConnectivityError::NotNewer { current, candidate } => {
                write!(f, "连接配置版本 {candidate} 不比当前的 {current} 新")
            }
            ConnectivityError::InvalidId(id) => write!(f, "候选标识 {id:?} 不合法：只能用字母、数字、- 和 _"),
            ConnectivityError::DuplicateId(id) => write!(f, "候选标识 {id} 重复"),
            ConnectivityError::InvalidUrl(u) => write!(f, "地址 {u:?} 不合法：应当是 https://主机[:端口][/路径]"),
            ConnectivityError::InsecureNotAllowed(u) => {
                write!(f, "{u} 不是 TLS 地址：中继会看到连接元数据（双方标识、时间、流量大小）；确认风险后用 --insecure 显式允许")
            }
            ConnectivityError::InvalidLanPrefix(p) => write!(f, "局域网网段 {p:?} 不合法：应当是 IPv4/前缀，例如 192.168.1.0/24"),
            ConnectivityError::TooMany => write!(f, "候选太多：每类最多 {MAX_CANDIDATES} 个"),
        }
    }
}

/// 解析 `http(s)://主机[:端口][/路径]`，返回 (是否 TLS, 主机)。
pub fn parse_service_url(url: &str) -> Option<(bool, &str)> {
    let (rest, tls) = match url.strip_prefix("https://") {
        Some(r) => (r, true),
        None => (url.strip_prefix("http://")?, false),
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains(['?', '#', '@', ' ']) || rest.contains([' ', '#']) {
        return None;
    }
    let host = if let Some(v6) = authority.strip_prefix('[') {
        let (h, after) = v6.split_once(']')?;
        if !(after.is_empty() || after.strip_prefix(':').is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))) {
            return None;
        }
        h
    } else {
        match authority.rsplit_once(':') {
            Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
            Some(_) => return None,
            None => authority,
        }
    };
    if host.is_empty() {
        return None;
    }
    Some((tls, host))
}

/// 解析 IPv4 网段 `a.b.c.d/n`。
pub fn parse_ipv4_prefix(s: &str) -> Option<([u8; 4], u8)> {
    let (ip, len) = s.split_once('/')?;
    let len: u8 = len.parse().ok()?;
    if len > 32 {
        return None;
    }
    let mut out = [0u8; 4];
    let mut parts = ip.split('.');
    for b in &mut out {
        *b = parts.next()?.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some((out, len))
}

/// `addr` 是否在网段 `prefix` 里。
pub fn ipv4_in_prefix(addr: [u8; 4], prefix: &str) -> bool {
    let Some((net, len)) = parse_ipv4_prefix(prefix) else { return false };
    if len == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - u32::from(len));
    (u32::from_be_bytes(addr) & mask) == (u32::from_be_bytes(net) & mask)
}

fn check_url(url: &str, insecure: bool) -> Result<(), ConnectivityError> {
    let (tls, _) = parse_service_url(url).ok_or_else(|| ConnectivityError::InvalidUrl(url.to_string()))?;
    if !tls && !insecure {
        return Err(ConnectivityError::InsecureNotAllowed(url.to_string()));
    }
    Ok(())
}

impl ConnectivityConfig {
    /// 一份空配置：网络还没有配置任何候选时的起点。
    pub fn empty(network_root: PublicKey, roster_version: u64, issued_at: Timestamp) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            revision: 0,
            network_root,
            roster_version,
            issued_at,
            relay_candidates: Vec::new(),
            rendezvous_candidates: Vec::new(),
            transit_policy: TransitPolicy::default(),
        }
    }

    pub fn sign(self, root: &SecretKey) -> SignedConnectivityConfig {
        let signature = root.sign(Purpose::ConnectivityConfig, &canonical(&self));
        SignedConnectivityConfig { config: self, signature }
    }

    pub fn relay(&self, id: &str) -> Option<&RelayCandidate> {
        self.relay_candidates.iter().find(|r| r.id == id)
    }

    pub fn rendezvous(&self, id: &str) -> Option<&RendezvousCandidate> {
        self.rendezvous_candidates.iter().find(|r| r.id == id)
    }

    /// 内容是否自洽：标识合法且不重复、地址合法、非 TLS 显式标记。
    pub fn validate(&self) -> Result<(), ConnectivityError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ConnectivityError::UnsupportedSchema(self.schema_version));
        }
        if self.relay_candidates.len() > MAX_CANDIDATES || self.rendezvous_candidates.len() > MAX_CANDIDATES {
            return Err(ConnectivityError::TooMany);
        }
        for (i, r) in self.relay_candidates.iter().enumerate() {
            if !valid_segment(&r.id) {
                return Err(ConnectivityError::InvalidId(r.id.clone()));
            }
            if self.relay_candidates[..i].iter().any(|e| e.id == r.id) {
                return Err(ConnectivityError::DuplicateId(r.id.clone()));
            }
            check_url(&r.url, r.insecure)?;
            if let Some(p) = &r.lan_prefix {
                if parse_ipv4_prefix(p).is_none() {
                    return Err(ConnectivityError::InvalidLanPrefix(p.clone()));
                }
            }
        }
        for (i, r) in self.rendezvous_candidates.iter().enumerate() {
            if !valid_segment(&r.id) {
                return Err(ConnectivityError::InvalidId(r.id.clone()));
            }
            if self.rendezvous_candidates[..i].iter().any(|e| e.id == r.id) {
                return Err(ConnectivityError::DuplicateId(r.id.clone()));
            }
            check_url(&r.url, r.insecure)?;
        }
        Ok(())
    }
}

impl SignedConnectivityConfig {
    /// 校验网络归属、签名和内容。
    pub fn verify(&self, trusted_root: &PublicKey) -> Result<&ConnectivityConfig, ConnectivityError> {
        if self.config.network_root != *trusted_root {
            return Err(ConnectivityError::WrongNetwork);
        }
        if !trusted_root.verify(Purpose::ConnectivityConfig, &canonical(&self.config), &self.signature) {
            return Err(ConnectivityError::BadSignature);
        }
        self.config.validate()?;
        Ok(&self.config)
    }

    /// 校验并确认比 `current` 新（`revision` 严格递增）。
    pub fn accept_update(
        &self,
        current: Option<&SignedConnectivityConfig>,
        trusted_root: &PublicKey,
    ) -> Result<(), ConnectivityError> {
        self.verify(trusted_root)?;
        if let Some(cur) = current {
            if self.config.revision <= cur.config.revision {
                return Err(ConnectivityError::NotNewer { current: cur.config.revision, candidate: self.config.revision });
            }
        }
        Ok(())
    }
}

/// 转接的资源上限（设计 §6.3）。`0` 表示不限。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitLimits {
    pub max_connections: u32,
    /// 每秒字节数。
    pub max_bandwidth: u64,
    /// 单个凭证的总字节数。
    pub max_bytes: u64,
    /// 单个凭证的最长时长（毫秒）。
    pub max_duration_ms: u64,
}

/// 转接节点 `transit` 签给 `requester` 的短期凭证：允许它经本节点连到 `target`（设计 §6.2）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitCapability {
    pub network_root: PublicKey,
    pub requester: NodeId,
    pub target: NodeId,
    pub transit: NodeId,
    pub issued_at: Timestamp,
    pub not_after: Timestamp,
    pub nonce: [u8; 16],
    pub limits: TransitLimits,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTransitCapability {
    pub capability: TransitCapability,
    pub signature: Signature,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransitCapabilityError {
    BadSignature,
    WrongNetwork,
    Expired,
    NotYetValid,
    TooLong,
}

impl fmt::Display for TransitCapabilityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            TransitCapabilityError::BadSignature => "转接凭证签名无效",
            TransitCapabilityError::WrongNetwork => "转接凭证不属于本网络",
            TransitCapabilityError::Expired => "转接凭证已过期",
            TransitCapabilityError::NotYetValid => "转接凭证尚未生效",
            TransitCapabilityError::TooLong => "转接凭证的有效期超过上限",
        })
    }
}

impl TransitCapability {
    pub fn sign(self, transit_key: &SecretKey) -> SignedTransitCapability {
        let signature = transit_key.sign(Purpose::TransitCapability, &canonical(&self));
        SignedTransitCapability { capability: self, signature }
    }
}

impl SignedTransitCapability {
    /// 校验签名（由 `transit` 节点的设备私钥签）、网络和有效期。
    pub fn verify(&self, network_root: &PublicKey, now: Timestamp) -> Result<&TransitCapability, TransitCapabilityError> {
        let c = &self.capability;
        if !c.transit.public_key().verify(Purpose::TransitCapability, &canonical(c), &self.signature) {
            return Err(TransitCapabilityError::BadSignature);
        }
        if c.network_root != *network_root {
            return Err(TransitCapabilityError::WrongNetwork);
        }
        if c.not_after.millis_since(c.issued_at) > TRANSIT_CAPABILITY_MAX_TTL_MS {
            return Err(TransitCapabilityError::TooLong);
        }
        // 生效侧给时钟容差（R195）：签发节点的时钟比本机快时，刚签发的凭证
        // issued_at 在本机看来还在未来。凭证是转接节点响应本次请求当场签发的，
        // 容差内提前接受不等于在授权决定之前放行。
        if now.0.saturating_add(TRANSIT_CAPABILITY_CLOCK_LEEWAY_MS) < c.issued_at.0 {
            return Err(TransitCapabilityError::NotYetValid);
        }
        // 过期侧不给容差（与 agent 凭据 not_before 放宽、not_after 严格的既有做法一致）：
        // 凭证签发后立即校验、默认有效期 10 分钟，校验方时钟偏快几十秒不会让新凭证
        // 误判过期；给过期侧容差只会把凭证的可用窗口延长到签发方意图之外。
        // not_after <= issued_at 的空窗口也在这里拒绝：生效侧容差下它否则可能被接受。
        if c.not_after <= c.issued_at || now >= c.not_after {
            return Err(TransitCapabilityError::Expired);
        }
        Ok(c)
    }
}

/// 一条可达性：发布者当前有一条到 `target` 的活跃连接。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReachabilityEntry {
    pub target: NodeId,
    /// `direct` 或 `relay`（发布者到目标的实际活跃路径类型）。
    pub path: String,
    pub rtt_ms: Option<u32>,
}

/// 节点签名的可达性通告（设计 §6.4）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReachabilityAdvertisement {
    pub network_root: PublicKey,
    pub publisher: NodeId,
    pub observed_at: Timestamp,
    pub expires_at: Timestamp,
    /// 发布者是否当前可以承担转接（本机打开且管理策略授权）。
    pub transit_available: bool,
    pub entries: Vec<ReachabilityEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedReachability {
    pub advertisement: ReachabilityAdvertisement,
    pub signature: Signature,
}

impl ReachabilityAdvertisement {
    pub fn sign(self, key: &SecretKey) -> SignedReachability {
        let signature = key.sign(Purpose::Reachability, &canonical(&self));
        SignedReachability { advertisement: self, signature }
    }

    /// 只保留与 `target` 相关的条目：普通成员只拿到自己连接需要的最小候选集。
    pub fn only(mut self, target: NodeId) -> Self {
        self.entries.retain(|e| e.target == target);
        self
    }
}

impl SignedReachability {
    /// 校验签名、网络和有效期；过期的通告不能再作为可达性事实使用。
    pub fn verify(&self, network_root: &PublicKey, now: Timestamp) -> Option<&ReachabilityAdvertisement> {
        let a = &self.advertisement;
        if a.network_root != *network_root || now >= a.expires_at || a.expires_at.millis_since(a.observed_at) > REACHABILITY_TTL_MS {
            return None;
        }
        a.publisher.public_key().verify(Purpose::Reachability, &canonical(a), &self.signature).then_some(a)
    }
}

/// R291：公共后备中继的统一告知文案（CLI/桌面/Android 共用同一模板，平台只改变
/// `{关闭方式}`；人类可读文本不含 home/主中继）。`platform` 为 `"android"` 时指向
/// R285「公共中继后备」开关（不引用 CLI 旗标），其他平台给出 CLI 旗标。
#[allow(clippy::too_many_arguments)]
pub fn relay_fallback_notice(
    enabled: bool,
    has_own: bool,
    public_count: usize,
    platform: &str,
    own_all_failed: bool,
    public_took_over: bool,
    all_unavailable: bool,
) -> String {
    let close = if platform == "android" {
        "应用内「公共中继后备」开关"
    } else {
        "--public-relay-fallback off"
    };
    let count_label = if public_count == 4 {
        "4 个 iroh 公共地区".to_string()
    } else {
        format!("{public_count} 个公共地区")
    };
    let mut text = if !enabled {
        if has_own {
            "公共后备中继已关闭：自建中继全部不可用时不会改走公共中继。".to_string()
        } else {
            "公共后备中继已关闭，且没有自建中继：中继已禁用。".to_string()
        }
    } else if !has_own && public_count > 0 {
        format!("当前只使用公共中继（{count_label}）；自建中继不可用时没有其他后备，可用 {close} 关闭公共中继。")
    } else if has_own {
        format!(
            "公共后备中继已开启（{count_label}）。自建中继不可用时会自动改用公共中继转发；流量端到端加密，但公共中继运营方仍能看到连接元数据（IP、时间、流量大小、节点标识）。可用 {close} 关闭。"
        )
    } else {
        "公共后备中继已开启，但当前没有可用的公共中继候选。".to_string()
    };
    if enabled {
        if all_unavailable {
            text.push_str(" 当前全部中继不可用（自建与公共后备都无法连接），不会伪装在线。");
        } else if own_all_failed && public_took_over {
            text.push_str(" 当前自建中继全部不可用，已由公共后备接管转发。");
        }
    }
    text
}

#[cfg(test)]
mod tests {
    // covers: R126, R132, R133
    use super::*;

    fn root() -> SecretKey {
        SecretKey::from_seed([1; 32])
    }

    fn relay(id: &str, url: &str, insecure: bool) -> RelayCandidate {
        RelayCandidate {
            id: id.into(),
            url: url.into(),
            region: Some("sh".into()),
            scope: RelayScope::Wan,
            insecure,
            priority: 10,
            capabilities: vec![RelayCapability::Forward],
            served_by: None,
            lan_prefix: None,
        }
    }

    fn config(revision: u64) -> ConnectivityConfig {
        let mut c = ConnectivityConfig::empty(root().public(), 3, Timestamp(1));
        c.revision = revision;
        c.relay_candidates.push(relay("vps", "https://relay.example.com", false));
        c
    }

    #[test]
    fn signed_config_verifies_and_is_bound_to_the_network() {
        let signed = config(1).sign(&root());
        assert!(signed.verify(&root().public()).is_ok());
        let other = SecretKey::from_seed([2; 32]);
        assert_eq!(signed.verify(&other.public()), Err(ConnectivityError::WrongNetwork));
        let mut forged = signed.clone();
        forged.config.relay_candidates[0].url = "https://evil.example.com".into();
        assert_eq!(forged.verify(&root().public()), Err(ConnectivityError::BadSignature));
        // 别的网络的根签了一份声称属于本网络的配置。
        let mut c = config(1);
        c.network_root = root().public();
        assert_eq!(c.sign(&other).verify(&root().public()), Err(ConnectivityError::BadSignature));
    }

    #[test]
    fn revision_must_increase() {
        let one = config(1).sign(&root());
        let two = config(2).sign(&root());
        assert!(two.accept_update(Some(&one), &root().public()).is_ok());
        assert_eq!(one.accept_update(Some(&two), &root().public()), Err(ConnectivityError::NotNewer { current: 2, candidate: 1 }));
        assert!(one.accept_update(Some(&one), &root().public()).is_err());
    }

    #[test]
    fn plain_http_requires_explicit_insecure() {
        let mut c = config(1);
        c.relay_candidates.push(relay("lan", "http://192.168.1.5:3340", false));
        assert!(matches!(c.validate(), Err(ConnectivityError::InsecureNotAllowed(_))));
        c.relay_candidates[1].insecure = true;
        assert!(c.validate().is_ok());
        c.rendezvous_candidates.push(RendezvousCandidate { id: "a".into(), url: "http://x:1/pkarr".into(), region: None, priority: 0, insecure: false });
        assert!(matches!(c.validate(), Err(ConnectivityError::InsecureNotAllowed(_))));
    }

    #[test]
    fn ids_are_unique_and_valid_and_newer_schema_is_refused() {
        let mut c = config(1);
        c.relay_candidates.push(relay("vps", "https://b.example.com", false));
        assert_eq!(c.validate(), Err(ConnectivityError::DuplicateId("vps".into())));
        c.relay_candidates[1].id = "bad id".into();
        assert!(matches!(c.validate(), Err(ConnectivityError::InvalidId(_))));
        let mut c = config(1);
        c.schema_version = SCHEMA_VERSION + 1;
        assert_eq!(c.validate(), Err(ConnectivityError::UnsupportedSchema(SCHEMA_VERSION + 1)));
    }

    #[test]
    fn urls_and_lan_prefixes_parse() {
        assert_eq!(parse_service_url("https://a.example.com:8443/pkarr"), Some((true, "a.example.com")));
        assert_eq!(parse_service_url("http://[::1]:3340"), Some((false, "::1")));
        assert_eq!(parse_service_url("ftp://a"), None);
        assert_eq!(parse_service_url("https://"), None);
        assert_eq!(parse_service_url("https://u@a"), None);
        assert!(ipv4_in_prefix([192, 168, 1, 77], "192.168.1.0/24"));
        assert!(!ipv4_in_prefix([192, 168, 2, 77], "192.168.1.0/24"));
        assert!(!ipv4_in_prefix([10, 0, 0, 1], "bogus"));
        let mut c = config(1);
        let mut lan = relay("lan", "http://192.168.1.5:3340", true);
        lan.scope = RelayScope::Lan;
        lan.lan_prefix = Some("192.168.1.0/33".into());
        c.relay_candidates.push(lan);
        assert!(matches!(c.validate(), Err(ConnectivityError::InvalidLanPrefix(_))));
    }

    #[test]
    fn transit_policy_authorizes_any_member_by_default_and_can_be_revoked() {
        // covers: R188
        let b = NodeId([7; 32]);
        let p = TransitPolicy::default();
        assert!(p.requests_allowed && p.server_authorized(b) && !p.is_legacy_default());
        let p = TransitPolicy { servers: TransitServers::Disabled, ..TransitPolicy::default() };
        assert!(!p.server_authorized(b) && p.is_legacy_default());
        let p = TransitPolicy { servers: TransitServers::Disabled, denied_servers: vec![b], ..TransitPolicy::default() };
        assert!(!p.is_legacy_default());
        let p = TransitPolicy { servers: TransitServers::AnyMember, ..TransitPolicy::default() };
        assert!(p.server_authorized(b));
        let p = TransitPolicy { servers: TransitServers::AnyMember, denied_servers: vec![b], ..TransitPolicy::default() };
        assert!(!p.server_authorized(b));
        let p = TransitPolicy { servers: TransitServers::Listed(vec![NodeId([8; 32])]), ..TransitPolicy::default() };
        assert!(!p.server_authorized(b));
    }

    #[test]
    fn transit_capability_is_signed_by_the_transit_node_and_expires() {
        let b = SecretKey::from_seed([3; 32]);
        let cap = TransitCapability {
            network_root: root().public(),
            requester: NodeId([4; 32]),
            target: NodeId([5; 32]),
            transit: NodeId(b.public().0),
            issued_at: Timestamp(1_000),
            not_after: Timestamp(61_000),
            nonce: [9; 16],
            limits: TransitLimits::default(),
        };
        let signed = cap.clone().sign(&b);
        assert!(signed.verify(&root().public(), Timestamp(2_000)).is_ok());
        assert_eq!(signed.verify(&root().public(), Timestamp(61_000)), Err(TransitCapabilityError::Expired));
        assert_eq!(signed.verify(&SecretKey::from_seed([2; 32]).public(), Timestamp(2_000)), Err(TransitCapabilityError::WrongNetwork));
        // 别人冒充转接节点签。
        let forged = cap.clone().sign(&SecretKey::from_seed([6; 32]));
        assert_eq!(forged.verify(&root().public(), Timestamp(2_000)), Err(TransitCapabilityError::BadSignature));
        let long = TransitCapability { not_after: Timestamp(1_000 + TRANSIT_CAPABILITY_MAX_TTL_MS + 1), ..cap }.sign(&b);
        assert_eq!(long.verify(&root().public(), Timestamp(2_000)), Err(TransitCapabilityError::TooLong));
    }

    // covers: R195
    #[test]
    fn transit_capability_tolerates_issuer_clock_ahead_within_leeway() {
        // 虚拟时间：校验方 now 固定，签发方时钟相对偏移只体现在 issued_at 上。
        let b = SecretKey::from_seed([3; 32]);
        let now = Timestamp(1_000_000);
        let signed_at = |issued_at: u64, not_after: u64| {
            TransitCapability {
                network_root: root().public(),
                requester: NodeId([4; 32]),
                target: NodeId([5; 32]),
                transit: NodeId(b.public().0),
                issued_at: Timestamp(issued_at),
                not_after: Timestamp(not_after),
                nonce: [9; 16],
                limits: TransitLimits::default(),
            }
            .sign(&b)
        };
        let ttl = 600_000; // 默认 10 分钟
        // 实测形态：签发方快约 0.85 秒，凭证回到校验方时 issued_at 还在未来。
        assert!(signed_at(now.0 + 850, now.0 + 850 + ttl).verify(&root().public(), now).is_ok());
        // 数秒偏移、容差边界内（含恰好等于容差）都通过。
        assert!(signed_at(now.0 + 1_000, now.0 + 1_000 + ttl).verify(&root().public(), now).is_ok());
        let edge = now.0 + TRANSIT_CAPABILITY_CLOCK_LEEWAY_MS;
        assert!(signed_at(edge, edge + ttl).verify(&root().public(), now).is_ok());
        // 超出容差 1 毫秒仍拒绝：容差不是无限放行未来凭证。
        assert_eq!(
            signed_at(edge + 1, edge + 1 + ttl).verify(&root().public(), now),
            Err(TransitCapabilityError::NotYetValid)
        );
        // 过期侧不给容差：not_after 恰到、或刚过（容差内）都算过期。
        assert_eq!(signed_at(now.0 - ttl, now.0).verify(&root().public(), now), Err(TransitCapabilityError::Expired));
        assert_eq!(
            signed_at(now.0 - ttl, now.0 - TRANSIT_CAPABILITY_CLOCK_LEEWAY_MS).verify(&root().public(), now),
            Err(TransitCapabilityError::Expired)
        );
        // 过期边界前 1 毫秒仍有效。
        assert!(signed_at(now.0 + 1 - ttl, now.0 + 1).verify(&root().public(), now).is_ok());
        // 空窗口（not_after <= issued_at）不因生效侧容差被接受。
        assert_eq!(
            signed_at(now.0 + 10_000, now.0 + 5_000).verify(&root().public(), now),
            Err(TransitCapabilityError::Expired)
        );
    }

    #[test]
    fn reachability_expires_and_can_be_narrowed() {
        let b = SecretKey::from_seed([3; 32]);
        let c1 = NodeId([5; 32]);
        let c2 = NodeId([6; 32]);
        let ad = ReachabilityAdvertisement {
            network_root: root().public(),
            publisher: NodeId(b.public().0),
            observed_at: Timestamp(1_000),
            expires_at: Timestamp(1_000 + REACHABILITY_TTL_MS),
            transit_available: true,
            entries: vec![
                ReachabilityEntry { target: c1, path: "direct".into(), rtt_ms: Some(5) },
                ReachabilityEntry { target: c2, path: "relay".into(), rtt_ms: None },
            ],
        };
        let narrowed = ad.clone().only(c1);
        assert_eq!(narrowed.entries.len(), 1);
        let signed = ad.sign(&b);
        assert!(signed.verify(&root().public(), Timestamp(2_000)).is_some());
        assert!(signed.verify(&root().public(), Timestamp(1_000 + REACHABILITY_TTL_MS)).is_none(), "过期");
        let mut tampered = signed.clone();
        tampered.advertisement.entries.pop();
        assert!(tampered.verify(&root().public(), Timestamp(2_000)).is_none());
    }
}
