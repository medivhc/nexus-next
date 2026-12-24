//! 设备审批入网与发现服务共享协议与状态机（R122、R123）。
//!
//! 本模块处于纯逻辑层：不读系统时钟、不读随机数源、不做网络 I/O。
//! 所有签名均复用 `crypto::Purpose` 做严格域分离；成员授权复用网络的 `root` 根密钥与 `Roster`。

use crate::crypto::{canonical, PublicKey, Purpose, SecretKey, Signature};
use crate::joincode::{base32_decode, base32_encode};
use crate::path::valid_segment;
use crate::roster::{Device, DeviceRole, Roster, SignedRoster};
use crate::{NodeId, Timestamp};
use core::fmt;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// 入网申请默认有效期：10 分钟。
pub const DEFAULT_REQUEST_TTL_MS: u64 = 10 * 60 * 1000;
/// 邀请令牌默认有效期：24 小时。
pub const DEFAULT_INVITE_TTL_MS: u64 = 24 * 60 * 60 * 1000;
/// 设备成员授权（MembershipGrant）默认有效期：30 天。
pub const DEFAULT_GRANT_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// 发现服务 PoP 鉴权令牌允许的时间窗口：5 分钟。
pub const DISCOVERY_AUTH_SKEW_MS: u64 = 5 * 60 * 1000;

const INVITE_PREFIX: &str = "nxi1-";
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// 16 字节幂等请求 ID。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RequestId(pub [u8; 16]);

impl RequestId {
    pub fn to_hex(self) -> String {
        encode_hex(&self.0)
    }

    pub fn from_hex(s: &str) -> Option<Self> {
        decode_hex_16(s).map(Self)
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "RequestId({})", &self.to_hex()[..8])
    }
}

/// 16 字节唯一授权 ID（防重放与审计）。
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct GrantId(pub [u8; 16]);

impl GrantId {
    pub fn to_hex(self) -> String {
        encode_hex(&self.0)
    }

    pub fn from_hex(s: &str) -> Option<Self> {
        decode_hex_16(s).map(Self)
    }
}

impl fmt::Display for GrantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for GrantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GrantId({})", &self.to_hex()[..8])
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use core::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_hex_16(s: &str) -> Option<[u8; 16]> {
    let s = s.trim();
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, chunk) in s.as_bytes().chunks(2).enumerate() {
        let hi = (chunk[0] as char).to_digit(16)?;
        let lo = (chunk[1] as char).to_digit(16)?;
        out[i] = (hi * 16 + lo) as u8;
    }
    Some(out)
}

/// 计算设备公钥的人类可读指纹（前 8 字节 BLAKE3，冒号分隔大写十六进制）。
pub fn public_key_fingerprint(node_id: &NodeId) -> String {
    let hash = blake3::Hasher::new_derive_key("nexus/v1/device-fingerprint")
        .update(&node_id.0)
        .finalize();
    let b = &hash.as_bytes()[..8];
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]
    )
}

/// 生成双端一致的短认证串（SAS，`XXXX-XXXX`），供管理员带外核对设备身份。
pub fn verification_challenge(
    network_id: &PublicKey,
    request_id: &RequestId,
    device_id: &NodeId,
    challenge_nonce: &[u8; 16],
) -> String {
    let mut h = blake3::Hasher::new_derive_key("nexus/v1/enrollment-sas");
    h.update(&network_id.0);
    h.update(&request_id.0);
    h.update(&device_id.0);
    h.update(challenge_nonce);
    let digest = h.finalize();
    let b = digest.as_bytes();
    let mut v: u64 = 0;
    for byte in &b[..5] {
        v = (v << 8) | u64::from(*byte);
    }
    let chars: String = (0..8)
        .rev()
        .map(|i| CROCKFORD[((v >> (5 * i)) & 31) as usize] as char)
        .collect();
    format!("{}-{}", &chars[..4], &chars[4..])
}

const DISCOVERY_PIN_FRAGMENT: &str = "#nexus-pin-sha256=";

/// URL 片段保留在已签名邀请中，连接发现服务时不发送给服务器。
pub fn split_discovery_pin(url: &str) -> (&str, Option<&str>) {
    match url.split_once(DISCOVERY_PIN_FRAGMENT) {
        Some((base, pin)) => (base, Some(pin)),
        None => (url, None),
    }
}

pub fn discovery_url_with_pin(url: &str, pin: Option<&str>) -> String {
    let base = split_discovery_pin(url).0.trim().trim_end_matches('/');
    match pin {
        Some(pin) => format!("{base}{DISCOVERY_PIN_FRAGMENT}{pin}"),
        None => base.to_string(),
    }
}

/// 发现服务地址校验，支持 HTTPS 证书指纹和测试用 HTTP。
pub fn valid_discovery_url(url: &str) -> bool {
    let url = url.trim();
    if url.is_empty() || url.len() > 512 || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let (base, pin) = split_discovery_pin(url);
    if base.contains(['#', '?', '\\']) {
        return false;
    }
    if let Some(pin) = pin {
        if !base.starts_with("https://") || pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
    }
    let Some(rest) = base.strip_prefix("https://").or_else(|| base.strip_prefix("http://")) else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    valid_discovery_authority(authority)
}

/// A deliberately restricted host/port grammar, not a general URL parser.
/// Accept ASCII DNS names (including punycode), canonical IPv4 and bracketed
/// IPv6. Reject ambiguous special-host numeric spelling before downstream
/// HTTP clients can reinterpret it (e.g. hexadecimal, octal or short IPv4).
fn valid_discovery_authority(authority: &str) -> bool {
    // core::net address values and FromStr are pure parsing; no sockets or OS I/O.
    if authority.is_empty() || authority.contains(['@', '%']) {
        return false;
    }
    let (host, port) = if let Some(ip) = authority.strip_prefix('[') {
        let Some((ip, suffix)) = ip.split_once(']') else { return false };
        if ip.parse::<core::net::Ipv6Addr>().is_err() {
            return false;
        }
        let port = if suffix.is_empty() {
            None
        } else if let Some(port) = suffix.strip_prefix(':') {
            Some(port)
        } else {
            return false;
        };
        (None, port)
    } else {
        let (host, port) = match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        };
        (Some(host), port)
    };
    if port.is_some_and(|port| {
        port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit())
            || !matches!(port.parse::<u16>(), Ok(1..=u16::MAX))
    }) {
        return false;
    }
    let Some(host) = host else { return true };
    if host.parse::<core::net::Ipv4Addr>().is_ok() {
        return true;
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    if name.split('.').any(|label| {
        label.is_empty() || label.len() > 63
            || label.starts_with('-') || label.ends_with('-')
            || !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) {
        return false;
    }
    let last = name.rsplit('.').next().unwrap_or("");
    let hex = last.strip_prefix("0x").or_else(|| last.strip_prefix("0X"));
    // DNS names with a numeric final label are interpreted as IPv4 candidates
    // by some HTTP clients. Only the canonical IPv4 form above is accepted.
    !last.bytes().all(|b| b.is_ascii_digit())
        && !hex.is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// 规范化发现服务基地址（去除末尾 `/`）。
pub fn normalize_discovery_url(url: &str) -> String {
    let (base, pin) = split_discovery_pin(url.trim());
    discovery_url_with_pin(base, pin)
}

/// 管理员签发的私有网络关联邀请（不含公开枚举能力，可放进链接或二维码）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkInvite {
    pub network_id: PublicKey,
    pub invite_id: [u8; 16],
    pub admin_node_id: NodeId,
    pub admin_addr_hint: String,
    pub discovery_url: Option<String>,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedNetworkInvite {
    pub invite: NetworkInvite,
    pub signature: Signature,
}

impl NetworkInvite {
    pub fn sign(self, root: &SecretKey) -> SignedNetworkInvite {
        let signature = root.sign(Purpose::EnrollmentInvite, &canonical(&self));
        SignedNetworkInvite { invite: self, signature }
    }
}

impl SignedNetworkInvite {
    pub fn verify(&self, now: Timestamp) -> Result<(), EnrollmentError> {
        if !self.invite.network_id.verify(Purpose::EnrollmentInvite, &canonical(&self.invite), &self.signature) {
            return Err(EnrollmentError::BadSignature);
        }
        if now.0 >= self.invite.expires_at.0 {
            return Err(EnrollmentError::Expired);
        }
        if let Some(url) = &self.invite.discovery_url {
            if !valid_discovery_url(url) {
                return Err(EnrollmentError::InvalidFormat("发现服务地址不合法".into()));
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> String {
        let bytes = canonical(self);
        format!("{INVITE_PREFIX}{}", base32_encode(&bytes))
    }

    pub fn decode(text: &str) -> Result<Self, EnrollmentError> {
        let trimmed = text.trim();
        let body = trimmed
            .strip_prefix(INVITE_PREFIX)
            .or_else(|| trimmed.strip_prefix(&INVITE_PREFIX.to_ascii_uppercase()))
            .or_else(|| trimmed.split("invite=").nth(1).and_then(|s| s.split('&').next()).and_then(|s| s.strip_prefix(INVITE_PREFIX)))
            .ok_or_else(|| EnrollmentError::InvalidFormat("邀请码缺少 nxi1- 前缀".into()))?;
        let bytes = base32_decode(body).ok_or_else(|| EnrollmentError::InvalidFormat("邀请码编码无效".into()))?;
        postcard::from_bytes(&bytes).map_err(|_| EnrollmentError::InvalidFormat("邀请码内容损坏".into()))
    }
}

/// 发现服务上保存的私有网络碰头元数据（不暴露原始内网 IP 或私网拓扑）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkRendezvousRecord {
    pub network_id: PublicKey,
    pub admin_node_id: NodeId,
    /// 可选的锚点/中继公开地址（非私有局域网拓扑）。
    pub relay_url: Option<String>,
    pub discovery_url: String,
    pub revision: u64,
    pub updated_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedNetworkRendezvousRecord {
    pub record: NetworkRendezvousRecord,
    pub signature: Signature,
}

impl NetworkRendezvousRecord {
    pub fn sign(self, root: &SecretKey) -> SignedNetworkRendezvousRecord {
        let signature = root.sign(Purpose::DiscoveryAuth, &canonical(&self));
        SignedNetworkRendezvousRecord { record: self, signature }
    }
}

impl SignedNetworkRendezvousRecord {
    pub fn verify(&self, expected_network: &PublicKey) -> Result<(), EnrollmentError> {
        if self.record.network_id != *expected_network {
            return Err(EnrollmentError::WrongNetwork);
        }
        if !self.record.network_id.verify(Purpose::DiscoveryAuth, &canonical(&self.record), &self.signature) {
            return Err(EnrollmentError::BadSignature);
        }
        Ok(())
    }
}

/// 新设备主动提交的入网申请（由设备持久化私钥签名证明私钥持有）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentRequest {
    pub request_id: RequestId,
    pub network_id: PublicKey,
    pub device_id: NodeId,
    pub device_name: String,
    pub platform: String,
    pub addr_hint: String,
    pub challenge_nonce: [u8; 16],
    pub provider_url: String,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEnrollmentRequest {
    pub request: EnrollmentRequest,
    pub signature: Signature,
}

impl EnrollmentRequest {
    pub fn sign(self, device_key: &SecretKey) -> SignedEnrollmentRequest {
        let signature = device_key.sign(Purpose::EnrollmentRequest, &canonical(&self));
        SignedEnrollmentRequest { request: self, signature }
    }

    pub fn challenge_sas(&self) -> String {
        verification_challenge(&self.network_id, &self.request_id, &self.device_id, &self.challenge_nonce)
    }

    pub fn fingerprint(&self) -> String {
        public_key_fingerprint(&self.device_id)
    }
}

impl SignedEnrollmentRequest {
    /// 校验设备签名（PoP）、网络绑定、设备名合法性与未过期。
    pub fn verify(&self, expected_network: &PublicKey, now: Timestamp) -> Result<(), EnrollmentError> {
        if self.request.network_id != *expected_network {
            return Err(EnrollmentError::WrongNetwork);
        }
        if !valid_segment(&self.request.device_name) {
            return Err(EnrollmentError::InvalidName(self.request.device_name.clone()));
        }
        if self.request.platform.is_empty() || self.request.platform.len() > 64 {
            return Err(EnrollmentError::InvalidFormat("平台标识不合法".into()));
        }
        let pk = self.request.device_id.public_key();
        if !pk.verify(Purpose::EnrollmentRequest, &canonical(&self.request), &self.signature) {
            return Err(EnrollmentError::BadSignature);
        }
        if now.0 >= self.request.expires_at.0 {
            return Err(EnrollmentError::Expired);
        }
        Ok(())
    }
}

/// 设备绑定的成员授权凭证：由网络根密钥签发，发现服务无法伪造。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipGrant {
    pub grant_id: GrantId,
    pub network_id: PublicKey,
    pub device_id: NodeId,
    pub device_name: String,
    pub role: DeviceRole,
    pub capabilities: Vec<String>,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
    pub issuer: NodeId,
    pub roster_version: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedMembershipGrant {
    pub grant: MembershipGrant,
    pub signature: Signature,
}

impl MembershipGrant {
    pub fn sign(self, root: &SecretKey) -> SignedMembershipGrant {
        let signature = root.sign(Purpose::MembershipGrant, &canonical(&self));
        SignedMembershipGrant { grant: self, signature }
    }
}

impl SignedMembershipGrant {
    /// 在执行点校验成员授权：根签名、网络绑定、设备公钥绑定、有效期及可选名册撤销状态。
    pub fn verify(
        &self,
        expected_network: &PublicKey,
        expected_device: &NodeId,
        now: Timestamp,
        roster: Option<&Roster>,
    ) -> Result<(), EnrollmentError> {
        if self.grant.network_id != *expected_network {
            return Err(EnrollmentError::WrongNetwork);
        }
        if self.grant.device_id != *expected_device {
            return Err(EnrollmentError::SubstitutedDeviceKey);
        }
        if !expected_network.verify(Purpose::MembershipGrant, &canonical(&self.grant), &self.signature) {
            return Err(EnrollmentError::UnauthorizedApprover);
        }
        if now.0 >= self.grant.expires_at.0 {
            return Err(EnrollmentError::Expired);
        }
        if let Some(r) = roster {
            if r.root != *expected_network {
                return Err(EnrollmentError::WrongNetwork);
            }
            if r.device(*expected_device).is_none() {
                return Err(EnrollmentError::Revoked);
            }
        }
        Ok(())
    }
}

/// 管理员对单条入网申请的裁决载荷。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnrollmentDecisionKind {
    Approved {
        grant: Box<SignedMembershipGrant>,
        roster: Box<SignedRoster>,
        addrs: Vec<(NodeId, String)>,
    },
    Rejected {
        reason: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentDecision {
    pub network_id: PublicKey,
    pub request_id: RequestId,
    pub device_id: NodeId,
    pub decided_at: Timestamp,
    pub decided_by: NodeId,
    pub kind: EnrollmentDecisionKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEnrollmentDecision {
    pub decision: EnrollmentDecision,
    pub signature: Signature,
}

impl EnrollmentDecision {
    pub fn sign(self, root: &SecretKey) -> SignedEnrollmentDecision {
        let signature = root.sign(Purpose::EnrollmentDecision, &canonical(&self));
        SignedEnrollmentDecision { decision: self, signature }
    }
}

impl SignedEnrollmentDecision {
    /// 请求端校验管理员裁决：必须是目标网络的根密钥签名，且绑定到本机公钥和 request_id。
    pub fn verify(
        &self,
        expected_network: &PublicKey,
        expected_request: &RequestId,
        expected_device: &NodeId,
        now: Timestamp,
    ) -> Result<(), EnrollmentError> {
        if self.decision.network_id != *expected_network {
            return Err(EnrollmentError::WrongNetwork);
        }
        if self.decision.request_id != *expected_request {
            return Err(EnrollmentError::NotFound);
        }
        if self.decision.device_id != *expected_device {
            return Err(EnrollmentError::SubstitutedDeviceKey);
        }
        if !expected_network.verify(Purpose::EnrollmentDecision, &canonical(&self.decision), &self.signature) {
            return Err(EnrollmentError::UnauthorizedApprover);
        }
        if let EnrollmentDecisionKind::Approved { grant, roster, .. } = &self.decision.kind {
            roster
                .verify(expected_network)
                .map_err(|_| EnrollmentError::UnauthorizedApprover)?;
            grant.verify(expected_network, expected_device, now, Some(&roster.roster))?;
        }
        Ok(())
    }
}

/// 发现服务 HTTP 端点的 PoP 鉴权载荷（管理员拉取队列/写裁决/发网络记录，或设备轮询自己的裁决）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveryAuthPayload {
    pub signer: PublicKey,
    pub network_id: PublicKey,
    pub method: String,
    pub path: String,
    pub timestamp: Timestamp,
    pub nonce: [u8; 16],
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedDiscoveryAuth {
    pub payload: DiscoveryAuthPayload,
    pub signature: Signature,
}

impl DiscoveryAuthPayload {
    pub fn sign(self, key: &SecretKey) -> SignedDiscoveryAuth {
        let signature = key.sign(Purpose::DiscoveryAuth, &canonical(&self));
        SignedDiscoveryAuth { payload: self, signature }
    }
}

impl SignedDiscoveryAuth {
    pub fn verify(
        &self,
        expected_signer: &PublicKey,
        expected_network: &PublicKey,
        method: &str,
        path: &str,
        now: Timestamp,
    ) -> Result<(), EnrollmentError> {
        if self.payload.signer != *expected_signer {
            return Err(EnrollmentError::UnauthorizedApprover);
        }
        if self.payload.network_id != *expected_network {
            return Err(EnrollmentError::WrongNetwork);
        }
        if self.payload.method != method || self.payload.path != path {
            return Err(EnrollmentError::BadSignature);
        }
        let delta = now.0.abs_diff(self.payload.timestamp.0);
        if delta > DISCOVERY_AUTH_SKEW_MS {
            return Err(EnrollmentError::Expired);
        }
        if !expected_signer.verify(Purpose::DiscoveryAuth, &canonical(&self.payload), &self.signature) {
            return Err(EnrollmentError::BadSignature);
        }
        Ok(())
    }

    pub fn to_header_value(&self) -> String {
        base32_encode(&canonical(self))
    }

    pub fn from_header_value(header: &str) -> Result<Self, EnrollmentError> {
        let bytes = base32_decode(header.trim())
            .ok_or_else(|| EnrollmentError::InvalidFormat("鉴权头编码无效".into()))?;
        postcard::from_bytes(&bytes).map_err(|_| EnrollmentError::InvalidFormat("鉴权头格式无效".into()))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollmentStatus {
    Pending,
    Approved,
    Rejected,
    Expired,
    Revoked,
}

impl EnrollmentStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }
}

/// 管理员与用户视角看到的单条设备入网记录。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentRecord {
    pub request_id: RequestId,
    pub network_id: PublicKey,
    pub device_id: NodeId,
    pub fingerprint: String,
    pub device_name: String,
    pub platform: String,
    pub addr_hint: String,
    pub provider_url: String,
    pub challenge_sas: String,
    pub created_at: Timestamp,
    pub expires_at: Timestamp,
    pub status: EnrollmentStatus,
    pub decided_at: Option<Timestamp>,
    pub decided_by: Option<NodeId>,
    pub reason: Option<String>,
    pub grant_id: Option<GrantId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollmentAuditAction {
    Requested,
    Approved,
    Rejected,
    Expired,
    Revoked,
    ProviderMigrated,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentAuditEntry {
    pub timestamp: Timestamp,
    pub action: EnrollmentAuditAction,
    pub actor: NodeId,
    pub target_device: Option<NodeId>,
    pub target_name: Option<String>,
    pub request_id: Option<RequestId>,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EnrollmentError {
    BadSignature,
    WrongNetwork,
    SubstitutedDeviceKey,
    UnauthorizedApprover,
    Expired,
    AlreadyDecided(EnrollmentStatus),
    ReplayedGrant,
    Revoked,
    InvalidName(String),
    DuplicateDeviceName(String),
    AlreadyMember,
    NotFound,
    InvalidFormat(String),
}

impl fmt::Display for EnrollmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadSignature => f.write_str("签名无效或私钥持有证明校验失败"),
            Self::WrongNetwork => f.write_str("目标网络标识不匹配"),
            Self::SubstitutedDeviceKey => f.write_str("设备公钥不匹配（疑似密钥替换）"),
            Self::UnauthorizedApprover => f.write_str("审批方没有当前网络的管理授权"),
            Self::Expired => f.write_str("邀请、申请或成员授权已过期"),
            Self::AlreadyDecided(s) => write!(f, "入网申请已处于终态（{}），不能重复裁决", s.as_str()),
            Self::ReplayedGrant => f.write_str("检测到重复使用的成员授权凭证（防重放）"),
            Self::Revoked => f.write_str("设备已被撤销，访问已拒绝"),
            Self::InvalidName(n) => write!(f, "设备名 {n:?} 不合法：只能包含字母、数字、- 和 _"),
            Self::DuplicateDeviceName(n) => write!(f, "设备名 {n} 已被占用"),
            Self::AlreadyMember => f.write_str("该设备已经在网络名册中"),
            Self::NotFound => f.write_str("找不到对应的入网申请"),
            Self::InvalidFormat(msg) => write!(f, "格式无效：{msg}"),
        }
    }
}

/// 管理员侧共享入网状态机：管理待审批队列、防重放、撤销与审计记录。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentQueue {
    pub records: BTreeMap<RequestId, EnrollmentRecord>,
    pub consumed_grants: BTreeSet<GrantId>,
    pub audit: Vec<EnrollmentAuditEntry>,
}

const MAX_AUDIT_ENTRIES: usize = 500;

impl EnrollmentQueue {
    fn push_audit(&mut self, entry: EnrollmentAuditEntry) {
        self.audit.push(entry);
        if self.audit.len() > MAX_AUDIT_ENTRIES {
            let drain = self.audit.len() - MAX_AUDIT_ENTRIES;
            self.audit.drain(..drain);
        }
    }

    /// 扫描并将所有超过 `expires_at` 的待审批请求转为 `Expired`。
    pub fn expire_stale(&mut self, now: Timestamp, actor: NodeId) -> usize {
        let mut count = 0;
        let expired_ids: Vec<RequestId> = self
            .records
            .values()
            .filter(|r| r.status == EnrollmentStatus::Pending && now.0 >= r.expires_at.0)
            .map(|r| r.request_id)
            .collect();
        for id in expired_ids {
            if let Some(rec) = self.records.get_mut(&id) {
                rec.status = EnrollmentStatus::Expired;
                rec.decided_at = Some(now);
                rec.reason = Some("申请超时未审批".into());
                let target_device = rec.device_id;
                let target_name = rec.device_name.clone();
                count += 1;
                self.push_audit(EnrollmentAuditEntry {
                    timestamp: now,
                    action: EnrollmentAuditAction::Expired,
                    actor,
                    target_device: Some(target_device),
                    target_name: Some(target_name),
                    request_id: Some(id),
                    detail: "入网申请过期".into(),
                });
            }
        }
        count
    }

    /// 幂等提交/入队一条已签名入网申请。
    /// 若相同 `request_id` 且同一设备重复提交，直接返回已有记录而不重复插入。
    pub fn submit(
        &mut self,
        signed: &SignedEnrollmentRequest,
        expected_network: &PublicKey,
        now: Timestamp,
    ) -> Result<(EnrollmentRecord, bool), EnrollmentError> {
        signed.verify(expected_network, now)?;
        let req = &signed.request;
        if let Some(existing) = self.records.get(&req.request_id) {
            if existing.device_id != req.device_id {
                return Err(EnrollmentError::SubstitutedDeviceKey);
            }
            return Ok((existing.clone(), false));
        }
        let record = EnrollmentRecord {
            request_id: req.request_id,
            network_id: req.network_id,
            device_id: req.device_id,
            fingerprint: req.fingerprint(),
            device_name: req.device_name.clone(),
            platform: req.platform.clone(),
            addr_hint: req.addr_hint.clone(),
            provider_url: req.provider_url.clone(),
            challenge_sas: req.challenge_sas(),
            created_at: req.created_at,
            expires_at: req.expires_at,
            status: EnrollmentStatus::Pending,
            decided_at: None,
            decided_by: None,
            reason: None,
            grant_id: None,
        };
        self.records.insert(req.request_id, record.clone());
        self.push_audit(EnrollmentAuditEntry {
            timestamp: now,
            action: EnrollmentAuditAction::Requested,
            actor: req.device_id,
            target_device: Some(req.device_id),
            target_name: Some(req.device_name.clone()),
            request_id: Some(req.request_id),
            detail: format!("通过 {} 提交入网申请（SAS {}）", req.provider_url, record.challenge_sas),
        });
        Ok((record, true))
    }

    /// 管理员批准申请：校验根密钥、签发设备绑定 MembershipGrant 并更新名册。
    #[allow(clippy::too_many_arguments)]
    pub fn approve(
        &mut self,
        request_id: RequestId,
        override_name: Option<String>,
        admin_node: NodeId,
        root_key: &SecretKey,
        roster: &Roster,
        addrs: Vec<(NodeId, String)>,
        grant_id: GrantId,
        grant_ttl_ms: u64,
        now: Timestamp,
    ) -> Result<(SignedEnrollmentDecision, SignedRoster, EnrollmentRecord), EnrollmentError> {
        if root_key.public() != roster.root {
            return Err(EnrollmentError::UnauthorizedApprover);
        }
        if self.consumed_grants.contains(&grant_id) {
            return Err(EnrollmentError::ReplayedGrant);
        }
        self.expire_stale(now, admin_node);
        let rec = self.records.get(&request_id).ok_or(EnrollmentError::NotFound)?.clone();
        if rec.network_id != roster.root {
            return Err(EnrollmentError::WrongNetwork);
        }
        if rec.status != EnrollmentStatus::Pending {
            return Err(EnrollmentError::AlreadyDecided(rec.status));
        }
        if now.0 >= rec.expires_at.0 {
            return Err(EnrollmentError::Expired);
        }
        let final_name = override_name.unwrap_or_else(|| rec.device_name.clone());
        if !valid_segment(&final_name) {
            return Err(EnrollmentError::InvalidName(final_name));
        }
        if roster.device(rec.device_id).is_some() {
            return Err(EnrollmentError::AlreadyMember);
        }
        if roster.device_by_name(&final_name).is_some() {
            return Err(EnrollmentError::DuplicateDeviceName(final_name));
        }

        let mut next_roster = roster.clone();
        next_roster.version += 1;
        next_roster.devices.push(Device {
            node_id: rec.device_id,
            name: final_name.clone(),
            role: DeviceRole::Member,
            added_at: now,
        });
        let signed_roster = next_roster.sign(root_key);

        let grant = MembershipGrant {
            grant_id,
            network_id: roster.root,
            device_id: rec.device_id,
            device_name: final_name.clone(),
            role: DeviceRole::Member,
            capabilities: vec!["member".into()],
            issued_at: now,
            expires_at: Timestamp(now.0.saturating_add(grant_ttl_ms)),
            issuer: admin_node,
            roster_version: signed_roster.roster.version,
        }
        .sign(root_key);

        let decision = EnrollmentDecision {
            network_id: roster.root,
            request_id,
            device_id: rec.device_id,
            decided_at: now,
            decided_by: admin_node,
            kind: EnrollmentDecisionKind::Approved {
                grant: Box::new(grant),
                roster: Box::new(signed_roster.clone()),
                addrs,
            },
        }
        .sign(root_key);

        self.consumed_grants.insert(grant_id);
        let entry = self.records.get_mut(&request_id).expect("checked above");
        entry.device_name = final_name.clone();
        entry.status = EnrollmentStatus::Approved;
        entry.decided_at = Some(now);
        entry.decided_by = Some(admin_node);
        entry.grant_id = Some(grant_id);
        let updated = entry.clone();

        self.push_audit(EnrollmentAuditEntry {
            timestamp: now,
            action: EnrollmentAuditAction::Approved,
            actor: admin_node,
            target_device: Some(rec.device_id),
            target_name: Some(final_name),
            request_id: Some(request_id),
            detail: format!("批准入网并签发授权 {grant_id}"),
        });

        Ok((decision, signed_roster, updated))
    }

    /// 管理员拒绝申请。
    pub fn reject(
        &mut self,
        request_id: RequestId,
        reason: String,
        admin_node: NodeId,
        root_key: &SecretKey,
        expected_network: &PublicKey,
        now: Timestamp,
    ) -> Result<(SignedEnrollmentDecision, EnrollmentRecord), EnrollmentError> {
        if root_key.public() != *expected_network {
            return Err(EnrollmentError::UnauthorizedApprover);
        }
        self.expire_stale(now, admin_node);
        let rec = self.records.get(&request_id).ok_or(EnrollmentError::NotFound)?.clone();
        if rec.network_id != *expected_network {
            return Err(EnrollmentError::WrongNetwork);
        }
        if rec.status != EnrollmentStatus::Pending {
            return Err(EnrollmentError::AlreadyDecided(rec.status));
        }
        let reason_text = if reason.trim().is_empty() {
            "管理员拒绝入网".to_string()
        } else {
            reason.trim().to_string()
        };
        let decision = EnrollmentDecision {
            network_id: *expected_network,
            request_id,
            device_id: rec.device_id,
            decided_at: now,
            decided_by: admin_node,
            kind: EnrollmentDecisionKind::Rejected { reason: reason_text.clone() },
        }
        .sign(root_key);

        let entry = self.records.get_mut(&request_id).expect("checked above");
        entry.status = EnrollmentStatus::Rejected;
        entry.decided_at = Some(now);
        entry.decided_by = Some(admin_node);
        entry.reason = Some(reason_text.clone());
        let updated = entry.clone();

        self.push_audit(EnrollmentAuditEntry {
            timestamp: now,
            action: EnrollmentAuditAction::Rejected,
            actor: admin_node,
            target_device: Some(rec.device_id),
            target_name: Some(rec.device_name),
            request_id: Some(request_id),
            detail: format!("拒绝入网：{reason_text}"),
        });

        Ok((decision, updated))
    }

    /// 标记设备已撤销并写入审计日志。
    pub fn mark_revoked(&mut self, device_id: NodeId, device_name: &str, actor: NodeId, reason: &str, now: Timestamp) {
        for rec in self.records.values_mut() {
            if rec.device_id == device_id && rec.status == EnrollmentStatus::Approved {
                rec.status = EnrollmentStatus::Revoked;
                rec.decided_at = Some(now);
                rec.decided_by = Some(actor);
                rec.reason = Some(reason.to_string());
            }
        }
        self.push_audit(EnrollmentAuditEntry {
            timestamp: now,
            action: EnrollmentAuditAction::Revoked,
            actor,
            target_device: Some(device_id),
            target_name: Some(device_name.to_string()),
            request_id: None,
            detail: format!("撤销设备访问：{reason}"),
        });
    }

    /// 记录发现服务迁移审计。
    pub fn record_provider_migration(&mut self, actor: NodeId, old_url: Option<&str>, new_url: &str, now: Timestamp) {
        self.push_audit(EnrollmentAuditEntry {
            timestamp: now,
            action: EnrollmentAuditAction::ProviderMigrated,
            actor,
            target_device: None,
            target_name: None,
            request_id: None,
            detail: format!("发现服务从 {} 迁移至 {}", old_url.unwrap_or("未配置"), new_url),
        });
    }

    /// 按创建时间倒序返回所有记录。
    pub fn list(&self) -> Vec<EnrollmentRecord> {
        let mut items: Vec<_> = self.records.values().cloned().collect();
        items.sort_by(|a, b| b.created_at.cmp(&a.created_at).then_with(|| a.request_id.cmp(&b.request_id)));
        items
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SecretKey {
        SecretKey::from_seed([seed; 32])
    }

    fn base_roster(root: &SecretKey, admin: &SecretKey) -> Roster {
        Roster {
            root: root.public(),
            version: 1,
            devices: vec![Device {
                node_id: NodeId(admin.public().0),
                name: "admin-pc".into(),
                role: DeviceRole::Admin,
                added_at: Timestamp(1_000),
            }],
            revoked_agents: Vec::new(),
            web_keys: Vec::new(),
            anchor: None,
        }
    }

    fn make_req(
        network_id: PublicKey,
        device: &SecretKey,
        req_id: u8,
        name: &str,
        created_at: u64,
        expires_at: u64,
    ) -> SignedEnrollmentRequest {
        EnrollmentRequest {
            request_id: RequestId([req_id; 16]),
            network_id,
            device_id: NodeId(device.public().0),
            device_name: name.into(),
            platform: "linux".into(),
            addr_hint: "127.0.0.1:12345".into(),
            challenge_nonce: [req_id.wrapping_add(10); 16],
            provider_url: "https://discovery.example.test".into(),
            created_at: Timestamp(created_at),
            expires_at: Timestamp(expires_at),
        }
        .sign(device)
    }

    #[test]
    fn discovery_url_rejects_malformed_authority_preserving_custom_endpoints() {
        for address in [
            "https://:443", "https://host:abc", "http://localhost:65536",
            "https://host:", "https://host:0", "https://[::1]tail",
            "https://[::1", "https://::1", "https:///host/path", "https://a@host",
            "https://%68ost", "https://host?query", "https://host#fragment",
            "http://127.1", "http://2130706433", "http://0177.0.0.1",
            "http://0x7f000001", "http://example.0Xf", "http://example.0x",
            "http://127.0.0.1.", "http://example.123", "http://256.1.2.3",
            "https://-host", "https://host-", "https://a..b", "https://a_b",
            "https://例子.test", "https://[::1]:", "https://[fe80::1%25eth0]",
            "https://host:+443", "https://host:443:9",
        ] {
            assert!(!valid_discovery_url(address), "accepted {address}");
        }
        for address in [
            "https://disc.example.test", "https://disc.example.test:8443/prefix",
            "http://localhost:8080", "http://127.0.0.1:8080",
            "http://[::1]:8080/path", "http://192.168.1.10:8080",
            "https://local-box", "https://xn--bcher-kva.example.",
            "https://[2001:db8::1]", "https://HOST.example:65535",
        ] {
            assert!(valid_discovery_url(address), "rejected {address}");
        }
        let pinned = format!("https://disc.example.test/prefix#nexus-pin-sha256={}", "ab".repeat(32));
        assert!(valid_discovery_url(&pinned));
        assert_eq!(normalize_discovery_url(&pinned), pinned);
    }

    #[test]
    fn invite_round_trip_and_expiry() {
        let root = key(1);
        let admin = key(2);
        let invite = NetworkInvite {
            network_id: root.public(),
            invite_id: [9; 16],
            admin_node_id: NodeId(admin.public().0),
            admin_addr_hint: "hint-a".into(),
            discovery_url: Some("https://disc.example.com".into()),
            created_at: Timestamp(1_000),
            expires_at: Timestamp(2_000),
        }
        .sign(&root);
        let encoded = invite.encode();
        assert!(encoded.starts_with("nxi1-"));
        let decoded = SignedNetworkInvite::decode(&encoded).unwrap();
        assert_eq!(decoded, invite);
        assert!(decoded.verify(Timestamp(1_500)).is_ok());
        assert_eq!(decoded.verify(Timestamp(2_000)), Err(EnrollmentError::Expired));
        let wrapped = format!("nexus://join?invite={encoded}&foo=bar");
        assert_eq!(SignedNetworkInvite::decode(&wrapped).unwrap(), invite);
    }

    #[test]
    fn approve_flow_and_grant_verification() {
        let root = key(1);
        let admin = key(2);
        let dev = key(3);
        let roster = base_roster(&root, &admin);
        let mut queue = EnrollmentQueue::default();

        let req = make_req(root.public(), &dev, 7, "laptop", 10_000, 20_000);
        let (rec, inserted) = queue.submit(&req, &root.public(), Timestamp(11_000)).unwrap();
        assert!(inserted);
        assert_eq!(rec.status, EnrollmentStatus::Pending);
        assert_eq!(rec.challenge_sas, req.request.challenge_sas());
        assert_eq!(rec.challenge_sas.len(), 9);

        let (rec2, inserted2) = queue.submit(&req, &root.public(), Timestamp(11_500)).unwrap();
        assert!(!inserted2);
        assert_eq!(rec2.request_id, rec.request_id);
        assert_eq!(queue.records.len(), 1);

        let (decision, signed_roster, approved_rec) = queue
            .approve(
                req.request.request_id,
                None,
                NodeId(admin.public().0),
                &root,
                &roster,
                vec![(NodeId(admin.public().0), "hint".into())],
                GrantId([42; 16]),
                DEFAULT_GRANT_TTL_MS,
                Timestamp(12_000),
            )
            .unwrap();
        assert_eq!(approved_rec.status, EnrollmentStatus::Approved);
        assert_eq!(signed_roster.roster.version, 2);
        assert!(decision
            .verify(&root.public(), &req.request.request_id, &NodeId(dev.public().0), Timestamp(12_001))
            .is_ok());

        let err = queue.approve(
            req.request.request_id,
            None,
            NodeId(admin.public().0),
            &root,
            &signed_roster.roster,
            vec![],
            GrantId([43; 16]),
            DEFAULT_GRANT_TTL_MS,
            Timestamp(12_500),
        );
        assert_eq!(err, Err(EnrollmentError::AlreadyDecided(EnrollmentStatus::Approved)));
    }

    #[test]
    fn security_rejects_wrong_network_substituted_key_unauthorized_approver_and_replay() {
        let root_a = key(1);
        let root_b = key(9);
        let admin = key(2);
        let dev = key(3);
        let attacker = key(4);
        let roster_a = base_roster(&root_a, &admin);
        let mut queue = EnrollmentQueue::default();

        let wrong_net_req = make_req(root_b.public(), &dev, 1, "dev1", 1_000, 9_000);
        assert_eq!(
            queue.submit(&wrong_net_req, &root_a.public(), Timestamp(2_000)),
            Err(EnrollmentError::WrongNetwork)
        );

        let mut forged = make_req(root_a.public(), &attacker, 2, "dev2", 1_000, 9_000);
        forged.request.device_id = NodeId(dev.public().0);
        assert_eq!(
            queue.submit(&forged, &root_a.public(), Timestamp(2_000)),
            Err(EnrollmentError::BadSignature)
        );

        let req = make_req(root_a.public(), &dev, 3, "dev3", 1_000, 9_000);
        queue.submit(&req, &root_a.public(), Timestamp(2_000)).unwrap();

        let unauth = queue.approve(
            req.request.request_id,
            None,
            NodeId(attacker.public().0),
            &root_b,
            &roster_a,
            vec![],
            GrantId([1; 16]),
            DEFAULT_GRANT_TTL_MS,
            Timestamp(3_000),
        );
        assert_eq!(unauth, Err(EnrollmentError::UnauthorizedApprover));

        let (decision, signed_roster, _) = queue
            .approve(
                req.request.request_id,
                None,
                NodeId(admin.public().0),
                &root_a,
                &roster_a,
                vec![],
                GrantId([5; 16]),
                10_000,
                Timestamp(3_000),
            )
            .unwrap();

        assert_eq!(
            decision.verify(&root_b.public(), &req.request.request_id, &NodeId(dev.public().0), Timestamp(4_000)),
            Err(EnrollmentError::WrongNetwork)
        );
        assert_eq!(
            decision.verify(&root_a.public(), &req.request.request_id, &NodeId(attacker.public().0), Timestamp(4_000)),
            Err(EnrollmentError::SubstitutedDeviceKey)
        );
        assert_eq!(
            decision.verify(&root_a.public(), &req.request.request_id, &NodeId(dev.public().0), Timestamp(13_000)),
            Err(EnrollmentError::Expired)
        );
        if let EnrollmentDecisionKind::Approved { grant, .. } = &decision.decision.kind {
            assert_eq!(
                grant.verify(&root_a.public(), &NodeId(dev.public().0), Timestamp(4_000), Some(&roster_a)),
                Err(EnrollmentError::Revoked)
            );
            assert!(grant
                .verify(&root_a.public(), &NodeId(dev.public().0), Timestamp(4_000), Some(&signed_roster.roster))
                .is_ok());
        } else {
            panic!("expected approved decision");
        }

        let req2 = make_req(root_a.public(), &attacker, 4, "dev4", 1_000, 9_000);
        queue.submit(&req2, &root_a.public(), Timestamp(3_500)).unwrap();
        let replay_err = queue.approve(
            req2.request.request_id,
            None,
            NodeId(admin.public().0),
            &root_a,
            &signed_roster.roster,
            vec![],
            GrantId([5; 16]),
            10_000,
            Timestamp(4_000),
        );
        assert_eq!(replay_err, Err(EnrollmentError::ReplayedGrant));
    }

    #[test]
    fn reject_expire_and_revoke_transitions_and_audit() {
        let root = key(1);
        let admin = key(2);
        let dev1 = key(3);
        let dev2 = key(4);
        let mut queue = EnrollmentQueue::default();

        let req1 = make_req(root.public(), &dev1, 10, "phone", 1_000, 5_000);
        queue.submit(&req1, &root.public(), Timestamp(1_100)).unwrap();
        let (rej, rec) = queue
            .reject(req1.request.request_id, "未知设备".into(), NodeId(admin.public().0), &root, &root.public(), Timestamp(2_000))
            .unwrap();
        assert_eq!(rec.status, EnrollmentStatus::Rejected);
        assert!(rej
            .verify(&root.public(), &req1.request.request_id, &NodeId(dev1.public().0), Timestamp(2_001))
            .is_ok());

        let req2 = make_req(root.public(), &dev2, 11, "tablet", 1_000, 3_000);
        queue.submit(&req2, &root.public(), Timestamp(1_200)).unwrap();
        assert_eq!(queue.expire_stale(Timestamp(3_000), NodeId(admin.public().0)), 1);
        assert_eq!(queue.records[&req2.request.request_id].status, EnrollmentStatus::Expired);

        queue.mark_revoked(NodeId(dev1.public().0), "phone", NodeId(admin.public().0), "设备遗失", Timestamp(4_000));
        queue.record_provider_migration(NodeId(admin.public().0), Some("https://old"), "https://new", Timestamp(4_500));
        assert!(queue.audit.len() >= 5);
    }

    #[test]
    fn discovery_auth_token_round_trip_and_skew() {
        let root = key(1);
        let other = key(2);
        let auth = DiscoveryAuthPayload {
            signer: root.public(),
            network_id: root.public(),
            method: "GET".into(),
            path: "/v1/networks/abc/requests".into(),
            timestamp: Timestamp(100_000),
            nonce: [7; 16],
        }
        .sign(&root);
        let hdr = auth.to_header_value();
        let parsed = SignedDiscoveryAuth::from_header_value(&hdr).unwrap();
        assert!(parsed
            .verify(&root.public(), &root.public(), "GET", "/v1/networks/abc/requests", Timestamp(100_500))
            .is_ok());
        assert_eq!(
            parsed.verify(&other.public(), &root.public(), "GET", "/v1/networks/abc/requests", Timestamp(100_500)),
            Err(EnrollmentError::UnauthorizedApprover)
        );
        assert_eq!(
            parsed.verify(&root.public(), &root.public(), "POST", "/v1/networks/abc/requests", Timestamp(100_500)),
            Err(EnrollmentError::BadSignature)
        );
        assert_eq!(
            parsed.verify(&root.public(), &root.public(), "GET", "/v1/networks/abc/requests", Timestamp(100_000 + DISCOVERY_AUTH_SKEW_MS + 1)),
            Err(EnrollmentError::Expired)
        );
    }
}
