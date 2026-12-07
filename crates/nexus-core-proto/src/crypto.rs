//! 签名原语。对 ed25519-dalek 的薄封装，加上用途隔离：
//! 每个签名都绑定一个用途标签，为名册签的名不能拿去冒充证书或请求的签名。

use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

/// 签名的用途。签名时把它和内容拼在一起，校验时必须给出同一个用途。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Roster,
    AgentCert,
    AgentAssertion,
    /// 派生 SSH 呈现层的主机密钥。这类签名从不发布，只作为确定性的密钥材料。
    SshHostKey,
    /// 设备在验证通行密钥之后签发的网页会话凭证。
    WebSession,
    /// 旧根私钥签署的根密钥轮换交接证书（M10.1）。
    RootRotation,
    /// 管理员签发的私有网络入网邀请（R122）。
    EnrollmentInvite,
    /// 新设备签署的入网申请，证明设备私钥持有（R122）。
    EnrollmentRequest,
    /// 管理员签署的入网审批/拒绝裁决（R122）。
    EnrollmentDecision,
    /// 管理员授予某个已入网设备普通成员入网的审批权。
    EnrollmentApproverGrant,
    /// 审批设备签署的单次普通成员入网裁决。
    EnrollmentApproverVote,
    /// 管理员签发的设备绑定成员授权凭证（R122）。
    MembershipGrant,
    /// 发现服务接口的 PoP 鉴权与网络碰头记录签名（R123）。
    DiscoveryAuth,
    /// A target-bound publication of an approved management policy (R125).
    ManagedPolicy,
    /// 根密钥签名的网络连接配置：中继与碰头服务候选池、转接策略（R126）。
    ConnectivityConfig,
    /// 转接节点签给发起方的短期转接凭证（R132）。
    TransitCapability,
    /// 节点签名的可达性通告（R133）。
    Reachability,
    /// 根密钥签名的恢复码分片清单（R162）。
    RecoveryShareManifest,
}

impl Purpose {
    fn tag(self) -> &'static [u8] {
        match self {
            Purpose::Roster => b"nexus/v1/roster\0",
            Purpose::AgentCert => b"nexus/v1/agent-cert\0",
            Purpose::AgentAssertion => b"nexus/v1/agent-assertion\0",
            Purpose::SshHostKey => b"nexus/v1/ssh-host-key\0",
            Purpose::WebSession => b"nexus/v1/web-session\0",
            Purpose::RootRotation => b"nexus/v1/root-rotation\0",
            Purpose::EnrollmentInvite => b"nexus/v1/enrollment-invite\0",
            Purpose::EnrollmentRequest => b"nexus/v1/enrollment-request\0",
            Purpose::EnrollmentDecision => b"nexus/v1/enrollment-decision\0",
            Purpose::EnrollmentApproverGrant => b"nexus/v1/enrollment-approver-grant\0",
            Purpose::EnrollmentApproverVote => b"nexus/v1/enrollment-approver-vote\0",
            Purpose::MembershipGrant => b"nexus/v1/membership-grant\0",
            Purpose::DiscoveryAuth => b"nexus/v1/discovery-auth\0",
            Purpose::ManagedPolicy => b"nexus/v1/managed-policy\0",
            Purpose::ConnectivityConfig => b"nexus/v1/connectivity-config\0",
            Purpose::TransitCapability => b"nexus/v1/transit-capability\0",
            Purpose::Reachability => b"nexus/v1/reachability\0",
            Purpose::RecoveryShareManifest => b"nexus/v1/recovery-share-manifest\0",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PublicKey(pub [u8; 32]);

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PublicKey({})", crate::NodeId(self.0).short())
    }
}

/// 64 字节的签名，拆成两半以便直接使用 serde。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    r: [u8; 32],
    s: [u8; 32],
}

impl Signature {
    fn from_bytes(b: [u8; 64]) -> Self {
        let mut r = [0u8; 32];
        let mut s = [0u8; 32];
        r.copy_from_slice(&b[..32]);
        s.copy_from_slice(&b[32..]);
        Self { r, s }
    }

    pub fn to_bytes(self) -> [u8; 64] {
        let mut b = [0u8; 64];
        b[..32].copy_from_slice(&self.r);
        b[32..].copy_from_slice(&self.s);
        b
    }
}

/// 私钥。由调用方提供的 32 字节随机种子构造，本层不读取随机数源。
pub struct SecretKey(SigningKey);

impl SecretKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self(SigningKey::from_bytes(&seed))
    }

    pub fn to_seed(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    pub fn public(&self) -> PublicKey {
        PublicKey(self.0.verifying_key().to_bytes())
    }

    /// 为某个用途签署一条消息。
    pub fn sign(&self, purpose: Purpose, msg: &[u8]) -> Signature {
        Signature::from_bytes(self.0.sign(&tagged(purpose, msg)).to_bytes())
    }

    /// 与对端公钥做 X25519 密钥协商，供对称加密派生共享秘密。
    pub fn diffie_hellman(&self, peer: &PublicKey) -> Option<[u8; 32]> {
        let vk = VerifyingKey::from_bytes(&peer.0).ok()?;
        if vk.is_weak() {
            return None;
        }
        let shared = vk.to_montgomery().mul_clamped(self.0.to_scalar_bytes()).to_bytes();
        if shared.iter().fold(0u8, |acc, &b| acc | b) == 0 {
            return None;
        }
        Some(shared)
    }
}

impl PublicKey {
    /// 校验签名。使用严格校验，拒绝弱公钥和非规范签名。
    pub fn verify(&self, purpose: Purpose, msg: &[u8], sig: &Signature) -> bool {
        let Ok(key) = VerifyingKey::from_bytes(&self.0) else { return false };
        let sig = ed25519_dalek::Signature::from_bytes(&sig.to_bytes());
        key.verify_strict(&tagged(purpose, msg), &sig).is_ok()
    }
}

fn tagged(purpose: Purpose, msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(purpose.tag().len() + msg.len());
    out.extend_from_slice(purpose.tag());
    out.extend_from_slice(msg);
    out
}

/// 一个值被签名时使用的规范字节。postcard 对同一个值总是产生相同的字节。
pub fn canonical<T: Serialize>(value: &T) -> Vec<u8> {
    postcard::to_allocvec(value).expect("内存中的值总能编码")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> SecretKey {
        SecretKey::from_seed([n; 32])
    }

    #[test]
    fn sign_then_verify() {
        let k = key(1);
        let sig = k.sign(Purpose::Roster, b"hello");
        assert!(k.public().verify(Purpose::Roster, b"hello", &sig));
    }

    #[test]
    fn verify_rejects_other_message_key_or_purpose() {
        // covers: R16
        let k = key(1);
        let sig = k.sign(Purpose::Roster, b"hello");
        assert!(!k.public().verify(Purpose::Roster, b"hellO", &sig));
        assert!(!key(2).public().verify(Purpose::Roster, b"hello", &sig));
        assert!(!k.public().verify(Purpose::AgentCert, b"hello", &sig));
        assert!(!k.public().verify(Purpose::AgentAssertion, b"hello", &sig));
    }

    #[test]
    fn debug_shows_a_short_id() {
        let k = PublicKey([0xab; 32]);
        assert_eq!(format!("{k:?}"), "PublicKey(abababab)");
    }

    #[test]
    fn seed_round_trip_and_garbage_public_key() {
        let k = key(3);
        assert_eq!(SecretKey::from_seed(k.to_seed()).public(), k.public());
        let sig = k.sign(Purpose::Roster, b"x");
        // 不是合法曲线点的公钥：校验失败而不是崩溃
        assert!(!PublicKey([0xff; 32]).verify(Purpose::Roster, b"x", &sig));
    }

    #[test]
    fn diffie_hellman_is_symmetric_and_isolated_per_peer() {
        let root = key(1);
        let home = key(2);
        let office = key(3);
        let s_admin = root.diffie_hellman(&home.public()).unwrap();
        let s_home = home.diffie_hellman(&root.public()).unwrap();
        let s_office = office.diffie_hellman(&root.public()).unwrap();
        assert_eq!(s_admin, s_home);
        assert_ne!(s_admin, s_office);
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert!(root.diffie_hellman(&PublicKey(identity)).is_none());
    }
}
