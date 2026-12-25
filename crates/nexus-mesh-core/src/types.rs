//! Nexus Mesh v2 基础身份、会话、密码套件与节点角色类型（R401–R405）。

use serde::{Deserialize, Serialize};

/// 节点 Ed25519 公钥标识（32 字节）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NodeId(pub [u8; 32]);

impl NodeId {
    /// 派生用于跳点转发头的 24-bit 紧凑短标识。
    pub fn short_id(&self) -> NodeShortId {
        let hash = blake3::hash(&self.0);
        let b = hash.as_bytes();
        NodeShortId([b[0], b[1], b[2]])
    }
}

/// 24-bit 节点短标识（放进 24 字节定长帧头中供多跳转发查表）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NodeShortId(pub [u8; 3]);

/// 网络根标识（32 字节，通常为根公钥或网络域哈希）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NetworkId(pub [u8; 32]);

/// 64-bit 传输无关会话标识（会话迁移时保持不变）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SessionId(pub u64);

/// 底层物理/隧道链路标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LinkId(pub u32);

/// 会话数据面密码套件（R401）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum CipherSuite {
    /// AES-NI / ARMv8-CE 硬件加速优先。
    Aes256Gcm = 1,
    /// 无 AES 硬件加速的低端设备优先，全平台恒定时间。
    ChaCha20Poly1305 = 2,
    /// 同机房/可信 VPC 管理员显式开启的零加密认证直通（保留 keyed BLAKE3 认证标签）。
    PlaintextIntraVpc = 3,
}

impl CipherSuite {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Aes256Gcm),
            2 => Some(Self::ChaCha20Poly1305),
            3 => Some(Self::PlaintextIntraVpc),
            _ => None,
        }
    }
}

/// 节点硬件加密与策略能力声明（用于握手期协商密码套件）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareCaps {
    /// CPU 是否具备 AES-NI / ARMv8-CE 硬件指令。
    pub aes_hw: bool,
    /// 管理员是否显式允许同机房零加密直通（默认必须为 false）。
    pub allow_plaintext_intra_vpc: bool,
}

/// 按双方硬件与策略能力确定性协商密码套件：
/// 1. 仅当双方均显式允许 `allow_plaintext_intra_vpc` 时才启用 `PlaintextIntraVpc`（调用方必须仅在受信任直连 LAN/VPC 链路启用）；
/// 2. 否则双方均有 AES 硬件指令时选 `Aes256Gcm`；
/// 3. 否则回退 `ChaCha20Poly1305`。
pub fn negotiate_cipher(local: HardwareCaps, remote: HardwareCaps) -> CipherSuite {
    if local.allow_plaintext_intra_vpc && remote.allow_plaintext_intra_vpc {
        CipherSuite::PlaintextIntraVpc
    } else if local.aes_hw && remote.aes_hw {
        CipherSuite::Aes256Gcm
    } else {
        CipherSuite::ChaCha20Poly1305
    }
}

/// 会话迁移到新传输链路时的强制加密升级保护：
/// 若迁移目标为 `Relay443` / `Wss443` / `TcpTls` / `QuicDatagram`，禁止继续使用 `PlaintextIntraVpc`，
/// 自动升级为恒定时间 AEAD（`ChaCha20Poly1305`）。
pub fn cipher_for_migrated_link(current: CipherSuite, target: TransportKind) -> CipherSuite {
    if current == CipherSuite::PlaintextIntraVpc && !matches!(target, TransportKind::RawUdp) {
        CipherSuite::ChaCha20Poly1305
    } else {
        current
    }
}

/// 底层传输通道类型（同一 SessionId 可跨多种通道无缝迁移）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TransportKind {
    RawUdp,
    QuicDatagram,
    TcpTls,
    Wss443,
    Relay443,
}

impl TransportKind {
    /// 传输类型的固有代价偏置（毫秒等价），偏好直连 Raw UDP > QUIC > TCP/WSS > Relay。
    pub fn base_penalty_ms(self) -> f32 {
        match self {
            Self::RawUdp => 0.0,
            Self::QuicDatagram => 2.0,
            Self::TcpTls => 12.0,
            Self::Wss443 => 18.0,
            Self::Relay443 => 25.0,
        }
    }
}

/// 组网拓扑中的节点角色（R405、R409）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NodeRole {
    /// 全功能路由节点：参与 OSPF LSA 广播，可作为多跳转发跳点。
    Router,
    /// 边缘叶子节点（移动端默认）：不广播 LSA 泛洪，绝不承担中转转发。
    Leaf,
}

/// 节点功耗档位（供 NAT 打洞预算与路径探测状态机感知）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PowerProfile {
    UltraSaveLeaf,
    BalancedSmart,
    AlwaysOnMesh,
    OnDemandExtreme,
}
