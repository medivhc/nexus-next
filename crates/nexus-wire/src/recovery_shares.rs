//! 恢复码门限分片（R162，协议 19.19）：设备之间与本机控制通道上的消息。

use nexus_core_proto::recovery_share::{SealedShare, SignedShareManifest};
use nexus_core_proto::Timestamp;
use serde::{Deserialize, Serialize};

/// 管理设备交给一台持片设备的一片。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryShareParcel {
    pub manifest: SignedShareManifest,
    /// 本片编号（从 1 开始，等于清单里接收设备的位置）。
    pub index: u8,
    /// 加密给接收设备的分片。
    pub share: SealedShare,
}

/// 持片设备对放片请求的回答。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoveryShareReply {
    /// 本机没有分片。
    None,
    /// 本机的分片对应的根已经轮换，失效了。
    Stale,
    /// 等待本机主人确认。
    Pending { manifest: SignedShareManifest },
    /// 本机主人拒绝放片。
    Denied { manifest: SignedShareManifest },
    /// 已放片：分片重新加密给了请求设备。
    Released { manifest: SignedShareManifest, index: u8, share: SealedShare },
}

/// 管理设备上一台持片设备的放置情况。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareHolderStatus {
    pub name: String,
    /// 对方已确认收到并能解开。
    pub placed: bool,
}

/// 管理设备当前分发的分片集合。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareDistribution {
    pub set_id: String,
    pub threshold: u8,
    pub holders: Vec<ShareHolderStatus>,
    pub created_at: Timestamp,
    /// 根已经轮换：这组分片全部失效，需要重新分发。
    pub stale: bool,
}

impl ShareDistribution {
    pub fn placed(&self) -> u8 {
        self.holders.iter().filter(|h| h.placed).count() as u8
    }
}

/// 本机持有的一片（不含分片本身）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldShare {
    pub set_id: String,
    pub index: u8,
    pub threshold: u8,
    pub total: u8,
    pub received_at: Timestamp,
    pub stale: bool,
}

/// 本机的分片状态（`nexus status`、`nexus doctor`）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySharesStatus {
    /// 是否是管理设备（只有管理设备有 `distribution`）。
    pub admin: bool,
    pub distribution: Option<ShareDistribution>,
    pub held: Option<HeldShare>,
    /// 等待本机主人确认的放片请求数。
    pub pending_requests: u32,
}

/// 分发的结果。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoverySharesCreated {
    pub distribution: ShareDistribution,
    /// 没有放置成功的设备与原因。
    pub failed: Vec<(String, String)>,
    /// 旧集合里不再持片、但没能通知删除的设备。
    pub old_not_dropped: Vec<String>,
}

/// 放片请求的状态（持片设备上）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShareRequestState {
    Pending,
    Released,
    Denied,
}

impl ShareRequestState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Released => "released",
            Self::Denied => "denied",
        }
    }
}

/// 持片设备上的一条放片请求。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareRequestInfo {
    /// 给人输入的请求编号（请求标识的前 8 个十六进制字符）。
    pub id: String,
    pub requester: String,
    pub requested_at: Timestamp,
    pub state: ShareRequestState,
}

/// `nexus recover --from-shares` 一轮收集的结果。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareCollection {
    pub threshold: Option<u8>,
    pub collected: Vec<String>,
    pub waiting: Vec<String>,
    pub denied: Vec<String>,
    pub stale: Vec<String>,
    pub unreachable: Vec<String>,
}

/// 收齐后的接管与轮换。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareRecovered {
    pub membership: crate::MembershipReport,
    pub rotated: crate::RootRotateReport,
    /// 旧清单的阈值与其余持片设备：用来提示重新分发。
    pub threshold: u8,
    pub previous_holders: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecoverFromSharesReport {
    Collecting(ShareCollection),
    Recovered(Box<ShareRecovered>),
}
