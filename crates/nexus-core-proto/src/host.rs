//! 节点的同机归属与运行时能力标签（R148）。
//!
//! 这些是节点对自己的说法，不签名、不进名册：名册只放信任身份和信任角色。

use crate::crypto::PublicKey;
use serde::{Deserialize, Serialize};

/// 运行时能力标签。用字符串传输，以后加新标签不会让旧版本解不出整条回应。
pub const CAP_ANCHOR: &str = "anchor";
pub const CAP_RELAY: &str = "relay";
pub const CAP_GATEWAY: &str = "gateway";
pub const CAP_STORAGE: &str = "storage";
pub const CAP_EXIT: &str = "exit";

/// 手工同机标签的最大长度。
pub const HOST_GROUP_MAX: usize = 32;

/// 这台设备在哪台物理主机上（节点自己的说法）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HostAffinity {
    /// 取不到，`reason` 说明原因；不与任何设备同机。
    Unknown { reason: String },
    /// machine-id 以网络根公钥加盐的摘要（十六进制）。
    Machine(String),
    /// 用户手工设置的同机标签。
    Manual(String),
}

impl HostAffinity {
    /// 两台设备是否同机：都不是未知，且来源与值都相同（手工标签与摘要不会相等）。
    pub fn same_host(&self, other: &HostAffinity) -> bool {
        !matches!(self, HostAffinity::Unknown { .. }) && self == other
    }
}

/// 手工同机标签是否合法：1–32 个字符，只能是字母、数字、`-`、`_`、`.`。
pub fn valid_host_group(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= HOST_GROUP_MAX
        && label.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

/// machine-id 的加盐摘要：同一网络（同一根公钥）里同一台机器相同，不同网络之间无法关联；
/// 只取前 8 字节，原始 machine-id 不离开本机。
pub fn machine_host_id(root: &PublicKey, machine_id: &str) -> String {
    let mut h = blake3::Hasher::new_derive_key("nexus/v1/host-group");
    h.update(&root.0);
    h.update(machine_id.trim().as_bytes());
    h.finalize().as_bytes()[..8].iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_hash_is_salted_by_network_root() {
        let mid = "86bc6de5f00dfeedbeef000000000001";
        let a = machine_host_id(&PublicKey([1; 32]), mid);
        let a2 = machine_host_id(&PublicKey([1; 32]), &format!("{mid}\n"));
        let b = machine_host_id(&PublicKey([2; 32]), mid);
        assert_eq!(a, a2, "同一网络同一台机器的摘要相同");
        assert_ne!(a, b, "不同网络之间无法关联");
        assert_eq!(a.len(), 16);
        assert!(!a.contains(&mid[..8]), "摘要里不含原始 machine-id");
        assert_ne!(machine_host_id(&PublicKey([1; 32]), "other"), a);
    }

    #[test]
    fn same_host_needs_known_and_equal() {
        let unknown = HostAffinity::Unknown { reason: "x".into() };
        assert!(!unknown.same_host(&unknown.clone()));
        assert!(HostAffinity::Manual("rack1".into()).same_host(&HostAffinity::Manual("rack1".into())));
        assert!(!HostAffinity::Manual("ab".into()).same_host(&HostAffinity::Machine("ab".into())));
    }

    #[test]
    fn host_group_labels() {
        for ok in ["rack1", "a", "home-lab_2.x", &"a".repeat(32)] {
            assert!(valid_host_group(ok), "{ok}");
        }
        for bad in ["", "bad label!", "中文", "a/b", &"a".repeat(33)] {
            assert!(!valid_host_group(bad), "{bad}");
        }
    }
}
