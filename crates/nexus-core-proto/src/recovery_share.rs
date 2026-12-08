//! 恢复码门限分片（R162）：分片清单的签名与分片对设备的加密。
//!
//! 纯计算：Shamir 分片本身在运行时用审过的库做（需要随机源），这里只负责
//! “这片属于哪个集合、只有哪台设备能解开”。临时密钥种子与盐由调用方传入。

use crate::crypto::{canonical, Purpose};
use crate::{NodeId, PublicKey, SecretKey, Signature, Timestamp};
use serde::{Deserialize, Serialize};

/// 一组分片的标识。
pub type ShareSetId = [u8; 16];

/// 一组分片的清单：由网络根签名，写明它对应的根、阈值与持片设备（顺序即分片编号 1..=n）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareManifest {
    pub set_id: ShareSetId,
    pub root: PublicKey,
    pub threshold: u8,
    pub holders: Vec<NodeId>,
    pub created_at: Timestamp,
}

impl ShareManifest {
    pub fn sign(self, root: &SecretKey) -> SignedShareManifest {
        let signature = root.sign(Purpose::RecoveryShareManifest, &canonical(&self));
        SignedShareManifest { manifest: self, signature }
    }

    /// 某台设备在清单里的分片编号（从 1 开始）。
    pub fn index_of(&self, node: NodeId) -> Option<u8> {
        self.holders.iter().position(|h| *h == node).map(|i| i as u8 + 1)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedShareManifest {
    pub manifest: ShareManifest,
    pub signature: Signature,
}

impl SignedShareManifest {
    /// 清单由它自己声明的根签名、参数合理（2 ≤ k ≤ n，持片设备不重复）。
    pub fn verify(&self) -> bool {
        let m = &self.manifest;
        let mut holders = m.holders.clone();
        holders.sort();
        holders.dedup();
        m.threshold >= 2
            && usize::from(m.threshold) <= m.holders.len()
            && holders.len() == m.holders.len()
            && m.holders.len() <= 255
            && m.root.verify(Purpose::RecoveryShareManifest, &canonical(m), &self.signature)
    }
}

/// 加密给某台设备的一片：临时公钥 ‖ 认证密文。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedShare {
    pub ephemeral: PublicKey,
    pub sealed: Vec<u8>,
}

fn label(set_id: &ShareSetId, index: u8, recipient: NodeId) -> String {
    let mut s = String::from("nexus/recovery-share/v1/");
    for b in set_id {
        s.push_str(&format!("{b:02x}"));
    }
    s.push_str(&format!("/{index}/{recipient}"));
    s
}

/// 把一片（分片库的字节）加密给 `recipient`。`ephemeral_seed` 与 `salt` 必须是新的随机数。
pub fn seal_share(
    set_id: &ShareSetId,
    index: u8,
    recipient: NodeId,
    share: &[u8],
    ephemeral_seed: [u8; 32],
    salt: [u8; 16],
) -> Option<SealedShare> {
    let eph = SecretKey::from_seed(ephemeral_seed);
    let secret = eph.diffie_hellman(&recipient.public_key())?;
    let sealed = crate::vault::seal(&secret, &label(set_id, index, recipient), salt, share);
    Some(SealedShare { ephemeral: eph.public(), sealed })
}

/// 用本机设备密钥解开加密给本机的一片；不是给本机的、编号或集合不符、被篡改时为空。
pub fn open_share(set_id: &ShareSetId, index: u8, me: &SecretKey, share: &SealedShare) -> Option<Vec<u8>> {
    let secret = me.diffie_hellman(&share.ephemeral)?;
    crate::vault::open(&secret, &label(set_id, index, NodeId(me.public().0)), &share.sealed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> SecretKey {
        SecretKey::from_seed([n; 32])
    }

    fn manifest(root: &SecretKey, threshold: u8, holders: &[u8]) -> ShareManifest {
        ShareManifest {
            set_id: [4; 16],
            root: root.public(),
            threshold,
            holders: holders.iter().map(|n| NodeId(key(*n).public().0)).collect(),
            created_at: Timestamp(10),
        }
    }

    #[test]
    fn sealed_share_opens_only_for_its_recipient_index_and_set() {
        let home = key(2);
        let office = key(3);
        let to = NodeId(home.public().0);
        let s = seal_share(&[4; 16], 1, to, b"share-bytes", [9; 32], [1; 16]).unwrap();
        assert!(!s.sealed.windows(11).any(|w| w == b"share-bytes"));
        assert_eq!(open_share(&[4; 16], 1, &home, &s).unwrap(), b"share-bytes");
        assert!(open_share(&[4; 16], 1, &office, &s).is_none(), "别的设备解不开");
        assert!(open_share(&[4; 16], 2, &home, &s).is_none(), "换编号解不开");
        assert!(open_share(&[5; 16], 1, &home, &s).is_none(), "换集合解不开");
        let mut bad = s.clone();
        let last = bad.sealed.len() - 1;
        bad.sealed[last] ^= 1;
        assert!(open_share(&[4; 16], 1, &home, &bad).is_none(), "篡改被发现");
    }

    #[test]
    fn manifest_signature_is_bound_to_root_and_purpose() {
        let root = key(1);
        let signed = manifest(&root, 2, &[2, 3, 4]).sign(&root);
        assert!(signed.verify());
        assert_eq!(signed.manifest.index_of(NodeId(key(3).public().0)), Some(2));
        // 别人签的、改过的、参数不合理的都不通过。
        let forged = ShareManifest { root: root.public(), ..manifest(&key(9), 2, &[2, 3, 4]) }.sign(&key(9));
        assert!(!forged.verify());
        let mut changed = signed.clone();
        changed.manifest.threshold = 3;
        assert!(!changed.verify());
        assert!(!manifest(&root, 1, &[2, 3]).sign(&root).verify());
        assert!(!manifest(&root, 3, &[2, 3]).sign(&root).verify());
        assert!(!manifest(&root, 2, &[2, 2, 3]).sign(&root).verify());
        // 同一把根为别的用途签的名不能当清单签名用。
        let roster_sig = root.sign(Purpose::Roster, &canonical(&signed.manifest));
        assert!(!SignedShareManifest { manifest: signed.manifest.clone(), signature: roster_sig }.verify());
    }
}
