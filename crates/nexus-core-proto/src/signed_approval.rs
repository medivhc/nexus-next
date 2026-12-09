//! 生物识别确认的硬件签名审批（R137）：纯计算。
//!
//! 授权写成 `sign.<能力>@<资源>`（或 Vault 条目标了“需本人签名释放”，R138）时，审批单只接受登记过的
//! 签名审批设备（手机）用硬件密钥签过名的裁决。密钥是 Android Keystore 里不可导出、每次使用都要强生物识别
//! 的 ECDSA P-256 密钥；本模块只做签名内容的编码和验签，不读时间、不碰随机数。
//!
//! 签名的内容（[`VerdictStatement`]）覆盖：审批单编号、目标设备、签名设备、agent、能力、资源、结局（含限时放行的
//! 有效期与拒绝说明）、签名时间和签名本身的有效期。目标设备从自己的审批单重建这份内容再验签，所以签名设备
//! 拿不到、也改不了其中任何一项。

use crate::approval::Decision;
use crate::webauthn::P256Key;
use crate::{NodeId, PublicKey, Timestamp};
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature as EcdsaSignature, VerifyingKey};
use serde::{Deserialize, Serialize};

/// 签名内容的域分隔前缀：同一把密钥签的别的东西不能拿来当裁决。
pub const DOMAIN: &[u8] = b"nexus/v1/signed-approval\0";
/// 一份签名最长有效 5 分钟：手机签完立即提交，过期的签名不再接受。
pub const MAX_VALIDITY_MS: u64 = 5 * 60 * 1000;
/// 手机和目标设备的时钟允许相差 2 分钟。
pub const MAX_CLOCK_SKEW_MS: u64 = 2 * 60 * 1000;
/// 设备名最长 64 个字符（只用于展示）。
pub const MAX_LABEL_CHARS: usize = 64;

/// 签名密钥放在哪里。由登记的设备自己声明；目标设备在“签名审批设备”列表里如实显示。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignerKind {
    /// Android Keystore 里的密钥：`strongbox` 为真时在独立安全芯片里，否则在 TEE 里。
    AndroidKeystore { strongbox: bool },
    /// 软件密钥：只用于测试和开发。目标设备默认不接受，要在本机显式打开。
    Software,
}

impl SignerKind {
    pub fn text(&self) -> &'static str {
        match self {
            SignerKind::AndroidKeystore { strongbox: true } => "Android Keystore · StrongBox",
            SignerKind::AndroidKeystore { strongbox: false } => "Android Keystore · TEE",
            SignerKind::Software => "软件密钥（仅测试）",
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            SignerKind::AndroidKeystore { strongbox: true } => "strongbox",
            SignerKind::AndroidKeystore { strongbox: false } => "tee",
            SignerKind::Software => "software",
        }
    }
}

/// 一台手机登记为签名审批设备时交给目标设备的内容。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignerEnrollment {
    /// SEC1 非压缩格式的 P-256 公钥。
    pub key: P256Key,
    pub kind: SignerKind,
    /// 密钥每次使用都要求强生物识别（BIOMETRIC_STRONG）。
    pub strong_biometric: bool,
    /// 新增或删除生物识别信息后密钥失效（setInvalidatedByBiometricEnrollment）。
    pub invalidated_by_enrollment: bool,
    /// 给人看的说明，例如手机型号。
    pub label: String,
}

/// 登记不被接受的原因。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnrollError {
    BadKey,
    /// 密钥不要求强生物识别，或生物识别变化后不会失效。
    WeakAuthentication,
    /// 软件密钥，而目标设备没有打开“允许软件密钥（仅测试）”。
    SoftwareNotAllowed,
    LabelTooLong,
}

impl EnrollError {
    pub fn text(self) -> &'static str {
        match self {
            EnrollError::BadKey => "签名审批密钥不是合法的 P-256 公钥",
            EnrollError::WeakAuthentication => {
                "签名审批密钥必须每次使用都要强生物识别、且生物识别信息变化后失效；这台设备不满足，不能登记"
            }
            EnrollError::SoftwareNotAllowed => {
                "这台设备不接受软件密钥登记为签名审批设备（只在测试时用 nexus approval signer allow-software on 打开）"
            }
            EnrollError::LabelTooLong => "设备说明最长 64 个字符",
        }
    }
}

/// 检查一份登记是否可以接受。
pub fn check_enrollment(e: &SignerEnrollment, allow_software: bool) -> Result<(), EnrollError> {
    VerifyingKey::from_sec1_bytes(&e.key.0).map_err(|_| EnrollError::BadKey)?;
    if e.label.chars().count() > MAX_LABEL_CHARS {
        return Err(EnrollError::LabelTooLong);
    }
    if !(e.strong_biometric && e.invalidated_by_enrollment) {
        return Err(EnrollError::WeakAuthentication);
    }
    if e.kind == SignerKind::Software && !allow_software {
        return Err(EnrollError::SoftwareNotAllowed);
    }
    Ok(())
}

/// 签名覆盖的内容。目标设备按自己的审批单重建它再验签。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictStatement {
    /// 审批单编号。
    pub ticket: String,
    /// 审批单所在的目标设备。
    pub target: NodeId,
    /// 签名的设备（手机）。
    pub signer: NodeId,
    pub agent: PublicKey,
    pub capability: String,
    pub resource: String,
    /// 结局：单次放行、限时放行（含有效期）、拒绝（含说明）。
    pub decision: Decision,
    pub signed_at: Timestamp,
    /// 签名本身失效的时间（不含）。
    pub not_after: Timestamp,
}

impl VerdictStatement {
    /// 交给签名器的字节：域前缀加规范编码。手机上用 `SHA256withECDSA` 对它签名。
    pub fn message(&self) -> Vec<u8> {
        let mut out = DOMAIN.to_vec();
        out.extend_from_slice(&crate::crypto::canonical(self));
        out
    }
}

/// 验签失败的原因。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerdictError {
    BadKey,
    BadSignature,
    /// 签名时间在目标设备的“现在”之后太远。
    NotYetValid,
    /// 签名已过期。
    Expired,
    /// 签名的有效期比 [`MAX_VALIDITY_MS`] 长。
    TooLong,
}

impl VerdictError {
    pub fn text(self) -> &'static str {
        match self {
            VerdictError::BadKey => "登记的签名密钥无效",
            VerdictError::BadSignature => "签名不符：裁决内容与审批单不一致，或不是登记的密钥签的",
            VerdictError::NotYetValid => "签名时间比本机时钟晚太多",
            VerdictError::Expired => "签名已过期，请重新确认",
            VerdictError::TooLong => "签名的有效期太长",
        }
    }
}

/// 验证一份签名裁决。`signature` 是 DER 编码的 ECDSA 签名（Android `Signature.sign()` 的输出），也接受 64 字节定长格式。
pub fn verify(key: &P256Key, st: &VerdictStatement, signature: &[u8], now: Timestamp) -> Result<(), VerdictError> {
    if st.not_after <= st.signed_at || st.not_after.0 - st.signed_at.0 > MAX_VALIDITY_MS {
        return Err(VerdictError::TooLong);
    }
    if st.signed_at.0 > now.0.saturating_add(MAX_CLOCK_SKEW_MS) {
        return Err(VerdictError::NotYetValid);
    }
    if now >= st.not_after {
        return Err(VerdictError::Expired);
    }
    let vk = VerifyingKey::from_sec1_bytes(&key.0).map_err(|_| VerdictError::BadKey)?;
    let sig = EcdsaSignature::from_der(signature)
        .or_else(|_| EcdsaSignature::from_slice(signature))
        .map_err(|_| VerdictError::BadSignature)?;
    // Android 的签名不保证 s 取低半区；(r, s) 和 (r, n-s) 都是合法签名，统一规范化后再验。
    let sig = sig.normalize_s().unwrap_or(sig);
    vk.verify(&st.message(), &sig).map_err(|_| VerdictError::BadSignature)
}

/// 软件签名器：测试和仿真里扮演手机的 Keystore。它只是一个签名器，放在正式代码里没有安全影响；
/// 目标设备默认不接受软件密钥登记。
pub mod soft {
    use super::*;

    pub struct SoftSigner {
        seed: [u8; 32],
    }

    impl SoftSigner {
        pub fn new(seed: [u8; 32]) -> Self {
            Self { seed }
        }

        /// 种子不是合法的 P-256 私钥时为 `None`。
        pub fn try_new(seed: [u8; 32]) -> Option<Self> {
            p256::ecdsa::SigningKey::from_bytes(&seed.into()).ok()?;
            Some(Self { seed })
        }

        fn key(&self) -> p256::ecdsa::SigningKey {
            p256::ecdsa::SigningKey::from_bytes(&self.seed.into()).expect("种子不是合法的 P-256 私钥")
        }

        pub fn public(&self) -> P256Key {
            P256Key(self.key().verifying_key().to_encoded_point(false).as_bytes().to_vec())
        }

        /// 对任意字节签名，得到 DER 编码的签名（和 Android `SHA256withECDSA` 一样）。
        pub fn sign(&self, message: &[u8]) -> Vec<u8> {
            use p256::ecdsa::signature::Signer;
            let sig: EcdsaSignature = self.key().sign(message);
            sig.to_der().as_bytes().to_vec()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::soft::SoftSigner;
    use super::*;

    fn statement() -> VerdictStatement {
        VerdictStatement {
            ticket: "a1b2c3d4".into(),
            target: NodeId([1; 32]),
            signer: NodeId([2; 32]),
            agent: PublicKey([3; 32]),
            capability: "term.exec".into(),
            resource: "home".into(),
            decision: Decision::Once,
            signed_at: Timestamp(1_000_000),
            not_after: Timestamp(1_000_000 + 60_000),
        }
    }

    #[test]
    fn signature_covers_every_field_of_the_statement() {
        // covers: R137
        let phone = SoftSigner::new([7; 32]);
        let st = statement();
        let sig = phone.sign(&st.message());
        assert_eq!(verify(&phone.public(), &st, &sig, Timestamp(1_000_100)), Ok(()));
        let changed: Vec<VerdictStatement> = vec![
            VerdictStatement { ticket: "other".into(), ..st.clone() },
            VerdictStatement { target: NodeId([9; 32]), ..st.clone() },
            VerdictStatement { signer: NodeId([9; 32]), ..st.clone() },
            VerdictStatement { agent: PublicKey([9; 32]), ..st.clone() },
            VerdictStatement { capability: "term.session.kill".into(), ..st.clone() },
            VerdictStatement { resource: "nas".into(), ..st.clone() },
            VerdictStatement { decision: Decision::Ttl { ttl_ms: 60_000 }, ..st.clone() },
            VerdictStatement { decision: Decision::Deny { note: String::new() }, ..st.clone() },
            VerdictStatement { signed_at: Timestamp(1_000_001), ..st.clone() },
            VerdictStatement { not_after: Timestamp(1_000_000 + 60_001), ..st.clone() },
        ];
        for other in changed {
            assert_eq!(verify(&phone.public(), &other, &sig, Timestamp(1_000_100)), Err(VerdictError::BadSignature), "{other:?}");
        }
        // 别的密钥签的不行。
        let thief = SoftSigner::new([8; 32]);
        assert_eq!(verify(&phone.public(), &st, &thief.sign(&st.message()), Timestamp(1_000_100)), Err(VerdictError::BadSignature));
        // 没有域前缀的同一内容不是裁决。
        let raw = phone.sign(&crate::crypto::canonical(&st));
        assert_eq!(verify(&phone.public(), &st, &raw, Timestamp(1_000_100)), Err(VerdictError::BadSignature));
        assert_eq!(verify(&phone.public(), &st, b"", Timestamp(1_000_100)), Err(VerdictError::BadSignature));
    }

    #[test]
    fn validity_window_is_enforced() {
        // covers: R137
        let phone = SoftSigner::new([7; 32]);
        let st = statement();
        let sig = phone.sign(&st.message());
        assert_eq!(verify(&phone.public(), &st, &sig, Timestamp(1_060_000)), Err(VerdictError::Expired));
        assert_eq!(verify(&phone.public(), &st, &sig, Timestamp(1_000_000 - MAX_CLOCK_SKEW_MS - 1)), Err(VerdictError::NotYetValid));
        assert_eq!(verify(&phone.public(), &st, &sig, Timestamp(1_000_000 - MAX_CLOCK_SKEW_MS)), Ok(()));
        let long = VerdictStatement { not_after: Timestamp(1_000_000 + MAX_VALIDITY_MS + 1), ..st.clone() };
        assert_eq!(verify(&phone.public(), &long, &phone.sign(&long.message()), Timestamp(1_000_100)), Err(VerdictError::TooLong));
        let backwards = VerdictStatement { not_after: st.signed_at, ..st };
        assert_eq!(verify(&phone.public(), &backwards, &phone.sign(&backwards.message()), Timestamp(1_000_000)), Err(VerdictError::TooLong));
    }

    #[test]
    fn high_s_and_fixed_size_signatures_are_accepted() {
        let phone = SoftSigner::new([7; 32]);
        let st = statement();
        let der = phone.sign(&st.message());
        let sig = EcdsaSignature::from_der(&der).unwrap();
        // 构造高半区的 s：(r, n - s)。
        let (r, s) = (sig.r(), sig.s());
        let high = EcdsaSignature::from_scalars(r, -*s.as_ref()).unwrap();
        assert_eq!(verify(&phone.public(), &st, high.to_der().as_bytes(), Timestamp(1_000_100)), Ok(()));
        assert_eq!(verify(&phone.public(), &st, &sig.to_bytes(), Timestamp(1_000_100)), Ok(()));
    }

    #[test]
    fn enrollment_requires_strong_biometric_and_rejects_software_by_default() {
        // covers: R137
        let phone = SoftSigner::new([7; 32]);
        let good = SignerEnrollment {
            key: phone.public(),
            kind: SignerKind::AndroidKeystore { strongbox: false },
            strong_biometric: true,
            invalidated_by_enrollment: true,
            label: "pixel".into(),
        };
        assert_eq!(check_enrollment(&good, false), Ok(()));
        let weak = SignerEnrollment { strong_biometric: false, ..good.clone() };
        assert_eq!(check_enrollment(&weak, true), Err(EnrollError::WeakAuthentication));
        let sticky = SignerEnrollment { invalidated_by_enrollment: false, ..good.clone() };
        assert_eq!(check_enrollment(&sticky, true), Err(EnrollError::WeakAuthentication));
        let soft = SignerEnrollment { kind: SignerKind::Software, ..good.clone() };
        assert_eq!(check_enrollment(&soft, false), Err(EnrollError::SoftwareNotAllowed));
        assert_eq!(check_enrollment(&soft, true), Ok(()));
        let bad = SignerEnrollment { key: P256Key(vec![4; 65]), ..good.clone() };
        assert_eq!(check_enrollment(&bad, true), Err(EnrollError::BadKey));
        let long = SignerEnrollment { label: "长".repeat(65), ..good };
        assert_eq!(check_enrollment(&long, true), Err(EnrollError::LabelTooLong));
    }
}
