//! R137、R138：管理界面（桌面、`nexus ui`、Android 内嵌页）的「签名审批」页与 Vault 的签名释放开关。
//! 只经白名单 `management::Request` 调用：
//! - 查看本机登记的签名审批设备、移除一台（要再输入设备名确认）；
//! - 列出各设备上需本人签名的待审批单（只读：签名只能在登记的手机上用强生物识别完成）；
//! - 管理设备设置 Vault 条目的释放策略（要再输入条目名确认）。
//!
//! 页面不能登记密钥、不能提交签名：那两件事只在 Android 外壳里经 Keystore 和生物识别完成。

use crate::management::{call_local, identifier, Error};
use crate::Ctl;
use nexus_core_proto::approval::MAX_GRANT_TTL_MS;
use nexus_core_proto::vault::ReleasePolicy;
use nexus_wire::{CtlRequest, CtlResponse};
use serde_json::{json, Value};

pub(crate) async fn signer_status<C: Ctl>(ctl: &C) -> Result<Value, Error> {
    match call_local(ctl, CtlRequest::SignerList).await? {
        CtlResponse::Signers { signers, allow_software } => Ok(json!({
            "signers": signers.iter().map(|s| json!({
                "device": s.device,
                "kind": s.kind.code(),
                "kindText": s.kind.text(),
                "label": s.label,
                "enrolledAt": s.enrolled_at.0,
            })).collect::<Vec<_>>(),
            "allowSoftware": allow_software,
        })),
        _ => Err(Error::new("unsupported_response", "本机常驻程序没有返回签名审批设备")),
    }
}

pub(crate) async fn signer_remove<C: Ctl>(ctl: &C, device: String, expected: String) -> Result<Value, Error> {
    let device = identifier(device)?;
    if expected != device {
        return Err(Error::new("confirmation_required", "请输入设备名确认移除登记"));
    }
    call_local(ctl, CtlRequest::SignerRemove { device }).await?;
    signer_status(ctl).await
}

/// 各设备上的待审批单，标出需本人签名的。界面只读。
pub(crate) async fn approvals<C: Ctl>(ctl: &C) -> Result<Value, Error> {
    match call_local(ctl, CtlRequest::ApprovalListV2 { node: None }).await? {
        CtlResponse::ApprovalsV2 { approvals, unreachable } => Ok(json!({
            "approvals": approvals.iter().map(|v| json!({
                "id": v.info.id,
                "node": v.info.node,
                "agent": v.info.agent_label,
                "via": v.info.via,
                "capability": v.info.capability,
                "resource": v.info.resource,
                "detail": v.info.detail,
                "reason": v.info.reason,
                "deadline": v.info.deadline.0,
                "signatureRequired": v.signature.is_some(),
                "maxTtlMs": v.signature.as_ref().map(|s| s.max_ttl_ms),
            })).collect::<Vec<_>>(),
            "unreachable": unreachable,
        })),
        _ => Err(Error::new("unsupported_response", "本机常驻程序没有返回审批单")),
    }
}

pub(crate) async fn vault_policy_set<C: Ctl>(
    ctl: &C,
    name: String,
    signed: bool,
    max_ttl_ms: u64,
    version: u64,
    expected: String,
) -> Result<Value, Error> {
    let name = identifier(name)?;
    if expected != name {
        return Err(Error::new("confirmation_required", "请输入条目名确认修改释放策略"));
    }
    if max_ttl_ms > MAX_GRANT_TTL_MS {
        return Err(Error::new("invalid_input", "限时放行上限最长 24 小时"));
    }
    let policy = ReleasePolicy { signed, max_ttl_ms: if signed { max_ttl_ms } else { 0 } };
    match call_local(ctl, CtlRequest::VaultPolicySet { name, policy, version }).await? {
        CtlResponse::VaultPut(info) => Ok(json!({
            "name": info.name,
            "version": info.version,
            "updatedAt": info.updated_at.0,
            "devices": info.devices,
            "signedRelease": policy.signed,
            "maxTtlMs": policy.max_ttl_ms,
        })),
        _ => Err(Error::new("unsupported_response", "本机常驻程序没有返回 Vault 条目")),
    }
}
