//! R157：管理界面的 Vault 与网络参数页。只经白名单 `management::Request` 调用，
//! 回应里永远不含 Vault 秘密的值或密文。

use crate::management::Error;
use crate::Ctl;
use nexus_core_proto::authz::{Outcome, PrincipalRef};
use nexus_core_proto::roster::DeviceRole;
use nexus_wire::management::{ManagedRequest, ManagedResponse, ManagedState, StateView};
use nexus_wire::{CtlRequest, CtlResponse};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// 审计日志每次读取的上限；界面只显示其中最近的 Vault 取用。
const AUDIT_SCAN: u32 = 2000;
const AUDIT_SHOW: usize = 50;

fn now_ms() -> Option<u64> {
    SystemTime::now().duration_since(UNIX_EPOCH).ok().and_then(|d| u64::try_from(d.as_millis()).ok())
}

/// 本机设备名与名册里的全部设备（名字、是否本机、角色）。
async fn roster_devices<C: Ctl>(ctl: &C) -> Result<Vec<nexus_wire::ListEntry>, Error> {
    match crate::management::call_local(ctl, CtlRequest::List).await? {
        CtlResponse::List(entries) => Ok(entries),
        _ => Err(Error::new("unsupported_response", "本机常驻程序没有返回设备列表")),
    }
}

fn self_is_admin(devices: &[nexus_wire::ListEntry]) -> bool {
    devices.iter().any(|d| d.is_self && d.report.role == Some(DeviceRole::Admin))
}

/// `vault.read@<设备>/vault/<条目>` 形式的 agent 授权 → (设备, 条目或 `*`/`**`)。
fn vault_grant(grant: &str) -> Option<(String, String)> {
    let (capability, resource) = grant.split_once('@')?;
    let capability = capability.strip_prefix("ask.").unwrap_or(capability);
    if capability != "vault.read" && capability != "vault.*" && capability != "*" {
        return None;
    }
    let parts: Vec<&str> = resource.split('/').collect();
    match parts.as_slice() {
        [device, "vault", entry] => Some((device.to_string(), entry.to_string())),
        [device, "**"] => Some((device.to_string(), "**".into())),
        ["**"] => Some(("**".into(), "**".into())),
        _ => None,
    }
}

/// Vault 总览：条目元数据、设备授权矩阵、agent 的 vault.read 授权、需轮换清单。不含任何秘密。
pub(crate) async fn vault_overview<C: Ctl>(ctl: &C) -> Result<Value, Error> {
    let devices = roster_devices(ctl).await?;
    let admin = self_is_admin(&devices);
    let entries = match crate::management::call_local(ctl, CtlRequest::VaultListV2).await? {
        CtlResponse::VaultListV2(list) => list,
        _ => return Err(Error::new("unsupported_response", "本机常驻程序没有返回 Vault 条目")),
    };
    let rotate = match crate::management::call_local(ctl, CtlRequest::VaultRotateNeeded { device: None }).await {
        Ok(CtlResponse::VaultRotateNeeded(items)) => Some(items),
        _ => None,
    };
    // agent 列表只有管理设备有；成员设备上显示“未接入”而不是空。
    let agents = if admin {
        match crate::management::call_local(ctl, CtlRequest::AgentList).await {
            Ok(CtlResponse::Agents(list)) => Some(
                list.into_iter()
                    .filter(|a| !a.revoked)
                    .filter_map(|a| {
                        let grants: Vec<Value> = a.grants.iter().filter_map(|g| vault_grant(g))
                            .map(|(device, entry)| json!({ "device": device, "entry": entry }))
                            .collect();
                        (!grants.is_empty()).then(|| json!({
                            "label": a.label,
                            "notAfter": a.not_after.0,
                            "grants": grants,
                        }))
                    })
                    .collect::<Vec<_>>(),
            ),
            _ => None,
        }
    } else {
        None
    };
    Ok(json!({
        "isAdmin": admin,
        "devices": devices.iter().map(|d| json!({ "name": d.report.name, "isSelf": d.is_self })).collect::<Vec<_>>(),
        "entries": entries.iter().map(|v| json!({
            "name": v.info.name,
            "version": v.info.version,
            "updatedAt": v.info.updated_at.0,
            "devices": v.info.devices,
            // R138：需本人签名释放与签名限时放行的上限。
            "signedRelease": v.policy.signed,
            "maxTtlMs": v.policy.max_ttl_ms,
        })).collect::<Vec<_>>(),
        "agents": agents,
        "rotateNeeded": rotate.map(|items| items.into_iter().map(|i| json!({
            "device": i.revoked_device,
            "entries": i.entries,
        })).collect::<Vec<_>>()),
        "readAt": now_ms(),
    }))
}

/// 最近的 Vault 取用审计（允许与拒绝都列）与授权变更（新增、撤销），最新的在前。
pub(crate) async fn vault_audit<C: Ctl>(ctl: &C) -> Result<Value, Error> {
    let records = match crate::management::call_local(ctl, CtlRequest::Audit { limit: Some(AUDIT_SCAN) }).await? {
        CtlResponse::Audit(records) => records,
        _ => return Err(Error::new("unsupported_response", "本机常驻程序没有返回审计记录")),
    };
    let names: BTreeMap<String, String> = roster_devices(ctl).await.unwrap_or_default().into_iter()
        .map(|d| (d.report.node_id.to_string(), d.report.name))
        .collect();
    let rows: Vec<Value> = records.into_iter().rev()
        .filter(|r| matches!(r.event.capability.as_str(), "vault.read" | "vault.grant" | "vault.revoke" | "vault.policy"))
        .take(AUDIT_SHOW)
        .map(|r| {
            let principal = match &r.event.principal {
                PrincipalRef::Device(id) => json!({
                    "kind": "device",
                    "label": names.get(&id.to_string()).cloned().unwrap_or_else(|| r.peer_name.clone()),
                }),
                PrincipalRef::Agent { label, .. } => json!({ "kind": "agent", "label": label }),
                PrincipalRef::Web { label } => json!({ "kind": "web", "label": label }),
            };
            // 取用：`<设备>/vault/<条目>`；授权变更（R157）：`<管理设备>/vault/<条目>/<设备>`。
            let tail = r.event.resource.split_once("/vault/").map(|(_, t)| t).unwrap_or_default();
            let (action, entry, device) = match r.event.capability.as_str() {
                "vault.grant" | "vault.revoke" => {
                    let (entry, device) = tail.split_once('/').unwrap_or((tail, ""));
                    let action = if r.event.capability == "vault.grant" { "grant" } else { "revoke" };
                    (action, entry.to_string(), Some(device.to_string()))
                }
                _ => ("read", r.event.resource.rsplit('/').next().unwrap_or_default().to_string(), None),
            };
            let (outcome, reason) = match &r.event.outcome {
                Outcome::Allow | Outcome::Approved => ("allow", None),
                Outcome::Ask => ("ask", None),
                Outcome::Answered => ("answered", None),
                Outcome::Deny(reason) => ("deny", Some(format!("{reason:?}"))),
            };
            json!({
                "at": r.event.at.0,
                "via": r.peer_name,
                "principal": principal,
                "action": action,
                "entry": entry,
                "device": device,
                "outcome": outcome,
                "reason": reason,
            })
        })
        .collect();
    Ok(json!({ "records": rows, "readAt": now_ms() }))
}

/// 删除条目：`expected` 必须等于条目名（界面上让用户再输入一遍）。
pub(crate) async fn vault_remove<C: Ctl>(ctl: &C, name: String, expected: String) -> Result<Value, Error> {
    let name = crate::management::identifier(name)?;
    if expected != name {
        return Err(Error::new("confirmation_required", "请输入条目名确认删除"));
    }
    crate::management::call_local(ctl, CtlRequest::VaultRm { name: name.clone() }).await?;
    Ok(json!({ "ok": true, "name": name }))
}

/// 改授权设备（新增或撤销）：只能在管理设备上；要求再输入条目名。
pub(crate) async fn vault_grant_set<C: Ctl>(
    ctl: &C,
    name: String,
    devices: Vec<String>,
    version: u64,
    expected: String,
) -> Result<Value, Error> {
    let name = crate::management::identifier(name)?;
    if expected != name {
        return Err(Error::new("confirmation_required", "请输入条目名确认修改授权"));
    }
    if devices.len() > 256 {
        return Err(Error::new("invalid_input", "授权设备太多"));
    }
    let devices = devices.into_iter().map(crate::management::identifier).collect::<Result<Vec<_>, _>>()?;
    match crate::management::call_local(ctl, CtlRequest::VaultGrantSet { name, devices, version }).await? {
        CtlResponse::VaultPut(info) => Ok(json!({
            "name": info.name,
            "version": info.version,
            "updatedAt": info.updated_at.0,
            "devices": info.devices,
        })),
        _ => Err(Error::new("unsupported_response", "本机常驻程序没有返回 Vault 条目")),
    }
}

/// 网络参数页：锚点、本机出口与常驻程序启动参数（需重启生效）。各项单独读取，失败只影响该项。
pub(crate) async fn network_settings<C: Ctl>(ctl: &C) -> Result<Value, Error> {
    let devices = roster_devices(ctl).await?;
    let admin = self_is_admin(&devices);
    let anchor = match crate::management::call_local(ctl, CtlRequest::AnchorShow).await {
        Ok(CtlResponse::Anchor(report)) => json!({ "url": report.anchor, "rosterVersion": report.roster_version }),
        Ok(_) => json!({ "error": "本机常驻程序没有返回锚点" }),
        Err(e) => json!({ "error": e.message }),
    };
    let exit = match crate::management::call_local(ctl, CtlRequest::ExitShow).await {
        Ok(CtlResponse::Exit { enabled }) => json!({ "enabled": enabled }),
        Ok(_) => json!({ "error": "本机常驻程序没有返回出口状态" }),
        Err(e) => json!({ "error": e.message }),
    };
    let runtime_request = CtlRequest::ManagedNode {
        node: ".".into(),
        request: ManagedRequest::GetState { view: StateView::Runtime, limit: 1, flow_cursor: None },
    };
    let runtime = match crate::management::call_local(ctl, runtime_request).await {
        Ok(CtlResponse::Managed(ManagedResponse::State(ManagedState::Runtime { observed_at, launch, unavailable }))) => json!({
            "observedAt": observed_at.0,
            "unavailable": unavailable,
            "launch": launch.map(|l| json!({
                "startedAt": l.started_at.0,
                "version": l.version,
                "supervisor": l.supervisor,
                "params": l.params.iter().map(|p| json!({ "key": p.key, "value": p.value })).collect::<Vec<_>>(),
                "pendingRestart": l.pending_restart.iter().map(|p| json!({
                    "kind": p.kind, "detail": p.detail, "nextStep": p.next_step,
                })).collect::<Vec<_>>(),
            })),
        }),
        Ok(_) => json!({ "error": "本机常驻程序没有返回启动参数" }),
        Err(e) => json!({ "error": e.message }),
    };
    Ok(json!({ "isAdmin": admin, "anchor": anchor, "exit": exit, "runtime": runtime, "readAt": now_ms() }))
}

/// 锚点地址：只接受不带口令、查询串与片段的 https 地址。
fn anchor_url(url: Option<String>) -> Result<Option<String>, Error> {
    let Some(url) = url.map(|u| u.trim().to_string()).filter(|u| !u.is_empty()) else { return Ok(None) };
    let parsed = url::Url::parse(&url).map_err(|_| Error::new("invalid_input", "锚点地址不合法"))?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || url.len() > 256
    {
        return Err(Error::new("invalid_input", "锚点地址应为 https:// 开头、不带口令和查询串的地址"));
    }
    Ok(Some(url))
}

pub(crate) async fn network_anchor_set<C: Ctl>(ctl: &C, url: Option<String>, confirmed: bool) -> Result<Value, Error> {
    if !confirmed {
        return Err(Error::new("confirmation_required", "修改锚点会更新名册并推送到所有设备，请先确认"));
    }
    let url = anchor_url(url)?;
    match crate::management::call_local(ctl, CtlRequest::AnchorSet { url }).await? {
        CtlResponse::Anchor(report) => Ok(json!({
            "url": report.anchor,
            "rosterVersion": report.roster_version,
            "pushed": report.pushed,
            "unreachable": report.unreachable,
        })),
        _ => Err(Error::new("unsupported_response", "本机常驻程序没有返回锚点")),
    }
}

pub(crate) async fn network_exit_set<C: Ctl>(ctl: &C, enabled: bool, confirmed: bool) -> Result<Value, Error> {
    if !confirmed {
        return Err(Error::new("confirmation_required", "切换本机出口前请先确认"));
    }
    match crate::management::call_local(ctl, CtlRequest::ExitSet { enabled }).await? {
        CtlResponse::Exit { enabled } => Ok(json!({ "enabled": enabled })),
        _ => Err(Error::new("unsupported_response", "本机常驻程序没有返回出口状态")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_grants_are_recognised_without_matching_other_capabilities() {
        assert_eq!(vault_grant("vault.read@home/vault/api"), Some(("home".into(), "api".into())));
        assert_eq!(vault_grant("ask.vault.read@home/vault/*"), Some(("home".into(), "*".into())));
        assert_eq!(vault_grant("term.exec@home/**"), None);
        assert_eq!(vault_grant("vault.read@home/files/x"), None);
    }

    #[test]
    fn anchor_url_rejects_credentials_queries_and_plain_http() {
        assert_eq!(anchor_url(Some("https://anchor.example.net".into())).unwrap().as_deref(), Some("https://anchor.example.net"));
        assert_eq!(anchor_url(Some("  ".into())).unwrap(), None);
        for bad in ["http://anchor.example.net", "https://u:p@anchor.example.net", "https://a.example.net/?t=1", "javascript:alert(1)"] {
            assert_eq!(anchor_url(Some(bad.into())).unwrap_err().code, "invalid_input", "{bad}");
        }
    }
}
