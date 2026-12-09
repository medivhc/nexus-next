//! R165：管理界面「安全与凭据 · 恢复分片」页（R162 的界面入口）。只经白名单 `management::Request` 调用：
//! 读分片就位状态与放片请求、确认后分发（或重新分发）、持片设备主人确认后放片或拒绝。
//! 不提供“用分片恢复”的一键操作（`nexus recover --from-shares` 需要抄写校验新恢复码，只在命令行做），
//! 也不暴露分片本身。管理界面只连本人控制入口，agent 凭据本来就被常驻程序拒绝（R162）。

use crate::management::{call_local, identifier, Error};
use crate::recovery_shares_cli::next_step;
use crate::Ctl;
use nexus_wire::recovery_shares::{RecoverySharesStatus, ShareRequestInfo};
use nexus_wire::{CtlRequest, CtlResponse};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// 与常驻程序的上限一致（R162：2 ≤ k ≤ n ≤ 16）。
const MAX_HOLDERS: usize = 16;

fn now_ms() -> Option<u64> {
    SystemTime::now().duration_since(UNIX_EPOCH).ok().and_then(|d| u64::try_from(d.as_millis()).ok())
}

/// 请求编号与分片集合编号都是 8 位十六进制。
fn short_hex(value: &str, what: &'static str) -> Result<String, Error> {
    let v = value.trim().to_ascii_lowercase();
    if v.len() == 8 && v.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(v)
    } else {
        Err(Error::new("invalid_input", format!("{what}不合法")))
    }
}

async fn status<C: Ctl>(ctl: &C) -> Result<RecoverySharesStatus, Error> {
    match call_local(ctl, CtlRequest::RecoverySharesStatus).await? {
        CtlResponse::RecoverySharesStatus(st) => Ok(st),
        _ => Err(Error::new("unsupported_response", "本机常驻程序没有返回分片状态")),
    }
}

async fn requests<C: Ctl>(ctl: &C) -> Result<Vec<ShareRequestInfo>, Error> {
    match call_local(ctl, CtlRequest::RecoverySharesRequests).await? {
        CtlResponse::RecoveryShareRequests(list) => Ok(list),
        _ => Err(Error::new("unsupported_response", "本机常驻程序没有返回放片请求")),
    }
}

fn requests_json(list: &[ShareRequestInfo]) -> Vec<Value> {
    list.iter()
        .map(|r| json!({ "id": r.id, "requester": r.requester, "requestedAt": r.requested_at.0, "state": r.state.as_str() }))
        .collect()
}

/// 名册设备的在线情况（名字 → 在线、是否本机、角色）。读不到时为空：界面把在线显示为“未知”。
async fn roster<C: Ctl>(ctl: &C) -> Vec<(String, bool, bool, bool)> {
    match call_local(ctl, CtlRequest::List).await {
        Ok(CtlResponse::List(entries)) => entries
            .iter()
            .map(|e| {
                let admin = matches!(e.report.role, Some(nexus_core_proto::roster::DeviceRole::Admin));
                (e.report.name.clone(), e.report.online, e.is_self, admin)
            })
            .collect(),
        _ => Vec::new(),
    }
}

pub(crate) async fn overview<C: Ctl>(ctl: &C) -> Result<Value, Error> {
    let st = status(ctl).await?;
    let devices = roster(ctl).await;
    let online: HashMap<&str, bool> = devices.iter().map(|(n, o, _, _)| (n.as_str(), *o)).collect();
    let distribution = st.distribution.as_ref().map(|d| {
        json!({
            "setId": d.set_id,
            "threshold": d.threshold,
            "total": d.holders.len(),
            "placed": d.placed(),
            "createdAt": d.created_at.0,
            "stale": d.stale,
            "holders": d.holders.iter().map(|h| json!({
                "name": h.name,
                "placed": h.placed,
                // 名册里没读到这台设备时为 null（未知），不当成离线。
                "online": online.get(h.name.as_str()).copied(),
            })).collect::<Vec<_>>(),
            "nextStep": next_step(d),
        })
    });
    let held = st.held.as_ref().map(|h| {
        json!({
            "setId": h.set_id,
            "index": h.index,
            "threshold": h.threshold,
            "total": h.total,
            "receivedAt": h.received_at.0,
            "stale": h.stale,
        })
    });
    let list = if st.held.is_some() { requests_json(&requests(ctl).await?) } else { Vec::new() };
    // 分发时可选的持片设备：名册里除本机以外的设备（管理设备不能给自己发片）。
    let candidates: Vec<Value> = devices
        .iter()
        .filter(|(_, _, is_self, _)| !is_self)
        .map(|(name, online, _, _)| json!({ "name": name, "online": online }))
        .collect();
    Ok(json!({
        "admin": st.admin,
        "distribution": distribution,
        "held": held,
        "pendingRequests": st.pending_requests,
        "requests": list,
        "candidates": candidates,
        "readAt": now_ms(),
    }))
}

/// 分发或重新分发。`replaces` 是界面上看到的当前集合编号（没有分发过为 `None`），与常驻程序当前的不一致时拒绝，
/// 防止在别处已重新分发后又用旧画面覆盖。
pub(crate) async fn create<C: Ctl>(
    ctl: &C,
    threshold: u8,
    to: Vec<String>,
    replaces: Option<String>,
    confirmed: bool,
) -> Result<Value, Error> {
    if !confirmed {
        return Err(Error::new("invalid_input", "请先确认分发"));
    }
    if to.len() < 2 || to.len() > MAX_HOLDERS || threshold < 2 || usize::from(threshold) > to.len() {
        return Err(Error::new("invalid_input", "至少选 2 台持片设备（最多 16 台），阈值在 2 到持片设备数之间"));
    }
    let to = to.into_iter().map(identifier).collect::<Result<Vec<_>, _>>()?;
    let replaces = replaces.map(|v| short_hex(&v, "分片集合编号")).transpose()?;
    let st = status(ctl).await?;
    if !st.admin {
        return Err(Error::new("invalid_state", "只有管理设备能分发恢复分片"));
    }
    let current = st.distribution.as_ref().map(|d| d.set_id.clone());
    if current != replaces {
        return Err(Error::new("stale", "分片状态在别处变了（已重新分发），请刷新后再确认"));
    }
    match call_local(ctl, CtlRequest::RecoverySharesCreate { threshold, to }).await? {
        CtlResponse::RecoverySharesCreated(r) => {
            let d = &r.distribution;
            Ok(json!({
                "setId": d.set_id,
                "threshold": d.threshold,
                "total": d.holders.len(),
                "placed": d.placed(),
                "failed": r.failed.iter().map(|(n, why)| json!({ "device": n, "reason": why })).collect::<Vec<_>>(),
                "oldNotDropped": r.old_not_dropped,
                "nextStep": next_step(d),
            }))
        }
        _ => Err(Error::new("unsupported_response", "本机常驻程序没有确认分发结果")),
    }
}

/// 持片设备主人放片或拒绝。`requester` 是界面上显示的请求设备：与该编号的待确认请求不一致时拒绝，防止对错请求放片。
pub(crate) async fn decide<C: Ctl>(
    ctl: &C,
    id: String,
    requester: String,
    release: bool,
    confirmed: bool,
) -> Result<Value, Error> {
    if !confirmed {
        return Err(Error::new("invalid_input", if release { "请先确认放片" } else { "请先确认拒绝" }));
    }
    let id = short_hex(&id, "请求编号")?;
    let requester = identifier(requester)?;
    let found = requests(ctl).await?.into_iter().find(|r| r.id == id);
    match found {
        None => return Err(Error::new("not_found", "这个放片请求已经过期或不存在，请刷新")),
        Some(r) if r.requester != requester => {
            return Err(Error::new("stale", "请求设备与界面显示的不一致，请刷新后核对"));
        }
        Some(_) => {}
    }
    match call_local(ctl, CtlRequest::RecoverySharesDecide { id: id.clone(), release }).await? {
        CtlResponse::RecoveryShareRequests(list) => Ok(json!({
            "id": id,
            "released": release,
            "requests": requests_json(&list),
        })),
        _ => Err(Error::new("unsupported_response", "本机常驻程序没有确认放片结果")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::management::Request;

    fn op(v: Value) -> Result<Request, serde_json::Error> {
        serde_json::from_value(v)
    }

    #[test]
    fn whitelist_exposes_overview_create_and_decide_only() {
        // covers: R165
        assert!(op(json!({"operation": "recovery_shares_overview"})).is_ok());
        assert!(op(json!({"operation": "recovery_shares_create", "threshold": 2, "to": ["a", "b"], "replaces": null, "confirmed": true})).is_ok());
        assert!(op(json!({"operation": "recovery_shares_decide", "id": "0a0b0c0d", "requester": "office", "release": true, "confirmed": true})).is_ok());
        // 收集接管只在命令行做（要抄写校验新恢复码）；不能借白名单拿到分片本身或多余字段。
        for bad in [
            json!({"operation": "recover_from_shares"}),
            json!({"operation": "recovery_shares_collect"}),
            json!({"operation": "recovery_shares_decide", "id": "0a0b0c0d", "requester": "office", "release": true}),
            json!({"operation": "recovery_shares_create", "threshold": 2, "to": ["a", "b"], "confirmed": true, "share": "x"}),
        ] {
            assert!(op(bad.clone()).is_err(), "{bad}");
        }
        assert!(short_hex("0A0B0C0D", "x").is_ok());
        assert!(short_hex("../x", "x").is_err());
        assert!(short_hex("0a0b0c0d0", "x").is_err());
    }
}
