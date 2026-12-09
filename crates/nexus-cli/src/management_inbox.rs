//! R140：管理界面（桌面、`nexus ui`、Android 内嵌页）的「收件箱」。只经白名单 `management::Request` 调用：
//! 汇总各设备上本机有权看到的待审批单、待回答的问题、agent 建立的终端会话和最近的结局；裁决审批单；
//! 只读查看一个会话。回答问题、进入终端与结束会话复用已有的 `question_answer`、`terminal_open`、`session_kill`。

use crate::management::{call_local, identifier, Error};
use crate::Ctl;
use nexus_core_proto::approval::Decision;
use nexus_wire::{CtlRequest, CtlResponse, InboxDevice};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

/// 界面上的放行是“放行 10 分钟”，与 Android 通知相同。
pub const UI_TTL_MS: u64 = 10 * 60 * 1000;
/// 汇总后最多显示的最近结局条数。
pub const MAX_RECENT_SHOWN: usize = 50;
/// 拒绝说明的上限（与审批簿一致）。
const NOTE_MAX: usize = nexus_core_proto::approval::MAX_NOTE_CHARS;

/// 界面发来的裁决。只有这三种，界面不能设置任意的放行时长或记住拒绝。
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum UiDecision {
    Once {},
    Ttl {},
    Deny {
        #[serde(default)]
        note: String,
    },
}

impl UiDecision {
    fn into_decision(self) -> Result<Decision, Error> {
        Ok(match self {
            UiDecision::Once {} => Decision::Once,
            UiDecision::Ttl {} => Decision::Ttl { ttl_ms: UI_TTL_MS },
            UiDecision::Deny { note } => {
                let note = note.trim().to_string();
                if note.chars().count() > NOTE_MAX || note.chars().any(char::is_control) {
                    return Err(Error::new("invalid_input", "拒绝说明最长 256 个字符，且不能含控制字符"));
                }
                Decision::Deny { note }
            }
        })
    }
}

fn now_ms() -> Option<u64> {
    SystemTime::now().duration_since(UNIX_EPOCH).ok().and_then(|d| u64::try_from(d.as_millis()).ok())
}

/// 审批单编号与问题编号一样是 8 位十六进制。
fn ticket_id(id: String) -> Result<String, Error> {
    if id.len() == 8 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(id)
    } else {
        Err(Error::new("invalid_input", "审批单编号不合法"))
    }
}

/// 收件箱的 JSON（界面与 `nexus inbox --json` 共用）。不含回答内容与拒绝说明。
pub fn inbox_value(devices: &[InboxDevice], unreachable: &[String], outdated: &[String]) -> Value {
    let mut approvals = Vec::new();
    let mut questions = Vec::new();
    let mut sessions = Vec::new();
    let mut recent = Vec::new();
    let mut not_approver = Vec::new();
    for d in devices {
        match &d.digest.approver {
            None => not_approver.push(d.node.clone()),
            Some(view) => {
                approvals.extend(view.approvals.iter().map(|a| {
                    json!({
                        "id": a.id, "node": a.node, "agent": a.agent_label, "via": a.via,
                        "capability": a.capability, "resource": a.resource, "detail": a.detail,
                        "reason": a.reason, "createdAt": a.created_at.0, "deadline": a.deadline.0,
                        // R141：手机传感器的审批单只能单次放行或拒绝。
                        "perCall": a.capability.starts_with("sensor."),
                    })
                }));
                questions.extend(view.questions.iter().map(|q| {
                    json!({
                        "id": q.id, "node": q.node, "agent": q.agent_label, "type": q.spec.kind.as_str(),
                        "prompt": q.spec.prompt, "options": q.spec.options, "reason": q.reason,
                        "createdAt": q.created_at.0, "deadline": q.deadline.0,
                    })
                }));
                recent.extend(view.recent.iter().map(|r| {
                    (r.at.0, json!({
                        "kind": r.kind, "id": r.id, "node": r.node, "agent": r.agent_label,
                        "summary": r.summary, "outcome": r.outcome, "at": r.at.0,
                    }))
                }));
            }
        }
        sessions.extend(d.digest.sessions.iter().map(|s| {
            json!({
                "node": s.node, "name": s.name, "agent": s.agent_label, "clients": s.clients,
                "cols": s.size.cols, "rows": s.size.rows, "createdAt": s.created_at.0,
            })
        }));
    }
    approvals.sort_by_key(|a| a["deadline"].as_u64());
    questions.sort_by_key(|q| q["deadline"].as_u64());
    recent.sort_by_key(|r| std::cmp::Reverse(r.0));
    recent.truncate(MAX_RECENT_SHOWN);
    json!({
        "approvals": approvals,
        "questions": questions,
        "sessions": sessions,
        "recent": recent.into_iter().map(|(_, v)| v).collect::<Vec<_>>(),
        "notApprover": not_approver,
        "unreachable": unreachable,
        "outdated": outdated,
    })
}

fn outcome_text(kind: &str) -> &str {
    match kind {
        "approved_once" => "单次放行",
        "approved_ttl" => "限时放行",
        "denied_by_user" => "拒绝",
        "approval_timeout" | "timeout" => "超时（按拒绝）",
        "answered" => "已回答",
        "declined" => "已拒答",
        "cancelled" => "已取消",
        other => other,
    }
}

/// `nexus inbox` 的文字输出。
pub fn inbox_text(v: &Value) -> String {
    let list = |key: &str| v[key].as_array().cloned().unwrap_or_default();
    let s = |x: &Value| x.as_str().unwrap_or_default().to_string();
    let mut out = String::new();
    let approvals = list("approvals");
    out.push_str(&format!("待审批（{}）\n", approvals.len()));
    for a in &approvals {
        out.push_str(&format!("  {}  {}  agent {}  {}\n", s(&a["id"]), s(&a["node"]), s(&a["agent"]), s(&a["detail"])));
    }
    let questions = list("questions");
    out.push_str(&format!("待回答的问题（{}）\n", questions.len()));
    for q in &questions {
        out.push_str(&format!("  {}  {}  agent {}  {}\n", s(&q["id"]), s(&q["node"]), s(&q["agent"]), s(&q["prompt"]).replace('\n', " ")));
    }
    let sessions = list("sessions");
    out.push_str(&format!("agent 的终端会话（{}）\n", sessions.len()));
    for x in &sessions {
        out.push_str(&format!("  {}/{}  agent {}  {} 个客户端\n", s(&x["node"]), s(&x["name"]), s(&x["agent"]), x["clients"]));
    }
    let recent = list("recent");
    out.push_str(&format!("最近的结局（{}）\n", recent.len()));
    for r in &recent {
        out.push_str(&format!(
            "  {}  {}  agent {}  {}  {}\n",
            crate::local_time(r["at"].as_u64().unwrap_or_default()),
            s(&r["node"]),
            s(&r["agent"]),
            s(&r["summary"]).replace('\n', " "),
            outcome_text(r["outcome"].as_str().unwrap_or_default()),
        ));
    }
    for name in list("notApprover") {
        out.push_str(&format!("本机不是 {} 的审批设备：看不到它的待审批单、问题和结局\n", s(&name)));
    }
    for name in list("outdated") {
        out.push_str(&format!("{} 的版本较旧：只显示待审批单与问题，请升级\n", s(&name)));
    }
    for name in list("unreachable") {
        out.push_str(&format!("没能问到 {}\n", s(&name)));
    }
    out
}

pub(crate) async fn list<C: Ctl>(ctl: &C) -> Result<Value, Error> {
    match call_local(ctl, CtlRequest::Inbox).await? {
        CtlResponse::Inbox { devices, unreachable, outdated } => {
            let mut value = inbox_value(&devices, &unreachable, &outdated);
            value["readAt"] = json!(now_ms());
            Ok(value)
        }
        _ => Err(Error::new("unsupported_response", "本机常驻程序没有返回收件箱")),
    }
}

pub(crate) async fn decide<C: Ctl>(ctl: &C, node: String, id: String, decision: UiDecision) -> Result<Value, Error> {
    let node = identifier(node)?;
    let id = ticket_id(id)?;
    let decision = decision.into_decision()?;
    match call_local(ctl, CtlRequest::ApprovalDecide { node: Some(node), id, decision }).await? {
        CtlResponse::ApprovalDecided { node, id, outcome } => {
            let until = match &outcome {
                nexus_core_proto::approval::Resolution::ApprovedTtl { until } => Some(until.0),
                _ => None,
            };
            Ok(json!({ "node": node, "id": id, "outcome": outcome.kind(), "until": until }))
        }
        _ => Err(Error::new("unsupported_response", "本机常驻程序没有确认裁决")),
    }
}

/// 只读查看：先读会话当前的尺寸，按它附着，不改变会话的尺寸、不新建。
pub(crate) async fn watch<C: Ctl>(data_dir: &std::path::Path, ctl: &C, device: String, session: String) -> Result<Value, Error> {
    let device = identifier(device)?;
    let session = identifier(session)?;
    let sessions = match call_local(ctl, CtlRequest::SessionList { node: device.clone() }).await? {
        CtlResponse::Sessions(list) => list,
        _ => return Err(Error::new("unsupported_response", "本机常驻程序没有返回会话列表")),
    };
    let Some(found) = sessions.into_iter().find(|s| s.name == session) else {
        return Err(Error::new("session_ended", format!("会话 {session} 已经结束或不存在")));
    };
    crate::terminal_bridge::hub()
        .watch(
            crate::UnixCtl::new(data_dir, None),
            device,
            session,
            u32::from(found.size.cols).clamp(2, 500),
            u32::from(found.size.rows).clamp(2, 300),
        )
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_decisions_are_limited_to_three_kinds() {
        // covers: R140
        let d: UiDecision = serde_json::from_str(r#"{"kind":"ttl"}"#).unwrap();
        assert_eq!(d.into_decision().unwrap(), Decision::Ttl { ttl_ms: UI_TTL_MS });
        let d: UiDecision = serde_json::from_str(r#"{"kind":"deny","note":" 先跑测试 "}"#).unwrap();
        assert_eq!(d.into_decision().unwrap(), Decision::Deny { note: "先跑测试".into() });
        assert!(serde_json::from_str::<UiDecision>(r#"{"kind":"ttl","ttl_ms":86400000}"#).is_err(), "界面不能自定放行时长");
        assert!(serde_json::from_str::<UiDecision>(r#"{"kind":"deny_for","note":"","ttl_ms":1}"#).is_err());
        let long: UiDecision = serde_json::from_value(json!({"kind": "deny", "note": "x".repeat(257)})).unwrap();
        assert_eq!(long.into_decision().unwrap_err().code, "invalid_input");
        assert!(ticket_id("0a0b0c0d".into()).is_ok());
        assert!(ticket_id("../../x".into()).is_err());
    }
}
