//! R139：管理界面（桌面、`nexus ui`、Android 内嵌页）的「agent 提问」页。只经白名单 `management::Request` 调用：
//! 列出各设备上本机能回答的问题，回答或拒答一个问题。谁能看到和回答由问题所在的设备按审批资格判定。

use crate::management::{call_local, identifier, Error};
use crate::Ctl;
use nexus_core_proto::question::{Answer, QuestionOutcome, Reply};
use nexus_wire::{CtlRequest, CtlResponse};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

/// 界面发来的回答。
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum UiReply {
    Confirm { value: bool },
    Single { index: u8 },
    Multi { indices: Vec<u8> },
    Text { text: String },
    Decline { #[serde(default)] note: String },
}

impl UiReply {
    fn into_reply(self) -> Reply {
        match self {
            UiReply::Confirm { value } => Reply::Answer(Answer::Confirm(value)),
            UiReply::Single { index } => Reply::Answer(Answer::Single(index)),
            UiReply::Multi { indices } => Reply::Answer(Answer::Multi(indices)),
            UiReply::Text { text } => Reply::Answer(Answer::Text(text)),
            UiReply::Decline { note } => Reply::Decline { note },
        }
    }
}

fn now_ms() -> Option<u64> {
    SystemTime::now().duration_since(UNIX_EPOCH).ok().and_then(|d| u64::try_from(d.as_millis()).ok())
}

/// 问题 ID 是 8 位十六进制。
fn question_id(id: String) -> Result<String, Error> {
    if id.len() == 8 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(id)
    } else {
        Err(Error::new("invalid_input", "问题编号不合法"))
    }
}

pub(crate) async fn list<C: Ctl>(ctl: &C) -> Result<Value, Error> {
    match call_local(ctl, CtlRequest::QuestionList { node: None }).await? {
        CtlResponse::Questions { questions, unreachable } => {
            let rows: Vec<Value> = questions
                .iter()
                .map(|q| {
                    json!({
                        "id": q.id,
                        "node": q.node,
                        "agent": q.agent_label,
                        "type": q.spec.kind.as_str(),
                        "prompt": q.spec.prompt,
                        "options": q.spec.options,
                        "reason": q.reason,
                        "createdAt": q.created_at.0,
                        "deadline": q.deadline.0,
                    })
                })
                .collect();
            Ok(json!({ "questions": rows, "unreachable": unreachable, "readAt": now_ms() }))
        }
        _ => Err(Error::new("unsupported_response", "本机常驻程序没有返回问题列表")),
    }
}

pub(crate) async fn answer<C: Ctl>(ctl: &C, node: String, id: String, reply: UiReply) -> Result<Value, Error> {
    let node = identifier(node)?;
    let id = question_id(id)?;
    let request = CtlRequest::QuestionAnswer { node: Some(node), id, reply: reply.into_reply() };
    match call_local(ctl, request).await? {
        CtlResponse::QuestionAnswered { node, id, outcome } => Ok(json!({
            "node": node,
            "id": id,
            "outcome": outcome.kind(),
            "declined": matches!(outcome, QuestionOutcome::Declined { .. }),
        })),
        _ => Err(Error::new("unsupported_response", "本机常驻程序没有确认回答")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ui_replies_map_to_wire_replies() {
        // covers: R139
        let r: UiReply = serde_json::from_str(r#"{"kind":"multi","indices":[0,2]}"#).unwrap();
        assert_eq!(r.into_reply(), Reply::Answer(Answer::Multi(vec![0, 2])));
        let r: UiReply = serde_json::from_str(r#"{"kind":"decline"}"#).unwrap();
        assert_eq!(r.into_reply(), Reply::Decline { note: String::new() });
        assert!(serde_json::from_str::<UiReply>(r#"{"kind":"approve"}"#).is_err(), "不能借回答接口做审批");
        assert!(serde_json::from_str::<UiReply>(r#"{"kind":"text","text":"x","extra":1}"#).is_err());
        assert!(question_id("0a0b0c0d".into()).is_ok());
        assert!(question_id("../x".into()).is_err());
    }
}
