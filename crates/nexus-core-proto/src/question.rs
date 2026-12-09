//! agent 向本人提的结构化问题（R139 `ask_human`）：问题簿是一台设备上的确定性状态机。
//!
//! 有询问授权（`human.ask@<设备>`）的 agent 经它所在设备的常驻程序提一个问题：确认、单选、多选或短文本。
//! 问题挂在这台设备的问题簿里，这台设备的审批设备（与 R96 的审批设备相同）能看到并回答。
//! 回答原样交回 agent；没人回答到截止时间就是 `timeout`，不会被当成任何一个选项。
//!
//! 与审批簿（[`crate::approval`]）一样，问题簿不读系统时间、不做 IO、不产生随机数，只在内存里，重启即清空。
//! 回答只是数据：问题簿不产生任何授权。

use crate::{NodeId, PublicKey, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 默认等待回答的时间：2 分钟（人要读题、想一想，比审批的 45 秒长）。
pub const DEFAULT_TIMEOUT_MS: u64 = 2 * 60 * 1000;
/// 可设置的等待时间下限与上限（上限与审批超时一致）。
pub const MIN_TIMEOUT_MS: u64 = 1_000;
pub const MAX_TIMEOUT_MS: u64 = 10 * 60 * 1000;
/// 题目最长 500 个字符。
pub const MAX_PROMPT_CHARS: usize = 500;
/// 单选、多选的选项个数：2 到 10 个，每个最长 64 个字符。
pub const MIN_OPTIONS: usize = 2;
pub const MAX_OPTIONS: usize = 10;
pub const MAX_OPTION_CHARS: usize = 64;
/// 短文本回答最长 500 个字符。
pub const MAX_TEXT_ANSWER_CHARS: usize = 500;
/// 拒答时写的说明最长 256 个字符。
pub const MAX_NOTE_CHARS: usize = 256;
/// 同时等待回答的问题上限，以及每个 agent 的上限：不让 agent 靠刷问题占满内存或打扰本人。
pub const MAX_PENDING: usize = 32;
pub const MAX_PENDING_PER_AGENT: usize = 4;
/// 记住多少个已有结局的问题，用来对重复回答回应「状态冲突」。
pub const MAX_RESOLVED: usize = 256;
/// 收件箱（R140）里给人看的最近结局，只留这么多条（新的在前）。
pub const MAX_RECENT: usize = 32;

/// 一个已有结局的问题，给收件箱看（R140）：问题本身、结局和结案时间。只在内存里。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosedQuestion {
    pub question: Question,
    pub outcome: QuestionOutcome,
    pub at: Timestamp,
}

/// 题型。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuestionKind {
    /// 是或否。
    Confirm,
    /// 从选项里选一个。
    Single,
    /// 从选项里选一个或多个。
    Multi,
    /// 一段短文本。
    Text,
}

impl QuestionKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            QuestionKind::Confirm => "confirm",
            QuestionKind::Single => "single",
            QuestionKind::Multi => "multi",
            QuestionKind::Text => "text",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "confirm" => QuestionKind::Confirm,
            "single" => QuestionKind::Single,
            "multi" => QuestionKind::Multi,
            "text" => QuestionKind::Text,
            _ => return None,
        })
    }
}

/// agent 提的问题：题型、题目、选项。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuestionSpec {
    pub kind: QuestionKind,
    pub prompt: String,
    /// 单选、多选的选项；确认和短文本为空。
    pub options: Vec<String>,
}

/// 本人对问题给出的回答。单选、多选给选项的序号（从 0 开始）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Answer {
    Confirm(bool),
    Single(u8),
    Multi(Vec<u8>),
    Text(String),
}

/// 本人的答复：回答，或拒答（可附一句说明）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reply {
    Answer(Answer),
    Decline { note: String },
}

/// 问题的结局。进入结局之后不再改变。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuestionOutcome {
    Answered(Answer),
    Declined { note: String },
    /// 没人回答到截止时间。
    Timeout,
    /// 提问的 agent 断开、被撤销或凭据失效。
    Cancelled { reason: String },
}

impl QuestionOutcome {
    /// 结局的名字，用于命令行、MCP 和审计：`answered`、`declined`、`timeout`、`cancelled`。
    pub fn kind(&self) -> &'static str {
        match self {
            QuestionOutcome::Answered(_) => "answered",
            QuestionOutcome::Declined { .. } => "declined",
            QuestionOutcome::Timeout => "timeout",
            QuestionOutcome::Cancelled { .. } => "cancelled",
        }
    }
}

/// 问题簿里的一个问题。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Question {
    pub id: String,
    pub agent: PublicKey,
    pub agent_label: String,
    pub spec: QuestionSpec,
    /// agent 给出的理由；没有给时为 `None`。
    pub reason: Option<String>,
    /// 只让这台审批设备看到和回答；`None` 时这台设备的所有审批设备都能。
    pub to: Option<NodeId>,
    pub created_at: Timestamp,
    pub deadline: Timestamp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    TooMany,
    TooManyForAgent,
    DuplicateId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnswerError {
    NotFound,
    AlreadyResolved(QuestionOutcome),
    Invalid(&'static str),
}

fn bad_chars(s: &str, newline_ok: bool) -> bool {
    s.chars().any(|c| c.is_control() && !(newline_ok && c == '\n'))
}

/// 检查一个问题是否合法。
pub fn validate_spec(spec: &QuestionSpec) -> Result<(), &'static str> {
    let prompt = spec.prompt.trim();
    if prompt.is_empty() {
        return Err("题目不能为空");
    }
    if spec.prompt.chars().count() > MAX_PROMPT_CHARS {
        return Err("题目最长 500 个字符");
    }
    if bad_chars(&spec.prompt, true) {
        return Err("题目里不能有控制字符");
    }
    match spec.kind {
        QuestionKind::Confirm | QuestionKind::Text => {
            if !spec.options.is_empty() {
                return Err("确认和短文本问题不能带选项");
            }
        }
        QuestionKind::Single | QuestionKind::Multi => {
            if spec.options.len() < MIN_OPTIONS || spec.options.len() > MAX_OPTIONS {
                return Err("单选和多选问题要有 2 到 10 个选项");
            }
            for (i, o) in spec.options.iter().enumerate() {
                if o.trim().is_empty() {
                    return Err("选项不能为空");
                }
                if o.chars().count() > MAX_OPTION_CHARS {
                    return Err("每个选项最长 64 个字符");
                }
                if bad_chars(o, false) {
                    return Err("选项里不能有控制字符或换行");
                }
                if spec.options[..i].contains(o) {
                    return Err("选项不能重复");
                }
            }
        }
    }
    Ok(())
}

/// 检查一个答复是否与问题相符：题型一致、序号在范围内、多选不重复且至少一项、文本不超长。
pub fn validate_reply(spec: &QuestionSpec, reply: &Reply) -> Result<(), &'static str> {
    let n = spec.options.len();
    match (spec.kind, reply) {
        (_, Reply::Decline { note }) => {
            if note.chars().count() > MAX_NOTE_CHARS {
                return Err("拒答说明最长 256 个字符");
            }
            Ok(())
        }
        (QuestionKind::Confirm, Reply::Answer(Answer::Confirm(_))) => Ok(()),
        (QuestionKind::Single, Reply::Answer(Answer::Single(i))) => {
            if (*i as usize) < n { Ok(()) } else { Err("所选的选项不存在") }
        }
        (QuestionKind::Multi, Reply::Answer(Answer::Multi(picks))) => {
            if picks.is_empty() {
                return Err("多选至少要选一项（不想回答请拒答）");
            }
            for (k, i) in picks.iter().enumerate() {
                if (*i as usize) >= n {
                    return Err("所选的选项不存在");
                }
                if picks[..k].contains(i) {
                    return Err("同一个选项不能选两次");
                }
            }
            Ok(())
        }
        (QuestionKind::Text, Reply::Answer(Answer::Text(t))) => {
            if t.trim().is_empty() {
                return Err("回答不能为空（不想回答请拒答）");
            }
            if t.chars().count() > MAX_TEXT_ANSWER_CHARS {
                return Err("文本回答最长 500 个字符");
            }
            if bad_chars(t, true) {
                return Err("回答里不能有控制字符");
            }
            Ok(())
        }
        _ => Err("回答与题型不符"),
    }
}

/// 回答里所选选项的文字（单选、多选）；确认是「是」「否」，文本原样。给人看，也原样交回 agent。
pub fn answer_labels(spec: &QuestionSpec, answer: &Answer) -> Vec<String> {
    let label = |i: &u8| spec.options.get(*i as usize).cloned().unwrap_or_default();
    match answer {
        Answer::Confirm(yes) => vec![if *yes { "yes" } else { "no" }.to_string()],
        Answer::Single(i) => vec![label(i)],
        Answer::Multi(picks) => picks.iter().map(label).collect(),
        Answer::Text(t) => vec![t.clone()],
    }
}

#[derive(Debug, Default)]
pub struct QuestionBook {
    pending: BTreeMap<String, Question>,
    resolved: Vec<(String, QuestionOutcome)>,
    /// 最近结案的问题（R140），新的在前，最多 [`MAX_RECENT`] 个。
    recent: std::collections::VecDeque<ClosedQuestion>,
}

impl QuestionBook {
    /// 放进一个问题。调用方先用 [`validate_spec`] 检查过题目。
    pub fn open(&mut self, q: Question) -> Result<(), OpenError> {
        if self.pending.contains_key(&q.id) || self.resolved.iter().any(|(id, _)| *id == q.id) {
            return Err(OpenError::DuplicateId);
        }
        if self.pending.len() >= MAX_PENDING {
            return Err(OpenError::TooMany);
        }
        if self.pending.values().filter(|p| p.agent == q.agent).count() >= MAX_PENDING_PER_AGENT {
            return Err(OpenError::TooManyForAgent);
        }
        self.pending.insert(q.id.clone(), q);
        Ok(())
    }

    /// 还在等待回答、尚未到截止时间的问题，按截止时间先后。
    pub fn pending(&self, now: Timestamp) -> Vec<Question> {
        let mut out: Vec<Question> = self.pending.values().filter(|q| now < q.deadline).cloned().collect();
        out.sort_by(|a, b| (a.deadline, &a.id).cmp(&(b.deadline, &b.id)));
        out
    }

    /// 一个等待中的问题（不论是否已过截止时间）。
    pub fn get(&self, id: &str) -> Option<&Question> {
        self.pending.get(id)
    }

    pub fn outcome(&self, id: &str) -> Option<&QuestionOutcome> {
        self.resolved.iter().rev().find(|(i, _)| i == id).map(|(_, o)| o)
    }

    /// 回答（或拒答）一个问题。截止时间已过的按超时结案：超时永远不会变成一个回答。
    pub fn answer(&mut self, id: &str, reply: Reply, now: Timestamp) -> Result<QuestionOutcome, AnswerError> {
        if let Some(o) = self.outcome(id) {
            return Err(AnswerError::AlreadyResolved(o.clone()));
        }
        let Some(q) = self.pending.get(id) else { return Err(AnswerError::NotFound) };
        if now >= q.deadline {
            let at = q.deadline;
            self.finish(id, QuestionOutcome::Timeout, at);
            return Err(AnswerError::AlreadyResolved(QuestionOutcome::Timeout));
        }
        validate_reply(&q.spec, &reply).map_err(AnswerError::Invalid)?;
        let outcome = match reply {
            Reply::Answer(a) => QuestionOutcome::Answered(a),
            Reply::Decline { note } => QuestionOutcome::Declined { note: note.trim().to_string() },
        };
        self.finish(id, outcome.clone(), now);
        Ok(outcome)
    }

    /// 把截止时间已到的问题按超时结案，返回它们。
    pub fn expire(&mut self, now: Timestamp) -> Vec<Question> {
        let due: Vec<String> = self.pending.values().filter(|q| now >= q.deadline).map(|q| q.id.clone()).collect();
        due.into_iter().filter_map(|id| self.finish(&id, QuestionOutcome::Timeout, now)).collect()
    }

    /// 取消一个还在等待的问题。已有结局的不变。
    pub fn cancel(&mut self, id: &str, reason: &str, now: Timestamp) -> Option<Question> {
        self.finish(id, QuestionOutcome::Cancelled { reason: reason.to_string() }, now)
    }

    /// 最近结案的问题（R140 收件箱），新的在前。
    pub fn recent(&self) -> Vec<ClosedQuestion> {
        self.recent.iter().cloned().collect()
    }

    fn finish(&mut self, id: &str, outcome: QuestionOutcome, at: Timestamp) -> Option<Question> {
        let q = self.pending.remove(id)?;
        self.recent.push_front(ClosedQuestion { question: q.clone(), outcome: outcome.clone(), at });
        self.recent.truncate(MAX_RECENT);
        self.resolved.push((id.to_string(), outcome));
        if self.resolved.len() > MAX_RESOLVED {
            let drop = self.resolved.len() - MAX_RESOLVED;
            self.resolved.drain(..drop);
        }
        Some(q)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SecretKey;

    fn agent(n: u8) -> PublicKey {
        SecretKey::from_seed([n; 32]).public()
    }

    fn spec(kind: QuestionKind, options: &[&str]) -> QuestionSpec {
        QuestionSpec { kind, prompt: "部署到哪里？".into(), options: options.iter().map(|s| s.to_string()).collect() }
    }

    fn q(id: &str, who: u8, kind: QuestionKind, options: &[&str], at: u64) -> Question {
        Question {
            id: id.into(),
            agent: agent(who),
            agent_label: "ci".into(),
            spec: spec(kind, options),
            reason: None,
            to: None,
            created_at: Timestamp(at),
            deadline: Timestamp(at + DEFAULT_TIMEOUT_MS),
        }
    }

    #[test]
    fn specs_are_checked() {
        // covers: R139
        assert!(validate_spec(&spec(QuestionKind::Confirm, &[])).is_ok());
        assert!(validate_spec(&spec(QuestionKind::Text, &[])).is_ok());
        assert!(validate_spec(&spec(QuestionKind::Single, &["a", "b"])).is_ok());
        assert!(validate_spec(&spec(QuestionKind::Confirm, &["a", "b"])).is_err(), "确认题不带选项");
        assert!(validate_spec(&spec(QuestionKind::Single, &["a"])).is_err(), "至少两个选项");
        assert!(validate_spec(&spec(QuestionKind::Multi, &["a", "a"])).is_err(), "选项不重复");
        assert!(validate_spec(&spec(QuestionKind::Multi, &["a", " "])).is_err());
        let many: Vec<String> = (0..11).map(|i| i.to_string()).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(validate_spec(&spec(QuestionKind::Single, &refs)).is_err(), "最多 10 个选项");
        let long = "长".repeat(65);
        assert!(validate_spec(&spec(QuestionKind::Single, &["a", &long])).is_err());
        assert!(validate_spec(&spec(QuestionKind::Single, &["a", "b\nc"])).is_err());
        let mut s = spec(QuestionKind::Confirm, &[]);
        s.prompt = "  ".into();
        assert!(validate_spec(&s).is_err());
        s.prompt = "长".repeat(501);
        assert!(validate_spec(&s).is_err());
        s.prompt = "第一行\n第二行".into();
        assert!(validate_spec(&s).is_ok());
        s.prompt = "响铃\u{7}".into();
        assert!(validate_spec(&s).is_err());
    }

    #[test]
    fn replies_must_match_the_question() {
        // covers: R139
        let single = spec(QuestionKind::Single, &["staging", "prod"]);
        assert!(validate_reply(&single, &Reply::Answer(Answer::Single(1))).is_ok());
        assert!(validate_reply(&single, &Reply::Answer(Answer::Single(2))).is_err());
        assert!(validate_reply(&single, &Reply::Answer(Answer::Confirm(true))).is_err(), "题型不符");
        let multi = spec(QuestionKind::Multi, &["a", "b", "c"]);
        assert!(validate_reply(&multi, &Reply::Answer(Answer::Multi(vec![0, 2]))).is_ok());
        assert!(validate_reply(&multi, &Reply::Answer(Answer::Multi(vec![]))).is_err());
        assert!(validate_reply(&multi, &Reply::Answer(Answer::Multi(vec![1, 1]))).is_err());
        assert!(validate_reply(&multi, &Reply::Answer(Answer::Multi(vec![3]))).is_err());
        let text = spec(QuestionKind::Text, &[]);
        assert!(validate_reply(&text, &Reply::Answer(Answer::Text("好".repeat(500)))).is_ok());
        assert!(validate_reply(&text, &Reply::Answer(Answer::Text("好".repeat(501)))).is_err(), "文本回答有长度上限");
        assert!(validate_reply(&text, &Reply::Answer(Answer::Text(" ".into()))).is_err());
        assert!(validate_reply(&text, &Reply::Decline { note: "x".repeat(257) }).is_err());
        assert!(validate_reply(&text, &Reply::Decline { note: String::new() }).is_ok());
        assert_eq!(answer_labels(&multi, &Answer::Multi(vec![2, 0])), ["c", "a"]);
        assert_eq!(answer_labels(&text, &Answer::Confirm(false)), ["no"]);
    }

    #[test]
    fn recent_questions_keep_outcome_and_time_newest_first() {
        // covers: R140
        let mut b = QuestionBook::default();
        b.open(q("q1", 1, QuestionKind::Confirm, &[], 0)).unwrap();
        b.open(q("q2", 1, QuestionKind::Confirm, &[], 0)).unwrap();
        b.answer("q1", Reply::Decline { note: "不用".into() }, Timestamp(7)).unwrap();
        b.cancel("q2", "agent 已被撤销", Timestamp(9));
        let seen: Vec<_> = b.recent().iter().map(|c| (c.question.id.clone(), c.outcome.kind(), c.at.0)).collect();
        assert_eq!(seen, [("q2".to_string(), "cancelled", 9), ("q1".to_string(), "declined", 7)]);
    }

    #[test]
    fn first_reply_wins_and_timeout_is_never_an_answer() {
        // covers: R139
        let mut b = QuestionBook::default();
        b.open(q("q1", 1, QuestionKind::Confirm, &[], 0)).unwrap();
        b.open(q("q2", 1, QuestionKind::Single, &["a", "b"], 0)).unwrap();
        assert_eq!(b.pending(Timestamp(1)).len(), 2);
        // 不合法的回答不结案。
        assert_eq!(b.answer("q2", Reply::Answer(Answer::Single(5)), Timestamp(1)), Err(AnswerError::Invalid("所选的选项不存在")));
        assert_eq!(b.answer("q1", Reply::Answer(Answer::Confirm(true)), Timestamp(1)), Ok(QuestionOutcome::Answered(Answer::Confirm(true))));
        assert_eq!(
            b.answer("q1", Reply::Decline { note: String::new() }, Timestamp(2)),
            Err(AnswerError::AlreadyResolved(QuestionOutcome::Answered(Answer::Confirm(true))))
        );
        assert_eq!(b.answer("nope", Reply::Decline { note: String::new() }, Timestamp(2)), Err(AnswerError::NotFound));
        // 过了截止时间：回答按超时结案。
        assert_eq!(
            b.answer("q2", Reply::Answer(Answer::Single(0)), Timestamp(DEFAULT_TIMEOUT_MS)),
            Err(AnswerError::AlreadyResolved(QuestionOutcome::Timeout))
        );
        assert!(b.pending(Timestamp(DEFAULT_TIMEOUT_MS)).is_empty());
    }

    #[test]
    fn expire_cancel_and_limits() {
        // covers: R139
        let mut b = QuestionBook::default();
        b.open(q("e1", 1, QuestionKind::Text, &[], 0)).unwrap();
        assert!(b.expire(Timestamp(DEFAULT_TIMEOUT_MS - 1)).is_empty());
        assert_eq!(b.expire(Timestamp(DEFAULT_TIMEOUT_MS)).len(), 1);
        assert_eq!(b.outcome("e1"), Some(&QuestionOutcome::Timeout));
        b.open(q("c1", 1, QuestionKind::Text, &[], 0)).unwrap();
        assert!(b.cancel("c1", "agent 已被撤销", Timestamp(1)).is_some());
        assert!(b.cancel("c1", "again", Timestamp(1)).is_none(), "已有结局的不变");
        assert_eq!(b.open(q("c1", 1, QuestionKind::Text, &[], 0)), Err(OpenError::DuplicateId));
        for i in 0..MAX_PENDING_PER_AGENT {
            b.open(q(&format!("a{i}"), 2, QuestionKind::Confirm, &[], 0)).unwrap();
        }
        assert_eq!(b.open(q("over", 2, QuestionKind::Confirm, &[], 0)), Err(OpenError::TooManyForAgent));
        let mut who = 3u8;
        let mut n = b.pending(Timestamp(0)).len();
        while n < MAX_PENDING {
            b.open(q(&format!("f{n}"), who, QuestionKind::Confirm, &[], 0)).unwrap();
            n += 1;
            if n % MAX_PENDING_PER_AGENT == 0 {
                who += 1;
            }
        }
        assert_eq!(b.open(q("full", 200, QuestionKind::Confirm, &[], 0)), Err(OpenError::TooMany));
    }

    #[test]
    fn deterministic() {
        let run = || {
            let mut b = QuestionBook::default();
            for i in 0..6u64 {
                b.open(q(&format!("d{i}"), (i % 3) as u8 + 1, QuestionKind::Confirm, &[], i * 50_000)).unwrap();
            }
            let a = format!("{:?}", b.answer("d2", Reply::Answer(Answer::Confirm(false)), Timestamp(110_000)));
            let e: Vec<String> = b.expire(Timestamp(200_000)).into_iter().map(|q| q.id).collect();
            (a, e, b.pending(Timestamp(200_000)).into_iter().map(|q| q.id).collect::<Vec<_>>())
        };
        assert_eq!(run(), run());
    }
}
