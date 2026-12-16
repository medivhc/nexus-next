//! 随需审批（M12.1，R95–R99）：审批簿是一台目标设备上的确定性状态机。
//!
//! agent 的请求命中 `ask` 授权时，目标设备在审批簿里开一张审批单并挂起请求；审批设备裁决后，
//! 审批单进入终态，挂起的请求据此放行或拒绝。审批簿不读系统时间、不做 IO、不产生随机数：
//! 当前时间和审批单编号都由调用方传入（R25、R26）。它只在内存里，重启即清空（R97）。
//!
//! 一张审批单的结局只有五种：单次放行、限时放行、拒绝、超时、取消。进入结局之后不再改变，
//! 之后对它的裁决得到 [`DecideError::AlreadyResolved`]（R96：第一个有效裁决生效）。

use crate::authz::Action;
use crate::{NodeId, PublicKey, Timestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 默认的审批超时：45 秒（R95）。
pub const DEFAULT_TIMEOUT_MS: u64 = 45_000;
/// 可设置的审批超时下限与上限。
pub const MIN_TIMEOUT_MS: u64 = 1_000;
pub const MAX_TIMEOUT_MS: u64 = 10 * 60 * 1000;
/// 限时放行的最长有效期：24 小时。
pub const MAX_GRANT_TTL_MS: u64 = 24 * 3600 * 1000;
/// agent 给出的理由最长 256 个字符（R98）。
pub const MAX_REASON_CHARS: usize = 256;
/// 拒绝时写的说明最长 256 个字符。
pub const MAX_NOTE_CHARS: usize = 256;
/// 同时挂起的审批单上限：超过时新的请求直接拒绝，不让 agent 靠刷请求占满内存。
pub const MAX_PENDING: usize = 64;
/// 记住多少张已经有结局的审批单，用来对重复裁决回应「状态冲突」而不是「找不到」。
pub const MAX_RESOLVED: usize = 256;
/// 收件箱（R140）里给人看的最近结局，只留这么多条（新的在前）。
pub const MAX_RECENT: usize = 32;

/// 一张已有结局的审批单，给收件箱看（R140）：单子本身、结局和结案时间。只在内存里。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Closed {
    pub request: ApprovalRequest,
    pub resolution: Resolution,
    pub at: Timestamp,
}

/// 一张审批单：谁、经由哪台设备、要做什么、为什么。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub id: String,
    pub agent: PublicKey,
    pub agent_label: String,
    /// 承载这次请求的设备（agent 所在的设备）。
    pub via: NodeId,
    pub action: Action,
    /// 具体操作，给审批人看：命令行、会话名、工作区等。
    pub detail: String,
    /// agent 给出的理由；没有给时为 `None`。
    pub reason: Option<String>,
    pub created_at: Timestamp,
    /// 到这个时间还没有裁决就按超时拒绝。
    pub deadline: Timestamp,
    /// 需要本人签名确认（R137、R138）：只接受验签通过的裁决。`None` 是普通审批单。
    pub signature: Option<SignRequirement>,
    /// 按次审批单（R141 手机传感器）：只能单次放行或拒绝，不能限时放行或记住拒绝；
    /// 只在本机裁决由运行时保证。
    #[serde(default)]
    pub per_call: bool,
}

/// 签名审批单的要求（R137、R138）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignRequirement {
    /// 限时放行最长多久；0 表示只能单次放行（R138：不超过 Vault 条目设定的上限）。
    pub max_ttl_ms: u64,
}

/// 审批人的裁决。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Decision {
    /// 只放行这一次请求。
    Once,
    /// 放行这一次，并在 `ttl_ms` 之内对同一 agent、同一能力和资源的请求直接放行（R97）。
    Ttl { ttl_ms: u64 },
    /// 拒绝，可以附一句说明给 agent（R98）。
    Deny { note: String },
    /// 拒绝，并在 `ttl_ms` 之内对同一 agent、同一能力和资源的请求直接拒绝，不再开审批单（M12.4，R117）。
    DenyFor { note: String, ttl_ms: u64 },
}

/// 审批单的结局。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Resolution {
    ApprovedOnce,
    ApprovedTtl { until: Timestamp },
    Denied { note: String },
    Expired,
    Cancelled,
}

impl Resolution {
    pub fn approved(&self) -> bool {
        matches!(self, Resolution::ApprovedOnce | Resolution::ApprovedTtl { .. })
    }

    /// 结局的名字，用于命令行输出和审计。
    pub fn kind(&self) -> &'static str {
        match self {
            Resolution::ApprovedOnce => "approved_once",
            Resolution::ApprovedTtl { .. } => "approved_ttl",
            Resolution::Denied { .. } => "denied_by_user",
            Resolution::Expired => "approval_timeout",
            Resolution::Cancelled => "cancelled",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// 已经有 [`MAX_PENDING`] 张审批单在等待。
    TooMany,
    /// 编号已被使用。
    DuplicateId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecideError {
    /// 没有这张审批单（或者早已被遗忘）。
    NotFound,
    /// 这张审批单已经有结局：第一个有效裁决已经生效，或者已超时、已取消。
    AlreadyResolved(Resolution),
    /// 裁决的参数不合法：有效期为 0 或超过上限、说明太长。
    Invalid(&'static str),
    /// 这张审批单要本人签名确认，而裁决没有签名（R137）。审批单保持等待。
    SignatureRequired,
}

/// 一条限时放行：只在内存里。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TempGrant {
    pub agent: PublicKey,
    pub agent_label: String,
    pub action: Action,
    /// 失效时间（不含）。
    pub until: Timestamp,
    /// 来自签名放行（R137）：只有它能覆盖需要签名的访问。
    pub signed: bool,
}

/// 一条记住的拒绝（M12.4，R117）：只在内存里。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TempDenial {
    pub agent: PublicKey,
    pub agent_label: String,
    pub action: Action,
    /// 拒绝时写的说明，之后每次直接拒绝都带上它。
    pub note: String,
    /// 失效时间（不含）。
    pub until: Timestamp,
}

/// 一条记住的裁决，给人看（R117）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Remembered {
    Allow(TempGrant),
    Deny(TempDenial),
}

#[derive(Debug, Default)]
pub struct ApprovalBook {
    pending: BTreeMap<String, ApprovalRequest>,
    /// 已有结局的审批单，按结局先后。只留最近 [`MAX_RESOLVED`] 张。
    resolved: Vec<(String, Resolution)>,
    /// 最近结案的单子（R140），新的在前，最多 [`MAX_RECENT`] 张。
    recent: std::collections::VecDeque<Closed>,
    grants: Vec<TempGrant>,
    denials: Vec<TempDenial>,
}

impl ApprovalBook {
    /// 开一张审批单。
    pub fn open(&mut self, request: ApprovalRequest) -> Result<(), OpenError> {
        if self.pending.contains_key(&request.id) || self.resolved.iter().any(|(id, _)| *id == request.id) {
            return Err(OpenError::DuplicateId);
        }
        if self.pending.len() >= MAX_PENDING {
            return Err(OpenError::TooMany);
        }
        self.pending.insert(request.id.clone(), request);
        Ok(())
    }

    /// 还在等待裁决、尚未超时的审批单，按截止时间先后。
    pub fn pending(&self, now: Timestamp) -> Vec<ApprovalRequest> {
        let mut out: Vec<ApprovalRequest> = self.pending.values().filter(|r| now < r.deadline).cloned().collect();
        out.sort_by(|a, b| (a.deadline, &a.id).cmp(&(b.deadline, &b.id)));
        out
    }

    /// 一张审批单的结局；还在等待时为 `None`。
    pub fn resolution(&self, id: &str) -> Option<&Resolution> {
        self.resolved.iter().rev().find(|(i, _)| i == id).map(|(_, r)| r)
    }

    /// 裁决一张审批单。截止时间已过的单子按超时结案，裁决得到 `AlreadyResolved(Expired)`：
    /// 超时永远不会变成放行（R99）。
    pub fn decide(&mut self, id: &str, decision: Decision, now: Timestamp) -> Result<Resolution, DecideError> {
        self.decide_inner(id, decision, now, false)
    }

    /// 还在等待的审批单（包括截止时间已过、还没扫到的）。
    pub fn pending_request(&self, id: &str) -> Option<&ApprovalRequest> {
        self.pending.get(id)
    }

    /// 用已经验签通过的签名裁决裁决一张审批单（R137）。调用方负责验签；这里只检查限时放行不超过
    /// 审批单的上限（R138）。签名的限时放行记为签名放行。
    pub fn decide_signed(&mut self, id: &str, decision: Decision, now: Timestamp) -> Result<Resolution, DecideError> {
        self.decide_inner(id, decision, now, true)
    }

    fn decide_inner(&mut self, id: &str, decision: Decision, now: Timestamp, signed: bool) -> Result<Resolution, DecideError> {
        if let Some(r) = self.resolution(id) {
            return Err(DecideError::AlreadyResolved(r.clone()));
        }
        let Some(req) = self.pending.get(id) else { return Err(DecideError::NotFound) };
        if now >= req.deadline {
            let at = req.deadline;
            self.finish(id, Resolution::Expired, at);
            return Err(DecideError::AlreadyResolved(Resolution::Expired));
        }
        match (&req.signature, signed) {
            (Some(_), false) => return Err(DecideError::SignatureRequired),
            (Some(need), true) => {
                if let Decision::Ttl { ttl_ms } = &decision {
                    if *ttl_ms > need.max_ttl_ms {
                        return Err(DecideError::Invalid(if need.max_ttl_ms == 0 {
                            "这张审批单只能单次放行（条目没有允许限时放行）"
                        } else {
                            "限时放行超过了这张审批单允许的上限"
                        }));
                    }
                }
            }
            (None, _) => {}
        }
        if req.per_call && matches!(decision, Decision::Ttl { .. } | Decision::DenyFor { .. }) {
            return Err(DecideError::Invalid("这张审批单只能单次放行或拒绝：手机传感器每次调用都要本人放行，不能记住或限时放行"));
        }
        let resolution = match &decision {
            Decision::Once => Resolution::ApprovedOnce,
            Decision::Ttl { ttl_ms } => {
                let ttl_ms = *ttl_ms;
                if ttl_ms == 0 || ttl_ms > MAX_GRANT_TTL_MS {
                    return Err(DecideError::Invalid("限时放行的有效期必须在 1 毫秒到 24 小时之间"));
                }
                Resolution::ApprovedTtl { until: Timestamp(now.0.saturating_add(ttl_ms)) }
            }
            Decision::Deny { note } | Decision::DenyFor { note, .. } => {
                if note.chars().count() > MAX_NOTE_CHARS {
                    return Err(DecideError::Invalid("拒绝说明最长 256 个字符"));
                }
                if let Decision::DenyFor { ttl_ms, .. } = &decision {
                    if *ttl_ms == 0 || *ttl_ms > MAX_GRANT_TTL_MS {
                        return Err(DecideError::Invalid("记住拒绝的时长必须在 1 毫秒到 24 小时之间"));
                    }
                }
                Resolution::Denied { note: note.clone() }
            }
        };
        if let Resolution::ApprovedTtl { until } = &resolution {
            let req = &self.pending[id];
            self.grants.retain(|g| !(g.agent == req.agent && g.action == req.action));
            self.grants.push(TempGrant {
                agent: req.agent,
                agent_label: req.agent_label.clone(),
                action: req.action.clone(),
                until: *until,
                signed,
            });
            // 后来的裁决取代之前记住的相反裁决。
            self.denials.retain(|d| !(d.agent == req.agent && d.action == req.action));
        }
        if let Decision::DenyFor { note, ttl_ms } = &decision {
            let req = &self.pending[id];
            self.denials.retain(|d| !(d.agent == req.agent && d.action == req.action));
            self.grants.retain(|g| !(g.agent == req.agent && g.action == req.action));
            self.denials.push(TempDenial {
                agent: req.agent,
                agent_label: req.agent_label.clone(),
                action: req.action.clone(),
                note: note.clone(),
                until: Timestamp(now.0.saturating_add(*ttl_ms)),
            });
        }
        self.finish(id, resolution.clone(), now);
        Ok(resolution)
    }

    /// 把截止时间已到的审批单按超时结案，返回它们。
    pub fn expire(&mut self, now: Timestamp) -> Vec<ApprovalRequest> {
        let due: Vec<String> = self.pending.values().filter(|r| now >= r.deadline).map(|r| r.id.clone()).collect();
        due.into_iter().filter_map(|id| self.finish(&id, Resolution::Expired, now)).collect()
    }

    /// 取消一张还在等待的审批单（发起方断开、凭据失效）。已有结局的不变。
    pub fn cancel(&mut self, id: &str, now: Timestamp) -> Option<ApprovalRequest> {
        self.finish(id, Resolution::Cancelled, now)
    }

    /// 最近结案的审批单（R140 收件箱），新的在前。
    pub fn recent(&self) -> Vec<Closed> {
        self.recent.iter().cloned().collect()
    }

    /// 是否有仍在有效期内的限时放行覆盖这次访问：同一 agent、同一能力和资源（R97）。
    pub fn temp_allows(&mut self, agent: &PublicKey, action: &Action, now: Timestamp) -> bool {
        self.grants.retain(|g| now < g.until);
        self.grants.iter().any(|g| g.agent == *agent && g.action == *action)
    }

    /// 是否有仍在有效期内的**签名**限时放行覆盖这次访问（R137、R138）：需要签名的访问只认它。
    pub fn temp_allows_signed(&mut self, agent: &PublicKey, action: &Action, now: Timestamp) -> bool {
        self.grants.retain(|g| now < g.until);
        self.grants.iter().any(|g| g.signed && g.agent == *agent && g.action == *action)
    }

    /// 仍在有效期内的限时放行。
    pub fn grants(&mut self, now: Timestamp) -> Vec<TempGrant> {
        self.grants.retain(|g| now < g.until);
        self.grants.clone()
    }

    /// 是否有仍在有效期内的记住的拒绝覆盖这次访问；有的话返回当时写的说明（R117）。
    pub fn temp_denies(&mut self, agent: &PublicKey, action: &Action, now: Timestamp) -> Option<String> {
        self.denials.retain(|d| now < d.until);
        self.denials.iter().find(|d| d.agent == *agent && d.action == *action).map(|d| d.note.clone())
    }

    /// 仍在有效期内的记住的裁决：先放行后拒绝，各自按失效时间先后（R117）。
    pub fn remembered(&mut self, now: Timestamp) -> Vec<Remembered> {
        self.grants.retain(|g| now < g.until);
        self.denials.retain(|d| now < d.until);
        let mut grants = self.grants.clone();
        grants.sort_by_key(|g| g.until);
        let mut denials = self.denials.clone();
        denials.sort_by_key(|d| d.until);
        grants.into_iter().map(Remembered::Allow).chain(denials.into_iter().map(Remembered::Deny)).collect()
    }

    /// 导出仍有效的限时放行与记住的拒绝，并清理过期项（R200，写盘用）。
    pub fn export_remembered(&mut self, now: Timestamp) -> (Vec<TempGrant>, Vec<TempDenial>) {
        self.grants.retain(|g| now < g.until);
        self.denials.retain(|d| now < d.until);
        (self.grants.clone(), self.denials.clone())
    }

    /// 从磁盘恢复限时放行与记住的拒绝（R200）：丢掉已过期的，保留 `signed` 约束。
    pub fn import_remembered(&mut self, grants: Vec<TempGrant>, denials: Vec<TempDenial>, now: Timestamp) {
        self.grants = grants.into_iter().filter(|g| now < g.until).collect();
        self.denials = denials.into_iter().filter(|d| now < d.until).collect();
    }

    /// 清除记住的裁决（限时放行和记住的拒绝）：某个 agent 的，或者全部（`None`）。返回清除的条数。
    pub fn revoke_grants(&mut self, agent: Option<&PublicKey>) -> usize {
        let before = self.grants.len() + self.denials.len();
        self.grants.retain(|g| agent.is_some_and(|a| g.agent != *a));
        self.denials.retain(|d| agent.is_some_and(|a| d.agent != *a));
        before - self.grants.len() - self.denials.len()
    }

    /// 结案：从等待中移到已有结局。只对还在等待的单子生效。
    fn finish(&mut self, id: &str, resolution: Resolution, at: Timestamp) -> Option<ApprovalRequest> {
        let req = self.pending.remove(id)?;
        self.recent.push_front(Closed { request: req.clone(), resolution: resolution.clone(), at });
        self.recent.truncate(MAX_RECENT);
        self.resolved.push((id.to_string(), resolution));
        if self.resolved.len() > MAX_RESOLVED {
            let drop = self.resolved.len() - MAX_RESOLVED;
            self.resolved.drain(..drop);
        }
        Some(req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SecretKey;
    use crate::path::{Capability, ResourcePath};

    fn agent(n: u8) -> PublicKey {
        SecretKey::from_seed([n; 32]).public()
    }

    fn action(cap: &str, res: &str) -> Action {
        Action { capability: Capability::parse(cap).unwrap(), resource: ResourcePath::parse(res).unwrap() }
    }

    fn req(id: &str, who: u8, at: u64) -> ApprovalRequest {
        ApprovalRequest {
            id: id.into(),
            agent: agent(who),
            agent_label: "ci".into(),
            via: NodeId([2; 32]),
            action: action("term.exec", "home"),
            detail: "echo ok".into(),
            reason: Some("检查版本".into()),
            created_at: Timestamp(at),
            deadline: Timestamp(at + DEFAULT_TIMEOUT_MS),
            signature: None,
            per_call: false,
        }
    }

    #[test]
    fn per_call_tickets_only_accept_once_or_plain_deny() {
        // covers: R141
        let mut b = ApprovalBook::default();
        let mut r = req("s1", 1, 0);
        r.per_call = true;
        b.open(r.clone()).unwrap();
        assert!(matches!(b.decide("s1", Decision::Ttl { ttl_ms: 60_000 }, Timestamp(1)), Err(DecideError::Invalid(_))));
        assert!(matches!(
            b.decide("s1", Decision::DenyFor { note: String::new(), ttl_ms: 60_000 }, Timestamp(1)),
            Err(DecideError::Invalid(_))
        ));
        assert_eq!(b.decide("s1", Decision::Once, Timestamp(1)), Ok(Resolution::ApprovedOnce));
        // 没有留下任何限时放行或记住的拒绝。
        assert!(!b.temp_allows(&r.agent, &r.action, Timestamp(2)));
        assert!(b.remembered(Timestamp(2)).is_empty());
        r.id = "s2".into();
        b.open(r).unwrap();
        assert!(matches!(b.decide("s2", Decision::Deny { note: "不行".into() }, Timestamp(3)), Ok(Resolution::Denied { .. })));
    }

    #[test]
    fn recent_outcomes_keep_request_outcome_and_time_newest_first() {
        // covers: R140
        let mut b = ApprovalBook::default();
        b.open(req("a1", 1, 0)).unwrap();
        b.open(req("a2", 1, 0)).unwrap();
        b.open(req("a3", 1, 0)).unwrap();
        b.decide("a1", Decision::Once, Timestamp(10)).unwrap();
        b.cancel("a2", Timestamp(20));
        b.expire(Timestamp(DEFAULT_TIMEOUT_MS + 5));
        let recent = b.recent();
        let seen: Vec<_> = recent.iter().map(|c| (c.request.id.as_str(), c.resolution.kind(), c.at.0)).collect();
        assert_eq!(seen, [
            ("a3", "approval_timeout", DEFAULT_TIMEOUT_MS + 5),
            ("a2", "cancelled", 20),
            ("a1", "approved_once", 10),
        ]);
        assert_eq!(recent[2].request.detail, "echo ok");
        // 截止后才来的裁决按超时结案，时间记截止时间，不是迟到的裁决时间。
        b.open(req("a4", 1, 100)).unwrap();
        let _ = b.decide("a4", Decision::Once, Timestamp(100 + DEFAULT_TIMEOUT_MS + 999));
        assert_eq!((b.recent()[0].resolution.kind(), b.recent()[0].at.0), ("approval_timeout", 100 + DEFAULT_TIMEOUT_MS));
        for i in 0..(MAX_RECENT + 5) {
            b.open(req(&format!("x{i}"), 1, 0)).unwrap();
            b.cancel(&format!("x{i}"), Timestamp(1));
        }
        assert_eq!(b.recent().len(), MAX_RECENT, "最近结局有上限");
    }

    #[test]
    fn signed_tickets_only_accept_signed_verdicts_within_the_ttl_cap() {
        // covers: R137, R138
        let mut b = ApprovalBook::default();
        let mut r = req("s1", 1, 0);
        r.signature = Some(SignRequirement { max_ttl_ms: 600_000 });
        b.open(r).unwrap();
        let exec = action("term.exec", "home");
        // 没有签名的裁决（旧客户端、网页、命令行）不被接受，单子还在等。
        assert_eq!(b.decide("s1", Decision::Once, Timestamp(1)), Err(DecideError::SignatureRequired));
        assert_eq!(b.decide("s1", Decision::Deny { note: String::new() }, Timestamp(1)), Err(DecideError::SignatureRequired));
        assert_eq!(b.pending(Timestamp(1)).len(), 1);
        // 签名的限时放行不能超过上限。
        assert!(matches!(b.decide_signed("s1", Decision::Ttl { ttl_ms: 600_001 }, Timestamp(1)), Err(DecideError::Invalid(_))));
        assert_eq!(b.decide_signed("s1", Decision::Ttl { ttl_ms: 600_000 }, Timestamp(1)), Ok(Resolution::ApprovedTtl { until: Timestamp(600_001) }));
        assert!(b.temp_allows_signed(&agent(1), &exec, Timestamp(2)));
        // 普通 ask 的限时放行不能覆盖需要签名的访问。
        b.open(req("n1", 2, 0)).unwrap();
        b.decide("n1", Decision::Ttl { ttl_ms: 600_000 }, Timestamp(1)).unwrap();
        assert!(b.temp_allows(&agent(2), &exec, Timestamp(2)));
        assert!(!b.temp_allows_signed(&agent(2), &exec, Timestamp(2)));
        // 上限为 0：只能单次放行。
        let mut r = req("s2", 3, 0);
        r.signature = Some(SignRequirement { max_ttl_ms: 0 });
        b.open(r).unwrap();
        assert!(matches!(b.decide_signed("s2", Decision::Ttl { ttl_ms: 1 }, Timestamp(1)), Err(DecideError::Invalid(_))));
        assert_eq!(b.decide_signed("s2", Decision::Once, Timestamp(1)), Ok(Resolution::ApprovedOnce));
        // 超时的签名审批单同样按超时结案，签名裁决也救不回来。
        let mut r = req("s3", 1, 0);
        r.signature = Some(SignRequirement { max_ttl_ms: 0 });
        b.open(r).unwrap();
        assert_eq!(
            b.decide_signed("s3", Decision::Once, Timestamp(DEFAULT_TIMEOUT_MS)),
            Err(DecideError::AlreadyResolved(Resolution::Expired))
        );
    }

    #[test]
    fn first_decision_wins_and_later_ones_conflict() {
        // covers: R95, R96
        let mut b = ApprovalBook::default();
        b.open(req("a1", 1, 0)).unwrap();
        assert_eq!(b.pending(Timestamp(10)).len(), 1);
        assert_eq!(b.decide("a1", Decision::Once, Timestamp(10)), Ok(Resolution::ApprovedOnce));
        assert!(b.pending(Timestamp(10)).is_empty());
        assert_eq!(
            b.decide("a1", Decision::Deny { note: String::new() }, Timestamp(11)),
            Err(DecideError::AlreadyResolved(Resolution::ApprovedOnce))
        );
        assert_eq!(b.decide("nope", Decision::Once, Timestamp(11)), Err(DecideError::NotFound));
        // 单次放行不留下限时放行。
        assert!(!b.temp_allows(&agent(1), &action("term.exec", "home"), Timestamp(12)));
        assert_eq!(b.open(req("a1", 1, 20)), Err(OpenError::DuplicateId), "编号不能复用");
    }

    #[test]
    fn timeout_is_always_a_denial() {
        // covers: R95, R99
        let mut b = ApprovalBook::default();
        b.open(req("t1", 1, 0)).unwrap();
        b.open(req("t2", 1, 1_000)).unwrap();
        // 截止时间之前还在等待；恰好到截止时间就超时。
        assert!(b.expire(Timestamp(DEFAULT_TIMEOUT_MS - 1)).is_empty());
        let gone: Vec<String> = b.expire(Timestamp(DEFAULT_TIMEOUT_MS)).into_iter().map(|r| r.id).collect();
        assert_eq!(gone, ["t1"]);
        assert_eq!(b.resolution("t1"), Some(&Resolution::Expired));
        assert_eq!(b.decide("t1", Decision::Once, Timestamp(DEFAULT_TIMEOUT_MS)), Err(DecideError::AlreadyResolved(Resolution::Expired)));
        // 截止时间已过但还没扫到的单子，裁决同样按超时结案，不会放行。
        assert!(b.pending(Timestamp(DEFAULT_TIMEOUT_MS + 1_000)).is_empty(), "过了截止时间的不再列出");
        assert_eq!(
            b.decide("t2", Decision::Ttl { ttl_ms: 60_000 }, Timestamp(DEFAULT_TIMEOUT_MS + 1_000)),
            Err(DecideError::AlreadyResolved(Resolution::Expired))
        );
        assert!(!b.temp_allows(&agent(1), &action("term.exec", "home"), Timestamp(DEFAULT_TIMEOUT_MS + 1_001)));
    }

    #[test]
    fn ttl_grant_covers_same_agent_capability_and_resource_until_it_lapses_or_is_revoked() {
        // covers: R97
        let mut b = ApprovalBook::default();
        b.open(req("g1", 1, 0)).unwrap();
        assert_eq!(b.decide("g1", Decision::Ttl { ttl_ms: 600_000 }, Timestamp(100)), Ok(Resolution::ApprovedTtl { until: Timestamp(600_100) }));
        let exec = action("term.exec", "home");
        assert!(b.temp_allows(&agent(1), &exec, Timestamp(600_099)));
        assert!(!b.temp_allows(&agent(2), &exec, Timestamp(200)), "别的 agent");
        assert!(!b.temp_allows(&agent(1), &action("term.exec", "nas"), Timestamp(200)), "别的资源");
        assert!(!b.temp_allows(&agent(1), &action("term.session.kill", "home"), Timestamp(200)), "别的能力");
        assert!(!b.temp_allows(&agent(1), &exec, Timestamp(600_100)), "到期失效");
        assert!(b.grants(Timestamp(600_100)).is_empty());

        // 撤销：按 agent 或全部。
        b.open(req("g2", 1, 700_000)).unwrap();
        b.decide("g2", Decision::Ttl { ttl_ms: 600_000 }, Timestamp(700_000)).unwrap();
        b.open(req("g3", 2, 700_000)).unwrap();
        b.decide("g3", Decision::Ttl { ttl_ms: 600_000 }, Timestamp(700_000)).unwrap();
        assert_eq!(b.revoke_grants(Some(&agent(1))), 1);
        assert!(!b.temp_allows(&agent(1), &exec, Timestamp(700_001)));
        assert!(b.temp_allows(&agent(2), &exec, Timestamp(700_001)));
        assert_eq!(b.revoke_grants(None), 1);
        assert!(!b.temp_allows(&agent(2), &exec, Timestamp(700_001)));
    }

    #[test]
    fn remembered_denial_covers_same_agent_capability_and_resource_until_it_lapses_or_is_revoked() {
        // covers: R117
        let mut b = ApprovalBook::default();
        b.open(req("n1", 1, 0)).unwrap();
        let decided = b.decide("n1", Decision::DenyFor { note: "今天别动 home".into(), ttl_ms: 600_000 }, Timestamp(100));
        assert_eq!(decided, Ok(Resolution::Denied { note: "今天别动 home".into() }));
        let exec = action("term.exec", "home");
        assert_eq!(b.temp_denies(&agent(1), &exec, Timestamp(600_099)).as_deref(), Some("今天别动 home"));
        assert!(!b.temp_allows(&agent(1), &exec, Timestamp(200)), "记住的拒绝不是放行");
        assert_eq!(b.temp_denies(&agent(2), &exec, Timestamp(200)), None, "别的 agent");
        assert_eq!(b.temp_denies(&agent(1), &action("term.exec", "nas"), Timestamp(200)), None, "别的资源");
        assert_eq!(b.temp_denies(&agent(1), &action("term.session.kill", "home"), Timestamp(200)), None, "别的能力");
        assert_eq!(b.temp_denies(&agent(1), &exec, Timestamp(600_100)), None, "到期失效");

        // 列出记住的裁决：放行和拒绝都在，过期的不在。
        b.open(req("n2", 1, 700_000)).unwrap();
        b.decide("n2", Decision::DenyFor { note: String::new(), ttl_ms: 60_000 }, Timestamp(700_000)).unwrap();
        b.open(req("n3", 2, 700_000)).unwrap();
        b.decide("n3", Decision::Ttl { ttl_ms: 60_000 }, Timestamp(700_000)).unwrap();
        let rules = b.remembered(Timestamp(700_001));
        assert!(matches!(&rules[..], [Remembered::Allow(g), Remembered::Deny(d)] if g.agent == agent(2) && d.agent == agent(1)), "{rules:?}");
        assert!(b.remembered(Timestamp(760_000)).is_empty());

        // 后来的放行取代记住的拒绝；revoke_grants 一并清除。
        b.open(req("n4", 1, 800_000)).unwrap();
        b.decide("n4", Decision::DenyFor { note: "x".into(), ttl_ms: 60_000 }, Timestamp(800_000)).unwrap();
        b.open(req("n5", 1, 800_000)).unwrap();
        b.decide("n5", Decision::Ttl { ttl_ms: 60_000 }, Timestamp(800_000)).unwrap();
        assert_eq!(b.temp_denies(&agent(1), &exec, Timestamp(800_001)), None);
        assert!(b.temp_allows(&agent(1), &exec, Timestamp(800_001)));
        b.open(req("n6", 1, 800_000)).unwrap();
        b.decide("n6", Decision::DenyFor { note: "y".into(), ttl_ms: 60_000 }, Timestamp(800_000)).unwrap();
        assert!(!b.temp_allows(&agent(1), &exec, Timestamp(800_001)), "后来的拒绝取代限时放行");
        assert_eq!(b.revoke_grants(None), 1);
        assert_eq!(b.temp_denies(&agent(1), &exec, Timestamp(800_001)), None);
    }

    #[test]
    fn invalid_decisions_leave_the_request_pending() {
        let mut b = ApprovalBook::default();
        b.open(req("v1", 1, 0)).unwrap();
        assert!(matches!(b.decide("v1", Decision::Ttl { ttl_ms: 0 }, Timestamp(1)), Err(DecideError::Invalid(_))));
        assert!(matches!(b.decide("v1", Decision::Ttl { ttl_ms: MAX_GRANT_TTL_MS + 1 }, Timestamp(1)), Err(DecideError::Invalid(_))));
        assert!(matches!(b.decide("v1", Decision::Deny { note: "长".repeat(257) }, Timestamp(1)), Err(DecideError::Invalid(_))));
        assert!(matches!(b.decide("v1", Decision::DenyFor { note: String::new(), ttl_ms: 0 }, Timestamp(1)), Err(DecideError::Invalid(_))));
        assert!(matches!(
            b.decide("v1", Decision::DenyFor { note: String::new(), ttl_ms: MAX_GRANT_TTL_MS + 1 }, Timestamp(1)),
            Err(DecideError::Invalid(_))
        ));
        assert_eq!(b.pending(Timestamp(1)).len(), 1);
        assert_eq!(b.decide("v1", Decision::Deny { note: "先跑单测".into() }, Timestamp(1)), Ok(Resolution::Denied { note: "先跑单测".into() }));
    }

    #[test]
    fn cancel_and_limits() {
        let mut b = ApprovalBook::default();
        b.open(req("c1", 1, 0)).unwrap();
        assert_eq!(b.cancel("c1", Timestamp(1)).map(|r| r.id), Some("c1".to_string()));
        assert_eq!(b.cancel("c1", Timestamp(1)), None, "已有结局的不再变");
        assert_eq!(b.decide("c1", Decision::Once, Timestamp(1)), Err(DecideError::AlreadyResolved(Resolution::Cancelled)));
        for i in 0..MAX_PENDING {
            b.open(req(&format!("p{i}"), 1, 0)).unwrap();
        }
        assert_eq!(b.open(req("over", 1, 0)), Err(OpenError::TooMany));
        // 已有结局的只记住最近的一批。
        for i in 0..MAX_PENDING {
            b.cancel(&format!("p{i}"), Timestamp(1));
        }
        for i in 0..MAX_RESOLVED {
            b.open(req(&format!("r{i}"), 1, 0)).unwrap();
            b.cancel(&format!("r{i}"), Timestamp(1));
        }
        assert_eq!(b.resolution("c1"), None);
        assert_eq!(b.resolution(&format!("r{}", MAX_RESOLVED - 1)), Some(&Resolution::Cancelled));
    }

    /// 同样的输入序列得到同样的结果（R26）：审批簿不依赖任何外部状态。
    #[test]
    fn deterministic() {
        let run = || {
            let mut b = ApprovalBook::default();
            let mut log = Vec::new();
            for i in 0..10u64 {
                b.open(req(&format!("d{i}"), (i % 3) as u8 + 1, i * 10_000)).unwrap();
            }
            log.push(format!("{:?}", b.decide("d3", Decision::Ttl { ttl_ms: 5_000 }, Timestamp(35_000))));
            log.push(format!("{:?}", b.expire(Timestamp(80_000)).into_iter().map(|r| r.id).collect::<Vec<_>>()));
            log.push(format!("{:?}", b.pending(Timestamp(80_000)).into_iter().map(|r| r.id).collect::<Vec<_>>()));
            log
        };
        assert_eq!(run(), run());
    }
}

#[cfg(test)]
mod restore_tests {
    use super::*;
    use crate::crypto::SecretKey;
    use crate::path::{Capability, ResourcePath};

    fn action(cap: &str, res: &str) -> Action {
        Action { capability: Capability::parse(cap).unwrap(), resource: ResourcePath::parse(res).unwrap() }
    }

    #[test]
    fn remembered_grants_and_denials_round_trip_and_expire() {
        // covers: R200
        let who = SecretKey::from_seed([7; 32]).public();
        let act = action("term.exec", "home");
        let mut b = ApprovalBook::default();
        let req = ApprovalRequest {
            id: "r1".into(),
            agent: who,
            agent_label: "ci".into(),
            via: NodeId([2; 32]),
            action: act.clone(),
            detail: "echo ok".into(),
            reason: Some("检查版本".into()),
            created_at: Timestamp(0),
            deadline: Timestamp(DEFAULT_TIMEOUT_MS),
            signature: None,
            per_call: false,
        };
        b.open(req.clone()).unwrap();
        b.decide("r1", Decision::Ttl { ttl_ms: 60_000 }, Timestamp(10)).unwrap();
        let mut r2 = req.clone();
        r2.id = "r2".into();
        r2.action = action("term.exec", "other");
        b.open(r2).unwrap();
        b.decide("r2", Decision::DenyFor { note: "今天别动".into(), ttl_ms: 60_000 }, Timestamp(10)).unwrap();
        let (grants, denials) = b.export_remembered(Timestamp(20));
        assert_eq!(grants.len(), 1);
        assert_eq!(denials.len(), 1);
        // 恢复到一个新的审批簿：还在有效期的保留、过期的丢掉；pending 不会跟着回来。
        let mut b2 = ApprovalBook::default();
        b2.import_remembered(grants.clone(), denials.clone(), Timestamp(20));
        assert!(b2.temp_allows(&who, &act, Timestamp(20)));
        assert_eq!(b2.temp_denies(&who, &action("term.exec", "other"), Timestamp(20)).as_deref(), Some("今天别动"));
        assert!(b2.pending(Timestamp(20)).is_empty());
        let mut b3 = ApprovalBook::default();
        b3.import_remembered(grants, denials, Timestamp(60_011));
        assert!(b3.remembered(Timestamp(60_011)).is_empty());
        // signed 约束随记录保留（限时放行不能被当成签名放行）
        let signed = TempGrant { agent: who, agent_label: "ci".into(), action: act.clone(), until: Timestamp(999), signed: false };
        let mut b4 = ApprovalBook::default();
        b4.import_remembered(vec![signed], vec![], Timestamp(1));
        assert!(b4.temp_allows(&who, &act, Timestamp(1)));
        assert!(!b4.temp_allows_signed(&who, &act, Timestamp(1)));
    }
}
