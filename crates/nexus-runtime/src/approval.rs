//! 随需审批（M12.1，R95–R99）：命中 `ask` 授权的请求在目标设备上挂起，等审批设备裁决。
//!
//! 审批单、等待中的请求和限时放行都只在内存里（[`ApprovalBook`]），重启即失效；
//! 持久化的只有本机的审批超时设置和被显式打开审批资格的设备。

use crate::{denied, err, internal, load, save, Node, REQUEST_TIMEOUT};
use nexus_core_proto::approval::{
    ApprovalBook, ApprovalRequest, DecideError, Decision, OpenError, Resolution, DEFAULT_TIMEOUT_MS, MAX_REASON_CHARS,
    MAX_TIMEOUT_MS, MIN_TIMEOUT_MS,
};
use nexus_core_proto::authz::{self, Action, AuditEvent, Context, DenyReason, Outcome, Principal, PrincipalRef};
use nexus_core_proto::path::{Capability, ResourcePath};
use nexus_core_proto::roster::{DeviceRole, Roster};
use nexus_core_proto::{NodeId, PublicKey, Timestamp};
use nexus_fabric::Transport;
use nexus_sys::System;
use nexus_core_proto::approval::Remembered;
use nexus_wire::{hex_encode, ApprovalInfo, ApprovalRuleInfo, CtlResponse, ErrorCode, Request, Response, WireError};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;
use tokio::sync::oneshot;

pub(crate) const KEY_APPROVAL: &str = "approval-v1";

/// 持久化的审批设置。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct ApprovalConfig {
    /// 审批超时；`None` 为默认的 45 秒。
    pub timeout_ms: Option<u64>,
    /// 管理设备之外，在本机被显式打开审批资格的设备（R96）。
    pub approvers: Vec<NodeId>,
}

#[derive(Default)]
pub(crate) struct ApprovalState {
    pub book: ApprovalBook,
    /// 挂起的请求：裁决送到这里。
    waiters: HashMap<String, oneshot::Sender<Resolution>>,
    pub config: ApprovalConfig,
}

impl ApprovalState {
    pub fn load<S: System>(sys: &S) -> std::io::Result<Self> {
        Ok(Self { config: load(sys, KEY_APPROVAL)?.unwrap_or_default(), ..Default::default() })
    }
}

/// 判定的结果：直接放行，或者要等本人批准。
pub(crate) enum Gate {
    Allow,
    Ask,
}

/// 等待中的审批单：请求被丢弃（发起方断开）时取消，不会留下没人等的单子。
struct Waiting<'a, T: Transport, S: System> {
    node: &'a Node<T, S>,
    id: String,
    done: bool,
}

impl<T: Transport, S: System> Drop for Waiting<'_, T, S> {
    fn drop(&mut self) {
        if !self.done {
            let mut st = self.node.approvals.borrow_mut();
            st.waiters.remove(&self.id);
            st.book.cancel(&self.id, self.node.system.now());
        }
    }
}

/// 审批单上给人看的具体操作。
pub(crate) fn approval_detail(body: &Request, action: &Action) -> String {
    let argv = |spec: &nexus_wire::ExecSpec| {
        std::iter::once(spec.program.as_str()).chain(spec.args.iter().map(String::as_str)).collect::<Vec<_>>().join(" ")
    };
    match body {
        Request::WithReason { body, .. } => approval_detail(body, action),
        Request::Exec(spec) | Request::ExecWithReason { spec, .. } => argv(spec),
        Request::SessionAttach { name, .. } | Request::SessionAttachVerified { name, .. } => format!("连上终端会话 {name}"),
        Request::SessionKill { name } => format!("结束终端会话 {name}"),
        Request::SvcConnect { name } | Request::SvcDatagram { name } => format!("连接服务 {name}"),
        Request::SvcGroupConnect { name, port } => format!("连接端口组 {name} 的 {port}/tcp"),
        Request::SvcGroupDatagram { name, port } => format!("向端口组 {name} 的 {port}/udp 发数据报"),
        Request::ExitConnect { target } | Request::ExitDatagram { target } => format!("经出口访问 {target}"),
        Request::DrivePush { ws, .. } => format!("写入工作区 {ws}"),
        _ => format!("{} {}", action.capability.as_str(), action.resource.as_str()),
    }
}

/// 请求里 agent 给出的理由（R98、R116），超长时截断。
pub(crate) fn request_reason(body: &Request) -> Option<String> {
    match body {
        Request::ExecWithReason { reason, .. } | Request::WithReason { reason, .. } => clean_reason(reason),
        _ => None,
    }
}

/// 空白的理由等于没给；超长的截断。
pub(crate) fn clean_reason(reason: &str) -> Option<String> {
    (!reason.trim().is_empty()).then(|| reason.chars().take(MAX_REASON_CHARS).collect())
}

fn approval_action(me: &str, what: &str) -> Action {
    Action {
        capability: Capability::parse(what).expect("内置能力名合法"),
        resource: ResourcePath::parse(&format!("{me}/approval")).unwrap_or_else(|_| ResourcePath::parse("approval").expect("合法")),
    }
}

fn resolution_text(r: &Resolution) -> &'static str {
    match r {
        Resolution::ApprovedOnce => "单次放行",
        Resolution::ApprovedTtl { .. } => "限时放行",
        Resolution::Denied { .. } => "拒绝",
        Resolution::Expired => "超时",
        Resolution::Cancelled => "取消",
    }
}

fn approval_timeout_error(ms: u64) -> WireError {
    err(ErrorCode::ApprovalTimeout, format!("审批超时：{} 秒内没有人裁决，按拒绝处理", ms / 1000))
}

impl<T: Transport, S: System> Node<T, S> {
    pub(crate) fn approval_timeout_ms(&self) -> u64 {
        self.approvals.borrow().config.timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS)
    }

    /// 判定一次访问并记入审计；命中 `ask` 时先看有没有仍有效的限时放行（R97）。
    pub(crate) fn gate(&self, roster: &Roster, peer: NodeId, principal: &Principal, action: &Action) -> Result<Gate, WireError> {
        let now = self.system.now();
        let ctx = Context { roster, me: self.me(), now };
        let mut verdict = authz::decide(&ctx, peer, principal, action);
        if let (Outcome::Allow | Outcome::Ask, Principal::Agent { cert, assertion, .. }) = (&verdict.outcome, principal) {
            if !self.replay.borrow_mut().first_use(&cert.cert.agent, assertion, now) {
                verdict.outcome = Outcome::Deny(DenyReason::Replayed);
                verdict.audit.outcome = verdict.outcome.clone();
            }
        }
        if let (Outcome::Ask, Principal::Agent { cert, .. }) = (&verdict.outcome, principal) {
            if self.approvals.borrow_mut().book.temp_allows(&cert.cert.agent, action, now) {
                verdict.audit.outcome = Outcome::Approved;
                self.audit(roster, &verdict.audit);
                return Ok(Gate::Allow);
            }
            // 记住的拒绝（R117）：不再开审批单，按本人拒绝处理，带上当时的说明。
            let remembered = self.approvals.borrow_mut().book.temp_denies(&cert.cert.agent, action, now);
            if let Some(note) = remembered {
                verdict.audit.outcome = Outcome::Deny(DenyReason::DeniedByUser);
                self.audit(roster, &verdict.audit);
                return Err(err(ErrorCode::ApprovalDenied, note));
            }
            // 审批单生成时再记审计（带上编号之前没有可记的东西）。
            return Ok(Gate::Ask);
        }
        self.audit(roster, &verdict.audit);
        match verdict.outcome {
            Outcome::Allow | Outcome::Approved => Ok(Gate::Allow),
            Outcome::Ask => Ok(Gate::Ask),
            // decide 从不给出 Answered（它只出现在询问的审计里）：按没有授权处理。
            Outcome::Answered => Err(denied(&DenyReason::NoMatchingGrant)),
            Outcome::Deny(reason) => Err(denied(&reason)),
        }
    }

    /// 开一张审批单，挂起直到裁决、超时或请求被丢弃。只有放行时返回 `Ok`。
    pub(crate) async fn wait_approval(
        &self,
        peer: NodeId,
        principal: &Principal,
        action: &Action,
        detail: String,
        reason: Option<String>,
    ) -> Result<(), WireError> {
        let Principal::Agent { cert, .. } = principal else {
            return Err(internal("只有 agent 的请求会进入审批"));
        };
        let roster = self.roster().ok_or_else(|| err(ErrorCode::Denied, "本机还没有加入任何网络"))?;
        let timeout_ms = self.approval_timeout_ms();
        let now = self.system.now();
        let mut raw = [0u8; 4];
        let (id, rx) = loop {
            self.system.random(&mut raw);
            let id = hex_encode(&raw);
            let request = ApprovalRequest {
                id: id.clone(),
                agent: cert.cert.agent,
                agent_label: cert.cert.label.clone(),
                via: peer,
                action: action.clone(),
                detail: detail.clone(),
                reason: reason.clone(),
                created_at: now,
                deadline: Timestamp(now.0.saturating_add(timeout_ms)),
            };
            let mut st = self.approvals.borrow_mut();
            match st.book.open(request) {
                Ok(()) => {
                    let (tx, rx) = oneshot::channel();
                    st.waiters.insert(id.clone(), tx);
                    break (id, rx);
                }
                Err(OpenError::DuplicateId) => continue,
                Err(OpenError::TooMany) => {
                    drop(st);
                    self.audit_agent(&roster, peer, principal, action, Outcome::Deny(DenyReason::ApprovalCancelled));
                    return Err(err(ErrorCode::Denied, "等待审批的请求太多，这次请求被拒绝"));
                }
            }
        };
        let mut waiting = Waiting { node: self, id: id.clone(), done: false };
        self.audit_agent(&roster, peer, principal, action, Outcome::Ask);
        let deadline = Timestamp(now.0.saturating_add(timeout_ms));
        let resolution = tokio::select! {
            r = rx => r.unwrap_or(Resolution::Cancelled),
            _ = tokio::time::sleep(Duration::from_millis(timeout_ms)) => {
                let mut st = self.approvals.borrow_mut();
                st.waiters.remove(&id);
                // 计时器和系统时钟可能有毫秒级的差别：按截止时间结案，保证超时一定发生。
                let at = Timestamp(self.system.now().0.max(deadline.0));
                st.book.expire(at);
                st.book.resolution(&id).cloned().unwrap_or(Resolution::Expired)
            }
        };
        waiting.done = true;
        drop(waiting);
        let roster = self.roster().unwrap_or(roster);
        match resolution {
            Resolution::ApprovedOnce | Resolution::ApprovedTtl { .. } => {
                // 等待期间凭据可能已被撤销或过期：放行前再验一次。
                if let Err(reason) = cert.validate(&roster, self.system.now()) {
                    self.audit_agent(&roster, peer, principal, action, Outcome::Deny(reason.clone()));
                    return Err(denied(&reason));
                }
                self.audit_agent(&roster, peer, principal, action, Outcome::Approved);
                Ok(())
            }
            Resolution::Denied { note } => {
                self.audit_agent(&roster, peer, principal, action, Outcome::Deny(DenyReason::DeniedByUser));
                Err(err(ErrorCode::ApprovalDenied, note))
            }
            Resolution::Expired => {
                self.audit_agent(&roster, peer, principal, action, Outcome::Deny(DenyReason::ApprovalTimeout));
                Err(approval_timeout_error(timeout_ms))
            }
            Resolution::Cancelled => {
                self.audit_agent(&roster, peer, principal, action, Outcome::Deny(DenyReason::ApprovalCancelled));
                Err(err(ErrorCode::Denied, "审批单已取消"))
            }
        }
    }

    pub(crate) fn audit_agent(&self, roster: &Roster, peer: NodeId, principal: &Principal, action: &Action, outcome: Outcome) {
        let principal = match principal {
            Principal::Agent { cert, .. } => PrincipalRef::Agent { id: cert.cert.agent, label: cert.cert.label.clone() },
            Principal::Device => PrincipalRef::Device(peer),
            Principal::Web { session } => PrincipalRef::Web { label: session.session.label.clone() },
        };
        let event = AuditEvent {
            at: self.system.now(),
            peer,
            principal,
            capability: action.capability.as_str().to_string(),
            resource: action.resource.as_str().to_string(),
            outcome,
        };
        self.audit(roster, &event);
    }

    /// 谁能使用本机的审批接口（R96、R99）：本机、管理设备、在本机被显式打开的设备，
    /// 以及授权里含 `approval.*` 的网页登录（M12.2）。agent 凭据一律拒绝；被拒的尝试记入审计。
    pub(crate) fn approval_gate(&self, roster: &Roster, peer: NodeId, principal: &Principal, what: &str) -> Result<(), WireError> {
        let me = roster.device(self.me()).map(|d| d.name.clone()).unwrap_or_default();
        let action = approval_action(&me, what);
        let reason = match principal {
            Principal::Agent { .. } => Some(DenyReason::ApprovalForbidden),
            Principal::Web { .. } => {
                let ctx = Context { roster, me: self.me(), now: self.system.now() };
                match authz::decide(&ctx, peer, principal, &action).outcome {
                    Outcome::Allow => None,
                    Outcome::Deny(DenyReason::NoMatchingGrant) => Some(DenyReason::NotApprover),
                    Outcome::Deny(other) => Some(other),
                    Outcome::Ask | Outcome::Approved | Outcome::Answered => Some(DenyReason::NotApprover),
                }
            }
            Principal::Device => match roster.device(peer) {
                None => Some(DenyReason::PeerNotInRoster),
                Some(d) if d.node_id == self.me() || d.role == DeviceRole::Admin => None,
                Some(d) if self.approvals.borrow().config.approvers.contains(&d.node_id) => None,
                Some(_) => Some(DenyReason::NotApprover),
            },
        };
        let Some(reason) = reason else { return Ok(()) };
        // 网页和 Android 每隔几秒问遍各设备（M12.2、M12.3）：设备和网页登录被拒的“列出”不记审计，免得刷屏；
        // agent 的任何尝试、以及裁决和撤销照样记。
        let polling = what == "approval.list" && !matches!(principal, Principal::Agent { .. });
        if !polling {
            self.audit_agent(roster, peer, principal, &action, Outcome::Deny(reason.clone()));
        }
        Err(match reason {
            DenyReason::ApprovalForbidden => err(ErrorCode::Denied, "访问被拒绝：agent 凭据不能使用审批接口"),
            DenyReason::NotApprover if matches!(principal, Principal::Web { .. }) => err(
                ErrorCode::Denied,
                format!("访问被拒绝：这把通行密钥没有 {me} 的审批授权（登记时加 --grant 'approval.*@**'）"),
            ),
            DenyReason::NotApprover => err(
                ErrorCode::Denied,
                format!("访问被拒绝：这台设备不是 {me} 的审批设备（在 {me} 上执行 nexus device set-approver <设备> on）"),
            ),
            other => denied(&other),
        })
    }

    /// 节点间的审批请求（`ApprovalList`、`ApprovalDecide`、`ApprovalRevokeGrants`）。
    pub(crate) fn handle_approval_rpc(&self, roster: &Roster, peer: NodeId, principal: &Principal, body: &Request) -> Option<Response> {
        let what = match body {
            Request::ApprovalList => "approval.list",
            Request::ApprovalDecide { .. } => "approval.decide",
            Request::ApprovalRevokeGrants { .. } => "approval.revoke",
            Request::ApprovalRules => "approval.list",
            _ => return None,
        };
        if let Err(e) = self.approval_gate(roster, peer, principal, what) {
            return Some(Response::Error(e));
        }
        Some(match body {
            Request::ApprovalList => Response::Approvals(self.approval_list_local(roster)),
            Request::ApprovalDecide { id, decision } => match self.approval_decide_local(roster, peer, principal, id, decision.clone()) {
                Ok(outcome) => Response::ApprovalDecided { id: id.clone(), outcome },
                Err(e) => Response::Error(e),
            },
            Request::ApprovalRevokeGrants { agent } => {
                Response::ApprovalGrantsRevoked { count: self.approvals.borrow_mut().book.revoke_grants(agent.as_ref()) as u32 }
            }
            Request::ApprovalRules => Response::ApprovalRules(self.approval_rules_local()),
            _ => unreachable!("上面已经筛过"),
        })
    }

    /// 本机内存里记住的裁决（R117）。
    pub(crate) fn approval_rules_local(&self) -> Vec<ApprovalRuleInfo> {
        let now = self.system.now();
        self.approvals
            .borrow_mut()
            .book
            .remembered(now)
            .into_iter()
            .map(|r| match r {
                Remembered::Allow(g) => ApprovalRuleInfo {
                    allow: true,
                    agent_label: g.agent_label,
                    agent_id: g.agent,
                    capability: g.action.capability.as_str().to_string(),
                    resource: g.action.resource.as_str().to_string(),
                    note: String::new(),
                    until: g.until,
                },
                Remembered::Deny(d) => ApprovalRuleInfo {
                    allow: false,
                    agent_label: d.agent_label,
                    agent_id: d.agent,
                    capability: d.action.capability.as_str().to_string(),
                    resource: d.action.resource.as_str().to_string(),
                    note: d.note,
                    until: d.until,
                },
            })
            .collect()
    }

    /// `nexus approval rules`：一台设备（默认本机）上记住的裁决。
    pub(crate) async fn ctl_approval_rules(&self, node: Option<&str>) -> Result<CtlResponse, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let device = match node {
            Some(n) => self.resolve(n)?,
            None => roster.device(self.me()).cloned().ok_or_else(|| internal("本机不在名册里"))?,
        };
        if device.node_id == self.me() {
            return Ok(CtlResponse::ApprovalRules { node: device.name, rules: self.approval_rules_local() });
        }
        let reply = tokio::time::timeout(REQUEST_TIMEOUT, self.request(&device, Request::ApprovalRules, None))
            .await
            .map_err(|_| err(ErrorCode::Unreachable, format!("连不上 {}", device.name)))?
            .map_err(|e| err(ErrorCode::Unreachable, format!("连不上 {}：{e}", device.name)))?;
        match reply.0 {
            Response::ApprovalRules(rules) => Ok(CtlResponse::ApprovalRules { node: device.name, rules }),
            Response::Error(e) => Err(e),
            other => Err(internal(format!("{} 的回应无法理解：{other:?}", device.name))),
        }
    }

    pub(crate) fn approval_list_local(&self, roster: &Roster) -> Vec<ApprovalInfo> {
        let me = roster.device(self.me()).map(|d| d.name.clone()).unwrap_or_default();
        let now = self.system.now();
        let name = |id: NodeId| roster.device(id).map(|d| d.name.clone()).unwrap_or_else(|| id.short());
        self.approvals
            .borrow()
            .book
            .pending(now)
            .into_iter()
            .map(|r| ApprovalInfo {
                id: r.id,
                node: me.clone(),
                agent_label: r.agent_label,
                agent_id: r.agent,
                via: name(r.via),
                capability: r.action.capability.as_str().to_string(),
                resource: r.action.resource.as_str().to_string(),
                detail: r.detail,
                reason: r.reason,
                created_at: r.created_at,
                deadline: r.deadline,
            })
            .collect()
    }

    /// 裁决本机的一张审批单，把结局交给挂起的请求，并记下是谁裁决的。
    pub(crate) fn approval_decide_local(
        &self,
        roster: &Roster,
        by: NodeId,
        principal: &Principal,
        id: &str,
        decision: Decision,
    ) -> Result<Resolution, WireError> {
        let now = self.system.now();
        let result = {
            let mut st = self.approvals.borrow_mut();
            let r = st.book.decide(id, decision, now);
            if let Ok(resolution) = &r {
                if let Some(tx) = st.waiters.remove(id) {
                    let _ = tx.send(resolution.clone());
                }
            }
            r
        };
        match result {
            Ok(resolution) => {
                let me = roster.device(self.me()).map(|d| d.name.clone()).unwrap_or_default();
                let mut action = approval_action(&me, "approval.decide");
                if let Ok(res) = ResourcePath::parse(&format!("{me}/approval/{id}")) {
                    action.resource = res;
                }
                self.audit_agent(roster, by, principal, &action, Outcome::Allow);
                Ok(resolution)
            }
            Err(DecideError::NotFound) => Err(err(ErrorCode::NotFound, format!("没有审批单 {id}"))),
            Err(DecideError::AlreadyResolved(r)) => {
                Err(err(ErrorCode::InvalidState, format!("审批单 {id} 已经有结局（{}），不能再裁决", resolution_text(&r))))
            }
            Err(DecideError::Invalid(why)) => Err(err(ErrorCode::InvalidInput, why)),
        }
    }

    // ------------------------------------------------------------ 本机控制

    /// `nexus approval ls`：问一台或所有设备。
    pub(crate) async fn ctl_approval_list(&self, node: Option<&str>) -> Result<CtlResponse, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let devices = match node {
            Some(n) => vec![self.resolve(n)?],
            None => roster.devices.clone(),
        };
        let mut approvals = Vec::new();
        let mut unreachable = Vec::new();
        let roster = &roster;
        let asks = devices.iter().map(|d| async move {
            if d.node_id == self.me() {
                return (d, Ok(Response::Approvals(self.approval_list_local(roster))));
            }
            let r = tokio::time::timeout(REQUEST_TIMEOUT, self.request(d, Request::ApprovalList, None)).await;
            (d, r.map_err(|_| ()).and_then(|r| r.map(|(resp, _)| resp).map_err(|_| ())))
        });
        for (d, reply) in futures_util::future::join_all(asks).await {
            match reply {
                Ok(Response::Approvals(list)) => approvals.extend(list),
                Ok(Response::Error(e)) if node.is_some() => return Err(e),
                // 不是这台设备的审批设备、或对方版本较旧：问遍时略过。
                Ok(Response::Error(_)) => {}
                Ok(other) => return Err(internal(format!("{} 的回应无法理解：{other:?}", d.name))),
                Err(()) if node.is_some() => return Err(err(ErrorCode::Unreachable, format!("连不上 {}", d.name))),
                Err(()) => unreachable.push(d.name.clone()),
            }
        }
        approvals.sort_by(|a, b| (a.deadline, &a.node, &a.id).cmp(&(b.deadline, &b.node, &b.id)));
        Ok(CtlResponse::Approvals { approvals, unreachable })
    }

    /// `nexus approval approve|deny`：给了设备就只问它，否则依次问各设备直到找到这张单子。
    pub(crate) async fn ctl_approval_decide(&self, node: Option<&str>, id: &str, decision: Decision) -> Result<CtlResponse, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let mut devices = match node {
            Some(n) => vec![self.resolve(n)?],
            None => roster.devices.clone(),
        };
        // 先问本机，再问其他设备。
        devices.sort_by_key(|d| d.node_id != self.me());
        let mut last = err(ErrorCode::NotFound, format!("在线的设备上都没有审批单 {id}"));
        for d in &devices {
            let reply = if d.node_id == self.me() {
                match self.approval_decide_local(&roster, self.me(), &Principal::Device, id, decision.clone()) {
                    Ok(outcome) => Response::ApprovalDecided { id: id.to_string(), outcome },
                    Err(e) => Response::Error(e),
                }
            } else {
                let body = Request::ApprovalDecide { id: id.to_string(), decision: decision.clone() };
                match tokio::time::timeout(REQUEST_TIMEOUT, self.request(d, body, None)).await {
                    Ok(Ok((resp, _))) => resp,
                    _ if node.is_some() => return Err(err(ErrorCode::Unreachable, format!("连不上 {}", d.name))),
                    _ => continue,
                }
            };
            match reply {
                Response::ApprovalDecided { id, outcome } => return Ok(CtlResponse::ApprovalDecided { node: d.name.clone(), id, outcome }),
                Response::Error(e) if e.code == ErrorCode::NotFound && node.is_none() => continue,
                // 问遍时：不是这台设备的审批设备、或对方不认识审批请求（版本较旧），继续问下一台。
                Response::Error(e) if node.is_none() && matches!(e.code, ErrorCode::Denied | ErrorCode::UnsupportedVersion) => {
                    last = e;
                    continue;
                }
                Response::Error(e) => return Err(e),
                other => return Err(internal(format!("{} 的回应无法理解：{other:?}", d.name))),
            }
        }
        Err(last)
    }

    /// `nexus approval revoke-grant`：清除一台设备（默认本机）上的限时放行。
    pub(crate) async fn ctl_approval_revoke(&self, node: Option<&str>, agent: Option<&str>) -> Result<CtlResponse, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let agent = match agent {
            None => None,
            Some(a) => Some(self.agent_key(a)?),
        };
        let device = match node {
            Some(n) => self.resolve(n)?,
            None => roster.device(self.me()).cloned().ok_or_else(|| internal("本机不在名册里"))?,
        };
        if device.node_id == self.me() {
            let count = self.approvals.borrow_mut().book.revoke_grants(agent.as_ref()) as u32;
            return Ok(CtlResponse::ApprovalGrantsRevoked { node: device.name, count });
        }
        let reply = tokio::time::timeout(REQUEST_TIMEOUT, self.request(&device, Request::ApprovalRevokeGrants { agent }, None))
            .await
            .map_err(|_| err(ErrorCode::Unreachable, format!("连不上 {}", device.name)))?
            .map_err(|e| err(ErrorCode::Unreachable, format!("连不上 {}：{e}", device.name)))?;
        match reply.0 {
            Response::ApprovalGrantsRevoked { count } => Ok(CtlResponse::ApprovalGrantsRevoked { node: device.name, count }),
            Response::Error(e) => Err(e),
            other => Err(internal(format!("{} 的回应无法理解：{other:?}", device.name))),
        }
    }

    /// agent 的名字（本机签发记录里的）或 64 位十六进制标识。
    fn agent_key(&self, who: &str) -> Result<PublicKey, WireError> {
        if let Some(k) = parse_public_key(who) {
            return Ok(k);
        }
        let agents = self.load_agents().unwrap_or_default();
        agents
            .iter()
            .rev()
            .find(|a| a.label == who)
            .map(|a| a.agent_id)
            .ok_or_else(|| err(ErrorCode::NotFound, format!("不认识 agent {who}：在签发它的管理设备上用名字，其他设备上用 64 位标识")))
    }

    /// `nexus approval timeout`：查看或设置本机的审批超时。
    pub(crate) fn ctl_approval_timeout(&self, ms: Option<u64>) -> Result<CtlResponse, WireError> {
        if let Some(ms) = ms {
            if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&ms) {
                return Err(err(ErrorCode::InvalidInput, "审批超时必须在 1 秒到 10 分钟之间"));
            }
            let mut st = self.approvals.borrow_mut();
            st.config.timeout_ms = Some(ms);
            save(&self.system, KEY_APPROVAL, &st.config).map_err(internal)?;
        }
        Ok(CtlResponse::ApprovalTimeout { ms: self.approval_timeout_ms() })
    }

    /// `nexus device set-approver`：在本机打开或关闭另一台设备的审批资格；不给设备时只列出。
    pub(crate) fn ctl_approver(&self, device: Option<&str>, on: bool) -> Result<CtlResponse, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        if let Some(name) = device {
            let d = self.resolve(name)?;
            let mut st = self.approvals.borrow_mut();
            st.config.approvers.retain(|n| *n != d.node_id);
            if on {
                st.config.approvers.push(d.node_id);
            }
            save(&self.system, KEY_APPROVAL, &st.config).map_err(internal)?;
        }
        let st = self.approvals.borrow();
        let mut names: Vec<String> =
            st.config.approvers.iter().filter_map(|id| roster.device(*id).map(|d| d.name.clone())).collect();
        names.sort();
        Ok(CtlResponse::Approvers(names))
    }
}

fn parse_public_key(s: &str) -> Option<PublicKey> {
    if s.len() != 64 {
        return None;
    }
    let id: NodeId = s.parse().ok()?;
    Some(id.public_key())
}
