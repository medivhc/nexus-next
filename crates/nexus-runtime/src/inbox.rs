//! agent 收件箱（R140）：一处看到 agent 的待审批单、待回答的问题、正在运行的终端会话和最近的结局。
//!
//! 不新增授权：待审批单、问题和最近结局只给这台设备的审批设备（资格与 `ApprovalList` 完全相同，见
//! [`Node::approval_gate`]），agent 建立的终端会话给名册内的设备（名册内的设备代表本人，本来就能列出会话）。
//! agent 凭据一律拒绝并记审计。网页登录（R171，协议 19.26 起）：有 `approval.list` 授权才带审批部分，
//! 能列出本机终端会话（`term.session.list`，与 `SessionList` 同一判定）才带 agent 会话，并按会话授权逐个过滤；
//! 按次审批单（R141）和它们的结局一律不给网页。只读查看、进入终端和结束会话仍走原有的终端请求，
//! 由目标设备按 R04/R30 判定并记审计。

use crate::{err, internal, Node, REQUEST_TIMEOUT};
use nexus_core_proto::authz::{self, Action, Context, DenyReason, Outcome, Principal};
use nexus_core_proto::path::{Capability, ResourcePath};
use nexus_core_proto::roster::Roster;
use nexus_core_proto::NodeId;
use nexus_fabric::Transport;
use nexus_sys::System;
use nexus_wire::{
    AgentSessionInfo, CtlResponse, ErrorCode, InboxApproverView, InboxDevice, InboxDigest, InboxOutcome, Request, Response,
    WireError,
};

/// 每台设备交回的最近结局条数上限。
pub(crate) const MAX_RECENT: usize = 20;

impl<T: Transport, S: System> Node<T, S> {
    /// 这台设备上 `peer`（以 `principal` 身份）有权看到的收件箱内容。调用方已确认不是 agent；
    /// `sees_session` 判定一个 agent 会话能不能列给调用者（设备一律能，网页登录按授权）。
    pub(crate) fn inbox_local(
        &self,
        roster: &Roster,
        peer: NodeId,
        principal: &Principal,
        approver: bool,
        sees_session: impl Fn(&str) -> bool,
    ) -> InboxDigest {
        let me = roster.device(self.me()).map(|d| d.name.clone()).unwrap_or_default();
        // 按次审批单（R141）只给手机本机（以设备身份）看，网页登录一律看不到。
        let local = peer == self.me() && matches!(principal, Principal::Device);
        let approver = approver.then(|| {
            let mut recent: Vec<InboxOutcome> = self
                .approvals
                .borrow()
                .book
                .recent()
                .into_iter()
                // 手机传感器的按次审批单（R141）只给手机本机看，结局也一样。
                .filter(|c| local || !c.request.per_call)
                .map(|c| InboxOutcome {
                    kind: "approval".into(),
                    id: c.request.id,
                    node: me.clone(),
                    agent_label: c.request.agent_label,
                    agent_id: c.request.agent,
                    summary: c.request.detail,
                    outcome: c.resolution.kind().into(),
                    at: c.at,
                })
                .collect();
            recent.extend(
                self.questions
                    .borrow()
                    .book
                    .recent()
                    .into_iter()
                    .filter(|c| crate::question::visible_to(&c.question, peer, principal))
                    .map(|c| InboxOutcome {
                        kind: "question".into(),
                        id: c.question.id,
                        node: me.clone(),
                        agent_label: c.question.agent_label,
                        agent_id: c.question.agent,
                        summary: c.question.spec.prompt,
                        outcome: c.outcome.kind().into(),
                        at: c.at,
                    }),
            );
            recent.sort_by(|a, b| b.at.cmp(&a.at).then_with(|| a.id.cmp(&b.id)));
            recent.truncate(MAX_RECENT);
            let mut approvals = self.approval_list_local(roster, peer);
            if !local {
                let per_call: Vec<String> =
                    self.approvals.borrow().book.pending(self.system.now()).into_iter().filter(|r| r.per_call).map(|r| r.id).collect();
                approvals.retain(|a| !per_call.contains(&a.id));
            }
            InboxApproverView {
                approvals,
                questions: self.question_list_local(roster, peer, principal),
                recent,
            }
        });
        let mut sessions: Vec<AgentSessionInfo> = self
            .sessions
            .borrow()
            .iter()
            .filter(|(name, _)| sees_session(name))
            .filter_map(|(name, h)| {
                let (agent_id, agent_label) = h.agent.clone()?;
                Some(AgentSessionInfo {
                    node: me.clone(),
                    name: name.clone(),
                    agent_label,
                    agent_id,
                    clients: h.clients.get(),
                    created_at: h.created_at,
                    size: h.size.get(),
                })
            })
            .collect();
        sessions.sort_by(|a, b| (a.created_at, &a.name).cmp(&(b.created_at, &b.name)));
        InboxDigest { approver, sessions }
    }

    /// 节点间的 `Inbox` 请求。
    pub(crate) fn handle_inbox_rpc(&self, roster: &Roster, peer: NodeId, principal: &Principal, body: &Request) -> Option<Response> {
        if !matches!(body, Request::Inbox) {
            return None;
        }
        Some(match principal {
            // agent 不能看本人的待办：和审批接口一样拒绝并记审计（R99）。
            Principal::Agent { .. } => match self.approval_gate(roster, peer, principal, "approval.inbox") {
                Err(e) => Response::Error(e),
                Ok(()) => Response::Error(internal("agent 不应通过审批资格判定")),
            },
            Principal::Web { .. } => self.web_inbox(roster, peer, principal),
            Principal::Device if roster.device(peer).is_none() => {
                Response::Error(err(ErrorCode::Denied, "访问被拒绝：请求方不在名册里"))
            }
            Principal::Device => {
                // 资格判定用“列出”：设备轮询被拒时不记审计（与 ApprovalList 一致），不刷屏。
                let approver = self.approval_gate(roster, peer, principal, "approval.list").is_ok();
                Response::Inbox(self.inbox_local(roster, peer, principal, approver, |_| true))
            }
        })
    }

    /// 网页登录的收件箱（R171）。网页每隔几秒问一次：资格判定不记审计（与 `ApprovalList` 的轮询一致）；
    /// 凭证本身无效（过期、撤销、签名不对）时整个拒绝，说明原因。
    fn web_inbox(&self, roster: &Roster, peer: NodeId, principal: &Principal) -> Response {
        let me = roster.device(self.me()).map(|d| d.name.clone()).unwrap_or_default();
        let ctx = Context { roster, me: self.me(), now: self.system.now() };
        let action = |cap: &str, resource: &str| -> Option<Action> {
            Some(Action { capability: Capability::parse(cap).ok()?, resource: ResourcePath::parse(resource).ok()? })
        };
        let Some(list) = action("term.session.list", &me) else {
            return Response::Error(internal("本机不在名册里"));
        };
        // 与 `SessionList` 同一判定（`term.session.list@<本机>`）；只有“没有匹配的授权”算作看不到会话。
        let lists = match authz::decide(&ctx, peer, principal, &list).outcome {
            Outcome::Allow => true,
            Outcome::Deny(DenyReason::NoMatchingGrant) | Outcome::Ask | Outcome::Approved | Outcome::Answered => false,
            Outcome::Deny(reason) => return Response::Error(crate::denied(&reason)),
        };
        let approver = self.approval_gate(roster, peer, principal, "approval.list").is_ok();
        // 和 `SessionList` 一样按会话授权逐个过滤。
        let sees = |name: &str| {
            lists
                && ResourcePath::parse(&format!("{me}/session/{name}")).is_ok_and(|p| crate::principal_sees(roster, principal, &p))
        };
        Response::Inbox(self.inbox_local(roster, peer, principal, approver, sees))
    }

    /// `CtlRequest::Inbox`：问遍名册里的设备。协议早于 19.22 的设备退回到只取待审批单与问题。
    pub(crate) async fn ctl_inbox(&self) -> Result<CtlResponse, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let roster = &roster;
        let asks = roster.devices.iter().map(|d| async move {
            if d.node_id == self.me() {
                let digest = self.inbox_local(roster, self.me(), &Principal::Device, true, |_| true);
                return (d, Ok((digest, false)));
            }
            let reply = tokio::time::timeout(REQUEST_TIMEOUT, self.request(d, Request::Inbox, None)).await;
            let reply = match reply {
                Ok(Ok((resp, _))) => resp,
                _ => return (d, Err(())),
            };
            match reply {
                Response::Inbox(digest) => (d, Ok((digest, false))),
                Response::Error(e) if e.code == ErrorCode::UnsupportedVersion => {
                    // 旧设备：没有会话归属和最近结局，只取待审批单与问题（各自的资格仍由那台设备判定）。
                    let approvals = match tokio::time::timeout(REQUEST_TIMEOUT, self.request(d, Request::ApprovalList, None)).await {
                        Ok(Ok((Response::Approvals(list), _))) => Some(list),
                        _ => None,
                    };
                    let questions = match tokio::time::timeout(REQUEST_TIMEOUT, self.request(d, Request::QuestionList, None)).await {
                        Ok(Ok((Response::Questions(list), _))) => Some(list),
                        _ => None,
                    };
                    let approver = (approvals.is_some() || questions.is_some()).then(|| InboxApproverView {
                        approvals: approvals.unwrap_or_default(),
                        questions: questions.unwrap_or_default(),
                        recent: Vec::new(),
                    });
                    (d, Ok((InboxDigest { approver, sessions: Vec::new() }, true)))
                }
                // 对方拒绝（例如本机已不在它的名册里）：当作没有可看的内容。
                Response::Error(_) => (d, Ok((InboxDigest { approver: None, sessions: Vec::new() }, false))),
                _ => (d, Err(())),
            }
        });
        let mut devices = Vec::new();
        let mut unreachable = Vec::new();
        let mut outdated = Vec::new();
        for (d, reply) in futures_util::future::join_all(asks).await {
            match reply {
                Ok((digest, old)) => {
                    if old {
                        outdated.push(d.name.clone());
                    }
                    devices.push(InboxDevice { node: d.name.clone(), digest });
                }
                Err(()) => unreachable.push(d.name.clone()),
            }
        }
        devices.sort_by(|a, b| a.node.cmp(&b.node));
        Ok(CtlResponse::Inbox { devices, unreachable, outdated })
    }
}
