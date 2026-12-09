//! agent 的结构化询问（R139 `ask_human`）：问题挂在 agent 所在的设备上，等这台设备的审批设备回答。
//!
//! 复用随需审批（R95–R99）的骨架：谁能看和回答由 [`Node::approval_gate`] 判定（本机、管理设备、
//! 打开了审批资格的设备、有 `approval.*` 授权的网页登录；agent 凭据一律拒绝），投递靠审批设备轮询
//! （命令行 `nexus questions`、网页节点、管理页、Android 通知），超时一律按 `timeout` 结束，全程记审计。
//! 问题和挂起的提问只在内存里，重启即清空。回答只是数据，不产生任何授权。

use crate::{denied, err, internal, CtlServer, Node, REQUEST_TIMEOUT};
use nexus_core_proto::authz::{Action, Assertion, DenyReason, Outcome, Principal};
use nexus_core_proto::path::{Capability, ResourcePath};
use nexus_core_proto::question::{
    validate_spec, AnswerError, OpenError, Question, QuestionBook, QuestionOutcome, QuestionSpec, Reply, DEFAULT_TIMEOUT_MS,
    MAX_TIMEOUT_MS, MIN_TIMEOUT_MS,
};
use nexus_core_proto::roster::{DeviceRole, Roster};
use nexus_core_proto::{NodeId, SecretKey, Timestamp};
use nexus_fabric::Transport;
use nexus_sys::System;
use nexus_wire::{hex_encode, AgentCredential, CtlResponse, ErrorCode, QuestionInfo, Request, Response, WireError};
use std::collections::HashMap;
use std::time::Duration;
use tokio::sync::oneshot;

/// 询问授权的能力名：`human.ask@<设备>` 允许 agent 经这台设备向本人提问。
pub(crate) const ASK_CAPABILITY: &str = "human.ask";

#[derive(Default)]
pub(crate) struct QuestionState {
    pub book: QuestionBook,
    waiters: HashMap<String, oneshot::Sender<QuestionOutcome>>,
}

/// 挂起中的提问：提问方断开（这次控制调用被丢弃）时取消问题，不留下没人等的问题。
struct Asking<'a, T: Transport, S: System> {
    node: &'a Node<T, S>,
    id: String,
    done: bool,
}

impl<T: Transport, S: System> Drop for Asking<'_, T, S> {
    fn drop(&mut self) {
        if !self.done {
            let mut st = self.node.questions.borrow_mut();
            st.waiters.remove(&self.id);
            st.book.cancel(&self.id, "提问方已断开", self.node.system.now());
        }
    }
}

fn question_action(me: &str, id: Option<&str>, capability: &str) -> Action {
    let res = match id {
        Some(id) => format!("{me}/question/{id}"),
        None => me.to_string(),
    };
    Action {
        capability: Capability::parse(capability).expect("内置能力名合法"),
        resource: ResourcePath::parse(&res).unwrap_or_else(|_| ResourcePath::parse("question").expect("合法")),
    }
}

/// 问题对某个调用者是否可见：没有指定目标审批设备时所有审批者可见；指定了时只有那台设备可见（网页登录看不到）。
pub(crate) fn visible_to(q: &Question, peer: NodeId, principal: &Principal) -> bool {
    match q.to {
        None => true,
        Some(to) => matches!(principal, Principal::Device) && peer == to,
    }
}

fn outcome_text(o: &QuestionOutcome) -> &'static str {
    match o {
        QuestionOutcome::Answered(_) => "已回答",
        QuestionOutcome::Declined { .. } => "已拒答",
        QuestionOutcome::Timeout => "已超时",
        QuestionOutcome::Cancelled { .. } => "已取消",
    }
}

impl<T: Transport, S: System> Node<T, S> {
    /// `nexus ask-human`：以 agent 的身份在本机挂一个问题，等到回答、拒答、超时或取消（R139）。
    pub(crate) async fn ctl_ask_human(
        &self,
        agent: Option<&AgentCredential>,
        spec: QuestionSpec,
        timeout_ms: Option<u64>,
        to: Option<String>,
        reason: Option<String>,
        server: &CtlServer,
    ) -> Result<CtlResponse, WireError> {
        let Some(agent) = agent else {
            return Err(err(ErrorCode::InvalidInput, "nexus ask-human 要以 agent 身份运行（--agent 或 NEXUS_AGENT）：本人请直接回答问题"));
        };
        validate_spec(&spec).map_err(|why| err(ErrorCode::InvalidInput, why))?;
        let timeout_ms = timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
        if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
            return Err(err(ErrorCode::InvalidInput, "等待回答的时间必须在 1 秒到 10 分钟之间"));
        }
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let me = roster.device(self.me()).cloned().ok_or_else(|| internal("本机不在名册里"))?;
        // 询问授权：按 human.ask@<本机> 判定并记审计；没有授权直接拒绝，审批设备上看不到问题。
        let action = question_action(&me.name, None, ASK_CAPABILITY);
        let mut nonce = [0u8; 16];
        self.system.random(&mut nonce);
        let assertion = Assertion { target: self.me(), action: action.clone(), issued_at: self.system.now(), nonce };
        let signature = assertion.sign(&SecretKey::from_seed(agent.secret));
        let principal = Principal::Agent { cert: agent.cert.clone(), assertion, signature };
        match self.gate(&roster, self.me(), &principal, &action)? {
            crate::approval::Gate::Allow => {}
            crate::approval::Gate::Ask => {
                self.audit_ask_unsupported(&roster, self.me(), &principal, &action);
                return Err(err(
                    ErrorCode::Denied,
                    "访问被拒绝：询问授权不能写成 --ask（提问本身就是等本人回答）；签发时用 --grant human.ask@<设备>",
                ));
            }
        }
        let to = match to {
            None => None,
            Some(name) => {
                let d = self.resolve(&name)?;
                let approver = d.node_id == self.me()
                    || d.role == DeviceRole::Admin
                    || self.approvals.borrow().config.approvers.contains(&d.node_id);
                if !approver {
                    return Err(err(ErrorCode::InvalidInput, format!("{} 不是 {} 的审批设备，不能把问题只发给它", d.name, me.name)));
                }
                Some(d.node_id)
            }
        };
        let now = self.system.now();
        let deadline = Timestamp(now.0.saturating_add(timeout_ms));
        let mut raw = [0u8; 4];
        let (id, rx) = loop {
            self.system.random(&mut raw);
            let id = hex_encode(&raw);
            let question = Question {
                id: id.clone(),
                agent: agent.cert.cert.agent,
                agent_label: agent.cert.cert.label.clone(),
                spec: spec.clone(),
                reason: reason.clone(),
                to,
                created_at: now,
                deadline,
            };
            let mut st = self.questions.borrow_mut();
            match st.book.open(question) {
                Ok(()) => {
                    let (tx, rx) = oneshot::channel();
                    st.waiters.insert(id.clone(), tx);
                    break (id, rx);
                }
                Err(OpenError::DuplicateId) => continue,
                Err(OpenError::TooMany | OpenError::TooManyForAgent) => {
                    return Err(err(ErrorCode::Denied, "等待回答的问题太多，这次提问被拒绝（每个 agent 最多同时 4 个）"));
                }
            }
        };
        let mut asking = Asking { node: self, id: id.clone(), done: false };
        let qaction = question_action(&me.name, Some(&id), ASK_CAPABILITY);
        self.audit_agent(&roster, self.me(), &principal, &qaction, Outcome::Ask);
        // R136：唤醒登记了推送的审批设备（`--to` 时只唤醒那一台）。
        self.push_wake_notify(to);
        let mut epoch = self.roster_epoch.subscribe();
        let sleep = tokio::time::sleep(Duration::from_millis(timeout_ms));
        tokio::pin!(sleep);
        let mut rx = rx;
        let outcome = loop {
            tokio::select! {
                r = &mut rx => break r.unwrap_or(QuestionOutcome::Cancelled { reason: "问题已取消".into() }),
                _ = &mut sleep => {
                    let mut st = self.questions.borrow_mut();
                    st.waiters.remove(&id);
                    // 计时器和系统时钟可能差几毫秒：按截止时间结案，保证超时一定发生、超时不会变成回答。
                    let at = Timestamp(self.system.now().0.max(deadline.0));
                    st.book.expire(at);
                    break st.book.outcome(&id).cloned().unwrap_or(QuestionOutcome::Timeout);
                }
                _ = server.tx.closed() => {
                    let mut st = self.questions.borrow_mut();
                    st.waiters.remove(&id);
                    st.book.cancel(&id, "提问方已断开", self.system.now());
                    break st.book.outcome(&id).cloned().unwrap_or(QuestionOutcome::Cancelled { reason: "提问方已断开".into() });
                }
                changed = epoch.changed() => {
                    // 名册变了（例如撤销了这个 agent）：凭据不再有效时结束挂起的问题。
                    let current = self.roster().unwrap_or_else(|| roster.clone());
                    if changed.is_err() || agent.cert.validate(&current, self.system.now()).is_err() {
                        let mut st = self.questions.borrow_mut();
                        st.waiters.remove(&id);
                        st.book.cancel(&id, "agent 的授权已撤销或失效", self.system.now());
                        // 名册通道关闭时 changed() 会立刻再次返回：这里一定结束，不空转。
                        break st.book.outcome(&id).cloned().unwrap_or(QuestionOutcome::Cancelled { reason: "agent 的授权已撤销或失效".into() });
                    }
                }
            }
        };
        asking.done = true;
        drop(asking);
        let roster = self.roster().unwrap_or(roster);
        // 交回回答前再验一次凭据：等待期间被撤销的 agent 拿不到回答。
        let outcome = match outcome {
            QuestionOutcome::Answered(_) if agent.cert.validate(&roster, self.system.now()).is_err() => {
                QuestionOutcome::Cancelled { reason: "agent 的授权已撤销或失效".into() }
            }
            other => other,
        };
        let audit = match &outcome {
            QuestionOutcome::Answered(_) => Outcome::Answered,
            QuestionOutcome::Declined { .. } => Outcome::Deny(DenyReason::DeniedByUser),
            QuestionOutcome::Timeout => Outcome::Deny(DenyReason::ApprovalTimeout),
            QuestionOutcome::Cancelled { .. } => match agent.cert.validate(&roster, self.system.now()) {
                Err(reason) => Outcome::Deny(reason),
                Ok(()) => Outcome::Deny(DenyReason::ApprovalCancelled),
            },
        };
        self.audit_agent(&roster, self.me(), &principal, &qaction, audit);
        if let (QuestionOutcome::Cancelled { .. }, Err(reason)) = (&outcome, agent.cert.validate(&roster, self.system.now())) {
            return Err(denied(&reason));
        }
        Ok(CtlResponse::HumanAnswer { node: me.name, id, spec, outcome })
    }

    /// 本机等待回答、对这个调用者可见的问题。
    pub(crate) fn question_list_local(&self, roster: &Roster, peer: NodeId, principal: &Principal) -> Vec<QuestionInfo> {
        let me = roster.device(self.me()).map(|d| d.name.clone()).unwrap_or_default();
        let now = self.system.now();
        self.questions
            .borrow()
            .book
            .pending(now)
            .into_iter()
            .filter(|q| visible_to(q, peer, principal))
            .map(|q| QuestionInfo {
                id: q.id,
                node: me.clone(),
                agent_label: q.agent_label,
                agent_id: q.agent,
                spec: q.spec,
                reason: q.reason,
                created_at: q.created_at,
                deadline: q.deadline,
            })
            .collect()
    }

    /// 回答本机的一个问题，把结局交给挂起的提问，并记下是谁回答的。
    pub(crate) fn question_answer_local(
        &self,
        roster: &Roster,
        by: NodeId,
        principal: &Principal,
        id: &str,
        reply: Reply,
    ) -> Result<QuestionOutcome, WireError> {
        let now = self.system.now();
        let result = {
            let mut st = self.questions.borrow_mut();
            if st.book.get(id).is_some_and(|q| !visible_to(q, by, principal)) {
                return Err(err(ErrorCode::NotFound, format!("没有问题 {id}")));
            }
            let r = st.book.answer(id, reply, now);
            if let Ok(outcome) = &r {
                if let Some(tx) = st.waiters.remove(id) {
                    let _ = tx.send(outcome.clone());
                }
            }
            r
        };
        match result {
            Ok(outcome) => {
                let me = roster.device(self.me()).map(|d| d.name.clone()).unwrap_or_default();
                let action = question_action(&me, Some(id), "approval.answer");
                self.audit_agent(roster, by, principal, &action, Outcome::Allow);
                Ok(outcome)
            }
            Err(AnswerError::NotFound) => Err(err(ErrorCode::NotFound, format!("没有问题 {id}"))),
            Err(AnswerError::AlreadyResolved(o)) => {
                Err(err(ErrorCode::InvalidState, format!("问题 {id} 已经有结局（{}），不能再回答", outcome_text(&o))))
            }
            Err(AnswerError::Invalid(why)) => Err(err(ErrorCode::InvalidInput, why)),
        }
    }

    /// 节点间的询问请求（`QuestionList`、`QuestionAnswer`）：和审批接口同样的门槛，agent 一律拒绝。
    pub(crate) fn handle_question_rpc(&self, roster: &Roster, peer: NodeId, principal: &Principal, body: &Request) -> Option<Response> {
        let what = match body {
            Request::QuestionList => "approval.list",
            Request::QuestionAnswer { .. } => "approval.answer",
            _ => return None,
        };
        if let Err(e) = self.approval_gate(roster, peer, principal, what) {
            return Some(Response::Error(e));
        }
        Some(match body {
            Request::QuestionList => Response::Questions(self.question_list_local(roster, peer, principal)),
            Request::QuestionAnswer { id, reply } => match self.question_answer_local(roster, peer, principal, id, reply.clone()) {
                Ok(outcome) => Response::QuestionAnswered { id: id.clone(), outcome },
                Err(e) => Response::Error(e),
            },
            _ => unreachable!("上面已经筛过"),
        })
    }

    /// `nexus questions ls`：问一台或所有设备。
    pub(crate) async fn ctl_question_list(&self, node: Option<&str>) -> Result<CtlResponse, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let devices = match node {
            Some(n) => vec![self.resolve(n)?],
            None => roster.devices.clone(),
        };
        let roster = &roster;
        let asks = devices.iter().map(|d| async move {
            if d.node_id == self.me() {
                return (d, Ok(Response::Questions(self.question_list_local(roster, self.me(), &Principal::Device))));
            }
            let r = tokio::time::timeout(REQUEST_TIMEOUT, self.request(d, Request::QuestionList, None)).await;
            (d, r.map_err(|_| ()).and_then(|r| r.map(|(resp, _)| resp).map_err(|_| ())))
        });
        let mut questions = Vec::new();
        let mut unreachable = Vec::new();
        for (d, reply) in futures_util::future::join_all(asks).await {
            match reply {
                Ok(Response::Questions(list)) => questions.extend(list),
                Ok(Response::Error(e)) if node.is_some() => return Err(e),
                // 不是这台设备的审批设备、或对方版本较旧：问遍时略过。
                Ok(Response::Error(_)) => {}
                Ok(other) => return Err(internal(format!("{} 的回应无法理解：{other:?}", d.name))),
                Err(()) if node.is_some() => return Err(err(ErrorCode::Unreachable, format!("连不上 {}", d.name))),
                Err(()) => unreachable.push(d.name.clone()),
            }
        }
        questions.sort_by(|a, b| (a.deadline, &a.node, &a.id).cmp(&(b.deadline, &b.node, &b.id)));
        Ok(CtlResponse::Questions { questions, unreachable })
    }

    /// `nexus questions answer|decline`：给了设备就只问它，否则依次问各设备直到找到这个问题。
    pub(crate) async fn ctl_question_answer(&self, node: Option<&str>, id: &str, reply: Reply) -> Result<CtlResponse, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let mut devices = match node {
            Some(n) => vec![self.resolve(n)?],
            None => roster.devices.clone(),
        };
        devices.sort_by_key(|d| d.node_id != self.me());
        let mut last = err(ErrorCode::NotFound, format!("在线的设备上都没有问题 {id}"));
        for d in &devices {
            let reply_msg = if d.node_id == self.me() {
                match self.question_answer_local(&roster, self.me(), &Principal::Device, id, reply.clone()) {
                    Ok(outcome) => Response::QuestionAnswered { id: id.to_string(), outcome },
                    Err(e) => Response::Error(e),
                }
            } else {
                let body = Request::QuestionAnswer { id: id.to_string(), reply: reply.clone() };
                match tokio::time::timeout(REQUEST_TIMEOUT, self.request(d, body, None)).await {
                    Ok(Ok((resp, _))) => resp,
                    _ if node.is_some() => return Err(err(ErrorCode::Unreachable, format!("连不上 {}", d.name))),
                    _ => continue,
                }
            };
            match reply_msg {
                Response::QuestionAnswered { id, outcome } => {
                    return Ok(CtlResponse::QuestionAnswered { node: d.name.clone(), id, outcome })
                }
                Response::Error(e) if e.code == ErrorCode::NotFound && node.is_none() => continue,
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
}
