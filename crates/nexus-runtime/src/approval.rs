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
use nexus_core_proto::approval::SignRequirement;
use nexus_core_proto::signed_approval::{self, SignerEnrollment, VerdictStatement};
use nexus_core_proto::webauthn::WebAuthnAssertion;
use nexus_wire::{
    hex_encode, ApprovalInfo, ApprovalInfoV2, ApprovalRuleInfo, CtlResponse, ErrorCode, Request, Response, SignerEnrollResult,
    SignerInfo, WebSignPurpose, WireError,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;
use tokio::sync::oneshot;

pub(crate) const KEY_APPROVAL: &str = "approval-v1";
/// 本机登记的签名审批设备（R137）。单独存放：旧的审批设置格式不变。
pub(crate) const KEY_SIGNERS: &str = "approval-signers-v1";
/// 登记为签名审批设备的网页通行密钥（R172）。单独存放：设备签名审批登记的格式不变。
pub(crate) const KEY_WEB_SIGNERS: &str = "approval-web-signers-v1";
/// 网页签名挑战的有效期：取挑战、做一次 Face ID / 指纹、交回，2 分钟足够。
const WEB_SIGN_VALIDITY_MS: u64 = 2 * 60 * 1000;

/// 一把登记为签名审批设备的网页通行密钥（R172）。它不是设备，没有节点标识：身份是名册里
/// 管理设备签过名的通行密钥（凭据编号），公钥和依赖方在验签时从当前名册取（被撤销即失效）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct WebSignerRecord {
    pub credential_id: Vec<u8>,
    /// 登记时的通行密钥名字（只用于显示；判定按凭据编号）。
    pub label: String,
    pub enrolled_at: Timestamp,
    /// 上次接受的签名计数：之后的签名必须更大（一直为 0 的认证器除外）。
    pub sign_count: u32,
}

/// 限时放行与记住的拒绝（R200）。只落这两类；pending、waiters、recent 留在内存里。
pub(crate) const KEY_APPROVAL_BOOK: &str = "approval-book-v1";

/// 落盘的审批规则（R200）：身份（agent 公钥 + 动作）、到期时间、签名放行标记与拒绝说明。
/// 不含 `ApprovalRequest` 的自由文本 `reason`。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct BookStore {
    #[serde(default)]
    pub grants: Vec<nexus_core_proto::approval::TempGrant>,
    #[serde(default)]
    pub denials: Vec<nexus_core_proto::approval::TempDenial>,
}

/// 一台登记的签名审批设备（R137）。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct SignerRecord {
    pub device: NodeId,
    pub enrollment: SignerEnrollment,
    pub enrolled_at: Timestamp,
}

/// 持久化的签名审批登记（R137）。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(crate) struct SignerStore {
    /// 接受软件密钥登记（只用于测试），默认关。
    pub allow_software: bool,
    pub signers: Vec<SignerRecord>,
}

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
    pub signers: SignerStore,
    pub web_signers: Vec<WebSignerRecord>,
}

impl ApprovalState {
    pub fn load<S: System>(sys: &S) -> std::io::Result<Self> {
        let mut book = ApprovalBook::default();
        // R200：恢复限时放行与记住的拒绝，丢掉已过期的；旧数据目录没有这个 key 时当作空。
        let store: Option<BookStore> = load(sys, KEY_APPROVAL_BOOK)?;
        if let Some(store) = store {
            book.import_remembered(store.grants, store.denials, sys.now());
        }
        Ok(Self {
            book,
            config: load(sys, KEY_APPROVAL)?.unwrap_or_default(),
            signers: load(sys, KEY_SIGNERS)?.unwrap_or_default(),
            web_signers: load(sys, KEY_WEB_SIGNERS)?.unwrap_or_default(),
            ..Default::default()
        })
    }
}

/// 把仍有效的限时放行与记住的拒绝写回磁盘（R200）。写失败不改变已经生效的裁决，只返回错误。
fn save_book<S: System>(sys: &S, book: &mut ApprovalBook) -> Result<(), WireError> {
    let (grants, denials) = book.export_remembered(sys.now());
    save(sys, KEY_APPROVAL_BOOK, &BookStore { grants, denials }).map_err(internal)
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

pub(crate) fn approval_action(me: &str, what: &str) -> Action {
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
        self.gate_with(roster, peer, principal, action, None)
    }

    /// 同 [`Self::gate`]；`force` 有值时（Vault 条目标了需本人签名释放，R138）agent 的访问即使有允许授权也要签名放行。
    pub(crate) fn gate_with(
        &self,
        roster: &Roster,
        peer: NodeId,
        principal: &Principal,
        action: &Action,
        force: Option<&SignRequirement>,
    ) -> Result<Gate, WireError> {
        let now = self.system.now();
        let ctx = Context { roster, me: self.me(), now };
        let mut verdict = authz::decide(&ctx, peer, principal, action);
        if force.is_some() && verdict.outcome == Outcome::Allow && matches!(principal, Principal::Agent { .. }) {
            verdict.outcome = Outcome::Ask;
            verdict.audit.outcome = Outcome::Ask;
        }
        let need_signature = force.is_some() || authz::requires_signature(principal, action);
        if let (Outcome::Allow | Outcome::Ask, Principal::Agent { cert, assertion, .. }) = (&verdict.outcome, principal) {
            if !self.replay.borrow_mut().first_use(&cert.cert.agent, assertion, now) {
                verdict.outcome = Outcome::Deny(DenyReason::Replayed);
                verdict.audit.outcome = verdict.outcome.clone();
            }
        }
        if let (Outcome::Ask, Principal::Agent { cert, .. }) = (&verdict.outcome, principal) {
            let covered = {
                let book = &mut self.approvals.borrow_mut().book;
                if need_signature {
                    book.temp_allows_signed(&cert.cert.agent, action, now)
                } else {
                    book.temp_allows(&cert.cert.agent, action, now)
                }
            };
            if covered {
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
        self.wait_approval_with(peer, principal, action, detail, reason, None).await
    }

    /// 同 [`Self::wait_approval`]；`force` 是 Vault 条目的签名释放要求（R138）。agent 证书里的 `sign` 授权
    /// （R137）也会让审批单需要签名，上限为 24 小时。
    pub(crate) async fn wait_approval_with(
        &self,
        peer: NodeId,
        principal: &Principal,
        action: &Action,
        detail: String,
        reason: Option<String>,
        force: Option<SignRequirement>,
    ) -> Result<(), WireError> {
        let signature = force.or_else(|| {
            authz::requires_signature(principal, action)
                .then_some(SignRequirement { max_ttl_ms: nexus_core_proto::approval::MAX_GRANT_TTL_MS })
        });
        self.wait_approval_inner(peer, principal, action, detail, reason, signature, false).await
    }

    /// 按次审批单（R141 手机传感器）：只能在本机裁决，只能单次放行或拒绝；不看限时放行、不要签名。
    pub(crate) async fn wait_approval_per_call(
        &self,
        peer: NodeId,
        principal: &Principal,
        action: &Action,
        detail: String,
        reason: Option<String>,
    ) -> Result<(), WireError> {
        self.wait_approval_inner(peer, principal, action, detail, reason, None, true).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn wait_approval_inner(
        &self,
        peer: NodeId,
        principal: &Principal,
        action: &Action,
        detail: String,
        reason: Option<String>,
        signature: Option<SignRequirement>,
        per_call: bool,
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
                signature: signature.clone(),
                per_call,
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
        // R136：唤醒登记了推送的审批设备。按次审批单（R141）只能在本机裁决，不推送。
        if !per_call {
            self.push_wake_notify(None);
        }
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
            Request::ApprovalListV2 => "approval.list",
            Request::ApprovalDecideSigned { .. } | Request::ApprovalSignerEnroll(_) | Request::ApprovalSignerRemove => "approval.decide",
            Request::WebSignerStatus | Request::WebSignPrepare(_) => "approval.list",
            Request::WebSignerEnroll { .. } | Request::WebSignerRemove | Request::ApprovalDecideWebSigned { .. } => "approval.decide",
            _ => return None,
        };
        if let Err(e) = self.approval_gate(roster, peer, principal, what) {
            return Some(Response::Error(e));
        }
        Some(match body {
            Request::ApprovalList => Response::Approvals(self.approval_list_local(roster, peer)),
            Request::ApprovalDecide { id, decision } => match self.approval_decide_local(roster, peer, principal, id, decision.clone()) {
                Ok(outcome) => Response::ApprovalDecided { id: id.clone(), outcome },
                Err(e) => Response::Error(e),
            },
            Request::ApprovalRevokeGrants { agent } => {
                let mut st = self.approvals.borrow_mut();
                let count = st.book.revoke_grants(agent.as_ref()) as u32;
                let _ = save_book(&self.system, &mut st.book);
                Response::ApprovalGrantsRevoked { count }
            }
            Request::ApprovalRules => Response::ApprovalRules(self.approval_rules_local()),
            Request::ApprovalListV2 => Response::ApprovalsV2(self.approval_list_v2_local(roster, peer)),
            Request::ApprovalDecideSigned { id, decision, signed_at, not_after, signature } => {
                match self.approval_decide_signed_local(roster, peer, principal, id, decision.clone(), *signed_at, *not_after, signature) {
                    Ok(outcome) => Response::ApprovalDecided { id: id.clone(), outcome },
                    Err(e) => Response::Error(e),
                }
            }
            Request::ApprovalSignerEnroll(enrollment) => match self.signer_enroll_local(roster, peer, principal, enrollment.clone()) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error(e),
            },
            Request::ApprovalSignerRemove => match self.signer_remove_local(roster, peer, principal) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error(e),
            },
            Request::WebSignerStatus => match self.web_signer_of(principal) {
                Ok((credential_id, _)) => Response::WebSigner { enrolled: self.web_signer_record(&credential_id).is_some() },
                Err(e) => Response::Error(e),
            },
            Request::WebSignPrepare(purpose) => match self.web_sign_prepare(roster, peer, principal, purpose) {
                Ok(r) => r,
                Err(e) => Response::Error(e),
            },
            Request::WebSignerEnroll { signed_at, not_after, assertion } => {
                match self.web_signer_enroll_local(roster, peer, principal, *signed_at, *not_after, assertion) {
                    Ok(()) => Response::Ok,
                    Err(e) => Response::Error(e),
                }
            }
            Request::WebSignerRemove => match self.web_signer_remove_local(roster, peer, principal) {
                Ok(()) => Response::Ok,
                Err(e) => Response::Error(e),
            },
            Request::ApprovalDecideWebSigned { id, decision, signed_at, not_after, assertion } => {
                match self.approval_decide_web_signed_local(roster, peer, principal, id, decision.clone(), *signed_at, *not_after, assertion) {
                    Ok(outcome) => Response::ApprovalDecided { id: id.clone(), outcome },
                    Err(e) => Response::Error(e),
                }
            }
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

    /// `viewer` 是来问的设备：按次审批单（R141）只给本机看。
    pub(crate) fn approval_list_local(&self, roster: &Roster, viewer: NodeId) -> Vec<ApprovalInfo> {
        let me = roster.device(self.me()).map(|d| d.name.clone()).unwrap_or_default();
        let now = self.system.now();
        let local = viewer == self.me();
        let name = |id: NodeId| roster.device(id).map(|d| d.name.clone()).unwrap_or_else(|| id.short());
        self.approvals
            .borrow()
            .book
            .pending(now)
            .into_iter()
            .filter(|r| local || !r.per_call)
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
        self.per_call_local_only(roster, by, principal, id)?;
        let now = self.system.now();
        // R172：登记为签名审批设备的网页通行密钥拒绝时不需要签名（放行仍要）。旧客户端和没登记的仍按 R137 要签名。
        let unsigned_deny_ok = matches!(decision, Decision::Deny { .. })
            && self.web_signer_of(principal).is_ok_and(|(cred, _)| self.web_signer_record(&cred).is_some());
        let result = {
            let mut st = self.approvals.borrow_mut();
            let r = if unsigned_deny_ok { st.book.decide_signed(id, decision, now) } else { st.book.decide(id, decision, now) };
            if r.is_ok() {
                // R200：记住的放行/拒绝落盘，重启后仍然有效。
                let _ = save_book(&self.system, &mut st.book);
            }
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
            Err(DecideError::SignatureRequired) => {
                // 没有签名的裁决：旧版本客户端、网页登录、命令行或本机。单子保持等待，记审计（R137）。
                let me = roster.device(self.me()).map(|d| d.name.clone()).unwrap_or_default();
                self.audit_decide(roster, by, principal, id, Outcome::Deny(DenyReason::SignatureRequired));
                Err(err(
                    ErrorCode::Denied,
                    format!(
                        "{me} 上的审批单 {id} 需要本人签名确认：只能在登记的签名审批设备（手机）上用强生物识别放行；\
                         命令行、网页登录和旧版本客户端的裁决不被接受"
                    ),
                ))
            }
        }
    }

    /// 按次审批单（R141 手机传感器）只能在本机裁决：别的设备、网页登录一律拒绝并记审计，单子保持等待。
    /// 对它们来说这张单子不存在（列表里也看不到），回答与“没有这张单子”一致。
    fn per_call_local_only(&self, roster: &Roster, by: NodeId, principal: &Principal, id: &str) -> Result<(), WireError> {
        let per_call = self.approvals.borrow().book.pending_request(id).is_some_and(|r| r.per_call);
        if per_call && (by != self.me() || !matches!(principal, Principal::Device)) {
            self.audit_decide(roster, by, principal, id, Outcome::Deny(DenyReason::NotApprover));
            return Err(err(ErrorCode::NotFound, format!("没有审批单 {id}（手机传感器的审批单只能在手机本机裁决）")));
        }
        Ok(())
    }

    /// 记一条针对审批单 `id` 的裁决审计（资源 `<本机>/approval/<编号>`）。
    fn audit_decide(&self, roster: &Roster, by: NodeId, principal: &Principal, id: &str, outcome: Outcome) {
        let me = roster.device(self.me()).map(|d| d.name.clone()).unwrap_or_default();
        let mut action = approval_action(&me, "approval.decide");
        if let Ok(res) = ResourcePath::parse(&format!("{me}/approval/{id}")) {
            action.resource = res;
        }
        self.audit_agent(roster, by, principal, &action, outcome);
    }

    /// 带签名要求的待审批单（R137）。
    pub(crate) fn approval_list_v2_local(&self, roster: &Roster, viewer: NodeId) -> Vec<ApprovalInfoV2> {
        let infos = self.approval_list_local(roster, viewer);
        let st = self.approvals.borrow();
        infos
            .into_iter()
            .map(|info| {
                let signature = st.book.pending_request(&info.id).and_then(|r| r.signature.clone());
                ApprovalInfoV2 { info, signature }
            })
            .collect()
    }

    /// 验证并执行一份签名裁决（R137）。只接受以设备身份发来、登记为签名审批设备的审批设备；
    /// 签名内容由本机按自己的审批单重建。任何不通过都不改变审批单，并记审计。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn approval_decide_signed_local(
        &self,
        roster: &Roster,
        by: NodeId,
        principal: &Principal,
        id: &str,
        decision: Decision,
        signed_at: Timestamp,
        not_after: Timestamp,
        signature: &[u8],
    ) -> Result<Resolution, WireError> {
        self.per_call_local_only(roster, by, principal, id)?;
        let me = roster.device(self.me()).map(|d| d.name.clone()).unwrap_or_default();
        if !matches!(principal, Principal::Device) {
            self.audit_decide(roster, by, principal, id, Outcome::Deny(DenyReason::SignerNotEnrolled));
            return Err(err(ErrorCode::Denied, "访问被拒绝：只有登记的签名审批设备能提交签名裁决"));
        }
        let key = {
            let st = self.approvals.borrow();
            st.signers.signers.iter().find(|s| s.device == by).map(|s| s.enrollment.key.clone())
        };
        let Some(key) = key else {
            self.audit_decide(roster, by, principal, id, Outcome::Deny(DenyReason::SignerNotEnrolled));
            let who = roster.device(by).map(|d| d.name.clone()).unwrap_or_else(|| by.short());
            return Err(err(
                ErrorCode::Denied,
                format!("访问被拒绝：{who} 不是 {me} 的签名审批设备（在手机上「安全与凭据 → 签名审批」里登记；生物识别变化后要重新登记）"),
            ));
        };
        let now = self.system.now();
        let request = self.approvals.borrow().book.pending_request(id).cloned();
        let Some(request) = request else {
            // 没有这张单子或已有结局：交给普通裁决给出一致的回答。
            return match self.approvals.borrow().book.resolution(id).cloned() {
                Some(r) => Err(err(ErrorCode::InvalidState, format!("审批单 {id} 已经有结局（{}），不能再裁决", resolution_text(&r)))),
                None => Err(err(ErrorCode::NotFound, format!("没有审批单 {id}"))),
            };
        };
        let statement = VerdictStatement {
            ticket: id.to_string(),
            target: self.me(),
            signer: by,
            agent: request.agent,
            capability: request.action.capability.as_str().to_string(),
            resource: request.action.resource.as_str().to_string(),
            decision: decision.clone(),
            signed_at,
            not_after,
        };
        if let Err(e) = signed_approval::verify(&key, &statement, signature, now) {
            self.audit_decide(roster, by, principal, id, Outcome::Deny(DenyReason::BadApprovalSignature));
            return Err(err(ErrorCode::Denied, format!("签名裁决不被接受：{}", e.text())));
        }
        let result = {
            let mut st = self.approvals.borrow_mut();
            let r = st.book.decide_signed(id, decision, now);
            if r.is_ok() {
                let _ = save_book(&self.system, &mut st.book);
            }
            if let Ok(resolution) = &r {
                if let Some(tx) = st.waiters.remove(id) {
                    let _ = tx.send(resolution.clone());
                }
            }
            r
        };
        match result {
            Ok(resolution) => {
                self.audit_decide(roster, by, principal, id, Outcome::Allow);
                Ok(resolution)
            }
            Err(DecideError::NotFound) => Err(err(ErrorCode::NotFound, format!("没有审批单 {id}"))),
            Err(DecideError::AlreadyResolved(r)) => {
                Err(err(ErrorCode::InvalidState, format!("审批单 {id} 已经有结局（{}），不能再裁决", resolution_text(&r))))
            }
            Err(DecideError::Invalid(why)) => Err(err(ErrorCode::InvalidInput, why)),
            Err(DecideError::SignatureRequired) => Err(internal("签名裁决不应要求签名")),
        }
    }

    fn signer_action(&self, roster: &Roster, what: &str) -> Action {
        let me = roster.device(self.me()).map(|d| d.name.clone()).unwrap_or_default();
        let mut action = approval_action(&me, what);
        if let Ok(res) = ResourcePath::parse(&format!("{me}/approval/signer")) {
            action.resource = res;
        }
        action
    }

    /// 把 `by` 登记为本机的签名审批设备（R137），已登记的换成新密钥。审批资格已由 `approval_gate` 判定；
    /// 这里只接受设备身份，并检查密钥要求强生物识别、生物识别变化后失效。
    pub(crate) fn signer_enroll_local(
        &self,
        roster: &Roster,
        by: NodeId,
        principal: &Principal,
        enrollment: SignerEnrollment,
    ) -> Result<(), WireError> {
        let action = self.signer_action(roster, "approval.signer.enroll");
        if !matches!(principal, Principal::Device) {
            self.audit_agent(roster, by, principal, &action, Outcome::Deny(DenyReason::NotApprover));
            return Err(err(ErrorCode::Denied, "访问被拒绝：只有设备本身能登记为签名审批设备（网页登录不行）"));
        }
        let allow_software = self.approvals.borrow().signers.allow_software;
        if let Err(e) = signed_approval::check_enrollment(&enrollment, allow_software) {
            self.audit_agent(roster, by, principal, &action, Outcome::Deny(DenyReason::SignerNotEnrolled));
            return Err(err(ErrorCode::InvalidInput, e.text()));
        }
        {
            let mut st = self.approvals.borrow_mut();
            st.signers.signers.retain(|s| s.device != by);
            st.signers.signers.push(SignerRecord { device: by, enrollment, enrolled_at: self.system.now() });
            save(&self.system, KEY_SIGNERS, &st.signers).map_err(internal)?;
        }
        self.audit_agent(roster, by, principal, &action, Outcome::Allow);
        Ok(())
    }

    /// 取消 `by` 在本机的签名审批登记（R137）。没有登记时也算成功。
    pub(crate) fn signer_remove_local(&self, roster: &Roster, by: NodeId, principal: &Principal) -> Result<(), WireError> {
        if !matches!(principal, Principal::Device) {
            return Err(err(ErrorCode::Denied, "访问被拒绝：只有设备本身能取消签名审批登记"));
        }
        let removed = {
            let mut st = self.approvals.borrow_mut();
            let before = st.signers.signers.len();
            st.signers.signers.retain(|s| s.device != by);
            let removed = st.signers.signers.len() != before;
            if removed {
                save(&self.system, KEY_SIGNERS, &st.signers).map_err(internal)?;
            }
            removed
        };
        if removed {
            let action = self.signer_action(roster, "approval.signer.remove");
            self.audit_agent(roster, by, principal, &action, Outcome::Allow);
        }
        Ok(())
    }

    // ------------------------------------------------------------ 网页通行密钥签名审批（R172）

    /// 网页登录的通行密钥：（凭据编号，名字）。其他主体（设备、agent）不能用网页签名接口。
    fn web_signer_of(&self, principal: &Principal) -> Result<(Vec<u8>, String), WireError> {
        match principal {
            Principal::Web { session } => Ok((session.session.credential_id.clone(), session.session.label.clone())),
            _ => Err(err(ErrorCode::Denied, "访问被拒绝：只有网页登录的通行密钥能用网页签名审批")),
        }
    }

    fn web_signer_record(&self, credential_id: &[u8]) -> Option<WebSignerRecord> {
        self.approvals.borrow().web_signers.iter().find(|r| r.credential_id == credential_id).cloned()
    }

    fn save_web_signers(&self) -> Result<(), WireError> {
        save(&self.system, KEY_WEB_SIGNERS, &self.approvals.borrow().web_signers).map_err(internal)
    }

    fn not_web_signer(&self, roster: &Roster, label: &str) -> WireError {
        let me = roster.device(self.me()).map(|d| d.name.clone()).unwrap_or_default();
        err(
            ErrorCode::Denied,
            format!("访问被拒绝：通行密钥 {label} 不是 {me} 的签名审批设备（在网页门户「收件箱 → 签名审批设备」里登记）"),
        )
    }

    /// 重建网页签名裁决的签名内容：签名者是浏览器这次的临时身份。没有这张待审批单时给出与普通裁决一致的回答。
    fn web_statement(&self, browser: NodeId, id: &str, decision: Decision, signed_at: Timestamp, not_after: Timestamp) -> Result<VerdictStatement, WireError> {
        let request = self.approvals.borrow().book.pending_request(id).cloned();
        let Some(request) = request else {
            return match self.approvals.borrow().book.resolution(id).cloned() {
                Some(r) => Err(err(ErrorCode::InvalidState, format!("审批单 {id} 已经有结局（{}），不能再裁决", resolution_text(&r)))),
                None => Err(err(ErrorCode::NotFound, format!("没有审批单 {id}"))),
            };
        };
        Ok(VerdictStatement {
            ticket: id.to_string(),
            target: self.me(),
            signer: browser,
            agent: request.agent,
            capability: request.action.capability.as_str().to_string(),
            resource: request.action.resource.as_str().to_string(),
            decision,
            signed_at,
            not_after,
        })
    }

    /// 给出一个网页签名挑战（登记或裁决）。裁决的挑战只发给已登记的通行密钥：没登记时直接说明（记审计），
    /// 免得用户做完一次 Face ID 才被拒。
    fn web_sign_prepare(&self, roster: &Roster, browser: NodeId, principal: &Principal, purpose: &WebSignPurpose) -> Result<Response, WireError> {
        let (credential_id, label) = self.web_signer_of(principal)?;
        let signed_at = self.system.now();
        let not_after = Timestamp(signed_at.0 + WEB_SIGN_VALIDITY_MS);
        let challenge = match purpose {
            WebSignPurpose::Enroll => signed_approval::web_enroll_challenge(self.me(), browser, &credential_id, signed_at, not_after),
            WebSignPurpose::Verdict { id, decision } => {
                self.per_call_local_only(roster, browser, principal, id)?;
                if self.web_signer_record(&credential_id).is_none() {
                    self.audit_decide(roster, browser, principal, id, Outcome::Deny(DenyReason::SignerNotEnrolled));
                    return Err(self.not_web_signer(roster, &label));
                }
                signed_approval::web_verdict_challenge(&self.web_statement(browser, id, decision.clone(), signed_at, not_after)?)
            }
        };
        Ok(Response::WebSignChallenge { signed_at, not_after, challenge: challenge.to_vec() })
    }

    /// 名册里这把通行密钥的公钥与依赖方：被撤销后没有。
    fn web_key(roster: &Roster, credential_id: &[u8]) -> Option<(nexus_core_proto::webauthn::P256Key, String)> {
        roster.web_keys.iter().find(|k| k.credential_id == credential_id).map(|k| (k.public_key.clone(), k.rp_id.clone()))
    }

    /// 把这次登录的通行密钥登记为本机的签名审批设备（R172）：要一次带 UV 的断言，挑战绑定本机、浏览器和凭据。
    pub(crate) fn web_signer_enroll_local(
        &self,
        roster: &Roster,
        browser: NodeId,
        principal: &Principal,
        signed_at: Timestamp,
        not_after: Timestamp,
        assertion: &WebAuthnAssertion,
    ) -> Result<(), WireError> {
        let action = self.signer_action(roster, "approval.signer.enroll");
        let (credential_id, label) = self.web_signer_of(principal)?;
        let Some((key, rp_id)) = Self::web_key(roster, &credential_id) else {
            self.audit_agent(roster, browser, principal, &action, Outcome::Deny(DenyReason::SignerNotEnrolled));
            return Err(err(ErrorCode::Denied, "访问被拒绝：名册里没有这把通行密钥（可能已被撤销）"));
        };
        let last = self.web_signer_record(&credential_id).map_or(0, |r| r.sign_count);
        let challenge = signed_approval::web_enroll_challenge(self.me(), browser, &credential_id, signed_at, not_after);
        let count = match signed_approval::verify_web(&key, &rp_id, &credential_id, &challenge, signed_at, not_after, assertion, last, self.system.now()) {
            Ok(count) => count,
            Err(e) => {
                self.audit_agent(roster, browser, principal, &action, Outcome::Deny(DenyReason::BadApprovalSignature));
                return Err(err(ErrorCode::Denied, format!("不能登记为签名审批设备：{}", e.text())));
            }
        };
        {
            let mut st = self.approvals.borrow_mut();
            st.web_signers.retain(|r| r.credential_id != credential_id);
            st.web_signers.push(WebSignerRecord { credential_id, label, enrolled_at: self.system.now(), sign_count: count });
        }
        self.save_web_signers()?;
        self.audit_agent(roster, browser, principal, &action, Outcome::Allow);
        Ok(())
    }

    /// 取消这次登录的通行密钥在本机的签名审批登记（R172）。没有登记也算成功。
    pub(crate) fn web_signer_remove_local(&self, roster: &Roster, browser: NodeId, principal: &Principal) -> Result<(), WireError> {
        let (credential_id, _) = self.web_signer_of(principal)?;
        let removed = {
            let mut st = self.approvals.borrow_mut();
            let before = st.web_signers.len();
            st.web_signers.retain(|r| r.credential_id != credential_id);
            st.web_signers.len() != before
        };
        if removed {
            self.save_web_signers()?;
            let action = self.signer_action(roster, "approval.signer.remove");
            self.audit_agent(roster, browser, principal, &action, Outcome::Allow);
        }
        Ok(())
    }

    /// 验证并执行一份网页通行密钥签名的裁决（R172）。任何不通过都不改变审批单，并记审计。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn approval_decide_web_signed_local(
        &self,
        roster: &Roster,
        browser: NodeId,
        principal: &Principal,
        id: &str,
        decision: Decision,
        signed_at: Timestamp,
        not_after: Timestamp,
        assertion: &WebAuthnAssertion,
    ) -> Result<Resolution, WireError> {
        self.per_call_local_only(roster, browser, principal, id)?;
        let (credential_id, label) = self.web_signer_of(principal)?;
        let record = self.web_signer_record(&credential_id);
        let key = Self::web_key(roster, &credential_id);
        let (Some(record), Some((key, rp_id))) = (record, key) else {
            self.audit_decide(roster, browser, principal, id, Outcome::Deny(DenyReason::SignerNotEnrolled));
            return Err(self.not_web_signer(roster, &label));
        };
        let statement = self.web_statement(browser, id, decision.clone(), signed_at, not_after)?;
        let challenge = signed_approval::web_verdict_challenge(&statement);
        let now = self.system.now();
        let count = match signed_approval::verify_web(&key, &rp_id, &credential_id, &challenge, signed_at, not_after, assertion, record.sign_count, now) {
            Ok(count) => count,
            Err(e) => {
                self.audit_decide(roster, browser, principal, id, Outcome::Deny(DenyReason::BadApprovalSignature));
                return Err(err(ErrorCode::Denied, format!("签名裁决不被接受：{}", e.text())));
            }
        };
        let result = {
            let mut st = self.approvals.borrow_mut();
            let r = st.book.decide_signed(id, decision, now);
            if let Ok(resolution) = &r {
                if let Some(tx) = st.waiters.remove(id) {
                    let _ = tx.send(resolution.clone());
                }
            }
            r
        };
        match result {
            Ok(resolution) => {
                // 只有生效的签名才推进计数：被拒的裁决（例如限时超过上限）不消耗计数。
                if let Some(r) = self.approvals.borrow_mut().web_signers.iter_mut().find(|r| r.credential_id == credential_id) {
                    r.sign_count = count;
                }
                self.save_web_signers()?;
                self.audit_decide(roster, browser, principal, id, Outcome::Allow);
                Ok(resolution)
            }
            Err(DecideError::NotFound) => Err(err(ErrorCode::NotFound, format!("没有审批单 {id}"))),
            Err(DecideError::AlreadyResolved(r)) => {
                Err(err(ErrorCode::InvalidState, format!("审批单 {id} 已经有结局（{}），不能再裁决", resolution_text(&r))))
            }
            Err(DecideError::Invalid(why)) => Err(err(ErrorCode::InvalidInput, why)),
            Err(DecideError::SignatureRequired) => Err(internal("签名裁决不应要求签名")),
        }
    }

    fn signers_response(&self, roster: &Roster) -> CtlResponse {
        let st = self.approvals.borrow();
        let mut signers: Vec<SignerInfo> = st
            .signers
            .signers
            .iter()
            .map(|s| SignerInfo {
                device: roster.device(s.device).map(|d| d.name.clone()).unwrap_or_else(|| s.device.short()),
                kind: s.enrollment.kind.clone(),
                label: s.enrollment.label.clone(),
                enrolled_at: s.enrolled_at,
            })
            .collect();
        signers.extend(st.web_signers.iter().filter_map(|r| {
            let key = roster.web_keys.iter().find(|k| k.credential_id == r.credential_id)?;
            Some(SignerInfo { device: key.label.clone(), kind: signed_approval::SignerKind::Passkey, label: key.rp_id.clone(), enrolled_at: r.enrolled_at })
        }));
        signers.sort_by(|a, b| a.device.cmp(&b.device));
        CtlResponse::Signers { signers, allow_software: st.signers.allow_software }
    }

    /// `nexus approval signer ls`：本机登记的签名审批设备。
    pub(crate) fn ctl_signer_list(&self) -> Result<CtlResponse, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        Ok(self.signers_response(&roster))
    }

    /// `nexus approval signer rm <设备>`：本机主人移除一台设备的签名审批登记。
    pub(crate) fn ctl_signer_remove(&self, device: &str) -> Result<CtlResponse, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        // 网页通行密钥（R172）按名字移除。
        if let Some(key) = roster.web_key(device) {
            let removed = {
                let mut st = self.approvals.borrow_mut();
                let before = st.web_signers.len();
                st.web_signers.retain(|r| r.credential_id != key.credential_id);
                st.web_signers.len() != before
            };
            if removed {
                self.save_web_signers()?;
                let action = self.signer_action(&roster, "approval.signer.remove");
                self.audit_agent(&roster, self.me(), &Principal::Device, &action, Outcome::Allow);
                return Ok(self.signers_response(&roster));
            }
        }
        let target = match self.resolve(device) {
            Ok(d) => Some(d.node_id),
            // 已被吊销、不在名册里的设备：按短标识或完整标识匹配。
            Err(_) => self.approvals.borrow().signers.signers.iter().map(|s| s.device).find(|n| n.short() == device || n.to_string() == device),
        };
        let Some(target) = target else { return Err(err(ErrorCode::NotFound, format!("没有登记的签名审批设备 {device}"))) };
        let removed = {
            let mut st = self.approvals.borrow_mut();
            let before = st.signers.signers.len();
            st.signers.signers.retain(|s| s.device != target);
            let removed = st.signers.signers.len() != before;
            if removed {
                save(&self.system, KEY_SIGNERS, &st.signers).map_err(internal)?;
            }
            removed
        };
        if !removed {
            return Err(err(ErrorCode::NotFound, format!("{device} 不是本机的签名审批设备")));
        }
        let action = self.signer_action(&roster, "approval.signer.remove");
        self.audit_agent(&roster, self.me(), &Principal::Device, &action, Outcome::Allow);
        Ok(self.signers_response(&roster))
    }

    /// `nexus approval signer allow-software on|off`：只在测试时打开。
    pub(crate) fn ctl_signer_allow_software(&self, on: Option<bool>) -> Result<CtlResponse, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        if let Some(on) = on {
            let mut st = self.approvals.borrow_mut();
            st.signers.allow_software = on;
            if !on {
                // 关掉后，已登记的软件密钥一并失效。
                st.signers.signers.retain(|s| s.enrollment.kind != signed_approval::SignerKind::Software);
            }
            save(&self.system, KEY_SIGNERS, &st.signers).map_err(internal)?;
        }
        Ok(self.signers_response(&roster))
    }

    /// `nexus approval signer enroll` / Android 登记：把本机登记为各设备的签名审批设备（R137）。
    pub(crate) async fn ctl_signer_enroll(&self, enrollment: Option<SignerEnrollment>, nodes: &[String]) -> Result<CtlResponse, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let devices = if nodes.is_empty() {
            roster.devices.clone()
        } else {
            nodes.iter().map(|n| self.resolve(n)).collect::<Result<Vec<_>, _>>()?
        };
        let mut results = Vec::new();
        for d in &devices {
            let reply = if d.node_id == self.me() {
                match &enrollment {
                    Some(e) => self.signer_enroll_local(&roster, self.me(), &Principal::Device, e.clone()),
                    None => self.signer_remove_local(&roster, self.me(), &Principal::Device),
                }
            } else {
                let body = match &enrollment {
                    Some(e) => Request::ApprovalSignerEnroll(e.clone()),
                    None => Request::ApprovalSignerRemove,
                };
                match tokio::time::timeout(REQUEST_TIMEOUT, self.request(d, body, None)).await {
                    Ok(Ok((Response::Ok, _))) => Ok(()),
                    Ok(Ok((Response::Error(e), _))) if e.code == ErrorCode::UnsupportedVersion => Err(err(
                        ErrorCode::UnsupportedVersion,
                        format!("{} 的版本较旧，不支持签名审批（升级 {} 后重新登记）", d.name, d.name),
                    )),
                    Ok(Ok((Response::Error(e), _))) => Err(e),
                    Ok(Ok((other, _))) => Err(internal(format!("{} 的回应无法理解：{other:?}", d.name))),
                    _ => Err(err(ErrorCode::Unreachable, format!("连不上 {}", d.name))),
                }
            };
            results.push(SignerEnrollResult { node: d.name.clone(), error: reply.err() });
        }
        Ok(CtlResponse::SignerEnrolled(results))
    }

    /// `nexus approval ls`（R137 起）：带签名要求的列表，旧设备退回 `ApprovalList`。
    pub(crate) async fn ctl_approval_list_v2(&self, node: Option<&str>) -> Result<CtlResponse, WireError> {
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
                return (d, Ok(Response::ApprovalsV2(self.approval_list_v2_local(roster, self.me()))));
            }
            let ask = |body: Request| async move {
                tokio::time::timeout(REQUEST_TIMEOUT, self.request(d, body, None))
                    .await
                    .map_err(|_| ())
                    .and_then(|r| r.map(|(resp, _)| resp).map_err(|_| ()))
            };
            match ask(Request::ApprovalListV2).await {
                // 旧设备不认识签名审批：它的审批单都是普通的。
                Ok(Response::Error(e)) if e.code == ErrorCode::UnsupportedVersion => (d, ask(Request::ApprovalList).await),
                other => (d, other),
            }
        });
        for (d, reply) in futures_util::future::join_all(asks).await {
            match reply {
                Ok(Response::ApprovalsV2(list)) => approvals.extend(list),
                Ok(Response::Approvals(list)) => approvals.extend(list.into_iter().map(|info| ApprovalInfoV2 { info, signature: None })),
                Ok(Response::Error(e)) if node.is_some() => return Err(e),
                Ok(Response::Error(_)) => {}
                Ok(other) => return Err(internal(format!("{} 的回应无法理解：{other:?}", d.name))),
                Err(()) if node.is_some() => return Err(err(ErrorCode::Unreachable, format!("连不上 {}", d.name))),
                Err(()) => unreachable.push(d.name.clone()),
            }
        }
        approvals.sort_by(|a, b| (a.info.deadline, &a.info.node, &a.info.id).cmp(&(b.info.deadline, &b.info.node, &b.info.id)));
        Ok(CtlResponse::ApprovalsV2 { approvals, unreachable })
    }

    /// 准备签名裁决（R137）：找到审批单，按它、目标设备和本机身份生成签名内容。签名 60 秒内有效。
    pub(crate) async fn ctl_approval_sign_prepare(&self, node: Option<&str>, id: &str, decision: Decision) -> Result<CtlResponse, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let CtlResponse::ApprovalsV2 { approvals, .. } = self.ctl_approval_list_v2(node).await? else {
            return Err(internal("审批单列表的回应无法理解"));
        };
        let approval = approvals
            .into_iter()
            .find(|a| a.info.id == id)
            .ok_or_else(|| err(ErrorCode::NotFound, format!("在线的设备上都没有审批单 {id}")))?;
        let target = roster.device_by_name(&approval.info.node).ok_or_else(|| err(ErrorCode::UnknownNode, format!("名册里没有 {}", approval.info.node)))?;
        let now = self.system.now();
        let not_after = Timestamp(now.0 + 60_000);
        let statement = VerdictStatement {
            ticket: id.to_string(),
            target: target.node_id,
            signer: self.me(),
            agent: approval.info.agent_id,
            capability: approval.info.capability.clone(),
            resource: approval.info.resource.clone(),
            decision: decision.clone(),
            signed_at: now,
            not_after,
        };
        Ok(CtlResponse::ApprovalSignPayload {
            node: approval.info.node.clone(),
            approval,
            decision,
            signed_at: now,
            not_after,
            message: statement.message(),
        })
    }

    /// 转交一份在本机之外签好的裁决（R137）。
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn ctl_approval_decide_signed(
        &self,
        node: &str,
        id: &str,
        decision: Decision,
        signed_at: Timestamp,
        not_after: Timestamp,
        signature: Vec<u8>,
    ) -> Result<CtlResponse, WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机还没有加入任何网络"))?;
        let d = self.resolve(node)?;
        let reply = if d.node_id == self.me() {
            self.approval_gate(&roster, self.me(), &Principal::Device, "approval.decide")?;
            match self.approval_decide_signed_local(&roster, self.me(), &Principal::Device, id, decision, signed_at, not_after, &signature) {
                Ok(outcome) => Response::ApprovalDecided { id: id.to_string(), outcome },
                Err(e) => Response::Error(e),
            }
        } else {
            let body = Request::ApprovalDecideSigned { id: id.to_string(), decision, signed_at, not_after, signature };
            match tokio::time::timeout(REQUEST_TIMEOUT, self.request(&d, body, None)).await {
                Ok(Ok((resp, _))) => resp,
                _ => return Err(err(ErrorCode::Unreachable, format!("连不上 {}", d.name))),
            }
        };
        match reply {
            Response::ApprovalDecided { id, outcome } => Ok(CtlResponse::ApprovalDecided { node: d.name, id, outcome }),
            Response::Error(e) if e.code == ErrorCode::UnsupportedVersion => {
                Err(err(ErrorCode::UnsupportedVersion, format!("{} 的版本较旧，不支持签名审批：请升级 {}", d.name, d.name)))
            }
            Response::Error(e) => Err(e),
            other => Err(internal(format!("{} 的回应无法理解：{other:?}", d.name))),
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
                return (d, Ok(Response::Approvals(self.approval_list_local(roster, self.me()))));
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
            let count = {
                let mut st = self.approvals.borrow_mut();
                let count = st.book.revoke_grants(agent.as_ref()) as u32;
                let _ = save_book(&self.system, &mut st.book);
                count
            };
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
            drop(st);
            // R136：撤销审批资格时，它的推送登记一并失效（管理设备始终是审批设备，不受影响）。
            if !on && d.role != DeviceRole::Admin {
                self.push_approver_revoked(d.node_id);
            }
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
