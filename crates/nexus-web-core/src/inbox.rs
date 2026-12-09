//! 网页收件箱（R171）：与桌面/Android 的收件箱（R140）内容一致，问遍这把通行密钥能看到的设备。
//!
//! 可见范围由各目标设备按这把通行密钥的授权判定：有 `approval.*` 才带审批部分，能列出终端会话才带 agent 会话。
//! 协议 19.22–19.25 的设备对网页登录的 `Inbox` 回应 `Denied`，更早的回应 `UnsupportedVersion`：
//! 都退回只取待审批单与问题（`ApprovalList` + `QuestionList`），并标为版本较旧。

use crate::node::WebNode;
use nexus_fabric::Transport;
use nexus_wire::{ErrorCode, InboxApproverView, InboxDigest, Request, Response, WireError};

/// 目标设备从这个协议次版本起接受网页登录的 `Inbox`。
pub const WEB_INBOX_MINOR: u16 = 26;

/// 整个收件箱。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WebInbox {
    /// 问到的设备（按名字排序），包括什么都看不到的（`digest` 为空）。
    pub devices: Vec<WebInboxDevice>,
    /// 连不上的设备。
    pub unreachable: Vec<String>,
    /// 版本较旧、只取了待审批单与问题的设备。
    pub outdated: Vec<String>,
}

/// 一台设备的内容。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebInboxDevice {
    pub node: String,
    pub digest: InboxDigest,
    /// 需要本人签名确认的审批单编号（R137）：网页只显示，不给放行按钮。
    pub signature_required: Vec<String>,
}

/// 一台设备对 `Inbox` 的回应归成哪一类。
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum InboxReply {
    Fresh(InboxDigest),
    /// 旧版本：退回 `ApprovalList` + `QuestionList`。
    Outdated,
    Unreachable,
    /// 新版本拒绝（例如通行密钥已撤销、登录过期）：当作没有可看的内容。
    Nothing,
}

/// `minor` 是回应方的协议次版本。
pub(crate) fn classify(reply: Result<(Response, u16), WireError>) -> InboxReply {
    match reply {
        Ok((Response::Inbox(digest), _)) => InboxReply::Fresh(digest),
        Ok((Response::Error(e), _)) if e.code == ErrorCode::UnsupportedVersion => InboxReply::Outdated,
        Ok((Response::Error(e), minor)) if e.code == ErrorCode::Denied && minor < WEB_INBOX_MINOR => InboxReply::Outdated,
        Ok((Response::Error(e), _)) if e.code == ErrorCode::Unreachable => InboxReply::Unreachable,
        Ok(_) => InboxReply::Nothing,
        Err(e) if e.code == ErrorCode::Unreachable => InboxReply::Unreachable,
        Err(_) => InboxReply::Nothing,
    }
}

impl<T: Transport> WebNode<T> {
    /// 问遍能看到的设备。
    pub async fn inbox(&self) -> WebInbox {
        let names: Vec<String> = self.devices().iter().map(|d| d.name.clone()).collect();
        let asks = names.iter().map(|n| async move { (n.clone(), self.inbox_device(n).await) });
        let mut inbox = WebInbox::default();
        for (node, reply) in futures_util::future::join_all(asks).await {
            match reply {
                None => inbox.unreachable.push(node),
                Some((digest, outdated, signature_required)) => {
                    if outdated {
                        inbox.outdated.push(node.clone());
                    }
                    inbox.devices.push(WebInboxDevice { node, digest, signature_required });
                }
            }
        }
        inbox.devices.sort_by(|a, b| a.node.cmp(&b.node));
        inbox
    }

    /// 一台设备：（内容，是否版本较旧，需签名的单子）；连不上时为 `None`。
    async fn inbox_device(&self, device: &str) -> Option<(InboxDigest, bool, Vec<String>)> {
        let (digest, outdated) = match classify(self.rpc_minor(device, Request::Inbox).await) {
            InboxReply::Fresh(digest) => (digest, false),
            InboxReply::Unreachable => return None,
            InboxReply::Nothing => (InboxDigest { approver: None, sessions: Vec::new() }, false),
            InboxReply::Outdated => {
                // 各自的资格仍由那台设备判定；没有授权时被拒，略过。
                let approvals = self.approval_list(device).await.ok();
                let questions = self.question_list(device).await.ok();
                let approver = (approvals.is_some() || questions.is_some()).then(|| InboxApproverView {
                    approvals: approvals.unwrap_or_default(),
                    questions: questions.unwrap_or_default(),
                    recent: Vec::new(),
                });
                (InboxDigest { approver, sessions: Vec::new() }, true)
            }
        };
        let pending = digest.approver.as_ref().is_some_and(|a| !a.approvals.is_empty());
        let signature_required = if pending { self.signature_required(device).await } else { Vec::new() };
        Some((digest, outdated, signature_required))
    }

    /// 需本人签名确认的审批单（R137，`ApprovalListV2`）。19.23 之前的设备没有签名审批单。
    async fn signature_required(&self, device: &str) -> Vec<String> {
        match self.rpc(device, Request::ApprovalListV2).await {
            Ok(Response::ApprovalsV2(list)) => list.into_iter().filter(|a| a.signature.is_some()).map(|a| a.info.id).collect(),
            _ => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn denied() -> Response {
        Response::Error(WireError::new(ErrorCode::Denied, "网页登录不能使用收件箱，请在审批卡片区处理待办"))
    }

    #[test]
    fn old_targets_fall_back_and_new_refusals_show_nothing() {
        // covers: R171
        let digest = InboxDigest { approver: None, sessions: Vec::new() };
        assert_eq!(classify(Ok((Response::Inbox(digest.clone()), 26))), InboxReply::Fresh(digest));
        // 19.22–19.25：拒绝网页登录读收件箱 → 版本较旧，退回待审批与问题。
        assert_eq!(classify(Ok((denied(), 25))), InboxReply::Outdated);
        assert_eq!(classify(Ok((denied(), 22))), InboxReply::Outdated);
        // 更早：不认识这个请求。
        let old = Response::Error(WireError::new(ErrorCode::UnsupportedVersion, "版本较旧"));
        assert_eq!(classify(Ok((old, 21))), InboxReply::Outdated);
        // 新版本的拒绝（通行密钥撤销、登录过期）不是“版本较旧”。
        assert_eq!(classify(Ok((denied(), 26))), InboxReply::Nothing);
        assert_eq!(classify(Err(WireError::new(ErrorCode::Unreachable, "连不上"))), InboxReply::Unreachable);
        assert_eq!(classify(Err(WireError::new(ErrorCode::UnknownNode, "不认识"))), InboxReply::Nothing);
    }
}
