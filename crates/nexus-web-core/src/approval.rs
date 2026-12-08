//! 网页节点上的随需审批（M12.2）：列出各设备的待审批单、放行或拒绝。
//! 能不能审批由目标设备按这把通行密钥的授权（`approval.*`）判定。

use crate::node::WebNode;
use nexus_core_proto::approval::{Decision, Resolution};
use nexus_fabric::Transport;
use nexus_core_proto::question::{QuestionOutcome, Reply};
use nexus_wire::{ApprovalInfo, ErrorCode, QuestionInfo, Request, Response, WireError};

impl<T: Transport> WebNode<T> {
    /// 一台设备上的待审批单。没有审批授权时返回 `Denied`。
    pub async fn approval_list(&self, device: &str) -> Result<Vec<ApprovalInfo>, WireError> {
        match self.rpc(device, Request::ApprovalList).await? {
            Response::Approvals(list) => Ok(list),
            other => Err(WireError::new(ErrorCode::Internal, format!("回应无法理解：{other:?}"))),
        }
    }

    /// 问遍能看到的设备：汇总的待审批单（按截止时间排序）和连不上的设备。
    /// 拒绝审批（没有授权）或版本较旧的设备略过。
    pub async fn approvals(&self) -> (Vec<ApprovalInfo>, Vec<String>) {
        let names: Vec<String> = self.devices().iter().map(|d| d.name.clone()).collect();
        let asks = names.iter().map(|n| async move { (n, self.approval_list(n).await) });
        let mut all = Vec::new();
        let mut unreachable = Vec::new();
        for (name, r) in futures_util::future::join_all(asks).await {
            match r {
                Ok(list) => all.extend(list),
                Err(e) if e.code == ErrorCode::Unreachable => unreachable.push(name.clone()),
                Err(_) => {}
            }
        }
        all.sort_by(|a, b| (a.deadline, &a.node, &a.id).cmp(&(b.deadline, &b.node, &b.id)));
        (all, unreachable)
    }

    /// 裁决一台设备上的一张审批单；第一个有效裁决生效，之后返回 `InvalidState`。
    pub async fn approval_decide(&self, device: &str, id: &str, decision: Decision) -> Result<Resolution, WireError> {
        match self.rpc(device, Request::ApprovalDecide { id: id.to_string(), decision }).await? {
            Response::ApprovalDecided { outcome, .. } => Ok(outcome),
            other => Err(WireError::new(ErrorCode::Internal, format!("回应无法理解：{other:?}"))),
        }
    }
}

// ---- agent 的结构化询问（R139）：和审批单同一套资格（`approval.*`），只是回答带数据。 ----

impl<T: Transport> WebNode<T> {
    /// 一台设备上等待本人回答的问题。没有审批授权时返回 `Denied`。
    pub async fn question_list(&self, device: &str) -> Result<Vec<QuestionInfo>, WireError> {
        match self.rpc(device, Request::QuestionList).await? {
            Response::Questions(list) => Ok(list),
            other => Err(WireError::new(ErrorCode::Internal, format!("回应无法理解：{other:?}"))),
        }
    }

    /// 问遍能看到的设备：汇总的问题（按截止时间排序）和连不上的设备。没有授权或版本较旧的设备略过。
    pub async fn questions(&self) -> (Vec<QuestionInfo>, Vec<String>) {
        let names: Vec<String> = self.devices().iter().map(|d| d.name.clone()).collect();
        let asks = names.iter().map(|n| async move { (n, self.question_list(n).await) });
        let mut all = Vec::new();
        let mut unreachable = Vec::new();
        for (name, r) in futures_util::future::join_all(asks).await {
            match r {
                Ok(list) => all.extend(list),
                Err(e) if e.code == ErrorCode::Unreachable => unreachable.push(name.clone()),
                Err(_) => {}
            }
        }
        all.sort_by(|a, b| (a.deadline, &a.node, &a.id).cmp(&(b.deadline, &b.node, &b.id)));
        (all, unreachable)
    }

    /// 回答或拒答一台设备上的一个问题；已有结局时返回 `InvalidState`。
    pub async fn question_answer(&self, device: &str, id: &str, reply: Reply) -> Result<QuestionOutcome, WireError> {
        match self.rpc(device, Request::QuestionAnswer { id: id.to_string(), reply }).await? {
            Response::QuestionAnswered { outcome, .. } => Ok(outcome),
            other => Err(WireError::new(ErrorCode::Internal, format!("回应无法理解：{other:?}"))),
        }
    }
}
