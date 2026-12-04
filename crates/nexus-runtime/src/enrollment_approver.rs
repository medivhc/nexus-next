//! Admin-only local management of ordinary-member enrollment approvers.
use super::{err, internal, load, save, Node};
use nexus_core_proto::authz::Principal;
use nexus_core_proto::crypto::{canonical, Purpose};
use nexus_core_proto::enrollment::{EnrollmentStatus, GrantId, RequestId};
use nexus_core_proto::roster::DeviceRole;
use nexus_core_proto::enrollment_approver::{
    EnrollmentApproverAction, EnrollmentApproverGrant, EnrollmentApproverVote, SignedEnrollmentApproverGrant,
};
use nexus_core_proto::{NodeId, Timestamp};
use nexus_fabric::{Proto, Transport};
use nexus_sys::System;
use nexus_wire::{CtlResponse, EnrollmentApproverCommand, EnrollmentApproverInbox, EnrollmentApproverInfo, EnrollmentApproverInput, EnrollmentApproverPending, EnrollmentApproverResult, ErrorCode, Request, Response, WireError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const KEY: &str = "enrollment-approvers-v1";
const MAX_TTL_SECS: u64 = 30 * 24 * 60 * 60;

#[derive(Default, Serialize, Deserialize)]
struct Registry {
    grants: BTreeMap<NodeId, SignedEnrollmentApproverGrant>,
    audit: Vec<Change>,
}

#[derive(Serialize, Deserialize)]
struct Change {
    by: NodeId,
    device: NodeId,
    at: Timestamp,
    revoked: bool,
}

impl<T: Transport, S: System> Node<T, S> {
    pub(crate) async fn manage_enrollment_approvers(
        &self,
        command: EnrollmentApproverCommand,
    ) -> Result<CtlResponse, WireError> {
        let _write = self.roster_write.lock().await;
        let key = self.admin_key()?;
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        if key.public() != roster.root {
            return Err(err(ErrorCode::Denied, "本机签发密钥与当前名册不符"));
        }
        let now = self.system.now();
        let me = self.me();
        let mut registry: Registry = load(&self.system, KEY).map_err(internal)?.unwrap_or_default();
        let update = match command {
            EnrollmentApproverCommand::Grant { device, ttl_secs } => {
                if !(1..=MAX_TTL_SECS).contains(&ttl_secs) {
                    return Err(err(ErrorCode::InvalidInput, "入网审批授权期限须在 1 秒到 30 天之间"));
                }
                let device = match device.strip_prefix("node:") {
                    Some(id) => id.parse::<NodeId>().ok().and_then(|id| roster.device(id)),
                    None => roster.device_by_name(&device),
                }
                    .filter(|device| device.role == DeviceRole::Member)
                    .ok_or_else(|| err(ErrorCode::NotFound, "目标设备未在当前名册中"))?;
                let mut id = [0; 16];
                self.system.random(&mut id);
                let grant = EnrollmentApproverGrant {
                    network: roster.root, issuer: me, approver: device.node_id,
                    approver_added_at: device.added_at, id: GrantId(id),
                    expires_at: Timestamp(now.0.saturating_add(ttl_secs * 1000)),
                }.sign(&key);
                registry.grants.insert(device.node_id, grant);
                Some((device.node_id, false))
            }
            EnrollmentApproverCommand::Revoke { device } => {
                let device = match device.strip_prefix("node:") {
                    Some(id) => id.parse::<NodeId>().ok().and_then(|id| roster.device(id)),
                    None => roster.device_by_name(&device),
                }.ok_or_else(|| err(ErrorCode::NotFound, "目标设备未在当前名册中"))?;
                registry.grants.remove(&device.node_id).map(|_| (device.node_id, true))
            }
            EnrollmentApproverCommand::List => None,
        };
        if let Some((device, revoked)) = update {
            registry.audit.push(Change { by: me, device, at: now, revoked });
            let excess = registry.audit.len().saturating_sub(512);
            registry.audit.drain(..excess);
            save(&self.system, KEY, &registry).map_err(internal)?;
        }
        let active = registry.grants.values().filter_map(|signed| {
            let g = &signed.grant;
            let device = roster.device(g.approver)?;
            (device.role == DeviceRole::Member && g.network == roster.root && g.issuer == me && g.approver_added_at == device.added_at
                && g.expires_at.0 > now.0).then(|| EnrollmentApproverInfo {
                device: device.name.clone(), device_id: device.node_id, expires_at: g.expires_at,
            })
        }).collect();
        Ok(CtlResponse::EnrollmentApprovers(active))
    }
    pub(super) fn active_approver(&self, peer: NodeId) -> Result<SignedEnrollmentApproverGrant, WireError> {
        let denied = || err(ErrorCode::Denied, "没有此网络的有效入网审批授权");
        let root = self.admin_key().map_err(|_| denied())?;
        let roster = self.roster().ok_or_else(denied)?;
        let member = roster.device(peer).ok_or_else(denied)?;
        if root.public() != roster.root {
            return Err(denied());
        }
        let registry: Registry = load(&self.system, KEY).map_err(internal)?.unwrap_or_default();
        let signed = registry.grants.get(&peer).ok_or_else(denied)?;
        let g = &signed.grant;
        if member.role != DeviceRole::Member || g.network != roster.root || g.issuer != self.me() || g.approver != peer
            || g.approver_added_at != member.added_at || self.system.now().0 >= g.expires_at.0
            || !roster.root.verify(Purpose::EnrollmentApproverGrant, &canonical(g), &signed.signature)
        {
            return Err(denied());
        }
        Ok(signed.clone())
    }

    pub(crate) async fn enrollment_approver_inbox(&self, peer: NodeId) -> Result<EnrollmentApproverInbox, WireError> {
        let before_sync = self.active_approver(peer)?;
        let root = self.admin_key()?;
        self.sync_enrollment_requests(&root, before_sync.grant.network).await?;
        // Authoritative recheck and a fresh queue view: a concurrent decision,
        // revoke, or re-grant must not make a stale request actionable.
        let _write = self.roster_write.lock().await;
        let after_sync = self.active_approver(peer)?;
        if before_sync.grant.id != after_sync.grant.id {
            return Err(err(ErrorCode::Denied, "入网审批授权已更改，请刷新"));
        }
        let now = self.system.now();
        let pending = self.enrollment.borrow().queue.list().into_iter().filter(|r| {
            r.network_id == after_sync.grant.network && r.status == EnrollmentStatus::Pending
                && r.expires_at.0 > now.0 && r.device_id != peer
        }).map(|r| EnrollmentApproverPending {
            request_id: r.request_id, applicant: r.device_id, device: r.device_name, platform: r.platform,
            fingerprint: r.fingerprint, expires_at: r.expires_at,
        }).collect();
        // Deliberately do not send SAS, invite/relay hints, or signed requests in a notification.
        Ok(EnrollmentApproverInbox {
            grant_id: after_sync.grant.id, grant_expires_at: after_sync.grant.expires_at, pending,
        })
    }

    fn mobile_enrollment_destination(&self, signer: &str) -> Result<(NodeId, nexus_core_proto::crypto::PublicKey), WireError> {
        let roster = self.roster().ok_or_else(|| err(ErrorCode::InvalidState, "本机没有名册"))?;
        // Native clients pin the roster identity. The CLI may still use a name
        // for a one-off request, but a mistyped or stale ID must never fall back.
        let admin = match signer.strip_prefix("node:") {
            Some(id) => id.parse::<NodeId>().ok().and_then(|id| roster.device(id)),
            None => roster.device_by_name(signer),
        }
            .filter(|d| d.role == DeviceRole::Admin)
            .ok_or_else(|| err(ErrorCode::NotFound, "没有找到该网络的签发管理设备"))?;
        Ok((admin.node_id, roster.root))
    }

    async fn mobile_enrollment_rpc(&self, signer: NodeId, request: Request) -> Result<Response, WireError> {
        let (response, _) = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            self.request_once(signer, Proto::Rpc, Principal::Device, request),
        ).await.map_err(|_| err(ErrorCode::Unreachable, "签发节点响应超时，请刷新收件箱后确认状态"))?
            .map_err(|e| err(ErrorCode::Unreachable, format!("无法联系入网签发设备：{e}")))?;
        match response {
            Response::Error(error) => Err(error),
            other => Ok(other),
        }
    }

    pub(crate) async fn read_mobile_enrollment_inbox(&self, signer: &str) -> Result<CtlResponse, WireError> {
        let (signer, _) = self.mobile_enrollment_destination(signer)?;
        match self.mobile_enrollment_rpc(signer, Request::EnrollmentApproverInbox).await? {
            Response::EnrollmentApproverInbox(inbox) => Ok(CtlResponse::EnrollmentApproverInbox(inbox)),
            _ => Err(err(ErrorCode::InvalidState, "对方版本不支持手机入网审批收件箱")),
        }
    }

    pub(crate) async fn submit_mobile_enrollment_decision(
        &self,
        signer_name: &str,
        request_id: &str,
        input: EnrollmentApproverInput,
    ) -> Result<CtlResponse, WireError> {
        let request_id = RequestId::from_hex(request_id)
            .ok_or_else(|| err(ErrorCode::InvalidInput, "请求编号应为 32 位十六进制字符"))?;
        let (signer, network) = self.mobile_enrollment_destination(signer_name)?;
        let Response::EnrollmentApproverInbox(inbox) =
            self.mobile_enrollment_rpc(signer, Request::EnrollmentApproverInbox).await?
        else {
            return Err(err(ErrorCode::InvalidState, "签发设备不支持手机入网审批"));
        };
        if self.mobile_enrollment_destination(signer_name)? != (signer, network) {
            return Err(err(ErrorCode::Denied, "当前网络或签发设备已改变，请重新打开收件箱"));
        }
        let request = inbox.pending.iter().find(|entry| entry.request_id == request_id && entry.applicant != self.me())
            .ok_or_else(|| err(ErrorCode::NotFound, "申请已处理、不可用或不在当前收件箱"))?;
        let now = self.system.now();
        let expires_at = Timestamp(now.0.saturating_add(60_000).min(request.expires_at.0).min(inbox.grant_expires_at.0));
        if now >= expires_at {
            return Err(err(ErrorCode::Denied, "申请或手机审批授权已过期"));
        }
        let mut vote = EnrollmentApproverVote {
            network, grant: inbox.grant_id, request: request_id, applicant: request.applicant,
            action: EnrollmentApproverAction::Reject, expires_at, confirmation: None,
        };
        if let EnrollmentApproverInput::Approve(sas) = input {
            let code = sas.0.trim();
            if code.len() != 9 || code.as_bytes()[4] != b'-' || code.bytes().enumerate()
                .any(|(i, b)| i != 4 && !b.is_ascii_alphanumeric())
            {
                return Err(err(ErrorCode::InvalidInput, "请输入申请设备显示的完整核对码（XXXX-XXXX）"));
            }
            vote.action = EnrollmentApproverAction::ApproveOrdinaryMember;
            vote = vote.confirm_sas(code);
        }
        let signed = vote.sign(&self.device_secret_key()?);
        match self.mobile_enrollment_rpc(signer, Request::EnrollmentApproverDecide(Box::new(signed))).await? {
            Response::EnrollmentApproverDecided { request_id: confirmed, roster_version, delivered }
                if confirmed == request_id => Ok(CtlResponse::EnrollmentApproverDecision(
                    EnrollmentApproverResult { request_id, roster_version, delivered },
                )),
            _ => Err(err(ErrorCode::InvalidState, "未能确认签发设备是否完成裁决，请刷新收件箱")),
        }
    }
}
