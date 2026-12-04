//! Admin-only local management of ordinary-member enrollment approvers.
use super::{err, internal, load, save, Node};
use nexus_core_proto::enrollment::GrantId;
use nexus_core_proto::enrollment_approver::{EnrollmentApproverGrant, SignedEnrollmentApproverGrant};
use nexus_core_proto::{NodeId, Timestamp};
use nexus_fabric::Transport;
use nexus_sys::System;
use nexus_wire::{CtlResponse, EnrollmentApproverCommand, EnrollmentApproverInfo, ErrorCode, WireError};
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

impl<S: System, T: Transport> Node<S, T> {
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
                let device = roster.device_by_name(&device)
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
                let device = roster.device_by_name(&device)
                    .ok_or_else(|| err(ErrorCode::NotFound, "目标设备未在当前名册中"))?;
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
            (g.network == roster.root && g.issuer == me && g.approver_added_at == device.added_at
                && g.expires_at.0 > now.0).then(|| EnrollmentApproverInfo {
                device: device.name.clone(), device_id: device.node_id, expires_at: g.expires_at,
            })
        }).collect();
        Ok(CtlResponse::EnrollmentApprovers(active))
    }
}
