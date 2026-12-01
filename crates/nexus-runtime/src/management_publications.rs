//! Durable, target-addressed publication queue for authorized policy updates (R125).

use crate::{err, internal, load, save, Node};
use futures_util::stream::{self, StreamExt};
use nexus_core_proto::{NodeId, PublicKey};
use nexus_fabric::Transport;
use nexus_sys::System;
use nexus_wire::management::{
    ManagedRequest, ManagedResponse, ManagementScope, PolicyConfig, PolicyOperation,
    PolicyOperationStatus, PolicyPreview, PolicyPublication, SignedPolicyPublication,
    MAX_POLICY_BYTES,
};
use nexus_wire::{CtlResponse, ErrorCode, WireError};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::time::Duration;

const PUBLICATIONS_KEY: &str = "node-management-publications-v1";
const MAX_PUBLICATIONS: usize = 32;
const POLL_PERIOD: Duration = Duration::from_secs(5);

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct ManagementPublications {
    records: VecDeque<PublishedOperation>,
}

#[derive(Clone, Serialize, Deserialize)]
struct PublishedOperation {
    signed: SignedPolicyPublication,
    result: PolicyOperation,
}

impl ManagementPublications {
    pub(crate) fn load(system: &impl System) -> std::io::Result<Self> {
        Ok(load(system, PUBLICATIONS_KEY)?.unwrap_or_default())
    }

    fn save(&self, system: &impl System) -> Result<(), WireError> {
        save(system, PUBLICATIONS_KEY, self).map_err(internal)
    }

    fn operation(
        &self,
        network: PublicKey,
        target: NodeId,
        id: [u8; 16],
    ) -> Option<&PublishedOperation> {
        self.records.iter().find(|record| {
            record.signed.publication.network == network
                && record.result.target == target
                && record.result.operation_id == id
        })
    }

    fn stage(&mut self, signed: SignedPolicyPublication) -> Result<PolicyOperation, WireError> {
        let candidate = &signed.publication;
        self.records
            .retain(|record| record.signed.publication.network == candidate.network);
        if let Some(existing) =
            self.operation(candidate.network, candidate.target, candidate.operation_id)
        {
            if existing.signed != signed {
                return Err(err(ErrorCode::InvalidInput, "此操作 ID 已关联到另一份策略"));
            }
            return Ok(existing.result.clone());
        }
        // The target fetches only the newest desired update, while older results remain readable.
        for previous in self.records.iter_mut().filter(|record| {
            record.result.target == candidate.target
                && record.result.status == PolicyOperationStatus::Queued
        }) {
            previous.result.status = PolicyOperationStatus::Rejected;
            previous.result.error = Some(err(ErrorCode::InvalidState, "此发布已被更新的发布替代"));
        }
        if self.records.len() >= MAX_PUBLICATIONS {
            let old = self
                .records
                .iter()
                .position(|record| record.result.status != PolicyOperationStatus::Queued);
            let index = old.ok_or_else(|| err(ErrorCode::InvalidState, "待下发策略队列已满"))?;
            self.records.remove(index);
        }
        let result = PolicyOperation {
            operation_id: candidate.operation_id,
            target: candidate.target,
            active_revision: candidate.preview.expected_revision,
            status: PolicyOperationStatus::Queued,
            error: None,
        };
        self.records.push_back(PublishedOperation {
            signed,
            result: result.clone(),
        });
        Ok(result)
    }

    fn acknowledge(
        &mut self,
        network: PublicKey,
        result: PolicyOperation,
    ) -> Result<bool, WireError> {
        let record = self
            .records
            .iter_mut()
            .find(|record| {
                record.signed.publication.network == network
                    && record.result.target == result.target
                    && record.result.operation_id == result.operation_id
            })
            .ok_or_else(|| err(ErrorCode::NotFound, "未找到此策略发布"))?;
        if record.result == result {
            return Ok(false);
        }
        if result.status == PolicyOperationStatus::Queued
            || (result.status == PolicyOperationStatus::Applied
                && result.active_revision <= record.signed.publication.preview.expected_revision)
        {
            return Err(err(ErrorCode::InvalidInput, "无效的策略操作回执"));
        }
        if record.result.status == PolicyOperationStatus::Applied {
            return Ok(false);
        }
        record.result = result;
        Ok(true)
    }
}

impl<T: Transport, S: System> Node<T, S> {
    pub(crate) fn published_operation(
        &self,
        target: NodeId,
        id: [u8; 16],
    ) -> Option<PolicyOperation> {
        let network = self.trust.borrow().root?;
        self.management_publications
            .borrow()
            .operation(network, target, id)
            .map(|record| record.result.clone())
    }

    pub(crate) async fn refresh_published_operation(
        &self,
        target: &nexus_core_proto::roster::Device,
        cached: PolicyOperation,
    ) -> Result<PolicyOperation, WireError> {
        if cached.status != PolicyOperationStatus::AwaitingLocalConfirmation {
            return Ok(cached);
        }
        let request = ManagedRequest::GetPolicyOperation {
            operation_id: cached.operation_id,
        };
        match self.request_managed(target, request).await {
            Ok(ManagedResponse::Operation(operation))
                if operation.target == cached.target
                    && operation.operation_id == cached.operation_id =>
            {
                self.handle_policy_ack(target.node_id, operation.clone())?;
                Ok(self
                    .published_operation(target.node_id, cached.operation_id)
                    .unwrap_or(operation))
            }
            Err(error) if error.code == ErrorCode::Unreachable => Ok(cached),
            Err(error) => Err(error),
            Ok(_) => Err(err(ErrorCode::InvalidInput, "目标返回的策略回执不匹配")),
        }
    }

    pub(crate) async fn ctl_managed_apply(
        &self,
        node: &str,
        preview: PolicyPreview,
        operation_id: [u8; 16],
        candidate: PolicyConfig,
        queue: bool,
    ) -> Result<CtlResponse, WireError> {
        let device = if node == "." {
            self.resolve(&self.me().to_string())?
        } else {
            self.resolve(node)?
        };
        if preview.target != device.node_id {
            return Err(err(ErrorCode::InvalidInput, "预检来源与目标设备不匹配"));
        }
        let roster = self.management_roster(self.me())?;
        let size = postcard::to_allocvec(&candidate).map_err(internal)?.len();
        if size > MAX_POLICY_BYTES {
            return Err(err(ErrorCode::InvalidInput, "策略配置超过大小限制"));
        }
        let signed = PolicyPublication {
            network: roster.root,
            publisher: self.me(),
            target: device.node_id,
            operation_id,
            preview,
            candidate,
        }
        .sign(&self.device_secret_key()?)
        .map_err(internal)?;
        let queued = if queue && device.node_id != self.me() {
            let mut store = self.management_publications.borrow_mut();
            let mut updated = store.clone();
            let result = updated.stage(signed.clone())?;
            updated.save(&self.system)?;
            *store = updated;
            drop(store);
            self.record_managed_policy_event(&result);
            if result.status != PolicyOperationStatus::Queued {
                return Ok(CtlResponse::Managed(ManagedResponse::Operation(result)));
            }
            Some(result)
        } else {
            None
        };

        let response = if device.node_id == self.me() {
            self.handle_managed_request(self.me(), ManagedRequest::ApplyPolicy(Box::new(signed)))
                .await
        } else {
            self.request_managed(&device, ManagedRequest::ApplyPolicy(Box::new(signed)))
                .await
        };
        let operation = match (response, queued) {
            (Ok(ManagedResponse::Operation(result)), queued) => {
                if result.operation_id != operation_id || result.target != device.node_id {
                    return Err(err(ErrorCode::InvalidInput, "目标返回的策略回执不匹配"));
                }
                if queued.is_some() {
                    self.record_policy_ack(roster.root, result.clone())?;
                }
                result
            }
            (Err(error), Some(queued)) if error.code == ErrorCode::Unreachable => queued,
            (Err(error), Some(mut queued)) => {
                queued.status = PolicyOperationStatus::Rejected;
                queued.error = Some(error);
                self.record_policy_ack(roster.root, queued.clone())?;
                queued
            }
            (Err(error), None) => return Err(error),
            (Ok(_), _) => return Err(err(ErrorCode::InvalidInput, "目标未返回策略回执")),
        };
        Ok(CtlResponse::Managed(ManagedResponse::Operation(operation)))
    }

    pub(crate) fn handle_policy_pull(&self, peer: NodeId) -> Result<ManagedResponse, WireError> {
        let roster = self.management_roster(peer)?;
        let store = self.management_publications.borrow();
        let desired = store.records.iter().rev().find(|record| {
            record.signed.publication.network == roster.root
                && record.result.target == peer
                && record.result.status == PolicyOperationStatus::Queued
        });
        Ok(ManagedResponse::Publication(
            desired.map(|record| Box::new(record.signed.clone())),
        ))
    }

    pub(crate) fn handle_policy_ack(
        &self,
        peer: NodeId,
        result: PolicyOperation,
    ) -> Result<ManagedResponse, WireError> {
        let roster = self.management_roster(peer)?;
        if result.target != peer {
            return Err(err(ErrorCode::Denied, "只有目标设备可以回报此策略操作"));
        }
        self.record_policy_ack(roster.root, result)?;
        Ok(ManagedResponse::Ok)
    }

    fn record_policy_ack(
        &self,
        network: PublicKey,
        result: PolicyOperation,
    ) -> Result<(), WireError> {
        let mut store = self.management_publications.borrow_mut();
        let mut updated = store.clone();
        if updated.acknowledge(network, result.clone())? {
            updated.save(&self.system)?;
            *store = updated;
            self.record_managed_policy_event(&result);
        }
        Ok(())
    }

    pub(crate) async fn follow_managed_publications(&self) {
        loop {
            self.poll_managed_publications().await;
            tokio::time::sleep(POLL_PERIOD).await;
        }
    }

    async fn poll_managed_publications(&self) {
        let publishers = if let Ok(roster) = self.management_roster(self.me()) {
            let grants = self.management_access.borrow();
            roster
                .devices
                .into_iter()
                .filter(|device| {
                    device.node_id != self.me()
                        && grants
                            .grant(roster.root, device.node_id, device.added_at)
                            .is_some_and(|grant| {
                                grant.scopes.contains(&ManagementScope::WritePolicy)
                            })
                })
                .collect::<Vec<_>>()
        } else {
            Vec::new()
        };
        stream::iter(publishers)
            .for_each_concurrent(4, |publisher| async move {
                let Ok(ManagedResponse::Publication(Some(signed))) = self
                    .request_managed(&publisher, ManagedRequest::PullPolicy)
                    .await
                else {
                    return;
                };
                let publication = &signed.publication;
                if publication.target != self.me() || publication.publisher != publisher.node_id {
                    return;
                }
                let id = publication.operation_id;
                let result = match self
                    .handle_managed_request(publisher.node_id, ManagedRequest::ApplyPolicy(signed))
                    .await
                {
                    Ok(ManagedResponse::Operation(result)) => result,
                    Err(error) => PolicyOperation {
                        operation_id: id,
                        target: self.me(),
                        active_revision: self.policy_revision.get(),
                        status: PolicyOperationStatus::Rejected,
                        error: Some(error),
                    },
                    Ok(_) => return,
                };
                let _ = self
                    .request_managed(&publisher, ManagedRequest::ReportPolicyOperation(result))
                    .await;
            })
            .await;
    }
}
