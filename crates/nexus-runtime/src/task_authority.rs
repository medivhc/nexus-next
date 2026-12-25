//! Typed Task Authority boundary. This is a library adapter, not a listener.
//! Only the daemon may supply the locally trusted root, current signed roster,
//! and authenticated transport principal. Never expose those as request fields.
use std::collections::BTreeSet;
use nexus_core_proto::{NodeId, PublicKey, Timestamp};
use nexus_core_proto::authz::Principal;
use nexus_core_proto::roster::SignedRoster;
use nexus_core_proto::task_authority::{Claim, Fence, Grant, View};
use nexus_core_proto::job::JobError;
use nexus_sys::System;
use sha2_webpush::{Digest, Sha256};
use crate::task_authority_store::{AuthorityStore, StoreError};

/// Local administrator policy, not a remotely mutable object.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityPolicy {
    pub root: PublicKey,
    pub authority: NodeId,
    pub revision: u64,
    pub grants: BTreeSet<Grant>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenMode {
    Initialize,
    Resume,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartupConfig {
    pub policy: AuthorityPolicy,
    pub mode: OpenMode,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AuthorityError {
    Denied,
    Rejected,
    StorageUnavailable,
    WriteUncertain,
}
impl From<StoreError> for AuthorityError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Rejected(_) => Self::Rejected,
            StoreError::WriteUncertain => Self::WriteUncertain,
            _ => Self::StorageUnavailable,
        }
    }
}

pub use nexus_core_proto::task_authority::{OwnerRequest, OwnerReply};

/// This is a typed library boundary only: no wire, IPC, or scheduler yet.
/// Only the transport adapter may supply the authenticated target identity.
/// Neither fence nor request implement Debug to avoid accidental token logging.
pub struct TargetFence {
    pub job_id: String,
    pub worker: String,
    pub attempt: u32,
    pub token: [u8; 32],
}

impl TargetFence {
    fn borrowed(&self) -> Fence<'_> {
        Fence { job_id: &self.job_id, worker: &self.worker, attempt: self.attempt, token: self.token }
    }
}

pub enum TargetRequest {
    ClaimNext { capability: String, worker: String, lease_ms: u64 },
    Renew { fence: TargetFence, lease_ms: u64 },
    Complete { fence: TargetFence, result: Vec<u8> },
    Fail { fence: TargetFence, error: JobError },
}

pub enum TargetReply {
    Claimed(Option<Box<Claim>>),
    Accepted,
}

/// No generic closure invocation from callers. Exactly one such adapter may
/// own a data directory. Daemon startup/disable lifecycle is still to be wired.
pub struct AuthorityService {
    policy: AuthorityPolicy,
    store: AuthorityStore,
}

impl AuthorityPolicy {
    fn verified_view<'a>(&'a self, local_root: PublicKey, local_id: NodeId,
        signed: &SignedRoster, members: &'a mut BTreeSet<NodeId>) -> Result<View<'a>, AuthorityError> {
        if self.root != local_root || self.authority != local_id || self.revision == 0 {
            return Err(AuthorityError::Denied);
        }
        let roster = signed.verify(&local_root).map_err(|_| AuthorityError::Denied)?;
        members.extend(roster.devices.iter().map(|d| d.node_id));
        if !members.contains(&local_id) {
            return Err(AuthorityError::Denied);
        }
        let bytes = postcard::to_allocvec(signed).map_err(|_| AuthorityError::Denied)?;
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&Sha256::digest(bytes));
        Ok(View { root: local_root, authority: local_id, members, grants: &self.grants,
            policy_revision: self.revision, roster_version: roster.version,
            roster_digest: digest })
    }
}

impl AuthorityService {
    /// Startup only: before accepting any requests. Missing config disables
    /// earlier grants in the same atomic snapshot. A future re-enable must use
    /// a strictly newer revision; stale queued work remains quarantined.
    pub fn startup<S: System>(system: &S, config: Option<StartupConfig>,
        root: Option<PublicKey>, id: NodeId, signed: Option<&SignedRoster>) -> Result<Option<Self>, AuthorityError> {
        if let Some(config) = config {
            if config.policy.grants.is_empty() { return Err(AuthorityError::Denied); }
            return Self::open(system, config.policy, root.ok_or(AuthorityError::Denied)?,
                id, signed.ok_or(AuthorityError::Denied)?, config.mode).map(Some);
        }
        let Some(bytes) = system.store_get(crate::task_authority_store::KEY_AUTHORITY)
            .map_err(|_| AuthorityError::StorageUnavailable)? else { return Ok(None); };
        let root = root.ok_or(AuthorityError::Denied)?;
        let signed = signed.ok_or(AuthorityError::Denied)?;
        let revision = AuthorityStore::disabled_revision(&bytes, root, id)?;
        let policy = AuthorityPolicy { root, authority: id, revision, grants: BTreeSet::new() };
        Self::open(system, policy, root, id, signed, OpenMode::Resume)?;
        Ok(None)
    }

    /// Explicit local startup; never infer initialization from a missing key.
    pub fn open<S: System>(system: &S, policy: AuthorityPolicy, local_root: PublicKey,
        local_id: NodeId, signed: &SignedRoster, mode: OpenMode) -> Result<Self, AuthorityError> {
        let mut members = BTreeSet::new();
        let view = policy.verified_view(local_root, local_id, signed, &mut members)?;
        let store = match mode {
            OpenMode::Initialize => AuthorityStore::create(system, &view),
            OpenMode::Resume => AuthorityStore::open(system, &view, system.now()),
        }?;
        Ok(Self { policy, store })
    }

    /// Transport dispatch supplies peer and principal, never API payload input.
    /// Signed roster is the daemon's current roster snapshot. No generic
    /// role-based grant bypass: only an enrolled Device can reach owner APIs.
    #[allow(clippy::too_many_arguments)]
    pub fn owner<S: System>(&mut self, system: &S, local_root: PublicKey, local_id: NodeId,
        signed: &SignedRoster, peer: NodeId, principal: &Principal,
        request: OwnerRequest) -> Result<OwnerReply, AuthorityError> {
        if !matches!(principal, Principal::Device) {
            return Err(AuthorityError::Denied);
        }
        let mut members = BTreeSet::new();
        let view = self.policy.verified_view(local_root, local_id, signed, &mut members)?;
        if !view.members.contains(&peer) {
            return Err(AuthorityError::Denied);
        }
        let now: Timestamp = system.now();
        let response = self.store.apply(system, &view, now, |state| match request {
            OwnerRequest::Submit { target, capability, input, key, ttl_ms } => {
                let mut id = [0u8; 32];
                system.random(&mut id);
                state.submit(&view, peer, target, capability, input, key,
                    nexus_wire::hex_encode(&id), ttl_ms, now).map(Box::new).map(OwnerReply::Receipt)
            }
            OwnerRequest::Status { id } => state.status(&view, peer, &id, now).map(Box::new).map(OwnerReply::Receipt),
            OwnerRequest::Cancel { id } => state.cancel(&view, peer, &id, now).map(|()| OwnerReply::Canceled),
        })?;
        Ok(response)
    }

    /// Target-side operations. Use only with trusted transport identity and
    /// current signed roster; no identity or time in the request payload.
    /// A failed/ambiguous claim is never an instruction to execute.
    #[allow(clippy::too_many_arguments)]
    pub fn target<S: System>(&mut self, system: &S, local_root: PublicKey, local_id: NodeId,
        signed: &SignedRoster, peer: NodeId, principal: &Principal,
        request: TargetRequest) -> Result<TargetReply, AuthorityError> {
        if !matches!(principal, Principal::Device) {
            return Err(AuthorityError::Denied);
        }
        let mut members = BTreeSet::new();
        let view = self.policy.verified_view(local_root, local_id, signed, &mut members)?;
        if !view.members.contains(&peer) {
            return Err(AuthorityError::Denied);
        }
        let now = system.now();
        let response = self.store.apply(system, &view, now, |state| match request {
            TargetRequest::ClaimNext { capability, worker, lease_ms } => {
                let mut token = [0u8; 32];
                system.random(&mut token);
                state.claim_next(&view, peer, &capability, worker, token, now, lease_ms)
                    .map(|claim| TargetReply::Claimed(claim.map(Box::new)))
            }
            TargetRequest::Renew { fence, lease_ms } =>
                state.renew(&view, peer, &fence.borrowed(), now, lease_ms).map(|()| TargetReply::Accepted),
            TargetRequest::Complete { fence, result } =>
                state.complete(&view, peer, &fence.borrowed(), result, now).map(|()| TargetReply::Accepted),
            TargetRequest::Fail { fence, error } =>
                state.fail(&view, peer, &fence.borrowed(), error, now).map(|()| TargetReply::Accepted),
        })?;
        Ok(response)
    }
}
