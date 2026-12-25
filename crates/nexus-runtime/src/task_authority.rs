//! Typed Task Authority boundary. This is a library adapter, not a listener.
//! Only the daemon may supply the locally trusted root, current signed roster,
//! and authenticated transport principal. Never expose those as request fields.
use std::collections::BTreeSet;
use nexus_core_proto::{NodeId, PublicKey, Timestamp};
use nexus_core_proto::authz::Principal;
use nexus_core_proto::roster::SignedRoster;
use nexus_core_proto::task_authority::{Grant, Receipt, View};
use nexus_sys::System;
use sha2_webpush::{Digest, Sha256};
use crate::task_authority_store::{AuthorityStore, StoreError};

/// Local administrator policy, not a remotely mutable object.
pub struct AuthorityPolicy {
    pub root: PublicKey,
    pub authority: NodeId,
    pub revision: u64,
    pub grants: BTreeSet<Grant>,
}

pub enum OpenMode {
    Initialize,
    Resume,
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

/// Owner operations intentionally cannot specify an owner, job ID for submit,
/// supplied timestamp, roster, policy, or claim token.
pub enum OwnerRequest {
    Submit { target: NodeId, capability: String, input: Vec<u8>, key: String, ttl_ms: u64 },
    Status { id: String },
    Cancel { id: String },
}
#[derive(Debug, PartialEq, Eq)]
pub enum OwnerReply {
    Receipt(Box<Receipt>),
    Canceled,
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
}
