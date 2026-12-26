//! Experimental pure Task Authority state. No daemon, RPC, or persistence adapter.
//! Only a trusted adapter may supply authenticated device IDs, a verified roster
//! view and fresh random claim tokens; this module does not authenticate them.
//! Persist the entire state atomically before acknowledging any operation,
//! including state transitions produced by refresh on an unsuccessful operation.

use crate::{NodeId, PublicKey, Timestamp};
use crate::job::{Job, JobError, JobStatus, DEFAULT_TTL_MS};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Exact authorization tuple; no wildcard or alias matching.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Grant {
    pub submitter: NodeId,
    pub target: NodeId,
    pub capability: String,
}

fn valid_capability(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Trusted adapter inputs; caller must verify signatures and current roster.
/// Policy revision must increase even after disable/re-enable, never rewind.
pub struct View<'a> {
    pub root: PublicKey,
    pub authority: NodeId,
    pub members: &'a BTreeSet<NodeId>,
    pub grants: &'a BTreeSet<Grant>,
    pub policy_revision: u64,
    /// Monotonic version and digest of the exact verified signed roster.
    pub roster_version: u64,
    pub roster_digest: [u8; 32],
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    grant: Grant,
    epoch: u64,
    ttl_ms: u64,
    job: Job,
    token: Option<[u8; 32]>,
}

/// Owner receipt intentionally excludes claim token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub authority: NodeId,
    pub target: NodeId,
    pub job: Job,
}

/// Owner operations intentionally cannot specify an owner, job ID for submit,
/// supplied timestamp, roster, policy, or claim token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OwnerRequest {
    Submit { target: NodeId, capability: String, input: Vec<u8>, key: String, ttl_ms: u64 },
    Status { id: String },
    Cancel { id: String },
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OwnerReply {
    Receipt(Box<Receipt>),
    Canceled,
}

/// Returned only to the authenticated target on a successful claim.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub receipt: Receipt,
    pub token: [u8; 32],
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetFence {
    pub job_id: String,
    pub worker: String,
    pub attempt: u32,
    pub token: [u8; 32],
}

impl TargetFence {
    pub fn borrowed(&self) -> Fence<'_> {
        Fence { job_id: &self.job_id, worker: &self.worker, attempt: self.attempt, token: self.token }
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetRequest {
    ClaimNext { capability: String, worker: String, lease_ms: u64 },
    Renew { fence: TargetFence, lease_ms: u64 },
    Complete { fence: TargetFence, result: Vec<u8> },
    Fail { fence: TargetFence, error: JobError },
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetReply {
    Claimed(Option<Box<Claim>>),
    Accepted,
}

// The outer wire enums derive Debug; never print claim tokens or task bytes.
impl core::fmt::Debug for TargetRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self { Self::ClaimNext { .. } => "ClaimNext(redacted)", Self::Renew { .. } => "Renew(redacted)", Self::Complete { .. } => "Complete(redacted)", Self::Fail { .. } => "Fail(redacted)" })
    }
}
impl core::fmt::Debug for TargetReply {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self { Self::Claimed(Some(_)) => "Claimed(redacted)", Self::Claimed(None) => "Claimed(None)", Self::Accepted => "Accepted" })
    }
}

/// The adapter must obtain a fresh cryptographically random token on claim.
/// The worker label alone never authorizes a transition.
pub struct Fence<'a> {
    pub job_id: &'a str,
    pub worker: &'a str,
    pub attempt: u32,
    pub token: [u8; 32],
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityState {
    version: u16,
    root: PublicKey,
    authority: NodeId,
    revision: u64,
    grants: BTreeSet<Grant>,
    roster_version: u64,
    roster_digest: [u8; 32],
    members: BTreeSet<NodeId>,
    records: BTreeMap<String, Record>,
}

/// Small experimental bound, independently enforced before admission.
/// No eviction: retention and production capacity policy are separate work.
pub const MAX_RECORDS: usize = 64;
pub const MAX_GRANTS: usize = 64;
pub const MAX_MEMBERS: usize = 4096;

impl AuthorityState {
    /// Local startup lifecycle; an empty grant set records durable disablement.
    pub fn disabled_revision(&self) -> Option<u64> {
        if self.grants.is_empty() { Some(self.revision) } else { self.revision.checked_add(1) }
    }

    pub fn new(view: &View<'_>) -> Result<Self, String> {
        Self::validate_view(view)?;
        Ok(Self { version: 1, root: view.root, authority: view.authority,
            revision: view.policy_revision, grants: view.grants.clone(), roster_version: view.roster_version,
            roster_digest: view.roster_digest, members: view.members.clone(), records: BTreeMap::new() })
    }

    fn validate_view(view: &View<'_>) -> Result<(), String> {
        if view.policy_revision == 0 || view.roster_version == 0 || view.roster_digest == [0; 32]
            || view.members.len() > MAX_MEMBERS || !view.members.contains(&view.authority)
            || view.grants.len() > MAX_GRANTS || view.grants.iter().any(|g| !valid_capability(&g.capability)) {
            return Err("invalid authority policy or roster".into());
        }
        Ok(())
    }

    fn live(view: &View<'_>, grant: &Grant) -> bool {
        view.grants.contains(grant) && view.members.contains(&grant.submitter)
            && view.members.contains(&grant.target)
    }

    /// Validate a decoded snapshot before use. The adapter must additionally
    /// enforce a byte limit before decoding and authenticate the local state.
    pub fn validate_decoded_state(&self, root: PublicKey, authority: NodeId) -> Result<(), String> {
        use crate::job::{MAX_TTL_MS, MIN_TTL_MS, MAX_NAME_CHARS, MAX_ERROR_CHARS,
            MAX_IDEMPOTENCY_KEY_CHARS, MAX_INPUT_BYTES, MAX_RESULT_BYTES};
        if self.version != 1 || self.root != root || self.authority != authority
            || self.revision == 0 || self.roster_version == 0 || self.roster_digest == [0; 32]
            || self.members.len() > MAX_MEMBERS || !self.members.contains(&authority)
            || self.grants.len() > MAX_GRANTS || self.records.len() > MAX_RECORDS
            || self.grants.iter().any(|g| !valid_capability(&g.capability)) {
            return Err("invalid authority snapshot".into());
        }
        let mut keys = BTreeSet::new();
        for (id, record) in &self.records {
            let job = &record.job;
            let key = job.idempotency_key.as_ref().ok_or("missing idempotency key")?;
            let worker_valid = job.worker.as_ref().is_some_and(|w| !w.is_empty()
                && w.chars().count() <= MAX_NAME_CHARS);
            if id != &job.id || id.is_empty() || id.len() > 64
                || !valid_capability(&record.grant.capability) || job.capability != record.grant.capability
                || job.owner != record.grant.submitter.to_string()
                || record.epoch == 0 || record.epoch > self.revision
                || !(MIN_TTL_MS..=MAX_TTL_MS).contains(&record.ttl_ms)
                || job.expires_at.0 != job.created_at.0.saturating_add(record.ttl_ms)
                || job.updated_at < job.created_at || job.attempts > 1
                || key.is_empty() || key.chars().count() > MAX_IDEMPOTENCY_KEY_CHARS
                || !keys.insert((&record.grant, key))
                || job.input.len() > MAX_INPUT_BYTES
                || job.result.as_ref().is_some_and(|r| r.len() > MAX_RESULT_BYTES)
                || job.error.as_ref().is_some_and(|e| e.retryable || e.code.chars().count() > MAX_NAME_CHARS
                    || e.message.chars().count() > MAX_ERROR_CHARS)
                || (!job.status.is_terminal() && (record.epoch != self.revision
                    || !self.grants.contains(&record.grant) || !self.members.contains(&record.grant.submitter)
                    || !self.members.contains(&record.grant.target))) {
                return Err("invalid authority job snapshot".into());
            }
            let valid_status = match job.status {
                JobStatus::Queued => job.attempts == 0 && job.worker.is_none()
                    && job.lease_until.is_none() && job.result.is_none() && job.error.is_none(),
                JobStatus::Running => job.attempts == 1 && worker_valid
                    && job.lease_until.is_some_and(|l| l > job.updated_at && l <= job.expires_at)
                    && job.result.is_none() && job.error.is_none(),
                JobStatus::Succeeded => job.attempts == 1 && worker_valid
                    && job.lease_until.is_none() && job.result.is_some() && job.error.is_none(),
                JobStatus::Failed => job.worker.is_none() && job.lease_until.is_none()
                    && job.result.is_none() && job.error.is_some(),
                JobStatus::Canceled | JobStatus::Expired => job.attempts == 0 && job.worker.is_none()
                    && job.lease_until.is_none() && job.result.is_none() && job.error.is_none(),
            };
            if !valid_status || (job.status == JobStatus::Running) != record.token.is_some()
                || record.token == Some([0; 32]) {
                return Err("invalid authority claim snapshot".into());
            }
        }
        Ok(())
    }

    /// Refresh even when a later request fails. A policy revision change
    /// conservatively quarantines all outstanding jobs. An A→B→A policy
    /// cannot reactivate the earlier records.
    pub fn refresh(&mut self, view: &View<'_>, now: Timestamp) -> Result<(), String> {
        Self::validate_view(view)?;
        self.validate_decoded_state(view.root, view.authority)?;
        if self.version != 1 || self.root != view.root || self.authority != view.authority
            || view.policy_revision < self.revision
            || view.roster_version < self.roster_version
            || (view.roster_version == self.roster_version
                && (view.roster_digest != self.roster_digest || self.members != *view.members))
            || self.records.values().any(|r| now < r.job.updated_at)
            || (view.policy_revision == self.revision && self.grants != *view.grants) {
            return Err("authority binding or policy revision mismatch".into());
        }
        self.revision = view.policy_revision;
        self.grants = view.grants.clone();
        self.roster_version = view.roster_version;
        self.roster_digest = view.roster_digest;
        self.members = view.members.clone();
        for record in self.records.values_mut() {
            if !record.job.status.is_terminal()
                && (record.epoch != self.revision || !Self::live(view, &record.grant)) {
                if record.job.status == JobStatus::Running || record.job.attempts != 0 {
                    record.job.status = JobStatus::Failed;
                    record.job.error = Some(JobError::new("outcome_unknown", "authorization changed after possible execution", false));
                } else {
                    record.job.status = JobStatus::Failed;
                    record.job.error = Some(JobError::new("grant_unverified", "authorization no longer current", false));
                }
                record.job.worker = None;
                record.job.lease_until = None;
                record.job.updated_at = now;
            }
            record.job.refresh(now);
            if record.job.status.is_terminal() {
                record.token = None;
            }
        }
        Ok(())
    }

    fn receipt(authority: NodeId, record: &Record) -> Receipt {
        Receipt { authority, target: record.grant.target, job: record.job.clone() }
    }

    /// Admission does not require the target to be online; membership and
    /// explicit grant, not reachability, determine permission.
    #[allow(clippy::too_many_arguments)]
    pub fn submit(&mut self, view: &View<'_>, submitter: NodeId, target: NodeId,
        capability: String, input: Vec<u8>, key: String, id: String, ttl_ms: u64,
        now: Timestamp) -> Result<Receipt, String> {
        self.refresh(view, now)?;
        let grant = Grant { submitter, target, capability };
        if !Self::live(view, &grant) { return Err("task grant denied".into()); }
        let ttl_ms = if ttl_ms == 0 { DEFAULT_TTL_MS } else { ttl_ms };
        for record in self.records.values() {
            if record.grant == grant && record.job.idempotency_key.as_deref() == Some(key.as_str()) {
                if record.job.input != input || record.ttl_ms != ttl_ms {
                    return Err("idempotency conflict".into());
                }
                return Ok(Self::receipt(self.authority, record));
            }
        }
        if self.records.len() >= MAX_RECORDS || self.records.contains_key(&id) {
            return Err("authority capacity or id collision".into());
        }
        let job = Job::new(id.clone(), grant.capability.clone(), submitter.to_string(), input,
            Some(key), now, ttl_ms)?;
        let record = Record { grant, epoch: self.revision, ttl_ms, job, token: None };
        let receipt = Self::receipt(self.authority, &record);
        self.records.insert(id, record);
        Ok(receipt)
    }

    pub fn status(&mut self, view: &View<'_>, submitter: NodeId, id: &str,
        now: Timestamp) -> Result<Receipt, String> {
        self.refresh(view, now)?;
        let record = self.records.get(id).ok_or("task unavailable")?;
        if record.grant.submitter != submitter || !view.members.contains(&submitter) {
            return Err("task unavailable".into());
        }
        Ok(Self::receipt(self.authority, record))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn claim(&mut self, view: &View<'_>, target: NodeId, id: &str, worker: String,
        token: [u8; 32], now: Timestamp, lease_ms: u64) -> Result<Claim, String> {
        self.refresh(view, now)?;
        if token == [0; 32] { return Err("invalid token".into()); }
        let record = self.records.get_mut(id).ok_or("task unavailable")?;
        if record.grant.target != target || !Self::live(view, &record.grant) {
            return Err("task unavailable".into());
        }
        record.job.claim(worker, now, lease_ms)?;
        record.token = Some(token);
        Ok(Claim { receipt: Self::receipt(self.authority, record), token })
    }


    /// Target-only dequeue: no owner or task ID from the caller. The exact
    /// capability is selected by the local worker, not by an arbitrary command.
    /// Oldest queued matching record wins, with ID as a deterministic tie-breaker.
    #[allow(clippy::too_many_arguments)]
    pub fn claim_next(&mut self, view: &View<'_>, target: NodeId, capability: &str,
        worker: String, token: [u8; 32], now: Timestamp, lease_ms: u64) -> Result<Option<Claim>, String> {
        use crate::job::{MAX_NAME_CHARS, MIN_LEASE_MS, MAX_LEASE_MS};
        self.refresh(view, now)?;
        if !valid_capability(capability) || worker.is_empty() || worker.chars().count() > MAX_NAME_CHARS
            || !(MIN_LEASE_MS..=MAX_LEASE_MS).contains(&lease_ms) || token == [0; 32]
            || !view.grants.iter().any(|g| g.target == target && g.capability == capability && Self::live(view, g)) {
            return Err("target capability denied or invalid claim".into());
        }
        let next = self.records.iter().filter(|(_, r)| r.grant.target == target
            && r.grant.capability == capability && r.job.status == JobStatus::Queued
            && Self::live(view, &r.grant))
            .min_by(|(id_a, a), (id_b, b)| (a.job.created_at, *id_a).cmp(&(b.job.created_at, *id_b)))
            .map(|(id, _)| id.clone());
        match next {
            Some(id) => self.claim(view, target, &id, worker, token, now, lease_ms).map(Some),
            None => Ok(None),
        }
    }

    fn fenced(&mut self, target: NodeId, view: &View<'_>, fence: &Fence<'_>) -> Result<&mut Record, String> {
        let record = self.records.get_mut(fence.job_id).ok_or("task unavailable")?;
        if record.grant.target != target || !Self::live(view, &record.grant)
            || record.token != Some(fence.token) || record.job.attempts != fence.attempt
            || record.job.worker.as_deref() != Some(fence.worker) {
            return Err("claim denied".into());
        }
        Ok(record)
    }

    pub fn renew(&mut self, view: &View<'_>, target: NodeId, fence: &Fence<'_>,
        now: Timestamp, lease_ms: u64) -> Result<(), String> {
        self.refresh(view, now)?;
        self.fenced(target, view, fence)?.job.renew(fence.worker, fence.attempt, now, lease_ms)
    }

    pub fn complete(&mut self, view: &View<'_>, target: NodeId, fence: &Fence<'_>,
        result: Vec<u8>, now: Timestamp) -> Result<(), String> {
        self.refresh(view, now)?;
        let record = self.fenced(target, view, fence)?;
        record.job.complete(fence.worker, fence.attempt, result, now)?;
        record.token = None;
        Ok(())
    }

    pub fn fail(&mut self, view: &View<'_>, target: NodeId, fence: &Fence<'_>,
        error: JobError, now: Timestamp) -> Result<(), String> {
        self.refresh(view, now)?;
        let record = self.fenced(target, view, fence)?;
        record.job.fail(fence.worker, fence.attempt, error, now)?;
        record.token = None;
        Ok(())
    }

    pub fn cancel(&mut self, view: &View<'_>, submitter: NodeId, id: &str,
        now: Timestamp) -> Result<(), String> {
        self.refresh(view, now)?;
        let record = self.records.get_mut(id).ok_or("task unavailable")?;
        if record.grant.submitter != submitter || !view.members.contains(&submitter) {
            return Err("task unavailable".into());
        }
        record.job.cancel(now)?;
        record.token = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // covers: R261
    const A: NodeId = NodeId([1; 32]);
    const S: NodeId = NodeId([2; 32]);
    const T: NodeId = NodeId([3; 32]);
    const X: NodeId = NodeId([4; 32]);

    fn grant() -> Grant { Grant { submitter: S, target: T, capability: "echo".into() } }
    fn view<'a>(members: &'a BTreeSet<NodeId>, grants: &'a BTreeSet<Grant>, revision: u64) -> View<'a> {
        View { root: PublicKey([9; 32]), authority: A, members, grants, policy_revision: revision,
            roster_version: 1, roster_digest: [1; 32] }
    }
    fn submit(s: &mut AuthorityState, v: &View<'_>, input: &[u8], key: &str, id: &str) -> Result<Receipt, String> {
        s.submit(v, S, T, "echo".into(), input.to_vec(), key.into(), id.into(), 0, Timestamp(10))
    }

    #[test]
    fn offline_target_and_restart_receipt_fenced_execution() {
        let members = BTreeSet::from([A, S, T, X]);
        let grants = BTreeSet::from([grant()]);
        let v = view(&members, &grants, 1);
        let mut s = AuthorityState::new(&v).unwrap();
        let first = submit(&mut s, &v, b"input", "key", "id").unwrap();
        assert_eq!(first.job.status, JobStatus::Queued);
        let bytes = postcard::to_allocvec(&s).unwrap();
        let mut s: AuthorityState = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(submit(&mut s, &v, b"input", "key", "other").unwrap(), first);
        assert!(submit(&mut s, &v, b"changed", "key", "other").is_err());
        assert!(s.status(&v, X, "id", Timestamp(20)).is_err());
        assert!(s.claim(&v, X, "id", "w".into(), [7; 32], Timestamp(20), 1000).is_err());
        let claimed = s.claim(&v, T, "id", "w".into(), [7; 32], Timestamp(20), 1000).unwrap();
        assert_eq!(claimed.receipt.job.input, b"input");
        let bytes = postcard::to_allocvec(&s).unwrap();
        let mut s: AuthorityState = postcard::from_bytes(&bytes).unwrap();
        let good = Fence { job_id: "id", worker: "w", attempt: 1, token: [7; 32] };
        let bad = Fence { token: [8; 32], ..good };
        assert!(s.complete(&v, T, &bad, vec![], Timestamp(21)).is_err());
        assert!(s.complete(&v, X, &good, vec![], Timestamp(21)).is_err());
        s.renew(&v, T, &good, Timestamp(21), 1000).unwrap();
        s.complete(&v, T, &good, b"ok".to_vec(), Timestamp(22)).unwrap();
        assert!(s.complete(&v, T, &good, b"other".to_vec(), Timestamp(23)).is_err());
        assert_eq!(s.status(&v, S, "id", Timestamp(24)).unwrap().job.result, Some(b"ok".to_vec()));
    }

    #[test]
    fn changed_policy_never_reactivates_and_revoked_running_is_unknown() {
        let members = BTreeSet::from([A, S, T]);
        let grants = BTreeSet::from([grant()]);
        let empty = BTreeSet::new();
        let v = view(&members, &grants, 1);
        let mut s = AuthorityState::new(&v).unwrap();
        submit(&mut s, &v, b"a", "a", "queued").unwrap();
        submit(&mut s, &v, b"b", "b", "running").unwrap();
        s.claim(&v, T, "running", "w".into(), [7; 32], Timestamp(20), 1000).unwrap();
        assert!(s.refresh(&view(&members, &empty, 1), Timestamp(30)).is_err());
        s.refresh(&view(&members, &empty, 2), Timestamp(30)).unwrap();
        let restored = view(&members, &grants, 3);
        s.refresh(&restored, Timestamp(40)).unwrap();
        let queued = s.status(&restored, S, "queued", Timestamp(40)).unwrap().job;
        assert_eq!(queued.attempts, 0);
        assert_eq!(queued.error.unwrap().code, "grant_unverified");
        let running = s.status(&restored, S, "running", Timestamp(40)).unwrap().job;
        assert_eq!(running.error.unwrap().code, "outcome_unknown");
        assert!(s.claim(&restored, T, "queued", "w".into(), [8; 32], Timestamp(40), 1000).is_err());
        assert!(s.refresh(&v, Timestamp(40)).is_err());
    }

    #[test]
    fn target_revocation_and_lease_expiry_fence_settlement() {
        let members = BTreeSet::from([A, S, T]);
        let revoked = BTreeSet::from([A, S]);
        let grants = BTreeSet::from([grant()]);
        let v = view(&members, &grants, 1);
        let mut s = AuthorityState::new(&v).unwrap();
        submit(&mut s, &v, b"a", "a", "id").unwrap();
        s.claim(&v, T, "id", "w".into(), [7; 32], Timestamp(20), 1000).unwrap();
        let fence = Fence { job_id: "id", worker: "w", attempt: 1, token: [7; 32] };
        let revoked_view = View { roster_version: 2, roster_digest: [2; 32], ..view(&revoked, &grants, 1) };
        assert!(s.complete(&revoked_view, T, &fence, vec![], Timestamp(21)).is_err());
        assert!(s.status(&v, S, "id", Timestamp(22)).is_err());
        assert_eq!(s.status(&revoked_view, S, "id", Timestamp(22)).unwrap().job.error.unwrap().code, "outcome_unknown");
        let restored = View { roster_version: 3, roster_digest: [3; 32], ..view(&members, &grants, 1) };
        s.submit(&restored, S, T, "echo".into(), b"b".to_vec(), "b".into(), "id2".into(), 0, Timestamp(23)).unwrap();
        s.claim(&restored, T, "id2", "w".into(), [9; 32], Timestamp(30), 1000).unwrap();
        let late = Fence { job_id: "id2", token: [9; 32], ..fence };
        assert!(s.renew(&restored, T, &late, Timestamp(1030), 1000).is_err());
        assert_eq!(s.status(&restored, S, "id2", Timestamp(1030)).unwrap().job.error.unwrap().code, "outcome_unknown");
    }
    #[test]
    fn invalid_decoded_state_and_roster_rollback_rejected() {
        let members = BTreeSet::from([A, S, T]);
        let grants = BTreeSet::from([grant()]);
        let v = view(&members, &grants, 1);
        let mut s = AuthorityState::new(&v).unwrap();
        submit(&mut s, &v, b"a", "a", "id").unwrap();
        assert!(s.validate_decoded_state(v.root, A).is_ok());
        assert!(s.validate_decoded_state(v.root, X).is_err());
        let mut corrupt = s.clone();
        corrupt.records.get_mut("id").unwrap().job.owner = X.to_string();
        assert!(corrupt.validate_decoded_state(v.root, A).is_err());
        let mut corrupt = s.clone();
        corrupt.records.get_mut("id").unwrap().token = Some([7; 32]);
        assert!(corrupt.validate_decoded_state(v.root, A).is_err());
        let mut corrupt = s.clone();
        let mut duplicate = corrupt.records["id"].clone();
        duplicate.job.id = "duplicate".into();
        corrupt.records.insert("duplicate".into(), duplicate);
        assert!(corrupt.validate_decoded_state(v.root, A).is_err());
        let altered = View { roster_digest: [2; 32], ..view(&members, &grants, 1) };
        assert!(s.refresh(&altered, Timestamp(11)).is_err());
        let newer = View { roster_version: 2, roster_digest: [2; 32], ..view(&members, &grants, 1) };
        s.refresh(&newer, Timestamp(11)).unwrap();
        assert!(s.refresh(&v, Timestamp(12)).is_err());
        let mut corrupt = s.clone();
        corrupt.version = 2;
        assert!(corrupt.validate_decoded_state(v.root, A).is_err());
    }

}

#[cfg(test)]
mod target_dequeue_tests {
    use super::*;

    // covers: R261
    #[test]
    fn claim_next_filters_target_capability_and_orders_oldest() {
        let a = NodeId([1;32]);
        let s = NodeId([2;32]);
        let t = NodeId([3;32]);
        let x = NodeId([4;32]);
        let members = BTreeSet::from([a,s,t,x]);
        let grants = BTreeSet::from([
            Grant { submitter: s, target: t, capability: "echo".into() },
            Grant { submitter: s, target: x, capability: "echo".into() },
            Grant { submitter: s, target: t, capability: "other".into() },
        ]);
        let v = View { root: PublicKey([9;32]), authority: a, members: &members, grants: &grants,
            policy_revision: 1, roster_version: 1, roster_digest: [1;32] };
        let mut state = AuthorityState::new(&v).unwrap();
        for (target, cap, id, time) in [(x,"echo","x",1), (t,"other","other",2), (t,"echo","z",3), (t,"echo","a",4)] {
            state.submit(&v, s, target, cap.into(), vec![], id.into(), id.into(), 0, Timestamp(time)).unwrap();
        }
        assert!(state.claim_next(&v, s, "echo", "w".into(), [7;32], Timestamp(5), 1000).is_err());
        for (id, token) in [("z",[7;32]), ("a",[8;32])] {
            let claim = state.claim_next(&v,t,"echo","w".into(),token,Timestamp(5),1000).unwrap().unwrap();
            assert_eq!(claim.receipt.job.id,id);
        }
        assert!(state.claim_next(&v,t,"echo","w".into(),[9;32],Timestamp(6),1000).unwrap().is_none());
        assert_eq!(state.status(&v,s,"x",Timestamp(6)).unwrap().job.status,JobStatus::Queued);
        assert_eq!(state.status(&v,s,"other",Timestamp(6)).unwrap().job.status,JobStatus::Queued);
        assert!(state.claim_next(&v,t,"echo","w".into(),[9;32],Timestamp(1005),1000).unwrap().is_none());
        assert_eq!(state.status(&v,s,"z",Timestamp(1005)).unwrap().job.error.unwrap().code,"outcome_unknown");
    }
}
