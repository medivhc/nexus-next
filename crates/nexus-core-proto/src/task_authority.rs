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
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub authority: NodeId,
    pub target: NodeId,
    pub job: Job,
}

/// Returned only to the authenticated target on a successful claim.
#[derive(Clone, PartialEq, Eq)]
pub struct Claim {
    pub receipt: Receipt,
    pub token: [u8; 32],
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
    records: BTreeMap<String, Record>,
}

/// Small experimental bound, independently enforced before admission.
/// No eviction: retention and production capacity policy are separate work.
pub const MAX_RECORDS: usize = 64;
pub const MAX_GRANTS: usize = 64;

impl AuthorityState {
    pub fn new(view: &View<'_>) -> Result<Self, String> {
        Self::validate_view(view)?;
        Ok(Self { version: 1, root: view.root, authority: view.authority,
            revision: view.policy_revision, grants: view.grants.clone(), records: BTreeMap::new() })
    }

    fn validate_view(view: &View<'_>) -> Result<(), String> {
        if view.policy_revision == 0 || !view.members.contains(&view.authority)
            || view.grants.len() > MAX_GRANTS || view.grants.iter().any(|g| !valid_capability(&g.capability)) {
            return Err("invalid authority policy or roster".into());
        }
        Ok(())
    }

    fn live(view: &View<'_>, grant: &Grant) -> bool {
        view.grants.contains(grant) && view.members.contains(&grant.submitter)
            && view.members.contains(&grant.target)
    }

    /// Refresh even when a later request fails. A policy revision change
    /// conservatively quarantines all outstanding jobs. An A→B→A policy
    /// cannot reactivate the earlier records.
    pub fn refresh(&mut self, view: &View<'_>, now: Timestamp) -> Result<(), String> {
        Self::validate_view(view)?;
        if self.version != 1 || self.root != view.root || self.authority != view.authority
            || view.policy_revision < self.revision
            || (view.policy_revision == self.revision && self.grants != *view.grants) {
            return Err("authority binding or policy revision mismatch".into());
        }
        self.revision = view.policy_revision;
        self.grants = view.grants.clone();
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
        View { root: PublicKey([9; 32]), authority: A, members, grants, policy_revision: revision }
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
        assert!(s.complete(&view(&revoked, &grants, 1), T, &fence, vec![], Timestamp(21)).is_err());
        assert_eq!(s.status(&v, S, "id", Timestamp(22)).unwrap().job.error.unwrap().code, "outcome_unknown");
        submit(&mut s, &v, b"b", "b", "id2").unwrap();
        s.claim(&v, T, "id2", "w".into(), [9; 32], Timestamp(30), 1000).unwrap();
        let late = Fence { job_id: "id2", token: [9; 32], ..fence };
        assert!(s.renew(&v, T, &late, Timestamp(1030), 1000).is_err());
        assert_eq!(s.status(&v, S, "id2", Timestamp(1030)).unwrap().job.error.unwrap().code, "outcome_unknown");
    }
}
