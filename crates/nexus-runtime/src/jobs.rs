//!
//! 统一异步任务（R261）：任务簿、持久化、worker 领取/完成/失败、本机与远端控制入口。
//!
//! 任务存在本机 data dir 的 `jobs-v1` 键里（postcard 编码）。大对象由调用方放 Drive/CAS，
//! 这里只接受不超过 [`nexus_core_proto::job::MAX_INPUT_BYTES`] 的内联输入/结果。

use super::*;
use nexus_core_proto::job::{
    Job, JobError, JobStatus, DEFAULT_LEASE_MS, DEFAULT_TTL_MS, MAX_INPUT_BYTES,
    MAX_LEASE_MS, MAX_RESULT_BYTES, MAX_TTL_MS, MIN_LEASE_MS, MIN_TTL_MS,
};
use nexus_core_proto::authz::PrincipalRef;

const KEY_JOBS: &str = "jobs-v1";
const MAX_STORED_JOBS: usize = 1024;

// Admission budgets for one persisted tasks authority (jobs-v1). These are
// conservative accounting ceilings, not a guarantee of process RSS or disk
// availability. Existing stores can be over-budget; they may settle but not
// accept new work that would exceed the applicable limit.
const MAX_JOB_STORE_BYTES: usize = 64 * 1024 * 1024;
const MAX_JOB_OWNER_BYTES: usize = 16 * 1024 * 1024;
const JOB_MAP_HEADER_RESERVE: usize = 10;
// Bound the mutable part: result length/tag, error code and message (each
// Unicode scalar <= 4 bytes), worker name, status/attempt and time varints.
// Result/error are exclusive for valid jobs, but reserve both conservatively.
const JOB_OUTCOME_METADATA_RESERVE: usize = 4096;

fn quota_error(message: &str) -> WireError {
    job_err(ErrorCode::InvalidState, message)
}

fn entry_reservation(id: &str, job: &Job) -> Result<usize, WireError> {
    // Postcard serializes map key and value consecutively, like this tuple.
    let encoded = postcard::experimental::serialized_size(&(id, job))
        .map_err(|_| job_err(ErrorCode::Internal, "任务存储字节计量失败"))?;
    if job.status.is_terminal() {
        return Ok(encoded);
    }
    // These fields are immutable throughout the accepted job lifecycle.
    // The reservation does not grow when a queued job is claimed or renewed.
    let immutable = postcard::experimental::serialized_size(&(
        id, &job.id, &job.capability, &job.owner, &job.input, &job.idempotency_key,
        job.created_at, job.expires_at,
    )).map_err(|_| job_err(ErrorCode::Internal, "任务存储字节计量失败"))?;
    let reserved = immutable.checked_add(MAX_RESULT_BYTES)
        .and_then(|n| n.checked_add(JOB_OUTCOME_METADATA_RESERVE))
        .ok_or_else(|| quota_error("任务存储字节计量溢出"))?;
    // Old or malformed active records may already be larger than a normal
    // reservation. Count at least their actual retained bytes.
    Ok(encoded.max(reserved))
}


#[derive(Serialize, Deserialize)]
struct JobPageCursor {
    owner: Option<String>,
    capability: Option<String>,
    created_at: Timestamp,
    id: String,
}

fn invalid_page_cursor() -> WireError {
    job_err(ErrorCode::InvalidInput, "任务分页游标无效或已过期；请从第一页重新查询")
}

// Keyset traversal over the current visible set, not a frozen snapshot. An
// evicted anchor fails explicitly rather than silently skipping tasks.
fn job_summary_page<'a>(
    jobs: impl Iterator<Item = &'a Job>,
    owner: Option<&str>,
    capability: Option<&str>,
    limit: u16,
    cursor: Option<&str>,
) -> Result<nexus_wire::JobPage, WireError> {
    use nexus_wire::{JobPage, JobSummary, JOB_PAGE_MAX_CURSOR, JOB_PAGE_MAX_LIMIT};
    if !(1..=JOB_PAGE_MAX_LIMIT).contains(&limit) {
        return Err(job_err(ErrorCode::InvalidInput, "任务分页大小必须在 1 到 128 之间"));
    }
    if let Some(capability) = capability {
        if capability.len() > 64 {
            return Err(job_err(ErrorCode::InvalidInput, "任务能力名过长"));
        }
        valid_job_capability(capability)?;
    }
    let cursor = cursor.map(|encoded| {
        if encoded.is_empty() || encoded.len() > JOB_PAGE_MAX_CURSOR
            || !encoded.len().is_multiple_of(2)
            || !encoded.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(invalid_page_cursor());
        }
        let bytes = nexus_wire::hex_decode(encoded).ok_or_else(invalid_page_cursor)?;
        let c: JobPageCursor = postcard::from_bytes(&bytes).map_err(|_| invalid_page_cursor())?;
        if c.owner.as_deref() != owner || c.capability.as_deref() != capability
            || c.id.len() != 32 || !c.id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || postcard::to_allocvec(&c).map_err(|_| invalid_page_cursor())? != bytes
        {
            return Err(invalid_page_cursor());
        }
        Ok(c)
    }).transpose()?;
    let mut visible: Vec<&Job> = jobs.filter(|j| owner.is_none_or(|o| j.owner == o))
        .filter(|j| capability.is_none_or(|c| j.capability == c)).collect();
    visible.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.id.cmp(&b.id)));
    let start = match cursor {
        Some(c) => visible.binary_search_by(|j| j.created_at.cmp(&c.created_at).then_with(|| j.id.cmp(&c.id)))
            .map_err(|_| invalid_page_cursor())? + 1,
        None => 0,
    };
    let end = visible.len().min(start + usize::from(limit));
    let mut summaries = Vec::with_capacity(end - start);
    for j in &visible[start..end] {
        // Legacy/corrupt records must not bypass the fixed metadata bound.
        if j.id.len() != 32 || !j.id.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || j.capability.len() > 64 || valid_job_capability(&j.capability).is_err()
        {
            return Err(job_err(ErrorCode::InvalidState, "任务元数据无效；请按任务编号查询"));
        }
        summaries.push(JobSummary { id: j.id.clone(), capability: j.capability.clone(), status: j.status,
            attempts: j.attempts, created_at: j.created_at, updated_at: j.updated_at, expires_at: j.expires_at });
    }
    let next_cursor = if end < visible.len() {
        let last = visible[end - 1];
        let c = JobPageCursor { owner: owner.map(str::to_owned), capability: capability.map(str::to_owned),
            created_at: last.created_at, id: last.id.clone() };
        let token = nexus_wire::hex_encode(&postcard::to_allocvec(&c)
            .map_err(|_| job_err(ErrorCode::Internal, "任务游标编码失败"))?);
        if token.len() > JOB_PAGE_MAX_CURSOR {
            return Err(job_err(ErrorCode::InvalidState, "任务游标超过上限"));
        }
        Some(token)
    } else { None };
    let page = JobPage { jobs: summaries, next_cursor };
    let size = postcard::experimental::serialized_size(&page)
        .map_err(|_| job_err(ErrorCode::Internal, "任务分页编码失败"))?;
    if size > nexus_wire::MAX_FRAME - JOB_LIST_ENVELOPE_RESERVE {
        return Err(job_err(ErrorCode::InvalidState, "任务分页超过单帧上限"));
    }
    Ok(page)
}

// Reserve space for the postcard vector length, enum tags and peer envelope
// (minor + body length). Both local CtlResponse and peer Response fit.
const JOB_LIST_ENVELOPE_RESERVE: usize = 64;

fn bounded_job_list<'a>(
    jobs: impl Iterator<Item = &'a Job>,
    owner: Option<&str>,
    capability: Option<&str>,
) -> Result<Vec<Job>, WireError> {
    let mut remaining = nexus_wire::MAX_FRAME - JOB_LIST_ENVELOPE_RESERVE;
    let mut matches = Vec::new();
    for job in jobs
        .filter(|j| owner.is_none_or(|o| j.owner == o))
        .filter(|j| capability.is_none_or(|c| j.capability == c))
    {
        // Count serialized bytes without allocating input/result copies.
        let size = postcard::experimental::serialized_size(job)
            .map_err(|_| job_err(ErrorCode::Internal, "任务列表编码失败"))?;
        remaining = remaining.checked_sub(size).ok_or_else(|| {
            job_err(ErrorCode::InvalidState, "任务列表超过单帧上限；请按能力筛选，或按任务编号查询")
        })?;
        matches.push(job);
    }
    matches.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.id.cmp(&b.id)));
    Ok(matches.into_iter().cloned().collect())
}


#[derive(Default, Serialize, Deserialize)]
pub(crate) struct JobStore {
    jobs: BTreeMap<String, Job>,
    // A failed store_put has an unknown on-disk outcome. Never expose or
    // overwrite this in-memory state until a fresh daemon loads the store.
    // Not persisted: preserve the jobs-v1 postcard encoding.
    #[serde(skip)]
    poisoned: bool,
}

impl JobStore {
    pub(crate) fn load<S: System>(system: &S) -> io::Result<Self> {
        match system.store_get(KEY_JOBS)? {
            None => Ok(Self::default()),
            Some(bytes) => postcard::from_bytes(&bytes)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("{KEY_JOBS} 文件损坏"))),
        }
    }

    fn ensure_healthy(&self) -> Result<(), WireError> {
        if self.poisoned {
            return Err(job_err(ErrorCode::Internal, "任务存储写入结果不确定；请检查存储并重启常驻程序后查询任务"));
        }
        Ok(())
    }

    /// The synchronous control path holds the only mutable store borrow. Until
    /// this succeeds no caller can observe the mutation. Even an error after
    /// replacement is ambiguous, so do not automatically roll back or retry.
    fn persist<S: System>(&mut self, system: &S) -> Result<(), WireError> {
        self.ensure_healthy()?;
        let result = postcard::to_allocvec(self)
            .map_err(io::Error::other)
            .and_then(|bytes| system.store_put(KEY_JOBS, &bytes));
        if let Err(e) = result {
            self.poisoned = true;
            nexus_fabric::diag::emit("job.persist", nexus_fabric::diag::json!({ "error": e.to_string() }));
            return self.ensure_healthy();
        }
        Ok(())
    }

    fn refresh_all(&mut self, now: Timestamp) -> bool {
        let mut changed = false;
        for job in self.jobs.values_mut() {
            changed |= job.refresh(now);
        }
        changed
    }

    /// Keep keyed terminal receipts at least through the accepted expiry and
    /// one day after settlement. Active jobs are never eligible for eviction.
    fn evictable(job: &Job, now: Timestamp) -> bool {
        job.status.is_terminal()
            && (job.idempotency_key.is_none()
                || now.0 >= job.expires_at.0.max(job.updated_at.0.saturating_add(DEFAULT_TTL_MS)))
    }

    /// Plan exactly the existing count-based eviction, then account the
    /// candidate and all retained records. No mutation until all checks pass.
    /// Byte pressure alone must not evict any additional terminal receipt.
    fn admission_plan(&self, job: &Job, now: Timestamp, limits: Option<(usize, usize)>)
        -> Result<Vec<String>, WireError>
    {
        let remove_count = self.jobs.len().saturating_add(1).saturating_sub(MAX_STORED_JOBS);
        let mut terminal: Vec<_> = if remove_count == 0 {
            Vec::new()
        } else {
            self.jobs.iter().filter(|(_, job)| Self::evictable(job, now))
                .map(|(id, job)| (job.updated_at, id.as_str())).collect()
        };
        if terminal.len() < remove_count {
            return Err(quota_error("任务簿已满；请稍后重试，保留原幂等键"));
        }
        terminal.sort_unstable();
        let remove: std::collections::BTreeSet<&str> = terminal.into_iter()
            .take(remove_count).map(|(_, id)| id).collect();

        // Direct-job mode preserves the original count-only admission semantics.
        let Some((global, per_owner)) = limits else {
            return Ok(remove.into_iter().map(str::to_owned).collect());
        };
        let new_bytes = entry_reservation(&job.id, job)?;
        let mut total = JOB_MAP_HEADER_RESERVE.checked_add(new_bytes)
            .ok_or_else(|| quota_error("任务存储字节计量溢出"))?;
        let mut owner_bytes = new_bytes;
        for (id, old) in &self.jobs {
            if remove.contains(id.as_str()) { continue; }
            let bytes = entry_reservation(id, old)?;
            total = total.checked_add(bytes).ok_or_else(|| quota_error("任务存储字节计量溢出"))?;
            if old.owner == job.owner {
                owner_bytes = owner_bytes.checked_add(bytes).ok_or_else(|| quota_error("任务存储字节计量溢出"))?;
            }
        }
        if total > global {
            return Err(quota_error("任务簿全局字节额度已满；保留原幂等键，等待任务结束释放预留或管理员处理"));
        }
        if owner_bytes > per_owner {
            return Err(quota_error("任务所有者字节额度已满；保留原幂等键，等待任务结束释放预留或管理员处理"));
        }
        Ok(remove.into_iter().map(str::to_owned).collect())
    }
}

fn job_err(code: ErrorCode, message: impl Into<String>) -> WireError {
    err(code, message)
}

fn valid_job_capability(capability: &str) -> Result<(), WireError> {
    if !valid_segment(capability) {
        return Err(job_err(ErrorCode::InvalidInput, format!("能力名 {capability:?} 不合法：只能用字母、数字、- 和 _")));
    }
    Ok(())
}

/// Root rotation is deliberately fail-closed until durable lineage migration exists.
fn scoped_owner(root: &PublicKey, kind: &str, subject: &[u8]) -> String {
    format!("v2:{}:{kind}:{}", nexus_wire::hex_encode(&root.0), nexus_wire::hex_encode(subject))
}

fn web_subject(key: &WebKey) -> [u8; 32] {
    use sha2_webpush::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"nexus/job-owner/web-credential/v2");
    for part in [&key.credential_id[..], &key.public_key.0[..], key.rp_id.as_bytes()] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    let mut subject = [0; 32];
    subject.copy_from_slice(&hash.finalize());
    subject
}

fn principal_owner(roster: &Roster, peer: NodeId, principal: &Principal) -> Result<String, WireError> {
    Ok(match principal {
        Principal::Device => {
            roster.device(peer).ok_or_else(|| job_err(ErrorCode::Denied, "任务身份无法验证"))?;
            scoped_owner(&roster.root, "device", &peer.0)
        }
        Principal::Agent { cert, .. } => scoped_owner(&roster.root, "agent", &cert.cert.agent.0),
        Principal::Web { session } => {
            let key = roster.web_key(&session.session.label)
                .filter(|key| key.credential_id == session.session.credential_id)
                .ok_or_else(|| job_err(ErrorCode::Denied, "任务身份无法验证"))?;
            scoped_owner(&roster.root, "web", &web_subject(key))
        }
    })
}

fn current_owner_namespace(owner: &str, roster: Option<&Roster>) -> bool {
    if owner == "local" { return true; }
    let Some(roster) = roster else { return false };
    let root = nexus_wire::hex_encode(&roster.root.0);
    let mut parts = owner.split(':');
    if parts.next() != Some("v2") || parts.next() != Some(root.as_str()) {
        return false;
    }
    if !matches!(parts.next(), Some("device" | "agent" | "web")) { return false; }
    let Some(subject) = parts.next() else { return false; };
    subject.len() == 64 && subject.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) && parts.next().is_none()
}

/// This checks live membership and explicit revocation, not a new authorization
/// decision. Agent grant/expiry reauthorization needs durable admission proof.
fn active_owner(job: &Job, roster: Option<&Roster>) -> bool {
    if job.owner == "local" { return true; }
    let Some(roster) = roster else { return false; };
    if !current_owner_namespace(&job.owner, Some(roster)) { return false; }
    match job.owner.split(':').nth(2) {
        Some("device") => roster.devices.iter().any(|d| scoped_owner(&roster.root, "device", &d.node_id.0) == job.owner),
        Some("agent") => !roster.revoked_agents.iter().any(|r| scoped_owner(&roster.root, "agent", &r.agent.0) == job.owner),
        // Membership only. Do not pretend to reauthorize previously approved
        // ask/sign grants without a durable admission proof.
        Some("web") => roster.web_keys.iter().any(|key| scoped_owner(&roster.root, "web", &web_subject(key)) == job.owner),
        _ => false,
    }
}

fn quarantine_unverified(job: &mut Job, now: Timestamp) -> bool {
    if job.status.is_terminal() { return false; }
    let started = job.status == JobStatus::Running || job.attempts != 0;
    let code = if started { "outcome_unknown" } else { "owner_unverified" };
    job.status = JobStatus::Failed;
    job.error = Some(JobError::new(code, "任务身份无法验证；请本机管理员检查，不会自动执行", false));
    job.worker = None;
    job.lease_until = None;
    job.updated_at = now;
    true
}

fn principal_ref(peer: NodeId, principal: &Principal) -> PrincipalRef {
    match principal {
        Principal::Device => PrincipalRef::Device(peer),
        Principal::Agent { cert, .. } => PrincipalRef::Agent { id: cert.cert.agent, label: cert.cert.label.clone() },
        Principal::Web { session } => PrincipalRef::Web { label: session.session.label.clone() },
    }
}

impl<T: Transport, S: System> Node<T, S> {
    fn job_now(&self) -> Timestamp {
        self.system.now()
    }

    fn job_refresh_persist(&self) -> Result<(), WireError> {
        self.job_refresh_persist_at(self.job_now())
    }

    fn job_refresh_persist_at(&self, now: Timestamp) -> Result<(), WireError> {
        let roster = self.verified_job_roster();
        let mut store = self.jobs.borrow_mut();
        store.ensure_healthy()?;
        let mut changed = false;
        for job in store.jobs.values_mut() {
            if !active_owner(job, roster.as_ref()) {
                changed |= quarantine_unverified(job, now);
            }
        }
        changed |= store.refresh_all(now);
        if changed {
            store.persist(&self.system)?;
        }
        Ok(())
    }

    fn new_job_id(&self) -> String {
        loop {
            let mut bytes = [0u8; 16];
            self.system.random(&mut bytes);
            let id = nexus_wire::hex_encode(&bytes);
            if !self.jobs.borrow().jobs.contains_key(&id) {
                return id;
            }
        }
    }

    fn verified_job_roster(&self) -> Option<Roster> {
        let trust = self.trust.borrow();
        let root = trust.root.as_ref()?;
        let roster = trust.roster.as_ref()?.verify(root).ok()?;
        roster.device(self.me())?;
        Some(roster.clone())
    }

    /// Local admin remains unrestricted. Local agents use the remote namespace.
    fn ctl_job_owner(&self, agent: Option<&AgentCredential>) -> Result<Option<String>, WireError> {
        let Some(agent) = agent else { return Ok(None); };
        let roster = self.verified_job_roster().ok_or_else(|| job_err(ErrorCode::Denied, "任务身份无法验证"))?;
        agent.cert.validate(&roster, self.job_now()).map_err(|_| job_err(ErrorCode::Denied, "任务身份无法验证"))?;
        Ok(Some(scoped_owner(&roster.root, "agent", &agent.cert.cert.agent.0)))
    }

    fn rpc_job_owner(&self, roster: &Roster, peer: NodeId, principal: &Principal) -> Result<String, WireError> {
        let current = self.verified_job_roster().ok_or_else(|| job_err(ErrorCode::Denied, "任务身份无法验证"))?;
        if current != *roster {
            return Err(job_err(ErrorCode::Denied, "任务授权期间名册已变化，请重新请求"));
        }
        principal_owner(&current, peer, principal)
    }

    fn audit_job(&self, roster: &Roster, peer: NodeId, principal: &Principal, capability: &str, resource: &str, outcome: Outcome) {
        self.audit(
            roster,
            &AuditEvent {
                at: self.job_now(),
                peer,
                principal: principal_ref(peer, principal),
                capability: capability.to_string(),
                resource: resource.to_string(),
                outcome,
            },
        );
    }

    /// 提交任务（本机或远端已鉴权的调用方）。
    fn job_submit_inner(
        &self,
        owner: String,
        capability: String,
        input: Vec<u8>,
        idempotency_key: Option<String>,
        ttl_ms: u64,
    ) -> Result<Job, WireError> {
        valid_job_capability(&capability)?;
        if input.len() > MAX_INPUT_BYTES {
            return Err(job_err(ErrorCode::InvalidInput, format!("任务输入超过上限（{MAX_INPUT_BYTES} 字节）")));
        }
        let ttl_ms = if ttl_ms == 0 { DEFAULT_TTL_MS } else { ttl_ms };
        if !(MIN_TTL_MS..=MAX_TTL_MS).contains(&ttl_ms) {
            return Err(job_err(ErrorCode::InvalidInput, format!("任务有效期必须在 {MIN_TTL_MS} 到 {MAX_TTL_MS} 毫秒之间")));
        }
        let now = self.job_now();
        self.job_refresh_persist_at(now)?;
        let roster = self.verified_job_roster();
        if !current_owner_namespace(&owner, roster.as_ref()) {
            return Err(job_err(ErrorCode::Denied, "任务身份无法验证"));
        }
        {
            let store = self.jobs.borrow();
            if let Some(key) = &idempotency_key {
                // Reject rather than expose receipt or re-execute an old key.
                if owner != "local" && store.jobs.values().any(|j| {
                    j.capability == capability && j.idempotency_key.as_deref() == Some(key.as_str())
                        && !current_owner_namespace(&j.owner, roster.as_ref())
                }) {
                    return Err(job_err(ErrorCode::InvalidState, "任务幂等键需要管理员核对"));
                }
                if let Some(existing) = store.jobs.values().find(|j| {
                    j.owner == owner && j.capability == capability && j.idempotency_key.as_deref() == Some(key.as_str())
                }) {
                    // A key identifies one accepted request, not any later request
                    // for the same capability. 0 TTL has already been normalized.
                    if existing.input != input
                        || existing.expires_at.0.saturating_sub(existing.created_at.0) != ttl_ms
                    {
                        return Err(job_err(ErrorCode::InvalidInput, "幂等键已用于不同任务输入或有效期"));
                    }
                    return Ok(existing.clone());
                }
            }
        }
        let id = self.new_job_id();
        let job = Job::new(id, capability, owner, input, idempotency_key, now, ttl_ms)
            .map_err(|why| job_err(ErrorCode::InvalidInput, why))?;
        let mut store = self.jobs.borrow_mut();
        let limits = self.job_admission_budget.then_some((MAX_JOB_STORE_BYTES, MAX_JOB_OWNER_BYTES));
        let remove = store.admission_plan(&job, now, limits)?;
        for id in remove {
            store.jobs.remove(&id);
        }
        store.jobs.insert(job.id.clone(), job.clone());
        store.persist(&self.system)?;
        Ok(job)
    }

    fn job_lookup(&self, job_id: &str) -> Result<Job, WireError> {
        self.job_refresh_persist()?;
        self.jobs
            .borrow()
            .jobs
            .get(job_id)
            .cloned()
            .ok_or_else(|| job_err(ErrorCode::NotFound, format!("没有任务 {job_id}")))
    }

    fn job_owned(&self, job_id: &str, owner: Option<&str>) -> Result<Job, WireError> {
        let job = self.job_lookup(job_id)?;
        if let Some(owner) = owner {
            if job.owner != owner {
                return Err(job_err(ErrorCode::Denied, "这个任务不属于当前调用方"));
            }
        }
        Ok(job)
    }

    fn job_cancel_inner(&self, job_id: &str, owner: Option<&str>) -> Result<Job, WireError> {
        let now = self.job_now();
        self.job_refresh_persist()?;
        let mut store = self.jobs.borrow_mut();
        let job = store
            .jobs
            .get_mut(job_id)
            .ok_or_else(|| job_err(ErrorCode::NotFound, format!("没有任务 {job_id}")))?;
        if let Some(owner) = owner {
            if job.owner != owner {
                return Err(job_err(ErrorCode::Denied, "这个任务不属于当前调用方"));
            }
        }
        job.cancel(now).map_err(|why| job_err(ErrorCode::InvalidState, why))?;
        let out = job.clone();
        store.persist(&self.system)?;
        Ok(out)
    }

    fn job_list_inner(&self, owner: Option<&str>, capability: Option<&str>) -> Result<Vec<Job>, WireError> {
        self.job_refresh_persist()?;
        let store = self.jobs.borrow();
        bounded_job_list(store.jobs.values(), owner, capability)
    }

    fn job_list_page_inner(&self, owner: Option<&str>, capability: Option<&str>,
        limit: u16, cursor: Option<&str>) -> Result<nexus_wire::JobPage, WireError> {
        self.job_refresh_persist()?;
        let store = self.jobs.borrow();
        job_summary_page(store.jobs.values(), owner, capability, limit, cursor)
    }

    fn job_claim_inner(&self, capability: &str, worker: String, lease_ms: u64) -> Result<Option<Job>, WireError> {
        valid_job_capability(capability)?;
        let lease_ms = if lease_ms == 0 { DEFAULT_LEASE_MS } else { lease_ms };
        if !(MIN_LEASE_MS..=MAX_LEASE_MS).contains(&lease_ms) {
            return Err(job_err(ErrorCode::InvalidInput, format!("租约必须在 {MIN_LEASE_MS} 到 {MAX_LEASE_MS} 毫秒之间")));
        }
        let now = self.job_now();
        self.job_refresh_persist()?;
        let mut store = self.jobs.borrow_mut();
        let candidate = store
            .jobs
            .values()
            .filter(|j| j.status == JobStatus::Queued && j.capability == capability)
            .min_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.id.cmp(&b.id)))
            .map(|j| j.id.clone());
        let Some(id) = candidate else { return Ok(None) };
        let job = store.jobs.get_mut(&id).expect("刚找到的任务还在");
        job.claim(worker, now, lease_ms).map_err(|why| job_err(ErrorCode::InvalidInput, why))?;
        let out = job.clone();
        store.persist(&self.system)?;
        Ok(Some(out))
    }

    fn job_renew_inner(&self, job_id: &str, worker: &str, attempt: u32, lease_ms: u64) -> Result<Job, WireError> {
        let lease_ms = if lease_ms == 0 { DEFAULT_LEASE_MS } else { lease_ms };
        if !(MIN_LEASE_MS..=MAX_LEASE_MS).contains(&lease_ms) {
            return Err(job_err(ErrorCode::InvalidInput, format!("租约必须在 {MIN_LEASE_MS} 到 {MAX_LEASE_MS} 毫秒之间")));
        }
        let now = self.job_now();
        self.job_refresh_persist_at(now)?;
        let mut store = self.jobs.borrow_mut();
        let job = store.jobs.get_mut(job_id)
            .ok_or_else(|| job_err(ErrorCode::NotFound, format!("没有任务 {job_id}")))?;
        let previous = job.lease_until;
        job.renew(worker, attempt, now, lease_ms).map_err(|why| job_err(ErrorCode::InvalidState, why))?;
        let out = job.clone();
        if out.lease_until != previous {
            store.persist(&self.system)?;
        }
        Ok(out)
    }

    fn job_complete_inner(&self, job_id: &str, worker: &str, attempt: u32, result: Vec<u8>) -> Result<Job, WireError> {
        if result.len() > MAX_RESULT_BYTES {
            return Err(job_err(ErrorCode::InvalidInput, format!("任务结果超过上限（{MAX_RESULT_BYTES} 字节）")));
        }
        let now = self.job_now();
        self.job_refresh_persist()?;
        let mut store = self.jobs.borrow_mut();
        let job = store
            .jobs
            .get_mut(job_id)
            .ok_or_else(|| job_err(ErrorCode::NotFound, format!("没有任务 {job_id}")))?;
        job.complete(worker, attempt, result, now).map_err(|why| job_err(ErrorCode::InvalidState, why))?;
        let out = job.clone();
        store.persist(&self.system)?;
        Ok(out)
    }

    fn job_fail_inner(&self, job_id: &str, worker: &str, attempt: u32, error: JobError) -> Result<Job, WireError> {
        let now = self.job_now();
        self.job_refresh_persist()?;
        let mut store = self.jobs.borrow_mut();
        let job = store
            .jobs
            .get_mut(job_id)
            .ok_or_else(|| job_err(ErrorCode::NotFound, format!("没有任务 {job_id}")))?;
        job.fail(worker, attempt, error, now).map_err(|why| job_err(ErrorCode::InvalidState, why))?;
        let out = job.clone();
        store.persist(&self.system)?;
        Ok(out)
    }

    // ------------------------------------------------------------ 节点间 RPC（R261）

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn job_rpc_submit(
        &self,
        peer: NodeId,
        principal: &Principal,
        roster: &Roster,
        capability: String,
        input: Vec<u8>,
        idempotency_key: Option<String>,
        ttl_ms: u64,
    ) -> Response {
        let me = roster.device(self.me()).map(|d| d.name.clone()).unwrap_or_default();
        let owner = match self.rpc_job_owner(roster, peer, principal) {
            Ok(owner) => owner,
            Err(e) => return Response::Error(e),
        };
        match self.job_submit_inner(owner, capability, input, idempotency_key, ttl_ms) {
            Ok(job) => {
                self.audit_job(roster, peer, principal, "job.submit", &format!("{me}/job/{}", job.id), Outcome::Allow);
                Response::Job(job)
            }
            Err(e) => Response::Error(e),
        }
    }

    pub(crate) fn job_rpc_status(&self, peer: NodeId, principal: &Principal, roster: &Roster, job_id: &str) -> Response {
        let owner = match self.rpc_job_owner(roster, peer, principal) {
            Ok(owner) => owner,
            Err(e) => return Response::Error(e),
        };
        match self.job_owned(job_id, Some(&owner)) {
            Ok(job) => {
                self.audit_job(roster, peer, principal, "job.read", &format!("{}/job/{}", self.name(), job.id), Outcome::Allow);
                Response::Job(job)
            }
            Err(e) => Response::Error(e),
        }
    }

    pub(crate) fn job_rpc_result(&self, peer: NodeId, principal: &Principal, roster: &Roster, job_id: &str) -> Response {
        let owner = match self.rpc_job_owner(roster, peer, principal) {
            Ok(owner) => owner,
            Err(e) => return Response::Error(e),
        };
        match self.job_owned(job_id, Some(&owner)) {
            Ok(job) => {
                self.audit_job(roster, peer, principal, "job.read", &format!("{}/job/{}", self.name(), job.id), Outcome::Allow);
                Response::JobResult { result: job.result.clone(), job }
            }
            Err(e) => Response::Error(e),
        }
    }

    pub(crate) fn job_rpc_cancel(&self, peer: NodeId, principal: &Principal, roster: &Roster, job_id: &str) -> Response {
        let owner = match self.rpc_job_owner(roster, peer, principal) {
            Ok(owner) => owner,
            Err(e) => return Response::Error(e),
        };
        match self.job_cancel_inner(job_id, Some(&owner)) {
            Ok(job) => {
                self.audit_job(roster, peer, principal, "job.cancel", &format!("{}/job/{}", self.name(), job.id), Outcome::Allow);
                Response::Job(job)
            }
            Err(e) => Response::Error(e),
        }
    }

    pub(crate) fn job_rpc_list(&self, peer: NodeId, principal: &Principal, roster: &Roster, capability: Option<String>) -> Response {
        let owner = match self.rpc_job_owner(roster, peer, principal) {
            Ok(owner) => owner,
            Err(e) => return Response::Error(e),
        };
        match self.job_list_inner(Some(&owner), capability.as_deref()) {
            Ok(jobs) => {
                self.audit_job(roster, peer, principal, "job.list", &self.name(), Outcome::Allow);
                Response::Jobs(jobs)
            }
            Err(e) => Response::Error(e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn job_rpc_list_page(&self, peer: NodeId, principal: &Principal, roster: &Roster,
        capability: Option<String>, limit: u16, cursor: Option<String>) -> Response {
        let owner = match self.rpc_job_owner(roster, peer, principal) {
            Ok(owner) => owner,
            Err(e) => return Response::Error(e),
        };
        match self.job_list_page_inner(Some(&owner), capability.as_deref(), limit, cursor.as_deref()) {
            Ok(page) => {
                self.audit_job(roster, peer, principal, "job.list", &self.name(), Outcome::Allow);
                Response::JobListPage(page)
            }
            Err(e) => Response::Error(e),
        }
    }

    // ------------------------------------------------------------ 本机控制通道（R261）

    pub(crate) async fn ctl_job_submit(
        &self,
        agent: Option<&AgentCredential>,
        node: Option<String>,
        capability: String,
        input: Vec<u8>,
        idempotency_key: Option<String>,
        ttl_ms: u64,
    ) -> Result<CtlResponse, WireError> {
        if let Some(node) = node {
            let device = self.resolve_for(&node, agent)?;
            if device.node_id != self.me() {
                let body = Request::JobSubmit { capability, input, idempotency_key, ttl_ms };
                return match self.call_node(&device, body, agent).await? {
                    Response::Job(job) => Ok(CtlResponse::Job(job)),
                    other => Err(internal(format!("对方的回应无法理解：{other:?}"))),
                };
            }
        }
        self.authorize_local_wait(agent, &Request::JobSubmit {
            capability: capability.clone(),
            input: input.clone(),
            idempotency_key: idempotency_key.clone(),
            ttl_ms,
        })
        .await?;
        let owner = self.ctl_job_owner(agent)?.unwrap_or_else(|| "local".into());
        let job = self.job_submit_inner(owner, capability, input, idempotency_key, ttl_ms)?;
        self.audit_local_job(agent, "job.submit", &job.id);
        Ok(CtlResponse::Job(job))
    }

    pub(crate) async fn ctl_job_status(
        &self,
        agent: Option<&AgentCredential>,
        node: Option<String>,
        job_id: String,
    ) -> Result<CtlResponse, WireError> {
        if let Some(node) = node {
            let device = self.resolve_for(&node, agent)?;
            if device.node_id != self.me() {
                let body = Request::JobStatus { job_id };
                return match self.call_node(&device, body, agent).await? {
                    Response::Job(job) => Ok(CtlResponse::Job(job)),
                    other => Err(internal(format!("对方的回应无法理解：{other:?}"))),
                };
            }
        }
        self.authorize_local_wait(agent, &Request::JobStatus { job_id: job_id.clone() }).await?;
        let owner = self.ctl_job_owner(agent)?;
        let job = self.job_owned(&job_id, owner.as_deref())?;
        self.audit_local_job(agent, "job.read", &job.id);
        Ok(CtlResponse::Job(job))
    }

    pub(crate) async fn ctl_job_result(
        &self,
        agent: Option<&AgentCredential>,
        node: Option<String>,
        job_id: String,
    ) -> Result<CtlResponse, WireError> {
        if let Some(node) = node {
            let device = self.resolve_for(&node, agent)?;
            if device.node_id != self.me() {
                let body = Request::JobResult { job_id };
                return match self.call_node(&device, body, agent).await? {
                    Response::JobResult { job, result } => Ok(CtlResponse::JobResult { job, result }),
                    other => Err(internal(format!("对方的回应无法理解：{other:?}"))),
                };
            }
        }
        self.authorize_local_wait(agent, &Request::JobResult { job_id: job_id.clone() }).await?;
        let owner = self.ctl_job_owner(agent)?;
        let job = self.job_owned(&job_id, owner.as_deref())?;
        self.audit_local_job(agent, "job.read", &job.id);
        Ok(CtlResponse::JobResult { result: job.result.clone(), job })
    }

    pub(crate) async fn ctl_job_cancel(
        &self,
        agent: Option<&AgentCredential>,
        node: Option<String>,
        job_id: String,
    ) -> Result<CtlResponse, WireError> {
        if let Some(node) = node {
            let device = self.resolve_for(&node, agent)?;
            if device.node_id != self.me() {
                let body = Request::JobCancel { job_id };
                return match self.call_node(&device, body, agent).await? {
                    Response::Job(job) => Ok(CtlResponse::Job(job)),
                    other => Err(internal(format!("对方的回应无法理解：{other:?}"))),
                };
            }
        }
        self.authorize_local_wait(agent, &Request::JobCancel { job_id: job_id.clone() }).await?;
        let owner = self.ctl_job_owner(agent)?;
        let job = self.job_cancel_inner(&job_id, owner.as_deref())?;
        self.audit_local_job(agent, "job.cancel", &job.id);
        Ok(CtlResponse::Job(job))
    }

    pub(crate) async fn ctl_job_list(
        &self,
        agent: Option<&AgentCredential>,
        node: Option<String>,
        capability: Option<String>,
    ) -> Result<CtlResponse, WireError> {
        if let Some(node) = node {
            let device = self.resolve_for(&node, agent)?;
            if device.node_id != self.me() {
                let body = Request::JobList { capability };
                return match self.call_node(&device, body, agent).await? {
                    Response::Jobs(jobs) => Ok(CtlResponse::Jobs(jobs)),
                    other => Err(internal(format!("对方的回应无法理解：{other:?}"))),
                };
            }
        }
        self.authorize_local_wait(agent, &Request::JobList { capability: capability.clone() }).await?;
        let owner = self.ctl_job_owner(agent)?;
        let jobs = self.job_list_inner(owner.as_deref(), capability.as_deref())?;
        self.audit_local_job(agent, "job.list", "list");
        Ok(CtlResponse::Jobs(jobs))
    }

    pub(crate) async fn ctl_job_list_page(&self, agent: Option<&AgentCredential>, node: Option<String>,
        capability: Option<String>, limit: u16, cursor: Option<String>) -> Result<CtlResponse, WireError> {
        if let Some(node) = node {
            let device = self.resolve_for(&node, agent)?;
            if device.node_id != self.me() {
                let body = Request::JobListPage { capability, limit, cursor };
                return match self.call_node(&device, body, agent).await? {
                    Response::JobListPage(page) => Ok(CtlResponse::JobListPage(page)),
                    other => Err(internal(format!("对方的分页回应无法理解：{other:?}"))),
                };
            }
        }
        self.authorize_local_wait(agent, &Request::JobListPage { capability: capability.clone(), limit, cursor: cursor.clone() }).await?;
        let owner = self.ctl_job_owner(agent)?;
        let page = self.job_list_page_inner(owner.as_deref(), capability.as_deref(), limit, cursor.as_deref())?;
        self.audit_local_job(agent, "job.list", "list");
        Ok(CtlResponse::JobListPage(page))
    }

    pub(crate) fn ctl_job_claim(&self, capability: String, worker: String, lease_ms: u64) -> Result<CtlResponse, WireError> {
        match self.job_claim_inner(&capability, worker, lease_ms)? {
            Some(job) => Ok(CtlResponse::Job(job)),
            None => Ok(CtlResponse::Ok),
        }
    }

    pub(crate) fn ctl_job_renew(&self, job_id: String, worker: String, attempt: u32, lease_ms: u64) -> Result<CtlResponse, WireError> {
        Ok(CtlResponse::Job(self.job_renew_inner(&job_id, &worker, attempt, lease_ms)?))
    }

    pub(crate) fn ctl_job_complete(&self, job_id: String, worker: String, attempt: u32, result: Vec<u8>) -> Result<CtlResponse, WireError> {
        Ok(CtlResponse::Job(self.job_complete_inner(&job_id, &worker, attempt, result)?))
    }

    pub(crate) fn ctl_job_fail(
        &self,
        job_id: String,
        worker: String,
        attempt: u32,
        code: String,
        message: String,
        retryable: bool,
    ) -> Result<CtlResponse, WireError> {
        let job = self.job_fail_inner(&job_id, &worker, attempt, JobError::new(code, message, retryable))?;
        Ok(CtlResponse::Job(job))
    }

    fn audit_local_job(&self, agent: Option<&AgentCredential>, capability: &str, resource: &str) {
        let Some(roster) = self.roster() else { return };
        let me = self.me();
        let principal_ref = match agent {
            Some(a) => PrincipalRef::Agent { id: a.cert.cert.agent, label: a.cert.cert.label.clone() },
            None => PrincipalRef::Device(me),
        };
        let resource = if resource == "list" { self.name() } else { format!("{}/job/{resource}", self.name()) };
        self.audit(
            &roster,
            &AuditEvent {
                at: self.job_now(),
                peer: me,
                principal: principal_ref,
                capability: capability.to_string(),
                resource,
                outcome: Outcome::Allow,
            },
        );
    }
}

#[cfg(test)]
mod persistence_format_tests {
    use super::*;

    // covers: R261
    #[test]
    fn owner_identifiers_ignore_labels_and_bind_web_credential() {
        let root = SecretKey::from_seed([1; 32]);
        let peer = NodeId([2; 32]);
        let other = NodeId([3; 32]);
        let mut roster = Roster {
            root: root.public(), version: 1,
            devices: vec![Device { node_id: peer, name: "phone".into(), role: DeviceRole::Member, added_at: Timestamp(0) }],
            revoked_agents: vec![], web_keys: vec![], anchor: None,
        };
        let old = principal_owner(&roster, peer, &Principal::Device).unwrap();
        let device_job = Job::new("device-job".into(), "echo".into(), old.clone(), vec![], None,
            Timestamp(0), DEFAULT_TTL_MS).unwrap();
        assert!(active_owner(&device_job, Some(&roster)));
        roster.devices[0].name = "renamed".into();
        assert_eq!(principal_owner(&roster, peer, &Principal::Device).unwrap(), old);
        assert!(active_owner(&device_job, Some(&roster)));
        roster.devices[0].node_id = other;
        assert!(!active_owner(&device_job, Some(&roster)));
        assert_ne!(principal_owner(&roster, other, &Principal::Device).unwrap(), old);
        assert!(principal_owner(&roster, peer, &Principal::Device).is_err());
        let agent_a = SecretKey::from_seed([4; 32]);
        let agent_b = SecretKey::from_seed([5; 32]);
        let principal = |agent: &SecretKey| {
            let cert = AgentCert { agent: agent.public(), label: "same".into(),
                not_before: Timestamp(0), not_after: Timestamp(100), grants: vec![] }.issue(&root);
            let assertion = Assertion { target: other, action: Action {
                capability: Capability::parse("svc.connect").unwrap(),
                resource: ResourcePath::parse("renamed/svc/echo").unwrap(),
            }, issued_at: Timestamp(0), nonce: [0; 16] };
            let signature = assertion.sign(agent);
            Principal::Agent { cert, assertion, signature }
        };
        assert_ne!(principal_owner(&roster, other, &principal(&agent_a)).unwrap(),
                   principal_owner(&roster, other, &principal(&agent_b)).unwrap());
        assert_eq!(principal_owner(&roster, other, &principal(&agent_a)).unwrap(),
                   scoped_owner(&roster.root, "agent", &agent_a.public().0));
        let agent_job = Job::new("agent-job".into(), "echo".into(),
            principal_owner(&roster, other, &principal(&agent_a)).unwrap(), vec![], None,
            Timestamp(0), DEFAULT_TTL_MS).unwrap();
        assert!(active_owner(&agent_job, Some(&roster)));
        roster.revoked_agents.push(nexus_core_proto::roster::RevokedAgent {
            agent: agent_a.public(), revoked_at: Timestamp(1)
        });
        assert!(!active_owner(&agent_job, Some(&roster)));

        roster.web_keys.push(WebKey { label: "browser".into(), credential_id: vec![1, 2],
            public_key: P256Key(vec![9]), rp_id: "example.test".into(), grants: vec![], added_at: Timestamp(0) });
        let session = |browser: NodeId, time: u64| Principal::Web { session: WebSession {
            credential_id: vec![1, 2], browser, label: "browser".into(), issuer: other,
            issued_at: Timestamp(time), not_after: Timestamp(time + 10),
        }.sign(&root) };
        let web = principal_owner(&roster, peer, &session(peer, 1)).unwrap();
        let web_job = Job::new("web-job".into(), "echo".into(), web.clone(), vec![], None,
            Timestamp(0), DEFAULT_TTL_MS).unwrap();
        assert!(active_owner(&web_job, Some(&roster)));
        assert_eq!(web, principal_owner(&roster, other, &session(other, 2)).unwrap());
        roster.web_keys[0].public_key = P256Key(vec![8]);
        assert!(!active_owner(&web_job, Some(&roster)));
        assert_ne!(web, principal_owner(&roster, other, &session(other, 2)).unwrap());
        roster.web_keys[0].credential_id = vec![3];
        assert!(principal_owner(&roster, other, &session(other, 2)).is_err());
        roster.root = agent_a.public();
        assert!(!current_owner_namespace(&old, Some(&roster)));
    }

    // covers: R261
    #[test]
    fn task_summary_pages_are_bounded_ordered_scoped_and_reject_stale_cursor() {
        let make = |id: u8, owner: &str, capability: &str, at| {
            Job::new(format!("{id:032x}"), capability.into(), owner.into(), vec![b'x'; MAX_INPUT_BYTES],
                Some("private-key".into()), Timestamp(at), DEFAULT_TTL_MS).unwrap()
        };
        let jobs = [make(3, "owner-a", "echo", 2), make(2, "owner-a", "echo", 1),
            make(1, "owner-a", "echo", 1), make(4, "owner-b", "echo", 0),
            make(5, "owner-a", "other", 0)];
        let first = job_summary_page(jobs.iter(), Some("owner-a"), Some("echo"), 2, None).unwrap();
        assert_eq!(first.jobs.iter().map(|j| j.id.as_str()).collect::<Vec<_>>(),
            [jobs[2].id.as_str(), jobs[1].id.as_str()]);
        let cursor = first.next_cursor.as_deref().unwrap();
        let second = job_summary_page(jobs.iter(), Some("owner-a"), Some("echo"), 2, Some(cursor)).unwrap();
        assert_eq!(second.jobs.len(), 1);
        assert_eq!(second.jobs[0].id, jobs[0].id);
        assert!(second.next_cursor.is_none());
        for (owner, cap) in [(Some("owner-b"), Some("echo")), (Some("owner-a"), None)] {
            assert_eq!(job_summary_page(jobs.iter(), owner, cap, 2, Some(cursor)).unwrap_err().code,
                ErrorCode::InvalidInput);
        }
        let without_anchor = jobs.iter().filter(|j| j.id != jobs[1].id);
        assert_eq!(job_summary_page(without_anchor, Some("owner-a"), Some("echo"), 2, Some(cursor)).unwrap_err().code,
            ErrorCode::InvalidInput);
        assert!(job_summary_page(jobs.iter(), None, None, 0, None).is_err());
        assert!(job_summary_page(jobs.iter(), None, None, 129, None).is_err());
        assert!(job_summary_page(jobs.iter(), None, None, 2, Some("ab00")).is_err());
        assert!(job_summary_page(jobs.iter(), None, None, 2, Some(&"0".repeat(1026))).is_err());
        let encoded = postcard::to_allocvec(&CtlResponse::JobListPage(first)).unwrap();
        assert!(encoded.len() < 2048);
        assert!(!encoded.windows(b"private-key".len()).any(|w| w == b"private-key"));
    }

    // covers: R261
    #[test]
    fn legacy_job_list_bounds_payload_after_owner_and_capability_filters() {
        let make = |id: &str, owner: &str, capability: &str, at| {
            Job::new(id.into(), capability.into(), owner.into(), vec![b'x'; MAX_INPUT_BYTES],
                     None, Timestamp(at), DEFAULT_TTL_MS).unwrap()
        };
        let jobs = [
            make("c", "owner-a", "echo", 2),
            make("b", "owner-a", "echo", 1),
            make("a", "owner-a", "echo", 1),
            make("d", "owner-b", "other", 0),
        ];
        let filtered = bounded_job_list(jobs.iter(), Some("owner-a"), None).unwrap();
        assert_eq!(filtered.iter().map(|j| j.id.as_str()).collect::<Vec<_>>(), ["a", "b", "c"]);
        let peer = nexus_wire::ResponseEnvelope::new(&Response::Jobs(filtered.clone()));
        assert!(postcard::to_allocvec(&peer).unwrap().len() <= nexus_wire::MAX_FRAME);
        assert!(postcard::to_allocvec(&CtlResponse::Jobs(filtered)).unwrap().len() <= nexus_wire::MAX_FRAME);
        assert_eq!(bounded_job_list(jobs.iter(), None, Some("other")).unwrap(), [jobs[3].clone()]);
        assert!(bounded_job_list(jobs.iter(), Some("owner-b"), Some("echo")).unwrap().is_empty());
        let error = bounded_job_list(jobs.iter(), None, None).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidState);
        assert!(error.message.contains("单帧上限"));
        let mut terminal = jobs[0].clone();
        terminal.claim("worker".into(), Timestamp(3), DEFAULT_LEASE_MS).unwrap();
        terminal.complete("worker", 1, vec![0; MAX_RESULT_BYTES], Timestamp(4)).unwrap();
        let terminal_jobs = [terminal.clone(), terminal];
        assert_eq!(bounded_job_list(terminal_jobs.iter(), None, None).unwrap_err().code, ErrorCode::InvalidState);
    }

    // covers: R261
    #[test]
    fn quota_reserves_maximum_settlement_and_counts_exact_terminal_bytes() {
        let mut job = Job::new("job".into(), "echo".into(), "owner".into(), vec![0; MAX_INPUT_BYTES],
            Some("key".into()), Timestamp(0), DEFAULT_TTL_MS).unwrap();
        let reserved = entry_reservation(&job.id, &job).unwrap();
        let worker = "😀".repeat(64);
        job.claim(worker.clone(), Timestamp(1), DEFAULT_LEASE_MS).unwrap();
        assert_eq!(entry_reservation(&job.id, &job).unwrap(), reserved);
        let mut failed = job.clone();
        job.renew(&worker, 1, Timestamp(2), DEFAULT_LEASE_MS).unwrap();
        assert_eq!(entry_reservation(&job.id, &job).unwrap(), reserved);
        job.complete(&worker, 1, vec![0; MAX_RESULT_BYTES], Timestamp(3)).unwrap();
        failed.fail(&worker, 1, JobError::new("😀".repeat(64), "😀".repeat(512), false), Timestamp(3)).unwrap();
        for terminal in [job, failed] {
            let actual = postcard::to_allocvec(&(&terminal.id, &terminal)).unwrap().len();
            assert_eq!(entry_reservation(&terminal.id, &terminal).unwrap(), actual);
            assert!(actual <= reserved);
        }
    }

    // covers: R261
    #[test]
    fn quota_plan_preserves_receipts_and_applies_both_limits() {
        let make = |id: &str, owner: &str| Job::new(id.into(), "echo".into(), owner.into(), vec![],
            None, Timestamp(0), DEFAULT_TTL_MS).unwrap();
        let mut old = make("old", "same");
        old.cancel(Timestamp(1)).unwrap(); // Eligible, but byte pressure alone cannot remove it.
        let active = make("active", "other");
        let new = make("new", "same");
        let new_bytes = entry_reservation(&new.id, &new).unwrap();
        let old_bytes = entry_reservation(&old.id, &old).unwrap();
        let active_bytes = entry_reservation(&active.id, &active).unwrap();
        let store = JobStore { jobs: BTreeMap::from([(old.id.clone(), old), (active.id.clone(), active)]), poisoned: false };
        let total = JOB_MAP_HEADER_RESERVE + new_bytes + old_bytes + active_bytes;
        let owner = new_bytes + old_bytes;
        let before = postcard::to_allocvec(&store).unwrap();
        assert!(store.admission_plan(&new, Timestamp(2), Some((total, owner))).unwrap().is_empty());
        let global_err = store.admission_plan(&new, Timestamp(2), Some((total - 1, owner))).unwrap_err();
        assert!(global_err.message.contains("全局字节"));
        let owner_err = store.admission_plan(&new, Timestamp(2), Some((total, owner - 1))).unwrap_err();
        assert!(owner_err.message.contains("所有者字节"));
        assert_eq!(postcard::to_allocvec(&store).unwrap(), before);
        assert!(store.admission_plan(&new, Timestamp(2), Some((0, usize::MAX))).is_err());
        assert!(store.admission_plan(&new, Timestamp(2), None).unwrap().is_empty());
    }

    // covers: R261
    #[test]
    fn quota_checks_count_eviction_plan_before_any_receipt_removal() {
        let mut jobs = BTreeMap::new();
        for i in 0..MAX_STORED_JOBS {
            let id = format!("fixture-{i:04}");
            let key = (i > 1).then(|| format!("protected-{i}"));
            let mut job = Job::new(id.clone(), "echo".into(), "local".into(), vec![], key,
                Timestamp(0), DEFAULT_TTL_MS).unwrap();
            job.cancel(Timestamp(i as u64)).unwrap();
            jobs.insert(id, job);
        }
        let store = JobStore { jobs, poisoned: false };
        let candidate = Job::new("candidate".into(), "echo".into(), "local".into(), vec![],
            None, Timestamp(2000), DEFAULT_TTL_MS).unwrap();
        let before = postcard::to_allocvec(&store).unwrap();
        assert!(store.admission_plan(&candidate, Timestamp(2000), Some((1, MAX_JOB_OWNER_BYTES))).is_err());
        assert_eq!(postcard::to_allocvec(&store).unwrap(), before);
        let planned = store.admission_plan(&candidate, Timestamp(2000), Some((MAX_JOB_STORE_BYTES, MAX_JOB_OWNER_BYTES))).unwrap();
        assert_eq!(planned, ["fixture-0000"]);
        assert_eq!(postcard::to_allocvec(&store).unwrap(), before);
    }

    // covers: R261
    #[test]
    fn keyed_terminal_receipt_has_minimum_retention_window() {
        let mut keyed = Job::new("keyed".into(), "echo".into(), "local".into(), vec![],
            Some("key".into()), Timestamp(0), DEFAULT_TTL_MS).unwrap();
        keyed.cancel(Timestamp(100)).unwrap();
        assert!(!JobStore::evictable(&keyed, Timestamp(DEFAULT_TTL_MS)));
        assert!(!JobStore::evictable(&keyed, Timestamp(DEFAULT_TTL_MS + 99)));
        assert!(JobStore::evictable(&keyed, Timestamp(DEFAULT_TTL_MS + 100)));
        let mut active = Job::new("active".into(), "echo".into(), "local".into(), vec![],
            None, Timestamp(0), DEFAULT_TTL_MS).unwrap();
        assert!(!JobStore::evictable(&active, Timestamp(u64::MAX)));
        active.cancel(Timestamp(100)).unwrap();
        assert!(JobStore::evictable(&active, Timestamp(100)));
    }

    // covers: R261
    #[test]
    fn poison_latch_does_not_change_jobs_v1_encoding() {
        #[derive(Serialize)]
        struct LegacyStore {
            jobs: BTreeMap<String, Job>,
        }
        let job = Job::new("id".into(), "echo".into(), "local".into(), b"hello".to_vec(),
            Some("key".into()), Timestamp(0), DEFAULT_TTL_MS).unwrap();
        let old = LegacyStore { jobs: BTreeMap::from([(job.id.clone(), job)]) };
        let bytes = postcard::to_allocvec(&old).unwrap();
        let mut new: JobStore = postcard::from_bytes(&bytes).unwrap();
        assert!(!new.poisoned);
        assert_eq!(new.jobs, old.jobs);
        new.poisoned = true;
        assert_eq!(postcard::to_allocvec(&new).unwrap(), bytes);
    }
}
