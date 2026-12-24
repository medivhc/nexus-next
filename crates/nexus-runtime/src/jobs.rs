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

    fn has_room(&self, now: Timestamp) -> bool {
        self.jobs.len() < MAX_STORED_JOBS
            || self.jobs.values().filter(|job| !Self::evictable(job, now)).count() < MAX_STORED_JOBS
    }

    /// Only a new accepted submission may evict old eligible receipts.
    fn trim_for_submit(&mut self, now: Timestamp) {
        if self.jobs.len() <= MAX_STORED_JOBS {
            return;
        }
        let mut terminal: Vec<(Timestamp, String)> = self
            .jobs
            .iter()
            .filter(|(_, job)| Self::evictable(job, now))
            .map(|(id, job)| (job.updated_at, id.clone()))
            .collect();
        terminal.sort();
        let remove = self.jobs.len().saturating_sub(MAX_STORED_JOBS);
        for (_, id) in terminal.into_iter().take(remove) {
            self.jobs.remove(&id);
        }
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

fn principal_owner(roster: &Roster, peer: NodeId, principal: &Principal) -> String {
    match principal {
        Principal::Device => {
            let name = roster.device(peer).map(|d| d.name.clone()).unwrap_or_else(|| peer.short());
            format!("device:{name}")
        }
        Principal::Agent { cert, .. } => format!("agent:{}", cert.cert.label),
        Principal::Web { session } => format!("web:{}", session.session.label),
    }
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
        let mut store = self.jobs.borrow_mut();
        store.ensure_healthy()?;
        if store.refresh_all(now) {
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

    /// 本机调用方身份：普通本机用户为 `local`，经本机 agent 套接字调用为 `agent:<标签>`。
    fn ctl_job_owner(&self, agent: Option<&AgentCredential>) -> Option<String> {
        agent.map(|a| format!("agent:{}", a.cert.cert.label))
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
        self.job_refresh_persist()?;
        {
            let store = self.jobs.borrow();
            if let Some(key) = &idempotency_key {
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
            if !store.has_room(now) {
                return Err(job_err(ErrorCode::InvalidState, "任务簿已满；请稍后重试，保留原幂等键"));
            }
        }
        let id = self.new_job_id();
        let job = Job::new(id, capability, owner, input, idempotency_key, now, ttl_ms)
            .map_err(|why| job_err(ErrorCode::InvalidInput, why))?;
        let mut store = self.jobs.borrow_mut();
        store.jobs.insert(job.id.clone(), job.clone());
        store.trim_for_submit(now);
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
        let mut list: Vec<Job> = store
            .jobs
            .values()
            .filter(|j| owner.is_none_or(|o| j.owner == o))
            .filter(|j| capability.is_none_or(|c| j.capability == c))
            .cloned()
            .collect();
        list.sort_by(|a, b| a.created_at.cmp(&b.created_at).then_with(|| a.id.cmp(&b.id)));
        Ok(list)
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
        let owner = principal_owner(roster, peer, principal);
        match self.job_submit_inner(owner, capability, input, idempotency_key, ttl_ms) {
            Ok(job) => {
                self.audit_job(roster, peer, principal, "job.submit", &format!("{me}/job/{}", job.id), Outcome::Allow);
                Response::Job(job)
            }
            Err(e) => Response::Error(e),
        }
    }

    pub(crate) fn job_rpc_status(&self, peer: NodeId, principal: &Principal, roster: &Roster, job_id: &str) -> Response {
        let owner = principal_owner(roster, peer, principal);
        match self.job_owned(job_id, Some(&owner)) {
            Ok(job) => {
                self.audit_job(roster, peer, principal, "job.read", &format!("{}/job/{}", self.name(), job.id), Outcome::Allow);
                Response::Job(job)
            }
            Err(e) => Response::Error(e),
        }
    }

    pub(crate) fn job_rpc_result(&self, peer: NodeId, principal: &Principal, roster: &Roster, job_id: &str) -> Response {
        let owner = principal_owner(roster, peer, principal);
        match self.job_owned(job_id, Some(&owner)) {
            Ok(job) => {
                self.audit_job(roster, peer, principal, "job.read", &format!("{}/job/{}", self.name(), job.id), Outcome::Allow);
                Response::JobResult { result: job.result.clone(), job }
            }
            Err(e) => Response::Error(e),
        }
    }

    pub(crate) fn job_rpc_cancel(&self, peer: NodeId, principal: &Principal, roster: &Roster, job_id: &str) -> Response {
        let owner = principal_owner(roster, peer, principal);
        match self.job_cancel_inner(job_id, Some(&owner)) {
            Ok(job) => {
                self.audit_job(roster, peer, principal, "job.cancel", &format!("{}/job/{}", self.name(), job.id), Outcome::Allow);
                Response::Job(job)
            }
            Err(e) => Response::Error(e),
        }
    }

    pub(crate) fn job_rpc_list(&self, peer: NodeId, principal: &Principal, roster: &Roster, capability: Option<String>) -> Response {
        let owner = principal_owner(roster, peer, principal);
        match self.job_list_inner(Some(&owner), capability.as_deref()) {
            Ok(jobs) => {
                self.audit_job(roster, peer, principal, "job.list", &self.name(), Outcome::Allow);
                Response::Jobs(jobs)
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
        let owner = self.ctl_job_owner(agent).unwrap_or_else(|| "local".into());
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
        let owner = self.ctl_job_owner(agent);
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
        let owner = self.ctl_job_owner(agent);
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
        let owner = self.ctl_job_owner(agent);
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
        let owner = self.ctl_job_owner(agent);
        let jobs = self.job_list_inner(owner.as_deref(), capability.as_deref())?;
        self.audit_local_job(agent, "job.list", "list");
        Ok(CtlResponse::Jobs(jobs))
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
