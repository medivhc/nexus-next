//!
//! 统一异步任务（R261）：调用方提交任务后立即拿到 `job_id`，由目标设备上的 worker 领取并完成。
//! 任务状态机、长度上限和租约规则都在这里；存储和调度由运行时负责。
//!
//! 与 `approval`、`question` 一样，本模块不读系统时间、不做 IO、不产生随机数：
//! 时间和 `job_id` 都由调用方传入。

use crate::Timestamp;
use serde::{Deserialize, Serialize};

/// 默认任务有效期：24 小时。
pub const DEFAULT_TTL_MS: u64 = 24 * 60 * 60 * 1000;
/// 任务有效期下限与上限。
pub const MIN_TTL_MS: u64 = 1_000;
pub const MAX_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// 任务输入与结果的大小上限（256 KiB）：更大的内容应放 Drive/CAS，任务里只放引用。
pub const MAX_INPUT_BYTES: usize = 256 * 1024;
pub const MAX_RESULT_BYTES: usize = 256 * 1024;
/// 能力名、幂等键、worker 名、错误码的长度上限。
pub const MAX_NAME_CHARS: usize = 64;
pub const MAX_IDEMPOTENCY_KEY_CHARS: usize = 128;
/// 错误说明的长度上限。
pub const MAX_ERROR_CHARS: usize = 512;
/// 默认租约与允许范围。
pub const DEFAULT_LEASE_MS: u64 = 60 * 1000;
pub const MIN_LEASE_MS: u64 = 1_000;
pub const MAX_LEASE_MS: u64 = 10 * 60 * 1000;
/// 旧任务曾允许最多领取三次；保留常量供兼容，不自动重试任意命令。
pub const MAX_ATTEMPTS: u32 = 3;

/// 任务状态。进入 `Succeeded`、`Failed`、`Canceled`、`Expired` 后不再改变。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobStatus {
    /// 等待 worker 领取。
    Queued,
    /// 已被 worker 领取，租约有效；到期后结果不确定，不自动重试。
    Running,
    Succeeded,
    Failed,
    Canceled,
    Expired,
}

impl JobStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Canceled => "canceled",
            Self::Expired => "expired",
        }
    }

    /// 是否已经结束，之后不能领取、完成或取消。
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed | Self::Canceled | Self::Expired)
    }
}

/// 任务失败的结构化原因。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobError {
    pub code: String,
    pub message: String,
    /// 是否允许重新入队重试。
    pub retryable: bool,
}

impl JobError {
    pub fn new(code: impl Into<String>, message: impl Into<String>, retryable: bool) -> Self {
        Self { code: code.into(), message: message.into(), retryable }
    }
}

/// 一条异步任务。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Job {
    pub id: String,
    /// 目标能力（发布的服务名或 worker 注册的能力名）。
    pub capability: String,
    /// 调用方身份：本机为 `local`，远端设备为 `device:<设备名>`，agent 为 `agent:<标签>`。
    pub owner: String,
    pub status: JobStatus,
    pub input: Vec<u8>,
    pub result: Option<Vec<u8>>,
    pub error: Option<JobError>,
    pub idempotency_key: Option<String>,
    /// 当前持有租约的 worker。
    pub worker: Option<String>,
    pub lease_until: Option<Timestamp>,
    /// 已经被领取的次数。
    pub attempts: u32,
    pub created_at: Timestamp,
    pub updated_at: Timestamp,
    pub expires_at: Timestamp,
}

fn check_name(what: &str, value: &str) -> Result<(), String> {
    if value.is_empty() || value.chars().count() > MAX_NAME_CHARS {
        return Err(format!("{what} 长度必须在 1 到 {MAX_NAME_CHARS} 个字符之间"));
    }
    Ok(())
}

impl Job {
    /// 新建一个排队中的任务。`id` 由调用方用随机数生成（十六进制字符串）。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        capability: String,
        owner: String,
        input: Vec<u8>,
        idempotency_key: Option<String>,
        now: Timestamp,
        ttl_ms: u64,
    ) -> Result<Self, String> {
        if id.is_empty() || id.len() > 64 {
            return Err("任务编号不合法".into());
        }
        check_name("能力名", &capability)?;
        if input.len() > MAX_INPUT_BYTES {
            return Err(format!("任务输入超过上限（{} 字节）", MAX_INPUT_BYTES));
        }
        if let Some(key) = &idempotency_key {
            if key.is_empty() || key.chars().count() > MAX_IDEMPOTENCY_KEY_CHARS {
                return Err(format!("幂等键长度必须在 1 到 {MAX_IDEMPOTENCY_KEY_CHARS} 个字符之间"));
            }
        }
        if !(MIN_TTL_MS..=MAX_TTL_MS).contains(&ttl_ms) {
            return Err(format!("任务有效期必须在 {MIN_TTL_MS} 到 {MAX_TTL_MS} 毫秒之间"));
        }
        Ok(Self {
            id,
            capability,
            owner,
            status: JobStatus::Queued,
            input,
            result: None,
            error: None,
            idempotency_key,
            worker: None,
            lease_until: None,
            attempts: 0,
            created_at: now,
            updated_at: now,
            expires_at: Timestamp(now.0.saturating_add(ttl_ms)),
        })
    }

    /// 到期或租约超时：把任务推进到应有的状态。返回是否有变化。
    pub fn refresh(&mut self, now: Timestamp) -> bool {
        if self.status.is_terminal() {
            return false;
        }
        // A recovered legacy queued task with a prior claim may already have effects.
        // An expired running attempt is never proof that it did not execute.
        if (self.status == JobStatus::Queued && self.attempts > 0)
            || (self.status == JobStatus::Running
                && (now.0 >= self.expires_at.0
                    || self.lease_until.is_none_or(|until| now.0 >= until.0)))
        {
            self.unknown_outcome(now);
            return true;
        }
        if now.0 >= self.expires_at.0 {
            self.status = JobStatus::Expired;
            self.worker = None;
            self.lease_until = None;
            self.updated_at = now;
            return true;
        }
        false
    }

    fn unknown_outcome(&mut self, now: Timestamp) {
        self.status = JobStatus::Failed;
        self.error = Some(JobError::new("outcome_unknown", "任务可能已经执行；请人工确认，不自动重新执行", false));
        self.worker = None;
        self.lease_until = None;
        self.updated_at = now;
    }

    /// 一个 worker 领取任务。只有排队中的任务能被领取；租约由调用方决定。
    pub fn claim(&mut self, worker: String, now: Timestamp, lease_ms: u64) -> Result<(), String> {
        self.refresh(now);
        check_name("worker 名", &worker)?;
        if !(MIN_LEASE_MS..=MAX_LEASE_MS).contains(&lease_ms) {
            return Err(format!("租约必须在 {MIN_LEASE_MS} 到 {MAX_LEASE_MS} 毫秒之间"));
        }
        if self.status != JobStatus::Queued {
            return Err("任务不在排队状态".into());
        }
        self.status = JobStatus::Running;
        self.worker = Some(worker);
        self.lease_until = Some(Timestamp(now.0.saturating_add(lease_ms).min(self.expires_at.0)));
        self.attempts = self.attempts.saturating_add(1);
        self.updated_at = now;
        Ok(())
    }

    /// Extend the currently fenced lease without changing its generation.
    /// Server time is authoritative; expiry or cancellation is never reversible.
    pub fn renew(&mut self, worker: &str, attempt: u32, now: Timestamp, lease_ms: u64) -> Result<(), String> {
        self.refresh(now);
        if !(MIN_LEASE_MS..=MAX_LEASE_MS).contains(&lease_ms) {
            return Err(format!("租约必须在 {MIN_LEASE_MS} 到 {MAX_LEASE_MS} 毫秒之间"));
        }
        if self.status != JobStatus::Running
            || self.worker.as_deref() != Some(worker) || self.attempts != attempt
        {
            return Err("不是当前持有租约的 worker".into());
        }
        let current = self.lease_until.ok_or("任务没有有效租约")?;
        let next = Timestamp(current.0.max(now.0.saturating_add(lease_ms)).min(self.expires_at.0));
        if next != current {
            self.lease_until = Some(next);
            self.updated_at = now;
        }
        Ok(())
    }

    /// 当前持有租约的 worker 完成任务。
    pub fn complete(&mut self, worker: &str, attempt: u32, result: Vec<u8>, now: Timestamp) -> Result<(), String> {
        self.refresh(now);
        if self.status != JobStatus::Running {
            return Err("任务不在运行状态".into());
        }
        if self.worker.as_deref() != Some(worker) || self.attempts != attempt {
            return Err("不是当前领取任务的 worker".into());
        }
        if result.len() > MAX_RESULT_BYTES {
            return Err(format!("任务结果超过上限（{} 字节）", MAX_RESULT_BYTES));
        }
        self.status = JobStatus::Succeeded;
        self.result = Some(result);
        self.error = None;
        self.lease_until = None;
        self.updated_at = now;
        Ok(())
    }

    /// 当前持有租约及领取代次的 worker 报告失败，不自动重试任意命令。
    pub fn fail(&mut self, worker: &str, attempt: u32, error: JobError, now: Timestamp) -> Result<(), String> {
        self.refresh(now);
        if self.status != JobStatus::Running {
            return Err("任务不在运行状态".into());
        }
        if self.worker.as_deref() != Some(worker) || self.attempts != attempt {
            return Err("不是当前领取任务的 worker".into());
        }
        let mut error = error;
        error.code = error.code.chars().take(MAX_NAME_CHARS).collect();
        error.message = error.message.chars().take(MAX_ERROR_CHARS).collect();
        // No generic worker can establish that its arbitrary command had no side effects.
        error.retryable = false;
        self.error = Some(error);
        self.worker = None;
        self.lease_until = None;
        self.updated_at = now;
        self.status = JobStatus::Failed;
        Ok(())
    }

    /// 取消任务。已结束的任务不能再取消。
    pub fn cancel(&mut self, now: Timestamp) -> Result<(), String> {
        self.refresh(now);
        if self.status.is_terminal() {
            return Err("任务已经结束，不能取消".into());
        }
        if self.status == JobStatus::Running {
            self.unknown_outcome(now);
            return Ok(());
        }
        self.status = JobStatus::Canceled;
        self.worker = None;
        self.lease_until = None;
        self.updated_at = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    // covers: R261
    use super::*;

    fn job() -> Job {
        Job::new(
            "01".into(),
            "cartoon".into(),
            "device:laptop".into(),
            b"input".to_vec(),
            Some("req-1".into()),
            Timestamp(1_000),
            DEFAULT_TTL_MS,
        )
        .unwrap()
    }

    #[test]
    fn job_lifecycle_claim_complete() {
        let mut j = job();
        assert_eq!(j.status, JobStatus::Queued);
        j.claim("w1".into(), Timestamp(1_100), DEFAULT_LEASE_MS).unwrap();
        assert_eq!(j.status, JobStatus::Running);
        assert_eq!(j.attempts, 1);
        j.complete("w1", 1, b"ok".to_vec(), Timestamp(1_200)).unwrap();
        assert_eq!(j.status, JobStatus::Succeeded);
        assert_eq!(j.result.as_deref(), Some(b"ok".as_slice()));
        assert!(j.status.is_terminal());
        assert!(j.cancel(Timestamp(1_300)).is_err());
    }

    #[test]
    fn renew_preserves_generation_and_cannot_shorten_or_exceed_ttl() {
        let mut j = job();
        j.expires_at = Timestamp(5_000);
        j.claim("worker".into(), Timestamp(1_100), 2_000).unwrap();
        let before = j.clone();
        assert!(j.renew("wrong", 1, Timestamp(1_200), 2_000).is_err());
        assert!(j.renew("worker", 2, Timestamp(1_200), 2_000).is_err());
        assert!(j.renew("worker", 1, Timestamp(1_200), 999).is_err());
        assert_eq!(j, before);
        j.renew("worker", 1, Timestamp(1_200), 1_000).unwrap();
        assert_eq!(j, before);
        j.renew("worker", 1, Timestamp(2_000), 4_000).unwrap();
        assert_eq!(j.lease_until, Some(Timestamp(5_000)));
        assert_eq!(j.attempts, 1);
        assert!(j.renew("worker", 1, Timestamp(5_000), 1_000).is_err());
        assert_eq!(j.status, JobStatus::Failed);
        assert_eq!(j.error.as_ref().map(|e| e.code.as_str()), Some("outcome_unknown"));
    }

    #[test]
    fn renew_cannot_resurrect_expired_or_canceled_job() {
        let mut j = job();
        j.claim("worker".into(), Timestamp(1_100), 1_000).unwrap();
        assert!(j.renew("worker", 1, Timestamp(2_100), 1_000).is_err());
        assert_eq!(j.status, JobStatus::Failed);
        let mut canceled = job();
        canceled.claim("worker".into(), Timestamp(1_100), 1_000).unwrap();
        canceled.cancel(Timestamp(1_200)).unwrap();
        let before = canceled.clone();
        assert!(canceled.renew("worker", 1, Timestamp(1_300), 1_000).is_err());
        assert_eq!(canceled, before);
    }

    #[test]
    fn job_expired_running_attempt_has_unknown_outcome() {
        let mut j = job();
        j.claim("worker".into(), Timestamp(1_100), DEFAULT_LEASE_MS).unwrap();
        assert!(j.refresh(Timestamp(1_100 + DEFAULT_LEASE_MS)));
        assert_eq!(j.status, JobStatus::Failed);
        assert_eq!(j.error.as_ref().map(|e| e.code.as_str()), Some("outcome_unknown"));
        assert!(j.claim("worker".into(), Timestamp(1_200 + DEFAULT_LEASE_MS), DEFAULT_LEASE_MS).is_err());
    }

    #[test]
    fn job_retryable_failure_is_not_requeued() {
        let mut j = job();
        j.claim("worker".into(), Timestamp(1_100), DEFAULT_LEASE_MS).unwrap();
        j.fail("worker", 1, JobError::new("busy", "稍后再试", true), Timestamp(1_200)).unwrap();
        assert_eq!(j.status, JobStatus::Failed);
        assert!(!j.error.unwrap().retryable);
    }

    #[test]
    fn job_same_name_stale_attempt_cannot_settle() {
        let mut j = job();
        j.claim("worker".into(), Timestamp(1_100), DEFAULT_LEASE_MS).unwrap();
        // Fixture models a later authorized generation without enabling automatic retry.
        j.attempts = 2;
        assert!(j.complete("worker", 1, b"old".to_vec(), Timestamp(1_200)).is_err());
        assert!(j.fail("worker", 1, JobError::new("old", "old", false), Timestamp(1_200)).is_err());
        assert_eq!(j.status, JobStatus::Running);
        j.complete("worker", 2, b"new".to_vec(), Timestamp(1_300)).unwrap();
        assert_eq!(j.result.as_deref(), Some(b"new".as_slice()));
    }

    #[test]
    fn running_cancel_is_unknown_and_late_completion_rejected() {
        let mut j = job();
        j.claim("worker".into(), Timestamp(1_100), DEFAULT_LEASE_MS).unwrap();
        j.cancel(Timestamp(1_200)).unwrap();
        assert_eq!(j.status, JobStatus::Failed);
        assert_eq!(j.error.as_ref().map(|e| e.code.as_str()), Some("outcome_unknown"));
        assert!(j.complete("worker", 1, vec![], Timestamp(1_300)).is_err());
    }

    #[test]
    fn job_wrong_worker_cannot_complete() {
        let mut j = job();
        j.claim("w1".into(), Timestamp(1_100), DEFAULT_LEASE_MS).unwrap();
        assert!(j.complete("w2", 1, b"ok".to_vec(), Timestamp(1_200)).is_err());
        assert_eq!(j.status, JobStatus::Running);
    }

    #[test]
    fn legacy_requeued_task_is_not_executed_again() {
        let mut j = job();
        j.attempts = 1;
        assert!(j.refresh(Timestamp(1_200)));
        assert_eq!(j.status, JobStatus::Failed);
        assert_eq!(j.error.as_ref().map(|e| e.code.as_str()), Some("outcome_unknown"));
        assert!(j.claim("worker".into(), Timestamp(1_300), DEFAULT_LEASE_MS).is_err());
    }

    #[test]
    fn job_error_truncation_preserves_utf8() {
        let mut j = job();
        j.claim("worker".into(), Timestamp(1_100), DEFAULT_LEASE_MS).unwrap();
        j.fail("worker", 1, JobError::new("错".repeat(MAX_NAME_CHARS + 1), "误".repeat(MAX_ERROR_CHARS + 1), true), Timestamp(1_200)).unwrap();
        let error = j.error.unwrap();
        assert_eq!(error.code.chars().count(), MAX_NAME_CHARS);
        assert_eq!(error.message.chars().count(), MAX_ERROR_CHARS);
        assert!(!error.retryable);
    }

    #[test]
    fn job_expires_and_rejects_bad_input() {
        let mut j = job();
        assert!(j.refresh(Timestamp(1_000 + DEFAULT_TTL_MS)));
        assert_eq!(j.status, JobStatus::Expired);
        assert!(Job::new("x".into(), "cartoon".into(), "local".into(), vec![0; MAX_INPUT_BYTES + 1], None, Timestamp(0), DEFAULT_TTL_MS).is_err());
        assert!(Job::new("x".into(), "cartoon".into(), "local".into(), vec![], None, Timestamp(0), 0).is_err());
    }
}
