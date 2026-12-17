//!
//! 统一异步任务（R209）：调用方提交任务后立即拿到 `job_id`，由目标设备上的 worker 领取并完成。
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
/// 同一个任务最多领取多少次；租约超时后重新入队，超过后失败。
pub const MAX_ATTEMPTS: u32 = 3;

/// 任务状态。进入 `Succeeded`、`Failed`、`Canceled`、`Expired` 后不再改变。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JobStatus {
    /// 等待 worker 领取。
    Queued,
    /// 已被 worker 领取，租约有效；`lease_until` 过期后重新入队。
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
        if now.0 >= self.expires_at.0 {
            self.status = JobStatus::Expired;
            self.worker = None;
            self.lease_until = None;
            self.updated_at = now;
            return true;
        }
        if self.status == JobStatus::Running && self.lease_until.is_some_and(|until| now.0 >= until.0) {
            self.worker = None;
            self.lease_until = None;
            self.updated_at = now;
            if self.attempts >= MAX_ATTEMPTS {
                self.status = JobStatus::Failed;
                self.error = Some(JobError::new("lease_expired", "worker 多次未在租约内完成任务", false));
            } else {
                self.status = JobStatus::Queued;
            }
            return true;
        }
        false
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
        self.lease_until = Some(Timestamp(now.0.saturating_add(lease_ms)));
        self.attempts = self.attempts.saturating_add(1);
        self.updated_at = now;
        Ok(())
    }

    /// 当前持有租约的 worker 完成任务。
    pub fn complete(&mut self, worker: &str, result: Vec<u8>, now: Timestamp) -> Result<(), String> {
        self.refresh(now);
        if self.status != JobStatus::Running {
            return Err("任务不在运行状态".into());
        }
        if self.worker.as_deref() != Some(worker) {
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

    /// 当前持有租约的 worker 报告失败。可重试且未超过次数时重新排队，否则失败。
    pub fn fail(&mut self, worker: &str, error: JobError, now: Timestamp) -> Result<(), String> {
        self.refresh(now);
        if self.status != JobStatus::Running {
            return Err("任务不在运行状态".into());
        }
        if self.worker.as_deref() != Some(worker) {
            return Err("不是当前领取任务的 worker".into());
        }
        let mut error = error;
        error.code.truncate(MAX_NAME_CHARS);
        error.message.truncate(MAX_ERROR_CHARS);
        self.error = Some(error.clone());
        self.worker = None;
        self.lease_until = None;
        self.updated_at = now;
        if error.retryable && self.attempts < MAX_ATTEMPTS {
            self.status = JobStatus::Queued;
        } else {
            self.status = JobStatus::Failed;
        }
        Ok(())
    }

    /// 取消任务。已结束的任务不能再取消。
    pub fn cancel(&mut self, now: Timestamp) -> Result<(), String> {
        self.refresh(now);
        if self.status.is_terminal() {
            return Err("任务已经结束，不能取消".into());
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
    // covers: R209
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
        j.complete("w1", b"ok".to_vec(), Timestamp(1_200)).unwrap();
        assert_eq!(j.status, JobStatus::Succeeded);
        assert_eq!(j.result.as_deref(), Some(b"ok".as_slice()));
        assert!(j.status.is_terminal());
        assert!(j.cancel(Timestamp(1_300)).is_err());
    }

    #[test]
    fn job_lease_expiry_requeues_then_fails() {
        let mut j = job();
        for attempt in 1..=MAX_ATTEMPTS {
            j.claim(format!("w{attempt}"), Timestamp(1_100 + attempt as u64 * 1_000), DEFAULT_LEASE_MS).unwrap();
            let after = Timestamp(1_100 + attempt as u64 * 1_000 + DEFAULT_LEASE_MS + 1);
            assert!(j.refresh(after));
            if attempt < MAX_ATTEMPTS {
                assert_eq!(j.status, JobStatus::Queued);
            } else {
                assert_eq!(j.status, JobStatus::Failed);
                assert_eq!(j.error.as_ref().map(|e| e.code.as_str()), Some("lease_expired"));
            }
        }
    }

    #[test]
    fn job_retryable_failure_requeues_until_limit() {
        let mut j = job();
        j.claim("w1".into(), Timestamp(1_100), DEFAULT_LEASE_MS).unwrap();
        j.fail("w1", JobError::new("busy", "稍后再试", true), Timestamp(1_200)).unwrap();
        assert_eq!(j.status, JobStatus::Queued);
        j.claim("w2".into(), Timestamp(1_300), DEFAULT_LEASE_MS).unwrap();
        j.fail("w2", JobError::new("bad_input", "输入不合法", false), Timestamp(1_400)).unwrap();
        assert_eq!(j.status, JobStatus::Failed);
        assert_eq!(j.error.as_ref().map(|e| e.code.as_str()), Some("bad_input"));
    }

    #[test]
    fn job_wrong_worker_cannot_complete() {
        let mut j = job();
        j.claim("w1".into(), Timestamp(1_100), DEFAULT_LEASE_MS).unwrap();
        assert!(j.complete("w2", b"ok".to_vec(), Timestamp(1_200)).is_err());
        assert_eq!(j.status, JobStatus::Running);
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
