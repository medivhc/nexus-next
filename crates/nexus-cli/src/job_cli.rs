//!
//! 统一异步任务（R209）的命令行入口：
//! - `nexus job submit <设备>/<能力>`：提交任务，立即返回 `job_id`；`--wait` 等到结束；
//! - `nexus job status/result/cancel/ls`：查询、取结果、取消、列出；
//! - `nexus job work <能力> -- <命令...>`：作为 worker 领取任务并执行命令。
//!
//! 任务输入从标准输入（或 `--input` / `--input-file`）交给 worker 的命令；命令的标准输出作为任务结果。

use crate::{base64, call, fail, fail_wire, parse_ttl, Ctl, Sink, EXIT_DAEMON_UNREACHABLE, EXIT_INTERNAL, EXIT_INVALID_INPUT, EXIT_USAGE};
use clap::Subcommand;
use nexus_core_proto::job::{Job, JobStatus, MAX_RESULT_BYTES, MIN_LEASE_MS, MAX_LEASE_MS, DEFAULT_LEASE_MS};
use nexus_wire::{CtlRequest, CtlResponse, WireError};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;
use tokio::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

#[derive(Subcommand, Debug)]
pub enum JobCmd {
    /// 提交一个异步任务：`<设备>/<能力>`，省略设备时提交到本机
    Submit {
        /// 目标：`<设备>/<能力>` 或本机的能力名
        target: String,
        /// 输入文本（不给出且没有 --input-file 时读标准输入）
        #[arg(long, value_name = "文本")]
        input: Option<String>,
        /// 从文件读取输入
        #[arg(long, value_name = "文件", conflicts_with = "input")]
        input_file: Option<PathBuf>,
        /// 幂等键：同一调用方、能力与幂等键重复提交返回原任务
        #[arg(long, value_name = "键")]
        idempotency_key: Option<String>,
        /// 任务有效期，例如 30m、24h
        #[arg(long, default_value = "24h", value_name = "时长")]
        ttl: String,
        /// 等待任务结束；成功时把结果写到标准输出
        #[arg(long)]
        wait: bool,
        /// 等待时的轮询间隔（秒）
        #[arg(long, default_value_t = 1.0, value_name = "秒")]
        poll_interval: f64,
        #[arg(long)]
        json: bool,
    },
    /// 查询任务状态
    Status {
        job_id: String,
        /// 任务所在设备；省略时为本机
        #[arg(long, value_name = "设备")]
        node: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 取任务结果：默认把原始结果写到标准输出
    Result {
        job_id: String,
        /// 任务所在设备；省略时为本机
        #[arg(long, value_name = "设备")]
        node: Option<String>,
        /// 把结果写到文件
        #[arg(long, value_name = "文件")]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// 取消任务
    Cancel {
        job_id: String,
        /// 任务所在设备；省略时为本机
        #[arg(long, value_name = "设备")]
        node: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 列出任务（本机用户看到全部；agent 只看到自己的）
    Ls {
        /// 任务所在设备；省略时为本机
        #[arg(long, value_name = "设备")]
        node: Option<String>,
        /// 只看这个能力
        #[arg(long, value_name = "能力")]
        capability: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 分页列出任务元数据；兼容的新版 daemon 才支持，不退回旧列表
    LsPage {
        #[arg(long)]
        node: Option<String>,
        #[arg(long)]
        capability: Option<String>,
        #[arg(long, default_value_t = 64)]
        limit: u16,
        #[arg(long)]
        cursor: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Explicit experimental Task Authority owner interface (native Device only).
    Authority {
        #[command(subcommand)]
        command: AuthorityCmd,
    },
    /// Experimental pinned Task Authority worker; only the pure echo capability is supported.
    WorkAuthorityEcho {
        /// Exact enrolled network root public key (full ID)
        #[arg(long)]
        root: String,
        /// Exact Task Authority device ID (full ID)
        #[arg(long)]
        authority: String,
        /// Exact local target device ID (full ID)
        #[arg(long)]
        target: String,
        #[arg(long, default_value = "authority-echo")]
        worker: String,
        #[arg(long)]
        once: bool,
    },
    /// 作为 worker 领取并执行任务：执行给定命令，任务输入走标准输入，标准输出作为结果
    Work {
        /// 领取哪个能力的任务
        capability: String,
        /// worker 名称（写进任务记录）
        #[arg(long, default_value = "worker", value_name = "名称")]
        worker: String,
        /// 租约，例如 60s
        #[arg(long, default_value = "60s", value_name = "时长")]
        lease: String,
        /// 只领取一次然后退出（默认持续等待）
        #[arg(long)]
        once: bool,
        #[arg(last = true, required = true, value_name = "命令")]
        command: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum AuthorityCmd {
    /// Submit to an explicitly identified Task Authority (the target may be offline).
    Submit {
        #[arg(long)]
        authority: String,
        #[arg(long)]
        target: String,
        #[arg(long)]
        capability: String,
        #[arg(long)]
        idempotency_key: String,
        #[arg(long, default_value = "24h")]
        ttl: String,
        #[arg(long)]
        input: Option<String>,
        #[arg(long, conflicts_with = "input")]
        input_file: Option<PathBuf>,
    },
    /// Read the owner's receipt by exact authority and task ID.
    Status {
        #[arg(long)]
        authority: String,
        job_id: String,
        /// Include the result as base64 (and text if UTF-8).
        #[arg(long)]
        result: bool,
    },
    /// Cancel an owned task by exact authority and task ID.
    Cancel {
        #[arg(long)]
        authority: String,
        job_id: String,
    },
}

fn job_json(job: &Job, include_result: bool) -> Value {
    let mut v = json!({
        "schema": "nexus.job.v1",
        "id": job.id,
        "capability": job.capability,
        "owner": job.owner,
        "status": job.status.as_str(),
        "input_bytes": job.input.len(),
        "result_bytes": job.result.as_ref().map_or(0, Vec::len),
        "idempotency_key": job.idempotency_key,
        "worker": job.worker,
        "attempts": job.attempts,
        "created_at_ms": job.created_at.0,
        "updated_at_ms": job.updated_at.0,
        "expires_at_ms": job.expires_at.0,
        "lease_until_ms": job.lease_until.map(|t| t.0),
        "error": job.error.as_ref().map(|e| json!({
            "code": e.code,
            "message": e.message,
            "retryable": e.retryable,
        })),
    });
    if include_result {
        if let Some(result) = &job.result {
            v["result_base64"] = json!(base64(result));
            if let Ok(text) = std::str::from_utf8(result) {
                v["result_text"] = json!(text);
            }
        }
    }
    v
}

fn job_line(job: &Job) -> String {
    let mut line = format!("{}\t{}\t{}\tattempts={}", job.id, job.capability, job.status.as_str(), job.attempts);
    if let Some(err) = &job.error {
        line.push_str(&format!("\t{}: {}", err.code, err.message));
    }
    line.push('\n');
    line
}

fn write_result<K: Sink>(sink: &mut K, job: &Job, out: Option<&PathBuf>, json_out: bool) -> i32 {
    if job.status != JobStatus::Succeeded {
        let why = match &job.error {
            Some(err) => format!("{}: {}", err.code, err.message),
            None => format!("任务状态是 {}，没有结果", job.status.as_str()),
        };
        return fail(sink, EXIT_INVALID_INPUT, "job_not_succeeded", &why);
    }
    let result = job.result.clone().unwrap_or_default();
    if let Some(path) = out {
        if let Err(e) = std::fs::write(path, &result) {
            return fail(sink, EXIT_INTERNAL, "internal", &format!("写不了 {}：{e}", path.display()));
        }
        sink.out(format!("{}\n", path.display()).as_bytes());
        return 0;
    }
    if json_out {
        sink.out(format!("{}\n", job_json(job, true)).as_bytes());
    } else {
        sink.out(&result);
    }
    0
}

async fn wait_job<C: Ctl>(ctl: &C, node: Option<&str>, job_id: &str, poll_interval: f64) -> Result<Job, WireError> {
    loop {
        match call(ctl, CtlRequest::JobStatus { node: node.map(str::to_string), job_id: job_id.to_string() }).await {
            Ok(CtlResponse::Job(job)) => {
                if job.status.is_terminal() {
                    return Ok(job);
                }
            }
            Ok(CtlResponse::Error(e)) => return Err(e),
            Ok(other) => return Err(WireError::new(nexus_wire::ErrorCode::Internal, format!("常驻程序的回应无法理解：{other:?}"))),
            Err(e) => return Err(WireError::new(nexus_wire::ErrorCode::Unreachable, e.to_string())),
        }
        tokio::time::sleep(std::time::Duration::from_secs_f64(poll_interval.max(0.05))).await;
    }
}

fn parse_target(target: &str) -> (Option<String>, String) {
    match target.split_once('/') {
        Some((node, capability)) if !node.is_empty() && !capability.is_empty() => (Some(node.to_string()), capability.to_string()),
        _ => (None, target.to_string()),
    }
}

// Bound retained output; drain stderr even after the diagnostic prefix fills.
async fn read_bounded(mut reader: impl AsyncRead + Unpin, cap: usize, strict: bool) -> std::io::Result<Vec<u8>> {
    let mut data = Vec::new();
    let mut buf = [0; 8192];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 { return Ok(data); }
        let room = cap.saturating_sub(data.len());
        if strict && n > room {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "worker output exceeds result limit"));
        }
        data.extend_from_slice(&buf[..n.min(room)]);
    }
}

async fn collect_child(child: &mut tokio::process::Child, input: &[u8]) -> std::io::Result<std::process::Output> {
    let mut stdin = child.stdin.take().ok_or_else(|| std::io::Error::other("missing worker stdin"))?;
    let stdout = child.stdout.take().ok_or_else(|| std::io::Error::other("missing worker stdout"))?;
    let stderr = child.stderr.take().ok_or_else(|| std::io::Error::other("missing worker stderr"))?;
    let write = async move {
        stdin.write_all(input).await?;
        stdin.shutdown().await
    };
    // Drive all pipes and the wait concurrently; a child may write before reading.
    let (status, (), stdout, stderr) = tokio::try_join!(
        child.wait(), write, read_bounded(stdout, MAX_RESULT_BYTES, true), read_bounded(stderr, 4096, false)
    )?;
    Ok(std::process::Output { status, stdout, stderr })
}

fn receipt_deadline(job: &Job, request_started: Instant) -> Option<Instant> {
    let until = job.lease_until?;
    if until.0 > job.expires_at.0 { return None; }
    let duration = until.0.checked_sub(job.updated_at.0)?;
    if duration == 0 || duration > MAX_LEASE_MS { return None; }
    // A round trip consumes lease time; never start the clock at response receipt.
    request_started.checked_add(Duration::from_millis(duration))
}

async fn keep_lease<C: Ctl>(ctl: &C, job: &Job, worker: &str, lease_ms: u64, mut deadline: Instant) -> &'static str {
    let mut until = job.lease_until;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining <= Duration::from_millis(30) { return "租约已到期或无法确认续期"; }
        tokio::time::sleep(remaining / 3).await;
        let started = Instant::now();
        let budget = deadline.saturating_duration_since(started) / 2;
        if budget <= Duration::from_millis(10) { return "租约已到期或无法确认续期"; }
        let reply = tokio::time::timeout(budget.min(Duration::from_secs(5)), call(ctl, CtlRequest::JobRenewV2 {
            job_id: job.id.clone(), worker: worker.to_owned(), attempt: job.attempts, lease_ms,
        })).await;
        let Ok(Ok(CtlResponse::Job(renewed))) = reply else { return "续期未获确认"; };
        if renewed.id != job.id || renewed.capability != job.capability
            || renewed.attempts != job.attempts || renewed.worker.as_deref() != Some(worker)
            || renewed.status != JobStatus::Running || renewed.expires_at != job.expires_at
            || renewed.lease_until.is_none() || renewed.lease_until < until
        {
            return "续期回执不匹配";
        }
        if renewed.lease_until == until {
            // No-op renewal does not reset local time. At the TTL limit the
            // current deadline is final, no additional heartbeats needed.
            if renewed.lease_until == Some(renewed.expires_at) {
                tokio::time::sleep_until(deadline).await;
                return "任务有效期已到期";
            }
        } else {
            let Some(next) = receipt_deadline(&renewed, started) else { return "续期时间无效"; };
            deadline = next;
            until = renewed.lease_until;
        }
    }
}

fn authority_receipt_json(receipt: &nexus_core_proto::task_authority::Receipt, with_result: bool) -> Value {
    json!({"schema": "nexus.task-authority.receipt.v1", "authority": receipt.authority,
        "target": receipt.target, "job": job_json(&receipt.job, with_result)})
}

async fn run_authority<C: Ctl, R: AsyncRead + Unpin, K: Sink>(
    cmd: &AuthorityCmd, ctl: &C, stdin: &mut R, sink: &mut K,
) -> i32 {
    use nexus_core_proto::{NodeId, job::{MAX_INPUT_BYTES, MAX_IDEMPOTENCY_KEY_CHARS, MAX_NAME_CHARS, MIN_TTL_MS, MAX_TTL_MS}};
    use nexus_core_proto::task_authority::{OwnerReply, OwnerRequest};
    let authority = match cmd {
        AuthorityCmd::Submit { authority, .. } | AuthorityCmd::Status { authority, .. }
        | AuthorityCmd::Cancel { authority, .. } => authority.parse::<NodeId>(),
    };
    let Ok(authority) = authority else {
        return fail(sink, EXIT_USAGE, "usage", "必须指定完整有效的 authority ID");
    };
    let request = match cmd {
        AuthorityCmd::Submit { target, capability, idempotency_key, ttl, input, input_file, .. } => {
            let Ok(target) = target.parse::<NodeId>() else {
                return fail(sink, EXIT_USAGE, "usage", "必须指定完整有效的 target ID");
            };
            if capability.is_empty() || capability.len() > MAX_NAME_CHARS
                || !capability.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                || idempotency_key.is_empty() || idempotency_key.chars().count() > MAX_IDEMPOTENCY_KEY_CHARS
            {
                return fail(sink, EXIT_USAGE, "usage", "能力或幂等键格式无效");
            }
            let Some(ttl_ms) = parse_ttl(ttl).filter(|ms| (MIN_TTL_MS..=MAX_TTL_MS).contains(ms)) else {
                return fail(sink, EXIT_USAGE, "usage", "任务有效期超出允许范围");
            };
            let data = match (input, input_file) {
                (Some(text), None) => Ok(text.as_bytes().to_vec()),
                (None, Some(path)) => {
                    use std::io::Read;
                    (|| {
                        let file = std::fs::File::open(path)?;
                        if !file.metadata()?.is_file() {
                            return Err(std::io::Error::other("not a regular file"));
                        }
                        let mut data = Vec::new();
                        file.take((MAX_INPUT_BYTES + 1) as u64).read_to_end(&mut data)?;
                        Ok(data)
                    })()
                }
                (None, None) => read_bounded(stdin, MAX_INPUT_BYTES, true).await,
                _ => return fail(sink, EXIT_USAGE, "usage", "--input 与 --input-file 不能一起使用"),
            };
            let data = match data {
                Ok(bytes) if bytes.len() <= MAX_INPUT_BYTES => bytes,
                _ => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", "输入无法读取或超过上限"),
            };
            OwnerRequest::Submit { target, capability: capability.clone(), input: data, key: idempotency_key.clone(), ttl_ms }
        }
        AuthorityCmd::Status { job_id, .. } | AuthorityCmd::Cancel { job_id, .. } => {
            if job_id.is_empty() || job_id.len() > MAX_NAME_CHARS {
                return fail(sink, EXIT_USAGE, "usage", "任务 ID 无效");
            }
            if matches!(cmd, AuthorityCmd::Status { .. }) { OwnerRequest::Status { id: job_id.clone() } }
            else { OwnerRequest::Cancel { id: job_id.clone() } }
        }
    };
    // Device-only native IPC and authenticated roster lookup. The existing owner
    // variant lacks an explicit root pin; never fake it or change wire layout.
    let response = tokio::time::timeout(Duration::from_secs(30), call(ctl,
        CtlRequest::TaskAuthorityOwner { authority, request: request.clone() })).await;
    let reply = match response {
        Ok(Ok(CtlResponse::TaskAuthorityOwner(reply))) => reply,
        Ok(Ok(CtlResponse::Error(e))) => return fail_wire(sink, &e),
        _ => return fail(sink, EXIT_INTERNAL, "outcome_unknown", "Authority 回执未确认；使用原幂等键查询或重试，不降级"),
    };
    match (&request, reply) {
        (OwnerRequest::Submit { target, capability, input, key, .. }, OwnerReply::Receipt(receipt))
            if receipt.authority == authority && receipt.target == *target
                && !receipt.job.id.is_empty() && receipt.job.capability == *capability
                && receipt.job.idempotency_key.as_deref() == Some(key.as_str()) && receipt.job.input == *input => {
            sink.out(format!("{}\n", authority_receipt_json(&receipt, false)).as_bytes());
            0
        }
        (OwnerRequest::Status { id }, OwnerReply::Receipt(receipt))
            if receipt.authority == authority && receipt.job.id == *id => {
            let include = matches!(cmd, AuthorityCmd::Status { result: true, .. });
            sink.out(format!("{}\n", authority_receipt_json(&receipt, include)).as_bytes());
            0
        }
        (OwnerRequest::Cancel { id }, OwnerReply::Canceled) => {
            sink.out(format!("{}\n", json!({"schema":"nexus.task-authority.cancel.v1","authority":authority,"id":id,"canceled":true})).as_bytes());
            0
        }
        _ => fail(sink, EXIT_INTERNAL, "invalid_receipt", "Authority 回执不匹配；请查询原任务，不降级"),
    }
}

pub async fn run<C: Ctl, R: AsyncRead + Unpin, K: Sink>(cmd: &JobCmd, ctl: &C, stdin: &mut R, sink: &mut K) -> i32 {
    match cmd {
        JobCmd::Authority { command } => Box::pin(run_authority(command, ctl, stdin, sink)).await,
        JobCmd::Submit { target, input, input_file, idempotency_key, ttl, wait, poll_interval, json } => {
            let Some(ttl_ms) = parse_ttl(ttl) else {
                return fail(sink, EXIT_USAGE, "usage", &format!("--ttl 的格式应为 数字加单位（s、m、h、d），例如 1h：{ttl}"));
            };
            if !(poll_interval.is_finite() && *poll_interval > 0.0) {
                return fail(sink, EXIT_USAGE, "usage", "--poll-interval 必须是正数");
            }
            let data = match (input, input_file) {
                (Some(text), None) => text.as_bytes().to_vec(),
                (None, Some(path)) => match std::fs::read(path) {
                    Ok(bytes) => bytes,
                    Err(e) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("读不了 {}：{e}", path.display())),
                },
                (None, None) => {
                    let mut buf = Vec::new();
                    if let Err(e) = stdin.read_to_end(&mut buf).await {
                        return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &format!("读不了标准输入：{e}"));
                    }
                    buf
                }
                (Some(_), Some(_)) => return fail(sink, EXIT_USAGE, "usage", "--input 和 --input-file 不能同时给出"),
            };
            let (node, capability) = parse_target(target);
            let req = CtlRequest::JobSubmit {
                node: node.clone(),
                capability,
                input: data,
                idempotency_key: idempotency_key.clone(),
                ttl_ms,
            };
            let resp = match call(ctl, req).await {
                Ok(r) => r,
                Err(e) => {
                    return fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &format!("连不上本机的常驻程序（{e}）"))
                }
            };
            let job = match resp {
                CtlResponse::Job(job) => job,
                // Preserve the server's classification (e.g. quota/queue
                // saturation is InvalidState, not malformed caller input).
                CtlResponse::Error(e) => return fail_wire(sink, &e),
                _ => return fail(sink, EXIT_INTERNAL, "internal", "常驻程序的任务提交回应无法理解"),
            };
            if !*wait {
                if *json {
                    sink.out(format!("{}\n", job_json(&job, false)).as_bytes());
                } else {
                    sink.out(format!("已提交任务 {}\n", job_line(&job).trim_end()).as_bytes());
                }
                return 0;
            }
            let done = match wait_job(ctl, node.as_deref(), &job.id, *poll_interval).await {
                Ok(j) => j,
                Err(e) => return fail_wire(sink, &e),
            };
            if *json {
                let v = job_json(&done, true);
                sink.out(format!("{v}\n").as_bytes());
                return if done.status == JobStatus::Succeeded { 0 } else { 1 };
            }
            if done.status == JobStatus::Succeeded {
                sink.out(&done.result.clone().unwrap_or_default());
                0
            } else {
                let why = match &done.error {
                    Some(err) => format!("{}: {}", err.code, err.message),
                    None => format!("任务状态是 {}", done.status.as_str()),
                };
                fail(sink, 1, "job_failed", &why)
            }
        }
        JobCmd::Status { job_id, node, json } => {
            let resp = match call(ctl, CtlRequest::JobStatus { node: node.clone(), job_id: job_id.clone() }).await {
                Ok(r) => r,
                Err(e) => return fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &format!("连不上本机的常驻程序（{e}）")),
            };
            match resp {
                CtlResponse::Job(job) => {
                    if *json {
                        sink.out(format!("{}\n", job_json(&job, false)).as_bytes());
                    } else {
                        sink.out(job_line(&job).as_bytes());
                    }
                    0
                }
                CtlResponse::Error(e) => fail_wire(sink, &e),
                other => fail(sink, EXIT_INTERNAL, "internal", &format!("常驻程序的回应无法理解：{other:?}")),
            }
        }
        JobCmd::Result { job_id, node, out, json } => {
            let resp = match call(ctl, CtlRequest::JobResult { node: node.clone(), job_id: job_id.clone() }).await {
                Ok(r) => r,
                Err(e) => return fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &format!("连不上本机的常驻程序（{e}）")),
            };
            match resp {
                CtlResponse::JobResult { job, .. } => write_result(sink, &job, out.as_ref(), *json),
                CtlResponse::Error(e) => fail_wire(sink, &e),
                other => fail(sink, EXIT_INTERNAL, "internal", &format!("常驻程序的回应无法理解：{other:?}")),
            }
        }
        JobCmd::Cancel { job_id, node, json } => {
            let resp = match call(ctl, CtlRequest::JobCancel { node: node.clone(), job_id: job_id.clone() }).await {
                Ok(r) => r,
                Err(e) => return fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &format!("连不上本机的常驻程序（{e}）")),
            };
            match resp {
                CtlResponse::Job(job) => {
                    if *json {
                        sink.out(format!("{}\n", job_json(&job, false)).as_bytes());
                    } else {
                        sink.out(format!("任务状态 {}\n", job_line(&job).trim_end()).as_bytes());
                    }
                    0
                }
                CtlResponse::Error(e) => fail_wire(sink, &e),
                other => fail(sink, EXIT_INTERNAL, "internal", &format!("常驻程序的回应无法理解：{other:?}")),
            }
        }
        JobCmd::Ls { node, capability, json } => {
            let resp = match call(ctl, CtlRequest::JobList { node: node.clone(), capability: capability.clone() }).await {
                Ok(r) => r,
                Err(e) => return fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &format!("连不上本机的常驻程序（{e}）")),
            };
            match resp {
                CtlResponse::Jobs(jobs) => {
                    if *json {
                        let list: Vec<Value> = jobs.iter().map(|j| job_json(j, false)).collect();
                        sink.out(format!("{}\n", json!({ "schema": "nexus.job_list.v1", "jobs": list })).as_bytes());
                    } else {
                        for job in &jobs {
                            sink.out(job_line(job).as_bytes());
                        }
                    }
                    0
                }
                CtlResponse::Error(e) => fail_wire(sink, &e),
                other => fail(sink, EXIT_INTERNAL, "internal", &format!("常驻程序的回应无法理解：{other:?}")),
            }
        }
        JobCmd::LsPage { node, capability, limit, cursor, json } => {
            if !(1..=nexus_wire::JOB_PAGE_MAX_LIMIT).contains(limit)
                || cursor.as_ref().is_some_and(|c| c.len() > nexus_wire::JOB_PAGE_MAX_CURSOR)
            {
                return fail(sink, EXIT_INVALID_INPUT, "invalid_input", "任务分页大小或游标长度超限");
            }
            let resp = match call(ctl, CtlRequest::JobListPage {
                node: node.clone(), capability: capability.clone(), limit: *limit, cursor: cursor.clone(),
            }).await {
                Ok(r) => r,
                Err(e) => return fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable",
                    &format!("分页请求失败（{e}）；需要支持分页的新版常驻程序，不退回旧版列表")),
            };
            match resp {
                CtlResponse::JobListPage(page) => {
                    if *json {
                        let jobs: Vec<Value> = page.jobs.iter().map(|j| json!({
                            "id": j.id, "capability": j.capability, "status": j.status.as_str(),
                            "attempts": j.attempts, "created_at_ms": j.created_at.0,
                            "updated_at_ms": j.updated_at.0, "expires_at_ms": j.expires_at.0,
                        })).collect();
                        sink.out(format!("{}\n", json!({"schema": "nexus.job_page.v1",
                            "jobs": jobs, "next_cursor": page.next_cursor})).as_bytes());
                    } else {
                        for job in &page.jobs {
                            sink.out(format!("{}\t{}\t{}\tattempts={}\n", job.id, job.capability,
                                job.status.as_str(), job.attempts).as_bytes());
                        }
                        if let Some(cursor) = page.next_cursor {
                            sink.out(format!("next_cursor={cursor}\n").as_bytes());
                        }
                    }
                    0
                }
                CtlResponse::Error(e) => fail_wire(sink, &e),
                _ => fail(sink, EXIT_INTERNAL, "internal", "不支持任务分页的回应；请升级常驻程序，不退回旧版列表"),
            }
        }
        JobCmd::WorkAuthorityEcho { root, authority, target, worker, once } => {
            use nexus_core_proto::{NodeId, PublicKey};
            use nexus_core_proto::task_authority::{TargetFence, TargetReply, TargetRequest};
            let (Ok(root), Ok(authority), Ok(target)) = (
                root.parse::<NodeId>(), authority.parse::<NodeId>(), target.parse::<NodeId>()
            ) else {
                return fail(sink, EXIT_USAGE, "usage", "必须指定完整且有效的 root、authority 和 target ID");
            };
            if worker.is_empty() || worker.chars().count() > nexus_core_proto::job::MAX_NAME_CHARS {
                return fail(sink, EXIT_USAGE, "usage", "worker 名称长度无效");
            }
            let root = PublicKey(root.0);
            let request = |request| CtlRequest::TaskAuthorityTarget { root, authority, request };
            loop {
                // Check the local identity before claiming; validate the authenticated receipt
                // again before producing a result (never trust a hostname or an alias).
                let status = tokio::time::timeout(Duration::from_secs(5), call(ctl, CtlRequest::Status)).await;
                if !matches!(status, Ok(Ok(CtlResponse::Status(ref report))) if report.online && report.node_id == target) {
                    return fail(sink, EXIT_INTERNAL, "target_mismatch", "本机身份无法确认；未领取任务");
                }
                let started = Instant::now();
                let claim = tokio::time::timeout(Duration::from_secs(10), call(ctl,
                    request(TargetRequest::ClaimNext { capability: "echo".into(), worker: worker.clone(),
                        lease_ms: DEFAULT_LEASE_MS }))).await;
                let claim = match claim {
                    Ok(Ok(CtlResponse::TaskAuthorityTarget(TargetReply::Claimed(Some(claim))))) => claim,
                    Ok(Ok(CtlResponse::TaskAuthorityTarget(TargetReply::Claimed(None)))) => {
                        if *once { return 0; }
                        tokio::time::sleep(Duration::from_millis(500)).await;
                        continue;
                    }
                    Ok(Ok(CtlResponse::Error(e))) => return fail_wire(sink, &e),
                    _ => return fail(sink, EXIT_INTERNAL, "outcome_unknown", "领取回执未确认；未执行任务，不降级"),
                };
                let job = &claim.receipt.job;
                if claim.receipt.authority != authority || claim.receipt.target != target
                    || job.capability != "echo" || job.status != JobStatus::Running
                    || job.worker.as_deref() != Some(worker.as_str()) || job.attempts != 1
                    || job.id.is_empty() || job.input.len() > MAX_RESULT_BYTES
                    || !receipt_deadline(job, started).is_some_and(|d| d > Instant::now())
                {
                    return fail(sink, EXIT_INTERNAL, "invalid_claim", "领取回执不匹配或已过期；未执行任务");
                }
                // Only identity transformation, not a process, file write, arbitrary shell,
                // callback or external effect. No local execution ledger is needed for this
                // pure function; side-effectful capabilities MUST NOT be added here.
                let result = job.input.clone();
                let fence = TargetFence { job_id: job.id.clone(), worker: worker.clone(),
                    attempt: job.attempts, token: claim.token };
                let ack = tokio::time::timeout(Duration::from_secs(10),
                    call(ctl, request(TargetRequest::Complete { fence, result }))).await;
                // The authority durably commits before returning Accepted. No retry of
                // uncertain claim/completion or fallback to the legacy job worker.
                if !matches!(ack, Ok(Ok(CtlResponse::TaskAuthorityTarget(TargetReply::Accepted)))) {
                    return fail(sink, EXIT_INTERNAL, "outcome_unknown", "完成回执未确认；请由提交方查询，不重新执行");
                }
                sink.out(format!("完成任务 {}\n", job.id).as_bytes());
                if *once { return 0; }
            }
        }
        JobCmd::Work { capability, worker, lease, once, command } => {
            let Some(lease_ms) = parse_ttl(lease) else {
                return fail(sink, EXIT_USAGE, "usage", &format!("--lease 的格式应为 数字加单位（s、m、h、d），例如 60s：{lease}"));
            };
            let lease_ms = if lease_ms == 0 { DEFAULT_LEASE_MS } else { lease_ms };
            if !(MIN_LEASE_MS..=MAX_LEASE_MS).contains(&lease_ms) {
                return fail(sink, EXIT_USAGE, "usage", "租约超出允许范围");
            }
            loop {
                let claim_started = Instant::now();
                // V3 is the compatibility handshake: unsupported daemons cannot
                // acquire the job, and the worker never downgrades to V2.
                let claim = match tokio::time::timeout(
                    Duration::from_millis(lease_ms / 2).min(Duration::from_secs(5)),
                    call(ctl, CtlRequest::JobClaimV3 { capability: capability.clone(), worker: worker.clone(), lease_ms })
                ).await {
                    Ok(result) => result,
                    Err(_) => return fail(sink, EXIT_INTERNAL, "outcome_unknown", "领取回执超时；不启动命令"),
                };
                let job = match claim {
                    Ok(CtlResponse::Job(job)) => job,
                    Ok(CtlResponse::Ok) => {
                        if *once {
                            return 0;
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                        continue;
                    }
                    Ok(CtlResponse::Error(e)) => return fail_wire(sink, &e),
                    Ok(other) => return fail(sink, EXIT_INTERNAL, "internal", &format!("常驻程序的回应无法理解：{other:?}")),
                    Err(e) => return fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &format!("连不上本机的常驻程序（{e}）")),
                };
                if job.status != JobStatus::Running
                    || job.worker.as_deref() != Some(worker.as_str())
                    || job.capability != *capability
                    || job.id.is_empty()
                    || job.lease_until.is_none()
                    || job.attempts == 0
                {
                    return fail(sink, EXIT_INTERNAL, "invalid_claim", "领取回执不匹配；不启动命令");
                }
                let Some(deadline) = receipt_deadline(&job, claim_started) else {
                    return fail(sink, EXIT_INTERNAL, "invalid_claim", "领取租约无效；不启动命令");
                };
                if deadline <= Instant::now() {
                    return fail(sink, EXIT_INTERNAL, "outcome_unknown", "领取租约已经到期；不启动命令");
                }
                sink.out(format!("领取任务 {}\n", job.id).as_bytes());
                let mut child = match tokio::process::Command::new(&command[0])
                    .args(&command[1..])
                    .env("NEXUS_JOB_ID", &job.id)
                    .env("NEXUS_JOB_CAPABILITY", &job.capability)
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .kill_on_drop(true)
                    .spawn()
                {
                    Ok(c) => c,
                    Err(e) => {
                        let reply = call(ctl, CtlRequest::JobFailV2 {
                            job_id: job.id.clone(), worker: worker.clone(), attempt: job.attempts,
                            code: "spawn_failed".into(), message: e.to_string(), retryable: false,
                        }).await;
                        if !matches!(reply, Ok(CtlResponse::Job(ref done)) if done.id == job.id
                            && done.capability == job.capability
                            && done.attempts == job.attempts && done.status == JobStatus::Failed
                            && done.error.as_ref().is_some_and(|error| error.code == "spawn_failed")) {
                            return fail(sink, EXIT_INTERNAL, "outcome_unknown", "未确认启动失败回执；请查询任务，不重新执行");
                        }
                        sink.err(format!("启动 worker 命令失败：{e}\n").as_bytes());
                        if *once { return 1; }
                        continue;
                    }
                };
                let execution = tokio::select! {
                    output = collect_child(&mut child, &job.input) => output,
                    reason = keep_lease(ctl, &job, worker, lease_ms, deadline) => {
                        // kill-on-drop is best effort; a child may have effects.
                        return fail(sink, EXIT_INTERNAL, "outcome_unknown", reason);
                    }
                };
                let output = match execution {
                    Ok(o) => o,
                    Err(e) => {
                        let _ = child.start_kill();
                        let reply = call(ctl, CtlRequest::JobFailV2 {
                            job_id: job.id.clone(), worker: worker.clone(), attempt: job.attempts,
                            code: "outcome_unknown".into(), message: e.to_string(), retryable: false,
                        }).await;
                        if !matches!(reply, Ok(CtlResponse::Job(ref done)) if done.id == job.id
                            && done.capability == job.capability
                            && done.attempts == job.attempts && done.status == JobStatus::Failed
                            && done.error.as_ref().is_some_and(|error| error.code == "outcome_unknown")) {
                            return fail(sink, EXIT_INTERNAL, "outcome_unknown", "未确认执行结果；请查询任务，不重新执行");
                        }
                        sink.err(format!("等待 worker 命令失败：{e}\n").as_bytes());
                        return 1;
                    }
                };
                if output.status.success() {
                    let expected = output.stdout.clone();
                    let reply = call(ctl, CtlRequest::JobCompleteV2 {
                        job_id: job.id.clone(), worker: worker.clone(), attempt: job.attempts, result: output.stdout,
                    }).await;
                    if !matches!(reply, Ok(CtlResponse::Job(ref done)) if done.id == job.id
                        && done.capability == job.capability
                        && done.attempts == job.attempts && done.status == JobStatus::Succeeded
                        && done.result.as_deref() == Some(expected.as_slice())) {
                        return fail(sink, EXIT_INTERNAL, "outcome_unknown", "未确认完成回执；请查询任务，不重新执行");
                    }
                    sink.out(format!("完成任务 {}\n", job.id).as_bytes());
                    if *once { return 0; }
                } else {
                    let code = output.status.code().map_or_else(|| "killed".to_string(), |c| format!("exit_{c}"));
                    let message = String::from_utf8_lossy(&output.stderr).trim().chars().take(500).collect::<String>();
                    let message = if message.is_empty() { format!("worker 命令退出码 {code}") } else { message };
                    let reply = call(ctl, CtlRequest::JobFailV2 {
                        job_id: job.id.clone(), worker: worker.clone(), attempt: job.attempts,
                        code: code.clone(), message, retryable: false,
                    }).await;
                    if !matches!(reply, Ok(CtlResponse::Job(ref done)) if done.id == job.id
                        && done.capability == job.capability
                        && done.attempts == job.attempts && done.status == JobStatus::Failed
                        && done.error.as_ref().is_some_and(|error| error.code == code)) {
                        return fail(sink, EXIT_INTERNAL, "outcome_unknown", "未确认失败回执；请查询任务，不重新执行");
                    }
                    sink.err(format!("任务 {} 失败\n", job.id).as_bytes());
                    if *once { return 1; }
                }
            }
        }
    }
}

#[cfg(all(test, unix))]
mod fenced_worker_tests {
    // covers: R261
    use super::*;
    use crate::Captured;
    use nexus_core_proto::{job::{JobError, DEFAULT_TTL_MS}, Timestamp};
    use nexus_runtime::CtlClient;
    use std::{cell::RefCell, collections::VecDeque, io};
    use tokio::sync::mpsc;

    struct Replies {
        replies: RefCell<VecDeque<Option<CtlResponse>>>,
        requests: RefCell<Vec<CtlRequest>>,
    }

    impl Ctl for Replies {
        async fn open(&self, req: CtlRequest) -> io::Result<CtlClient> {
            self.requests.borrow_mut().push(req);
            let reply = self.replies.borrow_mut().pop_front().expect("unexpected request");
            let (tx, _) = mpsc::channel(1);
            let (resp, rx) = mpsc::channel(1);
            if let Some(reply) = reply {
                resp.try_send(reply).unwrap();
            }
            drop(resp);
            Ok(CtlClient { tx, rx })
        }
    }

    fn claimed() -> Job {
        let mut job = Job::new("job".into(), "build".into(), "local".into(), vec![], None, Timestamp(1000), DEFAULT_TTL_MS).unwrap();
        job.claim("worker".into(), Timestamp(1100), DEFAULT_LEASE_MS).unwrap();
        job
    }

    async fn work(replies: Vec<Option<CtlResponse>>, command: &str) -> (i32, Captured, Vec<CtlRequest>) {
        let ctl = Replies {
            replies: RefCell::new(replies.into()),
            requests: RefCell::new(Vec::new()),
        };
        let cmd = JobCmd::Work {
            capability: "build".into(), worker: "worker".into(), lease: "60s".into(),
            once: true, command: vec!["sh".into(), "-c".into(), command.into()],
        };
        let mut sink = Captured::default();
        let code = run(&cmd, &ctl, &mut tokio::io::empty(), &mut sink).await;
        assert!(ctl.replies.borrow().is_empty());
        (code, sink, ctl.requests.into_inner())
    }

    #[tokio::test]
    async fn authority_owner_typed_submit_and_bounded_input() {
        use nexus_core_proto::{NodeId, task_authority::{OwnerReply, OwnerRequest, Receipt}};
        let authority = NodeId([2;32]);
        let target = NodeId([1;32]);
        let cmd = |input| JobCmd::Authority { command: AuthorityCmd::Submit {
            authority: authority.to_string(), target: target.to_string(), capability: "echo".into(),
            idempotency_key: "stable".into(), ttl: "24h".into(), input: Some(input), input_file: None,
        }};
        let reply = |target| CtlResponse::TaskAuthorityOwner(OwnerReply::Receipt(Box::new(Receipt {
            authority, target, job: Job::new("id".into(), "echo".into(), "owner".into(),
                b"payload".to_vec(), Some("stable".into()), Timestamp(1000), DEFAULT_TTL_MS).unwrap(),
        })));
        for (input, replies, count, ok) in [
            ("payload".into(), vec![Some(reply(target))], 1, true),
            ("payload".into(), vec![Some(reply(NodeId([4;32])))], 1, false),
            ("payload".into(), vec![None], 1, false),
            ("x".repeat(nexus_core_proto::job::MAX_INPUT_BYTES+1), vec![], 0, false),
        ] {
            let ctl = Replies { replies: RefCell::new(replies.into()), requests: RefCell::new(Vec::new()) };
            let mut sink = Captured::default();
            let code = run(&cmd(input), &ctl, &mut tokio::io::empty(), &mut sink).await;
            assert_eq!(code == 0, ok);
            let req = ctl.requests.borrow();
            assert_eq!(req.len(), count);
            if count > 0 {
                assert!(matches!(&req[0], CtlRequest::TaskAuthorityOwner { authority: a,
                    request: OwnerRequest::Submit { target: t, key, input, .. } }
                    if *a == authority && *t == target && key == "stable" && input.as_slice() == b"payload"));
            }
            assert_eq!(!sink.stdout.is_empty(), ok);
            if ok {
                let v: Value = serde_json::from_slice(&sink.stdout).unwrap();
                assert_eq!(v["job"]["id"], "id");
                assert!(v["job"].get("input").is_none());
            }
        }
    }

    #[tokio::test]
    async fn authority_echo_exact_pin_and_no_ambiguous_retry() {
        use nexus_core_proto::{NodeId, PublicKey};
        use nexus_core_proto::task_authority::{Claim, Receipt, TargetReply, TargetRequest};
        let target = NodeId([1;32]);
        let authority = NodeId([2;32]);
        let root = NodeId([3;32]);
        let status = CtlResponse::Status(nexus_wire::StatusReport {
            name: "target".into(), node_id: target, info: None, online: true,
            rtt_ms: None, path: None, role: None, profile: None, last_seen: None, degraded: false,
        });
        let mut job = Job::new("id".into(), "echo".into(), "owner".into(), b"payload".to_vec(),
            None, Timestamp(1000), DEFAULT_TTL_MS).unwrap();
        job.claim("worker".into(), Timestamp(1100), DEFAULT_LEASE_MS).unwrap();
        let claim = |target| CtlResponse::TaskAuthorityTarget(TargetReply::Claimed(Some(Box::new(Claim {
            receipt: Receipt { authority, target, job: job.clone() }, token: [7;32],
        }))));
        for (replies, expected_count, expected_ok) in [
            (vec![Some(status.clone()), Some(claim(target)), Some(CtlResponse::TaskAuthorityTarget(TargetReply::Accepted))], 3, true),
            (vec![Some(status.clone()), Some(claim(target)), None], 3, false),
            (vec![Some(status.clone()), Some(claim(NodeId([4;32])))], 2, false),
            (vec![Some(status.clone()), None], 2, false),
        ] {
            let ctl = Replies { replies: RefCell::new(replies.into()), requests: RefCell::new(Vec::new()) };
            let cmd = JobCmd::WorkAuthorityEcho { root: root.to_string(), authority: authority.to_string(),
                target: target.to_string(), worker: "worker".into(), once: true };
            let mut sink = Captured::default();
            let code = run(&cmd, &ctl, &mut tokio::io::empty(), &mut sink).await;
            assert_eq!(code == 0, expected_ok);
            let req = ctl.requests.borrow();
            assert_eq!(req.len(), expected_count);
            assert!(ctl.replies.borrow().is_empty());
            assert!(matches!(&req[1], CtlRequest::TaskAuthorityTarget { root: r, authority: a,
                request: TargetRequest::ClaimNext { capability, .. } }
                if *r == PublicKey(root.0) && *a == authority && capability == "echo"));
            if expected_count == 3 {
                assert!(matches!(&req[2], CtlRequest::TaskAuthorityTarget {
                    request: TargetRequest::Complete { fence, result }, ..
                } if fence.token == [7;32] && fence.attempt == 1 && result == b"payload"));
            }
            assert_eq!(!sink.stdout.is_empty(), expected_ok);
        }
    }

    #[tokio::test]
    async fn submit_preserves_daemon_wire_error_classification() {
        use nexus_wire::ErrorCode;
        for error in [ErrorCode::InvalidState, ErrorCode::InvalidInput, ErrorCode::Denied,
            ErrorCode::Internal, ErrorCode::UnsupportedVersion] {
            let ctl = Replies {
                replies: RefCell::new(vec![Some(CtlResponse::Error(WireError::new(error, "synthetic rejection")))].into()),
                requests: RefCell::new(Vec::new()),
            };
            let cmd = JobCmd::Submit { target: "build".into(), input: Some("fixture".into()),
                input_file: None, idempotency_key: Some("key".into()), ttl: "5m".into(),
                wait: false, poll_interval: 1.0, json: true };
            let mut sink = Captured::default();
            let code = run(&cmd, &ctl, &mut tokio::io::empty(), &mut sink).await;
            let (expected_exit, expected_kind) = crate::exit_for(error);
            assert_eq!(code, expected_exit);
            let json: Value = serde_json::from_slice(&sink.stderr).unwrap();
            assert_eq!(json["error"], expected_kind);
            assert_eq!(json["message"], "synthetic rejection");
            assert!(sink.stdout.is_empty());
            assert!(matches!(&ctl.requests.borrow()[..], [CtlRequest::JobSubmit { .. }]));
        }
    }

    #[tokio::test]
    async fn wrong_capability_claim_does_not_start_command() {
        let mut job = claimed();
        job.capability = "other".into();
        let (code, sink, requests) = work(vec![Some(CtlResponse::Job(job))], "exit 0").await;
        assert_ne!(code, 0);
        assert!(String::from_utf8_lossy(&sink.stderr).contains("invalid_claim"));
        assert_eq!(requests.len(), 1);
        assert!(matches!(&requests[0], CtlRequest::JobClaimV3 { .. }));
    }

    #[tokio::test]
    async fn exact_completion_ack_only() {
        let job = claimed();
        let mut done = job.clone();
        done.complete("worker", 1, b"ok".to_vec(), Timestamp(1200)).unwrap();
        let (code, sink, requests) = work(vec![Some(CtlResponse::Job(job.clone())), Some(CtlResponse::Job(done.clone()))], "printf ok").await;
        assert_eq!(code, 0);
        assert!(String::from_utf8_lossy(&sink.stdout).contains("完成任务"));
        assert!(matches!(&requests[1], CtlRequest::JobCompleteV2 { attempt: 1, result, .. } if result.as_slice() == b"ok"));
        done.attempts = 2;
        let (code, sink, requests) = work(vec![Some(CtlResponse::Job(job.clone())), Some(CtlResponse::Job(done))], "printf ok").await;
        assert_ne!(code, 0);
        assert!(String::from_utf8_lossy(&sink.stderr).contains("outcome_unknown"));
        assert!(!String::from_utf8_lossy(&sink.stdout).contains("完成任务"));
        assert_eq!(requests.len(), 2);
        let (code, sink, requests) = work(vec![Some(CtlResponse::Job(job)), None], "printf ok").await;
        assert_ne!(code, 0);
        assert!(String::from_utf8_lossy(&sink.stderr).contains("outcome_unknown"));
        assert_eq!(requests.len(), 2);
    }

    #[tokio::test]
    async fn child_io_is_concurrent_and_rejects_oversized_stdout() {
        let mut child = tokio::process::Command::new("sh")
            .args(["-c", "head -c 131072 /dev/zero; cat >/dev/null; printf done"])
            .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped()).kill_on_drop(true).spawn().unwrap();
        let output = tokio::time::timeout(Duration::from_secs(5), collect_child(&mut child, &vec![b'x'; 131072]))
            .await.unwrap().unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout.len(), 131076);
        assert!(output.stdout.ends_with(b"done"));
        let mut child = tokio::process::Command::new("sh")
            .args(["-c", "head -c 262145 /dev/zero"])
            .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped()).kill_on_drop(true).spawn().unwrap();
        let result = tokio::time::timeout(Duration::from_secs(5), collect_child(&mut child, &[])).await.unwrap();
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::InvalidData));
    }

    #[tokio::test]
    async fn confirmed_command_failure_returns_nonzero() {
        let job = claimed();
        let mut done = job.clone();
        done.fail("worker", 1, JobError::new("exit_4", "failed", false), Timestamp(1200)).unwrap();
        let (code, sink, requests) = work(vec![Some(CtlResponse::Job(job)), Some(CtlResponse::Job(done))], "exit 4").await;
        assert_ne!(code, 0);
        assert!(!String::from_utf8_lossy(&sink.stdout).contains("完成任务"));
        assert!(matches!(&requests[1], CtlRequest::JobFailV2 { attempt: 1, code, .. } if code == "exit_4"));
    }
}
