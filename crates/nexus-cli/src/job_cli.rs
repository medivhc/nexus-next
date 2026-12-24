//!
//! 统一异步任务（R209）的命令行入口：
//! - `nexus job submit <设备>/<能力>`：提交任务，立即返回 `job_id`；`--wait` 等到结束；
//! - `nexus job status/result/cancel/ls`：查询、取结果、取消、列出；
//! - `nexus job work <能力> -- <命令...>`：作为 worker 领取任务并执行命令。
//!
//! 任务输入从标准输入（或 `--input` / `--input-file`）交给 worker 的命令；命令的标准输出作为任务结果。

use crate::{base64, call, fail, fail_wire, parse_ttl, Ctl, Sink, EXIT_DAEMON_UNREACHABLE, EXIT_INTERNAL, EXIT_INVALID_INPUT, EXIT_USAGE};
use clap::Subcommand;
use nexus_core_proto::job::{Job, JobStatus};
use nexus_wire::{CtlRequest, CtlResponse, WireError};
use serde_json::{json, Value};
use std::path::PathBuf;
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

fn code_text(code: nexus_wire::ErrorCode) -> &'static str {
    match code {
        nexus_wire::ErrorCode::UnsupportedVersion => "unsupported_version",
        nexus_wire::ErrorCode::UnknownNode => "unknown_node",
        nexus_wire::ErrorCode::Unreachable => "unreachable",
        nexus_wire::ErrorCode::Internal => "internal",
        nexus_wire::ErrorCode::Denied => "denied",
        nexus_wire::ErrorCode::StaleRoster => "stale_roster",
        nexus_wire::ErrorCode::InvalidState => "invalid_state",
        nexus_wire::ErrorCode::InvalidInput => "invalid_input",
        nexus_wire::ErrorCode::SpawnFailed => "spawn_failed",
        nexus_wire::ErrorCode::NotFound => "not_found",
        nexus_wire::ErrorCode::ApprovalDenied => "approval_denied",
        nexus_wire::ErrorCode::ApprovalTimeout => "approval_timeout",
        nexus_wire::ErrorCode::ConnectTimeout => "connect_timeout",
        nexus_wire::ErrorCode::Unknown => "unknown",
    }
}

fn job_from(resp: CtlResponse) -> Result<Job, String> {
    match resp {
        CtlResponse::Job(job) => Ok(job),
        CtlResponse::Error(e) => Err(format!("{}: {}", code_text(e.code), e.message)),
        other => Err(format!("常驻程序的回应无法理解：{other:?}")),
    }
}

fn wire_err_text(e: &WireError) -> String {
    format!("{}: {}", code_text(e.code), e.message)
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

pub async fn run<C: Ctl, R: AsyncRead + Unpin, K: Sink>(cmd: &JobCmd, ctl: &C, stdin: &mut R, sink: &mut K) -> i32 {
    match cmd {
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
            let job = match job_from(resp) {
                Ok(j) => j,
                Err(why) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &why),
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
                        sink.out(format!("已取消任务 {}\n", job_line(&job).trim_end()).as_bytes());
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
        JobCmd::Work { capability, worker, lease, once, command } => {
            let Some(lease_ms) = parse_ttl(lease) else {
                return fail(sink, EXIT_USAGE, "usage", &format!("--lease 的格式应为 数字加单位（s、m、h、d），例如 60s：{lease}"));
            };
            loop {
                let claim = call(ctl, CtlRequest::JobClaim { capability: capability.clone(), worker: worker.clone(), lease_ms }).await;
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
                sink.out(format!("领取任务 {}\n", job.id).as_bytes());
                let mut child = match tokio::process::Command::new(&command[0])
                    .args(&command[1..])
                    .env("NEXUS_JOB_ID", &job.id)
                    .env("NEXUS_JOB_CAPABILITY", &job.capability)
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = call(ctl, CtlRequest::JobFail {
                            job_id: job.id.clone(),
                            worker: worker.clone(),
                            code: "spawn_failed".into(),
                            message: e.to_string(),
                            retryable: false,
                        })
                        .await;
                        sink.err(format!("启动 worker 命令失败：{e}\n").as_bytes());
                        if *once {
                            return 1;
                        }
                        continue;
                    }
                };
                if let Some(mut stdin_pipe) = child.stdin.take() {
                    let _ = stdin_pipe.write_all(&job.input).await;
                    let _ = stdin_pipe.shutdown().await;
                }
                let output = match child.wait_with_output().await {
                    Ok(o) => o,
                    Err(e) => {
                        let _ = call(ctl, CtlRequest::JobFail {
                            job_id: job.id.clone(),
                            worker: worker.clone(),
                            code: "worker_failed".into(),
                            message: e.to_string(),
                            retryable: true,
                        })
                        .await;
                        sink.err(format!("等待 worker 命令失败：{e}\n").as_bytes());
                        if *once {
                            return 1;
                        }
                        continue;
                    }
                };
                if output.status.success() {
                    match call(ctl, CtlRequest::JobComplete { job_id: job.id.clone(), worker: worker.clone(), result: output.stdout }).await {
                        Ok(CtlResponse::Job(done)) => sink.out(format!("完成任务 {}\n", done.id).as_bytes()),
                        Ok(CtlResponse::Error(e)) => sink.err(format!("提交结果失败：{}\n", wire_err_text(&e)).as_bytes()),
                        _ => {}
                    }
                } else {
                    let code = output.status.code().map_or_else(|| "killed".to_string(), |c| format!("exit_{c}"));
                    let message = String::from_utf8_lossy(&output.stderr).trim().chars().take(500).collect::<String>();
                    let message = if message.is_empty() { format!("worker 命令退出码 {code}") } else { message };
                    let _ = call(ctl, CtlRequest::JobFail {
                        job_id: job.id.clone(),
                        worker: worker.clone(),
                        code,
                        message,
                        retryable: false,
                    })
                    .await;
                    sink.err(format!("任务 {} 失败\n", job.id).as_bytes());
                }
                if *once {
                    return 0;
                }
            }
        }
    }
}
