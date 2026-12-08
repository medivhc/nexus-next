//! 恢复码门限分片的命令（R162）：分发、就位状态、持片设备放片确认、收集恢复。
//! 功能点见 docs/feature-points/recovery-shares.md。

use crate::{
    call, fail, fail_wire, local_time, Ctl, Sink, EXIT_DAEMON_UNREACHABLE, EXIT_INTERNAL, EXIT_TIMED_OUT, JSON_SCHEMA,
};
use clap::Subcommand;
use nexus_wire::recovery_shares::{
    RecoverFromSharesReport, RecoverySharesStatus, ShareCollection, ShareDistribution, ShareRecovered, ShareRequestInfo,
};
use nexus_wire::{CtlRequest, CtlResponse, WireError};
use serde_json::{json, Value};

const DAEMON_HINT: &str = "，请先运行 nexus daemon";

#[derive(Subcommand, Debug)]
pub enum SharesCmd {
    /// 在管理设备上把恢复秘密做门限分片，分给指定的其他设备（每片只对接收设备加密）。
    ///
    /// 管理设备失联时，在任一还在的设备上 `nexus recover --from-shares`，凑齐阈值片数（每片要持片设备主人确认）即可接管。
    /// 重新运行会生成新的一组分片并替换旧的。
    Create {
        /// 还原需要的片数（至少 2）
        #[arg(long, default_value_t = 2)]
        threshold: u8,
        /// 持片设备，逗号分隔（不能包含管理设备自己）
        #[arg(long, value_delimiter = ',', required = true, value_name = "设备,设备,…")]
        to: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// 本机的分片状态：管理设备上是已确认放置的片数，持片设备上是本机持有的一片与待确认的请求
    Status {
        #[arg(long)]
        json: bool,
    },
    /// 持片设备：列出别的设备发来的放片请求
    Requests {
        #[arg(long)]
        json: bool,
    },
    /// 持片设备：确认放片。请先带外核实（电话、当面）管理设备确实失联、请求确实是本人发起的
    Release {
        /// 请求编号（`nexus recovery shares requests` 里的 id）
        id: String,
        #[arg(long)]
        json: bool,
    },
    /// 持片设备：拒绝放片
    Deny {
        /// 请求编号
        id: String,
        #[arg(long)]
        json: bool,
    },
}

fn daemon_unreachable<K: Sink>(sink: &mut K, e: std::io::Error) -> i32 {
    fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &format!("连不上本机的常驻程序（{e}）{DAEMON_HINT}"))
}

pub(crate) async fn run_shares<C: Ctl, K: Sink>(cmd: &SharesCmd, ctl: &C, sink: &mut K) -> i32 {
    let (req, json) = match cmd {
        SharesCmd::Create { threshold, to, json } => (CtlRequest::RecoverySharesCreate { threshold: *threshold, to: to.clone() }, *json),
        SharesCmd::Status { json } => (CtlRequest::RecoverySharesStatus, *json),
        SharesCmd::Requests { json } => (CtlRequest::RecoverySharesRequests, *json),
        SharesCmd::Release { id, json } => (CtlRequest::RecoverySharesDecide { id: id.clone(), release: true }, *json),
        SharesCmd::Deny { id, json } => (CtlRequest::RecoverySharesDecide { id: id.clone(), release: false }, *json),
    };
    let out = match call(ctl, req).await {
        Err(e) => return daemon_unreachable(sink, e),
        Ok(CtlResponse::Error(e)) => return fail_wire(sink, &e),
        Ok(CtlResponse::RecoverySharesCreated(r)) => {
            let d = &r.distribution;
            let failed: Vec<Value> = r.failed.iter().map(|(n, why)| json!({ "device": n, "reason": why })).collect();
            if json {
                let mut v = distribution_json(d);
                v["schema"] = json!(JSON_SCHEMA);
                v["failed"] = json!(failed);
                v["old_not_dropped"] = json!(r.old_not_dropped);
                format!("{v}\n")
            } else {
                let mut s = format!(
                    "已分发恢复分片：已确认放置 {}/{} 片，还原需要 {} 片。\n",
                    d.placed(),
                    d.holders.len(),
                    d.threshold
                );
                for (n, why) in &r.failed {
                    s.push_str(&format!("  没有放到 {n}：{why}\n"));
                }
                if !r.old_not_dropped.is_empty() {
                    s.push_str(&format!(
                        "  旧分片没能从 {} 上删除（离线？）；要彻底作废旧分片请运行 `nexus rotate-root` 后重新分发。\n",
                        r.old_not_dropped.join("、")
                    ));
                }
                if let Some(next) = next_step(d) {
                    s.push_str(&format!("  下一步：{next}\n"));
                }
                s
            }
        }
        Ok(CtlResponse::RecoverySharesStatus(st)) => {
            if json {
                let mut v = json!({ "schema": JSON_SCHEMA });
                apply_status_json(&mut v, &st);
                format!("{v}\n")
            } else {
                let t = status_text(&st);
                if t.is_empty() { "本机不是管理设备，也没有持有恢复分片。\n".into() } else { t.replace("\n  ", "\n").trim_start().to_string() }
            }
        }
        Ok(CtlResponse::RecoveryShareRequests(list)) => {
            if json {
                format!("{}\n", json!({ "schema": JSON_SCHEMA, "requests": requests_json(&list) }))
            } else if list.is_empty() {
                "没有放片请求。\n".into()
            } else {
                let mut s = String::new();
                for r in &list {
                    let state = match r.state.as_str() {
                        "pending" => "待确认",
                        "released" => "已放片",
                        _ => "已拒绝",
                    };
                    s.push_str(&format!("{}  {}  {}  {}\n", r.id, r.requester, local_time(r.requested_at.0), state));
                }
                s.push_str("确认放片：nexus recovery shares release <id>；拒绝：nexus recovery shares deny <id>。放片前请带外核实请求确实是本人发起的。\n");
                s
            }
        }
        Ok(_) => return fail(sink, EXIT_INTERNAL, "internal", "常驻程序的回应无法理解"),
    };
    sink.out(out.as_bytes());
    0
}

fn requests_json(list: &[ShareRequestInfo]) -> Vec<Value> {
    list.iter()
        .map(|r| json!({ "id": r.id, "requester": r.requester, "requested_at_ms": r.requested_at.0, "state": r.state.as_str() }))
        .collect()
}

fn reshare_command(threshold: u8, holders: &[String]) -> String {
    if holders.len() >= 2 {
        let k = threshold.min(holders.len() as u8).max(2);
        format!("nexus recovery shares create --threshold {k} --to {}", holders.join(","))
    } else {
        "nexus recovery shares create --threshold 2 --to <设备>,<设备>,<设备>".to_string()
    }
}

pub(crate) fn next_step(d: &ShareDistribution) -> Option<String> {
    let names: Vec<String> = d.holders.iter().map(|h| h.name.clone()).collect();
    let cmd = reshare_command(d.threshold, &names);
    if d.stale {
        Some(format!("根密钥已轮换，这组分片已全部失效：重新分发 `{cmd}`"))
    } else if d.placed() < d.threshold {
        Some(format!("已放置的分片不够还原：等离线的持片设备上线后重新运行 `{cmd}`"))
    } else if usize::from(d.placed()) < d.holders.len() {
        Some(format!("还有持片设备没有放置：它们上线后可以重新运行 `{cmd}`"))
    } else {
        None
    }
}

fn distribution_json(d: &ShareDistribution) -> Value {
    json!({
        "distributed": true,
        "set_id": d.set_id,
        "threshold": d.threshold,
        "total": d.holders.len(),
        "placed": d.placed(),
        "holders": d.holders.iter().map(|h| json!({ "name": h.name, "placed": h.placed })).collect::<Vec<_>>(),
        "created_at_ms": d.created_at.0,
        "stale": d.stale,
        "next_step": next_step(d),
    })
}

const NOT_DISTRIBUTED: &str = "可选：`nexus recovery shares create --threshold 2 --to <设备>,<设备>,<设备>`，管理设备失联时由持片设备凑齐 2 片接管，恢复码不必在任何一处完整存放";

/// 把分片状态写进 `nexus status --json`：管理设备 `recovery_shares`，持片设备 `recovery_share`。
pub(crate) fn apply_status_json(v: &mut Value, st: &RecoverySharesStatus) {
    if st.admin {
        v["recovery_shares"] = match &st.distribution {
            Some(d) => distribution_json(d),
            None => json!({ "distributed": false, "placed": 0, "next_step": NOT_DISTRIBUTED }),
        };
    }
    if let Some(h) = &st.held {
        v["recovery_share"] = json!({
            "set_id": h.set_id,
            "index": h.index,
            "threshold": h.threshold,
            "total": h.total,
            "received_at_ms": h.received_at.0,
            "stale": h.stale,
            "pending_requests": st.pending_requests,
        });
    }
}

/// `nexus status` 的文字行（每行以两个空格开头，没有内容时为空）。
pub(crate) fn status_text(st: &RecoverySharesStatus) -> String {
    let mut out = String::new();
    if st.admin {
        match &st.distribution {
            Some(d) => {
                let stale = if d.stale { "（根已轮换，已全部失效）" } else { "" };
                out.push_str(&format!(
                    "  恢复分片：已确认放置 {}/{} 片（还原需要 {} 片）{stale}\n",
                    d.placed(),
                    d.holders.len(),
                    d.threshold
                ));
                let missing: Vec<&str> = d.holders.iter().filter(|h| !h.placed).map(|h| h.name.as_str()).collect();
                if !missing.is_empty() {
                    out.push_str(&format!("    未放置：{}\n", missing.join("、")));
                }
                if let Some(next) = next_step(d) {
                    out.push_str(&format!("    下一步：{next}\n"));
                }
            }
            None => out.push_str(&format!("  恢复分片：未分发（{NOT_DISTRIBUTED}）\n")),
        }
    }
    if let Some(h) = &st.held {
        let stale = if h.stale { "，已因根轮换失效" } else { "" };
        out.push_str(&format!("  恢复分片：本机持有第 {} 片（共 {} 片，还原需要 {} 片{stale}）\n", h.index, h.total, h.threshold));
        if st.pending_requests > 0 {
            out.push_str(&format!(
                "    有 {} 个放片请求等你确认：nexus recovery shares requests（放片前请带外核实）\n",
                st.pending_requests
            ));
        }
    }
    out
}

/// 一轮或多轮收集的结局。
pub(crate) enum Collected {
    Done(Box<ShareRecovered>),
    Pending(ShareCollection),
    Failed(WireError),
    Daemon(std::io::Error),
}

/// 收集分片：`wait` 秒内每 2 秒再问一次，直到收齐、失败或超时。
pub(crate) async fn collect<C: Ctl>(ctl: &C, wait: Option<u64>) -> Collected {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(wait.unwrap_or(0));
    loop {
        match call(ctl, CtlRequest::RecoverFromShares).await {
            Err(e) => return Collected::Daemon(e),
            Ok(CtlResponse::Error(e)) => return Collected::Failed(e),
            Ok(CtlResponse::RecoverFromShares(RecoverFromSharesReport::Recovered(r))) => return Collected::Done(r),
            Ok(CtlResponse::RecoverFromShares(RecoverFromSharesReport::Collecting(c))) => {
                if tokio::time::Instant::now() >= deadline {
                    return Collected::Pending(c);
                }
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            Ok(_) => return Collected::Failed(WireError::new(nexus_wire::ErrorCode::Internal, "常驻程序的回应无法理解")),
        }
    }
}

/// 还没收齐：退出码 124，错误里列出进度。
pub(crate) fn fail_pending<K: Sink>(sink: &mut K, c: &ShareCollection) -> i32 {
    let got = c.collected.len();
    let need = c.threshold.map(|k| k.to_string()).unwrap_or_else(|| "?".into());
    let mut msg = format!("还没收齐恢复分片：已收到 {got}/{need} 片");
    if !c.waiting.is_empty() {
        msg.push_str(&format!("；等待 {} 的主人在那台设备上确认（nexus recovery shares release <id>）", c.waiting.join("、")));
    }
    if !c.denied.is_empty() {
        msg.push_str(&format!("；{} 拒绝了", c.denied.join("、")));
    }
    if !c.unreachable.is_empty() {
        msg.push_str(&format!("；{} 不在线", c.unreachable.join("、")));
    }
    msg.push_str("。稍后再运行一次（或加 --wait <秒>）继续收集；本机还没有任何改动");
    let line = json!({
        "error": "recovery_shares_pending",
        "message": msg,
        "threshold": c.threshold,
        "collected": c.collected,
        "waiting": c.waiting,
        "denied": c.denied,
        "stale": c.stale,
        "unreachable": c.unreachable,
    });
    sink.err(format!("{line}\n").as_bytes());
    EXIT_TIMED_OUT
}

pub(crate) fn fail_collected<K: Sink>(sink: &mut K, c: Collected) -> i32 {
    match c {
        Collected::Pending(c) => fail_pending(sink, &c),
        Collected::Failed(e) => fail_wire(sink, &e),
        Collected::Daemon(e) => daemon_unreachable(sink, e),
        Collected::Done(_) => 0,
    }
}

/// 接管完成后的说明（新恢复码另外显示）。
pub(crate) fn recovered_text(r: &ShareRecovered) -> String {
    format!(
        "已用恢复分片接管：本机 {} 现在是管理设备（名册已推送到 {} 台设备）。\n\
         为作废已放出的旧分片，已同时轮换网络根密钥。之后请重新分发：{}\n\n",
        r.membership.name,
        r.membership.pushed,
        reshare_command(r.threshold, &r.previous_holders)
    )
}

pub(crate) fn recovered_json(r: &ShareRecovered) -> Value {
    json!({
        "schema": JSON_SCHEMA,
        "recovered_from_shares": true,
        "name": r.membership.name,
        "node_id": r.membership.node_id.to_string(),
        "roster_version": r.rotated.roster_version,
        "pushed": r.rotated.pushed,
        "unreachable": r.rotated.unreachable,
        "new_root": nexus_core_proto::NodeId(r.rotated.new_root.0).to_string(),
        "recovery_code": r.rotated.recovery_code,
        "recovery_check": "skipped",
        "reshare": reshare_command(r.threshold, &r.previous_holders),
    })
}

/// 非交互的 `nexus recover --from-shares --skip-recovery-check`。
pub(crate) async fn run_recover<C: Ctl, K: Sink>(wait: Option<u64>, json: bool, ctl: &C, sink: &mut K) -> i32 {
    match collect(ctl, wait).await {
        Collected::Done(r) => {
            let _ = call(ctl, CtlRequest::RecoveryAck { code: None }).await;
            let out = if json {
                format!("{}\n", recovered_json(&r))
            } else {
                format!(
                    "{}{}\n已按 --skip-recovery-check 跳过抄写校验；保存好之后可以用 `nexus recovery confirm` 补做确认。\n",
                    recovered_text(&r),
                    crate::rotate_code_text(&r.rotated)
                )
            };
            sink.out(out.as_bytes());
            0
        }
        other => fail_collected(sink, other),
    }
}
