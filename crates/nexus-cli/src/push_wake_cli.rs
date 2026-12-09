//! 审批与询问的推送唤醒（R136）的命令行。
//!
//! - 手机（审批设备）：`nexus push enable <推送地址>`、`nexus push disable`、`nexus push status`。
//!   Android 上由 App 拿到 UnifiedPush 推送地址后经同一条本机控制通道调用；
//! - 推送到达：`nexus push wake <内容>`（Android 上是 App 收到 UnifiedPush 消息；测试里由命令行扮演）。
//!
//! 目标设备一侧不需要命令：审批设备登记后，审批单和问题出现时自动发推送；`nexus push status` 与 `nexus doctor` 显示状态。

use crate::{call, fail, fail_wire, Ctl, Sink, EXIT_DAEMON_UNREACHABLE, JSON_SCHEMA};
use clap::Subcommand;
use nexus_wire::{CtlRequest, CtlResponse, PushStatus};
use serde_json::{json, Value};

/// 官方推送中继没有部署：所有说明里都这样写，不宣称线上可用。
pub const OFFICIAL_RELAY_TEXT: &str = "官方推送中继未部署，线上默认不可用；请用自建的 UnifiedPush 服务器（例如 ntfy）";

#[derive(Subcommand, Debug)]
pub enum PushCmd {
    /// 本机的推送唤醒状态：本机（手机）在各设备上的登记，以及在本机登记了推送的审批设备和最近一次推送的结果
    Status {
        #[arg(long)]
        json: bool,
    },
    /// 打开推送唤醒：把 UnifiedPush 推送地址（https）登记到名册里本机是其审批设备的设备上
    ///
    /// 每台设备各得到一个随机唤醒句柄；推送只带这个句柄，内容在手机被唤醒后经 Nexus 通道取回。
    /// Android 上由 App 完成（「安全设置 → 推送唤醒」），这里供桌面审批设备和测试使用。
    Enable {
        /// UnifiedPush 推送地址（例如自建 ntfy 的 https://ntfy.example.org/up…）
        endpoint: String,
        #[arg(long)]
        json: bool,
    },
    /// 关闭推送唤醒：作废本机发出的全部句柄，并通知各设备删除登记
    Disable {
        #[arg(long)]
        json: bool,
    },
    /// 推送到达：核对收到的内容是不是本机发出的有效唤醒句柄（Android App 收到推送时调用）
    Wake {
        /// 推送的内容
        message: String,
        #[arg(long)]
        json: bool,
    },
}

pub fn status_value(s: &PushStatus) -> Value {
    json!({
        "schema": JSON_SCHEMA,
        "channel": "unifiedpush",
        "enabled": s.enabled,
        "endpoint_host": s.endpoint_host,
        "nodes": s.nodes.iter().map(|n| json!({ "node": n.node, "registered": n.registered, "error": n.error })).collect::<Vec<_>>(),
        "last_wake_ms": s.last_wake.map(|t| t.0),
        "targets": s.targets.iter().map(|t| json!({
            "device": t.device,
            "endpoint_host": t.endpoint_host,
            "registered_at_ms": t.registered_at.0,
            "last": t.last.as_ref().map(|l| json!({ "at_ms": l.at.0, "ok": l.ok, "detail": l.detail })),
        })).collect::<Vec<_>>(),
        "approvers_without_push": s.approvers_without_push,
        "official_relay_deployed": s.official_relay_deployed,
    })
}

pub fn status_text(s: &PushStatus) -> String {
    let mut out = String::new();
    if s.enabled {
        out.push_str(&format!("本机推送唤醒：已打开（UnifiedPush，推送中继 {}）\n", s.endpoint_host.as_deref().unwrap_or("?")));
        for n in &s.nodes {
            match &n.error {
                None => out.push_str(&format!("  {}：已登记\n", n.node)),
                Some(e) => out.push_str(&format!("  {}：未登记（{e}）\n", n.node)),
            }
        }
    } else {
        out.push_str("本机推送唤醒：未打开\n");
    }
    if s.targets.is_empty() {
        out.push_str("没有审批设备在本机登记推送\n");
    }
    for t in &s.targets {
        let last = match &t.last {
            None => "还没有发过".to_string(),
            Some(l) => format!("{}：{}", if l.ok { "最近一次成功" } else { "最近一次失败" }, l.detail),
        };
        out.push_str(&format!("审批设备 {}（推送中继 {}）：{last}\n", t.device, t.endpoint_host));
    }
    if !s.approvers_without_push.is_empty() {
        out.push_str(&format!("没有登记推送的审批设备：{}（它们只在 App 运行时收到审批单）\n", s.approvers_without_push.join(", ")));
    }
    if !s.official_relay_deployed {
        out.push_str(OFFICIAL_RELAY_TEXT);
        out.push('\n');
    }
    out
}

async fn request<C: Ctl, K: Sink>(ctl: &C, sink: &mut K, req: CtlRequest) -> Result<CtlResponse, i32> {
    match call(ctl, req).await {
        Ok(CtlResponse::Error(e)) => Err(fail_wire(sink, &e)),
        Ok(r) => Ok(r),
        Err(e) => Err(fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &format!("连不上本机的常驻程序（{e}），请先运行 nexus daemon"))),
    }
}

fn unexpected<K: Sink>(sink: &mut K, r: &CtlResponse) -> i32 {
    fail(sink, crate::EXIT_INTERNAL, "internal", &format!("常驻程序的回应无法理解：{r:?}"))
}

pub(crate) async fn run<C: Ctl, K: Sink>(cmd: &PushCmd, ctl: &C, sink: &mut K) -> i32 {
    match run_inner(cmd, ctl, sink).await {
        Ok(code) | Err(code) => code,
    }
}

async fn run_inner<C: Ctl, K: Sink>(cmd: &PushCmd, ctl: &C, sink: &mut K) -> Result<i32, i32> {
    let (req, json) = match cmd {
        PushCmd::Status { json } => (CtlRequest::PushStatus, *json),
        PushCmd::Enable { endpoint, json } => (CtlRequest::PushSet { endpoint: Some(endpoint.clone()) }, *json),
        PushCmd::Disable { json } => (CtlRequest::PushSet { endpoint: None }, *json),
        PushCmd::Wake { message, json } => {
            let r = request(ctl, sink, CtlRequest::PushWake { message: message.clone() }).await?;
            let CtlResponse::PushWoken { known, node } = r else { return Err(unexpected(sink, &r)) };
            let text = if *json {
                format!("{}\n", json!({ "schema": JSON_SCHEMA, "known": known, "node": node }))
            } else if known {
                format!("唤醒来自 {}：去取待办\n", node.unwrap_or_default())
            } else {
                "不认识这个唤醒句柄（旧句柄或不是本机发出的），已忽略\n".to_string()
            };
            sink.out(text.as_bytes());
            return Ok(0);
        }
    };
    let r = request(ctl, sink, req).await?;
    let CtlResponse::PushStatus(s) = r else { return Err(unexpected(sink, &r)) };
    let text = if json { format!("{}\n", status_value(&s)) } else { status_text(&s) };
    sink.out(text.as_bytes());
    Ok(0)
}
