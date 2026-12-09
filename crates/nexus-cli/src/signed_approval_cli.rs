//! 硬件签名审批（R137）与 Vault 签名释放（R138）的命令行。
//!
//! 真正的签名审批设备是手机：密钥在 Android Keystore 里、每次使用都要强生物识别。命令行只能
//! - 查看本机登记的签名审批设备、移除登记、打开“允许软件密钥（仅测试）”；
//! - 用**软件密钥**扮演手机（`--sign-key`）：只用于测试和开发，目标设备默认不接受软件密钥登记。

use crate::{call, fail, fail_wire, parse_ttl, Ctl, Sink, EXIT_DAEMON_UNREACHABLE, EXIT_INTERNAL, EXIT_INVALID_INPUT, EXIT_USAGE};
use clap::Subcommand;
use nexus_core_proto::approval::Decision;
use nexus_core_proto::signed_approval::{soft::SoftSigner, SignerEnrollment, SignerKind};
use nexus_core_proto::vault::ReleasePolicy;
use nexus_wire::{ApprovalInfoV2, CtlRequest, CtlResponse, SignerEnrollResult, SignerInfo, VaultEntryInfoV2};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

#[derive(Subcommand, Debug)]
pub enum SignerCmd {
    /// 列出登记在本机的签名审批设备（需本人签名的审批单只接受它们的签名裁决）
    Ls {
        #[arg(long)]
        json: bool,
    },
    /// 在本机移除一台设备的签名审批登记
    Rm {
        device: String,
        #[arg(long)]
        json: bool,
    },
    /// 本机是否接受软件密钥登记（仅测试，默认 off；关掉时已登记的软件密钥一并移除）
    AllowSoftware {
        #[arg(value_parser = ["on", "off"])]
        state: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 仅测试：用软件密钥把本机登记为签名审批设备（真实的签名审批设备是手机，在 App 里登记）
    Enroll {
        /// 32 字节私钥种子的十六进制文本文件
        #[arg(long = "soft-key", value_name = "文件")]
        soft_key: PathBuf,
        /// 只登记到这些设备（可重复）；不给时问遍名册里的设备
        #[arg(long = "node", value_name = "设备")]
        nodes: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// 取消本机在各设备上的签名审批登记
    Unenroll {
        #[arg(long = "node", value_name = "设备")]
        nodes: Vec<String>,
        #[arg(long)]
        json: bool,
    },
}

fn read_soft_key(path: &Path) -> Result<SoftSigner, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("读不了软件密钥文件 {}：{e}", path.display()))?;
    let bytes = nexus_wire::hex_decode(text.trim()).ok_or_else(|| "软件密钥文件应是 64 个十六进制字符".to_string())?;
    let seed: [u8; 32] = bytes.try_into().map_err(|_| "软件密钥文件应是 64 个十六进制字符".to_string())?;
    SoftSigner::try_new(seed).ok_or_else(|| "软件密钥不是合法的 P-256 私钥".to_string())
}

async fn request<C: Ctl, K: Sink>(ctl: &C, sink: &mut K, req: CtlRequest) -> Result<CtlResponse, i32> {
    match call(ctl, req).await {
        Ok(CtlResponse::Error(e)) => Err(fail_wire(sink, &e)),
        Ok(r) => Ok(r),
        Err(e) => Err(fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &format!("连不上本机的常驻程序（{e}），请先运行 nexus daemon"))),
    }
}

pub(crate) async fn run_signer<C: Ctl, K: Sink>(cmd: &SignerCmd, ctl: &C, sink: &mut K) -> i32 {
    let (req, json) = match cmd {
        SignerCmd::Ls { json } => (CtlRequest::SignerList, *json),
        SignerCmd::Rm { device, json } => (CtlRequest::SignerRemove { device: device.clone() }, *json),
        SignerCmd::AllowSoftware { state, json } => (CtlRequest::SignerAllowSoftware { on: state.as_deref().map(|s| s == "on") }, *json),
        SignerCmd::Enroll { soft_key, nodes, json } => {
            let signer = match read_soft_key(soft_key) {
                Ok(s) => s,
                Err(m) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &m),
            };
            let enrollment = SignerEnrollment {
                key: signer.public(),
                kind: SignerKind::Software,
                strong_biometric: true,
                invalidated_by_enrollment: true,
                label: "软件密钥（命令行测试）".into(),
            };
            (CtlRequest::SignerEnroll { enrollment, nodes: nodes.clone() }, *json)
        }
        SignerCmd::Unenroll { nodes, json } => (CtlRequest::SignerUnenroll { nodes: nodes.clone() }, *json),
    };
    let resp = match request(ctl, sink, req).await {
        Ok(r) => r,
        Err(code) => return code,
    };
    match resp {
        CtlResponse::Signers { signers, allow_software } => {
            sink.out(signers_text(&signers, allow_software, json).as_bytes());
            0
        }
        CtlResponse::SignerEnrolled(results) => {
            sink.out(enroll_text(&results, json).as_bytes());
            // 一台都没登记成功时按第一个错误退出。
            match results.iter().find_map(|r| r.error.as_ref()) {
                Some(e) if results.iter().all(|r| r.error.is_some()) => fail_wire(sink, e),
                _ => 0,
            }
        }
        _ => fail(sink, EXIT_INTERNAL, "internal", "常驻程序的回应无法理解"),
    }
}

fn signers_text(signers: &[SignerInfo], allow_software: bool, json: bool) -> String {
    if json {
        let list: Vec<Value> = signers
            .iter()
            .map(|s| json!({ "device": s.device, "kind": s.kind.code(), "kind_text": s.kind.text(), "label": s.label, "enrolled_at_ms": s.enrolled_at.0 }))
            .collect();
        return format!("{}\n", json!({ "signers": list, "allow_software": allow_software }));
    }
    let mut out = String::new();
    if signers.is_empty() {
        out.push_str("本机还没有签名审批设备：在手机 Nexus 的「安全与凭据 → 签名审批」里登记\n");
    }
    for s in signers {
        out.push_str(&format!("{}  {}  {}\n", s.device, s.kind.text(), crate::local_time(s.enrolled_at.0)));
    }
    if allow_software {
        out.push_str("注意：本机接受软件密钥登记（仅测试）\n");
    }
    out
}

fn enroll_text(results: &[SignerEnrollResult], json: bool) -> String {
    if json {
        let list: Vec<Value> = results
            .iter()
            .map(|r| json!({ "node": r.node, "ok": r.error.is_none(), "error": r.error.as_ref().map(|e| e.message.clone()) }))
            .collect();
        return format!("{}\n", json!({ "results": list }));
    }
    results
        .iter()
        .map(|r| match &r.error {
            None => format!("{}：完成\n", r.node),
            Some(e) => format!("{}：没有完成（{}）\n", r.node, e.message),
        })
        .collect()
}

/// `nexus approval approve|deny --sign-key`：仅测试，用软件密钥扮演手机签名并提交。
pub(crate) async fn decide_signed<C: Ctl, K: Sink>(
    ctl: &C,
    sink: &mut K,
    node: Option<&str>,
    id: &str,
    decision: Decision,
    key: &Path,
    json: bool,
) -> i32 {
    let signer = match read_soft_key(key) {
        Ok(s) => s,
        Err(m) => return fail(sink, EXIT_INVALID_INPUT, "invalid_input", &m),
    };
    let prepared = match request(ctl, sink, CtlRequest::ApprovalSignPrepare { node: node.map(str::to_string), id: id.to_string(), decision }).await {
        Ok(r) => r,
        Err(code) => return code,
    };
    let CtlResponse::ApprovalSignPayload { node, decision, signed_at, not_after, message, .. } = prepared else {
        return fail(sink, EXIT_INTERNAL, "internal", "常驻程序的回应无法理解");
    };
    let signature = signer.sign(&message);
    let req = CtlRequest::ApprovalDecideSigned { node, id: id.to_string(), decision, signed_at, not_after, signature };
    match request(ctl, sink, req).await {
        Ok(CtlResponse::ApprovalDecided { node, id, outcome }) => {
            let text = if json {
                let until = match &outcome {
                    nexus_core_proto::approval::Resolution::ApprovedTtl { until } => Some(until.0),
                    _ => None,
                };
                format!("{}\n", json!({ "node": node, "id": id, "outcome": outcome.kind(), "until_ms": until, "signed": true }))
            } else {
                format!("已用签名裁决 {node} 上的审批单 {id}（{}）\n", outcome.kind())
            };
            sink.out(text.as_bytes());
            0
        }
        Ok(_) => fail(sink, EXIT_INTERNAL, "internal", "常驻程序的回应无法理解"),
        Err(code) => code,
    }
}

pub(crate) fn approvals_v2_json(list: &[ApprovalInfoV2], unreachable: &[String]) -> String {
    let approvals: Vec<Value> = list
        .iter()
        .map(|v| {
            let a = &v.info;
            json!({
                "id": a.id,
                "node": a.node,
                "agent": a.agent_label,
                "agent_id": nexus_core_proto::NodeId(a.agent_id.0).to_string(),
                "via": a.via,
                "capability": a.capability,
                "resource": a.resource,
                "detail": a.detail,
                "reason": a.reason,
                "created_at_ms": a.created_at.0,
                "deadline_ms": a.deadline.0,
                "signature_required": v.signature.is_some(),
                "max_ttl_ms": v.signature.as_ref().map(|s| s.max_ttl_ms),
            })
        })
        .collect();
    format!("{}\n", json!({ "schema": crate::JSON_SCHEMA, "approvals": approvals, "unreachable": unreachable }))
}

pub(crate) fn approvals_v2_text(list: &[ApprovalInfoV2], unreachable: &[String]) -> String {
    let mut out = String::new();
    if list.is_empty() {
        out.push_str("没有等待裁决的审批单\n");
    }
    for v in list {
        let a = &v.info;
        let sign = match &v.signature {
            None => String::new(),
            Some(s) => format!(
                "    需本人签名：只能在登记的签名审批设备（手机）上用强生物识别放行{}\n",
                if s.max_ttl_ms == 0 { "，只能单次放行".to_string() } else { format!("，限时放行最长 {} 分钟", s.max_ttl_ms / 60_000) }
            ),
        };
        out.push_str(&format!(
            "{}  {}  agent {}（经由 {}）  {} {}\n    操作：{}\n    理由：{}\n    截止：{}\n{sign}",
            a.id,
            a.node,
            a.agent_label,
            a.via,
            a.capability,
            a.resource,
            a.detail,
            a.reason.as_deref().unwrap_or("未说明原因"),
            crate::local_time(a.deadline.0),
        ));
    }
    if !unreachable.is_empty() {
        out.push_str(&format!("没能问到：{}\n", unreachable.join("、")));
    }
    out
}

pub(crate) fn vault_list_v2_text(list: &[VaultEntryInfoV2], json: bool) -> String {
    if json {
        let entries: Vec<Value> = list
            .iter()
            .map(|v| {
                json!({
                    "name": v.info.name,
                    "version": v.info.version,
                    "updated_at_ms": v.info.updated_at.0,
                    "devices": v.info.devices,
                    "signed_release": v.policy.signed,
                    "max_ttl_ms": v.policy.max_ttl_ms,
                })
            })
            .collect();
        return format!("{}\n", json!({ "entries": entries }));
    }
    if list.is_empty() {
        return "没有 Vault 条目。\n".into();
    }
    list.iter()
        .map(|v| {
            let sign = if v.policy.signed { "  需本人签名释放" } else { "" };
            format!("{}  v{}  {}{sign}\n", v.info.name, v.info.version, v.info.devices.join(","))
        })
        .collect()
}

/// 解析 `--max-ttl`：`0`/`once` 为只能单次放行。
pub(crate) fn parse_max_ttl(text: Option<&str>) -> Result<u64, String> {
    match text {
        None | Some("0") | Some("once") => Ok(0),
        Some(t) => parse_ttl(t).ok_or_else(|| format!("--max-ttl 的格式应为 数字加单位（s、m、h），例如 10m，或 once：{t}")),
    }
}

/// `nexus vault policy <条目> --signed on|off [--max-ttl 10m]`（R138，管理设备）。
pub(crate) async fn vault_policy<C: Ctl, K: Sink>(
    ctl: &C,
    sink: &mut K,
    name: &str,
    signed: &str,
    max_ttl: Option<&str>,
    json: bool,
) -> i32 {
    let signed = signed == "on";
    let max_ttl_ms = match parse_max_ttl(max_ttl) {
        Ok(v) => v,
        Err(m) => return fail(sink, EXIT_USAGE, "usage", &m),
    };
    let policy = ReleasePolicy { signed, max_ttl_ms };
    if let Err(m) = policy.validate() {
        return fail(sink, EXIT_INVALID_INPUT, "invalid_input", m);
    }
    let list = match request(ctl, sink, CtlRequest::VaultListV2).await {
        Ok(CtlResponse::VaultListV2(list)) => list,
        Ok(_) => return fail(sink, EXIT_INTERNAL, "internal", "常驻程序的回应无法理解"),
        Err(code) => return code,
    };
    // 列表里看不到（不存在，或 agent 凭据看不到）时也交给常驻程序判定：agent 一律 105，不存在为 109。
    let version = list.iter().find(|v| v.info.name == name).map_or(0, |v| v.info.version);
    match request(ctl, sink, CtlRequest::VaultPolicySet { name: name.to_string(), policy, version }).await {
        Ok(CtlResponse::VaultPut(info)) => {
            let text = if json {
                format!("{}\n", json!({ "name": info.name, "version": info.version, "devices": info.devices, "signed_release": signed, "max_ttl_ms": max_ttl_ms }))
            } else if signed {
                format!(
                    "{} 已标为需本人签名释放（版本 {}）：agent 每次读取都要在登记的手机上签名放行，{}；不支持签名审批的旧版本设备不再持有这条秘密\n",
                    info.name,
                    info.version,
                    if max_ttl_ms == 0 { "只能单次放行".to_string() } else { format!("限时放行最长 {} 分钟", max_ttl_ms / 60_000) }
                )
            } else {
                format!("{} 不再需要本人签名释放（版本 {}）\n", info.name, info.version)
            };
            sink.out(text.as_bytes());
            0
        }
        Ok(_) => fail(sink, EXIT_INTERNAL, "internal", "常驻程序的回应无法理解"),
        Err(code) => code,
    }
}
