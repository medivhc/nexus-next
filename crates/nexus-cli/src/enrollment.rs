//! 设备审批入网与发现服务 CLI 子命令定义、控制调用与输出格式化（R122、R123）。

use crate::{call, doc, fail, fail_wire, local_time, Ctl, Sink, EXIT_DAEMON_UNREACHABLE, EXIT_INTERNAL, EXIT_INVALID_INPUT, JSON_SCHEMA};
use clap::Subcommand;
use nexus_core_proto::enrollment::{
    EnrollmentAuditAction, EnrollmentAuditEntry, EnrollmentRecord, EnrollmentStatus,
};
use nexus_core_proto::NodeId;
use nexus_wire::{
    CtlRequest, CtlResponse, DiscoveryConfigReport, EnrollmentDecisionReport,
    EnrollmentInviteReport, EnrollmentListReport, EnrollmentRequestReport,
};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

#[derive(Subcommand, Debug)]
pub enum EnrollCmd {
    /// 管理普通设备入网的审批员（仅管理设备）。
    Approver { #[command(subcommand)] cmd: EnrollApproverCmd },
    /// 生成私有网络入网邀请（nxi1-...，只能在管理设备上执行）
    Invite {
        /// 邀请有效期（秒），默认 86400（24 小时）
        #[arg(long, value_name = "秒")]
        ttl: Option<u64>,
        /// 发现服务基地址（如 http://127.0.0.1:8080 或 https://discovery.example.com）
        #[arg(long, value_name = "地址")]
        discovery: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 凭邀请向发现服务提交 PoP 签名入网申请（等待管理员核对 SAS 后批准）
    Request {
        /// 管理员生成的邀请码（nxi1-... 或 nexus://join?invite=...）
        invite: String,
        /// 本设备在网络中使用的名字（默认使用常驻程序配置名）
        #[arg(long, value_name = "设备名")]
        name: Option<String>,
        /// 平台标识（如 linux、android、windows、macos）
        #[arg(long, value_name = "平台")]
        platform: Option<String>,
        /// 覆盖邀请中的发现服务地址（使用自定义或自建发现服务）
        #[arg(long, value_name = "地址")]
        discovery: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 查询本机入网申请状态；若管理员已批准，自动校验成员授权与名册并加入网络
    Status {
        /// 可选：指定要核对的 request_id（32 位十六进制）
        request_id: Option<String>,
        /// 持续轮询直到获批、拒绝、过期或超时
        #[arg(long)]
        wait: bool,
        /// 搭配 --wait 使用的最长等待时间（秒），默认 60
        #[arg(long, default_value_t = 60, value_name = "秒")]
        timeout: u64,
        #[arg(long)]
        json: bool,
    },
    /// 拉取并列出待审批与历史入网记录及审计日志（只能在管理设备上执行）
    List {
        #[arg(long)]
        json: bool,
    },
    /// 批准一条待审批的入网申请并签发设备绑定成员授权（只能在管理设备上执行）
    Approve {
        /// 入网申请的 request_id（32 位十六进制）
        request_id: String,
        /// 可选：批准时重命名该设备
        #[arg(long, value_name = "设备名")]
        name: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 拒绝一条待审批的入网申请（只能在管理设备上执行）
    Reject {
        /// 入网申请的 request_id（32 位十六进制）
        request_id: String,
        /// 可选：拒绝原因
        #[arg(long, value_name = "原因")]
        reason: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 撤销一台已入网设备的访问权限并同步更新入网记录与审计日志（只能在管理设备上执行）
    Revoke {
        /// 要撤销的设备名
        device: String,
        /// 可选：撤销原因
        #[arg(long, value_name = "原因")]
        reason: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug)]
pub enum EnrollApproverCmd {
    /// 从授权自己的在线签发管理设备读取待处理入网请求。
    Inbox { signer: String, #[arg(long)] json: bool },
    /// 批准普通设备；从标准输入读取申请设备显示的完整 XXXX-XXXX 核对码。
    Approve { signer: String, request_id: String, #[arg(long)] json: bool },
    /// 用已授权设备拒绝普通设备入网。
    Deny { signer: String, request_id: String, #[arg(long)] json: bool },
    Grant { device: String, #[arg(long, default_value_t = 604800)] ttl_secs: u64, #[arg(long)] json: bool },
    Revoke { device: String, #[arg(long)] json: bool },
    List { #[arg(long)] json: bool },
}

#[derive(Subcommand, Debug)]
pub enum DiscoveryCmd {
    /// 查看当前发现服务配置状态
    Status {
        #[arg(long)]
        json: bool,
    },
    /// 迁移网络至新的发现服务地址（不改变 network_id，不作废现有成员授权）
    Migrate {
        /// 新的发现服务基地址（http:// 或 https://）
        url: String,
        /// 可选：固定服务端 TLS 证书 SHA-256 指纹（64 位十六进制）
        #[arg(long = "pin-sha256", value_name = "SHA256")]
        pin_sha256: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 运行独立发现与入网信令服务（官方兼容 hosted 与自建 self-hosted 共用同一服务端）
    Serve {
        /// 监听地址与端口
        #[arg(long, default_value = "0.0.0.0:8080", value_name = "地址:端口")]
        listen: String,
        /// 服务模式：hosted（官方兼容模拟）或 self-hosted（用户自建）
        #[arg(long, default_value = "self-hosted", value_parser = ["hosted", "self-hosted"])]
        mode: String,
    },
}

pub fn status_label(s: EnrollmentStatus) -> &'static str {
    match s {
        EnrollmentStatus::Pending => "待审批",
        EnrollmentStatus::Approved => "已批准",
        EnrollmentStatus::Rejected => "已拒绝",
        EnrollmentStatus::Expired => "已过期",
        EnrollmentStatus::Revoked => "已撤销",
    }
}

pub fn audit_action_str(a: EnrollmentAuditAction) -> &'static str {
    match a {
        EnrollmentAuditAction::Requested => "requested",
        EnrollmentAuditAction::Approved => "approved",
        EnrollmentAuditAction::Rejected => "rejected",
        EnrollmentAuditAction::Expired => "expired",
        EnrollmentAuditAction::Revoked => "revoked",
        EnrollmentAuditAction::ProviderMigrated => "provider_migrated",
    }
}

pub fn audit_action_label(a: EnrollmentAuditAction) -> &'static str {
    match a {
        EnrollmentAuditAction::Requested => "提交申请",
        EnrollmentAuditAction::Approved => "批准入网",
        EnrollmentAuditAction::Rejected => "拒绝申请",
        EnrollmentAuditAction::Expired => "申请过期",
        EnrollmentAuditAction::Revoked => "撤销访问",
        EnrollmentAuditAction::ProviderMigrated => "发现迁移",
    }
}

pub fn record_json(r: &EnrollmentRecord) -> Value {
    json!({
        "request_id": r.request_id.to_hex(),
        "network_id": NodeId(r.network_id.0).to_string(),
        "device_id": r.device_id.to_string(),
        "fingerprint": r.fingerprint,
        "device_name": r.device_name,
        "platform": r.platform,
        "provider_url": r.provider_url,
        "challenge_sas": r.challenge_sas,
        "created_at_ms": r.created_at.0,
        "expires_at_ms": r.expires_at.0,
        "status": r.status.as_str(),
        "decided_at_ms": r.decided_at.map(|t| t.0),
        "decided_by": r.decided_by.map(|n| n.to_string()),
        "reason": r.reason,
        "grant_id": r.grant_id.map(|g| g.to_hex()),
    })
}

pub fn audit_json(a: &EnrollmentAuditEntry) -> Value {
    json!({
        "timestamp_ms": a.timestamp.0,
        "action": audit_action_str(a.action),
        "actor": a.actor.to_string(),
        "target_device": a.target_device.map(|n| n.to_string()),
        "target_name": a.target_name,
        "request_id": a.request_id.map(|r| r.to_hex()),
        "detail": a.detail,
    })
}

pub fn invite_output(r: &EnrollmentInviteReport, json_mode: bool) -> String {
    if json_mode {
        doc(json!({
            "schema": JSON_SCHEMA,
            "invite": r.invite,
            "network_id": r.network_id,
            "discovery_url": r.discovery_url,
            "expires_at_ms": r.expires_at.0,
        }))
    } else {
        let disc = r.discovery_url.as_deref().unwrap_or("未配置（申请端需用 --discovery 指定）");
        format!(
            "已生成入网邀请（有效期至 {}）：\n\n  {}\n\n网络 ID：{}\n发现服务：{disc}\n在新设备上运行：nexus enroll request {}\n",
            local_time(r.expires_at.0),
            r.invite,
            r.network_id,
            r.invite
        )
    }
}

pub fn request_output(r: &EnrollmentRequestReport, json_mode: bool) -> String {
    if json_mode {
        doc(json!({
            "schema": JSON_SCHEMA,
            "record": record_json(&r.record),
            "joined": r.joined,
            "roster_version": r.roster_version,
            "note": r.note,
        }))
    } else {
        let mut s = format!(
            "入网申请 {}（{}）\n  设备：{}（{}）\n  指纹：{}\n  SAS 校验串：{}\n  提供方：{}\n  过期时间：{}\n",
            r.record.request_id.to_hex(),
            status_label(r.record.status),
            r.record.device_name,
            r.record.platform,
            r.record.fingerprint,
            r.record.challenge_sas,
            r.record.provider_url,
            local_time(r.record.expires_at.0),
        );
        if r.joined {
            s.push_str(&format!(
                "  已加入网络，名册版本：{}\n",
                r.roster_version.unwrap_or(0)
            ));
        }
        if let Some(reason) = &r.record.reason {
            s.push_str(&format!("  原因：{reason}\n"));
        }
        if let Some(note) = &r.note {
            s.push_str(&format!("  说明：{note}\n"));
        }
        s
    }
}

pub fn list_output(r: &EnrollmentListReport, json_mode: bool) -> String {
    if json_mode {
        doc(json!({
            "schema": JSON_SCHEMA,
            "discovery_url": r.discovery_url,
            "sync_error": r.sync_error,
            "records": r.records.iter().map(record_json).collect::<Vec<_>>(),
            "audit": r.audit.iter().map(audit_json).collect::<Vec<_>>(),
        }))
    } else {
        let mut s = String::new();
        if let Some(err) = &r.sync_error {
            s.push_str(&format!("同步提示：{err}\n"));
        }
        if r.records.is_empty() {
            s.push_str("当前没有入网审批记录。\n");
        } else {
            for rec in &r.records {
                s.push_str(&format!(
                    "{}  {:<14} {:<8} {:<6} SAS={}  指纹={}  提供方={}  到期={}\n",
                    rec.request_id.to_hex(),
                    rec.device_name,
                    rec.platform,
                    status_label(rec.status),
                    rec.challenge_sas,
                    rec.fingerprint,
                    rec.provider_url,
                    local_time(rec.expires_at.0),
                ));
            }
        }
        if !r.audit.is_empty() {
            s.push_str("\n审计日志：\n");
            for entry in r.audit.iter().rev().take(20) {
                s.push_str(&format!(
                    "  {}  [{}] {}\n",
                    local_time(entry.timestamp.0),
                    audit_action_label(entry.action),
                    entry.detail
                ));
            }
        }
        s
    }
}

pub fn decision_output(r: &EnrollmentDecisionReport, json_mode: bool) -> String {
    if json_mode {
        doc(json!({
            "schema": JSON_SCHEMA,
            "record": record_json(&r.record),
            "roster_version": r.roster_version,
            "delivered": r.delivered,
            "delivery_error": r.delivery_error,
        }))
    } else {
        let mut s = format!(
            "已裁决申请 {}：{}（设备 {}，SAS {}）。\n",
            r.record.request_id.to_hex(),
            status_label(r.record.status),
            r.record.device_name,
            r.record.challenge_sas,
        );
        if let Some(v) = r.roster_version {
            s.push_str(&format!("名册版本：{v}\n"));
        }
        if r.delivered {
            s.push_str("已投递裁决至发现服务。\n");
        } else if let Some(err) = &r.delivery_error {
            s.push_str(&format!("投递提示：{err}。常驻程序会在申请有效期内重试。\n"));
        }
        s
    }
}

/// `nexus discovery status`：在原有配置报告基础上做一次本地端点自检（R276）。
///
/// 探测由 CLI 本地发起，不改 wire 协议；返回 (输出文本, 退出码)。未配置端点或自检正常时
/// 退出码为 0，端点不可达/证书错误/指纹不匹配等按不可达退出（108）。
pub async fn discovery_status_output(r: &DiscoveryConfigReport, json_mode: bool) -> (String, i32) {
    let check = crate::discovery_check::probe(
        r.discovery_url.as_deref(),
        r.pinned_ca_sha256.as_deref(),
    )
    .await;
    let exit = check.status.exit_code().unwrap_or(0);
    if json_mode {
        let mut v = json!({
            "schema": JSON_SCHEMA,
            "discovery_url": r.discovery_url,
            "pinned_ca_sha256": r.pinned_ca_sha256,
            "official_default_deployed": r.official_default_deployed,
            "revision": r.revision,
            "published": r.published,
            "publish_error": r.publish_error,
            "peers_notified": r.peers_notified,
            "peers_unreachable": r.peers_unreachable,
        });
        v["endpoint_check"] = crate::discovery_check::check_json(&check);
        (doc(v), exit)
    } else {
        let mut s = discovery_output(r, false);
        for line in crate::discovery_check::check_text_lines(&check) {
            s.push_str(&line);
            s.push('\n');
        }
        (s, exit)
    }
}

pub fn discovery_output(r: &DiscoveryConfigReport, json_mode: bool) -> String {
    if json_mode {
        doc(json!({
            "schema": JSON_SCHEMA,
            "discovery_url": r.discovery_url,
            "pinned_ca_sha256": r.pinned_ca_sha256,
            "official_default_deployed": r.official_default_deployed,
            "revision": r.revision,
            "published": r.published,
            "publish_error": r.publish_error,
            "peers_notified": r.peers_notified,
            "peers_unreachable": r.peers_unreachable,
        }))
    } else {
        let url = r.discovery_url.as_deref().unwrap_or("未配置");
        let pin = r.pinned_ca_sha256.as_deref().unwrap_or("未设置");
        let official = if r.official_default_deployed {
            "已部署"
        } else {
            "尚未部署（需使用自建或托管兼容地址）"
        };
        let mut s = format!(
            "发现服务：{url}\n固定证书 SHA-256：{pin}\n官方生产默认服务：{official}\n碰头记录修订：{}（已发布：{}）\n",
            r.revision,
            if r.published { "是" } else { "否" }
        );
        if let Some(err) = &r.publish_error {
            s.push_str(&format!("发布提示：{err}\n"));
        }
        if r.peers_notified > 0 || !r.peers_unreachable.is_empty() {
            s.push_str(&format!("已通知节点：{} 台\n", r.peers_notified));
            if !r.peers_unreachable.is_empty() {
                s.push_str(&format!(
                    "暂未可达节点：{}（现有会话在缓存授权有效期内不受影响）\n",
                    r.peers_unreachable.join("、")
                ));
            }
        }
        s
    }
}

pub async fn run_enroll_status_wait<C: Ctl, K: Sink>(
    ctl: &C,
    request_id: Option<String>,
    timeout_secs: u64,
    json_mode: bool,
    sink: &mut K,
) -> i32 {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.clamp(1, 3600));
    loop {
        let resp = match call(
            ctl,
            CtlRequest::EnrollmentStatus { request_id: request_id.clone() },
        )
        .await
        {
            Ok(r) => r,
            Err(e) => {
                return fail(
                    sink,
                    EXIT_DAEMON_UNREACHABLE,
                    "daemon_unreachable",
                    &format!("连不上本机的常驻程序（{e}）"),
                )
            }
        };
        match resp {
            CtlResponse::Error(e) => return fail_wire(sink, &e),
            CtlResponse::EnrollmentRequest(report) => {
                if report.joined || report.record.status != EnrollmentStatus::Pending || Instant::now() >= deadline {
                    let text = request_output(&report, json_mode);
                    sink.out(text.as_bytes());
                    return 0;
                }
            }
            _ => return fail(sink, EXIT_INTERNAL, "internal", "常驻程序的回应无法理解"),
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

pub async fn run_discovery_serve<K: Sink>(sink: &mut K, listen: &str, mode: &str) -> i32 {
    let parsed_mode = match mode {
        "hosted" => nexus_fabric_iroh::discovery::DiscoveryMode::Hosted,
        "self-hosted" => nexus_fabric_iroh::discovery::DiscoveryMode::SelfHosted,
        _ => {
            return fail(
                sink,
                EXIT_INVALID_INPUT,
                "invalid_input",
                &format!("--mode 仅支持 hosted 或 self-hosted：{mode}"),
            )
        }
    };
    let listener = match tokio::net::TcpListener::bind(listen).await {
        Ok(l) => l,
        Err(e) => {
            return fail(
                sink,
                EXIT_INTERNAL,
                "internal",
                &format!("无法监听发现服务地址 {listen}：{e}"),
            )
        }
    };
    let bound = match listener.local_addr() {
        Ok(a) => a,
        Err(e) => {
            return fail(
                sink,
                EXIT_INTERNAL,
                "internal",
                &format!("无法读取发现服务监听地址：{e}"),
            )
        }
    };
    sink.out(
        format!(
            "发现服务已启动：http://{bound}（模式：{}，兼容 /v1/* 与 /pkarr/*）\n",
            parsed_mode.as_str()
        )
        .as_bytes(),
    );
    let store = nexus_fabric_iroh::discovery::DiscoveryStore::new(parsed_mode);
    match nexus_fabric_iroh::discovery::serve(listener, store).await {
        Ok(()) => 0,
        Err(e) => fail(sink, EXIT_INTERNAL, "internal", &format!("发现服务异常退出：{e}")),
    }
}
