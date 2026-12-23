//! R277 入网分阶段诊断：纯归类逻辑。
//!
//! 输入是 doctor（或管理端 IPC）已经从本机常驻程序读到的快照；本模块不发网络请求、
//! 不猜造数据。拿不到的状态归到 [`EnrollmentStage::Unavailable`] 并说明原因。
//! 阶段枚举与可序列化结果结构定义在 `nexus-wire::enrollment_diagnosis`，CLI 与管理端共用。

use nexus_core_proto::enrollment::EnrollmentStatus;
use nexus_wire::connectivity::RelayStatusInfo;
use nexus_wire::enrollment_diagnosis::{EnrollmentDiagnosis, EnrollmentDiagnosisStatus, EnrollmentStage};
use nexus_wire::{DiscoveryConfigReport, EnrollmentRequestReport};

/// 本机入网申请快照：取不到时区分“没有进行中申请”和“查询失败”。
#[derive(Clone, Debug)]
pub enum EnrollmentSnapshot {
    /// daemon 返回 NotFound：本机当前没有进行中的入网申请。
    Idle,
    /// 读到了本机申请记录。
    Record(EnrollmentRequestReport),
    /// 查询失败 / 旧 daemon 不支持：保留原始错误。
    Error(String),
}

/// 归类所需的上下文快照。
#[derive(Clone, Debug)]
pub struct DiagnosisInput {
    pub snapshot: EnrollmentSnapshot,
    /// 本机是否已入册（status report 的 roster_version 存在）。
    pub joined: bool,
    pub discovery: Option<Result<DiscoveryConfigReport, String>>,
    pub relays: Option<Result<Vec<RelayStatusInfo>, String>>,
    pub now_ms: u64,
}

/// 把快照归类到唯一阶段，给出可执行下一步。
pub fn classify(input: &DiagnosisInput) -> EnrollmentDiagnosis {
    match &input.snapshot {
        EnrollmentSnapshot::Error(msg) => EnrollmentDiagnosis::new(
            EnrollmentStage::Unavailable,
            EnrollmentDiagnosisStatus::Info,
            format!("无法读取本机入网申请状态（{msg}）"),
            Some("常驻程序较旧或暂不可达：升级本机 daemon 后重试 nexus enroll status，再运行 nexus doctor".to_string()),
            Some(msg.clone()),
        ),
        EnrollmentSnapshot::Idle => {
            if input.joined {
                EnrollmentDiagnosis::new(
                    EnrollmentStage::Ok,
                    EnrollmentDiagnosisStatus::Ok,
                    "已加入网络，没有进行中的入网申请",
                    None,
                    None,
                )
            } else {
                EnrollmentDiagnosis::new(
                    EnrollmentStage::Idle,
                    EnrollmentDiagnosisStatus::Info,
                    "本机尚未开始入网流程",
                    Some("在管理设备上运行 nexus enroll invite 生成邀请；新设备用 nexus enroll request <邀请码> 提交入网申请".to_string()),
                    None,
                )
            }
        }
        EnrollmentSnapshot::Record(rep) => classify_record(rep, input),
    }
}

fn classify_record(rep: &EnrollmentRequestReport, input: &DiagnosisInput) -> EnrollmentDiagnosis {
    let record = &rep.record;
    match record.status {
        EnrollmentStatus::Pending => {
            if input.now_ms >= record.expires_at.0 {
                return expired(Some("申请已超过有效期"));
            }
            if let Some((stage, detail)) = discovery_signal(input) {
                return discovery_diagnosis(stage, detail);
            }
            if !relay_reachable(input) {
                return EnrollmentDiagnosis::new(
                    EnrollmentStage::RelayUnreachable,
                    EnrollmentDiagnosisStatus::Warn,
                    "没有可达的中继/碰头候选，审批结果与名册可能无法同步",
                    Some("运行 nexus relay ls / nexus rendezvous ls 检查候选；配置可达的自有中继或锚点，必要时用 --relay <地址> 重新启动 daemon".to_string()),
                    None,
                );
            }
            EnrollmentDiagnosis::new(
                EnrollmentStage::PendingApproval,
                EnrollmentDiagnosisStatus::Info,
                format!(
                    "申请已提交，等待管理员核对 SAS（{}）与公钥指纹后批准",
                    record.challenge_sas
                ),
                Some("在管理设备上运行 nexus enroll list 查看待审批记录；管理员核对指纹一致后用 nexus enroll approve <request_id> 批准".to_string()),
                None,
            )
        }
        EnrollmentStatus::Rejected => {
            let reason = record.reason.clone().unwrap_or_else(|| "管理员未填写拒绝原因".to_string());
            EnrollmentDiagnosis::new(
                EnrollmentStage::Rejected,
                EnrollmentDiagnosisStatus::Fail,
                format!("入网申请被拒绝：{reason}（设备 {}，指纹 {}）", record.device_name, record.fingerprint),
                Some("联系管理员确认拒绝原因；如确需入网，核对身份后由管理员重新签发邀请，再用新邀请码提交申请".to_string()),
                Some(reason),
            )
        }
        EnrollmentStatus::Expired => expired(Some("邀请或申请已超过有效期")),
        EnrollmentStatus::Revoked => EnrollmentDiagnosis::new(
            EnrollmentStage::Revoked,
            EnrollmentDiagnosisStatus::Fail,
            format!("设备 {} 的入网授权已被撤销（{}）", record.device_name, record.reason.clone().unwrap_or_default()),
            Some("如需恢复访问，由管理员重新批准入网（nexus enroll approve 或重新签发邀请）".to_string()),
            record.reason.clone(),
        ),
        EnrollmentStatus::Approved => {
            if rep.joined && rep.roster_version.is_some() {
                EnrollmentDiagnosis::new(
                    EnrollmentStage::Ok,
                    EnrollmentDiagnosisStatus::Ok,
                    format!("已批准并入网，名册版本 {}", rep.roster_version.unwrap_or(0)),
                    None,
                    None,
                )
            } else {
                EnrollmentDiagnosis::new(
                    EnrollmentStage::RosterNotSynced,
                    EnrollmentDiagnosisStatus::Warn,
                    "申请已批准，但本机尚未确认成员授权入册",
                    Some("常驻程序获批后会自动校验成员授权并入册；若持续未入册，重启本机 daemon 后运行 nexus enroll status 复查".to_string()),
                    rep.note.clone(),
                )
            }
        }
    }
}

fn expired(note: Option<&str>) -> EnrollmentDiagnosis {
    let detail = note.unwrap_or("邀请或入网申请已超过有效期").to_string();
    EnrollmentDiagnosis::new(
        EnrollmentStage::Expired,
        EnrollmentDiagnosisStatus::Warn,
        detail,
        Some("邀请/申请不可续期：请管理员重新签发邀请，再用新邀请码提交入网申请".to_string()),
        None,
    )
}

fn discovery_diagnosis(stage: EnrollmentStage, detail: String) -> EnrollmentDiagnosis {
    match stage {
        EnrollmentStage::TlsInvalid => EnrollmentDiagnosis::new(
            EnrollmentStage::TlsInvalid,
            EnrollmentDiagnosisStatus::Fail,
            format!("发现服务 TLS/证书校验失败：{detail}"),
            Some("核对 pinned_ca_sha256 与服务端证书指纹是否一致；发现服务需使用受信任 CA 证书，或用 nexus discovery migrate 修正固定指纹".to_string()),
            Some(detail),
        ),
        _ => EnrollmentDiagnosis::new(
            EnrollmentStage::DiscoveryUnreachable,
            EnrollmentDiagnosisStatus::Fail,
            format!("发现服务不可达：{detail}"),
            Some("检查发现服务地址（nexus discovery status；邀请/申请时的 --discovery）是否正确、本机网络能否连通；自建服务用 nexus discovery serve 启动".to_string()),
            Some(detail),
        ),
    }
}

/// 从常驻程序读到的发现服务错误/状态里归类发现阶段；没有信号时返回 `None`。
fn discovery_signal(input: &DiagnosisInput) -> Option<(EnrollmentStage, String)> {
    match &input.discovery {
        Some(Err(msg)) => Some((classify_discovery_error(msg), msg.clone())),
        Some(Ok(report)) => report
            .publish_error
            .as_ref()
            .map(|err| (classify_discovery_error(err), err.clone())),
        None => None,
    }
}

/// 把发现服务相关错误文案归类为 TLS 问题还是不可达问题。
pub fn classify_discovery_error(message: &str) -> EnrollmentStage {
    let lower = message.to_lowercase();
    let tls_keywords = ["证书", "指纹", "pin", "tls", "certificate", "rustls", "webpki", "handshake", "issuer", "expired certificate", "self-signed"];
    if tls_keywords.iter().any(|k| lower.contains(k)) {
        EnrollmentStage::TlsInvalid
    } else {
        EnrollmentStage::DiscoveryUnreachable
    }
}

/// 把 `enroll request` 阶段的邀请码/解析错误归类到阶段（供 CLI 错误归因复用）。
pub fn classify_invite_error(message: &str) -> EnrollmentStage {
    if message.contains("过期") || message.to_lowercase().contains("expired") {
        return EnrollmentStage::Expired;
    }
    let bad_code = [
        "格式", "邀请码", "邀请", "不认识", "无法解析", "network", "网络标识", "指纹不一致",
        "不匹配", "签名无效", "公钥不匹配", "不存在", "已被使用", "used",
    ];
    if bad_code.iter().any(|k| message.contains(k) || message.to_lowercase().contains(k)) {
        EnrollmentStage::BadShortCode
    } else {
        EnrollmentStage::BadShortCode
    }
}

/// 是否有可达的中继候选；读不到中继列表时按“可达”处理（不误报，交由现有 relay_home 检查）。
fn relay_reachable(input: &DiagnosisInput) -> bool {
    match &input.relays {
        Some(Ok(list)) => list.iter().any(|r| r.dialable && !r.excluded.is_some()),
        _ => true,
    }
}

/// 诊断级别转 doctor 检查状态。
pub fn status_to_check(status: EnrollmentDiagnosisStatus) -> crate::doctor::CheckStatus {
    match status {
        EnrollmentDiagnosisStatus::Ok => crate::doctor::CheckStatus::Ok,
        EnrollmentDiagnosisStatus::Info => crate::doctor::CheckStatus::Info,
        EnrollmentDiagnosisStatus::Warn => crate::doctor::CheckStatus::Warn,
        EnrollmentDiagnosisStatus::Fail => crate::doctor::CheckStatus::Fail,
    }
}

/// 诊断结论转 doctor 检查项（检查项名固定为 `enrollment`）。
pub fn to_check_item(d: &EnrollmentDiagnosis) -> crate::doctor::CheckItem {
    crate::doctor::CheckItem {
        name: "enrollment".to_string(),
        status: status_to_check(d.status),
        detail: d.detail.clone(),
        suggestion: d.suggestion.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_core_proto::enrollment::{EnrollmentRecord, RequestId};
    use nexus_core_proto::{NodeId, PublicKey, Timestamp};
    use nexus_wire::connectivity::RelayStatusInfo;

    fn record(status: EnrollmentStatus, expires_at_ms: u64, reason: Option<String>) -> EnrollmentRequestReport {
        EnrollmentRequestReport {
            record: EnrollmentRecord {
                request_id: RequestId([7u8; 16]),
                network_id: PublicKey([1u8; 32]),
                device_id: NodeId([2u8; 32]),
                fingerprint: "AA:BB:CC:DD".into(),
                device_name: "laptop".into(),
                platform: "linux".into(),
                addr_hint: String::new(),
                provider_url: "http://127.0.0.1:8080".into(),
                challenge_sas: "7KQ4-9XZ2".into(),
                created_at: Timestamp(1_000),
                expires_at: Timestamp(expires_at_ms),
                status,
                decided_at: None,
                decided_by: None,
                reason,
                grant_id: None,
            },
            joined: false,
            roster_version: None,
            note: None,
        }
    }

    fn input(snapshot: EnrollmentSnapshot, joined: bool) -> DiagnosisInput {
        DiagnosisInput {
            snapshot,
            joined,
            discovery: None,
            relays: None,
            now_ms: 2_000_000_000_000,
        }
    }

    fn dialable_relay() -> RelayStatusInfo {
        RelayStatusInfo {
            id: "r1".into(),
            url: "https://relay.example".into(),
            region: None,
            scope: nexus_core_proto::connectivity::RelayScope::Wan,
            insecure: false,
            priority: 0,
            source: "anchor".into(),
            served_by: None,
            dialable: true,
            excluded: None,
            home: false,
            connected: false,
            last_error: None,
            last_probe: None,
        }
    }

    #[test]
    fn idle_without_identity_is_a_hint_not_failure() {
        // covers: R277
        let d = classify(&input(EnrollmentSnapshot::Idle, false));
        assert_eq!(d.stage, EnrollmentStage::Idle);
        assert_eq!(d.status, EnrollmentDiagnosisStatus::Info);
        assert!(d.suggestion.is_some());

        let d = classify(&input(EnrollmentSnapshot::Idle, true));
        assert_eq!(d.stage, EnrollmentStage::Ok);
        assert_eq!(d.status, EnrollmentDiagnosisStatus::Ok);
    }

    #[test]
    fn unavailable_when_status_query_fails() {
        // covers: R277
        let d = classify(&input(EnrollmentSnapshot::Error("旧 daemon 不认识这个请求".into()), false));
        assert_eq!(d.stage, EnrollmentStage::Unavailable);
        assert_eq!(d.status, EnrollmentDiagnosisStatus::Info);
        assert!(d.reason.is_some());
        assert!(d.suggestion.is_some());
    }

    #[test]
    fn pending_is_a_waiting_hint_with_unique_stage() {
        // covers: R277
        let rep = record(EnrollmentStatus::Pending, 2_000_000_100_000, None);
        let mut inp = input(EnrollmentSnapshot::Record(rep), false);
        inp.relays = Some(Ok(vec![dialable_relay()]));
        let d = classify(&inp);
        assert_eq!(d.stage, EnrollmentStage::PendingApproval);
        assert_eq!(d.status, EnrollmentDiagnosisStatus::Info);
        assert!(d.detail.contains("7KQ4-9XZ2"));
        assert!(d.suggestion.as_deref().unwrap().contains("nexus enroll approve"));
    }

    #[test]
    fn expired_request_is_warn_with_new_invite_hint() {
        // covers: R277
        let rep = record(EnrollmentStatus::Pending, 1_000, None);
        let d = classify(&input(EnrollmentSnapshot::Record(rep), false));
        assert_eq!(d.stage, EnrollmentStage::Expired);
        assert_eq!(d.status, EnrollmentDiagnosisStatus::Warn);
        assert!(d.suggestion.as_deref().unwrap().contains("重新签发邀请"));

        let rep = record(EnrollmentStatus::Expired, 1_000, Some("申请超时未审批".into()));
        let d = classify(&input(EnrollmentSnapshot::Record(rep), false));
        assert_eq!(d.stage, EnrollmentStage::Expired);
    }

    #[test]
    fn rejected_and_revoked_fail_with_reason() {
        // covers: R277
        let rep = record(EnrollmentStatus::Rejected, 2_000_000_100_000, Some("未核对指纹".into()));
        let d = classify(&input(EnrollmentSnapshot::Record(rep), false));
        assert_eq!(d.stage, EnrollmentStage::Rejected);
        assert_eq!(d.status, EnrollmentDiagnosisStatus::Fail);
        assert!(d.detail.contains("未核对指纹"));
        assert!(d.suggestion.is_some());

        let rep = record(EnrollmentStatus::Revoked, 2_000_000_100_000, Some("设备停用".into()));
        let d = classify(&input(EnrollmentSnapshot::Record(rep), false));
        assert_eq!(d.stage, EnrollmentStage::Revoked);
        assert_eq!(d.status, EnrollmentDiagnosisStatus::Fail);
    }

    #[test]
    fn approved_not_joined_is_roster_not_synced() {
        // covers: R277
        let rep = record(EnrollmentStatus::Approved, 2_000_000_100_000, None);
        let d = classify(&input(EnrollmentSnapshot::Record(rep.clone()), false));
        assert_eq!(d.stage, EnrollmentStage::RosterNotSynced);
        assert_eq!(d.status, EnrollmentDiagnosisStatus::Warn);

        let mut joined = rep;
        joined.joined = true;
        joined.roster_version = Some(8);
        let d = classify(&input(EnrollmentSnapshot::Record(joined), true));
        assert_eq!(d.stage, EnrollmentStage::Ok);
        assert_eq!(d.status, EnrollmentDiagnosisStatus::Ok);
    }

    #[test]
    fn discovery_unreachable_blocks_pending_request() {
        // covers: R277
        let rep = record(EnrollmentStatus::Pending, 2_000_000_100_000, None);
        let mut inp = input(EnrollmentSnapshot::Record(rep), false);
        inp.discovery = Some(Err("connection refused".into()));
        let d = classify(&inp);
        assert_eq!(d.stage, EnrollmentStage::DiscoveryUnreachable);
        assert_eq!(d.status, EnrollmentDiagnosisStatus::Fail);
        assert!(d.suggestion.as_deref().unwrap().contains("nexus discovery serve"));
    }

    #[test]
    fn tls_failure_is_classified_separately() {
        // covers: R277
        assert_eq!(
            classify_discovery_error("证书指纹不匹配：pin 与服务端证书不一致"),
            EnrollmentStage::TlsInvalid
        );
        assert_eq!(
            classify_discovery_error("rustls handshake failed: UnknownIssuer"),
            EnrollmentStage::TlsInvalid
        );
        assert_eq!(
            classify_discovery_error("连接超时：connection refused"),
            EnrollmentStage::DiscoveryUnreachable
        );

        let rep = record(EnrollmentStatus::Pending, 2_000_000_100_000, None);
        let mut inp = input(EnrollmentSnapshot::Record(rep), false);
        inp.discovery = Some(Ok(DiscoveryConfigReport {
            discovery_url: Some("https://discovery.example".into()),
            pinned_ca_sha256: Some("ab".repeat(32)),
            official_default_deployed: false,
            revision: 1,
            published: false,
            publish_error: Some("证书指纹不匹配".into()),
            peers_notified: 0,
            peers_unreachable: vec![],
        }));
        let d = classify(&inp);
        assert_eq!(d.stage, EnrollmentStage::TlsInvalid);
        assert_eq!(d.status, EnrollmentDiagnosisStatus::Fail);
    }

    #[test]
    fn bad_invite_code_is_attributed_to_bad_short_code() {
        // covers: R277
        assert_eq!(classify_invite_error("邀请码格式不对"), EnrollmentStage::BadShortCode);
        assert_eq!(classify_invite_error("网络标识与邀请不匹配"), EnrollmentStage::BadShortCode);
        assert_eq!(classify_invite_error("邀请已过期"), EnrollmentStage::Expired);
    }

    #[test]
    fn no_dialable_relay_is_relay_unreachable() {
        // covers: R277
        let rep = record(EnrollmentStatus::Pending, 2_000_000_100_000, None);
        let mut inp = input(EnrollmentSnapshot::Record(rep), false);
        let mut relay = dialable_relay();
        relay.dialable = false;
        inp.relays = Some(Ok(vec![relay]));
        let d = classify(&inp);
        assert_eq!(d.stage, EnrollmentStage::RelayUnreachable);
        assert_eq!(d.status, EnrollmentDiagnosisStatus::Warn);
    }

    #[test]
    fn stage_strings_are_stable_snake_case() {
        // covers: R277
        for stage in EnrollmentStage::all() {
            let value = serde_json::to_string(stage).unwrap();
            assert!(value.starts_with('"') && value.ends_with('"'));
            assert_eq!(value, format!("\"{}\"", stage.as_str()));
        }
    }
}
