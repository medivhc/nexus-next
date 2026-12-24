//! R277 入网分阶段诊断：CLI `nexus doctor` 与管理端共用的可序列化结果结构。
//!
//! 这里只承载归类后的结论、级别与可执行建议；不新增 Ctl 请求/回应，不改变数据面协议，
//! 也不升级 `WIRE_MINOR`。阶段标识是稳定英文枚举，CLI `--json` 与管理端 UI 共用同一份
//! 枚举取值，前端按 `stage` 做分类展示，不要随意改名。

use serde::{Deserialize, Serialize};

/// 入网旅程中的稳定阶段标识（固定英文，CLI `--json` 与管理端 UI 共用）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollmentStage {
    /// 预留：有特定发现端点不可达的直接证据时才产出。
    DiscoveryUnreachable,
    /// 预留：有类型化 TLS / 证书固定指纹校验失败证据时才产出。
    TlsInvalid,
    /// 预留：实际邀请码解析失败时才产出。
    BadShortCode,
    /// 邀请或入网申请已过期。
    Expired,
    /// 本机申请已提交，等待管理员审批。
    PendingApproval,
    /// 申请被管理员拒绝。
    Rejected,
    /// 入网授权被撤销。
    Revoked,
    /// 申请已批准，但本机尚未入册 / 成员授权未生效。
    RosterNotSynced,
    /// 预留：有实际中继/碰头不可达证据时才产出。
    RelayUnreachable,
    /// 不在入网流程中（尚未开始，或已正常入网）。
    Idle,
    /// 诊断所需数据拿不到（旧 daemon / 查询失败），未猜造。
    Unavailable,
    /// 入网状态已确认；不证明当前链路可达。
    Ok,
}

impl EnrollmentStage {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DiscoveryUnreachable => "discovery_unreachable",
            Self::TlsInvalid => "tls_invalid",
            Self::BadShortCode => "bad_short_code",
            Self::Expired => "expired",
            Self::PendingApproval => "pending_approval",
            Self::Rejected => "rejected",
            Self::Revoked => "revoked",
            Self::RosterNotSynced => "roster_not_synced",
            Self::RelayUnreachable => "relay_unreachable",
            Self::Idle => "idle",
            Self::Unavailable => "unavailable",
            Self::Ok => "ok",
        }
    }

    /// 人可读阶段名（中文），CLI 文本模式与管理端 UI 展示用。
    pub fn label(self) -> &'static str {
        match self {
            Self::DiscoveryUnreachable => "发现服务不可达",
            Self::TlsInvalid => "发现服务 TLS/证书校验失败",
            Self::BadShortCode => "邀请码解析失败",
            Self::Expired => "邀请或申请已过期",
            Self::PendingApproval => "等待管理员审批",
            Self::Rejected => "入网申请被拒绝",
            Self::Revoked => "入网授权已撤销",
            Self::RosterNotSynced => "成员授权尚未入册",
            Self::RelayUnreachable => "中继/碰头不可达",
            Self::Idle => "未在入网流程中",
            Self::Unavailable => "入网状态未知",
            Self::Ok => "已确认入网",
        }
    }

    /// 全部阶段枚举（文档/自检用）。
    pub fn all() -> &'static [Self] {
        &[
            Self::DiscoveryUnreachable,
            Self::TlsInvalid,
            Self::BadShortCode,
            Self::Expired,
            Self::PendingApproval,
            Self::Rejected,
            Self::Revoked,
            Self::RosterNotSynced,
            Self::RelayUnreachable,
            Self::Idle,
            Self::Unavailable,
            Self::Ok,
        ]
    }
}

/// 诊断结论级别，与 `nexus doctor` 的 `ok` / `info` / `warn` / `fail` 对应。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrollmentDiagnosisStatus {
    Ok,
    Info,
    Warn,
    Fail,
}

impl EnrollmentDiagnosisStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

/// 单条入网诊断结论：归类到唯一阶段，并给出可执行的下一步建议。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentDiagnosis {
    /// 唯一主阶段（见 [`EnrollmentStage`]）。
    pub stage: EnrollmentStage,
    /// 结论级别；`fail` 影响 doctor 总体退出码，`info`/`warn` 不影响。
    pub status: EnrollmentDiagnosisStatus,
    /// 人可读阶段名（同 [`EnrollmentStage::label`]，冗余便于前端直接展示）。
    pub label: String,
    /// 人看的细节说明，保留 daemon 原始信息要点。
    pub detail: String,
    /// 下一步建议；无建议时为 `null`。
    pub suggestion: Option<String>,
    /// 数据缺失或失败原因；取不到状态时说明缺什么、为什么拿不到。
    pub reason: Option<String>,
}

impl EnrollmentDiagnosis {
    pub fn new(
        stage: EnrollmentStage,
        status: EnrollmentDiagnosisStatus,
        detail: impl Into<String>,
        suggestion: Option<String>,
        reason: Option<String>,
    ) -> Self {
        Self {
            stage,
            status,
            label: stage.label().to_string(),
            detail: detail.into(),
            suggestion,
            reason,
        }
    }
}
