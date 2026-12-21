//! `nexus device approve` 失败按阶段归因（R265 / 现场问题 F1③）。
//!
//! 短码加入要经过几个阶段：码格式 → 碰头服务取回短码 → 联系加入设备 → 对方确认。
//! 以前 CLI 只转述 daemon 的原始错误（如「找不到这个短加入码：已过期、已经用过，或者输错了」
//! 或「连不上这台设备」），用户分不清是码过期、碰头服务不可达还是设备不在线。
//! 本模块在 CLI 层把错误归到阶段并给出下一步提示；不改 runtime/wire 的错误码与语义。

use crate::{exit_for, Sink};
use nexus_wire::WireError;
use serde_json::json;

/// `device approve` 失败的分阶段解释。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApproveFailure {
    /// 稳定的阶段标识（`--json` 的 `stage` 字段）。
    pub stage: &'static str,
    /// 人看的阶段名（文本模式的前缀）。
    pub label: &'static str,
    /// 原始错误说明（保留 daemon 文案，不丢细节）。
    pub message: String,
    /// 下一步建议。
    pub hint: Option<&'static str>,
}

fn failure(stage: &'static str, label: &'static str, message: &str, hint: Option<&'static str>) -> ApproveFailure {
    ApproveFailure { stage, label, message: message.to_string(), hint }
}

/// 按失败阶段解释 `device approve` 的错误。
pub fn explain_approve_error(error: &WireError) -> ApproveFailure {
    let message = error.message.as_str();
    if message.contains("加入码格式") {
        return failure(
            "code_format",
            "加入码格式不对",
            message,
            Some("短码形如 7KQ4M-9XZ21（两组 5 位，可带分隔符），长码以 nxj2- 开头；直接从对方 nexus join 的输出复制"),
        );
    }
    if message.contains("对方拒绝加入") {
        return if message.contains("过期") {
            failure(
                "code_expired",
                "加入码已过期",
                message,
                Some("加入码 10 分钟内有效；请让对方重新运行 nexus join 生成新的加入码"),
            )
        } else if message.contains("没有在等待加入") {
            failure(
                "device_not_waiting",
                "对方没有在等待加入",
                message,
                Some("对方可能已重新运行 nexus join 或已加入网络；请确认对方仍在等待并重新提供最新加入码"),
            )
        } else if message.contains("不匹配") {
            failure(
                "code_mismatch",
                "加入码不匹配",
                message,
                Some("对方可能已生成更新的加入码；请使用对方最新的短码或长码重试"),
            )
        } else if message.contains("已经属于一个网络") {
            failure(
                "device_already_joined",
                "对方已经属于一个网络",
                message,
                Some("对方不需要再加入；如确需更换网络，请先在对方上处理现有身份或使用新设备"),
            )
        } else {
            failure("device_rejected", "对方拒绝加入", message, Some("查看对方设备上的提示；必要时让对方重新运行 nexus join 后再批准"))
        };
    }
    if message.contains("找不到这个短加入码") {
        return failure(
            "code_expired",
            "加入码已过期或无效",
            message,
            Some("短加入码 10 分钟内有效且只能用一次：请让对方重新运行 nexus join，或让对方提供长加入码（nxj2- 开头，不依赖碰头服务）"),
        );
    }
    if message.contains("本机没有碰头服务") {
        return failure(
            "rendezvous_unavailable",
            "碰头服务不可用",
            message,
            Some("管理设备启动时用 --rendezvous <地址> 配置碰头服务（或 default），或让对方提供长加入码（nxj2- 开头）"),
        );
    }
    if message.contains("短加入码记录") && (message.contains("无法解密") || message.contains("格式不对")) {
        return failure(
            "rendezvous_record_invalid",
            "碰头服务上的记录无效",
            message,
            Some("请让对方重新运行 nexus join 生成新的短加入码，或改用长加入码"),
        );
    }
    if message.contains("碰头服务") {
        return failure(
            "rendezvous_unreachable",
            "碰头服务不可达",
            message,
            Some("检查本机到碰头服务的网络与 --rendezvous 配置；短码取不到时请改用长加入码（nxj2- 开头），它不依赖碰头服务"),
        );
    }
    if message.contains("连不上这台设备") || message.contains("连接这台设备超时") {
        return failure(
            "device_offline",
            "设备不在线或连不上",
            message,
            Some("确认对方设备仍在运行 nexus join 且加入码未过期（10 分钟）；网络受限时可让对方用 nexus join --via <网关票据|lan>，或改用长加入码"),
        );
    }
    if message.contains("这台设备已经在名册里") {
        return failure("already_member", "设备已在名册中", message, Some("无需重复批准；可用 nexus ls 查看当前名册"));
    }
    if message.contains("设备名") && message.contains("被占用") {
        return failure("name_conflict", "设备名冲突", message, Some("用 --name <名字> 换一个未被占用的设备名"));
    }
    if message.contains("设备名") && message.contains("不合法") {
        return failure("name_invalid", "设备名不合法", message, Some("设备名只能用字母、数字、- 和 _"));
    }
    if message.contains("本机没有名册") || message.contains("只有管理设备") || message.contains("本机已经属于一个网络") {
        return failure(
            "local_state",
            "本机不是可批准的管理设备",
            message,
            Some("请在执行过 nexus init 的管理设备上运行 nexus device approve"),
        );
    }
    failure("unknown", "批准失败", message, None)
}

/// 输出 `device approve` 的错误并按阶段归因；返回退出码（保持 runtime 的错误码映射）。
pub fn fail_approve<K: Sink>(sink: &mut K, error: &WireError, json_mode: bool) -> i32 {
    let explained = explain_approve_error(error);
    let (exit_code, kind) = exit_for(error.code);
    if json_mode {
        let line = json!({
            "error": kind,
            "message": explained.message,
            "stage": explained.stage,
            "hint": explained.hint,
        });
        sink.err(format!("{line}\n").as_bytes());
    } else {
        sink.err(format!("错误：{}：{}\n", explained.label, explained.message).as_bytes());
        if let Some(hint) = explained.hint {
            sink.err(format!("提示：{hint}\n").as_bytes());
        }
    }
    exit_code
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Captured, EXIT_DENIED, EXIT_INVALID_INPUT, EXIT_INVALID_STATE, EXIT_NOT_FOUND, EXIT_UNREACHABLE};
    use nexus_wire::ErrorCode;

    fn err(code: ErrorCode, message: &str) -> WireError {
        WireError::new(code, message)
    }

    #[test]
    fn short_code_missing_is_attributed_to_expired_or_invalid_code() {
        // covers: R265
        let f = explain_approve_error(&err(ErrorCode::NotFound, "找不到这个短加入码：已过期、已经用过，或者输错了"));
        assert_eq!(f.stage, "code_expired");
        assert_eq!(f.label, "加入码已过期或无效");
        assert!(f.message.contains("短加入码"));
        assert!(f.hint.unwrap().contains("长加入码"));
    }

    #[test]
    fn rendezvous_failures_are_distinct_from_code_and_device_errors() {
        // covers: R265
        let f = explain_approve_error(&err(ErrorCode::Unreachable, "连接碰头服务超时"));
        assert_eq!(f.stage, "rendezvous_unreachable");
        assert_eq!(f.label, "碰头服务不可达");
        assert!(f.hint.unwrap().contains("nxj2-"));
        let f = explain_approve_error(&err(ErrorCode::Unreachable, "连不上碰头服务：connection refused"));
        assert_eq!(f.stage, "rendezvous_unreachable");
        let f = explain_approve_error(&err(ErrorCode::InvalidState, "本机没有碰头服务，只能用长加入码（disabled）"));
        assert_eq!(f.stage, "rendezvous_unavailable");
        assert_eq!(f.label, "碰头服务不可用");
        let f = explain_approve_error(&err(ErrorCode::InvalidInput, "碰头服务上的短加入码记录无法解密"));
        assert_eq!(f.stage, "rendezvous_record_invalid");
    }

    #[test]
    fn offline_device_and_remote_rejections_are_classified() {
        // covers: R265
        let f = explain_approve_error(&err(ErrorCode::Unreachable, "连不上这台设备：connection refused"));
        assert_eq!(f.stage, "device_offline");
        assert!(f.label.contains("设备不在线"));
        assert!(f.hint.unwrap().contains("nexus join"));
        let f = explain_approve_error(&err(ErrorCode::Unreachable, "连接这台设备超时"));
        assert_eq!(f.stage, "device_offline");
        let f = explain_approve_error(&err(ErrorCode::InvalidState, "对方拒绝加入：加入码已过期"));
        assert_eq!(f.stage, "code_expired");
        assert!(f.message.contains("过期"));
        assert!(f.hint.unwrap().contains("重新运行 nexus join"));
        let f = explain_approve_error(&err(ErrorCode::Denied, "对方拒绝加入：加入码不匹配"));
        assert_eq!(f.stage, "code_mismatch");
        let f = explain_approve_error(&err(ErrorCode::InvalidState, "对方拒绝加入：本机没有在等待加入"));
        assert_eq!(f.stage, "device_not_waiting");
        let f = explain_approve_error(&err(ErrorCode::InvalidState, "对方拒绝加入：本机已经属于一个网络"));
        assert_eq!(f.stage, "device_already_joined");
        let f = explain_approve_error(&err(ErrorCode::InvalidInput, "加入码格式不对"));
        assert_eq!(f.stage, "code_format");
    }

    #[test]
    fn local_errors_still_map_to_a_stage() {
        // covers: R265
        let f = explain_approve_error(&err(ErrorCode::InvalidState, "只有管理设备（执行过 nexus init 的设备）能修改名册"));
        assert_eq!(f.stage, "local_state");
        assert!(f.hint.unwrap().contains("管理设备"));
        let f = explain_approve_error(&err(ErrorCode::InvalidState, "这台设备已经在名册里"));
        assert_eq!(f.stage, "already_member");
        let f = explain_approve_error(&err(ErrorCode::InvalidInput, "设备名 home 已被占用，请用 --name 换一个"));
        assert_eq!(f.stage, "name_conflict");
        let f = explain_approve_error(&err(ErrorCode::Internal, "mystery"));
        assert_eq!(f.stage, "unknown");
        assert!(f.hint.is_none());
    }

    #[test]
    fn text_and_json_rendering_keep_exit_code_and_detail() {
        // covers: R265
        let e = err(ErrorCode::NotFound, "找不到这个短加入码：已过期、已经用过，或者输错了");
        let mut sink = Captured::default();
        let code = fail_approve(&mut sink, &e, false);
        assert_eq!(code, EXIT_NOT_FOUND);
        let stderr = String::from_utf8(sink.stderr).unwrap();
        assert!(stderr.contains("错误：加入码已过期或无效：找不到这个短加入码"), "{stderr}");
        assert!(stderr.contains("提示：") && stderr.contains("长加入码"), "{stderr}");

        let mut sink = Captured::default();
        let code = fail_approve(&mut sink, &e, true);
        assert_eq!(code, EXIT_NOT_FOUND);
        let value: serde_json::Value = serde_json::from_str(&String::from_utf8(sink.stderr).unwrap()).unwrap();
        assert_eq!(value["error"], "not_found");
        assert_eq!(value["stage"], "code_expired");
        assert!(value["message"].as_str().unwrap().contains("短加入码"));
        assert!(value["hint"].as_str().unwrap().contains("长加入码"));

        let mut sink = Captured::default();
        let code = fail_approve(&mut sink, &err(ErrorCode::InvalidState, "对方拒绝加入：加入码已过期"), true);
        assert_eq!(code, EXIT_INVALID_STATE);
        let value: serde_json::Value = serde_json::from_str(&String::from_utf8(sink.stderr).unwrap()).unwrap();
        assert_eq!(value["stage"], "code_expired");
        assert!(value["message"].as_str().unwrap().contains("过期"));

        let mut sink = Captured::default();
        assert_eq!(fail_approve(&mut sink, &err(ErrorCode::InvalidInput, "加入码格式不对"), false), EXIT_INVALID_INPUT);
        assert_eq!(fail_approve(&mut sink, &err(ErrorCode::Unreachable, "连接碰头服务超时"), false), EXIT_UNREACHABLE);
        assert_eq!(fail_approve(&mut sink, &err(ErrorCode::Denied, "对方拒绝加入：加入码不匹配"), false), EXIT_DENIED);
    }
}
