//! 远程策略到达的轻提示与生效版本横幅（R153）。
//!
//! 纯逻辑：输入本机策略状态（`CtlRequest::ManagedPolicyStatus`）、上次的提示记忆和开关，
//! 输出要显示的横幅、要发/撤的通知和新的记忆。Java 外壳只负责显示，记忆原样保存、下次带回。

use nexus_wire::management::{PolicySource, PolicyStatus};
use serde::{Deserialize, Serialize};

/// 两种通知各用一个固定的 key：同一时刻每种至多一条。
pub const KEY_APPLIED: &str = "policy-applied";
pub const KEY_CONFIRM: &str = "policy-confirm";

/// 外壳保存的提示记忆。第一次轮询时为空：只记基线，不为旧版本补发通知。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Memory {
    /// 已经看过的生效版本。
    pub revision: Option<u64>,
    /// 已经提示过的待确认操作（十六进制操作 ID）。
    pub pending: Option<String>,
    /// 现在通知栏里的通知 key。
    #[serde(default)]
    pub shown: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Notice {
    pub key: &'static str,
    pub title: String,
    pub text: String,
    /// `confirm`：打开管理页的本机确认区；`home`：回应用首页。
    pub open: &'static str,
    /// 常驻到处理完（待确认）还是可以划掉（已生效）。
    pub ongoing: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Plan {
    /// 首页与应用分流页显示的一行。
    pub banner: String,
    pub notify: Vec<Notice>,
    pub cancel: Vec<String>,
    pub memory: Memory,
}

fn hex(id: &[u8]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

fn short(id: &str) -> String {
    id.chars().take(8).collect()
}

/// 管理来源的说法。
pub fn source_label(source: &PolicySource) -> String {
    match source {
        PolicySource::Default => "默认策略（还没有修改或下发过）".into(),
        PolicySource::Local => "本机修改".into(),
        PolicySource::Remote { publisher, name, .. } => match name {
            Some(name) => format!("由管理设备 {name} 下发"),
            None => format!("由管理设备 {} 下发", short(&publisher.to_string())),
        },
    }
}

fn publisher_label(status: &PolicyStatus) -> Option<String> {
    let pending = status.pending.as_ref()?;
    Some(match &status.pending_publisher_name {
        Some(name) => name.clone(),
        None => format!("管理设备 {}", short(&pending.publication.publisher.to_string())),
    })
}

/// 根据状态与记忆决定横幅与通知。
pub fn plan(status: &PolicyStatus, memory: &Memory, enabled: bool) -> Plan {
    let mut banner = format!("联网策略：版本 {} · {}", status.active_revision, source_label(&status.source));
    let waiting = status.pending.as_ref().filter(|p| !p.confirmed);
    if let Some(who) = waiting.and_then(|_| publisher_label(status)) {
        banner.push_str(&format!("\n{who} 请求扩大 VPN 接管范围，等你确认"));
    } else if status.pending.as_ref().is_some_and(|p| p.confirmed) {
        banner.push_str("\n已批准的 VPN 接管变更正在生效");
    }

    let first = memory.revision.is_none();
    let pending_id = waiting.map(|p| hex(&p.publication.operation_id));
    let mut next = Memory { revision: Some(status.active_revision), pending: pending_id.clone(), shown: memory.shown.clone() };
    let mut notify = Vec::new();
    let mut cancel = Vec::new();
    let withdraw = |key: &str, next: &mut Memory, cancel: &mut Vec<String>| {
        if next.shown.iter().any(|k| k == key) {
            next.shown.retain(|k| k != key);
            cancel.push(key.to_string());
        }
    };

    if !enabled {
        withdraw(KEY_APPLIED, &mut next, &mut cancel);
        withdraw(KEY_CONFIRM, &mut next, &mut cancel);
        return Plan { banner, notify, cancel, memory: next };
    }

    // 待确认：出现时提示（第一次轮询也提示：它在等人处理，不是旧消息），处理完撤掉。
    match &pending_id {
        Some(id) if memory.pending.as_ref() != Some(id) || !memory.shown.iter().any(|k| k == KEY_CONFIRM) => {
            let who = publisher_label(status).unwrap_or_else(|| "管理设备".into());
            notify.push(Notice {
                key: KEY_CONFIRM,
                title: "需要你确认：扩大 VPN 接管范围".into(),
                text: format!(
                    "{who} 想让 Nexus VPN 接管更多应用。批准后 VPN 会重建，正在进行的连接可能短暂中断；不批准则保持现状。点开查看并确认。"
                ),
                open: "confirm",
                ongoing: true,
            });
            if !next.shown.iter().any(|k| k == KEY_CONFIRM) {
                next.shown.push(KEY_CONFIRM.into());
            }
        }
        Some(_) => {}
        None => withdraw(KEY_CONFIRM, &mut next, &mut cancel),
    }

    // 远程发布生效：版本变化且来源是管理设备时提示一次；第一次轮询只记基线；本机修改不提示。
    let changed = memory.revision.is_some_and(|r| r != status.active_revision);
    if !first && changed {
        if let PolicySource::Remote { .. } = &status.source {
            notify.push(Notice {
                key: KEY_APPLIED,
                title: format!("联网策略已更新到版本 {}", status.active_revision),
                text: format!("{}，已经生效，不需要你操作。点开可在首页查看。", source_label(&status.source)),
                open: "home",
                ongoing: false,
            });
            if !next.shown.iter().any(|k| k == KEY_APPLIED) {
                next.shown.push(KEY_APPLIED.into());
            }
        }
    }
    Plan { banner, notify, cancel, memory: next }
}

#[cfg(test)]
mod tests {
    // covers: R153
    use super::*;
    use nexus_core_proto::{NodeId, Timestamp};
    use nexus_wire::management::{
        Activation, PendingPolicyConfirmation, PolicyConfig, PolicyPreview, PolicyPublication,
    };

    fn laptop() -> NodeId {
        NodeId([7; 32])
    }

    fn status(revision: u64, source: PolicySource, pending: Option<(u8, bool)>) -> PolicyStatus {
        let pending = pending.map(|(op, confirmed)| PendingPolicyConfirmation {
            publication: PolicyPublication {
                network: nexus_core_proto::crypto::PublicKey([1; 32]),
                target: NodeId([2; 32]),
                publisher: laptop(),
                operation_id: [op; 16],
                preview: PolicyPreview {
                    target: NodeId([2; 32]),
                    expected_revision: revision,
                    config_digest: [0; 32],
                    grant_revision: 1,
                    expires_at: Timestamp(1),
                    activation: Activation::VpnRebuild,
                    closes_disallowed_flows: false,
                    warnings: Vec::new(),
                },
                candidate: PolicyConfig::default(),
            },
            confirmed,
        });
        let pending_publisher_name = pending.as_ref().map(|_| "laptop".to_string());
        PolicyStatus { active_revision: revision, source, pending, pending_publisher_name }
    }

    fn remote() -> PolicySource {
        PolicySource::Remote { publisher: laptop(), name: Some("laptop".into()), operation_id: [3; 16] }
    }

    #[test]
    fn first_poll_records_a_baseline_without_notifying() {
        let p = plan(&status(4, remote(), None), &Memory::default(), true);
        assert!(p.notify.is_empty());
        assert_eq!(p.memory.revision, Some(4));
        assert_eq!(p.banner, "联网策略：版本 4 · 由管理设备 laptop 下发");
    }

    #[test]
    fn remote_updates_notify_once_and_local_edits_do_not() {
        let seen = Memory { revision: Some(4), ..Memory::default() };
        let p = plan(&status(5, remote(), None), &seen, true);
        assert_eq!(p.notify.len(), 1);
        assert_eq!(p.notify[0].key, KEY_APPLIED);
        assert_eq!(p.notify[0].open, "home");
        assert!(p.notify[0].title.contains("版本 5"));
        assert!(p.notify[0].text.contains("laptop") && p.notify[0].text.contains("不需要你操作"));
        let again = plan(&status(5, remote(), None), &p.memory, true);
        assert!(again.notify.is_empty(), "同一版本只提示一次");
        let local = plan(&status(6, PolicySource::Local, None), &p.memory, true);
        assert!(local.notify.is_empty());
        assert!(local.banner.contains("本机修改"));
        let default = plan(&status(0, PolicySource::Default, None), &Memory::default(), true);
        assert!(default.banner.contains("还没有修改或下发过"));
    }

    #[test]
    fn pending_confirmation_notifies_until_resolved() {
        let seen = Memory { revision: Some(4), ..Memory::default() };
        let p = plan(&status(4, remote(), Some((9, false))), &Memory::default(), true);
        assert_eq!(p.notify.len(), 1, "待确认在第一次轮询也要提示");
        let p = plan(&status(4, remote(), Some((9, false))), &seen, true);
        let n = &p.notify[0];
        assert_eq!((n.key, n.open, n.ongoing), (KEY_CONFIRM, "confirm", true));
        assert!(n.text.contains("laptop") && n.text.contains("短暂中断"), "{}", n.text);
        assert!(p.banner.contains("laptop 请求扩大 VPN 接管范围"), "{}", p.banner);
        let quiet = plan(&status(4, remote(), Some((9, false))), &p.memory, true);
        assert!(quiet.notify.is_empty() && quiet.cancel.is_empty());
        let approved = plan(&status(4, remote(), Some((9, true))), &p.memory, true);
        assert_eq!(approved.cancel, vec![KEY_CONFIRM.to_string()]);
        assert!(approved.banner.contains("正在生效"));
        let done = plan(&status(5, remote(), None), &approved.memory, true);
        assert!(done.notify.iter().any(|n| n.key == KEY_APPLIED));
    }

    #[test]
    fn switching_off_cancels_and_keeps_the_banner() {
        let seen = Memory { revision: Some(4), pending: None, shown: vec![KEY_CONFIRM.into(), KEY_APPLIED.into()] };
        let p = plan(&status(5, remote(), Some((9, false))), &seen, false);
        assert!(p.notify.is_empty());
        assert_eq!(p.cancel.len(), 2);
        assert!(p.banner.contains("版本 5") && p.banner.contains("等你确认"));
        assert!(p.memory.shown.is_empty());
    }
}
