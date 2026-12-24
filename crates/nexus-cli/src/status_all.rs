//! `nexus status --all`：全网健康一屏（R257 / 现场问题 F17）。
//!
//! 把散落在 `ls` / `state --view` / `relay ls` / `manage events` 的关键状态聚合成
//! 每设备一行：版本 / 在线 / 路径 / RTT / 角色 / 告警信号。
//! 复用 `CtlRequest::List` 已返回的 `ListEntry`（其中 `StatusReport` 已含版本、在线、
//! 路径、RTT、角色），纯 CLI 聚合，零 wire / runtime 改动。
//!
//! 告警信号是从现有字段**派生**的，不伪造精确中继名/策略 revision：
//! - 版本与本机不同 → `version`
//! - 离线过久 → `offline`
//! - 走中继 → `relay`（F5 关心的"非预期中继"信号）
//!
//! 没有异常则告警列为空。`--revisions`（R267/F18）额外复用已有的远程诊断读取各设备的
//! 连接配置 revision，以本机为基准聚合到位表、滞后标 `⚠ revision`；不加该开关时行为不变。

use crate::{call, fail, fail_wire, path_str, version_differs, Ctl, CtlRequest, CtlResponse, Sink};
use futures_util::future::join_all;
use nexus_core_proto::PathKind;
use nexus_wire::connectivity::{ConnectivityCtl, ConnectivityCtlResponse};
use nexus_wire::{ListEntry, StatusReport};
use serde_json::json;
use std::collections::BTreeMap;

/// 一屏表中的一行。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthRow {
    pub name: String,
    pub node: String,
    pub online: bool,
    pub path: Option<String>,
    pub rtt_ms: Option<u64>,
    pub version: Option<String>,
    pub role: Option<String>,
    /// 连接配置 revision（`--revisions` 时才有；R267）。
    pub revision: Option<u64>,
    /// 从现有字段派生的告警信号（可多个）。
    pub warnings: Vec<String>,
}

/// 离线多久算"告警"（毫秒）。24 小时。
const OFFLINE_WARN_MS: u64 = 24 * 60 * 60 * 1000;

/// 从单个 ListEntry 派生一行。纯函数，便于单测。
///
/// `own_version` 为本机版本（用于版本不同告警）；`now_ms` 为当前时间（用于离线时长）。
pub fn health_row(e: &ListEntry, own_version: Option<&str>, now_ms: u64) -> HealthRow {
    let r: &StatusReport = &e.report;
    let path = path_str(r.path).map(str::to_string);
    let version = r.info.as_ref().map(|i| i.version.clone());
    let role = crate::role_str(r.role).map(str::to_string);

    let mut warnings = Vec::new();
    if version_differs(e, own_version) {
        warnings.push("version".to_string());
    }
    if !r.online {
        let stale = r
            .last_seen
            .map(|t| now_ms.saturating_sub(t.0) > OFFLINE_WARN_MS)
            .unwrap_or(true);
        if stale {
            warnings.push("offline".to_string());
        }
    } else if r.path == Some(PathKind::Relay) {
        warnings.push("relay".to_string());
    }

    HealthRow {
        name: r.name.clone(),
        node: r.node_id.short(),
        online: r.online,
        path,
        rtt_ms: r.rtt_ms,
        version,
        role,
        revision: None,
        warnings,
    }
}

/// 按本机第一、在线其次、离线最后排序，并派生所有行。
pub fn health_rows(entries: &[ListEntry], now_ms: u64) -> Vec<HealthRow> {
    let own = crate::own_version(entries);
    let mut sorted: Vec<ListEntry> = entries.to_vec();
    nexus_wire::sort_list_entries(&mut sorted);
    sorted.iter().map(|e| health_row(e, own, now_ms)).collect()
}

/// 把各设备的连接配置 revision 填进表里，落后于基准的设备标 `revision` 告警（R267/F18）。
/// `revisions` 的 key 是设备名，`None` 表示离线或读不到诊断，不当成滞后。
pub fn apply_revisions(rows: &mut [HealthRow], revisions: &BTreeMap<String, Option<u64>>, baseline: Option<u64>) {
    for row in rows {
        let revision = revisions.get(&row.name).copied().flatten();
        row.revision = revision;
        if let (Some(current), Some(base)) = (revision, baseline) {
            if current < base {
                row.warnings.push("revision".to_string());
            }
        }
    }
}

/// 渲染一屏文本表。
pub fn render_table(rows: &[HealthRow]) -> String {
    let mut out = String::new();
    out.push_str("设备             状态            路径     RTT     版本     角色      告警\n");
    for r in rows {
        let state = if r.online { "在线" } else { "离线" };
        let rtt = r.rtt_ms.map(|ms| format!("{ms}ms")).unwrap_or_else(|| "-".into());
        let path = r.path.clone().unwrap_or_else(|| "-".into());
        let ver = r.version.clone().unwrap_or_else(|| "-".into());
        let role = r.role.clone().unwrap_or_else(|| "-".into());
        let warn = if r.warnings.is_empty() {
            String::new()
        } else {
            format!("⚠ {}", r.warnings.join(","))
        };
        out.push_str(&format!(
            "{:<16} {:<15} {:<7} {:<7} {:<8} {:<9} {}\n",
            r.name, state, path, rtt, ver, role, warn
        ));
    }
    out
}

/// 带 revision 到位表的文本输出（R267）。
pub fn render_table_with_revisions(rows: &[HealthRow], baseline: Option<u64>) -> String {
    let mut out = String::new();
    match baseline {
        Some(base) => out.push_str(&format!("连接配置 revision：基准 {}（滞后设备标 ⚠ revision）\n", base)),
        None => out.push_str("连接配置 revision：基准未知（无法判断滞后）\n"),
    }
    out.push_str("设备             状态            路径     RTT     版本     角色      revision 告警\n");
    for r in rows {
        let state = if r.online { "在线" } else { "离线" };
        let rtt = r.rtt_ms.map(|ms| format!("{ms}ms")).unwrap_or_else(|| "-".into());
        let path = r.path.clone().unwrap_or_else(|| "-".into());
        let ver = r.version.clone().unwrap_or_else(|| "-".into());
        let role = r.role.clone().unwrap_or_else(|| "-".into());
        let revision = r.revision.map(|v| v.to_string()).unwrap_or_else(|| "-".into());
        let warn = if r.warnings.is_empty() {
            String::new()
        } else {
            format!("⚠ {}", r.warnings.join(","))
        };
        out.push_str(&format!(
            "{:<16} {:<15} {:<7} {:<7} {:<8} {:<9} {:<8} {}\n",
            r.name, state, path, rtt, ver, role, revision, warn
        ));
    }
    out
}

/// JSON 输出。
pub fn render_json(rows: &[HealthRow]) -> String {
    let arr: Vec<_> = rows
        .iter()
        .map(|r| {
            json!({
                "name": r.name,
                "node": r.node,
                "online": r.online,
                "path": r.path,
                "rtt_ms": r.rtt_ms,
                "version": r.version,
                "role": r.role,
                "warnings": r.warnings,
            })
        })
        .collect();
    json!({ "schema": crate::JSON_SCHEMA, "rows": arr }).to_string()
}

/// 带 revision 到位表的 JSON 输出（R267）。
pub fn render_json_with_revisions(rows: &[HealthRow], baseline: Option<u64>) -> String {
    let arr: Vec<_> = rows
        .iter()
        .map(|r| {
            json!({
                "name": r.name,
                "node": r.node,
                "online": r.online,
                "path": r.path,
                "rtt_ms": r.rtt_ms,
                "version": r.version,
                "role": r.role,
                "revision": r.revision,
                "warnings": r.warnings,
            })
        })
        .collect();
    json!({ "schema": crate::JSON_SCHEMA, "baseline_revision": baseline, "rows": arr }).to_string()
}

/// 读一台在线设备的连接配置 revision；读不到时返回 `None`（不当成滞后）。
async fn fetch_revision<C: Ctl>(ctl: &C, node: &str) -> Option<u64> {
    match call(ctl, CtlRequest::Connectivity(ConnectivityCtl::Doctor { node: Some(node.to_string()) })).await {
        Ok(CtlResponse::Connectivity(ConnectivityCtlResponse::Doctor(d))) => d.config_revision,
        _ => None,
    }
}

/// CLI 入口：发 List 请求并渲染一屏；`--revisions` 时额外聚合各设备的配置到位表。
pub async fn run<C: Ctl, K: Sink>(ctl: &C, revisions: bool, json: bool, sink: &mut K) -> i32 {
    let resp = match call(ctl, CtlRequest::List).await {
        Ok(r) => r,
        Err(e) => return fail(sink, crate::EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &format!("连不上本机常驻程序（{e}）")),
    };
    let entries = match resp {
        CtlResponse::List(entries) => entries,
        _ => return fail(sink, crate::EXIT_INTERNAL, "internal", "常驻程序的回应无法理解"),
    };
    let mut rows = health_rows(&entries, crate::now_ms());
    if !revisions {
        let text = if json { render_json(&rows) } else { render_table(&rows) };
        sink.out(text.as_bytes());
        return 0;
    }
    let baseline = match call(ctl, CtlRequest::Connectivity(ConnectivityCtl::Doctor { node: None })).await {
        Ok(CtlResponse::Connectivity(ConnectivityCtlResponse::Doctor(d))) => d.config_revision,
        Ok(CtlResponse::Error(e)) => return fail_wire(sink, &e),
        Err(e) => return fail(sink, crate::EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &format!("连不上本机常驻程序（{e}）")),
        _ => return fail(sink, crate::EXIT_INTERNAL, "internal", "常驻程序的诊断回应无法理解"),
    };
    let names: Vec<String> = entries
        .iter()
        .filter(|e| !e.is_self && e.report.online)
        .map(|e| e.report.name.clone())
        .collect();
    let results = join_all(names.iter().map(|name| fetch_revision(ctl, name))).await;
    let mut by_name = BTreeMap::new();
    for (name, revision) in names.iter().zip(results) {
        by_name.insert(name.clone(), revision);
    }
    for e in &entries {
        if e.is_self {
            by_name.insert(e.report.name.clone(), baseline);
        } else if !e.report.online {
            by_name.insert(e.report.name.clone(), None);
        }
    }
    apply_revisions(&mut rows, &by_name, baseline);
    let text = if json {
        render_json_with_revisions(&rows, baseline)
    } else {
        render_table_with_revisions(&rows, baseline)
    };
    sink.out(text.as_bytes());
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_core_proto::{NodeId, NodeInfo, Timestamp};
    use nexus_core_proto::roster::DeviceRole;
    use nexus_wire::StatusReport;

    fn node_id(seed: u8) -> NodeId {
        NodeId([seed; 32])
    }

    fn info(seed: u8, version: &str) -> NodeInfo {
        NodeInfo {
            node_id: node_id(seed),
            name: format!("n{seed}"),
            version: version.into(),
            started_at: Timestamp(0),
            now: Timestamp(0),
            roster_version: None,
        }
    }

    fn entry(seed: u8, version: &str, online: bool, path: Option<PathKind>, last_seen: Option<u64>, is_self: bool) -> ListEntry {
        ListEntry {
            report: StatusReport {
                name: format!("n{seed}"),
                node_id: node_id(seed),
                info: if online { Some(info(seed, version)) } else { None },
                online,
                rtt_ms: if online { Some(42) } else { None },
                path,
                role: Some(DeviceRole::Member),
                profile: None,
                last_seen: last_seen.map(Timestamp),
                degraded: false,
            },
            is_self,
        }
    }

    // covers: R257
    #[test]
    fn relay_path_warns() {
        let e = entry(1, "0.6.11", true, Some(PathKind::Relay), Some(1000), false);
        let row = health_row(&e, Some("0.6.11"), 2000);
        assert!(row.warnings.contains(&"relay".to_string()));
        assert!(!row.warnings.contains(&"version".to_string()));
    }

    // covers: R257
    #[test]
    fn version_mismatch_warns() {
        let e = entry(2, "0.5.0", true, Some(PathKind::Direct), Some(1000), false);
        let row = health_row(&e, Some("0.6.11"), 2000);
        assert!(row.warnings.contains(&"version".to_string()));
        assert!(!row.warnings.contains(&"relay".to_string()));
    }

    // covers: R257
    #[test]
    fn long_offline_warns_but_recent_offline_does_not() {
        let now = 100 * 24 * 60 * 60 * 1000;
        let old = entry(3, "0.6.11", false, None, Some(1000), false);
        assert!(health_row(&old, Some("0.6.11"), now).warnings.contains(&"offline".to_string()));
        let fresh = entry(4, "0.6.11", false, None, Some(now - 1000), false);
        assert!(!health_row(&fresh, Some("0.6.11"), now).warnings.contains(&"offline".to_string()));
    }

    // covers: R257
    #[test]
    fn healthy_direct_node_has_no_warnings() {
        let e = entry(5, "0.6.11", true, Some(PathKind::Direct), Some(1000), false);
        let row = health_row(&e, Some("0.6.11"), 2000);
        assert!(row.warnings.is_empty());
        assert_eq!(row.path, Some("direct".to_string()));
    }

    // covers: R257
    #[test]
    fn rows_are_sorted_self_first_then_online() {
        let entries = vec![
            entry(1, "0.6.11", true, Some(PathKind::Direct), Some(1), false),
            entry(2, "0.6.11", false, None, Some(1), false),
            entry(3, "0.6.11", true, Some(PathKind::Direct), Some(1), true),
        ];
        let rows = health_rows(&entries, 2000);
        assert!(rows[0].name == "n3", "本机应排第一");
        assert!(rows[1].online && !rows[2].online, "在线应排在离线前");
    }

    // covers: R257
    #[test]
    fn render_json_includes_warnings() {
        let rows = vec![health_row(
            &entry(6, "0.6.11", true, Some(PathKind::Relay), Some(1), false),
            Some("0.6.11"), 2000,
        )];
        let v: serde_json::Value = serde_json::from_str(&render_json(&rows)).unwrap();
        assert_eq!(v["rows"][0]["warnings"][0], "relay");
    }

    // covers: R267
    #[test]
    fn revision_receipts_mark_lagging_devices() {
        let mut rows = vec![
            health_row(&entry(11, "0.6.11", true, Some(PathKind::Direct), Some(1), true), Some("0.6.11"), 2000),
            health_row(&entry(12, "0.6.11", true, Some(PathKind::Relay), Some(1), false), Some("0.6.11"), 2000),
            health_row(&entry(13, "0.6.11", false, None, Some(1), false), Some("0.6.11"), 2000),
        ];
        let mut by_name = BTreeMap::new();
        by_name.insert("n11".to_string(), Some(5));
        by_name.insert("n12".to_string(), Some(4));
        apply_revisions(&mut rows, &by_name, Some(5));
        assert_eq!(rows[0].revision, Some(5));
        assert!(!rows[0].warnings.contains(&"revision".to_string()));
        assert_eq!(rows[1].revision, Some(4));
        assert!(rows[1].warnings.contains(&"revision".to_string()), "滞后设备应标 revision");
        assert_eq!(rows[2].revision, None);
        let text = render_table_with_revisions(&rows, Some(5));
        assert!(text.contains("基准 5") && text.contains("revision 告警") && text.contains("⚠ relay,revision"), "{text}");
        let value: serde_json::Value = serde_json::from_str(&render_json_with_revisions(&rows, Some(5))).unwrap();
        assert_eq!(value["baseline_revision"], 5);
        assert_eq!(value["rows"][1]["revision"], 4);
        assert_eq!(value["rows"][2]["revision"], serde_json::Value::Null);
    }

}
