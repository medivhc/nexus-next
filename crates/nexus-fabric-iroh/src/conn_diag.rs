//! 连接诊断事件（R174）：每条连接建立、路径变化、断开时记一条 [`nexus_fabric::diag`] 事件。
//!
//! 只记对端节点号（前 8 位）、方向、协议、路径类型与地址、存活时间和断开原因；不记流内容。

use iroh::endpoint::{Connection as IrohConnection, ConnectionError, PathEvent};
use iroh::TransportAddr;
use nexus_core_proto::NodeId;
use nexus_fabric::diag;
use serde_json::json;
use std::time::Instant;

/// 断开原因分类：`local`（本机关闭）、`peer`（对端主动关闭或重置）、`network`（超时等网络原因）、`protocol`（协议错误）。
pub(crate) fn close_by(error: &ConnectionError) -> &'static str {
    match error {
        ConnectionError::LocallyClosed => "local",
        ConnectionError::ApplicationClosed(_) | ConnectionError::ConnectionClosed(_) | ConnectionError::Reset => "peer",
        ConnectionError::TimedOut => "network",
        _ => "protocol",
    }
}

/// 给人看的断开原因（中文提示 + 原始错误）。
pub(crate) fn close_hint(error: &ConnectionError) -> String {
    let hint = match error {
        ConnectionError::LocallyClosed => "本机关闭了连接",
        ConnectionError::ApplicationClosed(_) => "对端关闭了连接",
        ConnectionError::ConnectionClosed(_) => "对端的 QUIC 栈中止了连接",
        ConnectionError::Reset => "对端重置（多半是对端重启或换了进程）",
        ConnectionError::TimedOut => "空闲超时：一段时间收不到对端任何包（网络断开、被系统冻结或中继不通）",
        ConnectionError::VersionMismatch => "QUIC 版本不兼容",
        ConnectionError::TransportError(_) => "传输层错误",
        ConnectionError::CidsExhausted => "连接号用尽",
    };
    format!("{hint}（{error}）")
}

fn addr_kind(addr: &TransportAddr) -> &'static str {
    match addr {
        TransportAddr::Relay(_) => "relay",
        TransportAddr::Ip(_) => "direct",
        _ => "custom",
    }
}

/// 记下连接建立，并在后台跟着它的路径事件，直到断开再记下原因与存活时间。
pub(crate) fn watch(conn: &IrohConnection, dir: &'static str) {
    let peer = NodeId(*conn.remote_id().as_bytes()).short();
    let alpn = String::from_utf8_lossy(conn.alpn()).into_owned();
    let id = conn.stable_id();
    let selected = conn.paths().iter().find(|p| p.is_selected()).map(|p| (addr_kind(p.remote_addr()), p.remote_addr().to_string()));
    diag::emit(
        "conn.open",
        json!({
            "peer": peer, "dir": dir, "alpn": alpn, "conn": id,
            "path": selected.as_ref().map(|s| s.0), "remote": selected.as_ref().map(|s| s.1.clone()),
        }),
    );
    let conn = conn.clone();
    let started = Instant::now();
    tokio::spawn(async move {
        use futures_util::StreamExt;
        let mut events = conn.path_events();
        let mut last_kind = selected.map(|s| s.0);
        let mut switches = 0u32;
        // R292：每 30s 最多采一次选中路径 RTT/rx，用于区分链路慢与排队/overhead。
        let mut rtt_tick = tokio::time::interval(std::time::Duration::from_secs(30));
        rtt_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        rtt_tick.tick().await;
        loop {
            let event = tokio::select! {
                event = events.next() => event,
                _ = rtt_tick.tick() => {
                    if let Some(path) = conn.paths().into_iter().find(|p| p.is_selected()) {
                        let stats = path.stats();
                        let remote = path.remote_addr();
                        let relay = match &remote {
                            TransportAddr::Relay(url) => Some(url.to_string()),
                            _ => None,
                        };
                        diag::emit(
                            "path.rtt",
                            json!({
                                "peer": peer, "conn": id, "path": addr_kind(remote),
                                "relay": relay, "rtt_ms": stats.rtt.as_millis() as u64,
                                "rx_bytes": stats.udp_rx.bytes,
                            }),
                        );
                    }
                    continue;
                }
            };
            let Some(event) = event else { break };
            match event {
                PathEvent::Selected { remote_addr, .. } => {
                    let kind = addr_kind(&remote_addr);
                    if last_kind != Some(kind) {
                        switches += 1;
                    }
                    let switch_info = iroh::nexus_last_path_switch_info(&remote_addr);
                    let live_rtt = conn
                        .paths()
                        .into_iter()
                        .find(|p| p.is_selected())
                        .map(|p| p.stats().rtt.as_millis().min(u64::MAX as u128) as u64);
                    let rtt_ms = switch_info.as_ref().map(|(_, rtt)| *rtt).or(live_rtt);
                    let reason = switch_info
                        .map(|(reason, _)| reason)
                        .unwrap_or_else(|| "observed".to_string());
                    diag::emit(
                        "path.selected",
                        json!({
                            "peer": peer, "conn": id, "path": kind, "from": last_kind,
                            "remote": remote_addr.to_string(), "rtt_ms": rtt_ms, "reason": reason,
                        }),
                    );
                    last_kind = Some(kind);
                }
                PathEvent::Closed { remote_addr, last_stats, .. } => {
                    diag::emit(
                        "path.closed",
                        json!({
                            "peer": peer, "conn": id, "path": addr_kind(&remote_addr), "remote": remote_addr.to_string(),
                            "rtt_ms": last_stats.rtt.as_millis() as u64, "lost": last_stats.lost_packets,
                        }),
                    );
                }
                PathEvent::Opened { remote_addr, .. } => {
                    diag::emit("path.opened", json!({ "peer": peer, "conn": id, "path": addr_kind(&remote_addr), "remote": remote_addr.to_string() }));
                }
                _ => {}
            }
        }
        let error = conn.closed().await;
        diag::emit(
            "conn.close",
            json!({
                "peer": peer, "dir": dir, "alpn": alpn, "conn": id,
                "lived_ms": started.elapsed().as_millis() as u64,
                "by": close_by(&error), "reason": close_hint(&error),
                "last_path": last_kind, "path_switches": switches,
            }),
        );
    });
}

/// 跟着本机 home relay 的状态：连上、断开（带错误）都记一条，直到端点关闭。
pub(crate) async fn watch_home_relay(ep: iroh::Endpoint) {
    use iroh::Watcher;
    let mut w = ep.home_relay_status();
    let mut last: Vec<(String, bool, Option<String>)> = Vec::new();
    loop {
        let now: Vec<(String, bool, Option<String>)> = w
            .get()
            .iter()
            .map(|s| (s.url().to_string(), s.is_connected(), s.last_error().map(|e| format!("{e:#}"))))
            .collect();
        for (url, connected, error) in &now {
            let before = last.iter().find(|(u, ..)| u == url);
            if before.map(|(_, c, e)| (*c, e)) != Some((*connected, error)) {
                diag::emit(
                    if *connected { "relay.home.connected" } else { "relay.home.disconnected" },
                    json!({ "relay": url, "error": error }),
                );
            }
        }
        for (url, ..) in last.iter().filter(|(u, ..)| !now.iter().any(|(n, ..)| n == u)) {
            diag::emit("relay.home.removed", json!({ "relay": url }));
        }
        last = now;
        if w.updated().await.is_err() {
            return;
        }
    }
}

/// 拨号失败。
pub(crate) fn dial_failed(peer: NodeId, alpn: &[u8], error: &dyn std::fmt::Display, hint_known: bool) {
    diag::emit(
        "conn.dial_failed",
        json!({
            "peer": peer.short(), "alpn": String::from_utf8_lossy(alpn), "reason": error.to_string(),
            "address_known": hint_known,
        }),
    );
}

/// 对方连进来但握手失败或被拒绝。
/// 连进来的连接在握手前能看到的来路：直连的 IP、经中继时的中继地址和对方节点号，以及对方要的协议。
/// 握手失败时只有这些能说明是谁在连（R174）。
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct IncomingFrom {
    pub path: &'static str,
    pub remote: String,
    pub peer: Option<String>,
    pub alpn: Vec<String>,
}

impl IncomingFrom {
    pub(crate) fn of(incoming: &iroh::endpoint::Incoming) -> Self {
        use iroh::endpoint::IncomingAddr;
        let (path, remote, peer) = match incoming.remote_addr() {
            IncomingAddr::Ip(ip) => ("direct", format!("ip:{ip}"), None),
            IncomingAddr::Relay { url, endpoint_id } => {
                ("relay", format!("relay:{url}"), Some(NodeId(*endpoint_id.as_bytes()).short()))
            }
            IncomingAddr::Custom(_) => ("transit", "transit".to_string(), None),
            #[allow(unreachable_patterns)]
            _ => ("unknown", String::new(), None),
        };
        let alpn = incoming
            .decrypt()
            .and_then(|d| d.alpns())
            .map(|alpns| alpns.filter_map(|a| a.ok()).map(|a| String::from_utf8_lossy(&a).into_owned()).collect())
            .unwrap_or_default();
        Self { path, remote, peer, alpn }
    }
}

/// 握手失败：带上来路，方便认出是哪台设备（比如还在按本机旧身份拨号的设备）。
pub(crate) fn handshake_failed((from, error): &(IncomingFrom, String)) {
    diag::emit(
        "conn.rejected",
        json!({
            "peer": from.peer,
            "path": from.path,
            "remote": from.remote,
            "alpn": from.alpn,
            "reason": format!("握手失败：{error}"),
        }),
    );
}

pub(crate) fn incoming_rejected(peer: Option<NodeId>, reason: &str) {
    diag::emit("conn.rejected", json!({ "peer": peer.map(|p| p.short()), "reason": reason }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn close_reasons_are_classified_for_humans() {
        assert_eq!(close_by(&ConnectionError::LocallyClosed), "local");
        assert_eq!(close_by(&ConnectionError::TimedOut), "network");
        assert_eq!(close_by(&ConnectionError::Reset), "peer");
        assert!(close_hint(&ConnectionError::TimedOut).contains("空闲超时"));
        assert!(close_hint(&ConnectionError::Reset).contains("reset by peer"));
    }
}
