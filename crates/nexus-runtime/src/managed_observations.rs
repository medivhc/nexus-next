//! R124 management reads. Every source is scoped to this target's own observations.

use crate::{Node, System, Transport};
use nexus_core_proto::{NodeId, Timestamp};
use nexus_fabric::ManagedTransportPath;
use nexus_wire::flow::FlowOutcome;
use nexus_wire::management::{
    AppSelector, ApplicationObservation, EventCursor, EventLevel, ExitPolicyObservation, ManagedEvent,
    ManagedEventPage, ManagedState, NetworkLink, PeerObservation, PeerPathObservation, Platform,
    PolicyOperation, PolicyOperationStatus, StateView, TrafficObservation,
};
use nexus_wire::{CtlResponse, IfaceInfo, PathInfo};
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;
use tokio::time::Instant;

const MAX_EVENTS: usize = 512;
const MAX_PAGE: usize = 100;
const DEFAULT_PAGE: usize = 50;
const MAX_PEER_PATHS: usize = 16;
const MAX_TRAFFIC_WINDOWS: usize = 256;
const MIN_TRAFFIC_INTERVAL: Duration = Duration::from_millis(100);
const MAX_TRAFFIC_INTERVAL: Duration = Duration::from_secs(30);

pub(crate) struct ManagedObservations {
    events: RefCell<EventLog>,
    previous_network: RefCell<Option<Vec<NetworkLink>>>,
    traffic_windows: RefCell<TrafficWindows>,
}

impl ManagedObservations {
    pub(crate) fn new(system: &impl System) -> Self {
        let mut boot = [0; 8];
        system.random(&mut boot);
        Self {
            events: RefCell::new(EventLog::new(u64::from_le_bytes(boot))),
            previous_network: RefCell::new(None),
            traffic_windows: RefCell::new(TrafficWindows::default()),
        }
    }
}

struct EventLog {
    boot: u64,
    sequence: u64,
    entries: VecDeque<ManagedEvent>,
}

impl EventLog {
    fn new(boot: u64) -> Self {
        Self {
            boot,
            sequence: 0,
            entries: VecDeque::new(),
        }
    }

    fn push(&mut self, mut event: ManagedEvent) {
        self.sequence += 1;
        event.sequence = self.sequence;
        if self.entries.len() == MAX_EVENTS {
            self.entries.pop_front();
        }
        self.entries.push_back(event);
    }

    fn page(
        &self,
        cursor: Option<EventCursor>,
        limit: u32,
        level: Option<EventLevel>,
        module: Option<&str>,
        since: Option<Timestamp>,
        until: Option<Timestamp>,
    ) -> ManagedEventPage {
        let limit = bounded_limit(limit);
        let earliest = self.entries.front().map_or(self.sequence, |e| e.sequence - 1);
        let gap = cursor.is_some_and(|c| {
            c.boot != self.boot || c.sequence < earliest || c.sequence > self.sequence
        });
        let matches = |item: &&ManagedEvent| {
            level.is_none_or(|minimum| item.level >= minimum)
                && module.is_none_or(|name| item.module == name)
                && since.is_none_or(|minimum| item.observed_at >= minimum)
                && until.is_none_or(|maximum| item.observed_at < maximum)
        };
        let mut items = if let Some(cursor) = cursor.filter(|_| !gap) {
            self.entries
                .iter()
                .filter(|e| e.sequence > cursor.sequence)
                .filter(matches)
                .take(limit.saturating_add(1))
                .cloned()
                .collect::<Vec<_>>()
        } else {
            let mut recent = self.entries.iter().rev().filter(matches).take(limit).cloned().collect::<Vec<_>>();
            recent.reverse();
            recent
        };
        let more = items.len() > limit;
        items.truncate(limit);
        let next_sequence = if more {
            items.last().map_or(self.sequence, |last| last.sequence)
        } else {
            // Rows excluded by the filter are consumed too, so empty pages can make progress.
            self.sequence
        };
        ManagedEventPage {
            next_cursor: EventCursor { boot: self.boot, sequence: next_sequence },
            gap,
            items,
        }
    }
}

/// Only local bookkeeping uses connection and path identities. Socket and relay
/// addresses never enter management responses. Including them in the identity
/// invalidates a rate window when one QUIC path ID migrates to another address.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct CounterIdentity {
    connection: u64,
    path: String,
    local: String,
    remote: String,
}

struct CounterWindow {
    sampled_at: Instant,
    counters: BTreeMap<CounterIdentity, (u64, u64)>,
}

#[derive(Default)]
struct TrafficWindows(VecDeque<(NodeId, CounterWindow)>);

impl TrafficWindows {
    fn observe(
        &mut self,
        peer: NodeId,
        started_at: Timestamp,
        now: Instant,
        paths: &[ManagedTransportPath],
    ) -> TrafficObservation {
        let mut result = TrafficObservation {
            scope: "current_transport_paths".into(),
            peer: Some(peer),
            started_at,
            sent_bytes: None,
            received_bytes: None,
            sample_interval_ms: None,
            sent_bytes_per_sec: None,
            received_bytes_per_sec: None,
        };
        let previous = self.0.iter().position(|(id, _)| *id == peer).and_then(|i| self.0.remove(i));
        if paths.is_empty() {
            return result;
        }
        let (sent, received) = paths.iter().fold((0u64, 0u64), |(tx, rx), p| {
            (tx.saturating_add(p.path.tx_bytes), rx.saturating_add(p.path.rx_bytes))
        });
        result.sent_bytes = Some(sent);
        result.received_bytes = Some(received);

        if paths.len() > MAX_PEER_PATHS {
            return result;
        }
        let counters: Option<BTreeMap<_, _>> = paths.iter().map(|p| {
            let (connection, path) = p.generation.as_ref()?;
            Some((
                CounterIdentity {
                    connection: *connection,
                    path: path.clone(),
                    local: p.path.local.clone(),
                    remote: p.path.remote.clone(),
                },
                (p.path.tx_bytes, p.path.rx_bytes),
            ))
        }).collect();
        let Some(counters) = counters.filter(|items| items.len() == paths.len()) else {
            return result;
        };

        let mut window = CounterWindow { sampled_at: now, counters };
        if let Some((_, previous)) = previous {
            let elapsed = now.saturating_duration_since(previous.sampled_at);
            if elapsed <= MAX_TRAFFIC_INTERVAL {
                if let Some((sent, received)) = counter_delta(&previous.counters, &window.counters) {
                    if elapsed < MIN_TRAFFIC_INTERVAL {
                        // Keep the old baseline when callers poll faster than a useful sample.
                        window = previous;
                    } else {
                        let bytes_per_sec = |bytes: u128| {
                            u64::try_from(bytes * 1_000_000_000 / elapsed.as_nanos()).unwrap_or(u64::MAX)
                        };
                        result.sample_interval_ms = Some(elapsed.as_millis() as u64);
                        result.sent_bytes_per_sec = Some(bytes_per_sec(sent));
                        result.received_bytes_per_sec = Some(bytes_per_sec(received));
                    }
                }
            }
        }
        if self.0.len() == MAX_TRAFFIC_WINDOWS {
            self.0.pop_front();
        }
        self.0.push_back((peer, window));
        result
    }
}

fn counter_delta(
    old: &BTreeMap<CounterIdentity, (u64, u64)>,
    new: &BTreeMap<CounterIdentity, (u64, u64)>,
) -> Option<(u128, u128)> {
    if old.len() != new.len() {
        return None;
    }
    new.iter().try_fold((0u128, 0u128), |(tx, rx), (key, (sent, received))| {
        let (previous_sent, previous_received) = old.get(key)?;
        Some((tx + u128::from(sent.checked_sub(*previous_sent)?), rx + u128::from(received.checked_sub(*previous_received)?)))
    })
}

fn flow_event_kind(outcome: FlowOutcome, error_code: Option<&str>) -> Option<String> {
    let base = match outcome {
        FlowOutcome::Blocked => "flow_blocked",
        FlowOutcome::Failed => "flow_failed",
        _ => return None,
    };
    // ManagedEvent 是 postcard 位置编码，不能随意加字段；失败原因拼进 kind，
    // 远程诊断（如 manage events）才能区分 unreachable / connection_refused /
    // dns_resolution_failed / transfer_failed，而不是一串无细节的 flow_failed。
    // error_code 只来自内部固定词表，仍做字符白名单防止意外内容进入事件流。
    Some(match error_code.filter(|code| {
        !code.is_empty()
            && code.len() <= 64
            && code.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    }) {
        Some(code) => format!("{base}:{code}"),
        None => base.to_string(),
    })
}

fn bounded_limit(limit: u32) -> usize {
    if limit == 0 {
        DEFAULT_PAGE
    } else {
        (limit as usize).min(MAX_PAGE)
    }
}

fn interface_links(interfaces: &[IfaceInfo]) -> Vec<NetworkLink> {
    interfaces
        .iter()
        .map(|iface| NetworkLink {
            name: iface.name.clone(),
            // Interface names are not reliable evidence of their active link type.
            transport: None,
            metered: Some(iface.metered),
            validated: None,
            active: None,
        })
        .collect()
}

fn sampled_rtt_ms(path: &PathInfo) -> Option<u64> {
    // A transport may supply an initial RTT estimate before receiving any packets.
    (path.rtt_us != 0 && path.rx_bytes != 0).then(|| path.rtt_us.div_ceil(1000))
}

impl<T: Transport, S: System> Node<T, S> {
    pub(crate) async fn managed_state(
        &self,
        view: StateView,
        limit: u32,
        active_revision: u64,
        platform: Platform,
        flow_cursor: Option<EventCursor>,
    ) -> ManagedState {
        let now = self.system.now();
        let limit = bounded_limit(limit);
        match view {
            StateView::Summary => ManagedState::Summary {
                info: self.info(),
                platform,
                active_revision,
                vpn_active: self.managed_platform_snapshot().vpn_active,
            },
            StateView::Network => {
                let snapshot = self.managed_platform_snapshot();
                let (observed_at, mut links) = if snapshot.network_observed_at.is_some()
                    || !snapshot.network_links.is_empty()
                {
                    (snapshot.network_observed_at.unwrap_or(now), snapshot.network_links)
                } else {
                    let overrides = self.metered.borrow();
                    (now, interface_links(&self.transport.interfaces(&overrides)))
                };
                self.note_managed_network_links(&links);
                links.truncate(limit);
                ManagedState::Network { observed_at, links }
            }
            StateView::Applications => {
                let mut apps = BTreeMap::new();
                for selector in self.managed_platform_snapshot().apps {
                    apps.insert(selector, (None, true));
                }
                for flow in self.flow_records(0) {
                    let Some(app_id) = flow.app_id else { continue };
                    let selector = match platform {
                        Platform::Android => AppSelector::AndroidPackage(app_id),
                        Platform::Linux => AppSelector::LinuxService(app_id),
                        Platform::Other => continue,
                    };
                    let entry = apps.entry(selector).or_insert((None, false));
                    let seen_at = Timestamp(flow.observed_at);
                    entry.0 = Some(entry.0.map_or(seen_at, |previous: Timestamp| previous.max(seen_at)));
                }
                let mut apps = apps
                    .into_iter()
                    .map(|(selector, (last_flow_at, visible_or_managed))| ApplicationObservation {
                        selector,
                        last_flow_at,
                        visible_or_managed,
                    })
                    .collect::<Vec<_>>();
                apps.sort_by_key(|app| std::cmp::Reverse(app.last_flow_at));
                apps.truncate(limit);
                ManagedState::Applications { observed_at: now, apps }
            }
            StateView::Flows => {
                let boot = self.managed_observations.events.borrow().boot;
                let (mut flows, next_cursor, gap) = self.flow_observations.borrow().page(flow_cursor, boot, limit);
                for flow in &mut flows {
                    // Explanatory strings can contain addresses supplied by a local policy.
                    flow.decision_detail = None;
                    flow.path_id = None;
                }
                ManagedState::Flows { observed_at: now, flows, next_cursor, gap }
            }
            StateView::Peers => {
                let peers = self
                    .roster()
                    .into_iter()
                    .flat_map(|roster| roster.devices)
                    .filter(|device| device.node_id != self.me())
                    .take(limit)
                    .map(|device| {
                        let samples = self.transport.managed_paths(device.node_id);
                        let mut selected_paths = samples.iter().filter(|p| p.selected == Some(true));
                        let selected = selected_paths.next().filter(|_| selected_paths.next().is_none());
                        PeerObservation {
                            node: device.node_id,
                            name: device.name,
                            path: selected.map(|p| p.path.kind),
                            transport_rtt_ms: selected.and_then(|p| sampled_rtt_ms(&p.path)),
                            paths: samples.iter().take(MAX_PEER_PATHS).map(|sample| {
                                let path = &sample.path;
                                PeerPathObservation {
                                    path: path.kind,
                                    selected: sample.selected,
                                    transport_rtt_ms: sampled_rtt_ms(path),
                                    sent_bytes: path.tx_bytes,
                                    received_bytes: path.rx_bytes,
                                    lost_packets: path.lost_packets,
                                    metered: path.metered,
                                }
                            }).collect(),
                        }
                    })
                    .collect();
                ManagedState::Peers { observed_at: now, peers }
            }
            StateView::Traffic => {
                let counters = self
                    .roster()
                    .into_iter()
                    .flat_map(|roster| roster.devices)
                    .filter(|device| device.node_id != self.me())
                    .take(limit)
                    .map(|device| {
                        let paths = self.transport.managed_paths(device.node_id);
                        self.managed_observations.traffic_windows.borrow_mut().observe(
                            device.node_id,
                            self.started_at,
                            Instant::now(),
                            &paths,
                        )
                    })
                    .collect();
                ManagedState::Traffic { observed_at: now, counters }
            }
            StateView::Services => {
                let services = self.services.borrow().iter().take(limit)
                    .filter_map(|published| self.publisher_health(&published.name).ok())
                    .collect();
                ManagedState::Services { observed_at: now, services }
            }
            StateView::Exits => {
                let tags = match self.ctl_exit_tags() {
                    CtlResponse::ExitTags(tags) => tags.into_iter().take(limit).collect(),
                    _ => Vec::new(),
                };
                let policies = match self.ctl_exit_policy_list() {
                    CtlResponse::ExitPolicies(policies) => policies.into_iter().take(limit)
                        .map(|policy| ExitPolicyObservation {
                            decision: self.exit_policy_decide(&policy.name).ok().map(Into::into),
                            name: policy.name,
                        })
                        .collect(),
                    _ => Vec::new(),
                };
                ManagedState::Exits {
                    observed_at: now,
                    local_enabled: self.exit_enabled.get(),
                    tags,
                    policies,
                }
            }
            StateView::Runtime => {
                let launch = self.daemon_launch();
                let unavailable = launch.is_none().then(|| {
                    if platform == Platform::Android {
                        "Android 应用内运行，没有命令行启动参数；VPN 与分流设置见应用首页".to_string()
                    } else {
                        "这个运行环境没有提供常驻程序启动参数（不是用 nexus daemon 命令行启动的）".to_string()
                    }
                });
                ManagedState::Runtime { observed_at: now, launch, unavailable }
            }
            StateView::Proxy => {
                // 提供者可能查询本地引擎控制面（带超时），先取出句柄再 await，不持 Ref 跨 await。
                let managed_platform = self.managed_platform.borrow().clone();
                let proxy = match managed_platform {
                    Some(adapter) => adapter.proxy_status().await,
                    None => None,
                };
                let unavailable = proxy.is_none().then(|| {
                    if platform == Platform::Android {
                        "Android 应用内运行时不读取桌面版代理引擎状态文件；模式与规则数请在 App 代理页查看"
                            .to_string()
                    } else {
                        "这个运行环境没有接入本机代理引擎状态（未通过 nexus daemon 启动，或未使用代理引擎）"
                            .to_string()
                    }
                });
                ManagedState::Proxy { observed_at: now, proxy, unavailable }
            }
        }
    }

    pub(crate) fn managed_events(
        &self,
        cursor: Option<EventCursor>,
        limit: u32,
        level: Option<EventLevel>,
        module: Option<&str>,
        since: Option<Timestamp>,
        until: Option<Timestamp>,
    ) -> ManagedEventPage {
        self.managed_observations.events.borrow().page(cursor, limit, level, module, since, until)
    }

    pub(crate) fn observe_managed_interfaces(&self, interfaces: &[IfaceInfo]) {
        let snapshot = self.managed_platform_snapshot();
        if snapshot.network_observed_at.is_none() && snapshot.network_links.is_empty() {
            self.note_managed_network_links(&interface_links(interfaces));
        }
    }

    pub(crate) fn note_managed_network_links(&self, links: &[NetworkLink]) {
        let mut current = links.to_vec();
        current.sort_by(|a, b| a.name.cmp(&b.name));
        let mut previous = self.managed_observations.previous_network.borrow_mut();
        if previous.as_ref() == Some(&current) {
            return;
        }
        *previous = Some(current);
        self.record_managed_event(EventLevel::Info, "network", "links_observed", None, None);
    }

    pub(crate) fn record_managed_policy_event(&self, operation: &PolicyOperation) {
        let (level, kind) = match operation.status {
            PolicyOperationStatus::Queued => (EventLevel::Info, "policy_queued"),
            PolicyOperationStatus::AwaitingLocalConfirmation => (EventLevel::Info, "awaiting_local_confirmation"),
            PolicyOperationStatus::Applied => (EventLevel::Info, "policy_applied"),
            PolicyOperationStatus::Rejected => (EventLevel::Warning, "policy_rejected"),
        };
        self.record_managed_event(level, "policy", kind, Some(operation.operation_id), Some(operation.active_revision));
    }

    pub(crate) fn record_managed_flow_event(&self, outcome: FlowOutcome, error_code: Option<&str>) {
        let Some(kind) = flow_event_kind(outcome, error_code) else {
            return;
        };
        self.record_managed_event(EventLevel::Warning, "forwarding", &kind, None, None);
    }

    pub(super) fn record_managed_event(
        &self,
        level: EventLevel,
        module: &'static str,
        kind: &str,
        operation_id: Option<[u8; 16]>,
        active_revision: Option<u64>,
    ) {
        self.managed_observations.events.borrow_mut().push(ManagedEvent {
            sequence: 0,
            observed_at: self.system.now(),
            level,
            module: module.into(),
            kind: kind.into(),
            operation_id,
            active_revision,
        });
    }
}

#[cfg(test)]
mod tests {
    // covers: R124
    use super::*;

    fn event(level: EventLevel, module: &str) -> ManagedEvent {
        ManagedEvent {
            sequence: 0,
            observed_at: Timestamp(1),
            level,
            module: module.into(),
            kind: "observed".into(),
            operation_id: None,
            active_revision: None,
        }
    }

    #[test]
    fn flow_event_kind_carries_sanitized_error_code() {
        assert_eq!(
            flow_event_kind(FlowOutcome::Failed, Some("unreachable")).as_deref(),
            Some("flow_failed:unreachable")
        );
        assert_eq!(
            flow_event_kind(FlowOutcome::Blocked, Some("rule_rejected")).as_deref(),
            Some("flow_blocked:rule_rejected")
        );
        assert_eq!(flow_event_kind(FlowOutcome::Failed, None).as_deref(), Some("flow_failed"));
        // 白名单外的内容不进事件流。
        assert_eq!(
            flow_event_kind(FlowOutcome::Failed, Some("host example.com:443")).as_deref(),
            Some("flow_failed")
        );
        assert_eq!(flow_event_kind(FlowOutcome::Established, Some("unreachable")), None);
    }

    #[test]
    fn filtered_pages_preserve_unread_matches_and_advance_past_filtered_tail() {
        let mut log = EventLog::new(7);
        let cursor = Some(log.page(None, 0, None, None, None, None).next_cursor);
        log.push(event(EventLevel::Info, "forwarding"));
        log.push(event(EventLevel::Warning, "forwarding"));
        log.push(event(EventLevel::Error, "policy"));
        log.push(event(EventLevel::Error, "forwarding"));
        log.push(event(EventLevel::Info, "network"));
        let first = log.page(cursor, 1, Some(EventLevel::Warning), Some("forwarding"), None, None);
        assert_eq!(first.items[0].sequence, 2);
        assert_eq!(first.next_cursor.sequence, 2);
        let second = log.page(Some(first.next_cursor), 1, Some(EventLevel::Warning), Some("forwarding"), None, None);
        assert_eq!(second.items[0].sequence, 4);
        assert_eq!(second.next_cursor.sequence, 5);
    }

    #[test]
    fn time_window_includes_the_start_and_excludes_the_end() {
        let mut log = EventLog::new(7);
        for time in [99, 100, 110, 120] {
            log.push(ManagedEvent { observed_at: Timestamp(time), ..event(EventLevel::Info, "network") });
        }
        let page = log.page(None, 10, None, None, Some(Timestamp(100)), Some(Timestamp(120)));
        assert_eq!(page.items.iter().map(|item| item.sequence).collect::<Vec<_>>(), [2, 3]);
        assert_eq!(page.next_cursor.sequence, 4);
    }

    #[test]
    fn boot_reset_and_eviction_are_gaps_with_bounded_ordered_history() {
        let mut log = EventLog::new(9);
        for _ in 0..=MAX_EVENTS {
            log.push(event(EventLevel::Info, "network"));
        }
        assert_eq!(log.entries.len(), MAX_EVENTS);
        for cursor in [
            EventCursor { boot: 8, sequence: 1 },
            EventCursor { boot: 9, sequence: 0 },
            EventCursor { boot: 9, sequence: u64::MAX },
        ] {
            let page = log.page(Some(cursor), u32::MAX, None, None, None, None);
            assert!(page.gap);
            assert_eq!(page.items.len(), MAX_PAGE);
            assert_eq!(page.next_cursor, EventCursor { boot: 9, sequence: MAX_EVENTS as u64 + 1 });
            assert!(page.items.windows(2).all(|w| w[0].sequence + 1 == w[1].sequence));
        }
        let empty = log.page(Some(EventCursor { boot: 9, sequence: 1 }), 5, Some(EventLevel::Error), None, None, None);
        assert!(!empty.gap);
        assert!(empty.items.is_empty());
        assert_eq!(empty.next_cursor.sequence, MAX_EVENTS as u64 + 1);
    }

    #[test]
    fn interface_state_omits_addresses_and_does_not_infer_active_transport() {
        let links = interface_links(&[IfaceInfo {
            name: "wlan0".into(),
            addrs: vec!["10.1.2.99".into()],
            metered: true,
            auto_metered: true,
            setting: None,
        }]);
        assert_eq!(links[0].name, "wlan0");
        assert_eq!(links[0].metered, Some(true));
        assert_eq!(links[0].transport, None);
        assert_eq!(links[0].active, None);
        assert!(!format!("{links:?}").contains("10.1.2.99"));
    }
}
