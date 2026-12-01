//! R124 management reads. Every source is scoped to this target's own observations.

use crate::{Node, System, Transport};
use nexus_core_proto::Timestamp;
use nexus_wire::flow::FlowOutcome;
use nexus_wire::management::{
    AppSelector, ApplicationObservation, EventCursor, EventLevel, ManagedEvent, ManagedEventPage,
    ManagedState, NetworkLink, PeerObservation, Platform, PolicyOperation, PolicyOperationStatus,
    StateView, TrafficObservation,
};
use nexus_wire::{IfaceInfo, PathInfo};
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};

const MAX_EVENTS: usize = 512;
const MAX_PAGE: usize = 100;
const DEFAULT_PAGE: usize = 50;

pub(crate) struct ManagedObservations {
    events: RefCell<EventLog>,
    previous_network: RefCell<Option<Vec<NetworkLink>>>,
}

impl ManagedObservations {
    pub(crate) fn new(system: &impl System) -> Self {
        let mut boot = [0; 8];
        system.random(&mut boot);
        Self {
            events: RefCell::new(EventLog::new(u64::from_le_bytes(boot))),
            previous_network: RefCell::new(None),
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
    ) -> ManagedEventPage {
        let limit = bounded_limit(limit);
        let earliest = self.entries.front().map_or(self.sequence, |e| e.sequence - 1);
        let gap = cursor.is_some_and(|c| {
            c.boot != self.boot || c.sequence < earliest || c.sequence > self.sequence
        });
        let matches = |item: &&ManagedEvent| {
            level.is_none_or(|minimum| item.level >= minimum)
                && module.is_none_or(|name| item.module == name)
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
    pub(crate) fn managed_state(
        &self,
        view: StateView,
        limit: u32,
        active_revision: u64,
        platform: Platform,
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
                let mut flows = self.flow_records(limit as u32);
                for flow in &mut flows {
                    // Explanatory strings can contain addresses supplied by a local policy.
                    flow.decision_detail = None;
                    flow.path_id = None;
                }
                ManagedState::Flows { observed_at: now, flows }
            }
            StateView::Peers => {
                let peers = self
                    .roster()
                    .into_iter()
                    .flat_map(|roster| roster.devices)
                    .filter(|device| device.node_id != self.me())
                    .take(limit)
                    .map(|device| {
                        let paths = self.transport.paths(device.node_id);
                        // Path lists alone do not identify the active path when multipath is in use.
                        let path = match paths.as_slice() {
                            [only] => Some(only),
                            _ => None,
                        };
                        PeerObservation {
                            node: device.node_id,
                            name: device.name,
                            path: path.map(|p| p.kind),
                            transport_rtt_ms: path.and_then(sampled_rtt_ms),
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
                        let paths = self.transport.paths(device.node_id);
                        let bytes = (!paths.is_empty()).then(|| {
                            paths.iter().fold((0u64, 0u64), |(tx, rx), path| {
                                (tx.saturating_add(path.tx_bytes), rx.saturating_add(path.rx_bytes))
                            })
                        });
                        TrafficObservation {
                            // Counters cover currently observed transport paths, which may change
                            // during this daemon's lifetime when a peer reconnects.
                            scope: "current_transport_paths".into(),
                            peer: Some(device.node_id),
                            started_at: self.started_at,
                            sent_bytes: bytes.map(|(tx, _)| tx),
                            received_bytes: bytes.map(|(_, rx)| rx),
                        }
                    })
                    .collect();
                ManagedState::Traffic { observed_at: now, counters }
            }
        }
    }

    pub(crate) fn managed_events(
        &self,
        cursor: Option<EventCursor>,
        limit: u32,
        level: Option<EventLevel>,
        module: Option<&str>,
    ) -> ManagedEventPage {
        self.managed_observations.events.borrow().page(cursor, limit, level, module)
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

    pub(crate) fn record_managed_flow_event(&self, outcome: FlowOutcome) {
        let kind = match outcome {
            FlowOutcome::Blocked => "flow_blocked",
            FlowOutcome::Failed => "flow_failed",
            _ => return,
        };
        self.record_managed_event(EventLevel::Warning, "forwarding", kind, None, None);
    }

    pub(super) fn record_managed_event(
        &self,
        level: EventLevel,
        module: &'static str,
        kind: &'static str,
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
    fn filtered_pages_preserve_unread_matches_and_advance_past_filtered_tail() {
        let mut log = EventLog::new(7);
        let cursor = Some(log.page(None, 0, None, None).next_cursor);
        log.push(event(EventLevel::Info, "forwarding"));
        log.push(event(EventLevel::Warning, "forwarding"));
        log.push(event(EventLevel::Error, "policy"));
        log.push(event(EventLevel::Error, "forwarding"));
        log.push(event(EventLevel::Info, "network"));
        let first = log.page(cursor, 1, Some(EventLevel::Warning), Some("forwarding"));
        assert_eq!(first.items[0].sequence, 2);
        assert_eq!(first.next_cursor.sequence, 2);
        let second = log.page(Some(first.next_cursor), 1, Some(EventLevel::Warning), Some("forwarding"));
        assert_eq!(second.items[0].sequence, 4);
        assert_eq!(second.next_cursor.sequence, 5);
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
            let page = log.page(Some(cursor), u32::MAX, None, None);
            assert!(page.gap);
            assert_eq!(page.items.len(), MAX_PAGE);
            assert_eq!(page.next_cursor, EventCursor { boot: 9, sequence: MAX_EVENTS as u64 + 1 });
            assert!(page.items.windows(2).all(|w| w[0].sequence + 1 == w[1].sequence));
        }
        let empty = log.page(Some(EventCursor { boot: 9, sequence: 1 }), 5, Some(EventLevel::Error), None);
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
