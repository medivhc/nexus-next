//! Local R120 forwarding evidence. Only classified metadata enters the bounded ring.

use crate::{Device, Node, ProxyFail, TunRouting};
use nexus_core_proto::{NodeId, PathKind};
use nexus_fabric::Transport;
use nexus_net_core::route::{Decision, Matcher, Outbound};
use nexus_net_core::{Host, Target};
use nexus_sys::System;
use nexus_wire::flow::{FlowDecision, FlowOutcome, FlowPathKind, FlowProtocol};
use nexus_wire::management::EventCursor;
use std::collections::VecDeque;
use std::hash::{DefaultHasher, Hash, Hasher};

const MAX_OBSERVATIONS: usize = 256;

pub(crate) type SelectedPath = (Option<PathKind>, Option<String>);

/// The request carries its route snapshot while it awaits network I/O.
pub(crate) struct FlowTrace(FlowDecision);

pub(crate) struct FlowObservations {
    salt: [u8; 32],
    last_id: u64,
    entries: VecDeque<FlowDecision>,
}

impl FlowObservations {
    pub(crate) fn new(salt: [u8; 32]) -> Self {
        Self { salt, last_id: 0, entries: VecDeque::new() }
    }

    fn target(&self, target: &Target) -> String {
        let mut digest = DefaultHasher::new();
        self.salt.hash(&mut digest);
        let kind = match &target.host {
            Host::Name(name) => {
                name.trim_end_matches('.').to_ascii_lowercase().hash(&mut digest);
                "host"
            }
            Host::Ip(ip) => {
                ip.hash(&mut digest);
                "ip"
            }
        };
        let id = digest.finish();
        format!("{kind}#{id:016x}:{}", target.port)
    }

    fn record(&mut self, mut event: FlowDecision) -> u64 {
        self.last_id += 1;
        event.flow_id = self.last_id;
        if self.entries.len() == MAX_OBSERVATIONS {
            self.entries.pop_front();
        }
        self.entries.push_back(event);
        self.last_id
    }

    pub(crate) fn recent(&self, limit: u32) -> Vec<FlowDecision> {
        let limit = if limit == 0 {
            MAX_OBSERVATIONS
        } else {
            limit as usize
        };
        self.entries.iter().rev().take(limit).cloned().collect()
    }

    pub(crate) fn page(&self, cursor: Option<EventCursor>, boot: u64, limit: usize)
        -> (Vec<FlowDecision>, EventCursor, bool)
    {
        let oldest = self.entries.front().map_or(self.last_id, |flow| flow.flow_id - 1);
        let gap = cursor.is_some_and(|c| c.boot != boot || c.sequence < oldest || c.sequence > self.last_id);
        let (flows, sequence) = if let Some(after) = cursor.filter(|_| !gap) {
            let flows = self.entries.iter()
                .filter(|flow| flow.flow_id > after.sequence)
                .take(limit).cloned().collect::<Vec<_>>();
            let sequence = flows.last().map_or(self.last_id, |flow| flow.flow_id);
            (flows, sequence)
        } else {
            (self.recent(limit as u32), self.last_id)
        };
        (flows, EventCursor { boot, sequence }, gap)
    }

    pub(crate) fn get(&self, id: u64) -> Option<FlowDecision> {
        self.entries
            .iter()
            .rev()
            .find(|flow| flow.flow_id == id)
            .cloned()
    }

    fn update(&mut self, id: u64, outcome: FlowOutcome, error: Option<&str>) {
        if let Some(flow) = self
            .entries
            .iter_mut()
            .rev()
            .find(|flow| flow.flow_id == id)
        {
            flow.outcome = outcome;
            flow.error_code = error.map(str::to_owned);
        }
    }
}

impl FlowTrace {
    pub(crate) fn direct(&mut self, now: u64) {
        self.0.path_kind = Some(FlowPathKind::Direct);
        self.0.path_scope = Some("target".into());
        self.0.path_observed_at = Some(now);
    }

    pub(crate) fn overlay(&mut self, now: u64, (kind, id): SelectedPath) {
        self.0.path_observed_at = (kind.is_some() || id.is_some()).then_some(now);
        self.0.path_kind = kind.map(Into::into);
        self.0.path_id = id;
        self.0.path_scope = Some("overlay".into());
    }

    pub(crate) fn select_exit(&mut self, device: Option<&Device>) {
        self.0.exit_device = device.map(|d| d.name.clone());
        self.0.exit_identity = device.map(|d| d.node_id.to_string());
    }

    pub(crate) fn policy_exit_identity(&self) -> Option<NodeId> {
        self.0.exit_identity.as_ref().and_then(|id| id.parse().ok())
    }

    pub(crate) fn clear_exit(&mut self) {
        self.0.exit_device = None;
        self.0.exit_identity = None;
    }

    pub(crate) fn detail(&mut self, explanation: &str) {
        self.0.decision_detail = Some(explanation.chars().take(240).collect());
    }

    pub(crate) fn fallback(&mut self, reason: &str) {
        self.0.fallback_reason = Some(reason.into());
    }

    pub(crate) fn blocked(&mut self, code: &str) {
        self.0.outcome = FlowOutcome::Blocked;
        self.0.error_code = Some(code.into());
    }

    pub(crate) fn block_by_dns(&mut self, code: &'static str) {
        self.0.decision = "reject".into();
        self.0.decision_reason = "dns_policy".into();
        // The route matcher result is not a rule that was actually executed.
        self.0.matched_rule_id = None;
        self.0.matched_rule_kind = Some("dns".into());
        self.blocked(code);
    }

    pub(crate) fn note_upstream_boundary(&mut self) {
        self.detail("交给 SOCKS5 上游；其下游规则和实际代理节点未确认");
    }

    pub(crate) fn failure(&mut self, failure: &ProxyFail) {
        // Explicit fail-closed dispositions have already recorded a specific error.
        if self.0.error_code.is_some() {
            return;
        }
        match failure {
            ProxyFail::Rejected => self.blocked("rule_rejected"),
            ProxyFail::Denied(_) => self.blocked("authorization_denied"),
            ProxyFail::Unreachable(_) => self.0.error_code = Some("unreachable".into()),
            ProxyFail::Dns(_) => self.0.error_code = Some("dns_resolution_failed".into()),
            ProxyFail::Refused(_) => self.0.error_code = Some("connection_refused".into()),
        }
    }
}

fn outbound_kind(outbound: &Outbound) -> &'static str {
    match outbound {
        Outbound::Direct => "direct",
        Outbound::Reject => "reject",
        Outbound::Exit(_) => "fixed_exit",
        Outbound::Policy(_) => "exit_policy",
        Outbound::Adaptive(_) => "adaptive",
        Outbound::Socks5(_) => "socks5_upstream",
    }
}

fn matcher_kind(matcher: &Matcher) -> &'static str {
    match matcher {
        Matcher::Domain(_) => "domain",
        Matcher::DomainExact(_) => "domain_exact",
        Matcher::Cidr { .. } => "cidr",
    }
}

impl<T: Transport, S: System> Node<T, S> {
    pub(crate) fn flow_trace(
        &self,
        ingress: &str,
        protocol: FlowProtocol,
        target: &Target,
        app_id: Option<String>,
        decision: &Decision,
        app_override: bool,
    ) -> FlowTrace {
        let (kind, reason) = match decision {
            Decision::Service { .. } => ("published_service", "published_service"),
            Decision::Device { .. } => ("published_service", "device_port_group"),
            Decision::BadInternalName => ("reject", "invalid_internal_target"),
            Decision::Rule { outbound, .. } => (outbound_kind(outbound), "matched_rule"),
            Decision::Default(outbound) if app_override => {
                (outbound_kind(outbound), "android_application_policy")
            }
            Decision::Default(outbound) => (outbound_kind(outbound), "no_matching_rule"),
        };
        let rule_index = match decision {
            Decision::Rule { index, .. } => Some(*index),
            _ => None,
        };
        let matched_rule_kind = rule_index.and_then(|index| {
            self.routes
                .borrow()
                .rules
                .get(index)
                .map(|r| matcher_kind(&r.matcher).to_owned())
        });
        let mut trace = self.new_flow(target, protocol, ingress, app_id, kind, reason);
        trace.0.matched_rule_id = rule_index.map(|i| (i + 1) as u32);
        trace.0.matched_rule_kind = matched_rule_kind;
        let unified = match decision {
            Decision::Default(outbound) if !app_override => {
                self.unified_explanation(target, outbound)
            }
            _ => None,
        };
        if let Some(nexus_wire::RouteExplanation::Unified { index, .. }) = unified {
            trace.0.decision_reason = if index.is_some() {
                "unified_rule"
            } else {
                "unified_match"
            }
            .into();
            trace.0.matched_rule_id = index;
            trace.0.matched_rule_kind = index.map(|_| "unified".into());
        }
        trace
    }

    /// 带四层判定（R150）的连接记录：命中应用交叉规则时原因记为 `app_domain_rule`，规则编号是 `nexus route app ls` 的编号。
    pub(crate) fn flow_trace_layered(
        &self,
        ingress: &str,
        protocol: FlowProtocol,
        target: &Target,
        app_id: Option<String>,
        layered: &nexus_net_core::app_route::Layered,
    ) -> FlowTrace {
        use nexus_net_core::app_route::Layer;
        let app_override = matches!(layered.layer, Layer::AppDomain | Layer::AppDefault);
        let mut trace = self.flow_trace(ingress, protocol, target, app_id, &layered.decision, app_override);
        if let (Layer::AppDomain, Some(index)) = (layered.layer, layered.app_rule) {
            trace.0.decision_reason = "app_domain_rule".into();
            trace.0.matched_rule_id = Some(index as u32 + 1);
            trace.0.matched_rule_kind = Some("app_domain".into());
        }
        trace
    }

    fn new_flow(
        &self,
        target: &Target,
        protocol: FlowProtocol,
        ingress: &str,
        app_id: Option<String>,
        kind: &str,
        reason: &str,
    ) -> FlowTrace {
        FlowTrace(FlowDecision {
            flow_id: 0,
            observed_at: self.system.now().0,
            ingress: ingress.into(),
            target: self.flow_observations.borrow().target(target),
            protocol,
            app_id: app_id.filter(|s| {
                !s.is_empty()
                    && s.len() <= 255
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-' || b == b'@')
            }),
            matched_rule_id: None,
            matched_rule_kind: None,
            policy_version: format!("{}:{}", self.started_at.0, self.policy_revision.get()),
            decision: kind.into(),
            decision_reason: reason.into(),
            decision_detail: None,
            fallback_reason: None,
            exit_identity: None,
            exit_device: None,
            path_kind: None,
            path_id: None,
            path_scope: None,
            path_observed_at: None,
            outcome: FlowOutcome::Failed,
            error_code: None,
        })
    }


    pub(crate) fn flow_records(&self, limit: u32) -> Vec<FlowDecision> {
        self.flow_observations.borrow().recent(limit)
    }

    pub(crate) fn flow_record(&self, id: u64) -> Option<FlowDecision> {
        self.flow_observations.borrow().get(id)
    }

    pub(crate) fn finish_flow(&self, mut trace: FlowTrace, outcome: Option<FlowOutcome>) -> u64 {
        if let Some(outcome) = outcome {
            trace.0.outcome = outcome;
        }
        trace.0.observed_at = self.system.now().0;
        self.record_managed_flow_event(trace.0.outcome, trace.0.error_code.as_deref());
        self.flow_observations.borrow_mut().record(trace.0)
    }

    pub(crate) fn update_flow(&self, id: u64, outcome: FlowOutcome, error: Option<&str>) {
        self.record_managed_flow_event(outcome, error);
        self.flow_observations
            .borrow_mut()
            .update(id, outcome, error);
    }

    pub(crate) fn record_blocked_tun(
        &self,
        dst: std::net::SocketAddr,
        protocol: FlowProtocol,
        reason: &str,
    ) {
        // #407：假 IP 反查回域名，诊断里才能看出被拒的是哪条旁路流；
        // 反查不到才退回字面 IP。目标在记录里仍是脱敏的 host# 形式。
        let target = self.tun_target(dst, &TunRouting::FakeIp).unwrap_or(Target {
            host: Host::Ip(dst.ip()),
            port: dst.port(),
        });
        let mut trace = self.new_flow(&target, protocol, "tun", None, "reject", reason);
        trace.blocked(reason);
        self.finish_flow(trace, None);
    }

    pub(crate) fn record_local_http(&self, target: &Target) {
        let trace = self.new_flow(
            target,
            FlowProtocol::Tcp,
            "http_proxy",
            None,
            "local_response",
            "matched_http_rule",
        );
        self.finish_flow(trace, Some(FlowOutcome::RespondedLocally));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observations_keep_a_fixed_window_and_reuse_redacted_destination() {
        let mut sink = FlowObservations::new([1; 32]);
        let target = Target::parse("sensitive.example:443").unwrap();
        let related = Target::parse("SENSITIVE.Example.:443").unwrap();
        let redacted = sink.target(&target);
        assert_eq!(sink.target(&related), redacted);
        assert_ne!(FlowObservations::new([2; 32]).target(&target), redacted);
        assert!(redacted.starts_with("host#") && redacted.ends_with(":443"));
        assert!(!redacted.contains("sensitive"));
        let event = FlowDecision {
            flow_id: 0,
            observed_at: 0,
            ingress: "tun".into(),
            target: redacted,
            protocol: FlowProtocol::Udp,
            app_id: None,
            matched_rule_id: None,
            matched_rule_kind: None,
            policy_version: "0:0".into(),
            decision: "reject".into(),
            decision_reason: "unattributed_application".into(),
            decision_detail: None,
            fallback_reason: None,
            exit_identity: None,
            exit_device: None,
            path_kind: None,
            path_id: None,
            path_scope: None,
            path_observed_at: None,
            outcome: FlowOutcome::Blocked,
            error_code: Some("unattributed_application".into()),
        };
        for _ in 0..=MAX_OBSERVATIONS {
            sink.record(event.clone());
        }
        assert!(sink.get(1).is_none());
        assert_eq!(sink.recent(0).len(), MAX_OBSERVATIONS);
        assert_eq!(sink.recent(1)[0].flow_id, MAX_OBSERVATIONS as u64 + 1);
    }
}
