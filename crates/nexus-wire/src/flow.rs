//! R120: local, redacted observations of forwarding decisions.

use nexus_core_proto::PathKind;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowProtocol {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowOutcome {
    /// TCP connection established. This does not assert all application bytes were delivered.
    Established,
    /// The UDP forwarding channel opened. No datagram response is implied.
    Forwarding,
    ReplyObserved,
    RespondedLocally,
    Blocked,
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowPathKind {
    Direct,
    Relay,
}

impl From<PathKind> for FlowPathKind {
    fn from(kind: PathKind) -> Self {
        match kind {
            PathKind::Direct => Self::Direct,
            PathKind::Relay => Self::Relay,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowDecision {
    /// Identification is scoped to the current daemon and retained only in memory.
    pub flow_id: u64,
    pub observed_at: u64,
    pub ingress: String,
    /// Host identifier is pseudonymous and scoped to the current daemon. The port is visible.
    pub target: String,
    pub protocol: FlowProtocol,
    /// Android package when exactly one package was attributable to the socket.
    pub app_id: Option<String>,
    /// One-based index at decision time (as printed by route explain), scoped to policy_version.
    pub matched_rule_id: Option<u32>,
    /// Matching basis without recording the domain or address range from the rule.
    pub matched_rule_kind: Option<String>,
    pub policy_version: String,
    pub decision: String,
    pub decision_reason: String,
    /// Safe routing explanation captured at the point where a policy or an adaptive path was selected.
    pub decision_detail: Option<String>,
    pub fallback_reason: Option<String>,
    pub exit_identity: Option<String>,
    pub exit_device: Option<String>,
    pub path_kind: Option<FlowPathKind>,
    /// Path ID in the observed transport connection, if the transport can identify it.
    pub path_id: Option<String>,
    /// `overlay` for the observed Nexus hop, `target` for a local direct connection.
    /// No observation is claimed for the downstream path of an upstream proxy.
    pub path_scope: Option<String>,
    pub path_observed_at: Option<u64>,
    pub outcome: FlowOutcome,
    pub error_code: Option<String>,
}
