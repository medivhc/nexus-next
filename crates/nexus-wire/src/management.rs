//! Cross-platform, device-authorized management messages (R124, R125).

use crate::{flow::FlowDecision, ExitDecision, ExitTagInfo, ServiceHealth, WireError};
use nexus_core_proto::crypto::{PublicKey, Purpose, SecretKey, Signature};
use nexus_core_proto::{NodeId, NodeInfo, PathKind, Timestamp};
use nexus_net_core::dns_policy::DnsRule;
use nexus_net_core::policy::PolicyConstraint;
use nexus_net_core::route::{Outbound, Rule};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const SCHEMA_VERSION: u16 = 1;
pub const MAX_POLICY_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagementScope {
    ReadState,
    ReadDiagnostics,
    Probe,
    ReadPolicy,
    WritePolicy,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementGrant {
    pub node: NodeId,
    pub revision: u64,
    pub scopes: Vec<ManagementScope>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedRequest {
    GetCapabilities,
    GetState {
        view: StateView,
        limit: u32,
        flow_cursor: Option<EventCursor>,
    },
    GetEvents {
        cursor: Option<EventCursor>,
        limit: u32,
        level: Option<EventLevel>,
        module: Option<String>,
        since: Option<Timestamp>,
        until: Option<Timestamp>,
    },
    RunProbe {
        service: String,
    },
    GetPolicy {
        previous: bool,
    },
    PreviewPolicy {
        expected_revision: u64,
        candidate: PolicyConfig,
    },
    ApplyPolicy(Box<SignedPolicyPublication>),
    GetPolicyOperation {
        operation_id: [u8; 16],
    },
    PullPolicy,
    ReportPolicyOperation(PolicyOperation),
}

impl ManagedRequest {
    /// Mailbox requests have their own target-binding check on the publishing node.
    pub fn required_scope(&self) -> Option<ManagementScope> {
        Some(match self {
            Self::GetCapabilities
            | Self::GetState {
                view: StateView::Summary | StateView::Network,
                ..
            } => ManagementScope::ReadState,
            Self::GetState { .. } | Self::GetEvents { .. } => ManagementScope::ReadDiagnostics,
            Self::RunProbe { .. } => ManagementScope::Probe,
            Self::GetPolicy { .. } | Self::GetPolicyOperation { .. } => ManagementScope::ReadPolicy,
            Self::PreviewPolicy { .. } | Self::ApplyPolicy(_) => ManagementScope::WritePolicy,
            Self::PullPolicy | Self::ReportPolicyOperation(_) => return None,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedResponse {
    Capabilities(ManagedCapabilities),
    State(ManagedState),
    Events(ManagedEventPage),
    Probe(ServiceHealth),
    Policy(PolicySnapshot),
    Preview(PolicyPreview),
    Operation(PolicyOperation),
    Publication(Option<Box<SignedPolicyPublication>>),
    Ok,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Linux,
    Android,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppSelectorKind {
    AndroidPackage,
    LinuxService,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppSelector {
    AndroidPackage(String),
    LinuxService(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppAction {
    Route(Outbound),
    BypassCapture,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedAppRule {
    pub selector: AppSelector,
    pub action: AppAction,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Activation {
    HotUpdate,
    VpnRebuild,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Readiness {
    Ready,
    Unsupported,
    PrerequisiteMissing,
    PermissionRequired,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplicationCapability {
    pub readiness: Readiness,
    pub selectors: Vec<AppSelectorKind>,
    pub capture_scope: String,
    pub tcp: bool,
    pub udp: bool,
    pub activation: Vec<Activation>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyField {
    DomainRoute,
    CidrRoute,
    DnsRules,
    ExitPolicies,
    ApplicationRoutes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteAction {
    Direct,
    Reject,
    Exit,
    Socks5,
    Policy,
    Adaptive,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedCapabilities {
    pub schema_version: u16,
    pub platform: Platform,
    pub node: NodeId,
    pub scopes: Vec<ManagementScope>,
    pub app_routing: ApplicationCapability,
    pub active_revision: u64,
    pub policy_fields: Vec<PolicyField>,
    pub route_actions: Vec<RouteAction>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateView {
    Summary,
    Network,
    Applications,
    Flows,
    Peers,
    Traffic,
    Services,
    Exits,
    /// Daemon launch parameters and restart-pending markers (19.14, R154). Appended last.
    Runtime,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedState {
    Summary {
        info: NodeInfo,
        platform: Platform,
        active_revision: u64,
        vpn_active: Option<bool>,
    },
    Network {
        observed_at: Timestamp,
        links: Vec<NetworkLink>,
    },
    Applications {
        observed_at: Timestamp,
        apps: Vec<ApplicationObservation>,
    },
    Flows {
        observed_at: Timestamp,
        flows: Vec<FlowDecision>,
        next_cursor: EventCursor,
        gap: bool,
    },
    Peers {
        observed_at: Timestamp,
        peers: Vec<PeerObservation>,
    },
    Traffic {
        observed_at: Timestamp,
        counters: Vec<TrafficObservation>,
    },
    Services {
        observed_at: Timestamp,
        services: Vec<ServiceHealth>,
    },
    Exits {
        observed_at: Timestamp,
        local_enabled: bool,
        tags: Vec<ExitTagInfo>,
        policies: Vec<ExitPolicyObservation>,
    },
    /// 19.14, R154. Appended last so earlier variants keep their encoding.
    Runtime {
        observed_at: Timestamp,
        launch: Option<DaemonLaunch>,
        /// Why no launch parameters are available (for example an in-app Android runtime).
        unavailable: Option<String>,
    },
}

/// Read-only summary of how the target's daemon was started (R154). Sensitive values are redacted
/// by the target before they leave it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonLaunch {
    pub started_at: Timestamp,
    pub version: String,
    /// `systemd-user`, `systemd-system`, `launchd`, `schtasks` or `none` (R146).
    pub supervisor: String,
    /// String keys keep future parameters representable without a protocol change.
    pub params: Vec<LaunchParam>,
    pub pending_restart: Vec<PendingRestart>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchParam {
    pub key: String,
    pub value: String,
}

/// A configuration that only takes effect after the daemon restarts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRestart {
    /// `supervisor_args` or `binary_replaced`.
    pub kind: String,
    pub detail: String,
    pub next_step: Option<String>,
}

/// Where the target's effective policy revision came from (R153). Target-local only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySource {
    /// Revision 0: never edited or published.
    Default,
    /// Edited on the device itself (for example `nexus route add`).
    Local,
    /// Published by an authorized management device and applied.
    Remote {
        publisher: NodeId,
        name: Option<String>,
        operation_id: [u8; 16],
    },
}

/// Target-local summary of the effective policy for status displays and notices (R153).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyStatus {
    pub active_revision: u64,
    pub source: PolicySource,
    pub pending: Option<PendingPolicyConfirmation>,
    /// Roster name of the pending publication's publisher, when known.
    pub pending_publisher_name: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkLink {
    pub name: String,
    pub transport: Option<NetworkType>,
    pub metered: Option<bool>,
    pub validated: Option<bool>,
    pub active: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkType {
    Wifi,
    Cellular,
    Ethernet,
    Other,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplicationObservation {
    pub selector: AppSelector,
    pub last_flow_at: Option<Timestamp>,
    pub visible_or_managed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerObservation {
    pub node: NodeId,
    pub name: String,
    pub path: Option<PathKind>,
    pub transport_rtt_ms: Option<u64>,
    pub paths: Vec<PeerPathObservation>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerPathObservation {
    pub path: PathKind,
    pub selected: Option<bool>,
    pub transport_rtt_ms: Option<u64>,
    pub sent_bytes: u64,
    pub received_bytes: u64,
    pub lost_packets: u64,
    pub metered: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitPolicyObservation {
    pub name: String,
    pub decision: Option<ExitDecision>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficObservation {
    pub scope: String,
    pub peer: Option<NodeId>,
    pub started_at: Timestamp,
    pub sent_bytes: Option<u64>,
    pub received_bytes: Option<u64>,
    pub sample_interval_ms: Option<u64>,
    pub sent_bytes_per_sec: Option<u64>,
    pub received_bytes_per_sec: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventCursor {
    pub boot: u64,
    pub sequence: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventLevel {
    Info,
    Warning,
    Error,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedEvent {
    pub sequence: u64,
    pub observed_at: Timestamp,
    pub level: EventLevel,
    pub module: String,
    pub kind: String,
    pub operation_id: Option<[u8; 16]>,
    pub active_revision: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagedEventPage {
    pub next_cursor: EventCursor,
    pub gap: bool,
    pub items: Vec<ManagedEvent>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConfig {
    pub routes: Vec<Rule>,
    pub dns_rules: Vec<DnsRule>,
    pub exit_policies: BTreeMap<String, PolicyConstraint>,
    /// None retains the platform's legacy assignments, Some replaces managed assignments.
    pub app_routes: Option<Vec<ManagedAppRule>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySnapshot {
    pub active_revision: u64,
    pub config: PolicyConfig,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPreview {
    pub target: NodeId,
    pub expected_revision: u64,
    pub config_digest: [u8; 32],
    pub grant_revision: u64,
    pub expires_at: Timestamp,
    pub activation: Activation,
    pub closes_disallowed_flows: bool,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyPublication {
    pub network: PublicKey,
    pub target: NodeId,
    pub publisher: NodeId,
    pub operation_id: [u8; 16],
    pub preview: PolicyPreview,
    pub candidate: PolicyConfig,
}

/// Target-local view of a capture change awaiting the device owner's decision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPolicyConfirmation {
    pub publication: PolicyPublication,
    pub confirmed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPolicyPublication {
    pub publication: PolicyPublication,
    pub signature: Signature,
}

impl PolicyPublication {
    pub fn sign(self, key: &SecretKey) -> Result<SignedPolicyPublication, postcard::Error> {
        let signature = key.sign(Purpose::ManagedPolicy, &postcard::to_allocvec(&self)?);
        Ok(SignedPolicyPublication {
            publication: self,
            signature,
        })
    }
}

impl SignedPolicyPublication {
    pub fn verifies_signature(&self) -> bool {
        postcard::to_allocvec(&self.publication).is_ok_and(|encoded| {
            self.publication.publisher.public_key().verify(
                Purpose::ManagedPolicy,
                &encoded,
                &self.signature,
            )
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyOperationStatus {
    Queued,
    AwaitingLocalConfirmation,
    Applied,
    Rejected,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyOperation {
    pub operation_id: [u8; 16],
    pub target: NodeId,
    pub active_revision: u64,
    pub status: PolicyOperationStatus,
    pub error: Option<WireError>,
}

#[cfg(test)]
mod tests {
    // covers: R125
    use super::*;

    #[test]
    fn signed_publication_binds_target_revision_and_configuration() {
        let key = SecretKey::from_seed([7; 32]);
        let signed = PolicyPublication {
            network: PublicKey([3; 32]),
            publisher: NodeId(key.public().0),
            target: NodeId([4; 32]),
            operation_id: [5; 16],
            preview: PolicyPreview {
                target: NodeId([4; 32]),
                expected_revision: 2,
                config_digest: [6; 32],
                expires_at: Timestamp(1_000),
                grant_revision: 1,
                activation: Activation::HotUpdate,
                closes_disallowed_flows: false,
                warnings: Vec::new(),
            },
            candidate: PolicyConfig::default(),
        }
        .sign(&key)
        .unwrap();
        assert!(signed.verifies_signature());
        let mut readdressed = signed.clone();
        readdressed.publication.target = NodeId([8; 32]);
        assert!(!readdressed.verifies_signature());
        let mut reordered = signed.clone();
        reordered.publication.preview.expected_revision += 1;
        assert!(!reordered.verifies_signature());
        let mut modified = signed;
        modified.publication.candidate.app_routes = Some(Vec::new());
        assert!(!modified.verifies_signature());
    }
}
