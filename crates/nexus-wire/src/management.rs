//! Cross-platform, device-authorized management messages (R124, R125).

use crate::{flow::FlowDecision, ExitDecision, ExitTagInfo, ServiceHealth, WireError};
use nexus_core_proto::crypto::{PublicKey, Purpose, SecretKey, Signature};
use nexus_core_proto::{NodeId, NodeInfo, PathKind, Timestamp};
use nexus_net_core::dns_policy::DnsRule;
use nexus_net_core::policy::PolicyConstraint;
use nexus_net_core::route::{Matcher, Outbound, Rule};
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
    /// 订阅命中可观测性（R190，协议 19.29）：读取目标本机代理引擎的规则命中聚合与最近决策。
    /// 追加在末尾，旧版本解码失败并回应「版本较旧」，不会误读。`limit` 是最近决策条数上限。
    GetSubscriptionHits { limit: u32 },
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
            Self::GetState { .. } | Self::GetEvents { .. } | Self::GetSubscriptionHits { .. } => {
                ManagementScope::ReadDiagnostics
            }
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
    /// R190，协议 19.29。追加在末尾。
    SubscriptionHits(SubscriptionHits),
}

/// 目标本机代理引擎的订阅命中摘要（R190）：聚合计数 + 最近决策（采样，见设计稿）。
/// 只含 host（域名/IP）、端口、规则归因与流量计数；不含 URL、路径、源地址、订阅地址与控制器 secret。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionHits {
    pub engine_enabled: bool,
    pub engine_running: bool,
    /// 是否正在记录命中（本机开关，默认开）。
    pub recording: bool,
    pub total: u64,
    pub direct: u64,
    pub proxy: u64,
    pub reject: u64,
    pub upload: u64,
    pub download: u64,
    /// 按命中次数降序的规则聚合（目标侧截断）。
    pub rules: Vec<SubscriptionRuleHits>,
    pub hosts: Vec<SubscriptionNameHits>,
    /// 按策略组（链首元素）聚合。
    pub groups: Vec<SubscriptionNameHits>,
    /// 按实际节点（链末元素）聚合。
    pub nodes: Vec<SubscriptionNameHits>,
    /// 最近决策，新的在前。
    pub recent: Vec<SubscriptionFlow>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionRuleHits {
    pub rule_type: String,
    pub payload: String,
    pub count: u64,
    pub upload: u64,
    pub download: u64,
    pub last_at_ms: u64,
    pub recent_hosts: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionNameHits {
    pub name: String,
    pub count: u64,
    pub upload: u64,
    pub download: u64,
    pub last_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionFlow {
    pub at_ms: u64,
    pub host: String,
    pub port: u16,
    pub network: String,
    pub rule_type: String,
    pub rule_payload: String,
    /// 策略组链，末端为实际节点；DIRECT/REJECT 为单元素。
    pub chain: Vec<String>,
    pub upload: u64,
    pub download: u64,
    pub closed: bool,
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

impl AppSelector {
    /// 应用的名字（包名或服务单元名）。
    pub fn name(&self) -> &str {
        match self {
            Self::AndroidPackage(name) | Self::LinuxService(name) => name,
        }
    }

    /// 解析用户写的应用：以 `.service` 结尾的是 Linux 受管服务（systemd 单元名），其余按 Android 包名。
    pub fn parse(value: &str) -> Result<Self, String> {
        let value = value.trim();
        let usage = || {
            format!(
                "应用应写成 Android 包名（例如 com.android.chrome）或 Linux 受管服务（例如 browser.service）：{value}"
            )
        };
        if value.is_empty() || value.len() > 255 {
            return Err(usage());
        }
        if let Some(stem) = value.strip_suffix(".service") {
            let ok = !stem.is_empty()
                && value.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_@".contains(&b));
            return if ok { Ok(Self::LinuxService(value.into())) } else { Err(usage()) };
        }
        let ok = value.contains('.')
            && value.split('.').all(|seg| {
                seg.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
                    && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            });
        if ok {
            Ok(Self::AndroidPackage(value.into()))
        } else {
            Err(usage())
        }
    }
}

impl core::fmt::Display for AppSelector {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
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
    /// 应用 × 域名/地址段交叉规则（R150，协议 19.13）。只对声明协议 19.13 及以上的管理节点声明，
    /// 旧版本的管理节点解不了这个变体。
    AppDomainRoutes,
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
    /// 本机代理引擎诊断状态（19.32，R271 / 现场问题 F22③）。Appended last.
    Proxy,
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
    /// 19.32, R271（F22③）。Appended last so earlier variants keep their encoding.
    Proxy {
        observed_at: Timestamp,
        proxy: Option<ProxyEngineObservation>,
        /// Why no proxy state is available (for example an in-app Android runtime).
        unavailable: Option<String>,
    },
}

/// 目标本机代理引擎的远程诊断摘要（R271 / F22③）。
///
/// 只含运行状态、生效模式、规则数、订阅名、策略组选中节点与脱敏后的最近错误；
/// 不含订阅 URL（可能带 token query）、控制器 secret、流量明细与源地址。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyEngineObservation {
    /// 订阅是否已启用（fail-closed 开关）。
    pub enabled: bool,
    /// 引擎进程是否确实在运行（状态为 running 且 PID/监听地址齐全、PID 存活）。
    pub running: bool,
    /// 落盘运行态：`stopped` / `starting` / `running` / `error` 等；空串由目标归一为 `stopped`。
    pub state: String,
    /// 清洗后实际生效的引擎模式（`rule` / `global` / `direct`）；旧订阅未回填时为 `None`。
    pub mode: Option<String>,
    /// 订阅是否带 rules 段。
    pub has_rules: bool,
    /// 实际规则条数；`mode` 非 rule 时规则不会被引擎执行，需要与模式一起展示。
    pub rule_count: usize,
    /// 订阅名称（用户导入时填写或文件名），不含订阅地址。
    pub subscription_name: Option<String>,
    /// 策略组当前选中节点；仅引擎运行且本地控制面可达时采集，其余情况为空。
    pub selections: Vec<ProxySelection>,
    /// 选中节点来源：`controller`（本地引擎 API）或 `unavailable`（未运行/超时/平台不支持）。
    pub selections_source: String,
    /// 引擎崩溃/重启计数。
    pub restart_count: u32,
    /// 引擎本次启动时间（Unix 毫秒）。
    pub started_at_ms: Option<u64>,
    /// 订阅配置最近更新时间（Unix 毫秒）。
    pub updated_at_ms: Option<u64>,
    /// 最近一次启动/订阅应用错误；目标侧已去除 URL 凭据与 query 并截断长度。
    pub last_error: Option<String>,
}

/// 一个策略组当前生效的选择（R271）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxySelection {
    /// 策略组名。
    pub group: String,
    /// 当前选中的节点/策略名。
    pub node: String,
    /// 引擎返回的组类型（`Selector` / `URLTest` / `Fallback` 等）。
    pub kind: String,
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

/// 应用 × 域名/地址段交叉规则（R150）：只对 `selector` 这个应用、只对 `matcher` 匹配的目标生效。
/// 优先级见 `nexus_net_core::app_route`：低于 `.internal` 与全局拒绝/出口策略，高于整应用动作和其余全局规则。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppDomainRule {
    pub selector: AppSelector,
    pub matcher: Matcher,
    pub outbound: Outbound,
}

/// 下发的联网策略。
///
/// 编码：`app_domain_routes`（R150）不能作为第五个字段追加——postcard 按位置编码，`PolicyConfig` 后面还跟着签名等字段，
/// 旧版本会把后面的字节读错。所以节点间编码里 `app_routes` 的位置换成一个三选一：前两种与 `Option` 的
/// `None`（0）/`Some`（1）逐字节相同，交叉规则不为空时才用第三种（2）同时带上两者。
/// 旧版本遇到 2 解码失败，回应「版本较旧，请升级」，不会悄悄丢掉交叉规则；没有交叉规则的配置编码与 19.12 完全一样。
/// JSON（命令行、管理界面）里是普通的第五个字段 `app_domain_routes`，缺省为空。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyConfig {
    pub routes: Vec<Rule>,
    pub dns_rules: Vec<DnsRule>,
    pub exit_policies: BTreeMap<String, PolicyConstraint>,
    /// None retains the platform's legacy assignments, Some replaces managed assignments.
    pub app_routes: Option<Vec<ManagedAppRule>>,
    /// 应用 × 域名/地址段交叉规则（R150），按顺序第一条匹配的生效；空表示没有。
    pub app_domain_routes: Vec<AppDomainRule>,
}

mod policy_encoding {
    use super::*;
    use serde::{Deserializer, Serializer};

    #[derive(Serialize)]
    enum SlotRef<'a> {
        Absent,
        Present(&'a Vec<ManagedAppRule>),
        Extended {
            app_routes: &'a Option<Vec<ManagedAppRule>>,
            app_domain_routes: &'a Vec<AppDomainRule>,
        },
    }

    #[derive(Deserialize)]
    enum Slot {
        Absent,
        Present(Vec<ManagedAppRule>),
        Extended {
            app_routes: Option<Vec<ManagedAppRule>>,
            app_domain_routes: Vec<AppDomainRule>,
        },
    }

    #[derive(Serialize)]
    struct WireRef<'a> {
        routes: &'a Vec<Rule>,
        dns_rules: &'a Vec<DnsRule>,
        exit_policies: &'a BTreeMap<String, PolicyConstraint>,
        app_routes: SlotRef<'a>,
    }

    #[derive(Deserialize)]
    struct Wire {
        routes: Vec<Rule>,
        dns_rules: Vec<DnsRule>,
        exit_policies: BTreeMap<String, PolicyConstraint>,
        app_routes: Slot,
    }

    #[derive(Serialize)]
    struct JsonRef<'a> {
        routes: &'a Vec<Rule>,
        dns_rules: &'a Vec<DnsRule>,
        exit_policies: &'a BTreeMap<String, PolicyConstraint>,
        app_routes: &'a Option<Vec<ManagedAppRule>>,
        app_domain_routes: &'a Vec<AppDomainRule>,
    }

    #[derive(Deserialize)]
    struct Json {
        routes: Vec<Rule>,
        dns_rules: Vec<DnsRule>,
        exit_policies: BTreeMap<String, PolicyConstraint>,
        app_routes: Option<Vec<ManagedAppRule>>,
        #[serde(default)]
        app_domain_routes: Vec<AppDomainRule>,
    }

    impl Serialize for PolicyConfig {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            if serializer.is_human_readable() {
                return JsonRef {
                    routes: &self.routes,
                    dns_rules: &self.dns_rules,
                    exit_policies: &self.exit_policies,
                    app_routes: &self.app_routes,
                    app_domain_routes: &self.app_domain_routes,
                }
                .serialize(serializer);
            }
            let app_routes = match (&self.app_routes, self.app_domain_routes.is_empty()) {
                (None, true) => SlotRef::Absent,
                (Some(rules), true) => SlotRef::Present(rules),
                (app_routes, false) => SlotRef::Extended { app_routes, app_domain_routes: &self.app_domain_routes },
            };
            WireRef {
                routes: &self.routes,
                dns_rules: &self.dns_rules,
                exit_policies: &self.exit_policies,
                app_routes,
            }
            .serialize(serializer)
        }
    }

    impl<'de> Deserialize<'de> for PolicyConfig {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            if deserializer.is_human_readable() {
                let Json { routes, dns_rules, exit_policies, app_routes, app_domain_routes } = Json::deserialize(deserializer)?;
                return Ok(PolicyConfig { routes, dns_rules, exit_policies, app_routes, app_domain_routes });
            }
            let Wire { routes, dns_rules, exit_policies, app_routes } = Wire::deserialize(deserializer)?;
            let (app_routes, app_domain_routes) = match app_routes {
                Slot::Absent => (None, Vec::new()),
                Slot::Present(rules) => (Some(rules), Vec::new()),
                Slot::Extended { app_routes, app_domain_routes } => (app_routes, app_domain_routes),
            };
            Ok(PolicyConfig { routes, dns_rules, exit_policies, app_routes, app_domain_routes })
        }
    }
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
        let mut modified = signed.clone();
        modified.publication.candidate.app_routes = Some(Vec::new());
        assert!(!modified.verifies_signature());
        let mut crossed = signed;
        crossed.publication.candidate.app_domain_routes.push(cross_rule());
        assert!(!crossed.verifies_signature());
    }

    fn cross_rule() -> AppDomainRule {
        AppDomainRule {
            selector: AppSelector::AndroidPackage("com.android.chrome".into()),
            matcher: Matcher::parse_domain("example.com").unwrap(),
            outbound: Outbound::Exit("home".into()),
        }
    }

    /// 19.12 的 `PolicyConfig`：四个字段，派生编码。
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct LegacyPolicyConfig {
        routes: Vec<Rule>,
        dns_rules: Vec<DnsRule>,
        exit_policies: BTreeMap<String, PolicyConstraint>,
        app_routes: Option<Vec<ManagedAppRule>>,
    }

    fn sample(app_routes: Option<Vec<ManagedAppRule>>) -> (PolicyConfig, LegacyPolicyConfig) {
        let routes = vec![Rule { matcher: Matcher::parse_domain("example.com").unwrap(), outbound: Outbound::Reject }];
        let mut exit_policies = BTreeMap::new();
        exit_policies.insert("jp".into(), PolicyConstraint { region: Some("JP".into()), fixed_exit: None, require_stable_egress: false });
        (
            PolicyConfig {
                routes: routes.clone(),
                dns_rules: Vec::new(),
                exit_policies: exit_policies.clone(),
                app_routes: app_routes.clone(),
                app_domain_routes: Vec::new(),
            },
            LegacyPolicyConfig { routes, dns_rules: Vec::new(), exit_policies, app_routes },
        )
    }

    /// FP-R150-08：没有交叉规则时编码与 19.12 逐字节相同，双向可解；有交叉规则时旧版本解码失败（不会静默丢规则）。
    #[test]
    fn policy_encoding_is_compatible_with_the_previous_minor() {
        // covers: R150
        let app = ManagedAppRule {
            selector: AppSelector::LinuxService("browser.service".into()),
            action: AppAction::Route(Outbound::Direct),
        };
        for app_routes in [None, Some(Vec::new()), Some(vec![app.clone()])] {
            let (new, legacy) = sample(app_routes);
            let bytes = postcard::to_allocvec(&new).unwrap();
            assert_eq!(bytes, postcard::to_allocvec(&legacy).unwrap());
            assert_eq!(postcard::from_bytes::<PolicyConfig>(&bytes).unwrap(), new);
            assert_eq!(postcard::from_bytes::<LegacyPolicyConfig>(&bytes).unwrap(), legacy);
        }
        for app_routes in [None, Some(vec![app])] {
            let (mut new, _) = sample(app_routes);
            new.app_domain_routes.push(cross_rule());
            let bytes = postcard::to_allocvec(&new).unwrap();
            assert_eq!(postcard::from_bytes::<PolicyConfig>(&bytes).unwrap(), new);
            assert!(postcard::from_bytes::<LegacyPolicyConfig>(&bytes).is_err());
        }
        // JSON 的兼容（缺省字段、往返）在 nexus-cli 的 policy_config 测试里（本 crate 不依赖 JSON 库）。
    }

    #[test]
    fn subscription_hits_require_read_diagnostics_and_round_trip() {
        // covers: R190
        let request = ManagedRequest::GetSubscriptionHits { limit: 50 };
        assert_eq!(request.required_scope(), Some(ManagementScope::ReadDiagnostics));
        let bytes = postcard::to_allocvec(&request).unwrap();
        assert_eq!(postcard::from_bytes::<ManagedRequest>(&bytes).unwrap(), request);
        // 19.28 的 ManagedRequest 没有这个变体：旧编码表解不出新请求（优雅报版本较旧，而不是误读）。
        #[derive(Debug, Deserialize)]
        #[serde(rename_all = "snake_case")]
        #[allow(dead_code)]
        enum LegacyManagedRequest {
            GetCapabilities,
            GetState { view: StateView, limit: u32, flow_cursor: Option<EventCursor> },
            GetEvents {
                cursor: Option<EventCursor>,
                limit: u32,
                level: Option<EventLevel>,
                module: Option<String>,
                since: Option<Timestamp>,
                until: Option<Timestamp>,
            },
            RunProbe { service: String },
            GetPolicy { previous: bool },
            PreviewPolicy { expected_revision: u64, candidate: PolicyConfig },
            ApplyPolicy(Box<SignedPolicyPublication>),
            GetPolicyOperation { operation_id: [u8; 16] },
            PullPolicy,
            ReportPolicyOperation(PolicyOperation),
        }
        assert!(postcard::from_bytes::<LegacyManagedRequest>(&bytes).is_err());
        let response = ManagedResponse::SubscriptionHits(SubscriptionHits {
            engine_enabled: true,
            engine_running: true,
            recording: true,
            total: 3,
            direct: 1,
            proxy: 2,
            recent: vec![SubscriptionFlow {
                at_ms: 1_000,
                host: "example.com".into(),
                port: 443,
                network: "tcp".into(),
                rule_type: "DOMAIN-SUFFIX".into(),
                rule_payload: "example.com".into(),
                chain: vec!["节点选择".into(), "香港 01".into()],
                upload: 10,
                download: 20,
                closed: true,
            }],
            ..Default::default()
        });
        let bytes = postcard::to_allocvec(&response).unwrap();
        assert_eq!(postcard::from_bytes::<ManagedResponse>(&bytes).unwrap(), response);
    }

    #[test]
    fn proxy_state_requires_diagnostics_and_round_trips() {
        // covers: R271
        let request = ManagedRequest::GetState {
            view: StateView::Proxy,
            limit: 50,
            flow_cursor: None,
        };
        assert_eq!(request.required_scope(), Some(ManagementScope::ReadDiagnostics));
        let bytes = postcard::to_allocvec(&request).unwrap();
        assert_eq!(postcard::from_bytes::<ManagedRequest>(&bytes).unwrap(), request);

        let state = ManagedState::Proxy {
            observed_at: Timestamp(5_000),
            proxy: Some(ProxyEngineObservation {
                enabled: true,
                running: false,
                state: "stopped".into(),
                mode: Some("global".into()),
                has_rules: false,
                rule_count: 0,
                subscription_name: Some("demo".into()),
                selections: vec![],
                selections_source: "unavailable".into(),
                restart_count: 0,
                started_at_ms: None,
                updated_at_ms: Some(4_000),
                last_error: Some("boom".into()),
            }),
            unavailable: None,
        };
        let response = ManagedResponse::State(state.clone());
        let bytes = postcard::to_allocvec(&response).unwrap();
        assert_eq!(postcard::from_bytes::<ManagedResponse>(&bytes).unwrap(), response);

        // 未注入提供者时的不可用回应同样可往返。
        let unavailable = ManagedResponse::State(ManagedState::Proxy {
            observed_at: Timestamp(5_000),
            proxy: None,
            unavailable: Some("android".into()),
        });
        let bytes = postcard::to_allocvec(&unavailable).unwrap();
        assert_eq!(postcard::from_bytes::<ManagedResponse>(&bytes).unwrap(), unavailable);
    }

    #[test]
    fn parses_android_packages_and_linux_services() {
        // covers: R150
        assert_eq!(AppSelector::parse("com.android.chrome"), Ok(AppSelector::AndroidPackage("com.android.chrome".into())));
        assert_eq!(AppSelector::parse(" browser@blue.service "), Ok(AppSelector::LinuxService("browser@blue.service".into())));
        for bad in ["", "chrome", ".service", "../x.service", "com..x", "1com.x", "com.android.chrome/", "a b.service"] {
            assert!(AppSelector::parse(bad).is_err(), "{bad}");
        }
        assert!(AppSelector::parse("chrome").unwrap_err().contains("browser.service"));
    }
}
