//! Versioned, target-owned network policy (R125).

use crate::{
    err,
    exit_policy::{ExitPolicyConfig, ExitPolicyState, Tag},
    internal, load,
    node_management::AndroidCapture,
    save, Node, TunRouting, KEY_DNS_RULES, KEY_ROUTES, KEY_ROUTES_LKG,
};
use nexus_core_proto::{NodeId, Timestamp};
use nexus_drive_core::Hash;
use nexus_fabric::Transport;
use nexus_net_core::{
    dns_policy::{DnsAction, DnsRuleTable},
    app_route::{self, Layer},
    route::{self, Decision, Matcher, Outbound, Rule},
    RouteTable, Target,
};
use nexus_sys::System;
use nexus_wire::{
    management::{
        Activation, AppAction, AppDomainRule, AppSelector, ManagedAppRule, ManagementScope,
        PendingPolicyConfirmation,
        PolicyConfig, PolicyOperation, PolicyOperationStatus, PolicyPreview, PolicySnapshot,
        PolicySource, PolicyStatus,
        SignedPolicyPublication, MAX_POLICY_BYTES,
    },
    ErrorCode, WireError,
};
use serde::{Deserialize, Serialize};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, VecDeque},
    io,
};
use tokio::sync::oneshot;

pub(crate) const KEY_MANAGED_POLICY: &str = "managed-network-policy-v2";
const KEY_LEGACY_MANAGED_POLICY: &str = "managed-network-policy-v1";
const MAX_POLICY_RULES: usize = 512;
const MAX_PREVIEWS: usize = 64;
const MAX_PREVIEWS_PER_PUBLISHER: usize = 8;
const MAX_RECEIPTS: usize = 128;
const PREVIEW_TTL_MS: u64 = 24 * 60 * 60 * 1000;

#[derive(Clone, Serialize, Deserialize)]
struct PreviewEntry {
    publisher: NodeId,
    preview: PolicyPreview,
    capture: Option<AndroidCapture>,
}

#[derive(Deserialize)]
struct LegacyPreviewEntry {
    publisher: NodeId,
    preview: PolicyPreview,
}

#[derive(Clone, Serialize, Deserialize)]
struct Receipt {
    publisher: NodeId,
    publication_digest: [u8; 32],
    operation: PolicyOperation,
}

#[derive(Clone, Serialize, Deserialize)]
struct PendingCapture {
    signed: SignedPolicyPublication,
    publication_digest: [u8; 32],
    expected_capture: AndroidCapture,
    approved: Option<ConfirmedCapture>,
}

#[derive(Clone, Serialize, Deserialize)]
struct ConfirmedCapture {
    previous: AndroidCapture,
    desired: AndroidCapture,
}

#[derive(Clone, Serialize)]
pub struct AndroidCapturePlan {
    pub scope: AndroidCapture,
    pub activating: bool,
}

/// The v1 postcard representation contains exactly these fields.
#[derive(Deserialize)]
struct LegacyManagedPolicyState {
    revision: u64,
    current: PolicyConfig,
    exit_tags: BTreeMap<String, Tag>,
    previous: Option<PolicySnapshot>,
    route_lkg: Option<RouteTable>,
    previews: VecDeque<LegacyPreviewEntry>,
    receipts: VecDeque<Receipt>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct ManagedPolicyState {
    pub(crate) revision: u64,
    pub(crate) current: PolicyConfig,
    exit_tags: BTreeMap<String, Tag>,
    previous: Option<PolicySnapshot>,
    #[serde(with = "lkg_encoding")]
    route_lkg: Option<RouteLkg>,
    previews: VecDeque<PreviewEntry>,
    receipts: VecDeque<Receipt>,
    pending_capture: Option<PendingCapture>,
    committed_capture: Option<AndroidCapture>,
    restoring_capture: Option<AndroidCapture>,
}

/// 本机规则的上一版快照（LKG）：全局规则与应用交叉规则（R150）一起保存、一起回滚。
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct RouteLkg {
    pub(crate) routes: RouteTable,
    pub(crate) app_domain_routes: Vec<AppDomainRule>,
}

impl From<RouteTable> for RouteLkg {
    /// 旧版快照只有全局规则：按“没有交叉规则”读取。
    fn from(routes: RouteTable) -> Self {
        Self { routes, app_domain_routes: Vec::new() }
    }
}

/// 存盘编码：旧版是 `Option<RouteTable>`（0 = 无，1 = 有）。新增第三态 2 带上交叉规则，
/// 没有交叉规则时仍写成 1，与旧文件逐字节相同；旧文件按“没有交叉规则”读取。
mod lkg_encoding {
    use super::*;
    use serde::{Deserializer, Serializer};

    #[derive(Serialize)]
    enum LkgRef<'a> {
        None,
        Some(&'a RouteTable),
        Extended { routes: &'a RouteTable, app_domain_routes: &'a Vec<AppDomainRule> },
    }

    #[derive(Deserialize)]
    enum Lkg {
        None,
        Some(RouteTable),
        Extended { routes: RouteTable, app_domain_routes: Vec<AppDomainRule> },
    }

    pub(super) fn serialize<S: Serializer>(value: &Option<RouteLkg>, serializer: S) -> Result<S::Ok, S::Error> {
        match value {
            None => LkgRef::None,
            Some(lkg) if lkg.app_domain_routes.is_empty() => LkgRef::Some(&lkg.routes),
            Some(lkg) => LkgRef::Extended { routes: &lkg.routes, app_domain_routes: &lkg.app_domain_routes },
        }
        .serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<RouteLkg>, D::Error> {
        Ok(match Lkg::deserialize(deserializer)? {
            Lkg::None => None,
            Lkg::Some(routes) => Some(RouteLkg::from(routes)),
            Lkg::Extended { routes, app_domain_routes } => Some(RouteLkg { routes, app_domain_routes }),
        })
    }
}

impl ManagedPolicyState {
    pub(crate) fn load<S: System>(system: &S) -> io::Result<Self> {
        if let Some(state) = load(system, KEY_MANAGED_POLICY)? {
            return Ok(state);
        }

        if let Some(legacy) =
            load::<_, LegacyManagedPolicyState>(system, KEY_LEGACY_MANAGED_POLICY)?
        {
            return Ok(Self {
                revision: legacy.revision,
                current: legacy.current,
                exit_tags: legacy.exit_tags,
                previous: legacy.previous,
                route_lkg: legacy.route_lkg.map(RouteLkg::from),
                previews: legacy
                    .previews
                    .into_iter()
                    .filter(|entry| entry.preview.activation == Activation::HotUpdate)
                    .map(|entry| PreviewEntry {
                        publisher: entry.publisher,
                        preview: entry.preview,
                        capture: None,
                    })
                    .collect(),
                receipts: legacy.receipts,
                ..Self::default()
            });
        }

        let routes = load::<_, RouteTable>(system, KEY_ROUTES)?.unwrap_or_default();
        let dns_rules = load::<_, DnsRuleTable>(system, KEY_DNS_RULES)?.unwrap_or_default();
        let exit = ExitPolicyState::load(system)?.config;
        Ok(Self {
            current: PolicyConfig {
                routes: routes.rules,
                dns_rules: dns_rules.rules,
                exit_policies: exit.policies,
                app_routes: None,
                app_domain_routes: Vec::new(),
            },
            exit_tags: exit.tags,
            route_lkg: load::<_, RouteTable>(system, KEY_ROUTES_LKG)?.map(RouteLkg::from),
            ..Self::default()
        })
    }

    pub(crate) fn routes(&self) -> RouteTable {
        RouteTable {
            rules: self.current.routes.clone(),
        }
    }

    pub(crate) fn dns_rules(&self) -> DnsRuleTable {
        DnsRuleTable {
            rules: self.current.dns_rules.clone(),
        }
    }

    pub(crate) fn exit_config(&self) -> ExitPolicyConfig {
        ExitPolicyConfig {
            tags: self.exit_tags.clone(),
            policies: self.current.exit_policies.clone(),
        }
    }

    fn snapshot(&self) -> PolicySnapshot {
        PolicySnapshot {
            active_revision: self.revision,
            config: self.current.clone(),
        }
    }

    fn replace(&mut self, candidate: PolicyConfig, remember_routes: bool) -> Result<(), WireError> {
        if self
            .pending_capture
            .as_ref()
            .is_some_and(|pending| pending.approved.is_some())
        {
            return Err(err(
                ErrorCode::InvalidState,
                "已确认的 VPN 接管变更正在执行",
            ));
        }
        let next_revision = self
            .revision
            .checked_add(1)
            .ok_or_else(|| err(ErrorCode::InvalidState, "网络配置版本已耗尽"))?;
        self.previous = Some(self.snapshot());
        if remember_routes {
            self.route_lkg = Some(RouteLkg {
                routes: self.routes(),
                app_domain_routes: self.current.app_domain_routes.clone(),
            });
        }
        self.current = candidate;
        self.revision = next_revision;
        self.previews.clear();
        Ok(())
    }

    fn record(&mut self, receipt: Receipt) {
        self.receipts.push_back(receipt);
        if self.receipts.len() > MAX_RECEIPTS {
            self.receipts.pop_front();
        }
    }
}

/// A managed Android route keeps the package in the full-capture VPN across restarts.
pub fn managed_android_capture<S: System>(system: &S) -> io::Result<Vec<String>> {
    let state = ManagedPolicyState::load(system)?;
    Ok(android_route_packages(&state.current).cloned().collect())
}

/// Read-only startup plan for VpnService. The runtime still revalidates the
/// signed publication before the new TUN may forward any traffic.
pub fn managed_android_capture_plan<S: System>(
    system: &S,
    allow_activation: bool,
) -> io::Result<Option<AndroidCapturePlan>> {
    let state = ManagedPolicyState::load(system)?;
    if let Some(scope) = state.restoring_capture {
        return Ok(Some(AndroidCapturePlan {
            scope,
            activating: false,
        }));
    }
    if let Some(approved) = state.pending_capture.and_then(|pending| pending.approved) {
        return Ok(Some(AndroidCapturePlan {
            scope: if allow_activation {
                approved.desired
            } else {
                approved.previous
            },
            activating: allow_activation,
        }));
    }
    Ok(state.committed_capture.map(|scope| AndroidCapturePlan {
        scope,
        activating: false,
    }))
}

/// Revert to local Android capture preferences on an explicit device-owner
/// rebuild. The caller must have stopped the daemon before writing its store.
pub fn reset_managed_android_capture<S: System>(system: &S) -> io::Result<()> {
    let mut state = ManagedPolicyState::load(system)?;
    if android_route_packages(&state.current).next().is_some()
        || state.restoring_capture.is_some()
        || state.pending_capture.as_ref().is_some_and(|pending| pending.approved.is_some())
    {
        return Err(io::Error::other("VPN 正在执行或维持受管接管范围"));
    }
    if state.committed_capture.take().is_some() {
        save(system, KEY_MANAGED_POLICY, &state)?;
    }
    Ok(())
}

/// 要按应用接管（全量 VPN、不绕过）的 Android 包：整应用指定了出口的，以及有交叉规则（R150）的——
/// 交叉规则要先认出连接属于这个应用才能生效。
fn android_route_packages(config: &PolicyConfig) -> impl Iterator<Item = &String> {
    config
        .app_routes
        .iter()
        .flatten()
        .filter_map(|rule| match (&rule.selector, &rule.action) {
            (AppSelector::AndroidPackage(package), AppAction::Route(_)) => Some(package),
            _ => None,
        })
        .chain(config.app_domain_routes.iter().filter_map(|rule| match &rule.selector {
            AppSelector::AndroidPackage(package) => Some(package),
            AppSelector::LinuxService(_) => None,
        }))
}

/// 本机平台上应用的选择器种类：Android 上是包名，其他平台是 Linux 受管服务。
pub(crate) fn local_selector(app: &str) -> AppSelector {
    if cfg!(target_os = "android") {
        AppSelector::AndroidPackage(app.to_owned())
    } else {
        AppSelector::LinuxService(app.to_owned())
    }
}

/// 交叉规则的审计（R151）：同一应用内的重复/遮蔽，以及被全局拒绝/出口策略挡住的。
pub(crate) fn audit_app_domain_routes(config: &PolicyConfig) -> Vec<route::AuditIssue> {
    let labelled: Vec<(String, Rule)> = config
        .app_domain_routes
        .iter()
        .map(|rule| {
            (
                rule.selector.to_string(),
                Rule { matcher: rule.matcher.clone(), outbound: rule.outbound.clone() },
            )
        })
        .collect();
    app_route::audit_app_rules(&config.routes, &labelled)
}

fn digest(value: &impl Serialize, max: usize) -> Result<[u8; 32], WireError> {
    let bytes = postcard::to_allocvec(value).map_err(internal)?;
    if bytes.len() > max {
        return Err(err(ErrorCode::InvalidInput, "配置超过大小限制"));
    }
    Ok(Hash::of(&bytes).0)
}

fn normalize_matcher(matcher: &Matcher) -> Result<Matcher, WireError> {
    let normalized = match matcher {
        Matcher::Domain(domain) => Matcher::parse_domain(domain),
        Matcher::DomainExact(domain) => Matcher::parse_domain_exact(domain),
        Matcher::Cidr { net, prefix } => Matcher::parse_cidr(&format!("{net}/{prefix}")),
    }
    .map_err(|message| err(ErrorCode::InvalidInput, message))?;
    if let Matcher::Domain(name) | Matcher::DomainExact(name) = &normalized {
        if name.len() > 253 || name.split('.').any(|label| label.len() > 63) {
            return Err(err(ErrorCode::InvalidInput, "规则中的域名过长"));
        }
    }
    Ok(normalized)
}

pub(crate) fn normalize_route_matchers(rules: &mut [Rule]) -> Result<(), WireError> {
    for rule in rules {
        rule.matcher = normalize_matcher(&rule.matcher)?;
    }
    Ok(())
}

fn domains_overlap(left: &Matcher, right: &Matcher) -> bool {
    fn contains(outer: &Matcher, inner: &Matcher) -> bool {
        let inner = match inner {
            Matcher::Domain(name) | Matcher::DomainExact(name) => name,
            Matcher::Cidr { .. } => return false,
        };
        match outer {
            Matcher::Domain(name) => {
                inner == name
                    || inner
                        .strip_suffix(name)
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
            Matcher::DomainExact(name) => inner == name,
            Matcher::Cidr { .. } => false,
        }
    }
    contains(left, right) || contains(right, left)
}

fn hard_outbound(action: &Outbound) -> bool {
    app_route::is_hard(action)
}

/// 交叉规则的上限（R150）。
pub(crate) const MAX_APP_DOMAIN_RULES: usize = 256;

impl<T: Transport, S: System> Node<T, S> {
    pub(crate) fn managed_policy_revision(&self) -> u64 {
        self.managed_policy.borrow().revision
    }

    pub(crate) fn managed_policy_get(&self, previous: bool) -> Result<PolicySnapshot, WireError> {
        let state = self.managed_policy.borrow();
        if previous {
            state
                .previous
                .clone()
                .ok_or_else(|| err(ErrorCode::NotFound, "没有可回滚的网络配置"))
        } else {
            Ok(state.snapshot())
        }
    }

    pub(crate) fn managed_policy_operation(
        &self,
        operation_id: [u8; 16],
        peer: NodeId,
    ) -> Result<PolicyOperation, WireError> {
        self.refresh_unconfirmed_capture()?;
        let state = self.managed_policy.borrow();
        if let Some(pending) = state.pending_capture.as_ref().filter(|pending| {
            pending.signed.publication.publisher == peer
                && pending.signed.publication.operation_id == operation_id
        }) {
            return Ok(self.awaiting_capture(pending));
        }
        state
            .receipts
            .iter()
            .find(|saved| saved.publisher == peer && saved.operation.operation_id == operation_id)
            .map(|receipt| receipt.operation.clone())
            .ok_or_else(|| err(ErrorCode::NotFound, "找不到该配置操作"))
    }

    fn normalize_policy_outbound(
        &self,
        outbound: &mut Outbound,
        config: &PolicyConfig,
    ) -> Result<(), WireError> {
        match outbound {
            Outbound::Direct | Outbound::Reject => {}
            Outbound::Exit(device) => *device = self.policy_exit_node(device)?.to_string(),
            Outbound::Policy(name) if config.exit_policies.contains_key(name) => {}
            Outbound::Policy(name) => {
                return Err(err(ErrorCode::InvalidInput, format!("没有出口策略 {name}")))
            }
            Outbound::Socks5(upstream) => {
                if Target::parse(upstream).is_none_or(|target| target.port == 0) {
                    return Err(err(
                        ErrorCode::InvalidInput,
                        "SOCKS5 上游必须包含合法主机和端口",
                    ));
                }
            }
            Outbound::Adaptive(exits) => {
                if exits.is_empty() || exits.len() > MAX_POLICY_RULES {
                    return Err(err(ErrorCode::InvalidInput, "自适应规则缺少出口或出口过多"));
                }
                for exit in exits {
                    *exit = self.policy_exit_node(exit)?.to_string();
                }
            }
        }
        Ok(())
    }

    fn policy_exit_node(&self, name: &str) -> Result<NodeId, WireError> {
        let device = self.resolve(name)?;
        if device.node_id == self.me() {
            return Err(err(
                ErrorCode::InvalidInput,
                "本机不能作为自身的 Nexus 出口",
            ));
        }
        Ok(device.node_id)
    }

    fn checked_policy(
        &self,
        candidate: &PolicyConfig,
    ) -> Result<(PolicyConfig, Activation, Vec<String>), WireError> {
        let count = candidate.routes.len()
            + candidate.dns_rules.len()
            + candidate.exit_policies.len()
            + candidate.app_routes.as_ref().map_or(0, Vec::len)
            + candidate.app_domain_routes.len();
        if count > MAX_POLICY_RULES {
            return Err(err(ErrorCode::InvalidInput, "网络配置规则过多"));
        }
        let mut config = candidate.clone();
        for (name, constraint) in &mut config.exit_policies {
            self.normalize_exit_constraint(name, constraint, true)?;
        }
        let mut routes = std::mem::take(&mut config.routes);
        for route in &mut routes {
            route.matcher = normalize_matcher(&route.matcher)?;
            self.normalize_policy_outbound(&mut route.outbound, &config)?;
        }
        config.routes = routes;
        let mut dns_ids = BTreeSet::new();
        for rule in &mut config.dns_rules {
            if rule.id.trim().is_empty() || rule.id.len() > 128 || !dns_ids.insert(&rule.id) {
                return Err(err(ErrorCode::InvalidInput, "DNS 规则标识无效或重复"));
            }
            rule.matcher = normalize_matcher(&rule.matcher)?;
            if matches!(rule.matcher, Matcher::Cidr { .. }) {
                return Err(err(ErrorCode::InvalidInput, "DNS 规则需要域名选择器"));
            }
            if let DnsAction::Override { ips, .. } = &rule.action {
                if ips.is_empty() || ips.len() > 32 {
                    return Err(err(ErrorCode::InvalidInput, "DNS 改写需要 1 到 32 个地址"));
                }
                // Returning a real IP would erase the domain used for forwarding policy.
                if config.routes.iter().any(|route| {
                    route.outbound != Outbound::Direct
                        && domains_overlap(&rule.matcher, &route.matcher)
                }) {
                    return Err(err(
                        ErrorCode::InvalidInput,
                        "DNS 地址改写会绕过匹配域名的路由策略",
                    ));
                }
            }
        }

        let mut activation = Activation::HotUpdate;
        if let Some(mut rules) = config.app_routes.take() {
            let mut selectors = BTreeSet::new();
            for rule in &mut rules {
                if !selectors.insert(rule.selector.clone()) {
                    return Err(err(ErrorCode::InvalidInput, "应用绑定重复"));
                }
                if let AppAction::Route(outbound) = &mut rule.action {
                    self.normalize_policy_outbound(outbound, &config)?;
                }
                if self.validate_managed_app(rule)? == Activation::VpnRebuild {
                    activation = Activation::VpnRebuild;
                }
                if matches!(rule.action, AppAction::BypassCapture) {
                    activation = Activation::VpnRebuild;
                }
            }
            config.app_routes = Some(rules);
        }
        let mut cross = std::mem::take(&mut config.app_domain_routes);
        if cross.len() > MAX_APP_DOMAIN_RULES {
            return Err(err(ErrorCode::InvalidInput, "应用内按域名的规则过多"));
        }
        for rule in &mut cross {
            rule.matcher = normalize_matcher(&rule.matcher)?;
            self.normalize_policy_outbound(&mut rule.outbound, &config)?;
            // 交叉规则要求目标能认出这个应用的连接：与整应用出口同样检查接管能力。
            let probe = ManagedAppRule {
                selector: rule.selector.clone(),
                action: AppAction::Route(rule.outbound.clone()),
            };
            if self.validate_managed_app(&probe)? == Activation::VpnRebuild {
                activation = Activation::VpnRebuild;
            }
        }
        config.app_domain_routes = cross;
        let warnings = route::audit_rules(&config.routes)
            .issues
            .into_iter()
            .chain(audit_app_domain_routes(&config))
            .take(16)
            .map(|issue| issue.message)
            .collect();
        Ok((config, activation, warnings))
    }

    fn closes_flows(&self, candidate: &PolicyConfig) -> bool {
        let state = self.managed_policy.borrow();
        let current = &state.current;
        (candidate.routes != current.routes && candidate.routes.iter().any(|route| hard_outbound(&route.outbound)))
            || candidate.exit_policies != current.exit_policies
            || (candidate.app_routes != current.app_routes && candidate.app_routes.iter().flatten().any(|rule| {
                matches!(&rule.action, AppAction::Route(outbound) if hard_outbound(outbound))
            }))
            || (candidate.app_domain_routes != current.app_domain_routes
                && candidate.app_domain_routes.iter().any(|rule| hard_outbound(&rule.outbound)))
    }

    pub(crate) fn managed_policy_preview(
        &self,
        peer: NodeId,
        grant_revision: u64,
        expected_revision: u64,
        candidate: &PolicyConfig,
    ) -> Result<PolicyPreview, WireError> {
        let mut state = self.managed_policy.borrow().clone();
        if state.revision != expected_revision {
            return Err(err(
                ErrorCode::InvalidState,
                "基础配置版本已变化，请重新读取",
            ));
        }
        let config_digest = digest(candidate, MAX_POLICY_BYTES)?;
        let (config, activation, mut warnings) = self.checked_policy(candidate)?;
        let capture = if activation == Activation::VpnRebuild {
            let scope = self.protected_capture()?;
            if !scope.full {
                warnings.push("VPN 将接管所有未排除的应用流量".into());
            }
            warnings.push("设备所有者需要确认。VPN 重建期间活动连接可能中断".into());
            Some(scope)
        } else {
            None
        };
        let now = self.system.now();
        let preview = PolicyPreview {
            target: self.me(),
            expected_revision,
            config_digest,
            grant_revision,
            expires_at: Timestamp(now.0.saturating_add(PREVIEW_TTL_MS)),
            activation,
            closes_disallowed_flows: self.closes_flows(&config),
            warnings,
        };
        state
            .previews
            .retain(|entry| entry.preview.expires_at.0 > now.0);
        if state
            .previews
            .iter()
            .filter(|entry| entry.publisher == peer)
            .count()
            == MAX_PREVIEWS_PER_PUBLISHER
        {
            if let Some(index) = state
                .previews
                .iter()
                .position(|entry| entry.publisher == peer)
            {
                state.previews.remove(index);
            }
        }
        if state.previews.len() == MAX_PREVIEWS {
            state.previews.pop_front();
        }
        state.previews.push_back(PreviewEntry {
            publisher: peer,
            preview: preview.clone(),
            capture,
        });
        self.store_managed_policy(state)?;
        Ok(preview)
    }

    pub(crate) fn managed_policy_apply(
        &self,
        peer: NodeId,
        grant_revision: u64,
        signed: &SignedPolicyPublication,
    ) -> Result<PolicyOperation, WireError> {
        let publication_digest = self.verify_policy_publication(peer, grant_revision, signed)?;
        self.refresh_unconfirmed_capture()?;
        let publication = &signed.publication;
        let mut state = self.managed_policy.borrow().clone();
        let operation_id = publication.operation_id;
        if let Some(pending) = state.pending_capture.as_ref().filter(|pending| {
            pending.signed.publication.publisher == peer
                && pending.signed.publication.operation_id == operation_id
        }) {
            if pending.publication_digest != publication_digest {
                return Err(err(ErrorCode::InvalidState, "已使用的配置操作标识"));
            }
            return Ok(self.awaiting_capture(pending));
        }
        if let Some(receipt) = state
            .receipts
            .iter()
            .find(|entry| entry.publisher == peer && entry.operation.operation_id == operation_id)
        {
            if receipt.publication_digest != publication_digest {
                return Err(err(ErrorCode::InvalidState, "已使用的配置操作标识"));
            }
            return Ok(receipt.operation.clone());
        }

        let apply = || {
            let preview = &publication.preview;
            let entry = state
                .previews
                .iter()
                .find(|entry| entry.publisher == peer && &entry.preview == preview)
                .ok_or_else(|| err(ErrorCode::InvalidState, "目标节点的配置预检不存在或已过期"))?;
            let (candidate, activation) = self.recheck_candidate(publication)?;
            if activation != preview.activation {
                return Err(err(ErrorCode::InvalidState, "配置影响已变化，请重新预检"));
            }
            if activation == Activation::VpnRebuild {
                if state.pending_capture.is_some() {
                    return Err(err(
                        ErrorCode::InvalidState,
                        "已有 VPN 接管变更等待本机处理",
                    ));
                }
                if entry.capture.as_ref() != Some(&self.protected_capture()?) {
                    return Err(err(
                        ErrorCode::InvalidState,
                        "VPN 接管范围已变化，请重新预检",
                    ));
                }
            }
            Ok((candidate, entry.capture.clone()))
        };
        let error = match apply() {
            Ok((_, Some(expected_capture))) => {
                let pending = PendingCapture {
                    signed: signed.clone(),
                    publication_digest,
                    expected_capture,
                    approved: None,
                };
                let operation = self.awaiting_capture(&pending);
                state.pending_capture = Some(pending);
                self.store_managed_policy(state)?;
                self.record_managed_policy_event(&operation);
                return Ok(operation);
            }
            Ok((candidate, None)) => state.replace(candidate, true).err(),
            Err(error) => Some(error),
        };
        self.save_policy_receipt(state, peer, operation_id, publication_digest, error)
    }

    fn verify_policy_publication(
        &self,
        peer: NodeId,
        grant_revision: u64,
        signed: &SignedPolicyPublication,
    ) -> Result<[u8; 32], WireError> {
        let publication = &signed.publication;
        if publication.publisher != peer
            || publication.target != self.me()
            || publication.preview.target != self.me()
            || Some(publication.network) != self.trust.borrow().root
            || publication.preview.grant_revision != grant_revision
        {
            return Err(err(ErrorCode::Denied, "配置签名身份、目标或授权版本不匹配"));
        }
        if !signed.verifies_signature()
            || publication.preview.config_digest
                != digest(&publication.candidate, MAX_POLICY_BYTES)?
        {
            return Err(err(ErrorCode::Denied, "配置签名或摘要无效"));
        }
        digest(signed, MAX_POLICY_BYTES + 16 * 1024)
    }

    fn recheck_candidate(
        &self,
        publication: &nexus_wire::management::PolicyPublication,
    ) -> Result<(PolicyConfig, Activation), WireError> {
        let preview = &publication.preview;
        if self.managed_policy_revision() != preview.expected_revision {
            return Err(err(
                ErrorCode::InvalidState,
                "基础配置版本已变化，请重新预检",
            ));
        }
        if preview.expires_at.0 <= self.system.now().0 {
            return Err(err(ErrorCode::InvalidState, "目标节点的配置预检已过期"));
        }
        let (candidate, activation, _) = self.checked_policy(&publication.candidate)?;
        if self.closes_flows(&candidate) != preview.closes_disallowed_flows {
            return Err(err(ErrorCode::InvalidState, "配置影响已变化，请重新预检"));
        }
        Ok((candidate, activation))
    }

    fn recheck_capture_authorization(&self, pending: &PendingCapture) -> Result<(), WireError> {
        let peer = pending.signed.publication.publisher;
        let grant = self.require_management_scope(peer, ManagementScope::WritePolicy)?;
        if self.verify_policy_publication(peer, grant.revision, &pending.signed)?
            != pending.publication_digest
        {
            return Err(err(ErrorCode::Denied, "待执行配置的签名摘要已变化"));
        }
        let preview = &pending.signed.publication.preview;
        if preview.expires_at.0 <= self.system.now().0
            || self.managed_policy_revision() != preview.expected_revision
        {
            return Err(err(
                ErrorCode::InvalidState,
                "基础配置版本已变化或预检已过期",
            ));
        }
        Ok(())
    }

    fn protected_capture(&self) -> Result<AndroidCapture, WireError> {
        let observation = self
            .managed_platform
            .borrow()
            .as_ref()
            .and_then(|adapter| adapter.observe_capture())
            .ok_or_else(|| {
                err(
                    ErrorCode::UnsupportedVersion,
                    "无法确认当前 Android VPN 接管范围",
                )
            })?;
        if !observation.protected {
            return Err(err(
                ErrorCode::InvalidState,
                "VPN 重建需要系统始终开启 VPN 并阻止未使用 VPN 的连接",
            ));
        }
        Ok(observation.scope)
    }

    fn awaiting_capture(&self, pending: &PendingCapture) -> PolicyOperation {
        PolicyOperation {
            operation_id: pending.signed.publication.operation_id,
            target: self.me(),
            active_revision: self.managed_policy_revision(),
            status: PolicyOperationStatus::AwaitingLocalConfirmation,
            error: None,
        }
    }

    fn refresh_unconfirmed_capture(&self) -> Result<(), WireError> {
        let pending = self.managed_policy.borrow().pending_capture.clone();
        if let Some(pending) = pending.filter(|pending| pending.approved.is_none()) {
            if let Err(error) = self.recheck_capture_authorization(&pending) {
                let state = self.managed_policy.borrow().clone();
                self.reject_capture(state, error)?;
            }
        }
        Ok(())
    }

    pub(crate) fn managed_policy_pending(
        &self,
    ) -> Result<Option<PendingPolicyConfirmation>, WireError> {
        self.refresh_unconfirmed_capture()?;
        Ok(self
            .managed_policy
            .borrow()
            .pending_capture
            .as_ref()
            .map(|pending| PendingPolicyConfirmation {
                publication: pending.signed.publication.clone(),
                confirmed: pending.approved.is_some(),
            }))
    }

    /// Effective revision, who produced it and any pending local confirmation (R153).
    /// The source is remote only when the current revision is exactly an applied receipt.
    pub(crate) fn managed_policy_status(&self) -> Result<PolicyStatus, WireError> {
        let pending = self.managed_policy_pending()?;
        let state = self.managed_policy.borrow();
        let source = if state.revision == 0 {
            PolicySource::Default
        } else {
            match state.receipts.iter().rev().find(|receipt| {
                receipt.operation.status == PolicyOperationStatus::Applied
                    && receipt.operation.active_revision == state.revision
            }) {
                Some(receipt) => PolicySource::Remote {
                    publisher: receipt.publisher,
                    name: self
                        .roster()
                        .and_then(|roster| roster.device(receipt.publisher).map(|d| d.name.clone())),
                    operation_id: receipt.operation.operation_id,
                },
                None => PolicySource::Local,
            }
        };
        let pending_publisher_name = pending.as_ref().and_then(|p| {
            self.roster()
                .and_then(|roster| roster.device(p.publication.publisher).map(|d| d.name.clone()))
        });
        Ok(PolicyStatus {
            active_revision: state.revision,
            source,
            pending,
            pending_publisher_name,
        })
    }

    pub(crate) fn managed_policy_confirm(
        &self,
        publisher: NodeId,
        operation_id: [u8; 16],
        approve: bool,
    ) -> Result<PolicyOperation, WireError> {
        self.refresh_unconfirmed_capture()?;
        let mut state = self.managed_policy.borrow().clone();
        let Some(pending) = state.pending_capture.as_ref().filter(|pending| {
            pending.signed.publication.publisher == publisher
                && pending.signed.publication.operation_id == operation_id
        }) else {
            return self.managed_policy_operation(operation_id, publisher);
        };
        if pending.approved.is_some() {
            return Ok(self.awaiting_capture(pending));
        }
        if !approve {
            return self.reject_capture(
                state,
                err(ErrorCode::Denied, "目标设备所有者拒绝了 VPN 接管变更"),
            );
        }

        let platform = self.managed_platform.borrow().clone();
        let approval = (|| {
            self.recheck_capture_authorization(pending)?;
            let (candidate, activation) = self.recheck_candidate(&pending.signed.publication)?;
            if activation != Activation::VpnRebuild {
                return Err(err(
                    ErrorCode::InvalidState,
                    "VPN 接管范围已经变化，请重新预检",
                ));
            }
            if candidate
                .app_routes
                .iter()
                .flatten()
                .any(|rule| matches!(rule.action, AppAction::BypassCapture))
            {
                return Err(err(
                    ErrorCode::UnsupportedVersion,
                    "远程策略不能为 Android 应用取消 VPN 接管",
                ));
            }
            let previous = self.protected_capture()?;
            if previous != pending.expected_capture {
                return Err(err(
                    ErrorCode::InvalidState,
                    "VPN 接管范围已变化，请重新预检",
                ));
            }
            let mut desired = previous.clone();
            desired.full = true;
            for package in
                android_route_packages(&candidate).chain(android_route_packages(&state.current))
            {
                desired.bypass.remove(package);
            }
            if desired == previous {
                return Err(err(
                    ErrorCode::InvalidState,
                    "实际 VPN 接管范围无需重建，请重新预检",
                ));
            }
            Ok(ConfirmedCapture { previous, desired })
        })();
        let approved = match approval {
            Ok(approved) => approved,
            Err(error) => return self.reject_capture(state, error),
        };
        let operation = self.awaiting_capture(pending);
        state
            .pending_capture
            .as_mut()
            .expect("matched pending capture")
            .approved = Some(approved.clone());
        self.store_managed_policy(state.clone())?;
        // The adapter prepares a replacement TUN before stopping the existing one.
        // A synchronous failure means Android left the existing TUN in place.
        if let Err(error) = platform
            .expect("required capture adapter")
            .rebuild_capture(&approved.previous, &approved.desired)
        {
            return self.reject_capture(state, error);
        }
        Ok(operation)
    }

    /// Called before the daemon attaches to the Android TUN and handles traffic.
    /// An error leaves the new TUN unopened by the forwarding runtime.
    pub fn reconcile_managed_capture_startup(&self) -> Result<(), WireError> {
        let mut state = self.managed_policy.borrow().clone();
        let observed = self
            .managed_platform
            .borrow()
            .as_ref()
            .and_then(|adapter| adapter.observe_capture());
        if let Some(restoring) = &state.restoring_capture {
            if observed
                .as_ref()
                .is_some_and(|actual| actual.scope.covers(restoring))
            {
                state.restoring_capture = None;
                return self.store_managed_policy(state);
            }
            return Err(err(
                ErrorCode::InvalidState,
                "Android 尚未恢复原有 VPN 接管范围",
            ));
        }
        let Some(pending) = state.pending_capture.take() else {
            return Ok(());
        };
        let Some(approved) = pending.approved.as_ref() else {
            return self.refresh_unconfirmed_capture();
        };
        let activation = (|| {
            self.recheck_capture_authorization(&pending)?;
            if !observed.as_ref().is_some_and(|actual| {
                actual.activating && actual.protected && actual.scope.covers(&approved.desired)
            }) {
                return Err(err(
                    ErrorCode::InvalidState,
                    "Android 无法确认新接管范围和持续阻断状态",
                ));
            }
            let (candidate, method) = self.recheck_candidate(&pending.signed.publication)?;
            if method != Activation::HotUpdate {
                return Err(err(
                    ErrorCode::InvalidState,
                    "Android 实际接管范围无法执行已确认配置",
                ));
            }
            state.replace(candidate, true)
        })();
        let error = activation.err();
        let requires_restore = error.is_some()
            && !observed.as_ref().is_some_and(|actual| {
                !actual.activating && actual.scope.covers(&approved.previous)
            });
        if error.is_none() {
            state.committed_capture = Some(approved.desired.clone());
        } else if requires_restore {
            state.restoring_capture = Some(approved.previous.clone());
        }
        let publication = &pending.signed.publication;
        self.save_policy_receipt(
            state,
            publication.publisher,
            publication.operation_id,
            pending.publication_digest,
            error,
        )?;
        if requires_restore {
            return Err(err(
                ErrorCode::InvalidState,
                "接管变更未生效，正在恢复原有 VPN 接管范围",
            ));
        }
        Ok(())
    }

    fn reject_capture(
        &self,
        mut state: ManagedPolicyState,
        error: WireError,
    ) -> Result<PolicyOperation, WireError> {
        let pending = state
            .pending_capture
            .take()
            .expect("stored pending capture");
        let publication = &pending.signed.publication;
        self.save_policy_receipt(
            state,
            publication.publisher,
            publication.operation_id,
            pending.publication_digest,
            Some(error),
        )
    }

    fn save_policy_receipt(
        &self,
        mut state: ManagedPolicyState,
        publisher: NodeId,
        operation_id: [u8; 16],
        publication_digest: [u8; 32],
        error: Option<WireError>,
    ) -> Result<PolicyOperation, WireError> {
        let operation = PolicyOperation {
            operation_id,
            target: self.me(),
            active_revision: state.revision,
            status: if error.is_none() {
                PolicyOperationStatus::Applied
            } else {
                PolicyOperationStatus::Rejected
            },
            error,
        };
        state.record(Receipt {
            publisher,
            publication_digest,
            operation: operation.clone(),
        });
        if operation.status == PolicyOperationStatus::Applied {
            self.install_managed_policy(state)?;
        } else {
            self.store_managed_policy(state)?;
        }
        self.record_managed_policy_event(&operation);
        Ok(operation)
    }

    fn store_managed_policy(&self, state: ManagedPolicyState) -> Result<(), WireError> {
        save(&self.system, KEY_MANAGED_POLICY, &state).map_err(internal)?;
        *self.managed_policy.borrow_mut() = state;
        Ok(())
    }

    fn install_managed_policy(&self, state: ManagedPolicyState) -> Result<(), WireError> {
        let routes = state.routes();
        let dns = state.dns_rules();
        let exit = state.exit_config();
        let revision = state.revision;
        self.store_managed_policy(state)?;
        *self.routes.borrow_mut() = routes;
        *self.dns_rules.borrow_mut() = dns;
        self.exit_policy.borrow_mut().config = exit;
        self.policy_revision.set(revision);
        self.close_disallowed_policy_flows();
        Ok(())
    }

    pub(crate) fn replace_local_routes(
        &self,
        mut routes: RouteTable,
        remember_routes: bool,
    ) -> Result<route::RuleAudit, WireError> {
        normalize_route_matchers(&mut routes.rules)?;
        let audit = if remember_routes {
            route::audit_rules(&routes.rules)
        } else {
            route::RuleAudit::default()
        };
        let mut state = self.managed_policy.borrow().clone();
        let mut candidate = state.current.clone();
        candidate.routes = routes.rules;
        state.replace(candidate, remember_routes)?;
        self.install_managed_policy(state)?;
        Ok(audit)
    }

    /// 回滚到上一版快照：全局规则与应用交叉规则（R150）一起恢复。
    pub(crate) fn rollback_local_routes(&self) -> Result<(), WireError> {
        let RouteLkg { mut routes, app_domain_routes } = self
            .managed_policy
            .borrow()
            .route_lkg
            .clone()
            .ok_or_else(|| err(ErrorCode::NotFound, "没有可回滚的上一版规则快照"))?;
        let outbounds = routes.rules.iter().map(|rule| &rule.outbound);
        for outbound in outbounds.chain(app_domain_routes.iter().map(|rule| &rule.outbound)) {
            if let Outbound::Policy(name) = outbound {
                if !self.exit_policy.borrow().has_policy(name) {
                    return Err(err(
                        ErrorCode::InvalidState,
                        "上一版规则引用了已删除的出口策略",
                    ));
                }
            }
        }
        normalize_route_matchers(&mut routes.rules)?;
        let mut state = self.managed_policy.borrow().clone();
        let mut candidate = state.current.clone();
        candidate.routes = routes.rules;
        candidate.app_domain_routes = app_domain_routes;
        state.replace(candidate, false)?;
        self.install_managed_policy(state)
    }

    pub(crate) fn replace_local_dns(&self, dns: DnsRuleTable) -> Result<(), WireError> {
        let mut state = self.managed_policy.borrow().clone();
        let mut candidate = state.current.clone();
        candidate.dns_rules = dns.rules;
        state.replace(candidate, false)?;
        self.install_managed_policy(state)
    }

    pub(crate) fn replace_local_exit_config(
        &self,
        exit: ExitPolicyConfig,
    ) -> Result<(), WireError> {
        let mut state = self.managed_policy.borrow().clone();
        let mut candidate = state.current.clone();
        candidate.exit_policies = exit.policies;
        state.exit_tags = exit.tags;
        state.replace(candidate, false)?;
        self.install_managed_policy(state)
    }

    pub(crate) fn managed_policy_uses_exit(&self, name: &str) -> bool {
        let state = self.managed_policy.borrow();
        state.current.app_routes.iter().flatten().any(|rule| {
            matches!(&rule.action, AppAction::Route(Outbound::Policy(policy)) if policy == name)
        }) || state
            .current
            .app_domain_routes
            .iter()
            .any(|rule| matches!(&rule.outbound, Outbound::Policy(policy) if policy == name))
    }

    pub(crate) fn managed_route_decision(
        &self,
        target: &Target,
        routing: &TunRouting,
    ) -> (Decision, bool) {
        let layered = self.managed_route_layer(target, routing);
        let app = matches!(layered.layer, Layer::AppDomain | Layer::AppDefault);
        (layered.decision, app)
    }

    /// 四层判定（R150，见 `nexus_net_core::app_route`）：
    /// 1. `.internal` 与全局拒绝/出口策略；2. 应用交叉规则；3. 整应用动作（受管 `app_routes`，没有时是本机按应用出口 R112）；
    /// 4. 其余全局规则与默认出站。归属不明且有应用规则时 fail-closed；只有平台已验证的 legacy 出口
    ///    且不存在可能匹配目标的交叉规则、没有受管整应用配置时，才能保留该出口。
    pub(crate) fn managed_route_layer(&self, target: &Target, routing: &TunRouting) -> app_route::Layered {
        let decision = self.decide_route(target);
        if app_route::global_is_hard(&decision) {
            return app_route::Layered { layer: Layer::Hard, decision, app_rule: None };
        }
        let fixed = |layer, outbound| app_route::Layered { layer, decision: Decision::Default(outbound), app_rule: None };
        let state = self.managed_policy.borrow();
        let config = &state.current;
        let has_app_policy = config.app_routes.as_ref().is_some_and(|apps| !apps.is_empty())
            || !config.app_domain_routes.is_empty();
        let (legacy, app_id) = match routing {
            TunRouting::Application { outbound, app_id } => (outbound, app_id),
            TunRouting::FullCapture if has_app_policy => return fixed(Layer::AppDefault, Outbound::Reject),
            TunRouting::FullCapture | TunRouting::FakeIp => {
                return app_route::Layered { layer: Layer::Global, decision, app_rule: None }
            }
        };
        let Some(app) = app_id else {
            // #407：平台验证的 legacy 出口只证明共享 UID 的整应用动作一致，
            // 不证明应用 × 域名／地址段规则一致。没有唯一应用身份时，任何
            // 可能匹配此目标的交叉规则都必须保持 fail-closed（R150/R125），
            // 防止把本应拒绝或指定出口的流量改成 legacy 直连或其他出口。
            let may_match_app_domain = config.app_domain_routes.iter().any(|rule| rule.matcher.matches(target));
            if config.app_routes.is_none() && !may_match_app_domain {
                if let Some(outbound) = legacy {
                    return fixed(Layer::AppDefault, outbound.clone());
                }
            }
            if has_app_policy {
                return fixed(Layer::AppDefault, Outbound::Reject);
            }
            return app_route::Layered { layer: Layer::Global, decision, app_rule: None };
        };
        let selector = local_selector(app);
        let app_default = match &config.app_routes {
            None => legacy.clone(),
            Some(apps) => apps
                .iter()
                .find(|entry| entry.selector == selector)
                .map(|entry| match &entry.action {
                    AppAction::Route(outbound) => outbound.clone(),
                    AppAction::BypassCapture => Outbound::Reject,
                })
                .or_else(|| legacy.clone()),
        };
        let rules: Vec<(usize, Rule)> = config
            .app_domain_routes
            .iter()
            .enumerate()
            .filter(|(_, rule)| rule.selector == selector)
            .map(|(index, rule)| (index, Rule { matcher: rule.matcher.clone(), outbound: rule.outbound.clone() }))
            .collect();
        let mut layered = app_route::decide_layered(
            target,
            &self.routes.borrow().rules,
            &self.default_outbound.borrow(),
            rules.iter().map(|(index, rule)| (*index, rule)),
            app_default.as_ref(),
        );
        if layered.layer == Layer::Global {
            layered.decision = decision;
        }
        layered
    }

    /// 本机的交叉规则（R150）及应用此刻是否被接管。
    pub(crate) fn app_domain_routes(&self) -> Vec<nexus_wire::AppRouteInfo> {
        let captured = self.managed_platform_snapshot().apps;
        self.managed_policy
            .borrow()
            .current
            .app_domain_routes
            .iter()
            .map(|rule| nexus_wire::AppRouteInfo { captured: captured.contains(&rule.selector), rule: rule.clone() })
            .collect()
    }

    /// 本机加一条交叉规则（R150）。应用此刻没被接管时照样保存，并在提示里说明规则暂不生效。
    pub(crate) fn route_app_add(&self, mut rule: AppDomainRule) -> Result<(u32, Vec<String>), WireError> {
        AppSelector::parse(rule.selector.name()).map_err(|message| err(ErrorCode::InvalidInput, message))?;
        if local_selector(rule.selector.name()) != rule.selector {
            let wanted = if cfg!(target_os = "android") { "Android 包名" } else { "Linux 受管服务（*.service）" };
            return Err(err(
                ErrorCode::InvalidInput,
                format!(
                    "本机只认 {wanted}，{} 在本机永远不会命中：手机上的应用请在管理设备上用 nexus manage policy 远程下发",
                    rule.selector
                ),
            ));
        }
        rule.matcher = normalize_matcher(&rule.matcher)?;
        self.validate_local_outbound(&rule.outbound)?;
        let mut state = self.managed_policy.borrow().clone();
        let mut candidate = state.current.clone();
        if candidate.app_domain_routes.len() >= MAX_APP_DOMAIN_RULES {
            return Err(err(ErrorCode::InvalidInput, format!("应用内按域名的规则最多 {MAX_APP_DOMAIN_RULES} 条")));
        }
        candidate.app_domain_routes.push(rule.clone());
        let index = candidate.app_domain_routes.len();
        let mut warnings: Vec<String> = audit_app_domain_routes(&candidate)
            .into_iter()
            .filter(|issue| issue.rule_index == index)
            .map(|issue| issue.message)
            .collect();
        if !matches!(rule.matcher, Matcher::Cidr { .. }) {
            warnings.push(
                "域名规则要求该应用经 Nexus 的名字服务（198.18.0.2）解析：应用自带 DoH（例如浏览器的“安全 DNS”）时按域名命中不了，请关闭它或改用 --cidr"
                    .into(),
            );
        }
        if !self.managed_platform_snapshot().apps.contains(&rule.selector) {
            warnings.push(format!(
                "本机此刻没有接管 {app} 的流量，规则已保存但暂不生效：先用 nexus daemon --managed-service {app}=/run/netns/<名字> 把它放进受管入口",
                app = rule.selector
            ));
        }
        state.replace(candidate, true)?;
        self.install_managed_policy(state)?;
        Ok((index as u32, warnings))
    }

    pub(crate) fn route_app_rm(&self, index: u32) -> Result<(), WireError> {
        let mut state = self.managed_policy.borrow().clone();
        let mut candidate = state.current.clone();
        if index == 0 || index as usize > candidate.app_domain_routes.len() {
            return Err(err(ErrorCode::NotFound, format!("没有第 {index} 条应用规则（见 nexus route app ls）")));
        }
        candidate.app_domain_routes.remove(index as usize - 1);
        state.replace(candidate, true)?;
        self.install_managed_policy(state)
    }

    /// 按应用说明一个目标会走哪里（R150）：与实际转发用同一个判定（`managed_route_layer`）。
    pub(crate) fn route_explain_app(
        &self,
        target: &str,
        app: &AppSelector,
    ) -> Result<nexus_wire::RouteExplanation, WireError> {
        use nexus_wire::RouteExplanation as E;
        let t = Target::parse(target)
            .ok_or_else(|| err(ErrorCode::InvalidInput, format!("目标应当写成 主机:端口：{target}")))?;
        let routing = TunRouting::Application { outbound: None, app_id: Some(app.name().to_owned()) };
        let layered = self.managed_route_layer(&t, &routing);
        let captured = self.managed_platform_snapshot().apps.contains(app);
        let state = self.managed_policy.borrow();
        Ok(match (layered.layer, layered.decision) {
            (_, Decision::Service { device, service }) => E::Service { device, service },
            (_, Decision::Device { device }) => E::Device {
                device, port: t.port, tcp_group: None, udp_group: None, groups: Vec::new(), error: None,
            },
            (_, Decision::BadInternalName) => E::BadInternalName,
            (_, Decision::Rule { index, .. }) => E::Rule { index: index as u32 + 1, rule: state.current.routes[index].clone() },
            (Layer::AppDomain, Decision::Default(_)) => {
                let index = layered.app_rule.unwrap_or_default();
                E::AppDomain {
                    app: app.name().to_owned(),
                    index: index as u32 + 1,
                    rule: state.current.app_domain_routes[index].clone(),
                    captured,
                }
            }
            (Layer::AppDefault, Decision::Default(outbound)) => E::AppDefault { app: app.name().to_owned(), outbound, captured },
            (_, Decision::Default(outbound)) => self.unified_explanation(&t, &outbound).unwrap_or(E::Default { outbound }),
        })
    }

    pub(crate) fn policy_flow_permitted(
        &self,
        target: &Target,
        routing: &TunRouting,
        actual_exit: Option<NodeId>,
    ) -> bool {
        match self.managed_route_decision(target, routing).0 {
            Decision::Rule { outbound, .. } | Decision::Default(outbound) => match outbound {
                Outbound::Reject => false,
                Outbound::Policy(policy) => {
                    actual_exit.is_some_and(|actual| self.exit_policy_allows_exit(&policy, actual))
                }
                _ => true,
            },
            Decision::BadInternalName => false,
            Decision::Service { .. } | Decision::Device { .. } => true,
        }
    }

    pub(crate) fn guard_policy_flow(
        &self,
        id: u64,
        target: &Target,
        routing: TunRouting,
        actual_exit: Option<NodeId>,
        selected: Decision,
    ) -> Option<ManagedPolicyFlow<'_>> {
        let current = self.managed_route_decision(target, &routing).0;
        if !same_forwarding(&selected, &current) || !self.policy_flow_permitted(target, &routing, actual_exit) {
            return None;
        }
        let (cancel, revoked) = oneshot::channel();
        self.managed_policy_flows.borrow_mut().insert(
            id,
            ActiveFlow {
                target: target.clone(),
                routing,
                actual_exit,
                selected,
                _cancel: cancel,
            },
        );
        Some(ManagedPolicyFlow {
            id,
            flows: &self.managed_policy_flows,
            revoked,
        })
    }

    /// A unified-table update cannot silently retain an old outbound or
    /// migrate an established socket. Keep only sockets whose selection is equivalent.
    pub(super) fn close_changed_unified_flows(&self) {
        self.managed_policy_flows.borrow_mut().retain(|_, flow| {
            let current = self.managed_route_decision(&flow.target, &flow.routing).0;
            same_forwarding(&flow.selected, &current)
                && self.policy_flow_permitted(&flow.target, &flow.routing, flow.actual_exit)
        });
    }

    fn close_disallowed_policy_flows(&self) {
        self.managed_policy_flows.borrow_mut().retain(|_, flow| {
            // Dropping the sender wakes the data path. The target itself is kept
            // only for the lifetime of the live forwarding socket.
            self.policy_flow_permitted(&flow.target, &flow.routing, flow.actual_exit)
        });
    }
}

fn same_forwarding(old: &Decision, current: &Decision) -> bool {
    match (old, current) {
        (Decision::Rule { outbound: left, .. } | Decision::Default(left),
            Decision::Rule { outbound: right, .. } | Decision::Default(right)) => left == right,
        _ => old == current,
    }
}

pub(crate) struct ActiveFlow {
    target: Target,
    routing: TunRouting,
    actual_exit: Option<NodeId>,
    selected: Decision,
    _cancel: oneshot::Sender<()>,
}

pub(crate) struct ManagedPolicyFlow<'a> {
    id: u64,
    flows: &'a RefCell<BTreeMap<u64, ActiveFlow>>,
    pub(crate) revoked: oneshot::Receiver<()>,
}

pub(crate) struct OpenedPolicyStream<'a, U> {
    pub(crate) upstream: U,
    pub(crate) id: u64,
    pub(crate) policy: ManagedPolicyFlow<'a>,
}

impl Drop for ManagedPolicyFlow<'_> {
    fn drop(&mut self) {
        self.flows.borrow_mut().remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    // covers: R125
    use super::*;

    #[test]
    fn rejects_unrepresentable_prefix_and_detects_dns_route_overlap() {
        let invalid = Matcher::Cidr {
            net: "192.0.2.0".parse().unwrap(),
            prefix: 255,
        };
        assert_eq!(
            normalize_matcher(&invalid).unwrap_err().code,
            ErrorCode::InvalidInput
        );
        let outer = Matcher::parse_domain("example.org").unwrap();
        let inner = Matcher::parse_domain_exact("service.example.org").unwrap();
        assert!(domains_overlap(&outer, &inner));
        let unrelated = Matcher::parse_domain("unrelated.org").unwrap();
        assert!(!domains_overlap(&inner, &unrelated));
    }

    /// covers: R150 —— 旧版 LKG（只有全局规则）按“没有交叉规则”读取；没有交叉规则时编码与旧版逐字节相同。
    #[test]
    fn route_lkg_reads_old_snapshots_and_keeps_cross_rules() {
        #[derive(Serialize)]
        struct Write<'a>(#[serde(with = "lkg_encoding")] &'a Option<RouteLkg>);
        #[derive(Serialize, Deserialize)]
        struct New(#[serde(with = "lkg_encoding")] Option<RouteLkg>);
        let routes = RouteTable {
            rules: vec![Rule { matcher: Matcher::parse_domain("example.com").unwrap(), outbound: Outbound::Reject }],
        };
        for old in [None, Some(routes.clone())] {
            let bytes = postcard::to_allocvec(&old).unwrap();
            let read: New = postcard::from_bytes(&bytes).unwrap();
            assert_eq!(read.0, old.clone().map(RouteLkg::from));
            assert_eq!(postcard::to_allocvec(&Write(&read.0)).unwrap(), bytes);
        }
        let with_cross = Some(RouteLkg {
            routes,
            app_domain_routes: vec![AppDomainRule {
                selector: AppSelector::LinuxService("browser.service".into()),
                matcher: Matcher::parse_domain("example.com").unwrap(),
                outbound: Outbound::Direct,
            }],
        });
        let bytes = postcard::to_allocvec(&Write(&with_cross)).unwrap();
        assert_eq!(postcard::from_bytes::<New>(&bytes).unwrap().0, with_cross);
        assert!(postcard::from_bytes::<Option<RouteTable>>(&bytes).is_err(), "旧版本读到新快照要报错而不是丢规则");
    }

    #[test]
    fn transaction_versions_are_monotonic_and_preserve_legacy_app_semantics() {
        let mut state = ManagedPolicyState::default();
        let app_rules = PolicyConfig {
            app_routes: Some(Vec::new()),
            ..PolicyConfig::default()
        };
        state.replace(app_rules, true).unwrap();
        let migrated =
            postcard::from_bytes::<ManagedPolicyState>(&postcard::to_allocvec(&state).unwrap())
                .unwrap();
        assert_eq!(migrated.revision, 1);
        assert_eq!(migrated.current.app_routes, Some(Vec::new()));
        let rollback = migrated.previous.unwrap().config;
        assert_eq!(rollback.app_routes, None);
        state.replace(rollback, true).unwrap();
        assert_eq!(state.revision, 2);
        assert_eq!(state.current.app_routes, None);
    }
}
