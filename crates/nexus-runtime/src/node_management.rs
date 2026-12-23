//! Target-local device management authorization and platform adapter (R124, R125).

use crate::{err, internal, load, save, Node, REQUEST_TIMEOUT};
use nexus_core_proto::{NodeId, PublicKey, Timestamp};
use nexus_fabric::Transport;
use nexus_sys::System;
use nexus_wire::management::{
    Activation, AppSelector, ApplicationCapability, ManagedAppRule, ManagedCapabilities,
    ManagedRequest, ManagedResponse, ManagementGrant, ManagementScope, NetworkLink, Platform,
    PolicyField, ProxyEngineObservation, Readiness, RouteAction, SCHEMA_VERSION,
};
use nexus_wire::{CtlResponse, ErrorCode, Request, Response, WireError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

const ACCESS_KEY: &str = "node-management-access-v1";
const MAX_GRANTS: usize = 128;
const ALL_SCOPES: &[ManagementScope] = &[
    ManagementScope::ReadState,
    ManagementScope::ReadDiagnostics,
    ManagementScope::Probe,
    ManagementScope::ReadPolicy,
    ManagementScope::WritePolicy,
];

/// A snapshot of the platform's actual capture and observation state.
pub struct ManagedPlatformSnapshot {
    pub platform: Platform,
    pub vpn_active: Option<bool>,
    pub network_links: Vec<NetworkLink>,
    pub network_observed_at: Option<Timestamp>,
    pub apps: Vec<AppSelector>,
    pub app_routing: ApplicationCapability,
}

impl Default for ManagedPlatformSnapshot {
    fn default() -> Self {
        let platform = match std::env::consts::OS {
            "linux" => Platform::Linux,
            "android" => Platform::Android,
            _ => Platform::Other,
        };
        Self {
            platform,
            vpn_active: None,
            network_links: Vec::new(),
            network_observed_at: None,
            apps: Vec::new(),
            app_routing: ApplicationCapability {
                readiness: Readiness::Unsupported,
                selectors: Vec::new(),
                capture_scope: "none".into(),
                tcp: false,
                udp: false,
                activation: Vec::new(),
            },
        }
    }
}

type AppValidator = dyn Fn(&ManagedAppRule) -> Result<Activation, WireError> + Send + Sync;

/// Android's actual VPN route and exclusion scope. The Nexus app's own loop
/// prevention exclusion is included in `bypass`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AndroidCapture {
    pub full: bool,
    pub bypass: BTreeSet<String>,
}

impl AndroidCapture {
    pub(crate) fn covers(&self, required: &Self) -> bool {
        (!required.full || self.full) && self.bypass.is_subset(&required.bypass)
    }
}

/// Observation from the VPN service after Android has established its TUN.
#[derive(Deserialize)]
pub struct AndroidCaptureObservation {
    pub scope: AndroidCapture,
    pub protected: bool,
    pub activating: bool,
}

type CaptureObserver = dyn Fn() -> Option<AndroidCaptureObservation> + Send + Sync;
type CaptureRebuilder =
    dyn Fn(&AndroidCapture, &AndroidCapture) -> Result<(), WireError> + Send + Sync;
/// 订阅命中摘要提供者（R190）：runtime 不知道本机 data_dir，由 daemon 注入读取函数；
/// 参数是最近决策条数上限。未注入时回应空摘要（引擎未启用）。
type SubscriptionHitsProvider =
    dyn Fn(u32) -> nexus_wire::management::SubscriptionHits + Send + Sync;

/// 代理引擎状态提供者（R273/F22③）：状态文件直读 + 可能的本地控制面查询是异步的，
/// 由 daemon 注入；未注入时 `manage state --view proxy` 回应不可用说明。
type ProxyStatusFuture = Pin<Box<dyn Future<Output = ProxyEngineObservation> + Send>>;
type ProxyStatusProvider = dyn Fn() -> ProxyStatusFuture + Send + Sync;

#[derive(Clone)]
pub struct ManagedPlatform {
    snapshot: Arc<dyn Fn() -> ManagedPlatformSnapshot + Send + Sync>,
    validate: Arc<AppValidator>,
    capture: Option<(Arc<CaptureObserver>, Arc<CaptureRebuilder>)>,
    subscription_hits: Option<Arc<SubscriptionHitsProvider>>,
    proxy_status: Option<Arc<ProxyStatusProvider>>,
}

impl ManagedPlatform {
    pub fn new(
        snapshot: impl Fn() -> ManagedPlatformSnapshot + Send + Sync + 'static,
        validate: impl Fn(&ManagedAppRule) -> Result<Activation, WireError> + Send + Sync + 'static,
    ) -> Self {
        Self {
            snapshot: Arc::new(snapshot),
            validate: Arc::new(validate),
            capture: None,
            subscription_hits: None,
            proxy_status: None,
        }
    }

    /// 注入订阅命中摘要读取（R190）；daemon 用本机 data_dir 的落盘快照实现。
    pub fn with_subscription_hits(
        mut self,
        provider: impl Fn(u32) -> nexus_wire::management::SubscriptionHits + Send + Sync + 'static,
    ) -> Self {
        self.subscription_hits = Some(Arc::new(provider));
        self
    }

    pub(crate) fn subscription_hits(
        &self,
        limit: u32,
    ) -> nexus_wire::management::SubscriptionHits {
        match &self.subscription_hits {
            Some(provider) => provider(limit),
            None => nexus_wire::management::SubscriptionHits {
                recording: true,
                ..Default::default()
            },
        }
    }

    /// 注入代理引擎状态读取（R273/F22③）；daemon 用本机 data_dir 的状态文件与本地控制面实现。
    pub fn with_proxy_status(
        mut self,
        provider: impl Fn() -> ProxyStatusFuture + Send + Sync + 'static,
    ) -> Self {
        self.proxy_status = Some(Arc::new(provider));
        self
    }

    pub(crate) async fn proxy_status(&self) -> Option<ProxyEngineObservation> {
        match &self.proxy_status {
            Some(provider) => Some(provider().await),
            None => None,
        }
    }

    pub fn with_android_capture(
        mut self,
        observe: impl Fn() -> Option<AndroidCaptureObservation> + Send + Sync + 'static,
        rebuild: impl Fn(&AndroidCapture, &AndroidCapture) -> Result<(), WireError>
            + Send
            + Sync
            + 'static,
    ) -> Self {
        self.capture = Some((Arc::new(observe), Arc::new(rebuild)));
        self
    }

    pub(crate) fn observe_capture(&self) -> Option<AndroidCaptureObservation> {
        let (observe, _) = self.capture.as_ref()?;
        observe()
    }

    pub(crate) fn rebuild_capture(
        &self,
        previous: &AndroidCapture,
        desired: &AndroidCapture,
    ) -> Result<(), WireError> {
        let (_, rebuild) = self.capture.as_ref().ok_or_else(|| {
            err(
                ErrorCode::UnsupportedVersion,
                "此平台不支持安全重建接管范围",
            )
        })?;
        rebuild(previous, desired)
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub(crate) struct ManagementAccess {
    network: Option<PublicKey>,
    latest_revision: u64,
    entries: BTreeMap<NodeId, AuthorizedManager>,
}

#[derive(Clone, Serialize, Deserialize)]
struct AuthorizedManager {
    grant: ManagementGrant,
    member_since: Timestamp,
}

impl ManagementAccess {
    pub(crate) fn load<S: System>(system: &S) -> std::io::Result<Self> {
        Ok(load(system, ACCESS_KEY)?.unwrap_or_default())
    }

    pub(crate) fn grant(
        &self,
        network: PublicKey,
        peer: NodeId,
        member_since: Timestamp,
    ) -> Option<&ManagementGrant> {
        if self.network != Some(network) {
            return None;
        }
        self.entries
            .get(&peer)
            .filter(|entry| entry.member_since == member_since)
            .map(|entry| &entry.grant)
    }

    fn with_grant(
        &self,
        network: PublicKey,
        peer: NodeId,
        member_since: Timestamp,
        mut scopes: Vec<ManagementScope>,
    ) -> Result<Self, WireError> {
        let mut updated = if self.network == Some(network) {
            self.clone()
        } else {
            Self {
                latest_revision: self.latest_revision,
                ..Self::default()
            }
        };
        updated.network = Some(network);
        scopes.sort_unstable();
        scopes.dedup();
        if scopes.is_empty() {
            updated.entries.remove(&peer);
            return Ok(updated);
        }
        if updated
            .grant(network, peer, member_since)
            .is_some_and(|current| current.scopes == scopes)
        {
            return Ok(updated);
        }
        if updated.entries.len() >= MAX_GRANTS && !updated.entries.contains_key(&peer) {
            return Err(err(ErrorCode::InvalidState, "本机的管理授权已达到上限"));
        }
        updated.latest_revision = updated
            .latest_revision
            .checked_add(1)
            .ok_or_else(|| internal("管理授权版本溢出"))?;
        updated.entries.insert(
            peer,
            AuthorizedManager {
                member_since,
                grant: ManagementGrant {
                    node: peer,
                    revision: updated.latest_revision,
                    scopes,
                },
            },
        );
        Ok(updated)
    }
}

impl<T: Transport, S: System> Node<T, S> {
    pub fn set_managed_platform(&self, platform: ManagedPlatform) {
        self.managed_platform.replace(Some(platform));
    }

    pub(crate) fn managed_platform_snapshot(&self) -> ManagedPlatformSnapshot {
        self.managed_platform
            .borrow()
            .as_ref()
            .map_or_else(ManagedPlatformSnapshot::default, |platform| {
                (platform.snapshot)()
            })
    }

    pub(crate) fn validate_managed_app(
        &self,
        rule: &ManagedAppRule,
    ) -> Result<Activation, WireError> {
        let platform = self.managed_platform.borrow();
        let platform = platform
            .as_ref()
            .ok_or_else(|| err(ErrorCode::InvalidState, "目标设备没有启用应用流量接管"))?;
        (platform.validate)(rule)
    }

    pub(crate) fn management_roster(
        &self,
        peer: NodeId,
    ) -> Result<nexus_core_proto::roster::Roster, WireError> {
        let roster = self
            .roster()
            .ok_or_else(|| err(ErrorCode::Denied, "本机尚未入网"))?;
        if roster.device(self.me()).is_none() || roster.device(peer).is_none() {
            return Err(err(ErrorCode::Denied, "设备当前不在本机信任的名册内"));
        }
        self.verify_cached_grant_if_present()?;
        Ok(roster)
    }

    fn management_grant(&self, peer: NodeId) -> Result<ManagementGrant, WireError> {
        let roster = self.management_roster(peer)?;
        if peer == self.me() {
            return Ok(ManagementGrant {
                node: peer,
                revision: 0,
                scopes: ALL_SCOPES.to_vec(),
            });
        }
        self.management_access
            .borrow()
            .grant(
                roster.root,
                peer,
                roster
                    .device(peer)
                    .expect("checked management roster")
                    .added_at,
            )
            .cloned()
            .ok_or_else(|| err(ErrorCode::Denied, "本机未向该设备授予管理权限"))
    }

    pub(crate) fn require_management_scope(
        &self,
        peer: NodeId,
        scope: ManagementScope,
    ) -> Result<ManagementGrant, WireError> {
        let grant = self.management_grant(peer)?;
        if !grant.scopes.contains(&scope) {
            return Err(err(ErrorCode::Denied, "该设备缺少此项管理权限"));
        }
        Ok(grant)
    }

    pub(crate) fn ctl_managed_grant_set(
        &self,
        node: &str,
        scopes: Vec<ManagementScope>,
    ) -> Result<CtlResponse, WireError> {
        let device = self.resolve(node)?;
        let peer = device.node_id;
        if peer == self.me() {
            return Err(err(ErrorCode::InvalidInput, "本机控制者无需授予远程权限"));
        }
        let roster = self
            .roster()
            .ok_or_else(|| err(ErrorCode::InvalidState, "本机尚未入网"))?;
        if roster.device(self.me()).is_none() {
            return Err(err(ErrorCode::Denied, "设备当前不在本机信任的名册内"));
        }
        let mut current = self.management_access.borrow_mut();
        let mut applicable = current.clone();
        applicable.entries.retain(|node, entry| {
            roster
                .device(*node)
                .is_some_and(|device| device.added_at == entry.member_since)
        });
        let updated = applicable.with_grant(roster.root, peer, device.added_at, scopes)?;
        save(&self.system, ACCESS_KEY, &updated).map_err(internal)?;
        *current = updated;
        drop(current);
        Ok(self.ctl_managed_grants())
    }

    pub(crate) fn ctl_managed_grants(&self) -> CtlResponse {
        let mut grants = Vec::new();
        if let Some(roster) = self.roster() {
            let current = self.management_access.borrow();
            if current.network == Some(roster.root) && roster.device(self.me()).is_some() {
                grants.extend(
                    current
                        .entries
                        .values()
                        .filter(|entry| {
                            roster
                                .device(entry.grant.node)
                                .is_some_and(|device| device.added_at == entry.member_since)
                        })
                        .map(|entry| entry.grant.clone()),
                );
            }
        }
        CtlResponse::ManagedGrants(grants)
    }

    pub(crate) async fn ctl_managed_node(
        &self,
        node: &str,
        request: ManagedRequest,
    ) -> Result<CtlResponse, WireError> {
        let response = if node == "." {
            self.handle_managed_request(self.me(), request).await?
        } else {
            let peer = self.resolve(node)?;
            if let ManagedRequest::GetPolicyOperation { operation_id } = &request {
                if let Some(result) = self.published_operation(peer.node_id, *operation_id) {
                    let operation = self.refresh_published_operation(&peer, result).await?;
                    return Ok(CtlResponse::Managed(ManagedResponse::Operation(operation)));
                }
            }
            if peer.node_id == self.me() {
                self.handle_managed_request(self.me(), request).await?
            } else {
                if let ManagedRequest::PreviewPolicy { candidate, .. } = &request {
                    if !candidate.app_domain_routes.is_empty() {
                        // R150：先看目标是否声明了交叉规则能力；旧版本的目标要说清楚升级哪台，而不是悄悄丢规则。
                        let capabilities = match self.request_managed(&peer, ManagedRequest::GetCapabilities).await? {
                            ManagedResponse::Capabilities(capabilities) => capabilities,
                            _ => return Err(err(ErrorCode::UnsupportedVersion, "目标没有返回设备能力")),
                        };
                        require_app_domain_capability(&capabilities, &peer.name)?;
                    }
                }
                self.request_managed(&peer, request).await?
            }
        };
        Ok(CtlResponse::Managed(response))
    }

    pub(crate) async fn request_managed(
        &self,
        peer: &nexus_core_proto::roster::Device,
        request: ManagedRequest,
    ) -> Result<ManagedResponse, WireError> {
        let retry = matches!(
            &request,
            ManagedRequest::GetCapabilities
                | ManagedRequest::GetState { .. }
                | ManagedRequest::GetEvents { .. }
                | ManagedRequest::GetPolicy { .. }
                | ManagedRequest::GetPolicyOperation { .. }
                | ManagedRequest::GetSubscriptionHits { .. }
        )
        .then(|| request.clone());
        let exchange = async {
            let result = self.request(peer, Request::Managed(request), None).await;
            // A peer can replace a transport connection while a stream opens.
            // Reads can reconnect once within the original request deadline.
            if let Some(retry) = retry.filter(|_| result.is_err()) {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                return self.request(peer, Request::Managed(retry), None).await;
            }
            result
        };
        match tokio::time::timeout(REQUEST_TIMEOUT, exchange).await {
            Ok(Ok((Response::Managed(response), _))) => Ok(response),
            Ok(Ok((Response::Error(error), _))) => Err(error),
            Ok(Ok(_)) => Err(err(ErrorCode::UnsupportedVersion, "目标不支持设备管理协议")),
            Ok(Err(error)) => Err(err(ErrorCode::Unreachable, error.to_string())),
            Err(_) => Err(err(ErrorCode::Unreachable, "设备管理请求超时")),
        }
    }

    pub(crate) async fn handle_managed_request(
        &self,
        peer: NodeId,
        request: ManagedRequest,
    ) -> Result<ManagedResponse, WireError> {
        self.handle_managed_request_from(peer, request, nexus_wire::WIRE_MINOR).await
    }

    /// `peer_minor`：请求方的协议次版本。
    pub(crate) async fn handle_managed_request_from(
        &self,
        peer: NodeId,
        request: ManagedRequest,
        peer_minor: u16,
    ) -> Result<ManagedResponse, WireError> {
        let scope = match request.required_scope() {
            Some(scope) => scope,
            None => {
                return match request {
                    ManagedRequest::PullPolicy => self.handle_policy_pull(peer),
                    ManagedRequest::ReportPolicyOperation(result) => {
                        self.handle_policy_ack(peer, result)
                    }
                    _ => Err(internal("未知的策略发布操作")),
                }
            }
        };
        let grant = if matches!(&request, ManagedRequest::GetPolicyOperation { .. }) {
            // Receipts are looked up under the requesting publisher's identity.
            self.require_management_scope(peer, scope)
                .or_else(|_| self.require_management_scope(peer, ManagementScope::WritePolicy))?
        } else {
            self.require_management_scope(peer, scope)?
        };
        let active_revision = self.managed_policy_revision();
        match request {
            ManagedRequest::GetCapabilities => {
                let snapshot = self.managed_platform_snapshot();
                let mut fields = vec![
                    PolicyField::DomainRoute,
                    PolicyField::CidrRoute,
                    PolicyField::DnsRules,
                    PolicyField::ExitPolicies,
                ];
                if !snapshot.app_routing.selectors.is_empty() {
                    fields.push(PolicyField::ApplicationRoutes);
                    // 19.12 及更早的管理节点解不了这个变体，会连整份能力都读不出来。
                    if peer_minor >= APP_DOMAIN_MINOR {
                        fields.push(PolicyField::AppDomainRoutes);
                    }
                }
                Ok(ManagedResponse::Capabilities(ManagedCapabilities {
                    schema_version: SCHEMA_VERSION,
                    platform: snapshot.platform,
                    node: self.me(),
                    scopes: grant.scopes,
                    app_routing: snapshot.app_routing,
                    active_revision,
                    policy_fields: fields,
                    route_actions: vec![
                        RouteAction::Direct,
                        RouteAction::Reject,
                        RouteAction::Exit,
                        RouteAction::Socks5,
                        RouteAction::Policy,
                        RouteAction::Adaptive,
                    ],
                }))
            }
            ManagedRequest::GetState { view, limit, flow_cursor } => {
                if flow_cursor.is_some() && view != nexus_wire::management::StateView::Flows {
                    return Err(err(ErrorCode::InvalidInput, "连接游标仅适用于连接视图"));
                }
                let platform = self.managed_platform_snapshot().platform;
                Ok(ManagedResponse::State(
                    self.managed_state(view, limit, active_revision, platform, flow_cursor)
                        .await,
                ))
            }
            ManagedRequest::GetEvents {
                cursor,
                limit,
                level,
                module,
                since,
                until,
            } => {
                if since.zip(until).is_some_and(|(start, end)| start >= end) {
                    return Err(err(ErrorCode::InvalidInput, "日志结束时间必须晚于开始时间"));
                }
                Ok(ManagedResponse::Events(self.managed_events(
                    cursor, limit, level, module.as_deref(), since, until,
                )))
            }
            ManagedRequest::RunProbe { service } => {
                let sample = self.managed_probe(peer, &service).await?;
                if self.require_management_scope(peer, scope)?.revision != grant.revision {
                    return Err(err(ErrorCode::Denied, "探测期间管理授权已变更"));
                }
                Ok(ManagedResponse::Probe(sample))
            }
            ManagedRequest::GetPolicy { previous } => self
                .managed_policy_get(previous)
                .map(ManagedResponse::Policy),
            ManagedRequest::PreviewPolicy {
                expected_revision,
                candidate,
            } => self
                .managed_policy_preview(peer, grant.revision, expected_revision, &candidate)
                .map(ManagedResponse::Preview),
            ManagedRequest::ApplyPolicy(signed) => self
                .managed_policy_apply(peer, grant.revision, &signed)
                .map(ManagedResponse::Operation),
            ManagedRequest::GetPolicyOperation { operation_id } => self
                .managed_policy_operation(operation_id, peer)
                .map(ManagedResponse::Operation),
            // R190：scope 已由 required_scope 要求 ReadDiagnostics 并在上面校验。
            ManagedRequest::GetSubscriptionHits { limit } => {
                let hits = self
                    .managed_platform
                    .borrow()
                    .as_ref()
                    .map(|platform| platform.subscription_hits(limit.min(500)))
                    .unwrap_or_else(|| nexus_wire::management::SubscriptionHits {
                        recording: true,
                        ..Default::default()
                    });
                Ok(ManagedResponse::SubscriptionHits(hits))
            }
            ManagedRequest::PullPolicy | ManagedRequest::ReportPolicyOperation(_) => {
                Err(internal("策略邮箱请求没有走专用授权路径"))
            }
        }
    }
}

/// 交叉规则（R150）从这个协议次版本起才有。
pub(crate) const APP_DOMAIN_MINOR: u16 = 13;

/// 管理节点下发带交叉规则的策略前检查目标的能力声明（R150）。
pub(crate) fn require_app_domain_capability(
    capabilities: &ManagedCapabilities,
    device: &str,
) -> Result<(), WireError> {
    if capabilities.policy_fields.contains(&PolicyField::AppDomainRoutes) {
        return Ok(());
    }
    let reason = if capabilities.policy_fields.contains(&PolicyField::ApplicationRoutes) {
        format!("{device} 的版本较旧，不支持应用内按域名的规则（app_domain_routes，需要协议 19.13）：请先升级 {device}，或从候选策略里去掉这些规则")
    } else {
        format!("{device} 没有启用按应用接管（Android 需按应用接管的 VPN，Linux 需 daemon --managed-service），不能使用应用内按域名的规则")
    };
    Err(err(ErrorCode::UnsupportedVersion, reason))
}

#[cfg(test)]
mod tests {
    // covers: R124, R125
    use super::*;

    #[test]
    fn app_domain_rules_require_the_declared_capability() {
        // covers: R150
        let mut capabilities = ManagedCapabilities {
            schema_version: SCHEMA_VERSION,
            platform: Platform::Android,
            node: NodeId([1; 32]),
            scopes: vec![],
            app_routing: ManagedPlatformSnapshot::default().app_routing,
            active_revision: 0,
            policy_fields: vec![PolicyField::DomainRoute],
            route_actions: vec![],
        };
        let none = require_app_domain_capability(&capabilities, "phone").unwrap_err();
        assert_eq!(none.code, ErrorCode::UnsupportedVersion);
        assert!(none.message.contains("没有启用按应用接管"), "{}", none.message);
        capabilities.policy_fields.push(PolicyField::ApplicationRoutes);
        let old = require_app_domain_capability(&capabilities, "phone").unwrap_err();
        assert!(old.message.contains("请先升级 phone"), "{}", old.message);
        capabilities.policy_fields.push(PolicyField::AppDomainRoutes);
        require_app_domain_capability(&capabilities, "phone").unwrap();
    }

    #[test]
    fn grants_bind_the_network_and_advance_after_revocation() {
        let network = PublicKey([1; 32]);
        let peer = NodeId([2; 32]);
        let joined = Timestamp(1);
        let scopes = vec![ManagementScope::ReadState];
        let stored = ManagementAccess::default()
            .with_grant(network, peer, joined, scopes.clone())
            .unwrap();
        assert!(stored.grant(network, peer, Timestamp(2)).is_none());
        let generation = stored.grant(network, peer, joined).unwrap().revision;
        assert!(stored.grant(PublicKey([3; 32]), peer, joined).is_none());
        assert!(stored.grant(network, NodeId([3; 32]), joined).is_none());
        let unchanged = stored
            .with_grant(network, peer, joined, scopes.clone())
            .unwrap();
        assert_eq!(
            unchanged.grant(network, peer, joined).unwrap().revision,
            generation
        );
        let revoked = stored
            .with_grant(network, peer, joined, Vec::new())
            .unwrap();
        assert!(revoked.grant(network, peer, joined).is_none());
        let restored = revoked.with_grant(network, peer, joined, scopes).unwrap();
        assert!(restored.grant(network, peer, joined).unwrap().revision > generation);
    }
}
