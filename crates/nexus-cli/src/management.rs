//! Owner-facing, allowlisted view of the local daemon for the native UI.

use crate::{call, exit_for, path_str, Ctl, UnixCtl};
use nexus_core_proto::host::HostAffinity;
use nexus_core_proto::connectivity::{RelayScope, TransitLimits};
use nexus_net_core::app_route::audit_app_rules;
use nexus_net_core::route::{audit_rules, Matcher, Outbound, Rule};
use nexus_wire::connectivity::{
    ConnectivityCtl, ConnectivityCtlResponse, RelayAddSpec, RendezvousAddSpec, TransitServersSpec,
};
use nexus_wire::management::{
    AppDomainRule, AppSelector,
    EventCursor, EventLevel, ManagedRequest, ManagedResponse, ManagedState, ManagementScope, PolicyConfig,
    PolicyPreview, StateView,
};
use nexus_wire::{CtlRequest, CtlResponse, EnrollmentDecisionReport, ServiceInfo};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Uses the same data directory convention as the CLI.
pub fn default_data_dir() -> PathBuf {
    if let Some(path) = std::env::var_os("NEXUS_DATA_DIR") {
        return path.into();
    }
    #[cfg(windows)]
    if let Some(path) = std::env::var_os("LOCALAPPDATA").or_else(|| std::env::var_os("USERPROFILE")) {
        return PathBuf::from(path).join("nexus");
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| ".".into());
    home.join(".local/share/nexus")
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DnsEdit {
    Add { id: String, domain: String, action: String, address: Option<String>, ttl: Option<u32> },
    Remove { id: String },
}

/// UI code can send these requests, never an arbitrary control protocol message.
#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HttpFaultEdit {
    Add { id: String, host: String, path: String, status: u16 },
    Remove { id: String },
}

#[derive(Debug, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Devices {},
    LocalRecoveryReadiness {},
    Paths { device: String },
    Services { device: String },
    LocalShares {},
    LocalServicePublish {
        name: String,
        port: u16,
        protocol: String,
        confirmed: bool,
        #[serde(default)]
        host: Option<String>,
    },
    LocalShareRevoke { id: String, confirmed: bool },
    /// R160、R161：本机已发布、可选来分享的服务（名字与协议；UDP 由界面标为不能分享）。
    LocalShareServices {},
    /// R160、R161：为本机已发布的一个服务创建临时分享（链接只在这次回应里出现，列表里不再显示）。
    LocalShareCreate { service: String, ttl_minutes: u32, max_uses: Option<u32>, allow_input: bool, confirmed: bool },
    LocalServiceRegistrations {},
    LocalServiceRemove { name: String, revision: String, confirmed: bool },
    ServiceHealth { device: String, service: String, probe: bool },
    Flows {},
    RoutePreview { target: String, app: Option<String> },
    UnifiedRouteStatus {},
    UnifiedRoutePreview { plan: String },
    UnifiedRouteApply { plan: String, preview: String, confirmed: bool },
    DnsRules {},
    HttpDebugRules {},
    HttpFaultPreview { draft: HttpFaultEdit },
    HttpFaultApply { draft: HttpFaultEdit, preview: String },
    HttpDebugPreview { host: String, path: String },
    LocalDnsProbe { domain: String },
    DnsChangePreview { change: DnsEdit },
    DnsChangeApply { change: DnsEdit, preview: String },
    DnsExplain { domain: String },
    RouteAudit {},
    Routes {},
    RulePreview { rule: RuleDraft },
    RuleApply { rule: RuleDraft, preview: String },
    RuleRemovePreview { index: u32 },
    RuleRemove { index: u32, preview: String },
    RuleRollback {},
    /// R157 Vault 页：只有元数据、授权与审计，没有读取秘密值的操作。
    VaultOverview {},
    VaultAudit {},
    VaultRemove { name: String, expected: String },
    VaultGrantSet { name: String, devices: Vec<String>, version: u64, expected: String },
    /// R157 网络参数页：锚点、本机出口与常驻程序启动参数（只读，需重启生效）。
    NetworkSettings {},
    NetworkAnchorSet { url: Option<String>, confirmed: bool },
    NetworkExitSet { enabled: bool, confirmed: bool },
    /// R157：编辑第 `index` 条（从 1 开始）。预览只读，给出修改前后与冲突变化；替换时核对预览。
    RuleReplacePreview { index: u32, rule: RuleDraft },
    RuleReplace { index: u32, rule: RuleDraft, preview: String },
    /// R150：本机的应用内规则（应用 × 域名/地址段）。
    AppRoutes {},
    AppRulePreview { app: String, rule: RuleDraft },
    AppRuleApply { app: String, rule: RuleDraft, preview: String },
    /// 删除第 `index` 条；`expected` 是界面上显示的那条（应用 · 匹配），不一致时拒绝，防止删错。
    AppRuleRemove { index: u32, expected: String },
    EnrollmentInvite { ttl_secs: Option<u64>, discovery_url: Option<String> },
    EnrollmentRequest {
        invite: String,
        name: Option<String>,
        platform: Option<String>,
        discovery_url: Option<String>,
    },
    EnrollmentStatus { request_id: Option<String> },
    EnrollmentList {},
    EnrollmentGrants {},
    EnrollmentGrantSet { device_id: String, days: Option<u32>, confirmed: bool },
    EnrollmentApproverInbox { signer: String },
    EnrollmentApproverSubmit {
        signer: String,
        request_id: String,
        approve: bool,
        sas: Option<nexus_wire::EnrollmentSas>,
    },
    EnrollmentApprove { request_id: String, name: Option<String> },
    EnrollmentApproveStart { request_id: String, name: Option<String> },
    EnrollmentApproveProgress { operation_id: String },
    EnrollmentReject { request_id: String, reason: Option<String> },
    EnrollmentRevoke { device: String, reason: Option<String> },
    DiscoveryStatus {},
    DiscoveryMigrate { url: String, pinned_ca_sha256: Option<String> },
    ManagedCapabilities { device: String },
    ManagedState { device: String, view: StateView, limit: u32, cursor: Option<String> },
    ManagedEvents {
        device: String,
        cursor: Option<String>,
        limit: u32,
        level: Option<EventLevel>,
        module: Option<String>,
        since: Option<nexus_core_proto::Timestamp>,
        until: Option<nexus_core_proto::Timestamp>,
    },
    ManagedProbe { device: String, service: String },
    ManagedPolicy { device: String, previous: bool },
    ManagedPreview { device: String, expected_revision: u64, candidate: String },
    ManagedApply {
        device: String,
        candidate: String,
        preview: PolicyPreview,
        operation_id: Option<String>,
        queue: bool,
    },
    ManagedOperation { device: String, operation_id: String },
    ManagedPolicyPending {},
    /// 本机当前生效的策略版本、管理来源与待确认变更（R153）。
    ManagedPolicyStatus {},
    ManagedPolicyConfirm { publisher: String, operation_id: String, approve: bool },
    ManagedGrants {},
    ManagedGrantSet { device: String, scopes: Vec<ManagementScope> },
    RouteDefault {},
    ProxyEngineStatus {},
    /// R175：本机的 SOCKS5 上游名单；先测试通过才加入，应用只能选用通过的。
    Socks5Upstreams {},
    Socks5UpstreamTest { address: String, add: bool },
    Socks5UpstreamRemove { address: String },
    ProxyEngineImport {
        url: Option<String>,
        yaml: Option<String>,
        name: Option<String>,
        #[serde(default)]
        user_agent: Option<String>,
    },
    ProxyEngineToggle {
        enabled: bool,
        binary_path: Option<String>,
    },
    ProxyEngineGroups {},
    ProxyEngineSelect {
        group: String,
        proxy: String,
    },
    ProxyEngineDelay {
        target: String,
        is_group: bool,
        url: Option<String>,
        timeout_ms: Option<u32>,
    },
    /// R190：订阅命中最近决策（采样）。
    ProxyEngineHits {
        #[serde(default)]
        limit: Option<u32>,
    },
    /// R190：订阅命中聚合 + 从未命中规则。
    ProxyEngineStats {},
    /// R190：域名测试（本地规则匹配 + 当前节点）。
    ProxyEngineTest { target: String },
    /// R190：清空命中记录与聚合。
    ProxyEngineHitsClear {},
    /// R190：开/关命中记录。
    ProxyEngineHitsRecord { recording: bool },
    ConnectivityDoctor { node: Option<String> },
    ConnectivityGatewayStatus {},
    ConnectivityGatewaySet { on: bool },
    ConnectivityRelayProbe { target: String },
    ConnectivityRelayAdd {
        url: String,
        id: Option<String>,
        region: Option<String>,
        lan_prefix: Option<String>,
        #[serde(default)]
        insecure: bool,
        priority: Option<u8>,
        served_by: Option<String>,
    },
    ConnectivityRelayRm { id: String },
    ConnectivityRendezvousProbe { target: String },
    ConnectivityRendezvousAdd {
        url: String,
        id: Option<String>,
        region: Option<String>,
        #[serde(default)]
        insecure: bool,
        priority: Option<u8>,
    },
    ConnectivityRendezvousRm { id: String },
    ConnectivityTransitEnable {
        max_connections: u32,
        max_bandwidth: Option<String>,
        max_bytes: Option<String>,
        max_duration: Option<String>,
    },
    ConnectivityTransitDisable {},
    ConnectivityTransitPolicy {
        requests_allowed: Option<bool>,
        servers_mode: Option<String>,
        servers_list: Option<Vec<String>>,
        deny: Option<Vec<String>>,
        undeny: Option<Vec<String>>,
    },
    ConnectivityReachability {},
    /// 终端（R156）：只开放列出、附着、结束会话三类操作；附着后的读写只作用于本界面附着出的句柄。
    SessionList { device: String },
    SessionKill { device: String, session: String },
    TerminalOpen { device: String, session: String, cols: u32, rows: u32, create: bool },
    TerminalRead { handle: String, wait_ms: u32 },
    TerminalInput { handle: String, data: String },
    TerminalResize { handle: String, cols: u32, rows: u32 },
    TerminalClose { handle: String },
    /// agent 提问（R139）：列出本机能回答的问题；回答或拒答一个问题。
    QuestionList {},
    QuestionAnswer { node: String, id: String, reply: crate::management_questions::UiReply },
    /// 恢复分片（R165，R162 的界面入口）：就位状态与放片请求；确认后分发；持片设备主人确认后放片或拒绝。
    /// 没有“用分片恢复”的操作（只在命令行做），也不返回分片本身。
    RecoverySharesOverview {},
    RecoverySharesCreate { threshold: u8, to: Vec<String>, replaces: Option<String>, confirmed: bool },
    RecoverySharesDecide { id: String, requester: String, release: bool, confirmed: bool },
    /// agent 收件箱（R140）：各设备上本机有权看到的待审批单、问题、agent 会话和最近结局；
    /// 裁决审批单（只有放行一次、放行 10 分钟、拒绝）；只读查看一个会话（不能输入、不改尺寸）。
    InboxList {},
    InboxDecide { node: String, id: String, decision: crate::management_inbox::UiDecision },
    TerminalWatch { device: String, session: String },
    /// 签名审批（R137）：本机登记的签名审批设备；移除一台（再输入设备名确认）；需本人签名的待审批单（只读）。
    SignerStatus {},
    SignerRemove { device: String, expected: String },
    SignedApprovals {},
    /// Vault 条目的释放策略（R138，管理设备）：再输入条目名确认；`version` 是界面看到的版本。
    VaultPolicySet { name: String, signed: bool, max_ttl_ms: u64, version: u64, expected: String },
    /// 手机传感器（R141）：本机每项的开关、对哪些 agent 开放和能否采集；设置一项（整组替换开放名单）。
    SensorStatus {},
    SensorSet { kind: String, enabled: bool, agents: Vec<String> },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleDraft {
    match_kind: MatchKind,
    value: String,
    action: RuleAction,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum MatchKind {
    Domain,
    DomainExact,
    Cidr,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum RuleAction {
    Reject {},
    Direct {},
    Exit { destination: String },
    Policy { destination: String },
}

impl RuleDraft {
    fn into_rule(self) -> Result<Rule, Error> {
        if self.value.is_empty() || self.value.len() > 512 || self.value.chars().any(char::is_control) {
            return Err(Error::new("invalid_input", "请输入域名或网络地址段"));
        }
        let matcher = match self.match_kind {
            MatchKind::Domain => Matcher::parse_domain(&self.value),
            MatchKind::DomainExact => Matcher::parse_domain_exact(&self.value),
            MatchKind::Cidr => Matcher::parse_cidr(&self.value),
        }.map_err(|message| Error::new("invalid_input", message))?;
        let outbound = match self.action {
            RuleAction::Reject {} => Outbound::Reject,
            RuleAction::Direct {} => Outbound::Direct,
            RuleAction::Exit { destination } => Outbound::Exit(identifier(destination)?),
            RuleAction::Policy { destination } => Outbound::Policy(identifier(destination)?),
        };
        Ok(Rule { matcher, outbound })
    }
}

#[derive(Debug, Serialize)]
pub struct Error {
    pub code: &'static str,
    pub message: String,
}

impl Error {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
}

/// Sample times remain null if the transport does not provide one. Rule writes
/// use the daemon's audited import and last-known-good snapshot.
pub async fn query<C: Ctl>(ctl: &C, request: Request) -> Result<Value, Error> {
    query_in_dir(&default_data_dir(), ctl, request).await
}

pub async fn query_in_dir<C: Ctl>(data_dir: &std::path::Path, ctl: &C, request: Request) -> Result<Value, Error> {
    match request {
        Request::Socks5Upstreams {} => return Ok(crate::management_socks5::list(data_dir)),
        Request::Socks5UpstreamTest { address, add } => {
            return crate::management_socks5::test(data_dir, address, add).await
        }
        Request::Socks5UpstreamRemove { address } => return crate::management_socks5::remove(data_dir, &address),
        Request::ProxyEngineStatus {} => {
            let view = crate::proxy_engine::status(data_dir);
            return serde_json::to_value(view).map_err(|_| Error::new("internal", "无法编码代理引擎状态"));
        }
        Request::ProxyEngineImport { url, yaml, name, user_agent } => {
            let summary = if let Some(raw_yaml) = yaml.filter(|s| !s.trim().is_empty()) {
                crate::proxy_engine::import_subscription_yaml(data_dir, &raw_yaml, name, url)
                    .map_err(|msg| Error::new("invalid_input", msg))?
            } else {
                crate::proxy_engine::import_subscription_url_with_user_agent(data_dir, url.as_deref(), name, user_agent.as_deref())
                    .await
                    .map_err(|msg| Error::new("proxy_engine", msg))?
            };
            return serde_json::to_value(summary).map_err(|_| Error::new("internal", "无法编码导入结果"));
        }
        Request::ProxyEngineToggle { enabled, binary_path } => {
            let view = crate::proxy_engine::set_enabled(data_dir, enabled, binary_path)
                .map_err(|msg| Error::new("invalid_state", msg))?;
            return serde_json::to_value(view).map_err(|_| Error::new("internal", "无法编码代理引擎状态"));
        }
        Request::ProxyEngineGroups {} => {
            let groups = crate::proxy_engine::list_groups(data_dir)
                .await
                .map_err(|msg| Error::new("proxy_engine", msg))?;
            return Ok(json!({ "groups": groups }));
        }
        Request::ProxyEngineSelect { group, proxy } => {
            crate::proxy_engine::select_proxy(data_dir, &group, &proxy)
                .await
                .map_err(|msg| Error::new("proxy_engine", msg))?;
            return Ok(json!({ "ok": true, "group": group, "proxy": proxy }));
        }
        Request::ProxyEngineDelay { target, is_group, url, timeout_ms } => {
            let delay = crate::proxy_engine::test_delay(data_dir, &target, is_group, url.as_deref(), timeout_ms)
                .await
                .map_err(|msg| Error::new("proxy_engine", msg))?;
            return Ok(json!({ "target": target, "is_group": is_group, "result": delay }));
        }
        // R190：与 proxy-engine CLI 一致直读 data_dir 落盘快照（同进程时为最新数据）。
        Request::ProxyEngineHits { limit } => {
            let view = crate::proxy_engine::hits_recent(data_dir, limit.unwrap_or(50) as usize);
            return serde_json::to_value(view).map_err(|_| Error::new("internal", "无法编码订阅命中记录"));
        }
        Request::ProxyEngineStats {} => {
            let view = crate::proxy_engine::hits_stats(data_dir).await;
            return serde_json::to_value(view).map_err(|_| Error::new("internal", "无法编码订阅命中统计"));
        }
        Request::ProxyEngineTest { target } => {
            let result = crate::proxy_engine::test_domain(data_dir, &target)
                .await
                .map_err(|msg| Error::new("proxy_engine", msg))?;
            return serde_json::to_value(result).map_err(|_| Error::new("internal", "无法编码域名测试结果"));
        }
        Request::ProxyEngineHitsClear {} => {
            crate::proxy_engine::hits_clear(data_dir).map_err(|msg| Error::new("internal", msg))?;
            return Ok(json!({ "ok": true }));
        }
        Request::ProxyEngineHitsRecord { recording } => {
            let on = crate::proxy_engine::hits_set_recording(data_dir, recording)
                .map_err(|msg| Error::new("internal", msg))?;
            return Ok(json!({ "recording": on }));
        }
        Request::TerminalOpen { device, session, cols, rows, create } => {
            return crate::terminal_bridge::hub()
                .open(crate::UnixCtl::new(data_dir, None), device, session, cols, rows, create)
                .await;
        }
        Request::TerminalRead { handle, wait_ms } => return crate::terminal_bridge::hub().read(&handle, wait_ms).await,
        Request::TerminalInput { handle, data } => return crate::terminal_bridge::hub().input(&handle, data).await,
        Request::TerminalResize { handle, cols, rows } => {
            return crate::terminal_bridge::hub().resize(&handle, cols, rows).await;
        }
        Request::TerminalClose { handle } => return crate::terminal_bridge::hub().close(&handle).await,
        Request::TerminalWatch { device, session } => {
            return crate::management_inbox::watch(data_dir, ctl, device, session).await;
        }
        _ => {}
    }
    let request = match request {
        Request::Devices {} => CtlRequest::List,
        Request::LocalRecoveryReadiness {} => CtlRequest::RecoveryStatus,
        Request::LocalShares {} => return read_local_shares(ctl).await,
        Request::LocalServicePublish { name, port, protocol, confirmed, host } => {
            let valid_name = name.len() <= 63
                && name.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                && name.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric)
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
            if !confirmed || !valid_name || port == 0 || !matches!(protocol.as_str(), "http" | "tcp") {
                return Err(Error::new("invalid_input", "请确认服务名、TCP/HTTP 及 1–65535 的本机端口"));
            }
            let host_text = host.as_deref().unwrap_or("127.0.0.1");
            let ip = nexus_net_core::publish_host::parse_publish_host(host_text)
                .map_err(|e| Error::new("invalid_input", e.message()))?;
            return match call_local(ctl, CtlRequest::Publish {
                name: name.clone(),
                addr: std::net::SocketAddr::new(ip, port),
                proto: protocol,
                env: Vec::new(),
            }).await? {
                CtlResponse::Published { path } if path.rsplit_once('/').is_some_and(|(_, service)| service == name.as_str()) =>
                    Ok(json!({"path": path})),
                _ => Err(Error::new("invalid_state", "未能确认登记结果，请刷新本机服务列表")),
            };
        }
        Request::LocalServiceRegistrations {} => CtlRequest::LocalServiceRegistrationsV2,
        Request::LocalServiceRemove { name, revision, confirmed } => {
            if !confirmed {
                return Err(Error::new("invalid_input", "请确认取消发布"));
            }
            let name = identifier(name)?;
            let revision = revision.parse().map_err(|_| Error::new("invalid_input", "服务状态标识无效，请刷新"))?;
            return match call_local(ctl, CtlRequest::LocalServiceRemove { name: name.clone(), revision }).await? {
                CtlResponse::Ok => Ok(json!({"name": name, "removed": true})),
                _ => Err(Error::new("invalid_state", "无法确认取消发布，请刷新本机服务")),
            };
        }
        Request::LocalShareServices {} => {
            let name = match call_local(ctl, CtlRequest::Status).await? {
                CtlResponse::Status(status) => status.info.map(|info| info.name)
                    .ok_or_else(|| Error::new("invalid_state", "本机还没有加入网络"))?,
                _ => return Err(Error::new("invalid_state", "无法读取本机状态")),
            };
            return match call_local(ctl, CtlRequest::Services { node: name }).await? {
                CtlResponse::Services { services, .. } => Ok(json!({"services": services.into_iter()
                    .map(|s| json!({"name": s.name, "protocol": s.proto})).collect::<Vec<_>>()})),
                _ => Err(Error::new("invalid_state", "无法读取本机服务")),
            };
        }
        Request::LocalShareCreate { service, ttl_minutes, max_uses, allow_input, confirmed } => {
            if !confirmed || !(1..=7 * 24 * 60).contains(&ttl_minutes) || max_uses == Some(0) {
                return Err(Error::new("invalid_input", "须确认创建，有效期 1 分钟到 7 天，次数留空或大于 0"));
            }
            let name = identifier(service)?;
            let target = if allow_input {
                nexus_wire::ShareTarget::Tcp { name: name.clone(), proto: String::new(), view_only: false }
            } else {
                nexus_wire::ShareTarget::Service { name: name.clone() }
            };
            let ttl_ms = u64::from(ttl_minutes) * 60_000;
            return match call_local(ctl, CtlRequest::ShareCreate { target, ttl_ms, max_uses, page: None }).await? {
                CtlResponse::ShareCreated(r) => {
                    let (proto, view_only) = match &r.target {
                        nexus_wire::ShareTarget::Tcp { proto, view_only, .. } => (proto.clone(), *view_only),
                        _ => ("http".to_string(), true),
                    };
                    Ok(json!({"id": r.id, "url": r.url, "kind": r.target.kind_str(), "target": name, "proto": proto,
                        "view_only": view_only, "expires_at": r.expires_at.0, "max_uses": r.max_uses,
                        "host_key_fingerprint": crate::share_host_key(&r.url)}))
                }
                _ => Err(Error::new("invalid_state", "未能确认分享结果，请刷新本机分享")),
            };
        }
        Request::LocalShareRevoke { id, confirmed } => {
            if !confirmed || id.len() != 8 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Error::new("invalid_input", "须确认撤销，且只接受本机分享编号，不接受分享链接"));
            }
            let id = id.to_ascii_lowercase();
            return match call_local(ctl, CtlRequest::ShareRevoke { id: id.clone() }).await? {
                CtlResponse::ShareRevoked(record) if record.id == id && record.revoked => Ok(json!({"id": id, "revoked": true})),
                _ => Err(Error::new("invalid_state", "无法确认撤销结果，请刷新本机分享")),
            };
        }
        Request::Paths { device } => CtlRequest::Paths { device: Some(identifier(device)?) },
        Request::Services { device } => CtlRequest::Services { node: identifier(device)? },
        Request::ServiceHealth { device, service, probe } => CtlRequest::ServiceHealth {
            node: identifier(device)?,
            name: identifier(service)?,
            probe,
        },
        Request::Flows {} => CtlRequest::FlowDecisions { limit: 100 },
        Request::RoutePreview { target, app } => {
            if target.len() > 512 || target.is_empty() || target.chars().any(char::is_control) {
                return Err(Error::new("invalid_input", "目标应为主机名或地址及端口"));
            }
            match app {
                Some(app) => {
                    let app = AppSelector::parse(&app).map_err(|message| Error::new("invalid_input", message))?;
                    CtlRequest::RouteExplainApp { target, app }
                }
                None => CtlRequest::RouteExplain { target },
            }
        }
        Request::UnifiedRouteStatus {} => CtlRequest::UnifiedRoutesStatus,
        Request::UnifiedRoutePreview { plan } =>
            return unified_route_preview(ctl, &plan).await.map(|(_, _, _, value)| value),
        Request::UnifiedRouteApply { plan, preview, confirmed } => {
            if !confirmed {
                return Err(Error::new("invalid_input", "请确认计划会改变流量走向且可能中断受影响连接"));
            }
            let (input, epoch, revision, seen) = unified_route_preview(ctl, &plan).await?;
            if seen["preview"] != preview {
                return Err(Error::new("preview_stale", "计划或本机策略发生变化，请重新预检"));
            }
            CtlRequest::UnifiedRoutesSetIfCurrent { epoch, revision, input }
        }
        Request::DnsRules {} => CtlRequest::DnsRuleList,
        Request::HttpDebugRules {} => CtlRequest::HttpRuleList,
        Request::HttpFaultPreview { draft } => return http_fault_preview(ctl, draft).await.map(|(_, _, value)| value),
        Request::HttpFaultApply { draft, preview } => {
            let (expected, change, current) = http_fault_preview(ctl, draft).await?;
            if current["preview"] != preview {
                return Err(Error::new("preview_stale", "HTTP 规则已改变，请重新预览"));
            }
            return match call_local(ctl, CtlRequest::HttpFaultRulesChangeIfUnchanged { expected, change }).await? {
                CtlResponse::Ok => Ok(json!({"applied": true})),
                _ => Err(Error::new("invalid_state", "未能确认 HTTP 调试规则保存，请刷新")),
            };
        }
        Request::HttpDebugPreview { host, path } => {
            let host = dns_domain(&host)?.to_ascii_lowercase();
            if path.len() > 1024 || !path.starts_with('/') || path.starts_with("//")
                || !path.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'#' | b'\\')) {
                return Err(Error::new("invalid_input", "请输入以 / 开头的路径，不带查询、片段、反斜线或空格"));
            }
            let CtlResponse::HttpRules(rules) = call_local(ctl, CtlRequest::HttpRuleList).await? else {
                return Err(Error::new("invalid_state", "无法读取本机 HTTP 调试规则"));
            };
            let target = nexus_net_core::Target { host: nexus_net_core::Host::Name(host), port: 80 };
            let predicted = nexus_net_core::http_rewrite::matching_http_rule(&target, &path, &rules).map(http_debug_rule);
            return Ok(json!({ "source": "predicted", "match": predicted }));
        }
        Request::DnsChangePreview { change } => return dns_change_preview(ctl, change).await.map(|(_, _, preview)| preview),
        Request::DnsChangeApply { change, preview } => {
            let (expected, change, current) = dns_change_preview(ctl, change).await?;
            if current["preview"] != preview {
                return Err(Error::new("preview_stale", "DNS 规则已改变，请重新预览"));
            }
            return match call_local(ctl, CtlRequest::DnsRulesChangeIfUnchanged { expected, change }).await? {
                CtlResponse::Ok => Ok(json!({"applied": true})),
                _ => Err(Error::new("invalid_state", "未能确认 DNS 规则保存，请刷新")),
            };
        }
        Request::LocalDnsProbe { domain } => {
            let name = dns_domain(&domain)?;
            // Desktop probe: do not assume the Android full-capture policy.
            CtlRequest::DnsProbe { name, full_capture: false }
        }
        Request::DnsExplain { domain } => CtlRequest::DnsExplain { domain: dns_domain(&domain)? },
        Request::RouteAudit {} => CtlRequest::RouteAudit,
        Request::Routes {} => return list_routes_with_hits(ctl).await,
        Request::RouteDefault {} => CtlRequest::RouteDefaultShow,
        Request::RulePreview { rule } => return rule_preview(ctl, rule).await.map(|(_, _, value)| value),
        Request::RuleApply { rule, preview } => {
            let (rule, expected, current) = rule_preview(ctl, rule).await?;
            if current["preview"] != preview || current["canApply"] != true {
                return Err(Error::new("preview_stale", "规则预览已失效或不可应用，请重新预览"));
            }
            CtlRequest::RouteAppendIfUnchanged { rule, expected }
        }
        Request::RuleRemovePreview { index } => return rule_remove_preview(ctl, index).await.map(|(_, value)| value),
        Request::RuleRemove { index, preview } => {
            let (expected, current) = rule_remove_preview(ctl, index).await?;
            if current["preview"] != preview {
                return Err(Error::new("preview_stale", "删除预览已失效，请重新预览"));
            }
            CtlRequest::RouteRemoveIfUnchanged { index, expected }
        }
        Request::RuleReplacePreview { index, rule } => {
            return rule_replace_preview(ctl, index, rule).await.map(|(_, _, value)| value)
        }
        Request::RuleReplace { index, rule, preview } => {
            let (rule, expected, current) = rule_replace_preview(ctl, index, rule).await?;
            if current["preview"] != preview || current["canApply"] != true {
                return Err(Error::new("preview_stale", "修改预览已失效或不可应用，请重新预览"));
            }
            CtlRequest::RouteReplaceIfUnchanged { index, rule, expected }
        }
        Request::RuleRollback {} => CtlRequest::RouteRollback,
        Request::VaultOverview {} => return crate::management_settings::vault_overview(ctl).await,
        Request::VaultAudit {} => return crate::management_settings::vault_audit(ctl).await,
        Request::QuestionList {} => return crate::management_questions::list(ctl).await,
        Request::SignerStatus {} => return crate::management_signed::signer_status(ctl).await,
        Request::SignerRemove { device, expected } => return crate::management_signed::signer_remove(ctl, device, expected).await,
        Request::SignedApprovals {} => return crate::management_signed::approvals(ctl).await,
        Request::VaultPolicySet { name, signed, max_ttl_ms, version, expected } => {
            return crate::management_signed::vault_policy_set(ctl, name, signed, max_ttl_ms, version, expected).await
        }
        Request::QuestionAnswer { node, id, reply } => return crate::management_questions::answer(ctl, node, id, reply).await,
        Request::RecoverySharesOverview {} => return crate::management_recovery::overview(ctl).await,
        Request::RecoverySharesCreate { threshold, to, replaces, confirmed } => {
            return crate::management_recovery::create(ctl, threshold, to, replaces, confirmed).await
        }
        Request::RecoverySharesDecide { id, requester, release, confirmed } => {
            return crate::management_recovery::decide(ctl, id, requester, release, confirmed).await
        }
        Request::SensorStatus {} => return crate::management_sensors::status(ctl).await,
        Request::SensorSet { kind, enabled, agents } => return crate::management_sensors::set(ctl, kind, enabled, agents).await,
        Request::InboxList {} => return crate::management_inbox::list(ctl).await,
        Request::InboxDecide { node, id, decision } => return crate::management_inbox::decide(ctl, node, id, decision).await,
        Request::VaultRemove { name, expected } => return crate::management_settings::vault_remove(ctl, name, expected).await,
        Request::VaultGrantSet { name, devices, version, expected } => {
            return crate::management_settings::vault_grant_set(ctl, name, devices, version, expected).await
        }
        Request::NetworkSettings {} => return crate::management_settings::network_settings(ctl).await,
        Request::NetworkAnchorSet { url, confirmed } => {
            return crate::management_settings::network_anchor_set(ctl, url, confirmed).await
        }
        Request::NetworkExitSet { enabled, confirmed } => {
            return crate::management_settings::network_exit_set(ctl, enabled, confirmed).await
        }
        Request::AppRoutes {} => return list_app_routes_with_hits(ctl).await,
        Request::AppRulePreview { app, rule } => return app_rule_preview(ctl, &app, rule).await.map(|(_, value)| value),
        Request::AppRuleApply { app, rule, preview } => {
            let (rule, current) = app_rule_preview(ctl, &app, rule).await?;
            if current["preview"] != preview {
                return Err(Error::new("preview_stale", "规则预览已失效，请重新预览"));
            }
            CtlRequest::RouteAppAdd { rule }
        }
        Request::AppRuleRemove { index, expected } => {
            let CtlResponse::RouteApps(list) = call_local(ctl, CtlRequest::RouteAppList).await? else {
                return Err(Error::new("unsupported_response", "本机常驻程序没有返回应用规则"));
            };
            let shown = list.get((index as usize).wrapping_sub(1)).map(|info| app_rule_label(&info.rule));
            if shown.as_deref() != Some(expected.as_str()) {
                return Err(Error::new("preview_stale", "应用规则已变化，请刷新后再删除"));
            }
            CtlRequest::RouteAppRm { index }
        }
        Request::EnrollmentGrants {} => CtlRequest::EnrollmentApproverManage(nexus_wire::EnrollmentApproverCommand::List),
        Request::EnrollmentGrantSet { device_id, days, confirmed } => {
            use nexus_wire::EnrollmentApproverCommand as Command;
            if !confirmed {
                return Err(Error::new("invalid_input", "请确认入网审批授权或撤销"));
            }
            let id = device_id.parse::<nexus_core_proto::NodeId>()
                .map_err(|_| Error::new("invalid_input", "设备公钥标识不合法"))?;
            let device = format!("node:{id}");
            let command = match days {
                Some(days @ 1..=30) => Command::Grant { device, ttl_secs: u64::from(days) * 86_400 },
                Some(_) => return Err(Error::new("invalid_input", "入网审批授权期限须在 1 到 30 天之间")),
                None => Command::Revoke { device },
            };
            CtlRequest::EnrollmentApproverManage(command)
        }
        Request::EnrollmentApproverInbox { signer } => {
            CtlRequest::EnrollmentApproverReadInbox { signer: approver_signer(signer)? }
        }
        Request::EnrollmentApproverSubmit { signer, request_id, approve, sas } => {
            let signer = approver_signer(signer)?;
            if request_id.len() != 32 || !request_id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Error::new("invalid_input", "入网请求编号不合法"));
            }
            use nexus_wire::EnrollmentApproverInput as Input;
            let decision = match (approve, sas) {
                (true, Some(code)) if valid_enrollment_confirmation(code.0.trim()) =>
                    Input::Approve(nexus_wire::EnrollmentSas(code.0.trim().to_owned())),
                (false, None) => Input::Reject,
                _ => return Err(Error::new("invalid_input", "批准需要申请设备上完整的 XXXX-XXXX 校验串")),
            };
            CtlRequest::EnrollmentApproverSubmit { signer, request_id, decision }
        }
        Request::EnrollmentInvite { ttl_secs, discovery_url } => {
            let discovery_url = match discovery_url {
                Some(u) if !u.trim().is_empty() => Some(validated_url(u)?),
                _ => None,
            };
            CtlRequest::EnrollmentInvite { ttl_secs, discovery_url }
        }
        Request::EnrollmentRequest { invite, name, platform, discovery_url } => {
            let invite = validated_text(invite, 2048, "请输入有效的入网邀请码")?;
            let name = match name {
                Some(n) if !n.trim().is_empty() => Some(identifier(n.trim().to_string())?),
                _ => None,
            };
            let platform = match platform {
                Some(p) if !p.trim().is_empty() => Some(validated_text(p, 64, "平台标识不合法")?),
                _ => None,
            };
            let discovery_url = match discovery_url {
                Some(u) if !u.trim().is_empty() => Some(validated_url(u)?),
                _ => None,
            };
            CtlRequest::EnrollmentRequest { invite, name, platform, discovery_url }
        }
        Request::EnrollmentStatus { request_id } => {
            let request_id = match request_id {
                Some(id) if !id.trim().is_empty() => Some(validated_request_id(id)?),
                _ => None,
            };
            CtlRequest::EnrollmentStatus { request_id }
        }
        Request::EnrollmentList {} => CtlRequest::EnrollmentList,
        Request::EnrollmentApprove { request_id, name } => {
            let request_id = validated_request_id(request_id)?;
            let name = match name {
                Some(n) if !n.trim().is_empty() => Some(identifier(n.trim().to_string())?),
                _ => None,
            };
            CtlRequest::EnrollmentApprove { request_id, name }
        }
        Request::EnrollmentApproveStart { request_id, name } => {
            let request_id = validated_request_id(request_id)?;
            let name = match name {
                Some(n) if !n.trim().is_empty() => Some(identifier(n.trim().to_string())?),
                _ => None,
            };
            CtlRequest::EnrollmentApproveStart { request_id, name }
        }
        Request::EnrollmentApproveProgress { operation_id } => {
            CtlRequest::EnrollmentApproveProgress { operation_id: validated_operation_id(operation_id)? }
        }
        Request::EnrollmentReject { request_id, reason } => {
            let request_id = validated_request_id(request_id)?;
            let reason = match reason {
                Some(r) if !r.trim().is_empty() => Some(validated_text(r, 256, "拒绝原因过长或包含非法字符")?),
                _ => None,
            };
            CtlRequest::EnrollmentReject { request_id, reason }
        }
        Request::EnrollmentRevoke { device, reason } => {
            let device = identifier(device.trim().to_string())?;
            let reason = match reason {
                Some(r) if !r.trim().is_empty() => Some(validated_text(r, 256, "撤销原因过长或包含非法字符")?),
                _ => None,
            };
            CtlRequest::EnrollmentRevoke { device, reason }
        }
        Request::ManagedCapabilities { device } => {
            managed_request(device, ManagedRequest::GetCapabilities)?
        }
        Request::ManagedState { device, view, limit, cursor } => {
            managed_request(device, ManagedRequest::GetState {
                view, limit, flow_cursor: cursor.as_deref().map(event_cursor).transpose()?,
            })?
        }
        Request::ManagedEvents { device, cursor, limit, level, module, since, until } => managed_request(
            device,
            ManagedRequest::GetEvents {
                cursor: cursor.as_deref().map(event_cursor).transpose()?,
                limit,
                level,
                module,
                since,
                until,
            },
        )?,
        Request::ManagedProbe { device, service } => managed_request(
            device,
            ManagedRequest::RunProbe { service: identifier(service)? },
        )?,
        Request::ManagedPolicy { device, previous } => {
            managed_request(device, ManagedRequest::GetPolicy { previous })?
        }
        Request::ManagedPreview { device, expected_revision, candidate } => managed_request(
            device,
            ManagedRequest::PreviewPolicy { expected_revision, candidate: policy_config(&candidate)? },
        )?,
        Request::ManagedApply { device, candidate, preview, operation_id, queue } => {
            policy_apply(device, policy_config(&candidate)?, preview, operation_id.as_deref(), queue)?
        }
        Request::ManagedOperation { device, operation_id: id } => managed_request(
            device,
            ManagedRequest::GetPolicyOperation { operation_id: operation_id(&id)? },
        )?,
        Request::ManagedPolicyPending {} => CtlRequest::ManagedPolicyPending,
        Request::ManagedPolicyStatus {} => CtlRequest::ManagedPolicyStatus,
        Request::ManagedPolicyConfirm { publisher, operation_id, approve } => {
            confirm_policy(&publisher, &operation_id, approve)?
        }
        Request::ManagedGrants {} => CtlRequest::ManagedGrantList,
        Request::ManagedGrantSet { device, scopes } => CtlRequest::ManagedGrantSet {
            node: identifier(device)?,
            scopes,
        },
        Request::DiscoveryStatus {} => CtlRequest::DiscoveryStatus,
        Request::DiscoveryMigrate { url, pinned_ca_sha256 } => {
            let url = validated_url(url)?;
            let pinned_ca_sha256 = match pinned_ca_sha256 {
                Some(p) if !p.trim().is_empty() => Some(validated_text(p, 128, "证书指纹不合法")?),
                _ => None,
            };
            CtlRequest::DiscoveryMigrate { url, pinned_ca_sha256 }
        }
        Request::ConnectivityDoctor { node } => {
            let node = match node {
                Some(n) if !n.trim().is_empty() => Some(identifier(n.trim().to_string())?),
                _ => None,
            };
            CtlRequest::Connectivity(ConnectivityCtl::Doctor { node })
        }
        Request::ConnectivityGatewayStatus {} => CtlRequest::Connectivity(ConnectivityCtl::GatewayTicket),
        Request::ConnectivityGatewaySet { on } => CtlRequest::Connectivity(ConnectivityCtl::GatewaySet { on }),
        Request::ConnectivityRelayProbe { target } => {
            let target = validated_text(target, 512, "请输入中继标识或地址")?;
            CtlRequest::Connectivity(ConnectivityCtl::RelayProbe { target })
        }
        Request::ConnectivityRelayAdd { url, id, region, lan_prefix, insecure, priority, served_by } => {
            let url = validated_url(url)?;
            let id = optional_identifier(id)?;
            let region = optional_text(region, 64, "地域标签不合法")?;
            let lan_prefix = optional_text(lan_prefix, 64, "局域网段格式不合法")?;
            let served_by = optional_identifier(served_by)?;
            let scope = if lan_prefix.is_some() { RelayScope::Lan } else { RelayScope::Wan };
            CtlRequest::Connectivity(ConnectivityCtl::RelayAdd(RelayAddSpec {
                url,
                id,
                region,
                scope,
                lan_prefix,
                insecure,
                priority: priority.unwrap_or(100),
                served_by,
            }))
        }
        Request::ConnectivityRelayRm { id } => {
            let id = validated_text(id, 128, "中继标识不合法")?;
            CtlRequest::Connectivity(ConnectivityCtl::RelayRm { id })
        }
        Request::ConnectivityRendezvousProbe { target } => {
            let target = validated_text(target, 512, "请输入碰头服务标识或地址")?;
            CtlRequest::Connectivity(ConnectivityCtl::RendezvousProbe { target })
        }
        Request::ConnectivityRendezvousAdd { url, id, region, insecure, priority } => {
            let url = validated_url(url)?;
            let id = optional_identifier(id)?;
            let region = optional_text(region, 64, "地域标签不合法")?;
            CtlRequest::Connectivity(ConnectivityCtl::RendezvousAdd(RendezvousAddSpec {
                url,
                id,
                region,
                insecure,
                priority: priority.unwrap_or(100),
            }))
        }
        Request::ConnectivityRendezvousRm { id } => {
            let id = validated_text(id, 128, "碰头服务标识不合法")?;
            CtlRequest::Connectivity(ConnectivityCtl::RendezvousRm { id })
        }
        Request::ConnectivityTransitEnable { max_connections, max_bandwidth, max_bytes, max_duration } => {
            let max_bandwidth = match max_bandwidth {
                Some(raw) if !raw.trim().is_empty() => crate::connectivity_cli::parse_amount(&raw)
                    .ok_or_else(|| Error::new("invalid_input", "带宽上限格式不对（例如 10MB/s、50Mbit）"))?,
                _ => 0,
            };
            let max_bytes = match max_bytes {
                Some(raw) if !raw.trim().is_empty() => crate::connectivity_cli::parse_amount(&raw)
                    .ok_or_else(|| Error::new("invalid_input", "单次流量上限格式不对（例如 1GB）"))?,
                _ => 0,
            };
            let max_duration_ms = match max_duration {
                Some(raw) if !raw.trim().is_empty() => crate::parse_ttl(&raw)
                    .ok_or_else(|| Error::new("invalid_input", "最长时长格式不对（例如 30m、2h）"))?,
                _ => 0,
            };
            CtlRequest::Connectivity(ConnectivityCtl::TransitEnable {
                limits: TransitLimits { max_connections, max_bandwidth, max_bytes, max_duration_ms },
            })
        }
        Request::ConnectivityTransitDisable {} => CtlRequest::Connectivity(ConnectivityCtl::TransitDisable),
        Request::ConnectivityTransitPolicy { requests_allowed, servers_mode, servers_list, deny, undeny } => {
            let servers = match servers_mode.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                None => None,
                Some("disabled") => Some(TransitServersSpec::Disabled),
                Some("any") => Some(TransitServersSpec::AnyMember),
                Some("listed") => {
                    let mut names = Vec::new();
                    for raw in servers_list.unwrap_or_default() {
                        let trimmed = raw.trim();
                        if !trimmed.is_empty() {
                            names.push(identifier(trimmed.to_string())?);
                        }
                    }
                    if names.is_empty() {
                        return Err(Error::new("invalid_input", "指定转接设备模式至少需要一个设备名"));
                    }
                    Some(TransitServersSpec::Listed(names))
                }
                Some(_) => return Err(Error::new("invalid_input", "转接服务授权模式应为 disabled、any 或 listed")),
            };
            let mut deny_clean = Vec::new();
            for raw in deny.unwrap_or_default() {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    deny_clean.push(identifier(trimmed.to_string())?);
                }
            }
            let mut undeny_clean = Vec::new();
            for raw in undeny.unwrap_or_default() {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    undeny_clean.push(identifier(trimmed.to_string())?);
                }
            }
            if requests_allowed.is_none() && servers.is_none() && deny_clean.is_empty() && undeny_clean.is_empty() {
                return Err(Error::new("invalid_input", "请至少指定一项转接策略变更"));
            }
            CtlRequest::Connectivity(ConnectivityCtl::TransitPolicy {
                requests_allowed,
                servers,
                deny: deny_clean,
                undeny: undeny_clean,
            })
        }
        Request::ConnectivityReachability {} => CtlRequest::Connectivity(ConnectivityCtl::Reachability),
        Request::ProxyEngineStatus {}
        | Request::Socks5Upstreams {}
        | Request::Socks5UpstreamTest { .. }
        | Request::Socks5UpstreamRemove { .. }
        | Request::ProxyEngineImport { .. }
        | Request::ProxyEngineToggle { .. }
        | Request::ProxyEngineGroups {}
        | Request::ProxyEngineSelect { .. }
        | Request::ProxyEngineDelay { .. }
        | Request::ProxyEngineHits { .. }
        | Request::ProxyEngineStats {}
        | Request::ProxyEngineTest { .. }
        | Request::ProxyEngineHitsClear {}
        | Request::ProxyEngineHitsRecord { .. }
        | Request::TerminalOpen { .. }
        | Request::TerminalRead { .. }
        | Request::TerminalInput { .. }
        | Request::TerminalResize { .. }
        | Request::TerminalClose { .. }
        | Request::TerminalWatch { .. } => unreachable!(),
        Request::SessionList { device } => CtlRequest::SessionList { node: identifier(device)? },
        Request::SessionKill { device, session } => CtlRequest::SessionKill {
            node: identifier(device)?,
            session: identifier(session)?,
        },
    };
    read(ctl, request).await
}

fn managed_request(node: String, request: ManagedRequest) -> Result<CtlRequest, Error> {
    Ok(CtlRequest::ManagedNode { node: managed_node(node)?, request })
}

pub(crate) fn managed_node(node: String) -> Result<String, Error> {
    if node == "." { Ok(node) } else { identifier(node) }
}

pub(crate) fn policy_config(raw: &str) -> Result<PolicyConfig, Error> {
    crate::policy_validate::parse_policy(raw).map_err(|e| Error::new("invalid_input", e.detail()))
}

pub(crate) fn event_cursor(value: &str) -> Result<EventCursor, Error> {
    let parse = |(boot, sequence): (&str, &str)| {
        Some(EventCursor { boot: boot.parse().ok()?, sequence: sequence.parse().ok()? })
    };
    value.split_once(':').and_then(parse)
        .ok_or_else(|| Error::new("invalid_input", "事件游标应为启动编号:事件序号"))
}

pub(crate) fn operation_id(value: &str) -> Result<[u8; 16], Error> {
    let invalid = || Error::new("invalid_input", "操作 ID 应为 32 位十六进制字符");
    if value.len() != 32 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let mut id = [0u8; 16];
    for (index, byte) in id.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).map_err(|_| invalid())?;
    }
    Ok(id)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut text, byte| {
        let _ = write!(&mut text, "{byte:02x}");
        text
    })
}

pub(crate) fn policy_apply(
    node: String, candidate: PolicyConfig, preview: PolicyPreview, id: Option<&str>, queue: bool,
) -> Result<CtlRequest, Error> {
    let node = managed_node(node)?;
    let operation_id = if let Some(id) = id {
        operation_id(id)?
    } else {
        // Repeating the same reviewed submission reuses its operation ID.
        let encoded = serde_json::to_vec(&(&node, &preview, &candidate))
            .map_err(|_| Error::new("invalid_input", "无法编码预检策略"))?;
        let mut hash = Sha256::new();
        hash.update(b"nexus remote management operation v1\0");
        hash.update(encoded);
        let mut id = [0; 16];
        id.copy_from_slice(&hash.finalize()[..16]);
        id
    };
    Ok(CtlRequest::ManagedApply { node, preview, operation_id, candidate, queue })
}

pub(crate) fn confirm_policy(publisher: &str, id: &str, approve: bool) -> Result<CtlRequest, Error> {
    Ok(CtlRequest::ManagedPolicyConfirm {
        publisher: publisher.parse().map_err(|_| Error::new("invalid_input", "发布者设备标识无效"))?,
        operation_id: operation_id(id)?,
        approve,
    })
}

pub(crate) fn managed_json(response: CtlResponse) -> Result<Value, Error> {
    let encode = |response| {
        serde_json::to_value(response).map_err(|_| Error::new("internal", "无法编码远程管理回应"))
    };
    let value = match response {
        CtlResponse::Managed(ManagedResponse::Ok) | CtlResponse::Ok => json!({ "ok": true }),
        CtlResponse::Managed(ManagedResponse::Publication(_)) => {
            return Err(Error::new("unsupported_response", "本机常驻程序返回了意外的策略发布"));
        }
        CtlResponse::Managed(ManagedResponse::Operation(operation)) => {
            let id = hex(&operation.operation_id);
            let target = operation.target.to_string();
            let mut value = encode(ManagedResponse::Operation(operation))?;
            value["operation"]["operation_id"] = Value::String(id);
            value["operation"]["target"] = Value::String(target);
            value
        }
        CtlResponse::Managed(ManagedResponse::Events(page)) => {
            let cursor = format!("{}:{}", page.next_cursor.boot, page.next_cursor.sequence);
            let items: Vec<_> = page.items.into_iter().map(|event| json!({
                "sequence": event.sequence,
                "observed_at": event.observed_at,
                "level": event.level,
                "module": event.module,
                "kind": event.kind,
                "operation_id": event.operation_id.map(|id| hex(&id)),
                "active_revision": event.active_revision,
            })).collect();
            json!({ "events": { "next_cursor": cursor, "gap": page.gap, "items": items } })
        }
        CtlResponse::Managed(ManagedResponse::State(ManagedState::Flows { observed_at, flows, next_cursor, gap })) => {
            let cursor = format!("{}:{}", next_cursor.boot, next_cursor.sequence);
            json!({ "state": { "flows": { "observed_at": observed_at, "flows": flows, "next_cursor": cursor, "gap": gap } } })
        }
        CtlResponse::Managed(response) => encode(response)?,
        CtlResponse::ManagedPolicyPending(pending) => {
            json!({ "pending": pending.map(|pending| {
                let publication = pending.publication;
                json!({
                    "publisher": publication.publisher.to_string(),
                    "operation_id": hex(&publication.operation_id),
                    "preview": publication.preview,
                    "candidate": publication.candidate,
                    "confirmed": pending.confirmed,
                })
            }) })
        }
        CtlResponse::ManagedPolicyStatus(status) => {
            let source = match status.source {
                nexus_wire::management::PolicySource::Default => json!({ "kind": "default" }),
                nexus_wire::management::PolicySource::Local => json!({ "kind": "local" }),
                nexus_wire::management::PolicySource::Remote { publisher, name, operation_id } => json!({
                    "kind": "remote", "publisher": publisher.to_string(), "name": name, "operation_id": hex(&operation_id),
                }),
            };
            let publisher_name = status.pending_publisher_name;
            let pending = status.pending.map(|pending| json!({
                "publisher": pending.publication.publisher.to_string(),
                "publisher_name": publisher_name,
                "operation_id": hex(&pending.publication.operation_id),
                "expected_revision": pending.publication.preview.expected_revision,
                "warnings": pending.publication.preview.warnings,
                "confirmed": pending.confirmed,
            }));
            json!({ "policy_status": { "active_revision": status.active_revision, "source": source, "pending": pending } })
        }
        CtlResponse::ManagedGrants(grants) => {
            let grants: Vec<_> = grants.into_iter().map(|grant| json!({
                "node": grant.node.to_string(), "revision": grant.revision, "scopes": grant.scopes,
            })).collect();
            json!({ "grants": grants })
        }
        _ => return Err(Error::new("unsupported_response", "本机常驻程序未返回远程管理回应")),
    };
    Ok(value)
}

fn validated_text(value: String, max_len: usize, msg: &'static str) -> Result<String, Error> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > max_len || trimmed.chars().any(char::is_control) {
        return Err(Error::new("invalid_input", msg));
    }
    Ok(trimmed.to_string())
}

fn validated_url(value: String) -> Result<String, Error> {
    let trimmed = value.trim();
    if !nexus_core_proto::enrollment::valid_discovery_url(trimmed) {
        return Err(Error::new("invalid_input", "发现服务地址应为 http:// 或 https:// 地址"));
    }
    Ok(trimmed.to_string())
}

fn validated_request_id(value: String) -> Result<String, Error> {
    let trimmed = value.trim();
    if nexus_core_proto::enrollment::RequestId::from_hex(trimmed).is_none() {
        return Err(Error::new("invalid_input", "request_id 应为 32 位十六进制字符"));
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validated_operation_id(value: String) -> Result<String, Error> {
    let trimmed = value.trim();
    if trimmed.len() != 32 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::new("invalid_input", "operation_id 应为 32 位十六进制字符"));
    }
    Ok(trimmed.to_ascii_lowercase())
}

pub(crate) async fn call_local<C: Ctl>(ctl: &C, request: CtlRequest) -> Result<CtlResponse, Error> {
    let response = tokio::time::timeout(Duration::from_secs(20), call(ctl, request))
        .await
        .map_err(|_| Error::new("timeout", "本机常驻程序没有及时回应"))?
        .map_err(|_| Error::new("daemon_unreachable", "连不上本机常驻程序，请确认 Nexus 已启动"))?;
    match response {
        CtlResponse::Error(err) => {
            let (_, code) = exit_for(err.code);
            Err(Error::new(code, err.message))
        }
        response => Ok(response),
    }
}

async fn rule_preview<C: Ctl>(ctl: &C, draft: RuleDraft) -> Result<(Rule, Vec<Rule>, Value), Error> {
    let rule = draft.into_rule()?;
    match &rule.outbound {
        Outbound::Exit(name) => {
            let CtlResponse::List(devices) = call_local(ctl, CtlRequest::List).await? else {
                return Err(Error::new("unsupported_response", "本机常驻程序没有返回设备列表"));
            };
            if !devices.iter().any(|device| device.report.name == *name) {
                return Err(Error::new("exit_not_found", "出口设备不在当前网络中"));
            }
        }
        Outbound::Policy(name) => {
            let CtlResponse::ExitPolicies(policies) = call_local(ctl, CtlRequest::ExitPolicyList).await? else {
                return Err(Error::new("unsupported_response", "本机常驻程序没有返回出口策略"));
            };
            if !policies.iter().any(|policy| policy.name == *name) {
                return Err(Error::new("exit_policy_not_found", "所选出口策略不存在"));
            }
        }
        _ => (),
    }
    let CtlResponse::Routes(mut rules) = call_local(ctl, CtlRequest::RouteList).await? else {
        return Err(Error::new("unsupported_response", "本机常驻程序没有返回规则"));
    };
    rules.push(rule.clone());
    let issues: Vec<_> = audit_rules(&rules).issues.into_iter().filter(|issue| issue.rule_index == rules.len()).collect();
    let mut hasher = DefaultHasher::new();
    serde_json::to_vec(&rules).map_err(|_| Error::new("internal", "无法生成规则预览"))?.hash(&mut hasher);
    let value = json!({
        "preview": format!("{:016x}", hasher.finish()),
        "index": rules.len(),
        "match": rule.matcher.to_string(),
        "outbound": rule.outbound.to_string(),
        "canApply": issues.is_empty(),
        "issues": issues,
    });
    rules.pop();
    Ok((rule, rules, value))
}

/// 编辑预览（R157）：出口校验与新增相同；被编辑的那条自身有冲突时不可应用，
/// 其余规则因此新出现的冲突作为提醒列出（例如改宽之后遮蔽了后面的规则）。
async fn rule_replace_preview<C: Ctl>(ctl: &C, index: u32, draft: RuleDraft) -> Result<(Rule, Vec<Rule>, Value), Error> {
    // 出口设备/出口策略是否存在：复用新增预览的检查（它也读当前规则，但只用来拿到校验后的规则）。
    let (rule, rules, _) = rule_preview(ctl, draft).await?;
    let Some(before) = index.checked_sub(1).and_then(|idx| rules.get(idx as usize)).cloned() else {
        return Err(Error::new("not_found", format!("没有第 {index} 条规则")));
    };
    if before == rule {
        return Err(Error::new("invalid_input", "修改后的规则与原来相同"));
    }
    let old_issues = audit_rules(&rules).issues;
    let mut candidate = rules.clone();
    candidate[index as usize - 1] = rule.clone();
    let new_issues = audit_rules(&candidate).issues;
    let (own, others): (Vec<_>, Vec<_>) = new_issues.into_iter().partition(|issue| issue.rule_index == index as usize);
    let introduced: Vec<_> = others.iter()
        .filter(|issue| !old_issues.iter().any(|old| old.rule_index == issue.rule_index && old.kind == issue.kind))
        .cloned()
        .collect();
    let resolved = old_issues.iter()
        .filter(|old| !own.iter().chain(others.iter()).any(|new| new.rule_index == old.rule_index && new.kind == old.kind))
        .count();
    let mut hasher = DefaultHasher::new();
    b"rule-replace-preview-v1".hash(&mut hasher);
    index.hash(&mut hasher);
    serde_json::to_vec(&rules).map_err(|_| Error::new("internal", "无法生成修改预览"))?.hash(&mut hasher);
    serde_json::to_vec(&candidate).map_err(|_| Error::new("internal", "无法生成修改预览"))?.hash(&mut hasher);
    let value = json!({
        "preview": format!("{:016x}", hasher.finish()),
        "index": index,
        "before": { "match": before.matcher.to_string(), "outbound": before.outbound.to_string() },
        "match": rule.matcher.to_string(),
        "outbound": rule.outbound.to_string(),
        "canApply": own.is_empty(),
        "issues": own,
        "introducedIssues": introduced,
        "resolvedIssueCount": resolved,
    });
    Ok((rule, rules, value))
}

async fn rule_remove_preview<C: Ctl>(ctl: &C, index: u32) -> Result<(Vec<Rule>, Value), Error> {
    let CtlResponse::Routes(rules) = call_local(ctl, CtlRequest::RouteList).await? else {
        return Err(Error::new("unsupported_response", "本机常驻程序没有返回规则"));
    };
    let Some(target) = index.checked_sub(1).and_then(|idx| rules.get(idx as usize)) else {
        return Err(Error::new("not_found", format!("没有第 {index} 条规则")));
    };
    let before_issues = audit_rules(&rules).issues.len();
    let mut remaining = rules.clone();
    remaining.remove(index as usize - 1);
    let remaining_issues = audit_rules(&remaining).issues;
    let resolved_issue_count = before_issues.saturating_sub(remaining_issues.len());
    let mut hasher = DefaultHasher::new();
    b"rule-remove-preview-v1".hash(&mut hasher);
    index.hash(&mut hasher);
    serde_json::to_vec(&rules).map_err(|_| Error::new("internal", "无法生成删除预览"))?.hash(&mut hasher);
    let value = json!({
        "preview": format!("{:016x}", hasher.finish()),
        "index": index,
        "match": target.matcher.to_string(),
        "outbound": target.outbound.to_string(),
        "remainingCount": remaining.len(),
        "remainingIssues": remaining_issues,
        "resolvedIssueCount": resolved_issue_count,
    });
    Ok((rules, value))
}

/// 从最近流观测记录中聚合每条规则的命中次数与最近命中时间（E-01）。
fn aggregate_rule_hits(flows: &[nexus_wire::flow::FlowDecision], app_rules: bool) -> std::collections::HashMap<u32, (u64, u64)> {
    let mut stats: std::collections::HashMap<u32, (u64, u64)> = std::collections::HashMap::new();
    for flow in flows {
        let Some(rule_id) = flow.matched_rule_id else { continue };
        let is_app = flow.matched_rule_kind.as_deref() == Some("app_domain");
        if is_app != app_rules {
            continue;
        }
        let entry = stats.entry(rule_id).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        if flow.observed_at > entry.1 {
            entry.1 = flow.observed_at;
        }
    }
    stats
}

async fn load_flow_hits<C: Ctl>(ctl: &C, app_rules: bool) -> std::collections::HashMap<u32, (u64, u64)> {
    match call_local(ctl, CtlRequest::FlowDecisions { limit: 0 }).await {
        Ok(CtlResponse::FlowDecisions(flows)) => aggregate_rule_hits(&flows, app_rules),
        _ => std::collections::HashMap::new(),
    }
}

async fn list_routes_with_hits<C: Ctl>(ctl: &C) -> Result<Value, Error> {
    let CtlResponse::Routes(rules) = call_local(ctl, CtlRequest::RouteList).await? else {
        return Err(Error::new("unsupported_response", "本机常驻程序没有返回规则"));
    };
    let hits = load_flow_hits(ctl, false).await;
    let rules: Vec<_> = rules
        .iter()
        .enumerate()
        .map(|(index, rule)| {
            let id = (index + 1) as u32;
            let (hit_count, last_hit_at) = hits
                .get(&id)
                .map(|&(c, ts)| (c, (ts > 0).then_some(ts)))
                .unwrap_or((0, None));
            json!({
                "index": id,
                "match": rule.matcher.to_string(),
                "outbound": rule.outbound.to_string(),
                "hitCount": hit_count,
                "lastHitAt": last_hit_at,
            })
        })
        .collect();
    Ok(json!({ "rules": rules }))
}

async fn list_app_routes_with_hits<C: Ctl>(ctl: &C) -> Result<Value, Error> {
    let CtlResponse::RouteApps(list) = call_local(ctl, CtlRequest::RouteAppList).await? else {
        return Err(Error::new("unsupported_response", "本机常驻程序没有返回应用规则"));
    };
    let hits = load_flow_hits(ctl, true).await;
    let rules: Vec<_> = list
        .iter()
        .enumerate()
        .map(|(index, info)| {
            let id = (index + 1) as u32;
            let (hit_count, last_hit_at) = hits
                .get(&id)
                .map(|&(c, ts)| (c, (ts > 0).then_some(ts)))
                .unwrap_or((0, None));
            json!({
                "index": id,
                "app": info.rule.selector.name(),
                "label": app_rule_label(&info.rule),
                "match": info.rule.matcher.to_string(),
                "outbound": info.rule.outbound.to_string(),
                "captured": info.captured,
                "hitCount": hit_count,
                "lastHitAt": last_hit_at,
            })
        })
        .collect();
    Ok(json!({ "rules": rules }))
}

fn app_rule_label(rule: &AppDomainRule) -> String {
    format!("{} · {}", rule.selector, rule.matcher)
}

/// 应用内规则（R150）的预览：本机审计（与 nexus route audit 同一套，R151）后给出这条规则的问题。
async fn app_rule_preview<C: Ctl>(ctl: &C, app: &str, draft: RuleDraft) -> Result<(AppDomainRule, Value), Error> {
    let selector = AppSelector::parse(app).map_err(|message| Error::new("invalid_input", message))?;
    let Rule { matcher, outbound } = draft.into_rule()?;
    let rule = AppDomainRule { selector, matcher, outbound };
    let CtlResponse::Routes(global) = call_local(ctl, CtlRequest::RouteList).await? else {
        return Err(Error::new("unsupported_response", "本机常驻程序没有返回规则"));
    };
    let CtlResponse::RouteApps(list) = call_local(ctl, CtlRequest::RouteAppList).await? else {
        return Err(Error::new("unsupported_response", "本机常驻程序没有返回应用规则"));
    };
    let mut labelled: Vec<(String, Rule)> = list
        .iter()
        .map(|info| (info.rule.selector.to_string(), Rule { matcher: info.rule.matcher.clone(), outbound: info.rule.outbound.clone() }))
        .collect();
    labelled.push((rule.selector.to_string(), Rule { matcher: rule.matcher.clone(), outbound: rule.outbound.clone() }));
    let issues: Vec<_> = audit_app_rules(&global, &labelled)
        .into_iter()
        .filter(|issue| issue.rule_index == labelled.len())
        .collect();
    let mut hasher = DefaultHasher::new();
    serde_json::to_vec(&(&global, &list.iter().map(|info| &info.rule).collect::<Vec<_>>(), &rule))
        .map_err(|_| Error::new("internal", "无法生成规则预览"))?
        .hash(&mut hasher);
    let value = json!({
        "preview": format!("{:016x}", hasher.finish()),
        "index": labelled.len(),
        "app": rule.selector.name(),
        "match": rule.matcher.to_string(),
        "outbound": rule.outbound.to_string(),
        // 有问题也允许应用（例如部分被全局拒绝挡住是预期的），界面上把问题列出来。
        "canApply": true,
        "issues": issues,
    });
    Ok((rule, value))
}

// R73 / R93: only the existing owner endpoint; no target node and no bearer URL.
async fn read_local_shares<C: Ctl>(ctl: &C) -> Result<Value, Error> {
    let CtlResponse::Shares(records) = call_local(ctl, CtlRequest::ShareList).await? else {
        return Err(Error::new("invalid_state", "本机没有返回分享列表"));
    };
    let now = if records.is_empty() {
        nexus_core_proto::Timestamp(0)
    } else {
        match call_local(ctl, CtlRequest::Status).await? {
            CtlResponse::Status(status) => status.info
                .ok_or_else(|| Error::new("invalid_state", "无法取得本机时间，不能判定分享状态"))?.now,
            _ => return Err(Error::new("invalid_state", "无法取得本机时间，不能判定分享状态")),
        }
    };
    let shares: Vec<_> = records.into_iter().map(|record| json!({
        "id": record.id,
        "kind": record.target.kind_str(),
        "target": match &record.target {
            nexus_wire::ShareTarget::Drive { ws, path } => format!("{ws}:{path}"),
            nexus_wire::ShareTarget::Service { name } => name.clone(),
            nexus_wire::ShareTarget::Terminal { session } => session.clone(),
            nexus_wire::ShareTarget::Tcp { name, .. } => name.clone(),
        },
        "state": record.status_at(now).as_str(),
        "proto": match &record.target {
            nexus_wire::ShareTarget::Tcp { proto, .. } => Some(proto.as_str()),
            nexus_wire::ShareTarget::Service { .. } => Some("http"),
            _ => None,
        },
        "view_only": !matches!(record.target, nexus_wire::ShareTarget::Tcp { view_only: false, .. }),
        "expires_at": record.expires_at.0,
        "remaining_uses": record.max_uses.map(|limit| limit.saturating_sub(record.uses)),
    })).collect();
    Ok(json!({"shares": shares}))
}

async fn read<C: Ctl>(ctl: &C, request: CtlRequest) -> Result<Value, Error> {
    let response = call_local(ctl, request).await?;
    let read_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok());
    match response {
        CtlResponse::RecoveryReadiness(status) => Ok(json!({
            "readiness": status.map(|row| json!({
                "state": row.state.as_str(),
                "generated_at": row.generated_at.map(|at| at.0),
                "checked_at": row.checked_at.map(|at| at.0),
            })),
        })),
        CtlResponse::List(entries) => {
            // R148：信任角色与运行时能力标签分开；同机提示按节点自述的同机归属。
            let devices: Vec<_> = entries.iter().map(|entry| {
                let report = &entry.report;
                let host = report.profile.as_ref().map(|p| match &p.host {
                    HostAffinity::Manual(id) => json!({ "source": "manual", "id": id, "reason": null }),
                    HostAffinity::Machine(id) => json!({ "source": "machine", "id": id, "reason": null }),
                    HostAffinity::Unknown { reason } => json!({ "source": "unknown", "id": null, "reason": reason }),
                });
                let same_host_as: Vec<&str> = match &report.profile {
                    None => Vec::new(),
                    Some(mine) => entries
                        .iter()
                        .filter(|o| o.report.node_id != report.node_id)
                        .filter(|o| o.report.profile.as_ref().is_some_and(|p| mine.host.same_host(&p.host)))
                        .map(|o| o.report.name.as_str())
                        .collect(),
                };
                json!({
                    "id": report.node_id.to_string(),
                    "name": report.name,
                    "online": report.online,
                    "isSelf": entry.is_self,
                    "kind": path_str(report.path),
                    "rttMs": report.online.then_some(report.rtt_ms).flatten(),
                    "observedAt": null,
                    "role": report.role.map(|r| match r {
                        nexus_core_proto::roster::DeviceRole::Admin => "admin",
                        nexus_core_proto::roster::DeviceRole::Member => "member",
                    }),
                    "host": host.unwrap_or_else(|| json!({ "source": "unknown", "id": null, "reason": if report.online { "对方没有上报（版本较旧）" } else { "设备离线" } })),
                    "sameHostAs": same_host_as,
                    "capabilities": report.profile.as_ref().map(|p| p.capabilities.clone()),
                })
            }).collect();
            Ok(json!({ "devices": devices, "readAt": read_at }))
        }
        CtlResponse::Paths(entries) => {
            let paths: Vec<_> = entries.into_iter().flat_map(|entry| entry.paths).map(|path| {
                json!({
                    "kind": path_str(Some(path.kind)),
                    "local": path.local,
                    "remote": path.remote,
                    "rttMs": (path.rtt_us != 0).then_some(path.rtt_us as f64 / 1000.0),
                    "txBytes": path.tx_bytes,
                    "rxBytes": path.rx_bytes,
                    "metered": path.metered,
                    "observedAt": null,
                })
            }).collect();
            Ok(json!({ "paths": paths, "readAt": read_at }))
        }
        CtlResponse::LocalServiceRegistrations(rows) => Ok(json!({
            "services": rows.into_iter().map(|row| json!({
                "name": row.name, "host": "127.0.0.1", "port": row.port, "protocol": row.protocol,
                "revision": row.revision.to_string(),
            })).collect::<Vec<_>>(),
        })),
        CtlResponse::LocalServiceRegistrationsV2(rows) => Ok(json!({
            "services": rows.into_iter().map(|row| json!({
                "name": row.name, "host": row.host.to_string(), "port": row.port, "protocol": row.protocol,
                "revision": row.revision.to_string(),
            })).collect::<Vec<_>>(),
        })),
        CtlResponse::Services { node, services } => {
            let services: Vec<_> = services
                .into_iter()
                .map(|service| json!({ "name": service.name, "protocol": service.proto }))
                .collect();
            Ok(json!({ "device": node, "services": services, "readAt": read_at }))
        }
        CtlResponse::ServiceHealth(report) => Ok(json!({ "health": {
            "probe_type": report.probe_type,
            "reachable": report.reachable,
            "connect_ms": report.connect_ms,
            "ttfb_ms": report.ttfb_ms,
            "total_ms": report.total_ms,
            "observed_at": report.observed_at.map(|time| time.0),
            "state": report.state,
            "error": report.error,
            "source": report.source,
        }})),
        CtlResponse::Sessions(sessions) => {
            let sessions: Vec<_> = sessions.into_iter().map(|session| json!({
                "name": session.name,
                "clients": session.clients,
                "createdAt": session.created_at.0,
                "cols": session.size.cols,
                "rows": session.size.rows,
            })).collect();
            Ok(json!({ "sessions": sessions, "readAt": read_at }))
        }
        CtlResponse::FlowDecisions(flows) => Ok(json!({ "source": "observed", "flows": flows })),
        CtlResponse::Explained(explanation) => Ok(json!({
            "source": "predicted", "layer": explanation.layer(), "explanation": explanation,
        })),
        CtlResponse::UnifiedRoutes { active, rules } => Ok(json!({ "active": active, "rule_count": rules })),
        CtlResponse::DnsProbed(report) => Ok(json!({ "probe": report })),
        CtlResponse::DnsRules(rules) => Ok(json!({ "rules": rules.into_iter().map(|rule| {
            json!({ "id": rule.id, "matcher": rule.matcher.to_string(), "action": rule.action })
        }).collect::<Vec<_>>() })),
        CtlResponse::HttpRules(rules) =>
            Ok(json!({ "rules": rules.iter().map(http_debug_rule).collect::<Vec<_>>() })),
        CtlResponse::DnsExplained(result) => Ok(json!({ "source": "predicted", "result": result })),
        CtlResponse::RouteAudit(audit) => Ok(json!({ "source": "predicted", "audit": audit })),
        CtlResponse::Routes(rules) => {
            let rules: Vec<_> = rules.iter().enumerate()
                .map(|(index, rule)| json!({ "index": index + 1, "match": rule.matcher.to_string(), "outbound": rule.outbound.to_string() }))
                .collect();
            Ok(json!({ "rules": rules }))
        }
        CtlResponse::RouteImported { total, audit } => Ok(json!({ "total": total, "audit": audit })),
        CtlResponse::RouteApps(list) => {
            let rules: Vec<_> = list.iter().enumerate().map(|(index, info)| json!({
                "index": index + 1,
                "app": info.rule.selector.name(),
                "label": app_rule_label(&info.rule),
                "match": info.rule.matcher.to_string(),
                "outbound": info.rule.outbound.to_string(),
                "captured": info.captured,
            })).collect();
            Ok(json!({ "rules": rules }))
        }
        CtlResponse::RouteAppAdded { index, warnings } => Ok(json!({ "index": index, "warnings": warnings })),
        CtlResponse::EnrollmentApprovers(grants) => {
            let grants: Vec<_> = grants.into_iter().map(|row| json!({
                "device_id": row.device_id.to_string(), "device": row.device, "expires_at": row.expires_at.0,
            })).collect();
            Ok(json!({"grants": grants}))
        }
        CtlResponse::EnrollmentApproverInbox(inbox) => {
            let pending: Vec<_> = inbox.pending.into_iter().map(|item| json!({
                "request_id": item.request_id.to_hex(), "device": item.device,
                "platform": item.platform, "fingerprint": item.fingerprint, "expires_at": item.expires_at.0,
            })).collect();
            Ok(json!({ "pending": pending, "grant_expires_at": inbox.grant_expires_at.0 }))
        }
        CtlResponse::EnrollmentApproverDecision(result) => Ok(json!({
            "request_id": result.request_id.to_hex(), "approved": result.roster_version.is_some(),
            "delivered": result.delivered,
        })),
        CtlResponse::EnrollmentInvite(rep) => Ok(json!({
            "invite": rep.invite,
            "network_id": rep.network_id,
            "discovery_url": rep.discovery_url,
            "expires_at_ms": rep.expires_at.0,
        })),
        CtlResponse::EnrollmentRequest(rep) => {
            // R277：复用 CLI/doctor 同一套入网阶段归类，透出诊断摘要给管理端 UI。
            let diagnosis = crate::enrollment_diagnosis::classify(&crate::enrollment_diagnosis::DiagnosisInput {
                snapshot: crate::enrollment_diagnosis::EnrollmentSnapshot::Record(Box::new(rep.clone())),
                joined: rep.joined,
                now_ms: read_at.unwrap_or(0),
            });
            Ok(json!({
                "record": crate::enrollment::record_json(&rep.record),
                "joined": rep.joined,
                "roster_version": rep.roster_version,
                "note": rep.note,
                "diagnosis": serde_json::to_value(&diagnosis).unwrap_or(Value::Null),
            }))
        }
        CtlResponse::EnrollmentList(rep) => Ok(json!({
            "discovery_url": rep.discovery_url,
            "sync_error": rep.sync_error,
            "records": rep.records.iter().map(crate::enrollment::record_json).collect::<Vec<_>>(),
            "audit": rep.audit.iter().map(crate::enrollment::audit_json).collect::<Vec<_>>(),
            "readAt": read_at,
        })),
        CtlResponse::EnrollmentDecision(rep) => Ok(enrollment_decision_json(rep)),
        CtlResponse::EnrollmentApproveStart { operation_id } => Ok(json!({ "operation_id": operation_id })),
        CtlResponse::EnrollmentApproveStatus(status) => Ok(json!({
            "operation_id": status.operation_id,
            "phase": status.phase,
            "message": status.message,
            "history": status.history,
            "done": status.done,
            "result": status.result.map(enrollment_decision_json),
            "error": status.error.map(|e| json!({ "code": e.code, "message": e.message })),
        })),
        CtlResponse::Membership(m) => Ok(json!({
            "name": m.name,
            "node_id": m.node_id.to_string(),
            "roster_version": m.roster_version,
            "pushed": m.pushed,
            "unreachable": m.unreachable,
        })),
        CtlResponse::DiscoveryConfig(rep) => Ok(json!({
            "discovery_url": rep.discovery_url,
            "pinned_ca_sha256": rep.pinned_ca_sha256,
            "official_default_deployed": rep.official_default_deployed,
            "revision": rep.revision,
            "published": rep.published,
            "publish_error": rep.publish_error,
            "peers_notified": rep.peers_notified,
            "peers_unreachable": rep.peers_unreachable,
        })),
        CtlResponse::Managed(_)
        | CtlResponse::ManagedGrants(_)
        | CtlResponse::ManagedPolicyPending(_)
        | CtlResponse::ManagedPolicyStatus(_) => managed_json(response),
        CtlResponse::Connectivity(resp) => connectivity_json(resp, read_at),
        CtlResponse::DefaultOutbound(outbound) => Ok(json!({ "outbound": outbound.to_string(), "raw": outbound })),
        CtlResponse::Ok => Ok(json!({ "ok": true })),
        _ => Err(Error::new("unsupported_response", "本机常驻程序不支持这一诊断请求")),
    }
}

fn enrollment_decision_json(rep: EnrollmentDecisionReport) -> Value {
    json!({
        "record": crate::enrollment::record_json(&rep.record),
        "roster_version": rep.roster_version,
        "delivered": rep.delivered,
        "delivery_error": rep.delivery_error,
    })
}

fn connectivity_json(resp: ConnectivityCtlResponse, read_at: Option<u64>) -> Result<Value, Error> {
    match resp {
        ConnectivityCtlResponse::Doctor(diag) => {
            let mut value = serde_json::to_value(&*diag)
                .map_err(|_| Error::new("internal", "无法编码连通性诊断"))?;
            if let Value::Object(map) = &mut value {
                map.insert("readAt".into(), json!(read_at));
            }
            Ok(value)
        }
        ConnectivityCtlResponse::Relays(relays) => Ok(json!({ "relays": relays, "readAt": read_at })),
        ConnectivityCtlResponse::MemberRelay(admission) => Ok(json!({ "member_relay": admission, "readAt": read_at })),
        ConnectivityCtlResponse::PublicRelayFallback(st) => Ok(json!({
            "public_relay_fallback": if st.enabled { "on" } else { "off" },
            "status": st,
            "readAt": read_at,
        })),
        ConnectivityCtlResponse::Rendezvous(rendezvous) => Ok(json!({ "rendezvous": rendezvous, "readAt": read_at })),
        ConnectivityCtlResponse::Probe(probe) => Ok(json!({ "probe": probe })),
        ConnectivityCtlResponse::Changed { revision, pushed, unreachable, probe } => Ok(json!({
            "revision": revision,
            "pushed": pushed,
            "unreachable": unreachable,
            "probe": probe,
        })),
        ConnectivityCtlResponse::Transit(transit) => Ok(json!({ "transit": transit, "readAt": read_at })),
        ConnectivityCtlResponse::TransitConnected { target, via, path } => Ok(json!({
            "target": target,
            "via": via,
            "path": path,
        })),
        ConnectivityCtlResponse::Events(events) => Ok(json!({ "events": events, "readAt": read_at })),
        ConnectivityCtlResponse::Reachability(entries) => Ok(json!({ "entries": entries, "readAt": read_at })),
        ConnectivityCtlResponse::GatewayTicket { ticket, enabled, name } => Ok(json!({
            "ticket": ticket,
            "enabled": enabled,
            "name": name,
        })),
    }
}

fn optional_identifier(value: Option<String>) -> Result<Option<String>, Error> {
    match value {
        Some(v) if !v.trim().is_empty() => Ok(Some(identifier(v.trim().to_string())?)),
        _ => Ok(None),
    }
}

fn optional_text(value: Option<String>, max_len: usize, msg: &'static str) -> Result<Option<String>, Error> {
    match value {
        Some(v) if !v.trim().is_empty() => Ok(Some(validated_text(v, max_len, msg)?)),
        _ => Ok(None),
    }
}

async fn unified_route_preview<C: Ctl>(ctl: &C, plan: &str)
    -> Result<(nexus_net_core::import::UnifiedClashInput, [u8; 16], u64, Value), Error>
{
    use sha2::{Digest, Sha256};
    if plan.is_empty() || plan.len() > 128 * 1024 {
        return Err(Error::new("invalid_input", "统一分流计划须在 128 KiB 以内"));
    }
    let input: nexus_net_core::import::UnifiedClashInput = serde_json::from_str(plan)
        .map_err(|_| Error::new("invalid_input", "需要 Nexus 统一分流 JSON；不要粘贴原始订阅或凭据"))?;
    let compiled = input.compile().map_err(|error| {
        Error::new("invalid_input", error.rule.map_or_else(|| error.reason.to_string(),
            |index| format!("第 {index} 条规则：{}", error.reason)))
    })?;
    let CtlResponse::UnifiedRouteRevision { epoch, revision } = call_local(ctl, CtlRequest::UnifiedRouteRevision).await? else {
        return Err(Error::new("invalid_state", "无法确认运行中的策略版本，请更新本机核心"));
    };
    let mut digest = Sha256::new();
    digest.update(b"nexus-unified-route-confirmation-v1");
    digest.update(epoch);
    digest.update(revision.to_be_bytes());
    digest.update(plan.as_bytes());
    let value = json!({ "dry_run": true, "rule_count": compiled.rules.len(),
        "outlet_count": input.fixed_socks5.len(), "preview": format!("{:x}", digest.finalize()) });
    Ok((input, epoch, revision, value))
}

async fn dns_change_preview<C: Ctl>(
    ctl: &C, edit: DnsEdit,
) -> Result<(Vec<nexus_net_core::dns_policy::DnsRule>, nexus_wire::DnsRuleChange, Value), Error> {
    use nexus_net_core::dns_policy::{DnsAction, DnsRule};
    use nexus_wire::DnsRuleChange;
    let CtlResponse::DnsRules(expected) = call_local(ctl, CtlRequest::DnsRuleList).await? else {
        return Err(Error::new("invalid_state", "无法读取当前 DNS 规则"));
    };
    let (id, change) = match edit {
        DnsEdit::Add { id, domain, action, address, ttl } => {
            let id = identifier(id)?;
            if id.len() > 64 || expected.iter().any(|rule| rule.id == id) {
                return Err(Error::new("invalid_input", "DNS 规则编号无效或已存在，不会覆盖"));
            }
            let domain = dns_domain(&domain)?.to_ascii_lowercase();
            if domain == "internal" || domain.ends_with(".internal") {
                return Err(Error::new("invalid_input", ".internal 由 Nexus 保留，不能用自定义 DNS 规则改写"));
            }
            let matcher = Matcher::parse_domain_exact(&domain)
                .map_err(|message| Error::new("invalid_input", message))?;
            let action = match (action.as_str(), address, ttl) {
                ("allow", None, None) => DnsAction::Allow,
                ("nxdomain", None, None) => DnsAction::BlockNxdomain,
                ("nodata", None, None) => DnsAction::BlockNodata,
                ("override", Some(address), Some(ttl @ 1..=86_400)) => {
                    let ip: std::net::IpAddr = address.trim().parse()
                        .map_err(|_| Error::new("invalid_input", "改写地址须为 IPv4 或 IPv6，不带端口"))?;
                    if ip.is_unspecified() || ip.is_multicast() || ip == std::net::Ipv4Addr::BROADCAST {
                        return Err(Error::new("invalid_input", "不能改写到未指定、组播或广播地址"));
                    }
                    DnsAction::Override { ips: vec![ip], ttl }
                }
                _ => return Err(Error::new("invalid_input", "改写须给出一个 IP 和 1 至 86400 秒 TTL；其他动作不接受地址")),
            };
            (id.clone(), DnsRuleChange::Add(DnsRule { id, matcher, action }))
        }
        DnsEdit::Remove { id } => {
            // Older CLI rules were not confined to identifier(). Permit removing
            // existing values without treating them as shell or path input.
            if id.is_empty() || id.len() > 128 || id.chars().any(char::is_control) {
                return Err(Error::new("invalid_input", "DNS 规则编号无效"));
            }
            (id.clone(), DnsRuleChange::Remove { id })
        }
    };
    let row = match &change {
        DnsRuleChange::Add(rule) => rule,
        DnsRuleChange::Remove { .. } => expected.iter().find(|rule| rule.id == id)
            .ok_or_else(|| Error::new("preview_stale", "DNS 规则已不存在，请刷新"))?,
    };
    let mut hasher = DefaultHasher::new();
    serde_json::to_vec(&(&expected, &change))
        .map_err(|_| Error::new("internal", "无法生成 DNS 规则预览"))?
        .hash(&mut hasher);
    let preview = json!({
        "preview": format!("{:016x}", hasher.finish()),
        "id": row.id, "matcher": row.matcher.to_string(), "action": row.action,
    });
    Ok((expected, change, preview))
}

async fn http_fault_preview<C: Ctl>(
    ctl: &C, draft: HttpFaultEdit,
) -> Result<(Vec<nexus_net_core::http_rewrite::HttpRule>, nexus_wire::HttpFaultRuleChange, Value), Error> {
    use nexus_net_core::http_rewrite::{HttpAction, HttpRule};
    use nexus_wire::HttpFaultRuleChange;
    let CtlResponse::HttpRules(expected) = call_local(ctl, CtlRequest::HttpRuleList).await? else {
        return Err(Error::new("invalid_state", "无法读取本机 HTTP 调试规则"));
    };
    let (change, row) = match draft {
        HttpFaultEdit::Add { id, host, path, status } => {
            let id = identifier(id)?;
            let host = dns_domain(&host)?.to_ascii_lowercase();
            if !host.ends_with(".test") || !(400..=599).contains(&status)
                || path.len() > 1024 || !path.starts_with('/') || path.starts_with("//")
                || !path.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'#' | b'\\'))
                || expected.iter().any(|old| old.id == id)
            {
                return Err(Error::new("invalid_input", "请用精确 .test 域名、普通路径、新编号和 400–599 状态码"));
            }
            let matcher = Matcher::parse_domain_exact(&host).map_err(|msg| Error::new("invalid_input", msg))?;
            let row = HttpRule { id, host: matcher, path_prefix: path, enabled: true,
                action: HttpAction::FaultInject { status, reason: String::new(), body: format!("injected fault {status}") } };
            (HttpFaultRuleChange::Add(row.clone()), row)
        }
        HttpFaultEdit::Remove { id } => {
            let row = expected.iter().find(|row| row.id == id && http_debug_rule(row)["editable"] == true)
                .ok_or_else(|| Error::new("invalid_input", "只能删除 .test 精确域名故障规则"))?.clone();
            (HttpFaultRuleChange::Remove { id }, row)
        }
    };
    let mut hasher = DefaultHasher::new();
    serde_json::to_vec(&(&expected, &change))
        .map_err(|_| Error::new("internal", "无法生成 HTTP 调试预览"))?
        .hash(&mut hasher);
    let summary = json!({ "preview": format!("{:016x}", hasher.finish()), "rule": http_debug_rule(&row),
        "path": row.path_prefix.split(['?', '#']).next().unwrap_or("/") });
    Ok((expected, change, summary))
}

fn http_debug_rule(rule: &nexus_net_core::http_rewrite::HttpRule) -> Value {
    use nexus_net_core::http_rewrite::HttpAction;
    let (kind, status) = match &rule.action {
        HttpAction::MapLocal { status, .. } => ("map_local", Some(*status)),
        HttpAction::FaultInject { status, .. } => ("fault", Some(*status)),
        HttpAction::RedirectTarget { .. } => ("redirect", None),
        HttpAction::ModifyRequestHeaders { .. } => ("headers", None),
    };
    let host = rule.host.to_string();
    let editable = host.starts_with("exact:") && host.ends_with(".test") && kind == "fault"
        && status.is_some_and(|value| (400..=599).contains(&value));
    json!({ "id": rule.id, "host": host, "enabled": rule.enabled, "kind": kind, "status": status, "editable": editable })
}

fn dns_domain(domain: &str) -> Result<String, Error> {
    let trimmed = domain.trim();
    let plain = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if plain.len() > 253 || !plain.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    }) {
        return Err(Error::new("invalid_input", "请输入纯域名，不带协议、端口或路径（国际域名请使用 Punycode）"));
    }
    Ok(plain.to_owned())
}

pub fn identifier(value: String) -> Result<String, Error> {
    if value.is_empty() || value.len() > 128 || !value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(Error::new("invalid_input", "设备或服务标识不合法"));
    }
    Ok(value)
}

pub async fn authorized_service<C: Ctl>(ctl: &C, device: &str, service: &str) -> Result<ServiceInfo, Error> {
    let device = identifier(device.to_string())?;
    let service = identifier(service.to_string())?;
    let response = tokio::time::timeout(Duration::from_secs(20), call(ctl, CtlRequest::Services { node: device }))
        .await
        .map_err(|_| Error::new("timeout", "设备未及时返回服务列表"))?
        .map_err(|_| Error::new("daemon_unreachable", "连不上本机常驻程序"))?;
    match response {
        CtlResponse::Services { services, .. } => services
            .into_iter()
            .find(|item| item.name == service)
            .ok_or_else(|| Error::new("not_found", "未找到当前身份可用的服务")),
        CtlResponse::Error(err) => {
            let (_, code) = exit_for(err.code);
            Err(Error::new(code, err.message))
        }
        _ => Err(Error::new("unsupported_response", "本机常驻程序没有返回服务列表")),
    }
}

#[derive(Serialize)]
pub struct OpenedService {
    pub address: String,
    pub launched: bool,
    pub note: Option<String>,
}

/// Desktop transport for explicitly opened services. Only loopback listeners are
/// created, and every accepted connection goes through the daemon's authorization.
pub async fn open_desktop_service(
    ctl: UnixCtl,
    device: String,
    service: String,
    permit: tokio::sync::OwnedSemaphorePermit,
) -> Result<OpenedService, Error> {
    let info = authorized_service(&ctl, &device, &service).await?;
    if info.proto == "udp" {
        if matches!(call_local(&ctl, CtlRequest::TunShow).await?, CtlResponse::Tun(Some(_))) {
            let address = format!("udp://{service}.{device}.internal");
            return Ok(OpenedService { address, launched: false, note: None });
        }
        return Err(Error::new("udp_requires_tun", "请先启动 Nexus 完整节点，再通过服务地址访问 UDP"));
    }
    if !matches!(info.proto.as_str(), "tcp" | "http" | "vnc" | "rdp" | "ssh") {
        return Err(Error::new("unsupported_protocol", "本机管理界面不支持打开此协议"));
    }
    let probe = tokio::time::timeout(Duration::from_secs(20), crate::open_connect(&ctl, &device, &service, None))
        .await
        .map_err(|_| Error::new("timeout", "服务连接超时"))?
        .map_err(|(_, code, message)| Error::new(code, message))?;
    let _ = probe.tx.try_send(nexus_wire::Input::CloseStdin);
    drop(probe);
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|_| Error::new("local_listener", "无法建立本机服务转发"))?;
    let local = listener.local_addr().map_err(|_| Error::new("local_listener", "无法读取本机服务地址"))?;
    let address = format!("{}://{}", info.proto, local);
    let launch = match info.proto.as_str() {
        "http" => Some(crate::launch_browser(&address)),
        "vnc" | "rdp" => Some(crate::desktop::launch_viewer(&info.proto, local.port())),
        _ => None,
    };
    let launched = launch.as_ref().is_some_and(Result::is_ok);
    let note = launch.and_then(Result::err).map(|_| "当前系统没有可用的查看器，可以复制服务地址。".to_string());
    tokio::spawn(async move {
        let _permit = permit;
        let _ = tokio::time::timeout(
            Duration::from_secs(30 * 60),
            crate::forward_forever(&ctl, &listener, &device, &service, None),
        ).await;
    });
    Ok(OpenedService { address, launched, note })
}

fn approver_signer(signer: String) -> Result<String, Error> {
    let signer = signer.trim();
    if signer.is_empty() || signer.len() > 128 || signer.chars().any(char::is_control) {
        return Err(Error::new("invalid_input", "请输入本网络的签发设备名"));
    }
    Ok(signer.to_owned())
}

fn valid_enrollment_confirmation(value: &str) -> bool {
    value.len() == 9 && value.as_bytes()[4] == b'-' &&
        value.bytes().enumerate().all(|(idx, byte)| idx == 4 || byte.is_ascii_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::*;

    // covers: R274
    #[test]
    fn accepts_only_explicit_management_actions() {
        assert!(serde_json::from_str::<Request>(r#"{"operation":"devices"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"enrollment_list"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"discovery_status"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"enrollment_invite","ttl_secs":3600,"discovery_url":"http://127.0.0.1:8080"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"enrollment_approve","request_id":"00112233445566778899aabbccddeeff","name":"phone"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"enrollment_approve_start","request_id":"00112233445566778899aabbccddeeff","name":"phone"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"enrollment_approve_progress","operation_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"enrollment_approve_progress","operation_id":"../../etc/passwd"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"enrollment_reject","request_id":"00112233445566778899aabbccddeeff","reason":"unknown"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"enrollment_revoke","device":"phone","reason":"lost"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"discovery_migrate","url":"https://disc.example.com","pinned_ca_sha256":null}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"rule_remove_preview","index":1}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"rule_remove","index":1,"preview":"0011223344556677"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"rule_remove","index":1,"preview":"0011223344556677","extra":true}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"connectivity_doctor","node":null}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"connectivity_gateway_set","on":true}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"connectivity_relay_probe","target":"relay-a"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"connectivity_transit_enable","max_connections":8,"max_bandwidth":"10MB/s"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"connectivity_doctor","node":null,"extra":1}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"enrollment_list","extra":true}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"exec","command":"id"}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"devices","agent":"key"}"#).is_err());
        assert!(identifier("home-NAS".into()).is_ok());
        assert!(identifier("home/other".into()).is_err());
        assert!(validated_request_id("00112233445566778899aabbccddeeff".into()).is_ok());
        assert!(validated_operation_id("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()).is_ok());
        assert!(validated_operation_id("../../etc/passwd".into()).is_err());
        assert!(validated_operation_id("a".repeat(31)).is_err());
        assert!(validated_request_id("not-hex".into()).is_err());
        assert!(validated_url("http://127.0.0.1:8080".into()).is_ok());
        assert!(validated_url("ftp://bad.example.com".into()).is_err());
    }

    #[test]
    fn terminal_requests_are_limited_to_list_attach_and_kill() {
        // covers: R156
        let ok = [
            r#"{"operation":"session_list","device":"home"}"#,
            r#"{"operation":"session_kill","device":"home","session":"main"}"#,
            r#"{"operation":"terminal_open","device":"home","session":"main","cols":80,"rows":24,"create":true}"#,
            r#"{"operation":"terminal_read","handle":"00112233445566778899aabbccddeeff","wait_ms":5000}"#,
            r#"{"operation":"terminal_input","handle":"00112233445566778899aabbccddeeff","data":"ls\r"}"#,
            r#"{"operation":"terminal_resize","handle":"00112233445566778899aabbccddeeff","cols":100,"rows":30}"#,
            r#"{"operation":"terminal_close","handle":"00112233445566778899aabbccddeeff"}"#,
        ];
        for raw in ok {
            assert!(serde_json::from_str::<Request>(raw).is_ok(), "{raw}");
        }
        let refused = [
            r#"{"operation":"session_list","device":"home","agent":"nxa1-key"}"#,
            r#"{"operation":"terminal_open","device":"home","session":"main","cols":80,"rows":24,"create":true,"agent":"nxa1-key"}"#,
            r#"{"operation":"terminal_exec","device":"home","command":"id"}"#,
            r#"{"operation":"session_attach","device":"home","session":"main"}"#,
            r#"{"operation":"terminal_open","device":"home","session":"main"}"#,
        ];
        for raw in refused {
            assert!(serde_json::from_str::<Request>(raw).is_err(), "{raw}");
        }
    }

    #[tokio::test]
    async fn session_requests_map_to_session_control_requests_only() {
        // covers: R156
        struct Recorder(std::sync::Mutex<Vec<CtlRequest>>);
        impl Ctl for Recorder {
            async fn open(&self, req: CtlRequest) -> std::io::Result<nexus_runtime::CtlClient> {
                let response = match &req {
                    CtlRequest::SessionList { .. } => CtlResponse::Sessions(vec![nexus_wire::SessionInfo {
                        name: "main".into(),
                        clients: 1,
                        created_at: nexus_core_proto::Timestamp(1_733_000_000_000),
                        size: nexus_wire::Size { cols: 80, rows: 24 },
                    }]),
                    _ => CtlResponse::Ok,
                };
                self.0.lock().unwrap().push(req);
                let (tx, _) = tokio::sync::mpsc::channel(1);
                let (resp_tx, rx) = tokio::sync::mpsc::channel(1);
                resp_tx.try_send(response).unwrap();
                Ok(nexus_runtime::CtlClient { tx, rx })
            }
        }
        let ctl = Recorder(Default::default());
        let dir = std::path::Path::new("/nonexistent");
        let list: Request = serde_json::from_str(r#"{"operation":"session_list","device":"home"}"#).unwrap();
        let value = query_in_dir(dir, &ctl, list).await.unwrap();
        assert_eq!(value["sessions"][0]["name"], "main");
        assert_eq!(value["sessions"][0]["clients"], 1);
        assert_eq!(value["sessions"][0]["cols"], 80);
        let kill: Request = serde_json::from_str(r#"{"operation":"session_kill","device":"home","session":"main"}"#).unwrap();
        assert_eq!(query_in_dir(dir, &ctl, kill).await.unwrap()["ok"], true);
        let bad: Request = serde_json::from_str(r#"{"operation":"session_kill","device":"home","session":"a/b"}"#).unwrap();
        assert_eq!(query_in_dir(dir, &ctl, bad).await.unwrap_err().code, "invalid_input");
        assert_eq!(
            *ctl.0.lock().unwrap(),
            vec![
                CtlRequest::SessionList { node: "home".into() },
                CtlRequest::SessionKill { node: "home".into(), session: "main".into() },
            ]
        );
    }

    // covers: R300 F300-1 F300-2
    #[tokio::test]
    async fn local_service_publish_host_validation_and_v2_registration_output() {
        struct Recorder(std::sync::Mutex<Vec<CtlRequest>>);
        impl Ctl for Recorder {
            async fn open(&self, req: CtlRequest) -> std::io::Result<nexus_runtime::CtlClient> {
                let response = match &req {
                    CtlRequest::Publish { name, .. } => CtlResponse::Published { path: format!("phone/{name}") },
                    CtlRequest::LocalServiceRegistrationsV2 => CtlResponse::LocalServiceRegistrationsV2(vec![
                        nexus_wire::LocalServiceRegistrationV2 {
                            name: "adb-pair".into(), protocol: "tcp".into(),
                            host: "192.168.1.23".parse().unwrap(), port: 37099,
                            revision: NodeId([7u8; 32]),
                        }
                    ]),
                    _ => CtlResponse::Ok,
                };
                self.0.lock().unwrap().push(req);
                let (tx, _) = tokio::sync::mpsc::channel(1);
                let (resp_tx, rx) = tokio::sync::mpsc::channel(1);
                resp_tx.try_send(response).unwrap();
                Ok(nexus_runtime::CtlClient { tx, rx })
            }
        }
        use nexus_core_proto::NodeId;
        let ctl = Recorder(Default::default());
        let dir = std::path::Path::new("/nonexistent");
        // 旧请求无 host、host:null 都默认 127.0.0.1
        let old: Request = serde_json::from_str(r#"{"operation":"local_service_publish","name":"web","port":8081,"protocol":"http","confirmed":true}"#).unwrap();
        assert_eq!(query_in_dir(dir, &ctl, old).await.unwrap(), json!({"path":"phone/web"}));
        let null_host: Request = serde_json::from_str(r#"{"operation":"local_service_publish","name":"web2","port":8081,"protocol":"http","confirmed":true,"host":null}"#).unwrap();
        query_in_dir(dir, &ctl, null_host).await.unwrap();
        let lan: Request = serde_json::from_str(r#"{"operation":"local_service_publish","name":"adb-pair","host":"192.168.1.23","port":37099,"protocol":"tcp","confirmed":true}"#).unwrap();
        assert_eq!(query_in_dir(dir, &ctl, lan).await.unwrap(), json!({"path":"phone/adb-pair"}));
        let recorded = ctl.0.lock().unwrap().clone();
        assert_eq!(recorded[0], CtlRequest::Publish { name: "web".into(), addr: "127.0.0.1:8081".parse().unwrap(), proto: "http".into(), env: vec![] });
        assert_eq!(recorded[1], CtlRequest::Publish { name: "web2".into(), addr: "127.0.0.1:8081".parse().unwrap(), proto: "http".into(), env: vec![] });
        assert_eq!(recorded[2], CtlRequest::Publish { name: "adb-pair".into(), addr: "192.168.1.23:37099".parse().unwrap(), proto: "tcp".into(), env: vec![] });
        // 负向：危险/非法 host 固定文案且不调用 daemon；未知字段/未确认仍拒绝
        for (host, needle) in [
            ("169.254.169.254", "不能发布链路本地或云元数据地址"),
            ("0.0.0.0", "不能发布未指定地址"),
            ("255.255.255.255", "不能发布广播或组播地址"),
            ("8.8.8.8", "只能发布本机回环或局域网私有地址"),
            ("localhost", "目标主机须为 IPv4 或 IPv6 字面地址"),
            ("192.168.023.1", "目标主机须为 IPv4 或 IPv6 字面地址"),
            ("", "目标主机须为 IPv4 或 IPv6 字面地址"),
            ("   ", "目标主机须为 IPv4 或 IPv6 字面地址"),
        ] {
            let before = ctl.0.lock().unwrap().len();
            let req: Request = serde_json::from_str(&format!(r#"{{"operation":"local_service_publish","name":"evil","host":"{host}","port":80,"protocol":"tcp","confirmed":true}}"#)).unwrap();
            let err = query_in_dir(dir, &ctl, req).await.unwrap_err();
            assert_eq!(err.code, "invalid_input", "{host}");
            assert!(err.message.contains(needle), "{host}: {}", err.message);
            assert_eq!(ctl.0.lock().unwrap().len(), before, "{host} 不应调用 daemon");
        }
        assert!(serde_json::from_str::<Request>(r#"{"operation":"local_service_publish","name":"web","port":8081,"protocol":"http","confirmed":true,"extra":1}"#).is_err());
        let unconfirmed: Request = serde_json::from_str(r#"{"operation":"local_service_publish","name":"web","port":8081,"protocol":"http","confirmed":false}"#).unwrap();
        assert!(query_in_dir(dir, &ctl, unconfirmed).await.is_err());
        // 登记列表调用 V2 并输出 host
        let listed = query_in_dir(dir, &ctl, Request::LocalServiceRegistrations {}).await.unwrap();
        assert_eq!(listed["services"][0]["host"], "192.168.1.23");
        assert!(matches!(ctl.0.lock().unwrap().last().unwrap(), CtlRequest::LocalServiceRegistrationsV2));
        // CLI 原始 --host 由纯逻辑解析（不先走 clap IpAddr）
        for bad in ["localhost", "http://192.168.1.23", "192.168.001.023", "8.8.8.8"] {
            assert!(nexus_net_core::publish_host::parse_publish_host(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn policy_json_accepts_app_domain_routes_and_old_files() {
        // covers: R150
        let old = r#"{"routes":[],"dns_rules":[],"exit_policies":{},"app_routes":null}"#;
        assert!(policy_config(old).unwrap().app_domain_routes.is_empty());
        let new = r#"{"routes":[],"dns_rules":[],"exit_policies":{},"app_routes":null,
            "app_domain_routes":[{"selector":{"android_package":"com.android.chrome"},"matcher":{"Domain":"example.com"},"outbound":{"Exit":"home"}}]}"#;
        let config = policy_config(new).unwrap();
        assert_eq!(config.app_domain_routes[0].selector, AppSelector::AndroidPackage("com.android.chrome".into()));
        // 回读（nexus manage policy 的 JSON 输出）再提交得到同样的配置。
        let json = serde_json::to_string(&config).unwrap();
        assert!(json.contains("\"app_domain_routes\""), "{json}");
        assert_eq!(policy_config(&json).unwrap(), config);
        assert!(policy_config(&new.replace("app_domain_routes", "app_domain_rules")).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"app_rule_remove","index":1,"expected":"a.service · example.com"}"#).is_ok());
    }

    #[test]
    fn route_drafts_have_an_explicit_action_and_destination() {
        let draft: RuleDraft = serde_json::from_str(
            r#"{"match_kind":"domain_exact","value":"foo.test","action":{"kind":"exit","destination":"jp"}}"#,
        ).unwrap();
        let rule = draft.into_rule().unwrap();
        assert_eq!(rule.matcher.to_string(), "exact:foo.test");
        assert_eq!(rule.outbound, Outbound::Exit("jp".into()));
        assert!(serde_json::from_str::<RuleDraft>(
            r#"{"match_kind":"domain","value":"foo.test","action":{"kind":"direct","destination":"elsewhere"}}"#,
        ).is_err());
    }

    #[test]
    fn aggregate_rule_hits_separates_global_and_app_rules_with_latest_timestamp() {
        let mk = |rule_id: Option<u32>, kind: Option<&str>, ts: u64| nexus_wire::flow::FlowDecision {
            flow_id: 1,
            observed_at: ts,
            ingress: "tun".into(),
            target: "host#abc:443".into(),
            protocol: nexus_wire::flow::FlowProtocol::Tcp,
            app_id: None,
            matched_rule_id: rule_id,
            matched_rule_kind: kind.map(str::to_string),
            policy_version: "1:1".into(),
            decision: "reject".into(),
            decision_reason: "matched_rule".into(),
            decision_detail: None,
            fallback_reason: None,
            exit_identity: None,
            exit_device: None,
            path_kind: None,
            path_id: None,
            path_scope: None,
            path_observed_at: None,
            outcome: nexus_wire::flow::FlowOutcome::Blocked,
            error_code: None,
        };
        let flows = vec![
            mk(Some(1), Some("domain"), 1000),
            mk(Some(1), Some("domain"), 2500),
            mk(Some(1), Some("app_domain"), 3000),
            mk(None, None, 4000),
        ];
        let global = aggregate_rule_hits(&flows, false);
        assert_eq!(global.get(&1), Some(&(2, 2500)));
        assert_eq!(global.len(), 1);
        let app = aggregate_rule_hits(&flows, true);
        assert_eq!(app.get(&1), Some(&(1, 3000)));
    }
}
