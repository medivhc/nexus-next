//! Owner-facing, allowlisted view of the local daemon for the native UI.

use crate::{call, exit_for, path_str, Ctl, UnixCtl};
use nexus_core_proto::host::HostAffinity;
use nexus_net_core::app_route::audit_app_rules;
use nexus_net_core::route::{audit_rules, Matcher, Outbound, Rule};
use nexus_wire::management::{
    AppDomainRule, AppSelector,
    EventCursor, EventLevel, ManagedRequest, ManagedResponse, ManagedState, ManagementScope, PolicyConfig,
    PolicyPreview, StateView, MAX_POLICY_BYTES,
};
use nexus_wire::{CtlRequest, CtlResponse, ServiceInfo};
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

/// UI code can send these requests, never an arbitrary control protocol message.
#[derive(Debug, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Devices {},
    Paths { device: String },
    Services { device: String },
    ServiceHealth { device: String, service: String, probe: bool },
    Flows {},
    RoutePreview { target: String },
    RouteAudit {},
    Routes {},
    RulePreview { rule: RuleDraft },
    RuleApply { rule: RuleDraft, preview: String },
    RuleRollback {},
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
    EnrollmentApprove { request_id: String, name: Option<String> },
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
    ManagedPolicyConfirm { publisher: String, operation_id: String, approve: bool },
    ManagedGrants {},
    ManagedGrantSet { device: String, scopes: Vec<ManagementScope> },
    RouteDefault {},
    ProxyEngineStatus {},
    ProxyEngineImport {
        url: Option<String>,
        yaml: Option<String>,
        name: Option<String>,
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
        Request::ProxyEngineStatus {} => {
            let view = crate::proxy_engine::status(data_dir);
            return serde_json::to_value(view).map_err(|_| Error::new("internal", "无法编码代理引擎状态"));
        }
        Request::ProxyEngineImport { url, yaml, name } => {
            let summary = if let Some(raw_yaml) = yaml.filter(|s| !s.trim().is_empty()) {
                crate::proxy_engine::import_subscription_yaml(data_dir, &raw_yaml, name, url)
                    .map_err(|msg| Error::new("invalid_input", msg))?
            } else {
                crate::proxy_engine::import_subscription_url(data_dir, url.as_deref(), name)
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
        _ => {}
    }
    let request = match request {
        Request::Devices {} => CtlRequest::List,
        Request::Paths { device } => CtlRequest::Paths { device: Some(identifier(device)?) },
        Request::Services { device } => CtlRequest::Services { node: identifier(device)? },
        Request::ServiceHealth { device, service, probe } => CtlRequest::ServiceHealth {
            node: identifier(device)?,
            name: identifier(service)?,
            probe,
        },
        Request::Flows {} => CtlRequest::FlowDecisions { limit: 100 },
        Request::RoutePreview { target } => {
            if target.len() > 512 || target.is_empty() || target.chars().any(char::is_control) {
                return Err(Error::new("invalid_input", "目标应为主机名或地址及端口"));
            }
            CtlRequest::RouteExplain { target }
        }
        Request::RouteAudit {} => CtlRequest::RouteAudit,
        Request::Routes {} => CtlRequest::RouteList,
        Request::RouteDefault {} => CtlRequest::RouteDefaultShow,
        Request::RulePreview { rule } => return rule_preview(ctl, rule).await.map(|(_, _, value)| value),
        Request::RuleApply { rule, preview } => {
            let (rule, expected, current) = rule_preview(ctl, rule).await?;
            if current["preview"] != preview || current["canApply"] != true {
                return Err(Error::new("preview_stale", "规则预览已失效或不可应用，请重新预览"));
            }
            CtlRequest::RouteAppendIfUnchanged { rule, expected }
        }
        Request::RuleRollback {} => CtlRequest::RouteRollback,
        Request::AppRoutes {} => CtlRequest::RouteAppList,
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
        Request::ProxyEngineStatus {}
        | Request::ProxyEngineImport { .. }
        | Request::ProxyEngineToggle { .. }
        | Request::ProxyEngineGroups {}
        | Request::ProxyEngineSelect { .. }
        | Request::ProxyEngineDelay { .. } => unreachable!(),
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
    if raw.len() > MAX_POLICY_BYTES {
        return Err(Error::new("invalid_input", "策略文件超过大小上限"));
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Config {
        routes: Vec<Rule>,
        dns_rules: Vec<nexus_net_core::dns_policy::DnsRule>,
        exit_policies: std::collections::BTreeMap<String, nexus_net_core::policy::PolicyConstraint>,
        app_routes: Option<Vec<nexus_wire::management::ManagedAppRule>>,
        /// R150：应用 × 域名/地址段交叉规则，可省略。
        #[serde(default)]
        app_domain_routes: Vec<AppDomainRule>,
    }
    let Config { routes, dns_rules, exit_policies, app_routes, app_domain_routes } =
        serde_json::from_str(raw).map_err(|e| Error::new("invalid_input", format!("策略 JSON 格式有误（{e}）")))?;
    Ok(PolicyConfig { routes, dns_rules, exit_policies, app_routes, app_domain_routes })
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

async fn call_local<C: Ctl>(ctl: &C, request: CtlRequest) -> Result<CtlResponse, Error> {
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

async fn read<C: Ctl>(ctl: &C, request: CtlRequest) -> Result<Value, Error> {
    let response = call_local(ctl, request).await?;
    let read_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| u64::try_from(duration.as_millis()).ok());
    match response {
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
        CtlResponse::FlowDecisions(flows) => Ok(json!({ "source": "observed", "flows": flows })),
        CtlResponse::Explained(explanation) => Ok(json!({ "source": "predicted", "explanation": explanation })),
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
        CtlResponse::EnrollmentInvite(rep) => Ok(json!({
            "invite": rep.invite,
            "network_id": rep.network_id,
            "discovery_url": rep.discovery_url,
            "expires_at_ms": rep.expires_at.0,
        })),
        CtlResponse::EnrollmentRequest(rep) => Ok(json!({
            "record": crate::enrollment::record_json(&rep.record),
            "joined": rep.joined,
            "roster_version": rep.roster_version,
            "note": rep.note,
        })),
        CtlResponse::EnrollmentList(rep) => Ok(json!({
            "discovery_url": rep.discovery_url,
            "sync_error": rep.sync_error,
            "records": rep.records.iter().map(crate::enrollment::record_json).collect::<Vec<_>>(),
            "audit": rep.audit.iter().map(crate::enrollment::audit_json).collect::<Vec<_>>(),
            "readAt": read_at,
        })),
        CtlResponse::EnrollmentDecision(rep) => Ok(json!({
            "record": crate::enrollment::record_json(&rep.record),
            "roster_version": rep.roster_version,
            "delivered": rep.delivered,
            "delivery_error": rep.delivery_error,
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
        CtlResponse::Managed(_) | CtlResponse::ManagedGrants(_) | CtlResponse::ManagedPolicyPending(_) => managed_json(response),
        CtlResponse::DefaultOutbound(outbound) => Ok(json!({ "outbound": outbound.to_string(), "raw": outbound })),
        CtlResponse::Ok => Ok(json!({ "ok": true })),
        _ => Err(Error::new("unsupported_response", "本机常驻程序不支持这一诊断请求")),
    }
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
    if !matches!(info.proto.as_str(), "tcp" | "http" | "vnc" | "rdp") {
        return Err(Error::new("unsupported_protocol", "本机管理界面不支持打开此协议"));
    }
    let probe = tokio::time::timeout(Duration::from_secs(20), crate::open_connect(&ctl, &device, &service))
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
            crate::forward_forever(&ctl, &listener, &device, &service),
        ).await;
    });
    Ok(OpenedService { address, launched, note })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_explicit_management_actions() {
        assert!(serde_json::from_str::<Request>(r#"{"operation":"devices"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"enrollment_list"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"discovery_status"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"enrollment_invite","ttl_secs":3600,"discovery_url":"http://127.0.0.1:8080"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"enrollment_approve","request_id":"00112233445566778899aabbccddeeff","name":"phone"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"enrollment_reject","request_id":"00112233445566778899aabbccddeeff","reason":"unknown"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"enrollment_revoke","device":"phone","reason":"lost"}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"discovery_migrate","url":"https://disc.example.com","pinned_ca_sha256":null}"#).is_ok());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"enrollment_list","extra":true}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"exec","command":"id"}"#).is_err());
        assert!(serde_json::from_str::<Request>(r#"{"operation":"devices","agent":"key"}"#).is_err());
        assert!(identifier("home-NAS".into()).is_ok());
        assert!(identifier("home/other".into()).is_err());
        assert!(validated_request_id("00112233445566778899aabbccddeeff".into()).is_ok());
        assert!(validated_request_id("not-hex".into()).is_err());
        assert!(validated_url("http://127.0.0.1:8080".into()).is_ok());
        assert!(validated_url("ftp://bad.example.com".into()).is_err());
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
}
