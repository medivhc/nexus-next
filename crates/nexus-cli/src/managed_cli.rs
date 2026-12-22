//! Remote device management through the owner's local daemon (R124, R125).

use crate::management::{self, Error};
use crate::{
    call, fail, fail_wire, Ctl, Sink, EXIT_DAEMON_UNREACHABLE, EXIT_INTERNAL, EXIT_INVALID_INPUT, EXIT_INVALID_STATE,
    EXIT_NOT_FOUND,
};
use clap::{Subcommand, ValueEnum};
use nexus_net_core::route::{audit_rules, AuditKind, Matcher, Outbound, Rule};
use nexus_wire::management::{
    Activation, EventLevel, ManagedRequest, ManagedResponse, ManagedState, PolicyOperationStatus, PolicyPreview,
    PolicySnapshot, PolicySource, ProxyEngineObservation, StateView, MAX_POLICY_BYTES,
};
use nexus_wire::{CtlRequest, CtlResponse};
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Subcommand)]
pub enum ManageCmd {
    /// 查看节点管理能力和本机接管状态
    Capabilities { node: String },
    /// 查看设备或诊断数据
    State {
        node: String,
        #[arg(long, value_enum, default_value = "summary")]
        view: View,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        /// 连接视图中，读取上一个连接游标之后的新连接
        #[arg(long)]
        cursor: Option<String>,
    },
    /// 按游标读取结构化 Nexus 日志
    Events {
        node: String,
        /// 游标格式为启动编号:事件序号
        #[arg(long)]
        cursor: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: u32,
        #[arg(long, value_enum)]
        level: Option<Level>,
        #[arg(long)]
        module: Option<String>,
        /// 只包含此 Unix 毫秒时间及之后的事件
        #[arg(long)]
        since: Option<u64>,
        /// 只包含此 Unix 毫秒时间之前的事件
        #[arg(long)]
        until: Option<u64>,
    },
    /// 对目标本机已发布的服务发起一次检查
    Probe { node: String, service: String },
    /// 读取有效策略或可用于回滚的历史策略
    Policy {
        node: String,
        #[arg(long)]
        previous: bool,
    },
    /// 在目标上预检候选策略 JSON。可保存回应以便后续应用
    Preview {
        node: String,
        file: PathBuf,
        #[arg(long)]
        expected_revision: u64,
    },
    /// 提交已预检的策略。重试同一预检和文件时沿用同一个操作 ID
    Apply {
        node: String,
        file: PathBuf,
        #[arg(long)]
        preview: PathBuf,
        /// 指定 32 位十六进制操作 ID。省略时从本次预检导出
        #[arg(long)]
        operation_id: Option<String>,
        /// 目标暂时离线时保留已预检的发布
        #[arg(long)]
        queue: bool,
    },
    /// 查询指定发布的实际生效状态
    Operation { node: String, operation_id: String },
    /// 查看本机待确认的 VPN 接管变更
    Pending,
    /// 在本机批准或拒绝一次 VPN 接管变更
    Confirm {
        publisher: String,
        operation_id: String,
        #[arg(value_enum)]
        decision: ConfirmationDecision,
    },
    /// 设置本机对指定管理节点的授权范围
    Grant {
        node: String,
        #[arg(long, value_enum, required = true)]
        scope: Vec<Scope>,
    },
    /// 撤销指定节点的本机管理权限
    Revoke { node: String },
    /// 查看本机已配置的管理节点
    Grants,
    /// 查看、增删目标的单条路由规则（R152）：读取目标当前快照、只改一条规则、在目标上预检，加 --yes 才提交
    Rule {
        #[command(subcommand)]
        cmd: RuleCmd,
    },
    /// 把目标回滚到上一版策略（R152）：作为一次新的发布，版本号继续增加；加 --yes 才提交
    Rollback {
        node: String,
        #[command(flatten)]
        commit: CommitArgs,
    },
    /// 本机当前生效的策略版本、管理来源与等待本机确认的变更（R153）
    Status,
    /// 读取目标的订阅规则命中聚合与最近决策（R190，需 read-diagnostics 授权；采样数据）
    Hits {
        node: String,
        /// 最近决策最多显示条数
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
}

#[derive(Debug, Subcommand)]
pub enum RuleCmd {
    /// 列出目标当前生效的路由规则（序号与 nexus route ls 相同）
    Ls { node: String },
    /// 给目标加一条路由规则（默认加在最后；第一条匹配的规则生效）
    ///
    /// 例：nexus manage rule add home --domain example.com --via jp
    ///     nexus manage rule add home --cidr 10.0.0.0/8 --reject --at 1 --yes
    #[command(group = clap::ArgGroup::new("outbound").required(true))]
    #[command(group = clap::ArgGroup::new("matcher").required(true))]
    Add {
        node: String,
        /// 匹配这个域名和它的子域名
        #[arg(long, value_name = "域名", group = "matcher")]
        domain: Option<String>,
        /// 仅精确匹配这个域名本身（不含子域名）
        #[arg(long, value_name = "域名", group = "matcher")]
        domain_exact: Option<String>,
        /// 匹配这个地址段，例如 10.0.0.0/8
        #[arg(long, value_name = "地址/前缀", group = "matcher")]
        cidr: Option<String>,
        /// 拒绝
        #[arg(long, group = "outbound")]
        reject: bool,
        /// 直连
        #[arg(long, group = "outbound")]
        direct: bool,
        /// 经网络里的这台设备出去；和 --adaptive 一起用时可以给几台
        #[arg(long, value_name = "设备", group = "outbound")]
        via: Vec<String>,
        /// 按实测在直连和 --via 的设备之间自适应选路（R108）
        #[arg(long, requires = "via")]
        adaptive: bool,
        /// 交给这个上游 SOCKS5 代理，例如 127.0.0.1:7890（地址按目标设备理解）
        #[arg(long, value_name = "主机:端口", group = "outbound")]
        socks5: Option<String>,
        /// 按目标上的出口策略选出口
        #[arg(long, value_name = "策略", group = "outbound")]
        policy: Option<String>,
        /// 插到第几条（从 1 开始），默认加在最后
        #[arg(long, value_name = "序号")]
        at: Option<u32>,
        #[command(flatten)]
        commit: CommitArgs,
    },
    /// 删除目标的一条路由规则：给序号（见 rule ls）或匹配，例如 example.com、exact:example.com、10.0.0.0/8
    Rm {
        node: String,
        #[arg(value_name = "序号或匹配")]
        rule: String,
        #[command(flatten)]
        commit: CommitArgs,
    },
}

#[derive(Debug, Clone, Copy, clap::Args)]
pub struct CommitArgs {
    /// 预检通过后直接提交；不加时只显示差异与预检结论，什么都不提交
    #[arg(long)]
    pub yes: bool,
    /// 只在目标当前版本正是这个时继续（先预览再提交时用，保证提交的是看过的那份差异）
    #[arg(long, value_name = "版本")]
    pub expect_revision: Option<u64>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum ConfirmationDecision {
    Approve,
    Reject,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Scope {
    ReadState,
    ReadDiagnostics,
    Probe,
    ReadPolicy,
    WritePolicy,
}

impl From<Scope> for nexus_wire::management::ManagementScope {
    fn from(scope: Scope) -> Self {
        match scope {
            Scope::ReadState => Self::ReadState,
            Scope::ReadDiagnostics => Self::ReadDiagnostics,
            Scope::Probe => Self::Probe,
            Scope::ReadPolicy => Self::ReadPolicy,
            Scope::WritePolicy => Self::WritePolicy,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum View {
    Summary,
    Network,
    Applications,
    Flows,
    Peers,
    Traffic,
    Services,
    Exits,
    /// 常驻程序启动参数与待重启标记（R154）
    Runtime,
    /// 代理引擎运行状态、模式、规则数与选中节点（R271 / F22③）
    Proxy,
}

impl From<View> for StateView {
    fn from(view: View) -> Self {
        match view {
            View::Summary => Self::Summary,
            View::Network => Self::Network,
            View::Applications => Self::Applications,
            View::Flows => Self::Flows,
            View::Peers => Self::Peers,
            View::Traffic => Self::Traffic,
            View::Services => Self::Services,
            View::Exits => Self::Exits,
            View::Runtime => Self::Runtime,
            View::Proxy => Self::Proxy,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Level {
    Info,
    Warning,
    Error,
}

impl From<Level> for EventLevel {
    fn from(level: Level) -> Self {
        match level {
            Level::Info => Self::Info,
            Level::Warning => Self::Warning,
            Level::Error => Self::Error,
        }
    }
}

fn read_file(path: &Path) -> Result<String, Error> {
    let read_error = || Error::new("invalid_input", format!("无法读取文件 {}", path.display()));
    let file = std::fs::File::open(path).map_err(|_| read_error())?;
    let mut bytes = Vec::new();
    file.take(MAX_POLICY_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| read_error())?;
    if bytes.len() > MAX_POLICY_BYTES {
        return Err(Error::new("invalid_input", "策略文件超过大小上限"));
    }
    String::from_utf8(bytes).map_err(|_| Error::new("invalid_input", "文件须为 UTF-8 JSON"))
}

fn preview_file(path: &Path) -> Result<PolicyPreview, Error> {
    let value: Value = serde_json::from_str(&read_file(path)?)
        .map_err(|_| Error::new("invalid_input", "预检文件须为 JSON"))?;
    serde_json::from_value(value.get("preview").unwrap_or(&value).clone())
        .map_err(|e| Error::new("invalid_input", format!("预检文件格式有误（{e}）")))
}

impl ManageCmd {
    fn request(&self) -> Result<CtlRequest, Error> {
        use ManagedRequest as R;

        let (node, request) = match self {
            Self::Capabilities { node } => (node, R::GetCapabilities),
            Self::State { node, view, limit, cursor } => (node, R::GetState {
                view: (*view).into(),
                limit: *limit,
                flow_cursor: cursor.as_deref().map(management::event_cursor).transpose()?,
            }),
            Self::Events { node, cursor, limit, level, module, since, until } => (
                node,
                R::GetEvents {
                    cursor: cursor.as_deref().map(management::event_cursor).transpose()?,
                    limit: *limit,
                    level: level.map(Into::into),
                    module: module.clone(),
                    since: since.map(nexus_core_proto::Timestamp),
                    until: until.map(nexus_core_proto::Timestamp),
                },
            ),
            Self::Probe { node, service } => (
                node, R::RunProbe { service: management::identifier(service.clone())? },
            ),
            Self::Policy { node, previous } => (node, R::GetPolicy { previous: *previous }),
            Self::Preview { node, file, expected_revision } => (
                node,
                R::PreviewPolicy {
                    expected_revision: *expected_revision,
                    candidate: management::policy_config(&read_file(file)?)?,
                },
            ),
            Self::Apply { node, file, preview, operation_id, queue } => {
                return management::policy_apply(
                    node.clone(), management::policy_config(&read_file(file)?)?, preview_file(preview)?,
                    operation_id.as_deref(), *queue,
                );
            }
            Self::Operation { node, operation_id } => (
                node, R::GetPolicyOperation { operation_id: management::operation_id(operation_id)? },
            ),
            Self::Pending => return Ok(CtlRequest::ManagedPolicyPending),
            Self::Confirm { publisher, operation_id, decision } => {
                return management::confirm_policy(
                    publisher,
                    operation_id,
                    matches!(decision, ConfirmationDecision::Approve),
                );
            }
            Self::Grant { node, scope } => {
                return Ok(CtlRequest::ManagedGrantSet {
                    node: management::identifier(node.clone())?,
                    scopes: scope.iter().copied().map(Into::into).collect(),
                });
            }
            Self::Revoke { node } => {
                return Ok(CtlRequest::ManagedGrantSet {
                    node: management::identifier(node.clone())?, scopes: Vec::new(),
                });
            }
            Self::Grants => return Ok(CtlRequest::ManagedGrantList),
            Self::Status => return Ok(CtlRequest::ManagedPolicyStatus),
            Self::Hits { node, limit } => (node, R::GetSubscriptionHits { limit: *limit }),
            Self::Rule { .. } | Self::Rollback { .. } => {
                return Err(Error::new("internal", "规则快捷命令不是单个请求"));
            }
        };
        Ok(CtlRequest::ManagedNode { node: management::managed_node(node.clone())?, request })
    }
}

pub(super) async fn run<C: Ctl, K: Sink>(cmd: &ManageCmd, json_output: bool, ctl: &C, sink: &mut K) -> i32 {
    match cmd {
        ManageCmd::Rule { cmd: RuleCmd::Ls { node } } => return rule_ls(node, json_output, ctl, sink).await,
        ManageCmd::Rule { cmd } => return quick_edit(QuickEdit::from_rule(cmd), json_output, ctl, sink).await,
        ManageCmd::Rollback { node, commit } => {
            let edit = Ok(QuickEdit { node: node.clone(), change: Change::Rollback, commit: *commit });
            return quick_edit(edit, json_output, ctl, sink).await;
        }
        ManageCmd::Status if !json_output => return status_text(ctl, sink).await,
        ManageCmd::State { node, view: View::Runtime, .. } if !json_output => {
            return runtime_text(node, cmd, ctl, sink).await;
        }
        ManageCmd::State { node, view: View::Proxy, .. } if !json_output => {
            return proxy_text(node, cmd, ctl, sink).await;
        }
        ManageCmd::Hits { node, .. } if !json_output => {
            return hits_text(node, cmd, ctl, sink).await;
        }
        _ => {}
    }
    let request = match cmd.request() {
        Ok(request) => request,
        Err(e) => return fail(sink, EXIT_INVALID_INPUT, e.code, &e.message),
    };
    let response = match call(ctl, request).await {
        Ok(CtlResponse::Error(e)) => return fail_wire(sink, &e),
        Ok(response) => response,
        Err(e) => return fail(sink, EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", &e.to_string()),
    };
    let rejected_locally = matches!(cmd, ManageCmd::Confirm { decision: ConfirmationDecision::Reject, .. });
    let outcome = match &response {
        CtlResponse::Managed(nexus_wire::management::ManagedResponse::Operation(operation))
            if operation.status == PolicyOperationStatus::Rejected && !rejected_locally => operation.error.clone(),
        _ => None,
    };
    let value = match management::managed_json(response) {
        Ok(value) => value,
        Err(e) => return fail(sink, EXIT_INTERNAL, e.code, &e.message),
    };
    let value = if json_output {
        match value {
            Value::Object(mut fields) => {
                fields.insert("schema".into(), json!(crate::JSON_SCHEMA));
                Value::Object(fields)
            }
            other => other,
        }
    } else {
        value
    };
    sink.out(crate::doc(value).as_bytes());
    match outcome {
        Some(e) => fail_wire(sink, &e),
        None => 0,
    }
}


// ---------------------------------------------------------------------------
// R152：单条规则快捷命令。只是 R125 事务的客户端组合：读取快照 → 合并候选 → 目标预检 → --yes 才签名提交。

enum Change {
    Add { rule: Rule, at: Option<u32> },
    Remove { selector: String },
    Rollback,
}

struct QuickEdit {
    node: String,
    change: Change,
    commit: CommitArgs,
}

struct Failure {
    exit: i32,
    kind: &'static str,
    message: String,
}

impl Failure {
    fn new(exit: i32, kind: &'static str, message: impl Into<String>) -> Self {
        Self { exit, kind, message: message.into() }
    }

    fn input(message: impl Into<String>) -> Self {
        Self::new(EXIT_INVALID_INPUT, "invalid_input", message)
    }

    fn stale(node: &str, read: u64, now: Option<u64>) -> Self {
        let now = now.map(|n| format!("，现在是 {n}")).unwrap_or_default();
        Self::new(
            EXIT_INVALID_STATE,
            "stale_revision",
            format!(
                "{node} 的配置在你读取（版本 {read}）之后被改过{now}，什么都没有提交。请重新运行这条命令，看过新的差异后再提交"
            ),
        )
    }
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        Self::input(e.message)
    }
}

impl QuickEdit {
    fn from_rule(cmd: &RuleCmd) -> Result<Self, Failure> {
        match cmd {
            RuleCmd::Ls { .. } => Err(Failure::input("rule ls 不是修改")),
            RuleCmd::Add { node, domain, domain_exact, cidr, reject, direct: _, via, adaptive, socks5, policy, at, commit } => {
                let matcher = match (domain, domain_exact, cidr) {
                    (Some(d), _, _) => Matcher::parse_domain(d),
                    (None, Some(d), _) => Matcher::parse_domain_exact(d),
                    (None, None, Some(c)) => Matcher::parse_cidr(c),
                    (None, None, None) => Err("需要 --domain、--domain-exact 或 --cidr".to_string()),
                }
                .map_err(Failure::input)?;
                if via.len() > 1 && !*adaptive {
                    return Err(Failure::input("多个 --via 只能和 --adaptive 一起用"));
                }
                let outbound = match (via.first(), socks5, policy) {
                    (Some(_), _, _) if *adaptive => Outbound::Adaptive(via.clone()),
                    (Some(device), _, _) => Outbound::Exit(device.clone()),
                    (None, Some(upstream), _) => Outbound::Socks5(upstream.clone()),
                    (None, None, Some(name)) => Outbound::Policy(name.clone()),
                    (None, None, None) if *reject => Outbound::Reject,
                    (None, None, None) => Outbound::Direct,
                };
                Ok(Self { node: node.clone(), change: Change::Add { rule: Rule { matcher, outbound }, at: *at }, commit: *commit })
            }
            RuleCmd::Rm { node, rule, commit } => {
                Ok(Self { node: node.clone(), change: Change::Remove { selector: rule.clone() }, commit: *commit })
            }
        }
    }
}

/// 一行差异：`+`/`-`，规则在它所在那一版里的序号（从 1 开始）。
#[derive(Clone, Debug, PartialEq, Eq)]
struct DiffLine {
    added: bool,
    index: usize,
    rule: Rule,
}

/// 按最长公共子序列求路由规则的差异（规则表最多 512 条）。
fn diff_routes(old: &[Rule], new: &[Rule]) -> Vec<DiffLine> {
    let (n, m) = (old.len(), new.len());
    let mut lcs = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i][j] = if old[i] == new[j] { lcs[i + 1][j + 1] + 1 } else { lcs[i + 1][j].max(lcs[i][j + 1]) };
        }
    }
    let (mut i, mut j, mut out) = (0, 0, Vec::new());
    while i < n || j < m {
        if i < n && j < m && old[i] == new[j] {
            i += 1;
            j += 1;
        } else if j < m && (i == n || lcs[i][j + 1] >= lcs[i + 1][j]) {
            out.push(DiffLine { added: true, index: j + 1, rule: new[j].clone() });
            j += 1;
        } else {
            out.push(DiffLine { added: false, index: i + 1, rule: old[i].clone() });
            i += 1;
        }
    }
    out
}

/// `rule rm` 的序号或匹配 → 0 起的位置。匹配写法与 `rule ls` 显示的相同（不区分大小写，忽略末尾的点）。
fn select_rule(rules: &[Rule], selector: &str) -> Result<usize, Failure> {
    let listing = || {
        if rules.is_empty() {
            "目标上没有路由规则".to_string()
        } else {
            let items: Vec<String> = rules.iter().enumerate().map(|(i, r)| format!("{} {}", i + 1, r.matcher)).collect();
            format!("现有规则：{}", items.join("，"))
        }
    };
    let selector = selector.trim();
    if !selector.is_empty() && selector.bytes().all(|b| b.is_ascii_digit()) {
        return match selector.parse::<usize>() {
            Ok(i) if (1..=rules.len()).contains(&i) => Ok(i - 1),
            _ => Err(Failure::new(EXIT_INVALID_INPUT, "rule_not_found", format!("没有第 {selector} 条规则。{}", listing()))),
        };
    }
    let wanted = selector.trim_end_matches('.').to_ascii_lowercase();
    let hits: Vec<usize> = rules.iter().enumerate().filter(|(_, r)| r.matcher.to_string() == wanted).map(|(i, _)| i).collect();
    match hits.as_slice() {
        [one] => Ok(*one),
        [] => Err(Failure::new(EXIT_INVALID_INPUT, "rule_not_found", format!("没有匹配 {selector} 的规则。{}", listing()))),
        many => {
            let idx: Vec<String> = many.iter().map(|i| (i + 1).to_string()).collect();
            Err(Failure::new(
                EXIT_INVALID_INPUT,
                "rule_ambiguous",
                format!("有 {} 条规则匹配 {selector}（第 {} 条），请用序号指定要删的那条", many.len(), idx.join("、")),
            ))
        }
    }
}

async fn ask<C: Ctl>(ctl: &C, request: CtlRequest) -> Result<CtlResponse, Failure> {
    match call(ctl, request).await {
        Ok(CtlResponse::Error(e)) => {
            let (exit, kind) = crate::exit_for(e.code);
            Err(Failure::new(exit, kind, e.message))
        }
        Ok(response) => Ok(response),
        Err(e) => Err(Failure::new(EXIT_DAEMON_UNREACHABLE, "daemon_unreachable", e.to_string())),
    }
}

async fn read_policy<C: Ctl>(ctl: &C, node: &str, previous: bool) -> Result<PolicySnapshot, Failure> {
    let request = CtlRequest::ManagedNode { node: management::managed_node(node.to_string())?, request: ManagedRequest::GetPolicy { previous } };
    match ask(ctl, request).await? {
        CtlResponse::Managed(ManagedResponse::Policy(snapshot)) => Ok(snapshot),
        _ => Err(Failure::new(EXIT_INTERNAL, "unsupported_response", "目标没有返回策略快照")),
    }
}

fn rule_json(index: usize, rule: &Rule) -> Value {
    crate::outbound_json(&rule.outbound, json!({ "index": index, "match": rule.matcher.to_string(), "action": rule.outbound.to_string() }))
}

fn fail_with<K: Sink>(sink: &mut K, f: Failure) -> i32 {
    fail(sink, f.exit, f.kind, &f.message)
}

fn emit<K: Sink>(sink: &mut K, json_output: bool, value: Value, text: String) {
    if json_output {
        let mut value = value;
        value["schema"] = json!(crate::JSON_SCHEMA);
        sink.out(crate::doc(value).as_bytes());
    } else {
        sink.out(text.as_bytes());
    }
}

async fn rule_ls<C: Ctl, K: Sink>(node: &str, json_output: bool, ctl: &C, sink: &mut K) -> i32 {
    let snapshot = match read_policy(ctl, node, false).await {
        Ok(s) => s,
        Err(f) => return fail_with(sink, f),
    };
    let routes = &snapshot.config.routes;
    let mut text = format!("{node} 当前生效版本 {}\n", snapshot.active_revision);
    if routes.is_empty() {
        text.push_str("  没有路由规则（.internal 的名字去网络里的服务，其余按默认出站）\n");
    }
    for (i, r) in routes.iter().enumerate() {
        text.push_str(&format!("{:>3}  {:<32} {}\n", i + 1, r.matcher.to_string(), r.outbound));
    }
    let c = &snapshot.config;
    let apps = c.app_routes.as_ref().map(|a| a.len());
    if !c.dns_rules.is_empty() || !c.exit_policies.is_empty() || apps.is_some_and(|n| n > 0) {
        text.push_str(&format!(
            "另有 DNS 规则 {} 条、出口策略 {} 个、按应用分流 {} 条（快捷命令不改它们；完整内容见 nexus manage policy {node}）\n",
            c.dns_rules.len(),
            c.exit_policies.len(),
            apps.unwrap_or(0)
        ));
    }
    let rules: Vec<Value> = routes.iter().enumerate().map(|(i, r)| rule_json(i + 1, r)).collect();
    let value = json!({
        "target": node,
        "active_revision": snapshot.active_revision,
        "rules": rules,
        "dns_rules": c.dns_rules.len(),
        "exit_policies": c.exit_policies.len(),
        "app_routes": apps,
    });
    emit(sink, json_output, value, text);
    0
}

fn activation_text(preview: &PolicyPreview) -> String {
    let mut s = match preview.activation {
        Activation::HotUpdate => "热更新，不需要重建 VPN".to_string(),
        Activation::VpnRebuild => "需要目标本机确认后重建 VPN（期间连接可能中断）".to_string(),
    };
    if preview.closes_disallowed_flows {
        s.push_str("；生效时会断开违反新规则的已有连接");
    }
    s
}

async fn quick_edit<C: Ctl, K: Sink>(edit: Result<QuickEdit, Failure>, json_output: bool, ctl: &C, sink: &mut K) -> i32 {
    match quick_edit_inner(edit, json_output, ctl, sink).await {
        Ok(code) => code,
        Err(f) => fail_with(sink, f),
    }
}

async fn quick_edit_inner<C: Ctl, K: Sink>(
    edit: Result<QuickEdit, Failure>,
    json_output: bool,
    ctl: &C,
    sink: &mut K,
) -> Result<i32, Failure> {
    let QuickEdit { node, change, commit } = edit?;
    management::managed_node(node.clone())?;
    let snapshot = match read_policy(ctl, &node, false).await {
        Ok(s) => s,
        Err(f) => return Err(with_grant_hint(ctl, &node, f).await),
    };
    let base = snapshot.active_revision;
    if let Some(expected) = commit.expect_revision {
        if expected != base {
            return Err(Failure::stale(&node, expected, Some(base)));
        }
    }
    let mut candidate = snapshot.config.clone();
    let mut warnings = Vec::new();
    match &change {
        Change::Add { rule, at } => {
            // 重试或重复运行：已有完全相同的规则时什么都不改。
            if let Some(i) = candidate.routes.iter().position(|r| r == rule) {
                let text = format!("{node} 已有相同的规则（第 {} 条），没有改动（当前版本 {base}）\n", i + 1);
                let value = json!({ "target": node, "base_revision": base, "changes": [], "committed": false, "existing": i + 1 });
                emit(sink, json_output, value, text);
                return Ok(0);
            }
            let len = candidate.routes.len();
            let position = match at {
                None => len,
                Some(n) if (1..=len as u32 + 1).contains(n) => *n as usize - 1,
                Some(n) => {
                    return Err(Failure::input(format!("--at {n} 超出范围：目标现有 {len} 条规则，可以是 1 到 {}", len + 1)));
                }
            };
            candidate.routes.insert(position, rule.clone());
            for issue in audit_rules(&candidate.routes).issues {
                if issue.rule_index == position + 1 {
                    let hint = match issue.shadowed_by {
                        Some(k) if matches!(issue.kind, AuditKind::Duplicate | AuditKind::Shadowed) => {
                            format!("{}；新规则不会生效，可加 --at {k} 放到它前面，或先删掉第 {k} 条", issue.message)
                        }
                        _ => issue.message,
                    };
                    warnings.push(hint);
                } else if issue.shadowed_by == Some(position + 1) {
                    warnings.push(format!("{}（新规则插在前面后，后面这条不再生效）", issue.message));
                }
            }
        }
        Change::Remove { selector } => {
            let index = select_rule(&candidate.routes, selector)?;
            candidate.routes.remove(index);
        }
        Change::Rollback => {
            let previous = match read_policy(ctl, &node, true).await {
                Ok(p) => p,
                Err(f) if f.kind == "not_found" => {
                    return Err(Failure::new(EXIT_NOT_FOUND, "not_found", format!("{node} 没有可回滚的上一版策略")));
                }
                Err(f) => return Err(f),
            };
            candidate = previous.config;
            let other = [
                (snapshot.config.dns_rules != candidate.dns_rules, "DNS 规则"),
                (snapshot.config.exit_policies != candidate.exit_policies, "出口策略"),
                (snapshot.config.app_routes != candidate.app_routes, "按应用分流"),
            ];
            for (changed, what) in other {
                if changed {
                    warnings.push(format!("{what}也会恢复成上一版（用 nexus manage policy {node} --previous 查看完整内容）"));
                }
            }
            if candidate == snapshot.config {
                let text = format!("{node} 的上一版策略与当前版本 {base} 内容相同，没有要回滚的内容\n");
                emit(sink, json_output, json!({ "target": node, "base_revision": base, "changes": [], "committed": false }), text);
                return Ok(0);
            }
        }
    }
    let diff = diff_routes(&snapshot.config.routes, &candidate.routes);

    // 目标预检：检查版本、出口引用、接管范围。
    let request = CtlRequest::ManagedNode {
        node: management::managed_node(node.clone())?,
        request: ManagedRequest::PreviewPolicy { expected_revision: base, candidate: candidate.clone() },
    };
    let preview = match ask(ctl, request).await {
        Ok(CtlResponse::Managed(ManagedResponse::Preview(preview))) => preview,
        Ok(_) => return Err(Failure::new(EXIT_INTERNAL, "unsupported_response", "目标没有返回预检结果")),
        Err(f) => {
            let mut f = stale_or(ctl, &node, base, f).await;
            if f.kind != "stale_revision" {
                f.message = format!("{node} 预检没通过，什么都没提交：{}", f.message);
            }
            return Err(with_grant_hint(ctl, &node, f).await);
        }
    };
    // 目标的警告可能与本机的遮蔽审计重复：只留一份。
    for w in &preview.warnings {
        if !warnings.iter().any(|mine| mine.starts_with(w.as_str())) {
            warnings.push(w.clone());
        }
    }

    let changes: Vec<Value> = diff
        .iter()
        .map(|d| {
            let mut v = rule_json(d.index, &d.rule);
            v["op"] = json!(if d.added { "add" } else { "remove" });
            v
        })
        .collect();
    let mut text = format!("目标 {node} · 基础版本 {base}\n变更（路由规则）：\n");
    for d in &diff {
        let sign = if d.added { '+' } else { '-' };
        text.push_str(&format!("  {sign}{:>3}  {:<32} {}\n", d.index, d.rule.matcher.to_string(), d.rule.outbound));
    }
    text.push_str(&format!("预检：{}\n", activation_text(&preview)));
    for w in &warnings {
        text.push_str(&format!("警告：{w}\n"));
    }
    let mut value = json!({
        "target": node,
        "base_revision": base,
        "changes": changes,
        "activation": preview.activation,
        "closes_disallowed_flows": preview.closes_disallowed_flows,
        "warnings": warnings,
        "committed": false,
    });
    if !commit.yes {
        let next = format!("加上 --yes --expect-revision {base} 重新运行这条命令");
        text.push_str(&format!("未提交。确认无误后{next}\n"));
        value["next"] = json!(next);
        emit(sink, json_output, value, text);
        return Ok(0);
    }

    let request = management::policy_apply(node.clone(), candidate, preview, None, false)?;
    let operation = match ask(ctl, request).await {
        Ok(CtlResponse::Managed(ManagedResponse::Operation(operation))) => operation,
        Ok(_) => return Err(Failure::new(EXIT_INTERNAL, "unsupported_response", "目标没有返回发布结果")),
        Err(f) => return Err(with_grant_hint(ctl, &node, stale_or(ctl, &node, base, f).await).await),
    };
    let id: String = operation.operation_id.iter().map(|b| format!("{b:02x}")).collect();
    value["operation"] = json!({
        "operation_id": id,
        "status": operation.status,
        "active_revision": operation.active_revision,
        "error": operation.error,
    });
    match operation.status {
        PolicyOperationStatus::Applied => {
            value["committed"] = json!(true);
            text.push_str(&format!("已生效：{node} 现在是版本 {}（操作 {id}）\n", operation.active_revision));
            if matches!(change, Change::Rollback) {
                text.push_str("回滚本身也是一个新版本：再运行一次 rollback 会撤销这次回滚\n");
            } else {
                text.push_str(&format!("要撤销这次改动：nexus manage rollback {node}\n"));
            }
        }
        PolicyOperationStatus::AwaitingLocalConfirmation => {
            value["committed"] = json!(true);
            text.push_str(&format!(
                "已送达，等待 {node} 本机确认（扩大 VPN 接管范围）：在 {node} 上用 nexus manage pending 查看、nexus manage confirm 批准或拒绝；\
                 Android 会收到“需要你确认”的通知。之后用 nexus manage operation {node} {id} 查看结果\n"
            ));
        }
        PolicyOperationStatus::Queued => {
            value["committed"] = json!(true);
            text.push_str(&format!("已排队，{node} 上线后补发（操作 {id}）\n"));
        }
        PolicyOperationStatus::Rejected => {
            let message = operation.error.as_ref().map(|e| e.message.clone()).unwrap_or_default();
            let now = read_policy(ctl, &node, false).await.ok().map(|s| s.active_revision);
            if now.is_some_and(|n| n != base) {
                return Err(Failure::stale(&node, base, now));
            }
            emit(sink, json_output, value, text);
            return Err(Failure::new(EXIT_INVALID_STATE, "rejected", format!("{node} 拒绝应用：{message}")));
        }
    }
    emit(sink, json_output, value, text);
    Ok(0)
}

/// 目标拒绝（没有授权）时说明要在哪台设备上授权什么。
async fn with_grant_hint<C: Ctl>(ctl: &C, node: &str, mut failure: Failure) -> Failure {
    if failure.kind != "denied" {
        return failure;
    }
    let me = match call(ctl, CtlRequest::Status).await {
        Ok(CtlResponse::Status(report)) => report.name,
        _ => "<这台设备的名字>".to_string(),
    };
    failure.message = format!(
        "{node} 拒绝了（{}）。要让这台设备读取和修改 {node} 的规则，请在 {node} 上运行：nexus manage grant {me} --scope read-policy --scope write-policy",
        failure.message
    );
    failure
}

/// 预检或提交失败时，目标版本若已变化就说成“读取后被改过”，否则原样报告。
async fn stale_or<C: Ctl>(ctl: &C, node: &str, base: u64, failure: Failure) -> Failure {
    if failure.exit != EXIT_INVALID_STATE {
        return failure;
    }
    match read_policy(ctl, node, false).await {
        Ok(now) if now.active_revision != base => Failure::stale(node, base, Some(now.active_revision)),
        _ => failure,
    }
}

// R153：本机当前生效的策略版本与管理来源。
fn source_text(source: &PolicySource) -> String {
    match source {
        PolicySource::Default => "默认（从未修改或下发过）".to_string(),
        PolicySource::Local => "本机修改".to_string(),
        PolicySource::Remote { publisher, name, .. } => match name {
            Some(name) => format!("管理设备 {name} 远程发布"),
            None => format!("管理设备 {} 远程发布", publisher),
        },
    }
}

async fn status_text<C: Ctl, K: Sink>(ctl: &C, sink: &mut K) -> i32 {
    let status = match ask(ctl, CtlRequest::ManagedPolicyStatus).await {
        Ok(CtlResponse::ManagedPolicyStatus(s)) => s,
        Ok(_) => return fail(sink, EXIT_INTERNAL, "unsupported_response", "本机常驻程序没有返回策略状态"),
        Err(f) => return fail_with(sink, f),
    };
    let mut text = format!("联网策略：版本 {} · {}\n", status.active_revision, source_text(&status.source));
    if let PolicySource::Remote { operation_id, .. } = &status.source {
        let id: String = operation_id.iter().map(|b| format!("{b:02x}")).collect();
        text.push_str(&format!("  操作 {id}\n"));
    }
    match &status.pending {
        Some(p) if !p.confirmed => text.push_str(&format!(
            "待你确认：{} 请求扩大 VPN 接管范围（基础版本 {}）。nexus manage pending 查看，nexus manage confirm {} {} approve|reject 处理\n",
            p.publication.publisher,
            p.publication.preview.expected_revision,
            p.publication.publisher,
            p.publication.operation_id.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        )),
        Some(_) => text.push_str("已批准的 VPN 接管变更正在生效\n"),
        None => text.push_str("没有等待本机确认的变更\n"),
    }
    sink.out(text.as_bytes());
    0
}

// R154：启动参数视图的文本输出。
fn param_label(key: &str) -> &str {
    match key {
        "name" => "名字",
        "local_only" => "只用本机回环",
        "relay" => "中继",
        "relay_only" => "只经中继",
        "discovery" => "地址发现",
        "rendezvous" => "碰头服务",
        "serve_relay" => "成员中继",
        "gateway" => "LAN Gateway",
        "proxy" => "统一入口",
        "tun" => "完整节点网卡",
        "tun_net" => "完整节点网段",
        "anchor" => "锚点",
        "host_group" => "同机标签",
        "agent_socket" => "agent 入口",
        "managed_services" => "受管服务",
        "acme_contact" => "证书联系邮箱",
        "tls_cert" => "自备证书",
        "scheduling" => "流量调度",
        other => other,
    }
}

fn param_value(value: &str) -> &str {
    match value {
        "off" => "关闭",
        "true" => "是",
        "false" => "否",
        "default" => "默认",
        "disabled" => "关闭",
        "set" => "已设置（不显示）",
        other => other,
    }
}

fn display_width(s: &str) -> usize {
    s.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum()
}

fn uptime(ms: u64) -> String {
    let minutes = ms / 60_000;
    match minutes {
        0 => "不到 1 分钟".to_string(),
        m if m < 60 => format!("{m} 分钟"),
        m if m < 48 * 60 => format!("{} 小时 {} 分钟", m / 60, m % 60),
        m => format!("{} 天", m / (24 * 60)),
    }
}

fn supervisor_label(s: &str) -> String {
    match s {
        "none" => "无（不受系统服务管理，见 nexus daemon install）".to_string(),
        other => other.to_string(),
    }
}

/// `nexus manage hits <device>` 文本输出（R190）。
async fn hits_text<C: Ctl, K: Sink>(node: &str, cmd: &ManageCmd, ctl: &C, sink: &mut K) -> i32 {
    let request = match cmd.request() {
        Ok(r) => r,
        Err(e) => return fail(sink, EXIT_INVALID_INPUT, e.code, &e.message),
    };
    let hits = match ask(ctl, request).await {
        Ok(CtlResponse::Managed(ManagedResponse::SubscriptionHits(hits))) => hits,
        Ok(_) => return fail(sink, EXIT_INTERNAL, "unsupported_response", "目标没有返回订阅命中数据"),
        Err(f) => return fail_with(sink, f),
    };
    let engine = if hits.engine_running {
        "运行中"
    } else if hits.engine_enabled {
        "已启用但未运行"
    } else {
        "未启用"
    };
    let ratio = |n: u64| if hits.total == 0 { 0.0 } else { n as f64 / hits.total as f64 * 100.0 };
    let mut text = format!(
        "{node} 的订阅命中（采样）：引擎{engine}，记录{}；总决策 {} 条，直连 {}（{:.1}%）、代理 {}（{:.1}%）、拒绝 {}（{:.1}%）；流量 ↑{} ↓{}\n",
        if hits.recording { "开" } else { "关" },
        hits.total,
        hits.direct,
        ratio(hits.direct),
        hits.proxy,
        ratio(hits.proxy),
        hits.reject,
        ratio(hits.reject),
        hits.upload,
        hits.download,
    );
    if !hits.rules.is_empty() {
        text.push_str("规则 Top：\n");
        for r in hits.rules.iter().take(10) {
            let rule = if r.payload.is_empty() { r.rule_type.clone() } else { format!("{},{}", r.rule_type, r.payload) };
            text.push_str(&format!("  {rule} ×{}（↑{} ↓{}）\n", r.count, r.upload, r.download));
        }
    }
    if !hits.hosts.is_empty() {
        text.push_str("域名 Top：\n");
        for h in hits.hosts.iter().take(10) {
            text.push_str(&format!("  {} ×{}（↑{} ↓{}）\n", h.name, h.count, h.upload, h.download));
        }
    }
    if !hits.recent.is_empty() {
        text.push_str(&format!("最近 {} 条决策：\n", hits.recent.len()));
        for d in &hits.recent {
            let rule = if d.rule_payload.is_empty() {
                d.rule_type.clone()
            } else {
                format!("{},{}", d.rule_type, d.rule_payload)
            };
            text.push_str(&format!(
                "  {} {}:{} [{}] {} → {}（↑{} ↓{}{}）\n",
                crate::local_time(d.at_ms),
                d.host,
                d.port,
                d.network,
                rule,
                if d.chain.is_empty() { "未知".to_string() } else { d.chain.join(" → ") },
                d.upload,
                d.download,
                if d.closed { "" } else { "，进行中" },
            ));
        }
    }
    sink.out(text.as_bytes());
    0
}

async fn runtime_text<C: Ctl, K: Sink>(node: &str, cmd: &ManageCmd, ctl: &C, sink: &mut K) -> i32 {
    let request = match cmd.request() {
        Ok(r) => r,
        Err(e) => return fail(sink, EXIT_INVALID_INPUT, e.code, &e.message),
    };
    let (observed_at, launch, unavailable) = match ask(ctl, request).await {
        Ok(CtlResponse::Managed(ManagedResponse::State(ManagedState::Runtime { observed_at, launch, unavailable }))) => {
            (observed_at, launch, unavailable)
        }
        Ok(_) => return fail(sink, EXIT_INTERNAL, "unsupported_response", "目标没有返回启动参数"),
        Err(f) => return fail_with(sink, f),
    };
    let mut text = String::new();
    match launch {
        None => text.push_str(&format!(
            "{node} 没有启动参数可看：{}\n",
            unavailable.unwrap_or_else(|| "目标没有说明原因".into())
        )),
        Some(l) => {
            text.push_str(&format!(
                "{node} 的常驻程序：版本 {} · 守护方式 {} · 已运行 {}\n启动参数（敏感值已脱敏）：\n",
                l.version,
                supervisor_label(&l.supervisor),
                uptime(observed_at.0.saturating_sub(l.started_at.0)),
            ));
            for p in &l.params {
                let label = param_label(&p.key);
                let pad = 16usize.saturating_sub(display_width(label));
                text.push_str(&format!("  {label}{} {}\n", " ".repeat(pad), param_value(&p.value)));
            }
            if l.pending_restart.is_empty() {
                text.push_str("待重启生效：无\n");
            }
            for p in &l.pending_restart {
                text.push_str(&format!("待重启生效：{}\n", p.detail));
                if let Some(step) = &p.next_step {
                    text.push_str(&format!("  下一步（在 {node} 上）：{step}\n"));
                }
            }
            text.push_str("这些参数只能在目标本机修改（例如 nexus daemon install … <新参数>），不随策略下发。\n");
        }
    }
    sink.out(text.as_bytes());
    0
}

/// `nexus manage state --view proxy` 的纯文本渲染（R271/F22③），便于单测固定输出。
fn proxy_state_text(
    node: &str,
    proxy: Option<&ProxyEngineObservation>,
    unavailable: Option<&str>,
) -> String {
    let Some(p) = proxy else {
        return format!(
            "{node} 没有代理引擎状态可看：{}\n",
            unavailable.unwrap_or("目标没有说明原因")
        );
    };
    let engine = if p.running {
        "运行中"
    } else if p.enabled {
        "已启用但未运行"
    } else {
        "未启用"
    };
    let mut text = format!("{node} 的代理引擎：{engine}（落盘状态 {}）\n", p.state);

    match p.mode.as_deref() {
        Some(mode) => {
            let label = match mode {
                "rule" => "rule（按规则分流）",
                "global" => "global（全部走选中节点）",
                "direct" => "direct（全部直连）",
                other => other,
            };
            text.push_str(&format!("生效模式：{label}；规则 {} 条\n", p.rule_count));
            if mode == "rule" && !p.has_rules {
                text.push_str(
                    "  注意：订阅没有 rules 段，rule 模式下可能没有任何流量被匹配（应回退 global 或补规则）。\n",
                );
            }
        }
        None => text.push_str("生效模式：未知（旧订阅缓存未记录模式，重新导入订阅后可见）\n"),
    }

    let subscription = p.subscription_name.as_deref().filter(|name| !name.is_empty()).unwrap_or("无");
    text.push_str(&format!("订阅：{subscription}\n"));

    if p.selections.is_empty() {
        let reason = if p.running {
            "本地控制面超时或未返回策略组"
        } else {
            "引擎未运行"
        };
        text.push_str(&format!("选中节点：暂不可读（{reason}；来源 {}）\n", p.selections_source));
    } else {
        text.push_str("选中节点：\n");
        for selection in &p.selections {
            let kind = if selection.kind.is_empty() {
                String::new()
            } else {
                format!(" [{}]", selection.kind)
            };
            text.push_str(&format!("  {} → {}{kind}\n", selection.group, selection.node));
        }
    }

    if p.restart_count > 0 {
        text.push_str(&format!("重启次数：{}\n", p.restart_count));
    }
    if let Some(started_at_ms) = p.started_at_ms {
        text.push_str(&format!("本次启动：{}\n", crate::local_time(started_at_ms)));
    }
    if let Some(updated_at_ms) = p.updated_at_ms {
        text.push_str(&format!("订阅更新：{}\n", crate::local_time(updated_at_ms)));
    }
    if let Some(error) = p.last_error.as_deref().filter(|e| !e.is_empty()) {
        text.push_str(&format!("最近错误：{error}\n"));
    }
    text
}

/// `nexus manage state --view proxy` 远程请求与输出（R271/F22③）。
async fn proxy_text<C: Ctl, K: Sink>(node: &str, cmd: &ManageCmd, ctl: &C, sink: &mut K) -> i32 {
    let request = match cmd.request() {
        Ok(r) => r,
        Err(e) => return fail(sink, EXIT_INVALID_INPUT, e.code, &e.message),
    };
    let (proxy, unavailable) = match ask(ctl, request).await {
        Ok(CtlResponse::Managed(ManagedResponse::State(ManagedState::Proxy {
            proxy,
            unavailable,
            ..
        }))) => (proxy, unavailable),
        Ok(_) => {
            return fail(
                sink,
                EXIT_INTERNAL,
                "unsupported_response",
                "目标没有返回代理引擎状态（目标版本可能较旧，需升级到支持 proxy 视图的版本）",
            )
        }
        Err(f) => return fail_with(sink, f),
    };
    sink.out(proxy_state_text(node, proxy.as_ref(), unavailable.as_deref()).as_bytes());
    0
}

#[cfg(test)]
mod tests {
    // covers: R124, R125
    use super::*;

    #[test]
    fn cli_splits_target_and_scopes() {
        let cmd = ManageCmd::Grant { node: "phone".into(), scope: vec![Scope::ReadState, Scope::WritePolicy] };
        assert!(matches!(cmd.request().unwrap(), CtlRequest::ManagedGrantSet { node, scopes }
            if node == "phone" && scopes.len() == 2));
        let cmd = ManageCmd::Capabilities { node: ".".into() };
        assert!(matches!(cmd.request().unwrap(), CtlRequest::ManagedNode { node, request: ManagedRequest::GetCapabilities }
            if node == "."));
        // covers: R190
        let cmd = ManageCmd::Hits { node: "phone".into(), limit: 20 };
        assert!(matches!(cmd.request().unwrap(), CtlRequest::ManagedNode { node, request: ManagedRequest::GetSubscriptionHits { limit: 20 } }
            if node == "phone"));
        assert_eq!(management::event_cursor("23:99").unwrap().sequence, 99);
        assert!(management::event_cursor("23:99:2").is_err());
    }

    fn rule(m: &str, o: Outbound) -> Rule {
        Rule { matcher: Matcher::parse_domain(m).unwrap(), outbound: o }
    }

    // covers: R152
    #[test]
    fn route_diff_lists_only_changed_rules() {
        let a = rule("a.example", Outbound::Reject);
        let b = rule("b.example", Outbound::Direct);
        let c = rule("c.example", Outbound::Exit("jp".into()));
        let d = diff_routes(&[a.clone(), b.clone()], &[a.clone(), c.clone(), b.clone()]);
        assert_eq!(d, vec![DiffLine { added: true, index: 2, rule: c.clone() }]);
        let d = diff_routes(&[a.clone(), b.clone(), c.clone()], &[a.clone(), c.clone()]);
        assert_eq!(d, vec![DiffLine { added: false, index: 2, rule: b.clone() }]);
        assert!(diff_routes(std::slice::from_ref(&a), std::slice::from_ref(&a)).is_empty());
    }

    // covers: R152
    #[test]
    fn removal_selects_by_index_or_unique_match() {
        let rules = vec![
            rule("a.example", Outbound::Reject),
            Rule { matcher: Matcher::parse_domain_exact("a.example").unwrap(), outbound: Outbound::Direct },
            rule("b.example", Outbound::Direct),
            rule("b.example", Outbound::Reject),
        ];
        assert_eq!(select_rule(&rules, "2").ok(), Some(1));
        assert_eq!(select_rule(&rules, "A.Example.").ok(), Some(0));
        assert_eq!(select_rule(&rules, "exact:a.example").ok(), Some(1));
        assert_eq!(select_rule(&rules, "9").err().map(|f| f.kind), Some("rule_not_found"));
        assert_eq!(select_rule(&rules, "0").err().map(|f| f.kind), Some("rule_not_found"));
        assert_eq!(select_rule(&rules, "c.example").err().map(|f| f.kind), Some("rule_not_found"));
        let ambiguous = select_rule(&rules, "b.example").err().unwrap();
        assert_eq!(ambiguous.kind, "rule_ambiguous");
        assert!(ambiguous.message.contains("3、4"), "{}", ambiguous.message);
    }

    // covers: R271
    #[test]
    fn proxy_view_request_and_text_render_diagnostics() {
        let cmd = ManageCmd::State {
            node: "boxd-l1".into(),
            view: View::Proxy,
            limit: 50,
            cursor: None,
        };
        assert!(matches!(
            cmd.request().unwrap(),
            CtlRequest::ManagedNode {
                request: ManagedRequest::GetState { view: StateView::Proxy, .. },
                ..
            }
        ));

        let observation = ProxyEngineObservation {
            enabled: true,
            running: true,
            state: "running".into(),
            mode: Some("global".into()),
            has_rules: false,
            rule_count: 0,
            subscription_name: Some("demo-sub".into()),
            selections: vec![nexus_wire::management::ProxySelection {
                group: "GLOBAL".into(),
                node: "hk-01".into(),
                kind: "Selector".into(),
            }],
            selections_source: "controller".into(),
            restart_count: 2,
            started_at_ms: Some(1_797_000_000_000),
            updated_at_ms: None,
            last_error: Some("新订阅应用失败，保留旧配置运行".into()),
        };
        let text = proxy_state_text("boxd-l1", Some(&observation), None);
        assert!(text.contains("boxd-l1 的代理引擎：运行中"));
        assert!(text.contains("global"));
        assert!(text.contains("规则 0 条"));
        assert!(text.contains("demo-sub"));
        assert!(text.contains("GLOBAL → hk-01 [Selector]"));
        assert!(text.contains("重启次数：2"));
        assert!(text.contains("新订阅应用失败"));

        // rule 模式但无 rules 段时必须显式提示 F22① 的丢流量风险。
        let broken = ProxyEngineObservation {
            enabled: true,
            running: true,
            state: "running".into(),
            mode: Some("rule".into()),
            has_rules: false,
            rule_count: 0,
            selections_source: "controller".into(),
            ..Default::default()
        };
        let warn = proxy_state_text("phone", Some(&broken), None);
        assert!(warn.contains("没有 rules 段"));

        // 引擎停止时选中节点不可读，但不报错。
        let stopped = ProxyEngineObservation {
            enabled: false,
            running: false,
            state: "stopped".into(),
            selections_source: "unavailable".into(),
            ..Default::default()
        };
        let stopped_text = proxy_state_text("phone", Some(&stopped), None);
        assert!(stopped_text.contains("未启用"));
        assert!(stopped_text.contains("选中节点：暂不可读"));

        // 未注入提供者（如 Android 应用内运行时）显示不可用原因。
        let unavailable = proxy_state_text("phone", None, Some("Android 应用内运行时不读取状态文件"));
        assert!(unavailable.contains("没有代理引擎状态可看"));
        assert!(unavailable.contains("Android"));
    }
}
