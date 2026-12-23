//! `nexus policy validate` 与策略 JSON 错误指路（R264 / 现场问题 F13①②）。
//!
//! 远程管理策略 JSON（`nexus manage preview/apply` 的候选文件）里，枚举变体按 serde
//! 默认的外部标签编码且区分大小写：匹配条件写成 `{"Domain":"example.com"}`，出口写成
//! `{"Exit":"home"}`（无参数动作直接写字符串 `"Direct"`/`"Reject"`）。写错时以前只能看到
//! serde 的 "unknown variant"，或者干脆被静默忽略。
//!
//! 本模块提供两件事：
//! - ① 错误指路：`nexus manage preview/apply` 与 `validate` 在 JSON 结构错误时附带修正
//!   建议（例如 `routes[0].matcher 的 "domain" 应为 "Domain"`）；
//! - ② `nexus policy validate <文件|->`：不连节点本地校验策略 JSON，输出摘要或带提示的
//!   错误。`validate` 比 `preview/apply` 更严格：会拒绝无法识别的字段（serde 默认忽略未知
//!   字段），避免拼错字段名后配置静默失效。

use crate::{Sink, EXIT_INVALID_INPUT, JSON_SCHEMA};
use nexus_net_core::dns_policy::DnsRule;
use nexus_net_core::policy::PolicyConstraint;
use nexus_net_core::route::Rule;
use nexus_wire::management::{AppDomainRule, ManagedAppRule, PolicyConfig, MAX_POLICY_BYTES};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// 校验失败的细节：人看的说明 + 可操作的修正提示。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyError {
    pub message: String,
    pub hints: Vec<String>,
}

impl PolicyError {
    fn new(message: impl Into<String>) -> Self {
        Self { message: message.into(), hints: Vec::new() }
    }

    fn with_hints(message: impl Into<String>, hints: Vec<String>) -> Self {
        Self { message: message.into(), hints }
    }

    /// 把提示拼进一行说明（供只收一行 message 的调用方使用）。
    pub fn detail(&self) -> String {
        if self.hints.is_empty() {
            self.message.clone()
        } else {
            format!("{}；提示：{}", self.message, self.hints.join("；"))
        }
    }
}

/// 合法策略的规模摘要。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicySummary {
    pub routes: usize,
    pub dns_rules: usize,
    pub exit_policies: usize,
    pub app_routes: Option<usize>,
    pub app_domain_routes: usize,
}

impl PolicySummary {
    fn from_config(config: &PolicyConfig) -> Self {
        Self {
            routes: config.routes.len(),
            dns_rules: config.dns_rules.len(),
            exit_policies: config.exit_policies.len(),
            app_routes: config.app_routes.as_ref().map(Vec::len),
            app_domain_routes: config.app_domain_routes.len(),
        }
    }

    fn json(&self) -> Value {
        json!({
            "routes": self.routes,
            "dns_rules": self.dns_rules,
            "exit_policies": self.exit_policies,
            "app_routes": self.app_routes,
            "app_domain_routes": self.app_domain_routes,
        })
    }

    fn text(&self) -> String {
        let app = match self.app_routes {
            Some(n) => format!("{n} 条"),
            None => "null（沿用平台默认）".to_string(),
        };
        format!(
            "策略 JSON 有效：路由 {} 条、DNS 规则 {} 条、出口策略 {} 条、应用规则 {}、应用×域名规则 {} 条\n",
            self.routes, self.dns_rules, self.exit_policies, app, self.app_domain_routes
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    routes: Vec<Rule>,
    dns_rules: Vec<DnsRule>,
    exit_policies: BTreeMap<String, PolicyConstraint>,
    app_routes: Option<Vec<ManagedAppRule>>,
    #[serde(default)]
    app_domain_routes: Vec<AppDomainRule>,
}

/// 解析候选策略文件（与 `manage preview/apply` 同一条解析路径）。出错时附带修正提示。
pub(crate) fn parse_policy(raw: &str) -> Result<PolicyConfig, PolicyError> {
    if raw.len() > MAX_POLICY_BYTES {
        return Err(PolicyError::new("策略文件超过大小上限"));
    }
    match serde_json::from_str::<Config>(raw) {
        Ok(config) => Ok(PolicyConfig {
            routes: config.routes,
            dns_rules: config.dns_rules,
            exit_policies: config.exit_policies,
            app_routes: config.app_routes,
            app_domain_routes: config.app_domain_routes,
        }),
        Err(e) => {
            let report = serde_json::from_str::<Value>(raw).map(|value| walk_policy(&value)).unwrap_or_default();
            let mut hints = report.hints;
            for issue in report.unknown {
                if !hints.contains(&issue) {
                    hints.push(issue);
                }
            }
            Err(PolicyError::with_hints(format!("策略 JSON 格式有误（{e}）"), hints))
        }
    }
}

/// 本地校验策略 JSON：语法 + 结构 + 字段名。
pub fn validate_policy_json(raw: &str) -> Result<PolicySummary, PolicyError> {
    if raw.len() > MAX_POLICY_BYTES {
        return Err(PolicyError::new("策略文件超过大小上限"));
    }
    let value: Value = serde_json::from_str(raw).map_err(|e| PolicyError::new(format!("策略 JSON 语法有误（{e}）")))?;
    let config = parse_policy(raw)?;
    let report = walk_policy(&value);
    if !report.unknown.is_empty() {
        let mut hints = report.unknown.clone();
        for hint in report.hints {
            if !hints.contains(&hint) {
                hints.push(hint);
            }
        }
        return Err(PolicyError::with_hints(format!("策略 JSON 含 {} 处未识别的字段", report.unknown.len()), hints));
    }
    Ok(PolicySummary::from_config(&config))
}

/// 校验一段策略 JSON 文本并输出结果。返回进程退出码。
pub fn run_raw<K: Sink>(raw: &str, json_mode: bool, sink: &mut K) -> i32 {
    match validate_policy_json(raw) {
        Ok(summary) => {
            let rendered = if json_mode {
                format!("{}\n", json!({ "schema": JSON_SCHEMA, "valid": true, "summary": summary.json() }))
            } else {
                summary.text()
            };
            sink.out(rendered.as_bytes());
            0
        }
        Err(err) => {
            if json_mode {
                let line = json!({
                    "schema": JSON_SCHEMA,
                    "valid": false,
                    "error": "invalid_input",
                    "message": err.message,
                    "hints": err.hints,
                });
                sink.out(format!("{line}\n").as_bytes());
            } else {
                sink.err(format!("错误：{}\n", err.message).as_bytes());
                for hint in &err.hints {
                    sink.err(format!("提示：{hint}\n").as_bytes());
                }
            }
            EXIT_INVALID_INPUT
        }
    }
}

/// `nexus policy validate <文件|->` 入口。
pub fn run_file<K: Sink>(file: &str, json_mode: bool, sink: &mut K) -> i32 {
    let raw = if file == "-" {
        let mut buf = String::new();
        match std::io::Read::read_to_string(&mut std::io::stdin(), &mut buf) {
            Ok(_) => buf,
            Err(e) => return read_failure(file, &e, json_mode, sink),
        }
    } else {
        match std::fs::read_to_string(file) {
            Ok(raw) => raw,
            Err(e) => return read_failure(file, &e, json_mode, sink),
        }
    };
    run_raw(&raw, json_mode, sink)
}

fn read_failure<K: Sink>(file: &str, err: &std::io::Error, json_mode: bool, sink: &mut K) -> i32 {
    let message = format!("无法读取策略文件 {file}：{err}");
    if json_mode {
        let line = json!({
            "schema": JSON_SCHEMA,
            "valid": false,
            "error": "invalid_input",
            "message": message,
            "hints": [],
        });
        sink.out(format!("{line}\n").as_bytes());
    } else {
        sink.err(format!("错误：{message}\n").as_bytes());
    }
    EXIT_INVALID_INPUT
}

#[derive(Default)]
struct Report {
    hints: Vec<String>,
    unknown: Vec<String>,
}

impl Report {
    fn hint(&mut self, text: String) {
        if !self.hints.contains(&text) {
            self.hints.push(text);
        }
    }

    fn unknown_field(&mut self, path: &str, key: &str, allowed: &[&str]) {
        let text = format!("{path} 含未知字段 \"{key}\"（可用字段：{}）", allowed.join("、"));
        if !self.unknown.contains(&text) {
            self.unknown.push(text);
        }
    }
}

fn normalize(name: &str) -> String {
    name.chars().filter(|c| *c != '_' && *c != '-').collect::<String>().to_ascii_lowercase()
}

/// 找大小写/下划线/别名对应的正确字段名。
fn suggest<'a>(key: &str, allowed: &[&'a str], aliases: &[(&str, &'a str)]) -> Option<&'a str> {
    if let Some(hit) = allowed.iter().find(|name| name.eq_ignore_ascii_case(key)) {
        return Some(hit);
    }
    let norm = normalize(key);
    if let Some(hit) = allowed.iter().find(|name| normalize(name) == norm) {
        return Some(hit);
    }
    aliases.iter().find(|(alias, _)| normalize(alias) == norm).map(|(_, proper)| *proper)
}

fn check_map<'a>(
    report: &mut Report,
    path: &str,
    map: &'a Map<String, Value>,
    allowed: &[&str],
    aliases: &[(&str, &str)],
    required: &[&str],
) -> &'a Map<String, Value> {
    for key in map.keys() {
        if allowed.contains(&key.as_str()) {
            continue;
        }
        match suggest(key, allowed, aliases) {
            Some(proper) if proper != key => report.hint(format!("{path} 的 \"{key}\" 应为 \"{proper}\"")),
            Some(_) => {}
            None => report.unknown_field(path, key, allowed),
        }
    }
    for field in required {
        if !map.contains_key(*field) {
            report.hint(format!("{path} 缺少必填字段 \"{field}\""));
        }
    }
    map
}

fn check_object<'a>(
    report: &mut Report,
    path: &str,
    value: &'a Value,
    allowed: &[&str],
    aliases: &[(&str, &str)],
    required: &[&str],
) -> Option<&'a Map<String, Value>> {
    let map = value.as_object()?;
    Some(check_map(report, path, map, allowed, aliases, required))
}

/// 外部标签枚举（如 Matcher/Outbound）：单个键就是变体名。
fn tag_key(value: &Value) -> Option<&str> {
    match value {
        Value::Object(map) if map.len() == 1 => map.keys().next().map(String::as_str),
        _ => None,
    }
}

fn hint_matcher(report: &mut Report, path: &str, value: &Value) {
    const VARIANTS: &[(&str, &str)] = &[
        ("Domain", "\"example.com\""),
        ("Cidr", "{\"net\": \"10.0.0.0\", \"prefix\": 24}"),
        ("DomainExact", "\"example.com\""),
    ];
    let Some(key) = tag_key(value) else {
        if value.is_string() {
            report.hint(format!("{path} 应写成对象，例如 {{\"Domain\":\"example.com\"}}"));
        }
        return;
    };
    let norm = normalize(key);
    match VARIANTS.iter().find(|(name, _)| normalize(name) == norm) {
        Some((proper, example)) if *proper != key => {
            report.hint(format!("{path} 的 \"{key}\" 应为 \"{proper}\"（Matcher 枚举变体区分大小写；例如 {{\"{proper}\": {example}}}）"));
        }
        Some((proper, _)) if *proper == "Cidr" => {
            if let Some(Value::Object(payload)) = value.as_object().and_then(|map| map.get(key)) {
                check_map(report, &format!("{path}.Cidr"), payload, &["net", "prefix"], &[], &["net", "prefix"]);
            }
        }
        _ => {}
    }
}

fn hint_outbound(report: &mut Report, path: &str, value: &Value) {
    const VARIANTS: &[(&str, &str)] = &[
        ("Direct", ""),
        ("Reject", ""),
        ("Exit", "\"home\""),
        ("Socks5", "\"127.0.0.1:1080\""),
        ("Policy", "\"jp\""),
        ("Adaptive", "[\"home\", \"office\"]"),
    ];
    match value {
        Value::String(got) => {
            let norm = normalize(got);
            if let Some((proper, example)) = VARIANTS.iter().find(|(name, _)| normalize(name) == norm) {
                if example.is_empty() {
                    if got != proper {
                        report.hint(format!("{path} 的 \"{got}\" 应为 \"{proper}\"（无参数动作直接写字符串）"));
                    }
                } else {
                    report.hint(format!("{path} 的 \"{got}\" 需要参数，应写成 {{\"{proper}\": {example}}}"));
                }
            }
        }
        Value::Object(map) if map.len() == 1 => {
            let key = map.keys().next().unwrap();
            let norm = normalize(key);
            if let Some((proper, example)) = VARIANTS.iter().find(|(name, _)| normalize(name) == norm) {
                if example.is_empty() {
                    report.hint(format!("{path} 的 \"{key}\" 应直接写成字符串 \"{proper}\"（无参数动作不带对象）"));
                } else if *proper != key {
                    report.hint(format!("{path} 的 \"{key}\" 应为 \"{proper}\"（Outbound 枚举变体区分大小写；例如 {{\"{proper}\": {example}}}）"));
                }
            }
        }
        _ => {}
    }
}

fn hint_selector(report: &mut Report, path: &str, value: &Value) {
    const VARIANTS: &[(&str, &str)] = &[("android_package", "\"com.android.chrome\""), ("linux_service", "\"work.service\"")];
    match value {
        Value::String(_) => report.hint(format!(
            "{path} 应写成对象，例如 {{\"android_package\": \"com.android.chrome\"}} 或 {{\"linux_service\": \"work.service\"}}"
        )),
        Value::Object(map) if map.len() == 1 => {
            let key = map.keys().next().unwrap();
            let norm = normalize(key);
            match VARIANTS.iter().find(|(name, _)| normalize(name) == norm) {
                Some((proper, example)) if *proper != key => report.hint(format!(
                    "{path} 的 \"{key}\" 应为 \"{proper}\"（AppSelector 的键用小写蛇形；例如 {{\"{proper}\": {example}}}）"
                )),
                Some(_) => {}
                None => report.hint(format!(
                    "{path} 可用写法：{{\"android_package\": \"<包名>\"}} 或 {{\"linux_service\": \"<服务名>\"}}"
                )),
            }
        }
        _ => {}
    }
}

fn hint_action(report: &mut Report, path: &str, value: &Value) {
    match value {
        Value::String(got) => {
            if got == "bypass_capture" {
                return;
            }
            if normalize(got) == normalize("bypass_capture") {
                report.hint(format!("{path} 的 \"{got}\" 应为 \"bypass_capture\"（无参数动作直接写这个字符串）"));
            } else if normalize(got) == "route" {
                report.hint(format!("{path} 的 \"{got}\" 需要出口参数，应写成 {{\"route\": {{\"Exit\": \"home\"}}}}"));
            } else {
                report.hint(format!("{path} 可用写法：{{\"route\": {{\"Exit\": \"home\"}}}}（按出口路由）或 \"bypass_capture\"（跳过接管）"));
            }
        }
        Value::Object(map) if map.len() == 1 => {
            let key = map.keys().next().unwrap();
            let payload = map.get(key).unwrap();
            if key == "route" {
                hint_outbound(report, &format!("{path}.route"), payload);
            } else if normalize(key) == "route" {
                report.hint(format!(
                    "{path} 的 \"{key}\" 应为 \"route\"（AppAction 的键用小写蛇形；例如 {{\"route\": {{\"Exit\": \"home\"}}}}）"
                ));
                hint_outbound(report, &format!("{path}.route"), payload);
            } else if normalize(key) == normalize("bypass_capture") {
                report.hint(format!("{path} 的 \"{key}\" 应为 \"bypass_capture\"（无参数动作直接写字符串 \"bypass_capture\"）"));
            } else {
                report.hint(format!("{path} 可用写法：{{\"route\": {{\"Exit\": \"home\"}}}}（按出口路由）或 \"bypass_capture\"（跳过接管）"));
                hint_outbound(report, &format!("{path}.{key}"), payload);
            }
        }
        _ => {}
    }
}

fn hint_dns_action(report: &mut Report, path: &str, value: &Value) {
    const VARIANTS: &[(&str, &str)] = &[
        ("Allow", ""),
        ("BlockNxdomain", ""),
        ("BlockNodata", ""),
        ("Override", "{\"ips\": [\"10.0.0.1\"], \"ttl\": 60}"),
    ];
    match value {
        Value::String(got) => {
            let norm = normalize(got);
            if let Some((proper, _)) = VARIANTS.iter().find(|(name, _)| normalize(name) == norm) {
                if *proper != got {
                    report.hint(format!("{path} 的 \"{got}\" 应为 \"{proper}\"（DnsAction 枚举变体区分大小写）"));
                }
            }
        }
        Value::Object(map) if map.len() == 1 => {
            let key = map.keys().next().unwrap();
            let payload = map.get(key).unwrap();
            let norm = normalize(key);
            if let Some((proper, example)) = VARIANTS.iter().find(|(name, _)| normalize(name) == norm) {
                if *proper != key {
                    let hint = if example.is_empty() {
                        format!("{path} 的 \"{key}\" 应为 \"{proper}\"（DnsAction 枚举变体区分大小写）")
                    } else {
                        format!("{path} 的 \"{key}\" 应为 \"{proper}\"（例如 {{\"{proper}\": {example}}}）")
                    };
                    report.hint(hint);
                }
                if *proper == "Override" {
                    if let Value::Object(fields) = payload {
                        check_map(report, &format!("{path}.Override"), fields, &["ips", "ttl"], &[], &["ips", "ttl"]);
                    }
                }
            }
        }
        _ => {}
    }
}

fn walk_policy(root: &Value) -> Report {
    let mut report = Report::default();
    let Some(top) = root.as_object() else {
        report.hint("策略 JSON 顶层应为对象，例如 {\"routes\": [], \"dns_rules\": [], \"exit_policies\": {}}".into());
        return report;
    };
    check_map(
        &mut report,
        "策略",
        top,
        &["routes", "dns_rules", "exit_policies", "app_routes", "app_domain_routes"],
        &[("app_domain_rules", "app_domain_routes")],
        &["routes", "dns_rules", "exit_policies"],
    );
    if ["routes", "dns_rules", "exit_policies"].iter().any(|key| !top.contains_key(*key)) {
        report.hint("策略的最小结构：{\"routes\":[],\"dns_rules\":[],\"exit_policies\":{}}（可选 app_routes、app_domain_routes）".into());
    }

    if let Some(routes) = top.get("routes") {
        match routes.as_array() {
            Some(items) => {
                for (i, item) in items.iter().enumerate() {
                    let path = format!("routes[{i}]");
                    let Some(map) = check_object(
                        &mut report,
                        &path,
                        item,
                        &["matcher", "outbound"],
                        &[("action", "outbound"), ("match", "matcher")],
                        &["matcher", "outbound"],
                    ) else {
                        continue;
                    };
                    if let Some(matcher) = map.get("matcher") {
                        hint_matcher(&mut report, &format!("{path}.matcher"), matcher);
                    } else if ["domain", "domain_exact", "cidr"].iter().any(|key| map.contains_key(*key)) {
                        report.hint(format!(
                            "{path} 的匹配条件应写在 \"matcher\" 里，例如 {{\"matcher\": {{\"Domain\": \"example.com\"}}, \"outbound\": {{\"Exit\": \"home\"}}}}"
                        ));
                    }
                    if let Some(outbound) = map.get("outbound") {
                        hint_outbound(&mut report, &format!("{path}.outbound"), outbound);
                    }
                }
            }
            None => report.hint("策略的 \"routes\" 应为数组".into()),
        }
    }

    if let Some(rules) = top.get("dns_rules") {
        match rules.as_array() {
            Some(items) => {
                for (i, item) in items.iter().enumerate() {
                    let path = format!("dns_rules[{i}]");
                    let Some(map) =
                        check_object(&mut report, &path, item, &["id", "matcher", "action"], &[], &["id", "matcher", "action"])
                    else {
                        continue;
                    };
                    if let Some(matcher) = map.get("matcher") {
                        hint_matcher(&mut report, &format!("{path}.matcher"), matcher);
                    }
                    if let Some(action) = map.get("action") {
                        hint_dns_action(&mut report, &format!("{path}.action"), action);
                    }
                }
            }
            None => report.hint("策略的 \"dns_rules\" 应为数组".into()),
        }
    }

    match top.get("app_routes") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for (i, item) in items.iter().enumerate() {
                let path = format!("app_routes[{i}]");
                let Some(map) = check_object(
                    &mut report,
                    &path,
                    item,
                    &["selector", "action"],
                    &[("app", "selector")],
                    &["selector", "action"],
                ) else {
                    continue;
                };
                if let Some(selector) = map.get("selector") {
                    hint_selector(&mut report, &format!("{path}.selector"), selector);
                }
                if let Some(action) = map.get("action") {
                    hint_action(&mut report, &format!("{path}.action"), action);
                }
            }
        }
        Some(_) => report.hint("策略的 \"app_routes\" 应为数组或 null（null 表示沿用平台默认）".into()),
    }

    if let Some(routes) = top.get("app_domain_routes") {
        match routes.as_array() {
            Some(items) => {
                for (i, item) in items.iter().enumerate() {
                    let path = format!("app_domain_routes[{i}]");
                    let Some(map) = check_object(
                        &mut report,
                        &path,
                        item,
                        &["selector", "matcher", "outbound"],
                        &[],
                        &["selector", "matcher", "outbound"],
                    ) else {
                        continue;
                    };
                    if let Some(selector) = map.get("selector") {
                        hint_selector(&mut report, &format!("{path}.selector"), selector);
                    }
                    if let Some(matcher) = map.get("matcher") {
                        hint_matcher(&mut report, &format!("{path}.matcher"), matcher);
                    }
                    if let Some(outbound) = map.get("outbound") {
                        hint_outbound(&mut report, &format!("{path}.outbound"), outbound);
                    }
                }
            }
            None => report.hint("策略的 \"app_domain_routes\" 应为数组".into()),
        }
    }

    if let Some(policies) = top.get("exit_policies") {
        match policies.as_object() {
            Some(items) => {
                for (name, cfg) in items {
                    let path = format!("exit_policies.{name}");
                    check_object(
                        &mut report,
                        &path,
                        cfg,
                        &["region", "fixed_exit", "require_stable_egress"],
                        &[("fixed", "fixed_exit"), ("stable", "require_stable_egress"), ("require_stable", "require_stable_egress")],
                        &[],
                    );
                }
            }
            None => report.hint("策略的 \"exit_policies\" 应为对象（策略名 → 约束）".into()),
        }
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Captured;

    const VALID: &str = r#"{
      "routes": [
        {"matcher": {"Domain": "example.com"}, "outbound": {"Exit": "home"}},
        {"matcher": {"DomainExact": "exact.example.com"}, "outbound": "Direct"},
        {"matcher": {"Cidr": {"net": "10.0.0.0", "prefix": 8}}, "outbound": {"Policy": "jp"}},
        {"matcher": {"Domain": "ads.example.com"}, "outbound": "Reject"}
      ],
      "dns_rules": [
        {"id": "block-ads", "matcher": {"Domain": "ads.example.com"}, "action": "BlockNxdomain"},
        {"id": "pin-host", "matcher": {"DomainExact": "pin.example.com"}, "action": {"Override": {"ips": ["10.0.0.8"], "ttl": 60}}}
      ],
      "exit_policies": {
        "jp": {"region": "JP", "fixed_exit": null, "require_stable_egress": true}
      },
      "app_routes": [
        {"selector": {"android_package": "com.android.chrome"}, "action": {"route": {"Exit": "home"}}},
        {"selector": {"linux_service": "work.service"}, "action": "bypass_capture"}
      ],
      "app_domain_routes": [
        {"selector": {"android_package": "com.microsoft.emmx"}, "matcher": {"Domain": "www.example.com"}, "outbound": {"Exit": "home"}}
      ]
    }"#;

    fn output(run: impl FnOnce(&mut Captured) -> i32) -> (i32, String, String) {
        let mut sink = Captured::default();
        let code = run(&mut sink);
        (code, String::from_utf8(sink.stdout).unwrap(), String::from_utf8(sink.stderr).unwrap())
    }

    #[test]
    fn valid_policy_summarizes_all_shapes() {
        // covers: R264
        let summary = validate_policy_json(VALID).unwrap();
        assert_eq!(
            summary,
            PolicySummary { routes: 4, dns_rules: 2, exit_policies: 1, app_routes: Some(2), app_domain_routes: 1 }
        );
        assert!(parse_policy(VALID).is_ok());
        // app_routes 可省略或为 null（沿用平台默认）。
        let minimal = r#"{"routes": [], "dns_rules": [], "exit_policies": {}}"#;
        assert_eq!(validate_policy_json(minimal).unwrap().app_routes, None);
    }

    #[test]
    fn lowercase_matcher_variant_gets_pascal_case_hint() {
        // covers: R264
        let bad = VALID.replace(r#"{"Domain": "example.com"}"#, r#"{"domain": "example.com"}"#);
        let err = validate_policy_json(&bad).unwrap_err();
        assert!(err.message.contains("策略 JSON 格式有误"), "{err:?}");
        assert!(
            err.hints.iter().any(|h| h.contains("routes[0].matcher") && h.contains("\"domain\" 应为 \"Domain\"")),
            "{err:?}"
        );
        // manage preview/apply 共用同一解析路径：错误说明里也带提示。
        let msg = crate::management::policy_config(&bad).unwrap_err().message;
        assert!(msg.contains("\"domain\" 应为 \"Domain\""), "{msg}");
    }

    #[test]
    fn outbound_and_app_action_shapes_get_hints() {
        // covers: R264
        let bad = r#"{
          "routes": [{"matcher": {"Domain": "example.com"}, "outbound": {"exit": "home"}}],
          "dns_rules": [],
          "exit_policies": {},
          "app_routes": [{"selector": {"AndroidPackage": "com.android.chrome"}, "action": {"Route": {"exit": "home"}}}]
        }"#;
        let err = validate_policy_json(bad).unwrap_err();
        let joined = err.hints.join("\n");
        assert!(
            joined.contains("routes[0].outbound")
                && joined.contains("\"exit\" 应为 \"Exit\"")
                && joined.contains("\"Exit\": \"home\""),
            "{joined}"
        );
        assert!(joined.contains("\"AndroidPackage\" 应为 \"android_package\""), "{joined}");
        assert!(joined.contains("\"Route\" 应为 \"route\""), "{joined}");
    }

    #[test]
    fn unknown_nested_fields_are_rejected_with_suggestions() {
        // covers: R264
        let typo = r#"{
          "routes": [{"matcher": {"Domain": "example.com"}, "outbound": "Direct", "note": "oops"}],
          "dns_rules": [],
          "exit_policies": {"jp": {"region": null, "fixed_exit": "home", "require_stable_egress": false, "fixed": "home"}}
        }"#;
        // serde 默认忽略未知字段（preview/apply 也会接受）；validate 额外拦住并指路。
        assert!(parse_policy(typo).is_ok());
        let err = validate_policy_json(typo).unwrap_err();
        assert!(err.message.contains("未识别"), "{err:?}");
        let joined = err.hints.join("\n");
        assert!(joined.contains("routes[0] 含未知字段 \"note\""), "{joined}");
        assert!(joined.contains("\"fixed\" 应为 \"fixed_exit\""), "{joined}");
    }

    #[test]
    fn missing_fields_hint_minimal_shape() {
        // covers: R264
        let err = validate_policy_json(r#"{"routes": []}"#).unwrap_err();
        let joined = err.hints.join("\n");
        assert!(
            joined.contains("缺少必填字段 \"dns_rules\"") && joined.contains("缺少必填字段 \"exit_policies\""),
            "{joined}"
        );
        assert!(joined.contains("\"routes\":[],\"dns_rules\":[],\"exit_policies\":{}"), "{joined}");
    }

    #[test]
    fn cli_renders_text_and_json_for_valid_and_invalid() {
        // covers: R264
        let (code, out, err) = output(|sink| run_raw(VALID, false, sink));
        assert_eq!(code, 0);
        assert!(out.contains("策略 JSON 有效"), "{out}");
        assert!(err.is_empty());

        let (code, out, err) = output(|sink| run_raw(VALID, true, sink));
        assert_eq!(code, 0);
        let value: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(value["valid"], true);
        assert_eq!(value["summary"]["routes"], 4);
        assert!(err.is_empty());

        let bad = r#"{"routes":[{"matcher":{"domain":"example.com"},"outbound":"Direct"}],"dns_rules":[],"exit_policies":{}}"#;
        let (code, out, err) = output(|sink| run_raw(bad, false, sink));
        assert_eq!(code, EXIT_INVALID_INPUT);
        assert!(out.is_empty());
        assert!(err.contains("错误：") && err.contains("提示：") && err.contains("\"domain\" 应为 \"Domain\""), "{err}");

        let (code, out, err) = output(|sink| run_raw(bad, true, sink));
        assert_eq!(code, EXIT_INVALID_INPUT);
        let value: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(value["valid"], false);
        assert_eq!(value["error"], "invalid_input");
        assert!(
            value["hints"].as_array().unwrap().iter().any(|h| h.as_str().unwrap().contains("\"domain\" 应为 \"Domain\"")),
            "{value}"
        );
        assert!(err.is_empty());

        let (code, out, err) = output(|sink| run_raw("{\"routes\": [}", true, sink));
        assert_eq!(code, EXIT_INVALID_INPUT);
        let value: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(value["valid"], false);
        assert!(value["message"].as_str().unwrap().contains("语法有误"), "{value}");
        assert!(err.is_empty());

        let mut sink = Captured::default();
        let code = run_file("/nonexistent/policy.json", false, &mut sink);
        assert_eq!(code, EXIT_INVALID_INPUT);
        assert!(String::from_utf8(sink.stderr).unwrap().contains("无法读取策略文件"));
    }
}
