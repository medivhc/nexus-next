//! Clash / Mihomo 规则子集的可审计导入（N1）。
//!
//! 仅支持可静态审计、无隐式副作用的规则子集（`DOMAIN`、`DOMAIN-SUFFIX`、`IP-CIDR`、`IP-CIDR6`、`MATCH`）。
//! 不支持 `SCRIPT`、`MITM`、`RULE-SET`、`GEOIP`、`PROCESS-NAME` 等特性，逐条记录跳过原因，
//! 绝不静默启用新权限或把未映射的代理组降级为直连。

use crate::route::{Matcher, Outbound, Rule};
use serde::{Deserialize, Serialize};

/// 导入选项：指明非 DIRECT/REJECT 的策略组应映射到哪个 Nexus 出口或上游 SOCKS5。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportOptions {
    /// 当规则指向代理组时，优先映射到的 Nexus 出口设备名。
    pub default_exit: Option<String>,
    /// 未指定 `default_exit` 时，映射到的上游 SOCKS5 地址（`主机:端口`）。
    pub default_socks5: Option<String>,
}

/// 一条被跳过或不支持的规则记录。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedRule {
    pub line: usize,
    pub raw: String,
    pub reason: String,
}

/// Clash 规则子集导入审计报告。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReport {
    pub imported: Vec<Rule>,
    pub skipped: Vec<SkippedRule>,
    pub notes: Vec<String>,
}

/// 解析 Clash / Mihomo YAML 中的 `rules:` 段落（或纯 `- TYPE,ARG,ACTION` 行）。
pub fn parse_clash_rules(input: &str, opts: &ImportOptions) -> ImportReport {
    let mut report = ImportReport::default();
    let has_rules_header = input
        .lines()
        .any(|l| l.trim_start() == "rules:" || l.trim_start().starts_with("rules: "));
    let mut in_rules = !has_rules_header;
    let mut saw_mitm_or_script = false;

    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // 顶层 YAML key 切换段落
        if !raw_line.starts_with(' ') && !raw_line.starts_with('\t') && !trimmed.starts_with('-') {
            let key = trimmed.split(':').next().unwrap_or("").trim().to_ascii_lowercase();
            if key == "rules" {
                in_rules = true;
                continue;
            }
            if key == "mitm" || key == "script" {
                saw_mitm_or_script = true;
            }
            in_rules = false;
            continue;
        }
        if !in_rules {
            continue;
        }

        let item = match trimmed.strip_prefix('-') {
            Some(rest) => rest.trim(),
            None => continue,
        };
        // 去掉行尾注释和包裹引号
        let item = strip_inline_comment(item).trim();
        let item = item
            .strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
            .or_else(|| item.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
            .unwrap_or(item)
            .trim();
        if item.is_empty() {
            continue;
        }

        let parts: Vec<&str> = item.split(',').map(str::trim).collect();
        let kind = parts[0].to_ascii_uppercase();
        match kind.as_str() {
            "DOMAIN" | "DOMAIN-SUFFIX" | "IP-CIDR" | "IP-CIDR6" => {
                if parts.len() < 3 {
                    report.skipped.push(SkippedRule {
                        line: line_no,
                        raw: item.to_string(),
                        reason: "规则字段不完整，至少需要 TYPE,ARG,ACTION".into(),
                    });
                    continue;
                }
                let matcher = match kind.as_str() {
                    "DOMAIN" => Matcher::parse_domain_exact(parts[1]),
                    "DOMAIN-SUFFIX" => Matcher::parse_domain(parts[1]),
                    "IP-CIDR" | "IP-CIDR6" => Matcher::parse_cidr(parts[1]),
                    _ => unreachable!(),
                };
                let matcher = match matcher {
                    Ok(m) => m,
                    Err(e) => {
                        report.skipped.push(SkippedRule {
                            line: line_no,
                            raw: item.to_string(),
                            reason: e,
                        });
                        continue;
                    }
                };
                match map_action(parts[2], opts) {
                    Ok(outbound) => report.imported.push(Rule { matcher, outbound }),
                    Err(reason) => report.skipped.push(SkippedRule {
                        line: line_no,
                        raw: item.to_string(),
                        reason,
                    }),
                }
            }
            "MATCH" => {
                let policy = parts.get(1).copied().unwrap_or("");
                report.notes.push(format!(
                    "第 {line_no} 行 MATCH,{policy}：Nexus 默认动作保持显式直连，未静默覆盖；如需全量出口请显式配置规则"
                ));
            }
            "SCRIPT" | "GEOIP" | "RULE-SET" | "PROCESS-NAME" | "DOMAIN-KEYWORD" | "DST-PORT" | "SRC-IP-CIDR" => {
                report.skipped.push(SkippedRule {
                    line: line_no,
                    raw: item.to_string(),
                    reason: format!("不支持的规则类型 {kind}（首阶段仅支持可审计子集，不自动启用脚本或模糊匹配）"),
                });
            }
            _ => {
                report.skipped.push(SkippedRule {
                    line: line_no,
                    raw: item.to_string(),
                    reason: format!("未识别的规则类型 {kind}"),
                });
            }
        }
    }

    if saw_mitm_or_script {
        report.notes.push("检测到配置中包含 mitm 或 script 段落：已安全忽略，绝不自动启用".into());
    }
    report
}

fn strip_inline_comment(s: &str) -> &str {
    // 仅去掉引号外的 ` #` 注释
    let mut in_single = false;
    let mut in_double = false;
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        match bytes[i] {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                return &s[..i];
            }
            _ => {}
        }
    }
    s
}

fn map_action(action: &str, opts: &ImportOptions) -> Result<Outbound, String> {
    match action.trim().to_ascii_uppercase().as_str() {
        "DIRECT" => Ok(Outbound::Direct),
        "REJECT" | "REJECT-DROP" => Ok(Outbound::Reject),
        "" => Err("缺少目标动作".into()),
        _ => {
            if let Some(exit) = opts.default_exit.as_deref().filter(|s| !s.trim().is_empty()) {
                Ok(Outbound::Exit(exit.trim().to_string()))
            } else if let Some(up) = opts.default_socks5.as_deref().filter(|s| !s.trim().is_empty()) {
                Ok(Outbound::Socks5(up.trim().to_string()))
            } else {
                Err(format!(
                    "代理组 {action} 未配置映射出口（请指定 --via 或 --socks5）；为防泄露已跳过，不降级直连"
                ))
            }
        }
    }
}

/// A complete plan for the strict Clash subset. Unsupported input does not yield a partial plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiedClashPlan {
    pub rules: Vec<Rule>,
    pub default: Outbound,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnifiedClashError {
    /// One-based position in the decoded rules list, or none for a global error.
    pub rule: Option<usize>,
    pub reason: &'static str,
}

/// Decoded, explicit user input. Preview and future activation must compile
/// this same representation; never accept a precompiled, unchecked rule table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiedClashInput {
    pub rules: Vec<String>,
    pub fixed_socks5: Vec<UnifiedClashBinding>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiedClashBinding {
    pub group: String,
    pub address: core::net::SocketAddr,
}

impl UnifiedClashInput {
    pub fn compile(&self) -> Result<UnifiedClashPlan, UnifiedClashError> {
        if self.fixed_socks5.len() > 4096 {
            return Err(UnifiedClashError { rule: None, reason: "独立回环出口最多 4096 个" });
        }
        let mut listeners = std::collections::BTreeMap::new();
        for binding in &self.fixed_socks5 {
            if listeners.insert(binding.group.clone(), binding.address).is_some() {
                return Err(UnifiedClashError { rule: None, reason: "同一代理组不能重复绑定出口" });
            }
        }
        compile_unified_clash(&self.rules, &listeners)
    }
}

/// Storage envelope: the entire plan (including terminal MATCH) or disabled
/// is one versioned value. A bad version/input is an error, never disabled.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnifiedClashSnapshot {
    pub version: u16,
    pub input: Option<UnifiedClashInput>,
}

impl UnifiedClashSnapshot {
    pub const VERSION: u16 = 1;

    pub fn compile(&self) -> Result<Option<UnifiedClashPlan>, UnifiedClashError> {
        if self.version != Self::VERSION {
            return Err(UnifiedClashError { rule: None, reason: "不支持的统一分流配置版本" });
        }
        self.input.as_ref().map(UnifiedClashInput::compile).transpose()
    }
}

/// The caller must bind each group to an independently configured local
/// listener that performs only that group's outbound execution, not another
/// rule match. This compiler verifies distinct, literal loopback endpoints; it
/// does not attest to how the listeners were provisioned.
pub fn compile_unified_clash(
    entries: &[impl AsRef<str>],
    fixed_socks5: &std::collections::BTreeMap<String, core::net::SocketAddr>,
) -> Result<UnifiedClashPlan, UnifiedClashError> {
    use std::collections::BTreeSet;
    if entries.is_empty() || entries.len() > 100_000 {
        return Err(UnifiedClashError { rule: None, reason: "规则数量不在支持范围内" });
    }
    let mut ports = BTreeSet::new();
    for (group, address) in fixed_socks5 {
        if group.trim().is_empty() || group.trim() != group || matches!(group.as_str(), "DIRECT" | "REJECT")
            || address.port() == 0 || !address.ip().is_loopback() || !ports.insert(*address)
        {
            return Err(UnifiedClashError { rule: None, reason: "每个代理组必须绑定不同的回环 SOCKS5 入口" });
        }
    }
    let action = |name: &str| match name {
        "DIRECT" => Some(Outbound::Direct),
        "REJECT" => Some(Outbound::Reject),
        _ => fixed_socks5.get(name).map(|addr| Outbound::Socks5(addr.to_string())),
    };
    let mut plan = Vec::new();
    for (offset, entry) in entries.iter().enumerate() {
        let invalid = |reason| UnifiedClashError { rule: Some(offset + 1), reason };
        let entry = entry.as_ref();
        if entry.len() > 1024 || entry.chars().any(char::is_control) {
            return Err(invalid("规则过长或含非法字符"));
        }
        let parts: Vec<_> = entry.split(',').map(str::trim).collect();
        let (matcher, name) = match parts.as_slice() {
            ["MATCH", name] if offset + 1 == entries.len() => {
                let default = action(name).ok_or_else(|| invalid("MATCH 的出口没有显式映射"))?;
                return Ok(UnifiedClashPlan { rules: plan, default });
            }
            ["DOMAIN", domain, name] => (Matcher::parse_domain_exact(domain), *name),
            ["DOMAIN-SUFFIX", domain, name] => (Matcher::parse_domain(domain), *name),
            [kind @ ("IP-CIDR" | "IP-CIDR6"), network, name, "no-resolve"] => {
                let family_ok = network.split_once('/').and_then(|(ip, _)| ip.parse::<core::net::IpAddr>().ok())
                    .is_some_and(|ip| ip.is_ipv4() == (*kind == "IP-CIDR"));
                if !family_ok {
                    return Err(invalid("地址族与规则类型不符"));
                }
                (Matcher::parse_cidr(network), *name)
            }
            _ => return Err(invalid("规则不支持或不能等价转换；MATCH 必须放最后，CIDR 必须明确 no-resolve")),
        };
        let matcher = matcher.map_err(|_| invalid("无效的匹配条件"))?;
        let outbound = action(name).ok_or_else(|| invalid("代理组没有独立的显式出口映射"))?;
        plan.push(Rule { matcher, outbound });
    }
    Err(UnifiedClashError { rule: None, reason: "缺少显式的最后一条 MATCH" })
}

#[cfg(test)]
mod unified_tests {
    use super::*;
    use crate::{route::{decide_with_default, Decision}, Target};

    // covers: R100, R107
    #[test]
    fn snapshot_never_turns_invalid_or_unknown_active_input_into_disabled() {
        let binding = UnifiedClashBinding { group: "jp".into(), address: "127.0.0.1:18081".parse().unwrap() };
        let input = UnifiedClashInput {
            rules: vec!["DOMAIN,jp.test,jp".into(), "MATCH,REJECT".into()],
            fixed_socks5: vec![binding.clone()],
        };
        let mut snapshot = UnifiedClashSnapshot { version: UnifiedClashSnapshot::VERSION, input: Some(input.clone()) };
        let plan = snapshot.compile().unwrap().unwrap();
        assert_eq!(plan.default, Outbound::Reject);
        assert_eq!(plan.rules[0].outbound, Outbound::Socks5("127.0.0.1:18081".into()));

        let mut duplicate = input;
        duplicate.fixed_socks5.push(binding);
        snapshot.input = Some(duplicate);
        assert!(snapshot.compile().is_err());
        snapshot.input = None;
        assert_eq!(snapshot.compile().unwrap(), None);
        snapshot.version += 1;
        assert!(snapshot.compile().is_err());
    }

    #[test]
    fn per_group_dispatch_respects_nexus_private_names_and_terminal_action() {
        let fixed = [
            ("日本".into(), "127.0.0.1:18081".parse().unwrap()),
            ("美国".into(), "127.0.0.1:18082".parse().unwrap()),
        ].into();
        let plan = compile_unified_clash(
            &["DOMAIN,jp.test,日本", "DOMAIN-SUFFIX,us.test,美国", "IP-CIDR,192.0.2.0/24,DIRECT,no-resolve", "MATCH,REJECT"],
            &fixed,
        ).unwrap();
        let decide = |address| decide_with_default(&Target::parse(address).unwrap(), &plan.rules, &plan.default);
        assert_eq!(decide("jp.test:443"), Decision::Rule { index: 0, outbound: Outbound::Socks5("127.0.0.1:18081".into()) });
        assert_eq!(decide("a.us.test:443"), Decision::Rule { index: 1, outbound: Outbound::Socks5("127.0.0.1:18082".into()) });
        assert_eq!(decide("192.0.2.2:443"), Decision::Rule { index: 2, outbound: Outbound::Direct });
        assert_eq!(decide("elsewhere.test:443"), Decision::Default(Outbound::Reject));
        assert_eq!(decide("web.lab.internal:443"), Decision::Service { device: "lab".into(), service: "web".into() });
    }

    #[test]
    fn implicit_matches_and_unbound_groups_do_not_produce_a_plan() {
        let fixed = Default::default();
        for entries in [
            vec!["DOMAIN,good.test,DIRECT"],
            vec!["MATCH,DIRECT", "DOMAIN,good.test,REJECT"],
            vec!["RULE-SET,blocked,REJECT", "MATCH,DIRECT"],
            vec!["IP-CIDR,192.0.2.0/24,REJECT", "MATCH,DIRECT"],
            vec!["IP-CIDR6,192.0.2.0/24,REJECT,no-resolve", "MATCH,DIRECT"],
            vec!["DOMAIN,private.test,Unknown", "MATCH,DIRECT"],
        ] {
            assert!(compile_unified_clash(&entries, &fixed).is_err(), "{entries:?}");
        }
        let duplicate = [
            ("A".into(), "127.0.0.1:18081".parse().unwrap()),
            ("B".into(), "127.0.0.1:18081".parse().unwrap()),
        ].into();
        assert!(compile_unified_clash(&["MATCH,A"], &duplicate).is_err());
    }
}
