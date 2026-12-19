//! 规则集优化器（R255 P1）：把规则表变换成语义等价但更小/更清晰的形式，并给出等价性证据。
//!
//! 纯逻辑：不读时间、不碰网络与文件、不用异步运行时。只做**预览**（dry-run），不应用改动——
//! 整表原子替换需要新增 wire 请求（P2 阶段），本模块只产出可审计的优化建议。
//!
//! 安全红线：
//! - 等价优先于压缩率：任何无法证明等价的变换都不做。
//! - 保持「第一条匹配生效」语义：删除/合并规则时必须保证对任意目标的最终 outbound 不变。
//! - 不改 postcard 变体顺序（Matcher/AuditKind 定义不变）。

use crate::route::{matcher_covers, Matcher, Outbound, Rule};
use crate::{route, Target};
use serde::{Deserialize, Serialize};

/// 一条优化变更（给人看）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    /// 变更类型：normalize / remove-shadowed / merge-cidr。
    pub kind: String,
    /// 涉及的原始规则编号（1-based）。
    pub original_indexes: Vec<usize>,
    pub message: String,
}

/// 优化结果。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptimizationResult {
    pub original_count: usize,
    pub optimized_count: usize,
    pub optimized: Vec<Rule>,
    pub changes: Vec<Change>,
    /// 等价性判定（结构化证明 + 样本验证均通过）。
    pub equivalent: bool,
}

/// 规范化单条规则：域名小写/去尾点、CIDR 掩码归一。
fn normalize_rule(rule: &Rule) -> Option<Rule> {
    let matcher = match &rule.matcher {
        Matcher::Domain(d) => {
            let n = d.trim_end_matches('.').to_ascii_lowercase();
            if n.is_empty() { return None; }
            Matcher::Domain(n)
        }
        Matcher::DomainExact(d) => {
            let n = d.trim_end_matches('.').to_ascii_lowercase();
            if n.is_empty() { return None; }
            Matcher::DomainExact(n)
        }
        Matcher::Cidr { net, prefix } => Matcher::parse_cidr(&format!("{net}/{prefix}")).ok()?,
    };
    Some(Rule { matcher, outbound: rule.outbound.clone() })
}

/// O1：规范化全部规则；无法规范化的规则原样保留（不静默丢弃）。
fn normalize_all(rules: &[Rule]) -> Vec<Rule> {
    rules.iter().map(|r| normalize_rule(r).unwrap_or_else(|| r.clone())).collect()
}

/// 判断规则 `i` 是否被前序规则完全遮蔽且出口相同（可安全删除）。
///
/// 第一条匹配语义：若存在 j < i，其 matcher 覆盖 i 的 matcher，且两者 outbound 相同，
/// 则删除 i 不改变任何目标的最终出口——因为凡是 i 会命中的目标，j 先命中且给出相同出口。
fn shadowed_same_outbound(rules: &[Rule], i: usize) -> Option<usize> {
    for j in 0..i {
        if rules[j].outbound == rules[i].outbound && matcher_covers(&rules[j].matcher, &rules[i].matcher) {
            return Some(j);
        }
    }
    None
}

/// O2：删除被前序同出口规则遮蔽的规则。
fn remove_shadowed(rules: Vec<Rule>, changes: &mut Vec<Change>) -> Vec<Rule> {
    let mut kept: Vec<Rule> = Vec::new();
    let mut kept_orig: Vec<usize> = Vec::new();
    for (idx, rule) in rules.into_iter().enumerate() {
        // 在已保留集合里找遮蔽者（编号映射到原始编号，便于展示）
        let shadow = kept.iter().position(|p: &Rule| {
            p.outbound == rule.outbound && matcher_covers(&p.matcher, &rule.matcher)
        });
        if let Some(p) = shadow {
            changes.push(Change {
                kind: "remove-shadowed".into(),
                original_indexes: vec![kept_orig[p] + 1, idx + 1],
                message: format!("第 {} 条规则被第 {} 条同出口规则完全遮蔽，删除后行为不变", idx + 1, kept_orig[p] + 1),
            });
        } else {
            kept_orig.push(idx);
            kept.push(rule);
        }
    }
    kept
}

/// 尝试合并两条同出口 CIDR 规则（仅当能用一个超网恰好表示两者且不影响其他规则）。
/// 保守策略：仅合并「同前缀长度、网络相邻、可上合并为 prefix-1」的成对规则。
fn try_merge_cidr(a: &Rule, b: &Rule) -> Option<Rule> {
    let (Matcher::Cidr { net: na, prefix: pa }, Matcher::Cidr { net: nb, prefix: pb }) = (&a.matcher, &b.matcher) else {
        return None;
    };
    if a.outbound != b.outbound || pa != pb || *pa == 0 {
        return None;
    }
    // 仅 IPv4，且两者掩码后只在合并位不同（即相邻半区）。
    let (Some(oa), Some(ob)) = (ipv4_octets(*na), ipv4_octets(*nb)) else { return None; };
    let parent_prefix = pa - 1;
    let mask = u32::MAX << (32 - parent_prefix);
    if (oa & mask) != (ob & mask) {
        return None; // 不属于同一超网
    }
    // 确认两者正好覆盖超网的两个半区（差 1 << (32 - pa)）
    let half = 1u32 << (32 - pa);
    if oa.abs_diff(ob) != half {
        return None;
    }
    let parent = core::net::IpAddr::V4(core::net::Ipv4Addr::from(oa & mask));
    Some(Rule { matcher: Matcher::parse_cidr(&format!("{parent}/{parent_prefix}")).ok()?, outbound: a.outbound.clone() })
}

// 内部辅助：把 IpAddr 转成 u32（仅 IPv4）
fn ipv4_octets(ip: core::net::IpAddr) -> Option<u32> {
    match ip { core::net::IpAddr::V4(v) => Some(u32::from(v)), _ => None }
}

/// O3：合并可合并的相邻同出口 CIDR 规则（单趟，保守）。
fn merge_cidrs(rules: Vec<Rule>, changes: &mut Vec<Change>) -> Vec<Rule> {
    let mut out: Vec<Rule> = Vec::new();
    let mut i = 0;
    while i < rules.len() {
        if i + 1 < rules.len() {
            if let Some(merged) = try_merge_cidr(&rules[i], &rules[i + 1]) {
                changes.push(Change {
                    kind: "merge-cidr".into(),
                    original_indexes: vec![i + 1, i + 2],
                    message: format!("合并第 {}、{} 条为 {}", i + 1, i + 2, merged.matcher),
                });
                out.push(merged);
                i += 2;
                continue;
            }
        }
        out.push(rules[i].clone());
        i += 1;
    }
    out
}

/// 等价性判定：对任意目标，优化前后的出口必须一致。
///
/// - 结构化证据：每条被删除规则都被前序同出口规则覆盖（O2 已保证）；
/// - 样本验证：构造覆盖域名/CIDR 的目标集，用 `decide_with_default` 比较出口。
/// 任一样本不一致即判不等价（调用方应放弃优化）。
pub fn equivalent(before: &[Rule], after: &[Rule], default: &Outbound) -> bool {
    let samples = sample_targets(before, after);
    for t in &samples {
        let b = route::decide_with_default(t, before, default);
        let a = route::decide_with_default(t, after, default);
        // 比较「出口语义」：Decision::Rule{outbound} 与 Default(outbound) 比较 outbound；
        // Service/Device/BadInternalName 与规则无关，两者必然相同。
        if outbound_of(&b) != outbound_of(&a) {
            return false;
        }
    }
    true
}

fn outbound_of(d: &route::Decision) -> Option<&Outbound> {
    match d {
        route::Decision::Rule { outbound, .. } => Some(outbound),
        route::Decision::Default(o) => Some(o),
        _ => None,
    }
}

/// 构造样本目标：每条规则的 matcher 代表值 + 边界值 + 一个默认目标。
fn sample_targets(before: &[Rule], after: &[Rule]) -> Vec<Target> {
    let mut out = Vec::new();
    for r in before.iter().chain(after.iter()) {
        match &r.matcher {
            Matcher::Domain(d) => {
                out.push(Target::parse(&format!("{d}:443")).unwrap());
                out.push(Target::parse(&format!("a.{d}:443")).unwrap());
            }
            Matcher::DomainExact(d) => {
                out.push(Target::parse(&format!("{d}:443")).unwrap());
            }
            Matcher::Cidr { net, prefix } => {
                out.push(Target::parse(&format!("{net}:443")).unwrap());
                if *prefix > 0 && net.is_ipv4() {
                    // 取网段内一个地址作为代表
                    if let core::net::IpAddr::V4(v) = net {
                        let host = u32::from(*v) | 1;
                        out.push(Target::parse(&format!("{}:443", core::net::IpAddr::V4(core::net::Ipv4Addr::from(host)))).unwrap());
                    }
                }
            }
        }
    }
    out.push(Target::parse("unmatched.example:443").unwrap());
    out
}

/// 优化规则表（P1 预览）。返回优化结果与等价性证据。
pub fn optimize(rules: &[Rule], default: &Outbound) -> OptimizationResult {
    let mut changes = Vec::new();
    let normalized = normalize_all(rules);
    if normalized != rules {
        changes.push(Change {
            kind: "normalize".into(),
            original_indexes: (1..=rules.len()).collect(),
            message: "规范化域名大小写/尾点与 CIDR 掩码".into(),
        });
    }
    let deduped = remove_shadowed(normalized, &mut changes);
    let merged = merge_cidrs(deduped, &mut changes);
    let eq = equivalent(rules, &merged, default);
    OptimizationResult {
        original_count: rules.len(),
        optimized_count: merged.len(),
        optimized: merged,
        changes,
        equivalent: eq,
    }
}

#[cfg(test)]
// covers: R255
mod tests {
    use super::*;
    
    fn domain(d: &str) -> Matcher { Matcher::parse_domain(d).unwrap() }
    fn cidr(s: &str) -> Matcher { Matcher::parse_cidr(s).unwrap() }
    fn rule(m: Matcher, o: Outbound) -> Rule { Rule { matcher: m, outbound: o } }

    #[test]
    fn noop_on_clean_rules() {
        let r = vec![rule(domain("a.example"), Outbound::Direct)];
        let res = optimize(&r, &Outbound::Direct);
        assert_eq!(res.optimized, r);
        assert!(res.equivalent);
        assert!(res.changes.is_empty());
    }

    #[test]
    fn removes_shadowed_same_outbound() {
        let r = vec![
            rule(domain("example.com"), Outbound::Reject),
            rule(domain("sub.example.com"), Outbound::Reject),
        ];
        let res = optimize(&r, &Outbound::Direct);
        assert_eq!(res.optimized_count, 1);
        assert!(res.equivalent);
        assert!(res.changes.iter().any(|c| c.kind == "remove-shadowed"));
    }

    #[test]
    fn keeps_shadowed_with_different_outbound() {
        let r = vec![
            rule(domain("example.com"), Outbound::Reject),
            rule(domain("sub.example.com"), Outbound::Direct),
        ];
        let res = optimize(&r, &Outbound::Direct);
        // 不能删：出口不同，删了会改变 sub.example.com 的行为
        assert_eq!(res.optimized_count, 2);
        assert!(res.equivalent);
    }

    #[test]
    fn merges_adjacent_cidr_same_outbound() {
        let r = vec![
            rule(cidr("10.0.0.0/24"), Outbound::Direct),
            rule(cidr("10.0.1.0/24"), Outbound::Direct),
        ];
        let res = optimize(&r, &Outbound::Direct);
        assert_eq!(res.optimized_count, 1);
        assert!(res.equivalent);
        assert!(res.changes.iter().any(|c| c.kind == "merge-cidr"));
    }

    #[test]
    fn does_not_merge_non_adjacent_cidr() {
        let r = vec![
            rule(cidr("10.0.0.0/24"), Outbound::Direct),
            rule(cidr("10.0.2.0/24"), Outbound::Direct),
        ];
        let res = optimize(&r, &Outbound::Direct);
        assert_eq!(res.optimized_count, 2);
    }

    #[test]
    fn normalizes_domain_case() {
        let r = vec![rule(Matcher::Domain("EXAMPLE.COM.".into()), Outbound::Direct)];
        let res = optimize(&r, &Outbound::Direct);
        assert_eq!(res.optimized[0].matcher, domain("example.com"));
        assert!(res.equivalent);
    }

    #[test]
    fn detects_inequivalence_defensively() {
        // 构造一个"人为破坏"的 after，验证 equivalent 能判 false
        let before = vec![rule(domain("example.com"), Outbound::Reject)];
        let after = vec![rule(domain("example.com"), Outbound::Direct)];
        assert!(!equivalent(&before, &after, &Outbound::Direct));
    }
}
