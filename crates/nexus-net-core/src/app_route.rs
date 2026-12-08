//! 应用 × 域名/地址段的交叉规则（R150）：四层优先级的纯逻辑判定，以及交叉规则的遮蔽审计（R151）。
//!
//! 四层，从高到低（docs/feature-points/app-domain-rules.md）：
//! 1. `.internal` 服务名字与全局硬约束：全局规则里**第一条匹配**的是「拒绝」或「出口策略」（R107 固定出口/地域）时直接生效，
//!    应用规则不能绕过；
//! 2. 这个应用的交叉规则（按配置顺序，第一条匹配的生效）；
//! 3. 这个应用的整应用默认动作（`app_routes`，Android 上还有本机按应用出口 R112）；
//! 4. 其余全局规则（第一条匹配的生效），都不匹配时是默认公网出站（R142）。
//!
//! 应用归属的识别（Android 连接所属 UID、Linux 受管服务的独立网络命名空间）和「归属不明一律拒绝」由运行时负责，
//! 这里只在已经知道是哪个应用之后排定层次。

use crate::route::{self, AuditIssue, AuditKind, Decision, Matcher, Outbound, Rule};
use crate::Target;
use serde::{Deserialize, Serialize};

/// 判定落在哪一层。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Layer {
    /// 第 1 层：`.internal` 服务名字，或全局拒绝 / 出口策略规则。
    Hard,
    /// 第 2 层：应用 × 域名/地址段交叉规则。
    AppDomain,
    /// 第 3 层：整应用默认动作。
    AppDefault,
    /// 第 4 层：其余全局规则或默认公网出站。
    Global,
}

impl Layer {
    /// 层次编号（1–4），与文档一致。
    pub fn number(self) -> u8 {
        match self {
            Layer::Hard => 1,
            Layer::AppDomain => 2,
            Layer::AppDefault => 3,
            Layer::Global => 4,
        }
    }

    /// 给人看的层次名。
    pub fn label(self) -> &'static str {
        match self {
            Layer::Hard => "内部服务与全局硬约束",
            Layer::AppDomain => "应用内按域名/地址段的规则",
            Layer::AppDefault => "应用的整体出口",
            Layer::Global => "全局规则与默认出站",
        }
    }
}

/// 分层判定的结果。交叉规则和整应用动作命中时 `decision` 是 `Decision::Default(动作)`。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layered {
    pub layer: Layer,
    pub decision: Decision,
    /// 第 2 层命中时，交叉规则在全部交叉规则里的位置（从 0 开始，与 `nexus route app ls` 的编号差 1）。
    pub app_rule: Option<usize>,
}

/// 「拒绝」和「出口策略」是全局硬约束：应用规则不能绕过。
pub fn is_hard(outbound: &Outbound) -> bool {
    matches!(outbound, Outbound::Reject | Outbound::Policy(_))
}

/// 全局判定是否属于第 1 层。
pub fn global_is_hard(decision: &Decision) -> bool {
    match decision {
        Decision::Service { .. } | Decision::Device { .. } | Decision::BadInternalName => true,
        Decision::Rule { outbound, .. } => is_hard(outbound),
        Decision::Default(_) => false,
    }
}

/// 四层判定。`app_rules` 是**这个应用**的交叉规则（位置, 规则），按配置顺序；`app_default` 是它的整应用动作。
/// 没有识别出应用时两者都为空，结果就是全局判定。
pub fn decide_layered<'a>(
    target: &Target,
    global: &[Rule],
    default: &Outbound,
    app_rules: impl IntoIterator<Item = (usize, &'a Rule)>,
    app_default: Option<&Outbound>,
) -> Layered {
    let decision = route::decide_with_default(target, global, default);
    if global_is_hard(&decision) {
        return Layered { layer: Layer::Hard, decision, app_rule: None };
    }
    for (index, rule) in app_rules {
        if rule.matcher.matches(target) {
            return Layered {
                layer: Layer::AppDomain,
                decision: Decision::Default(rule.outbound.clone()),
                app_rule: Some(index),
            };
        }
    }
    if let Some(outbound) = app_default {
        return Layered { layer: Layer::AppDefault, decision: Decision::Default(outbound.clone()), app_rule: None };
    }
    Layered { layer: Layer::Global, decision, app_rule: None }
}

/// `broad` 能匹配的目标是否包含 `narrow` 能匹配的全部目标。
fn covers(broad: &Matcher, narrow: &Matcher) -> bool {
    broad == narrow || route::matcher_covers(broad, narrow)
}

/// 两个匹配器是否可能匹配同一个目标。域名和地址段互不相交：连接的目标要么是名字（含临时地址反查回的名字），要么是地址。
pub fn overlaps(a: &Matcher, b: &Matcher) -> bool {
    covers(a, b) || covers(b, a)
}

/// 审计交叉规则（R151）。`app_rules` 是全部交叉规则（应用的显示名, 规则），按配置顺序；
/// 问题里的 `rule_index` / `shadowed_by` 对同一应用的遮蔽是交叉规则编号（从 1 开始，与 `nexus route app ls` 一致），
/// 对全局遮蔽 `shadowed_by` 是全局规则编号（与 `nexus route ls` 一致）。
pub fn audit_app_rules(global: &[Rule], app_rules: &[(String, Rule)]) -> Vec<AuditIssue> {
    let mut issues = Vec::new();
    for (i, (app, rule)) in app_rules.iter().enumerate() {
        let idx = i + 1;
        // 先报全局硬约束的完全遮蔽：无论同一应用前面有什么规则，这条都永不生效，这是用户最该知道的原因。
        let mask = global_mask(idx, app, rule, global);
        if let Some(issue) = mask.as_ref().filter(|issue| issue.kind == AuditKind::AppMaskedByGlobal) {
            issues.push(issue.clone());
            continue;
        }
        let mut found = false;
        for (j, (prev_app, prev)) in app_rules[..i].iter().enumerate() {
            if prev_app != app {
                continue;
            }
            let prev_idx = j + 1;
            if prev.matcher == rule.matcher {
                issues.push(AuditIssue {
                    rule_index: idx,
                    kind: AuditKind::AppDuplicate,
                    shadowed_by: Some(prev_idx),
                    message: format!(
                        "应用规则第 {idx} 条（{app} · {}）与第 {prev_idx} 条完全重复，永不生效",
                        rule.matcher
                    ),
                });
                found = true;
                break;
            }
            if route::matcher_covers(&prev.matcher, &rule.matcher) {
                issues.push(AuditIssue {
                    rule_index: idx,
                    kind: AuditKind::AppShadowed,
                    shadowed_by: Some(prev_idx),
                    message: format!(
                        "应用规则第 {idx} 条（{app} · {}）被同一应用的第 {prev_idx} 条（{}）完全遮蔽，永不可达",
                        rule.matcher, prev.matcher
                    ),
                });
                found = true;
                break;
            }
        }
        if found {
            continue;
        }
        if let Some(issue) = mask {
            issues.push(issue);
        }
    }
    issues
}

/// 交叉规则被全局硬约束挡住的情况：第一条与它相交的全局规则完全覆盖它且是硬约束时完全遮蔽；
/// 否则只要有相交的硬约束先于覆盖它的普通规则出现，就是部分遮蔽。
fn global_mask(idx: usize, app: &str, rule: &Rule, global: &[Rule]) -> Option<AuditIssue> {
    let mut partial: Option<usize> = None;
    let mut soft_before = false;
    for (j, g) in global.iter().enumerate() {
        if !overlaps(&g.matcher, &rule.matcher) {
            continue;
        }
        let hard = is_hard(&g.outbound);
        if covers(&g.matcher, &rule.matcher) {
            if hard && partial.is_none() && !soft_before {
                return Some(AuditIssue {
                    rule_index: idx,
                    kind: AuditKind::AppMaskedByGlobal,
                    shadowed_by: Some(j + 1),
                    message: format!(
                        "应用规则第 {idx} 条（{app} · {}）永不生效：全局第 {} 条规则（{} → {}）是全局硬约束，优先于应用规则",
                        rule.matcher,
                        j + 1,
                        g.matcher,
                        g.outbound
                    ),
                });
            }
            if hard && partial.is_none() {
                partial = Some(j);
            }
            break;
        }
        if hard {
            partial.get_or_insert(j);
        } else {
            soft_before = true;
        }
    }
    let j = partial?;
    let g = &global[j];
    Some(AuditIssue {
        rule_index: idx,
        kind: AuditKind::AppPartiallyMasked,
        shadowed_by: Some(j + 1),
        message: format!(
            "应用规则第 {idx} 条（{app} · {}）与全局第 {} 条规则（{} → {}）重叠的部分按全局硬约束处理，不按应用规则",
            rule.matcher,
            j + 1,
            g.matcher,
            g.outbound
        ),
    })
}

#[cfg(test)]
mod tests {
    // covers: R150, R151
    use super::*;

    fn rule(m: &str, outbound: Outbound) -> Rule {
        let matcher = if m.contains('/') {
            Matcher::parse_cidr(m).unwrap()
        } else if let Some(d) = m.strip_prefix("exact:") {
            Matcher::parse_domain_exact(d).unwrap()
        } else {
            Matcher::parse_domain(m).unwrap()
        };
        Rule { matcher, outbound }
    }

    fn t(s: &str) -> Target {
        Target::parse(s).unwrap()
    }

    fn exit(d: &str) -> Outbound {
        Outbound::Exit(d.into())
    }

    /// FP-R150-01/02/03/05：四层顺序。
    #[test]
    fn four_layers_in_order() {
        let global = vec![
            rule("blocked.example.com", Outbound::Reject),
            rule("jp.example.com", Outbound::Policy("jp-only".into())),
            rule("example.com", Outbound::Direct),
            rule("other.test", exit("office")),
        ];
        let app = [rule("example.com", exit("home")), rule("203.0.113.0/24", Outbound::Reject)];
        let app_rules = || app.iter().enumerate();
        let browser_default = Outbound::Direct;
        let d = |target: &str, with_app: bool| {
            if with_app {
                decide_layered(&t(target), &global, &Outbound::Direct, app_rules(), Some(&browser_default))
            } else {
                decide_layered(&t(target), &global, &Outbound::Direct, std::iter::empty(), None)
            }
        };

        // 第 2 层：浏览器访问 example.com 走 home，压过全局「example.com 直连」。
        let hit = d("www.example.com:443", true);
        assert_eq!(hit.layer, Layer::AppDomain);
        assert_eq!(hit.decision, Decision::Default(exit("home")));
        assert_eq!(hit.app_rule, Some(0));
        // 地址段交叉规则。
        assert_eq!(d("203.0.113.9:443", true).app_rule, Some(1));
        // 第 3 层：浏览器的其他流量按整应用动作直连，不落到全局的 other.test → office。
        let other = d("other.test:443", true);
        assert_eq!(other.layer, Layer::AppDefault);
        assert_eq!(other.decision, Decision::Default(Outbound::Direct));
        // 第 1 层：全局拒绝与出口策略压过交叉规则。
        let blocked = d("a.blocked.example.com:443", true);
        assert_eq!(blocked.layer, Layer::Hard);
        assert_eq!(blocked.decision, Decision::Rule { index: 0, outbound: Outbound::Reject });
        let jp = d("jp.example.com:443", true);
        assert_eq!(jp.layer, Layer::Hard);
        assert_eq!(jp.decision, Decision::Rule { index: 1, outbound: Outbound::Policy("jp-only".into()) });
        // `.internal` 永远是第 1 层。
        assert_eq!(d("web.home.internal:80", true).layer, Layer::Hard);
        assert_eq!(d("a.b.bad.internal:80", true).decision, Decision::BadInternalName);
        // R159：设备地址同样是第 1 层，应用规则不能改写。
        let device = d("home.internal:47984", true);
        assert_eq!((device.layer, device.decision), (Layer::Hard, Decision::Device { device: "home".into() }));
        // 第 4 层：其他应用（没有交叉规则、没有整应用动作）访问 example.com 照全局。
        let others = d("www.example.com:443", false);
        assert_eq!(others.layer, Layer::Global);
        assert_eq!(others.decision, Decision::Rule { index: 2, outbound: Outbound::Direct });
        assert_eq!(d("nothing.test:443", false).decision, Decision::Default(Outbound::Direct));
    }

    /// 没有整应用动作时，未命中交叉规则的流量落到第 4 层（全局规则与默认出站）。
    #[test]
    fn without_app_default_falls_through_to_global() {
        let global = vec![rule("other.test", exit("office"))];
        let app = [rule("example.com", exit("home"))];
        let res = decide_layered(&t("other.test:443"), &global, &Outbound::Reject, app.iter().enumerate(), None);
        assert_eq!(res.layer, Layer::Global);
        assert_eq!(res.decision, Decision::Rule { index: 0, outbound: exit("office") });
        let res = decide_layered(&t("nothing.test:443"), &global, &Outbound::Reject, app.iter().enumerate(), None);
        assert_eq!(res.decision, Decision::Default(Outbound::Reject));
        // 交叉规则第一条匹配的生效。
        let app = [rule("exact:a.example.com", Outbound::Direct), rule("example.com", exit("home"))];
        let res = decide_layered(&t("a.example.com:443"), &[], &Outbound::Direct, app.iter().enumerate(), None);
        assert_eq!(res.app_rule, Some(0));
        let res = decide_layered(&t("b.a.example.com:443"), &[], &Outbound::Direct, app.iter().enumerate(), None);
        assert_eq!(res.app_rule, Some(1));
    }

    #[test]
    fn layers_are_numbered_like_the_documentation() {
        assert_eq!(
            [Layer::Hard, Layer::AppDomain, Layer::AppDefault, Layer::Global].map(Layer::number),
            [1, 2, 3, 4]
        );
    }

    /// FP-R151-01/02/03：同一应用的重复/遮蔽、全局硬约束的完全与部分遮蔽。
    #[test]
    fn audit_finds_shadowed_and_masked_app_rules() {
        let global = vec![
            rule("ads.test", Outbound::Reject),
            rule("sub.example.com", Outbound::Policy("jp-only".into())),
            rule("10.0.0.0/8", Outbound::Reject),
        ];
        let b = "browser.service".to_string();
        let o = "other.service".to_string();
        let app = vec![
            (b.clone(), rule("example.com", exit("home"))),     // 1：部分被全局第 2 条挡住
            (b.clone(), rule("exact:x.example.com", Outbound::Direct)), // 2：被第 1 条遮蔽
            (b.clone(), rule("example.com", Outbound::Direct)), // 3：与第 1 条重复
            (o.clone(), rule("example.com", Outbound::Direct)), // 4：别的应用，不算重复
            (b.clone(), rule("cdn.ads.test", exit("home"))),    // 5：被全局第 1 条完全遮蔽
            (b.clone(), rule("10.1.0.0/16", exit("home"))),     // 6：被全局第 3 条完全遮蔽
            (b.clone(), rule("192.0.2.0/24", exit("home"))),    // 7：没问题
        ];
        let issues = audit_app_rules(&global, &app);
        let kinds: Vec<_> = issues.iter().map(|i| (i.rule_index, i.kind, i.shadowed_by)).collect();
        assert_eq!(
            kinds,
            vec![
                (1, AuditKind::AppPartiallyMasked, Some(2)),
                (2, AuditKind::AppShadowed, Some(1)),
                (3, AuditKind::AppDuplicate, Some(1)),
                (4, AuditKind::AppPartiallyMasked, Some(2)),
                (5, AuditKind::AppMaskedByGlobal, Some(1)),
                (6, AuditKind::AppMaskedByGlobal, Some(3)),
            ]
        );
        assert!(issues[4].message.contains("永不生效"), "{}", issues[4].message);
        assert!(issues[4].message.contains("全局硬约束"), "{}", issues[4].message);
    }

    /// 前面有普通规则先接住一部分时，后面的硬约束只算部分遮蔽；普通规则完全覆盖后，后面的硬约束不再相关。
    #[test]
    fn audit_respects_global_first_match_order() {
        let a = "browser.service".to_string();
        let soft_first = vec![rule("exact:www.example.com", Outbound::Direct), rule("example.com", Outbound::Reject)];
        let issues = audit_app_rules(&soft_first, &[(a.clone(), rule("example.com", exit("home")))]);
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].kind, AuditKind::AppPartiallyMasked);
        let soft_covers = vec![rule("example.com", Outbound::Direct), rule("example.com", Outbound::Reject)];
        assert!(audit_app_rules(&soft_covers, &[(a.clone(), rule("www.example.com", exit("home")))]).is_empty());
        // 同一应用前面的规则覆盖它、全局硬约束也完全挡住它时，先报全局遮蔽（永不生效的根本原因）。
        let both = vec![rule("ads.test", Outbound::Reject)];
        let issues = audit_app_rules(
            &both,
            &[(a.clone(), rule("test", exit("home"))), (a.clone(), rule("cdn.ads.test", Outbound::Direct))],
        );
        assert_eq!(issues.iter().map(|i| (i.rule_index, i.kind)).collect::<Vec<_>>(), vec![
            (1, AuditKind::AppPartiallyMasked),
            (2, AuditKind::AppMaskedByGlobal),
        ]);
        // 精确域名的全局拒绝挡住同名的精确交叉规则。
        let exact = vec![rule("exact:www.example.com", Outbound::Reject)];
        let issues = audit_app_rules(&exact, &[(a, rule("exact:www.example.com", exit("home")))]);
        assert_eq!(issues[0].kind, AuditKind::AppMaskedByGlobal);
    }

    #[test]
    fn domains_and_cidrs_never_overlap() {
        let d = Matcher::parse_domain("example.com").unwrap();
        let c = Matcher::parse_cidr("0.0.0.0/0").unwrap();
        assert!(!overlaps(&d, &c));
        assert!(overlaps(&d, &Matcher::parse_domain_exact("a.example.com").unwrap()));
        assert!(!overlaps(&Matcher::parse_domain_exact("a.example.com").unwrap(), &Matcher::parse_domain_exact("b.example.com").unwrap()));
    }
}
