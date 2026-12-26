//! 单进程统一单次决策安全管线（R408 / F408-1, F408-2）。
//!
//! 严格安全不变量（继承 `AGENTS.md` §5）：
//! - **Layer 0（不可被第三方机场订阅覆盖的安全底座）**：
//!   1. 未知/冲突 UID → 严格 `RejectFailClosed`；
//!   2. `.internal` → 永远走网内 Mesh，绝不外泄给机场出站；
//!   3. 全局 `Reject` → 永远拒绝；
//!   4. R107 硬约束策略（`region` / `fixed_exit` / `require_stable_egress`）→ **先选合法出口，再做延迟优化**；
//!      若无满足约束的健康出口，严格 `RejectFailClosed`，绝不静默降级 `Direct`！
//! - **Layer 1**：App × 域名/SNI/CIDR 交叉规则；
//! - **Layer 2**：App 整应用策略；
//! - **Layer 3**：网内 L3 虚拟 IP / 子网代理 CIDR；
//! - **Layer 4**：编译后的 Clash/Mihomo 规则引擎 + 策略组 + 非阻塞 R108 自适应。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::rules::{
    select_from_group_with_rr, CachedHealth, CompiledRuleEngine, MatchContext, ProxyGroupSpec,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitCandidate {
    pub id: String,
    pub region: String,
    pub stable_egress: bool,
    pub healthy: bool,
    pub rtt_ms: u32,
}

/// R107 出口硬约束策略（绝对优先于任何延迟优化与机场订阅）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct R107HardPolicy {
    pub name: String,
    pub fixed_exit: Option<String>,
    pub region: Option<String>,
    pub require_stable_egress: bool,
}

impl R107HardPolicy {
    /// 仅从满足硬约束且健康的候选中择优；候选为空返回 `None`（调用方必须 fail-closed）。
    pub fn select_exit<'a>(&self, candidates: &'a [ExitCandidate]) -> Option<&'a ExitCandidate> {
        candidates
            .iter()
            .filter(|c| c.healthy)
            .filter(|c| {
                self.fixed_exit
                    .as_deref()
                    .is_none_or(|fx| c.id.eq_ignore_ascii_case(fx))
            })
            .filter(|c| {
                self.region
                    .as_deref()
                    .is_none_or(|rg| c.region.eq_ignore_ascii_case(rg))
            })
            .filter(|c| !self.require_stable_egress || c.stable_egress)
            .min_by_key(|c| (c.rtt_ms, c.id.as_str()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppRuleTarget {
    Direct,
    Reject,
    MeshExit(String),
    R107Policy(String),
    ProxyOutbound(String),
}

/// App × 域名后缀交叉规则（Layer 1）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppCrossRule {
    pub app_package: String,
    pub domain_suffix: String,
    pub target: AppRuleTarget,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UidTrustState {
    /// 已解析出可信应用包名 / 进程名。
    Known,
    /// 不需要按应用分流（如非全接管模式）。
    NotRequired,
    /// 未知或冲突 UID（必须 fail-closed）。
    UnknownOrConflicting,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnifiedDecision {
    MeshInternal,
    Direct,
    MeshExit(String),
    ProxyOutbound(Vec<String>),
    RejectByRule,
    RejectFailClosed(FailClosedReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailClosedReason {
    UnknownOrConflictingUid,
    R107NoEligibleExit,
    UnknownPolicy,
}

/// 单进程统一安全决策配置快照。
pub struct UnifiedPolicyEngine {
    pub global_reject_suffixes: Vec<String>,
    pub global_r107_domain_rules: Vec<(String, String)>, // (domain_suffix, policy_name)
    pub r107_policies: BTreeMap<String, R107HardPolicy>,
    pub app_cross_rules: Vec<AppCrossRule>,
    pub app_whole_rules: BTreeMap<String, AppRuleTarget>,
    pub proxy_groups: BTreeMap<String, ProxyGroupSpec>,
    pub selected_overrides: BTreeMap<String, String>,
    pub clash_engine: CompiledRuleEngine,
    pub default_action: String,
}

impl UnifiedPolicyEngine {
    /// 单次决定一条入站流量的最终去向（无任何阻塞 I/O 或同步探测）。
    pub fn decide(
        &self,
        ctx: &MatchContext<'_>,
        uid_state: UidTrustState,
        exits: &[ExitCandidate],
        proxy_health: &BTreeMap<String, CachedHealth>,
        flow_hash: u64,
    ) -> UnifiedDecision {
        self.decide_with_rr(ctx, uid_state, exits, proxy_health, flow_hash, flow_hash)
    }

    /// 区分一致性哈希 `flow_hash` 与轮询游标 `rr_seq` 的统一决策入口。
    pub fn decide_with_rr(
        &self,
        ctx: &MatchContext<'_>,
        uid_state: UidTrustState,
        exits: &[ExitCandidate],
        proxy_health: &BTreeMap<String, CachedHealth>,
        flow_hash: u64,
        rr_seq: u64,
    ) -> UnifiedDecision {
        // Layer 0a: 未知/冲突 UID 严格 fail-closed
        if uid_state == UidTrustState::UnknownOrConflicting {
            return UnifiedDecision::RejectFailClosed(FailClosedReason::UnknownOrConflictingUid);
        }

        let domain_norm = ctx
            .domain
            .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase());

        // Layer 0b: 全局 Reject（优先于 `.internal` 与 R107，被全局拒绝的内部域名也绝不拨桥）
        if let Some(ref d) = domain_norm {
            if self
                .global_reject_suffixes
                .iter()
                .any(|s| domain_matches_suffix(d, s))
            {
                return UnifiedDecision::RejectByRule;
            }
            // Layer 0c: 未被全局拒绝的 `.internal` 永远优先走网内 Mesh，绝不可被机场订阅劫持
            if d == "internal" || d.ends_with(".internal") {
                return UnifiedDecision::MeshInternal;
            }
            // Layer 0d: 全局 R107 硬约束策略（绝不可被订阅绕过）
            for (suffix, pol_name) in &self.global_r107_domain_rules {
                if domain_matches_suffix(d, suffix) {
                    return self.resolve_r107(pol_name, exits);
                }
            }
        }

        // Layer 1: App × 域名/SNI 交叉规则
        if let (Some(pkg), Some(ref d)) = (ctx.app_package, &domain_norm) {
            for r in &self.app_cross_rules {
                if r.app_package.eq_ignore_ascii_case(pkg)
                    && domain_matches_suffix(d, &r.domain_suffix)
                {
                    return self.resolve_app_target(
                        &r.target,
                        exits,
                        proxy_health,
                        flow_hash,
                        rr_seq,
                    );
                }
            }
        }

        // Layer 2: App 整应用策略
        if let Some(pkg) = ctx.app_package {
            if let Some(target) = self.app_whole_rules.get(pkg) {
                return self.resolve_app_target(target, exits, proxy_health, flow_hash, rr_seq);
            }
        }

        // Layer 3/4: Clash/Mihomo 规则引擎 + 策略组 + 非阻塞 R108
        let action = self
            .clash_engine
            .match_request(ctx)
            .map(|(_, a)| a)
            .unwrap_or(self.default_action.as_str());
        self.resolve_action_name(action, exits, proxy_health, flow_hash, rr_seq)
    }

    fn resolve_r107(&self, policy_name: &str, exits: &[ExitCandidate]) -> UnifiedDecision {
        let Some(policy) = self.r107_policies.get(policy_name) else {
            return UnifiedDecision::RejectFailClosed(FailClosedReason::UnknownPolicy);
        };
        match policy.select_exit(exits) {
            Some(chosen) => UnifiedDecision::MeshExit(chosen.id.clone()),
            None => UnifiedDecision::RejectFailClosed(FailClosedReason::R107NoEligibleExit),
        }
    }

    fn resolve_app_target(
        &self,
        target: &AppRuleTarget,
        exits: &[ExitCandidate],
        proxy_health: &BTreeMap<String, CachedHealth>,
        flow_hash: u64,
        rr_seq: u64,
    ) -> UnifiedDecision {
        match target {
            AppRuleTarget::Direct => UnifiedDecision::Direct,
            AppRuleTarget::Reject => UnifiedDecision::RejectByRule,
            AppRuleTarget::MeshExit(dev) => UnifiedDecision::MeshExit(dev.clone()),
            AppRuleTarget::R107Policy(pol) => self.resolve_r107(pol, exits),
            AppRuleTarget::ProxyOutbound(name) => {
                self.resolve_action_name(name, exits, proxy_health, flow_hash, rr_seq)
            }
        }
    }

    fn resolve_action_name(
        &self,
        action: &str,
        exits: &[ExitCandidate],
        proxy_health: &BTreeMap<String, CachedHealth>,
        flow_hash: u64,
        rr_seq: u64,
    ) -> UnifiedDecision {
        if action.eq_ignore_ascii_case("DIRECT") {
            return UnifiedDecision::Direct;
        }
        if action.eq_ignore_ascii_case("REJECT") || action.eq_ignore_ascii_case("REJECT-DROP") {
            return UnifiedDecision::RejectByRule;
        }
        if let Some(pol_name) = action.strip_prefix("POLICY:") {
            return self.resolve_r107(pol_name, exits);
        }
        if let Some(group) = self.proxy_groups.get(action) {
            let ov = self.selected_overrides.get(action).map(String::as_str);
            if let Some(chain) =
                select_from_group_with_rr(group, ov, proxy_health, flow_hash, rr_seq)
            {
                return UnifiedDecision::ProxyOutbound(
                    chain.into_iter().map(str::to_string).collect(),
                );
            }
            return UnifiedDecision::RejectFailClosed(FailClosedReason::UnknownPolicy);
        }
        UnifiedDecision::ProxyOutbound(vec![action.to_string()])
    }
}

fn domain_matches_suffix(host_lower: &str, suffix: &str) -> bool {
    let s = suffix.trim().trim_end_matches('.').to_ascii_lowercase();
    host_lower == s || host_lower.ends_with(&format!(".{s}"))
}
