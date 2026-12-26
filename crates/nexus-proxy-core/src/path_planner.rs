//! 统一最优路径规划器（`R107` 硬约束 + `R108` 实测自适应选路 + `R407` / `R408`）。
//!
//! 设计原则：
//! 1. **统一抽象出口能力**：不割裂“本机直出”“网内海外出口节点”“第三方代理”“多跳中转”，
//!    全部作为 [`PathCandidate`] 进入同一个成本模型；
//! 2. **硬约束绝对优先**：先过滤 `Reject` / `region` / `fixed_exit` / `is_mobile_leaf`，
//!    候选全失效时严格返回 [`PlanDecision::FailClosed`]（绝不偷跑直连或跨区漂移）；
//! 3. **真实状态驱动**：支持 [`PathStatsTracker`] 被动 EWMA 更新（移动端 `UltraSave/Leaf`
//!    零主动探测也能收敛到最快健康路径）；
//! 4. **滞回与驻留防抖**：避免相近路径来回抖动，熔断失败可立即绕过驻留时间切换新连接。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// 候选出口/路径类型。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EgressKind {
    /// 本机直接出网（0 跳、0 代理封装开销；海外节点默认自然胜出）。
    SelfDirect,
    /// 经网内已授权出口服务器出网（如国内节点 → 海外 VPS）。
    MeshExit { node_id: String },
    /// 经第三方代理协议节点出网（Trojan / Shadowsocks / VLESS 等）。
    ProxyOutbound { name: String },
    /// 经网内中继节点多跳抵达出口（当直连出口丢包高但经 `via` 更稳更快时选中）。
    MultiHopExit { via_node: String, exit_node: String },
}

impl EgressKind {
    /// 固有跳数（用于交互延迟权重与偏好零开销直出）。
    pub fn hop_count(&self) -> u8 {
        match self {
            Self::SelfDirect => 0,
            Self::MeshExit { .. } | Self::ProxyOutbound { .. } => 1,
            Self::MultiHopExit { .. } => 2,
        }
    }
}

/// 流量特征，决定延迟/吞吐打分权重。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum FlowKind {
    /// 交互/小流（SSH、API、网页首屏）：偏重 TTFB、丢包与跳数。
    #[default]
    Interactive,
    /// 大流（下载、视频、Sync）：偏重可用吞吐与丢包。
    Bulk,
}

/// 单个候选路径的能力与属性。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathCandidate {
    /// 全局唯一候选 ID（用于滞回比对与审计日志）。
    pub id: String,
    pub kind: EgressKind,
    /// 出口所在地域（如 `"JP"` / `"US"` / `"CN"`），用于 `R107` 硬约束匹配。
    pub region: Option<String>,
    /// 该节点是否对外提供出口/中转服务（若为 `SelfDirect`，则代表本机自身）。
    pub is_exit_capable: bool,
    /// 移动端 `Leaf` 节点严禁被选作他人出口或中转跳。
    pub is_mobile_leaf: bool,
    /// 是否为计费/蜂窝网络（引入轻度代价惩罚）。
    pub metered: bool,
}

/// 候选路径的实时观测指标（可来自主动探测，也可来自被动真实流量样本）。
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct PathHealth {
    /// 平滑首字节延迟/RTT（毫秒）。
    pub ewma_ttfb_ms: f64,
    /// 丢包率 `[0.0, 1.0]`。
    pub loss_rate: f64,
    /// 连续或近期失败率 `[0.0, 1.0]`。
    pub fail_rate: f64,
    /// 估算可用吞吐（Mbit/s；未知时可为 `0.0`）。
    pub est_throughput_mbit: f64,
    /// 连续失败次数（达到熔断阈值时进入冷却）。
    pub consecutive_failures: u32,
    /// 熔断冷却截止时间（单调毫秒；`0` 表示未熔断）。
    pub cooldown_until_ms: u64,
    /// 最近样本时间戳（单调毫秒）。
    pub last_sample_ms: u64,
}

impl Default for PathHealth {
    fn default() -> Self {
        Self {
            ewma_ttfb_ms: 80.0,
            loss_rate: 0.0,
            fail_rate: 0.0,
            est_throughput_mbit: 50.0,
            consecutive_failures: 0,
            cooldown_until_ms: 0,
            last_sample_ms: 0,
        }
    }
}

impl PathHealth {
    pub fn is_in_cooldown(&self, now_ms: u64) -> bool {
        self.cooldown_until_ms > now_ms
    }

    pub fn is_stale(&self, now_ms: u64, max_age_ms: u64) -> bool {
        self.last_sample_ms == 0 || now_ms.saturating_sub(self.last_sample_ms) > max_age_ms
    }
}

/// 硬约束过滤器（先于性能打分执行）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathHardConstraints {
    /// 若为 `true`，直接拒绝（如全局 `Reject`）。
    pub reject: bool,
    /// 若指定，仅允许匹配该地域（大小写不敏感）的候选。
    pub required_region: Option<String>,
    /// 若指定，仅允许 `id == fixed_exit` 或 `MeshExit { node_id == fixed_exit }` 的候选。
    pub fixed_exit: Option<String>,
}

/// 规划器滞回与熔断参数。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PlannerConfig {
    /// 新候选必须至少比当前路径低该比例（如 `0.15` = 快/省 15%）才触发切换。
    pub hysteresis_ratio: f64,
    /// 非熔断情况下最小驻留时间（毫秒）。
    pub min_dwell_ms: u64,
    /// 样本最大有效时长（毫秒），过期样本将受到轻度不确定性惩罚。
    pub stale_after_ms: u64,
    /// 连续失败达到该次数后触发熔断冷却。
    pub circuit_break_failures: u32,
    /// 熔断冷却时长（毫秒）。
    pub cooldown_ms: u64,
    /// EWMA 平滑系数 `alpha`（新样本权重）。
    pub ewma_alpha: f64,
}

impl Default for PlannerConfig {
    fn default() -> Self {
        Self {
            hysteresis_ratio: 0.15,
            min_dwell_ms: 5_000,
            stale_after_ms: 60_000,
            circuit_break_failures: 3,
            cooldown_ms: 15_000,
            ewma_alpha: 0.3,
        }
    }
}

/// 当前正在使用的路径选择（用于滞回与驻留防抖）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveChoice {
    pub candidate_id: String,
    pub selected_at_ms: u64,
}

/// 规划器最终决策。
#[derive(Debug, Clone, PartialEq)]
pub enum PlanDecision {
    Selected {
        candidate_id: String,
        kind: EgressKind,
        cost: f64,
        reason: PlanReason,
    },
    FailClosed {
        reason: FailClosedReason,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanReason {
    /// 首个选中或原选择不再合法。
    InitialOrConstraint,
    /// 保持当前选择（满足滞回/驻留条件，避免抖动）。
    KeptByHysteresis,
    /// 新候选持续显著更优，平滑切换新连接。
    BetterPath,
    /// 原候选进入熔断冷却，立即切换至最佳健康候选。
    CircuitBreakerFailover,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailClosedReason {
    ExplicitReject,
    NoLegalCandidate,
    AllCandidatesInCooldown,
}

/// 计算单条候选路径的综合成本（越低越优）。
pub fn score_candidate(
    cand: &PathCandidate,
    health: &PathHealth,
    flow: FlowKind,
    now_ms: u64,
    cfg: &PlannerConfig,
) -> f64 {
    let ttfb = health.ewma_ttfb_ms.max(0.1);
    let loss = health.loss_rate.clamp(0.0, 1.0);
    let fail = health.fail_rate.clamp(0.0, 1.0);
    let tp = health.est_throughput_mbit.max(1.0);
    let hops = f64::from(cand.kind.hop_count());

    let base = match flow {
        FlowKind::Interactive => {
            // 交互流量：低 TTFB、低丢包、零跳优先
            ttfb + loss * 600.0 + fail * 1_000.0 + hops * 18.0
        }
        FlowKind::Bulk => {
            // 大流：高吞吐优先（折算为等价代价）、严惩丢包与失败
            let bw_cost = 1_000.0 / tp;
            bw_cost + ttfb * 0.15 + loss * 800.0 + fail * 1_200.0 + hops * 8.0
        }
    };

    let metered_penalty = if cand.metered { 35.0 } else { 0.0 };
    let stale_penalty = if health.is_stale(now_ms, cfg.stale_after_ms) {
        40.0
    } else {
        0.0
    };
    base + metered_penalty + stale_penalty
}

fn matches_hard_constraints(cand: &PathCandidate, hc: &PathHardConstraints) -> bool {
    // 移动端 Leaf 节点严禁作为他人的出口或中转跳
    if cand.is_mobile_leaf && !matches!(cand.kind, EgressKind::SelfDirect) {
        return false;
    }
    // 非本机直出候选必须具备出口能力
    if !matches!(cand.kind, EgressKind::SelfDirect) && !cand.is_exit_capable {
        return false;
    }
    if let Some(ref req_reg) = hc.required_region {
        match cand.region.as_deref() {
            Some(r) if r.eq_ignore_ascii_case(req_reg) => {}
            _ => return false,
        }
    }
    if let Some(ref fixed) = hc.fixed_exit {
        // 严格按真实出口身份匹配，绝不允许仅凭路径名 cand.id 冒充固定出口（R107 红线）。
        let ok = match &cand.kind {
            EgressKind::MeshExit { node_id } => node_id == fixed,
            EgressKind::MultiHopExit { exit_node, .. } => exit_node == fixed,
            EgressKind::ProxyOutbound { name } => name == fixed,
            EgressKind::SelfDirect => false,
        };
        if !ok {
            return false;
        }
    }
    true
}

/// 根据硬约束、真实观测指标与流量类型选出当前最优路径（纯函数、fail-closed、带滞回）。
pub fn select_optimal_path(
    hc: &PathHardConstraints,
    candidates: &[PathCandidate],
    stats: &BTreeMap<String, PathHealth>,
    flow: FlowKind,
    current: Option<&ActiveChoice>,
    now_ms: u64,
    cfg: &PlannerConfig,
) -> PlanDecision {
    if hc.reject {
        return PlanDecision::FailClosed {
            reason: FailClosedReason::ExplicitReject,
        };
    }

    let mut legal_any = false;
    let mut best: Option<(&PathCandidate, f64)> = None;
    let mut current_eval: Option<(&PathCandidate, f64, bool)> = None;

    for cand in candidates {
        if !matches_hard_constraints(cand, hc) {
            continue;
        }
        legal_any = true;
        let h = stats.get(&cand.id).copied().unwrap_or_default();
        let in_cooldown = h.is_in_cooldown(now_ms);
        let cost = score_candidate(cand, &h, flow, now_ms, cfg);

        if current.is_some_and(|c| c.candidate_id == cand.id) {
            current_eval = Some((cand, cost, in_cooldown));
        }

        if in_cooldown {
            continue;
        }
        if best.is_none_or(|(_, bc)| cost < bc) {
            best = Some((cand, cost));
        }
    }

    if !legal_any {
        return PlanDecision::FailClosed {
            reason: FailClosedReason::NoLegalCandidate,
        };
    }
    let Some((best_cand, best_cost)) = best else {
        return PlanDecision::FailClosed {
            reason: FailClosedReason::AllCandidatesInCooldown,
        };
    };

    if let (Some(cur_choice), Some((cur_cand, cur_cost, cur_cooldown))) = (current, current_eval) {
        if cur_cooldown {
            return PlanDecision::Selected {
                candidate_id: best_cand.id.clone(),
                kind: best_cand.kind.clone(),
                cost: best_cost,
                reason: PlanReason::CircuitBreakerFailover,
            };
        }
        if best_cand.id == cur_cand.id {
            return PlanDecision::Selected {
                candidate_id: cur_cand.id.clone(),
                kind: cur_cand.kind.clone(),
                cost: cur_cost,
                reason: PlanReason::KeptByHysteresis,
            };
        }
        let in_dwell = now_ms.saturating_sub(cur_choice.selected_at_ms) < cfg.min_dwell_ms;
        let significant = best_cost <= cur_cost * (1.0 - cfg.hysteresis_ratio.clamp(0.0, 0.9));
        if in_dwell || !significant {
            return PlanDecision::Selected {
                candidate_id: cur_cand.id.clone(),
                kind: cur_cand.kind.clone(),
                cost: cur_cost,
                reason: PlanReason::KeptByHysteresis,
            };
        }
        return PlanDecision::Selected {
            candidate_id: best_cand.id.clone(),
            kind: best_cand.kind.clone(),
            cost: best_cost,
            reason: PlanReason::BetterPath,
        };
    }

    PlanDecision::Selected {
        candidate_id: best_cand.id.clone(),
        kind: best_cand.kind.clone(),
        cost: best_cost,
        reason: PlanReason::InitialOrConstraint,
    }
}

/// 被动真实流量采样追踪器（移动端 `UltraSave/Leaf` 无需主动测速也能收敛最优路径）。
#[derive(Debug, Clone, Default)]
pub struct PathStatsTracker {
    entries: BTreeMap<String, PathHealth>,
    cfg: PlannerConfig,
}

impl PathStatsTracker {
    pub fn new(cfg: PlannerConfig) -> Self {
        Self {
            entries: BTreeMap::new(),
            cfg,
        }
    }

    pub fn snapshot(&self) -> &BTreeMap<String, PathHealth> {
        &self.entries
    }

    /// 记录一次真实请求成功样本（延迟 / 丢包 / 估算吞吐）。
    pub fn record_success(
        &mut self,
        id: &str,
        ttfb_ms: f64,
        loss_sample: f64,
        throughput_mbit: Option<f64>,
        now_ms: u64,
    ) {
        let alpha = self.cfg.ewma_alpha.clamp(0.05, 0.95);
        let entry = self.entries.entry(id.to_string()).or_default();
        if entry.last_sample_ms == 0 {
            entry.ewma_ttfb_ms = ttfb_ms.max(0.1);
            entry.loss_rate = loss_sample.clamp(0.0, 1.0);
        } else {
            entry.ewma_ttfb_ms = entry.ewma_ttfb_ms * (1.0 - alpha) + ttfb_ms.max(0.1) * alpha;
            entry.loss_rate = entry.loss_rate * (1.0 - alpha) + loss_sample.clamp(0.0, 1.0) * alpha;
        }
        entry.fail_rate *= 1.0 - alpha;
        if let Some(tp) = throughput_mbit {
            entry.est_throughput_mbit =
                entry.est_throughput_mbit * (1.0 - alpha) + tp.max(0.1) * alpha;
        }
        entry.consecutive_failures = 0;
        entry.cooldown_until_ms = 0;
        entry.last_sample_ms = now_ms;
    }

    /// 记录一次真实请求失败样本；达到连续失败阈值时自动触发熔断冷却。
    pub fn record_failure(&mut self, id: &str, now_ms: u64) {
        let alpha = self.cfg.ewma_alpha.clamp(0.05, 0.95);
        let entry = self.entries.entry(id.to_string()).or_default();
        entry.fail_rate = entry.fail_rate * (1.0 - alpha) + alpha;
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        entry.last_sample_ms = now_ms;
        if entry.consecutive_failures >= self.cfg.circuit_break_failures {
            entry.cooldown_until_ms = now_ms.saturating_add(self.cfg.cooldown_ms);
        }
    }
}
