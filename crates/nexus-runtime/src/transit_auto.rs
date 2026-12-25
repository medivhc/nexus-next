//! 自动转接与自动选路（R184/R252）：当前选中路径（中继或直连）持续偏慢时，
//! 评估经共同邻居转接的预测往返，收益达标才自动申请；授权到期前续期；
//! 转接路径不再承载流量时放弃路由、释放转接节点名额。候选按「本机→转接节点」
//! 与「转接节点→目标」往返之和排序，数据面由路径选择器按实测 RTT 裁决
//! （make-before-break：旧路径全程保留，选路失败不影响现有连接）。
//!
//! 这里只做决定（纯状态机，便于虚拟时间测试）；发请求、记事件在 `connectivity.rs`。
//! 所有计时只用本地 `now` 且用 saturating 运算：时钟回拨只会延长等待、
//! 不会提前切换；候选 RTT 是时长量，与通告发布者的时钟无关。

use nexus_core_proto::NodeId;
use std::collections::{HashMap, HashSet, VecDeque};

/// 自动转接的参数。默认值可由环境变量覆盖（测试与现场调参用）：
/// `NEXUS_TRANSIT_AUTO=0` 关闭；`NEXUS_TRANSIT_AUTO_PERIOD_MS` 检查间隔；
/// `NEXUS_TRANSIT_AUTO_GRACE_MS` 当前路径持续偏慢多久后才评估；
/// `NEXUS_TRANSIT_AUTO_MIN_RTT_MS` 当前 RTT 低于此值不评估（收益不可能达标）；
/// `NEXUS_TRANSIT_TTL_MS` 请求的授权时长。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TransitAutoSettings {
    pub enabled: bool,
    pub period_ms: u64,
    /// 周期是否由环境变量显式覆盖（R281）：显式覆盖优先于电源模式档位。
    pub period_from_env: bool,
    pub relay_grace_ms: u64,
    pub ttl_ms: u64,
    pub backoff_min_ms: u64,
    pub backoff_max_ms: u64,
    /// R252：当前选中路径 RTT 低于此值不评估转接。
    pub min_current_rtt_ms: u32,
    /// R252：预测收益至少这么多毫秒、且至少占当前 RTT 的 `benefit_percent`% 才拨号。
    pub benefit_min_ms: u32,
    pub benefit_percent: u32,
    /// R252：路由因未被选用而放弃后，同一目标多久内不再评估（防抖驻留）。
    pub dwell_ms: u64,
    /// R252：评估后收益不达标，多久内不重复查询候选（当前路径明显恶化可提前）。
    pub eval_cooldown_ms: u64,
    /// R252：选中路径持续不是转接多久后放弃路由（须大于选择器驻留，避免误杀刚建的路径）。
    pub unused_drop_ms: u64,
    /// R290：无任何活跃路径的目标观察满多久后进入可用性恢复评估。
    pub missing_grace_ms: u64,
    /// R290：每个 tick 最多处理的缺失路径目标数。
    pub missing_targets_per_tick: usize,
    /// R296：自动 transit 每节点每分钟新建上限（全局节流）。
    pub new_limit_per_minute: usize,
    /// R296：同一对端（目标）新建转接后的冷却时间。
    pub peer_cooldown_ms: u64,
}

impl Default for TransitAutoSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            period_ms: 5_000,
            period_from_env: false,
            relay_grace_ms: 5_000,
            ttl_ms: 10 * 60_000,
            backoff_min_ms: 30_000,
            backoff_max_ms: 5 * 60_000,
            min_current_rtt_ms: 50,
            benefit_min_ms: 20,
            benefit_percent: 20,
            dwell_ms: 60_000,
            eval_cooldown_ms: 60_000,
            unused_drop_ms: 30_000,
            missing_grace_ms: 15_000,
            missing_targets_per_tick: 2,
            new_limit_per_minute: 4,
            peer_cooldown_ms: 120_000,
        }
    }
}

impl TransitAutoSettings {
    pub(crate) fn from_env() -> Self {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    pub(crate) fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Self {
        let mut s = Self::default();
        let num = |k: &str| get(k).and_then(|v| v.trim().parse::<u64>().ok());
        if let Some(v) = get("NEXUS_TRANSIT_AUTO") {
            s.enabled = !matches!(v.trim(), "0" | "false" | "off" | "no");
        }
        if let Some(v) = num("NEXUS_TRANSIT_AUTO_PERIOD_MS") {
            s.period_ms = v.max(100);
            s.period_from_env = true;
        }
        if let Some(v) = num("NEXUS_TRANSIT_AUTO_GRACE_MS") {
            s.relay_grace_ms = v;
        }
        if let Some(v) = num("NEXUS_TRANSIT_AUTO_MIN_RTT_MS") {
            s.min_current_rtt_ms = v.min(u64::from(u32::MAX)) as u32;
        }
        if let Some(v) = num("NEXUS_TRANSIT_TTL_MS") {
            s.ttl_ms = v.max(1_000);
        }
        if let Some(v) = num("NEXUS_TRANSIT_AUTO_MISSING_GRACE_MS") {
            s.missing_grace_ms = v;
        }
        if let Some(v) = num("NEXUS_TRANSIT_AUTO_NEW_PER_MIN") {
            s.new_limit_per_minute = v.min(usize::MAX as u64) as usize;
        }
        if let Some(v) = num("NEXUS_TRANSIT_AUTO_PEER_COOLDOWN_MS") {
            s.peer_cooldown_ms = v;
        }
        s
    }
}

/// 生效的自动转接 tick 周期（R281）：环境变量显式覆盖优先，否则由电源模式策略给出
/// （移动端平衡 30s、省电 90s、实时 5s；桌面默认 5s）。
pub(crate) fn effective_period_ms(settings: &TransitAutoSettings, policy_period_ms: u64) -> u64 {
    if settings.period_from_env { settings.period_ms } else { policy_period_ms }
}

/// 授权续期检查点（TTL 的 70%）到 TTL 到期之间的最坏缺口（毫秒，R281）：
/// `ttl_ms - (ttl_ms * 7 / 10 + tick_period_ms)`，测试据此证明降频不会让续期过期。
#[cfg(test)]
pub(crate) fn renew_checkpoint_gap_ms(ttl_ms: u64, tick_period_ms: u64) -> u64 {
    let checkpoint = ttl_ms.saturating_mul(7) / 10;
    ttl_ms.saturating_sub(checkpoint.saturating_add(tick_period_ms))
}

/// 一次检查的结论。
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct TransitPlan {
    /// R252：需要评估转接收益的目标及当前选中路径 RTT（收益达标才真正拨号）。
    pub evaluate: Vec<(NodeId, Option<u32>)>,
    /// 需要续期的 (目标, 转接节点)。
    pub renew: Vec<(NodeId, NodeId)>,
    /// 放弃这条转接路由（不再续期、释放转接节点名额；现有连接不受影响）。
    pub drop: Vec<NodeId>,
    /// R290：当前没有任何活跃路径的成员目标（已过 missing grace，每 tick 有界）。
    pub missing: Vec<NodeId>,
}

#[derive(Clone, Copy, Debug)]
struct Grant {
    via: NodeId,
    granted_at: u64,
    ttl_ms: u64,
    renewing: bool,
}

#[derive(Default, Debug)]
pub(crate) struct TransitAuto {
    /// 目标的选中路径从什么时候起持续偏慢（中继/直连且 RTT 达评估门限）。
    slow_since: HashMap<NodeId, u64>,
    /// 有转接路由、但选中路径从什么时候起持续不是转接（转接没在承载）。
    unused_since: HashMap<NodeId, u64>,
    /// 评估冷却：(下次可再评估的时刻, 评估时的当前 RTT)。
    eval_cooldown: HashMap<NodeId, (u64, Option<u32>)>,
    /// 防抖驻留：目标在此时刻前不再评估。
    dwell_until: HashMap<NodeId, u64>,
    /// 失败退避：(下次可以再试的时刻, 当前退避时长)。
    backoff: HashMap<NodeId, (u64, u64)>,
    /// 本机作为发起方拿到的转接授权。
    grants: HashMap<NodeId, Grant>,
    /// 正在评估/请求中的目标（避免重复发起）。
    pending: HashSet<NodeId>,
    /// R252：自动评估建立的路由。回收（unused/via 掉线）只作用于这些；
    /// 手动 `transit connect` 的路由不被自动拆掉，只按原逻辑续期。
    auto_routes: HashSet<NodeId>,
    /// R290：无活跃路径成员的连续观察起点与轮转游标（有界每 tick 处理数）。
    missing_since: HashMap<NodeId, u64>,
    missing_cursor: usize,
    /// R296：最近 60 秒内自动 transit 新建成功时间（全局节流）。
    new_grants: VecDeque<u64>,
    /// R296：同一对端（目标）冷却到期时刻。
    peer_cooldown: HashMap<NodeId, u64>,
    /// R296：拒绝退避共享：(到期时刻, 当前退避时长)。
    shared_denial: Option<(u64, u64)>,
}

impl TransitAuto {
    /// R296：维护 60 秒滑动窗口、清理过期冷却，判断该目标此刻是否允许发起新的自动 transit。
    fn can_auto_establish_with(
        &mut self,
        now: u64,
        settings: &TransitAutoSettings,
        target: NodeId,
        reserved: usize,
    ) -> bool {
        self.new_grants.retain(|at| now.saturating_sub(*at) < 60_000);
        if self
            .shared_denial
            .is_some_and(|(until, _)| now < until)
        {
            return false;
        }
        if self
            .peer_cooldown
            .get(&target)
            .is_some_and(|until| now < *until)
        {
            return false;
        }
        let limit = settings.new_limit_per_minute;
        limit == 0 || self.new_grants.len() + reserved < limit
    }

    #[cfg(test)]
    fn can_auto_establish(&mut self, now: u64, settings: &TransitAutoSettings, target: NodeId) -> bool {
        self.can_auto_establish_with(now, settings, target, 0)
    }

    /// R296：一次自动 transit 新建成功：计入每分钟上限并设置同对端冷却。
    pub(crate) fn note_new_establishment(&mut self, now: u64, settings: &TransitAutoSettings, target: NodeId) {
        self.new_grants
            .retain(|at| now.saturating_sub(*at) < 60_000);
        self.new_grants.push_back(now);
        self.peer_cooldown
            .insert(target, now.saturating_add(settings.peer_cooldown_ms));
        self.shared_denial = None;
    }

    /// R296：一次服务端拒绝/排队：共享退避 30s 起翻倍，封顶 settings.backoff_max_ms。
    pub(crate) fn note_shared_denial(&mut self, now: u64, settings: &TransitAutoSettings) {
        let delay = match self.shared_denial {
            Some((_, d)) => (d.saturating_mul(2)).min(settings.backoff_max_ms),
            None => settings.backoff_min_ms,
        };
        self.shared_denial = Some((now.saturating_add(delay), delay));
    }

    #[cfg(test)]
    fn shared_denial_until(&self) -> Option<(u64, u64)> {
        self.shared_denial
    }

    /// `peers`：当前活跃连接 (设备, 选中路径种类, RTT)；`members`：名册里本机以外、可作为目标的设备；
    /// `routes`：当前经哪台设备转接到哪台设备。
    pub(crate) fn plan(
        &mut self,
        now: u64,
        settings: &TransitAutoSettings,
        me: NodeId,
        peers: &[(NodeId, &str, Option<u32>)],
        members: &HashSet<NodeId>,
        routes: &HashMap<NodeId, NodeId>,
    ) -> TransitPlan {
        let mut plan = TransitPlan::default();
        self.new_grants.retain(|at| now.saturating_sub(*at) < 60_000);
        self.peer_cooldown.retain(|_, until| *until > now);
        // R252：自动选路关闭（NEXUS_TRANSIT_AUTO=0 或策略不允许发起）时
        // 不评估、不回收、不做续期判定；已有路由靠授权 TTL 自然到期，
        // 手动路由同样如此（文档已注明）。
        if !settings.enabled {
            return plan;
        }
        let active: HashMap<NodeId, (&str, Option<u32>)> =
            peers.iter().map(|(n, k, r)| (*n, (*k, *r))).collect();
        // R252：慢路径 = 选中中继或直连且 RTT 达门限（中继 RTT 未知也评估，
        // 收益门会用预测值兜底）；快路径/转接路径不评估。
        let slow = |kind: &str, rtt: Option<u32>| match kind {
            "relay" => rtt.is_none_or(|r| r >= settings.min_current_rtt_ms),
            "direct" => rtt.is_some_and(|r| r >= settings.min_current_rtt_ms),
            _ => false,
        };
        self.slow_since
            .retain(|n, _| active.get(n).is_some_and(|(k, r)| slow(k, *r)));
        for (n, (kind, rtt)) in &active {
            if slow(kind, *rtt) {
                self.slow_since.entry(*n).or_insert(now);
            }
        }
        // 手动建立（`nexus transit connect`）后才知道的路由也纳入续期，但没有授权时间时按刚授权计。
        for (target, via) in routes {
            self.grants.entry(*target).or_insert(Grant {
                via: *via,
                granted_at: now,
                ttl_ms: settings.ttl_ms,
                renewing: false,
            });
        }
        self.grants.retain(|t, _| routes.contains_key(t));

        // R252：自动路由重评估（手动路由不回收）。选中路径不是转接 =
        // 选择器已按实测 RTT 选走（直连/中继更快，或转接路径已死），流量
        // 早已回退、不断联；这里只负责回收本机路由记录，via 侧名额靠
        // 授权 TTL 到期释放（无撤销通知协议）。via 本身不在线时立即回收
        // 且不罚驻留，可马上评估其他 via；via 还在但路径未被选用时等
        // unused_drop_ms（>选择器驻留）再回收并进入驻留（绝对防抖，与
        // 评估冷却分工：冷却只管收益不达标、可因恶化提前重评）。
        self.unused_since.retain(|t, _| routes.contains_key(t));
        self.auto_routes.retain(|t| routes.contains_key(t));
        for (target, via) in routes {
            if !self.auto_routes.contains(target) {
                continue;
            }
            let Some((kind, _)) = active.get(target) else {
                self.unused_since.remove(target);
                continue;
            };
            if *kind == "transit" {
                self.unused_since.remove(target);
                continue;
            }
            if !active.contains_key(via) {
                plan.drop.push(*target);
                self.unused_since.remove(target);
                continue;
            }
            let since = *self.unused_since.entry(*target).or_insert(now);
            if now.saturating_sub(since) >= settings.unused_drop_ms {
                plan.drop.push(*target);
                self.unused_since.remove(target);
                self.dwell_until
                    .insert(*target, now.saturating_add(settings.dwell_ms));
            }
        }

        for (target, g) in self.grants.iter_mut() {
            if g.renewing || plan.drop.contains(target) {
                continue;
            }
            if now < g.granted_at.saturating_add(g.ttl_ms * 7 / 10) {
                continue;
            }
            // 到了续期时刻。手动路由：目标还连着就续（不因选择器选走而
            // 拆用户的显式路由），不连了才放弃。自动路由：转接还在承载、
            // 或未被选用尚未持续满 unused_drop_ms（与 unused 回收同一
            // 持续判定，避免续期时刻单点采样误杀）才续；持续未被选用或
            // 目标不连了就放弃，不为闲置转接占 via 名额（名额靠 TTL 释放）。
            let is_auto = self.auto_routes.contains(target);
            let unused_sustained = self
                .unused_since
                .get(target)
                .is_some_and(|since| now.saturating_sub(*since) >= settings.unused_drop_ms);
            let renew = match active.get(target) {
                None => false,
                Some((kind, _)) => !is_auto || *kind == "transit" || !unused_sustained,
            };
            if renew {
                g.renewing = true;
                plan.renew.push((*target, g.via));
            } else {
                plan.drop.push(*target);
                if is_auto {
                    if let Some((_, rtt)) = active.get(target) {
                        self.eval_cooldown.insert(
                            *target,
                            (now.saturating_add(settings.eval_cooldown_ms), *rtt),
                        );
                    }
                }
            }
        }
        for t in &plan.drop {
            self.grants.remove(t);
            self.auto_routes.remove(t);
        }

        {
            let slow_targets: Vec<(NodeId, u64)> =
                self.slow_since.iter().map(|(t, s)| (*t, *s)).collect();
            let mut reserved = 0usize;
            for (target, since) in slow_targets {
                if target == me
                    || !members.contains(&target)
                    || routes.contains_key(&target)
                    || self.pending.contains(&target)
                {
                    continue;
                }
                if now.saturating_sub(since) < settings.relay_grace_ms {
                    continue;
                }
                if self
                    .backoff
                    .get(&target)
                    .is_some_and(|(next, _)| now < *next)
                {
                    continue;
                }
                if self
                    .dwell_until
                    .get(&target)
                    .is_some_and(|until| now < *until)
                {
                    continue;
                }
                if !self.can_auto_establish_with(now, settings, target, reserved) {
                    continue;
                }
                let current_rtt = active.get(&target).and_then(|(_, r)| *r);
                if let Some((until, at_eval)) = self.eval_cooldown.get(&target) {
                    if now < *until {
                        // 冷却内只在当前路径明显恶化时提前重评（≥25% 且 ≥20ms）。
                        let worsened = match (current_rtt, at_eval) {
                            (Some(c), Some(e)) => u64::from(c) >= u64::from(*e) * 5 / 4 + 20,
                            _ => false,
                        };
                        if !worsened {
                            continue;
                        }
                    }
                }
                plan.evaluate.push((target, current_rtt));
                reserved += 1;
            }
            plan.evaluate.sort_by_key(|(n, _)| n.0);
            for (t, _) in &plan.evaluate {
                self.pending.insert(*t);
            }
        }
        // R290：无任何活跃路径的成员（绕过 R252 活跃慢路径收益门，走可用性恢复）。
        let active_set: HashSet<NodeId> = active.keys().copied().collect();
        plan.missing = self.plan_missing(now, settings, me, &active_set, members, routes, plan.evaluate.len());
        plan.drop.sort_by_key(|n| n.0);
        plan.drop.dedup();
        plan.renew.sort_by_key(|(n, _)| n.0);
        plan
    }

    /// R290：无活跃路径目标的有界轮转选择。更新 missing_since，过滤退避/冷却/驻留/
    /// 已有路由/已 pending，按 NodeId 排序后最多取 `missing_targets_per_tick` 个。
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn plan_missing(
        &mut self,
        now: u64,
        settings: &TransitAutoSettings,
        me: NodeId,
        active: &HashSet<NodeId>,
        members: &HashSet<NodeId>,
        routes: &HashMap<NodeId, NodeId>,
        reserved: usize,
    ) -> Vec<NodeId> {
        self.missing_since
            .retain(|n, _| *n != me && members.contains(n) && !active.contains(n));
        for n in members {
            if *n != me && !active.contains(n) {
                self.missing_since.entry(*n).or_insert(now);
            }
        }
        let eligible: Vec<NodeId> = self
            .missing_since
            .iter()
            .filter(|(_, since)| now.saturating_sub(**since) >= settings.missing_grace_ms)
            .map(|(n, _)| *n)
            .filter(|n| {
                !self.pending.contains(n)
                    && !routes.contains_key(n)
                    && !self.backoff.get(n).is_some_and(|(next, _)| now < *next)
                    && !self.dwell_until.get(n).is_some_and(|until| now < *until)
                    && !self.eval_cooldown.get(n).is_some_and(|(until, _)| now < *until)
            })
            .collect();
        let mut allowed = Vec::new();
        for n in eligible {
            if self.can_auto_establish_with(now, settings, n, reserved + allowed.len()) {
                allowed.push(n);
            }
        }
        let mut eligible = allowed;
        eligible.sort_by_key(|n| n.0);
        if eligible.is_empty() {
            return Vec::new();
        }
        let max = settings.missing_targets_per_tick.max(1);
        let start = if eligible.len() > max { self.missing_cursor % eligible.len() } else { 0 };
        let chosen: Vec<NodeId> = (0..max.min(eligible.len()))
            .map(|i| eligible[(start + i) % eligible.len()])
            .collect();
        if eligible.len() > max {
            self.missing_cursor = (start + max) % eligible.len();
        }
        for t in &chosen {
            self.pending.insert(*t);
        }
        chosen
    }

    /// R290：当本 tick 不能发请求（无活跃连接/策略关闭/自动关闭）时清除 pending，
    /// 不占用退避窗口，等条件恢复即可立即重试。
    pub(crate) fn clear_pending(&mut self, target: NodeId) {
        self.pending.remove(&target);
    }

    /// R290：诊断读取目标当前失败退避到期时刻。
    pub(crate) fn backoff_until(&self, target: NodeId) -> Option<u64> {
        self.backoff.get(&target).map(|(next, _)| *next)
    }

    /// R290：可用性恢复不套用优化收益门；活跃慢路径仍受 R252 收益门约束。
    pub(crate) fn auto_candidate_allowed(
        recovery: bool,
        settings: &TransitAutoSettings,
        current_rtt: Option<u32>,
        predicted_rtt: Option<u32>,
    ) -> bool {
        recovery || predicted_benefit_ok(settings, current_rtt, predicted_rtt)
    }

    /// 自动请求（或续期）成功：记下授权，清退避与冷却。
    pub(crate) fn granted(&mut self, now: u64, target: NodeId, via: NodeId, ttl_ms: u64) {
        self.pending.remove(&target);
        self.backoff.remove(&target);
        self.eval_cooldown.remove(&target);
        self.unused_since.remove(&target);
        self.missing_since.remove(&target);
        self.grants.insert(
            target,
            Grant {
                via,
                granted_at: now,
                ttl_ms: ttl_ms.max(1_000),
                renewing: false,
            },
        );
    }

    /// R252：评估完成但预测收益不达标（或无可用候选）：进入评估冷却，
    /// 当前路径保持不变、不拨号。
    pub(crate) fn evaluated_no_benefit(
        &mut self,
        now: u64,
        settings: &TransitAutoSettings,
        target: NodeId,
        current_rtt: Option<u32>,
    ) {
        self.pending.remove(&target);
        self.eval_cooldown.insert(
            target,
            (now.saturating_add(settings.eval_cooldown_ms), current_rtt),
        );
    }

    /// 自动请求失败：退避 30 秒起、每次翻倍、最多 5 分钟。旧路径全程保留。
    pub(crate) fn dial_failed(&mut self, now: u64, settings: &TransitAutoSettings, target: NodeId) {
        self.pending.remove(&target);
        let delay = match self.backoff.get(&target) {
            Some((_, d)) => (d.saturating_mul(2)).min(settings.backoff_max_ms),
            None => settings.backoff_min_ms,
        };
        self.backoff
            .insert(target, (now.saturating_add(delay), delay));
    }

    /// R252：标记这条路由是自动评估建立的（可被自动回收）。
    pub(crate) fn mark_auto(&mut self, target: NodeId) {
        self.auto_routes.insert(target);
    }

    /// 续期被拒或失败：放弃这条转接。
    pub(crate) fn renew_failed(&mut self, target: NodeId) {
        self.grants.remove(&target);
        self.auto_routes.remove(&target);
        self.unused_since.remove(&target);
    }

    #[cfg(test)]
    fn backoff_of(&self, target: NodeId) -> Option<u64> {
        self.backoff.get(&target).map(|(_, d)| *d)
    }
}

/// R252 收益门：预测转接往返（两腿之和）相对当前选中路径 RTT 的收益是否达标。
/// 预测未知（任一腿 RTT 未知）不拨号——证明不了收益就不占用转接节点；
/// 当前 RTT 未知（仅中继）时要求预测低于评估门限。手动 `--via` 不受此门限制。
pub(crate) fn predicted_benefit_ok(
    settings: &TransitAutoSettings,
    current_rtt: Option<u32>,
    predicted_rtt: Option<u32>,
) -> bool {
    let Some(predicted) = predicted_rtt else {
        return false;
    };
    match current_rtt {
        Some(current) => {
            let need = settings
                .benefit_min_ms
                .max(current.saturating_mul(settings.benefit_percent) / 100);
            current >= predicted.saturating_add(need)
        }
        None => predicted < settings.min_current_rtt_ms,
    }
}

/// 转接候选排序：`(候选, 本机→候选 RTT, 候选→目标 RTT)`。按两段之和升序，
/// 返回 `(候选, 预测往返)`；任一腿 RTT 未知时预测为 `None`（R252 收益门
/// 据此拒绝自动拨号），排序上排在已知候选后面。
pub(crate) fn rank_transit_candidates(
    mut c: Vec<(NodeId, Option<u32>, Option<u32>)>,
) -> Vec<(NodeId, Option<u32>)> {
    let predicted = |ab: Option<u32>, bc: Option<u32>| match (ab, bc) {
        (Some(a), Some(b)) => Some(a.saturating_add(b)),
        _ => None,
    };
    c.sort_by_key(|(n, ab, bc)| {
        (
            predicted(*ab, *bc).is_none(),
            ab.is_none(),
            predicted(*ab, *bc).unwrap_or(u32::MAX),
            n.0,
        )
    });
    c.into_iter()
        .map(|(n, ab, bc)| (n, predicted(ab, bc)))
        .collect()
}

/// 拿到某个候选的转接授权后怎么办（R188）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GrantChoice {
    /// 就用它。
    Use,
    /// 先记作退路，继续试后面的候选（自动选、UDP 没打通、后面还有候选）。
    KeepAsFallback,
}

/// 自动选转接节点时优先能走 UDP 数据面的：经可靠流的转接有队头阻塞，只作退路。手动指定 `--via` 时照用。
pub(crate) fn grant_choice(auto: bool, udp_ready: bool, more_candidates: bool) -> GrantChoice {
    if auto && !udp_ready && more_candidates {
        GrantChoice::KeepAsFallback
    } else {
        GrantChoice::Use
    }
}

/// 管理设备要不要把旧网络的转接策略升级到 R188 的默认值：只在持有根密钥、还没检查过、
/// 并且现有配置的策略恰好是旧默认值（没有设备被授权、没有撤销名单）时。
pub(crate) fn needs_transit_default_migration(
    already_checked: bool,
    is_admin: bool,
    policy: Option<&nexus_core_proto::connectivity::TransitPolicy>,
) -> bool {
    !already_checked && is_admin && policy.is_some_and(|p| p.is_legacy_default())
}

#[cfg(test)]
mod r188_tests {
    // covers: R188
    use super::*;
    use nexus_core_proto::connectivity::{TransitPolicy, TransitServers};

    #[test]
    fn auto_transit_prefers_a_candidate_with_the_udp_data_plane() {
        assert_eq!(grant_choice(true, false, true), GrantChoice::KeepAsFallback);
        assert_eq!(grant_choice(true, true, true), GrantChoice::Use);
        // 最后一个候选也没 UDP：用它（或前面记下的退路）。
        assert_eq!(grant_choice(true, false, false), GrantChoice::Use);
        // 手动 --via：照用。
        assert_eq!(grant_choice(false, false, true), GrantChoice::Use);
    }

    #[test]
    fn admin_upgrades_only_the_legacy_default_policy_once() {
        let legacy = TransitPolicy {
            servers: TransitServers::Disabled,
            ..TransitPolicy::default()
        };
        assert!(needs_transit_default_migration(false, true, Some(&legacy)));
        // 已检查过（含管理员显式设置过策略）、不是管理设备、没有配置、策略已被定制：都不动。
        assert!(!needs_transit_default_migration(true, true, Some(&legacy)));
        assert!(!needs_transit_default_migration(
            false,
            false,
            Some(&legacy)
        ));
        assert!(!needs_transit_default_migration(false, true, None));
        assert!(!needs_transit_default_migration(
            false,
            true,
            Some(&TransitPolicy::default())
        ));
        let custom = TransitPolicy {
            servers: TransitServers::Disabled,
            denied_servers: vec![NodeId([9; 32])],
            ..TransitPolicy::default()
        };
        assert!(!needs_transit_default_migration(false, true, Some(&custom)));
        let no_requests = TransitPolicy {
            requests_allowed: false,
            servers: TransitServers::Disabled,
            denied_servers: vec![],
        };
        assert!(!needs_transit_default_migration(
            false,
            true,
            Some(&no_requests)
        ));
    }
}

#[cfg(test)]
mod tests {
    // covers: R184
    use super::*;

    const ME: NodeId = NodeId([1; 32]);
    const B: NodeId = NodeId([2; 32]);
    const C: NodeId = NodeId([3; 32]);
    const D: NodeId = NodeId([4; 32]);

    fn members() -> HashSet<NodeId> {
        [B, C, D].into_iter().collect()
    }

    fn settings() -> TransitAutoSettings {
        TransitAutoSettings {
            ttl_ms: 10_000,
            ..TransitAutoSettings::default()
        }
    }

    #[test]
    fn auto_evaluates_only_after_slow_path_grace() {
        let s = settings();
        let mut a = TransitAuto::default();
        let routes = HashMap::new();
        let peers = [(C, "relay", Some(70)), (B, "direct", Some(40))];
        assert!(
            a.plan(0, &s, ME, &peers, &members(), &routes)
                .evaluate
                .is_empty(),
            "刚变成只有中继路径，先等一会儿"
        );
        assert!(a
            .plan(4_000, &s, ME, &peers, &members(), &routes)
            .evaluate
            .is_empty());
        assert_eq!(
            a.plan(5_000, &s, ME, &peers, &members(), &routes).evaluate,
            vec![(C, Some(70))]
        );
        // 请求进行中不重复发起。
        assert!(a
            .plan(6_000, &s, ME, &peers, &members(), &routes)
            .evaluate
            .is_empty());
    }

    #[test]
    fn no_evaluate_for_fast_direct_existing_route_non_member_or_self_or_disabled() {
        let s = settings();
        let mut a = TransitAuto::default();
        let peers = [
            (C, "direct", Some(10)),
            (D, "relay", Some(70)),
            (ME, "relay", None),
            (NodeId([9; 32]), "relay", None),
        ];
        let routes: HashMap<_, _> = [(D, B)].into_iter().collect();
        a.plan(0, &s, ME, &peers, &members(), &routes);
        let p = a.plan(60_000, &s, ME, &peers, &members(), &routes);
        assert!(p.evaluate.is_empty(), "{p:?}");

        let off = TransitAutoSettings {
            enabled: false,
            ..s
        };
        let mut a = TransitAuto::default();
        let peers = [(C, "relay", Some(70))];
        a.plan(0, &off, ME, &peers, &members(), &HashMap::new());
        assert!(a
            .plan(60_000, &off, ME, &peers, &members(), &HashMap::new())
            .evaluate
            .is_empty());
    }

    #[test]
    fn slow_timer_resets_when_path_changes() {
        let s = settings();
        let mut a = TransitAuto::default();
        let routes = HashMap::new();
        a.plan(0, &s, ME, &[(C, "relay", None)], &members(), &routes);
        a.plan(3_000, &s, ME, &[(C, "direct", None)], &members(), &routes);
        a.plan(4_000, &s, ME, &[(C, "relay", None)], &members(), &routes);
        assert!(a
            .plan(8_000, &s, ME, &[(C, "relay", None)], &members(), &routes)
            .evaluate
            .is_empty());
        assert_eq!(
            a.plan(9_000, &s, ME, &[(C, "relay", None)], &members(), &routes)
                .evaluate,
            vec![(C, None)]
        );
    }

    #[test]
    fn failures_back_off_30s_doubling_to_5min() {
        let s = settings();
        let mut a = TransitAuto::default();
        let routes = HashMap::new();
        let peers = [(C, "relay", None)];
        a.plan(0, &s, ME, &peers, &members(), &routes);
        let mut now = 5_000;
        let mut expect = 30_000;
        for _ in 0..6 {
            assert_eq!(
                a.plan(now, &s, ME, &peers, &members(), &routes).evaluate,
                vec![(C, None)]
            );
            a.dial_failed(now, &s, C);
            assert_eq!(a.backoff_of(C), Some(expect));
            assert!(a
                .plan(now + expect - 1, &s, ME, &peers, &members(), &routes)
                .evaluate
                .is_empty());
            now += expect;
            expect = (expect * 2).min(300_000);
        }
        assert_eq!(a.backoff_of(C), Some(300_000));
        // 成功后清退避。
        a.plan(now, &s, ME, &peers, &members(), &routes);
        a.granted(now, C, B, 10_000);
        assert_eq!(a.backoff_of(C), None);
    }

    #[test]
    fn renews_at_70_percent_of_ttl_and_drops_on_failure() {
        let s = settings();
        let mut a = TransitAuto::default();
        let peers = [(C, "transit", Some(75))];
        let routes: HashMap<_, _> = [(C, B)].into_iter().collect();
        a.granted(1_000, C, B, 10_000);
        assert!(a
            .plan(7_999, &s, ME, &peers, &members(), &routes)
            .renew
            .is_empty());
        assert_eq!(
            a.plan(8_000, &s, ME, &peers, &members(), &routes).renew,
            vec![(C, B)]
        );
        // 续期进行中不重复。
        assert!(a
            .plan(8_500, &s, ME, &peers, &members(), &routes)
            .renew
            .is_empty());
        // 续期成功：从新时刻重新计时。
        a.granted(9_000, C, B, 10_000);
        assert!(a
            .plan(15_999, &s, ME, &peers, &members(), &routes)
            .renew
            .is_empty());
        assert_eq!(
            a.plan(16_000, &s, ME, &peers, &members(), &routes).renew,
            vec![(C, B)]
        );
        // 续期被拒：不再续。
        a.renew_failed(C);
        let routes_after: HashMap<NodeId, NodeId> = HashMap::new();
        let p = a.plan(30_000, &s, ME, &peers, &members(), &routes_after);
        assert!(p.renew.is_empty(), "{p:?}");
    }

    #[test]
    fn manual_route_is_renewed_and_dropped_when_target_gone() {
        let s = settings();
        let mut a = TransitAuto::default();
        let routes: HashMap<_, _> = [(C, B)].into_iter().collect();
        a.plan(0, &s, ME, &[(C, "transit", None)], &members(), &routes);
        assert_eq!(
            a.plan(7_000, &s, ME, &[(C, "transit", None)], &members(), &routes)
                .renew,
            vec![(C, B)]
        );
        a.granted(8_000, C, B, 10_000);
        // 目标暂时不在活跃列表里不立即放弃；到续期时刻仍不在才放弃。
        assert!(a
            .plan(9_000, &s, ME, &[], &members(), &routes)
            .drop
            .is_empty());
        let p = a.plan(15_000, &s, ME, &[], &members(), &routes);
        assert_eq!(p.drop, vec![C]);
        assert!(p.renew.is_empty());
    }

    #[test]
    fn candidates_ranked_by_sum_unknown_first_hop_last() {
        let b1 = NodeId([5; 32]);
        let b2 = NodeId([6; 32]);
        let b3 = NodeId([7; 32]);
        let b4 = NodeId([8; 32]);
        let ranked = rank_transit_candidates(vec![
            (b1, Some(200), Some(10)), // 210
            (b2, Some(40), Some(30)),  // 70
            (b3, None, Some(1)),       // 本机到它的 RTT 未知
            (b4, Some(30), None),      // 目标段未知
        ]);
        assert_eq!(
            ranked,
            vec![(b2, Some(70)), (b1, Some(210)), (b4, None), (b3, None)]
        );
    }

    #[test]
    fn settings_from_env_lookup() {
        let s = TransitAutoSettings::from_lookup(|k| match k {
            "NEXUS_TRANSIT_AUTO" => Some("0".into()),
            "NEXUS_TRANSIT_AUTO_PERIOD_MS" => Some("250".into()),
            "NEXUS_TRANSIT_TTL_MS" => Some("5000".into()),
            _ => None,
        });
        assert!(!s.enabled);
        assert_eq!(s.period_ms, 250);
        assert_eq!(s.ttl_ms, 5_000);
        assert_eq!(
            TransitAutoSettings::from_lookup(|_| None),
            TransitAutoSettings::default()
        );
    }
}

#[cfg(test)]
mod r252_tests {
    // covers: R252
    use super::*;

    const ME: NodeId = NodeId([1; 32]);
    const B: NodeId = NodeId([2; 32]);
    const C: NodeId = NodeId([3; 32]);
    const D: NodeId = NodeId([4; 32]);

    fn members() -> HashSet<NodeId> {
        [B, C, D].into_iter().collect()
    }
    fn settings() -> TransitAutoSettings {
        TransitAutoSettings {
            ttl_ms: 10_000,
            ..TransitAutoSettings::default()
        }
    }

    #[test]
    fn benefit_gate_picks_lowest_latency_and_rejects_small_gains() {
        let s = settings();
        // 矩阵例：tencent→proxy-tw 中继 827，经 hermes 预测 77 → 拨。
        assert!(predicted_benefit_ok(&s, Some(827), Some(77)));
        // anchor→k60 直连 235，预测 165：收益 70 ≥ max(20, 47) → 拨。
        assert!(predicted_benefit_ok(&s, Some(235), Some(165)));
        // 收益不足：300→270 只省 30 < 20%（60）→ 不拨（滞回）。
        assert!(!predicted_benefit_ok(&s, Some(300), Some(270)));
        // 小 RTT：60→45 省 15 < 20ms 下限 → 不拨。
        assert!(!predicted_benefit_ok(&s, Some(60), Some(45)));
        // 预测未知不拨；当前未知（中继）只接受预测低于门限。
        assert!(!predicted_benefit_ok(&s, Some(827), None));
        assert!(predicted_benefit_ok(&s, None, Some(40)));
        assert!(!predicted_benefit_ok(&s, None, Some(80)));
    }

    #[test]
    fn slow_direct_evaluates_fast_paths_do_not() {
        let s = settings();
        let mut a = TransitAuto::default();
        let routes = HashMap::new();
        // 慢直连 235 与慢中继 827 都评估；快中继 15、快直连 14 不评估。
        let peers = [
            (C, "direct", Some(235)),
            (D, "relay", Some(827)),
            (B, "relay", Some(15)),
        ];
        a.plan(0, &s, ME, &peers, &members(), &routes);
        let p = a.plan(5_000, &s, ME, &peers, &members(), &routes);
        assert_eq!(p.evaluate, vec![(C, Some(235)), (D, Some(827))]);
        let mut a = TransitAuto::default();
        let peers = [(C, "direct", Some(14)), (D, "relay", Some(15))];
        a.plan(0, &s, ME, &peers, &members(), &routes);
        assert!(a
            .plan(60_000, &s, ME, &peers, &members(), &routes)
            .evaluate
            .is_empty());
    }

    #[test]
    fn no_benefit_cooldown_and_worsening_reopens() {
        let s = settings();
        let mut a = TransitAuto::default();
        let routes = HashMap::new();
        let peers = [(C, "relay", Some(300))];
        a.plan(0, &s, ME, &peers, &members(), &routes);
        assert_eq!(
            a.plan(5_000, &s, ME, &peers, &members(), &routes).evaluate,
            vec![(C, Some(300))]
        );
        a.evaluated_no_benefit(5_000, &s, C, Some(300));
        // 冷却内同等 RTT 不重复评估。
        assert!(a
            .plan(30_000, &s, ME, &peers, &members(), &routes)
            .evaluate
            .is_empty());
        // 当前路径明显恶化（300→400 ≥ 300*1.25+20）提前重评。
        let worse = [(C, "relay", Some(400))];
        assert_eq!(
            a.plan(31_000, &s, ME, &worse, &members(), &routes).evaluate,
            vec![(C, Some(400))]
        );
        a.evaluated_no_benefit(31_000, &s, C, Some(400));
        // 冷却到期后正常重评。
        assert_eq!(
            a.plan(91_000, &s, ME, &worse, &members(), &routes).evaluate,
            vec![(C, Some(400))]
        );
    }

    #[test]
    fn via_offline_drops_immediately_and_reevaluates_without_dwell() {
        let s = settings();
        let mut a = TransitAuto::default();
        let routes: HashMap<_, _> = [(C, B)].into_iter().collect();
        a.granted(0, C, B, 600_000);
        a.mark_auto(C);
        // via B 不在活跃集、选中已回退中继 350：立即 drop（流量早已回退，不断联）。
        let peers = [(C, "relay", Some(350))];
        let p = a.plan(1_000, &s, ME, &peers, &members(), &routes);
        assert_eq!(p.drop, vec![C]);
        // 无驻留惩罚：慢路径持续满 grace 后立即评估其他 via。
        let p = a.plan(6_000, &s, ME, &peers, &members(), &HashMap::new());
        assert_eq!(p.evaluate, vec![(C, Some(350))]);
    }

    #[test]
    fn unused_route_drops_after_delay_then_dwells() {
        let s = settings();
        let mut a = TransitAuto::default();
        let routes: HashMap<_, _> = [(C, B)].into_iter().collect();
        a.granted(0, C, B, 600_000);
        a.mark_auto(C);
        // via 还在、但选择器选了直连 200（转接实测更差）：30s 内不回收
        // （刚建路径可能还在选择器驻留期），满 30s 回收并驻留。
        let peers = [(C, "direct", Some(200)), (B, "direct", Some(20))];
        assert!(a
            .plan(0, &s, ME, &peers, &members(), &routes)
            .drop
            .is_empty());
        assert!(a
            .plan(29_999, &s, ME, &peers, &members(), &routes)
            .drop
            .is_empty());
        assert_eq!(
            a.plan(30_000, &s, ME, &peers, &members(), &routes).drop,
            vec![C]
        );
        // 驻留 60s 内不重新评估同一目标（防抖），到期后才评估。
        assert!(a
            .plan(60_000, &s, ME, &peers, &members(), &HashMap::new())
            .evaluate
            .is_empty());
        assert_eq!(
            a.plan(95_000, &s, ME, &peers, &members(), &HashMap::new())
                .evaluate,
            vec![(C, Some(200))]
        );
    }

    #[test]
    fn renew_only_while_transit_carries_sustained() {
        let s = settings();
        let routes: HashMap<_, _> = [(C, B)].into_iter().collect();
        let peers = [(C, "relay", Some(90)), (B, "direct", Some(20))];
        // 续期时刻单点采样选中中继、但未被选用未持续满 unused_drop_ms：
        // 照常续期（与 unused 回收同一持续判定，不单点误杀）。
        let mut a = TransitAuto::default();
        a.granted(0, C, B, 10_000);
        a.mark_auto(C);
        let p = a.plan(7_000, &s, ME, &peers, &members(), &routes);
        assert_eq!(p.renew, vec![(C, B)]);
        assert!(p.drop.is_empty());
        // 未被选用持续满 unused_drop_ms：回收、不续期。
        let mut a = TransitAuto::default();
        a.granted(0, C, B, 600_000);
        a.mark_auto(C);
        assert!(a.plan(0, &s, ME, &peers, &members(), &routes).drop.is_empty());
        let p = a.plan(30_000, &s, ME, &peers, &members(), &routes);
        assert_eq!(p.drop, vec![C]);
        assert!(p.renew.is_empty());
    }

    #[test]
    fn manual_route_never_auto_reclaimed_and_disabled_means_noop() {
        let s = settings();
        let routes: HashMap<_, _> = [(C, B)].into_iter().collect();
        // 手动路由：选中直连持续 60 秒、via 不在线，也不回收；续期照常。
        let mut a = TransitAuto::default();
        a.granted(0, C, B, 10_000);
        let peers = [(C, "direct", Some(200))];
        assert!(a.plan(0, &s, ME, &peers, &members(), &routes).drop.is_empty());
        let p = a.plan(60_000, &s, ME, &peers, &members(), &routes);
        assert!(p.drop.is_empty(), "手动路由不被自动回收: {p:?}");
        assert_eq!(p.renew, vec![(C, B)]);
        // enabled=false：不评估、不回收、不续期判定（路由靠 TTL 到期）。
        let off = TransitAutoSettings { enabled: false, ..s };
        let mut a = TransitAuto::default();
        a.granted(0, C, B, 10_000);
        a.mark_auto(C);
        let peers = [(C, "relay", Some(827))];
        let p = a.plan(60_000, &off, ME, &peers, &members(), &routes);
        assert_eq!(p, TransitPlan::default());
        let p = a.plan(60_000, &off, ME, &peers, &members(), &HashMap::new());
        assert_eq!(p, TransitPlan::default());
    }

    #[test]
    fn clock_stepping_back_never_switches_early() {
        let s = settings();
        let mut a = TransitAuto::default();
        let routes = HashMap::new();
        let peers = [(C, "relay", Some(827))];
        a.plan(100_000, &s, ME, &peers, &members(), &routes);
        // 时钟回拨：saturating 运算使 grace 未满，不提前评估。
        assert!(a
            .plan(50_000, &s, ME, &peers, &members(), &routes)
            .evaluate
            .is_empty());
        assert!(a
            .plan(104_999, &s, ME, &peers, &members(), &routes)
            .evaluate
            .is_empty());
        assert_eq!(
            a.plan(105_000, &s, ME, &peers, &members(), &routes)
                .evaluate,
            vec![(C, Some(827))]
        );
        // 拨号失败退避同样不受回拨影响（旧路径保留、只是更晚重试）。
        a.dial_failed(105_000, &s, C);
        assert!(a
            .plan(60_000, &s, ME, &peers, &members(), &routes)
            .evaluate
            .is_empty());
    }
}

#[cfg(test)]
mod r281_tests {
    // covers: R281
    use super::*;
    use nexus_net_core::power::{PowerMode, PowerPolicy};

    #[test]
    fn effective_period_follows_power_mode_unless_env_overrides() {
        let default = TransitAutoSettings::default();
        assert_eq!(effective_period_ms(&default, PowerPolicy::for_mode(PowerMode::Balanced).transit_auto_period_ms), 30_000);
        assert_eq!(effective_period_ms(&default, PowerPolicy::for_mode(PowerMode::PowerSave).transit_auto_period_ms), 90_000);
        assert_eq!(effective_period_ms(&default, PowerPolicy::for_mode(PowerMode::Realtime).transit_auto_period_ms), 5_000);
        assert_eq!(effective_period_ms(&default, PowerPolicy::desktop_default().transit_auto_period_ms), 5_000);
        let env = TransitAutoSettings::from_lookup(|k| (k == "NEXUS_TRANSIT_AUTO_PERIOD_MS").then(|| "250".into()));
        assert_eq!(effective_period_ms(&env, 90_000), 250, "环境变量显式覆盖优先");
    }

    #[test]
    fn renewal_checkpoint_keeps_margin_under_powersave_tick() {
        let ttl = TransitAutoSettings::default().ttl_ms;
        assert_eq!(ttl, 10 * 60_000);
        for mode in [PowerMode::Balanced, PowerMode::PowerSave, PowerMode::Realtime] {
            let period = PowerPolicy::for_mode(mode).transit_auto_period_ms;
            let gap = renew_checkpoint_gap_ms(ttl, period);
            assert!(gap >= 60_000, "{mode:?} tick {period}ms 续期余量不足：{gap}ms");
        }
        assert_eq!(renew_checkpoint_gap_ms(ttl, PowerPolicy::for_mode(PowerMode::PowerSave).transit_auto_period_ms), 90_000);
        assert_eq!(renew_checkpoint_gap_ms(ttl, PowerPolicy::desktop_default().transit_auto_period_ms), 175_000);
    }
}

#[cfg(test)]
mod r290_tests {
    // covers: R290 F290-1, F290-3
    use super::*;

    const ME: NodeId = NodeId([1; 32]);
    const B: NodeId = NodeId([2; 32]);
    const C: NodeId = NodeId([3; 32]);
    const D: NodeId = NodeId([4; 32]);
    const E: NodeId = NodeId([5; 32]);

    fn members() -> HashSet<NodeId> {
        [B, C, D, E].into_iter().collect()
    }

    #[test]
    fn missing_targets_wait_grace_and_are_bounded_with_rotation() {
        let s = TransitAutoSettings::default();
        let mut a = TransitAuto::default();
        let routes = HashMap::new();
        let peers: Vec<(NodeId, &str, Option<u32>)> = vec![];
        assert!(a.plan(0, &s, ME, &peers, &members(), &routes).missing.is_empty());
        assert!(
            a.plan(14_999, &s, ME, &peers, &members(), &routes).missing.is_empty(),
            "missing grace 未满不评估"
        );
        let first = a.plan(15_000, &s, ME, &peers, &members(), &routes).missing;
        assert_eq!(first, vec![B, C], "按 NodeId 排序且每 tick 最多 2 个");
        // pending 防止同一目标在同 tick 重复；清理后下一 tick 轮转到 C/D/E 顺序中的后两个。
        for t in &first {
            a.evaluated_no_benefit(15_000, &s, *t, None);
        }
        let second = a.plan(15_001, &s, ME, &peers, &members(), &routes).missing;
        assert_eq!(second, vec![D, E]);
        for t in &second {
            a.evaluated_no_benefit(15_001, &s, *t, None);
        }
        // 冷却期内不再重复询问无候选目标。
        assert!(a.plan(16_000, &s, ME, &peers, &members(), &routes).missing.is_empty());
        // 已有活跃路径的成员不进入 missing，即使出现连接回调也不重复。
        let peers = vec![(B, "direct", Some(20))];
        assert!(a.plan(30_000, &s, ME, &peers, &members(), &routes).missing.is_empty());
        // 目标已有路由时不再作为 missing 重拨。
        let routes: HashMap<NodeId, NodeId> = [(C, B)].into_iter().collect();
        let later = a.plan(200_000, &s, ME, &peers, &members(), &routes).missing;
        assert!(!later.contains(&C));
    }

    #[test]
    fn missing_failures_back_off_30s_doubling_to_5min() {
        let s = TransitAutoSettings { missing_grace_ms: 0, ..Default::default() };
        let mut a = TransitAuto::default();
        let routes = HashMap::new();
        let peers: Vec<(NodeId, &str, Option<u32>)> = vec![];
        let one: HashSet<NodeId> = [B].into_iter().collect();
        assert_eq!(a.plan(0, &s, ME, &peers, &one, &routes).missing, vec![B]);
        a.dial_failed(0, &s, B);
        assert_eq!(a.backoff_until(B), Some(30_000));
        let mut now = 30_000;
        let mut expected = 60_000;
        for _ in 0..5 {
            assert_eq!(a.plan(now, &s, ME, &peers, &one, &routes).missing, vec![B]);
            a.dial_failed(now, &s, B);
            assert_eq!(a.backoff_until(B), Some(now + expected));
            now += expected;
            expected = (expected * 2).min(300_000);
        }
        assert_eq!(a.backoff_until(B).unwrap() - now.saturating_sub(expected), 300_000);
    }

    #[test]
    fn recovery_bypasses_benefit_gate_while_active_slow_path_keeps_r252_gate() {
        let s = TransitAutoSettings::default();
        assert!(
            TransitAuto::auto_candidate_allowed(true, &s, None, Some(500)),
            "无路径恢复允许预测 500ms 候选，不套 R252 收益门"
        );
        assert!(
            TransitAuto::auto_candidate_allowed(true, &s, Some(100), Some(500)),
            "恢复路径即使比当前慢也不因收益门放弃"
        );
        assert!(
            !TransitAuto::auto_candidate_allowed(false, &s, None, Some(500)),
            "活跃慢路径仍遵守 R252 收益门（未知当前 RTT 要求预测 <50ms）"
        );
        assert!(!TransitAuto::auto_candidate_allowed(false, &s, Some(100), Some(95)));
        assert!(TransitAuto::auto_candidate_allowed(false, &s, Some(100), Some(50)));
    }

    #[test]
    fn missing_grace_env_override_is_read() {
        let s = TransitAutoSettings::from_lookup(|k| {
            (k == "NEXUS_TRANSIT_AUTO_MISSING_GRACE_MS").then(|| "25000".to_string())
        });
        assert_eq!(s.missing_grace_ms, 25_000);
        assert_eq!(s.missing_targets_per_tick, 2);
    }
}

#[cfg(test)]
mod r296_tests {
    // covers: R296 F296-1, F296-2, F296-3
    use super::*;

    const ME: NodeId = NodeId([1; 32]);
    const B: NodeId = NodeId([2; 32]);
    const C: NodeId = NodeId([3; 32]);
    const D: NodeId = NodeId([4; 32]);
    const E: NodeId = NodeId([5; 32]);

    fn members() -> HashSet<NodeId> {
        [B, C, D, E].into_iter().collect()
    }

    fn base_settings() -> TransitAutoSettings {
        TransitAutoSettings {
            relay_grace_ms: 0,
            missing_grace_ms: 0,
            unused_drop_ms: 10_000,
            new_limit_per_minute: 2,
            peer_cooldown_ms: 120_000,
            ..TransitAutoSettings::default()
        }
    }

    #[test]
    fn r296_new_establishments_capped_per_minute_and_same_peer_cooldown() {
        let s = base_settings();
        let mut a = TransitAuto::default();
        let members = members();
        let routes = HashMap::new();
        // Slow active paths to B, C, D all want evaluation immediately.
        let peers = [(B, "relay", Some(300)), (C, "relay", Some(300)), (D, "relay", Some(300))];
        let first = a.plan(0, &s, ME, &peers, &members, &routes);
        assert_eq!(first.evaluate.len(), 2, "每分钟新建上限 2 只派发两个目标");
        let throttled = [B, C, D]
            .into_iter()
            .find(|n| first.evaluate.iter().all(|(t, _)| t != n))
            .unwrap();

        // Two new establishments in the same minute consume the global budget.
        let mut routes: HashMap<NodeId, NodeId> = HashMap::new();
        for (target, _) in first.evaluate {
            a.granted(0, target, E, 60_000);
            a.mark_auto(target);
            a.note_new_establishment(0, &s, target);
            routes.insert(target, E);
        }
        assert!(
            a.plan(1_000, &s, ME, &peers, &members, &routes).evaluate.is_empty(),
            "每分钟新建上限 2 已用完，第三个目标必须被节流"
        );

        // One minute later the sliding window opens again and the throttled target can be evaluated.
        let later = a.plan(60_001, &s, ME, &peers, &members, &routes);
        assert_eq!(later.evaluate, vec![(throttled, Some(300))]);

        // Same-peer cooldown: after it is established, dropping its route cannot re-dial it
        // until peer_cooldown_ms elapses even if budget is available.
        a.granted(60_001, throttled, E, 60_000);
        a.mark_auto(throttled);
        a.note_new_establishment(60_001, &s, throttled);
        assert!(!a.can_auto_establish(70_000, &s, throttled), "同一对端冷却期内不重拨");
        let empty_routes: HashMap<NodeId, NodeId> = HashMap::new();
        assert!(a.plan(70_000, &s, ME, &peers, &members, &empty_routes).evaluate.is_empty());
        assert!(a.can_auto_establish(180_001, &s, throttled), "冷却到期后可再评估");
    }

    #[test]
    fn r296_shared_denial_backoff_applies_to_all_targets_and_doubles() {
        let s = base_settings();
        let mut a = TransitAuto::default();
        let members = members();
        let peers = [(B, "relay", Some(300)), (C, "relay", Some(300))];
        let routes = HashMap::new();
        a.note_shared_denial(0, &s);
        assert_eq!(a.shared_denial_until(), Some((30_000, 30_000)));
        assert!(a.plan(1_000, &s, ME, &peers, &members, &routes).evaluate.is_empty());
        assert!(
            a.plan(29_999, &s, ME, &peers, &members, &routes).evaluate.is_empty(),
            "共享拒绝退避对全部目标生效"
        );
        let evaluated = a.plan(30_000, &s, ME, &peers, &members, &routes).evaluate;
        assert_eq!(evaluated.len(), 2);
        for (t, _) in evaluated {
            a.evaluated_no_benefit(30_000, &s, t, None);
        }
        // Second shared denial doubles to 60s, cap at backoff_max.
        a.note_shared_denial(30_000, &s);
        assert_eq!(a.shared_denial_until(), Some((90_000, 60_000)));
        assert!(a.plan(60_000, &s, ME, &peers, &members, &routes).evaluate.is_empty());
        assert_eq!(a.plan(90_000, &s, ME, &peers, &members, &routes).evaluate.len(), 2);
        // A successful establishment clears the shared denial.
        a.note_new_establishment(90_000, &s, B);
        assert_eq!(a.shared_denial_until(), None);
        // Env overrides for throttle knobs are parsed.
        let env = TransitAutoSettings::from_lookup(|k| match k {
            "NEXUS_TRANSIT_AUTO_NEW_PER_MIN" => Some("2".into()),
            "NEXUS_TRANSIT_AUTO_PEER_COOLDOWN_MS" => Some("5000".into()),
            _ => None,
        });
        assert_eq!(env.new_limit_per_minute, 2);
        assert_eq!(env.peer_cooldown_ms, 5_000);
    }

    #[test]
    fn r296_all_disconnected_injection_bounded_and_recovery_reclaims_transit() {
        // Inject all pairwise paths missing for 10 minutes across 4 peers; each tick can
        // establish at most new_limit_per_minute=2, and establishments never burst.
        let s = base_settings();
        let mut a = TransitAuto::default();
        let target_members: HashSet<NodeId> = [B, C, D].into_iter().collect();
        let members = target_members.clone();
        let mut now = 0u64;
        let mut route_instants: Vec<u64> = Vec::new();
        let mut routes: HashMap<NodeId, NodeId> = HashMap::new();
        let no_peers: Vec<(NodeId, &str, Option<u32>)> = Vec::new();
        for _ in 0..60 {
            let plan = a.plan(now, &s, ME, &no_peers, &members, &routes);
            for (i, target) in plan.missing.into_iter().enumerate() {
                // Simulate at most one successful establishment every 5s tick, bounded by plan.
                if i == 0 {
                    a.granted(now, target, E, 10 * 60_000);
                    a.mark_auto(target);
                    a.note_new_establishment(now, &s, target);
                    routes.insert(target, E);
                    route_instants.push(now);
                } else {
                    a.clear_pending(target);
                }
            }
            now += 5_000;
        }
        assert!(!route_instants.is_empty());
        for w in route_instants.windows(2) {
            // At most 2 establishments in any 60-second sliding window.
            let in_window = route_instants.iter().filter(|t| **t >= w[0] && **t < w[0] + 60_000).count();
            assert!(in_window <= 2, "每分钟自动 transit 新建应 ≤2，实际 {in_window}");
        }
        assert!(route_instants.len() <= 20, "10 分钟建立数有界，实际 {}", route_instants.len());
        // Acceptance spirit: denied storm absent because shared denial is bounded and no queue overflow.
        // Path quality recovers (direct path selected for every target): auto routes are dropped.
        let recovered: Vec<(NodeId, &str, Option<u32>)> = routes
            .keys()
            .map(|n| (*n, "direct", Some(15)))
            .collect();
        let plan = a.plan(now, &s, ME, &recovered, &members, &routes);
        let mut remaining = routes;
        for t in &plan.drop {
            remaining.remove(t);
        }
        // After unused_drop_ms all recovered paths reclaim their transit routes -> zero active routes.
        let plan2 = a.plan(now + s.unused_drop_ms, &s, ME, &recovered, &members, &remaining);
        for t in &plan2.drop {
            remaining.remove(t);
        }
        assert!(remaining.is_empty(), "路径质量恢复后 transit 路由应归零");
    }
}

