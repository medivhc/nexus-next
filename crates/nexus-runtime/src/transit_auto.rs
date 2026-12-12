//! 自动转接（R184）：与某台设备只有中继路径时，自动请求经共同邻居转接；授权到期前续期；
//! 候选按「本机→转接节点」与「转接节点→目标」往返之和排序。
//!
//! 这里只做决定（纯状态机，便于测试）；发请求、记事件在 `connectivity.rs`。

use nexus_core_proto::NodeId;
use std::collections::{HashMap, HashSet};

/// 自动转接的参数。默认值可由环境变量覆盖（测试与现场调参用）：
/// `NEXUS_TRANSIT_AUTO=0` 关闭；`NEXUS_TRANSIT_AUTO_PERIOD_MS` 检查间隔；
/// `NEXUS_TRANSIT_AUTO_GRACE_MS` 只有中继路径多久后才转接；`NEXUS_TRANSIT_TTL_MS` 请求的授权时长。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TransitAutoSettings {
    pub enabled: bool,
    pub period_ms: u64,
    pub relay_grace_ms: u64,
    pub ttl_ms: u64,
    pub backoff_min_ms: u64,
    pub backoff_max_ms: u64,
}

impl Default for TransitAutoSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            period_ms: 5_000,
            relay_grace_ms: 5_000,
            ttl_ms: 10 * 60_000,
            backoff_min_ms: 30_000,
            backoff_max_ms: 5 * 60_000,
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
        }
        if let Some(v) = num("NEXUS_TRANSIT_AUTO_GRACE_MS") {
            s.relay_grace_ms = v;
        }
        if let Some(v) = num("NEXUS_TRANSIT_TTL_MS") {
            s.ttl_ms = v.max(1_000);
        }
        s
    }
}

/// 一次检查的结论。
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct TransitPlan {
    /// 需要自动请求转接的目标（转接节点自动选）。
    pub dial: Vec<NodeId>,
    /// 需要续期的 (目标, 转接节点)。
    pub renew: Vec<(NodeId, NodeId)>,
    /// 目标已不再连着本机：放弃这条转接（不再续期）。
    pub drop: Vec<NodeId>,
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
    /// 目标从什么时候起只有中继路径（毫秒时间戳）。
    relay_since: HashMap<NodeId, u64>,
    /// 失败退避：(下次可以再试的时刻, 当前退避时长)。
    backoff: HashMap<NodeId, (u64, u64)>,
    /// 本机作为发起方拿到的转接授权。
    grants: HashMap<NodeId, Grant>,
    /// 正在请求中的目标（避免重复发起）。
    pending: HashSet<NodeId>,
}

impl TransitAuto {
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
        let active: HashMap<NodeId, &str> = peers.iter().map(|(n, k, _)| (*n, *k)).collect();
        self.relay_since.retain(|n, _| active.get(n) == Some(&"relay"));
        for (n, kind) in &active {
            if *kind == "relay" {
                self.relay_since.entry(*n).or_insert(now);
            }
        }
        // 手动建立（`nexus transit connect`）后才知道的路由也纳入续期，但没有授权时间时按刚授权计。
        for (target, via) in routes {
            self.grants.entry(*target).or_insert(Grant { via: *via, granted_at: now, ttl_ms: settings.ttl_ms, renewing: false });
        }
        self.grants.retain(|t, _| routes.contains_key(t));

        for (target, g) in self.grants.iter_mut() {
            if g.renewing || now < g.granted_at + g.ttl_ms * 7 / 10 {
                continue;
            }
            // 到了续期时刻：目标还连着、且没有直连就续；不连了或直连已恢复就放弃（不为闲置的转接占着转接节点的名额）。
            if active.get(target).is_some_and(|k| *k != "direct") {
                g.renewing = true;
                plan.renew.push((*target, g.via));
            } else {
                plan.drop.push(*target);
            }
        }
        for t in &plan.drop {
            self.grants.remove(t);
        }

        if settings.enabled {
            for (target, since) in &self.relay_since {
                if *target == me || !members.contains(target) || routes.contains_key(target) || self.pending.contains(target) {
                    continue;
                }
                if now.saturating_sub(*since) < settings.relay_grace_ms {
                    continue;
                }
                if self.backoff.get(target).is_some_and(|(next, _)| now < *next) {
                    continue;
                }
                plan.dial.push(*target);
            }
            plan.dial.sort_by_key(|n| n.0);
            for t in &plan.dial {
                self.pending.insert(*t);
            }
        }
        plan.drop.sort_by_key(|n| n.0);
        plan.renew.sort_by_key(|(n, _)| n.0);
        plan
    }

    /// 自动请求（或续期）成功：记下授权，清退避。
    pub(crate) fn granted(&mut self, now: u64, target: NodeId, via: NodeId, ttl_ms: u64) {
        self.pending.remove(&target);
        self.backoff.remove(&target);
        self.grants.insert(target, Grant { via, granted_at: now, ttl_ms: ttl_ms.max(1_000), renewing: false });
    }

    /// 自动请求失败：退避 30 秒起、每次翻倍、最多 5 分钟。
    pub(crate) fn dial_failed(&mut self, now: u64, settings: &TransitAutoSettings, target: NodeId) {
        self.pending.remove(&target);
        let delay = match self.backoff.get(&target) {
            Some((_, d)) => (d.saturating_mul(2)).min(settings.backoff_max_ms),
            None => settings.backoff_min_ms,
        };
        self.backoff.insert(target, (now + delay, delay));
    }

    /// 续期被拒或失败：放弃这条转接。
    pub(crate) fn renew_failed(&mut self, target: NodeId) {
        self.grants.remove(&target);
    }

    #[cfg(test)]
    fn backoff_of(&self, target: NodeId) -> Option<u64> {
        self.backoff.get(&target).map(|(_, d)| *d)
    }
}

/// 转接候选排序：`(候选, 本机→候选 RTT, 候选→目标 RTT)`。按两段之和升序；
/// 本机到候选的 RTT 未知的排在已知的后面；目标段 RTT 未知按最大计。
pub(crate) fn rank_transit_candidates(mut c: Vec<(NodeId, Option<u32>, Option<u32>)>) -> Vec<NodeId> {
    c.sort_by_key(|(n, ab, bc)| {
        let bc = u64::from(bc.unwrap_or(u32::MAX));
        (ab.is_none(), u64::from(ab.unwrap_or(0)) + bc, n.0)
    });
    c.into_iter().map(|(n, _, _)| n).collect()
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
        let legacy = TransitPolicy { servers: TransitServers::Disabled, ..TransitPolicy::default() };
        assert!(needs_transit_default_migration(false, true, Some(&legacy)));
        // 已检查过（含管理员显式设置过策略）、不是管理设备、没有配置、策略已被定制：都不动。
        assert!(!needs_transit_default_migration(true, true, Some(&legacy)));
        assert!(!needs_transit_default_migration(false, false, Some(&legacy)));
        assert!(!needs_transit_default_migration(false, true, None));
        assert!(!needs_transit_default_migration(false, true, Some(&TransitPolicy::default())));
        let custom = TransitPolicy { servers: TransitServers::Disabled, denied_servers: vec![NodeId([9; 32])], ..TransitPolicy::default() };
        assert!(!needs_transit_default_migration(false, true, Some(&custom)));
        let no_requests = TransitPolicy { requests_allowed: false, servers: TransitServers::Disabled, denied_servers: vec![] };
        assert!(!needs_transit_default_migration(false, true, Some(&no_requests)));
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
        TransitAutoSettings { ttl_ms: 10_000, ..TransitAutoSettings::default() }
    }

    #[test]
    fn auto_dials_only_after_relay_only_grace() {
        let s = settings();
        let mut a = TransitAuto::default();
        let routes = HashMap::new();
        let peers = [(C, "relay", Some(70)), (B, "direct", Some(40))];
        assert!(a.plan(0, &s, ME, &peers, &members(), &routes).dial.is_empty(), "刚变成只有中继路径，先等一会儿");
        assert!(a.plan(4_000, &s, ME, &peers, &members(), &routes).dial.is_empty());
        assert_eq!(a.plan(5_000, &s, ME, &peers, &members(), &routes).dial, vec![C]);
        // 请求进行中不重复发起。
        assert!(a.plan(6_000, &s, ME, &peers, &members(), &routes).dial.is_empty());
    }

    #[test]
    fn no_dial_for_direct_existing_route_non_member_or_self_or_disabled() {
        let s = settings();
        let mut a = TransitAuto::default();
        let peers = [(C, "direct", Some(10)), (D, "relay", Some(70)), (ME, "relay", None), (NodeId([9; 32]), "relay", None)];
        let routes: HashMap<_, _> = [(D, B)].into_iter().collect();
        a.plan(0, &s, ME, &peers, &members(), &routes);
        let p = a.plan(60_000, &s, ME, &peers, &members(), &routes);
        assert!(p.dial.is_empty(), "{p:?}");

        let off = TransitAutoSettings { enabled: false, ..s };
        let mut a = TransitAuto::default();
        let peers = [(C, "relay", Some(70))];
        a.plan(0, &off, ME, &peers, &members(), &HashMap::new());
        assert!(a.plan(60_000, &off, ME, &peers, &members(), &HashMap::new()).dial.is_empty());
    }

    #[test]
    fn relay_timer_resets_when_path_changes() {
        let s = settings();
        let mut a = TransitAuto::default();
        let routes = HashMap::new();
        a.plan(0, &s, ME, &[(C, "relay", None)], &members(), &routes);
        a.plan(3_000, &s, ME, &[(C, "direct", None)], &members(), &routes);
        a.plan(4_000, &s, ME, &[(C, "relay", None)], &members(), &routes);
        assert!(a.plan(8_000, &s, ME, &[(C, "relay", None)], &members(), &routes).dial.is_empty());
        assert_eq!(a.plan(9_000, &s, ME, &[(C, "relay", None)], &members(), &routes).dial, vec![C]);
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
            assert_eq!(a.plan(now, &s, ME, &peers, &members(), &routes).dial, vec![C]);
            a.dial_failed(now, &s, C);
            assert_eq!(a.backoff_of(C), Some(expect));
            assert!(a.plan(now + expect - 1, &s, ME, &peers, &members(), &routes).dial.is_empty());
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
        assert!(a.plan(7_999, &s, ME, &peers, &members(), &routes).renew.is_empty());
        assert_eq!(a.plan(8_000, &s, ME, &peers, &members(), &routes).renew, vec![(C, B)]);
        // 续期进行中不重复。
        assert!(a.plan(8_500, &s, ME, &peers, &members(), &routes).renew.is_empty());
        // 续期成功：从新时刻重新计时。
        a.granted(9_000, C, B, 10_000);
        assert!(a.plan(15_999, &s, ME, &peers, &members(), &routes).renew.is_empty());
        assert_eq!(a.plan(16_000, &s, ME, &peers, &members(), &routes).renew, vec![(C, B)]);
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
        assert_eq!(a.plan(7_000, &s, ME, &[(C, "transit", None)], &members(), &routes).renew, vec![(C, B)]);
        a.granted(8_000, C, B, 10_000);
        // 目标暂时不在活跃列表里不立即放弃；到续期时刻仍不在才放弃。
        assert!(a.plan(9_000, &s, ME, &[], &members(), &routes).drop.is_empty());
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
        assert_eq!(ranked, vec![b2, b1, b4, b3]);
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
        assert_eq!(TransitAutoSettings::from_lookup(|_| None), TransitAutoSettings::default());
    }
}
