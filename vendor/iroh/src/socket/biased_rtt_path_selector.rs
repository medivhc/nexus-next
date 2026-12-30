//! Default [`PathSelector`] implementation.
//!
//! [`BiasedRttPathSelector`] preserves iroh's historical "lowest biased RTT wins, with
//! stickiness against flapping" behaviour and is what's installed when no custom
//! selector is provided.

use std::{
    collections::{HashSet, VecDeque},
    sync::{Arc, Mutex, OnceLock, RwLock},
    time::Duration,
};

use n0_future::time::Instant;

use rustc_hash::FxHashMap;
use tracing::trace;

use super::{
    remote_map::{PathSelection, PathSelectionContext, PathSelectionData, PathSelector},
    transports::AddrKind,
};
use crate::socket::transports::FourTuple;

/// How much do we prefer IPv6 over IPv4 by default.
const IPV6_RTT_ADVANTAGE: Duration = Duration::from_millis(3);

/// NEXUS (R293): same-tier hysteresis floor: benefit must be at least 20ms ...
const NEXUS_RTT_SWITCHING_MIN: Duration = Duration::from_millis(20);
/// ... and at least 20% of the current path's biased RTT.
const NEXUS_RTT_SWITCHING_PERCENT: u32 = 20;
/// Number of consecutive selector samples a same-tier improvement must persist before switching.
const NEXUS_SWITCH_SUSTAIN_SAMPLES: u32 = 3;
/// Sliding-window switch budget per peer (R293): at most 6 switches per 10 minutes.
const NEXUS_SWITCH_BUDGET_MAX: usize = 6;
const NEXUS_SWITCH_BUDGET_WINDOW: Duration = Duration::from_secs(600);

/// NEXUS (R252): 可靠流转接的 RTT 劣势：队头阻塞 + 多一跳依赖，往返相近时优先直连。
const NEXUS_TRANSIT_RTT_PENALTY: Duration = Duration::from_millis(50);
/// NEXUS (R252): UDP 转接（R183）的 RTT 劣势：无队头阻塞，但多一跳依赖，
/// 往返相近时优先直连；明显更低时仍按最低延迟胜出。
const NEXUS_UDP_TRANSIT_RTT_PENALTY: Duration = Duration::from_millis(10);

/// NEXUS (R252/R293): 同层切换的最小驻留时间（10s→60s）。切到一条路径后，
/// 驻留期内不再因一般性的 RTT 差异切走；路径消失/黑洞逃逸不受此限。
const NEXUS_SWITCH_DWELL: Duration = Duration::from_secs(60);
/// NEXUS (R291): 公共后备中继相对自建候选的 RTT 惩罚：只要自有路径可用，
/// 不因公共延迟更低而把新数据路径切到公共后备（自有全部失败时由 assist/standby 接管）。
const NEXUS_PUBLIC_RELAY_PENALTY: Duration = Duration::from_secs(60);

/// NEXUS (R293): 严重劣化逃逸在高 RTT 区收紧为 gap ≥ max(200ms, 当前的 50%)，
/// 且须连续两个选择周期成立才逃逸（避免 300↔900ms 交替噪声触发横跳）。
const NEXUS_SEVERE_GAP_MIN: Duration = Duration::from_millis(200);
const NEXUS_SEVERE_SUSTAIN_CYCLES: u32 = 2;

/// NEXUS (R252): 层级提升守卫：当前是 backup（中继）时，只有 primary 的
/// biased RTT 不比当前差超过 max(20ms, 当前的 20%) 才提升。否则留在明显
/// 更快的中继上（relay 15ms 时不被 235ms 直连/310ms 转接抢走），避免
/// 严重劣化逃逸与层级提升之间无限振荡，也避免转接对中继的层级碾压
/// （relay 90ms 时不锁死 170ms 转接）。与控制面收益门同量级。
const NEXUS_PROMOTION_MARGIN_MIN: Duration = Duration::from_millis(20);

/// Whether a transport is a primary path or a backup.
///
/// Primary paths are used preferentially.  Backup paths are only used when no primary
/// path is available.  This is independent of the QUIC `PathStatus`; today the only
/// transport classified as backup is the relay transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TransportType {
    /// A primary path: used whenever available.
    Primary,
    /// A backup path: only used when no primary path is available.
    Backup,
}

/// Bias configuration for a single transport kind.
///
/// Used by [`BiasedRttPathSelector`] to bias path selection per address kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TransportBias {
    transport_type: TransportType,
    /// RTT bias in nanoseconds.  Negative values make this transport more preferred.
    rtt_bias: i128,
}

impl TransportBias {
    /// Creates a primary transport bias with no RTT advantage.
    pub(crate) fn primary() -> Self {
        Self {
            transport_type: TransportType::Primary,
            rtt_bias: 0,
        }
    }

    /// Creates a backup transport bias with no RTT advantage.
    fn backup() -> Self {
        Self {
            transport_type: TransportType::Backup,
            rtt_bias: 0,
        }
    }

    /// Adds an RTT advantage to this transport, making it more preferred.
    pub(crate) fn with_rtt_advantage(mut self, advantage: Duration) -> Self {
        self.rtt_bias -= advantage.as_nanos() as i128;
        self
    }

    /// Adds an RTT disadvantage to this transport, making it less preferred.
    pub(crate) fn with_rtt_disadvantage(mut self, disadvantage: Duration) -> Self {
        self.rtt_bias += disadvantage.as_nanos() as i128;
        self
    }
}

/// NEXUS (R293): last switch reason + RTT for a remote transport address, consumed by
/// connection diagnostics so `path.selected` carries `reason` and `rtt_ms`.
type SwitchReasonKey = iroh_base::TransportAddr;
static NEXUS_SWITCH_INFO: OnceLock<Mutex<FxHashMap<SwitchReasonKey, (String, u64)>>> = OnceLock::new();

fn remember_switch_reason(path: &FourTuple, reason: &'static str, rtt_ms: u64) {
    let key: iroh_base::TransportAddr = path.remote().into();
    let map = NEXUS_SWITCH_INFO.get_or_init(|| Mutex::new(FxHashMap::default()));
    let mut map = map.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() >= 256 {
        map.clear();
    }
    map.insert(key, (reason.to_string(), rtt_ms));
}

/// NEXUS (R293): last switch reason and RTT recorded for `remote` (if any).
#[cfg_attr(not(feature = "unstable-custom-transports"), allow(unreachable_pub))]
pub(crate) fn nexus_last_switch_info(remote: &iroh_base::TransportAddr) -> Option<(String, u64)> {
    let map = NEXUS_SWITCH_INFO.get_or_init(|| Mutex::new(FxHashMap::default()));
    map.lock().unwrap_or_else(|e| e.into_inner()).get(remote).cloned()
}

/// Key identifying the peer behind a path, for the per-peer switch budget.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum PeerKey {
    Relay(iroh_base::EndpointId),
    Ip(std::net::SocketAddr),
    Custom([u8; 32]),
    Other(String),
}

impl PeerKey {
    fn of(path: &FourTuple) -> Self {
        match path.remote() {
            // A relay path always carries the peer endpoint id.
            super::transports::Addr::Relay(_, endpoint_id) => Self::Relay(endpoint_id),
            super::transports::Addr::Ip(sock) => Self::Ip(sock),
            super::transports::Addr::Custom(custom) => {
                let data = custom.data();
                if data.len() >= 64 {
                    let mut target = [0u8; 32];
                    target.copy_from_slice(&data[32..64]);
                    Self::Custom(target)
                } else {
                    Self::Other(format!("{custom:?}"))
                }
            }
        }
    }
}

/// The default [`PathSelector`] used by iroh.
///
/// NEXUS (R293): same-tier switch hysteresis is relative (>= max(20ms, 20% of current
/// biased RTT) for 3 consecutive samples), dwell is 60s (missing record counts as just
/// switched), severe-degradation escape requires gap >= max(200ms, 50%) for 2 cycles,
/// and each peer has a rolling 6-switches/10-minute budget. Vanished/blackholed current
/// paths still fall back immediately. All biases are configured per [`AddrKind`].
#[derive(Debug, Clone)]
pub(crate) struct BiasedRttPathSelector {
    biases: Arc<FxHashMap<AddrKind, TransportBias>>,
    /// NEXUS (R291): 本端点当前活跃的自有中继 URL 集合；不为空时其它中继视为公共后备。
    nexus_own_relays: Arc<RwLock<HashSet<iroh_base::RelayUrl>>>,
    /// NEXUS (R252/R293): when each path was last switched to, for the dwell check.
    switched_at: Arc<Mutex<FxHashMap<FourTuple, Instant>>>,
    /// NEXUS (R293): consecutive improvement samples keyed by current path.
    improvement_samples: Arc<Mutex<FxHashMap<FourTuple, (FourTuple, u32)>>>,
    /// NEXUS (R293): consecutive severe-degradation cycles keyed by current path.
    severe_samples: Arc<Mutex<FxHashMap<FourTuple, (FourTuple, u32)>>>,
    /// NEXUS (R293): rolling per-peer switch timestamps for the 6/10min budget.
    switch_history: Arc<Mutex<FxHashMap<PeerKey, VecDeque<Instant>>>>,
    /// NEXUS: asymmetric EWMA (srtt_ns, rttvar_ns) per current path to normalize
    /// severe-degradation escape thresholds under high-jitter relay links.
    rtt_stats: Arc<Mutex<FxHashMap<FourTuple, (i128, i128)>>>,
}

impl Default for BiasedRttPathSelector {
    fn default() -> Self {
        let mut map = FxHashMap::default();
        map.insert(AddrKind::IpV4, TransportBias::primary());
        map.insert(
            AddrKind::IpV6,
            TransportBias::primary().with_rtt_advantage(IPV6_RTT_ADVANTAGE),
        );
        map.insert(AddrKind::Relay, TransportBias::backup());
        // NEXUS (R252): Peer Transit（经另一台设备转接，R132）与直连同为 primary，
        // 按 biased RTT 选最低延迟：慢直连（矩阵实测 235–384ms）可以输给快转接，
        // 快直连仍靠惩罚项胜出；中继保持 backup，只在 primary 全灭或严重劣化时接管。
        map.insert(
            AddrKind::Custom(crate::NEXUS_TRANSIT_TRANSPORT_ID),
            TransportBias::primary().with_rtt_disadvantage(NEXUS_TRANSIT_RTT_PENALTY),
        );
        map.insert(
            AddrKind::Custom(crate::NEXUS_UDP_TRANSIT_TRANSPORT_ID),
            TransportBias::primary().with_rtt_disadvantage(NEXUS_UDP_TRANSIT_RTT_PENALTY),
        );
        Self {
            biases: Arc::new(map),
            nexus_own_relays: Arc::new(RwLock::new(HashSet::new())),
            switched_at: Arc::new(Mutex::new(FxHashMap::default())),
            improvement_samples: Arc::new(Mutex::new(FxHashMap::default())),
            severe_samples: Arc::new(Mutex::new(FxHashMap::default())),
            switch_history: Arc::new(Mutex::new(FxHashMap::default())),
            rtt_stats: Arc::new(Mutex::new(FxHashMap::default())),
        }
    }
}

impl BiasedRttPathSelector {
    /// NEXUS (R291): construct with a shared own-relay set handle.
    pub(crate) fn nexus_with_own_relays(
        own_relays: Arc<RwLock<HashSet<iroh_base::RelayUrl>>>,
    ) -> Self {
        let mut this = Self::default();
        this.nexus_own_relays = own_relays;
        this
    }

    /// Returns a new selector with the given bias added or updated for `kind`.
    #[cfg(all(test, feature = "unstable-custom-transports"))]
    pub(crate) fn with_bias(self, kind: AddrKind, bias: TransportBias) -> Self {
        let mut map = (*self.biases).clone();
        map.insert(kind, bias);
        Self {
            biases: Arc::new(map),
            nexus_own_relays: self.nexus_own_relays,
            switched_at: self.switched_at,
            improvement_samples: self.improvement_samples,
            severe_samples: self.severe_samples,
            switch_history: self.switch_history,
            rtt_stats: self.rtt_stats,
        }
    }

    /// Looks up the bias for an address.  Defaults to primary with no RTT bias.
    fn bias_for(&self, addr: &FourTuple) -> TransportBias {
        self.biases
            .get(&addr.addr_kind())
            .copied()
            .unwrap_or_else(TransportBias::primary)
    }

    /// Computes the sort key for a path: lower is better.
    fn sort_key(&self, addr: &FourTuple, rtt: Duration) -> (TransportType, i128) {
        let bias = self.bias_for(addr);
        let mut biased_rtt = (rtt.as_nanos() as i128).saturating_add(bias.rtt_bias);
        if let FourTuple::Relay { url, .. } = addr {
            let own = self.nexus_own_relays.read().unwrap_or_else(|e| e.into_inner());
            if !own.is_empty() && !own.contains(url) {
                biased_rtt = biased_rtt
                    .saturating_add(NEXUS_PUBLIC_RELAY_PENALTY.as_nanos() as i128);
            }
        }
        (bias.transport_type, biased_rtt)
    }

    /// NEXUS (R291): update the own relay set used to keep public fallback lower priority.
    pub(crate) fn nexus_set_own_relays(
        own_relays: &Arc<RwLock<HashSet<iroh_base::RelayUrl>>>,
        relays: Vec<iroh_base::RelayUrl>,
    ) {
        *own_relays.write().unwrap_or_else(|e| e.into_inner()) = relays.into_iter().collect();
    }

    /// NEXUS (R293): true when the peer still has switch budget left in the rolling window.
    fn budget_allows(&self, peer: &PeerKey, now: Instant) -> bool {
        let mut hist = self.switch_history.lock().unwrap_or_else(|e| e.into_inner());
        let h = hist.entry(peer.clone()).or_default();
        while h.front().is_some_and(|t| now.duration_since(*t) >= NEXUS_SWITCH_BUDGET_WINDOW) {
            h.pop_front();
        }
        h.len() < NEXUS_SWITCH_BUDGET_MAX
    }

    fn record_switch_budget(&self, peer: &PeerKey, now: Instant) {
        let mut hist = self.switch_history.lock().unwrap_or_else(|e| e.into_inner());
        let h = hist.entry(peer.clone()).or_default();
        while h.front().is_some_and(|t| now.duration_since(*t) >= NEXUS_SWITCH_BUDGET_WINDOW) {
            h.pop_front();
        }
        h.push_back(now);
    }

    fn clear_samples_for_current(&self, current: &FourTuple) {
        self.improvement_samples.lock().unwrap_or_else(|e| e.into_inner()).remove(current);
        self.severe_samples.lock().unwrap_or_else(|e| e.into_inner()).remove(current);
    }

    /// Counts consecutive samples where `candidate` beats `current` by `needed`; returns true
    /// once the required number of samples has been reached.
    fn sustain_improvement(&self, current: &FourTuple, candidate: &FourTuple, needed: u32) -> bool {
        let mut m = self.improvement_samples.lock().unwrap_or_else(|e| e.into_inner());
        let entry = m.entry(current.clone()).or_insert_with(|| (candidate.clone(), 0));
        if entry.0 != *candidate {
            *entry = (candidate.clone(), 1);
        } else {
            entry.1 = entry.1.saturating_add(1);
        }
        entry.1 >= needed
    }

    /// Counts consecutive severe-degradation cycles for the current path; returns true once
    /// `needed` cycles have been observed.
    fn sustain_severe(&self, current: &FourTuple, candidate: &FourTuple, needed: u32) -> bool {
        let mut m = self.severe_samples.lock().unwrap_or_else(|e| e.into_inner());
        let entry = m.entry(current.clone()).or_insert_with(|| (candidate.clone(), 0));
        if entry.0 != *candidate {
            *entry = (candidate.clone(), 1);
        } else {
            entry.1 = entry.1.saturating_add(1);
        }
        entry.1 >= needed
    }
}

impl PathSelector for BiasedRttPathSelector {
    fn select(&self, ctx: &PathSelectionContext<'_>) -> PathSelection {
        let current = ctx.current();
        let now = Instant::now();
        let mut best: Option<(PathSelectionData<'_>, (TransportType, i128), Duration)> = None;
        let mut best_any: Option<(PathSelectionData<'_>, i128)> = None;
        let mut current_key: Option<(TransportType, i128)> = None;
        let mut current_rtt: Option<Duration> = None;

        trace!("dumping path RTTs");
        for psd in ctx.paths() {
            let network_path = psd.network_path();
            let Some(stats) = psd.stats() else {
                continue;
            };
            let rtt = stats.rtt;
            trace!(%network_path, ?rtt);
            let key = self.sort_key(network_path, rtt);
            if Some(network_path) == current && current_key.is_none_or(|c| key < c) {
                current_key = Some(key);
                current_rtt = Some(rtt);
            }
            if best.as_ref().is_none_or(|(_, b, _)| key < *b) {
                best = Some((psd.clone(), key, rtt));
            }
            if best_any.as_ref().is_none_or(|(_, b)| key.1 < *b) {
                best_any = Some((psd, key.1));
            }
        }

        let mut selection = PathSelection::none();
        let Some((best_psd, (best_tier, best_biased), best_rtt)) = best else {
            return selection;
        };
        let rtt_ms = |d: Duration| d.as_millis().min(u64::MAX as u128) as u64;

        let emit = |selection: &mut PathSelection,
                    psd: &PathSelectionData<'_>,
                    reason: &'static str,
                    emergency: bool,
                    rtt: Duration| {
            if current != Some(psd.network_path()) {
                let peer = PeerKey::of(psd.network_path());
                if !emergency && !self.budget_allows(&peer, now) {
                    return false;
                }
                let mut at = self.switched_at.lock().unwrap_or_else(|e| e.into_inner());
                // Bound the table with a generous retention: we must not forget a
                // long-dwelling path, because a missing record means "just switched".
                at.retain(|_, t| now.duration_since(*t) < Duration::from_secs(24 * 3600));
                at.insert(psd.network_path().clone(), now);
                drop(at);
                let history_peer = PeerKey::of(psd.network_path());
                self.record_switch_budget(&history_peer, now);
                if let Some(cur) = current {
                    self.clear_samples_for_current(cur);
                }
                remember_switch_reason(psd.network_path(), reason, rtt_ms(rtt));
            }
            selection.set(psd);
            true
        };

        // No current path (or its stats vanished / it was discarded): immediate fallback.
        let Some((current_tier, current_biased)) = current_key else {
            emit(&mut selection, &best_psd, "path_vanished", true, best_rtt);
            return selection;
        };
        let current = current.expect("current_key exists only for a current path");
        let current_rtt_val = current_rtt.unwrap_or_default();
        // Adaptive jitter envelope (asymmetric EWMA: fast rise, slow decay).
        // First sample seeds srtt with rttvar=0 so steady links keep exact 200ms/50% thresholds.
        let current_rttvar = {
            let mut stats = self.rtt_stats.lock().unwrap_or_else(|e| e.into_inner());
            let entry = stats.entry(current.clone()).or_insert((current_biased, 0));
            let (srtt, rttvar) = *entry;
            let err = (current_biased - srtt).abs();
            // Fast rise on spikes (1/2), slow decay on recovery (1/8 or 1/4).
            let next_srtt = if current_biased > srtt {
                srtt + (current_biased - srtt) / 2
            } else {
                srtt - (srtt - current_biased) / 8
            };
            let next_var = if err > rttvar {
                rttvar + (err - rttvar) / 2
            } else {
                rttvar - (rttvar - err) / 4
            };
            *entry = (next_srtt, next_var);
            next_var
        };
        let severe_needed = (NEXUS_SEVERE_GAP_MIN.as_nanos() as i128)
            .max(current_biased / 2)
            .max(current_rttvar.saturating_mul(2));
        // Severe degradation escape: gap >= max(200ms, current/2, 2*rttvar) for two cycles.
        let severe_candidate = best_any.as_ref().and_then(|(any_psd, any_biased)| {
            let gap = current_biased.saturating_sub(*any_biased);
            let severe_gap = *any_biased > 0 && gap >= severe_needed && current != any_psd.network_path();
            if severe_gap
                && self.sustain_severe(current, any_psd.network_path(), NEXUS_SEVERE_SUSTAIN_CYCLES)
            {
                Some(any_psd.clone())
            } else {
                None
            }
        });
        if let Some(any_psd) = severe_candidate {
            emit(&mut selection, &any_psd, "severe_degradation", false, current_rtt_val);
            return selection;
        }
        if best_any
            .as_ref()
            .is_none_or(|(_, any_biased)| {
                let gap = current_biased.saturating_sub(*any_biased);
                !(*any_biased > 0 && gap >= severe_needed)
            })
        {
            self.severe_samples.lock().unwrap_or_else(|e| e.into_inner()).remove(current);
        }

        if best_psd.network_path() == current {
            // Keep severe-cycle accumulation alive until the second cycle escapes.
            self.improvement_samples.lock().unwrap_or_else(|e| e.into_inner()).remove(current);
            return selection;
        }

        if best_tier < current_tier {
            // Tier improvement (relay -> primary): immediate when within promotion margin.
            let margin = (NEXUS_PROMOTION_MARGIN_MIN.as_nanos() as i128).max(current_biased / 5);
            if best_biased <= current_biased + margin {
                emit(&mut selection, &best_psd, "tier_improvement", false, best_rtt);
            }
            return selection;
        }

        if best_tier == current_tier {
            let min_gain = (NEXUS_RTT_SWITCHING_MIN.as_nanos() as i128)
                .max(current_biased * NEXUS_RTT_SWITCHING_PERCENT as i128 / 100);
            if best_biased + min_gain <= current_biased {
                let transit_upgrade = {
                    fn via_of(p: &FourTuple) -> Option<&[u8]> {
                        match p {
                            FourTuple::Custom { remote, .. }
                                if matches!(
                                    remote.id(),
                                    crate::NEXUS_TRANSIT_TRANSPORT_ID
                                        | crate::NEXUS_UDP_TRANSIT_TRANSPORT_ID
                                ) =>
                            {
                                remote.data().get(..32)
                            }
                            _ => None,
                        }
                    }
                    via_of(current).is_some() && via_of(current) == via_of(best_psd.network_path())
                };
                if transit_upgrade {
                    emit(&mut selection, &best_psd, "transit_upgrade", false, best_rtt);
                    return selection;
                }
                let sustained = self.sustain_improvement(
                    current,
                    best_psd.network_path(),
                    NEXUS_SWITCH_SUSTAIN_SAMPLES,
                );
                // Missing switched_at means the path was just switched to: block same-tier switch.
                let dwelt = self
                    .switched_at
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(current)
                    .is_some_and(|t| now.duration_since(*t) >= NEXUS_SWITCH_DWELL);
                if dwelt && sustained {
                    emit(&mut selection, &best_psd, "same_tier_hysteresis", false, best_rtt);
                    return selection;
                }
            } else {
                self.improvement_samples.lock().unwrap_or_else(|e| e.into_inner()).remove(current);
            }
        }
        selection
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

    use iroh_base::{EndpointId, RelayUrl};
    use noq::PathStats;

    use super::*;
    use crate::socket::{
        remote_map::{PathSelectionContext, PathSelectionData},
        transports::{self, Addr},
    };

    fn v4(port: u16) -> transports::FourTuple {
        transports::FourTuple::from_remote(Addr::Ip(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            port,
        ))))
    }

    fn v6(port: u16) -> transports::FourTuple {
        transports::FourTuple::from_remote(Addr::Ip(SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::LOCALHOST,
            port,
            0,
            0,
        ))))
    }

    fn relay(port: u16) -> transports::FourTuple {
        let url = format!("https://relay{port}.iroh.computer")
            .parse::<RelayUrl>()
            .unwrap();
        transports::FourTuple::from_remote(Addr::Relay(
            url,
            EndpointId::from_bytes(&[0u8; 32]).unwrap(),
        ))
    }

    fn psd(addr: &transports::FourTuple, rtt_ms: u64) -> PathSelectionData<'_> {
        // PathStats is #[non_exhaustive], so build via Default + field assignment.
        let mut stats = PathStats::default();
        stats.rtt = Duration::from_millis(rtt_ms);
        PathSelectionData::for_test(addr, Some(stats))
    }

    /// Runs [`BiasedRttPathSelector::default`] against the given paths and current
    /// selection, returning the selector's primary pick (cloned, for easier asserts).
    fn select_with_default(
        current: Option<&transports::FourTuple>,
        paths: Vec<PathSelectionData<'_>>,
    ) -> Option<transports::FourTuple> {
        let ctx = PathSelectionContext::for_test(current, paths);
        BiasedRttPathSelector::default()
            .select(&ctx)
            .selected()
            .cloned()
    }

    #[test]
    fn ipv6_wins_over_ipv4_within_bias() {
        let v4 = v4(1);
        let v6 = v6(1);

        // Equal RTTs: IPv6 wins because of the bias advantage.
        let chosen = select_with_default(None, vec![psd(&v4, 10), psd(&v6, 10)]);
        assert_eq!(chosen.as_ref(), Some(&v6));

        // IPv6 still wins when 2ms slower (within the 3ms bias).
        let chosen = select_with_default(None, vec![psd(&v4, 10), psd(&v6, 12)]);
        assert_eq!(chosen.as_ref(), Some(&v6));

        // IPv4 wins when IPv6 is 10ms slower (exceeds 3ms bias).
        let chosen = select_with_default(None, vec![psd(&v4, 10), psd(&v6, 20)]);
        assert_eq!(chosen.as_ref(), Some(&v4));
    }

    #[test]
    fn primary_wins_over_backup_regardless_of_rtt() {
        let v4 = v4(1);
        let relay = relay(1);

        // Primary tier beats backup tier even when the backup has a much lower RTT.
        let chosen = select_with_default(None, vec![psd(&v4, 100), psd(&relay, 10)]);
        assert!(matches!(
            chosen.as_ref().map(|t| t.remote()),
            Some(Addr::Ip(_))
        ));

        // Even more extreme: 1000ms primary still wins over 1ms backup.
        let chosen = select_with_default(None, vec![psd(&v4, 1000), psd(&relay, 1)]);
        assert!(matches!(
            chosen.as_ref().map(|t| t.remote()),
            Some(Addr::Ip(_))
        ));
    }

    fn set_dwell_elapsed(selector: &BiasedRttPathSelector, path: &transports::FourTuple, ago: Duration) {
        selector
            .switched_at
            .lock()
            .unwrap()
            .insert(path.clone(), Instant::now() - ago);
    }

    fn select_until(selector: &BiasedRttPathSelector, current: &transports::FourTuple, paths: Vec<PathSelectionData<'_>>, n: usize) -> Option<transports::FourTuple> {
        let mut out = None;
        for _ in 0..n {
            let ctx = PathSelectionContext::for_test(Some(current), paths.clone());
            out = selector.select(&ctx).selected().cloned();
            if out.is_some() {
                break;
            }
        }
        out
    }

    #[test]
    fn same_tier_only_switches_with_relative_hysteresis() {
        let v4_1 = v4(1);
        let v4_2 = v4(2);
        let selector = BiasedRttPathSelector::default();
        set_dwell_elapsed(&selector, &v4_1, NEXUS_SWITCH_DWELL + Duration::from_secs(1));

        // 19ms diff < max(20ms, 20%) threshold → keep current.
        let chosen = select_until(&selector, &v4_1, vec![psd(&v4_1, 100), psd(&v4_2, 81)], 5);
        assert_eq!(chosen, None);

        // 20ms diff hits threshold, but needs 3 consecutive samples.
        let chosen = select_until(&selector, &v4_1, vec![psd(&v4_1, 100), psd(&v4_2, 80)], 2);
        assert_eq!(chosen, None);
        let chosen = select_until(&selector, &v4_1, vec![psd(&v4_1, 100), psd(&v4_2, 80)], 1);
        assert_eq!(chosen.as_ref(), Some(&v4_2));

        // Relative 20% dominates when current is high: 1000 -> 850 is only 15%.
        let selector = BiasedRttPathSelector::default();
        set_dwell_elapsed(&selector, &v4_1, NEXUS_SWITCH_DWELL + Duration::from_secs(1));
        let chosen = select_until(&selector, &v4_1, vec![psd(&v4_1, 1000), psd(&v4_2, 850)], 5);
        assert_eq!(chosen, None);
        let chosen = select_until(&selector, &v4_1, vec![psd(&v4_1, 1000), psd(&v4_2, 800)], 3);
        assert_eq!(chosen.as_ref(), Some(&v4_2));
    }

    // covers: R293 F293-1, F293-2, F293-3
    #[test]
    fn r293_dwell_60s_and_missing_switch_record_blocks() {
        let v4_1 = v4(1);
        let v4_2 = v4(2);
        let selector = BiasedRttPathSelector::default();
        // Missing switched_at is treated as just switched: no same-tier switch.
        let chosen = select_until(&selector, &v4_1, vec![psd(&v4_1, 200), psd(&v4_2, 10)], 6);
        assert_eq!(chosen, None);
        // 59s dwell still blocks.
        set_dwell_elapsed(&selector, &v4_1, NEXUS_SWITCH_DWELL - Duration::from_secs(1));
        let chosen = select_until(&selector, &v4_1, vec![psd(&v4_1, 200), psd(&v4_2, 10)], 6);
        assert_eq!(chosen, None);
        // Past 60s dwell and 3 samples allows the switch.
        set_dwell_elapsed(&selector, &v4_1, NEXUS_SWITCH_DWELL + Duration::from_secs(1));
        let chosen = select_until(&selector, &v4_1, vec![psd(&v4_1, 200), psd(&v4_2, 10)], 3);
        assert_eq!(chosen.as_ref(), Some(&v4_2));
    }

    #[test]
    fn r293_severe_gap_tightened_to_max_200ms_50pct_two_cycles() {
        // 300ms transit (biased 310) under 15ms relay: gap 295 >= max(200, 155), needs 2 cycles.
        let via = transit_udp(1);
        let relay = relay(1);
        let selector = BiasedRttPathSelector::default();
        let ctx = PathSelectionContext::for_test(Some(&via), vec![psd(&via, 300), psd(&relay, 15)]);
        assert_eq!(selector.select(&ctx).selected(), None, "第一周期只累计，不逃逸");
        let ctx = PathSelectionContext::for_test(Some(&via), vec![psd(&via, 300), psd(&relay, 15)]);
        assert_eq!(selector.select(&ctx).selected(), Some(&relay), "连续两周期严重劣化才逃逸");

        // gap 280 on current 900 fails the 50% half (needs 450): not severe.
        let direct = v4(1);
        let selector = BiasedRttPathSelector::default();
        set_dwell_elapsed(&selector, &direct, NEXUS_SWITCH_DWELL + Duration::from_secs(1));
        let chosen = select_until(&selector, &direct, vec![psd(&direct, 900), psd(&relay, 620)], 5);
        assert_eq!(chosen, None);
        // gap 500 on 900 meets both max(200,450).
        let selector = BiasedRttPathSelector::default();
        set_dwell_elapsed(&selector, &direct, NEXUS_SWITCH_DWELL + Duration::from_secs(1));
        let chosen = select_until(&selector, &direct, vec![psd(&direct, 900), psd(&relay, 400)], 2);
        assert_eq!(chosen, Some(relay));
    }

    #[test]
    fn r293_vanished_path_escapes_immediately() {
        let via = transit_udp(1);
        let direct = v4(1);
        let selector = BiasedRttPathSelector::default();
        let chosen = select_until(&selector, &direct, vec![psd(&direct, 400), psd(&via, 77)], 2);
        assert_eq!(chosen, Some(via.clone()));
        // Current path disappeared from candidates: switch at once, even during dwell.
        let ctx = PathSelectionContext::for_test(Some(&via), vec![psd(&direct, 60)]);
        assert_eq!(selector.select(&ctx).selected(), Some(&direct));
    }

    fn relay_same_peer(port: u16) -> transports::FourTuple {
        let url = format!("https://relay{port}.iroh.computer")
            .parse::<RelayUrl>()
            .unwrap();
        transports::FourTuple::from_remote(Addr::Relay(
            url,
            EndpointId::from_bytes(&[0u8; 32]).unwrap(),
        ))
    }

    #[test]
    fn r293_alternating_300_900_for_ten_minutes_stays_within_switch_budget() {
        let r1 = relay_same_peer(1);
        let r2 = relay_same_peer(2);
        let selector = BiasedRttPathSelector::default();
        let mut current = r1.clone();
        let mut switches = 0usize;
        // 10 minutes at 1s samples, alternating 300/900 every sample (harshest noise).
        for second in 0..600u64 {
            let (r1_rtt, r2_rtt) = if second % 2 == 0 { (300, 900) } else { (900, 300) };
            let ctx = PathSelectionContext::for_test(
                Some(&current),
                vec![psd(&r1, r1_rtt), psd(&r2, r2_rtt)],
            );
            if let Some(next) = selector.select(&ctx).selected().cloned() {
                switches += 1;
                current = next;
            }
        }
        assert!(switches <= 6, "10 分钟同 peer 切换应 ≤6 次，实际 {switches}");

        // Sustained 30s toggles would trigger severe escape each time; budget still bounds it.
        let selector = BiasedRttPathSelector::default();
        let mut current = r1.clone();
        let mut switches = 0usize;
        for block in 0..20u64 {
            let (r1_rtt, r2_rtt) = if block % 2 == 0 { (900, 300) } else { (300, 900) };
            for _ in 0..5 {
                let ctx = PathSelectionContext::for_test(
                    Some(&current),
                    vec![psd(&r1, r1_rtt), psd(&r2, r2_rtt)],
                );
                if let Some(next) = selector.select(&ctx).selected().cloned() {
                    switches += 1;
                    current = next;
                }
            }
        }
        assert!(switches <= 6, "有切换预算时 10 分钟最多 6 次，实际 {switches}");
    }

    #[test]
    fn r293_switch_reason_and_rtt_are_recorded_for_diag() {
        let via = transit_udp(1);
        // The switch diagnostic registry is process-global and keyed by remote address.
        // Do not share relay(1) with concurrent selector tests that publish other RTTs.
        let relay = relay(293);
        let selector = BiasedRttPathSelector::default();
        let ctx = PathSelectionContext::for_test(Some(&via), vec![psd(&via, 300), psd(&relay, 15)]);
        let _ = selector.select(&ctx);
        let ctx = PathSelectionContext::for_test(Some(&via), vec![psd(&via, 300), psd(&relay, 15)]);
        assert_eq!(selector.select(&ctx).selected(), Some(&relay));
        let remote: iroh_base::TransportAddr = relay.remote().into();
        let (reason, rtt) = nexus_last_switch_info(&remote).expect("应记录切换原因与 RTT");
        assert_eq!(reason, "severe_degradation");
        assert_eq!(rtt, 300);
    }

    #[test]
    fn no_current_path_selects_best() {
        let v4_1 = v4(1);
        let v4_2 = v4(2);
        let chosen = select_with_default(None, vec![psd(&v4_1, 20), psd(&v4_2, 10)]);
        assert_eq!(chosen.as_ref(), Some(&v4_2));
    }

    // covers: R252
    fn transit_udp(tag: u8) -> transports::FourTuple {
        transports::FourTuple::from_remote(Addr::Custom(iroh_base::CustomAddr::from_parts(
            crate::NEXUS_UDP_TRANSIT_TRANSPORT_ID,
            &[tag; 64],
        )))
    }

    // covers: R252
    fn transit_stream(tag: u8) -> transports::FourTuple {
        transports::FourTuple::from_remote(Addr::Custom(iroh_base::CustomAddr::from_parts(
            crate::NEXUS_TRANSIT_TRANSPORT_ID,
            &[tag; 64],
        )))
    }

    #[test]
    fn r252_transit_competes_with_direct_on_biased_rtt() {
        // Slow direct loses to fast UDP transit once the severe gap persists two cycles.
        let direct = v4(1);
        let via = transit_udp(1);
        let selector = BiasedRttPathSelector::default();
        let chosen = select_until(&selector, &direct, vec![psd(&direct, 400), psd(&via, 77)], 2);
        assert_eq!(chosen, Some(via.clone()));
        // Fast direct keeps winning: transit penalty means near-equal RTT stays direct.
        let chosen = select_with_default(Some(&direct), vec![psd(&direct, 80), psd(&via, 77)]);
        assert_eq!(chosen, None);
        // Stream transit carries the 50ms head-of-line penalty.
        let stream = transit_stream(2);
        let chosen = select_with_default(Some(&direct), vec![psd(&direct, 100), psd(&stream, 77)]);
        assert_eq!(chosen, None, "77+50 biased must not beat 100 direct");
        let selector = BiasedRttPathSelector::default();
        let chosen = select_until(&selector, &direct, vec![psd(&direct, 400), psd(&stream, 77)], 2);
        assert_eq!(chosen, Some(stream));
        // Transit promotes over relay only within the promotion margin
        // (biased 110 vs relay 90: diff = margin 20ms), not by tier crush.
        let relay = relay(1);
        let chosen = select_with_default(Some(&relay), vec![psd(&relay, 90), psd(&via, 100)]);
        assert_eq!(chosen.as_ref(), Some(&via));
        let chosen = select_with_default(Some(&relay), vec![psd(&relay, 90), psd(&via, 120)]);
        assert_eq!(chosen, None, "biased 130 vs relay 90 exceeds the promotion margin");
    }

    #[test]
    fn r252_severe_degradation_escapes_tier_and_dwell() {
        // Degraded transit (300+10) under a fast relay (15): two cycles escape immediately.
        let via = transit_udp(1);
        let relay = relay(1);
        let selector = BiasedRttPathSelector::default();
        let ctx = PathSelectionContext::for_test(Some(&via), vec![psd(&via, 300), psd(&relay, 15)]);
        assert_eq!(selector.select(&ctx).selected(), None);
        let ctx = PathSelectionContext::for_test(Some(&via), vec![psd(&via, 300), psd(&relay, 15)]);
        assert_eq!(selector.select(&ctx).selected(), Some(&relay));
        // Merely worse relay does not steal from a primary: 120 vs 90 is not severe.
        let selector = BiasedRttPathSelector::default();
        set_dwell_elapsed(&selector, &via, NEXUS_SWITCH_DWELL + Duration::from_secs(1));
        let chosen = select_until(&selector, &via, vec![psd(&via, 120), psd(&relay, 90)], 5);
        assert_eq!(chosen, None);
        // Gap without 1.5x/2x is not severe either: 210 vs 150 (gap 60).
        let direct = v4(1);
        let selector = BiasedRttPathSelector::default();
        set_dwell_elapsed(&selector, &direct, NEXUS_SWITCH_DWELL + Duration::from_secs(1));
        let chosen = select_until(&selector, &direct, vec![psd(&direct, 210), psd(&relay, 150)], 5);
        assert_eq!(chosen, None);
    }

    #[test]
    fn r252_dwell_blocks_same_tier_flapping_but_not_fallback() {
        let direct = v4(1);
        let via = transit_udp(1);
        let selector = BiasedRttPathSelector::default();
        // Switch direct -> transit (severe gap over two cycles, immediate), recording the switch.
        let chosen = select_until(&selector, &direct, vec![psd(&direct, 400), psd(&via, 77)], 2);
        assert_eq!(chosen, Some(via.clone()));
        // Direct recovers to slightly better within the dwell: no flap back.
        let ctx = PathSelectionContext::for_test(Some(&via), vec![psd(&via, 77), psd(&direct, 60)]);
        assert_eq!(selector.select(&ctx).selected(), None, "dwell must block the switch back");
        // Via dies (path vanished): fallback to direct is immediate despite dwell.
        let relay = relay(1);
        let ctx =
            PathSelectionContext::for_test(Some(&via), vec![psd(&direct, 60), psd(&relay, 90)]);
        assert_eq!(selector.select(&ctx).selected(), Some(&direct));
        // After backdating the dwell, direct stays over biased-relay transit on merit.
        let selector = BiasedRttPathSelector::default();
        let chosen = select_until(&selector, &direct, vec![psd(&direct, 400), psd(&via, 77)], 2);
        assert_eq!(chosen, Some(via.clone()));
        set_dwell_elapsed(&selector, &via, NEXUS_SWITCH_DWELL + Duration::from_secs(1));
        let chosen = select_until(&selector, &via, vec![psd(&via, 77), psd(&direct, 70)], 5);
        assert_eq!(
            chosen, None,
            "70 direct stays over 77+10 transit (17ms < 20ms threshold)"
        );
        // Severe degradation also escapes the dwell on the same selector (two cycles).
        let chosen = select_until(&selector, &via, vec![psd(&via, 400), psd(&direct, 60)], 2);
        assert_eq!(chosen, Some(direct), "severe gap escapes dwell");
    }

    #[test]
    fn r252_transit_data_plane_upgrade_skips_dwell() {
        // Stream transit selected first (records the switch), UDP transit of the
        // same via appears moments later: upgrade immediately, dwell or not.
        let direct = v4(1);
        let stream = transit_stream(1);
        let udp = transit_udp(1);
        let selector = BiasedRttPathSelector::default();
        let chosen = select_until(
            &selector,
            &direct,
            vec![psd(&direct, 400), psd(&stream, 77)],
            2,
        );
        assert_eq!(chosen, Some(stream.clone()));
        let ctx = PathSelectionContext::for_test(
            Some(&stream),
            vec![psd(&stream, 77), psd(&udp, 77), psd(&direct, 400)],
        );
        assert_eq!(
            selector.select(&ctx).selected(),
            Some(&udp),
            "77+10 must upgrade over 77+50 without dwell"
        );
    }

    #[test]
    fn r252_selection_has_a_fixed_point() {
        // For a fixed set of RTTs, repeatedly applying select (feeding the
        // pick back as current) must stabilize — no severe-escape <-> promotion oscillation.
        let direct = v4(1);
        let relay = relay(1);
        let via = transit_udp(1);
        let scenarios: Vec<Vec<(&transports::FourTuple, u64)>> = vec![
            vec![(&via, 310), (&direct, 235), (&relay, 15)],
            vec![(&via, 170), (&relay, 90)],
            vec![(&via, 100), (&relay, 90)],
            vec![(&direct, 60), (&via, 77), (&relay, 90)],
            vec![(&direct, 235), (&via, 77), (&relay, 300)],
            vec![(&direct, 14), (&via, 77), (&relay, 15)],
        ];
        for paths in scenarios {
            for (start, _) in &paths {
                let selector = BiasedRttPathSelector::default();
                let mut current = (*start).clone();
                let mut changes = 0;
                for _ in 0..8 {
                    let ctx = PathSelectionContext::for_test(
                        Some(&current),
                        paths.iter().map(|(p, r)| psd(p, *r)).collect(),
                    );
                    if let Some(next) = selector.select(&ctx).selected().cloned() {
                        changes += 1;
                        current = next;
                    }
                }
                assert!(changes <= 3, "should settle, got {changes} switches from {start:?} in {paths:?}");
                for _ in 0..4 {
                    let ctx = PathSelectionContext::for_test(
                        Some(&current),
                        paths.iter().map(|(p, r)| psd(p, *r)).collect(),
                    );
                    assert_eq!(selector.select(&ctx).selected(), None, "fixed point from {start:?}");
                }
            }
        }
        // Explicit second step: escape transit 310 -> relay 15 over two cycles, then the
        // promotion guard keeps relay (direct 235 / transit 320 biased are far beyond the margin).
        let selector = BiasedRttPathSelector::default();
        let paths = vec![psd(&via, 310), psd(&direct, 235), psd(&relay, 15)];
        let ctx = PathSelectionContext::for_test(Some(&via), paths.clone());
        assert_eq!(selector.select(&ctx).selected(), None);
        let ctx = PathSelectionContext::for_test(Some(&via), paths.clone());
        assert_eq!(selector.select(&ctx).selected(), Some(&relay));
        let ctx = PathSelectionContext::for_test(Some(&relay), paths);
        assert_eq!(selector.select(&ctx).selected(), None);
    }

    #[test]
    fn r252_moderate_transit_vs_relay_both_directions() {
        let via = transit_udp(1);
        let relay = relay(1);
        // Current relay 90: transit 170 (biased 180) does not tier-crush.
        let selector = BiasedRttPathSelector::default();
        set_dwell_elapsed(&selector, &relay, NEXUS_SWITCH_DWELL + Duration::from_secs(1));
        let chosen = select_until(&selector, &relay, vec![psd(&relay, 90), psd(&via, 170)], 5);
        assert_eq!(chosen, None);
        // Current transit 170: relay 90 is not severe under R293 (gap 90 < max(200, 90)).
        let selector = BiasedRttPathSelector::default();
        set_dwell_elapsed(&selector, &via, NEXUS_SWITCH_DWELL + Duration::from_secs(1));
        let chosen = select_until(&selector, &via, vec![psd(&via, 170), psd(&relay, 90)], 5);
        assert_eq!(chosen, None);
        // Current transit 300 (biased 310): relay 90 gap 220 >= max(200, 155) escapes over 2 cycles.
        let selector = BiasedRttPathSelector::default();
        let chosen = select_until(&selector, &via, vec![psd(&via, 300), psd(&relay, 90)], 2);
        assert_eq!(chosen, Some(relay));
    }

    #[test]
    fn r252_dwell_expiry_allows_switch_and_upgrade_needs_same_via() {
        let direct = v4(1);
        let via = transit_udp(1);
        let selector = BiasedRttPathSelector::default();
        let chosen = select_until(&selector, &direct, vec![psd(&direct, 400), psd(&via, 77)], 2);
        assert_eq!(chosen, Some(via.clone()));
        // Within dwell: direct slightly better does not switch back.
        let chosen = select_until(&selector, &via, vec![psd(&via, 77), psd(&direct, 60)], 5);
        assert_eq!(chosen, None);
        // Backdate the switch record past the 60s dwell: now it switches after 3 samples.
        set_dwell_elapsed(&selector, &via, NEXUS_SWITCH_DWELL + Duration::from_secs(1));
        let chosen = select_until(&selector, &via, vec![psd(&via, 77), psd(&direct, 60)], 3);
        assert_eq!(chosen, Some(direct.clone()));
        // Transit upgrade exemption requires the same via (addr prefix):
        // stream via tag 1 -> UDP via tag 2 is a route change, dwell applies.
        let stream = transit_stream(1);
        let udp_other_via = transit_udp(2);
        let selector = BiasedRttPathSelector::default();
        let chosen = select_until(
            &selector,
            &direct,
            vec![psd(&direct, 400), psd(&stream, 77)],
            2,
        );
        assert_eq!(chosen, Some(stream.clone()));
        let chosen = select_until(
            &selector,
            &stream,
            vec![psd(&stream, 77), psd(&udp_other_via, 77), psd(&direct, 400)],
            5,
        );
        assert_eq!(chosen, None, "different via must respect dwell");
    }

    #[test]
    fn empty_paths_returns_none() {
        // No current, no candidates: nothing to pick.
        assert_eq!(select_with_default(None, vec![]), None);

        // Current is set but there are no candidates: keep current (primary() == None).
        let v4 = v4(1);
        assert_eq!(select_with_default(Some(&v4), vec![]), None);
    }

    // covers: R291 F291-1, R292 F292-4
    #[test]
    fn nexus_public_relay_penalty_keeps_own_relay_ahead_of_faster_public() {
        let own = relay(1);
        let public = relay(2);
        let own_url = match &own {
            FourTuple::Relay { url, .. } => url.clone(),
            _ => unreachable!(),
        };
        let selector = BiasedRttPathSelector::nexus_with_own_relays(Arc::new(RwLock::new(
            HashSet::from([own_url]),
        )));
        let ctx = PathSelectionContext::for_test(
            None,
            vec![psd(&own, 300), psd(&public, 10)],
        );
        let chosen = selector.select(&ctx).selected().cloned();
        assert_eq!(chosen.as_ref(), Some(&own), "公共后备不得因延迟更低压过自有候选");
        // 清空自有集合（纯公共模式）后按实测延迟选更快者。
        let plain = BiasedRttPathSelector::default();
        let chosen = plain.select(&ctx).selected().cloned();
        assert_eq!(chosen.as_ref(), Some(&public));
    }


    #[test]
    fn adaptive_rttvar_suppresses_high_jitter_severe_flap() {
        let via = relay(1);
        let alt = relay(2);
        let selector = BiasedRttPathSelector::default();
        // Inject high jitter on `via` (400ms <-> 1600ms) so rttvar grows quickly.
        for rtt in [400, 1600, 400, 1600] {
            let ctx = PathSelectionContext::for_test(Some(&via), vec![psd(&via, rtt), psd(&alt, 400)]);
            let _ = selector.select(&ctx);
        }
        // Now a 900ms sample vs 400ms alt (gap 500ms >= 200ms and >= 450ms) would have
        // triggered static severe_degradation, but 2*rttvar suppresses the transient flap.
        let ctx = PathSelectionContext::for_test(Some(&via), vec![psd(&via, 900), psd(&alt, 400)]);
        assert_eq!(selector.select(&ctx).selected(), None);
        let ctx = PathSelectionContext::for_test(Some(&via), vec![psd(&via, 900), psd(&alt, 400)]);
        assert_eq!(selector.select(&ctx).selected(), None);
    }
}
