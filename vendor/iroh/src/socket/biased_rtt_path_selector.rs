//! Default [`PathSelector`] implementation.
//!
//! [`BiasedRttPathSelector`] preserves iroh's historical "lowest biased RTT wins, with
//! stickiness against flapping" behaviour and is what's installed when no custom
//! selector is provided.

use std::{
    collections::HashSet,
    sync::{Arc, Mutex, RwLock},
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

/// Stickiness threshold for biased RTT comparisons.  Switching to a same-tier path only
/// happens when its biased RTT is at least this much better than the current path's.
const RTT_SWITCHING_MIN: Duration = Duration::from_millis(5);

/// NEXUS (R252): 可靠流转接的 RTT 劣势：队头阻塞 + 多一跳依赖，往返相近时优先直连。
const NEXUS_TRANSIT_RTT_PENALTY: Duration = Duration::from_millis(50);
/// NEXUS (R252): UDP 转接（R183）的 RTT 劣势：无队头阻塞，但多一跳依赖，
/// 往返相近时优先直连；明显更低时仍按最低延迟胜出。
const NEXUS_UDP_TRANSIT_RTT_PENALTY: Duration = Duration::from_millis(10);

/// NEXUS (R252): 同层切换的最小驻留时间。切到一条路径后，驻留期内不再因
/// 一般性的 RTT 差异切走，避免抖动下来回跳；逃逸条件见 `select`。
const NEXUS_SWITCH_DWELL: Duration = Duration::from_secs(10);
/// NEXUS (R291): 公共后备中继相对自建候选的 RTT 惩罚：只要自有路径可用，
/// 不因公共延迟更低而把新数据路径切到公共后备（自有全部失败时由 assist/standby 接管）。
const NEXUS_PUBLIC_RELAY_PENALTY: Duration = Duration::from_secs(60);

/// NEXUS (R252): 严重劣化逃逸：当前路径 biased RTT 比全场最优差 ≥100ms 且
/// ≥1.5 倍、或差 ≥50ms 且 ≥2 倍时，不等驻留与层级、立即切换（转接节点
/// 劣化/将死，或中继明显快于当前 primary 时回退）。与层级提升守卫
/// （`NEXUS_PROMOTION_MARGIN_*`）成对，保证同一组 RTT 下选择有不动点：
/// 逃逸到 backup 后不会被无条件提升回 primary。
const NEXUS_SEVERE_GAP_LARGE: Duration = Duration::from_millis(100);
const NEXUS_SEVERE_GAP_SMALL: Duration = Duration::from_millis(50);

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

/// The default [`PathSelector`] used by iroh.
///
/// Sorts paths by `(transport_type, biased_rtt)` (primary tier wins, then lowest biased
/// RTT).  Within the same tier, switching only happens once a candidate's biased RTT is
/// at least 5ms better than the currently-selected path — this avoids flapping under
/// jitter.  Across tiers, switching is immediate.
///
/// NEXUS (R252): Peer Transit paths are primary, so they compete with direct paths on
/// biased RTT (lowest latency wins) instead of only serving as a last resort; relay
/// stays backup.  Same-tier switches additionally respect a minimum dwell time since
/// the current path was selected, with escapes for a vanished current path, a tier
/// improvement, and severe degradation (see `NEXUS_SEVERE_GAP`) — fallback is never
/// delayed by the dwell.
///
/// The biases are configured per [`AddrKind`].  Defaults: IPv4 and IPv6 are primary
/// (IPv6 has a 3ms RTT advantage), Relay is backup, custom transports are primary with
/// no advantage.
#[derive(Debug, Clone)]
pub(crate) struct BiasedRttPathSelector {
    biases: Arc<FxHashMap<AddrKind, TransportBias>>,
    /// NEXUS (R291): 本端点当前活跃的自有中继 URL 集合；不为空时其它中继视为公共后备。
    nexus_own_relays: Arc<RwLock<HashSet<iroh_base::RelayUrl>>>,
    /// NEXUS (R252): when each path was last switched to, for the dwell check.
    /// Keyed by the path tuple itself: distinct remotes have distinct tuples, and a
    /// rare tuple reuse only delays an optimization switch, never a fallback.
    switched_at: Arc<Mutex<FxHashMap<FourTuple, Instant>>>,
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
}

impl PathSelector for BiasedRttPathSelector {
    fn select(&self, ctx: &PathSelectionContext<'_>) -> PathSelection {
        // Single pass: track the best candidate by sort key, and the best (lowest)
        // sort key seen for the currently-selected address.  When the same address
        // appears multiple times (one path per connection), `min` over `sort_key`
        // naturally picks the lowest-RTT instance — no separate aggregation needed.
        let current = ctx.current();
        let mut best: Option<(PathSelectionData<'_>, (TransportType, i128))> = None;
        // NEXUS (R252): lowest biased RTT ignoring tier, for the severe-degradation
        // escape (a backup relay can be far faster than a degraded primary).
        let mut best_any: Option<(PathSelectionData<'_>, i128)> = None;
        let mut current_key: Option<(TransportType, i128)> = None;

        trace!("dumping path RTTs");
        for psd in ctx.paths() {
            let network_path = psd.network_path();
            // Skip paths whose stats can't be read (e.g. closed concurrently with select).
            let Some(stats) = psd.stats() else {
                continue;
            };
            let rtt = stats.rtt;
            trace!(%network_path, ?rtt);
            let key = self.sort_key(network_path, rtt);

            if Some(network_path) == current && current_key.is_none_or(|c| key < c) {
                current_key = Some(key);
            }
            if best.as_ref().is_none_or(|(_, b)| key < *b) {
                best = Some((psd.clone(), key));
            }
            if best_any.as_ref().is_none_or(|(_, b)| key.1 < *b) {
                best_any = Some((psd, key.1));
            }
        }

        let mut selection = PathSelection::none();
        let Some((best_psd, (best_tier, best_biased))) = best else {
            return selection;
        };

        // NEXUS (R252): record every switch we emit, for the dwell check
        // below.  If the caller vetoes the pick (relay-assist guard in
        // remote_state), the record is for a path that was not selected:
        // harmless, because the dwell check keys on the *current* path,
        // and at worst a later real switch to this path dwells slightly
        // less than the full interval.
        let emit = |selection: &mut PathSelection, psd: &PathSelectionData<'_>| {
            if current != Some(psd.network_path()) {
                let mut at = self.switched_at.lock().unwrap_or_else(|e| e.into_inner());
                // Bound the table: entries older than the dwell no longer matter.
                let now = Instant::now();
                at.retain(|_, t| now.duration_since(*t) < NEXUS_SWITCH_DWELL);
                at.insert(psd.network_path().clone(), now);
            }
            selection.set(psd);
        };

        // If we have no current path or no data for it, switch to the best.
        // NEXUS (R252): this is also the via-died fallback — the current path
        // vanished, so switching to the retained relay/direct path is immediate
        // and never delayed by the dwell.
        let Some((current_tier, current_biased)) = current_key else {
            emit(&mut selection, &best_psd);
            return selection;
        };

        // NEXUS (R252): severe degradation escapes both dwell and tier
        // preference (e.g. a dying transit via, or a fast relay under a
        // degraded transit path).  Paired with the promotion guard below so
        // selection has a fixed point for any fixed set of RTTs: escaping to
        // a backup never bounces straight back to the degraded primary.
        if let Some((any_psd, any_biased)) = best_any {
            let gap = current_biased - any_biased;
            let severe = any_biased > 0
                && ((gap >= NEXUS_SEVERE_GAP_LARGE.as_nanos() as i128
                    && current_biased.saturating_mul(2) >= any_biased.saturating_mul(3))
                    || (gap >= NEXUS_SEVERE_GAP_SMALL.as_nanos() as i128
                        && current_biased >= any_biased.saturating_mul(2)));
            if severe && current != Some(any_psd.network_path()) {
                emit(&mut selection, &any_psd);
                return selection;
            }
        }

        if current == Some(best_psd.network_path()) {
            return selection;
        }
        if best_tier < current_tier {
            // Tier improvement (relay -> primary) is immediate when the
            // primary is not moderately worse than the current backup
            // (R252 promotion guard): recovery must not wait out a dwell,
            // but a much faster relay keeps carrying traffic instead of
            // oscillating with the severe-degradation escape or being
            // tier-crushed by a slower transit path.
            let margin = (NEXUS_PROMOTION_MARGIN_MIN.as_nanos() as i128)
                .max(current_biased / 5);
            if best_biased <= current_biased + margin {
                emit(&mut selection, &best_psd);
            }
        } else if best_tier == current_tier
            && best_biased + RTT_SWITCHING_MIN.as_nanos() as i128 <= current_biased
        {
            // Same tier: only switch when biased RTT is meaningfully better
            // (hysteresis) and the current path has dwelt long enough (R252).
            // Exception: switching between the two Nexus transit data planes
            // (reliable-stream <-> UDP, same via) is a data-plane upgrade of
            // the same route, not route flapping — and the UDP path's
            // validation window can close while waiting out a dwell, so it
            // is exempt.
            let transit_upgrade = current.is_some_and(|c| {
                // Same via only: transit addr data is via(32) || target(32).
                fn via_of<'a>(p: &'a FourTuple) -> Option<&'a [u8]> {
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
                via_of(c).is_some() && via_of(c) == via_of(best_psd.network_path())
            });
            let dwelt = transit_upgrade
                || current.is_none_or(|c| {
                    self.switched_at
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(c)
                        .is_none_or(|t| t.elapsed() >= NEXUS_SWITCH_DWELL)
                });
            if dwelt {
                emit(&mut selection, &best_psd);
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

    #[test]
    fn same_tier_only_switches_with_significant_rtt_diff() {
        let v4_1 = v4(1);
        let v4_2 = v4(2);

        // 2ms diff < 5ms threshold → keep current (no switch, primary() == None).
        let chosen = select_with_default(Some(&v4_1), vec![psd(&v4_1, 20), psd(&v4_2, 18)]);
        assert_eq!(chosen, None);

        // 4ms diff < 5ms → keep current.
        let chosen = select_with_default(Some(&v4_1), vec![psd(&v4_1, 20), psd(&v4_2, 16)]);
        assert_eq!(chosen, None);

        // 5ms diff hits the threshold (the condition is `<=`) → switch.
        let chosen = select_with_default(Some(&v4_1), vec![psd(&v4_1, 20), psd(&v4_2, 15)]);
        assert_eq!(chosen.as_ref(), Some(&v4_2));

        // 6ms diff > 5ms → switch.
        let chosen = select_with_default(Some(&v4_1), vec![psd(&v4_1, 20), psd(&v4_2, 14)]);
        assert_eq!(chosen.as_ref(), Some(&v4_2));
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
        // Slow direct (235ms, field matrix) loses to fast UDP transit (77+10 penalty).
        let direct = v4(1);
        let via = transit_udp(1);
        let chosen = select_with_default(Some(&direct), vec![psd(&direct, 235), psd(&via, 77)]);
        assert_eq!(chosen.as_ref(), Some(&via));
        // Fast direct keeps winning: transit penalty means near-equal RTT stays direct.
        let chosen = select_with_default(Some(&direct), vec![psd(&direct, 80), psd(&via, 77)]);
        assert_eq!(chosen, None);
        // Stream transit carries the 50ms head-of-line penalty.
        let stream = transit_stream(2);
        let chosen = select_with_default(Some(&direct), vec![psd(&direct, 100), psd(&stream, 77)]);
        assert_eq!(chosen, None, "77+50 biased must not beat 100 direct");
        let chosen = select_with_default(Some(&direct), vec![psd(&direct, 200), psd(&stream, 77)]);
        assert_eq!(chosen.as_ref(), Some(&stream));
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
        // Degraded transit (300+10) under a fast relay (15): fall back immediately.
        let via = transit_udp(1);
        let relay = relay(1);
        let chosen = select_with_default(Some(&via), vec![psd(&via, 300), psd(&relay, 15)]);
        assert_eq!(chosen.as_ref(), Some(&relay));
        // Merely worse relay does not steal from a primary: 120 vs 90 is not severe.
        let chosen = select_with_default(Some(&via), vec![psd(&via, 120), psd(&relay, 90)]);
        assert_eq!(chosen, None);
        // Gap without 2x is not severe either: 210 vs 150.
        let direct = v4(1);
        let chosen = select_with_default(Some(&direct), vec![psd(&direct, 210), psd(&relay, 150)]);
        assert_eq!(chosen, None);
    }

    #[test]
    fn r252_dwell_blocks_same_tier_flapping_but_not_fallback() {
        let direct = v4(1);
        let via = transit_udp(1);
        let selector = BiasedRttPathSelector::default();
        // Switch direct -> transit (severe gap, immediate), recording the switch.
        let ctx =
            PathSelectionContext::for_test(Some(&direct), vec![psd(&direct, 235), psd(&via, 77)]);
        assert_eq!(selector.select(&ctx).selected(), Some(&via));
        // Direct recovers to slightly better within the dwell: no flap back.
        let ctx = PathSelectionContext::for_test(Some(&via), vec![psd(&via, 77), psd(&direct, 60)]);
        assert_eq!(
            selector.select(&ctx).selected(),
            None,
            "dwell must block the switch back"
        );
        // Via dies (path vanished): fallback to direct is immediate despite dwell.
        let relay = relay(1);
        let ctx =
            PathSelectionContext::for_test(Some(&via), vec![psd(&direct, 60), psd(&relay, 90)]);
        assert_eq!(selector.select(&ctx).selected(), Some(&direct));
        // Severe degradation also escapes the dwell on the same selector.
        let ctx =
            PathSelectionContext::for_test(Some(&direct), vec![psd(&direct, 60), psd(&via, 77)]);
        assert_eq!(
            selector.select(&ctx).selected(),
            None,
            "60 direct stays over 77+10 transit"
        );
        let ctx =
            PathSelectionContext::for_test(Some(&via), vec![psd(&via, 400), psd(&direct, 60)]);
        assert_eq!(
            selector.select(&ctx).selected(),
            Some(&direct),
            "severe gap escapes dwell"
        );
    }

    #[test]
    fn r252_transit_data_plane_upgrade_skips_dwell() {
        // Stream transit selected first (records the switch), UDP transit of the
        // same via appears moments later: upgrade immediately, dwell or not.
        let direct = v4(1);
        let stream = transit_stream(1);
        let udp = transit_udp(1);
        let selector = BiasedRttPathSelector::default();
        let ctx = PathSelectionContext::for_test(
            Some(&direct),
            vec![psd(&direct, 400), psd(&stream, 77)],
        );
        assert_eq!(selector.select(&ctx).selected(), Some(&stream));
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
        // pick back as current) must stabilize within two steps — no
        // severe-escape <-> tier-promotion oscillation.
        let direct = v4(1);
        let relay = relay(1);
        let via = transit_udp(1);
        let scenarios: Vec<Vec<(&transports::FourTuple, u64)>> = vec![
            // Reviewer scenario: degraded transit, slow direct, fast relay.
            vec![(&via, 310), (&direct, 235), (&relay, 15)],
            // Moderate transit vs relay (tier-crush case).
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
                for step in 0..4 {
                    let ctx = PathSelectionContext::for_test(
                        Some(&current),
                        paths.iter().map(|(p, r)| psd(p, *r)).collect(),
                    );
                    match selector.select(&ctx).selected() {
                        None => break,
                        Some(next) => {
                            assert!(step < 2, "no fixed point from {start:?} in {paths:?}");
                            current = next.clone();
                        }
                    }
                }
                // One more application at the fixed point changes nothing.
                let ctx = PathSelectionContext::for_test(
                    Some(&current),
                    paths.iter().map(|(p, r)| psd(p, *r)).collect(),
                );
                assert_eq!(selector.select(&ctx).selected(), None, "fixed point from {start:?}");
            }
        }
        // Explicit second step: escape transit 310 -> relay 15, then the
        // promotion guard keeps relay (direct 235 / transit 320 biased are
        // far beyond the margin).
        let selector = BiasedRttPathSelector::default();
        let paths = vec![psd(&via, 310), psd(&direct, 235), psd(&relay, 15)];
        let ctx = PathSelectionContext::for_test(Some(&via), paths);
        assert_eq!(selector.select(&ctx).selected(), Some(&relay));
        let paths = vec![psd(&via, 310), psd(&direct, 235), psd(&relay, 15)];
        let ctx = PathSelectionContext::for_test(Some(&relay), paths);
        assert_eq!(selector.select(&ctx).selected(), None);
    }

    #[test]
    fn r252_moderate_transit_vs_relay_both_directions() {
        let via = transit_udp(1);
        let relay = relay(1);
        // Current relay 90: transit 170 (biased 180) does not tier-crush.
        assert_eq!(
            select_with_default(Some(&relay), vec![psd(&relay, 90), psd(&via, 170)]),
            None
        );
        // Current transit 170: relay 90 is severely better (gap 90, 2x) -> escape.
        assert_eq!(
            select_with_default(Some(&via), vec![psd(&via, 170), psd(&relay, 90)]).as_ref(),
            Some(&relay)
        );
    }

    #[test]
    fn r252_dwell_expiry_allows_switch_and_upgrade_needs_same_via() {
        let direct = v4(1);
        let via = transit_udp(1);
        let selector = BiasedRttPathSelector::default();
        let ctx = PathSelectionContext::for_test(Some(&direct), vec![psd(&direct, 235), psd(&via, 77)]);
        assert_eq!(selector.select(&ctx).selected(), Some(&via));
        // Within dwell: direct slightly better does not switch back.
        let ctx = PathSelectionContext::for_test(Some(&via), vec![psd(&via, 77), psd(&direct, 60)]);
        assert_eq!(selector.select(&ctx).selected(), None);
        // Backdate the switch record past the dwell: now it switches.
        selector
            .switched_at
            .lock()
            .unwrap()
            .insert(via.clone(), Instant::now() - NEXUS_SWITCH_DWELL - Duration::from_secs(1));
        let ctx = PathSelectionContext::for_test(Some(&via), vec![psd(&via, 77), psd(&direct, 60)]);
        assert_eq!(selector.select(&ctx).selected(), Some(&direct));
        // Transit upgrade exemption requires the same via (addr prefix):
        // stream via tag 1 -> UDP via tag 2 is a route change, dwell applies.
        let stream = transit_stream(1);
        let udp_other_via = transit_udp(2);
        let selector = BiasedRttPathSelector::default();
        let ctx = PathSelectionContext::for_test(Some(&direct), vec![psd(&direct, 400), psd(&stream, 77)]);
        assert_eq!(selector.select(&ctx).selected(), Some(&stream));
        let ctx = PathSelectionContext::for_test(
            Some(&stream),
            vec![psd(&stream, 77), psd(&udp_other_via, 77), psd(&direct, 400)],
        );
        assert_eq!(selector.select(&ctx).selected(), None, "different via must respect dwell");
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

}
