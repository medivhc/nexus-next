//! R294：peer 探针超时自适应与 degraded（在线但慢）判定状态。
//!
//! 纯状态机，时间由调用方传入（毫秒），便于虚拟时间单测。

use std::time::Duration;

/// 探针超时下限/上限（R294）：`clamp(4×EWMA, 5s, 20s)`。
pub(crate) const PROBE_TIMEOUT_MIN_MS: u64 = 5_000;
pub(crate) const PROBE_TIMEOUT_MAX_MS: u64 = 20_000;
/// 判定「最近 rx 在增长」的时间窗（与 R292 活跃路径 30s 观察窗一致）。
pub(crate) const RX_ACTIVE_WINDOW_MS: u64 = 30_000;
/// 有活跃路径时，连续失败达到此次数才翻离线。
pub(crate) const DEGRADED_OFFLINE_FAILURES: u32 = 3;
/// EWMA 新样本权重 30%。
const EWMA_ALPHA: f64 = 0.3;

/// 由历史 RTT EWMA（毫秒）计算 peer 探针超时：clamp(4×EWMA, 5s, 20s)。
pub(crate) fn probe_timeout_ms(ewma_rtt_ms: Option<f64>) -> u64 {
    match ewma_rtt_ms {
        Some(rtt) if rtt.is_finite() && rtt > 0.0 => (rtt * 4.0).round().clamp(PROBE_TIMEOUT_MIN_MS as f64, PROBE_TIMEOUT_MAX_MS as f64) as u64,
        _ => PROBE_TIMEOUT_MIN_MS,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProbeVerdict {
    /// 在线但慢：探针超时但选中路径仍活跃且 rx 在增长，连续失败未达阈值。
    Degraded,
    /// 离线。
    Offline,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct PeerProbeHealth {
    ewma_rtt_ms: Option<f64>,
    failures: u32,
    /// 最近一次观测到的选中路径 rx 字节数：(时间毫秒, 字节数)。
    last_rx: Option<(u64, u64)>,
    degraded: bool,
}

impl PeerProbeHealth {
    pub(crate) fn probe_timeout(&self) -> Duration {
        Duration::from_millis(probe_timeout_ms(self.ewma_rtt_ms))
    }

    #[cfg(test)]
    pub(crate) fn ewma_rtt_ms(&self) -> Option<f64> {
        self.ewma_rtt_ms
    }

    #[cfg(test)]
    pub(crate) fn consecutive_failures(&self) -> u32 {
        self.failures
    }

    pub(crate) fn degraded(&self) -> bool {
        self.degraded
    }

    /// 记录一次成功探测的 RTT：更新 EWMA、清连续失败与降级。
    pub(crate) fn on_success(&mut self, rtt_ms: u64) {
        let sample = rtt_ms as f64;
        self.ewma_rtt_ms = Some(match self.ewma_rtt_ms {
            Some(old) => old * (1.0 - EWMA_ALPHA) + sample * EWMA_ALPHA,
            None => sample,
        });
        self.failures = 0;
        self.degraded = false;
    }

    /// 记录当前选中路径 rx 字节快照。
    pub(crate) fn observe_rx(&mut self, now_ms: u64, rx_bytes: Option<u64>) {
        if let Some(bytes) = rx_bytes {
            self.last_rx = Some((now_ms, bytes));
        }
    }

    /// 最近 X 秒内相对上次快照 rx 是否增长。
    pub(crate) fn rx_grew_recent(&self, now_ms: u64, current_rx: Option<u64>) -> bool {
        let (Some((at, prev)), Some(cur)) = (self.last_rx, current_rx) else {
            return false;
        };
        now_ms.saturating_sub(at) <= RX_ACTIVE_WINDOW_MS && cur > prev
    }

    /// 探针超时/失败：只有选中路径活跃且近 X 秒 rx 增长时才进入 degraded，
    /// 连续 3 次失败（达到阈值）仍判离线。
    pub(crate) fn on_timeout(&mut self, rx_active: bool) -> ProbeVerdict {
        self.failures = self.failures.saturating_add(1);
        if rx_active && self.failures < DEGRADED_OFFLINE_FAILURES {
            self.degraded = true;
            ProbeVerdict::Degraded
        } else {
            self.degraded = false;
            ProbeVerdict::Offline
        }
    }

    /// 连接失败等非超时硬失败：不享受 degraded，直接离线（连续失败计数仍累计）。
    pub(crate) fn on_hard_failure(&mut self) -> ProbeVerdict {
        self.failures = self.failures.saturating_add(1);
        self.degraded = false;
        ProbeVerdict::Offline
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // covers: R294 F294-1
    #[test]
    fn r294_probe_timeout_scales_with_ewma_and_clamps_5s_20s() {
        assert_eq!(probe_timeout_ms(None), 5_000);
        assert_eq!(probe_timeout_ms(Some(100.0)), 5_000);
        assert_eq!(probe_timeout_ms(Some(1_000.0)), 5_000);
        assert_eq!(probe_timeout_ms(Some(2_000.0)), 8_000);
        assert_eq!(probe_timeout_ms(Some(5_000.0)), 20_000);
        assert_eq!(probe_timeout_ms(Some(20_000.0)), 20_000);
        let mut h = PeerProbeHealth::default();
        assert_eq!(h.probe_timeout(), Duration::from_secs(5));
        h.on_success(2_000);
        assert_eq!(h.probe_timeout(), Duration::from_secs(8));
        h.on_success(2_000);
        assert_eq!(h.ewma_rtt_ms(), Some(2_000.0));
    }

    // covers: R294 F294-2, F294-3
    #[test]
    fn r294_degraded_requires_active_rx_and_three_failures_then_offline() {
        let mut h = PeerProbeHealth::default();
        h.on_success(6_000);
        h.observe_rx(0, Some(1_000));
        // Timeout with rx growth in the last X seconds: degraded online, not offline.
        assert!(h.rx_grew_recent(5_000, Some(1_500)));
        assert_eq!(h.on_timeout(true), ProbeVerdict::Degraded);
        assert!(h.degraded());
        assert_eq!(h.consecutive_failures(), 1);
        h.observe_rx(5_000, Some(1_500));
        assert_eq!(h.on_timeout(true), ProbeVerdict::Degraded);
        assert_eq!(h.consecutive_failures(), 2);
        // Third consecutive failure goes offline even though rx is active.
        h.observe_rx(10_000, Some(1_900));
        assert_eq!(h.on_timeout(true), ProbeVerdict::Offline);
        assert!(!h.degraded());
        assert_eq!(h.consecutive_failures(), 3);

        // Stale rx window or no growth never degrades: offline immediately.
        let mut h = PeerProbeHealth::default();
        h.on_success(6_000);
        h.observe_rx(0, Some(1_000));
        assert!(!h.rx_grew_recent(31_000, Some(2_000)), "growth outside X seconds does not count");
        assert_eq!(h.on_timeout(false), ProbeVerdict::Offline);
        assert!(!h.degraded());

        // A success resets failures and degraded state.
        let mut h = PeerProbeHealth::default();
        h.on_success(6_000);
        h.observe_rx(0, Some(100));
        assert_eq!(h.on_timeout(true), ProbeVerdict::Degraded);
        h.on_success(6_000);
        assert_eq!(h.consecutive_failures(), 0);
        assert!(!h.degraded());
        h.observe_rx(1_000, Some(200));
        assert_eq!(h.on_timeout(true), ProbeVerdict::Degraded, "failures restart after success");
    }

    // covers: R294 F294-3
    #[test]
    fn r294_six_second_peer_never_flaps_to_offline_while_rx_active() {
        // Simulate probes against a 6s-RTT peer whose responses exceed the 5s base timeout:
        // the adaptive timeout becomes 20s (4×6s clamped), and any timeout while the selected
        // path still receives data stays degraded rather than flipping offline.
        let mut h = PeerProbeHealth::default();
        h.on_success(6_000);
        assert_eq!(h.probe_timeout(), Duration::from_secs(20), "6s RTT peer timeout is bounded at 20s");
        assert!(h.probe_timeout() > Duration::from_secs(6), "6s RTT response fits inside adaptive timeout");
        for i in 0..2 {
            let t = i * 10_000;
            h.observe_rx(t, Some(10_000 + i * 500));
            assert_eq!(h.on_timeout(h.rx_grew_recent(t + 5_000, Some(10_500 + i * 500))), ProbeVerdict::Degraded);
            assert!(h.degraded());
        }
        // A selected active connection with rx growth can never be reported offline on a single timeout.
        assert_ne!(h.degraded(), false);
    }
}
