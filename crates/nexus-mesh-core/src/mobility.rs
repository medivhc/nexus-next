//! 会话与物理链路解耦及切网无感迁移状态机（R402 / F402-1, F402-2）。
//!
//! - 同一 `SessionId` 可挂载多条底层 `TransportLink`（Raw UDP / QUIC / TCP+TLS / WSS / Relay）；
//! - 故障切换无滞回即时接管（目标 `< 300ms`），常规优化切路径带滞回防抖；
//! - 切换后保留 2 秒旧链路排空窗口（`DRAIN_WINDOW_MS = 2000`），允许在途乱序包安全送达不触发误断流。

use std::collections::BTreeMap;

use crate::types::{LinkId, TransportKind};

/// 切换后旧链路允许继续接收在途乱序包的排空窗口（毫秒）。
pub const DRAIN_WINDOW_MS: u64 = 2_000;
/// 常规优化（非故障）切路径的最小绝对收益（毫秒）。
pub const HYSTERESIS_MIN_GAIN_MS: f32 = 15.0;
/// 常规优化切路径的最小相对收益比例（15%）。
pub const HYSTERESIS_MIN_GAIN_RATIO: f32 = 0.15;
/// 常规优化切路径需持续保持更优的稳定窗口（毫秒）。
pub const HYSTERESIS_HOLD_MS: u64 = 3_000;
/// 路径静默超时阈值（毫秒，超过后视为不可用触发即时故障转移）。
pub const LINK_DEAD_TIMEOUT_MS: u64 = 250;

#[derive(Debug, Clone, PartialEq)]
pub struct LinkState {
    pub id: LinkId,
    pub kind: TransportKind,
    pub rtt_ms: f32,
    pub loss_rate: f32,
    pub metered: bool,
    pub verified: bool,
    pub alive: bool,
    pub last_rx_ms: u64,
    pub pending_challenge: Option<PendingChallenge>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingChallenge {
    pub token: u64,
    pub sent_at_ms: u64,
}

impl LinkState {
    pub fn new(id: LinkId, kind: TransportKind, metered: bool, now_ms: u64) -> Self {
        Self {
            id,
            kind,
            rtt_ms: 100.0,
            loss_rate: 0.0,
            metered,
            verified: false,
            alive: true,
            last_rx_ms: now_ms,
            pending_challenge: None,
        }
    }

    /// 综合路径评分（越低越好）：RTT + 丢包惩罚 + 传输偏置 + 计费偏置。
    pub fn score(&self) -> f32 {
        let loss_penalty = self.loss_rate * self.loss_rate * 2_000.0 + self.loss_rate * 80.0;
        let metered_penalty = if self.metered { 35.0 } else { 0.0 };
        self.rtt_ms + loss_penalty + self.kind.base_penalty_ms() + metered_penalty
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainingLink {
    pub id: LinkId,
    pub drain_until_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationDecision {
    Stay(LinkId),
    /// 故障无滞回即时迁移。
    Failover {
        from: Option<LinkId>,
        to: LinkId,
        elapsed_ms: u64,
    },
    /// 常规优化滞回迁移。
    Optimize {
        from: LinkId,
        to: LinkId,
    },
    NoViableLink,
}

/// 单个会话的多传输链路迁移管理器。
#[derive(Debug, Clone)]
pub struct PathMobilityState {
    links: BTreeMap<LinkId, LinkState>,
    active: Option<LinkId>,
    draining: Vec<DrainingLink>,
    candidate_better_since: Option<(LinkId, u64)>,
    failover_started_ms: Option<u64>,
}

impl Default for PathMobilityState {
    fn default() -> Self {
        Self::new()
    }
}

impl PathMobilityState {
    pub fn new() -> Self {
        Self {
            links: BTreeMap::new(),
            active: None,
            draining: Vec::new(),
            candidate_better_since: None,
            failover_started_ms: None,
        }
    }

    pub fn active_link(&self) -> Option<LinkId> {
        self.active
    }

    pub fn upsert_link(&mut self, link: LinkState) {
        self.links.insert(link.id, link);
    }

    pub fn issue_challenge(&mut self, link_id: LinkId, token: u64, now_ms: u64) -> bool {
        if let Some(link) = self.links.get_mut(&link_id) {
            link.pending_challenge = Some(PendingChallenge {
                token,
                sent_at_ms: now_ms,
            });
            true
        } else {
            false
        }
    }

    /// 收到 `PathResponse` 后核验 token、更新 RTT 与 `verified=true`。
    pub fn on_challenge_response(&mut self, link_id: LinkId, token: u64, now_ms: u64) -> bool {
        if let Some(link) = self.links.get_mut(&link_id) {
            if let Some(ch) = link.pending_challenge {
                if ch.token == token {
                    let rtt = now_ms.saturating_sub(ch.sent_at_ms) as f32;
                    link.rtt_ms = if link.verified {
                        link.rtt_ms * 0.7 + rtt * 0.3
                    } else {
                        rtt
                    };
                    link.verified = true;
                    link.alive = true;
                    link.last_rx_ms = now_ms;
                    link.pending_challenge = None;
                    return true;
                }
            }
        }
        false
    }

    /// 显式标记某条链路断开（如 Android 切网回调或 UDP 阻断检测）。
    pub fn mark_link_down(&mut self, link_id: LinkId, now_ms: u64) {
        if let Some(link) = self.links.get_mut(&link_id) {
            link.alive = false;
        }
        if self.active == Some(link_id) && self.failover_started_ms.is_none() {
            self.failover_started_ms = Some(now_ms);
        }
    }

    /// 校验来自 `link_id` 的入站数据包是否应被接收（活跃链路、已验证备链路或仍在 2s 排空窗口的旧链路）。
    pub fn accept_inbound_from(&mut self, link_id: LinkId, now_ms: u64) -> bool {
        self.draining.retain(|d| now_ms <= d.drain_until_ms);
        if self.active == Some(link_id) {
            if let Some(l) = self.links.get_mut(&link_id) {
                l.last_rx_ms = now_ms;
            }
            return true;
        }
        if self
            .draining
            .iter()
            .any(|d| d.id == link_id && now_ms <= d.drain_until_ms)
        {
            return true;
        }
        if let Some(l) = self.links.get_mut(&link_id) {
            if l.verified && l.alive {
                l.last_rx_ms = now_ms;
                return true;
            }
        }
        false
    }

    /// 评估当前最优活跃链路并执行故障转移或滞回优化切换。
    pub fn evaluate(&mut self, now_ms: u64) -> MigrationDecision {
        self.draining.retain(|d| now_ms <= d.drain_until_ms);

        let active_healthy = self
            .active
            .and_then(|id| self.links.get(&id))
            .is_some_and(|l| {
                l.alive && l.verified && now_ms.saturating_sub(l.last_rx_ms) <= LINK_DEAD_TIMEOUT_MS
            });

        let best = self
            .links
            .values()
            .filter(|l| l.alive && l.verified)
            .min_by(|a, b| a.score().total_cmp(&b.score()).then(a.id.cmp(&b.id)))
            .map(|l| (l.id, l.score()));

        let Some((best_id, best_score)) = best else {
            return MigrationDecision::NoViableLink;
        };

        // 情形 1：当前无活跃链路或活跃链路故障 → 零滞回即时切换。
        if !active_healthy {
            let from = self.active;
            if let Some(old) = from {
                if old != best_id {
                    self.draining.push(DrainingLink {
                        id: old,
                        drain_until_ms: now_ms + DRAIN_WINDOW_MS,
                    });
                }
            }
            let elapsed = self
                .failover_started_ms
                .take()
                .map(|t0| now_ms.saturating_sub(t0))
                .unwrap_or(0);
            self.active = Some(best_id);
            self.candidate_better_since = None;
            return MigrationDecision::Failover {
                from,
                to: best_id,
                elapsed_ms: elapsed,
            };
        }

        let cur_id = self.active.unwrap();
        if best_id == cur_id {
            self.candidate_better_since = None;
            return MigrationDecision::Stay(cur_id);
        }

        // 情形 2：当前链路健康，检查候选链路是否满足滞回收益与稳定窗口。
        let cur_score = self.links[&cur_id].score();
        let gain = cur_score - best_score;
        let min_needed = HYSTERESIS_MIN_GAIN_MS.max(cur_score * HYSTERESIS_MIN_GAIN_RATIO);
        if gain >= min_needed {
            match self.candidate_better_since {
                Some((cid, since)) if cid == best_id => {
                    if now_ms.saturating_sub(since) >= HYSTERESIS_HOLD_MS {
                        self.draining.push(DrainingLink {
                            id: cur_id,
                            drain_until_ms: now_ms + DRAIN_WINDOW_MS,
                        });
                        self.active = Some(best_id);
                        self.candidate_better_since = None;
                        return MigrationDecision::Optimize {
                            from: cur_id,
                            to: best_id,
                        };
                    }
                }
                _ => {
                    self.candidate_better_since = Some((best_id, now_ms));
                }
            }
        } else {
            self.candidate_better_since = None;
        }
        MigrationDecision::Stay(cur_id)
    }
}
