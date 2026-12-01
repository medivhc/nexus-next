//! 按实测自适应选路（R108，N5.1）：按“目标 × 候选路径”记录建立连接的耗时和失败，
//! 每个新连接用 `choose_path` 在直连和经各出口设备之间选，带滞回和最短驻留。

use crate::{Node, ProxyFail, Upstream};
use nexus_core_proto::Timestamp;
use nexus_fabric::{Connection, Transport};
use nexus_net_core::path_selector::{choose_path, HysteresisConfig, PathDecision, PathSample, TrafficProfile};
use nexus_net_core::Target;
use nexus_sys::System;
use nexus_wire::{PathCandidateInfo, PathTargetInfo};
use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

/// 每条候选保留的样本数。
const WINDOW: usize = 16;
/// 统计只看这么久之内的样本。
const RECENT_MS: u64 = 60_000;
/// 没被选中的候选，样本旧于这么久时随新连接顺带探测一次。
const PROBE_AFTER_MS: u64 = 5_000;
/// 探测最多等这么久。
const PROBE_WAIT: Duration = Duration::from_secs(1);
/// 最多跟踪这么多个目标，超过时丢掉最久没用的。
const MAX_TARGETS: usize = 256;
pub(crate) const DIRECT: &str = "direct";

fn via(device: &str) -> String {
    format!("via:{device}")
}

#[derive(Clone, Copy, Debug)]
struct Sample {
    at: Timestamp,
    /// 失败时为 None。
    rtt_ms: Option<u32>,
}

#[derive(Default)]
struct TargetPaths {
    samples: BTreeMap<String, VecDeque<Sample>>,
    current: Option<(String, Timestamp)>,
    last_reason: String,
    last_used: u64,
    switches: u32,
}

#[derive(Default)]
pub(crate) struct PathMonitor {
    targets: BTreeMap<String, TargetPaths>,
}

impl TargetPaths {
    fn record(&mut self, path: &str, s: Sample) {
        let q = self.samples.entry(path.to_string()).or_default();
        q.push_back(s);
        while q.len() > WINDOW {
            q.pop_front();
        }
    }

    fn last_at(&self, path: &str) -> Option<Timestamp> {
        self.samples.get(path).and_then(|q| q.back()).map(|s| s.at)
    }

    /// 一条候选的样本统计，交给 `choose_path`。
    fn sample(&self, path: &str, now: Timestamp) -> Option<PathSample> {
        let all = self.samples.get(path)?;
        let last = *all.back()?;
        // 只用最近 RECENT_MS 内的样本：情况变了以后，旧样本不该一直压着判断。
        let recent: Vec<Sample> = all.iter().filter(|s| now.0.saturating_sub(s.at.0) <= RECENT_MS).copied().collect();
        let q = if recent.is_empty() { vec![last] } else { recent };
        let ok: Vec<u32> = q.iter().filter_map(|s| s.rtt_ms).collect();
        let fails = q.len() - ok.len();
        let mut sorted = ok.clone();
        sorted.sort_unstable();
        // 全部失败时按很差的延迟算，让它在比较里垫底。
        let p95 = if sorted.is_empty() { 60_000 } else { sorted[((sorted.len() * 95).div_ceil(100)).saturating_sub(1)] };
        let jitter = if ok.len() < 2 {
            0
        } else {
            let sum: u64 = ok.windows(2).map(|w| u64::from(w[0].abs_diff(w[1]))).sum();
            (sum / (ok.len() as u64 - 1)) as u32
        };
        Some(PathSample {
            path_id: path.to_string(),
            actual_exit: path.strip_prefix("via:").unwrap_or(DIRECT).to_string(),
            is_direct: path == DIRECT,
            p95_rtt_ms: p95,
            jitter_ms: jitter,
            loss_bps: (fails * 10_000 / q.len()) as u16,
            goodput_kbps: 0,
            sample_count: q.len() as u32,
            age_secs: now.0.saturating_sub(last.at.0) / 1000,
            metered: false,
        })
    }
}

impl<T: Transport, S: System> Node<T, S> {
    fn path_candidates(exits: &[String]) -> Vec<String> {
        std::iter::once(DIRECT.to_string()).chain(exits.iter().map(|d| via(d))).collect()
    }

    /// 按样本为这次连接选路径，并更新当前选择。
    fn choose_adaptive(&self, key: &str, candidates: &[String]) -> (String, String) {
        let now = self.system.now();
        let mut mon = self.paths.borrow_mut();
        if !mon.targets.contains_key(key) && mon.targets.len() >= MAX_TARGETS {
            if let Some(oldest) = mon.targets.iter().min_by_key(|(_, t)| t.last_used).map(|(k, _)| k.clone()) {
                mon.targets.remove(&oldest);
            }
        }
        let t = mon.targets.entry(key.to_string()).or_default();
        t.last_used = now.0;
        let samples: Vec<PathSample> = candidates.iter().filter_map(|p| t.sample(p, now)).collect();
        let (current, dwell) = match &t.current {
            Some((p, since)) if candidates.contains(p) => (Some(p.clone()), now.0.saturating_sub(since.0) / 1000),
            _ => (None, 0),
        };
        let decision = choose_path(TrafficProfile::InteractiveGame, current.as_deref(), &samples, dwell, &HysteresisConfig::default());
        let (chosen, reason) = match decision {
            PathDecision::Initial { path_id, reason } => (path_id, reason),
            PathDecision::Keep { path_id, reason } => (path_id, reason),
            PathDecision::Switch { to, reason, .. } => {
                t.switches += 1;
                (to, reason)
            }
            PathDecision::Unavailable { reason } => {
                // 样本还不够：保持当前的，没有就先直连（这类规则没有出口约束，直连是允许的）。
                (current.clone().unwrap_or_else(|| DIRECT.to_string()), format!("{reason}；先走{}", if current.is_some() { "当前路径" } else { "直连" }))
            }
        };
        if current.as_deref() != Some(chosen.as_str()) {
            t.current = Some((chosen.clone(), now));
        }
        t.last_reason = reason.clone();
        (chosen, reason)
    }

    fn record_path(&self, key: &str, path: &str, started: Timestamp, ok: bool) {
        let now = self.system.now();
        let rtt_ms = ok.then(|| now.0.saturating_sub(started.0).min(u64::from(u32::MAX)) as u32);
        if let Some(t) = self.paths.borrow_mut().targets.get_mut(key) {
            t.record(path, Sample { at: now, rtt_ms });
        }
    }

    async fn open_path(&self, path: &str, target: &Target) -> Result<(Upstream<S::Tcp, <T::Conn as Connection>::Stream>, Option<crate::SelectedPath>), ProxyFail> {
        match path.strip_prefix("via:") {
            Some(device) => self.open_exit(device, target).await.map(|(upstream, path)| (upstream, Some(path))),
            None => self.open_direct(target).await.map(|upstream| (upstream, None)),
        }
    }

    /// 经一条路径建立一次连接并记下结果（真实连接和探测共用）。
    async fn try_path(&self, key: &str, path: &str, target: &Target) -> Result<(Upstream<S::Tcp, <T::Conn as Connection>::Stream>, Option<crate::SelectedPath>), ProxyFail> {
        let started = self.system.now();
        let r = self.open_path(path, target).await;
        self.record_path(key, path, started, r.is_ok());
        r
    }

    /// 命中 `--adaptive` 规则的 TCP 连接。
    pub(crate) async fn open_adaptive(
        &self,
        exits: &[String],
        target: &Target,
        trace: &mut crate::FlowTrace,
    ) -> Result<Upstream<S::Tcp, <T::Conn as Connection>::Stream>, ProxyFail> {
        let key = target.to_string();
        let candidates = Self::path_candidates(exits);
        let (chosen, reason) = self.choose_adaptive(&key, &candidates);
        trace.detail(&reason);
        // 样本旧了的其他候选顺带探测一次（最多等 PROBE_WAIT），和真实连接同时进行。
        let now = self.system.now();
        let stale: Vec<String> = {
            let mon = self.paths.borrow();
            let t = mon.targets.get(&key);
            candidates
                .iter()
                .filter(|p| **p != chosen)
                .filter(|p| t.and_then(|t| t.last_at(p)).is_none_or(|at| now.0.saturating_sub(at.0) >= PROBE_AFTER_MS))
                .cloned()
                .collect()
        };
        let probes = futures_util::future::join_all(stale.iter().map(|p| {
            let key = &key;
            async move {
                let started = self.system.now();
                let ok = matches!(tokio::time::timeout(PROBE_WAIT, self.open_path(p, target)).await, Ok(Ok(_)));
                self.record_path(key, p, started, ok);
            }
        }));
        self.trace_adaptive_exit(&chosen, trace);
        let (first, _) = tokio::join!(self.try_path(&key, &chosen, target), probes);
        match first {
            Ok((up, path)) => {
                self.observe_adaptive_path(trace, path);
                Ok(up)
            }
            Err(e) => {
                // 当前路径失败：本次改用样本最好的其他候选，不受驻留限制。
                let now = self.system.now();
                let mut others: Vec<(u64, String)> = {
                    let mon = self.paths.borrow();
                    let t = mon.targets.get(&key);
                    candidates
                        .iter()
                        .filter(|p| **p != chosen)
                        .map(|p| {
                            let score = t.and_then(|t| t.sample(p, now)).map_or(u64::MAX - 1, |s| {
                                if s.loss_bps >= 10_000 { u64::MAX } else { u64::from(s.p95_rtt_ms) + u64::from(s.jitter_ms) * 2 + u64::from(s.loss_bps) / 2 }
                            });
                            (score, p.clone())
                        })
                        .collect()
                };
                others.sort();
                let mut last = e;
                for (_, p) in others {
                    self.trace_adaptive_exit(&p, trace);
                    trace.fallback("adaptive_path_failed");
                    match self.try_path(&key, &p, target).await {
                        Ok((up, path)) => {
                            self.observe_adaptive_path(trace, path);
                            trace.detail("原选路径失败，已通过策略允许的候选重新建立连接");
                            if let Some(t) = self.paths.borrow_mut().targets.get_mut(&key) {
                                t.current = Some((p.clone(), self.system.now()));
                                t.switches += 1;
                                t.last_reason = format!("{chosen} 连不上，改用 {p}");
                            }
                            return Ok(up);
                        }
                        Err(e) => last = e,
                    }
                }
                Err(last)
            }
        }
    }

    fn trace_adaptive_exit(&self, path: &str, trace: &mut crate::FlowTrace) {
        if let Some(device) = path.strip_prefix("via:") {
            trace.select_exit(self.resolve(device).ok().as_ref());
        } else {
            trace.clear_exit();
        }
    }

    fn observe_adaptive_path(&self, trace: &mut crate::FlowTrace, path: Option<crate::SelectedPath>) {
        let now = self.system.now().0;
        match path {
            Some(path) => trace.overlay(now, path),
            None => trace.direct(now),
        }
    }

    /// UDP 不参与自适应：走这个目标当前选中的路径，没有选过时直连。
    pub(crate) fn adaptive_udp_path(&self, target: &Target) -> String {
        self.paths
            .borrow()
            .targets
            .get(&target.to_string())
            .and_then(|t| t.current.as_ref().map(|(p, _)| p.clone()))
            .unwrap_or_else(|| DIRECT.to_string())
    }

    /// `nexus route paths`：每个目标的当前路径和各候选的样本统计。
    pub(crate) fn path_report(&self) -> Vec<PathTargetInfo> {
        let now = self.system.now();
        self.paths
            .borrow()
            .targets
            .iter()
            .map(|(target, t)| PathTargetInfo {
                target: target.clone(),
                current: t.current.as_ref().map(|(p, _)| p.clone()),
                dwell_secs: t.current.as_ref().map_or(0, |(_, since)| now.0.saturating_sub(since.0) / 1000),
                reason: t.last_reason.clone(),
                switches: t.switches,
                candidates: t
                    .samples
                    .keys()
                    .filter_map(|p| t.sample(p, now))
                    .map(|s| PathCandidateInfo {
                        path: s.path_id,
                        p95_rtt_ms: s.p95_rtt_ms,
                        jitter_ms: s.jitter_ms,
                        loss_bps: s.loss_bps,
                        samples: s.sample_count,
                        age_secs: s.age_secs,
                    })
                    .collect(),
            })
            .collect()
    }
}
