//! 非阻塞代理策略组解析器（R407 / F407-2）。
//!
//! 支持 `select`、`url-test`、`fallback`、`load-balance`、`relay` 五种策略组：
//! 真实连接**永远**只读取 [`HealthCache`] 的内存快照，绝不等待过期探针超时。

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use nexus_proxy_core::rules::CachedHealth;

use crate::health::HealthCache;

/// 代理策略组种类。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyGroupKind {
    /// 手动选择（默认选 `selected` 或首个成员）。
    Select { selected: Option<String> },
    /// 自动选 RTT 最低的健康成员（无健康快照时退化到首个成员，不阻塞等待探测）。
    UrlTest,
    /// 按声明顺序返回首个健康成员。
    Fallback,
    /// 无锁轮询（优先健康成员）。
    LoadBalance,
    /// 链式多跳（返回有序成员列表供拨号链使用）。
    Relay,
}

/// 运行时策略组定义。
#[derive(Debug)]
pub struct PolicyGroup {
    pub name: String,
    pub kind: PolicyGroupKind,
    pub members: Vec<String>,
    rr_cursor: AtomicUsize,
}

impl PolicyGroup {
    pub fn new(name: impl Into<String>, kind: PolicyGroupKind, members: Vec<String>) -> Self {
        Self {
            name: name.into(),
            kind,
            members,
            rr_cursor: AtomicUsize::new(0),
        }
    }

    /// 立即基于内存快照解析目标出站名（永不阻塞等待网络探针）。
    pub fn select_from_snapshot<'a>(
        &'a self,
        health: &BTreeMap<String, CachedHealth>,
    ) -> Option<&'a str> {
        if self.members.is_empty() {
            return None;
        }
        match &self.kind {
            PolicyGroupKind::Select { selected } => {
                if let Some(sel) = selected {
                    if let Some(m) = self.members.iter().find(|m| m.as_str() == sel.as_str()) {
                        return Some(m.as_str());
                    }
                }
                self.members.first().map(String::as_str)
            }
            PolicyGroupKind::UrlTest => {
                let mut best: Option<(&str, u32)> = None;
                for m in &self.members {
                    if let Some(h) = health.get(m.as_str()) {
                        if h.alive && best.is_none_or(|(_, rtt)| h.rtt_ms < rtt) {
                            best = Some((m.as_str(), h.rtt_ms));
                        }
                    }
                }
                best.map(|(m, _)| m)
                    .or_else(|| self.members.first().map(String::as_str))
            }
            PolicyGroupKind::Fallback => self
                .members
                .iter()
                .find(|m| health.get(m.as_str()).is_some_and(|h| h.alive))
                .or_else(|| self.members.first())
                .map(String::as_str),
            PolicyGroupKind::LoadBalance => {
                let healthy_count = self
                    .members
                    .iter()
                    .filter(|m| health.get(m.as_str()).is_none_or(|h| h.alive))
                    .count();
                if healthy_count == 0 {
                    let idx = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % self.members.len();
                    Some(self.members[idx].as_str())
                } else {
                    let target = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % healthy_count;
                    self.members
                        .iter()
                        .filter(|m| health.get(m.as_str()).is_none_or(|h| h.alive))
                        .nth(target)
                        .map(String::as_str)
                }
            }
            PolicyGroupKind::Relay => self.members.first().map(String::as_str),
        }
    }

    /// 返回 `relay` 链式出站有序成员列表。
    pub fn relay_chain(&self) -> &[String] {
        &self.members
    }

    /// 从异步 [`HealthCache`] 读取快照并立即选出目标（不触发网络探测）。
    pub async fn select_nonblocking(&self, cache: &HealthCache) -> Option<String> {
        let snap = cache.snapshot().await;
        self.select_from_snapshot(&snap).map(str::to_owned)
    }
}
