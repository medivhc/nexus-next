//! 单一长连服务端 Push 事件消费中心（R409 / F409-2）。
//!
//! 取代旧实现中 `ApprovalNotifier`(3s)、`PolicyNotifier`(5s)、`ConfigSync`(10s) 等高频轮询，
//! 所有审批/策略/路由增量摘要复用同一条长连接事件推送并自带去重与有界收件箱。

use std::collections::{BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

pub const MAX_PENDING_PUSH_EVENTS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PushPayload {
    ApprovalPending {
        approval_id: String,
        requester: String,
        summary: String,
    },
    PolicyRevision {
        revision: u64,
    },
    RouteDelta {
        epoch: u64,
        changed_peers: u16,
    },
    PeerWake {
        peer_short_hex: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushEnvelope {
    pub event_id: u64,
    pub payload: PushPayload,
}

/// 有界去重 Push 消费器（零后台线程、零轮询）。
#[derive(Debug, Default)]
pub struct MobilePushInbox {
    seen_ids: BTreeSet<u64>,
    seen_order: VecDeque<u64>,
    queue: VecDeque<PushEnvelope>,
    latest_policy_rev: u64,
    latest_route_epoch: u64,
}

impl MobilePushInbox {
    pub fn new() -> Self {
        Self::default()
    }

    /// 吸收一条长连 Push 事件；重复 `event_id` 幂等忽略，返回是否入队。
    pub fn on_push(&mut self, env: PushEnvelope) -> bool {
        if !self.seen_ids.insert(env.event_id) {
            return false;
        }
        self.seen_order.push_back(env.event_id);
        if self.seen_order.len() > MAX_PENDING_PUSH_EVENTS * 4 {
            if let Some(old) = self.seen_order.pop_front() {
                self.seen_ids.remove(&old);
            }
        }

        match &env.payload {
            PushPayload::PolicyRevision { revision } => {
                if *revision <= self.latest_policy_rev {
                    return false;
                }
                self.latest_policy_rev = *revision;
            }
            PushPayload::RouteDelta { epoch, .. } => {
                if *epoch <= self.latest_route_epoch {
                    return false;
                }
                self.latest_route_epoch = *epoch;
            }
            _ => {}
        }

        if self.queue.len() >= MAX_PENDING_PUSH_EVENTS {
            self.queue.pop_front();
        }
        self.queue.push_back(env);
        true
    }

    pub fn drain_all(&mut self) -> Vec<PushEnvelope> {
        self.queue.drain(..).collect()
    }

    pub fn pending_len(&self) -> usize {
        self.queue.len()
    }

    pub fn seen_len(&self) -> usize {
        self.seen_ids.len()
    }

    pub fn latest_policy_rev(&self) -> u64 {
        self.latest_policy_rev
    }

    pub fn latest_route_epoch(&self) -> u64 {
        self.latest_route_epoch
    }

    /// 内存裁剪时压缩去重历史窗口，同时保留尚未消费的 `queue`。
    pub fn trim_history(&mut self, max_seen: usize) {
        while self.seen_order.len() > max_seen {
            if let Some(old) = self.seen_order.pop_front() {
                self.seen_ids.remove(&old);
            } else {
                break;
            }
        }
    }

    /// 临界内存裁剪：清空去重历史（保留最新单调版本号及未消费队列）。
    pub fn clear_seen_history(&mut self) {
        self.seen_ids.clear();
        self.seen_order.clear();
    }

    pub fn estimated_bytes(&self) -> usize {
        self.queue.len() * 128 + self.seen_ids.len() * 32
    }
}
