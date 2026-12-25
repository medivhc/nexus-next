//! 非阻塞后台健康探测缓存（R407 / F407-2）。
//!
//! 关键设计：真实用户流量永远只读取无争用的 `CachedHealth` 快照，
//! 即使探测过期或节点离线也**绝不**在用户连接路径上同步等待探针超时。

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nexus_proxy_core::rules::CachedHealth;
use tokio::net::TcpStream;
use tokio::sync::RwLock;

/// 并发安全的健康缓存表。
#[derive(Clone, Default)]
pub struct HealthCache {
    inner: Arc<RwLock<BTreeMap<String, CachedHealth>>>,
}

impl HealthCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// 立即返回当前缓存快照（永不阻塞等待网络探测）。
    pub async fn snapshot(&self) -> BTreeMap<String, CachedHealth> {
        self.inner.read().await.clone()
    }

    pub async fn set(&self, name: impl Into<String>, health: CachedHealth) {
        self.inner.write().await.insert(name.into(), health);
    }

    /// 对单个 TCP 端点执行异步探测并更新缓存。
    pub async fn probe_tcp(
        &self,
        name: String,
        addr: SocketAddr,
        timeout: Duration,
        now_ms: u64,
    ) -> CachedHealth {
        let t0 = Instant::now();
        let ok = tokio::time::timeout(timeout, TcpStream::connect(addr))
            .await
            .is_ok_and(|r| r.is_ok());
        let rtt_ms = t0.elapsed().as_millis().min(u32::MAX as u128) as u32;
        let _ = now_ms;
        let h = CachedHealth { alive: ok, rtt_ms };
        self.set(name, h).await;
        h
    }

    /// 在后台异步触发一批 TCP 探活，立即返回而不阻塞调用方。
    pub fn spawn_background_probes(&self, targets: Vec<(String, SocketAddr)>, timeout: Duration) {
        for (name, addr) in targets {
            let cache = self.clone();
            tokio::spawn(async move {
                let _ = cache.probe_tcp(name, addr, timeout, 0).await;
            });
        }
    }
}
