//! 有界 `UID → PackageName` LRU 缓存（R410 / F410-1）。
//!
//! 消除旧实现中 Android 全接管模式下每条新 TCP/UDP 流都触发 `spawn_blocking + JNI PackageManager`
//! 查询带来的 CPU 峰值与耗电；支持 60 秒 TTL 与包安装/卸载广播即时失效。

use std::collections::{HashMap, VecDeque};

pub const DEFAULT_UID_CACHE_CAP: usize = 512;
pub const DEFAULT_UID_CACHE_TTL_MS: u64 = 60_000;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CacheEntry {
    package: String,
    expires_at_ms: u64,
}

#[derive(Debug)]
pub struct UidPackageCache {
    cap: usize,
    ttl_ms: u64,
    map: HashMap<u32, CacheEntry>,
    order: VecDeque<u32>,
    hits: u64,
    misses: u64,
}

impl Default for UidPackageCache {
    fn default() -> Self {
        Self::new(DEFAULT_UID_CACHE_CAP, DEFAULT_UID_CACHE_TTL_MS)
    }
}

impl UidPackageCache {
    pub fn new(cap: usize, ttl_ms: u64) -> Self {
        Self {
            cap: cap.max(16),
            ttl_ms,
            map: HashMap::new(),
            order: VecDeque::new(),
            hits: 0,
            misses: 0,
        }
    }

    pub fn get(&mut self, uid: u32, now_ms: u64) -> Option<&str> {
        let expired = self
            .map
            .get(&uid)
            .is_some_and(|e| now_ms >= e.expires_at_ms);
        if expired {
            self.map.remove(&uid);
            self.misses += 1;
            return None;
        }
        if let Some(entry) = self.map.get(&uid) {
            self.hits += 1;
            Some(entry.package.as_str())
        } else {
            self.misses += 1;
            None
        }
    }

    pub fn insert(&mut self, uid: u32, package: impl Into<String>, now_ms: u64) {
        if !self.map.contains_key(&uid) {
            while self.map.len() >= self.cap {
                if let Some(old_uid) = self.order.pop_front() {
                    self.map.remove(&old_uid);
                } else {
                    break;
                }
            }
            self.order.push_back(uid);
        }
        self.map.insert(
            uid,
            CacheEntry {
                package: package.into(),
                expires_at_ms: now_ms.saturating_add(self.ttl_ms),
            },
        );
    }

    /// 收到 Android `ACTION_PACKAGE_ADDED` / `REMOVED` 广播时调用，立即清掉对应 UID 或全表。
    pub fn invalidate_uid(&mut self, uid: u32) {
        self.map.remove(&uid);
    }

    pub fn invalidate_all(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub fn stats(&self) -> (u64, u64) {
        (self.hits, self.misses)
    }

    pub fn estimated_bytes(&self) -> usize {
        self.map.len() * 96
    }
}
