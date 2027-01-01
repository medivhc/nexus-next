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

    fn remove_from_order(&mut self, uid: u32) {
        if let Some(pos) = self.order.iter().position(|&u| u == uid) {
            self.order.remove(pos);
        }
    }

    fn touch(&mut self, uid: u32) {
        self.remove_from_order(uid);
        self.order.push_back(uid);
    }

    pub fn get(&mut self, uid: u32, now_ms: u64) -> Option<&str> {
        let expired = self
            .map
            .get(&uid)
            .is_some_and(|e| now_ms >= e.expires_at_ms);
        if expired {
            self.map.remove(&uid);
            self.remove_from_order(uid);
            self.misses += 1;
            return None;
        }
        if self.map.contains_key(&uid) {
            self.touch(uid);
            self.hits += 1;
            self.map.get(&uid).map(|e| e.package.as_str())
        } else {
            self.misses += 1;
            None
        }
    }

    /// 写入已验证的唯一本地应用包名。空包名或纯空白按 fail-closed 拒绝并立即清除旧项（R107/R408）。
    pub fn insert(&mut self, uid: u32, package: impl Into<String>, now_ms: u64) {
        let package = package.into();
        if package.trim().is_empty() {
            self.invalidate_uid(uid);
            return;
        }
        if self.map.contains_key(&uid) {
            self.touch(uid);
        } else {
            if self.map.len() >= self.cap {
                self.purge_expired(now_ms);
            }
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
                package,
                expires_at_ms: now_ms.saturating_add(self.ttl_ms),
            },
        );
    }

    /// 收到 Android `ACTION_PACKAGE_ADDED` / `REMOVED` / `REPLACED` 广播时调用，立即清掉对应 UID。
    pub fn invalidate_uid(&mut self, uid: u32) {
        if self.map.remove(&uid).is_some() {
            self.remove_from_order(uid);
        }
    }

    pub fn invalidate_all(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    /// 清理所有已过期条目，同时维护 `order.len() == map.len()` 不变量。
    pub fn purge_expired(&mut self, now_ms: u64) -> usize {
        let before = self.map.len();
        self.map.retain(|_, entry| now_ms < entry.expires_at_ms);
        self.order.retain(|uid| self.map.contains_key(uid));
        before.saturating_sub(self.map.len())
    }

    /// 响应内存裁剪（`onTrimMemory` / 25 MiB 预算守卫），从 LRU 队头驱逐至不超过 `max_entries`。
    pub fn shrink_to(&mut self, max_entries: usize) -> usize {
        let mut evicted = 0;
        while self.map.len() > max_entries {
            if let Some(old_uid) = self.order.pop_front() {
                if self.map.remove(&old_uid).is_some() {
                    evicted += 1;
                }
            } else {
                break;
            }
        }
        evicted
    }

    pub fn cap(&self) -> usize {
        self.cap
    }

    pub fn order_len(&self) -> usize {
        self.order.len()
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
        self.map.len() * 96 + self.order.len() * core::mem::size_of::<u32>()
    }
}
