//! 控制面 / 数据面分离的无锁代际快照 FIB（R411 / F411-1）。
//!
//! - 控制面低频调用 [`FibStore::publish`] 生成新的不可变 `Arc<FibSnapshot>` 并递增代际号；
//! - 数据面 per-core worker 本地缓存 `(generation, Arc<FibSnapshot>)`，仅在代际变化时刷新，
//!   稳态包转发热路径**零锁、零原子写、零堆分配**。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use nexus_mesh_core::types::{CipherSuite, NodeShortId, SessionId};
use ring::aead::{LessSafeKey, UnboundKey, AES_256_GCM, CHACHA20_POLY1305};

/// 预构建的数据面入站/出站会话密钥条目。
pub struct SessionKeyEntry {
    pub session_id: SessionId,
    pub peer_short: NodeShortId,
    pub cipher: CipherSuite,
    pub rx_key: LessSafeKey,
    pub tx_key: LessSafeKey,
}

impl SessionKeyEntry {
    pub fn new(
        session_id: SessionId,
        peer_short: NodeShortId,
        cipher: CipherSuite,
        rx_raw: &[u8; 32],
        tx_raw: &[u8; 32],
    ) -> Option<Self> {
        let alg = match cipher {
            CipherSuite::Aes256Gcm => &AES_256_GCM,
            CipherSuite::ChaCha20Poly1305 => &CHACHA20_POLY1305,
            CipherSuite::PlaintextIntraVpc => return None,
        };
        let rx_key = LessSafeKey::new(UnboundKey::new(alg, rx_raw).ok()?);
        let tx_key = LessSafeKey::new(UnboundKey::new(alg, tx_raw).ok()?);
        Some(Self {
            session_id,
            peer_short,
            cipher,
            rx_key,
            tx_key,
        })
    }
}

/// 不可变数据面转发表快照（多核并发只读，零争用）。
#[derive(Default)]
pub struct FibSnapshot {
    sessions: HashMap<SessionId, SessionKeyEntry>,
    routes: HashMap<NodeShortId, SessionId>,
    peer_addrs: HashMap<SessionId, std::net::SocketAddr>,
}

impl FibSnapshot {
    pub fn new(
        sessions: HashMap<SessionId, SessionKeyEntry>,
        routes: HashMap<NodeShortId, SessionId>,
    ) -> Self {
        Self {
            sessions,
            routes,
            peer_addrs: HashMap::new(),
        }
    }

    pub fn with_peer_addrs(mut self, peer_addrs: HashMap<SessionId, std::net::SocketAddr>) -> Self {
        self.peer_addrs = peer_addrs;
        self
    }

    #[inline]
    pub fn get_session(&self, sid: &SessionId) -> Option<&SessionKeyEntry> {
        self.sessions.get(sid)
    }

    #[inline]
    pub fn peer_addr(&self, sid: &SessionId) -> Option<std::net::SocketAddr> {
        self.peer_addrs.get(sid).copied()
    }

    pub fn session_ids(&self) -> impl Iterator<Item = &SessionId> {
        self.sessions.keys()
    }

    #[inline]
    pub fn next_hop_session(&self, dst: &NodeShortId) -> Option<&SessionKeyEntry> {
        let next_sid = self.routes.get(dst)?;
        self.sessions.get(next_sid)
    }

    pub fn session_count(&self) -> usize {
        self.sessions.len()
    }

    pub fn route_count(&self) -> usize {
        self.routes.len()
    }
}

/// 控制面 → 数据面原子代际发布存储。
pub struct FibStore {
    generation: AtomicU64,
    current: RwLock<Arc<FibSnapshot>>,
}

impl FibStore {
    pub fn new(initial: FibSnapshot) -> Self {
        Self {
            generation: AtomicU64::new(1),
            current: RwLock::new(Arc::new(initial)),
        }
    }

    /// 控制面发布新快照（低频操作，递增代际号以通知所有 worker 无锁刷新本地缓存）。
    pub fn publish(&self, next: FibSnapshot) -> u64 {
        let arc = Arc::new(next);
        // 锁中毒时恢复而非静默丢弃：否则 worker 会以新代际永久持有旧快照且不再刷新。
        let mut guard = match self.current.write() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        *guard = arc;
        self.generation.fetch_add(1, Ordering::Release) + 1
    }

    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// 若 worker 本地代际过期，则拉取最新快照；否则返回 `None`（热路径仅一次 Acquire 读）。
    #[inline]
    pub fn load_if_newer(&self, local_gen: u64) -> Option<(u64, Arc<FibSnapshot>)> {
        let cur = self.generation.load(Ordering::Acquire);
        if cur == local_gen {
            return None;
        }
        // 良性竞态：generation 与快照读取之间可能发生新一次 publish，
        // 导致快照比返回的代际号更新；下一次刷新自愈，无需加锁消除。
        let snap = match self.current.read() {
            Ok(g) => Arc::clone(&g),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        };
        Some((cur, snap))
    }

    pub fn load(&self) -> (u64, Arc<FibSnapshot>) {
        let cur = self.generation.load(Ordering::Acquire);
        let snap = self
            .current
            .read()
            .map(|g| Arc::clone(&g))
            .unwrap_or_else(|_| Arc::new(FibSnapshot::default()));
        (cur, snap)
    }
}
