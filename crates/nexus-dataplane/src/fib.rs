//! 控制面 / 数据面分离的无锁代际快照 FIB（R411 / F411-1，#388）。
//!
//! - 控制面低频调用 [`FibStore::publish`] 生成新的不可变 `Arc<FibSnapshot>` 并递增代际号；
//! - 数据面 per-core worker 本地缓存 `(generation, Arc<FibSnapshot>)`，仅在代际变化时刷新，
//!   稳态包转发热路径**零锁、零堆分配**；
//! - 每个 AEAD 密钥域持有独立的 64B 缓存行对齐 `AtomicU64` TX 计数器（消除全局单点 CAS 争用，
//!   并在 `FibStore::publish` 热更新期间对相同 `(CipherSuite, tx_key_fingerprint)` 复用同一 `Arc` 计数器，
//!   保证跨代际、跨 worker Nonce 严格单调不复用）；
//! - 配合 [`RestartSafeNonceGuard`] 确保跨重启与崩溃恢复时计数器水位绝不回退。

use std::collections::HashMap;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

use nexus_mesh_core::types::{CipherSuite, NodeShortId, SessionId};
use ring::aead::{LessSafeKey, UnboundKey, AES_256_GCM, CHACHA20_POLY1305};
use ring::digest::{digest, SHA256};

use crate::nonce_guard::RestartSafeNonceGuard;

/// 缓存行对齐的每会话原子 TX 计数器（避免不同会话在多核间的伪共享）。
#[repr(align(64))]
pub(crate) struct AlignedTxCounter {
    counter: AtomicU64,
}

impl AlignedTxCounter {
    fn new(initial: u64) -> Self {
        Self {
            counter: AtomicU64::new(initial.max(1)),
        }
    }
}

/// 预构建的数据面入站/出站会话密钥条目。
pub struct SessionKeyEntry {
    pub session_id: SessionId,
    pub peer_short: NodeShortId,
    pub cipher: CipherSuite,
    pub rx_key: LessSafeKey,
    pub tx_key: LessSafeKey,
    tx_key_fingerprint: [u8; 32],
    tx_counter: Arc<AlignedTxCounter>,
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
        let fp_digest = digest(&SHA256, tx_raw);
        let mut tx_key_fingerprint = [0u8; 32];
        tx_key_fingerprint.copy_from_slice(fp_digest.as_ref());
        Some(Self {
            session_id,
            peer_short,
            cipher,
            rx_key,
            tx_key,
            tx_key_fingerprint,
            tx_counter: Arc::new(AlignedTxCounter::new(1)),
        })
    }

    /// 分配本会话下一个严格单调的 TX AEAD Nonce 计数器。
    ///
    /// - 触达 `u64::MAX` 永久耗尽哨兵时 fail-closed 返回 `None`，绝不回绕到 0 或 1；
    /// - 若挂载了 [`RestartSafeNonceGuard`]，在返回前确认该计数器已被磁盘水位覆盖，
    ///   稳态热路径仅 1 次无锁 `Acquire` 原子读（0 锁、0 系统调用、0 堆分配）。
    #[inline]
    pub fn next_tx_counter(&self, guard: Option<&RestartSafeNonceGuard>) -> Option<u64> {
        let mut cur = self.tx_counter.counter.load(Ordering::Relaxed);
        let c = loop {
            if cur == 0 || cur == u64::MAX {
                return None;
            }
            match self.tx_counter.counter.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(v) => break v,
                Err(next) => cur = next,
            }
        };
        if let Some(g) = guard {
            if !g.ensure_counter_safe(c) {
                return None;
            }
        }
        Some(c)
    }

    /// 查看当前下一个待分配的 TX 计数器值（仅供诊断与测试）。
    #[inline]
    pub fn tx_counter_peek(&self) -> u64 {
        self.tx_counter.counter.load(Ordering::Relaxed)
    }

    /// 将计数器下限抬升至至少 `floor`（冷路径：挂载 `RestartSafeNonceGuard` 或 FIB 对齐时调用）。
    pub(crate) fn raise_tx_counter_floor(&self, floor: u64) {
        self.tx_counter
            .counter
            .fetch_max(floor.max(1), Ordering::AcqRel);
    }

    #[cfg(test)]
    pub(crate) fn set_tx_counter_for_test(&self, val: u64) {
        self.tx_counter.counter.store(val, Ordering::SeqCst);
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

// The AEAD nonce encodes the counter only, not SessionId.
type CounterRegistry = HashMap<(CipherSuite, [u8; 32]), Arc<AlignedTxCounter>>;

/// 控制面 → 数据面原子代际发布存储。
pub struct FibStore {
    generation: AtomicU64,
    current: RwLock<Arc<FibSnapshot>>,
    nonce_guard: OnceLock<Arc<RestartSafeNonceGuard>>,
    counter_registry: Mutex<CounterRegistry>,
}

impl FibStore {
    pub fn new(initial: FibSnapshot) -> Self {
        let store = Self {
            generation: AtomicU64::new(1),
            current: RwLock::new(Arc::new(FibSnapshot::default())),
            nonce_guard: OnceLock::new(),
            counter_registry: Mutex::new(HashMap::new()),
        };
        let mut initial = initial;
        store.reconcile_snapshot(&mut initial);
        *store.current.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(initial);
        store
    }

    /// 构造绑定了持久化 [`RestartSafeNonceGuard`] 的 `FibStore`，确保所有会话计数器起始水位均 `>= guard.initial_floor()`。
    pub fn with_nonce_guard(
        initial: FibSnapshot,
        guard: Arc<RestartSafeNonceGuard>,
    ) -> io::Result<Self> {
        guard.claim()?;
        let nonce_guard = OnceLock::new();
        let _ = nonce_guard.set(guard);
        let store = Self {
            generation: AtomicU64::new(1),
            current: RwLock::new(Arc::new(FibSnapshot::default())),
            nonce_guard,
            counter_registry: Mutex::new(HashMap::new()),
        };
        let mut initial = initial;
        store.reconcile_snapshot(&mut initial);
        *store.current.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(initial);
        Ok(store)
    }

    /// 为尚未挂载水位守卫的 `FibStore` 一次性附加 [`RestartSafeNonceGuard`]，
    /// 并立即抬升全部既有会话计数器的下限至 `guard.initial_floor()`。
    /// Attach before starting workers; this cannot retrospectively guard packets
    /// emitted before the persistent key namespace was established.
    pub fn attach_nonce_guard(&self, guard: Arc<RestartSafeNonceGuard>) -> io::Result<()> {
        let floor = guard.initial_floor().max(1);
        let reg = self
            .counter_registry
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.nonce_guard.get().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "FibStore already has a RestartSafeNonceGuard attached",
            ));
        }
        guard.claim()?;
        self.nonce_guard.set(guard).map_err(|_| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "FibStore already has a RestartSafeNonceGuard attached",
            )
        })?;
        for ctr in reg.values() {
            ctr.counter.fetch_max(floor, Ordering::AcqRel);
        }
        Ok(())
    }

    #[inline]
    pub fn nonce_guard(&self) -> Option<&RestartSafeNonceGuard> {
        self.nonce_guard.get().map(Arc::as_ref)
    }

    pub fn nonce_guard_arc(&self) -> Option<Arc<RestartSafeNonceGuard>> {
        self.nonce_guard.get().map(Arc::clone)
    }

    /// 冷路径对齐：确保同一 `(CipherSuite, tx_key_fingerprint)` 在 FIB 热更新前后共享同一个
    /// `Arc<AlignedTxCounter>`，且不低于 `nonce_guard.initial_floor()`。
    fn reconcile_snapshot(&self, snap: &mut FibSnapshot) {
        let mut reg = self
            .counter_registry
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let floor = self
            .nonce_guard
            .get()
            .map_or(1, |g| g.initial_floor())
            .max(1);
        for entry in snap.sessions.values_mut() {
            let key = (entry.cipher, entry.tx_key_fingerprint);
            if let Some(existing) = reg.get(&key) {
                entry.tx_counter = Arc::clone(existing);
                entry.raise_tx_counter_floor(floor);
            } else {
                entry.raise_tx_counter_floor(floor);
                reg.insert(key, Arc::clone(&entry.tx_counter));
            }
        }
    }

    /// 控制面发布新快照（低频操作，递增代际号以通知所有 worker 无锁刷新本地缓存）。
    pub fn publish(&self, mut next: FibSnapshot) -> u64 {
        self.reconcile_snapshot(&mut next);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fib_reload_preserves_exact_shared_counter_for_same_key_and_resets_on_rekey() {
        let sid = SessionId(77);
        let peer = NodeShortId([1, 2, 3]);
        let key1 = [0x11u8; 32];
        let key2 = [0x22u8; 32];

        let e1 = SessionKeyEntry::new(sid, peer, CipherSuite::Aes256Gcm, &key1, &key1).unwrap();
        let store = FibStore::new(FibSnapshot::new(HashMap::from([(sid, e1)]), HashMap::new()));
        let (_, snap1) = store.load();
        assert_eq!(
            snap1.get_session(&sid).unwrap().next_tx_counter(None),
            Some(1)
        );
        assert_eq!(
            snap1.get_session(&sid).unwrap().next_tx_counter(None),
            Some(2)
        );

        // Publish gen 2 with same (sid, key1) -> MUST share the exact AtomicU64
        let e2 = SessionKeyEntry::new(sid, peer, CipherSuite::Aes256Gcm, &key1, &key1).unwrap();
        store.publish(FibSnapshot::new(HashMap::from([(sid, e2)]), HashMap::new()));
        let (_, snap2) = store.load();
        // Even a delayed reader on snap1 shares the exact counter with snap2!
        assert_eq!(
            snap2.get_session(&sid).unwrap().next_tx_counter(None),
            Some(3)
        );
        assert_eq!(
            snap1.get_session(&sid).unwrap().next_tx_counter(None),
            Some(4)
        );

        // Remove in gen 3, re-insert same (sid, key1) in gen 4 -> STILL continues at 5!
        store.publish(FibSnapshot::default());
        let e4 = SessionKeyEntry::new(sid, peer, CipherSuite::Aes256Gcm, &key1, &key1).unwrap();
        store.publish(FibSnapshot::new(HashMap::from([(sid, e4)]), HashMap::new()));
        let (_, snap4) = store.load();
        assert_eq!(
            snap4.get_session(&sid).unwrap().next_tx_counter(None),
            Some(5)
        );

        // Re-key with new key2 -> fresh counter starting at 1
        let e5 = SessionKeyEntry::new(sid, peer, CipherSuite::Aes256Gcm, &key2, &key2).unwrap();
        store.publish(FibSnapshot::new(HashMap::from([(sid, e5)]), HashMap::new()));
        let (_, snap5) = store.load();
        assert_eq!(
            snap5.get_session(&sid).unwrap().next_tx_counter(None),
            Some(1)
        );
    }

    #[test]
    fn same_cipher_and_key_share_nonce_counter_across_session_ids() {
        let dir = tempfile::tempdir().unwrap();
        let guard = Arc::new(RestartSafeNonceGuard::open(dir.path().join("key.state")).unwrap());
        let key = [0x55; 32];
        let entry = |sid| {
            SessionKeyEntry::new(
                sid,
                NodeShortId([1, 2, 3]),
                CipherSuite::Aes256Gcm,
                &key,
                &key,
            )
            .unwrap()
        };
        let a = SessionId(10);
        let b = SessionId(20);
        let store = FibStore::with_nonce_guard(
            FibSnapshot::new(
                HashMap::from([(a, entry(a)), (b, entry(b))]),
                HashMap::new(),
            ),
            Arc::clone(&guard),
        )
        .unwrap();
        let (_, first) = store.load();
        assert_eq!(
            first
                .get_session(&a)
                .unwrap()
                .next_tx_counter(store.nonce_guard()),
            Some(1)
        );
        assert_eq!(
            first
                .get_session(&b)
                .unwrap()
                .next_tx_counter(store.nonce_guard()),
            Some(2)
        );
        // Replacing session identity with unchanged key must not restart its nonce.
        store.publish(FibSnapshot::new(HashMap::from([(b, entry(b))]), HashMap::new()));
        let (_, second) = store.load();
        assert_eq!(
            second
                .get_session(&b)
                .unwrap()
                .next_tx_counter(store.nonce_guard()),
            Some(3)
        );
        assert_eq!(
            first
                .get_session(&a)
                .unwrap()
                .next_tx_counter(store.nonce_guard()),
            Some(4)
        );
        // A guard cannot accidentally back independent registries in two FibStores.
        assert_eq!(
            FibStore::with_nonce_guard(FibSnapshot::default(), Arc::clone(&guard))
                .err()
                .map(|err| err.kind()),
            Some(io::ErrorKind::AlreadyExists)
        );
        let other = FibStore::new(FibSnapshot::default());
        assert_eq!(
            other.attach_nonce_guard(guard).err().map(|err| err.kind()),
            Some(io::ErrorKind::AlreadyExists)
        );
    }

    #[test]
    fn fib_store_with_restart_safe_guard_advances_floor_across_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fib_nonce.state");
        let sid = SessionId(88);
        let peer = NodeShortId([4, 5, 6]);
        let key = [0x33u8; 32];

        // Run 1
        let g1 = Arc::new(RestartSafeNonceGuard::open_with_stride(&path, 512).unwrap());
        let store1 = FibStore::with_nonce_guard(
            FibSnapshot::new(
                HashMap::from([(
                    sid,
                    SessionKeyEntry::new(sid, peer, CipherSuite::Aes256Gcm, &key, &key).unwrap(),
                )]),
                HashMap::new(),
            ),
            Arc::clone(&g1),
        )
        .unwrap();
        let (_, snap1) = store1.load();
        let c1 = snap1
            .get_session(&sid)
            .unwrap()
            .next_tx_counter(store1.nonce_guard())
            .unwrap();
        let c2 = snap1
            .get_session(&sid)
            .unwrap()
            .next_tx_counter(store1.nonce_guard())
            .unwrap();
        assert_eq!((c1, c2), (1, 2));
        drop(snap1);
        drop(store1);
        drop(g1);

        // Run 2 (same static key after restart)
        let g2 = Arc::new(RestartSafeNonceGuard::open_with_stride(&path, 512).unwrap());
        let store2 = FibStore::with_nonce_guard(
            FibSnapshot::new(
                HashMap::from([(
                    sid,
                    SessionKeyEntry::new(sid, peer, CipherSuite::Aes256Gcm, &key, &key).unwrap(),
                )]),
                HashMap::new(),
            ),
            Arc::clone(&g2),
        )
        .unwrap();
        let (_, snap2) = store2.load();
        let c3 = snap2
            .get_session(&sid)
            .unwrap()
            .next_tx_counter(store2.nonce_guard())
            .unwrap();
        assert_eq!(c3, g2.initial_floor());
        assert!(c3 > c2);
    }
}
