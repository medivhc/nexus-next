//! `Send + Sync` 多核数据面转发 Worker（原地 AEAD 解封 + 防重放 + TTL 递减 + 重封，0 堆分配）。

use std::sync::Arc;

use nexus_mesh_core::frame::{
    FrameHeader, FrameType, HopHeader, FLAG_ENCRYPTED, FLAG_HAS_HOP_HEADER, HEADER_LEN, TAG_LEN,
};
use nexus_mesh_core::replay::ReplayWindow;
use nexus_mesh_core::types::{NodeShortId, SessionId};
use ring::aead::{Aad, Nonce};

use crate::fib::{FibSnapshot, FibStore};

/// 单包转发处理结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardResult {
    /// 已原地重封为下一跳加密帧，输出总字节数与目标下一跳会话 ID。
    Forwarded {
        next_session: SessionId,
        frame_len: usize,
    },
    /// 目的为本机（已原地解密，载荷位于 `HEADER_LEN .. HEADER_LEN + payload_len`）。
    LocalDeliver { payload_len: usize },
    /// 被丢弃（非法头 / 未知会话 / 篡改 / 重放 / TTL 耗尽 / 无路由）。
    Dropped(DropReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    BadHeader,
    UnknownSession,
    AuthFailed,
    /// 发送计数器耗尽（`u64::MAX` 永久哨兵），与认证失败区分开。
    TxExhausted,
    Replay,
    TtlExpired,
    NoRoute,
}

#[inline]
fn nonce_from_counter(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&counter.to_be_bytes());
    Nonce::assume_unique_for_key(n)
}

/// 防重放状态分片数量（R411-R412 扩展性改造）。
///
/// 取 16 = 2^4：为 2 的幂以便用位掩码取模；每分片一个 `Mutex<SharedReplayState>`，
/// 热路径（单包 accept）只锁 session_id 命中的那一个分片，消除原全局 `Mutex`
/// 串行点。16 分片在 4 核量级 worker 数下已足够打散争用，分片过多只会拉长
/// 冷路径 `advance`（需依次锁全部分片）的时间，内存开销亦随之放大。
pub const REPLAY_SHARD_COUNT: usize = 16;

/// `session_id -> 分片下标` 的确定性散列（splitmix64 finalizer，纯安全 Rust）。
///
/// 必须是纯函数：同一 session 在任何 worker / 任何时刻都映射到同一分片，
/// 才能保证跨 worker 的防重放窗口一致。
#[inline]
pub(crate) fn shard_index(sid: &SessionId) -> usize {
    let mut x = sid.0 ^ 0x9E37_79B9_7F4A_7C15;
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((x ^ (x >> 31)) & (REPLAY_SHARD_COUNT as u64 - 1)) as usize
}

/// 跨 worker 共享的按会话防重放窗口表（分片版）。
///
/// 热路径只锁 `session_id` 散列命中的单个分片；`advance`（FIB 换代，冷路径）
/// 依次锁全部分片。各分片独立跟踪代际：accept 时仍要求分片代际与包代际一致，
/// 保留"accept 时代际不匹配即拒绝（[`crate::worker::DropReason::UnknownSession`]）"
/// 的既有契约，且延迟 worker 永远不会把更年轻分片的防重放状态回退。
pub type SharedReplayTable = Arc<ShardedReplayState>;

/// Replay table revision follows the newest FIB observed by any worker.
/// A delayed worker must never mutate a newer revision's replay state.
pub struct SharedReplayState {
    generation: u64,
    windows: std::collections::HashMap<SessionId, ReplayWindow>,
}

impl SharedReplayState {
    pub(crate) fn new(generation: u64, fib: &FibSnapshot) -> Self {
        Self::from_sessions(generation, fib.session_ids().copied())
    }

    /// 由显式会话集合构建（分片版只纳入散列到本分片的会话）。
    pub(crate) fn from_sessions<I>(generation: u64, sids: I) -> Self
    where
        I: Iterator<Item = SessionId>,
    {
        Self {
            generation,
            windows: sids.map(|sid| (sid, ReplayWindow::new())).collect(),
        }
    }

    fn advance(&mut self, generation: u64, fib: &FibSnapshot) {
        if generation <= self.generation {
            return;
        }
        for &sid in fib.session_ids() {
            self.windows.entry(sid).or_default();
        }
        self.windows.retain(|sid, _| fib.get_session(sid).is_some());
        self.generation = generation;
    }

    /// 分片版推进：只处理散列到 `shard` 的会话，其余语义与 [`Self::advance`] 一致。
    fn advance_shard(&mut self, generation: u64, fib: &FibSnapshot, shard: usize) {
        if generation <= self.generation {
            return;
        }
        for &sid in fib.session_ids() {
            if shard_index(&sid) == shard {
                self.windows.entry(sid).or_default();
            }
        }
        self.windows.retain(|sid, _| fib.get_session(sid).is_some());
        self.generation = generation;
    }

    fn accept(&mut self, generation: u64, sid: &SessionId, counter: u64) -> Result<(), DropReason> {
        if generation != self.generation {
            return Err(DropReason::UnknownSession);
        }
        self.windows.get_mut(sid).ok_or(DropReason::UnknownSession)?
            .accept(counter).map_err(|_| DropReason::Replay)
    }
}

/// 按会话分片的防重放状态表（每分片一个 `Mutex<SharedReplayState>`）。
pub struct ShardedReplayState {
    shards: [std::sync::Mutex<SharedReplayState>; REPLAY_SHARD_COUNT],
}

impl ShardedReplayState {
    pub(crate) fn new(generation: u64, fib: &FibSnapshot) -> Self {
        // 每个分片只存放散列到自己的会话窗口，内存不随分片数 × 全量会话放大。
        Self {
            shards: std::array::from_fn(|shard| {
                let sids = fib
                    .session_ids()
                    .filter(|sid| shard_index(sid) == shard)
                    .copied();
                std::sync::Mutex::new(SharedReplayState::from_sessions(generation, sids))
            }),
        }
    }

    /// FIB 换代推进（冷路径）：依次锁全部分片，各自只纳入/保留散列到本分片的会话。
    pub(crate) fn advance(&self, generation: u64, fib: &FibSnapshot) {
        for (shard, mutex) in self.shards.iter().enumerate() {
            let mut state = mutex.lock().unwrap_or_else(|e| e.into_inner());
            state.advance_shard(generation, fib, shard);
        }
    }

    /// 热路径：只锁 session_id 命中的那一个分片并校验/推进防重放窗口。
    ///
    /// 锁中毒时用 `into_inner` 恢复分片数据（分片内容始终为完整一致状态，
    /// 中毒只可能发生在持锁线程 panic 的瞬间，恢复比整体拒流更符合防重放语义）。
    pub(crate) fn accept(
        &self,
        generation: u64,
        sid: &SessionId,
        counter: u64,
    ) -> Result<(), DropReason> {
        let mut state = self.shards[shard_index(sid)]
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        state.accept(generation, sid, counter)
    }
}

/// 单个 CPU 核绑定的无锁数据面转发 Worker。
pub struct DataPlaneWorker {
    local_short: NodeShortId,
    fib_store: Arc<FibStore>,
    cached_gen: u64,
    cached_fib: Arc<FibSnapshot>,
    replay_windows: std::collections::HashMap<SessionId, ReplayWindow>,
    shared_replay: Option<SharedReplayTable>,
    tx_counter: u64,
    shared_tx_counter: Option<Arc<std::sync::atomic::AtomicU64>>,
}

impl DataPlaneWorker {
    pub fn new(local_short: NodeShortId, fib_store: Arc<FibStore>) -> Self {
        let (cached_gen, cached_fib) = fib_store.load();
        let mut replay_windows =
            std::collections::HashMap::with_capacity(cached_fib.session_count());
        for &sid in cached_fib.session_ids() {
            replay_windows.insert(sid, ReplayWindow::new());
        }
        Self {
            local_short,
            fib_store,
            cached_gen,
            cached_fib,
            replay_windows,
            shared_replay: None,
            tx_counter: 1,
            shared_tx_counter: None,
        }
    }

    /// 多 worker 共享同一 UDP socket（无 `SO_REUSEPORT` 流哈希）时使用：
    /// - `shared_tx_counter` 保证不同 worker 发出到同一会话的 AEAD nonce 严格唯一且相邻（不触发对端滑动窗口误丢包）；
    /// - `shared_replay` 保证跨 worker 到达的重放包仍被严格拦截。
    pub fn with_shared_state(
        local_short: NodeShortId,
        fib_store: Arc<FibStore>,
        shared_tx_counter: Arc<std::sync::atomic::AtomicU64>,
        shared_replay: SharedReplayTable,
    ) -> Self {
        let mut w = Self::new(local_short, fib_store);
        // The FIB may advance between server initialization and worker startup.
        // Align the shared replay table with this snapshot before the worker starts.
        // A newer generation already seen by another worker is never rolled back.
        shared_replay.advance(w.cached_gen, &w.cached_fib);
        w.shared_tx_counter = Some(shared_tx_counter);
        w.shared_replay = Some(shared_replay);
        w
    }

    #[inline]
    fn next_tx_counter(&mut self) -> Option<u64> {
        if let Some(ref shared) = self.shared_tx_counter {
            use std::sync::atomic::Ordering::Relaxed;
            // MAX is a permanent exhausted sentinel; never roll over to 0 or 1.
            shared.fetch_update(Relaxed, Relaxed, |c| {
                if c == 0 || c == u64::MAX { None } else { Some(c + 1) }
            }).ok()
        } else {
            let c = self.tx_counter;
            if c == u64::MAX {
                return None;
            }
            self.tx_counter = c + 1;
            Some(c)
        }
    }

    #[inline]
    pub fn peer_addr(&self, sid: &SessionId) -> Option<std::net::SocketAddr> {
        self.cached_fib.peer_addr(sid)
    }

    #[inline]
    pub fn refresh_fib_if_needed(&mut self) {
        if let Some((new_gen, new_fib)) = self.fib_store.load_if_newer(self.cached_gen) {
            self.cached_gen = new_gen;
            if let Some(ref shared) = self.shared_replay {
                shared.advance(new_gen, &new_fib);
            } else {
                for &sid in new_fib.session_ids() {
                    self.replay_windows.entry(sid).or_default();
                }
                self.replay_windows
                    .retain(|sid, _| new_fib.get_session(sid).is_some());
            }
            self.cached_fib = new_fib;
        }
    }

    /// 辅助：用指定会话的 `tx_key` 原地封装一帧 24B 定长加密包（零堆分配）。
    #[inline]
    pub fn seal_in_place(
        &mut self,
        buf: &mut [u8],
        session_id: SessionId,
        frame_type: FrameType,
        hop: Option<HopHeader>,
        payload_len: usize,
    ) -> Option<usize> {
        let total = HEADER_LEN + payload_len + TAG_LEN;
        if buf.len() < total {
            return None;
        }
        let counter = self.next_tx_counter()?;
        let entry = self.cached_fib.get_session(&session_id)?;

        let mut flags = FLAG_ENCRYPTED;
        if hop.is_some() {
            flags |= FLAG_HAS_HOP_HEADER;
        }
        let hdr = FrameHeader {
            frame_type,
            flags,
            payload_len: payload_len as u16,
            session_id,
            counter,
            hop,
        };
        let (hdr_bytes, rest) = buf.split_at_mut(HEADER_LEN);
        let hdr_arr: &mut [u8; HEADER_LEN] = hdr_bytes.try_into().ok()?;
        hdr.encode(hdr_arr);
        let tag = entry
            .tx_key
            .seal_in_place_separate_tag(
                nonce_from_counter(counter),
                Aad::from(&hdr_arr[..]),
                &mut rest[..payload_len],
            )
            .ok()?;
        rest[payload_len..payload_len + TAG_LEN].copy_from_slice(tag.as_ref());
        Some(total)
    }

    /// 核心热路径：对 `buf[..raw_len]` 执行 **原地** 解封、防重放校验、FIB 查表、TTL 递减与重封转发。
    ///
    /// **严格保证稳态 0 次堆分配（0 allocs/pkt）。**
    #[inline]
    pub fn process_in_place(&mut self, buf: &mut [u8], raw_len: usize) -> ForwardResult {
        if raw_len < HEADER_LEN + TAG_LEN || buf.len() < raw_len {
            return ForwardResult::Dropped(DropReason::BadHeader);
        }
        self.refresh_fib_if_needed();

        let Ok(hdr) = FrameHeader::decode(&buf[..HEADER_LEN]) else {
            return ForwardResult::Dropped(DropReason::BadHeader);
        };
        let payload_len = hdr.payload_len as usize;
        let expected_len = HEADER_LEN + payload_len + TAG_LEN;
        if raw_len != expected_len || (hdr.flags & FLAG_ENCRYPTED) == 0 {
            return ForwardResult::Dropped(DropReason::BadHeader);
        }

        let Some(rx_entry) = self.cached_fib.get_session(&hdr.session_id) else {
            return ForwardResult::Dropped(DropReason::UnknownSession);
        };

        // 原地 AEAD 解密验签（复用 buf，零堆分配）
        let (hdr_bytes, rest) = buf.split_at_mut(HEADER_LEN);
        if rx_entry
            .rx_key
            .open_in_place(
                nonce_from_counter(hdr.counter),
                Aad::from(&hdr_bytes[..HEADER_LEN]),
                &mut rest[..payload_len + TAG_LEN],
            )
            .is_err()
        {
            return ForwardResult::Dropped(DropReason::AuthFailed);
        }

        // 2048-bit 按会话隔离防重放窗口检查（认证通过后再推进窗口，零热路径堆分配）。
        // 分片实现下热路径只锁 session_id 命中的单个分片，无全局串行点。
        if let Some(ref shared) = self.shared_replay {
            if let Err(reason) = shared.accept(self.cached_gen, &hdr.session_id, hdr.counter) {
                return ForwardResult::Dropped(reason);
            }
        } else {
            let Some(replay) = self.replay_windows.get_mut(&hdr.session_id) else {
                return ForwardResult::Dropped(DropReason::UnknownSession);
            };
            if replay.accept(hdr.counter).is_err() {
                return ForwardResult::Dropped(DropReason::Replay);
            }
        }

        let Some(hop) = hdr.hop else {
            return ForwardResult::LocalDeliver { payload_len };
        };
        if hop.dst == self.local_short {
            return ForwardResult::LocalDeliver { payload_len };
        }
        if hop.ttl <= 1 {
            return ForwardResult::Dropped(DropReason::TtlExpired);
        }

        // FIB 查下一跳并原地重封发出
        let Some(next_counter) = self.next_tx_counter() else {
            return ForwardResult::Dropped(DropReason::TxExhausted);
        };
        let Some(tx_entry) = self.cached_fib.next_hop_session(&hop.dst) else {
            return ForwardResult::Dropped(DropReason::NoRoute);
        };
        let next_sid = tx_entry.session_id;

        let next_hdr = FrameHeader {
            frame_type: hdr.frame_type,
            flags: FLAG_ENCRYPTED | FLAG_HAS_HOP_HEADER,
            payload_len: payload_len as u16,
            session_id: next_sid,
            counter: next_counter,
            hop: Some(HopHeader {
                ttl: hop.ttl - 1,
                dst: hop.dst,
            }),
        };
        let Ok(hdr_arr): Result<&mut [u8; HEADER_LEN], _> = hdr_bytes.try_into() else {
            return ForwardResult::Dropped(DropReason::BadHeader);
        };
        next_hdr.encode(hdr_arr);
        let Ok(tag) = tx_entry.tx_key.seal_in_place_separate_tag(
            nonce_from_counter(next_counter),
            Aad::from(&hdr_arr[..]),
            &mut rest[..payload_len],
        ) else {
            return ForwardResult::Dropped(DropReason::AuthFailed);
        };
        rest[payload_len..payload_len + TAG_LEN].copy_from_slice(tag.as_ref());

        ForwardResult::Forwarded {
            next_session: next_sid,
            frame_len: expected_len,
        }
    }
}

#[cfg(test)]
mod shared_state_tests {
    use super::*;
    use crate::fib::SessionKeyEntry;
    use nexus_mesh_core::types::CipherSuite;
    use std::{collections::HashMap, sync::atomic::{AtomicU64, Ordering}};

    #[test]
    fn shared_counter_exhaustion_is_permanent_across_workers() {
        let fib = Arc::new(FibStore::new(FibSnapshot::default()));
        let counter = Arc::new(AtomicU64::new(u64::MAX - 1));
        let replay: SharedReplayTable =
            Arc::new(ShardedReplayState::new(1, &FibSnapshot::default()));
        let mut a = DataPlaneWorker::with_shared_state(NodeShortId([1; 3]), fib.clone(), counter.clone(), replay.clone());
        let mut b = DataPlaneWorker::with_shared_state(NodeShortId([1; 3]), fib, counter.clone(), replay);
        assert_eq!(a.next_tx_counter(), Some(u64::MAX - 1));
        for _ in 0..4 {
            assert_eq!(b.next_tx_counter(), None);
            assert_eq!(a.next_tx_counter(), None);
        }
        assert_eq!(counter.load(Ordering::Relaxed), u64::MAX);
    }

    #[test]
    fn worker_start_aligns_shared_replay_after_fib_publish() {
        let fib = Arc::new(FibStore::new(FibSnapshot::default()));
        let (gen, initial) = fib.load();
        let shared: SharedReplayTable = Arc::new(ShardedReplayState::new(gen, &initial));
        let counter = Arc::new(AtomicU64::new(1));
        let sid = SessionId(7);
        let entry = SessionKeyEntry::new(sid, NodeShortId([1; 3]), CipherSuite::Aes256Gcm, &[1; 32], &[2; 32]).unwrap();
        // Reproduce a publication between the server snapshot and worker construction.
        let next = fib.publish(FibSnapshot::new(HashMap::from([(sid, entry)]), HashMap::new()));
        let a = DataPlaneWorker::with_shared_state(NodeShortId([1; 3]), fib.clone(), counter.clone(), shared.clone());
        assert_eq!(a.cached_gen, next);
        assert_eq!(shared.accept(next, &sid, 9), Ok(()));
        // Another worker joining the same revision must preserve that accepted counter.
        let b = DataPlaneWorker::with_shared_state(NodeShortId([1; 3]), fib, counter, shared.clone());
        assert_eq!(b.cached_gen, next);
        assert_eq!(shared.accept(next, &sid, 9), Err(DropReason::Replay));
    }

    #[test]
    fn delayed_fib_refresh_cannot_reset_newer_replay_window() {
        let sid = SessionId(7);
        let entry = SessionKeyEntry::new(sid, NodeShortId([1; 3]), CipherSuite::Aes256Gcm, &[1; 32], &[2; 32]).unwrap();
        let newest = FibSnapshot::new(HashMap::from([(sid, entry)]), HashMap::new());
        let empty = FibSnapshot::default();
        let mut shared = SharedReplayState::new(1, &empty);
        // Worker B observes G3 and accepts a counter before delayed worker A
        // finishes applying G2 (where the SID did not exist).
        shared.advance(3, &newest);
        assert_eq!(shared.accept(3, &sid, 9), Ok(()));
        shared.advance(2, &empty);
        assert_eq!(shared.accept(2, &sid, 10), Err(DropReason::UnknownSession));
        shared.advance(3, &newest);
        assert_eq!(shared.accept(3, &sid, 9), Err(DropReason::Replay));
        assert_eq!(shared.accept(3, &sid, 10), Ok(()));
    }

    #[test]
    fn shard_index_is_deterministic_and_covers_all_shards() {
        // 确定性：同一 session 任意时刻都映射到同一分片。
        let sid = SessionId(0xDEAD_BEEF);
        let a = shard_index(&sid);
        assert_eq!(shard_index(&sid), a);
        assert!(a < REPLAY_SHARD_COUNT);
        // 分布：256 个连续 session 应覆盖全部分片（splitmix64 混合足够均匀）。
        let mut covered = std::collections::HashSet::new();
        for i in 0..256u64 {
            covered.insert(shard_index(&SessionId(i)));
        }
        assert_eq!(covered.len(), REPLAY_SHARD_COUNT);
    }

    #[test]
    fn sharded_replay_preserves_accept_and_generation_contract() {
        let fib = Arc::new(FibStore::new(FibSnapshot::default()));
        let mut sessions = HashMap::new();
        for i in 0..4u64 {
            let sid = SessionId(100 + i);
            let entry = SessionKeyEntry::new(
                sid,
                NodeShortId([1; 3]),
                CipherSuite::Aes256Gcm,
                &[1; 32],
                &[2; 32],
            )
            .unwrap();
            sessions.insert(sid, entry);
        }
        let snap = FibSnapshot::new(sessions, HashMap::new());
        let next = fib.publish(snap);
        let (gen, fib_snap) = fib.load();
        assert_eq!(gen, next);
        let sharded = ShardedReplayState::new(gen, &fib_snap);
        // 各分片正常接受；重放拒绝。
        for i in 0..4u64 {
            let sid = SessionId(100 + i);
            assert_eq!(sharded.accept(next, &sid, 42), Ok(()));
            assert_eq!(sharded.accept(next, &sid, 42), Err(DropReason::Replay));
            assert_eq!(sharded.accept(next, &sid, 43), Ok(()));
        }
        // 未知会话（不在任何分片的窗口里）拒绝。
        assert_eq!(sharded.accept(next, &SessionId(7), 1), Err(DropReason::UnknownSession));
        // 代际不匹配拒绝（既有契约）。
        assert_eq!(sharded.accept(next + 1, &SessionId(100), 44), Err(DropReason::UnknownSession));
        // 换代推进后接受新代际，且旧代际仍被拒绝。
        sharded.advance(next + 1, &fib_snap);
        assert_eq!(sharded.accept(next + 1, &SessionId(100), 44), Ok(()));
        assert_eq!(sharded.accept(next, &SessionId(100), 45), Err(DropReason::UnknownSession));
    }

    #[test]
    fn delayed_sharded_refresh_cannot_rollback_newer_generation() {
        let sid = SessionId(7);
        let entry = SessionKeyEntry::new(sid, NodeShortId([1; 3]), CipherSuite::Aes256Gcm, &[1; 32], &[2; 32]).unwrap();
        let newest = FibSnapshot::new(HashMap::from([(sid, entry)]), HashMap::new());
        let empty = FibSnapshot::default();
        let sharded = ShardedReplayState::new(1, &empty);
        sharded.advance(3, &newest);
        assert_eq!(sharded.accept(3, &sid, 9), Ok(()));
        sharded.advance(2, &empty);
        assert_eq!(sharded.accept(2, &sid, 10), Err(DropReason::UnknownSession));
        sharded.advance(3, &newest);
        assert_eq!(sharded.accept(3, &sid, 9), Err(DropReason::Replay));
        assert_eq!(sharded.accept(3, &sid, 10), Ok(()));
    }

    #[test]
    fn concurrent_workers_produce_unique_adjacent_tx_counters() {
        // 多线程并发抢占共享 tx counter：全局唯一且 1..=N 连续（nonce 严格唯一语义不变）。
        const THREADS: usize = 8;
        const PER_THREAD: u64 = 200;
        let fib = Arc::new(FibStore::new(FibSnapshot::default()));
        let counter = Arc::new(AtomicU64::new(1));
        let replay: SharedReplayTable = Arc::new(ShardedReplayState::new(1, &FibSnapshot::default()));
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let fib = fib.clone();
                let counter = counter.clone();
                let replay = replay.clone();
                std::thread::spawn(move || {
                    let mut w = DataPlaneWorker::with_shared_state(NodeShortId([1; 3]), fib, counter, replay);
                    (0..PER_THREAD).filter_map(|_| w.next_tx_counter()).collect::<Vec<u64>>()
                })
            })
            .collect();
        let mut all = Vec::new();
        for h in handles {
            all.extend(h.join().unwrap());
        }
        let total = (THREADS * PER_THREAD as usize) as u64;
        assert_eq!(all.len() as u64, total);
        all.sort_unstable();
        let expected: Vec<u64> = (1..=total).collect();
        assert_eq!(all, expected, "counters must be unique and 1..=N adjacent");
        assert_eq!(counter.load(Ordering::Relaxed), total + 1);
    }

    #[test]
    fn concurrent_accept_same_counter_exactly_one_wins() {
        // 多线程并发对同一会话 accept 同一 counter：恰好一个成功，其余判重放。
        let sid = SessionId(999);
        let entry = SessionKeyEntry::new(sid, NodeShortId([1; 3]), CipherSuite::Aes256Gcm, &[1; 32], &[2; 32]).unwrap();
        let snap = FibSnapshot::new(HashMap::from([(sid, entry)]), HashMap::new());
        let sharded = Arc::new(ShardedReplayState::new(1, &snap));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let sharded = sharded.clone();
                std::thread::spawn(move || sharded.accept(1, &sid, 7).is_ok())
            })
            .collect();
        let wins = handles.into_iter().map(|h| h.join().unwrap()).filter(|ok| *ok).count();
        assert_eq!(wins, 1, "exactly one thread must win the replay race");
        assert_eq!(sharded.accept(1, &sid, 7), Err(DropReason::Replay));
    }
}
