//! `Send + Sync` 多核数据面转发 Worker（原地 AEAD 解封 + 跨 worker 分片防重放 + 每会话原子 Nonce + TTL 递减 + 重封，0 堆分配）。
//!
//! 生产安全不变量（R411 / #388）：
//! - 不再暴露不安全的 worker 本地防重放或单 worker TX 计数器构造器；
//! - 所有 [`DataPlaneWorker`] 强制共享代际对齐的 [`ShardedReplayState`]，跨 worker 到达的重放包绝不被放行；
//! - 所有出站 AEAD Nonce 来自 [`crate::fib::SessionKeyEntry`] 内部每会话独立的 `AtomicU64`
//!   （可选受 [`crate::nonce_guard::RestartSafeNonceGuard`] 持久化水位保护），既消除多核全局 CAS 瓶颈，
//!   又在 FIB 热更新与进程重启后保证 Nonce 严格唯一单调。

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
    /// 被丢弃（非法头 / 未知会话 / 篡改 / 重放 / 计数器耗尽 / TTL 耗尽 / 无路由）。
    Dropped(DropReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    BadHeader,
    UnknownSession,
    AuthFailed,
    /// 发送计数器耗尽（`u64::MAX` 永久哨兵或持久化水位守卫 fail-closed），与认证失败区分开。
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
/// 串行点。16 分片在 2–4 核量级 worker 数下已足够打散争用，分片过多只会拉长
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
/// 保留"accept 时代际不匹配即拒绝（[`DropReason::UnknownSession`]）"的既有契约，
/// 且延迟 worker 永远不会把更年轻分片的防重放状态回退。
pub type SharedReplayTable = Arc<ShardedReplayState>;

/// Replay table revision follows the newest FIB observed by any worker.
/// A delayed worker must never mutate a newer revision's replay state.
pub struct SharedReplayState {
    generation: u64,
    windows: std::collections::HashMap<SessionId, ReplayWindow>,
}

impl SharedReplayState {
    #[cfg(test)]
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

    #[cfg(test)]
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

    /// 分片版推进：只处理散列到 `shard` 的会话。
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
        self.windows
            .get_mut(sid)
            .ok_or(DropReason::UnknownSession)?
            .accept(counter)
            .map_err(|_| DropReason::Replay)
    }
}

/// 按会话分片的防重放状态表（每分片一个 `Mutex<SharedReplayState>`）。
pub struct ShardedReplayState {
    shards: [std::sync::Mutex<SharedReplayState>; REPLAY_SHARD_COUNT],
}

impl ShardedReplayState {
    pub fn new(generation: u64, fib: &FibSnapshot) -> Self {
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

    /// 从 [`FibStore`] 当前快照构建跨 worker 共享的 [`SharedReplayTable`]。
    pub fn for_store(fib_store: &FibStore) -> SharedReplayTable {
        let (gen, snap) = fib_store.load();
        Arc::new(Self::new(gen, &snap))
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

/// 单个 CPU 核绑定的数据面转发 Worker（强制共享防重放与每会话原子 Nonce）。
pub struct DataPlaneWorker {
    local_short: NodeShortId,
    fib_store: Arc<FibStore>,
    cached_gen: u64,
    cached_fib: Arc<FibSnapshot>,
    shared_replay: SharedReplayTable,
}

impl DataPlaneWorker {
    /// 生产安全构造器：始终强制绑定跨 worker 共享 [`ShardedReplayState`]，
    /// 并使用 [`FibStore`] 中每会话独立的 `AtomicU64` TX 计数器（及可选持久化水位守卫）。
    pub fn new(
        local_short: NodeShortId,
        fib_store: Arc<FibStore>,
        shared_replay: SharedReplayTable,
    ) -> Self {
        let (cached_gen, cached_fib) = fib_store.load();
        // The FIB may advance between server initialization and worker startup.
        // Align the shared replay table with this snapshot before the worker starts.
        // A newer generation already seen by another worker is never rolled back.
        shared_replay.advance(cached_gen, &cached_fib);
        Self {
            local_short,
            fib_store,
            cached_gen,
            cached_fib,
            shared_replay,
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
            self.shared_replay.advance(new_gen, &new_fib);
            self.cached_fib = new_fib;
        }
    }

    /// 辅助：用指定会话的 `tx_key` 与每会话原子 Nonce 原地封装一帧 24B 定长加密包（零堆分配）。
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
        self.refresh_fib_if_needed();
        let entry = self.cached_fib.get_session(&session_id)?;
        let counter = entry.next_tx_counter(self.fib_store.nonce_guard())?;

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

    /// 核心热路径：对 `buf[..raw_len]` 执行 **原地** 解封、跨 worker 防重放校验、FIB 查表、TTL 递减与重封转发。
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

        // 2048-bit 跨 worker 按会话分片防重放窗口检查（认证通过后再推进窗口，零热路径堆分配）。
        if let Err(reason) =
            self.shared_replay
                .accept(self.cached_gen, &hdr.session_id, hdr.counter)
        {
            return ForwardResult::Dropped(reason);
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

        // 先查出站下一跳会话，再消耗该会话专属的 AtomicU64 计数器（无路由绝不浪费 Nonce）。
        let Some(tx_entry) = self.cached_fib.next_hop_session(&hop.dst) else {
            return ForwardResult::Dropped(DropReason::NoRoute);
        };
        let Some(next_counter) = tx_entry.next_tx_counter(self.fib_store.nonce_guard()) else {
            return ForwardResult::Dropped(DropReason::TxExhausted);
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
    use crate::nonce_guard::RestartSafeNonceGuard;
    use nexus_mesh_core::types::CipherSuite;
    use std::collections::HashMap;

    #[test]
    fn per_session_tx_counters_are_isolated_and_exhaustion_is_permanent_across_workers() {
        let sid_a = SessionId(11);
        let sid_b = SessionId(22);
        let entry_a = SessionKeyEntry::new(
            sid_a,
            NodeShortId([1; 3]),
            CipherSuite::Aes256Gcm,
            &[1; 32],
            &[2; 32],
        )
        .unwrap();
        entry_a.set_tx_counter_for_test(u64::MAX - 1);
        let entry_b = SessionKeyEntry::new(
            sid_b,
            NodeShortId([2; 3]),
            CipherSuite::Aes256Gcm,
            &[3; 32],
            &[4; 32],
        )
        .unwrap();

        let fib = Arc::new(FibStore::new(FibSnapshot::new(
            HashMap::from([(sid_a, entry_a), (sid_b, entry_b)]),
            HashMap::new(),
        )));
        let replay = ShardedReplayState::for_store(&fib);
        let mut w1 =
            DataPlaneWorker::new(NodeShortId([9; 3]), Arc::clone(&fib), Arc::clone(&replay));
        let mut w2 = DataPlaneWorker::new(NodeShortId([9; 3]), Arc::clone(&fib), replay);

        let mut buf = [0u8; 256];
        // Session A emits u64::MAX - 1 once, then permanently exhausts across ALL workers.
        let len = w1
            .seal_in_place(&mut buf, sid_a, FrameType::DataL3, None, 16)
            .unwrap();
        assert_eq!(
            FrameHeader::decode(&buf[..HEADER_LEN]).unwrap().counter,
            u64::MAX - 1
        );
        assert_eq!(len, HEADER_LEN + 16 + TAG_LEN);
        for _ in 0..4 {
            assert!(w2
                .seal_in_place(&mut buf, sid_a, FrameType::DataL3, None, 16)
                .is_none());
            assert!(w1
                .seal_in_place(&mut buf, sid_a, FrameType::DataL3, None, 16)
                .is_none());
        }

        // Session B is completely unaffected and starts cleanly at 1, 2 across workers!
        assert!(w1
            .seal_in_place(&mut buf, sid_b, FrameType::DataL3, None, 16)
            .is_some());
        assert_eq!(FrameHeader::decode(&buf[..HEADER_LEN]).unwrap().counter, 1);
        assert!(w2
            .seal_in_place(&mut buf, sid_b, FrameType::DataL3, None, 16)
            .is_some());
        assert_eq!(FrameHeader::decode(&buf[..HEADER_LEN]).unwrap().counter, 2);
    }

    #[test]
    fn worker_start_aligns_shared_replay_after_fib_publish() {
        let fib = Arc::new(FibStore::new(FibSnapshot::default()));
        let shared = ShardedReplayState::for_store(&fib);
        let sid = SessionId(7);
        let entry = SessionKeyEntry::new(
            sid,
            NodeShortId([1; 3]),
            CipherSuite::Aes256Gcm,
            &[1; 32],
            &[2; 32],
        )
        .unwrap();
        // Reproduce a publication between the server snapshot and worker construction.
        let next = fib.publish(FibSnapshot::new(
            HashMap::from([(sid, entry)]),
            HashMap::new(),
        ));
        let a = DataPlaneWorker::new(NodeShortId([1; 3]), Arc::clone(&fib), Arc::clone(&shared));
        assert_eq!(a.cached_gen, next);
        assert_eq!(shared.accept(next, &sid, 9), Ok(()));
        // Another worker joining the same revision must preserve that accepted counter.
        let b = DataPlaneWorker::new(NodeShortId([1; 3]), fib, Arc::clone(&shared));
        assert_eq!(b.cached_gen, next);
        assert_eq!(shared.accept(next, &sid, 9), Err(DropReason::Replay));
    }

    #[test]
    fn delayed_fib_refresh_cannot_reset_newer_replay_window() {
        let sid = SessionId(7);
        let entry = SessionKeyEntry::new(
            sid,
            NodeShortId([1; 3]),
            CipherSuite::Aes256Gcm,
            &[1; 32],
            &[2; 32],
        )
        .unwrap();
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
        let sid = SessionId(0xDEAD_BEEF);
        let a = shard_index(&sid);
        assert_eq!(shard_index(&sid), a);
        assert!(a < REPLAY_SHARD_COUNT);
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
        for i in 0..4u64 {
            let sid = SessionId(100 + i);
            assert_eq!(sharded.accept(next, &sid, 42), Ok(()));
            assert_eq!(sharded.accept(next, &sid, 42), Err(DropReason::Replay));
            assert_eq!(sharded.accept(next, &sid, 43), Ok(()));
        }
        assert_eq!(
            sharded.accept(next, &SessionId(7), 1),
            Err(DropReason::UnknownSession)
        );
        assert_eq!(
            sharded.accept(next + 1, &SessionId(100), 44),
            Err(DropReason::UnknownSession)
        );
        sharded.advance(next + 1, &fib_snap);
        assert_eq!(sharded.accept(next + 1, &SessionId(100), 44), Ok(()));
        assert_eq!(
            sharded.accept(next, &SessionId(100), 45),
            Err(DropReason::UnknownSession)
        );
    }

    #[test]
    fn delayed_sharded_refresh_cannot_rollback_newer_generation() {
        let sid = SessionId(7);
        let entry = SessionKeyEntry::new(
            sid,
            NodeShortId([1; 3]),
            CipherSuite::Aes256Gcm,
            &[1; 32],
            &[2; 32],
        )
        .unwrap();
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
    fn concurrent_workers_produce_unique_adjacent_per_session_tx_counters() {
        const THREADS: usize = 8;
        const PER_THREAD: u64 = 200;
        let sid = SessionId(555);
        let entry = SessionKeyEntry::new(
            sid,
            NodeShortId([1; 3]),
            CipherSuite::Aes256Gcm,
            &[1; 32],
            &[2; 32],
        )
        .unwrap();
        let fib = Arc::new(FibStore::new(FibSnapshot::new(
            HashMap::from([(sid, entry)]),
            HashMap::new(),
        )));
        let replay = ShardedReplayState::for_store(&fib);
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let fib = Arc::clone(&fib);
                let replay = Arc::clone(&replay);
                std::thread::spawn(move || {
                    let mut w = DataPlaneWorker::new(NodeShortId([1; 3]), fib, replay);
                    let mut buf = [0u8; 128];
                    (0..PER_THREAD)
                        .map(|_| {
                            w.seal_in_place(&mut buf, sid, FrameType::DataL3, None, 16)
                                .unwrap();
                            FrameHeader::decode(&buf[..HEADER_LEN]).unwrap().counter
                        })
                        .collect::<Vec<u64>>()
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
        assert_eq!(all, expected, "per-session counters must be unique 1..=N");
        let (_, snap) = fib.load();
        assert_eq!(snap.get_session(&sid).unwrap().tx_counter_peek(), total + 1);
    }

    #[test]
    fn concurrent_accept_same_counter_exactly_one_wins() {
        let sid = SessionId(999);
        let entry = SessionKeyEntry::new(
            sid,
            NodeShortId([1; 3]),
            CipherSuite::Aes256Gcm,
            &[1; 32],
            &[2; 32],
        )
        .unwrap();
        let snap = FibSnapshot::new(HashMap::from([(sid, entry)]), HashMap::new());
        let sharded = Arc::new(ShardedReplayState::new(1, &snap));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let sharded = Arc::clone(&sharded);
                std::thread::spawn(move || sharded.accept(1, &sid, 7).is_ok())
            })
            .collect();
        let wins = handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count();
        assert_eq!(wins, 1, "exactly one thread must win the replay race");
        assert_eq!(sharded.accept(1, &sid, 7), Err(DropReason::Replay));
    }

    #[test]
    fn restart_safe_worker_never_reuses_nonce_with_same_static_keys() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("worker_nonce.state");
        let sid = SessionId(404);
        let key = [0xABu8; 32];

        let emit_with_restart = |count: usize| -> Vec<u64> {
            let guard = Arc::new(RestartSafeNonceGuard::open_with_stride(&state_path, 32).unwrap());
            let entry =
                SessionKeyEntry::new(sid, NodeShortId([2; 3]), CipherSuite::Aes256Gcm, &key, &key)
                    .unwrap();
            let fib = Arc::new(FibStore::with_nonce_guard(
                FibSnapshot::new(HashMap::from([(sid, entry)]), HashMap::new()),
                guard,
            )
            .unwrap());
            let replay = ShardedReplayState::for_store(&fib);
            let mut w = DataPlaneWorker::new(NodeShortId([1; 3]), fib, replay);
            let mut buf = [0u8; 128];
            (0..count)
                .map(|_| {
                    w.seal_in_place(&mut buf, sid, FrameType::DataL3, None, 16)
                        .unwrap();
                    FrameHeader::decode(&buf[..HEADER_LEN]).unwrap().counter
                })
                .collect()
        };

        let run1 = emit_with_restart(10);
        let run2 = emit_with_restart(10);
        let run3 = emit_with_restart(10);
        assert!(run2[0] > *run1.last().unwrap());
        assert!(run3[0] > *run2.last().unwrap());
    }
}
