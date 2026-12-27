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

/// 跨 worker 共享的按会话防重放窗口表（仅在 `try_clone()` 共享同一 UDP socket 时使用）。
pub type SharedReplayTable = Arc<std::sync::Mutex<SharedReplayState>>;

/// Replay table revision follows the newest FIB observed by any worker.
/// A delayed worker must never mutate a newer revision's replay state.
pub struct SharedReplayState {
    generation: u64,
    windows: std::collections::HashMap<SessionId, ReplayWindow>,
}

impl SharedReplayState {
    pub(crate) fn new(generation: u64, fib: &FibSnapshot) -> Self {
        Self {
            generation,
            windows: fib.session_ids().map(|&sid| (sid, ReplayWindow::new())).collect(),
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

    fn accept(&mut self, generation: u64, sid: &SessionId, counter: u64) -> Result<(), DropReason> {
        if generation != self.generation {
            return Err(DropReason::UnknownSession);
        }
        self.windows.get_mut(sid).ok_or(DropReason::UnknownSession)?
            .accept(counter).map_err(|_| DropReason::Replay)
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
        if let Ok(mut state) = shared_replay.lock() {
            state.advance(w.cached_gen, &w.cached_fib);
        }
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
                if let Ok(mut state) = shared.lock() {
                    state.advance(new_gen, &new_fib);
                }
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

        // 2048-bit 按会话隔离防重放窗口检查（认证通过后再推进窗口，零热路径堆分配）
        if let Some(ref shared) = self.shared_replay {
            let Ok(mut state) = shared.lock() else {
                return ForwardResult::Dropped(DropReason::AuthFailed);
            };
            if let Err(reason) = state.accept(self.cached_gen, &hdr.session_id, hdr.counter) {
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
    use std::{collections::HashMap, sync::{Mutex, atomic::{AtomicU64, Ordering}}};

    #[test]
    fn shared_counter_exhaustion_is_permanent_across_workers() {
        let fib = Arc::new(FibStore::new(FibSnapshot::default()));
        let counter = Arc::new(AtomicU64::new(u64::MAX - 1));
        let replay = Arc::new(Mutex::new(SharedReplayState::new(1, &FibSnapshot::default())));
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
        let shared = Arc::new(Mutex::new(SharedReplayState::new(gen, &initial)));
        let counter = Arc::new(AtomicU64::new(1));
        let sid = SessionId(7);
        let entry = SessionKeyEntry::new(sid, NodeShortId([1; 3]), CipherSuite::Aes256Gcm, &[1; 32], &[2; 32]).unwrap();
        // Reproduce a publication between the server snapshot and worker construction.
        let next = fib.publish(FibSnapshot::new(HashMap::from([(sid, entry)]), HashMap::new()));
        let a = DataPlaneWorker::with_shared_state(NodeShortId([1; 3]), fib.clone(), counter.clone(), shared.clone());
        assert_eq!(a.cached_gen, next);
        assert_eq!(shared.lock().unwrap().accept(next, &sid, 9), Ok(()));
        // Another worker joining the same revision must preserve that accepted counter.
        let b = DataPlaneWorker::with_shared_state(NodeShortId([1; 3]), fib, counter, shared.clone());
        assert_eq!(b.cached_gen, next);
        assert_eq!(shared.lock().unwrap().accept(next, &sid, 9), Err(DropReason::Replay));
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
}
