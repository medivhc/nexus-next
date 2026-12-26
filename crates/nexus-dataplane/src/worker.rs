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
pub type SharedReplayTable =
    Arc<std::sync::Mutex<std::collections::HashMap<SessionId, ReplayWindow>>>;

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
        w.shared_tx_counter = Some(shared_tx_counter);
        w.shared_replay = Some(shared_replay);
        w
    }

    #[inline]
    fn next_tx_counter(&mut self) -> Option<u64> {
        if let Some(ref shared) = self.shared_tx_counter {
            let c = shared.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            (c != 0 && c != u64::MAX).then_some(c)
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
                if let Ok(mut map) = shared.lock() {
                    for &sid in new_fib.session_ids() {
                        map.entry(sid).or_default();
                    }
                    map.retain(|sid, _| new_fib.get_session(sid).is_some());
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
            let Ok(mut map) = shared.lock() else {
                return ForwardResult::Dropped(DropReason::AuthFailed);
            };
            let Some(replay) = map.get_mut(&hdr.session_id) else {
                return ForwardResult::Dropped(DropReason::UnknownSession);
            };
            if replay.accept(hdr.counter).is_err() {
                return ForwardResult::Dropped(DropReason::Replay);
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
            return ForwardResult::Dropped(DropReason::AuthFailed);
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
