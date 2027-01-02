//! Phase 3 M3.1 / Track A4 服务端数据面行为与安全回归测试（R411 / F411-1, F411-2）。
// covers: R411 F411-1, F411-2

use std::collections::HashMap;
use std::sync::Arc;

use nexus_dataplane::fib::{FibSnapshot, FibStore, SessionKeyEntry};
use nexus_dataplane::slab::{SlabPool, DEFAULT_SLOT_BYTES};
use nexus_dataplane::worker::{DataPlaneWorker, DropReason, ForwardResult, ShardedReplayState};
use nexus_mesh_core::frame::{FrameType, HopHeader, HEADER_LEN};
use nexus_mesh_core::types::{CipherSuite, NodeShortId, SessionId};

fn build_test_store(cipher: CipherSuite) -> Arc<FibStore> {
    let k_ab = [0x11u8; 32];
    let k_ba = [0x22u8; 32];
    let k_bc = [0x33u8; 32];
    let k_cb = [0x44u8; 32];

    let sid_in = SessionId(100);
    let sid_out = SessionId(200);
    let short_a = NodeShortId([0xaa, 0x00, 0x01]);
    let short_c = NodeShortId([0xcc, 0x00, 0x03]);

    let mut sessions = HashMap::new();
    sessions.insert(
        sid_in,
        SessionKeyEntry::new(sid_in, short_a, cipher, &k_ab, &k_ba).unwrap(),
    );
    sessions.insert(
        sid_out,
        SessionKeyEntry::new(sid_out, short_c, cipher, &k_cb, &k_bc).unwrap(),
    );
    let mut routes = HashMap::new();
    routes.insert(short_c, sid_out);
    Arc::new(FibStore::new(FibSnapshot::new(sessions, routes)))
}

#[test]
fn f411_1_fib_hot_reload_multihop_forward_and_security_drops() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<FibStore>();

    let store = build_test_store(CipherSuite::Aes256Gcm);
    let short_b = NodeShortId([0xbb, 0x00, 0x02]);
    let short_c = NodeShortId([0xcc, 0x00, 0x03]);
    let sid_in = SessionId(100);
    let sid_out = SessionId(200);

    let mut sender_a = {
        let mut sessions = HashMap::new();
        sessions.insert(
            sid_in,
            SessionKeyEntry::new(
                sid_in,
                short_b,
                CipherSuite::Aes256Gcm,
                &[0x22u8; 32],
                &[0x11u8; 32],
            )
            .unwrap(),
        );
        let fib = Arc::new(FibStore::new(FibSnapshot::new(sessions, HashMap::new())));
        let replay = ShardedReplayState::for_store(&fib);
        DataPlaneWorker::new(NodeShortId([0xaa, 0x00, 0x01]), fib, replay)
    };
    let replay_b = ShardedReplayState::for_store(&store);
    let mut worker_b = DataPlaneWorker::new(short_b, Arc::clone(&store), replay_b);
    let mut pool = SlabPool::new(8, DEFAULT_SLOT_BYTES);
    let slot = pool.acquire().unwrap();
    assert_eq!(pool.available(), 7);

    let payload = b"hello-zero-alloc-dataplane";
    let buf = pool.slot_mut(slot);
    buf[HEADER_LEN..HEADER_LEN + payload.len()].copy_from_slice(payload);
    let wire_len = sender_a
        .seal_in_place(
            buf,
            sid_in,
            FrameType::DataL3,
            Some(HopHeader {
                ttl: 4,
                dst: short_c,
            }),
            payload.len(),
        )
        .unwrap();

    // 1. 合法包原地解密 + TTL 递减 + 查 FIB + 原地重封发出
    let saved = buf[..wire_len].to_vec();
    match worker_b.process_in_place(buf, wire_len) {
        ForwardResult::Forwarded {
            next_session,
            frame_len,
        } => {
            assert_eq!(next_session, sid_out);
            assert_eq!(frame_len, wire_len);
        }
        other => panic!("expected Forwarded, got {other:?}"),
    }

    // 2. 重放包必须被拒绝
    buf[..wire_len].copy_from_slice(&saved);
    assert_eq!(
        worker_b.process_in_place(buf, wire_len),
        ForwardResult::Dropped(DropReason::Replay)
    );

    // 3. 篡改密文必须被 AEAD 拒绝
    buf[..wire_len].copy_from_slice(&saved);
    buf[HEADER_LEN + 1] ^= 0xff;
    assert_eq!(
        worker_b.process_in_place(buf, wire_len),
        ForwardResult::Dropped(DropReason::AuthFailed)
    );

    // 4. 控制面发布新 FIB（移除目的路由）后，worker 无锁刷新并立即丢弃无路由包
    store.publish(FibSnapshot::default());
    let fresh_len = sender_a
        .seal_in_place(
            buf,
            sid_in,
            FrameType::DataL3,
            Some(HopHeader {
                ttl: 4,
                dst: short_c,
            }),
            payload.len(),
        )
        .unwrap();
    assert_eq!(
        worker_b.process_in_place(buf, fresh_len),
        ForwardResult::Dropped(DropReason::UnknownSession)
    );

    pool.release(slot);
    assert_eq!(pool.available(), 8);
}

#[test]
fn f411_2_slab_pool_reuse_and_ttl_expiry() {
    let store = build_test_store(CipherSuite::ChaCha20Poly1305);
    let short_b = NodeShortId([0xbb, 0x00, 0x02]);
    let short_c = NodeShortId([0xcc, 0x00, 0x03]);
    let sid_in = SessionId(100);

    let mut sender_a = {
        let mut sessions = HashMap::new();
        sessions.insert(
            sid_in,
            SessionKeyEntry::new(
                sid_in,
                short_b,
                CipherSuite::ChaCha20Poly1305,
                &[0x22u8; 32],
                &[0x11u8; 32],
            )
            .unwrap(),
        );
        let fib = Arc::new(FibStore::new(FibSnapshot::new(sessions, HashMap::new())));
        let replay = ShardedReplayState::for_store(&fib);
        DataPlaneWorker::new(NodeShortId([0xaa, 0x00, 0x01]), fib, replay)
    };
    let replay_b = ShardedReplayState::for_store(&store);
    let mut worker_b = DataPlaneWorker::new(short_b, store, replay_b);
    let mut pool = SlabPool::new(2, DEFAULT_SLOT_BYTES);
    let slot = pool.acquire().unwrap();
    let buf = pool.slot_mut(slot);
    let len = sender_a
        .seal_in_place(
            buf,
            sid_in,
            FrameType::DataL3,
            Some(HopHeader {
                ttl: 1,
                dst: short_c,
            }),
            64,
        )
        .unwrap();
    assert_eq!(
        worker_b.process_in_place(buf, len),
        ForwardResult::Dropped(DropReason::TtlExpired)
    );
    pool.release(slot);
    assert_eq!(pool.available(), 2);
}
