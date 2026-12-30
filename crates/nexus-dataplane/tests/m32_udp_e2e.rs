// covers: R411 F411-1, F411-2
// covers: R412 F412-1, F412-2

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nexus_dataplane::fib::{FibSnapshot, FibStore, SessionKeyEntry};
use nexus_dataplane::udp_server::{
    DataPlaneConfig, DataPlaneServerHandle, DataPlaneUdpServer, ExternalDatagramAction,
    ExternalDatagramHandler, EXTERNAL_INLINE_REPLY_MAX,
};
use nexus_dataplane::worker::{DataPlaneWorker, DropReason, ForwardResult, ShardedReplayState};
use nexus_mesh_core::frame::{
    FrameHeader, FrameType, HopHeader, FLAG_ENCRYPTED, FLAG_HAS_HOP_HEADER, HEADER_LEN, TAG_LEN,
};
use nexus_mesh_core::types::{CipherSuite, NodeShortId, SessionId};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};

// A UDP receiver may observe a sent datagram before the sending worker
// publishes its post-send statistics. Wait for that publication, not for
// another packet/retransmission; all packet and nonce assertions remain exact.
fn assert_eventual_stats(server: &DataPlaneUdpServer, forwarded: u64, dropped: u64) {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let stats = server.stats();
        assert!(
            stats.forwarded <= forwarded,
            "unexpected forwarding: {stats:?}"
        );
        assert!(stats.dropped <= dropped, "unexpected drops: {stats:?}");
        if stats.forwarded == forwarded && stats.dropped == dropped {
            assert_eq!(stats.local_delivered, 0);
            return;
        }
        assert!(
            Instant::now() < deadline,
            "statistics did not converge: {stats:?}"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn make_nonce(counter: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&counter.to_be_bytes());
    Nonce::assume_unique_for_key(n)
}

fn seal_frame(
    key: &[u8; 32],
    sid: SessionId,
    counter: u64,
    dst: NodeShortId,
    ttl: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut buf = vec![0u8; HEADER_LEN + payload.len() + TAG_LEN];
    let hdr = FrameHeader {
        frame_type: FrameType::DataL3,
        flags: FLAG_ENCRYPTED | FLAG_HAS_HOP_HEADER,
        payload_len: payload.len() as u16,
        session_id: sid,
        counter,
        hop: Some(HopHeader { ttl, dst }),
    };
    let hdr_arr: &mut [u8; HEADER_LEN] = (&mut buf[..HEADER_LEN]).try_into().unwrap();
    hdr.encode(hdr_arr);
    buf[HEADER_LEN..HEADER_LEN + payload.len()].copy_from_slice(payload);
    let k = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).unwrap());
    let (h, rest) = buf.split_at_mut(HEADER_LEN);
    let tag = k
        .seal_in_place_separate_tag(
            make_nonce(counter),
            Aad::from(&h[..]),
            &mut rest[..payload.len()],
        )
        .unwrap();
    rest[payload.len()..payload.len() + TAG_LEN].copy_from_slice(tag.as_ref());
    buf
}

#[test]
fn f411_per_session_replay_window_isolation() {
    let key_a = [0x11u8; 32];
    let key_b = [0x22u8; 32];
    let sid_a = SessionId(1);
    let sid_b = SessionId(2);
    let local = NodeShortId([0, 0, 10]);
    let node_a = NodeShortId([0, 0, 1]);
    let node_b = NodeShortId([0, 0, 2]);

    let mut sessions = HashMap::new();
    sessions.insert(
        sid_a,
        SessionKeyEntry::new(sid_a, node_a, CipherSuite::Aes256Gcm, &key_a, &key_a).unwrap(),
    );
    sessions.insert(
        sid_b,
        SessionKeyEntry::new(sid_b, node_b, CipherSuite::Aes256Gcm, &key_b, &key_b).unwrap(),
    );
    let fib = Arc::new(FibStore::new(FibSnapshot::new(sessions, HashMap::new())));
    let replay = ShardedReplayState::for_store(&fib);
    let mut worker = DataPlaneWorker::new(local, fib, replay);

    // Session A counter=1 -> LocalDeliver
    let mut f1 = seal_frame(&key_a, sid_a, 1, local, 8, b"from-a");
    let n1 = f1.len();
    assert_eq!(
        worker.process_in_place(&mut f1, n1),
        ForwardResult::LocalDeliver { payload_len: 6 }
    );

    // Session B counter=1 (same counter, DIFFERENT session) -> MUST ALSO succeed!
    let mut f2 = seal_frame(&key_b, sid_b, 1, local, 8, b"from-b");
    let n2 = f2.len();
    assert_eq!(
        worker.process_in_place(&mut f2, n2),
        ForwardResult::LocalDeliver { payload_len: 6 }
    );

    // Replay of Session A counter=1 -> MUST be dropped!
    let mut f3 = seal_frame(&key_a, sid_a, 1, local, 8, b"replay");
    let n3 = f3.len();
    assert_eq!(
        worker.process_in_place(&mut f3, n3),
        ForwardResult::Dropped(DropReason::Replay)
    );
}

#[test]
fn f412_2_udp_server_forwards_unreliable_encrypted_datagrams() {
    let key_in = [0x33u8; 32];
    let key_out = [0x44u8; 32];
    let sid_in = SessionId(100);
    let sid_out = SessionId(200);
    let relay_id = NodeShortId([0, 0, 5]);
    let src_id = NodeShortId([0, 0, 1]);
    let dst_id = NodeShortId([0, 0, 2]);

    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let recv_addr = receiver.local_addr().unwrap();

    let mut sessions = HashMap::new();
    sessions.insert(
        sid_in,
        SessionKeyEntry::new(sid_in, src_id, CipherSuite::Aes256Gcm, &key_in, &key_in).unwrap(),
    );
    sessions.insert(
        sid_out,
        SessionKeyEntry::new(sid_out, dst_id, CipherSuite::Aes256Gcm, &key_out, &key_out).unwrap(),
    );
    let mut routes = HashMap::new();
    routes.insert(dst_id, sid_out);
    let mut peer_addrs = HashMap::new();
    peer_addrs.insert(sid_out, recv_addr);

    let fib = Arc::new(FibStore::new(
        FibSnapshot::new(sessions, routes).with_peer_addrs(peer_addrs),
    ));
    let server =
        DataPlaneUdpServer::bind("127.0.0.1:0".parse().unwrap(), relay_id, fib, 4, 16).unwrap();
    let server_addr = server.local_addr();

    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut first_pkt = Vec::new();
    for seq in 1..=20u64 {
        let payload = format!("pkt-{seq}");
        let pkt = seal_frame(&key_in, sid_in, seq, dst_id, 4, payload.as_bytes());
        if seq == 1 {
            first_pkt = pkt.clone();
        }
        sender.send_to(&pkt, server_addr).unwrap();
    }

    let out_key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key_out).unwrap());
    let mut seen_nonces = std::collections::HashSet::new();
    let mut seen_payloads = std::collections::HashSet::new();
    let mut buf = [0u8; 2048];
    for _ in 0..20 {
        let (n, _) = receiver.recv_from(&mut buf).unwrap();
        let hdr = FrameHeader::decode(&buf[..HEADER_LEN]).unwrap();
        assert_eq!(hdr.session_id, sid_out);
        assert_eq!(hdr.hop.unwrap().ttl, 3);
        assert!(
            seen_nonces.insert(hdr.counter),
            "AEAD nonce reused across workers: {}",
            hdr.counter
        );
        let (h, rest) = buf[..n].split_at_mut(HEADER_LEN);
        let plain = out_key
            .open_in_place(make_nonce(hdr.counter), Aad::from(&h[..]), rest)
            .unwrap();
        assert!(seen_payloads.insert(String::from_utf8(plain.to_vec()).unwrap()));
    }
    assert_eq!(seen_nonces.len(), 20);
    assert_eq!(
        seen_payloads,
        (1..=20)
            .map(|seq| format!("pkt-{seq}"))
            .collect::<std::collections::HashSet<_>>()
    );
    assert_eventual_stats(&server, 20, 0);

    // 负向验证：跨 4 个 worker 重放同一帧 10 次，必须全部被防重放窗口拦截
    for _ in 0..10 {
        sender.send_to(&first_pkt, server_addr).unwrap();
    }
    assert_eventual_stats(&server, 20, 10);
    server.shutdown();
}

#[test]
fn f412_1_gso_gro_reuseport_forwards_128_uniform_and_mixed_bursts_with_restart_safe_nonces() {
    let dir = tempfile::tempdir().unwrap();
    let nonce_path = dir.path().join("dp_e2e_nonce.state");

    let key_in = [0x55u8; 32];
    let key_out = [0x66u8; 32];
    let sid_in = SessionId(300);
    let sid_out = SessionId(400);
    let relay_id = NodeShortId([0, 0, 9]);
    let src_id = NodeShortId([0, 0, 3]);
    let dst_id = NodeShortId([0, 0, 4]);

    let receiver = UdpSocket::bind("127.0.0.1:0").unwrap();
    receiver
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let recv_addr = receiver.local_addr().unwrap();

    let build_fib = || {
        let mut sessions = HashMap::new();
        sessions.insert(
            sid_in,
            SessionKeyEntry::new(sid_in, src_id, CipherSuite::Aes256Gcm, &key_in, &key_in).unwrap(),
        );
        sessions.insert(
            sid_out,
            SessionKeyEntry::new(sid_out, dst_id, CipherSuite::Aes256Gcm, &key_out, &key_out)
                .unwrap(),
        );
        let mut routes = HashMap::new();
        routes.insert(dst_id, sid_out);
        let mut peer_addrs = HashMap::new();
        peer_addrs.insert(sid_out, recv_addr);
        Arc::new(FibStore::new(
            FibSnapshot::new(sessions, routes).with_peer_addrs(peer_addrs),
        ))
    };

    let mut cfg = DataPlaneConfig::loopback("127.0.0.1:0".parse().unwrap(), relay_id);
    cfg.workers = 2;
    cfg.slab_slots = 64;
    cfg.reuseport = true;
    cfg.enable_gso = true;
    cfg.enable_gro = true;
    cfg.nonce_state_file = Some(nonce_path.clone());

    let mut handle = DataPlaneServerHandle::start(cfg.clone(), build_fib()).unwrap();
    let caps = handle.offload_caps();
    assert_eq!(caps.batch_mmsg, cfg!(target_os = "linux"));
    if cfg!(target_os = "linux") {
        assert!(caps.reuseport_enabled);
        if caps.udp_gso_supported {
            assert!(caps.udp_gso_send_enabled);
        }
        if caps.udp_gro_supported {
            assert!(caps.udp_gro_recv_enabled);
        }
    }
    let server_addr = handle.local_addr();

    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    const BURST: u64 = 128;
    // Uniform-size burst (triggers Linux UDP_SEGMENT GSO coalescing) + mixed tail/larger sizes.
    for seq in 1..=BURST {
        let payload = if seq <= 120 {
            format!("uniform-{seq:04}-payload-padding-0123456789")
        } else if seq <= 124 {
            format!("short-{seq:04}")
        } else {
            format!("larger-{seq:04}-extra-padding-abcdefghijklmnopqrstuvwxyz-0123456789")
        };
        let pkt = seal_frame(&key_in, sid_in, seq, dst_id, 6, payload.as_bytes());
        sender.send_to(&pkt, server_addr).unwrap();
    }

    let out_key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key_out).unwrap());
    let mut run1_nonces = std::collections::HashSet::new();
    let mut run1_max_nonce = 0u64;
    let mut seen_payloads = std::collections::HashSet::new();
    let mut buf = [0u8; 4096];
    for _ in 0..BURST {
        let (n, _) = receiver.recv_from(&mut buf).unwrap();
        let hdr = FrameHeader::decode(&buf[..HEADER_LEN]).unwrap();
        assert_eq!(hdr.session_id, sid_out);
        assert_eq!(hdr.hop.unwrap().ttl, 5);
        assert!(run1_nonces.insert(hdr.counter), "duplicate nonce");
        run1_max_nonce = run1_max_nonce.max(hdr.counter);
        let (h, rest) = buf[..n].split_at_mut(HEADER_LEN);
        let plain = out_key
            .open_in_place(make_nonce(hdr.counter), Aad::from(&h[..]), rest)
            .unwrap();
        assert!(seen_payloads.insert(String::from_utf8(plain.to_vec()).unwrap()));
    }
    assert_eq!(run1_nonces.len(), BURST as usize);
    assert_eq!(seen_payloads.len(), BURST as usize);
    handle.shutdown();

    // Stopping workers does not revoke the counter reservation capability from
    // outstanding references. Reject a second owner without changing durable state.
    let state_after_run1 = std::fs::read(&nonce_path).unwrap();
    let guard = handle.nonce_guard().expect("persistent nonce guard");
    assert_eq!(
        DataPlaneServerHandle::start(cfg.clone(), build_fib())
            .err()
            .map(|err| err.kind()),
        Some(std::io::ErrorKind::WouldBlock)
    );
    assert_eq!(std::fs::read(&nonce_path).unwrap(), state_after_run1);
    drop(handle);
    assert_eq!(
        DataPlaneServerHandle::start(cfg.clone(), build_fib())
            .err()
            .map(|err| err.kind()),
        Some(std::io::ErrorKind::WouldBlock)
    );
    assert_eq!(std::fs::read(&nonce_path).unwrap(), state_after_run1);
    drop(guard);

    // Restart with the EXACT SAME static keys and nonce_state_file -> nonces MUST strictly exceed Run 1!
    let mut handle2 = DataPlaneServerHandle::start(cfg, build_fib()).unwrap();
    assert!(handle2.nonce_floor() > run1_max_nonce);
    let server2_addr = handle2.local_addr();
    let pkt_after = seal_frame(&key_in, sid_in, 1, dst_id, 6, b"after-restart");
    sender.send_to(&pkt_after, server2_addr).unwrap();
    let (n, _) = receiver.recv_from(&mut buf).unwrap();
    let hdr = FrameHeader::decode(&buf[..HEADER_LEN]).unwrap();
    assert!(
        hdr.counter >= handle2.nonce_floor() && hdr.counter > run1_max_nonce,
        "restart nonce {} did not advance past run1 max {}",
        hdr.counter,
        run1_max_nonce
    );
    let (h, rest) = buf[..n].split_at_mut(HEADER_LEN);
    let plain = out_key
        .open_in_place(make_nonce(hdr.counter), Aad::from(&h[..]), rest)
        .unwrap();
    assert_eq!(plain, b"after-restart");
    handle2.shutdown();
}

struct TestExternalHandler {
    forward_dst: SocketAddr,
}

impl ExternalDatagramHandler for TestExternalHandler {
    fn handle_datagram(&self, src: SocketAddr, frame: &[u8]) -> ExternalDatagramAction {
        if frame.starts_with(b"PING") {
            let mut reply = [0u8; EXTERNAL_INLINE_REPLY_MAX];
            reply[..4].copy_from_slice(b"PONG");
            return ExternalDatagramAction::ReplyInline {
                dst: src,
                buf: reply,
                len: 4,
            };
        }
        if frame.starts_with(b"FWD:") {
            return ExternalDatagramAction::ForwardSlice {
                dst: self.forward_dst,
                offset: 4,
                len: frame.len() - 4,
            };
        }
        if frame.starts_with(b"DROP") {
            return ExternalDatagramAction::Drop;
        }
        ExternalDatagramAction::PassToSessionWorker
    }
}

#[test]
fn f412_1_server_handle_external_handler_supports_reply_forward_drop_and_session_demux() {
    let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
    sink.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let sink_addr = sink.local_addr().unwrap();

    let key = [0x77u8; 32];
    let sid = SessionId(707);
    let local = NodeShortId([7, 7, 7]);
    let mut sessions = HashMap::new();
    sessions.insert(
        sid,
        SessionKeyEntry::new(
            sid,
            NodeShortId([1, 1, 1]),
            CipherSuite::Aes256Gcm,
            &key,
            &key,
        )
        .unwrap(),
    );
    let fib = Arc::new(FibStore::new(FibSnapshot::new(sessions, HashMap::new())));

    let mut cfg = DataPlaneConfig::loopback("127.0.0.1:0".parse().unwrap(), local);
    cfg.workers = 2;
    cfg.reuseport = true;
    cfg.enable_gso = true;
    cfg.enable_gro = true;

    let mut handle = DataPlaneServerHandle::start_with_external_handler(
        cfg,
        fib,
        Arc::new(TestExternalHandler {
            forward_dst: sink_addr,
        }),
    )
    .unwrap();
    let srv_addr = handle.local_addr();

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    // 1. ReplyInline
    client.send_to(b"PING", srv_addr).unwrap();
    let mut buf = [0u8; 128];
    let (n, from) = client.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"PONG");
    assert_eq!(from, srv_addr);

    // 2. ForwardSlice
    client
        .send_to(b"FWD:hello-external-slice", srv_addr)
        .unwrap();
    let (n2, from2) = sink.recv_from(&mut buf).unwrap();
    assert_eq!(&buf[..n2], b"hello-external-slice");
    assert_eq!(from2, srv_addr);

    // 3. Drop
    client.send_to(b"DROP-me", srv_addr).unwrap();

    // 4. PassToSessionWorker (encrypted FrameHeader demux on the same port!)
    let enc = seal_frame(&key, sid, 1, local, 4, b"session-payload");
    client.send_to(&enc, srv_addr).unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline
        && (handle.stats().local_delivered < 1 || handle.stats().dropped < 1)
    {
        std::thread::sleep(Duration::from_millis(5));
    }
    let st = handle.stats();
    assert_eq!(st.local_delivered, 1);
    assert!(st.dropped >= 1);
    assert!(st.forwarded >= 2);
    handle.shutdown();
}
