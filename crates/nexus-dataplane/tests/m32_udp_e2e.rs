// covers: R411 F411-1, F411-2
// covers: R412 F412-2

use std::collections::HashMap;
use std::net::UdpSocket;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nexus_dataplane::fib::{FibSnapshot, FibStore, SessionKeyEntry};
use nexus_dataplane::udp_server::DataPlaneUdpServer;
use nexus_dataplane::worker::{DataPlaneWorker, DropReason, ForwardResult};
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
    let mut worker = DataPlaneWorker::new(local, fib);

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
    // 发送 20 个加密不可靠 UDP 数据报，验证无队头阻塞全部透传重封至 receiver 且 nonce 严格唯一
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
    // Every replay must be accounted for, with no extra forwarded datagram.
    assert_eventual_stats(&server, 20, 10);
    server.shutdown();
}

#[test]
fn f412_2_batch_mmsg_forwards_128_burst_and_reports_offload_caps() {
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
        DataPlaneUdpServer::bind("127.0.0.1:0".parse().unwrap(), relay_id, fib, 4, 64).unwrap();
    let caps = server.offload_caps();
    assert_eq!(caps.batch_mmsg, cfg!(target_os = "linux"));
    assert!(!caps.reuseport_enabled);
    // GSO 发送卸载未实现：无论内核探测结果如何，enabled 必须诚实上报 false。
    assert!(!caps.udp_gso_send_enabled);
    let server_addr = server.local_addr();

    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    const BURST: u64 = 128;
    for seq in 1..=BURST {
        let payload = format!("burst-{seq:04}");
        let pkt = seal_frame(&key_in, sid_in, seq, dst_id, 6, payload.as_bytes());
        sender.send_to(&pkt, server_addr).unwrap();
    }

    let out_key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &key_out).unwrap());
    let mut seen_nonces = std::collections::HashSet::new();
    let mut seen_payloads = std::collections::HashSet::new();
    let mut buf = [0u8; 2048];
    for _ in 0..BURST {
        let (n, _) = receiver.recv_from(&mut buf).unwrap();
        let hdr = FrameHeader::decode(&buf[..HEADER_LEN]).unwrap();
        assert_eq!(hdr.session_id, sid_out);
        assert_eq!(hdr.hop.unwrap().ttl, 5);
        assert!(seen_nonces.insert(hdr.counter), "duplicate nonce");
        let (h, rest) = buf[..n].split_at_mut(HEADER_LEN);
        let plain = out_key
            .open_in_place(make_nonce(hdr.counter), Aad::from(&h[..]), rest)
            .unwrap();
        assert!(seen_payloads.insert(String::from_utf8(plain.to_vec()).unwrap()));
    }
    assert_eq!(seen_nonces.len(), BURST as usize);
    assert_eq!(
        seen_payloads,
        (1..=BURST)
            .map(|seq| format!("burst-{seq:04}"))
            .collect::<std::collections::HashSet<_>>()
    );
    assert_eventual_stats(&server, BURST, 0);
    server.shutdown();
}
