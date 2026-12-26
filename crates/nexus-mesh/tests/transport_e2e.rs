//! Nexus Mesh v2 多传输引擎真实回环 Socket 端到端测试（R401–R405）。
// covers: R401 F401-1, F401-3
// covers: R402 F402-1
// covers: R403 F403-3
// covers: R405 F405-2

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use ed25519_dalek::SigningKey;
use nexus_mesh::engine::{LinkHandle, MultiHopForwarder, MultiTransportPeer};
use nexus_mesh::quic::{bind_quic_endpoint, QuicDatagramLink};
use nexus_mesh::relay::{
    decode_relay_packet, encode_forward, encode_register, encode_signed_register_now, RelayPacket,
    RelayServer,
};
use nexus_mesh::tcp_tls::{
    accept_tcp_tls, connect_tcp_tls, read_length_prefixed, write_length_prefixed,
};
use nexus_mesh::tls::{generate_ephemeral_cert, make_server_config, ALPN_HTTP11, ALPN_TLS};
use nexus_mesh::udp::{bind_udp_socket, UdpLink};
use nexus_mesh::wss::{accept_wss_upgrade, connect_wss, read_ws_binary, write_ws_binary};
use nexus_mesh_core::frame::{FrameType, HopHeader};
use nexus_mesh_core::noise::{
    initiate_handshake, respond_handshake, HandshakePolicy, MembershipProof, MeshSession,
    StaticKeypair,
};
use nexus_mesh_core::ospf::{LinkStateAdvertisement, LinkStateDb, NeighborLink};
use nexus_mesh_core::types::{
    HardwareCaps, LinkId, NetworkId, NodeId, NodeRole, SessionId, TransportKind,
};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

fn make_session_pair(seed_a: u8, seed_b: u8) -> (NodeId, NodeId, MeshSession, MeshSession) {
    let root_seed = [0x10u8; 32];
    let root_pub = SigningKey::from_bytes(&root_seed)
        .verifying_key()
        .to_bytes();
    let policy = HandshakePolicy {
        network_id: NetworkId([0xab; 32]),
        root_pub,
        min_epoch: 1,
    };
    let kp_a = StaticKeypair::from_ed25519_seed([seed_a; 32]);
    let kp_b = StaticKeypair::from_ed25519_seed([seed_b; 32]);
    let proof_a = MembershipProof::issue(
        &root_seed,
        policy.network_id,
        kp_a.node_id(),
        kp_a.x25519_public(),
        1,
        u64::MAX,
    );
    let proof_b = MembershipProof::issue(
        &root_seed,
        policy.network_id,
        kp_b.node_id(),
        kp_b.x25519_public(),
        1,
        u64::MAX,
    );
    let caps = HardwareCaps {
        aes_hw: true,
        allow_plaintext_intra_vpc: false,
    };
    let (init_st, init_msg) = initiate_handshake(
        policy,
        &kp_a,
        proof_a,
        caps,
        SessionId(seed_a as u64 + 100),
        kp_b.x25519_public(),
        [seed_a.wrapping_add(1); 32],
    )
    .unwrap();
    let (sess_b, resp_msg) = respond_handshake(
        policy,
        &kp_b,
        proof_b,
        caps,
        SessionId(seed_b as u64 + 200),
        &init_msg,
        [seed_b.wrapping_add(1); 32],
        1000,
    )
    .unwrap();
    let sess_a = init_st.finish(&resp_msg, 1000).unwrap();
    (kp_a.node_id(), kp_b.node_id(), sess_a, sess_b)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f401_3_all_four_transports_encrypted_e2e() {
    let (_, _, mut sess_a, mut sess_b) = make_session_pair(0x21, 0x22);

    // 1. Raw UDP
    let sock_a = Arc::new(bind_udp_socket("127.0.0.1:0".parse().unwrap(), false).unwrap());
    let sock_b = Arc::new(bind_udp_socket("127.0.0.1:0".parse().unwrap(), false).unwrap());
    let link_ab = UdpLink::new(Arc::clone(&sock_a), sock_b.local_addr().unwrap());
    let pkt_udp = sess_a
        .seal_packet(FrameType::DataL3, 0, None, b"via-raw-udp")
        .unwrap();
    link_ab.send_frame(&pkt_udp).await.unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = sock_b.recv_from(&mut buf).await.unwrap();
    assert_eq!(sess_b.open_packet(&buf[..n]).unwrap().1, b"via-raw-udp");

    // 2. QUIC RFC 9221 Datagram（零队头阻塞）
    let ep_srv = bind_quic_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
    let ep_cli = bind_quic_endpoint("127.0.0.1:0".parse().unwrap()).unwrap();
    let srv_addr = ep_srv.local_addr().unwrap();
    let accept_task = tokio::spawn(async move { QuicDatagramLink::accept(&ep_srv).await.unwrap() });
    let cli_link = QuicDatagramLink::connect(&ep_cli, srv_addr).await.unwrap();
    let srv_link = accept_task.await.unwrap();
    let pkt_quic = sess_a
        .seal_packet(FrameType::DataL3, 0, None, b"via-quic-datagram")
        .unwrap();
    cli_link.send_datagram(pkt_quic).unwrap();
    let got_quic = srv_link.recv_datagram().await.unwrap();
    assert_eq!(
        sess_b.open_packet(&got_quic).unwrap().1,
        b"via-quic-datagram"
    );
    cli_link.close();
    srv_link.close();

    // 3. TCP + TLS 1.3 (ALPN nexus-mesh-v2/tls)
    let (certs, key) = generate_ephemeral_cert(&["localhost"]).unwrap();
    let tls_cfg = make_server_config(certs, key, vec![ALPN_TLS.to_vec()]).unwrap();
    let tcp_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = tcp_ln.local_addr().unwrap();
    let srv_tls_task = tokio::spawn(async move {
        let (tcp, _) = tcp_ln.accept().await.unwrap();
        let mut s = accept_tcp_tls(tcp, tls_cfg).await.unwrap();
        read_length_prefixed(&mut s).await.unwrap()
    });
    let mut cli_tls = connect_tcp_tls(tcp_addr, "localhost").await.unwrap();
    let pkt_tls = sess_a
        .seal_packet(FrameType::DataL4, 0, None, b"via-tcp-tls")
        .unwrap();
    write_length_prefixed(&mut cli_tls, &pkt_tls).await.unwrap();
    let got_tls = srv_tls_task.await.unwrap();
    assert_eq!(sess_b.open_packet(&got_tls).unwrap().1, b"via-tcp-tls");

    // 4. WSS (443 伪装：TLS 1.3 ALPN http/1.1 + RFC 6455 Binary Frame)
    let (certs2, key2) = generate_ephemeral_cert(&["localhost"]).unwrap();
    let wss_cfg = make_server_config(certs2, key2, vec![ALPN_HTTP11.to_vec()]).unwrap();
    let wss_ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wss_addr = wss_ln.local_addr().unwrap();
    let srv_wss_task = tokio::spawn(async move {
        let (tcp, _) = wss_ln.accept().await.unwrap();
        let mut s = accept_tcp_tls(tcp, wss_cfg).await.unwrap();
        let path = accept_wss_upgrade(&mut s).await.unwrap();
        assert_eq!(path, "/mesh-v2");
        read_ws_binary(&mut s).await.unwrap()
    });
    let mut cli_wss = connect_wss(wss_addr, "localhost", "/mesh-v2")
        .await
        .unwrap();
    let pkt_wss = sess_a
        .seal_packet(FrameType::DataL3, 0, None, b"via-wss-443")
        .unwrap();
    write_ws_binary(&mut cli_wss, &pkt_wss, true).await.unwrap();
    let got_wss = srv_wss_task.await.unwrap();
    assert_eq!(sess_b.open_packet(&got_wss).unwrap().1, b"via-wss-443");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f402_1_live_failover_udp_to_wss_under_300ms_zero_drop() {
    let (_, _, sess_a, sess_b) = make_session_pair(0x31, 0x32);
    let peer_a = Arc::new(MultiTransportPeer::new(sess_a));
    let peer_b = Arc::new(MultiTransportPeer::new(sess_b));

    let (udp_tx, mut udp_rx) = mpsc::channel::<Vec<u8>>(16);
    let (wss_tx, mut wss_rx) = mpsc::channel::<Vec<u8>>(16);
    let link_udp = LinkId(1);
    let link_wss = LinkId(2);

    peer_a
        .attach_link(
            LinkHandle::new(link_udp, TransportKind::RawUdp, false, udp_tx),
            15.0,
            true,
        )
        .await;
    peer_a
        .attach_link(
            LinkHandle::new(link_wss, TransportKind::Wss443, false, wss_tx),
            40.0,
            true,
        )
        .await;

    // B 侧同样登记两条已验证链路
    let (dummy_tx1, _r1) = mpsc::channel(4);
    let (dummy_tx2, _r2) = mpsc::channel(4);
    peer_b
        .attach_link(
            LinkHandle::new(link_udp, TransportKind::RawUdp, false, dummy_tx1),
            15.0,
            true,
        )
        .await;
    peer_b
        .attach_link(
            LinkHandle::new(link_wss, TransportKind::Wss443, false, dummy_tx2),
            40.0,
            true,
        )
        .await;

    // 初始走 Raw UDP
    let used1 = peer_a
        .send_encrypted(FrameType::DataL3, 0, None, b"msg-1-on-udp")
        .await
        .unwrap();
    assert_eq!(used1, link_udp);
    let raw1 = udp_rx.recv().await.unwrap();
    assert_eq!(
        peer_b.recv_encrypted(link_udp, &raw1).await.unwrap().1,
        b"msg-1-on-udp"
    );

    // 模拟 UDP 链路突发断开（例如运营商封 UDP / Wi-Fi 掉线）
    let t0 = Instant::now();
    drop(udp_rx);
    let used2 = peer_a
        .send_encrypted(FrameType::DataL3, 0, None, b"msg-2-failover-wss")
        .await
        .unwrap();
    let elapsed_ms = t0.elapsed().as_millis();
    assert_eq!(used2, link_wss);
    assert!(
        elapsed_ms < 300,
        "failover took {elapsed_ms}ms (must be < 300ms)"
    );

    let raw2 = wss_rx.recv().await.unwrap();
    assert_eq!(
        peer_b.recv_encrypted(link_wss, &raw2).await.unwrap().1,
        b"msg-2-failover-wss"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f403_3_single_port_443_mux_relay_cross_protocol_blind_e2e() {
    let bind: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let relay = RelayServer::start(bind).await.unwrap();
    assert_eq!(relay.udp_addr().port(), relay.tcp_addr().port());

    let (node_a, node_b, mut sess_a, mut sess_b) = make_session_pair(0x41, 0x42);
    let seed_a = [0x41u8; 32];
    let seed_b = [0x42u8; 32];
    let seed_c = [0x43u8; 32];

    // 节点 A 经 WSS（443 伪装）用 Ed25519 签名接入中继
    let mut cli_a_wss = connect_wss(relay.tcp_addr(), "nexus.relay", "/mesh-v2")
        .await
        .unwrap();
    write_ws_binary(&mut cli_a_wss, &encode_signed_register_now(&seed_a), true)
        .await
        .unwrap();
    let ack_a = read_ws_binary(&mut cli_a_wss).await.unwrap();
    assert_eq!(
        decode_relay_packet(&ack_a),
        Some(RelayPacket::RegisteredAck)
    );

    // 节点 B 经 Raw UDP 用 Ed25519 签名接入同一个中继端口
    let sock_b = bind_udp_socket("127.0.0.1:0".parse().unwrap(), false).unwrap();
    sock_b
        .send_to(&encode_signed_register_now(&seed_b), relay.udp_addr())
        .await
        .unwrap();
    let mut buf = [0u8; 4096];
    let (n, _) = sock_b.recv_from(&mut buf).await.unwrap();
    assert_eq!(
        decode_relay_packet(&buf[..n]),
        Some(RelayPacket::RegisteredAck)
    );

    // 负向验证：攻击者尝试用无签名 OP_REGISTER 抢注 node_b 必须被拒绝
    let attacker_sock = bind_udp_socket("127.0.0.1:0".parse().unwrap(), false).unwrap();
    attacker_sock
        .send_to(&encode_register(node_b), relay.udp_addr())
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(
            std::time::Duration::from_millis(80),
            attacker_sock.recv_from(&mut buf)
        )
        .await
        .is_err(),
        "unsigned Register must be rejected"
    );

    // A(WSS) -> Relay(443 mux) -> B(UDP) 端到端加密消息互通（且未被攻击者劫持）
    let e2e_a2b = sess_a
        .seal_packet(FrameType::DataL3, 0, None, b"wss-to-udp-via-relay")
        .unwrap();
    write_ws_binary(&mut cli_a_wss, &encode_forward(node_b, &e2e_a2b), true)
        .await
        .unwrap();
    let (n, _) = sock_b.recv_from(&mut buf).await.unwrap();
    let (_, pt_b) = sess_b.open_packet(&buf[..n]).unwrap();
    assert_eq!(pt_b, b"wss-to-udp-via-relay");

    // B(UDP) -> Relay(443 mux) -> A(WSS) 反向回传
    let e2e_b2a = sess_b
        .seal_packet(FrameType::DataL3, 0, None, b"udp-to-wss-via-relay")
        .unwrap();
    sock_b
        .send_to(&encode_forward(node_a, &e2e_b2a), relay.udp_addr())
        .await
        .unwrap();
    let got_a = read_ws_binary(&mut cli_a_wss).await.unwrap();
    let (_, pt_a) = sess_a.open_packet(&got_a).unwrap();
    assert_eq!(pt_a, b"udp-to-wss-via-relay");

    // 节点 C 经 TCP+TLS (ALPN nexus-mesh-v2/tls) 同端口签名接入并给 A 发加密帧
    let (_node_c, _, mut sess_c, mut sess_a_for_c) = make_session_pair(0x43, 0x41);
    let mut cli_c_tls = connect_tcp_tls(relay.tcp_addr(), "nexus.relay")
        .await
        .unwrap();
    write_length_prefixed(&mut cli_c_tls, &encode_signed_register_now(&seed_c))
        .await
        .unwrap();
    let ack_c = read_length_prefixed(&mut cli_c_tls).await.unwrap();
    assert_eq!(
        decode_relay_packet(&ack_c),
        Some(RelayPacket::RegisteredAck)
    );

    let e2e_c2a = sess_c
        .seal_packet(FrameType::DataL4, 0, None, b"tls-to-wss-same-port")
        .unwrap();
    write_length_prefixed(&mut cli_c_tls, &encode_forward(node_a, &e2e_c2a))
        .await
        .unwrap();
    let got_a_from_c = read_ws_binary(&mut cli_a_wss).await.unwrap();
    let (_, pt_ac) = sess_a_for_c.open_packet(&got_a_from_c).unwrap();
    assert_eq!(pt_ac, b"tls-to-wss-same-port");

    // 负向验证：A 建立新 WSS 连接重注册后断开旧连接，新连接仍必须保持可达（owner_id 校验）。
    let mut cli_a_wss_new = connect_wss(relay.tcp_addr(), "nexus.relay", "/mesh-v2")
        .await
        .unwrap();
    write_ws_binary(
        &mut cli_a_wss_new,
        &encode_signed_register_now(&seed_a),
        true,
    )
    .await
    .unwrap();
    let ack_new = read_ws_binary(&mut cli_a_wss_new).await.unwrap();
    assert_eq!(
        decode_relay_packet(&ack_new),
        Some(RelayPacket::RegisteredAck)
    );
    drop(cli_a_wss);
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let e2e_b2a_new = sess_b
        .seal_packet(FrameType::DataL3, 0, None, b"after-old-disconnect")
        .unwrap();
    sock_b
        .send_to(&encode_forward(node_a, &e2e_b2a_new), relay.udp_addr())
        .await
        .unwrap();
    let got_a_new = read_ws_binary(&mut cli_a_wss_new).await.unwrap();
    let (_, pt_a_new) = sess_a.open_packet(&got_a_new).unwrap();
    assert_eq!(pt_a_new, b"after-old-disconnect");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f405_2_multihop_ospf_forwarding_and_ttl_loop_guard() {
    let (id_a, id_b, sess_ab_a, sess_ab_b) = make_session_pair(0x51, 0x52);
    let (_, id_c, sess_bc_b, sess_bc_c) = make_session_pair(0x52, 0x53);

    // 构造 B 的 OSPF 路由表：B↔A、B↔C
    let mut lsdb_b = LinkStateDb::new(id_b, [id_a, id_b, id_c]);
    lsdb_b.apply_lsa(LinkStateAdvertisement {
        origin: id_b,
        seq: 1,
        role: NodeRole::Router,
        public_backbone: true,
        neighbors: vec![
            NeighborLink {
                peer: id_a,
                rtt_ms: 10.0,
                loss_rate: 0.0,
                metered: false,
                up: true,
            },
            NeighborLink {
                peer: id_c,
                rtt_ms: 12.0,
                loss_rate: 0.0,
                metered: false,
                up: true,
            },
        ],
        proxy_subnets: vec![],
    });
    let rt_b = lsdb_b.compute_routing_table();

    let peer_ab_a = Arc::new(MultiTransportPeer::new(sess_ab_a));
    let peer_ab_b = Arc::new(MultiTransportPeer::new(sess_ab_b));
    let peer_bc_b = Arc::new(MultiTransportPeer::new(sess_bc_b));
    let peer_bc_c = Arc::new(MultiTransportPeer::new(sess_bc_c));

    let (tx_ab, mut rx_ab) = mpsc::channel(8);
    let (tx_bc, mut rx_bc) = mpsc::channel(8);
    let (dummy1, _d1) = mpsc::channel(4);
    let (dummy2, _d2) = mpsc::channel(4);

    peer_ab_a
        .attach_link(
            LinkHandle::new(LinkId(1), TransportKind::RawUdp, false, tx_ab),
            10.0,
            true,
        )
        .await;
    peer_ab_b
        .attach_link(
            LinkHandle::new(LinkId(1), TransportKind::RawUdp, false, dummy1),
            10.0,
            true,
        )
        .await;
    peer_bc_b
        .attach_link(
            LinkHandle::new(LinkId(2), TransportKind::RawUdp, false, tx_bc),
            12.0,
            true,
        )
        .await;
    peer_bc_c
        .attach_link(
            LinkHandle::new(LinkId(2), TransportKind::RawUdp, false, dummy2),
            12.0,
            true,
        )
        .await;

    let mut fwd_b = MultiHopForwarder::new(id_b, rt_b);
    fwd_b.register_peer(id_c, Arc::clone(&peer_bc_b));
    fwd_b.register_destination(id_c);

    // A 发往 C 的多跳帧（经 B 中转）
    peer_ab_a
        .send_encrypted(
            FrameType::DataL3,
            0,
            Some(HopHeader {
                ttl: 4,
                dst: id_c.short_id(),
            }),
            b"multihop-a-b-c",
        )
        .await
        .unwrap();
    let pkt_at_b = rx_ab.recv().await.unwrap();
    let (hdr_at_b, pt_at_b) = peer_ab_b
        .recv_encrypted(LinkId(1), &pkt_at_b)
        .await
        .unwrap();
    // B 转发给 C，返回 None
    assert!(fwd_b
        .handle_or_forward(hdr_at_b, pt_at_b)
        .await
        .unwrap()
        .is_none());

    let pkt_at_c = rx_bc.recv().await.unwrap();
    let (hdr_at_c, pt_at_c) = peer_bc_c
        .recv_encrypted(LinkId(2), &pkt_at_c)
        .await
        .unwrap();
    assert_eq!(hdr_at_c.hop.unwrap().ttl, 3);
    assert_eq!(pt_at_c, b"multihop-a-b-c");

    // TTL=1 的帧在 B 处被环路保护拒绝
    let mut expired_hdr = hdr_at_b;
    expired_hdr.hop = Some(HopHeader {
        ttl: 1,
        dst: id_c.short_id(),
    });
    assert!(fwd_b
        .handle_or_forward(expired_hdr, b"loop".to_vec())
        .await
        .is_err());
}

#[tokio::test]
async fn f401_3_configurable_relay_wss_sni_and_path_with_injection_guard() {
    // 1. 拒绝 CRLF/空白符/非法路径注入
    assert!(nexus_mesh::wss::validate_wss_sni("bad.host\r\nX-Injected: 1").is_err());
    assert!(nexus_mesh::wss::validate_wss_sni("").is_err());
    assert!(nexus_mesh::wss::validate_wss_sni("host/path").is_err());
    assert!(nexus_mesh::wss::validate_wss_path("no-leading-slash").is_err());
    assert!(nexus_mesh::wss::validate_wss_path("/bad path").is_err());
    assert!(nexus_mesh::wss::validate_wss_path("/bad\r\n").is_err());
    assert!(
        RelayServer::start_with_sni("127.0.0.1:0".parse().unwrap(), &[])
            .await
            .is_err()
    );

    // 2. 启动自定义 SNI 的 443 复用中继，使用自定义 SNI 与自定义 Upgrade 路径建连并盲转密文
    let custom_sni = "cdn.edge-relay.example";
    let custom_path = "/ws/edge-v2";
    let relay = RelayServer::start_with_sni("127.0.0.1:0".parse().unwrap(), &[custom_sni])
        .await
        .unwrap();

    let (node_a, node_b, mut sess_a, mut sess_b) = make_session_pair(0x51, 0x52);
    let seed_a = [0x51u8; 32];
    let seed_b = [0x52u8; 32];

    let mut cli_a = connect_wss(relay.tcp_addr(), custom_sni, custom_path)
        .await
        .unwrap();
    write_ws_binary(&mut cli_a, &encode_signed_register_now(&seed_a), true)
        .await
        .unwrap();
    let ack_a = read_ws_binary(&mut cli_a).await.unwrap();
    assert_eq!(
        decode_relay_packet(&ack_a),
        Some(RelayPacket::RegisteredAck)
    );

    let mut cli_b = connect_wss(relay.tcp_addr(), custom_sni, custom_path)
        .await
        .unwrap();
    write_ws_binary(&mut cli_b, &encode_signed_register_now(&seed_b), true)
        .await
        .unwrap();
    let ack_b = read_ws_binary(&mut cli_b).await.unwrap();
    assert_eq!(
        decode_relay_packet(&ack_b),
        Some(RelayPacket::RegisteredAck)
    );

    let sealed = sess_a
        .seal_packet(FrameType::DataL3, 0, None, b"custom-sni-wss-ok")
        .unwrap();
    write_ws_binary(&mut cli_a, &encode_forward(node_b, &sealed), true)
        .await
        .unwrap();
    let got_b = read_ws_binary(&mut cli_b).await.unwrap();
    let (_, pt_b) = sess_b.open_packet(&got_b).unwrap();
    assert_eq!(pt_b, b"custom-sni-wss-ok");

    let back = sess_b
        .seal_packet(FrameType::DataL3, 0, None, b"custom-sni-reply")
        .unwrap();
    write_ws_binary(&mut cli_b, &encode_forward(node_a, &back), true)
        .await
        .unwrap();
    let got_a = read_ws_binary(&mut cli_a).await.unwrap();
    let (_, pt_a) = sess_a.open_packet(&got_a).unwrap();
    assert_eq!(pt_a, b"custom-sni-reply");
}
