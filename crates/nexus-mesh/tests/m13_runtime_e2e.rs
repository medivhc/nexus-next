//! Phase 1 M1.3 运行时端到端测试：真实 RFC 5389 STUN/打洞、按跳 RS-FEC 线上恢复、
//! 零信任 OSPF LSA 收敛与真 L3 IPv4/IPv6 + 子网代理 ACL（R403–R405）。
// covers: R403 F403-1, F403-2
// covers: R404 F404-1, F404-2
// covers: R405 F405-1, F405-2, F405-3

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use nexus_mesh::control::OspfControlPlane;
use nexus_mesh::engine::{LinkHandle, MultiTransportPeer};
use nexus_mesh::fec_wire::{FecWireReceiver, FecWireSender};
use nexus_mesh::l3::{build_ipv4_packet, build_ipv6_packet, L3Dispatch, L3Router};
use nexus_mesh::stun::{execute_punch_plan, probe_nat_over_udp, PunchOutcome, StunServer};
use nexus_mesh::udp::bind_udp_socket;
use nexus_mesh_core::frame::FrameType;
use nexus_mesh_core::ipam::VirtualIpv4;
use nexus_mesh_core::nat::{plan_hole_punch, NatType, PunchBudget};
use nexus_mesh_core::noise::{
    initiate_handshake, respond_handshake, HandshakePolicy, MembershipProof, MeshSession,
    StaticKeypair,
};
use nexus_mesh_core::ospf::{Ipv4Cidr, NeighborLink, SubnetAnnouncement};
use nexus_mesh_core::types::{
    HardwareCaps, LinkId, NetworkId, NodeId, NodeRole, PowerProfile, SessionId, TransportKind,
};
use tokio::sync::mpsc;

fn session_pair(seed_a: u8, seed_b: u8) -> (NodeId, NodeId, MeshSession, MeshSession) {
    let root_seed = [0x12u8; 32];
    let root_pub = SigningKey::from_bytes(&root_seed)
        .verifying_key()
        .to_bytes();
    let policy = HandshakePolicy {
        network_id: NetworkId([0xcd; 32]),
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
        SessionId(seed_a as u64 + 1000),
        kp_b.x25519_public(),
        [seed_a.wrapping_add(3); 32],
    )
    .unwrap();
    let (sess_b, resp_msg) = respond_handshake(
        policy,
        &kp_b,
        proof_b,
        caps,
        SessionId(seed_b as u64 + 2000),
        &init_msg,
        [seed_b.wrapping_add(3); 32],
        1000,
    )
    .unwrap();
    let sess_a = init_st.finish(&resp_msg, 1000).unwrap();
    (kp_a.node_id(), kp_b.node_id(), sess_a, sess_b)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f403_real_stun_probe_and_simultaneous_udp_hole_punch() {
    // 1. 3 台真实 RFC 5389 STUN 服务端模拟对称 NAT (+2 端口步长)
    let s1 = StunServer::start("127.0.0.1:0".parse().unwrap(), Some(50000))
        .await
        .unwrap();
    let s2 = StunServer::start("127.0.0.1:0".parse().unwrap(), Some(50002))
        .await
        .unwrap();
    let s3 = StunServer::start("127.0.0.1:0".parse().unwrap(), Some(50004))
        .await
        .unwrap();

    let probe_sock = bind_udp_socket("127.0.0.1:0".parse().unwrap(), false).unwrap();
    let (nat_sym, obs) = probe_nat_over_udp(
        &probe_sock,
        &[s1.local_addr(), s2.local_addr(), s3.local_addr()],
        None,
        Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert_eq!(obs.len(), 3);
    assert_eq!(
        nat_sym,
        NatType::Symmetric {
            port_stride: Some(2)
        }
    );

    // 2. UltraSaveLeaf 空闲时零发包推迟打洞（F403-2）
    let mobile_budget = PunchBudget::for_power_profile(PowerProfile::UltraSaveLeaf);
    let defer_plan = plan_hole_punch(
        nat_sym,
        NatType::PortRestrictedCone,
        51000,
        mobile_budget,
        false,
        false,
        None,
        100_000,
        7,
    );
    let out_defer = execute_punch_plan(
        &probe_sock,
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        &defer_plan,
        0x9999,
        Duration::from_millis(200),
    )
    .await
    .unwrap();
    assert_eq!(out_defer, PunchOutcome::DeferredForPower);

    // 3. 真实双向并发 UDP 打洞成功建立直连
    let sock_a = Arc::new(bind_udp_socket("127.0.0.1:0".parse().unwrap(), false).unwrap());
    let sock_b = Arc::new(bind_udp_socket("127.0.0.1:0".parse().unwrap(), false).unwrap());
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();

    let plan_a = plan_hole_punch(
        NatType::PortRestrictedCone,
        NatType::PortRestrictedCone,
        addr_b.port(),
        PunchBudget::for_power_profile(PowerProfile::AlwaysOnMesh),
        true,
        false,
        None,
        100_000,
        11,
    );
    let plan_b = plan_hole_punch(
        NatType::PortRestrictedCone,
        NatType::PortRestrictedCone,
        addr_a.port(),
        PunchBudget::for_power_profile(PowerProfile::AlwaysOnMesh),
        true,
        false,
        None,
        100_000,
        12,
    );

    let sa = Arc::clone(&sock_a);
    let sb = Arc::clone(&sock_b);
    let (res_a, res_b) = tokio::join!(
        execute_punch_plan(
            &sa,
            addr_b.ip(),
            &plan_a,
            0xabcd_1234,
            Duration::from_secs(1)
        ),
        execute_punch_plan(
            &sb,
            addr_a.ip(),
            &plan_b,
            0xabcd_1234,
            Duration::from_secs(1)
        ),
    );
    assert_eq!(res_a.unwrap(), PunchOutcome::UdpEstablished(addr_b));
    assert_eq!(res_b.unwrap(), PunchOutcome::UdpEstablished(addr_a));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f404_live_wire_rs_fec_recovers_heavy_loss_and_auto_disables() {
    let (_, _, mut sess_a, mut sess_b) = session_pair(0x61, 0x62);
    let mut sender = FecWireSender::new();
    let mut receiver = FecWireReceiver::new();

    // 15% 丢包触发 k=10, m=4 自适应 RS-FEC
    let cfg = sender.update_loss(0.15, 1_000);
    assert!(cfg.enabled && cfg.data_shards == 10 && cfg.parity_shards == 4);

    let originals: Vec<Vec<u8>> = (0..10usize)
        .map(|i| format!("packet-{i:02}-{}", "payload".repeat(i + 5)).into_bytes())
        .collect();

    let mut wire_packets = Vec::new();
    for msg in &originals {
        for shard in sender.push_packet(msg) {
            let sealed = sess_a
                .seal_packet(FrameType::FecShard, 0, None, &shard)
                .unwrap();
            wire_packets.push(sealed);
        }
    }
    assert_eq!(wire_packets.len(), 14); // 10 数据片 + 4 校验片

    // 在网络上恶意丢弃 4 个原始数据片（索引 0, 2, 5, 9）！
    let mut delivered = Vec::new();
    for (idx, sealed) in wire_packets.into_iter().enumerate() {
        if [0, 2, 5, 9].contains(&idx) {
            continue;
        }
        let (hdr, shard_raw) = sess_b.open_packet(&sealed).unwrap();
        assert_eq!(hdr.frame_type, FrameType::FecShard);
        delivered.extend(receiver.on_wire_shard(&shard_raw));
    }

    // 全部 10 个变长原始报文 100% 无损恢复！
    delivered.sort();
    let mut expected = originals.clone();
    expected.sort();
    assert_eq!(delivered, expected);

    // 丢包恢复 0% 持续 10s 后自动关闭 FEC（F404-2）
    assert!(sender.update_loss(0.0, 2_000).enabled);
    assert!(!sender.update_loss(0.0, 12_000).enabled);
    assert!(sender.push_packet(b"clean-link").is_empty());
}

#[test]
fn f404_tier_change_no_block_id_collision_and_partial_flush() {
    let mut sender = FecWireSender::new();
    let mut receiver = FecWireReceiver::new();

    // 1. 5% 丢包开启 k=12, m=2，只发 2 个包后立即升档至 10% (k=12, m=3)
    sender.update_loss(0.05, 1_000);
    for s in sender.push_packet(b"before-switch-1") {
        let _ = receiver.on_wire_shard(&s);
    }
    for s in sender.push_packet(b"before-switch-2") {
        let _ = receiver.on_wire_shard(&s);
    }
    sender.update_loss(0.10, 1_200);

    // 升档后的新包绝不能复用旧 block_id 而被接收端静默丢弃！
    let mut delivered = Vec::new();
    for i in 0..3u8 {
        let msg = vec![0x42 + i; 128];
        for s in sender.push_packet(&msg) {
            if i == 1 {
                // 故意丢掉第 2 个数据片，依赖 partial flush 的校验片恢复
                continue;
            }
            delivered.extend(receiver.on_wire_shard(&s));
        }
    }
    let flushed = sender.flush_partial();
    assert_eq!(flushed.len(), 3); // k=12, m=3
    for s in flushed {
        delivered.extend(receiver.on_wire_shard(&s));
    }
    assert_eq!(delivered.len(), 3);
    assert!(delivered.contains(&vec![0x42; 128]));
    assert!(delivered.contains(&vec![0x43; 128]));
    assert!(delivered.contains(&vec![0x44; 128]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f405_live_ospf_control_convergence_l3_ipv4_ipv6_and_subnet_acl() {
    let net_id = NetworkId([0xcd; 32]);
    let (id_a, id_b, s_ab_a, s_ab_b) = session_pair(0x71, 0x72);
    let (_, id_c, s_bc_b, s_bc_c) = session_pair(0x72, 0x73);
    let (_, id_d, s_cd_c, s_cd_d) = session_pair(0x73, 0x74);
    let (_, id_leaf, s_al_a, s_al_l) = session_pair(0x71, 0x75);

    let members = vec![id_a, id_b, id_c, id_d, id_leaf];
    let cp_a = Arc::new(
        OspfControlPlane::new(id_a, NodeRole::Router, false, net_id, members.clone())
            .unwrap()
            .with_signing_seed([0x71; 32]),
    );
    let cp_b = Arc::new(
        OspfControlPlane::new(id_b, NodeRole::Router, true, net_id, members.clone())
            .unwrap()
            .with_signing_seed([0x72; 32]),
    );
    let cp_c = Arc::new(
        OspfControlPlane::new(id_c, NodeRole::Router, true, net_id, members.clone())
            .unwrap()
            .with_signing_seed([0x73; 32]),
    );
    let cp_d = Arc::new(
        OspfControlPlane::new(id_d, NodeRole::Router, false, net_id, members.clone())
            .unwrap()
            .with_signing_seed([0x74; 32]),
    );
    let cp_leaf = Arc::new(
        OspfControlPlane::new(id_leaf, NodeRole::Leaf, false, net_id, members)
            .unwrap()
            .with_signing_seed([0x75; 32]),
    );

    for (cp, name, id) in [(&cp_a, "node-a", id_a), (&cp_a, "node-d", id_d)] {
        cp.register_device_name(id, name.to_string()).await;
    }

    // 搭设 4 条加密链路通道（A↔B, B↔C, C↔D, A↔Leaf）
    let wire_link = |s1: MeshSession, s2: MeshSession| {
        let p1 = Arc::new(MultiTransportPeer::new(s1));
        let p2 = Arc::new(MultiTransportPeer::new(s2));
        let (tx12, rx12) = mpsc::channel::<Vec<u8>>(32);
        let (tx21, rx21) = mpsc::channel::<Vec<u8>>(32);
        (p1, p2, tx12, rx12, tx21, rx21)
    };

    let (p_ab_a, p_ab_b, tx_ab, mut rx_ab, tx_ba, rx_ba) = wire_link(s_ab_a, s_ab_b);
    let (p_bc_b, p_bc_c, tx_bc, rx_bc, tx_cb, rx_cb) = wire_link(s_bc_b, s_bc_c);
    let (p_cd_c, p_cd_d, tx_cd, rx_cd, tx_dc, rx_dc) = wire_link(s_cd_c, s_cd_d);
    let (p_al_a, p_al_l, tx_al, rx_al, tx_la, rx_la) = wire_link(s_al_a, s_al_l);

    let lid = LinkId(1);
    p_ab_a
        .attach_link(
            LinkHandle::new(lid, TransportKind::RawUdp, false, tx_ab),
            10.0,
            true,
        )
        .await;
    p_ab_b
        .attach_link(
            LinkHandle::new(lid, TransportKind::RawUdp, false, tx_ba),
            10.0,
            true,
        )
        .await;
    p_bc_b
        .attach_link(
            LinkHandle::new(lid, TransportKind::RawUdp, false, tx_bc),
            15.0,
            true,
        )
        .await;
    p_bc_c
        .attach_link(
            LinkHandle::new(lid, TransportKind::RawUdp, false, tx_cb),
            15.0,
            true,
        )
        .await;
    p_cd_c
        .attach_link(
            LinkHandle::new(lid, TransportKind::RawUdp, false, tx_cd),
            12.0,
            true,
        )
        .await;
    p_cd_d
        .attach_link(
            LinkHandle::new(lid, TransportKind::RawUdp, false, tx_dc),
            12.0,
            true,
        )
        .await;
    p_al_a
        .attach_link(
            LinkHandle::new(lid, TransportKind::RawUdp, false, tx_al),
            2.0,
            true,
        )
        .await;
    p_al_l
        .attach_link(
            LinkHandle::new(lid, TransportKind::RawUdp, false, tx_la),
            2.0,
            true,
        )
        .await;

    cp_a.register_peer_transport(id_b, Arc::clone(&p_ab_a))
        .await;
    cp_a.register_peer_transport(id_leaf, Arc::clone(&p_al_a))
        .await;
    cp_b.register_peer_transport(id_a, Arc::clone(&p_ab_b))
        .await;
    cp_b.register_peer_transport(id_c, Arc::clone(&p_bc_b))
        .await;
    cp_c.register_peer_transport(id_b, Arc::clone(&p_bc_c))
        .await;
    cp_c.register_peer_transport(id_d, Arc::clone(&p_cd_c))
        .await;
    cp_d.register_peer_transport(id_c, Arc::clone(&p_cd_d))
        .await;
    cp_leaf
        .register_peer_transport(id_a, Arc::clone(&p_al_l))
        .await;

    // 启动控制面 LSA 收发泵（仅抽 Control 帧）
    let spawn_ctrl = |cp: Arc<OspfControlPlane>,
                      peer: Arc<MultiTransportPeer>,
                      from_id: NodeId,
                      mut rx: mpsc::Receiver<Vec<u8>>| {
        tokio::spawn(async move {
            while let Some(pkt) = rx.recv().await {
                if let Ok((hdr, pt)) = peer.recv_encrypted(lid, &pkt).await {
                    if hdr.frame_type == FrameType::Control {
                        let _ = cp.on_control_payload(from_id, &pt).await;
                    }
                }
            }
        })
    };

    let t_ba = spawn_ctrl(Arc::clone(&cp_a), Arc::clone(&p_ab_a), id_b, rx_ba);
    let t_la = spawn_ctrl(Arc::clone(&cp_a), Arc::clone(&p_al_a), id_leaf, rx_la);
    let t_cb = spawn_ctrl(Arc::clone(&cp_b), Arc::clone(&p_bc_b), id_c, rx_cb);
    let t_dc = spawn_ctrl(Arc::clone(&cp_c), Arc::clone(&p_cd_c), id_d, rx_dc);
    let t_bc = spawn_ctrl(Arc::clone(&cp_c), Arc::clone(&p_bc_c), id_b, rx_bc);
    let t_cd = spawn_ctrl(Arc::clone(&cp_d), Arc::clone(&p_cd_d), id_c, rx_cd);
    let t_al = spawn_ctrl(Arc::clone(&cp_leaf), Arc::clone(&p_al_l), id_a, rx_al);
    // 保留 rx_ab 用于后面验证 L3Router 发往 B 的数据帧！

    let corp_cidr = Ipv4Cidr::new([192, 168, 50, 0], 24).unwrap();
    let mut allowed_a = BTreeSet::new();
    allowed_a.insert(id_a);

    let t0 = Instant::now();
    // 节点发布各自邻接与子网宣告，Leaf 即使有 2ms 捷径到 D 也绝不被用作中转
    cp_a.publish_local_state(
        vec![
            NeighborLink {
                peer: id_b,
                rtt_ms: 10.0,
                loss_rate: 0.0,
                metered: false,
                up: true,
            },
            NeighborLink {
                peer: id_leaf,
                rtt_ms: 2.0,
                loss_rate: 0.0,
                metered: false,
                up: true,
            },
        ],
        vec![],
    )
    .await
    .unwrap();
    cp_leaf
        .publish_local_state(
            vec![
                NeighborLink {
                    peer: id_a,
                    rtt_ms: 2.0,
                    loss_rate: 0.0,
                    metered: false,
                    up: true,
                },
                NeighborLink {
                    peer: id_d,
                    rtt_ms: 2.0,
                    loss_rate: 0.0,
                    metered: false,
                    up: true,
                },
            ],
            vec![],
        )
        .await
        .unwrap();
    cp_b.publish_local_state(
        vec![
            NeighborLink {
                peer: id_a,
                rtt_ms: 10.0,
                loss_rate: 0.0,
                metered: false,
                up: true,
            },
            NeighborLink {
                peer: id_c,
                rtt_ms: 15.0,
                loss_rate: 0.0,
                metered: false,
                up: true,
            },
        ],
        vec![],
    )
    .await
    .unwrap();
    cp_c.publish_local_state(
        vec![
            NeighborLink {
                peer: id_b,
                rtt_ms: 15.0,
                loss_rate: 0.0,
                metered: false,
                up: true,
            },
            NeighborLink {
                peer: id_d,
                rtt_ms: 12.0,
                loss_rate: 0.0,
                metered: false,
                up: true,
            },
        ],
        vec![SubnetAnnouncement {
            cidr: corp_cidr,
            allowed_sources: Some(allowed_a),
        }],
    )
    .await
    .unwrap();
    cp_d.publish_local_state(
        vec![NeighborLink {
            peer: id_c,
            rtt_ms: 12.0,
            loss_rate: 0.0,
            metered: false,
            up: true,
        }],
        vec![],
    )
    .await
    .unwrap();

    // 等待 A 收敛出到 D 的 3 跳路由（且收敛时间 < 1s）
    let mut converged = false;
    for _ in 0..50 {
        let snap = cp_a.snapshot().await;
        if let Some(r) = snap.routing.next_hop_for(&id_d) {
            if r.next_hop == id_b && r.hops == 3 {
                converged = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        converged,
        "OSPF control plane failed to converge A->B->C->D"
    );
    assert!(t0.elapsed() < Duration::from_secs(1));

    // 清空 rx_ab 中的旧 Control 帧
    while rx_ab.try_recv().is_ok() {}

    // 用 L3Router 路由真实 IPv4 ICMP、IPv6 与 CIDR 子网代理包
    let snap_a = cp_a.snapshot().await;
    let addr_a = snap_a.dns.resolve_a("node-a.internal").unwrap();
    let addr_d_v4 = snap_a.dns.resolve_a("node-d.internal").unwrap();
    let addr_a_v6 = snap_a.dns.resolve_aaaa("node-a.internal").unwrap();
    let addr_d_v6 = snap_a.dns.resolve_aaaa("node-d.internal").unwrap();

    let mut l3_a = L3Router::new(Arc::clone(&cp_a));
    l3_a.register_peer(id_b, Arc::clone(&p_ab_a));

    // 1. 原始 IPv4 ICMP Echo (protocol=1) 发往 node-d.internal
    let icmp_v4 = build_ipv4_packet(addr_a, addr_d_v4, 1, b"icmp-echo-payload");
    assert_eq!(
        l3_a.route_l3_packet(id_a, &icmp_v4).await.unwrap(),
        L3Dispatch::Forwarded {
            dst_node: id_d,
            next_hop: id_b,
            hops: 3,
        }
    );
    let raw_l3_v4 = rx_ab.recv().await.unwrap();
    let (h4, pt4) = p_ab_b.recv_encrypted(lid, &raw_l3_v4).await.unwrap();
    assert_eq!(h4.frame_type, FrameType::DataL3);
    assert_eq!(pt4, icmp_v4);

    // 2. 原始 IPv6 (next_header=58 ICMPv6) 发往 node-d.internal
    let icmp_v6 = build_ipv6_packet(addr_a_v6, addr_d_v6, 58, b"icmpv6-echo");
    assert_eq!(
        l3_a.route_l3_packet(id_a, &icmp_v6).await.unwrap(),
        L3Dispatch::Forwarded {
            dst_node: id_d,
            next_hop: id_b,
            hops: 3,
        }
    );

    // 3. CIDR 子网代理（192.168.50.99）：授权来源 A 转发至 C，未授权来源 B 被 fail-closed 拒绝
    let subnet_pkt = build_ipv4_packet(addr_a, VirtualIpv4([192, 168, 50, 99]), 6, b"syn");
    assert_eq!(
        l3_a.route_l3_packet(id_a, &subnet_pkt).await.unwrap(),
        L3Dispatch::Forwarded {
            dst_node: id_c,
            next_hop: id_b,
            hops: 2,
        }
    );
    assert_eq!(
        l3_a.route_l3_packet(id_b, &subnet_pkt).await.unwrap(),
        L3Dispatch::DeniedBySubnetAcl { gateway: id_c }
    );

    for t in [t_ba, t_la, t_cb, t_dc, t_bc, t_cd, t_al] {
        t.abort();
    }
}
