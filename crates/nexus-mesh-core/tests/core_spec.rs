//! Nexus Mesh v2 纯逻辑内核完整规格与属性测试（R401–R405）。
// covers: R401 F401-1, F401-2, F401-4
// covers: R402 F402-1, F402-2
// covers: R403 F403-1, F403-2
// covers: R404 F404-1, F404-2
// covers: R405 F405-1, F405-2, F405-3

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::SigningKey;
use nexus_mesh_core::compress::{
    lz4_compress_block, lz4_decompress_block, maybe_compress, shannon_entropy_bits_per_byte,
    should_compress, CompressError,
};
use nexus_mesh_core::fec::{encode_parity, reconstruct_data, AdaptiveFecPolicy, FecError};
use nexus_mesh_core::frame::{
    FrameError, FrameHeader, FrameType, HopHeader, FLAG_COMPRESSED_LZ4, HEADER_LEN,
};
use nexus_mesh_core::ipam::{
    IpamError, MagicDnsTable, VirtualIpAllocator, VirtualIpv4, VirtualIpv6,
};
use nexus_mesh_core::mobility::{
    LinkState, MigrationDecision, PathMobilityState, DRAIN_WINDOW_MS, HYSTERESIS_HOLD_MS,
};
use nexus_mesh_core::nat::{
    classify_nat, plan_hole_punch, NatType, PunchBudget, PunchPlan, StunObservation,
};
use nexus_mesh_core::noise::{
    initiate_handshake, respond_handshake, HandshakePolicy, MembershipProof, NoiseError,
    StaticKeypair,
};
use nexus_mesh_core::ospf::{
    Ipv4Cidr, LinkStateAdvertisement, LinkStateDb, NeighborLink, SubnetAnnouncement,
    SubnetRouteDecision,
};
use nexus_mesh_core::replay::{ReplayError, ReplayWindow};
use nexus_mesh_core::types::{
    negotiate_cipher, CipherSuite, HardwareCaps, LinkId, NetworkId, NodeId, NodeRole, PowerProfile,
    SessionId, TransportKind,
};
use proptest::prelude::*;

fn test_policy(root_seed: [u8; 32], net_byte: u8, min_epoch: u64) -> HandshakePolicy {
    let root_pub = SigningKey::from_bytes(&root_seed)
        .verifying_key()
        .to_bytes();
    HandshakePolicy {
        network_id: NetworkId([net_byte; 32]),
        root_pub,
        min_epoch,
    }
}

fn handshake_pair(
    caps_a: HardwareCaps,
    caps_b: HardwareCaps,
) -> (
    nexus_mesh_core::noise::MeshSession,
    nexus_mesh_core::noise::MeshSession,
) {
    let root_seed = [0x11u8; 32];
    let policy = test_policy(root_seed, 0xaa, 1);
    let kp_a = StaticKeypair::from_ed25519_seed([0x22u8; 32]);
    let kp_b = StaticKeypair::from_ed25519_seed([0x33u8; 32]);

    let proof_a = MembershipProof::issue(
        &root_seed,
        policy.network_id,
        kp_a.node_id(),
        kp_a.x25519_public(),
        2,
        10_000,
    );
    let proof_b = MembershipProof::issue(
        &root_seed,
        policy.network_id,
        kp_b.node_id(),
        kp_b.x25519_public(),
        2,
        10_000,
    );

    let (init_st, init_msg) = initiate_handshake(
        policy,
        &kp_a,
        proof_a,
        caps_a,
        SessionId(1001),
        kp_b.x25519_public(),
        [0x44u8; 32],
    )
    .expect("initiate");

    let (sess_b, resp_msg) = respond_handshake(
        policy,
        &kp_b,
        proof_b,
        caps_b,
        SessionId(2002),
        &init_msg,
        [0x55u8; 32],
        5_000,
    )
    .expect("respond");

    let sess_a = init_st.finish(&resp_msg, 5_000).expect("finish");
    (sess_a, sess_b)
}

#[test]
fn f401_1_noise_handshake_cipher_negotiation_and_zero_trust_fail_closed() {
    // 双方有 AES-HW → AES-256-GCM
    let aes_caps = HardwareCaps {
        aes_hw: true,
        allow_plaintext_intra_vpc: false,
    };
    let sw_caps = HardwareCaps {
        aes_hw: false,
        allow_plaintext_intra_vpc: false,
    };
    let vpc_caps = HardwareCaps {
        aes_hw: true,
        allow_plaintext_intra_vpc: true,
    };

    assert_eq!(negotiate_cipher(aes_caps, aes_caps), CipherSuite::Aes256Gcm);
    assert_eq!(
        negotiate_cipher(aes_caps, sw_caps),
        CipherSuite::ChaCha20Poly1305
    );
    // 仅单侧开启明文 VPC 时绝不降级明文
    assert_eq!(negotiate_cipher(vpc_caps, aes_caps), CipherSuite::Aes256Gcm);
    assert_eq!(
        negotiate_cipher(vpc_caps, vpc_caps),
        CipherSuite::PlaintextIntraVpc
    );

    // 三种密码套件端到端双向加密/解包验证
    for (ca, cb, expected) in [
        (aes_caps, aes_caps, CipherSuite::Aes256Gcm),
        (aes_caps, sw_caps, CipherSuite::ChaCha20Poly1305),
        (vpc_caps, vpc_caps, CipherSuite::PlaintextIntraVpc),
    ] {
        let (mut a, mut b) = handshake_pair(ca, cb);
        assert_eq!(a.cipher(), expected);
        assert_eq!(b.cipher(), expected);
        let hop = Some(HopHeader {
            ttl: 5,
            dst: a.peer_node_id().short_id(),
        });
        let pkt = a
            .seal_packet(FrameType::DataL3, 0, hop, b"hello mesh v2")
            .unwrap();
        let (hdr, pt) = b.open_packet(&pkt).unwrap();
        assert_eq!(hdr.frame_type, FrameType::DataL3);
        assert_eq!(hdr.hop, hop);
        assert_eq!(pt, b"hello mesh v2");

        let reply = b.seal_packet(FrameType::DataL4, 0, None, b"pong").unwrap();
        let (_, rpt) = a.open_packet(&reply).unwrap();
        assert_eq!(rpt, b"pong");
    }

    // 负向：过期、吊销与伪造签名均 fail-closed 拒绝
    let root_seed = [0x11u8; 32];
    let bad_root_seed = [0x99u8; 32];
    let policy = test_policy(root_seed, 0xaa, 5);
    let kp_a = StaticKeypair::from_ed25519_seed([0x22u8; 32]);
    let kp_b = StaticKeypair::from_ed25519_seed([0x33u8; 32]);
    let valid_b = MembershipProof::issue(
        &root_seed,
        policy.network_id,
        kp_b.node_id(),
        kp_b.x25519_public(),
        5,
        10_000,
    );

    // 1) 过期凭证
    let expired_a = MembershipProof::issue(
        &root_seed,
        policy.network_id,
        kp_a.node_id(),
        kp_a.x25519_public(),
        5,
        1_000,
    );
    let (_, init_exp) = initiate_handshake(
        policy,
        &kp_a,
        expired_a,
        aes_caps,
        SessionId(1),
        kp_b.x25519_public(),
        [0x41u8; 32],
    )
    .unwrap();
    let err = respond_handshake(
        policy,
        &kp_b,
        valid_b.clone(),
        aes_caps,
        SessionId(2),
        &init_exp,
        [0x51u8; 32],
        2_000,
    )
    .err()
    .unwrap();
    assert_eq!(err, NoiseError::GrantExpired);

    // 2) 低于 min_epoch 的已吊销凭证
    let revoked_a = MembershipProof::issue(
        &root_seed,
        policy.network_id,
        kp_a.node_id(),
        kp_a.x25519_public(),
        4,
        10_000,
    );
    let (_, init_rev) = initiate_handshake(
        policy,
        &kp_a,
        revoked_a,
        aes_caps,
        SessionId(1),
        kp_b.x25519_public(),
        [0x42u8; 32],
    )
    .unwrap();
    let err = respond_handshake(
        policy,
        &kp_b,
        valid_b.clone(),
        aes_caps,
        SessionId(2),
        &init_rev,
        [0x52u8; 32],
        2_000,
    )
    .err()
    .unwrap();
    assert_eq!(err, NoiseError::GrantRevoked);

    // 3) 非本网根密钥伪造的凭证
    let forged_a = MembershipProof::issue(
        &bad_root_seed,
        policy.network_id,
        kp_a.node_id(),
        kp_a.x25519_public(),
        6,
        10_000,
    );
    let (_, init_bad) = initiate_handshake(
        policy,
        &kp_a,
        forged_a,
        aes_caps,
        SessionId(1),
        kp_b.x25519_public(),
        [0x43u8; 32],
    )
    .unwrap();
    let err = respond_handshake(
        policy,
        &kp_b,
        valid_b,
        aes_caps,
        SessionId(2),
        &init_bad,
        [0x53u8; 32],
        2_000,
    )
    .err()
    .unwrap();
    assert_eq!(err, NoiseError::BadSignature);
}

#[test]
fn f401_2_replay_window_and_unauthenticated_tamper_resistance() {
    let mut win = ReplayWindow::new();
    assert_eq!(win.accept(0), Ok(()));
    assert_eq!(win.accept(0), Err(ReplayError::Duplicate));
    assert_eq!(win.accept(2047), Ok(()));
    // 窗口边界内乱序合法
    assert_eq!(win.accept(100), Ok(()));
    assert_eq!(win.accept(100), Err(ReplayError::Duplicate));
    // 推进至 2048 后，0 跌出 2048-bit 窗口
    assert_eq!(win.accept(2048), Ok(()));
    assert_eq!(win.accept(0), Err(ReplayError::TooOld));
    // 大跨度跳跃 > 2048
    assert_eq!(win.accept(9000), Ok(()));
    assert_eq!(win.accept(6952), Err(ReplayError::TooOld));
    assert_eq!(win.accept(6953), Ok(()));

    // 会话层测试：篡改高序号伪造包必须被 AEAD 拒绝且绝不推进重放窗口
    let caps = HardwareCaps {
        aes_hw: true,
        allow_plaintext_intra_vpc: false,
    };
    let (mut a, mut b) = handshake_pair(caps, caps);
    let p0 = a.seal_packet(FrameType::DataL3, 0, None, b"pkt0").unwrap();
    let p1 = a.seal_packet(FrameType::DataL3, 0, None, b"pkt1").unwrap();

    // 构造篡改了 counter=99999 的伪造包
    let mut forged = p1.clone();
    let mut hdr = FrameHeader::decode(&forged).unwrap();
    hdr.counter = 99_999;
    let mut hdr_raw = [0u8; HEADER_LEN];
    hdr.encode(&mut hdr_raw);
    forged[..HEADER_LEN].copy_from_slice(&hdr_raw);
    assert_eq!(
        b.open_packet(&forged).err().unwrap(),
        NoiseError::Frame(FrameError::AuthFailed)
    );

    // 真实合法包 p0 与 p1 仍可正常接收，且重放 p0 被拒绝
    assert_eq!(b.open_packet(&p0).unwrap().1, b"pkt0");
    assert_eq!(
        b.open_packet(&p0).err().unwrap(),
        NoiseError::Replay(ReplayError::Duplicate)
    );
    assert_eq!(b.open_packet(&p1).unwrap().1, b"pkt1");
}

#[test]
fn f401_4_entropy_gated_compression_skips_ciphertext_and_compresses_text() {
    // 1) 伪随机高熵流（模拟 TLS/QUIC 密文）应被熵检测跳过
    let mut x = 0x1234_5678_9abc_def0u64;
    let mut high_entropy = vec![0u8; 1024];
    for b in &mut high_entropy {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
        *b = (x >> 56) as u8;
    }
    assert!(shannon_entropy_bits_per_byte(&high_entropy) >= 7.2);
    assert!(!should_compress(&high_entropy));
    assert!(maybe_compress(&high_entropy).is_none());

    // 2) 低熵 JSON/RPC 明文应触发 LZ4 压缩并在会话端到端无损还原
    let json_payload =
        br#"{"service":"nexus","status":"ok","peers":["alpha","beta","gamma"]}"#.repeat(20);
    assert!(should_compress(&json_payload));
    let compressed = maybe_compress(&json_payload).expect("should compress");
    assert!(compressed.len() * 3 < json_payload.len());
    assert_eq!(
        lz4_decompress_block(&compressed, json_payload.len()).unwrap(),
        json_payload
    );

    // 3) 防解压炸弹：超出 max_output_len 立即拒绝
    assert_eq!(
        lz4_decompress_block(&compressed, 64),
        Err(CompressError::OutputLimitExceeded)
    );

    // 4) 会话集成：低熵包置位 FLAG_COMPRESSED_LZ4，高熵包不置位
    let caps = HardwareCaps::default();
    let (mut a, mut b) = handshake_pair(caps, caps);
    let pkt_txt = a
        .seal_packet(FrameType::Control, 0, None, &json_payload)
        .unwrap();
    let (h_txt, out_txt) = b.open_packet(&pkt_txt).unwrap();
    assert_ne!(h_txt.flags & FLAG_COMPRESSED_LZ4, 0);
    assert_eq!(out_txt, json_payload);

    let pkt_enc = a
        .seal_packet(FrameType::DataL3, 0, None, &high_entropy)
        .unwrap();
    let (h_enc, out_enc) = b.open_packet(&pkt_enc).unwrap();
    assert_eq!(h_enc.flags & FLAG_COMPRESSED_LZ4, 0);
    assert_eq!(out_enc, high_entropy);
}

#[test]
fn f402_session_mobility_fast_failover_drain_window_and_hysteresis() {
    let mut mob = PathMobilityState::new();
    let wifi = LinkId(1);
    let cell = LinkId(2);

    let mut l_wifi = LinkState::new(wifi, TransportKind::RawUdp, false, 100);
    l_wifi.rtt_ms = 25.0;
    l_wifi.verified = true;
    mob.upsert_link(l_wifi);

    let mut l_cell = LinkState::new(cell, TransportKind::QuicDatagram, true, 100);
    l_cell.rtt_ms = 45.0;
    mob.upsert_link(l_cell);

    // 验证备链路 challenge/response
    assert!(mob.issue_challenge(cell, 0xdead_beef, 110));
    assert!(mob.on_challenge_response(cell, 0xdead_beef, 150));

    // 首次选择直连 Wi-Fi
    assert!(matches!(
        mob.evaluate(160),
        MigrationDecision::Failover { to, .. } if to == wifi
    ));

    // Wi-Fi 在 t=200ms 断开 → 在 t=220ms 零滞回立即切到 5G（恢复仅 20ms < 300ms）
    mob.mark_link_down(wifi, 200);
    let dec = mob.evaluate(220);
    assert_eq!(
        dec,
        MigrationDecision::Failover {
            from: Some(wifi),
            to: cell,
            elapsed_ms: 20,
        }
    );

    // 旧链路排空窗口（2000ms）内接收在途乱序包，超时后拒绝
    assert!(mob.accept_inbound_from(wifi, 220 + DRAIN_WINDOW_MS));
    assert!(!mob.accept_inbound_from(wifi, 220 + DRAIN_WINDOW_MS + 1));

    // Wi-Fi 恢复后需满足滞回稳定窗口（3000ms）才做常规优化切回
    let mut l_wifi_back = LinkState::new(wifi, TransportKind::RawUdp, false, 3_000);
    l_wifi_back.rtt_ms = 18.0;
    l_wifi_back.verified = true;
    mob.upsert_link(l_wifi_back);

    // 保持 cell 活着，测试滞回稳定期
    assert!(mob.accept_inbound_from(cell, 3_000));
    assert_eq!(mob.evaluate(3_000), MigrationDecision::Stay(cell));
    assert!(mob.accept_inbound_from(cell, 5_900));
    assert_eq!(mob.evaluate(5_900), MigrationDecision::Stay(cell));
    assert!(mob.accept_inbound_from(cell, 3_000 + HYSTERESIS_HOLD_MS));
    assert_eq!(
        mob.evaluate(3_000 + HYSTERESIS_HOLD_MS),
        MigrationDecision::Optimize {
            from: cell,
            to: wifi,
        }
    );
}

#[test]
fn f403_nat_classification_stride_prediction_and_mobile_power_budget() {
    // 1) 对称 NAT（步长 +2）识别
    let sym_samples = [
        StunObservation {
            stun_server_id: 1,
            local_port: 40000,
            mapped_ip: [1, 2, 3, 4],
            mapped_port: 50000,
            same_ip_as_local: false,
            unsolicited_from_other_ip_ok: false,
            unsolicited_from_other_port_ok: false,
        },
        StunObservation {
            stun_server_id: 2,
            local_port: 40000,
            mapped_ip: [1, 2, 3, 4],
            mapped_port: 50002,
            same_ip_as_local: false,
            unsolicited_from_other_ip_ok: false,
            unsolicited_from_other_port_ok: false,
        },
        StunObservation {
            stun_server_id: 3,
            local_port: 40000,
            mapped_ip: [1, 2, 3, 4],
            mapped_port: 50004,
            same_ip_as_local: false,
            unsolicited_from_other_ip_ok: false,
            unsolicited_from_other_port_ok: false,
        },
    ];
    let sym = classify_nat(&sym_samples);
    assert_eq!(
        sym,
        NatType::Symmetric {
            port_stride: Some(2)
        }
    );

    // 2) UltraSaveLeaf 空闲无流量时绝不发包打洞（F403-2）
    let mobile_budget = PunchBudget::for_power_profile(PowerProfile::UltraSaveLeaf);
    assert_eq!(
        plan_hole_punch(
            sym,
            NatType::PortRestrictedCone,
            51000,
            mobile_budget,
            false,
            false,
            None,
            100_000,
            42,
        ),
        PunchPlan::DeferForPower
    );

    // 3) 有真实流量时按步长预测且严格受 max_packets(24) 封顶
    let plan = plan_hole_punch(
        sym,
        NatType::PortRestrictedCone,
        51000,
        mobile_budget,
        true,
        false,
        None,
        100_000,
        42,
    );
    match plan {
        PunchPlan::SymmetricPortPrediction {
            candidate_ports,
            fallback_tcp_simultaneous,
        } => {
            assert_eq!(candidate_ports.len(), 24);
            assert!(fallback_tcp_simultaneous);
        }
        other => panic!("expected SymmetricPortPrediction, got {other:?}"),
    }

    // 4) 冷却期内再次尝试被推迟
    assert_eq!(
        plan_hole_punch(
            sym,
            NatType::PortRestrictedCone,
            51000,
            mobile_budget,
            true,
            false,
            Some(100_000),
            120_000,
            42,
        ),
        PunchPlan::DeferForPower
    );

    // 5) UDP 阻断时自动回退 TCP 同时打开 / 443 中继
    assert_eq!(
        plan_hole_punch(
            NatType::PortRestrictedCone,
            NatType::PortRestrictedCone,
            51000,
            mobile_budget,
            true,
            true,
            None,
            200_000,
            42,
        ),
        PunchPlan::TcpSimultaneousOrRelay443 { target_port: 51000 }
    );
}

#[test]
fn f404_adaptive_rs_fec_erasure_recovery_and_auto_disable() {
    // 1) GF(2^8) RS-FEC k=10, m=4：任意丢 4 片（含全丢数据片与混合丢片）均可无损恢复
    let data: Vec<Vec<u8>> = (0..10u8)
        .map(|i| {
            (0..128u8)
                .map(|j| i.wrapping_mul(37).wrapping_add(j))
                .collect()
        })
        .collect();
    let refs: Vec<&[u8]> = data.iter().map(|v| v.as_slice()).collect();
    let parities = encode_parity(&refs, 4).unwrap();

    // 丢失第 0、3、6、9 号数据片，用 6 片数据 + 4 片校验恢复
    let mut shards: Vec<Option<&[u8]>> = refs.iter().copied().map(Some).collect();
    shards.extend(parities.iter().map(|p| Some(p.as_slice())));
    for drop_idx in [0usize, 3, 6, 9] {
        shards[drop_idx] = None;
    }
    let recovered = reconstruct_data(&shards, 10, 4).unwrap();
    assert_eq!(recovered, data);

    // 丢 5 片（超出 m=4）明确报 NotEnoughShards
    shards[1] = None;
    assert_eq!(
        reconstruct_data(&shards, 10, 4),
        Err(FecError::NotEnoughShards)
    );

    // 2) 自适应策略：5% 丢包开启、15% 升档至 4 校验片、恢复 0% 持续 10s 后自动关闭
    let mut policy = AdaptiveFecPolicy::new();
    assert!(!policy.current().enabled);
    assert!(AdaptiveFecPolicy::should_duplicate_small_packet(64, 0.01));
    assert!(!AdaptiveFecPolicy::should_duplicate_small_packet(512, 0.05));

    let c5 = policy.update(0.05, 1_000);
    assert!(c5.enabled && c5.parity_shards == 2);
    let c15 = policy.update(0.15, 2_000);
    assert!(c15.enabled && c15.parity_shards == 4);

    // 丢包归零未满 10s 仍保持开启，满 10s 自动关闭
    assert!(policy.update(0.0, 5_000).enabled);
    assert!(policy.update(0.0, 14_999).enabled);
    assert!(!policy.update(0.0, 15_000).enabled);
}

#[test]
fn f405_1_deterministic_ipam_and_dual_stack_magic_dns() {
    let net = NetworkId([0x77u8; 32]);
    let n1 = NodeId([1u8; 32]);
    let n2 = NodeId([2u8; 32]);
    let n3 = NodeId([3u8; 32]);

    // 不同输入顺序得到完全一致的地址映射
    let a = VirtualIpAllocator::assign_all(net, &[n3, n1, n2], &BTreeMap::new()).unwrap();
    let b = VirtualIpAllocator::assign_all(net, &[n1, n2, n3], &BTreeMap::new()).unwrap();
    for n in [n1, n2, n3] {
        let addr = a.get(&n).unwrap();
        assert_eq!(addr, b.get(&n).unwrap());
        assert!(addr.ipv4.in_cgnat_pool());
        assert!(addr.ipv6.is_ula());
        assert_eq!(a.lookup_v4(addr.ipv4), Some(n));
        assert_eq!(a.lookup_v6(addr.ipv6), Some(n));
    }

    // 静态覆盖生效，冲突静态地址被拒绝
    let fixed_v4 = VirtualIpv4([100, 64, 1, 10]);
    let mut ov = BTreeMap::new();
    ov.insert(n1, (Some(fixed_v4), None));
    let c = VirtualIpAllocator::assign_all(net, &[n1, n2], &ov).unwrap();
    assert_eq!(c.get(&n1).unwrap().ipv4, fixed_v4);

    ov.insert(n2, (Some(fixed_v4), None));
    assert_eq!(
        VirtualIpAllocator::assign_all(net, &[n1, n2], &ov).err(),
        Some(IpamError::AddressConflict)
    );
    // 非法非 ULA 静态 IPv6 拒绝
    let mut bad_ov = BTreeMap::new();
    bad_ov.insert(n1, (None, Some(VirtualIpv6([0x20; 16]))));
    assert_eq!(
        VirtualIpAllocator::assign_all(net, &[n1], &bad_ov).err(),
        Some(IpamError::InvalidStaticIpv6)
    );

    // MagicDNS 同时返回 A 与 AAAA
    let mut dns = MagicDnsTable::new();
    dns.register_device("Home-NAS", a.get(&n1).unwrap());
    dns.register_service("ssh", "Home-NAS", a.get(&n1).unwrap());
    assert_eq!(
        dns.resolve_a("home-nas.internal."),
        Some(a.get(&n1).unwrap().ipv4)
    );
    assert_eq!(
        dns.resolve_aaaa("ssh.home-nas.internal"),
        Some(a.get(&n1).unwrap().ipv6)
    );
}

#[test]
fn f405_2_and_3_zero_trust_ospf_multihop_leaf_isolation_and_subnet_acl() {
    let a = NodeId([0x0au8; 32]);
    let b = NodeId([0x0bu8; 32]);
    let c = NodeId([0x0cu8; 32]);
    let d = NodeId([0x0du8; 32]);
    let leaf_phone = NodeId([0x0eu8; 32]);
    let intruder = NodeId([0xffu8; 32]);

    let mut db = LinkStateDb::new(a, [a, b, c, d, leaf_phone]);

    // A 连接 B(20ms) 与极低延迟手机 Leaf(2ms)，手机直连 D(2ms)；Router 路径为 A→B→C→D
    assert!(db.apply_lsa(LinkStateAdvertisement {
        origin: a,
        seq: 1,
        role: NodeRole::Router,
        public_backbone: false,
        neighbors: vec![
            NeighborLink {
                peer: b,
                rtt_ms: 20.0,
                loss_rate: 0.0,
                metered: false,
                up: true
            },
            NeighborLink {
                peer: leaf_phone,
                rtt_ms: 2.0,
                loss_rate: 0.0,
                metered: false,
                up: true
            },
        ],
        proxy_subnets: vec![],
    }));
    // Leaf 的 LSA 不会触发泛洪，且即使延迟仅 2ms 也绝不能成为 A→D 的中转跳点！
    assert!(!db.apply_lsa(LinkStateAdvertisement {
        origin: leaf_phone,
        seq: 1,
        role: NodeRole::Leaf,
        public_backbone: false,
        neighbors: vec![
            NeighborLink {
                peer: a,
                rtt_ms: 2.0,
                loss_rate: 0.0,
                metered: false,
                up: true
            },
            NeighborLink {
                peer: d,
                rtt_ms: 2.0,
                loss_rate: 0.0,
                metered: false,
                up: true
            },
        ],
        proxy_subnets: vec![],
    }));
    assert!(db.apply_lsa(LinkStateAdvertisement {
        origin: b,
        seq: 1,
        role: NodeRole::Router,
        public_backbone: true,
        neighbors: vec![NeighborLink {
            peer: c,
            rtt_ms: 15.0,
            loss_rate: 0.0,
            metered: false,
            up: true
        },],
        proxy_subnets: vec![],
    }));

    let corp_cidr = Ipv4Cidr::new([192, 168, 50, 0], 24).unwrap();
    let mut allowed = BTreeSet::new();
    allowed.insert(a);
    assert!(db.apply_lsa(LinkStateAdvertisement {
        origin: c,
        seq: 1,
        role: NodeRole::Router,
        public_backbone: true,
        neighbors: vec![NeighborLink {
            peer: d,
            rtt_ms: 10.0,
            loss_rate: 0.0,
            metered: false,
            up: true
        },],
        proxy_subnets: vec![SubnetAnnouncement {
            cidr: corp_cidr,
            allowed_sources: Some(allowed),
        }],
    }));
    // 未授权节点 LSA 被直接丢弃
    assert!(!db.apply_lsa(LinkStateAdvertisement {
        origin: intruder,
        seq: 1,
        role: NodeRole::Router,
        public_backbone: true,
        neighbors: vec![NeighborLink {
            peer: d,
            rtt_ms: 1.0,
            loss_rate: 0.0,
            metered: false,
            up: true
        }],
        proxy_subnets: vec![],
    }));

    let table = db.compute_routing_table();
    let route_d = table.next_hop_for(&d).expect("3-hop route to D");
    assert_eq!(route_d.next_hop, b);
    assert_eq!(route_d.hops, 3);
    assert_eq!(db.public_backbone_nodes(), vec![b, c]);

    // CIDR 子网代理 + ACL：A 被放行经 B 转给 C，未授权来源 B 被 fail-closed 拒绝
    assert_eq!(
        table.lookup_subnet([192, 168, 50, 42], &a),
        SubnetRouteDecision::Forward {
            gateway_node: c,
            next_hop: b,
            matched_cidr: corp_cidr,
        }
    );
    assert_eq!(
        table.lookup_subnet([192, 168, 50, 42], &b),
        SubnetRouteDecision::DeniedByAcl {
            gateway_node: c,
            matched_cidr: corp_cidr,
        }
    );
}

proptest! {
    #[test]
    fn prop_lz4_roundtrip(data in prop::collection::vec(any::<u8>(), 0..2048)) {
        let enc = lz4_compress_block(&data);
        let dec = lz4_decompress_block(&enc, data.len().max(1)).unwrap();
        prop_assert_eq!(dec, data);
    }
}
