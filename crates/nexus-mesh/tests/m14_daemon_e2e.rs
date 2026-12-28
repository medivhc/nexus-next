//! Phase 1 M1.4 真实多线程 MeshDaemon 端到端测试（R401–R405）：
//! 1. 3 节点真实 UDP 多跳（A ↔ B(Router) ↔ C，A↔C 无直连）：1-RTT Noise 握手 + OSPF 收敛 + 双栈 L3 IPv4/IPv6 双向互通；
//! 2. 真实 21% UDP 丢包代理下按跳 RS-FEC 100% 无损恢复全部 20 个 L3 报文；
//! 3. Direct UDP → 443 复用中继 `< 300ms` 零丢包故障切换。
// covers: R401 F401-1
// covers: R402 F402-1
// covers: R403 F403-3
// covers: R404 F404-1
// covers: R405 F405-1, F405-2

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nexus_mesh::l3::{build_ipv4_packet, build_ipv6_packet};
use nexus_mesh::node::{FecMode, MeshDaemon, MeshDaemonConfig, PeerBootstrap};
use nexus_mesh::relay::RelayServer;
use nexus_mesh::tun_device::L3TunInterface;
use nexus_mesh::udp::bind_udp_socket;
use nexus_mesh_core::noise::StaticKeypair;
use nexus_mesh_core::types::{NetworkId, NodeRole};
use tokio::time::timeout;

fn seed_for(tag: &str) -> [u8; 32] {
    blake3::derive_key("nexus/mesh-v2/m14-test", tag.as_bytes())
}

async fn wait_for_established(d: &MeshDaemon, min_peers: usize, min_routes: usize) {
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        let st = d.status().await;
        if st.established_peers.len() >= min_peers && st.route_count >= min_routes {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let st = d.status().await;
    panic!(
        "daemon {} did not converge in time: peers={:?}, routes={}",
        st.node_name, st.established_peers, st.route_count
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m14_three_node_multihop_ospf_l3_ipv4_ipv6_live_udp() {
    let root_seed = seed_for("root-mh");
    let net_id = NetworkId(seed_for("net-mh"));
    let sa = seed_for("alice");
    let sb = seed_for("bob");
    let sc = seed_for("charlie");

    let kpa = StaticKeypair::from_ed25519_seed(sa);
    let kpb = StaticKeypair::from_ed25519_seed(sb);
    let kpc = StaticKeypair::from_ed25519_seed(sc);
    let all = vec![kpa.node_id(), kpb.node_id(), kpc.node_id()];

    // 先起中间路由节点 bob（纯路由 --no-tun）
    let bob = MeshDaemon::start(
        MeshDaemonConfig {
            node_name: "bob".into(),
            node_seed: sb,
            root_seed,
            network_id: net_id,
            role: NodeRole::Router,
            public_backbone: true,
            listen_udp: "127.0.0.1:0".parse().unwrap(),
            relay_udp: None,
            relay_wss: None,
            peers: vec![
                PeerBootstrap {
                    name: "alice".into(),
                    node_id: kpa.node_id(),
                    x25519_public: kpa.x25519_public(),
                    direct_addr: None,
                },
                PeerBootstrap {
                    name: "charlie".into(),
                    node_id: kpc.node_id(),
                    x25519_public: kpc.x25519_public(),
                    direct_addr: None,
                },
            ],
            all_member_ids: all.clone(),
            proxy_subnets: vec![],
            fec_mode: FecMode::Auto,
            status_file: None,
        },
        L3TunInterface::NoTun,
    )
    .await
    .unwrap();
    let bob_addr = bob.listen_addr();

    let (tun_a, app_tx_a, mut app_rx_a) = L3TunInterface::open_virtual(64);
    let (tun_c, app_tx_c, mut app_rx_c) = L3TunInterface::open_virtual(64);

    // alice 与 charlie 互不直连，仅连向 bob
    let alice = MeshDaemon::start(
        MeshDaemonConfig {
            node_name: "alice".into(),
            node_seed: sa,
            root_seed,
            network_id: net_id,
            role: NodeRole::Router,
            public_backbone: false,
            listen_udp: "127.0.0.1:0".parse().unwrap(),
            relay_udp: None,
            relay_wss: None,
            peers: vec![PeerBootstrap {
                name: "bob".into(),
                node_id: kpb.node_id(),
                x25519_public: kpb.x25519_public(),
                direct_addr: Some(bob_addr),
            }],
            all_member_ids: all.clone(),
            proxy_subnets: vec![],
            fec_mode: FecMode::Auto,
            status_file: None,
        },
        tun_a,
    )
    .await
    .unwrap();

    let charlie = MeshDaemon::start(
        MeshDaemonConfig {
            node_name: "charlie".into(),
            node_seed: sc,
            root_seed,
            network_id: net_id,
            role: NodeRole::Router,
            public_backbone: false,
            listen_udp: "127.0.0.1:0".parse().unwrap(),
            relay_udp: None,
            relay_wss: None,
            peers: vec![PeerBootstrap {
                name: "bob".into(),
                node_id: kpb.node_id(),
                x25519_public: kpb.x25519_public(),
                direct_addr: Some(bob_addr),
            }],
            all_member_ids: all,
            proxy_subnets: vec![],
            fec_mode: FecMode::Auto,
            status_file: None,
        },
        tun_c,
    )
    .await
    .unwrap();

    // 等待 OSPF 活拓扑收敛：alice 与 charlie 均学到 2 条路由（直连 bob + 2 跳对端）
    wait_for_established(&bob, 2, 2).await;
    wait_for_established(&alice, 1, 2).await;
    wait_for_established(&charlie, 1, 2).await;

    let va = alice.virtual_address();
    let vc = charlie.virtual_address();

    // 1. Alice -> Bob -> Charlie 原始 IPv4 ICMP 报文
    let v4_pkt = build_ipv4_packet(va.ipv4, vc.ipv4, 1, b"ping-alice-to-charlie");
    app_tx_a.send(v4_pkt.clone()).await.unwrap();
    let got_v4 = timeout(Duration::from_secs(2), app_rx_c.recv())
        .await
        .expect("timeout v4")
        .unwrap();
    assert_eq!(got_v4, v4_pkt);

    // 2. Alice -> Bob -> Charlie 原始 IPv6 报文
    let v6_pkt = build_ipv6_packet(va.ipv6, vc.ipv6, 58, b"ping6-alice-to-charlie");
    app_tx_a.send(v6_pkt.clone()).await.unwrap();
    let got_v6 = timeout(Duration::from_secs(2), app_rx_c.recv())
        .await
        .expect("timeout v6")
        .unwrap();
    assert_eq!(got_v6, v6_pkt);

    // 3. Charlie -> Bob -> Alice 反向回包
    let reply = build_ipv4_packet(vc.ipv4, va.ipv4, 1, b"pong-charlie-to-alice");
    app_tx_c.send(reply.clone()).await.unwrap();
    let got_reply = timeout(Duration::from_secs(2), app_rx_a.recv())
        .await
        .expect("timeout reply")
        .unwrap();
    assert_eq!(got_reply, reply);

    assert!(bob.status().await.forwarded_hops >= 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m14_live_lossy_udp_21pct_drop_rs_fec_100pct_recovery() {
    let root_seed = seed_for("root-fec");
    let net_id = NetworkId(seed_for("net-fec"));
    // 确保 s_a < s_b 便于确定性发起方向
    let mut s_a = seed_for("fec-a");
    let mut s_b = seed_for("fec-b");
    if StaticKeypair::from_ed25519_seed(s_a).node_id()
        > StaticKeypair::from_ed25519_seed(s_b).node_id()
    {
        std::mem::swap(&mut s_a, &mut s_b);
    }
    let kpa = StaticKeypair::from_ed25519_seed(s_a);
    let kpb = StaticKeypair::from_ed25519_seed(s_b);
    let all = vec![kpa.node_id(), kpb.node_id()];

    let (tun_b, _tx_b, mut rx_b) = L3TunInterface::open_virtual(128);
    let node_b = MeshDaemon::start(
        MeshDaemonConfig {
            node_name: "fec-b".into(),
            node_seed: s_b,
            root_seed,
            network_id: net_id,
            role: NodeRole::Router,
            public_backbone: false,
            listen_udp: "127.0.0.1:0".parse().unwrap(),
            relay_udp: None,
            relay_wss: None,
            peers: vec![PeerBootstrap {
                name: "fec-a".into(),
                node_id: kpa.node_id(),
                x25519_public: kpa.x25519_public(),
                direct_addr: None,
            }],
            all_member_ids: all.clone(),
            proxy_subnets: vec![],
            fec_mode: FecMode::ForceHigh,
            status_file: None,
        },
        tun_b,
    )
    .await
    .unwrap();
    let real_b_addr = node_b.listen_addr();

    // 在 A 与 B 之间插入一个真实 UDP 丢包代理：握手通过后，对数据/FEC 分片按 3/14 (21.4%) 丢包！
    let proxy_sock = Arc::new(bind_udp_socket("127.0.0.1:0".parse().unwrap(), false).unwrap());
    let proxy_addr = proxy_sock.local_addr().unwrap();
    let proxy_task = {
        let sock = Arc::clone(&proxy_sock);
        tokio::spawn(async move {
            let mut buf = [0u8; 65536];
            let mut a_addr: Option<SocketAddr> = None;
            let mut fec_seq: u64 = 0;
            while let Ok((n, src)) = sock.recv_from(&mut buf).await {
                if src == real_b_addr {
                    if let Some(a) = a_addr {
                        let _ = sock.send_to(&buf[..n], a).await;
                    }
                } else {
                    a_addr = Some(src);
                    // 仅对加密 FecShard (byte0 == 0x26) 施加每 14 包固定丢 3 包的 21.4% 擦除丢包
                    if n >= 24 && buf[0] == 0x26 {
                        let slot = fec_seq % 14;
                        fec_seq += 1;
                        if slot == 1 || slot == 5 || slot == 8 {
                            continue;
                        }
                    }
                    let _ = sock.send_to(&buf[..n], real_b_addr).await;
                }
            }
        })
    };

    let (tun_a, tx_a, _rx_a) = L3TunInterface::open_virtual(128);
    let node_a = MeshDaemon::start(
        MeshDaemonConfig {
            node_name: "fec-a".into(),
            node_seed: s_a,
            root_seed,
            network_id: net_id,
            role: NodeRole::Router,
            public_backbone: false,
            listen_udp: "127.0.0.1:0".parse().unwrap(),
            relay_udp: None,
            relay_wss: None,
            peers: vec![PeerBootstrap {
                name: "fec-b".into(),
                node_id: kpb.node_id(),
                x25519_public: kpb.x25519_public(),
                direct_addr: Some(proxy_addr),
            }],
            all_member_ids: all,
            proxy_subnets: vec![],
            fec_mode: FecMode::ForceHigh,
            status_file: None,
        },
        tun_a,
    )
    .await
    .unwrap();

    wait_for_established(&node_a, 1, 1).await;
    wait_for_established(&node_b, 1, 1).await;

    let va = node_a.virtual_address().ipv4;
    let vb = node_b.virtual_address().ipv4;

    // 连续发送 20 个 L3 IPv4 包（2 个完整 k=10 FEC 块）
    let mut sent = Vec::new();
    for i in 0..20u8 {
        let p = build_ipv4_packet(va, vb, 17, format!("fec-l3-msg-{i:02}").as_bytes());
        tx_a.send(p.clone()).await.unwrap();
        sent.push(p);
    }

    let mut received = Vec::new();
    for _ in 0..20 {
        let pkt = timeout(Duration::from_secs(3), rx_b.recv())
            .await
            .expect("missing packet under 21% loss")
            .unwrap();
        received.push(pkt);
    }
    received.sort();
    sent.sort();
    assert_eq!(received, sent);
    assert!(
        node_b.status().await.fec_recovered_packets >= 6,
        "expected RS-FEC recovery count >= 6, got {}",
        node_b.status().await.fec_recovered_packets
    );
    proxy_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m14_direct_udp_to_443_relay_failover_under_300ms() {
    let relay = RelayServer::start("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let root_seed = seed_for("root-fo");
    let net_id = NetworkId(seed_for("net-fo"));
    let mut sa = seed_for("fo-a");
    let mut sb = seed_for("fo-b");
    if StaticKeypair::from_ed25519_seed(sa).node_id()
        > StaticKeypair::from_ed25519_seed(sb).node_id()
    {
        std::mem::swap(&mut sa, &mut sb);
    }
    let kpa = StaticKeypair::from_ed25519_seed(sa);
    let kpb = StaticKeypair::from_ed25519_seed(sb);
    let all = vec![kpa.node_id(), kpb.node_id()];

    let (tun_b, _tx_b, mut rx_b) = L3TunInterface::open_virtual(64);
    let node_b = MeshDaemon::start(
        MeshDaemonConfig {
            node_name: "fo-b".into(),
            node_seed: sb,
            root_seed,
            network_id: net_id,
            role: NodeRole::Router,
            public_backbone: false,
            listen_udp: "127.0.0.1:0".parse().unwrap(),
            relay_udp: Some(relay.udp_addr()),
            relay_wss: None,
            peers: vec![PeerBootstrap {
                name: "fo-a".into(),
                node_id: kpa.node_id(),
                x25519_public: kpa.x25519_public(),
                direct_addr: None,
            }],
            all_member_ids: all.clone(),
            proxy_subnets: vec![],
            fec_mode: FecMode::Off,
            status_file: None,
        },
        tun_b,
    )
    .await
    .unwrap();

    let (tun_a, tx_a, _rx_a) = L3TunInterface::open_virtual(64);
    let node_a = MeshDaemon::start(
        MeshDaemonConfig {
            node_name: "fo-a".into(),
            node_seed: sa,
            root_seed,
            network_id: net_id,
            role: NodeRole::Router,
            public_backbone: false,
            listen_udp: "127.0.0.1:0".parse().unwrap(),
            relay_udp: Some(relay.udp_addr()),
            relay_wss: None,
            peers: vec![PeerBootstrap {
                name: "fo-b".into(),
                node_id: kpb.node_id(),
                x25519_public: kpb.x25519_public(),
                direct_addr: Some(node_b.listen_addr()),
            }],
            all_member_ids: all,
            proxy_subnets: vec![],
            fec_mode: FecMode::Off,
            status_file: None,
        },
        tun_a,
    )
    .await
    .unwrap();

    wait_for_established(&node_a, 1, 1).await;
    wait_for_established(&node_b, 1, 1).await;

    let va = node_a.virtual_address().ipv4;
    let vb = node_b.virtual_address().ipv4;

    // 1. 先走直连 UDP
    let p1 = build_ipv4_packet(va, vb, 1, b"direct-before-failover");
    tx_a.send(p1.clone()).await.unwrap();
    assert_eq!(
        timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .unwrap()
            .unwrap(),
        p1
    );

    // 2. 切断直连路径 → 立刻走 443 复用中继，恢复耗时必须 < 300ms 且零丢包
    let t0 = Instant::now();
    node_a.drop_direct_path_for_peer(kpb.node_id()).await;
    let p2 = build_ipv4_packet(va, vb, 1, b"via-relay-after-failover");
    tx_a.send(p2.clone()).await.unwrap();
    let got2 = timeout(Duration::from_millis(300), rx_b.recv())
        .await
        .expect("failover to relay exceeded 300ms")
        .unwrap();
    assert_eq!(got2, p2);
    assert!(t0.elapsed() < Duration::from_millis(300));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m15_wss_443_relay_fallback_when_udp_blocked() {
    let relay = RelayServer::start("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let wss_addr = relay.tcp_addr();

    let root_seed = seed_for("root-wss-fb");
    let net_id = NetworkId(seed_for("net-wss-fb"));
    let sa = seed_for("wss-a");
    let sb = seed_for("wss-b");
    let kpa = StaticKeypair::from_ed25519_seed(sa);
    let kpb = StaticKeypair::from_ed25519_seed(sb);
    let all = vec![kpa.node_id(), kpb.node_id()];

    let (tun_b, _tx_b, mut rx_b) = L3TunInterface::open_virtual(64);
    let node_b = MeshDaemon::start(
        MeshDaemonConfig {
            node_name: "wss-b".into(),
            node_seed: sb,
            root_seed,
            network_id: net_id,
            role: NodeRole::Router,
            public_backbone: false,
            listen_udp: "127.0.0.1:0".parse().unwrap(),
            relay_udp: None,
            relay_wss: Some(wss_addr),
            peers: vec![PeerBootstrap {
                name: "wss-a".into(),
                node_id: kpa.node_id(),
                x25519_public: kpa.x25519_public(),
                direct_addr: None,
            }],
            all_member_ids: all.clone(),
            proxy_subnets: vec![],
            fec_mode: FecMode::Off,
            status_file: None,
        },
        tun_b,
    )
    .await
    .unwrap();

    let (tun_a, tx_a, _rx_a) = L3TunInterface::open_virtual(64);
    let node_a = MeshDaemon::start(
        MeshDaemonConfig {
            node_name: "wss-a".into(),
            node_seed: sa,
            root_seed,
            network_id: net_id,
            role: NodeRole::Router,
            public_backbone: false,
            listen_udp: "127.0.0.1:0".parse().unwrap(),
            relay_udp: None,
            relay_wss: Some(wss_addr),
            peers: vec![PeerBootstrap {
                name: "wss-b".into(),
                node_id: kpb.node_id(),
                x25519_public: kpb.x25519_public(),
                direct_addr: None,
            }],
            all_member_ids: all,
            proxy_subnets: vec![],
            fec_mode: FecMode::Off,
            status_file: None,
        },
        tun_a,
    )
    .await
    .unwrap();

    // 全程零直连 UDP，仅经 WSS(443) 盲转中继完成 Ed25519 签名注册、Noise 握手与 OSPF 收敛！
    wait_for_established(&node_a, 1, 1).await;
    wait_for_established(&node_b, 1, 1).await;

    let conv_a = node_a
        .status()
        .await
        .ospf_convergence_ms
        .expect("ospf_convergence_ms should be recorded");
    assert!(conv_a <= 1000, "OSPF convergence too slow: {conv_a}ms");

    let va = node_a.virtual_address().ipv4;
    let vb = node_b.virtual_address().ipv4;
    let pkt = build_ipv4_packet(va, vb, 1, b"over-wss-443-only");
    tx_a.send(pkt.clone()).await.unwrap();
    let got = timeout(Duration::from_secs(2), rx_b.recv())
        .await
        .expect("timeout receiving L3 packet over WSS relay")
        .unwrap();
    assert_eq!(got, pkt);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r403_bootstrap_only_discovers_peer_endpoint_and_upgrades_to_direct() {
    for (tag, trust_bob, preknow_peer) in [
        ("untrusted", false, false),
        ("bootstrap-only", true, false),
        ("preknow", true, true),
    ] {
        let root_seed = seed_for(&format!("root-{tag}"));
        let net_id = NetworkId(seed_for(&format!("net-{tag}")));
        let sa = seed_for(&format!("alice-{tag}"));
        let sb = seed_for(&format!("bob-{tag}"));
        let sc = seed_for(&format!("charlie-{tag}"));

        let kpa = StaticKeypair::from_ed25519_seed(sa);
        let kpb = StaticKeypair::from_ed25519_seed(sb);
        let kpc = StaticKeypair::from_ed25519_seed(sc);
        let all = vec![kpa.node_id(), kpb.node_id(), kpc.node_id()];

        let bob = MeshDaemon::start(
            MeshDaemonConfig {
                node_name: "bob".into(),
                node_seed: sb,
                root_seed,
                network_id: net_id,
                role: NodeRole::Router,
                public_backbone: true,
                listen_udp: "127.0.0.1:0".parse().unwrap(),
                relay_udp: None,
                relay_wss: None,
                peers: vec![
                    PeerBootstrap {
                        name: "alice".into(),
                        node_id: kpa.node_id(),
                        x25519_public: kpa.x25519_public(),
                        direct_addr: None,
                    },
                    PeerBootstrap {
                        name: "charlie".into(),
                        node_id: kpc.node_id(),
                        x25519_public: kpc.x25519_public(),
                        direct_addr: None,
                    },
                ],
                all_member_ids: all.clone(),
                proxy_subnets: vec![],
                fec_mode: FecMode::Off,
                status_file: None,
            },
            L3TunInterface::NoTun,
        )
        .await
        .unwrap();
        let bob_addr = bob.listen_addr();

        let (tun_a, tx_a, _rx_a) = L3TunInterface::open_virtual(64);
        let (tun_c, _tx_c, mut rx_c) = L3TunInterface::open_virtual(64);

        let alice = MeshDaemon::start_with_endpoint_introducers(
            MeshDaemonConfig {
                node_name: "alice".into(),
                node_seed: sa,
                root_seed,
                network_id: net_id,
                role: NodeRole::Router,
                public_backbone: false,
                listen_udp: "127.0.0.1:0".parse().unwrap(),
                relay_udp: None,
                relay_wss: None,
                peers: vec![
                    PeerBootstrap {
                        name: "bob".into(),
                        node_id: kpb.node_id(),
                        x25519_public: kpb.x25519_public(),
                        direct_addr: Some(bob_addr),
                    },
                    PeerBootstrap {
                        name: "charlie".into(),
                        node_id: kpc.node_id(),
                        x25519_public: kpc.x25519_public(),
                        direct_addr: None,
                    },
                ],
                all_member_ids: all.clone(),
                proxy_subnets: vec![],
                fec_mode: FecMode::Off,
                status_file: None,
            },
            tun_a,
            None,
            None,
            if trust_bob {
                [kpb.node_id()].into_iter().collect()
            } else {
                Default::default()
            },
        )
        .await
        .unwrap();
        let alice_addr = alice.listen_addr();

        let charlie = MeshDaemon::start_with_endpoint_introducers(
            MeshDaemonConfig {
                node_name: "charlie".into(),
                node_seed: sc,
                root_seed,
                network_id: net_id,
                role: NodeRole::Router,
                public_backbone: false,
                listen_udp: "127.0.0.1:0".parse().unwrap(),
                relay_udp: None,
                relay_wss: None,
                peers: vec![
                    PeerBootstrap {
                        name: "bob".into(),
                        node_id: kpb.node_id(),
                        x25519_public: kpb.x25519_public(),
                        direct_addr: Some(bob_addr),
                    },
                    PeerBootstrap {
                        name: "alice".into(),
                        node_id: kpa.node_id(),
                        x25519_public: kpa.x25519_public(),
                        direct_addr: preknow_peer.then_some(alice_addr),
                    },
                ],
                all_member_ids: all,
                proxy_subnets: vec![],
                fec_mode: FecMode::Off,
                status_file: None,
            },
            tun_c,
            None,
            None,
            if trust_bob {
                [kpb.node_id()].into_iter().collect()
            } else {
                Default::default()
            },
        )
        .await
        .unwrap();

        if !trust_bob {
            // Bob really advertises over authenticated sessions, even though
            // A and C did not grant introduction authority. The rejected
            // counter distinguishes this from a fixture that never advertises.
            wait_for_established(&alice, 1, 2).await;
            wait_for_established(&charlie, 1, 2).await;
            timeout(Duration::from_secs(3), async {
                loop {
                    let a = alice.status().await;
                    let c = charlie.status().await;
                    if a.rejected_endpoint_announcements > 0
                        && c.rejected_endpoint_announcements > 0
                        && a.route_count >= 2
                        && c.route_count >= 2
                        && a.ospf_convergence_ms.is_some()
                        && c.ospf_convergence_ms.is_some()
                    {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            })
            .await
            .expect("authenticated untrusted announcements were not observed");
            assert_eq!(
                alice.status().await.established_peers,
                vec!["bob".to_string()]
            );
            assert_eq!(
                charlie.status().await.established_peers,
                vec!["bob".to_string()]
            );
            let before_fwd = bob.status().await.forwarded_hops;
            let pkt = build_ipv4_packet(
                alice.virtual_address().ipv4,
                charlie.virtual_address().ipv4,
                17,
                b"untrusted-via-bob",
            );
            tx_a.send(pkt.clone()).await.unwrap();
            let got = timeout(Duration::from_secs(2), rx_c.recv())
                .await
                .expect("untrusted introduction must not break existing route")
                .unwrap();
            assert_eq!(got, pkt);
            assert!(bob.status().await.forwarded_hops > before_fwd);
            assert_eq!(
                alice.status().await.established_peers,
                vec!["bob".to_string()]
            );
            assert_eq!(
                charlie.status().await.established_peers,
                vec!["bob".to_string()]
            );
            continue;
        }

        // 等待 A 与 C 通过骨干 PeerEndpoint 通告自动建立直连会话（2 peers: bob + 对方）且 OSPF 路由收敛。
        wait_for_established(&alice, 2, 2).await;
        wait_for_established(&charlie, 2, 2).await;
        // 留出 1 个 LSA 周期确保直连 1-hop 路由已取代 2-hop 经由 bob 的路由。
        tokio::time::sleep(Duration::from_millis(700)).await;

        let st_a = alice.status().await;
        let st_c = charlie.status().await;
        assert!(
            st_a.established_peers.iter().any(|p| p == "charlie"),
            "{tag}: alice missing direct session with charlie: {:?}",
            st_a.established_peers
        );
        assert!(
            st_c.established_peers.iter().any(|p| p == "alice"),
            "{tag}: charlie missing direct session with alice: {:?}",
            st_c.established_peers
        );

        let before_fwd = bob.status().await.forwarded_hops;
        let va = alice.virtual_address().ipv4;
        let vc = charlie.virtual_address().ipv4;
        for seq in 0u8..5 {
            let pkt = build_ipv4_packet(va, vc, 17, &[0xA0, seq, 1, 2, 3]);
            tx_a.send(pkt.clone()).await.unwrap();
            let got = timeout(Duration::from_secs(2), rx_c.recv())
                .await
                .expect("timeout receiving direct IPv4 packet")
                .unwrap();
            assert_eq!(got, pkt);
        }
        let after_fwd = bob.status().await.forwarded_hops;
        assert_eq!(
            after_fwd - before_fwd,
            0,
            "{tag}: traffic should bypass backbone bob after direct upgrade"
        );
    }
}
