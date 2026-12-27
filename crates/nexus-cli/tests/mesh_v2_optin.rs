// covers: R401 F401-1
// covers: R405 F405-1
// covers: R408 F408-1
// covers: R413

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Parser;
use nexus_cli::mesh_v2::{
    issue_member_proof, parse_mesh_v2_peer, resolve_real_mesh_v2_context,
    resolve_transport_backend, save_member_proof_file, MeshV2Handle, MeshV2Options,
    TransportBackend, DEFAULT_PROOF_FILE,
};
use nexus_cli::Cli;
use nexus_core_proto::crypto::{PublicKey, SecretKey};
use nexus_core_proto::roster::{Device, DeviceRole, Roster};
use nexus_core_proto::{NodeId, Timestamp};
use nexus_mesh::tun_device::L3TunInterface;
use nexus_mesh_core::noise::{
    network_id_from_root_pubkey, x25519_public_from_ed25519_pubkey, MembershipProof, StaticKeypair,
};
use nexus_mesh_core::types::NodeId as MeshNodeId;
use nexus_runtime::load_or_create_device_key;
use nexus_sys::System;
use nexus_sys_real::RealSystem;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

fn store_postcard<T: serde::Serialize>(sys: &RealSystem, key: &str, value: &T) {
    let bytes = postcard::to_allocvec(value).unwrap();
    sys.store_put(key, &bytes).unwrap();
}

fn setup_two_node_network(
    admin_dir: &Path,
    member_dir: &Path,
    root_seed: [u8; 32],
) -> (NodeId, NodeId, PublicKey) {
    let sys_admin = RealSystem::new(admin_dir).unwrap();
    let sys_member = RealSystem::new(member_dir).unwrap();

    let admin_key = load_or_create_device_key(&sys_admin).unwrap();
    let member_key = load_or_create_device_key(&sys_member).unwrap();
    let admin_id = NodeId(admin_key.public().0);
    let member_id = NodeId(member_key.public().0);

    let root_sk = SecretKey::from_seed(root_seed);
    let root_pub = root_sk.public();

    let roster = Roster {
        root: root_pub,
        version: 3,
        devices: vec![
            Device {
                node_id: admin_id,
                name: "admin-box".to_string(),
                role: DeviceRole::Admin,
                added_at: Timestamp(1_700_000_000_000),
            },
            Device {
                node_id: member_id,
                name: "member-phone".to_string(),
                role: DeviceRole::Member,
                added_at: Timestamp(1_700_000_001_000),
            },
        ],
        revoked_agents: Vec::new(),
        web_keys: Vec::new(),
        anchor: None,
    };
    let signed_roster = roster.sign(&root_sk);

    // Admin 持有 root_key + root_pub + SignedRoster
    store_postcard(&sys_admin, "root_key", &root_seed);
    store_postcard(&sys_admin, "root_pub", &root_pub);
    store_postcard(&sys_admin, "roster", &signed_roster);

    // Member 绝不持有 root_key，仅持有 root_pub + SignedRoster
    store_postcard(&sys_member, "root_pub", &root_pub);
    store_postcard(&sys_member, "roster", &signed_roster);

    (admin_id, member_id, root_pub)
}

fn build_ipv4_packet(src: [u8; 4], dst: [u8; 4], proto: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = (20 + payload.len()) as u16;
    let mut pkt = vec![0u8; total_len as usize];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = proto;
    pkt[12..16].copy_from_slice(&src);
    pkt[16..20].copy_from_slice(&dst);
    pkt[20..].copy_from_slice(payload);
    pkt
}

#[test]
fn cli_transport_backend_defaults_to_legacy_and_validates_inputs() {
    // 1. 不传参数时严格保持 Legacy 默认（零破坏）
    let parsed_default = Cli::try_parse_from(["nexus", "daemon"]).unwrap();
    match parsed_default.cmd {
        nexus_cli::Cmd::Daemon { mesh_v2, .. } => {
            assert!(mesh_v2.transport_backend.is_none());
            assert!(mesh_v2.mesh_v2_listen.is_none());
            assert!(mesh_v2.mesh_v2_proxy.is_none());
        }
        other => panic!("unexpected cmd: {other:?}"),
    }
    assert_eq!(
        resolve_transport_backend(None, None).unwrap(),
        TransportBackend::Legacy
    );
    assert_eq!(
        resolve_transport_backend(Some("legacy"), Some("mesh-v2")).unwrap(),
        TransportBackend::Legacy
    );
    assert_eq!(
        resolve_transport_backend(None, Some("mesh-v2")).unwrap(),
        TransportBackend::MeshV2
    );
    assert_eq!(
        resolve_transport_backend(Some("mesh-v2"), None).unwrap(),
        TransportBackend::MeshV2
    );
    assert!(resolve_transport_backend(Some("unknown"), None).is_err());

    // 2. --mesh-v2-peer 解析与非法值拦截
    let (n, a) = parse_mesh_v2_peer("admin-box=127.0.0.1:34500").unwrap();
    assert_eq!(n, "admin-box");
    assert_eq!(a, "127.0.0.1:34500".parse::<SocketAddr>().unwrap());
    assert!(parse_mesh_v2_peer("missing-equals").is_err());
    assert!(parse_mesh_v2_peer("=127.0.0.1:34500").is_err());
    assert!(parse_mesh_v2_peer("node=not-an-addr").is_err());
}

#[test]
fn rfc7748_ed25519_to_x25519_matches_verifying_key_montgomery() {
    for seed_byte in [0x11u8, 0x42, 0x99] {
        let kp = StaticKeypair::from_ed25519_seed_rfc7748([seed_byte; 32]);
        let derived_pub = x25519_public_from_ed25519_pubkey(&kp.node_id().0).unwrap();
        assert_eq!(kp.x25519_public(), derived_pub);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn optin_mesh_v2_uses_real_roster_and_preissued_proof_without_root_key_on_member(
) -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let admin_dir = tmp.path().join("admin");
    let member_dir = tmp.path().join("member");
    std::fs::create_dir_all(&admin_dir)?;
    std::fs::create_dir_all(&member_dir)?;

    let root_seed = [0xA5u8; 32];
    let (_admin_id, _member_id, root_pub) =
        setup_two_node_network(&admin_dir, &member_dir, root_seed);

    // 1. 负向验证：Member 无 root_key 且无 proof 时严格 fail-closed
    let member_opts_no_proof = MeshV2Options {
        backend: TransportBackend::MeshV2,
        ..Default::default()
    };
    let err = resolve_real_mesh_v2_context(&member_dir, &member_opts_no_proof)
        .err()
        .expect("member without proof must fail closed");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    // 2. 负向验证：Admin 拒绝为不在名册里的未知节点签发 proof
    let rogue_err = issue_member_proof(&admin_dir, "rogue-node", 3600).unwrap_err();
    assert_eq!(rogue_err.kind(), io::ErrorKind::PermissionDenied);

    // 3. 负向验证：Member 拿到伪造/错误根签名的 proof 时严格 fail-closed
    let wrong_root_seed = [0x5Au8; 32];
    let member_sys = RealSystem::new(&member_dir)?;
    let member_sk = load_or_create_device_key(&member_sys)?;
    let member_kp = StaticKeypair::from_ed25519_seed_rfc7748(member_sk.to_seed());
    let bad_proof = MembershipProof::issue(
        &wrong_root_seed,
        network_id_from_root_pubkey(&root_pub.0),
        member_kp.node_id(),
        member_kp.x25519_public(),
        1,
        u64::MAX,
    );
    let bad_proof_path = member_dir.join("bad_proof.json");
    save_member_proof_file(&bad_proof_path, &bad_proof)?;
    let bad_opts = MeshV2Options {
        backend: TransportBackend::MeshV2,
        proof_path: Some(bad_proof_path),
        ..Default::default()
    };
    let bad_err = resolve_real_mesh_v2_context(&member_dir, &bad_opts)
        .err()
        .expect("forged proof must fail closed");
    assert_eq!(bad_err.kind(), io::ErrorKind::PermissionDenied);

    // 4. 负向验证：默认构建中非回环监听地址仍被隔离拒绝（不削弱安全边界）
    let pub_opts = MeshV2Options {
        backend: TransportBackend::MeshV2,
        listen_udp: "0.0.0.0:34999".parse().unwrap(),
        ..Default::default()
    };
    let pub_err = MeshV2Handle::start(&admin_dir, &pub_opts)
        .await
        .err()
        .expect("non-loopback listen must be rejected in default build");
    assert_eq!(pub_err.kind(), io::ErrorKind::PermissionDenied);

    // 5. 正向：Admin 为名册中的 member-phone 签发真实根签名 MembershipProof 并落盘到 member 目录
    let member_proof = issue_member_proof(&admin_dir, "member-phone", 3600)?;
    save_member_proof_file(&member_dir.join(DEFAULT_PROOF_FILE), &member_proof)?;

    // 启动 Admin（用真实 root_key + SignedRoster，且开启回环 Mesh v2 原生代理）
    let (tun_admin, tx_admin, _rx_admin) = L3TunInterface::open_virtual(64);
    let admin_opts = MeshV2Options {
        backend: TransportBackend::MeshV2,
        proxy_listen: Some("127.0.0.1:0".parse().unwrap()),
        ..Default::default()
    };
    let admin_handle = MeshV2Handle::start_with_tun(&admin_dir, &admin_opts, tun_admin).await?;
    assert_eq!(admin_handle.roster_version(), 3);
    let admin_udp = admin_handle.mesh_listen_addr();
    let admin_proxy = admin_handle
        .proxy_listen_addr()
        .expect("opt-in proxy should bind loopback");

    // 启动 Member（无 root_key！仅用真实 device_key + SignedRoster + Admin 预签发 proof）
    let (tun_member, _tx_member, mut rx_member) = L3TunInterface::open_virtual(64);
    let mut member_opts = MeshV2Options {
        backend: TransportBackend::MeshV2,
        ..Default::default()
    };
    member_opts
        .peer_endpoints
        .insert("admin-box".to_string(), admin_udp);
    let member_handle = MeshV2Handle::start_with_tun(&member_dir, &member_opts, tun_member).await?;
    assert_eq!(member_handle.roster_version(), 3);

    // 等待双方仅凭名册 Ed25519 公钥派生的 RFC 7748 X25519 密钥完成真实 1-RTT Noise 握手
    let established = timeout(Duration::from_secs(5), async {
        loop {
            let sa = admin_handle.mesh_daemon().status().await;
            let sm = member_handle.mesh_daemon().status().await;
            if sa.established_peers.iter().any(|p| p == "member-phone")
                && sm.established_peers.iter().any(|p| p == "admin-box")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(
        established.is_ok(),
        "admin and member should establish encrypted Mesh v2 session via SignedRoster"
    );

    // 发送真实 L3 IPv4 载荷从 admin-box -> member-phone
    let pkt = build_ipv4_packet(
        admin_handle.virtual_ipv4().octets(),
        member_handle.virtual_ipv4().octets(),
        17,
        b"hello-real-roster-mesh-v2",
    );
    tx_admin.send(pkt.clone()).await.unwrap();
    let got = timeout(Duration::from_secs(3), rx_member.recv())
        .await
        .expect("timeout receiving L3 packet")
        .unwrap();
    assert_eq!(got, pkt);

    // 验证名册驱动的 `.internal` 映射已自动写入 MeshTunnelBridge
    assert_eq!(
        admin_handle
            .mesh_bridge()
            .resolve_internal_ip("member-phone.internal")
            .await,
        Some(IpAddr::V4(member_handle.virtual_ipv4()))
    );

    // 覆写一个本机测试服务地址到 bridge，验证回环原生代理可经真实 MeshTunnelBridge 转发 `.internal` TCP
    let echo = TcpListener::bind("127.0.0.1:0").await?;
    let echo_port = echo.local_addr()?.port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = echo.accept().await {
            let mut b = [0u8; 32];
            if let Ok(n) = s.read(&mut b).await {
                let _ = s.write_all(&b[..n]).await;
            }
        }
    });
    admin_handle
        .mesh_bridge()
        .register_internal_host("svc.admin-box.internal", IpAddr::V4(Ipv4Addr::LOCALHOST))
        .await;

    let mut cli = TcpStream::connect(admin_proxy).await?;
    let req = format!(
        "CONNECT svc.admin-box.internal:{echo_port} HTTP/1.1\r\nHost: svc.admin-box.internal:{echo_port}\r\n\r\n"
    );
    cli.write_all(req.as_bytes()).await?;
    let mut hdr = Vec::new();
    let mut ch = [0u8; 1];
    while !hdr.ends_with(b"\r\n\r\n") && hdr.len() < 4096 {
        cli.read_exact(&mut ch).await?;
        hdr.push(ch[0]);
    }
    assert!(
        String::from_utf8_lossy(&hdr).starts_with("HTTP/1.1 200"),
        "expected 200 Connection Established, got {}",
        String::from_utf8_lossy(&hdr)
    );
    cli.write_all(b"mesh-v2-ok").await?;
    let mut echoed = [0u8; 10];
    cli.read_exact(&mut echoed).await?;
    assert_eq!(&echoed, b"mesh-v2-ok");

    // 过期凭证负向验证：已过期的 proof 必须被拒绝
    let expired_proof = MembershipProof::issue(
        &root_seed,
        network_id_from_root_pubkey(&root_pub.0),
        MeshNodeId(member_kp.node_id().0),
        member_kp.x25519_public(),
        1,
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            - 10_000,
    );
    let exp_path = member_dir.join("expired_proof.json");
    save_member_proof_file(&exp_path, &expired_proof)?;
    let exp_opts = MeshV2Options {
        backend: TransportBackend::MeshV2,
        proof_path: Some(exp_path),
        ..Default::default()
    };
    let exp_err = resolve_real_mesh_v2_context(&member_dir, &exp_opts)
        .err()
        .expect("expired proof must be rejected");
    assert_eq!(exp_err.kind(), io::ErrorKind::PermissionDenied);

    member_handle.shutdown();
    admin_handle.shutdown();
    Ok(())
}
