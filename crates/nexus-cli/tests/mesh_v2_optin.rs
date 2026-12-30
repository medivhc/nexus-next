// covers: R401 F401-1, R405 F405-1, R406 F406-3, R408 F408-1, R413 F413-1, F413-2
//! Mesh v2 主守护进程 opt-in 集成验收测试（全无特权回环 + 虚拟 TUN，不需 root / CAP_NET_ADMIN）。

use std::collections::BTreeMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Parser;
use nexus_cli::mesh_v2::{
    issue_member_proof, load_member_proof_file, resolve_transport_backend, run_mesh_cmd,
    save_member_proof_file, MemberProofFile, MeshCmd, MeshV2Handle, MeshV2Options,
    MeshV2PolicyConfig, TransportBackend, MEMBER_PROOF_FILE_VERSION,
};
use nexus_cli::{Cli, Sink, EXIT_DENIED};
use nexus_core_proto::roster::{Device, DeviceRole, Roster};
use nexus_core_proto::{SecretKey, Timestamp};
use nexus_mesh_core::noise::{
    network_id_from_root_pubkey, x25519_public_from_ed25519_pubkey, MembershipProof, StaticKeypair,
};
use nexus_mesh_core::types::NodeId as MeshNodeId;
use nexus_proxy::outbound::{dial_outbound, OutboundSpec, TargetAddr};
use nexus_proxy_core::dns::DnsUpstream;
use nexus_proxy_core::pipeline::{ExitCandidate, R107HardPolicy};
use nexus_sys::System;
use nexus_sys_real::RealSystem;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

struct BufSink {
    out: Vec<u8>,
    err: Vec<u8>,
}

impl BufSink {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            err: Vec::new(),
        }
    }
    fn out_str(&self) -> String {
        String::from_utf8_lossy(&self.out).into_owned()
    }
    fn err_str(&self) -> String {
        String::from_utf8_lossy(&self.err).into_owned()
    }
}

impl Sink for BufSink {
    fn out(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
    }
    fn err(&mut self, bytes: &[u8]) {
        self.err.extend_from_slice(bytes);
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

struct TwoNodeFixture {
    _root_dir: TempDir,
    admin_dir: std::path::PathBuf,
    member_dir: std::path::PathBuf,
    root_seed: [u8; 32],
    admin_seed: [u8; 32],
    member_seed: [u8; 32],
}

fn setup_two_node_fixture() -> TwoNodeFixture {
    let tmp = TempDir::new().unwrap();
    let admin_dir = tmp.path().join("admin");
    let member_dir = tmp.path().join("member");
    std::fs::create_dir_all(&admin_dir).unwrap();
    std::fs::create_dir_all(&member_dir).unwrap();

    let root_seed = [0x11u8; 32];
    let admin_seed = [0x22u8; 32];
    let member_seed = [0x33u8; 32];

    let root_sk = SecretKey::from_seed(root_seed);
    let root_pub = root_sk.public();
    let admin_pub = SecretKey::from_seed(admin_seed).public();
    let member_pub = SecretKey::from_seed(member_seed).public();

    let roster = Roster {
        root: root_pub,
        version: 7,
        devices: vec![
            Device {
                node_id: nexus_core_proto::NodeId(admin_pub.0),
                name: "admin-hub".to_string(),
                role: DeviceRole::Admin,
                added_at: Timestamp(1_700_000_000_000),
            },
            Device {
                node_id: nexus_core_proto::NodeId(member_pub.0),
                name: "member-phone".to_string(),
                role: DeviceRole::Member,
                added_at: Timestamp(1_700_000_000_001),
            },
        ],
        revoked_agents: Vec::new(),
        web_keys: Vec::new(),
        anchor: None,
    };
    let signed_roster = roster.sign(&root_sk);

    let root_pub_bytes = postcard::to_allocvec(&root_pub).unwrap();
    let root_key_bytes = postcard::to_allocvec(&root_seed).unwrap();
    let roster_bytes = postcard::to_allocvec(&signed_roster).unwrap();

    // Admin holds device_key + root_pub + root_key + signed roster
    let admin_sys = RealSystem::new(&admin_dir).unwrap();
    admin_sys.store_put("device_key", &admin_seed).unwrap();
    admin_sys.store_put("root_pub", &root_pub_bytes).unwrap();
    admin_sys.store_put("root_key", &root_key_bytes).unwrap();
    admin_sys.store_put("roster", &roster_bytes).unwrap();

    // Member holds ONLY device_key + root_pub + signed roster (NO root_key!)
    let member_sys = RealSystem::new(&member_dir).unwrap();
    member_sys.store_put("device_key", &member_seed).unwrap();
    member_sys.store_put("root_pub", &root_pub_bytes).unwrap();
    member_sys.store_put("roster", &roster_bytes).unwrap();
    assert!(member_sys.store_get("root_key").unwrap().is_none());

    TwoNodeFixture {
        _root_dir: tmp,
        admin_dir,
        member_dir,
        root_seed,
        admin_seed,
        member_seed,
    }
}

fn ipv4_checksum(hdr: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in hdr.chunks(2) {
        let word = u16::from_be_bytes([chunk[0], chunk.get(1).copied().unwrap_or(0)]);
        sum += u32::from(word);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn make_ipv4_udp_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len as usize];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let csum = ipv4_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&csum.to_be_bytes());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    pkt
}

fn build_dns_query(tx_id: u16, domain: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    for label in domain.trim_end_matches('.').split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    pkt
}

fn dns_rcode(resp: &[u8]) -> u8 {
    resp[3] & 0x0f
}

fn dns_ancount(resp: &[u8]) -> u16 {
    u16::from_be_bytes([resp[6], resp[7]])
}

fn parse_last_a_answer(resp: &[u8]) -> Option<Ipv4Addr> {
    if dns_ancount(resp) < 1 || resp.len() < 16 {
        return None;
    }
    let tail = &resp[resp.len() - 4..];
    Some(Ipv4Addr::new(tail[0], tail[1], tail[2], tail[3]))
}

fn parse_last_aaaa_answer(resp: &[u8]) -> Option<Ipv6Addr> {
    if dns_ancount(resp) < 1 || resp.len() < 28 {
        return None;
    }
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&resp[resp.len() - 16..]);
    Some(Ipv6Addr::from(bytes))
}

async fn udp_dns_query(server: SocketAddr, query: &[u8]) -> Vec<u8> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(query, server).await.unwrap();
    let mut buf = vec![0u8; 2048];
    let (n, peer) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .expect("dns response timeout")
        .unwrap();
    assert_eq!(peer, server);
    buf.truncate(n);
    buf
}

async fn spawn_echo_server() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            hits_clone.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if stream.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (addr, hits)
}

async fn spawn_mock_socks5_gateway(redirect_to: SocketAddr) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let hits_inner = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                // SOCKS5 greeting
                let mut hdr = [0u8; 2];
                if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
                    return;
                }
                let mut methods = vec![0u8; hdr[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if client.write_all(&[0x05, 0x00]).await.is_err() {
                    return;
                }
                // CONNECT request
                let mut req = [0u8; 4];
                if client.read_exact(&mut req).await.is_err() || req[1] != 0x01 {
                    return;
                }
                match req[3] {
                    0x01 => {
                        let mut skip = [0u8; 6];
                        if client.read_exact(&mut skip).await.is_err() {
                            return;
                        }
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        if client.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        let mut skip = vec![0u8; len[0] as usize + 2];
                        if client.read_exact(&mut skip).await.is_err() {
                            return;
                        }
                    }
                    0x04 => {
                        let mut skip = [0u8; 18];
                        if client.read_exact(&mut skip).await.is_err() {
                            return;
                        }
                    }
                    _ => return,
                }
                let Ok(mut upstream) = TcpStream::connect(redirect_to).await else {
                    return;
                };
                hits_inner.fetch_add(1, Ordering::SeqCst);
                if client
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    (addr, hits)
}

async fn http_connect_status(proxy_addr: SocketAddr, host: &str, port: u16) -> (String, TcpStream) {
    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    let mut byte = [0u8; 1];
    while !resp.ends_with(b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut byte))
            .await
            .expect("http connect response timeout")
            .unwrap();
        if n == 0 {
            break;
        }
        resp.push(byte[0]);
    }
    (String::from_utf8_lossy(&resp).into_owned(), stream)
}

#[test]
fn default_backend_is_legacy_and_cli_parsing_matrix() {
    let default_mesh = nexus_cli::daemon::MeshOptions::default();
    assert_eq!(default_mesh.mesh_v2.backend, TransportBackend::Legacy);
    assert_eq!(default_mesh.mesh_v2.min_epoch, 1);

    assert_eq!(
        resolve_transport_backend(None, None).unwrap(),
        TransportBackend::Legacy
    );
    assert_eq!(
        resolve_transport_backend(None, Some("mesh-v2")).unwrap(),
        TransportBackend::MeshV2
    );
    assert_eq!(
        resolve_transport_backend(Some("legacy"), Some("mesh-v2")).unwrap(),
        TransportBackend::Legacy
    );
    assert!(resolve_transport_backend(Some("bogus"), None).is_err());

    // Default daemon CLI parses cleanly with zero mesh-v2 flags
    Cli::try_parse_from(["nexus", "daemon"]).expect("default daemon parses");

    // Full opt-in mesh-v2 daemon flags parse cleanly
    Cli::try_parse_from([
        "nexus",
        "daemon",
        "--transport-backend",
        "mesh-v2",
        "--mesh-v2-listen",
        "127.0.0.1:0",
        "--mesh-v2-proof",
        "/tmp/proof.json",
        "--mesh-v2-proxy",
        "127.0.0.1:1081",
        "--mesh-v2-dns",
        "127.0.0.1:5354",
        "--mesh-v2-peer",
        "admin-hub=127.0.0.1:41000",
        "--mesh-v2-introducer",
        "admin-hub",
        "--mesh-v2-min-epoch",
        "2",
    ])
    .expect("mesh-v2 daemon flags parse");

    // Admin issue-proof CLI parses cleanly
    Cli::try_parse_from([
        "nexus",
        "mesh",
        "issue-proof",
        "member-phone",
        "--ttl-secs",
        "3600",
        "--epoch",
        "2",
        "-o",
        "/tmp/member_proof.json",
        "--json",
    ])
    .expect("nexus mesh issue-proof parses");

    // autostart argument validation accepts opt-in mesh-v2 flags
    nexus_cli::autostart::validate_daemon_args(&[
        "--transport-backend".to_string(),
        "mesh-v2".to_string(),
        "--mesh-v2-listen".to_string(),
        "127.0.0.1:0".to_string(),
    ])
    .expect("autostart accepts mesh-v2 daemon flags");
}

#[tokio::test]
async fn real_admin_and_member_without_root_key_issue_proof_handshake_and_l3_data() {
    let fx = setup_two_node_fixture();
    let proof_path = fx.member_dir.join("mesh_v2_proof.json");

    // Agent credential MUST be refused from issuing proofs
    let mut agent_sink = BufSink::new();
    let agent_code = run_mesh_cmd(
        &fx.admin_dir,
        true,
        &MeshCmd::IssueProof {
            target: "member-phone".to_string(),
            ttl_secs: 3600,
            epoch: 1,
            out: Some(proof_path.clone()),
            json: true,
        },
        &mut agent_sink,
    );
    assert_eq!(agent_code, EXIT_DENIED);
    assert!(!proof_path.exists());

    // Rogue unlisted device MUST be refused
    let mut rogue_sink = BufSink::new();
    let rogue_code = run_mesh_cmd(
        &fx.admin_dir,
        false,
        &MeshCmd::IssueProof {
            target: "rogue-device".to_string(),
            ttl_secs: 3600,
            epoch: 1,
            out: Some(proof_path.clone()),
            json: true,
        },
        &mut rogue_sink,
    );
    assert_eq!(rogue_code, EXIT_DENIED);
    assert!(!proof_path.exists());

    // Member (no root_key) MUST be refused from issuing proofs
    let mut member_issue_sink = BufSink::new();
    let member_issue_code = run_mesh_cmd(
        &fx.member_dir,
        false,
        &MeshCmd::IssueProof {
            target: "member-phone".to_string(),
            ttl_secs: 3600,
            epoch: 1,
            out: Some(proof_path.clone()),
            json: true,
        },
        &mut member_issue_sink,
    );
    assert_eq!(member_issue_code, EXIT_DENIED);

    // Admin issues proof for enrolled member-phone
    let mut sink = BufSink::new();
    let code = run_mesh_cmd(
        &fx.admin_dir,
        false,
        &MeshCmd::IssueProof {
            target: "member-phone".to_string(),
            ttl_secs: 3600,
            epoch: 1,
            out: Some(proof_path.clone()),
            json: true,
        },
        &mut sink,
    );
    assert_eq!(code, 0, "stderr: {}", sink.err_str());
    assert!(sink.out_str().contains("\"device\":\"member-phone\""));
    assert!(proof_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&proof_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "proof file must be written with 0600 permissions"
        );
    }

    // Start Admin (has root_key) and Member (NO root_key, uses issued proof file)
    let admin_opts = MeshV2Options {
        backend: TransportBackend::MeshV2,
        listen_udp: Some("127.0.0.1:0".parse().unwrap()),
        ..Default::default()
    };
    let (mut admin_handle, mut admin_vtun) =
        MeshV2Handle::start_with_virtual_tun(&fx.admin_dir, &admin_opts)
            .await
            .unwrap();
    assert_eq!(admin_handle.roster_version(), 7);

    let mut member_peers = BTreeMap::new();
    member_peers.insert("admin-hub".to_string(), admin_handle.listen_addr());
    let member_opts = MeshV2Options {
        backend: TransportBackend::MeshV2,
        listen_udp: Some("127.0.0.1:0".parse().unwrap()),
        proof_file: Some(proof_path),
        peers: member_peers,
        ..Default::default()
    };
    let (mut member_handle, mut member_vtun) =
        MeshV2Handle::start_with_virtual_tun(&fx.member_dir, &member_opts)
            .await
            .unwrap();

    // Wait for Noise_IKpsk2 handshake completion
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    loop {
        let a_st = admin_handle.mesh_daemon().status().await;
        let m_st = member_handle.mesh_daemon().status().await;
        if a_st.established_peers == vec!["member-phone".to_string()]
            && m_st.established_peers == vec!["admin-hub".to_string()]
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "handshake timed out: admin={:?}, member={:?}",
            a_st.established_peers,
            m_st.established_peers
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Bidirectional L3 IPv4 packet delivery through Virtual TUN -> MeshDaemon
    let admin_v4 = Ipv4Addr::from(admin_handle.virtual_address().ipv4.0);
    let member_v4 = Ipv4Addr::from(member_handle.virtual_address().ipv4.0);
    let pkt_m2a = make_ipv4_udp_packet(member_v4, admin_v4, 40001, 40002, b"mesh-v2-m2a-ok");
    member_vtun.tx.send(pkt_m2a).await.unwrap();
    let rx_on_admin = tokio::time::timeout(Duration::from_secs(2), admin_vtun.rx.recv())
        .await
        .expect("admin should receive L3 packet from member")
        .expect("admin virtual tun open");
    assert_eq!(&rx_on_admin[28..], b"mesh-v2-m2a-ok");

    let pkt_a2m = make_ipv4_udp_packet(admin_v4, member_v4, 40002, 40001, b"mesh-v2-a2m-ok");
    admin_vtun.tx.send(pkt_a2m).await.unwrap();
    let rx_on_member = tokio::time::timeout(Duration::from_secs(2), member_vtun.rx.recv())
        .await
        .expect("member should receive L3 packet from admin")
        .expect("member virtual tun open");
    assert_eq!(&rx_on_member[28..], b"mesh-v2-a2m-ok");

    admin_handle.shutdown().await;
    member_handle.shutdown().await;
}

#[tokio::test]
async fn negative_auth_fail_closed_matrix() {
    let fx = setup_two_node_fixture();
    let root_pub = SecretKey::from_seed(fx.root_seed).public();
    let net_id = network_id_from_root_pubkey(&root_pub.0);
    let member_kp = StaticKeypair::from_ed25519_seed_rfc7748(fx.member_seed);

    // (a) Member without proof file -> PermissionDenied
    let opts_missing = MeshV2Options {
        backend: TransportBackend::MeshV2,
        listen_udp: Some("127.0.0.1:0".parse().unwrap()),
        ..Default::default()
    };
    let err = MeshV2Handle::start(&fx.member_dir, &opts_missing)
        .await
        .err()
        .expect("member without proof must fail closed");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    // (b) Expired proof -> PermissionDenied
    let expired_path = fx.member_dir.join("expired.json");
    let expired_proof = MembershipProof::issue(
        &fx.root_seed,
        net_id,
        member_kp.node_id(),
        member_kp.x25519_public(),
        1,
        unix_now_ms().saturating_sub(5_000),
    );
    save_member_proof_file(
        &expired_path,
        &MemberProofFile {
            version: MEMBER_PROOF_FILE_VERSION,
            device_name: "member-phone".into(),
            node_id_hex: String::new(),
            root_pub_hex: hex::encode(root_pub.0),
            proof: expired_proof,
        },
    )
    .unwrap();
    let err = MeshV2Handle::start(
        &fx.member_dir,
        &MeshV2Options {
            backend: TransportBackend::MeshV2,
            listen_udp: Some("127.0.0.1:0".parse().unwrap()),
            proof_file: Some(expired_path),
            ..Default::default()
        },
    )
    .await
    .err()
    .expect("expired proof must fail closed");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    // (c) Proof signed by wrong root key -> PermissionDenied
    let wrong_root_seed = [0x99u8; 32];
    let wrong_sig_path = fx.member_dir.join("wrong_sig.json");
    let wrong_sig_proof = MembershipProof::issue(
        &wrong_root_seed,
        net_id,
        member_kp.node_id(),
        member_kp.x25519_public(),
        1,
        unix_now_ms() + 60_000,
    );
    save_member_proof_file(
        &wrong_sig_path,
        &MemberProofFile {
            version: MEMBER_PROOF_FILE_VERSION,
            device_name: "member-phone".into(),
            node_id_hex: String::new(),
            root_pub_hex: hex::encode(root_pub.0),
            proof: wrong_sig_proof,
        },
    )
    .unwrap();
    let err = MeshV2Handle::start(
        &fx.member_dir,
        &MeshV2Options {
            backend: TransportBackend::MeshV2,
            listen_udp: Some("127.0.0.1:0".parse().unwrap()),
            proof_file: Some(wrong_sig_path),
            ..Default::default()
        },
    )
    .await
    .err()
    .expect("wrong root signature must fail closed");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    // (d) Valid epoch=1 proof rejected when min_epoch=2
    let valid_ep1 = issue_member_proof(&fx.admin_dir, "member-phone", 3600, 1).unwrap();
    let valid_ep1_path = fx.member_dir.join("ep1.json");
    save_member_proof_file(&valid_ep1_path, &valid_ep1).unwrap();
    let err = MeshV2Handle::start(
        &fx.member_dir,
        &MeshV2Options {
            backend: TransportBackend::MeshV2,
            listen_udp: Some("127.0.0.1:0".parse().unwrap()),
            proof_file: Some(valid_ep1_path.clone()),
            min_epoch: 2,
            ..Default::default()
        },
    )
    .await
    .err()
    .expect("stale epoch proof must fail closed");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    // (e) Non-loopback listen_udp rejected by default loopback quarantine
    let err = MeshV2Handle::start(
        &fx.member_dir,
        &MeshV2Options {
            backend: TransportBackend::MeshV2,
            listen_udp: Some("0.0.0.0:0".parse().unwrap()),
            proof_file: Some(valid_ep1_path.clone()),
            ..Default::default()
        },
    )
    .await
    .err()
    .expect("non-loopback listen must be quarantined in default build");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    // (f) Non-loopback proxy_listen / dns_listen rejected with InvalidInput
    let err = MeshV2Handle::start(
        &fx.member_dir,
        &MeshV2Options {
            backend: TransportBackend::MeshV2,
            listen_udp: Some("127.0.0.1:0".parse().unwrap()),
            proof_file: Some(valid_ep1_path.clone()),
            proxy_listen: Some("0.0.0.0:1081".parse().unwrap()),
            ..Default::default()
        },
    )
    .await
    .err()
    .expect("non-loopback proxy must fail");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    let err = MeshV2Handle::start(
        &fx.member_dir,
        &MeshV2Options {
            backend: TransportBackend::MeshV2,
            listen_udp: Some("127.0.0.1:0".parse().unwrap()),
            proof_file: Some(valid_ep1_path.clone()),
            dns_listen: Some("0.0.0.0:5354".parse().unwrap()),
            ..Default::default()
        },
    )
    .await
    .err()
    .expect("non-loopback dns must fail");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // (g) Unknown introducer or self-introducer rejected
    let err = MeshV2Handle::start(
        &fx.member_dir,
        &MeshV2Options {
            backend: TransportBackend::MeshV2,
            listen_udp: Some("127.0.0.1:0".parse().unwrap()),
            proof_file: Some(valid_ep1_path.clone()),
            introducers: vec!["ghost-introducer".into()],
            ..Default::default()
        },
    )
    .await
    .err()
    .expect("unknown introducer must fail");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    let err = MeshV2Handle::start(
        &fx.member_dir,
        &MeshV2Options {
            backend: TransportBackend::MeshV2,
            listen_udp: Some("127.0.0.1:0".parse().unwrap()),
            proof_file: Some(valid_ep1_path),
            introducers: vec!["member-phone".into()],
            ..Default::default()
        },
    )
    .await
    .err()
    .expect("self introducer must fail");
    assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

    // (h) Tampered SignedRoster signature -> PermissionDenied
    let tampered_dir = TempDir::new().unwrap();
    let tampered_sys = RealSystem::new(tampered_dir.path()).unwrap();
    tampered_sys
        .store_put("device_key", &fx.admin_seed)
        .unwrap();
    tampered_sys
        .store_put("root_pub", &postcard::to_allocvec(&root_pub).unwrap())
        .unwrap();
    let mut bad_roster = std::fs::read(fx.admin_dir.join("roster.bin")).unwrap();
    let last = bad_roster.len() - 1;
    bad_roster[last] ^= 0xff;
    tampered_sys.store_put("roster", &bad_roster).unwrap();
    let err = MeshV2Handle::start(
        tampered_dir.path(),
        &MeshV2Options {
            backend: TransportBackend::MeshV2,
            listen_udp: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        },
    )
    .await
    .err()
    .expect("tampered roster signature must fail closed");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    // (i) Local device_key not in verified SignedRoster -> PermissionDenied
    let outsider_dir = TempDir::new().unwrap();
    let outsider_sys = RealSystem::new(outsider_dir.path()).unwrap();
    outsider_sys.store_put("device_key", &[0x77u8; 32]).unwrap();
    outsider_sys
        .store_put("root_pub", &postcard::to_allocvec(&root_pub).unwrap())
        .unwrap();
    outsider_sys
        .store_put(
            "roster",
            &std::fs::read(fx.admin_dir.join("roster.bin")).unwrap(),
        )
        .unwrap();
    let err = MeshV2Handle::start(
        outsider_dir.path(),
        &MeshV2Options {
            backend: TransportBackend::MeshV2,
            listen_udp: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        },
    )
    .await
    .err()
    .expect("outsider device_key must fail closed");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
}

#[tokio::test]
async fn live_revocation_and_min_epoch_drops_session_and_rejects_rehandshake() {
    let fx = setup_two_node_fixture();
    let ep1 = issue_member_proof(&fx.admin_dir, "member-phone", 3600, 1).unwrap();
    let ep1_path = fx.member_dir.join("ep1.json");
    save_member_proof_file(&ep1_path, &ep1).unwrap();
    let loaded = load_member_proof_file(&ep1_path).unwrap();
    assert_eq!(loaded.proof.epoch, 1);

    let (mut admin_handle, mut admin_vtun) = MeshV2Handle::start_with_virtual_tun(
        &fx.admin_dir,
        &MeshV2Options {
            backend: TransportBackend::MeshV2,
            listen_udp: Some("127.0.0.1:0".parse().unwrap()),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Update Admin's own proof to epoch=2 so Admin stays valid when min_epoch bumps to 2
    let admin_ep2 = issue_member_proof(&fx.admin_dir, "admin-hub", 3600, 2).unwrap();
    admin_handle
        .mesh_daemon()
        .update_local_proof(admin_ep2.proof)
        .await
        .unwrap();

    let mut peers = BTreeMap::new();
    peers.insert("admin-hub".into(), admin_handle.listen_addr());
    let (mut member_handle, member_vtun) = MeshV2Handle::start_with_virtual_tun(
        &fx.member_dir,
        &MeshV2Options {
            backend: TransportBackend::MeshV2,
            listen_udp: Some("127.0.0.1:0".parse().unwrap()),
            proof_file: Some(ep1_path),
            peers,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    // Wait for session establishment
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    loop {
        if admin_handle.mesh_daemon().status().await.established_peers
            == vec!["member-phone".to_string()]
        {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Bump min_epoch to 2 -> Member's epoch=1 session is evicted immediately and cannot reconnect
    let dropped = admin_handle.update_min_epoch_and_revoke(2, &[]).await;
    assert_eq!(dropped, 1);
    assert!(admin_handle
        .mesh_daemon()
        .status()
        .await
        .established_peers
        .is_empty());

    let admin_v4 = Ipv4Addr::from(admin_handle.virtual_address().ipv4.0);
    let member_v4 = Ipv4Addr::from(member_handle.virtual_address().ipv4.0);
    member_vtun
        .tx
        .send(make_ipv4_udp_packet(
            member_v4, admin_v4, 41001, 41002, b"dropped",
        ))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(400), admin_vtun.rx.recv())
            .await
            .is_err(),
        "stale epoch=1 member must not deliver packets"
    );

    // Issue epoch=2 proof to Member and hot-update -> reconnects!
    let member_ep2 = issue_member_proof(&fx.admin_dir, "member-phone", 3600, 2).unwrap();
    member_handle
        .mesh_daemon()
        .update_local_proof(member_ep2.proof)
        .await
        .unwrap();
    let _ = member_handle.update_min_epoch_and_revoke(2, &[]).await;

    let deadline2 = tokio::time::Instant::now() + Duration::from_secs(4);
    loop {
        if admin_handle.mesh_daemon().status().await.established_peers
            == vec!["member-phone".to_string()]
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline2,
            "member with re-issued epoch=2 proof should reconnect"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Explicitly revoke member NodeId -> immediately dropped & blocked permanently
    let member_id = member_handle.mesh_daemon().node_id();
    let dropped2 = admin_handle
        .update_min_epoch_and_revoke(2, &[member_id])
        .await;
    assert_eq!(dropped2, 1);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(admin_handle
        .mesh_daemon()
        .status()
        .await
        .established_peers
        .is_empty());

    admin_handle.shutdown().await;
    member_handle.shutdown().await;
}

#[tokio::test]
async fn split_dns_magicdns_fakeip_tun_splitter_and_internal_bridge_e2e() {
    let fx = setup_two_node_fixture();
    let (echo_addr, echo_hits) = spawn_echo_server().await;

    // Mock loopback UDP upstream DNS that answers HTTPS(65) queries with a synthetic RR
    let upstream_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream_sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = upstream_sock.recv_from(&mut buf).await {
            if n < 12 {
                continue;
            }
            let mut resp = buf[..n].to_vec();
            resp[2] = 0x81;
            resp[3] = 0x80; // QR=1, NOERROR
            resp[6] = 0;
            resp[7] = 1; // ANCOUNT=1
                         // Append minimal HTTPS(65) answer pointing to QNAME at offset 12
            resp.extend_from_slice(&[
                0xc0, 0x0c, 0x00, 65, 0x00, 0x01, 0, 0, 0, 30, 0x00, 0x03, 0, 1, 0,
            ]);
            let _ = upstream_sock.send_to(&resp, peer).await;
        }
    });

    let mut policy = MeshV2PolicyConfig::default();
    policy
        .internal_host_overrides
        .insert("member-phone.internal".to_string(), echo_addr.ip());

    let opts = MeshV2Options {
        backend: TransportBackend::MeshV2,
        listen_udp: Some("127.0.0.1:0".parse().unwrap()),
        dns_listen: Some("127.0.0.1:0".parse().unwrap()),
        proxy_listen: Some("127.0.0.1:0".parse().unwrap()),
        dns_upstreams: vec![DnsUpstream::Udp(upstream_addr.to_string())],
        policy,
        ..Default::default()
    };

    let (mut handle, mut vtun) = MeshV2Handle::start_with_virtual_tun(&fx.admin_dir, &opts)
        .await
        .unwrap();
    let dns_addr = handle.dns_listen_addr().expect("dns server bound");
    let proxy_addr = handle.proxy_listen_addr().expect("proxy engine bound");

    // 1. MagicDNS A & AAAA for enrolled member-phone.internal match deterministic VirtualIpAllocator
    let member_node_id = MeshNodeId(SecretKey::from_seed(fx.member_seed).public().0);
    let expected_member_addr = handle.mesh_daemon().ipam().get(&member_node_id).unwrap();
    let expected_v4 = Ipv4Addr::from(expected_member_addr.ipv4.0);
    let expected_v6 = Ipv6Addr::from(expected_member_addr.ipv6.0);

    let ans_a = udp_dns_query(
        dns_addr,
        &build_dns_query(0x1001, "member-phone.internal", 1),
    )
    .await;
    assert_eq!(dns_rcode(&ans_a), 0);
    assert_eq!(parse_last_a_answer(&ans_a), Some(expected_v4));

    let ans_aaaa = udp_dns_query(
        dns_addr,
        &build_dns_query(0x1002, "member-phone.internal", 28),
    )
    .await;
    assert_eq!(dns_rcode(&ans_aaaa), 0);
    assert_eq!(parse_last_aaaa_answer(&ans_aaaa), Some(expected_v6));

    // 2. Unknown .internal returns NXDOMAIN (RCODE=3)
    let ans_nx = udp_dns_query(dns_addr, &build_dns_query(0x1003, "ghost.internal", 1)).await;
    assert_eq!(dns_rcode(&ans_nx), 3);

    // 3. External domain allocates DualStackFakeIpPool IPv4 (198.18.0.0/15) & IPv6 (fc00::/18)
    let ans_fake_v4 =
        udp_dns_query(dns_addr, &build_dns_query(0x1004, "app.example.test", 1)).await;
    let fake_v4 = parse_last_a_answer(&ans_fake_v4).expect("FakeIPv4 A answer");
    assert_eq!(fake_v4.octets()[0], 198);
    assert!(fake_v4.octets()[1] == 18 || fake_v4.octets()[1] == 19);

    let ans_fake_v6 =
        udp_dns_query(dns_addr, &build_dns_query(0x1005, "app.example.test", 28)).await;
    let fake_v6 = parse_last_aaaa_answer(&ans_fake_v6).expect("FakeIPv6 AAAA answer");
    assert_eq!(fake_v6.segments()[0], 0xfc00);

    {
        let pool = handle.fake_ip_pool().read().await;
        assert_eq!(pool.lookup_v4(fake_v4.octets()), Some("app.example.test"));
        assert_eq!(pool.lookup_v6(fake_v6.octets()), Some("app.example.test"));
    }

    // 4. Non-A/AAAA HTTPS(65) query is forwarded intact to mock loopback upstream DNS
    let ans_https = udp_dns_query(dns_addr, &build_dns_query(0x1006, "app.example.test", 65)).await;
    assert_eq!(dns_rcode(&ans_https), 0);
    assert_eq!(dns_ancount(&ans_https), 1);

    // 5. Virtual TUN L3 UDP :53 packet -> ipstack -> SplitDnsServer -> reply packet back out of Virtual TUN!
    let local_v4 = Ipv4Addr::from(handle.virtual_address().ipv4.0);
    let dns_query_pkt = build_dns_query(0x2002, "member-phone.internal", 1);
    let raw_tun_dns = make_ipv4_udp_packet(
        local_v4,
        Ipv4Addr::new(100, 64, 0, 1),
        55055,
        53,
        &dns_query_pkt,
    );
    vtun.tx.send(raw_tun_dns).await.unwrap();
    let reply_pkt = tokio::time::timeout(Duration::from_secs(2), vtun.rx.recv())
        .await
        .expect("TUN DNS reply timeout")
        .expect("virtual tun open");
    assert!(reply_pkt.len() > 28);
    let dns_payload = &reply_pkt[28..];
    assert_eq!(&dns_payload[0..2], &0x2002u16.to_be_bytes());
    assert_eq!(parse_last_a_answer(dns_payload), Some(expected_v4));

    // 6. SOCKS5 ATYP=0x03 domain target to member-phone.internal bridges through MeshTunnelBridge -> echo server
    let mut s5 = dial_outbound(
        &OutboundSpec::Socks5 {
            addr: proxy_addr,
            username: None,
            password: None,
        },
        &TargetAddr::new("member-phone.internal", echo_addr.port()),
    )
    .await
    .unwrap();
    s5.write_all(b"ping-internal").await.unwrap();
    let mut echoed = [0u8; 13];
    s5.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping-internal");
    assert_eq!(echo_hits.load(Ordering::SeqCst), 1);

    handle.shutdown().await;
}

#[tokio::test]
async fn unified_policy_r107_and_reject_fail_closed() {
    let fx = setup_two_node_fixture();
    let (echo_addr, echo_hits) = spawn_echo_server().await;
    let (honeypot_addr, honeypot_hits) = spawn_echo_server().await;
    let (exit_gw_addr, exit_gw_hits) = spawn_mock_socks5_gateway(echo_addr).await;

    let mut policy = MeshV2PolicyConfig {
        global_reject_suffixes: vec!["blocked.test".into(), "blocked.internal".into()],
        ..Default::default()
    };
    policy.r107_policies.insert(
        "jp-fixed".into(),
        R107HardPolicy {
            name: "jp-fixed".into(),
            fixed_exit: Some("exit-jp-1".into()),
            region: Some("jp".into()),
            require_stable_egress: true,
        },
    );
    policy.r107_policies.insert(
        "us-missing".into(),
        R107HardPolicy {
            name: "us-missing".into(),
            fixed_exit: Some("exit-us-offline".into()),
            region: Some("us".into()),
            require_stable_egress: true,
        },
    );
    policy
        .global_r107_domain_rules
        .push(("r107-ok.test".into(), "jp-fixed".into()));
    policy
        .global_r107_domain_rules
        .push(("r107-fail.test".into(), "us-missing".into()));
    policy.exit_candidates.push(ExitCandidate {
        id: "exit-jp-1".into(),
        region: "jp".into(),
        stable_egress: true,
        healthy: true,
        rtt_ms: 25,
    });
    policy.exit_candidates.push(ExitCandidate {
        id: "exit-us-offline".into(),
        region: "us".into(),
        stable_egress: true,
        healthy: false,
        rtt_ms: 15,
    });
    policy.exit_gateways.insert(
        "exit-jp-1".into(),
        OutboundSpec::Socks5 {
            addr: exit_gw_addr,
            username: None,
            password: None,
        },
    );
    // Deliberately point default_action at DIRECT to prove R107 NEVER leaks to Direct on failure!
    policy.default_action = "DIRECT".into();

    let (mut handle, _vtun) = MeshV2Handle::start_with_virtual_tun(
        &fx.admin_dir,
        &MeshV2Options {
            backend: TransportBackend::MeshV2,
            listen_udp: Some("127.0.0.1:0".parse().unwrap()),
            proxy_listen: Some("127.0.0.1:0".parse().unwrap()),
            policy,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let proxy_addr = handle.proxy_listen_addr().unwrap();

    // 1. Healthy R107 fixed_exit succeeds via MeshTunnelBridge exit gateway
    let (status_ok, mut stream_ok) = http_connect_status(proxy_addr, "api.r107-ok.test", 443).await;
    assert!(status_ok.starts_with("HTTP/1.1 200"), "got: {status_ok}");
    stream_ok.write_all(b"r107-pass").await.unwrap();
    let mut buf = [0u8; 9];
    stream_ok.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"r107-pass");
    assert_eq!(exit_gw_hits.load(Ordering::SeqCst), 1);
    assert_eq!(echo_hits.load(Ordering::SeqCst), 1);

    // 2. Unhealthy/missing R107 exit MUST fail closed (403 Forbidden, zero direct leak!)
    let (status_fail, _) =
        http_connect_status(proxy_addr, "secret.r107-fail.test", honeypot_addr.port()).await;
    assert!(
        status_fail.starts_with("HTTP/1.1 403"),
        "got: {status_fail}"
    );
    assert_eq!(honeypot_hits.load(Ordering::SeqCst), 0);

    // SOCKS5 to failed R107 domain MUST close immediately with 0 echoed bytes
    let mut s5_fail = dial_outbound(
        &OutboundSpec::Socks5 {
            addr: proxy_addr,
            username: None,
            password: None,
        },
        &TargetAddr::new("secret.r107-fail.test", honeypot_addr.port()),
    )
    .await
    .unwrap();
    let _ = s5_fail.write_all(b"must-not-leak").await;
    let mut rx_buf = [0u8; 16];
    let n = s5_fail.read(&mut rx_buf).await.unwrap_or(0);
    assert_eq!(n, 0, "failed R107 SOCKS5 must fail closed with 0 bytes");
    assert_eq!(honeypot_hits.load(Ordering::SeqCst), 0);

    // 3. Layer 0 global_reject_suffixes blocks both external & .internal domains
    let (status_blk1, _) = http_connect_status(proxy_addr, "ads.blocked.test", 80).await;
    assert!(
        status_blk1.starts_with("HTTP/1.1 403"),
        "got: {status_blk1}"
    );
    let (status_blk2, _) = http_connect_status(proxy_addr, "blocked.internal", 80).await;
    assert!(
        status_blk2.starts_with("HTTP/1.1 403"),
        "got: {status_blk2}"
    );

    // 4. Unregistered .internal host is rejected fail-closed by MeshTunnelBridge
    let (status_ghost, _) = http_connect_status(proxy_addr, "unregistered.internal", 80).await;
    assert!(
        status_ghost.starts_with("HTTP/1.1 403") || status_ghost.starts_with("HTTP/1.1 502"),
        "got: {status_ghost}"
    );

    handle.shutdown().await;
}

#[tokio::test]
async fn clean_shutdown_neuters_proxy_and_magicdns_and_closes_virtual_tun() {
    let fx = setup_two_node_fixture();
    let (echo_addr, _) = spawn_echo_server().await;
    let mut policy = MeshV2PolicyConfig::default();
    policy
        .internal_host_overrides
        .insert("member-phone.internal".to_string(), echo_addr.ip());

    let (mut handle, mut vtun) = MeshV2Handle::start_with_virtual_tun(
        &fx.admin_dir,
        &MeshV2Options {
            backend: TransportBackend::MeshV2,
            listen_udp: Some("127.0.0.1:0".parse().unwrap()),
            dns_listen: Some("127.0.0.1:0".parse().unwrap()),
            proxy_listen: Some("127.0.0.1:0".parse().unwrap()),
            policy,
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let dns_addr = handle.dns_listen_addr().unwrap();
    let proxy_addr = handle.proxy_listen_addr().unwrap();

    // Before shutdown: MagicDNS resolves member-phone.internal & proxy connects
    let pre_dns = udp_dns_query(
        dns_addr,
        &build_dns_query(0x3001, "member-phone.internal", 1),
    )
    .await;
    assert_eq!(dns_rcode(&pre_dns), 0);
    let (pre_http, _) =
        http_connect_status(proxy_addr, "member-phone.internal", echo_addr.port()).await;
    assert!(pre_http.starts_with("HTTP/1.1 200"), "got: {pre_http}");

    // Clean shutdown
    handle.shutdown().await;

    // Virtual TUN channel closes cleanly (splitter task exited and dropped tx)
    let closed = tokio::time::timeout(Duration::from_secs(2), vtun.rx.recv())
        .await
        .expect("virtual tun rx should close on shutdown");
    assert!(closed.is_none());

    // MagicDNS table cleared -> member-phone.internal now fails closed with NXDOMAIN
    let post_dns = udp_dns_query(
        dns_addr,
        &build_dns_query(0x3002, "member-phone.internal", 1),
    )
    .await;
    assert_eq!(dns_rcode(&post_dns), 3);

    // Proxy engine neutered fail-closed -> HTTP CONNECT rejected with 403/502
    let (post_http, _) =
        http_connect_status(proxy_addr, "member-phone.internal", echo_addr.port()).await;
    assert!(
        post_http.starts_with("HTTP/1.1 403") || post_http.starts_with("HTTP/1.1 502"),
        "proxy must fail closed after shutdown, got: {post_http}"
    );
}

#[test]
fn rfc7748_pubkey_conversion_is_consistent_with_static_keypair() {
    let kp = StaticKeypair::from_ed25519_seed_rfc7748([0x42u8; 32]);
    let derived = x25519_public_from_ed25519_pubkey(&kp.node_id().0).unwrap();
    assert_eq!(kp.x25519_public(), derived);
}

mod hex {
    pub fn encode(bytes: [u8; 32]) -> String {
        const H: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(64);
        for b in bytes {
            s.push(H[(b >> 4) as usize] as char);
            s.push(H[(b & 0x0f) as usize] as char);
        }
        s
    }
}
