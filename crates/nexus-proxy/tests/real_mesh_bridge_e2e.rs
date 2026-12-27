// covers: R107
// covers: R406 F406-3
// covers: R407 F407-1
// covers: R408 F408-1

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use nexus_proxy::health::HealthCache;
use nexus_proxy::listener::NativeProxyEngine;
use nexus_proxy::mesh_bridge::{is_mesh_virtual_ip, mesh_v4, mesh_v6, MeshTunnelBridge};
use nexus_proxy::outbound::{OutboundSpec, SsCipher};
use nexus_proxy_core::pipeline::{ExitCandidate, R107HardPolicy, UnifiedPolicyEngine};
use nexus_proxy_core::rules::CompiledRuleEngine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn spawn_echo_server(prefix: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 128];
                if let Ok(n) = s.read(&mut buf).await {
                    let mut out = Vec::with_capacity(prefix.len() + 1 + n);
                    out.extend_from_slice(prefix);
                    out.push(b':');
                    out.extend_from_slice(&buf[..n]);
                    let _ = s.write_all(&out).await;
                }
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

/// Real forwarding SOCKS5 exit gateway representing a remote Mesh exit node's egress daemon.
async fn spawn_mesh_exit_socks5_gateway() -> (SocketAddr, Arc<Mutex<usize>>) {
    let hits = Arc::new(Mutex::new(0usize));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits_bg = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            *hits_bg.lock().unwrap() += 1;
            tokio::spawn(async move {
                let mut greet = [0u8; 2];
                if client.read_exact(&mut greet).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; greet[1] as usize];
                if client.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if client.write_all(&[0x05, 0x00]).await.is_err() {
                    return;
                }
                let mut hdr = [0u8; 4];
                if client.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let host = match hdr[3] {
                    0x01 => {
                        let mut ip = [0u8; 4];
                        if client.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        IpAddr::V4(Ipv4Addr::from(ip)).to_string()
                    }
                    0x03 => {
                        let mut l = [0u8; 1];
                        if client.read_exact(&mut l).await.is_err() {
                            return;
                        }
                        let mut d = vec![0u8; l[0] as usize];
                        if client.read_exact(&mut d).await.is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&d).into_owned()
                    }
                    _ => return,
                };
                let mut port_b = [0u8; 2];
                if client.read_exact(&mut port_b).await.is_err() {
                    return;
                }
                let port = u16::from_be_bytes(port_b);
                // In this loopback test, the exit gateway maps external domain "bank.jp.test"
                // directly to the loopback target port while preserving TCP bidirectional flow.
                let dial_host = if host == "bank.jp.test" {
                    "127.0.0.1"
                } else {
                    host.as_str()
                };
                match TcpStream::connect((dial_host, port)).await {
                    Ok(mut up) => {
                        if client
                            .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await
                            .is_err()
                        {
                            return;
                        }
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
                    }
                    Err(_) => {
                        let _ = client
                            .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                            .await;
                    }
                }
            });
        }
    });
    (addr, hits)
}

async fn socks5_domain_roundtrip(
    proxy_addr: SocketAddr,
    domain: &str,
    port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.unwrap();
    assert_eq!(r, [0x05, 0x00]);

    let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
    req.extend_from_slice(domain.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).await.unwrap();
    if reply[1] != 0x00 {
        return Vec::new();
    }
    let _ = s.write_all(payload).await;
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    out
}

#[tokio::test]
async fn real_mesh_tunnel_bridge_forwards_internal_and_r107_exit_and_fails_closed() -> io::Result<()>
{
    assert!(is_mesh_virtual_ip(mesh_v4([100, 64, 1, 2])));
    assert!(is_mesh_virtual_ip(mesh_v6([
        0xfd12, 0x3456, 0, 0, 0, 0, 0, 1
    ])));
    assert!(!is_mesh_virtual_ip(mesh_v4([8, 8, 8, 8])));

    let nas_server = spawn_echo_server(b"MESH_NAS").await;
    let bank_server = spawn_echo_server(b"JP_BANK").await;
    let (jp_exit_gw, jp_exit_hits) = spawn_mesh_exit_socks5_gateway().await;

    let bridge = Arc::new(MeshTunnelBridge::new());
    // Direct cannot be registered as a MeshExit gateway (fail-closed).
    assert!(bridge
        .register_exit_gateway("bad-direct", OutboundSpec::Direct)
        .await
        .is_err());

    bridge
        .register_internal_host("nas.internal", IpAddr::V4(Ipv4Addr::LOCALHOST))
        .await;
    bridge
        .register_exit_gateway(
            "vps-jp-01",
            OutboundSpec::Socks5 {
                addr: jp_exit_gw,
                username: None,
                password: None,
            },
        )
        .await?;
    bridge
        .register_exit_gateway(
            "quarantined-exit",
            OutboundSpec::ShadowsocksAead {
                addr: jp_exit_gw,
                cipher: SsCipher::Aes256Gcm,
                password: "secret".to_string(),
            },
        )
        .await?;

    let mut r107_policies = BTreeMap::new();
    r107_policies.insert(
        "jp-only".to_string(),
        R107HardPolicy {
            name: "jp-only".to_string(),
            fixed_exit: Some("vps-jp-01".to_string()),
            region: Some("JP".to_string()),
            require_stable_egress: true,
        },
    );
    r107_policies.insert(
        "quarantined-pol".to_string(),
        R107HardPolicy {
            name: "quarantined-pol".to_string(),
            fixed_exit: Some("quarantined-exit".to_string()),
            region: None,
            require_stable_egress: false,
        },
    );

    let policy = UnifiedPolicyEngine {
        global_reject_suffixes: vec!["blocked.internal".to_string()],
        global_r107_domain_rules: vec![
            ("bank.jp.test".to_string(), "jp-only".to_string()),
            ("quar.test".to_string(), "quarantined-pol".to_string()),
        ],
        r107_policies,
        app_cross_rules: vec![],
        app_whole_rules: BTreeMap::new(),
        proxy_groups: BTreeMap::new(),
        selected_overrides: BTreeMap::new(),
        clash_engine: CompiledRuleEngine::compile(vec![]),
        default_action: "DIRECT".to_string(),
    };

    let exits = vec![
        ExitCandidate {
            id: "vps-jp-01".to_string(),
            region: "JP".to_string(),
            stable_egress: true,
            healthy: true,
            rtt_ms: 25,
        },
        ExitCandidate {
            id: "quarantined-exit".to_string(),
            region: "US".to_string(),
            stable_egress: true,
            healthy: true,
            rtt_ms: 10,
        },
    ];

    let engine = NativeProxyEngine::bind(
        "127.0.0.1:0".parse().unwrap(),
        policy,
        BTreeMap::new(),
        exits,
        HealthCache::new(),
    )
    .await?;
    engine.set_mesh_bridge(Some(bridge.clone())).await;

    // 1. Real MeshInternal forwarding over TCP to registered .internal host.
    let nas_reply = socks5_domain_roundtrip(
        engine.listen_addr(),
        "nas.internal",
        nas_server.port(),
        b"hi",
    )
    .await;
    assert_eq!(nas_reply, b"MESH_NAS:hi");

    // 2. Real R107 MeshExit forwarding through vps-jp-01 SOCKS5 exit gateway to target.
    let bank_reply = socks5_domain_roundtrip(
        engine.listen_addr(),
        "bank.jp.test",
        bank_server.port(),
        b"tx",
    )
    .await;
    assert_eq!(bank_reply, b"JP_BANK:tx");
    assert_eq!(*jp_exit_hits.lock().unwrap(), 1);

    // 3. Unregistered .internal host fails closed (empty payload, never leaks to Direct).
    let missing_internal = socks5_domain_roundtrip(
        engine.listen_addr(),
        "unknown.internal",
        nas_server.port(),
        b"hi",
    )
    .await;
    assert!(missing_internal.is_empty());

    // 4. Quarantined Shadowsocks exit gateway fails closed without hitting gateway.
    let quar_reply =
        socks5_domain_roundtrip(engine.listen_addr(), "quar.test", bank_server.port(), b"x").await;
    assert!(quar_reply.is_empty());
    assert_eq!(*jp_exit_hits.lock().unwrap(), 1);

    // 5. Removing exit gateway at runtime immediately fails closed.
    bridge.remove_exit_gateway("vps-jp-01").await;
    let after_rm = socks5_domain_roundtrip(
        engine.listen_addr(),
        "bank.jp.test",
        bank_server.port(),
        b"tx2",
    )
    .await;
    assert!(after_rm.is_empty());
    assert_eq!(*jp_exit_hits.lock().unwrap(), 1);

    Ok(())
}
