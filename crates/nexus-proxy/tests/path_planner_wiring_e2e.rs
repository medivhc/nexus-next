// covers: R107
// covers: R108
// covers: R408 F408-1

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use nexus_proxy::health::HealthCache;
use nexus_proxy::listener::{
    AsyncDuplexStream, MeshBridge, MeshDialFuture, MeshDialTarget, NativeProxyEngine,
};
use nexus_proxy_core::path_planner::{EgressKind, PathCandidate, PlannerConfig};
use nexus_proxy_core::pipeline::UnifiedPolicyEngine;
use nexus_proxy_core::rules::{CompiledRuleEngine, ProxyGroupKind, ProxyGroupSpec};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct ExitTagBridge {
    calls: Arc<Mutex<Vec<String>>>,
}

impl MeshBridge for ExitTagBridge {
    fn dial(&self, target: MeshDialTarget) -> MeshDialFuture<'_> {
        let calls = Arc::clone(&self.calls);
        Box::pin(async move {
            let label = match target {
                MeshDialTarget::Internal(t) => format!("INTERNAL:{}", t.host),
                MeshDialTarget::Exit { exit_id, .. } => format!("MESH_EXIT:{exit_id}"),
            };
            calls.lock().unwrap().push(label.clone());
            let (client_end, mut server_end) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let _ = server_end.write_all(label.as_bytes()).await;
                let _ = server_end.shutdown().await;
            });
            Ok(Box::new(client_end) as Box<dyn AsyncDuplexStream>)
        })
    }
}

async fn spawn_direct_tag_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = s.write_all(b"SELF_DIRECT").await;
                let _ = s.shutdown().await;
            });
        }
    });
    addr
}

async fn socks5_read_all(proxy_addr: SocketAddr, ip: &str, port: u16) -> Vec<u8> {
    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.unwrap();
    assert_eq!(r, [0x05, 0x00]);

    let ipv4: std::net::Ipv4Addr = ip.parse().unwrap();
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&ipv4.octets());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0x00);

    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    out
}

async fn socks5_read_domain(proxy_addr: SocketAddr, domain: &str, port: u16) -> Vec<u8> {
    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.unwrap();

    let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
    req.extend_from_slice(domain.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).await.unwrap();
    let mut reply = [0u8; 10];
    s.read_exact(&mut reply).await.unwrap();

    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    out
}

#[tokio::test]
async fn path_planner_direct_cooldown_never_switches_to_remote() -> io::Result<()> {
    let direct_srv = spawn_direct_tag_server().await;
    let policy = UnifiedPolicyEngine {
        global_reject_suffixes: vec!["blocked.test".to_string()],
        global_r107_domain_rules: vec![],
        r107_policies: BTreeMap::new(),
        app_cross_rules: vec![],
        app_whole_rules: BTreeMap::new(),
        proxy_groups: BTreeMap::new(),
        selected_overrides: BTreeMap::new(),
        clash_engine: CompiledRuleEngine::compile(vec![]),
        default_action: "DIRECT".to_string(),
    };

    let engine = NativeProxyEngine::bind(
        "127.0.0.1:0".parse().unwrap(),
        policy,
        BTreeMap::new(),
        vec![],
        HealthCache::new(),
    )
    .await?;

    let bridge_calls = Arc::new(Mutex::new(Vec::new()));
    engine
        .set_mesh_bridge(Some(Arc::new(ExitTagBridge {
            calls: Arc::clone(&bridge_calls),
        })))
        .await;

    let candidates = vec![
        PathCandidate {
            id: "self-direct".to_string(),
            kind: EgressKind::SelfDirect,
            region: Some("US".to_string()),
            is_exit_capable: true,
            is_mobile_leaf: false,
            metered: false,
        },
        PathCandidate {
            id: "mesh-jp-01".to_string(),
            kind: EgressKind::MeshExit {
                node_id: "vps-jp-01".to_string(),
            },
            region: Some("JP".to_string()),
            is_exit_capable: true,
            is_mobile_leaf: false,
            metered: false,
        },
    ];
    let cfg = PlannerConfig {
        circuit_break_failures: 3,
        cooldown_ms: 60_000,
        min_dwell_ms: 60_000,
        ..PlannerConfig::default()
    };
    engine.set_path_planner(candidates, cfg).await;

    // 1. SelfDirect wins naturally (0 hops) and records passive EWMA sample.
    let first = socks5_read_all(engine.listen_addr(), "127.0.0.1", direct_srv.port()).await;
    assert_eq!(String::from_utf8_lossy(&first), "SELF_DIRECT");
    let stats = engine.path_stats_snapshot().await;
    assert!(stats.contains_key("self-direct"));
    assert_eq!(stats["self-direct"].consecutive_failures, 0);

    // 2. Global Reject is NEVER overridden by path_planner.
    let rejected = socks5_read_domain(engine.listen_addr(), "ads.blocked.test", 80).await;
    assert!(rejected.is_empty());

    // Cooling down the only authorized direct candidate must not grant a
    // remote exit. The SOCKS listener currently acknowledges before dialing;
    // check both absence of payload and zero remote bridge calls.
    for _ in 0..3 {
        engine.record_path_failure("self-direct").await;
    }
    let closed = socks5_read_all(engine.listen_addr(), "127.0.0.1", direct_srv.port()).await;
    assert!(closed.is_empty());
    assert!(bridge_calls.lock().unwrap().is_empty());

    // Even a planner containing only a remote candidate cannot change
    // DIRECT. Fall back to the original, explicit Direct route.
    engine
        .set_path_planner(
            vec![PathCandidate {
                id: "only-remote".into(),
                kind: EgressKind::MeshExit {
                    node_id: "vps-jp-01".into(),
                },
                region: Some("JP".into()),
                is_exit_capable: true,
                is_mobile_leaf: false,
                metered: false,
            }],
            PlannerConfig::default(),
        )
        .await;
    let direct = socks5_read_all(engine.listen_addr(), "127.0.0.1", direct_srv.port()).await;
    assert_eq!(direct.as_slice(), b"SELF_DIRECT");
    assert!(bridge_calls.lock().unwrap().is_empty());

    Ok(())
}

async fn http_connect_read_all(proxy_addr: SocketAddr, host: &str, port: u16) -> Vec<u8> {
    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut hdr = Vec::new();
    let mut b = [0u8; 1];
    while hdr.len() < 4096 {
        if s.read_exact(&mut b).await.is_err() {
            return Vec::new();
        }
        hdr.push(b[0]);
        if hdr.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    out
}

async fn spawn_counted_tag_server(tag: &'static [u8]) -> (SocketAddr, Arc<Mutex<usize>>) {
    let hits = Arc::new(Mutex::new(0usize));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits_bg = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            *hits_bg.lock().unwrap() += 1;
            tokio::spawn(async move {
                let _ = s.write_all(tag).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (addr, hits)
}

async fn spawn_counted_socks5_proxy(tag: &'static [u8]) -> (SocketAddr, Arc<Mutex<usize>>) {
    let hits = Arc::new(Mutex::new(0usize));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits_bg = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            *hits_bg.lock().unwrap() += 1;
            tokio::spawn(async move {
                let mut greet = [0u8; 3];
                if s.read_exact(&mut greet).await.is_err() {
                    return;
                }
                if s.write_all(&[0x05, 0x00]).await.is_err() {
                    return;
                }
                let mut req_hdr = [0u8; 4];
                if s.read_exact(&mut req_hdr).await.is_err() {
                    return;
                }
                match req_hdr[3] {
                    0x01 => {
                        let mut skip = [0u8; 6];
                        let _ = s.read_exact(&mut skip).await;
                    }
                    0x04 => {
                        let mut skip = [0u8; 18];
                        let _ = s.read_exact(&mut skip).await;
                    }
                    0x03 => {
                        let mut len = [0u8; 1];
                        let _ = s.read_exact(&mut len).await;
                        let mut skip = vec![0u8; len[0] as usize + 2];
                        let _ = s.read_exact(&mut skip).await;
                    }
                    _ => return,
                }
                let _ = s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                let _ = s.write_all(tag).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (addr, hits)
}

#[tokio::test]
async fn path_planner_never_bypasses_required_or_missing_proxy_to_self_direct() -> io::Result<()> {
    let (direct_addr, direct_hits) = spawn_counted_tag_server(b"SELF_DIRECT").await;
    let (proxy_addr, proxy_hits) = spawn_counted_socks5_proxy(b"REQUIRED_PROXY").await;

    let mut outbounds = BTreeMap::new();
    outbounds.insert(
        "required-proxy".to_string(),
        nexus_proxy::outbound::OutboundSpec::Socks5 {
            addr: proxy_addr,
            username: None,
            password: None,
        },
    );

    let policy = UnifiedPolicyEngine {
        global_reject_suffixes: vec!["blocked.test".to_string()],
        global_r107_domain_rules: vec![],
        r107_policies: BTreeMap::new(),
        app_cross_rules: vec![],
        app_whole_rules: BTreeMap::new(),
        proxy_groups: BTreeMap::new(),
        selected_overrides: BTreeMap::new(),
        clash_engine: CompiledRuleEngine::compile(vec![]),
        default_action: "required-proxy".to_string(),
    };

    let engine = NativeProxyEngine::bind(
        "127.0.0.1:0".parse().unwrap(),
        policy,
        outbounds,
        vec![],
        HealthCache::new(),
    )
    .await?;

    // Baseline with planner OFF: goes through required-proxy.
    let off = http_connect_read_all(engine.listen_addr(), "127.0.0.1", direct_addr.port()).await;
    assert_eq!(String::from_utf8_lossy(&off), "REQUIRED_PROXY");
    assert_eq!(*proxy_hits.lock().unwrap(), 1);
    assert_eq!(*direct_hits.lock().unwrap(), 0);

    // Enable planner containing a faster 0-hop SelfDirect candidate.
    let candidates = vec![
        PathCandidate {
            id: "self-direct".to_string(),
            kind: EgressKind::SelfDirect,
            region: Some("US".to_string()),
            is_exit_capable: true,
            is_mobile_leaf: false,
            metered: false,
        },
        PathCandidate {
            id: "mesh-jp-01".to_string(),
            kind: EgressKind::MeshExit {
                node_id: "vps-jp-01".to_string(),
            },
            region: Some("JP".to_string()),
            is_exit_capable: true,
            is_mobile_leaf: false,
            metered: false,
        },
        PathCandidate {
            id: "required".into(),
            kind: EgressKind::ProxyOutbound {
                name: "required-proxy".into(),
            },
            region: None,
            is_exit_capable: true,
            is_mobile_leaf: false,
            metered: false,
        },
    ];
    engine
        .set_path_planner(candidates, PlannerConfig::default())
        .await;

    // 1. Required available proxy MUST still be used (never bypassed to SelfDirect).
    let on = http_connect_read_all(engine.listen_addr(), "127.0.0.1", direct_addr.port()).await;
    assert_eq!(String::from_utf8_lossy(&on), "REQUIRED_PROXY");
    assert_eq!(*proxy_hits.lock().unwrap(), 2);
    assert_eq!(*direct_hits.lock().unwrap(), 0);

    // 2. Explicit REJECT MUST stay rejected (never bypassed to SelfDirect or proxy).
    let rej = http_connect_read_all(engine.listen_addr(), "ads.blocked.test", 80).await;
    assert!(rej.is_empty());
    assert_eq!(*proxy_hits.lock().unwrap(), 2);
    assert_eq!(*direct_hits.lock().unwrap(), 0);

    // 3. Unconfigured required proxy MUST fail closed (never bypassed to SelfDirect).
    engine
        .update_policy(UnifiedPolicyEngine {
            global_reject_suffixes: vec!["blocked.test".to_string()],
            global_r107_domain_rules: vec![],
            r107_policies: BTreeMap::new(),
            app_cross_rules: vec![],
            app_whole_rules: BTreeMap::new(),
            proxy_groups: BTreeMap::new(),
            selected_overrides: BTreeMap::new(),
            clash_engine: CompiledRuleEngine::compile(vec![]),
            default_action: "missing-proxy".to_string(),
        })
        .await;
    let miss = http_connect_read_all(engine.listen_addr(), "127.0.0.1", direct_addr.port()).await;
    assert!(miss.is_empty());
    assert_eq!(*proxy_hits.lock().unwrap(), 2);
    assert_eq!(*direct_hits.lock().unwrap(), 0);

    // Ordered chains are not fallback sets. An absent first hop, or even
    // two configured hops, must never be replaced by the remaining proxy.
    for members in [
        vec!["missing-proxy".into(), "required-proxy".into()],
        vec!["required-proxy".into(), "required-proxy".into()],
    ] {
        engine
            .update_policy(UnifiedPolicyEngine {
                global_reject_suffixes: vec![],
                global_r107_domain_rules: vec![],
                r107_policies: BTreeMap::new(),
                app_cross_rules: vec![],
                app_whole_rules: BTreeMap::new(),
                proxy_groups: BTreeMap::from([(
                    "ordered".into(),
                    ProxyGroupSpec {
                        name: "ordered".into(),
                        kind: ProxyGroupKind::RelayChain,
                        members,
                    },
                )]),
                selected_overrides: BTreeMap::new(),
                clash_engine: CompiledRuleEngine::compile(vec![]),
                default_action: "ordered".into(),
            })
            .await;
        let denied =
            http_connect_read_all(engine.listen_addr(), "127.0.0.1", direct_addr.port()).await;
        assert!(denied.is_empty());
        assert_eq!(*proxy_hits.lock().unwrap(), 2);
        assert_eq!(*direct_hits.lock().unwrap(), 0);
    }

    Ok(())
}
