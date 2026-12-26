// covers: R408 F408-1

use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex};

use nexus_proxy::health::HealthCache;
use nexus_proxy::listener::{
    AsyncDuplexStream, MeshBridge, MeshDialFuture, MeshDialTarget, NativeProxyEngine,
};
use nexus_proxy_core::pipeline::{ExitCandidate, R107HardPolicy, UnifiedPolicyEngine};
use nexus_proxy_core::rules::CompiledRuleEngine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

struct MockMeshBridge {
    seen: Arc<Mutex<Vec<MeshDialTarget>>>,
    fail: bool,
}

impl MeshBridge for MockMeshBridge {
    fn dial(&self, target: MeshDialTarget) -> MeshDialFuture<'_> {
        let seen = Arc::clone(&self.seen);
        let fail = self.fail;
        Box::pin(async move {
            seen.lock().unwrap().push(target.clone());
            if fail {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "mock mesh unavailable",
                ));
            }
            let (client_end, mut server_end) = tokio::io::duplex(4096);
            tokio::spawn(async move {
                let tag = match target {
                    MeshDialTarget::Internal(t) => format!("INTERNAL:{}", t.host),
                    MeshDialTarget::Exit { exit_id, target } => {
                        format!("EXIT:{exit_id}:{}", target.host)
                    }
                };
                let _ = server_end.write_all(tag.as_bytes()).await;
                let _ = server_end.shutdown().await;
            });
            Ok(Box::new(client_end) as Box<dyn AsyncDuplexStream>)
        })
    }
}

async fn socks5_read_all(proxy_addr: std::net::SocketAddr, domain: &str, port: u16) -> Vec<u8> {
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
    assert_eq!(reply[1], 0x00);

    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    out
}

#[tokio::test]
async fn native_proxy_bridges_mesh_internal_and_exit_and_fails_closed() {
    let policy = UnifiedPolicyEngine {
        global_reject_suffixes: vec![],
        global_r107_domain_rules: vec![("example.com".to_string(), "jp-fixed".to_string())],
        r107_policies: BTreeMap::from([(
            "jp-fixed".to_string(),
            R107HardPolicy {
                name: "jp-fixed".to_string(),
                fixed_exit: Some("vps-jp-01".to_string()),
                region: Some("JP".to_string()),
                require_stable_egress: true,
            },
        )]),
        app_cross_rules: vec![],
        app_whole_rules: BTreeMap::new(),
        proxy_groups: BTreeMap::new(),
        selected_overrides: BTreeMap::new(),
        clash_engine: CompiledRuleEngine::compile(vec![]),
        default_action: "DIRECT".to_string(),
    };
    let exits = vec![ExitCandidate {
        id: "vps-jp-01".to_string(),
        region: "JP".to_string(),
        healthy: true,
        stable_egress: true,
        rtt_ms: 35,
    }];

    let engine = NativeProxyEngine::bind(
        "127.0.0.1:0".parse().unwrap(),
        policy,
        BTreeMap::new(),
        exits,
        HealthCache::new(),
    )
    .await
    .unwrap();

    // 1. No bridge attached -> fail-closed (no data echoed, no Direct downgrade)
    let closed = socks5_read_all(engine.listen_addr(), "nas.home.internal", 80).await;
    assert!(closed.is_empty());

    // 2. Attach working bridge -> MeshInternal and MeshExit route cleanly
    let seen = Arc::new(Mutex::new(Vec::new()));
    engine
        .set_mesh_bridge(Some(Arc::new(MockMeshBridge {
            seen: Arc::clone(&seen),
            fail: false,
        })))
        .await;

    let internal_resp = socks5_read_all(engine.listen_addr(), "nas.home.internal", 8080).await;
    assert_eq!(
        String::from_utf8_lossy(&internal_resp),
        "INTERNAL:nas.home.internal"
    );

    let exit_resp = socks5_read_all(engine.listen_addr(), "api.example.com", 443).await;
    assert_eq!(
        String::from_utf8_lossy(&exit_resp),
        "EXIT:vps-jp-01:api.example.com"
    );

    // 3. Bridge failure -> fail-closed (never downgrades to Direct)
    engine
        .set_mesh_bridge(Some(Arc::new(MockMeshBridge {
            seen: Arc::clone(&seen),
            fail: true,
        })))
        .await;
    let fail_resp = socks5_read_all(engine.listen_addr(), "api.example.com", 443).await;
    assert!(fail_resp.is_empty());
    assert_eq!(seen.lock().unwrap().len(), 3);
}
