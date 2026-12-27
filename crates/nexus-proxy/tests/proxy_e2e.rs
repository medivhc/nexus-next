//! Phase 2 M2.2 单进程原生代理运行时端到端测试（R406–R408）：
//! - 混合入站（SOCKS5 + HTTP CONNECT）直连与策略分发；
//! - Direct/VLESS loopback and fail-closed Trojan/Shadowsocks containment;
//! - 非阻塞健康缓存（过期/离线不阻塞用户连接）；
//! - Layer 0 `.internal` / `Reject` / R107 fail-closed 严格拦截。
// covers: R406 F406-1, F406-2
// covers: R407 F407-1, F407-2
// covers: R408 F408-1

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use nexus_proxy::health::HealthCache;
use nexus_proxy::listener::NativeProxyEngine;
use nexus_proxy::outbound::{dial_outbound, OutboundSpec, SsCipher, TargetAddr};
use nexus_proxy_core::pipeline::{R107HardPolicy, UnifiedPolicyEngine};
use nexus_proxy_core::rules::{CachedHealth, CompiledRuleEngine};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn spawn_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

fn empty_policy(default_action: &str) -> UnifiedPolicyEngine {
    let engine = CompiledRuleEngine::compile(vec![]);
    UnifiedPolicyEngine {
        global_reject_suffixes: vec!["blocked.test".to_string()],
        global_r107_domain_rules: vec![("r107.test".to_string(), "jp-fixed".to_string())],
        r107_policies: BTreeMap::from([(
            "jp-fixed".to_string(),
            R107HardPolicy {
                name: "jp-fixed".to_string(),
                fixed_exit: Some("exit-jp-1".to_string()),
                region: Some("JP".to_string()),
                require_stable_egress: true,
            },
        )]),
        app_cross_rules: vec![],
        app_whole_rules: BTreeMap::new(),
        proxy_groups: BTreeMap::new(),
        selected_overrides: BTreeMap::new(),
        clash_engine: engine,
        default_action: default_action.to_string(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f407_1_native_protocols_vless_direct_e2e() {
    let echo_addr = spawn_echo_server().await;
    let target = TargetAddr::new(echo_addr.ip().to_string(), echo_addr.port());

    // 1. Direct
    {
        let mut s = dial_outbound(&OutboundSpec::Direct, &target).await.unwrap();
        s.write_all(b"direct-ok").await.unwrap();
        let mut buf = [0u8; 16];
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"direct-ok");
    }

    // 2. Native VLESS v0
    {
        let uuid = [0x11u8; 16];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let vless_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut hdr = [0u8; 26]; // ver(1)+uuid(16)+addon(1)+cmd(1)+port(2)+atyp(1)+ip4(4)
            tcp.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], 0x00);
            assert_eq!(&hdr[1..17], &uuid);
            tcp.write_all(&[0x00, 0x00]).await.unwrap();
            let mut up = TcpStream::connect(echo_addr).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut up).await;
        });

        let mut s = dial_outbound(
            &OutboundSpec::Vless {
                addr: vless_addr,
                uuid,
            },
            &target,
        )
        .await
        .unwrap();
        s.write_all(b"vless-v0-ok").await.unwrap();
        let mut buf = [0u8; 32];
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"vless-v0-ok");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f406_and_f408_mixed_inbound_and_fail_closed_policy() {
    let echo_addr = spawn_echo_server().await;
    let health = HealthCache::new();
    health
        .set(
            "DIRECT",
            CachedHealth {
                alive: true,
                rtt_ms: 1,
            },
        )
        .await;

    let engine = NativeProxyEngine::bind(
        "127.0.0.1:0".parse().unwrap(),
        empty_policy("DIRECT"),
        BTreeMap::new(),
        vec![], // 无合格 R107 出口 -> r107.test 必须 fail-closed 拒绝！
        health,
    )
    .await
    .unwrap();
    let proxy_addr = engine.listen_addr();

    // 1. SOCKS5 入站 → DIRECT 放行
    let mut s = dial_outbound(
        &OutboundSpec::Socks5 {
            addr: proxy_addr,
            username: None,
            password: None,
        },
        &TargetAddr::new(echo_addr.ip().to_string(), echo_addr.port()),
    )
    .await
    .unwrap();
    s.write_all(b"mixed-socks5").await.unwrap();
    let mut buf = [0u8; 32];
    let n = s.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"mixed-socks5");

    // 2. HTTP CONNECT 入站 → DIRECT 放行
    let mut h = dial_outbound(
        &OutboundSpec::HttpConnect {
            addr: proxy_addr,
            basic_auth: None,
        },
        &TargetAddr::new(echo_addr.ip().to_string(), echo_addr.port()),
    )
    .await
    .unwrap();
    h.write_all(b"mixed-http-connect").await.unwrap();
    let n = h.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"mixed-http-connect");

    // 3. Layer 0 拦截：.internal / blocked.test / r107.test 必须返回 HTTP 403 拒绝且零直连泄漏
    for blocked in ["vault.internal", "ads.blocked.test", "app.r107.test"] {
        let res = dial_outbound(
            &OutboundSpec::HttpConnect {
                addr: proxy_addr,
                basic_auth: None,
            },
            &TargetAddr::new(blocked, 443),
        )
        .await;
        assert!(
            res.is_err(),
            "{blocked} must be rejected with HTTP 403 (never return 200)"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f407_2_non_blocking_health_cache() {
    let cache = HealthCache::new();
    let t0 = Instant::now();
    // 即使在后台对不可达端口发起探测，snapshot 也必须立刻返回零阻塞
    cache.spawn_background_probes(
        vec![("dead-node".to_string(), "127.0.0.1:1".parse().unwrap())],
        Duration::from_secs(2),
    );
    let _snap = cache.snapshot().await;
    assert!(t0.elapsed() < Duration::from_millis(50));
}

#[tokio::test]
async fn quarantined_outbounds_do_not_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let target = TargetAddr::new("fixture.invalid", 443);
    for spec in [
        OutboundSpec::Trojan {
            addr,
            sni: "fixture.invalid".into(),
            password: "test".into(),
            allow_insecure_tls: true,
        },
        OutboundSpec::Trojan {
            addr,
            sni: "fixture.invalid".into(),
            password: "test".into(),
            allow_insecure_tls: false,
        },
        OutboundSpec::ShadowsocksAead {
            addr,
            cipher: SsCipher::Aes256Gcm,
            password: "test".into(),
        },
        OutboundSpec::ShadowsocksAead {
            addr,
            cipher: SsCipher::ChaCha20Poly1305,
            password: "test".into(),
        },
    ] {
        match dial_outbound(&spec, &target).await {
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::Unsupported),
            Ok(_) => panic!("quarantined outbound unexpectedly succeeded"),
        }
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn native_listener_rejects_non_loopback_before_bind() {
    for address in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0", "[2001:db8::1]:0"] {
        let result = NativeProxyEngine::bind(
            address.parse().unwrap(),
            empty_policy("DIRECT"),
            BTreeMap::new(),
            vec![],
            HealthCache::new(),
        )
        .await;
        match result {
            Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
            Ok(_) => panic!("non-loopback listener accepted"),
        }
    }
}
