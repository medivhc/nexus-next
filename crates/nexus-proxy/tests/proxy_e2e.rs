//! Phase 2 M2.2 单进程原生代理运行时端到端测试（R406–R408）：
//! - 混合入站（SOCKS5 + HTTP CONNECT）直连与策略分发；
//! - 原生 Trojan (TLS 1.3)、Shadowsocks AEAD (AES-256-GCM & ChaCha20-Poly1305)、VLESS v0 全协议回环互通（零外部 `clash-rs` 子进程）；
//! - 非阻塞健康缓存（过期/离线不阻塞用户连接）；
//! - Layer 0 `.internal` / `Reject` / R107 fail-closed 严格拦截。
// covers: R406 F406-1, F406-2
// covers: R407 F407-1, F407-2
// covers: R408 F408-1

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nexus_proxy::health::HealthCache;
use nexus_proxy::listener::NativeProxyEngine;
use nexus_proxy::outbound::{
    dial_outbound, trojan_password_hex, OutboundSpec, SsAeadStream, SsCipher, TargetAddr,
};
use nexus_proxy_core::pipeline::{R107HardPolicy, UnifiedPolicyEngine};
use nexus_proxy_core::rules::{CachedHealth, CompiledRuleEngine};
use rustls::pki_types::PrivateKeyDer;
use rustls::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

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
async fn f407_1_native_protocols_trojan_ss_vless_direct_e2e() {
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

    // 2. Native Trojan TLS 1.3 loopback
    {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["trojan.local".to_string()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = PrivateKeyDer::try_from(cert.signing_key.serialize_der()).unwrap();
        let srv_cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trojan_addr = listener.local_addr().unwrap();
        let expected_hash = trojan_password_hex("secret-pw");

        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut hdr = vec![0u8; 58];
            tls.read_exact(&mut hdr).await.unwrap();
            assert_eq!(&hdr[..56], expected_hash.as_bytes());
            assert_eq!(&hdr[56..58], b"\r\n");
            let mut cmd_atyp = [0u8; 2];
            tls.read_exact(&mut cmd_atyp).await.unwrap();
            assert_eq!(cmd_atyp, [0x01, 0x01]);
            let mut ip_port_crlf = [0u8; 8];
            tls.read_exact(&mut ip_port_crlf).await.unwrap();
            let mut up = TcpStream::connect(echo_addr).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut tls, &mut up).await;
        });

        let mut s = dial_outbound(
            &OutboundSpec::Trojan {
                addr: trojan_addr,
                sni: "trojan.local".to_string(),
                password: "secret-pw".to_string(),
                allow_insecure_tls: true,
            },
            &target,
        )
        .await
        .unwrap();
        s.write_all(b"trojan-tls13-ok").await.unwrap();
        let mut buf = [0u8; 32];
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"trojan-tls13-ok");
    }

    // 3. Native Shadowsocks AEAD (AES-256-GCM & ChaCha20-Poly1305)
    for cipher in [SsCipher::Aes256Gcm, SsCipher::ChaCha20Poly1305] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ss_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ss = SsAeadStream::accept(tcp, cipher, "ss-pw").await.unwrap();
            // Skip atyp(1) + ipv4(4) + port(2)
            let mut addr_hdr = [0u8; 7];
            ss.read_exact(&mut addr_hdr).await.unwrap();
            assert_eq!(addr_hdr[0], 0x01);
            let mut up = TcpStream::connect(echo_addr).await.unwrap();
            let _ = tokio::io::copy_bidirectional(&mut ss, &mut up).await;
        });

        let mut s = dial_outbound(
            &OutboundSpec::ShadowsocksAead {
                addr: ss_addr,
                cipher,
                password: "ss-pw".to_string(),
            },
            &target,
        )
        .await
        .unwrap();
        s.write_all(b"ss-aead-ok").await.unwrap();
        let mut buf = [0u8; 32];
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ss-aead-ok");
    }

    // 4. Native VLESS v0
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

    // 3. Layer 0 拦截：.internal / blocked.test / r107.test 必须立即拒绝且零直连泄漏
    for blocked in ["vault.internal", "ads.blocked.test", "app.r107.test"] {
        let mut c = dial_outbound(
            &OutboundSpec::HttpConnect {
                addr: proxy_addr,
                basic_auth: None,
            },
            &TargetAddr::new(blocked, 443),
        )
        .await
        .unwrap();
        let res = c.read(&mut buf).await.unwrap_or(0);
        assert_eq!(res, 0, "{blocked} must be closed immediately (fail-closed)");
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
