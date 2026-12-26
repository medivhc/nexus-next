// covers: R407 F407-1, F407-2
// covers: R408 F408-1
// covers: R409 F409-2

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use nexus_proxy::health::HealthCache;
use nexus_proxy::listener::NativeProxyEngine;
use nexus_proxy::outbound::OutboundSpec;
use nexus_proxy_core::pipeline::UnifiedPolicyEngine;
use nexus_proxy_core::policy_sync::{
    GlobalPolicySnapshot, LocalPolicyOverride, LocalPowerProfile, PolicySyncState,
    SignedPolicyEnvelope, SyncError, SyncedRule,
};
use nexus_proxy_core::rules::{CachedHealth, CompiledRuleEngine, ProxyGroupKind, ProxyGroupSpec};
use ring::signature::{Ed25519KeyPair, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

async fn spawn_echo_tag_server(tag: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let mut out = Vec::with_capacity(tag.len() + 1 + n);
                    out.extend_from_slice(tag);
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

/// Real forwarding HTTP CONNECT proxy that increments `hits` and tunnels TCP to the requested host:port.
async fn spawn_forwarding_http_proxy() -> (SocketAddr, Arc<Mutex<usize>>) {
    let hits = Arc::new(Mutex::new(0usize));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits_bg = Arc::clone(&hits);
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            *hits_bg.lock().unwrap() += 1;
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut b = [0u8; 1];
                while req.len() < 4096 {
                    if client.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    req.push(b[0]);
                    if req.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&req);
                let first_line = text.lines().next().unwrap_or("");
                let mut parts = first_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let target = parts.next().unwrap_or("");
                if !method.eq_ignore_ascii_case("CONNECT") {
                    let _ = client
                        .write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                        .await;
                    return;
                }
                match TcpStream::connect(target).await {
                    Ok(mut up) => {
                        if client
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await
                            .is_err()
                        {
                            return;
                        }
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut up).await;
                    }
                    Err(_) => {
                        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    }
                }
            });
        }
    });
    (addr, hits)
}

/// Real forwarding SOCKS5 proxy that increments `hits` and tunnels IPv4/domain targets.
async fn spawn_forwarding_socks5_proxy() -> (SocketAddr, Arc<Mutex<usize>>) {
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
                match TcpStream::connect((host.as_str(), port)).await {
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

async fn http_connect_status_and_echo(
    proxy_addr: SocketAddr,
    host: &str,
    port: u16,
    payload: &[u8],
) -> (String, Vec<u8>) {
    let mut s = TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut hdr = Vec::new();
    let mut b = [0u8; 1];
    while hdr.len() < 4096 {
        if s.read_exact(&mut b).await.is_err() {
            break;
        }
        hdr.push(b[0]);
        if hdr.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let header_str = String::from_utf8_lossy(&hdr).to_string();
    let status_line = header_str.lines().next().unwrap_or("").to_string();
    if !status_line.contains("200") {
        return (status_line, Vec::new());
    }
    if !payload.is_empty() {
        s.write_all(payload).await.unwrap();
    }
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out).await;
    (status_line, out)
}

#[tokio::test]
async fn multihop_relay_chain_tunnels_all_hops_and_rejects_invalid_chains() -> io::Result<()> {
    let target = spawn_echo_tag_server(b"TARGET").await;
    let (hop_a, hits_a) = spawn_forwarding_http_proxy().await;
    let (hop_b, hits_b) = spawn_forwarding_socks5_proxy().await;

    let mut outbounds = BTreeMap::new();
    outbounds.insert(
        "hop-a".to_string(),
        OutboundSpec::HttpConnect {
            addr: hop_a,
            basic_auth: None,
        },
    );
    outbounds.insert(
        "hop-b".to_string(),
        OutboundSpec::Socks5 {
            addr: hop_b,
            username: None,
            password: None,
        },
    );

    let mut groups = BTreeMap::new();
    groups.insert(
        "chain-ab".to_string(),
        ProxyGroupSpec {
            name: "chain-ab".to_string(),
            kind: ProxyGroupKind::RelayChain,
            members: vec!["hop-a".to_string(), "hop-b".to_string()],
        },
    );
    groups.insert(
        "chain-direct-illegal".to_string(),
        ProxyGroupSpec {
            name: "chain-direct-illegal".to_string(),
            kind: ProxyGroupKind::RelayChain,
            members: vec!["hop-a".to_string(), "DIRECT".to_string()],
        },
    );

    let policy = UnifiedPolicyEngine {
        global_reject_suffixes: vec!["blocked.test".to_string()],
        global_r107_domain_rules: vec![],
        r107_policies: BTreeMap::new(),
        app_cross_rules: vec![],
        app_whole_rules: BTreeMap::new(),
        proxy_groups: groups,
        selected_overrides: BTreeMap::new(),
        clash_engine: CompiledRuleEngine::compile(vec![]),
        default_action: "chain-ab".to_string(),
    };

    let engine = NativeProxyEngine::bind(
        "127.0.0.1:0".parse().unwrap(),
        policy,
        outbounds,
        vec![],
        HealthCache::new(),
    )
    .await?;

    // 1. Real two-hop forwarding: client -> engine -> hop-a (HTTP) -> hop-b (SOCKS5) -> target.
    let (status, body) =
        http_connect_status_and_echo(engine.listen_addr(), "127.0.0.1", target.port(), b"ping")
            .await;
    assert!(status.contains("200"), "expected 200, got {status}");
    assert_eq!(body, b"TARGET:ping");
    assert_eq!(*hits_a.lock().unwrap(), 1);
    assert_eq!(*hits_b.lock().unwrap(), 1);

    // 2. Policy reject returns explicit HTTP 403 Forbidden (never premature 200) and touches zero hops.
    let (rej_status, rej_body) =
        http_connect_status_and_echo(engine.listen_addr(), "ads.blocked.test", 443, b"x").await;
    assert!(rej_status.contains("403"), "expected 403, got {rej_status}");
    assert!(rej_body.is_empty());
    assert_eq!(*hits_a.lock().unwrap(), 1);
    assert_eq!(*hits_b.lock().unwrap(), 1);

    // 3. Illegal DIRECT inside RelayChain is rejected with 403 before opening any hop socket.
    engine
        .update_policy(UnifiedPolicyEngine {
            global_reject_suffixes: vec![],
            global_r107_domain_rules: vec![],
            r107_policies: BTreeMap::new(),
            app_cross_rules: vec![],
            app_whole_rules: BTreeMap::new(),
            proxy_groups: BTreeMap::from([(
                "chain-direct-illegal".to_string(),
                ProxyGroupSpec {
                    name: "chain-direct-illegal".to_string(),
                    kind: ProxyGroupKind::RelayChain,
                    members: vec!["hop-a".to_string(), "DIRECT".to_string()],
                },
            )]),
            selected_overrides: BTreeMap::new(),
            clash_engine: CompiledRuleEngine::compile(vec![]),
            default_action: "chain-direct-illegal".to_string(),
        })
        .await;
    let (ill_status, ill_body) =
        http_connect_status_and_echo(engine.listen_addr(), "127.0.0.1", target.port(), b"x").await;
    assert!(ill_status.contains("403"), "expected 403, got {ill_status}");
    assert!(ill_body.is_empty());
    assert_eq!(*hits_a.lock().unwrap(), 1);

    // 4. Unreachable upstream returns HTTP 502 Bad Gateway (never premature 200).
    let dead_listener = TcpListener::bind("127.0.0.1:0").await?;
    let dead_port = dead_listener.local_addr()?.port();
    drop(dead_listener);
    engine
        .update_policy(UnifiedPolicyEngine {
            global_reject_suffixes: vec![],
            global_r107_domain_rules: vec![],
            r107_policies: BTreeMap::new(),
            app_cross_rules: vec![],
            app_whole_rules: BTreeMap::new(),
            proxy_groups: BTreeMap::new(),
            selected_overrides: BTreeMap::new(),
            clash_engine: CompiledRuleEngine::compile(vec![]),
            default_action: "DIRECT".to_string(),
        })
        .await;
    let (err_status, err_body) =
        http_connect_status_and_echo(engine.listen_addr(), "127.0.0.1", dead_port, b"x").await;
    assert!(err_status.contains("502"), "expected 502, got {err_status}");
    assert!(err_body.is_empty());

    Ok(())
}

#[tokio::test]
async fn load_balance_round_robin_and_consistent_hash_behave_distinctly() -> io::Result<()> {
    let target = spawn_echo_tag_server(b"LB").await;
    let (p1, hits1) = spawn_forwarding_http_proxy().await;
    let (p2, hits2) = spawn_forwarding_http_proxy().await;

    let mut outbounds = BTreeMap::new();
    outbounds.insert(
        "p1".to_string(),
        OutboundSpec::HttpConnect {
            addr: p1,
            basic_auth: None,
        },
    );
    outbounds.insert(
        "p2".to_string(),
        OutboundSpec::HttpConnect {
            addr: p2,
            basic_auth: None,
        },
    );

    let health = HealthCache::new();
    health
        .set(
            "p1",
            CachedHealth {
                alive: true,
                rtt_ms: 10,
            },
        )
        .await;
    health
        .set(
            "p2",
            CachedHealth {
                alive: true,
                rtt_ms: 10,
            },
        )
        .await;

    // 1. RoundRobin: 4 requests to the exact same target split evenly 2 + 2.
    let rr_policy = UnifiedPolicyEngine {
        global_reject_suffixes: vec![],
        global_r107_domain_rules: vec![],
        r107_policies: BTreeMap::new(),
        app_cross_rules: vec![],
        app_whole_rules: BTreeMap::new(),
        proxy_groups: BTreeMap::from([(
            "lb-rr".to_string(),
            ProxyGroupSpec {
                name: "lb-rr".to_string(),
                kind: ProxyGroupKind::LoadBalanceRoundRobin,
                members: vec!["p1".to_string(), "p2".to_string()],
            },
        )]),
        selected_overrides: BTreeMap::new(),
        clash_engine: CompiledRuleEngine::compile(vec![]),
        default_action: "lb-rr".to_string(),
    };
    let engine = NativeProxyEngine::bind(
        "127.0.0.1:0".parse().unwrap(),
        rr_policy,
        outbounds,
        vec![],
        health,
    )
    .await?;

    for _ in 0..4 {
        let (st, body) =
            http_connect_status_and_echo(engine.listen_addr(), "127.0.0.1", target.port(), b"rr")
                .await;
        assert!(st.contains("200"));
        assert_eq!(body, b"LB:rr");
    }
    assert_eq!(*hits1.lock().unwrap(), 2);
    assert_eq!(*hits2.lock().unwrap(), 2);

    // 2. ConsistentHash: 4 requests to the exact same target all pin to ONE proxy.
    engine
        .update_policy(UnifiedPolicyEngine {
            global_reject_suffixes: vec![],
            global_r107_domain_rules: vec![],
            r107_policies: BTreeMap::new(),
            app_cross_rules: vec![],
            app_whole_rules: BTreeMap::new(),
            proxy_groups: BTreeMap::from([(
                "lb-ch".to_string(),
                ProxyGroupSpec {
                    name: "lb-ch".to_string(),
                    kind: ProxyGroupKind::LoadBalanceConsistentHash,
                    members: vec!["p1".to_string(), "p2".to_string()],
                },
            )]),
            selected_overrides: BTreeMap::new(),
            clash_engine: CompiledRuleEngine::compile(vec![]),
            default_action: "lb-ch".to_string(),
        })
        .await;
    *hits1.lock().unwrap() = 0;
    *hits2.lock().unwrap() = 0;
    for _ in 0..4 {
        let (st, body) =
            http_connect_status_and_echo(engine.listen_addr(), "127.0.0.1", target.port(), b"ch")
                .await;
        assert!(st.contains("200"));
        assert_eq!(body, b"LB:ch");
    }
    let c1 = *hits1.lock().unwrap();
    let c2 = *hits2.lock().unwrap();
    assert!(
        (c1 == 4 && c2 == 0) || (c1 == 0 && c2 == 4),
        "consistent hash must pin same target to single proxy, got p1={c1}, p2={c2}"
    );

    Ok(())
}

#[tokio::test]
async fn signed_policy_sync_hot_reloads_live_listener_and_rejects_tamper_rollback() -> io::Result<()>
{
    let target = spawn_echo_tag_server(b"LIVE").await;
    let engine = NativeProxyEngine::bind(
        "127.0.0.1:0".parse().unwrap(),
        UnifiedPolicyEngine {
            global_reject_suffixes: vec![],
            global_r107_domain_rules: vec![],
            r107_policies: BTreeMap::new(),
            app_cross_rules: vec![],
            app_whole_rules: BTreeMap::new(),
            proxy_groups: BTreeMap::new(),
            selected_overrides: BTreeMap::new(),
            clash_engine: CompiledRuleEngine::compile(vec![]),
            default_action: "DIRECT".to_string(),
        },
        BTreeMap::new(),
        vec![],
        HealthCache::new(),
    )
    .await?;

    let signer = Ed25519KeyPair::from_seed_unchecked(&[0x42u8; 32]).unwrap();
    let signer_pub: [u8; 32] = signer.public_key().as_ref().try_into().unwrap();

    let mut local_override = LocalPolicyOverride::new("phone-a", LocalPowerProfile::UltraSaveLeaf);
    local_override
        .extra_reject_suffixes
        .push("local-tracker.test".to_string());

    let sync_state = PolicySyncState::new("mesh-prod", [signer_pub], local_override);
    engine.attach_policy_sync(sync_state).await;

    // Rev 1: global reject "ads.global.test" + default DIRECT.
    let snap1 = GlobalPolicySnapshot {
        network_id: "mesh-prod".to_string(),
        revision: 1,
        issued_at_ms: 1_700_000_000_000,
        reject_suffixes: vec!["ads.global.test".to_string()],
        r107_fixed_exit_rules: BTreeMap::new(),
        r107_region_rules: BTreeMap::new(),
        proxy_rules: vec![],
        default_action: "DIRECT".to_string(),
    };
    let signed1 = SignedPolicyEnvelope::sign(snap1, &signer).unwrap();
    let (eff1, delta1) = engine.apply_signed_policy(&signed1).await.unwrap();
    assert_eq!(eff1.revision, 1);
    assert_eq!(eff1.power_profile, LocalPowerProfile::UltraSaveLeaf);
    assert!(delta1.is_none());
    assert_eq!(engine.synced_policy_revision().await, 1);

    // Both global and local extra rejects return 403; direct target returns 200.
    let (s_g, _) =
        http_connect_status_and_echo(engine.listen_addr(), "x.ads.global.test", 443, b"").await;
    assert!(
        s_g.contains("403"),
        "expected 403 for global reject, got {s_g}"
    );
    let (s_l, _) =
        http_connect_status_and_echo(engine.listen_addr(), "m.local-tracker.test", 443, b"").await;
    assert!(
        s_l.contains("403"),
        "expected 403 for local reject, got {s_l}"
    );
    let (s_ok, body) =
        http_connect_status_and_echo(engine.listen_addr(), "127.0.0.1", target.port(), b"v1").await;
    assert!(s_ok.contains("200"));
    assert_eq!(body, b"LIVE:v1");

    // Rev 2: add Clash rule rejecting 127.0.0.1/32 -> live hot-reload immediately enforces 403.
    let snap2 = GlobalPolicySnapshot {
        network_id: "mesh-prod".to_string(),
        revision: 2,
        issued_at_ms: 1_700_000_010_000,
        reject_suffixes: vec!["ads.global.test".to_string()],
        r107_fixed_exit_rules: BTreeMap::new(),
        r107_region_rules: BTreeMap::new(),
        proxy_rules: vec![SyncedRule {
            kind: "IP-CIDR".to_string(),
            pattern: "127.0.0.1/32".to_string(),
            action: "REJECT".to_string(),
            no_resolve: true,
        }],
        default_action: "DIRECT".to_string(),
    };
    let signed2 = SignedPolicyEnvelope::sign(snap2, &signer).unwrap();
    let (eff2, delta2) = engine.apply_signed_policy(&signed2).await.unwrap();
    let delta2 = delta2.unwrap();
    assert_eq!(eff2.revision, 2);
    assert_eq!(eff2.power_profile, LocalPowerProfile::UltraSaveLeaf);
    assert_eq!(delta2.from_revision, 1);
    assert_eq!(delta2.to_revision, 2);
    assert_eq!(engine.synced_policy_revision().await, 2);

    let (s_v2, _) =
        http_connect_status_and_echo(engine.listen_addr(), "127.0.0.1", target.port(), b"v2").await;
    assert!(
        s_v2.contains("403"),
        "rev 2 hot-reload must enforce IP-CIDR REJECT immediately, got {s_v2}"
    );

    // Rollback to rev 1 and tampered rev 3 MUST be rejected fail-closed without reverting active policy.
    let rollback_err = engine.apply_signed_policy(&signed1).await.unwrap_err();
    assert_eq!(rollback_err, SyncError::StaleOrRollbackRevision);
    let mut tampered = signed2.clone();
    tampered.snapshot.revision = 3;
    tampered.snapshot.proxy_rules.clear();
    let tamper_err = engine.apply_signed_policy(&tampered).await.unwrap_err();
    assert_eq!(tamper_err, SyncError::InvalidSignature);
    assert_eq!(engine.synced_policy_revision().await, 2);

    // Active policy remains rev 2 (still rejects 127.0.0.1).
    let (s_still_v2, _) =
        http_connect_status_and_echo(engine.listen_addr(), "127.0.0.1", target.port(), b"v2").await;
    assert!(s_still_v2.contains("403"));

    // A correctly signed but malformed next revision must not replace the
    // active rejection with DIRECT, nor consume that revision on failure.
    for malformed_rule in [
        SyncedRule {
            kind: "IP-CIDR".to_string(),
            pattern: "invalid-cidr".to_string(),
            action: "REJECT".to_string(),
            no_resolve: true,
        },
        SyncedRule {
            kind: "OR".to_string(),
            pattern: "()".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "DOMAIN".to_string(),
            pattern: "example.invalid,DIRECT".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "OR".to_string(),
            pattern: "((DOMAIN,example.invalid,DIRECT))".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "OR".to_string(),
            pattern: "((DOMAIN,))".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "OR".to_string(),
            pattern: "((DOMAIN,example.invalid),)".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "NOT".to_string(),
            pattern: "((OR,((DOMAIN,example.invalid))))".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "DST-PORT".to_string(),
            pattern: "443-1".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "AND".to_string(),
            pattern: "((DOMAIN,example.invalid),(DST-PORT,443-1))".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "RULE-SET".to_string(),
            pattern: "ads".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "GEOIP".to_string(),
            pattern: "JP".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "GEOSITE".to_string(),
            pattern: "ads".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "SRC-IP-CIDR".to_string(),
            pattern: "127.0.0.1/32".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "PROCESS-NAME".to_string(),
            pattern: "browser".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "APP-PACKAGE".to_string(),
            pattern: "example.app".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "NETWORK".to_string(),
            pattern: "udp".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "NOT".to_string(),
            pattern: "((GEOIP,JP))".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "NOT".to_string(),
            pattern: "((RULE-SET,ads))".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "AND".to_string(),
            pattern: "((DOMAIN,example.invalid),(APP-PACKAGE,example.app))".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "DOMAIN-REGEX".to_string(),
            pattern: "[ab]\\.example\\.com$".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "NOT".to_string(),
            pattern: "((DOMAIN-REGEX,[ab]\\.example\\.com$))".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "DOMAIN".to_string(),
            pattern: ".".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "DOMAIN-SUFFIX".to_string(),
            pattern: ".".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "DOMAIN".to_string(),
            pattern: "example..invalid".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "DOMAIN-SUFFIX".to_string(),
            pattern: "example.invalid..".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "DOMAIN".to_string(),
            pattern: ".example.invalid".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "DOMAIN-SUFFIX".to_string(),
            pattern: "example. .invalid".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "OR".to_string(),
            pattern: "((DOMAIN-SUFFIX,.))".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "DOMAIN".to_string(),
            pattern: "*.example.invalid".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "DOMAIN".to_string(),
            pattern: "-example.invalid".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "DOMAIN-SUFFIX".to_string(),
            pattern: "example-.invalid".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "DOMAIN".to_string(),
            pattern: "例子.invalid".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "DOMAIN".to_string(),
            pattern: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.invalid".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "DOMAIN".to_string(),
            pattern: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.z".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
    ] {
        let mut malformed = signed2.snapshot.clone();
        malformed.revision = 3;
        malformed.proxy_rules = vec![malformed_rule];
        let signed_bad = SignedPolicyEnvelope::sign(malformed, &signer).unwrap();
        assert_eq!(engine.apply_signed_policy(&signed_bad).await.unwrap_err(),
                   SyncError::InvalidPolicy);
        assert_eq!(engine.synced_policy_revision().await, 2);
        let (status, _) = http_connect_status_and_echo(
            engine.listen_addr(), "127.0.0.1", target.port(), b"still-v2",
        ).await;
        assert!(status.contains("403"));
    }
    let mut corrected = signed2.snapshot.clone();
    corrected.revision = 3;
    // Positive control: an unambiguous logical rule really rejects the
    // same local target after the corrected revision is accepted.
    corrected.proxy_rules = vec![
        SyncedRule {
            kind: "AND".to_string(),
            pattern: format!("((IP-CIDR,127.0.0.1/32),(DST-PORT,{}),(NETWORK,tcp))", target.port()),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "DOMAIN".to_string(),
            pattern: "LOCALHOST.".to_string(),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
        SyncedRule {
            kind: "AND".to_string(),
            pattern: format!("((DOMAIN-SUFFIX,LOGICAL.LOCALHOST.),(DST-PORT,{}))", target.port()),
            action: "REJECT".to_string(),
            no_resolve: false,
        },
    ];
    let signed3 = SignedPolicyEnvelope::sign(corrected, &signer).unwrap();
    engine.apply_signed_policy(&signed3).await.unwrap();
    assert_eq!(engine.synced_policy_revision().await, 3);
    let (status, _) = http_connect_status_and_echo(
        engine.listen_addr(), "127.0.0.1", target.port(), b"now-v3",
    ).await;
    assert!(status.contains("403"));

    // Both indexed exact and logical suffix matchers must enforce the
    // signed trailing-dot FQDN, including on an ordinary (non-dot) request.
    for host in ["localhost", "localhost.",
                 "a.logical.localhost", "a.logical.localhost."] {
        let (status, _) = http_connect_status_and_echo(
            engine.listen_addr(), host, target.port(), b"",
        ).await;
        assert!(status.contains("403"), "signed FQDN rule did not reject: {status}");
    }

    Ok(())
}
