// covers: R406 F406-1
// covers: R407 F407-1, F407-2

use nexus_proxy_core::rules::ProxyGroupKind;
use nexus_proxy_core::subscription::{parse_clash_subscription, ParsedProxyConfig};

#[test]
fn parses_block_and_flow_style_proxies_and_groups() {
    let yaml = r#"
port: 7890
proxies:
  - name: "HK-Trojan, 01"
    type: trojan
    server: hk1.example.test
    port: 443
    password: "tr-secret-password"
    sni: cdn.example.test
    alpn:
      - h2
      - http/1.1
    udp: true
    skip-cert-verify: false
  - {name: "JP-Hy2", type: hysteria2, server: jp1.example.test, port: "8443", password: "hy2-secret-password", sni: "hy2.example.test", obfs: salamander, obfs-password: "obfs-secret-password", up: "50 Mbps", down: "1 Gbps", udp: true, skip-cert-verify: true}
  - name: US-AnyTLS
    type: anytls
    server: us1.example.test
    port: 443
    password: anytls-secret-password
    sni: anytls.example.test
    alpn: [h2, http/1.1]
    idle-session-check-interval: 30
    idle-session-timeout: 60
    min-idle-session: 2
  - name: SG-Reality
    type: vless
    server: sg1.example.test
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: www.example.test
    flow: xtls-rprx-vision
    client-fingerprint: chrome
    reality-opts:
      public-key: reality-pubkey-secret
      short-id: "01ab"
  - {name: "DE-VLESS-Flow", type: vless, server: de1.example.test, port: 443, uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", tls: true, servername: "de.example.test", reality-opts: {public-key: "flow-pubkey-secret", short-id: "00ff"}}
  - name: SS-2022
    type: ss
    server: ss1.example.test
    port: 8388
    cipher: 2022-blake3-aes-256-gcm
    password: "ss2022-secret-psk-base64"
    udp: true
  - name: SS-Legacy
    type: ss
    server: ss2.example.test
    port: 8388
    cipher: aes-256-gcm
    password: "ss-legacy-secret"
  - name: Local-Socks5
    type: socks5
    server: 127.0.0.1
    port: 1080
    username: "socks-secret-user"
    password: "socks-secret-pass"
  - name: Local-Http
    type: http
    server: 127.0.0.1
    port: 8080
    username: "http-secret-user"
    password: "http-secret-pass"
    tls: true
    sni: proxy.example.test
  - name: Bad-Port
    type: trojan
    server: bad.example.test
    port: 0
    password: "should-not-leak-in-skipped"
  - name: Unknown-Proto
    type: unknownproto
    server: unk.example.test
    port: 443
    password: "also-should-not-leak"

proxy-groups:
  - name: Auto
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 120
    proxies:
      - "HK-Trojan, 01"
      - JP-Hy2
  - {name: LB-RR, type: load-balance, strategy: round-robin, proxies: [US-AnyTLS, SG-Reality]}
  - name: Chain
    type: relay
    proxies:
      - Local-Socks5
      - US-AnyTLS
  - name: Selector
    type: select
    proxies: [Auto, LB-RR, DIRECT]
"#;

    let parsed = parse_clash_subscription(yaml);
    assert_eq!(parsed.proxies.len(), 9);
    assert_eq!(parsed.skipped_proxies.len(), 2);
    assert_eq!(parsed.proxy_groups.len(), 4);
    assert!(parsed.skipped_groups.is_empty());

    // Trojan block
    assert_eq!(parsed.proxies[0].name, "HK-Trojan, 01");
    assert_eq!(parsed.proxies[0].protocol_tag(), "trojan");
    assert!(!parsed.proxies[0].allow_insecure_tls());
    assert_eq!(parsed.proxies[0].effective_sni(), "cdn.example.test");
    assert!(parsed.proxies[0].udp);

    // Hysteria2 flow preserves skip-cert-verify: true
    assert_eq!(parsed.proxies[1].protocol_tag(), "hysteria2");
    assert_eq!(parsed.proxies[1].port, 8443);
    assert!(parsed.proxies[1].allow_insecure_tls());
    match &parsed.proxies[1].config {
        ParsedProxyConfig::Hysteria2 {
            obfs,
            up_mbps,
            down_mbps,
            ..
        } => {
            assert_eq!(obfs.as_deref(), Some("salamander"));
            assert_eq!(*up_mbps, Some(50));
            assert_eq!(*down_mbps, Some(1000));
        }
        other => panic!("unexpected config: {other:?}"),
    }

    // AnyTLS
    assert_eq!(parsed.proxies[2].protocol_tag(), "anytls");
    match &parsed.proxies[2].config {
        ParsedProxyConfig::AnyTls {
            alpn,
            idle_session_check_interval,
            idle_session_timeout,
            min_idle_session,
            ..
        } => {
            assert_eq!(alpn, &vec!["h2".to_string(), "http/1.1".to_string()]);
            assert_eq!(*idle_session_check_interval, Some(30));
            assert_eq!(*idle_session_timeout, Some(60));
            assert_eq!(*min_idle_session, Some(2));
        }
        other => panic!("unexpected config: {other:?}"),
    }

    // VLESS Reality block & flow
    match &parsed.proxies[3].config {
        ParsedProxyConfig::Vless {
            tls,
            sni,
            reality_public_key,
            short_id,
            ..
        } => {
            assert!(*tls);
            assert_eq!(sni.as_deref(), Some("www.example.test"));
            assert_eq!(reality_public_key.as_deref(), Some("reality-pubkey-secret"));
            assert_eq!(short_id.as_deref(), Some("01ab"));
        }
        other => panic!("unexpected config: {other:?}"),
    }
    match &parsed.proxies[4].config {
        ParsedProxyConfig::Vless {
            reality_public_key,
            short_id,
            ..
        } => {
            assert_eq!(reality_public_key.as_deref(), Some("flow-pubkey-secret"));
            assert_eq!(short_id.as_deref(), Some("00ff"));
        }
        other => panic!("unexpected config: {other:?}"),
    }

    // SS-2022 vs Legacy SS
    assert_eq!(parsed.proxies[5].protocol_tag(), "ss2022");
    assert_eq!(parsed.proxies[6].protocol_tag(), "ss-legacy");

    // Proxy groups
    assert_eq!(
        parsed.proxy_groups[0].kind,
        ProxyGroupKind::UrlTest {
            url: "http://www.gstatic.com/generate_204".to_string(),
            interval_secs: 120,
        }
    );
    assert_eq!(
        parsed.proxy_groups[1].kind,
        ProxyGroupKind::LoadBalanceRoundRobin
    );
    assert_eq!(parsed.proxy_groups[2].kind, ProxyGroupKind::RelayChain);
    assert_eq!(parsed.proxy_groups[3].kind, ProxyGroupKind::Select);
    let spec = parsed.proxy_groups[2].clone().into_spec();
    assert_eq!(spec.members, vec!["Local-Socks5", "US-AnyTLS"]);

    // Debug redaction guarantee across ALL parsed nodes and skipped entries
    let secrets = [
        "tr-secret-password",
        "hy2-secret-password",
        "obfs-secret-password",
        "anytls-secret-password",
        "11111111-2222-3333-4444-555555555555",
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "reality-pubkey-secret",
        "flow-pubkey-secret",
        "01ab",
        "00ff",
        "ss2022-secret-psk-base64",
        "ss-legacy-secret",
        "socks-secret-user",
        "socks-secret-pass",
        "http-secret-user",
        "http-secret-pass",
        "should-not-leak-in-skipped",
        "also-should-not-leak",
    ];
    let debug_all = format!("{:?}", parsed);
    for secret in secrets {
        assert!(
            !debug_all.contains(secret),
            "Debug output leaked secret: {secret}"
        );
    }
    assert!(debug_all.contains("[redacted]"));
}
