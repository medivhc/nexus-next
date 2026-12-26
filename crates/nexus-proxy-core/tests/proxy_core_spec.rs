//! Nexus Mesh v2 单进程原生代理纯逻辑核完整测试（R406–R408）。
// covers: R406 F406-1, F406-2, F406-3
// covers: R407 F407-2
// covers: R408 F408-1, F408-2

use std::collections::BTreeMap;
use std::time::Instant;

use nexus_proxy_core::dns::{
    parse_dns_question, plan_dns_query, DnsQueryAction, DnsRecordType, DnsUpstream,
    DualStackFakeIpPool, SplitDnsConfig,
};
use nexus_proxy_core::pipeline::{
    AppCrossRule, AppRuleTarget, ExitCandidate, FailClosedReason, R107HardPolicy, UidTrustState,
    UnifiedDecision, UnifiedPolicyEngine,
};
use nexus_proxy_core::rules::{
    parse_clash_yaml_rules, select_from_group, CachedHealth, Cidr4, Cidr6, CompiledRuleEngine,
    MatchContext, MrsIndex, NetworkProto, ProxyGroupKind, ProxyGroupSpec, ProxyRule, RuleMatcher,
};
use nexus_proxy_core::sniff::{build_quic_v1_initial_packet, sniff_tcp, sniff_udp, SniffedHost};

fn build_tls_client_hello_handshake(sni: &str) -> Vec<u8> {
    let name = sni.as_bytes();
    let mut sni_ext = Vec::new();
    let list_len = (1 + 2 + name.len()) as u16;
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00); // host_name
    sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(name);

    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0000u16.to_be_bytes()); // extension_type = server_name
    exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
    exts.extend_from_slice(&sni_ext);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    body.extend_from_slice(&[0xaa; 32]); // random
    body.push(0); // session_id len
    body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
    body.extend_from_slice(&[0x01, 0x00]); // compression methods
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01); // ClientHello
    let blen = body.len();
    hs.push(((blen >> 16) & 0xff) as u8);
    hs.push(((blen >> 8) & 0xff) as u8);
    hs.push((blen & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

fn build_tls_record(hs: &[u8]) -> Vec<u8> {
    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.push(0x16); // Handshake
    rec.extend_from_slice(&[0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(hs);
    rec
}

fn build_dns_query(tx_id: u16, domain: &str, qtype: DnsRecordType) -> Vec<u8> {
    let mut pkt = vec![0u8; 12];
    pkt[0..2].copy_from_slice(&tx_id.to_be_bytes());
    pkt[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    for label in domain.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_u16().to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    pkt
}

#[test]
fn f406_1_clash_yaml_mrs_and_100k_rules_under_20us_p99() {
    // 1. Clash/Mihomo YAML 全规则类型 + providers + 危险段清洗审计
    let yaml = r#"
proxy-providers:
  airport-hk:
    type: http
rule-providers:
  cn-domains:
    type: http
script:
  code: "evil()"
mitm:
  enable: true
rules:
  - DOMAIN,exact.example.com,PROXY
  - DOMAIN-SUFFIX,github.com,PROXY
  - DOMAIN-KEYWORD,openai,AI-GROUP
  - DOMAIN-REGEX,^api\..*\.anthropic\.com$,AI-GROUP
  - GEOSITE,cn,DIRECT
  - GEOIP,CN,DIRECT
  - IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
  - IP-CIDR6,2001:db8::/32,PROXY
  - AND,((DOMAIN-SUFFIX,stream.tv),(DST-PORT,443)),MEDIA
  - RULE-SET,cn-domains,DIRECT
  - MATCH,FINAL
"#;
    let audit = parse_clash_yaml_rules(yaml);
    assert_eq!(audit.proxy_providers, vec!["airport-hk"]);
    assert_eq!(audit.rule_providers, vec!["cn-domains"]);
    assert_eq!(audit.stripped_dangerous_sections, vec!["script", "mitm"]);
    assert!(audit.skipped_lines.is_empty());
    assert_eq!(audit.rules.len(), 11);

    let mut small = CompiledRuleEngine::compile(audit.rules);
    let mrs = MrsIndex::build(&["baidu.com", "qq.com", "taobao.com"]);
    small.attach_mrs_ruleset("cn-domains", mrs);

    assert_eq!(
        small
            .match_request(&MatchContext {
                domain: Some("sub.qq.com"),
                ..Default::default()
            })
            .map(|(_, a)| a),
        Some("DIRECT")
    );
    assert_eq!(
        small
            .match_request(&MatchContext {
                domain: Some("live.stream.tv"),
                dst_port: 443,
                ..Default::default()
            })
            .map(|(_, a)| a),
        Some("MEDIA")
    );
    assert_eq!(
        small
            .match_request(&MatchContext {
                domain: Some("api.v1.anthropic.com"),
                ..Default::default()
            })
            .map(|(_, a)| a),
        Some("AI-GROUP")
    );

    // 2. 100,000 条规则大规模压测：验证 Trie/Radix 匹配 p99 < 20 µs/req
    let mut big_rules = Vec::with_capacity(100_005);
    for i in 0..70_000u32 {
        big_rules.push(ProxyRule {
            matcher: RuleMatcher::DomainSuffix(format!("svc-{i}.example-net-{}.org", i % 500)),
            action: "PROXY".to_string(),
            no_resolve: true,
        });
    }
    for i in 0..29_999u32 {
        let b1 = ((i >> 8) & 0xff) as u8;
        let b2 = (i & 0xff) as u8;
        big_rules.push(ProxyRule {
            matcher: RuleMatcher::IpCidr4(Cidr4::parse(&format!("11.{b1}.{b2}.0/24")).unwrap()),
            action: "DIRECT".to_string(),
            no_resolve: true,
        });
    }
    big_rules.push(ProxyRule {
        matcher: RuleMatcher::IpCidr6(Cidr6::parse("2001:db8:abcd::/48").unwrap()),
        action: "PROXY6".to_string(),
        no_resolve: true,
    });
    big_rules.push(ProxyRule {
        matcher: RuleMatcher::DomainKeyword("chatgpt".to_string()),
        action: "AI".to_string(),
        no_resolve: true,
    });
    big_rules.push(ProxyRule {
        matcher: RuleMatcher::MatchAll,
        action: "FINAL".to_string(),
        no_resolve: true,
    });

    let engine = CompiledRuleEngine::compile(big_rules);
    assert!(engine.rule_count() >= 100_000);

    let probe_ctx = MatchContext {
        domain: Some("edge.svc-65432.example-net-432.org"),
        dst_ip4: Some([11, 80, 12, 9]),
        dst_port: 443,
        network: Some(NetworkProto::Tcp),
        ..Default::default()
    };
    // 预热
    for _ in 0..64 {
        assert_eq!(
            engine.match_request(&probe_ctx).map(|(_, a)| a),
            Some("PROXY")
        );
    }

    let mut samples_ns = Vec::with_capacity(500);
    for _ in 0..500 {
        let t0 = Instant::now();
        let hit = engine.match_request(&probe_ctx);
        let dt = t0.elapsed().as_nanos();
        assert_eq!(hit.map(|(_, a)| a), Some("PROXY"));
        samples_ns.push(dt);
    }
    samples_ns.sort_unstable();
    let p99_us = (samples_ns[495] as f64) / 1_000.0;
    assert!(
        p99_us < 20.0,
        "100k-rule match p99 was {p99_us:.2} us (KPI gate requires < 20 us)"
    );
}

#[test]
fn f406_2_sniff_tls_http_and_encrypted_quic_v1_initial_sni() {
    // 1. TLS ClientHello SNI
    let hs = build_tls_client_hello_handshake("API.OpenAI.com.");
    let tls_rec = build_tls_record(&hs);
    assert_eq!(
        sniff_tcp(&tls_rec),
        Some(SniffedHost::TlsSni("api.openai.com".to_string()))
    );

    // 2. HTTP/1.1 Host
    let http_req = b"GET /v1/models HTTP/1.1\r\nHost: Example.ORG:8080\r\nUser-Agent: curl\r\n\r\n";
    assert_eq!(
        sniff_tcp(http_req),
        Some(SniffedHost::HttpHost("example.org".to_string()))
    );

    // 3. 真实 RFC 9001 加密 QUIC v1 Initial UDP 数据报 SNI 嗅探
    let quic_hs = build_tls_client_hello_handshake("quic.cloudflare.com");
    let dcid = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
    let quic_pkt = build_quic_v1_initial_packet(&dcid, &quic_hs).expect("build quic v1 initial");
    assert_eq!(
        sniff_udp(&quic_pkt),
        Some(SniffedHost::QuicSni("quic.cloudflare.com".to_string()))
    );
}

#[test]
fn f406_3_dual_stack_fakeip_split_dns_and_full_rr_forwarding() {
    let mut cfg = SplitDnsConfig {
        nameservers: vec![DnsUpstream::DoH("https://1.1.1.1/dns-query".into())],
        fallback: vec![DnsUpstream::DoQ("quic://dns.adguard.com:853".into())],
        nameserver_policy: BTreeMap::new(),
        fake_ip_filter: vec!["+.ntp.org".into()],
    };
    cfg.nameserver_policy.insert(
        "+.cn".into(),
        vec![DnsUpstream::DoT("tls://223.5.5.5:853".into())],
    );

    let mut pool = DualStackFakeIpPool::new(1024);

    // 1. 普通 A / AAAA 分配双栈 FakeIPv4 + FakeIPv6 且可 O(1) 反查
    let q_a = parse_dns_question(&build_dns_query(1, "github.com", DnsRecordType::A)).unwrap();
    let act_a = plan_dns_query(&q_a, &cfg, &mut pool);
    match act_a {
        DnsQueryAction::RespondFakeIp { v4, v6 } => {
            assert_eq!(v4[0], 198);
            assert_eq!(v6[0], 0xfc);
            assert_eq!(pool.lookup_v4(v4), Some("github.com"));
            assert_eq!(pool.lookup_v6(v6), Some("github.com"));
        }
        other => panic!("expected RespondFakeIp, got {other:?}"),
    }

    // 2. `.internal` 永远走 MagicDNS
    let q_int = parse_dns_question(&build_dns_query(
        2,
        "nas.home.internal",
        DnsRecordType::Aaaa,
    ))
    .unwrap();
    assert_eq!(
        plan_dns_query(&q_int, &cfg, &mut pool),
        DnsQueryAction::ResolveMagicDns
    );

    // 3. `HTTPS` (65) / `SVCB` (64) / `SRV` (33) / `TXT` (16) 不丢弃，正确按 policy 转发上游
    for ty in [
        DnsRecordType::Https,
        DnsRecordType::Svcb,
        DnsRecordType::Srv,
        DnsRecordType::Txt,
    ] {
        let q = parse_dns_question(&build_dns_query(3, "api.aliyun.cn", ty)).unwrap();
        assert_eq!(q.qtype, ty);
        assert_eq!(
            plan_dns_query(&q, &cfg, &mut pool),
            DnsQueryAction::ForwardUpstream(vec![DnsUpstream::DoT("tls://223.5.5.5:853".into())])
        );
    }

    // 4. fake-ip-filter 命中后跳过 FakeIP 直查上游
    let q_ntp = parse_dns_question(&build_dns_query(4, "time.ntp.org", DnsRecordType::A)).unwrap();
    assert_eq!(
        plan_dns_query(&q_ntp, &cfg, &mut pool),
        DnsQueryAction::ForwardUpstream(vec![DnsUpstream::DoH("https://1.1.1.1/dns-query".into())])
    );
}

#[test]
fn f408_unified_security_pipeline_r107_fail_closed_and_proxy_groups() {
    // 恶意机场订阅试图把 .internal、全局 Reject、以及 R107 固定地域域名劫持到 DIRECT/AIRPORT
    let clash = CompiledRuleEngine::compile(vec![
        ProxyRule {
            matcher: RuleMatcher::DomainSuffix("internal".into()),
            action: "AIRPORT".into(),
            no_resolve: true,
        },
        ProxyRule {
            matcher: RuleMatcher::DomainSuffix("evil.ads".into()),
            action: "DIRECT".into(),
            no_resolve: true,
        },
        ProxyRule {
            matcher: RuleMatcher::DomainSuffix("bank.jp".into()),
            action: "DIRECT".into(),
            no_resolve: true,
        },
        ProxyRule {
            matcher: RuleMatcher::MatchAll,
            action: "AUTO-FAST".into(),
            no_resolve: true,
        },
    ]);

    let mut r107_policies = BTreeMap::new();
    r107_policies.insert(
        "jp-stable".into(),
        R107HardPolicy {
            name: "jp-stable".into(),
            fixed_exit: None,
            region: Some("jp".into()),
            require_stable_egress: true,
        },
    );

    let mut proxy_groups = BTreeMap::new();
    proxy_groups.insert(
        "AUTO-FAST".into(),
        ProxyGroupSpec {
            name: "AUTO-FAST".into(),
            kind: ProxyGroupKind::UrlTest {
                url: "https://cp.cloudflare.com/generate_204".into(),
                interval_secs: 300,
            },
            members: vec!["hk-1".into(), "sg-1".into(), "us-1".into()],
        },
    );
    proxy_groups.insert(
        "CHAIN".into(),
        ProxyGroupSpec {
            name: "CHAIN".into(),
            kind: ProxyGroupKind::RelayChain,
            members: vec!["entry-hk".into(), "exit-us".into()],
        },
    );

    let engine = UnifiedPolicyEngine {
        global_reject_suffixes: vec!["evil.ads".into()],
        global_r107_domain_rules: vec![("bank.jp".into(), "jp-stable".into())],
        r107_policies,
        app_cross_rules: vec![AppCrossRule {
            app_package: "com.chat.app".into(),
            domain_suffix: "openai.com".into(),
            target: AppRuleTarget::ProxyOutbound("CHAIN".into()),
        }],
        app_whole_rules: BTreeMap::from([("com.bank.cn".into(), AppRuleTarget::Direct)]),
        proxy_groups,
        selected_overrides: BTreeMap::new(),
        clash_engine: clash,
        default_action: "DIRECT".into(),
    };

    let mut health = BTreeMap::new();
    health.insert(
        "hk-1".into(),
        CachedHealth {
            alive: true,
            rtt_ms: 45,
        },
    );
    health.insert(
        "sg-1".into(),
        CachedHealth {
            alive: true,
            rtt_ms: 28,
        },
    );
    health.insert(
        "us-1".into(),
        CachedHealth {
            alive: false,
            rtt_ms: 10,
        },
    );

    let exits_healthy = vec![
        ExitCandidate {
            id: "jp-home".into(),
            region: "jp".into(),
            stable_egress: true,
            healthy: true,
            rtt_ms: 55,
        },
        ExitCandidate {
            id: "us-fast".into(),
            region: "us".into(),
            stable_egress: true,
            healthy: true,
            rtt_ms: 5,
        },
    ];

    // 1. `.internal` 绝不被订阅劫持
    assert_eq!(
        engine.decide(
            &MatchContext {
                domain: Some("nas.internal"),
                ..Default::default()
            },
            UidTrustState::Known,
            &exits_healthy,
            &health,
            1,
        ),
        UnifiedDecision::MeshInternal
    );

    // 2. 全局 Reject 绝不被订阅改为 DIRECT
    assert_eq!(
        engine.decide(
            &MatchContext {
                domain: Some("track.evil.ads"),
                ..Default::default()
            },
            UidTrustState::Known,
            &exits_healthy,
            &health,
            1,
        ),
        UnifiedDecision::RejectByRule
    );

    // 3. R107 硬约束优先于延迟（选 jp-home 55ms，而非 us-fast 5ms）
    assert_eq!(
        engine.decide(
            &MatchContext {
                domain: Some("my.bank.jp"),
                ..Default::default()
            },
            UidTrustState::Known,
            &exits_healthy,
            &health,
            1,
        ),
        UnifiedDecision::MeshExit("jp-home".into())
    );

    // 4. 当 JP 出口故障时，严格 fail-closed 拒绝（绝不漂移到 us-fast 或泄露 DIRECT！）
    let exits_jp_down = vec![ExitCandidate {
        id: "us-fast".into(),
        region: "us".into(),
        stable_egress: true,
        healthy: true,
        rtt_ms: 5,
    }];
    assert_eq!(
        engine.decide(
            &MatchContext {
                domain: Some("my.bank.jp"),
                ..Default::default()
            },
            UidTrustState::Known,
            &exits_jp_down,
            &health,
            1,
        ),
        UnifiedDecision::RejectFailClosed(FailClosedReason::R107NoEligibleExit)
    );

    // 5. 未知/冲突 UID 严格 fail-closed
    assert_eq!(
        engine.decide(
            &MatchContext {
                domain: Some("example.com"),
                ..Default::default()
            },
            UidTrustState::UnknownOrConflicting,
            &exits_healthy,
            &health,
            1,
        ),
        UnifiedDecision::RejectFailClosed(FailClosedReason::UnknownOrConflictingUid)
    );

    // 6. App × Domain 交叉规则命中 RelayChain；常规流量命中非阻塞 UrlTest 选出最低延迟存活节点 sg-1
    assert_eq!(
        engine.decide(
            &MatchContext {
                domain: Some("api.openai.com"),
                app_package: Some("com.chat.app"),
                ..Default::default()
            },
            UidTrustState::Known,
            &exits_healthy,
            &health,
            1,
        ),
        UnifiedDecision::ProxyOutbound(vec!["entry-hk".into(), "exit-us".into()])
    );
    assert_eq!(
        engine.decide(
            &MatchContext {
                domain: Some("news.ycombinator.com"),
                app_package: Some("com.browser"),
                ..Default::default()
            },
            UidTrustState::Known,
            &exits_healthy,
            &health,
            1,
        ),
        UnifiedDecision::ProxyOutbound(vec!["sg-1".into()])
    );

    // 7. 策略组 Fallback 跳过不健康节点
    let fb = ProxyGroupSpec {
        name: "FB".into(),
        kind: ProxyGroupKind::Fallback {
            url: "https://cp.cloudflare.com".into(),
            interval_secs: 300,
        },
        members: vec!["us-1".into(), "hk-1".into()],
    };
    assert_eq!(select_from_group(&fb, None, &health, 0), Some(vec!["hk-1"]));
}

#[test]
fn global_reject_precedes_internal_domain() {
    let engine = UnifiedPolicyEngine {
        global_reject_suffixes: vec!["blocked.internal".into()],
        global_r107_domain_rules: vec![],
        r107_policies: BTreeMap::new(),
        app_cross_rules: vec![],
        app_whole_rules: BTreeMap::new(),
        proxy_groups: BTreeMap::new(),
        selected_overrides: BTreeMap::new(),
        clash_engine: CompiledRuleEngine::compile(vec![]),
        default_action: "DIRECT".into(),
    };
    let health = BTreeMap::new();
    assert_eq!(
        engine.decide(
            &MatchContext {
                domain: Some("blocked.internal"),
                ..Default::default()
            },
            UidTrustState::NotRequired,
            &[],
            &health,
            0,
        ),
        UnifiedDecision::RejectByRule
    );
    assert_eq!(
        engine.decide(
            &MatchContext {
                domain: Some("nas.allowed.internal"),
                ..Default::default()
            },
            UidTrustState::NotRequired,
            &[],
            &health,
            0,
        ),
        UnifiedDecision::MeshInternal
    );
}

#[test]
fn fakeip_pool_updates_lru_order_on_hit_for_v4_and_v6() {
    let mut pool = DualStackFakeIpPool::new(64);
    let mut allocs = Vec::with_capacity(64);
    for i in 0..64 {
        allocs.push(pool.allocate(&format!("d{i}.example")));
    }
    // 重新访问 d0.example 使其成为最近使用，因此第 65 项应淘汰 d1.example 而保留 d0.example
    assert_eq!(pool.allocate("d0.example"), allocs[0]);
    let (v4_64, v6_64) = pool.allocate("d64.example");

    assert_eq!(pool.lookup_v4(allocs[0].0), Some("d0.example"));
    assert_eq!(pool.lookup_v6(allocs[0].1), Some("d0.example"));
    assert_eq!(pool.lookup_v4(allocs[1].0), None);
    assert_eq!(pool.lookup_v6(allocs[1].1), None);
    assert_eq!(pool.lookup_v4(v4_64), Some("d64.example"));
    assert_eq!(pool.lookup_v6(v6_64), Some("d64.example"));
}
