// covers: R155, R159
//! DNS 解析探测（R155）：同一个名字服务（`answer_dns`）回答诊断自己造的 A/AAAA 查询，报告分类、规则、路由和结果。
use super::*;
use nexus_net_core::dns_policy::DnsAction;
use nexus_wire::{DnsProbeKind, DnsProbeRcode};
use std::net::IpAddr;

fn node_in_network() -> Node<TestTransport, TestSystem> {
    let node = Node::new(TestTransport::default(), TestSystem(Rc::default()), "phone").unwrap();
    let key = SecretKey::from_seed([3; 32]);
    let devices = [("phone", node.me()), ("home", NodeId([7; 32])), ("win-host", NodeId([8; 32]))]
        .map(|(name, node_id)| Device { node_id, name: name.into(), role: DeviceRole::Member, added_at: Timestamp(0) });
    let roster = Roster { root: key.public(), version: 1, anchor: None, web_keys: Vec::new(), revoked_agents: Vec::new(), devices: devices.into() };
    node.trust.borrow_mut().roster = Some(roster.sign(&key));
    node.enable_tun("test", FakePool::new([198, 18, 0, 0].into(), 16).unwrap());
    node
}

const QUICK: Duration = Duration::from_millis(200);

#[tokio::test]
async fn internal_names_are_classified_like_the_route_decision() {
    let node = node_in_network();

    // 两段式（R159）：设备在名册里时是设备地址，分配临时地址；AAAA 为空。
    let report = node.dns_probe("Win-Host.internal.", false, QUICK).await.unwrap();
    assert_eq!(report.name, "win-host.internal");
    assert_eq!(report.kind, DnsProbeKind::DeviceOnly { device: "win-host".into(), device_known: true });
    assert_eq!(report.a.rcode, DnsProbeRcode::Ok);
    assert!(report.a.fake_ip);
    assert_eq!((report.aaaa.rcode, report.aaaa.addrs.len()), (DnsProbeRcode::Ok, 0));
    assert_eq!(report.route, "device");
    assert_eq!(report.dns_rule, "private_internal");
    assert!(report.tun_enabled);
    assert_eq!(report.tun_net.as_deref(), Some("198.18.0.0/16"));
    assert_eq!(report.dns_server, Some([198, 18, 0, 2].into()));

    let report = node.dns_probe("nosuch.internal", false, QUICK).await.unwrap();
    assert_eq!(report.kind, DnsProbeKind::DeviceOnly { device: "nosuch".into(), device_known: false });
    assert_eq!(report.a.rcode, DnsProbeRcode::Nxdomain, "不在名册里的设备不分配地址");

    let report = node.dns_probe("a.b.c.internal", false, QUICK).await.unwrap();
    assert_eq!(report.kind, DnsProbeKind::BadInternal);
    assert_eq!(report.a.rcode, DnsProbeRcode::Nxdomain);

    let report = node.dns_probe("web.nosuch.internal", false, QUICK).await.unwrap();
    assert_eq!(report.kind, DnsProbeKind::Service { service: "web".into(), device: "nosuch".into(), device_known: false });
    assert_eq!(report.a.rcode, DnsProbeRcode::Nxdomain);

    // 三段式、设备在名册：分配临时地址；AAAA 是没有记录的 NOERROR。
    let report = node.dns_probe("web.home.internal", false, QUICK).await.unwrap();
    assert_eq!(report.kind, DnsProbeKind::Service { service: "web".into(), device: "home".into(), device_known: true });
    assert_eq!(report.route, "service");
    assert_eq!(report.a.rcode, DnsProbeRcode::Ok);
    assert!(report.a.fake_ip);
    let [IpAddr::V4(ip)] = report.a.addrs[..] else { panic!("应有一个 IPv4 地址：{:?}", report.a) };
    assert_eq!(ip.octets()[..2], [198, 18]);
    assert_eq!(report.aaaa.rcode, DnsProbeRcode::Ok);
    assert!(report.aaaa.addrs.is_empty() && !report.aaaa.fake_ip);
    // 与 App 的真实查询是同一个地址（同一个名字总是同一个地址）。
    let again = node.dns_probe("web.home.internal", false, QUICK).await.unwrap();
    assert_eq!(again.a.addrs, report.a.addrs);
}

#[tokio::test]
async fn public_names_report_the_upstream_outcome() {
    let node = node_in_network();
    node.system.0.dns.borrow_mut().insert("ok.test".into(), vec![IpAddr::from([192, 0, 2, 10])]);
    node.system.0.dns_fail.borrow_mut().insert("broken.test".into());
    node.system.0.dns_hang.borrow_mut().insert("slow.test".into());

    let report = node.dns_probe("ok.test", false, QUICK).await.unwrap();
    assert_eq!(report.kind, DnsProbeKind::Public);
    assert_eq!(report.route, "default:direct");
    assert_eq!(report.a.rcode, DnsProbeRcode::Ok);
    assert_eq!(report.a.addrs, vec![IpAddr::from([192, 0, 2, 10])]);
    assert!(!report.a.fake_ip);

    assert_eq!(node.dns_probe("missing.test", false, QUICK).await.unwrap().a.rcode, DnsProbeRcode::Nxdomain);
    assert_eq!(node.dns_probe("broken.test", false, QUICK).await.unwrap().a.rcode, DnsProbeRcode::Servfail);
    assert_eq!(node.dns_probe("slow.test", false, QUICK).await.unwrap().a.rcode, DnsProbeRcode::Timeout);

    // 全量接管：同一个名字由 Nexus 接管，返回临时地址。
    let report = node.dns_probe("ok.test", true, QUICK).await.unwrap();
    assert!(report.full_capture);
    assert_eq!(report.a.rcode, DnsProbeRcode::Ok);
    assert!(report.a.fake_ip);
}

#[tokio::test]
async fn dns_rules_and_tun_state_are_reported() {
    let node = node_in_network();
    node.dns_rule_add(DnsRule {
        id: "ads".into(),
        matcher: route::Matcher::parse_domain("ads.test").unwrap(),
        action: DnsAction::BlockNxdomain,
    })
    .unwrap();
    let report = node.dns_probe("x.ads.test", false, QUICK).await.unwrap();
    assert_eq!(report.dns_rule, "block_nxdomain:ads");
    assert_eq!(report.a.rcode, DnsProbeRcode::Nxdomain);

    // 不合法的名字不探测。
    for bad in ["", " ", "a b.test", "a\u{7}.test", &"x".repeat(254)] {
        let error = node.dns_probe(bad, false, QUICK).await.unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidInput, "{bad:?}");
    }

    // 不是完整节点：如实报告，不假装解析过。
    let plain = Node::new(TestTransport::default(), TestSystem(Rc::default()), "laptop").unwrap();
    let report = plain.dns_probe("web.home.internal", false, QUICK).await.unwrap();
    assert!(!report.tun_enabled);
    assert_eq!(report.tun_net, None);
    assert_eq!(report.a.rcode, DnsProbeRcode::Servfail);
}

#[test]
fn agents_cannot_probe() {
    let node = Node::new(TestTransport::default(), TestSystem(Rc::default()), "phone").unwrap();
    let root = SecretKey::from_seed([9; 32]);
    let key = SecretKey::from_seed([10; 32]);
    let cert = AgentCert {
        agent: key.public(),
        label: "bot".into(),
        not_before: Timestamp(0),
        not_after: Timestamp(u64::MAX),
        grants: Vec::new(),
    }
    .issue(&root);
    let agent = AgentCredential { cert, secret: [10; 32] };
    let error = node
        .check_credential(&agent, &CtlRequest::DnsProbe { name: "web.home.internal".into(), full_capture: false })
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Denied);
    assert!(error.message.contains("DNS"), "{}", error.message);
}

#[tokio::test]
async fn dns_policy_blocks_explicit_proxy_and_cached_tun_destinations_before_dial() {
    let node = node_in_network();
    let host = "blocked.fixture.test";
    let target = Target { host: Host::Name(host.into()), port: 443 };
    // Simulate a DNS record retained by an application before the deny rule was added.
    let fake = node.tun.borrow_mut().as_mut().unwrap().1.assign(host);
    let destination = std::net::SocketAddr::new(fake.into(), 443);
    *node.default_outbound.borrow_mut() = Outbound::Socks5("127.0.0.1:9999".into());
    node.dns_rule_add(DnsRule {
        id: "fixture-block".into(),
        matcher: route::Matcher::parse_domain_exact(host).unwrap(),
        action: DnsAction::BlockNxdomain,
    }).unwrap();

    let answer = node.dns_probe(host, true, QUICK).await.unwrap();
    assert_eq!(answer.a.rcode, DnsProbeRcode::Nxdomain);
    assert_eq!(answer.dns_rule, "block_nxdomain:fixture-block");
    for ingress in ["socks5", "http"] {
        assert!(matches!(node.open_outbound(&target, ingress).await, Err(ProxyFail::Rejected)));
    }
    let (_client, tun) = tokio::io::duplex(128);
    node.serve_tun(Box::new(tun), destination, TunRouting::FullCapture).await;
    let (_client, tun) = tokio::io::duplex(128);
    node.serve_tun_udp(Box::new(tun), destination, TunRouting::FullCapture).await;

    let flows = node.flow_records(8);
    assert_eq!(flows.len(), 4, "{flows:?}");
    for flow in &flows {
        assert_eq!(flow.decision, "reject");
        assert_eq!(flow.decision_reason, "dns_policy");
        assert_eq!(flow.error_code.as_deref(), Some("dns_block_nxdomain"));
        assert_eq!(flow.outcome, nexus_wire::flow::FlowOutcome::Blocked);
        assert!(flow.path_scope.is_none());
    }
    assert!(flows.iter().any(|flow| flow.protocol == FlowProtocol::Udp));
    assert!(flows.iter().any(|flow| flow.ingress == "tun" && flow.protocol == FlowProtocol::Tcp));
}

#[tokio::test]
async fn unified_plan_dns_probe_reports_the_actual_domain_rule_and_fallback() {
    use nexus_net_core::import::{UnifiedClashBinding, UnifiedClashInput};

    let node = node_in_network();
    node.set_unified_routes(Some(UnifiedClashInput {
        rules: vec!["DOMAIN,jp.test,jp".into(), "MATCH,REJECT".into()],
        fixed_socks5: vec![UnifiedClashBinding { group: "jp".into(), address: "127.0.0.1:18081".parse().unwrap() }],
    })).unwrap();

    let selected = node.dns_probe("jp.test", false, QUICK).await.unwrap();
    assert_eq!(selected.route, "unified_rule:1:socks5:127.0.0.1:18081");
    assert!(selected.a.fake_ip);
    let fallback = node.dns_probe("other.test", false, QUICK).await.unwrap();
    assert_eq!(fallback.route, "unified_match:reject");
    let internal = node.dns_probe("web.home.internal", false, QUICK).await.unwrap();
    assert_eq!(internal.route, "service");
}
