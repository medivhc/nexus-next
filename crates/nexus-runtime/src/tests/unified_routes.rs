//! Exercise compiled rules through the runtime SOCKS handshake, without a public subscription.
use super::*;
use nexus_net_core::import::{UnifiedClashBinding, UnifiedClashInput, UnifiedClashSnapshot};
use std::net::SocketAddr;

async fn exchange(mut peer: DuplexStream, target: &str, identity: u8) {
    let expected = socks5::request(&Target::parse(target).unwrap());
    let mut greeting = [0u8; 3];
    peer.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    peer.write_all(&[5, 0]).await.unwrap();
    let mut request = vec![0; expected.len()];
    peer.read_exact(&mut request).await.unwrap();
    assert_eq!(request, expected);
    peer.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0, identity]).await.unwrap();
}

#[tokio::test]
async fn two_fixed_socks5_outbounds_are_selected_per_flow_without_cross_talk_or_direct_fallback() {
    let node = Node::new(TestTransport::default(), TestSystem(Rc::default()), "unified").unwrap();
    let japan: SocketAddr = "127.0.0.1:18081".parse().unwrap();
    let us: SocketAddr = "127.0.0.1:18082".parse().unwrap();
    node.set_unified_routes(Some(UnifiedClashInput {
        rules: vec!["DOMAIN,jp.test,Japan".into(), "DOMAIN,us.test,US".into(), "MATCH,REJECT".into()],
        fixed_socks5: vec![
            UnifiedClashBinding { group: "Japan".into(), address: japan },
            UnifiedClashBinding { group: "US".into(), address: us },
        ],
    })).unwrap();

    let (jp_socket, jp_peer) = tokio::io::duplex(128);
    let (us_socket, us_peer) = tokio::io::duplex(128);
    let (direct_socket, _direct_peer) = tokio::io::duplex(128);
    let direct: SocketAddr = "192.0.2.15:443".parse().unwrap();
    node.system.0.dns.borrow_mut().insert("jp.test".into(), vec![direct.ip()]);
    node.system.0.tcp_targets.borrow_mut().extend([(japan, jp_socket), (us, us_socket), (direct, direct_socket)]);

    let jp_target = Target::parse("jp.test:443").unwrap();
    let us_target = Target::parse("us.test:443").unwrap();
    let (jp, usa, (), ()) = tokio::time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            node.open_outbound(&jp_target, "socks5"),
            node.open_outbound(&us_target, "http"),
            exchange(jp_peer, "jp.test:443", b'J'),
            exchange(us_peer, "us.test:443", b'U'),
        )
    }).await.expect("both loopback handshakes");
    let Ok(managed_policy::OpenedPolicyStream { upstream: Upstream::Tcp(mut jp), .. }) = jp else { panic!("Japan must use SOCKS5") };
    let Ok(managed_policy::OpenedPolicyStream { upstream: Upstream::Tcp(mut usa), .. }) = usa else { panic!("US must use SOCKS5") };
    assert_eq!(jp.read_u8().await.unwrap(), b'J');
    assert_eq!(usa.read_u8().await.unwrap(), b'U');

    assert!(node.flow_records(20).iter().any(|flow|
        flow.decision_reason == "unified_rule" && flow.matched_rule_id == Some(1)));

    // On the second dial Japan's test listener is gone even though a direct route would be reachable.
    assert!(matches!(node.open_outbound(&jp_target, "socks5").await, Err(ProxyFail::Unreachable(_))));
    let unmatched = Target::parse("blocked.test:443").unwrap();
    assert!(matches!(node.open_outbound(&unmatched, "socks5").await, Err(ProxyFail::Rejected)));
    let private = Target::parse("web.home.internal:443").unwrap();
    assert!(matches!(node.decide_route(&private), Decision::Service { .. }));
    assert!(node.open_outbound(&private, "socks5").await.is_err());
    assert!(node.system.0.tcp_targets.borrow().contains_key(&direct));
}

// covers: R100, R107, R150
#[test]
fn unified_activation_is_atomic_and_preserves_explicit_and_private_routes() {
    let new_node = |system| Node::new(TestTransport::default(), system, "test").unwrap();
    let system = TestSystem(Rc::default());
    let node = new_node(system.clone());
    let target = |label| Target::parse(label).unwrap();
    let jp = target("jp.test:443");
    let alien = target("alien.test:443");
    assert_eq!(node.decide_route(&alien), Decision::Default(Outbound::Direct));
    node.route_add(Rule { matcher: route::Matcher::parse_domain_exact("blocked.test").unwrap(), outbound: Outbound::Reject }).unwrap();

    let input = UnifiedClashInput {
        rules: vec!["DOMAIN,jp.test,jp".into(), "MATCH,REJECT".into()],
        fixed_socks5: vec![UnifiedClashBinding { group: "jp".into(), address: "127.0.0.1:18081".parse().unwrap() }],
    };
    assert!(matches!(node.set_unified_routes(Some(input)).unwrap(), CtlResponse::UnifiedRoutes { active: true, rules: 1 }));
    let decision = Decision::Default(Outbound::Socks5("127.0.0.1:18081".into()));
    assert_eq!(node.decide_route(&jp), decision);
    assert_eq!(node.managed_route_layer(&jp, &TunRouting::Application { outbound: None, app_id: Some("browser.service".into()) }).decision, decision);
    assert_eq!(node.decide_route(&alien), Decision::Default(Outbound::Reject));
    assert!(matches!(node.decide_route(&target("blocked.test:443")), Decision::Rule { outbound: Outbound::Reject, .. }));
    assert!(matches!(node.decide_route(&target("web.test.internal:443")), Decision::Service { .. }));
    assert!(matches!(node.route_explain("jp.test:443").unwrap(), RouteExplanation::Unified { index: Some(1), .. }));

    system.0.fail_route_write.set(true);
    assert!(node.set_unified_routes(None).is_err());
    assert_eq!(node.decide_route(&jp), decision);
    system.0.fail_route_write.set(false);
    let restored = new_node(system.clone());
    assert_eq!(restored.decide_route(&jp), decision);
    restored.set_unified_routes(None).unwrap();
    assert_eq!(new_node(system.clone()).decide_route(&alien), Decision::Default(Outbound::Direct));
    save(&system, KEY_UNIFIED_ROUTES, &UnifiedClashSnapshot { version: 999, input: None }).unwrap();
    assert!(Node::new(TestTransport::default(), system, "test").is_err());
}

// covers: R100, R107
#[test]
fn switching_unified_policy_revokes_only_changed_flows_and_rejects_old_dials() {
    let node = Node::new(TestTransport::default(), TestSystem(Rc::default()), "test").unwrap();
    let switched = Target::parse("changed.test:443").unwrap();
    let stable = Target::parse("stable.test:443").unwrap();
    let previous = node.decide_route(&switched);
    let mut old = node.guard_policy_flow(1, &switched, TunRouting::FakeIp, None, previous.clone()).unwrap();
    let mut unchanged = node.guard_policy_flow(2, &stable, TunRouting::FakeIp, None, node.decide_route(&stable)).unwrap();
    let input = UnifiedClashInput {
        rules: vec!["DOMAIN,changed.test,JP".into(), "MATCH,DIRECT".into()],
        fixed_socks5: vec![UnifiedClashBinding { group: "JP".into(), address: "127.0.0.1:18081".parse().unwrap() }],
    };

    node.system.0.fail_route_write.set(true);
    assert!(node.set_unified_routes(Some(input.clone())).is_err());
    assert_eq!(old.revoked.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Empty));
    node.system.0.fail_route_write.set(false);
    node.set_unified_routes(Some(input)).unwrap();
    assert_eq!(old.revoked.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Closed));
    assert_eq!(unchanged.revoked.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Empty));

    // A connection started just before commit may finish dialing afterward.
    assert!(node.guard_policy_flow(3, &switched, TunRouting::FakeIp, None, previous).is_none());
    let mut new_socket = node.guard_policy_flow(4, &switched, TunRouting::FakeIp, None, node.decide_route(&switched)).unwrap();
    assert_eq!(new_socket.revoked.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Empty));
    node.set_unified_routes(None).unwrap();
    assert_eq!(new_socket.revoked.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Closed));
    assert_eq!(unchanged.revoked.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Empty));
}
