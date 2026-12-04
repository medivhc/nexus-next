//! Exercise compiled rules through the runtime SOCKS handshake, without a public subscription.
use super::*;
use nexus_net_core::import::compile_unified_clash;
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
    let map = [("Japan".to_owned(), japan), ("US".to_owned(), us)].into();
    let plan = compile_unified_clash(&["DOMAIN,jp.test,Japan", "DOMAIN,us.test,US", "MATCH,REJECT"], &map).unwrap();
    // Exercise runtime selection, not activation: all changes are test-local and no daemon state is saved.
    node.routes.borrow_mut().rules = plan.rules;
    *node.default_outbound.borrow_mut() = plan.default;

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

    // On the second dial Japan's test listener is gone even though a direct route would be reachable.
    assert!(matches!(node.open_outbound(&jp_target, "socks5").await, Err(ProxyFail::Unreachable(_))));
    let unmatched = Target::parse("blocked.test:443").unwrap();
    assert!(matches!(node.open_outbound(&unmatched, "socks5").await, Err(ProxyFail::Rejected)));
    let private = Target::parse("web.home.internal:443").unwrap();
    assert!(matches!(node.decide_route(&private), Decision::Service { .. }));
    assert!(node.open_outbound(&private, "socks5").await.is_err());
    assert!(node.system.0.tcp_targets.borrow().contains_key(&direct));
}
