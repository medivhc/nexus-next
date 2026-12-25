// covers: R159
//! 设备级地址与多端口服务组（R159）：经运行时的 TUN 内存传输（与 Linux TUN、Android VPN 同一段代码）验证
//! 组内 TCP/UDP 端口可达、组外端口拒绝且原因可见、发布方按组授权，以及名字解析。
use super::*;
use nexus_core_proto::authz::{AgentCert, Assertion, Grant};
use nexus_core_proto::path::{CapabilityPattern, ResourcePattern};
use nexus_net_core::port_group::{parse_ports, PortProto};
use nexus_sys::{Datagram, UdpConn};
use std::net::{IpAddr, SocketAddr};
use std::task::{Context, Poll};
use tokio::io::ReadBuf;

struct PacketEndpoint {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    rx: RefCell<mpsc::UnboundedReceiver<Vec<u8>>>,
}

impl Datagram for PacketEndpoint {
    fn poll_send(&self, _: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(self.tx.send(data.to_vec()).map(|()| data.len()).map_err(|_| io::ErrorKind::BrokenPipe.into()))
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.rx.borrow_mut().poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(data)) => {
                buf.put_slice(&data[..data.len().min(buf.remaining())]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
}

fn datagram_pair() -> (UdpConn, UdpConn) {
    let (a_tx, a_rx) = mpsc::unbounded_channel();
    let (b_tx, b_rx) = mpsc::unbounded_channel();
    (
        UdpConn(Box::new(PacketEndpoint { tx: a_tx, rx: RefCell::new(b_rx) })),
        UdpConn(Box::new(PacketEndpoint { tx: b_tx, rx: RefCell::new(a_rx) })),
    )
}

/// phone（完整节点）与 home（发布方）在同一个名册里。
fn pair() -> (Node<TestTransport, TestSystem>, Node<TestTransport, TestSystem>, mpsc::UnboundedReceiver<DuplexStream>) {
    let (tx, requests) = mpsc::unbounded_channel();
    let phone = Node::new(TestTransport { id: 1, network: Some((NodeId([2; 32]), tx)) }, TestSystem(Rc::default()), "phone").unwrap();
    let home = Node::new(TestTransport { id: 2, network: None }, TestSystem(Rc::default()), "home").unwrap();
    let key = SecretKey::from_seed([3; 32]);
    let roster = Roster {
        root: key.public(),
        version: 1,
        anchor: None,
        web_keys: Vec::new(),
        revoked_agents: Vec::new(),
        devices: [&phone, &home]
            .map(|node| Device { node_id: node.me(), name: node.configured_name.clone(), role: DeviceRole::Member, added_at: Timestamp(0) })
            .into(),
    }
    .sign(&key);
    phone.trust.borrow_mut().roster = Some(roster.clone());
    home.trust.borrow_mut().roster = Some(roster);
    (phone, home, requests)
}

/// home 一直接受 phone 发来的请求，直到测试结束。
async fn serve_forever(home: &Node<TestTransport, TestSystem>, from: NodeId, mut requests: mpsc::UnboundedReceiver<DuplexStream>) {
    let connection = TestConnection::default();
    let mut handlers = FuturesUnordered::new();
    loop {
        tokio::select! {
            Some(stream) = requests.recv() => handlers.push(home.serve_stream(&connection, from, Proto::Rpc, stream)),
            Some(()) = handlers.next(), if !handlers.is_empty() => {}
        }
    }
}

#[test]
fn publishing_validates_names_ports_and_overlaps() {
    let (_, home, _) = pair();
    let ports = parse_ports(["47984/tcp,47989/tcp,48010/tcp,47998-48000/udp"]).unwrap();
    let local: IpAddr = [127, 0, 0, 1].into();
    assert_eq!(home.publish_group("moonlight".into(), local, ports.clone()).unwrap(), "home/moonlight");
    let bad = |name: &str, spec: &str| home.publish_group(name.into(), local, parse_ports([spec]).unwrap()).unwrap_err().code;
    assert_eq!(bad("moonlight", "9000/tcp"), ErrorCode::InvalidInput, "重名");
    assert_eq!(bad("other", "48000/udp"), ErrorCode::InvalidInput, "同协议端口属于两个组");
    assert_eq!(bad("bad name", "9000/tcp"), ErrorCode::InvalidInput);
    assert_eq!(home.publish_group("other".into(), [0, 0, 0, 0].into(), parse_ports(["9000/tcp"]).unwrap()).unwrap_err().code, ErrorCode::InvalidInput);
    assert!(home.publish_group("other".into(), local, parse_ports(["48000/tcp"]).unwrap()).is_ok(), "同一端口号的 TCP 与 UDP 可以分属两组");
    // 服务与端口组共用名字空间。
    assert_eq!(home.publish("moonlight".into(), "127.0.0.1:1".parse().unwrap(), "tcp".into(), Vec::new()).unwrap_err().code, ErrorCode::InvalidInput);
    home.publish("web".into(), "127.0.0.1:1".parse().unwrap(), "tcp".into(), Vec::new()).unwrap();
    assert_eq!(bad("web", "9001/tcp"), ErrorCode::InvalidInput);
    // 发布方本机地址不出现在给使用方看的列表里；重启（重新加载）后仍在。
    let list = home.group_list("home", |_| true);
    assert_eq!(list.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(), ["moonlight", "other"]);
    let reloaded = crate::port_groups::GroupState::load(&home.system).unwrap();
    assert!(reloaded.has("moonlight"));
    home.unpublish("other").unwrap();
    assert_eq!(home.group_list("home", |_| true).len(), 1);
}

#[tokio::test]
async fn device_address_reaches_only_published_tcp_and_udp_ports() {
    let (phone, home, requests) = pair();
    let local: IpAddr = [127, 0, 0, 1].into();
    home.publish_group("moonlight".into(), local, parse_ports(["47984/tcp,47998-48000/udp"]).unwrap()).unwrap();
    let (mut tcp_app, tcp_endpoint) = tokio::io::duplex(8192);
    home.system.0.tcp_targets.borrow_mut().insert(SocketAddr::new(local, 47984), tcp_endpoint);
    let (udp_app, udp_peer) = datagram_pair();
    home.system.0.udp_targets.borrow_mut().insert(SocketAddr::new(local, 47999), udp_peer);
    // 组外端口上也有程序在听：不能被连到。
    let (_never, never_endpoint) = tokio::io::duplex(8192);
    home.system.0.tcp_targets.borrow_mut().insert(SocketAddr::new(local, 8080), never_endpoint);

    let mut pool = FakePool::new([198, 18, 0, 0].into(), 16).unwrap();
    let ip = pool.assign("home.internal");
    phone.enable_tun("test", pool);
    let at = |port| SocketAddr::new(ip.into(), port);

    let (tcp_client, tcp_tun) = tokio::io::duplex(8192);
    let (udp_client, udp_tun) = tokio::io::duplex(8192);
    let (mut denied_client, denied_tun) = tokio::io::duplex(8192);
    let (mut wrong_proto_client, wrong_proto_tun) = tokio::io::duplex(8192);

    let body = async {
        let tcp = async {
            let mut c = tcp_client;
            c.write_all(b"tcp").await.unwrap();
            let mut got = [0; 3];
            c.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"TCP");
        };
        let tcp_app = async {
            let mut got = [0; 3];
            tcp_app.read_exact(&mut got).await.unwrap();
            tcp_app.write_all(b"TCP").await.unwrap();
            tcp_app.shutdown().await.unwrap();
        };
        let udp = async {
            let mut c = udp_client;
            c.write_all(b"udp-hello").await.unwrap();
            let mut got = [0; 9];
            c.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"udp-hello");
        };
        let udp_app = async {
            let mut packet = [0; 1500];
            let n = udp_app.recv(&mut packet).await.unwrap();
            udp_app.send(&packet[..n]).await.unwrap();
        };
        tokio::join!(
            phone.serve_tun(Box::new(tcp_tun), at(47984), TunRouting::FakeIp),
            phone.serve_tun_udp(Box::new(udp_tun), at(47999), TunRouting::FakeIp),
            phone.serve_tun(Box::new(denied_tun), at(8080), TunRouting::FakeIp),
            // 47984 只发布了 TCP：发 UDP 不转发。
            phone.serve_tun_udp(Box::new(wrong_proto_tun), at(47984), TunRouting::FakeIp),
            tcp,
            tcp_app,
            udp,
            udp_app,
        );
        let mut rest = Vec::new();
        assert_eq!(denied_client.read_to_end(&mut rest).await.unwrap(), 0, "组外端口的连接被关闭");
        let _ = wrong_proto_client.write_all(b"x").await;
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            _ = serve_forever(&home, phone.me(), requests) => unreachable!(),
            _ = body => {}
        }
    })
    .await
    .unwrap();

    assert!(home.system.0.tcp_targets.borrow().contains_key(&SocketAddr::new(local, 8080)), "组外端口上的程序没有被连");
    let records = phone.flow_records(0);
    let tcp = records.iter().find(|f| f.protocol == FlowProtocol::Tcp && f.outcome != FlowOutcome::Blocked).unwrap();
    assert_eq!((tcp.decision.as_str(), tcp.decision_reason.as_str()), ("published_service", "device_port_group"));
    assert!(records.iter().all(|f| !f.target.contains("home.internal")), "连接记录不带原始名字：{records:?}");
    let blocked: Vec<_> = records.iter().filter(|f| f.outcome == FlowOutcome::Blocked).collect();
    assert_eq!(blocked.len(), 2, "{records:?}");
    assert!(blocked.iter().all(|f| f.error_code.as_deref() == Some("device_port_not_published")), "{blocked:?}");
    assert!(blocked.iter().any(|f| f.decision_detail.as_deref().is_some_and(|d| d.contains("moonlight") && d.contains("8080/tcp"))), "{blocked:?}");
    let udp = records.iter().find(|f| f.protocol == FlowProtocol::Udp && f.outcome != FlowOutcome::Blocked).unwrap();
    assert_eq!(udp.outcome, FlowOutcome::ReplyObserved);

    // 发布方对每条放行的连接都写了审计（按组的服务级授权）。
    let audit: Vec<_> = home.read_audit(None).unwrap().into_iter().map(|r| r.event).collect();
    let allowed = audit.iter().filter(|e| e.capability == "svc.connect" && e.resource == "home/svc/moonlight").count();
    assert_eq!(allowed, 2, "{audit:?}");
}

#[tokio::test]
async fn route_explain_names_the_group_or_why_a_port_is_refused() {
    let (phone, home, requests) = pair();
    home.publish_group("moonlight".into(), [127, 0, 0, 1].into(), parse_ports(["47984/tcp,47998-48000/udp"]).unwrap()).unwrap();
    let body = async {
        let ok = phone.explain_device("home", 47984).await;
        let RouteExplanation::Device { tcp_group, udp_group, groups, error, .. } = &ok else { panic!("{ok:?}") };
        assert_eq!((tcp_group.as_deref(), udp_group.as_deref(), error), (Some("moonlight"), None, &None));
        assert_eq!(groups.len(), 1);
        let text = crate::port_groups::explain_text("home.internal:47984", &ok).unwrap();
        assert!(text.contains("TCP 属于端口组 moonlight") && text.contains("UDP 不在端口组里"), "{text}");

        let udp = phone.explain_device("home", 47998).await;
        assert!(matches!(&udp, RouteExplanation::Device { udp_group: Some(g), tcp_group: None, .. } if g == "moonlight"), "{udp:?}");

        let refused = phone.explain_device("home", 8080).await;
        let text = crate::port_groups::explain_text("home.internal:8080", &refused).unwrap();
        assert!(text.contains("拒绝") && text.contains("47984/tcp,47998-48000/udp"), "{text}");

        let unknown = phone.explain_device("nosuch", 1).await;
        assert!(matches!(&unknown, RouteExplanation::Device { error: Some(e), .. } if e.contains("nosuch")), "{unknown:?}");
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            _ = serve_forever(&home, phone.me(), requests) => unreachable!(),
            _ = body => {}
        }
    })
    .await
    .unwrap();
}

fn agent(home: &Node<TestTransport, TestSystem>, grants: &[&str], action: Action) -> Principal {
    let root = SecretKey::from_seed([3; 32]);
    let agent_key = SecretKey::from_seed([9; 32]);
    let cert = AgentCert {
        agent: agent_key.public(),
        label: "ci".into(),
        not_before: Timestamp(0),
        not_after: Timestamp(1_000_000),
        grants: grants
            .iter()
            .map(|g| {
                let (cap, res) = g.split_once('@').unwrap();
                Grant { capability: CapabilityPattern::parse(cap).unwrap(), resource: ResourcePattern::parse(res).unwrap() }
            })
            .collect(),
    }
    .issue(&root);
    // 每次一个新随机数（同一个随机数第二次用会按重放拒绝）。
    thread_local!(static NEXT: Cell<u8> = const { Cell::new(0) });
    let mut nonce = [0; 16];
    nonce[0] = NEXT.with(|n| {
        n.set(n.get() + 1);
        n.get()
    });
    let assertion = Assertion { target: home.me(), action, issued_at: Timestamp(0), nonce };
    let signature = assertion.sign(&agent_key);
    Principal::Agent { cert, assertion, signature }
}

#[test]
fn the_publisher_authorizes_each_connection_by_group() {
    let (phone, home, _) = pair();
    home.publish_group("moonlight".into(), [127, 0, 0, 1].into(), parse_ports(["47984/tcp,47998/udp"]).unwrap()).unwrap();
    home.publish("other".into(), "127.0.0.1:1".parse().unwrap(), "tcp".into(), Vec::new()).unwrap();
    let ask = |principal: Principal, request: Request| {
        let header = RequestHeader::new(1, principal, &request);
        home.handle_rpc(phone.me(), header, request)
    };
    let connect = |port| Request::SvcGroupConnect { name: "moonlight".into(), port };
    let action = required_action(&connect(47984), "home").unwrap().unwrap();
    assert_eq!((action.capability.as_str(), action.resource.as_str()), ("svc.connect", "home/svc/moonlight"));

    // 名册里的设备：组内端口放行，组外端口、协议不对都 NotFound。
    assert!(matches!(ask(Principal::Device, connect(47984)), Dispatch::Pipe { addr, .. } if addr.port() == 47984));
    assert!(matches!(ask(Principal::Device, connect(8080)), Dispatch::Reply(Response::Error(e)) if e.code == ErrorCode::NotFound && e.message.contains("8080/tcp")));
    let udp = |port| Request::SvcGroupDatagram { name: "moonlight".into(), port };
    assert!(matches!(ask(Principal::Device, udp(47998)), Dispatch::Datagram { addr, .. } if addr.port() == 47998));
    assert!(matches!(ask(Principal::Device, udp(47984)), Dispatch::Reply(Response::Error(e)) if e.code == ErrorCode::NotFound));
    // 三段式的写法连组：说明要用设备地址。
    assert!(matches!(ask(Principal::Device, Request::SvcConnect { name: "moonlight".into() }), Dispatch::Reply(Response::Error(e)) if e.message.contains("home.internal")));
    // 普通服务不能当端口组用（不能借端口组绕到服务的其他端口）。
    assert!(matches!(ask(Principal::Device, Request::SvcGroupConnect { name: "other".into(), port: 1 }), Dispatch::Reply(Response::Error(e)) if e.code == ErrorCode::InvalidInput));

    // agent：只有别的服务的授权 → 拒绝；有这个组的授权 → 组内放行。
    let other = agent(&home, &["svc.connect@home/svc/other"], action.clone());
    assert!(matches!(ask(other, connect(47984)), Dispatch::Reply(Response::Error(e)) if e.code == ErrorCode::Denied));
    let granted = agent(&home, &["svc.connect@home/svc/moonlight"], action.clone());
    assert!(matches!(ask(granted, connect(47984)), Dispatch::Pipe { .. }));
    // 列表只给有权连接的组。
    let list_action = required_action(&Request::SvcGroups, "home").unwrap().unwrap();
    let viewer = agent(&home, &["node.info@home", "svc.connect@home/svc/other"], list_action.clone());
    assert!(matches!(ask(viewer, Request::SvcGroups), Dispatch::Reply(Response::SvcGroups(g)) if g.is_empty()));
    let user = agent(&home, &["node.info@home", "svc.connect@home/svc/moonlight"], list_action);
    assert!(matches!(ask(user, Request::SvcGroups), Dispatch::Reply(Response::SvcGroups(g)) if g.len() == 1 && g[0].ports.iter().any(|r| r.contains(PortProto::Tcp, 47984))));

    let audit: Vec<_> = home.read_audit(None).unwrap().into_iter().map(|r| r.event).collect();
    assert!(audit.iter().any(|e| e.resource == "home/svc/moonlight" && matches!(e.outcome, nexus_core_proto::authz::Outcome::Deny(_))), "{audit:?}");
}

/// FP-R159-07：对方版本较旧（不认识端口组请求）时，说明升级哪台设备，不退回任何放行方式。
#[tokio::test]
async fn an_old_publisher_is_named_and_nothing_is_opened() {
    let (phone, home, mut requests) = pair();
    // 旧版本的 home：任何端口组请求都回 UnsupportedVersion（与旧端解不开新请求时一样）。
    let old_home = async {
        while let Some(mut stream) = requests.recv().await {
            let Ok(_) = read_msg::<_, RequestHeader>(&mut stream).await else { continue };
            let e = err(ErrorCode::UnsupportedVersion, "协议版本不兼容");
            let _ = write_response(&mut stream, &Response::Error(e)).await;
            let _ = stream.shutdown().await;
        }
    };
    let mut pool = FakePool::new([198, 18, 0, 0].into(), 16).unwrap();
    let ip = pool.assign("home.internal");
    phone.enable_tun("test", pool);
    let (mut client, tun) = tokio::io::duplex(8192);
    let body = async {
        let e = phone.explain_device("home", 47984).await;
        let RouteExplanation::Device { error: Some(why), tcp_group: None, udp_group: None, .. } = &e else { panic!("{e:?}") };
        assert!(why.contains("版本较旧") && why.contains("升级 home"), "{why}");
        let text = crate::port_groups::explain_text("home.internal:47984", &e).unwrap();
        assert!(text.contains("无法判断") && text.contains("升级 home"), "{text}");
        // 经 TUN 的连接被关闭，不会退回别的放行方式。
        phone.serve_tun(Box::new(tun), SocketAddr::new(ip.into(), 47984), TunRouting::FakeIp).await;
        let mut rest = Vec::new();
        assert_eq!(client.read_to_end(&mut rest).await.unwrap(), 0);
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            _ = old_home => unreachable!(),
            _ = body => {}
        }
    })
    .await
    .unwrap();
    drop(home);
    let records = phone.flow_records(0);
    assert!(records.iter().any(|f| f.decision_detail.as_deref().is_some_and(|d| d.contains("升级 home"))), "{records:?}");
}

// covers: R300 F300-2 F300-3
#[test]
fn publish_validates_port_zero_and_host_whitelist_and_v2_lists_hosts() {
    use nexus_wire::ErrorCode;
    let (_, home, _) = pair();
    let err = home.publish("zero".into(), "127.0.0.1:0".parse().unwrap(), "tcp".into(), vec![]).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidInput);
    assert_eq!(err.message, "请确认服务名、TCP/HTTP 及 1–65535 的本机端口");
    for (addr, needle) in [
        ("169.254.169.254:80", "不能发布链路本地或云元数据地址"),
        ("8.8.8.8:80", "只能发布本机回环或局域网私有地址"),
        ("0.0.0.0:80", "不能发布未指定地址"),
    ] {
        let err = home.publish("evil".into(), addr.parse().unwrap(), "tcp".into(), vec![]).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidInput);
        assert!(err.message.contains(needle), "{addr}: {}", err.message);
    }
    assert!(home.services.borrow().is_empty(), "拒绝不应写 services");
    assert!(home.system.0.store.borrow().get(crate::KEY_SERVICES).is_none());
    // 允许 127.0.0.2 与 RFC1918 私有地址
    home.publish("loop2".into(), "127.0.0.2:8080".parse().unwrap(), "http".into(), vec![]).unwrap();
    home.publish("lan".into(), "192.168.1.23:37099".parse().unwrap(), "tcp".into(), vec![]).unwrap();
    home.publish("local".into(), "127.0.0.1:8081".parse().unwrap(), "http".into(), vec![]).unwrap();
    let v2 = home.local_service_registrations_v2();
    assert_eq!(v2.len(), 3);
    let lan = v2.iter().find(|r| r.name == "lan").unwrap();
    assert_eq!(lan.host.to_string(), "192.168.1.23");
    assert_eq!(lan.port, 37099);
    let local_v2 = v2.iter().find(|r| r.name == "local").unwrap();
    // 旧列表只列 127.0.0.1 且与 V2 共用 revision
    let old = home.local_service_registrations();
    assert_eq!(old.len(), 1);
    assert_eq!(old[0].name, "local");
    assert_eq!(old[0].revision, local_v2.revision);
    // 用 V2 revision 撤销非回环服务
    home.local_service_remove("lan", lan.revision).unwrap();
    assert_eq!(home.local_service_registrations_v2().len(), 2);
    // 历史已存储的非法地址记录加载后保留，可列出/撤销，但再次发布同地址被拒
    home.services.borrow_mut().push(PublishedService {
        name: "legacy-evil".into(), addr: "8.8.8.8:80".parse().unwrap(), proto: "tcp".into(), env: vec![],
    });
    let listed = home.local_service_registrations_v2();
    assert!(listed.iter().any(|r| r.name == "legacy-evil" && r.host.to_string() == "8.8.8.8"));
    assert!(!home.local_service_registrations().iter().any(|r| r.name == "legacy-evil"));
    assert_eq!(home.publish("legacy-evil2".into(), "8.8.8.8:80".parse().unwrap(), "tcp".into(), vec![]).unwrap_err().code, ErrorCode::InvalidInput);
    let rev = listed.iter().find(|r| r.name == "legacy-evil").unwrap().revision;
    home.local_service_remove("legacy-evil", rev).unwrap();
    assert!(!home.local_service_registrations_v2().iter().any(|r| r.name == "legacy-evil"));
}

// covers: R300 F300-3
#[test]
fn agent_credentials_are_denied_local_service_registrations_v2() {
    use nexus_core_proto::authz::AgentCert;
    use nexus_wire::{AgentCredential, ErrorCode};
    let (_, home, _) = pair();
    let root = SecretKey::from_seed([3; 32]);
    let agent_key = SecretKey::from_seed([4; 32]);
    let cert = AgentCert {
        agent: agent_key.public(),
        label: "bot".into(),
        not_before: Timestamp(0),
        not_after: Timestamp(1_000_000),
        grants: Vec::new(),
    }
    .issue(&root);
    let valid = AgentCredential { cert, secret: [4; 32] };
    let err = home.check_credential(&valid, &CtlRequest::LocalServiceRegistrationsV2).unwrap_err();
    assert_eq!(err.code, ErrorCode::Denied);
}
