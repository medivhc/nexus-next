// covers: R91, R111, R112, R120
use super::*;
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
        Poll::Ready(
            self.tx
                .send(data.to_vec())
                .map(|()| data.len())
                .map_err(|_| io::ErrorKind::BrokenPipe.into()),
        )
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
        UdpConn(Box::new(PacketEndpoint {
            tx: a_tx,
            rx: RefCell::new(b_rx),
        })),
        UdpConn(Box::new(PacketEndpoint {
            tx: b_tx,
            rx: RefCell::new(a_rx),
        })),
    )
}

#[tokio::test]
async fn public_udp_exit_coexists_with_tcp_and_private_udp() {
    let (tx, mut requests) = mpsc::unbounded_channel();
    let source = Node::new(
        TestTransport {
            id: 1,
            network: Some((NodeId([2; 32]), tx)),
        },
        TestSystem(Rc::default()),
        "phone",
    )
    .unwrap();
    let exit = Node::new(
        TestTransport {
            id: 2,
            network: None,
        },
        TestSystem(Rc::default()),
        "exit",
    )
    .unwrap();
    let key = SecretKey::from_seed([3; 32]);
    let roster = Roster {
        root: key.public(),
        version: 1,
        anchor: None,
        web_keys: Vec::new(),
        revoked_agents: Vec::new(),
        devices: [&source, &exit]
            .map(|node| Device {
                node_id: node.me(),
                name: node.configured_name.clone(),
                role: DeviceRole::Member,
                added_at: Timestamp(0),
            })
            .into(),
    }
    .sign(&key);
    source.trust.borrow_mut().roster = Some(roster.clone());
    exit.trust.borrow_mut().roster = Some(roster);
    exit.exit_enabled.set(true);
    source.routes.borrow_mut().rules.push(Rule {
        matcher: route::Matcher::Domain("public.test".into()),
        outbound: Outbound::Exit("exit".into()),
    });

    let ip = IpAddr::from([192, 0, 2, 10]);
    let (public, public_peer) = datagram_pair();
    let (private, private_peer) = datagram_pair();
    let public_addr = SocketAddr::new(ip, 443);
    let private_addr = SocketAddr::from(([127, 0, 0, 1], 9001));
    exit.system
        .0
        .dns
        .borrow_mut()
        .insert("public.test".into(), vec![ip]);
    exit.system
        .0
        .udp_targets
        .borrow_mut()
        .extend([(public_addr, public_peer), (private_addr, private_peer)]);
    exit.services.borrow_mut().push(PublishedService {
        name: "private".into(),
        addr: private_addr,
        proto: "udp".into(),
        env: Vec::new(),
    });
    let (mut tcp_target, tcp_endpoint) = tokio::io::duplex(8192);
    exit.system
        .0
        .tcp_targets
        .borrow_mut()
        .insert(public_addr, tcp_endpoint);

    let mut pool = FakePool::new([198, 18, 0, 0].into(), 16).unwrap();
    let public_fake = SocketAddr::new(pool.assign("public.test").into(), 443);
    let private_fake = SocketAddr::new(pool.assign("private.exit.internal").into(), 9000);
    source.enable_tun("test", pool);
    let (udp_client, udp_tun) = tokio::io::duplex(8192);
    let (private_client, private_tun) = tokio::io::duplex(8192);
    let (tcp_client, tcp_tun) = tokio::io::duplex(8192);

    async fn ask(mut client: DuplexStream, payload: &[u8]) {
        client.write_all(payload).await.unwrap();
        let mut reply = vec![0; payload.len()];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, payload);
    }
    async fn echo_udp(socket: &UdpConn, size: usize) {
        let mut packet = vec![0; 1500];
        let n = socket.recv(&mut packet).await.unwrap();
        assert_eq!(n, size);
        socket.send(&packet[..n]).await.unwrap();
    }

    let serve = async {
        let connection = TestConnection::default();
        let mut handlers = FuturesUnordered::new();
        for _ in 0..3 {
            let stream = requests.recv().await.unwrap();
            handlers.push(exit.serve_stream(&connection, source.me(), Proto::Rpc, stream));
        }
        while handlers.next().await.is_some() {}
    };
    let tcp_echo = async {
        let mut data = [0; 3];
        tcp_target.read_exact(&mut data).await.unwrap();
        tcp_target.write_all(&data).await.unwrap();
        tcp_target.shutdown().await.unwrap();
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            serve,
            tcp_echo,
            echo_udp(&public, 1200),
            echo_udp(&private, 7),
            source.serve_tun(Box::new(tcp_tun), public_fake, TunRouting::FakeIp),
            source.serve_tun_udp(
                Box::new(udp_tun),
                public_fake,
                TunRouting::Application { outbound: None, app_id: Some("org.example.probe".into()) },
            ),
            source.serve_tun_udp(Box::new(private_tun), private_fake, TunRouting::FakeIp),
            ask(tcp_client, b"tcp"),
            ask(udp_client, &[42; 1200]),
            ask(private_client, b"private"),
        );
    })
    .await
    .unwrap();

    let records = source.flow_records(0);
    assert_eq!(records.len(), 3, "{records:?}");
    assert!(records.iter().all(|f| !f.target.contains("public.test") && !f.target.contains("private.exit.internal")));
    let tcp = records.iter().find(|f| f.protocol == FlowProtocol::Tcp).unwrap();
    assert_eq!(tcp.matched_rule_id, Some(1));
    assert_eq!(tcp.exit_identity, Some(exit.me().to_string()));
    assert_eq!(tcp.path_scope.as_deref(), Some("overlay"));
    assert_eq!(tcp.path_kind, None, "transport does not report a physical path");
    let udp = records.iter().find(|f| f.app_id.as_deref() == Some("org.example.probe")).unwrap();
    assert_eq!(udp.protocol, FlowProtocol::Udp);
    assert_eq!(udp.outcome, FlowOutcome::ReplyObserved);
    assert_eq!(udp.target, tcp.target, "same destination is grouped without the raw name");
    assert_eq!(udp.exit_identity, tcp.exit_identity);
    let service = records.iter().find(|f| f.decision == "published_service").unwrap();
    assert_eq!(service.outcome, FlowOutcome::ReplyObserved);
    assert!(service.exit_identity.is_none(), "reaching a service device is not using it as an exit");

    exit.exit_enabled.set(false);
    let request = Request::ExitDatagram {
        target: public_addr.to_string(),
    };
    let header = RequestHeader::new(1, Principal::Device, &request);
    assert!(
        matches!(exit.handle_rpc(source.me(), header, request), Dispatch::Reply(Response::Error(e)) if e.code == ErrorCode::Denied)
    );
}

#[tokio::test]
async fn public_udp_socks_associates_or_closes_without_fallback() {
    for supported in [true, false] {
        let node = Node::new(TestTransport::default(), TestSystem(Rc::default()), "phone").unwrap();
        let upstream = "127.0.0.1:1080".parse::<SocketAddr>().unwrap();
        let (mut proxy, control) = tokio::io::duplex(8192);
        node.system
            .0
            .tcp_targets
            .borrow_mut()
            .insert(upstream, control);
        let (relay, udp) = datagram_pair();
        let relay_addr = SocketAddr::from(([127, 0, 0, 1], 1081));
        node.system
            .0
            .udp_targets
            .borrow_mut()
            .insert(relay_addr, udp);
        let (_forbidden_direct, direct) = datagram_pair();
        let direct_addr = SocketAddr::from(([127, 0, 0, 1], 1082));
        node.system
            .0
            .dns
            .borrow_mut()
            .insert("public.test".into(), vec![IpAddr::from([127, 0, 0, 1])]);
        node.system
            .0
            .udp_targets
            .borrow_mut()
            .insert(direct_addr, direct);
        use nexus_net_core::import::{UnifiedClashBinding, UnifiedClashInput};
        node.set_unified_routes(Some(UnifiedClashInput {
            rules: vec!["DOMAIN,public.test,UDP".into(), "MATCH,REJECT".into()],
            fixed_socks5: vec![UnifiedClashBinding { group: "UDP".into(), address: upstream }],
        })).unwrap();
        let mut pool = FakePool::new([198, 18, 0, 0].into(), 16).unwrap();
        let target = SocketAddr::new(pool.assign("public.test").into(), direct_addr.port());
        node.enable_tun("test", pool);
        let (mut app, tun) = tokio::io::duplex(8192);
        let server = async {
            let mut greeting = [0; 3];
            proxy.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 0]);
            proxy.write_all(&socks5::NO_AUTH).await.unwrap();
            let mut request = [0; 10];
            proxy.read_exact(&mut request).await.unwrap();
            assert_eq!(request, socks5::UDP_ASSOCIATE);
            if !supported {
                proxy
                    .write_all(&socks5::reply(socks5::Reply::CommandNotSupported))
                    .await
                    .unwrap();
                return;
            }
            let mut reply = socks5::reply(socks5::Reply::Succeeded);
            reply[8..].copy_from_slice(&relay_addr.port().to_be_bytes());
            proxy.write_all(&reply).await.unwrap();
            let mut packet = [0; 1500];
            let n = relay.recv(&mut packet).await.unwrap();
            let (dst, data) = socks5::parse_udp_packet(&packet[..n]).unwrap();
            assert_eq!(
                dst,
                Target {
                    host: Host::Name("public.test".into()),
                    port: direct_addr.port()
                }
            );
            assert_eq!(data, b"hello");
            packet[2] = 1; // Fragmented responses must be ignored.
            packet[n - 5..n].copy_from_slice(b"wrong");
            relay.send(&packet[..n]).await.unwrap();
            packet[2] = 0;
            packet[n - 5..n].copy_from_slice(b"hello");
            relay.send(&packet[..n]).await.unwrap();
            assert_eq!(proxy.read(&mut [0]).await.unwrap(), 0);
        };
        let client = async move {
            app.write_all(b"hello").await.unwrap();
            if supported {
                let mut payload = [0; 5];
                app.read_exact(&mut payload).await.unwrap();
                assert_eq!(&payload, b"hello");
            } else {
                assert_eq!(app.read(&mut [0]).await.unwrap(), 0);
            }
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                node.serve_tun_udp(Box::new(tun), target, TunRouting::FakeIp),
                server,
                client
            );
        })
        .await
        .unwrap();
        assert!(node
            .system
            .0
            .udp_targets
            .borrow()
            .contains_key(&direct_addr));
    }
}

#[test]
fn application_capture_selects_literal_ip_and_preserves_private_routes() {
    let node = Node::new(TestTransport::default(), TestSystem(Rc::default()), "phone").unwrap();
    let mut pool = FakePool::new([198, 18, 0, 0].into(), 16).unwrap();
    let private = SocketAddr::new(pool.assign("web.home.internal").into(), 80);
    let blocked = SocketAddr::new(pool.assign("blocked.test").into(), 443);
    node.enable_tun("test", pool);
    node.routes.borrow_mut().rules.push(Rule {
        matcher: route::Matcher::parse_domain("blocked.test").unwrap(),
        outbound: Outbound::Reject,
    });
    let forced = || TunRouting::Application {
        app_id: Some("org.example.probe".into()),
        outbound: Some(Outbound::Exit("vps".into())),
    };
    for literal in ["192.0.2.10:443", "[2001:db8::1]:443"] {
        let address = literal.parse().unwrap();
        // F19: FakeIp 模式允许裸 IP 流量通过默认出站/规则路由，不再在 TUN 层拒绝。
        let fake_ip_target = node.tun_target(address, &TunRouting::FakeIp).unwrap();
        assert_eq!(fake_ip_target.to_string(), literal);
        let target = node.tun_target(address, &forced()).unwrap();
        assert_eq!(target.to_string(), literal);
        assert_eq!(
            node.managed_route_decision(&target, &forced()).0,
            Decision::Default(Outbound::Exit("vps".into()))
        );
    }
    assert!(node
        .tun_target("198.18.0.50:443".parse().unwrap(), &TunRouting::FakeIp)
        .is_none());
    assert!(node
        .tun_target("198.18.0.50:443".parse().unwrap(), &forced())
        .is_none());
    let private = node.tun_target(private, &forced()).unwrap();
    assert!(matches!(
        node.managed_route_decision(&private, &forced()).0,
        Decision::Service { .. }
    ));
    let blocked = node.tun_target(blocked, &forced()).unwrap();
    assert!(matches!(
        node.managed_route_decision(&blocked, &forced()).0,
        Decision::Rule {
            outbound: Outbound::Reject,
            ..
        }
    ));
}

#[tokio::test]
async fn application_capture_dns_keeps_private_names_local() {
    fn query(name: &str, kind: u16) -> Vec<u8> {
        let mut packet = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
        packet.extend_from_slice(&kind.to_be_bytes());
        packet.extend_from_slice(&[0, 1]);
        packet
    }

    let node = Node::new(TestTransport::default(), TestSystem(Rc::default()), "phone").unwrap();
    node.enable_tun("test", FakePool::new([198, 18, 0, 0].into(), 16).unwrap());
    let external = "public.test";
    let private = "web.unknown.internal";
    for name in [external, private] {
        node.system
            .0
            .dns
            .borrow_mut()
            .insert(name.into(), vec![IpAddr::from([192, 0, 2, 10])]);
    }
    let answer = node.answer_dns(&query(external, dns::A), true).await;
    assert_eq!(&answer[answer.len() - 4..], &[198, 18, 0, 3]);
    let answer = node.answer_dns(&query(external, dns::AAAA), true).await;
    assert_eq!(&answer[6..8], &[0, 0]);
    let answer = node.answer_dns(&query(private, dns::A), true).await;
    assert_eq!(answer[3] & 0xf, dns::NXDOMAIN);
    assert_eq!(&answer[6..8], &[0, 0]);
}

/// R107（FP-N3.1-03）：UDP 和 TCP 走同一段出口策略决策；满足约束的出口不可用时阻断，
/// 不改走别的地域，也不直连（即使直连的目标就在那里）。
#[tokio::test]
async fn udp_exit_policy_blocks_instead_of_drifting_or_going_direct() {
    // covers: R107
    let node = Node::new(TestTransport::default(), TestSystem(Rc::default()), "phone").unwrap();
    let key = SecretKey::from_seed([3; 32]);
    let devices = [("phone", node.me()), ("jp", NodeId([7; 32])), ("us", NodeId([8; 32]))]
        .map(|(name, node_id)| Device { node_id, name: name.into(), role: DeviceRole::Member, added_at: Timestamp(0) });
    let roster = Roster { root: key.public(), version: 1, anchor: None, web_keys: Vec::new(), revoked_agents: Vec::new(), devices: devices.into() };
    node.trust.borrow_mut().roster = Some(roster.sign(&key));
    node.ctl_exit_tag("jp".into(), Some("jp".into()), false, false).unwrap();
    node.ctl_exit_tag("us".into(), Some("US".into()), false, false).unwrap();
    let constraint = nexus_net_core::policy::PolicyConstraint { region: Some("JP".into()), ..Default::default() };
    node.ctl_exit_policy_set("jpo".into(), constraint).unwrap();
    // 直连的目标确实存在：如果走了直连，就会用掉它。
    let (_peer, direct) = datagram_pair();
    let direct_addr = SocketAddr::from(([192, 0, 2, 20], 443));
    node.system.0.udp_targets.borrow_mut().insert(direct_addr, direct);
    // jp 刚刚连不上（30 秒内视为不健康）。
    node.mark_exit_failed("jp");

    let target = Target { host: Host::Ip(direct_addr.ip()), port: direct_addr.port() };
    let decision = route::Decision::Rule { index: 0, outbound: Outbound::Policy("jpo".into()) };
    let mut trace = node.flow_trace("tun", FlowProtocol::Udp, &target, None, &decision, false);
    match node.open_udp_outbound(&target, decision, true, &mut trace).await {
        Err(ProxyFail::Unreachable(why)) => assert!(why.contains("出口策略 jpo") && why.contains("阻断"), "{why}"),
        Err(other) => panic!("应当因出口策略阻断：{other}"),
        Ok(_) => panic!("不该连通：jp 不可用，us 地域不符，直连不允许"),
    }
    node.finish_flow(trace, None);
    let flow = &node.flow_records(1)[0];
    assert_eq!(flow.outcome, FlowOutcome::Blocked);
    assert_eq!(flow.error_code.as_deref(), Some("exit_policy_blocked"));
    assert!(flow.path_kind.is_none());
    assert!(node.system.0.udp_targets.borrow().contains_key(&direct_addr), "没有改走直连");
    let explained = node.exit_policy_decide("jpo").unwrap();
    assert!(matches!(explained, nexus_net_core::policy::PolicyDecision::Blocked { .. }), "{explained:?}");
}

#[tokio::test]
async fn exit_policy_edit_during_open_blocks_retry_under_a_new_revision() {
    // covers: R120
    let node = Node::new(TestTransport::default(), TestSystem(Rc::default()), "phone").unwrap();
    let key = SecretKey::from_seed([3; 32]);
    let devices = [("phone", node.me()), ("jp", NodeId([7; 32])), ("us", NodeId([8; 32]))]
        .map(|(name, node_id)| Device { node_id, name: name.into(), role: DeviceRole::Member, added_at: Timestamp(0) });
    let roster = Roster { root: key.public(), version: 1, anchor: None, web_keys: Vec::new(), revoked_agents: Vec::new(), devices: devices.into() };
    node.trust.borrow_mut().roster = Some(roster.sign(&key));
    let fixed = |device: &str| nexus_net_core::policy::PolicyConstraint { fixed_exit: Some(device.to_owned()), ..Default::default() };
    node.ctl_exit_policy_set("fixed".into(), fixed("jp")).unwrap();
    let target = Target::parse("192.0.2.20:443").unwrap();
    let decision = route::Decision::Default(Outbound::Policy("fixed".into()));
    let mut trace = node.flow_trace("tun", FlowProtocol::Udp, &target, None, &decision, false);

    let mut attempted = Vec::new();
    let result = node.via_exit_policy("fixed", &mut trace, |device| {
        attempted.push(device);
        node.ctl_exit_policy_set("fixed".into(), fixed("us")).unwrap();
        std::future::ready(Err::<((), SelectedPath), _>(ProxyFail::Unreachable("fixture stopped".into())))
    }).await;

    assert!(matches!(result, Err(ProxyFail::Unreachable(_))));
    assert_eq!(attempted, ["jp"]);
    node.finish_flow(trace, None);
    let flow = &node.flow_records(1)[0];
    assert_eq!(flow.exit_device.as_deref(), Some("jp"));
    assert_eq!(flow.outcome, FlowOutcome::Blocked);
    assert_eq!(flow.error_code.as_deref(), Some("policy_changed_during_retry"));
    assert!(flow.path_kind.is_none());
}

#[tokio::test]
async fn tun_flow_distinguishes_dns_failure_from_unattributed_application() {
    let node = Node::new(TestTransport::default(), TestSystem(Rc::default()), "phone").unwrap();
    let mut pool = FakePool::new([198, 18, 0, 0].into(), 16).unwrap();
    let requested = "unavailable.test";
    let dst = SocketAddr::new(pool.assign(requested).into(), 443);
    node.enable_tun("test", pool);
    let (_client, stream) = tokio::io::duplex(1024);
    let routing = TunRouting::Application { outbound: None, app_id: Some("org.example.probe".into()) };
    node.serve_tun_udp(Box::new(stream), dst, routing).await;
    node.record_blocked_tun(dst, FlowProtocol::Udp, "unattributed_application");
    let records = node.flow_records(0);
    assert_eq!(records[0].outcome, FlowOutcome::Blocked);
    assert_eq!(records[0].error_code.as_deref(), Some("unattributed_application"));
    assert!(records[0].app_id.is_none());
    assert_eq!(records[1].outcome, FlowOutcome::Failed);
    assert_eq!(records[1].error_code.as_deref(), Some("dns_resolution_failed"));
    assert_eq!(records[1].app_id.as_deref(), Some("org.example.probe"));
    assert!(!records[1].target.contains(requested));
    assert!(records.iter().all(|f| f.path_kind.is_none()));
}

/// R102 出口去重集成：同一条 ExitDatagram 流内背靠背的双份同载荷，假出口
/// socket 只收到一份；不同载荷照常发；回程方向有意不去重（后续项），
/// 外部服务器回的双份同载荷原样送回。
#[tokio::test]
async fn exit_datagram_dedup_sends_duplicate_payload_once() {
    // covers: R102
    let exit = Node::new(TestTransport::default(), TestSystem(Rc::default()), "exit").unwrap();
    let public_addr = SocketAddr::from(([192, 0, 2, 10], 443));
    let (public, public_peer) = datagram_pair();
    exit.system
        .0
        .udp_targets
        .borrow_mut()
        .insert(public_addr, public_peer);
    let target = Target::parse("192.0.2.10:443").unwrap();
    let (mut client, stream) = tokio::io::duplex(8192);

    async fn write_frame(client: &mut DuplexStream, payload: &[u8]) {
        client
            .write_all(&(payload.len() as u16).to_be_bytes())
            .await
            .unwrap();
        client.write_all(payload).await.unwrap();
    }
    async fn read_frame(client: &mut DuplexStream) -> Vec<u8> {
        let mut len = [0; 2];
        client.read_exact(&mut len).await.unwrap();
        let mut payload = vec![0; u16::from_be_bytes(len) as usize];
        client.read_exact(&mut payload).await.unwrap();
        payload
    }

    let serve = exit.serve_exit_datagram(stream, target);
    let drive = async {
        assert!(matches!(
            read_response(&mut client).await.unwrap(),
            Response::Ok
        ));
        // 双份同载荷背靠背（pcap 观测形态）+ 一份不同载荷。
        write_frame(&mut client, &[7; 200]).await;
        write_frame(&mut client, &[7; 200]).await;
        write_frame(&mut client, b"different").await;
        // 假出口 socket 只收到一份双份载荷，不同载荷照常到达。
        let mut packet = vec![0; 1500];
        let n = public.recv(&mut packet).await.unwrap();
        assert_eq!(&packet[..n], &[7; 200]);
        let n = public.recv(&mut packet).await.unwrap();
        assert_eq!(&packet[..n], b"different");
        // 回程不去重：外部服务器回双份同载荷，两份都送回应用。
        public.send(b"reply").await.unwrap();
        public.send(b"reply").await.unwrap();
        assert_eq!(read_frame(&mut client).await, b"reply");
        assert_eq!(read_frame(&mut client).await, b"reply");
        client.shutdown().await.unwrap();
        // 流结束后出口 socket 被释放：再收只会得到关闭错误，证明没有第三份
        // 载荷被发往外部服务器。
        assert!(public.recv(&mut packet).await.is_err());
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(serve, drive);
    })
    .await
    .unwrap();
}

/// #407：出口代拨时第一个地址是黑洞（无 IPv6 出口的 v6 字面量/AAAA 在前）
/// 不能无限等待——应用侧连接已被 TUN 接受，拨号挂住表现为发送一直转圈。
/// 必须有界时间内改用下一个地址；全部地址都挂住时也要有界失败。
#[tokio::test]
async fn exit_dial_does_not_hang_on_blackhole_address() {
    // covers: R112
    let exit = Node::new(TestTransport::default(), TestSystem(Rc::default()), "exit").unwrap();
    let v6: IpAddr = "2001:db8::1".parse().unwrap();
    let v4: IpAddr = "192.0.2.10".parse().unwrap();
    exit.system.0.dns.borrow_mut().insert("chat.example".into(), vec![v6, v4]);
    exit.system.0.tcp_hang.borrow_mut().insert(SocketAddr::new(v6, 443));
    let (mut public, public_peer) = tokio::io::duplex(1024);
    exit.system.0.tcp_targets.borrow_mut().insert(SocketAddr::new(v4, 443), public_peer);
    let (mut client, stream) = tokio::io::duplex(1024);
    let target = Target::parse("chat.example:443").unwrap();
    let serve = exit.serve_exit(stream, target);
    let drive = async {
        assert!(matches!(read_response(&mut client).await.unwrap(), Response::Ok));
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0; 4];
        public.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        public.shutdown().await.unwrap();
        client.shutdown().await.unwrap();
    };
    tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(serve, drive);
    })
    .await
    .expect("出口拨号不能被黑洞地址无限挂住");
}

#[tokio::test]
async fn dial_all_hang_times_out_and_cancels_pending() {
    // covers: R112
    let exit = Node::new(TestTransport::default(), TestSystem(Rc::default()), "exit").unwrap();
    let addr = SocketAddr::new("192.0.2.11".parse().unwrap(), 443);
    exit.system.0.tcp_hang.borrow_mut().insert(addr);
    let result = exit.dial_first_with_budget(vec![addr], Duration::from_millis(100), Duration::from_millis(50)).await;
    assert!(matches!(result, Err(e) if e.contains("拨号超时")));
    assert_eq!(exit.system.0.tcp_peak.get(), 1);
    assert_eq!(exit.system.0.tcp_inflight.get(), 0, "timed-out dial must be cancelled");
}

#[tokio::test]
async fn dial_recycles_full_slots_without_starving_later_address() {
    // covers: R112
    let exit = Node::new(TestTransport::default(), TestSystem(Rc::default()), "exit").unwrap();
    let mut addrs = (1..=5).map(|n| SocketAddr::new(IpAddr::from([192, 0, 2, n]), 443)).collect::<Vec<_>>();
    for addr in &addrs[..4] {
        exit.system.0.tcp_hang.borrow_mut().insert(*addr);
    }
    let good = addrs[4];
    let (_public, peer) = tokio::io::duplex(1024);
    exit.system.0.tcp_targets.borrow_mut().insert(good, peer);
    // Duplicate candidates must not consume additional slots.
    addrs.insert(1, addrs[0]);
    let (_, winner) = exit.dial_first_with_budget(addrs, Duration::from_secs(3), Duration::from_millis(100)).await.unwrap();
    assert_eq!(winner, good);
    assert_eq!(exit.system.0.tcp_peak.get(), 4, "at most four active dials");
    assert_eq!(exit.system.0.tcp_inflight.get(), 0, "winner cancels all losing dial futures");
}
