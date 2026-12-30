// covers: R150, R151
//! 应用 × 域名交叉规则（R150）：运行时决策链、TUN 上的实际连接、远程预检与能力声明。
use super::*;
use crate::node_management::{ManagedPlatform, ManagedPlatformSnapshot};
use nexus_net_core::app_route::Layer;
use nexus_wire::management::{
    Activation, AppDomainRule, AppSelector, ManagedRequest, ManagedResponse, ManagementScope, PolicyConfig, PolicyField,
};
use std::net::{IpAddr, SocketAddr};

const BROWSER: &str = "browser.service";
const OTHER: &str = "other.service";

fn pair() -> (Node<TestTransport, TestSystem>, Node<TestTransport, TestSystem>, mpsc::UnboundedReceiver<DuplexStream>) {
    let (tx, requests) = mpsc::unbounded_channel();
    let phone = Node::new(TestTransport { id: 1, network: Some((NodeId([2; 32]), tx)) }, TestSystem(Rc::default()), "phone")
        .unwrap();
    let home = Node::new(TestTransport { id: 2, network: None }, TestSystem(Rc::default()), "home").unwrap();
    let key = SecretKey::from_seed([3; 32]);
    let roster = Roster {
        root: key.public(),
        version: 1,
        anchor: None,
        web_keys: Vec::new(),
        revoked_agents: Vec::new(),
        devices: [&phone, &home]
            .map(|node| Device {
                node_id: node.me(),
                name: node.configured_name.clone(),
                role: DeviceRole::Admin,
                added_at: Timestamp(0),
            })
            .into(),
    }
    .sign(&key);
    save(&phone.system, KEY_ROOT_PUB, &key.public()).unwrap();
    phone.trust.borrow_mut().root = Some(key.public());
    phone.trust.borrow_mut().roster = Some(roster.clone());
    home.trust.borrow_mut().roster = Some(roster);
    home.exit_enabled.set(true);
    (phone, home, requests)
}

fn app(name: &str) -> TunRouting {
    TunRouting::Application { outbound: None, app_id: Some(name.into()) }
}

fn cross(domain: &str, outbound: Outbound) -> AppDomainRule {
    AppDomainRule {
        selector: AppSelector::LinuxService(BROWSER.into()),
        matcher: route::Matcher::parse_domain(domain).unwrap(),
        outbound,
    }
}

/// 全局：blocked.example.com 拒绝、jp.example.com 按出口策略、other.test 经 home；浏览器：example.com 经 home。
fn configure(phone: &Node<TestTransport, TestSystem>) {
    phone
        .ctl_exit_policy_set("jp-only".into(), nexus_net_core::policy::PolicyConstraint {
            region: Some("JP".into()),
            fixed_exit: None,
            require_stable_egress: false,
        })
        .unwrap();
    let rules = [
        ("blocked.example.com", Outbound::Reject),
        ("jp.example.com", Outbound::Policy("jp-only".into())),
        ("other.test", Outbound::Exit("home".into())),
    ];
    for (domain, outbound) in rules {
        phone.route_add(Rule { matcher: route::Matcher::parse_domain(domain).unwrap(), outbound }).unwrap();
    }
    let (index, warnings) = phone.route_app_add(cross("example.com", Outbound::Exit("home".into()))).unwrap();
    assert_eq!(index, 1);
    // R151：一部分目标先被全局硬约束处理；本机没有接管这个服务，提示暂不生效。
    assert!(warnings.iter().any(|w| w.contains("全局第 1 条")), "{warnings:?}");
    assert!(warnings.iter().any(|w| w.contains("暂不生效")), "{warnings:?}");
}

/// FP-R150-01..05：运行时的四层决策链与 fail-closed。
#[test]
fn decision_chain_keeps_hard_constraints_first() {
    let (phone, _home, _requests) = pair();
    configure(&phone);
    let layer = |target: &str, routing: &TunRouting| {
        let layered = phone.managed_route_layer(&Target::parse(target).unwrap(), routing);
        (layered.layer, layered.decision)
    };
    let via_home = Outbound::Exit("home".into());
    // 第 2 层：浏览器访问 example.com 经 home。
    assert_eq!(layer("www.example.com:443", &app(BROWSER)), (Layer::AppDomain, Decision::Default(via_home.clone())));
    // 第 1 层：全局拒绝和出口策略压过交叉规则；.internal 同样。
    assert_eq!(layer("x.blocked.example.com:443", &app(BROWSER)).0, Layer::Hard);
    assert_eq!(
        layer("jp.example.com:443", &app(BROWSER)).1,
        Decision::Rule { index: 1, outbound: Outbound::Policy("jp-only".into()) }
    );
    assert_eq!(layer("web.home.internal:80", &app(BROWSER)).0, Layer::Hard);
    // 第 3 层：本机按应用出口（R112 的 legacy）作为浏览器的整应用动作。
    let browser_direct = TunRouting::Application { outbound: Some(Outbound::Direct), app_id: Some(BROWSER.into()) };
    assert_eq!(layer("other.test:443", &browser_direct), (Layer::AppDefault, Decision::Default(Outbound::Direct)));
    assert_eq!(layer("www.example.com:443", &browser_direct).0, Layer::AppDomain);
    // 第 4 层：浏览器没有整应用动作时其他流量照全局；其他应用、没有归属的本机流量访问 example.com 不受影响。
    assert_eq!(layer("other.test:443", &app(BROWSER)).0, Layer::Global);
    assert_eq!(layer("www.example.com:443", &app(OTHER)), (Layer::Global, Decision::Default(Outbound::Direct)));
    assert_eq!(layer("www.example.com:443", &TunRouting::FakeIp), (Layer::Global, Decision::Default(Outbound::Direct)));
    // fail-closed：接管了却认不出应用且平台没有给出已配置出口，或未分类的全量接管。
    let unknown = TunRouting::Application { outbound: None, app_id: None };
    assert_eq!(layer("www.example.com:443", &unknown).1, Decision::Default(Outbound::Reject));
    // #407：共享 UID 时 Java 已确认该 UID 下全部包的 route 一致才给出 legacy 出口，
    // app_id 为空只是无法唯一命名应用，不能因此把已配置的整应用出口丢掉拒绝。
    let shared = TunRouting::Application { outbound: Some(via_home.clone()), app_id: None };
    assert_eq!(layer("other.test:443", &shared), (Layer::AppDefault, Decision::Default(via_home.clone())));
    assert_eq!(layer("other.test:443", &TunRouting::FullCapture).1, Decision::Default(Outbound::Reject));
    // 已建立连接的复核同样按四层：浏览器经 home 的连接被允许。
    assert!(phone.policy_flow_permitted(&Target::parse("www.example.com:443").unwrap(), &app(BROWSER), None));
    assert!(!phone.policy_flow_permitted(&Target::parse("x.blocked.example.com:443").unwrap(), &app(BROWSER), None));

    // route explain --app 与实际判定一致。
    let browser = AppSelector::LinuxService(BROWSER.into());
    match phone.route_explain_app("www.example.com:443", &browser).unwrap() {
        RouteExplanation::AppDomain { app, index, rule, captured } => {
            assert_eq!((app.as_str(), index, captured), (BROWSER, 1, false));
            assert_eq!(rule.outbound, via_home);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(phone.route_explain_app("x.blocked.example.com:443", &browser).unwrap().layer(), Layer::Hard);
    assert_eq!(phone.route_explain_app("other.test:443", &browser).unwrap().layer(), Layer::Global);

    // 交叉规则用到的出口策略不能删；被全局硬约束完全挡住的规则先报这个原因（即使同一应用前面的规则也覆盖它）；
    // 删掉规则后浏览器回到全局。
    phone.route_app_add(cross("jp.example.com", Outbound::Policy("jp-only".into()))).unwrap();
    let audit = managed_policy::audit_app_domain_routes(&phone.managed_policy.borrow().current);
    assert!(audit.iter().any(|i| i.rule_index == 2 && i.kind == route::AuditKind::AppMaskedByGlobal), "{audit:?}");
    assert!(phone.managed_policy_uses_exit("jp-only"));
    phone.route_app_rm(1).unwrap();
    phone.route_app_rm(1).unwrap();
    assert_eq!(phone.route_app_rm(1).unwrap_err().code, ErrorCode::NotFound);
    assert_eq!(layer("www.example.com:443", &app(BROWSER)).0, Layer::Global);
}

/// #407：共享 UID 只能保留已验证且不会遮蔽交叉规则的整应用出口。
#[test]
fn unknown_shared_uid_cannot_override_matching_app_domain_policy() {
    let (phone, _home, _requests) = pair();
    configure(&phone);
    phone.route_app_add(cross("private.example.net", Outbound::Reject)).unwrap();
    let layer = |target: &str, routing: &TunRouting| {
        let layered = phone.managed_route_layer(&Target::parse(target).unwrap(), routing);
        (layered.layer, layered.decision)
    };
    let direct = TunRouting::Application { outbound: Some(Outbound::Direct), app_id: None };
    let via_home = TunRouting::Application { outbound: Some(Outbound::Exit("home".into())), app_id: None };
    // The prior unknown attribution with a legacy direct route must not bypass
    // this app-domain exit (the matching app may actually be the browser).
    assert_eq!(layer("www.example.com:443", &direct), (Layer::AppDefault, Decision::Default(Outbound::Reject)));
    // Nor can an agreed shared-UID exit bypass a matching deny rule.
    assert_eq!(layer("private.example.net:443", &via_home), (Layer::AppDefault, Decision::Default(Outbound::Reject)));
    // No app-domain rule can match this target, so the verified legacy
    // assignment is still usable; shared UID is not a blanket rejection.
    assert_eq!(layer("other.test:443", &via_home), (Layer::AppDefault, Decision::Default(Outbound::Exit("home".into()))));
    assert_eq!(layer("other.test:443", &direct), (Layer::AppDefault, Decision::Default(Outbound::Direct)));
    // Global hard policy still wins before ambiguous attribution.
    assert_eq!(layer("x.blocked.example.com:443", &direct).0, Layer::Hard);
    assert!(!phone.policy_flow_permitted(&Target::parse("www.example.com:443").unwrap(), &direct, None));
}

/// FP-R150-06：本机只接受本平台的选择器，出口要先存在。
#[test]
fn local_rules_validate_platform_and_outbound() {
    let (phone, _home, _requests) = pair();
    let mut android = cross("example.com", Outbound::Direct);
    android.selector = AppSelector::AndroidPackage("com.android.chrome".into());
    let e = phone.route_app_add(android).unwrap_err();
    assert_eq!(e.code, ErrorCode::InvalidInput);
    assert!(e.message.contains("nexus manage policy"), "{}", e.message);
    let e = phone.route_app_add(cross("example.com", Outbound::Policy("missing".into()))).unwrap_err();
    assert!(e.message.contains("没有出口策略 missing"), "{}", e.message);
    let e = phone.route_app_add(cross("example.com", Outbound::Exit("phone".into()))).unwrap_err();
    assert!(e.message.contains("就是本机"), "{}", e.message);
    assert!(phone.app_domain_routes().is_empty());
}

/// FP-R150-11：改坏交叉规则后 `route rollback` 连同交叉规则一起恢复，快照存盘后重启仍在。
#[test]
fn rollback_restores_cross_rules_with_global_rules() {
    let (phone, _home, _requests) = pair();
    let rules = |node: &Node<TestTransport, TestSystem>| -> Vec<String> {
        node.app_domain_routes().iter().map(|info| format!("{:?}", info.rule.matcher)).collect()
    };
    assert_eq!(phone.rollback_local_routes().unwrap_err().code, ErrorCode::NotFound);
    phone.route_app_add(cross("example.com", Outbound::Direct)).unwrap();
    let good = rules(&phone);
    // 改坏：再加一条、删掉原来那条。
    phone.route_app_add(cross("example.org", Outbound::Reject)).unwrap();
    phone.route_app_rm(1).unwrap();
    assert_ne!(rules(&phone), good);
    phone.rollback_local_routes().unwrap();
    assert_eq!(phone.app_domain_routes().len(), 2, "回到删除之前");
    // 快照写进存盘，重新载入后仍带交叉规则。
    let stored = managed_policy::ManagedPolicyState::load(&phone.system).unwrap();
    assert_eq!(stored.current.app_domain_routes.len(), 2);
    // 导入全局规则也一起保存交叉规则；回滚不会把交叉规则丢掉。
    let before = phone.managed_policy.borrow().current.clone();
    phone.route_import(vec![Rule { matcher: nexus_net_core::route::Matcher::parse_domain("blocked.test").unwrap(), outbound: Outbound::Reject }], false).unwrap();
    phone.rollback_local_routes().unwrap();
    let after = phone.managed_policy.borrow().current.clone();
    assert_eq!(after.routes, before.routes);
    assert_eq!(after.app_domain_routes, before.app_domain_routes);
}

/// FP-R150-01/03/04 的实际连接：TUN 上浏览器到 example.com 经 home 出去，其他应用直连，全局拒绝仍拒绝；连接记录写明命中应用规则。
#[tokio::test]
async fn tun_connections_follow_the_layers() {
    let (phone, home, mut requests) = pair();
    configure(&phone);
    let remote_ip = IpAddr::from([192, 0, 2, 10]);
    let direct_ip = IpAddr::from([192, 0, 2, 20]);
    home.system.0.dns.borrow_mut().insert("www.example.com".into(), vec![remote_ip]);
    phone.system.0.dns.borrow_mut().insert("www.example.com".into(), vec![direct_ip]);
    let (mut via_home, home_end) = tokio::io::duplex(1024);
    home.system.0.tcp_targets.borrow_mut().insert(SocketAddr::new(remote_ip, 443), home_end);
    let (mut direct, direct_end) = tokio::io::duplex(1024);
    phone.system.0.tcp_targets.borrow_mut().insert(SocketAddr::new(direct_ip, 443), direct_end);

    let mut pool = FakePool::new([198, 18, 0, 0].into(), 16).unwrap();
    let example = SocketAddr::new(pool.assign("www.example.com").into(), 443);
    let blocked = SocketAddr::new(pool.assign("x.blocked.example.com").into(), 443);
    phone.enable_tun("test", pool);
    let (browser_client, browser_tun) = tokio::io::duplex(1024);
    let (other_client, other_tun) = tokio::io::duplex(1024);
    let (mut blocked_client, blocked_tun) = tokio::io::duplex(1024);

    async fn ask(mut client: DuplexStream, payload: &[u8]) {
        client.write_all(payload).await.unwrap();
        let mut reply = vec![0; payload.len()];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, payload);
    }
    async fn echo(target: &mut DuplexStream, size: usize) {
        let mut data = vec![0; size];
        target.read_exact(&mut data).await.unwrap();
        target.write_all(&data).await.unwrap();
        target.shutdown().await.unwrap();
    }
    let serve = async {
        let connection = TestConnection::default();
        let stream = requests.recv().await.unwrap();
        home.serve_stream(&connection, phone.me(), Proto::Rpc, stream).await;
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            serve,
            echo(&mut via_home, 7),
            echo(&mut direct, 5),
            phone.serve_tun(Box::new(browser_tun), example, app(BROWSER)),
            phone.serve_tun(Box::new(other_tun), example, app(OTHER)),
            phone.serve_tun(Box::new(blocked_tun), blocked, app(BROWSER)),
            ask(browser_client, b"browser"),
            ask(other_client, b"other"),
        );
    })
    .await
    .unwrap();
    let mut buf = [0; 1];
    assert_eq!(blocked_client.read(&mut buf).await.unwrap(), 0, "全局拒绝的连接被关闭");

    let records = phone.flow_records(0);
    let browser = records.iter().find(|f| f.app_id.as_deref() == Some(BROWSER) && f.decision_reason == "app_domain_rule").unwrap();
    assert_eq!(browser.exit_identity, Some(home.me().to_string()));
    assert_eq!(browser.matched_rule_kind.as_deref(), Some("app_domain"));
    assert_eq!(browser.matched_rule_id, Some(1));
    let other = records.iter().find(|f| f.app_id.as_deref() == Some(OTHER)).unwrap();
    assert_eq!(other.decision, "direct");
    assert!(other.exit_identity.is_none());
    let rejected = records.iter().find(|f| f.app_id.as_deref() == Some(BROWSER) && f.decision == "reject").unwrap();
    assert_eq!(rejected.matched_rule_id, Some(1));
}

/// FP-R150-09/10：远程预检按接管能力校验交叉规则、带上审计告警；能力只对 19.13 及以上的管理节点声明。
#[tokio::test]
async fn remote_preview_checks_capture_and_capability_is_minor_gated() {
    let (phone, home, _requests) = pair();
    let peer = home.me();
    phone.ctl_managed_grant_set("home", vec![ManagementScope::WritePolicy, ManagementScope::ReadState]).unwrap();
    let candidate = PolicyConfig {
        routes: vec![Rule { matcher: route::Matcher::parse_domain("example.com").unwrap(), outbound: Outbound::Reject }],
        app_domain_routes: vec![cross("www.example.com", Outbound::Direct)],
        ..PolicyConfig::default()
    };
    let preview = |config: &PolicyConfig| phone.managed_policy_preview(peer, 1, 0, config);
    // 没有按应用接管的平台：拒绝。
    assert_eq!(preview(&candidate).unwrap_err().code, ErrorCode::InvalidState);

    let ready = |selector: &AppSelector| matches!(selector, AppSelector::LinuxService(unit) if unit == BROWSER);
    phone.set_managed_platform(ManagedPlatform::new(
        || {
            let mut snapshot = ManagedPlatformSnapshot {
                apps: vec![AppSelector::LinuxService(BROWSER.into())],
                ..Default::default()
            };
            snapshot.app_routing.selectors = vec![nexus_wire::management::AppSelectorKind::LinuxService];
            snapshot
        },
        move |rule| {
            if ready(&rule.selector) {
                Ok(Activation::HotUpdate)
            } else {
                Err(WireError::new(ErrorCode::InvalidState, "服务没有可用的受管入口"))
            }
        },
    ));
    let grant = phone.require_management_scope(peer, ManagementScope::WritePolicy).unwrap();
    let result = phone.managed_policy_preview(peer, grant.revision, 0, &candidate).unwrap();
    assert_eq!(result.activation, Activation::HotUpdate);
    assert!(result.warnings.iter().any(|w| w.contains("永不生效")), "{:?}", result.warnings);
    let mut other = candidate.clone();
    other.app_domain_routes[0].selector = AppSelector::LinuxService(OTHER.into());
    assert_eq!(phone.managed_policy_preview(peer, grant.revision, 0, &other).unwrap_err().code, ErrorCode::InvalidState);

    for (minor, expected) in [(12, false), (13, true)] {
        let ManagedResponse::Capabilities(caps) =
            phone.handle_managed_request_from(peer, ManagedRequest::GetCapabilities, minor).await.unwrap()
        else {
            panic!("capabilities");
        };
        assert!(caps.policy_fields.contains(&PolicyField::ApplicationRoutes));
        assert_eq!(caps.policy_fields.contains(&PolicyField::AppDomainRoutes), expected, "minor {minor}");
    }
}
