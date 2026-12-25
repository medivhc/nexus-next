// covers: R281
//! 移动端省电四件套的运行时部分（R281）：缓存列表不探测名册；离线探测退避与显式绕过。
use super::*;
use nexus_core_proto::roster::{Device, DeviceRole, Roster};
use nexus_fabric::{Connection, Proto, Transport};
use std::cell::Cell;
use tokio::io::DuplexStream;

/// 只统计拨号次数、不真的联网的传输层。
struct CountingTransport {
    id: u8,
    connects: Rc<Cell<u32>>,
    active: Vec<(NodeId, &'static str, Option<u32>)>,
}

impl Transport for CountingTransport {
    type Conn = CountingConn;
    fn node_id(&self) -> NodeId {
        NodeId([self.id; 32])
    }
    fn local_hint(&self) -> String {
        String::new()
    }
    fn add_hint(&self, _: NodeId, _: &str) {}
    async fn connect(&self, _: NodeId, _: Proto) -> io::Result<CountingConn> {
        self.connects.set(self.connects.get() + 1);
        Err(io::Error::new(io::ErrorKind::ConnectionRefused, "offline"))
    }
    async fn accept(&self) -> io::Result<(CountingConn, Proto)> {
        unreachable!()
    }
    fn active_peers(&self) -> Vec<(NodeId, &'static str, Option<u32>)> {
        self.active.clone()
    }
}

struct CountingConn;
impl Connection for CountingConn {
    type Stream = DuplexStream;
    fn remote(&self) -> NodeId {
        unreachable!()
    }
    fn path_kind(&self) -> Option<nexus_core_proto::PathKind> {
        None
    }
    async fn open_bi(&self) -> io::Result<DuplexStream> {
        unreachable!()
    }
    async fn accept_bi(&self) -> io::Result<Option<DuplexStream>> {
        unreachable!()
    }
}

fn node_with_roster(
    active: Vec<(NodeId, &'static str, Option<u32>)>,
) -> (Node<CountingTransport, TestSystem>, Rc<Cell<u32>>, TestSystem) {
    let connects = Rc::new(Cell::new(0));
    let system = TestSystem(Rc::new(TestState::default()));
    let node = Node::new(
        CountingTransport { id: 1, connects: connects.clone(), active },
        system.clone(),
        "phone",
    )
    .unwrap();
    let key = SecretKey::from_seed([3; 32]);
    let devices = [
        ("phone", node.me(), DeviceRole::Admin),
        ("laptop", NodeId([2; 32]), DeviceRole::Member),
        ("nas", NodeId([3; 32]), DeviceRole::Member),
    ];
    let roster = Roster {
        root: key.public(),
        version: 1,
        anchor: None,
        web_keys: Vec::new(),
        revoked_agents: Vec::new(),
        devices: devices
            .iter()
            .map(|(name, id, role)| Device { node_id: *id, name: (*name).into(), role: *role, added_at: Timestamp(0) })
            .collect::<Vec<_>>(),
    };
    node.trust.borrow_mut().roster = Some(roster.sign(&key));
    (node, connects, system)
}

#[test]
fn cached_list_reads_cache_without_probing_and_merges_active_and_last_seen() {
    let laptop = NodeId([2; 32]);
    let nas = NodeId([3; 32]);
    let (node, connects, _) = node_with_roster(vec![(laptop, "direct", Some(37))]);
    node.last_seen.borrow_mut().insert(laptop, Timestamp(1_234));
    node.probe_cache.borrow_mut().insert(
        laptop,
        StatusReport {
            name: "laptop".into(),
            node_id: laptop,
            info: None,
            online: false,
            rtt_ms: None,
            path: None,
            role: Some(DeviceRole::Member),
            profile: None,
            last_seen: None,
            degraded: false,
        },
    );
    let entries = node.cached_list(None);
    assert_eq!(connects.get(), 0, "缓存查询不能探测任何对端");
    let phone = entries.iter().find(|e| e.is_self).expect("self in list");
    assert!(phone.report.online);
    let l = entries.iter().find(|e| e.report.node_id == laptop).unwrap();
    // 活跃连接提供在线证据；缓存合并后 last_seen 仍可见。
    assert!(l.report.online);
    assert_eq!(l.report.path, Some(nexus_core_proto::PathKind::Direct));
    assert_eq!(l.report.rtt_ms, Some(37));
    assert_eq!(l.report.last_seen, Some(Timestamp(1_234)));
    let n = entries.iter().find(|e| e.report.node_id == nas).unwrap();
    assert!(!n.report.online, "没有任何证据的设备保持离线，不因缓存变成在线");
    assert_eq!(n.report.name, "nas");
    assert_eq!(n.report.role, Some(DeviceRole::Member));
    // 输出排序：本机第一。
    assert!(entries[0].is_self);
}

#[tokio::test]
async fn background_probe_backs_off_explicit_bypasses_and_contact_resets() {
    let laptop = NodeId([2; 32]);
    let (node, connects, _) = node_with_roster(vec![]);
    // 首次后台探测：两台其他设备各拨一次（都失败）。
    let entries = node.list(None, ProbeMode::Background).await;
    assert_eq!(connects.get(), 2);
    assert!(entries.iter().filter(|e| !e.is_self).all(|e| !e.report.online));
    // 退避期内再次后台探测：不再拨号，沿用最近结果。
    let entries = node.list(None, ProbeMode::Background).await;
    assert_eq!(connects.get(), 2, "15s 退避期内不应重复探测");
    assert!(entries.iter().all(|e| !e.is_self || e.report.online));
    // 显式用户命令绕过退避，强制再探测。
    let _ = node.list(None, ProbeMode::Explicit).await;
    assert_eq!(connects.get(), 4, "显式探测不受后台退避阻挡");
    // 显式失败会继续累计退避，随后的后台探测仍跳过。
    let _ = node.list(None, ProbeMode::Background).await;
    assert_eq!(connects.get(), 4);
    // 入站联系立即重置该 peer 的退避，下一次后台探测只重试它。
    node.note_contact(laptop);
    let _ = node.list(None, ProbeMode::Background).await;
    assert_eq!(connects.get(), 5);
    // 时间推进过退避窗口后到期重试；封顶与翻倍见 net-core 单测。
    node.system.0.now_ms.set(16_000);
    let _ = node.list(None, ProbeMode::Background).await;
    assert_eq!(connects.get(), 6);
}

#[test]
fn runtime_power_policy_switches_with_mode_and_keeps_desktop_default() {
    let (node, _, _) = node_with_roster(vec![]);
    assert_eq!(node.power_policy().path_keep_alive_secs, 1, "默认桌面 1s 不变");
    assert_eq!(node.power_policy().transit_auto_period_ms, 5_000);
    node.set_power_policy(nexus_net_core::power::PowerPolicy::for_mode(
        nexus_net_core::power::PowerMode::PowerSave,
    ));
    assert_eq!(node.power_policy().path_keep_alive_secs, 60);
    assert_eq!(node.power_policy().transit_auto_period_ms, 90_000);
    // 模式解析与切换边界：未知模式安全回到平衡档。
    let parsed = nexus_net_core::power::PowerMode::parse("unknown");
    node.set_power_policy(nexus_net_core::power::PowerPolicy::for_mode(parsed));
    assert_eq!(node.power_policy().mode, nexus_net_core::power::PowerMode::Balanced);
    assert_eq!(node.power_policy().transit_auto_period_ms, 30_000);
}

#[tokio::test]
async fn set_power_mode_rejects_agents_and_local_shell_still_passes() {
    use nexus_core_proto::authz::AgentCert;
    use nexus_net_core::power::PowerMode;
    use nexus_wire::{AgentCredential, CtlRequest, CtlResponse, ErrorCode};

    let (node, _, _) = node_with_roster(vec![]);
    // node_with_roster 用 [3; 32] 签根；有效 agent 证书由同一根签发且密钥与 cert.agent 一致。
    let root = SecretKey::from_seed([3; 32]);
    let agent_key = SecretKey::from_seed([4; 32]);
    let cert = |issuer: &SecretKey| {
        AgentCert {
            agent: agent_key.public(),
            label: "bot".into(),
            not_before: Timestamp(0),
            not_after: Timestamp(1_000_000),
            grants: Vec::new(),
        }
        .issue(issuer)
    };
    let req = CtlRequest::SetPowerMode { mode: "powersave".into() };
    let valid = AgentCredential { cert: cert(&root), secret: [4; 32] };
    node.check_credential(&valid, &CtlRequest::Status).expect("same valid agent may read Status");
    assert_eq!(node.check_credential(&valid, &req).unwrap_err().code, ErrorCode::Denied);
    let (call, mut client) = crate::ctl_session(req.clone(), Some(valid));
    let (call_req, agent, server) = call;
    node.handle_ctl(call_req, agent, server).await;
    let resp = client.rx.recv().await.unwrap();
    assert!(matches!(resp, CtlResponse::Error(ref e) if e.code == ErrorCode::Denied), "{resp:?}");
    assert_eq!(node.power_policy().mode, PowerMode::Balanced, "valid agent must not change global power policy");

    // 其他根签的伪造证书：与 Status/List 一样被凭据校验拒绝。
    let forged = AgentCredential { cert: cert(&SecretKey::from_seed([9; 32])), secret: [4; 32] };
    let err = node.check_credential(&forged, &req).unwrap_err();
    assert_eq!(err.code, ErrorCode::Denied, "{err:?}");
    let (call, mut client) = crate::ctl_session(req.clone(), Some(forged));
    let (req, agent, server) = call;
    node.handle_ctl(req, agent, server).await;
    let resp = client.rx.recv().await.unwrap();
    assert!(matches!(resp, CtlResponse::Error(ref e) if e.code == ErrorCode::Denied), "{resp:?}");
    assert_eq!(node.power_policy().mode, PowerMode::Balanced, "伪造凭据不得改电源策略");

    // Android 本机外壳不带 agent 凭据（同 Status/List 的本地调用），照常生效。
    let (call, mut client) = crate::ctl_session(CtlRequest::SetPowerMode { mode: "powersave".into() }, None);
    let (req, agent, server) = call;
    node.handle_ctl(req, agent, server).await;
    let resp = client.rx.recv().await.unwrap();
    assert!(matches!(resp, CtlResponse::Ok), "{resp:?}");
    assert_eq!(node.power_policy().mode, PowerMode::PowerSave);
}

#[test]
fn cached_positive_expires_and_denial_dominates_active_transport() {
    let laptop = NodeId([2; 32]);
    let report = |at| StatusReport {
        name: "laptop".into(),
        node_id: laptop,
        info: None,
        online: true,
        rtt_ms: Some(37),
        path: Some(nexus_core_proto::PathKind::Direct),
        role: Some(DeviceRole::Member),
        profile: None,
        last_seen: Some(Timestamp(at)),
        degraded: false,
    };
    let (node, connects, system) = node_with_roster(vec![]);
    system.0.now_ms.set(1_000);
    node.record_probe_result(laptop, &Ok(report(1_000)));
    let online = || node.cached_list(None).into_iter().find(|e| e.report.node_id == laptop).unwrap().report;
    assert!(online().online);
    system.0.now_ms.set(300_999);
    assert!(online().online);
    system.0.now_ms.set(301_000);
    let stale = online();
    assert!(!stale.online);
    assert_eq!(stale.rtt_ms, None);
    assert_eq!(stale.path, None);
    assert_eq!(connects.get(), 0);

    let (node, connects, system) = node_with_roster(vec![(laptop, "direct", Some(37))]);
    system.0.now_ms.set(1_000);
    node.record_probe_result(laptop, &Ok(report(1_000)));
    let online = || node.cached_list(None).into_iter().find(|e| e.report.node_id == laptop).unwrap().report;
    assert!(online().online);
    node.record_probe_result(laptop, &Err(err(ErrorCode::Denied, "denied")));
    assert!(!node.probe_cache.borrow().contains_key(&laptop));
    assert!(!online().online, "active transport cannot override an application-level denial");
    node.note_contact(laptop);
    assert!(!online().online, "generic contact is not proof that authorization was restored");
    node.record_probe_result(laptop, &Ok(report(1_000)));
    assert!(online().online);
    assert_eq!(connects.get(), 0);
}

// covers: R294 F294-2, F294-3
#[test]
fn r294_selected_active_degraded_never_reports_offline_in_list() {
    let laptop = NodeId([2; 32]);
    let (node, _connects, system) = node_with_roster(vec![(laptop, "relay", Some(6_000))]);
    system.0.now_ms.set(10_000);
    node.probe_health.borrow_mut().entry(laptop).or_default().observe_rx(5_000, Some(100));
    {
        let mut health = node.probe_health.borrow_mut();
        let entry = health.get_mut(&laptop).unwrap();
        assert_eq!(entry.on_timeout(true), crate::peer_health::ProbeVerdict::Degraded);
        assert!(entry.degraded());
    }
    node.probe_cache.borrow_mut().insert(
        laptop,
        StatusReport {
            name: "laptop".into(),
            node_id: laptop,
            info: None,
            online: true,
            rtt_ms: Some(6_000),
            path: Some(nexus_core_proto::PathKind::Relay),
            role: Some(DeviceRole::Member),
            profile: None,
            last_seen: Some(Timestamp(10_000)),
            degraded: true,
        },
    );
    let report = node.cached_list(None).into_iter().find(|e| e.report.node_id == laptop).unwrap().report;
    assert!(report.online, "selected 活跃时不得判离线（selected 活跃而 online=0 不可复现）");
    assert!(report.degraded, "在线但慢应保留 degraded 标记");
}
